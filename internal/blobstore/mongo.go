package blobstore

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mathrand "math/rand/v2"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/connstring"
)

// DefaultMongoDatabase is the database used when the connection URI names none.
const DefaultMongoDatabase = "backup_cache"

// PendingUploadWindow bounds how long an upload's chunks may stay uncommitted. Chunks
// older than this with no log entry pointing at them belong to an upload whose process
// died, and SweepAbandonedUploads reclaims them.
//
// An append refuses to commit once it is within pendingCommitMargin of the window's end,
// so a sweep can never delete chunks out from under an append that is about to commit.
const (
	PendingUploadWindow = 24 * time.Hour
	pendingCommitMargin = time.Hour
)

// getBatchChunks is how many chunk documents one cursor batch carries in Get: the most of
// a blob ever resident at once while it streams out.
const getBatchChunks = 2

// errUploadTooSlow refuses to commit an upload that streamed for most of a day, because the
// sweep may already consider its chunks abandoned.
var errUploadTooSlow = errors.New("upload exceeded the pending window")

// errUploadErased fails an append whose chunks were removed while it streamed, which only
// an account erasure does. Committing it would create an entry with missing bytes.
var errUploadErased = errors.New("upload interrupted by account erasure")

// commitTimeout bounds the commit steps of an append. They run detached from the request
// context, so a client that hangs up at the last moment cannot leave the commit half done.
const commitTimeout = 30 * time.Second

// defaultDeleteBatch is how many log entries one delete round removes. A bound keeps the
// $in filter far below the 16 MiB command limit however many entries an account holds.
const defaultDeleteBatch = 500

// deleteBatchTimeout bounds one delete round, which runs detached from the request context
// so a canceled request cannot stop between the log delete and the chunk delete.
const deleteBatchTimeout = 5 * time.Minute

// sweepUploadLimit caps how many abandoned uploads one sweep reclaims, so the occasional
// sweep piggybacking on an append stays cheap however much has piled up.
const sweepUploadLimit = 100

const (
	mongoLogCollection   = "blob_log"
	mongoChunkCollection = "blob_chunks"

	fieldPseudonym = "pseudonym"
	fieldUploadID  = "upload_id"
)

// mongoLogDoc is one blob_log document: the metadata of a committed blob. UploadID names
// the chunk documents that hold its bytes.
type mongoLogDoc struct {
	Pseudonym  string    `bson:"pseudonym"`
	DeviceID   string    `bson:"device_id"`
	Generation int       `bson:"generation"`
	Seq        int       `bson:"seq"`
	Sha256     string    `bson:"sha256"`
	PrevSha256 string    `bson:"prev_sha256,omitempty"`
	Size       int64     `bson:"size"`
	CreatedAt  time.Time `bson:"created_at"`
	UploadID   string    `bson:"upload_id"`
}

// mongoChunkDoc is one blob_chunks document. PendingUntil is set while the upload is
// uncommitted and cleared once a log entry owns the chunks.
type mongoChunkDoc struct {
	UploadID     string     `bson:"upload_id"`
	Pseudonym    string     `bson:"pseudonym"`
	DeviceID     string     `bson:"device_id"`
	Generation   int        `bson:"generation"`
	Seq          int        `bson:"seq"`
	Idx          int        `bson:"idx"`
	Data         []byte     `bson:"data"`
	PendingUntil *time.Time `bson:"pending_until,omitempty"`
}

// MongoStore stores blob metadata in blob_log and the ciphertext in ChunkBytes-sized
// blob_chunks documents, the same shape as the Postgres store, so a blob of any permitted
// size streams through a bounded buffer in both directions and stays far below MongoDB's
// 16 MiB document limit.
//
// There is no multi-document transaction. Transactions need a replica set and live at
// most 60 seconds by default, and a 200 MiB upload from a slow client outlasts that.
// Instead every append writes its chunks under a fresh upload id and then commits by
// inserting the one log document that names that id. The unique key on the log document
// is the serialization point that the Postgres primary key is: of two appends racing for
// a sequence, exactly one insert succeeds. Everything that fails before or at that insert
// deletes its own chunks by upload id, never by blob key, so a loser cannot touch the
// winner's bytes.
type MongoStore struct {
	client *mongo.Client
	db     *mongo.Database
	logs   *mongo.Collection
	chunks *mongo.Collection
	now    func() time.Time

	// insertLog is the commit write. A field so tests can make it fail the way a network
	// drop does; production code never replaces it.
	insertLog func(ctx context.Context, doc mongoLogDoc) error
	// deleteBatch is the delete round size; see defaultDeleteBatch.
	deleteBatch int
}

// IsMongoURL reports whether dsn is a MongoDB connection string rather than a Postgres
// DSN. DATABASE_URL selects the backend by its scheme. A prefix test rather than a parse:
// parsing a mongodb+srv URI performs a DNS lookup, which has no place in choosing a code
// path.
func IsMongoURL(dsn string) bool {
	return strings.HasPrefix(dsn, "mongodb://") || strings.HasPrefix(dsn, "mongodb+srv://")
}

// NewMongoStore connects, pings and creates indexes. The database is the one named in the
// URI path, or DefaultMongoDatabase. ctx bounds the connection and index setup, not the
// lifetime of the returned store.
func NewMongoStore(ctx context.Context, uri string) (*MongoStore, error) {
	cs, err := connstring.Parse(uri)
	if err != nil {
		// The parse error is generic by design: it never echoes the URI, which may carry
		// credentials.
		return nil, fmt.Errorf("parse mongodb uri: %w", err)
	}
	dbName := cs.Database
	if dbName == "" {
		dbName = DefaultMongoDatabase
	}

	client, err := mongo.Connect(options.Client().ApplyURI(uri))
	if err != nil {
		return nil, fmt.Errorf("connect mongodb: %w", err)
	}
	if err = client.Ping(ctx, nil); err != nil {
		disconnect(ctx, client)
		return nil, fmt.Errorf("ping mongodb: %w", err)
	}

	db := client.Database(dbName)
	s := &MongoStore{
		client: client,
		db:     db,
		logs:   db.Collection(mongoLogCollection),
		chunks: db.Collection(mongoChunkCollection),
		now:    time.Now,

		deleteBatch: defaultDeleteBatch,
	}
	s.insertLog = func(ctx context.Context, doc mongoLogDoc) error {
		_, insErr := s.logs.InsertOne(ctx, doc)
		return insErr
	}
	if err = s.ensureIndexes(ctx); err != nil {
		disconnect(ctx, client)
		return nil, err
	}
	return s, nil
}

// Ping implements BlobStore.
func (s *MongoStore) Ping(ctx context.Context) error { return s.client.Ping(ctx, nil) }

// Close disconnects the client.
func (s *MongoStore) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return s.client.Disconnect(ctx)
}

// Database exposes the database so collaborators sharing it (the nonce store) reuse one
// client and connection pool instead of opening their own.
func (s *MongoStore) Database() *mongo.Database { return s.db }

func keyFilter(k BlobKey) bson.D {
	return bson.D{
		{Key: fieldPseudonym, Value: k.Pseudonym},
		{Key: "device_id", Value: k.DeviceID},
		{Key: "generation", Value: k.Generation},
		{Key: "seq", Value: k.Seq},
	}
}

// Append implements BlobStore.
//
// The steps, and what a crash between any two of them leaves behind:
//
//  1. Advisory head check, so a stale client is refused before it streams anything.
//  2. Stream the body into chunk documents marked pending. A crash here leaves pending
//     chunks no log entry points at; SweepAbandonedUploads reclaims them.
//  3. Insert the log document. This is the commit: the unique key settles races.
//  4. Clear the pending mark. A crash before this leaves a committed entry whose chunks
//     still look pending; the sweep sees the log entry and finishes the job rather than
//     deleting them.
//
// A failure before step 3 deletes this upload's chunks before returning, as a Postgres
// rollback would. A failure of step 3 itself deletes them only when the insert provably
// did not apply; see settleFailedCommit.
//
// An account erasure removes pending chunks, so it can take chunks from an append that is
// still streaming. Steps 3 and 4 therefore count the chunks: an append that lost any is
// undone and fails with errUploadErased. Each chunk is either deleted by the erasure while
// pending or unmarked by step 4, never both, so the count is exact.
func (s *MongoStore) Append(ctx context.Context, k BlobKey, prev string, body io.Reader) (string, int64, error) {
	s.maybeSweep(ctx)

	want, err := s.nextSeq(ctx, k)
	if err != nil {
		return "", 0, err
	}
	if k.Seq != want {
		return "", 0, fmt.Errorf("%w: expected seq %d, got %d", ErrSeqConflict, want, k.Seq)
	}

	uploadID, err := newUploadID()
	if err != nil {
		return "", 0, err
	}
	pendingUntil := s.now().Add(PendingUploadWindow)

	hasher := sha256.New()
	buf := make([]byte, ChunkBytes)
	var size, written int64
	for idx := 0; ; idx++ {
		n, readErr := io.ReadFull(body, buf)
		if n > 0 {
			hasher.Write(buf[:n])
			size += int64(n)
			written++
			if _, err = s.chunks.InsertOne(ctx, mongoChunkDoc{
				UploadID: uploadID, Pseudonym: k.Pseudonym, DeviceID: k.DeviceID,
				Generation: k.Generation, Seq: k.Seq, Idx: idx, Data: buf[:n],
				PendingUntil: &pendingUntil,
			}); err != nil {
				s.discardUpload(ctx, uploadID)
				return "", 0, fmt.Errorf("insert chunk: %w", err)
			}
		}
		if errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF) {
			break
		}
		if readErr != nil {
			s.discardUpload(ctx, uploadID)
			return "", 0, fmt.Errorf("read body: %w", readErr)
		}
	}
	if size == 0 {
		return "", 0, ErrEmptyBlob
	}
	sha := hex.EncodeToString(hasher.Sum(nil))

	// Past this point the sweep may treat the chunks as abandoned. Refusing here, an hour
	// early, keeps an append that commits from racing a sweep that deletes.
	if s.now().After(pendingUntil.Add(-pendingCommitMargin)) {
		s.discardUpload(ctx, uploadID)
		return "", 0, errUploadTooSlow
	}

	// A client that hung up is refused here, while a discard is still provably safe. From
	// here on the steps run on a context of their own.
	if err = ctx.Err(); err != nil {
		s.discardUpload(ctx, uploadID)
		return "", 0, fmt.Errorf("commit upload: %w", err)
	}
	commitCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), commitTimeout)
	defer cancel()

	// An erasure during the stream is the usual way to lose chunks. Catching it before the
	// commit means no reader ever sees the entry.
	present, err := s.chunks.CountDocuments(commitCtx, bson.D{{Key: fieldUploadID, Value: uploadID}})
	if err != nil {
		s.discardUpload(ctx, uploadID)
		return "", 0, fmt.Errorf("count chunks: %w", err)
	}
	if present != written {
		s.discardUpload(ctx, uploadID)
		return "", 0, errUploadErased
	}

	err = s.insertLog(commitCtx, mongoLogDoc{
		Pseudonym: k.Pseudonym, DeviceID: k.DeviceID, Generation: k.Generation, Seq: k.Seq,
		Sha256: sha, PrevSha256: prev, Size: size, CreatedAt: s.now().UTC(), UploadID: uploadID,
	})
	if err != nil {
		if err = s.settleFailedCommit(commitCtx, k, uploadID, err); err != nil {
			return "", 0, err
		}
	}

	// The filter is the upload id alone, so MatchedCount is the number of chunks that
	// still exist, whether or not an earlier attempt already cleared their mark.
	res, err := s.chunks.UpdateMany(commitCtx,
		bson.D{{Key: fieldUploadID, Value: uploadID}},
		bson.D{{Key: "$unset", Value: bson.D{{Key: "pending_until", Value: ""}}}},
	)
	if err == nil {
		present = res.MatchedCount
	} else {
		// Committed already; the sweep clears the mark. Failing the append now would tell
		// the client to retry a sequence it already holds.
		slog.Warn("clear pending mark on committed upload", "error", err)
		countCtx, cancelCount := context.WithTimeout(context.WithoutCancel(ctx), commitTimeout)
		present, err = s.chunks.CountDocuments(countCtx, bson.D{{Key: fieldUploadID, Value: uploadID}})
		cancelCount()
		if err != nil {
			// The chunk count is unknown. Get checks every download against the promised
			// size, so a loss cannot pass for a whole blob.
			slog.Warn("verify chunks of committed upload", "error", err)
			return sha, size, nil
		}
	}
	if present != written {
		return "", 0, s.undoCommit(commitCtx, uploadID)
	}
	return sha, size, nil
}

// SweepAbandonedUploads reclaims uploads whose pending window has passed. An upload with
// a log entry committed and only its pending mark left over has the mark cleared; one with
// no log entry is deleted. Returns the number of uploads deleted.
func (s *MongoStore) SweepAbandonedUploads(ctx context.Context) (int, error) {
	cur, err := s.chunks.Aggregate(ctx, mongo.Pipeline{
		{{Key: "$match", Value: bson.D{{Key: "pending_until", Value: bson.D{{Key: "$lt", Value: s.now()}}}}}},
		{{Key: "$group", Value: bson.D{{Key: "_id", Value: "$upload_id"}}}},
		{{Key: "$limit", Value: sweepUploadLimit}},
	})
	if err != nil {
		return 0, fmt.Errorf("find abandoned uploads: %w", err)
	}
	var groups []struct {
		UploadID string `bson:"_id"`
	}
	if err = cur.All(ctx, &groups); err != nil {
		return 0, fmt.Errorf("read abandoned uploads: %w", err)
	}

	deleted := 0
	for _, g := range groups {
		n, err := s.logs.CountDocuments(ctx, bson.D{{Key: fieldUploadID, Value: g.UploadID}})
		if err != nil {
			return deleted, err
		}
		if n > 0 {
			if _, err = s.chunks.UpdateMany(ctx,
				bson.D{{Key: fieldUploadID, Value: g.UploadID}},
				bson.D{{Key: "$unset", Value: bson.D{{Key: "pending_until", Value: ""}}}},
			); err != nil {
				return deleted, err
			}
			continue
		}
		if _, err = s.chunks.DeleteMany(ctx, bson.D{{Key: fieldUploadID, Value: g.UploadID}}); err != nil {
			return deleted, err
		}
		deleted++
	}
	return deleted, nil
}

// Get implements BlobStore.
//
// The log document supplies the size up front (for Content-Length); the chunks then
// stream out a cursor batch at a time. Mongo offers no snapshot across the two reads that
// would outlive a 60-second transaction, so a concurrent prune or erasure can remove chunks
// mid-stream. The reader therefore checks what it delivers against what the log promised
// and fails rather than ending early: a short body must never pass for a whole one.
func (s *MongoStore) Get(ctx context.Context, k BlobKey) (io.ReadCloser, int64, error) {
	var doc mongoLogDoc
	err := s.logs.FindOne(ctx, keyFilter(k),
		options.FindOne().SetProjection(bson.D{{Key: "size", Value: 1}, {Key: fieldUploadID, Value: 1}}),
	).Decode(&doc)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return nil, 0, ErrNotFound
	}
	if err != nil {
		return nil, 0, err
	}

	cur, err := s.chunks.Find(ctx,
		bson.D{{Key: fieldUploadID, Value: doc.UploadID}},
		options.Find().
			SetSort(bson.D{{Key: "idx", Value: 1}}).
			SetProjection(bson.D{{Key: "idx", Value: 1}, {Key: "data", Value: 1}}).
			SetBatchSize(getBatchChunks),
	)
	if err != nil {
		return nil, 0, err
	}
	return &mongoChunkReader{ctx: ctx, cur: cur, size: doc.Size}, doc.Size, nil
}

// mongoChunkReader adapts a blob_chunks cursor to io.ReadCloser, verifying the stream
// against the size the log document promised.
type mongoChunkReader struct {
	// The reader outlives Get and drives the cursor as the caller reads, so it carries the
	// request context the way *sql.Rows does internally.
	ctx     context.Context //nolint:containedctx // see above
	cur     *mongo.Cursor
	size    int64
	read    int64
	nextIdx int
	buf     []byte
	err     error
}

func (r *mongoChunkReader) Read(p []byte) (int, error) {
	for len(r.buf) == 0 {
		if r.err != nil {
			return 0, r.err
		}
		if !r.cur.Next(r.ctx) {
			switch {
			case r.cur.Err() != nil:
				r.err = r.cur.Err()
			case r.read != r.size:
				r.err = fmt.Errorf("blob truncated: read %d of %d bytes: %w", r.read, r.size, io.ErrUnexpectedEOF)
			default:
				r.err = io.EOF
			}
			return 0, r.err
		}
		var c struct {
			Idx  int    `bson:"idx"`
			Data []byte `bson:"data"`
		}
		if err := r.cur.Decode(&c); err != nil {
			r.err = err
			return 0, err
		}
		if c.Idx != r.nextIdx {
			r.err = fmt.Errorf("blob chunk %d missing: %w", r.nextIdx, io.ErrUnexpectedEOF)
			return 0, r.err
		}
		r.nextIdx++
		r.read += int64(len(c.Data))
		r.buf = c.Data
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

func (r *mongoChunkReader) Close() error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.ctx), 10*time.Second)
	defer cancel()
	return r.cur.Close(ctx)
}

// Index implements BlobStore.
func (s *MongoStore) Index(ctx context.Context, pseudonym, deviceID string, generation, from, limit int) ([]Entry, error) {
	opts := options.Find().SetSort(bson.D{{Key: "seq", Value: 1}})
	if limit > 0 {
		opts.SetLimit(int64(limit))
	}
	cur, err := s.logs.Find(ctx, bson.D{
		{Key: fieldPseudonym, Value: pseudonym},
		{Key: "device_id", Value: deviceID},
		{Key: "generation", Value: generation},
		{Key: "seq", Value: bson.D{{Key: "$gte", Value: from}}},
	}, opts)
	if err != nil {
		return nil, err
	}
	var docs []mongoLogDoc
	if err = cur.All(ctx, &docs); err != nil {
		return nil, err
	}

	out := make([]Entry, 0, len(docs))
	for _, d := range docs {
		out = append(out, Entry{
			Seq: d.Seq, Sha256: d.Sha256, PrevSha256: d.PrevSha256,
			Size: int(d.Size), CreatedAt: d.CreatedAt,
		})
	}
	return out, nil
}

// Manifest implements BlobStore. One aggregation: sorting newest-sequence-first lets
// $first pick each (device, generation)'s head while $sum and $max aggregate in the same
// pass, the same shape as the Postgres DISTINCT ON query.
func (s *MongoStore) Manifest(ctx context.Context, pseudonym string) ([]DeviceSummary, error) {
	cur, err := s.logs.Aggregate(ctx, mongo.Pipeline{
		{{Key: "$match", Value: bson.D{{Key: fieldPseudonym, Value: pseudonym}}}},
		{{Key: "$sort", Value: bson.D{{Key: "device_id", Value: 1}, {Key: "generation", Value: 1}, {Key: "seq", Value: -1}}}},
		{{Key: "$group", Value: bson.D{
			{Key: "_id", Value: bson.D{{Key: "device_id", Value: "$device_id"}, {Key: "generation", Value: "$generation"}}},
			{Key: "head_seq", Value: bson.D{{Key: "$first", Value: "$seq"}}},
			{Key: "head_sha256", Value: bson.D{{Key: "$first", Value: "$sha256"}}},
			{Key: "total_bytes", Value: bson.D{{Key: "$sum", Value: "$size"}}},
			{Key: "updated_at", Value: bson.D{{Key: "$max", Value: "$created_at"}}},
		}}},
		{{Key: "$sort", Value: bson.D{{Key: "_id.device_id", Value: 1}, {Key: "_id.generation", Value: 1}}}},
	})
	if err != nil {
		return nil, err
	}
	var rows []struct {
		ID struct {
			DeviceID   string `bson:"device_id"`
			Generation int    `bson:"generation"`
		} `bson:"_id"`
		HeadSeq    int       `bson:"head_seq"`
		HeadSha256 string    `bson:"head_sha256"`
		TotalBytes int64     `bson:"total_bytes"`
		UpdatedAt  time.Time `bson:"updated_at"`
	}
	if err = cur.All(ctx, &rows); err != nil {
		return nil, err
	}

	// Non-nil even when empty, so the manifest serializes as [] rather than null.
	out := make([]DeviceSummary, 0, len(rows))
	for _, r := range rows {
		out = append(out, DeviceSummary{
			DeviceID: r.ID.DeviceID, Generation: r.ID.Generation,
			HeadSeq: r.HeadSeq, HeadSha256: r.HeadSha256,
			TotalBytes: r.TotalBytes, UpdatedAt: r.UpdatedAt,
		})
	}
	return out, nil
}

// DeleteGeneration implements BlobStore. The returned count is log entries, not chunks.
func (s *MongoStore) DeleteGeneration(ctx context.Context, pseudonym, deviceID string, generation int) (int64, error) {
	var newest mongoLogDoc
	err := s.logs.FindOne(ctx,
		bson.D{{Key: fieldPseudonym, Value: pseudonym}, {Key: "device_id", Value: deviceID}},
		options.FindOne().SetSort(bson.D{{Key: "generation", Value: -1}}).SetProjection(bson.D{{Key: "generation", Value: 1}}),
	).Decode(&newest)
	switch {
	case errors.Is(err, mongo.ErrNoDocuments):
		return 0, nil
	case err != nil:
		return 0, err
	}
	// Keep the current and previous generation, so a compaction that fails partway never
	// leaves the user with nothing to restore from.
	if generation > newest.Generation-RetainedGenerations {
		return 0, fmt.Errorf("%w: generation %d, newest %d", ErrRetentionGuard, generation, newest.Generation)
	}

	return s.deleteEntries(ctx, bson.D{
		{Key: fieldPseudonym, Value: pseudonym},
		{Key: "device_id", Value: deviceID},
		{Key: "generation", Value: generation},
	}, nil)
}

// DeleteAccount implements BlobStore.
//
// No retention check, deliberately — see the interface doc. Besides the account's
// committed entries it also removes every pending chunk of the account, which are the
// account's bytes too even though no log entry names them. The pending mark cannot tell
// a crashed upload from a live one, and an erasure that waits a day for the sweep is not
// an erasure, so a live upload loses its chunks as well. Append detects that and fails
// with errUploadErased instead of committing an entry with missing bytes.
func (s *MongoStore) DeleteAccount(ctx context.Context, pseudonym string) (int64, error) {
	return s.deleteEntries(ctx, bson.D{{Key: fieldPseudonym, Value: pseudonym}}, bson.D{
		{Key: fieldPseudonym, Value: pseudonym},
		{Key: "pending_until", Value: bson.D{{Key: "$exists", Value: true}}},
	})
}

// ensureIndexes is the Mongo counterpart of Migrations: idempotent, run at boot.
func (s *MongoStore) ensureIndexes(ctx context.Context) error {
	logIndexes := []mongo.IndexModel{
		{
			// The serialization point for appends, and the lookup key for Get and Index.
			Keys:    bson.D{{Key: fieldPseudonym, Value: 1}, {Key: "device_id", Value: 1}, {Key: "generation", Value: 1}, {Key: "seq", Value: 1}},
			Options: options.Index().SetName("blob_log_key").SetUnique(true),
		},
		{
			Keys:    bson.D{{Key: fieldUploadID, Value: 1}},
			Options: options.Index().SetName("blob_log_upload").SetUnique(true),
		},
	}
	if _, err := s.logs.Indexes().CreateMany(ctx, logIndexes); err != nil {
		return fmt.Errorf("create blob_log indexes: %w", err)
	}

	chunkIndexes := []mongo.IndexModel{
		{
			// Get streams by this index in idx order; unique so a retried insert can never
			// duplicate a chunk.
			Keys:    bson.D{{Key: fieldUploadID, Value: 1}, {Key: "idx", Value: 1}},
			Options: options.Index().SetName("blob_chunks_upload").SetUnique(true),
		},
		{
			// Erasure finds every chunk of an account here, including uncommitted ones.
			Keys:    bson.D{{Key: fieldPseudonym, Value: 1}},
			Options: options.Index().SetName("blob_chunks_pseudonym"),
		},
		{
			// Sparse: only uncommitted chunks carry the field, so the sweep's scan stays
			// proportional to in-flight and abandoned uploads, not to everything stored.
			Keys:    bson.D{{Key: "pending_until", Value: 1}},
			Options: options.Index().SetName("blob_chunks_pending").SetSparse(true),
		},
	}
	if _, err := s.chunks.Indexes().CreateMany(ctx, chunkIndexes); err != nil {
		return fmt.Errorf("create blob_chunks indexes: %w", err)
	}
	return nil
}

// settleFailedCommit decides what a failed log insert means. It returns nil when the
// insert did commit after all, ErrSeqConflict when another append holds the sequence, and
// otherwise the original error.
//
// The obvious handling — delete our chunks and report the error — is wrong for an error
// that arrives after the server applied the write (a network drop on the reply): it would
// strip the bytes from a committed entry. So look first, and discard only when the log
// entry is provably not ours.
//
// Finding no entry proves nothing either: an insert that timed out can still apply on the
// server after this lookup. Only a duplicate-key error is the server's own word that the
// insert did not apply. For anything else the chunks stay pending: if the entry lands
// late they are its bytes, and if it never does the sweep reclaims them.
func (s *MongoStore) settleFailedCommit(ctx context.Context, k BlobKey, uploadID string, insertErr error) error {
	// A budget of its own: the failed insert may have used up the caller's.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), commitTimeout)
	defer cancel()

	var existing mongoLogDoc
	findErr := s.logs.FindOne(ctx, keyFilter(k)).Decode(&existing)
	switch {
	case findErr == nil && existing.UploadID == uploadID:
		return nil
	case findErr == nil:
		// Another append holds this sequence: the same protocol answer the head check
		// gives a stale client, so the handler maps both to 409 rather than a 500.
		s.discardUpload(ctx, uploadID)
		return fmt.Errorf("%w: another append holds this sequence", ErrSeqConflict)
	case errors.Is(findErr, mongo.ErrNoDocuments) && mongo.IsDuplicateKeyError(insertErr):
		// The holder of the sequence was deleted between the insert and the lookup.
		s.discardUpload(ctx, uploadID)
		return fmt.Errorf("insert blob_log: %w", insertErr)
	case errors.Is(findErr, mongo.ErrNoDocuments):
		return fmt.Errorf("insert blob_log: %w (commit state unknown; chunks kept for the sweep)", insertErr)
	default:
		// Cannot tell whether the entry committed. Keep the chunks: if it did, they are
		// its bytes; if it did not, the sweep reclaims them once the window passes.
		return fmt.Errorf("insert blob_log: %w (commit state unknown: %w)", insertErr, findErr)
	}
}

// undoCommit removes a log entry whose chunks an erasure took between the count and the
// commit, then the chunks that are left. The entry goes first: if this stops halfway, a
// leftover entry fails its download, and leftover chunks are only storage.
func (s *MongoStore) undoCommit(ctx context.Context, uploadID string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), commitTimeout)
	defer cancel()
	if _, err := s.logs.DeleteOne(ctx, bson.D{{Key: fieldUploadID, Value: uploadID}}); err != nil {
		return fmt.Errorf("%w (undo commit: %w)", errUploadErased, err)
	}
	s.discardUpload(ctx, uploadID)
	return errUploadErased
}

// nextSeq is the sequence an append to k's (pseudonym, device, generation) must carry.
func (s *MongoStore) nextSeq(ctx context.Context, k BlobKey) (int, error) {
	var head mongoLogDoc
	err := s.logs.FindOne(ctx,
		bson.D{{Key: fieldPseudonym, Value: k.Pseudonym}, {Key: "device_id", Value: k.DeviceID}, {Key: "generation", Value: k.Generation}},
		options.FindOne().SetSort(bson.D{{Key: "seq", Value: -1}}).SetProjection(bson.D{{Key: "seq", Value: 1}}),
	).Decode(&head)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return 1, nil
	}
	if err != nil {
		return 0, err
	}
	return head.Seq + 1, nil
}

// discardUpload deletes an uncommitted upload's chunks. It runs on the way out of a
// failed append, which is often failing because the request context was canceled, so it
// takes a context of its own. A failure here only delays cleanup to the next sweep.
func (s *MongoStore) discardUpload(ctx context.Context, uploadID string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if _, err := s.chunks.DeleteMany(ctx, bson.D{{Key: fieldUploadID, Value: uploadID}}); err != nil {
		slog.Warn("discard uncommitted upload; the sweep will retry", "error", err)
	}
}

// maybeSweep runs SweepAbandonedUploads on one append in 64. There is no background job:
// abandoned uploads come only from crashed processes, so a sampled sweep keeps them
// bounded without a scheduler. A failed sweep never fails the append that carried it.
func (s *MongoStore) maybeSweep(ctx context.Context) {
	if mathrand.IntN(64) != 0 { //nolint:gosec // G404: sampling a sweep, not a secret; predictability is harmless
		return
	}
	if _, err := s.SweepAbandonedUploads(ctx); err != nil {
		slog.Warn("sweep abandoned uploads", "error", err)
	}
}

// deleteEntries removes the log entries matching filter and then their chunks, found by
// upload id rather than by blob key so an append in flight on the same key keeps its
// bytes. extraChunks, when set, selects further chunk documents to remove.
//
// It works in rounds of deleteBatch entries, so neither the id list in memory nor the $in
// filter grows with the account. Returns the entries removed, also when a later round
// fails.
func (s *MongoStore) deleteEntries(ctx context.Context, filter, extraChunks bson.D) (int64, error) {
	var n int64
	for {
		ids, err := s.uploadIDs(ctx, filter)
		if err != nil {
			return n, err
		}
		if len(ids) == 0 {
			break
		}
		deleted, err := s.deleteUploads(ctx, ids)
		n += deleted
		if err != nil {
			return n, err
		}
	}

	if extraChunks != nil {
		if _, err := s.chunks.DeleteMany(ctx, extraChunks); err != nil {
			return n, err
		}
	}
	return n, nil
}

// uploadIDs returns the upload ids of up to deleteBatch log entries matching filter.
func (s *MongoStore) uploadIDs(ctx context.Context, filter bson.D) ([]string, error) {
	cur, err := s.logs.Find(ctx, filter, options.Find().
		SetProjection(bson.D{{Key: fieldUploadID, Value: 1}}).
		SetLimit(int64(s.deleteBatch)))
	if err != nil {
		return nil, err
	}
	var docs []mongoLogDoc
	if err = cur.All(ctx, &docs); err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(docs))
	for _, d := range docs {
		ids = append(ids, d.UploadID)
	}
	return ids, nil
}

// deleteUploads removes one round: the log entries with these upload ids, then their
// chunks. Returns the number of log entries removed.
//
// Log entries go first. A failure between the two steps leaves chunks no entry points at
// (lost storage), where the reverse order would leave entries whose bytes are gone (a
// corrupted restore). The round runs on a context of its own, so a canceled request
// cannot be that failure.
func (s *MongoStore) deleteUploads(ctx context.Context, ids []string) (int64, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), deleteBatchTimeout)
	defer cancel()

	in := bson.D{{Key: fieldUploadID, Value: bson.D{{Key: "$in", Value: ids}}}}
	res, err := s.logs.DeleteMany(ctx, in)
	if err != nil {
		return 0, err
	}
	if _, err = s.chunks.DeleteMany(ctx, in); err != nil {
		return res.DeletedCount, err
	}
	return res.DeletedCount, nil
}

func newUploadID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("upload id: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// disconnect releases a client whose setup failed. The boot context may be what failed,
// so it gets a bounded context of its own.
func disconnect(ctx context.Context, client *mongo.Client) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := client.Disconnect(ctx); err != nil {
		slog.Error("failed to disconnect mongodb", "error", err)
	}
}
