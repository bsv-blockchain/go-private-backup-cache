package blobstore_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"

	"github.com/bsv-blockchain/go-private-backup-cache/internal/blobstore"
)

// fieldPseudonym is the chunk and log documents' pseudonym field, for counting physical
// documents per account.
const fieldPseudonym = "pseudonym"

// mongoStore gates a test on a real MongoDB, mirroring pgStore: the behaviors below —
// commit races, physical chunk documents, the abandoned-upload sweep — only exist there.
func mongoStore(t *testing.T) *blobstore.MongoStore {
	t.Helper()
	uri := os.Getenv("TEST_MONGODB_URL")
	if uri == "" {
		t.Skip("TEST_MONGODB_URL not set; this test needs a real mongodb")
	}
	mg, err := blobstore.NewMongoStore(t.Context(), uri)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, mg.Close()) })
	return mg
}

// freshMongoStore opens a store on a throwaway database, for tests whose assertions are
// global to the database (the sweep scans every account) and so cannot share it with rows
// left by other tests or earlier runs.
func freshMongoStore(t *testing.T) *blobstore.MongoStore {
	t.Helper()
	uri := os.Getenv("TEST_MONGODB_URL")
	if uri == "" {
		t.Skip("TEST_MONGODB_URL not set; this test needs a real mongodb")
	}
	u, err := url.Parse(uri)
	require.NoError(t, err)
	nameBytes := make([]byte, 6)
	_, err = rand.Read(nameBytes)
	require.NoError(t, err)
	u.Path = "/blobstore_" + hex.EncodeToString(nameBytes)

	mg, err := blobstore.NewMongoStore(t.Context(), u.String())
	require.NoError(t, err)
	t.Cleanup(func() {
		// context.Background, not t.Context: the test context is canceled before cleanup runs.
		require.NoError(t, mg.Database().Drop(context.Background()))
		require.NoError(t, mg.Close())
	})
	return mg
}

func countDocs(t *testing.T, mg *blobstore.MongoStore, coll string, filter bson.D) int64 {
	t.Helper()
	n, err := mg.Database().Collection(coll).CountDocuments(context.Background(), filter)
	require.NoError(t, err)
	return n
}

func TestIsMongoURL(t *testing.T) {
	cases := map[string]bool{
		"mongodb://localhost:27017/backup_cache":                          true,
		"mongodb://user:pass@h1:27017,h2:27017/db?replicaSet=rs0":         true,
		"mongodb+srv://user:pass@cluster0.example.mongodb.net/backup":     true,
		"postgres://user:pass@localhost:5432/backup_cache?sslmode=enable": false,
		"postgresql://localhost/db":                                       false,
		"host=localhost dbname=backup_cache":                              false,
		"":                                                                false,
		"MONGODB://localhost":                                             false,
	}
	for dsn, want := range cases {
		require.Equal(t, want, blobstore.IsMongoURL(dsn), dsn)
	}
}

func TestMongoDatabaseComesFromTheURIOrTheDefault(t *testing.T) {
	uri := os.Getenv("TEST_MONGODB_URL")
	if uri == "" {
		t.Skip("TEST_MONGODB_URL not set; this test needs a real mongodb")
	}
	u, err := url.Parse(uri)
	require.NoError(t, err)

	u.Path = "/named_db"
	named, err := blobstore.NewMongoStore(t.Context(), u.String())
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, named.Database().Drop(context.Background()))
		require.NoError(t, named.Close())
	})
	require.Equal(t, "named_db", named.Database().Name())

	u.Path = "/"
	unnamed, err := blobstore.NewMongoStore(t.Context(), u.String())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, unnamed.Close()) })
	require.Equal(t, blobstore.DefaultMongoDatabase, unnamed.Database().Name())
}

func TestMongoBootIsIdempotent(t *testing.T) {
	first := freshMongoStore(t)
	ctx := context.Background()
	k := blobstore.BlobKey{Pseudonym: alice + t.Name(), DeviceID: device, Generation: 1, Seq: 1}
	_, _, err := first.Append(ctx, k, "", bytes.NewReader([]byte("kept")))
	require.NoError(t, err)

	// A second replica (or a restart) boots against the same database: index creation must
	// succeed against existing indexes and must not disturb stored data.
	second, err := blobstore.NewMongoStore(t.Context(), mongoURIFor(t, first))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, second.Close()) })

	got, _ := mustGet(t, second, k)
	require.Equal(t, []byte("kept"), got)
}

// mongoURIFor rebuilds TEST_MONGODB_URL pointing at the database mg uses.
func mongoURIFor(t *testing.T, mg *blobstore.MongoStore) string {
	t.Helper()
	u, err := url.Parse(os.Getenv("TEST_MONGODB_URL"))
	require.NoError(t, err)
	u.Path = "/" + mg.Database().Name()
	return u.String()
}

func TestMongoConcurrentAppendsToOneSequenceHaveExactlyOneWinner(t *testing.T) {
	mg := mongoStore(t)
	ctx := context.Background()
	k := blobstore.BlobKey{Pseudonym: alice + t.Name(), DeviceID: device, Generation: 1, Seq: 1}

	// Multi-megabyte bodies keep every append mid-stream while the others collide, so all
	// of them pass the advisory head check and the conflict lands on the log insert — the
	// commit point — rather than on neatly serialized requests.
	const racers = 6
	const bodyBytes = 3 << 20
	bodies := make([][]byte, racers)
	shas := make([]string, racers)
	for i := range racers {
		bodies[i], shas[i] = randomBody(t, bodyBytes)
	}

	start := make(chan struct{})
	errs := make([]error, racers)
	var wg sync.WaitGroup
	for i := range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, _, errs[i] = mg.Append(ctx, k, "", bytes.NewReader(bodies[i]))
		}()
	}
	close(start)
	wg.Wait()

	// Each loser must hear the protocol answer (ErrSeqConflict) a stale client gets — never
	// a raw duplicate-key error, which the handler would surface as a 500.
	winner, winnerSha := -1, ""
	for i, err := range errs {
		if err == nil {
			require.Equal(t, -1, winner, "appends %d and %d both claimed the sequence", winner, i)
			winner, winnerSha = i, shas[i]
			continue
		}
		require.ErrorIs(t, err, blobstore.ErrSeqConflict, "loser %d", i)
		require.False(t, mongo.IsDuplicateKeyError(err), "loser %d leaked a raw duplicate-key error: %v", i, err)
	}
	require.NotEqual(t, -1, winner, "no append won the race")

	// The stored blob must be the winner's, intact.
	got, size := mustGet(t, mg, k)
	require.Equal(t, int64(bodyBytes), size)
	sum := sha256.Sum256(got)
	require.Equal(t, winnerSha, hex.EncodeToString(sum[:]))

	// Losers cleaned up by their own upload id: exactly the winner's chunks remain, and
	// none of them is still marked pending.
	wantChunks := int64((bodyBytes + blobstore.ChunkBytes - 1) / blobstore.ChunkBytes)
	require.Equal(t, wantChunks, countDocs(t, mg, "blob_chunks", bson.D{{Key: fieldPseudonym, Value: k.Pseudonym}}),
		"a losing append left chunks behind, or deleted the winner's")
	require.Zero(t, countDocs(t, mg, "blob_chunks", bson.D{
		{Key: fieldPseudonym, Value: k.Pseudonym},
		{Key: "pending_until", Value: bson.D{{Key: "$exists", Value: true}}},
	}), "a committed upload kept its pending mark")
}

func TestMongoMultiChunkBlobsRoundTripByteExactly(t *testing.T) {
	mg := mongoStore(t)

	// The same chunking boundaries the Postgres test brackets: an off-by-one here is a
	// corrupted restore.
	sizes := map[string]int{
		"one chunk exactly":      blobstore.ChunkBytes,
		"one byte under a chunk": blobstore.ChunkBytes - 1,
		"one byte over a chunk":  blobstore.ChunkBytes + 1,
		"two chunks exactly":     2 * blobstore.ChunkBytes,
		"two and a half chunks":  5 * blobstore.ChunkBytes / 2,
		"more than one batch":    7*blobstore.ChunkBytes + 3,
	}
	for name, n := range sizes {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			k := blobstore.BlobKey{Pseudonym: alice + t.Name(), DeviceID: device, Generation: 1, Seq: 1}
			body, wantSha := randomBody(t, n)

			sha, size, err := mg.Append(ctx, k, "", bytes.NewReader(body))
			require.NoError(t, err)
			require.Equal(t, wantSha, sha)
			require.Equal(t, int64(n), size)

			rc, gotSize, err := mg.Get(ctx, k)
			require.NoError(t, err)
			hasher := sha256.New()
			drained, err := io.Copy(hasher, rc)
			require.NoError(t, err)
			require.NoError(t, rc.Close())
			require.Equal(t, int64(n), gotSize)
			require.Equal(t, int64(n), drained)
			require.Equal(t, wantSha, hex.EncodeToString(hasher.Sum(nil)))

			entries, err := mg.Index(ctx, k.Pseudonym, device, 1, 1, 10)
			require.NoError(t, err)
			require.Len(t, entries, 1)
			require.Equal(t, n, entries[0].Size)

			// No chunk may approach MongoDB's 16 MiB document limit.
			wantChunks := int64((n + blobstore.ChunkBytes - 1) / blobstore.ChunkBytes)
			require.Equal(t, wantChunks, countDocs(t, mg, "blob_chunks", bson.D{{Key: fieldPseudonym, Value: k.Pseudonym}}))
		})
	}
}

func TestMongoMidStreamFailureLeavesNoDocuments(t *testing.T) {
	mg := mongoStore(t)
	ctx := context.Background()
	k := blobstore.BlobKey{Pseudonym: alice + t.Name(), DeviceID: device, Generation: 1, Seq: 1}

	// The reader dies after ~1.5 MiB, so a real chunk document exists when the failure
	// hits. There is no transaction to roll it back; the append must delete it itself.
	_, _, err := mg.Append(ctx, k, "", &failingReader{remaining: 3 * blobstore.ChunkBytes / 2})
	require.Error(t, err)
	require.NotErrorIs(t, err, blobstore.ErrSeqConflict)

	require.Zero(t, countDocs(t, mg, "blob_log", bson.D{{Key: fieldPseudonym, Value: k.Pseudonym}}),
		"aborted append left blob_log documents behind")
	require.Zero(t, countDocs(t, mg, "blob_chunks", bson.D{{Key: fieldPseudonym, Value: k.Pseudonym}}),
		"aborted append left blob_chunks documents behind")

	// The sequence is still free.
	_, _, err = mg.Append(ctx, k, "", bytes.NewReader([]byte("retry")))
	require.NoError(t, err)
}

// cancelingReader yields n bytes, then cancels the request context and fails — what a
// client hanging up mid-upload looks like from inside the store.
type cancelingReader struct {
	remaining int
	cancel    context.CancelFunc
}

func (r *cancelingReader) Read(p []byte) (int, error) {
	if r.remaining == 0 {
		r.cancel()
		return 0, context.Canceled
	}
	n := min(len(p), r.remaining)
	r.remaining -= n
	return n, nil
}

func TestMongoCanceledUploadStillCleansUp(t *testing.T) {
	mg := mongoStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	k := blobstore.BlobKey{Pseudonym: alice + t.Name(), DeviceID: device, Generation: 1, Seq: 1}

	// The cleanup runs after the request context is gone. If it used that context, the
	// delete would fail at once and leave the chunks for the sweep a day later.
	_, _, err := mg.Append(ctx, k, "", &cancelingReader{remaining: 2*blobstore.ChunkBytes + 1, cancel: cancel})
	require.Error(t, err)

	require.Zero(t, countDocs(t, mg, "blob_chunks", bson.D{{Key: fieldPseudonym, Value: k.Pseudonym}}),
		"a canceled upload left chunks behind")
}

func TestMongoGetNeverReturnsAShortBodyAsComplete(t *testing.T) {
	mg := mongoStore(t)
	ctx := context.Background()
	k := blobstore.BlobKey{Pseudonym: alice + t.Name(), DeviceID: device, Generation: 1, Seq: 1}
	body, _ := randomBody(t, 6*blobstore.ChunkBytes)
	_, _, err := mg.Append(ctx, k, "", bytes.NewReader(body))
	require.NoError(t, err)

	rc, size, err := mg.Get(ctx, k)
	require.NoError(t, err)
	defer func() { require.NoError(t, rc.Close()) }()
	require.Equal(t, int64(len(body)), size)

	// Read the first chunk, then erase the account under the open stream. Unlike Postgres
	// there is no snapshot holding the rest in place, so the remaining chunks are gone.
	first := make([]byte, blobstore.ChunkBytes)
	_, err = io.ReadFull(rc, first)
	require.NoError(t, err)
	_, err = mg.DeleteAccount(ctx, k.Pseudonym)
	require.NoError(t, err)

	// The handler already sent Content-Length; the stream must either deliver every
	// promised byte or fail. Ending cleanly short would hand the client a truncated
	// ciphertext that looks like a whole one.
	rest, err := io.ReadAll(rc)
	if err == nil {
		require.Equal(t, len(body), len(first)+len(rest), "stream ended short without an error")
		return
	}
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	require.Less(t, len(first)+len(rest), len(body))
}

func TestMongoDeletesRemoveChunkDocuments(t *testing.T) {
	mg := mongoStore(t)
	ctx := context.Background()
	p := alice + t.Name()
	for gen := 1; gen <= 3; gen++ {
		body, _ := randomBody(t, blobstore.ChunkBytes+1)
		_, _, err := mg.Append(ctx, blobstore.BlobKey{
			Pseudonym: p, DeviceID: device, Generation: gen, Seq: 1,
		}, "", bytes.NewReader(body))
		require.NoError(t, err)
	}
	gen := func(g int) bson.D {
		return bson.D{{Key: fieldPseudonym, Value: p}, {Key: "generation", Value: g}}
	}
	require.Equal(t, int64(2), countDocs(t, mg, "blob_chunks", gen(1)))

	// A prune must free the bytes, not just hide them behind a missing log entry.
	_, err := mg.DeleteGeneration(ctx, p, device, 1)
	require.NoError(t, err)
	require.Zero(t, countDocs(t, mg, "blob_chunks", gen(1)), "prune left chunk documents behind")
	require.Equal(t, int64(2), countDocs(t, mg, "blob_chunks", gen(2)), "prune touched another generation")

	// Erasure likewise, across every generation.
	_, err = mg.DeleteAccount(ctx, p)
	require.NoError(t, err)
	require.Zero(t, countDocs(t, mg, "blob_chunks", bson.D{{Key: fieldPseudonym, Value: p}}), "erasure left chunk documents behind")
	require.Zero(t, countDocs(t, mg, "blob_log", bson.D{{Key: fieldPseudonym, Value: p}}), "erasure left log documents behind")
}

// insertChunk writes a raw chunk document, standing in for what a crashed append leaves.
func insertChunk(t *testing.T, mg *blobstore.MongoStore, uploadID, pseudonym string, pendingUntil *time.Time) {
	t.Helper()
	doc := bson.D{
		{Key: "upload_id", Value: uploadID},
		{Key: fieldPseudonym, Value: pseudonym},
		{Key: "device_id", Value: device},
		{Key: "generation", Value: 1},
		{Key: "seq", Value: 1},
		{Key: "idx", Value: 0},
		{Key: "data", Value: []byte("orphan")},
	}
	if pendingUntil != nil {
		doc = append(doc, bson.E{Key: "pending_until", Value: *pendingUntil})
	}
	_, err := mg.Database().Collection("blob_chunks").InsertOne(context.Background(), doc)
	require.NoError(t, err)
}

func TestMongoSweepReclaimsAbandonedUploadsOnly(t *testing.T) {
	mg := freshMongoStore(t)
	ctx := context.Background()
	p := alice + t.Name()
	expired := time.Now().Add(-time.Minute)
	live := time.Now().Add(time.Hour)

	// A process died mid-upload a day ago: pending chunks, no log entry.
	insertChunk(t, mg, "abandoned", p, &expired)
	// An upload still streaming: pending chunks inside the window.
	insertChunk(t, mg, "in-flight", p, &live)

	// A process died after committing but before clearing the pending mark. The bytes
	// belong to a real entry and must survive.
	k := blobstore.BlobKey{Pseudonym: p, DeviceID: "committed", Generation: 1, Seq: 1}
	_, _, err := mg.Append(ctx, k, "", bytes.NewReader([]byte("committed")))
	require.NoError(t, err)
	_, err = mg.Database().Collection("blob_chunks").UpdateMany(ctx,
		bson.D{{Key: "device_id", Value: "committed"}},
		bson.D{{Key: "$set", Value: bson.D{{Key: "pending_until", Value: expired}}}})
	require.NoError(t, err)

	deleted, err := mg.SweepAbandonedUploads(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, deleted)

	require.Zero(t, countDocs(t, mg, "blob_chunks", bson.D{{Key: "upload_id", Value: "abandoned"}}),
		"the abandoned upload survived the sweep")
	require.Equal(t, int64(1), countDocs(t, mg, "blob_chunks", bson.D{{Key: "upload_id", Value: "in-flight"}}),
		"the sweep deleted an upload still inside its window")

	got, _ := mustGet(t, mg, k)
	require.Equal(t, []byte("committed"), got, "the sweep deleted a committed entry's bytes")
	require.Zero(t, countDocs(t, mg, "blob_chunks", bson.D{
		{Key: "device_id", Value: "committed"},
		{Key: "pending_until", Value: bson.D{{Key: "$exists", Value: true}}},
	}), "the sweep did not finish the committed upload")

	// A second sweep has nothing left to do.
	deleted, err = mg.SweepAbandonedUploads(ctx)
	require.NoError(t, err)
	require.Zero(t, deleted)
}

func TestMongoErasureIncludesAbandonedUploads(t *testing.T) {
	mg := mongoStore(t)
	ctx := context.Background()
	mine := alice + t.Name()
	theirs := bob + t.Name()
	expired := time.Now().Add(-time.Minute)
	live := time.Now().Add(time.Hour)

	// The account's bytes include a crashed upload no log entry names. Erasure must not
	// wait a day for the sweep to remove them.
	insertChunk(t, mg, "abandoned-"+mine, mine, &expired)
	insertChunk(t, mg, "in-flight-"+mine, mine, &live)
	insertChunk(t, mg, "abandoned-"+theirs, theirs, &expired)

	_, err := mg.DeleteAccount(ctx, mine)
	require.NoError(t, err)

	require.Zero(t, countDocs(t, mg, "blob_chunks", bson.D{{Key: "upload_id", Value: "abandoned-" + mine}}),
		"erasure left an abandoned upload's bytes behind")
	// The pending mark cannot tell a live upload from one that crashed an hour ago, so the
	// erasure takes both. The live append then fails; see the test below.
	require.Zero(t, countDocs(t, mg, "blob_chunks", bson.D{{Key: "upload_id", Value: "in-flight-" + mine}}),
		"erasure left pending bytes of the account behind")
	require.Equal(t, int64(1), countDocs(t, mg, "blob_chunks", bson.D{{Key: "upload_id", Value: "abandoned-" + theirs}}),
		"erasure reached another account's chunks")
}

// hookReader yields n bytes, runs hook once, then yields n more bytes and ends.
type hookReader struct {
	n, served int
	hook      func()
}

func (r *hookReader) Read(p []byte) (int, error) {
	if r.served == r.n && r.hook != nil {
		r.hook()
		r.hook = nil
	}
	if r.served == 2*r.n {
		return 0, io.EOF
	}
	limit := r.n - r.served%r.n
	n := min(len(p), limit)
	r.served += n
	return n, nil
}

func TestMongoAppendAcrossAnErasureFailsAndLeavesNothing(t *testing.T) {
	mg := mongoStore(t)
	ctx := context.Background()
	k := blobstore.BlobKey{Pseudonym: alice + t.Name(), DeviceID: device, Generation: 1, Seq: 1}

	// The erasure lands after two chunks are stored and before the last two arrive. The
	// append must not commit an entry that names bytes the erasure removed.
	body := &hookReader{n: 2 * blobstore.ChunkBytes, hook: func() {
		_, err := mg.DeleteAccount(ctx, k.Pseudonym)
		require.NoError(t, err)
	}}
	_, _, err := mg.Append(ctx, k, "", body)
	require.ErrorIs(t, err, blobstore.ErrUploadErased)

	require.Zero(t, countDocs(t, mg, "blob_log", bson.D{{Key: fieldPseudonym, Value: k.Pseudonym}}),
		"an append across an erasure committed an entry")
	require.Zero(t, countDocs(t, mg, "blob_chunks", bson.D{{Key: fieldPseudonym, Value: k.Pseudonym}}),
		"an append across an erasure left the account's bytes behind")
}

func TestMongoErasureBetweenCountAndCommitUndoesTheCommit(t *testing.T) {
	mg := freshMongoStore(t)
	ctx := context.Background()
	k := blobstore.BlobKey{Pseudonym: alice + t.Name(), DeviceID: device, Generation: 1, Seq: 1}

	// The erasure lands after the append counted its chunks and before the log insert, so
	// the entry does commit. The count after the commit must catch it and undo the entry.
	mg.BeforeCommitForTest(func() {
		_, err := mg.DeleteAccount(ctx, k.Pseudonym)
		require.NoError(t, err)
	})
	_, _, err := mg.Append(ctx, k, "", bytes.NewReader([]byte("erased at the last moment")))
	require.ErrorIs(t, err, blobstore.ErrUploadErased)

	require.Zero(t, countDocs(t, mg, "blob_log", bson.D{{Key: fieldPseudonym, Value: k.Pseudonym}}),
		"an entry whose bytes the erasure took stayed committed")
	require.Zero(t, countDocs(t, mg, "blob_chunks", bson.D{{Key: fieldPseudonym, Value: k.Pseudonym}}))
}

func TestMongoUnknownCommitStateKeepsChunksForTheSweep(t *testing.T) {
	mg := freshMongoStore(t)
	ctx := context.Background()
	k := blobstore.BlobKey{Pseudonym: alice + t.Name(), DeviceID: device, Generation: 1, Seq: 1}

	// The commit write fails the way a network drop does, so the insert can still apply on
	// the server later. A discard now would strip the bytes from that entry.
	mg.FailCommitsForTest()
	_, _, err := mg.Append(ctx, k, "", bytes.NewReader([]byte("maybe committed")))
	require.ErrorIs(t, err, blobstore.ErrInjectedCommit)
	require.NotErrorIs(t, err, blobstore.ErrSeqConflict)

	pending := bson.D{
		{Key: fieldPseudonym, Value: k.Pseudonym},
		{Key: "pending_until", Value: bson.D{{Key: "$exists", Value: true}}},
	}
	require.Equal(t, int64(1), countDocs(t, mg, "blob_chunks", pending),
		"chunks of an upload in an unknown commit state were discarded")

	// The entry never landed, so once the window passes the sweep reclaims the chunks.
	_, err = mg.Database().Collection("blob_chunks").UpdateMany(ctx, pending,
		bson.D{{Key: "$set", Value: bson.D{{Key: "pending_until", Value: time.Now().Add(-time.Minute)}}}})
	require.NoError(t, err)
	deleted, err := mg.SweepAbandonedUploads(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, deleted)
	require.Zero(t, countDocs(t, mg, "blob_chunks", bson.D{{Key: fieldPseudonym, Value: k.Pseudonym}}))
}

func TestMongoDeletesCrossBatchBoundaries(t *testing.T) {
	mg := freshMongoStore(t)
	mg.SetDeleteBatchForTest(2)
	ctx := context.Background()
	p := alice + t.Name()

	// Five entries per generation with a round size of two: three rounds, the last partial.
	for gen := 1; gen <= 3; gen++ {
		for seq := 1; seq <= 5; seq++ {
			k := blobstore.BlobKey{Pseudonym: p, DeviceID: device, Generation: gen, Seq: seq}
			_, _, err := mg.Append(ctx, k, "", bytes.NewReader([]byte("blob")))
			require.NoError(t, err)
		}
	}

	n, err := mg.DeleteGeneration(ctx, p, device, 1)
	require.NoError(t, err)
	require.Equal(t, int64(5), n)
	require.Equal(t, int64(10), countDocs(t, mg, "blob_log", bson.D{{Key: fieldPseudonym, Value: p}}))
	require.Equal(t, int64(10), countDocs(t, mg, "blob_chunks", bson.D{{Key: fieldPseudonym, Value: p}}),
		"a pruned generation left chunks behind, or took another generation's")

	n, err = mg.DeleteAccount(ctx, p)
	require.NoError(t, err)
	require.Equal(t, int64(10), n)
	require.Zero(t, countDocs(t, mg, "blob_log", bson.D{{Key: fieldPseudonym, Value: p}}))
	require.Zero(t, countDocs(t, mg, "blob_chunks", bson.D{{Key: fieldPseudonym, Value: p}}))
}

func TestMongoPingFailsOnceClosed(t *testing.T) {
	uri := os.Getenv("TEST_MONGODB_URL")
	if uri == "" {
		t.Skip("TEST_MONGODB_URL not set; this test needs a real mongodb")
	}
	mg, err := blobstore.NewMongoStore(t.Context(), uri)
	require.NoError(t, err)
	require.NoError(t, mg.Close())

	// The health endpoint relies on Ping to report an unusable store.
	require.Error(t, mg.Ping(context.Background()))
}

func TestMongoBootFailsFastOnABadURI(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := blobstore.NewMongoStore(ctx, "mongodb://127.0.0.1:1/?serverSelectionTimeoutMS=500")
	require.Error(t, err)

	_, err = blobstore.NewMongoStore(ctx, "mongodb://user:secret@%zz/")
	require.Error(t, err)
	require.NotContains(t, err.Error(), "secret", "a parse error must not echo credentials")
}
