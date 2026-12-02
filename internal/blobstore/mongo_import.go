package blobstore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

// ImportOutcome is what Import did with one blob, or with apply false would do.
type ImportOutcome int

// The outcomes of an import.
const (
	// ImportInserted: the blob was absent and was (or would be) copied in.
	ImportInserted ImportOutcome = iota + 1
	// ImportSame: a blob with the same key, sha256 and size is already stored.
	ImportSame
	// ImportConflict: a different blob holds the key. It is kept untouched.
	ImportConflict
)

func (o ImportOutcome) String() string {
	switch o {
	case ImportInserted:
		return "insert"
	case ImportSame:
		return "same"
	case ImportConflict:
		return "conflict"
	default:
		return fmt.Sprintf("ImportOutcome(%d)", int(o))
	}
}

// ErrImportMismatch reports a source blob whose chunks do not add up to the size and
// sha256 its log entry promises. Nothing of it is committed.
var ErrImportMismatch = errors.New("source chunks do not match the log entry")

// ImportedBlob is one committed blob as another store holds it: its log entry, kept
// exactly, including the time it was first stored.
type ImportedBlob struct {
	Key        BlobKey
	Sha256     string
	PrevSha256 string
	Size       int64
	CreatedAt  time.Time
}

// ChunkSource streams a blob's bytes to yield, in order, one chunk at a time. Import
// calls it at most once per blob.
type ChunkSource func(yield func(chunk []byte) error) error

// Import copies one blob from another store, for moving a deployment from Postgres to
// MongoDB. It writes the way Append does: the chunks under a fresh upload id and marked
// pending, then the one log document that commits them, then the mark cleared. The log
// document keeps the source's sequence, hashes, size and created_at. An Append on the
// same key at the same time is serialized by the log's unique key, as two appends are.
//
// It never overwrites. If the key is already stored it reports ImportSame or
// ImportConflict without reading the source. Otherwise it streams the source, and fails
// with ErrImportMismatch, committing nothing, unless the bytes match b.Size and b.Sha256.
// With apply false it does the same checks, reading every chunk, and writes nothing.
func (s *MongoStore) Import(ctx context.Context, b ImportedBlob, chunks ChunkSource, apply bool) (ImportOutcome, error) {
	if out, found, err := s.compareStored(ctx, b); err != nil || found {
		return out, err
	}

	uploadID := ""
	if apply {
		var err error
		if uploadID, err = newUploadID(); err != nil {
			return 0, err
		}
	}
	pendingUntil := s.now().Add(PendingUploadWindow)
	hasher := sha256.New()
	var size int64
	idx := 0
	err := chunks(func(chunk []byte) error {
		hasher.Write(chunk)
		size += int64(len(chunk))
		if apply {
			if _, err := s.chunks.InsertOne(ctx, mongoChunkDoc{
				UploadID: uploadID, Pseudonym: b.Key.Pseudonym, DeviceID: b.Key.DeviceID,
				Generation: b.Key.Generation, Seq: b.Key.Seq, Idx: idx, Data: chunk,
				PendingUntil: &pendingUntil,
			}); err != nil {
				return fmt.Errorf("insert chunk %d: %w", idx, err)
			}
		}
		idx++
		return nil
	})
	if err == nil && (size != b.Size || hex.EncodeToString(hasher.Sum(nil)) != b.Sha256) {
		err = fmt.Errorf("%w: %d bytes in %d chunks, entry says %d bytes", ErrImportMismatch, size, idx, b.Size)
	}
	if err != nil {
		if apply {
			s.discardUpload(ctx, uploadID)
		}
		return 0, err
	}
	if !apply {
		return ImportInserted, nil
	}

	commitCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), commitTimeout)
	defer cancel()
	present, err := s.chunks.CountDocuments(commitCtx, bson.D{{Key: fieldUploadID, Value: uploadID}})
	if err != nil {
		s.discardUpload(ctx, uploadID)
		return 0, fmt.Errorf("count chunks: %w", err)
	}
	if present != int64(idx) {
		s.discardUpload(ctx, uploadID)
		return 0, errUploadErased
	}
	_, err = s.logs.InsertOne(commitCtx, mongoLogDoc{
		Pseudonym: b.Key.Pseudonym, DeviceID: b.Key.DeviceID, Generation: b.Key.Generation, Seq: b.Key.Seq,
		Sha256: b.Sha256, PrevSha256: b.PrevSha256, Size: b.Size, CreatedAt: b.CreatedAt.UTC(), UploadID: uploadID,
	})
	if mongo.IsDuplicateKeyError(err) {
		// Stored since the check: by an append or an earlier run. Ours never committed,
		// so its chunks are ours alone to drop.
		s.discardUpload(ctx, uploadID)
		out, found, cerr := s.compareStored(commitCtx, b)
		if cerr != nil {
			return 0, cerr
		}
		if !found {
			return 0, fmt.Errorf("insert log: duplicate key, then no entry: %w", err)
		}
		return out, nil
	}
	if err != nil {
		// The insert may still have applied (a reply lost on the network), so the chunks
		// stay: a committed entry keeps them, and the sweep reclaims them otherwise.
		return 0, fmt.Errorf("insert log: %w", err)
	}
	if _, err = s.chunks.UpdateMany(commitCtx,
		bson.D{{Key: fieldUploadID, Value: uploadID}},
		bson.D{{Key: "$unset", Value: bson.D{{Key: "pending_until", Value: ""}}}},
	); err != nil {
		// Committed; the sweep clears a leftover mark on a committed upload.
		return ImportInserted, fmt.Errorf("committed, but clearing the pending mark failed: %w", err)
	}
	return ImportInserted, nil
}

// compareStored looks up b's key. found is false when nothing is stored there.
func (s *MongoStore) compareStored(ctx context.Context, b ImportedBlob) (out ImportOutcome, found bool, err error) {
	var doc mongoLogDoc
	err = s.logs.FindOne(ctx, keyFilter(b.Key)).Decode(&doc)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	if doc.Sha256 == b.Sha256 && doc.Size == b.Size {
		return ImportSame, true, nil
	}
	return ImportConflict, true, nil
}
