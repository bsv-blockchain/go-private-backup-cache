package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/bsv-blockchain/go-private-backup-cache/internal/blobstore"
)

// errVerify reports a copied blob that did not read back as its log entry says.
var errVerify = errors.New("read back differs")

// report is the outcome of one run.
type report struct {
	Inserted, Same, Conflict int
	Bytes                    int64 // bytes of the inserted blobs
	Verified, VerifyFailed   int
	Conflicts, Failures      []string
}

// importer is the target: *blobstore.MongoStore.
type importer interface {
	Import(ctx context.Context, b blobstore.ImportedBlob, chunks blobstore.ChunkSource, apply bool) (blobstore.ImportOutcome, error)
	Get(ctx context.Context, k blobstore.BlobKey) (io.ReadCloser, int64, error)
}

// keyString names a blob in the report by its position, never by its pseudonym in full:
// the pseudonym identifies an account.
func keyString(k blobstore.BlobKey) string {
	p := k.Pseudonym
	if len(p) > 8 {
		p = p[:8] + "…"
	}
	return fmt.Sprintf("%s/%s/g%d/s%d", p, k.DeviceID, k.Generation, k.Seq)
}

// migrate copies every committed blob from src, a database in the Postgres store's
// schema, into dst. The source is read in one read-only repeatable-read transaction, so
// the run sees one snapshot. With apply false nothing is written, but every source chunk
// is still read and checked against its log entry. With apply and verify, every blob the
// run inserted is read back from dst and its sha256 checked.
func migrate(ctx context.Context, src *sql.DB, dst importer, apply, verify bool, log *slog.Logger) (report, error) {
	var r report
	tx, err := src.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return r, fmt.Errorf("begin source transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // read only: nothing to commit

	entries, err := readLog(ctx, tx)
	if err != nil {
		return r, fmt.Errorf("read blob_log: %w", err)
	}
	log.Info("source read", "blobs", len(entries))

	var inserted []blobstore.ImportedBlob
	start := time.Now()
	for i, e := range entries {
		out, ierr := dst.Import(ctx, e, chunksOf(ctx, tx, e.Key), apply)
		if ierr != nil {
			return r, fmt.Errorf("blob %s: %w", keyString(e.Key), ierr)
		}
		switch out {
		case blobstore.ImportInserted:
			r.Inserted++
			r.Bytes += e.Size
			inserted = append(inserted, e)
		case blobstore.ImportSame:
			r.Same++
		case blobstore.ImportConflict:
			r.Conflict++
			r.Conflicts = append(r.Conflicts, keyString(e.Key))
		}
		if (i+1)%500 == 0 {
			log.Info("progress", "done", i+1, "of", len(entries), "bytes", r.Bytes, "elapsed", time.Since(start).Round(time.Second))
		}
	}

	if apply && verify {
		for _, e := range inserted {
			if verr := verifyBlob(ctx, dst, e); verr != nil {
				r.VerifyFailed++
				r.Failures = append(r.Failures, fmt.Sprintf("%s: %v", keyString(e.Key), verr))
				continue
			}
			r.Verified++
		}
	}
	return r, nil
}

// readLog reads every committed blob's log entry, in key order.
func readLog(ctx context.Context, tx *sql.Tx) ([]blobstore.ImportedBlob, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT pseudonym, device_id, generation, seq, sha256, prev_sha256, size, created_at
		FROM blob_log ORDER BY pseudonym, device_id, generation, seq`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []blobstore.ImportedBlob
	for rows.Next() {
		var b blobstore.ImportedBlob
		var prev sql.NullString
		if err := rows.Scan(&b.Key.Pseudonym, &b.Key.DeviceID, &b.Key.Generation, &b.Key.Seq,
			&b.Sha256, &prev, &b.Size, &b.CreatedAt); err != nil {
			return nil, err
		}
		b.PrevSha256 = prev.String // NULL is the first blob of a chain, stored as ""
		out = append(out, b)
	}
	return out, rows.Err()
}

// chunksOf streams one blob's chunks from the source in idx order, one row at a time.
func chunksOf(ctx context.Context, tx *sql.Tx, k blobstore.BlobKey) blobstore.ChunkSource {
	return func(yield func([]byte) error) error {
		rows, err := tx.QueryContext(ctx, `
			SELECT chunk FROM blob_chunks
			WHERE pseudonym = $1 AND device_id = $2 AND generation = $3 AND seq = $4
			ORDER BY idx`, k.Pseudonym, k.DeviceID, k.Generation, k.Seq)
		if err != nil {
			return fmt.Errorf("read chunks: %w", err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var chunk []byte
			if err := rows.Scan(&chunk); err != nil {
				return fmt.Errorf("read chunk: %w", err)
			}
			if err := yield(chunk); err != nil {
				return err
			}
		}
		return rows.Err()
	}
}

// verifyBlob reads e back from dst through the store's own read path and checks its
// size and sha256.
func verifyBlob(ctx context.Context, dst importer, e blobstore.ImportedBlob) error {
	rc, size, err := dst.Get(ctx, e.Key)
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, rc)
	if err != nil {
		return err
	}
	if size != e.Size || n != e.Size {
		return fmt.Errorf("%w: size %d (read %d), want %d", errVerify, size, n, e.Size)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != e.Sha256 {
		return fmt.Errorf("%w: sha256 %s, want %s", errVerify, got[:12], e.Sha256[:12])
	}
	return nil
}
