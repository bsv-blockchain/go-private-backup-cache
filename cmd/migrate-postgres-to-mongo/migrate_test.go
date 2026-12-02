package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"io"
	"log/slog"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/lib/pq"
	"github.com/stretchr/testify/require"

	"github.com/bsv-blockchain/go-private-backup-cache/internal/blobstore"
)

// testStores returns a Postgres store on a throwaway database, its *sql.DB, and a MongoDB
// store on a throwaway database. The migration reads whole tables, so neither side can
// share a database with other tests. Skips unless TEST_DATABASE_URL and TEST_MONGODB_URL
// are both set.
func testStores(t *testing.T) (*blobstore.PostgresStore, *sql.DB, *blobstore.MongoStore) {
	t.Helper()
	pgDSN, mongoURL := os.Getenv("TEST_DATABASE_URL"), os.Getenv("TEST_MONGODB_URL")
	if pgDSN == "" || mongoURL == "" {
		t.Skip("TEST_DATABASE_URL and TEST_MONGODB_URL are both needed")
	}
	name := "migrate_" + randomHex(t, 6)

	admin, err := sql.Open("postgres", pgDSN)
	require.NoError(t, err)
	_, err = admin.ExecContext(t.Context(), "CREATE DATABASE "+pq.QuoteIdentifier(name))
	require.NoError(t, err)
	t.Cleanup(func() {
		// context.Background, not t.Context: the test context is canceled before cleanup runs.
		_, dropErr := admin.ExecContext(context.Background(), "DROP DATABASE "+pq.QuoteIdentifier(name)+" WITH (FORCE)")
		require.NoError(t, dropErr)
		require.NoError(t, admin.Close())
	})
	u, err := url.Parse(pgDSN)
	require.NoError(t, err)
	u.Path = "/" + name
	pg, err := blobstore.NewPostgresStore(t.Context(), u.String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = pg.Close() })

	mu, err := url.Parse(mongoURL)
	require.NoError(t, err)
	mu.Path = "/" + name
	mg, err := blobstore.NewMongoStore(t.Context(), mu.String())
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, mg.Database().Drop(context.Background()))
		require.NoError(t, mg.Close())
	})
	return pg, pg.DB(), mg
}

func randomHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return hex.EncodeToString(b)
}

func randomBody(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return b
}

type seeded struct {
	key  blobstore.BlobKey
	body []byte
}

// seed appends a chain of blobs through the Postgres store: two accounts, two devices, a
// multi-chunk blob that ends mid-chunk, a one-byte blob, and prev links.
func seed(t *testing.T, pg *blobstore.PostgresStore) []seeded {
	t.Helper()
	ctx := context.Background()
	alice, bob := "02"+randomHex(t, 32), "03"+randomHex(t, 32)
	blobs := []seeded{
		{blobstore.BlobKey{Pseudonym: alice, DeviceID: "phone", Generation: 1, Seq: 1}, randomBody(t, 2*blobstore.ChunkBytes+12345)},
		{blobstore.BlobKey{Pseudonym: alice, DeviceID: "phone", Generation: 1, Seq: 2}, randomBody(t, 1)},
		{blobstore.BlobKey{Pseudonym: alice, DeviceID: "laptop", Generation: 3, Seq: 1}, randomBody(t, blobstore.ChunkBytes)},
		{blobstore.BlobKey{Pseudonym: bob, DeviceID: "phone", Generation: 1, Seq: 1}, randomBody(t, 4096)},
	}
	prev := map[string]string{}
	for _, b := range blobs {
		chain := b.key.Pseudonym + b.key.DeviceID
		sha, _, err := pg.Append(ctx, b.key, prev[chain], bytes.NewReader(b.body))
		require.NoError(t, err)
		prev[chain] = sha
	}
	return blobs
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func readAll(t *testing.T, mg *blobstore.MongoStore, k blobstore.BlobKey) []byte {
	t.Helper()
	rc, _, err := mg.Get(context.Background(), k)
	require.NoError(t, err)
	defer func() { _ = rc.Close() }()
	b, err := io.ReadAll(rc)
	require.NoError(t, err)
	return b
}

// A dry run checks every blob and writes nothing; an apply copies every blob byte for
// byte with its log entry kept, and verifies it; a rerun copies nothing.
func TestMigrate_CopiesEveryBlobExactly(t *testing.T) {
	pg, src, mg := testStores(t)
	ctx := context.Background()
	blobs := seed(t, pg)

	dry, err := migrate(ctx, src, mg, false, true, quiet())
	require.NoError(t, err)
	require.Equal(t, len(blobs), dry.Inserted)
	n, err := mg.Database().Collection("blob_chunks").CountDocuments(ctx, map[string]any{})
	require.NoError(t, err)
	require.Zero(t, n, "a dry run wrote chunks")

	applied, err := migrate(ctx, src, mg, true, true, quiet())
	require.NoError(t, err)
	require.Equal(t, len(blobs), applied.Inserted)
	require.Equal(t, len(blobs), applied.Verified)
	require.Zero(t, applied.VerifyFailed)

	for _, b := range blobs {
		require.True(t, bytes.Equal(b.body, readAll(t, mg, b.key)), "bytes of %s", keyString(b.key))
		want, werr := pg.Index(ctx, b.key.Pseudonym, b.key.DeviceID, b.key.Generation, b.key.Seq, 1)
		require.NoError(t, werr)
		got, gerr := mg.Index(ctx, b.key.Pseudonym, b.key.DeviceID, b.key.Generation, b.key.Seq, 1)
		require.NoError(t, gerr)
		require.Len(t, got, 1)
		require.Equal(t, want[0].Seq, got[0].Seq)
		require.Equal(t, want[0].Sha256, got[0].Sha256)
		require.Equal(t, want[0].PrevSha256, got[0].PrevSha256)
		require.Equal(t, want[0].Size, got[0].Size)
		require.True(t, want[0].CreatedAt.Truncate(time.Millisecond).Equal(got[0].CreatedAt),
			"created_at %v, want the source's %v", got[0].CreatedAt, want[0].CreatedAt)
	}

	// No chunk is left marked pending, so the sweep has nothing to reclaim.
	pending, err := mg.Database().Collection("blob_chunks").CountDocuments(ctx, map[string]any{"pending_until": map[string]any{"$exists": true}})
	require.NoError(t, err)
	require.Zero(t, pending)

	again, err := migrate(ctx, src, mg, true, true, quiet())
	require.NoError(t, err)
	require.Zero(t, again.Inserted)
	require.Equal(t, len(blobs), again.Same)
}

// A key already stored with other bytes is reported and kept, and the rest still moves.
func TestMigrate_KeepsAConflictingTarget(t *testing.T) {
	pg, src, mg := testStores(t)
	ctx := context.Background()
	blobs := seed(t, pg)

	other := randomBody(t, 77)
	_, _, err := mg.Append(ctx, blobs[0].key, "", bytes.NewReader(other))
	require.NoError(t, err)

	r, err := migrate(ctx, src, mg, true, true, quiet())
	require.NoError(t, err)
	require.Equal(t, 1, r.Conflict)
	require.Equal(t, len(blobs)-1, r.Inserted)
	require.True(t, bytes.Equal(other, readAll(t, mg, blobs[0].key)), "the target's blob was replaced")
}

// A source blob whose chunks do not match its log entry stops the run, and nothing of it
// is committed.
func TestMigrate_RefusesACorruptSource(t *testing.T) {
	pg, src, mg := testStores(t)
	ctx := context.Background()
	blobs := seed(t, pg)

	_, err := src.ExecContext(ctx, `UPDATE blob_chunks SET chunk = $1
		WHERE pseudonym = $2 AND device_id = $3 AND generation = $4 AND seq = $5 AND idx = 1`,
		randomBody(t, blobstore.ChunkBytes), blobs[0].key.Pseudonym, blobs[0].key.DeviceID, blobs[0].key.Generation, blobs[0].key.Seq)
	require.NoError(t, err)

	_, err = migrate(ctx, src, mg, true, true, quiet())
	require.ErrorIs(t, err, blobstore.ErrImportMismatch)
	_, _, err = mg.Get(ctx, blobs[0].key)
	require.ErrorIs(t, err, blobstore.ErrNotFound)
	// Blobs before it in key order did move; none of the refused blob's chunks may remain.
	k := blobs[0].key
	n, err := mg.Database().Collection("blob_chunks").CountDocuments(ctx, map[string]any{
		"pseudonym": k.Pseudonym, "device_id": k.DeviceID, "generation": k.Generation, "seq": k.Seq,
	})
	require.NoError(t, err)
	require.Zero(t, n, "chunks of the refused blob were left behind")
}

func TestKeyStringHidesThePseudonym(t *testing.T) {
	p := "02" + hex.EncodeToString(sha256.New().Sum(nil))
	s := keyString(blobstore.BlobKey{Pseudonym: p, DeviceID: "d", Generation: 2, Seq: 3})
	require.NotContains(t, s, p)
	require.Equal(t, p[:8]+"…/d/g2/s3", s)
}
