package nonce_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/bsv-blockchain/go-private-backup-cache/internal/nonce"
)

// mongoNonceStore gates a test on a real MongoDB. Each test gets a throwaway database, so
// the index assertions see only what NewMongoStore created; the database is handed back
// for tests that inspect it directly.
func mongoNonceStore(t *testing.T) (*nonce.MongoStore, *mongo.Database) {
	t.Helper()
	uri := os.Getenv("TEST_MONGODB_URL")
	if uri == "" {
		t.Skip("TEST_MONGODB_URL not set; this test needs a real mongodb")
	}
	client, err := mongo.Connect(options.Client().ApplyURI(uri))
	require.NoError(t, err)

	nameBytes := make([]byte, 6)
	_, err = rand.Read(nameBytes)
	require.NoError(t, err)
	db := client.Database("nonce_" + hex.EncodeToString(nameBytes))
	t.Cleanup(func() {
		// context.Background, not t.Context: the test context is canceled before cleanup runs.
		require.NoError(t, db.Drop(context.Background()))
		require.NoError(t, client.Disconnect(context.Background()))
	})

	s, err := nonce.NewMongoStore(t.Context(), db)
	require.NoError(t, err)
	return s, db
}

func TestMongoConsumeIsSingleUse(t *testing.T) {
	s, _ := mongoNonceStore(t)
	ctx := context.Background()
	exp := time.Now().Add(2 * time.Minute)
	n1, n2 := freshNonce(t), freshNonce(t)

	ok, err := s.Consume(ctx, n1, exp)
	require.NoError(t, err)
	require.True(t, ok, "first use must win")

	// A replay must come back false-without-error: it is a routine 401 for one caller, not
	// a store failure.
	ok, err = s.Consume(ctx, n1, exp)
	require.NoError(t, err)
	require.False(t, ok, "replay accepted")

	ok, err = s.Consume(ctx, n2, exp)
	require.NoError(t, err)
	require.True(t, ok, "distinct nonce refused")
}

func TestMongoConsumeIsSingleUseUnderConcurrency(t *testing.T) {
	s, _ := mongoNonceStore(t)
	exp := time.Now().Add(2 * time.Minute)
	contested := freshNonce(t)

	const racers = 32
	start := make(chan struct{})
	oks := make([]bool, racers)
	errs := make([]error, racers)
	var wg sync.WaitGroup
	for i := range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			oks[i], errs[i] = s.Consume(context.Background(), contested, exp)
		}()
	}
	close(start)
	wg.Wait()

	won := 0
	for i := range racers {
		require.NoError(t, errs[i], "racer %d", i)
		if oks[i] {
			won++
		}
	}
	require.Equal(t, 1, won, "exactly one racer must win")
}

func TestMongoExpiredRecordDoesNotBlockTheNonce(t *testing.T) {
	s, _ := mongoNonceStore(t)
	ctx := context.Background()
	n := freshNonce(t)

	// Record the nonce with an expiry already in the past. The TTL monitor would remove it
	// within about a minute, but no assertion can wait on that without flaking, and Consume
	// must not need it to: the proof the record belonged to is refused on expiry alone.
	ok, err := s.Consume(ctx, n, time.Now().Add(-time.Minute))
	require.NoError(t, err)
	require.True(t, ok)

	ok, err = s.Consume(ctx, n, time.Now().Add(time.Minute))
	require.NoError(t, err)
	require.True(t, ok, "expired record still blocks the nonce")

	// Taking over the expired record made it live again: it is now single-use as normal.
	ok, err = s.Consume(ctx, n, time.Now().Add(time.Minute))
	require.NoError(t, err)
	require.False(t, ok, "replay of the renewed nonce accepted")
}

func TestMongoExpiredRecordTakeoverHasExactlyOneWinner(t *testing.T) {
	s, _ := mongoNonceStore(t)
	ctx := context.Background()
	n := freshNonce(t)
	ok, err := s.Consume(ctx, n, time.Now().Add(-time.Minute))
	require.NoError(t, err)
	require.True(t, ok)

	// Every racer hits the duplicate key and then races for the conditional update. Only
	// one may win, or an expired record becomes a doorway for a replay.
	const racers = 32
	exp := time.Now().Add(2 * time.Minute)
	start := make(chan struct{})
	oks := make([]bool, racers)
	errs := make([]error, racers)
	var wg sync.WaitGroup
	for i := range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			oks[i], errs[i] = s.Consume(context.Background(), n, exp)
		}()
	}
	close(start)
	wg.Wait()

	won := 0
	for i := range racers {
		require.NoError(t, errs[i], "racer %d", i)
		if oks[i] {
			won++
		}
	}
	require.Equal(t, 1, won, "exactly one racer must take over the expired record")
}

func TestMongoNonceStoreCreatesATTLIndex(t *testing.T) {
	_, db := mongoNonceStore(t)

	// The TTL index is what keeps the collection bounded to one validity window; without
	// it every nonce ever consumed is kept forever.
	cur, err := db.Collection("auth_nonces").Indexes().List(context.Background())
	require.NoError(t, err)
	var indexes []bson.M
	require.NoError(t, cur.All(context.Background(), &indexes))

	found := false
	for _, ix := range indexes {
		if ix["name"] != "auth_nonces_expiry" {
			continue
		}
		found = true
		require.EqualValues(t, 0, ix["expireAfterSeconds"], "records must expire at expires_at itself")
	}
	require.True(t, found, "auth_nonces_expiry TTL index missing")
}

func TestMongoNonceStoreBootIsIdempotent(t *testing.T) {
	_, db := mongoNonceStore(t)

	// A second replica booting against the same database must not fail on the existing
	// index.
	_, err := nonce.NewMongoStore(t.Context(), db)
	require.NoError(t, err)
}

func TestMongoConsumeReportsAStoreFailureAsAnError(t *testing.T) {
	uri := os.Getenv("TEST_MONGODB_URL")
	if uri == "" {
		t.Skip("TEST_MONGODB_URL not set; this test needs a real mongodb")
	}
	client, err := mongo.Connect(options.Client().ApplyURI(uri))
	require.NoError(t, err)
	db := client.Database("nonce_failure_" + hex.EncodeToString([]byte(freshNonce(t)))[:12])
	s, err := nonce.NewMongoStore(t.Context(), db)
	require.NoError(t, err)

	// Dropping the collection would not do as the fault: MongoDB recreates it on the next
	// insert and the test would pass vacuously. A disconnected client is a real outage.
	require.NoError(t, db.Drop(context.Background()))
	require.NoError(t, client.Disconnect(context.Background()))

	// A broken store must surface as an error, never as ok=false: false means "replay,
	// refuse the proof", and an outage misread as a replay would silently lock every
	// caller out while reporting nothing wrong.
	ok, err := s.Consume(context.Background(), freshNonce(t), time.Now().Add(time.Minute))
	require.Error(t, err)
	require.False(t, ok)
}
