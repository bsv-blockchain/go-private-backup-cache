package nonce

import (
	"context"
	"fmt"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

const mongoNonceCollection = "auth_nonces"

// MongoStore enforces single-use across every replica: the nonce is the document _id, so
// the insert is a serialization point and two replicas seeing the same nonce cannot both
// win.
type MongoStore struct {
	coll *mongo.Collection
	now  func() time.Time
}

// NewMongoStore creates the expiry index on a database already opened by the blobstore.
//
// A TTL index replaces the Postgres store's sampled sweep: the server reclaims expired
// records itself. Its monitor runs about once a minute, so Consume does not rely on it to
// forget an expired record — see Consume.
func NewMongoStore(ctx context.Context, db *mongo.Database) (*MongoStore, error) {
	coll := db.Collection(mongoNonceCollection)
	if _, err := coll.Indexes().CreateOne(ctx, mongo.IndexModel{
		Keys:    bson.D{{Key: "expires_at", Value: 1}},
		Options: options.Index().SetName("auth_nonces_expiry").SetExpireAfterSeconds(0),
	}); err != nil {
		return nil, fmt.Errorf("nonce index: %w", err)
	}
	return &MongoStore{coll: coll, now: time.Now}, nil
}

// Consume implements Store.
//
// A duplicate key is a replay unless the record it collides with has already expired and
// merely awaits the TTL monitor. That record no longer protects anything — the proof it
// belonged to is refused on expiry alone — so it is taken over with a conditional update.
// The condition is the serialization point: once one caller has moved expires_at forward,
// no other caller's update matches.
func (s *MongoStore) Consume(ctx context.Context, nonce string, expiresAt time.Time) (bool, error) {
	_, err := s.coll.InsertOne(ctx, bson.D{{Key: "_id", Value: nonce}, {Key: "expires_at", Value: expiresAt}})
	if err == nil {
		return true, nil
	}
	if !mongo.IsDuplicateKeyError(err) {
		return false, fmt.Errorf("consume nonce: %w", err)
	}

	res, err := s.coll.UpdateOne(ctx,
		bson.D{{Key: "_id", Value: nonce}, {Key: "expires_at", Value: bson.D{{Key: "$lt", Value: s.now()}}}},
		bson.D{{Key: "$set", Value: bson.D{{Key: "expires_at", Value: expiresAt}}}},
	)
	if err != nil {
		return false, fmt.Errorf("consume nonce: %w", err)
	}
	return res.ModifiedCount == 1, nil
}
