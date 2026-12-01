package blobstore

import (
	"context"
	"errors"
)

// ErrUploadErased exposes the erasure failure of an append to the external tests.
var ErrUploadErased = errUploadErased

// ErrInjectedCommit is what FailCommitsForTest makes the commit write return.
var ErrInjectedCommit = errors.New("injected commit failure")

// FailCommitsForTest makes every commit write fail without reaching the server, the way a
// network drop on the request does. The caller cannot tell it from a drop on the reply.
func (s *MongoStore) FailCommitsForTest() {
	s.insertLog = func(context.Context, mongoLogDoc) error { return ErrInjectedCommit }
}

// SetDeleteBatchForTest lowers the delete round size so a test can cross it.
func (s *MongoStore) SetDeleteBatchForTest(n int) { s.deleteBatch = n }

// BeforeCommitForTest runs hook immediately before each real commit write, after the
// append counted its chunks: the window the count after the commit exists to close.
func (s *MongoStore) BeforeCommitForTest(hook func()) {
	insert := s.insertLog
	s.insertLog = func(ctx context.Context, doc mongoLogDoc) error {
		hook()
		return insert(ctx, doc)
	}
}
