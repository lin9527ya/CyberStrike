package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
)

// ErrClosed is returned by Write after the store has been closed.
var ErrClosed = errors.New("store: closed")

type writeRequest struct {
	ctx  context.Context
	fn   func(*sql.Tx) error
	done chan error
}

// Store serialises every write through one goroutine and one database
// transaction at a time. Reads may use DB directly.
type Store struct {
	db       *sql.DB
	requests chan writeRequest
	closed   chan struct{}
	wg       sync.WaitGroup
	once     sync.Once
}

// New starts the single write loop on top of an opened database.
func New(db *sql.DB) *Store {
	s := &Store{
		db:       db,
		requests: make(chan writeRequest, 256),
		closed:   make(chan struct{}),
	}
	s.wg.Add(1)
	go s.writeLoop()
	return s
}

// DB exposes the read side. Callers must not write through it.
func (s *Store) DB() *sql.DB { return s.db }

// Write runs fn inside one serialised transaction.
func (s *Store) Write(ctx context.Context, fn func(*sql.Tx) error) error {
	if fn == nil {
		return errors.New("store: nil write function")
	}
	req := writeRequest{ctx: ctx, fn: fn, done: make(chan error, 1)}
	select {
	case s.requests <- req:
	case <-ctx.Done():
		return ctx.Err()
	case <-s.closed:
		return ErrClosed
	}
	select {
	case err := <-req.done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close drains queued writes and closes the database.
func (s *Store) Close() error {
	var err error
	s.once.Do(func() {
		close(s.requests)
		s.wg.Wait()
		close(s.closed)
		err = s.db.Close()
	})
	return err
}

func (s *Store) writeLoop() {
	defer s.wg.Done()
	for req := range s.requests {
		if err := req.ctx.Err(); err != nil {
			req.done <- err
			continue
		}
		tx, err := s.db.BeginTx(req.ctx, nil)
		if err == nil {
			if fnErr := req.fn(tx); fnErr != nil {
				_ = tx.Rollback()
				err = fnErr
			} else if commitErr := tx.Commit(); commitErr != nil {
				err = fmt.Errorf("store: commit: %w", commitErr)
			}
		}
		req.done <- err
	}
}
