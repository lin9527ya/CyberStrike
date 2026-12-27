package store

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestOutboxRoundTripAndConcurrentWrites(t *testing.T) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "teamserver.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	st := New(db)
	defer func() { _ = st.Close() }()
	if err := Migrate(ctx, db); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	const workers = 25
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs <- st.Write(ctx, func(tx *sql.Tx) error {
				_, err := AppendOutbox(ctx, tx, "test.event", "test", fmt.Sprintf("agg-%d", i), "trace-1",
					[]byte(`{"ok":true}`), time.Now().UTC().UnixMilli())
				return err
			})
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("write: %v", err)
		}
	}

	rows, err := st.ListUnpublishedOutbox(ctx, 100)
	if err != nil {
		t.Fatalf("list unpublished: %v", err)
	}
	if len(rows) != workers {
		t.Fatalf("unpublished = %d, want %d", len(rows), workers)
	}
	seen := make(map[int64]bool, len(rows))
	for _, r := range rows {
		if seen[r.Seq] {
			t.Fatalf("duplicate outbox seq %d", r.Seq)
		}
		seen[r.Seq] = true
		if r.Topic != "test.event" || r.AggregateType != "test" || string(r.Payload) != `{"ok":true}` {
			t.Fatalf("unexpected row: %+v", r)
		}
	}
	if err := st.MarkOutboxPublished(ctx, rows[0].Seq, time.Now().UTC().UnixMilli()); err != nil {
		t.Fatalf("mark published: %v", err)
	}
	rows, err = st.ListUnpublishedOutbox(ctx, 100)
	if err != nil {
		t.Fatalf("list unpublished after mark: %v", err)
	}
	if len(rows) != workers-1 {
		t.Fatalf("unpublished after mark = %d, want %d", len(rows), workers-1)
	}
	all, err := st.ListOutbox(ctx, 0, 100)
	if err != nil {
		t.Fatalf("list all: %v", err)
	}
	if len(all) != workers {
		t.Fatalf("all events = %d, want %d", len(all), workers)
	}
}
