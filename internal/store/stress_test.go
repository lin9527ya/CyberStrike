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

// TestStoreWritePressure exercises the single-writer SQLite loop under mixed
// outbox/audit write pressure plus concurrent reads (M7 hardening).
func TestStoreWritePressure(t *testing.T) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "stress.db"))
	if err != nil {
		t.Fatal(err)
	}
	st := New(db)
	defer func() { _ = st.Close() }()
	if err := Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	const workers = 16
	const perWorker = 25
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	readErrCh := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-done:
				readErrCh <- nil
				return
			default:
				if _, err := st.ListOutbox(ctx, 0, 50); err != nil {
					readErrCh <- err
					return
				}
				time.Sleep(time.Millisecond)
			}
		}
	}()
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				id := fmt.Sprintf("w%d-i%d", w, i)
				err := st.Write(ctx, func(tx *sql.Tx) error {
					if _, err := AppendOutbox(ctx, tx, "stress.event", "stress", id, "trace-stress",
						[]byte(`{"ok":true}`), time.Now().UTC().UnixMilli()); err != nil {
						return err
					}
					return AppendAudit(ctx, tx, "trace-stress", "HUMAN", "stress", "stress.write", "stress", id,
						[]byte(`{"ok":true}`), time.Now().UTC().UnixMilli())
				})
				if err != nil {
					errCh <- err
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)
	close(done)
	if err := <-readErrCh; err != nil {
		t.Fatalf("concurrent read failed: %v", err)
	}
	for err := range errCh {
		t.Fatalf("write pressure failed: %v", err)
	}
	var outboxN, auditN int
	if err := st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM outbox`).Scan(&outboxN); err != nil {
		t.Fatal(err)
	}
	if err := st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_ledger`).Scan(&auditN); err != nil {
		t.Fatal(err)
	}
	want := workers * perWorker
	if outboxN != want || auditN != want {
		t.Fatalf("counts outbox=%d audit=%d want %d", outboxN, auditN, want)
	}
	var integrity string
	if err := st.DB().QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&integrity); err != nil || integrity != "ok" {
		t.Fatalf("sqlite integrity_check = %q err=%v", integrity, err)
	}
}
