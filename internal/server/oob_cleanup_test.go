package server

import (
	"context"
	"testing"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/oob"
)

func TestRunOOBCleanupRemovesExpiredOffers(t *testing.T) {
	hub := oob.NewHub()
	base := time.Date(2026, 12, 29, 15, 0, 0, 0, time.UTC)
	hub.Now = func() time.Time { return base }
	if _, err := hub.Offer("http://127.0.0.1:8080", 2, time.Minute); err != nil {
		t.Fatalf("offer: %v", err)
	}
	if n := len(hub.ActiveOffers()); n != 1 {
		t.Fatalf("active offers = %d, want 1", n)
	}
	// Advance the hub clock past expiry before starting the loop; the ticker
	// would otherwise need to run in real time for a minute.
	hub.Now = func() time.Time { return base.Add(2 * time.Minute) }

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go runOOBCleanup(ctx, hub, 5*time.Millisecond, done)

	deadline := time.Now().Add(2 * time.Second)
	for len(hub.ActiveOffers()) > 0 {
		if time.Now().After(deadline) {
			cancel()
			<-done
			t.Fatal("expired OOB offer was not cleaned up")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("cleanup loop did not stop after cancel")
	}
}
