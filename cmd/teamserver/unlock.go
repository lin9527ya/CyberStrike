package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type unlockRequest struct {
	// Passphrase is required when the data directory uses envelope encryption.
	Passphrase string `json:"passphrase,omitempty"`
	// Confirm must be "UNLOCK" for plaintext instances.
	Confirm string `json:"confirm,omitempty"`
}

// validateUnlockAddr restricts the local unlock listener to loopback addresses
// so passphrase submission is never exposed on a routable interface.
func validateUnlockAddr(addr string) error {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return fmt.Errorf("unlock address must be host:port: %w", err)
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("unlock address %q must be a loopback address (127.0.0.1, ::1 or localhost)", addr)
	}
	return nil
}

// serveUnlock opens a loopback-only HTTP listener with POST /unlock and GET
// /status. Each POST is passed to attempt; a non-nil error is returned as 401
// so the operator can retry a wrong passphrase without leaving the locked
// process. On success (attempt returns nil) the listener shuts down and
// serveUnlock returns nil. ctx cancellation returns ctx.Err().
func serveUnlock(ctx context.Context, addr string, logger *slog.Logger, attempt func(unlockRequest) error) error {
	if err := validateUnlockAddr(addr); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("unlock listen: %w", err)
	}
	var (
		mu       sync.Mutex
		finished bool
	)
	done := make(chan struct{})
	var doneOnce sync.Once
	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"locked":true}`))
	})
	mux.HandleFunc("/unlock", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		mu.Lock()
		already := finished
		mu.Unlock()
		if already {
			http.Error(w, "already unlocked", http.StatusConflict)
			return
		}
		body, rerr := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		if rerr != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"request body too large"}`))
			return
		}
		var req unlockRequest
		dec := json.NewDecoder(strings.NewReader(string(body)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid JSON request"}`))
			return
		}
		if strings.TrimSpace(req.Passphrase) == "" && req.Confirm != "UNLOCK" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"provide passphrase or confirm=UNLOCK"}`))
			return
		}
		if aerr := attempt(req); aerr != nil {
			if logger != nil {
				logger.Warn("in-process unlock attempt failed", "err", aerr)
			}
			time.Sleep(100 * time.Millisecond)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": aerr.Error()})
			return
		}
		mu.Lock()
		finished = true
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"unlocked":true}`))
		doneOnce.Do(func() { close(done) })
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ln) }()
	if logger != nil {
		logger.Warn("teamserver locked in-process; waiting for local unlock", "unlock_addr", ln.Addr().String())
	}
	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(shutCtx)
		cancel()
		<-serveErr
		return ctx.Err()
	case err := <-serveErr:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-done:
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(shutCtx)
		cancel()
		return nil
	}
}
