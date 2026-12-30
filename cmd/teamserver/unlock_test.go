package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestValidateUnlockAddr(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:7448", "localhost:7448", "[::1]:7448"} {
		if err := validateUnlockAddr(addr); err != nil {
			t.Errorf("loopback addr %q rejected: %v", addr, err)
		}
	}
	for _, addr := range []string{"", "7448", "0.0.0.0:7448", "192.168.1.5:7448", ":7448", "example.com:7448"} {
		if err := validateUnlockAddr(addr); err == nil {
			t.Errorf("non-loopback/malformed addr %q accepted", addr)
		}
	}
}

func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestServeUnlockRetriesAndSucceeds(t *testing.T) {
	addr := freeLoopbackAddr(t)
	var attempts atomic.Int32
	handlerDone := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		handlerDone <- serveUnlock(ctx, addr, logger, func(req unlockRequest) error {
			n := attempts.Add(1)
			if n == 1 {
				return errFakeUnlock("wrong passphrase")
			}
			if req.Passphrase != "correct horse" {
				return errFakeUnlock("unexpected passphrase")
			}
			return nil
		})
	}()
	base := "http://" + addr
	// Wait for the listener to accept connections.
	var statusResp *http.Response
	var err error
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		statusResp, err = http.Get(base + "/status")
		if err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("unlock listener not ready: %v", err)
	}
	_ = statusResp.Body.Close()

	post := func(body string) (int, string) {
		t.Helper()
		resp, err := http.Post(base+"/unlock", "application/json", bytes.NewBufferString(body))
		if err != nil {
			t.Fatalf("POST /unlock: %v", err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(raw)
	}
	if code, _ := post(`{"passphrase":"wrong"}`); code != http.StatusUnauthorized {
		t.Fatalf("wrong passphrase status=%d, want 401", code)
	}
	if code, _ := post(`{"confirm":"NOPE"}`); code != http.StatusBadRequest {
		t.Fatalf("missing passphrase/confirm status=%d, want 400", code)
	}
	if code, body := post(`{"passphrase":"correct horse"}`); code != http.StatusOK || !strings.Contains(body, `"unlocked":true`) {
		t.Fatalf("correct unlock status=%d body=%s", code, body)
	}
	if attempts.Load() != 2 {
		t.Fatalf("attempts = %d, want 2 (handler not invoked for invalid request)", attempts.Load())
	}
	select {
	case err := <-handlerDone:
		if err != nil {
			t.Fatalf("serveUnlock returned: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("serveUnlock did not exit after successful unlock")
	}
	// The listener is closed after unlock.
	if _, err := http.Get(base + "/status"); err == nil {
		t.Fatal("unlock listener still accepting connections after success")
	}
}

func TestServeUnlockHonorsContextCancel(t *testing.T) {
	addr := freeLoopbackAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serveUnlock(ctx, addr, nil, func(unlockRequest) error { return nil })
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "context canceled") {
			t.Fatalf("serveUnlock cancel err = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("serveUnlock did not stop on context cancel")
	}
}

type errFakeUnlock string

func (e errFakeUnlock) Error() string { return string(e) }
