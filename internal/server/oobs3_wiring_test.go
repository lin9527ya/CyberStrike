package server

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestStartWithOOBFS3BackendWiringAndInvalidConfig(t *testing.T) {
	s3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/bucket/") {
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.NotFound(w, r)
	}))
	defer s3.Close()
	cfg := Config{
		DataDir: t.TempDir(), AdminAddr: "127.0.0.1:0", AdminMTLSAddr: "-",
		WebAddr: "-", WebMTLSAddr: "-", ImplantAddr: "127.0.0.1:0", EdgeAddr: "127.0.0.1:0",
		OperatorToken: "oob-s3-token-0123456789",
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		OOBS3Endpoint: s3.URL, OOBS3Bucket: "bucket", OOBS3Region: "us-east-1",
		OOBS3AccessKey: "AK", OOBS3SecretKey: "SK", OOBS3Prefix: "cs/oob", OOBS3PathStyle: true,
	}
	app, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Start with OOB S3 backend: %v", err)
	}
	usage := app.oobHub.Usage()
	if !usage.Remote || usage.Backend != "s3" || !usage.Persistent {
		_ = app.Close()
		t.Fatalf("oob usage = %+v", usage)
	}
	if _, err := app.oobHub.Offer("http://127.0.0.1:8080", 1, 0); err != nil {
		_ = app.Close()
		t.Fatalf("offer on s3 hub: %v", err)
	}
	if err := app.Close(); err != nil && !strings.Contains(err.Error(), "closed") {
		t.Fatalf("close app: %v", err)
	}

	// Misconfiguration fails closed instead of silently using local storage.
	badCfg := cfg
	badCfg.DataDir = filepath.Join(t.TempDir(), "bad")
	badCfg.OOBS3Endpoint = ""
	if _, err := Start(context.Background(), badCfg); err == nil || !strings.Contains(err.Error(), "--oob-s3-endpoint is required") {
		t.Fatalf("missing endpoint error = %v", err)
	}
	badCfg = cfg
	badCfg.DataDir = filepath.Join(t.TempDir(), "bad2")
	badCfg.OOBS3Endpoint = "not-a-url"
	if _, err := Start(context.Background(), badCfg); err == nil || !strings.Contains(err.Error(), "OOB S3 backend") {
		t.Fatalf("invalid endpoint error = %v", err)
	}
}
