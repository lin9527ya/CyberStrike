package e2e

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/rustbuild"
)

var (
	rustWorkhorseOnce sync.Once
	rustWorkhorseBin  string
	rustWorkhorseErr  error
	rustWorkhorseDir  string
)

// TestMain cleans up the shared Rust Workhorse binary cache built once per
// e2e test invocation.
func TestMain(m *testing.M) {
	code := m.Run()
	if rustWorkhorseDir != "" {
		_ = os.RemoveAll(rustWorkhorseDir)
	}
	os.Exit(code)
}

func buildCachedRustWorkhorse(root string) (string, error) {
	dir, err := os.MkdirTemp("", "cs-e2e-rust-workhorse-")
	if err != nil {
		return "", err
	}
	rustWorkhorseDir = dir
	out := filepath.Join(dir, "workhorse")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	if _, err := rustbuild.Build(ctx, rustbuild.Options{
		SourceRoot: root,
		OutPath:    out,
	}); err != nil {
		_ = os.RemoveAll(dir)
		rustWorkhorseDir = ""
		return "", err
	}
	return out, nil
}

// buildRustWorkhorse returns a path to the shared Rust Workhorse binary
// copied into outDir as "workhorse". The release cargo build is performed
// once per e2e test process and reused by every test environment.
func buildRustWorkhorse(t *testing.T, root, outDir string) string {
	t.Helper()
	rustWorkhorseOnce.Do(func() {
		rustWorkhorseBin, rustWorkhorseErr = buildCachedRustWorkhorse(root)
	})
	if rustWorkhorseErr != nil {
		t.Fatalf("build Rust Workhorse: %v", rustWorkhorseErr)
	}
	dest := filepath.Join(outDir, "workhorse")
	if runtime.GOOS == "windows" {
		dest += ".exe"
	}
	if err := copyWorkhorseBinary(rustWorkhorseBin, dest); err != nil {
		t.Fatalf("copy Rust Workhorse binary: %v", err)
	}
	return dest
}

func copyWorkhorseBinary(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// rustCrossTargetArgs returns the extra --rust-target flags needed when a
// test cross-builds a Windows payload from a non-Windows host.
func rustCrossTargetArgs(goos, goarch string) []string {
	if runtime.GOOS == goos && runtime.GOARCH == goarch {
		return nil
	}
	if goos == "windows" && goarch == "amd64" {
		return []string{"--rust-target", "x86_64-pc-windows-gnu"}
	}
	return nil
}
