package e2e

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestM2OOBCLIEncryptedRoundTrip(t *testing.T) {
	if testing.Short() {
		t.Skip("M2 OOB e2e skipped in -short")
	}
	root := repoRoot(t)
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	c2ctl := buildBinary(t, root, binDir, "./cmd/c2ctl", "c2ctl")
	listen := "127.0.0.1:" + itoa(freePort(t))
	logPath := filepath.Join(dir, "oob-hub.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	hub := exec.Command(c2ctl, "oob", "serve", "--listen", listen, "--admin-token", "oob-admin")
	hub.Stdout = logFile
	hub.Stderr = logFile
	if err := hub.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m3Kill(hub) })
	waitTCP(t, listen, 10*time.Second)

	plain := bytes.Repeat([]byte("oob-zero-knowledge-chunk-"), 8000) // ~208 KiB
	src := filepath.Join(dir, "loot.bin")
	if err := os.WriteFile(src, plain, 0o600); err != nil {
		t.Fatal(err)
	}
	chunks := (len(plain) + 64*1024 - 1) / (64 * 1024)
	offerPath := filepath.Join(dir, "offer.json")
	keyPath := filepath.Join(dir, "key.hex")
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command(c2ctl, args...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("c2ctl %s failed: %v\n%s", strings.Join(args, " "), err, out)
		}
		return string(out)
	}
	run("oob", "offer", "--hub", "http://"+listen, "--admin-token", "oob-admin",
		"--chunk-count", itoa(chunks), "--base-url", "http://"+listen,
		"--out", offerPath, "--key-out", keyPath)
	run("oob", "put", "--offer", offerPath, "--key", keyPath, "--file", src)
	dst := filepath.Join(dir, "restored.bin")
	run("oob", "get", "--offer", offerPath, "--key", keyPath, "--out", dst)
	got, err := os.ReadFile(dst)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("OOB restored file mismatch len=%d err=%v", len(got), err)
	}
	// Remote burn: a second get must fail after the first get burned the object.
	cmd := exec.Command(c2ctl, "oob", "get", "--offer", offerPath, "--key", keyPath, "--out", dst+".again")
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("OOB chunks still readable after remote burn:\n%s", out)
	}
}
