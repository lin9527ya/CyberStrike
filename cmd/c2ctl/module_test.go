package main

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
)

func resetModuleRunArgsFlags() {
	moduleRunFlags.args = nil
	moduleRunFlags.argsText = ""
	moduleRunFlags.argsFile = ""
	moduleRunFlags.argsBase64 = ""
}

func TestResolveModuleRunArgs(t *testing.T) {
	defer resetModuleRunArgsFlags()
	resetModuleRunArgsFlags()
	if got, err := resolveModuleRunArgs(); err != nil || len(got) != 0 {
		t.Fatalf("empty args = %v err=%v", got, err)
	}
	moduleRunFlags.args = []string{"s:hi", "i:7"}
	got, err := resolveModuleRunArgs()
	if err != nil {
		t.Fatalf("packed args: %v", err)
	}
	if len(got) != 14 || got[0] != 10 || got[1] != 0 || got[2] != 0 || got[3] != 0 {
		t.Fatalf("packed args header = %v", got)
	}
	resetModuleRunArgsFlags()
	moduleRunFlags.argsText = "hello"
	moduleRunFlags.argsFile = filepath.Join(t.TempDir(), "args.bin")
	if err := os.WriteFile(moduleRunFlags.argsFile, []byte("file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveModuleRunArgs(); err == nil {
		t.Fatal("mutually exclusive args sources accepted")
	}
	resetModuleRunArgsFlags()
	raw := []byte{0, 1, 2, 3, 4, 5}
	dir := t.TempDir()
	path := filepath.Join(dir, "args.bin")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	moduleRunFlags.argsFile = path
	if got, err := resolveModuleRunArgs(); err != nil || string(got) != string(raw) {
		t.Fatalf("args-file = %v err=%v", got, err)
	}
	resetModuleRunArgsFlags()
	moduleRunFlags.argsBase64 = base64.StdEncoding.EncodeToString(raw)
	if got, err := resolveModuleRunArgs(); err != nil || string(got) != string(raw) {
		t.Fatalf("args-base64 = %v err=%v", got, err)
	}
}
