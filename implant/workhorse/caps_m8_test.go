package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"google.golang.org/protobuf/types/known/structpb"
)

func m8CapabilityMap(t *testing.T, res capabilityResult) map[string]any {
	t.Helper()
	st, ok := res.msg.(*structpb.Struct)
	if !ok {
		t.Fatalf("result type = %T, want *structpb.Struct", res.msg)
	}
	if res.typeName != "google.protobuf.Struct" {
		t.Fatalf("result typeName = %q", res.typeName)
	}
	return st.AsMap()
}

func TestCapsM8CredCollect(t *testing.T) {
	dir := t.TempDir()
	content := []byte("aws_secret_access_key=unit-test-secret\n")
	path := filepath.Join(dir, "aws_credentials")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"path": path, "max_bytes": 65536})
	res, err := runCapability(context.Background(), "linux.cred_collect", raw)
	if err != nil {
		t.Fatalf("cred_collect: %v", err)
	}
	out := m8CapabilityMap(t, res)
	if out["supported"] != true || out["path"] != path || out["truncated"] != false {
		t.Fatalf("cred_collect result = %v", out)
	}
	if out["kind"] != "cloud_token" {
		t.Fatalf("kind = %v, want cloud_token", out["kind"])
	}
	if out["collected_bytes"] != float64(len(content)) {
		t.Fatalf("collected_bytes = %v, want %d", out["collected_bytes"], len(content))
	}
	sum := sha256.Sum256(content)
	if out["sha256"] != hex.EncodeToString(sum[:]) {
		t.Fatalf("sha256 = %v", out["sha256"])
	}
	decoded, err := base64.StdEncoding.DecodeString(out["content_base64"].(string))
	if err != nil || string(decoded) != string(content) {
		t.Fatalf("content_base64 mismatch: %q err=%v", decoded, err)
	}

	// Bounded read sets truncated=true and hashes the collected prefix.
	raw, _ = json.Marshal(map[string]any{"path": path, "max_bytes": 5})
	res, err = runCapability(context.Background(), "linux.cred_collect", raw)
	if err != nil {
		t.Fatalf("cred_collect truncated: %v", err)
	}
	out = m8CapabilityMap(t, res)
	if out["truncated"] != true || out["collected_bytes"] != float64(5) {
		t.Fatalf("truncated result = %v", out)
	}
	prefixSum := sha256.Sum256(content[:5])
	if out["sha256"] != hex.EncodeToString(prefixSum[:]) {
		t.Fatalf("truncated sha256 = %v", out["sha256"])
	}

	if _, err := runCapability(context.Background(), "linux.cred_collect", []byte(`{}`)); err == nil {
		t.Fatal("cred_collect without path accepted")
	}
	dirParams, _ := json.Marshal(map[string]any{"path": dir})
	if _, err := runCapability(context.Background(), "linux.cred_collect", dirParams); err == nil {
		t.Fatal("cred_collect on a directory accepted")
	}
}

func TestCapsM8PersistInstallRemoveAndTokenEnum(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	target := filepath.Join(dir, "persist-entry")
	installParams, _ := json.Marshal(map[string]any{
		"mechanism": "file", "name": "unit-persist", "path": target, "command": "echo cyberstrike",
	})
	res, err := runCapability(ctx, "linux.persist_install", installParams)
	if err != nil {
		t.Fatalf("persist_install: %v", err)
	}
	out := m8CapabilityMap(t, res)
	if out["installed"] != true || out["mechanism"] != "file" || out["path"] != target {
		t.Fatalf("install result = %v", out)
	}
	data, err := os.ReadFile(target)
	if err != nil || string(data) != "echo cyberstrike\n" {
		t.Fatalf("persisted file = %q err=%v", data, err)
	}

	cronPath := filepath.Join(dir, "cron-entry")
	installCron, _ := json.Marshal(map[string]any{
		"mechanism": "cron", "name": "unit-cron", "path": cronPath, "command": "* * * * * /bin/true",
	})
	if _, err := runCapability(ctx, "linux.persist_install", installCron); err != nil {
		t.Fatalf("cron install: %v", err)
	}
	cronData, _ := os.ReadFile(cronPath)
	if !strings.Contains(string(cronData), "# cyberstrike-managed: unit-cron") || !strings.Contains(string(cronData), "* * * * * /bin/true") {
		t.Fatalf("cron content = %q", cronData)
	}

	removeParams, _ := json.Marshal(map[string]any{"name": "unit-persist", "path": target})
	res, err = runCapability(ctx, "linux.persist_remove", removeParams)
	if err != nil {
		t.Fatalf("persist_remove: %v", err)
	}
	out = m8CapabilityMap(t, res)
	if out["removed"] != true || out["existed"] != true {
		t.Fatalf("remove result = %v", out)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("persist target still exists: %v", err)
	}
	// Removal is idempotent for missing entries.
	res, err = runCapability(ctx, "linux.persist_remove", removeParams)
	if err != nil {
		t.Fatalf("persist_remove second: %v", err)
	}
	out = m8CapabilityMap(t, res)
	if out["removed"] != false || out["existed"] != false {
		t.Fatalf("second remove result = %v", out)
	}

	res, err = runCapability(ctx, "linux.token_enum", nil)
	if err != nil {
		t.Fatalf("token_enum: %v", err)
	}
	tok := m8CapabilityMap(t, res)
	if tok["supported"] != true {
		t.Fatalf("token_enum unsupported: %v", tok)
	}
	if runtime.GOOS == "windows" {
		if _, ok := tok["elevated"].(bool); !ok {
			t.Fatalf("windows token_enum missing elevated: %v", tok)
		}
		if _, ok := tok["user_sid"].(string); !ok {
			t.Fatalf("windows token_enum missing user_sid: %v", tok)
		}
	} else {
		if _, ok := tok["uid"]; !ok {
			t.Fatalf("unix token_enum missing uid: %v", tok)
		}
		if _, ok := tok["capabilities"]; !ok {
			t.Fatalf("unix token_enum missing capabilities: %v", tok)
		}
	}
}

func TestCapsM8Inject(t *testing.T) {
	ctx := context.Background()
	for _, bad := range []string{
		`{}`,
		`{"pid":0,"shellcode_base64":"ww=="}`,
		`{"pid":1}`,
		`{"pid":1,"shellcode_base64":"not-base64!"}`,
		`{"pid":1,"shellcode_base64":"ww==","timeout_ms":10}`,
	} {
		if _, err := runCapability(ctx, "linux.inject", []byte(bad)); err == nil {
			t.Fatalf("invalid inject params accepted: %s", bad)
		}
	}
	if runtime.GOOS == "windows" {
		// 31 C0 C3 (xor eax,eax; ret) is a harmless self-injection smoke for
		// the Windows path and returns exit code 0 from the remote thread.
		params, _ := json.Marshal(map[string]any{
			"pid": os.Getpid(), "shellcode_base64": base64.StdEncoding.EncodeToString([]byte{0x31, 0xC0, 0xC3}), "timeout_ms": 5000,
		})
		res, err := runCapability(ctx, "linux.inject", params)
		if err != nil {
			t.Fatalf("self inject: %v", err)
		}
		out := m8CapabilityMap(t, res)
		if out["supported"] != true || out["executed"] != true || out["exit_code"] != float64(0) {
			t.Fatalf("self inject result = %v", out)
		}
	} else {
		params, _ := json.Marshal(map[string]any{"pid": os.Getpid(), "shellcode_base64": "ww=="})
		res, err := runCapability(ctx, "linux.inject", params)
		if err != nil {
			t.Fatalf("inject on non-windows: %v", err)
		}
		out := m8CapabilityMap(t, res)
		if out["supported"] != false {
			t.Fatalf("inject on non-windows result = %v", out)
		}
	}
}
