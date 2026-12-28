package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func rawJSONParam(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal param: %v", err)
	}
	return b
}

func TestRunFileHashMatchesSHA256(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sample.bin")
	data := []byte("cyberstrike-hash-test")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := runFileHash(context.Background(), map[string]json.RawMessage{
		"path": rawJSONParam(t, path),
	})
	if err != nil {
		t.Fatalf("runFileHash: %v", err)
	}
	out, ok := res.msg.(*pb.FileHashResult)
	if !ok {
		t.Fatalf("unexpected message %T", res.msg)
	}
	want := sha256.Sum256(data)
	if out.GetPath() != path || out.GetSizeBytes() != uint64(len(data)) ||
		out.GetSha256() != hex.EncodeToString(want[:]) {
		t.Fatalf("hash result = %+v, want sha %x", out, want)
	}
	if _, err := runFileHash(context.Background(), map[string]json.RawMessage{
		"path": rawJSONParam(t, dir),
	}); err == nil {
		t.Fatal("hashing a directory should fail")
	}
}

func TestRunEnvReturnsProcessEnvironment(t *testing.T) {
	t.Setenv("CYBERSTRIKE_ENV_TEST_MARKER", "marker-value")
	res, err := runEnv()
	if err != nil {
		t.Fatalf("runEnv: %v", err)
	}
	out, ok := res.msg.(*pb.EnvResult)
	if !ok {
		t.Fatalf("unexpected message %T", res.msg)
	}
	found := false
	for _, v := range out.GetVars() {
		if v.GetName() == "CYBERSTRIKE_ENV_TEST_MARKER" && v.GetValue() == "marker-value" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("marker environment variable missing from EnvResult")
	}
}

func TestExecuteTaskDispatchesM8Capabilities(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "dispatch.bin")
	if err := os.WriteFile(path, []byte("dispatch"), 0o600); err != nil {
		t.Fatal(err)
	}
	params, _ := json.Marshal(map[string]any{"path": path})
	for _, tc := range []struct {
		alias    string
		params   []byte
		wantType string
	}{
		{"hash", params, "cyberstrike.v1.FileHashResult"},
		{"linux.hash", params, "cyberstrike.v1.FileHashResult"},
		{"linux.env", nil, "cyberstrike.v1.EnvResult"},
		{"linux.sysinfo", nil, "cyberstrike.v1.SysInfoResult"},
	} {
		res := executeTaskContext(context.Background(), "task-"+tc.alias, tc.alias, tc.params)
		if res.GetErrorCode() != pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_OK {
			t.Fatalf("%s failed: %s %s", tc.alias, res.GetErrorCode(), res.GetDetail())
		}
		if res.GetPayloadType() != tc.wantType || len(res.GetPayload()) == 0 {
			t.Fatalf("%s payload type=%q len=%d, want %q", tc.alias, res.GetPayloadType(), len(res.GetPayload()), tc.wantType)
		}
	}
}
