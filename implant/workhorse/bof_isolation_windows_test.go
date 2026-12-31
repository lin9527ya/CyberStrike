//go:build windows && amd64

package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func compileCOFFFixture(t *testing.T, code string) []byte {
	t.Helper()
	var cc string
	for _, name := range []string{"x86_64-w64-mingw32-gcc", "gcc"} {
		if p, err := exec.LookPath(name); err == nil {
			cc = p
			break
		}
	}
	if cc == "" {
		t.Skip("no gcc/mingw compiler for COFF fixture")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "fixture.c")
	if err := os.WriteFile(src, []byte(code), 0o600); err != nil {
		t.Fatal(err)
	}
	obj := filepath.Join(dir, "fixture.o")
	cmd := exec.Command(cc, "-c", "-O2", "-fno-asynchronous-unwind-tables", "-o", obj, src)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("compile COFF fixture: %v\n%s", err, out)
	}
	data, err := os.ReadFile(obj)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func bofParams(t *testing.T, obj []byte, args []byte, timeoutMs int) []byte {
	t.Helper()
	m := map[string]any{
		"coff_base64": base64.StdEncoding.EncodeToString(obj),
		"args_base64": base64.StdEncoding.EncodeToString(args),
		"entry":       "go",
	}
	if timeoutMs > 0 {
		m["timeout_ms"] = timeoutMs
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestBOFIsolatedNormalCall(t *testing.T) {
	obj := compileCOFFFixture(t, `int go(const char *args, int len) { return 42 + len; }`)
	params := bofParams(t, obj, make([]byte, 10), 0)
	res, err := runCapability(context.Background(), "linux.bof", params)
	if err != nil {
		t.Fatalf("isolated linux.bof: %v", err)
	}
	bof, ok := res.msg.(*pb.BofResult)
	if !ok || bof == nil {
		t.Fatalf("unexpected result type: %T", res.msg)
	}
	if bof.GetEntry() != "go" || bof.GetReturnValue() != 52 {
		t.Fatalf("BOF result = %+v (want return 52)", bof)
	}
}

func TestBOFIsolatedCrashDoesNotKillParent(t *testing.T) {
	obj := compileCOFFFixture(t, `int go(const char *args, int len) {
		volatile int *p = (volatile int *)0;
		*p = 0x41414141;
		return 1;
	}`)
	params := bofParams(t, obj, make([]byte, 4), 5000)
	started := time.Now()
	_, err := runCapability(context.Background(), "linux.bof", params)
	if err == nil {
		t.Fatal("crashing BOF unexpectedly returned nil error")
	}
	if !errors.Is(err, errBOFCrash) {
		t.Fatalf("crash error = %v (want errBOFCrash)", err)
	}
	if !strings.Contains(err.Error(), "exit=") {
		t.Fatalf("crash error lacks exit code: %v", err)
	}
	if time.Since(started) > 4*time.Second {
		t.Fatalf("crash isolation took too long: %s", time.Since(started))
	}
	// The parent process must still be fully functional; run another BOF.
	obj2 := compileCOFFFixture(t, `int go(const char *args, int len) { return 7; }`)
	if res, err := runCapability(context.Background(), "linux.bof", bofParams(t, obj2, nil, 0)); err != nil {
		t.Fatalf("post-crash BOF call failed: %v", err)
	} else if bof := res.msg.(*pb.BofResult); bof.GetReturnValue() != 7 {
		t.Fatalf("post-crash result = %+v", bof)
	}
}

func TestBOFIsolatedTimeoutKillsWorker(t *testing.T) {
	obj := compileCOFFFixture(t, `int go(const char *args, int len) {
		volatile unsigned long long i = 0;
		for (;;) { i++; }
		return 0;
	}`)
	params := bofParams(t, obj, make([]byte, 4), 400)
	started := time.Now()
	_, err := runCapability(context.Background(), "linux.bof", params)
	if err == nil {
		t.Fatal("hanging BOF unexpectedly returned nil error")
	}
	if !errors.Is(err, errBOFTimeout) {
		t.Fatalf("timeout error = %v (want errBOFTimeout)", err)
	}
	if semanticError(context.Background(), err) != pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_TIMEOUT {
		t.Fatalf("semantic error = %v", semanticError(context.Background(), err))
	}
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("timeout isolation took too long: %s", elapsed)
	}
}

func TestBOFIsolatedInvalidTimeoutParam(t *testing.T) {
	obj := compileCOFFFixture(t, `int go(const char *args, int len) { return 1; }`)
	params := bofParams(t, obj, nil, 700000)
	if _, err := runCapability(context.Background(), "linux.bof", params); err == nil {
		t.Fatal("timeout_ms above limit accepted at runtime")
	}
}
