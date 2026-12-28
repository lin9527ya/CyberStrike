package main

import (
	"context"
	"encoding/json"
	"runtime"
	"strings"
	"testing"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func execTestParams(t *testing.T, argv []string, extra map[string]any) map[string]json.RawMessage {
	t.Helper()
	params := map[string]json.RawMessage{"argv": rawJSONParam(t, argv)}
	for k, v := range extra {
		params[k] = rawJSONParam(t, v)
	}
	return params
}

func TestRunExecCommandCapturesStdout(t *testing.T) {
	var argv []string
	if runtime.GOOS == "windows" {
		argv = []string{"cmd.exe", "/c", "echo", "hello-from-exec"}
	} else {
		argv = []string{"/bin/echo", "hello-from-exec"}
	}
	res, err := runExecCommand(context.Background(), execTestParams(t, argv, nil))
	if err != nil {
		t.Fatalf("runExecCommand: %v", err)
	}
	out, ok := res.msg.(*pb.ExecResult)
	if !ok {
		t.Fatalf("unexpected message %T", res.msg)
	}
	if out.GetExitCode() != 0 || !strings.Contains(out.GetStdout(), "hello-from-exec") {
		t.Fatalf("exec result = %+v", out)
	}
	if len(out.GetArgv()) != len(argv) || out.GetArgv()[0] != argv[0] {
		t.Fatalf("argv echoed = %v, want %v", out.GetArgv(), argv)
	}
	if out.GetTimedOut() {
		t.Fatal("unexpected timeout flag")
	}
}

func TestRunExecCommandNonZeroExitIsResult(t *testing.T) {
	var argv []string
	if runtime.GOOS == "windows" {
		argv = []string{"cmd.exe", "/c", "exit", "3"}
	} else {
		argv = []string{"/bin/sh", "-c", "exit 3"}
	}
	res, err := runExecCommand(context.Background(), execTestParams(t, argv, nil))
	if err != nil {
		t.Fatalf("non-zero exit should be reported as a result, got error: %v", err)
	}
	out := res.msg.(*pb.ExecResult)
	if out.GetExitCode() != 3 {
		t.Fatalf("exit code = %d, want 3", out.GetExitCode())
	}
}

func TestRunExecCommandTimeoutFlag(t *testing.T) {
	var argv []string
	if runtime.GOOS == "windows" {
		argv = []string{"ping", "-n", "6", "127.0.0.1"}
	} else {
		argv = []string{"/bin/sleep", "5"}
	}
	start := time.Now()
	res, err := runExecCommand(context.Background(), execTestParams(t, argv, map[string]any{"timeout_sec": 1}))
	if err != nil {
		t.Fatalf("runExecCommand: %v", err)
	}
	out := res.msg.(*pb.ExecResult)
	if !out.GetTimedOut() || out.GetExitCode() != -1 {
		t.Fatalf("timeout result = %+v, want timed_out with exit_code -1", out)
	}
	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Fatalf("timeout took %v, want well under 4s", elapsed)
	}
}

func TestRunExecCommandRejectsBadParamsAndMissingBinary(t *testing.T) {
	if _, err := runExecCommand(context.Background(), map[string]json.RawMessage{}); err == nil {
		t.Fatal("missing argv should fail")
	}
	if _, err := runExecCommand(context.Background(), map[string]json.RawMessage{
		"argv": rawJSONParam(t, []string{}),
	}); err == nil {
		t.Fatal("empty argv should fail")
	}
	if _, err := runExecCommand(context.Background(), map[string]json.RawMessage{
		"argv": rawJSONParam(t, []string{"/definitely/not/a/real/binary-cyberstrike"}),
	}); err == nil {
		t.Fatal("missing binary should fail")
	}
}
