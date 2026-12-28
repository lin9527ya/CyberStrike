package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

const maxExecOutputBytes = 1 << 20

// runExecCommand starts a short-lived process from an explicit argv. It never
// invokes a shell and never interprets metacharacters; interactive shells and
// PTY sessions are intentionally left to the glass-cabinet terminal plugin.
func runExecCommand(ctx context.Context, params map[string]json.RawMessage) (capabilityResult, error) {
	argv, err := execArgvParam(params)
	if err != nil {
		return capabilityResult{}, err
	}
	cwd, err := stringParam(params, "cwd", "")
	if err != nil {
		return capabilityResult{}, err
	}
	timeoutSec, err := int64Param(params, "timeout_sec", 0)
	if err != nil {
		return capabilityResult{}, err
	}
	if timeoutSec < 0 || timeoutSec > 600 {
		return capabilityResult{}, fmt.Errorf("%w: timeout_sec must be in [1,600]", errInvalidParams)
	}
	execCtx := ctx
	if timeoutSec > 0 {
		var cancel context.CancelFunc
		execCtx, cancel = context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
		defer cancel()
	}
	start := time.Now()
	cmd := exec.CommandContext(execCtx, argv[0], argv[1:]...)
	if cwd != "" {
		cmd.Dir = cwd
	}
	configureExec(cmd)
	stdout := &limitedBuffer{limit: maxExecOutputBytes}
	stderr := &limitedBuffer{limit: maxExecOutputBytes}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	runErr := cmd.Run()
	duration := time.Since(start)
	res := &pb.ExecResult{
		Argv: argv, Stdout: stdout.String(), Stderr: stderr.String(),
		StdoutTruncated: stdout.truncated, StderrTruncated: stderr.truncated,
		DurationMs: uint64(duration.Milliseconds()),
	}
	if runErr == nil {
		return capabilityResult{msg: res, typeName: "cyberstrike.v1.ExecResult"}, nil
	}
	var exitErr *exec.ExitError
	switch {
	case ctx.Err() != nil:
		return capabilityResult{}, ctx.Err()
	case timeoutSec > 0 && errors.Is(execCtx.Err(), context.DeadlineExceeded):
		res.ExitCode = -1
		res.TimedOut = true
		return capabilityResult{msg: res, typeName: "cyberstrike.v1.ExecResult"}, nil
	case errors.As(runErr, &exitErr):
		res.ExitCode = int32(exitErr.ExitCode())
		return capabilityResult{msg: res, typeName: "cyberstrike.v1.ExecResult"}, nil
	default:
		return capabilityResult{}, runErr
	}
}

func execArgvParam(params map[string]json.RawMessage) ([]string, error) {
	raw, ok := params["argv"]
	if !ok {
		return nil, fmt.Errorf("%w: argv required", errInvalidParams)
	}
	var argv []string
	if err := json.Unmarshal(raw, &argv); err != nil {
		return nil, fmt.Errorf("%w: argv must be an array of strings", errInvalidParams)
	}
	if len(argv) == 0 || len(argv) > 64 {
		return nil, fmt.Errorf("%w: argv must contain 1..64 elements", errInvalidParams)
	}
	for _, arg := range argv {
		if strings.ContainsRune(arg, 0) {
			return nil, fmt.Errorf("%w: argv must not contain NUL", errInvalidParams)
		}
	}
	if strings.TrimSpace(argv[0]) == "" {
		return nil, fmt.Errorf("%w: argv[0] must be non-empty", errInvalidParams)
	}
	return argv, nil
}

// limitedBuffer keeps the first limit bytes written and records whether more
// arrived. It never fails writes so the child process is not killed by a full
// pipe.
type limitedBuffer struct {
	limit     int
	buf       []byte
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	remaining := b.limit - len(b.buf)
	if remaining <= 0 {
		if len(p) > 0 {
			b.truncated = true
		}
		return len(p), nil
	}
	if len(p) > remaining {
		b.buf = append(b.buf, p[:remaining]...)
		b.truncated = true
		return len(p), nil
	}
	b.buf = append(b.buf, p...)
	return len(p), nil
}

func (b *limitedBuffer) String() string { return string(b.buf) }
