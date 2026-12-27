// Package sandbox runs untrusted or verification child processes with a
// timeout, capped output capture, sanitized environment, resource limits and
// (where the OS allows) user+network namespace isolation via unshare -Urn.
package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// Options controls one isolated child execution.
type Options struct {
	Path           string
	Args           []string
	Dir            string
	Env            []string
	Timeout        time.Duration
	MaxOutputBytes int
	NetworkIsolate bool
	CPUSeconds     uint64
	FileSizeBytes  uint64
	OpenFiles      uint64
	CoreLimitZero  bool
}

// Result is the structured outcome of a sandboxed process.
type Result struct {
	ExitCode        int
	Signal          syscall.Signal
	TimedOut        bool
	StartError      string
	Duration        time.Duration
	Stdout          []byte
	Stderr          []byte
	StdoutTruncated bool
	StderrTruncated bool
	NetworkNS       bool
	RlimitsApplied  bool
}

// Passed reports whether the child exited with code 0 and was not timed out.
func (r Result) Passed() bool {
	return r.StartError == "" && !r.TimedOut && r.Signal == 0 && r.ExitCode == 0
}

// Diagnostic returns a compact human/agent-readable explanation.
func (r Result) Diagnostic() string {
	switch {
	case r.StartError != "":
		return "sandbox start failed: " + r.StartError
	case r.TimedOut:
		return fmt.Sprintf("sandbox timeout after %s; stderr tail: %s", r.Duration.Round(time.Millisecond), tailString(r.Stderr, 600))
	case r.Signal != 0:
		return fmt.Sprintf("process killed by signal %s (exit=%d); stderr tail: %s", r.Signal.String(), r.ExitCode, tailString(r.Stderr, 600))
	case r.ExitCode != 0:
		return fmt.Sprintf("process exited %d; stderr tail: %s", r.ExitCode, tailString(r.Stderr, 600))
	default:
		return "ok"
	}
}

func tailString(b []byte, max int) string {
	s := strings.TrimSpace(string(b))
	if len(s) > max {
		s = "…" + s[len(s)-max:]
	}
	return s
}

type cappedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if c.limit <= 0 {
		c.limit = 1 << 20
	}
	remaining := c.limit - c.buf.Len()
	if remaining <= 0 {
		c.truncated = true
		return len(p), nil
	}
	if len(p) > remaining {
		_, _ = c.buf.Write(p[:remaining])
		c.truncated = true
		return len(p), nil
	}
	_, _ = c.buf.Write(p)
	return len(p), nil
}

// Run executes opts.Path under the sandbox constraints. It never returns an
// error for a failing child; inspect Result.
func Run(ctx context.Context, opts Options) Result {
	res := Result{}
	if strings.TrimSpace(opts.Path) == "" {
		res.StartError = "empty executable path"
		return res
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	if opts.MaxOutputBytes <= 0 {
		opts.MaxOutputBytes = 256 << 10
	}
	if opts.Dir == "" {
		dir, err := os.MkdirTemp("", "cs-sandbox-*")
		if err != nil {
			res.StartError = err.Error()
			return res
		}
		defer os.RemoveAll(dir)
		opts.Dir = dir
	}
	env := opts.Env
	if env == nil {
		env = []string{
			"HOME=" + opts.Dir, "TMPDIR=" + opts.Dir,
			"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C",
			"GOMEMLIMIT=64MiB", "GOMAXPROCS=1",
		}
	}

	execPath := opts.Path
	args := append([]string(nil), opts.Args...)
	// Resource limits are applied by prlimit before exec so they also cover
	// non-Go children. Requested isolation is fail-closed: if the helper is
	// missing we refuse to run rather than silently weakening the sandbox.
	if opts.CPUSeconds > 0 || opts.FileSizeBytes > 0 || opts.OpenFiles > 0 || opts.CoreLimitZero {
		prlimit, err := exec.LookPath("prlimit")
		if err != nil {
			res.StartError = "resource limits requested but prlimit not found"
			return res
		}
		var limits []string
		if opts.CPUSeconds > 0 {
			limits = append(limits, fmt.Sprintf("--cpu=%d", opts.CPUSeconds))
		}
		if opts.FileSizeBytes > 0 {
			limits = append(limits, fmt.Sprintf("--fsize=%d", opts.FileSizeBytes))
		}
		if opts.OpenFiles > 0 {
			limits = append(limits, fmt.Sprintf("--nofile=%d", opts.OpenFiles))
		}
		if opts.CoreLimitZero {
			limits = append(limits, "--core=0")
		}
		args = append(append(append([]string(nil), limits...), "--", execPath), args...)
		execPath = prlimit
		res.RlimitsApplied = true
	}
	if opts.NetworkIsolate {
		unshare, err := exec.LookPath("unshare")
		if err != nil {
			res.StartError = "network isolation requested but unshare not found"
			return res
		}
		args = append([]string{"-Urn", "--", execPath}, args...)
		execPath = unshare
		res.NetworkNS = true
	}

	runCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, execPath, args...)
	cmd.Dir = opts.Dir
	cmd.Env = env
	cmd.SysProcAttr = sysProcAttr()
	stdout := &cappedBuffer{limit: opts.MaxOutputBytes}
	stderr := &cappedBuffer{limit: opts.MaxOutputBytes}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.WaitDelay = time.Second
	// Kill the entire process group on cancellation/timeout.
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	start := time.Now()
	err := cmd.Run()
	res.Duration = time.Since(start)
	res.Stdout = append([]byte(nil), stdout.buf.Bytes()...)
	res.Stderr = append([]byte(nil), stderr.buf.Bytes()...)
	res.StdoutTruncated = stdout.truncated
	res.StderrTruncated = stderr.truncated
	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		res.TimedOut = true
		return res
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
			if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok {
				res.ExitCode = ws.ExitStatus()
				if ws.Signaled() {
					res.Signal = ws.Signal()
				}
			}
			return res
		}
		res.StartError = err.Error()
		return res
	}
	return res
}
