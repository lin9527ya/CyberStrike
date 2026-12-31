package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

// P0/M12 BOF crash isolation prototype.
//
// Every linux.bof invocation runs in a short-lived child copy of the current
// Workhorse binary (helper mode selected by the CS_WORKHORSE_BOF_HELPER
// environment variable). A native crash, illegal instruction, access
// violation or forced timeout kills only the child; the parent poll loop
// records a structured failure instead of dying. The child receives the COFF
// object, args and entry over stdin JSON and returns the BOF result/output
// over stdout JSON; its memory is reclaimed by the OS on exit.
const (
	bofHelperEnv        = "CS_WORKHORSE_BOF_HELPER"
	bofDefaultTimeoutMs = 30_000
	bofMaxTimeoutMs     = 600_000
	bofMaxHelperOutput  = 4 << 20
	bofMaxHelperStderr  = 64 << 10
)

var (
	errBOFTimeout = errors.New("bof: isolated worker timed out")
	errBOFCrash   = errors.New("bof: isolated worker crashed")
)

type bofHelperRequest struct {
	CoffBase64 string `json:"coff_base64"`
	ArgsBase64 string `json:"args_base64"`
	Entry      string `json:"entry"`
}

type bofHelperResponse struct {
	OK          bool   `json:"ok"`
	Entry       string `json:"entry,omitempty"`
	ReturnValue uint64 `json:"return_value,omitempty"`
	Output      string `json:"output,omitempty"`
	Error       string `json:"error,omitempty"`
}

// bofLimitedBuffer keeps at most max bytes and silently discards the rest so
// a misbehaving helper cannot exhaust parent memory.
type bofLimitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (b *bofLimitedBuffer) Write(p []byte) (int, error) {
	remaining := b.max - b.buf.Len()
	if remaining > 0 {
		if len(p) > remaining {
			b.buf.Write(p[:remaining])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *bofLimitedBuffer) Bytes() []byte { return b.buf.Bytes() }

func bofHelperEnvList() []string {
	env := os.Environ()
	out := make([]string, 0, len(env)+1)
	prefix := bofHelperEnv + "="
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			continue
		}
		out = append(out, kv)
	}
	return append(out, prefix+"1")
}

// maybeRunBOFHelper executes the isolated worker protocol when this process
// was spawned by runBOF. It returns true after writing the helper response.
// It is called from main() and from TestMain in package tests.
func maybeRunBOFHelper() bool {
	if strings.TrimSpace(os.Getenv(bofHelperEnv)) == "" {
		return false
	}
	response := bofHelperResponse{}
	func() {
		raw, err := readAllBounded(os.Stdin, bofMaxHelperOutput)
		if err != nil {
			response.Error = "read helper request: " + err.Error()
			return
		}
		var req bofHelperRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			response.Error = "decode helper request: " + err.Error()
			return
		}
		if req.Entry == "" {
			req.Entry = "go"
		}
		params := map[string]json.RawMessage{}
		coffJSON, _ := json.Marshal(req.CoffBase64)
		argsJSON, _ := json.Marshal(req.ArgsBase64)
		entryJSON, _ := json.Marshal(req.Entry)
		params["coff_base64"] = coffJSON
		params["args_base64"] = argsJSON
		params["entry"] = entryJSON
		res, err := runBOFInProcess(params)
		if err != nil {
			response.Error = err.Error()
			return
		}
		bof, ok := res.msg.(*pb.BofResult)
		if !ok || bof == nil {
			response.Error = "helper: unexpected BOF result type"
			return
		}
		response.OK = true
		response.Entry = bof.GetEntry()
		response.ReturnValue = bof.GetReturnValue()
		response.Output = bof.GetOutput()
	}()
	encoded, _ := json.Marshal(response)
	_, _ = os.Stdout.Write(append(encoded, '\n'))
	return true
}

func readAllBounded(r *os.File, max int) ([]byte, error) {
	var buf bytes.Buffer
	tmp := make([]byte, 32<<10)
	for buf.Len() <= max {
		n, err := r.Read(tmp)
		if n > 0 {
			remaining := max - buf.Len()
			if n > remaining {
				n = remaining
			}
			buf.Write(tmp[:n])
		}
		if err == nil {
			continue
		}
		if errors.Is(err, io.EOF) {
			return buf.Bytes(), nil
		}
		return buf.Bytes(), err
	}
	return nil, errors.New("helper request exceeds limit")
}

// runBOF prepares the request and executes it in an isolated child process.
func runBOF(ctx context.Context, params map[string]json.RawMessage) (capabilityResult, error) {
	data, err := bofLoadData(params)
	if err != nil {
		return capabilityResult{}, err
	}
	args, err := bofLoadArgs(params)
	if err != nil {
		return capabilityResult{}, err
	}
	entry, err := stringParam(params, "entry", "go")
	if err != nil {
		return capabilityResult{}, err
	}
	if entry == "" {
		entry = "go"
	}
	timeoutMs, err := int64Param(params, "timeout_ms", bofDefaultTimeoutMs)
	if err != nil {
		return capabilityResult{}, err
	}
	if timeoutMs < 1 || timeoutMs > bofMaxTimeoutMs {
		return capabilityResult{}, fmt.Errorf("%w: timeout_ms must be 1..%d", errInvalidParams, bofMaxTimeoutMs)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	exe, err := os.Executable()
	if err != nil {
		return capabilityResult{}, fmt.Errorf("bof: resolve helper executable: %w", err)
	}
	req := bofHelperRequest{
		CoffBase64: base64.StdEncoding.EncodeToString(data),
		ArgsBase64: base64.StdEncoding.EncodeToString(args),
		Entry:      entry,
	}
	reqBytes, err := json.Marshal(req)
	if err != nil {
		return capabilityResult{}, err
	}
	runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(runCtx, exe)
	cmd.Env = bofHelperEnvList()
	cmd.Stdin = bytes.NewReader(reqBytes)
	stdout := &bofLimitedBuffer{max: bofMaxHelperOutput}
	stderr := &bofLimitedBuffer{max: bofMaxHelperStderr}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	runErr := cmd.Run()
	if runCtx.Err() == context.DeadlineExceeded && ctx.Err() == nil {
		return capabilityResult{}, fmt.Errorf("%w after %dms", errBOFTimeout, timeoutMs)
	}
	if ctx.Err() != nil {
		return capabilityResult{}, ctx.Err()
	}
	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			detail := strings.TrimSpace(string(stderr.Bytes()))
			if len(detail) > 512 {
				detail = detail[:512] + "..."
			}
			if detail != "" {
				return capabilityResult{}, fmt.Errorf("%w (exit=%d): %s", errBOFCrash, exitErr.ExitCode(), detail)
			}
			return capabilityResult{}, fmt.Errorf("%w (exit=%d)", errBOFCrash, exitErr.ExitCode())
		}
		return capabilityResult{}, fmt.Errorf("bof: start isolated worker: %w", runErr)
	}
	var resp bofHelperResponse
	if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil {
		return capabilityResult{}, fmt.Errorf("%w: malformed helper response: %v", errBOFCrash, err)
	}
	if !resp.OK {
		if resp.Error == "" {
			resp.Error = "helper reported failure without detail"
		}
		return capabilityResult{}, fmt.Errorf("bof: %s", resp.Error)
	}
	if resp.Entry == "" {
		resp.Entry = entry
	}
	return capabilityResult{
		msg: &pb.BofResult{
			Entry: resp.Entry, ReturnValue: resp.ReturnValue, Output: resp.Output,
		},
		typeName: "cyberstrike.v1.BofResult",
	}, nil
}
