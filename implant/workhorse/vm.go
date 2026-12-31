package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/bytecode"
)

const bytecodeMaxInputBytes = 256 << 10

func readBytecodeModule(params map[string]json.RawMessage) ([]byte, error) {
	path, err := stringParam(params, "path", "")
	if err != nil {
		return nil, err
	}
	b64, err := stringParam(params, "bytecode_base64", "")
	if err != nil {
		return nil, err
	}
	path = strings.TrimSpace(path)
	hasPath, hasB64 := path != "", b64 != ""
	if hasPath == hasB64 {
		return nil, fmt.Errorf("%w: exactly one of path or bytecode_base64 is required", errInvalidParams)
	}
	if hasB64 {
		data, derr := base64.StdEncoding.DecodeString(b64)
		if derr != nil {
			return nil, fmt.Errorf("%w: bytecode_base64 is not valid base64", errInvalidParams)
		}
		if len(data) == 0 || len(data) > bytecode.MaxModuleBytes {
			return nil, fmt.Errorf("%w: bytecode module size %d out of range (1..%d)", errInvalidParams, len(data), bytecode.MaxModuleBytes)
		}
		return data, nil
	}
	f, oerr := os.Open(path)
	if oerr != nil {
		return nil, oerr
	}
	defer f.Close()
	if st, serr := f.Stat(); serr == nil && st.Size() > int64(bytecode.MaxModuleBytes) {
		return nil, fmt.Errorf("%w: bytecode module file exceeds %d bytes", errInvalidParams, bytecode.MaxModuleBytes)
	}
	data, rerr := io.ReadAll(io.LimitReader(f, int64(bytecode.MaxModuleBytes)+1))
	if rerr != nil {
		return nil, rerr
	}
	if len(data) == 0 || len(data) > bytecode.MaxModuleBytes {
		return nil, fmt.Errorf("%w: bytecode module size %d out of range (1..%d)", errInvalidParams, len(data), bytecode.MaxModuleBytes)
	}
	return data, nil
}

// runBytecodeVM executes the EXEC_UNIT_BYTECODE_VM track. The module is pure
// data: decoding/validation and execution happen in the Go VM with no native
// code mapping, no filesystem/network access and hard step/stack/output caps.
func runBytecodeVM(ctx context.Context, params map[string]json.RawMessage) (capabilityResult, error) {
	data, err := readBytecodeModule(params)
	if err != nil {
		return capabilityResult{}, err
	}
	input := map[string]any{}
	if raw, ok := params["params"]; ok && string(raw) != "null" {
		if len(raw) > bytecodeMaxInputBytes {
			return capabilityResult{}, fmt.Errorf("%w: params exceeds %d bytes", errInvalidParams, bytecodeMaxInputBytes)
		}
		if err := json.Unmarshal(raw, &input); err != nil || input == nil {
			return capabilityResult{}, fmt.Errorf("%w: params must be a JSON object", errInvalidParams)
		}
	}
	maxSteps, err := int64Param(params, "max_steps", 0)
	if err != nil {
		return capabilityResult{}, err
	}
	if maxSteps < 0 || maxSteps > bytecode.MaxStepsHard {
		return capabilityResult{}, fmt.Errorf("%w: max_steps must be in 1..%d", errInvalidParams, bytecode.MaxStepsHard)
	}
	prog, err := bytecode.Decode(data)
	if err != nil {
		return capabilityResult{}, fmt.Errorf("%w: invalid bytecode module: %v", errInvalidParams, err)
	}
	started := time.Now()
	res, err := bytecode.RunProgram(ctx, prog, input, bytecode.RunOptions{MaxSteps: uint32(maxSteps)})
	if err != nil {
		return capabilityResult{}, err
	}
	return bytesPayloadResult("bytecode", map[string]any{
		"supported":    true,
		"exec_unit":    "bytecode_vm",
		"vm_version":   prog.Version,
		"value":        res.Value,
		"steps":        res.Steps,
		"max_steps":    res.MaxSteps,
		"module_bytes": res.ModuleBytes,
		"duration_ms":  time.Since(started).Milliseconds(),
	})
}
