package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

const (
	bofPEMaxImageBytes = 16 << 20
	bofPEMaxArgsBytes  = 1 << 20
)

func bofPELoadData(params map[string]json.RawMessage) ([]byte, error) {
	pathVal, err := stringParam(params, "path", "")
	if err != nil {
		return nil, err
	}
	pathVal = strings.TrimSpace(pathVal)
	b64Val, err := stringParam(params, "pe_base64", "")
	if err != nil {
		return nil, err
	}
	hasPath := pathVal != ""
	hasB64 := strings.TrimSpace(b64Val) != ""
	if hasPath == hasB64 {
		return nil, fmt.Errorf("%w: linux.bof_pe requires exactly one of path or pe_base64", errInvalidParams)
	}
	if hasPath {
		if len(pathVal) > 1024 || strings.ContainsRune(pathVal, 0) {
			return nil, fmt.Errorf("%w: invalid pe path", errInvalidParams)
		}
		data, err := os.ReadFile(pathVal)
		if err != nil {
			return nil, fmt.Errorf("bof_pe read %s: %w", pathVal, err)
		}
		if len(data) == 0 || len(data) > bofPEMaxImageBytes {
			return nil, fmt.Errorf("%w: pe image size %d outside 1..%d", errInvalidParams, len(data), bofPEMaxImageBytes)
		}
		return data, nil
	}
	data, err := base64.StdEncoding.DecodeString(b64Val)
	if err != nil {
		return nil, fmt.Errorf("%w: pe_base64 is not valid base64", errInvalidParams)
	}
	if len(data) == 0 || len(data) > bofPEMaxImageBytes {
		return nil, fmt.Errorf("%w: pe_base64 size %d outside 1..%d", errInvalidParams, len(data), bofPEMaxImageBytes)
	}
	return data, nil
}

func bofPELoadArgs(params map[string]json.RawMessage) (string, error) {
	if raw, ok := params["args_base64"]; ok && string(raw) != "null" {
		var b64 string
		if err := json.Unmarshal(raw, &b64); err != nil {
			return "", fmt.Errorf("%w: args_base64 must be a string", errInvalidParams)
		}
		if b64 != "" {
			decoded, err := base64.StdEncoding.DecodeString(b64)
			if err != nil {
				return "", fmt.Errorf("%w: args_base64 is not valid base64", errInvalidParams)
			}
			if len(decoded) > bofPEMaxArgsBytes {
				return "", fmt.Errorf("%w: args_base64 exceeds 1 MiB", errInvalidParams)
			}
			return string(decoded), nil
		}
	}
	args, err := stringParam(params, "args", "")
	if err != nil {
		return "", err
	}
	if len(args) > bofPEMaxArgsBytes {
		return "", fmt.Errorf("%w: args exceeds 1 MiB", errInvalidParams)
	}
	return args, nil
}

func runBOFPE(ctx context.Context, params map[string]json.RawMessage) (capabilityResult, error) {
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	data, err := bofPELoadData(params)
	if err != nil {
		return capabilityResult{}, err
	}
	args, err := bofPELoadArgs(params)
	if err != nil {
		return capabilityResult{}, err
	}
	entry, err := stringParam(params, "entry", "go")
	if err != nil {
		return capabilityResult{}, err
	}
	entry = strings.TrimSpace(entry)
	if entry == "" {
		entry = "go"
	}
	if len(entry) > 128 {
		return capabilityResult{}, fmt.Errorf("%w: entry exceeds 128 bytes", errInvalidParams)
	}
	for _, r := range entry {
		if !(r == '_' || r == '.' || r == '@' || r == '-' ||
			(r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) {
			return capabilityResult{}, fmt.Errorf("%w: entry contains invalid characters", errInvalidParams)
		}
	}
	return bofPEPlatform(ctx, data, args, entry)
}
