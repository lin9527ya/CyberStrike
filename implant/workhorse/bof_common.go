package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

func bofLoadData(params map[string]json.RawMessage) ([]byte, error) {
	if raw, ok := params["coff_base64"]; ok && string(raw) != "null" {
		var encoded string
		if err := json.Unmarshal(raw, &encoded); err != nil {
			return nil, fmt.Errorf("%w: coff_base64 must be a string", errInvalidParams)
		}
		if encoded != "" {
			data, err := base64.StdEncoding.DecodeString(encoded)
			if err != nil {
				return nil, fmt.Errorf("%w: bad coff_base64: %v", errInvalidParams, err)
			}
			if len(data) > 8<<20 {
				return nil, fmt.Errorf("%w: COFF object exceeds 8 MiB", errInvalidParams)
			}
			if len(data) > 0 {
				return data, nil
			}
		}
	}
	target, err := stringParam(params, "path", "")
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(target) == "" {
		return nil, fmt.Errorf("%w: path or coff_base64 required", errInvalidParams)
	}
	data, err := os.ReadFile(target)
	if err != nil {
		return nil, err
	}
	if len(data) > 8<<20 {
		return nil, fmt.Errorf("%w: COFF object exceeds 8 MiB", errInvalidParams)
	}
	return data, nil
}

func bofLoadArgs(params map[string]json.RawMessage) ([]byte, error) {
	if raw, ok := params["args_base64"]; ok && string(raw) != "null" {
		var encoded string
		if err := json.Unmarshal(raw, &encoded); err != nil {
			return nil, fmt.Errorf("%w: args_base64 must be a string", errInvalidParams)
		}
		if encoded != "" {
			args, err := base64.StdEncoding.DecodeString(encoded)
			if err != nil {
				return nil, fmt.Errorf("%w: bad args_base64: %v", errInvalidParams, err)
			}
			if len(args) > 1<<20 {
				return nil, fmt.Errorf("%w: args exceed 1 MiB", errInvalidParams)
			}
			return args, nil
		}
	}
	// Beacon BOFs expect a 4-byte total-length header even with zero args.
	return []byte{0, 0, 0, 0}, nil
}
