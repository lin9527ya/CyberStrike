package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/structpb"
)

// bytesPayloadResult wraps arbitrary structured JSON output into a standard
// google.protobuf.Struct so new capabilities do not require regenerating
// agent.proto while keeping full strong typing on the wire.
func bytesPayloadResult(_ string, data any) (capabilityResult, error) {
	raw, err := json.Marshal(data)
	if err != nil {
		return capabilityResult{}, err
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return capabilityResult{}, err
	}
	st, err := structpb.NewStruct(m)
	if err != nil {
		return capabilityResult{}, err
	}
	return capabilityResult{
		msg:      st,
		typeName: "google.protobuf.Struct",
	}, nil
}

func runPortCheck(ctx context.Context, params map[string]json.RawMessage) (capabilityResult, error) {
	target, err := stringParam(params, "target", "")
	if err != nil {
		return capabilityResult{}, err
	}
	target = strings.TrimSpace(target)
	if target == "" {
		return capabilityResult{}, fmt.Errorf("%w: target required", errInvalidParams)
	}
	timeoutMs, err := int64Param(params, "timeout_ms", 1500)
	if err != nil {
		return capabilityResult{}, err
	}
	if timeoutMs < 50 {
		timeoutMs = 50
	}
	if timeoutMs > 10000 {
		timeoutMs = 10000
	}
	dialCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()
	start := time.Now()
	var d net.Dialer
	conn, dialErr := d.DialContext(dialCtx, "tcp", target)
	elapsed := time.Since(start).Milliseconds()
	reachable := dialErr == nil
	if conn != nil {
		_ = conn.Close()
	}
	out := map[string]any{
		"target":     target,
		"reachable":  reachable,
		"latency_ms": elapsed,
		"timeout_ms": timeoutMs,
		"checked_at": time.Now().UTC().Format(time.RFC3339),
	}
	if dialErr != nil {
		out["error"] = dialErr.Error()
	}
	return bytesPayloadResult("port_check", out)
}

func runRegistryQuery(ctx context.Context, params map[string]json.RawMessage) (capabilityResult, error) {
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	hive, err := stringParam(params, "hive", "HKLM")
	if err != nil {
		return capabilityResult{}, err
	}
	regPath, err := stringParam(params, "path", "")
	if err != nil {
		return capabilityResult{}, err
	}
	valName, err := stringParam(params, "name", "")
	if err != nil {
		return capabilityResult{}, err
	}
	return queryRegistryPlatform(ctx, strings.TrimSpace(hive), strings.TrimSpace(regPath), strings.TrimSpace(valName))
}

func runPersistenceEnum(ctx context.Context) (capabilityResult, error) {
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	return enumPersistencePlatform(ctx)
}

func runCredEnum(ctx context.Context) (capabilityResult, error) {
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	home, _ := os.UserHomeDir()
	out := map[string]any{
		"os":   runtime.GOOS,
		"home": home,
	}
	if runtime.GOOS == "linux" {
		shadowCheck := map[string]any{"path": "/etc/shadow", "readable": false}
		if f, err := os.Open("/etc/shadow"); err == nil {
			info, statErr := f.Stat()
			_ = f.Close()
			shadowCheck["readable"] = true
			if statErr == nil {
				shadowCheck["size_bytes"] = info.Size()
			}
		} else if errors.Is(err, os.ErrPermission) {
			shadowCheck["error"] = "permission denied"
		} else {
			shadowCheck["error"] = err.Error()
		}
		out["shadow_check"] = shadowCheck

		candidates := []string{}
		if home != "" {
			for _, rel := range []string{
				".ssh/id_rsa", ".ssh/id_ed25519", ".ssh/config", ".bash_history", ".zsh_history", ".git-credentials", ".aws/credentials",
			} {
				p := filepath.Join(home, rel)
				if st, err := os.Stat(p); err == nil && !st.IsDir() {
					candidates = append(candidates, fmt.Sprintf("%s (size=%d)", p, st.Size()))
				}
			}
		}
		out["user_secret_files"] = candidates
	}
	return credEnumPlatform(ctx, home, out)
}

// Keep structpb referenced for optional future structured conversion.
var _ = structpb.NewStruct
