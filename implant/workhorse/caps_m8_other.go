//go:build !windows

package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"
)

func tokenEnumPlatform(ctx context.Context) (capabilityResult, error) {
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	groups, _ := os.Getgroups()
	if groups == nil {
		groups = []int{}
	}
	out := map[string]any{
		"supported": true,
		"os":        runtime.GOOS,
		"uid":       os.Getuid(),
		"euid":      os.Geteuid(),
		"gid":       os.Getgid(),
		"egid":      os.Getegid(),
		"groups":    groups,
	}
	fields := map[string]string{}
	f, err := os.Open("/proc/self/status")
	if err == nil {
		defer f.Close()
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 0, 8192), 256*1024)
		for scanner.Scan() {
			line := scanner.Text()
			key, val, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			fields[strings.TrimSpace(key)] = strings.TrimSpace(val)
		}
	}
	caps := map[string]string{}
	for _, key := range []string{"CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"} {
		if v := fields[key]; v != "" {
			caps[key] = v
		}
	}
	if len(caps) == 0 && len(fields) > 0 {
		out["status_fields"] = len(fields)
	}
	out["capabilities"] = caps
	if v := fields["NoNewPrivs"]; v != "" {
		out["no_new_privs"] = v
	}
	if v := fields["Seccomp"]; v != "" {
		out["seccomp"] = v
	}
	if uidLine := fields["Uid"]; uidLine != "" {
		out["uid_fields"] = uidLine
	}
	if gidLine := fields["Gid"]; gidLine != "" {
		out["gid_fields"] = gidLine
	}
	return bytesPayloadResult("token_enum", out)
}

func persistRegistrySet(_ context.Context, _, _, _ string) (map[string]any, error) {
	return nil, fmt.Errorf("%w: run_key persistence is only supported on Windows targets", errInvalidParams)
}

func persistRegistryDelete(_ context.Context, _, _ string) (map[string]any, error) {
	return nil, fmt.Errorf("%w: run_key persistence is only supported on Windows targets", errInvalidParams)
}

func injectPlatform(_ context.Context, pid uint32, shellcode []byte, _ time.Duration) (capabilityResult, error) {
	return bytesPayloadResult("inject", map[string]any{
		"supported":       false,
		"os":              runtime.GOOS,
		"pid":             pid,
		"shellcode_bytes": len(shellcode),
		"note":            "remote process injection is only supported on Windows targets",
	})
}
