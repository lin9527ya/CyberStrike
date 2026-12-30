//go:build linux

package main

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"sort"
	"strings"
	"syscall"
)

func processControlPlatform(ctx context.Context, pid uint32, action string) (capabilityResult, error) {
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	var sig syscall.Signal
	switch action {
	case "kill":
		sig = syscall.SIGTERM
	case "force_kill":
		sig = syscall.SIGKILL
	case "suspend":
		sig = syscall.SIGSTOP
	case "resume":
		sig = syscall.SIGCONT
	default:
		return capabilityResult{}, fmt.Errorf("%w: unsupported process action %q", errInvalidParams, action)
	}
	if err := syscall.Kill(int(pid), sig); err != nil {
		return capabilityResult{}, fmt.Errorf("process_control: kill(%d, %s): %w", pid, sig, err)
	}
	out := map[string]any{
		"supported": true, "os": runtime.GOOS, "pid": pid, "action": action, "signal": sig.String(),
	}
	switch action {
	case "kill", "force_kill":
		out["terminated"] = true
	case "suspend":
		out["suspended"] = true
	case "resume":
		out["resumed"] = true
	}
	return bytesPayloadResult("process_control", out)
}

func serviceEnumPlatform(ctx context.Context) (capabilityResult, error) {
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	dirs := []string{
		"/etc/systemd/system", "/lib/systemd/system", "/run/systemd/system",
		"/etc/init.d", "/etc/rc.d/init.d",
	}
	seen := map[string]bool{}
	names := make([]string, 0)
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, ent := range entries {
			name := ent.Name()
			if strings.HasPrefix(name, ".") {
				continue
			}
			if strings.Contains(dir, "systemd") && !ent.IsDir() && !strings.HasSuffix(name, ".service") && !strings.HasSuffix(name, ".socket") && !strings.HasSuffix(name, ".timer") {
				continue
			}
			if strings.Contains(dir, "init.d") && !ent.IsDir() && strings.HasSuffix(name, ".sh") {
				continue
			}
			if !seen[name] {
				seen[name] = true
				names = append(names, name)
			}
		}
	}
	sort.Strings(names)
	if len(names) > 256 {
		names = names[:256]
	}
	services := make([]map[string]any, 0, len(names))
	for _, name := range names {
		services = append(services, map[string]any{"name": name, "state": "present"})
	}
	return bytesPayloadResult("service_enum", map[string]any{
		"supported": true, "os": runtime.GOOS, "services": services, "count": len(services),
	})
}

func registryWritePlatform(_ context.Context, _, regPath, name, valueType, _ string) (capabilityResult, error) {
	return bytesPayloadResult("registry_write", map[string]any{
		"supported": false, "os": runtime.GOOS, "path": regPath, "name": name, "value_type": valueType,
		"note": "Windows registry write is only supported on Windows targets",
	})
}

func registryDeletePlatform(_ context.Context, _, regPath, name string) (capabilityResult, error) {
	return bytesPayloadResult("registry_delete", map[string]any{
		"supported": false, "os": runtime.GOOS, "path": regPath, "name": name,
		"note": "Windows registry delete is only supported on Windows targets",
	})
}

func screenshotPlatform(_ context.Context, _, _ int) (capabilityResult, error) {
	return bytesPayloadResult("screenshot", map[string]any{
		"supported": false, "os": runtime.GOOS,
		"note": "screenshot capture is only supported on Windows targets",
	})
}

func clipboardPlatform(_ context.Context, action, _ string) (capabilityResult, error) {
	return bytesPayloadResult("clipboard", map[string]any{
		"supported": false, "os": runtime.GOOS, "action": action,
		"note": "clipboard access is only supported on Windows targets",
	})
}

func tokenImpersonatePlatform(_ context.Context, pid uint32, action string) (capabilityResult, error) {
	return bytesPayloadResult("token_impersonate", map[string]any{
		"supported": false, "os": runtime.GOOS, "pid": pid, "action": action,
		"note": "Windows token impersonation is only supported on Windows targets",
	})
}
