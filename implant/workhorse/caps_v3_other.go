//go:build !windows && !linux

package main

import (
	"context"
	"runtime"
)

func processControlPlatform(_ context.Context, pid uint32, action string) (capabilityResult, error) {
	return bytesPayloadResult("process_control", map[string]any{
		"supported": false, "os": runtime.GOOS, "pid": pid, "action": action,
		"note": "process control is only supported on Linux and Windows targets",
	})
}

func serviceEnumPlatform(_ context.Context) (capabilityResult, error) {
	return bytesPayloadResult("service_enum", map[string]any{
		"supported": false, "os": runtime.GOOS,
		"note": "service enumeration is only supported on Linux and Windows targets",
	})
}

func registryWritePlatform(_ context.Context, _, regPath, name, valueType, _ string) (capabilityResult, error) {
	return bytesPayloadResult("registry_write", map[string]any{
		"supported": false, "os": runtime.GOOS, "path": regPath, "name": name, "value_type": valueType,
	})
}

func registryDeletePlatform(_ context.Context, _, regPath, name string) (capabilityResult, error) {
	return bytesPayloadResult("registry_delete", map[string]any{
		"supported": false, "os": runtime.GOOS, "path": regPath, "name": name,
	})
}

func screenshotPlatform(_ context.Context, _, _ int) (capabilityResult, error) {
	return bytesPayloadResult("screenshot", map[string]any{"supported": false, "os": runtime.GOOS})
}

func clipboardPlatform(_ context.Context, action, _ string) (capabilityResult, error) {
	return bytesPayloadResult("clipboard", map[string]any{"supported": false, "os": runtime.GOOS, "action": action})
}

func tokenImpersonatePlatform(_ context.Context, pid uint32, action string) (capabilityResult, error) {
	return bytesPayloadResult("token_impersonate", map[string]any{
		"supported": false, "os": runtime.GOOS, "pid": pid, "action": action,
	})
}
