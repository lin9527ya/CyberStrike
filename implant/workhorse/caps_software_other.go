//go:build !linux && !windows

package main

import (
	"context"
	"runtime"
)

func softwareEnumPlatform(_ context.Context, _ int) (capabilityResult, error) {
	return bytesPayloadResult("software_enum", map[string]any{
		"supported": false,
		"os":        runtime.GOOS,
		"note":      "software enumeration is only supported on Linux and Windows targets",
	})
}
