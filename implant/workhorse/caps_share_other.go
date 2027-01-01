//go:build !linux && !windows

package main

import (
	"context"
	"runtime"
)

func shareEnumPlatform(_ context.Context, _ int) (capabilityResult, error) {
	return bytesPayloadResult("share_enum", map[string]any{
		"supported": false,
		"os":        runtime.GOOS,
		"note":      "share enumeration is only supported on Linux and Windows targets",
	})
}
