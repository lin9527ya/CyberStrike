//go:build !linux && !windows

package main

import (
	"context"
	"runtime"
)

func firewallEnumPlatform(_ context.Context, _ int) (capabilityResult, error) {
	return bytesPayloadResult("firewall_enum", map[string]any{
		"supported": false,
		"os":        runtime.GOOS,
		"note":      "firewall enumeration is only supported on Linux and Windows targets",
	})
}
