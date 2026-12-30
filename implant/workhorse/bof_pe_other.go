//go:build !windows || !amd64

package main

import (
	"context"
	"runtime"
)

func bofPEPlatform(_ context.Context, data []byte, args, entry string) (capabilityResult, error) {
	return bytesPayloadResult("bof_pe", map[string]any{
		"supported": false,
		"os":        runtime.GOOS,
		"arch":      runtime.GOARCH,
		"entry":     entry,
		"args_len":  len(args),
		"image_len": len(data),
		"note":      "BOF-PE in-memory loading is only supported on windows/amd64 targets",
	})
}
