//go:build windows && amd64

package main

import (
	"context"
	"fmt"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/bofpe"
)

func bofPEPlatform(ctx context.Context, data []byte, args, entry string) (capabilityResult, error) {
	return runWithWatchdog(ctx, func() (capabilityResult, error) {
		mod, err := bofpe.Load(data)
		if err != nil {
			return capabilityResult{}, err
		}
		defer mod.Close()
		started := time.Now()
		res, err := mod.Call(bofpe.Options{Entry: entry, Args: args})
		if err != nil {
			return capabilityResult{}, err
		}
		if err := ctx.Err(); err != nil {
			return capabilityResult{}, err
		}
		return bytesPayloadResult("bof_pe", map[string]any{
			"supported":    true,
			"os":           "windows",
			"arch":         "amd64",
			"entry":        res.Entry,
			"return_value": res.ReturnValue,
			"image_base":   fmt.Sprintf("0x%x", res.ImageBase),
			"image_size":   res.ImageSize,
			"relocations":  res.Relocations,
			"imports":      res.Imports,
			"args_len":     len(args),
			"duration_ms":  time.Since(started).Milliseconds(),
		})
	})
}
