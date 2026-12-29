//go:build !windows

package main

import (
	"context"
	"os"
	"strings"
)

func queryRegistryPlatform(_ context.Context, hive, path, _ string) (capabilityResult, error) {
	return bytesPayloadResult("reg_query", map[string]any{
		"supported": false, "os": "linux", "hive": hive, "path": path,
		"note": "Windows registry query is only supported on Windows targets",
	})
}

func enumPersistencePlatform(ctx context.Context) (capabilityResult, error) {
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	entries := []string{}
	paths := []string{
		"/etc/crontab",
		"/etc/cron.d",
		"/var/spool/cron",
		"/etc/systemd/system",
		"/etc/init.d",
	}
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			continue
		}
		if !st.IsDir() {
			entries = append(entries, p)
			continue
		}
		items, err := os.ReadDir(p)
		if err != nil {
			continue
		}
		for i, it := range items {
			if i >= 64 {
				break
			}
			entries = append(entries, strings.TrimRight(p, "/")+"/"+it.Name())
		}
	}
	return bytesPayloadResult("persistence_enum", map[string]any{
		"os": "linux", "entries": entries, "count": len(entries),
	})
}

func credEnumPlatform(_ context.Context, home string, out map[string]any) (capabilityResult, error) {
	_ = home
	return bytesPayloadResult("cred_enum", out)
}
