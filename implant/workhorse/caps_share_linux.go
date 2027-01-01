//go:build linux

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
)

func shareEnumPlatform(ctx context.Context, maxItems int) (capabilityResult, error) {
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	var sources []string
	var shares []shareEntry
	if data, ok := readSoftwareFile("/etc/samba/smb.conf"); ok {
		sources = append(sources, "samba")
		shares = append(shares, parseSambaShares(string(data))...)
	}
	if data, ok := readSoftwareFile("/etc/exports"); ok {
		sources = append(sources, "nfs")
		shares = append(shares, parseNFSExports(string(data))...)
	}
	if entries, err := os.ReadDir("/etc/exports.d"); err == nil {
		files := 0
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return capabilityResult{}, err
			}
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".exports") {
				continue
			}
			if files >= 64 {
				break
			}
			files++
			if data, ok := readSoftwareFile(filepath.Join("/etc/exports.d", entry.Name())); ok {
				sources = append(sources, "nfs")
				shares = append(shares, parseNFSExports(string(data))...)
			}
		}
	}
	return shareEnumResult("linux", sources, shares, maxItems)
}
