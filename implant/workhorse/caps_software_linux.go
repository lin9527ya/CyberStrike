//go:build linux

package main

import (
	"context"
	"os"
)

func readSoftwareFile(path string) ([]byte, bool) {
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > softwareEnumMaxFile {
		return nil, false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	return data, true
}

func softwareEnumPlatform(ctx context.Context, maxItems int) (capabilityResult, error) {
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	var sources []string
	var packages []softwarePackage
	if data, ok := readSoftwareFile("/var/lib/dpkg/status"); ok {
		sources = append(sources, "dpkg")
		packages = append(packages, parseDpkgStatus(string(data))...)
	}
	if data, ok := readSoftwareFile("/var/lib/apk/db/installed"); ok {
		sources = append(sources, "apk")
		packages = append(packages, parseApkInstalled(string(data))...)
	}
	return softwareEnumResult("linux", sources, packages, maxItems)
}
