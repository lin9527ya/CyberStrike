//go:build windows

package main

import (
	"context"
	"strings"

	"golang.org/x/sys/windows/registry"
)

func softwareEnumEnumKey(ctx context.Context, root registry.Key, path, arch string, out *[]softwarePackage) {
	k, err := registry.OpenKey(root, path, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		return
	}
	defer k.Close()
	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return
		}
		sk, err := registry.OpenKey(k, name, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		displayName, _, derr := sk.GetStringValue("DisplayName")
		if derr != nil || strings.TrimSpace(displayName) == "" {
			_ = sk.Close()
			continue
		}
		if sc, _, serr := sk.GetIntegerValue("SystemComponent"); serr == nil && sc == 1 {
			_ = sk.Close()
			continue
		}
		if parent, _, perr := sk.GetStringValue("ParentKeyName"); perr == nil && strings.TrimSpace(parent) != "" {
			_ = sk.Close()
			continue
		}
		version, _, _ := sk.GetStringValue("DisplayVersion")
		publisher, _, _ := sk.GetStringValue("Publisher")
		_ = sk.Close()
		*out = append(*out, softwarePackage{
			Name: displayName, Version: version, Publisher: publisher, Arch: arch, Source: "registry",
		})
	}
}

func softwareEnumPlatform(ctx context.Context, maxItems int) (capabilityResult, error) {
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	var packages []softwarePackage
	softwareEnumEnumKey(ctx, registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, "amd64", &packages)
	softwareEnumEnumKey(ctx, registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`, "x86", &packages)
	softwareEnumEnumKey(ctx, registry.CURRENT_USER, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, "amd64", &packages)
	return softwareEnumResult("windows", []string{"registry"}, packages, maxItems)
}
