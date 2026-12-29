//go:build windows

package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

var (
	advapi32           = syscall.NewLazyDLL("advapi32.dll")
	procRegOpenKeyExW  = advapi32.NewProc("RegOpenKeyExW")
	procRegQueryValueW = advapi32.NewProc("RegQueryValueExW")
	procRegEnumKeyExW  = advapi32.NewProc("RegEnumKeyExW")
	procRegCloseKey    = advapi32.NewProc("RegCloseKey")
)

const (
	hkeyClassesRoot  = uintptr(0x80000000)
	hkeyCurrentUser  = uintptr(0x80000001)
	hkeyLocalMachine = uintptr(0x80000002)
	hkeyCurrentConf  = uintptr(0x80000005)
	hkeyUsers        = uintptr(0x80000003)
	keyRead          = 0x20019
)

func hiveHandle(hive string) (uintptr, bool) {
	switch strings.ToUpper(strings.TrimSpace(hive)) {
	case "HKLM", "HKEY_LOCAL_MACHINE":
		return hkeyLocalMachine, true
	case "HKCU", "HKEY_CURRENT_USER":
		return hkeyCurrentUser, true
	case "HKCR", "HKEY_CLASSES_ROOT":
		return hkeyClassesRoot, true
	case "HKU", "HKEY_USERS":
		return hkeyUsers, true
	case "HKCC", "HKEY_CURRENT_CONFIG":
		return hkeyCurrentConf, true
	default:
		return 0, false
	}
}

func queryRegistryPlatform(ctx context.Context, hive, path, name string) (capabilityResult, error) {
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	h, ok := hiveHandle(hive)
	if !ok {
		return capabilityResult{}, fmt.Errorf("%w: unsupported hive %q", errInvalidParams, hive)
	}
	subkey, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return capabilityResult{}, err
	}
	var key uintptr
	ret, _, _ := procRegOpenKeyExW.Call(h, uintptr(unsafe.Pointer(subkey)), 0, keyRead, uintptr(unsafe.Pointer(&key)))
	if ret != 0 {
		return capabilityResult{}, fmt.Errorf("RegOpenKeyExW failed with code %d", ret)
	}
	defer procRegCloseKey.Call(key)

	if name != "" {
		vname, err := syscall.UTF16PtrFromString(name)
		if err != nil {
			return capabilityResult{}, err
		}
		var valType uint32
		var bufSize uint32 = 2048
		buf := make([]uint16, bufSize/2)
		r, _, _ := procRegQueryValueW.Call(key, uintptr(unsafe.Pointer(vname)), 0, uintptr(unsafe.Pointer(&valType)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&bufSize)))
		if r != 0 {
			return capabilityResult{}, fmt.Errorf("RegQueryValueExW failed with code %d", r)
		}
		val := syscall.UTF16ToString(buf)
		return bytesPayloadResult("reg_value", map[string]any{
			"hive": hive, "path": path, "name": name, "type": valType, "value": val,
		})
	}

	var subkeys []string
	for idx := uint32(0); idx < 256; idx++ {
		nameBuf := make([]uint16, 256)
		nameLen := uint32(len(nameBuf))
		r, _, _ := procRegEnumKeyExW.Call(key, uintptr(idx), uintptr(unsafe.Pointer(&nameBuf[0])), uintptr(unsafe.Pointer(&nameLen)), 0, 0, 0, 0)
		if r != 0 {
			break
		}
		subkeys = append(subkeys, syscall.UTF16ToString(nameBuf[:nameLen]))
	}
	return bytesPayloadResult("reg_query", map[string]any{
		"hive": hive, "path": path, "subkeys": subkeys, "subkey_count": len(subkeys),
	})
}

func enumPersistencePlatform(ctx context.Context) (capabilityResult, error) {
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	entries := []string{}
	for _, root := range []string{`C:\Windows\System32\Tasks`, `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp`} {
		items, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for i, it := range items {
			if i >= 128 {
				break
			}
			entries = append(entries, root+`\`+it.Name())
		}
	}
	return bytesPayloadResult("persistence_enum", map[string]any{
		"os": "windows", "entries": entries, "count": len(entries),
	})
}

func credEnumPlatform(_ context.Context, home string, out map[string]any) (capabilityResult, error) {
	if home != "" {
		credsDir := home + `\.ssh`
		files := []string{}
		if items, err := os.ReadDir(credsDir); err == nil {
			for _, it := range items {
				files = append(files, credsDir+`\`+it.Name())
			}
		}
		out["ssh_files"] = files
	}
	return bytesPayloadResult("cred_enum", out)
}
