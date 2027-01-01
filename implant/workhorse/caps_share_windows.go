//go:build windows

package main

import (
	"context"
	"unsafe"

	"golang.org/x/sys/windows"
)

type windowsShareInfo1 struct {
	Netname *uint16
	Type    uint32
	_       uint32
	Remark  *uint16
}

var (
	modNetapi32          = windows.NewLazySystemDLL("netapi32.dll")
	procNetShareEnum     = modNetapi32.NewProc("NetShareEnum")
	procNetApiBufferFree = modNetapi32.NewProc("NetApiBufferFree")
)

func shareWindowsTypeName(t uint32) string {
	switch t & 0xffff {
	case 0:
		return "disk"
	case 1:
		return "print"
	case 2:
		return "device"
	case 3:
		return "ipc"
	default:
		return "unknown"
	}
}

func shareEnumPlatform(ctx context.Context, maxItems int) (capabilityResult, error) {
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	var sources []string
	var shares []shareEntry
	succeeded := false
	var resume uint32
	for page := 0; page < 32; page++ {
		if err := ctx.Err(); err != nil {
			return capabilityResult{}, err
		}
		var buf *windowsShareInfo1
		var entriesRead, totalEntries uint32
		status, _, _ := procNetShareEnum.Call(
			0, 1, uintptr(unsafe.Pointer(&buf)), 0xffffffff,
			uintptr(unsafe.Pointer(&entriesRead)), uintptr(unsafe.Pointer(&totalEntries)),
			uintptr(unsafe.Pointer(&resume)),
		)
		if status == 0 || status == 234 {
			succeeded = true
		}
		if buf != nil {
			if entriesRead > 0 {
				infos := unsafe.Slice(buf, int(entriesRead))
				for _, info := range infos {
					name := ""
					if info.Netname != nil {
						name = windows.UTF16PtrToString(info.Netname)
					}
					remark := ""
					if info.Remark != nil {
						remark = windows.UTF16PtrToString(info.Remark)
					}
					if name == "" {
						continue
					}
					shares = append(shares, shareEntry{
						Source:   "windows_smb",
						Name:     name,
						Comment:  remark,
						Type:     shareWindowsTypeName(info.Type),
						Protocol: "smb",
						Access:   "unknown",
						Enabled:  true,
					})
					if len(shares) > 8192 {
						break
					}
				}
			}
			procNetApiBufferFree.Call(uintptr(unsafe.Pointer(buf)))
		}
		if status != 234 || page == 31 {
			break
		}
	}
	if succeeded {
		sources = append(sources, "windows_smb")
	}
	return shareEnumResult("windows", sources, shares, maxItems)
}
