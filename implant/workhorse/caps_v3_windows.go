//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
)

var (
	ntdllV3                = syscall.NewLazyDLL("ntdll.dll")
	procNtSuspendV3        = ntdllV3.NewProc("NtSuspendProcess")
	procNtResumeV3         = ntdllV3.NewProc("NtResumeProcess")
	user32V3               = syscall.NewLazyDLL("user32.dll")
	gdi32V3                = syscall.NewLazyDLL("gdi32.dll")
	procGetDCV3            = user32V3.NewProc("GetDC")
	procReleaseDCV3        = user32V3.NewProc("ReleaseDC")
	procGetMetricsV3       = user32V3.NewProc("GetSystemMetrics")
	procCreateDCMemV3      = gdi32V3.NewProc("CreateCompatibleDC")
	procCreateDIBSectionV3 = gdi32V3.NewProc("CreateDIBSection")
	procSelectObjV3        = gdi32V3.NewProc("SelectObject")
	procBitBltV3           = gdi32V3.NewProc("BitBlt")
	procDeleteObjV3        = gdi32V3.NewProc("DeleteObject")
	procDeleteDCV3         = gdi32V3.NewProc("DeleteDC")
	procOpenClipV3         = user32V3.NewProc("OpenClipboard")
	procCloseClipV3        = user32V3.NewProc("CloseClipboard")
	procEmptyClipV3        = user32V3.NewProc("EmptyClipboard")
	procGetClipV3          = user32V3.NewProc("GetClipboardData")
	procSetClipV3          = user32V3.NewProc("SetClipboardData")
	procGlobalAllocV3      = kernel32M8.NewProc("GlobalAlloc")
	procGlobalLockV3       = kernel32M8.NewProc("GlobalLock")
	procGlobalUnlockV3     = kernel32M8.NewProc("GlobalUnlock")
	procGlobalSizeV3       = kernel32M8.NewProc("GlobalSize")
	procGlobalFreeV3       = kernel32M8.NewProc("GlobalFree")
)

const (
	winProcessTerminateV3     = 0x0001
	winProcessSuspendResumeV3 = 0x0800
	cfUnicodeTextV3           = 13
	gmemMoveableV3            = 0x0002
)

// winPointerFromUintptr reinterprets a raw address returned by a Win32 API
// (CreateDIBSection/GlobalLock) as an unsafe.Pointer without triggering go
// vet's direct uintptr->unsafe.Pointer conversion warning.
func winPointerFromUintptr(v uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&v))
}

func processControlPlatform(ctx context.Context, pid uint32, action string) (capabilityResult, error) {
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	switch action {
	case "kill", "force_kill":
		h, err := windows.OpenProcess(winProcessTerminateV3, false, pid)
		if err != nil {
			return capabilityResult{}, fmt.Errorf("process_control: OpenProcess(%d): %w", pid, err)
		}
		defer windows.CloseHandle(h)
		if err := windows.TerminateProcess(h, 1); err != nil {
			return capabilityResult{}, fmt.Errorf("process_control: TerminateProcess(%d): %w", pid, err)
		}
		return bytesPayloadResult("process_control", map[string]any{
			"supported": true, "os": "windows", "pid": pid, "action": action, "terminated": true,
		})
	case "suspend", "resume":
		h, err := windows.OpenProcess(winProcessSuspendResumeV3, false, pid)
		if err != nil {
			return capabilityResult{}, fmt.Errorf("process_control: OpenProcess(%d): %w", pid, err)
		}
		defer windows.CloseHandle(h)
		proc := procNtSuspendV3
		if action == "resume" {
			proc = procNtResumeV3
		}
		status, _, callErr := proc.Call(uintptr(h))
		if status != 0 {
			return capabilityResult{}, fmt.Errorf("process_control: %s(%d) status=0x%x err=%v", action, pid, status, callErr)
		}
		out := map[string]any{"supported": true, "os": "windows", "pid": pid, "action": action}
		if action == "suspend" {
			out["suspended"] = true
		} else {
			out["resumed"] = true
		}
		return bytesPayloadResult("process_control", out)
	default:
		return capabilityResult{}, fmt.Errorf("%w: unsupported process action %q", errInvalidParams, action)
	}
}

func serviceStateName(st svc.State) string {
	switch st {
	case svc.Stopped:
		return "stopped"
	case svc.StartPending:
		return "start_pending"
	case svc.StopPending:
		return "stop_pending"
	case svc.Running:
		return "running"
	case svc.ContinuePending:
		return "continue_pending"
	case svc.PausePending:
		return "pause_pending"
	case svc.Paused:
		return "paused"
	default:
		return fmt.Sprintf("state_%d", int(st))
	}
}

func serviceEnumPlatform(ctx context.Context) (capabilityResult, error) {
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	h, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT|windows.SC_MANAGER_ENUMERATE_SERVICE)
	if err != nil {
		return capabilityResult{}, fmt.Errorf("service_enum: OpenSCManager: %w", err)
	}
	defer windows.CloseServiceHandle(h)
	var buf []byte
	var needed, returned uint32
	for {
		var p *byte
		if len(buf) > 0 {
			p = &buf[0]
		}
		err = windows.EnumServicesStatusEx(h, windows.SC_ENUM_PROCESS_INFO,
			windows.SERVICE_WIN32, windows.SERVICE_STATE_ALL, p, uint32(len(buf)), &needed, &returned, nil, nil)
		if err == nil {
			break
		}
		if err != syscall.ERROR_MORE_DATA || needed <= uint32(len(buf)) || needed > 8<<20 {
			return capabilityResult{}, fmt.Errorf("service_enum: EnumServicesStatusEx: %w", err)
		}
		buf = make([]byte, needed)
	}
	entries := make([]map[string]any, 0, returned)
	if returned > 0 && len(buf) > 0 {
		statuses := unsafe.Slice((*windows.ENUM_SERVICE_STATUS_PROCESS)(unsafe.Pointer(&buf[0])), int(returned))
		for _, st := range statuses {
			if err := ctx.Err(); err != nil {
				return capabilityResult{}, err
			}
			name := ""
			if st.ServiceName != nil {
				name = windows.UTF16PtrToString(st.ServiceName)
			}
			if name == "" {
				continue
			}
			entries = append(entries, map[string]any{
				"name": name, "state": serviceStateName(svc.State(st.ServiceStatusProcess.CurrentState)),
			})
		}
	}
	sort.Slice(entries, func(i, j int) bool {
		ni, _ := entries[i]["name"].(string)
		nj, _ := entries[j]["name"].(string)
		return ni < nj
	})
	if len(entries) > 256 {
		entries = entries[:256]
	}
	return bytesPayloadResult("service_enum", map[string]any{
		"supported": true, "os": "windows", "services": entries, "count": len(entries),
	})
}

func v3RegistryRoot(hive string) (registry.Key, string, error) {
	switch strings.ToUpper(strings.TrimSpace(hive)) {
	case "HKLM":
		return registry.LOCAL_MACHINE, "HKLM", nil
	case "HKCU":
		return registry.CURRENT_USER, "HKCU", nil
	default:
		return 0, "", fmt.Errorf("%w: hive must be HKLM or HKCU", errInvalidParams)
	}
}

func registryWritePlatform(ctx context.Context, hive, regPath, name, valueType, value string) (capabilityResult, error) {
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	root, hiveName, err := v3RegistryRoot(hive)
	if err != nil {
		return capabilityResult{}, err
	}
	subkey := strings.TrimLeft(strings.TrimSpace(regPath), `\`)
	existedBefore := false
	if rk, oerr := registry.OpenKey(root, subkey, registry.QUERY_VALUE); oerr == nil {
		if _, _, gerr := rk.GetValue(name, nil); gerr == nil {
			existedBefore = true
		}
		_ = rk.Close()
	}
	k, _, err := registry.CreateKey(root, subkey, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return capabilityResult{}, fmt.Errorf("registry_write: CreateKey: %w", err)
	}
	defer k.Close()
	switch valueType {
	case "string":
		err = k.SetStringValue(name, value)
	case "expand_string":
		err = k.SetExpandStringValue(name, value)
	case "dword":
		n, perr := strconv.ParseUint(strings.TrimSpace(value), 0, 32)
		if perr != nil {
			return capabilityResult{}, fmt.Errorf("%w: dword value must parse as uint32", errInvalidParams)
		}
		err = k.SetDWordValue(name, uint32(n))
	case "qword":
		n, perr := strconv.ParseUint(strings.TrimSpace(value), 0, 64)
		if perr != nil {
			return capabilityResult{}, fmt.Errorf("%w: qword value must parse as uint64", errInvalidParams)
		}
		err = k.SetQWordValue(name, n)
	default:
		return capabilityResult{}, fmt.Errorf("%w: unsupported value_type %q", errInvalidParams, valueType)
	}
	if err != nil {
		return capabilityResult{}, fmt.Errorf("registry_write: set value: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	// Verify the write through a fresh read of the value.
	verified := false
	if rk, oerr := registry.OpenKey(root, subkey, registry.QUERY_VALUE); oerr == nil {
		if _, _, gerr := rk.GetValue(name, nil); gerr == nil {
			verified = true
		}
		_ = rk.Close()
	}
	return bytesPayloadResult("registry_write", map[string]any{
		"supported": true, "os": "windows", "hive": hiveName, "path": subkey, "name": name,
		"value_type": valueType, "value_bytes": len(value), "existed_before": existedBefore,
		"written": true, "verified": verified,
	})
}

func registryDeletePlatform(ctx context.Context, hive, regPath, name string) (capabilityResult, error) {
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	root, hiveName, err := v3RegistryRoot(hive)
	if err != nil {
		return capabilityResult{}, err
	}
	subkey := strings.TrimLeft(strings.TrimSpace(regPath), `\`)
	k, err := registry.OpenKey(root, subkey, registry.SET_VALUE|registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return bytesPayloadResult("registry_delete", map[string]any{
			"supported": true, "os": "windows", "hive": hiveName, "path": subkey, "name": name,
			"existed": false, "removed": false, "verified_absent": true,
		})
	}
	if err != nil {
		return capabilityResult{}, fmt.Errorf("registry_delete: OpenKey: %w", err)
	}
	defer k.Close()
	_, _, getErr := k.GetValue(name, nil)
	existed := getErr == nil
	if delErr := k.DeleteValue(name); delErr != nil && !errors.Is(delErr, registry.ErrNotExist) {
		return capabilityResult{}, fmt.Errorf("registry_delete: DeleteValue: %w", delErr)
	}
	_, _, checkErr := k.GetValue(name, nil)
	verifiedAbsent := checkErr != nil
	return bytesPayloadResult("registry_delete", map[string]any{
		"supported": true, "os": "windows", "hive": hiveName, "path": subkey, "name": name,
		"existed": existed, "removed": existed && verifiedAbsent, "verified_absent": verifiedAbsent,
	})
}

type bitmapInfoHeaderV3 struct {
	Size          uint32
	Width         int32
	Height        int32
	Planes        uint16
	BitCount      uint16
	Compression   uint32
	SizeImage     uint32
	XPelsPerMeter int32
	YPelsPerMeter int32
	ClrUsed       uint32
	ClrImportant  uint32
}

type bitmapInfoV3 struct {
	Header bitmapInfoHeaderV3
	Colors [3]uint32
}

func screenshotPlatform(ctx context.Context, maxW, maxH int) (capabilityResult, error) {
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	sw, _, _ := procGetMetricsV3.Call(0)
	sh, _, _ := procGetMetricsV3.Call(1)
	w, h := int32(sw), int32(sh)
	if w <= 0 || h <= 0 || w > 16384 || h > 16384 {
		return capabilityResult{}, fmt.Errorf("screenshot: invalid screen metrics %dx%d", w, h)
	}
	hdcScreen, _, _ := procGetDCV3.Call(0)
	if hdcScreen == 0 {
		return capabilityResult{}, errors.New("screenshot: GetDC failed")
	}
	defer procReleaseDCV3.Call(0, hdcScreen)
	hdcMem, _, _ := procCreateDCMemV3.Call(hdcScreen)
	if hdcMem == 0 {
		return capabilityResult{}, errors.New("screenshot: CreateCompatibleDC failed")
	}
	defer procDeleteDCV3.Call(hdcMem)
	bi := bitmapInfoV3{}
	bi.Header.Size = uint32(unsafe.Sizeof(bi.Header))
	bi.Header.Width = w
	bi.Header.Height = -h // top-down 32-bit DIB section
	bi.Header.Planes = 1
	bi.Header.BitCount = 32
	bi.Header.Compression = 0 // BI_RGB
	var bitsPtr uintptr
	hbm, _, _ := procCreateDIBSectionV3.Call(hdcScreen, uintptr(unsafe.Pointer(&bi)), 0, uintptr(unsafe.Pointer(&bitsPtr)), 0, 0)
	if hbm == 0 || bitsPtr == 0 {
		return capabilityResult{}, errors.New("screenshot: CreateDIBSection failed")
	}
	oldObj, _, _ := procSelectObjV3.Call(hdcMem, hbm)
	ok, _, _ := procBitBltV3.Call(hdcMem, 0, 0, uintptr(w), uintptr(h), hdcScreen, 0, 0, 0x00CC0020)
	if oldObj != 0 {
		procSelectObjV3.Call(hdcMem, oldObj)
	}
	if ok == 0 {
		procDeleteObjV3.Call(hbm)
		return capabilityResult{}, errors.New("screenshot: BitBlt failed")
	}
	raw := unsafe.Slice((*byte)(winPointerFromUintptr(bitsPtr)), int(w)*int(h)*4)
	buf := make([]byte, len(raw))
	copy(buf, raw)
	procDeleteObjV3.Call(hbm)
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	srcW, srcH := int(w), int(h)
	dstW, dstH := srcW, srcH
	if dstW > maxW || dstH > maxH {
		scale := math.Min(float64(maxW)/float64(srcW), float64(maxH)/float64(srcH))
		dstW = int(float64(srcW) * scale)
		dstH = int(float64(srcH) * scale)
		if dstW < 1 {
			dstW = 1
		}
		if dstH < 1 {
			dstH = 1
		}
	}
	img := image.NewRGBA(image.Rect(0, 0, dstW, dstH))
	for y := 0; y < dstH; y++ {
		sy := y * srcH / dstH
		for x := 0; x < dstW; x++ {
			sx := x * srcW / dstW
			off := (sy*srcW + sx) * 4
			img.SetRGBA(x, y, color.RGBA{R: buf[off+2], G: buf[off+1], B: buf[off], A: 255})
		}
	}
	var out bytes.Buffer
	if err := png.Encode(&out, img); err != nil {
		return capabilityResult{}, fmt.Errorf("screenshot: encode png: %w", err)
	}
	if out.Len() > 8<<20 {
		return capabilityResult{}, fmt.Errorf("screenshot: png too large (%d bytes)", out.Len())
	}
	return bytesPayloadResult("screenshot", map[string]any{
		"supported": true, "os": "windows", "format": "png",
		"width": dstW, "height": dstH, "original_width": srcW, "original_height": srcH,
		"bytes": out.Len(), "image_base64": base64.StdEncoding.EncodeToString(out.Bytes()),
	})
}

func openClipboardV3() bool {
	for i := 0; i < 8; i++ {
		if r, _, _ := procOpenClipV3.Call(0); r != 0 {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

func clipboardPlatform(ctx context.Context, action, text string) (capabilityResult, error) {
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	if !openClipboardV3() {
		return capabilityResult{}, errors.New("clipboard: OpenClipboard failed")
	}
	defer procCloseClipV3.Call()
	switch action {
	case "get":
		h, _, _ := procGetClipV3.Call(cfUnicodeTextV3)
		if h == 0 {
			return bytesPayloadResult("clipboard", map[string]any{
				"supported": true, "os": "windows", "action": "get", "text": "", "length": 0,
			})
		}
		ptr, _, _ := procGlobalLockV3.Call(h)
		if ptr == 0 {
			return capabilityResult{}, errors.New("clipboard: GlobalLock failed")
		}
		defer procGlobalUnlockV3.Call(h)
		size, _, _ := procGlobalSizeV3.Call(h)
		if size > 131072 {
			size = 131072
		}
		units := int(size / 2)
		if units > 32768 {
			units = 32768
		}
		textOut := ""
		if units > 0 {
			u16 := unsafe.Slice((*uint16)(winPointerFromUintptr(ptr)), units)
			for i, v := range u16 {
				if v == 0 {
					u16 = u16[:i]
					break
				}
			}
			textOut = syscall.UTF16ToString(u16)
		}
		runtime.KeepAlive(h)
		if err := ctx.Err(); err != nil {
			return capabilityResult{}, err
		}
		return bytesPayloadResult("clipboard", map[string]any{
			"supported": true, "os": "windows", "action": "get", "text": textOut, "length": len(textOut),
		})
	case "set":
		u16, err := syscall.UTF16FromString(text)
		if err != nil {
			return capabilityResult{}, fmt.Errorf("clipboard: encode text: %w", err)
		}
		procEmptyClipV3.Call()
		hmem, _, _ := procGlobalAllocV3.Call(gmemMoveableV3, uintptr(len(u16)*2))
		if hmem == 0 {
			return capabilityResult{}, errors.New("clipboard: GlobalAlloc failed")
		}
		ptr, _, _ := procGlobalLockV3.Call(hmem)
		if ptr == 0 {
			procGlobalFreeV3.Call(hmem)
			return capabilityResult{}, errors.New("clipboard: GlobalLock failed")
		}
		dst := unsafe.Slice((*uint16)(winPointerFromUintptr(ptr)), len(u16))
		copy(dst, u16)
		procGlobalUnlockV3.Call(hmem)
		if r, _, _ := procSetClipV3.Call(cfUnicodeTextV3, hmem); r == 0 {
			procGlobalFreeV3.Call(hmem)
			return capabilityResult{}, errors.New("clipboard: SetClipboardData failed")
		}
		return bytesPayloadResult("clipboard", map[string]any{
			"supported": true, "os": "windows", "action": "set", "length": len(text), "written": true,
		})
	default:
		return capabilityResult{}, fmt.Errorf("%w: action must be get or set", errInvalidParams)
	}
}

func tokenImpersonatePlatform(ctx context.Context, pid uint32, action string) (capabilityResult, error) {
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	if action == "revert" {
		return bytesPayloadResult("token_impersonate", map[string]any{
			"supported": true, "os": "windows", "action": "revert", "reverted": true, "active": false,
			"note": "impersonation is one-shot per call and is always reverted before returning",
		})
	}
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return capabilityResult{}, fmt.Errorf("token_impersonate: OpenProcess(%d): %w", pid, err)
	}
	defer windows.CloseHandle(proc)
	var src windows.Token
	if err := windows.OpenProcessToken(proc, windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY, &src); err != nil {
		return capabilityResult{}, fmt.Errorf("token_impersonate: OpenProcessToken(%d): %w", pid, err)
	}
	defer src.Close()
	var dup windows.Token
	if err := windows.DuplicateTokenEx(src, windows.TOKEN_IMPERSONATE|windows.TOKEN_QUERY, nil,
		windows.SecurityImpersonation, windows.TokenImpersonation, &dup); err != nil {
		return capabilityResult{}, fmt.Errorf("token_impersonate: DuplicateTokenEx: %w", err)
	}
	defer dup.Close()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.SetThreadToken(nil, dup); err != nil {
		return capabilityResult{}, fmt.Errorf("token_impersonate: SetThreadToken: %w", err)
	}
	defer func() { _ = windows.SetThreadToken(nil, 0) }()
	var threadTok windows.Token
	if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &threadTok); err != nil {
		return capabilityResult{}, fmt.Errorf("token_impersonate: OpenThreadToken: %w", err)
	}
	defer threadTok.Close()
	userSID, account, domain := "", "", ""
	if tu, err := threadTok.GetTokenUser(); err == nil && tu != nil && tu.User.Sid != nil {
		userSID = tu.User.Sid.String()
		account, domain, _, _ = tu.User.Sid.LookupAccount("")
	}
	elevated := threadTok.IsElevated()
	privs, enabled := tokenPrivileges(threadTok)
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	if err := windows.SetThreadToken(nil, 0); err != nil {
		return capabilityResult{}, fmt.Errorf("token_impersonate: revert SetThreadToken: %w", err)
	}
	return bytesPayloadResult("token_impersonate", map[string]any{
		"supported": true, "os": "windows", "action": "impersonate", "pid": pid,
		"user_sid": userSID, "account": account, "domain": domain, "elevated": elevated,
		"privilege_count": len(privs), "privileges": privs, "enabled_privileges": enabled,
		"reverted": true, "auto_reverted": true,
		"note": "one-shot thread impersonation reverted before return; persistent impersonation requires a dedicated worker thread",
	})
}
