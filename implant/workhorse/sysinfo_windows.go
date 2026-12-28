//go:build windows

package main

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

var (
	sysKernel32              = windows.NewLazySystemDLL("kernel32.dll")
	procGlobalMemoryStatusEx = sysKernel32.NewProc("GlobalMemoryStatusEx")
	procGetTickCount64       = sysKernel32.NewProc("GetTickCount64")
)

type memoryStatusEx struct {
	length               uint32
	memoryLoad           uint32
	totalPhys            uint64
	availPhys            uint64
	totalPageFile        uint64
	availPageFile        uint64
	totalVirtual         uint64
	availVirtual         uint64
	availExtendedVirtual uint64
}

func runSysInfo(ctx context.Context) (capabilityResult, error) {
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	hostname, _ := os.Hostname()
	osVersion := runtime.GOOS
	if v := windows.RtlGetVersion(); v != nil {
		osVersion = fmt.Sprintf("%d.%d.%d", v.MajorVersion, v.MinorVersion, v.BuildNumber)
	}
	domain := os.Getenv("USERDNSDOMAIN")
	if domain == "" {
		domain = os.Getenv("USERDOMAIN")
	}
	info := &pb.SysInfoResult{
		Hostname:  hostname,
		OsFamily:  "windows",
		OsVersion: osVersion,
		Kernel:    osVersion,
		Arch:      runtime.GOARCH,
		Domain:    domain,
		CpuModel:  os.Getenv("PROCESSOR_IDENTIFIER"),
		CpuCount:  uint32(runtime.NumCPU()),
	}
	var ms memoryStatusEx
	ms.length = uint32(unsafe.Sizeof(ms))
	if r, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&ms))); r != 0 {
		info.MemoryTotalBytes = ms.totalPhys
	}
	if r, _, _ := procGetTickCount64.Call(); r != 0 {
		uptime := time.Duration(r) * time.Millisecond
		info.UptimeSec = uint64(uptime.Seconds())
		info.BootTime = timestamppb.New(time.Now().Add(-uptime).UTC())
	}
	return capabilityResult{msg: info, typeName: "cyberstrike.v1.SysInfoResult"}, nil
}
