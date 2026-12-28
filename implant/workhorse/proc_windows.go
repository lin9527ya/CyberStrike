//go:build windows

package main

import (
	"context"
	"unsafe"

	"golang.org/x/sys/windows"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func platformProcessList(ctx context.Context) (capabilityResult, error) {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return capabilityResult{}, err
	}
	defer windows.CloseHandle(snapshot)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snapshot, &entry); err != nil {
		return capabilityResult{}, err
	}
	var procs []*pb.ProcessInfo
	for {
		if err := ctx.Err(); err != nil {
			return capabilityResult{}, err
		}
		procs = append(procs, &pb.ProcessInfo{
			Pid: entry.ProcessID, Ppid: entry.ParentProcessID,
			Name: windows.UTF16ToString(entry.ExeFile[:]),
		})
		if len(procs) >= 4096 {
			break
		}
		if err := windows.Process32Next(snapshot, &entry); err != nil {
			break
		}
	}
	return capabilityResult{
		msg:      &pb.ProcessListResult{Processes: procs},
		typeName: "cyberstrike.v1.ProcessListResult",
	}, nil
}
