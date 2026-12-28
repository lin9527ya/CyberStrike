//go:build windows

package main

import (
	"context"
	"testing"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func TestRunUsersWindowsSmoke(t *testing.T) {
	res, err := runUsers(context.Background())
	if err != nil {
		t.Fatalf("runUsers: %v", err)
	}
	out, ok := res.msg.(*pb.LocalUsersResult)
	if !ok || len(out.GetUsers()) == 0 {
		t.Fatalf("expected at least one local user, got %v", res.msg)
	}
}

func TestRunSysInfoWindowsSmoke(t *testing.T) {
	res, err := runSysInfo(context.Background())
	if err != nil {
		t.Fatalf("runSysInfo: %v", err)
	}
	out, ok := res.msg.(*pb.SysInfoResult)
	if !ok || out.GetHostname() == "" || out.GetOsVersion() == "" || out.GetCpuCount() == 0 {
		t.Fatalf("incomplete sysinfo: %+v", res.msg)
	}
	if out.GetMemoryTotalBytes() == 0 {
		t.Fatalf("expected non-zero total memory: %+v", out)
	}
}
