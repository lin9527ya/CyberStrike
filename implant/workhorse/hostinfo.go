//go:build linux

package main

import (
	"os"
	"os/user"
	"runtime"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/provision"
)

func collectCheckin(cfg provision.ImplantConfig) *pb.CheckinReport {
	hostname, _ := os.Hostname()
	uid := os.Getuid()
	username := strconv.Itoa(uid)
	if u, err := user.Current(); err == nil && u.Username != "" {
		username = u.Username
	}
	osBuild := readTrimmed("/proc/sys/kernel/osrelease")
	if osBuild == "" {
		osBuild = runtime.GOOS
	}
	machineID := readTrimmed("/etc/machine-id")
	if machineID == "" {
		machineID = readTrimmed("/var/lib/dbus/machine-id")
	}
	integrity := "medium"
	if uid == 0 {
		integrity = "high"
	}
	return &pb.CheckinReport{
		ImplantUuid: cfg.ImplantUUID, Hostname: hostname, OsFamily: "linux", OsBuild: osBuild,
		Arch: runtime.GOARCH, Username: username, Uid: uint32(uid), MachineId: machineID,
		AgentVersion: mutatedAgentVersion(), SleepSec: cfg.SleepSec, JitterPct: cfg.JitterPct,
		IpAddresses: ipv4Addresses(), Integrity: integrity, StartedAt: timestamppb.New(time.Now().UTC()),
	}
}

func readTrimmed(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
