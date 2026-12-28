//go:build linux

package main

import (
	"context"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func runSysInfo(ctx context.Context) (capabilityResult, error) {
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	hostname, _ := os.Hostname()
	info := &pb.SysInfoResult{
		Hostname:         hostname,
		OsFamily:         "linux",
		OsVersion:        osReleaseValue(readTrimmed("/etc/os-release"), "PRETTY_NAME"),
		Kernel:           readTrimmed("/proc/sys/kernel/osrelease"),
		Arch:             runtime.GOARCH,
		Domain:           readTrimmed("/proc/sys/kernel/domainname"),
		CpuModel:         cpuModelLinux(readTrimmed("/proc/cpuinfo")),
		CpuCount:         uint32(runtime.NumCPU()),
		MemoryTotalBytes: memTotalLinux(readTrimmed("/proc/meminfo")),
	}
	if info.Domain == "(none)" {
		info.Domain = ""
	}
	if uptime := uptimeLinux(readTrimmed("/proc/uptime")); uptime > 0 {
		info.UptimeSec = uint64(uptime.Seconds())
		info.BootTime = timestamppb.New(time.Now().Add(-uptime).UTC())
	}
	return capabilityResult{msg: info, typeName: "cyberstrike.v1.SysInfoResult"}, nil
}

func osReleaseValue(content, key string) string {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(k) != key {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		return v
	}
	return ""
}

func cpuModelLinux(cpuinfo string) string {
	for _, line := range strings.Split(cpuinfo, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "model name", "Hardware", "Processor":
			if s := strings.TrimSpace(v); s != "" {
				if len(s) > 200 {
					s = s[:200]
				}
				return s
			}
		}
	}
	return ""
}

func memTotalLinux(meminfo string) uint64 {
	for _, line := range strings.Split(meminfo, "\n") {
		if !strings.HasPrefix(line, "MemTotal:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return 0
		}
		kb, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return 0
		}
		return kb * 1024
	}
	return 0
}

func uptimeLinux(content string) time.Duration {
	fields := strings.Fields(content)
	if len(fields) == 0 {
		return 0
	}
	secs, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || secs <= 0 {
		return 0
	}
	return time.Duration(secs * float64(time.Second))
}
