//go:build linux

package main

import (
	"testing"
	"time"
)

func TestSysInfoLinuxParsers(t *testing.T) {
	osRelease := "NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nID=ubuntu\n"
	if got := osReleaseValue(osRelease, "PRETTY_NAME"); got != "Ubuntu 24.04.1 LTS" {
		t.Fatalf("osReleaseValue = %q", got)
	}
	if got := osReleaseValue(osRelease, "MISSING"); got != "" {
		t.Fatalf("missing key = %q, want empty", got)
	}
	cpuinfo := "processor\t: 0\nvendor_id\t: GenuineIntel\nmodel name\t: Test CPU @ 2.00GHz\n\n"
	if got := cpuModelLinux(cpuinfo); got != "Test CPU @ 2.00GHz" {
		t.Fatalf("cpuModelLinux = %q", got)
	}
	meminfo := "MemTotal:        2048000 kB\nMemFree:         1000 kB\n"
	if got := memTotalLinux(meminfo); got != 2048000*1024 {
		t.Fatalf("memTotalLinux = %d", got)
	}
	uptime := uptimeLinux("12345.67 999.00\n")
	if uptime < 12345*time.Second || uptime > 12346*time.Second {
		t.Fatalf("uptimeLinux = %v", uptime)
	}
	if uptimeLinux("garbage") != 0 {
		t.Fatal("garbage uptime should be zero")
	}
}
