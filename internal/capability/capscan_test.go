package capability

import (
	"strings"
	"testing"
)

func TestParsePortSpec(t *testing.T) {
	ports, err := ParsePortSpec("443,22,8000-8002,22")
	if err != nil {
		t.Fatalf("ParsePortSpec: %v", err)
	}
	want := []uint16{22, 443, 8000, 8001, 8002}
	if len(ports) != len(want) {
		t.Fatalf("ports=%v want=%v", ports, want)
	}
	for i := range want {
		if ports[i] != want[i] {
			t.Fatalf("ports=%v want=%v", ports, want)
		}
	}
	for _, bad := range []string{"", "0", "65536", "80-70", "80,,443", "1-100", "80-"} {
		if _, err := ParsePortSpec(bad); err == nil {
			t.Fatalf("ParsePortSpec(%q) succeeded, want error", bad)
		}
	}
}

func TestExpandScanTargets(t *testing.T) {
	got, err := ExpandScanTargets("192.0.2.0/30", 16)
	if err != nil {
		t.Fatalf("ExpandScanTargets /30: %v", err)
	}
	if len(got) != 4 || got[0] != "192.0.2.0" || got[3] != "192.0.2.3" {
		t.Fatalf("targets = %v", got)
	}
	got, err = ExpandScanTargets("10.0.0.0/24", 3)
	if err != nil || len(got) != 3 || got[2] != "10.0.0.2" {
		t.Fatalf("bounded targets = %v err=%v", got, err)
	}
	if one, err := ExpandScanTargets("198.51.100.7", 8); err != nil || len(one) != 1 || one[0] != "198.51.100.7" {
		t.Fatalf("single target = %v err=%v", one, err)
	}
	if _, err := ExpandScanTargets("10.0.0.0/8", 4); err == nil || !strings.Contains(err.Error(), "too wide") {
		t.Fatalf("wide prefix err = %v", err)
	}
	if _, err := ExpandScanTargets("2001:db8::/64", 4); err == nil {
		t.Fatal("wide IPv6 prefix should fail")
	}
	if _, err := ExpandScanTargets("not-an-ip", 4); err == nil {
		t.Fatal("invalid IP should fail")
	}
}
