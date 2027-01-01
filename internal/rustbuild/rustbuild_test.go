package rustbuild

import (
	"runtime"
	"testing"
)

func TestValidateTargetHostAndCross(t *testing.T) {
	hostGOOS, hostGOARCH := runtime.GOOS, runtime.GOARCH
	if err := ValidateTarget(hostGOOS, hostGOARCH, false, false, ""); err != nil {
		t.Fatalf("host target rejected: %v", err)
	}
	if err := ValidateTarget("", "", false, false, ""); err != nil {
		t.Fatalf("empty target rejected: %v", err)
	}
	other := "windows"
	if hostGOOS == "windows" {
		other = "linux"
	}
	if err := ValidateTarget(other, hostGOARCH, false, false, ""); err == nil {
		t.Fatalf("cross goos %s without rust-target accepted", other)
	}
	if err := ValidateTarget(other, hostGOARCH, false, false, "x86_64-unknown-linux-gnu"); err != nil {
		t.Fatalf("cross target with --rust-target rejected: %v", err)
	}
	if err := ValidateTarget(hostGOOS, "arm64", false, false, ""); err == nil {
		t.Fatal("cross goarch without rust-target accepted")
	}
	if err := ValidateTarget("windows", "arm64", true, true, ""); err == nil {
		t.Fatal("ghost-native with arm64 accepted")
	}
	if err := ValidateTarget("windows", "amd64", true, true, "x86_64-pc-windows-gnu"); err != nil {
		t.Fatalf("ghost-native windows/amd64 with target rejected: %v", err)
	}
}
