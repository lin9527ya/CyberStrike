package rustbuild

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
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
	if err := ValidateTarget("linux", "amd64", true, true, "x86_64-unknown-linux-gnu"); err != nil {
		t.Fatalf("ghost-native linux/amd64 with target rejected: %v", err)
	}
	if err := ValidateTarget("linux", "arm64", true, true, "aarch64-unknown-linux-gnu"); err == nil {
		t.Fatal("ghost-native linux/arm64 accepted")
	}
}

func TestCargoRegistryRemapFlags(t *testing.T) {
	home := t.TempDir()
	reg := filepath.Join(home, "registry", "src", "index.crates.io-abc")
	if err := os.MkdirAll(filepath.Join(reg, "crate-1.0.0", "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	gitRev := filepath.Join(home, "registry", "git", "checkouts", "repo-hash")
	if err := os.MkdirAll(gitRev, 0o755); err != nil {
		t.Fatal(err)
	}
	flags := cargoRegistryRemapFlagsForHome(home)
	wantReg := "--remap-path-prefix=" + reg + "=cargo-registry"
	wantGit := "--remap-path-prefix=" + gitRev + "=cargo-git"
	joined := strings.Join(flags, "\n")
	if !strings.Contains(joined, wantReg) || !strings.Contains(joined, wantGit) {
		t.Fatalf("remap flags = %v, want %q and %q", flags, wantReg, wantGit)
	}
	if runtime.GOOS == "windows" {
		alt := "--remap-path-prefix=" + filepath.ToSlash(reg) + "=cargo-registry"
		if !strings.Contains(joined, alt) {
			t.Fatalf("remap flags missing slash variant %q: %v", alt, flags)
		}
	}
	if got := cargoRegistryRemapFlagsForHome(t.TempDir()); len(got) != 0 {
		t.Fatalf("empty cargo home flags = %v", got)
	}
}

func TestWithRustflagsRemap(t *testing.T) {
	t.Setenv("CARGO_ENCODED_RUSTFLAGS", "-C\x1ftarget-cpu=native")
	env := withRustflagsRemap([]string{"A=1"}, []string{"--remap-path-prefix=/x=y"})
	var got string
	for _, kv := range env {
		if strings.HasPrefix(kv, "CARGO_ENCODED_RUSTFLAGS=") {
			got = strings.TrimPrefix(kv, "CARGO_ENCODED_RUSTFLAGS=")
		}
	}
	if got != "-C\x1ftarget-cpu=native\x1f--remap-path-prefix=/x=y" {
		t.Fatalf("encoded rustflags = %q", got)
	}
	t.Setenv("CARGO_ENCODED_RUSTFLAGS", "")
	t.Setenv("RUSTFLAGS", "-C target-cpu=native")
	env = withRustflagsRemap(nil, []string{"--remap-path-prefix=/x=y"})
	for _, kv := range env {
		if strings.HasPrefix(kv, "CARGO_ENCODED_RUSTFLAGS=") {
			got = strings.TrimPrefix(kv, "CARGO_ENCODED_RUSTFLAGS=")
		}
	}
	if got != "-C\x1ftarget-cpu=native\x1f--remap-path-prefix=/x=y" {
		t.Fatalf("rustflags fallback = %q", got)
	}
}
