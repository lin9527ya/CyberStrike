// Package rustbuild compiles the Rust Workhorse implant crate with an
// embedded configuration injected through build.rs environment variables.
// It is shared by c2ctl build, BuildFactory and Web build/preflight so the
// Rust toolchain path, target selection and config injection stay consistent.
package rustbuild

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

// Options configures one Rust Workhorse build.
type Options struct {
	SourceRoot        string
	OutPath           string
	EmbeddedConfigB64 string
	MutationSalt      string
	MutationLevel     uint32
	CargoBinary       string
	Target            string
	Ghost             bool
	// Library builds the cdylib crate target instead of the workhorse binary
	// (used by the Linux Ghost same-process ELF loader).
	Library  bool
	LabFault string
	Offline  bool
	ExtraEnv map[string]string
}

// CargoBinary resolves the cargo executable (flag > env CARGO > PATH cargo).
func CargoBinary(override string) string {
	if s := strings.TrimSpace(override); s != "" {
		return s
	}
	if s := strings.TrimSpace(os.Getenv("CYBERSTRIKE_CARGO")); s != "" {
		return s
	}
	if s := strings.TrimSpace(os.Getenv("CARGO")); s != "" {
		return s
	}
	return "cargo"
}

// Available reports whether cargo can be found and the crate exists.
func Available(sourceRoot, cargoOverride string) error {
	cargo := CargoBinary(cargoOverride)
	if _, err := exec.LookPath(cargo); err != nil {
		return fmt.Errorf("rust cargo not found (%q): install Rust stable or set --rust-cargo/CYBERSTRIKE_CARGO", cargo)
	}
	manifest := filepath.Join(sourceRoot, "implant", "workhorse-rs", "Cargo.toml")
	if _, err := os.Stat(manifest); err != nil {
		return fmt.Errorf("rust implant crate missing at %s: %w", manifest, err)
	}
	return nil
}

// cargoHomeDir resolves the Cargo home directory (CARGO_HOME or ~/.cargo).
func cargoHomeDir() string {
	if v := strings.TrimSpace(os.Getenv("CARGO_HOME")); v != "" {
		if abs, err := filepath.Abs(v); err == nil {
			return abs
		}
		return v
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".cargo")
}

// cargoRegistryRemapFlags returns --remap-path-prefix flags that rewrite
// absolute Cargo registry source paths to a generic virtual prefix so built
// payloads do not embed build-host paths or registry URLs.
func cargoRegistryRemapFlags() []string {
	return cargoRegistryRemapFlagsForHome(cargoHomeDir())
}

func cargoRegistryRemapFlagsForHome(cargoHome string) []string {
	cargoHome = strings.TrimSpace(cargoHome)
	if cargoHome == "" {
		return nil
	}
	roots := []struct {
		dir   string
		alias string
	}{
		{filepath.Join(cargoHome, "registry", "src"), "cargo-registry"},
		{filepath.Join(cargoHome, "registry", "git", "checkouts"), "cargo-git"},
	}
	var flags []string
	seen := map[string]bool{}
	for _, root := range roots {
		entries, err := os.ReadDir(root.dir)
		if err != nil {
			continue
		}
		var dirs []string
		for _, e := range entries {
			if e.IsDir() {
				dirs = append(dirs, filepath.Join(root.dir, e.Name()))
			}
		}
		sort.Strings(dirs)
		for _, d := range dirs {
			for _, prefix := range []string{d, filepath.ToSlash(d)} {
				if prefix == "" || seen[prefix] {
					continue
				}
				seen[prefix] = true
				flags = append(flags, "--remap-path-prefix="+prefix+"="+root.alias)
			}
		}
	}
	return flags
}

// withRustflagsRemap merges extra rustc flags into CARGO_ENCODED_RUSTFLAGS so
// paths with spaces stay intact and existing encoded/RUSTFLAGS are preserved.
func withRustflagsRemap(env []string, extra []string) []string {
	if len(extra) == 0 {
		return env
	}
	var flags []string
	if enc := os.Getenv("CARGO_ENCODED_RUSTFLAGS"); enc != "" {
		flags = append(flags, strings.Split(enc, "\x1f")...)
	} else if raw := strings.TrimSpace(os.Getenv("RUSTFLAGS")); raw != "" {
		flags = append(flags, strings.Fields(raw)...)
	}
	flags = append(flags, extra...)
	return append(env, "CARGO_ENCODED_RUSTFLAGS="+strings.Join(flags, "\x1f"))
}

// ValidateTarget rejects target combinations Rust does not support yet.
// Ghost (--features ghost) is supported on every Rust target; --ghost-native
// wraps an amd64 core in a native loader (Windows PE Stage-0/Stage-1 chain or
// Linux memfd ELF loader) so it requires goos=windows|linux and goarch=amd64.
func ValidateTarget(goos, goarch string, ghost, ghostNative bool, target string) error {
	_ = ghost
	if ghostNative {
		if goos != "" && goos != "windows" && goos != "linux" {
			return fmt.Errorf("Rust Workhorse --ghost-native requires goos=windows or linux, got %s", goos)
		}
		if goarch != "" && goarch != "amd64" {
			return fmt.Errorf("Rust Workhorse --ghost-native requires goarch=amd64, got %s", goarch)
		}
	}
	if strings.TrimSpace(target) == "" {
		hostGOOS, hostGOARCH := runtime.GOOS, runtime.GOARCH
		if goos != "" && goos != hostGOOS {
			return fmt.Errorf("Rust Workhorse without --rust-target builds the host target (%s/%s) only; set --rust-target for goos=%s", hostGOOS, hostGOARCH, goos)
		}
		if goarch != "" && goarch != hostGOARCH {
			return fmt.Errorf("Rust Workhorse without --rust-target builds the host target (%s/%s) only; set --rust-target for goarch=%s", hostGOOS, hostGOARCH, goarch)
		}
	}
	return nil
}

// libraryFileName returns the cdylib artifact name for the selected target.
func libraryFileName(target string) string {
	t := strings.ToLower(strings.TrimSpace(target))
	if t == "" {
		t = runtime.GOOS
	}
	switch {
	case strings.Contains(t, "windows"):
		return "workhorse_rs.dll"
	case strings.Contains(t, "darwin"), strings.Contains(t, "apple"):
		return "libworkhorse_rs.dylib"
	default:
		return "libworkhorse_rs.so"
	}
}

// Build compiles the Rust Workhorse binary and copies it to OutPath.
func Build(ctx context.Context, opt Options) (string, error) {
	if strings.TrimSpace(opt.SourceRoot) == "" {
		return "", errors.New("rustbuild: source root required")
	}
	if strings.TrimSpace(opt.OutPath) == "" {
		return "", errors.New("rustbuild: output path required")
	}
	sourceAbs, err := filepath.Abs(opt.SourceRoot)
	if err != nil {
		return "", err
	}
	outAbs, err := filepath.Abs(opt.OutPath)
	if err != nil {
		return "", err
	}
	if err := Available(sourceAbs, opt.CargoBinary); err != nil {
		return "", err
	}
	crateDir := filepath.Join(sourceAbs, "implant", "workhorse-rs")
	manifest := filepath.Join(crateDir, "Cargo.toml")
	targetDir := filepath.Join(crateDir, "target")
	args := []string{"build", "--release", "--locked", "--manifest-path", manifest, "--target-dir", targetDir}
	if opt.Library {
		args = append(args, "--lib")
	} else {
		args = append(args, "--bin", "workhorse")
	}
	if opt.Offline {
		args = append(args, "--offline")
	}
	if strings.TrimSpace(opt.Target) != "" {
		args = append(args, "--target", strings.TrimSpace(opt.Target))
	}
	if opt.Ghost {
		args = append(args, "--features", "ghost")
	}
	cargo := CargoBinary(opt.CargoBinary)
	cmd := exec.CommandContext(ctx, cargo, args...)
	cmd.Dir = sourceAbs
	env := append([]string{}, os.Environ()...)
	env = append(env,
		"CYBERSTRIKE_EMBEDDED_CONFIG_B64="+opt.EmbeddedConfigB64,
		"CYBERSTRIKE_MUTATION_SALT="+opt.MutationSalt,
		"CYBERSTRIKE_MUTATION_LEVEL="+strconv.FormatUint(uint64(opt.MutationLevel), 10),
		"CYBERSTRIKE_LAB_FAULT="+opt.LabFault,
	)
	if opt.Offline {
		env = append(env, "CARGO_NET_OFFLINE=true")
	}
	for k, v := range opt.ExtraEnv {
		env = append(env, k+"="+v)
	}
	env = withRustflagsRemap(env, cargoRegistryRemapFlags())
	cmd.Env = env
	out, buildErr := cmd.CombinedOutput()
	output := strings.TrimSpace(string(out))
	if buildErr != nil {
		return output, fmt.Errorf("rust cargo build failed: %w", buildErr)
	}
	searchDirs := []string{filepath.Join(targetDir, "release")}
	if strings.TrimSpace(opt.Target) != "" {
		searchDirs = []string{filepath.Join(targetDir, strings.TrimSpace(opt.Target), "release")}
	}
	names := []string{"workhorse.exe", "workhorse"}
	if opt.Library {
		names = []string{libraryFileName(opt.Target)}
	}
	var built string
	for _, dir := range searchDirs {
		for _, name := range names {
			p := filepath.Join(dir, name)
			if st, err := os.Stat(p); err == nil && !st.IsDir() && st.Size() > 0 {
				built = p
				break
			}
		}
		if built != "" {
			break
		}
	}
	if built == "" {
		kind := "workhorse binary"
		if opt.Library {
			kind = "workhorse library"
		}
		return output, fmt.Errorf("rust build produced no %s under %s", kind, strings.Join(searchDirs, ", "))
	}
	data, err := os.ReadFile(built)
	if err != nil {
		return output, err
	}
	if err := os.MkdirAll(filepath.Dir(outAbs), 0o700); err != nil {
		return output, err
	}
	if err := os.WriteFile(outAbs, data, 0o755); err != nil {
		return output, err
	}
	return output, nil
}
