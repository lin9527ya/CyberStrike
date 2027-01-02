package ghostbuild

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func linuxTestCC(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("Ghost Linux memfd test skipped in -short")
	}
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("Ghost Linux memfd test runs on linux/amd64 hosts only")
	}
	for _, name := range []string{"gcc", "cc", "clang"} {
		if path, err := exec.LookPath(name); err == nil {
			return path
		}
	}
	t.Skip("no C compiler for Linux test core")
	return ""
}

func TestGhostLinuxMemfdBuildAndRun(t *testing.T) {
	cc := linuxTestCC(t)
	root := filepath.Join("..", "..")
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "core.c")
	core := filepath.Join(dir, "core.so")
	const markerText = "core-ok-linux-memfd:hello-from-memfd-core"
	code := `#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <limits.h>
int ghost_entry(void) {
    const char *m = getenv("CS_GHOST_TEST_MARKER");
    if (!m) return 0;
    char exe[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    if (n < 0) n = 0;
    exe[n] = 0;
    FILE *f = fopen(m, "wb");
    if (!f) return 1;
    fprintf(f, "` + markerText + `|exe=%s|pid=%d", exe, (int)getpid());
    fclose(f);
    return 0;
}
`
	if err := os.WriteFile(src, []byte(code), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(cc, "-O2", "-s", "-shared", "-fPIC", "-o", core, src).CombinedOutput(); err != nil {
		t.Fatalf("compile test core: %v\n%s", err, out)
	}
	wrapper := filepath.Join(dir, "ghost-linux")
	res, err := BuildLinux(context.Background(), Options{
		CorePath: core, OutputPath: wrapper, SourceRoot: rootAbs,
		EnvBindName: "CS_GHOST_TEST_BIND", EnvBindValue: "linux-target-env-123",
		DripDelayMs: 1,
	})
	if err != nil {
		t.Fatalf("BuildLinux: %v", err)
	}
	if !res.EnvBound || res.Stage1Bytes != 0 || res.DripDelayMs != 1 ||
		res.TotalBytes != res.Stage0Bytes+res.PackageBytes+footerSize {
		t.Fatalf("unexpected result: %+v", res)
	}
	raw, err := os.ReadFile(wrapper)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.HasPrefix(raw, []byte("MZ")) || len(raw) < 4 || raw[0] != 0x7f || raw[1] != 'E' || raw[2] != 'L' || raw[3] != 'F' {
		t.Fatal("wrapper is not a Linux ELF executable")
	}
	if bytes.Contains(raw, []byte(markerText)) || bytes.Contains(raw, []byte("linux-target-env-123")) {
		t.Fatal("wrapper leaks core plaintext or env bind value")
	}
	footerOff := len(raw) - footerSize
	if string(raw[footerOff:footerOff+8]) != footerMagic {
		t.Fatal("missing Ghost footer magic")
	}
	tmp := filepath.Join(dir, "tmp")
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	// Missing/wrong environment binding: silent exit without launching the core.
	markerMissing := filepath.Join(dir, "marker-missing.txt")
	codeExit, out := runWrapper(t, wrapper, []string{"CS_GHOST_TEST_MARKER=" + markerMissing}, tmp)
	if codeExit != 0 {
		t.Fatalf("missing env binding exit=%d out=%s", codeExit, out)
	}
	waitMarker(t, markerMissing, false, 500*time.Millisecond)
	markerWrong := filepath.Join(dir, "marker-wrong.txt")
	codeExit, out = runWrapper(t, wrapper, []string{"CS_GHOST_TEST_MARKER=" + markerWrong, "CS_GHOST_TEST_BIND=wrong"}, tmp)
	if codeExit != 0 {
		t.Fatalf("wrong env binding exit=%d out=%s", codeExit, out)
	}
	waitMarker(t, markerWrong, false, 500*time.Millisecond)
	// Correct binding: decrypt -> sealed memfd -> dlopen -> ghost_entry into
	// this process (same-process ELF reflection), no temp file under TMP/TEMP.
	markerOK := filepath.Join(dir, "marker-ok.txt")
	codeExit, out = runWrapper(t, wrapper, []string{
		"CS_GHOST_TEST_MARKER=" + markerOK, "CS_GHOST_TEST_BIND=linux-target-env-123",
	}, tmp)
	if codeExit != 0 {
		t.Fatalf("valid memfd wrapper exit=%d out=%s", codeExit, out)
	}
	data := waitMarker(t, markerOK, true, 8*time.Second)
	if !strings.Contains(data, markerText) || !strings.Contains(data, "pid=") {
		t.Fatalf("marker content = %q", data)
	}
	wantExe := wrapper
	if resolved, err := filepath.EvalSymlinks(wrapper); err == nil {
		wantExe = resolved
	}
	if !strings.Contains(data, "exe="+wrapper+"|") && !strings.Contains(data, "exe="+wantExe+"|") {
		t.Fatalf("core did not run in the loader process (same-process reflection): marker=%q", data)
	}
	if entries, err := os.ReadDir(tmp); err != nil || len(entries) != 0 {
		t.Fatalf("memfd loader left temp files: entries=%v err=%v", entries, err)
	}
	// Tampered sealed core must fail authentication silently and never run.
	tampered := append([]byte(nil), raw...)
	tampered[footerOff-1] ^= 0xa5
	tamperedPath := filepath.Join(dir, "ghost-linux-tampered")
	if err := os.WriteFile(tamperedPath, tampered, 0o700); err != nil {
		t.Fatal(err)
	}
	markerTamper := filepath.Join(dir, "marker-tamper.txt")
	codeExit, out = runWrapper(t, tamperedPath, []string{
		"CS_GHOST_TEST_MARKER=" + markerTamper, "CS_GHOST_TEST_BIND=linux-target-env-123",
	}, tmp)
	if codeExit != 0 || strings.TrimSpace(out) != "" {
		t.Fatalf("tampered package should fail silently: code=%d out=%q", codeExit, out)
	}
	waitMarker(t, markerTamper, false, 500*time.Millisecond)
	// Validation errors.
	if _, err := BuildLinux(context.Background(), Options{
		CorePath: core, OutputPath: wrapper, SourceRoot: rootAbs, DripDelayMs: MaxDripDelayMs + 1,
	}); err == nil || !strings.Contains(err.Error(), "drip_delay_ms") {
		t.Fatalf("excessive drip delay error = %v", err)
	}
	notELF := filepath.Join(dir, "not-elf")
	if err := os.WriteFile(notELF, []byte("not an elf"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := BuildLinux(context.Background(), Options{
		CorePath: notELF, OutputPath: wrapper, SourceRoot: rootAbs,
	}); err == nil || !strings.Contains(err.Error(), "not a Linux ELF") {
		t.Fatalf("non-ELF core error = %v", err)
	}
}
