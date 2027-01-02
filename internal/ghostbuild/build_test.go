package ghostbuild

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestDeriveEnvMasterVector(t *testing.T) {
	got := DeriveEnvMaster("TARGET_ENV", "value-123")
	want := DeriveEnvMaster("TARGET_ENV", "value-123")
	if !bytes.Equal(got, want) || len(got) != 32 {
		t.Fatalf("DeriveEnvMaster = %x", got)
	}
	other := DeriveEnvMaster("TARGET_ENV", "other")
	if bytes.Equal(got, other) {
		t.Fatal("different env values must derive different keys")
	}
	k1 := DeriveKey(got, stage1KeyLabel)
	k2 := DeriveKey(got, coreKeyLabel)
	if bytes.Equal(k1, k2) || len(k1) != 32 || len(k2) != 32 {
		t.Fatal("layer keys must be distinct 32-byte values")
	}
}

func nativeCompilerForTest(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("native Ghost compiler tests skipped in -short")
	}
	if runtime.GOOS != "windows" {
		t.Skip("native Ghost chain execution test runs on Windows")
	}
	compiler, err := FindCompiler("")
	if err != nil {
		t.Skipf("mingw-w64 compiler unavailable: %v", err)
	}
	return compiler
}

func compileTestCore(t *testing.T, compiler, dir string) string {
	t.Helper()
	src := filepath.Join(dir, "testcore.c")
	exe := filepath.Join(dir, "testcore.exe")
	code := `#include <stdio.h>
#include <stdlib.h>
#include <windows.h>
__thread int cs_test_tls = 77;
static DWORD WINAPI cs_test_worker(LPVOID p) {
    *(int *)p = cs_test_tls;
    return 0;
}
int main(void) {
    const char *m = getenv("CS_GHOST_TEST_MARKER");
    if (!m) return 0;
    int thread_tls = -1;
    HANDLE h = CreateThread(NULL, 0, cs_test_worker, &thread_tls, 0, NULL);
    if (h) {
        WaitForSingleObject(h, 5000);
        CloseHandle(h);
    }
    FILE *f = fopen(m, "wb");
    if (!f) return 1;
    fprintf(f, "core-ok-marker-unique:hello-from-staged-core tls=%d thread=%d", cs_test_tls, thread_tls);
    fclose(f);
    return 0;
}
`
	if err := os.WriteFile(src, []byte(code), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(compiler, "-O2", "-s", "-o", exe, src)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("compile test core: %v\n%s", err, out)
	}
	return exe
}

func runWrapper(t *testing.T, wrapper string, env []string, tmpDir string) (int, string) {
	t.Helper()
	cmd := exec.Command(wrapper)
	base := os.Environ()
	filtered := base[:0]
	for _, entry := range base {
		upper := strings.ToUpper(entry)
		if strings.HasPrefix(upper, "CS_GHOST_TEST_BIND=") || strings.HasPrefix(upper, "CS_GHOST_TEST_MARKER=") ||
			strings.HasPrefix(upper, "TMP=") || strings.HasPrefix(upper, "TEMP=") {
			continue
		}
		filtered = append(filtered, entry)
	}
	cmd.Env = append(filtered, "TMP="+tmpDir, "TEMP="+tmpDir)
	cmd.Env = append(cmd.Env, env...)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return 0, string(out)
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), string(out)
	}
	t.Fatalf("run wrapper: %v\n%s", err, out)
	return -1, ""
}

func waitMarker(t *testing.T, path string, want bool, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		data, err := os.ReadFile(path)
		if want && err == nil && len(data) > 0 {
			return string(data)
		}
		if !want && errors.Is(err, os.ErrNotExist) && time.Now().After(deadline.Add(-timeout+300*time.Millisecond)) {
			return ""
		}
		if time.Now().After(deadline) {
			if want {
				t.Fatalf("marker %s was not created", path)
			}
			if err == nil {
				t.Fatalf("marker %s unexpectedly created: %q", path, data)
			}
			return ""
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestDripDelayValidationAndStage1Flags(t *testing.T) {
	if _, err := Build(context.Background(), Options{
		CorePath: "missing-core.exe", OutputPath: "out.exe", DripDelayMs: MaxDripDelayMs + 1,
	}); err == nil || !strings.Contains(err.Error(), "drip_delay_ms") {
		t.Fatalf("drip delay above max error = %v", err)
	}
	flags := stage1DripFlags(75)
	joined := strings.Join(flags, " ")
	if !strings.Contains(joined, "-DCS_GHOST_DRIP_DELAY_MS=75u") ||
		!strings.Contains(joined, "-DCS_GHOST_DRIP_CHUNK_BYTES=65536u") {
		t.Fatalf("unexpected stage1 drip flags: %v", flags)
	}
}

func TestGhostNativeChainBuildAndRun(t *testing.T) {
	compiler := nativeCompilerForTest(t)
	root := filepath.Join("..", "..")
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	core := compileTestCore(t, compiler, dir)

	// Environment-bound build: the value is never embedded in the wrapper.
	wrapper := filepath.Join(dir, "ghost-env.exe")
	res, err := Build(context.Background(), Options{
		CorePath: core, OutputPath: wrapper, SourceRoot: rootAbs, Compiler: compiler,
		EnvBindName: "CS_GHOST_TEST_BIND", EnvBindValue: "target-env-123",
		DripDelayMs: 1,
		WorkDir:     filepath.Join(dir, "work-env"),
	})
	if err != nil {
		t.Fatalf("Build env-bound: %v", err)
	}
	if !res.EnvBound || res.TotalBytes != res.Stage0Bytes+res.PackageBytes+footerSize || res.DripDelayMs != 1 {
		t.Fatalf("unexpected result: %+v", res)
	}
	raw, err := os.ReadFile(wrapper)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(raw, []byte("MZ")) {
		t.Fatal("wrapper is not a PE executable")
	}
	if bytes.Contains(raw, []byte("target-env-123")) {
		t.Fatal("env bind value must not be embedded in the wrapper")
	}
	if bytes.Contains(raw, []byte("core-ok-marker-unique")) {
		t.Fatal("core must be encrypted in the wrapper")
	}
	footerOff := len(raw) - footerSize
	if string(raw[footerOff:footerOff+8]) != footerMagic {
		t.Fatal("missing Ghost footer magic")
	}
	pkgOff := binary.LittleEndian.Uint64(raw[footerOff+8:])
	pkgSize := binary.LittleEndian.Uint64(raw[footerOff+16:])
	if pkgOff != uint64(res.Stage0Bytes) || pkgSize != uint64(res.PackageBytes) || pkgOff+pkgSize != uint64(footerOff) {
		t.Fatalf("footer offsets pkgOff=%d pkgSize=%d stage0=%d footerOff=%d", pkgOff, pkgSize, res.Stage0Bytes, footerOff)
	}

	// Missing/wrong environment binding: silent success without launching core.
	tmp := filepath.Join(dir, "tmp-env")
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, "marker-missing.txt")
	code, out := runWrapper(t, wrapper, []string{"CS_GHOST_TEST_MARKER=" + marker}, tmp)
	if code != 0 {
		t.Fatalf("missing env binding exit=%d out=%s", code, out)
	}
	waitMarker(t, marker, false, 500*time.Millisecond)
	markerWrong := filepath.Join(dir, "marker-wrong.txt")
	code, out = runWrapper(t, wrapper, []string{"CS_GHOST_TEST_MARKER=" + markerWrong, "CS_GHOST_TEST_BIND=wrong-value"}, tmp)
	if code != 0 {
		t.Fatalf("wrong env binding exit=%d out=%s", code, out)
	}
	waitMarker(t, markerWrong, false, 500*time.Millisecond)

	// Correct environment binding: Stage-0 -> in-memory Stage-1 -> encrypted
	// core staged and launched; the core writes the marker.
	markerOK := filepath.Join(dir, "marker-ok.txt")
	code, out = runWrapper(t, wrapper, []string{
		"CS_GHOST_TEST_MARKER=" + markerOK, "CS_GHOST_TEST_BIND=target-env-123",
	}, tmp)
	if code != 0 {
		t.Fatalf("valid env wrapper exit=%d out=%s", code, out)
	}
	data := waitMarker(t, markerOK, true, 8*time.Second)
	if !strings.Contains(data, "hello-from-staged-core") {
		t.Fatalf("marker content = %q", data)
	}
	if !strings.Contains(data, "tls=77") || !strings.Contains(data, "thread=77") {
		t.Fatalf("reflective loader static TLS/thread hook failed: %q", data)
	}
	if entries, err := os.ReadDir(tmp); err == nil {
		for _, ent := range entries {
			if strings.HasPrefix(strings.ToLower(ent.Name()), "csg") {
				t.Fatalf("reflective loader left temp staging file %s", ent.Name())
			}
		}
	}

	// Tampering with the sealed core ciphertext must fail GCM authentication
	// in Stage-1 (non-zero wrapper exit) and never launch the core.
	tampered := append([]byte(nil), raw...)
	tampered[footerOff-1] ^= 0xa5
	tamperedPath := filepath.Join(dir, "ghost-tampered.exe")
	if err := os.WriteFile(tamperedPath, tampered, 0o700); err != nil {
		t.Fatal(err)
	}
	markerTamper := filepath.Join(dir, "marker-tamper.txt")
	code, out = runWrapper(t, tamperedPath, []string{
		"CS_GHOST_TEST_MARKER=" + markerTamper, "CS_GHOST_TEST_BIND=target-env-123",
	}, tmp)
	if code != 0 || strings.TrimSpace(out) != "" {
		t.Fatalf("tampered package should fail silently: code=%d out=%q", code, out)
	}
	waitMarker(t, markerTamper, false, 500*time.Millisecond)

	// Lab (non-env-bound) wrapper runs without any binding variable.
	wrapperLab := filepath.Join(dir, "ghost-lab.exe")
	if _, err := Build(context.Background(), Options{
		CorePath: core, OutputPath: wrapperLab, SourceRoot: rootAbs, Compiler: compiler,
		WorkDir: filepath.Join(dir, "work-lab"),
	}); err != nil {
		t.Fatalf("Build lab: %v", err)
	}
	markerLab := filepath.Join(dir, "marker-lab.txt")
	code, out = runWrapper(t, wrapperLab, []string{"CS_GHOST_TEST_MARKER=" + markerLab}, tmp)
	if code != 0 {
		t.Fatalf("lab wrapper exit=%d out=%s", code, out)
	}
	if data := waitMarker(t, markerLab, true, 8*time.Second); !strings.Contains(data, "hello-from-staged-core") {
		t.Fatalf("lab marker content = %q", data)
	}
}

func findDlltoolForTest(t *testing.T, compiler string) string {
	t.Helper()
	dir := filepath.Dir(compiler)
	base := filepath.Base(compiler)
	var candidates []string
	if idx := strings.Index(strings.ToLower(base), "gcc"); idx > 0 {
		prefix := base[:idx]
		candidates = append(candidates,
			filepath.Join(dir, prefix+"dlltool"),
			filepath.Join(dir, prefix+"dlltool.exe"))
	}
	candidates = append(candidates,
		filepath.Join(dir, "dlltool"),
		filepath.Join(dir, "dlltool.exe"),
		"x86_64-w64-mingw32-dlltool",
		"dlltool",
	)
	for _, candidate := range candidates {
		if path, err := exec.LookPath(candidate); err == nil {
			return path
		}
	}
	t.Skipf("dlltool unavailable next to compiler %s", compiler)
	return ""
}

func peHasDataDirectory(raw []byte, dir int) bool {
	if len(raw) < 0x40 || raw[0] != 'M' || raw[1] != 'Z' {
		return false
	}
	pe := int(binary.LittleEndian.Uint32(raw[0x3c:]))
	if pe+24+112+16*8 > len(raw) {
		return false
	}
	opt := pe + 24
	if binary.LittleEndian.Uint16(raw[opt:]) != 0x20b {
		return false
	}
	rva := binary.LittleEndian.Uint32(raw[opt+112+dir*8:])
	size := binary.LittleEndian.Uint32(raw[opt+112+dir*8+4:])
	return rva != 0 && size != 0
}

func TestGhostNativeDelayImportResolution(t *testing.T) {
	compiler := nativeCompilerForTest(t)
	dlltool := findDlltoolForTest(t, compiler)
	rootAbs, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "helper.c"),
		[]byte("int helper_value(void) { return 42; }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	helperCmd := exec.Command(compiler, "-shared", "-O2", "-o", "helper.dll", "helper.c")
	helperCmd.Dir = dir
	if out, err := helperCmd.CombinedOutput(); err != nil {
		t.Fatalf("compile helper dll: %v\n%s", err, out)
	}
	if err := os.WriteFile(filepath.Join(dir, "helper.def"),
		[]byte("LIBRARY helper.dll\nEXPORTS\nhelper_value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dlltoolCmd := exec.Command(dlltool, "-d", "helper.def", "-y", "libhelper_delay.a")
	dlltoolCmd.Dir = dir
	if out, err := dlltoolCmd.CombinedOutput(); err != nil {
		t.Fatalf("dlltool delay import lib: %v\n%s", err, out)
	}
	coreSrc := `#include <stdio.h>
#include <stdlib.h>
int helper_value(void);
int main(void) {
    const char *m = getenv("CS_GHOST_TEST_MARKER");
    if (!m) return 0;
    int v = helper_value();
    FILE *f = fopen(m, "wb");
    if (!f) return 1;
    fprintf(f, "delay-import-ok:%d", v);
    fclose(f);
    return 0;
}
`
	if err := os.WriteFile(filepath.Join(dir, "delay-core.c"), []byte(coreSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	coreCmd := exec.Command(compiler, "-O2", "-s", "-o", "delay-core.exe", "delay-core.c", "libhelper_delay.a")
	coreCmd.Dir = dir
	if out, err := coreCmd.CombinedOutput(); err != nil {
		t.Fatalf("compile delay-import core: %v\n%s", err, out)
	}
	core := filepath.Join(dir, "delay-core.exe")
	coreRaw, err := os.ReadFile(core)
	if err != nil {
		t.Fatal(err)
	}
	if !peHasDataDirectory(coreRaw, 13) {
		t.Skipf("toolchain %s / %s did not emit a delay import directory; skipping", compiler, dlltool)
	}

	wrapper := filepath.Join(dir, "ghost-delay.exe")
	if _, err := Build(context.Background(), Options{
		CorePath: core, OutputPath: wrapper, SourceRoot: rootAbs, Compiler: compiler,
		WorkDir: filepath.Join(dir, "work-delay"),
	}); err != nil {
		t.Fatalf("Build delay wrapper: %v", err)
	}
	tmp := filepath.Join(dir, "tmp")
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, "delay-marker.txt")
	code, out := runWrapper(t, wrapper, []string{"CS_GHOST_TEST_MARKER=" + marker}, tmp)
	if code != 0 {
		t.Fatalf("delay wrapper exit=%d out=%s", code, out)
	}
	if data := waitMarker(t, marker, true, 8*time.Second); data != "delay-import-ok:42" {
		t.Fatalf("delay-import marker = %q, want delay-import-ok:42", data)
	}
}

func injectSyntheticLoadConfig(t *testing.T, path string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) < 0x100 || raw[0] != 'M' || raw[1] != 'Z' {
		t.Fatal("not a PE file")
	}
	pe := int(binary.LittleEndian.Uint32(raw[0x3c:]))
	numSec := int(binary.LittleEndian.Uint16(raw[pe+6:]))
	optSize := int(binary.LittleEndian.Uint16(raw[pe+20:]))
	opt := pe + 24
	if binary.LittleEndian.Uint16(raw[opt:]) != 0x20b {
		t.Fatal("test core is not PE32+")
	}
	fileAlign := int(binary.LittleEndian.Uint32(raw[opt+36:]))
	secAlign := int(binary.LittleEndian.Uint32(raw[opt+32:]))
	sizeOfImage := int(binary.LittleEndian.Uint32(raw[opt+56:]))
	sizeOfHeaders := int(binary.LittleEndian.Uint32(raw[opt+60:]))
	preferredBase := binary.LittleEndian.Uint64(raw[opt+24:])
	entryRVA := binary.LittleEndian.Uint32(raw[opt+16:])
	secTable := opt + optSize
	if fileAlign <= 0 || secAlign <= 0 {
		t.Fatal("invalid PE alignment")
	}
	if secTable+(numSec+1)*40 > sizeOfHeaders || secTable+40 > len(raw) {
		t.Fatal("no room for synthetic load-config section header")
	}
	alignUp := func(v, a int) int { return (v + a - 1) / a * a }
	newVA := alignUp(sizeOfImage, secAlign)
	payload := make([]byte, 160+4)
	binary.LittleEndian.PutUint32(payload[0:], uint32(len(payload)))
	binary.LittleEndian.PutUint64(payload[128:], preferredBase+uint64(newVA)+160)
	binary.LittleEndian.PutUint64(payload[136:], 1)     // GuardCFFunctionCount
	binary.LittleEndian.PutUint32(payload[144:], 0x500) // CF_INSTRUMENTED | CF_FUNCTION_TABLE_PRESENT
	binary.LittleEndian.PutUint32(payload[160:], entryRVA)
	rawSize := alignUp(len(payload), fileAlign)
	newFileOff := alignUp(len(raw), fileAlign)
	out := make([]byte, newFileOff+rawSize)
	copy(out, raw)
	// Section header.
	sh := out[secTable+numSec*40 : secTable+(numSec+1)*40]
	copy(sh[0:8], []byte(".lcfg"))
	binary.LittleEndian.PutUint32(sh[8:], uint32(len(payload))) // VirtualSize
	binary.LittleEndian.PutUint32(sh[12:], uint32(newVA))
	binary.LittleEndian.PutUint32(sh[16:], uint32(rawSize))
	binary.LittleEndian.PutUint32(sh[20:], uint32(newFileOff))
	binary.LittleEndian.PutUint32(sh[36:], 0x40000040) // initialized data, read
	copy(out[newFileOff:], payload)
	// Update headers.
	binary.LittleEndian.PutUint16(out[pe+6:], uint16(numSec+1))
	initData := binary.LittleEndian.Uint32(out[opt+8:])
	binary.LittleEndian.PutUint32(out[opt+8:], initData+uint32(rawSize))
	binary.LittleEndian.PutUint32(out[opt+56:], uint32(alignUp(newVA+len(payload), secAlign)))
	binary.LittleEndian.PutUint32(out[opt+112+10*8:], uint32(newVA))
	binary.LittleEndian.PutUint32(out[opt+112+10*8+4:], 160)
	if err := os.WriteFile(path, out, 0o700); err != nil {
		t.Fatal(err)
	}
}

func TestGhostNativeLoadConfigCFGRegistration(t *testing.T) {
	compiler := nativeCompilerForTest(t)
	rootAbs, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	core := compileTestCore(t, compiler, dir)
	injectSyntheticLoadConfig(t, core)
	if raw, err := os.ReadFile(core); err != nil || len(raw) < 0x100 {
		t.Fatalf("read injected core: %v", err)
	}
	wrapper := filepath.Join(dir, "ghost-cfg.exe")
	if _, err := Build(context.Background(), Options{
		CorePath: core, OutputPath: wrapper, SourceRoot: rootAbs, Compiler: compiler,
		WorkDir: filepath.Join(dir, "work-cfg"),
	}); err != nil {
		t.Fatalf("Build CFG wrapper: %v", err)
	}
	tmp := filepath.Join(dir, "tmp")
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, "cfg-marker.txt")
	code, out := runWrapper(t, wrapper, []string{"CS_GHOST_TEST_MARKER=" + marker}, tmp)
	if code != 0 {
		t.Fatalf("CFG wrapper exit=%d out=%s", code, out)
	}
	data := waitMarker(t, marker, true, 8*time.Second)
	if !strings.Contains(data, "hello-from-staged-core") {
		t.Fatalf("CFG marker = %q", data)
	}
}

func TestLegacyStage0LoaderNative(t *testing.T) {
	compiler := nativeCompilerForTest(t)
	rootAbs, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	loader := filepath.Join(dir, "stage0-legacy.exe")
	cmd := exec.Command(compiler, "-O2", "-Wall", "-Wextra", "-fno-ident", "-fno-asynchronous-unwind-tables",
		"-o", loader, filepath.Join(rootAbs, "implant", "ghost", "stage0", "stage0.c"), "-lbcrypt")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build legacy stage0: %v\n%s", err, out)
	}
	// x86-64 shellcode: mov eax, 42; ret
	shellcode := []byte{0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3}
	key := bytes.Repeat([]byte{0x5a}, 32)
	blob, err := sealLayer(key, shellcode, aadStage1)
	if err != nil {
		t.Fatal(err)
	}
	blobPath := filepath.Join(dir, "stage1.sealed")
	if err := os.WriteFile(blobPath, blob, 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(b []byte) (int, string) {
		p := filepath.Join(dir, "run.sealed")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		runCmd := exec.Command(loader, p, hex.EncodeToString(key))
		out, err := runCmd.CombinedOutput()
		if err == nil {
			return 0, string(out)
		}
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode(), string(out)
		}
		t.Fatalf("run legacy stage0: %v\n%s", err, out)
		return -1, ""
	}
	if code, out := run(blob); code != 42 {
		t.Fatalf("legacy stage0 exit=%d want 42 out=%q", code, out)
	}
	tampered := append([]byte(nil), blob...)
	tampered[len(tampered)-1] ^= 0x01
	if code, _ := run(tampered); code == 0 || code == 42 {
		t.Fatalf("legacy stage0 accepted tampered blob: exit=%d", code)
	}
}
