//go:build windows && amd64

package bofpe

import (
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func findMingw(t *testing.T) string {
	t.Helper()
	for _, name := range []string{"x86_64-w64-mingw32-gcc", "gcc"} {
		if p, err := exec.LookPath(name); err == nil && strings.Contains(strings.ToLower(p), "mingw") {
			return p
		}
	}
	for _, name := range []string{"x86_64-w64-mingw32-gcc", "gcc"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	t.Skip("no mingw/gcc compiler available for PE test fixture")
	return ""
}

func buildTestDLL(t *testing.T) []byte {
	t.Helper()
	cc := findMingw(t)
	dir := t.TempDir()
	src := filepath.Join(dir, "bofpe_fixture.c")
	const code = `
#include <windows.h>
__declspec(dllexport) int go(const char *args, int len) {
  if (!args) return -1;
  HANDLE h = CreateFileA(args, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
  if (h == INVALID_HANDLE_VALUE) return -2;
  DWORD written = 0;
  if (!WriteFile(h, args, (DWORD)len, &written, NULL)) { CloseHandle(h); return -3; }
  CloseHandle(h);
  return (int)written + 4000;
}
__declspec(dllexport) int untouched(void) { return 7; }
`
	if err := os.WriteFile(src, []byte(code), 0o600); err != nil {
		t.Fatal(err)
	}
	dll := filepath.Join(dir, "bofpe_fixture.dll")
	cmd := exec.Command(cc, "-shared", "-O2", "-o", dll, src)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("compile fixture DLL: %v\n%s", err, out)
	}
	data, err := os.ReadFile(dll)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestLoadCallRelocateAndImport(t *testing.T) {
	if !Supported() {
		t.Fatal("windows/amd64 should support BOF-PE loading")
	}
	image := buildTestDLL(t)
	if len(image) == 0 || len(image) > MaxImageBytes {
		t.Fatalf("fixture size = %d", len(image))
	}
	mod, err := Load(image)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer mod.Close()
	if _, err := mod.Entry("go"); err != nil {
		t.Fatalf("Entry(go): %v", err)
	}
	if _, err := mod.Entry("missing_export"); err == nil {
		t.Fatal("missing export resolved")
	}
	outPath := filepath.Join(t.TempDir(), "bofpe_out.txt")
	res, err := mod.Call(Options{Entry: "go", Args: outPath})
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if res.Entry != "go" || res.ReturnValue != uint64(len(outPath)+4000) {
		t.Fatalf("result = %+v (want return %d)", res, len(outPath)+4000)
	}
	if res.ImageBase != uint64(mod.base) || res.ImageSize < 0x1000 {
		t.Fatalf("result image stats = %+v", res)
	}
	if res.Imports == 0 {
		t.Fatalf("expected resolved imports, got %+v", res)
	}
	got, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read fixture output: %v", err)
	}
	if string(got) != outPath {
		t.Fatalf("fixture wrote %q, want %q", got, outPath)
	}
	// The second export still resolves and has its own behavior.
	res2, err := mod.Call(Options{Entry: "untouched", Args: outPath})
	if err != nil || res2.ReturnValue != 7 {
		t.Fatalf("untouched call = %+v err=%v", res2, err)
	}
	if err := mod.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := mod.Call(Options{Entry: "go", Args: outPath}); err == nil {
		t.Fatal("closed module call unexpectedly succeeded")
	}
	if err := mod.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestRejectsMalformedImages(t *testing.T) {
	cases := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"not-pe", []byte("definitely not a PE image")},
		{"short-mz", append([]byte("MZ"), make([]byte, 20)...)},
		{"bad-pe-offset", func() []byte {
			b := make([]byte, 128)
			copy(b, "MZ")
			binary.LittleEndian.PutUint32(b[0x3c:0x40], 0xffffffff)
			return b
		}()},
		{"x86-machine", func() []byte {
			b := make([]byte, 512)
			copy(b, "MZ")
			binary.LittleEndian.PutUint32(b[0x3c:0x40], 0x80)
			copy(b[0x80:], "PE\x00\x00")
			binary.LittleEndian.PutUint16(b[0x84:0x86], 0x14c)
			return b
		}()},
	}
	for _, tc := range cases {
		if mod, err := Load(tc.data); err == nil {
			_ = mod.Close()
			t.Fatalf("%s: Load unexpectedly succeeded", tc.name)
		}
	}
	// A valid DLL with a writable+executable or stripped-relocation section
	// combination is rejected; mutate a real fixture to have RWX .text.
	image := buildTestDLL(t)
	if mod, err := Load(image); err != nil {
		t.Fatalf("baseline fixture Load: %v", err)
	} else {
		_ = mod.Close()
	}
	peOff := int(binary.LittleEndian.Uint32(image[0x3c:0x40]))
	optSize := int(binary.LittleEndian.Uint16(image[peOff+4+16 : peOff+4+18]))
	secOff := peOff + 4 + 20 + optSize
	numSections := int(binary.LittleEndian.Uint16(image[peOff+6 : peOff+8]))
	mutated := false
	for i := 0; i < numSections; i++ {
		sec := secOff + i*40
		chars := binary.LittleEndian.Uint32(image[sec+36 : sec+40])
		if chars&scnMemExecute != 0 && chars&scnMemWrite == 0 {
			binary.LittleEndian.PutUint32(image[sec+36:sec+40], chars|scnMemWrite)
			mutated = true
			break
		}
	}
	if !mutated {
		t.Skip("fixture has no execute-only section to mutate")
	}
	if mod, err := Load(image); err == nil {
		_ = mod.Close()
		t.Fatal("RWX section image unexpectedly accepted")
	}
}
