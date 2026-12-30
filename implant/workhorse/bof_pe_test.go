//go:build windows && amd64

package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func buildBOFPEFixture(t *testing.T) []byte {
	t.Helper()
	var cc string
	for _, name := range []string{"x86_64-w64-mingw32-gcc", "gcc"} {
		if p, err := exec.LookPath(name); err == nil {
			cc = p
			break
		}
	}
	if cc == "" {
		t.Skip("no gcc/mingw compiler for BOF-PE fixture")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "fixture.c")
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
`
	if err := os.WriteFile(src, []byte(code), 0o600); err != nil {
		t.Fatal(err)
	}
	dll := filepath.Join(dir, "fixture.dll")
	if out, err := exec.Command(cc, "-shared", "-O2", "-o", dll, src).CombinedOutput(); err != nil {
		t.Fatalf("compile BOF-PE fixture: %v\n%s", err, out)
	}
	data, err := os.ReadFile(dll)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestCapsBOFPEInMemoryCall(t *testing.T) {
	image := buildBOFPEFixture(t)
	outPath := filepath.Join(t.TempDir(), "bof_pe_output.txt")
	params, _ := json.Marshal(map[string]any{
		"pe_base64": base64.StdEncoding.EncodeToString(image),
		"args":      outPath,
	})
	res, err := runCapability(context.Background(), "linux.bof_pe", params)
	if err != nil {
		t.Fatalf("linux.bof_pe: %v", err)
	}
	m := v3Struct(t, res)
	if m["supported"] != true || m["os"] != "windows" || m["entry"] != "go" ||
		int(m["return_value"].(float64)) != len(outPath)+4000 || int(m["imports"].(float64)) == 0 {
		t.Fatalf("bof_pe result = %+v", m)
	}
	got, err := os.ReadFile(outPath)
	if err != nil || string(got) != outPath {
		t.Fatalf("fixture output = %q err=%v", got, err)
	}

	// The path variant reads the same artifact from disk.
	dllPath := filepath.Join(t.TempDir(), "fixture.dll")
	if err := os.WriteFile(dllPath, image, 0o600); err != nil {
		t.Fatal(err)
	}
	paramsPath, _ := json.Marshal(map[string]any{"path": dllPath, "args": outPath, "entry": "go"})
	if res, err := runCapability(context.Background(), "linux.bof_pe", paramsPath); err != nil {
		t.Fatalf("bof_pe path variant: %v", err)
	} else if m := v3Struct(t, res); m["supported"] != true {
		t.Fatalf("bof_pe path result = %+v", m)
	}

	// args_base64 carries arbitrary raw bytes; the fixture receives the path.
	paramsB64, _ := json.Marshal(map[string]any{
		"pe_base64":   base64.StdEncoding.EncodeToString(image),
		"args_base64": base64.StdEncoding.EncodeToString([]byte(outPath)),
	})
	if res, err := runCapability(context.Background(), "linux.bof_pe", paramsB64); err != nil {
		t.Fatalf("bof_pe args_base64 variant: %v", err)
	} else if m := v3Struct(t, res); m["supported"] != true {
		t.Fatalf("bof_pe args_base64 result = %+v", m)
	}

	// Parameter validation failures.
	for name, raw := range map[string]string{
		"neither":      `{}`,
		"both":         `{"path":"a.dll","pe_base64":"TQ=="}`,
		"bad-b64":      `{"pe_base64":"***"}`,
		"bad-entry":    `{"pe_base64":"TQ==","entry":"bad entry;"}`,
		"oversized":    `{"path":"` + strings.Repeat("a", 1100) + `"}`,
		"bad-args-b64": `{"path":"a.dll","args_base64":"***"}`,
	} {
		if _, err := runCapability(context.Background(), "linux.bof_pe", []byte(raw)); err == nil {
			t.Fatalf("%s: invalid params unexpectedly accepted", name)
		}
	}
}
