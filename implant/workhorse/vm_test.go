package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/types/known/structpb"

	"github.com/cyberstrike/cyberstrike/internal/bytecode"
)

const vmTestSource = `
function main(params) {
  let total = 0;
  for (let i = 0; i < params.count; i++) {
    if (i % 2 == 0) { total = total + i; } else { total = total - 1; }
  }
  return {"sum": total, "host": params.host, "pair": [params.count, params.host]};
}
`

func vmCompile(t *testing.T, src string, maxSteps uint32) []byte {
	t.Helper()
	prog, _, _, err := bytecode.CompileWithOptions(src, bytecode.CompileOptions{MaxSteps: maxSteps})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	enc, err := prog.Encode()
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	return enc
}

func vmStructResult(t *testing.T, res capabilityResult) map[string]any {
	t.Helper()
	st, ok := res.msg.(*structpb.Struct)
	if !ok || st == nil {
		t.Fatalf("result type = %T, want *structpb.Struct", res.msg)
	}
	if res.typeName != "google.protobuf.Struct" {
		t.Fatalf("typeName = %q", res.typeName)
	}
	return st.AsMap()
}

func TestBytecodeVMCapabilityInlineAndPath(t *testing.T) {
	mod := vmCompile(t, vmTestSource, 0)
	raw, _ := json.Marshal(map[string]any{
		"bytecode_base64": base64.StdEncoding.EncodeToString(mod),
		"params":          map[string]any{"count": 5, "host": "box-1"},
		"max_steps":       5000,
	})
	res, err := runCapability(context.Background(), "linux.bytecode", raw)
	if err != nil {
		t.Fatalf("linux.bytecode: %v", err)
	}
	m := vmStructResult(t, res)
	if m["supported"] != true || m["exec_unit"] != "bytecode_vm" {
		t.Fatalf("result = %+v", m)
	}
	val, ok := m["value"].(map[string]any)
	if !ok {
		t.Fatalf("value = %T %+v", m["value"], m["value"])
	}
	if val["sum"] != float64(4) || val["host"] != "box-1" {
		t.Fatalf("value = %+v", val)
	}
	if pair, ok := val["pair"].([]any); !ok || len(pair) != 2 || pair[0] != float64(5) || pair[1] != "box-1" {
		t.Fatalf("pair = %+v", val["pair"])
	}
	if steps, _ := m["steps"].(float64); steps <= 0 {
		t.Fatalf("steps = %v", m["steps"])
	}
	if m["module_bytes"].(float64) != float64(len(mod)) || m["max_steps"].(float64) != 5000 {
		t.Fatalf("meta = %+v", m)
	}

	path := filepath.Join(t.TempDir(), "module.csb")
	if err := os.WriteFile(path, mod, 0o600); err != nil {
		t.Fatal(err)
	}
	rawPath, _ := json.Marshal(map[string]any{
		"path":   path,
		"params": map[string]any{"count": float64(3), "host": "box-2"},
	})
	res, err = runCapability(context.Background(), "linux.bytecode", rawPath)
	if err != nil {
		t.Fatalf("linux.bytecode path: %v", err)
	}
	m = vmStructResult(t, res)
	val = m["value"].(map[string]any)
	// count=3: i=0 +0, i=1 -1, i=2 +2 => 1
	if val["sum"] != float64(1) || val["host"] != "box-2" {
		t.Fatalf("path value = %+v", val)
	}
	// Omitting the params object passes an empty parameter map.
	lenMod := vmCompile(t, `function main(params) { return len(params); }`, 0)
	rawEmpty, _ := json.Marshal(map[string]any{"bytecode_base64": base64.StdEncoding.EncodeToString(lenMod)})
	if res, err := runCapability(context.Background(), "linux.bytecode", rawEmpty); err != nil {
		t.Fatalf("empty params VM: %v", err)
	} else if val := vmStructResult(t, res)["value"]; val != float64(0) {
		t.Fatalf("empty params value = %+v", val)
	}
}

func TestBytecodeVMValidationAndRuntimeErrors(t *testing.T) {
	mod := vmCompile(t, `function main(params) { return params.x + 1; }`, 0)
	b64 := base64.StdEncoding.EncodeToString(mod)
	bad := map[string]map[string]any{
		"neither":        {"params": map[string]any{}},
		"both":           {"path": "a.csb", "bytecode_base64": b64},
		"bad-base64":     {"bytecode_base64": "***"},
		"empty-b64":      {"bytecode_base64": ""},
		"bad-module":     {"bytecode_base64": base64.StdEncoding.EncodeToString([]byte("NOPE"))},
		"params-array":   {"bytecode_base64": b64, "params": []any{1, 2}},
		"max-steps-zero": {"bytecode_base64": b64, "max_steps": 0},
		"max-steps-high": {"bytecode_base64": b64, "max_steps": bytecode.MaxStepsHard + 1},
	}
	for name, m := range bad {
		raw, _ := json.Marshal(m)
		if _, err := runCapability(context.Background(), "linux.bytecode", raw); err == nil {
			t.Errorf("%s: invalid params accepted", name)
		}
	}

	// Step limit from task params overrides the header downward.
	spin := vmCompile(t, `function main(params) { while (true) { } return 1; }`, 0)
	raw, _ := json.Marshal(map[string]any{
		"bytecode_base64": base64.StdEncoding.EncodeToString(spin),
		"max_steps":       500,
	})
	_, err := runCapability(context.Background(), "linux.bytecode", raw)
	if err == nil || !strings.Contains(err.Error(), "step limit") {
		t.Fatalf("step limit error = %v", err)
	}

	// Runtime type error surfaces without crashing.
	typeErr := vmCompile(t, `function main(params) { return "a" - 1; }`, 0)
	raw, _ = json.Marshal(map[string]any{"bytecode_base64": base64.StdEncoding.EncodeToString(typeErr)})
	if _, err := runCapability(context.Background(), "linux.bytecode", raw); err == nil {
		t.Fatal("runtime type error unexpectedly succeeded")
	}

	// Oversized module file is rejected.
	huge := filepath.Join(t.TempDir(), "huge.csb")
	if err := os.WriteFile(huge, make([]byte, bytecode.MaxModuleBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, _ = json.Marshal(map[string]any{"path": huge})
	if _, err := runCapability(context.Background(), "linux.bytecode", raw); err == nil {
		t.Fatal("oversized module file accepted")
	}
}
