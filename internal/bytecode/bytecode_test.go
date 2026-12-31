package bytecode

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

const sampleSource = `
// sum even indices, subtract odd ones, then bump by 3 via while
function main(params) {
  let total = 0;
  for (let j = 0; j < params.count; j++) {
    if (j % 2 == 0) {
      total = total + j;
    } else {
      total = total - 1;
    }
  }
  let i = 0;
  while (i < 3) {
    total = total + 1;
    i++;
  }
  return {"sum": total, "host": params.host, "items": [1, 2, 3], "meta": params.meta};
}
`

func mustCompile(t *testing.T, src string) ([]byte, CompileInfo) {
	t.Helper()
	prog, info, warnings, err := CompileWithOptions(src, CompileOptions{})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if len(warnings) > 0 {
		t.Logf("warnings: %v", warnings)
	}
	enc, err := prog.Encode()
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	return enc, info
}

func TestCompileEncodeDecodeDisassembleAndRun(t *testing.T) {
	encoded, info := mustCompile(t, sampleSource)
	if info.Locals != 3 || info.Constants == 0 || info.CodeBytes == 0 || info.MaxSteps != DefaultMaxSteps {
		t.Fatalf("info = %+v", info)
	}
	if len(info.ParamsUsed) != 3 || info.ParamsUsed[0] != "count" || info.ParamsUsed[1] != "host" || info.ParamsUsed[2] != "meta" {
		t.Fatalf("params_used = %v", info.ParamsUsed)
	}
	if info.SHA256 == "" || len(info.SHA256) != 64 {
		t.Fatalf("sha256 = %q", info.SHA256)
	}
	// Compilation is deterministic.
	encoded2, info2 := mustCompile(t, sampleSource)
	if string(encoded) != string(encoded2) || info.SHA256 != info2.SHA256 {
		t.Fatal("compile output not deterministic")
	}
	prog, err := Decode(encoded)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if err := prog.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	dis, err := Disassemble(encoded)
	if err != nil || !strings.Contains(dis, "PUSH_CONST") || !strings.Contains(dis, "MAKE_OBJECT") || !strings.Contains(dis, ".const") {
		t.Fatalf("disassembly = %q err=%v", dis, err)
	}
	res, err := Run(context.Background(), encoded, map[string]any{
		"count": float64(5), "host": "host-1", "meta": map[string]any{"tag": "x"},
	}, RunOptions{})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	m, ok := res.Value.(map[string]any)
	if !ok {
		t.Fatalf("result type = %T", res.Value)
	}
	if m["sum"] != float64(7) || m["host"] != "host-1" || len(m["items"].([]any)) != 3 {
		t.Fatalf("result = %+v", m)
	}
	if meta, ok := m["meta"].(map[string]any); !ok || meta["tag"] != "x" {
		t.Fatalf("meta = %+v", m["meta"])
	}
	if res.Steps == 0 || res.MaxSteps != DefaultMaxSteps || res.ModuleBytes != len(encoded) {
		t.Fatalf("run meta = %+v", res)
	}
	// JSON output is bounded and serializable.
	if raw, err := json.Marshal(res.Value); err != nil || len(raw) == 0 {
		t.Fatalf("marshal result: %v", err)
	}
}

func TestExpressionsShortCircuitAndTypes(t *testing.T) {
	src := `
function main(params) {
  let a = params.a;
  let b = params.b;
  let arr = [a, b, a + b];
  let obj = { "first": arr[0], second: arr[2], nested: params.sub };
  let text = "x" + "y" + params.suffix;
  let logic = (a < b) && !(a == b) || false;
  let sc1 = false && (1 / 0 == 0);
  let sc2 = true || (1 / 0 == 0);
  return [obj, text, logic, sc1, sc2, len(arr), arr[1]];
}
`
	enc, _ := mustCompile(t, src)
	res, err := Run(context.Background(), enc, map[string]any{
		"a": float64(3), "b": float64(5), "suffix": "-z", "sub": map[string]any{"k": float64(9)},
	}, RunOptions{})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	out := res.Value.([]any)
	obj := out[0].(map[string]any)
	if obj["first"] != float64(3) || obj["second"] != float64(8) || obj["nested"].(map[string]any)["k"] != float64(9) {
		t.Fatalf("obj = %+v", obj)
	}
	if out[1] != "xy-z" || out[2] != true || out[3] != false || out[4] != true || out[5] != float64(3) || out[6] != float64(5) {
		t.Fatalf("out = %+v", out)
	}
}

func TestRuntimeLimitErrorsAndCancellation(t *testing.T) {
	// Step limit (infinite loop) is enforced.
	spinProg, _, _, err := CompileWithOptions(`function main(params) { while (true) { } return 1; }`, CompileOptions{MaxSteps: MaxStepsHard})
	if err != nil {
		t.Fatal(err)
	}
	spin, err := spinProg.Encode()
	if err != nil {
		t.Fatal(err)
	}
	_, err = Run(context.Background(), spin, nil, RunOptions{MaxSteps: 1000})
	if !errors.Is(err, ErrStepLimit) {
		t.Fatalf("step limit error = %v", err)
	}
	// A pre-cancelled context stops the VM before executing the first instruction.
	preCtx, preCancel := context.WithCancel(context.Background())
	preCancel()
	if _, err := Run(preCtx, spin, nil, RunOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-cancel error = %v", err)
	}
	// A deadline interrupts a long-running allocation-heavy loop.
	heavyProg, _, _, err := CompileWithOptions(`function main(params) {
		let s = "a";
		while (true) {
			let arr = [s, s + "b", s + "c", {"k": s, "n": len(s)}];
			if (len(s) > 1000) { s = "a"; } else { s = s + "x"; }
			let keep = arr[3];
		}
		return 1;
	}`, CompileOptions{MaxSteps: MaxStepsHard})
	if err != nil {
		t.Fatal(err)
	}
	heavy, _ := heavyProg.Encode()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	started := time.Now()
	_, err = Run(ctx, heavy, nil, RunOptions{})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("deadline error = %v", err)
	}
	if time.Since(started) > 3*time.Second {
		t.Fatalf("cancellation took too long: %s", time.Since(started))
	}
	// Division/modulo by zero and type errors.
	for name, src := range map[string]string{
		"divzero":        `function main(params) { return 1 / 0; }`,
		"modzero":        `function main(params) { return 5 % 0; }`,
		"type":           `function main(params) { return "a" - 1; }`,
		"index":          `function main(params) { let a = [1]; return a[3]; }`,
		"field":          `function main(params) { let a = 5; return a.x; }`,
		"order":          `function main(params) { return "a" < 1; }`,
		"duplicate":      `function main(params) { return {"a": 1, "a": 2}; }`,
		"len":            `function main(params) { return len(params.n); }`,
		"non-string-key": `function main(params) { let o = {}; return o[1]; }`,
	} {
		enc, _ := mustCompile(t, src)
		if _, err := Run(context.Background(), enc, map[string]any{"n": float64(1)}, RunOptions{}); err == nil {
			t.Fatalf("%s: expected runtime error", name)
		}
	}
	// max steps above hard ceiling rejected.
	if _, err := Run(context.Background(), spin, nil, RunOptions{MaxSteps: MaxStepsHard + 1}); err == nil {
		t.Fatal("max_steps above hard ceiling accepted")
	}
}

func TestModuleValidationAndTampering(t *testing.T) {
	enc, _ := mustCompile(t, `function main(params) { return params.x + 1; }`)
	if _, err := Decode([]byte("NOPE")); err == nil {
		t.Fatal("bad magic accepted")
	}
	if _, err := Decode(enc[:len(enc)-1]); err == nil {
		t.Fatal("truncated module accepted")
	}
	if _, err := Decode(append(append([]byte(nil), enc...), 0)); err == nil {
		t.Fatal("trailing bytes accepted")
	}
	badVer := append([]byte(nil), enc...)
	badVer[4] = 99
	if _, err := Decode(badVer); err == nil {
		t.Fatal("bad version accepted")
	}
	// Corrupt a jump target in an if/while program so Validate rejects it.
	branch := `function main(params) { if (params.x > 0) { return 1; } return 0; }`
	p, _, err := Compile(branch)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+3 <= len(p.Code); i++ {
		if p.Code[i] == OpJz || p.Code[i] == OpJmp {
			p.Code[i+1] = 0xFE
			p.Code[i+2] = 0xFF
			break
		}
	}
	if err := p.Validate(); err == nil {
		t.Fatal("out-of-range jump target accepted")
	}
	if _, err := p.Encode(); err == nil {
		t.Fatal("invalid program encoded")
	}
}

func TestLintAndCompileDiagnostics(t *testing.T) {
	ok := Lint(sampleSource)
	if !ok.OK || len(ok.Errors) != 0 || len(ok.Info.ParamsUsed) != 3 {
		t.Fatalf("lint sample = %+v", ok)
	}
	if ok.Info.SHA256 == "" {
		t.Fatal("lint info missing sha256")
	}
	// Warnings: unbounded loop, no return, unused local.
	warnSrc := `function main(params) { let unused = 1; while (true) { } }`
	res := Lint(warnSrc)
	if !res.OK || len(res.Warnings) < 2 {
		t.Fatalf("warnings = %+v", res)
	}
	joined := strings.Join(res.Warnings, "|")
	for _, want := range []string{"unbounded", "no return", "never used"} {
		if !strings.Contains(joined, want) {
			t.Errorf("warnings missing %q: %s", want, joined)
		}
	}
	// Compile errors.
	bad := map[string]string{
		"wrong-fn":      `function other(params) { return 1; }`,
		"wrong-param":   `function main(ctx) { return 1; }`,
		"call":          `function main(params) { return exec(params.x); }`,
		"undeclared":    `function main(params) { return missing + 1; }`,
		"assign-params": `function main(params) { params = 1; return 0; }`,
		"duplicate":     `function main(params) { let a = 1; let a = 2; return a; }`,
		"bad-syntax":    `function main(params) { let = 1; return 0; }`,
		"missing-semi":  `function main(params) { let a = 1 return a; }`,
		"no-entry":      `let a = 1;`,
		"native-call":   `function main(params) { return system("id"); }`,
		"for-bad":       `function main(params) { for (;) { } return 1; }`,
	}
	for name, src := range bad {
		if _, _, err := Compile(src); err == nil {
			t.Errorf("%s: invalid source compiled", name)
		}
		if lr := Lint(src); lr.OK || len(lr.Errors) == 0 {
			t.Errorf("%s: lint did not report error: %+v", name, lr)
		}
	}
	// Source size limit.
	if _, _, err := Compile("//" + strings.Repeat("a", 70*1024)); err == nil {
		t.Fatal("oversized source accepted")
	}
}
