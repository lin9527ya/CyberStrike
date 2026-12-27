//go:build linux && amd64

package coffload

import (
	"os"
	"testing"
)

func TestLoadAndCallBOF(t *testing.T) {
	data, err := os.ReadFile("testdata/bof_demo.o")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	mod, err := Load(data)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	defer mod.Close()
	// bof_demo.c: global=7; go(args,len) = global + helper2(len); helper2(x)=2*x.
	args := make([]byte, 10)
	ret, err := mod.CallBOF("go", args)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if ret != 27 {
		t.Fatalf("return = %d, want 27", ret)
	}
	// Calling with an unknown entry must fail.
	if _, err := mod.CallBOF("missing", nil); err == nil {
		t.Fatal("missing entry accepted")
	}
}

func TestLoadRejectsGarbage(t *testing.T) {
	if _, err := Load([]byte("not a coff file")); err == nil {
		t.Fatal("garbage accepted")
	}
}
