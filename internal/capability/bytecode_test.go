package capability

import (
	"encoding/base64"
	"testing"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/bytecode"
)

func TestLinuxBytecodeCapabilityContract(t *testing.T) {
	b, ok := Lookup("linux.bytecode")
	if !ok {
		t.Fatal("linux.bytecode not registered")
	}
	if b.ExecUnit != pb.ExecUnit_EXEC_UNIT_BYTECODE_VM || b.NoiseTier != 1 || !b.AIAllowed ||
		b.LeaseMode != pb.LeaseMode_LEASE_MODE_SHARED_READ || b.OutputNormalizer == "" {
		t.Fatalf("capability contract = %+v", b)
	}
	if alias, ok := Lookup("bytecode"); !ok || alias.ID != "linux.bytecode" {
		t.Fatalf("alias bytecode = %+v ok=%v", alias, ok)
	}
	mod := []byte("CSVMdummy")
	valid := []string{
		`{"bytecode_base64":"` + base64.StdEncoding.EncodeToString(mod) + `"}`,
		`{"path":"/tmp/x.csb","params":{"a":1},"max_steps":100}`,
	}
	for _, raw := range valid {
		if err := ValidateParams(b, []byte(raw)); err != nil {
			t.Errorf("valid params rejected %s: %v", raw, err)
		}
	}
	invalid := []string{
		`{}`,
		`{"path":"/tmp/a","bytecode_base64":"` + base64.StdEncoding.EncodeToString(mod) + `"}`,
		`{"bytecode_base64":"***"}`,
		`{"bytecode_base64":"` + base64.StdEncoding.EncodeToString(make([]byte, bytecode.MaxModuleBytes+1)) + `"}`,
		`{"path":"/tmp/a","params":[1,2]}`,
		`{"path":"/tmp/a","max_steps":0}`,
		`{"path":"/tmp/a","max_steps":1000001}`,
	}
	for _, raw := range invalid {
		if err := ValidateParams(b, []byte(raw)); err == nil {
			t.Errorf("invalid params accepted: %s", raw)
		}
	}
}
