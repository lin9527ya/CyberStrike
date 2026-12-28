package capability

import "testing"

func TestLookupAndValidate(t *testing.T) {
	if _, ok := Lookup("whoami"); !ok {
		t.Fatal("alias whoami not found")
	}
	if b, ok := Lookup("linux.cat"); !ok {
		t.Fatal("linux.cat not found")
	} else {
		if err := ValidateParams(b, []byte(`{}`)); err == nil {
			t.Fatal("cat without path should fail")
		}
		if err := ValidateParams(b, []byte(`{"path":"/etc/hostname","max_bytes":128}`)); err != nil {
			t.Fatalf("valid cat params rejected: %v", err)
		}
	}
	ls, _ := Lookup("linux.ls")
	if err := ValidateParams(ls, []byte(`{}`)); err != nil {
		t.Fatalf("ls default path rejected: %v", err)
	}
	if err := ValidateParams(ls, []byte(`not-json`)); err == nil {
		t.Fatal("invalid JSON accepted")
	}
}

func TestM8BuiltinsLookupAndValidate(t *testing.T) {
	for alias, want := range map[string]string{
		"netstat": "linux.netstat", "users": "linux.users", "env": "linux.env",
		"sysinfo": "linux.sysinfo", "hash": "linux.hash", "exec": "linux.exec",
	} {
		b, ok := Lookup(alias)
		if !ok || b.ID != want {
			t.Fatalf("alias %q resolved to %q (ok=%v), want %q", alias, b.ID, ok, want)
		}
		if err := LintBuiltin(b, knownCleanupSet()); err != nil {
			t.Fatalf("builtin %s fails linter: %v", b.ID, err)
		}
	}

	exec, _ := Lookup("linux.exec")
	if exec.NoiseTier != 3 || exec.AIAllowed || exec.Delivery.String() != "DELIVERY_SEMANTICS_AT_MOST_ONCE" {
		t.Fatalf("unexpected linux.exec metadata: %+v", exec)
	}
	if err := ValidateParams(exec, []byte(`{"argv":["/bin/echo","hi"]}`)); err != nil {
		t.Fatalf("valid exec params rejected: %v", err)
	}
	if err := ValidateParams(exec, []byte(`{"argv":["/bin/echo","hi"],"timeout_sec":600}`)); err != nil {
		t.Fatalf("valid exec timeout rejected: %v", err)
	}
	for _, bad := range []string{
		`{}`,
		`{"argv":[]}`,
		`{"argv":"echo"}`,
		`{"argv":[""]}`,
		`{"argv":["echo","x"],"timeout_sec":0}`,
		`{"argv":["echo","x"],"timeout_sec":601}`,
	} {
		if err := ValidateParams(exec, []byte(bad)); err == nil {
			t.Fatalf("invalid exec params accepted: %s", bad)
		}
	}

	hash, _ := Lookup("linux.hash")
	if err := ValidateParams(hash, []byte(`{}`)); err == nil {
		t.Fatal("hash without path should fail")
	}
	if err := ValidateParams(hash, []byte(`{"path":"/etc/hostname"}`)); err != nil {
		t.Fatalf("valid hash params rejected: %v", err)
	}
	netstat, _ := Lookup("linux.netstat")
	if len(netstat.OS) != 2 || netstat.OS[0] != "linux" || netstat.OS[1] != "windows" {
		t.Fatalf("netstat OS platforms = %v, want linux+windows", netstat.OS)
	}
}
