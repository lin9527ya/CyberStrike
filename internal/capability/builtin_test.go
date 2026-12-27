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
