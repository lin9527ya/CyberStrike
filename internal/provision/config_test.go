package provision

import (
	"path/filepath"
	"testing"
)

func TestSaveLoadConfig(t *testing.T) {
	cfg := ImplantConfig{
		ListenerID: "l1", ServerURL: "http://127.0.0.1:8080", ImplantUUID: "i1", KeyID: "k1",
		PrivateKey:      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		ServerPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		SleepSec:        1, JitterPct: 10,
	}
	path := filepath.Join(t.TempDir(), "implant.json")
	if err := SaveConfig(path, cfg); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got.ImplantUUID != cfg.ImplantUUID || got.ListenerID != cfg.ListenerID {
		t.Fatalf("roundtrip mismatch: %+v", got)
	}
	if _, err := got.StaticKey(); err != nil {
		t.Fatalf("static key: %v", err)
	}
}
