//go:build windows

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"golang.org/x/sys/windows/registry"
)

func TestCapsM8PersistRunKeyRoundTrip(t *testing.T) {
	subkey := fmt.Sprintf(`Software\CyberStrikeM8Test%d`, os.Getpid())
	path := `HKCU\` + subkey
	t.Cleanup(func() { _ = registry.DeleteKey(registry.CURRENT_USER, subkey) })
	ctx := context.Background()

	params, _ := json.Marshal(map[string]any{
		"mechanism": "run_key", "name": "CsUnitTest", "path": path, "command": `cmd.exe /c exit 0`,
	})
	res, err := runCapability(ctx, "linux.persist_install", params)
	if err != nil {
		t.Fatalf("run_key install: %v", err)
	}
	out := m8CapabilityMap(t, res)
	if out["installed"] != true || out["mechanism"] != "run_key" || out["hive"] != "HKCU" {
		t.Fatalf("run_key result = %v", out)
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, subkey, registry.QUERY_VALUE)
	if err != nil {
		t.Fatalf("open created key: %v", err)
	}
	val, _, err := k.GetStringValue("CsUnitTest")
	_ = k.Close()
	if err != nil || val != `cmd.exe /c exit 0` {
		t.Fatalf("registry value = %q err=%v", val, err)
	}

	removeParams, _ := json.Marshal(map[string]any{"name": "CsUnitTest", "path": path})
	res, err = runCapability(ctx, "linux.persist_remove", removeParams)
	if err != nil {
		t.Fatalf("run_key remove: %v", err)
	}
	out = m8CapabilityMap(t, res)
	if out["removed"] != true || out["existed"] != true || out["mechanism"] != "run_key" {
		t.Fatalf("remove result = %v", out)
	}
	res, err = runCapability(ctx, "linux.persist_remove", removeParams)
	if err != nil {
		t.Fatalf("run_key remove second: %v", err)
	}
	out = m8CapabilityMap(t, res)
	if out["removed"] != false || out["existed"] != false {
		t.Fatalf("second remove result = %v", out)
	}
}
