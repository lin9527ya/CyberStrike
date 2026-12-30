package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/structpb"
)

func v3Struct(t *testing.T, res capabilityResult) map[string]any {
	t.Helper()
	st, ok := res.msg.(*structpb.Struct)
	if !ok {
		t.Fatalf("result msg type = %T, want *structpb.Struct", res.msg)
	}
	return st.AsMap()
}

func TestCapsV3PortScan(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	openPort := ln.Addr().(*net.TCPAddr).Port
	defer ln.Close()
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := closedLn.Addr().(*net.TCPAddr).Port
	_ = closedLn.Close()
	params, _ := json.Marshal(map[string]any{
		"cidr": "127.0.0.1", "ports": fmt.Sprintf("%d,%d", openPort, closedPort),
		"timeout_ms": 500, "concurrency": 4,
	})
	res, err := runCapability(context.Background(), "linux.port_scan", params)
	if err != nil {
		t.Fatalf("port_scan: %v", err)
	}
	m := v3Struct(t, res)
	if m["supported"] != true || m["count"] != float64(1) {
		t.Fatalf("port_scan result = %+v", m)
	}
	open := m["open"].([]any)
	entry := open[0].(map[string]any)
	if entry["host"] != "127.0.0.1" || int(entry["port"].(float64)) != openPort {
		t.Fatalf("open entry = %+v", entry)
	}
	if _, err := runCapability(context.Background(), "linux.port_scan", []byte(`{"cidr":"127.0.0.1","ports":"0"}`)); err == nil {
		t.Fatal("port_scan invalid port should fail")
	}
	if _, err := runCapability(context.Background(), "linux.port_scan", []byte(`{"cidr":"not-an-ip","ports":"80"}`)); err == nil {
		t.Fatal("port_scan invalid cidr should fail")
	}
}

func TestCapsV3ProcessControl(t *testing.T) {
	var cmd *exec.Cmd
	sleeper := []string{"sleep", "30"}
	var name string
	if runtime.GOOS == "windows" {
		name = "ping"
		sleeper = []string{"-n", "30", "127.0.0.1"}
	} else {
		name = "sleep"
	}
	cmd = exec.Command(name, sleeper...)
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start sleeper %s: %v", name, err)
	}
	pid := cmd.Process.Pid
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})
	call := func(action string) map[string]any {
		t.Helper()
		params, _ := json.Marshal(map[string]any{"action": action, "pid": pid})
		res, err := runCapability(context.Background(), "linux.process_control", params)
		if err != nil {
			t.Fatalf("process_control %s: %v", action, err)
		}
		return v3Struct(t, res)
	}
	if m := call("suspend"); m["supported"] != true || m["suspended"] != true {
		t.Fatalf("suspend result = %+v", m)
	}
	if m := call("resume"); m["supported"] != true || m["resumed"] != true {
		t.Fatalf("resume result = %+v", m)
	}
	if m := call("force_kill"); m["supported"] != true || m["terminated"] != true {
		t.Fatalf("force_kill result = %+v", m)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("sleeper did not exit after force_kill")
	}
}

func TestCapsV3ServiceEnum(t *testing.T) {
	res, err := runCapability(context.Background(), "linux.service_enum", []byte(`{}`))
	if err != nil {
		t.Fatalf("service_enum: %v", err)
	}
	m := v3Struct(t, res)
	if m["supported"] != true {
		t.Fatalf("service_enum supported = %v", m["supported"])
	}
	if _, ok := m["services"].([]any); !ok {
		t.Fatalf("service_enum services type = %T", m["services"])
	}
	if int(m["count"].(float64)) != len(m["services"].([]any)) {
		t.Fatalf("service_enum count mismatch: %+v", m)
	}
}

func TestCapsV3RegistryWriteDelete(t *testing.T) {
	ctx := context.Background()
	keyPath := fmt.Sprintf(`Software\CyberStrikeTest%d`, time.Now().UnixNano())
	writeParams, _ := json.Marshal(map[string]any{
		"hive": "HKCU", "path": keyPath, "name": "TestValue", "value": "hello-v3", "value_type": "string",
	})
	deleteParams, _ := json.Marshal(map[string]any{
		"hive": "HKCU", "path": keyPath, "name": "TestValue",
	})
	if runtime.GOOS != "windows" {
		res, err := runCapability(ctx, "linux.registry_write", writeParams)
		if err != nil {
			t.Fatalf("registry_write non-windows: %v", err)
		}
		if m := v3Struct(t, res); m["supported"] != false {
			t.Fatalf("registry_write supported = %v on %s", m["supported"], runtime.GOOS)
		}
		return
	}
	res, err := runCapability(ctx, "linux.registry_write", writeParams)
	if err != nil {
		t.Fatalf("registry_write: %v", err)
	}
	m := v3Struct(t, res)
	if m["supported"] != true || m["written"] != true || m["verified"] != true || m["name"] != "TestValue" || m["value_bytes"] != float64(len("hello-v3")) {
		t.Fatalf("registry_write result = %+v", m)
	}
	res, err = runCapability(ctx, "linux.registry_delete", deleteParams)
	if err != nil {
		t.Fatalf("registry_delete: %v", err)
	}
	dm := v3Struct(t, res)
	if dm["supported"] != true || dm["existed"] != true || dm["removed"] != true || dm["verified_absent"] != true {
		t.Fatalf("registry_delete result = %+v", dm)
	}
	// Second delete is idempotent.
	res, err = runCapability(ctx, "linux.registry_delete", deleteParams)
	if err != nil {
		t.Fatalf("registry_delete second: %v", err)
	}
	if dm2 := v3Struct(t, res); dm2["existed"] != false || dm2["removed"] != false || dm2["verified_absent"] != true {
		t.Fatalf("registry_delete second result = %+v", dm2)
	}
	if _, err := runCapability(ctx, "linux.registry_write", []byte(`{"hive":"HKLM","path":"Software\\CyberStrikeTest","name":"x","value":"1","value_type":"bogus"}`)); err == nil {
		t.Fatal("registry_write invalid value_type should fail")
	}
}

func TestCapsV3ClipboardAndScreenshot(t *testing.T) {
	ctx := context.Background()
	if runtime.GOOS != "windows" {
		res, err := runCapability(ctx, "linux.screenshot", []byte(`{"max_width":320,"max_height":240}`))
		if err != nil {
			t.Fatalf("screenshot non-windows: %v", err)
		}
		if m := v3Struct(t, res); m["supported"] != false {
			t.Fatalf("screenshot supported = %v on %s", m["supported"], runtime.GOOS)
		}
		return
	}
	origRes, _ := runCapability(ctx, "linux.clipboard", []byte(`{"action":"get"}`))
	var original string
	if origRes.msg != nil {
		if v, ok := v3Struct(t, origRes)["text"].(string); ok {
			original = v
		}
	}
	t.Cleanup(func() {
		if original != "" {
			b, _ := json.Marshal(map[string]any{"action": "set", "text": original})
			_, _ = runCapability(ctx, "linux.clipboard", b)
		}
	})
	marker := fmt.Sprintf("CS_CLIPBOARD_V3_%d", time.Now().UnixNano())
	setParams, _ := json.Marshal(map[string]any{"action": "set", "text": marker})
	if res, err := runCapability(ctx, "linux.clipboard", setParams); err != nil {
		t.Fatalf("clipboard set: %v", err)
	} else if m := v3Struct(t, res); m["supported"] != true || m["written"] != true {
		t.Fatalf("clipboard set result = %+v", m)
	}
	res, err := runCapability(ctx, "linux.clipboard", []byte(`{"action":"get"}`))
	if err != nil {
		t.Fatalf("clipboard get: %v", err)
	}
	if m := v3Struct(t, res); m["supported"] != true || m["text"] != marker {
		t.Fatalf("clipboard get result = %+v, want %q", m, marker)
	}

	res, err = runCapability(ctx, "linux.screenshot", []byte(`{"max_width":320,"max_height":240}`))
	if err != nil {
		t.Fatalf("screenshot: %v", err)
	}
	m := v3Struct(t, res)
	if m["supported"] != true || m["format"] != "png" {
		t.Fatalf("screenshot result = %+v", m)
	}
	if w := int(m["width"].(float64)); w <= 0 || w > 320 {
		t.Fatalf("screenshot width = %d", w)
	}
	if h := int(m["height"].(float64)); h <= 0 || h > 240 {
		t.Fatalf("screenshot height = %d", h)
	}
	raw, err := base64.StdEncoding.DecodeString(m["image_base64"].(string))
	if err != nil || len(raw) < 8 || !bytes.Equal(raw[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) {
		t.Fatalf("screenshot png header invalid len=%d err=%v", len(raw), err)
	}
}

func TestCapsV3TokenImpersonate(t *testing.T) {
	ctx := context.Background()
	params, _ := json.Marshal(map[string]any{"pid": os.Getpid(), "action": "impersonate"})
	res, err := runCapability(ctx, "linux.token_impersonate", params)
	if runtime.GOOS != "windows" {
		if err != nil {
			t.Fatalf("token_impersonate non-windows: %v", err)
		}
		if m := v3Struct(t, res); m["supported"] != false {
			t.Fatalf("token_impersonate supported = %v on %s", m["supported"], runtime.GOOS)
		}
		return
	}
	if err != nil {
		t.Fatalf("token_impersonate: %v", err)
	}
	m := v3Struct(t, res)
	if m["supported"] != true || m["reverted"] != true || m["auto_reverted"] != true {
		t.Fatalf("token_impersonate result = %+v", m)
	}
	if sid, _ := m["user_sid"].(string); !strings.HasPrefix(sid, "S-1-") {
		t.Fatalf("token_impersonate user_sid = %q", sid)
	}
	if _, ok := m["privileges"].([]any); !ok {
		t.Fatalf("token_impersonate privileges type = %T", m["privileges"])
	}
	revertParams, _ := json.Marshal(map[string]any{"pid": os.Getpid(), "action": "revert"})
	res, err = runCapability(ctx, "linux.token_impersonate", revertParams)
	if err != nil {
		t.Fatalf("token_impersonate revert: %v", err)
	}
	if rm := v3Struct(t, res); rm["reverted"] != true || rm["active"] != false {
		t.Fatalf("token_impersonate revert result = %+v", rm)
	}
}

func TestCapsV3ParamValidation(t *testing.T) {
	if _, err := runCapability(context.Background(), "linux.process_control", []byte(`{"action":"nuke","pid":1}`)); err == nil {
		t.Fatal("process_control invalid action should fail")
	}
	if _, err := runCapability(context.Background(), "linux.clipboard", []byte(`{"action":"set","text":""}`)); err == nil {
		t.Fatal("clipboard set empty text should fail")
	}
}
