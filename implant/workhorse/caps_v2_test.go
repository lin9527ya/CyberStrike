package main

import (
	"context"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/structpb"
)

func v2Struct(t *testing.T, res capabilityResult) map[string]any {
	t.Helper()
	st, ok := res.msg.(*structpb.Struct)
	if !ok {
		t.Fatalf("result msg type = %T, want *structpb.Struct", res.msg)
	}
	return st.AsMap()
}

func TestCapsV2PortCheck(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	target := ln.Addr().String()
	res, err := runCapability(context.Background(), "linux.port_check",
		[]byte(`{"target":"`+target+`","timeout_ms":1000}`))
	if err != nil {
		t.Fatalf("port_check reachable: %v", err)
	}
	m := v2Struct(t, res)
	if m["target"] != target || m["reachable"] != true {
		t.Fatalf("reachable port_check = %+v", m)
	}
	_ = ln.Close()
	// The closed listener address must now report unreachable (timeout or
	// connection refused are both acceptable on loopback).
	res, err = runCapability(context.Background(), "linux.port_check",
		[]byte(`{"target":"`+target+`","timeout_ms":300}`))
	if err != nil {
		// Connection refused surfaces as a structured result, but tolerate an
		// error from platforms that treat it as fatal input failure.
		return
	}
	if m := v2Struct(t, res); m["reachable"] != false {
		t.Fatalf("closed port_check = %+v", m)
	}
	if _, err := runCapability(context.Background(), "linux.port_check", []byte(`{}`)); err == nil {
		t.Fatal("port_check without target should fail")
	}
}

func TestCapsV2PersistenceAndCredEnumShapes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := runCapability(ctx, "linux.cron", []byte(`{}`))
	if err != nil {
		t.Fatalf("linux.cron: %v", err)
	}
	m := v2Struct(t, res)
	if m["os"] != runtime.GOOS {
		t.Fatalf("cron os = %v, want %s", m["os"], runtime.GOOS)
	}
	entries, ok := m["entries"].([]any)
	if !ok {
		t.Fatalf("cron entries type = %T, want list", m["entries"])
	}
	if count, _ := m["count"].(float64); int(count) != len(entries) {
		t.Fatalf("cron count=%v len(entries)=%d", m["count"], len(entries))
	}
	for _, e := range entries {
		if s, ok := e.(string); !ok || strings.TrimSpace(s) == "" {
			t.Fatalf("cron entry = %#v, want non-empty path string", e)
		}
	}

	res, err = runCapability(ctx, "linux.cred_enum", []byte(`{}`))
	if err != nil {
		t.Fatalf("linux.cred_enum: %v", err)
	}
	cm := v2Struct(t, res)
	if cm["os"] != runtime.GOOS {
		t.Fatalf("cred_enum os = %v, want %s", cm["os"], runtime.GOOS)
	}
	if runtime.GOOS == "linux" {
		shadow, ok := cm["shadow_check"].(map[string]any)
		if !ok || shadow["path"] != "/etc/shadow" {
			t.Fatalf("cred_enum shadow_check = %#v", cm["shadow_check"])
		}
		if _, hasReadable := shadow["readable"].(bool); !hasReadable {
			t.Fatalf("cred_enum shadow_check missing readable bool: %#v", shadow)
		}
	}
}

func TestCapsV2RegistryQuery(t *testing.T) {
	ctx := context.Background()
	if runtime.GOOS != "windows" {
		res, err := runCapability(ctx, "linux.reg", []byte(`{"hive":"HKLM","path":"SOFTWARE"}`))
		if err != nil {
			t.Fatalf("linux.reg on non-windows: %v", err)
		}
		m := v2Struct(t, res)
		if m["supported"] != false {
			t.Fatalf("linux.reg supported = %v, want false on %s", m["supported"], runtime.GOOS)
		}
		return
	}
	if _, err := runCapability(ctx, "linux.reg", []byte(`{"hive":"BOGUS","path":"SOFTWARE"}`)); err == nil {
		t.Fatal("windows registry query with invalid hive should fail")
	}
}
