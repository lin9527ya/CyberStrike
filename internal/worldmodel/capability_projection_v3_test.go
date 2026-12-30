package worldmodel

import (
	"database/sql"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
)

func TestProjectV3PostExCapabilities(t *testing.T) {
	svc, st, ctx := newTestService(t)
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	sid, err := svc.RegisterCheckin(ctx, CheckinInput{
		TraceID: "tr-v3", ListenerID: "l-v3", VRFID: "vrf-1",
		ImplantUUID: "imp-v3", Report: sampleReport(), Now: now,
	})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	raw := func(m map[string]any) []byte {
		t.Helper()
		s, err := structpb.NewStruct(m)
		if err != nil {
			t.Fatal(err)
		}
		b, err := proto.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	steps := []ResultNormalization{
		{SessionID: sid, TaskID: "t-proc", CapabilityID: "linux.process_control", PayloadType: "google.protobuf.Struct",
			TraceID: "tr-v3", Now: now.Add(time.Second), Payload: raw(map[string]any{
				"supported": true, "pid": 1234, "action": "suspend", "suspended": true,
			})},
		{SessionID: sid, TaskID: "t-scan", CapabilityID: "linux.port_scan", PayloadType: "google.protobuf.Struct",
			TraceID: "tr-v3", Now: now.Add(2 * time.Second), Payload: raw(map[string]any{
				"supported": true, "cidr": "10.0.0.0/24",
				"open": []any{
					map[string]any{"host": "10.0.0.9", "port": 445},
					map[string]any{"host": "10.0.0.10", "port": 3389},
				}, "count": 2,
			})},
		{SessionID: sid, TaskID: "t-svc", CapabilityID: "linux.service_enum", PayloadType: "google.protobuf.Struct",
			TraceID: "tr-v3", Now: now.Add(3 * time.Second), Payload: raw(map[string]any{
				"supported": true, "os": "windows", "count": 2,
				"services": []any{
					map[string]any{"name": "WinDefend", "state": "running"},
					map[string]any{"name": "CrowdStrike Falcon Service", "state": "running"},
				},
			})},
		{SessionID: sid, TaskID: "t-regw", CapabilityID: "linux.registry_write", PayloadType: "google.protobuf.Struct",
			TraceID: "tr-v3", Now: now.Add(4 * time.Second), Payload: raw(map[string]any{
				"supported": true, "written": true, "hive": "HKCU", "path": `Software\CyberStrikeTest`,
				"name": "Run", "value_type": "string",
			})},
		{SessionID: sid, TaskID: "t-token", CapabilityID: "linux.token_impersonate", PayloadType: "google.protobuf.Struct",
			TraceID: "tr-v3", Now: now.Add(5 * time.Second), Payload: raw(map[string]any{
				"supported": true, "pid": 4, "user_sid": "S-1-5-21-1000", "account": "svc-admin",
				"domain": "CORP", "elevated": true, "reverted": true,
			})},
		{SessionID: sid, TaskID: "t-card", CapabilityID: "linux.screenshot", PayloadType: "google.protobuf.Struct",
			TraceID: "tr-v3", Now: now.Add(6 * time.Second), Payload: raw(map[string]any{
				"supported": true, "format": "png", "width": 100, "height": 50, "image_base64": "eHl6",
			})},
	}
	if err := st.Write(ctx, func(tx *sql.Tx) error {
		for _, s := range steps {
			if _, err := svc.NormalizeResultTx(ctx, tx, s); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("normalize v3 batch: %v", err)
	}
	db := st.DB()
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_nodes WHERE entity_type = 3`); n < 3 {
		t.Fatalf("ENDPOINT nodes = %d, want >= 3 (checkin + 2 scan ports)", n)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_edges WHERE edge_type = 'EDGE_TYPE_CAN_REACH'`); n < 2 {
		t.Fatalf("CAN_REACH edges = %d, want >= 2", n)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_nodes WHERE entity_type = 8`); n < 2 {
		t.Fatalf("SECURITY_CONTROL nodes = %d, want >= 2 (WinDefend + Falcon)", n)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_nodes WHERE entity_type = 10`); n < 1 {
		t.Fatalf("ARTIFACT nodes = %d, want >= 1 (registry persistence)", n)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_nodes WHERE entity_type = 5`); n < 2 {
		t.Fatalf("IDENTITY nodes = %d, want >= 2 (checkin + impersonated token)", n)
	}
	var sidOrArn string
	if err := db.QueryRow(`SELECT props_json FROM canonical_nodes WHERE entity_type = 5 AND props_json LIKE '%svc-admin%'`).Scan(&sidOrArn); err != nil || sidOrArn == "" {
		t.Fatalf("impersonated identity node missing: %v", err)
	}
}
