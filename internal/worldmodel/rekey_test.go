package worldmodel

import (
	"testing"
	"time"
)

// TestRekeyCheckinDoesNotEmitSessionOnline verifies that a rekey handshake
// resumes the same session and only audits session.rekey instead of emitting
// another session.online outbox event.
func TestRekeyCheckinDoesNotEmitSessionOnline(t *testing.T) {
	svc, st, ctx := newTestService(t)
	now := time.Date(2026, 1, 5, 12, 0, 0, 0, time.UTC)
	sid, err := svc.RegisterCheckin(ctx, CheckinInput{
		TraceID: "trace-1", ListenerID: "listener-1", VRFID: "vrf-1",
		ImplantUUID: "implant-1", Report: sampleReport(), Now: now,
	})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	db := st.DB()
	if n := count(t, db, `SELECT COUNT(1) FROM outbox WHERE topic = 'session.online' AND aggregate_id = ?`, sid); n != 1 {
		t.Fatalf("session.online after first checkin = %d, want 1", n)
	}

	rekeySID, err := svc.RegisterCheckin(ctx, CheckinInput{
		TraceID: "trace-2", ListenerID: "listener-1", VRFID: "vrf-1",
		ImplantUUID: "implant-1", Report: sampleReport(), Now: now.Add(time.Minute), Rekey: true,
	})
	if err != nil {
		t.Fatalf("rekey register: %v", err)
	}
	if rekeySID != sid {
		t.Fatalf("rekey session id = %s, want %s", rekeySID, sid)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM outbox WHERE topic = 'session.online' AND aggregate_id = ?`, sid); n != 1 {
		t.Fatalf("session.online after rekey = %d, want 1", n)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM audit_ledger WHERE action = 'session.rekey' AND target_id = ?`, sid); n != 1 {
		t.Fatalf("session.rekey audits = %d, want 1", n)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM audit_ledger WHERE action = 'session.checkin' AND target_id = ?`, sid); n != 1 {
		t.Fatalf("session.checkin audits = %d, want 1", n)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM sessions`); n != 1 {
		t.Fatalf("sessions after rekey = %d, want 1", n)
	}
}
