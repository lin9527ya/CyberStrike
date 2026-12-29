package gateway

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/noisechan"
	"github.com/cyberstrike/cyberstrike/internal/store"
)

func TestResolveKeyEpoch(t *testing.T) {
	cases := []struct {
		name      string
		requested uint32
		existing  uint32
		has       bool
		wantEpoch uint32
		wantRekey bool
		wantOK    bool
	}{
		{"fresh adopt zero", 0, 0, false, 1, false, true},
		{"fresh explicit one", 1, 0, false, 1, false, true},
		{"fresh rejects future", 2, 0, false, 0, false, false},
		{"reconnect adopts persisted", 0, 4, true, 4, false, true},
		{"reconnect same epoch", 4, 4, true, 4, false, true},
		{"rekey next epoch", 5, 4, true, 5, true, true},
		{"rekey on epoch one", 2, 1, true, 2, true, true},
		{"rejects stale epoch", 3, 4, true, 0, false, false},
		{"rejects skipped epoch", 6, 4, true, 0, false, false},
		{"zero persisted treated as one", 1, 0, true, 1, false, true},
	}
	for _, tc := range cases {
		epoch, rekey, ok := resolveKeyEpoch(tc.requested, tc.existing, tc.has)
		if epoch != tc.wantEpoch || rekey != tc.wantRekey || ok != tc.wantOK {
			t.Errorf("%s: resolveKeyEpoch(%d,%d,%v) = (%d,%v,%v), want (%d,%v,%v)",
				tc.name, tc.requested, tc.existing, tc.has, epoch, rekey, ok,
				tc.wantEpoch, tc.wantRekey, tc.wantOK)
		}
	}
}

func TestShouldNotifyRekey(t *testing.T) {
	if !shouldNotifyRekey(time.Minute, 0, 0, time.Minute, false) {
		t.Fatal("age threshold should trigger")
	}
	if shouldNotifyRekey(time.Minute, 0, 0, time.Minute, true) {
		t.Fatal("notified transport must not be notified twice")
	}
	if !shouldNotifyRekey(0, 100, 100, 0, false) {
		t.Fatal("byte threshold should trigger")
	}
	if shouldNotifyRekey(0, 99, 100, 0, false) {
		t.Fatal("below byte threshold must not trigger")
	}
	if shouldNotifyRekey(time.Hour, 1<<30, 0, 0, false) {
		t.Fatal("zero thresholds disable notification")
	}
	if shouldNotifyRekey(time.Second, 0, 0, time.Hour, false) {
		t.Fatal("below age threshold must not trigger")
	}
}

func newPolicyTestGateway(t *testing.T) (*Gateway, string) {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "gateway.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := store.Migrate(ctx, db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	st := store.New(db)
	t.Cleanup(func() { _ = st.Close() })
	if _, err := db.ExecContext(ctx, `
INSERT INTO sessions (session_id, entity_id, implant_uuid, vrf_id, state, sleep_sec, jitter_pct, last_seen_at, created_at)
VALUES ('sess-1', 'ent-1', 'imp-1', 'vrf-1', 'ONLINE', 2, 10, 1, 1)`); err != nil {
		t.Fatalf("insert session: %v", err)
	}
	return &Gateway{store: st}, "sess-1"
}

func decodePolicyFrame(t *testing.T, f *pb.Frame) *pb.HeartbeatPolicy {
	t.Helper()
	if f == nil {
		t.Fatal("expected heartbeat policy frame")
	}
	if f.GetHeader().GetType() != pb.FrameType_FRAME_TYPE_CONTROL || f.GetHeader().GetPriority() != pb.FramePriority_FRAME_PRIORITY_P0 {
		t.Fatalf("frame header = %v", f.GetHeader())
	}
	var cm pb.ControlMessage
	if err := proto.Unmarshal(f.GetPayload(), &cm); err != nil {
		t.Fatalf("decode control message: %v", err)
	}
	hp := cm.GetHeartbeatPolicy()
	if hp == nil {
		t.Fatalf("control message is not a heartbeat policy: %v", &cm)
	}
	return hp
}

func TestHeartbeatPolicyFrameGenerationSemantics(t *testing.T) {
	ctx := context.Background()
	g, sessionID := newPolicyTestGateway(t)
	tr := &transport{sessionID: sessionID}

	// No operator override yet: nothing to send.
	if f, err := g.heartbeatPolicyFrame(ctx, tr); err != nil || f != nil {
		t.Fatalf("gen 0 frame = (%v, %v), want nil", f, err)
	}

	// Set an override: exactly one frame is emitted for this transport.
	if _, err := g.store.DB().ExecContext(ctx, `
UPDATE sessions SET hb_sleep_sec = 30, hb_jitter_pct = 15, hb_work_window = 'Mon-Fri 09:00-19:00 UTC', hb_long_tail_pct = 200, hb_generation = 1
WHERE session_id = ?`, sessionID); err != nil {
		t.Fatal(err)
	}
	f, err := g.heartbeatPolicyFrame(ctx, tr)
	if err != nil {
		t.Fatalf("policy frame: %v", err)
	}
	hp := decodePolicyFrame(t, f)
	if hp.GetSleepSec() != 30 || hp.GetJitterPct() != 15 || hp.GetWorkWindow() != "Mon-Fri 09:00-19:00 UTC" || hp.GetLongTailPct() != 200 {
		t.Fatalf("policy = %+v", hp)
	}
	if f2, err := g.heartbeatPolicyFrame(ctx, tr); err != nil || f2 != nil {
		t.Fatalf("second call for same generation = (%v, %v), want nil", f2, err)
	}

	// Clearing advances the generation and emits a zeroed policy (revert).
	if _, err := g.store.DB().ExecContext(ctx, `
UPDATE sessions SET hb_sleep_sec = 0, hb_jitter_pct = 0, hb_work_window = '', hb_long_tail_pct = 0, hb_generation = 2
WHERE session_id = ?`, sessionID); err != nil {
		t.Fatal(err)
	}
	clearFrame, err := g.heartbeatPolicyFrame(ctx, tr)
	if err != nil {
		t.Fatalf("clear frame: %v", err)
	}
	hpClear := decodePolicyFrame(t, clearFrame)
	if hpClear.GetSleepSec() != 0 || hpClear.GetJitterPct() != 0 || hpClear.GetWorkWindow() != "" || hpClear.GetLongTailPct() != 0 {
		t.Fatalf("clear policy = %+v", hpClear)
	}

	// A fresh transport (reconnect/rekey) receives the current policy again.
	tr2 := &transport{sessionID: sessionID}
	if f, err := g.heartbeatPolicyFrame(ctx, tr2); err != nil || f == nil {
		t.Fatalf("new transport frame = (%v, %v), want clear policy", f, err)
	}
}

func TestRekeyNoticeFrame(t *testing.T) {
	g := &Gateway{RekeyAfterAge: 10 * time.Second, RekeyAfterBytes: 1000}
	now := time.Date(2026, 1, 5, 12, 0, 0, 0, time.UTC)
	tr := &transport{sessionID: "s", epoch: 3, createdAt: now}

	// Age below threshold and no bytes: no notice.
	if f := g.rekeyNoticeFrame(tr, now.Add(9*time.Second)); f != nil {
		t.Fatalf("early notice = %v", f)
	}
	// Bytes cross the threshold: notice asks for epoch+1 and only once.
	tr.bytesOut = 1000
	f := g.rekeyNoticeFrame(tr, now.Add(time.Second))
	if f == nil {
		t.Fatal("expected rekey notice")
	}
	var cm pb.ControlMessage
	if err := proto.Unmarshal(f.GetPayload(), &cm); err != nil {
		t.Fatalf("decode notice: %v", err)
	}
	if cm.GetKeyEpochNotice().GetKeyEpoch() != 4 {
		t.Fatalf("notice epoch = %d, want 4", cm.GetKeyEpochNotice().GetKeyEpoch())
	}
	if again := g.rekeyNoticeFrame(tr, now.Add(2*time.Second)); again != nil {
		t.Fatalf("duplicate notice = %v", again)
	}

	// Age triggers too when enabled; zero age disables it.
	g2 := &Gateway{RekeyAfterAge: 10 * time.Second}
	tr2 := &transport{sessionID: "s2", epoch: 1, createdAt: now}
	if f := g2.rekeyNoticeFrame(tr2, now.Add(10*time.Second)); f == nil {
		t.Fatal("age threshold should trigger notice")
	}
	g3 := &Gateway{}
	tr3 := &transport{sessionID: "s3", epoch: 1, createdAt: now}
	if f := g3.rekeyNoticeFrame(tr3, now.Add(24*time.Hour)); f != nil {
		t.Fatalf("zero thresholds should disable notice, got %v", f)
	}
}

type fakeServerKeySource struct {
	slots        []StaticKeySlot
	announcement *ServerKeyAnnouncement
}

func (f *fakeServerKeySource) HandshakeSlots() []StaticKeySlot { return f.slots }
func (f *fakeServerKeySource) ServerKeyAnnouncement() *ServerKeyAnnouncement {
	return f.announcement
}

func decodeServerKeyUpdate(t *testing.T, f *pb.Frame) *pb.ServerKeyUpdate {
	t.Helper()
	if f == nil {
		t.Fatal("expected server key update frame")
	}
	if f.GetHeader().GetType() != pb.FrameType_FRAME_TYPE_CONTROL || f.GetHeader().GetPriority() != pb.FramePriority_FRAME_PRIORITY_P0 {
		t.Fatalf("frame header = %v", f.GetHeader())
	}
	var cm pb.ControlMessage
	if err := proto.Unmarshal(f.GetPayload(), &cm); err != nil {
		t.Fatalf("decode control message: %v", err)
	}
	upd := cm.GetServerKeyUpdate()
	if upd == nil {
		t.Fatalf("control message is not a server key update: %v", &cm)
	}
	return upd
}

func TestServerKeyUpdateFrameFollowsAdoption(t *testing.T) {
	ann := &ServerKeyAnnouncement{Epoch: 2, PublicKey: make([]byte, 32), Signature: make([]byte, 64)}
	ann.PublicKey[0] = 1
	ann.Signature[0] = 2
	g := &Gateway{serverKeys: &fakeServerKeySource{announcement: ann}}

	// A transport established with epoch 1 receives the signed epoch 2 key.
	upd := decodeServerKeyUpdate(t, g.serverKeyUpdateFrame(&transport{serverKeyEpoch: 1}))
	if upd.GetEpoch() != 2 || len(upd.GetPublicKey()) != 32 || upd.GetPublicKey()[0] != 1 ||
		len(upd.GetSignature()) != 64 || upd.GetSignature()[0] != 2 {
		t.Fatalf("update = %+v", upd)
	}
	// Once the implant re-handshakes under epoch 2 the new transport gets none.
	if f := g.serverKeyUpdateFrame(&transport{serverKeyEpoch: 2}); f != nil {
		t.Fatalf("frame for adopted epoch = %v", f)
	}
	// Older transports keep receiving it every poll until they adopt (loss
	// tolerant, idempotent for the implant).
	tr := &transport{serverKeyEpoch: 1}
	for i := 0; i < 3; i++ {
		if g.serverKeyUpdateFrame(tr) == nil {
			t.Fatalf("poll %d did not re-send server key update", i)
		}
	}
	// No source / no announcement / unsigned announcement produce nothing.
	if f := (&Gateway{}).serverKeyUpdateFrame(&transport{serverKeyEpoch: 1}); f != nil {
		t.Fatalf("nil source produced %v", f)
	}
	src := &fakeServerKeySource{}
	g2 := &Gateway{serverKeys: src}
	if f := g2.serverKeyUpdateFrame(&transport{serverKeyEpoch: 1}); f != nil {
		t.Fatalf("no announcement produced %v", f)
	}
	src.announcement = &ServerKeyAnnouncement{Epoch: 2, PublicKey: ann.PublicKey}
	if f := g2.serverKeyUpdateFrame(&transport{serverKeyEpoch: 1}); f != nil {
		t.Fatalf("unsigned announcement produced %v", f)
	}
}

func TestAcceptNoiseHandshakeSelectsMatchingSlot(t *testing.T) {
	cs := noisechan.CipherSuite()
	newServerKey, err := cs.GenerateKeypair(nil)
	if err != nil {
		t.Fatalf("new server key: %v", err)
	}
	oldServerKey, err := cs.GenerateKeypair(nil)
	if err != nil {
		t.Fatalf("old server key: %v", err)
	}
	clientKey, err := cs.GenerateKeypair(nil)
	if err != nil {
		t.Fatalf("client key: %v", err)
	}
	slots := []StaticKeySlot{
		{Epoch: 2, Key: newServerKey},
		{Epoch: 1, Key: oldServerKey},
	}
	for _, tc := range []struct {
		name        string
		serverPub   []byte
		wantEpoch   uint32
		wantFailure bool
	}{
		{"new key selects current slot", newServerKey.Public, 2, false},
		{"old key falls back to previous slot", oldServerKey.Public, 1, false},
	} {
		initiator, err := noisechan.NewInitiator(clientKey, tc.serverPub)
		if err != nil {
			t.Fatalf("%s initiator: %v", tc.name, err)
		}
		msg1, _, _, err := initiator.WriteMessage(nil, []byte("checkin-"+tc.name))
		if err != nil {
			t.Fatalf("%s write msg1: %v", tc.name, err)
		}
		hs, plain, epoch := acceptNoiseHandshake(slots, msg1)
		if tc.wantFailure {
			if hs != nil {
				t.Fatalf("%s unexpectedly accepted", tc.name)
			}
			continue
		}
		if hs == nil || epoch != tc.wantEpoch || string(plain) != "checkin-"+tc.name {
			t.Fatalf("%s selected epoch=%d plain=%q", tc.name, epoch, plain)
		}
		// Complete the handshake to prove the returned state is usable.
		msg2, rRecv, rSend, err := hs.WriteMessage(nil, []byte("ack"))
		if err != nil || rRecv == nil || rSend == nil {
			t.Fatalf("%s responder finish: %v", tc.name, err)
		}
		if _, iSend, iRecv, err := initiator.ReadMessage(nil, msg2); err != nil || iSend == nil || iRecv == nil {
			t.Fatalf("%s initiator finish: %v", tc.name, err)
		}
	}
	// A transport still using an unknown static key is rejected.
	wrongKey, _ := cs.GenerateKeypair(nil)
	wrongInitiator, _ := noisechan.NewInitiator(clientKey, wrongKey.Public)
	wrongMsg, _, _, _ := wrongInitiator.WriteMessage(nil, []byte("nope"))
	if hs, _, _ := acceptNoiseHandshake(slots, wrongMsg); hs != nil {
		t.Fatal("handshake with an unknown server key was accepted")
	}
}
