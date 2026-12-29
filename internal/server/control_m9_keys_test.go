package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/noisechan"
	"github.com/cyberstrike/cyberstrike/internal/serverkey"
)

func signRotation(t *testing.T, priv ed25519.PrivateKey, epoch uint32, pub []byte) []byte {
	t.Helper()
	return ed25519.Sign(priv, serverkey.RotationMessage(epoch, pub))
}

func TestServerKeyRingLegacyMigrationAndPersistence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server_key.json")
	key, err := noisechan.GenerateStatic()
	if err != nil {
		t.Fatal(err)
	}
	legacy, _ := json.Marshal(map[string]string{
		"private_key": base64.StdEncoding.EncodeToString(key.Private),
		"public_key":  base64.StdEncoding.EncodeToString(key.Public),
	})
	if err := os.WriteFile(path, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	ring, err := loadOrCreateServerKeyRing(path, nil)
	if err != nil {
		t.Fatalf("load legacy ring: %v", err)
	}
	epoch, cur, sig := ring.Current()
	if epoch != 1 || string(cur.Public) != string(key.Public) || string(cur.Private) != string(key.Private) || len(sig) != 0 {
		t.Fatalf("legacy current = epoch %d pub %x sig %d", epoch, cur.Public, len(sig))
	}
	if ring.ServerID() != serverID(key.Public) {
		t.Fatalf("legacy server id = %q, want %q", ring.ServerID(), serverID(key.Public))
	}
	migrated, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(migrated), `"current"`) || strings.Contains(string(migrated), `"private_key": "`) && !strings.Contains(string(migrated), `"server_id"`) {
		t.Fatalf("legacy file was not migrated to slot format: %s", migrated)
	}

	// Prepare creates a pending epoch 2 key that is not accepted for handshakes.
	pendingEpoch, pendingPub, currentEpoch, err := ring.Prepare()
	if err != nil || pendingEpoch != 2 || currentEpoch != 1 || len(pendingPub) != 32 {
		t.Fatalf("prepare = (%d, %d bytes, %d, %v)", pendingEpoch, len(pendingPub), currentEpoch, err)
	}
	if slots := ring.HandshakeSlots(); len(slots) != 1 || slots[0].Epoch != 1 {
		t.Fatalf("pending key must not be a handshake slot: %+v", slots)
	}
	if ring.ServerKeyAnnouncement() != nil {
		t.Fatal("pending key must not be announced before activation")
	}
	// Pending survives a reload.
	reloaded, err := loadOrCreateServerKeyRing(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	st := reloaded.Status()
	if st.PendingEpoch != 2 || string(st.PendingPublic) != string(pendingPub) {
		t.Fatalf("reloaded pending = %d %x", st.PendingEpoch, st.PendingPublic)
	}

	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	ring.now = func() time.Time { return clock }

	// Wrong signature is rejected and leaves the pending key untouched.
	if _, _, err := ring.Activate(2, pendingPub, make([]byte, ed25519.SignatureSize), rootPub, time.Hour); !errors.Is(err, errServerKeyBadSignature) {
		t.Fatalf("bad signature err = %v", err)
	}
	if _, _, err := ring.Activate(3, pendingPub, signRotation(t, rootPriv, 3, pendingPub), rootPub, time.Hour); !errors.Is(err, errServerKeyPendingMismatch) {
		t.Fatalf("wrong epoch err = %v", err)
	}
	if _, _, err := ring.Activate(2, pendingPub, signRotation(t, rootPriv, 2, pendingPub), nil, time.Hour); !errors.Is(err, errServerKeyColdRootMissing) {
		t.Fatalf("missing cold root err = %v", err)
	}
	rootSig := signRotation(t, rootPriv, 2, pendingPub)
	prevEpoch, retireAfter, err := ring.Activate(2, pendingPub, rootSig, rootPub, time.Hour)
	if err != nil || prevEpoch != 1 || !retireAfter.Equal(clock.Add(time.Hour)) {
		t.Fatalf("activate = prev %d retire %v err %v", prevEpoch, retireAfter, err)
	}
	slots := ring.HandshakeSlots()
	if len(slots) != 2 || slots[0].Epoch != 2 || slots[1].Epoch != 1 {
		t.Fatalf("handshake slots = %+v", slots)
	}
	if string(slots[0].Key.Public) != string(pendingPub) || string(slots[1].Key.Public) != string(key.Public) {
		t.Fatalf("handshake slot public keys unexpected")
	}
	ann := ring.ServerKeyAnnouncement()
	if ann == nil || ann.Epoch != 2 || string(ann.PublicKey) != string(pendingPub) || string(ann.Signature) != string(rootSig) {
		t.Fatalf("announcement = %+v", ann)
	}
	if _, _, _, err := ring.Prepare(); !errors.Is(err, errServerKeyPreviousActive) {
		t.Fatalf("prepare with previous active err = %v", err)
	}

	// Rotation state, including retire_after and signature, survives reload.
	reloaded, err = loadOrCreateServerKeyRing(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	rst := reloaded.Status()
	if rst.CurrentEpoch != 2 || rst.PreviousEpoch != 1 || !rst.PreviousRetireAfter.Equal(retireAfter) || rst.PendingEpoch != 0 {
		t.Fatalf("reloaded status = %+v", rst)
	}
	reAnn := reloaded.ServerKeyAnnouncement()
	if reAnn == nil || string(reAnn.Signature) != string(rootSig) {
		t.Fatalf("reloaded announcement = %+v", reAnn)
	}

	// Retire enforces grace and active-session checks unless forced.
	if _, _, err := reloaded.Retire(1, false, 0, clock); !errors.Is(err, errServerKeyGraceNotElapsed) {
		t.Fatalf("retire before grace err = %v", err)
	}
	afterGrace := clock.Add(2 * time.Hour)
	if _, _, err := reloaded.Retire(1, false, 2, afterGrace); !errors.Is(err, errServerKeySessionsActive) {
		t.Fatalf("retire with active sessions err = %v", err)
	}
	if _, _, err := reloaded.Retire(9, true, 0, afterGrace); !errors.Is(err, errServerKeyWrongPrevious) {
		t.Fatalf("retire wrong epoch err = %v", err)
	}
	current, retiredPub, err := reloaded.Retire(1, false, 0, afterGrace)
	if err != nil || current != 2 || string(retiredPub) != string(key.Public) {
		t.Fatalf("retire = current %d pub %x err %v", current, retiredPub, err)
	}
	if slots := reloaded.HandshakeSlots(); len(slots) != 1 || slots[0].Epoch != 2 {
		t.Fatalf("slots after retire = %+v", slots)
	}
	if _, _, err := reloaded.Retire(1, true, 0, afterGrace); !errors.Is(err, errServerKeyNoPrevious) {
		t.Fatalf("second retire err = %v", err)
	}
	reloaded, err = loadOrCreateServerKeyRing(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if relStatus := reloaded.Status(); relStatus.CurrentEpoch != 2 || relStatus.PreviousEpoch != 0 || relStatus.PendingEpoch != 0 {
		t.Fatalf("reloaded after retire = %+v", relStatus)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), base64.StdEncoding.EncodeToString(key.Private)) {
		t.Fatal("retired private key still present in persisted key file")
	}
	// A subsequent rotation can now prepare epoch 3.
	if nextEpoch, _, _, err := reloaded.Prepare(); err != nil || nextEpoch != 3 {
		t.Fatalf("prepare next epoch = %d err %v", nextEpoch, err)
	}
}

func TestServerKeyRotationRPCs(t *testing.T) {
	env := newWebTestEnv(t)
	ring, err := loadOrCreateServerKeyRing(filepath.Join(t.TempDir(), "server_key.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	env.app.serverKeys = ring
	env.app.serverID = ring.ServerID()
	env.app.coldRootPubKey = rootPub
	env.app.cfg.ServerKeyRetireGrace = time.Hour
	cs := NewControlServer(env.app)
	clock := time.Date(2026, 12, 29, 11, 0, 0, 0, time.UTC)
	cs.now = func() time.Time { return clock }
	ring.now = func() time.Time { return clock }
	ctx := crudAuthContext(t, env)

	info, err := cs.GetServerInfo(ctx, &pb.GetServerInfoRequest{})
	if err != nil {
		t.Fatalf("GetServerInfo: %v", err)
	}
	epoch1Pub := info.GetServerPublicKey()
	if info.GetServerKeyEpoch() != 1 || len(epoch1Pub) != 32 || string(info.GetColdRootPublicKey()) != string(rootPub) {
		t.Fatalf("server info epoch=%d pub=%d cold=%d", info.GetServerKeyEpoch(), len(epoch1Pub), len(info.GetColdRootPublicKey()))
	}

	prep, err := cs.PrepareServerKeyRotation(ctx, &pb.PrepareServerKeyRotationRequest{})
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if prep.GetPendingEpoch() != 2 || prep.GetCurrentEpoch() != 1 || len(prep.GetPendingPublicKey()) != 32 {
		t.Fatalf("prepare resp = %+v", prep)
	}
	prep2, err := cs.PrepareServerKeyRotation(ctx, &pb.PrepareServerKeyRotationRequest{})
	if err != nil || prep2.GetPendingEpoch() != 2 || string(prep2.GetPendingPublicKey()) != string(prep.GetPendingPublicKey()) {
		t.Fatalf("second prepare = %+v err %v", prep2, err)
	}

	badSig := append([]byte(nil), signRotation(t, rootPriv, 2, prep.GetPendingPublicKey())...)
	badSig[0] ^= 0xFF
	_, err = cs.ActivateServerKeyRotation(ctx, &pb.ActivateServerKeyRotationRequest{
		Epoch: 2, PublicKey: prep.GetPendingPublicKey(), Signature: badSig,
	})
	mustStatus(t, err, codes.PermissionDenied, "")
	_, err = cs.ActivateServerKeyRotation(ctx, &pb.ActivateServerKeyRotationRequest{Epoch: 2, PublicKey: prep.GetPendingPublicKey()})
	mustStatus(t, err, codes.InvalidArgument, "signature")

	act, err := cs.ActivateServerKeyRotation(ctx, &pb.ActivateServerKeyRotationRequest{
		Epoch: 2, PublicKey: prep.GetPendingPublicKey(),
		Signature: signRotation(t, rootPriv, 2, prep.GetPendingPublicKey()),
	})
	if err != nil {
		t.Fatalf("Activate: %v", err)
	}
	if act.GetCurrentEpoch() != 2 || act.GetPreviousEpoch() != 1 || string(act.GetCurrentPublicKey()) != string(prep.GetPendingPublicKey()) {
		t.Fatalf("activate resp = %+v", act)
	}
	if act.GetRetireAfter() == nil || !act.GetRetireAfter().AsTime().Equal(clock.Add(time.Hour)) {
		t.Fatalf("retire_after = %v", act.GetRetireAfter())
	}
	_, err = cs.PrepareServerKeyRotation(ctx, &pb.PrepareServerKeyRotationRequest{})
	mustStatus(t, err, codes.FailedPrecondition, "previous")

	// Insert an active session still bound to epoch 1 and one already on 2.
	if err := env.app.store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO sessions (session_id, entity_id, implant_uuid, vrf_id, state, last_seen_at, created_at, key_epoch, server_key_epoch)
VALUES ('s-old', 'e-old', 'i-old', 'vrf-1', 'ONLINE', 1, 1, 2, 1)`); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `
INSERT INTO sessions (session_id, entity_id, implant_uuid, vrf_id, state, last_seen_at, created_at, key_epoch, server_key_epoch)
VALUES ('s-new', 'e-new', 'i-new', 'vrf-1', 'ONLINE', 1, 1, 2, 2)`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	st, err := cs.GetServerKeyStatus(ctx, &pb.GetServerKeyStatusRequest{})
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if !st.GetColdRootConfigured() || st.GetSessionsCurrent() != 1 || st.GetSessionsPrevious() != 1 || len(st.GetSlots()) != 2 {
		t.Fatalf("status = %+v", st)
	}
	var slotStatus []string
	for _, slot := range st.GetSlots() {
		slotStatus = append(slotStatus, slot.GetStatus())
	}
	if strings.Join(slotStatus, ",") != "current,previous" {
		t.Fatalf("slot statuses = %v", slotStatus)
	}
	if st.GetSlots()[0].GetAnnouncedAt() == nil || !st.GetSlots()[0].GetAnnouncedAt().AsTime().Equal(clock) {
		t.Fatalf("current slot announced_at = %v, want %v", st.GetSlots()[0].GetAnnouncedAt(), clock)
	}
	if st.GetSlots()[1].GetRetireAfter() == nil {
		t.Fatalf("previous slot retire_after missing: %+v", st.GetSlots()[1])
	}

	// Retire: blocked before grace, blocked while sessions use epoch 1, then ok.
	_, err = cs.RetireServerKey(ctx, &pb.RetireServerKeyRequest{Epoch: 1})
	mustStatus(t, err, codes.FailedPrecondition, "grace")
	clock = clock.Add(2 * time.Hour)
	_, err = cs.RetireServerKey(ctx, &pb.RetireServerKeyRequest{Epoch: 1})
	mustStatus(t, err, codes.FailedPrecondition, "active session")
	if err := env.app.store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE sessions SET state = 'CLOSED' WHERE session_id = 's-old'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	ret, err := cs.RetireServerKey(ctx, &pb.RetireServerKeyRequest{Epoch: 1})
	if err != nil {
		t.Fatalf("Retire: %v", err)
	}
	if ret.GetRetiredEpoch() != 1 || ret.GetCurrentEpoch() != 2 || ret.GetSessionsOnRetired() != 0 {
		t.Fatalf("retire resp = %+v", ret)
	}
	_, err = cs.RetireServerKey(ctx, &pb.RetireServerKeyRequest{Epoch: 1})
	mustStatus(t, err, codes.FailedPrecondition, "")
	st, err = cs.GetServerKeyStatus(ctx, &pb.GetServerKeyStatusRequest{})
	if err != nil || len(st.GetSlots()) != 1 || st.GetSlots()[0].GetStatus() != "current" || st.GetSessionsCurrent() != 1 {
		t.Fatalf("status after retire = %+v err %v", st, err)
	}
	for _, action := range []string{"server_key.prepare", "server_key.activate", "server_key.retire"} {
		var n int
		if err := env.app.store.DB().QueryRowContext(ctx, `SELECT COUNT(1) FROM audit_ledger WHERE action = ?`, action).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			t.Fatalf("audit action %s missing", action)
		}
	}
	var outbox int
	if err := env.app.store.DB().QueryRowContext(ctx, `
SELECT COUNT(1) FROM outbox WHERE topic IN ('server.key_rotated', 'server.key_retired')`).Scan(&outbox); err != nil {
		t.Fatal(err)
	}
	if outbox < 2 {
		t.Fatalf("server key outbox events = %d, want >= 2", outbox)
	}

	// Without a configured cold root, prepare/activate are refused.
	env.app.coldRootPubKey = nil
	_, err = cs.PrepareServerKeyRotation(ctx, &pb.PrepareServerKeyRotationRequest{})
	mustStatus(t, err, codes.FailedPrecondition, "cold-root")
	info, err = cs.GetServerInfo(ctx, &pb.GetServerInfoRequest{})
	if err != nil || info.GetServerKeyEpoch() != 2 || len(info.GetColdRootPublicKey()) != 0 {
		t.Fatalf("server info after rotation = %+v err %v", info, err)
	}

	// Role matrix: these management RPCs stay operator-only.
	if controlRoleAllowed("ai", controlServicePrefix+"GetServerKeyStatus") ||
		controlRoleAllowed("builder", controlServicePrefix+"PrepareServerKeyRotation") ||
		controlRoleAllowed("analyzer", controlServicePrefix+"RetireServerKey") {
		t.Fatal("non-operator role was granted a server key rotation RPC")
	}
	_ = status.Code
}
