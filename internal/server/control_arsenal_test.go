package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/blob"
)

func TestArsenalRegistryValidationAndCRUD(t *testing.T) {
	env, ctrl, _, _, ctx := newM10PlaybookEnv(t)
	db := env.app.store.DB()

	// Validation: unknown capability, missing match criteria for zeroday, bad kind.
	if _, err := ctrl.UpsertArsenalEntry(ctx, &pb.UpsertArsenalEntryRequest{Entry: &pb.ArsenalEntry{
		Name: "bad-cap", Kind: "weapon", CapabilityIds: []string{"no.such.cap"},
	}}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("unknown capability code=%v err=%v", status.Code(err), err)
	}
	if _, err := ctrl.UpsertArsenalEntry(ctx, &pb.UpsertArsenalEntryRequest{Entry: &pb.ArsenalEntry{
		Name: "no-match", Kind: "zeroday",
	}}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("zeroday without match code=%v err=%v", status.Code(err), err)
	}
	if _, err := ctrl.UpsertArsenalEntry(ctx, &pb.UpsertArsenalEntryRequest{Entry: &pb.ArsenalEntry{
		Name: "bad-kind", Kind: "nuke",
	}}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("bad kind code=%v err=%v", status.Code(err), err)
	}
	if _, err := ctrl.UpsertArsenalEntry(ctx, &pb.UpsertArsenalEntryRequest{Entry: &pb.ArsenalEntry{
		Name: "bad-json", Kind: "weapon", MatchJson: `{"artifact_sha256":["xyz"]}`,
	}}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("bad match json code=%v err=%v", status.Code(err), err)
	}

	saved, err := ctrl.UpsertArsenalEntry(ctx, &pb.UpsertArsenalEntryRequest{Entry: &pb.ArsenalEntry{
		Name: "Nginx 1.18 off-by-slash", Kind: "zeroday", Severity: "high",
		Summary: "private N-day fingerprint", VrfId: "vrf-1",
		MatchJson:     `{"vrf_ids":["vrf-1"],"anchor_type":"machine_id","anchor_contains":"m-m10","all_contains":["lab-m10","linux"],"any_contains":["6.12","ubuntu"]}`,
		CapabilityIds: []string{"linux.whoami", "linux.cat"}, Tags: []string{"nginx", "1.18"},
	}})
	if err != nil {
		t.Fatalf("UpsertArsenalEntry zeroday: %v", err)
	}
	e := saved.GetEntry()
	if !strings.HasPrefix(e.GetEntryId(), "ars_") || e.GetStatus() != "ACTIVE" || e.GetCreatedAt() == nil || e.GetUpdatedAt() == nil {
		t.Fatalf("saved entry = %+v", e)
	}
	if len(e.GetCapabilityIds()) != 2 || len(e.GetTags()) != 2 {
		t.Fatalf("saved caps/tags = %v %v", e.GetCapabilityIds(), e.GetTags())
	}
	var auditCount, outboxCount int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM audit_ledger WHERE action = 'arsenal.upsert' AND target_id = ?`, e.GetEntryId()).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("arsenal.upsert audit=%d err=%v", auditCount, err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM outbox WHERE topic = 'arsenal.upsert' AND aggregate_id = ?`, e.GetEntryId()).Scan(&outboxCount); err != nil || outboxCount != 1 {
		t.Fatalf("arsenal.upsert outbox=%d err=%v", outboxCount, err)
	}

	// Duplicate name in the same VRF scope is rejected; another scope is fine.
	if _, err := ctrl.UpsertArsenalEntry(ctx, &pb.UpsertArsenalEntryRequest{Entry: &pb.ArsenalEntry{
		Name: "nginx 1.18 off-by-slash", Kind: "weapon", VrfId: "vrf-1",
	}}); status.Code(err) != codes.AlreadyExists {
		t.Fatalf("duplicate name code=%v err=%v", status.Code(err), err)
	}

	// Update preserves created_by/created_at and updates fields; blank severity
	// and status keep existing values.
	time.Sleep(2 * time.Millisecond)
	upd, err := ctrl.UpsertArsenalEntry(ctx, &pb.UpsertArsenalEntryRequest{Entry: &pb.ArsenalEntry{
		EntryId: e.GetEntryId(), Name: "Nginx 1.18 off-by-slash", Kind: "zeroday", VrfId: "vrf-1",
		MatchJson:     `{"anchor_type":"machine_id"}`,
		CapabilityIds: []string{"linux.cat"},
	}})
	if err != nil {
		t.Fatalf("update entry: %v", err)
	}
	if upd.GetEntry().GetSeverity() != "high" || upd.GetEntry().GetStatus() != "ACTIVE" {
		t.Fatalf("blank severity/status not preserved: %+v", upd.GetEntry())
	}
	if upd.GetEntry().GetCreatedAt().AsTime() != e.GetCreatedAt().AsTime() || !upd.GetEntry().GetUpdatedAt().AsTime().After(e.GetUpdatedAt().AsTime()) {
		t.Fatalf("timestamps not preserved/bumped: old=%v new=%v", e, upd.GetEntry())
	}
	if len(upd.GetEntry().GetCapabilityIds()) != 1 {
		t.Fatalf("capabilities not replaced: %v", upd.GetEntry().GetCapabilityIds())
	}

	// Filters.
	list, err := ctrl.ListArsenalEntries(ctx, &pb.ListArsenalEntriesRequest{Kind: "zeroday", Query: "NGINX"})
	if err != nil || len(list.GetEntries()) != 1 || list.GetEntries()[0].GetEntryId() != e.GetEntryId() {
		t.Fatalf("ListArsenalEntries filtered = %+v err=%v", list, err)
	}
	list, err = ctrl.ListArsenalEntries(ctx, &pb.ListArsenalEntriesRequest{Kind: "weapon"})
	if err != nil || len(list.GetEntries()) != 0 {
		t.Fatalf("ListArsenalEntries weapon filter leaked: %+v err=%v", list, err)
	}
	if _, err := ctrl.ListArsenalEntries(ctx, &pb.ListArsenalEntriesRequest{Kind: "bad"}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("bad kind filter code=%v", status.Code(err))
	}

	// Delete is audited and removes the row.
	if _, err := ctrl.DeleteArsenalEntry(ctx, &pb.DeleteArsenalEntryRequest{EntryId: e.GetEntryId()}); err != nil {
		t.Fatalf("DeleteArsenalEntry: %v", err)
	}
	if _, err := ctrl.DeleteArsenalEntry(ctx, &pb.DeleteArsenalEntryRequest{EntryId: e.GetEntryId()}); status.Code(err) != codes.NotFound {
		t.Fatalf("second delete code=%v err=%v", status.Code(err), err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM audit_ledger WHERE action = 'arsenal.delete' AND target_id = ?`, e.GetEntryId()).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("arsenal.delete audit=%d err=%v", auditCount, err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM outbox WHERE topic = 'arsenal.deleted' AND aggregate_id = ?`, e.GetEntryId()).Scan(&outboxCount); err != nil || outboxCount != 1 {
		t.Fatalf("arsenal.deleted outbox=%d err=%v", outboxCount, err)
	}
}

func TestArsenalMatchWorldModelArtifactsAndProjectScope(t *testing.T) {
	env, ctrl, _, token, _ := newM10PlaybookEnv(t)
	env.app.operatorToken = "root-token"
	adminLogin, err := ctrl.Login(context.Background(), &pb.LoginRequest{Token: "root-token", ClientName: "root"})
	if err != nil {
		t.Fatalf("bootstrap Login: %v", err)
	}
	ctx := bearerCtx(adminLogin.GetAccessToken())
	db := env.app.store.DB()

	blobStore, err := blob.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	env.app.blobs = blobStore
	payload := []byte("beacon-payload-v1")
	artID, size, err := blobStore.Put(payload)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	if artID != hex.EncodeToString(sum[:]) {
		t.Fatalf("artifact id=%s want sha256", artID)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO blobs (artifact_id, size_bytes, mime_type, storage_path, summary, parse_status, created_by_task_id, source_session_id, vrf_id, created_at)
VALUES (?, ?, 'application/x-executable', ?, 'BEACON sample payload', 'PENDING', '', '', 'vrf-1', ?)`,
		artID, size, artID, time.Now().UnixMilli()); err != nil {
		t.Fatalf("insert blob row: %v", err)
	}

	zero, err := ctrl.UpsertArsenalEntry(ctx, &pb.UpsertArsenalEntryRequest{Entry: &pb.ArsenalEntry{
		Name: "Lab private N-day", Kind: "zeroday", Severity: "critical", VrfId: "vrf-1",
		MatchJson:     `{"vrf_ids":["vrf-1"],"anchor_type":"machine_id","all_contains":["lab-m10","linux","6.12"]}`,
		CapabilityIds: []string{"linux.whoami"},
	}})
	if err != nil {
		t.Fatalf("upsert scoped zeroday: %v", err)
	}
	weapon, err := ctrl.UpsertArsenalEntry(ctx, &pb.UpsertArsenalEntryRequest{Entry: &pb.ArsenalEntry{
		Name: "Global beacon signature", Kind: "fingerprint", Severity: "medium",
		MatchJson:     `{"artifact_sha256":["` + strings.ToUpper(artID) + `"],"artifact_mime_contains":"x-executable","artifact_summary_contains":"beacon"}`,
		CapabilityIds: []string{"linux.ls"},
	}})
	if err != nil {
		t.Fatalf("upsert global fingerprint: %v", err)
	}
	// A second VRF-2 entry must never match vrf-1 targets for admin wide match.
	vrf2Entry, err := ctrl.UpsertArsenalEntry(ctx, &pb.UpsertArsenalEntryRequest{Entry: &pb.ArsenalEntry{
		Name: "Other VRF host", Kind: "zeroday", VrfId: "vrf-2",
		MatchJson:     `{"anchor_type":"machine_id"}`,
		CapabilityIds: []string{"linux.cat"},
	}})
	if err != nil {
		t.Fatalf("upsert vrf-2 zeroday: %v", err)
	}

	resp, err := ctrl.MatchArsenal(ctx, &pb.MatchArsenalRequest{})
	if err != nil {
		t.Fatalf("MatchArsenal: %v", err)
	}
	var entityHit, artifactHit *pb.ArsenalMatch
	for _, m := range resp.GetMatches() {
		if m.GetEntryId() == zero.GetEntry().GetEntryId() && m.GetTargetType() == "entity" {
			entityHit = m
		}
		if m.GetEntryId() == weapon.GetEntry().GetEntryId() && m.GetTargetType() == "artifact" {
			artifactHit = m
		}
		if m.GetEntryId() == vrf2Entry.GetEntry().GetEntryId() {
			t.Fatalf("vrf-2 entry matched vrf-1 target: %+v", m)
		}
	}
	if entityHit == nil {
		t.Fatalf("zeroday did not match lab host: %+v", resp.GetMatches())
	}
	if entityHit.GetVrfId() != "vrf-1" || !strings.Contains(entityHit.GetMatchedRule(), "anchor_type=machine_id") ||
		!strings.Contains(entityHit.GetTargetLabel(), "ENTITY_TYPE_HOST") || len(entityHit.GetCapabilityIds()) != 1 {
		t.Fatalf("entity match = %+v", entityHit)
	}
	if artifactHit == nil || artifactHit.GetTargetId() != artID || artifactHit.GetVrfId() != "vrf-1" ||
		!strings.Contains(artifactHit.GetMatchedRule(), "artifact_sha256=") {
		t.Fatalf("artifact match = %+v (all=%+v)", artifactHit, resp.GetMatches())
	}

	// Explicit entry filter only evaluates that entry.
	one, err := ctrl.MatchArsenal(ctx, &pb.MatchArsenalRequest{EntryId: weapon.GetEntry().GetEntryId()})
	if err != nil {
		t.Fatalf("MatchArsenal entry: %v", err)
	}
	if len(one.GetMatches()) != 1 || one.GetMatches()[0].GetEntryId() != weapon.GetEntry().GetEntryId() {
		t.Fatalf("entry-filtered matches = %+v", one.GetMatches())
	}
	// Wrong project yields nothing and an inaccessible project is rejected.
	other, err := ctrl.MatchArsenal(ctx, &pb.MatchArsenalRequest{VrfId: "vrf-2"})
	if err != nil {
		t.Fatalf("MatchArsenal vrf-2: %v", err)
	}
	if len(other.GetMatches()) != 0 {
		t.Fatalf("vrf-2 match leaked vrf-1 hits: %+v", other.GetMatches())
	}

	// Project-scoped operator: sees only its project-scoped entry, never
	// global entries; cannot write global entries.
	opResp, err := ctrl.CreateOperator(ctx, &pb.CreateOperatorRequest{Name: "scoped-op", Role: "operator", Projects: []string{"vrf-1"}})
	if err != nil {
		t.Fatalf("CreateOperator: %v", err)
	}
	opLogin, err := ctrl.Login(ctx, &pb.LoginRequest{Token: opResp.GetToken()})
	if err != nil {
		t.Fatalf("Login scoped operator: %v", err)
	}
	opCtx := bearerCtx(opLogin.GetAccessToken())
	scopedList, err := ctrl.ListArsenalEntries(opCtx, &pb.ListArsenalEntriesRequest{})
	if err != nil {
		t.Fatalf("scoped ListArsenalEntries: %v", err)
	}
	if len(scopedList.GetEntries()) != 1 || scopedList.GetEntries()[0].GetEntryId() != zero.GetEntry().GetEntryId() {
		t.Fatalf("scoped list = %+v, want only vrf-1 entry", scopedList.GetEntries())
	}
	scopedMatch, err := ctrl.MatchArsenal(opCtx, &pb.MatchArsenalRequest{})
	if err != nil {
		t.Fatalf("scoped MatchArsenal: %v", err)
	}
	if len(scopedMatch.GetMatches()) != 1 || scopedMatch.GetMatches()[0].GetEntryId() != zero.GetEntry().GetEntryId() {
		t.Fatalf("scoped matches = %+v, want only vrf-1 entry entity hit", scopedMatch.GetMatches())
	}
	if _, err := ctrl.UpsertArsenalEntry(opCtx, &pb.UpsertArsenalEntryRequest{Entry: &pb.ArsenalEntry{
		Name: "scoped global attempt", Kind: "weapon",
	}}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("scoped global upsert code=%v err=%v", status.Code(err), err)
	}
	if _, err := ctrl.MatchArsenal(opCtx, &pb.MatchArsenalRequest{VrfId: "vrf-2"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("scoped vrf-2 match code=%v err=%v", status.Code(err), err)
	}
	if _, err := ctrl.DeleteArsenalEntry(opCtx, &pb.DeleteArsenalEntryRequest{EntryId: weapon.GetEntry().GetEntryId()}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("scoped delete global code=%v err=%v", status.Code(err), err)
	}
	if _, err := ctrl.ListArsenalEntries(opCtx, &pb.ListArsenalEntriesRequest{VrfId: "vrf-2"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("scoped list vrf-2 code=%v err=%v", status.Code(err), err)
	}

	// Explicit retired entry matches nothing.
	if _, err := ctrl.UpsertArsenalEntry(ctx, &pb.UpsertArsenalEntryRequest{Entry: &pb.ArsenalEntry{
		EntryId: zero.GetEntry().GetEntryId(), Name: "Lab private N-day", Kind: "zeroday", Status: "RETIRED",
		MatchJson: `{"anchor_type":"machine_id"}`,
	}}); err != nil {
		t.Fatalf("retire entry: %v", err)
	}
	retired, err := ctrl.MatchArsenal(ctx, &pb.MatchArsenalRequest{})
	if err != nil {
		t.Fatalf("MatchArsenal after retire: %v", err)
	}
	for _, m := range retired.GetMatches() {
		if m.GetEntryId() == zero.GetEntry().GetEntryId() {
			t.Fatalf("retired entry still matched: %+v", m)
		}
	}

	// Web Connect JSON route serves ListArsenalEntries.
	req := httptest.NewRequest(http.MethodPost, "/cyberstrike.v1.ControlService/ListArsenalEntries", bytes.NewBufferString(`{"kind":"fingerprint"}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	env.web.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("web ListArsenalEntries status=%d body=%s", rec.Code, rec.Body.String())
	}
	var webResp struct {
		Entries []map[string]any `json:"entries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &webResp); err != nil || len(webResp.Entries) != 1 {
		t.Fatalf("web ListArsenalEntries body=%s err=%v", rec.Body.String(), err)
	}

	// RBAC matrix: auditors may read/match; operator writes are admin-only.
	if !controlAccountMethodAllowed("auditor", "ListArsenalEntries") || !controlAccountMethodAllowed("auditor", "MatchArsenal") {
		t.Fatal("auditor should be allowed to list/match arsenal")
	}
	if controlAccountMethodAllowed("operator", "UpsertArsenalEntry") || controlAccountMethodAllowed("operator", "DeleteArsenalEntry") {
		t.Fatal("named operator writes to arsenal should be denied (admin-only)")
	}
	if !controlAccountMethodAllowed("admin", "UpsertArsenalEntry") {
		t.Fatal("admin should be allowed to upsert arsenal")
	}
}
