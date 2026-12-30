package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/blob"
	"github.com/cyberstrike/cyberstrike/internal/capability"
	"github.com/cyberstrike/cyberstrike/internal/pki"
	"github.com/cyberstrike/cyberstrike/internal/task"
)

func TestAsciicastRecorderHeaderEventsAndTruncation(t *testing.T) {
	started := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	rec := newAsciicastRecorder(120, 40, "pty test", started)
	now := started
	rec.now = func() time.Time { return now }
	now = started.Add(500 * time.Millisecond)
	rec.RecordOutput([]byte("hello\r\n"))
	now = started.Add(1500 * time.Millisecond)
	rec.RecordInput([]byte("ls\r"))
	data, truncated := rec.Close()
	if truncated {
		t.Fatal("small recording unexpectedly truncated")
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 3 {
		t.Fatalf("recording lines = %d, want 3:\n%s", len(lines), data)
	}
	var header map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &header); err != nil {
		t.Fatalf("header json: %v", err)
	}
	if header["version"] != float64(2) || header["width"] != float64(120) || header["height"] != float64(40) ||
		header["title"] != "pty test" || header["timestamp"] != float64(started.Unix()) {
		t.Fatalf("unexpected asciicast header: %+v", header)
	}
	var outEvent []any
	if err := json.Unmarshal([]byte(lines[1]), &outEvent); err != nil || outEvent[1] != "o" || outEvent[2] != "hello\r\n" || outEvent[0] != 0.5 {
		t.Fatalf("output event = %s err=%v", lines[1], err)
	}
	var inEvent []any
	if err := json.Unmarshal([]byte(lines[2]), &inEvent); err != nil || inEvent[1] != "i" || inEvent[2] != "ls\r" || inEvent[0] != 1.5 {
		t.Fatalf("input event = %s err=%v", lines[2], err)
	}

	small := newAsciicastRecorder(80, 24, "bounded", started)
	small.limit = 140
	small.now = func() time.Time { return started }
	small.RecordOutput([]byte(strings.Repeat("x", 200)))
	small.RecordOutput([]byte("after-limit"))
	evData, wasTruncated := small.Close()
	if !wasTruncated {
		t.Fatal("oversized recording was not marked truncated")
	}
	if strings.Contains(string(evData), "after-limit") {
		t.Fatalf("recorder kept recording after truncation: %s", evData)
	}
}

func TestPtyFinalizePersistsAsciicastArtifactAndAudit(t *testing.T) {
	env := newWebTestEnv(t)
	blobs, err := blob.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	env.app.blobs = blobs
	cs := NewControlServer(env.app)
	mgr := env.app.ptyManager()
	started := time.Now().UTC()
	rec := newAsciicastRecorder(100, 30, "pty finalize", started)
	rec.now = func() time.Time { return started.Add(time.Second) }
	rec.RecordOutput([]byte("$ id\r\nuid=0(root)\r\n"))
	rec.RecordInput([]byte("id\r"))
	sess := &ptySession{
		id: "pty-finalize-1", sessionID: "sess-pty-1", vrfID: "vrf-1", operator: "alice",
		shell: "/bin/sh", term: "xterm-256color", traceID: "tr-pty-1",
		cols: 100, rows: 30, startedAt: started, app: env.app, mgr: mgr, rec: rec,
	}
	if err := mgr.register(sess); err != nil {
		t.Fatal(err)
	}
	info := sess.Finalize("test_close", false)
	if info.ArtifactID == "" || info.Bytes == 0 || info.Reason != "test_close" || info.IsReset || info.Truncated {
		t.Fatalf("finalize info = %+v", info)
	}
	if len(info.ArtifactID) != 64 {
		t.Fatalf("artifact id = %q", info.ArtifactID)
	}
	data, err := env.app.blobs.Get(info.ArtifactID)
	if err != nil {
		t.Fatalf("get recording blob: %v", err)
	}
	if !strings.Contains(string(data), `"version":2`) || !strings.Contains(string(data), "uid=0(root)") ||
		!strings.Contains(string(data), `"i","id\r"`) {
		t.Fatalf("unexpected recording content:\n%s", data)
	}
	var mime, sourceSession, vrf, summary string
	var size int64
	if err := env.app.store.DB().QueryRow(`
SELECT mime_type, size_bytes, source_session_id, vrf_id, summary FROM blobs WHERE artifact_id = ?`, info.ArtifactID).
		Scan(&mime, &size, &sourceSession, &vrf, &summary); err != nil {
		t.Fatalf("blob row: %v", err)
	}
	if mime != "application/x-asciicast" || size != int64(len(data)) || sourceSession != "sess-pty-1" || vrf != "vrf-1" ||
		!strings.Contains(summary, "pty recording") {
		t.Fatalf("blob row mime=%q size=%d session=%q vrf=%q summary=%q", mime, size, sourceSession, vrf, summary)
	}
	if gotVRF, found := cs.artifactProject(context.Background(), info.ArtifactID); !found || gotVRF != "vrf-1" {
		t.Fatalf("artifactProject = (%q,%v), want (vrf-1,true)", gotVRF, found)
	}
	var actor, action string
	if err := env.app.store.DB().QueryRow(`
SELECT actor_id, action FROM audit_ledger WHERE action = 'pty.close' AND target_id = 'sess-pty-1'`).Scan(&actor, &action); err != nil {
		t.Fatalf("pty.close audit: %v", err)
	}
	if actor != "alice" {
		t.Fatalf("audit actor = %q, want alice", actor)
	}
	var outboxCount int
	if err := env.app.store.DB().QueryRow(`
SELECT COUNT(1) FROM outbox WHERE topic = 'pty.closed' AND aggregate_type = 'session' AND aggregate_id = 'sess-pty-1'`).Scan(&outboxCount); err != nil || outboxCount != 1 {
		t.Fatalf("pty.closed outbox = %d err=%v", outboxCount, err)
	}
	// Session is removed from the active manager and Finalize is idempotent.
	if mgr.active[sess.id] != nil {
		t.Fatal("finalized pty session still registered as active")
	}
	if again := sess.Finalize("second_call", true); again.ArtifactID != info.ArtifactID || again.Reason != "test_close" {
		t.Fatalf("second finalize changed result: %+v", again)
	}
}

func TestOpenPtyHumanPolicyAndRoleGuards(t *testing.T) {
	env, ctrl, sid, _, authCtx := newM10PlaybookEnv(t)

	// AI role certificates are rejected before policy evaluation.
	aiCtx := context.WithValue(authCtx, controlPrincipalKey{}, controlPrincipal{Role: pki.RoleAI, CommonName: "ai-agent"})
	if _, _, _, err := ctrl.openPty(aiCtx, ptyOpenParams{SessionID: sid, Force: true}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("AI role openPty code=%v err=%v, want PermissionDenied", status.Code(err), err)
	}
	// Auditor named accounts are read-only and cannot open PTY.
	audToken, _ := env.app.tokens.IssuePrincipal(tokenPrincipal{Operator: "auditor", Role: roleAuditor, Projects: []string{"*"}}, time.Hour)
	audCtx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+audToken))
	if _, _, _, err := ctrl.openPty(audCtx, ptyOpenParams{SessionID: sid, Force: true}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("auditor openPty code=%v err=%v, want PermissionDenied", status.Code(err), err)
	}
	// Scoped operator from another project is rejected by project scope.
	scopedToken, _ := env.app.tokens.IssuePrincipal(tokenPrincipal{Operator: "scoped", Role: roleOperator, Projects: []string{"vrf-other"}}, time.Hour)
	scopedCtx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+scopedToken))
	if _, _, _, err := ctrl.openPty(scopedCtx, ptyOpenParams{SessionID: sid, Force: true}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("scoped openPty code=%v err=%v, want PermissionDenied", status.Code(err), err)
	}
	// Default high-noise policy requires human confirmation.
	if _, _, _, err := ctrl.openPty(authCtx, ptyOpenParams{SessionID: sid}); status.Code(err) != codes.FailedPrecondition ||
		!strings.Contains(err.Error(), "requires explicit human confirmation") {
		t.Fatalf("non-forced openPty code=%v err=%v, want FailedPrecondition confirmation", status.Code(err), err)
	}
	// Force downgrades the OPSEC HITL verdict to ALLOW_WITH_WARNING.
	plugin := capability.LinuxPTYPlugin
	verdict, err := env.app.tasks.SimulatePolicy(context.Background(), task.EvalRequest{
		SessionID: sid, CapabilityID: plugin.ID, ParamsJSON: []byte("{}"),
		ActorID: "op", ActorKind: pb.ActorKind_ACTOR_KIND_HUMAN, ActorPriority: 1,
		Force: true, CapabilityOverride: &plugin,
	})
	if err != nil {
		t.Fatalf("SimulatePolicy: %v", err)
	}
	if verdict.GetVerdict() != pb.PolicyVerdictKind_POLICY_VERDICT_KIND_ALLOW_WITH_WARNING ||
		!strings.Contains(verdict.GetReason(), "--force") {
		t.Fatalf("forced verdict = %s reason=%q", verdict.GetVerdict(), verdict.GetReason())
	}
	// With force, policy passes and the server attempts to open the remote
	// PTY stream; with no implant connected the wait times out cleanly.
	shortCtx, cancel := context.WithTimeout(authCtx, 250*time.Millisecond)
	defer cancel()
	if _, _, _, err := ctrl.openPty(shortCtx, ptyOpenParams{SessionID: sid, Force: true}); status.Code(err) != codes.FailedPrecondition ||
		!strings.Contains(err.Error(), "PTY open failed on implant") {
		t.Fatalf("forced openPty without implant code=%v err=%v, want FailedPrecondition remote timeout", status.Code(err), err)
	}
	// Role matrices: operators may open PTY; auditors and non-operator mTLS
	// roles are denied.
	if !controlAccountMethodAllowed(roleOperator, "Pty") || controlAccountMethodAllowed(roleAuditor, "Pty") {
		t.Fatal("unexpected named-account RBAC for Pty")
	}
	if controlRoleAllowed(pki.RoleMCP, controlServicePrefix+"Pty") || controlRoleAllowed(pki.RoleAI, controlServicePrefix+"Pty") {
		t.Fatal("AI/MCP mTLS roles must not be allowed Pty")
	}
	// RoE hard denial cannot be bypassed by force.
	if _, err := env.app.store.DB().Exec(`UPDATE canonical_nodes SET roe_scope = 'ROE_SCOPE_DO_NOT_TOUCH' WHERE entity_id = (
		SELECT host_entity_id FROM sessions WHERE session_id = ?)`, sid); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := ctrl.openPty(authCtx, ptyOpenParams{SessionID: sid, Force: true}); status.Code(err) != codes.PermissionDenied ||
		!strings.Contains(err.Error(), "denied by policy") {
		t.Fatalf("RoE-denied forced openPty code=%v err=%v, want PermissionDenied", status.Code(err), err)
	}
	if env.app.ptyMgr != nil {
		env.app.ptyMgr.CloseAll("test_cleanup")
	}
}

func TestWebPtyAuthAndPolicyRejection(t *testing.T) {
	env, _, sid, token, _ := newM10PlaybookEnv(t)
	srv := httptest.NewServer(env.web.handler())
	defer srv.Close()

	// Unauthenticated WS request is rejected before upgrade.
	resp, err := http.Get(srv.URL + "/api/web/pty?session_id=" + sid)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated web pty status=%d, want 401", resp.StatusCode)
	}

	// Auditor web endpoints are read-only: PTY open is forbidden.
	audToken, _ := env.app.tokens.IssuePrincipal(tokenPrincipal{Operator: "aud", Role: roleAuditor, Projects: []string{"*"}}, time.Hour)
	audReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/web/pty?session_id="+sid, nil)
	audReq.Header.Set("Authorization", "Bearer "+audToken)
	audResp, err := http.DefaultClient.Do(audReq)
	if err != nil {
		t.Fatal(err)
	}
	audResp.Body.Close()
	if audResp.StatusCode != http.StatusForbidden {
		t.Fatalf("auditor web pty status=%d, want 403", audResp.StatusCode)
	}
	// Non-operator mTLS role contexts are rejected before upgrade.
	aiReq := httptest.NewRequest(http.MethodGet, "/api/web/pty?session_id="+sid, nil)
	aiReq = aiReq.WithContext(context.WithValue(aiReq.Context(), controlPrincipalKey{}, controlPrincipal{Role: pki.RoleAI, CommonName: "ai"}))
	aiRec := httptest.NewRecorder()
	env.web.handler().ServeHTTP(aiRec, aiReq)
	if aiRec.Code != http.StatusForbidden {
		t.Fatalf("AI mTLS web pty status=%d, want 403", aiRec.Code)
	}

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/web/pty?session_id=" + sid + "&cols=120&rows=40"
	// Authorization header path.
	header := http.Header{}
	header.Set("Authorization", "Bearer "+token)
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, header)
	if err != nil {
		t.Fatalf("dial web pty with bearer header: %v", err)
	}
	defer conn.Close()
	var msg map[string]any
	if err := conn.ReadJSON(&msg); err != nil {
		t.Fatalf("read web pty policy error: %v", err)
	}
	if msg["type"] != "error" || !strings.Contains(strings.ToLower(fmt.Sprint(msg["message"])), "requires explicit human confirmation") {
		t.Fatalf("web pty policy rejection = %+v", msg)
	}

	// Browser-style subprotocol token path (Authorization header cannot be set
	// by browsers on WebSocket open).
	dialer := websocket.Dialer{Subprotocols: []string{"cs-pty-v1", "token." + token}}
	conn2, resp2, err := dialer.Dial(wsURL, nil)
	if err != nil {
		if resp2 != nil {
			t.Fatalf("dial web pty with subprotocol token: %v (status %d)", err, resp2.StatusCode)
		}
		t.Fatalf("dial web pty with subprotocol token: %v", err)
	}
	defer conn2.Close()
	if got := conn2.Subprotocol(); got != "cs-pty-v1" {
		t.Fatalf("negotiated subprotocol = %q, want cs-pty-v1", got)
	}
	msg = nil
	if err := conn2.ReadJSON(&msg); err != nil {
		t.Fatalf("read subprotocol pty policy error: %v", err)
	}
	if msg["type"] != "error" {
		t.Fatalf("subprotocol pty response = %+v", msg)
	}
}
