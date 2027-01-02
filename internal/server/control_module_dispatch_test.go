package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/blob"
	"github.com/cyberstrike/cyberstrike/internal/bytecode"
	"github.com/cyberstrike/cyberstrike/internal/module"
)

func newModuleDispatchEnv(t *testing.T) (*webTestEnv, *ControlServer, string, context.Context, ed25519.PrivateKey, *blob.Store) {
	t.Helper()
	env, ctrl, sid, _, ctx := newM10PlaybookEnv(t)
	bs, err := blob.NewWithKey(t.TempDir(), bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	env.app.blobs = bs
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	env.app.capabilityPubKey = pub
	return env, ctrl, sid, ctx, priv, bs
}

func publishDispatchModule(t *testing.T, ctrl *ControlServer, ctx context.Context, priv ed25519.PrivateKey,
	name string, artifact []byte, manifest string) *pb.ModulePackage {
	t.Helper()
	sig := module.SignPackage(artifact, []byte(manifest), priv)
	resp, err := ctrl.UpsertModulePackage(ctx, &pb.UpsertModulePackageRequest{
		Module:    &pb.ModulePackage{Name: name, VrfId: "vrf-1", ManifestJson: manifest},
		Artifact:  artifact,
		Signature: sig,
	})
	if err != nil {
		t.Fatalf("UpsertModulePackage %s: %v", name, err)
	}
	return resp.GetModule()
}

func TestModuleDispatchCOFFGovernanceAuditAndEncryptedRepo(t *testing.T) {
	env, ctrl, sid, ctx, priv, bs := newModuleDispatchEnv(t)
	artifact := []byte("COFF-artifact-secret-marker-9f3a" + strings.Repeat("x", 96))
	manifest := `{"version":"1.0.0","unit_kind":"coff_bof","entrypoint":"go","capability_ids":["linux.bof"],"os":["linux"],"arch":["amd64"],"ai_allowed":false}`
	pkg := publishDispatchModule(t, ctrl, ctx, priv, "coff-dispatch-demo", artifact, manifest)

	// The module repository reuses the encrypted blob store when envelope
	// mode is active: the on-disk artifact must not contain plaintext bytes.
	onDisk, err := os.ReadFile(func() string {
		path, pathErr := bs.Path(pkg.GetArtifactSha256())
		if pathErr != nil {
			t.Fatalf("blob path: %v", pathErr)
		}
		return path
	}())
	if err != nil {
		t.Fatalf("read blob on disk: %v", err)
	}
	if !bytes.HasPrefix(onDisk, []byte("CSBLOB01")) || bytes.Contains(onDisk, []byte("COFF-artifact-secret-marker")) {
		t.Fatalf("module artifact is not encrypted at rest (prefix=%q)", onDisk[:minInt(len(onDisk), 8)])
	}

	args := []byte{4, 0, 0, 0, 't', 'e', 's', 't'}
	resp, err := ctrl.DispatchModulePackage(ctx, &pb.DispatchModulePackageRequest{
		PackageId: pkg.GetPackageId(), SessionId: sid, Args: args, TimeoutMs: 12345,
		IdempotencyKey: "dispatch-1",
	})
	if err != nil {
		t.Fatalf("DispatchModulePackage: %v", err)
	}
	tk := resp.GetTask()
	if tk.GetCapabilityId() != "linux.bof" || tk.GetSessionId() != sid || tk.GetTraceId() == "" {
		t.Fatalf("dispatched task = %+v", tk)
	}
	if len(tk.GetParams()) != 0 {
		t.Fatalf("dispatch response leaked task params artifact (%d bytes)", len(tk.GetParams()))
	}
	if tk.GetState() != pb.TaskState_TASK_STATE_PENDING_APPROVAL {
		t.Fatalf("high-noise BOF dispatch state = %s, want PENDING_APPROVAL (governance preserved)", tk.GetState())
	}
	if resp.GetModule().GetPackageId() != pkg.GetPackageId() || len(resp.GetModule().GetArtifactSha256()) != 64 {
		t.Fatalf("dispatch response module metadata = %+v", resp.GetModule())
	}

	var paramsBlob []byte
	if err := env.app.store.DB().QueryRowContext(ctx, `SELECT params_blob FROM tasks WHERE task_id = ?`, tk.GetTaskId()).Scan(&paramsBlob); err != nil {
		t.Fatalf("load task params: %v", err)
	}
	var params map[string]any
	if err := json.Unmarshal(paramsBlob, &params); err != nil {
		t.Fatalf("decode task params: %v", err)
	}
	coffB64, _ := params["coff_base64"].(string)
	decoded, err := base64.StdEncoding.DecodeString(coffB64)
	if err != nil || !bytes.Equal(decoded, artifact) {
		t.Fatalf("task coff_base64 mismatch (err=%v len=%d)", err, len(decoded))
	}
	if params["entry"] != "go" || params["timeout_ms"] != float64(12345) {
		t.Fatalf("task params metadata = %+v", params)
	}
	argsB64, _ := params["args_base64"].(string)
	decodedArgs, err := base64.StdEncoding.DecodeString(argsB64)
	if err != nil || !bytes.Equal(decodedArgs, args) {
		t.Fatalf("task args_base64 mismatch (err=%v got=%v)", err, decodedArgs)
	}
	if _, hasPath := params["path"]; hasPath {
		t.Fatalf("dispatched params unexpectedly contain path: %+v", params)
	}

	// Audit and outbox carry metadata only, never artifact bytes or raw args.
	var auditDetail, outboxPayload, outboxAggType string
	if err := env.app.store.DB().QueryRowContext(ctx,
		`SELECT detail_json FROM audit_ledger WHERE action = 'module.package.dispatch' AND target_id = ?`, tk.GetTaskId()).Scan(&auditDetail); err != nil {
		t.Fatalf("module dispatch audit: %v", err)
	}
	if err := env.app.store.DB().QueryRowContext(ctx,
		`SELECT payload, aggregate_type FROM outbox WHERE topic = 'module.package.dispatched' AND aggregate_id = ?`, tk.GetTaskId()).Scan(&outboxPayload, &outboxAggType); err != nil {
		t.Fatalf("module dispatch outbox: %v", err)
	}
	for _, blobText := range []string{auditDetail, outboxPayload} {
		if strings.Contains(blobText, coffB64) || strings.Contains(blobText, "COFF-artifact-secret-marker") || strings.Contains(blobText, argsB64) {
			t.Fatalf("module dispatch audit/outbox leaked artifact/args: %s", blobText)
		}
		if !strings.Contains(blobText, pkg.GetPackageId()) || !strings.Contains(blobText, `"signature_verified":true`) {
			t.Fatalf("module dispatch audit/outbox missing metadata: %s", blobText)
		}
	}
	if outboxAggType != "task" {
		t.Fatalf("outbox aggregate_type = %q, want task", outboxAggType)
	}

	// Idempotent replay returns the same task and does not duplicate audit rows.
	replay, err := ctrl.DispatchModulePackage(ctx, &pb.DispatchModulePackageRequest{
		PackageId: pkg.GetPackageId(), SessionId: sid, Args: args, TimeoutMs: 12345,
		IdempotencyKey: "dispatch-1",
	})
	if err != nil {
		t.Fatalf("replay DispatchModulePackage: %v", err)
	}
	if replay.GetTask().GetTaskId() != tk.GetTaskId() || len(replay.GetTask().GetParams()) != 0 {
		t.Fatalf("idempotent replay task = %+v, want same id without params", replay.GetTask())
	}
	var auditCount, outboxCount int
	if err := env.app.store.DB().QueryRowContext(ctx,
		`SELECT COUNT(1) FROM audit_ledger WHERE action = 'module.package.dispatch' AND target_id = ?`, tk.GetTaskId()).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("audit count after replay = %d err=%v, want 1", auditCount, err)
	}
	if err := env.app.store.DB().QueryRowContext(ctx,
		`SELECT COUNT(1) FROM outbox WHERE topic = 'module.package.dispatched' AND aggregate_id = ?`, tk.GetTaskId()).Scan(&outboxCount); err != nil || outboxCount != 1 {
		t.Fatalf("outbox count after replay = %d err=%v, want 1", outboxCount, err)
	}

	// Approval still drives the task through the standard state machine.
	decided, err := ctrl.DecideApproval(ctx, &pb.DecideApprovalRequest{TaskId: tk.GetTaskId(), Approve: true, Reason: "lab approval"})
	if err != nil {
		t.Fatalf("DecideApproval: %v", err)
	}
	if decided.GetTask().GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("approved dispatch state = %s, want QUEUED", decided.GetTask().GetState())
	}
}

func TestModuleDispatchBytecodeValidationAndWebRoute(t *testing.T) {
	env, ctrl, sid, ctx, priv, _ := newModuleDispatchEnv(t)
	prog, _, err := bytecode.Compile(`function main(params) { return params.x + 1; }`)
	if err != nil {
		t.Fatalf("compile bytecode: %v", err)
	}
	artifact, err := prog.Encode()
	if err != nil {
		t.Fatalf("encode bytecode: %v", err)
	}
	manifest := `{"version":"1.0.0","unit_kind":"bytecode","entrypoint":"go","capability_ids":["linux.bytecode"],"os":["linux"],"arch":["amd64"],"ai_allowed":true}`
	pkg := publishDispatchModule(t, ctrl, ctx, priv, "bytecode-dispatch-demo", artifact, manifest)
	resp, err := ctrl.DispatchModulePackage(ctx, &pb.DispatchModulePackageRequest{
		PackageId: pkg.GetPackageId(), SessionId: sid,
		ParamsJson: `{"x":41}`, MaxSteps: 1000,
	})
	if err != nil {
		t.Fatalf("bytecode dispatch: %v", err)
	}
	tk := resp.GetTask()
	if tk.GetState() != pb.TaskState_TASK_STATE_QUEUED || tk.GetCapabilityId() != "linux.bytecode" {
		t.Fatalf("bytecode dispatch task = %+v, want QUEUED linux.bytecode", tk)
	}
	if len(tk.GetParams()) != 0 {
		t.Fatalf("bytecode dispatch leaked params (%d bytes)", len(tk.GetParams()))
	}
	var paramsBlob []byte
	if err := env.app.store.DB().QueryRowContext(ctx, `SELECT params_blob FROM tasks WHERE task_id = ?`, tk.GetTaskId()).Scan(&paramsBlob); err != nil {
		t.Fatalf("load bytecode task params: %v", err)
	}
	var params struct {
		BytecodeB64 string         `json:"bytecode_base64"`
		Params      map[string]any `json:"params"`
		MaxSteps    uint32         `json:"max_steps"`
	}
	if err := json.Unmarshal(paramsBlob, &params); err != nil {
		t.Fatalf("decode bytecode params: %v", err)
	}
	if decoded, derr := base64.StdEncoding.DecodeString(params.BytecodeB64); derr != nil || !bytes.Equal(decoded, artifact) {
		t.Fatalf("bytecode_base64 mismatch (err=%v)", derr)
	}
	if params.Params["x"] != float64(41) || params.MaxSteps != 1000 {
		t.Fatalf("bytecode params = %+v", params)
	}

	// Web Connect JSON route returns the task without artifact params.
	webReq := httptest.NewRequest(http.MethodPost, "/cyberstrike.v1.ControlService/DispatchModulePackage",
		strings.NewReader(`{"package_id":"`+pkg.GetPackageId()+`","session_id":"`+sid+`","params_json":"{\"x\":1}"}`))
	webReq.Header.Set("Authorization", "Bearer "+newModuleDispatchWebToken(t, env))
	webReq.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	env.web.handler().ServeHTTP(rec, webReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("web DispatchModulePackage status=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), base64.StdEncoding.EncodeToString(artifact)) || strings.Contains(rec.Body.String(), `"params"`) {
		t.Fatalf("web dispatch response leaked params/artifact: %s", rec.Body.String())
	}
	var webResp struct {
		Task struct {
			TaskId       string `json:"taskId"`
			CapabilityId string `json:"capabilityId"`
		} `json:"task"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &webResp); err != nil || webResp.Task.TaskId == "" || webResp.Task.CapabilityId != "linux.bytecode" {
		t.Fatalf("web dispatch response = %s err=%v", rec.Body.String(), err)
	}

	// Request-shape and manifest/platform/signature gates.
	dispatchErr := func(pkgID string, req *pb.DispatchModulePackageRequest) error {
		if req == nil {
			req = &pb.DispatchModulePackageRequest{}
		}
		req.PackageId = pkgID
		if req.SessionId == "" {
			req.SessionId = sid
		}
		_, derr := ctrl.DispatchModulePackage(ctx, req)
		return derr
	}
	if err := dispatchErr(pkg.GetPackageId(), &pb.DispatchModulePackageRequest{Args: []byte("x")}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("bytecode args code=%v err=%v, want InvalidArgument", status.Code(err), err)
	}
	if err := dispatchErr(pkg.GetPackageId(), &pb.DispatchModulePackageRequest{TimeoutMs: 100}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("bytecode timeout code=%v err=%v, want InvalidArgument", status.Code(err), err)
	}
	if err := dispatchErr(pkg.GetPackageId(), &pb.DispatchModulePackageRequest{ParamsJson: `[]`}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("bytecode non-object params code=%v err=%v, want InvalidArgument", status.Code(err), err)
	}
	if err := dispatchErr(pkg.GetPackageId(), &pb.DispatchModulePackageRequest{MaxSteps: 1000001}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("bytecode max_steps code=%v err=%v, want InvalidArgument", status.Code(err), err)
	}
	if err := dispatchErr("mod_missing", nil); status.Code(err) != codes.NotFound {
		t.Fatalf("missing package code=%v err=%v, want NotFound", status.Code(err), err)
	}

	coffManifest := func(extra string) string {
		base := `{"version":"1.0.0","unit_kind":"coff_bof","entrypoint":"go","capability_ids":["linux.bof"],"os":["linux"],"arch":["amd64"]`
		if extra != "" {
			base += "," + extra
		}
		return base + "}"
	}
	wrongCap := publishDispatchModule(t, ctrl, ctx, priv, "wrong-cap", []byte("wrong-cap-artifact"),
		`{"version":"1.0.0","unit_kind":"coff_bof","entrypoint":"go","capability_ids":["linux.whoami"],"os":["linux"],"arch":["amd64"]}`)
	if err := dispatchErr(wrongCap.GetPackageId(), nil); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("manifest capability mismatch code=%v err=%v", status.Code(err), err)
	}
	windowsMod := publishDispatchModule(t, ctrl, ctx, priv, "windows-only", []byte("windows-artifact"),
		`{"version":"1.0.0","unit_kind":"coff_bof","entrypoint":"go","capability_ids":["linux.bof"],"os":["windows"],"arch":["amd64"]}`)
	if err := dispatchErr(windowsMod.GetPackageId(), nil); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("manifest OS mismatch code=%v err=%v", status.Code(err), err)
	}
	dllMod := publishDispatchModule(t, ctrl, ctx, priv, "undeclared-dll", []byte("dll-artifact"),
		coffManifest(`"extra_dll_imports":["evil.dll"]`))
	if err := dispatchErr(dllMod.GetPackageId(), nil); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("undeclared DLL import code=%v err=%v", status.Code(err), err)
	}
	nativeMod := publishDispatchModule(t, ctrl, ctx, priv, "native-unsupported", []byte("native-artifact"),
		`{"version":"1.0.0","unit_kind":"native","entrypoint":"go","capability_ids":["linux.bof"],"os":["linux"],"arch":["amd64"]}`)
	if err := dispatchErr(nativeMod.GetPackageId(), nil); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("native dispatch code=%v err=%v", status.Code(err), err)
	}

	// RETIRED packages are refused.
	retiredArtifact := []byte("retired-artifact")
	retired := publishDispatchModule(t, ctrl, ctx, priv, "retired-demo", retiredArtifact, coffManifest(""))
	sig := module.SignPackage(retiredArtifact, []byte(coffManifest("")), priv)
	if _, err := ctrl.UpsertModulePackage(ctx, &pb.UpsertModulePackageRequest{
		Module: &pb.ModulePackage{PackageId: retired.GetPackageId(), Name: "retired-demo", VrfId: "vrf-1",
			Status: "RETIRED", ManifestJson: coffManifest("")},
		Artifact: retiredArtifact, Signature: sig,
	}); err != nil {
		t.Fatalf("retire module: %v", err)
	}
	if err := dispatchErr(retired.GetPackageId(), nil); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("retired dispatch code=%v err=%v", status.Code(err), err)
	}

	// Re-verification at dispatch: swapping the stored artifact hash to another
	// blob must fail signature verification.
	tampered := publishDispatchModule(t, ctrl, ctx, priv, "signature-tamper", []byte("signed-artifact-A"), coffManifest(""))
	otherID, otherSize, err := env.app.blobs.Put([]byte("not-the-signed-artifact-B"))
	if err != nil {
		t.Fatalf("put other artifact: %v", err)
	}
	if _, err := env.app.store.DB().ExecContext(ctx, `
UPDATE module_packages SET artifact_sha256 = ?, size_bytes = ? WHERE package_id = ?`,
		otherID, otherSize, tampered.GetPackageId()); err != nil {
		t.Fatalf("tamper module row: %v", err)
	}
	if err := dispatchErr(tampered.GetPackageId(), nil); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("tampered artifact dispatch code=%v err=%v, want PermissionDenied", status.Code(err), err)
	}
	// COFF timeout upper bound on an ACTIVE package.
	activeCoff := publishDispatchModule(t, ctrl, ctx, priv, "active-coff-demo", []byte("active-coff-artifact"), coffManifest(""))
	if err := dispatchErr(activeCoff.GetPackageId(), &pb.DispatchModulePackageRequest{TimeoutMs: 600001}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("coff timeout upper bound code=%v err=%v", status.Code(err), err)
	}

	// Without a server verification key, signed packages fail closed while
	// legacy unsigned lab packages remain dispatchable.
	env2, ctrl2, sid2, _, ctx2 := newM10PlaybookEnv(t)
	bs2, err := blob.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	env2.app.blobs = bs2
	signedArtifact := []byte("signed-but-no-server-key")
	signedManifest := `{"version":"1.0.0","unit_kind":"bytecode","entrypoint":"go","capability_ids":["linux.bytecode"],"os":["linux"],"arch":["amd64"]}`
	if _, err := ctrl2.UpsertModulePackage(ctx2, &pb.UpsertModulePackageRequest{
		Module:   &pb.ModulePackage{Name: "signed-no-key", VrfId: "vrf-1", ManifestJson: signedManifest},
		Artifact: signedArtifact, Signature: []byte(strings.Repeat("S", ed25519.SignatureSize)),
	}); err != nil {
		t.Fatalf("upsert signed without key: %v", err)
	}
	var signedID string
	if err := env2.app.store.DB().QueryRowContext(ctx2, `SELECT package_id FROM module_packages WHERE name = 'signed-no-key'`).Scan(&signedID); err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl2.DispatchModulePackage(ctx2, &pb.DispatchModulePackageRequest{PackageId: signedID, SessionId: sid2}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("signed module without server key code=%v err=%v, want FailedPrecondition", status.Code(err), err)
	}
	// Unsigned lab packages remain dispatchable when no server key is configured.
	if _, err := ctrl2.UpsertModulePackage(ctx2, &pb.UpsertModulePackageRequest{
		Module:   &pb.ModulePackage{Name: "unsigned-lab", VrfId: "vrf-1", ManifestJson: signedManifest},
		Artifact: signedArtifact,
	}); err != nil {
		t.Fatalf("upsert unsigned lab module: %v", err)
	}
	if _, err := ctrl2.DispatchModulePackage(ctx2, &pb.DispatchModulePackageRequest{
		PackageId: unsignedPackageID(t, env2, "unsigned-lab"), SessionId: sid2,
	}); err != nil {
		t.Fatalf("unsigned lab dispatch: %v", err)
	}
}

func unsignedPackageID(t *testing.T, env *webTestEnv, name string) string {
	t.Helper()
	var id string
	if err := env.app.store.DB().QueryRow(`SELECT package_id FROM module_packages WHERE name = ?`, name).Scan(&id); err != nil {
		t.Fatalf("lookup package %s: %v", name, err)
	}
	return id
}

func newModuleDispatchWebToken(t *testing.T, env *webTestEnv) string {
	t.Helper()
	token, _ := env.app.tokens.Issue("m10-web-dispatch", time.Hour)
	return token
}

func TestModuleDispatchProjectScopeAndRBAC(t *testing.T) {
	env, ctrl, sid, _, priv, _ := newModuleDispatchEnv(t)
	// Use an admin bootstrap session to create a project-scoped operator.
	env.app.operatorToken = "root-module-dispatch"
	adminLogin, err := ctrl.Login(context.Background(), &pb.LoginRequest{Token: "root-module-dispatch", ClientName: "root"})
	if err != nil {
		t.Fatalf("admin login: %v", err)
	}
	adminCtx := bearerCtx(adminLogin.GetAccessToken())
	opResp, err := ctrl.CreateOperator(adminCtx, &pb.CreateOperatorRequest{
		Name: "dispatch-alice", Role: "operator", Projects: []string{"vrf-1"},
	})
	if err != nil {
		t.Fatalf("CreateOperator: %v", err)
	}
	opLogin, err := ctrl.Login(adminCtx, &pb.LoginRequest{Token: opResp.GetToken()})
	if err != nil {
		t.Fatalf("operator login: %v", err)
	}
	aliceCtx := bearerCtx(opLogin.GetAccessToken())

	manifest := `{"version":"1.0.0","unit_kind":"bytecode","entrypoint":"go","capability_ids":["linux.bytecode"],"os":["linux"],"arch":["amd64"],"ai_allowed":true}`
	artifact := []byte("scope-bytecode-artifact")
	sig := module.SignPackage(artifact, []byte(manifest), priv)
	scopedResp, err := ctrl.UpsertModulePackage(adminCtx, &pb.UpsertModulePackageRequest{
		Module:   &pb.ModulePackage{Name: "scoped-vrf1", VrfId: "vrf-1", ManifestJson: manifest},
		Artifact: artifact, Signature: sig,
	})
	if err != nil {
		t.Fatalf("publish scoped package: %v", err)
	}
	globalResp, err := ctrl.UpsertModulePackage(adminCtx, &pb.UpsertModulePackageRequest{
		Module:   &pb.ModulePackage{Name: "global-hidden", ManifestJson: manifest},
		Artifact: artifact, Signature: sig,
	})
	if err != nil {
		t.Fatalf("publish global package: %v", err)
	}
	otherResp, err := ctrl.UpsertModulePackage(adminCtx, &pb.UpsertModulePackageRequest{
		Module:   &pb.ModulePackage{Name: "scoped-vrf2", VrfId: "vrf-2", ManifestJson: manifest},
		Artifact: artifact, Signature: sig,
	})
	if err != nil {
		t.Fatalf("publish vrf-2 package: %v", err)
	}
	now := time.Now().UTC().UnixMilli()
	if _, err := env.app.store.DB().ExecContext(adminCtx, `
INSERT INTO sessions (session_id, entity_id, implant_uuid, vrf_id, host_entity_id, kind, state,
 sleep_sec, jitter_pct, last_seen_at, created_at, metadata_json)
VALUES ('sess-dispatch-v2', 'ent-dispatch-v2', 'imp-dispatch-v2', 'vrf-2', '', 'IMPLANT', 'ONLINE',
 1, 10, ?, ?, '{"os_family":"linux","arch":"amd64"}')`, now, now); err != nil {
		t.Fatalf("seed vrf-2 session: %v", err)
	}

	// Scoped operator may dispatch its own project's package to its own session.
	if _, err := ctrl.DispatchModulePackage(aliceCtx, &pb.DispatchModulePackageRequest{
		PackageId: scopedResp.GetModule().GetPackageId(), SessionId: sid,
	}); err != nil {
		t.Fatalf("scoped dispatch own project: %v", err)
	}
	if _, err := ctrl.DispatchModulePackage(aliceCtx, &pb.DispatchModulePackageRequest{
		PackageId: scopedResp.GetModule().GetPackageId(), SessionId: "sess-dispatch-v2",
	}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("scoped dispatch other project session code=%v err=%v", status.Code(err), err)
	}
	if _, err := ctrl.DispatchModulePackage(aliceCtx, &pb.DispatchModulePackageRequest{
		PackageId: globalResp.GetModule().GetPackageId(), SessionId: sid,
	}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("scoped dispatch global package code=%v err=%v", status.Code(err), err)
	}
	if _, err := ctrl.DispatchModulePackage(aliceCtx, &pb.DispatchModulePackageRequest{
		PackageId: otherResp.GetModule().GetPackageId(), SessionId: sid,
	}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("scoped dispatch vrf-2 package code=%v err=%v", status.Code(err), err)
	}

	// RBAC matrix: operator/admin allowed; auditor read-only; AI/MCP/builder/analyzer denied.
	if !controlAccountMethodAllowed(roleOperator, "DispatchModulePackage") ||
		!controlAccountMethodAllowed(roleAdmin, "DispatchModulePackage") {
		t.Fatal("operator/admin should be allowed DispatchModulePackage")
	}
	if controlAccountMethodAllowed(roleAuditor, "DispatchModulePackage") {
		t.Fatal("auditor should not be allowed DispatchModulePackage")
	}
	for _, role := range []string{"ai", "mcp", "builder", "analyzer"} {
		if controlRoleAllowed(role, controlServicePrefix+"DispatchModulePackage") {
			t.Fatalf("role %s should not access DispatchModulePackage", role)
		}
	}
	if !controlRoleAllowed("operator", controlServicePrefix+"DispatchModulePackage") {
		t.Fatal("mTLS operator should access DispatchModulePackage")
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
