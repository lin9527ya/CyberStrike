package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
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
	"github.com/cyberstrike/cyberstrike/internal/module"
)

const testBOFPEManifest = `{"version":"1.0.0","unit_kind":"bof_pe","entrypoint":"go","capability_ids":["linux.whoami","linux.whoami"],"os":["windows"],"arch":["amd64"],"extra_dll_imports":["kernel32.dll"],"ai_allowed":false}`

func TestModulePackageRegistrySignatureAuditAndDelete(t *testing.T) {
	env, ctrl, _, token, ctx := newM10PlaybookEnv(t)
	blobStore, err := blob.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	env.app.blobs = blobStore
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	env.app.capabilityPubKey = pub
	db := env.app.store.DB()
	artifact := []byte("MZ-signed-bof-pe-artifact")

	base := &pb.ModulePackage{Name: "win-bof-pe-demo", VrfId: "vrf-1", ManifestJson: testBOFPEManifest}
	// Signature is mandatory when the server capability public key is configured.
	if _, err := ctrl.UpsertModulePackage(ctx, &pb.UpsertModulePackageRequest{Module: base, Artifact: artifact}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("unsigned module code=%v err=%v", status.Code(err), err)
	}
	// A signature over a different manifest must be rejected.
	badSig := module.SignPackage(artifact, []byte(strings.Replace(testBOFPEManifest, "1.0.0", "1.0.1", 1)), priv)
	if _, err := ctrl.UpsertModulePackage(ctx, &pb.UpsertModulePackageRequest{Module: base, Artifact: artifact, Signature: badSig}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("tampered manifest signature code=%v err=%v", status.Code(err), err)
	}
	// Unknown capability / mismatched mirrored metadata / invalid manifest fail.
	goodSig := module.SignPackage(artifact, []byte(testBOFPEManifest), priv)
	badCap := strings.Replace(testBOFPEManifest, "linux.whoami", "no.such.cap", 1)
	if _, err := ctrl.UpsertModulePackage(ctx, &pb.UpsertModulePackageRequest{Module: &pb.ModulePackage{
		Name: "bad-cap", VrfId: "vrf-1", ManifestJson: badCap,
	}, Artifact: artifact, Signature: module.SignPackage(artifact, []byte(badCap), priv)}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("unknown capability code=%v err=%v", status.Code(err), err)
	}
	if _, err := ctrl.UpsertModulePackage(ctx, &pb.UpsertModulePackageRequest{Module: &pb.ModulePackage{
		Name: "mismatch", VrfId: "vrf-1", Version: "9.9.9", ManifestJson: testBOFPEManifest,
	}, Artifact: artifact, Signature: goodSig}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("version mismatch code=%v err=%v", status.Code(err), err)
	}
	if _, err := ctrl.UpsertModulePackage(ctx, &pb.UpsertModulePackageRequest{Module: &pb.ModulePackage{
		Name: "mismatch-kind", VrfId: "vrf-1", UnitKind: pb.PluginUnitKind_PLUGIN_UNIT_KIND_NATIVE, ManifestJson: testBOFPEManifest,
	}, Artifact: artifact, Signature: goodSig}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("kind mismatch code=%v err=%v", status.Code(err), err)
	}

	saved, err := ctrl.UpsertModulePackage(ctx, &pb.UpsertModulePackageRequest{Module: base, Artifact: artifact, Signature: goodSig})
	if err != nil {
		t.Fatalf("UpsertModulePackage: %v", err)
	}
	p := saved.GetModule()
	if !strings.HasPrefix(p.GetPackageId(), "mod_") || p.GetUnitKind() != pb.PluginUnitKind_PLUGIN_UNIT_KIND_BOF_PE ||
		!p.GetSignatureVerified() || p.GetStatus() != "ACTIVE" || p.GetArtifactSha256() != module.ArtifactSHA256(artifact) ||
		p.GetSizeBytes() != uint64(len(artifact)) || p.GetAiAllowed() || len(p.GetCapabilityIds()) != 1 ||
		len(p.GetExtraDllImports()) != 1 || p.GetEntrypoint() != "go" || p.GetAbiVersion() != "v1" {
		t.Fatalf("saved module = %+v", p)
	}
	if p.GetCreatedAt() == nil || p.GetUpdatedAt() == nil {
		t.Fatalf("timestamps missing: %+v", p)
	}
	if data, err := blobStore.Get(p.GetArtifactSha256()); err != nil || !bytes.Equal(data, artifact) {
		t.Fatalf("artifact blob not stored: %q err=%v", data, err)
	}
	var auditCount, outboxCount int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM audit_ledger WHERE action = 'module.package.upsert' AND target_id = ?`, p.GetPackageId()).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("module.package.upsert audit=%d err=%v", auditCount, err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM outbox WHERE topic = 'module.package.upsert' AND aggregate_id = ?`, p.GetPackageId()).Scan(&outboxCount); err != nil || outboxCount != 1 {
		t.Fatalf("module.package.upsert outbox=%d err=%v", outboxCount, err)
	}

	// Duplicate name@version in the same VRF scope is rejected.
	if _, err := ctrl.UpsertModulePackage(ctx, &pb.UpsertModulePackageRequest{Module: &pb.ModulePackage{
		Name: "WIN-BOF-PE-DEMO", VrfId: "vrf-1", ManifestJson: testBOFPEManifest,
	}, Artifact: artifact, Signature: goodSig}); status.Code(err) != codes.AlreadyExists {
		t.Fatalf("duplicate module code=%v err=%v", status.Code(err), err)
	}

	// Update by package_id rotates version/status and updates updated_at only.
	time.Sleep(2 * time.Millisecond)
	manifest2 := `{"version":"1.1.0","unit_kind":"bof_pe","entrypoint":"Run","capability_ids":["linux.cat"],"os":["windows"],"arch":["amd64"],"extra_dll_imports":["kernel32.dll","advapi32.dll"]}`
	artifact2 := []byte("MZ-signed-bof-pe-artifact-v110")
	sig2 := module.SignPackage(artifact2, []byte(manifest2), priv)
	upd, err := ctrl.UpsertModulePackage(ctx, &pb.UpsertModulePackageRequest{Module: &pb.ModulePackage{
		PackageId: p.GetPackageId(), Name: "win-bof-pe-demo", VrfId: "vrf-1", ManifestJson: manifest2, Status: "RETIRED",
	}, Artifact: artifact2, Signature: sig2})
	if err != nil {
		t.Fatalf("update module: %v", err)
	}
	up := upd.GetModule()
	if up.GetVersion() != "1.1.0" || up.GetStatus() != "RETIRED" || up.GetEntrypoint() != "Run" ||
		up.GetArtifactSha256() != module.ArtifactSHA256(artifact2) || len(up.GetExtraDllImports()) != 2 {
		t.Fatalf("updated module = %+v", up)
	}
	if up.GetCreatedAt().AsTime() != p.GetCreatedAt().AsTime() || !up.GetUpdatedAt().AsTime().After(p.GetUpdatedAt().AsTime()) {
		t.Fatalf("timestamps not preserved/bumped: old=%v new=%v", p, up)
	}

	// Filters.
	list, err := ctrl.ListModulePackages(ctx, &pb.ListModulePackagesRequest{UnitKind: "bof_pe", Status: "RETIRED", Query: "ADVAPI32"})
	if err != nil || len(list.GetPackages()) != 1 || list.GetPackages()[0].GetPackageId() != p.GetPackageId() {
		t.Fatalf("filtered ListModulePackages = %+v err=%v", list, err)
	}
	list, err = ctrl.ListModulePackages(ctx, &pb.ListModulePackagesRequest{UnitKind: "native"})
	if err != nil || len(list.GetPackages()) != 0 {
		t.Fatalf("native filter leaked: %+v err=%v", list, err)
	}
	if _, err := ctrl.ListModulePackages(ctx, &pb.ListModulePackagesRequest{UnitKind: "bogus"}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("bad kind filter code=%v", status.Code(err))
	}

	// Web Connect JSON list route.
	req := httptest.NewRequest(http.MethodPost, "/cyberstrike.v1.ControlService/ListModulePackages", bytes.NewBufferString(`{"unit_kind":"bof_pe"}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	env.web.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("web ListModulePackages status=%d body=%s", rec.Code, rec.Body.String())
	}
	var webResp struct {
		Packages []map[string]any `json:"packages"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &webResp); err != nil || len(webResp.Packages) != 1 {
		t.Fatalf("web ListModulePackages body=%s err=%v", rec.Body.String(), err)
	}
	if _, leaked := webResp.Packages[0]["signature"]; leaked {
		// bytes fields are base64 in protobuf JSON and may legitimately appear;
		// ensure the artifact bytes themselves are never returned.
		raw, _ := json.Marshal(webResp.Packages[0])
		if strings.Contains(string(raw), "MZ-signed") {
			t.Fatalf("artifact bytes leaked in web response: %s", raw)
		}
	}

	// Delete removes the row, writes audit/outbox, and leaves the shared blob.
	if _, err := ctrl.DeleteModulePackage(ctx, &pb.DeleteModulePackageRequest{PackageId: p.GetPackageId()}); err != nil {
		t.Fatalf("DeleteModulePackage: %v", err)
	}
	if _, err := ctrl.DeleteModulePackage(ctx, &pb.DeleteModulePackageRequest{PackageId: p.GetPackageId()}); status.Code(err) != codes.NotFound {
		t.Fatalf("second delete code=%v err=%v", status.Code(err), err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM audit_ledger WHERE action = 'module.package.delete' AND target_id = ?`, p.GetPackageId()).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("module.package.delete audit=%d err=%v", auditCount, err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM outbox WHERE topic = 'module.package.deleted' AND aggregate_id = ?`, p.GetPackageId()).Scan(&outboxCount); err != nil || outboxCount != 1 {
		t.Fatalf("module.package.deleted outbox=%d err=%v", outboxCount, err)
	}
	if _, err := blobStore.Get(p.GetArtifactSha256()); err != nil {
		t.Fatalf("shared artifact blob unexpectedly deleted: %v", err)
	}
}

func TestModulePackageUnsignedModeScopeAndRBAC(t *testing.T) {
	env, ctrl, _, _, _ := newM10PlaybookEnv(t)
	env.app.operatorToken = "root-token"
	adminLogin, err := ctrl.Login(context.Background(), &pb.LoginRequest{Token: "root-token", ClientName: "root"})
	if err != nil {
		t.Fatalf("bootstrap Login: %v", err)
	}
	adminCtx := bearerCtx(adminLogin.GetAccessToken())
	if env.app.blobs == nil {
		bs, err := blob.New(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		env.app.blobs = bs
	}
	artifact := []byte("unsigned-native-module")
	manifest := `{"version":"0.1.0","unit_kind":"native","entrypoint":"run","os":["linux"],"arch":["amd64"]}`

	scoped, err := ctrl.UpsertModulePackage(adminCtx, &pb.UpsertModulePackageRequest{Module: &pb.ModulePackage{
		Name: "scoped-only", VrfId: "vrf-1", ManifestJson: manifest,
	}, Artifact: artifact})
	if err != nil {
		t.Fatalf("unsigned upsert without pubkey: %v", err)
	}
	if scoped.GetModule().GetSignatureVerified() {
		t.Fatal("unsigned module marked verified without verification key")
	}
	global, err := ctrl.UpsertModulePackage(adminCtx, &pb.UpsertModulePackageRequest{Module: &pb.ModulePackage{
		Name: "global-only", ManifestJson: manifest,
	}, Artifact: append(artifact, 'g')})
	if err != nil {
		t.Fatalf("global upsert: %v", err)
	}

	// A project-scoped operator account sees only its own project package.
	opResp, err := ctrl.CreateOperator(adminCtx, &pb.CreateOperatorRequest{Name: "mod-scoped", Role: "operator", Projects: []string{"vrf-1"}})
	if err != nil {
		t.Fatalf("CreateOperator: %v", err)
	}
	opLogin, err := ctrl.Login(adminCtx, &pb.LoginRequest{Token: opResp.GetToken()})
	if err != nil {
		t.Fatalf("Login scoped op: %v", err)
	}
	opCtx := bearerCtx(opLogin.GetAccessToken())
	list, err := ctrl.ListModulePackages(opCtx, &pb.ListModulePackagesRequest{})
	if err != nil {
		t.Fatalf("scoped list: %v", err)
	}
	if len(list.GetPackages()) != 1 || list.GetPackages()[0].GetPackageId() != scoped.GetModule().GetPackageId() {
		t.Fatalf("scoped list = %+v, want only vrf-1 package", list.GetPackages())
	}
	if _, err := ctrl.ListModulePackages(opCtx, &pb.ListModulePackagesRequest{VrfId: "vrf-2"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("scoped vrf-2 list code=%v err=%v", status.Code(err), err)
	}
	if _, err := ctrl.UpsertModulePackage(opCtx, &pb.UpsertModulePackageRequest{Module: &pb.ModulePackage{
		Name: "global-attempt", ManifestJson: manifest,
	}, Artifact: artifact}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("scoped global upsert code=%v err=%v", status.Code(err), err)
	}
	if _, err := ctrl.DeleteModulePackage(opCtx, &pb.DeleteModulePackageRequest{PackageId: global.GetModule().GetPackageId()}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("scoped delete global code=%v err=%v", status.Code(err), err)
	}

	// RBAC matrix: named operators/admins can read; writes are admin-only;
	// auditors may read; AI/MCP/builder/analyzer mTLS roles have no access.
	if !controlAccountMethodAllowed("auditor", "ListModulePackages") || !controlAccountMethodAllowed("operator", "ListModulePackages") {
		t.Fatal("auditor/operator should be allowed to list module packages")
	}
	if controlAccountMethodAllowed("operator", "UpsertModulePackage") || controlAccountMethodAllowed("operator", "DeleteModulePackage") {
		t.Fatal("named operator module writes should be denied (admin-only)")
	}
	if !controlAccountMethodAllowed("admin", "UpsertModulePackage") || !controlAccountMethodAllowed("admin", "DeleteModulePackage") {
		t.Fatal("admin should be allowed module writes")
	}
	for _, method := range []string{"ListModulePackages", "UpsertModulePackage", "DeleteModulePackage"} {
		for _, role := range []string{"ai", "mcp", "builder", "analyzer"} {
			if controlRoleAllowed(role, controlServicePrefix+method) {
				t.Fatalf("role %s should not access %s", role, method)
			}
		}
		if !controlRoleAllowed("operator", controlServicePrefix+method) {
			t.Fatalf("mTLS operator should access %s", method)
		}
	}
}
