package server

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/capability"
	csid "github.com/cyberstrike/cyberstrike/internal/id"
	"github.com/cyberstrike/cyberstrike/internal/module"
	"github.com/cyberstrike/cyberstrike/internal/store"
)

const (
	moduleDispatchAuditAction  = "module.package.dispatch"
	moduleDispatchOutboxTopic  = "module.package.dispatched"
	moduleDispatchMaxArgsBytes = 1 << 20
	moduleDispatchMaxParams    = 256 << 10
	moduleDispatchMaxTimeoutMs = 600000
	moduleDispatchMaxSteps     = 1000000
	moduleDispatchKeyPrefix    = "module-dispatch:"
)

// DispatchModulePackage submits a verified module package to a session through
// CreateTask. Policy/RoE/HITL/lease/rate-lock gates and audit are unchanged;
// the artifact is loaded from the encrypted blob store only at dispatch time,
// re-verified, embedded into the governed capability params, and cleared from
// server memory immediately after the task row is persisted. Audit/outbox
// events and list responses never contain artifact bytes.
func (c *ControlServer) DispatchModulePackage(ctx context.Context, req *pb.DispatchModulePackageRequest) (*pb.DispatchModulePackageResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	packageID := strings.TrimSpace(req.GetPackageId())
	sessionID := strings.TrimSpace(req.GetSessionId())
	if packageID == "" {
		return nil, status.Error(codes.InvalidArgument, "package_id required")
	}
	if sessionID == "" {
		return nil, status.Error(codes.InvalidArgument, "session_id required")
	}
	pkg, err := c.loadModulePackage(ctx, packageID)
	if err != nil {
		return nil, err
	}
	if pkg == nil {
		return nil, status.Errorf(codes.NotFound, "module package %q not found", packageID)
	}
	allScope, allowed := c.effectiveAccountPrincipal(ctx).projectScope()
	if !modulePackageVisible(*pkg, allScope, allowed) {
		return nil, status.Error(codes.PermissionDenied, "module package is outside this account's project scope")
	}
	platform, err := c.loadSessionPlatform(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	if err := c.requireProjectAccess(ctx, platform.VRFID); err != nil {
		return nil, err
	}
	if pkg.VRFID != "" && pkg.VRFID != platform.VRFID {
		return nil, status.Errorf(codes.PermissionDenied,
			"module package is scoped to project %q, session belongs to %q", pkg.VRFID, platform.VRFID)
	}
	if platform.State == "CLOSED" || platform.State == "REVOKED" {
		return nil, status.Errorf(codes.FailedPrecondition, "session %q is %s", sessionID, platform.State)
	}
	if pkg.Status != module.StatusActive {
		return nil, status.Errorf(codes.FailedPrecondition, "module package %q is %s (must be ACTIVE)", pkg.ID, pkg.Status)
	}

	targetCapability, ok := module.RuntimeCapability(pkg.UnitKind)
	if !ok {
		return nil, status.Errorf(codes.FailedPrecondition, "module unit_kind %q has no in-memory runtime dispatch path", pkg.UnitKind)
	}
	capDesc, ok := capability.Lookup(targetCapability)
	if !ok {
		return nil, status.Errorf(codes.Internal, "module runtime capability %q is not registered", targetCapability)
	}

	manifestRaw := []byte(pkg.ManifestJSON)
	manifest, err := module.ParseManifest(manifestRaw)
	if err != nil {
		return nil, status.Errorf(codes.FailedPrecondition, "stored module manifest is invalid: %v", err)
	}
	if manifest.UnitKind != pkg.UnitKind || manifest.Version != pkg.Version ||
		manifest.Entrypoint != pkg.Entrypoint || manifest.AIAllowed != pkg.AIAllowed ||
		!equalStringSlices(manifest.OS, pkg.OS) || !equalStringSlices(manifest.Arch, pkg.Arch) ||
		!equalStringSlices(manifest.ExtraDLLImports, pkg.ExtraDLLImports) {
		return nil, status.Error(codes.FailedPrecondition, "stored module metadata does not match the signed manifest")
	}
	if len(manifest.CapabilityIDs) == 0 {
		return nil, status.Errorf(codes.FailedPrecondition, "module manifest capability_ids must declare %s", targetCapability)
	}
	declaredCaps := map[string]bool{}
	for _, rawCap := range manifest.CapabilityIDs {
		if b, ok := capability.Lookup(rawCap); ok {
			declaredCaps[b.ID] = true
		}
	}
	if !declaredCaps[targetCapability] {
		return nil, status.Errorf(codes.FailedPrecondition,
			"module manifest capability_ids does not include %s", targetCapability)
	}
	if len(manifest.OS) == 0 || len(manifest.Arch) == 0 {
		return nil, status.Error(codes.FailedPrecondition, "module manifest must declare os and arch before dispatch")
	}
	if platform.OSFamily == "" || platform.Arch == "" {
		return nil, status.Error(codes.FailedPrecondition, "session platform (os/arch) is unknown")
	}
	if !containsFold(manifest.OS, platform.OSFamily) || !containsFold(manifest.Arch, platform.Arch) {
		return nil, status.Errorf(codes.FailedPrecondition,
			"module package %s/%s does not match session platform %s/%s",
			strings.Join(manifest.OS, ","), strings.Join(manifest.Arch, ","), platform.OSFamily, platform.Arch)
	}
	if !containsFold(capDesc.OS, platform.OSFamily) || !containsFold(capDesc.Arch, platform.Arch) {
		return nil, status.Errorf(codes.FailedPrecondition,
			"capability %s does not support session platform %s/%s", targetCapability, platform.OSFamily, platform.Arch)
	}
	allowedDLLs := map[string]bool{}
	for _, dll := range capDesc.ExtraDLLImports {
		allowedDLLs[strings.ToLower(strings.TrimSpace(dll))] = true
	}
	for _, dll := range manifest.ExtraDLLImports {
		if !allowedDLLs[strings.ToLower(strings.TrimSpace(dll))] {
			return nil, status.Errorf(codes.FailedPrecondition,
				"module requires extra DLL import %q not declared by capability %s", dll, targetCapability)
		}
	}

	// Request shape validation before touching the stored artifact.
	args := req.GetArgs()
	if len(args) > moduleDispatchMaxArgsBytes {
		return nil, status.Errorf(codes.InvalidArgument, "args exceeds %d bytes", moduleDispatchMaxArgsBytes)
	}
	switch pkg.UnitKind {
	case module.KindCOFFBOF:
		if req.GetParamsJson() != "" || req.GetMaxSteps() != 0 {
			return nil, status.Error(codes.InvalidArgument, "params_json/max_steps are only valid for bytecode modules")
		}
		if req.GetTimeoutMs() > moduleDispatchMaxTimeoutMs {
			return nil, status.Errorf(codes.InvalidArgument, "timeout_ms must be in 1..%d", moduleDispatchMaxTimeoutMs)
		}
	case module.KindBOFPE:
		if req.GetTimeoutMs() != 0 || req.GetParamsJson() != "" || req.GetMaxSteps() != 0 {
			return nil, status.Error(codes.InvalidArgument, "timeout_ms/params_json/max_steps are not valid for bof_pe modules")
		}
	case module.KindBytecode:
		if len(args) > 0 || req.GetTimeoutMs() != 0 {
			return nil, status.Error(codes.InvalidArgument, "args/timeout_ms are not valid for bytecode modules")
		}
		if len(req.GetParamsJson()) > moduleDispatchMaxParams {
			return nil, status.Errorf(codes.InvalidArgument, "params_json exceeds %d bytes", moduleDispatchMaxParams)
		}
		if req.GetMaxSteps() > moduleDispatchMaxSteps {
			return nil, status.Errorf(codes.InvalidArgument, "max_steps must be in 1..%d", moduleDispatchMaxSteps)
		}
	}

	if c.app.blobs == nil {
		return nil, status.Error(codes.FailedPrecondition, "blob store unavailable")
	}
	artifact, err := c.app.blobs.Get(pkg.ArtifactSHA256)
	if err != nil {
		return nil, status.Error(codes.FailedPrecondition, "module artifact unavailable in repository")
	}
	defer clear(artifact)
	if len(artifact) == 0 || len(artifact) > module.MaxArtifactBytes {
		return nil, status.Error(codes.FailedPrecondition, "module artifact size is outside repository limits")
	}
	if module.ArtifactSHA256(artifact) != pkg.ArtifactSHA256 {
		return nil, status.Error(codes.FailedPrecondition, "module artifact integrity check failed")
	}
	if pkg.SizeBytes != 0 && pkg.SizeBytes != int64(len(artifact)) {
		return nil, status.Error(codes.FailedPrecondition, "module artifact size does not match repository metadata")
	}

	signatureVerified := false
	if len(c.app.capabilityPubKey) > 0 {
		if len(pkg.Signature) == 0 ||
			!module.VerifyPackageSignature(c.app.capabilityPubKey, artifact, manifestRaw, pkg.Signature) {
			return nil, status.Error(codes.PermissionDenied, "module signature verification failed at dispatch")
		}
		signatureVerified = true
	} else if len(pkg.Signature) > 0 {
		// Fail closed rather than dispatching a signed package whose signature
		// cannot be checked because the server verification key is absent.
		return nil, status.Error(codes.FailedPrecondition,
			"module carries a signature but server capability public key is not configured")
	}

	params := map[string]any{}
	encodedArtifact := base64.StdEncoding.EncodeToString(artifact)
	switch pkg.UnitKind {
	case module.KindCOFFBOF:
		params["coff_base64"] = encodedArtifact
		params["entry"] = manifest.Entrypoint
		if len(args) > 0 {
			params["args_base64"] = base64.StdEncoding.EncodeToString(args)
		}
		if req.GetTimeoutMs() > 0 {
			params["timeout_ms"] = req.GetTimeoutMs()
		}
	case module.KindBOFPE:
		params["pe_base64"] = encodedArtifact
		params["entry"] = manifest.Entrypoint
		if len(args) > 0 {
			params["args_base64"] = base64.StdEncoding.EncodeToString(args)
		}
	case module.KindBytecode:
		params["bytecode_base64"] = encodedArtifact
		if raw := strings.TrimSpace(req.GetParamsJson()); raw != "" {
			var obj map[string]any
			if err := json.Unmarshal([]byte(raw), &obj); err != nil || obj == nil {
				return nil, status.Error(codes.InvalidArgument, "params_json must be a JSON object")
			}
			params["params"] = obj
		}
		if req.GetMaxSteps() > 0 {
			params["max_steps"] = req.GetMaxSteps()
		}
	}
	paramsJSON, err := json.Marshal(params)
	if err != nil {
		return nil, status.Error(codes.Internal, "encode module task params")
	}
	defer clear(paramsJSON)
	if err := capability.ValidateParams(capDesc, paramsJSON); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "module dispatch params rejected for %s: %v", targetCapability, err)
	}

	idem := strings.TrimSpace(req.GetIdempotencyKey())
	if len(idem) > 256 {
		return nil, status.Error(codes.InvalidArgument, "idempotency_key exceeds 256 bytes")
	}
	if idem == "" {
		idem = csid.New()
	}
	idem = moduleDispatchKeyPrefix + pkg.ID + ":" + sessionID + ":" + idem
	traceID := strings.TrimSpace(req.GetTraceId())
	if traceID == "" {
		traceID = csid.New()
	}
	created, err := c.CreateTask(ctx, &pb.CreateTaskRequest{
		SessionId: sessionID, CapabilityId: targetCapability, ParamsJson: paramsJSON,
		IdempotencyKey: idem, TraceId: traceID, Force: req.GetForce(),
		EnvelopeId: req.GetEnvelopeId(), FencingToken: req.GetFencingToken(),
	})
	if err != nil {
		return nil, err
	}
	tk := created.GetTask()
	if tk.GetSessionId() != sessionID || tk.GetCapabilityId() != targetCapability {
		return nil, status.Error(codes.AlreadyExists, "idempotency key conflicts with an existing task")
	}
	// Never echo the module artifact back in the dispatch response.
	tk.Params = nil

	actorID, actorKind, _ := actorFromContext(ctx, operator)
	actorKindName := playbookActorKind(actorKind)
	detail, _ := json.Marshal(map[string]any{
		"package_id": pkg.ID, "name": pkg.Name, "version": pkg.Version,
		"unit_kind": pkg.UnitKind, "artifact_sha256": pkg.ArtifactSHA256,
		"size_bytes": pkg.SizeBytes, "session_id": sessionID,
		"task_id": tk.GetTaskId(), "capability_id": targetCapability,
		"entrypoint": manifest.Entrypoint, "args_len": len(args),
		"signature_verified": signatureVerified, "state": tk.GetState().String(),
		"vrf_id": platform.VRFID, "module_vrf_id": pkg.VRFID,
		"extra_dll_imports": manifest.ExtraDLLImports,
	})
	nowMs := c.now().UTC().UnixMilli()
	if err := c.app.store.Write(ctx, func(tx *sql.Tx) error {
		var existing int
		err := tx.QueryRowContext(ctx, `
SELECT 1 FROM audit_ledger WHERE action = ? AND target_type = 'task' AND target_id = ? LIMIT 1`,
			moduleDispatchAuditAction, tk.GetTaskId()).Scan(&existing)
		if err == nil {
			// Idempotent replay: the dispatch audit/outbox row already exists.
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("module dispatch audit lookup: %w", err)
		}
		if err := store.AppendAudit(ctx, tx, tk.GetTraceId(), actorKindName, actorID,
			moduleDispatchAuditAction, "task", tk.GetTaskId(), detail, nowMs); err != nil {
			return err
		}
		if _, err := store.AppendOutbox(ctx, tx, moduleDispatchOutboxTopic, "task",
			tk.GetTaskId(), tk.GetTraceId(), detail, nowMs); err != nil {
			return err
		}
		return nil
	}); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &pb.DispatchModulePackageResponse{Task: tk, Module: modulePackageToPB(*pkg)}, nil
}

type sessionPlatformInfo struct {
	VRFID        string
	State        string
	OSFamily     string
	Arch         string
	HostEntityID string
}

func (c *ControlServer) loadSessionPlatform(ctx context.Context, sessionID string) (sessionPlatformInfo, error) {
	var out sessionPlatformInfo
	var metaJSON string
	err := c.app.store.DB().QueryRowContext(ctx, `
SELECT vrf_id, COALESCE(state, ''), COALESCE(metadata_json, ''), COALESCE(host_entity_id, '')
FROM sessions WHERE session_id = ?`, sessionID).
		Scan(&out.VRFID, &out.State, &metaJSON, &out.HostEntityID)
	if errors.Is(err, sql.ErrNoRows) {
		return out, status.Errorf(codes.NotFound, "session %q not found", sessionID)
	}
	if err != nil {
		return out, status.Error(codes.Internal, err.Error())
	}
	var meta sessionMetadata
	if strings.TrimSpace(metaJSON) != "" {
		_ = json.Unmarshal([]byte(metaJSON), &meta)
	}
	out.OSFamily = strings.ToLower(strings.TrimSpace(meta.OSFamily))
	out.Arch = strings.ToLower(strings.TrimSpace(meta.Arch))
	if out.OSFamily == "" && out.HostEntityID != "" {
		out.OSFamily = lookupHostOSFamily(ctx, c.app.store.DB(), out.HostEntityID)
	}
	return out, nil
}

func lookupHostOSFamily(ctx context.Context, db *sql.DB, hostEntityID string) string {
	var props string
	if err := db.QueryRowContext(ctx, `SELECT props_json FROM canonical_nodes WHERE entity_id = ?`, hostEntityID).Scan(&props); err != nil {
		return ""
	}
	var decoded any
	if err := json.Unmarshal([]byte(props), &decoded); err != nil {
		return ""
	}
	return findStringFieldFold(decoded, "osfamily")
}

func findStringFieldFold(v any, wantNormalized string) string {
	switch node := v.(type) {
	case map[string]any:
		for k, val := range node {
			norm := strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(k))
			if norm == wantNormalized {
				if s, ok := val.(string); ok && strings.TrimSpace(s) != "" {
					return strings.ToLower(strings.TrimSpace(s))
				}
			}
		}
		for _, val := range node {
			if s := findStringFieldFold(val, wantNormalized); s != "" {
				return s
			}
		}
	case []any:
		for _, val := range node {
			if s := findStringFieldFold(val, wantNormalized); s != "" {
				return s
			}
		}
	}
	return ""
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func containsFold(list []string, target string) bool {
	target = strings.ToLower(strings.TrimSpace(target))
	for _, item := range list {
		if strings.ToLower(strings.TrimSpace(item)) == target {
			return true
		}
	}
	return false
}
