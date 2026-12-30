package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/capability"
	csid "github.com/cyberstrike/cyberstrike/internal/id"
	"github.com/cyberstrike/cyberstrike/internal/module"
	"github.com/cyberstrike/cyberstrike/internal/store"
)

var modulePackageIDRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)

const modulePackageSelectCols = `package_id, name, version, unit_kind, entrypoint, abi_version,
 artifact_sha256, size_bytes, manifest_json, signature, signature_verified,
 capability_ids_json, os_json, arch_json, dependencies_json, extra_dll_imports_json,
 ai_allowed, status, vrf_id, created_by, created_at, updated_at`

func modulePackageToPB(p module.Package) *pb.ModulePackage {
	out := &pb.ModulePackage{
		PackageId: p.ID, Name: p.Name, Version: p.Version,
		UnitKind:          module.UnitKindEnum(p.UnitKind),
		Entrypoint:        p.Entrypoint,
		AbiVersion:        p.ABIVersion,
		ArtifactSha256:    p.ArtifactSHA256,
		SizeBytes:         uint64(maxInt64(p.SizeBytes, 0)),
		ManifestJson:      p.ManifestJSON,
		Signature:         append([]byte(nil), p.Signature...),
		SignatureVerified: p.SignatureVerified,
		CapabilityIds:     append([]string(nil), p.CapabilityIDs...),
		Os:                append([]string(nil), p.OS...),
		Arch:              append([]string(nil), p.Arch...),
		Dependencies:      append([]string(nil), p.Dependencies...),
		ExtraDllImports:   append([]string(nil), p.ExtraDLLImports...),
		AiAllowed:         p.AIAllowed,
		Status:            p.Status,
		VrfId:             p.VRFID,
		CreatedBy:         p.CreatedBy,
	}
	if p.CreatedAt > 0 {
		out.CreatedAt = timestamppb.New(time.UnixMilli(p.CreatedAt).UTC())
	}
	if p.UpdatedAt > 0 {
		out.UpdatedAt = timestamppb.New(time.UnixMilli(p.UpdatedAt).UTC())
	}
	return out
}

func maxInt64(v, floor int64) int64 {
	if v < floor {
		return floor
	}
	return v
}

func scanModulePackage(scan func(dest ...any) error) (module.Package, error) {
	var p module.Package
	var capsJSON, osJSON, archJSON, depsJSON, dllsJSON string
	var signatureVerified, aiAllowed int
	if err := scan(&p.ID, &p.Name, &p.Version, &p.UnitKind, &p.Entrypoint, &p.ABIVersion,
		&p.ArtifactSHA256, &p.SizeBytes, &p.ManifestJSON, &p.Signature, &signatureVerified,
		&capsJSON, &osJSON, &archJSON, &depsJSON, &dllsJSON,
		&aiAllowed, &p.Status, &p.VRFID, &p.CreatedBy, &p.CreatedAt, &p.UpdatedAt); err != nil {
		return module.Package{}, err
	}
	p.SignatureVerified = signatureVerified != 0
	p.AIAllowed = aiAllowed != 0
	for _, item := range []struct {
		name string
		raw  string
		dst  *[]string
	}{
		{"capability_ids_json", capsJSON, &p.CapabilityIDs},
		{"os_json", osJSON, &p.OS},
		{"arch_json", archJSON, &p.Arch},
		{"dependencies_json", depsJSON, &p.Dependencies},
		{"extra_dll_imports_json", dllsJSON, &p.ExtraDLLImports},
	} {
		if strings.TrimSpace(item.raw) == "" {
			continue
		}
		if err := json.Unmarshal([]byte(item.raw), item.dst); err != nil {
			return module.Package{}, fmt.Errorf("module package %s %s: %w", p.ID, item.name, err)
		}
	}
	return p, nil
}

func (c *ControlServer) loadModulePackage(ctx context.Context, packageID string) (*module.Package, error) {
	p, err := scanModulePackage(c.app.store.DB().QueryRowContext(ctx,
		`SELECT `+modulePackageSelectCols+` FROM module_packages WHERE package_id = ?`, packageID).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &p, nil
}

// modulePackageVisible mirrors arsenal project scoping: unrestricted accounts
// see global and project-scoped packages; restricted accounts only see
// packages explicitly scoped to one of their assigned projects.
func modulePackageVisible(p module.Package, allScope bool, allowed map[string]bool) bool {
	if allScope {
		return true
	}
	return p.VRFID != "" && allowed[p.VRFID]
}

func (c *ControlServer) ListModulePackages(ctx context.Context, req *pb.ListModulePackagesRequest) (*pb.ListModulePackagesResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	kindFilter := ""
	if raw := strings.TrimSpace(req.GetUnitKind()); raw != "" {
		k, _, err := module.ParseUnitKind(raw)
		if err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
		kindFilter = k
	}
	statusFilter := strings.ToUpper(strings.TrimSpace(req.GetStatus()))
	if statusFilter != "" && !module.ValidStatus(statusFilter) {
		return nil, status.Error(codes.InvalidArgument, "status must be ACTIVE or RETIRED")
	}
	vrfFilter := strings.TrimSpace(req.GetVrfId())
	if vrfFilter != "" {
		if err := validateProjectID(vrfFilter); err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
		if err := c.requireProjectAccess(ctx, vrfFilter); err != nil {
			return nil, err
		}
	}
	allScope, allowed := c.effectiveAccountPrincipal(ctx).projectScope()
	query := strings.ToLower(strings.TrimSpace(req.GetQuery()))

	rows, err := c.app.store.DB().QueryContext(ctx, `
SELECT `+modulePackageSelectCols+` FROM module_packages ORDER BY updated_at DESC, package_id ASC LIMIT 2000`)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	packages := make([]module.Package, 0)
	for rows.Next() {
		p, err := scanModulePackage(rows.Scan)
		if err != nil {
			rows.Close()
			return nil, status.Error(codes.Internal, err.Error())
		}
		packages = append(packages, p)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, status.Error(codes.Internal, err.Error())
	}
	rows.Close()

	resp := &pb.ListModulePackagesResponse{}
	for _, p := range packages {
		if !modulePackageVisible(p, allScope, allowed) {
			continue
		}
		if vrfFilter != "" && p.VRFID != "" && p.VRFID != vrfFilter {
			continue
		}
		if kindFilter != "" && p.UnitKind != kindFilter {
			continue
		}
		if statusFilter != "" && p.Status != statusFilter {
			continue
		}
		if query != "" {
			haystack := strings.ToLower(p.ID + " " + p.Name + " " + p.Version + " " + p.UnitKind + " " +
				p.ArtifactSHA256 + " " + strings.Join(p.CapabilityIDs, " ") + " " +
				strings.Join(p.Dependencies, " ") + " " + strings.Join(p.ExtraDLLImports, " "))
			if !strings.Contains(haystack, query) {
				continue
			}
		}
		resp.Packages = append(resp.Packages, modulePackageToPB(p))
	}
	return resp, nil
}

func (c *ControlServer) UpsertModulePackage(ctx context.Context, req *pb.UpsertModulePackageRequest) (*pb.UpsertModulePackageResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	in := req.GetModule()
	if in == nil {
		return nil, status.Error(codes.InvalidArgument, "module required")
	}
	actorID, kind, _ := actorFromContext(ctx, operator)
	actorKind := playbookActorKind(kind)

	packageID := strings.TrimSpace(in.GetPackageId())
	if packageID != "" && !modulePackageIDRE.MatchString(packageID) {
		return nil, status.Error(codes.InvalidArgument, "package_id must match [A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
	}
	name := strings.TrimSpace(in.GetName())
	if name == "" {
		return nil, status.Error(codes.InvalidArgument, "name is required")
	}
	if len(name) > 160 {
		return nil, status.Error(codes.InvalidArgument, "name must be <= 160 bytes")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return nil, status.Error(codes.InvalidArgument, "name contains control characters")
		}
	}
	artifact := req.GetArtifact()
	if len(artifact) == 0 {
		return nil, status.Error(codes.InvalidArgument, "artifact bytes required")
	}
	if len(artifact) > module.MaxArtifactBytes {
		return nil, status.Errorf(codes.InvalidArgument, "artifact exceeds %d bytes", module.MaxArtifactBytes)
	}
	manifestRaw := []byte(in.GetManifestJson())
	manifest, err := module.ParseManifest(manifestRaw)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if v := strings.TrimSpace(in.GetVersion()); v != "" && v != manifest.Version {
		return nil, status.Errorf(codes.InvalidArgument, "module.version %q does not match manifest version %q", v, manifest.Version)
	}
	if k := in.GetUnitKind(); k != pb.PluginUnitKind_PLUGIN_UNIT_KIND_UNSPECIFIED &&
		module.UnitKindString(k) != manifest.UnitKind {
		return nil, status.Errorf(codes.InvalidArgument, "module.unit_kind %q does not match manifest unit_kind %q", module.UnitKindString(k), manifest.UnitKind)
	}

	signature := req.GetSignature()
	if len(signature) == 0 {
		signature = in.GetSignature()
	}
	verified := false
	if len(c.app.capabilityPubKey) > 0 {
		if len(signature) == 0 {
			return nil, status.Error(codes.InvalidArgument, "module signature required (server capability public key configured)")
		}
		if !module.VerifyPackageSignature(c.app.capabilityPubKey, artifact, manifestRaw, signature) {
			return nil, status.Error(codes.PermissionDenied, "module signature verification failed")
		}
		verified = true
	} else if len(signature) > 0 {
		// No verification key is configured; persist the detached signature for
		// later offline verification but do not claim it was verified.
		verified = false
	}

	allScope, allowed := c.effectiveAccountPrincipal(ctx).projectScope()
	var existing *module.Package
	if packageID != "" {
		existing, err = c.loadModulePackage(ctx, packageID)
		if err != nil {
			return nil, err
		}
		if existing != nil && !modulePackageVisible(*existing, allScope, allowed) {
			return nil, status.Error(codes.PermissionDenied, "module package is outside this account's project scope")
		}
	}
	vrfID := strings.TrimSpace(in.GetVrfId())
	if vrfID != "" {
		if err := validateProjectID(vrfID); err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
		if err := c.requireProjectAccess(ctx, vrfID); err != nil {
			return nil, err
		}
		if err := c.app.requireActiveProject(ctx, vrfID); err != nil {
			return nil, err
		}
	} else if !allScope {
		return nil, status.Error(codes.PermissionDenied, "project-scoped accounts may only manage packages scoped to their projects")
	}

	canonicalCaps := make([]string, 0, len(manifest.CapabilityIDs))
	seenCaps := map[string]bool{}
	for _, capID := range manifest.CapabilityIDs {
		b, ok := capability.Lookup(capID)
		if !ok {
			return nil, status.Errorf(codes.InvalidArgument, "unknown capability_id %q", capID)
		}
		if !seenCaps[b.ID] {
			seenCaps[b.ID] = true
			canonicalCaps = append(canonicalCaps, b.ID)
		}
	}
	statusStr := strings.ToUpper(strings.TrimSpace(in.GetStatus()))
	if statusStr == "" {
		if existing != nil {
			statusStr = existing.Status
		} else {
			statusStr = module.StatusActive
		}
	}
	if !module.ValidStatus(statusStr) {
		return nil, status.Error(codes.InvalidArgument, "status must be ACTIVE or RETIRED")
	}

	if c.app.blobs == nil {
		return nil, status.Error(codes.FailedPrecondition, "blob store unavailable")
	}
	// Content-addressed artifact blob; the returned id is SHA-256 hex.
	artifactID, sizeBytes, err := c.app.blobs.Put(artifact)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "store module artifact: %v", err)
	}
	wantSHA := module.ArtifactSHA256(artifact)
	if artifactID != wantSHA {
		return nil, status.Error(codes.Internal, "artifact content address mismatch")
	}

	now := c.now().UTC()
	nowMs := now.UnixMilli()
	pkg := module.Package{
		ID: packageID, Name: name, Version: manifest.Version, UnitKind: manifest.UnitKind,
		Entrypoint: manifest.Entrypoint, ABIVersion: manifest.ABIVersion,
		ArtifactSHA256: artifactID, SizeBytes: sizeBytes,
		ManifestJSON: string(manifestRaw), Signature: append([]byte{}, signature...),
		SignatureVerified: verified, CapabilityIDs: canonicalCaps,
		OS: append([]string(nil), manifest.OS...), Arch: append([]string(nil), manifest.Arch...),
		Dependencies:    append([]string(nil), manifest.Dependencies...),
		ExtraDLLImports: append([]string(nil), manifest.ExtraDLLImports...),
		AIAllowed:       manifest.AIAllowed, Status: statusStr, VRFID: vrfID,
		CreatedBy: actorID, CreatedAt: nowMs, UpdatedAt: nowMs,
	}
	if existing != nil {
		pkg.CreatedBy = existing.CreatedBy
		pkg.CreatedAt = existing.CreatedAt
	}
	if pkg.ID == "" {
		pkg.ID = "mod_" + csid.New()
	}
	capsJSON, _ := json.Marshal(pkg.CapabilityIDs)
	osJSON, _ := json.Marshal(pkg.OS)
	archJSON, _ := json.Marshal(pkg.Arch)
	depsJSON, _ := json.Marshal(pkg.Dependencies)
	dllsJSON, _ := json.Marshal(pkg.ExtraDLLImports)
	aiInt := 0
	if pkg.AIAllowed {
		aiInt = 1
	}
	verifiedInt := 0
	if pkg.SignatureVerified {
		verifiedInt = 1
	}
	traceID := csid.New()
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO module_packages (package_id, name, version, unit_kind, entrypoint, abi_version,
  artifact_sha256, size_bytes, manifest_json, signature, signature_verified,
  capability_ids_json, os_json, arch_json, dependencies_json, extra_dll_imports_json,
  ai_allowed, status, vrf_id, created_by, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(package_id) DO UPDATE SET
  name = excluded.name, version = excluded.version, unit_kind = excluded.unit_kind,
  entrypoint = excluded.entrypoint, abi_version = excluded.abi_version,
  artifact_sha256 = excluded.artifact_sha256, size_bytes = excluded.size_bytes,
  manifest_json = excluded.manifest_json, signature = excluded.signature,
  signature_verified = excluded.signature_verified, capability_ids_json = excluded.capability_ids_json,
  os_json = excluded.os_json, arch_json = excluded.arch_json,
  dependencies_json = excluded.dependencies_json, extra_dll_imports_json = excluded.extra_dll_imports_json,
  ai_allowed = excluded.ai_allowed, status = excluded.status, vrf_id = excluded.vrf_id,
  updated_at = excluded.updated_at`,
			pkg.ID, pkg.Name, pkg.Version, pkg.UnitKind, pkg.Entrypoint, pkg.ABIVersion,
			pkg.ArtifactSHA256, pkg.SizeBytes, pkg.ManifestJSON, pkg.Signature, verifiedInt,
			string(capsJSON), string(osJSON), string(archJSON), string(depsJSON), string(dllsJSON),
			aiInt, pkg.Status, pkg.VRFID, pkg.CreatedBy, pkg.CreatedAt, pkg.UpdatedAt); err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "unique") {
				return fmt.Errorf("unique: %w", err)
			}
			return fmt.Errorf("module package upsert: %w", err)
		}
		detail, _ := json.Marshal(map[string]any{
			"package_id": pkg.ID, "name": pkg.Name, "version": pkg.Version, "unit_kind": pkg.UnitKind,
			"artifact_sha256": pkg.ArtifactSHA256, "size_bytes": pkg.SizeBytes,
			"signature_verified": pkg.SignatureVerified, "status": pkg.Status, "vrf_id": pkg.VRFID,
			"capability_ids": pkg.CapabilityIDs, "extra_dll_imports": pkg.ExtraDLLImports,
			"ai_allowed": pkg.AIAllowed,
		})
		if err := store.AppendAudit(ctx, tx, traceID, actorKind, actorID, "module.package.upsert", "module", pkg.ID, detail, nowMs); err != nil {
			return err
		}
		if _, err := store.AppendOutbox(ctx, tx, "module.package.upsert", "module", pkg.ID, traceID, detail, nowMs); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		if strings.HasPrefix(err.Error(), "unique:") {
			return nil, status.Errorf(codes.AlreadyExists, "module package %s@%s already exists in vrf %q", pkg.Name, pkg.Version, pkg.VRFID)
		}
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &pb.UpsertModulePackageResponse{Module: modulePackageToPB(pkg)}, nil
}

func (c *ControlServer) DeleteModulePackage(ctx context.Context, req *pb.DeleteModulePackageRequest) (*pb.DeleteModulePackageResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	actorID, kind, _ := actorFromContext(ctx, operator)
	actorKind := playbookActorKind(kind)
	packageID := strings.TrimSpace(req.GetPackageId())
	if packageID == "" {
		return nil, status.Error(codes.InvalidArgument, "package_id required")
	}
	existing, err := c.loadModulePackage(ctx, packageID)
	if err != nil {
		return nil, err
	}
	if existing == nil {
		return nil, status.Errorf(codes.NotFound, "module package %q not found", packageID)
	}
	allScope, allowed := c.effectiveAccountPrincipal(ctx).projectScope()
	if !modulePackageVisible(*existing, allScope, allowed) {
		return nil, status.Error(codes.PermissionDenied, "module package is outside this account's project scope")
	}
	nowMs := c.now().UTC().UnixMilli()
	traceID := csid.New()
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM module_packages WHERE package_id = ?`, packageID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return sql.ErrNoRows
		}
		detail, _ := json.Marshal(map[string]any{
			"package_id": packageID, "name": existing.Name, "version": existing.Version,
			"unit_kind": existing.UnitKind, "artifact_sha256": existing.ArtifactSHA256, "vrf_id": existing.VRFID,
		})
		if err := store.AppendAudit(ctx, tx, traceID, actorKind, actorID, "module.package.delete", "module", packageID, detail, nowMs); err != nil {
			return err
		}
		if _, err := store.AppendOutbox(ctx, tx, "module.package.deleted", "module", packageID, traceID, detail, nowMs); err != nil {
			return err
		}
		return nil
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, status.Errorf(codes.NotFound, "module package %q not found", packageID)
	}
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &pb.DeleteModulePackageResponse{}, nil
}
