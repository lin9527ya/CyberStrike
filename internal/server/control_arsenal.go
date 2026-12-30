package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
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
	"github.com/cyberstrike/cyberstrike/internal/arsenal"
	"github.com/cyberstrike/cyberstrike/internal/capability"
	csid "github.com/cyberstrike/cyberstrike/internal/id"
	"github.com/cyberstrike/cyberstrike/internal/store"
)

var arsenalEntryIDRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)

const maxArsenalMatches = 5000

func arsenalToPB(e arsenal.Entry) *pb.ArsenalEntry {
	out := &pb.ArsenalEntry{
		EntryId: e.ID, Name: e.Name, Kind: e.Kind, Severity: e.Severity, Summary: e.Summary,
		VrfId: e.VRFID, MatchJson: e.MatchJSON,
		CapabilityIds: append([]string{}, e.CapabilityIDs...),
		Tags:          append([]string{}, e.Tags...),
		Status:        e.Status, CreatedBy: e.CreatedBy,
	}
	if e.CreatedAt > 0 {
		out.CreatedAt = timestamppb.New(time.UnixMilli(e.CreatedAt).UTC())
	}
	if e.UpdatedAt > 0 {
		out.UpdatedAt = timestamppb.New(time.UnixMilli(e.UpdatedAt).UTC())
	}
	return out
}

func scanArsenalEntry(scan func(dest ...any) error) (arsenal.Entry, error) {
	var e arsenal.Entry
	var capsJSON, tagsJSON string
	if err := scan(&e.ID, &e.Name, &e.Kind, &e.Severity, &e.Summary, &e.VRFID,
		&e.MatchJSON, &capsJSON, &tagsJSON, &e.Status, &e.CreatedBy, &e.CreatedAt, &e.UpdatedAt); err != nil {
		return arsenal.Entry{}, err
	}
	if strings.TrimSpace(capsJSON) != "" {
		if err := json.Unmarshal([]byte(capsJSON), &e.CapabilityIDs); err != nil {
			return arsenal.Entry{}, fmt.Errorf("arsenal entry %s capability_ids_json: %w", e.ID, err)
		}
	}
	if strings.TrimSpace(tagsJSON) != "" {
		if err := json.Unmarshal([]byte(tagsJSON), &e.Tags); err != nil {
			return arsenal.Entry{}, fmt.Errorf("arsenal entry %s tags_json: %w", e.ID, err)
		}
	}
	return e, nil
}

const arsenalSelectCols = `entry_id, name, kind, severity, summary, vrf_id, match_json, capability_ids_json, tags_json, status, created_by, created_at, updated_at`

func (c *ControlServer) loadArsenalEntry(ctx context.Context, entryID string) (*arsenal.Entry, error) {
	entry, err := scanArsenalEntry(c.app.store.DB().QueryRowContext(ctx,
		`SELECT `+arsenalSelectCols+` FROM arsenal_entries WHERE entry_id = ?`, entryID).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &entry, nil
}

// arsenalEntryVisible enforces project scoping: unrestricted/admin accounts
// see every entry (global and project-scoped); restricted accounts only see
// entries explicitly scoped to one of their assigned projects. Global private
// arsenal entries are therefore never exposed to project-scoped accounts.
func arsenalEntryVisible(entry arsenal.Entry, allScope bool, allowed map[string]bool) bool {
	if allScope {
		return true
	}
	return entry.VRFID != "" && allowed[entry.VRFID]
}

func (c *ControlServer) ListArsenalEntries(ctx context.Context, req *pb.ListArsenalEntriesRequest) (*pb.ListArsenalEntriesResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	kindFilter := strings.ToLower(strings.TrimSpace(req.GetKind()))
	if kindFilter != "" && kindFilter != arsenal.KindWeapon && kindFilter != arsenal.KindZeroday &&
		kindFilter != arsenal.KindRecipe && kindFilter != arsenal.KindFingerprint {
		return nil, status.Error(codes.InvalidArgument, "kind must be weapon, zeroday, recipe or fingerprint")
	}
	statusFilter := strings.ToUpper(strings.TrimSpace(req.GetStatus()))
	if statusFilter != "" && statusFilter != arsenal.StatusActive && statusFilter != arsenal.StatusRetired {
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
SELECT `+arsenalSelectCols+` FROM arsenal_entries
ORDER BY updated_at DESC, entry_id ASC LIMIT 2000`)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	entries := make([]arsenal.Entry, 0)
	for rows.Next() {
		e, err := scanArsenalEntry(rows.Scan)
		if err != nil {
			rows.Close()
			return nil, status.Error(codes.Internal, err.Error())
		}
		entries = append(entries, e)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, status.Error(codes.Internal, err.Error())
	}
	rows.Close()

	resp := &pb.ListArsenalEntriesResponse{}
	for _, e := range entries {
		if !arsenalEntryVisible(e, allScope, allowed) {
			continue
		}
		if vrfFilter != "" && e.VRFID != "" && e.VRFID != vrfFilter {
			continue
		}
		if kindFilter != "" && e.Kind != kindFilter {
			continue
		}
		if statusFilter != "" && e.Status != statusFilter {
			continue
		}
		if query != "" {
			haystack := strings.ToLower(e.ID + " " + e.Name + " " + e.Summary + " " +
				strings.Join(e.Tags, " ") + " " + strings.Join(e.CapabilityIDs, " "))
			if !strings.Contains(haystack, query) {
				continue
			}
		}
		resp.Entries = append(resp.Entries, arsenalToPB(e))
	}
	return resp, nil
}

func (c *ControlServer) UpsertArsenalEntry(ctx context.Context, req *pb.UpsertArsenalEntryRequest) (*pb.UpsertArsenalEntryResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	in := req.GetEntry()
	if in == nil {
		return nil, status.Error(codes.InvalidArgument, "entry required")
	}
	actorID, kind, _ := actorFromContext(ctx, operator)
	actorKind := playbookActorKind(kind)

	entryID := strings.TrimSpace(in.GetEntryId())
	if entryID != "" && !arsenalEntryIDRE.MatchString(entryID) {
		return nil, status.Error(codes.InvalidArgument, "entry_id must match [A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
	}
	allScope, allowed := c.effectiveAccountPrincipal(ctx).projectScope()

	var existing *arsenal.Entry
	if entryID != "" {
		existing, err = c.loadArsenalEntry(ctx, entryID)
		if err != nil {
			return nil, err
		}
		if existing != nil && !arsenalEntryVisible(*existing, allScope, allowed) {
			return nil, status.Error(codes.PermissionDenied, "arsenal entry is outside this account's project scope")
		}
	}

	entry := arsenal.Entry{
		ID: entryID, Name: in.GetName(), Kind: in.GetKind(), Severity: in.GetSeverity(),
		Summary: in.GetSummary(), VRFID: in.GetVrfId(), MatchJSON: in.GetMatchJson(),
		CapabilityIDs: append([]string(nil), in.GetCapabilityIds()...),
		Tags:          append([]string(nil), in.GetTags()...),
		Status:        in.GetStatus(),
	}
	if existing != nil {
		// Preserve metadata when the caller leaves optional fields blank.
		if strings.TrimSpace(entry.Status) == "" {
			entry.Status = existing.Status
		}
		if strings.TrimSpace(entry.Severity) == "" {
			entry.Severity = existing.Severity
		}
		if strings.TrimSpace(entry.Summary) == "" {
			entry.Summary = existing.Summary
		}
		entry.CreatedBy = existing.CreatedBy
		entry.CreatedAt = existing.CreatedAt
	}
	entry, err = arsenal.NormalizeEntry(entry)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if entry.ID == "" {
		entry.ID = "ars_" + csid.New()
	}
	if entry.VRFID != "" {
		if err := validateProjectID(entry.VRFID); err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
		if err := c.requireProjectAccess(ctx, entry.VRFID); err != nil {
			return nil, err
		}
		if err := c.app.requireActiveProject(ctx, entry.VRFID); err != nil {
			return nil, err
		}
	} else if !allScope {
		return nil, status.Error(codes.PermissionDenied, "project-scoped accounts may only manage entries scoped to their projects")
	}
	// Verify capability contracts exist in the capability registry.
	canonicalCaps := make([]string, 0, len(entry.CapabilityIDs))
	seenCaps := map[string]bool{}
	for _, capID := range entry.CapabilityIDs {
		b, ok := capability.Lookup(capID)
		if !ok {
			return nil, status.Errorf(codes.InvalidArgument, "unknown capability_id %q", capID)
		}
		if !seenCaps[b.ID] {
			seenCaps[b.ID] = true
			canonicalCaps = append(canonicalCaps, b.ID)
		}
	}
	entry.CapabilityIDs = canonicalCaps

	now := c.now().UTC()
	nowMs := now.UnixMilli()
	if entry.CreatedAt == 0 {
		entry.CreatedAt = nowMs
	}
	if existing == nil && strings.TrimSpace(entry.CreatedBy) == "" {
		entry.CreatedBy = actorID
	}
	entry.UpdatedAt = nowMs
	capsJSON, _ := json.Marshal(entry.CapabilityIDs)
	tagsJSON, _ := json.Marshal(entry.Tags)
	traceID := csid.New()
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO arsenal_entries (entry_id, name, kind, severity, summary, vrf_id, match_json,
  capability_ids_json, tags_json, status, created_by, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(entry_id) DO UPDATE SET
  name = excluded.name, kind = excluded.kind, severity = excluded.severity,
  summary = excluded.summary, vrf_id = excluded.vrf_id, match_json = excluded.match_json,
  capability_ids_json = excluded.capability_ids_json, tags_json = excluded.tags_json,
  status = excluded.status, updated_at = excluded.updated_at`,
			entry.ID, entry.Name, entry.Kind, entry.Severity, entry.Summary, entry.VRFID,
			entry.MatchJSON, string(capsJSON), string(tagsJSON), entry.Status, entry.CreatedBy,
			entry.CreatedAt, entry.UpdatedAt); err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "unique") {
				return fmt.Errorf("unique: %w", err)
			}
			return fmt.Errorf("arsenal upsert: %w", err)
		}
		detail, _ := json.Marshal(map[string]any{
			"entry_id": entry.ID, "name": entry.Name, "kind": entry.Kind, "severity": entry.Severity,
			"vrf_id": entry.VRFID, "status": entry.Status, "capability_ids": entry.CapabilityIDs,
		})
		if err := store.AppendAudit(ctx, tx, traceID, actorKind, actorID, "arsenal.upsert", "arsenal", entry.ID, detail, nowMs); err != nil {
			return err
		}
		if _, err := store.AppendOutbox(ctx, tx, "arsenal.upsert", "arsenal", entry.ID, traceID, detail, nowMs); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		if strings.HasPrefix(err.Error(), "unique:") {
			return nil, status.Errorf(codes.AlreadyExists, "arsenal entry name %q already exists in vrf %q", entry.Name, entry.VRFID)
		}
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &pb.UpsertArsenalEntryResponse{Entry: arsenalToPB(entry)}, nil
}

func (c *ControlServer) DeleteArsenalEntry(ctx context.Context, req *pb.DeleteArsenalEntryRequest) (*pb.DeleteArsenalEntryResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	actorID, kind, _ := actorFromContext(ctx, operator)
	actorKind := playbookActorKind(kind)
	entryID := strings.TrimSpace(req.GetEntryId())
	if entryID == "" {
		return nil, status.Error(codes.InvalidArgument, "entry_id required")
	}
	existing, err := c.loadArsenalEntry(ctx, entryID)
	if err != nil {
		return nil, err
	}
	if existing == nil {
		return nil, status.Errorf(codes.NotFound, "arsenal entry %q not found", entryID)
	}
	allScope, allowed := c.effectiveAccountPrincipal(ctx).projectScope()
	if !arsenalEntryVisible(*existing, allScope, allowed) {
		return nil, status.Error(codes.PermissionDenied, "arsenal entry is outside this account's project scope")
	}
	nowMs := c.now().UTC().UnixMilli()
	traceID := csid.New()
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM arsenal_entries WHERE entry_id = ?`, entryID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return sql.ErrNoRows
		}
		detail, _ := json.Marshal(map[string]any{"entry_id": entryID, "name": existing.Name, "kind": existing.Kind, "vrf_id": existing.VRFID})
		if err := store.AppendAudit(ctx, tx, traceID, actorKind, actorID, "arsenal.delete", "arsenal", entryID, detail, nowMs); err != nil {
			return err
		}
		if _, err := store.AppendOutbox(ctx, tx, "arsenal.deleted", "arsenal", entryID, traceID, detail, nowMs); err != nil {
			return err
		}
		return nil
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, status.Errorf(codes.NotFound, "arsenal entry %q not found", entryID)
	}
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &pb.DeleteArsenalEntryResponse{}, nil
}

type arsenalMatchTargets struct {
	singleVRF string
	allScope  bool
	allowed   map[string]bool
}

func (t arsenalMatchTargets) vrfAllowed(vrf string) bool {
	if t.singleVRF != "" {
		return vrf == t.singleVRF
	}
	if t.allScope {
		return true
	}
	return vrf != "" && t.allowed[vrf]
}

func truncateText(s string, max int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= max {
		return string(r)
	}
	return string(r[:max]) + "…"
}

func (c *ControlServer) MatchArsenal(ctx context.Context, req *pb.MatchArsenalRequest) (*pb.MatchArsenalResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	reqVRF := strings.TrimSpace(req.GetVrfId())
	if reqVRF != "" {
		if err := validateProjectID(reqVRF); err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
		if err := c.requireProjectAccess(ctx, reqVRF); err != nil {
			return nil, err
		}
	}
	allScope, allowed := c.effectiveAccountPrincipal(ctx).projectScope()
	targets := arsenalMatchTargets{singleVRF: reqVRF, allScope: allScope, allowed: allowed}

	entryID := strings.TrimSpace(req.GetEntryId())
	var entries []arsenal.Entry
	if entryID != "" {
		existing, err := c.loadArsenalEntry(ctx, entryID)
		if err != nil {
			return nil, err
		}
		if existing == nil {
			return nil, status.Errorf(codes.NotFound, "arsenal entry %q not found", entryID)
		}
		if !arsenalEntryVisible(*existing, allScope, allowed) {
			return nil, status.Error(codes.PermissionDenied, "arsenal entry is outside this account's project scope")
		}
		entries = append(entries, *existing)
	} else {
		rows, err := c.app.store.DB().QueryContext(ctx, `
SELECT `+arsenalSelectCols+` FROM arsenal_entries WHERE status = ? ORDER BY updated_at DESC, entry_id ASC`, arsenal.StatusActive)
		if err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		for rows.Next() {
			e, err := scanArsenalEntry(rows.Scan)
			if err != nil {
				rows.Close()
				return nil, status.Error(codes.Internal, err.Error())
			}
			entries = append(entries, e)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, status.Error(codes.Internal, err.Error())
		}
		rows.Close()
	}

	type compiledEntry struct {
		entry       arsenal.Entry
		spec        arsenal.MatchSpec
		needsHash   bool
		entityMatch bool
	}
	compiled := make([]compiledEntry, 0, len(entries))
	for _, e := range entries {
		if e.Status != arsenal.StatusActive || !arsenalEntryVisible(e, allScope, allowed) {
			continue
		}
		if e.VRFID != "" && reqVRF != "" && e.VRFID != reqVRF {
			continue
		}
		spec, err := arsenal.ParseMatchSpec(e.MatchJSON)
		if err != nil {
			continue // persisted rows are validated on upsert; skip corrupted rows
		}
		if !spec.HasEntityCriteria() && !spec.HasArtifactCriteria() {
			continue
		}
		compiled = append(compiled, compiledEntry{entry: e, spec: spec, needsHash: len(spec.ArtifactSHA256) > 0,
			entityMatch: spec.HasEntityCriteria()})
	}
	resp := &pb.MatchArsenalResponse{}
	if len(compiled) == 0 {
		return resp, nil
	}

	addMatch := func(ce compiledEntry, targetType, targetID, label, vrf, rule string) bool {
		if len(resp.Matches) >= maxArsenalMatches {
			return false
		}
		resp.Matches = append(resp.Matches, &pb.ArsenalMatch{
			EntryId: ce.entry.ID, Name: ce.entry.Name, Kind: ce.entry.Kind, Severity: ce.entry.Severity,
			TargetType: targetType, TargetId: targetID, TargetLabel: label, VrfId: vrf,
			MatchedRule: rule, CapabilityIds: append([]string{}, ce.entry.CapabilityIDs...),
		})
		return true
	}

	// Entities and anchors.
	needEntities := false
	for _, ce := range compiled {
		if ce.entityMatch {
			needEntities = true
			break
		}
	}
	if needEntities {
		anchorsByEntity := map[string][]arsenal.Anchor{}
		anchorRows, err := c.app.store.DB().QueryContext(ctx, `
SELECT entity_id, anchor_type, anchor_value FROM entity_anchors ORDER BY entity_id, anchor_type, anchor_value`)
		if err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		for anchorRows.Next() {
			var entityID string
			var a arsenal.Anchor
			if err := anchorRows.Scan(&entityID, &a.Type, &a.Value); err != nil {
				anchorRows.Close()
				return nil, status.Error(codes.Internal, err.Error())
			}
			anchorsByEntity[entityID] = append(anchorsByEntity[entityID], a)
		}
		if err := anchorRows.Err(); err != nil {
			anchorRows.Close()
			return nil, status.Error(codes.Internal, err.Error())
		}
		anchorRows.Close()

		nodeRows, err := c.app.store.DB().QueryContext(ctx, `
SELECT entity_id, entity_type, vrf_id, status, props_json FROM canonical_nodes ORDER BY entity_id`)
		if err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		for nodeRows.Next() {
			var n arsenal.EntityView
			var entityType int32
			if err := nodeRows.Scan(&n.ID, &entityType, &n.VRFID, &n.Status, &n.PropsJSON); err != nil {
				nodeRows.Close()
				return nil, status.Error(codes.Internal, err.Error())
			}
			n.Type = pb.EntityType(entityType).String()
			n.Anchors = anchorsByEntity[n.ID]
			if !targets.vrfAllowed(n.VRFID) {
				continue
			}
			label := n.Type
			anchorValue := ""
			for _, a := range n.Anchors {
				if strings.EqualFold(a.Type, "hostname") {
					anchorValue = a.Value
					break
				}
				if anchorValue == "" && strings.TrimSpace(a.Value) != "" {
					anchorValue = a.Value
				}
			}
			if anchorValue != "" {
				label = truncateText(anchorValue, 120) + " [" + n.Type + "]"
			}
			for _, ce := range compiled {
				if !ce.entityMatch {
					continue
				}
				if ce.entry.VRFID != "" && n.VRFID != ce.entry.VRFID {
					continue
				}
				if rule, ok := ce.spec.MatchEntity(n); ok {
					if !addMatch(ce, "entity", n.ID, label, n.VRFID, rule) {
						break
					}
				}
			}
			if len(resp.Matches) >= maxArsenalMatches {
				break
			}
		}
		if err := nodeRows.Err(); err != nil {
			nodeRows.Close()
			return nil, status.Error(codes.Internal, err.Error())
		}
		nodeRows.Close()
	}

	// Artifacts (blob store). SHA-256 is computed lazily only when an entry
	// actually fingerprints artifact hashes.
	needArtifacts := false
	anyHashSpec := false
	for _, ce := range compiled {
		if ce.spec.HasArtifactCriteria() {
			needArtifacts = true
		}
		if ce.needsHash {
			anyHashSpec = true
		}
	}
	if needArtifacts && len(resp.Matches) < maxArsenalMatches {
		type artifactRow struct {
			view arsenal.ArtifactView
		}
		rows, err := c.app.store.DB().QueryContext(ctx, `
SELECT b.artifact_id,
       COALESCE(NULLIF(b.vrf_id, ''), ts.vrf_id, s.vrf_id, ''),
       b.mime_type, b.summary, b.size_bytes
FROM blobs b
LEFT JOIN tasks t ON t.task_id = b.created_by_task_id
LEFT JOIN sessions ts ON ts.session_id = t.session_id
LEFT JOIN sessions s ON s.session_id = b.source_session_id
ORDER BY b.created_at DESC, b.artifact_id ASC`)
		if err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		artifacts := make([]arsenal.ArtifactView, 0)
		for rows.Next() {
			var a arsenal.ArtifactView
			if err := rows.Scan(&a.ID, &a.VRFID, &a.MimeType, &a.Summary, &a.SizeBytes); err != nil {
				rows.Close()
				return nil, status.Error(codes.Internal, err.Error())
			}
			if targets.vrfAllowed(a.VRFID) {
				artifacts = append(artifacts, a)
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, status.Error(codes.Internal, err.Error())
		}
		rows.Close()

		for i := range artifacts {
			a := &artifacts[i]
			applicable := false
			needHash := false
			for _, ce := range compiled {
				if !ce.spec.HasArtifactCriteria() {
					continue
				}
				if ce.entry.VRFID != "" && a.VRFID != ce.entry.VRFID {
					continue
				}
				applicable = true
				if ce.needsHash {
					needHash = true
				}
			}
			if !applicable {
				continue
			}
			if needHash && anyHashSpec && a.SHA256 == "" && c.app.blobs != nil {
				if data, err := c.app.blobs.Get(a.ID); err == nil {
					sum := sha256.Sum256(data)
					a.SHA256 = hex.EncodeToString(sum[:])
				}
			}
			label := a.MimeType + " " + a.ID
			if strings.TrimSpace(a.Summary) != "" {
				label = truncateText(a.Summary, 80) + " [" + a.MimeType + "]"
			}
			for _, ce := range compiled {
				if !ce.spec.HasArtifactCriteria() {
					continue
				}
				if ce.entry.VRFID != "" && a.VRFID != ce.entry.VRFID {
					continue
				}
				if rule, ok := ce.spec.MatchArtifact(*a); ok {
					if !addMatch(ce, "artifact", a.ID, label, a.VRFID, rule) {
						break
					}
				}
			}
			if len(resp.Matches) >= maxArsenalMatches {
				break
			}
		}
	}
	return resp, nil
}
