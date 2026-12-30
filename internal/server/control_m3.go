package server

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/envelope"
	"github.com/cyberstrike/cyberstrike/internal/id"
	"github.com/cyberstrike/cyberstrike/internal/pki"
	"github.com/cyberstrike/cyberstrike/internal/shaping"
	"github.com/cyberstrike/cyberstrike/internal/store"
)

type rowScanner interface {
	Scan(dest ...any) error
}

func edgeNodeFromScan(row rowScanner) (*pb.EdgeNode, error) {
	var n pb.EdgeNode
	var notAfter, created, revoked, lastSeen int64
	if err := row.Scan(&n.EdgeId, &n.Name, &n.Host, &n.Status, &n.CertSerial,
		&notAfter, &created, &revoked, &lastSeen, &n.TelemetryJson); err != nil {
		return nil, err
	}
	n.CertNotAfter = timestamppb.New(time.UnixMilli(notAfter).UTC())
	n.CreatedAt = timestamppb.New(time.UnixMilli(created).UTC())
	if revoked > 0 {
		n.RevokedAt = timestamppb.New(time.UnixMilli(revoked).UTC())
	}
	if lastSeen > 0 {
		n.LastSeenAt = timestamppb.New(time.UnixMilli(lastSeen).UTC())
	}
	return &n, nil
}

func (c *ControlServer) CreateEdgeNode(ctx context.Context, req *pb.CreateEdgeNodeRequest) (*pb.CreateEdgeNodeResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	name := strings.TrimSpace(req.GetName())
	if name == "" {
		return nil, status.Error(codes.InvalidArgument, "name required")
	}
	ttl := 24 * time.Hour
	if req.GetTtlSeconds() > 0 {
		ttl = time.Duration(req.GetTtlSeconds()) * time.Second
	}
	if ttl > 7*24*time.Hour {
		return nil, status.Error(codes.InvalidArgument, "edge certificate ttl must be <= 7 days")
	}
	edgeID := id.New()
	bundle, err := c.app.pkiMgr.IssueEdge(edgeID, strings.TrimSpace(req.GetHost()), ttl)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	now := c.now()
	traceID := id.New()
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO edge_nodes (edge_id, name, host, status, cert_serial, cert_not_after, created_at, revoked_at, last_seen_at, telemetry_json)
VALUES (?, ?, ?, 'ACTIVE', ?, ?, ?, 0, 0, '{}')`,
			edgeID, name, strings.TrimSpace(req.GetHost()), bundle.SerialHex, bundle.NotAfter.UnixMilli(), now.UnixMilli()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO pki_certificates (serial, domain, role, common_name, not_after, revoked_at, created_at)
VALUES (?, ?, ?, ?, ?, 0, ?)`,
			bundle.SerialHex, pki.DomainEdge, pki.RoleEdge, edgeID, bundle.NotAfter.UnixMilli(), now.UnixMilli()); err != nil {
			return err
		}
		return store.AppendAudit(ctx, tx, traceID, "HUMAN", operator, "edge.create", "edge", edgeID, []byte(`{}`), now.UnixMilli())
	})
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	node := &pb.EdgeNode{
		EdgeId: edgeID, Name: name, Host: strings.TrimSpace(req.GetHost()), Status: "ACTIVE",
		CertSerial: bundle.SerialHex, CertNotAfter: timestamppb.New(bundle.NotAfter.UTC()),
		CreatedAt: timestamppb.New(now),
	}
	// The edge uses the control-plane CA to verify the backhaul server
	// certificate. Its own client certificate is signed by the separate edge
	// CA, which is trusted only by the Teamserver backhaul TLS config.
	return &pb.CreateEdgeNodeResponse{
		Node: node, CertificatePem: bundle.CertPEM, PrivateKeyPem: bundle.KeyPEM,
		CaPem: c.app.pkiMgr.Control.CertPEM, BackhaulAddr: c.app.EdgeBackhaulAddr(),
	}, nil
}

var errEdgeNodeRevoked = errors.New("edge node revoked")

// UpdateEdgeNode edits operator-facing metadata (name, host) of an edge node.
// Revoked nodes are immutable; their certificate serial stays revoked.
func (c *ControlServer) UpdateEdgeNode(ctx context.Context, req *pb.UpdateEdgeNodeRequest) (*pb.UpdateEdgeNodeResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	edgeID := strings.TrimSpace(req.GetEdgeId())
	if edgeID == "" {
		return nil, status.Error(codes.InvalidArgument, "edge_id required")
	}
	name := strings.TrimSpace(req.GetName())
	if name == "" {
		return nil, status.Error(codes.InvalidArgument, "name required")
	}
	if len(name) > 200 {
		return nil, status.Error(codes.InvalidArgument, "name too long")
	}
	host := strings.TrimSpace(req.GetHost())
	if len(host) > 255 {
		return nil, status.Error(codes.InvalidArgument, "host too long")
	}
	now := c.now()
	traceID := id.New()
	detail, _ := json.Marshal(map[string]any{"name": name, "host": host})
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		var nodeStatus string
		err := tx.QueryRowContext(ctx, `SELECT status FROM edge_nodes WHERE edge_id = ?`, edgeID).Scan(&nodeStatus)
		if err != nil {
			return err
		}
		if nodeStatus == "REVOKED" {
			return errEdgeNodeRevoked
		}
		res, err := tx.ExecContext(ctx, `UPDATE edge_nodes SET name = ?, host = ? WHERE edge_id = ? AND status != 'REVOKED'`,
			name, host, edgeID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return sql.ErrNoRows
		}
		return store.AppendAudit(ctx, tx, traceID, "HUMAN", operator, "edge.update", "edge", edgeID, detail, now.UnixMilli())
	})
	if errors.Is(err, errEdgeNodeRevoked) {
		return nil, status.Error(codes.FailedPrecondition, "edge node is revoked and cannot be updated")
	}
	if errors.Is(err, sql.ErrNoRows) {
		return nil, status.Error(codes.NotFound, "edge node not found")
	}
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	node, err := edgeNodeFromScan(c.app.store.DB().QueryRowContext(ctx, `
SELECT edge_id, name, host, status, cert_serial, cert_not_after, created_at, revoked_at, last_seen_at, telemetry_json
FROM edge_nodes WHERE edge_id = ?`, edgeID))
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &pb.UpdateEdgeNodeResponse{Node: node}, nil
}

func (c *ControlServer) ListEdgeNodes(ctx context.Context, _ *pb.ListEdgeNodesRequest) (*pb.ListEdgeNodesResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	rows, err := c.app.store.DB().QueryContext(ctx, `
SELECT edge_id, name, host, status, cert_serial, cert_not_after, created_at, revoked_at, last_seen_at, telemetry_json
FROM edge_nodes ORDER BY created_at DESC`)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	defer rows.Close()
	resp := &pb.ListEdgeNodesResponse{}
	for rows.Next() {
		node, err := edgeNodeFromScan(rows)
		if err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		resp.Nodes = append(resp.Nodes, node)
	}
	if err := rows.Err(); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return resp, nil
}

func (c *ControlServer) RevokeEdgeNode(ctx context.Context, req *pb.RevokeEdgeNodeRequest) (*pb.RevokeEdgeNodeResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	edgeID := strings.TrimSpace(req.GetEdgeId())
	if edgeID == "" {
		return nil, status.Error(codes.InvalidArgument, "edge_id required")
	}
	now := c.now()
	traceID := id.New()
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		var serial string
		err := tx.QueryRowContext(ctx, `SELECT cert_serial FROM edge_nodes WHERE edge_id = ?`, edgeID).Scan(&serial)
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `UPDATE edge_nodes SET status = 'REVOKED', revoked_at = ? WHERE edge_id = ? AND status != 'REVOKED'`,
			now.UnixMilli(), edgeID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return sql.ErrNoRows
		}
		if _, err := tx.ExecContext(ctx, `UPDATE pki_certificates SET revoked_at = ? WHERE serial = ?`, now.UnixMilli(), serial); err != nil {
			return err
		}
		return store.AppendAudit(ctx, tx, traceID, "HUMAN", operator, "edge.revoke", "edge", edgeID, []byte(`{}`), now.UnixMilli())
	})
	if errors.Is(err, sql.ErrNoRows) {
		var exists int
		_ = c.app.store.DB().QueryRowContext(ctx, `SELECT COUNT(1) FROM edge_nodes WHERE edge_id = ?`, edgeID).Scan(&exists)
		if exists > 0 {
			return nil, status.Error(codes.FailedPrecondition, "edge node already revoked")
		}
		return nil, status.Error(codes.NotFound, "edge node not found")
	}
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	c.app.edgeHub.Revoke(edgeID)
	node, err := edgeNodeFromScan(c.app.store.DB().QueryRowContext(ctx, `
SELECT edge_id, name, host, status, cert_serial, cert_not_after, created_at, revoked_at, last_seen_at, telemetry_json
FROM edge_nodes WHERE edge_id = ?`, edgeID))
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &pb.RevokeEdgeNodeResponse{Node: node}, nil
}

func (c *ControlServer) listenerGateKey(ctx context.Context, listenerID string) ([]byte, error) {
	var key []byte
	err := c.app.store.DB().QueryRowContext(ctx, `SELECT edge_gate_key FROM listeners WHERE listener_id = ?`, listenerID).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, sql.ErrNoRows
	}
	if err != nil {
		return nil, err
	}
	if len(key) == 0 {
		return nil, errors.New("listener has no edge gate key")
	}
	return key, nil
}

func (c *ControlServer) PublishShapingProfile(ctx context.Context, req *pb.PublishShapingProfileRequest) (*pb.PublishShapingProfileResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	listenerID := strings.TrimSpace(req.GetListenerId())
	profileID := strings.TrimSpace(req.GetProfileId())
	if listenerID == "" || profileID == "" {
		return nil, status.Error(codes.InvalidArgument, "listener_id and profile_id required")
	}
	if req.GetVersion() == 0 {
		return nil, status.Error(codes.InvalidArgument, "version must be > 0")
	}
	if _, err := c.listenerGateKey(ctx, listenerID); errors.Is(err, sql.ErrNoRows) {
		return nil, status.Error(codes.NotFound, "listener not found")
	} else if err != nil {
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	spec, err := shaping.Parse([]byte(req.GetSpecJson()))
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	normalized, err := json.Marshal(spec)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	now := c.now()
	active := 0
	if req.GetActive() {
		active = 1
	}
	traceID := id.New()
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO shaping_profiles (profile_id, version, listener_id, spec_json, active, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(profile_id, version) DO UPDATE SET
  listener_id = excluded.listener_id, spec_json = excluded.spec_json,
  active = excluded.active, updated_at = excluded.updated_at`,
			profileID, req.GetVersion(), listenerID, string(normalized), active, now.UnixMilli(), now.UnixMilli()); err != nil {
			return err
		}
		return store.AppendAudit(ctx, tx, traceID, "HUMAN", operator, "profile.publish", "profile",
			fmt.Sprintf("%s@%d", profileID, req.GetVersion()), []byte(`{}`), now.UnixMilli())
	})
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	if c.app.edgeHub != nil {
		if pushErr := c.app.edgeHub.PushProfiles(); pushErr != nil {
			c.logger.Warn("push shaping profiles to edges failed", "err", pushErr)
		}
	}
	gateKey, _ := c.listenerGateKey(ctx, listenerID)
	return &pb.PublishShapingProfileResponse{Profile: &pb.EdgeProfile{
		ProfileId: profileID, ListenerId: listenerID, Version: req.GetVersion(),
		SpecJson: string(normalized), GateKey: gateKey, UpdatedAt: timestamppb.New(now),
		Active: req.GetActive(),
	}}, nil
}

func (c *ControlServer) ListShapingProfiles(ctx context.Context, req *pb.ListShapingProfilesRequest) (*pb.ListShapingProfilesResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	query := `
SELECT p.profile_id, p.listener_id, p.version, p.spec_json, l.edge_gate_key, p.updated_at, p.active
FROM shaping_profiles p JOIN listeners l ON l.listener_id = p.listener_id`
	args := []any{}
	if req.GetListenerId() != "" {
		query += ` WHERE p.listener_id = ?`
		args = append(args, req.GetListenerId())
	}
	query += ` ORDER BY p.listener_id, p.profile_id, p.version DESC`
	rows, err := c.app.store.DB().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	defer rows.Close()
	resp := &pb.ListShapingProfilesResponse{}
	for rows.Next() {
		var p pb.EdgeProfile
		var gateKey []byte
		var updated int64
		var active int
		if err := rows.Scan(&p.ProfileId, &p.ListenerId, &p.Version, &p.SpecJson, &gateKey, &updated, &active); err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		p.GateKey = append([]byte(nil), gateKey...)
		p.UpdatedAt = timestamppb.New(time.UnixMilli(updated).UTC())
		p.Active = active != 0
		resp.Profiles = append(resp.Profiles, &p)
	}
	if err := rows.Err(); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return resp, nil
}

// DeleteShapingProfile removes one profile version. When listener_id is set
// it must match the stored owner. Active edge profile bundles are pushed
// again so edges drop the deleted profile immediately.
func (c *ControlServer) DeleteShapingProfile(ctx context.Context, req *pb.DeleteShapingProfileRequest) (*pb.DeleteShapingProfileResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	profileID := strings.TrimSpace(req.GetProfileId())
	if profileID == "" || req.GetVersion() == 0 {
		return nil, status.Error(codes.InvalidArgument, "profile_id and version are required")
	}
	var listenerID string
	err = c.app.store.DB().QueryRowContext(ctx, `
SELECT listener_id FROM shaping_profiles WHERE profile_id = ? AND version = ?`,
		profileID, req.GetVersion()).Scan(&listenerID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, status.Error(codes.NotFound, "shaping profile not found")
	}
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	if want := strings.TrimSpace(req.GetListenerId()); want != "" && want != listenerID {
		return nil, status.Error(codes.NotFound, "shaping profile not found for listener")
	}
	rows, err := c.app.store.DB().QueryContext(ctx, `
SELECT rollout_id, profile_id, candidate_version, baseline_json FROM shaping_rollouts
WHERE listener_id = ? AND status = 'IN_PROGRESS'`, listenerID)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	var blockingRollout string
	for rows.Next() {
		var rolloutID, candidateID, baselineJSON string
		var candidateVersion uint32
		if scanErr := rows.Scan(&rolloutID, &candidateID, &candidateVersion, &baselineJSON); scanErr != nil {
			rows.Close()
			return nil, status.Error(codes.Internal, scanErr.Error())
		}
		if candidateID == profileID && candidateVersion == req.GetVersion() {
			blockingRollout = rolloutID
			break
		}
		var baseline []rolloutBaselineRef
		if json.Unmarshal([]byte(baselineJSON), &baseline) == nil {
			for _, ref := range baseline {
				if ref.ProfileID == profileID && ref.Version == req.GetVersion() {
					blockingRollout = rolloutID
					break
				}
			}
		}
		if blockingRollout != "" {
			break
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	if blockingRollout != "" {
		return nil, status.Errorf(codes.FailedPrecondition, "profile is referenced by in-progress rollout %s; roll back or commit it first", blockingRollout)
	}
	now := c.now()
	traceID := id.New()
	detail, _ := json.Marshal(map[string]any{"listener_id": listenerID, "profile_id": profileID, "version": req.GetVersion()})
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `
DELETE FROM shaping_profiles WHERE profile_id = ? AND version = ? AND listener_id = ?`,
			profileID, req.GetVersion(), listenerID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return sql.ErrNoRows
		}
		return store.AppendAudit(ctx, tx, traceID, "HUMAN", operator, "profile.delete", "profile",
			fmt.Sprintf("%s@%d", profileID, req.GetVersion()), detail, now.UnixMilli())
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, status.Error(codes.NotFound, "shaping profile not found")
	}
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	if c.app.edgeHub != nil {
		if pushErr := c.app.edgeHub.PushProfiles(); pushErr != nil {
			c.logger.Warn("push shaping profiles to edges failed", "err", pushErr)
		}
	}
	return &pb.DeleteShapingProfileResponse{
		ListenerId: listenerID, ProfileId: profileID, Version: req.GetVersion(), Deleted: true,
	}, nil
}

func (c *ControlServer) GetEdgeBundle(ctx context.Context, req *pb.GetEdgeBundleRequest) (*pb.GetEdgeBundleResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	listenerID := strings.TrimSpace(req.GetListenerId())
	if listenerID == "" {
		return nil, status.Error(codes.InvalidArgument, "listener_id required")
	}
	gateKey, err := c.listenerGateKey(ctx, listenerID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, status.Error(codes.NotFound, "listener not found")
	}
	if err != nil {
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	rows, err := c.app.store.DB().QueryContext(ctx, `
SELECT profile_id, listener_id, version, spec_json, updated_at
FROM shaping_profiles WHERE listener_id = ? AND active = 1
ORDER BY profile_id, version DESC`, listenerID)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	defer rows.Close()
	resp := &pb.GetEdgeBundleResponse{ListenerGateKey: append([]byte(nil), gateKey...)}
	for rows.Next() {
		var p pb.EdgeProfile
		var updated int64
		if err := rows.Scan(&p.ProfileId, &p.ListenerId, &p.Version, &p.SpecJson, &updated); err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		p.UpdatedAt = timestamppb.New(time.UnixMilli(updated).UTC())
		p.GateKey = append([]byte(nil), gateKey...)
		resp.Profiles = append(resp.Profiles, &p)
	}
	if err := rows.Err(); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return resp, nil
}

func (c *ControlServer) SetListenerEndpoints(ctx context.Context, req *pb.SetListenerEndpointsRequest) (*pb.SetListenerEndpointsResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	if err := c.requireListenerAccess(ctx, req.GetListenerId()); err != nil {
		return nil, err
	}
	listenerID := strings.TrimSpace(req.GetListenerId())
	if listenerID == "" {
		return nil, status.Error(codes.InvalidArgument, "listener_id required")
	}
	seen := map[string]bool{}
	type row struct {
		uri, transport string
		priority       uint32
		notBefore      int64
		expires        int64
	}
	var rows []row
	for _, ep := range req.GetEndpoints() {
		raw := strings.TrimSpace(ep.GetUri())
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "ws" && u.Scheme != "wss") {
			return nil, status.Errorf(codes.InvalidArgument, "invalid endpoint uri %q", raw)
		}
		if seen[raw] {
			return nil, status.Errorf(codes.InvalidArgument, "duplicate endpoint uri %q", raw)
		}
		seen[raw] = true
		transport := strings.TrimSpace(ep.GetTransport())
		if transport == "" {
			transport = "edge"
		}
		if len(transport) > 32 {
			return nil, status.Error(codes.InvalidArgument, "transport too long")
		}
		r := row{uri: raw, transport: transport, priority: ep.GetPriority()}
		if ts := ep.GetNotBefore(); ts != nil {
			r.notBefore = ts.AsTime().UnixMilli()
		}
		if ts := ep.GetExpiresAt(); ts != nil {
			r.expires = ts.AsTime().UnixMilli()
		}
		rows = append(rows, r)
	}
	now := c.now()
	traceID := id.New()
	var generation uint32
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE listeners SET endpoint_generation = endpoint_generation + 1, updated_at = ? WHERE listener_id = ?`,
			now.UnixMilli(), listenerID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return sql.ErrNoRows
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM listener_endpoints WHERE listener_id = ?`, listenerID); err != nil {
			return err
		}
		for _, r := range rows {
			if _, err := tx.ExecContext(ctx, `
INSERT INTO listener_endpoints (listener_id, uri, transport, priority, not_before_at, expires_at)
VALUES (?, ?, ?, ?, ?, ?)`, listenerID, r.uri, r.transport, r.priority, r.notBefore, r.expires); err != nil {
				return err
			}
		}
		if err := tx.QueryRowContext(ctx, `SELECT endpoint_generation FROM listeners WHERE listener_id = ?`, listenerID).Scan(&generation); err != nil {
			return err
		}
		detail, _ := json.Marshal(map[string]any{"generation": generation, "count": len(rows)})
		return store.AppendAudit(ctx, tx, traceID, "HUMAN", operator, "listener.endpoints", "listener", listenerID, detail, now.UnixMilli())
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, status.Error(codes.NotFound, "listener not found")
	}
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	out := make([]*pb.EndpointCandidate, 0, len(rows))
	for _, r := range rows {
		ep := &pb.EndpointCandidate{Uri: r.uri, Transport: r.transport, Priority: r.priority}
		if r.notBefore > 0 {
			ep.NotBefore = timestamppb.New(time.UnixMilli(r.notBefore).UTC())
		}
		if r.expires > 0 {
			ep.ExpiresAt = timestamppb.New(time.UnixMilli(r.expires).UTC())
		}
		out = append(out, ep)
	}
	return &pb.SetListenerEndpointsResponse{Endpoints: out, Generation: generation}, nil
}

func (c *ControlServer) IssueRoleCertificate(ctx context.Context, req *pb.IssueRoleCertificateRequest) (*pb.IssueRoleCertificateResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	role := strings.TrimSpace(req.GetRole())
	ttl := 8 * time.Hour
	if req.GetTtlSeconds() > 0 {
		ttl = time.Duration(req.GetTtlSeconds()) * time.Second
	}
	bundle, err := c.app.pkiMgr.IssueRoleCertificate(role, strings.TrimSpace(req.GetCommonName()), ttl)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	now := c.now()
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
INSERT INTO pki_certificates (serial, domain, role, common_name, not_after, revoked_at, created_at)
VALUES (?, ?, ?, ?, ?, 0, ?)`,
			bundle.SerialHex, pki.DomainControl, role, bundle.CommonName, bundle.NotAfter.UnixMilli(), now.UnixMilli())
		return err
	})
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &pb.IssueRoleCertificateResponse{
		Serial: bundle.SerialHex, CertificatePem: bundle.CertPEM, PrivateKeyPem: bundle.KeyPEM,
		CaPem: bundle.CAPEM, ExpiresAt: timestamppb.New(bundle.NotAfter.UTC()),
	}, nil
}

func (c *ControlServer) RevokeCertificate(ctx context.Context, req *pb.RevokeCertificateRequest) (*pb.RevokeCertificateResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	serial := strings.ToLower(strings.TrimSpace(req.GetSerial()))
	if serial == "" {
		return nil, status.Error(codes.InvalidArgument, "serial required")
	}
	now := c.now()
	var edgeID string
	err := c.app.store.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE pki_certificates SET revoked_at = ? WHERE serial = ? AND revoked_at = 0`, now.UnixMilli(), serial)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			var exists int
			_ = tx.QueryRowContext(ctx, `SELECT COUNT(1) FROM pki_certificates WHERE serial = ?`, serial).Scan(&exists)
			if exists == 0 {
				return sql.ErrNoRows
			}
			return nil
		}
		_ = tx.QueryRowContext(ctx, `SELECT edge_id FROM edge_nodes WHERE cert_serial = ?`, serial).Scan(&edgeID)
		if edgeID != "" {
			if _, err := tx.ExecContext(ctx, `UPDATE edge_nodes SET status = 'REVOKED', revoked_at = ? WHERE edge_id = ? AND status != 'REVOKED'`,
				now.UnixMilli(), edgeID); err != nil {
				return err
			}
		}
		return nil
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, status.Error(codes.NotFound, "certificate not found")
	}
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	if edgeID != "" {
		c.app.edgeHub.Revoke(edgeID)
	}
	if c.app.controlMTLS != nil {
		c.app.controlMTLS.Revoke(serial)
	}
	return &pb.RevokeCertificateResponse{Serial: serial, Revoked: true}, nil
}

func (c *ControlServer) ListCertificates(ctx context.Context, req *pb.ListCertificatesRequest) (*pb.ListCertificatesResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	query := `SELECT serial, domain, role, common_name, not_after, revoked_at, created_at FROM pki_certificates`
	args := []any{}
	if strings.TrimSpace(req.GetDomain()) != "" {
		query += ` WHERE domain = ?`
		args = append(args, strings.TrimSpace(req.GetDomain()))
	}
	query += ` ORDER BY created_at DESC`
	rows, err := c.app.store.DB().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	defer rows.Close()
	resp := &pb.ListCertificatesResponse{}
	for rows.Next() {
		var rec pb.CertificateRecord
		var notAfter, revoked, created int64
		if err := rows.Scan(&rec.Serial, &rec.Domain, &rec.Role, &rec.CommonName, &notAfter, &revoked, &created); err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		rec.ExpiresAt = timestamppb.New(time.UnixMilli(notAfter).UTC())
		rec.CreatedAt = timestamppb.New(time.UnixMilli(created).UTC())
		if revoked > 0 {
			rec.RevokedAt = timestamppb.New(time.UnixMilli(revoked).UTC())
		}
		resp.Certificates = append(resp.Certificates, &rec)
	}
	if err := rows.Err(); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return resp, nil
}

func (c *ControlServer) ShredEnvelope(ctx context.Context, req *pb.ShredEnvelopeRequest) (*pb.ShredEnvelopeResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	if !req.GetConfirm() {
		return nil, status.Error(codes.InvalidArgument, "confirm=true is required for envelope shredding")
	}
	if req.GetConfirmationPhrase() != envelope.ShredConfirmationPhrase {
		return nil, status.Errorf(codes.InvalidArgument, "confirmation_phrase must equal %q", envelope.ShredConfirmationPhrase)
	}
	if len(c.app.shredPubKey) == 0 {
		return nil, status.Error(codes.FailedPrecondition, "hardware shred verification key not configured (start teamserver with --shred-pubkey)")
	}
	if !ed25519.Verify(c.app.shredPubKey, envelope.ShredSignMessage(req.GetConfirmationPhrase()), req.GetHardwareAssertion()) {
		return nil, status.Error(codes.PermissionDenied, "invalid hardware key assertion for irreversible shredding")
	}
	now := c.now()
	traceID := id.New()
	if err := c.app.store.Write(ctx, func(tx *sql.Tx) error {
		detail, _ := json.Marshal(map[string]any{
			"phrase_ok": true, "hardware_assertion_verified": true, "envelope_path": c.app.envelopePath,
		})
		return store.AppendAudit(ctx, tx, traceID, "HUMAN", operator, "key.shred", "envelope", "key_envelope.sealed", detail, now.UnixMilli())
	}); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	if err := c.app.StartShred(); err != nil {
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	return &pb.ShredEnvelopeResponse{Accepted: true}, nil
}

func (c *ControlServer) Keepalive(ctx context.Context, _ *pb.KeepaliveRequest) (*pb.KeepaliveResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	c.app.TouchActivity()
	return &pb.KeepaliveResponse{ServerTime: timestamppb.New(c.now())}, nil
}
