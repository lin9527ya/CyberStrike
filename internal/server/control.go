package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/capability"
	"github.com/cyberstrike/cyberstrike/internal/events"
	"github.com/cyberstrike/cyberstrike/internal/hbpolicy"
	"github.com/cyberstrike/cyberstrike/internal/id"
	"github.com/cyberstrike/cyberstrike/internal/store"
	"github.com/cyberstrike/cyberstrike/internal/task"
)

type ControlServer struct {
	pb.UnimplementedControlServiceServer
	app    *App
	tokens *tokenStore
	logger *slog.Logger
	now    func() time.Time
}

func NewControlServer(app *App) *ControlServer {
	return &ControlServer{app: app, tokens: app.tokens, logger: app.logger, now: func() time.Time { return time.Now().UTC() }}
}

func (c *ControlServer) auth(ctx context.Context) (string, error) {
	if principal, ok := controlPrincipalFromContext(ctx); ok {
		c.app.TouchActivity()
		if principal.CommonName != "" {
			return principal.CommonName, nil
		}
		return principal.Role, nil
	}
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return "", status.Error(codes.Unauthenticated, "missing metadata")
	}
	vals := md.Get("authorization")
	if len(vals) == 0 {
		return "", status.Error(codes.Unauthenticated, "missing authorization")
	}
	if c.app.tokenAuthDisabled {
		return "", status.Error(codes.Unauthenticated, "token auth disabled; use an mTLS role certificate")
	}
	token := strings.TrimSpace(strings.TrimPrefix(vals[0], "Bearer "))
	if token == "" {
		return "", status.Error(codes.Unauthenticated, "empty token")
	}
	operator, ok := c.tokens.Validate(token)
	if !ok {
		return "", status.Error(codes.Unauthenticated, "invalid or expired token")
	}
	c.app.TouchActivity()
	return operator, nil
}

func (c *ControlServer) Login(ctx context.Context, req *pb.LoginRequest) (*pb.LoginResponse, error) {
	if c.app.tokenAuthDisabled {
		return nil, status.Error(codes.FailedPrecondition, "legacy token login disabled; use an mTLS role certificate")
	}
	principal, ok := c.authenticateAccountToken(ctx, req.GetToken(), req.GetClientName())
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "invalid operator token")
	}
	token, expires := c.tokens.IssuePrincipal(principal, 24*time.Hour)
	c.app.TouchActivity()
	return &pb.LoginResponse{AccessToken: token, ExpiresAt: timestamppb.New(expires)}, nil
}

func (c *ControlServer) GetServerInfo(ctx context.Context, _ *pb.GetServerInfoRequest) (*pb.GetServerInfoResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	return &pb.GetServerInfoResponse{
		ServerId: c.app.serverID, ServerPublicKey: c.app.ServerPublicKey(),
		Version: Version, ServerTime: timestamppb.New(c.now()),
		EnvelopeEncrypted: c.app.EnvelopeEncrypted(), EdgeBackhaulAddr: c.app.EdgeBackhaulAddr(),
		AdminMtlsAddr:     c.app.AdminMTLSAddr(),
		ColdRootPublicKey: c.app.ColdRootPublicKey(), ServerKeyEpoch: c.app.ServerKeyEpoch(),
	}, nil
}

// normalizeListenerCIDRs validates the RoE scope of a listener. An empty
// scope is rejected (RoE default deny).
func normalizeListenerCIDRs(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, status.Error(codes.InvalidArgument, "at least one allowed CIDR is required (RoE default deny)")
	}
	cidrs := make([]string, 0, len(raw))
	for _, entry := range raw {
		cidr := strings.TrimSpace(entry)
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "invalid allowed CIDR %q", entry)
		}
		cidrs = append(cidrs, cidr)
	}
	return cidrs, nil
}

// listenerBindingAddr strips the transport prefix from a binding key.
func listenerBindingAddr(bindKey string) string {
	if _, addr, ok := strings.Cut(bindKey, ":"); ok {
		return addr
	}
	return bindKey
}

// listenerBindingShared reports whether another active listener binds the
// same local socket address with the same transport.
func (c *ControlServer) listenerBindingShared(ctx context.Context, bindKey, excludeListenerID string) (bool, error) {
	rows, err := c.app.store.DB().QueryContext(ctx, `SELECT listener_id, url FROM listeners WHERE status = 'ACTIVE'`)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var idStr, activeURL string
		if err := rows.Scan(&idStr, &activeURL); err != nil {
			return false, err
		}
		if idStr != excludeListenerID && listenerBindingKey(activeURL) == bindKey {
			return true, nil
		}
	}
	return false, rows.Err()
}

// releaseListenerURLIfUnused closes the dynamic socket bound for rawURL once
// no active listener binds the same local endpoint anymore. Comparing binding
// keys (rather than raw URL strings) keeps the socket alive when a listener is
// edited from http:// to ws://doh+http:// on the same host:port.
func (c *ControlServer) releaseListenerURLIfUnused(ctx context.Context, rawURL string) {
	if c.app.implantListeners == nil || strings.TrimSpace(rawURL) == "" {
		return
	}
	targetKey := listenerBindingKey(rawURL)
	if targetKey == "" {
		return
	}
	rows, err := c.app.store.DB().QueryContext(ctx, `SELECT url FROM listeners WHERE status = 'ACTIVE'`)
	if err != nil {
		c.logger.Warn("check listener url references failed", "url", rawURL, "err", err)
		return
	}
	refs := 0
	for rows.Next() {
		var activeURL string
		if scanErr := rows.Scan(&activeURL); scanErr == nil && listenerBindingKey(activeURL) == targetKey {
			refs++
			break
		}
	}
	rows.Close()
	if refs == 0 {
		c.app.implantListeners.ReleaseURL(rawURL)
	}
}

func (c *ControlServer) CreateListener(ctx context.Context, req *pb.CreateListenerRequest) (*pb.CreateListenerResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	name := strings.TrimSpace(req.GetName())
	if name == "" {
		return nil, status.Error(codes.InvalidArgument, "name required")
	}
	rawURL, kind, err := normalizeListenerURL(req.GetUrl())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	vrf := strings.TrimSpace(req.GetVrfId())
	if vrf == "" {
		return nil, status.Error(codes.InvalidArgument, "vrf_id required")
	}
	if err := c.app.requireActiveProject(ctx, vrf); err != nil {
		return nil, err
	}
	if err := c.requireProjectAccess(ctx, vrf); err != nil {
		return nil, err
	}
	cidrs, err := normalizeListenerCIDRs(req.GetAllowedCidrs())
	if err != nil {
		return nil, err
	}
	cidrsJSON, _ := json.Marshal(cidrs)
	gateKey := make([]byte, 32)
	if _, err := rand.Read(gateKey); err != nil {
		return nil, status.Error(codes.Internal, "generate edge gate key failed")
	}
	now := c.now()
	listenerID := id.New()
	traceID := id.New()
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
INSERT INTO listeners (listener_id, name, kind, url, vrf_id, allowed_cidrs_json, status, created_at, updated_at, edge_gate_key, oob_handoff)
VALUES (?, ?, ?, ?, ?, ?, 'ACTIVE', ?, ?, ?, ?)`,
			listenerID, name, kind, rawURL, vrf, string(cidrsJSON), now.UnixMilli(), now.UnixMilli(), gateKey, boolToInt(req.GetPreferOob()))
		if err != nil {
			return fmt.Errorf("listener insert: %w", err)
		}
		return store.AppendAudit(ctx, tx, traceID, "HUMAN", operator, "listener.create", "listener", listenerID, []byte(`{}`), now.UnixMilli())
	})
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	if c.app.implantListeners != nil {
		if bindErr := c.app.implantListeners.EnsureURL(rawURL); bindErr != nil {
			_ = c.app.store.Write(ctx, func(tx *sql.Tx) error {
				_, delErr := tx.ExecContext(ctx, `DELETE FROM listeners WHERE listener_id = ?`, listenerID)
				return delErr
			})
			return nil, status.Errorf(codes.FailedPrecondition, "listener address cannot be bound on Teamserver: %v", bindErr)
		}
	}
	return &pb.CreateListenerResponse{Listener: &pb.Listener{
		ListenerId: listenerID, Name: name, Kind: kind, Url: rawURL, VrfId: vrf,
		AllowedCidrs: cidrs, Status: "ACTIVE", CreatedAt: timestamppb.New(now),
		PreferOob: req.GetPreferOob(),
	}}, nil
}

// UpdateListener edits a listener in place. The VRF binding is immutable;
// name, URL and RoE scope are replaced. Changing the URL binds the new HTTP
// address before the database update and releases the old address afterwards
// when no other active listener still uses it.
func (c *ControlServer) UpdateListener(ctx context.Context, req *pb.UpdateListenerRequest) (*pb.UpdateListenerResponse, error) {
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
	name := strings.TrimSpace(req.GetName())
	if name == "" {
		return nil, status.Error(codes.InvalidArgument, "name required")
	}
	rawURL, kind, err := normalizeListenerURL(req.GetUrl())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	cidrs, err := normalizeListenerCIDRs(req.GetAllowedCidrs())
	if err != nil {
		return nil, err
	}
	cidrsJSON, _ := json.Marshal(cidrs)
	var oldName, oldKind, oldURL, vrf, st string
	var created int64
	err = c.app.store.DB().QueryRowContext(ctx, `
SELECT name, kind, url, vrf_id, status, created_at FROM listeners WHERE listener_id = ?`, listenerID).
		Scan(&oldName, &oldKind, &oldURL, &vrf, &st, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, status.Error(codes.NotFound, "listener not found")
	}
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	urlChanged := rawURL != oldURL
	replacedBinding := false
	if urlChanged && c.app.implantListeners != nil {
		oldBindKey, newBindKey := listenerBindingKey(oldURL), listenerBindingKey(rawURL)
		sameAddrNewTransport := oldBindKey != "" && newBindKey != "" && oldBindKey != newBindKey &&
			listenerBindingAddr(oldBindKey) == listenerBindingAddr(newBindKey)
		if sameAddrNewTransport {
			// HTTP-family and raw TCP bindings use the same host:port namespace
			// but different server types. Switching protocols on the same
			// address requires releasing the old socket first, which is only
			// safe when no other active listener shares it.
			shared, shareErr := c.listenerBindingShared(ctx, oldBindKey, listenerID)
			if shareErr != nil {
				return nil, status.Error(codes.Internal, shareErr.Error())
			}
			if shared {
				return nil, status.Errorf(codes.FailedPrecondition,
					"listener address %s is still bound by another active listener with a different protocol",
					listenerBindingAddr(newBindKey))
			}
			c.app.implantListeners.ReleaseURL(oldURL)
			if bindErr := c.app.implantListeners.EnsureURL(rawURL); bindErr != nil {
				_ = c.app.implantListeners.EnsureURL(oldURL)
				return nil, status.Errorf(codes.FailedPrecondition, "listener address cannot be bound on Teamserver: %v", bindErr)
			}
			replacedBinding = true
		} else if bindErr := c.app.implantListeners.EnsureURL(rawURL); bindErr != nil {
			return nil, status.Errorf(codes.FailedPrecondition, "listener address cannot be bound on Teamserver: %v", bindErr)
		}
	}
	now := c.now()
	traceID := id.New()
	detail, _ := json.Marshal(map[string]any{
		"name": name, "kind": kind, "url": rawURL, "allowed_cidrs": cidrs, "previous_url": oldURL,
		"previous_kind": oldKind, "prefer_oob": req.GetPreferOob(),
	})
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `
UPDATE listeners SET kind = ?, name = ?, url = ?, allowed_cidrs_json = ?, oob_handoff = ?, updated_at = ? WHERE listener_id = ?`,
			kind, name, rawURL, string(cidrsJSON), boolToInt(req.GetPreferOob()), now.UnixMilli(), listenerID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return sql.ErrNoRows
		}
		return store.AppendAudit(ctx, tx, traceID, "HUMAN", operator, "listener.update", "listener", listenerID, detail, now.UnixMilli())
	})
	if err != nil {
		if urlChanged && c.app.implantListeners != nil {
			c.releaseListenerURLIfUnused(ctx, rawURL)
			if replacedBinding {
				if restoreErr := c.app.implantListeners.EnsureURL(oldURL); restoreErr != nil {
					c.logger.Warn("restore previous listener binding failed", "url", oldURL, "err", restoreErr)
				}
			}
		}
		if errors.Is(err, sql.ErrNoRows) {
			return nil, status.Error(codes.NotFound, "listener not found")
		}
		return nil, status.Error(codes.Internal, err.Error())
	}
	if urlChanged && c.app.implantListeners != nil {
		c.releaseListenerURLIfUnused(ctx, oldURL)
	}
	return &pb.UpdateListenerResponse{Listener: &pb.Listener{
		ListenerId: listenerID, Name: name, Kind: kind, Url: rawURL, VrfId: vrf,
		AllowedCidrs: cidrs, Status: st, CreatedAt: timestamppb.New(time.UnixMilli(created).UTC()),
		PreferOob: req.GetPreferOob(),
	}}, nil
}

// DeleteListener removes a listener only when no non-closed session and no
// active implant still references it. Endpoint migration rows and shaping
// profiles owned by the listener are removed as well, and the dynamic HTTP
// port is released when it is no longer referenced by another active
// listener.
func (c *ControlServer) DeleteListener(ctx context.Context, req *pb.DeleteListenerRequest) (*pb.DeleteListenerResponse, error) {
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
	var name, rawURL string
	err = c.app.store.DB().QueryRowContext(ctx, `SELECT name, url FROM listeners WHERE listener_id = ?`, listenerID).
		Scan(&name, &rawURL)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, status.Error(codes.NotFound, "listener not found")
	}
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	var sessions, implants int
	if err := c.app.store.DB().QueryRowContext(ctx, `
SELECT COUNT(1) FROM sessions WHERE listener_id = ? AND state != 'CLOSED'`, listenerID).Scan(&sessions); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	if err := c.app.store.DB().QueryRowContext(ctx, `
SELECT COUNT(1) FROM implants WHERE listener_id = ? AND status = 'ACTIVE'`, listenerID).Scan(&implants); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	if sessions > 0 || implants > 0 {
		return nil, status.Errorf(codes.FailedPrecondition,
			"listener still has %d active session(s) and %d active implant(s); close sessions and revoke implants before deleting",
			sessions, implants)
	}
	now := c.now()
	traceID := id.New()
	detail, _ := json.Marshal(map[string]any{"name": name, "url": rawURL})
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM listener_endpoints WHERE listener_id = ?`, listenerID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM shaping_profiles WHERE listener_id = ?`, listenerID); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM listeners WHERE listener_id = ?`, listenerID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return sql.ErrNoRows
		}
		return store.AppendAudit(ctx, tx, traceID, "HUMAN", operator, "listener.delete", "listener", listenerID, detail, now.UnixMilli())
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, status.Error(codes.NotFound, "listener not found")
	}
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	if c.app.edgeHub != nil {
		if pushErr := c.app.edgeHub.PushProfiles(); pushErr != nil {
			c.logger.Warn("push shaping profiles to edges failed", "err", pushErr)
		}
	}
	c.releaseListenerURLIfUnused(ctx, rawURL)
	return &pb.DeleteListenerResponse{ListenerId: listenerID, Deleted: true}, nil
}

func boolToInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func (c *ControlServer) ListListeners(ctx context.Context, _ *pb.ListListenersRequest) (*pb.ListListenersResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	rows, err := c.app.store.DB().QueryContext(ctx, `
SELECT listener_id, name, kind, url, vrf_id, allowed_cidrs_json, status, created_at, oob_handoff
FROM listeners ORDER BY created_at`)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	defer rows.Close()
	resp := &pb.ListListenersResponse{}
	for rows.Next() {
		var idStr, name, kind, rawURL, vrf, allowedJSON, st string
		var created int64
		var preferOOB int
		if err := rows.Scan(&idStr, &name, &kind, &rawURL, &vrf, &allowedJSON, &st, &created, &preferOOB); err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		var allowed []string
		_ = json.Unmarshal([]byte(allowedJSON), &allowed)
		if derived := listenerKindFromURL(rawURL); derived != "" {
			kind = derived
		}
		resp.Listeners = append(resp.Listeners, &pb.Listener{
			ListenerId: idStr, Name: name, Kind: kind, Url: rawURL, VrfId: vrf,
			AllowedCidrs: allowed, Status: st, CreatedAt: timestamppb.New(time.UnixMilli(created).UTC()),
			PreferOob: preferOOB != 0,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	filtered := resp.Listeners[:0]
	for _, l := range resp.Listeners {
		if c.projectAllowed(ctx, l.GetVrfId()) {
			filtered = append(filtered, l)
		}
	}
	resp.Listeners = filtered
	return resp, nil
}

func (c *ControlServer) EnrollImplant(ctx context.Context, req *pb.EnrollImplantRequest) (*pb.EnrollImplantResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	implantUUID := strings.TrimSpace(req.GetImplantUuid())
	keyID := strings.TrimSpace(req.GetKeyId())
	listenerID := strings.TrimSpace(req.GetListenerId())
	if implantUUID == "" || keyID == "" || listenerID == "" {
		return nil, status.Error(codes.InvalidArgument, "implant_uuid, key_id and listener_id are required")
	}
	if len(req.GetStaticPublicKey()) != 32 {
		return nil, status.Error(codes.InvalidArgument, "static_public_key must be 32 bytes")
	}
	profile := req.GetProfileJson()
	if profile == "" {
		profile = "{}"
	}
	if !json.Valid([]byte(profile)) {
		return nil, status.Error(codes.InvalidArgument, "profile_json is not valid JSON")
	}
	var listenerStatus, listenerVRF string
	err := c.app.store.DB().QueryRowContext(ctx, `SELECT status, vrf_id FROM listeners WHERE listener_id = ?`, listenerID).Scan(&listenerStatus, &listenerVRF)
	if errors.Is(err, sql.ErrNoRows) || listenerStatus != "ACTIVE" {
		return nil, status.Error(codes.FailedPrecondition, "listener not found or not active")
	}
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	if err := c.app.requireActiveProject(ctx, listenerVRF); err != nil {
		return nil, err
	}
	if err := c.requireProjectAccess(ctx, listenerVRF); err != nil {
		return nil, err
	}
	var existing int
	if err := c.app.store.DB().QueryRowContext(ctx, `
SELECT COUNT(1) FROM implants WHERE implant_uuid = ? OR key_id = ?`, implantUUID, keyID).Scan(&existing); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	if existing > 0 {
		return nil, status.Error(codes.AlreadyExists, "implant_uuid or key_id already enrolled")
	}
	now := c.now()
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
INSERT INTO implants (implant_uuid, key_id, static_public_key, listener_id, name, profile_json, status, created_at)
VALUES (?, ?, ?, ?, ?, ?, 'ACTIVE', ?)`,
			implantUUID, keyID, req.GetStaticPublicKey(), listenerID, req.GetName(), profile, now.UnixMilli())
		return err
	})
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &pb.EnrollImplantResponse{Implant: &pb.ImplantIdentity{
		ImplantUuid: implantUUID, KeyId: keyID, StaticPublicKey: req.GetStaticPublicKey(),
		ListenerId: listenerID, Name: req.GetName(), Status: "ACTIVE", CreatedAt: timestamppb.New(now),
	}}, nil
}

func (c *ControlServer) GetImplant(ctx context.Context, req *pb.GetImplantRequest) (*pb.GetImplantResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	var imp pb.ImplantIdentity
	var created int64
	err := c.app.store.DB().QueryRowContext(ctx, `
SELECT implant_uuid, key_id, static_public_key, listener_id, name, status, created_at
FROM implants WHERE implant_uuid = ?`, req.GetImplantUuid()).
		Scan(&imp.ImplantUuid, &imp.KeyId, &imp.StaticPublicKey, &imp.ListenerId, &imp.Name, &imp.Status, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, status.Error(codes.NotFound, "implant not found")
	}
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	imp.CreatedAt = timestamppb.New(time.UnixMilli(created).UTC())
	return &pb.GetImplantResponse{Implant: &imp}, nil
}

type sessionMetadata struct {
	Hostname string   `json:"hostname"`
	Username string   `json:"username"`
	OSFamily string   `json:"os_family"`
	OSBuild  string   `json:"os_build"`
	Arch     string   `json:"arch"`
	IPs      []string `json:"ips"`
}

func (c *ControlServer) ListSessions(ctx context.Context, req *pb.ListSessionsRequest) (*pb.ListSessionsResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	query := `SELECT session_id, implant_uuid, listener_id, vrf_id, host_entity_id, state,
                     sleep_sec, jitter_pct, last_seen_at, created_at, metadata_json, parent_session_id,
                     hb_sleep_sec, hb_jitter_pct, hb_work_window, hb_generation, hb_long_tail_pct, key_epoch,
                     traffic_blob_kbps, traffic_tasks_per_min, traffic_generation
FROM sessions`
	if !req.GetIncludeClosed() {
		query += ` WHERE state != 'CLOSED'`
	}
	query += ` ORDER BY last_seen_at DESC`
	rows, err := c.app.store.DB().QueryContext(ctx, query)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	defer rows.Close()
	resp := &pb.ListSessionsResponse{}
	for rows.Next() {
		var s pb.SessionSummary
		var sleep, jitter, hbSleep, hbJitter, hbGen, hbTail uint32
		var trafficBlobKbps, trafficTasksPerMin, trafficGen uint32
		var lastSeen, created int64
		var metaJSON, hbWindow string
		if err := rows.Scan(&s.SessionId, &s.ImplantUuid, &s.ListenerId, &s.VrfId, &s.HostEntityId, &s.State,
			&sleep, &jitter, &lastSeen, &created, &metaJSON, &s.ParentSessionId,
			&hbSleep, &hbJitter, &hbWindow, &hbGen, &hbTail, &s.KeyEpoch,
			&trafficBlobKbps, &trafficTasksPerMin, &trafficGen); err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		var meta sessionMetadata
		_ = json.Unmarshal([]byte(metaJSON), &meta)
		override := hbpolicy.Override{Generation: hbGen, SleepSec: hbSleep, JitterPct: hbJitter, WorkWindow: hbWindow, LongTailPct: hbTail}
		s.SleepSec, s.JitterPct = override.Effective(sleep, jitter)
		s.HeartbeatPolicyGeneration = hbGen
		if override.Active() {
			s.HeartbeatPolicy = &pb.HeartbeatPolicy{SleepSec: hbSleep, JitterPct: hbJitter, WorkWindow: hbWindow, LongTailPct: hbTail}
		}
		s.TrafficPolicyGeneration = trafficGen
		if trafficBlobKbps > 0 || trafficTasksPerMin > 0 {
			s.TrafficPolicy = &pb.TrafficPolicy{BlobKbps: trafficBlobKbps, TasksPerMin: trafficTasksPerMin}
		}
		s.Hostname, s.Username, s.OsBuild, s.Arch, s.Ips = meta.Hostname, meta.Username, meta.OSBuild, meta.Arch, meta.IPs
		s.LastSeenAt = timestamppb.New(time.UnixMilli(lastSeen).UTC())
		s.CreatedAt = timestamppb.New(time.UnixMilli(created).UTC())
		resp.Sessions = append(resp.Sessions, &s)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	filtered := resp.Sessions[:0]
	for _, sess := range resp.Sessions {
		if c.projectAllowed(ctx, sess.GetVrfId()) {
			filtered = append(filtered, sess)
		}
	}
	resp.Sessions = filtered
	return resp, nil
}

func (c *ControlServer) CreateTask(ctx context.Context, req *pb.CreateTaskRequest) (*pb.CreateTaskResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	params := req.GetParamsJson()
	if len(params) == 0 {
		params = []byte("{}")
	}
	idem := strings.TrimSpace(req.GetIdempotencyKey())
	if idem == "" {
		idem = id.New()
	}
	traceID := strings.TrimSpace(req.GetTraceId())
	if traceID == "" {
		traceID = id.New()
	}
	if sessionID := strings.TrimSpace(req.GetSessionId()); sessionID != "" {
		var vrfID string
		if qerr := c.app.store.DB().QueryRowContext(ctx, `SELECT vrf_id FROM sessions WHERE session_id = ?`, sessionID).Scan(&vrfID); qerr == nil {
			if perr := c.app.requireActiveProject(ctx, vrfID); perr != nil {
				return nil, perr
			}
			if serr := c.requireProjectAccess(ctx, vrfID); serr != nil {
				return nil, serr
			}
		} else if !errors.Is(qerr, sql.ErrNoRows) {
			return nil, status.Error(codes.Internal, qerr.Error())
		}
	}
	actorID, actorKind, actorPriority := actorFromContext(ctx, operator)
	tk, err := c.app.tasks.Create(ctx, task.CreateInput{
		SessionID: req.GetSessionId(), CapabilityID: req.GetCapabilityId(),
		ParamsJSON: params, IdempotencyKey: idem, TraceID: traceID, ActorID: actorID,
		ActorKind: actorKind, ActorPriority: actorPriority, Force: req.GetForce(),
		EnvelopeID: req.GetEnvelopeId(), FencingToken: req.GetFencingToken(),
	})
	if err != nil {
		return nil, mapTaskError(err)
	}
	return &pb.CreateTaskResponse{Task: tk}, nil
}

func mapTaskError(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	switch {
	case errors.Is(err, task.ErrStaleFencingToken):
		return status.Error(codes.Aborted, msg)
	case errors.Is(err, task.ErrLeaseHeld), errors.Is(err, task.ErrTargetRateLockHeld):
		return status.Error(codes.FailedPrecondition, msg)
	case errors.Is(err, task.ErrTargetRateLockExceeded):
		return status.Error(codes.ResourceExhausted, msg)
	case strings.Contains(msg, "outside the listener RoE scope"),
		strings.Contains(msg, "no recorded IP"),
		strings.Contains(msg, "no allowed CIDRs"),
		strings.Contains(msg, "invalid allowed CIDR"),
		strings.Contains(msg, "invalid session IP"):
		return status.Error(codes.PermissionDenied, msg)
	case strings.Contains(msg, "not found"):
		return status.Error(codes.NotFound, msg)
	case strings.Contains(msg, "unknown capability"),
		strings.Contains(msg, "params for"),
		strings.Contains(msg, "idempotency_key"),
		strings.Contains(msg, "session_id required"),
		strings.Contains(msg, "force is only allowed"):
		return status.Error(codes.InvalidArgument, msg)
	case strings.Contains(msg, "not pending approval"):
		return status.Error(codes.FailedPrecondition, msg)
	default:
		return status.Error(codes.Internal, msg)
	}
}

func (c *ControlServer) GetTask(ctx context.Context, req *pb.GetTaskRequest) (*pb.GetTaskResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	if err := c.requireTaskAccess(ctx, req.GetTaskId()); err != nil {
		return nil, err
	}
	tk, err := c.app.tasks.GetTask(ctx, req.GetTaskId())
	if errors.Is(err, sql.ErrNoRows) {
		return nil, status.Error(codes.NotFound, "task not found")
	}
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &pb.GetTaskResponse{Task: tk}, nil
}

func (c *ControlServer) ListTasks(ctx context.Context, req *pb.ListTasksRequest) (*pb.ListTasksResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	if sid := strings.TrimSpace(req.GetSessionId()); sid != "" {
		if err := c.requireSessionAccess(ctx, sid); err != nil {
			return nil, err
		}
	}
	tasks, err := c.app.tasks.ListTasks(ctx, req.GetSessionId(), int(req.GetLimit()))
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	vrfs, err := c.sessionVRFMap(ctx)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	filtered := tasks[:0]
	for _, t := range tasks {
		if c.projectAllowed(ctx, vrfs[t.GetSessionId()]) {
			filtered = append(filtered, t)
		}
	}
	return &pb.ListTasksResponse{Tasks: filtered}, nil
}

func (c *ControlServer) ListCapabilities(ctx context.Context, _ *pb.ListCapabilitiesRequest) (*pb.ListCapabilitiesResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	resp := &pb.ListCapabilitiesResponse{}
	for _, b := range capability.List() {
		resp.Capabilities = append(resp.Capabilities, capabilityInfoFromBuiltin(b))
	}
	return resp, nil
}

func (c *ControlServer) ListEvents(ctx context.Context, req *pb.ListEventsRequest) (*pb.ListEventsResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	rows, err := c.app.store.ListOutbox(ctx, int64(req.GetSinceSeq()), int(req.GetLimit()))
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	filter := c.newProjectEventFilter(ctx)
	resp := &pb.ListEventsResponse{}
	for _, row := range rows {
		if !filter.allow(row.AggregateType, row.AggregateID) {
			continue
		}
		resp.Events = append(resp.Events, outboxRowToPB(row))
	}
	return resp, nil
}

func (c *ControlServer) WatchEvents(req *pb.WatchEventsRequest, stream grpc.ServerStreamingServer[pb.WatchEventsResponse]) error {
	ctx := stream.Context()
	if _, err := c.auth(ctx); err != nil {
		return err
	}
	ch, cancel := c.app.bus.Subscribe(256)
	defer cancel()
	eventFilter := c.newProjectEventFilter(ctx)
	lastSent := req.GetSinceSeq()
	backfill := func() error {
		for {
			rows, err := c.app.store.ListOutbox(ctx, int64(lastSent), 500)
			if err != nil {
				return status.Error(codes.Internal, err.Error())
			}
			if len(rows) == 0 {
				return nil
			}
			for _, row := range rows {
				if uint64(row.Seq) <= lastSent {
					continue
				}
				if eventFilter.allow(row.AggregateType, row.AggregateID) {
					if err := stream.Send(&pb.WatchEventsResponse{Event: outboxRowToPB(row)}); err != nil {
						return err
					}
				}
				lastSent = uint64(row.Seq)
			}
			if len(rows) < 500 {
				return nil
			}
		}
	}
	if err := backfill(); err != nil {
		return err
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case ev, ok := <-ch:
			if !ok {
				return nil
			}
			if uint64(ev.Seq) <= lastSent {
				continue
			}
			if uint64(ev.Seq) > lastSent+1 {
				if err := backfill(); err != nil {
					return err
				}
				if uint64(ev.Seq) <= lastSent {
					continue
				}
			}
			if eventFilter.allow(ev.AggregateType, ev.AggregateID) {
				if err := stream.Send(&pb.WatchEventsResponse{Event: eventToPB(ev)}); err != nil {
					return err
				}
			}
			lastSent = uint64(ev.Seq)
		}
	}
}

func (c *ControlServer) GetTrace(ctx context.Context, req *pb.GetTraceRequest) (*pb.GetTraceResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	traceID := req.GetTraceId()
	tasks, err := c.app.tasks.ListTasksByTrace(ctx, traceID)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	transitions, err := c.app.tasks.ListTransitionsByTrace(ctx, traceID)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	rows, err := c.app.store.ListOutboxByTrace(ctx, traceID, 500)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	resp := &pb.GetTraceResponse{TraceId: traceID, Tasks: tasks, Transitions: transitions}
	for _, row := range rows {
		resp.Events = append(resp.Events, outboxRowToPB(row))
	}
	return resp, nil
}

func (c *ControlServer) GetArtifact(ctx context.Context, req *pb.GetArtifactRequest) (*pb.GetArtifactResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	allProjects, _ := c.effectiveAccountPrincipal(ctx).projectScope()
	if !allProjects {
		vrf, found := c.artifactProject(ctx, req.GetArtifactId())
		if !found || !c.projectAllowed(ctx, vrf) {
			return nil, status.Error(codes.PermissionDenied, "artifact is outside this account's project scope")
		}
	}
	var mimeType, storagePath string
	var size int64
	err := c.app.store.DB().QueryRowContext(ctx, `
SELECT mime_type, size_bytes, storage_path FROM blobs WHERE artifact_id = ?`, req.GetArtifactId()).
		Scan(&mimeType, &size, &storagePath)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, status.Error(codes.NotFound, "artifact not found")
	}
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	data, err := c.app.blobs.Get(req.GetArtifactId())
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &pb.GetArtifactResponse{ArtifactId: req.GetArtifactId(), MimeType: mimeType, SizeBytes: uint64(size), Data: data}, nil
}

func outboxRowToPB(row store.OutboxRow) *pb.Event {
	return &pb.Event{
		Seq: uint64(row.Seq), EventId: row.EventID, Topic: row.Topic,
		AggregateType: row.AggregateType, AggregateId: row.AggregateID,
		TraceId: row.TraceID, OccurredAt: timestamppb.New(time.UnixMilli(row.CreatedAt).UTC()),
		PayloadJson: row.Payload,
	}
}

func eventToPB(ev events.Event) *pb.Event {
	return &pb.Event{
		Seq: uint64(ev.Seq), EventId: ev.EventID, Topic: ev.Topic,
		AggregateType: ev.AggregateType, AggregateId: ev.AggregateID,
		TraceId: ev.TraceID, OccurredAt: timestamppb.New(time.UnixMilli(ev.OccurredAt).UTC()),
		PayloadJson: ev.Payload,
	}
}

// Tunnel bridges one local operator stream (typically one SOCKS5 connection)
// to an implant-side TCP connection through the L3 pivot mux.
func (c *ControlServer) Tunnel(stream grpc.BidiStreamingServer[pb.TunnelRequest, pb.TunnelResponse]) error {
	ctx := stream.Context()
	operator, err := c.auth(ctx)
	if err != nil {
		return err
	}
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	open := first.GetOpen()
	if open == nil {
		return status.Error(codes.InvalidArgument, "first tunnel message must be open")
	}
	if err := c.requireSessionAccess(ctx, open.GetSessionId()); err != nil {
		return err
	}
	vrfID, err := c.sessionProject(ctx, open.GetSessionId())
	if err != nil {
		return status.Error(codes.Internal, err.Error())
	}
	kind := jobKindTunnelForward
	target := fmt.Sprintf("%s:%d", strings.TrimSpace(open.GetHost()), open.GetPort())
	summary := "forward -> " + target
	if open.GetReverse() {
		kind = jobKindTunnelReverse
		bindHost := strings.TrimSpace(open.GetBindHost())
		if bindHost == "" {
			bindHost = "127.0.0.1"
		}
		target = fmt.Sprintf("%s:%d", bindHost, open.GetBindPort())
		summary = "reverse <- " + target
	}
	runCtx, runCancel := context.WithCancel(ctx)
	defer runCancel()
	var cancelRequested atomic.Bool
	traceID := id.New()
	paramsJSON, _ := json.Marshal(map[string]any{
		"host": open.GetHost(), "port": open.GetPort(), "reverse": open.GetReverse(),
		"bind_host": open.GetBindHost(), "bind_port": open.GetBindPort(),
	})
	job, jobErr := c.app.registerJob(ctx, jobSpec{
		Kind: kind, SessionID: open.GetSessionId(), VRFID: vrfID, Operator: operator,
		Target: target, Summary: summary, TraceID: traceID, ParamsJSON: string(paramsJSON),
		Cancel: func(string) error {
			cancelRequested.Store(true)
			runCancel()
			return nil
		},
	})
	if jobErr != nil {
		if errors.Is(jobErr, errJobLimit) {
			return status.Error(codes.ResourceExhausted, jobErr.Error())
		}
		return status.Error(codes.Internal, jobErr.Error())
	}
	defer func() {
		state := jobStateCompleted
		if cancelRequested.Load() {
			state = jobStateCancelled
		}
		c.app.finishJob(job.jobID, state, "")
	}()
	if open.GetReverse() {
		return c.tunnelReverse(runCtx, stream, open, job.jobID)
	}
	ps, err := c.app.pivot.Open(runCtx, open.GetSessionId(), open.GetHost(), open.GetPort())
	if err != nil {
		return status.Error(codes.ResourceExhausted, err.Error())
	}
	defer ps.Close()
	c.logger.Debug("tunnel open", "session_id", open.GetSessionId(), "host", open.GetHost(), "port", open.GetPort(), "stream_id", ps.ID())

	waitCtx, cancel := context.WithTimeout(runCtx, 15*time.Second)
	openErr := ps.WaitOpen(waitCtx)
	cancel()
	if openErr != nil {
		_ = stream.Send(&pb.TunnelResponse{Body: &pb.TunnelResponse_Open{
			Open: &pb.TunnelOpenResult{Ok: false, Error: openErr.Error()},
		}})
		return nil
	}
	if err := stream.Send(&pb.TunnelResponse{Body: &pb.TunnelResponse_Open{
		Open: &pb.TunnelOpenResult{Ok: true},
	}}); err != nil {
		return err
	}

	recvCh := make(chan error, 1)
	go func() {
		for {
			req, err := stream.Recv()
			if err != nil {
				recvCh <- err
				return
			}
			switch body := req.Body.(type) {
			case *pb.TunnelRequest_Data:
				c.app.addJobBytes(job.jobID, uint64(len(body.Data.GetData())), 0)
				if err := ps.Send(body.Data.GetData()); err != nil {
					recvCh <- err
					return
				}
			case *pb.TunnelRequest_Close:
				c.logger.Debug("tunnel close request", "stream_id", ps.ID(), "is_reset", body.Close.GetIsReset())
				if body.Close.GetIsReset() {
					ps.Reset()
					recvCh <- nil
					return
				}
				if err := ps.CloseWrite(); err != nil {
					c.logger.Debug("tunnel closewrite error", "stream_id", ps.ID(), "err", err)
					recvCh <- err
					return
				}
			}
		}
	}()

	var recvDone <-chan error = recvCh
	for {
		select {
		case <-runCtx.Done():
			c.logger.Debug("tunnel ctx done", "stream_id", ps.ID())
			return nil
		case <-ps.Done():
			c.logger.Debug("tunnel ps done", "stream_id", ps.ID())
			return nil
		case err := <-recvDone:
			recvDone = nil
			c.logger.Debug("tunnel recv done", "stream_id", ps.ID(), "err", err)
			if err != nil && !errors.Is(err, io.EOF) {
				_ = stream.Send(&pb.TunnelResponse{Body: &pb.TunnelResponse_Error{
					Error: &pb.TunnelError{Code: "E_TUNNEL", Message: err.Error()},
				}})
				return nil
			}
		case ev := <-ps.Incoming():
			if ev.Closed {
				c.logger.Debug("tunnel incoming close", "stream_id", ps.ID(), "reset", ev.Reset)
				_ = stream.Send(&pb.TunnelResponse{Body: &pb.TunnelResponse_Close{
					Close: &pb.TunnelClose{IsReset: ev.Reset},
				}})
				return nil
			}
			if len(ev.Data) > 0 {
				if err := stream.Send(&pb.TunnelResponse{Body: &pb.TunnelResponse_Data{
					Data: &pb.TunnelData{Data: ev.Data},
				}}); err != nil {
					return err
				}
				c.app.addJobBytes(job.jobID, 0, uint64(len(ev.Data)))
				_ = ps.Consume(len(ev.Data))
			}
		}
	}
}

func (c *ControlServer) RecordPayload(ctx context.Context, req *pb.RecordPayloadRequest) (*pb.RecordPayloadResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.GetImplantUuid()) == "" || strings.TrimSpace(req.GetListenerId()) == "" {
		return nil, status.Error(codes.InvalidArgument, "implant_uuid and listener_id are required")
	}
	if raw, err := hex.DecodeString(req.GetSha256()); err != nil || len(raw) != 32 {
		return nil, status.Error(codes.InvalidArgument, "sha256 must be 64 hex characters")
	}
	spec := req.GetBuildSpecJson()
	if spec == "" {
		spec = "{}"
	}
	if !json.Valid([]byte(spec)) {
		return nil, status.Error(codes.InvalidArgument, "build_spec_json is not valid JSON")
	}
	var existing int
	if err := c.app.store.DB().QueryRowContext(ctx, `
SELECT COUNT(1) FROM implants WHERE implant_uuid = ? AND listener_id = ?`,
		req.GetImplantUuid(), req.GetListenerId()).Scan(&existing); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	if existing == 0 {
		return nil, status.Error(codes.FailedPrecondition, "implant is not enrolled on that listener")
	}
	origin := strings.TrimSpace(req.GetOrigin())
	if origin == "" {
		origin = "record"
	}
	if len(origin) > 64 {
		return nil, status.Error(codes.InvalidArgument, "origin must be <= 64 characters")
	}
	sizeBytes := req.GetSizeBytes()
	if sizeBytes < 0 {
		return nil, status.Error(codes.InvalidArgument, "size_bytes must be >= 0")
	}
	payloadID := id.New()
	now := c.now()
	var killDateMS int64
	if ts := req.GetKillDate(); ts != nil {
		killDateMS = ts.AsTime().UnixMilli()
	}
	var version uint32
	var parentID string
	err := c.app.store.Write(ctx, func(tx *sql.Tx) error {
		var prevVersion uint32
		prevErr := tx.QueryRowContext(ctx, `
SELECT payload_id, version FROM payloads
WHERE listener_id = ? AND name = ?
ORDER BY version DESC, created_at DESC, payload_id DESC LIMIT 1`,
			req.GetListenerId(), req.GetName()).Scan(&parentID, &prevVersion)
		switch {
		case errors.Is(prevErr, sql.ErrNoRows):
			parentID = ""
			version = 1
		case prevErr != nil:
			return prevErr
		default:
			version = prevVersion + 1
		}
		_, err := tx.ExecContext(ctx, `
INSERT INTO payloads (payload_id, implant_uuid, listener_id, name, sha256, build_spec_json, kill_date_at, created_at, version, parent_payload_id, origin, size_bytes)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, payloadID, req.GetImplantUuid(), req.GetListenerId(), req.GetName(),
			req.GetSha256(), spec, killDateMS, now.UnixMilli(), version, parentID, origin, sizeBytes)
		return err
	})
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	record := &pb.PayloadRecord{
		PayloadId: payloadID, ImplantUuid: req.GetImplantUuid(), ListenerId: req.GetListenerId(),
		Name: req.GetName(), Sha256: req.GetSha256(), BuildSpecJson: spec,
		KillDate: req.GetKillDate(), CreatedAt: timestamppb.New(now),
		Version: version, ParentPayloadId: parentID, Origin: origin, SizeBytes: sizeBytes,
	}
	return &pb.RecordPayloadResponse{Payload: record}, nil
}

func (c *ControlServer) ListPayloads(ctx context.Context, _ *pb.ListPayloadsRequest) (*pb.ListPayloadsResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	rows, err := c.app.store.DB().QueryContext(ctx, `
SELECT payload_id, implant_uuid, listener_id, name, sha256, build_spec_json, kill_date_at, created_at,
       version, parent_payload_id, origin, size_bytes
FROM payloads ORDER BY created_at DESC, payload_id DESC`)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	defer rows.Close()
	resp := &pb.ListPayloadsResponse{}
	for rows.Next() {
		var rec pb.PayloadRecord
		var killDate, created int64
		if err := rows.Scan(&rec.PayloadId, &rec.ImplantUuid, &rec.ListenerId, &rec.Name,
			&rec.Sha256, &rec.BuildSpecJson, &killDate, &created,
			&rec.Version, &rec.ParentPayloadId, &rec.Origin, &rec.SizeBytes); err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		if killDate > 0 {
			rec.KillDate = timestamppb.New(time.UnixMilli(killDate).UTC())
		}
		rec.CreatedAt = timestamppb.New(time.UnixMilli(created).UTC())
		resp.Payloads = append(resp.Payloads, &rec)
	}
	return resp, rows.Err()
}

func (c *ControlServer) ListFootprints(ctx context.Context, req *pb.ListFootprintsRequest) (*pb.ListFootprintsResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	// Cleanup is executed in reverse topological order (heuristic): sessions
	// created later (pivots/children) are cleaned before their parents, and
	// footprints within a session are removed LIFO.
	query := `SELECT f.footprint_id, f.session_id, f.host_entity_id, f.task_id, f.kind, f.target,
                     f.cleanup_capability_id, f.cleanup_params_json, f.status, f.created_at, f.cleaned_at
FROM footprints f LEFT JOIN sessions s ON s.session_id = f.session_id WHERE 1 = 1`
	args := []any{}
	if req.GetPendingOnly() {
		query += ` AND f.status = 'PENDING_CLEANUP'`
	}
	if req.GetSessionId() != "" {
		query += ` AND f.session_id = ?`
		args = append(args, req.GetSessionId())
	}
	query += ` ORDER BY COALESCE(s.created_at, 0) DESC, f.created_at DESC, f.footprint_id DESC`
	vrfs, err := c.sessionVRFMap(ctx)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	rows, err := c.app.store.DB().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	defer rows.Close()
	resp := &pb.ListFootprintsResponse{}
	for rows.Next() {
		var rec pb.FootprintRecord
		var created, cleaned int64
		if err := rows.Scan(&rec.FootprintId, &rec.SessionId, &rec.HostEntityId, &rec.TaskId,
			&rec.Kind, &rec.Target, &rec.CleanupCapabilityId, &rec.CleanupParamsJson,
			&rec.Status, &created, &cleaned); err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		if !c.projectAllowed(ctx, vrfs[rec.SessionId]) {
			continue
		}
		rec.CreatedAt = timestamppb.New(time.UnixMilli(created).UTC())
		if cleaned > 0 {
			rec.CleanedAt = timestamppb.New(time.UnixMilli(cleaned).UTC())
		}
		resp.Footprints = append(resp.Footprints, &rec)
	}
	return resp, rows.Err()
}

func (c *ControlServer) RevokeImplant(ctx context.Context, req *pb.RevokeImplantRequest) (*pb.RevokeImplantResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	implantUUID := strings.TrimSpace(req.GetImplantUuid())
	if implantUUID == "" {
		return nil, status.Error(codes.InvalidArgument, "implant_uuid required")
	}
	now := c.now()
	sessionIDs := make(map[string]bool)
	err := c.app.store.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE implants SET status = 'REVOKED', revoked_at = ? WHERE implant_uuid = ? AND status != 'REVOKED'`, now.UnixMilli(), implantUUID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return sql.ErrNoRows
		}
		rows, err := tx.QueryContext(ctx, `SELECT session_id FROM sessions WHERE implant_uuid = ? AND state != 'CLOSED'`, implantUUID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var sid string
			if err := rows.Scan(&sid); err != nil {
				return err
			}
			sessionIDs[sid] = true
		}
		if err := rows.Err(); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE sessions SET state = 'CLOSED' WHERE implant_uuid = ?`, implantUUID)
		return err
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, status.Error(codes.NotFound, "implant not found or already revoked")
	}
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	c.app.gateway.DropSessions(sessionIDs)
	var imp pb.ImplantIdentity
	var created int64
	err = c.app.store.DB().QueryRowContext(ctx, `
SELECT implant_uuid, key_id, static_public_key, listener_id, name, status, created_at
FROM implants WHERE implant_uuid = ?`, implantUUID).
		Scan(&imp.ImplantUuid, &imp.KeyId, &imp.StaticPublicKey, &imp.ListenerId, &imp.Name, &imp.Status, &created)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	imp.CreatedAt = timestamppb.New(time.UnixMilli(created).UTC())
	return &pb.RevokeImplantResponse{Implant: &imp}, nil
}

func (c *ControlServer) CloseSession(ctx context.Context, req *pb.CloseSessionRequest) (*pb.CloseSessionResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	if err := c.requireSessionAccess(ctx, req.GetSessionId()); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.GetSessionId()) == "" {
		return nil, status.Error(codes.InvalidArgument, "session_id required")
	}
	now := c.now()
	err := c.app.store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE sessions SET state = 'CLOSED', last_seen_at = ? WHERE session_id = ?`, now.UnixMilli(), req.GetSessionId())
		return err
	})
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	c.app.gateway.DropSessions(map[string]bool{req.GetSessionId(): true})
	return &pb.CloseSessionResponse{SessionId: req.GetSessionId(), State: "CLOSED"}, nil
}
