package server

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/cyberstrike/cyberstrike/internal/pki"
)

const controlServicePrefix = "/cyberstrike.v1.ControlService/"

type controlPrincipal struct {
	Role       string
	CommonName string
	Serial     string
}

type controlPrincipalKey struct{}

func controlPrincipalFromContext(ctx context.Context) (controlPrincipal, bool) {
	p, ok := ctx.Value(controlPrincipalKey{}).(controlPrincipal)
	return p, ok
}

// controlRoleMethods is the minimum-privilege method matrix for non-operator
// control-plane roles. Operators have full access to ControlService. Every
// other role must be explicitly listed; unknown/management RPCs are denied.
var controlRoleMethods = map[string]map[string]bool{
	pki.RoleOperator: nil, // nil means all methods
	// RoleAI is intentionally minimal: raw data-plane and execution RPCs are
	// reserved for RoleMCP (the MCP adapter), which applies redaction and role
	// filtering before exposing anything to AI models.
	pki.RoleAI: {
		"GetServerInfo":  true,
		"Keepalive":      true,
		"SimulatePolicy": true,
	},
	// RoleMCP is used by agentd's MCP server to read redacted projections and
	// submit governed tasks. It still has no infrastructure or policy-write RPCs.
	pki.RoleMCP: {
		"GetServerInfo":    true,
		"ListListeners":    true,
		"ListSessions":     true,
		"CreateTask":       true,
		"GetTask":          true,
		"ListTasks":        true,
		"ListCapabilities": true,
		"ListEvents":       true,
		"WatchEvents":      true,
		"GetTrace":         true,
		"GetArtifact":      true,
		"ListPayloads":     true,
		"ListFootprints":   true,
		"Keepalive":        true,
		"SimulatePolicy":   true,
		"ListPolicyRules":  true,
		"ListEnvelopes":    true,
		"AcquireLease":     true,
		"RenewLease":       true,
		"ReleaseLease":     true,
		"ListLeases":       true,
		"CancelTask":       true,
		"GetWorldGraph":    true,
		// M10: the MCP adapter may list and propose governed playbook runs;
		// each step is still submitted through CreateTask as an AI_AGENT, so
		// policy/RoE/HITL/lease gates apply unchanged. Custom playbook
		// management (Upsert/Delete) stays operator-only.
		"ListPlaybooks": true,
		"RunPlaybook":   true,
	},
	pki.RoleBuilder: {
		"GetServerInfo": true,
		"ListListeners": true,
		"EnrollImplant": true,
		"GetEdgeBundle": true,
		"RecordPayload": true,
		"ListPayloads":  true,
		"Keepalive":     true,
	},
	pki.RoleAnalyzer: {
		"GetServerInfo":  true,
		"GetArtifact":    true,
		"ListEvents":     true,
		"WatchEvents":    true,
		"ApplyGraphDiff": true,
		"Keepalive":      true,
	},
}

func controlRoleAllowed(role, method string) bool {
	role = strings.ToLower(strings.TrimSpace(role))
	allowed, known := controlRoleMethods[role]
	if !known {
		return false
	}
	// Only the ControlService is registered on the mTLS listener.
	if !strings.HasPrefix(method, controlServicePrefix) {
		return false
	}
	short := strings.TrimPrefix(method, controlServicePrefix)
	if allowed == nil {
		return true
	}
	return allowed[short]
}

// controlMTLS validates short-lived role certificates on every RPC, not only
// at handshake time, and cancels active server streams when a serial is
// revoked.
type controlMTLS struct {
	app   *App
	mu    sync.Mutex
	next  atomic.Uint64
	calls map[string]map[uint64]context.CancelFunc
}

func newControlMTLS(app *App) *controlMTLS {
	return &controlMTLS{app: app, calls: make(map[string]map[uint64]context.CancelFunc)}
}

// VerifyPeer is the mTLS listener's VerifyConnection hook. It requires a
// control-domain client certificate whose serial is registered and not
// revoked in pki_certificates.
func (m *controlMTLS) VerifyPeer(certs []*x509.Certificate) error {
	if len(certs) == 0 {
		return errors.New("control mTLS: missing client certificate")
	}
	_, _, err := m.validateCertificate(certs[0])
	return err
}

func (m *controlMTLS) validateCertificate(leaf *x509.Certificate) (string, string, error) {
	role, ok := pki.RoleFromCertificate(leaf)
	if !ok || !isControlClientRole(role) {
		return "", "", errors.New("control mTLS: certificate has no permitted role")
	}
	serial := pki.SerialHex(leaf.SerialNumber)
	if serial == "" {
		return "", "", errors.New("control mTLS: certificate has no serial")
	}
	var domain, dbRole string
	var revokedAt, notAfter int64
	err := m.app.store.DB().QueryRow(`
SELECT domain, role, revoked_at, not_after FROM pki_certificates WHERE serial = ?`, serial).
		Scan(&domain, &dbRole, &revokedAt, &notAfter)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", errors.New("control mTLS: certificate serial is not registered")
	}
	if err != nil {
		return "", "", fmt.Errorf("control mTLS: certificate lookup failed: %w", err)
	}
	if domain != pki.DomainControl || dbRole != role {
		return "", "", errors.New("control mTLS: certificate domain or role mismatch")
	}
	if revokedAt > 0 {
		return "", "", errors.New("control mTLS: certificate revoked")
	}
	if time.Now().UTC().UnixMilli() >= notAfter {
		return "", "", errors.New("control mTLS: certificate expired")
	}
	return role, serial, nil
}

func isControlClientRole(role string) bool {
	switch role {
	case pki.RoleOperator, pki.RoleAI, pki.RoleMCP, pki.RoleBuilder, pki.RoleAnalyzer:
		return true
	default:
		return false
	}
}

func (m *controlMTLS) authorize(ctx context.Context, fullMethod string) (context.Context, error) {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "missing peer identity")
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(tlsInfo.State.PeerCertificates) == 0 {
		return nil, status.Error(codes.Unauthenticated, "mTLS client certificate required")
	}
	leaf := tlsInfo.State.PeerCertificates[0]
	role, serial, err := m.validateCertificate(leaf)
	if err != nil {
		return nil, status.Error(codes.PermissionDenied, err.Error())
	}
	if !controlRoleAllowed(role, fullMethod) {
		return nil, status.Errorf(codes.PermissionDenied, "role %q is not permitted to call %s", role, strings.TrimPrefix(fullMethod, controlServicePrefix))
	}
	principal := controlPrincipal{Role: role, CommonName: leaf.Subject.CommonName, Serial: serial}
	return context.WithValue(ctx, controlPrincipalKey{}, principal), nil
}

func (m *controlMTLS) unaryInterceptor(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	authCtx, err := m.authorize(ctx, info.FullMethod)
	if err != nil {
		return nil, err
	}
	return handler(authCtx, req)
}

type controlServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *controlServerStream) Context() context.Context { return s.ctx }

func (m *controlMTLS) streamInterceptor(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	authCtx, err := m.authorize(ss.Context(), info.FullMethod)
	if err != nil {
		return err
	}
	principal, _ := controlPrincipalFromContext(authCtx)
	ctx, cancel := context.WithCancel(authCtx)
	defer cancel()
	unregister := m.registerCall(principal.Serial, cancel)
	defer unregister()
	return handler(srv, &controlServerStream{ServerStream: ss, ctx: ctx})
}

func (m *controlMTLS) registerCall(serial string, cancel context.CancelFunc) func() {
	id := m.next.Add(1)
	m.mu.Lock()
	calls := m.calls[serial]
	if calls == nil {
		calls = make(map[uint64]context.CancelFunc)
		m.calls[serial] = calls
	}
	calls[id] = cancel
	m.mu.Unlock()
	return func() {
		m.mu.Lock()
		if calls := m.calls[serial]; calls != nil {
			delete(calls, id)
			if len(calls) == 0 {
				delete(m.calls, serial)
			}
		}
		m.mu.Unlock()
	}
}

// Revoke immediately cancels all active mTLS streams for a serial. Subsequent
// RPCs are rejected by authorize() because pki_certificates.revoked_at > 0.
func (m *controlMTLS) Revoke(serial string) {
	serial = strings.ToLower(strings.TrimSpace(serial))
	m.mu.Lock()
	calls := m.calls[serial]
	delete(m.calls, serial)
	cancels := make([]context.CancelFunc, 0, len(calls))
	for _, cancel := range calls {
		cancels = append(cancels, cancel)
	}
	m.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
}
