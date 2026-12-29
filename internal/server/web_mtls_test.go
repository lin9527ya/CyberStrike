package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/events"
	"github.com/cyberstrike/cyberstrike/internal/oob"
	"github.com/cyberstrike/cyberstrike/internal/pivot"
	"github.com/cyberstrike/cyberstrike/internal/pki"
	"github.com/cyberstrike/cyberstrike/internal/store"
)

// webTestEnv wires the pieces the Web handler needs: a migrated store, the
// token store, the event bus and a control-plane PKI manager.
type webTestEnv struct {
	app *App
	mgr *pki.Manager
	web *connectWeb
}

func newWebTestEnv(t *testing.T) *webTestEnv {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "web.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := store.Migrate(ctx, db); err != nil {
		t.Fatalf("migrate store: %v", err)
	}
	st := store.New(db)
	t.Cleanup(func() { _ = st.Close() })
	mgr, err := pki.LoadOrCreateManager(filepath.Join(t.TempDir(), "pki"), nil)
	if err != nil {
		t.Fatalf("pki manager: %v", err)
	}
	app := &App{
		store: st, tokens: newTokenStore(), logger: slog.Default(),
		pkiMgr: mgr, bus: events.NewBus(),
		oobHub: oob.NewHub(), pivot: pivot.NewManager(nil),
	}
	app.controlMTLS = newControlMTLS(app)
	return &webTestEnv{app: app, mgr: mgr, web: newConnectWeb(app)}
}

// issueRole issues a role certificate and registers its serial in the
// control-plane certificate ledger, mirroring ControlServer.IssueRoleCertificate.
func (e *webTestEnv) issueRole(t *testing.T, role, name string) (*x509.Certificate, pki.CertificateBundle) {
	t.Helper()
	bundle, err := e.mgr.IssueRoleCertificate(role, name, time.Hour)
	if err != nil {
		t.Fatalf("issue %s certificate: %v", role, err)
	}
	block, _ := pem.Decode(bundle.CertPEM)
	if block == nil {
		t.Fatal("issued certificate is not PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse issued certificate: %v", err)
	}
	ctx := context.Background()
	err = e.app.store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
INSERT INTO pki_certificates (serial, domain, role, common_name, not_after, revoked_at, created_at)
VALUES (?, ?, ?, ?, ?, 0, ?)`,
			bundle.SerialHex, pki.DomainControl, role, name, bundle.NotAfter.UnixMilli(), time.Now().UnixMilli())
		return err
	})
	if err != nil {
		t.Fatalf("register certificate serial: %v", err)
	}
	return leaf, bundle
}

func (e *webTestEnv) revokeInLedger(t *testing.T, serial string) {
	t.Helper()
	ctx := context.Background()
	err := e.app.store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE pki_certificates SET revoked_at = ? WHERE serial = ?`,
			time.Now().UnixMilli(), serial)
		return err
	})
	if err != nil {
		t.Fatalf("revoke certificate: %v", err)
	}
}

// serveWithTLSClientCert builds a request carrying the client leaf exactly as
// net/http fills r.TLS for a mutual-TLS connection.
func (e *webTestEnv) serveWithTLSClientCert(method, path, body string, leaf *x509.Certificate) *httptest.ResponseRecorder {
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, reader)
	if leaf != nil {
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	e.web.handler().ServeHTTP(rec, req)
	return rec
}

func TestWebMTLSSessionAndRoleMatrix(t *testing.T) {
	env := newWebTestEnv(t)
	opLeaf, _ := env.issueRole(t, pki.RoleOperator, "alice")
	builderLeaf, _ := env.issueRole(t, pki.RoleBuilder, "factory")

	// The session probe reports certificate identity so the SPA skips the
	// token login form in strict mTLS mode.
	rec := env.serveWithTLSClientCert(http.MethodGet, "/api/web/session", "", opLeaf)
	if rec.Code != http.StatusOK {
		t.Fatalf("session status=%d body=%s", rec.Code, rec.Body.String())
	}
	var session map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &session); err != nil {
		t.Fatal(err)
	}
	if session["authenticated"] != true || session["mode"] != "mtls" || session["role"] != pki.RoleOperator || session["name"] != "alice" {
		t.Fatalf("unexpected session response: %v", session)
	}
	for header, want := range map[string]string{
		"Cache-Control":          "no-store",
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "DENY",
	} {
		if got := rec.Header().Get(header); got != want {
			t.Fatalf("header %s=%q, want %q", header, got, want)
		}
	}

	// Operator certificates may call any ControlService method.
	rec = env.serveWithTLSClientCert(http.MethodPost, "/cyberstrike.v1.ControlService/ListSessions", "{}", opLeaf)
	if rec.Code != http.StatusOK {
		t.Fatalf("operator ListSessions status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Non-operator roles inherit the same minimum-privilege matrix as gRPC.
	rec = env.serveWithTLSClientCert(http.MethodPost, "/cyberstrike.v1.ControlService/ListSessions", "{}", builderLeaf)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "permission_denied") {
		t.Fatalf("builder ListSessions status=%d body=%s, want 403 permission_denied", rec.Code, rec.Body.String())
	}
	rec = env.serveWithTLSClientCert(http.MethodPost, "/cyberstrike.v1.ControlService/GetServerInfo", "{}", builderLeaf)
	if rec.Code != http.StatusOK {
		t.Fatalf("builder GetServerInfo status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Browser-only operator endpoints reject non-operator certificates.
	rec = env.serveWithTLSClientCert(http.MethodGet, "/api/web/build/info", "", builderLeaf)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("builder build info status=%d body=%s, want 403", rec.Code, rec.Body.String())
	}
	rec = env.serveWithTLSClientCert(http.MethodGet, "/api/web/build/info", "", opLeaf)
	if rec.Code != http.StatusOK {
		t.Fatalf("operator build info status=%d body=%s", rec.Code, rec.Body.String())
	}

	// The token flow on the plain listener keeps working unchanged.
	token, _ := env.app.tokens.Issue("web-token", time.Hour)
	req := httptest.NewRequest(http.MethodGet, "/api/web/session", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	env.web.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("token session status=%d body=%s", rec.Code, rec.Body.String())
	}
	session = nil
	if err := json.Unmarshal(rec.Body.Bytes(), &session); err != nil {
		t.Fatal(err)
	}
	if session["authenticated"] != true || session["mode"] != "token" || session["role"] != pki.RoleOperator {
		t.Fatalf("unexpected token session response: %v", session)
	}
}

func TestWebMTLSRevocationAndUnknownCertificate(t *testing.T) {
	env := newWebTestEnv(t)
	opLeaf, bundle := env.issueRole(t, pki.RoleOperator, "alice")

	rec := env.serveWithTLSClientCert(http.MethodPost, "/cyberstrike.v1.ControlService/ListSessions", "{}", opLeaf)
	if rec.Code != http.StatusOK {
		t.Fatalf("pre-revocation status=%d body=%s", rec.Code, rec.Body.String())
	}
	env.revokeInLedger(t, bundle.SerialHex)
	rec = env.serveWithTLSClientCert(http.MethodPost, "/cyberstrike.v1.ControlService/ListSessions", "{}", opLeaf)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "revoked") {
		t.Fatalf("revoked certificate status=%d body=%s, want 401 revoked", rec.Code, rec.Body.String())
	}

	// A certificate signed by the control CA but never registered is rejected.
	unregistered, err := env.mgr.IssueRoleCertificate(pki.RoleOperator, "ghost", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ghostBlock, _ := pem.Decode(unregistered.CertPEM)
	if ghostBlock == nil {
		t.Fatal("unregistered certificate is not PEM")
	}
	ghostLeaf, err := x509.ParseCertificate(ghostBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	rec = env.serveWithTLSClientCert(http.MethodGet, "/api/web/session", "", ghostLeaf)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "not registered") {
		t.Fatalf("unregistered certificate status=%d body=%s, want 401", rec.Code, rec.Body.String())
	}
}
