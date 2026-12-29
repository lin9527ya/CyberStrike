package server

import (
	bytespkg "bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/pki"
)

func vaultHTTP(t *testing.T, env *webTestEnv, method, path, body, bearer, unlock string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, path, bytespkg.NewBufferString(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if unlock != "" {
		req.Header.Set("X-Vault-Unlock", unlock)
	}
	rec := httptest.NewRecorder()
	env.web.handler().ServeHTTP(rec, req)
	var out map[string]any
	if rec.Body.Len() > 0 {
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
	}
	return rec, out
}

func TestWebCredentialVaultEncryptedUnlockRevealAndAudit(t *testing.T) {
	env := newWebTestEnv(t)
	env.app.operatorToken = "bootstrap-secret"
	token, _ := env.app.tokens.Issue("alice", time.Hour)
	ctx := context.Background()
	const secret = "VaultSecret!42"

	// Unauthenticated list is rejected.
	if rec, _ := vaultHTTP(t, env, http.MethodGet, "/api/web/vault/credentials", "", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth list status=%d, want 401", rec.Code)
	}
	// Invalid kind / empty secret rejected.
	if rec, _ := vaultHTTP(t, env, http.MethodPost, "/api/web/vault/credentials",
		`{"name":"x","kind":"bogus","secret":"s"}`, token, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad kind status=%d, want 400", rec.Code)
	}
	if rec, _ := vaultHTTP(t, env, http.MethodPost, "/api/web/vault/credentials",
		`{"name":"x","kind":"password","secret":""}`, token, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("empty secret status=%d, want 400", rec.Code)
	}

	// Create stores only sealed bytes; response/DB contain no plaintext secret.
	createBody := `{"name":"db-admin","kind":"password","username":"sa","target":"db01","secret":"` + secret + `","notes":"from clue","metadata":{"source":"manual"}}`
	rec, out := vaultHTTP(t, env, http.MethodPost, "/api/web/vault/credentials", createBody, token, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("create status=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), secret) || strings.Contains(rec.Body.String(), `"secret"`) {
		t.Fatalf("create response leaked secret: %s", rec.Body.String())
	}
	credView, _ := out["credential"].(map[string]any)
	credID, _ := credView["credentialId"].(string)
	if credID == "" {
		t.Fatalf("missing credentialId: %v", out)
	}
	var cipher []byte
	if err := env.app.store.DB().QueryRowContext(ctx, `SELECT secret_cipher FROM credential_vault WHERE credential_id = ?`, credID).Scan(&cipher); err != nil {
		t.Fatal(err)
	}
	if len(cipher) == 0 || bytespkg.Contains(cipher, []byte(secret)) {
		t.Fatalf("credential cipher blob missing or contains plaintext (len=%d)", len(cipher))
	}

	// List returns metadata only.
	rec, out = vaultHTTP(t, env, http.MethodGet, "/api/web/vault/credentials", "", token, "")
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), secret) {
		t.Fatalf("list status=%d body=%s", rec.Code, rec.Body.String())
	}
	creds, _ := out["credentials"].([]any)
	if len(creds) != 1 || creds[0].(map[string]any)["name"] != "db-admin" {
		t.Fatalf("credentials = %v", out["credentials"])
	}

	// Second unlock: wrong token rejected, bootstrap token or session token accepted.
	if rec, _ := vaultHTTP(t, env, http.MethodPost, "/api/web/vault/unlock", `{"token":"wrong"}`, token, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("wrong unlock status=%d, want 403", rec.Code)
	}
	rec, unlockOut := vaultHTTP(t, env, http.MethodPost, "/api/web/vault/unlock", `{"token":"bootstrap-secret"}`, token, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("unlock status=%d body=%s", rec.Code, rec.Body.String())
	}
	unlockToken, _ := unlockOut["unlockToken"].(string)
	if unlockToken == "" {
		t.Fatalf("unlock response missing token: %v", unlockOut)
	}
	// Reveal requires unlock header and returns the decrypted secret only then.
	if rec, _ := vaultHTTP(t, env, http.MethodPost, "/api/web/vault/credentials/"+credID+"/reveal", "", token, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("reveal without unlock status=%d, want 403", rec.Code)
	}
	rec, revealOut := vaultHTTP(t, env, http.MethodPost, "/api/web/vault/credentials/"+credID+"/reveal", "", token, unlockToken)
	if rec.Code != http.StatusOK || revealOut["secret"] != secret || revealOut["notes"] != "from clue" {
		t.Fatalf("reveal status=%d body=%s", rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("reveal Cache-Control=%q, want no-store", cc)
	}

	// Audit/outbox carry metadata but never secret material.
	var auditCreate, auditReveal, auditUnlock, outboxCreate int
	db := env.app.store.DB()
	if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM audit_ledger WHERE action = 'vault.credential.create' AND target_id = ?`, credID).Scan(&auditCreate); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM audit_ledger WHERE action = 'vault.credential.reveal' AND target_id = ?`, credID).Scan(&auditReveal); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM audit_ledger WHERE action = 'vault.unlock'`).Scan(&auditUnlock); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM outbox WHERE topic = 'vault.credential.created' AND aggregate_id = ?`, credID).Scan(&outboxCreate); err != nil {
		t.Fatal(err)
	}
	if auditCreate != 1 || auditReveal != 1 || auditUnlock != 1 || outboxCreate != 1 {
		t.Fatalf("audit create=%d reveal=%d unlock=%d outbox=%d", auditCreate, auditReveal, auditUnlock, outboxCreate)
	}
	var leaked int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM audit_ledger WHERE detail_json LIKE ?`, "%"+secret+"%").Scan(&leaked); err != nil {
		t.Fatal(err)
	}
	if leaked != 0 {
		t.Fatal("plaintext secret leaked into audit ledger")
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM outbox WHERE payload LIKE ?`, "%"+secret+"%").Scan(&leaked); err != nil {
		t.Fatal(err)
	}
	if leaked != 0 {
		t.Fatal("plaintext secret leaked into outbox")
	}

	// Lock invalidates outstanding unlock tokens.
	if rec, _ := vaultHTTP(t, env, http.MethodPost, "/api/web/vault/lock", "", token, ""); rec.Code != http.StatusOK {
		t.Fatalf("lock status=%d", rec.Code)
	}
	if rec, _ := vaultHTTP(t, env, http.MethodPost, "/api/web/vault/credentials/"+credID+"/reveal", "", token, unlockToken); rec.Code != http.StatusForbidden {
		t.Fatalf("reveal after lock status=%d, want 403", rec.Code)
	}

	// Delete removes metadata/cipher and writes audit/outbox.
	if rec, _ := vaultHTTP(t, env, http.MethodDelete, "/api/web/vault/credentials/"+credID, "", token, ""); rec.Code != http.StatusOK {
		t.Fatalf("delete status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec, _ := vaultHTTP(t, env, http.MethodGet, "/api/web/vault/credentials/"+credID, "", token, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("get deleted status=%d, want 404", rec.Code)
	}
	var auditDelete, outboxDelete int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM audit_ledger WHERE action = 'vault.credential.delete' AND target_id = ?`, credID).Scan(&auditDelete); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM outbox WHERE topic = 'vault.credential.deleted' AND aggregate_id = ?`, credID).Scan(&outboxDelete); err != nil {
		t.Fatal(err)
	}
	if auditDelete != 1 || outboxDelete != 1 {
		t.Fatalf("delete audit=%d outbox=%d", auditDelete, outboxDelete)
	}
}

func TestWebCredentialVaultMTLSSecondUnlockConfirmation(t *testing.T) {
	env := newWebTestEnv(t)
	leaf, _ := env.issueRole(t, pki.RoleOperator, "alice")
	if rec := env.serveWithTLSClientCert(http.MethodPost, "/api/web/vault/unlock", `{"confirm":"WRONG"}`, leaf); rec.Code != http.StatusForbidden {
		t.Fatalf("mTLS wrong confirm status=%d, want 403", rec.Code)
	}
	rec := env.serveWithTLSClientCert(http.MethodPost, "/api/web/vault/unlock", `{"confirm":"UNLOCK"}`, leaf)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "unlockToken") {
		t.Fatalf("mTLS unlock status=%d body=%s", rec.Code, rec.Body.String())
	}
}
