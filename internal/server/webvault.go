package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/envelope"
	"github.com/cyberstrike/cyberstrike/internal/id"
	"github.com/cyberstrike/cyberstrike/internal/pki"
	"github.com/cyberstrike/cyberstrike/internal/store"
)

const (
	vaultUnlockTTL      = 5 * time.Minute
	vaultUnlockHeader   = "X-Vault-Unlock"
	vaultMaxSecretBytes = 64 << 10
	vaultMaxNotesBytes  = 16 << 10
)

type vaultUnlockEntry struct {
	who       string
	expiresAt time.Time
}

type vaultUnlockStore struct {
	mu      sync.Mutex
	entries map[string]vaultUnlockEntry
	now     func() time.Time
}

func newVaultUnlockStore() *vaultUnlockStore {
	return &vaultUnlockStore{entries: map[string]vaultUnlockEntry{}, now: func() time.Time { return time.Now().UTC() }}
}

func (s *vaultUnlockStore) issue(who string) (string, time.Time, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", time.Time{}, err
	}
	token := hex.EncodeToString(raw[:])
	now := s.now()
	exp := now.Add(vaultUnlockTTL)
	s.mu.Lock()
	for k, e := range s.entries {
		if !now.Before(e.expiresAt) {
			delete(s.entries, k)
		}
	}
	if len(s.entries) > 1024 {
		// Bound memory under abuse: drop the oldest expiring entry.
		var oldestKey string
		var oldest time.Time
		for k, e := range s.entries {
			if oldestKey == "" || e.expiresAt.Before(oldest) {
				oldestKey, oldest = k, e.expiresAt
			}
		}
		delete(s.entries, oldestKey)
	}
	s.entries[token] = vaultUnlockEntry{who: who, expiresAt: exp}
	s.mu.Unlock()
	return token, exp, nil
}

func (s *vaultUnlockStore) valid(token, who string) bool {
	token = strings.TrimSpace(token)
	if token == "" {
		return false
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[token]
	if !ok {
		return false
	}
	if !now.Before(e.expiresAt) {
		delete(s.entries, token)
		return false
	}
	return e.who == who
}

func (s *vaultUnlockStore) lock(who string) {
	s.mu.Lock()
	for k, e := range s.entries {
		if e.who == who {
			delete(s.entries, k)
		}
	}
	s.mu.Unlock()
}

type vaultSecretPayload struct {
	Secret string `json:"secret"`
	Notes  string `json:"notes,omitempty"`
}

type vaultCredentialView struct {
	CredentialID string `json:"credentialId"`
	Name         string `json:"name"`
	Kind         string `json:"kind"`
	Username     string `json:"username,omitempty"`
	Target       string `json:"target,omitempty"`
	MetadataJSON string `json:"metadataJson,omitempty"`
	CreatedBy    string `json:"createdBy,omitempty"`
	CreatedAt    int64  `json:"createdAt"`
	UpdatedAt    int64  `json:"updatedAt"`
}

func (w *connectWeb) vaultSeal(plaintext []byte) ([]byte, error) {
	if w.app != nil && w.app.envelope != nil {
		return w.app.envelope.Seal(plaintext)
	}
	key := w.vaultFallbackKey()
	return envelope.SealData(key, plaintext)
}

func (w *connectWeb) vaultOpen(ciphertext []byte) ([]byte, error) {
	if w.app != nil && w.app.envelope != nil {
		return w.app.envelope.Open(ciphertext)
	}
	return envelope.OpenData(w.vaultFallbackKey(), ciphertext)
}

// vaultFallbackKey is used only when the data directory has no envelope
// passphrase configured (the default dev/manual mode). The credential cipher
// text is still not stored in plaintext.
func (w *connectWeb) vaultFallbackKey() []byte {
	material := ""
	if w.app != nil {
		material = strings.TrimSpace(w.app.operatorToken)
		if material == "" {
			material = strings.TrimSpace(w.app.serverID)
		}
	}
	sum := sha256.Sum256([]byte("cyberstrike-credential-vault:v1:" + material))
	return sum[:]
}

func validVaultKind(kind string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "password", "ntlm_hash", "ssh_key", "api_token", "cloud_key", "api_key", "other":
		return true
	default:
		return false
	}
}

func vaultActor(ctx context.Context, who string) (actorID, kind string) {
	actorID, actorKind, _ := actorFromContext(ctx, who)
	return actorID, playbookActorKind(actorKind)
}

func (w *connectWeb) writeVaultAudit(ctx context.Context, who, action, targetID string, detail map[string]any, outboxTopic string) error {
	actorID, kind := vaultActor(ctx, who)
	raw, _ := json.Marshal(detail)
	now := time.Now().UTC().UnixMilli()
	traceID := id.New()
	return w.app.store.Write(ctx, func(tx *sql.Tx) error {
		if err := store.AppendAudit(ctx, tx, traceID, kind, actorID, action, "credential_vault", targetID, raw, now); err != nil {
			return err
		}
		if outboxTopic != "" {
			if _, err := store.AppendOutbox(ctx, tx, outboxTopic, "credential_vault", targetID, traceID, raw, now); err != nil {
				return err
			}
		}
		return nil
	})
}

func writeVaultErr(rw http.ResponseWriter, code int, msg string) {
	writeWebJSON(rw, code, map[string]any{"error": msg})
}

func (w *connectWeb) handleWebVault(rw http.ResponseWriter, r *http.Request) {
	ctx, who, err := w.authorizeOperatorAPI(r)
	if err != nil {
		writeWebAuthError(rw, err)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/web/vault/")
	switch {
	case rest == "unlock":
		w.handleVaultUnlock(rw, r, ctx, who)
	case rest == "lock":
		w.handleVaultLock(rw, r, ctx, who)
	case rest == "credentials" || rest == "credentials/":
		w.handleVaultCredentials(rw, r, ctx, who)
	case strings.HasPrefix(rest, "credentials/"):
		w.handleVaultCredentialItem(rw, r, ctx, who, strings.TrimPrefix(rest, "credentials/"))
	default:
		writeVaultErr(rw, http.StatusNotFound, "未知凭据金库路径")
	}
}

func (w *connectWeb) handleVaultUnlock(rw http.ResponseWriter, r *http.Request, ctx context.Context, who string) {
	if r.Method != http.MethodPost {
		writeVaultErr(rw, http.StatusMethodNotAllowed, "仅支持 POST")
		return
	}
	var body struct {
		Token   string `json:"token"`
		Confirm string `json:"confirm"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(rw, r.Body, 8<<10))
	if err := dec.Decode(&body); err != nil && !errors.Is(err, io.EOF) {
		writeVaultErr(rw, http.StatusBadRequest, "无效 JSON")
		return
	}
	if p, ok := controlPrincipalFromContext(ctx); ok && p.Role == pki.RoleOperator {
		// Strict mTLS mode: per-request certificate validation is the first
		// factor; an explicit typed confirmation provides the second step.
		if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(body.Confirm)), []byte("UNLOCK")) != 1 {
			writeVaultErr(rw, http.StatusForbidden, "二次解锁确认无效：请输入 UNLOCK")
			return
		}
	} else {
		provided := strings.TrimSpace(body.Token)
		if provided == "" {
			writeVaultErr(rw, http.StatusForbidden, "二次解锁需要重新输入操作员令牌")
			return
		}
		header := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		okSession := header != "" && subtle.ConstantTimeCompare([]byte(provided), []byte(header)) == 1
		bootstrap := ""
		if w.app != nil {
			bootstrap = strings.TrimSpace(w.app.operatorToken)
		}
		okBootstrap := bootstrap != "" && subtle.ConstantTimeCompare([]byte(provided), []byte(bootstrap)) == 1
		if !okSession && !okBootstrap {
			w.writeVaultAudit(ctx, who, "vault.unlock.denied", who, map[string]any{"reason": "invalid_second_factor"}, "")
			writeVaultErr(rw, http.StatusForbidden, "二次解锁令牌无效")
			return
		}
	}
	token, exp, err := w.vaultUnlocks.issue(who)
	if err != nil {
		writeVaultErr(rw, http.StatusInternalServerError, "无法签发解锁令牌")
		return
	}
	_ = w.writeVaultAudit(ctx, who, "vault.unlock", who, map[string]any{"expires_at": exp.UnixMilli()}, "")
	writeWebJSON(rw, http.StatusOK, map[string]any{
		"unlockToken": token, "expiresAt": exp.UnixMilli(), "ttlSeconds": int(vaultUnlockTTL.Seconds()),
	})
}

func (w *connectWeb) handleVaultLock(rw http.ResponseWriter, r *http.Request, ctx context.Context, who string) {
	if r.Method != http.MethodPost {
		writeVaultErr(rw, http.StatusMethodNotAllowed, "仅支持 POST")
		return
	}
	w.vaultUnlocks.lock(who)
	writeWebJSON(rw, http.StatusOK, map[string]any{"locked": true})
}

func (w *connectWeb) handleVaultCredentials(rw http.ResponseWriter, r *http.Request, ctx context.Context, who string) {
	switch r.Method {
	case http.MethodGet:
		rows, err := w.app.store.DB().QueryContext(ctx, `
SELECT credential_id, name, kind, username, target, metadata_json, created_by, created_at, updated_at
FROM credential_vault ORDER BY updated_at DESC, credential_id`)
		if err != nil {
			writeVaultErr(rw, http.StatusInternalServerError, "读取凭据金库失败")
			return
		}
		defer rows.Close()
		out := []vaultCredentialView{}
		for rows.Next() {
			var v vaultCredentialView
			if err := rows.Scan(&v.CredentialID, &v.Name, &v.Kind, &v.Username, &v.Target, &v.MetadataJSON, &v.CreatedBy, &v.CreatedAt, &v.UpdatedAt); err != nil {
				writeVaultErr(rw, http.StatusInternalServerError, "读取凭据金库失败")
				return
			}
			out = append(out, v)
		}
		if err := rows.Err(); err != nil {
			writeVaultErr(rw, http.StatusInternalServerError, "读取凭据金库失败")
			return
		}
		writeWebJSON(rw, http.StatusOK, map[string]any{"credentials": out})
	case http.MethodPost:
		body, readErr := io.ReadAll(http.MaxBytesReader(rw, r.Body, 128<<10))
		if readErr != nil {
			writeVaultErr(rw, http.StatusBadRequest, "请求过大")
			return
		}
		var req struct {
			Name     string `json:"name"`
			Kind     string `json:"kind"`
			Username string `json:"username"`
			Target   string `json:"target"`
			Secret   string `json:"secret"`
			Notes    string `json:"notes"`
			Metadata any    `json:"metadata"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			writeVaultErr(rw, http.StatusBadRequest, "无效 JSON")
			return
		}
		req.Name = strings.TrimSpace(req.Name)
		req.Kind = strings.ToLower(strings.TrimSpace(req.Kind))
		if req.Name == "" || len(req.Name) > 128 {
			writeVaultErr(rw, http.StatusBadRequest, "凭据名称必填且不超过 128 字符")
			return
		}
		if !validVaultKind(req.Kind) {
			writeVaultErr(rw, http.StatusBadRequest, "不支持的凭据类型")
			return
		}
		if req.Secret == "" || len(req.Secret) > vaultMaxSecretBytes {
			writeVaultErr(rw, http.StatusBadRequest, "凭据密文不能为空且不超过 64 KiB")
			return
		}
		if len(req.Notes) > vaultMaxNotesBytes {
			writeVaultErr(rw, http.StatusBadRequest, "备注过长")
			return
		}
		metadata := "{}"
		if req.Metadata != nil {
			raw, err := json.Marshal(req.Metadata)
			if err != nil || len(raw) > 16<<10 {
				writeVaultErr(rw, http.StatusBadRequest, "元数据无效或过大")
				return
			}
			metadata = string(raw)
		}
		payload, err := json.Marshal(vaultSecretPayload{Secret: req.Secret, Notes: strings.TrimSpace(req.Notes)})
		if err != nil {
			writeVaultErr(rw, http.StatusInternalServerError, "凭据封装失败")
			return
		}
		sealed, err := w.vaultSeal(payload)
		if err != nil {
			writeVaultErr(rw, http.StatusInternalServerError, "凭据加密失败")
			return
		}
		credID := id.New()
		now := time.Now().UTC().UnixMilli()
		actorID, actorKind := vaultActor(ctx, who)
		detail := map[string]any{"credential_id": credID, "name": req.Name, "kind": req.Kind, "username": req.Username, "target": req.Target}
		detailRaw, _ := json.Marshal(detail)
		traceID := id.New()
		if err := w.app.store.Write(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `
INSERT INTO credential_vault (credential_id, name, kind, username, target, secret_cipher, metadata_json, created_by, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				credID, req.Name, req.Kind, strings.TrimSpace(req.Username), strings.TrimSpace(req.Target), sealed, metadata, actorID, now, now); err != nil {
				return err
			}
			if err := store.AppendAudit(ctx, tx, traceID, actorKind, actorID, "vault.credential.create", "credential_vault", credID, detailRaw, now); err != nil {
				return err
			}
			_, err := store.AppendOutbox(ctx, tx, "vault.credential.created", "credential_vault", credID, traceID, detailRaw, now)
			return err
		}); err != nil {
			writeVaultErr(rw, http.StatusInternalServerError, "写入凭据失败")
			return
		}
		writeWebJSON(rw, http.StatusOK, map[string]any{"credential": vaultCredentialView{
			CredentialID: credID, Name: req.Name, Kind: req.Kind, Username: strings.TrimSpace(req.Username),
			Target: strings.TrimSpace(req.Target), MetadataJSON: metadata, CreatedBy: actorID, CreatedAt: now, UpdatedAt: now,
		}})
	default:
		writeVaultErr(rw, http.StatusMethodNotAllowed, "仅支持 GET / POST")
	}
}

func (w *connectWeb) handleVaultCredentialItem(rw http.ResponseWriter, r *http.Request, ctx context.Context, who, rest string) {
	rest = strings.Trim(rest, "/")
	if rest == "" {
		writeVaultErr(rw, http.StatusNotFound, "未知凭据")
		return
	}
	parts := strings.Split(rest, "/")
	credID := parts[0]
	if len(parts) == 2 && parts[1] == "reveal" {
		if r.Method != http.MethodPost {
			writeVaultErr(rw, http.StatusMethodNotAllowed, "仅支持 POST")
			return
		}
		if !w.vaultUnlocks.valid(r.Header.Get(vaultUnlockHeader), who) {
			writeVaultErr(rw, http.StatusForbidden, "凭据金库尚未解锁或解锁已过期")
			return
		}
		var view vaultCredentialView
		var cipher []byte
		err := w.app.store.DB().QueryRowContext(ctx, `
SELECT credential_id, name, kind, username, target, metadata_json, created_by, created_at, updated_at, secret_cipher
FROM credential_vault WHERE credential_id = ?`, credID).Scan(
			&view.CredentialID, &view.Name, &view.Kind, &view.Username, &view.Target, &view.MetadataJSON,
			&view.CreatedBy, &view.CreatedAt, &view.UpdatedAt, &cipher)
		if errors.Is(err, sql.ErrNoRows) {
			writeVaultErr(rw, http.StatusNotFound, "凭据不存在")
			return
		}
		if err != nil {
			writeVaultErr(rw, http.StatusInternalServerError, "读取凭据失败")
			return
		}
		plain, err := w.vaultOpen(cipher)
		if err != nil {
			writeVaultErr(rw, http.StatusInternalServerError, "凭据解密失败")
			return
		}
		var payload vaultSecretPayload
		if err := json.Unmarshal(plain, &payload); err != nil {
			writeVaultErr(rw, http.StatusInternalServerError, "凭据格式损坏")
			return
		}
		// Reveal is audited without any secret material.
		_ = w.writeVaultAudit(ctx, who, "vault.credential.reveal", credID, map[string]any{"credential_id": credID, "name": view.Name, "kind": view.Kind}, "")
		writeWebJSON(rw, http.StatusOK, map[string]any{
			"credential": view, "secret": payload.Secret, "notes": payload.Notes,
			"warning": "敏感内容仅在内存中显示；复制后 30 秒将覆写剪贴板并自动隐藏。",
		})
		return
	}
	if len(parts) != 1 {
		writeVaultErr(rw, http.StatusNotFound, "未知凭据路径")
		return
	}
	switch r.Method {
	case http.MethodGet:
		var view vaultCredentialView
		err := w.app.store.DB().QueryRowContext(ctx, `
SELECT credential_id, name, kind, username, target, metadata_json, created_by, created_at, updated_at
FROM credential_vault WHERE credential_id = ?`, credID).Scan(
			&view.CredentialID, &view.Name, &view.Kind, &view.Username, &view.Target, &view.MetadataJSON,
			&view.CreatedBy, &view.CreatedAt, &view.UpdatedAt)
		if errors.Is(err, sql.ErrNoRows) {
			writeVaultErr(rw, http.StatusNotFound, "凭据不存在")
			return
		}
		if err != nil {
			writeVaultErr(rw, http.StatusInternalServerError, "读取凭据失败")
			return
		}
		writeWebJSON(rw, http.StatusOK, map[string]any{"credential": view})
	case http.MethodDelete:
		var name, kind string
		err := w.app.store.DB().QueryRowContext(ctx, `SELECT name, kind FROM credential_vault WHERE credential_id = ?`, credID).Scan(&name, &kind)
		if errors.Is(err, sql.ErrNoRows) {
			writeVaultErr(rw, http.StatusNotFound, "凭据不存在")
			return
		}
		if err != nil {
			writeVaultErr(rw, http.StatusInternalServerError, "读取凭据失败")
			return
		}
		actorID, actorKind := vaultActor(ctx, who)
		detailRaw, _ := json.Marshal(map[string]any{"credential_id": credID, "name": name, "kind": kind})
		now := time.Now().UTC().UnixMilli()
		traceID := id.New()
		if err := w.app.store.Write(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `DELETE FROM credential_vault WHERE credential_id = ?`, credID); err != nil {
				return err
			}
			if err := store.AppendAudit(ctx, tx, traceID, actorKind, actorID, "vault.credential.delete", "credential_vault", credID, detailRaw, now); err != nil {
				return err
			}
			_, err := store.AppendOutbox(ctx, tx, "vault.credential.deleted", "credential_vault", credID, traceID, detailRaw, now)
			return err
		}); err != nil {
			writeVaultErr(rw, http.StatusInternalServerError, "删除凭据失败")
			return
		}
		writeWebJSON(rw, http.StatusOK, map[string]any{"deleted": true})
	default:
		writeVaultErr(rw, http.StatusMethodNotAllowed, "仅支持 GET / DELETE")
	}
}
