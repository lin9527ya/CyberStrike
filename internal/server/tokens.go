package server

import (
	"sync"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/id"
)

// tokenPrincipal is the session identity attached to a bearer access token.
// Role is one of admin/operator/auditor (or a pki role for service accounts).
type tokenPrincipal struct {
	Operator   string
	Role       string
	Projects   []string
	OperatorID string
	Bootstrap  bool
}

func (p tokenPrincipal) clone() tokenPrincipal {
	p.Projects = append([]string(nil), p.Projects...)
	return p
}

type accessToken struct {
	principal tokenPrincipal
	expiresAt time.Time
}

type tokenStore struct {
	mu     sync.Mutex
	tokens map[string]accessToken
	now    func() time.Time
}

func newTokenStore() *tokenStore {
	return &tokenStore{tokens: make(map[string]accessToken), now: time.Now}
}

// Issue retains the legacy helper signature used throughout tests and the
// bootstrap path: tokens created without an explicit principal act as an
// unrestricted operator account.
func (t *tokenStore) Issue(operator string, ttl time.Duration) (string, time.Time) {
	return t.IssuePrincipal(tokenPrincipal{
		Operator: operator, Role: roleOperator, Projects: []string{"*"},
	}, ttl)
}

func (t *tokenStore) IssuePrincipal(p tokenPrincipal, ttl time.Duration) (string, time.Time) {
	token := id.Random(32)
	expires := t.now().UTC().Add(ttl)
	t.mu.Lock()
	t.tokens[token] = accessToken{principal: p.clone(), expiresAt: expires}
	t.mu.Unlock()
	return token, expires
}

func (t *tokenStore) ValidatePrincipal(token string) (tokenPrincipal, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	info, ok := t.tokens[token]
	if !ok {
		return tokenPrincipal{}, false
	}
	if t.now().After(info.expiresAt) {
		delete(t.tokens, token)
		return tokenPrincipal{}, false
	}
	return info.principal.clone(), true
}

func (t *tokenStore) Validate(token string) (string, bool) {
	p, ok := t.ValidatePrincipal(token)
	if !ok {
		return "", false
	}
	return p.Operator, true
}

// SetProjects updates the resolved project scope of every live session that
// belongs to operatorID. Team membership/project ownership changes call this
// so scoped accounts observe the new union without a forced re-login.
func (t *tokenStore) SetProjects(operatorID string, projects []string) int {
	if operatorID == "" {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	updated := 0
	for tok, info := range t.tokens {
		if info.principal.Bootstrap || info.principal.OperatorID == "" || info.principal.OperatorID != operatorID {
			continue
		}
		info.principal.Projects = append([]string(nil), projects...)
		t.tokens[tok] = info
		updated++
	}
	return updated
}

// RevokeOperator invalidates every live session issued to the named account.
func (t *tokenStore) RevokeOperator(operator string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	removed := 0
	for tok, info := range t.tokens {
		if info.principal.Operator == operator || (info.principal.OperatorID != "" && info.principal.OperatorID == operator) {
			delete(t.tokens, tok)
			removed++
		}
	}
	return removed
}

func randomToken(n int) string { return id.Random(n) }
