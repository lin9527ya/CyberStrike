package server

import (
	"sync"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/id"
)

type accessToken struct {
	operator  string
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

func (t *tokenStore) Issue(operator string, ttl time.Duration) (string, time.Time) {
	token := id.Random(32)
	expires := t.now().UTC().Add(ttl)
	t.mu.Lock()
	t.tokens[token] = accessToken{operator: operator, expiresAt: expires}
	t.mu.Unlock()
	return token, expires
}

func (t *tokenStore) Validate(token string) (string, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	info, ok := t.tokens[token]
	if !ok {
		return "", false
	}
	if t.now().After(info.expiresAt) {
		delete(t.tokens, token)
		return "", false
	}
	return info.operator, true
}

func randomToken(n int) string { return id.Random(n) }
