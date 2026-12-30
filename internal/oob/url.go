package oob

import (
	"net/url"
	"strings"
)

// HTTPBaseURL converts an advertised listener URL into the HTTP(S) base that
// serves the gateway's /oob/ endpoint. WebSocket and DoH listeners share the
// same plain/TLS gateway socket; raw TCP listeners cannot serve HTTP uploads
// and return ok=false.
func HTTPBaseURL(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return "", false
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "ws", "doh+http":
		u.Scheme = "http"
	case "https", "wss", "doh", "dohs":
		u.Scheme = "https"
	default:
		return "", false
	}
	return strings.TrimRight(u.String(), "/"), true
}
