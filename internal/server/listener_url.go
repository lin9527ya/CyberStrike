package server

import (
	"errors"
	"net/url"
	"strings"
)

// listenerSchemeKinds maps supported advertised carrier URL schemes to the
// canonical Listener.kind value persisted with the listener row.
var listenerSchemeKinds = map[string]string{
	"http":     "HTTP",
	"https":    "HTTPS",
	"ws":       "WS",
	"wss":      "WSS",
	"tcp":      "TCP",
	"doh":      "DOH",
	"dohs":     "DOHS",
	"doh+http": "DOH+HTTP",
}

func listenerKindForScheme(scheme string) (string, bool) {
	kind, ok := listenerSchemeKinds[strings.ToLower(strings.TrimSpace(scheme))]
	return kind, ok
}

func listenerKindFromURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	kind, _ := listenerKindForScheme(u.Scheme)
	return kind
}

// normalizeListenerURL validates an advertised listener URL and derives the
// canonical listener kind from its scheme. Supported schemes cover every
// carrier Workhorse speaks: HTTP/HTTPS, WebSocket (ws/wss), raw TCP, and DoH
// (doh/dohs over TLS, doh+http for lab/plain-HTTP deployments).
func normalizeListenerURL(raw string) (string, string, error) {
	rawURL := strings.TrimSpace(raw)
	if rawURL == "" {
		return "", "", errors.New("url required")
	}
	u, err := url.ParseRequestURI(rawURL)
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return "", "", errors.New("url must be an absolute URL with a host")
	}
	scheme := strings.ToLower(u.Scheme)
	kind, ok := listenerKindForScheme(scheme)
	if !ok {
		return "", "", errors.New("url scheme must be one of http, https, ws, wss, tcp, doh, dohs, doh+http")
	}
	if scheme == "tcp" && u.Port() == "" {
		return "", "", errors.New("tcp URL must include an explicit host:port")
	}
	if rawURL[:len(u.Scheme)] != scheme {
		rawURL = scheme + rawURL[len(u.Scheme):]
	}
	return rawURL, kind, nil
}

// listenerBindingKey returns the local socket identity a listener URL binds,
// so HTTP-family and TCP bindings sharing an address are tracked independently
// of the URL scheme string. Empty means the URL is advertised-only (TLS edge)
// or invalid and has no local socket to release.
func listenerBindingKey(rawURL string) string {
	if addr, _, _, skip, err := listenerTCPBindAddress(rawURL); err == nil && !skip {
		return "tcp:" + addr
	}
	if addr, _, _, skip, err := listenerHTTPBindAddress(rawURL); err == nil && !skip {
		return "http:" + addr
	}
	return ""
}
