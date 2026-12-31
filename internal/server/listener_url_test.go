package server

import "testing"

func TestNormalizeListenerURLProtocols(t *testing.T) {
	cases := []struct {
		raw      string
		wantURL  string
		wantKind string
	}{
		{"http://127.0.0.1:8080", "http://127.0.0.1:8080", "HTTP"},
		{"HTTPS://edge.example.test/path", "https://edge.example.test/path", "HTTPS"},
		{"ws://127.0.0.1:8080/", "ws://127.0.0.1:8080/", "WS"},
		{"wss://edge.example.test/ws", "wss://edge.example.test/ws", "WSS"},
		{"tcp://127.0.0.1:7447", "tcp://127.0.0.1:7447", "TCP"},
		{"dns://127.0.0.1:5353", "dns://127.0.0.1:5353", "DNS"},
		{"DNS://127.0.0.1:5353/t.example.com", "dns://127.0.0.1:5353/t.example.com", "DNS"},
		{"doh://edge.example.test", "doh://edge.example.test", "DOH"},
		{"dohs://edge.example.test/dns-query", "dohs://edge.example.test/dns-query", "DOHS"},
		{"doh+http://127.0.0.1:8080", "doh+http://127.0.0.1:8080", "DOH+HTTP"},
	}
	for _, tc := range cases {
		gotURL, gotKind, err := normalizeListenerURL(tc.raw)
		if err != nil {
			t.Fatalf("normalizeListenerURL(%q) error: %v", tc.raw, err)
		}
		if gotURL != tc.wantURL || gotKind != tc.wantKind {
			t.Fatalf("normalizeListenerURL(%q) = (%q, %q), want (%q, %q)",
				tc.raw, gotURL, gotKind, tc.wantURL, tc.wantKind)
		}
	}
	for _, raw := range []string{
		"", "ftp://example.test", "pipe://cs-demo", "tcp://127.0.0.1", "dns://127.0.0.1",
		"http://", "/relative", "http:///nohost",
	} {
		if _, _, err := normalizeListenerURL(raw); err == nil {
			t.Fatalf("normalizeListenerURL(%q) accepted invalid input", raw)
		}
	}
}

func TestListenerBindingKeys(t *testing.T) {
	wantHTTP := listenerBindingKey("http://127.0.0.1:18080")
	if wantHTTP == "" || wantHTTP != "http:127.0.0.1:18080" {
		t.Fatalf("http binding key = %q", wantHTTP)
	}
	for _, raw := range []string{
		"http://localhost:18080", "ws://127.0.0.1:18080", "doh+http://127.0.0.1:18080/",
	} {
		if got := listenerBindingKey(raw); got != wantHTTP {
			t.Fatalf("binding key(%q) = %q, want %q", raw, got, wantHTTP)
		}
	}
	if got := listenerBindingKey("tcp://127.0.0.1:17447"); got != "tcp:127.0.0.1:17447" {
		t.Fatalf("tcp binding key = %q", got)
	}
	if got := listenerBindingKey("dns://127.0.0.1:15353/t.example.com"); got != "dns:127.0.0.1:15353" {
		t.Fatalf("dns binding key = %q", got)
	}
	for _, raw := range []string{
		"https://edge.example.test", "wss://edge.example.test", "doh://edge.example.test",
		"dohs://edge.example.test", "pipe://cs-demo", "not-a-url",
	} {
		if got := listenerBindingKey(raw); got != "" {
			t.Fatalf("binding key(%q) = %q, want empty", raw, got)
		}
	}
}
