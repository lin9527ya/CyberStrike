package oob

import "testing"

func TestHTTPBaseURLForListenerSchemes(t *testing.T) {
	cases := []struct {
		raw    string
		want   string
		wantOK bool
	}{
		{"http://10.0.0.1:8080/", "http://10.0.0.1:8080", true},
		{"ws://10.0.0.1:8080", "http://10.0.0.1:8080", true},
		{"doh+http://10.0.0.1:8080", "http://10.0.0.1:8080", true},
		{"https://edge.example.test/base/", "https://edge.example.test/base", true},
		{"wss://edge.example.test", "https://edge.example.test", true},
		{"doh://edge.example.test", "https://edge.example.test", true},
		{"dohs://edge.example.test/dns-query", "https://edge.example.test/dns-query", true},
		{"tcp://10.0.0.1:7447", "", false},
		{"pipe://cs-demo", "", false},
		{"", "", false},
	}
	for _, tc := range cases {
		got, ok := HTTPBaseURL(tc.raw)
		if ok != tc.wantOK || got != tc.want {
			t.Fatalf("HTTPBaseURL(%q) = (%q, %v), want (%q, %v)", tc.raw, got, ok, tc.want, tc.wantOK)
		}
	}
}
