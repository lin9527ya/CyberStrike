package main

import (
	"testing"

	"github.com/cyberstrike/cyberstrike/internal/shaping"
)

func TestTransportDriverSelection(t *testing.T) {
	profile := &shaping.Profile{}
	cases := []struct {
		name   string
		client *implantClient
		ep     endpointState
		want   string
	}{
		{"http", &implantClient{}, endpointState{URL: "http://127.0.0.1:8080", Transport: "http"}, "http"},
		{"http-default", &implantClient{}, endpointState{URL: "https://127.0.0.1:8443"}, "http"},
		{"ws-url", &implantClient{}, endpointState{URL: "wss://127.0.0.1:8443"}, "ws"},
		{"ws-transport", &implantClient{}, endpointState{URL: "https://127.0.0.1:8443", Transport: "ws"}, "ws"},
		{"tcp", &implantClient{}, endpointState{URL: "tcp://127.0.0.1:7447", Transport: "tcp"}, "tcp"},
		{"tcp-url", &implantClient{}, endpointState{URL: "tcp://127.0.0.1:7447"}, "tcp"},
		{"doh", &implantClient{}, endpointState{URL: "dohs://resolver.example/dns-query", Transport: "doh"}, "doh"},
		{"doh-url", &implantClient{}, endpointState{URL: "doh://resolver.example/dns-query"}, "doh"},
		{"edge-http", &implantClient{profile: profile}, endpointState{URL: "https://edge.example", Transport: "edge"}, "edge_http"},
		{"edge-ws", &implantClient{profile: profile}, endpointState{URL: "https://edge.example", Transport: "edge-ws"}, "edge_ws"},
		{"edge-ws-url", &implantClient{profile: profile}, endpointState{URL: "wss://edge.example"}, "edge_ws"},
		{"beacon-http", &implantClient{profile: profile, beacon: true}, endpointState{URL: "https://edge.example", Transport: "http"}, "beacon_http"},
		{"beacon-ws", &implantClient{profile: profile, beacon: true}, endpointState{URL: "wss://edge.example"}, "beacon_ws"},
		{"beacon-http-wins-over-profile", &implantClient{profile: profile, beacon: true}, endpointState{URL: "https://edge.example", Transport: "edge"}, "beacon_http"},
		{"tcp-before-beacon", &implantClient{profile: profile, beacon: true}, endpointState{URL: "tcp://127.0.0.1:7447"}, "tcp"},
		{"doh-before-beacon", &implantClient{profile: profile, beacon: true}, endpointState{URL: "doh://resolver.example/dns-query"}, "doh"},
	}
	for _, tc := range cases {
		got := selectTransportDriver(tc.client, tc.ep).Name()
		if got != tc.want {
			t.Fatalf("%s: driver=%q, want %q", tc.name, got, tc.want)
		}
	}
}
