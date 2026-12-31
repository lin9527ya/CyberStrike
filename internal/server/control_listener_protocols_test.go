package server

import (
	"database/sql"
	"net"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func listenerTestDialOK(addr string) bool {
	conn, err := net.DialTimeout("tcp", addr, 300*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func TestListenerCreateProtocolKindsAndBindings(t *testing.T) {
	env := newWebTestEnv(t)
	mgr := installTestImplantListeners(t, env)
	mgr.SetTCPCarrier(acceptAndCloseTCP, nil)
	cs := NewControlServer(env.app)
	ctx := crudAuthContext(t, env)

	cases := []struct {
		scheme, wantKind string
		local            bool
	}{
		{"http", "HTTP", true},
		{"ws", "WS", true},
		{"doh+http", "DOH+HTTP", true},
		{"tcp", "TCP", true},
		{"https", "HTTPS", false},
		{"wss", "WSS", false},
		{"doh", "DOH", false},
		{"dohs", "DOHS", false},
	}
	ids := map[string]string{}
	addrByScheme := map[string]string{}
	for i, tc := range cases {
		addr := freeLoopbackAddr(t)
		raw := tc.scheme + "://" + addr
		if i == 0 {
			raw = "HTTP://" + addr // scheme is canonicalized to lower case
		}
		created, err := cs.CreateListener(ctx, &pb.CreateListenerRequest{
			Name: "proto-" + tc.scheme, Url: raw, VrfId: "vrf-lab", AllowedCidrs: []string{"127.0.0.0/8"},
		})
		if err != nil {
			t.Fatalf("create %s listener: %v", tc.scheme, err)
		}
		l := created.GetListener()
		if l.GetKind() != tc.wantKind {
			t.Fatalf("create %s kind = %q, want %q", tc.scheme, l.GetKind(), tc.wantKind)
		}
		if wantURL := tc.scheme + "://" + addr; l.GetUrl() != wantURL {
			t.Fatalf("create %s url = %q, want %q", tc.scheme, l.GetUrl(), wantURL)
		}
		if tc.local {
			reachable := loopbackReachable(addr)
			if tc.scheme == "tcp" {
				reachable = listenerTestDialOK(addr)
			}
			if !reachable {
				t.Fatalf("%s listener %s did not bind its local socket", tc.scheme, addr)
			}
		} else if loopbackReachable(addr) {
			t.Fatalf("%s listener %s unexpectedly bound a local socket", tc.scheme, addr)
		}
		ids[tc.scheme] = l.GetListenerId()
		addrByScheme[tc.scheme] = addr
	}

	// ListListeners returns persisted protocol kinds and repairs legacy HTTP
	// rows whose advertised URL is actually https://.
	now := time.Now().UTC().UnixMilli()
	if err := env.app.store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
INSERT INTO listeners (listener_id, name, kind, url, vrf_id, allowed_cidrs_json, status, created_at, updated_at)
VALUES ('legacy-https', 'legacy-https', 'HTTP', 'https://edge.example.test', 'vrf-lab', '["127.0.0.0/8"]', 'ACTIVE', ?, ?)`, now, now)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	listed, err := cs.ListListeners(ctx, &pb.ListListenersRequest{})
	if err != nil {
		t.Fatalf("list listeners: %v", err)
	}
	kinds := map[string]string{}
	for _, l := range listed.GetListeners() {
		kinds[l.GetListenerId()] = l.GetKind()
	}
	for scheme, id := range ids {
		want := strings.ToUpper(scheme)
		if scheme == "doh+http" {
			want = "DOH+HTTP"
		}
		if kinds[id] != want {
			t.Fatalf("listed kind for %s = %q, want %q", scheme, kinds[id], want)
		}
	}
	if kinds["legacy-https"] != "HTTPS" {
		t.Fatalf("legacy https row listed kind = %q, want HTTPS", kinds["legacy-https"])
	}

	// Deleting a TCP listener releases its dynamically bound raw TCP socket.
	if _, err := cs.DeleteListener(ctx, &pb.DeleteListenerRequest{ListenerId: ids["tcp"]}); err != nil {
		t.Fatalf("delete tcp listener: %v", err)
	}
	if !waitDialRefused(addrByScheme["tcp"]) {
		t.Fatalf("tcp listener %s still reachable after delete", addrByScheme["tcp"])
	}
}

func TestListenerUpdateProtocolSwitchSameAddress(t *testing.T) {
	env := newWebTestEnv(t)
	mgr := installTestImplantListeners(t, env)
	mgr.SetTCPCarrier(acceptAndCloseTCP, nil)
	cs := NewControlServer(env.app)
	ctx := crudAuthContext(t, env)
	addr := freeLoopbackAddr(t)
	scope := []string{"127.0.0.0/8"}

	created, err := cs.CreateListener(ctx, &pb.CreateListenerRequest{
		Name: "switch", Url: "http://" + addr, VrfId: "vrf-lab", AllowedCidrs: scope,
	})
	if err != nil {
		t.Fatalf("create http listener: %v", err)
	}
	id := created.GetListener().GetListenerId()
	update := func(rawURL, wantKind string) {
		t.Helper()
		resp, err := cs.UpdateListener(ctx, &pb.UpdateListenerRequest{
			ListenerId: id, Name: "switch", Url: rawURL, AllowedCidrs: scope,
		})
		if err != nil {
			t.Fatalf("update to %s: %v", rawURL, err)
		}
		if resp.GetListener().GetKind() != wantKind {
			t.Fatalf("update to %s kind=%q, want %q", rawURL, resp.GetListener().GetKind(), wantKind)
		}
	}

	// HTTP -> WS on the same address reuses the shared HTTP gateway socket.
	update("ws://"+addr, "WS")
	if !loopbackReachable(addr) {
		t.Fatalf("HTTP socket closed during http->ws switch on %s", addr)
	}
	// WS -> TCP on the same address swaps the socket transport.
	update("tcp://"+addr, "TCP")
	if !listenerTestDialOK(addr) {
		t.Fatalf("tcp listener not bound after ws->tcp switch on %s", addr)
	}
	// TCP -> HTTP on the same address swaps back.
	update("http://"+addr, "HTTP")
	if !loopbackReachable(addr) {
		t.Fatalf("http listener not bound after tcp->http switch on %s", addr)
	}
	// HTTP -> HTTPS (advertised-only) releases the local socket.
	update("https://"+addr, "HTTPS")
	if !waitDialRefused(addr) {
		t.Fatalf("local socket %s still bound after http->https switch", addr)
	}
	// HTTPS -> WS binds the shared HTTP socket again.
	update("ws://"+addr, "WS")
	if !loopbackReachable(addr) {
		t.Fatalf("ws listener not bound after https->ws switch on %s", addr)
	}

	// Switching one of two listeners sharing an address to a different
	// transport is refused without disturbing the shared HTTP socket.
	shared := freeLoopbackAddr(t)
	first, err := cs.CreateListener(ctx, &pb.CreateListenerRequest{
		Name: "shared-http", Url: "http://" + shared, VrfId: "vrf-lab", AllowedCidrs: scope,
	})
	if err != nil {
		t.Fatalf("create shared http listener: %v", err)
	}
	if _, err := cs.CreateListener(ctx, &pb.CreateListenerRequest{
		Name: "shared-ws", Url: "ws://" + shared, VrfId: "vrf-lab", AllowedCidrs: scope,
	}); err != nil {
		t.Fatalf("create shared ws listener: %v", err)
	}
	_, err = cs.UpdateListener(ctx, &pb.UpdateListenerRequest{
		ListenerId: first.GetListener().GetListenerId(), Name: "shared-http", Url: "tcp://" + shared, AllowedCidrs: scope,
	})
	mustStatus(t, err, codes.FailedPrecondition, "different protocol")
	if !loopbackReachable(shared) {
		t.Fatalf("shared HTTP socket %s disturbed by refused switch", shared)
	}
}

func TestListenerCreateDNSDynamicBindingAndDelete(t *testing.T) {
	env := newWebTestEnv(t)
	mgr := installTestImplantListeners(t, env)
	mgr.SetDNSCarrier(echoTestDNSUDP, echoTestDNSTCP, nil, nil)
	cs := NewControlServer(env.app)
	ctx := crudAuthContext(t, env)
	addr := freeLoopbackAddr(t)
	raw := "dns://" + addr + "/t.example.test"
	created, err := cs.CreateListener(ctx, &pb.CreateListenerRequest{
		Name: "proto-dns", Url: raw, VrfId: "vrf-lab", AllowedCidrs: []string{"127.0.0.0/8"},
	})
	if err != nil {
		t.Fatalf("create dns listener: %v", err)
	}
	l := created.GetListener()
	if l.GetKind() != "DNS" || l.GetUrl() != raw {
		t.Fatalf("dns listener = kind %q url %q", l.GetKind(), l.GetUrl())
	}
	udpConn, err := net.DialTimeout("udp", addr, time.Second)
	if err != nil {
		t.Fatalf("dial dns udp: %v", err)
	}
	_ = udpConn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := udpConn.Write([]byte("dns-probe")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, err := udpConn.Read(buf)
	if err != nil || string(buf[:n]) != "dns-probe" {
		t.Fatalf("dns udp echo = %q, %v", buf[:n], err)
	}
	_ = udpConn.Close()
	if !listenerTestDialOK(addr) {
		t.Fatal("dns tcp socket not bound")
	}
	listed, err := cs.ListListeners(ctx, &pb.ListListenersRequest{})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, item := range listed.GetListeners() {
		if item.GetListenerId() == l.GetListenerId() {
			found = item.GetKind() == "DNS"
		}
	}
	if !found {
		t.Fatal("listed dns listener missing or wrong kind")
	}
	if _, err := cs.DeleteListener(ctx, &pb.DeleteListenerRequest{ListenerId: l.GetListenerId()}); err != nil {
		t.Fatalf("delete dns listener: %v", err)
	}
	if !waitDialRefused(addr) {
		t.Fatalf("dns tcp listener %s still reachable after delete", addr)
	}
	udpBind, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatalf("dns udp socket %s not released after delete: %v", addr, err)
	}
	_ = udpBind.Close()
}
