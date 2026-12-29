package gateway

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/flynn/noise"
	"github.com/gorilla/websocket"
	"google.golang.org/protobuf/proto"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/dohwire"
	"github.com/cyberstrike/cyberstrike/internal/noisechan"
	"github.com/cyberstrike/cyberstrike/internal/pivot"
	"github.com/cyberstrike/cyberstrike/internal/shaping"
	"github.com/cyberstrike/cyberstrike/internal/store"
	"github.com/cyberstrike/cyberstrike/internal/task"
	"github.com/cyberstrike/cyberstrike/internal/wire"
	"github.com/cyberstrike/cyberstrike/internal/worldmodel"
)

var carrierGateKey = bytes.Repeat([]byte{0x62}, 32)

func newCarrierGateway(t *testing.T) (*Gateway, noise.DHKey, noise.DHKey) {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "carrier.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := store.Migrate(ctx, db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	st := store.New(db)
	t.Cleanup(func() { _ = st.Close() })
	if _, err := db.ExecContext(ctx, `
INSERT INTO listeners (listener_id, name, url, vrf_id, allowed_cidrs_json, status, created_at, updated_at, edge_gate_key)
VALUES ('lis-carrier', 'carrier-test', 'http://127.0.0.1:8080', 'vrf-carrier', '["127.0.0.0/8"]', 'ACTIVE', 1, 1, ?)`, carrierGateKey); err != nil {
		t.Fatalf("insert listener: %v", err)
	}
	serverStatic, err := noisechan.GenerateStatic()
	if err != nil {
		t.Fatal(err)
	}
	clientStatic, err := noisechan.GenerateStatic()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `
INSERT INTO implants (implant_uuid, key_id, static_public_key, listener_id, name, status, profile_json, created_at)
VALUES ('imp-carrier', 'key-carrier', ?, 'lis-carrier', 'carrier-implant', 'ACTIVE', '{}', 1)`, clientStatic.Public); err != nil {
		t.Fatalf("insert implant: %v", err)
	}
	world := worldmodel.New(st)
	eng := task.New(st, world, nil)
	g := New(st, world, eng, staticKeySource{slot: StaticKeySlot{Epoch: 1, Key: serverStatic}}, pivot.NewManager(nil), nil, nil)
	return g, serverStatic, clientStatic
}

func carrierHandshakeFrame(t *testing.T, clientStatic, serverStatic noise.DHKey) ([]byte, *noise.HandshakeState) {
	t.Helper()
	initHS, err := noisechan.NewInitiator(clientStatic, serverStatic.Public)
	if err != nil {
		t.Fatalf("initiator: %v", err)
	}
	checkin, _ := proto.Marshal(&pb.CheckinReport{
		ImplantUuid: "imp-carrier", Hostname: "carrier-host", OsFamily: "linux", Arch: "amd64",
		Username: "alice", SleepSec: 2, JitterPct: 10,
	})
	msg1, _, _, err := initHS.WriteMessage(nil, checkin)
	if err != nil {
		t.Fatalf("write msg1: %v", err)
	}
	hsBytes, _ := proto.Marshal(&pb.HandshakeMessage{NoiseMessage: msg1, KeyEpoch: 1})
	return append([]byte{1}, hsBytes...), initHS
}

func carrierFinishHandshake(t *testing.T, initHS *noise.HandshakeState, hsReply []byte) (*pb.CheckinAck, *noise.CipherState, uint32) {
	t.Helper()
	var hsResp pb.HandshakeMessage
	if err := proto.Unmarshal(hsReply, &hsResp); err != nil {
		t.Fatalf("unmarshal handshake response: %v", err)
	}
	ackPlain, sendCS, _, err := initHS.ReadMessage(nil, hsResp.GetNoiseMessage())
	if err != nil {
		t.Fatalf("complete handshake: %v", err)
	}
	var ack pb.CheckinAck
	if err := proto.Unmarshal(ackPlain, &ack); err != nil {
		t.Fatalf("unmarshal ack: %v", err)
	}
	if ack.GetSessionId() == "" || ack.GetTransportId() == "" {
		t.Fatalf("empty ack: %+v", &ack)
	}
	return &ack, sendCS, hsResp.GetKeyEpoch()
}

func carrierPollFrame(t *testing.T, ack *pb.CheckinAck, sendCS *noise.CipherState, epoch uint32) []byte {
	t.Helper()
	hbPayload, _ := wire.MarshalDeterministic(&pb.ControlMessage{
		Body: &pb.ControlMessage_Heartbeat{Heartbeat: &pb.Heartbeat{SessionId: ack.GetSessionId()}},
	})
	bundle := &pb.FrameBundle{
		Version: wire.BundleVersion,
		Frames: []*pb.Frame{{
			Header: &pb.FrameHeader{
				Version: wire.FrameVersion, Type: pb.FrameType_FRAME_TYPE_CONTROL,
				Priority: pb.FramePriority_FRAME_PRIORITY_P0, Sequence: 1, PayloadSize: uint32(len(hbPayload)),
			},
			Payload: hbPayload,
		}},
	}
	plainBundle, err := wire.EncodeFrameBundle(bundle)
	if err != nil {
		t.Fatalf("encode bundle: %v", err)
	}
	ct, err := noisechan.Seal(sendCS, 1, plainBundle)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	envBytes, _ := proto.Marshal(&pb.SealedEnvelope{KeyEpoch: epoch, Sequence: 1, Ciphertext: ct})
	tid := []byte(ack.GetTransportId())
	frame := make([]byte, 1+2+len(tid)+len(envBytes))
	frame[0] = 2
	binary.BigEndian.PutUint16(frame[1:3], uint16(len(tid)))
	copy(frame[3:], tid)
	copy(frame[3+len(tid):], envBytes)
	return frame
}

func carrierAssertPollReply(t *testing.T, reply []byte) {
	t.Helper()
	var pollEnv pb.SealedEnvelope
	if err := proto.Unmarshal(reply, &pollEnv); err != nil {
		t.Fatalf("unmarshal poll envelope: %v", err)
	}
	if pollEnv.GetSequence() < 1 || len(pollEnv.GetCiphertext()) == 0 {
		t.Fatalf("invalid poll response envelope: %+v", &pollEnv)
	}
}

func writeTCPActionFrame(t *testing.T, conn net.Conn, frame []byte) []byte {
	t.Helper()
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(frame)))
	if _, err := conn.Write(append(hdr[:], frame...)); err != nil {
		t.Fatalf("tcp write: %v", err)
	}
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		t.Fatalf("tcp read length: %v", err)
	}
	reply := make([]byte, binary.BigEndian.Uint32(hdr[:]))
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("tcp read reply: %v", err)
	}
	return reply
}

func TestGatewayTCPCarrierHandshakeAndPoll(t *testing.T) {
	g, serverStatic, clientStatic := newCarrierGateway(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- g.ServeTCP(ctx, ln) }()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	hsFrame, initHS := carrierHandshakeFrame(t, clientStatic, serverStatic)
	reply := writeTCPActionFrame(t, conn, hsFrame)
	if len(reply) == 0 || reply[0] != 0 {
		t.Fatalf("tcp handshake reply prefix = %x", reply)
	}
	ack, sendCS, epoch := carrierFinishHandshake(t, initHS, reply[1:])
	pollReply := writeTCPActionFrame(t, conn, carrierPollFrame(t, ack, sendCS, epoch))
	if len(pollReply) == 0 || pollReply[0] != 0 {
		t.Fatalf("tcp poll reply prefix = %x", pollReply)
	}
	carrierAssertPollReply(t, pollReply[1:])
	// Malformed action frames are rejected without killing the connection loop
	// for other requests: error prefix 0x01 with HTTP status 400.
	badReply := writeTCPActionFrame(t, conn, []byte{2, 0, 0})
	if len(badReply) < 3 || badReply[0] != 1 || binary.BigEndian.Uint16(badReply[1:3]) != http.StatusBadRequest {
		t.Fatalf("bad tcp frame reply = %x", badReply)
	}
	conn.Close()
	cancel()
	ln.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ServeTCP returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ServeTCP did not stop after cancel")
	}
}

func TestGatewayDoHCarrierHandshakeAndPoll(t *testing.T) {
	g, serverStatic, clientStatic := newCarrierGateway(t)
	srv := httptest.NewServer(g)
	defer srv.Close()
	postDoH := func(frame []byte) []byte {
		t.Helper()
		query, err := dohwire.EncodeQuery(frame)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.Post(srv.URL+"/dns-query", "application/dns-message", bytes.NewReader(query))
		if err != nil {
			t.Fatalf("doh post: %v", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/dns-message") {
			t.Fatalf("doh response status=%d type=%q body=%s", resp.StatusCode, resp.Header.Get("Content-Type"), body)
		}
		reply, err := dohwire.DecodeResponse(body)
		if err != nil {
			t.Fatalf("decode doh response: %v", err)
		}
		return reply
	}
	hsFrame, initHS := carrierHandshakeFrame(t, clientStatic, serverStatic)
	reply := postDoH(hsFrame)
	if len(reply) == 0 || reply[0] != 0 {
		t.Fatalf("doh handshake reply prefix = %x", reply)
	}
	ack, sendCS, epoch := carrierFinishHandshake(t, initHS, reply[1:])
	pollReply := postDoH(carrierPollFrame(t, ack, sendCS, epoch))
	if len(pollReply) == 0 || pollReply[0] != 0 {
		t.Fatalf("doh poll reply prefix = %x", pollReply)
	}
	carrierAssertPollReply(t, pollReply[1:])

	// HTTP-level protocol checks.
	resp, err := http.Post(srv.URL+"/dns-query", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("wrong content type status = %d", resp.StatusCode)
	}
	resp, err = http.Post(srv.URL+"/dns-query", "application/dns-message", strings.NewReader("not-dns"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("malformed dns status = %d", resp.StatusCode)
	}
}

func carrierBeaconProfile(t *testing.T) shaping.Profile {
	t.Helper()
	p := shaping.Profile{
		Hosts:   []string{"127.0.0.1"},
		Methods: []string{"POST", "GET"},
		Paths:   []string{"/api/v2/telemetry"},
		Gate: shaping.GateSpec{
			TokenIn: shaping.TokenInHeader, TokenHeader: "X-Request-Trace",
			TokenPrefix: "tr-", WindowSec: 120, SkewSlices: 1,
		},
		Upstream: shaping.UpstreamSpec{
			ExtraFields:        map[string]any{"app": "sync"},
			PassthroughHeaders: []string{"X-CS-Transport"},
		},
		Downstream: shaping.DownstreamSpec{ExtraFields: map[string]any{"ok": true}},
		Chaff:      shaping.ChaffSpec{MinBytes: 8, MaxBytes: 24, Alphabet: shaping.AlphabetAlnum},
	}
	if err := p.Normalize(); err != nil {
		t.Fatal(err)
	}
	return p
}

func insertCarrierBeaconProfile(t *testing.T, g *Gateway, profile shaping.Profile) {
	t.Helper()
	spec, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.store.DB().ExecContext(context.Background(), `
INSERT INTO shaping_profiles (profile_id, version, listener_id, spec_json, active, created_at, updated_at)
VALUES ('carrier-beacon', 1, 'lis-carrier', ?, 1, 1, 1)`, string(spec)); err != nil {
		t.Fatal(err)
	}
}

func TestGatewayBeaconHTTPShaping(t *testing.T) {
	g, serverStatic, clientStatic := newCarrierGateway(t)
	profile := carrierBeaconProfile(t)
	insertCarrierBeaconProfile(t, g, profile)
	srv := httptest.NewServer(g)
	defer srv.Close()

	postShaped := func(body, header map[string]string, payload []byte) (*http.Response, []byte) {
		t.Helper()
		shaped, err := shaping.EncodeRequest(profile, carrierGateKey, "lis-carrier", 1, payload, time.Now().UTC())
		if err != nil {
			t.Fatalf("encode shaped request: %v", err)
		}
		for k, v := range header {
			shaped.Header[k] = v
		}
		req, err := http.NewRequest(shaped.Method, srv.URL+shaped.Path+"?"+shaped.Query, bytes.NewReader(shaped.Body))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = shaped.Host
		for k, v := range shaped.Header {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("shaped request: %v", err)
		}
		defer resp.Body.Close()
		bodyBytes, _ := io.ReadAll(resp.Body)
		return resp, bodyBytes
	}

	hsFrame, initHS := carrierHandshakeFrame(t, clientStatic, serverStatic)
	resp, body := postShaped(nil, nil, hsFrame[1:])
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("beacon handshake status=%d body=%s", resp.StatusCode, body)
	}
	plain, err := shaping.DecodeResponsePayload(profile, body)
	if err != nil {
		t.Fatalf("decode shaped response: %v", err)
	}
	// HTTP beacon mode carries the raw handshake response (no action prefix).
	ack, sendCS, epoch := carrierFinishHandshake(t, initHS, plain)
	pollPayload := carrierPollFrame(t, ack, sendCS, epoch)
	// Strip the 0x02 action prefix/transport ID: beacon HTTP polls are routed
	// by X-CS-Transport and carry the SealedEnvelope as the raw body.
	tidLen := int(binary.BigEndian.Uint16(pollPayload[1:3]))
	tid := string(pollPayload[3 : 3+tidLen])
	envBody := pollPayload[3+tidLen:]
	resp, body = postShaped(nil, map[string]string{"X-CS-Transport": tid}, envBody)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("beacon poll status=%d body=%s", resp.StatusCode, body)
	}
	pollPlain, err := shaping.DecodeResponsePayload(profile, body)
	if err != nil {
		t.Fatalf("decode shaped poll response: %v", err)
	}
	carrierAssertPollReply(t, pollPlain)

	// Unregistered path or missing gate token is rejected.
	badReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/not-shaped", strings.NewReader("{}"))
	badReq.Host = "127.0.0.1"
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown path status = %d", badResp.StatusCode)
	}
	noToken, err := shaping.EncodeRequest(profile, carrierGateKey, "lis-carrier", 1, []byte("x"), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	noToken.Header[profile.Gate.TokenHeader] = "tr-invalid"
	req, _ := http.NewRequest(http.MethodPost, srv.URL+noToken.Path, bytes.NewReader(noToken.Body))
	req.Host = profile.DefaultRequestHost()
	for k, v := range noToken.Header {
		req.Header.Set(k, v)
	}
	badResp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusNotFound {
		t.Fatalf("invalid gate token status = %d, want 404", badResp.StatusCode)
	}
}

func TestGatewayBeaconWebSocketShaping(t *testing.T) {
	g, serverStatic, clientStatic := newCarrierGateway(t)
	profile := carrierBeaconProfile(t)
	insertCarrierBeaconProfile(t, g, profile)
	srv := httptest.NewServer(g)
	defer srv.Close()

	wireFor := func(payload []byte) []byte {
		t.Helper()
		shaped, err := shaping.EncodeRequest(profile, carrierGateKey, "lis-carrier", 1, payload, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		return shaped.Body
	}
	dial := func() *websocket.Conn {
		t.Helper()
		token, _, err := shaping.GenerateGateToken(profile, carrierGateKey, "lis-carrier", 1, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		header := http.Header{}
		header.Set(profile.Gate.TokenHeader, token)
		conn, _, err := websocket.DefaultDialer.Dial("ws://"+strings.TrimPrefix(srv.URL, "http://")+profile.Paths[0], header)
		if err != nil {
			t.Fatalf("beacon ws dial: %v", err)
		}
		return conn
	}
	conn := dial()
	defer conn.Close()
	hsFrame, initHS := carrierHandshakeFrame(t, clientStatic, serverStatic)
	if err := conn.WriteMessage(websocket.BinaryMessage, wireFor(hsFrame)); err != nil {
		t.Fatalf("write shaped handshake: %v", err)
	}
	_, msg, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("read shaped handshake reply: %v", err)
	}
	replyFrame, err := shaping.DecodeResponsePayload(profile, msg)
	if err != nil {
		t.Fatalf("decode shaped ws reply: %v", err)
	}
	if len(replyFrame) == 0 || replyFrame[0] != 0 {
		t.Fatalf("beacon ws handshake reply prefix = %x", replyFrame)
	}
	ack, sendCS, epoch := carrierFinishHandshake(t, initHS, replyFrame[1:])
	if err := conn.WriteMessage(websocket.BinaryMessage, wireFor(carrierPollFrame(t, ack, sendCS, epoch))); err != nil {
		t.Fatalf("write shaped poll: %v", err)
	}
	_, msg, err = conn.ReadMessage()
	if err != nil {
		t.Fatalf("read shaped poll reply: %v", err)
	}
	pollFrame, err := shaping.DecodeResponsePayload(profile, msg)
	if err != nil {
		t.Fatalf("decode shaped ws poll reply: %v", err)
	}
	if len(pollFrame) == 0 || pollFrame[0] != 0 {
		t.Fatalf("beacon ws poll reply prefix = %x", pollFrame)
	}
	carrierAssertPollReply(t, pollFrame[1:])

	// Missing gate token on upgrade is rejected before upgrade.
	_, resp, err := websocket.DefaultDialer.Dial("ws://"+strings.TrimPrefix(srv.URL, "http://")+profile.Paths[0], nil)
	if err == nil || resp == nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unauthenticated beacon ws dial = err %v resp %v", err, resp)
	}
	if resp != nil {
		resp.Body.Close()
	}
}

