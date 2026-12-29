package gateway

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/noisechan"
	"github.com/cyberstrike/cyberstrike/internal/pivot"
	"github.com/cyberstrike/cyberstrike/internal/store"
	"github.com/cyberstrike/cyberstrike/internal/task"
	"github.com/cyberstrike/cyberstrike/internal/wire"
	"github.com/cyberstrike/cyberstrike/internal/worldmodel"
)

type staticKeySource struct{ slot StaticKeySlot }

func (s staticKeySource) HandshakeSlots() []StaticKeySlot               { return []StaticKeySlot{s.slot} }
func (s staticKeySource) ServerKeyAnnouncement() *ServerKeyAnnouncement { return nil }

type wsClientFrame struct {
	conn net.Conn
	br   *bufio.Reader
}

func dialWS(t *testing.T, addr, path string) *wsClientFrame {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	req := "GET " + path + " HTTP/1.1\r\n" +
		"Host: " + addr + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
		"Sec-WebSocket-Version: 13\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatalf("write upgrade: %v", err)
	}
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, "101") {
		t.Fatalf("ws upgrade status=%q err=%v", status, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read headers: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}
	return &wsClientFrame{conn: conn, br: br}
}

func (c *wsClientFrame) sendBinary(t *testing.T, payload []byte) {
	t.Helper()
	var hdr []byte
	hdr = append(hdr, 0x82) // FIN + binary
	n := len(payload)
	switch {
	case n < 126:
		hdr = append(hdr, byte(n)|0x80) // masked
	case n <= 0xFFFF:
		hdr = append(hdr, 126|0x80, byte(n>>8), byte(n))
	default:
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		hdr = append(hdr, 127|0x80)
		hdr = append(hdr, ext[:]...)
	}
	mask := [4]byte{0x12, 0x34, 0x56, 0x78}
	hdr = append(hdr, mask[:]...)
	masked := make([]byte, n)
	for i := range payload {
		masked[i] = payload[i] ^ mask[i%4]
	}
	if _, err := c.conn.Write(append(hdr, masked...)); err != nil {
		t.Fatalf("ws write: %v", err)
	}
}

func (c *wsClientFrame) readBinary(t *testing.T) []byte {
	t.Helper()
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c.br, hdr); err != nil {
		t.Fatalf("ws read hdr: %v", err)
	}
	n := uint64(hdr[1] & 0x7F)
	switch n {
	case 126:
		ext := make([]byte, 2)
		if _, err := io.ReadFull(c.br, ext); err != nil {
			t.Fatalf("ws read len16: %v", err)
		}
		n = uint64(binary.BigEndian.Uint16(ext))
	case 127:
		ext := make([]byte, 8)
		if _, err := io.ReadFull(c.br, ext); err != nil {
			t.Fatalf("ws read len64: %v", err)
		}
		n = binary.BigEndian.Uint64(ext)
	}
	data := make([]byte, n)
	if _, err := io.ReadFull(c.br, data); err != nil {
		t.Fatalf("ws read body: %v", err)
	}
	return data
}

func TestGatewayWebSocketHandshakeAndPoll(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "ws.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := store.Migrate(ctx, db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	st := store.New(db)
	t.Cleanup(func() { _ = st.Close() })

	if _, err := db.ExecContext(ctx, `
INSERT INTO listeners (listener_id, name, url, vrf_id, allowed_cidrs_json, status, created_at, updated_at)
VALUES ('lis-ws', 'ws-test', 'http://127.0.0.1:8080', 'vrf-ws', '["127.0.0.0/8"]', 'ACTIVE', 1, 1)`); err != nil {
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
VALUES ('imp-ws', 'key-ws', ?, 'lis-ws', 'ws-implant', 'ACTIVE', '{}', 1)`, clientStatic.Public); err != nil {
		t.Fatalf("insert implant: %v", err)
	}

	world := worldmodel.New(st)
	eng := task.New(st, world, nil)
	g := New(st, world, eng, staticKeySource{slot: StaticKeySlot{Epoch: 1, Key: serverStatic}}, pivot.NewManager(nil), nil, nil)

	srv := httptest.NewServer(g)
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")

	ws := dialWS(t, addr, "/v1/ws")
	defer ws.conn.Close()

	// 1) WebSocket Noise_IK handshake.
	initHS, err := noisechan.NewInitiator(clientStatic, serverStatic.Public)
	if err != nil {
		t.Fatalf("initiator: %v", err)
	}
	checkin, _ := proto.Marshal(&pb.CheckinReport{
		ImplantUuid: "imp-ws", Hostname: "ws-host", OsFamily: "linux", Arch: "amd64",
		Username: "alice", SleepSec: 2, JitterPct: 10,
	})
	msg1, _, _, err := initHS.WriteMessage(nil, checkin)
	if err != nil {
		t.Fatalf("write msg1: %v", err)
	}
	hsBytes, _ := proto.Marshal(&pb.HandshakeMessage{NoiseMessage: msg1, KeyEpoch: 1})
	ws.sendBinary(t, append([]byte{0x01}, hsBytes...))
	respRaw := ws.readBinary(t)
	if respRaw[0] != 0 {
		t.Fatalf("handshake ws status=%d err=%s", binary.BigEndian.Uint16(respRaw[1:3]), string(respRaw[3:]))
	}
	var hsResp pb.HandshakeMessage
	if err := proto.Unmarshal(respRaw[1:], &hsResp); err != nil {
		t.Fatalf("unmarshal hs resp: %v", err)
	}
	ackPlain, sendCS, _, err := initHS.ReadMessage(nil, hsResp.GetNoiseMessage())
	if err != nil {
		t.Fatalf("read hs resp: %v", err)
	}
	var ack pb.CheckinAck
	if err := proto.Unmarshal(ackPlain, &ack); err != nil {
		t.Fatalf("unmarshal ack: %v", err)
	}
	if ack.GetSessionId() == "" || ack.GetTransportId() == "" {
		t.Fatalf("empty ack fields: %+v", &ack)
	}

	// 2) Poll over the same WebSocket with a heartbeat frame.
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
	envBytes, _ := proto.Marshal(&pb.SealedEnvelope{KeyEpoch: 1, Sequence: 1, Ciphertext: ct})
	tid := []byte(ack.GetTransportId())
	pollFrame := make([]byte, 1+2+len(tid)+len(envBytes))
	pollFrame[0] = 2
	binary.BigEndian.PutUint16(pollFrame[1:3], uint16(len(tid)))
	copy(pollFrame[3:], tid)
	copy(pollFrame[3+len(tid):], envBytes)
	ws.sendBinary(t, pollFrame)

	pollRaw := ws.readBinary(t)
	if pollRaw[0] != 0 {
		t.Fatalf("poll ws status=%d err=%s", binary.BigEndian.Uint16(pollRaw[1:3]), string(pollRaw[3:]))
	}
	var pollEnv pb.SealedEnvelope
	if err := proto.Unmarshal(pollRaw[1:], &pollEnv); err != nil {
		t.Fatalf("unmarshal poll envelope: %v", err)
	}
	if pollEnv.GetSequence() < 1 || len(pollEnv.GetCiphertext()) == 0 {
		t.Fatalf("invalid poll response envelope: %+v", &pollEnv)
	}
}

func TestHandleWSBackhaulPOSTAcceptedWithoutUpgrade(t *testing.T) {
	g := &Gateway{}
	req := httptest.NewRequest(http.MethodPost, "/v1/ws", strings.NewReader("frame"))
	req.Header.Set("X-CS-Backhaul-WS", "1")
	req.Header.Set("X-CS-WS-Action", "bogus")
	rec := httptest.NewRecorder()
	g.handleWS(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "unknown ws action") {
		t.Fatalf("backhaul POST status=%d body=%q, want 400 unknown ws action", rec.Code, rec.Body.String())
	}

	plain := httptest.NewRequest(http.MethodPost, "/v1/ws", strings.NewReader("frame"))
	rec2 := httptest.NewRecorder()
	g.handleWS(rec2, plain)
	if rec2.Code != http.StatusMethodNotAllowed {
		t.Fatalf("plain POST status=%d, want 405", rec2.Code)
	}
}
