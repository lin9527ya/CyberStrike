package gateway

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/dohwire"
)

const (
	tcpCarrierIdleTimeout  = 2 * time.Minute
	tcpCarrierWriteTimeout = 15 * time.Second
	maxCarrierRequestBytes = maxBodyBytes + 64<<10
	maxCarrierReplyBytes   = 8 << 20
)

// processActionFrame executes one carrier action frame (the same binary
// layout as the /v1/ws messages) and returns the framed gateway reply:
//
//	0x01 + HandshakeMessage                         -> handshake
//	0x02 + uint16BE(len(tid)) + tid + SealedEnvelope -> poll
//
// Reply: 0x00 + payload on success, or 0x01 + uint16BE(status) + message.
func (g *Gateway) processActionFrame(ctx context.Context, frame []byte) []byte {
	var out []byte
	status := http.StatusOK
	msg := ""
	if len(frame) == 0 {
		status, msg = http.StatusBadRequest, "empty carrier frame"
	} else {
		switch frame[0] {
		case 1:
			out, status, msg = g.processHandshake(ctx, frame[1:])
		case 2:
			body := frame[1:]
			if len(body) < 2 {
				status, msg = http.StatusBadRequest, "bad transport frame"
				break
			}
			tidLen := int(binary.BigEndian.Uint16(body[:2]))
			if tidLen <= 0 || tidLen > 256 || len(body) < 2+tidLen {
				status, msg = http.StatusBadRequest, "bad transport frame"
				break
			}
			tid := string(body[2 : 2+tidLen])
			out, status, msg = g.processPoll(ctx, tid, body[2+tidLen:])
		default:
			status, msg = http.StatusBadRequest, "unknown carrier action"
		}
	}
	return encodeActionReply(out, status, msg)
}

func encodeActionReply(out []byte, status int, msg string) []byte {
	if status == http.StatusOK {
		reply := make([]byte, 1+len(out))
		reply[0] = 0
		copy(reply[1:], out)
		return reply
	}
	msgBytes := []byte(msg)
	if len(msgBytes) > 2048 {
		msgBytes = msgBytes[:2048]
	}
	reply := make([]byte, 3+len(msgBytes))
	reply[0] = 1
	binary.BigEndian.PutUint16(reply[1:3], uint16(status))
	copy(reply[3:], msgBytes)
	return reply
}

// ServeTCP accepts length-prefixed action-frame carriers on ln and serves
// handshake/poll requests for the lifetime of ctx (or until ln is closed).
func (g *Gateway) ServeTCP(ctx context.Context, ln net.Listener) error {
	if ln == nil {
		return errors.New("gateway: nil tcp carrier listener")
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
		case <-done:
		}
	}()
	defer close(done)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			if ne, ok := err.(net.Error); ok && ne.Temporary() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}
		go g.serveTCPConn(ctx, conn)
	}
}

func (g *Gateway) serveTCPConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	var hdr [4]byte
	for {
		_ = conn.SetReadDeadline(time.Now().Add(tcpCarrierIdleTimeout))
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint32(hdr[:])
		if n == 0 || n > maxCarrierRequestBytes {
			return
		}
		frame := make([]byte, n)
		if _, err := io.ReadFull(conn, frame); err != nil {
			return
		}
		reply := g.processActionFrame(ctx, frame)
		if len(reply) > maxCarrierReplyBytes {
			reply = encodeActionReply(nil, http.StatusInternalServerError, "carrier reply too large")
		}
		var outHdr [4]byte
		binary.BigEndian.PutUint32(outHdr[:], uint32(len(reply)))
		_ = conn.SetWriteDeadline(time.Now().Add(tcpCarrierWriteTimeout))
		if _, err := conn.Write(outHdr[:]); err != nil {
			return
		}
		if _, err := conn.Write(reply); err != nil {
			return
		}
	}
}

// handleDoH serves RFC 8484 application/dns-message requests carrying the same
// action frame layout used by the WebSocket and TCP carriers.
func (g *Gateway) handleDoH(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ct := strings.ToLower(strings.TrimSpace(strings.SplitN(r.Header.Get("Content-Type"), ";", 2)[0]))
	if ct != "application/dns-message" {
		http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxCarrierRequestBytes))
	if err != nil {
		http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
		return
	}
	id, frame, err := dohwire.DecodeQuery(body)
	if err != nil {
		http.Error(w, "bad dns message", http.StatusBadRequest)
		return
	}
	reply := g.processActionFrame(r.Context(), frame)
	wire, err := dohwire.EncodeResponse(id, reply)
	if err != nil {
		http.Error(w, "dns response too large", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(wire)
}
