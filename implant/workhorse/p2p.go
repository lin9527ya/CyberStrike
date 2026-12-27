//go:build !ghost

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

// p2pRelayHub keeps parent-side TCP listeners alive for the implant lifetime.
type p2pRelayHub struct {
	mu        sync.Mutex
	listeners map[string]net.Listener
}

var relayHub = &p2pRelayHub{listeners: make(map[string]net.Listener)}

func (h *p2pRelayHub) start(listenAddr, target string) (string, error) {
	if _, _, err := net.SplitHostPort(listenAddr); err != nil {
		return "", fmt.Errorf("bad listen address: %w", err)
	}
	if _, _, err := net.SplitHostPort(target); err != nil {
		return "", fmt.Errorf("bad target address: %w", err)
	}
	h.mu.Lock()
	if _, exists := h.listeners[listenAddr]; exists {
		h.mu.Unlock()
		return "", errors.New("p2p listener already exists on " + listenAddr)
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		h.mu.Unlock()
		return "", err
	}
	h.listeners[listenAddr] = ln
	h.mu.Unlock()
	go h.acceptLoop(ln, target)
	return ln.Addr().String(), nil
}

func (h *p2pRelayHub) acceptLoop(ln net.Listener, target string) {
	for {
		client, err := ln.Accept()
		if err != nil {
			return
		}
		go relayConn(client, target)
	}
}

// relayConn forwards raw bytes; it never parses or decrypts child traffic.
func relayConn(client net.Conn, target string) {
	defer client.Close()
	upstream, err := net.DialTimeout("tcp", target, 10*time.Second)
	if err != nil {
		return
	}
	defer upstream.Close()
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, client)
		closeWriteHalf(upstream)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, upstream)
		closeWriteHalf(client)
		done <- struct{}{}
	}()
	<-done
	select {
	case <-done:
	case <-time.After(2 * time.Minute):
	}
}

func closeWriteHalf(c net.Conn) {
	if tcp, ok := c.(*net.TCPConn); ok {
		_ = tcp.CloseWrite()
	}
}

func runP2PListen(params map[string]json.RawMessage) (capabilityResult, error) {
	listenAddr, err := stringParam(params, "listen", "")
	if err != nil {
		return capabilityResult{}, err
	}
	target, err := stringParam(params, "target", "")
	if err != nil {
		return capabilityResult{}, err
	}
	transport, err := stringParam(params, "transport", "tcp")
	if err != nil {
		return capabilityResult{}, err
	}
	if strings.TrimSpace(listenAddr) == "" {
		return capabilityResult{}, fmt.Errorf("%w: listen is required", errInvalidParams)
	}
	switch strings.ToLower(strings.TrimSpace(transport)) {
	case "", "tcp":
		if strings.TrimSpace(target) == "" {
			return capabilityResult{}, fmt.Errorf("%w: target is required for transport=tcp", errInvalidParams)
		}
		actual, err := relayHub.start(listenAddr, target)
		if err != nil {
			return capabilityResult{}, err
		}
		return capabilityResult{
			msg:      &pb.P2PListenResult{ListenAddr: actual, Target: target},
			typeName: "cyberstrike.v1.P2PListenResult",
		}, nil
	case "relay", "l3":
		actual, err := l3Relays.startTCP(listenAddr)
		if err != nil {
			return capabilityResult{}, err
		}
		return capabilityResult{
			msg:      &pb.P2PListenResult{ListenAddr: actual, Target: "l3-relay"},
			typeName: "cyberstrike.v1.P2PListenResult",
		}, nil
	case "smb", "pipe":
		actual, err := l3Relays.startSMB(listenAddr)
		if err != nil {
			return capabilityResult{}, err
		}
		return capabilityResult{
			msg:      &pb.P2PListenResult{ListenAddr: actual, Target: "smb-named-pipe"},
			typeName: "cyberstrike.v1.P2PListenResult",
		}, nil
	default:
		return capabilityResult{}, fmt.Errorf("%w: unsupported p2p transport %q", errInvalidParams, transport)
	}
}
