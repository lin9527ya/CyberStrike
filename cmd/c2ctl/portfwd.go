package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

var portfwdFlags struct {
	session string
	listen  string
	target  string
	bind    string
	local   string
	reverse bool
	socks   bool
}

var portfwdCmd = &cobra.Command{
	Use:   "portfwd",
	Short: "Local, remote (reverse) and reverse-SOCKS port forwarding through an implant session",
	Long: "Local forward:  c2ctl portfwd --session <id> --listen 127.0.0.1:8080 --target 10.0.0.5:80\n" +
		"Remote forward: c2ctl portfwd --session <id> --reverse --bind 127.0.0.1:8080 --local 127.0.0.1:3000\n" +
		"Reverse SOCKS5: c2ctl portfwd --session <id> --reverse --bind 127.0.0.1:1080 --socks\n" +
		"All traffic rides the existing Noise_IK session and L3 pivot credit-window stream multiplexer.",
	RunE: func(cmd *cobra.Command, args []string) error {
		sessionID := strings.TrimSpace(portfwdFlags.session)
		if sessionID == "" {
			return errors.New("--session is required")
		}
		if portfwdFlags.reverse {
			if strings.TrimSpace(portfwdFlags.bind) == "" {
				return errors.New("--reverse requires --bind host:port")
			}
			if portfwdFlags.socks && strings.TrimSpace(portfwdFlags.local) != "" {
				return errors.New("--socks and --local are mutually exclusive")
			}
			if !portfwdFlags.socks && strings.TrimSpace(portfwdFlags.local) == "" {
				return errors.New("--reverse requires --local host:port or --socks")
			}
			bh, bp, err := parseHostPort(portfwdFlags.bind)
			if err != nil {
				return fmt.Errorf("--bind: %w", err)
			}
			if !portfwdFlags.socks {
				if _, _, err := parseHostPort(portfwdFlags.local); err != nil {
					return fmt.Errorf("--local: %w", err)
				}
			}
			return runReversePortForward(sessionID, bh, bp)
		}
		if strings.TrimSpace(portfwdFlags.listen) == "" || strings.TrimSpace(portfwdFlags.target) == "" {
			return errors.New("--listen and --target are required (or use --reverse)")
		}
		if _, _, err := parseHostPort(portfwdFlags.listen); err != nil {
			return fmt.Errorf("--listen: %w", err)
		}
		th, tp, err := parseHostPort(portfwdFlags.target)
		if err != nil {
			return fmt.Errorf("--target: %w", err)
		}
		return runLocalPortForward(sessionID, th, tp)
	},
}

func init() {
	rootCmd.AddCommand(portfwdCmd)
	portfwdCmd.Flags().StringVar(&portfwdFlags.session, "session", "", "session id used as the pivot (required)")
	portfwdCmd.Flags().StringVar(&portfwdFlags.listen, "listen", "", "local listen address for local forward (e.g. 127.0.0.1:8080)")
	portfwdCmd.Flags().StringVar(&portfwdFlags.target, "target", "", "target host:port reached from the implant for local forward")
	portfwdCmd.Flags().BoolVar(&portfwdFlags.reverse, "reverse", false, "reverse port forward: implant listens on --bind and relays inbound connections back to the operator")
	portfwdCmd.Flags().StringVar(&portfwdFlags.bind, "bind", "", "implant-side bind host:port for --reverse")
	portfwdCmd.Flags().StringVar(&portfwdFlags.local, "local", "", "operator-local host:port destination for --reverse")
	portfwdCmd.Flags().BoolVar(&portfwdFlags.socks, "socks", false, "reverse SOCKS5 server: operator handles SOCKS5 on each accepted --bind connection and routes via the same session")
}

func parseHostPort(raw string) (string, uint16, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil {
		return "", 0, err
	}
	if host == "" {
		return "", 0, errors.New("host is required")
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return "", 0, errors.New("port must be 1..65535")
	}
	return host, uint16(port), nil
}

func runLocalPortForward(sessionID, targetHost string, targetPort uint16) error {
	client, conn, creds, err := connect()
	if err != nil {
		return err
	}
	defer conn.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	authCtx := authenticatedContext(ctx, creds)

	ln, err := net.Listen("tcp", portfwdFlags.listen)
	if err != nil {
		return fmt.Errorf("listen %s: %w", portfwdFlags.listen, err)
	}
	defer ln.Close()
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	fmt.Printf("local forward listening on %s -> %s:%d via session %s\n",
		ln.Addr().String(), targetHost, targetPort, sessionID)
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go func(c net.Conn) {
			defer c.Close()
			stream, err := openForwardTunnel(authCtx, client, sessionID, targetHost, targetPort)
			if err != nil {
				fmt.Fprintf(os.Stderr, "portfwd: open %s:%d failed: %v\n", targetHost, targetPort, err)
				return
			}
			if err := bridgeConnWithTunnel(authCtx, stream, c); err != nil && ctx.Err() == nil {
				fmt.Fprintf(os.Stderr, "portfwd: connection error: %v\n", err)
			}
		}(c)
	}
}

type reverseTunnelSender struct {
	mu     sync.Mutex
	stream pb.ControlService_TunnelClient
}

func (s *reverseTunnelSender) send(req *pb.TunnelRequest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stream.Send(req)
}

func (s *reverseTunnelSender) closeStream(id uint32, reset bool) {
	_ = s.send(&pb.TunnelRequest{Body: &pb.TunnelRequest_Close{
		Close: &pb.TunnelClose{IsReset: reset, StreamId: id},
	}})
}

func openReverseTunnel(ctx context.Context, client pb.ControlServiceClient, sessionID, bindHost string, bindPort uint16) (pb.ControlService_TunnelClient, *reverseTunnelSender, error) {
	stream, err := client.Tunnel(ctx)
	if err != nil {
		return nil, nil, err
	}
	if err := stream.Send(&pb.TunnelRequest{Body: &pb.TunnelRequest_Open{Open: &pb.TunnelOpen{
		SessionId: sessionID, Reverse: true, BindHost: bindHost, BindPort: uint32(bindPort),
	}}}); err != nil {
		return nil, nil, err
	}
	resp, err := stream.Recv()
	if err != nil {
		return nil, nil, err
	}
	open := resp.GetOpen()
	if open == nil || !open.GetOk() {
		if open != nil {
			return nil, nil, fmt.Errorf("reverse tunnel open failed: %s", open.GetError())
		}
		return nil, nil, errors.New("reverse tunnel open failed: unexpected response")
	}
	return stream, &reverseTunnelSender{stream: stream}, nil
}

type reverseClientStream struct {
	id        uint32
	data      chan []byte
	closed    chan struct{}
	closeOnce sync.Once
	reset     atomic.Bool
	sender    *reverseTunnelSender
}

func newReverseClientStream(id uint32, sender *reverseTunnelSender) *reverseClientStream {
	return &reverseClientStream{id: id, data: make(chan []byte, 64), closed: make(chan struct{}), sender: sender}
}

func (s *reverseClientStream) deliver(data []byte) {
	cp := append([]byte(nil), data...)
	select {
	case s.data <- cp:
	case <-s.closed:
	}
}

func (s *reverseClientStream) markClosed(reset bool) {
	s.reset.Store(reset)
	s.closeOnce.Do(func() { close(s.closed) })
}

func (s *reverseClientStream) sendData(data []byte) error {
	return s.sender.send(&pb.TunnelRequest{Body: &pb.TunnelRequest_Data{
		Data: &pb.TunnelData{Data: data, StreamId: s.id},
	}})
}

func (s *reverseClientStream) sendClose(reset bool) error {
	return s.sender.send(&pb.TunnelRequest{Body: &pb.TunnelRequest_Close{
		Close: &pb.TunnelClose{IsReset: reset, StreamId: s.id},
	}})
}

type reverseTunnelMsg struct {
	resp *pb.TunnelResponse
	err  error
}

func runReversePortForward(sessionID, bindHost string, bindPort uint16) error {
	client, conn, creds, err := connect()
	if err != nil {
		return err
	}
	defer conn.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	authCtx := authenticatedContext(ctx, creds)

	stream, sender, err := openReverseTunnel(authCtx, client, sessionID, bindHost, bindPort)
	if err != nil {
		return err
	}
	if portfwdFlags.socks {
		fmt.Printf("reverse SOCKS5 listener bound on implant %s:%d via session %s\n", bindHost, bindPort, sessionID)
	} else {
		fmt.Printf("remote forward bound on implant %s:%d -> operator %s via session %s\n",
			bindHost, bindPort, portfwdFlags.local, sessionID)
	}

	recvCh := make(chan reverseTunnelMsg, 16)
	go func() {
		for {
			resp, rerr := stream.Recv()
			select {
			case recvCh <- reverseTunnelMsg{resp: resp, err: rerr}:
			case <-authCtx.Done():
				return
			}
			if rerr != nil {
				return
			}
		}
	}()

	streams := map[uint32]*reverseClientStream{}
	handlerDone := make(chan uint32, 16)
	cleanup := func() {
		for id, rcs := range streams {
			_ = rcs.sendClose(true)
			rcs.markClosed(true)
			delete(streams, id)
		}
	}
	defer cleanup()

	for {
		select {
		case <-authCtx.Done():
			return nil
		case id := <-handlerDone:
			if rcs := streams[id]; rcs != nil {
				_ = rcs.sendClose(true)
				rcs.markClosed(true)
				delete(streams, id)
			}
		case msg := <-recvCh:
			if msg.err != nil {
				if errors.Is(msg.err, io.EOF) || authCtx.Err() != nil {
					return nil
				}
				return msg.err
			}
			resp := msg.resp
			switch body := resp.Body.(type) {
			case *pb.TunnelResponse_Open:
				open := body.Open
				if !open.GetAccepted() {
					if !open.GetOk() {
						return fmt.Errorf("reverse tunnel closed: %s", open.GetError())
					}
					continue
				}
				id := open.GetStreamId()
				if _, exists := streams[id]; exists {
					continue
				}
				rcs := newReverseClientStream(id, sender)
				streams[id] = rcs
				if portfwdFlags.socks {
					go func(id uint32, rcs *reverseClientStream) {
						defer func() { handlerDone <- id }()
						if err := handleReverseSocks(authCtx, client, sessionID, rcs); err != nil && authCtx.Err() == nil {
							fmt.Fprintf(os.Stderr, "portfwd socks stream %d: %v\n", id, err)
						}
					}(id, rcs)
				} else {
					go func(id uint32, rcs *reverseClientStream) {
						defer func() { handlerDone <- id }()
						if err := handleReverseForward(authCtx, portfwdFlags.local, rcs); err != nil && authCtx.Err() == nil {
							fmt.Fprintf(os.Stderr, "portfwd stream %d: %v\n", id, err)
						}
					}(id, rcs)
				}
			case *pb.TunnelResponse_Data:
				id := body.Data.GetStreamId()
				if rcs := streams[id]; rcs != nil {
					rcs.deliver(body.Data.GetData())
				}
			case *pb.TunnelResponse_Close:
				id := body.Close.GetStreamId()
				if rcs := streams[id]; rcs != nil {
					rcs.markClosed(body.Close.GetIsReset())
					delete(streams, id)
				}
			case *pb.TunnelResponse_Error:
				id := body.Error.GetStreamId()
				if rcs := streams[id]; rcs != nil {
					rcs.markClosed(true)
					delete(streams, id)
				}
				if id == 0 {
					return fmt.Errorf("reverse tunnel error %s: %s", body.Error.GetCode(), body.Error.GetMessage())
				}
			}
		}
	}
}

func handleReverseForward(ctx context.Context, localAddr string, rcs *reverseClientStream) error {
	local, err := net.DialTimeout("tcp", strings.TrimSpace(localAddr), 10*time.Second)
	if err != nil {
		_ = rcs.sendClose(true)
		return err
	}
	defer local.Close()
	type localRead struct {
		data []byte
		err  error
	}
	readCh := make(chan localRead, 16)
	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, rerr := local.Read(buf)
			if n > 0 {
				data := append([]byte(nil), buf[:n]...)
				select {
				case readCh <- localRead{data: data}:
				case <-ctx.Done():
					return
				}
			}
			if rerr != nil {
				select {
				case readCh <- localRead{err: rerr}:
				case <-ctx.Done():
				}
				return
			}
		}
	}()
	for {
		select {
		case <-ctx.Done():
			_ = rcs.sendClose(true)
			return ctx.Err()
		case <-rcs.closed:
			_ = local.Close()
			return nil
		case data := <-rcs.data:
			if _, werr := local.Write(data); werr != nil {
				_ = rcs.sendClose(true)
				return werr
			}
		case rr := <-readCh:
			if len(rr.data) > 0 {
				if serr := rcs.sendData(rr.data); serr != nil {
					return serr
				}
			}
			if rr.err != nil {
				reset := !errors.Is(rr.err, io.EOF)
				_ = rcs.sendClose(reset)
				if reset {
					return rr.err
				}
				// Local side half-closed; keep forwarding implant->local
				// until the reverse stream closes or ctx ends.
				readCh = nil
			}
		}
	}
}

// reverseStreamConn adapts one reverse-multiplexed stream to net.Conn so the
// existing SOCKS5 server helpers and tunnel bridge can be reused unchanged.
type reverseStreamConn struct {
	ctx   context.Context
	rcs   *reverseClientStream
	mu    sync.Mutex
	buf   []byte
	ended bool
	reset bool
}

func newReverseStreamConn(ctx context.Context, rcs *reverseClientStream) *reverseStreamConn {
	return &reverseStreamConn{ctx: ctx, rcs: rcs}
}

func (c *reverseStreamConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(c.buf) == 0 {
		if c.ended {
			if c.reset {
				return 0, io.ErrUnexpectedEOF
			}
			return 0, io.EOF
		}
		select {
		case data := <-c.rcs.data:
			c.buf = append(c.buf, data...)
		case <-c.rcs.closed:
			c.ended = true
			c.reset = c.rcs.reset.Load()
			for {
				select {
				case data := <-c.rcs.data:
					c.buf = append(c.buf, data...)
					continue
				default:
				}
				break
			}
			if len(c.buf) == 0 {
				if c.reset {
					return 0, io.ErrUnexpectedEOF
				}
				return 0, io.EOF
			}
		case <-c.ctx.Done():
			return 0, c.ctx.Err()
		}
	}
	n := copy(p, c.buf)
	c.buf = c.buf[n:]
	return n, nil
}

func (c *reverseStreamConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := c.rcs.sendData(append([]byte(nil), p...)); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *reverseStreamConn) Close() error { return nil }
func (c *reverseStreamConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4zero, Port: 0}
}
func (c *reverseStreamConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4zero, Port: 0}
}
func (c *reverseStreamConn) SetDeadline(time.Time) error      { return nil }
func (c *reverseStreamConn) SetReadDeadline(time.Time) error  { return nil }
func (c *reverseStreamConn) SetWriteDeadline(time.Time) error { return nil }

func handleReverseSocks(ctx context.Context, client pb.ControlServiceClient, sessionID string, rcs *reverseClientStream) error {
	conn := newReverseStreamConn(ctx, rcs)
	if err := socksHandshake(conn); err != nil {
		_ = rcs.sendClose(true)
		return err
	}
	host, port, replyCode, err := socksReadConnect(conn)
	if err != nil {
		if replyCode != 0 {
			_ = socksReply(conn, replyCode)
		}
		_ = rcs.sendClose(true)
		return err
	}
	forward, err := openForwardTunnel(ctx, client, sessionID, host, port)
	if err != nil {
		_ = socksReply(conn, 0x05)
		_ = rcs.sendClose(true)
		return err
	}
	if err := socksReply(conn, 0x00); err != nil {
		_ = rcs.sendClose(true)
		return err
	}
	err = bridgeConnWithTunnel(ctx, forward, conn)
	_ = rcs.sendClose(true)
	return err
}
