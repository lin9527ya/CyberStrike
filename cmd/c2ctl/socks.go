package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

var socksFlags struct {
	listen  string
	session string
}

var socksCmd = &cobra.Command{
	Use:   "socks",
	Short: "Run a local SOCKS5 proxy tunneled through one session",
	RunE: func(cmd *cobra.Command, args []string) error {
		if socksFlags.session == "" {
			return errors.New("--session is required")
		}
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		authCtx := authenticatedContext(ctx, creds)

		ln, err := net.Listen("tcp", socksFlags.listen)
		if err != nil {
			return fmt.Errorf("listen %s: %w", socksFlags.listen, err)
		}
		defer ln.Close()
		go func() {
			<-ctx.Done()
			_ = ln.Close()
		}()
		fmt.Printf("SOCKS5 listening on %s via session %s\n", ln.Addr().String(), socksFlags.session)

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
				if err := proxySOCKSConn(authCtx, client, socksFlags.session, c); err != nil && ctx.Err() == nil {
					fmt.Fprintf(os.Stderr, "socks: connection error: %v\n", err)
				}
			}(c)
		}
	},
}

func init() {
	rootCmd.AddCommand(socksCmd)
	socksCmd.Flags().StringVar(&socksFlags.listen, "listen", "127.0.0.1:1080", "local SOCKS5 listen address")
	socksCmd.Flags().StringVar(&socksFlags.session, "session", "", "session id used as the pivot")
}

func openForwardTunnel(ctx context.Context, client pb.ControlServiceClient, sessionID, host string, port uint16) (pb.ControlService_TunnelClient, error) {
	stream, err := client.Tunnel(ctx)
	if err != nil {
		return nil, err
	}
	if err := stream.Send(&pb.TunnelRequest{Body: &pb.TunnelRequest_Open{
		Open: &pb.TunnelOpen{SessionId: sessionID, Host: host, Port: uint32(port)},
	}}); err != nil {
		return nil, err
	}
	resp, err := stream.Recv()
	if err != nil {
		return nil, err
	}
	open := resp.GetOpen()
	if open == nil || !open.GetOk() {
		if open != nil {
			return nil, fmt.Errorf("tunnel open failed: %s", open.GetError())
		}
		return nil, errors.New("tunnel open failed: unexpected response")
	}
	return stream, nil
}

// bridgeConnWithTunnel carries bytes between one local net.Conn and an
// already-opened forward Tunnel stream until either side closes or ctx ends.
func bridgeConnWithTunnel(ctx context.Context, stream pb.ControlService_TunnelClient, conn net.Conn) error {
	type connRead struct {
		data []byte
		err  error
	}
	readCh := make(chan connRead, 16)
	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, rerr := conn.Read(buf)
			if n > 0 {
				data := append([]byte(nil), buf[:n]...)
				select {
				case readCh <- connRead{data: data}:
				case <-ctx.Done():
					return
				}
			}
			if rerr != nil {
				select {
				case readCh <- connRead{err: rerr}:
				case <-ctx.Done():
				}
				return
			}
		}
	}()
	recvDone := make(chan error, 1)
	go func() {
		for {
			resp, err := stream.Recv()
			if err != nil {
				recvDone <- err
				return
			}
			switch body := resp.Body.(type) {
			case *pb.TunnelResponse_Data:
				if _, err := conn.Write(body.Data.GetData()); err != nil {
					recvDone <- err
					return
				}
			case *pb.TunnelResponse_Close:
				recvDone <- nil
				return
			case *pb.TunnelResponse_Error:
				recvDone <- fmt.Errorf("tunnel error %s: %s", body.Error.GetCode(), body.Error.GetMessage())
				return
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			_ = stream.Send(&pb.TunnelRequest{Body: &pb.TunnelRequest_Close{
				Close: &pb.TunnelClose{IsReset: true},
			}})
			return ctx.Err()
		case err := <-recvDone:
			return err
		case rr := <-readCh:
			if len(rr.data) > 0 {
				if err := stream.Send(&pb.TunnelRequest{Body: &pb.TunnelRequest_Data{
					Data: &pb.TunnelData{Data: rr.data},
				}}); err != nil {
					return err
				}
			}
			if rr.err != nil {
				reset := !errors.Is(rr.err, io.EOF)
				_ = stream.Send(&pb.TunnelRequest{Body: &pb.TunnelRequest_Close{
					Close: &pb.TunnelClose{IsReset: reset},
				}})
				readCh = nil
			}
		}
	}
}

func proxySOCKSConn(ctx context.Context, client pb.ControlServiceClient, sessionID string, conn net.Conn) error {
	if err := socksHandshake(conn); err != nil {
		return err
	}
	host, port, replyCode, err := socksReadConnect(conn)
	if err != nil {
		if replyCode != 0 {
			_ = socksReply(conn, replyCode)
		}
		return err
	}
	stream, err := openForwardTunnel(ctx, client, sessionID, host, port)
	if err != nil {
		_ = socksReply(conn, 0x05)
		return err
	}
	if err := socksReply(conn, 0x00); err != nil {
		return err
	}
	return bridgeConnWithTunnel(ctx, stream, conn)
}

func socksHandshake(c net.Conn) error {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return err
	}
	if hdr[0] != 5 {
		return fmt.Errorf("socks5: unsupported version %d", hdr[0])
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return err
	}
	noAuth := false
	for _, m := range methods {
		if m == 0x00 {
			noAuth = true
			break
		}
	}
	if !noAuth {
		_, _ = c.Write([]byte{5, 0xff})
		return errors.New("socks5: no acceptable auth method")
	}
	_, err := c.Write([]byte{5, 0x00})
	return err
}

func socksReadConnect(c net.Conn) (host string, port uint16, replyCode byte, err error) {
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return "", 0, 0, err
	}
	if hdr[0] != 5 {
		return "", 0, 0x01, fmt.Errorf("socks5: bad version %d", hdr[0])
	}
	if hdr[1] != 0x01 {
		return "", 0, 0x07, fmt.Errorf("socks5: unsupported command %d", hdr[1])
	}
	switch hdr[3] {
	case 0x01:
		ip := make([]byte, 4)
		if _, err := io.ReadFull(c, ip); err != nil {
			return "", 0, 0, err
		}
		host = net.IP(ip).String()
	case 0x03:
		length := make([]byte, 1)
		if _, err := io.ReadFull(c, length); err != nil {
			return "", 0, 0, err
		}
		name := make([]byte, int(length[0]))
		if _, err := io.ReadFull(c, name); err != nil {
			return "", 0, 0, err
		}
		host = string(name)
	case 0x04:
		ip := make([]byte, 16)
		if _, err := io.ReadFull(c, ip); err != nil {
			return "", 0, 0, err
		}
		host = net.IP(ip).String()
	default:
		return "", 0, 0x08, fmt.Errorf("socks5: unsupported address type %d", hdr[3])
	}
	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(c, portBytes); err != nil {
		return "", 0, 0, err
	}
	return host, binary.BigEndian.Uint16(portBytes), 0, nil
}

func socksReply(c net.Conn, code byte) error {
	_, err := c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
	return err
}
