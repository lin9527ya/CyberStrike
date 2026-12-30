package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"

	"github.com/spf13/cobra"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

var ptyFlags struct {
	shell    string
	force    bool
	envelope string
}

var ptyCmd = &cobra.Command{
	Use:   "pty <session_id>",
	Short: "Open a human-only interactive PTY glass-cabinet terminal (Linux openpty / Windows ConPTY)",
	Long: "Opens the human-only PTY glass-cabinet plugin through the L3 pivot mux. " +
		"The terminal is recorded as an Asciicast artifact on close. AI/MCP actors are " +
		"forbidden; high-noise policy requires --force (OPSEC override) or a covering " +
		"tactical envelope, while RoE hard denials can never be bypassed.",
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		authCtx := authenticatedContext(ctx, creds)

		tty := platformIsTerminal(int(os.Stdin.Fd()))
		cols, rows := uint32(100), uint32(30)
		if tty {
			cols, rows = platformTerminalSize(int(os.Stdin.Fd()))
		}
		term := strings.TrimSpace(os.Getenv("TERM"))
		if term == "" {
			term = "xterm-256color"
		}
		stream, err := client.Pty(authCtx)
		if err != nil {
			return err
		}
		var sendMu sync.Mutex
		send := func(req *pb.PtyRequest) error {
			sendMu.Lock()
			defer sendMu.Unlock()
			return stream.Send(req)
		}
		if err := send(&pb.PtyRequest{Body: &pb.PtyRequest_Open{Open: &pb.PtyOpen{
			SessionId: args[0], Cols: cols, Rows: rows, Shell: ptyFlags.shell,
			Term: term, Force: ptyFlags.force, EnvelopeId: ptyFlags.envelope,
		}}}); err != nil {
			return err
		}
		first, err := stream.Recv()
		if err != nil {
			return err
		}
		if e := first.GetError(); e != nil {
			return fmt.Errorf("pty error %s: %s", e.GetCode(), e.GetMessage())
		}
		open := first.GetOpen()
		if open == nil {
			return errors.New("pty: unexpected response before open result")
		}
		if !open.GetOk() {
			return fmt.Errorf("pty open failed: %s", open.GetError())
		}
		shellShown := strings.TrimSpace(ptyFlags.shell)
		if shellShown == "" {
			shellShown = "/bin/sh"
		}
		fmt.Fprintf(os.Stderr, "PTY %s opened on session %s (shell=%s, %dx%d, trace=%s)\n",
			open.GetPtyId(), args[0], shellShown, cols, rows, open.GetTraceId())
		if warning := strings.TrimSpace(open.GetWarning()); warning != "" {
			fmt.Fprintf(os.Stderr, "WARNING: %s\n", warning)
		}
		if tty {
			restore, rawErr := platformMakeRaw(int(os.Stdin.Fd()))
			if rawErr != nil {
				fmt.Fprintf(os.Stderr, "warning: raw terminal mode unavailable (%v); continuing in line mode\n", rawErr)
			} else {
				defer restore()
			}
		}

		type recvEvent struct {
			resp *pb.PtyResponse
			err  error
		}
		recvCh := make(chan recvEvent, 8)
		go func() {
			for {
				resp, rerr := stream.Recv()
				select {
				case recvCh <- recvEvent{resp: resp, err: rerr}:
				case <-ctx.Done():
					return
				}
				if rerr != nil {
					return
				}
			}
		}()
		go func() {
			buf := make([]byte, 4096)
			for {
				n, rerr := os.Stdin.Read(buf)
				if n > 0 {
					data := append([]byte(nil), buf[:n]...)
					if serr := send(&pb.PtyRequest{Body: &pb.PtyRequest_Data{Data: &pb.PtyData{Data: data}}}); serr != nil {
						return
					}
				}
				if rerr != nil {
					_ = send(&pb.PtyRequest{Body: &pb.PtyRequest_Close{Close: &pb.PtyClose{IsReset: false}}})
					return
				}
			}
		}()
		var resizeCh <-chan [2]uint32
		if tty {
			resizeCh = platformResizeEvents(ctx, int(os.Stdin.Fd()))
		}
		for {
			select {
			case <-ctx.Done():
				_ = send(&pb.PtyRequest{Body: &pb.PtyRequest_Close{Close: &pb.PtyClose{IsReset: true}}})
				return nil
			case size := <-resizeCh:
				if size[0] > 0 && size[1] > 0 {
					_ = send(&pb.PtyRequest{Body: &pb.PtyRequest_Resize{Resize: &pb.PtyResize{Cols: size[0], Rows: size[1]}}})
				}
			case ev := <-recvCh:
				if ev.err != nil {
					if errors.Is(ev.err, io.EOF) || ctx.Err() != nil {
						return nil
					}
					return ev.err
				}
				switch body := ev.resp.Body.(type) {
				case *pb.PtyResponse_Data:
					_, _ = os.Stdout.Write(body.Data.GetData())
				case *pb.PtyResponse_Close:
					c := body.Close
					fmt.Fprintf(os.Stderr, "\nPTY closed reason=%s recording_artifact=%s bytes=%d truncated=%v\n",
						c.GetReason(), c.GetRecordingArtifactId(), c.GetRecordingBytes(), c.GetRecordingTruncated())
					return nil
				case *pb.PtyResponse_Error:
					return fmt.Errorf("pty error %s: %s", body.Error.GetCode(), body.Error.GetMessage())
				case *pb.PtyResponse_Open:
					// duplicate open response; ignore
				}
			}
		}
	},
}

func init() {
	rootCmd.AddCommand(ptyCmd)
	ptyCmd.Flags().StringVar(&ptyFlags.shell, "shell", "", "target shell path (default /bin/sh on implant)")
	ptyCmd.Flags().BoolVar(&ptyFlags.force, "force", false, "human OPSEC override after warning (never bypasses RoE hard denials)")
	ptyCmd.Flags().StringVar(&ptyFlags.envelope, "envelope", "", "covering tactical envelope id")
}
