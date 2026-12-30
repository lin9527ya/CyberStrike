package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/tui"
	"github.com/cyberstrike/cyberstrike/pkg/sdk"
)

type sdkTUIBackend struct {
	client *sdk.Client
}

func (b *sdkTUIBackend) ServerInfo(ctx context.Context) (*pb.GetServerInfoResponse, error) {
	return b.client.ServerInfo(ctx)
}
func (b *sdkTUIBackend) ListSessions(ctx context.Context, includeClosed bool) ([]*pb.SessionSummary, error) {
	return b.client.ListSessions(ctx, includeClosed)
}
func (b *sdkTUIBackend) ListTasks(ctx context.Context, sessionID string, limit uint32) ([]*pb.Task, error) {
	return b.client.ListTasks(ctx, sessionID, limit)
}
func (b *sdkTUIBackend) ListApprovals(ctx context.Context, includeDecided bool) ([]*pb.Approval, error) {
	return b.client.ListApprovals(ctx, includeDecided)
}
func (b *sdkTUIBackend) ListCapabilities(ctx context.Context) ([]*pb.CapabilityInfo, error) {
	return b.client.ListCapabilities(ctx)
}
func (b *sdkTUIBackend) ListEvents(ctx context.Context, sinceSeq uint64, limit uint32) ([]*pb.Event, error) {
	return b.client.ListEvents(ctx, sinceSeq, limit)
}
func (b *sdkTUIBackend) CreateTask(ctx context.Context, req tui.CreateTaskRequest) (*pb.Task, error) {
	return b.client.CreateTask(ctx, sdk.CreateTaskInput{
		SessionID: req.SessionID, CapabilityID: req.CapabilityID, ParamsJSON: req.ParamsJSON,
		Force: req.Force, EnvelopeID: req.EnvelopeID,
	})
}
func (b *sdkTUIBackend) DecideApproval(ctx context.Context, taskID string, approve bool, reason string) (*pb.Task, error) {
	return b.client.DecideApproval(ctx, taskID, approve, reason)
}
func (b *sdkTUIBackend) CancelSessionTasks(ctx context.Context, sessionID string, cascade bool, reason string) ([]string, []*pb.Task, error) {
	return b.client.CancelSessionTasks(ctx, sessionID, cascade, reason)
}
func (b *sdkTUIBackend) WatchEvents(ctx context.Context, sinceSeq uint64, handler func(*pb.Event), onState func(connected bool, err error)) error {
	return b.client.WatchEvents(ctx, sdk.WatchOptions{
		SinceSeq: sinceSeq, Reconnect: true,
		MinBackoff: 300 * time.Millisecond, MaxBackoff: 5 * time.Second,
		OnStatus: onState,
	}, func(ev *pb.Event) error {
		handler(ev)
		return nil
	})
}

func openSDKForTUI(ctx context.Context) (*sdk.Client, credentials, error) {
	creds, err := loadCredentials()
	if err != nil {
		return nil, credentials{}, err
	}
	client, err := sdk.NewClient(ctx, sdk.Options{
		Server: creds.Server, AccessToken: creds.AccessToken, Operator: creds.Operator,
		CertFile: creds.CertFile, KeyFile: creds.KeyFile, CAFile: creds.CAFile,
	})
	if err != nil {
		return nil, credentials{}, err
	}
	return client, creds, nil
}

var tuiFlags struct {
	refresh  time.Duration
	noColor  bool
	snapshot bool
	width    int
	height   int
}

var tuiCmd = &cobra.Command{
	Use:   "tui",
	Short: "Interactive full-screen terminal console (SDK-backed)",
	Long: "Full-screen terminal UI backed by pkg/sdk: session list, per-session task ledger, " +
		"live event stream, HITL approval queue, capability run prompt with Tab completion, " +
		"session filter and task/event detail overlays. Use --snapshot for a one-shot render.",
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		client, creds, err := openSDKForTUI(ctx)
		if err != nil {
			return err
		}
		defer client.Close()
		backend := &sdkTUIBackend{client: client}

		if tuiFlags.snapshot {
			width, height := tuiFlags.width, tuiFlags.height
			if width <= 0 || height <= 0 {
				if platformIsTerminal(int(os.Stdout.Fd())) {
					c, r := platformTerminalSize(int(os.Stdout.Fd()))
					if width <= 0 {
						width = int(c)
					}
					if height <= 0 {
						height = int(r)
					}
				}
			}
			if width <= 0 {
				width = 120
			}
			if height <= 0 {
				height = 32
			}
			snapCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
			defer cancel()
			color := !tuiFlags.noColor && platformIsTerminal(int(os.Stdout.Fd()))
			out, err := tui.RenderSnapshot(snapCtx, backend, tui.SnapshotOptions{
				Width: width, Height: height, Color: color,
				Server: creds.Server, Operator: creds.Operator,
			})
			if err != nil {
				return err
			}
			fmt.Print(out)
			return nil
		}

		fd := int(os.Stdin.Fd())
		if !platformIsTerminal(fd) {
			return errors.New("tui requires an interactive terminal; use `c2ctl tui --snapshot` for a one-shot view")
		}
		cols, rows := platformTerminalSize(fd)
		if tuiFlags.width > 0 {
			cols = uint32(tuiFlags.width)
		}
		if tuiFlags.height > 0 {
			rows = uint32(tuiFlags.height)
		}
		restore, err := platformMakeRaw(fd)
		if err != nil {
			return fmt.Errorf("tui: enter raw mode: %w", err)
		}
		defer restore()
		resize := platformResizeEvents(ctx, fd)
		return tui.Run(ctx, backend, os.Stdin, os.Stdout, tui.Options{
			Width: int(cols), Height: int(rows), Color: !tuiFlags.noColor,
			Refresh: tuiFlags.refresh, Resize: resize,
			Server: creds.Server, Operator: creds.Operator,
		})
	},
}

func init() {
	rootCmd.AddCommand(tuiCmd)
	tuiCmd.Flags().DurationVar(&tuiFlags.refresh, "refresh", 2*time.Second, "background refresh interval")
	tuiCmd.Flags().BoolVar(&tuiFlags.noColor, "no-color", false, "disable ANSI styling")
	tuiCmd.Flags().BoolVar(&tuiFlags.snapshot, "snapshot", false, "render one frame and exit (works without a TTY)")
	tuiCmd.Flags().IntVar(&tuiFlags.width, "width", 0, "override terminal width (snapshot/interactive)")
	tuiCmd.Flags().IntVar(&tuiFlags.height, "height", 0, "override terminal height (snapshot/interactive)")
}
