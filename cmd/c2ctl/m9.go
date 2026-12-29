package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/hbpolicy"
)

var heartbeatFlags struct {
	sleep      uint32
	jitter     uint32
	workWindow string
	longTail   uint32
	clear      bool
}

var heartbeatCmd = &cobra.Command{
	Use:   "heartbeat <session_id>",
	Short: "Set or clear a session heartbeat override and work window",
	Long: `Set an operator heartbeat override for one session. The implant uses these
sleep/jitter values and only polls inside the work window:

  c2ctl sessions heartbeat <id> --sleep 30 --jitter 20 --work-window "Mon-Fri 09:00-19:00 Asia/Shanghai"
  c2ctl sessions heartbeat <id> --sleep 30 --long-tail 100   # bounded non-uniform long tail
  c2ctl sessions heartbeat <id> --clear   # revert to the compiled-in sleep/jitter

Work window syntax: "<days> <HH:MM>-<HH:MM>[,<HH:MM>-<HH:MM>...] [<IANA timezone>]"
where days is "*", weekday names (Mon..Sun) or inclusive ranges like Mon-Fri.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		sessionID := strings.TrimSpace(args[0])
		req := &pb.SetSessionHeartbeatPolicyRequest{SessionId: sessionID}
		if heartbeatFlags.clear {
			if heartbeatFlags.sleep != 0 || heartbeatFlags.jitter != 0 || strings.TrimSpace(heartbeatFlags.workWindow) != "" || heartbeatFlags.longTail != 0 {
				return errors.New("--clear cannot be combined with --sleep/--jitter/--work-window/--long-tail")
			}
		} else {
			if heartbeatFlags.sleep == 0 {
				return errors.New("--sleep is required (or use --clear)")
			}
			win, err := hbpolicy.ParseWindow(heartbeatFlags.workWindow)
			if err != nil {
				return fmt.Errorf("invalid --work-window: %w", err)
			}
			req.SleepSec = heartbeatFlags.sleep
			req.JitterPct = heartbeatFlags.jitter
			req.LongTailPct = heartbeatFlags.longTail
			if win != nil {
				req.WorkWindow = win.String()
			}
		}
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.SetSessionHeartbeatPolicy(ctx, req)
		if err != nil {
			return err
		}
		window := resp.GetWorkWindow()
		if window == "" {
			window = "-"
		}
		fmt.Fprintf(os.Stdout, "session %s heartbeat policy updated (generation %d): sleep=%ds jitter=%d%% window=%s long_tail=%d%%\n",
			resp.GetSessionId(), resp.GetGeneration(), resp.GetSleepSec(), resp.GetJitterPct(), window, resp.GetLongTailPct())
		return nil
	},
}

func init() {
	sessionsCmd.AddCommand(heartbeatCmd)
	heartbeatCmd.Flags().Uint32Var(&heartbeatFlags.sleep, "sleep", 0, "override sleep seconds (1-86400)")
	heartbeatCmd.Flags().Uint32Var(&heartbeatFlags.jitter, "jitter", 0, "override jitter percent (0-90)")
	heartbeatCmd.Flags().StringVar(&heartbeatFlags.workWindow, "work-window", "",
		`work window, e.g. "Mon-Fri 09:00-19:00 Asia/Shanghai" or "* 00:00-24:00 UTC"`)
	heartbeatCmd.Flags().Uint32Var(&heartbeatFlags.longTail, "long-tail", 0,
		"bounded non-uniform long-tail percentage added to idle sleeps (0-400)")
	heartbeatCmd.Flags().BoolVar(&heartbeatFlags.clear, "clear", false,
		"clear the override and revert to the compiled-in sleep/jitter")
}
