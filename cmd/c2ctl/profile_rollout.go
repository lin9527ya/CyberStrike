package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

var profileRolloutCmd = &cobra.Command{
	Use:   "rollout",
	Short: "Canary shaping profile rollout: dual-mount, in-band stage, probe, commit/rollback",
}

var rolloutStartFlags struct {
	listener, id, file string
	version            uint32
	sessions           []string
	maxFailures        uint32
	probeTimeoutSec    uint32
	drainTimeoutSec    uint32
}

var rolloutStartCmd = &cobra.Command{
	Use:   "start",
	Short: "Start a canary rollout (edge dual-mount + STAGE directives to canary sessions)",
	RunE: func(cmd *cobra.Command, args []string) error {
		if rolloutStartFlags.listener == "" || rolloutStartFlags.id == "" {
			return errors.New("--listener and --id are required")
		}
		if rolloutStartFlags.version == 0 {
			return errors.New("--version must be > 0")
		}
		spec := ""
		if rolloutStartFlags.file != "" {
			raw, err := os.ReadFile(rolloutStartFlags.file)
			if err != nil {
				return err
			}
			spec = string(raw)
		}
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 20*time.Second)
		defer cancel()
		resp, err := client.StartShapingRollout(ctx, &pb.StartShapingRolloutRequest{
			ListenerId: rolloutStartFlags.listener, ProfileId: rolloutStartFlags.id,
			Version: rolloutStartFlags.version, SpecJson: spec,
			CanarySessionIds: rolloutStartFlags.sessions, MaxFailures: rolloutStartFlags.maxFailures,
			ProbeTimeoutSec: rolloutStartFlags.probeTimeoutSec, DrainTimeoutSec: rolloutStartFlags.drainTimeoutSec,
		})
		if err != nil {
			return err
		}
		printShapingRollout(resp.GetRollout())
		return nil
	},
}

var rolloutListFlags struct {
	listener string
	limit    uint32
}

var rolloutListCmd = &cobra.Command{
	Use:   "list",
	Short: "List shaping canary rollouts",
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.ListShapingRollouts(ctx, &pb.ListShapingRolloutsRequest{
			ListenerId: rolloutListFlags.listener, Limit: rolloutListFlags.limit,
		})
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "ROLLOUT\tLISTENER\tPROFILE\tSTEP\tSTATUS\tFAIL\tOK/CANARY\tDRAINED\tREASON")
		for _, r := range resp.GetRollouts() {
			fmt.Fprintf(w, "%s\t%s\t%s@%d\t%s\t%s\t%d/%d\t%d/%d\t%v\t%s\n",
				r.GetRolloutId(), r.GetListenerId(), r.GetProfileId(), r.GetVersion(),
				r.GetStep(), r.GetStatus(), r.GetProbeFailures(), r.GetMaxFailures(),
				len(r.GetSucceededSessionIds()), len(r.GetCanarySessionIds()), r.GetDrained(), r.GetReason())
		}
		return w.Flush()
	},
}

var rolloutShowCmd = &cobra.Command{
	Use:   "show <rollout_id>",
	Short: "Show one shaping canary rollout",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.GetShapingRollout(ctx, &pb.GetShapingRolloutRequest{RolloutId: args[0]})
		if err != nil {
			return err
		}
		printShapingRolloutDetails(resp.GetRollout())
		return nil
	},
}

var rolloutCommitFlags struct{ reason string }

var rolloutCommitCmd = &cobra.Command{
	Use:   "commit <rollout_id>",
	Short: "Manually commit an in-progress shaping rollout (baseline drains after grace)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 20*time.Second)
		defer cancel()
		resp, err := client.CommitShapingRollout(ctx, &pb.CommitShapingRolloutRequest{
			RolloutId: args[0], Reason: rolloutCommitFlags.reason,
		})
		if err != nil {
			return err
		}
		printShapingRollout(resp.GetRollout())
		return nil
	},
}

var rolloutRollbackFlags struct{ reason string }

var rolloutRollbackCmd = &cobra.Command{
	Use:   "rollback <rollout_id>",
	Short: "Roll back an in-progress shaping rollout and restore baseline profiles",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 20*time.Second)
		defer cancel()
		resp, err := client.RollbackShapingRollout(ctx, &pb.RollbackShapingRolloutRequest{
			RolloutId: args[0], Reason: rolloutRollbackFlags.reason,
		})
		if err != nil {
			return err
		}
		printShapingRollout(resp.GetRollout())
		return nil
	},
}

func rolloutProgress(r *pb.ShapingRollout) string {
	steps := []string{"DUAL_MOUNT", "BYTECODE_PUSH", "CANARY_PROBE", "COMMITTED"}
	cur := 0
	for i, s := range steps {
		if r.GetStep() == s {
			cur = i
			break
		}
	}
	if r.GetStep() == "ROLLED_BACK" {
		return "[x] 双挂边缘 -> [x] 下发字节码 -> [!] 金丝雀探测 -> [rollback] 自动回滚"
	}
	if r.GetStep() == "COMMITTED" {
		if r.GetDrained() {
			return "[x] 双挂边缘 -> [x] 下发字节码 -> [x] 金丝雀探测 -> [x] 正式提交（基线已排空）"
		}
		return "[x] 双挂边缘 -> [x] 下发字节码 -> [x] 金丝雀探测 -> [x] 正式提交（基线排空中）"
	}
	labels := []string{"双挂边缘", "下发字节码", "金丝雀探测", "正式提交"}
	var b strings.Builder
	for i, label := range labels {
		if i > 0 {
			b.WriteString(" -> ")
		}
		switch {
		case i < cur:
			fmt.Fprintf(&b, "[x] %s", label)
		case i == cur:
			fmt.Fprintf(&b, "[>] %s", label)
		default:
			fmt.Fprintf(&b, "[ ] %s", label)
		}
	}
	return b.String()
}

func printShapingRollout(r *pb.ShapingRollout) {
	if r == nil {
		return
	}
	fmt.Printf("rollout %s step=%s status=%s profile=%s@%d baseline=%s canary=%d/%d failures=%d/%d drained=%v\n",
		r.GetRolloutId(), r.GetStep(), r.GetStatus(), r.GetProfileId(), r.GetVersion(),
		strings.Join(r.GetBaselineRefs(), ","), len(r.GetSucceededSessionIds()), len(r.GetCanarySessionIds()),
		r.GetProbeFailures(), r.GetMaxFailures(), r.GetDrained())
	fmt.Printf("progress: %s\n", rolloutProgress(r))
}

func printShapingRolloutDetails(r *pb.ShapingRollout) {
	if r == nil {
		return
	}
	printShapingRollout(r)
	if r.GetReason() != "" {
		fmt.Printf("reason: %s\n", r.GetReason())
	}
	if r.GetLastError() != "" {
		fmt.Printf("last_error: %s\n", r.GetLastError())
	}
	fmt.Printf("canary_sessions: %s\n", strings.Join(r.GetCanarySessionIds(), ","))
	fmt.Printf("succeeded_sessions: %s\n", strings.Join(r.GetSucceededSessionIds(), ","))
	fmt.Printf("deadline: %s\n", formatTime(r.GetDeadlineAt()))
	fmt.Printf("drain_until: %s\n", formatTime(r.GetDrainUntil()))
	fmt.Printf("completed: %s\n", formatTime(r.GetCompletedAt()))
}

func init() {
	profileCmd.AddCommand(profileRolloutCmd)
	profileRolloutCmd.AddCommand(rolloutStartCmd, rolloutListCmd, rolloutShowCmd, rolloutCommitCmd, rolloutRollbackCmd)
	rolloutStartCmd.Flags().StringVar(&rolloutStartFlags.listener, "listener", "", "listener id")
	rolloutStartCmd.Flags().StringVar(&rolloutStartFlags.id, "id", "", "profile id")
	rolloutStartCmd.Flags().Uint32Var(&rolloutStartFlags.version, "version", 0, "candidate/profile version")
	rolloutStartCmd.Flags().StringVar(&rolloutStartFlags.file, "file", "", "optional structured JSON spec (omit to reuse an existing profile row)")
	rolloutStartCmd.Flags().StringArrayVar(&rolloutStartFlags.sessions, "session", nil, "canary session id (repeatable; default: ONLINE sessions on listener)")
	rolloutStartCmd.Flags().Uint32Var(&rolloutStartFlags.maxFailures, "max-failures", 0, "auto-rollback after N probe failures (default 2)")
	rolloutStartCmd.Flags().Uint32Var(&rolloutStartFlags.probeTimeoutSec, "probe-timeout", 0, "probe deadline in seconds (default 60)")
	rolloutStartCmd.Flags().Uint32Var(&rolloutStartFlags.drainTimeoutSec, "drain-timeout", 0, "baseline drain grace period in seconds after commit (default 60)")
	rolloutListCmd.Flags().StringVar(&rolloutListFlags.listener, "listener", "", "filter by listener id")
	rolloutListCmd.Flags().Uint32Var(&rolloutListFlags.limit, "limit", 0, "max rows (default 50)")
	rolloutCommitCmd.Flags().StringVar(&rolloutCommitFlags.reason, "reason", "", "commit reason")
	rolloutRollbackCmd.Flags().StringVar(&rolloutRollbackFlags.reason, "reason", "", "rollback reason")
}
