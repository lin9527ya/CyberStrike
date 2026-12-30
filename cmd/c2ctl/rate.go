package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

var trafficFlags struct {
	blobKbps    uint32
	tasksPerMin uint32
	clear       bool
}

var trafficCmd = &cobra.Command{
	Use:   "traffic <session_id>",
	Short: "Set or clear a session Blob/OOB upload and task-start rate policy",
	Long: `Bound one session's upload and task-dispatch rate. The policy is delivered
over the authenticated poll channel and re-sent after reconnect/rekey.

  c2ctl sessions traffic <id> --blob-kbps 128 --tasks-per-min 20
  c2ctl sessions traffic <id> --clear   # revert to unlimited

blob_kbps applies to chunked in-band Blob and OOB result transfer (KiB/s).`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		sessionID := args[0]
		req := &pb.SetSessionTrafficPolicyRequest{SessionId: sessionID}
		if trafficFlags.clear {
			if trafficFlags.blobKbps != 0 || trafficFlags.tasksPerMin != 0 {
				return errors.New("--clear cannot be combined with --blob-kbps/--tasks-per-min")
			}
		} else {
			if !cmd.Flags().Changed("blob-kbps") && !cmd.Flags().Changed("tasks-per-min") {
				return errors.New("at least one of --blob-kbps/--tasks-per-min is required (or use --clear)")
			}
			req.BlobKbps = trafficFlags.blobKbps
			req.TasksPerMin = trafficFlags.tasksPerMin
		}
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.SetSessionTrafficPolicy(ctx, req)
		if err != nil {
			return err
		}
		state := "updated"
		if resp.GetCleared() {
			state = "cleared"
		}
		fmt.Fprintf(os.Stdout, "session %s traffic policy %s (generation %d): blob_kbps=%d tasks_per_min=%d\n",
			resp.GetSessionId(), state, resp.GetGeneration(), resp.GetBlobKbps(), resp.GetTasksPerMin())
		return nil
	},
}

var ratelockCmd = &cobra.Command{
	Use:   "ratelock",
	Short: "Manage target rate locks (mutual exclusion + per-window request budget)",
}

var ratelockListCmd = &cobra.Command{
	Use:   "list",
	Short: "List active target rate locks",
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.ListTargetRateLocks(ctx, &pb.ListTargetRateLocksRequest{})
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "LOCK_KEY\tHOLDER\tWINDOW_REQ\tWINDOW_SECONDS\tEXPIRES")
		for _, l := range resp.GetLocks() {
			fmt.Fprintf(w, "%s\t%s\t%d/%d\t%d\t%s\n", l.GetLockKey(), l.GetActiveHolderId(),
				l.GetWindowReqCount(), l.GetMaxReqPerWindow(), l.GetWindowSeconds(), formatTime(l.GetExpiresAt()))
		}
		return w.Flush()
	},
}

var ratelockAcquireFlags struct {
	maxReq    uint32
	windowSec uint32
	ttlSec    uint32
}

var ratelockAcquireCmd = &cobra.Command{
	Use:   "acquire <lock_key>",
	Short: "Acquire (or renew) a target rate lock as the current operator",
	Long: `Acquire a lock key such as "target=10.0.0.5" (linux.port_check target_locks)
or "pid=1234" (linux.inject). While the lock is active, tasks whose capability
target_locks produce this key are accepted only from the lock holder and count
against max-req per window.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.AcquireTargetRateLock(ctx, &pb.AcquireTargetRateLockRequest{
			LockKey: args[0], MaxReqPerWindow: ratelockAcquireFlags.maxReq,
			WindowSeconds: ratelockAcquireFlags.windowSec, TtlSeconds: ratelockAcquireFlags.ttlSec,
		})
		if err != nil {
			return err
		}
		l := resp.GetLock()
		fmt.Printf("target rate lock %s acquired by %s: %d req / %ds, expires %s\n",
			l.GetLockKey(), l.GetActiveHolderId(), l.GetMaxReqPerWindow(), l.GetWindowSeconds(), formatTime(l.GetExpiresAt()))
		return nil
	},
}

var ratelockRenewFlags struct{ ttlSec uint32 }

var ratelockRenewCmd = &cobra.Command{
	Use:   "renew <lock_key>",
	Short: "Extend an active target rate lock",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.RenewTargetRateLock(ctx, &pb.RenewTargetRateLockRequest{
			LockKey: args[0], TtlSeconds: ratelockRenewFlags.ttlSec,
		})
		if err != nil {
			return err
		}
		l := resp.GetLock()
		fmt.Printf("target rate lock %s renewed until %s\n", l.GetLockKey(), formatTime(l.GetExpiresAt()))
		return nil
	},
}

var ratelockReleaseCmd = &cobra.Command{
	Use:   "release <lock_key>",
	Short: "Release a target rate lock (holder or account admin)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		if _, err := client.ReleaseTargetRateLock(ctx, &pb.ReleaseTargetRateLockRequest{LockKey: args[0]}); err != nil {
			return err
		}
		fmt.Printf("target rate lock %s released\n", args[0])
		return nil
	},
}

func init() {
	sessionsCmd.AddCommand(trafficCmd)
	trafficCmd.Flags().Uint32Var(&trafficFlags.blobKbps, "blob-kbps", 0, "Blob/OOB upload cap in KiB/s (0 = unlimited)")
	trafficCmd.Flags().Uint32Var(&trafficFlags.tasksPerMin, "tasks-per-min", 0, "maximum tasks started per minute (0 = unlimited)")
	trafficCmd.Flags().BoolVar(&trafficFlags.clear, "clear", false, "clear the override and revert to unlimited")

	rootCmd.AddCommand(ratelockCmd)
	ratelockCmd.AddCommand(ratelockListCmd, ratelockAcquireCmd, ratelockRenewCmd, ratelockReleaseCmd)
	ratelockAcquireCmd.Flags().Uint32Var(&ratelockAcquireFlags.maxReq, "max-req", 1, "maximum requests per window for the holder")
	ratelockAcquireCmd.Flags().Uint32Var(&ratelockAcquireFlags.windowSec, "window-seconds", 0, "window length in seconds (default 60)")
	ratelockAcquireCmd.Flags().Uint32Var(&ratelockAcquireFlags.ttlSec, "ttl-seconds", 0, "lock lifetime in seconds (default 600)")
	ratelockRenewCmd.Flags().Uint32Var(&ratelockRenewFlags.ttlSec, "ttl-seconds", 0, "new lifetime in seconds (default 600)")
}
