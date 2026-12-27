package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/id"
	"github.com/cyberstrike/cyberstrike/internal/task"
)

var revokeImplantCmd = &cobra.Command{
	Use:   "revoke <implant_uuid>",
	Short: "Revoke an implant identity and drop its live transports",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.RevokeImplant(ctx, &pb.RevokeImplantRequest{ImplantUuid: args[0]})
		if err != nil {
			return err
		}
		fmt.Printf("implant %s status=%s\n", resp.GetImplant().GetImplantUuid(), resp.GetImplant().GetStatus())
		return nil
	},
}

var closeSessionCmd = &cobra.Command{
	Use:   "close <session_id>",
	Short: "Mark a session closed and drop its live transport",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.CloseSession(ctx, &pb.CloseSessionRequest{SessionId: args[0]})
		if err != nil {
			return err
		}
		fmt.Printf("session %s state=%s\n", resp.GetSessionId(), resp.GetState())
		return nil
	},
}

var cleanupCmd = &cobra.Command{
	Use:   "cleanup",
	Short: "Plan or run footprint cleanup",
}

var cleanupPlanFlags struct{ session string }

var cleanupPlanCmd = &cobra.Command{
	Use:   "plan",
	Short: "List pending footprints in a cleanup plan",
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.ListFootprints(ctx, &pb.ListFootprintsRequest{
			PendingOnly: true, SessionId: cleanupPlanFlags.session,
		})
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "FOOTPRINT\tSESSION\tKIND\tTARGET\tCLEANUP\tCREATED")
		for _, f := range resp.GetFootprints() {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", f.GetFootprintId(), f.GetSessionId(),
				f.GetKind(), f.GetTarget(), f.GetCleanupCapabilityId(), formatTime(f.GetCreatedAt()))
		}
		return w.Flush()
	},
}

var cleanupRunFlags struct {
	session string
	timeout time.Duration
	force   bool
}

var cleanupRunCmd = &cobra.Command{
	Use:   "run",
	Short: "Execute the cleanup plan through each session and verify removal",
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		listCtx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		resp, err := client.ListFootprints(listCtx, &pb.ListFootprintsRequest{
			PendingOnly: true, SessionId: cleanupRunFlags.session,
		})
		cancel()
		if err != nil {
			return err
		}
		if len(resp.GetFootprints()) == 0 {
			fmt.Println("no pending footprints")
			return nil
		}
		for _, f := range resp.GetFootprints() {
			params := []byte(f.GetCleanupParamsJson())
			if len(bytes.TrimSpace(params)) == 0 || string(bytes.TrimSpace(params)) == "null" {
				params, _ = json.Marshal(map[string]string{"path": f.GetTarget()})
			}
			traceID := id.New()
			createCtx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
			created, err := client.CreateTask(createCtx, &pb.CreateTaskRequest{
				SessionId: f.GetSessionId(), CapabilityId: f.GetCleanupCapabilityId(),
				ParamsJson: params, IdempotencyKey: "cleanup-" + f.GetFootprintId(), TraceId: traceID,
				Force: cleanupRunFlags.force,
			})
			cancel()
			if err != nil {
				return fmt.Errorf("cleanup %s: %w", f.GetFootprintId(), err)
			}
			tk := created.GetTask()
			fmt.Printf("cleanup %s -> task %s state=%s\n", f.GetFootprintId(), tk.GetTaskId(), tk.GetState().String())

			deadline := time.Now().Add(cleanupRunFlags.timeout)
			authCtx := authenticatedContext(context.Background(), creds)
			for !task.IsTerminal(tk.GetState()) {
				if time.Now().After(deadline) {
					return errors.New("timed out waiting for cleanup task " + tk.GetTaskId())
				}
				time.Sleep(200 * time.Millisecond)
				getCtx, cancel := context.WithTimeout(authCtx, 15*time.Second)
				updated, err := client.GetTask(getCtx, &pb.GetTaskRequest{TaskId: tk.GetTaskId()})
				cancel()
				if err != nil {
					return err
				}
				tk = updated.GetTask()
			}
			if tk.GetErrorCode() != pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_OK {
				return fmt.Errorf("cleanup task %s ended with %s: %s", tk.GetTaskId(), tk.GetErrorCode().String(), tk.GetErrorDetail())
			}
			fmt.Printf("cleanup %s verified (task %s COMMITTED)\n", f.GetFootprintId(), tk.GetTaskId())
		}
		return nil
	},
}

func init() {
	implantCmd.AddCommand(revokeImplantCmd)
	sessionsCmd.AddCommand(closeSessionCmd)
	rootCmd.AddCommand(cleanupCmd)
	cleanupCmd.AddCommand(cleanupPlanCmd, cleanupRunCmd)
	cleanupPlanCmd.Flags().StringVar(&cleanupPlanFlags.session, "session", "", "filter by session id")
	cleanupRunCmd.Flags().StringVar(&cleanupRunFlags.session, "session", "", "filter by session id")
	cleanupRunCmd.Flags().DurationVar(&cleanupRunFlags.timeout, "timeout", 30*time.Second, "timeout per cleanup task")
	cleanupRunCmd.Flags().BoolVar(&cleanupRunFlags.force, "force", false, "human OPSEC override for high-noise cleanup tasks")
}
