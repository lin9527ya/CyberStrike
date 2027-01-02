package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

var jobsCmd = &cobra.Command{
	Use:   "jobs",
	Short: "List and cancel long-running session jobs (PTY streams, tunnels, async BOF)",
}

var jobsListFlags struct {
	session, kind string
	all           bool
	limit         uint32
	jsonOut       bool
}

var jobsListCmd = &cobra.Command{
	Use:   "list",
	Short: "List active jobs (or recent history with --all)",
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.ListJobs(ctx, &pb.ListJobsRequest{
			SessionId: jobsListFlags.session, Kind: jobsListFlags.kind,
			IncludeFinished: jobsListFlags.all, Limit: jobsListFlags.limit,
		})
		if err != nil {
			return err
		}
		if jobsListFlags.jsonOut {
			out, _ := json.MarshalIndent(resp, "", "  ")
			fmt.Println(string(out))
			return nil
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "JOB\tKIND\tSTATE\tSESSION\tTARGET\tBYTES_IN\tBYTES_OUT\tSTARTED\tSUMMARY")
		for _, j := range resp.GetJobs() {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\t%d\t%s\t%s\n",
				j.GetJobId(), j.GetKind(), j.GetState(), j.GetSessionId(), j.GetTarget(),
				j.GetBytesIn(), j.GetBytesOut(), formatTime(j.GetStartedAt()), j.GetSummary())
		}
		return w.Flush()
	},
}

var jobsKillFlags struct{ reason string }

var jobsKillCmd = &cobra.Command{
	Use:   "kill <job_id>",
	Short: "Cancel an active cancelable job",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if strings.TrimSpace(args[0]) == "" {
			return errors.New("job_id is required")
		}
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.CancelJob(ctx, &pb.CancelJobRequest{
			JobId: args[0], Reason: jobsKillFlags.reason,
		})
		if err != nil {
			return err
		}
		j := resp.GetJob()
		fmt.Printf("job %s state=%s kind=%s session=%s\n", j.GetJobId(), j.GetState(), j.GetKind(), j.GetSessionId())
		return nil
	},
}

func init() {
	rootCmd.AddCommand(jobsCmd)
	jobsCmd.AddCommand(jobsListCmd, jobsKillCmd)
	jobsListCmd.Flags().StringVar(&jobsListFlags.session, "session", "", "filter by session id")
	jobsListCmd.Flags().StringVar(&jobsListFlags.kind, "kind", "", "filter by kind (pty, tunnel_forward, tunnel_reverse, bof_async)")
	jobsListCmd.Flags().BoolVar(&jobsListFlags.all, "all", false, "include recently finished jobs")
	jobsListCmd.Flags().Uint32Var(&jobsListFlags.limit, "limit", 100, "maximum jobs to list")
	jobsListCmd.Flags().BoolVar(&jobsListFlags.jsonOut, "json", false, "emit JSON")
	jobsKillCmd.Flags().StringVar(&jobsKillFlags.reason, "reason", "operator_cancel", "cancel reason (operator_cancel or operator_reset)")
}
