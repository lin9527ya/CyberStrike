package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/report"
)

var reportFlags struct {
	vrf, format, out string
	tasksLimit       uint32
	eventsLimit      uint32
}

var reportCmd = &cobra.Command{
	Use:   "report",
	Short: "Export a deterministic Markdown/JSON/HTML engagement report draft (with advisory ATT&CK mapping)",
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 30*time.Second)
		defer cancel()
		sessions, err := client.ListSessions(ctx, &pb.ListSessionsRequest{IncludeClosed: true})
		if err != nil {
			return err
		}
		graph, err := client.GetWorldGraph(ctx, &pb.GetWorldGraphRequest{VrfId: reportFlags.vrf})
		if err != nil {
			return err
		}
		tasks, err := client.ListTasks(ctx, &pb.ListTasksRequest{Limit: reportFlags.tasksLimit})
		if err != nil {
			return err
		}
		footprints, err := client.ListFootprints(ctx, &pb.ListFootprintsRequest{PendingOnly: false})
		if err != nil {
			return err
		}
		events, err := client.ListEvents(ctx, &pb.ListEventsRequest{SinceSeq: 0, Limit: reportFlags.eventsLimit})
		if err != nil {
			return err
		}
		payloads, err := client.ListPayloads(ctx, &pb.ListPayloadsRequest{})
		if err != nil {
			return err
		}
		snap := report.Build(report.Input{
			GeneratedAt: time.Now().UTC(), VRF: reportFlags.vrf,
			Sessions: sessions.GetSessions(), Graph: graph, Tasks: tasks.GetTasks(),
			Footprints: footprints.GetFootprints(), Events: events.GetEvents(), Payloads: payloads.GetPayloads(),
		})
		var out []byte
		switch reportFlags.format {
		case "md", "markdown":
			out = []byte(snap.Markdown())
		case "json":
			out, err = json.MarshalIndent(snap, "", "  ")
			if err != nil {
				return err
			}
		case "html":
			out = []byte(snap.HTML())
		case "navigator", "attack-navigator":
			out, err = snap.NavigatorLayer()
			if err != nil {
				return err
			}
		default:
			return errors.New("report: --format must be md, json, html or navigator")
		}
		if reportFlags.out == "" || reportFlags.out == "-" {
			_, err = os.Stdout.Write(append(out, '\n'))
			return err
		}
		if err := os.WriteFile(reportFlags.out, out, 0o600); err != nil {
			return err
		}
		fmt.Printf("report written to %s (%d bytes)\n", reportFlags.out, len(out))
		return nil
	},
}

func init() {
	rootCmd.AddCommand(reportCmd)
	reportCmd.Flags().StringVar(&reportFlags.vrf, "vrf", "", "filter world graph by VRF")
	reportCmd.Flags().StringVar(&reportFlags.format, "format", "md", "output format: md, json, html or navigator")
	reportCmd.Flags().StringVar(&reportFlags.out, "out", "-", "output file, or - for stdout")
	reportCmd.Flags().Uint32Var(&reportFlags.tasksLimit, "tasks-limit", 500, "maximum tasks to include")
	reportCmd.Flags().Uint32Var(&reportFlags.eventsLimit, "events-limit", 500, "maximum outbox events to include")
}
