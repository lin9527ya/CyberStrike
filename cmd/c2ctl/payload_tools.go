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

var payloadShowFlags struct{ jsonOut bool }

var payloadShowCmd = &cobra.Command{
	Use:   "show <payload_id>",
	Short: "Show one payload lineage record including version, parent and build spec",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.ListPayloads(ctx, &pb.ListPayloadsRequest{})
		if err != nil {
			return err
		}
		var found *pb.PayloadRecord
		for _, p := range resp.GetPayloads() {
			if p.GetPayloadId() == args[0] {
				found = p
				break
			}
		}
		if found == nil {
			return fmt.Errorf("payload %q not found", args[0])
		}
		if payloadShowFlags.jsonOut {
			out, _ := json.MarshalIndent(found, "", "  ")
			fmt.Println(string(out))
			return nil
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintf(w, "PAYLOAD\t%s\n", found.GetPayloadId())
		fmt.Fprintf(w, "VERSION\t%d\n", found.GetVersion())
		fmt.Fprintf(w, "PARENT\t%s\n", found.GetParentPayloadId())
		fmt.Fprintf(w, "ORIGIN\t%s\n", found.GetOrigin())
		fmt.Fprintf(w, "NAME\t%s\n", found.GetName())
		fmt.Fprintf(w, "LISTENER\t%s\n", found.GetListenerId())
		fmt.Fprintf(w, "IMPLANT\t%s\n", found.GetImplantUuid())
		fmt.Fprintf(w, "SIZE\t%d\n", found.GetSizeBytes())
		fmt.Fprintf(w, "SHA256\t%s\n", found.GetSha256())
		fmt.Fprintf(w, "KILL_DATE\t%s\n", formatTime(found.GetKillDate()))
		fmt.Fprintf(w, "CREATED\t%s\n", formatTime(found.GetCreatedAt()))
		_ = w.Flush()
		fmt.Printf("BUILD_SPEC\n%s\n", strings.TrimSpace(found.GetBuildSpecJson()))
		return nil
	},
}

var payloadDiffFlags struct{ jsonOut bool }

var payloadDiffCmd = &cobra.Command{
	Use:   "diff <from_payload_id> <to_payload_id>",
	Short: "Show deterministic structural diff between two payload lineage records",
	Args:  cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		if strings.TrimSpace(args[0]) == "" || strings.TrimSpace(args[1]) == "" {
			return errors.New("both payload ids are required")
		}
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.DiffPayloads(ctx, &pb.DiffPayloadsRequest{
			FromPayloadId: args[0], ToPayloadId: args[1],
		})
		if err != nil {
			return err
		}
		if payloadDiffFlags.jsonOut {
			out, _ := json.MarshalIndent(resp, "", "  ")
			fmt.Println(string(out))
			return nil
		}
		fmt.Printf("diff %s -> %s (sha256_changed=%v size_delta=%d identical=%v)\n",
			resp.GetFromPayloadId(), resp.GetToPayloadId(), resp.GetSha256Changed(), resp.GetSizeDelta(), resp.GetIdentical())
		if resp.GetIdentical() {
			return nil
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "FIELD\tPREVIOUS\tCURRENT")
		for _, ch := range resp.GetChanges() {
			fmt.Fprintf(w, "%s\t%s\t%s\n", ch.GetField(), ch.GetPrevious(), ch.GetCurrent())
		}
		return w.Flush()
	},
}

func init() {
	payloadsCmd.AddCommand(payloadShowCmd, payloadDiffCmd)
	payloadShowCmd.Flags().BoolVar(&payloadShowFlags.jsonOut, "json", false, "emit JSON")
	payloadDiffCmd.Flags().BoolVar(&payloadDiffFlags.jsonOut, "json", false, "emit JSON")
}
