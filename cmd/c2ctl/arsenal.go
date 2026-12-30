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

var arsenalCmd = &cobra.Command{
	Use:   "arsenal",
	Short: "Manage the weapon / private 0-day contract registry and match fingerprints against the world model",
}

func splitArsenalList(raw string) []string {
	var out []string
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '，' || r == ' ' || r == '\t' || r == '\n'
	}) {
		if v := strings.TrimSpace(part); v != "" {
			out = append(out, v)
		}
	}
	return out
}

var arsenalListFlags struct {
	kind, status, project, query string
}

var arsenalListCmd = &cobra.Command{
	Use:   "list",
	Short: "List registered arsenal entries",
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.ListArsenalEntries(ctx, &pb.ListArsenalEntriesRequest{
			Kind: arsenalListFlags.kind, Status: arsenalListFlags.status,
			VrfId: arsenalListFlags.project, Query: arsenalListFlags.query,
		})
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "ENTRY\tNAME\tKIND\tSEVERITY\tSTATUS\tVRF\tCAPABILITIES\tTAGS")
		for _, e := range resp.GetEntries() {
			vrf := e.GetVrfId()
			if vrf == "" {
				vrf = "*"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", e.GetEntryId(), e.GetName(),
				e.GetKind(), e.GetSeverity(), e.GetStatus(), vrf,
				strings.Join(e.GetCapabilityIds(), ","), strings.Join(e.GetTags(), ","))
		}
		return w.Flush()
	},
}

var arsenalUpsertFlags struct {
	id, name, kind, severity, summary, project, match, matchFile, capabilities, tags, status string
}

var arsenalUpsertCmd = &cobra.Command{
	Use:   "upsert --name <name> --kind <weapon|zeroday|recipe|fingerprint> [--match-json '{...}']",
	Short: "Create or update an arsenal/0-day contract entry",
	RunE: func(cmd *cobra.Command, args []string) error {
		name := strings.TrimSpace(arsenalUpsertFlags.name)
		kind := strings.TrimSpace(arsenalUpsertFlags.kind)
		if name == "" || kind == "" {
			return errors.New("--name and --kind are required")
		}
		matchJSON := arsenalUpsertFlags.match
		if arsenalUpsertFlags.matchFile != "" {
			raw, err := os.ReadFile(arsenalUpsertFlags.matchFile)
			if err != nil {
				return fmt.Errorf("read --match-file: %w", err)
			}
			matchJSON = string(raw)
		}
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.UpsertArsenalEntry(ctx, &pb.UpsertArsenalEntryRequest{Entry: &pb.ArsenalEntry{
			EntryId: arsenalUpsertFlags.id, Name: name, Kind: kind,
			Severity: arsenalUpsertFlags.severity, Summary: arsenalUpsertFlags.summary,
			VrfId: arsenalUpsertFlags.project, MatchJson: matchJSON,
			CapabilityIds: splitArsenalList(arsenalUpsertFlags.capabilities),
			Tags:          splitArsenalList(arsenalUpsertFlags.tags),
			Status:        arsenalUpsertFlags.status,
		}})
		if err != nil {
			return err
		}
		e := resp.GetEntry()
		fmt.Printf("arsenal entry %s saved (name=%s kind=%s severity=%s status=%s vrf=%s)\n",
			e.GetEntryId(), e.GetName(), e.GetKind(), e.GetSeverity(), e.GetStatus(), e.GetVrfId())
		return nil
	},
}

var arsenalDeleteCmd = &cobra.Command{
	Use:   "delete <entry_id>",
	Short: "Delete an arsenal entry",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		if _, err := client.DeleteArsenalEntry(ctx, &pb.DeleteArsenalEntryRequest{EntryId: args[0]}); err != nil {
			return err
		}
		fmt.Printf("arsenal entry %s deleted\n", args[0])
		return nil
	},
}

var arsenalMatchFlags struct {
	project, entry string
	jsonOut        bool
}

var arsenalMatchCmd = &cobra.Command{
	Use:   "match [--project <vrf>] [--entry <entry_id>]",
	Short: "Deterministically match active arsenal fingerprints against world-model entities and artifacts",
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 30*time.Second)
		defer cancel()
		resp, err := client.MatchArsenal(ctx, &pb.MatchArsenalRequest{
			VrfId: arsenalMatchFlags.project, EntryId: arsenalMatchFlags.entry,
		})
		if err != nil {
			return err
		}
		if arsenalMatchFlags.jsonOut {
			raw, _ := json.MarshalIndent(resp.GetMatches(), "", "  ")
			fmt.Println(string(raw))
			return nil
		}
		if len(resp.GetMatches()) == 0 {
			fmt.Println("no matches")
			return nil
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "ENTRY\tNAME\tTARGET\tTARGET_ID\tVRF\tSEVERITY\tCAPABILITIES\tMATCHED_RULE")
		for _, m := range resp.GetMatches() {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", m.GetEntryId(), m.GetName(),
				m.GetTargetType(), m.GetTargetId(), m.GetVrfId(), m.GetSeverity(),
				strings.Join(m.GetCapabilityIds(), ","), m.GetMatchedRule())
		}
		return w.Flush()
	},
}

func init() {
	rootCmd.AddCommand(arsenalCmd)
	arsenalCmd.AddCommand(arsenalListCmd, arsenalUpsertCmd, arsenalDeleteCmd, arsenalMatchCmd)

	arsenalListCmd.Flags().StringVar(&arsenalListFlags.kind, "kind", "", "filter by kind (weapon|zeroday|recipe|fingerprint)")
	arsenalListCmd.Flags().StringVar(&arsenalListFlags.status, "status", "", "filter by status (ACTIVE|RETIRED)")
	arsenalListCmd.Flags().StringVar(&arsenalListFlags.project, "project", "", "filter by project/VRF id")
	arsenalListCmd.Flags().StringVar(&arsenalListFlags.query, "query", "", "substring filter over id/name/summary/tags/capabilities")

	arsenalUpsertCmd.Flags().StringVar(&arsenalUpsertFlags.id, "id", "", "entry id (empty generates a new id)")
	arsenalUpsertCmd.Flags().StringVar(&arsenalUpsertFlags.name, "name", "", "display name (required)")
	arsenalUpsertCmd.Flags().StringVar(&arsenalUpsertFlags.kind, "kind", "", "weapon|zeroday|recipe|fingerprint (required)")
	arsenalUpsertCmd.Flags().StringVar(&arsenalUpsertFlags.severity, "severity", "", "low|medium|high|critical (default medium)")
	arsenalUpsertCmd.Flags().StringVar(&arsenalUpsertFlags.summary, "summary", "", "operator summary")
	arsenalUpsertCmd.Flags().StringVar(&arsenalUpsertFlags.project, "project", "", "optional project/VRF scope (empty = global)")
	arsenalUpsertCmd.Flags().StringVar(&arsenalUpsertFlags.match, "match-json", "", "fingerprint match spec JSON")
	arsenalUpsertCmd.Flags().StringVar(&arsenalUpsertFlags.matchFile, "match-file", "", "path to fingerprint match spec JSON")
	arsenalUpsertCmd.Flags().StringVar(&arsenalUpsertFlags.capabilities, "capabilities", "", "comma-separated capability contract ids")
	arsenalUpsertCmd.Flags().StringVar(&arsenalUpsertFlags.tags, "tags", "", "comma-separated tags")
	arsenalUpsertCmd.Flags().StringVar(&arsenalUpsertFlags.status, "status", "", "ACTIVE|RETIRED")

	arsenalMatchCmd.Flags().StringVar(&arsenalMatchFlags.project, "project", "", "limit matching to a project/VRF")
	arsenalMatchCmd.Flags().StringVar(&arsenalMatchFlags.entry, "entry", "", "only evaluate one entry")
	arsenalMatchCmd.Flags().BoolVar(&arsenalMatchFlags.jsonOut, "json", false, "print matches as JSON")
}
