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
	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/playbook"
)

var playbookCmd = &cobra.Command{
	Use:   "playbook",
	Short: "Manage governed deterministic playbooks (DAGs) and inspect run history",
}

var listPlaybooksCmd = &cobra.Command{
	Use:   "list",
	Short: "List built-in and custom playbooks",
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.ListPlaybooks(ctx, &pb.ListPlaybooksRequest{})
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tNAME\tNODES\tPOLICY\tMAX_NOISE\tBUILTIN\tUPDATED")
		for _, pbDef := range resp.GetPlaybooks() {
			updated := "-"
			if pbDef.GetUpdatedAt() > 0 {
				updated = time.UnixMilli(pbDef.GetUpdatedAt()).UTC().Format(time.RFC3339)
			}
			fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%d\t%v\t%s\n", pbDef.GetId(), pbDef.GetName(),
				len(pbDef.GetNodes()), pbDef.GetErrorPolicy(), pbDef.GetMaxNoiseTier(),
				pbDef.GetBuiltin(), updated)
		}
		return w.Flush()
	},
}

var getPlaybookCmd = &cobra.Command{
	Use:   "get <playbook_id>",
	Short: "Show one playbook definition (including node params templates)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.GetPlaybook(ctx, &pb.GetPlaybookRequest{PlaybookId: args[0]})
		if err != nil {
			return err
		}
		raw, err := protojson.MarshalOptions{Multiline: true, Indent: "  ", UseProtoNames: true}.Marshal(resp.GetPlaybook())
		if err != nil {
			return err
		}
		fmt.Println(string(raw))
		return nil
	},
}

var putPlaybookFlags struct{ file string }

var putPlaybookCmd = &cobra.Command{
	Use:   "put --file <playbook.json>",
	Short: "Create or update a custom playbook from a JSON definition",
	Long: `Reads a JSON playbook definition (same shape as "c2ctl playbook get" output) and
upserts it as a custom playbook. Built-in playbooks are immutable. Step params
may use strict templates: {{params.NAME}}, {{steps.NODE.task_id}},
{{steps.NODE.state}} (NODE must be an upstream dependency). Nodes may also use
kind="condition" (deterministic condition expression + when="true"/"false"
edges) and kind="delay" (delayMs 1..300000); task/delay edges accept
when="success"/"failure" and default edges keep the original dependency gate.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if strings.TrimSpace(putPlaybookFlags.file) == "" {
			return errors.New("--file is required")
		}
		raw, err := os.ReadFile(putPlaybookFlags.file)
		if err != nil {
			return err
		}
		var def playbook.Playbook
		if err := json.Unmarshal(raw, &def); err != nil {
			return fmt.Errorf("parse playbook JSON: %w", err)
		}
		if err := playbook.Validate(def); err != nil {
			return err
		}
		pbDef := &pb.Playbook{
			Id: def.ID, Name: def.Name, Description: def.Description, ErrorPolicy: def.ErrorPolicy,
			MaxNoiseTier: int32(def.MaxNoiseTier),
		}
		for _, n := range def.Nodes {
			paramsJSON := "{}"
			if len(n.Params) > 0 {
				b, err := json.Marshal(n.Params)
				if err != nil {
					return err
				}
				paramsJSON = string(b)
			}
			pbDef.Nodes = append(pbDef.Nodes, &pb.PlaybookNode{
				Id: n.ID, CapabilityId: n.CapabilityID, Label: n.Label, ParamsJson: paramsJSON,
				RequiresParams:  append([]string(nil), n.RequiresParam...),
				ContinueOnError: n.ContinueOnErr, Optional: n.Optional,
				Kind: n.Kind, Condition: n.Condition, DelayMs: int32(n.DelayMs),
			})
		}
		for _, e := range def.Edges {
			pbDef.Edges = append(pbDef.Edges, &pb.PlaybookEdge{FromNode: e.From, ToNode: e.To, When: e.When})
		}
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.UpsertPlaybook(ctx, &pb.UpsertPlaybookRequest{Playbook: pbDef})
		if err != nil {
			return err
		}
		fmt.Printf("playbook %s saved (nodes=%d, policy=%s)\n", resp.GetPlaybook().GetId(),
			len(resp.GetPlaybook().GetNodes()), resp.GetPlaybook().GetErrorPolicy())
		return nil
	},
}

var deletePlaybookCmd = &cobra.Command{
	Use:   "delete <playbook_id>",
	Short: "Delete a custom playbook (built-ins are immutable)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		if _, err := client.DeletePlaybook(ctx, &pb.DeletePlaybookRequest{PlaybookId: args[0]}); err != nil {
			return err
		}
		fmt.Printf("playbook %s deleted\n", args[0])
		return nil
	},
}

var runPlaybookFlags struct {
	session          string
	params           []string
	paramsJSON       string
	waitDependencies bool
}

var runPlaybookCmd = &cobra.Command{
	Use:   "run <playbook_id> --session <session_id>",
	Short: "Execute a playbook through the governed task pipeline",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if strings.TrimSpace(runPlaybookFlags.session) == "" {
			return errors.New("--session is required")
		}
		paramsByNode := map[string]map[string]any{}
		if strings.TrimSpace(runPlaybookFlags.paramsJSON) != "" {
			if len(runPlaybookFlags.params) > 0 {
				return errors.New("--params-json cannot be combined with --param")
			}
			if err := json.Unmarshal([]byte(runPlaybookFlags.paramsJSON), &paramsByNode); err != nil {
				return fmt.Errorf("parse --params-json: %w", err)
			}
		}
		for _, item := range runPlaybookFlags.params {
			eq := strings.Index(item, "=")
			if eq <= 0 {
				return fmt.Errorf("invalid --param %q (want node.key=value)", item)
			}
			lhs, value := item[:eq], item[eq+1:]
			dot := strings.Index(lhs, ".")
			if dot <= 0 || dot == len(lhs)-1 {
				return fmt.Errorf("invalid --param %q (want node.key=value)", item)
			}
			nodeID, key := lhs[:dot], lhs[dot+1:]
			if paramsByNode[nodeID] == nil {
				paramsByNode[nodeID] = map[string]any{}
			}
			paramsByNode[nodeID][key] = value
		}
		encoded := map[string]string{}
		for nodeID, params := range paramsByNode {
			raw, err := json.Marshal(params)
			if err != nil {
				return err
			}
			encoded[nodeID] = string(raw)
		}
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 6*time.Minute)
		defer cancel()
		resp, err := client.RunPlaybook(ctx, &pb.RunPlaybookRequest{
			PlaybookId: args[0], SessionId: runPlaybookFlags.session,
			ParamsJson: encoded, WaitDependencies: runPlaybookFlags.waitDependencies,
		})
		if err != nil {
			return err
		}
		printPlaybookRun(resp.GetRun())
		return nil
	},
}

var listPlaybookRunsFlags struct {
	playbook string
	session  string
	limit    uint32
}

var listPlaybookRunsCmd = &cobra.Command{
	Use:   "runs",
	Short: "List persisted playbook runs (newest first)",
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.ListPlaybookRuns(ctx, &pb.ListPlaybookRunsRequest{
			PlaybookId: listPlaybookRunsFlags.playbook, SessionId: listPlaybookRunsFlags.session,
			Limit: int32(listPlaybookRunsFlags.limit),
		})
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "RUN\tPLAYBOOK\tSESSION\tACTOR\tSUBMITTED\tCOMPLETED\tFAILED\tSKIPPED\tTRACE\tSTARTED")
		for _, run := range resp.GetRuns() {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s/%s\t%d\t%d\t%d\t%d\t%s\t%s\n",
				run.GetRunId(), run.GetPlaybookId(), run.GetSessionId(), run.GetActorKind(), run.GetActorId(),
				run.GetSubmitted(), run.GetCompleted(), run.GetFailed(), run.GetSkipped(), run.GetTraceId(),
				time.UnixMilli(run.GetStartedAt()).UTC().Format(time.RFC3339))
		}
		return w.Flush()
	},
}

func printPlaybookRun(run *pb.PlaybookRun) {
	if run == nil {
		return
	}
	fmt.Printf("playbook run %s playbook=%s session=%s trace=%s actor=%s/%s submitted=%d completed=%d failed=%d skipped=%d\n",
		run.GetRunId(), run.GetPlaybookId(), run.GetSessionId(), run.GetTraceId(),
		run.GetActorKind(), run.GetActorId(), run.GetSubmitted(), run.GetCompleted(), run.GetFailed(), run.GetSkipped())
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "NODE\tKIND\tCAPABILITY\tSTATUS\tSTATE\tTASK\tERROR")
	for _, nr := range run.GetResults() {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", nr.GetNodeId(), nr.GetKind(), nr.GetCapabilityId(),
			nr.GetStatus(), nr.GetState(), nr.GetTaskId(), nr.GetError())
	}
	_ = w.Flush()
}

func init() {
	rootCmd.AddCommand(playbookCmd)
	playbookCmd.AddCommand(listPlaybooksCmd, getPlaybookCmd, putPlaybookCmd, deletePlaybookCmd, runPlaybookCmd, listPlaybookRunsCmd)

	putPlaybookCmd.Flags().StringVar(&putPlaybookFlags.file, "file", "", "playbook JSON definition file")
	runPlaybookCmd.Flags().StringVar(&runPlaybookFlags.session, "session", "", "target session id (required)")
	runPlaybookCmd.Flags().StringArrayVar(&runPlaybookFlags.params, "param", nil, "node.key=value runtime parameter (repeatable)")
	runPlaybookCmd.Flags().StringVar(&runPlaybookFlags.paramsJSON, "params-json", "", "JSON map of node id -> parameter object")
	runPlaybookCmd.Flags().BoolVar(&runPlaybookFlags.waitDependencies, "wait-dependencies", false, "wait for upstream task terminal states before submitting dependents")
	listPlaybookRunsCmd.Flags().StringVar(&listPlaybookRunsFlags.playbook, "playbook", "", "filter by playbook id")
	listPlaybookRunsCmd.Flags().StringVar(&listPlaybookRunsFlags.session, "session", "", "filter by session id")
	listPlaybookRunsCmd.Flags().Uint32Var(&listPlaybookRunsFlags.limit, "limit", 50, "maximum runs")
}
