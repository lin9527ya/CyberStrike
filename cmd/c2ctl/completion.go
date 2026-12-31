package main

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

const completionRPCTimeout = 2 * time.Second

func completeWithClient(fn func(ctx context.Context, client pb.ControlServiceClient) ([]string, error)) ([]string, cobra.ShellCompDirective) {
	client, conn, creds, err := connect()
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), completionRPCTimeout)
	defer cancel()
	comps, err := fn(ctx, client)
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	return comps, cobra.ShellCompDirectiveNoFileComp
}

func filterCompletions(comps []string, toComplete string) []string {
	if toComplete == "" {
		return comps
	}
	out := make([]string, 0, len(comps))
	for _, c := range comps {
		id, _, _ := strings.Cut(c, "\t")
		if strings.HasPrefix(id, toComplete) {
			out = append(out, c)
		}
	}
	return out
}

func completeSessionIDs(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	return completeWithClient(func(ctx context.Context, client pb.ControlServiceClient) ([]string, error) {
		resp, err := client.ListSessions(ctx, &pb.ListSessionsRequest{})
		if err != nil {
			return nil, err
		}
		comps := make([]string, 0, len(resp.GetSessions()))
		for _, s := range resp.GetSessions() {
			desc := strings.Join(nonEmpty(s.GetHostname(), s.GetUsername(), s.GetState()), " / ")
			comps = append(comps, s.GetSessionId()+"\t"+desc)
		}
		return filterCompletions(comps, toComplete), nil
	})
}

func completeCapabilityIDs(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	return completeWithClient(func(ctx context.Context, client pb.ControlServiceClient) ([]string, error) {
		resp, err := client.ListCapabilities(ctx, &pb.ListCapabilitiesRequest{})
		if err != nil {
			return nil, err
		}
		comps := make([]string, 0, len(resp.GetCapabilities()))
		for _, c := range resp.GetCapabilities() {
			desc := strings.TrimSpace(fmt.Sprintf("L%d %s", c.GetNoiseTier(), c.GetSummary()))
			comps = append(comps, c.GetId()+"\t"+desc)
		}
		sort.Strings(comps)
		return filterCompletions(comps, toComplete), nil
	})
}

func completeListenerIDs(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	return completeWithClient(func(ctx context.Context, client pb.ControlServiceClient) ([]string, error) {
		resp, err := client.ListListeners(ctx, &pb.ListListenersRequest{})
		if err != nil {
			return nil, err
		}
		comps := make([]string, 0, len(resp.GetListeners()))
		for _, l := range resp.GetListeners() {
			comps = append(comps, l.GetListenerId()+"\t"+strings.Join(nonEmpty(l.GetName(), l.GetKind(), l.GetUrl()), " "))
		}
		return filterCompletions(comps, toComplete), nil
	})
}

func completeTaskIDs(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	return completeWithClient(func(ctx context.Context, client pb.ControlServiceClient) ([]string, error) {
		resp, err := client.ListTasks(ctx, &pb.ListTasksRequest{Limit: 100})
		if err != nil {
			return nil, err
		}
		comps := make([]string, 0, len(resp.GetTasks()))
		for _, t := range resp.GetTasks() {
			desc := strings.Join(nonEmpty(t.GetCapabilityId(), t.GetState().String()), " ")
			comps = append(comps, t.GetTaskId()+"\t"+desc)
		}
		return filterCompletions(comps, toComplete), nil
	})
}

// completeRunArgs completes `c2ctl run <session_id> <capability_id>`.
func completeRunArgs(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	switch len(args) {
	case 0:
		return completeSessionIDs(cmd, args, toComplete)
	case 1:
		return completeCapabilityIDs(cmd, args, toComplete)
	default:
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
}

func nonEmpty(values ...string) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			out = append(out, v)
		}
	}
	return out
}

type paramProperty struct {
	Type        string `json:"type"`
	Description string `json:"description"`
	Enum        []any  `json:"enum"`
	Default     any    `json:"default"`
}

type paramSchema struct {
	Required   []string                 `json:"required"`
	Properties map[string]paramProperty `json:"properties"`
}

func parseParamSchema(schemaJSON string) paramSchema {
	var s paramSchema
	_ = json.Unmarshal([]byte(schemaJSON), &s)
	if s.Properties == nil {
		s.Properties = map[string]paramProperty{}
	}
	return s
}

func schemaParamNames(schemaJSON string, onlyRequired bool) []string {
	s := parseParamSchema(schemaJSON)
	required := map[string]bool{}
	for _, r := range s.Required {
		required[r] = true
	}
	keys := make([]string, 0, len(s.Properties))
	for k := range s.Properties {
		if onlyRequired && !required[k] {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func stringifySchemaValue(v any) string {
	switch t := v.(type) {
	case string:
		return t
	default:
		b, _ := json.Marshal(t)
		return string(b)
	}
}

// paramCompletionCandidates builds `key=` (or `key=enumValue`) suggestions
// for one capability's JSON parameter schema. When toComplete contains '=',
// enum values for that key are offered as full `key=value` candidates.
func paramCompletionCandidates(schemaJSON, toComplete string) []string {
	schema := parseParamSchema(schemaJSON)
	required := map[string]bool{}
	for _, r := range schema.Required {
		required[r] = true
	}
	if key, prefix, ok := strings.Cut(toComplete, "="); ok {
		prop, exists := schema.Properties[key]
		if !exists {
			return nil
		}
		var out []string
		for _, ev := range prop.Enum {
			val := stringifySchemaValue(ev)
			if strings.HasPrefix(val, prefix) {
				cand := key + "=" + val
				if prop.Description != "" {
					cand += "\t" + prop.Description
				}
				out = append(out, cand)
			}
		}
		return out
	}
	keys := make([]string, 0, len(schema.Properties))
	for k := range schema.Properties {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		if !strings.HasPrefix(k, toComplete) {
			continue
		}
		prop := schema.Properties[k]
		desc := strings.TrimSpace(prop.Description)
		var notes []string
		if required[k] {
			notes = append(notes, "required")
		}
		if prop.Default != nil {
			notes = append(notes, "default="+stringifySchemaValue(prop.Default))
		}
		if len(prop.Enum) > 0 {
			vals := make([]string, 0, len(prop.Enum))
			for _, ev := range prop.Enum {
				vals = append(vals, stringifySchemaValue(ev))
			}
			notes = append(notes, "enum="+strings.Join(vals, "|"))
		}
		if len(notes) > 0 {
			if desc != "" {
				desc += " "
			}
			desc += "(" + strings.Join(notes, ", ") + ")"
		}
		cand := k + "="
		if desc != "" {
			cand += "\t" + desc
		}
		out = append(out, cand)
	}
	return out
}

func completeRunParam(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if len(args) < 2 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	capabilityID := args[1]
	return completeWithClient(func(ctx context.Context, client pb.ControlServiceClient) ([]string, error) {
		resp, err := client.ListCapabilities(ctx, &pb.ListCapabilitiesRequest{})
		if err != nil {
			return nil, err
		}
		for _, c := range resp.GetCapabilities() {
			if c.GetId() == capabilityID {
				return paramCompletionCandidates(c.GetParamsSchemaJson(), toComplete), nil
			}
		}
		return nil, nil
	})
}

func printCapabilityDetails(ctx context.Context, client pb.ControlServiceClient, capabilityID string) error {
	resp, err := client.ListCapabilities(ctx, &pb.ListCapabilitiesRequest{})
	if err != nil {
		return err
	}
	var found *pb.CapabilityInfo
	for _, c := range resp.GetCapabilities() {
		if c.GetId() == capabilityID {
			found = c
			break
		}
	}
	if found == nil {
		return fmt.Errorf("capability %q not found", capabilityID)
	}
	fmt.Printf("CAPABILITY\t%s\nVERSION\t%s\nNOISE\tL%d\nDELIVERY\t%s\nSUMMARY\t%s\n",
		found.GetId(), found.GetVersion(), found.GetNoiseTier(), found.GetDelivery().String(), found.GetSummary())
	schema := parseParamSchema(found.GetParamsSchemaJson())
	required := map[string]bool{}
	for _, r := range schema.Required {
		required[r] = true
	}
	if len(schema.Properties) == 0 {
		fmt.Println("PARAMS\tnone (submit {} or use --params-json '{}')")
		return nil
	}
	fmt.Println("PARAMS")
	keys := make([]string, 0, len(schema.Properties))
	for k := range schema.Properties {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		prop := schema.Properties[k]
		parts := []string{"  " + k, "type=" + prop.Type}
		if required[k] {
			parts = append(parts, "required")
		}
		if prop.Default != nil {
			parts = append(parts, "default="+stringifySchemaValue(prop.Default))
		}
		if len(prop.Enum) > 0 {
			vals := make([]string, 0, len(prop.Enum))
			for _, ev := range prop.Enum {
				vals = append(vals, stringifySchemaValue(ev))
			}
			parts = append(parts, "enum="+strings.Join(vals, "|"))
		}
		if strings.TrimSpace(prop.Description) != "" {
			parts = append(parts, "- "+prop.Description)
		}
		fmt.Println(strings.Join(parts, " "))
	}
	fmt.Println("EXAMPLE")
	fmt.Printf("  c2ctl run <session_id> %s --param key=value   # or --params-json '{...}'\n", found.GetId())
	return nil
}

var capabilitiesShowCmd = &cobra.Command{
	Use:   "show <capability_id>",
	Short: "Show one capability manifest summary and parameter hints",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		return printCapabilityDetails(ctx, client, args[0])
	},
}

func init() {
	runCmd.ValidArgsFunction = completeRunArgs
	_ = runCmd.RegisterFlagCompletionFunc("param", completeRunParam)
	getTaskCmd.ValidArgsFunction = completeTaskIDs
	_ = updateListenerCmd.RegisterFlagCompletionFunc("id", completeListenerIDs)
	_ = deleteListenerCmd.RegisterFlagCompletionFunc("id", completeListenerIDs)
	capabilitiesCmd.AddCommand(capabilitiesShowCmd)
	capabilitiesShowCmd.ValidArgsFunction = completeCapabilityIDs
}
