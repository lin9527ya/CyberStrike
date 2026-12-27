package main

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

var diagnoseFlags struct {
	trace, task, session, format string
}

var diagnoseCmd = &cobra.Command{
	Use:   "diagnose",
	Short: "Single-pane diagnostic view for a TraceID, task or session",
	RunE: func(cmd *cobra.Command, args []string) error {
		if strings.TrimSpace(diagnoseFlags.trace) == "" && strings.TrimSpace(diagnoseFlags.task) == "" && strings.TrimSpace(diagnoseFlags.session) == "" {
			return fmt.Errorf("one of --trace, --task or --session is required")
		}
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 30*time.Second)
		defer cancel()
		resp, err := client.GetDiagnostics(ctx, &pb.GetDiagnosticsRequest{
			TraceId: diagnoseFlags.trace, TaskId: diagnoseFlags.task, SessionId: diagnoseFlags.session,
		})
		if err != nil {
			return err
		}
		switch strings.ToLower(diagnoseFlags.format) {
		case "json":
			raw, err := protojson.MarshalOptions{Multiline: true, Indent: "  ", UseProtoNames: true}.Marshal(resp)
			if err != nil {
				return err
			}
			_, err = os.Stdout.Write(append(raw, '\n'))
			return err
		case "md", "markdown", "":
			fmt.Print(renderDiagnosticsMarkdown(resp))
			return nil
		default:
			return fmt.Errorf("diagnose: --format must be md or json")
		}
	},
}

func mdSafe(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > 180 {
		s = s[:180] + "..."
	}
	return s
}

func mdEvidence(m map[string]string) string {
	if len(m) == 0 {
		return ""
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+m[k])
	}
	return strings.Join(parts, ", ")
}

func trimState(s, prefix string) string { return strings.TrimPrefix(s, prefix) }

func renderDiagnosticsMarkdown(r *pb.GetDiagnosticsResponse) string {
	var b strings.Builder
	b.WriteString("# CyberStrike Diagnostic View\n\n")
	fmt.Fprintf(&b, "- Generated: `%s`\n", formatTime(r.GetGeneratedAt()))
	fmt.Fprintf(&b, "- Query: `%s`\n", r.GetQuery())
	fmt.Fprintf(&b, "- Summary: `%s`\n", r.GetSummary())
	fmt.Fprintf(&b, "- Probable layer: **%s**\n\n", r.GetProbableLayer())

	b.WriteString("## Findings\n\n")
	if len(r.GetFindings()) == 0 {
		b.WriteString("_No findings._\n")
	} else {
		b.WriteString("| Layer | Status | Detail | Evidence |\n| --- | --- | --- | --- |\n")
		for _, f := range r.GetFindings() {
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", mdSafe(f.GetLayer()), mdSafe(f.GetStatus()), mdSafe(f.GetDetail()), mdSafe(mdEvidence(f.GetEvidence())))
		}
	}

	b.WriteString("\n## Sessions\n\n")
	if len(r.GetSessions()) == 0 {
		b.WriteString("_No sessions._\n")
	} else {
		b.WriteString("| Session | State | Host | User | VRF | Sleep | Last Seen |\n| --- | --- | --- | --- | --- | --- | --- |\n")
		for _, s := range r.GetSessions() {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %ds | %s |\n", s.GetSessionId(), s.GetState(), mdSafe(s.GetHostname()),
				mdSafe(s.GetUsername()), s.GetVrfId(), s.GetSleepSec(), formatTime(s.GetLastSeenAt()))
		}
	}

	b.WriteString("\n## Tasks\n\n")
	if len(r.GetTasks()) == 0 {
		b.WriteString("_No tasks._\n")
	} else {
		b.WriteString("| Task | Capability | State | Error | Actor | Trace | Updated |\n| --- | --- | --- | --- | --- | --- | --- |\n")
		for _, t := range r.GetTasks() {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s |\n", t.GetTaskId(), t.GetCapabilityId(),
				trimState(t.GetState().String(), "TASK_STATE_"), trimState(t.GetErrorCode().String(), "SEMANTIC_ERROR_CODE_"),
				mdSafe(t.GetActor().GetActorId()), t.GetTraceId(), formatTime(t.GetUpdatedAt()))
		}
	}

	b.WriteString("\n## Leases\n\n")
	if len(r.GetLeases()) == 0 {
		b.WriteString("_No active/matching leases._\n")
	} else {
		b.WriteString("| Session | Mode | Holder | Kind | Fencing | Phase | Expires |\n| --- | --- | --- | --- | --- | --- | --- |\n")
		for _, l := range r.GetLeases() {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %d | %s | %s |\n", l.GetSessionId(),
				trimState(l.GetLockMode().String(), "LEASE_MODE_"), mdSafe(l.GetHolderId()), l.GetHolderKind(),
				l.GetFencingToken(), trimState(l.GetLeasePhase().String(), "LEASE_PHASE_"), formatTime(l.GetExpiresAt()))
		}
	}

	b.WriteString("\n## Transitions\n\n")
	if len(r.GetTransitions()) == 0 {
		b.WriteString("_No transitions._\n")
	} else {
		b.WriteString("| Time | Task | From | To | Reason | Actor |\n| --- | --- | --- | --- | --- | --- |\n")
		for _, tr := range r.GetTransitions() {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n", formatTime(tr.GetOccurredAt()), tr.GetTaskId(),
				trimState(tr.GetFromState().String(), "TASK_STATE_"), trimState(tr.GetToState().String(), "TASK_STATE_"),
				mdSafe(tr.GetReason()), mdSafe(tr.GetActorId()))
		}
	}

	b.WriteString("\n## Events (Outbox)\n\n")
	if len(r.GetEvents()) == 0 {
		b.WriteString("_No events._\n")
	} else {
		b.WriteString("| Seq | Time | Topic | Aggregate | Trace | Payload |\n| --- | --- | --- | --- | --- | --- |\n")
		for _, e := range r.GetEvents() {
			fmt.Fprintf(&b, "| %d | %s | %s | %s:%s | %s | `%s` |\n", e.GetSeq(), formatTimeMs(e.GetOccurredAtMs()),
				e.GetTopic(), e.GetAggregateType(), e.GetAggregateId(), e.GetTraceId(), mdSafe(e.GetPayloadJson()))
		}
	}

	b.WriteString("\n## Audit Ledger\n\n")
	if len(r.GetAudit()) == 0 {
		b.WriteString("_No audit entries._\n")
	} else {
		b.WriteString("| Time | Actor | Action | Target | Trace | Detail |\n| --- | --- | --- | --- | --- | --- |\n")
		for _, a := range r.GetAudit() {
			fmt.Fprintf(&b, "| %s | %s:%s | %s | %s:%s | %s | `%s` |\n", formatTimeMs(a.GetCreatedAtMs()),
				a.GetActorKind(), mdSafe(a.GetActorId()), a.GetAction(), a.GetTargetType(), mdSafe(a.GetTargetId()),
				a.GetTraceId(), mdSafe(a.GetDetailJson()))
		}
	}

	b.WriteString("\n## Footprints\n\n")
	if len(r.GetFootprints()) == 0 {
		b.WriteString("_No footprints._\n")
	} else {
		b.WriteString("| Footprint | Session | Kind | Target | Cleanup | Status |\n| --- | --- | --- | --- | --- | --- |\n")
		for _, f := range r.GetFootprints() {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n", f.GetFootprintId(), f.GetSessionId(),
				f.GetKind(), mdSafe(f.GetTarget()), f.GetCleanupCapabilityId(), f.GetStatus())
		}
	}
	return b.String()
}

func formatTimeMs(ms int64) string {
	if ms <= 0 {
		return "-"
	}
	return time.UnixMilli(ms).UTC().Format(time.RFC3339)
}

func init() {
	rootCmd.AddCommand(diagnoseCmd)
	diagnoseCmd.Flags().StringVar(&diagnoseFlags.trace, "trace", "", "TraceID to diagnose")
	diagnoseCmd.Flags().StringVar(&diagnoseFlags.task, "task", "", "Task ID to diagnose")
	diagnoseCmd.Flags().StringVar(&diagnoseFlags.session, "session", "", "Session ID to diagnose")
	diagnoseCmd.Flags().StringVar(&diagnoseFlags.format, "format", "md", "output format: md or json")
}
