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
	"github.com/cyberstrike/cyberstrike/internal/runbook"
	"github.com/cyberstrike/cyberstrike/internal/task"
)

var incidentCmd = &cobra.Command{
	Use:   "incident",
	Short: "Five-level compromise response runbooks (Docs/31)",
}

var incidentListCmd = &cobra.Command{
	Use:   "list",
	Short: "List the five compromise-response scenarios",
	RunE: func(cmd *cobra.Command, args []string) error {
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tLEVEL\tDEFAULT MODE\tREVERSIBLE\tHARDWARE\tTITLE")
		for _, s := range runbook.All() {
			fmt.Fprintf(w, "%s\tL%d\t%s\t%v\t%v\t%s\n", s.ID, s.Level, s.DefaultMode, s.Reversible, s.RequiresHardware, s.Title)
		}
		return w.Flush()
	},
}

var incidentShowCmd = &cobra.Command{
	Use:   "show <scenario>",
	Short: "Show steps and commands for one runbook scenario",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		s, ok := runbook.Get(args[0])
		if !ok {
			return fmt.Errorf("unknown incident scenario %q", args[0])
		}
		fmt.Printf("# %s (L%d): %s\n\n%s\n\nDefault mode: %s | reversible=%v | requires_hardware=%v\n\n## Steps\n",
			s.ID, s.Level, s.Title, s.Summary, s.DefaultMode, s.Reversible, s.RequiresHardware)
		for i, step := range s.Steps {
			fmt.Printf("%d. %s\n", i+1, step)
		}
		fmt.Println("\n## Commands")
		for _, c := range s.Commands {
			fmt.Println("  " + c)
		}
		return nil
	},
}

var incidentRunFlags struct {
	implant, edge, serial, agent, mode string
	confirm                            bool
	confirmPhrase, hardwareKey         string
}

var incidentRunCmd = &cobra.Command{
	Use:   "run <scenario>",
	Short: "Execute a compromise-response runbook against Teamserver",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		scenario, ok := runbook.Get(args[0])
		if !ok {
			return fmt.Errorf("unknown incident scenario %q", args[0])
		}
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 45*time.Second)
		defer cancel()
		switch scenario.ID {
		case "implant":
			return runIncidentImplant(ctx, client)
		case "edge":
			return runIncidentEdge(ctx, client)
		case "ai":
			return runIncidentAI(ctx, client)
		case "operator":
			return runIncidentOperator(ctx, client)
		case "teamserver":
			return runIncidentTeamserver(ctx, client)
		default:
			return fmt.Errorf("unsupported scenario %q", scenario.ID)
		}
	},
}

func runIncidentImplant(ctx context.Context, client pb.ControlServiceClient) error {
	uuid := strings.TrimSpace(incidentRunFlags.implant)
	if uuid == "" {
		return errors.New("--implant is required for the implant scenario")
	}
	resp, err := client.RevokeImplant(ctx, &pb.RevokeImplantRequest{ImplantUuid: uuid})
	if err != nil {
		return err
	}
	fmt.Printf("implant %s revoked status=%s\n", resp.GetImplant().GetImplantUuid(), resp.GetImplant().GetStatus())
	sessions, err := client.ListSessions(ctx, &pb.ListSessionsRequest{IncludeClosed: true})
	if err != nil {
		return err
	}
	cancelled := 0
	matchedSessions := 0
	for _, s := range sessions.GetSessions() {
		if s.GetImplantUuid() != uuid {
			continue
		}
		matchedSessions++
		tasks, err := client.ListTasks(ctx, &pb.ListTasksRequest{SessionId: s.GetSessionId(), Limit: 500})
		if err != nil {
			return err
		}
		for _, tk := range tasks.GetTasks() {
			if !task.IsTerminal(tk.GetState()) {
				if _, err := client.CancelTask(ctx, &pb.CancelTaskRequest{TaskId: tk.GetTaskId(), Reason: "incident.implant"}); err != nil {
					return fmt.Errorf("cancel task %s: %w", tk.GetTaskId(), err)
				}
				cancelled++
			}
		}
	}
	fmt.Printf("incident implant complete: sessions=%d tasks_cancelled=%d\n", matchedSessions, cancelled)
	return nil
}

func runIncidentEdge(ctx context.Context, client pb.ControlServiceClient) error {
	edgeID := strings.TrimSpace(incidentRunFlags.edge)
	if edgeID == "" {
		return errors.New("--edge is required for the edge scenario")
	}
	resp, err := client.RevokeEdgeNode(ctx, &pb.RevokeEdgeNodeRequest{EdgeId: edgeID})
	if err != nil {
		return err
	}
	fmt.Printf("edge %s revoked status=%s\n", resp.GetNode().GetEdgeId(), resp.GetNode().GetStatus())
	return nil
}

func runIncidentAI(ctx context.Context, client pb.ControlServiceClient) error {
	serial := strings.TrimSpace(incidentRunFlags.serial)
	agent := strings.TrimSpace(incidentRunFlags.agent)
	if serial == "" || agent == "" {
		return errors.New("--serial and --agent are required for the AI scenario")
	}
	if _, err := client.RevokeCertificate(ctx, &pb.RevokeCertificateRequest{Serial: serial, Reason: "incident.ai"}); err != nil {
		return err
	}
	fmt.Printf("ai certificate %s revoked\n", serial)
	leases, err := client.ListLeases(ctx, &pb.ListLeasesRequest{})
	if err != nil {
		return err
	}
	preempted := 0
	for _, l := range leases.GetLeases() {
		if l.GetLockMode() == pb.LeaseMode_LEASE_MODE_FREE {
			continue
		}
		holds := l.GetHolderId() == agent
		for _, h := range l.GetHolders() {
			if h.GetHolderId() == agent {
				holds = true
				break
			}
		}
		if !holds {
			continue
		}
		newLease, err := client.AcquireLease(ctx, &pb.AcquireLeaseRequest{
			SessionId: l.GetSessionId(), LockMode: pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE,
			TtlSeconds: 300, Phase: pb.LeasePhase_LEASE_PHASE_THINKING,
		})
		if err != nil {
			return fmt.Errorf("preempt lease on %s: %w", l.GetSessionId(), err)
		}
		fmt.Printf("session %s lease preempted: fencing_token %d -> %d\n", l.GetSessionId(), l.GetFencingToken(), newLease.GetLease().GetFencingToken())
		preempted++
	}
	sessions, err := client.ListSessions(ctx, &pb.ListSessionsRequest{IncludeClosed: true})
	if err != nil {
		return err
	}
	cancelled := 0
	for _, s := range sessions.GetSessions() {
		tasks, err := client.ListTasks(ctx, &pb.ListTasksRequest{SessionId: s.GetSessionId(), Limit: 500})
		if err != nil {
			return err
		}
		for _, tk := range tasks.GetTasks() {
			if tk.GetActor().GetActorId() == agent && !task.IsTerminal(tk.GetState()) {
				if _, err := client.CancelTask(ctx, &pb.CancelTaskRequest{TaskId: tk.GetTaskId(), Reason: "incident.ai"}); err != nil {
					return fmt.Errorf("cancel task %s: %w", tk.GetTaskId(), err)
				}
				cancelled++
			}
		}
	}
	envelopes, err := client.ListEnvelopes(ctx, &pb.ListEnvelopesRequest{ActiveOnly: true})
	if err != nil {
		return err
	}
	revokedEnvelopes := 0
	for _, e := range envelopes.GetEnvelopes() {
		if e.GetIssuedBy() != agent {
			continue
		}
		if _, err := client.RevokeEnvelope(ctx, &pb.RevokeEnvelopeRequest{EnvelopeId: e.GetEnvelopeId(), Reason: "incident.ai"}); err != nil {
			return fmt.Errorf("revoke envelope %s: %w", e.GetEnvelopeId(), err)
		}
		revokedEnvelopes++
	}
	fmt.Printf("incident ai complete: leases_preempted=%d tasks_cancelled=%d envelopes_revoked=%d\n", preempted, cancelled, revokedEnvelopes)
	return nil
}

func runIncidentOperator(ctx context.Context, client pb.ControlServiceClient) error {
	serial := strings.TrimSpace(incidentRunFlags.serial)
	if serial == "" {
		return errors.New("--serial is required for the operator scenario")
	}
	if _, err := client.RevokeCertificate(ctx, &pb.RevokeCertificateRequest{Serial: serial, Reason: "incident.operator"}); err != nil {
		return err
	}
	fmt.Printf("operator certificate %s revoked\n", serial)
	return nil
}

func runIncidentTeamserver(ctx context.Context, client pb.ControlServiceClient) error {
	mode := strings.ToLower(strings.TrimSpace(incidentRunFlags.mode))
	if mode == "" {
		mode = "freeze"
	}
	switch mode {
	case "freeze":
		resp, err := client.FreezeServer(ctx, &pb.FreezeServerRequest{Confirm: true, Reason: "incident.teamserver.freeze"})
		if err != nil {
			return err
		}
		fmt.Printf("teamserver freeze accepted=%v (reversible cold lock; key_envelope.sealed preserved)\n", resp.GetAccepted())
		time.Sleep(300 * time.Millisecond)
		return nil
	case "shred":
		if !incidentRunFlags.confirm {
			return errors.New("--confirm is required for mode=shred")
		}
		resp, err := shredEnvelopeWithHardware(ctx, client, incidentRunFlags.confirmPhrase, incidentRunFlags.hardwareKey)
		if err != nil {
			return err
		}
		fmt.Printf("teamserver irreversible shred accepted=%v\n", resp.GetAccepted())
		time.Sleep(400 * time.Millisecond)
		return nil
	default:
		return fmt.Errorf("unsupported teamserver mode %q (use freeze or shred)", mode)
	}
}

func init() {
	rootCmd.AddCommand(incidentCmd)
	incidentCmd.AddCommand(incidentListCmd, incidentShowCmd, incidentRunCmd)
	incidentRunCmd.Flags().StringVar(&incidentRunFlags.implant, "implant", "", "implant UUID (implant scenario)")
	incidentRunCmd.Flags().StringVar(&incidentRunFlags.edge, "edge", "", "edge ID (edge scenario)")
	incidentRunCmd.Flags().StringVar(&incidentRunFlags.serial, "serial", "", "certificate serial (ai/operator scenarios)")
	incidentRunCmd.Flags().StringVar(&incidentRunFlags.agent, "agent", "", "agent actor id / certificate CN (ai scenario)")
	incidentRunCmd.Flags().StringVar(&incidentRunFlags.mode, "mode", "freeze", "teamserver mode: freeze (default, reversible) or shred (irreversible)")
	incidentRunCmd.Flags().BoolVar(&incidentRunFlags.confirm, "confirm", false, "first explicit confirmation for teamserver shred")
	incidentRunCmd.Flags().StringVar(&incidentRunFlags.confirmPhrase, "confirm-phrase", "", "second explicit confirmation; must be SHRED-ENVELOPE")
	incidentRunCmd.Flags().StringVar(&incidentRunFlags.hardwareKey, "hardware-key", "", "offline Ed25519 signing key PEM for teamserver shred")
}
