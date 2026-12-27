package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/capability"
	"github.com/cyberstrike/cyberstrike/internal/pki"
)

func printPolicyVerdict(v *pb.PolicyVerdict) {
	if v == nil {
		return
	}
	fmt.Printf("verdict: %s\n", v.GetVerdict().String())
	fmt.Printf("track: %s\n", v.GetTrack().String())
	fmt.Printf("matched_rule: %s\n", v.GetMatchedRuleId())
	fmt.Printf("policy_version: %s\n", v.GetPolicyVersion())
	fmt.Printf("roe_version: %s\n", v.GetRoeVersion())
	fmt.Printf("reason: %s\n", v.GetReason())
	fmt.Printf("human_force_allowed: %v  can_escalate_to_hitl: %v\n",
		v.GetHumanForceAllowed(), v.GetCanEscalateToHitl())
	if len(v.GetSuggestedAlternatives()) > 0 {
		fmt.Println("suggested_alternatives:")
		for _, alt := range v.GetSuggestedAlternatives() {
			fmt.Printf("  - %s@%s noise=%d edr=%s: %s\n", alt.GetCapabilityId(), alt.GetVersion(),
				alt.GetNoiseTier(), alt.GetEdrRating(), alt.GetWhy())
		}
	}
	if raw := strings.TrimSpace(v.GetEvidenceJson()); raw != "" {
		var pretty json.RawMessage = []byte(raw)
		if indented, err := json.MarshalIndent(pretty, "", "  "); err == nil {
			// MarshalIndent on RawMessage produces nested JSON correctly.
			fmt.Printf("evidence: %s\n", indented)
		} else {
			fmt.Printf("evidence: %s\n", raw)
		}
	}
}

// ---------------------------------------------------------------------------
// policy simulate / list / apply
// ---------------------------------------------------------------------------

var policyCmd = &cobra.Command{Use: "policy", Short: "Inspect, simulate and hot-reload CEL policy"}

var policySimulateFlags struct {
	session, capabilityID, envelope, actorID, actorKind string
	params                                              []string
	force                                               bool
}

var policySimulateCmd = &cobra.Command{
	Use:   "simulate",
	Short: "Dry-run the policy pipeline for a session/capability without creating a task",
	RunE: func(cmd *cobra.Command, args []string) error {
		if policySimulateFlags.session == "" || policySimulateFlags.capabilityID == "" {
			return errors.New("--session and --capability are required")
		}
		params := map[string]string{}
		for _, p := range policySimulateFlags.params {
			k, v, ok := strings.Cut(p, "=")
			if !ok || k == "" {
				return fmt.Errorf("invalid --param %q (want key=value)", p)
			}
			params[k] = v
		}
		paramsJSON, _ := json.Marshal(params)
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.SimulatePolicy(ctx, &pb.SimulatePolicyRequest{
			SessionId: policySimulateFlags.session, CapabilityId: policySimulateFlags.capabilityID,
			ParamsJson: paramsJSON, Force: policySimulateFlags.force,
			EnvelopeId: policySimulateFlags.envelope, ActorId: policySimulateFlags.actorID,
			ActorKind: policySimulateFlags.actorKind,
		})
		if err != nil {
			return err
		}
		printPolicyVerdict(resp.GetVerdict())
		return nil
	},
}

var policyListCmd = &cobra.Command{
	Use:   "list",
	Short: "List active policy version, hash, RoE version and CEL rules",
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.ListPolicyRules(ctx, &pb.ListPolicyRulesRequest{})
		if err != nil {
			return err
		}
		fmt.Printf("policy_version: %s\npolicy_hash: %s\nroe_version: %s\n",
			resp.GetPolicyVersion(), resp.GetPolicyHash(), resp.GetRoeVersion())
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "PRIORITY\tTRACK\tACTION\tRULE\tREASON")
		for _, r := range resp.GetRules() {
			fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s\n", r.GetPriority(), r.GetTrack(), r.GetAction(),
				r.GetId(), r.GetReason())
		}
		return w.Flush()
	},
}

var policyApplyFlags struct{ file string }

var policyApplyCmd = &cobra.Command{
	Use:   "apply",
	Short: "Compile, regression-test and hot-reload a policy bundle (all-or-nothing)",
	RunE: func(cmd *cobra.Command, args []string) error {
		if policyApplyFlags.file == "" {
			return errors.New("--file is required")
		}
		raw, err := os.ReadFile(policyApplyFlags.file)
		if err != nil {
			return err
		}
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 20*time.Second)
		defer cancel()
		resp, err := client.ReloadPolicy(ctx, &pb.ReloadPolicyRequest{BundleYaml: string(raw)})
		if err != nil {
			return err
		}
		fmt.Printf("policy reloaded: version=%s hash=%s roe=%s rules=%d\n",
			resp.GetPolicyVersion(), resp.GetPolicyHash(), resp.GetRoeVersion(), resp.GetRuleCount())
		return nil
	},
}

// ---------------------------------------------------------------------------
// tactical envelopes
// ---------------------------------------------------------------------------

var envelopeCmd = &cobra.Command{Use: "envelope", Short: "Manage tactical envelopes"}

var createEnvelopeFlags struct {
	vrf                         string
	targetEntities, targetCIDRs []string
	capabilities, intentTags    []string
	maxNoise, riskBudget        uint32
	ttl                         time.Duration
	reason                      string
}

var envelopeCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Issue a bounded tactical envelope for multi-step authorization",
	RunE: func(cmd *cobra.Command, args []string) error {
		if createEnvelopeFlags.vrf == "" {
			return errors.New("--vrf is required")
		}
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.CreateEnvelope(ctx, &pb.CreateEnvelopeRequest{
			VrfId: createEnvelopeFlags.vrf, TargetEntityIds: createEnvelopeFlags.targetEntities,
			TargetCidrs: createEnvelopeFlags.targetCIDRs, CapabilityIds: createEnvelopeFlags.capabilities,
			IntentTags: createEnvelopeFlags.intentTags, MaxNoiseTier: createEnvelopeFlags.maxNoise,
			RiskBudget: createEnvelopeFlags.riskBudget,
			TtlSeconds: uint32(createEnvelopeFlags.ttl / time.Second),
			Reason:     createEnvelopeFlags.reason,
		})
		if err != nil {
			return err
		}
		env := resp.GetEnvelope()
		fmt.Printf("envelope %s created (vrf=%s max_noise=%d risk_budget=%d expires=%s)\n",
			env.GetEnvelopeId(), env.GetVrfId(), env.GetMaxNoiseTier(), env.GetRiskBudget(),
			formatTime(env.GetExpiresAt()))
		return nil
	},
}

var listEnvelopesFlags struct {
	vrf        string
	activeOnly bool
}

var envelopeListCmd = &cobra.Command{
	Use:   "list",
	Short: "List tactical envelopes",
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.ListEnvelopes(ctx, &pb.ListEnvelopesRequest{
			VrfId: listEnvelopesFlags.vrf, ActiveOnly: listEnvelopesFlags.activeOnly,
		})
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "ENVELOPE\tVRF\tSTATUS\tNOISE\tRISK_SPENT/BUDGET\tEXPIRES\tISSUER")
		for _, e := range resp.GetEnvelopes() {
			fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%d/%d\t%s\t%s\n", e.GetEnvelopeId(), e.GetVrfId(),
				e.GetStatus(), e.GetMaxNoiseTier(), e.GetRiskSpent(), e.GetRiskBudget(),
				formatTime(e.GetExpiresAt()), e.GetIssuedBy())
		}
		return w.Flush()
	},
}

var envelopeRevokeFlags struct{ reason string }

var envelopeRevokeCmd = &cobra.Command{
	Use:   "revoke <envelope_id>",
	Short: "Revoke a tactical envelope",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.RevokeEnvelope(ctx, &pb.RevokeEnvelopeRequest{
			EnvelopeId: args[0], Reason: envelopeRevokeFlags.reason,
		})
		if err != nil {
			return err
		}
		fmt.Printf("envelope %s status=%s\n", resp.GetEnvelope().GetEnvelopeId(), resp.GetEnvelope().GetStatus())
		return nil
	},
}

// ---------------------------------------------------------------------------
// HITL approvals
// ---------------------------------------------------------------------------

var approvalsCmd = &cobra.Command{Use: "approvals", Short: "HITL approval queue"}

var listApprovalsFlags struct{ all bool }

var approvalsListCmd = &cobra.Command{
	Use:   "list",
	Short: "List pending (or all) approvals",
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.ListApprovals(ctx, &pb.ListApprovalsRequest{IncludeDecided: listApprovalsFlags.all})
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "APPROVAL\tTASK\tSESSION\tCAPABILITY\tSTATE\tREQUESTED\tREQUESTER\tDECIDED_BY\tREASON")
		for _, a := range resp.GetApprovals() {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", a.GetApprovalId(), a.GetTaskId(),
				a.GetSessionId(), a.GetCapabilityId(), a.GetState(), formatTime(a.GetRequestedAt()),
				a.GetRequestedBy(), a.GetDecidedBy(), a.GetReason())
		}
		return w.Flush()
	},
}

var decideApprovalFlags struct{ reason string }

func decideApproval(taskID string, approve bool) error {
	client, conn, creds, err := connect()
	if err != nil {
		return err
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
	defer cancel()
	resp, err := client.DecideApproval(ctx, &pb.DecideApprovalRequest{
		TaskId: taskID, Approve: approve, Reason: decideApprovalFlags.reason,
	})
	if err != nil {
		return err
	}
	fmt.Printf("task %s -> %s\n", resp.GetTask().GetTaskId(), resp.GetTask().GetState().String())
	printTaskDetail(resp.GetTask())
	return nil
}

var approvalsApproveCmd = &cobra.Command{
	Use:   "approve <task_id>",
	Short: "Approve a pending task after re-validating precondition guards",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return decideApproval(args[0], true)
	},
}

var approvalsRejectCmd = &cobra.Command{
	Use:   "reject <task_id>",
	Short: "Reject a pending task",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return decideApproval(args[0], false)
	},
}

// ---------------------------------------------------------------------------
// leases
// ---------------------------------------------------------------------------

var leaseCmd = &cobra.Command{Use: "lease", Short: "Manage session leases and fencing tokens"}

var acquireLeaseFlags struct {
	mode string
	ttl  time.Duration
}

var leaseAcquireCmd = &cobra.Command{
	Use:   "acquire <session_id>",
	Short: "Acquire or renew a session lease (human priority preempts AI)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		mode := pb.LeaseMode_LEASE_MODE_SHARED_READ
		switch strings.ToLower(acquireLeaseFlags.mode) {
		case "shared", "shared_read":
		case "exclusive", "exclusive_mutate":
			mode = pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE
		default:
			return fmt.Errorf("invalid --mode %q (shared|exclusive)", acquireLeaseFlags.mode)
		}
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.AcquireLease(ctx, &pb.AcquireLeaseRequest{
			SessionId: args[0], LockMode: mode, TtlSeconds: uint32(acquireLeaseFlags.ttl / time.Second),
		})
		if err != nil {
			return err
		}
		printLease(resp.GetLease())
		return nil
	},
}

func printLease(l *pb.SessionLease) {
	if l == nil {
		return
	}
	fmt.Printf("session=%s lock=%s holder=%s holder_kind=%s priority=%d fencing_token=%d phase=%s expires=%s\n",
		l.GetSessionId(), l.GetLockMode().String(), l.GetHolderId(), l.GetHolderKind(),
		l.GetHolderPriority(), l.GetFencingToken(), l.GetLeasePhase().String(), formatTime(l.GetExpiresAt()))
	for _, h := range l.GetHolders() {
		fmt.Printf("  holder=%s holder_kind=%s priority=%d fencing_token=%d phase=%s expires=%s\n",
			h.GetHolderId(), h.GetHolderKind(), h.GetHolderPriority(), h.GetFencingToken(),
			h.GetLeasePhase().String(), formatTime(h.GetExpiresAt()))
	}
}

var renewLeaseFlags struct {
	token uint64
	ttl   time.Duration
}

var leaseRenewCmd = &cobra.Command{
	Use:   "renew <session_id>",
	Short: "Renew a held lease using its fencing token",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.RenewLease(ctx, &pb.RenewLeaseRequest{
			SessionId: args[0], FencingToken: renewLeaseFlags.token,
			TtlSeconds: uint32(renewLeaseFlags.ttl / time.Second),
		})
		if err != nil {
			return err
		}
		printLease(resp.GetLease())
		return nil
	},
}

var releaseLeaseFlags struct{ token uint64 }

var leaseReleaseCmd = &cobra.Command{
	Use:   "release <session_id>",
	Short: "Release a held lease",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.ReleaseLease(ctx, &pb.ReleaseLeaseRequest{
			SessionId: args[0], FencingToken: releaseLeaseFlags.token,
		})
		if err != nil {
			return err
		}
		printLease(resp.GetLease())
		return nil
	},
}

var leaseListCmd = &cobra.Command{
	Use:   "list",
	Short: "List session leases",
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.ListLeases(ctx, &pb.ListLeasesRequest{})
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "SESSION\tLOCK\tHOLDER\tKIND\tPRIORITY\tFENCING\tPHASE\tEXPIRES\tHOLDERS")
		for _, l := range resp.GetLeases() {
			holderIDs := make([]string, 0, len(l.GetHolders()))
			for _, h := range l.GetHolders() {
				holderIDs = append(holderIDs, h.GetHolderId())
			}
			holders := ""
			if len(holderIDs) > 0 {
				holders = "holders=" + strings.Join(holderIDs, ",")
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%d\t%s\t%s\t%s\n", l.GetSessionId(),
				l.GetLockMode().String(), l.GetHolderId(), l.GetHolderKind(), l.GetHolderPriority(),
				l.GetFencingToken(), l.GetLeasePhase().String(), formatTime(l.GetExpiresAt()), holders)
		}
		return w.Flush()
	},
}

// ---------------------------------------------------------------------------
// capability lint/publish, task cancel and graph
// ---------------------------------------------------------------------------

var capabilityCmd = &cobra.Command{Use: "capability", Short: "Lint and publish capability manifests"}

var capabilityLintFlags struct{ file string }

var capabilityLintCmd = &cobra.Command{
	Use:   "lint",
	Short: "Validate a manifest YAML against the three hard linter gates (local only)",
	RunE: func(cmd *cobra.Command, args []string) error {
		if capabilityLintFlags.file == "" {
			return errors.New("--file is required")
		}
		raw, err := os.ReadFile(capabilityLintFlags.file)
		if err != nil {
			return err
		}
		m, err := capability.ParseManifestYAML(raw)
		if err != nil {
			return err
		}
		b, err := capability.BuiltinFromManifest(m)
		if err != nil {
			return err
		}
		fmt.Printf("manifest %s@%s passed linter (noise_tier=%d delivery=%s mutates_state=%v)\n",
			b.ID, b.Version, b.NoiseTier, b.Delivery.String(), b.MutatesState)
		return nil
	},
}

var capabilityPublishFlags struct{ file, key, signatureFile string }

var capabilityPublishCmd = &cobra.Command{
	Use:   "publish",
	Short: "Lint and publish a capability manifest to the teamserver registry",
	RunE: func(cmd *cobra.Command, args []string) error {
		if capabilityPublishFlags.file == "" {
			return errors.New("--file is required")
		}
		if capabilityPublishFlags.key != "" && capabilityPublishFlags.signatureFile != "" {
			return errors.New("--key and --signature-file are mutually exclusive")
		}
		raw, err := os.ReadFile(capabilityPublishFlags.file)
		if err != nil {
			return err
		}
		var signature []byte
		switch {
		case capabilityPublishFlags.key != "":
			root, loadErr := pki.LoadColdRoot(capabilityPublishFlags.key)
			if loadErr != nil {
				return loadErr
			}
			signature = capability.SignManifest(raw, root.Private)
		case capabilityPublishFlags.signatureFile != "":
			signature, err = capability.ReadManifestSignatureFile(capabilityPublishFlags.signatureFile)
			if err != nil {
				return err
			}
		}
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.PublishCapability(ctx, &pb.PublishCapabilityRequest{ManifestYaml: string(raw), Signature: signature})
		if err != nil {
			return err
		}
		fmt.Printf("capability %s@%s published sha256=%s signed=%v\n", resp.GetCapability().GetId(),
			resp.GetCapability().GetVersion(), resp.GetManifestSha256(), len(signature) > 0)
		return nil
	},
}

var capabilitySignFlags struct{ file, key, out string }

var capabilitySignCmd = &cobra.Command{
	Use:   "sign",
	Short: "Sign a capability manifest with the offline cold-root Ed25519 key",
	RunE: func(cmd *cobra.Command, args []string) error {
		if capabilitySignFlags.file == "" || capabilitySignFlags.key == "" {
			return errors.New("--file and --key are required")
		}
		raw, err := os.ReadFile(capabilitySignFlags.file)
		if err != nil {
			return err
		}
		root, err := pki.LoadColdRoot(capabilitySignFlags.key)
		if err != nil {
			return err
		}
		sig := capability.SignManifest(raw, root.Private)
		out := capabilitySignFlags.out
		if out == "" {
			out = capabilitySignFlags.file + ".sig"
		}
		if err := capability.WriteManifestSignatureFile(out, sig); err != nil {
			return err
		}
		sum := sha256.Sum256(raw)
		fmt.Printf("signed %s sha256=%s signature=%s\n", capabilitySignFlags.file, hex.EncodeToString(sum[:]), out)
		return nil
	},
}

var taskCancelFlags struct{ reason string }

var taskCancelCmd = &cobra.Command{
	Use:   "cancel <task_id>",
	Short: "Cancel a task (local before dispatch, P0 CancelTask after dispatch)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.CancelTask(ctx, &pb.CancelTaskRequest{TaskId: args[0], Reason: taskCancelFlags.reason})
		if err != nil {
			return err
		}
		fmt.Printf("task %s state=%s\n", resp.GetTask().GetTaskId(), resp.GetTask().GetState().String())
		return nil
	},
}

var graphFlags struct{ vrf string }

var graphCmd = &cobra.Command{
	Use:   "graph",
	Short: "Show the world-model graph projection summary",
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.GetWorldGraph(ctx, &pb.GetWorldGraphRequest{VrfId: graphFlags.vrf})
		if err != nil {
			return err
		}
		fmt.Printf("world_version=%d nodes=%d edges=%d\n", resp.GetWorldVersion(),
			len(resp.GetNodes()), len(resp.GetEdges()))
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "NODE\tTYPE\tVRF\tEPOCH\tROE\tDECEPTION\tDIRTY")
		for _, n := range resp.GetNodes() {
			fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\t%d\t%v\n", n.GetEntityId(), n.GetEntityType(),
				n.GetVrfId(), n.GetEpoch(), n.GetRoeScope(), n.GetDeceptionScore(), n.GetStateDirty())
		}
		return w.Flush()
	},
}

func init() {
	rootCmd.AddCommand(policyCmd, envelopeCmd, approvalsCmd, leaseCmd, capabilityCmd, graphCmd)
	policyCmd.AddCommand(policySimulateCmd, policyListCmd, policyApplyCmd)
	policySimulateCmd.Flags().StringVar(&policySimulateFlags.session, "session", "", "session id")
	policySimulateCmd.Flags().StringVar(&policySimulateFlags.capabilityID, "capability", "", "capability id")
	policySimulateCmd.Flags().StringArrayVar(&policySimulateFlags.params, "param", nil, "capability parameter key=value")
	policySimulateCmd.Flags().StringVar(&policySimulateFlags.envelope, "envelope", "", "envelope id to evaluate")
	policySimulateCmd.Flags().BoolVar(&policySimulateFlags.force, "force", false, "simulate human --force")
	policySimulateCmd.Flags().StringVar(&policySimulateFlags.actorID, "actor-id", "", "actor id (operator only)")
	policySimulateCmd.Flags().StringVar(&policySimulateFlags.actorKind, "actor-kind", "", "simulate HUMAN or AI_AGENT (operator only)")
	policyApplyCmd.Flags().StringVar(&policyApplyFlags.file, "file", "", "policy bundle YAML file")

	envelopeCmd.AddCommand(envelopeCreateCmd, envelopeListCmd, envelopeRevokeCmd)
	envelopeCreateCmd.Flags().StringVar(&createEnvelopeFlags.vrf, "vrf", "", "VRF id")
	envelopeCreateCmd.Flags().StringArrayVar(&createEnvelopeFlags.targetEntities, "target-entity", nil, "allowed target entity id (repeatable)")
	envelopeCreateCmd.Flags().StringArrayVar(&createEnvelopeFlags.targetCIDRs, "target-cidr", nil, "allowed target CIDR (repeatable)")
	envelopeCreateCmd.Flags().StringArrayVar(&createEnvelopeFlags.capabilities, "capability", nil, "allowed capability id (repeatable)")
	envelopeCreateCmd.Flags().StringArrayVar(&createEnvelopeFlags.intentTags, "intent-tag", nil, "allowed capability intent tag (repeatable)")
	envelopeCreateCmd.Flags().Uint32Var(&createEnvelopeFlags.maxNoise, "max-noise", 3, "maximum noise tier")
	envelopeCreateCmd.Flags().Uint32Var(&createEnvelopeFlags.riskBudget, "risk-budget", 100, "total risk budget")
	envelopeCreateCmd.Flags().DurationVar(&createEnvelopeFlags.ttl, "ttl", 90*time.Minute, "envelope TTL")
	envelopeCreateCmd.Flags().StringVar(&createEnvelopeFlags.reason, "reason", "", "reason")
	envelopeListCmd.Flags().StringVar(&listEnvelopesFlags.vrf, "vrf", "", "filter by VRF")
	envelopeListCmd.Flags().BoolVar(&listEnvelopesFlags.activeOnly, "active", false, "only active envelopes")
	envelopeRevokeCmd.Flags().StringVar(&envelopeRevokeFlags.reason, "reason", "", "revocation reason")

	approvalsCmd.AddCommand(approvalsListCmd, approvalsApproveCmd, approvalsRejectCmd)
	approvalsListCmd.Flags().BoolVar(&listApprovalsFlags.all, "all", false, "include decided approvals")
	approvalsApproveCmd.Flags().StringVar(&decideApprovalFlags.reason, "reason", "approved by operator", "approval reason")
	approvalsRejectCmd.Flags().StringVar(&decideApprovalFlags.reason, "reason", "rejected by operator", "rejection reason")

	leaseCmd.AddCommand(leaseAcquireCmd, leaseRenewCmd, leaseReleaseCmd, leaseListCmd)
	leaseAcquireCmd.Flags().StringVar(&acquireLeaseFlags.mode, "mode", "exclusive", "shared|exclusive")
	leaseAcquireCmd.Flags().DurationVar(&acquireLeaseFlags.ttl, "ttl", 30*time.Minute, "lease TTL")
	leaseRenewCmd.Flags().Uint64Var(&renewLeaseFlags.token, "token", 0, "fencing token")
	leaseRenewCmd.Flags().DurationVar(&renewLeaseFlags.ttl, "ttl", 30*time.Minute, "lease TTL")
	leaseReleaseCmd.Flags().Uint64Var(&releaseLeaseFlags.token, "token", 0, "fencing token")

	capabilityCmd.AddCommand(capabilityLintCmd, capabilityPublishCmd, capabilitySignCmd)
	capabilityLintCmd.Flags().StringVar(&capabilityLintFlags.file, "file", "", "manifest YAML file")
	capabilityPublishCmd.Flags().StringVar(&capabilityPublishFlags.file, "file", "", "manifest YAML file")
	capabilityPublishCmd.Flags().StringVar(&capabilityPublishFlags.key, "key", "", "offline cold-root Ed25519 private key PEM used to sign the manifest")
	capabilityPublishCmd.Flags().StringVar(&capabilityPublishFlags.signatureFile, "signature-file", "", "detached Ed25519 signature file (64 raw bytes or 128 hex chars)")
	capabilitySignCmd.Flags().StringVar(&capabilitySignFlags.file, "file", "", "manifest YAML file")
	capabilitySignCmd.Flags().StringVar(&capabilitySignFlags.key, "key", "", "offline cold-root Ed25519 private key PEM")
	capabilitySignCmd.Flags().StringVar(&capabilitySignFlags.out, "out", "", "signature output path (default <file>.sig)")

	taskCmd.AddCommand(taskCancelCmd)
	taskCancelCmd.Flags().StringVar(&taskCancelFlags.reason, "reason", "", "cancellation reason")
	graphCmd.Flags().StringVar(&graphFlags.vrf, "vrf", "", "filter by VRF")
}
