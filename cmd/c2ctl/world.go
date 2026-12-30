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
)

var worldCmd = &cobra.Command{
	Use:   "world",
	Short: "World-model governance, entity merge/split and deterministic path planning",
}

var worldMergeFlags struct{ reason string }

var worldMergeCmd = &cobra.Command{
	Use:   "merge <source_entity_id> <target_entity_id>",
	Short: "Merge source entity into target (source becomes SUPERSEDED_BY_MERGE)",
	Args:  cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.MergeEntities(ctx, &pb.MergeEntitiesRequest{
			SourceEntityId: args[0], TargetEntityId: args[1], Reason: worldMergeFlags.reason,
		})
		if err != nil {
			return err
		}
		fmt.Printf("merged %s -> %s source_epoch=%d target_epoch=%d invalidated_approvals=%d world_version=%d\n",
			resp.GetSourceEntityId(), resp.GetTargetEntityId(), resp.GetSourceEpoch(), resp.GetTargetEpoch(),
			resp.GetInvalidatedApprovals(), resp.GetWorldVersion())
		return nil
	},
}

var worldSplitFlags struct {
	anchorType  string
	anchorValue string
	entityType  string
	reason      string
}

var worldSplitCmd = &cobra.Command{
	Use:   "split <source_entity_id>",
	Short: "Split a new entity from source using a new anchor (source becomes SUPERSEDED_BY_SPLIT)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if strings.TrimSpace(worldSplitFlags.anchorType) == "" || strings.TrimSpace(worldSplitFlags.anchorValue) == "" {
			return errors.New("--anchor-type and --anchor-value are required")
		}
		entityType, err := parseWorldEntityType(worldSplitFlags.entityType)
		if err != nil {
			return err
		}
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.SplitEntity(ctx, &pb.SplitEntityRequest{
			SourceEntityId: args[0], NewAnchorType: worldSplitFlags.anchorType,
			NewAnchorValue: worldSplitFlags.anchorValue, NewEntityType: entityType, Reason: worldSplitFlags.reason,
		})
		if err != nil {
			return err
		}
		fmt.Printf("split %s -> %s source_epoch=%d invalidated_approvals=%d world_version=%d\n",
			resp.GetSourceEntityId(), resp.GetNewEntityId(), resp.GetSourceEpoch(),
			resp.GetInvalidatedApprovals(), resp.GetWorldVersion())
		return nil
	},
}

func parseWorldEntityType(raw string) (pb.EntityType, error) {
	v := strings.ToUpper(strings.TrimSpace(raw))
	if v == "" {
		return pb.EntityType_ENTITY_TYPE_HOST, nil
	}
	if !strings.HasPrefix(v, "ENTITY_TYPE_") {
		v = "ENTITY_TYPE_" + v
	}
	if enumValue, ok := pb.EntityType_value[v]; ok {
		return pb.EntityType(enumValue), nil
	}
	return pb.EntityType_ENTITY_TYPE_UNSPECIFIED, fmt.Errorf("invalid --type %q (want host, identity, endpoint, session or security_control)", raw)
}

var worldPathsFlags struct {
	vrf      string
	from     string
	to       string
	maxHops  uint32
	maxPaths uint32
}

var worldPathsCmd = &cobra.Command{
	Use:   "paths",
	Short: "Compute deterministic OPSEC-weighted attack paths in one VRF",
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.QueryAttackPaths(ctx, &pb.QueryAttackPathsRequest{
			VrfId: worldPathsFlags.vrf, FromEntityId: worldPathsFlags.from, ToEntityId: worldPathsFlags.to,
			MaxHops: worldPathsFlags.maxHops, MaxPaths: worldPathsFlags.maxPaths,
		})
		if err != nil {
			return err
		}
		fmt.Printf("world_version=%d vrf=%s algorithm=%s paths=%d\n",
			resp.GetWorldVersion(), resp.GetVrfId(), resp.GetAlgorithm(), len(resp.GetPaths()))
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "PATH\tHOPS\tCOST\tCHAIN")
		for i, p := range resp.GetPaths() {
			var b strings.Builder
			for j, n := range p.GetNodes() {
				if j > 0 {
					edgeType := ""
					if j-1 < len(p.GetEdgeTypes()) {
						edgeType = p.GetEdgeTypes()[j-1]
					}
					fmt.Fprintf(&b, " --%s--> ", edgeType)
				}
				fmt.Fprintf(&b, "%s(%s)", strings.TrimPrefix(n.GetEntityType(), "ENTITY_TYPE_"), n.GetEntityId())
			}
			fmt.Fprintf(w, "%d\t%d\t%.2f\t%s\n", i, p.GetHops(), p.GetOpsecCost(), b.String())
		}
		return w.Flush()
	},
}

var worldFrontierFlags struct {
	vrf          string
	limit        uint32
	maxDeception uint32
}

var worldFrontierCmd = &cobra.Command{
	Use:   "frontier",
	Short: "List deterministic low-noise unexplored frontier candidates in one VRF",
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.QueryUnexploredFrontier(ctx, &pb.QueryUnexploredFrontierRequest{
			VrfId: worldFrontierFlags.vrf, Limit: worldFrontierFlags.limit,
			MaxDeceptionScore: worldFrontierFlags.maxDeception,
		})
		if err != nil {
			return err
		}
		fmt.Printf("world_version=%d vrf=%s frontier=%d\n",
			resp.GetWorldVersion(), resp.GetVrfId(), len(resp.GetFrontier()))
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "ENTITY\tTYPE\tDECEPTION\tDIRTY\tOUT\tIN")
		for _, n := range resp.GetFrontier() {
			fmt.Fprintf(w, "%s\t%s\t%d\t%v\t%d\t%d\n", n.GetEntityId(),
				strings.TrimPrefix(n.GetEntityType(), "ENTITY_TYPE_"), n.GetDeceptionScore(),
				n.GetStateDirty(), n.GetOutgoingEdges(), n.GetIncomingEdges())
		}
		return w.Flush()
	},
}

func init() {
	rootCmd.AddCommand(worldCmd)
	worldCmd.AddCommand(worldMergeCmd, worldSplitCmd, worldPathsCmd, worldFrontierCmd)
	worldMergeCmd.Flags().StringVar(&worldMergeFlags.reason, "reason", "", "merge reason recorded in audit/outbox")
	worldSplitCmd.Flags().StringVar(&worldSplitFlags.anchorType, "anchor-type", "", "new entity anchor type (e.g. hostname, username, ip)")
	worldSplitCmd.Flags().StringVar(&worldSplitFlags.anchorValue, "anchor-value", "", "new entity anchor value")
	worldSplitCmd.Flags().StringVar(&worldSplitFlags.entityType, "type", "host", "new entity type: host, identity, endpoint, session or security_control")
	worldSplitCmd.Flags().StringVar(&worldSplitFlags.reason, "reason", "", "split reason recorded in audit/outbox")
	worldPathsCmd.Flags().StringVar(&worldPathsFlags.vrf, "vrf", "", "VRF id (inferred from --from/--to when omitted)")
	worldPathsCmd.Flags().StringVar(&worldPathsFlags.from, "from", "", "source entity id (default: SESSION/IDENTITY nodes)")
	worldPathsCmd.Flags().StringVar(&worldPathsFlags.to, "to", "", "target entity id (default: SECRET/privileged IDENTITY nodes)")
	worldPathsCmd.Flags().Uint32Var(&worldPathsFlags.maxHops, "max-hops", 4, "maximum hops (1..8)")
	worldPathsCmd.Flags().Uint32Var(&worldPathsFlags.maxPaths, "max-paths", 5, "maximum paths (1..10)")
	worldFrontierCmd.Flags().StringVar(&worldFrontierFlags.vrf, "vrf", "", "VRF id (required)")
	worldFrontierCmd.Flags().Uint32Var(&worldFrontierFlags.limit, "limit", 25, "maximum frontier entries (1..200)")
	worldFrontierCmd.Flags().Uint32Var(&worldFrontierFlags.maxDeception, "max-deception", 60, "maximum deception score (0..100)")
}
