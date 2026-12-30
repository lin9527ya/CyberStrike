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

var teamCmd = &cobra.Command{
	Use:   "team",
	Short: "Manage teams, memberships, one-time invites and project ownership",
}

var teamListCmd = &cobra.Command{
	Use:   "list",
	Short: "List teams visible to the current operator",
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.ListTeams(ctx, &pb.ListTeamsRequest{})
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "TEAM_ID\tNAME\tSTATUS\tCALLER_ROLE\tMEMBERS\tPROJECTS\tDESCRIPTION")
		for _, t := range resp.GetTeams() {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%d\t%s\n", t.GetTeamId(), t.GetName(), t.GetStatus(),
				t.GetCallerRole(), t.GetMemberCount(), t.GetProjectCount(), t.GetDescription())
		}
		return w.Flush()
	},
}

var teamCreateFlags struct {
	name, description string
}

var teamCreateCmd = &cobra.Command{
	Use:   "create --name <name> [--description ...]",
	Short: "Create a team (a named operator creator becomes its first owner)",
	RunE: func(cmd *cobra.Command, args []string) error {
		if strings.TrimSpace(teamCreateFlags.name) == "" {
			return errors.New("--name is required")
		}
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.CreateTeam(ctx, &pb.CreateTeamRequest{Name: teamCreateFlags.name, Description: teamCreateFlags.description})
		if err != nil {
			return err
		}
		t := resp.GetTeam()
		fmt.Printf("team %s created (name=%s status=%s caller_role=%s)\n", t.GetTeamId(), t.GetName(), t.GetStatus(), t.GetCallerRole())
		return nil
	},
}

var teamUpdateFlags struct {
	name, description, status string
}

var teamUpdateCmd = &cobra.Command{
	Use:   "update <team_id> [--name ...] [--description ...] [--status ACTIVE|ARCHIVED]",
	Short: "Update team metadata or archive/unarchive it",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if !cmd.Flags().Changed("name") && !cmd.Flags().Changed("description") && !cmd.Flags().Changed("status") {
			return errors.New("at least one of --name/--description/--status is required")
		}
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		req := &pb.UpdateTeamRequest{TeamId: args[0], Name: teamUpdateFlags.name, Status: teamUpdateFlags.status}
		if cmd.Flags().Changed("description") {
			req.Description = teamUpdateFlags.description
			req.DescriptionSet = true
		}
		resp, err := client.UpdateTeam(ctx, req)
		if err != nil {
			return err
		}
		t := resp.GetTeam()
		fmt.Printf("team %s updated (name=%s status=%s)\n", t.GetTeamId(), t.GetName(), t.GetStatus())
		return nil
	},
}

var teamDeleteCmd = &cobra.Command{
	Use:   "delete <team_id>",
	Short: "Delete a team (requires no assigned projects; memberships and invites are removed)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		if _, err := client.DeleteTeam(ctx, &pb.DeleteTeamRequest{TeamId: args[0]}); err != nil {
			return err
		}
		fmt.Printf("team %s deleted\n", args[0])
		return nil
	},
}

var teamMemberCmd = &cobra.Command{Use: "member", Short: "Manage team members"}

var teamMemberAddFlags struct{ role string }

var teamMemberAddCmd = &cobra.Command{
	Use:   "add <team_id> <operator_id> [--role owner|admin|member]",
	Short: "Add an active operator account to a team",
	Args:  cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.AddTeamMember(ctx, &pb.AddTeamMemberRequest{TeamId: args[0], OperatorId: args[1], TeamRole: teamMemberAddFlags.role})
		if err != nil {
			return err
		}
		m := resp.GetMember()
		fmt.Printf("team member added: team=%s operator=%s name=%s role=%s\n", m.GetTeamId(), m.GetOperatorId(), m.GetOperatorName(), m.GetTeamRole())
		return nil
	},
}

var teamMemberUpdateFlags struct{ role string }

var teamMemberUpdateCmd = &cobra.Command{
	Use:   "update <team_id> <operator_id> --role owner|admin|member",
	Short: "Change a team member's role (cannot demote the last owner)",
	Args:  cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		if strings.TrimSpace(teamMemberUpdateFlags.role) == "" {
			return errors.New("--role is required")
		}
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.UpdateTeamMember(ctx, &pb.UpdateTeamMemberRequest{TeamId: args[0], OperatorId: args[1], TeamRole: teamMemberUpdateFlags.role})
		if err != nil {
			return err
		}
		m := resp.GetMember()
		fmt.Printf("team member updated: team=%s operator=%s role=%s\n", m.GetTeamId(), m.GetOperatorId(), m.GetTeamRole())
		return nil
	},
}

var teamMemberRemoveCmd = &cobra.Command{
	Use:   "remove <team_id> <operator_id>",
	Short: "Remove a member from a team (cannot remove the last owner)",
	Args:  cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		if _, err := client.RemoveTeamMember(ctx, &pb.RemoveTeamMemberRequest{TeamId: args[0], OperatorId: args[1]}); err != nil {
			return err
		}
		fmt.Printf("team member removed: team=%s operator=%s\n", args[0], args[1])
		return nil
	},
}

var teamMemberListCmd = &cobra.Command{
	Use:   "list <team_id>",
	Short: "List team members",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.ListTeamMembers(ctx, &pb.ListTeamMembersRequest{TeamId: args[0]})
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "OPERATOR_ID\tNAME\tROLE\tADDED_BY\tADDED_AT")
		for _, m := range resp.GetMembers() {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", m.GetOperatorId(), m.GetOperatorName(), m.GetTeamRole(),
				m.GetAddedBy(), formatTimeMs(m.GetAddedAt()))
		}
		return w.Flush()
	},
}

var teamInviteCmd = &cobra.Command{Use: "invite", Short: "Manage one-time team invites"}

var teamInviteCreateFlags struct {
	role       string
	ttlSeconds uint32
}

var teamInviteCreateCmd = &cobra.Command{
	Use:   "create <team_id> <operator_id> [--role owner|admin|member] [--ttl-seconds 86400]",
	Short: "Create a one-time invite token for an existing operator account",
	Args:  cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.CreateTeamInvite(ctx, &pb.CreateTeamInviteRequest{
			TeamId: args[0], OperatorId: args[1], TeamRole: teamInviteCreateFlags.role, TtlSeconds: teamInviteCreateFlags.ttlSeconds,
		})
		if err != nil {
			return err
		}
		inv := resp.GetInvite()
		fmt.Printf("team invite %s created for operator %s (%s) role=%s expires=%s\n",
			inv.GetInviteId(), inv.GetOperatorId(), inv.GetOperatorName(), inv.GetTeamRole(), formatTimeMs(inv.GetExpiresAt()))
		fmt.Printf("one-time invite token (store it securely; only its hash is kept):\n%s\n", resp.GetToken())
		return nil
	},
}

var teamInviteListCmd = &cobra.Command{
	Use:   "list <team_id>",
	Short: "List team invites (never prints tokens)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.ListTeamInvites(ctx, &pb.ListTeamInvitesRequest{TeamId: args[0]})
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "INVITE_ID\tOPERATOR_ID\tNAME\tROLE\tEXPIRES\tSTATUS\tCREATED_BY")
		for _, inv := range resp.GetInvites() {
			status := "PENDING"
			if inv.GetAcceptedAt() > 0 {
				status = "ACCEPTED"
			} else if inv.GetRevokedAt() > 0 {
				status = "REVOKED"
			} else if inv.GetExpiresAt() <= time.Now().UTC().UnixMilli() {
				status = "EXPIRED"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", inv.GetInviteId(), inv.GetOperatorId(),
				inv.GetOperatorName(), inv.GetTeamRole(), formatTimeMs(inv.GetExpiresAt()), status, inv.GetCreatedBy())
		}
		return w.Flush()
	},
}

var teamInviteRevokeCmd = &cobra.Command{
	Use:   "revoke <invite_id>",
	Short: "Revoke a pending team invite",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.RevokeTeamInvite(ctx, &pb.RevokeTeamInviteRequest{InviteId: args[0]})
		if err != nil {
			return err
		}
		inv := resp.GetInvite()
		fmt.Printf("team invite %s revoked (revoked_at=%s)\n", inv.GetInviteId(), formatTimeMs(inv.GetRevokedAt()))
		return nil
	},
}

var teamInviteAcceptCmd = &cobra.Command{
	Use:   "accept <token>",
	Short: "Accept a one-time team invite with the bound operator's account token",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.AcceptTeamInvite(ctx, &pb.AcceptTeamInviteRequest{Token: args[0]})
		if err != nil {
			return err
		}
		m := resp.GetMember()
		fmt.Printf("invite accepted: team=%s (%s) operator=%s role=%s\n", m.GetTeamId(),
			resp.GetTeam().GetName(), m.GetOperatorId(), m.GetTeamRole())
		return nil
	},
}

func init() {
	rootCmd.AddCommand(teamCmd)
	teamCmd.AddCommand(teamListCmd, teamCreateCmd, teamUpdateCmd, teamDeleteCmd, teamMemberCmd, teamInviteCmd)
	teamMemberCmd.AddCommand(teamMemberAddCmd, teamMemberUpdateCmd, teamMemberRemoveCmd, teamMemberListCmd)
	teamInviteCmd.AddCommand(teamInviteCreateCmd, teamInviteListCmd, teamInviteRevokeCmd, teamInviteAcceptCmd)

	teamCreateCmd.Flags().StringVar(&teamCreateFlags.name, "name", "", "team name (required)")
	teamCreateCmd.Flags().StringVar(&teamCreateFlags.description, "description", "", "team description")
	teamUpdateCmd.Flags().StringVar(&teamUpdateFlags.name, "name", "", "new team name")
	teamUpdateCmd.Flags().StringVar(&teamUpdateFlags.description, "description", "", "new description (use empty to clear)")
	teamUpdateCmd.Flags().StringVar(&teamUpdateFlags.status, "status", "", "ACTIVE | ARCHIVED")
	teamMemberAddCmd.Flags().StringVar(&teamMemberAddFlags.role, "role", "member", "team role: owner | admin | member")
	teamMemberUpdateCmd.Flags().StringVar(&teamMemberUpdateFlags.role, "role", "", "new team role: owner | admin | member (required)")
	teamInviteCreateCmd.Flags().StringVar(&teamInviteCreateFlags.role, "role", "member", "team role granted on acceptance: owner | admin | member")
	teamInviteCreateCmd.Flags().Uint32Var(&teamInviteCreateFlags.ttlSeconds, "ttl-seconds", 0, "invite lifetime in seconds (default 86400, range 300..604800)")
}
