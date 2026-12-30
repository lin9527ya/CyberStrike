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

var projectCmd = &cobra.Command{
	Use:   "project",
	Short: "Manage VRF-scoped project workspaces (metadata, color and archive gate)",
}

var listProjectsCmd = &cobra.Command{
	Use:   "list",
	Short: "List explicit and implicit project workspaces",
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.ListProjects(ctx, &pb.ListProjectsRequest{})
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "PROJECT\tNAME\tSTATUS\tTEAM\tCOLOR\tIMPLICIT\tDESCRIPTION")
		for _, p := range resp.GetProjects() {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%v\t%s\n", p.GetProjectId(), p.GetName(), p.GetStatus(),
				p.GetTeamId(), p.GetColor(), p.GetImplicit(), p.GetDescription())
		}
		return w.Flush()
	},
}

var upsertProjectFlags struct {
	id, name, description, color, status string
}

var upsertProjectCmd = &cobra.Command{
	Use:   "upsert --id <project_id> [--name ...] [--description ...] [--color '#RRGGBB']",
	Short: "Create or update project workspace metadata (project id equals VRF id)",
	RunE: func(cmd *cobra.Command, args []string) error {
		if strings.TrimSpace(upsertProjectFlags.id) == "" {
			return errors.New("--id is required")
		}
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.UpsertProject(ctx, &pb.UpsertProjectRequest{Project: &pb.Project{
			ProjectId: upsertProjectFlags.id, Name: upsertProjectFlags.name,
			Description: upsertProjectFlags.description, Color: upsertProjectFlags.color, Status: upsertProjectFlags.status,
		}})
		if err != nil {
			return err
		}
		p := resp.GetProject()
		fmt.Printf("project %s saved (name=%s color=%s status=%s)\n", p.GetProjectId(), p.GetName(), p.GetColor(), p.GetStatus())
		return nil
	},
}

func setProjectArchived(archived bool) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.ArchiveProject(ctx, &pb.ArchiveProjectRequest{ProjectId: args[0], Archived: archived})
		if err != nil {
			return err
		}
		p := resp.GetProject()
		fmt.Printf("project %s status=%s\n", p.GetProjectId(), p.GetStatus())
		return nil
	}
}

var archiveProjectCmd = &cobra.Command{
	Use:   "archive <project_id>",
	Short: "Archive a project: block new listeners, enrollments, envelopes and tasks in its VRF",
	Args:  cobra.ExactArgs(1),
	RunE:  setProjectArchived(true),
}

var unarchiveProjectCmd = &cobra.Command{
	Use:   "unarchive <project_id>",
	Short: "Re-activate an archived project",
	Args:  cobra.ExactArgs(1),
	RunE:  setProjectArchived(false),
}

var assignProjectCmd = &cobra.Command{
	Use:   "assign <project_id> <team_id>",
	Short: "Assign a project workspace to a team (team members inherit its VRF scope)",
	Args:  cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.SetProjectTeam(ctx, &pb.SetProjectTeamRequest{ProjectId: args[0], TeamId: args[1]})
		if err != nil {
			return err
		}
		p := resp.GetProject()
		fmt.Printf("project %s assigned team=%s\n", p.GetProjectId(), p.GetTeamId())
		return nil
	},
}

var unassignProjectCmd = &cobra.Command{
	Use:   "unassign <project_id>",
	Short: "Remove a project workspace from its team",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.SetProjectTeam(ctx, &pb.SetProjectTeamRequest{ProjectId: args[0], TeamId: ""})
		if err != nil {
			return err
		}
		p := resp.GetProject()
		fmt.Printf("project %s unassigned (team=%s)\n", p.GetProjectId(), p.GetTeamId())
		return nil
	},
}

func init() {
	rootCmd.AddCommand(projectCmd)
	projectCmd.AddCommand(listProjectsCmd, upsertProjectCmd, archiveProjectCmd, unarchiveProjectCmd, assignProjectCmd, unassignProjectCmd)
	upsertProjectCmd.Flags().StringVar(&upsertProjectFlags.id, "id", "", "project/VRF id (required)")
	upsertProjectCmd.Flags().StringVar(&upsertProjectFlags.name, "name", "", "display name (default: project id)")
	upsertProjectCmd.Flags().StringVar(&upsertProjectFlags.description, "description", "", "description")
	upsertProjectCmd.Flags().StringVar(&upsertProjectFlags.color, "color", "", "hex color #RRGGBB (default: deterministic palette)")
	upsertProjectCmd.Flags().StringVar(&upsertProjectFlags.status, "status", "", "optional ACTIVE|ARCHIVED")
}
