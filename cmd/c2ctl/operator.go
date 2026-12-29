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

var operatorCmd = &cobra.Command{
	Use:   "operator",
	Short: "Manage named operator accounts (admin/operator/auditor RBAC + project scopes)",
}

var createOperatorFlags struct {
	name, role string
	projects   []string
}

var createOperatorCmd = &cobra.Command{
	Use:   "create --name <name> --role <admin|operator|auditor> --project <vrf_id|'*'>",
	Short: "Create a named operator account and print its one-time bearer token",
	RunE: func(cmd *cobra.Command, args []string) error {
		if strings.TrimSpace(createOperatorFlags.name) == "" {
			return errors.New("--name is required")
		}
		if len(createOperatorFlags.projects) == 0 {
			return errors.New("at least one --project is required (use --project '*' for all projects)")
		}
		role := createOperatorFlags.role
		if strings.TrimSpace(role) == "" {
			role = "operator"
		}
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.CreateOperator(ctx, &pb.CreateOperatorRequest{
			Name: createOperatorFlags.name, Role: role, Projects: createOperatorFlags.projects,
		})
		if err != nil {
			return err
		}
		o := resp.GetOperator()
		fmt.Printf("operator %s created (name=%s role=%s projects=%s status=%s)\n",
			o.GetOperatorId(), o.GetName(), o.GetRole(), strings.Join(o.GetProjects(), ","), o.GetStatus())
		fmt.Printf("one-time account token (store it securely; only its hash is kept):\n%s\n", resp.GetToken())
		return nil
	},
}

var listOperatorsCmd = &cobra.Command{
	Use:   "list",
	Short: "List named operator accounts (never prints tokens)",
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.ListOperators(ctx, &pb.ListOperatorsRequest{})
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "OPERATOR\tNAME\tROLE\tPROJECTS\tSTATUS\tCREATED_BY")
		for _, o := range resp.GetOperators() {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", o.GetOperatorId(), o.GetName(), o.GetRole(),
				strings.Join(o.GetProjects(), ","), o.GetStatus(), o.GetCreatedBy())
		}
		return w.Flush()
	},
}

var updateOperatorFlags struct {
	name, role, status string
	projects           []string
}

var updateOperatorCmd = &cobra.Command{
	Use:   "update <operator_id> [--name ...] [--role ...] [--project ...] [--status ACTIVE|DISABLED]",
	Short: "Update an operator's role, project scopes or status (revokes live sessions when permissions change)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if !cmd.Flags().Changed("name") && !cmd.Flags().Changed("role") && !cmd.Flags().Changed("project") && !cmd.Flags().Changed("status") {
			return errors.New("at least one of --name/--role/--project/--status is required")
		}
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		req := &pb.UpdateOperatorRequest{
			OperatorId: args[0], Name: updateOperatorFlags.name, Role: updateOperatorFlags.role, Status: updateOperatorFlags.status,
		}
		if cmd.Flags().Changed("project") {
			req.Projects = updateOperatorFlags.projects
			req.ProjectsSet = true
		}
		resp, err := client.UpdateOperator(ctx, req)
		if err != nil {
			return err
		}
		o := resp.GetOperator()
		fmt.Printf("operator %s updated (name=%s role=%s projects=%s status=%s)\n",
			o.GetOperatorId(), o.GetName(), o.GetRole(), strings.Join(o.GetProjects(), ","), o.GetStatus())
		return nil
	},
}

var rotateOperatorCmd = &cobra.Command{
	Use:   "rotate <operator_id>",
	Short: "Rotate an operator account token, invalidating old tokens and live sessions",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.RotateOperatorToken(ctx, &pb.RotateOperatorTokenRequest{OperatorId: args[0]})
		if err != nil {
			return err
		}
		fmt.Printf("operator %s token rotated (name=%s)\nnew one-time account token:\n%s\n",
			resp.GetOperator().GetOperatorId(), resp.GetOperator().GetName(), resp.GetToken())
		return nil
	},
}

var deleteOperatorCmd = &cobra.Command{
	Use:   "delete <operator_id>",
	Short: "Delete an operator account and revoke its live sessions",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		if _, err := client.DeleteOperator(ctx, &pb.DeleteOperatorRequest{OperatorId: args[0]}); err != nil {
			return err
		}
		fmt.Printf("operator %s deleted\n", args[0])
		return nil
	},
}

func init() {
	rootCmd.AddCommand(operatorCmd)
	operatorCmd.AddCommand(createOperatorCmd, listOperatorsCmd, updateOperatorCmd, rotateOperatorCmd, deleteOperatorCmd)
	createOperatorCmd.Flags().StringVar(&createOperatorFlags.name, "name", "", "operator login name (required)")
	createOperatorCmd.Flags().StringVar(&createOperatorFlags.role, "role", "operator", "role: admin | operator | auditor")
	createOperatorCmd.Flags().StringArrayVar(&createOperatorFlags.projects, "project", nil, "project/VRF scope (repeatable; '*' for all projects)")
	updateOperatorCmd.Flags().StringVar(&updateOperatorFlags.name, "name", "", "new login name")
	updateOperatorCmd.Flags().StringVar(&updateOperatorFlags.role, "role", "", "new role: admin | operator | auditor")
	updateOperatorCmd.Flags().StringArrayVar(&updateOperatorFlags.projects, "project", nil, "replacement project/VRF scope set (repeatable; '*' for all projects)")
	updateOperatorCmd.Flags().StringVar(&updateOperatorFlags.status, "status", "", "ACTIVE | DISABLED")
}
