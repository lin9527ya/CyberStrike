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

var webhookCmd = &cobra.Command{
	Use:   "webhook",
	Short: "Manage outbox event webhook subscriptions, deliveries and dead letters",
}

var webhookCreateFlags struct {
	name     string
	url      string
	patterns []string
}

var webhookCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Create a signed webhook subscription (signing secret is shown once)",
	RunE: func(cmd *cobra.Command, args []string) error {
		if strings.TrimSpace(webhookCreateFlags.name) == "" || strings.TrimSpace(webhookCreateFlags.url) == "" {
			return errors.New("--name and --url are required")
		}
		if len(webhookCreateFlags.patterns) == 0 {
			return errors.New("at least one --pattern is required (e.g. task.* or *)")
		}
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.CreateWebhookSubscription(ctx, &pb.CreateWebhookSubscriptionRequest{
			Name: webhookCreateFlags.name, Url: webhookCreateFlags.url, EventPatterns: webhookCreateFlags.patterns,
		})
		if err != nil {
			return err
		}
		sub := resp.GetSubscription()
		fmt.Printf("webhook subscription %s created (status=%s created_seq=%d)\n",
			sub.GetSubscriptionId(), sub.GetStatus(), sub.GetCreatedSeq())
		fmt.Printf("url: %s\npatterns: %s\n", sub.GetUrl(), strings.Join(sub.GetEventPatterns(), ", "))
		fmt.Printf("signing secret (shown once, store securely): %s\n", sub.GetSecret())
		fmt.Println("signature header: X-CyberStrike-Signature: sha256=hex(HMAC-SHA256(secret, timestamp + \".\" + body))")
		return nil
	},
}

var webhookListCmd = &cobra.Command{
	Use:   "list",
	Short: "List webhook subscriptions (signing secrets are never returned)",
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.ListWebhookSubscriptions(ctx, &pb.ListWebhookSubscriptionsRequest{})
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "SUBSCRIPTION\tNAME\tSTATUS\tCREATED_SEQ\tPATTERNS\tURL")
		for _, s := range resp.GetSubscriptions() {
			fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\t%s\n", s.GetSubscriptionId(), s.GetName(), s.GetStatus(),
				s.GetCreatedSeq(), strings.Join(s.GetEventPatterns(), ","), s.GetUrl())
		}
		return w.Flush()
	},
}

var webhookDeleteCmd = &cobra.Command{
	Use:   "delete <subscription_id>",
	Short: "Delete a webhook subscription and its delivery history",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.DeleteWebhookSubscription(ctx, &pb.DeleteWebhookSubscriptionRequest{SubscriptionId: args[0]})
		if err != nil {
			return err
		}
		fmt.Printf("webhook subscription %s deleted=%v\n", resp.GetSubscriptionId(), resp.GetDeleted())
		return nil
	},
}

var webhookDeliveriesFlags struct {
	subscription, state string
	limit               uint32
	jsonOut             bool
}

var webhookDeliveriesCmd = &cobra.Command{
	Use:   "deliveries",
	Short: "List webhook delivery attempts, retries and dead letters",
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.ListWebhookDeliveries(ctx, &pb.ListWebhookDeliveriesRequest{
			SubscriptionId: webhookDeliveriesFlags.subscription, State: webhookDeliveriesFlags.state,
			Limit: webhookDeliveriesFlags.limit,
		})
		if err != nil {
			return err
		}
		if webhookDeliveriesFlags.jsonOut {
			out, _ := json.MarshalIndent(resp, "", "  ")
			fmt.Println(string(out))
			return nil
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "DELIVERY\tSUBSCRIPTION\tSEQ\tTOPIC\tSTATE\tATTEMPTS\tLAST_STATUS\tPAYLOAD_BYTES\tUPDATED\tERROR")
		for _, d := range resp.GetDeliveries() {
			fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%s\t%d\t%d\t%d\t%s\t%s\n",
				d.GetDeliveryId(), d.GetSubscriptionId(), d.GetEventSeq(), d.GetTopic(), d.GetState(),
				d.GetAttempts(), d.GetLastStatusCode(), d.GetPayloadSize(),
				formatTime(d.GetUpdatedAt()), d.GetLastError())
		}
		return w.Flush()
	},
}

var webhookRedeliverCmd = &cobra.Command{
	Use:   "redeliver <delivery_id>",
	Short: "Reset a delivery to PENDING with a fresh retry budget",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.RedeliverWebhookDelivery(ctx, &pb.RedeliverWebhookDeliveryRequest{DeliveryId: args[0]})
		if err != nil {
			return err
		}
		d := resp.GetDelivery()
		fmt.Printf("delivery %s reset: state=%s attempts=%d\n", d.GetDeliveryId(), d.GetState(), d.GetAttempts())
		return nil
	},
}

var webhookTestCmd = &cobra.Command{
	Use:   "test <subscription_id>",
	Short: "Send a signed synchronous webhook.test ping to the subscription URL",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.TestWebhookSubscription(ctx, &pb.TestWebhookSubscriptionRequest{SubscriptionId: args[0]})
		if err != nil {
			return err
		}
		fmt.Printf("webhook test ok=%v status=%d duration_ms=%d error=%s\n",
			resp.GetOk(), resp.GetStatusCode(), resp.GetDurationMs(), resp.GetError())
		if !resp.GetOk() {
			return errors.New("webhook test delivery failed")
		}
		return nil
	},
}

func init() {
	rootCmd.AddCommand(webhookCmd)
	webhookCmd.AddCommand(webhookCreateCmd, webhookListCmd, webhookDeleteCmd, webhookDeliveriesCmd, webhookRedeliverCmd, webhookTestCmd)
	webhookCreateCmd.Flags().StringVar(&webhookCreateFlags.name, "name", "", "subscription name")
	webhookCreateCmd.Flags().StringVar(&webhookCreateFlags.url, "url", "", "http(s) receiver URL")
	webhookCreateCmd.Flags().StringArrayVar(&webhookCreateFlags.patterns, "pattern", nil, "event topic pattern: exact, prefix.* or * (repeatable)")
	webhookDeliveriesCmd.Flags().StringVar(&webhookDeliveriesFlags.subscription, "subscription", "", "filter by subscription id")
	webhookDeliveriesCmd.Flags().StringVar(&webhookDeliveriesFlags.state, "state", "", "filter by state: PENDING|RETRY|DELIVERING|DELIVERED|DEAD")
	webhookDeliveriesCmd.Flags().Uint32Var(&webhookDeliveriesFlags.limit, "limit", 100, "maximum deliveries")
	webhookDeliveriesCmd.Flags().BoolVar(&webhookDeliveriesFlags.jsonOut, "json", false, "emit JSON")
}
