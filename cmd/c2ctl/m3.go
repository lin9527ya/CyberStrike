package main

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/edge"
	"github.com/cyberstrike/cyberstrike/internal/envelope"
	"github.com/cyberstrike/cyberstrike/internal/pki"
)

func writeSecretFile(path string, data []byte) error {
	if dir := filepath.Dir(path); dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	return os.WriteFile(path, data, 0o600)
}

// ---------------------------------------------------------------------------
// Edge node orchestration
// ---------------------------------------------------------------------------

var edgeCmd = &cobra.Command{Use: "edge", Short: "Manage edge redirector nodes"}

var createEdgeFlags struct {
	name, host, out, listen, decoyURL string
	ttlSeconds                        uint32
	allowedJA3, blockedJA3, blocked   []string
}

var createEdgeCmd = &cobra.Command{
	Use:   "create",
	Short: "Enroll an edge node, issue its short-lived mTLS certificate and write edge.json",
	RunE: func(cmd *cobra.Command, args []string) error {
		if createEdgeFlags.name == "" {
			return errors.New("--name is required")
		}
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 20*time.Second)
		defer cancel()
		resp, err := client.CreateEdgeNode(ctx, &pb.CreateEdgeNodeRequest{
			Name: createEdgeFlags.name, Host: createEdgeFlags.host, TtlSeconds: createEdgeFlags.ttlSeconds,
		})
		if err != nil {
			return err
		}
		listen := createEdgeFlags.listen
		if listen == "" {
			listen = "127.0.0.1:9443"
		}
		out := createEdgeFlags.out
		if out == "" {
			out = "edge.json"
		}
		cfg := edge.Config{
			EdgeID: resp.GetNode().GetEdgeId(), BackhaulAddr: resp.GetBackhaulAddr(),
			CACertPEM: string(resp.GetCaPem()), CertificatePEM: string(resp.GetCertificatePem()),
			PrivateKeyPEM: string(resp.GetPrivateKeyPem()), ListenAddr: listen,
			DecoyURL: createEdgeFlags.decoyURL, AllowedJA3: createEdgeFlags.allowedJA3,
			BlockedJA3: createEdgeFlags.blockedJA3, BlockedCIDRs: createEdgeFlags.blocked,
			TelemetryIntervalSec: 2,
		}
		if err := edge.SaveConfig(out, cfg); err != nil {
			return err
		}
		fmt.Printf("edge %s created (serial %s, expires %s)\nconfig written to %s (mode 0600)\n",
			resp.GetNode().GetEdgeId(), resp.GetNode().GetCertSerial(),
			formatTime(resp.GetNode().GetCertNotAfter()), out)
		return nil
	},
}

var listEdgesCmd = &cobra.Command{
	Use:   "list",
	Short: "List edge nodes",
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.ListEdgeNodes(ctx, &pb.ListEdgeNodesRequest{})
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "EDGE\tNAME\tHOST\tSTATUS\tSERIAL\tEXPIRES\tREVOKED\tTELEMETRY")
		for _, n := range resp.GetNodes() {
			revoked := "-"
			if n.GetRevokedAt() != nil {
				revoked = formatTime(n.GetRevokedAt())
			}
			telemetry := n.GetTelemetryJson()
			if telemetry == "" || telemetry == "{}" {
				telemetry = "-"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", n.GetEdgeId(), n.GetName(),
				n.GetHost(), n.GetStatus(), n.GetCertSerial(), formatTime(n.GetCertNotAfter()),
				revoked, telemetry)
		}
		return w.Flush()
	},
}

var revokeEdgeCmd = &cobra.Command{
	Use:   "revoke <edge_id>",
	Short: "Revoke an edge certificate and cut its active backhaul",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.RevokeEdgeNode(ctx, &pb.RevokeEdgeNodeRequest{EdgeId: args[0]})
		if err != nil {
			return err
		}
		fmt.Printf("edge %s status=%s\n", resp.GetNode().GetEdgeId(), resp.GetNode().GetStatus())
		return nil
	},
}

// ---------------------------------------------------------------------------
// Shaping profiles and endpoint migration
// ---------------------------------------------------------------------------

var profileCmd = &cobra.Command{Use: "profile", Short: "Manage structured L1 shaping profiles"}

var publishProfileFlags struct {
	listener, id, file string
	version            uint32
	inactive           bool
}

var publishProfileCmd = &cobra.Command{
	Use:   "publish",
	Short: "Validate and publish a structured L1 shaping profile, hot-pushing it to edges",
	RunE: func(cmd *cobra.Command, args []string) error {
		if publishProfileFlags.listener == "" || publishProfileFlags.id == "" || publishProfileFlags.file == "" {
			return errors.New("--listener, --id and --file are required")
		}
		if publishProfileFlags.version == 0 {
			return errors.New("--version must be > 0")
		}
		spec, err := os.ReadFile(publishProfileFlags.file)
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
		resp, err := client.PublishShapingProfile(ctx, &pb.PublishShapingProfileRequest{
			ListenerId: publishProfileFlags.listener, ProfileId: publishProfileFlags.id,
			Version: publishProfileFlags.version, SpecJson: string(spec),
			Active: !publishProfileFlags.inactive,
		})
		if err != nil {
			return err
		}
		fmt.Printf("profile %s@%d published to listener %s (active=%v)\n",
			resp.GetProfile().GetProfileId(), resp.GetProfile().GetVersion(),
			resp.GetProfile().GetListenerId(), !publishProfileFlags.inactive)
		return nil
	},
}

var listProfilesFlags struct{ listener string }

var listProfilesCmd = &cobra.Command{
	Use:   "list",
	Short: "List shaping profiles",
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.ListShapingProfiles(ctx, &pb.ListShapingProfilesRequest{ListenerId: listProfilesFlags.listener})
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "LISTENER\tPROFILE\tVERSION\tUPDATED")
		for _, p := range resp.GetProfiles() {
			fmt.Fprintf(w, "%s\t%s\t%d\t%s\n", p.GetListenerId(), p.GetProfileId(),
				p.GetVersion(), formatTime(p.GetUpdatedAt()))
		}
		return w.Flush()
	},
}

var listenerEndpointsFlags struct {
	urls      []string
	transport string
	priority  uint32
}

var listenerEndpointsCmd = &cobra.Command{
	Use:   "endpoints <listener_id>",
	Short: "Set the ordered endpoint list pushed to live sessions via UpdateEndpoints",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if len(listenerEndpointsFlags.urls) == 0 {
			return errors.New("at least one --url is required")
		}
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		var endpoints []*pb.EndpointCandidate
		for i, raw := range listenerEndpointsFlags.urls {
			endpoints = append(endpoints, &pb.EndpointCandidate{
				Uri: strings.TrimRight(strings.TrimSpace(raw), "/"), Transport: listenerEndpointsFlags.transport,
				Priority:  listenerEndpointsFlags.priority + uint32(i),
				NotBefore: timestamppb.Now(),
			})
		}
		resp, err := client.SetListenerEndpoints(ctx, &pb.SetListenerEndpointsRequest{
			ListenerId: args[0], Endpoints: endpoints,
		})
		if err != nil {
			return err
		}
		fmt.Printf("listener %s endpoints generation=%d count=%d\n", args[0], resp.GetGeneration(), len(resp.GetEndpoints()))
		for _, ep := range resp.GetEndpoints() {
			fmt.Printf("  priority=%d transport=%s uri=%s\n", ep.GetPriority(), ep.GetTransport(), ep.GetUri())
		}
		return nil
	},
}

// ---------------------------------------------------------------------------
// PKI role certificates
// ---------------------------------------------------------------------------

var pkiCmd = &cobra.Command{Use: "pki", Short: "Manage segregated PKI certificates"}

var issueRoleFlags struct {
	role, name, outPrefix string
	ttl                   time.Duration
}

var issueRoleCmd = &cobra.Command{
	Use:   "issue-role",
	Short: "Issue a short-lived control-plane client certificate for operator/ai/mcp/builder/analyzer",
	RunE: func(cmd *cobra.Command, args []string) error {
		if issueRoleFlags.role == "" {
			return errors.New("--role is required")
		}
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		req := &pb.IssueRoleCertificateRequest{Role: issueRoleFlags.role, CommonName: issueRoleFlags.name}
		if issueRoleFlags.ttl > 0 {
			req.TtlSeconds = uint32(issueRoleFlags.ttl / time.Second)
		}
		resp, err := client.IssueRoleCertificate(ctx, req)
		if err != nil {
			return err
		}
		prefix := issueRoleFlags.outPrefix
		if prefix == "" {
			prefix = issueRoleFlags.role
		}
		certPath := prefix + ".crt"
		keyPath := prefix + ".key"
		caPath := prefix + "-ca.crt"
		if err := writeSecretFile(certPath, resp.GetCertificatePem()); err != nil {
			return err
		}
		if err := writeSecretFile(keyPath, resp.GetPrivateKeyPem()); err != nil {
			return err
		}
		if err := writeSecretFile(caPath, resp.GetCaPem()); err != nil {
			return err
		}
		fmt.Printf("certificate %s issued (role=%s, expires %s)\n  cert: %s\n  key:  %s\n  ca:   %s\n",
			resp.GetSerial(), issueRoleFlags.role, formatTime(resp.GetExpiresAt()), certPath, keyPath, caPath)
		return nil
	},
}

var revokeCertCmd = &cobra.Command{
	Use:   "revoke <serial>",
	Short: "Revoke a role or edge certificate by serial",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.RevokeCertificate(ctx, &pb.RevokeCertificateRequest{Serial: args[0]})
		if err != nil {
			return err
		}
		fmt.Printf("certificate %s revoked=%v\n", resp.GetSerial(), resp.GetRevoked())
		return nil
	},
}

var listCertsFlags struct{ domain string }

var listCertsCmd = &cobra.Command{
	Use:   "list",
	Short: "List issued PKI certificates and revocation status",
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.ListCertificates(ctx, &pb.ListCertificatesRequest{Domain: listCertsFlags.domain})
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "SERIAL\tDOMAIN\tROLE\tNAME\tEXPIRES\tREVOKED")
		for _, c := range resp.GetCertificates() {
			revoked := "-"
			if c.GetRevokedAt() != nil {
				revoked = formatTime(c.GetRevokedAt())
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", c.GetSerial(), c.GetDomain(), c.GetRole(),
				c.GetCommonName(), formatTime(c.GetExpiresAt()), revoked)
		}
		return w.Flush()
	},
}

var coldRootFlags struct{ out, pubOut string }

var coldRootCmd = &cobra.Command{
	Use:   "cold-root",
	Short: "Generate an offline Ed25519 project signing key (never uploaded to the teamserver)",
	RunE: func(cmd *cobra.Command, args []string) error {
		out := coldRootFlags.out
		if out == "" {
			out = "cold_root.pem"
		}
		root, err := pki.GenerateColdRoot()
		if err != nil {
			return err
		}
		if err := root.Save(out); err != nil {
			return err
		}
		if coldRootFlags.pubOut != "" {
			der, err := x509.MarshalPKIXPublicKey(root.Public)
			if err != nil {
				return err
			}
			if err := writeSecretFile(coldRootFlags.pubOut, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})); err != nil {
				return err
			}
		}
		fmt.Printf("cold root public key: %s\nkey written to %s (mode 0600); keep it offline\n",
			hex.EncodeToString(root.Public), out)
		if coldRootFlags.pubOut != "" {
			fmt.Printf("public key PEM written to %s (safe to copy to teamserver --shred-pubkey)\n", coldRootFlags.pubOut)
		}
		return nil
	},
}

// ---------------------------------------------------------------------------
// Key envelope shredding and keepalive
// ---------------------------------------------------------------------------

var shredFlags struct {
	confirm       bool
	confirmPhrase string
	hardwareKey   string
}

func shredEnvelopeWithHardware(ctx context.Context, client pb.ControlServiceClient, phrase, hardwareKeyPath string) (*pb.ShredEnvelopeResponse, error) {
	if phrase != envelope.ShredConfirmationPhrase {
		return nil, fmt.Errorf("--confirm-phrase must equal %q", envelope.ShredConfirmationPhrase)
	}
	if strings.TrimSpace(hardwareKeyPath) == "" {
		return nil, errors.New("--hardware-key is required: irreversible shredding needs the offline operator signing key")
	}
	key, err := pki.LoadColdRoot(hardwareKeyPath)
	if err != nil {
		return nil, fmt.Errorf("load hardware signing key: %w", err)
	}
	assertion := key.Sign(envelope.ShredSignMessage(phrase))
	return client.ShredEnvelope(ctx, &pb.ShredEnvelopeRequest{
		Confirm: true, ConfirmationPhrase: phrase, HardwareAssertion: assertion,
	})
}

var shredCmd = &cobra.Command{
	Use:   "shred",
	Short: "Cryptographically shred key_envelope.sealed and stop the teamserver",
	RunE: func(cmd *cobra.Command, args []string) error {
		if !shredFlags.confirm {
			return errors.New("--confirm is required: envelope shredding is irreversible")
		}
		if shredFlags.confirmPhrase != envelope.ShredConfirmationPhrase {
			return fmt.Errorf("--confirm-phrase must equal %q (second explicit confirmation)", envelope.ShredConfirmationPhrase)
		}
		if strings.TrimSpace(shredFlags.hardwareKey) == "" {
			return errors.New("--hardware-key is required for irreversible shredding")
		}
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := shredEnvelopeWithHardware(ctx, client, shredFlags.confirmPhrase, shredFlags.hardwareKey)
		if err != nil {
			return err
		}
		fmt.Printf("envelope shred accepted=%v; teamserver is wiping key_envelope.sealed and shutting down\n", resp.GetAccepted())
		time.Sleep(400 * time.Millisecond)
		return nil
	},
}

var keepaliveCmd = &cobra.Command{
	Use:   "keepalive",
	Short: "Reset the teamserver dead-man switch",
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.Keepalive(ctx, &pb.KeepaliveRequest{})
		if err != nil {
			return err
		}
		fmt.Printf("keepalive ok; server_time=%s\n", formatTime(resp.GetServerTime()))
		return nil
	},
}

func init() {
	rootCmd.AddCommand(edgeCmd, profileCmd, pkiCmd)
	edgeCmd.AddCommand(createEdgeCmd, listEdgesCmd, revokeEdgeCmd)
	createEdgeCmd.Flags().StringVar(&createEdgeFlags.name, "name", "", "edge node name")
	createEdgeCmd.Flags().StringVar(&createEdgeFlags.host, "host", "", "optional public host for the certificate")
	createEdgeCmd.Flags().StringVar(&createEdgeFlags.out, "out", "edge.json", "output edge config file")
	createEdgeCmd.Flags().StringVar(&createEdgeFlags.listen, "listen", "127.0.0.1:9443", "public TLS listen address")
	createEdgeCmd.Flags().StringVar(&createEdgeFlags.decoyURL, "decoy-url", "", "optional decoy reverse-proxy upstream")
	createEdgeCmd.Flags().Uint32Var(&createEdgeFlags.ttlSeconds, "ttl-seconds", 0, "edge certificate TTL (default 24h, max 7d)")
	createEdgeCmd.Flags().StringArrayVar(&createEdgeFlags.allowedJA3, "allowed-ja3", nil, "optional JA3 allowlist")
	createEdgeCmd.Flags().StringArrayVar(&createEdgeFlags.blockedJA3, "blocked-ja3", nil, "optional JA3 blocklist")
	createEdgeCmd.Flags().StringArrayVar(&createEdgeFlags.blocked, "blocked-cidr", nil, "CIDRs routed to the decoy")

	profileCmd.AddCommand(publishProfileCmd, listProfilesCmd)
	publishProfileCmd.Flags().StringVar(&publishProfileFlags.listener, "listener", "", "listener id")
	publishProfileCmd.Flags().StringVar(&publishProfileFlags.id, "id", "", "profile id")
	publishProfileCmd.Flags().Uint32Var(&publishProfileFlags.version, "version", 0, "profile version")
	publishProfileCmd.Flags().StringVar(&publishProfileFlags.file, "file", "", "structured JSON profile file")
	publishProfileCmd.Flags().BoolVar(&publishProfileFlags.inactive, "inactive", false, "publish without activating")
	listProfilesCmd.Flags().StringVar(&listProfilesFlags.listener, "listener", "", "filter by listener id")

	listenerCmd.AddCommand(listenerEndpointsCmd)
	listenerEndpointsCmd.Flags().StringArrayVar(&listenerEndpointsFlags.urls, "url", nil, "endpoint base URL (repeatable, order = priority)")
	listenerEndpointsCmd.Flags().StringVar(&listenerEndpointsFlags.transport, "transport", "edge", "endpoint transport")
	listenerEndpointsCmd.Flags().Uint32Var(&listenerEndpointsFlags.priority, "priority", 0, "starting priority")

	pkiCmd.AddCommand(issueRoleCmd, revokeCertCmd, listCertsCmd, coldRootCmd)
	issueRoleCmd.Flags().StringVar(&issueRoleFlags.role, "role", "", "operator|ai|mcp|builder|analyzer")
	issueRoleCmd.Flags().StringVar(&issueRoleFlags.name, "name", "", "common name")
	issueRoleCmd.Flags().DurationVar(&issueRoleFlags.ttl, "ttl", 8*time.Hour, "certificate TTL")
	issueRoleCmd.Flags().StringVar(&issueRoleFlags.outPrefix, "out-prefix", "", "output path prefix (default role name)")
	listCertsCmd.Flags().StringVar(&listCertsFlags.domain, "domain", "", "filter by control|edge")
	coldRootCmd.Flags().StringVar(&coldRootFlags.out, "out", "cold_root.pem", "output private key file")
	coldRootCmd.Flags().StringVar(&coldRootFlags.pubOut, "pub-out", "", "optional PKIX public key PEM output for --shred-pubkey")

	keyCmd := &cobra.Command{Use: "key", Short: "Manage the at-rest key envelope"}
	keyCmd.AddCommand(shredCmd)
	shredCmd.Flags().BoolVar(&shredFlags.confirm, "confirm", false, "first explicit confirmation for irreversible crypto-shredding")
	shredCmd.Flags().StringVar(&shredFlags.confirmPhrase, "confirm-phrase", "", "second explicit confirmation; must be SHRED-ENVELOPE")
	shredCmd.Flags().StringVar(&shredFlags.hardwareKey, "hardware-key", "", "offline Ed25519 signing key PEM (hardware-key equivalent)")
	rootCmd.AddCommand(keyCmd, keepaliveCmd)
}
