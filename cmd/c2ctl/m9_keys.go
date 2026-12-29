package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/pki"
	"github.com/cyberstrike/cyberstrike/internal/serverkey"
)

// M9 server static Noise key dual-slot rotation. Prepare generates a pending
// next-epoch keypair on the Teamserver; sign runs offline with the cold-root
// private key; activate publishes the signed key (sessions receive a P0
// ServerKeyUpdate and rekey over to it); retire removes the previous epoch
// after the grace period.

var serverKeyCmd = &cobra.Command{
	Use:   "server-key",
	Short: "Manage server static Noise key epochs (cold-root signed dual-slot rotation)",
}

var serverKeyStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show current/previous/pending server static key epochs",
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.GetServerKeyStatus(ctx, &pb.GetServerKeyStatusRequest{})
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "EPOCH\tSTATUS\tPUBLIC_KEY\tANNOUNCED\tRETIRE_AFTER")
		for _, slot := range resp.GetSlots() {
			announced := "-"
			if ts := slot.GetAnnouncedAt(); ts != nil {
				announced = ts.AsTime().UTC().Format(time.RFC3339)
			}
			retire := "-"
			if ts := slot.GetRetireAfter(); ts != nil {
				retire = ts.AsTime().UTC().Format(time.RFC3339)
			}
			fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s\n", slot.GetEpoch(), slot.GetStatus(),
				base64.StdEncoding.EncodeToString(slot.GetPublicKey()), announced, retire)
		}
		if err := w.Flush(); err != nil {
			return err
		}
		fmt.Printf("sessions current=%d previous=%d cold_root_configured=%v\n",
			resp.GetSessionsCurrent(), resp.GetSessionsPrevious(), resp.GetColdRootConfigured())
		return nil
	},
}

var prepareServerKeyCmd = &cobra.Command{
	Use:   "prepare",
	Short: "Generate a pending next-epoch server static keypair (not yet used by implants)",
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.PrepareServerKeyRotation(ctx, &pb.PrepareServerKeyRotationRequest{})
		if err != nil {
			return err
		}
		pub := base64.StdEncoding.EncodeToString(resp.GetPendingPublicKey())
		fmt.Printf("pending server key epoch %d (current %d)\npublic key: %s\n", resp.GetPendingEpoch(), resp.GetCurrentEpoch(), pub)
		fmt.Printf("next (offline):\n  c2ctl server-key sign --key cold_root.pem --epoch %d --public-key %s --out server_key_%d.sig\n",
			resp.GetPendingEpoch(), pub, resp.GetPendingEpoch())
		fmt.Printf("then:\n  c2ctl server-key activate --epoch %d --public-key %s --signature-file server_key_%d.sig\n",
			resp.GetPendingEpoch(), pub, resp.GetPendingEpoch())
		return nil
	},
}

var signServerKeyFlags struct {
	key           string
	epoch         uint32
	publicKey     string
	publicKeyFile string
	out           string
}

var signServerKeyCmd = &cobra.Command{
	Use:   "sign",
	Short: "Sign a server key rotation message offline with the cold-root Ed25519 key",
	Long: `Signs the canonical rotation message for --epoch/--public-key using the
offline cold-root private key PEM and writes the base64 signature. Run this on
the air-gapped signing machine; the private key is never sent to Teamserver.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if signServerKeyFlags.epoch == 0 {
			return errors.New("--epoch is required")
		}
		if strings.TrimSpace(signServerKeyFlags.key) == "" {
			return errors.New("--key is required (offline cold-root private key PEM)")
		}
		pubRaw, err := resolveServerKeyPublic(signServerKeyFlags.publicKey, signServerKeyFlags.publicKeyFile)
		if err != nil {
			return err
		}
		root, err := pki.LoadColdRoot(signServerKeyFlags.key)
		if err != nil {
			return fmt.Errorf("load cold-root key: %w", err)
		}
		sig := root.Sign(serverkey.RotationMessage(signServerKeyFlags.epoch, pubRaw))
		encoded := base64.StdEncoding.EncodeToString(sig) + "\n"
		if signServerKeyFlags.out != "" {
			if err := writeSecretFile(signServerKeyFlags.out, []byte(encoded)); err != nil {
				return err
			}
			fmt.Printf("signature for epoch %d written to %s\n", signServerKeyFlags.epoch, signServerKeyFlags.out)
			return nil
		}
		fmt.Print(encoded)
		return nil
	},
}

func resolveServerKeyPublic(b64, file string) ([]byte, error) {
	raw := strings.TrimSpace(b64)
	if raw == "" && strings.TrimSpace(file) != "" {
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		raw = strings.TrimSpace(string(data))
	}
	if raw == "" {
		return nil, errors.New("--public-key (base64) is required")
	}
	pub, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("decode --public-key: %w", err)
	}
	if len(pub) != 32 {
		return nil, errors.New("--public-key must decode to 32 bytes")
	}
	return pub, nil
}

var activateServerKeyFlags struct {
	epoch         uint32
	publicKey     string
	publicKeyFile string
	signatureFile string
	key           string
}

var activateServerKeyCmd = &cobra.Command{
	Use:   "activate",
	Short: "Activate a prepared server key epoch using a cold-root signature",
	RunE: func(cmd *cobra.Command, args []string) error {
		if activateServerKeyFlags.epoch == 0 {
			return errors.New("--epoch is required")
		}
		pubRaw, err := resolveServerKeyPublic(activateServerKeyFlags.publicKey, activateServerKeyFlags.publicKeyFile)
		if err != nil {
			return err
		}
		var sig []byte
		switch {
		case strings.TrimSpace(activateServerKeyFlags.signatureFile) != "":
			data, readErr := os.ReadFile(activateServerKeyFlags.signatureFile)
			if readErr != nil {
				return readErr
			}
			trimmed := strings.TrimSpace(string(data))
			if decoded, decErr := base64.StdEncoding.DecodeString(trimmed); decErr == nil {
				sig = decoded
			} else if len(data) >= 64 {
				sig = data[:64]
			} else {
				return errors.New("--signature-file is neither base64 nor a 64-byte raw signature")
			}
		case strings.TrimSpace(activateServerKeyFlags.key) != "":
			root, loadErr := pki.LoadColdRoot(activateServerKeyFlags.key)
			if loadErr != nil {
				return fmt.Errorf("load cold-root key: %w", loadErr)
			}
			sig = root.Sign(serverkey.RotationMessage(activateServerKeyFlags.epoch, pubRaw))
		default:
			return errors.New("--signature-file or --key is required")
		}
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.ActivateServerKeyRotation(ctx, &pb.ActivateServerKeyRotationRequest{
			Epoch: activateServerKeyFlags.epoch, PublicKey: pubRaw, Signature: sig,
		})
		if err != nil {
			return err
		}
		retireAfter := "-"
		if ts := resp.GetRetireAfter(); ts != nil {
			retireAfter = ts.AsTime().UTC().Format(time.RFC3339)
		}
		fmt.Printf("server static key rotated: current epoch %d, previous epoch %d (grace until %s)\n",
			resp.GetCurrentEpoch(), resp.GetPreviousEpoch(), retireAfter)
		fmt.Printf("existing sessions receive the signed key update on their next poll; new payloads embed epoch %d\n",
			resp.GetCurrentEpoch())
		return nil
	},
}

var retireServerKeyFlags struct {
	epoch uint32
	force bool
}

var retireServerKeyCmd = &cobra.Command{
	Use:   "retire",
	Short: "Retire the previous server static key epoch after its grace period",
	RunE: func(cmd *cobra.Command, args []string) error {
		if retireServerKeyFlags.epoch == 0 {
			return errors.New("--epoch is required")
		}
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.RetireServerKey(ctx, &pb.RetireServerKeyRequest{
			Epoch: retireServerKeyFlags.epoch, Force: retireServerKeyFlags.force,
		})
		if err != nil {
			return err
		}
		fmt.Printf("retired server key epoch %d (current epoch %d, %d active session(s) still used it)\n",
			resp.GetRetiredEpoch(), resp.GetCurrentEpoch(), resp.GetSessionsOnRetired())
		return nil
	},
}

func init() {
	rootCmd.AddCommand(serverKeyCmd)
	serverKeyCmd.AddCommand(serverKeyStatusCmd, prepareServerKeyCmd, signServerKeyCmd, activateServerKeyCmd, retireServerKeyCmd)
	signServerKeyCmd.Flags().StringVar(&signServerKeyFlags.key, "key", "", "offline cold-root Ed25519 private key PEM")
	signServerKeyCmd.Flags().Uint32Var(&signServerKeyFlags.epoch, "epoch", 0, "pending server key epoch to sign")
	signServerKeyCmd.Flags().StringVar(&signServerKeyFlags.publicKey, "public-key", "", "pending server public key (standard base64)")
	signServerKeyCmd.Flags().StringVar(&signServerKeyFlags.publicKeyFile, "public-key-file", "", "file containing the pending server public key (base64)")
	signServerKeyCmd.Flags().StringVar(&signServerKeyFlags.out, "out", "", "signature output file (base64; default stdout)")

	activateServerKeyCmd.Flags().Uint32Var(&activateServerKeyFlags.epoch, "epoch", 0, "pending server key epoch")
	activateServerKeyCmd.Flags().StringVar(&activateServerKeyFlags.publicKey, "public-key", "", "pending server public key (standard base64)")
	activateServerKeyCmd.Flags().StringVar(&activateServerKeyFlags.publicKeyFile, "public-key-file", "", "file containing the pending server public key (base64)")
	activateServerKeyCmd.Flags().StringVar(&activateServerKeyFlags.signatureFile, "signature-file", "", "file with the cold-root signature (base64 from `server-key sign`)")
	activateServerKeyCmd.Flags().StringVar(&activateServerKeyFlags.key, "key", "", "offline cold-root private key PEM to sign locally (alternative to --signature-file)")

	retireServerKeyCmd.Flags().Uint32Var(&retireServerKeyFlags.epoch, "epoch", 0, "previous server key epoch to retire")
	retireServerKeyCmd.Flags().BoolVar(&retireServerKeyFlags.force, "force", false, "retire even if the grace period has not elapsed or sessions still use it")
}
