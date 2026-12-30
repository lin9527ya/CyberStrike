package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/module"
	"github.com/cyberstrike/cyberstrike/internal/pki"
)

var moduleCmd = &cobra.Command{
	Use:   "module",
	Short: "Sign, verify, publish and manage signed in-memory module packages",
}

var moduleSignFlags struct{ artifact, manifest, key, out string }

var moduleSignCmd = &cobra.Command{
	Use:   "sign",
	Short: "Sign a module artifact+manifest pair with the offline cold-root Ed25519 key",
	RunE: func(cmd *cobra.Command, args []string) error {
		if moduleSignFlags.artifact == "" || moduleSignFlags.manifest == "" || moduleSignFlags.key == "" {
			return errors.New("--artifact, --manifest and --key are required")
		}
		artifact, err := os.ReadFile(moduleSignFlags.artifact)
		if err != nil {
			return fmt.Errorf("read --artifact: %w", err)
		}
		manifestRaw, err := os.ReadFile(moduleSignFlags.manifest)
		if err != nil {
			return fmt.Errorf("read --manifest: %w", err)
		}
		if _, err := module.ParseManifest(manifestRaw); err != nil {
			return err
		}
		root, err := pki.LoadColdRoot(moduleSignFlags.key)
		if err != nil {
			return fmt.Errorf("load --key: %w", err)
		}
		sig := module.SignPackage(artifact, manifestRaw, root.Private)
		out := moduleSignFlags.out
		if out == "" {
			out = moduleSignFlags.artifact + ".sig"
		}
		if err := module.WriteSignatureFile(out, sig); err != nil {
			return err
		}
		sum := sha256.Sum256(artifact)
		fmt.Printf("signed artifact=%s sha256=%s signature=%s\n",
			moduleSignFlags.artifact, hex.EncodeToString(sum[:]), out)
		return nil
	},
}

var moduleVerifyFlags struct{ artifact, manifest, signature, pubkey string }

var moduleVerifyCmd = &cobra.Command{
	Use:   "verify",
	Short: "Verify a detached module signature offline",
	RunE: func(cmd *cobra.Command, args []string) error {
		if moduleVerifyFlags.artifact == "" || moduleVerifyFlags.manifest == "" ||
			moduleVerifyFlags.signature == "" || moduleVerifyFlags.pubkey == "" {
			return errors.New("--artifact, --manifest, --signature and --pubkey are required")
		}
		artifact, err := os.ReadFile(moduleVerifyFlags.artifact)
		if err != nil {
			return fmt.Errorf("read --artifact: %w", err)
		}
		manifestRaw, err := os.ReadFile(moduleVerifyFlags.manifest)
		if err != nil {
			return fmt.Errorf("read --manifest: %w", err)
		}
		if _, err := module.ParseManifest(manifestRaw); err != nil {
			return err
		}
		sig, err := module.ReadSignatureFile(moduleVerifyFlags.signature)
		if err != nil {
			return err
		}
		pub, err := pki.LoadEd25519PublicKey(moduleVerifyFlags.pubkey)
		if err != nil {
			return fmt.Errorf("load --pubkey: %w", err)
		}
		if !module.VerifyPackageSignature(pub, artifact, manifestRaw, sig) {
			return errors.New("module signature verification failed")
		}
		sum := sha256.Sum256(artifact)
		fmt.Printf("verified artifact_sha256=%s manifest_version=%s\n",
			hex.EncodeToString(sum[:]), mustManifestVersion(manifestRaw))
		return nil
	},
}

func mustManifestVersion(raw []byte) string {
	m, err := module.ParseManifest(raw)
	if err != nil {
		return ""
	}
	return m.Version
}

var modulePublishFlags struct {
	name, manifest, artifact, key, signatureFile, id, vrf, status string
}

var modulePublishCmd = &cobra.Command{
	Use:     "publish",
	Aliases: []string{"install"},
	Short:   "Publish a signed (or unsigned when no server key is configured) module package",
	RunE: func(cmd *cobra.Command, args []string) error {
		name := strings.TrimSpace(modulePublishFlags.name)
		if name == "" || modulePublishFlags.manifest == "" || modulePublishFlags.artifact == "" {
			return errors.New("--name, --manifest and --artifact are required")
		}
		if modulePublishFlags.key != "" && modulePublishFlags.signatureFile != "" {
			return errors.New("--key and --signature-file are mutually exclusive")
		}
		artifact, err := os.ReadFile(modulePublishFlags.artifact)
		if err != nil {
			return fmt.Errorf("read --artifact: %w", err)
		}
		manifestRaw, err := os.ReadFile(modulePublishFlags.manifest)
		if err != nil {
			return fmt.Errorf("read --manifest: %w", err)
		}
		parsed, err := module.ParseManifest(manifestRaw)
		if err != nil {
			return err
		}
		var signature []byte
		switch {
		case modulePublishFlags.key != "":
			root, loadErr := pki.LoadColdRoot(modulePublishFlags.key)
			if loadErr != nil {
				return fmt.Errorf("load --key: %w", loadErr)
			}
			signature = module.SignPackage(artifact, manifestRaw, root.Private)
		case modulePublishFlags.signatureFile != "":
			signature, err = module.ReadSignatureFile(modulePublishFlags.signatureFile)
			if err != nil {
				return err
			}
		}
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 30*time.Second)
		defer cancel()
		resp, err := client.UpsertModulePackage(ctx, &pb.UpsertModulePackageRequest{
			Module: &pb.ModulePackage{
				PackageId: modulePublishFlags.id, Name: name,
				Version: parsed.Version, UnitKind: module.UnitKindEnum(parsed.UnitKind),
				VrfId: modulePublishFlags.vrf, Status: modulePublishFlags.status,
				ManifestJson: string(manifestRaw),
			},
			Artifact:  artifact,
			Signature: signature,
		})
		if err != nil {
			return err
		}
		p := resp.GetModule()
		fmt.Printf("module package %s published (name=%s version=%s kind=%s size=%d sha256=%s signed=%v verified=%v status=%s vrf=%s)\n",
			p.GetPackageId(), p.GetName(), p.GetVersion(), module.UnitKindString(p.GetUnitKind()),
			p.GetSizeBytes(), p.GetArtifactSha256(), len(p.GetSignature()) > 0, p.GetSignatureVerified(),
			p.GetStatus(), p.GetVrfId())
		return nil
	},
}

var moduleListFlags struct{ vrf, kind, status, query string }

var moduleListCmd = &cobra.Command{
	Use:   "list",
	Short: "List module packages in the repository",
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		resp, err := client.ListModulePackages(ctx, &pb.ListModulePackagesRequest{
			VrfId: moduleListFlags.vrf, UnitKind: moduleListFlags.kind,
			Status: moduleListFlags.status, Query: moduleListFlags.query,
		})
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "PACKAGE\tNAME\tVERSION\tKIND\tENTRYPOINT\tSIZE\tSHA256\tVERIFIED\tSTATUS\tVRF\tCAPABILITIES\tDLL_IMPORTS")
		for _, p := range resp.GetPackages() {
			vrf := p.GetVrfId()
			if vrf == "" {
				vrf = "*"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\t%s\t%v\t%s\t%s\t%s\t%s\n",
				p.GetPackageId(), p.GetName(), p.GetVersion(), module.UnitKindString(p.GetUnitKind()),
				p.GetEntrypoint(), p.GetSizeBytes(), p.GetArtifactSha256(), p.GetSignatureVerified(),
				p.GetStatus(), vrf, strings.Join(p.GetCapabilityIds(), ","),
				strings.Join(p.GetExtraDllImports(), ","))
		}
		return w.Flush()
	},
}

var moduleDeleteCmd = &cobra.Command{
	Use:     "delete <package_id>",
	Aliases: []string{"remove"},
	Short:   "Delete a module package record (the shared blob is retained)",
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), 15*time.Second)
		defer cancel()
		if _, err := client.DeleteModulePackage(ctx, &pb.DeleteModulePackageRequest{PackageId: args[0]}); err != nil {
			return err
		}
		fmt.Printf("module package %s deleted\n", args[0])
		return nil
	},
}

func init() {
	rootCmd.AddCommand(moduleCmd)
	moduleCmd.AddCommand(moduleSignCmd, moduleVerifyCmd, modulePublishCmd, moduleListCmd, moduleDeleteCmd)
	moduleSignCmd.Flags().StringVar(&moduleSignFlags.artifact, "artifact", "", "module artifact file")
	moduleSignCmd.Flags().StringVar(&moduleSignFlags.manifest, "manifest", "", "module manifest JSON file")
	moduleSignCmd.Flags().StringVar(&moduleSignFlags.key, "key", "", "offline cold-root Ed25519 private key PEM")
	moduleSignCmd.Flags().StringVar(&moduleSignFlags.out, "out", "", "signature output path (default <artifact>.sig)")
	moduleVerifyCmd.Flags().StringVar(&moduleVerifyFlags.artifact, "artifact", "", "module artifact file")
	moduleVerifyCmd.Flags().StringVar(&moduleVerifyFlags.manifest, "manifest", "", "module manifest JSON file")
	moduleVerifyCmd.Flags().StringVar(&moduleVerifyFlags.signature, "signature", "", "detached signature file (64 raw bytes or 128 hex chars)")
	moduleVerifyCmd.Flags().StringVar(&moduleVerifyFlags.pubkey, "pubkey", "", "Ed25519 PKIX public key PEM")
	modulePublishCmd.Flags().StringVar(&modulePublishFlags.name, "name", "", "module package name")
	modulePublishCmd.Flags().StringVar(&modulePublishFlags.manifest, "manifest", "", "module manifest JSON file")
	modulePublishCmd.Flags().StringVar(&modulePublishFlags.artifact, "artifact", "", "module artifact file")
	modulePublishCmd.Flags().StringVar(&modulePublishFlags.key, "key", "", "offline cold-root Ed25519 private key PEM used to sign artifact+manifest")
	modulePublishCmd.Flags().StringVar(&modulePublishFlags.signatureFile, "signature-file", "", "detached signature file (64 raw bytes or 128 hex chars)")
	modulePublishCmd.Flags().StringVar(&modulePublishFlags.id, "id", "", "update existing package id (optional)")
	modulePublishCmd.Flags().StringVar(&modulePublishFlags.vrf, "vrf", "", "project/VRF scope (empty = global)")
	modulePublishCmd.Flags().StringVar(&modulePublishFlags.status, "status", "", "package status ACTIVE or RETIRED (default ACTIVE)")
	moduleListCmd.Flags().StringVar(&moduleListFlags.vrf, "vrf", "", "filter by project/VRF")
	moduleListCmd.Flags().StringVar(&moduleListFlags.kind, "kind", "", "filter by unit kind (coff_bof, bof_pe, reflective_pe, bytecode, native)")
	moduleListCmd.Flags().StringVar(&moduleListFlags.status, "status", "", "filter by status ACTIVE or RETIRED")
	moduleListCmd.Flags().StringVar(&moduleListFlags.query, "query", "", "substring search")
}
