package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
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
	"github.com/cyberstrike/cyberstrike/internal/task"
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

var moduleRunFlags struct {
	session, envelope, idem, trace, argsText, argsFile, argsBase64, paramsJSON string
	args                                                                       []string
	timeoutMs, maxSteps                                                        uint32
	fencingToken                                                               uint64
	force, wait                                                                bool
	timeout                                                                    time.Duration
}

var moduleRunCmd = &cobra.Command{
	Use:   "run <package_id>",
	Short: "Dispatch an ACTIVE signed module package to a session through the governed task pipeline",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		packageID := strings.TrimSpace(args[0])
		sessionID := strings.TrimSpace(moduleRunFlags.session)
		if packageID == "" || sessionID == "" {
			return errors.New("package_id and --session are required")
		}
		argBytes, err := resolveModuleRunArgs()
		if err != nil {
			return err
		}
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), moduleRunFlags.timeout)
		defer cancel()
		resp, err := client.DispatchModulePackage(ctx, &pb.DispatchModulePackageRequest{
			PackageId: packageID, SessionId: sessionID,
			IdempotencyKey: moduleRunFlags.idem, TraceId: moduleRunFlags.trace,
			EnvelopeId: moduleRunFlags.envelope, FencingToken: moduleRunFlags.fencingToken,
			Force: moduleRunFlags.force, Args: argBytes,
			TimeoutMs: moduleRunFlags.timeoutMs, ParamsJson: moduleRunFlags.paramsJSON,
			MaxSteps: moduleRunFlags.maxSteps,
		})
		if err != nil {
			return err
		}
		tk := resp.GetTask()
		fmt.Printf("task=%s trace=%s state=%s capability=%s session=%s module=%s\n",
			tk.GetTaskId(), tk.GetTraceId(), tk.GetState().String(),
			tk.GetCapabilityId(), tk.GetSessionId(), resp.GetModule().GetPackageId())
		if !moduleRunFlags.wait {
			return nil
		}
		for {
			if tk.GetState() != pb.TaskState_TASK_STATE_UNSPECIFIED && task.IsTerminal(tk.GetState()) {
				printTaskDetail(tk)
				return nil
			}
			select {
			case <-ctx.Done():
				return fmt.Errorf("timed out waiting for module task %s (last state %s)", tk.GetTaskId(), tk.GetState().String())
			case <-time.After(200 * time.Millisecond):
			}
			updated, err := client.GetTask(ctx, &pb.GetTaskRequest{TaskId: tk.GetTaskId()})
			if err != nil {
				return err
			}
			tk = updated.GetTask()
		}
	},
}

func resolveModuleRunArgs() ([]byte, error) {
	sources := 0
	var out []byte
	if len(moduleRunFlags.args) > 0 {
		sources++
		packed, err := packBOFArgs(moduleRunFlags.args)
		if err != nil {
			return nil, err
		}
		out = packed
	}
	if moduleRunFlags.argsText != "" {
		sources++
		out = []byte(moduleRunFlags.argsText)
	}
	if moduleRunFlags.argsFile != "" {
		sources++
		raw, err := os.ReadFile(moduleRunFlags.argsFile)
		if err != nil {
			return nil, fmt.Errorf("read --args-file: %w", err)
		}
		out = raw
	}
	if moduleRunFlags.argsBase64 != "" {
		sources++
		raw, err := base64.StdEncoding.DecodeString(moduleRunFlags.argsBase64)
		if err != nil {
			return nil, fmt.Errorf("--args-base64 is not valid base64: %w", err)
		}
		out = raw
	}
	if sources > 1 {
		return nil, errors.New("--arg, --args, --args-file and --args-base64 are mutually exclusive")
	}
	if len(out) > 1<<20 {
		return nil, errors.New("module arguments exceed 1 MiB")
	}
	return out, nil
}

func init() {
	rootCmd.AddCommand(moduleCmd)
	moduleCmd.AddCommand(moduleSignCmd, moduleVerifyCmd, modulePublishCmd, moduleListCmd, moduleDeleteCmd, moduleRunCmd)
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
	moduleRunCmd.Flags().StringVar(&moduleRunFlags.session, "session", "", "target session id (required)")
	moduleRunCmd.Flags().StringArrayVar(&moduleRunFlags.args, "arg", nil,
		"packed coff_bof argument (repeatable): s:<string>, z:<nul-terminated string>, b:<base64>, i:<int32>, S:<int16>")
	moduleRunCmd.Flags().StringVar(&moduleRunFlags.argsText, "args", "", "raw argument bytes as text (bof_pe / coff_bof)")
	moduleRunCmd.Flags().StringVar(&moduleRunFlags.argsFile, "args-file", "", "read raw argument bytes from file")
	moduleRunCmd.Flags().StringVar(&moduleRunFlags.argsBase64, "args-base64", "", "raw argument bytes as base64")
	moduleRunCmd.Flags().Uint32Var(&moduleRunFlags.timeoutMs, "timeout-ms", 0, "coff_bof execution timeout in milliseconds (1..600000; 0 uses default)")
	moduleRunCmd.Flags().StringVar(&moduleRunFlags.paramsJSON, "params", "", "bytecode VM params JSON object")
	moduleRunCmd.Flags().Uint32Var(&moduleRunFlags.maxSteps, "max-steps", 0, "bytecode VM max steps (1..1000000; 0 uses default)")
	moduleRunCmd.Flags().StringVar(&moduleRunFlags.envelope, "envelope", "", "tactical envelope id covering this task")
	moduleRunCmd.Flags().Uint64Var(&moduleRunFlags.fencingToken, "fencing-token", 0, "lease fencing token")
	moduleRunCmd.Flags().BoolVar(&moduleRunFlags.force, "force", false, "human OPSEC override (never bypasses RoE)")
	moduleRunCmd.Flags().StringVar(&moduleRunFlags.idem, "idempotency-key", "", "client idempotency key (default random)")
	moduleRunCmd.Flags().StringVar(&moduleRunFlags.trace, "trace-id", "", "trace id (default random)")
	moduleRunCmd.Flags().BoolVar(&moduleRunFlags.wait, "wait", false, "wait for a terminal state and print the task detail/result")
	moduleRunCmd.Flags().DurationVar(&moduleRunFlags.timeout, "timeout", 30*time.Second, "overall wait timeout")
}
