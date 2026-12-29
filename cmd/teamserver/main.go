// Command teamserver is the single-binary CyberStrike control plane.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/harden"
	"github.com/cyberstrike/cyberstrike/internal/lifecycle"
	"github.com/cyberstrike/cyberstrike/internal/server"
)

func main() {
	var cfg server.Config
	flag.StringVar(&cfg.DataDir, "data-dir", "./var/teamserver", "teamserver data directory")
	flag.StringVar(&cfg.AdminAddr, "admin-addr", "127.0.0.1:7443", "legacy token-authenticated gRPC control-plane listen address (use '-' to disable and require mTLS)")
	flag.StringVar(&cfg.AdminMTLSAddr, "admin-mtls-addr", "127.0.0.1:7445", "mTLS role-certificate control-plane listen address (use '-' to disable)")
	flag.StringVar(&cfg.WebAddr, "web-addr", "127.0.0.1:7446", "Web governance console listen address (use '-' to disable)")
	flag.StringVar(&cfg.WebMTLSAddr, "web-mtls-addr", "-", "mTLS role-certificate Web workbench listen address (use '-' to disable)")
	flag.Func("web-mtls-host", "additional DNS name for the Web mTLS server certificate (repeatable)", func(v string) error {
		if v = strings.TrimSpace(v); v != "" {
			cfg.WebMTLSHosts = append(cfg.WebMTLSHosts, v)
		}
		return nil
	})
	flag.Func("admin-mtls-host", "additional DNS name for the control-plane mTLS server certificate (repeatable)", func(v string) error {
		if v = strings.TrimSpace(v); v != "" {
			cfg.AdminMTLSHosts = append(cfg.AdminMTLSHosts, v)
		}
		return nil
	})
	flag.StringVar(&cfg.ImplantAddr, "implant-addr", "127.0.0.1:8080", "implant HTTP carrier listen address")
	flag.StringVar(&cfg.ImplantTCPAddr, "implant-tcp-addr", "", "optional implant raw TCP length-prefixed carrier listen address (empty disables)")
	flag.StringVar(&cfg.EdgeAddr, "edge-addr", "127.0.0.1:7444", "mTLS edge backhaul listen address")
	flag.StringVar(&cfg.EdgeAdvertiseAddr, "edge-advertise-addr", "", "edge backhaul address returned to edge enrollments (default: --edge-addr)")
	flag.StringVar(&cfg.OperatorToken, "operator-token", "", "operator bootstrap token (default: generated in <data-dir>/operator.token)")
	flag.StringVar(&cfg.EnvelopePassphraseFile, "passphrase-file", "", "passphrase file enabling Argon2id key envelope encryption for DB and Blobs")
	var deadMan time.Duration
	flag.DurationVar(&deadMan, "deadman-timeout", 0, "operator inactivity before cold lock; 0 disables")
	flag.DurationVar(&cfg.ReconcileInterval, "reconcile-interval", lifecycle.DefaultInterval,
		"interval for background session/task/lease reconciliation")
	flag.DurationVar(&cfg.SessionOfflineGrace, "session-offline-grace", lifecycle.DefaultOfflineGrace,
		"extra time beyond a session's advertised poll interval before it is marked SUSPENDED_OFFLINE")
	flag.DurationVar(&cfg.SessionLostGrace, "session-lost-grace", lifecycle.DefaultLostGrace,
		"extra time beyond a session's advertised poll interval before it is declared lost (must be >= offline grace)")
	flag.Uint64Var(&cfg.TransportRekeyBytes, "transport-rekey-bytes", 64<<20,
		"per-transport byte volume after which the server asks the implant to rekey (0 disables)")
	flag.DurationVar(&cfg.TransportRekeyAge, "transport-rekey-age", 6*time.Hour,
		"per-transport age after which the server asks the implant to rekey (0 disables)")
	flag.Int64Var(&cfg.OOBHandoffBytes, "oob-handoff-bytes", 1<<20,
		"blob results larger than this many bytes get an OOB upload offer (0 disables the size trigger; negative disables OOB handoff)")
	flag.StringVar(&cfg.ColdRootPubKeyFile, "cold-root-pubkey", "",
		"Ed25519 PKIX public key PEM of the offline cold root (verifies server static key rotations and is embedded into new payloads)")
	flag.DurationVar(&cfg.ServerKeyRetireGrace, "server-key-retire-grace", 24*time.Hour,
		"grace period before a previous server static key epoch may be retired after rotation")
	flag.StringVar(&cfg.WebBuildSource, "web-build-source", ".",
		"source directory for browser-triggered payload builds (must contain go.mod and implant/workhorse; empty disables)")
	flag.StringVar(&cfg.WebBuildGoBinary, "web-build-go", "go", "Go toolchain binary for browser-triggered payload builds")
	flag.DurationVar(&cfg.WebBuildTimeout, "web-build-timeout", 3*time.Minute, "timeout for one browser-triggered payload build")
	flag.StringVar(&cfg.PolicyFile, "policy-file", "", "YAML policy bundle (default: built-in M4 bundle)")
	flag.StringVar(&cfg.ShredHardwarePubKeyFile, "shred-pubkey", "", "Ed25519 PKIX public key PEM required to authorize irreversible key-envelope shredding")
	flag.StringVar(&cfg.CapabilityDir, "capability-dir", "", "directory of capability manifest YAML files")
	flag.StringVar(&cfg.CapabilityPubKeyFile, "capability-pubkey", "", "Ed25519 PKIX public key PEM required to verify capability manifest signatures")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	cfg.DeadManTimeout = deadMan
	if *showVersion {
		fmt.Printf("teamserver %s\n", server.Version)
		return
	}
	_ = harden.DisableCoreDumps()
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg.Logger = logger
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	app, err := server.Start(ctx, cfg)
	if err != nil {
		logger.Error("teamserver start failed", "err", err)
		os.Exit(1)
	}
	webMTLS := app.WebMTLSAddr()
	if webMTLS == "" {
		webMTLS = "disabled"
	}
	fmt.Fprintf(os.Stderr, "admin: %s\nadmin-mtls: %s\nweb: http://%s/ui/\nweb-mtls: https://%s/ui/\nimplant: %s\nedge: %s\n",
		app.AdminAddr(), app.AdminMTLSAddr(), app.WebAddr(), webMTLS, app.ImplantAddr(), app.EdgeAddr())
	if app.OperatorTokenPath() != "" {
		fmt.Fprintf(os.Stderr, "operator token file: %s\n", app.OperatorTokenPath())
	}
	select {
	case <-ctx.Done():
		if err := app.Close(); err != nil {
			logger.Warn("shutdown completed with error", "err", err)
		}
	case <-app.Done():
		// Dead-man freeze or envelope shred already closed the app.
	}
}
