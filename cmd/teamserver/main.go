// Command teamserver is the single-binary CyberStrike control plane.
package main

import (
	"context"
	"errors"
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
	flag.StringVar(&cfg.ImplantDNSAddr, "implant-dns-addr", "", "optional implant DNS TXT tunnel listen address binding UDP and TCP (empty disables)")
	var dnsTTL uint
	flag.UintVar(&dnsTTL, "implant-dns-ttl", 0, "TTL seconds on DNS tunnel TXT answers (0 disables resolver caching; max 3600)")
	flag.Float64Var(&cfg.ImplantDNSQueriesPerSec, "implant-dns-qps", 50, "DNS tunnel per-source-IP query budget in queries/second")
	flag.IntVar(&cfg.ImplantDNSBurst, "implant-dns-burst", 100, "DNS tunnel per-source-IP burst query budget")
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
	flag.IntVar(&cfg.OOBMaxOffers, "oob-max-offers", 1024,
		"maximum concurrent active OOB offers persisted under <data-dir>/oob (negative disables the bound)")
	flag.Int64Var(&cfg.OOBMaxTotalMB, "oob-max-total-mb", 1024,
		"maximum total OOB ciphertext bytes persisted under <data-dir>/oob in MiB (negative disables the bound)")
	flag.StringVar(&cfg.OOBS3Endpoint, "oob-s3-endpoint", "", "S3-compatible OOB chunk backend endpoint (http/https URL; empty keeps local persistent hub)")
	flag.StringVar(&cfg.OOBS3Bucket, "oob-s3-bucket", "", "S3 bucket for OOB ciphertext chunks")
	flag.StringVar(&cfg.OOBS3Region, "oob-s3-region", "us-east-1", "S3 region for OOB chunk backend")
	flag.StringVar(&cfg.OOBS3AccessKey, "oob-s3-access-key", "", "S3 access key id (fallback env CYBERSTRIKE_OOB_S3_ACCESS_KEY)")
	flag.StringVar(&cfg.OOBS3SecretKey, "oob-s3-secret-key", "", "S3 secret access key (fallback env CYBERSTRIKE_OOB_S3_SECRET_KEY; never logged)")
	flag.StringVar(&cfg.OOBS3SessionToken, "oob-s3-session-token", "", "optional S3 session token (fallback env CYBERSTRIKE_OOB_S3_SESSION_TOKEN)")
	flag.StringVar(&cfg.OOBS3Prefix, "oob-s3-prefix", "", "optional key prefix inside the bucket (e.g. cyberstrike/oob)")
	flag.BoolVar(&cfg.OOBS3PathStyle, "oob-s3-path-style", true, "use endpoint/bucket/key path-style addressing (recommended for MinIO; false uses bucket.endpoint/key)")
	flag.StringVar(&cfg.BackupDir, "backup-dir", "", "directory for periodic verified backups (empty disables scheduled backups)")
	flag.DurationVar(&cfg.BackupInterval, "backup-interval", 24*time.Hour, "interval between scheduled backups when --backup-dir is set")
	flag.IntVar(&cfg.BackupRetention, "backup-retention", 7, "number of scheduled teamserver-*.tar.gz backups to retain")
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
	unlockAddr := flag.String("unlock-addr", "", "optional loopback address for in-process dead-man/freeze unlock after cold lock (empty exits like before)")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	cfg.DeadManTimeout = deadMan
	cfg.ImplantDNSTTL = uint32(dnsTTL)
	if strings.TrimSpace(cfg.OOBS3AccessKey) == "" {
		cfg.OOBS3AccessKey = os.Getenv("CYBERSTRIKE_OOB_S3_ACCESS_KEY")
	}
	if strings.TrimSpace(cfg.OOBS3SecretKey) == "" {
		cfg.OOBS3SecretKey = os.Getenv("CYBERSTRIKE_OOB_S3_SECRET_KEY")
	}
	if strings.TrimSpace(cfg.OOBS3SessionToken) == "" {
		cfg.OOBS3SessionToken = os.Getenv("CYBERSTRIKE_OOB_S3_SESSION_TOKEN")
	}
	if *showVersion {
		fmt.Printf("teamserver %s\n", server.Version)
		return
	}
	_ = harden.DisableCoreDumps()
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg.Logger = logger
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if strings.TrimSpace(*unlockAddr) != "" {
		if err := validateUnlockAddr(*unlockAddr); err != nil {
			logger.Error("invalid --unlock-addr", "err", err)
			os.Exit(2)
		}
	}
	app, err := server.Start(ctx, cfg)
	if err != nil {
		logger.Error("teamserver start failed", "err", err)
		os.Exit(1)
	}
	printStarted := func(a *server.App) {
		webMTLS := a.WebMTLSAddr()
		if webMTLS == "" {
			webMTLS = "disabled"
		}
		fmt.Fprintf(os.Stderr, "admin: %s\nadmin-mtls: %s\nweb: http://%s/ui/\nweb-mtls: https://%s/ui/\nimplant: %s\nedge: %s\n",
			a.AdminAddr(), a.AdminMTLSAddr(), a.WebAddr(), webMTLS, a.ImplantAddr(), a.EdgeAddr())
		if dnsAddr := a.ImplantDNSAddr(); dnsAddr != "" {
			fmt.Fprintf(os.Stderr, "implant-dns: %s\n", dnsAddr)
		}
		if a.OperatorTokenPath() != "" {
			fmt.Fprintf(os.Stderr, "operator token file: %s\n", a.OperatorTokenPath())
		}
	}
	printStarted(app)
	// The runtime copy never keeps the original passphrase file on restart;
	// unlock requires supplying the passphrase again through the local
	// unlock endpoint (or confirm=UNLOCK for plaintext data dirs).
	restartBase := cfg
	restartBase.EnvelopePassphraseFile = ""
	restartBase.EnvelopePassphrase = nil
	requirePassphrase := cfg.EnvelopePassphraseFile != "" || len(cfg.EnvelopePassphrase) > 0
	for {
		select {
		case <-ctx.Done():
			if err := app.Close(); err != nil {
				logger.Warn("shutdown completed with error", "err", err)
			}
			return
		case <-app.Done():
			if app.Shredding() {
				// Irreversible envelope shred: never offer an unlock endpoint.
				return
			}
			if strings.TrimSpace(*unlockAddr) == "" {
				// Legacy behavior: dead-man/freeze exits the process.
				return
			}
			var next *server.App
			err := serveUnlock(ctx, *unlockAddr, logger, func(req unlockRequest) error {
				candidate := restartBase
				if requirePassphrase {
					if req.Passphrase == "" {
						return errors.New("passphrase required")
					}
					candidate.EnvelopePassphrase = []byte(req.Passphrase)
				} else if req.Confirm != "UNLOCK" || req.Passphrase != "" {
					return errors.New("plaintext instance requires confirm=UNLOCK")
				}
				started, serr := server.Start(ctx, candidate)
				if candidate.EnvelopePassphrase != nil {
					clear(candidate.EnvelopePassphrase)
				}
				if serr != nil {
					return serr
				}
				next = started
				return nil
			})
			if err != nil || next == nil {
				if err != nil && !errors.Is(err, context.Canceled) {
					logger.Error("in-process unlock failed", "err", err)
				}
				if ctx.Err() != nil {
					return
				}
				// Unlock listener ended without a restarted instance (e.g.
				// listener error); stay exited rather than serving stale keys.
				os.Exit(1)
			}
			app = next
			logger.Info("teamserver unlocked in-process", "admin_addr", app.AdminAddr(), "web_addr", app.WebAddr())
			printStarted(app)
		}
	}
}
