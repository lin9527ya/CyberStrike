// Package server wires the Teamserver components into one process.
package server

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/blob"
	"github.com/cyberstrike/cyberstrike/internal/blobxfer"
	"github.com/cyberstrike/cyberstrike/internal/capability"
	"github.com/cyberstrike/cyberstrike/internal/envelope"
	"github.com/cyberstrike/cyberstrike/internal/events"
	"github.com/cyberstrike/cyberstrike/internal/gateway"
	"github.com/cyberstrike/cyberstrike/internal/lifecycle"
	"github.com/cyberstrike/cyberstrike/internal/oob"
	"github.com/cyberstrike/cyberstrike/internal/pivot"
	"github.com/cyberstrike/cyberstrike/internal/pki"
	"github.com/cyberstrike/cyberstrike/internal/playbook"
	"github.com/cyberstrike/cyberstrike/internal/policy"
	"github.com/cyberstrike/cyberstrike/internal/store"
	"github.com/cyberstrike/cyberstrike/internal/task"
	"github.com/cyberstrike/cyberstrike/internal/worldmodel"
)

// Version is the current implementation version.
const Version = "0.1.0-m7"

type Config struct {
	DataDir                 string
	AdminAddr               string
	AdminMTLSAddr           string
	AdminMTLSHosts          []string
	WebAddr                 string
	WebMTLSAddr             string
	WebMTLSHosts            []string
	ImplantAddr             string
	ImplantTCPAddr          string
	ImplantDNSAddr          string
	ImplantDNSTTL           uint32
	ImplantDNSQueriesPerSec float64
	ImplantDNSBurst         int
	EdgeAddr                string
	EdgeAdvertiseAddr       string
	OperatorToken           string
	EnvelopePassphraseFile  string
	// EnvelopePassphrase optionally supplies passphrase bytes directly
	// (in-process unlock); EnvelopePassphraseFile takes precedence when set.
	// Callers should clear their own copy after Start returns.
	EnvelopePassphrase   []byte
	PolicyFile           string
	CapabilityDir        string
	CapabilityPubKeyFile string
	DeadManTimeout       time.Duration
	ReconcileInterval    time.Duration
	SessionOfflineGrace  time.Duration
	SessionLostGrace     time.Duration
	// Transport rekey thresholds pushed into the gateway; zero disables a trigger.
	TransportRekeyBytes uint64
	TransportRekeyAge   time.Duration
	// OOBHandoffBytes is the result size above which blob transfers are
	// offered an OOB upload path. 0 disables the size trigger (per-listener
	// prefer_oob still applies); negative disables OOB handoff entirely.
	OOBHandoffBytes int64
	// OOBMaxOffers / OOBMaxTotalMB bound the persistent OOB hub. Zero keeps
	// the package defaults (1024 offers / 1 GiB); negative disables the bound.
	OOBMaxOffers  int
	OOBMaxTotalMB int64
	// Optional S3-compatible external OOB chunk storage. When OOBS3Endpoint is
	// set the hub keeps offer metadata locally but stores ciphertext chunks in
	// <bucket>/<prefix><transfer>/chunk-<index>.bin via presigned direct uploads
	// and signed server-side fetches. Empty endpoint keeps the default local hub.
	OOBS3Endpoint     string
	OOBS3Bucket       string
	OOBS3Region       string
	OOBS3AccessKey    string
	OOBS3SecretKey    string
	OOBS3SessionToken string
	OOBS3Prefix       string
	OOBS3PathStyle    bool
	// BackupDir enables periodic verified backups into this directory.
	// BackupInterval defaults to 24h; BackupRetention keeps the newest N
	// teamserver-*.tar.gz archives (default 7).
	BackupDir       string
	BackupInterval  time.Duration
	BackupRetention int
	// ColdRootPubKeyFile is the cold-root Ed25519 verify key (PEM). It gates
	// server static key rotation and is embedded into new payloads.
	ColdRootPubKeyFile string
	// ServerKeyRetireGrace is the minimum delay before a previous server
	// static key epoch may be retired after an announced rotation.
	ServerKeyRetireGrace    time.Duration
	WebBuildSource          string
	WebBuildTimeout         time.Duration
	ShredHardwarePubKeyFile string
	Logger                  *slog.Logger
}

// App is a running Teamserver process.
type App struct {
	cfg               Config
	logger            *slog.Logger
	store             *store.Store
	world             *worldmodel.Service
	tasks             *task.Engine
	blobs             *blob.Store
	pivot             *pivot.Manager
	oobHub            *oob.Hub
	bus               *events.Bus
	projection        *worldmodel.Projection
	serverKeys        *serverKeyRing
	coldRootPubKey    ed25519.PublicKey
	serverID          string
	operatorToken     string
	operatorTokenPath string
	tokens            *tokenStore
	gateway           *gateway.Gateway
	implantListeners  *implantListenerManager
	policyHolder      *policy.Holder
	playbookOnce      sync.Once
	playbooks         *playbook.Repository
	grpcServer        *grpc.Server
	adminMTLSServer   *grpc.Server
	webServer         *http.Server
	webLn             net.Listener
	webMTLSServer     *http.Server
	webMTLSLn         net.Listener
	httpServer        *http.Server
	adminLn           net.Listener
	adminMTLSLn       net.Listener
	implantLn         net.Listener
	implantTCPLn      net.Listener
	implantDNSUDP     net.PacketConn
	implantDNSTCP     net.Listener
	edgeLn            net.Listener
	edgeServer        *grpc.Server
	edgeHub           *edgeHub
	controlMTLS       *controlMTLS
	edgeAdvertiseAddr string
	pkiMgr            *pki.Manager
	envelope          *envelope.Envelope
	envelopePath      string
	vfsClose          func() error
	envelopeEncrypted bool
	shredPubKey       ed25519.PublicKey
	capabilityPubKey  ed25519.PublicKey
	tokenAuthDisabled bool
	appCtx            context.Context
	cancel            context.CancelFunc
	dispatcherDone    chan struct{}
	reconcilerDone    chan struct{}
	oobCleanupDone    chan struct{}
	backupDone        chan struct{}
	webhookDone       chan struct{}
	done              chan struct{}
	deadManTimeout    time.Duration
	lastActivity      atomic.Int64
	locked            atomic.Bool
	shredding         atomic.Bool
	closeOnce         sync.Once
	ptyOnce           sync.Once
	ptyMgr            *ptyManager
	jobsOnce          sync.Once
	jobs              *jobManager
	rolloutOnce       sync.Once
	rolloutMgr        *shapingRolloutService
	rolloutDone       chan struct{}
	bofReaperDone     chan struct{}
}

// Start opens the data directory, runs migrations and starts all servers.
func Start(ctx context.Context, cfg Config) (_ *App, retErr error) {
	if cfg.DataDir == "" {
		cfg.DataDir = "./var/teamserver"
	}
	if cfg.AdminAddr == "" {
		cfg.AdminAddr = "127.0.0.1:7443"
	}
	if cfg.AdminMTLSAddr == "" {
		cfg.AdminMTLSAddr = "127.0.0.1:7445"
	}
	if cfg.WebAddr == "" {
		cfg.WebAddr = "127.0.0.1:7446"
	}
	if cfg.WebMTLSAddr == "" {
		cfg.WebMTLSAddr = "-"
	}
	if cfg.ImplantAddr == "" {
		cfg.ImplantAddr = "127.0.0.1:8080"
	}
	if cfg.EdgeAddr == "" {
		cfg.EdgeAddr = "127.0.0.1:7444"
	}
	legacyAdminDisabled := cfg.AdminAddr == "-"
	if legacyAdminDisabled && cfg.AdminMTLSAddr == "-" {
		return nil, errors.New("server: at least one control-plane listener (--admin-addr or --admin-mtls-addr) must be enabled")
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("server: create data dir: %w", err)
	}
	if strings.TrimSpace(cfg.BackupDir) != "" && cfg.BackupInterval <= 0 {
		cfg.BackupInterval = 24 * time.Hour
	}

	var (
		env           *envelope.Envelope
		vfsClose      func() error
		db            *sql.DB
		st            *store.Store
		blobs         *blob.Store
		adminLn       net.Listener
		adminMTLSLn   net.Listener
		webLn         net.Listener
		webMTLSLn     net.Listener
		implantLn     net.Listener
		implantTCPLn  net.Listener
		implantDNSUDP net.PacketConn
		implantDNSTCP net.Listener
		edgeLn        net.Listener
	)
	defer func() {
		if retErr == nil {
			return
		}
		if blobs != nil {
			_ = blobs.Close()
		}
		if st != nil {
			_ = st.Close()
		} else if db != nil {
			_ = db.Close()
		}
		if vfsClose != nil {
			_ = vfsClose()
		}
		if env != nil {
			env.Destroy()
		}
		if adminLn != nil {
			_ = adminLn.Close()
		}
		if adminMTLSLn != nil {
			_ = adminMTLSLn.Close()
		}
		if webLn != nil {
			_ = webLn.Close()
		}
		if webMTLSLn != nil {
			_ = webMTLSLn.Close()
		}
		if implantLn != nil {
			_ = implantLn.Close()
		}
		if implantTCPLn != nil {
			_ = implantTCPLn.Close()
		}
		if implantDNSUDP != nil {
			_ = implantDNSUDP.Close()
		}
		if implantDNSTCP != nil {
			_ = implantDNSTCP.Close()
		}
		if edgeLn != nil {
			_ = edgeLn.Close()
		}
	}()

	envPath := filepath.Join(cfg.DataDir, "key_envelope.sealed")
	dbPath := filepath.Join(cfg.DataDir, "teamserver.db")
	envelopeEncrypted := false
	var err error
	var passBytes []byte
	if cfg.EnvelopePassphraseFile != "" {
		passBytes, err = envelope.ReadPassphraseFile(cfg.EnvelopePassphraseFile)
		if err != nil {
			return nil, fmt.Errorf("server: read passphrase: %w", err)
		}
	} else if len(cfg.EnvelopePassphrase) > 0 {
		passBytes = append([]byte(nil), cfg.EnvelopePassphrase...)
	}
	if len(passBytes) > 0 {
		pass := passBytes
		if _, statErr := os.Stat(envPath); statErr == nil {
			env, err = envelope.Open(envPath, pass)
		} else if errors.Is(statErr, os.ErrNotExist) {
			if fi, dbErr := os.Stat(dbPath); dbErr == nil && fi.Size() > 0 {
				clear(pass)
				return nil, errors.New("server: database exists but key_envelope.sealed is missing (shredded or wrong data dir)")
			}
			env, err = envelope.Create(envPath, pass)
		} else {
			err = statErr
		}
		clear(pass)
		if err != nil {
			return nil, fmt.Errorf("server: open key envelope: %w", err)
		}
		envelopeEncrypted = true
	}

	keyPath := filepath.Join(cfg.DataDir, "server_key.json")
	if env != nil {
		keyPath = filepath.Join(cfg.DataDir, "server_key.sealed")
	}
	serverKeys, err := loadOrCreateServerKeyRing(keyPath, env)
	if err != nil {
		return nil, err
	}
	var coldRootPubKey ed25519.PublicKey
	if strings.TrimSpace(cfg.ColdRootPubKeyFile) != "" {
		coldRootPubKey, err = pki.LoadEd25519PublicKey(cfg.ColdRootPubKeyFile)
		if err != nil {
			return nil, fmt.Errorf("server: load cold-root public key: %w", err)
		}
	}

	operatorToken := cfg.OperatorToken
	tokenPath := filepath.Join(cfg.DataDir, "operator.token")
	if operatorToken == "" {
		if env != nil {
			token, tokErr := loadOperatorTokenSealed(filepath.Join(cfg.DataDir, "operator.token.sealed"), env)
			if errors.Is(tokErr, os.ErrNotExist) {
				return nil, errors.New("server: --operator-token is required for a new envelope-encrypted data directory")
			}
			if tokErr != nil {
				return nil, tokErr
			}
			operatorToken = token
			tokenPath = ""
		} else {
			operatorToken, err = loadOrCreateOperatorToken(tokenPath)
			if err != nil {
				return nil, err
			}
		}
	} else {
		tokenPath = ""
		if env != nil {
			if err := saveOperatorTokenSealed(filepath.Join(cfg.DataDir, "operator.token.sealed"), env, operatorToken); err != nil {
				return nil, err
			}
		}
	}

	if env != nil {
		db, vfsClose, err = store.OpenEncrypted(dbPath, env.DBKey())
	} else {
		db, err = store.Open(dbPath)
	}
	if err != nil {
		return nil, err
	}
	if err := store.Migrate(ctx, db); err != nil {
		return nil, err
	}
	st = store.New(db)
	var capabilityPubKey ed25519.PublicKey
	if strings.TrimSpace(cfg.CapabilityPubKeyFile) != "" {
		capabilityPubKey, err = pki.LoadEd25519PublicKey(cfg.CapabilityPubKeyFile)
		if err != nil {
			return nil, fmt.Errorf("server: load capability public key: %w", err)
		}
	}
	// M4: load persisted dynamic capability manifests and an optional manifest
	// directory before registering the policy engine. When a cold-root public
	// key is configured, every dynamic manifest must carry a valid Ed25519
	// signature over its exact YAML bytes.
	if rows, qerr := db.QueryContext(ctx, `SELECT manifest_blob, signature FROM capability_manifests ORDER BY created_at`); qerr == nil {
		for rows.Next() {
			var raw, sig []byte
			if rows.Scan(&raw, &sig) == nil {
				if len(capabilityPubKey) > 0 && !capability.VerifyManifestSignature(capabilityPubKey, raw, sig) {
					logger.Warn("ignoring persisted capability manifest with invalid signature")
					continue
				}
				if _, regErr := capability.RegisterManifestYAML(raw); regErr != nil {
					logger.Warn("ignoring persisted capability manifest", "err", regErr)
				}
			}
		}
		rows.Close()
	}
	if cfg.CapabilityDir != "" {
		entries, readErr := os.ReadDir(cfg.CapabilityDir)
		if readErr != nil {
			return nil, fmt.Errorf("server: capability dir: %w", readErr)
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			name := strings.ToLower(entry.Name())
			if !strings.HasSuffix(name, ".yaml") && !strings.HasSuffix(name, ".yml") {
				continue
			}
			fullPath := filepath.Join(cfg.CapabilityDir, entry.Name())
			raw, readFileErr := os.ReadFile(fullPath)
			if readFileErr != nil {
				return nil, readFileErr
			}
			if len(capabilityPubKey) > 0 {
				sig, sigErr := capability.ReadManifestSignatureFile(fullPath + ".sig")
				if sigErr != nil {
					return nil, fmt.Errorf("server: capability %s signature: %w", entry.Name(), sigErr)
				}
				if !capability.VerifyManifestSignature(capabilityPubKey, raw, sig) {
					return nil, fmt.Errorf("server: capability %s signature verification failed", entry.Name())
				}
			}
			if _, regErr := capability.RegisterManifestYAML(raw); regErr != nil {
				return nil, fmt.Errorf("server: capability %s: %w", entry.Name(), regErr)
			}
		}
	}
	policyBytes := []byte(policy.DefaultBundleYAML)
	if cfg.PolicyFile != "" {
		raw, readErr := os.ReadFile(cfg.PolicyFile)
		if readErr != nil {
			return nil, fmt.Errorf("server: policy file: %w", readErr)
		}
		policyBytes = raw
	} else {
		var stored string
		if err := st.DB().QueryRowContext(ctx, `
SELECT bundle_yaml FROM policy_bundles WHERE active = 1 ORDER BY loaded_at DESC LIMIT 1`).Scan(&stored); err == nil && strings.TrimSpace(stored) != "" {
			policyBytes = []byte(stored)
		}
	}
	policyEngine, err := policy.CompileValidated(policyBytes)
	if err != nil {
		return nil, fmt.Errorf("server: policy: %w", err)
	}
	policyHolder := policy.NewHolder(policyEngine)
	if err := st.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE policy_bundles SET active = 0 WHERE active = 1`); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `
INSERT INTO policy_bundles (policy_version_hash, bundle_yaml, active, loaded_at)
VALUES (?, ?, 1, ?)
ON CONFLICT(policy_version_hash) DO UPDATE SET bundle_yaml = excluded.bundle_yaml, active = 1, loaded_at = excluded.loaded_at`,
			policyEngine.PolicyHash(), string(policyBytes), time.Now().UTC().UnixMilli())
		return err
	}); err != nil {
		return nil, fmt.Errorf("server: persist policy bundle: %w", err)
	}
	if env != nil {
		blobs, err = blob.NewWithKey(filepath.Join(cfg.DataDir, "blobs"), env.BlobKey())
	} else {
		blobs, err = blob.New(filepath.Join(cfg.DataDir, "blobs"))
	}
	if err != nil {
		return nil, err
	}

	world := worldmodel.New(st)
	world.SetApprovalInvalidator(task.InvalidatePendingApprovalsForEntityTx)
	tasks := task.New(st, world, blobs)
	tasks.SetPolicy(policyHolder)
	stagingDir := filepath.Join(cfg.DataDir, "blobs-staging")
	if orphaned, gerr := filepath.Glob(filepath.Join(stagingDir, "*.part")); gerr == nil {
		for _, p := range orphaned {
			if err := envelope.Shred(p); err != nil {
				logger.Warn("wipe orphaned blob staging file failed", "path", p, "err", err)
			}
		}
	}
	blobTransfers, err := blobxfer.New(st, blobs, tasks, stagingDir, logger)
	if err != nil {
		return nil, fmt.Errorf("server: blob transfers: %w", err)
	}
	bus := events.NewBus()
	projection := worldmodel.NewProjection()
	if err := projection.Load(ctx, db); err != nil {
		return nil, err
	}

	var fileCipher pki.FileCipher
	if env != nil {
		fileCipher = env
	}
	pkiMgr, err := pki.LoadOrCreateManager(filepath.Join(cfg.DataDir, "pki"), fileCipher)
	if err != nil {
		return nil, fmt.Errorf("server: pkI init: %w", err)
	}

	if !legacyAdminDisabled {
		adminLn, err = net.Listen("tcp", cfg.AdminAddr)
		if err != nil {
			return nil, fmt.Errorf("server: listen admin: %w", err)
		}
	}
	var controlServerCert tls.Certificate
	if cfg.AdminMTLSAddr != "-" {
		adminMTLSLn, err = net.Listen("tcp", cfg.AdminMTLSAddr)
		if err != nil {
			return nil, fmt.Errorf("server: listen admin mTLS: %w", err)
		}
		controlHosts := append([]string{"127.0.0.1", "localhost"}, cfg.AdminMTLSHosts...)
		if host, _, splitErr := net.SplitHostPort(cfg.AdminMTLSAddr); splitErr == nil &&
			host != "" && host != "0.0.0.0" && host != "::" && host != "127.0.0.1" {
			controlHosts = append(controlHosts, host)
		}
		controlBundle, certErr := pkiMgr.IssueControlServer(controlHosts, 24*time.Hour)
		if certErr != nil {
			return nil, fmt.Errorf("server: issue control-plane server certificate: %w", certErr)
		}
		controlServerCert, err = controlBundle.TLSCertificate()
		if err != nil {
			return nil, err
		}
	}
	implantLn, err = net.Listen("tcp", cfg.ImplantAddr)
	if err != nil {
		return nil, fmt.Errorf("server: listen implant: %w", err)
	}
	if tcpAddr := strings.TrimSpace(cfg.ImplantTCPAddr); tcpAddr != "" && tcpAddr != "-" {
		implantTCPLn, err = net.Listen("tcp", tcpAddr)
		if err != nil {
			return nil, fmt.Errorf("server: listen implant tcp carrier: %w", err)
		}
	}
	if dnsAddr := strings.TrimSpace(cfg.ImplantDNSAddr); dnsAddr != "" && dnsAddr != "-" {
		implantDNSUDP, err = net.ListenPacket("udp", dnsAddr)
		if err != nil {
			return nil, fmt.Errorf("server: listen implant dns carrier udp: %w", err)
		}
		tcpBind := dnsAddr
		if _, port, splitErr := net.SplitHostPort(dnsAddr); splitErr == nil && port == "0" {
			tcpBind = implantDNSUDP.LocalAddr().String()
		}
		implantDNSTCP, err = net.Listen("tcp", tcpBind)
		if err != nil {
			_ = implantDNSUDP.Close()
			implantDNSUDP = nil
			return nil, fmt.Errorf("server: listen implant dns carrier tcp: %w", err)
		}
	}
	edgeLn, err = net.Listen("tcp", cfg.EdgeAddr)
	if err != nil {
		return nil, fmt.Errorf("server: listen edge backhaul: %w", err)
	}
	if cfg.WebAddr != "-" {
		webLn, err = net.Listen("tcp", cfg.WebAddr)
		if err != nil {
			return nil, fmt.Errorf("server: listen web ui: %w", err)
		}
	}
	var webMTLSServerCert tls.Certificate
	if cfg.WebMTLSAddr != "-" {
		webMTLSLn, err = net.Listen("tcp", cfg.WebMTLSAddr)
		if err != nil {
			return nil, fmt.Errorf("server: listen web mTLS: %w", err)
		}
		webHosts := append([]string{"127.0.0.1", "localhost"}, cfg.WebMTLSHosts...)
		if host, _, splitErr := net.SplitHostPort(cfg.WebMTLSAddr); splitErr == nil &&
			host != "" && host != "0.0.0.0" && host != "::" && host != "127.0.0.1" {
			webHosts = append(webHosts, host)
		}
		webBundle, certErr := pkiMgr.IssueControlServer(webHosts, 24*time.Hour)
		if certErr != nil {
			return nil, fmt.Errorf("server: issue web mTLS server certificate: %w", certErr)
		}
		webMTLSServerCert, err = webBundle.TLSCertificate()
		if err != nil {
			return nil, err
		}
	}
	edgeAdvertiseAddr := cfg.EdgeAdvertiseAddr
	if edgeAdvertiseAddr == "" {
		edgeAdvertiseAddr = edgeLn.Addr().String()
	}
	backhaulHosts := []string{"127.0.0.1", "localhost"}
	if host, _, splitErr := net.SplitHostPort(edgeAdvertiseAddr); splitErr == nil && host != "" &&
		host != "0.0.0.0" && host != "::" && host != "127.0.0.1" {
		backhaulHosts = append(backhaulHosts, host)
	}
	backhaulBundle, err := pkiMgr.IssueBackhaulServer(backhaulHosts, 24*time.Hour)
	if err != nil {
		return nil, fmt.Errorf("server: issue backhaul server certificate: %w", err)
	}
	backhaulCert, err := backhaulBundle.TLSCertificate()
	if err != nil {
		return nil, err
	}
	edgeTLS := &tls.Config{
		Certificates: []tls.Certificate{backhaulCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pkiMgr.Edge.Pool(),
		MinVersion:   tls.VersionTLS12,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("edge backhaul: missing client certificate")
			}
			leaf := cs.PeerCertificates[0]
			role, ok := pki.RoleFromCertificate(leaf)
			if !ok || role != pki.RoleEdge {
				return errors.New("edge backhaul: certificate is not an edge identity")
			}
			serial := pki.SerialHex(leaf.SerialNumber)
			var edgeID, status string
			err := st.DB().QueryRow(`SELECT edge_id, status FROM edge_nodes WHERE cert_serial = ?`, serial).
				Scan(&edgeID, &status)
			if err != nil || edgeID != leaf.Subject.CommonName || status != "ACTIVE" {
				return errors.New("edge backhaul: edge identity is unknown or revoked")
			}
			return nil
		},
	}

	pivotManager := pivot.NewManager(logger)
	oobOpts := oob.DefaultHubOptions()
	if cfg.OOBMaxOffers != 0 {
		oobOpts.MaxActiveOffers = cfg.OOBMaxOffers
	}
	if cfg.OOBMaxTotalMB != 0 {
		oobOpts.MaxTotalBytes = cfg.OOBMaxTotalMB << 20
	}
	oobBackendName := "local"
	var oobHub *oob.Hub
	s3Endpoint := strings.TrimSpace(cfg.OOBS3Endpoint)
	if s3Endpoint != "" {
		backend, backendErr := oob.NewS3Backend(oob.S3Options{
			Endpoint: s3Endpoint, Bucket: cfg.OOBS3Bucket, Region: cfg.OOBS3Region,
			AccessKey: cfg.OOBS3AccessKey, SecretKey: cfg.OOBS3SecretKey,
			SessionToken: cfg.OOBS3SessionToken, Prefix: cfg.OOBS3Prefix, PathStyle: cfg.OOBS3PathStyle,
		})
		if backendErr != nil {
			return nil, fmt.Errorf("server: OOB S3 backend: %w", backendErr)
		}
		oobHub, err = oob.OpenHubWithBackend(filepath.Join(cfg.DataDir, "oob"), oobOpts, backend)
		if err != nil {
			return nil, fmt.Errorf("server: open persistent OOB hub with s3 backend: %w", err)
		}
		oobBackendName = "s3"
	} else {
		if strings.TrimSpace(cfg.OOBS3Bucket) != "" || strings.TrimSpace(cfg.OOBS3AccessKey) != "" ||
			strings.TrimSpace(cfg.OOBS3SecretKey) != "" || strings.TrimSpace(cfg.OOBS3SessionToken) != "" ||
			strings.TrimSpace(cfg.OOBS3Prefix) != "" {
			return nil, errors.New("server: --oob-s3-endpoint is required when other --oob-s3 options are set")
		}
		oobHub, err = oob.OpenHub(filepath.Join(cfg.DataDir, "oob"), oobOpts)
		if err != nil {
			return nil, fmt.Errorf("server: open persistent OOB hub: %w", err)
		}
	}
	if cfg.OOBHandoffBytes >= 0 {
		blobTransfers.ConfigureOOB(oobHub, cfg.OOBHandoffBytes)
	}
	gw := gateway.New(st, world, tasks, serverKeys, pivotManager, blobTransfers, logger)
	gw.SetOOBHub(oobHub)
	gw.RekeyAfterBytes = cfg.TransportRekeyBytes
	gw.RekeyAfterAge = cfg.TransportRekeyAge
	gw.SetDNSOptions(gateway.DNSOptions{
		TTL: cfg.ImplantDNSTTL, QueriesPerSecond: cfg.ImplantDNSQueriesPerSec, Burst: cfg.ImplantDNSBurst,
	})
	implantListeners := newImplantListenerManager(gw, implantLn, logger)
	implantListeners.SetTCPCarrier(gw.ServeTCP, implantTCPLn)
	implantListeners.SetDNSCarrier(gw.ServeDNSUDP, gw.ServeDNSTCP, implantDNSUDP, implantDNSTCP)
	var shredPubKey ed25519.PublicKey
	if strings.TrimSpace(cfg.ShredHardwarePubKeyFile) != "" {
		shredPubKey, err = pki.LoadEd25519PublicKey(cfg.ShredHardwarePubKeyFile)
		if err != nil {
			return nil, fmt.Errorf("server: load shred hardware public key: %w", err)
		}
	}
	reconciler, err := lifecycle.New(st, tasks, lifecycle.Config{
		Interval: cfg.ReconcileInterval, OfflineGrace: cfg.SessionOfflineGrace, LostGrace: cfg.SessionLostGrace,
	}, logger)
	if err != nil {
		return nil, fmt.Errorf("server: lifecycle reconciler: %w", err)
	}
	app := &App{
		cfg: cfg, logger: logger, store: st, world: world, tasks: tasks, blobs: blobs,
		pivot: pivotManager, oobHub: oobHub, policyHolder: policyHolder, bus: bus, projection: projection, serverKeys: serverKeys,
		coldRootPubKey: coldRootPubKey, serverID: serverKeys.ServerID(), operatorToken: operatorToken,
		operatorTokenPath: tokenPath, tokens: newTokenStore(), gateway: gw,
		implantListeners: implantListeners,
		adminLn:          adminLn, adminMTLSLn: adminMTLSLn, webLn: webLn, webMTLSLn: webMTLSLn,
		implantLn: implantLn, implantTCPLn: implantTCPLn, implantDNSUDP: implantDNSUDP, implantDNSTCP: implantDNSTCP, edgeLn: edgeLn,
		edgeAdvertiseAddr: edgeAdvertiseAddr, pkiMgr: pkiMgr, envelope: env,
		envelopePath: envPath, vfsClose: vfsClose, envelopeEncrypted: envelopeEncrypted,
		shredPubKey: shredPubKey, capabilityPubKey: capabilityPubKey, tokenAuthDisabled: legacyAdminDisabled,
		done: make(chan struct{}), deadManTimeout: cfg.DeadManTimeout,
		reconcilerDone: make(chan struct{}),
	}
	app.jobManager()
	if err := app.loadPersistedBofAsyncJobs(context.Background()); err != nil {
		return nil, fmt.Errorf("server: load async bof job history: %w", err)
	}
	tasks.SetResultObserver(app.observeTaskResult)
	hub := newEdgeHub(app)
	app.edgeHub = hub
	app.edgeServer = grpc.NewServer(grpc.Creds(credentials.NewTLS(edgeTLS)))
	pb.RegisterEdgeBackhaulServiceServer(app.edgeServer, hub)
	if adminLn != nil {
		app.grpcServer = grpc.NewServer(
			grpc.UnaryInterceptor(tokenRBACUnaryInterceptor(app)),
			grpc.StreamInterceptor(tokenRBACStreamInterceptor(app)),
		)
		pb.RegisterControlServiceServer(app.grpcServer, NewControlServer(app))
	}
	var ctrlMTLS *controlMTLS
	if adminMTLSLn != nil || webMTLSLn != nil {
		ctrlMTLS = newControlMTLS(app)
		app.controlMTLS = ctrlMTLS
	}
	if adminMTLSLn != nil {
		controlTLS := &tls.Config{
			Certificates: []tls.Certificate{controlServerCert},
			ClientAuth:   tls.RequireAndVerifyClientCert,
			ClientCAs:    pkiMgr.Control.Pool(),
			MinVersion:   tls.VersionTLS12,
			VerifyConnection: func(cs tls.ConnectionState) error {
				return ctrlMTLS.VerifyPeer(cs.PeerCertificates)
			},
		}
		app.adminMTLSServer = grpc.NewServer(
			grpc.Creds(credentials.NewTLS(controlTLS)),
			grpc.UnaryInterceptor(ctrlMTLS.unaryInterceptor),
			grpc.StreamInterceptor(ctrlMTLS.streamInterceptor),
		)
		pb.RegisterControlServiceServer(app.adminMTLSServer, NewControlServer(app))
	}

	appCtx, cancel := context.WithCancel(context.Background())
	app.appCtx = appCtx
	app.cancel = cancel
	app.dispatcherDone = make(chan struct{})
	dispatcher := events.NewDispatcher(st, bus, 50*time.Millisecond, logger, projection.HandleEvent)
	go func() {
		defer close(app.dispatcherDone)
		dispatcher.Run(appCtx)
	}()
	go func() {
		defer close(app.reconcilerDone)
		reconciler.Run(appCtx)
	}()
	app.oobCleanupDone = make(chan struct{})
	go runOOBCleanup(appCtx, oobHub, oobCleanupInterval, app.oobCleanupDone)
	app.backupDone = make(chan struct{})
	go runBackupScheduler(appCtx, app, cfg.BackupInterval, app.backupDone)
	rolloutSvc := app.shapingRollouts()
	if gw != nil {
		handler := rolloutSvc.HandleProbeResult
		gw.SetShapingProbeHandler(func(ctx context.Context, sessionID string, res *pb.ShapingProbeResult) {
			if err := handler(ctx, sessionID, res); err != nil && !errors.Is(err, store.ErrClosed) {
				logger.Warn("shaping probe result handling failed", "session_id", sessionID, "rollout_id", res.GetRolloutId(), "err", err)
			}
		})
		gw.SetTelemetryHandler(app.observeBofAsyncTelemetry)
	}
	app.rolloutDone = make(chan struct{})
	go runShapingRolloutWorker(appCtx, rolloutSvc, app.rolloutDone)
	app.webhookDone = make(chan struct{})
	go runWebhookWorker(appCtx, app, app.webhookDone)
	app.bofReaperDone = make(chan struct{})
	go runBofAsyncReaper(appCtx, app, app.bofReaperDone)
	app.httpServer = &http.Server{Handler: gw, ReadHeaderTimeout: 10 * time.Second}
	webHandler := newConnectWeb(app).handler()
	if webLn != nil {
		app.webServer = &http.Server{Handler: webHandler, ReadHeaderTimeout: 10 * time.Second}
	}
	if webMTLSLn != nil {
		webTLS := &tls.Config{
			Certificates: []tls.Certificate{webMTLSServerCert},
			ClientAuth:   tls.RequireAndVerifyClientCert,
			ClientCAs:    pkiMgr.Control.Pool(),
			MinVersion:   tls.VersionTLS12,
			VerifyConnection: func(cs tls.ConnectionState) error {
				return ctrlMTLS.VerifyPeer(cs.PeerCertificates)
			},
		}
		app.webMTLSServer = &http.Server{Handler: webHandler, ReadHeaderTimeout: 10 * time.Second, TLSConfig: webTLS}
	}
	if app.webServer != nil {
		go func() {
			if err := app.webServer.Serve(webLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Error("web ui server stopped", "err", err)
			}
		}()
	}
	if app.webMTLSServer != nil {
		go func() {
			if err := app.webMTLSServer.ServeTLS(webMTLSLn, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Error("web mTLS server stopped", "err", err)
			}
		}()
	}

	if app.grpcServer != nil {
		go func() {
			if err := app.grpcServer.Serve(adminLn); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
				logger.Error("grpc server stopped", "err", err)
			}
		}()
	}
	if app.adminMTLSServer != nil {
		go func() {
			if err := app.adminMTLSServer.Serve(adminMTLSLn); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
				logger.Error("control mTLS server stopped", "err", err)
			}
		}()
	}
	go func() {
		if err := app.edgeServer.Serve(edgeLn); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			logger.Error("edge backhaul server stopped", "err", err)
		}
	}()
	go func() {
		if err := app.httpServer.Serve(implantLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("implant http server stopped", "err", err)
		}
	}()
	if app.implantTCPLn != nil {
		go func() {
			if err := gw.ServeTCP(appCtx, app.implantTCPLn); err != nil {
				logger.Error("implant tcp carrier stopped", "err", err)
			}
		}()
	}
	if app.implantDNSUDP != nil {
		go func() {
			if err := gw.ServeDNSUDP(appCtx, app.implantDNSUDP); err != nil {
				logger.Error("implant dns carrier udp stopped", "err", err)
			}
		}()
	}
	if app.implantDNSTCP != nil {
		go func() {
			if err := gw.ServeDNSTCP(appCtx, app.implantDNSTCP); err != nil {
				logger.Error("implant dns carrier tcp stopped", "err", err)
			}
		}()
	}
	if err := app.implantListeners.EnsureExisting(appCtx, st); err != nil {
		logger.Warn("restore listener port bindings failed", "err", err)
	}
	if app.deadManTimeout > 0 {
		app.lastActivity.Store(time.Now().UnixMilli())
		go app.deadManLoop()
	}

	tcpCarrier := app.ImplantTCPAddr()
	if tcpCarrier == "" {
		tcpCarrier = "disabled"
	}
	dnsCarrier := app.ImplantDNSAddr()
	if dnsCarrier == "" {
		dnsCarrier = "disabled"
	}
	logger.Info("teamserver started", "admin_addr", app.AdminAddr(), "admin_mtls_addr", app.AdminMTLSAddr(),
		"web_addr", app.WebAddr(), "web_mtls_addr", app.WebMTLSAddr(), "implant_addr", app.ImplantAddr(),
		"implant_tcp_addr", tcpCarrier, "implant_dns_addr", dnsCarrier, "edge_addr", app.EdgeAddr(), "envelope_encrypted", envelopeEncrypted,
		"oob_backend", oobBackendName, "operator_token_file", app.operatorTokenPath)
	return app, nil
}

const oobCleanupInterval = time.Minute

// runOOBCleanup periodically drops expired OOB offers and retained ciphertext
// chunks so a long-running Teamserver does not leak transient transfer data.
func runOOBCleanup(ctx context.Context, hub *oob.Hub, interval time.Duration, done chan struct{}) {
	defer close(done)
	if hub == nil || interval <= 0 {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			hub.CleanupExpired()
		}
	}
}

func serverID(pub []byte) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

func (a *App) AdminAddr() string {
	if a.adminLn == nil {
		return "disabled"
	}
	return a.adminLn.Addr().String()
}
func (a *App) AdminMTLSAddr() string {
	if a.adminMTLSLn == nil {
		return ""
	}
	return a.adminMTLSLn.Addr().String()
}
func (a *App) WebAddr() string {
	if a.webLn == nil {
		return ""
	}
	return a.webLn.Addr().String()
}
func (a *App) WebMTLSAddr() string {
	if a.webMTLSLn == nil {
		return ""
	}
	return a.webMTLSLn.Addr().String()
}
func (a *App) ImplantAddr() string { return a.implantLn.Addr().String() }
func (a *App) ImplantTCPAddr() string {
	if a.implantTCPLn == nil {
		return ""
	}
	return a.implantTCPLn.Addr().String()
}
func (a *App) ImplantDNSAddr() string {
	if a.implantDNSTCP != nil {
		return a.implantDNSTCP.Addr().String()
	}
	if a.implantDNSUDP != nil {
		return a.implantDNSUDP.LocalAddr().String()
	}
	return ""
}
func (a *App) EdgeAddr() string         { return a.edgeLn.Addr().String() }
func (a *App) EdgeBackhaulAddr() string { return a.edgeAdvertiseAddr }
func (a *App) ServerID() string         { return a.serverID }
func (a *App) ServerPublicKey() []byte {
	if a.serverKeys == nil {
		return nil
	}
	_, key, _ := a.serverKeys.Current()
	return key.Public
}
func (a *App) ServerKeyEpoch() uint32 {
	if a.serverKeys == nil {
		return 0
	}
	epoch, _, _ := a.serverKeys.Current()
	return epoch
}
func (a *App) ColdRootPublicKey() []byte {
	if len(a.coldRootPubKey) == 0 {
		return nil
	}
	return append([]byte(nil), a.coldRootPubKey...)
}
func (a *App) OperatorToken() string              { return a.operatorToken }
func (a *App) OperatorTokenPath() string          { return a.operatorTokenPath }
func (a *App) Projection() *worldmodel.Projection { return a.projection }
func (a *App) EnvelopeEncrypted() bool            { return a.envelopeEncrypted }
func (a *App) Shredding() bool                    { return a.shredding.Load() }
func (a *App) Locked() bool                       { return a.locked.Load() }
func (a *App) PKI() *pki.Manager                  { return a.pkiMgr }
func (a *App) Done() <-chan struct{}              { return a.done }

// TouchActivity resets the dead-man switch timer.
func (a *App) TouchActivity() {
	if a.deadManTimeout > 0 {
		a.lastActivity.Store(time.Now().UnixMilli())
	}
}

func (a *App) deadManLoop() {
	interval := a.deadManTimeout / 4
	if interval < 100*time.Millisecond {
		interval = 100 * time.Millisecond
	}
	if interval > 5*time.Second {
		interval = 5 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-a.done:
			return
		case <-ticker.C:
			last := a.lastActivity.Load()
			if time.Since(time.UnixMilli(last)) >= a.deadManTimeout && !a.locked.Load() {
				a.logger.Warn("dead-man switch triggered: locking keys and shutting down",
					"timeout", a.deadManTimeout.String())
				_ = a.Close()
				return
			}
		}
	}
}

// StartShred schedules crypto-shredding of key_envelope.sealed and process
// shutdown. The RPC response is allowed to flush before the envelope file is
// wiped and all keys are destroyed.
func (a *App) StartShred() error {
	if a.envelope == nil || a.envelopePath == "" {
		return errors.New("envelope encryption is not enabled")
	}
	if !a.shredding.CompareAndSwap(false, true) {
		return errors.New("envelope shredding already in progress")
	}
	go func() {
		time.Sleep(150 * time.Millisecond)
		if err := envelope.Shred(a.envelopePath); err != nil {
			a.logger.Error("envelope shred failed", "err", err)
		} else {
			a.logger.Warn("key envelope shredded; database and blobs are now cryptographically unrecoverable")
		}
		// Also wipe sealed bootstrap credentials and in-flight staging files so
		// no plaintext/key material survives an irreversible shred.
		for _, p := range []string{
			filepath.Join(a.cfg.DataDir, "operator.token.sealed"),
			filepath.Join(a.cfg.DataDir, "server_key.sealed"),
			filepath.Join(a.cfg.DataDir, "pki", "ca_control.key"),
			filepath.Join(a.cfg.DataDir, "pki", "ca_edge.key"),
		} {
			if err := envelope.Shred(p); err != nil {
				a.logger.Warn("shred sensitive file failed", "path", p, "err", err)
			}
		}
		if staging, gerr := filepath.Glob(filepath.Join(a.cfg.DataDir, "blobs-staging", "*.part")); gerr == nil {
			for _, p := range staging {
				if err := envelope.Shred(p); err != nil {
					a.logger.Warn("shred staging file failed", "path", p, "err", err)
				}
			}
		}
		_ = a.Close()
	}()
	return nil
}

// Close shuts down servers, the dispatcher, blob key, database, VFS key and
// destroys the in-memory envelope DEKs.
func (a *App) Close() error {
	var closeErr error
	a.closeOnce.Do(func() {
		a.locked.Store(true)
		if a.cancel != nil {
			a.cancel()
		}
		if a.dispatcherDone != nil {
			<-a.dispatcherDone
		}
		if a.reconcilerDone != nil {
			<-a.reconcilerDone
		}
		if a.oobCleanupDone != nil {
			<-a.oobCleanupDone
		}
		if a.backupDone != nil {
			<-a.backupDone
		}
		if a.rolloutDone != nil {
			<-a.rolloutDone
		}
		if a.webhookDone != nil {
			<-a.webhookDone
		}
		if a.bofReaperDone != nil {
			<-a.bofReaperDone
		}
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if a.implantTCPLn != nil {
			_ = a.implantTCPLn.Close()
		}
		if a.implantDNSUDP != nil {
			_ = a.implantDNSUDP.Close()
		}
		if a.implantDNSTCP != nil {
			_ = a.implantDNSTCP.Close()
		}
		if a.httpServer != nil {
			if err := a.httpServer.Shutdown(shutdownCtx); err != nil {
				closeErr = err
			}
		}
		if a.implantListeners != nil {
			if err := a.implantListeners.Shutdown(shutdownCtx); err != nil && closeErr == nil {
				closeErr = err
			}
		}
		if a.grpcServer != nil {
			a.grpcServer.Stop()
		}
		if a.adminMTLSServer != nil {
			a.adminMTLSServer.Stop()
		}
		if a.webServer != nil {
			if err := a.webServer.Shutdown(shutdownCtx); err != nil && closeErr == nil {
				closeErr = err
			}
		}
		if a.webMTLSServer != nil {
			if err := a.webMTLSServer.Shutdown(shutdownCtx); err != nil && closeErr == nil {
				closeErr = err
			}
		}
		if a.edgeServer != nil {
			a.edgeServer.Stop()
		}
		if a.ptyMgr != nil {
			a.ptyMgr.CloseAll("server_shutdown")
		}
		if a.jobs != nil {
			a.jobs.shutdown("server_shutdown")
		}
		if a.blobs != nil {
			_ = a.blobs.Close()
		}
		if a.store != nil {
			if err := a.store.Close(); err != nil && closeErr == nil {
				closeErr = err
			}
		}
		if a.vfsClose != nil {
			if err := a.vfsClose(); err != nil && closeErr == nil {
				closeErr = err
			}
		}
		if a.envelope != nil {
			a.envelope.Destroy()
		}
		if a.done != nil {
			close(a.done)
		}
	})
	return closeErr
}
