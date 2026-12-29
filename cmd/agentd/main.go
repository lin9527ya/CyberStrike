// Command agentd is the optional M6 AI orchestration runtime and native MCP
// server. It is never a dependency of the control plane or manual workflow.
// It authenticates with a short-lived AI-role mTLS certificate and reaches
// capability execution exclusively through the role-filtered MCP tool layer.
package main

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/ai"
	"github.com/cyberstrike/cyberstrike/internal/harden"
	"github.com/cyberstrike/cyberstrike/internal/mcp"
	"github.com/cyberstrike/cyberstrike/internal/pki"
	"github.com/cyberstrike/cyberstrike/internal/redact"
	"github.com/cyberstrike/cyberstrike/internal/roles"
)

const version = "0.1.0-m6"

var flags struct {
	server, cert, key, ca, dataDir string
	redactionMode                  string
	mcpStdio                       bool
	mcpListen                      string
	mcpTLSCert                     string
	mcpTLSKey                      string
	mcpAuthToken                   string
	role                           string
	agentID                        string
	dataKeyFile                    string
	goal, vrf, modelConfig         string
	maxSteps, maxTokens            int
	maxNoProgress                  int
	maxCostMicros                  int64
	waitTimeout                    time.Duration
	resume                         bool
}

type identity struct {
	cert       tls.Certificate
	leaf       *x509.Certificate
	commonName string
}

func loadIdentity() (*identity, error) {
	if flags.cert == "" || flags.key == "" || flags.ca == "" {
		return nil, errors.New("agentd requires --cert, --key and --ca (MCP-role mTLS certificate)")
	}
	cert, err := tls.LoadX509KeyPair(flags.cert, flags.key)
	if err != nil {
		return nil, fmt.Errorf("load client certificate: %w", err)
	}
	if len(cert.Certificate) == 0 {
		return nil, errors.New("agentd: client certificate chain is empty")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("agentd: parse leaf certificate: %w", err)
	}
	role, ok := pki.RoleFromCertificate(leaf)
	if !ok || role != pki.RoleMCP {
		return nil, fmt.Errorf("agentd: certificate role %q is not %q", role, pki.RoleMCP)
	}
	return &identity{cert: cert, leaf: leaf, commonName: leaf.Subject.CommonName}, nil
}

// validateMCPListen enforces that plaintext MCP HTTP/SSE listens only on
// loopback; external interfaces must be protected with TLS.
func validateMCPListen(addr, tlsCert, tlsKey string) error {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return nil
	}
	if (tlsCert == "") != (tlsKey == "") {
		return errors.New("--mcp-tls-cert and --mcp-tls-key must both be set")
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid --mcp-listen %q: %w", addr, err)
	}
	loopback := strings.EqualFold(host, "localhost")
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		loopback = true
	}
	if !loopback && tlsCert == "" {
		return fmt.Errorf("--mcp-listen %q is non-loopback; configure --mcp-tls-cert/--mcp-tls-key or bind to 127.0.0.1", addr)
	}
	return nil
}

func withMCPAuth(next http.Handler, token string) http.Handler {
	token = strings.TrimSpace(token)
	if token == "" {
		return next
	}
	want := []byte("Bearer " + token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := []byte(strings.TrimSpace(r.Header.Get("Authorization")))
		if len(got) != len(want) || subtle.ConstantTimeCompare(got, want) != 1 {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func dial(id *identity) (*grpc.ClientConn, error) {
	if flags.server == "" {
		return nil, errors.New("--server is required")
	}
	caRaw, err := os.ReadFile(flags.ca)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caRaw) {
		return nil, errors.New("agentd: invalid CA PEM")
	}
	host, _, err := net.SplitHostPort(flags.server)
	if err != nil {
		host = flags.server
	}
	return grpc.NewClient(flags.server, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		RootCAs: pool, Certificates: []tls.Certificate{id.cert}, ServerName: strings.Trim(host, "[]"),
		MinVersion: tls.VersionTLS12,
	})))
}

func loadStateKey() ([]byte, error) {
	if strings.TrimSpace(flags.dataKeyFile) == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(flags.dataKeyFile)
	if err != nil {
		return nil, fmt.Errorf("agentd: read data key: %w", err)
	}
	key := strings.TrimSpace(string(raw))
	if decoded, derr := hex.DecodeString(key); derr == nil && len(decoded) == 32 {
		return decoded, nil
	}
	if len(raw) == 32 {
		return append([]byte(nil), raw...), nil
	}
	return nil, errors.New("agentd: data key file must contain 32 raw bytes or 64 hex chars")
}

func stateKeyFromFlags() []byte {
	key, _ := loadStateKey()
	return key
}

func buildServer(client pb.ControlServiceClient, role roles.Role) (*mcp.Server, *redact.Redactor, error) {
	mode, err := redact.ParseMode(flags.redactionMode)
	if err != nil {
		return nil, nil, err
	}
	if flags.dataDir == "" {
		flags.dataDir = "./var/agentd"
	}
	if err := os.MkdirAll(flags.dataDir, 0o700); err != nil {
		return nil, nil, err
	}
	stateKey, err := loadStateKey()
	if err != nil {
		return nil, nil, err
	}
	red, err := redact.OpenWithKey(filepath.Join(flags.dataDir, "redaction-map.json"), mode, stateKey)
	if err != nil {
		return nil, nil, err
	}
	srv, err := mcp.New(mcp.Config{
		Client: client, Redactor: red, Role: role,
		ServerName: "cyberstrike-mcp", ServerVersion: version,
	})
	return srv, red, err
}

func main() {
	_ = harden.DisableCoreDumps()
	flag.StringVar(&flags.server, "server", "", "Teamserver control-plane mTLS address")
	flag.StringVar(&flags.cert, "cert", "", "MCP-role mTLS client certificate PEM")
	flag.StringVar(&flags.key, "key", "", "MCP-role mTLS client private key PEM")
	flag.StringVar(&flags.ca, "ca", "", "control-plane CA PEM")
	flag.StringVar(&flags.dataDir, "data-dir", "./var/agentd", "checkpoint/trajectory/redaction state directory")
	flag.StringVar(&flags.redactionMode, "redaction-mode", "SEMANTIC_BALANCED", "SEMANTIC_BALANCED | PARANOID_BLIND | STRICT_LOCAL")
	flag.BoolVar(&flags.mcpStdio, "mcp-stdio", false, "serve native MCP JSON-RPC over stdin/stdout")
	flag.StringVar(&flags.mcpListen, "mcp-listen", "", "serve native MCP over HTTP/SSE at this address (loopback-only unless TLS is configured)")
	flag.StringVar(&flags.mcpTLSCert, "mcp-tls-cert", "", "TLS certificate PEM for non-loopback --mcp-listen")
	flag.StringVar(&flags.mcpTLSKey, "mcp-tls-key", "", "TLS private key PEM for non-loopback --mcp-listen")
	flag.StringVar(&flags.mcpAuthToken, "mcp-auth-token", "", "optional Bearer token required for --mcp-listen HTTP/SSE requests")
	flag.StringVar(&flags.role, "role", "executor", "agent/MCP role: recon|planner|executor|evasion|offline_analyst")
	flag.StringVar(&flags.agentID, "agent-id", "", "agent identifier (default: certificate CN)")
	flag.StringVar(&flags.dataKeyFile, "data-key-file", "", "optional 32-byte/hex key file to encrypt agentd state (redaction map) at rest")
	flag.StringVar(&flags.goal, "goal", "", "agent goal for orchestration mode")
	flag.StringVar(&flags.vrf, "vrf", "", "optional VRF filter for world projections")
	flag.StringVar(&flags.modelConfig, "model-config", "", "YAML/JSON model endpoint config for orchestration mode")
	flag.IntVar(&flags.maxSteps, "max-steps", 20, "hard model-step budget (0 disables)")
	flag.IntVar(&flags.maxTokens, "max-tokens", 0, "hard token budget (0 disables)")
	flag.Int64Var(&flags.maxCostMicros, "max-cost-micros", 0, "hard cost budget in micros (0 disables)")
	flag.IntVar(&flags.maxNoProgress, "max-no-progress", 3, "consecutive no-progress/loop limit")
	flag.DurationVar(&flags.waitTimeout, "wait-timeout", 25*time.Second, "wait_for_events timeout per park slice")
	flag.BoolVar(&flags.resume, "resume", false, "resume a SUSPENDED checkpoint")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Printf("agentd %s\n", version)
		return
	}
	role, ok := roles.Parse(flags.role)
	if !ok {
		fmt.Fprintf(os.Stderr, "error: unknown role %q\n", flags.role)
		os.Exit(2)
	}
	if flags.mcpStdio && flags.mcpListen != "" {
		fmt.Fprintln(os.Stderr, "error: --mcp-stdio and --mcp-listen are mutually exclusive")
		os.Exit(2)
	}
	if err := validateMCPListen(flags.mcpListen, flags.mcpTLSCert, flags.mcpTLSKey); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
	id, err := loadIdentity()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	if flags.agentID == "" {
		flags.agentID = id.commonName
		if flags.agentID == "" {
			flags.agentID = string(role) + "-agent"
		}
	}
	conn, err := dial(id)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	defer conn.Close()
	client := pb.NewControlServiceClient(conn)
	srv, red, err := buildServer(client, role)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	switch {
	case flags.mcpStdio:
		go srv.StartEvents(ctx)
		if err := srv.ServeStdio(ctx, os.Stdin, os.Stdout); err != nil {
			logger.Error("mcp stdio exited", "err", err)
			os.Exit(1)
		}
	case flags.mcpListen != "":
		go srv.StartEvents(ctx)
		handler := withMCPAuth(srv.HTTPHandler(), flags.mcpAuthToken)
		httpSrv := &http.Server{
			Addr:              flags.mcpListen,
			Handler:           handler,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       120 * time.Second,
		}
		go func() {
			<-ctx.Done()
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = httpSrv.Shutdown(shutdownCtx)
		}()
		logger.Info("mcp http listening", "addr", flags.mcpListen, "role", role,
			"tls", flags.mcpTLSCert != "", "auth", flags.mcpAuthToken != "")
		var serveErr error
		if flags.mcpTLSCert != "" {
			serveErr = httpSrv.ListenAndServeTLS(flags.mcpTLSCert, flags.mcpTLSKey)
		} else {
			serveErr = httpSrv.ListenAndServe()
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			fmt.Fprintln(os.Stderr, "error:", serveErr)
			os.Exit(1)
		}
	default:
		if err := runOrchestrator(ctx, srv, red, role, logger); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	}
}

func runOrchestrator(ctx context.Context, srv *mcp.Server, red *redact.Redactor, role roles.Role, logger *slog.Logger) error {
	if flags.modelConfig == "" {
		return errors.New("orchestration mode requires --model-config")
	}
	raw, err := os.ReadFile(flags.modelConfig)
	if err != nil {
		return err
	}
	cfg, err := ai.ParseModelConfig(raw)
	if err != nil {
		return err
	}
	router, err := ai.NewRouter(cfg, &ai.HTTPModelClient{})
	if err != nil {
		return err
	}
	goal := flags.goal
	if strings.TrimSpace(goal) == "" {
		goal = "Explore the authorized scope with the lowest-noise available actions."
	}
	rt, err := ai.NewRuntime(ai.RuntimeConfig{
		AgentID: flags.agentID, Role: role, Goal: goal, VRF: flags.vrf, DataDir: flags.dataDir,
		StateKey: stateKeyFromFlags(),
		Tools:    mcp.RoleCaller{S: srv}, Router: router,
		Budget:          ai.Budget{MaxSteps: flags.maxSteps, MaxTokens: flags.maxTokens, MaxCostMicros: flags.maxCostMicros, MaxNoProgress: flags.maxNoProgress},
		WaitTimeout:     flags.waitTimeout,
		StrictLocal:     red.Mode() == redact.ModeStrict,
		ResumeSuspended: flags.resume,
		Logger:          logger,
	})
	if err != nil {
		return err
	}
	cp, err := rt.Run(ctx)
	if err != nil {
		if cp != nil {
			printSummary(rt, cp)
		}
		return err
	}
	printSummary(rt, cp)
	return nil
}

func printSummary(rt *ai.Runtime, cp *ai.Checkpoint) {
	entries, _ := rt.Trajectory()
	out := map[string]any{
		"agent_id": cp.AgentID, "role": cp.Role, "status": cp.Status,
		"steps": cp.Steps, "model_calls": cp.ModelCalls,
		"prompt_tokens": cp.PromptTokens, "completion_tokens": cp.CompletionTokens,
		"cost_micros": cp.CostMicros, "suspend_reason": cp.SuspendReason,
		"pending_tickets": cp.PendingTickets, "approval_cards": cp.ApprovalCards,
		"constraints": cp.Constraints, "trajectory_entries": len(entries),
	}
	raw, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(raw))
}
