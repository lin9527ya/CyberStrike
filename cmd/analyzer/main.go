// Command analyzer is the external M5 offline analysis coordinator. It polls
// artifact.created events, runs analyzer-worker in a network-isolated sandbox
// with resource limits, and submits the strictly validated Graph Diff under
// the (sha256, parser_version) idempotency key.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"github.com/cyberstrike/cyberstrike/internal/harden"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/analyzer"
)

const version = "0.1.0-m5"

var flags struct {
	server, token, cert, key, ca, dataDir, worker, parserVersion string
	poll, timeout                                                time.Duration
	once                                                         bool
}

func dial() (*grpc.ClientConn, string, error) {
	if flags.server == "" {
		return nil, "", errors.New("--server is required")
	}
	if flags.cert != "" || flags.key != "" || flags.ca != "" {
		if flags.cert == "" || flags.key == "" || flags.ca == "" {
			return nil, "", errors.New("--cert, --key and --ca must all be provided")
		}
		cert, err := tls.LoadX509KeyPair(flags.cert, flags.key)
		if err != nil {
			return nil, "", err
		}
		caRaw, err := os.ReadFile(flags.ca)
		if err != nil {
			return nil, "", err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caRaw) {
			return nil, "", errors.New("analyzer: invalid CA PEM")
		}
		host, _, err := net.SplitHostPort(flags.server)
		if err != nil {
			host = flags.server
		}
		conn, err := grpc.NewClient(flags.server, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			RootCAs: pool, Certificates: []tls.Certificate{cert}, ServerName: strings.Trim(host, "[]"),
			MinVersion: tls.VersionTLS12,
		})))
		return conn, "", err
	}
	conn, err := grpc.NewClient(flags.server, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, "", err
	}
	if flags.token == "" {
		return nil, "", errors.New("--token or --cert/--key/--ca required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	resp, err := pb.NewControlServiceClient(conn).Login(ctx, &pb.LoginRequest{Token: flags.token, ClientName: "analyzer"})
	if err != nil {
		_ = conn.Close()
		return nil, "", fmt.Errorf("analyzer login: %w", err)
	}
	return conn, resp.GetAccessToken(), nil
}

func main() {
	_ = harden.DisableCoreDumps()
	flag.StringVar(&flags.server, "server", "", "Teamserver control-plane address")
	flag.StringVar(&flags.token, "token", "", "operator bootstrap token")
	flag.StringVar(&flags.cert, "cert", "", "analyzer mTLS client certificate PEM")
	flag.StringVar(&flags.key, "key", "", "analyzer mTLS client private key PEM")
	flag.StringVar(&flags.ca, "ca", "", "control-plane CA PEM")
	flag.StringVar(&flags.dataDir, "data-dir", "./analyzer-data", "state and scratch directory")
	flag.StringVar(&flags.worker, "worker", "analyzer-worker", "analyzer-worker binary path")
	flag.StringVar(&flags.parserVersion, "parser-version", "m5.0", "parser version for idempotency")
	flag.DurationVar(&flags.poll, "poll", analyzer.DefaultPollInterval, "event poll interval")
	flag.DurationVar(&flags.timeout, "timeout", 20*time.Second, "per-artifact worker timeout")
	flag.BoolVar(&flags.once, "once", false, "drain pending events and exit")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Printf("analyzer %s\n", version)
		return
	}
	conn, token, err := dial()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	defer conn.Close()
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	coord := &analyzer.Coordinator{
		Client:        pb.NewControlServiceClient(conn),
		DataDir:       flags.dataDir,
		WorkerPath:    flags.worker,
		ParserVersion: flags.parserVersion,
		PollInterval:  flags.poll,
		WorkerTimeout: flags.timeout,
		Logger:        logger,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if token != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)
	}
	if err := coord.Run(ctx, flags.once); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
