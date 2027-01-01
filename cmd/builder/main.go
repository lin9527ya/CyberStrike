// Command builder is the external M5 build & adversarial verification
// coordinator. It authenticates to Teamserver with an operator token or a
// short-lived builder mTLS certificate and only calls the minimal build RPCs.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/cyberstrike/cyberstrike/internal/harden"
	"net"
	"os"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/buildfactory"
)

const version = "0.1.0-m5"

var flags struct {
	server, token, cert, key, ca, spec, out, goBinary string
	timeout                                           time.Duration
	allowLabFault                                     bool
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
			return nil, "", errors.New("builder: invalid CA PEM")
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
	resp, err := pb.NewControlServiceClient(conn).Login(ctx, &pb.LoginRequest{Token: flags.token, ClientName: "builder"})
	if err != nil {
		_ = conn.Close()
		return nil, "", fmt.Errorf("builder login: %w", err)
	}
	return conn, resp.GetAccessToken(), nil
}

func main() {
	_ = harden.DisableCoreDumps()
	flag.StringVar(&flags.server, "server", "", "Teamserver control-plane address")
	flag.StringVar(&flags.token, "token", "", "operator bootstrap token")
	flag.StringVar(&flags.cert, "cert", "", "builder mTLS client certificate PEM")
	flag.StringVar(&flags.key, "key", "", "builder mTLS client private key PEM")
	flag.StringVar(&flags.ca, "ca", "", "control-plane CA PEM")
	flag.StringVar(&flags.spec, "spec", "", "BuildSpec YAML file")
	flag.StringVar(&flags.out, "out", "payload.bin", "output payload path")
	flag.StringVar(&flags.goBinary, "go", "go", "Go toolchain binary")
	flag.DurationVar(&flags.timeout, "timeout", 5*time.Minute, "overall build timeout")
	flag.BoolVar(&flags.allowLabFault, "allow-lab-fault", false, "lab harness only: permit mutation.lab_fault crash injection (production builds must leave this off)")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Printf("builder %s\n", version)
		return
	}
	if flags.spec == "" {
		fmt.Fprintln(os.Stderr, "error: --spec is required")
		os.Exit(2)
	}
	raw, err := os.ReadFile(flags.spec)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	spec, err := buildfactory.ParseSpecWithLabFault(raw, flags.allowLabFault)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	conn, token, err := dial()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), flags.timeout)
	defer cancel()
	if token != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)
	}
	builder := buildfactory.New(pb.NewControlServiceClient(conn))
	builder.GoBinary = flags.goBinary
	res, err := builder.Build(ctx, spec, flags.out)
	out, _ := json.MarshalIndent(res, "", "  ")
	fmt.Println(string(out))
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
