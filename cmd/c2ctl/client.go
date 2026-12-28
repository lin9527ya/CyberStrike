package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"google.golang.org/grpc"
	grpccreds "google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

type credentials struct {
	Server      string    `json:"server"`
	AccessToken string    `json:"access_token,omitempty"`
	ExpiresAt   time.Time `json:"expires_at,omitempty"`
	Operator    string    `json:"operator"`
	MTLS        bool      `json:"mtls,omitempty"`
	CertFile    string    `json:"cert_file,omitempty"`
	KeyFile     string    `json:"key_file,omitempty"`
	CAFile      string    `json:"ca_file,omitempty"`
}

func credentialsPath() (string, error) {
	if p := os.Getenv("CYBERSTRIKE_CREDENTIALS"); p != "" {
		return p, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("credentials dir: %w", err)
	}
	return filepath.Join(dir, "cyberstrike", "credentials.json"), nil
}

func loadCredentials() (credentials, error) {
	path, err := credentialsPath()
	if err != nil {
		return credentials{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return credentials{}, fmt.Errorf("read credentials (run `c2ctl login` first): %w", err)
	}
	var c credentials
	if err := json.Unmarshal(data, &c); err != nil {
		return credentials{}, fmt.Errorf("parse credentials: %w", err)
	}
	if c.Server == "" {
		return credentials{}, errors.New("credentials are incomplete; run `c2ctl login`")
	}
	if c.MTLS {
		if c.CertFile == "" || c.KeyFile == "" || c.CAFile == "" {
			return credentials{}, errors.New("mTLS credentials are incomplete; run `c2ctl login --cert ...`")
		}
		return c, nil
	}
	if c.AccessToken == "" {
		return credentials{}, errors.New("credentials are incomplete; run `c2ctl login`")
	}
	if !c.ExpiresAt.IsZero() && time.Now().After(c.ExpiresAt) {
		return credentials{}, errors.New("access token expired; run `c2ctl login` again")
	}
	return c, nil
}

func saveCredentials(c credentials) error {
	path, err := credentialsPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

// maxArtifactGRPCBytes allows `artifact get` to fetch blobs up to the M8-3
// transfer ceiling (64 MiB) in one response instead of the 4 MiB gRPC default.
const maxArtifactGRPCBytes = 64 << 20

func dialInsecure(server string) (*grpc.ClientConn, error) {
	if server == "" {
		return nil, errors.New("server address is required")
	}
	return grpc.NewClient(server,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(
			grpc.MaxCallRecvMsgSize(maxArtifactGRPCBytes),
			grpc.MaxCallSendMsgSize(maxArtifactGRPCBytes),
		))
}

func dialMTLS(server, certFile, keyFile, caFile string) (*grpc.ClientConn, error) {
	if server == "" {
		return nil, errors.New("server address is required")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load mTLS client certificate: %w", err)
	}
	caRaw, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read mTLS CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caRaw) {
		return nil, errors.New("mTLS CA file contains no certificates")
	}
	host, _, err := net.SplitHostPort(server)
	if err != nil {
		host = server
	}
	host = strings.Trim(host, "[]")
	tlsCfg := &tls.Config{
		RootCAs:      pool,
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		ServerName:   host,
	}
	return grpc.NewClient(server,
		grpc.WithTransportCredentials(grpccreds.NewTLS(tlsCfg)),
		grpc.WithDefaultCallOptions(
			grpc.MaxCallRecvMsgSize(maxArtifactGRPCBytes),
			grpc.MaxCallSendMsgSize(maxArtifactGRPCBytes),
		))
}

func (c credentials) dial() (*grpc.ClientConn, error) {
	if c.MTLS {
		return dialMTLS(c.Server, c.CertFile, c.KeyFile, c.CAFile)
	}
	return dialInsecure(c.Server)
}

func authenticatedContext(ctx context.Context, c credentials) context.Context {
	if c.AccessToken == "" {
		return ctx
	}
	return metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+c.AccessToken)
}

func connect() (pb.ControlServiceClient, *grpc.ClientConn, credentials, error) {
	creds, err := loadCredentials()
	if err != nil {
		return nil, nil, credentials{}, err
	}
	conn, err := creds.dial()
	if err != nil {
		return nil, nil, credentials{}, err
	}
	return pb.NewControlServiceClient(conn), conn, creds, nil
}
