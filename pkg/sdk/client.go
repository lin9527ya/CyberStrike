// Package sdk is the typed Go client for the CyberStrike ControlService.
//
// It supports the same two control-plane authentication modes as c2ctl:
//   - token mode: insecure transport to the admin gRPC listener with a bearer
//     access token obtained through Login (legacy bootstrap listener);
//   - mTLS mode: TLS to the admin mTLS listener with a short-lived role
//     certificate and the control-plane CA.
//
// All high-level methods operate on generated protobuf types, while
// Client.Control exposes the raw generated ControlServiceClient for RPCs that
// are not wrapped here. The SDK is independent of the Web workbench and of AI
// components: it works with a plain manual Teamserver.
package sdk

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

const maxMessageBytes = 64 << 20

// Credentials is the on-disk connection profile written by `c2ctl login` and
// accepted by NewClient / LoadCredentials.
type Credentials struct {
	Server      string    `json:"server"`
	AccessToken string    `json:"access_token,omitempty"`
	ExpiresAt   time.Time `json:"expires_at,omitempty"`
	Operator    string    `json:"operator"`
	MTLS        bool      `json:"mtls,omitempty"`
	CertFile    string    `json:"cert_file,omitempty"`
	KeyFile     string    `json:"key_file,omitempty"`
	CAFile      string    `json:"ca_file,omitempty"`
}

// DefaultCredentialsPath matches c2ctl: $CYBERSTRIKE_CREDENTIALS, otherwise
// <user config dir>/cyberstrike/credentials.json.
func DefaultCredentialsPath() (string, error) {
	if p := strings.TrimSpace(os.Getenv("CYBERSTRIKE_CREDENTIALS")); p != "" {
		return p, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("credentials dir: %w", err)
	}
	return filepath.Join(dir, "cyberstrike", "credentials.json"), nil
}

// LoadCredentials reads and validates a credentials profile. An empty path
// selects DefaultCredentialsPath.
func LoadCredentials(path string) (Credentials, error) {
	if strings.TrimSpace(path) == "" {
		var err error
		path, err = DefaultCredentialsPath()
		if err != nil {
			return Credentials{}, err
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return Credentials{}, fmt.Errorf("read credentials (run `c2ctl login` first): %w", err)
	}
	var c Credentials
	if err := json.Unmarshal(raw, &c); err != nil {
		return Credentials{}, fmt.Errorf("parse credentials: %w", err)
	}
	if err := c.Validate(); err != nil {
		return Credentials{}, err
	}
	return c, nil
}

// SaveCredentials writes a profile with 0600 permissions (directory 0700).
func SaveCredentials(path string, c Credentials) error {
	if strings.TrimSpace(path) == "" {
		var err error
		path, err = DefaultCredentialsPath()
		if err != nil {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o600)
}

// Validate checks that the profile has enough material to dial.
func (c Credentials) Validate() error {
	if strings.TrimSpace(c.Server) == "" {
		return errors.New("credentials are incomplete: server is required")
	}
	mTLSFields := strings.TrimSpace(c.CertFile) != "" || strings.TrimSpace(c.KeyFile) != "" || strings.TrimSpace(c.CAFile) != ""
	if c.MTLS || mTLSFields {
		if strings.TrimSpace(c.CertFile) == "" || strings.TrimSpace(c.KeyFile) == "" || strings.TrimSpace(c.CAFile) == "" {
			return errors.New("mTLS credentials are incomplete: cert_file, key_file and ca_file are required")
		}
		return nil
	}
	if strings.TrimSpace(c.AccessToken) == "" {
		return errors.New("credentials are incomplete: access_token or mTLS certificate files required")
	}
	if !c.ExpiresAt.IsZero() && time.Now().After(c.ExpiresAt) {
		return errors.New("access token expired; log in again")
	}
	return nil
}

// Options configures NewClient. When Server (and token/cert fields) are left
// empty and CredentialsPath is set, the profile is loaded from disk. An empty
// CredentialsPath with all connection fields empty also falls back to
// DefaultCredentialsPath.
type Options struct {
	Server          string
	AccessToken     string
	Operator        string
	CertFile        string
	KeyFile         string
	CAFile          string
	CredentialsPath string
	// MaxMessageBytes overrides the default 64 MiB gRPC send/receive limit.
	MaxMessageBytes int
	// DialOptions are appended after the transport credentials (useful for
	// custom interceptors, tracing or in-process bufconn tests). Do not pass
	// credentials here: transport auth is controlled by the fields above.
	DialOptions []grpc.DialOption
}

// Client is a typed ControlService client.
type Client struct {
	conn     *grpc.ClientConn
	raw      pb.ControlServiceClient
	creds    Credentials
	operator string
	server   string
}

// NewClient dials the Teamserver described by opts.
func NewClient(ctx context.Context, opts Options) (*Client, error) {
	creds := Credentials{
		Server: opts.Server, AccessToken: opts.AccessToken, Operator: opts.Operator,
		CertFile: opts.CertFile, KeyFile: opts.KeyFile, CAFile: opts.CAFile,
		MTLS: strings.TrimSpace(opts.CertFile) != "" || strings.TrimSpace(opts.KeyFile) != "" || strings.TrimSpace(opts.CAFile) != "",
	}
	allEmpty := strings.TrimSpace(opts.Server) == "" && strings.TrimSpace(opts.AccessToken) == "" &&
		strings.TrimSpace(opts.CertFile) == "" && strings.TrimSpace(opts.KeyFile) == "" && strings.TrimSpace(opts.CAFile) == ""
	if strings.TrimSpace(opts.CredentialsPath) != "" || allEmpty {
		loaded, err := LoadCredentials(opts.CredentialsPath)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(opts.Server) != "" {
			loaded.Server = opts.Server
		}
		if strings.TrimSpace(opts.AccessToken) != "" {
			loaded.AccessToken = opts.AccessToken
			loaded.MTLS = false
		}
		if strings.TrimSpace(opts.CertFile) != "" || strings.TrimSpace(opts.KeyFile) != "" || strings.TrimSpace(opts.CAFile) != "" {
			loaded.CertFile, loaded.KeyFile, loaded.CAFile = opts.CertFile, opts.KeyFile, opts.CAFile
			loaded.MTLS = true
		}
		if strings.TrimSpace(opts.Operator) != "" {
			loaded.Operator = opts.Operator
		}
		creds = loaded
	}
	if err := creds.Validate(); err != nil {
		return nil, err
	}
	maxBytes := opts.MaxMessageBytes
	if maxBytes <= 0 {
		maxBytes = maxMessageBytes
	}
	dialOpts := []grpc.DialOption{grpc.WithDefaultCallOptions(
		grpc.MaxCallRecvMsgSize(maxBytes), grpc.MaxCallSendMsgSize(maxBytes),
	)}
	if creds.MTLS || strings.TrimSpace(creds.CertFile) != "" || strings.TrimSpace(creds.CAFile) != "" {
		tlsCreds, err := mtlsTransport(creds)
		if err != nil {
			return nil, err
		}
		dialOpts = append(dialOpts, grpc.WithTransportCredentials(tlsCreds))
	} else {
		dialOpts = append(dialOpts, grpc.WithTransportCredentials(insecure.NewCredentials()))
	}
	dialOpts = append(dialOpts, opts.DialOptions...)
	conn, err := grpc.NewClient(creds.Server, dialOpts...)
	if err != nil {
		return nil, fmt.Errorf("sdk: dial %s: %w", creds.Server, err)
	}
	operator := strings.TrimSpace(creds.Operator)
	if operator == "" {
		operator = "sdk"
	}
	return &Client{conn: conn, raw: pb.NewControlServiceClient(conn), creds: creds, operator: operator, server: creds.Server}, nil
}

// NewClientFromCredentials is shorthand for dialing an already loaded profile.
func NewClientFromCredentials(ctx context.Context, creds Credentials, opts ...func(*Options)) (*Client, error) {
	o := Options{
		Server: creds.Server, AccessToken: creds.AccessToken, Operator: creds.Operator,
		CertFile: creds.CertFile, KeyFile: creds.KeyFile, CAFile: creds.CAFile,
	}
	for _, fn := range opts {
		if fn != nil {
			fn(&o)
		}
	}
	return NewClient(ctx, o)
}

func mtlsTransport(c Credentials) (grpccreds.TransportCredentials, error) {
	cert, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("load mTLS client certificate: %w", err)
	}
	caRaw, err := os.ReadFile(c.CAFile)
	if err != nil {
		return nil, fmt.Errorf("read mTLS CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caRaw) {
		return nil, errors.New("mTLS CA file contains no certificates")
	}
	host, _, err := net.SplitHostPort(c.Server)
	if err != nil {
		host = c.Server
	}
	host = strings.Trim(host, "[]")
	tlsCfg := &tls.Config{
		RootCAs: pool, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, ServerName: host,
	}
	return grpccreds.NewTLS(tlsCfg), nil
}

// WithAuth returns ctx with the bearer token attached when token auth is used.
func (c *Client) WithAuth(ctx context.Context) context.Context {
	if c == nil || c.creds.AccessToken == "" {
		return ctx
	}
	return metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+c.creds.AccessToken)
}

// Control exposes the raw generated gRPC client for unwrapped RPCs.
func (c *Client) Control() pb.ControlServiceClient { return c.raw }
func (c *Client) Conn() *grpc.ClientConn           { return c.conn }
func (c *Client) Server() string                   { return c.server }
func (c *Client) Operator() string                 { return c.operator }
func (c *Client) Credentials() Credentials         { return c.creds }
func (c *Client) Close() error {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

// Login exchanges an operator bootstrap/account token for a short-lived access
// token. It does not save the credentials unless SaveCredentials is called.
func (c *Client) Login(ctx context.Context, operatorToken, clientName string) (*Credentials, error) {
	if strings.TrimSpace(operatorToken) == "" {
		return nil, errors.New("sdk: operator token required")
	}
	resp, err := c.raw.Login(c.WithAuth(ctx), &pb.LoginRequest{Token: operatorToken, ClientName: clientName})
	if err != nil {
		return nil, err
	}
	out := c.creds
	out.AccessToken = resp.GetAccessToken()
	if ts := resp.GetExpiresAt(); ts != nil {
		out.ExpiresAt = ts.AsTime()
	}
	out.MTLS = false
	c.creds.AccessToken, c.creds.ExpiresAt, c.creds.MTLS = out.AccessToken, out.ExpiresAt, false
	if strings.TrimSpace(clientName) != "" && strings.TrimSpace(out.Operator) == "" {
		out.Operator = clientName
		c.operator = clientName
	}
	return &out, nil
}

// LoginAndSave exchanges an operator token against server (plaintext admin
// listener) and writes the resulting profile to path (empty = default path).
func LoginAndSave(ctx context.Context, server, operatorToken, clientName, path string) (*Credentials, error) {
	client, err := NewClient(ctx, Options{Server: server, AccessToken: "bootstrap-unused", Operator: clientName})
	if err != nil {
		return nil, err
	}
	defer client.Close()
	// Login itself is unauthenticated; avoid sending the placeholder token.
	client.creds.AccessToken = ""
	creds, err := client.Login(ctx, operatorToken, clientName)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(creds.Operator) == "" {
		creds.Operator = clientName
	}
	if err := SaveCredentials(path, *creds); err != nil {
		return nil, err
	}
	return creds, nil
}
