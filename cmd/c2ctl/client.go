package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

type credentials struct {
	Server      string    `json:"server"`
	AccessToken string    `json:"access_token"`
	ExpiresAt   time.Time `json:"expires_at"`
	Operator    string    `json:"operator"`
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
	if c.Server == "" || c.AccessToken == "" {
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

func dial(server string) (*grpc.ClientConn, error) {
	if server == "" {
		return nil, errors.New("server address is required")
	}
	return grpc.NewClient(server, grpc.WithTransportCredentials(insecure.NewCredentials()))
}

func authenticatedContext(ctx context.Context, c credentials) context.Context {
	return metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+c.AccessToken)
}

func connect() (pb.ControlServiceClient, *grpc.ClientConn, credentials, error) {
	creds, err := loadCredentials()
	if err != nil {
		return nil, nil, credentials{}, err
	}
	conn, err := dial(creds.Server)
	if err != nil {
		return nil, nil, credentials{}, err
	}
	return pb.NewControlServiceClient(conn), conn, creds, nil
}
