// Package edge implements the stateless edge gateway: L1 gate admission,
// traffic shaping, transparent decoy fallback and an outbound mTLS backhaul
// that only forwards raw L2 ciphertext.
package edge

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Config describes one edge node process. Secrets (private key and edge gate
// keys delivered over the backhaul) stay in memory; the config file is kept
// 0600 and contains the short-lived mTLS client identity issued by the
// ControlService.
type Config struct {
	EdgeID               string              `json:"edge_id"`
	BackhaulAddr         string              `json:"backhaul_addr"`
	CACertPEM            string              `json:"ca_pem"`
	CertificatePEM       string              `json:"certificate_pem"`
	PrivateKeyPEM        string              `json:"private_key_pem"`
	ListenAddr           string              `json:"listen_addr"`
	DecoyURL             string              `json:"decoy_url,omitempty"`
	AllowedJA3           []string            `json:"allowed_ja3,omitempty"`
	BlockedJA3           []string            `json:"blocked_ja3,omitempty"`
	BlockedCIDRs         []string            `json:"blocked_cidrs,omitempty"`
	ASNBlocklist         map[string][]string `json:"asn_blocklist,omitempty"`
	TelemetryIntervalSec uint32              `json:"telemetry_interval_sec,omitempty"`
	PublicTLSCertPEM     string              `json:"public_tls_cert_pem,omitempty"`
	PublicTLSKeyPEM      string              `json:"public_tls_key_pem,omitempty"`
}

// Normalize validates a config and fills defaults.
func (c *Config) Normalize() error {
	c.EdgeID = strings.TrimSpace(c.EdgeID)
	c.BackhaulAddr = strings.TrimSpace(c.BackhaulAddr)
	if c.EdgeID == "" || c.BackhaulAddr == "" {
		return errors.New("edge: edge_id and backhaul_addr are required")
	}
	if strings.TrimSpace(c.CACertPEM) == "" || strings.TrimSpace(c.CertificatePEM) == "" ||
		strings.TrimSpace(c.PrivateKeyPEM) == "" {
		return errors.New("edge: mTLS ca_pem, certificate_pem and private_key_pem required")
	}
	if strings.TrimSpace(c.ListenAddr) == "" {
		c.ListenAddr = "127.0.0.1:9443"
	}
	if c.TelemetryIntervalSec == 0 {
		c.TelemetryIntervalSec = 2
	}
	return nil
}

// TelemetryInterval returns the interval as a duration.
func (c Config) TelemetryInterval() time.Duration {
	if c.TelemetryIntervalSec <= 0 {
		return 2 * time.Second
	}
	return time.Duration(c.TelemetryIntervalSec) * time.Second
}

// LoadConfig reads and normalizes an edge config file.
func LoadConfig(path string) (Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return Config{}, fmt.Errorf("edge: parse config: %w", err)
	}
	if err := cfg.Normalize(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// SaveConfig writes a config file with mode 0600.
func SaveConfig(path string, cfg Config) error {
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	if dir := filepath.Dir(path); dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	return os.WriteFile(path, raw, 0o600)
}
