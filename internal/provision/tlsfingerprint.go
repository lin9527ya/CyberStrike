package provision

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// TLSFingerprintConfig configures controllable outer-TLS ClientHello knobs
// for carrier connections (ALPN order, TLS version bounds, TLS 1.2 cipher
// suite order, curve preferences, SNI override, session tickets and HTTP/2).
// It uses Go's standard library TLS client only; the outer TLS session is a
// disposable carrier whose real authentication boundary remains inner L2
// Noise_IK. Custom extension ordering / GREASE / uTLS-style impersonation is
// intentionally out of scope (no new third-party dependency).
//
// Keys are omitted so unknown fields are rejected by ParseTLSFingerprint,
// catching typos early.
type TLSFingerprintConfig struct {
	ALPN                  []string `json:"alpn,omitempty"`
	MinVersion            string   `json:"min_version,omitempty"`
	MaxVersion            string   `json:"max_version,omitempty"`
	CipherSuites          []string `json:"cipher_suites,omitempty"`
	Curves                []string `json:"curves,omitempty"`
	ServerName            string   `json:"server_name,omitempty"`
	DisableSessionTickets bool     `json:"disable_session_tickets,omitempty"`
	DisableHTTP2          bool     `json:"disable_http2,omitempty"`
}

// ParseTLSFingerprint parses a strict JSON fingerprint document, rejects
// unknown fields and validates every option.
func ParseTLSFingerprint(data []byte) (*TLSFingerprintConfig, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var cfg TLSFingerprintConfig
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("provision: parse tls_fingerprint: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, errors.New("provision: tls_fingerprint has trailing data")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Clone returns a deep copy.
func (c *TLSFingerprintConfig) Clone() *TLSFingerprintConfig {
	if c == nil {
		return nil
	}
	out := *c
	out.ALPN = append([]string(nil), c.ALPN...)
	out.CipherSuites = append([]string(nil), c.CipherSuites...)
	out.Curves = append([]string(nil), c.Curves...)
	return &out
}

func tlsVersionValue(version string) (uint16, error) {
	switch strings.ToLower(strings.TrimSpace(version)) {
	case "", "auto", "default":
		return 0, nil
	case "1.2", "tls1.2", "tls12", "tlsv1.2":
		return tls.VersionTLS12, nil
	case "1.3", "tls1.3", "tls13", "tlsv1.3":
		return tls.VersionTLS13, nil
	default:
		return 0, fmt.Errorf("unsupported TLS version %q (want 1.2 or 1.3)", version)
	}
}

func tlsCipherValue(name string) (uint16, error) {
	want := strings.ToUpper(strings.TrimSpace(name))
	for _, suite := range tls.CipherSuites() {
		if suite.Name != want {
			continue
		}
		hasTLS12 := false
		for _, v := range suite.SupportedVersions {
			if v == tls.VersionTLS12 {
				hasTLS12 = true
			}
		}
		if !hasTLS12 {
			return 0, fmt.Errorf("cipher suite %q is TLS 1.3 only and not configurable in Go", name)
		}
		return suite.ID, nil
	}
	return 0, fmt.Errorf("unknown or insecure TLS cipher suite %q", name)
}

func tlsCurveValue(name string) (tls.CurveID, error) {
	switch strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(name), "_", "")) {
	case "X25519":
		return tls.X25519, nil
	case "P-256", "P256":
		return tls.CurveP256, nil
	case "P-384", "P384":
		return tls.CurveP384, nil
	case "P-521", "P521":
		return tls.CurveP521, nil
	default:
		return 0, fmt.Errorf("unsupported TLS curve %q (want X25519, P-256, P-384 or P-521)", name)
	}
}

// Validate checks every fingerprint field and trims/orders nothing in place
// beyond basic whitespace normalization done by callers via Normalize.
func (c *TLSFingerprintConfig) Validate() error {
	if c == nil {
		return nil
	}
	seenALPN := map[string]bool{}
	for i, p := range c.ALPN {
		p = strings.TrimSpace(p)
		if p == "" || len(p) > 32 {
			return fmt.Errorf("tls_fingerprint.alpn[%d] must be 1..32 bytes", i)
		}
		for _, r := range p {
			if r < 0x20 || r > 0x7e {
				return fmt.Errorf("tls_fingerprint.alpn[%d] contains non-printable characters", i)
			}
		}
		if seenALPN[p] {
			return fmt.Errorf("tls_fingerprint.alpn duplicates %q", p)
		}
		seenALPN[p] = true
		c.ALPN[i] = p
	}
	minV, err := tlsVersionValue(c.MinVersion)
	if err != nil {
		return fmt.Errorf("tls_fingerprint.min_version: %w", err)
	}
	maxV, err := tlsVersionValue(c.MaxVersion)
	if err != nil {
		return fmt.Errorf("tls_fingerprint.max_version: %w", err)
	}
	if minV != 0 && maxV != 0 && minV > maxV {
		return errors.New("tls_fingerprint.min_version must not exceed max_version")
	}
	seenCipher := map[string]bool{}
	for i, name := range c.CipherSuites {
		if _, err := tlsCipherValue(name); err != nil {
			return fmt.Errorf("tls_fingerprint.cipher_suites[%d]: %w", i, err)
		}
		key := strings.ToUpper(strings.TrimSpace(name))
		if seenCipher[key] {
			return fmt.Errorf("tls_fingerprint.cipher_suites duplicates %q", name)
		}
		seenCipher[key] = true
		c.CipherSuites[i] = key
	}
	seenCurve := map[tls.CurveID]bool{}
	for i, name := range c.Curves {
		curve, err := tlsCurveValue(name)
		if err != nil {
			return fmt.Errorf("tls_fingerprint.curves[%d]: %w", i, err)
		}
		if seenCurve[curve] {
			return fmt.Errorf("tls_fingerprint.curves duplicates %q", name)
		}
		seenCurve[curve] = true
		c.Curves[i] = strings.TrimSpace(name)
	}
	c.ServerName = strings.TrimSpace(c.ServerName)
	if c.ServerName != "" {
		if len(c.ServerName) > 253 {
			return errors.New("tls_fingerprint.server_name too long")
		}
		for _, r := range c.ServerName {
			if r <= 0x20 || r > 0x7e {
				return errors.New("tls_fingerprint.server_name contains invalid characters")
			}
		}
	}
	return nil
}

// Apply returns a cloned base tls.Config with the configured fingerprint
// knobs applied. A nil fingerprint returns base.Clone() unchanged.
func (c *TLSFingerprintConfig) Apply(base *tls.Config) (*tls.Config, error) {
	if base == nil {
		base = &tls.Config{InsecureSkipVerify: true}
	}
	out := base.Clone()
	if c == nil {
		return out, nil
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if len(c.ALPN) > 0 {
		out.NextProtos = append([]string(nil), c.ALPN...)
	}
	minV, err := tlsVersionValue(c.MinVersion)
	if err != nil {
		return nil, err
	}
	maxV, err := tlsVersionValue(c.MaxVersion)
	if err != nil {
		return nil, err
	}
	if minV != 0 {
		out.MinVersion = minV
	}
	if maxV != 0 {
		out.MaxVersion = maxV
	}
	if len(c.CipherSuites) > 0 {
		suites := make([]uint16, 0, len(c.CipherSuites))
		for _, name := range c.CipherSuites {
			id, err := tlsCipherValue(name)
			if err != nil {
				return nil, err
			}
			suites = append(suites, id)
		}
		out.CipherSuites = suites
	}
	if len(c.Curves) > 0 {
		curves := make([]tls.CurveID, 0, len(c.Curves))
		for _, name := range c.Curves {
			curve, err := tlsCurveValue(name)
			if err != nil {
				return nil, err
			}
			curves = append(curves, curve)
		}
		out.CurvePreferences = curves
	}
	if c.ServerName != "" {
		out.ServerName = c.ServerName
	}
	if c.DisableSessionTickets {
		out.SessionTicketsDisabled = true
	}
	return out, nil
}

// EffectiveHTTP2 reports whether HTTP/2 should be attempted by the carrier
// HTTP transport. An explicit ALPN list without "h2" disables HTTP/2.
func (c *TLSFingerprintConfig) EffectiveHTTP2() bool {
	if c == nil {
		return true
	}
	if c.DisableHTTP2 {
		return false
	}
	if len(c.ALPN) == 0 {
		return true
	}
	for _, p := range c.ALPN {
		if p == "h2" {
			return true
		}
	}
	return false
}
