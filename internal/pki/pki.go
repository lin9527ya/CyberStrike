// Package pki implements the segregated trust domains described in M3:
// a control-plane CA for short-lived role certificates and backhaul server
// certs, and a separate edge CA for short-lived edge client certificates.
// Cold-root Ed25519 signing keys are provided as a separate offline primitive
// and are never loaded by the teamserver.
package pki

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	DomainControl = "control"
	DomainEdge    = "edge"

	RoleEdge          = "edge"
	RoleOperator      = "operator"
	RoleAI            = "ai"
	RoleMCP           = "mcp"
	RoleBuilder       = "builder"
	RoleAnalyzer      = "analyzer"
	RoleBackhaul      = "backhaul"
	RoleControlServer = "control-server"
)

// roleOID is a private enterprise OID used only for the CyberStrike role
// extension in lab deployments.
var roleOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1, 1}

// FileCipher optionally encrypts CA private key files at rest.
type FileCipher interface {
	Seal([]byte) ([]byte, error)
	Open([]byte) ([]byte, error)
}

// CertificateBundle is a PEM-encoded leaf identity.
type CertificateBundle struct {
	SerialHex  string
	NotAfter   time.Time
	CertPEM    []byte
	KeyPEM     []byte
	CAPEM      []byte
	Domain     string
	Role       string
	CommonName string
}

// TLSCertificate parses the bundle into a tls.Certificate.
func (b CertificateBundle) TLSCertificate() (tls.Certificate, error) {
	return tls.X509KeyPair(b.CertPEM, b.KeyPEM)
}

// CA is one segregated certificate authority.
type CA struct {
	Domain  string
	Cert    *x509.Certificate
	CertPEM []byte
	certDER []byte
	key     *ecdsa.PrivateKey
}

// Pool returns a certificate pool containing only this CA.
func (c *CA) Pool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(c.Cert)
	return pool
}

// Manager owns the control-plane and edge CAs of one Teamserver.
type Manager struct {
	dir     string
	cipher  FileCipher
	Control *CA
	Edge    *CA
}

// LoadOrCreateManager loads or creates both CA domains in dir.
func LoadOrCreateManager(dir string, cipher FileCipher) (*Manager, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	control, err := loadOrCreateCA(dir, DomainControl, cipher)
	if err != nil {
		return nil, err
	}
	edge, err := loadOrCreateCA(dir, DomainEdge, cipher)
	if err != nil {
		return nil, err
	}
	return &Manager{dir: dir, cipher: cipher, Control: control, Edge: edge}, nil
}

func loadOrCreateCA(dir, domain string, cipher FileCipher) (*CA, error) {
	certPath := filepath.Join(dir, "ca_"+domain+".crt")
	keyPath := filepath.Join(dir, "ca_"+domain+".key")
	certRaw, certErr := os.ReadFile(certPath)
	keyRaw, keyErr := os.ReadFile(keyPath)
	if certErr == nil && keyErr == nil {
		return parseCA(domain, certRaw, keyRaw, cipher)
	}
	if certErr != nil && !os.IsNotExist(certErr) {
		return nil, certErr
	}
	if keyErr != nil && !os.IsNotExist(keyErr) {
		return nil, keyErr
	}
	if certErr == nil || keyErr == nil {
		return nil, fmt.Errorf("pki: incomplete CA files for domain %s", domain)
	}
	ca, err := generateCA(domain)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(certPath, ca.CertPEM, 0o644); err != nil {
		return nil, err
	}
	keyBytes, err := encodeECPrivateKey(ca.key)
	if err != nil {
		return nil, err
	}
	if cipher != nil {
		sealed, err := cipher.Seal(keyBytes)
		if err != nil {
			clear(keyBytes)
			return nil, err
		}
		clear(keyBytes)
		if err := os.WriteFile(keyPath, sealed, 0o600); err != nil {
			return nil, err
		}
	} else {
		defer clear(keyBytes)
		if err := os.WriteFile(keyPath, keyBytes, 0o600); err != nil {
			return nil, err
		}
	}
	return ca, nil
}

func parseCA(domain string, certRaw, keyRaw []byte, cipher FileCipher) (*CA, error) {
	keyPEM := keyRaw
	if cipher != nil {
		var err error
		keyPEM, err = cipher.Open(keyRaw)
		if err != nil {
			return nil, fmt.Errorf("pki: decrypt CA key %s: %w", domain, err)
		}
		defer clear(keyPEM)
	}
	block, _ := pem.Decode(certRaw)
	if block == nil {
		return nil, fmt.Errorf("pki: decode CA cert %s", domain)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, fmt.Errorf("pki: decode CA key %s", domain)
	}
	key, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, err
	}
	return &CA{Domain: domain, Cert: cert, CertPEM: append([]byte(nil), certRaw...), certDER: cert.Raw, key: key}, nil
}

func generateCA(domain string) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	suffix := make([]byte, 6)
	if _, err := rand.Read(suffix); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: fmt.Sprintf("internal-ca-%s-%s", domain, hex.EncodeToString(suffix))},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(5, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
		MaxPathLenZero:        false,
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return &CA{Domain: domain, Cert: cert, CertPEM: certPEM, certDER: der, key: key}, nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 127)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	if n.Sign() <= 0 {
		n.SetInt64(1)
	}
	return n, nil
}

func encodeECPrivateKey(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
}

func encodePKCS8(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

type issueOptions struct {
	domain     string
	role       string
	commonName string
	hosts      []string
	uris       []string
	eku        []x509.ExtKeyUsage
	ttl        time.Duration
}

func (m *Manager) issue(opts issueOptions) (CertificateBundle, error) {
	var ca *CA
	switch opts.domain {
	case DomainControl:
		ca = m.Control
	case DomainEdge:
		ca = m.Edge
	default:
		return CertificateBundle{}, fmt.Errorf("pki: unsupported domain %q", opts.domain)
	}
	if ca == nil {
		return CertificateBundle{}, errors.New("pki: CA not initialized")
	}
	if opts.ttl <= 0 {
		return CertificateBundle{}, errors.New("pki: ttl must be positive")
	}
	if opts.commonName == "" {
		return CertificateBundle{}, errors.New("pki: common name required")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return CertificateBundle{}, err
	}
	serial, err := randomSerial()
	if err != nil {
		return CertificateBundle{}, err
	}
	now := time.Now().UTC()
	// Small random offset avoids a uniform all-certs-issued-on-the-hour
	// pattern called out in the PKI design.
	skew := time.Duration(int64(now.UnixNano()%int64(time.Minute/time.Nanosecond))) / 4
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: opts.commonName},
		NotBefore:             now.Add(-5 * time.Minute).Add(-skew),
		NotAfter:              now.Add(opts.ttl),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           opts.eku,
		BasicConstraintsValid: true,
		IsCA:                  false,
		DNSNames:              append([]string(nil), opts.hosts...),
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
	}
	for _, raw := range opts.hosts {
		if ip := net.ParseIP(raw); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		}
	}
	for _, raw := range opts.uris {
		u, err := url.Parse(raw)
		if err != nil {
			return CertificateBundle{}, fmt.Errorf("pki: bad URI SAN %q: %w", raw, err)
		}
		tmpl.URIs = append(tmpl.URIs, u)
	}
	if opts.role != "" {
		roleVal, err := asn1.Marshal(opts.role)
		if err != nil {
			return CertificateBundle{}, err
		}
		tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, pkix.Extension{
			Id: roleOID, Critical: false, Value: roleVal,
		})
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &key.PublicKey, ca.key)
	if err != nil {
		return CertificateBundle{}, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return CertificateBundle{}, err
	}
	keyPEM, err := encodePKCS8(key)
	if err != nil {
		return CertificateBundle{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return CertificateBundle{
		SerialHex:  SerialHex(cert.SerialNumber),
		NotAfter:   cert.NotAfter,
		CertPEM:    certPEM,
		KeyPEM:     keyPEM,
		CAPEM:      append([]byte(nil), ca.CertPEM...),
		Domain:     opts.domain,
		Role:       opts.role,
		CommonName: opts.commonName,
	}, nil
}

// SerialHex canonicalizes a certificate serial for the revocation table.
func SerialHex(serial *big.Int) string {
	if serial == nil {
		return ""
	}
	return strings.ToLower(serial.Text(16))
}

// IssueEdge issues a short-lived edge client certificate bound to edgeID.
func (m *Manager) IssueEdge(edgeID, host string, ttl time.Duration) (CertificateBundle, error) {
	if strings.TrimSpace(edgeID) == "" {
		return CertificateBundle{}, errors.New("pki: edge id required")
	}
	if ttl <= 0 || ttl > 7*24*time.Hour {
		return CertificateBundle{}, errors.New("pki: edge certificate ttl must be in (0, 7d]")
	}
	var hosts []string
	if strings.TrimSpace(host) != "" {
		hosts = []string{strings.TrimSpace(host)}
	}
	return m.issue(issueOptions{
		domain: DomainEdge, role: RoleEdge, commonName: edgeID,
		hosts: hosts, uris: []string{"spiffe://cyberstrike/edge/" + url.PathEscape(edgeID)},
		eku: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, ttl: ttl,
	})
}

// IssueRoleCertificate issues a short-lived control-plane client certificate
// for one of the bounded roles.
func (m *Manager) IssueRoleCertificate(role, commonName string, ttl time.Duration) (CertificateBundle, error) {
	maxTTL := 24 * time.Hour
	switch role {
	case RoleOperator:
		maxTTL = 7 * 24 * time.Hour
	case RoleAI, RoleMCP, RoleBuilder, RoleAnalyzer:
	default:
		return CertificateBundle{}, fmt.Errorf("pki: unsupported role %q", role)
	}
	if ttl <= 0 || ttl > maxTTL {
		return CertificateBundle{}, fmt.Errorf("pki: %s certificate ttl must be in (0, %s]", role, maxTTL)
	}
	if strings.TrimSpace(commonName) == "" {
		commonName = role
	}
	return m.issue(issueOptions{
		domain: DomainControl, role: role, commonName: commonName,
		uris: []string{"spiffe://cyberstrike/role/" + url.PathEscape(role)},
		eku:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, ttl: ttl,
	})
}

// IssueControlServer issues the Teamserver side certificate for the
// control-plane mTLS listener (signed by the control-plane CA).
func (m *Manager) IssueControlServer(hosts []string, ttl time.Duration) (CertificateBundle, error) {
	if len(hosts) == 0 {
		hosts = []string{"127.0.0.1", "localhost"}
	}
	if ttl <= 0 || ttl > 7*24*time.Hour {
		return CertificateBundle{}, errors.New("pki: control server certificate ttl must be in (0, 7d]")
	}
	return m.issue(issueOptions{
		domain: DomainControl, role: RoleControlServer, commonName: "control-plane",
		hosts: hosts, eku: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, ttl: ttl,
	})
}

// IssueBackhaulServer issues the Teamserver side certificate for the edge
// backhaul listener (signed by the control-plane CA).
func (m *Manager) IssueBackhaulServer(hosts []string, ttl time.Duration) (CertificateBundle, error) {
	if len(hosts) == 0 {
		hosts = []string{"127.0.0.1", "localhost"}
	}
	if ttl <= 0 || ttl > 7*24*time.Hour {
		return CertificateBundle{}, errors.New("pki: backhaul server certificate ttl must be in (0, 7d]")
	}
	return m.issue(issueOptions{
		domain: DomainControl, role: RoleBackhaul, commonName: "edge-backhaul",
		hosts: hosts, eku: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, ttl: ttl,
	})
}

// RoleFromCertificate extracts the CyberStrike role extension.
func RoleFromCertificate(cert *x509.Certificate) (string, bool) {
	if cert == nil {
		return "", false
	}
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(roleOID) {
			continue
		}
		var role string
		if _, err := asn1.Unmarshal(ext.Value, &role); err != nil {
			return "", false
		}
		return role, true
	}
	return "", false
}

// VerifyClientCertificate verifies a leaf against caPool at time now and
// returns the parsed certificate.
func VerifyClientCertificate(der []byte, caPool *x509.CertPool, now time.Time) (*x509.Certificate, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots: caPool, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return nil, err
	}
	return cert, nil
}

// ColdRoot is an offline Ed25519 signing key. It is intentionally not loaded
// by the Teamserver.
type ColdRoot struct {
	Private ed25519.PrivateKey
	Public  ed25519.PublicKey
}

// GenerateColdRoot creates a new offline project signing key.
func GenerateColdRoot() (*ColdRoot, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &ColdRoot{Private: priv, Public: pub}, nil
}

// Save writes the cold-root key in PKCS#8 PEM (0600).
func (c *ColdRoot) Save(path string) error {
	der, err := x509.MarshalPKCS8PrivateKey(c.Private)
	if err != nil {
		return err
	}
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)
}

// LoadColdRoot reads a PKCS#8 PEM Ed25519 key.
func LoadColdRoot(path string) (*ColdRoot, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("pki: bad cold-root PEM")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("pki: cold-root key is not Ed25519")
	}
	return &ColdRoot{Private: priv, Public: priv.Public().(ed25519.PublicKey)}, nil
}

// Sign signs a message with the offline project key.
func (c *ColdRoot) Sign(msg []byte) []byte {
	return ed25519.Sign(c.Private, msg)
}

// VerifyColdSignature verifies an offline project signature.
func VerifyColdSignature(pub ed25519.PublicKey, msg, sig []byte) bool {
	return ed25519.Verify(pub, msg, sig)
}

// LoadEd25519PublicKey reads a PEM-encoded PKIX Ed25519 public key (the
// verification half of an offline operator hardware/signing key).
func LoadEd25519PublicKey(path string) (ed25519.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("pki: bad public key PEM")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	ed, ok := pub.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("pki: public key is not Ed25519")
	}
	return ed, nil
}
