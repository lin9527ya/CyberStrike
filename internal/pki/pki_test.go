package pki

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSegregatedDomainsAndRevocationIdentity(t *testing.T) {
	m, err := LoadOrCreateManager(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("LoadOrCreateManager: %v", err)
	}
	if bytes.Equal(m.Control.Cert.Raw, m.Edge.Cert.Raw) {
		t.Fatal("control and edge CAs must be distinct")
	}

	edge, err := m.IssueEdge("edge-1", "127.0.0.1", time.Hour)
	if err != nil {
		t.Fatalf("IssueEdge: %v", err)
	}
	block, _ := pem.Decode(edge.CertPEM)
	if block == nil {
		t.Fatal("edge cert not PEM")
	}
	if _, err := VerifyClientCertificate(block.Bytes, m.Edge.Pool(), time.Now()); err != nil {
		t.Fatalf("edge cert should verify against edge CA: %v", err)
	}
	if _, err := VerifyClientCertificate(block.Bytes, m.Control.Pool(), time.Now()); err == nil {
		t.Fatal("edge cert verified against control CA")
	}
	cert, _ := x509.ParseCertificate(block.Bytes)
	if role, ok := RoleFromCertificate(cert); !ok || role != RoleEdge {
		t.Fatalf("edge role = %q, %v", role, ok)
	}
	if len(cert.URIs) != 1 || cert.URIs[0].String() != "spiffe://cyberstrike/edge/edge-1" {
		t.Fatalf("edge URI SAN = %v", cert.URIs)
	}
	if len(cert.IPAddresses) != 1 || cert.IPAddresses[0].String() != "127.0.0.1" {
		t.Fatalf("edge IP SAN = %v", cert.IPAddresses)
	}
	if edge.SerialHex != SerialHex(cert.SerialNumber) {
		t.Fatalf("serial mismatch: %s vs %s", edge.SerialHex, SerialHex(cert.SerialNumber))
	}

	role, err := m.IssueRoleCertificate(RoleAI, "recon", 12*time.Hour)
	if err != nil {
		t.Fatalf("IssueRoleCertificate: %v", err)
	}
	block, _ = pem.Decode(role.CertPEM)
	if _, err := VerifyClientCertificate(block.Bytes, m.Control.Pool(), time.Now()); err != nil {
		t.Fatalf("role cert should verify against control CA: %v", err)
	}
	if _, err := VerifyClientCertificate(block.Bytes, m.Edge.Pool(), time.Now()); err == nil {
		t.Fatal("role cert verified against edge CA")
	}
	cert, _ = x509.ParseCertificate(block.Bytes)
	if got, ok := RoleFromCertificate(cert); !ok || got != RoleAI {
		t.Fatalf("role = %q, %v", got, ok)
	}
	if len(cert.URIs) != 1 || cert.URIs[0].String() != "spiffe://cyberstrike/role/ai" {
		t.Fatalf("role URI SAN = %v", cert.URIs)
	}
	mcpCert, err := m.IssueRoleCertificate(RoleMCP, "mcp-server", time.Hour)
	if err != nil {
		t.Fatalf("IssueRoleCertificate(mcp): %v", err)
	}
	block, _ = pem.Decode(mcpCert.CertPEM)
	if block == nil {
		t.Fatal("mcp cert not PEM")
	}
	mcpParsed, _ := x509.ParseCertificate(block.Bytes)
	if got, ok := RoleFromCertificate(mcpParsed); !ok || got != RoleMCP {
		t.Fatalf("mcp role = %q, %v", got, ok)
	}
	if len(mcpParsed.URIs) != 1 || mcpParsed.URIs[0].String() != "spiffe://cyberstrike/role/mcp" {
		t.Fatalf("mcp role URI SAN = %v", mcpParsed.URIs)
	}
	if _, err := m.IssueRoleCertificate("root", "x", time.Hour); err == nil {
		t.Fatal("unknown role accepted")
	}
	if _, err := m.IssueRoleCertificate(RoleAI, "x", 48*time.Hour); err == nil {
		t.Fatal("AI role ttl above 24h accepted")
	}
	if _, err := m.IssueEdge("e", "h", 8*24*time.Hour); err == nil {
		t.Fatal("edge ttl above 7d accepted")
	}

	srv, err := m.IssueBackhaulServer([]string{"127.0.0.1", "localhost"}, time.Hour)
	if err != nil {
		t.Fatalf("IssueBackhaulServer: %v", err)
	}
	block, _ = pem.Decode(srv.CertPEM)
	srvCert, _ := x509.ParseCertificate(block.Bytes)
	if _, err := srvCert.Verify(x509.VerifyOptions{
		Roots: m.Control.Pool(), DNSName: "localhost",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("backhaul server cert verify: %v", err)
	}
	if got, _ := RoleFromCertificate(srvCert); got != RoleBackhaul {
		t.Fatalf("backhaul role = %q", got)
	}
	ctrlSrv, err := m.IssueControlServer([]string{"127.0.0.1", "localhost"}, time.Hour)
	if err != nil {
		t.Fatalf("IssueControlServer: %v", err)
	}
	block, _ = pem.Decode(ctrlSrv.CertPEM)
	ctrlCert, _ := x509.ParseCertificate(block.Bytes)
	if _, err := ctrlCert.Verify(x509.VerifyOptions{
		Roots: m.Control.Pool(), DNSName: "localhost",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("control server cert verify: %v", err)
	}
	if got, _ := RoleFromCertificate(ctrlCert); got != RoleControlServer {
		t.Fatalf("control server role = %q", got)
	}

	// Reloading the manager must reuse the same CAs.
	m2, err := LoadOrCreateManager(m.dir, nil)
	if err != nil {
		t.Fatalf("reload manager: %v", err)
	}
	if !bytes.Equal(m.Control.Cert.Raw, m2.Control.Cert.Raw) || !bytes.Equal(m.Edge.Cert.Raw, m2.Edge.Cert.Raw) {
		t.Fatal("CA changed after reload")
	}
}

type testCipher struct{ key byte }

func (c testCipher) Seal(p []byte) ([]byte, error) {
	out := make([]byte, len(p))
	for i, b := range p {
		out[i] = b ^ (c.key + byte(i))
	}
	return append([]byte("SEALED:"), out...), nil
}

func (c testCipher) Open(p []byte) ([]byte, error) {
	if !bytes.HasPrefix(p, []byte("SEALED:")) {
		return nil, os.ErrInvalid
	}
	p = p[len("SEALED:"):]
	out := make([]byte, len(p))
	for i, b := range p {
		out[i] = b ^ (c.key + byte(i))
	}
	return out, nil
}

func TestCAKeySealedAtRest(t *testing.T) {
	dir := t.TempDir()
	m, err := LoadOrCreateManager(dir, testCipher{key: 7})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "ca_edge.key"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("PRIVATE KEY")) || !bytes.HasPrefix(raw, []byte("SEALED:")) {
		t.Fatal("CA key is not sealed at rest")
	}
	m2, err := LoadOrCreateManager(dir, testCipher{key: 7})
	if err != nil {
		t.Fatalf("reload sealed CA: %v", err)
	}
	if !bytes.Equal(m.Edge.Cert.Raw, m2.Edge.Cert.Raw) {
		t.Fatal("sealed CA reload mismatch")
	}
	if _, err := LoadOrCreateManager(dir, testCipher{key: 8}); err == nil {
		t.Fatal("wrong cipher opened sealed CA")
	}
}

func TestColdRoot(t *testing.T) {
	root, err := GenerateColdRoot()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("payload manifest")
	sig := root.Sign(msg)
	if !VerifyColdSignature(root.Public, msg, sig) {
		t.Fatal("valid signature rejected")
	}
	if VerifyColdSignature(root.Public, append(msg, 'x'), sig) {
		t.Fatal("tampered message verified")
	}
	path := filepath.Join(t.TempDir(), "cold_root.pem")
	if err := root.Save(path); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadColdRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(loaded.Public, root.Public) {
		t.Fatal("public key changed after reload")
	}
	// Silence unused import in case URL parsing is changed later.
	_, _ = url.Parse("spiffe://cyberstrike/edge/x")
}

func TestLoadEd25519PublicKey(t *testing.T) {
	root, err := GenerateColdRoot()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	der, err := x509.MarshalPKIXPublicKey(root.Public)
	if err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(dir, "pub.pem")
	if err := os.WriteFile(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadEd25519PublicKey(pubPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(loaded, root.Public) {
		t.Fatal("loaded public key mismatch")
	}
	msg := []byte("canonical message")
	if !VerifyColdSignature(loaded, msg, root.Sign(msg)) {
		t.Fatal("signature verification failed with loaded public key")
	}
	if _, err := LoadEd25519PublicKey(filepath.Join(dir, "missing.pem")); err == nil {
		t.Fatal("missing public key accepted")
	}
}
