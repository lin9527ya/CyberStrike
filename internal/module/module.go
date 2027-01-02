// Package module validates signed in-memory module packages (COFF BOF,
// BOF-PE/reflective PE, bytecode and native plugins) and their Ed25519
// signatures. It never executes module code; execution remains the job of the
// Workhorse plugin/loader layer behind the normal capability contract.
package module

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

const (
	StatusActive  = "ACTIVE"
	StatusRetired = "RETIRED"

	KindCOFFBOF      = "coff_bof"
	KindBOFPE        = "bof_pe"
	KindReflectivePE = "reflective_pe"
	KindBytecode     = "bytecode"
	KindNative       = "native"

	DefaultABIVersion = "v1"
	DefaultEntrypoint = "go"

	MaxArtifactBytes = 8 << 20
	MaxManifestBytes = 64 << 10
	MaxListItems     = 64
)

var (
	versionRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)
	entrypointRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.@-]{0,127}$`)
	tokenRE      = regexp.MustCompile(`^[A-Za-z0-9_+.-]{1,64}$`)
)

// Manifest is the strict JSON metadata document published alongside a module
// artifact. It is signed together with the artifact bytes.
type Manifest struct {
	Version         string   `json:"version"`
	UnitKind        string   `json:"unit_kind"`
	Entrypoint      string   `json:"entrypoint,omitempty"`
	ABIVersion      string   `json:"abi_version,omitempty"`
	CapabilityIDs   []string `json:"capability_ids,omitempty"`
	OS              []string `json:"os,omitempty"`
	Arch            []string `json:"arch,omitempty"`
	Dependencies    []string `json:"dependencies,omitempty"`
	ExtraDLLImports []string `json:"extra_dll_imports,omitempty"`
	AIAllowed       bool     `json:"ai_allowed,omitempty"`
}

// Package is one persisted module package record (binary lives in the blob
// store and is identified by ArtifactSHA256).
type Package struct {
	ID                string
	Name              string
	Version           string
	UnitKind          string
	Entrypoint        string
	ABIVersion        string
	ArtifactSHA256    string
	SizeBytes         int64
	ManifestJSON      string
	Signature         []byte
	SignatureVerified bool
	CapabilityIDs     []string
	OS                []string
	Arch              []string
	Dependencies      []string
	ExtraDLLImports   []string
	AIAllowed         bool
	Status            string
	VRFID             string
	CreatedBy         string
	CreatedAt         int64
	UpdatedAt         int64
}

// UnitKindString maps the protobuf enum to the persisted canonical string.
func UnitKindString(kind pb.PluginUnitKind) string {
	switch kind {
	case pb.PluginUnitKind_PLUGIN_UNIT_KIND_COFF_BOF:
		return KindCOFFBOF
	case pb.PluginUnitKind_PLUGIN_UNIT_KIND_BOF_PE:
		return KindBOFPE
	case pb.PluginUnitKind_PLUGIN_UNIT_KIND_REFLECTIVE_PE:
		return KindReflectivePE
	case pb.PluginUnitKind_PLUGIN_UNIT_KIND_BYTECODE:
		return KindBytecode
	case pb.PluginUnitKind_PLUGIN_UNIT_KIND_NATIVE:
		return KindNative
	default:
		return ""
	}
}

// ParseUnitKind accepts canonical strings and protobuf enum names.
func ParseUnitKind(raw string) (string, pb.PluginUnitKind, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "", pb.PluginUnitKind_PLUGIN_UNIT_KIND_UNSPECIFIED, errors.New("unit_kind is required")
	}
	if v, ok := pb.PluginUnitKind_value[strings.ToUpper(s)]; ok && v != 0 {
		k := pb.PluginUnitKind(v)
		if name := UnitKindString(k); name != "" {
			return name, k, nil
		}
	}
	switch s {
	case KindCOFFBOF:
		return KindCOFFBOF, pb.PluginUnitKind_PLUGIN_UNIT_KIND_COFF_BOF, nil
	case KindBOFPE:
		return KindBOFPE, pb.PluginUnitKind_PLUGIN_UNIT_KIND_BOF_PE, nil
	case KindReflectivePE:
		return KindReflectivePE, pb.PluginUnitKind_PLUGIN_UNIT_KIND_REFLECTIVE_PE, nil
	case KindBytecode:
		return KindBytecode, pb.PluginUnitKind_PLUGIN_UNIT_KIND_BYTECODE, nil
	case KindNative:
		return KindNative, pb.PluginUnitKind_PLUGIN_UNIT_KIND_NATIVE, nil
	default:
		return "", pb.PluginUnitKind_PLUGIN_UNIT_KIND_UNSPECIFIED,
			fmt.Errorf("unsupported unit_kind %q (want coff_bof, bof_pe, reflective_pe, bytecode or native)", raw)
	}
}

// UnitKindEnum converts a persisted canonical kind to the protobuf enum.
func UnitKindEnum(kind string) pb.PluginUnitKind {
	_, k, err := ParseUnitKind(kind)
	if err != nil {
		return pb.PluginUnitKind_PLUGIN_UNIT_KIND_UNSPECIFIED
	}
	return k
}

func normalizeList(name string, in []string, maxItems int, normalize func(string) (string, error)) ([]string, error) {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		v, err := normalize(raw)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if v == "" {
			continue
		}
		if seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
		if len(out) > maxItems {
			return nil, fmt.Errorf("%s: too many values (max %d)", name, maxItems)
		}
	}
	return out, nil
}

func normalizeToken(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return "", nil
	}
	if !tokenRE.MatchString(v) {
		return "", fmt.Errorf("invalid value %q", raw)
	}
	return v, nil
}

func normalizeTrimmed(max int) func(string) (string, error) {
	return func(raw string) (string, error) {
		v := strings.TrimSpace(raw)
		if v == "" {
			return "", nil
		}
		if len(v) > max {
			return "", fmt.Errorf("value exceeds %d bytes", max)
		}
		for _, r := range v {
			if r < 0x20 || r == 0x7f {
				return "", errors.New("value contains control characters")
			}
		}
		return v, nil
	}
}

func normalizeDLL(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return "", nil
	}
	if len(v) > 128 {
		return "", errors.New("dll name exceeds 128 bytes")
	}
	if strings.ContainsAny(v, `/\:`) {
		return "", fmt.Errorf("invalid dll name %q", raw)
	}
	for _, r := range v {
		if !(r == '.' || r == '-' || r == '_' || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')) {
			return "", fmt.Errorf("invalid dll name %q", raw)
		}
	}
	return v, nil
}

// ParseManifest decodes and validates a strict module manifest.
func ParseManifest(raw []byte) (*Manifest, error) {
	if len(raw) == 0 || len(bytes.TrimSpace(raw)) == 0 {
		return nil, errors.New("module: manifest is empty")
	}
	if len(raw) > MaxManifestBytes {
		return nil, fmt.Errorf("module: manifest exceeds %d bytes", MaxManifestBytes)
	}
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("module: parse manifest: %w", err)
	}
	if dec.More() {
		return nil, errors.New("module: trailing JSON data in manifest")
	}
	norm, err := NormalizeManifest(m)
	if err != nil {
		return nil, err
	}
	return &norm, nil
}

// NormalizeManifest validates and canonicalizes a manifest in place-free form.
func NormalizeManifest(m Manifest) (Manifest, error) {
	m.Version = strings.TrimSpace(m.Version)
	if !versionRE.MatchString(m.Version) {
		return Manifest{}, errors.New("module: version is required and must match [A-Za-z0-9][A-Za-z0-9._+-]{0,63}")
	}
	kind, _, err := ParseUnitKind(m.UnitKind)
	if err != nil {
		return Manifest{}, err
	}
	m.UnitKind = kind
	m.Entrypoint = strings.TrimSpace(m.Entrypoint)
	if m.Entrypoint == "" {
		m.Entrypoint = DefaultEntrypoint
	}
	if !entrypointRE.MatchString(m.Entrypoint) {
		return Manifest{}, fmt.Errorf("module: invalid entrypoint %q", m.Entrypoint)
	}
	abi := strings.ToLower(strings.TrimSpace(m.ABIVersion))
	switch abi {
	case "", "v1", "plugin_abi_version_v1", "plugin_abi_version_unspecified":
		m.ABIVersion = DefaultABIVersion
	default:
		return Manifest{}, fmt.Errorf("module: unsupported abi_version %q", m.ABIVersion)
	}
	if m.CapabilityIDs, err = normalizeList("capability_ids", m.CapabilityIDs, MaxListItems, normalizeTrimmed(128)); err != nil {
		return Manifest{}, err
	}
	if m.OS, err = normalizeList("os", m.OS, 16, normalizeToken); err != nil {
		return Manifest{}, err
	}
	if m.Arch, err = normalizeList("arch", m.Arch, 16, normalizeToken); err != nil {
		return Manifest{}, err
	}
	if m.Dependencies, err = normalizeList("dependencies", m.Dependencies, MaxListItems, normalizeTrimmed(160)); err != nil {
		return Manifest{}, err
	}
	if m.ExtraDLLImports, err = normalizeList("extra_dll_imports", m.ExtraDLLImports, MaxListItems, normalizeDLL); err != nil {
		return Manifest{}, err
	}
	if (m.UnitKind == KindBOFPE || m.UnitKind == KindReflectivePE) && m.AIAllowed {
		return Manifest{}, errors.New("module: ai_allowed must be false for bof_pe/reflective_pe modules")
	}
	return m, nil
}

func ValidStatus(status string) bool {
	return status == StatusActive || status == StatusRetired
}

// RuntimeCapability maps a module unit kind to the governed Workhorse
// capability that executes it. Kinds without an in-memory runtime path return
// ok=false.
func RuntimeCapability(kind string) (string, bool) {
	switch kind {
	case KindCOFFBOF:
		return "linux.bof", true
	case KindBOFPE:
		return "linux.bof_pe", true
	case KindBytecode:
		return "linux.bytecode", true
	default:
		return "", false
	}
}

// SignedBytes builds the exact byte string covered by a module signature:
// SHA-256(artifact) || '\n' || manifest JSON bytes. Binding both prevents
// swapping artifact bytes or manifest metadata while keeping the detached
// signature verifiable offline.
func SignedBytes(artifact, manifest []byte) []byte {
	h := sha256.Sum256(artifact)
	out := make([]byte, 0, len(h)+1+len(manifest))
	out = append(out, h[:]...)
	out = append(out, '\n')
	out = append(out, manifest...)
	return out
}

// SignPackage signs the artifact+manifest pair with the offline Ed25519 key.
func SignPackage(artifact, manifest []byte, priv ed25519.PrivateKey) []byte {
	return ed25519.Sign(priv, SignedBytes(artifact, manifest))
}

// VerifyPackageSignature verifies a detached package signature.
func VerifyPackageSignature(pub ed25519.PublicKey, artifact, manifest, sig []byte) bool {
	if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub, SignedBytes(artifact, manifest), sig)
}

// ArtifactSHA256 returns the hex content address of the artifact bytes.
func ArtifactSHA256(artifact []byte) string {
	sum := sha256.Sum256(artifact)
	return hex.EncodeToString(sum[:])
}

// ReadSignatureFile accepts a raw 64-byte signature or 128 hex characters.
func ReadSignatureFile(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(raw) == ed25519.SignatureSize {
		return raw, nil
	}
	trimmed := strings.TrimSpace(string(raw))
	if len(trimmed) == ed25519.SignatureSize*2 {
		decoded, decErr := hex.DecodeString(trimmed)
		if decErr == nil && len(decoded) == ed25519.SignatureSize {
			return decoded, nil
		}
	}
	return nil, fmt.Errorf("module: signature file %s must be 64 raw bytes or 128 hex chars", path)
}

// WriteSignatureFile writes a raw 64-byte detached signature.
func WriteSignatureFile(path string, sig []byte) error {
	if len(sig) != ed25519.SignatureSize {
		return errors.New("module: invalid Ed25519 signature length")
	}
	return os.WriteFile(path, sig, 0o644)
}
