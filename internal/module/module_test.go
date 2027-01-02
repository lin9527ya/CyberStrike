package module

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func TestParseManifestNormalizationAndStrictness(t *testing.T) {
	m, err := ParseManifest([]byte(`{
		"version":"1.2.3",
		"unit_kind":"BOF_PE",
		"entrypoint":"",
		"capability_ids":["linux.bof_pe","linux.bof_pe"],
		"os":["Windows","windows"],
		"arch":["AMD64"],
		"dependencies":[" base@1.0 "],
		"extra_dll_imports":["KERNEL32.dll","kernel32.dll"],
		"ai_allowed":false
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if m.UnitKind != KindBOFPE || m.Entrypoint != "go" || m.ABIVersion != DefaultABIVersion {
		t.Fatalf("normalized manifest = %+v", m)
	}
	if len(m.CapabilityIDs) != 1 || len(m.OS) != 1 || m.OS[0] != "windows" || len(m.Arch) != 1 || m.Arch[0] != "amd64" {
		t.Fatalf("list normalization failed: %+v", m)
	}
	if len(m.ExtraDLLImports) != 1 || m.ExtraDLLImports[0] != "kernel32.dll" {
		t.Fatalf("dll normalization failed: %+v", m.ExtraDLLImports)
	}
	if _, err := ParseManifest([]byte(`{"version":"1.0.0","unit_kind":"native","ai_allowed":true,"unknown":1}`)); err == nil {
		t.Fatal("unknown manifest field accepted")
	}
	if _, err := ParseManifest([]byte(`{"version":"1.0.0","unit_kind":"bof_pe","ai_allowed":true}`)); err == nil {
		t.Fatal("bof_pe module with ai_allowed=true accepted")
	}
	if _, err := ParseManifest([]byte(`{"version":"1.0.0","unit_kind":"native","extra_dll_imports":["..\\evil.dll"]}`)); err == nil {
		t.Fatal("path-like dll import accepted")
	}
	if _, err := ParseManifest([]byte(`{"version":"","unit_kind":"native"}`)); err == nil {
		t.Fatal("empty version accepted")
	}
	if _, err := ParseManifest([]byte(`{"version":"1.0.0","unit_kind":"mystery"}`)); err == nil {
		t.Fatal("unknown unit kind accepted")
	}
}

func TestUnitKindMapping(t *testing.T) {
	cases := map[string]pb.PluginUnitKind{
		KindCOFFBOF:      pb.PluginUnitKind_PLUGIN_UNIT_KIND_COFF_BOF,
		KindBOFPE:        pb.PluginUnitKind_PLUGIN_UNIT_KIND_BOF_PE,
		KindReflectivePE: pb.PluginUnitKind_PLUGIN_UNIT_KIND_REFLECTIVE_PE,
		KindBytecode:     pb.PluginUnitKind_PLUGIN_UNIT_KIND_BYTECODE,
		KindNative:       pb.PluginUnitKind_PLUGIN_UNIT_KIND_NATIVE,
	}
	for kind, want := range cases {
		got, _, err := ParseUnitKind(kind)
		if err != nil || got != kind {
			t.Fatalf("ParseUnitKind(%q) = %q, %v", kind, got, err)
		}
		if Enum := UnitKindEnum(kind); Enum != want {
			t.Fatalf("UnitKindEnum(%q) = %v, want %v", kind, Enum, want)
		}
		if back := UnitKindString(want); back != kind {
			t.Fatalf("UnitKindString(%v) = %q, want %q", want, back, kind)
		}
	}
	if _, _, err := ParseUnitKind("bogus"); err == nil {
		t.Fatal("bogus kind accepted")
	}
	if UnitKindEnum("bogus") != pb.PluginUnitKind_PLUGIN_UNIT_KIND_UNSPECIFIED {
		t.Fatal("unknown persisted kind did not map to UNSPECIFIED")
	}
}

func TestPackageSignatureBindsArtifactAndManifest(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	artifact := []byte("MZ fake module artifact bytes")
	manifest := []byte(`{"version":"1.0.0","unit_kind":"bof_pe","entrypoint":"go"}`)
	sig := SignPackage(artifact, manifest, priv)
	if !VerifyPackageSignature(pub, artifact, manifest, sig) {
		t.Fatal("valid signature rejected")
	}
	tampered := append([]byte{}, artifact...)
	tampered[0] ^= 0xff
	if VerifyPackageSignature(pub, tampered, manifest, sig) {
		t.Fatal("tampered artifact accepted")
	}
	if VerifyPackageSignature(pub, artifact, []byte(`{"version":"1.0.1","unit_kind":"bof_pe","entrypoint":"go"}`), sig) {
		t.Fatal("tampered manifest accepted")
	}
	if VerifyPackageSignature(pub, artifact, manifest, nil) {
		t.Fatal("empty signature accepted")
	}
	if strings.TrimSpace(ArtifactSHA256(artifact)) == "" || len(ArtifactSHA256(artifact)) != 64 {
		t.Fatal("artifact sha256 malformed")
	}
}

func TestRuntimeCapabilityMapping(t *testing.T) {
	cases := map[string]string{
		KindCOFFBOF:  "linux.bof",
		KindBOFPE:    "linux.bof_pe",
		KindBytecode: "linux.bytecode",
	}
	for kind, want := range cases {
		if got, ok := RuntimeCapability(kind); !ok || got != want {
			t.Fatalf("RuntimeCapability(%q) = %q,%v want %q,true", kind, got, ok, want)
		}
	}
	for _, kind := range []string{KindReflectivePE, KindNative, "bogus"} {
		if got, ok := RuntimeCapability(kind); ok || got != "" {
			t.Fatalf("RuntimeCapability(%q) = %q,%v want empty,false", kind, got, ok)
		}
	}
}
