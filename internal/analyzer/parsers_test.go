package analyzer

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func makeZip(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func factKinds(diff *pb.GraphDiff) map[string]int {
	out := map[string]int{}
	for _, f := range diff.GetFacts() {
		out[f.GetClaimKey()]++
	}
	return out
}

func TestParseJSONConfigNoPlaintextSecrets(t *testing.T) {
	const secret = "Hunter2Secret!"
	raw := []byte(`{"host":"Example.COM","ip":"10.0.0.5","port":8443,"username":"svc-backup","password":"Hunter2Secret!"}`)
	diff, err := Parse(strings.Repeat("a", 64), raw, "m5.test")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if diff.GetDetector() != "json-config" {
		t.Fatalf("detector = %q", diff.GetDetector())
	}
	kinds := factKinds(diff)
	for _, want := range []string{"config_host", "config_endpoint", "config_identity", "secret_finding"} {
		if kinds[want] != 1 {
			t.Fatalf("claim %s count = %d, facts=%v", want, kinds[want], kinds)
		}
	}
	if len(diff.GetEdges()) != 1 || diff.GetEdges()[0].GetEdgeType() != pb.EdgeType_EDGE_TYPE_VALID_ACCESS {
		t.Fatalf("edges = %v", diff.GetEdges())
	}
	var host *pb.OfflineFact
	for _, f := range diff.GetFacts() {
		if f.GetClaimKey() == "config_host" {
			host = f
		}
	}
	if host == nil || host.GetAnchorValue() != "example.com" {
		t.Fatalf("host fact = %v", host)
	}
	var endpoint *pb.OfflineFact
	for _, f := range diff.GetFacts() {
		if f.GetClaimKey() == "config_endpoint" {
			endpoint = f
		}
	}
	var claim map[string]any
	if err := json.Unmarshal([]byte(endpoint.GetClaimValueJson()), &claim); err != nil {
		t.Fatal(err)
	}
	if int(claim["port"].(float64)) != 8443 {
		t.Fatalf("port claim = %v", claim)
	}
	serialized, err := protojson.Marshal(diff)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(serialized, []byte(secret)) {
		t.Fatalf("plaintext secret leaked into graph diff: %s", serialized)
	}
	if !strings.Contains(string(serialized), `"detector":"json-config"`) {
		t.Fatalf("unexpected protojson: %s", serialized)
	}
}

func TestParseTextSecrets(t *testing.T) {
	raw := []byte("debug=true\npassword=SuperSecret123\naws AKIAIOSFODNN7EXAMPLE\nAuthorization: Bearer abcdefghijklmnopqrstuvwxyz012345\n")
	diff, err := Parse(strings.Repeat("b", 64), raw, "m5.test")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if diff.GetDetector() != "text-secrets" {
		t.Fatalf("detector = %q", diff.GetDetector())
	}
	kinds := factKinds(diff)
	if kinds["secret_finding"] != 3 {
		t.Fatalf("secret findings = %d, facts=%v", kinds["secret_finding"], diff.GetFacts())
	}
	serialized, _ := protojson.Marshal(diff)
	for _, secret := range []string{"SuperSecret123", "AKIAIOSFODNN7EXAMPLE", "abcdefghijklmnopqrstuvwxyz012345"} {
		if bytes.Contains(serialized, []byte(secret)) {
			t.Fatalf("plaintext secret %q leaked in diff", secret)
		}
	}
}

func TestParseZipAndLimits(t *testing.T) {
	inner := makeZip(t, map[string][]byte{
		"config.json": []byte(`{"host":"db.internal","username":"svc","password":"VerySecretPassw0rd"}`),
	})
	outer := makeZip(t, map[string][]byte{"bundle.zip": inner})
	diff, err := Parse(strings.Repeat("c", 64), outer, "m5.test")
	if err != nil {
		t.Fatalf("Parse nested zip: %v", err)
	}
	if diff.GetDetector() != "zip-archive" {
		t.Fatalf("detector = %q", diff.GetDetector())
	}
	kinds := factKinds(diff)
	if kinds["config_host"] != 1 || kinds["config_identity"] != 1 || kinds["secret_finding"] != 1 {
		t.Fatalf("nested facts = %v", kinds)
	}
	serialized, _ := protojson.Marshal(diff)
	if bytes.Contains(serialized, []byte("VerySecretPassw0rd")) {
		t.Fatal("plaintext secret leaked from nested zip")
	}
	// evidence reference should carry the nested entry path
	foundRef := false
	for _, f := range diff.GetFacts() {
		if strings.HasPrefix(f.GetEvidenceRef(), "bundle.zip/config.json") {
			foundRef = true
		}
	}
	if !foundRef {
		t.Fatalf("nested evidence refs missing: %v", diff.GetFacts())
	}
}

func TestParseZipRejectsTraversalAndBomb(t *testing.T) {
	var traversal bytes.Buffer
	zw := zip.NewWriter(&traversal)
	hdr := &zip.FileHeader{Name: "../escape.txt", Method: zip.Deflate}
	w, err := zw.CreateHeader(hdr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("x"))
	_ = zw.Close()
	if _, err := Parse(strings.Repeat("d", 64), traversal.Bytes(), "m5.test"); err == nil || !strings.Contains(err.Error(), "unsafe path") {
		t.Fatalf("traversal error = %v", err)
	}

	// 1.5 MiB of zeros compresses to a tiny entry: compression ratio > 100.
	bomb := makeZip(t, map[string][]byte{"bomb.bin": make([]byte, 1536*1024)})
	if _, err := Parse(strings.Repeat("e", 64), bomb, "m5.test"); err == nil ||
		(!strings.Contains(err.Error(), "compression ratio") && !strings.Contains(err.Error(), "exceeds entry size")) {
		t.Fatalf("bomb error = %v", err)
	}

	many := map[string][]byte{}
	for i := 0; i < MaxArchiveEntries+1; i++ {
		many["f"+string(rune('a'+i%26))+string(rune('a'+i/26))] = []byte("x")
	}
	big := makeZip(t, many)
	if _, err := Parse(strings.Repeat("f", 64), big, "m5.test"); err == nil || !strings.Contains(err.Error(), "entry count") {
		t.Fatalf("entry count error = %v", err)
	}
}

func fakeMinidump(extra []byte, streamCount uint32, dirRVA uint32) []byte {
	data := make([]byte, 32)
	copy(data[0:4], []byte("MDMP"))
	binary.LittleEndian.PutUint32(data[4:8], 0xA793)
	binary.LittleEndian.PutUint32(data[8:12], streamCount)
	binary.LittleEndian.PutUint32(data[12:16], dirRVA)
	data = append(data, extra...)
	return data
}

func utf16le(s string) []byte {
	out := make([]byte, 0, len(s)*2)
	for i := 0; i < len(s); i++ {
		out = append(out, s[i], 0)
	}
	return out
}

func TestParseMinidump(t *testing.T) {
	extra := append([]byte{0, 0, 0, 0}, utf16le("password=MinidumpSecret99")...)
	raw := fakeMinidump(extra, 0, 0)
	diff, err := Parse(strings.Repeat("1", 64), raw, "m5.test")
	if err != nil {
		t.Fatalf("Parse minidump: %v", err)
	}
	if diff.GetDetector() != "minidump" {
		t.Fatalf("detector = %q", diff.GetDetector())
	}
	kinds := factKinds(diff)
	if kinds["secret_finding"] != 1 {
		t.Fatalf("minidump facts = %v", kinds)
	}
	if bytes.Contains([]byte(diff.String()), []byte("MinidumpSecret99")) {
		t.Fatal("plaintext secret in minidump diff")
	}
}

func TestParseMinidumpRejectsMalformed(t *testing.T) {
	if _, err := Parse(strings.Repeat("2", 64), []byte("MDMP"), "m5.test"); err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("truncated error = %v", err)
	}
	huge := fakeMinidump(nil, 0xFFFFFFFF, 0)
	if _, err := Parse(strings.Repeat("3", 64), huge, "m5.test"); err == nil || !strings.Contains(err.Error(), "stream count") {
		t.Fatalf("huge stream error = %v", err)
	}
	oob := fakeMinidump(nil, 1, 4096)
	if _, err := Parse(strings.Repeat("4", 64), oob, "m5.test"); err == nil || !strings.Contains(err.Error(), "directory out of bounds") {
		t.Fatalf("oob error = %v", err)
	}
}

func TestParseLimits(t *testing.T) {
	if _, err := Parse(strings.Repeat("5", 64), make([]byte, MaxArtifactBytes+1), "m5.test"); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversize error = %v", err)
	}
	if _, err := Parse(strings.Repeat("6", 64), []byte("hello"), ""); err == nil {
		t.Fatal("empty parser version should fail")
	}
	var many []byte
	for i := 0; i < 250; i++ {
		many = append(many, []byte("password=SecretValue"+string(rune('A'+i%26))+string(rune('a'+i/26))+"\n")...)
	}
	if _, err := Parse(strings.Repeat("7", 64), many, "m5.test"); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("fact limit error = %v", err)
	}
}

func TestParseUnwrapsFileContentResult(t *testing.T) {
	content := []byte(`{"host":"wrapped.internal","username":"svc-wrapped","password":"WrappedSecret99!"}`)
	fcr := &pb.FileContentResult{Path: "/etc/wrapped.json", Size: uint64(len(content)), Data: content}
	raw, err := proto.Marshal(fcr)
	if err != nil {
		t.Fatal(err)
	}
	diff, err := Parse(strings.Repeat("8", 64), raw, "m5.test")
	if err != nil {
		t.Fatalf("Parse wrapped: %v", err)
	}
	if diff.GetDetector() != "json-config" {
		t.Fatalf("detector = %q", diff.GetDetector())
	}
	kinds := factKinds(diff)
	if kinds["config_host"] != 1 || kinds["config_identity"] != 1 || kinds["secret_finding"] != 1 || len(diff.GetEdges()) != 1 {
		t.Fatalf("wrapped diff facts=%v edges=%v", kinds, diff.GetEdges())
	}
	for _, f := range diff.GetFacts() {
		if f.GetEvidenceRef() != "/etc/wrapped.json" {
			t.Fatalf("evidence ref = %q", f.GetEvidenceRef())
		}
	}
	serialized, _ := protojson.Marshal(diff)
	if bytes.Contains(serialized, []byte("WrappedSecret99!")) {
		t.Fatal("plaintext secret leaked from wrapped artifact")
	}
}
