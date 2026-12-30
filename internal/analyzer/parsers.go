// Package analyzer implements the M5 offline evidence pipeline: content
// routing, bounded parsers, sandboxed worker coordination, idempotent
// (sha256, parser_version) tracking and Graph Diff submission.
package analyzer

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

const (
	MaxArtifactBytes     = 8 << 20
	MaxFacts             = 200
	MaxArchiveEntries    = 64
	MaxArchiveEntryBytes = 2 << 20
	MaxArchiveTotalBytes = 8 << 20
	MaxArchiveDepth      = 2
	MaxCompressionRatio  = 100
	MaxMinidumpStreams   = 1024
	MaxExtractedStrings  = 400
	MaxSecretMatches     = 100
)

type secretPattern struct {
	kind  string
	re    *regexp.Regexp
	group int
}

var secretPatterns = []secretPattern{
	{"aws_access_key", regexp.MustCompile(`AKIA[0-9A-Z]{16}`), 0},
	{"private_key", regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----`), 0},
	{"password", regexp.MustCompile(`(?i)(?:password|passwd|pwd)\s*[:=]\s*["']?([^\s"',;]{4,128})`), 1},
	{"bearer_token", regexp.MustCompile(`(?i)bearer\s+([A-Za-z0-9._~+/-]{16,256})`), 1},
	{"api_key", regexp.MustCompile(`(?i)(?:api[_-]?key|access[_-]?key|secret[_-]?key)\s*[:=]\s*["']?([A-Za-z0-9/_+.-]{12,128})`), 1},
}

type parserState struct {
	diff   *pb.GraphDiff
	seen   map[string]bool
	seenE  map[string]bool
	source string
}

func newParserState(artifactID, parserVersion string) *parserState {
	return &parserState{
		diff: &pb.GraphDiff{
			ArtifactId: artifactID, Sha256: artifactID, ParserVersion: parserVersion,
		},
		seen: map[string]bool{}, seenE: map[string]bool{}, source: "parser",
	}
}

func (s *parserState) addFact(f *pb.OfflineFact) error {
	if f == nil {
		return errors.New("analyzer: nil fact")
	}
	key := f.EntityType.String() + "|" + f.AnchorType + "|" + f.AnchorValue + "|" + f.ClaimKey
	if s.seen[key] {
		return nil
	}
	if len(s.diff.Facts) >= MaxFacts {
		return fmt.Errorf("analyzer: fact limit %d exceeded", MaxFacts)
	}
	s.seen[key] = true
	s.diff.Facts = append(s.diff.Facts, f)
	return nil
}

func (s *parserState) addEdge(e *pb.OfflineEdge) error {
	if e == nil {
		return nil
	}
	key := fmt.Sprintf("%s|%s|%s|%s|%s", e.SrcAnchorType, e.SrcAnchorValue, e.DstAnchorType, e.DstAnchorValue, e.EdgeType.String())
	if s.seenE[key] {
		return nil
	}
	if len(s.diff.Edges) >= MaxFacts {
		return fmt.Errorf("analyzer: edge limit %d exceeded", MaxFacts)
	}
	s.seenE[key] = true
	s.diff.Edges = append(s.diff.Edges, e)
	return nil
}

func redactSecret(s string) string {
	if len(s) <= 8 {
		return "***"
	}
	if strings.HasPrefix(s, "-----BEGIN") {
		return "private-key-block"
	}
	return s[:4] + "…" + s[len(s)-2:]
}

func secretFact(kind, secret, parser, ref string) *pb.OfflineFact {
	fp := sha256HexBytes([]byte(secret))
	claim, _ := json.Marshal(map[string]any{
		"kind": kind, "redacted": redactSecret(secret), "fingerprint": fp[:16], "parser": parser,
	})
	return &pb.OfflineFact{
		EntityType: pb.EntityType_ENTITY_TYPE_SECRET,
		AnchorType: "secret_sha256", AnchorValue: fp, ClaimKey: "secret_finding",
		ClaimValueJson: string(claim),
		TaintLevel:     pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT,
		Verification:   pb.Verification_VERIFICATION_INFERRED,
		SourceParser:   parser, EvidenceRef: ref,
	}
}

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func (s *parserState) scanSecrets(data []byte, parser, refPrefix string) error {
	matched := 0
	for _, pat := range secretPatterns {
		locs := pat.re.FindAllSubmatchIndex(data, MaxSecretMatches+1)
		for _, loc := range locs {
			if matched >= MaxSecretMatches {
				return fmt.Errorf("analyzer: secret match limit %d exceeded", MaxSecretMatches)
			}
			start, end := loc[pat.group*2], loc[pat.group*2+1]
			if start < 0 || end <= start || end > len(data) {
				continue
			}
			secret := string(data[start:end])
			if len(secret) > 4096 {
				secret = secret[:4096]
			}
			ref := fmt.Sprintf("%s:offset=%d", refPrefix, start)
			if err := s.addFact(secretFact(pat.kind, secret, parser, ref)); err != nil {
				return err
			}
			matched++
		}
	}
	return nil
}

// Parse routes one artifact through a bounded parser and returns the strict
// Graph Diff. Plaintext secrets never appear in facts.
func Parse(artifactID string, data []byte, parserVersion string) (*pb.GraphDiff, error) {
	if len(data) > MaxArtifactBytes {
		return nil, fmt.Errorf("analyzer: artifact size %d exceeds %d byte limit", len(data), MaxArtifactBytes)
	}
	if strings.TrimSpace(parserVersion) == "" {
		return nil, errors.New("analyzer: parser_version required")
	}
	state := newParserState(artifactID, parserVersion)
	content, prefix := unwrapFileContent(data)
	detector, err := state.parseContent(content, 0, prefix)
	if err != nil {
		return nil, err
	}
	state.diff.Detector = detector
	state.diff.Summary = fmt.Sprintf("%s: %d fact(s), %d edge(s)", detector, len(state.diff.Facts), len(state.diff.Edges))
	return state.diff, nil
}

// unwrapFileContent recognizes artifacts produced by linux.cat/linux.download
// task results (a serialized FileContentResult) so the embedded file bytes
// are routed through the same bounded parsers with the path as evidence ref.
func unwrapFileContent(data []byte) ([]byte, string) {
	if len(data) < 4 || len(data) > MaxArtifactBytes {
		return data, ""
	}
	var fcr pb.FileContentResult
	opts := proto.UnmarshalOptions{DiscardUnknown: false}
	if err := opts.Unmarshal(data, &fcr); err != nil {
		return data, ""
	}
	path := strings.TrimSpace(fcr.GetPath())
	if path == "" || len(path) > 512 || len(fcr.GetData()) == 0 || fcr.GetSize() == 0 {
		return data, ""
	}
	return fcr.GetData(), path
}

func (s *parserState) parseContent(data []byte, depth int, prefix string) (string, error) {
	if len(data) == 0 {
		return "empty", nil
	}
	if bytes.HasPrefix(data, []byte("PK\x03\x04")) {
		if depth >= MaxArchiveDepth {
			return "", fmt.Errorf("analyzer: archive nesting exceeds depth %d", MaxArchiveDepth)
		}
		return "zip-archive", s.parseZip(data, depth, prefix)
	}
	if len(data) >= 4 && bytes.Equal(data[:4], []byte("MDMP")) {
		return "minidump", s.parseMinidump(data, prefix)
	}
	if len(data) >= 16 && bytes.Equal(data[:16], []byte("SQLite format 3\x00")) {
		return "sqlite-db", s.parseSQLite(data, prefix)
	}
	if len(data) >= 4096 && bytes.Equal(data[:4], []byte("regf")) {
		return "registry-hive", s.parseRegistryHive(data, prefix)
	}
	if kind, lines, ok := detectLinuxAccountFile(data, prefix); ok {
		if kind == "linux-shadow" {
			return kind, s.parseLinuxShadow(lines, prefix)
		}
		return kind, s.parseLinuxPasswd(lines, prefix)
	}
	if kind, handled, err := s.parseADOrCloud(data, prefix); handled {
		return kind, err
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		var obj map[string]any
		if err := json.Unmarshal(trimmed, &obj); err == nil {
			if err := s.parseConfigObject(obj, 0, prefix, nil); err == nil {
				return "json-config", nil
			}
		}
	}
	// Bounded UTF-8 config/source/IaC audit plus text/secret scanning.
	if utf8.Valid(data) {
		detector, err := s.parseConfigAudit(data, prefix)
		if err != nil {
			return "", err
		}
		if err := s.scanSecrets(data, "secret-scanner/v1", prefixOr(prefix, "blob")); err != nil {
			return "", err
		}
		if detector != "" {
			return detector, nil
		}
		return "text-secrets", nil
	}
	if err := s.scanSecrets(data, "secret-scanner/v1", prefixOr(prefix, "blob")); err != nil {
		return "", err
	}
	return "binary-secrets", nil
}

func prefixOr(prefix, fallback string) string {
	if prefix == "" {
		return fallback
	}
	return prefix
}

func (s *parserState) parseZip(data []byte, depth int, prefix string) error {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return fmt.Errorf("analyzer: invalid zip archive: %w", err)
	}
	if len(zr.File) > MaxArchiveEntries {
		return fmt.Errorf("analyzer: archive entry count %d exceeds limit %d", len(zr.File), MaxArchiveEntries)
	}
	var total uint64
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		name := f.Name
		if strings.Contains(name, "..") || filepath.IsAbs(name) || strings.ContainsAny(name, "\x00") || len(name) > 512 {
			return fmt.Errorf("analyzer: archive entry has unsafe path %q", name)
		}
		if f.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("analyzer: archive entry %q is a symlink", name)
		}
		if f.Flags&0x1 != 0 {
			return fmt.Errorf("analyzer: archive entry %q is encrypted", name)
		}
		if f.UncompressedSize64 > MaxArchiveEntryBytes {
			return fmt.Errorf("analyzer: archive entry %q exceeds entry size limit", name)
		}
		if f.CompressedSize64 > 0 && f.UncompressedSize64 > 1<<20 {
			if f.UncompressedSize64/f.CompressedSize64 > MaxCompressionRatio {
				return fmt.Errorf("analyzer: archive entry %q exceeds compression ratio limit", name)
			}
		}
		total += f.UncompressedSize64
		if total > MaxArchiveTotalBytes {
			return fmt.Errorf("analyzer: archive total uncompressed size exceeds limit")
		}
		rc, err := f.Open()
		if err != nil {
			return fmt.Errorf("analyzer: open archive entry %q: %w", name, err)
		}
		entry, err := io.ReadAll(io.LimitReader(rc, MaxArchiveEntryBytes+1))
		_ = rc.Close()
		if err != nil {
			return fmt.Errorf("analyzer: read archive entry %q: %w", name, err)
		}
		if len(entry) > MaxArchiveEntryBytes {
			return fmt.Errorf("analyzer: archive entry %q exceeds decompressed size limit", name)
		}
		entryPrefix := name
		if prefix != "" {
			entryPrefix = prefix + "/" + name
		}
		if _, err := s.parseContent(entry, depth+1, entryPrefix); err != nil {
			return err
		}
	}
	return nil
}

func (s *parserState) parseMinidump(data []byte, prefix string) error {
	if len(data) < 32 {
		return errors.New("analyzer: minidump header truncated")
	}
	streamCount := binary.LittleEndian.Uint32(data[8:12])
	dirRVA := binary.LittleEndian.Uint32(data[12:16])
	if streamCount > MaxMinidumpStreams {
		return fmt.Errorf("analyzer: minidump stream count %d exceeds limit", streamCount)
	}
	dirEnd := uint64(dirRVA) + uint64(streamCount)*12
	if dirEnd > uint64(len(data)) {
		return errors.New("analyzer: minidump stream directory out of bounds")
	}
	for i := uint32(0); i < streamCount; i++ {
		off := int(dirRVA) + int(i)*12
		size := binary.LittleEndian.Uint32(data[off+4 : off+8])
		rva := binary.LittleEndian.Uint32(data[off+8 : off+12])
		if size > 0 && uint64(rva)+uint64(size) > uint64(len(data)) {
			return fmt.Errorf("analyzer: minidump stream %d out of bounds", i)
		}
	}
	// Safe bounded string extraction; no allocation is driven by untrusted
	// lengths beyond the already validated artifact size.
	stringsFound := extractStrings(data, MaxExtractedStrings)
	refBase := prefixOr(prefix, "minidump")
	for _, item := range stringsFound {
		if err := s.scanSecrets([]byte(item.text), "minidump-strings/v1", fmt.Sprintf("%s:string@%d", refBase, item.offset)); err != nil {
			return err
		}
	}
	return nil
}

type extractedString struct {
	offset int
	text   string
}

func isPrintable(b byte) bool { return b >= 0x20 && b <= 0x7e }

func extractStrings(data []byte, limit int) []extractedString {
	var out []extractedString
	appendText := func(off int, text string) {
		if len(text) >= 6 && len(out) < limit {
			out = append(out, extractedString{offset: off, text: text})
		}
	}
	// ASCII strings.
	start := -1
	for i := 0; i <= len(data); i++ {
		printable := i < len(data) && isPrintable(data[i])
		if printable && start < 0 {
			start = i
		}
		if !printable && start >= 0 {
			if i-start >= 6 && i-start <= 256 {
				appendText(start, string(data[start:i]))
			}
			start = -1
		}
		if len(out) >= limit {
			return out
		}
	}
	// UTF-16LE strings (printable chars followed by NUL).
	i := 0
	for i+1 < len(data) && len(out) < limit {
		if isPrintable(data[i]) && data[i+1] == 0 {
			j := i
			for j+1 < len(data) && isPrintable(data[j]) && data[j+1] == 0 {
				j += 2
			}
			n := (j - i) / 2
			if n >= 6 && n <= 256 {
				var b strings.Builder
				for k := i; k < j; k += 2 {
					b.WriteByte(data[k])
				}
				appendText(i, b.String())
			}
			i = j
			continue
		}
		i++
	}
	return out
}

func nestedString(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case json.Number:
		return x.String(), true
	case float64:
		return fmt.Sprintf("%v", x), true
	default:
		return "", false
	}
}

func (s *parserState) parseConfigObject(obj map[string]any, depth int, prefix string, identity *string) error {
	if depth > 4 {
		return errors.New("analyzer: config nesting too deep")
	}
	lower := map[string]any{}
	for k, v := range obj {
		lower[strings.ToLower(k)] = v
	}
	host := ""
	if v, ok := nestedString(lower["host"]); ok {
		host = strings.ToLower(strings.TrimSpace(v))
	} else if v, ok := nestedString(lower["hostname"]); ok {
		host = strings.ToLower(strings.TrimSpace(v))
	}
	if host != "" && len(host) <= 255 && !strings.ContainsAny(host, " \t\r\n\"'") {
		claim, _ := json.Marshal(map[string]any{"host": host, "parser": "json-config/v1"})
		if err := s.addFact(&pb.OfflineFact{
			EntityType: pb.EntityType_ENTITY_TYPE_HOST, AnchorType: "hostname", AnchorValue: host,
			ClaimKey: "config_host", ClaimValueJson: string(claim),
			TaintLevel:   pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT,
			Verification: pb.Verification_VERIFICATION_INFERRED,
			SourceParser: "json-config/v1", EvidenceRef: prefixOr(prefix, "config:host"),
		}); err != nil {
			return err
		}
	}
	if v, ok := nestedString(lower["ip"]); ok {
		ip := strings.TrimSpace(v)
		if netIP := netParseIP(ip); netIP != "" {
			port := uint32(0)
			if pv, ok := lower["port"]; ok {
				if n, ok := numberUint32(pv); ok {
					port = n
				}
			}
			claim, _ := json.Marshal(map[string]any{"ip": netIP, "port": port, "parser": "json-config/v1"})
			if err := s.addFact(&pb.OfflineFact{
				EntityType: pb.EntityType_ENTITY_TYPE_ENDPOINT, AnchorType: "endpoint_ip", AnchorValue: netIP,
				ClaimKey: "config_endpoint", ClaimValueJson: string(claim),
				TaintLevel:   pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT,
				Verification: pb.Verification_VERIFICATION_INFERRED,
				SourceParser: "json-config/v1", EvidenceRef: prefixOr(prefix, "config:ip"),
			}); err != nil {
				return err
			}
		}
	}
	user := ""
	if v, ok := nestedString(lower["username"]); ok {
		user = strings.TrimSpace(v)
	} else if v, ok := nestedString(lower["user"]); ok {
		user = strings.TrimSpace(v)
	}
	if user != "" && len(user) <= 255 {
		claim, _ := json.Marshal(map[string]any{"username": user, "parser": "json-config/v1"})
		if err := s.addFact(&pb.OfflineFact{
			EntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, AnchorType: "username", AnchorValue: user,
			ClaimKey: "config_identity", ClaimValueJson: string(claim),
			TaintLevel:   pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT,
			Verification: pb.Verification_VERIFICATION_INFERRED,
			SourceParser: "json-config/v1", EvidenceRef: prefixOr(prefix, "config:username"),
		}); err != nil {
			return err
		}
		identity = &user
	}
	for _, key := range []string{"password", "passwd", "pwd", "secret", "token", "api_key", "access_key", "private_key"} {
		if val, ok := nestedString(lower[key]); ok && strings.TrimSpace(val) != "" {
			kind := key
			if key == "token" {
				kind = "bearer_token"
			} else if key == "access_key" || key == "secret" || key == "api_key" {
				kind = "api_key"
			}
			fact := secretFact(kind, val, "json-config/v1", prefixOr(prefix, "config:"+key))
			if err := s.addFact(fact); err != nil {
				return err
			}
			if identity != nil && *identity != "" {
				if err := s.addEdge(&pb.OfflineEdge{
					SrcEntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, SrcAnchorType: "username", SrcAnchorValue: *identity,
					DstEntityType: pb.EntityType_ENTITY_TYPE_SECRET, DstAnchorType: fact.AnchorType, DstAnchorValue: fact.AnchorValue,
					EdgeType: pb.EdgeType_EDGE_TYPE_VALID_ACCESS,
				}); err != nil {
					return err
				}
			}
		}
	}
	// Recurse into nested objects (bounded depth).
	for k, v := range obj {
		if m, ok := v.(map[string]any); ok {
			childPrefix := k
			if prefix != "" {
				childPrefix = prefix + "." + k
			}
			if err := s.parseConfigObject(m, depth+1, childPrefix, identity); err != nil {
				return err
			}
		}
	}
	return nil
}

// netParseIP validates an IP literal without importing net in the worker hot
// path? It uses net.ParseIP via a tiny helper in net.go.
func numberUint32(v any) (uint32, bool) {
	switch n := v.(type) {
	case float64:
		if n >= 0 && n <= 65535 {
			return uint32(n), true
		}
	case json.Number:
		i, err := n.Int64()
		if err == nil && i >= 0 && i <= 65535 {
			return uint32(i), true
		}
	}
	return 0, false
}
