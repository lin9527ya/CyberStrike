package analyzer

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf16"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

var (
	shadowLineRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}:[!*$x]?[^\s:]{0,256}:[0-9]*:[0-9]*:[0-9]*:[0-9]*:[0-9]*:[0-9]*:[0-9]*$`)
	passwdLineRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}:[x*!]?[^\s:]*:[0-9]+:[0-9]+:[^:]*:[^:]*:[^:]*$`)
	clueUserRe   = regexp.MustCompile(`(?i)(?:username|user_name|user|login|email)\s*[:=]\s*["']?([A-Za-z0-9._%+-@]{3,128})`)
	clueHostRe   = regexp.MustCompile(`(?i)(?:hostname|host|server)\s*[:=]\s*["']?([A-Za-z0-9.-]{2,255})`)
)

// secretFactWithLabel builds a SECRET fact whose redacted preview is an explicit
// safe label (e.g. "$sha512crypt$<redacted>"), ensuring no hash/salt characters
// appear in the Graph Diff.
func secretFactWithLabel(kind, raw, parser, ref, label string) *pb.OfflineFact {
	sum := sha256HexBytes([]byte(raw))
	claim, _ := json.Marshal(map[string]any{
		"kind": kind, "redacted": label, "fingerprint": sum[:16], "parser": parser,
	})
	return &pb.OfflineFact{
		EntityType: pb.EntityType_ENTITY_TYPE_SECRET,
		AnchorType: "secret_sha256", AnchorValue: sum, ClaimKey: "secret_finding",
		ClaimValueJson: string(claim),
		TaintLevel:     pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT,
		Verification:   pb.Verification_VERIFICATION_INFERRED,
		SourceParser:   parser, EvidenceRef: ref,
	}
}

func detectLinuxAccountFile(data []byte, prefix string) (kind string, lines []string, ok bool) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || len(trimmed) > MaxArtifactBytes {
		return "", nil, false
	}
	lowerPath := strings.ToLower(strings.ReplaceAll(prefix, "\\", "/"))
	base := filepath.Base(lowerPath)
	if bytes.IndexByte(trimmed, 0) >= 0 {
		return "", nil, false
	}
	text := string(trimmed)
	candidate := make([]string, 0, 16)
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		candidate = append(candidate, line)
		if len(candidate) > 256 {
			break
		}
	}
	if len(candidate) == 0 {
		return "", nil, false
	}
	matchShadow := 0
	matchPasswd := 0
	hasShadowHashMarker := false
	for _, line := range candidate {
		if shadowLineRe.MatchString(line) {
			matchShadow++
			parts := strings.SplitN(line, ":", 3)
			if len(parts) >= 2 {
				f := parts[1]
				if strings.HasPrefix(f, "$") || strings.HasPrefix(f, "!") || f == "*" {
					hasShadowHashMarker = true
				}
			}
		}
		if passwdLineRe.MatchString(line) {
			matchPasswd++
		}
	}
	pathShadow := lowerPath == "/etc/shadow" || lowerPath == "etc/shadow" || base == "shadow" || strings.HasSuffix(lowerPath, "/shadow")
	pathPasswd := lowerPath == "/etc/passwd" || lowerPath == "etc/passwd" || base == "passwd" || strings.HasSuffix(lowerPath, "/passwd")
	if pathShadow && matchShadow > 0 {
		return "linux-shadow", candidate, true
	}
	if matchShadow >= 2 && matchShadow >= matchPasswd && hasShadowHashMarker {
		return "linux-shadow", candidate, true
	}
	if pathPasswd && matchPasswd > 0 {
		return "linux-passwd", candidate, true
	}
	if matchPasswd >= 2 && matchPasswd == len(candidate) && !strings.Contains(lowerPath, "/proc/") && base != "cmdline" {
		hasShell := false
		for _, line := range candidate {
			if strings.HasSuffix(line, ":/bin/sh") || strings.HasSuffix(line, ":/bin/bash") ||
				strings.HasSuffix(line, ":/usr/sbin/nologin") || strings.HasSuffix(line, ":/sbin/nologin") ||
				strings.HasSuffix(line, ":/bin/false") {
				hasShell = true
				break
			}
		}
		if hasShell || matchPasswd >= 3 {
			return "linux-passwd", candidate, true
		}
	}
	return "", nil, false
}

func shadowHashAlgorithm(field string) (algo string, locked bool, empty bool) {
	switch {
	case field == "":
		return "empty", false, true
	case field == "!" || field == "*" || field == "!!" || field == "!*" || strings.HasPrefix(field, "!"):
		return "locked", true, false
	case strings.HasPrefix(field, "$6$"):
		return "sha512crypt", false, false
	case strings.HasPrefix(field, "$5$"):
		return "sha256crypt", false, false
	case strings.HasPrefix(field, "$y$"):
		return "yescrypt", false, false
	case strings.HasPrefix(field, "$2a$"), strings.HasPrefix(field, "$2b$"), strings.HasPrefix(field, "$2y$"):
		return "bcrypt", false, false
	case strings.HasPrefix(field, "$1$"):
		return "md5crypt", false, false
	case strings.HasPrefix(field, "$7$"):
		return "scrypt", false, false
	case strings.HasPrefix(field, "$"):
		return "crypt_unknown", false, false
	default:
		return "legacy_crypt", false, false
	}
}

func (s *parserState) parseLinuxShadow(lines []string, prefix string) error {
	refBase := prefixOr(prefix, "/etc/shadow")
	for idx, line := range lines {
		if !shadowLineRe.MatchString(line) {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 2 {
			continue
		}
		username := strings.TrimSpace(parts[0])
		if !validAccountName(username) {
			continue
		}
		hashField := parts[1]
		algo, locked, empty := shadowHashAlgorithm(hashField)
		ref := fmt.Sprintf("%s:line=%d", refBase, idx+1)
		claim, _ := json.Marshal(map[string]any{
			"username": username, "algorithm": algo, "locked": locked, "empty_password": empty, "parser": "linux-shadow/v1",
		})
		if err := s.addFact(&pb.OfflineFact{
			EntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, AnchorType: "username", AnchorValue: username,
			ClaimKey: "shadow_account", ClaimValueJson: string(claim),
			TaintLevel:   pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT,
			Verification: pb.Verification_VERIFICATION_INFERRED,
			SourceParser: "linux-shadow/v1", EvidenceRef: ref,
		}); err != nil {
			return err
		}
		if !locked && !empty {
			fact := secretFactWithLabel("shadow_hash", "shadow:"+algo+":"+username+":"+hashField, "linux-shadow/v1", ref, "$"+algo+"$<redacted>")
			if err := s.addFact(fact); err != nil {
				return err
			}
			if err := s.addEdge(&pb.OfflineEdge{
				SrcEntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, SrcAnchorType: "username", SrcAnchorValue: username,
				DstEntityType: pb.EntityType_ENTITY_TYPE_SECRET, DstAnchorType: fact.AnchorType, DstAnchorValue: fact.AnchorValue,
				EdgeType: pb.EdgeType_EDGE_TYPE_VALID_ACCESS,
			}); err != nil {
				return err
			}
		}
		if empty {
			fact := secretFactWithLabel("shadow_empty_password", "empty:"+username, "linux-shadow/v1", ref, "empty-password")
			if err := s.addFact(fact); err != nil {
				return err
			}
		}
	}
	return nil
}

func validAccountName(username string) bool {
	if username == "" || len(username) > 64 {
		return false
	}
	for _, ch := range username {
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '_' || ch == '-' || ch == '.' || ch == '$') {
			return false
		}
	}
	return true
}

func (s *parserState) parseLinuxPasswd(lines []string, prefix string) error {
	refBase := prefixOr(prefix, "/etc/passwd")
	for idx, line := range lines {
		if !passwdLineRe.MatchString(line) {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 7 {
			continue
		}
		username := strings.TrimSpace(parts[0])
		if !validAccountName(username) {
			continue
		}
		uid := parseIntSafe(parts[2])
		gid := parseIntSafe(parts[3])
		home := truncateStr(parts[5], 255)
		shell := truncateStr(parts[6], 255)
		ref := fmt.Sprintf("%s:line=%d", refBase, idx+1)
		claim, _ := json.Marshal(map[string]any{
			"username": username, "uid": uid, "gid": gid, "home": home, "shell": shell,
			"privileged": uid == 0, "parser": "linux-passwd/v1",
		})
		if err := s.addFact(&pb.OfflineFact{
			EntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, AnchorType: "username", AnchorValue: username,
			ClaimKey: "passwd_account", ClaimValueJson: string(claim),
			TaintLevel:   pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT,
			Verification: pb.Verification_VERIFICATION_INFERRED,
			SourceParser: "linux-passwd/v1", EvidenceRef: ref,
		}); err != nil {
			return err
		}
		groupAnchor := fmt.Sprintf("gid:%d", gid)
		gclaim, _ := json.Marshal(map[string]any{"gid": gid, "parser": "linux-passwd/v1"})
		if err := s.addFact(&pb.OfflineFact{
			EntityType: pb.EntityType_ENTITY_TYPE_GROUP, AnchorType: "group", AnchorValue: groupAnchor,
			ClaimKey: "passwd_group", ClaimValueJson: string(gclaim),
			TaintLevel:   pb.TaintLevel_TAINT_LEVEL_TRUSTED_ENUM,
			Verification: pb.Verification_VERIFICATION_INFERRED,
			SourceParser: "linux-passwd/v1", EvidenceRef: ref,
		}); err != nil {
			return err
		}
		if err := s.addEdge(&pb.OfflineEdge{
			SrcEntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, SrcAnchorType: "username", SrcAnchorValue: username,
			DstEntityType: pb.EntityType_ENTITY_TYPE_GROUP, DstAnchorType: "group", DstAnchorValue: groupAnchor,
			EdgeType: pb.EdgeType_EDGE_TYPE_MEMBER_OF,
		}); err != nil {
			return err
		}
	}
	return nil
}

func parseIntSafe(v string) int {
	n := 0
	if v == "" {
		return 0
	}
	for i := 0; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			return 0
		}
		n = n*10 + int(v[i]-'0')
		if n > 1<<30 {
			return 1 << 30
		}
	}
	return n
}

func truncateStr(s string, max int) string {
	if len(s) > max {
		return s[:max]
	}
	return s
}

// parseSQLite performs a bounded read-only scan over SQLite 3 leaf table pages
// (no SQL evaluation, no filesystem access) and routes extracted cell payloads
// through clue extraction and redacted secret scanning.
func (s *parserState) parseSQLite(data []byte, prefix string) error {
	if len(data) < 100 {
		return nil
	}
	pageSize := int(binary.BigEndian.Uint16(data[16:18]))
	if pageSize == 1 {
		pageSize = 65536
	}
	if pageSize < 512 || pageSize > 65536 || pageSize&(pageSize-1) != 0 || len(data) < pageSize {
		return s.scanSecrets(data, "sqlite-scanner/v1", prefixOr(prefix, "sqlite"))
	}
	numPages := len(data) / pageSize
	if numPages > 128 {
		numPages = 128
	}
	refBase := prefixOr(prefix, "sqlite")
	const parser = "sqlite-scanner/v1"
	extracted := make([]string, 0, 64)
	for pageNo := 1; pageNo <= numPages; pageNo++ {
		pageStart := (pageNo - 1) * pageSize
		page := data[pageStart : pageStart+pageSize]
		hdrOff := 0
		if pageNo == 1 {
			hdrOff = 100
		}
		if hdrOff+8 > len(page) {
			continue
		}
		pageType := page[hdrOff]
		cellCount := int(binary.BigEndian.Uint16(page[hdrOff+3 : hdrOff+5]))
		if pageType != 0x0D || cellCount <= 0 || cellCount > 4096 {
			continue
		}
		ptrStart := hdrOff + 8
		if ptrStart+cellCount*2 > len(page) {
			continue
		}
		for i := 0; i < cellCount; i++ {
			cellOff := int(binary.BigEndian.Uint16(page[ptrStart+i*2 : ptrStart+i*2+2]))
			if cellOff <= 0 || cellOff >= len(page) {
				continue
			}
			payloadLen, n1 := readSQLiteVarint(page[cellOff:])
			if n1 == 0 || payloadLen < 0 || payloadLen > MaxArchiveEntryBytes {
				continue
			}
			_, n2 := readSQLiteVarint(page[cellOff+n1:])
			if n2 == 0 {
				continue
			}
			payloadStart := cellOff + n1 + n2
			if payloadStart >= len(page) {
				continue
			}
			localLen := int(payloadLen)
			if localLen > len(page)-payloadStart {
				localLen = len(page) - payloadStart
			}
			if localLen > 65536 {
				localLen = 65536
			}
			payload := page[payloadStart : payloadStart+localLen]
			for _, item := range extractStrings(payload, 128) {
				if len(extracted) >= MaxExtractedStrings {
					break
				}
				extracted = append(extracted, item.text)
			}
		}
	}
	tableNames := make([]string, 0, 8)
	schemaSample := data[:minInt(len(data), 8192)]
	for _, item := range extractStrings(schemaSample, 128) {
		upper := strings.ToUpper(item.text)
		if idx := strings.Index(upper, "CREATE TABLE "); idx >= 0 {
			rest := strings.TrimSpace(item.text[idx+len("CREATE TABLE "):])
			fields := strings.Fields(rest)
			if len(fields) > 0 {
				name := strings.Trim(fields[0], "\"`[]();")
				if name != "" && len(name) <= 128 && len(tableNames) < 32 {
					tableNames = append(tableNames, name)
				}
			}
		}
	}
	if len(tableNames) > 0 {
		claim, _ := json.Marshal(map[string]any{"tables": tableNames, "count": len(tableNames), "parser": parser})
		if err := s.addFact(&pb.OfflineFact{
			EntityType: pb.EntityType_ENTITY_TYPE_ARTIFACT, AnchorType: "sqlite_schema", AnchorValue: refBase,
			ClaimKey: "sqlite_tables", ClaimValueJson: string(claim),
			TaintLevel:   pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT,
			Verification: pb.Verification_VERIFICATION_INFERRED,
			SourceParser: parser, EvidenceRef: refBase,
		}); err != nil {
			return err
		}
	}
	secretHits := 0
	userClues := 0
	hostClues := 0
	for idx, text := range extracted {
		ref := fmt.Sprintf("%s:string@%d", refBase, idx)
		for _, pat := range secretPatterns {
			locs := pat.re.FindAllStringSubmatch(text, 8)
			for _, loc := range locs {
				if secretHits >= MaxSecretMatches {
					break
				}
				if len(loc) <= pat.group || len(loc[pat.group]) < 4 {
					continue
				}
				if err := s.addFact(secretFact(pat.kind, loc[pat.group], parser, ref)); err != nil {
					return err
				}
				secretHits++
			}
		}
		if userClues < 32 {
			for _, m := range clueUserRe.FindAllStringSubmatch(text, 4) {
				if len(m) > 1 && len(m[1]) >= 3 && !strings.Contains(m[1], "://") {
					claim, _ := json.Marshal(map[string]any{"username": m[1], "parser": parser})
					if err := s.addFact(&pb.OfflineFact{
						EntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, AnchorType: "username", AnchorValue: m[1],
						ClaimKey: "sqlite_identity", ClaimValueJson: string(claim),
						TaintLevel:   pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT,
						Verification: pb.Verification_VERIFICATION_INFERRED,
						SourceParser: parser, EvidenceRef: ref,
					}); err != nil {
						return err
					}
					userClues++
					break
				}
			}
		}
		if hostClues < 32 {
			for _, m := range clueHostRe.FindAllStringSubmatch(text, 4) {
				if len(m) > 1 && looksLikeHostname(m[1]) {
					host := strings.ToLower(m[1])
					claim, _ := json.Marshal(map[string]any{"host": host, "parser": parser})
					if err := s.addFact(&pb.OfflineFact{
						EntityType: pb.EntityType_ENTITY_TYPE_HOST, AnchorType: "hostname", AnchorValue: host,
						ClaimKey: "sqlite_host", ClaimValueJson: string(claim),
						TaintLevel:   pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT,
						Verification: pb.Verification_VERIFICATION_INFERRED,
						SourceParser: parser, EvidenceRef: ref,
					}); err != nil {
						return err
					}
					hostClues++
					break
				}
			}
		}
	}
	return nil
}

func looksLikeHostname(s string) bool {
	if s == "" || strings.ContainsAny(s, `/\:*?"<>|`) {
		return false
	}
	for _, ch := range s {
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '.' || ch == '-' || ch == '_') {
			return false
		}
	}
	return true
}

// readSQLiteVarint reads a SQLite 1-9 byte big-endian varint.
func readSQLiteVarint(b []byte) (int64, int) {
	var v int64
	for i := 0; i < 9 && i < len(b); i++ {
		if i == 8 {
			v = (v << 8) | int64(b[i])
			return v, 9
		}
		v = (v << 7) | int64(b[i]&0x7f)
		if b[i]&0x80 == 0 {
			return v, i + 1
		}
	}
	return 0, 0
}

// parseRegistryHive performs a bounded structural scan over Windows Registry
// hive cells (regf base block + nk/vk records) extracting security controls,
// identities and redacted credentials.
func (s *parserState) parseRegistryHive(data []byte, prefix string) error {
	if len(data) < 4096 {
		return nil
	}
	refBase := prefixOr(prefix, "registry-hive")
	const parser = "registry-scanner/v1"
	hiveTag := registryHiveKind(data, refBase)
	hiveClaim, _ := json.Marshal(map[string]any{"hive": hiveTag, "size_bytes": len(data), "parser": parser})
	if err := s.addFact(&pb.OfflineFact{
		EntityType: pb.EntityType_ENTITY_TYPE_ARTIFACT, AnchorType: "registry_hive", AnchorValue: fmt.Sprintf("%s:%d", hiveTag, len(data)),
		ClaimKey: "registry_hive", ClaimValueJson: string(hiveClaim),
		TaintLevel:   pb.TaintLevel_TAINT_LEVEL_TRUSTED_ENUM,
		Verification: pb.Verification_VERIFICATION_INFERRED,
		SourceParser: parser, EvidenceRef: refBase,
	}); err != nil {
		return err
	}
	currentKey := ""
	identities := map[string]bool{}
	controls := map[string]bool{}
	secretHits := 0
	for off := 4096; off+8 < len(data); off += 8 {
		sig := string(data[off : off+2])
		if sig != "nk" && sig != "vk" {
			continue
		}
		switch sig {
		case "nk":
			if off+76 > len(data) {
				continue
			}
			nameLen := int(binary.LittleEndian.Uint16(data[off+72 : off+74]))
			if nameLen > 0 && nameLen <= 256 && off+76+nameLen <= len(data) {
				name := sanitizeRegistryName(decodeUTF16LEOrASCII(data[off+76 : off+76+nameLen]))
				if name != "" {
					currentKey = name
					if ctrl := classifySecurityControl(currentKey); ctrl != "" && !controls[ctrl] && len(controls) < 16 {
						controls[ctrl] = true
						claim, _ := json.Marshal(map[string]any{"product": ctrl, "key": currentKey, "parser": parser})
						if err := s.addFact(&pb.OfflineFact{
							EntityType: pb.EntityType_ENTITY_TYPE_SECURITY_CONTROL, AnchorType: "security_control", AnchorValue: fmt.Sprintf("%s:%s", hiveTag, ctrl),
							ClaimKey: "registry_security_control", ClaimValueJson: string(claim),
							TaintLevel:   pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT,
							Verification: pb.Verification_VERIFICATION_INFERRED,
							SourceParser: parser, EvidenceRef: fmt.Sprintf("%s:cell=%d", refBase, off),
						}); err != nil {
							return err
						}
					}
					if strings.Contains(strings.ToLower(currentKey), "users\\names\\") {
						user := strings.TrimSpace(currentKey[strings.LastIndex(currentKey, "\\")+1:])
						if user != "" && validAccountName(user) && !identities[user] && len(identities) < 64 {
							identities[user] = true
							claim, _ := json.Marshal(map[string]any{"username": user, "hive": hiveTag, "parser": parser})
							if err := s.addFact(&pb.OfflineFact{
								EntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, AnchorType: "username", AnchorValue: user,
								ClaimKey: "registry_identity", ClaimValueJson: string(claim),
								TaintLevel:   pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT,
								Verification: pb.Verification_VERIFICATION_INFERRED,
								SourceParser: parser, EvidenceRef: fmt.Sprintf("%s:cell=%d", refBase, off),
							}); err != nil {
								return err
							}
						}
					}
				}
			}
		case "vk":
			if off+20 > len(data) {
				continue
			}
			nameLen := int(binary.LittleEndian.Uint16(data[off+2 : off+4]))
			dataLenRaw := binary.LittleEndian.Uint32(data[off+4 : off+8])
			dataRel := binary.LittleEndian.Uint32(data[off+8 : off+12])
			if nameLen == 0 || nameLen > 256 || off+20+nameLen > len(data) {
				continue
			}
			valName := sanitizeRegistryName(decodeUTF16LEOrASCII(data[off+20 : off+20+nameLen]))
			if valName == "" {
				continue
			}
			valText := ""
			if dataLenRaw&0x80000000 != 0 {
				n := int(dataLenRaw & 0x7fffffff)
				if n > 4 {
					n = 4
				}
				raw := make([]byte, 4)
				binary.LittleEndian.PutUint32(raw, dataRel)
				valText = strings.TrimSpace(decodeUTF16LEOrASCII(raw[:n]))
			} else if dataLenRaw > 0 && dataLenRaw <= 1024 {
				abs := 4096 + int(dataRel)
				if abs >= 4096 && abs+int(dataLenRaw) <= len(data) {
					valText = strings.TrimSpace(decodeUTF16LEOrASCII(data[abs : abs+int(dataLenRaw)]))
				}
			}
			combined := currentKey + "\\" + valName
			if ctrl := classifySecurityControl(combined); ctrl != "" && !controls[ctrl] && len(controls) < 16 {
				controls[ctrl] = true
				claim, _ := json.Marshal(map[string]any{"product": ctrl, "key": combined, "parser": parser})
				if err := s.addFact(&pb.OfflineFact{
					EntityType: pb.EntityType_ENTITY_TYPE_SECURITY_CONTROL, AnchorType: "security_control", AnchorValue: fmt.Sprintf("%s:%s", hiveTag, ctrl),
					ClaimKey: "registry_security_control", ClaimValueJson: string(claim),
					TaintLevel:   pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT,
					Verification: pb.Verification_VERIFICATION_INFERRED,
					SourceParser: parser, EvidenceRef: fmt.Sprintf("%s:cell=%d", refBase, off),
				}); err != nil {
					return err
				}
			}
			lowerName := strings.ToLower(valName)
			isSecretName := strings.Contains(lowerName, "password") || strings.Contains(lowerName, "passwd") ||
				strings.Contains(lowerName, "secret") || strings.Contains(lowerName, "token") ||
				strings.Contains(lowerName, "apikey") || strings.Contains(lowerName, "api_key") ||
				strings.Contains(lowerName, "defaultpassword")
			if isSecretName && valText != "" && secretHits < MaxSecretMatches {
				if err := s.addFact(secretFact("registry_credential", valText, parser, fmt.Sprintf("%s:cell=%d:%s", refBase, off, valName))); err != nil {
					return err
				}
				secretHits++
			}
		}
	}
	return s.scanSecrets(data, parser, refBase)
}

func registryHiveKind(data []byte, refBase string) string {
	lower := strings.ToLower(refBase)
	switch {
	case strings.Contains(lower, "sam"):
		return "SAM"
	case strings.Contains(lower, "system"):
		return "SYSTEM"
	case strings.Contains(lower, "security"):
		return "SECURITY"
	case strings.Contains(lower, "software"):
		return "SOFTWARE"
	case strings.Contains(lower, "ntuser"):
		return "NTUSER"
	case strings.Contains(lower, "default"):
		return "DEFAULT"
	}
	if bytes.Contains(data, utf16leBytes("Microsoft\\Windows\\CurrentVersion")) {
		return "SOFTWARE"
	}
	if bytes.Contains(data, utf16leBytes("ControlSet001")) {
		return "SYSTEM"
	}
	if bytes.Contains(data, utf16leBytes("SAM\\Domains")) {
		return "SAM"
	}
	return "REGISTRY"
}

func utf16leBytes(s string) []byte {
	out := make([]byte, 0, len(s)*2)
	for _, r := range s {
		if r <= 0xffff {
			out = append(out, byte(r), byte(r>>8))
		}
	}
	return out
}

func decodeUTF16LEOrASCII(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	nulOdd := 0
	oddCount := (len(b)) / 2
	for i := 1; i < len(b); i += 2 {
		if b[i] == 0 {
			nulOdd++
		}
	}
	if len(b) >= 2 && oddCount > 0 && nulOdd >= oddCount/2 {
		u16 := make([]uint16, 0, len(b)/2)
		for i := 0; i+1 < len(b); i += 2 {
			u16 = append(u16, binary.LittleEndian.Uint16(b[i:i+2]))
		}
		return strings.TrimRight(string(utf16.Decode(u16)), "\x00")
	}
	return strings.TrimRight(string(b), "\x00")
}

func sanitizeRegistryName(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range s {
		if r >= 0x20 && r < 0x7f {
			b.WriteRune(r)
		}
	}
	out := strings.TrimSpace(b.String())
	if len(out) > 255 {
		out = out[:255]
	}
	return out
}

func classifySecurityControl(text string) string {
	lower := strings.ToLower(text)
	controls := []struct {
		needle  string
		product string
	}{
		{"windows defender", "windows_defender"},
		{"msmpeng", "windows_defender"},
		{"defender", "windows_defender"},
		{"sysmon", "sysmon"},
		{"crowdstrike", "crowdstrike_falcon"},
		{"csfalcon", "crowdstrike_falcon"},
		{"sentinelone", "sentinelone"},
		{"sentinelagent", "sentinelone"},
		{"carbonblack", "carbon_black"},
		{"cbdefense", "carbon_black"},
		{"cbagent", "carbon_black"},
		{"kaspersky", "kaspersky"},
		{"wazuh", "wazuh"},
		{"osquery", "osquery"},
		{"elastic-endpoint", "elastic_defend"},
		{"elastic_defend", "elastic_defend"},
		{"falcon", "crowdstrike_falcon"},
		{"edr", "generic_edr"},
		{"antivirus", "generic_av"},
	}
	for _, c := range controls {
		if strings.Contains(lower, c.needle) {
			return c.product
		}
	}
	return ""
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
