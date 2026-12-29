package analyzer

import (
	"bytes"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

// AD and cloud IAM snapshot parsing. These parsers map domain/cloud principals
// onto the existing generic world-model enums:
//   - AD user / cloud user|role|service account -> IDENTITY with dedicated anchors
//   - AD group / cloud group                     -> GROUP
//   - cloud policy/resource                      -> BUSINESS_ASSET
// and extract credential material only as redacted SECRET facts (sha256 anchor).
// Plaintext credentials never enter claims or edge evidence.

const (
	maxADCloudEntries = 128
	maxADCloudLists   = 32
	adParserJSON      = "ad-json/v1"
	adParserLDIF      = "ad-ldif/v1"
	cloudParser       = "cloud-iam/v1"
	cloudCSVParser    = "cloud-credentials-csv/v1"
)

func (s *parserState) parseADOrCloud(data []byte, prefix string) (string, bool, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return "", false, nil
	}
	if kind, handled, err := s.parseCloudCredentialCSV(trimmed, prefix); handled {
		return kind, true, err
	}
	if bytes.IndexByte(trimmed, 0) < 0 && utf8.Valid(trimmed) {
		text := string(trimmed)
		if looksLikeLDIF(text) {
			return "ad-ldif", true, s.parseADLDIF(text, prefix)
		}
	}
	if trimmed[0] == '{' {
		var obj map[string]any
		if json.Unmarshal(trimmed, &obj) == nil {
			lower := lowerMap(obj)
			if isADJSON(lower) {
				return "ad-json", true, s.parseADJSON(obj, prefix)
			}
			if provider, ok := cloudJSONProvider(lower); ok {
				return "cloud-iam", true, s.parseCloudJSON(obj, provider, prefix)
			}
		}
	}
	return "", false, nil
}

func lowerMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[strings.ToLower(strings.TrimSpace(k))] = v
	}
	return out
}

func mapString(m map[string]any, keys ...string) string {
	for _, key := range keys {
		if v, ok := m[key]; ok {
			if s, ok := v.(string); ok {
				if t := strings.TrimSpace(s); t != "" {
					return t
				}
			}
		}
	}
	return ""
}

func mapBool(m map[string]any, keys ...string) (bool, bool) {
	for _, key := range keys {
		if v, ok := m[key]; ok {
			switch b := v.(type) {
			case bool:
				return b, true
			case string:
				switch strings.ToLower(strings.TrimSpace(b)) {
				case "true", "yes", "1":
					return true, true
				case "false", "no", "0":
					return false, true
				}
			case float64:
				return b != 0, true
			}
		}
	}
	return false, false
}

func numberString(m map[string]any, keys ...string) string {
	for _, key := range keys {
		switch v := m[key].(type) {
		case float64:
			return fmt.Sprintf("%.0f", v)
		case string:
			if strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
	}
	return ""
}

func mapStrings(v any, limit int) []string {
	if v == nil {
		return nil
	}
	out := []string{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s != "" && len(out) < limit {
			out = append(out, truncateStr(s, 256))
		}
	}
	switch t := v.(type) {
	case string:
		if strings.Contains(t, ",") {
			for _, part := range strings.Split(t, ",") {
				add(part)
			}
		} else {
			add(t)
		}
	case []any:
		for _, item := range t {
			if len(out) >= limit {
				break
			}
			switch it := item.(type) {
			case string:
				add(it)
			case map[string]any:
				lm := lowerMap(it)
				add(mapString(lm, "name", "id", "arn", "dn", "samaccountname", "distinguishedname", "userprincipalname", "displayname"))
			}
		}
	}
	return out
}

func aiList(v any) []map[string]any {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]map[string]any, 0, len(arr))
	for _, item := range arr {
		if m, ok := item.(map[string]any); ok {
			out = append(out, lowerMap(m))
		}
	}
	return out
}

func anchorValue(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if raw == "" || len(raw) > 256 {
		return ""
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return ""
		}
	}
	return raw
}

func cnFromDN(dn string) string {
	dn = strings.TrimSpace(dn)
	for _, part := range strings.Split(dn, ",") {
		part = strings.TrimSpace(part)
		if len(part) > 3 && strings.EqualFold(part[:3], "cn=") {
			return strings.TrimSpace(part[3:])
		}
	}
	return dn
}

func adUserAnchor(m map[string]any) (string, string) {
	sam := mapString(m, "samaccountname", "sam_account_name", "sam", "user_name", "username")
	dn := mapString(m, "distinguishedname", "distinguished_name", "dn")
	upn := mapString(m, "userprincipalname", "user_principal_name", "upn", "email")
	switch {
	case sam != "":
		return anchorValue(sam), sam
	case upn != "":
		return anchorValue(upn), upn
	case dn != "":
		return anchorValue(dn), cnFromDN(dn)
	}
	return "", ""
}

func adGroupAnchor(m map[string]any) (string, string) {
	if name := mapString(m, "samaccountname", "sam_account_name", "sam", "name", "cn"); name != "" {
		return anchorValue(name), name
	}
	if dn := mapString(m, "distinguishedname", "distinguished_name", "dn"); dn != "" {
		return anchorValue(dn), cnFromDN(dn)
	}
	return "", ""
}

func isADJSON(lower map[string]any) bool {
	if _, ok := lower["ad"]; ok {
		return true
	}
	if _, ok := lower["active_directory"]; ok {
		return true
	}
	users := aiList(lower["users"])
	for _, u := range users {
		if mapString(u, "samaccountname", "sam_account_name", "distinguishedname", "distinguished_name", "userprincipalname", "user_principal_name", "memberof") != "" {
			return true
		}
	}
	groups := aiList(lower["groups"])
	for _, g := range groups {
		if _, hasMembers := g["members"]; hasMembers {
			if mapString(g, "distinguishedname", "distinguished_name", "samaccountname", "sam_account_name", "dn") != "" {
				return true
			}
		}
	}
	if _, ok := lower["computers"]; ok {
		if _, alsoGroups := lower["groups"]; alsoGroups {
			return true
		}
	}
	return false
}

func looksLikeLDIF(text string) bool {
	hasDN, hasAttr := false, false
	for _, line := range strings.Split(text, "\n") {
		l := strings.TrimSpace(strings.TrimRight(line, "\r"))
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		lower := strings.ToLower(l)
		if strings.HasPrefix(lower, "dn:") || strings.HasPrefix(lower, "dn::") {
			hasDN = true
		}
		if strings.HasPrefix(lower, "objectclass:") || strings.HasPrefix(lower, "samaccountname:") || strings.HasPrefix(lower, "memberof:") {
			hasAttr = true
		}
		if hasDN && hasAttr {
			return true
		}
	}
	return false
}

func (s *parserState) parseADJSON(root map[string]any, prefix string) error {
	source := root
	if nested, ok := root["ad"].(map[string]any); ok {
		// Merge nested AD object over top-level keys.
		merged := map[string]any{}
		for k, v := range root {
			merged[k] = v
		}
		for k, v := range nested {
			merged[k] = v
		}
		source = merged
	} else if nested, ok := root["active_directory"].(map[string]any); ok {
		merged := map[string]any{}
		for k, v := range root {
			merged[k] = v
		}
		for k, v := range nested {
			merged[k] = v
		}
		source = merged
	}
	lower := lowerMap(source)
	refBase := prefixOr(prefix, "ad")
	seenUsers := map[string]bool{}
	ensureUser := func(id, display string) error {
		if id == "" || seenUsers[id] {
			return nil
		}
		seenUsers[id] = true
		claim, _ := json.Marshal(map[string]any{
			"sam_account": display, "member_listed": true, "parser": adParserJSON,
		})
		return s.addFact(&pb.OfflineFact{
			EntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, AnchorType: "ad_user", AnchorValue: id,
			ClaimKey: "ad_user", ClaimValueJson: string(claim),
			TaintLevel: pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT, Verification: pb.Verification_VERIFICATION_INFERRED,
			SourceParser: adParserJSON, EvidenceRef: refBase + ":user:" + id,
		})
	}
	ensureGroup := func(id, display string) error {
		if id == "" {
			return nil
		}
		claim, _ := json.Marshal(map[string]any{"name": display, "member_listed": true, "parser": adParserJSON})
		return s.addFact(&pb.OfflineFact{
			EntityType: pb.EntityType_ENTITY_TYPE_GROUP, AnchorType: "ad_group", AnchorValue: id,
			ClaimKey: "ad_group", ClaimValueJson: string(claim),
			TaintLevel: pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT, Verification: pb.Verification_VERIFICATION_INFERRED,
			SourceParser: adParserJSON, EvidenceRef: refBase + ":group:" + id,
		})
	}
	groups := aiList(lower["groups"])
	if len(groups) > maxADCloudEntries {
		return errors.New("analyzer: AD group entry limit exceeded")
	}
	for idx, g := range groups {
		id, display := adGroupAnchor(g)
		if id == "" {
			continue
		}
		claim, _ := json.Marshal(map[string]any{
			"name": truncateStr(display, 256), "dn": truncateStr(mapString(g, "distinguishedname", "distinguished_name", "dn"), 512),
			"privileged": isPrivilegedADGroup(display), "parser": adParserJSON,
		})
		if err := s.addFact(&pb.OfflineFact{
			EntityType: pb.EntityType_ENTITY_TYPE_GROUP, AnchorType: "ad_group", AnchorValue: id,
			ClaimKey: "ad_group", ClaimValueJson: string(claim),
			TaintLevel: pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT, Verification: pb.Verification_VERIFICATION_INFERRED,
			SourceParser: adParserJSON, EvidenceRef: fmt.Sprintf("%s:groups:%d", refBase, idx),
		}); err != nil {
			return err
		}
	}
	users := aiList(lower["users"])
	if len(users) > maxADCloudEntries {
		return errors.New("analyzer: AD user entry limit exceeded")
	}
	for idx, u := range users {
		id, display := adUserAnchor(u)
		if id == "" {
			continue
		}
		dn := mapString(u, "distinguishedname", "distinguished_name", "dn")
		upn := mapString(u, "userprincipalname", "user_principal_name", "upn")
		groupsMemberOf := mapStrings(u["memberof"], maxADCloudLists)
		if grp := mapString(u, "memberof"); grp != "" && len(groupsMemberOf) == 0 {
			groupsMemberOf = mapStrings(grp, maxADCloudLists)
		}
		adminCount := parseIntSafe(numberString(u, "admincount", "admin_count"))
		privileged := adminCount > 0 || isPrivilegedADGroup(display) || containsAnyFold(display, "administrator", "admin")
		for _, grp := range groupsMemberOf {
			if isPrivilegedADGroup(grp) {
				privileged = true
			}
		}
		enabled, hasEnabled := mapBool(u, "enabled", "is_enabled")
		claim, _ := json.Marshal(map[string]any{
			"sam_account": truncateStr(display, 256), "upn": truncateStr(upn, 256),
			"distinguished_name": truncateStr(dn, 512), "display_name": truncateStr(mapString(u, "displayname", "display_name"), 256),
			"enabled": enabled, "enabled_present": hasEnabled, "admin_count": adminCount,
			"privileged": privileged, "groups": groupsMemberOf, "parser": adParserJSON,
		})
		if err := s.addFact(&pb.OfflineFact{
			EntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, AnchorType: "ad_user", AnchorValue: id,
			ClaimKey: "ad_user", ClaimValueJson: string(claim),
			TaintLevel: pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT, Verification: pb.Verification_VERIFICATION_INFERRED,
			SourceParser: adParserJSON, EvidenceRef: fmt.Sprintf("%s:users:%d", refBase, idx),
		}); err != nil {
			return err
		}
		seenUsers[id] = true
		for _, grp := range groupsMemberOf {
			gid := anchorValue(cnFromDN(grp))
			if gid == "" {
				continue
			}
			if err := ensureGroup(gid, cnFromDN(grp)); err != nil {
				return err
			}
			if err := s.addEdge(&pb.OfflineEdge{
				SrcEntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, SrcAnchorType: "ad_user", SrcAnchorValue: id,
				DstEntityType: pb.EntityType_ENTITY_TYPE_GROUP, DstAnchorType: "ad_group", DstAnchorValue: gid,
				EdgeType: pb.EdgeType_EDGE_TYPE_MEMBER_OF,
			}); err != nil {
				return err
			}
		}
		if err := s.extractADCredentials(u, pb.EntityType_ENTITY_TYPE_IDENTITY, "ad_user", id, adParserJSON, fmt.Sprintf("%s:users:%d", refBase, idx)); err != nil {
			return err
		}
	}
	// Group member lists (may reference users not present in users[]).
	for idx, g := range groups {
		gid, _ := adGroupAnchor(g)
		if gid == "" {
			continue
		}
		for mi, member := range aiList(g["members"]) {
			mid, mdisplay := adUserAnchor(member)
			if mid == "" {
				if raw := mapString(member, "dn", "distinguishedname", "name"); raw != "" {
					mid, mdisplay = anchorValue(cnFromDN(raw)), cnFromDN(raw)
				}
			}
			if mid == "" {
				continue
			}
			if err := ensureUser(mid, mdisplay); err != nil {
				return err
			}
			if err := s.addEdge(&pb.OfflineEdge{
				SrcEntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, SrcAnchorType: "ad_user", SrcAnchorValue: mid,
				DstEntityType: pb.EntityType_ENTITY_TYPE_GROUP, DstAnchorType: "ad_group", DstAnchorValue: gid,
				EdgeType: pb.EdgeType_EDGE_TYPE_MEMBER_OF,
			}); err != nil {
				return err
			}
			_ = mi
		}
		// Members may be plain strings in some exports.
		if members := mapStrings(g["members"], maxADCloudLists); len(members) > 0 && len(aiList(g["members"])) == 0 {
			for _, raw := range members {
				mid, mdisplay := anchorValue(cnFromDN(raw)), cnFromDN(raw)
				if mid == "" {
					continue
				}
				if err := ensureUser(mid, mdisplay); err != nil {
					return err
				}
				if err := s.addEdge(&pb.OfflineEdge{
					SrcEntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, SrcAnchorType: "ad_user", SrcAnchorValue: mid,
					DstEntityType: pb.EntityType_ENTITY_TYPE_GROUP, DstAnchorType: "ad_group", DstAnchorValue: gid,
					EdgeType: pb.EdgeType_EDGE_TYPE_MEMBER_OF,
				}); err != nil {
					return err
				}
			}
		}
		_ = idx
	}
	// Computers (bounded) become HOST entities.
	for idx, c := range aiList(lower["computers"]) {
		if idx >= maxADCloudEntries {
			return errors.New("analyzer: AD computer entry limit exceeded")
		}
		host := anchorValue(mapString(c, "dnshostname", "dns_host_name", "hostname", "name", "cn"))
		if host == "" {
			continue
		}
		claim, _ := json.Marshal(map[string]any{
			"host": host, "os": truncateStr(mapString(c, "operatingsystem", "operating_system", "os"), 128),
			"parser": adParserJSON,
		})
		if err := s.addFact(&pb.OfflineFact{
			EntityType: pb.EntityType_ENTITY_TYPE_HOST, AnchorType: "hostname", AnchorValue: host,
			ClaimKey: "ad_computer", ClaimValueJson: string(claim),
			TaintLevel: pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT, Verification: pb.Verification_VERIFICATION_INFERRED,
			SourceParser: adParserJSON, EvidenceRef: fmt.Sprintf("%s:computers:%d", refBase, idx),
		}); err != nil {
			return err
		}
	}
	return nil
}

func isPrivilegedADGroup(name string) bool {
	return containsAnyFold(name, "domain admins", "enterprise admins", "administrators", "schema admins", "account operators", "backup operators")
}

func containsAnyFold(s string, needles ...string) bool {
	ls := strings.ToLower(s)
	for _, n := range needles {
		if strings.Contains(ls, strings.ToLower(n)) {
			return true
		}
	}
	return false
}

func credentialFieldKind(field string) (string, bool) {
	switch strings.ToLower(field) {
	case "password", "passwd", "pwd", "userpassword", "unicodepwd", "secret", "credential", "client_secret", "clientsecret", "refresh_token":
		return "ad_password", true
	case "ntlm_hash", "ntlmhash", "lm_hash", "lmhash":
		return "ad_ntlm_hash", true
	case "laps_password", "ms-mcs-admpwd", "laps":
		return "ad_laps_password", true
	case "secret_access_key", "secretaccesskey", "aws_secret_access_key":
		return "cloud_secret_access_key", true
	case "session_token", "sessiontoken", "access_token", "accesstoken", "bearer_token", "token":
		return "cloud_session_token", true
	case "api_key", "apikey", "private_key", "privatekey":
		return "cloud_api_key", true
	}
	return "", false
}

func (s *parserState) extractADCredentials(m map[string]any, entity pb.EntityType, anchorType, anchorValue, parser, refBase string) error {
	fields := make([]string, 0, len(m))
	for k := range m {
		fields = append(fields, k)
	}
	// Sort for deterministic output.
	for i := 1; i < len(fields); i++ {
		for j := i; j > 0 && fields[j] < fields[j-1]; j-- {
			fields[j], fields[j-1] = fields[j-1], fields[j]
		}
	}
	for _, k := range fields {
		kind, ok := credentialFieldKind(k)
		if !ok {
			continue
		}
		val, ok := m[k].(string)
		if !ok || strings.TrimSpace(val) == "" {
			continue
		}
		fact := secretFact(kind, val, parser, refBase+":"+k)
		if err := s.addFact(fact); err != nil {
			return err
		}
		if anchorValue != "" {
			if err := s.addEdge(&pb.OfflineEdge{
				SrcEntityType: entity, SrcAnchorType: anchorType, SrcAnchorValue: anchorValue,
				DstEntityType: pb.EntityType_ENTITY_TYPE_SECRET, DstAnchorType: fact.AnchorType, DstAnchorValue: fact.AnchorValue,
				EdgeType: pb.EdgeType_EDGE_TYPE_VALID_ACCESS,
			}); err != nil {
				return err
			}
		}
	}
	// Nested credentials object (cloud SDK exports).
	if nested, ok := m["credentials"].(map[string]any); ok {
		lm := lowerMap(nested)
		credRef := refBase + ":credentials"
		if err := s.extractADCredentials(lm, entity, anchorType, anchorValue, parser, credRef); err != nil {
			return err
		}
	}
	return nil
}

func (s *parserState) parseCloudCredentialCSV(data []byte, prefix string) (string, bool, error) {
	reader := csv.NewReader(bytes.NewReader(data))
	reader.FieldsPerRecord = -1
	records, err := reader.ReadAll()
	if err != nil || len(records) < 2 {
		return "", false, nil
	}
	header := records[0]
	col := map[string]int{}
	for i, h := range header {
		col[strings.ToLower(strings.TrimSpace(h))] = i
	}
	_, okSecret := col["secret access key"]
	_, okKey := col["access key id"]
	if !okSecret && !okKey {
		return "", false, nil
	}
	if !okSecret {
		return "", false, nil
	}
	if len(records) > maxADCloudEntries+1 {
		return "cloud-credentials-csv", true, errors.New("analyzer: cloud credential CSV row limit exceeded")
	}
	userCol := -1
	for _, name := range []string{"user name", "user_name", "username", "user", "principal"} {
		if i, ok := col[name]; ok {
			userCol = i
			break
		}
	}
	refBase := prefixOr(prefix, "cloud-credentials.csv")
	for i := 1; i < len(records); i++ {
		row := records[i]
		get := func(idx int) string {
			if idx < 0 || idx >= len(row) {
				return ""
			}
			return strings.TrimSpace(row[idx])
		}
		user := get(userCol)
		secret := get(col["secret access key"])
		if user == "" {
			user = get(col["access key id"])
		}
		anchor := anchorValue(user)
		if anchor == "" {
			continue
		}
		claim, _ := json.Marshal(map[string]any{
			"provider": "aws", "principal_type": "iam_user", "name": truncateStr(user, 256),
			"privileged": false, "parser": cloudCSVParser,
		})
		if err := s.addFact(&pb.OfflineFact{
			EntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, AnchorType: "cloud_principal", AnchorValue: anchor,
			ClaimKey: "cloud_principal", ClaimValueJson: string(claim),
			TaintLevel: pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT, Verification: pb.Verification_VERIFICATION_INFERRED,
			SourceParser: cloudCSVParser, EvidenceRef: fmt.Sprintf("%s:row=%d", refBase, i+1),
		}); err != nil {
			return "cloud-credentials-csv", true, err
		}
		if secret != "" {
			fact := secretFact("aws_secret_access_key", secret, cloudCSVParser, fmt.Sprintf("%s:row=%d:secret", refBase, i+1))
			if err := s.addFact(fact); err != nil {
				return "cloud-credentials-csv", true, err
			}
			if err := s.addEdge(&pb.OfflineEdge{
				SrcEntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, SrcAnchorType: "cloud_principal", SrcAnchorValue: anchor,
				DstEntityType: pb.EntityType_ENTITY_TYPE_SECRET, DstAnchorType: fact.AnchorType, DstAnchorValue: fact.AnchorValue,
				EdgeType: pb.EdgeType_EDGE_TYPE_VALID_ACCESS,
			}); err != nil {
				return "cloud-credentials-csv", true, err
			}
		}
		if token := get(col["session token"]); token != "" {
			fact := secretFact("aws_session_token", token, cloudCSVParser, fmt.Sprintf("%s:row=%d:session", refBase, i+1))
			if err := s.addFact(fact); err != nil {
				return "cloud-credentials-csv", true, err
			}
			if err := s.addEdge(&pb.OfflineEdge{
				SrcEntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, SrcAnchorType: "cloud_principal", SrcAnchorValue: anchor,
				DstEntityType: pb.EntityType_ENTITY_TYPE_SECRET, DstAnchorType: fact.AnchorType, DstAnchorValue: fact.AnchorValue,
				EdgeType: pb.EdgeType_EDGE_TYPE_VALID_ACCESS,
			}); err != nil {
				return "cloud-credentials-csv", true, err
			}
		}
	}
	return "cloud-credentials-csv", true, nil
}

// --- LDIF ------------------------------------------------------------------

type ldifEntry struct {
	attrs map[string][]string
	raw   map[string][]string // base64-decoded values
}

func parseLDIF(text string, prefix string) ([]ldifEntry, error) {
	var entries []ldifEntry
	cur := ldifEntry{attrs: map[string][]string{}, raw: map[string][]string{}}
	flush := func() {
		if len(cur.attrs) > 0 {
			entries = append(entries, cur)
		}
		cur = ldifEntry{attrs: map[string][]string{}, raw: map[string][]string{}}
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			flush()
			if len(entries) > maxADCloudEntries {
				return nil, errors.New("analyzer: LDIF entry limit exceeded")
			}
			continue
		}
		if strings.HasPrefix(line, " ") && len(entries) >= 0 {
			// Folded continuation line; unsupported in bounded parser, skip.
			continue
		}
		idx := strings.Index(line, ":")
		if idx <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:idx]))
		val := line[idx+1:]
		isBase64 := false
		if strings.HasPrefix(val, ":") {
			isBase64 = true
			val = val[1:]
		}
		val = strings.TrimSpace(val)
		cur.attrs[key] = append(cur.attrs[key], truncateStr(val, 1024))
		cur.raw[key] = append(cur.raw[key], val)
		if isBase64 {
			if decoded, err := base64.StdEncoding.DecodeString(val); err == nil {
				cur.raw[key][len(cur.raw[key])-1] = string(decoded)
			}
		}
	}
	flush()
	if len(entries) > maxADCloudEntries {
		return nil, errors.New("analyzer: LDIF entry limit exceeded")
	}
	_ = prefix
	return entries, nil
}

func ldifGet(e ldifEntry, keys ...string) string {
	for _, k := range keys {
		if vals := e.attrs[k]; len(vals) > 0 {
			return vals[0]
		}
	}
	return ""
}

func ldifList(e ldifEntry, keys ...string) []string {
	out := []string{}
	for _, k := range keys {
		out = append(out, e.attrs[k]...)
	}
	return out
}

func hasAnyFold(list []string, needles ...string) bool {
	for _, item := range list {
		for _, n := range needles {
			if strings.EqualFold(strings.TrimSpace(item), n) {
				return true
			}
		}
	}
	return false
}

func (s *parserState) parseADLDIF(text, prefix string) error {
	entries, err := parseLDIF(text, prefix)
	if err != nil {
		return err
	}
	refBase := prefixOr(prefix, "ad.ldif")
	groupByDN := map[string]string{}
	userByDN := map[string]string{}
	ensureGroup := func(id, display string) error {
		if id == "" {
			return nil
		}
		claim, _ := json.Marshal(map[string]any{"name": truncateStr(display, 256), "member_listed": true, "parser": adParserLDIF})
		return s.addFact(&pb.OfflineFact{
			EntityType: pb.EntityType_ENTITY_TYPE_GROUP, AnchorType: "ad_group", AnchorValue: id,
			ClaimKey: "ad_group", ClaimValueJson: string(claim),
			TaintLevel: pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT, Verification: pb.Verification_VERIFICATION_INFERRED,
			SourceParser: adParserLDIF, EvidenceRef: refBase + ":group:" + id,
		})
	}
	ensureUser := func(id, display string) error {
		if id == "" {
			return nil
		}
		claim, _ := json.Marshal(map[string]any{"sam_account": truncateStr(display, 256), "member_listed": true, "parser": adParserLDIF})
		return s.addFact(&pb.OfflineFact{
			EntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, AnchorType: "ad_user", AnchorValue: id,
			ClaimKey: "ad_user", ClaimValueJson: string(claim),
			TaintLevel: pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT, Verification: pb.Verification_VERIFICATION_INFERRED,
			SourceParser: adParserLDIF, EvidenceRef: refBase + ":user:" + id,
		})
	}
	// First pass: materialize group facts and the DN->group-index map so user
	// memberOf references resolve to full group entities regardless of order.
	for idx, e := range entries {
		classes := ldifList(e, "objectclass")
		if !hasAnyFold(classes, "group", "groupofnames", "groupofuniquenames", "posixgroup") {
			continue
		}
		dn := ldifGet(e, "dn")
		sam := ldifGet(e, "samaccountname")
		id := anchorValue(firstNonEmpty(sam, mapStringFromAttrs(e, "cn"), dn))
		if id == "" {
			continue
		}
		name := firstNonEmpty(sam, mapStringFromAttrs(e, "cn"), cnFromDN(dn))
		groupByDN[strings.ToLower(dn)] = id
		claim, _ := json.Marshal(map[string]any{
			"name": truncateStr(name, 256), "dn": truncateStr(dn, 512), "privileged": isPrivilegedADGroup(name),
			"member_count": len(ldifList(e, "member", "uniquemember")), "parser": adParserLDIF,
		})
		if err := s.addFact(&pb.OfflineFact{
			EntityType: pb.EntityType_ENTITY_TYPE_GROUP, AnchorType: "ad_group", AnchorValue: id,
			ClaimKey: "ad_group", ClaimValueJson: string(claim),
			TaintLevel: pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT, Verification: pb.Verification_VERIFICATION_INFERRED,
			SourceParser: adParserLDIF, EvidenceRef: fmt.Sprintf("%s:entry=%d", refBase, idx+1),
		}); err != nil {
			return err
		}
	}
	for idx, e := range entries {
		classes := ldifList(e, "objectclass")
		dn := ldifGet(e, "dn")
		sam := ldifGet(e, "samaccountname")
		upn := ldifGet(e, "userprincipalname")
		isGroup := hasAnyFold(classes, "group", "groupofnames", "groupofuniquenames", "posixgroup")
		if isGroup {
			continue
		}
		isUser := hasAnyFold(classes, "user", "person", "inetorgperson", "computer", "organizationalperson") || sam != "" || upn != ""
		if !isUser {
			continue
		}
		id := anchorValue(firstNonEmpty(sam, upn, dn))
		display := firstNonEmpty(sam, upn, cnFromDN(dn))
		if id == "" {
			continue
		}
		uac := parseIntSafe(firstNonEmpty(ldifGet(e, "useraccountcontrol")))
		adminCount := parseIntSafe(firstNonEmpty(ldifGet(e, "admincount")))
		groups := ldifList(e, "memberof")
		privileged := adminCount > 0 || uac&2 == 0 && uac != 0 && isPrivilegedADGroup(display)
		for _, grp := range groups {
			if isPrivilegedADGroup(cnFromDN(grp)) {
				privileged = true
			}
		}
		claim, _ := json.Marshal(map[string]any{
			"sam_account": truncateStr(display, 256), "upn": truncateStr(upn, 256), "distinguished_name": truncateStr(dn, 512),
			"enabled": uac == 0 || uac&2 == 0, "admin_count": adminCount, "privileged": privileged,
			"groups": mapStrings(groups, maxADCloudLists), "parser": adParserLDIF,
		})
		if err := s.addFact(&pb.OfflineFact{
			EntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, AnchorType: "ad_user", AnchorValue: id,
			ClaimKey: "ad_user", ClaimValueJson: string(claim),
			TaintLevel: pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT, Verification: pb.Verification_VERIFICATION_INFERRED,
			SourceParser: adParserLDIF, EvidenceRef: fmt.Sprintf("%s:entry=%d", refBase, idx+1),
		}); err != nil {
			return err
		}
		if dn != "" {
			userByDN[strings.ToLower(strings.TrimSpace(dn))] = id
		}
		for _, grp := range groups {
			gid := groupByDN[strings.ToLower(strings.TrimSpace(grp))]
			if gid == "" {
				gid = anchorValue(cnFromDN(grp))
				if err := ensureGroup(gid, cnFromDN(grp)); err != nil {
					return err
				}
			}
			if gid == "" {
				continue
			}
			if err := s.addEdge(&pb.OfflineEdge{
				SrcEntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, SrcAnchorType: "ad_user", SrcAnchorValue: id,
				DstEntityType: pb.EntityType_ENTITY_TYPE_GROUP, DstAnchorType: "ad_group", DstAnchorValue: gid,
				EdgeType: pb.EdgeType_EDGE_TYPE_MEMBER_OF,
			}); err != nil {
				return err
			}
		}
		// Credentials: use raw decoded values for base64 LDIF attributes.
		for _, key := range []string{"userpassword", "unicodepwd", "ms-mcs-admpwd", "ntlmhash", "lmhash", "password", "secret"} {
			vals := e.raw[key]
			if len(vals) == 0 {
				continue
			}
			val := strings.TrimSpace(vals[0])
			if val == "" {
				continue
			}
			kind, _ := credentialFieldKind(key)
			if kind == "" || strings.HasPrefix(kind, "cloud_") {
				kind = "ad_password"
			}
			fact := secretFact(kind, val, adParserLDIF, fmt.Sprintf("%s:entry=%d:%s", refBase, idx+1, key))
			if err := s.addFact(fact); err != nil {
				return err
			}
			if err := s.addEdge(&pb.OfflineEdge{
				SrcEntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, SrcAnchorType: "ad_user", SrcAnchorValue: id,
				DstEntityType: pb.EntityType_ENTITY_TYPE_SECRET, DstAnchorType: fact.AnchorType, DstAnchorValue: fact.AnchorValue,
				EdgeType: pb.EdgeType_EDGE_TYPE_VALID_ACCESS,
			}); err != nil {
				return err
			}
		}
	}
	// Group membership edges from group entries.
	for idx, e := range entries {
		classes := ldifList(e, "objectclass")
		if !hasAnyFold(classes, "group", "groupofnames", "groupofuniquenames", "posixgroup") {
			continue
		}
		dn := ldifGet(e, "dn")
		sam := ldifGet(e, "samaccountname")
		gid := anchorValue(firstNonEmpty(sam, mapStringFromAttrs(e, "cn"), dn))
		if gid == "" {
			continue
		}
		for _, member := range ldifList(e, "member", "uniquemember") {
			mid := userByDN[strings.ToLower(strings.TrimSpace(member))]
			if mid == "" {
				mid = anchorValue(cnFromDN(member))
			}
			if mid == "" {
				continue
			}
			if err := ensureUser(mid, cnFromDN(member)); err != nil {
				return err
			}
			if err := s.addEdge(&pb.OfflineEdge{
				SrcEntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, SrcAnchorType: "ad_user", SrcAnchorValue: mid,
				DstEntityType: pb.EntityType_ENTITY_TYPE_GROUP, DstAnchorType: "ad_group", DstAnchorValue: gid,
				EdgeType: pb.EdgeType_EDGE_TYPE_MEMBER_OF,
			}); err != nil {
				return err
			}
		}
		_ = idx
	}
	return nil
}

func mapStringFromAttrs(e ldifEntry, key string) string {
	if vals := e.attrs[key]; len(vals) > 0 {
		return vals[0]
	}
	return ""
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// --- Cloud IAM JSON ---------------------------------------------------------

func cloudJSONProvider(lower map[string]any) (string, bool) {
	provider := ""
	if v, ok := lower["provider"].(string); ok {
		provider = strings.TrimSpace(v)
	}
	if v, ok := lower["cloud_provider"].(string); ok && provider == "" {
		provider = strings.TrimSpace(v)
	}
	if cloudVal, ok := lower["cloud"]; ok {
		if s, ok := cloudVal.(string); ok && provider == "" {
			provider = strings.TrimSpace(s)
		}
		if _, ok := cloudVal.(map[string]any); ok {
			if provider == "" {
				provider = "cloud"
			}
			return provider, true
		}
	}
	cloudKeys := []string{"iam_users", "iam_roles", "service_accounts", "role_bindings", "policy_bindings", "cloud_groups", "iam", "principals", "policies"}
	for _, key := range cloudKeys {
		if _, ok := lower[key]; ok {
			if provider == "" {
				provider = "cloud"
			}
			return provider, true
		}
	}
	// users[] with cloud-specific fields.
	for _, u := range aiList(lower["users"]) {
		if mapString(u, "arn", "role_arn", "access_key_id", "principal_id", "service_account_email", "policies", "roles") != "" {
			if provider == "" {
				provider = "cloud"
			}
			return provider, true
		}
		if _, ok := u["policies"]; ok {
			if provider == "" {
				provider = "cloud"
			}
			return provider, true
		}
	}
	if _, ok := lower["roles"]; ok {
		if _, alsoUsers := lower["users"]; alsoUsers {
			if provider == "" {
				provider = "cloud"
			}
			return provider, true
		}
	}
	return "", false
}

type cloudCollector struct {
	s        *parserState
	provider string
	refBase  string
	seenP    map[string]bool
	seenR    map[string]bool
	seenG    map[string]bool
	seenPol  map[string]bool
	seenCred map[string]bool
}

func (c *cloudCollector) principalAnchor(m map[string]any) (string, string) {
	id := firstNonEmpty(mapString(m, "arn", "role_arn", "principal_id", "principalid", "id", "service_account_email",
		"user_name", "username", "name", "email", "login", "principal", "member", "subject"), mapString(m, "policy_arn", "role"), mapString(m, "policy", "role"))
	name := firstNonEmpty(mapString(m, "name", "user_name", "username", "email", "login", "display_name", "displayname"), id)
	return anchorValue(id), name
}

func (c *cloudCollector) roleAnchor(m map[string]any) (string, string) {
	id := firstNonEmpty(mapString(m, "arn", "role_arn", "role_name", "rolename", "id", "name"), mapString(m, "role", "policy"))
	name := firstNonEmpty(mapString(m, "name", "role_name", "rolename"), id)
	return anchorValue(id), name
}

func (c *cloudCollector) ensureRole(id, display string) error {
	if id == "" || c.seenR[id] {
		return nil
	}
	c.seenR[id] = true
	claim, _ := json.Marshal(map[string]any{"provider": c.provider, "name": truncateStr(display, 256), "role_ref": true, "parser": cloudParser})
	return c.s.addFact(&pb.OfflineFact{
		EntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, AnchorType: "cloud_role", AnchorValue: id,
		ClaimKey: "cloud_role", ClaimValueJson: string(claim),
		TaintLevel: pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT, Verification: pb.Verification_VERIFICATION_INFERRED,
		SourceParser: cloudParser, EvidenceRef: c.refBase + ":role:" + id,
	})
}

func (c *cloudCollector) ensurePrincipal(id, display string) error {
	if id == "" || c.seenP[id] {
		return nil
	}
	c.seenP[id] = true
	claim, _ := json.Marshal(map[string]any{"provider": c.provider, "name": truncateStr(display, 256), "member_listed": true, "parser": cloudParser})
	return c.s.addFact(&pb.OfflineFact{
		EntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, AnchorType: "cloud_principal", AnchorValue: id,
		ClaimKey: "cloud_principal", ClaimValueJson: string(claim),
		TaintLevel: pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT, Verification: pb.Verification_VERIFICATION_INFERRED,
		SourceParser: cloudParser, EvidenceRef: c.refBase + ":principal:" + id,
	})
}

func (c *cloudCollector) ensureGroup(id, display string) error {
	if id == "" || c.seenG[id] {
		return nil
	}
	c.seenG[id] = true
	claim, _ := json.Marshal(map[string]any{"provider": c.provider, "name": truncateStr(display, 256), "parser": cloudParser})
	return c.s.addFact(&pb.OfflineFact{
		EntityType: pb.EntityType_ENTITY_TYPE_GROUP, AnchorType: "cloud_group", AnchorValue: id,
		ClaimKey: "cloud_group", ClaimValueJson: string(claim),
		TaintLevel: pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT, Verification: pb.Verification_VERIFICATION_INFERRED,
		SourceParser: cloudParser, EvidenceRef: c.refBase + ":group:" + id,
	})
}

func (c *cloudCollector) ensurePolicy(id, display string) error {
	if id == "" || c.seenPol[id] {
		return nil
	}
	c.seenPol[id] = true
	claim, _ := json.Marshal(map[string]any{"provider": c.provider, "name": truncateStr(display, 256), "parser": cloudParser})
	return c.s.addFact(&pb.OfflineFact{
		EntityType: pb.EntityType_ENTITY_TYPE_BUSINESS_ASSET, AnchorType: "cloud_policy", AnchorValue: id,
		ClaimKey: "cloud_policy", ClaimValueJson: string(claim),
		TaintLevel: pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT, Verification: pb.Verification_VERIFICATION_INFERRED,
		SourceParser: cloudParser, EvidenceRef: c.refBase + ":policy:" + id,
	})
}

func cloudPrivileged(m map[string]any) bool {
	if b, ok := mapBool(m, "is_admin", "admin", "administrator", "privileged"); ok && b {
		return true
	}
	for _, key := range []string{"policies", "policy", "permissions", "actions", "roles", "managed_policies"} {
		raw, ok := m[key]
		if !ok {
			continue
		}
		if s, ok := raw.(string); ok {
			if s == "*" || strings.Contains(s, ":*") || strings.Contains(strings.ToLower(s), "administrator") || strings.Contains(strings.ToLower(s), "owner") {
				return true
			}
		}
		for _, item := range mapStrings(raw, maxADCloudLists) {
			li := strings.ToLower(item)
			if item == "*" || strings.Contains(item, ":*") || strings.Contains(li, "administrator") || strings.Contains(li, "owner") || strings.Contains(li, "admin") {
				return true
			}
		}
		if arr, ok := raw.([]any); ok {
			for _, item := range arr {
				if mm, ok := item.(map[string]any); ok {
					lm := lowerMap(mm)
					if v, ok := lm["action"].(string); ok && (v == "*" || strings.Contains(v, "*")) {
						return true
					}
					if v, ok := lm["effect"].(string); ok && strings.EqualFold(v, "allow") {
						if act, ok := lm["action"]; ok {
							for _, a := range mapStrings(act, maxADCloudLists) {
								if a == "*" || strings.Contains(a, "*") {
									return true
								}
							}
						}
					}
				}
			}
		}
	}
	return false
}

func (s *parserState) parseCloudJSON(root map[string]any, provider, prefix string) error {
	c := &cloudCollector{
		s: s, provider: provider, refBase: prefixOr(prefix, "cloud-iam"),
		seenP: map[string]bool{}, seenR: map[string]bool{}, seenG: map[string]bool{},
		seenPol: map[string]bool{}, seenCred: map[string]bool{},
	}
	lower := lowerMap(root)
	// Build a normalized source map that also flattens nested provider objects
	// (e.g. {"aws": {...}, "cloud": {...}, "iam": {...}}).
	source := map[string]any{}
	merge := func(m map[string]any) {
		for k, v := range m {
			lk := strings.ToLower(k)
			if _, exists := source[lk]; !exists {
				source[lk] = v
			}
		}
	}
	for _, nestedKey := range []string{"cloud", "iam", "aws", "gcp", "azure", "provider"} {
		if nested, ok := lower[nestedKey].(map[string]any); ok {
			// Nested provider object budgets one level; copy its scalar provider if present.
			if c.provider == "cloud" {
				if p := mapString(lowerMap(nested), "provider", "name"); p != "" {
					c.provider = p
				}
			}
			merge(nested)
		}
	}
	merge(root)

	type principalEntry struct {
		kind string
		item map[string]any
	}
	var principals []principalEntry
	collectList := func(keys []string, kind string) error {
		for _, key := range keys {
			raw, ok := source[key]
			if !ok {
				continue
			}
			list := aiList(raw)
			if len(principals)+len(list) > maxADCloudEntries {
				return errors.New("analyzer: cloud principal entry limit exceeded")
			}
			for _, item := range list {
				principals = append(principals, principalEntry{kind: kind, item: item})
			}
		}
		return nil
	}
	if err := collectList([]string{"iam_users", "users", "principals", "users_list"}, "user"); err != nil {
		return err
	}
	if err := collectList([]string{"iam_roles", "roles", "service_accounts"}, "role"); err != nil {
		return err
	}
	// Pass 1: roles first so principals can link to full role facts.
	for _, entry := range principals {
		item := entry.item
		if entry.kind == "role" {
			id, display := c.roleAnchor(item)
			if id == "" {
				continue
			}
			policies := collectPolicyNames(item)
			privileged := cloudPrivileged(item)
			claim, _ := json.Marshal(map[string]any{
				"provider": c.provider, "principal_type": "role", "name": truncateStr(display, 256),
				"arn": truncateStr(mapString(item, "arn", "role_arn"), 512), "policies": policies,
				"privileged": privileged, "parser": cloudParser,
			})
			c.seenR[id] = true
			if err := s.addFact(&pb.OfflineFact{
				EntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, AnchorType: "cloud_role", AnchorValue: id,
				ClaimKey: "cloud_role", ClaimValueJson: string(claim),
				TaintLevel: pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT, Verification: pb.Verification_VERIFICATION_INFERRED,
				SourceParser: cloudParser, EvidenceRef: c.refBase + ":role:" + id,
			}); err != nil {
				return err
			}
			for _, pol := range policies {
				pid := anchorValue(pol)
				if pid == "" {
					continue
				}
				if err := c.ensurePolicy(pid, pol); err != nil {
					return err
				}
				if err := s.addEdge(&pb.OfflineEdge{
					SrcEntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, SrcAnchorType: "cloud_role", SrcAnchorValue: id,
					DstEntityType: pb.EntityType_ENTITY_TYPE_BUSINESS_ASSET, DstAnchorType: "cloud_policy", DstAnchorValue: pid,
					EdgeType: pb.EdgeType_EDGE_TYPE_VALID_ACCESS,
				}); err != nil {
					return err
				}
			}
			if err := c.extractCloudCredentials(item, pb.EntityType_ENTITY_TYPE_IDENTITY, "cloud_role", id, c.refBase+":role:"+id); err != nil {
				return err
			}
		}
	}
	// Pass 2: users/principals.
	for _, entry := range principals {
		if entry.kind != "user" {
			continue
		}
		item := entry.item
		id, display := c.principalAnchor(item)
		if id == "" {
			continue
		}
		policies := collectPolicyNames(item)
		roles := mapStrings(item["roles"], maxADCloudLists)
		groups := mapStrings(item["groups"], maxADCloudLists)
		privileged := cloudPrivileged(item)
		for _, role := range roles {
			if containsAnyFold(role, "admin", "owner") {
				privileged = true
			}
		}
		claim, _ := json.Marshal(map[string]any{
			"provider": c.provider, "principal_type": "user", "name": truncateStr(display, 256),
			"arn": truncateStr(mapString(item, "arn", "role_arn"), 512), "policies": policies,
			"roles": roles, "groups": groups, "privileged": privileged, "parser": cloudParser,
		})
		c.seenP[id] = true
		if err := s.addFact(&pb.OfflineFact{
			EntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, AnchorType: "cloud_principal", AnchorValue: id,
			ClaimKey: "cloud_principal", ClaimValueJson: string(claim),
			TaintLevel: pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT, Verification: pb.Verification_VERIFICATION_INFERRED,
			SourceParser: cloudParser, EvidenceRef: c.refBase + ":principal:" + id,
		}); err != nil {
			return err
		}
		for _, role := range roles {
			rid := anchorValue(role)
			if rid == "" {
				continue
			}
			if err := c.ensureRole(rid, role); err != nil {
				return err
			}
			if err := s.addEdge(&pb.OfflineEdge{
				SrcEntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, SrcAnchorType: "cloud_principal", SrcAnchorValue: id,
				DstEntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, DstAnchorType: "cloud_role", DstAnchorValue: rid,
				EdgeType: pb.EdgeType_EDGE_TYPE_VALID_ACCESS,
			}); err != nil {
				return err
			}
		}
		for _, grp := range groups {
			gid := anchorValue(grp)
			if gid == "" {
				continue
			}
			if err := c.ensureGroup(gid, grp); err != nil {
				return err
			}
			if err := s.addEdge(&pb.OfflineEdge{
				SrcEntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, SrcAnchorType: "cloud_principal", SrcAnchorValue: id,
				DstEntityType: pb.EntityType_ENTITY_TYPE_GROUP, DstAnchorType: "cloud_group", DstAnchorValue: gid,
				EdgeType: pb.EdgeType_EDGE_TYPE_MEMBER_OF,
			}); err != nil {
				return err
			}
		}
		for _, pol := range policies {
			pid := anchorValue(pol)
			if pid == "" {
				continue
			}
			if err := c.ensurePolicy(pid, pol); err != nil {
				return err
			}
			if err := s.addEdge(&pb.OfflineEdge{
				SrcEntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, SrcAnchorType: "cloud_principal", SrcAnchorValue: id,
				DstEntityType: pb.EntityType_ENTITY_TYPE_BUSINESS_ASSET, DstAnchorType: "cloud_policy", DstAnchorValue: pid,
				EdgeType: pb.EdgeType_EDGE_TYPE_VALID_ACCESS,
			}); err != nil {
				return err
			}
		}
		if err := c.extractCloudCredentials(item, pb.EntityType_ENTITY_TYPE_IDENTITY, "cloud_principal", id, c.refBase+":principal:"+id); err != nil {
			return err
		}
	}
	// Pass 3: bindings and policy resources.
	for _, key := range []string{"role_bindings", "policy_bindings"} {
		bindings := aiList(source[key])
		if len(bindings) > maxADCloudEntries {
			return errors.New("analyzer: cloud binding entry limit exceeded")
		}
		for _, b := range bindings {
			pid, pdisplay := c.principalAnchor(b)
			if pid == "" {
				continue
			}
			if err := c.ensurePrincipal(pid, pdisplay); err != nil {
				return err
			}
			roleID, roleName := c.roleAnchor(b)
			if roleID != "" {
				if err := c.ensureRole(roleID, roleName); err != nil {
					return err
				}
				if err := s.addEdge(&pb.OfflineEdge{
					SrcEntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, SrcAnchorType: "cloud_principal", SrcAnchorValue: pid,
					DstEntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, DstAnchorType: "cloud_role", DstAnchorValue: roleID,
					EdgeType: pb.EdgeType_EDGE_TYPE_VALID_ACCESS,
				}); err != nil {
					return err
				}
			}
			for _, pol := range collectPolicyNames(b) {
				polID := anchorValue(pol)
				if polID == "" {
					continue
				}
				if err := c.ensurePolicy(polID, pol); err != nil {
					return err
				}
				if err := s.addEdge(&pb.OfflineEdge{
					SrcEntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, SrcAnchorType: "cloud_principal", SrcAnchorValue: pid,
					DstEntityType: pb.EntityType_ENTITY_TYPE_BUSINESS_ASSET, DstAnchorType: "cloud_policy", DstAnchorValue: polID,
					EdgeType: pb.EdgeType_EDGE_TYPE_VALID_ACCESS,
				}); err != nil {
					return err
				}
			}
		}
	}
	for _, pol := range aiList(source["policies"]) {
		id := anchorValue(firstNonEmpty(mapString(pol, "arn", "policy_arn", "id", "name"), mapString(pol, "policy")))
		if id == "" {
			continue
		}
		display := firstNonEmpty(mapString(pol, "name", "policy_name"), id)
		if err := c.ensurePolicy(id, display); err != nil {
			return err
		}
	}
	// Top-level cloud groups.
	groupsRaw, _ := source["cloud_groups"].([]any)
	for idx, raw := range groupsRaw {
		if idx >= maxADCloudEntries {
			return errors.New("analyzer: cloud group entry limit exceeded")
		}
		gm, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		gl := lowerMap(gm)
		gid := anchorValue(firstNonEmpty(mapString(gl, "id", "name", "arn", "group_name"), mapString(gl, "group")))
		if gid == "" {
			continue
		}
		if err := c.ensureGroup(gid, firstNonEmpty(mapString(gl, "name"), gid)); err != nil {
			return err
		}
		for _, member := range mapStrings(gl["members"], maxADCloudLists) {
			mid := anchorValue(member)
			if mid == "" {
				continue
			}
			if err := c.ensurePrincipal(mid, member); err != nil {
				return err
			}
			if err := s.addEdge(&pb.OfflineEdge{
				SrcEntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, SrcAnchorType: "cloud_principal", SrcAnchorValue: mid,
				DstEntityType: pb.EntityType_ENTITY_TYPE_GROUP, DstAnchorType: "cloud_group", DstAnchorValue: gid,
				EdgeType: pb.EdgeType_EDGE_TYPE_MEMBER_OF,
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

func collectPolicyNames(item map[string]any) []string {
	out := []string{}
	for _, key := range []string{"policies", "policy", "managed_policies", "permissions", "roles"} {
		raw, ok := item[key]
		if !ok {
			continue
		}
		for _, name := range mapStrings(raw, maxADCloudLists) {
			if len(out) >= maxADCloudLists {
				break
			}
			dup := false
			for _, existing := range out {
				if existing == name {
					dup = true
					break
				}
			}
			if !dup {
				out = append(out, name)
			}
		}
	}
	return out
}

func (c *cloudCollector) extractCloudCredentials(m map[string]any, entity pb.EntityType, anchorType, anchorVal, refBase string) error {
	fields := make([]string, 0, len(m))
	for k := range m {
		fields = append(fields, k)
	}
	for i := 1; i < len(fields); i++ {
		for j := i; j > 0 && fields[j] < fields[j-1]; j-- {
			fields[j], fields[j-1] = fields[j-1], fields[j]
		}
	}
	for _, k := range fields {
		if k == "credentials" {
			if nested, ok := m[k].(map[string]any); ok {
				if err := c.extractCloudCredentials(lowerMap(nested), entity, anchorType, anchorVal, refBase+":credentials"); err != nil {
					return err
				}
			}
			continue
		}
		kind, ok := credentialFieldKind(k)
		if !ok {
			continue
		}
		if !strings.HasPrefix(kind, "cloud_") {
			switch strings.ToLower(k) {
			case "password", "passwd", "pwd", "secret", "credential", "client_secret", "clientsecret", "refresh_token":
				kind = "cloud_secret"
			default:
				continue
			}
		}
		val, ok := m[k].(string)
		if !ok || strings.TrimSpace(val) == "" {
			continue
		}
		fact := secretFact(kind, val, cloudParser, refBase+":"+k)
		if c.seenCred[fact.AnchorValue] {
			continue
		}
		c.seenCred[fact.AnchorValue] = true
		if err := c.s.addFact(fact); err != nil {
			return err
		}
		if anchorVal != "" {
			if err := c.s.addEdge(&pb.OfflineEdge{
				SrcEntityType: entity, SrcAnchorType: anchorType, SrcAnchorValue: anchorVal,
				DstEntityType: pb.EntityType_ENTITY_TYPE_SECRET, DstAnchorType: fact.AnchorType, DstAnchorValue: fact.AnchorValue,
				EdgeType: pb.EdgeType_EDGE_TYPE_VALID_ACCESS,
			}); err != nil {
				return err
			}
		}
	}
	return nil
}
