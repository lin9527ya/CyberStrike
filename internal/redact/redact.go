// Package redact implements the M6 bidirectional semantic-preserving redaction
// map and taint fencing. It keeps a project-level monotonic mapping so the
// same real entity always projects to the same synthetic token across restarts
// and model switches, and it rejects hallucinated synthetic tokens on restore.
package redact

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
)

type Mode string

const (
	ModeSemantic Mode = "SEMANTIC_BALANCED"
	ModeParanoid Mode = "PARANOID_BLIND"
	ModeStrict   Mode = "STRICT_LOCAL"
)

// ErrUnmappedToken is returned whenever a model/hallucinated synthetic token
// has no entry in the project mapping. Callers must treat this as a hard
// rejection and roll back the whole inbound tool call.
var ErrUnmappedToken = errors.New("E_UNMAPPED_REDACTION_TOKEN")

func ParseMode(s string) (Mode, error) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "", "SEMANTIC_BALANCED", "SEMANTIC", "BALANCED":
		return ModeSemantic, nil
	case "PARANOID_BLIND", "PARANOID", "BLIND":
		return ModeParanoid, nil
	case "STRICT_LOCAL", "STRICT":
		return ModeStrict, nil
	default:
		return "", fmt.Errorf("redact: unknown mode %q", s)
	}
}

type persistedMap struct {
	Version   int               `json:"version"`
	Mode      string            `json:"mode"`
	OrigToSyn map[string]string `json:"orig_to_syn"`
	SynToOrig map[string]string `json:"syn_to_orig"`
	Counters  map[string]int    `json:"counters"`
	IP24      map[string]string `json:"ip24"` // original /24 base -> synthetic /24 base
}

// Redactor owns the append-only mapping. The map is persisted locally with
// 0600 permissions (never uploaded; Tier 1 secrets are only referenced by
// handle and never stored here).
type Redactor struct {
	mu        sync.Mutex
	path      string
	mode      Mode
	key       []byte
	origToSyn map[string]string
	synToOrig map[string]string
	counters  map[string]int
	ip24      map[string]string
}

var redactSealedMagic = []byte("CSREDACT1")

func sealState(key, plaintext []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := append([]byte(nil), redactSealedMagic...)
	out = append(out, nonce...)
	return aead.Seal(out, nonce, plaintext, redactSealedMagic), nil
}

func openSealedState(key, sealed []byte) ([]byte, error) {
	if len(sealed) < len(redactSealedMagic)+chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead {
		return nil, errors.New("sealed state too short")
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	body := sealed[len(redactSealedMagic):]
	nonce := body[:chacha20poly1305.NonceSizeX]
	return aead.Open(nil, nonce, body[chacha20poly1305.NonceSizeX:], redactSealedMagic)
}

// Open loads or creates a redactor backed by path. An empty path keeps the
// mapping in memory only (tests/embedding).
func Open(path string, mode Mode) (*Redactor, error) {
	return OpenWithKey(path, mode, nil)
}

// OpenWithKey loads or creates a redactor backed by path, sealing the mapping
// file at rest with XChaCha20-Poly1305 when key is non-nil (32 bytes). The
// sealed format starts with "CSREDACT1" and is decrypted before JSON parsing;
// legacy plaintext mapping files remain readable when no key is configured.
func OpenWithKey(path string, mode Mode, key []byte) (*Redactor, error) {
	if mode == "" {
		mode = ModeSemantic
	}
	if key != nil && len(key) != chacha20poly1305.KeySize {
		return nil, errors.New("redact: key must be 32 bytes")
	}
	r := &Redactor{
		path: path, mode: mode, key: append([]byte(nil), key...),
		origToSyn: map[string]string{}, synToOrig: map[string]string{},
		counters: map[string]int{}, ip24: map[string]string{},
	}
	if path == "" {
		return r, nil
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	if len(r.key) > 0 && bytes.HasPrefix(raw, redactSealedMagic) {
		plain, derr := openSealedState(r.key, raw)
		if derr != nil {
			return nil, fmt.Errorf("redact: decrypt mapping file: %w", derr)
		}
		raw = plain
	}
	var pm persistedMap
	if err := json.Unmarshal(raw, &pm); err != nil {
		return nil, fmt.Errorf("redact: corrupt mapping file: %w", err)
	}
	if pm.OrigToSyn != nil {
		r.origToSyn = pm.OrigToSyn
	}
	if pm.SynToOrig != nil {
		r.synToOrig = pm.SynToOrig
	}
	if pm.Counters != nil {
		r.counters = pm.Counters
	}
	if pm.IP24 != nil {
		r.ip24 = pm.IP24
	}
	if mode == "" && pm.Mode != "" {
		r.mode = Mode(pm.Mode)
	}
	return r, nil
}

func (r *Redactor) Mode() Mode {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.mode
}

func (r *Redactor) SetMode(m Mode) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.mode = m
}

func (r *Redactor) saveLocked() error {
	if r.path == "" {
		return nil
	}
	pm := persistedMap{
		Version: 1, Mode: string(r.mode),
		OrigToSyn: r.origToSyn, SynToOrig: r.synToOrig,
		Counters: r.counters, IP24: r.ip24,
	}
	raw, err := json.MarshalIndent(pm, "", "  ")
	if err != nil {
		return err
	}
	if len(r.key) > 0 {
		raw, err = sealState(r.key, raw)
		if err != nil {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Dir(r.path), 0o700); err != nil {
		return err
	}
	tmp := r.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, r.path)
}

func (r *Redactor) next(kind string) int {
	r.counters[kind]++
	return r.counters[kind]
}

func roleTokens(s string, mode Mode) []string {
	if mode == ModeParanoid {
		return nil
	}
	norm := strings.ToLower(s)
	repo := strings.NewReplacer("-", " ", "_", " ", ".", " ")
	norm = repo.Replace(norm)
	allowed := []string{
		"fin", "db", "web", "app", "dc", "ad", "sql", "dev", "prod", "backup", "mail",
		"vpn", "jump", "bastion", "log", "api", "cache", "mq", "k8s", "git", "ci",
		"docker", "file", "print", "dns", "dhcp", "admin", "root", "svc", "service",
		"ops", "deploy", "jenkins", "ansible", "dba", "guest", "user", "usr",
	}
	var hits []roleHit
	for _, key := range allowed {
		if idx := strings.Index(norm, key); idx >= 0 {
			hits = append(hits, roleHit{key: key, pos: idx, length: len(key)})
		}
	}
	sortHits(hits)
	var out []string
	var used []roleHit
	for _, h := range hits {
		overlap := false
		for _, u := range used {
			if h.pos < u.pos+u.length && u.pos < h.pos+h.length {
				overlap = true
				break
			}
		}
		if overlap {
			continue
		}
		used = append(used, h)
		out = append(out, strings.ToUpper(h.key))
		if len(out) == 3 {
			break
		}
	}
	return out
}

type roleHit struct {
	key    string
	pos    int
	length int
}

func sortHits(hits []roleHit) {
	// small insertion sort (keeps the file's imports minimal and deterministic)
	for i := 1; i < len(hits); i++ {
		cur := hits[i]
		j := i - 1
		for j >= 0 && (hits[j].pos > cur.pos ||
			(hits[j].pos == cur.pos && (hits[j].length < cur.length ||
				(hits[j].length == cur.length && hits[j].key > cur.key)))) {
			hits[j+1] = hits[j]
			j--
		}
		hits[j+1] = cur
	}
}

func (r *Redactor) projectHostLocked(original string) (string, error) {
	raw := strings.TrimSpace(original)
	host := strings.ToLower(raw)
	if host == "" {
		return "", errors.New("redact: empty hostname")
	}
	fullKey := "H:" + host
	if v, ok := r.origToSyn[fullKey]; ok {
		return v, nil
	}
	short, domain := host, ""
	if idx := strings.IndexByte(host, '.'); idx > 0 {
		short, domain = host[:idx], host[idx+1:]
	}
	shortKey := "H:" + short
	shortSyn, ok := r.origToSyn[shortKey]
	if !ok {
		n := r.next("HOST")
		role := "HOST"
		if r.mode != ModeParanoid {
			if toks := roleTokens(short, r.mode); len(toks) > 0 {
				role = strings.Join(toks, "_")
			}
		}
		shortSyn = fmt.Sprintf("H_%s_%03d", role, n)
		r.origToSyn[shortKey] = shortSyn
		if _, exists := r.synToOrig[shortSyn]; !exists {
			r.synToOrig[shortSyn] = short
		}
	}
	if domain == "" {
		if !ok {
			if err := r.saveLocked(); err != nil {
				return "", err
			}
		}
		return shortSyn, nil
	}
	dom, err := r.projectDomainLocked(domain)
	if err != nil {
		return "", err
	}
	syn := shortSyn + "." + dom
	r.origToSyn[fullKey] = syn
	r.synToOrig[syn] = raw
	if err := r.saveLocked(); err != nil {
		return "", err
	}
	return syn, nil
}
func (r *Redactor) projectUserLocked(original string) (string, error) {
	key := "U:" + strings.ToLower(strings.TrimSpace(original))
	if v, ok := r.origToSyn[key]; ok {
		return v, nil
	}
	user := strings.TrimSpace(original)
	if user == "" {
		return "", errors.New("redact: empty username")
	}
	n := r.next("USER")
	role := "USER"
	if r.mode != ModeParanoid {
		if toks := roleTokens(user, r.mode); len(toks) > 0 {
			role = strings.Join(toks, "_")
		}
	}
	syn := fmt.Sprintf("U_%s_%03d", role, n)
	r.origToSyn[key] = syn
	r.synToOrig[syn] = user
	if err := r.saveLocked(); err != nil {
		return "", err
	}
	return syn, nil
}

func (r *Redactor) projectDomainLocked(original string) (string, error) {
	dom := strings.ToLower(strings.TrimSpace(original))
	if dom == "" {
		return "", errors.New("redact: empty domain")
	}
	key := "D:" + dom
	if v, ok := r.origToSyn[key]; ok {
		return v, nil
	}
	n := r.next("DOMAIN")
	syn := fmt.Sprintf("dom%d.local", n)
	r.origToSyn[key] = syn
	r.synToOrig[syn] = dom
	if err := r.saveLocked(); err != nil {
		return "", err
	}
	return syn, nil
}

func (r *Redactor) projectHandleLocked(kind, original string) (string, error) {
	key := kind + ":" + strings.TrimSpace(original)
	if v, ok := r.origToSyn[key]; ok {
		return v, nil
	}
	n := r.next(kind)
	syn := fmt.Sprintf("%s_%03d", kind, n)
	r.origToSyn[key] = syn
	r.synToOrig[syn] = strings.TrimSpace(original)
	if err := r.saveLocked(); err != nil {
		return "", err
	}
	return syn, nil
}

// ProjectHostname maps a Tier-2 hostname to a role-preserving synthetic token.
func (r *Redactor) ProjectHostname(host string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.projectHostLocked(host)
}

// ProjectUsername maps a Tier-2 identity name.
func (r *Redactor) ProjectUsername(user string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.projectUserLocked(user)
}

// ProjectDomain maps a Tier-2 domain.
func (r *Redactor) ProjectDomain(domain string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.projectDomainLocked(domain)
}

// ProjectSession maps an execution anchor to SESS_NNN.
func (r *Redactor) ProjectSession(sessionID string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.projectHandleLocked("SESS", sessionID)
}

// ProjectSecretHandle maps a Tier-1 vault reference to SREF_NNN. Callers must
// never pass plaintext secrets here; only opaque vault/secret references.
func (r *Redactor) ProjectSecretHandle(ref string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.projectHandleLocked("SREF", ref)
}

func (r *Redactor) projectIPLocked(original string) (string, error) {
	ip := net.ParseIP(strings.TrimSpace(original))
	if ip == nil {
		return "", fmt.Errorf("redact: invalid IP %q", original)
	}
	v4 := ip.To4()
	if v4 == nil {
		return "", fmt.Errorf("redact: IPv6 mapping not supported for %q", original)
	}
	key := "IP:" + v4.String()
	if v, ok := r.origToSyn[key]; ok {
		return v, nil
	}
	prefix := fmt.Sprintf("%d.%d.%d", v4[0], v4[1], v4[2])
	synPrefix, ok := r.ip24[prefix]
	if !ok {
		idx := r.next("IP24")
		// 198.18.0.0/15 contains 512 /24 blocks.
		idx = idx - 1
		if idx >= 512 {
			return "", errors.New("redact: IPv4 synthetic pool exhausted")
		}
		synPrefix = fmt.Sprintf("198.%d.%d", 18+idx/256, idx%256)
		r.ip24[prefix] = synPrefix
	}
	syn := fmt.Sprintf("%s.%d", synPrefix, v4[3])
	r.origToSyn[key] = syn
	r.synToOrig[syn] = v4.String()
	if err := r.saveLocked(); err != nil {
		return "", err
	}
	return syn, nil
}

// ProjectIP maps a Tier-3 IPv4 address into 198.18.0.0/15 while preserving
// the /24 subnet membership and the last octet.
func (r *Redactor) ProjectIP(ip string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.projectIPLocked(ip)
}

// ProjectCIDR maps an IPv4 CIDR. Prefixes /24 and longer preserve the host
// bits and map the containing /24 block; shorter prefixes are rejected to
// avoid claiming topology fidelity they cannot provide.
func (r *Redactor) ProjectCIDR(cidr string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.projectCIDRLocked(cidr)
}

func (r *Redactor) projectCIDRLocked(cidr string) (string, error) {
	ip, network, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil || ip.To4() == nil {
		return "", fmt.Errorf("redact: invalid IPv4 CIDR %q", cidr)
	}
	ones, bits := network.Mask.Size()
	if bits != 32 || ones < 24 {
		return "", fmt.Errorf("redact: CIDR prefix /%d is too broad for semantic mapping", ones)
	}
	key := "CIDR:" + network.String()
	if v, ok := r.origToSyn[key]; ok {
		return v, nil
	}
	v4 := network.IP.To4()
	prefix := fmt.Sprintf("%d.%d.%d", v4[0], v4[1], v4[2])
	synPrefix, ok := r.ip24[prefix]
	if !ok {
		idx := r.next("IP24") - 1
		if idx >= 512 {
			return "", errors.New("redact: IPv4 synthetic pool exhausted")
		}
		synPrefix = fmt.Sprintf("198.%d.%d", 18+idx/256, idx%256)
		r.ip24[prefix] = synPrefix
	}
	synIP := make(net.IP, 4)
	copy(synIP, net.ParseIP(synPrefix+".0").To4())
	// Preserve host bits below /24 and set the network mask bits.
	mask := net.CIDRMask(ones, 32)
	for i := 0; i < 4; i++ {
		synIP[i] = (synIP[i] & mask[i]) | (v4[i] & ^mask[i])
	}
	if ones <= 24 {
		// For /24 exactly, network is the synthetic /24 base.
		copy(synIP, net.ParseIP(synPrefix+".0").To4())
	}
	syn := fmt.Sprintf("%s/%d", synIP.String(), ones)
	r.origToSyn[key] = syn
	r.synToOrig[syn] = network.String()
	if err := r.saveLocked(); err != nil {
		return "", err
	}
	return syn, nil
}

var tokenRE = regexp.MustCompile(`\b(?:[HU]_[A-Z0-9_]+_\d{3,}(?:\.dom\d+\.local)?|(?:SREF|SESS)_\d{3,}|dom\d+\.local|198\.1[89]\.\d{1,3}\.\d{1,3}(?:/\d{1,2})?)\b`)

var (
	ipv4CIDRRE  = regexp.MustCompile(`^(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}`)
	ipv4RE      = regexp.MustCompile(`^(?:\d{1,3}\.){3}\d{1,3}`)
	fqdnRE      = regexp.MustCompile(`^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\.?`)
	synDomainRE = regexp.MustCompile(`^dom\d+\.local$`)
)

func isWordByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_'
}

func isSyntheticIPv4(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	return v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)
}

func (r *Redactor) projectCIDRForTextLocked(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	ip, network, err := net.ParseCIDR(raw)
	if err != nil || ip.To4() == nil {
		return "", false
	}
	if syn, err := r.projectCIDRLocked(raw); err == nil {
		return syn, true
	}
	ones, _ := network.Mask.Size()
	key := "CIDR_BROAD:" + network.String()
	if v, ok := r.origToSyn[key]; ok {
		return v, true
	}
	synIP, err := r.projectIPLocked(network.IP.String())
	if err != nil {
		return "", false
	}
	syn := fmt.Sprintf("%s/%d", synIP, ones)
	r.origToSyn[key] = syn
	r.synToOrig[syn] = network.String()
	_ = r.saveLocked()
	return syn, true
}

func replaceWithBoundaries(s, old, replacement string) string {
	if old == "" || !strings.Contains(strings.ToLower(s), strings.ToLower(old)) && !strings.Contains(s, old) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if i+len(old) <= len(s) && strings.EqualFold(s[i:i+len(old)], old) {
			startOK := i == 0 || !isWordByte(s[i-1])
			end := i + len(old)
			endOK := end >= len(s) || !isWordByte(s[end])
			if startOK && endOK {
				b.WriteString(replacement)
				i = end
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// ProjectText replaces already-mapped real values inside free-form text with
// their registered synthetic tokens using identifier boundaries (longest real
// value first). Unmapped IPv4/CIDR/FQDNs are dynamically mapped into the same
// reversible synthetic namespace so raw target identifiers do not escape
// through free-form untrusted payloads.
func (r *Redactor) ProjectText(s string) string {
	if s == "" {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	type pair struct{ orig, syn string }
	var pairs []pair
	for syn, orig := range r.synToOrig {
		if len(orig) >= 3 && syn != "" && syn != orig {
			pairs = append(pairs, pair{orig: orig, syn: syn})
		}
	}
	// Longest originals first to avoid partial replacements (e.g. db vs db01).
	sort.SliceStable(pairs, func(i, j int) bool {
		if len(pairs[i].orig) != len(pairs[j].orig) {
			return len(pairs[i].orig) > len(pairs[j].orig)
		}
		return pairs[i].orig < pairs[j].orig
	})
	for _, pr := range pairs {
		s = replaceWithBoundaries(s, pr.orig, pr.syn)
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		remaining := s[i:]
		// Never re-project already synthetic tokens.
		if loc := tokenRE.FindStringIndex(remaining); loc != nil && loc[0] == 0 {
			b.WriteString(remaining[:loc[1]])
			i += loc[1]
			continue
		}
		// Unmapped IPv4 CIDR.
		if loc := ipv4CIDRRE.FindStringIndex(remaining); loc != nil {
			end := i + loc[1]
			if end >= len(s) || !isWordByte(s[end]) {
				candidate := remaining[:loc[1]]
				if _, _, err := net.ParseCIDR(candidate); err == nil {
					if syn, ok := r.projectCIDRForTextLocked(candidate); ok {
						b.WriteString(syn)
					} else {
						b.WriteString("[REDACTED_CIDR]")
					}
					i = end
					continue
				}
			}
		}
		// Unmapped IPv4 address.
		if loc := ipv4RE.FindStringIndex(remaining); loc != nil {
			end := i + loc[1]
			if end >= len(s) || !isWordByte(s[end]) {
				candidate := remaining[:loc[1]]
				if ip := net.ParseIP(candidate); ip != nil && ip.To4() != nil {
					if syn, ok := r.origToSyn["IP:"+ip.To4().String()]; ok {
						b.WriteString(syn)
						i = end
						continue
					}
					if isSyntheticIPv4(ip) {
						b.WriteString(candidate)
						i = end
						continue
					}
					if syn, err := r.projectIPLocked(candidate); err == nil {
						b.WriteString(syn)
					} else {
						b.WriteString("[REDACTED_IP]")
					}
					i = end
					continue
				}
			}
		}
		// Unmapped FQDN / domain.
		if loc := fqdnRE.FindStringIndex(remaining); loc != nil {
			token := remaining[:loc[1]]
			hasTrailingDot := strings.HasSuffix(token, ".")
			core := strings.TrimSuffix(token, ".")
			end := i + loc[1]
			if end >= len(s) || !isWordByte(s[end]) {
				if synDomainRE.MatchString(core) {
					b.WriteString(token)
					i = end
					continue
				}
				if syn, ok := r.origToSyn["H:"+strings.ToLower(core)]; ok {
					b.WriteString(syn)
					if hasTrailingDot {
						b.WriteByte('.')
					}
					i = end
					continue
				}
				if syn, err := r.projectHostLocked(core); err == nil {
					b.WriteString(syn)
					if hasTrailingDot {
						b.WriteByte('.')
					}
				} else {
					b.WriteString("[REDACTED_HOST]")
				}
				i = end
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// RestoreText replaces registered synthetic tokens with their originals and
// rejects any synthetic-looking token that is absent from the map.
func (r *Redactor) RestoreText(s string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var firstErr error
	out := tokenRE.ReplaceAllStringFunc(s, func(tok string) string {
		if firstErr != nil {
			return tok
		}
		if orig, ok := r.synToOrig[tok]; ok {
			return orig
		}
		// Exact full-FQDN token failed; allow separately mapped host + domain.
		if idx := strings.IndexByte(tok, '.'); idx > 0 && strings.HasSuffix(tok, ".local") {
			host, dom := tok[:idx], tok[idx+1:]
			oh, ok1 := r.synToOrig[host]
			od, ok2 := r.synToOrig[dom]
			if ok1 && ok2 {
				return oh + "." + od
			}
		}
		firstErr = fmt.Errorf("%w: %s", ErrUnmappedToken, tok)
		return tok
	})
	if firstErr != nil {
		return "", firstErr
	}
	return out, nil
}

// RestoreJSON restores all string values in a JSON document via an AST-aware
// walk (JSON keys are never rewritten). It is atomic: any unmapped synthetic
// token aborts the whole payload and returns no partial output.
func (r *Redactor) RestoreJSON(schemaJSON string, data []byte) ([]byte, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("redact: empty JSON")
	}
	var root any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil {
		return nil, fmt.Errorf("redact: invalid JSON: %w", err)
	}
	restored, err := r.restoreValue(root)
	if err != nil {
		return nil, err
	}
	out, err := json.Marshal(restored)
	if err != nil {
		return nil, err
	}
	// Re-validate against the supplied schema when available.
	if strings.TrimSpace(schemaJSON) != "" {
		if err := ValidateJSONSchema([]byte(schemaJSON), out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (r *Redactor) restoreValue(v any) (any, error) {
	switch x := v.(type) {
	case string:
		return r.RestoreText(x)
	case []any:
		out := make([]any, len(x))
		for i := range x {
			rv, err := r.restoreValue(x[i])
			if err != nil {
				return nil, err
			}
			out[i] = rv
		}
		return out, nil
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, vv := range x {
			rv, err := r.restoreValue(vv)
			if err != nil {
				return nil, err
			}
			out[k] = rv
		}
		return out, nil
	default:
		return v, nil
	}
}

// GenerateFenceToken returns a cryptographic random boundary token.
func GenerateFenceToken() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// ValidateJSONSchema validates a conservative JSON Schema subset used by
// capability params_schema and MCP inputSchema.
func ValidateJSONSchema(schemaJSON, data []byte) error {
	var schema map[string]any
	if err := json.Unmarshal(schemaJSON, &schema); err != nil {
		return fmt.Errorf("schema: invalid schema JSON: %w", err)
	}
	var root any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil {
		return fmt.Errorf("schema: invalid params JSON: %w", err)
	}
	return validateNode(schema, root, "$")
}

func validateNode(schema map[string]any, v any, path string) error {
	if enum, ok := schema["enum"].([]any); ok && len(enum) > 0 {
		match := false
		for _, e := range enum {
			if fmt.Sprint(e) == fmt.Sprint(v) {
				match = true
				break
			}
		}
		if !match {
			return fmt.Errorf("schema: %s not in enum", path)
		}
	}
	typ, _ := schema["type"].(string)
	switch typ {
	case "object":
		obj, ok := v.(map[string]any)
		if !ok {
			return fmt.Errorf("schema: %s must be object", path)
		}
		props, _ := schema["properties"].(map[string]any)
		if req, ok := schema["required"].([]any); ok {
			for _, r := range req {
				name, _ := r.(string)
				if _, present := obj[name]; !present {
					return fmt.Errorf("schema: %s.%s is required", path, name)
				}
			}
		}
		ap := schema["additionalProperties"]
		for k, vv := range obj {
			ps, known := props[k].(map[string]any)
			if known {
				if err := validateNode(ps, vv, path+"."+k); err != nil {
					return err
				}
				continue
			}
			if ap == false {
				return fmt.Errorf("schema: %s.%s is not allowed", path, k)
			}
			if sub, ok := ap.(map[string]any); ok {
				if err := validateNode(sub, vv, path+"."+k); err != nil {
					return err
				}
			}
		}
	case "array":
		arr, ok := v.([]any)
		if !ok {
			return fmt.Errorf("schema: %s must be array", path)
		}
		if items, ok := schema["items"].(map[string]any); ok {
			for i, it := range arr {
				if err := validateNode(items, it, fmt.Sprintf("%s[%d]", path, i)); err != nil {
					return err
				}
			}
		}
	case "string":
		s, ok := v.(string)
		if !ok {
			return fmt.Errorf("schema: %s must be string", path)
		}
		if min, ok := num(schema["minLength"]); ok && len(s) < int(min) {
			return fmt.Errorf("schema: %s too short", path)
		}
		if max, ok := num(schema["maxLength"]); ok && len(s) > int(max) {
			return fmt.Errorf("schema: %s too long", path)
		}
		if pat, ok := schema["pattern"].(string); ok && pat != "" {
			re, err := regexp.Compile(pat)
			if err == nil && !re.MatchString(s) {
				return fmt.Errorf("schema: %s does not match pattern", path)
			}
		}
	case "integer", "number":
		if _, ok := num(v); !ok {
			return fmt.Errorf("schema: %s must be %s", path, typ)
		}
		n, _ := num(v)
		if min, ok := num(schema["minimum"]); ok && n < min {
			return fmt.Errorf("schema: %s below minimum", path)
		}
		if max, ok := num(schema["maximum"]); ok && n > max {
			return fmt.Errorf("schema: %s above maximum", path)
		}
	case "boolean":
		if _, ok := v.(bool); !ok {
			return fmt.Errorf("schema: %s must be boolean", path)
		}
	}
	return nil
}

func num(v any) (float64, bool) {
	switch n := v.(type) {
	case json.Number:
		f, err := strconv.ParseFloat(n.String(), 64)
		return f, err == nil
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	default:
		return 0, false
	}
}
