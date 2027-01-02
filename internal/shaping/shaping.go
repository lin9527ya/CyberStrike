// Package shaping implements the structured L1 traffic profile contract used
// by the edge gateway and the implant client. It intentionally avoids a
// general DSL: profiles are a small JSON schema with bounded reversible
// transforms (base64url), field placement, timestamp/chaff fields and gate
// token parameters.
package shaping

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	GateTokenVersion  = "cyberstrike-edge-gate-v1"
	EncodingBase64URL = "base64url_nopad"
	TokenInHeader     = "header"
	TokenInQuery      = "query"
	AlphabetAlnum     = "alnum_lower"
	AlphabetHex       = "hex_lower"
)

// Profile is a structured L1 traffic-shaping profile.
type Profile struct {
	Hosts   []string `json:"hosts"`
	Methods []string `json:"methods"`
	Paths   []string `json:"paths"`
	// RouteMode selects how Hosts/Methods/Paths are chosen per request:
	// ""/"first" keeps the first entry, "random" picks a random listed route.
	RouteMode  string         `json:"route_mode,omitempty"`
	Gate       GateSpec       `json:"gate"`
	Upstream   UpstreamSpec   `json:"upstream"`
	Downstream DownstreamSpec `json:"downstream"`
	Chaff      ChaffSpec      `json:"chaff"`
}

// GateSpec controls edge admission and anti-replay token placement.
type GateSpec struct {
	TokenIn     string `json:"token_in,omitempty"`
	TokenHeader string `json:"token_header,omitempty"`
	TokenParam  string `json:"token_param,omitempty"`
	TokenPrefix string `json:"token_prefix,omitempty"`
	WindowSec   uint32 `json:"window_sec,omitempty"`
	SkewSlices  uint32 `json:"skew_slices,omitempty"`
}

// UpstreamSpec describes how the implant's L2 bytes are placed in a request.
type UpstreamSpec struct {
	Encoding           string          `json:"encoding,omitempty"`
	ContentType        string          `json:"content_type,omitempty"`
	Placement          string          `json:"placement,omitempty"`
	Template           string          `json:"template,omitempty"`
	Transforms         []TransformSpec `json:"transforms,omitempty"`
	PayloadField       string          `json:"payload_field,omitempty"`
	TimestampField     string          `json:"timestamp_field,omitempty"`
	ChaffField         string          `json:"chaff_field,omitempty"`
	ExtraFields        map[string]any  `json:"extra_fields,omitempty"`
	PassthroughHeaders []string        `json:"passthrough_headers,omitempty"`
}

// DownstreamSpec describes how the L2 response is placed in a response.
type DownstreamSpec struct {
	Status         int               `json:"status_code,omitempty"`
	ContentType    string            `json:"content_type,omitempty"`
	Encoding       string            `json:"encoding,omitempty"`
	Placement      string            `json:"placement,omitempty"`
	Template       string            `json:"template,omitempty"`
	Transforms     []TransformSpec   `json:"transforms,omitempty"`
	PayloadField   string            `json:"payload_field,omitempty"`
	TimestampField string            `json:"timestamp_field,omitempty"`
	ChaffField     string            `json:"chaff_field,omitempty"`
	ExtraFields    map[string]any    `json:"extra_fields,omitempty"`
	Headers        map[string]string `json:"headers,omitempty"`
}

// ChaffSpec controls random filler lengths and alphabet.
type ChaffSpec struct {
	MinBytes int    `json:"min_bytes,omitempty"`
	MaxBytes int    `json:"max_bytes,omitempty"`
	Alphabet string `json:"alphabet,omitempty"`
}

// Request is a shaped L1 request ready for the implant client.
type Request struct {
	Method string
	Path   string
	Query  string
	Host   string
	Header map[string]string
	Body   []byte
}

// Parse decodes, normalizes and validates a JSON profile.
func Parse(data []byte) (Profile, error) {
	var p Profile
	if err := json.Unmarshal(data, &p); err != nil {
		return Profile{}, fmt.Errorf("shaping: parse profile: %w", err)
	}
	if err := p.Normalize(); err != nil {
		return Profile{}, err
	}
	return p, nil
}

func isTokenName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		b := name[i]
		switch {
		case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b >= '0' && b <= '9':
		case strings.ContainsRune("!#$%&'*+-.^_`|~", rune(b)):
		default:
			return false
		}
	}
	return true
}

func isValidHeaderName(name string) bool { return isTokenName(name) }

func validHeaderValue(v string) bool {
	return !strings.ContainsAny(v, "\r\n\x00")
}

func normalizeCarrierFields(where, placement string, payload, chaff, timestamp *string, extra map[string]any, reserved map[string]string) (map[string]any, error) {
	if isBodyPlacement(placement) {
		if err := validateFieldSet(where, *payload, *chaff, *timestamp, extra); err != nil {
			return extra, err
		}
		return extra, nil
	}
	seen := map[string]string{}
	add := func(name *string, label string) error {
		if *name == "" {
			return nil
		}
		switch placement {
		case PlacementHeader:
			canonical := textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(*name))
			if canonical == "" || !isValidHeaderName(canonical) {
				return fmt.Errorf("shaping: %s %s header name %q is invalid", where, label, *name)
			}
			*name = canonical
		default:
			if !isTokenName(*name) {
				return fmt.Errorf("shaping: %s %s name %q is invalid", where, label, *name)
			}
		}
		key := strings.ToLower(*name)
		if prev, ok := seen[key]; ok {
			return fmt.Errorf("shaping: %s field %q collides with %s", where, *name, prev)
		}
		seen[key] = label
		if reserved != nil {
			if r, ok := reserved[key]; ok {
				return fmt.Errorf("shaping: %s field %q collides with %s", where, *name, r)
			}
		}
		return nil
	}
	if payload != nil {
		if err := add(payload, "payload"); err != nil {
			return extra, err
		}
	}
	if chaff != nil {
		if err := add(chaff, "chaff"); err != nil {
			return extra, err
		}
	}
	if timestamp != nil {
		if err := add(timestamp, "timestamp"); err != nil {
			return extra, err
		}
	}
	names := make([]string, 0, len(extra))
	for k := range extra {
		names = append(names, k)
	}
	sort.Strings(names)
	out := make(map[string]any, len(extra))
	for _, k := range names {
		name := k
		if placement == PlacementHeader {
			canonical := textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(name))
			if canonical == "" || !isValidHeaderName(canonical) {
				return extra, fmt.Errorf("shaping: %s extra header name %q is invalid", where, name)
			}
			name = canonical
		} else if !isTokenName(name) {
			return extra, fmt.Errorf("shaping: %s extra field name %q is invalid", where, name)
		}
		if err := add(&name, "extra field"); err != nil {
			return extra, err
		}
		if placement == PlacementHeader && !validHeaderValue(stringifyExtraValue(extra[k])) {
			return extra, fmt.Errorf("shaping: %s extra header %q value contains forbidden characters", where, name)
		}
		out[name] = extra[k]
	}
	return out, nil
}

// Normalize fills defaults and validates all fields.
func (p *Profile) Normalize() error {
	if len(p.Hosts) == 0 {
		return errors.New("shaping: hosts required")
	}
	for i, h := range p.Hosts {
		h = strings.TrimSpace(h)
		if h == "" {
			return errors.New("shaping: empty host")
		}
		p.Hosts[i] = h
	}
	if len(p.Methods) == 0 {
		p.Methods = []string{http.MethodPost}
	}
	for i, m := range p.Methods {
		m = strings.ToUpper(strings.TrimSpace(m))
		if m == "" {
			return errors.New("shaping: empty method")
		}
		p.Methods[i] = m
	}
	if len(p.Paths) == 0 {
		return errors.New("shaping: paths required")
	}
	for i, path := range p.Paths {
		path = strings.TrimSpace(path)
		if !strings.HasPrefix(path, "/") {
			return fmt.Errorf("shaping: path %q must start with /", path)
		}
		p.Paths[i] = path
	}

	switch strings.ToLower(strings.TrimSpace(p.RouteMode)) {
	case "", "first":
		p.RouteMode = ""
	case "random":
		p.RouteMode = "random"
	default:
		return fmt.Errorf("shaping: route_mode %q unsupported (want first or random)", p.RouteMode)
	}

	g := &p.Gate
	if g.TokenIn == "" {
		g.TokenIn = TokenInHeader
	}
	if g.TokenIn != TokenInHeader && g.TokenIn != TokenInQuery {
		return fmt.Errorf("shaping: gate.token_in %q unsupported", g.TokenIn)
	}
	if g.TokenIn == TokenInHeader && g.TokenHeader == "" {
		g.TokenHeader = "X-Request-Trace"
	}
	if g.TokenIn == TokenInHeader {
		g.TokenHeader = textproto.CanonicalMIMEHeaderKey(g.TokenHeader)
		if g.TokenHeader == "" || strings.ContainsAny(g.TokenHeader, " \t\r\n:") {
			return errors.New("shaping: invalid gate.token_header")
		}
	}
	if g.TokenIn == TokenInQuery && g.TokenParam == "" {
		g.TokenParam = "trace"
	}
	if g.TokenIn == TokenInQuery && (strings.ContainsAny(g.TokenParam, "&=?#") || g.TokenParam == "") {
		return errors.New("shaping: invalid gate.token_param")
	}
	if g.TokenPrefix == "" {
		g.TokenPrefix = "tr-"
	}
	if g.WindowSec == 0 {
		g.WindowSec = 120
	}
	if g.WindowSec < 10 || g.WindowSec > 600 {
		return fmt.Errorf("shaping: gate.window_sec %d outside [10,600]", g.WindowSec)
	}
	if g.SkewSlices == 0 {
		g.SkewSlices = 1
	}
	if g.SkewSlices > 4 {
		return errors.New("shaping: gate.skew_slices must be <= 4")
	}

	u := &p.Upstream
	if u.Encoding == "" {
		u.Encoding = EncodingBase64URL
	}
	if err := validateEncoding("upstream", u.Encoding); err != nil {
		return err
	}
	if u.Placement == "" {
		u.Placement = PlacementJSON
	}
	if err := validatePlacement("upstream", u.Placement); err != nil {
		return err
	}
	if err := validateTransforms("upstream", u.Transforms); err != nil {
		return err
	}
	if u.Placement == PlacementTemplate {
		if err := validateTemplate(u.Template, u.ExtraFields); err != nil {
			return fmt.Errorf("shaping: upstream.template: %w", err)
		}
	} else if u.Template != "" {
		return errors.New("shaping: upstream.template requires placement \"template\"")
	}
	if u.ContentType == "" && isBodyPlacement(u.Placement) {
		switch u.Placement {
		case PlacementForm:
			u.ContentType = "application/x-www-form-urlencoded"
		case PlacementTemplate:
			u.ContentType = "text/plain; charset=utf-8"
		case PlacementRaw:
			u.ContentType = "application/octet-stream"
		default:
			u.ContentType = "application/json"
		}
	}
	if u.ContentType != "" && !validHeaderValue(u.ContentType) {
		return errors.New("shaping: upstream content_type contains forbidden characters")
	}
	switch u.Placement {
	case PlacementHeader:
		if u.PayloadField == "" {
			u.PayloadField = "X-CS-Data"
		}
		if u.ChaffField == "" {
			u.ChaffField = "X-CS-Pad"
		}
		if u.TimestampField == "" {
			u.TimestampField = "X-CS-Ts"
		}
	case PlacementCookie:
		if u.PayloadField == "" {
			u.PayloadField = "sid"
		}
		if u.ChaffField == "" {
			u.ChaffField = "pad"
		}
		if u.TimestampField == "" {
			u.TimestampField = "ts"
		}
	case PlacementQuery:
		if u.PayloadField == "" {
			u.PayloadField = "p"
		}
		if u.ChaffField == "" {
			u.ChaffField = "pad"
		}
		if u.TimestampField == "" {
			u.TimestampField = "ts"
		}
	default:
		if u.PayloadField == "" {
			u.PayloadField = "meta"
		}
		if u.ChaffField == "" {
			u.ChaffField = "pad"
		}
		if u.TimestampField == "" {
			u.TimestampField = "ts"
		}
	}
	if len(u.PassthroughHeaders) == 0 {
		u.PassthroughHeaders = []string{"X-CS-Transport"}
	}
	reserved := map[string]string{}
	if u.Placement == PlacementHeader {
		reserved["content-type"] = "content type"
		if p.Gate.TokenIn == TokenInHeader {
			reserved[strings.ToLower(p.Gate.TokenHeader)] = "gate token header"
		}
	} else if u.Placement == PlacementQuery && p.Gate.TokenIn == TokenInQuery {
		reserved[strings.ToLower(p.Gate.TokenParam)] = "gate token parameter"
	}
	extra, err := normalizeCarrierFields("upstream", u.Placement, &u.PayloadField, &u.ChaffField, &u.TimestampField, u.ExtraFields, reserved)
	if err != nil {
		return err
	}
	u.ExtraFields = extra

	d := &p.Downstream
	if d.Status == 0 {
		d.Status = http.StatusOK
	}
	if d.Status < 200 || d.Status > 299 {
		return fmt.Errorf("shaping: downstream.status_code %d must be 2xx", d.Status)
	}
	if d.Encoding == "" {
		d.Encoding = EncodingBase64URL
	}
	if err := validateEncoding("downstream", d.Encoding); err != nil {
		return err
	}
	if d.Placement == "" {
		d.Placement = PlacementJSON
	}
	if err := validatePlacement("downstream", d.Placement); err != nil {
		return err
	}
	if d.ContentType == "" && isBodyPlacement(d.Placement) {
		switch d.Placement {
		case PlacementForm:
			d.ContentType = "application/x-www-form-urlencoded"
		case PlacementTemplate:
			d.ContentType = "text/plain; charset=utf-8"
		case PlacementRaw:
			d.ContentType = "application/octet-stream"
		default:
			d.ContentType = "application/json; charset=utf-8"
		}
	}
	if d.ContentType != "" && !validHeaderValue(d.ContentType) {
		return errors.New("shaping: downstream content_type contains forbidden characters")
	}
	if err := validateTransforms("downstream", d.Transforms); err != nil {
		return err
	}
	if d.Placement == PlacementTemplate {
		if err := validateTemplate(d.Template, d.ExtraFields); err != nil {
			return fmt.Errorf("shaping: downstream.template: %w", err)
		}
	} else if d.Template != "" {
		return errors.New("shaping: downstream.template requires placement \"template\"")
	}
	switch d.Placement {
	case PlacementHeader:
		if d.PayloadField == "" {
			d.PayloadField = "X-CS-Reply"
		}
		if d.ChaffField == "" {
			d.ChaffField = "X-CS-Pad"
		}
		if d.TimestampField == "" {
			d.TimestampField = "X-CS-Ts"
		}
	case PlacementCookie:
		if d.PayloadField == "" {
			d.PayloadField = "sid"
		}
		if d.ChaffField == "" {
			d.ChaffField = "pad"
		}
		if d.TimestampField == "" {
			d.TimestampField = "ts"
		}
	default:
		if d.PayloadField == "" {
			d.PayloadField = "cursor"
		}
		if d.ChaffField == "" {
			d.ChaffField = "diag"
		}
	}
	staticHeaders := map[string]string{}
	for name, value := range d.Headers {
		if !isValidHeaderName(name) || !validHeaderValue(value) {
			return fmt.Errorf("shaping: downstream header %q is invalid", name)
		}
		canonical := textproto.CanonicalMIMEHeaderKey(name)
		if _, exists := staticHeaders[strings.ToLower(canonical)]; exists {
			return fmt.Errorf("shaping: duplicate downstream header %q", name)
		}
		staticHeaders[strings.ToLower(canonical)] = canonical
	}
	downstreamReserved := map[string]string{}
	if d.Placement == PlacementHeader {
		downstreamReserved["content-type"] = "content type"
		for lower, canonical := range staticHeaders {
			downstreamReserved[lower] = "static header " + canonical
		}
	} else if d.Placement == PlacementCookie {
		if canonical, ok := staticHeaders["set-cookie"]; ok {
			return fmt.Errorf("shaping: downstream static header %q conflicts with cookie placement", canonical)
		}
	}
	extra, err = normalizeCarrierFields("downstream", d.Placement, &d.PayloadField, &d.ChaffField, &d.TimestampField, d.ExtraFields, downstreamReserved)
	if err != nil {
		return err
	}
	d.ExtraFields = extra

	c := &p.Chaff
	if c.MinBytes == 0 {
		c.MinBytes = 16
	}
	if c.MaxBytes == 0 {
		c.MaxBytes = 128
	}
	if c.MinBytes < 0 || c.MaxBytes < c.MinBytes || c.MaxBytes > 4096 {
		return fmt.Errorf("shaping: invalid chaff bounds [%d,%d]", c.MinBytes, c.MaxBytes)
	}
	if c.Alphabet == "" {
		c.Alphabet = AlphabetAlnum
	}
	if c.Alphabet != AlphabetAlnum && c.Alphabet != AlphabetHex {
		return fmt.Errorf("shaping: chaff alphabet %q unsupported", c.Alphabet)
	}
	return nil
}

func validateFieldSet(where, payload, chaff, timestamp string, extra map[string]any) error {
	fields := map[string]string{}
	add := func(name, label string) error {
		if name == "" {
			return nil
		}
		if prev, ok := fields[name]; ok {
			return fmt.Errorf("shaping: %s field %q collides with %s", where, name, prev)
		}
		fields[name] = label
		return nil
	}
	if payload == "" {
		return fmt.Errorf("shaping: %s payload_field required", where)
	}
	if err := add(payload, "payload"); err != nil {
		return err
	}
	if err := add(chaff, "chaff"); err != nil {
		return err
	}
	if err := add(timestamp, "timestamp"); err != nil {
		return err
	}
	for name := range extra {
		if name == "" {
			return fmt.Errorf("shaping: %s empty extra field", where)
		}
		if err := add(name, "extra field"); err != nil {
			return err
		}
	}
	return nil
}

// HostAllowed reports whether host (with optional port) is bound by the
// profile. Comparison is case-insensitive and ignores the port.
func (p Profile) HostAllowed(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	} else if strings.HasPrefix(hostport, "[") && strings.HasSuffix(hostport, "]") {
		host = strings.Trim(hostport, "[]")
	}
	host = strings.TrimSuffix(host, ".")
	for _, allowed := range p.Hosts {
		if strings.EqualFold(strings.TrimSuffix(allowed, "."), host) {
			return true
		}
	}
	return false
}

// MethodAllowed reports whether method is accepted.
func (p Profile) MethodAllowed(method string) bool {
	for _, m := range p.Methods {
		if strings.EqualFold(m, method) {
			return true
		}
	}
	return false
}

// PathAllowed reports whether path is accepted.
func (p Profile) PathAllowed(path string) bool {
	for _, candidate := range p.Paths {
		if candidate == path {
			return true
		}
	}
	return false
}

// DefaultRequestHost returns the first host bound by the profile.
func (p Profile) DefaultRequestHost() string {
	if len(p.Hosts) == 0 {
		return ""
	}
	return p.Hosts[0]
}

func gateMessage(listenerID string, version, slice uint32, nonce []byte) []byte {
	msg := make([]byte, 0, len(GateTokenVersion)+1+len(listenerID)+1+4+4+len(nonce))
	msg = append(msg, GateTokenVersion...)
	msg = append(msg, 0)
	msg = append(msg, listenerID...)
	msg = append(msg, 0)
	var tmp [4]byte
	binary.BigEndian.PutUint32(tmp[:], version)
	msg = append(msg, tmp[:]...)
	binary.BigEndian.PutUint32(tmp[:], slice)
	msg = append(msg, tmp[:]...)
	msg = append(msg, nonce...)
	return msg
}

func gateTag(key []byte, listenerID string, version, slice uint32, nonce []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(gateMessage(listenerID, version, slice, nonce))
	sum := mac.Sum(nil)
	return sum[:16]
}

// GenerateGateToken creates a per-request token of the form
// <prefix><hex nonce (8 bytes)><hex truncated HMAC (16 bytes)>.
func GenerateGateToken(p Profile, gateKey []byte, listenerID string, version uint32, now time.Time) (string, uint32, error) {
	if len(gateKey) == 0 {
		return "", 0, errors.New("shaping: empty gate key")
	}
	window := int64(p.Gate.WindowSec)
	if window <= 0 {
		return "", 0, errors.New("shaping: invalid gate window")
	}
	slice := uint32(now.Unix() / window)
	nonce := make([]byte, 8)
	if _, err := rand.Read(nonce); err != nil {
		return "", 0, err
	}
	tag := gateTag(gateKey, listenerID, version, slice, nonce)
	raw := make([]byte, 0, len(nonce)+len(tag))
	raw = append(raw, nonce...)
	raw = append(raw, tag...)
	return p.Gate.TokenPrefix + hex.EncodeToString(raw), slice, nil
}

// VerifyGateToken checks token against the current and adjacent time slices.
func VerifyGateToken(p Profile, gateKey []byte, listenerID string, version uint32, token string, now time.Time) (uint32, bool) {
	if len(gateKey) == 0 || token == "" || !strings.HasPrefix(token, p.Gate.TokenPrefix) {
		return 0, false
	}
	raw, err := hex.DecodeString(strings.TrimPrefix(token, p.Gate.TokenPrefix))
	if err != nil || len(raw) != 24 {
		return 0, false
	}
	nonce, gotTag := raw[:8], raw[8:]
	window := int64(p.Gate.WindowSec)
	current := now.Unix() / window
	skew := int64(p.Gate.SkewSlices)
	for delta := -skew; delta <= skew; delta++ {
		slice := current + delta
		if slice < 0 {
			continue
		}
		want := gateTag(gateKey, listenerID, version, uint32(slice), nonce)
		if subtle.ConstantTimeCompare(gotTag, want) == 1 {
			return uint32(slice), true
		}
	}
	return 0, false
}

// GateTokenFromRequest extracts the configured gate token source.
func GateTokenFromRequest(p Profile, header http.Header, query url.Values, rawQuery string) string {
	if p.Gate.TokenIn == TokenInQuery {
		if query != nil {
			return query.Get(p.Gate.TokenParam)
		}
		if rawQuery != "" {
			if q, err := url.ParseQuery(rawQuery); err == nil {
				return q.Get(p.Gate.TokenParam)
			}
		}
		return ""
	}
	return header.Get(p.Gate.TokenHeader)
}

func encodePayload(encoding string, payload []byte) (string, error) {
	switch encoding {
	case EncodingBase64URL:
		return base64.RawURLEncoding.EncodeToString(payload), nil
	case EncodingBase64Std:
		return base64.StdEncoding.EncodeToString(payload), nil
	case EncodingHex:
		return hex.EncodeToString(payload), nil
	default:
		return "", fmt.Errorf("shaping: unsupported encoding %q", encoding)
	}
}

func decodePayload(encoding, encoded string) ([]byte, error) {
	switch encoding {
	case EncodingBase64URL:
		out, err := base64.RawURLEncoding.DecodeString(encoded)
		if err != nil {
			return nil, fmt.Errorf("shaping: invalid base64url payload: %w", err)
		}
		return out, nil
	case EncodingBase64Std:
		out, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return nil, fmt.Errorf("shaping: invalid base64 payload: %w", err)
		}
		return out, nil
	case EncodingHex:
		out, err := hex.DecodeString(strings.TrimSpace(encoded))
		if err != nil {
			return nil, fmt.Errorf("shaping: invalid hex payload: %w", err)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("shaping: unsupported encoding %q", encoding)
	}
}

func randInt(max int) (int, error) {
	if max <= 0 {
		return 0, nil
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max)))
	if err != nil {
		return 0, err
	}
	return int(n.Int64()), nil
}

// RandomChaff returns random filler matching the profile chaff bounds.
func RandomChaff(c ChaffSpec) (string, error) {
	alphabet := "abcdefghijklmnopqrstuvwxyz0123456789"
	if c.Alphabet == AlphabetHex {
		alphabet = "0123456789abcdef"
	}
	span := c.MaxBytes - c.MinBytes + 1
	if span < 1 {
		span = 1
	}
	n, err := randInt(span)
	if err != nil {
		return "", err
	}
	length := c.MinBytes + n
	out := make([]byte, length)
	buf := make([]byte, length)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	for i, b := range buf {
		out[i] = alphabet[int(b)%len(alphabet)]
	}
	return string(out), nil
}

func marshalEnvelope(fields map[string]any) ([]byte, error) {
	return json.Marshal(fields)
}

func carrierFields(layout bodyLayout, encoded string, ts int64, chaff string) map[string]string {
	fields := make(map[string]string, len(layout.extra)+3)
	for k, v := range layout.extra {
		fields[k] = stringifyExtraValue(v)
	}
	if layout.timestampField != "" {
		fields[layout.timestampField] = strconv.FormatInt(ts, 10)
	}
	fields[layout.payloadField] = encoded
	fields[layout.chaffField] = chaff
	return fields
}

func sortedFieldNames(fields map[string]string) []string {
	names := make([]string, 0, len(fields))
	for k := range fields {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

func encodeCookiePairs(fields map[string]string) string {
	names := sortedFieldNames(fields)
	parts := make([]string, 0, len(names))
	for _, name := range names {
		parts = append(parts, name+"="+url.QueryEscape(fields[name]))
	}
	return strings.Join(parts, "; ")
}

func headerValuesCI(header http.Header, name string) []string {
	if header == nil {
		return nil
	}
	if vals := header.Values(name); len(vals) > 0 {
		return vals
	}
	var out []string
	for k, vals := range header {
		if strings.EqualFold(k, name) {
			out = append(out, vals...)
		}
	}
	return out
}

func headerValueCI(header http.Header, name string) (string, bool) {
	vals := headerValuesCI(header, name)
	if len(vals) == 0 {
		return "", false
	}
	return vals[0], true
}

func cookiePairValue(line, name string) (string, bool) {
	for _, part := range strings.Split(line, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		idx := strings.IndexByte(part, '=')
		if idx <= 0 {
			continue
		}
		key := strings.TrimSpace(part[:idx])
		if key != name {
			continue
		}
		raw := strings.TrimSpace(part[idx+1:])
		decoded, err := url.QueryUnescape(raw)
		if err != nil {
			return "", false
		}
		return decoded, true
	}
	return "", false
}

func requestPayloadString(p Profile, header http.Header, rawQuery string, body []byte) (string, error) {
	u := p.Upstream
	switch u.Placement {
	case PlacementJSON, PlacementForm, PlacementTemplate, PlacementRaw:
		encoded, err := decodeBodyPayload(layoutFromUpstream(u), body)
		if err != nil {
			return "", err
		}
		return encoded, nil
	case PlacementHeader:
		value, ok := headerValueCI(header, u.PayloadField)
		if !ok {
			return "", fmt.Errorf("missing header %q", u.PayloadField)
		}
		return value, nil
	case PlacementCookie:
		for _, line := range headerValuesCI(header, "Cookie") {
			if value, ok := cookiePairValue(line, u.PayloadField); ok {
				return value, nil
			}
		}
		return "", fmt.Errorf("missing cookie %q", u.PayloadField)
	case PlacementQuery:
		q, err := url.ParseQuery(rawQuery)
		if err != nil {
			return "", fmt.Errorf("invalid query: %w", err)
		}
		if !q.Has(u.PayloadField) {
			return "", fmt.Errorf("missing query parameter %q", u.PayloadField)
		}
		return q.Get(u.PayloadField), nil
	default:
		return "", fmt.Errorf("shaping: unsupported placement %q", u.Placement)
	}
}

func responsePayloadString(p Profile, header http.Header, body []byte) (string, error) {
	d := p.Downstream
	switch d.Placement {
	case PlacementJSON, PlacementForm, PlacementTemplate, PlacementRaw:
		return decodeBodyPayload(layoutFromDownstream(d), body)
	case PlacementHeader:
		value, ok := headerValueCI(header, d.PayloadField)
		if !ok {
			return "", fmt.Errorf("missing header %q", d.PayloadField)
		}
		return value, nil
	case PlacementCookie:
		for _, line := range headerValuesCI(header, "Set-Cookie") {
			first := strings.SplitN(line, ";", 2)[0]
			if value, ok := cookiePairValue(first, d.PayloadField); ok {
				return value, nil
			}
		}
		return "", fmt.Errorf("missing Set-Cookie %q", d.PayloadField)
	default:
		return "", fmt.Errorf("shaping: unsupported placement %q", d.Placement)
	}
}

func pickRoute(values []string, random bool) (string, error) {
	if len(values) == 0 {
		return "", errors.New("empty route list")
	}
	if !random || len(values) == 1 {
		return values[0], nil
	}
	n, err := randInt(len(values))
	if err != nil {
		return "", err
	}
	return values[n], nil
}

// EncodeRequest builds one shaped L1 request carrying the L2 ciphertext.
func EncodeRequest(p Profile, gateKey []byte, listenerID string, version uint32, payload []byte, now time.Time) (Request, error) {
	token, _, err := GenerateGateToken(p, gateKey, listenerID, version, now)
	if err != nil {
		return Request{}, err
	}
	encoded, err := encodePayloadWithPipeline(p.Upstream.Transforms, p.Upstream.Encoding, payload)
	if err != nil {
		return Request{}, err
	}
	chaff, err := RandomChaff(p.Chaff)
	if err != nil {
		return Request{}, err
	}
	randomRoute := p.RouteMode == "random"
	method, err := pickRoute(p.Methods, randomRoute)
	if err != nil {
		return Request{}, err
	}
	path, err := pickRoute(p.Paths, randomRoute)
	if err != nil {
		return Request{}, err
	}
	host, err := pickRoute(p.Hosts, randomRoute)
	if err != nil {
		return Request{}, err
	}
	req := Request{
		Method: method, Path: path, Host: host,
		Header: map[string]string{},
	}
	switch p.Upstream.Placement {
	case PlacementJSON, PlacementForm, PlacementTemplate, PlacementRaw:
		body, err := encodeBody(layoutFromUpstream(p.Upstream), encoded, now.UnixMilli(), chaff)
		if err != nil {
			return Request{}, err
		}
		req.Body = body
		if p.Upstream.ContentType != "" {
			req.Header["Content-Type"] = p.Upstream.ContentType
		}
	case PlacementHeader:
		fields := carrierFields(layoutFromUpstream(p.Upstream), encoded, now.UnixMilli(), chaff)
		for _, name := range sortedFieldNames(fields) {
			canonical := textproto.CanonicalMIMEHeaderKey(name)
			if canonical == "" || !isValidHeaderName(canonical) {
				return Request{}, fmt.Errorf("shaping: invalid upstream header name %q", name)
			}
			req.Header[canonical] = fields[name]
		}
		if p.Upstream.ContentType != "" {
			req.Header["Content-Type"] = p.Upstream.ContentType
		}
	case PlacementCookie:
		fields := carrierFields(layoutFromUpstream(p.Upstream), encoded, now.UnixMilli(), chaff)
		req.Header["Cookie"] = encodeCookiePairs(fields)
		if p.Upstream.ContentType != "" {
			req.Header["Content-Type"] = p.Upstream.ContentType
		}
	case PlacementQuery:
		fields := carrierFields(layoutFromUpstream(p.Upstream), encoded, now.UnixMilli(), chaff)
		q := url.Values{}
		for name, value := range fields {
			q.Set(name, value)
		}
		if p.Gate.TokenIn == TokenInQuery {
			q.Set(p.Gate.TokenParam, token)
		}
		req.Query = q.Encode()
		if p.Upstream.ContentType != "" {
			req.Header["Content-Type"] = p.Upstream.ContentType
		}
	default:
		return Request{}, fmt.Errorf("shaping: unsupported placement %q", p.Upstream.Placement)
	}
	if p.Gate.TokenIn == TokenInQuery {
		if p.Upstream.Placement != PlacementQuery {
			q := url.Values{}
			q.Set(p.Gate.TokenParam, token)
			req.Query = q.Encode()
		}
	} else {
		req.Header[p.Gate.TokenHeader] = token
	}
	return req, nil
}

// DecodeRequestPayload extracts the L2 bytes from a body-placement request.
// Header/cookie/query placements require DecodeRequest.
func DecodeRequestPayload(p Profile, body []byte) ([]byte, error) {
	if !isBodyPlacement(p.Upstream.Placement) {
		return nil, fmt.Errorf("shaping: upstream placement %q requires header/query-aware decode", p.Upstream.Placement)
	}
	encoded, err := decodeBodyPayload(layoutFromUpstream(p.Upstream), body)
	if err != nil {
		return nil, fmt.Errorf("shaping: upstream body: %w", err)
	}
	return decodePayloadWithPipeline(p.Upstream.Transforms, p.Upstream.Encoding, encoded)
}

// DecodeRequest extracts the L2 bytes from a shaped request using headers,
// raw query string and body so all carrier placements are supported.
func DecodeRequest(p Profile, header http.Header, rawQuery string, body []byte) ([]byte, error) {
	encoded, err := requestPayloadString(p, header, rawQuery, body)
	if err != nil {
		return nil, fmt.Errorf("shaping: upstream carrier: %w", err)
	}
	return decodePayloadWithPipeline(p.Upstream.Transforms, p.Upstream.Encoding, encoded)
}

// EncodeResponse builds one shaped L1 response carrying the L2 reply.
func EncodeResponse(p Profile, payload []byte, now time.Time) (int, map[string]string, []byte, error) {
	encoded, err := encodePayloadWithPipeline(p.Downstream.Transforms, p.Downstream.Encoding, payload)
	if err != nil {
		return 0, nil, nil, err
	}
	chaff, err := RandomChaff(p.Chaff)
	if err != nil {
		return 0, nil, nil, err
	}
	headers := map[string]string{}
	if p.Downstream.ContentType != "" {
		headers["Content-Type"] = p.Downstream.ContentType
	}
	for k, v := range p.Downstream.Headers {
		if strings.EqualFold(k, "Content-Type") {
			continue
		}
		headers[k] = v
	}
	var body []byte
	switch p.Downstream.Placement {
	case PlacementJSON, PlacementForm, PlacementTemplate, PlacementRaw:
		body, err = encodeBody(layoutFromDownstream(p.Downstream), encoded, now.Unix(), chaff)
		if err != nil {
			return 0, nil, nil, err
		}
	case PlacementHeader:
		fields := carrierFields(layoutFromDownstream(p.Downstream), encoded, now.Unix(), chaff)
		for _, name := range sortedFieldNames(fields) {
			canonical := textproto.CanonicalMIMEHeaderKey(name)
			if canonical == "" || !isValidHeaderName(canonical) {
				return 0, nil, nil, fmt.Errorf("shaping: invalid downstream header name %q", name)
			}
			headers[canonical] = fields[name]
		}
	case PlacementCookie:
		headers["Set-Cookie"] = p.Downstream.PayloadField + "=" + url.QueryEscape(encoded) + "; Path=/; HttpOnly"
	default:
		return 0, nil, nil, fmt.Errorf("shaping: unsupported placement %q", p.Downstream.Placement)
	}
	return p.Downstream.Status, headers, body, nil
}

// DecodeResponsePayload extracts the L2 reply bytes from a body-placement response.
func DecodeResponsePayload(p Profile, body []byte) ([]byte, error) {
	if !isBodyPlacement(p.Downstream.Placement) {
		return nil, fmt.Errorf("shaping: downstream placement %q requires header-aware decode", p.Downstream.Placement)
	}
	encoded, err := decodeBodyPayload(layoutFromDownstream(p.Downstream), body)
	if err != nil {
		return nil, fmt.Errorf("shaping: downstream body: %w", err)
	}
	return decodePayloadWithPipeline(p.Downstream.Transforms, p.Downstream.Encoding, encoded)
}

// DecodeResponse extracts the L2 reply bytes from a shaped response using
// headers and body so header/cookie placements are supported.
func DecodeResponse(p Profile, header http.Header, body []byte) ([]byte, error) {
	encoded, err := responsePayloadString(p, header, body)
	if err != nil {
		return nil, fmt.Errorf("shaping: downstream carrier: %w", err)
	}
	return decodePayloadWithPipeline(p.Downstream.Transforms, p.Downstream.Encoding, encoded)
}

func extractStringField(body []byte, field string) (string, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return "", fmt.Errorf("invalid JSON: %w", err)
	}
	value, ok := raw[field]
	if !ok {
		return "", fmt.Errorf("missing field %q", field)
	}
	var s string
	if err := json.Unmarshal(value, &s); err != nil {
		return "", fmt.Errorf("field %q is not a string", field)
	}
	return s, nil
}

// ParseUnixQuote is a tiny helper used by tests to assert numeric timestamp
// fields without importing JSON in every caller.
func ParseUnixQuote(body []byte, field string) (int64, bool) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return 0, false
	}
	v, ok := raw[field]
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseInt(string(v), 10, 64)
	return n, err == nil
}
