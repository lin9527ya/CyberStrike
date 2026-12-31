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
	Hosts      []string       `json:"hosts"`
	Methods    []string       `json:"methods"`
	Paths      []string       `json:"paths"`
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
	if u.ContentType == "" {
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
	if u.PayloadField == "" {
		u.PayloadField = "meta"
	}
	if u.ChaffField == "" {
		u.ChaffField = "pad"
	}
	if u.TimestampField == "" {
		u.TimestampField = "ts"
	}
	if len(u.PassthroughHeaders) == 0 {
		u.PassthroughHeaders = []string{"X-CS-Transport"}
	}
	if err := validateFieldSet("upstream", u.PayloadField, u.ChaffField, u.TimestampField, u.ExtraFields); err != nil {
		return err
	}

	d := &p.Downstream
	if d.Status == 0 {
		d.Status = http.StatusOK
	}
	if d.Status < 200 || d.Status > 299 {
		return fmt.Errorf("shaping: downstream.status_code %d must be 2xx", d.Status)
	}
	if d.ContentType == "" {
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
	if d.PayloadField == "" {
		d.PayloadField = "cursor"
	}
	if d.ChaffField == "" {
		d.ChaffField = "diag"
	}
	if err := validateFieldSet("downstream", d.PayloadField, d.ChaffField, d.TimestampField, d.ExtraFields); err != nil {
		return err
	}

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
	body, err := encodeBody(layoutFromUpstream(p.Upstream), encoded, now.UnixMilli(), chaff)
	if err != nil {
		return Request{}, err
	}
	req := Request{
		Method: p.Methods[0], Path: p.Paths[0], Host: p.DefaultRequestHost(),
		Header: map[string]string{"Content-Type": p.Upstream.ContentType},
		Body:   body,
	}
	if p.Gate.TokenIn == TokenInQuery {
		q := url.Values{}
		q.Set(p.Gate.TokenParam, token)
		req.Query = q.Encode()
	} else {
		req.Header[p.Gate.TokenHeader] = token
	}
	return req, nil
}

// DecodeRequestPayload extracts the L2 bytes from a shaped request body.
func DecodeRequestPayload(p Profile, body []byte) ([]byte, error) {
	encoded, err := decodeBodyPayload(layoutFromUpstream(p.Upstream), body)
	if err != nil {
		return nil, fmt.Errorf("shaping: upstream body: %w", err)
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
	body, err := encodeBody(layoutFromDownstream(p.Downstream), encoded, now.Unix(), chaff)
	if err != nil {
		return 0, nil, nil, err
	}
	headers := map[string]string{"Content-Type": p.Downstream.ContentType}
	for k, v := range p.Downstream.Headers {
		if strings.EqualFold(k, "Content-Type") {
			continue
		}
		headers[k] = v
	}
	return p.Downstream.Status, headers, body, nil
}

// DecodeResponsePayload extracts the L2 reply bytes from a shaped response.
func DecodeResponsePayload(p Profile, body []byte) ([]byte, error) {
	encoded, err := decodeBodyPayload(layoutFromDownstream(p.Downstream), body)
	if err != nil {
		return nil, fmt.Errorf("shaping: downstream body: %w", err)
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
