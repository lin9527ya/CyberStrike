package shaping

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
)

// TransformSpec is one reversible transform in the shaping pipeline. The
// pipeline is applied in order before the final string encoding on encode and
// reversed on decode, giving profiles an encoding/encryption shell without
// changing the L2 Noise payload.
type TransformSpec struct {
	Type string `json:"type"`
	Key  string `json:"key,omitempty"` // hex key for xor (1..64 bytes) or xchacha20 (32 bytes)
}

const (
	// EncodingBase64Std is standard padded base64.
	EncodingBase64Std = "base64_std"
	// EncodingHex is lowercase hexadecimal.
	EncodingHex = "hex"

	// PlacementJSON embeds the payload as a JSON string field (default).
	PlacementJSON = "json"
	// PlacementForm embeds fields as application/x-www-form-urlencoded.
	PlacementForm = "form"
	// PlacementTemplate renders an operator-defined KV template.
	PlacementTemplate = "template"
	// PlacementRaw sends the encoded payload as the raw request/response body.
	PlacementRaw = "raw"
	// PlacementHeader carries the payload (plus optional chaff/timestamp/extra
	// fields) as HTTP headers.
	PlacementHeader = "header"
	// PlacementCookie carries the payload in a request Cookie / response
	// Set-Cookie header.
	PlacementCookie = "cookie"
	// PlacementQuery carries the upstream payload in the request URL query
	// string (upstream only).
	PlacementQuery = "query"

	maxTransformKeyBytes   = 64
	maxDecodedPayloadBytes = 8 << 20
)

// TransformType* are the supported reversible transform names.
const (
	TransformGzip      = "gzip"
	TransformXOR       = "xor"
	TransformXChaCha20 = "xchacha20"
)

var placeholderRE = regexp.MustCompile(`\{\{([a-zA-Z0-9_:.-]+)\}\}`)

func validateTransforms(where string, transforms []TransformSpec) error {
	if len(transforms) > 8 {
		return fmt.Errorf("shaping: %s.transforms must have at most 8 entries", where)
	}
	for i, tf := range transforms {
		kind := strings.ToLower(strings.TrimSpace(tf.Type))
		switch kind {
		case TransformGzip:
			if strings.TrimSpace(tf.Key) != "" {
				return fmt.Errorf("shaping: %s.transforms[%d] gzip does not accept a key", where, i)
			}
		case TransformXOR:
			key, err := hex.DecodeString(strings.TrimSpace(tf.Key))
			if err != nil || len(key) == 0 || len(key) > maxTransformKeyBytes {
				return fmt.Errorf("shaping: %s.transforms[%d] xor requires a hex key of 1..%d bytes", where, i, maxTransformKeyBytes)
			}
		case TransformXChaCha20:
			key, err := hex.DecodeString(strings.TrimSpace(tf.Key))
			if err != nil || len(key) != chacha20poly1305.KeySize {
				return fmt.Errorf("shaping: %s.transforms[%d] xchacha20 requires a 32-byte hex key", where, i)
			}
		default:
			return fmt.Errorf("shaping: %s.transforms[%d] unsupported transform %q", where, i, tf.Type)
		}
	}
	return nil
}

func applyEncodeTransforms(transforms []TransformSpec, payload []byte) ([]byte, error) {
	data := append([]byte(nil), payload...)
	for i, tf := range transforms {
		kind := strings.ToLower(strings.TrimSpace(tf.Type))
		switch kind {
		case TransformGzip:
			var buf bytes.Buffer
			zw := gzip.NewWriter(&buf)
			if _, err := zw.Write(data); err != nil {
				return nil, fmt.Errorf("shaping: gzip transform %d: %w", i, err)
			}
			if err := zw.Close(); err != nil {
				return nil, fmt.Errorf("shaping: gzip transform %d: %w", i, err)
			}
			data = buf.Bytes()
		case TransformXOR:
			key, err := hex.DecodeString(strings.TrimSpace(tf.Key))
			if err != nil || len(key) == 0 {
				return nil, fmt.Errorf("shaping: xor transform %d: invalid key", i)
			}
			for j := range data {
				data[j] ^= key[j%len(key)]
			}
		case TransformXChaCha20:
			key, err := hex.DecodeString(strings.TrimSpace(tf.Key))
			if err != nil || len(key) != chacha20poly1305.KeySize {
				return nil, fmt.Errorf("shaping: xchacha20 transform %d: invalid key", i)
			}
			aead, err := chacha20poly1305.NewX(key)
			if err != nil {
				return nil, fmt.Errorf("shaping: xchacha20 transform %d: %w", i, err)
			}
			nonce := make([]byte, chacha20poly1305.NonceSizeX)
			if _, err := rand.Read(nonce); err != nil {
				return nil, err
			}
			sealed := aead.Seal(nil, nonce, data, nil)
			out := make([]byte, 0, len(nonce)+len(sealed))
			out = append(out, nonce...)
			out = append(out, sealed...)
			data = out
		default:
			return nil, fmt.Errorf("shaping: transform %d unsupported %q", i, tf.Type)
		}
	}
	return data, nil
}

func applyDecodeTransforms(transforms []TransformSpec, payload []byte) ([]byte, error) {
	data := append([]byte(nil), payload...)
	for i := len(transforms) - 1; i >= 0; i-- {
		tf := transforms[i]
		kind := strings.ToLower(strings.TrimSpace(tf.Type))
		switch kind {
		case TransformGzip:
			zr, err := gzip.NewReader(bytes.NewReader(data))
			if err != nil {
				return nil, fmt.Errorf("shaping: gzip decode %d: %w", i, err)
			}
			out, err := io.ReadAll(io.LimitReader(zr, maxDecodedPayloadBytes+1))
			closeErr := zr.Close()
			if err != nil {
				return nil, fmt.Errorf("shaping: gzip decode %d: %w", i, err)
			}
			if closeErr != nil {
				return nil, fmt.Errorf("shaping: gzip decode %d: %w", i, closeErr)
			}
			if len(out) > maxDecodedPayloadBytes {
				return nil, fmt.Errorf("shaping: gzip decode %d: decoded payload too large", i)
			}
			data = out
		case TransformXOR:
			key, err := hex.DecodeString(strings.TrimSpace(tf.Key))
			if err != nil || len(key) == 0 {
				return nil, fmt.Errorf("shaping: xor decode %d: invalid key", i)
			}
			for j := range data {
				data[j] ^= key[j%len(key)]
			}
		case TransformXChaCha20:
			key, err := hex.DecodeString(strings.TrimSpace(tf.Key))
			if err != nil || len(key) != chacha20poly1305.KeySize {
				return nil, fmt.Errorf("shaping: xchacha20 decode %d: invalid key", i)
			}
			if len(data) < chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead {
				return nil, fmt.Errorf("shaping: xchacha20 decode %d: ciphertext too short", i)
			}
			aead, err := chacha20poly1305.NewX(key)
			if err != nil {
				return nil, fmt.Errorf("shaping: xchacha20 decode %d: %w", i, err)
			}
			nonce := data[:chacha20poly1305.NonceSizeX]
			plain, err := aead.Open(nil, nonce, data[chacha20poly1305.NonceSizeX:], nil)
			if err != nil {
				return nil, fmt.Errorf("shaping: xchacha20 decode %d: %w", i, err)
			}
			data = plain
		default:
			return nil, fmt.Errorf("shaping: transform %d unsupported %q", i, tf.Type)
		}
	}
	return data, nil
}

func encodePayloadWithPipeline(transforms []TransformSpec, encoding string, payload []byte) (string, error) {
	data, err := applyEncodeTransforms(transforms, payload)
	if err != nil {
		return "", err
	}
	return encodePayload(encoding, data)
}

func decodePayloadWithPipeline(transforms []TransformSpec, encoding, encoded string) ([]byte, error) {
	data, err := decodePayload(encoding, encoded)
	if err != nil {
		return nil, err
	}
	return applyDecodeTransforms(transforms, data)
}

func validateEncoding(where, encoding string) error {
	switch encoding {
	case EncodingBase64URL, EncodingBase64Std, EncodingHex:
		return nil
	default:
		return fmt.Errorf("shaping: %s encoding %q unsupported", where, encoding)
	}
}

func validatePlacement(where, placement string) error {
	switch placement {
	case PlacementJSON, PlacementForm, PlacementTemplate, PlacementRaw,
		PlacementHeader, PlacementCookie, PlacementQuery:
		if where == "downstream" && placement == PlacementQuery {
			return fmt.Errorf("shaping: downstream placement %q unsupported", placement)
		}
		return nil
	default:
		return fmt.Errorf("shaping: %s placement %q unsupported", where, placement)
	}
}

func isBodyPlacement(placement string) bool {
	switch placement {
	case PlacementJSON, PlacementForm, PlacementTemplate, PlacementRaw:
		return true
	default:
		return false
	}
}

func parseTemplate(template string) ([]string, []string, error) {
	if template == "" {
		return nil, nil, errors.New("template required")
	}
	if len(template) > 4096 {
		return nil, nil, errors.New("template too long")
	}
	if strings.ContainsRune(template, 0) {
		return nil, nil, errors.New("template contains NUL")
	}
	matches := placeholderRE.FindAllStringSubmatchIndex(template, -1)
	var segs, vars []string
	last := 0
	for _, m := range matches {
		literal := template[last:m[0]]
		if strings.Contains(literal, "{{") || strings.Contains(literal, "}}") {
			return nil, nil, errors.New("template has malformed placeholder")
		}
		segs = append(segs, literal)
		vars = append(vars, template[m[2]:m[3]])
		last = m[1]
	}
	tail := template[last:]
	if strings.Contains(tail, "{{") || strings.Contains(tail, "}}") {
		return nil, nil, errors.New("template has malformed placeholder")
	}
	segs = append(segs, tail)
	return segs, vars, nil
}

func validateTemplate(template string, extra map[string]any) error {
	segs, vars, err := parseTemplate(template)
	if err != nil {
		return err
	}
	payloadCount := 0
	for i, v := range vars {
		switch {
		case v == "payload":
			payloadCount++
		case v == "ts", v == "chaff":
		case strings.HasPrefix(v, "extra:"):
			name := strings.TrimPrefix(v, "extra:")
			if _, ok := extra[name]; !ok {
				return fmt.Errorf("template references missing extra field %q", name)
			}
		default:
			return fmt.Errorf("template placeholder %q unsupported (want payload, ts, chaff or extra:NAME)", v)
		}
		if i > 0 && segs[i] == "" {
			return errors.New("template placeholders must be separated by literal text")
		}
	}
	if payloadCount != 1 {
		return fmt.Errorf("template must contain exactly one {{payload}} placeholder (found %d)", payloadCount)
	}
	return nil
}

type bodyLayout struct {
	placement      string
	template       string
	payloadField   string
	chaffField     string
	timestampField string
	extra          map[string]any
}

func layoutFromUpstream(u UpstreamSpec) bodyLayout {
	return bodyLayout{
		placement: u.Placement, template: u.Template, payloadField: u.PayloadField,
		chaffField: u.ChaffField, timestampField: u.TimestampField, extra: u.ExtraFields,
	}
}

func layoutFromDownstream(d DownstreamSpec) bodyLayout {
	return bodyLayout{
		placement: d.Placement, template: d.Template, payloadField: d.PayloadField,
		chaffField: d.ChaffField, timestampField: d.TimestampField, extra: d.ExtraFields,
	}
}

func stringifyExtraValue(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(t)
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return fmt.Sprint(v)
		}
		return string(b)
	}
}

func renderTemplate(template string, values map[string]string) ([]byte, error) {
	segs, vars, err := parseTemplate(template)
	if err != nil {
		return nil, fmt.Errorf("shaping: template: %w", err)
	}
	var out strings.Builder
	for i, v := range vars {
		out.WriteString(segs[i])
		val, ok := values[v]
		if !ok {
			return nil, fmt.Errorf("shaping: template placeholder %q has no value", v)
		}
		out.WriteString(val)
	}
	out.WriteString(segs[len(vars)])
	return []byte(out.String()), nil
}

func templateValues(extra map[string]any, encoded string, tsValue int64, chaff string) map[string]string {
	values := map[string]string{
		"payload": encoded,
		"ts":      strconv.FormatInt(tsValue, 10),
		"chaff":   chaff,
	}
	for k, v := range extra {
		values["extra:"+k] = stringifyExtraValue(v)
	}
	return values
}

func encodeBody(layout bodyLayout, encoded string, tsValue int64, chaff string) ([]byte, error) {
	switch layout.placement {
	case PlacementJSON:
		fields := make(map[string]any, len(layout.extra)+4)
		for k, v := range layout.extra {
			fields[k] = v
		}
		if layout.timestampField != "" {
			fields[layout.timestampField] = tsValue
		}
		fields[layout.payloadField] = encoded
		fields[layout.chaffField] = chaff
		return json.Marshal(fields)
	case PlacementForm:
		values := url.Values{}
		for k, v := range layout.extra {
			values.Set(k, stringifyExtraValue(v))
		}
		if layout.timestampField != "" {
			values.Set(layout.timestampField, strconv.FormatInt(tsValue, 10))
		}
		values.Set(layout.payloadField, encoded)
		values.Set(layout.chaffField, chaff)
		return []byte(values.Encode()), nil
	case PlacementTemplate:
		return renderTemplate(layout.template, templateValues(layout.extra, encoded, tsValue, chaff))
	case PlacementRaw:
		return []byte(encoded), nil
	default:
		return nil, fmt.Errorf("shaping: unsupported placement %q", layout.placement)
	}
}

func extractTemplatePayload(template string, body []byte) (string, error) {
	segs, vars, err := parseTemplate(template)
	if err != nil {
		return "", fmt.Errorf("shaping: template: %w", err)
	}
	pos := 0
	found := false
	result := ""
	for i, v := range vars {
		lit := segs[i]
		if lit != "" {
			idx := bytes.Index(body[pos:], []byte(lit))
			if idx < 0 {
				return "", errors.New("template delimiter not found")
			}
			pos += idx + len(lit)
		}
		var val string
		if i < len(vars)-1 {
			nextLit := segs[i+1]
			if nextLit == "" {
				return "", errors.New("template placeholders are ambiguous")
			}
			idx := bytes.Index(body[pos:], []byte(nextLit))
			if idx < 0 {
				return "", errors.New("template delimiter not found")
			}
			val = string(body[pos : pos+idx])
			pos += idx
		} else {
			val = string(body[pos:])
			pos = len(body)
		}
		if v == "payload" {
			result = val
			found = true
		}
	}
	if !found {
		return "", errors.New("template payload placeholder not found")
	}
	return result, nil
}

func decodeBodyPayload(layout bodyLayout, body []byte) (string, error) {
	switch layout.placement {
	case PlacementJSON:
		return extractStringField(body, layout.payloadField)
	case PlacementForm:
		values, err := url.ParseQuery(string(body))
		if err != nil {
			return "", fmt.Errorf("invalid form body: %w", err)
		}
		if !values.Has(layout.payloadField) {
			return "", fmt.Errorf("missing field %q", layout.payloadField)
		}
		return values.Get(layout.payloadField), nil
	case PlacementTemplate:
		return extractTemplatePayload(layout.template, body)
	case PlacementRaw:
		return string(body), nil
	default:
		return "", fmt.Errorf("unsupported placement %q", layout.placement)
	}
}
