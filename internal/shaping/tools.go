package shaping

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

// LayoutSummary is the deterministic structural summary of one direction's
// shaping pipeline (no random token, chaff or encrypted bytes).
type LayoutSummary struct {
	Placement      string   `json:"placement"`
	Encoding       string   `json:"encoding"`
	ContentType    string   `json:"content_type"`
	PayloadField   string   `json:"payload_field"`
	ChaffField     string   `json:"chaff_field"`
	TimestampField string   `json:"timestamp_field"`
	Template       string   `json:"template,omitempty"`
	Transforms     []string `json:"transforms,omitempty"`
	ExtraFields    []string `json:"extra_fields,omitempty"`
}

// ChaffSummary summarizes random padding bounds.
type ChaffSummary struct {
	MinBytes int    `json:"min_bytes"`
	MaxBytes int    `json:"max_bytes"`
	Alphabet string `json:"alphabet"`
}

// ProfileSummary is a deterministic, diffable summary of a shaping profile.
type ProfileSummary struct {
	Hosts      []string      `json:"hosts"`
	Methods    []string      `json:"methods"`
	Paths      []string      `json:"paths"`
	RouteMode  string        `json:"route_mode,omitempty"`
	Upstream   LayoutSummary `json:"upstream"`
	Downstream LayoutSummary `json:"downstream"`
	Chaff      ChaffSummary  `json:"chaff"`
}

func transformNames(tf []TransformSpec) []string {
	if len(tf) == 0 {
		return nil
	}
	out := make([]string, 0, len(tf))
	for _, t := range tf {
		out = append(out, strings.ToLower(strings.TrimSpace(t.Type)))
	}
	return out
}

func sortedMapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func summarizeLayout(placement, encoding, contentType, payloadField, chaffField, tsField, template string, transforms []TransformSpec, extra map[string]any) LayoutSummary {
	return LayoutSummary{
		Placement: placement, Encoding: encoding, ContentType: contentType,
		PayloadField: payloadField, ChaffField: chaffField, TimestampField: tsField,
		Template: template, Transforms: transformNames(transforms), ExtraFields: sortedMapKeys(extra),
	}
}

// SummarizeProfile returns a deterministic structural summary of p. The
// profile should already be normalized (as returned by Parse); defaults are
// filled on a copy if not.
func SummarizeProfile(p Profile) ProfileSummary {
	if err := p.Normalize(); err != nil {
		// Summarize still returns the raw fields; callers validating should
		// call Normalize first.
	}
	return ProfileSummary{
		Hosts:     append([]string(nil), p.Hosts...),
		Methods:   append([]string(nil), p.Methods...),
		Paths:     append([]string(nil), p.Paths...),
		RouteMode: p.RouteMode,
		Upstream: summarizeLayout(p.Upstream.Placement, p.Upstream.Encoding, p.Upstream.ContentType,
			p.Upstream.PayloadField, p.Upstream.ChaffField, p.Upstream.TimestampField,
			p.Upstream.Template, p.Upstream.Transforms, p.Upstream.ExtraFields),
		Downstream: summarizeLayout(p.Downstream.Placement, p.Downstream.Encoding, p.Downstream.ContentType,
			p.Downstream.PayloadField, p.Downstream.ChaffField, p.Downstream.TimestampField,
			p.Downstream.Template, p.Downstream.Transforms, p.Downstream.ExtraFields),
		Chaff: ChaffSummary{MinBytes: p.Chaff.MinBytes, MaxBytes: p.Chaff.MaxBytes, Alphabet: p.Chaff.Alphabet},
	}
}

// LintProfile reports non-fatal warnings for a normalized profile.
func LintProfile(p Profile) []string {
	var warnings []string
	checkLayout := func(where string, placement string, transforms []TransformSpec, template string, extra map[string]any) {
		if placement == PlacementRaw {
			warnings = append(warnings, fmt.Sprintf("%s placement raw ignores timestamp/chaff/extra fields and does not add random padding", where))
		}
		switch placement {
		case PlacementHeader:
			warnings = append(warnings, fmt.Sprintf("%s placement header carries the payload in HTTP headers, which are visible to reverse proxies/logs and subject to header-size limits", where))
		case PlacementCookie:
			warnings = append(warnings, fmt.Sprintf("%s placement cookie carries the payload in Cookie/Set-Cookie headers, subject to cookie/header-size limits", where))
		case PlacementQuery:
			warnings = append(warnings, fmt.Sprintf("%s placement query carries the payload in the URL query string, which is commonly logged by proxies and subject to URL-size limits", where))
		}
		for _, tf := range transforms {
			switch strings.ToLower(strings.TrimSpace(tf.Type)) {
			case TransformXOR:
				warnings = append(warnings, fmt.Sprintf("%s transform xor is obfuscation, not authenticated encryption; prefer xchacha20", where))
			case TransformXChaCha20:
				warnings = append(warnings, fmt.Sprintf("%s transform xchacha20 embeds the symmetric key in the profile; protect the profile and build config accordingly", where))
			}
		}
		if placement == PlacementTemplate && !strings.Contains(template, "{{chaff}}") {
			warnings = append(warnings, fmt.Sprintf("%s template does not include {{chaff}}; padded length is not emitted for this placement", where))
		}
		if placement == PlacementTemplate && !strings.Contains(template, "{{ts}}") {
			warnings = append(warnings, fmt.Sprintf("%s template does not include {{ts}}; no timestamp is carried", where))
		}
		if placement == PlacementForm && len(extra) == 0 {
			// no warning; forms without extras are valid
		}
	}
	checkLayout("upstream", p.Upstream.Placement, p.Upstream.Transforms, p.Upstream.Template, p.Upstream.ExtraFields)
	checkLayout("downstream", p.Downstream.Placement, p.Downstream.Transforms, p.Downstream.Template, p.Downstream.ExtraFields)
	if p.Chaff.MinBytes == p.Chaff.MaxBytes {
		warnings = append(warnings, "chaff min_bytes equals max_bytes; random length padding is disabled")
	}
	return warnings
}

func flattenJSON(prefix string, v any, out map[string]string) {
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			next := k
			if prefix != "" {
				next = prefix + "." + k
			}
			flattenJSON(next, val, out)
		}
	case []any:
		parts := make([]string, 0, len(t))
		for _, item := range t {
			b, _ := json.Marshal(item)
			parts = append(parts, string(b))
		}
		out[prefix] = strings.Join(parts, ",")
	default:
		b, _ := json.Marshal(t)
		out[prefix] = string(b)
	}
}

// DiffProfiles compares two profiles structurally and returns human-readable
// "field: a -> b" lines (empty when identical). Both profiles are normalized
// on copies; validation errors are returned.
func DiffProfiles(a, b Profile) ([]string, error) {
	if err := a.Normalize(); err != nil {
		return nil, fmt.Errorf("shaping: first profile: %w", err)
	}
	if err := b.Normalize(); err != nil {
		return nil, fmt.Errorf("shaping: second profile: %w", err)
	}
	rawA, _ := json.Marshal(SummarizeProfile(a))
	rawB, _ := json.Marshal(SummarizeProfile(b))
	var mapA, mapB map[string]any
	_ = json.Unmarshal(rawA, &mapA)
	_ = json.Unmarshal(rawB, &mapB)
	flatA, flatB := map[string]string{}, map[string]string{}
	flattenJSON("", mapA, flatA)
	flattenJSON("", mapB, flatB)
	seen := map[string]struct{}{}
	for k := range flatA {
		seen[k] = struct{}{}
	}
	for k := range flatB {
		seen[k] = struct{}{}
	}
	keys := make([]string, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var diffs []string
	for _, k := range keys {
		av, aok := flatA[k]
		bv, bok := flatB[k]
		if aok != bok || av != bv {
			if !aok {
				av = "<unset>"
			}
			if !bok {
				bv = "<unset>"
			}
			diffs = append(diffs, fmt.Sprintf("%s: %s -> %s", k, av, bv))
		}
	}
	return diffs, nil
}

// DryRunResult is the structural preview returned by DryRunProfile.
type DryRunResult struct {
	Summary          ProfileSummary    `json:"summary"`
	Request          Request           `json:"request"`
	RequestBodySize  int               `json:"request_body_size"`
	RequestPreview   string            `json:"request_preview"`
	ResponseStatus   int               `json:"response_status"`
	ResponseHeaders  map[string]string `json:"response_headers,omitempty"`
	ResponseBodySize int               `json:"response_body_size"`
	ResponsePreview  string            `json:"response_preview"`
	Warnings         []string          `json:"warnings,omitempty"`
}

func bodyPreview(b []byte, max int) string {
	if len(b) <= max {
		return string(b)
	}
	return string(b[:max]) + fmt.Sprintf("… (%d bytes truncated)", len(b)-max)
}

// DryRunProfile encodes and decodes a sample payload through p with a
// deterministic preview gate key and verifies the round-trip. Random chaff,
// timestamps and AEAD nonces make the raw body non-deterministic; compare
// profiles with DiffProfiles / Summary.
func DryRunProfile(p Profile, sample []byte, now time.Time) (DryRunResult, error) {
	if len(sample) == 0 {
		sample = []byte("cyberstrike-shaping-dry-run")
	}
	if err := p.Normalize(); err != nil {
		return DryRunResult{}, err
	}
	gateKey := bytes.Repeat([]byte{0x5a}, 32)
	req, err := EncodeRequest(p, gateKey, "dry-run-listener", 1, sample, now)
	if err != nil {
		return DryRunResult{}, fmt.Errorf("shaping: dry-run encode request: %w", err)
	}
	reqHeaders := http.Header{}
	for k, v := range req.Header {
		reqHeaders.Set(k, v)
	}
	gotReq, err := DecodeRequest(p, reqHeaders, req.Query, req.Body)
	if err != nil {
		return DryRunResult{}, fmt.Errorf("shaping: dry-run decode request: %w", err)
	}
	if !bytes.Equal(gotReq, sample) {
		return DryRunResult{}, fmt.Errorf("shaping: dry-run request round-trip mismatch")
	}
	status, headers, respBody, err := EncodeResponse(p, sample, now)
	if err != nil {
		return DryRunResult{}, fmt.Errorf("shaping: dry-run encode response: %w", err)
	}
	respHeaders := http.Header{}
	for k, v := range headers {
		respHeaders.Set(k, v)
	}
	gotResp, err := DecodeResponse(p, respHeaders, respBody)
	if err != nil {
		return DryRunResult{}, fmt.Errorf("shaping: dry-run decode response: %w", err)
	}
	if !bytes.Equal(gotResp, sample) {
		return DryRunResult{}, fmt.Errorf("shaping: dry-run response round-trip mismatch")
	}
	return DryRunResult{
		Summary: SummarizeProfile(p),
		Request: req, RequestBodySize: len(req.Body), RequestPreview: bodyPreview(req.Body, 512),
		ResponseStatus: status, ResponseHeaders: headers, ResponseBodySize: len(respBody),
		ResponsePreview: bodyPreview(respBody, 512), Warnings: LintProfile(p),
	}, nil
}
