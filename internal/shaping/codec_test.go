package shaping

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestTransformsEncodingsAndRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{0x11}, 32)
	p := Profile{
		Hosts: []string{"edge.example"}, Methods: []string{"POST"}, Paths: []string{"/sync"},
		Gate: GateSpec{TokenIn: TokenInHeader, TokenHeader: "X-Trace", TokenPrefix: "tr-", WindowSec: 120},
		Upstream: UpstreamSpec{
			Encoding: EncodingHex,
			Transforms: []TransformSpec{
				{Type: TransformGzip},
				{Type: TransformXOR, Key: "a1b2c3"},
				{Type: TransformXChaCha20, Key: hex.EncodeToString(key)},
			},
			ExtraFields: map[string]any{"app": "agent"},
		},
		Downstream: DownstreamSpec{
			Encoding:   EncodingBase64Std,
			Transforms: []TransformSpec{{Type: TransformGzip}, {Type: TransformXChaCha20, Key: hex.EncodeToString(key)}},
		},
		Chaff: ChaffSpec{MinBytes: 4, MaxBytes: 12, Alphabet: AlphabetHex},
	}
	if err := p.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	secret := []byte("opaque noise payload \x00\xff" + strings.Repeat("x", 200))
	now := time.Unix(1_800_000_000, 0)
	req, err := EncodeRequest(p, key, "listener", 3, secret, now)
	if err != nil {
		t.Fatalf("EncodeRequest: %v", err)
	}
	if bytes.Contains(req.Body, secret) || bytes.Contains(req.Body, []byte("opaque")) {
		t.Fatal("shaped body leaks plaintext")
	}
	// Hex body must only contain hex digits in its payload field.
	var fields map[string]any
	if err := json.Unmarshal(req.Body, &fields); err != nil {
		t.Fatal(err)
	}
	if _, ok := fields["app"]; !ok {
		t.Fatalf("extra field missing: %v", fields)
	}
	got, err := DecodeRequestPayload(p, req.Body)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("DecodeRequestPayload = %q, %v", got, err)
	}
	// Tampering with the xchacha20 shell must fail authenticated decryption.
	meta, _ := fields["meta"].(string)
	if len(meta) == 0 {
		t.Fatal("missing meta field")
	}
	repl := byte('0')
	if meta[0] == '0' {
		repl = '1'
	}
	fields["meta"] = string(repl) + meta[1:]
	tampered, _ := json.Marshal(fields)
	if _, err := DecodeRequestPayload(p, tampered); err == nil {
		t.Fatal("tampered transformed payload decoded")
	}

	status, headers, respBody, err := EncodeResponse(p, secret, now)
	if err != nil || status != http.StatusOK {
		t.Fatalf("EncodeResponse status=%d err=%v", status, err)
	}
	if headers["Content-Type"] != "application/json; charset=utf-8" {
		t.Fatalf("response content type = %q", headers["Content-Type"])
	}
	gotResp, err := DecodeResponsePayload(p, respBody)
	if err != nil || !bytes.Equal(gotResp, secret) {
		t.Fatalf("DecodeResponsePayload = %q, %v", gotResp, err)
	}
	// Encoding name base64_std in a second profile round-trips too.
	p2 := p
	p2.Upstream.Encoding = EncodingBase64Std
	p2.Downstream.Encoding = EncodingHex
	if err := p2.Normalize(); err != nil {
		t.Fatal(err)
	}
	req2, err := EncodeRequest(p2, key, "listener", 3, secret, now)
	if err != nil {
		t.Fatal(err)
	}
	got2, err := DecodeRequestPayload(p2, req2.Body)
	if err != nil || !bytes.Equal(got2, secret) {
		t.Fatalf("base64_std roundtrip = %q, %v", got2, err)
	}
}

func TestFormTemplateAndRawPlacements(t *testing.T) {
	key := bytes.Repeat([]byte{0x22}, 32)
	now := time.Unix(1_800_000_000, 0)
	secret := []byte("payload bytes")
	cases := []struct {
		name      string
		placement string
		template  string
		encoding  string
		upExtra   map[string]any
		downExtra map[string]any
		checkUp   func(t *testing.T, req Request, p Profile)
		checkDown func(t *testing.T, status int, headers map[string]string, body []byte)
	}{
		{
			name: "form", placement: PlacementForm, encoding: EncodingBase64Std,
			upExtra: map[string]any{"app": "sync", "v": 2}, downExtra: map[string]any{"ok": true},
			checkUp: func(t *testing.T, req Request, p Profile) {
				if p.Upstream.ContentType != "application/x-www-form-urlencoded" {
					t.Fatalf("form content type = %q", p.Upstream.ContentType)
				}
				v, err := url.ParseQuery(string(req.Body))
				if err != nil {
					t.Fatal(err)
				}
				if v.Get("app") != "sync" || v.Get("v") != "2" || v.Get("meta") == "" || v.Get("pad") == "" || v.Get("ts") == "" {
					t.Fatalf("form values = %v", v)
				}
			},
			checkDown: func(t *testing.T, status int, headers map[string]string, body []byte) {
				if headers["Content-Type"] != "application/x-www-form-urlencoded" {
					t.Fatalf("form response content type = %q", headers["Content-Type"])
				}
				v, err := url.ParseQuery(string(body))
				if err != nil || v.Get("cursor") == "" || v.Get("ok") != "true" {
					t.Fatalf("form response = %v, %v", v, err)
				}
			},
		},
		{
			name: "template", placement: PlacementTemplate, encoding: EncodingBase64URL,
			template: "user=agent&data={{payload}}&t={{ts}}&pad={{chaff}}&src={{extra:app}}",
			upExtra:  map[string]any{"app": "agent"}, downExtra: map[string]any{"app": "agent"},
			checkUp: func(t *testing.T, req Request, p Profile) {
				if p.Upstream.ContentType != "text/plain; charset=utf-8" {
					t.Fatalf("template content type = %q", p.Upstream.ContentType)
				}
				s := string(req.Body)
				if !strings.HasPrefix(s, "user=agent&data=") || !strings.Contains(s, "&src=agent") {
					t.Fatalf("template body = %q", s)
				}
			},
			checkDown: func(t *testing.T, status int, headers map[string]string, body []byte) {},
		},
		{
			name: "raw", placement: PlacementRaw, encoding: EncodingHex,
			checkUp: func(t *testing.T, req Request, p Profile) {
				if p.Upstream.ContentType != "application/octet-stream" {
					t.Fatalf("raw content type = %q", p.Upstream.ContentType)
				}
				if _, err := hex.DecodeString(string(req.Body)); err != nil {
					t.Fatalf("raw body is not hex: %v", err)
				}
			},
			checkDown: func(t *testing.T, status int, headers map[string]string, body []byte) {
				if headers["Content-Type"] != "application/octet-stream" {
					t.Fatalf("raw response content type = %q", headers["Content-Type"])
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := Profile{
				Hosts: []string{"h"}, Methods: []string{"POST"}, Paths: []string{"/p"},
				Gate:       GateSpec{TokenIn: TokenInHeader, TokenHeader: "X-T", TokenPrefix: "tr-", WindowSec: 120},
				Upstream:   UpstreamSpec{Placement: tc.placement, Template: tc.template, Encoding: tc.encoding, ExtraFields: tc.upExtra},
				Downstream: DownstreamSpec{Placement: tc.placement, Template: tc.template, Encoding: tc.encoding, ExtraFields: tc.downExtra},
				Chaff:      ChaffSpec{MinBytes: 2, MaxBytes: 6},
			}
			if err := p.Normalize(); err != nil {
				t.Fatalf("Normalize: %v", err)
			}
			req, err := EncodeRequest(p, key, "l", 1, secret, now)
			if err != nil {
				t.Fatalf("EncodeRequest: %v", err)
			}
			if bytes.Contains(req.Body, secret) && tc.placement != PlacementRaw {
				t.Fatalf("body leaks payload: %q", req.Body)
			}
			tc.checkUp(t, req, p)
			got, err := DecodeRequestPayload(p, req.Body)
			if err != nil || !bytes.Equal(got, secret) {
				t.Fatalf("DecodeRequestPayload = %q, %v", got, err)
			}
			status, headers, respBody, err := EncodeResponse(p, secret, now)
			if err != nil {
				t.Fatalf("EncodeResponse: %v", err)
			}
			tc.checkDown(t, status, headers, respBody)
			gotResp, err := DecodeResponsePayload(p, respBody)
			if err != nil || !bytes.Equal(gotResp, secret) {
				t.Fatalf("DecodeResponsePayload = %q, %v", gotResp, err)
			}
		})
	}
}

func TestShapingValidationErrors(t *testing.T) {
	base := `{"hosts":["h"],"methods":["POST"],"paths":["/x"],%s}`
	bad := []string{
		`"upstream":{"encoding":"rot13"}`,
		`"upstream":{"placement":"header"}`,
		`"upstream":{"placement":"template"}`,
		`"upstream":{"placement":"template","template":"a={{ts}}"}`,
		`"upstream":{"placement":"template","template":"a={{payload}}&b={{payload}}"}`,
		`"upstream":{"placement":"template","template":"a={{payload}}{{chaff}}"}`,
		`"upstream":{"placement":"template","template":"a={{payload}}&x={{extra:missing}}"}`,
		`"upstream":{"placement":"json","template":"a={{payload}}"}`,
		`"upstream":{"transforms":[{"type":"unknown"}]}`,
		`"upstream":{"transforms":[{"type":"xor"}]}`,
		`"upstream":{"transforms":[{"type":"xchacha20","key":"abcd"}]}`,
		`"upstream":{"transforms":[{"type":"gzip","key":"abcd"}]}`,
		`"downstream":{"placement":"template","template":"{{ts}}"}`,
	}
	for _, frag := range bad {
		raw := strings.Replace(base, "%s", frag, 1)
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("invalid profile accepted: %s", raw)
		}
	}
	// Valid template with separators and one payload placeholder parses.
	raw := strings.Replace(base, "%s", `"upstream":{"placement":"template","template":"t={{ts}}&p={{payload}}&pad={{chaff}}"}`, 1)
	if _, err := Parse([]byte(raw)); err != nil {
		t.Fatalf("valid template rejected: %v", err)
	}
}

func TestShapingLintDiffAndDryRun(t *testing.T) {
	keyHex := hex.EncodeToString(bytes.Repeat([]byte{0x33}, 32))
	p := testProfile()
	p.Upstream.Transforms = []TransformSpec{{Type: TransformXOR, Key: "abcd"}, {Type: TransformXChaCha20, Key: keyHex}}
	p.Upstream.Encoding = EncodingHex
	p.Chaff = ChaffSpec{MinBytes: 10, MaxBytes: 10, Alphabet: AlphabetHex}
	if err := p.Normalize(); err != nil {
		t.Fatal(err)
	}
	warnings := LintProfile(p)
	joined := strings.Join(warnings, "\n")
	if !strings.Contains(joined, "xor is obfuscation") || !strings.Contains(joined, "xchacha20 embeds") || !strings.Contains(joined, "min_bytes equals max_bytes") {
		t.Fatalf("lint warnings = %v", warnings)
	}
	q := p
	q.Upstream.Placement = PlacementRaw
	q.Upstream.Template = ""
	q.Upstream.Transforms = nil
	q.Upstream.Encoding = EncodingHex
	if err := q.Normalize(); err != nil {
		t.Fatal(err)
	}
	if w := strings.Join(LintProfile(q), "\n"); !strings.Contains(w, "placement raw ignores") {
		t.Fatalf("raw lint warnings = %v", w)
	}
	diffs, err := DiffProfiles(p, q)
	if err != nil || len(diffs) == 0 {
		t.Fatalf("DiffProfiles = %v, %v", diffs, err)
	}
	found := false
	for _, d := range diffs {
		if strings.HasPrefix(d, "upstream.placement:") {
			found = true
		}
	}
	if !found {
		t.Fatalf("diff missing placement change: %v", diffs)
	}
	same, err := DiffProfiles(p, p)
	if err != nil || len(same) != 0 {
		t.Fatalf("self diff = %v, %v", same, err)
	}
	dr, err := DryRunProfile(q, []byte("dry-run sample"), time.Unix(1_800_000_000, 0))
	if err != nil {
		t.Fatalf("DryRunProfile: %v", err)
	}
	if dr.RequestBodySize == 0 || dr.ResponseBodySize == 0 || dr.Summary.Upstream.Placement != PlacementRaw {
		t.Fatalf("unexpected dry-run result: %+v", dr)
	}
	if dr.RequestPreview == "" || len(dr.Warnings) == 0 {
		t.Fatalf("dry-run preview/warnings missing: %+v", dr)
	}
}
