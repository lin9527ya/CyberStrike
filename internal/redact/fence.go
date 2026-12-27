package redact

import (
	"encoding/json"
	"strings"
)

// TaintFence wraps untrusted target-derived text in a per-request random
// delimiter. Any occurrence of the delimiter token inside the payload is
// defanged before wrapping so target text cannot break out of the data block.
type TaintFence struct {
	Token string `json:"token"`
	Open  string `json:"open"`
	Close string `json:"close"`
}

// NewTaintFence creates a fresh random 64-bit boundary token.
func NewTaintFence() (*TaintFence, error) {
	tok, err := GenerateFenceToken()
	if err != nil {
		return nil, err
	}
	return &TaintFence{
		Token: tok,
		Open:  "[[UNTRUSTED_TARGET_DATA_" + tok + "]]",
		Close: "[[/UNTRUSTED_TARGET_DATA_" + tok + "]]",
	}, nil
}

// Defang neutralizes any attempt in untrusted text to include the fence
// markers. It replaces the exact token and the marker prefix; the resulting
// payload can never contain the active delimiter sequence.
func (f *TaintFence) Defang(s string) string {
	s = strings.ReplaceAll(s, "[[UNTRUSTED_TARGET_DATA_", "[[ESCAPED_UNTRUSTED_TARGET_DATA_")
	s = strings.ReplaceAll(s, "[[/UNTRUSTED_TARGET_DATA_", "[[ESCAPED_UNTRUSTED_TARGET_DATA_")
	if len(f.Token) > 2 {
		s = strings.ReplaceAll(s, f.Token, f.Token[:len(f.Token)/2]+"_"+f.Token[len(f.Token)/2:])
	}
	return s
}

// WrapPayload returns the fenced, read-only untrusted block.
func (f *TaintFence) WrapPayload(payload string) string {
	return f.Open + "\n" + f.Defang(payload) + "\n" + f.Close
}

// WrapJSON serializes a value and wraps it as untrusted data.
func (f *TaintFence) WrapJSON(v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return f.WrapPayload(string(raw)), nil
}
