// Package arsenal implements the declarative weapon / private 0-day contract
// registry validation and deterministic local fingerprint matching. It never
// executes capabilities: matched capability_ids are only hints that still flow
// through the normal policy, RoE, HITL and lease gates when submitted as tasks.
package arsenal

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

const (
	KindWeapon      = "weapon"
	KindZeroday     = "zeroday"
	KindRecipe      = "recipe"
	KindFingerprint = "fingerprint"

	StatusActive  = "ACTIVE"
	StatusRetired = "RETIRED"

	MaxNameBytes    = 160
	MaxSummaryBytes = 4096
	MaxMatchJSON    = 64 << 10
	MaxListItems    = 128
)

var validSeverities = map[string]bool{
	"low": true, "medium": true, "high": true, "critical": true,
}

// Entry is one persisted arsenal record.
type Entry struct {
	ID            string
	Name          string
	Kind          string
	Severity      string
	Summary       string
	VRFID         string
	MatchJSON     string
	CapabilityIDs []string
	Tags          []string
	Status        string
	CreatedBy     string
	CreatedAt     int64
	UpdatedAt     int64
}

// MatchSpec is the JSON schema stored in ArsenalEntry.MatchJSON. Every field is
// optional; all present criteria are ANDed. Fields prefixed with Entity apply
// only to world-model entity matching; fields prefixed with Artifact apply only
// to artifact (blob) matching. VRFIDs filters both target kinds.
type MatchSpec struct {
	EntityTypes []string `json:"entity_types,omitempty"`
	VRFIDs      []string `json:"vrf_ids,omitempty"`

	AnchorType     string   `json:"anchor_type,omitempty"`
	AnchorContains string   `json:"anchor_contains,omitempty"`
	AllContains    []string `json:"all_contains,omitempty"`
	AnyContains    []string `json:"any_contains,omitempty"`

	ArtifactSHA256          []string `json:"artifact_sha256,omitempty"`
	ArtifactMimeContains    string   `json:"artifact_mime_contains,omitempty"`
	ArtifactSummaryContains string   `json:"artifact_summary_contains,omitempty"`
	ArtifactMinBytes        int64    `json:"artifact_min_bytes,omitempty"`
	ArtifactMaxBytes        int64    `json:"artifact_max_bytes,omitempty"`
}

// Anchor is one entity anchor row.
type Anchor struct {
	Type  string
	Value string
}

// EntityView is the subset of a canonical world-model node used for matching.
type EntityView struct {
	ID        string
	VRFID     string
	Type      string
	Status    string
	PropsJSON string
	Anchors   []Anchor
}

// ArtifactView is the subset of an artifact blob row used for matching.
type ArtifactView struct {
	ID        string
	VRFID     string
	MimeType  string
	Summary   string
	SHA256    string
	SizeBytes int64
}

func validKind(kind string) bool {
	switch kind {
	case KindWeapon, KindZeroday, KindRecipe, KindFingerprint:
		return true
	}
	return false
}

func validStatus(status string) bool {
	switch status {
	case StatusActive, StatusRetired:
		return true
	}
	return false
}

func normalizeList(items []string, maxLen, maxItems int) ([]string, error) {
	seen := map[string]bool{}
	out := make([]string, 0, len(items))
	for _, raw := range items {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		if len(v) > maxLen {
			return nil, fmt.Errorf("value %q exceeds %d bytes", v, maxLen)
		}
		if seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
		if len(out) > maxItems {
			return nil, fmt.Errorf("too many values (max %d)", maxItems)
		}
	}
	return out, nil
}

func normalizeEntityTypes(in []string) ([]string, error) {
	out, err := normalizeList(in, 64, 32)
	if err != nil {
		return nil, err
	}
	for i, t := range out {
		name := strings.ToUpper(t)
		if _, ok := pb.EntityType_value[name]; !ok || name == "ENTITY_TYPE_UNSPECIFIED" {
			return nil, fmt.Errorf("unknown entity_type %q", t)
		}
		out[i] = name
	}
	return out, nil
}

func normalizeSHA256(in []string) ([]string, error) {
	out, err := normalizeList(in, 64, 64)
	if err != nil {
		return nil, err
	}
	for i, s := range out {
		lower := strings.ToLower(s)
		if len(lower) != 64 {
			return nil, fmt.Errorf("artifact_sha256 %q must be 64 hex characters", s)
		}
		if _, err := hex.DecodeString(lower); err != nil {
			return nil, fmt.Errorf("artifact_sha256 %q is not hex", s)
		}
		out[i] = lower
	}
	return out, nil
}

// Normalize validates and canonicalizes a match specification.
func NormalizeSpec(s MatchSpec) (MatchSpec, error) {
	var err error
	if s.EntityTypes, err = normalizeEntityTypes(s.EntityTypes); err != nil {
		return MatchSpec{}, err
	}
	if s.VRFIDs, err = normalizeList(s.VRFIDs, 64, 32); err != nil {
		return MatchSpec{}, errors.New("vrf_ids: " + err.Error())
	}
	s.AnchorType = strings.TrimSpace(s.AnchorType)
	s.AnchorContains = strings.TrimSpace(s.AnchorContains)
	s.ArtifactMimeContains = strings.TrimSpace(s.ArtifactMimeContains)
	s.ArtifactSummaryContains = strings.TrimSpace(s.ArtifactSummaryContains)
	if len(s.AnchorType) > 128 {
		return MatchSpec{}, errors.New("anchor_type must be <= 128 bytes")
	}
	if len(s.AnchorContains) > 256 {
		return MatchSpec{}, errors.New("anchor_contains must be <= 256 bytes")
	}
	if s.AllContains, err = normalizeList(s.AllContains, 256, 32); err != nil {
		return MatchSpec{}, errors.New("all_contains: " + err.Error())
	}
	if s.AnyContains, err = normalizeList(s.AnyContains, 256, 32); err != nil {
		return MatchSpec{}, errors.New("any_contains: " + err.Error())
	}
	if s.ArtifactSHA256, err = normalizeSHA256(s.ArtifactSHA256); err != nil {
		return MatchSpec{}, err
	}
	if len(s.ArtifactMimeContains) > 256 {
		return MatchSpec{}, errors.New("artifact_mime_contains must be <= 256 bytes")
	}
	if len(s.ArtifactSummaryContains) > 256 {
		return MatchSpec{}, errors.New("artifact_summary_contains must be <= 256 bytes")
	}
	if s.ArtifactMinBytes < 0 || s.ArtifactMaxBytes < 0 {
		return MatchSpec{}, errors.New("artifact size bounds must be >= 0")
	}
	if s.ArtifactMaxBytes > 0 && s.ArtifactMinBytes > s.ArtifactMaxBytes {
		return MatchSpec{}, errors.New("artifact_min_bytes must be <= artifact_max_bytes")
	}
	return s, nil
}

// ParseMatchSpec parses and validates a match JSON document. Empty input is an
// empty spec. Unknown fields are rejected to catch operator typos.
func ParseMatchSpec(raw string) (MatchSpec, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "null" {
		return MatchSpec{}, nil
	}
	if len(raw) > MaxMatchJSON {
		return MatchSpec{}, fmt.Errorf("match_json exceeds %d bytes", MaxMatchJSON)
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
	dec.DisallowUnknownFields()
	var s MatchSpec
	if err := dec.Decode(&s); err != nil {
		return MatchSpec{}, fmt.Errorf("match_json is invalid: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return MatchSpec{}, errors.New("match_json must contain a single JSON object")
	}
	return NormalizeSpec(s)
}

// HasEntityCriteria reports whether the spec carries any world-model criterion.
func (s MatchSpec) HasEntityCriteria() bool {
	return len(s.EntityTypes) > 0 || s.AnchorType != "" || s.AnchorContains != "" ||
		len(s.AllContains) > 0 || len(s.AnyContains) > 0
}

// HasArtifactCriteria reports whether the spec carries any artifact criterion.
func (s MatchSpec) HasArtifactCriteria() bool {
	return len(s.ArtifactSHA256) > 0 || s.ArtifactMimeContains != "" ||
		s.ArtifactSummaryContains != "" || s.ArtifactMinBytes > 0 || s.ArtifactMaxBytes > 0
}

// Empty reports whether no match criterion at all is set.
func (s MatchSpec) Empty() bool {
	return !s.HasEntityCriteria() && !s.HasArtifactCriteria() && len(s.VRFIDs) == 0
}

// Marshal returns canonical compact JSON for persistence.
func (s MatchSpec) Marshal() string {
	raw, err := json.Marshal(s)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

func normalizeCapabilityIDs(in []string) ([]string, error) {
	return normalizeList(in, 128, 64)
}

// NormalizeEntry validates and canonicalizes an entry. Servers must still
// verify capability_ids exist in the capability registry and project scope.
func NormalizeEntry(e Entry) (Entry, error) {
	e.ID = strings.TrimSpace(e.ID)
	e.Name = strings.TrimSpace(e.Name)
	e.Kind = strings.ToLower(strings.TrimSpace(e.Kind))
	e.Severity = strings.ToLower(strings.TrimSpace(e.Severity))
	e.Summary = strings.TrimSpace(e.Summary)
	e.VRFID = strings.TrimSpace(e.VRFID)
	e.Status = strings.ToUpper(strings.TrimSpace(e.Status))
	if e.Name == "" {
		return Entry{}, errors.New("name required")
	}
	if len(e.Name) > MaxNameBytes {
		return Entry{}, fmt.Errorf("name must be <= %d bytes", MaxNameBytes)
	}
	if !validKind(e.Kind) {
		return Entry{}, errors.New("kind must be weapon, zeroday, recipe or fingerprint")
	}
	if e.Severity == "" {
		e.Severity = "medium"
	}
	if !validSeverities[e.Severity] {
		return Entry{}, errors.New("severity must be low, medium, high or critical")
	}
	if len(e.Summary) > MaxSummaryBytes {
		return Entry{}, fmt.Errorf("summary must be <= %d bytes", MaxSummaryBytes)
	}
	if e.Status == "" {
		e.Status = StatusActive
	}
	if !validStatus(e.Status) {
		return Entry{}, errors.New("status must be ACTIVE or RETIRED")
	}
	spec, err := ParseMatchSpec(e.MatchJSON)
	if err != nil {
		return Entry{}, err
	}
	if (e.Kind == KindZeroday || e.Kind == KindFingerprint) && !spec.HasEntityCriteria() && !spec.HasArtifactCriteria() {
		return Entry{}, fmt.Errorf("%s entries require non-empty match criteria", e.Kind)
	}
	e.MatchJSON = spec.Marshal()
	if e.CapabilityIDs, err = normalizeCapabilityIDs(e.CapabilityIDs); err != nil {
		return Entry{}, errors.New("capability_ids: " + err.Error())
	}
	if e.Tags, err = normalizeList(e.Tags, 64, 32); err != nil {
		return Entry{}, errors.New("tags: " + err.Error())
	}
	return e, nil
}

func containsFold(haystack, needle string) bool {
	return strings.Contains(strings.ToLower(haystack), strings.ToLower(needle))
}

func listContainsFold(items []string, value string) bool {
	for _, it := range items {
		if strings.EqualFold(it, value) {
			return true
		}
	}
	return false
}

// MatchEntity evaluates s against one active world-model entity. It returns a
// stable rule summary when the entity matches.
func (s MatchSpec) MatchEntity(e EntityView) (string, bool) {
	if !s.HasEntityCriteria() {
		return "", false
	}
	if strings.Contains(strings.ToUpper(e.Status), "SUPERSEDED") || strings.EqualFold(e.Status, "TOMBSTONED") {
		return "", false
	}
	parts := make([]string, 0, 8)
	if len(s.EntityTypes) > 0 {
		typ := strings.ToUpper(strings.TrimSpace(e.Type))
		if !listContainsFold(s.EntityTypes, typ) {
			return "", false
		}
		parts = append(parts, "entity_type="+typ)
	}
	if len(s.VRFIDs) > 0 {
		if !listContainsFold(s.VRFIDs, e.VRFID) {
			return "", false
		}
		parts = append(parts, "vrf_id="+e.VRFID)
	}
	if s.AnchorType != "" {
		matched := false
		for _, a := range e.Anchors {
			if strings.EqualFold(strings.TrimSpace(a.Type), s.AnchorType) {
				matched = true
				break
			}
		}
		if !matched {
			return "", false
		}
		parts = append(parts, "anchor_type="+s.AnchorType)
	}
	var anchorText strings.Builder
	for _, a := range e.Anchors {
		anchorText.WriteString(a.Type)
		anchorText.WriteByte(' ')
		anchorText.WriteString(a.Value)
		anchorText.WriteByte(' ')
	}
	if s.AnchorContains != "" {
		if !containsFold(anchorText.String(), s.AnchorContains) {
			return "", false
		}
		parts = append(parts, "anchor_contains="+s.AnchorContains)
	}
	text := anchorText.String() + " " + e.PropsJSON
	if len(s.AllContains) > 0 {
		for _, needle := range s.AllContains {
			if !containsFold(text, needle) {
				return "", false
			}
		}
		parts = append(parts, "all_contains="+strings.Join(s.AllContains, ","))
	}
	if len(s.AnyContains) > 0 {
		matched := false
		for _, needle := range s.AnyContains {
			if containsFold(text, needle) {
				matched = true
				break
			}
		}
		if !matched {
			return "", false
		}
		parts = append(parts, "any_contains="+strings.Join(s.AnyContains, "|"))
	}
	return strings.Join(parts, ";"), true
}

// MatchArtifact evaluates s against one artifact blob row.
func (s MatchSpec) MatchArtifact(a ArtifactView) (string, bool) {
	if !s.HasArtifactCriteria() {
		return "", false
	}
	parts := make([]string, 0, 6)
	if len(s.VRFIDs) > 0 {
		if !listContainsFold(s.VRFIDs, a.VRFID) {
			return "", false
		}
		parts = append(parts, "vrf_id="+a.VRFID)
	}
	if len(s.ArtifactSHA256) > 0 {
		sum := strings.ToLower(strings.TrimSpace(a.SHA256))
		if sum == "" || !listContainsFold(s.ArtifactSHA256, sum) {
			return "", false
		}
		parts = append(parts, "artifact_sha256="+sum)
	}
	if s.ArtifactMimeContains != "" {
		if !containsFold(a.MimeType, s.ArtifactMimeContains) {
			return "", false
		}
		parts = append(parts, "artifact_mime_contains="+s.ArtifactMimeContains)
	}
	if s.ArtifactSummaryContains != "" {
		if !containsFold(a.Summary, s.ArtifactSummaryContains) {
			return "", false
		}
		parts = append(parts, "artifact_summary_contains="+s.ArtifactSummaryContains)
	}
	if s.ArtifactMinBytes > 0 && a.SizeBytes < s.ArtifactMinBytes {
		return "", false
	}
	if s.ArtifactMaxBytes > 0 && a.SizeBytes > s.ArtifactMaxBytes {
		return "", false
	}
	if s.ArtifactMinBytes > 0 || s.ArtifactMaxBytes > 0 {
		parts = append(parts, fmt.Sprintf("artifact_size=[%d,%d]", s.ArtifactMinBytes, s.ArtifactMaxBytes))
	}
	return strings.Join(parts, ";"), true
}
