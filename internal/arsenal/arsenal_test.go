package arsenal

import (
	"strings"
	"testing"
)

func TestNormalizeEntryValidation(t *testing.T) {
	good := Entry{
		Name: "  Nginx 1.18 off-by-slash  ", Kind: "ZERODAY", Severity: "HIGH",
		MatchJSON:     `{"anchor_type":"host","all_contains":["nginx","1.18"],"vrf_ids":["vrf-1"]}`,
		CapabilityIDs: []string{"linux.cat", "linux.cat", " linux.ls "}, Tags: []string{"nginx", "nginx"},
	}
	e, err := NormalizeEntry(good)
	if err != nil {
		t.Fatalf("NormalizeEntry good: %v", err)
	}
	if e.Kind != KindZeroday || e.Severity != "high" || e.Status != StatusActive {
		t.Fatalf("normalized = %+v", e)
	}
	if len(e.CapabilityIDs) != 2 || len(e.Tags) != 1 {
		t.Fatalf("dedupe failed: caps=%v tags=%v", e.CapabilityIDs, e.Tags)
	}
	if !strings.Contains(e.MatchJSON, `"anchor_type":"host"`) {
		t.Fatalf("canonical match_json = %s", e.MatchJSON)
	}

	cases := []struct {
		name string
		e    Entry
		want string
	}{
		{"missing name", Entry{Kind: "weapon"}, "name required"},
		{"bad kind", Entry{Name: "x", Kind: "nuke"}, "kind must be"},
		{"bad severity", Entry{Name: "x", Kind: "weapon", Severity: "urgent"}, "severity must be"},
		{"bad status", Entry{Name: "x", Kind: "weapon", Status: "DELETED"}, "status must be"},
		{"zeroday without criteria", Entry{Name: "x", Kind: "zeroday"}, "require non-empty match criteria"},
		{"vrf only zeroday", Entry{Name: "x", Kind: "zeroday", MatchJSON: `{"vrf_ids":["vrf-1"]}`}, "require non-empty match criteria"},
		{"unknown field", Entry{Name: "x", Kind: "weapon", MatchJSON: `{"bogus":1}`}, "unknown field"},
		{"bad sha", Entry{Name: "x", Kind: "weapon", MatchJSON: `{"artifact_sha256":["abc"]}`}, "64 hex"},
		{"bad size bounds", Entry{Name: "x", Kind: "weapon", MatchJSON: `{"artifact_min_bytes":10,"artifact_max_bytes":5}`}, "artifact_min_bytes"},
		{"bad entity type", Entry{Name: "x", Kind: "weapon", MatchJSON: `{"entity_types":["HOST"]}`}, "unknown entity_type"},
		{"trailing json", Entry{Name: "x", Kind: "weapon", MatchJSON: `{} {}`}, "single JSON object"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NormalizeEntry(tc.e)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err=%v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestMatchEntity(t *testing.T) {
	spec, err := ParseMatchSpec(`{
		"entity_types":["entity_type_host"],
		"vrf_ids":["vrf-1"],
		"anchor_type":"hostname",
		"anchor_contains":"web-",
		"all_contains":["nginx","1.18"],
		"any_contains":["ubuntu","debian"]
	}`)
	if err != nil {
		t.Fatal(err)
	}
	ent := EntityView{
		ID: "e1", VRFID: "vrf-1", Type: "ENTITY_TYPE_HOST", Status: "ENTITY_STATUS_ACTIVE",
		PropsJSON: `{"hostname":"web-01","os_build":"Ubuntu 22.04","service":"nginx 1.18.0"}`,
		Anchors:   []Anchor{{Type: "hostname", Value: "web-01"}, {Type: "machine_id", Value: "m1"}},
	}
	rule, ok := spec.MatchEntity(ent)
	if !ok {
		t.Fatal("expected match")
	}
	for _, want := range []string{"entity_type=ENTITY_TYPE_HOST", "vrf_id=vrf-1", "anchor_type=hostname", "anchor_contains=web-", "all_contains=nginx,1.18", "any_contains=ubuntu|debian"} {
		if !strings.Contains(rule, want) {
			t.Errorf("rule %q missing %q", rule, want)
		}
	}

	// Each criterion is ANDed: missing one substring fails.
	noNginx := ent
	noNginx.PropsJSON = `{"hostname":"web-01","os_build":"Debian 12"}`
	if _, ok := spec.MatchEntity(noNginx); ok {
		t.Fatal("missing all_contains term should not match")
	}
	// Wrong project fails.
	otherVRF := ent
	otherVRF.VRFID = "vrf-2"
	if _, ok := spec.MatchEntity(otherVRF); ok {
		t.Fatal("wrong VRF should not match")
	}
	// Superseded nodes never match.
	sup := ent
	sup.Status = "ENTITY_STATUS_SUPERSEDED_BY_MERGE"
	if _, ok := spec.MatchEntity(sup); ok {
		t.Fatal("superseded entity should not match")
	}
	// Empty entity criteria never matches even if VRFIDs are set.
	artifactOnly, _ := ParseMatchSpec(`{"artifact_mime_contains":"pe","vrf_ids":["vrf-1"]}`)
	if _, ok := artifactOnly.MatchEntity(ent); ok {
		t.Fatal("artifact-only spec must not match entities")
	}
}

func TestMatchArtifact(t *testing.T) {
	sum := strings.Repeat("ab", 32)
	spec, err := ParseMatchSpec(`{"artifact_sha256":["` + strings.ToUpper(sum) + `"],"artifact_mime_contains":"application/x-executable","artifact_summary_contains":"BEACON","artifact_min_bytes":100,"artifact_max_bytes":1024}`)
	if err != nil {
		t.Fatal(err)
	}
	art := ArtifactView{ID: "a1", VRFID: "vrf-1", MimeType: "application/x-executable", Summary: "windows beacon sample", SHA256: sum, SizeBytes: 512}
	rule, ok := spec.MatchArtifact(art)
	if !ok {
		t.Fatal("expected artifact match")
	}
	if !strings.Contains(rule, "artifact_sha256=") || !strings.Contains(rule, "artifact_size=[100,1024]") {
		t.Fatalf("rule=%q", rule)
	}
	bad := art
	bad.SHA256 = strings.Repeat("cd", 32)
	if _, ok := spec.MatchArtifact(bad); ok {
		t.Fatal("wrong hash should not match")
	}
	bad = art
	bad.SizeBytes = 2048
	if _, ok := spec.MatchArtifact(bad); ok {
		t.Fatal("oversize artifact should not match")
	}
	empty, _ := ParseMatchSpec(`{"anchor_type":"hostname"}`)
	if _, ok := empty.MatchArtifact(art); ok {
		t.Fatal("entity-only spec must not match artifacts")
	}
}
