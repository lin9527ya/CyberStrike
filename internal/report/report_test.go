package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func TestBuildAndMarkdownReport(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	snap := Build(Input{
		GeneratedAt: now,
		VRF:         "vrf-test",
		Sessions:    []*pb.SessionSummary{{SessionId: "s-1", State: "ONLINE", Hostname: "host1", Username: "alice", VrfId: "vrf-test"}},
		Graph: &pb.GetWorldGraphResponse{WorldVersion: 7, Nodes: []*pb.GraphNode{
			{EntityId: "e-host", EntityType: "ENTITY_TYPE_HOST", VrfId: "vrf-test", RoeScope: "lab", PropsJson: `{"host":{"hostname":"host1"}}`},
			{EntityId: "e-secret", EntityType: "ENTITY_TYPE_SECRET", VrfId: "vrf-test", PropsJson: `{"secret":{"secret_id":"sha256fp"}}`},
			{EntityId: "e-id", EntityType: "ENTITY_TYPE_IDENTITY", VrfId: "vrf-test", PropsJson: `{"identity":{"name":"alice"}}`},
		}, Edges: []*pb.GraphEdge{{EdgeId: "edge-1", SrcEntityId: "e-id", DstEntityId: "e-secret", EdgeType: "EDGE_TYPE_VALID_ACCESS"}}},
		Tasks: []*pb.Task{{TaskId: "t-1", SessionId: "s-1", CapabilityId: "linux.cat",
			State: pb.TaskState_TASK_STATE_COMMITTED, TraceId: "trace-1", CreatedAt: timestamppb.New(now)}},
		Footprints: []*pb.FootprintRecord{{FootprintId: "f-1", SessionId: "s-1", Kind: "FILE", Target: "/tmp/a",
			CleanupCapabilityId: "linux.rm", Status: "PENDING_CLEANUP", CreatedAt: timestamppb.New(now)}},
		Events: []*pb.Event{{Seq: 5, Topic: "analyzer.graph_diff.applied", AggregateType: "artifact", AggregateId: "abc",
			TraceId: "trace-1", OccurredAt: timestamppb.New(now), PayloadJson: []byte(`{"facts":4}`)}},
		Payloads: []*pb.PayloadRecord{{PayloadId: "p-1", Name: "payload.bin", Sha256: "deadbeef", ListenerId: "l-1", CreatedAt: timestamppb.New(now)}},
	})
	if snap.Summary.SecretNodes != 1 || snap.Summary.IdentityNodes != 1 || snap.Summary.PendingFootprint != 1 ||
		snap.Summary.Nodes != 3 || snap.Summary.Edges != 1 || snap.Summary.Payloads != 1 {
		t.Fatalf("summary = %+v", snap.Summary)
	}
	if snap.Nodes[0].Label != "host1" || snap.Nodes[1].Label != "sha256fp" || snap.Nodes[2].Label != "alice" {
		t.Fatalf("node labels = %q %q %q", snap.Nodes[0].Label, snap.Nodes[1].Label, snap.Nodes[2].Label)
	}
	md := snap.Markdown()
	for _, want := range []string{
		"# CyberStrike Engagement Report", "vrf-test", "Entity counts:", "e-secret",
		"EDGE_TYPE_VALID_ACCESS", "linux.cat", "PENDING_CLEANUP", "payload.bin",
		"analyzer.graph_diff.applied", "Outbox events: **1**",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q", want)
		}
	}
	raw, err := snap.JSON()
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if decoded["summary"] == nil {
		t.Fatalf("missing summary in JSON: %s", raw)
	}
}

func TestAttackMappingHTMLAndNavigator(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	snap := Build(Input{
		GeneratedAt: now,
		Graph: &pb.GetWorldGraphResponse{Nodes: []*pb.GraphNode{{
			EntityId: "e-xss", EntityType: "ENTITY_TYPE_HOST", VrfId: "v", PropsJson: `{"host":{"hostname":"<script>alert(1)</script>"}}`,
		}}},
		Tasks: []*pb.Task{
			{TaskId: "t-1", SessionId: "s-1", CapabilityId: "linux.port_scan", State: pb.TaskState_TASK_STATE_COMMITTED},
			{TaskId: "t-2", SessionId: "s-1", CapabilityId: "linux.port_scan", State: pb.TaskState_TASK_STATE_COMMITTED},
			{TaskId: "t-3", SessionId: "s-1", CapabilityId: "linux.bof_pe", State: pb.TaskState_TASK_STATE_COMMITTED},
			{TaskId: "t-4", SessionId: "s-1", CapabilityId: "custom.unmapped", State: pb.TaskState_TASK_STATE_COMMITTED},
		},
	})
	if snap.Summary.Techniques != 3 || len(snap.Attack) != 3 {
		t.Fatalf("attack summary = %d %+v", snap.Summary.Techniques, snap.Attack)
	}
	byID := map[string]AttackSummary{}
	for _, a := range snap.Attack {
		byID[a.TechniqueID] = a
	}
	if byID["T1046"].Tasks != 2 || byID["T1046"].Name != "Network Service Discovery" {
		t.Fatalf("T1046 summary = %+v", byID["T1046"])
	}
	if byID["T1055"].Tasks != 1 || byID["T1620"].Tasks != 1 {
		t.Fatalf("bof_pe mapping = %+v", snap.Attack)
	}
	md := snap.Markdown()
	if !strings.Contains(md, "## ATT&CK Coverage (advisory)") || !strings.Contains(md, "T1046") {
		t.Fatalf("markdown missing attack section: %s", md)
	}
	html := snap.HTML()
	for _, want := range []string{"<!doctype html>", "CyberStrike Engagement Report", "T1046", "T1620", "<style>"} {
		if !strings.Contains(html, want) {
			t.Errorf("html missing %q", want)
		}
	}
	if strings.Contains(html, "<script") {
		t.Fatalf("HTML contains unescaped script content")
	}
	if !strings.Contains(html, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatalf("HTML did not escape node label")
	}
	layer, err := snap.NavigatorLayer()
	if err != nil {
		t.Fatalf("NavigatorLayer: %v", err)
	}
	var nav struct {
		Techniques []struct {
			TechniqueID string `json:"techniqueID"`
			Score       int    `json:"score"`
		} `json:"techniques"`
	}
	if err := json.Unmarshal(layer, &nav); err != nil {
		t.Fatalf("navigator json: %v", err)
	}
	if len(nav.Techniques) != 3 {
		t.Fatalf("navigator techniques = %+v", nav.Techniques)
	}
}
