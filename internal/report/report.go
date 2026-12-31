// Package report renders deterministic engagement snapshots (Markdown/JSON)
// from the Teamserver read models. It performs no mutations and never adds
// fields not present in the source snapshot.
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

type Input struct {
	GeneratedAt time.Time
	VRF         string
	Sessions    []*pb.SessionSummary
	Graph       *pb.GetWorldGraphResponse
	Tasks       []*pb.Task
	Footprints  []*pb.FootprintRecord
	Events      []*pb.Event
	Payloads    []*pb.PayloadRecord
}

type Summary struct {
	Sessions         int    `json:"sessions"`
	Nodes            int    `json:"nodes"`
	Edges            int    `json:"edges"`
	Tasks            int    `json:"tasks"`
	Footprints       int    `json:"footprints"`
	PendingFootprint int    `json:"pending_footprints"`
	Events           int    `json:"events"`
	Payloads         int    `json:"payloads"`
	SecretNodes      int    `json:"secret_nodes"`
	IdentityNodes    int    `json:"identity_nodes"`
	WorldVersion     uint64 `json:"world_version"`
	Techniques       int    `json:"attack_techniques"`
}

type Session struct {
	SessionID   string `json:"session_id"`
	State       string `json:"state,omitempty"`
	Hostname    string `json:"hostname,omitempty"`
	Username    string `json:"username,omitempty"`
	VrfID       string `json:"vrf_id,omitempty"`
	ListenerID  string `json:"listener_id,omitempty"`
	ImplantUUID string `json:"implant_uuid,omitempty"`
}

type Node struct {
	EntityID   string `json:"entity_id"`
	EntityType string `json:"entity_type"`
	Label      string `json:"label,omitempty"`
	VrfID      string `json:"vrf_id"`
	Epoch      uint64 `json:"epoch"`
	RoeScope   string `json:"roe_scope,omitempty"`
	PropsJSON  string `json:"props_json,omitempty"`
	VersionSeq uint64 `json:"version_seq"`
}

type Edge struct {
	EdgeID     string `json:"edge_id"`
	Src        string `json:"src_entity_id"`
	Dst        string `json:"dst_entity_id"`
	EdgeType   string `json:"edge_type"`
	PropsJSON  string `json:"props_json,omitempty"`
	VersionSeq uint64 `json:"version_seq"`
}

type Task struct {
	TaskID       string `json:"task_id"`
	SessionID    string `json:"session_id"`
	CapabilityID string `json:"capability_id"`
	State        string `json:"state"`
	ErrorCode    string `json:"error_code,omitempty"`
	ErrorDetail  string `json:"error_detail,omitempty"`
	TraceID      string `json:"trace_id,omitempty"`
	ResultSHA256 string `json:"result_artifact_id,omitempty"`
	CreatedAt    string `json:"created_at,omitempty"`
}

type Footprint struct {
	FootprintID string `json:"footprint_id"`
	SessionID   string `json:"session_id"`
	TaskID      string `json:"task_id"`
	Kind        string `json:"kind"`
	Target      string `json:"target"`
	CleanupCap  string `json:"cleanup_capability_id"`
	Status      string `json:"status"`
	CleanedAt   string `json:"cleaned_at,omitempty"`
	CreatedAt   string `json:"created_at,omitempty"`
}

type Event struct {
	Seq       uint64 `json:"seq"`
	Topic     string `json:"topic"`
	Aggregate string `json:"aggregate"`
	TraceID   string `json:"trace_id,omitempty"`
	Time      string `json:"occurred_at,omitempty"`
	Payload   string `json:"payload_json,omitempty"`
}

type Payload struct {
	PayloadID  string `json:"payload_id"`
	ImplantID  string `json:"implant_uuid"`
	ListenerID string `json:"listener_id"`
	Name       string `json:"name"`
	SHA256     string `json:"sha256"`
	CreatedAt  string `json:"created_at,omitempty"`
}

type Snapshot struct {
	GeneratedAt time.Time       `json:"generated_at"`
	VRF         string          `json:"vrf,omitempty"`
	Summary     Summary         `json:"summary"`
	Sessions    []Session       `json:"sessions"`
	Nodes       []Node          `json:"nodes"`
	Edges       []Edge          `json:"edges"`
	Tasks       []Task          `json:"tasks"`
	Footprints  []Footprint     `json:"footprints"`
	Events      []Event         `json:"events"`
	Payloads    []Payload       `json:"payloads"`
	Attack      []AttackSummary `json:"attack,omitempty"`
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok && strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// nodeLabel extracts the identifying body field from a canonical node's
// props JSON (protojson of pb.Entity) without exposing unrelated details.
func nodeLabel(props string) string {
	var raw map[string]any
	if err := json.Unmarshal([]byte(props), &raw); err != nil {
		return ""
	}
	for _, bodyKey := range []string{"host", "endpoint", "identity", "secret", "session", "process", "artifact", "security_control"} {
		body, ok := raw[bodyKey].(map[string]any)
		if !ok {
			continue
		}
		switch bodyKey {
		case "host":
			if v := firstString(body, "hostname"); v != "" {
				return v
			}
		case "endpoint":
			ip := firstString(body, "ip")
			if ip != "" {
				if p, ok := body["port"].(float64); ok && p > 0 {
					return fmt.Sprintf("%s:%d", ip, int(p))
				}
				return ip
			}
		case "identity":
			if v := firstString(body, "name", "sid_or_arn"); v != "" {
				return v
			}
		case "secret":
			if v := firstString(body, "secret_id", "vault_ref"); v != "" {
				return v
			}
		case "session":
			if v := firstString(body, "session_id", "host_entity_id"); v != "" {
				return v
			}
		case "process":
			if name := firstString(body, "name", "path"); name != "" {
				if p, ok := body["pid"].(float64); ok && p > 0 {
					return fmt.Sprintf("%s[%d]", name, int(p))
				}
				return name
			}
		case "artifact":
			if v := firstString(body, "artifact_id", "sha256"); v != "" {
				return v
			}
		case "security_control":
			if v := firstString(body, "product", "name"); v != "" {
				return v
			}
		}
	}
	return ""
}

func ts(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// Build converts Teamserver protobuf read models into a report snapshot.
func Build(in Input) Snapshot {
	now := in.GeneratedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	snap := Snapshot{GeneratedAt: now.UTC(), VRF: in.VRF}
	for _, s := range in.Sessions {
		if s == nil {
			continue
		}
		snap.Sessions = append(snap.Sessions, Session{
			SessionID: s.GetSessionId(), State: s.GetState(),
			Hostname: s.GetHostname(), Username: s.GetUsername(), VrfID: s.GetVrfId(),
			ListenerID: s.GetListenerId(), ImplantUUID: s.GetImplantUuid(),
		})
	}
	if g := in.Graph; g != nil {
		snap.Summary.WorldVersion = g.GetWorldVersion()
		for _, n := range g.GetNodes() {
			if n == nil {
				continue
			}
			node := Node{
				EntityID: n.GetEntityId(), EntityType: n.GetEntityType(), Label: nodeLabel(n.GetPropsJson()),
				VrfID: n.GetVrfId(), Epoch: n.GetEpoch(), RoeScope: n.GetRoeScope(),
				PropsJSON: n.GetPropsJson(), VersionSeq: n.GetVersionSeq(),
			}
			snap.Nodes = append(snap.Nodes, node)
			switch node.EntityType {
			case pb.EntityType_ENTITY_TYPE_SECRET.String():
				snap.Summary.SecretNodes++
			case pb.EntityType_ENTITY_TYPE_IDENTITY.String():
				snap.Summary.IdentityNodes++
			}
		}
		for _, e := range g.GetEdges() {
			if e == nil {
				continue
			}
			snap.Edges = append(snap.Edges, Edge{
				EdgeID: e.GetEdgeId(), Src: e.GetSrcEntityId(), Dst: e.GetDstEntityId(),
				EdgeType: e.GetEdgeType(), PropsJSON: e.GetPropsJson(), VersionSeq: e.GetVersionSeq(),
			})
		}
	}
	for _, t := range in.Tasks {
		if t == nil {
			continue
		}
		var created *time.Time
		if t.GetCreatedAt() != nil && t.GetCreatedAt().IsValid() {
			x := t.GetCreatedAt().AsTime()
			created = &x
		}
		snap.Tasks = append(snap.Tasks, Task{
			TaskID: t.GetTaskId(), SessionID: t.GetSessionId(), CapabilityID: t.GetCapabilityId(),
			State: t.GetState().String(), ErrorCode: t.GetErrorCode().String(), ErrorDetail: t.GetErrorDetail(),
			TraceID: t.GetTraceId(), ResultSHA256: t.GetResultArtifactId(), CreatedAt: ts(created),
		})
	}
	for _, f := range in.Footprints {
		if f == nil {
			continue
		}
		var created, cleaned *time.Time
		if f.GetCreatedAt() != nil && f.GetCreatedAt().IsValid() {
			x := f.GetCreatedAt().AsTime()
			created = &x
		}
		if f.GetCleanedAt() != nil && f.GetCleanedAt().IsValid() {
			x := f.GetCleanedAt().AsTime()
			cleaned = &x
		}
		snap.Footprints = append(snap.Footprints, Footprint{
			FootprintID: f.GetFootprintId(), SessionID: f.GetSessionId(), TaskID: f.GetTaskId(),
			Kind: f.GetKind(), Target: f.GetTarget(), CleanupCap: f.GetCleanupCapabilityId(),
			Status: f.GetStatus(), CreatedAt: ts(created), CleanedAt: ts(cleaned),
		})
	}
	for _, e := range in.Events {
		if e == nil {
			continue
		}
		var when *time.Time
		if e.GetOccurredAt() != nil && e.GetOccurredAt().IsValid() {
			x := e.GetOccurredAt().AsTime()
			when = &x
		}
		snap.Events = append(snap.Events, Event{
			Seq: e.GetSeq(), Topic: e.GetTopic(), Aggregate: e.GetAggregateType() + ":" + e.GetAggregateId(),
			TraceID: e.GetTraceId(), Time: ts(when), Payload: string(e.GetPayloadJson()),
		})
	}
	for _, p := range in.Payloads {
		if p == nil {
			continue
		}
		var created *time.Time
		if p.GetCreatedAt() != nil && p.GetCreatedAt().IsValid() {
			x := p.GetCreatedAt().AsTime()
			created = &x
		}
		snap.Payloads = append(snap.Payloads, Payload{
			PayloadID: p.GetPayloadId(), ImplantID: p.GetImplantUuid(), ListenerID: p.GetListenerId(),
			Name: p.GetName(), SHA256: p.GetSha256(), CreatedAt: ts(created),
		})
	}
	snap.Summary.Sessions = len(snap.Sessions)
	snap.Summary.Nodes = len(snap.Nodes)
	snap.Summary.Edges = len(snap.Edges)
	snap.Summary.Tasks = len(snap.Tasks)
	snap.Summary.Footprints = len(snap.Footprints)
	snap.Summary.Events = len(snap.Events)
	snap.Summary.Payloads = len(snap.Payloads)
	snap.Attack = buildAttack(snap.Tasks)
	snap.Summary.Techniques = len(snap.Attack)
	for _, f := range snap.Footprints {
		if f.Status == "PENDING_CLEANUP" {
			snap.Summary.PendingFootprint++
		}
	}
	return snap
}

func mdCell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > 160 {
		s = s[:157] + "..."
	}
	return s
}

func mdTable(b *strings.Builder, headers []string, rows [][]string) {
	b.WriteString("| " + strings.Join(headers, " | ") + " |\n")
	sep := make([]string, len(headers))
	for i := range sep {
		sep[i] = "---"
	}
	b.WriteString("| " + strings.Join(sep, " | ") + " |\n")
	for _, row := range rows {
		cells := make([]string, len(row))
		for i := range row {
			cells[i] = mdCell(row[i])
		}
		b.WriteString("| " + strings.Join(cells, " | ") + " |\n")
	}
}

// Markdown renders a human-readable report draft.
func (s Snapshot) Markdown() string {
	var b strings.Builder
	b.WriteString("# CyberStrike Engagement Report\n\n")
	fmt.Fprintf(&b, "- Generated: `%s`\n", s.GeneratedAt.UTC().Format(time.RFC3339))
	if s.VRF != "" {
		fmt.Fprintf(&b, "- VRF filter: `%s`\n", s.VRF)
	}
	b.WriteString("\n## Summary\n\n")
	fmt.Fprintf(&b, "- Sessions: **%d**\n", s.Summary.Sessions)
	fmt.Fprintf(&b, "- World graph: **%d** nodes / **%d** edges (world_version `%d`)\n",
		s.Summary.Nodes, s.Summary.Edges, s.Summary.WorldVersion)
	fmt.Fprintf(&b, "- Offline findings: **%d** identity nodes / **%d** secret nodes\n",
		s.Summary.IdentityNodes, s.Summary.SecretNodes)
	fmt.Fprintf(&b, "- Tasks: **%d**, payload lineage records: **%d**\n", s.Summary.Tasks, s.Summary.Payloads)
	fmt.Fprintf(&b, "- Footprints: **%d** total / **%d** pending cleanup\n",
		s.Summary.Footprints, s.Summary.PendingFootprint)
	fmt.Fprintf(&b, "- Outbox events: **%d**\n", s.Summary.Events)

	if len(s.Attack) > 0 {
		b.WriteString("\n## ATT&CK Coverage (advisory)\n\n")
		rows := make([][]string, 0, len(s.Attack))
		for _, a := range s.Attack {
			rows = append(rows, []string{a.TechniqueID, a.Name, a.Tactic, fmt.Sprintf("%d", a.Tasks), strings.Join(a.Capabilities, ", ")})
		}
		mdTable(&b, []string{"Technique", "Name", "Tactic", "Tasks", "Capabilities"}, rows)
	}

	b.WriteString("\n## Sessions\n\n")
	if len(s.Sessions) == 0 {
		b.WriteString("_No sessions recorded._\n")
	} else {
		rows := make([][]string, 0, len(s.Sessions))
		for _, x := range s.Sessions {
			rows = append(rows, []string{x.SessionID, x.State, x.Hostname, x.Username, x.VrfID})
		}
		mdTable(&b, []string{"Session", "State", "Hostname", "Username", "VRF"}, rows)
	}

	b.WriteString("\n## World Graph\n\n")
	if len(s.Nodes) == 0 {
		b.WriteString("_No world-model entities recorded._\n")
	} else {
		// Group counts by entity type, then list non-session entities.
		counts := map[string]int{}
		for _, n := range s.Nodes {
			counts[n.EntityType]++
		}
		types := make([]string, 0, len(counts))
		for k := range counts {
			types = append(types, k)
		}
		sort.Strings(types)
		b.WriteString("Entity counts: ")
		parts := make([]string, 0, len(types))
		for _, k := range types {
			parts = append(parts, fmt.Sprintf("`%s`=%d", k, counts[k]))
		}
		b.WriteString(strings.Join(parts, ", ") + "\n\n")
		rows := make([][]string, 0, len(s.Nodes))
		for _, n := range s.Nodes {
			rows = append(rows, []string{n.EntityID, n.EntityType, n.Label, n.VrfID, n.RoeScope, n.PropsJSON})
		}
		mdTable(&b, []string{"Entity", "Type", "Label", "VRF", "RoE", "Props"}, rows)
	}
	if len(s.Edges) > 0 {
		b.WriteString("\n### Edges\n\n")
		rows := make([][]string, 0, len(s.Edges))
		for _, e := range s.Edges {
			rows = append(rows, []string{e.Src, e.EdgeType, e.Dst, e.PropsJSON})
		}
		mdTable(&b, []string{"Source", "Type", "Destination", "Props"}, rows)
	}

	b.WriteString("\n## Task Ledger\n\n")
	if len(s.Tasks) == 0 {
		b.WriteString("_No tasks recorded._\n")
	} else {
		rows := make([][]string, 0, len(s.Tasks))
		for _, t := range s.Tasks {
			rows = append(rows, []string{t.TaskID, t.SessionID, t.CapabilityID, t.State, t.ErrorCode, t.TraceID})
		}
		mdTable(&b, []string{"Task", "Session", "Capability", "State", "Error", "Trace"}, rows)
	}

	b.WriteString("\n## Footprint Cleanup\n\n")
	if len(s.Footprints) == 0 {
		b.WriteString("_No footprints recorded._\n")
	} else {
		rows := make([][]string, 0, len(s.Footprints))
		for _, f := range s.Footprints {
			rows = append(rows, []string{f.FootprintID, f.SessionID, f.Kind, f.Target, f.CleanupCap, f.Status, f.CleanedAt})
		}
		mdTable(&b, []string{"Footprint", "Session", "Kind", "Target", "Cleanup", "Status", "Cleaned"}, rows)
	}

	b.WriteString("\n## Payload Lineage\n\n")
	if len(s.Payloads) == 0 {
		b.WriteString("_No payloads recorded._\n")
	} else {
		rows := make([][]string, 0, len(s.Payloads))
		for _, p := range s.Payloads {
			rows = append(rows, []string{p.PayloadID, p.Name, p.SHA256, p.ListenerID, p.CreatedAt})
		}
		mdTable(&b, []string{"Payload", "Name", "SHA-256", "Listener", "Created"}, rows)
	}

	b.WriteString("\n## Audit Timeline (Outbox Events)\n\n")
	if len(s.Events) == 0 {
		b.WriteString("_No events recorded._\n")
	} else {
		rows := make([][]string, 0, len(s.Events))
		for _, e := range s.Events {
			rows = append(rows, []string{fmt.Sprintf("%d", e.Seq), e.Time, e.Topic, e.Aggregate, e.TraceID, e.Payload})
		}
		mdTable(&b, []string{"Seq", "Time", "Topic", "Aggregate", "Trace", "Payload"}, rows)
	}

	b.WriteString("\n---\n\n")
	b.WriteString("Generated from CyberStrike Teamserver read models; secrets are represented by fingerprints only.\n")
	return b.String()
}

// JSON renders the snapshot as stable, indented JSON.
func (s Snapshot) JSON() ([]byte, error) {
	return json.MarshalIndent(s, "", "  ")
}
