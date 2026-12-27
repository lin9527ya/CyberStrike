package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/board"
	"github.com/cyberstrike/cyberstrike/internal/redact"
)

func toMap(v any) (map[string]any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Server) buildProjection(ctx context.Context, vrf string, limit int) (*board.Projection, error) {
	graph, err := s.client.GetWorldGraph(ctx, &pb.GetWorldGraphRequest{VrfId: vrf})
	if err != nil {
		return nil, err
	}
	b := &board.Builder{Redactor: s.redactor, Now: s.now}
	if limit > 0 {
		b.MaxEntities = limit
	}
	return b.Build(vrf, graph)
}

func (s *Server) toolQueryWorldGraph(ctx context.Context, args map[string]any) (map[string]any, error) {
	vrf := str(args["vrf_id"])
	limit := 0
	if v, ok := args["limit"]; ok {
		n, _ := argInt(v)
		limit = int(n)
	}
	p, err := s.buildProjection(ctx, vrf, limit)
	if err != nil {
		return nil, toolErr("E_CONTROL_ERROR", err)
	}
	return toMap(p)
}

func (s *Server) toolQueryAttackPaths(ctx context.Context, args map[string]any) (map[string]any, error) {
	vrf := str(args["vrf_id"])
	from := str(args["from"])
	to := str(args["to"])
	maxHops := 4
	if v, ok := args["max_hops"]; ok {
		n, _ := argInt(v)
		if n > 0 && n <= 8 {
			maxHops = int(n)
		}
	}
	maxPaths := 5
	if v, ok := args["max_paths"]; ok {
		n, _ := argInt(v)
		if n > 0 && n <= 10 {
			maxPaths = int(n)
		}
	}
	p, err := s.buildProjection(ctx, vrf, 200)
	if err != nil {
		return nil, toolErr("E_CONTROL_ERROR", err)
	}
	paths := computePaths(p, from, to, maxHops, maxPaths)
	return map[string]any{
		"vrf": vrf, "world_version": p.WorldVersion, "algorithm": "deterministic-weighted-shortest-paths",
		"paths": paths,
	}, nil
}

type pathNode struct {
	ID             string `json:"id"`
	EntityType     string `json:"entity_type"`
	DeceptionScore uint32 `json:"deception_score"`
}

type pathResult struct {
	Nodes     []pathNode `json:"nodes"`
	Edges     []string   `json:"edges"`
	Hops      int        `json:"hops"`
	OPSECCost float64    `json:"opsec_cost"`
}

func computePaths(p *board.Projection, from, to string, maxHops, maxPaths int) []pathResult {
	nodes := map[string]board.Entity{}
	ids := make([]string, 0, len(p.TrustedDelta.Entities))
	for _, e := range p.TrustedDelta.Entities {
		nodes[e.ID] = e
		nodes[e.OriginalID] = e
		ids = append(ids, e.ID)
	}
	sort.Strings(ids)
	adj := map[string][]board.Edge{}
	for _, e := range p.TrustedDelta.Edges {
		adj[e.Source] = append(adj[e.Source], e)
	}
	for k := range adj {
		sort.SliceStable(adj[k], func(i, j int) bool {
			if adj[k][i].Target != adj[k][j].Target {
				return adj[k][i].Target < adj[k][j].Target
			}
			return adj[k][i].EdgeType < adj[k][j].EdgeType
		})
	}
	match := func(raw string) (string, bool) {
		if raw == "" {
			return "", false
		}
		if e, ok := nodes[raw]; ok {
			return e.ID, true
		}
		return "", false
	}
	var sources, targets []string
	if src, ok := match(from); ok {
		sources = []string{src}
	} else {
		for _, id := range ids {
			if nodes[id].EntityType == "SESSION" || nodes[id].EntityType == "IDENTITY" {
				sources = append(sources, id)
			}
		}
	}
	if dst, ok := match(to); ok {
		targets = []string{dst}
	} else {
		for _, id := range ids {
			if nodes[id].EntityType == "SECRET" || (nodes[id].EntityType == "IDENTITY" && nodes[id].Privileged) {
				targets = append(targets, id)
			}
		}
	}
	targetSet := map[string]bool{}
	for _, t := range targets {
		targetSet[t] = true
	}
	var results []pathResult
	// Deterministic bounded enumeration with OPSEC weight = hop + destination
	// deception_score/20.
	type state struct {
		id    string
		nodes []string
		edges []string
		cost  float64
	}
	for _, src := range sources {
		queue := []state{{id: src, nodes: []string{src}}}
		for len(queue) > 0 && len(results) < maxPaths*4 {
			cur := queue[0]
			queue = queue[1:]
			if targetSet[cur.id] && len(cur.nodes) > 1 {
				pn := make([]pathNode, 0, len(cur.nodes))
				for _, id := range cur.nodes {
					e := nodes[id]
					pn = append(pn, pathNode{ID: e.ID, EntityType: e.EntityType, DeceptionScore: e.DeceptionScore})
				}
				results = append(results, pathResult{Nodes: pn, Edges: append([]string(nil), cur.edges...),
					Hops: len(cur.edges), OPSECCost: cur.cost})
				continue
			}
			if len(cur.edges) >= maxHops {
				continue
			}
			visited := map[string]bool{}
			for _, n := range cur.nodes {
				visited[n] = true
			}
			for _, edge := range adj[cur.id] {
				if visited[edge.Target] {
					continue
				}
				dest := nodes[edge.Target]
				// Deception-heavy targets are penalized; hard-stop at very high
				// deception for autonomous path suggestions.
				if dest.DeceptionScore > 80 {
					continue
				}
				next := state{id: edge.Target,
					nodes: append(append([]string(nil), cur.nodes...), edge.Target),
					edges: append(append([]string(nil), cur.edges...), edge.EdgeType),
					cost:  cur.cost + 1 + float64(dest.DeceptionScore)/20,
				}
				queue = append(queue, next)
			}
		}
	}
	sort.SliceStable(results, func(i, j int) bool {
		if results[i].OPSECCost != results[j].OPSECCost {
			return results[i].OPSECCost < results[j].OPSECCost
		}
		if results[i].Hops != results[j].Hops {
			return results[i].Hops < results[j].Hops
		}
		return pathKey(results[i]) < pathKey(results[j])
	})
	// Deduplicate by path key.
	seen := map[string]bool{}
	out := []pathResult{}
	for _, r := range results {
		k := pathKey(r)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, r)
		if len(out) >= maxPaths {
			break
		}
	}
	return out
}

func pathKey(r pathResult) string {
	var b strings.Builder
	for i, n := range r.Nodes {
		if i > 0 {
			b.WriteByte('>')
		}
		b.WriteString(n.ID)
	}
	return b.String()
}

func (s *Server) toolQueryUnexploredFrontier(ctx context.Context, args map[string]any) (map[string]any, error) {
	vrf := str(args["vrf_id"])
	limit := 25
	if v, ok := args["limit"]; ok {
		n, _ := argInt(v)
		if n > 0 {
			limit = int(n)
		}
	}
	p, err := s.buildProjection(ctx, vrf, 200)
	if err != nil {
		return nil, toolErr("E_CONTROL_ERROR", err)
	}
	outDeg := map[string]int{}
	for _, e := range p.TrustedDelta.Edges {
		outDeg[e.Source]++
	}
	type item struct {
		ID             string `json:"id"`
		EntityType     string `json:"entity_type"`
		DeceptionScore uint32 `json:"deception_score"`
		StateDirty     bool   `json:"state_dirty"`
		OutgoingEdges  int    `json:"outgoing_edges"`
	}
	frontier := []item{}
	for _, e := range p.TrustedDelta.Entities {
		if e.EntityType != "HOST" && e.EntityType != "ENDPOINT" && e.EntityType != "SESSION" {
			continue
		}
		if e.DeceptionScore > 60 {
			continue
		}
		frontier = append(frontier, item{ID: e.ID, EntityType: e.EntityType,
			DeceptionScore: e.DeceptionScore, StateDirty: e.StateDirty, OutgoingEdges: outDeg[e.ID]})
	}
	sort.SliceStable(frontier, func(i, j int) bool {
		if frontier[i].DeceptionScore != frontier[j].DeceptionScore {
			return frontier[i].DeceptionScore < frontier[j].DeceptionScore
		}
		if frontier[i].OutgoingEdges != frontier[j].OutgoingEdges {
			return frontier[i].OutgoingEdges < frontier[j].OutgoingEdges
		}
		return frontier[i].ID < frontier[j].ID
	})
	if len(frontier) > limit {
		frontier = frontier[:limit]
	}
	return map[string]any{"vrf": vrf, "world_version": p.WorldVersion, "frontier": frontier}, nil
}

func (s *Server) toolTicketStatus(ctx context.Context, ticketID string) (map[string]any, error) {
	if strings.TrimSpace(ticketID) == "" {
		return nil, toolErr("E_INVALID_PARAMS", errors.New("ticket_id required"))
	}
	resp, err := s.client.GetTask(ctx, &pb.GetTaskRequest{TaskId: ticketID})
	if err != nil {
		return nil, toolErr("E_CONTROL_ERROR", err)
	}
	return s.ticketFromTask(ctx, resp.GetTask()), nil
}

func (s *Server) toolArtifactSummary(ctx context.Context, artifactID string) (map[string]any, error) {
	artifactID = strings.ToLower(strings.TrimSpace(artifactID))
	if len(artifactID) != 64 {
		return nil, toolErr("E_INVALID_PARAMS", errors.New("artifact_id must be a 64-char sha256"))
	}
	resp, err := s.client.GetArtifact(ctx, &pb.GetArtifactRequest{ArtifactId: artifactID})
	if err != nil {
		return nil, toolErr("E_CONTROL_ERROR", err)
	}
	sum := sha256.Sum256(resp.GetData())
	if hex.EncodeToString(sum[:]) != artifactID {
		return nil, toolErr("E_CONTROL_ERROR", errors.New("artifact sha256 mismatch"))
	}
	return map[string]any{
		"artifact_id": artifactID, "sha256": artifactID,
		"mime_type": resp.GetMimeType(), "size_bytes": len(resp.GetData()),
		"note": "raw artifact bytes are intentionally omitted; use offline analyzer/GraphDiff facts",
	}, nil
}

func (s *Server) resolveSession(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", toolErr("E_INVALID_PARAMS", errors.New("session required"))
	}
	sessionID, err := s.redactor.RestoreText(raw)
	if err != nil {
		return "", toolErr("E_UNMAPPED_REDACTION_TOKEN", err)
	}
	return sessionID, nil
}

func (s *Server) leaseMap(lease *pb.SessionLease) map[string]any {
	sess := lease.GetSessionId()
	if syn, err := s.redactor.ProjectSession(sess); err == nil {
		sess = syn
	}
	m := map[string]any{
		"session_ref": sess, "lock_mode": shortLeaseMode(lease.GetLockMode()),
		"holder_id": lease.GetHolderId(), "holder_priority": lease.GetHolderPriority(),
		"fencing_token": lease.GetFencingToken(), "lease_phase": shortLeasePhase(lease.GetLeasePhase()),
	}
	if lease.GetExpiresAt() != nil {
		m["expires_at"] = lease.GetExpiresAt().AsTime().UTC().Format(time.RFC3339)
	}
	if len(lease.GetHolders()) > 0 {
		holders := make([]map[string]any, 0, len(lease.GetHolders()))
		for _, h := range lease.GetHolders() {
			item := map[string]any{
				"holder_id": h.GetHolderId(), "holder_priority": h.GetHolderPriority(),
				"fencing_token": h.GetFencingToken(), "lease_phase": shortLeasePhase(h.GetLeasePhase()),
				"holder_kind": h.GetHolderKind(),
			}
			if h.GetExpiresAt() != nil {
				item["expires_at"] = h.GetExpiresAt().AsTime().UTC().Format(time.RFC3339)
			}
			holders = append(holders, item)
		}
		m["holders"] = holders
	}
	return m
}

func (s *Server) toolAcquireLease(ctx context.Context, args map[string]any) (map[string]any, error) {
	sessionID, err := s.resolveSession(str(args["session"]))
	if err != nil {
		return nil, err
	}
	mode := pb.LeaseMode_LEASE_MODE_SHARED_READ
	if strings.EqualFold(str(args["mode"]), "exclusive") {
		mode = pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE
	}
	ttl := uint32(600)
	if v, ok := args["ttl_seconds"]; ok {
		n, _ := argInt(v)
		if n >= 30 && n <= 3600 {
			ttl = uint32(n)
		}
	}
	resp, err := s.client.AcquireLease(ctx, &pb.AcquireLeaseRequest{
		SessionId: sessionID, LockMode: mode, TtlSeconds: ttl, Phase: pb.LeasePhase_LEASE_PHASE_THINKING,
	})
	if err != nil {
		return nil, toolErr("E_CONTROL_ERROR", err)
	}
	return s.leaseMap(resp.GetLease()), nil
}

func (s *Server) toolRenewLease(ctx context.Context, args map[string]any) (map[string]any, error) {
	sessionID, err := s.resolveSession(str(args["session"]))
	if err != nil {
		return nil, err
	}
	token, _ := argUint64(args["fencing_token"])
	ttl := uint32(600)
	if v, ok := args["ttl_seconds"]; ok {
		n, _ := argInt(v)
		if n >= 30 && n <= 3600 {
			ttl = uint32(n)
		}
	}
	resp, err := s.client.RenewLease(ctx, &pb.RenewLeaseRequest{SessionId: sessionID, FencingToken: token, TtlSeconds: ttl})
	if err != nil {
		return nil, toolErr("E_CONTROL_ERROR", err)
	}
	return s.leaseMap(resp.GetLease()), nil
}

func (s *Server) toolReleaseLease(ctx context.Context, args map[string]any) (map[string]any, error) {
	sessionID, err := s.resolveSession(str(args["session"]))
	if err != nil {
		return nil, err
	}
	token, _ := argUint64(args["fencing_token"])
	resp, err := s.client.ReleaseLease(ctx, &pb.ReleaseLeaseRequest{SessionId: sessionID, FencingToken: token})
	if err != nil {
		return nil, toolErr("E_CONTROL_ERROR", err)
	}
	return s.leaseMap(resp.GetLease()), nil
}

func (s *Server) toolCancelTask(ctx context.Context, ticketID, reason string) (map[string]any, error) {
	if strings.TrimSpace(ticketID) == "" {
		return nil, toolErr("E_INVALID_PARAMS", errors.New("ticket_id required"))
	}
	resp, err := s.client.CancelTask(ctx, &pb.CancelTaskRequest{TaskId: ticketID, Reason: reason})
	if err != nil {
		return nil, toolErr("E_CONTROL_ERROR", err)
	}
	return s.ticketFromTask(ctx, resp.GetTask()), nil
}

func (s *Server) toolListPayloads(ctx context.Context) (map[string]any, error) {
	resp, err := s.client.ListPayloads(ctx, &pb.ListPayloadsRequest{})
	if err != nil {
		return nil, toolErr("E_CONTROL_ERROR", err)
	}
	out := []map[string]any{}
	for _, p := range resp.GetPayloads() {
		if p == nil {
			continue
		}
		item := map[string]any{
			"payload_id": p.GetPayloadId(), "implant_uuid": p.GetImplantUuid(),
			"listener_id": p.GetListenerId(), "name": p.GetName(), "sha256": p.GetSha256(),
		}
		if p.GetCreatedAt() != nil {
			item["created_at"] = p.GetCreatedAt().AsTime().UTC().Format(time.RFC3339)
		}
		out = append(out, item)
	}
	return map[string]any{"payloads": out}, nil
}

func (s *Server) latestSeq(ctx context.Context) (uint64, error) {
	var cursor uint64
	for pages := 0; pages < 10000; pages++ {
		resp, err := s.client.ListEvents(ctx, &pb.ListEventsRequest{SinceSeq: cursor, Limit: 500})
		if err != nil {
			return cursor, err
		}
		if len(resp.GetEvents()) == 0 {
			return cursor, nil
		}
		for _, ev := range resp.GetEvents() {
			if ev.GetSeq() > cursor {
				cursor = ev.GetSeq()
			}
		}
	}
	return cursor, nil
}

type eventView struct {
	Seq        uint64 `json:"seq"`
	Topic      string `json:"topic"`
	Aggregate  string `json:"aggregate"`
	TraceID    string `json:"trace_id,omitempty"`
	OccurredAt string `json:"occurred_at,omitempty"`
	TaskID     string `json:"task_id,omitempty"`
	State      string `json:"state,omitempty"`
	Untrusted  string `json:"untrusted_ref,omitempty"`
}

type worldSnapshot struct {
	version uint64
	nodes   map[string]string
	edges   map[string]bool
}

func (s *Server) captureWorldSnapshot(ctx context.Context) *worldSnapshot {
	graph, err := s.client.GetWorldGraph(ctx, &pb.GetWorldGraphRequest{})
	if err != nil {
		return nil
	}
	b := &board.Builder{Redactor: s.redactor, Now: s.now}
	proj, err := b.Build("", graph)
	if err != nil {
		return nil
	}
	snap := &worldSnapshot{version: proj.WorldVersion, nodes: map[string]string{}, edges: map[string]bool{}}
	for _, e := range proj.TrustedDelta.Entities {
		snap.nodes[e.ID] = e.EntityType
	}
	for _, e := range proj.TrustedDelta.Edges {
		snap.edges[e.Source+"|"+e.EdgeType+"|"+e.Target] = true
	}
	return snap
}

func diffWorldSnapshots(before, after *worldSnapshot) map[string]any {
	if before == nil || after == nil {
		return nil
	}
	newEntities := []map[string]any{}
	ids := make([]string, 0, len(after.nodes))
	for id := range after.nodes {
		if _, existed := before.nodes[id]; !existed {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	for _, id := range ids {
		newEntities = append(newEntities, map[string]any{"id": id, "entity_type": after.nodes[id]})
	}
	newEdges := []map[string]any{}
	edgeKeys := make([]string, 0)
	for k := range after.edges {
		if !before.edges[k] {
			edgeKeys = append(edgeKeys, k)
		}
	}
	sort.Strings(edgeKeys)
	for _, k := range edgeKeys {
		parts := strings.SplitN(k, "|", 3)
		if len(parts) == 3 {
			newEdges = append(newEdges, map[string]any{"source": parts[0], "edge_type": parts[1], "target": parts[2]})
		}
	}
	return map[string]any{
		"world_version_before": before.version, "world_version_after": after.version,
		"new_entities": newEntities, "new_edges": newEdges,
	}
}

func (s *Server) toolWaitForEvents(ctx context.Context, args map[string]any) (map[string]any, error) {
	var ticketList []string
	for _, id := range stringSlice(args["tickets"]) {
		if id == "" {
			continue
		}
		restored, err := s.redactor.RestoreText(id)
		if err != nil {
			return nil, toolErr("E_UNMAPPED_REDACTION_TOKEN", err)
		}
		ticketList = append(ticketList, restored)
	}
	topicSet := map[string]bool{}
	for _, t := range stringSlice(args["topics"]) {
		if t != "" {
			topicSet[t] = true
		}
	}
	timeout := 25 * time.Second
	if v, ok := args["timeout_seconds"]; ok {
		f, _ := argFloat(v)
		if f < 0 {
			f = 0
		}
		if f > 60 {
			f = 60
		}
		timeout = time.Duration(f * float64(time.Second))
	}
	ticketSet := map[string]bool{}
	for _, id := range ticketList {
		ticketSet[id] = true
	}
	result := map[string]any{"woke": false, "reason": "timeout"}
	settled := []map[string]any{}
	for _, id := range ticketList {
		resp, err := s.client.GetTask(ctx, &pb.GetTaskRequest{TaskId: id})
		if err != nil || resp.GetTask() == nil {
			continue
		}
		if isTerminal(resp.GetTask().GetState()) {
			settled = append(settled, s.ticketFromTask(ctx, resp.GetTask()))
		}
	}
	if len(settled) > 0 {
		result["woke"] = true
		result["reason"] = "ticket_settled"
		result["settled_tickets"] = settled
		return result, nil
	}
	before := s.captureWorldSnapshot(ctx)
	cursor, err := s.latestSeq(ctx)
	if err != nil {
		return nil, toolErr("E_CONTROL_ERROR", err)
	}
	deadline := time.Now().Add(timeout)
	var events []eventView
	untrusted := map[string]string{}
	wokeTopic := false
	for {
		resp, err := s.client.ListEvents(ctx, &pb.ListEventsRequest{SinceSeq: cursor, Limit: 200})
		if err != nil {
			return nil, toolErr("E_CONTROL_ERROR", err)
		}
		for _, ev := range resp.GetEvents() {
			if ev.GetSeq() <= cursor {
				continue
			}
			cursor = ev.GetSeq()
			payload := map[string]any{}
			_ = json.Unmarshal(ev.GetPayloadJson(), &payload)
			view := eventView{
				Seq: ev.GetSeq(), Topic: ev.GetTopic(),
				Aggregate: ev.GetAggregateType() + ":" + ev.GetAggregateId(),
				TraceID:   ev.GetTraceId(),
			}
			if ev.GetOccurredAt() != nil {
				view.OccurredAt = ev.GetOccurredAt().AsTime().UTC().Format(time.RFC3339)
			}
			matched := false
			if topicSet[ev.GetTopic()] {
				matched = true
			}
			// Untrusted raw payload goes to the fenced block, never trusted fields.
			if len(ev.GetPayloadJson()) > 0 {
				ref := fmt.Sprintf("UT_E%d", ev.GetSeq())
				untrusted[ref] = s.redactor.ProjectText(string(ev.GetPayloadJson()))
				view.Untrusted = ref
			}
			switch ev.GetTopic() {
			case "task.state_changed":
				tid := str(payload["task_id"])
				state := str(payload["state"])
				view.TaskID = tid
				view.State = state
				if ticketSet[tid] && isTerminalName(state) {
					matched = true
					if tk, err := s.client.GetTask(ctx, &pb.GetTaskRequest{TaskId: tid}); err == nil && tk.GetTask() != nil {
						settled = append(settled, s.ticketFromTask(ctx, tk.GetTask()))
					} else {
						settled = append(settled, map[string]any{"ticket_id": tid, "status": state})
					}
				}
			case "approval.decided":
				tid := str(payload["task_id"])
				view.TaskID = tid
				view.State = str(payload["approval_state"])
				if ticketSet[tid] {
					matched = true
				}
			case "lease.preempted":
				view.TaskID = str(payload["actor_id"])
				view.State = "PREEMPTED"
				if len(ticketSet) > 0 {
					if list, ok := payload["cancelled_tasks"].([]any); ok {
						for _, x := range list {
							if ticketSet[str(x)] {
								matched = true
							}
						}
					}
				}
				// A human claim is a high-priority interrupt even when no task
				// id matches: wake so the agent can yield.
				if len(topicSet) == 0 && len(ticketSet) == 0 {
					matched = true
				}
			default:
				if len(ticketSet) == 0 && len(topicSet) == 0 {
					matched = true
				}
			}
			if matched {
				events = append(events, view)
				wokeTopic = true
			}
		}
		if wokeTopic || len(settled) > 0 {
			break
		}
		if !time.Now().Before(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(s.poll):
		}
	}
	if wokeTopic || len(settled) > 0 {
		result["woke"] = true
		if len(settled) > 0 {
			result["reason"] = "ticket_settled"
		} else {
			result["reason"] = "event"
		}
	}
	if len(settled) > 0 {
		result["settled_tickets"] = settled
	}
	if len(events) > 0 {
		result["events"] = events
	}
	if delta := diffWorldSnapshots(before, s.captureWorldSnapshot(ctx)); delta != nil {
		result["world_delta"] = delta
	}
	if len(untrusted) > 0 {
		fence, err := redact.NewTaintFence()
		if err == nil {
			raw, _ := json.Marshal(untrusted)
			result["untrusted_target_data_fence"] = fence.Open
			result["untrusted_payload"] = fence.WrapPayload(string(raw))
		}
	}
	return result, nil
}

func stringSlice(v any) []string {
	switch x := v.(type) {
	case []string:
		return append([]string(nil), x...)
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}
