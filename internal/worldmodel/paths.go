package worldmodel

import (
	"container/heap"
	"encoding/json"
	"sort"
	"strings"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

const (
	DefaultPathMaxHops          = 4
	PathMaxHopsLimit            = 8
	DefaultPathMaxPaths         = 5
	PathMaxPathsLimit           = 10
	DefaultFrontierLimit        = 25
	FrontierLimitMax            = 200
	DefaultFrontierMaxDeception = uint32(60)
	pathExpansionLimit          = 20000
	pathDeceptionCutoff         = uint32(80)
)

type PathQuery struct {
	VRFID        string
	FromEntityID string
	ToEntityID   string
	MaxHops      int
	MaxPaths     int
}

type PathNodeInfo struct {
	EntityID       string
	EntityType     string
	VRFID          string
	DeceptionScore uint32
	StateDirty     bool
}

type AttackPath struct {
	Nodes     []PathNodeInfo
	EdgeTypes []string
	Hops      int
	OPSECCost float64
}

type FrontierQuery struct {
	VRFID             string
	Limit             int
	MaxDeceptionScore uint32
}

type FrontierItem struct {
	EntityID       string
	EntityType     string
	VRFID          string
	DeceptionScore uint32
	StateDirty     bool
	OutgoingEdges  int
	IncomingEdges  int
}

// IsSupersededStatus reports whether a canonical entity was tombstoned by a
// merge or split. Superseded nodes stay queryable for audit but are excluded
// from default attack-path and frontier computation.
func IsSupersededStatus(status string) bool {
	return strings.Contains(strings.ToUpper(strings.TrimSpace(status)), "SUPERSEDED")
}

func entityTypeShort(raw string) string {
	return strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(raw)), "ENTITY_TYPE_")
}

func edgeTypeShort(raw string) string {
	return strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(raw)), "EDGE_TYPE_")
}

func graphNodeActive(n *pb.GraphNode, vrfID string) bool {
	if n == nil || IsSupersededStatus(n.GetStatus()) {
		return false
	}
	if vrfID != "" && n.GetVrfId() != vrfID {
		return false
	}
	return true
}

func graphNodePrivileged(n *pb.GraphNode) bool {
	if n == nil || strings.TrimSpace(n.GetPropsJson()) == "" {
		return false
	}
	var props struct {
		Identity struct {
			IsPrivileged      bool `json:"is_privileged"`
			IsPrivilegedCamel bool `json:"isPrivileged"`
		} `json:"identity"`
	}
	if err := json.Unmarshal([]byte(n.GetPropsJson()), &props); err != nil {
		return false
	}
	return props.Identity.IsPrivileged || props.Identity.IsPrivilegedCamel
}

// ComputeAttackPaths runs a deterministic OPSEC-weighted best-first search
// over active entities in one VRF. Edge cost is 1 + destination
// deception_score/20; destinations above 80 deception are pruned. Empty
// from/to defaults to SESSION/IDENTITY sources and SECRET/privileged IDENTITY
// targets, mirroring the MCP planner.
func ComputeAttackPaths(graph *pb.GetWorldGraphResponse, q PathQuery) []AttackPath {
	if graph == nil {
		return nil
	}
	vrfID := strings.TrimSpace(q.VRFID)
	if vrfID == "" {
		return nil
	}
	maxHops := q.MaxHops
	if maxHops <= 0 {
		maxHops = DefaultPathMaxHops
	}
	if maxHops > PathMaxHopsLimit {
		maxHops = PathMaxHopsLimit
	}
	maxPaths := q.MaxPaths
	if maxPaths <= 0 {
		maxPaths = DefaultPathMaxPaths
	}
	if maxPaths > PathMaxPathsLimit {
		maxPaths = PathMaxPathsLimit
	}

	nodes := map[string]*pb.GraphNode{}
	ids := make([]string, 0, len(graph.GetNodes()))
	for _, n := range graph.GetNodes() {
		if !graphNodeActive(n, vrfID) {
			continue
		}
		nodes[n.GetEntityId()] = n
		ids = append(ids, n.GetEntityId())
	}
	sort.Strings(ids)
	adj := map[string][]*pb.GraphEdge{}
	for _, e := range graph.GetEdges() {
		if e == nil {
			continue
		}
		if _, ok := nodes[e.GetSrcEntityId()]; !ok {
			continue
		}
		if _, ok := nodes[e.GetDstEntityId()]; !ok {
			continue
		}
		adj[e.GetSrcEntityId()] = append(adj[e.GetSrcEntityId()], e)
	}
	for src := range adj {
		list := adj[src]
		sort.SliceStable(list, func(i, j int) bool {
			if list[i].GetDstEntityId() != list[j].GetDstEntityId() {
				return list[i].GetDstEntityId() < list[j].GetDstEntityId()
			}
			return list[i].GetEdgeType() < list[j].GetEdgeType()
		})
	}

	match := func(raw string) (*pb.GraphNode, bool) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return nil, false
		}
		n, ok := nodes[raw]
		return n, ok
	}
	var sources, targets []string
	if src, ok := match(q.FromEntityID); ok {
		sources = []string{src.GetEntityId()}
	} else if strings.TrimSpace(q.FromEntityID) == "" {
		for _, id := range ids {
			switch entityTypeShort(nodes[id].GetEntityType()) {
			case "SESSION", "IDENTITY":
				sources = append(sources, id)
			}
		}
	}
	if dst, ok := match(q.ToEntityID); ok {
		targets = []string{dst.GetEntityId()}
	} else if strings.TrimSpace(q.ToEntityID) == "" {
		for _, id := range ids {
			typ := entityTypeShort(nodes[id].GetEntityType())
			if typ == "SECRET" || (typ == "IDENTITY" && graphNodePrivileged(nodes[id])) {
				targets = append(targets, id)
			}
		}
	}
	if len(sources) == 0 || len(targets) == 0 {
		return nil
	}
	targetSet := make(map[string]bool, len(targets))
	for _, t := range targets {
		targetSet[t] = true
	}

	// priorityHeap is a min-heap ordered by OPSEC cost, then hops, then path key
	// so equal-cost results are deterministic.
	pq := &pathHeap{}
	heap.Init(pq)
	for _, src := range sources {
		heap.Push(pq, &pathHeapItem{st: pathSearchState{id: src, nodes: []string{src}}, key: src})
	}
	results := make([]AttackPath, 0, maxPaths)
	seen := map[string]bool{}
	expansions := 0
	for pq.Len() > 0 && len(results) < maxPaths && expansions < pathExpansionLimit {
		item := heap.Pop(pq).(*pathHeapItem)
		cur := item.st
		expansions++
		key := pathStateKey(&cur)
		if seen[key] {
			continue
		}
		seen[key] = true
		if targetSet[cur.id] && len(cur.nodes) > 1 {
			path := AttackPath{
				EdgeTypes: append([]string(nil), cur.edgeTypes...),
				Hops:      len(cur.edgeTypes),
				OPSECCost: cur.cost,
			}
			for _, id := range cur.nodes {
				n := nodes[id]
				path.Nodes = append(path.Nodes, PathNodeInfo{
					EntityID: id, EntityType: n.GetEntityType(), VRFID: n.GetVrfId(),
					DeceptionScore: n.GetDeceptionScore(), StateDirty: n.GetStateDirty(),
				})
			}
			results = append(results, path)
			continue
		}
		if len(cur.edgeTypes) >= maxHops {
			continue
		}
		visited := make(map[string]bool, len(cur.nodes))
		for _, id := range cur.nodes {
			visited[id] = true
		}
		for _, edge := range adj[cur.id] {
			dstID := edge.GetDstEntityId()
			if visited[dstID] {
				continue
			}
			dst := nodes[dstID]
			if dst.GetDeceptionScore() > pathDeceptionCutoff {
				continue
			}
			next := pathSearchState{
				id:        dstID,
				nodes:     append(append([]string(nil), cur.nodes...), dstID),
				edgeTypes: append(append([]string(nil), cur.edgeTypes...), edgeTypeShort(edge.GetEdgeType())),
				cost:      cur.cost + 1 + float64(dst.GetDeceptionScore())/20,
			}
			heap.Push(pq, &pathHeapItem{st: next, key: pathStateKey(&next)})
		}
	}
	sort.SliceStable(results, func(i, j int) bool {
		if results[i].OPSECCost != results[j].OPSECCost {
			return results[i].OPSECCost < results[j].OPSECCost
		}
		if results[i].Hops != results[j].Hops {
			return results[i].Hops < results[j].Hops
		}
		return pathNodeKey(results[i]) < pathNodeKey(results[j])
	})
	if len(results) > maxPaths {
		results = results[:maxPaths]
	}
	return results
}

func pathNodeKey(p AttackPath) string {
	ids := make([]string, 0, len(p.Nodes))
	for _, n := range p.Nodes {
		ids = append(ids, n.EntityID)
	}
	return strings.Join(ids, ">")
}

type pathSearchState struct {
	id        string
	nodes     []string
	edgeTypes []string
	cost      float64
}

func pathStateKey(st *pathSearchState) string {
	return strings.Join(st.nodes, ">")
}

type pathHeapItem struct {
	st  pathSearchState
	key string
}

type pathHeap []*pathHeapItem

func (h pathHeap) Len() int { return len(h) }
func (h pathHeap) Less(i, j int) bool {
	if h[i].st.cost != h[j].st.cost {
		return h[i].st.cost < h[j].st.cost
	}
	if len(h[i].st.edgeTypes) != len(h[j].st.edgeTypes) {
		return len(h[i].st.edgeTypes) < len(h[j].st.edgeTypes)
	}
	return h[i].key < h[j].key
}
func (h pathHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *pathHeap) Push(x any)   { *h = append(*h, x.(*pathHeapItem)) }
func (h *pathHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	old[n-1] = nil
	*h = old[:n-1]
	return item
}

// ComputeUnexploredFrontier returns deterministic low-noise active candidate
// entities (HOST/ENDPOINT/SESSION) sorted by deception score, low degree, and
// entity id.
func ComputeUnexploredFrontier(graph *pb.GetWorldGraphResponse, q FrontierQuery) []FrontierItem {
	if graph == nil {
		return nil
	}
	vrfID := strings.TrimSpace(q.VRFID)
	if vrfID == "" {
		return nil
	}
	limit := q.Limit
	if limit <= 0 {
		limit = DefaultFrontierLimit
	}
	if limit > FrontierLimitMax {
		limit = FrontierLimitMax
	}
	maxDeception := q.MaxDeceptionScore
	if maxDeception == 0 {
		maxDeception = DefaultFrontierMaxDeception
	}
	nodes := map[string]*pb.GraphNode{}
	for _, n := range graph.GetNodes() {
		if graphNodeActive(n, vrfID) {
			nodes[n.GetEntityId()] = n
		}
	}
	outDeg := map[string]int{}
	inDeg := map[string]int{}
	for _, e := range graph.GetEdges() {
		if e == nil {
			continue
		}
		if _, ok := nodes[e.GetSrcEntityId()]; !ok {
			continue
		}
		if _, ok := nodes[e.GetDstEntityId()]; !ok {
			continue
		}
		outDeg[e.GetSrcEntityId()]++
		inDeg[e.GetDstEntityId()]++
	}
	frontier := make([]FrontierItem, 0, len(nodes))
	for _, n := range nodes {
		typ := entityTypeShort(n.GetEntityType())
		if typ != "HOST" && typ != "ENDPOINT" && typ != "SESSION" {
			continue
		}
		if n.GetDeceptionScore() > maxDeception {
			continue
		}
		frontier = append(frontier, FrontierItem{
			EntityID: n.GetEntityId(), EntityType: n.GetEntityType(), VRFID: n.GetVrfId(),
			DeceptionScore: n.GetDeceptionScore(), StateDirty: n.GetStateDirty(),
			OutgoingEdges: outDeg[n.GetEntityId()], IncomingEdges: inDeg[n.GetEntityId()],
		})
	}
	sort.SliceStable(frontier, func(i, j int) bool {
		if frontier[i].DeceptionScore != frontier[j].DeceptionScore {
			return frontier[i].DeceptionScore < frontier[j].DeceptionScore
		}
		if frontier[i].OutgoingEdges != frontier[j].OutgoingEdges {
			return frontier[i].OutgoingEdges < frontier[j].OutgoingEdges
		}
		if frontier[i].IncomingEdges != frontier[j].IncomingEdges {
			return frontier[i].IncomingEdges < frontier[j].IncomingEdges
		}
		return frontier[i].EntityID < frontier[j].EntityID
	})
	if len(frontier) > limit {
		frontier = frontier[:limit]
	}
	return frontier
}
