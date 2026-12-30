package worldmodel

import (
	"math"
	"testing"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func pathTestGraph() *pb.GetWorldGraphResponse {
	return &pb.GetWorldGraphResponse{
		WorldVersion: 7,
		Nodes: []*pb.GraphNode{
			{EntityId: "s1", EntityType: "ENTITY_TYPE_SESSION", VrfId: "vrf-1", Status: "ENTITY_STATUS_ACTIVE"},
			{EntityId: "h1", EntityType: "ENTITY_TYPE_HOST", VrfId: "vrf-1", Status: "ENTITY_STATUS_ACTIVE"},
			{EntityId: "h2", EntityType: "ENTITY_TYPE_HOST", VrfId: "vrf-1", Status: "ENTITY_STATUS_ACTIVE"},
			{EntityId: "id1", EntityType: "ENTITY_TYPE_IDENTITY", VrfId: "vrf-1", Status: "ENTITY_STATUS_ACTIVE",
				PropsJson: `{"identity":{"name":"admin","is_privileged":true}}`},
			{EntityId: "high", EntityType: "ENTITY_TYPE_HOST", VrfId: "vrf-1", Status: "ENTITY_STATUS_ACTIVE", DeceptionScore: 90},
			{EntityId: "sup", EntityType: "ENTITY_TYPE_HOST", VrfId: "vrf-1", Status: "ENTITY_STATUS_SUPERSEDED_BY_MERGE"},
			{EntityId: "other", EntityType: "ENTITY_TYPE_HOST", VrfId: "vrf-2", Status: "ENTITY_STATUS_ACTIVE"},
		},
		Edges: []*pb.GraphEdge{
			{EdgeId: "e1", SrcEntityId: "s1", DstEntityId: "h1", EdgeType: "EDGE_TYPE_CONTROLS"},
			{EdgeId: "e2", SrcEntityId: "h1", DstEntityId: "id1", EdgeType: "EDGE_TYPE_VALID_ACCESS"},
			{EdgeId: "e3", SrcEntityId: "s1", DstEntityId: "h2", EdgeType: "EDGE_TYPE_CONTROLS"},
			{EdgeId: "e4", SrcEntityId: "h2", DstEntityId: "id1", EdgeType: "EDGE_TYPE_VALID_ACCESS"},
			{EdgeId: "e5", SrcEntityId: "s1", DstEntityId: "high", EdgeType: "EDGE_TYPE_CONTROLS"},
			{EdgeId: "e6", SrcEntityId: "high", DstEntityId: "id1", EdgeType: "EDGE_TYPE_VALID_ACCESS"},
			{EdgeId: "e7", SrcEntityId: "h1", DstEntityId: "sup", EdgeType: "EDGE_TYPE_CAN_REACH"},
			{EdgeId: "e8", SrcEntityId: "sup", DstEntityId: "id1", EdgeType: "EDGE_TYPE_VALID_ACCESS"},
			{EdgeId: "e9", SrcEntityId: "s1", DstEntityId: "other", EdgeType: "EDGE_TYPE_CAN_REACH"},
		},
	}
}

func TestComputeAttackPathsFiltersAndOrdersDeterministically(t *testing.T) {
	graph := pathTestGraph()
	paths := ComputeAttackPaths(graph, PathQuery{VRFID: "vrf-1", FromEntityID: "s1", ToEntityID: "id1", MaxHops: 4, MaxPaths: 5})
	if len(paths) != 2 {
		t.Fatalf("paths = %d, want 2 (high-deception and superseded paths pruned): %+v", len(paths), paths)
	}
	// Equal-cost paths are sorted by node key (h1 before h2).
	if paths[0].Nodes[1].EntityID != "h1" || paths[1].Nodes[1].EntityID != "h2" {
		t.Fatalf("path order = %s, %s; want h1 then h2", pathNodeKey(paths[0]), pathNodeKey(paths[1]))
	}
	if paths[0].Hops != 2 || math.Abs(paths[0].OPSECCost-2.0) > 1e-9 {
		t.Fatalf("path0 hops=%d cost=%v", paths[0].Hops, paths[0].OPSECCost)
	}
	if got := paths[0].EdgeTypes; len(got) != 2 || got[0] != "CONTROLS" || got[1] != "VALID_ACCESS" {
		t.Fatalf("path0 edge types = %v", got)
	}
	for _, p := range paths {
		for _, n := range p.Nodes {
			if n.EntityID == "high" || n.EntityID == "sup" || n.EntityID == "other" {
				t.Fatalf("path includes pruned node %s: %+v", n.EntityID, p)
			}
		}
	}
	if again := ComputeAttackPaths(graph, PathQuery{VRFID: "vrf-1", FromEntityID: "s1", ToEntityID: "id1", MaxHops: 4, MaxPaths: 5}); len(again) != 2 || pathNodeKey(again[0]) != pathNodeKey(paths[0]) {
		t.Fatalf("path computation is not deterministic: %+v vs %+v", again, paths)
	}
	// Default targets include privileged identities.
	defaultPaths := ComputeAttackPaths(graph, PathQuery{VRFID: "vrf-1", MaxHops: 4, MaxPaths: 5})
	if len(defaultPaths) != 2 {
		t.Fatalf("default-target paths = %d, want 2: %+v", len(defaultPaths), defaultPaths)
	}
	if one := ComputeAttackPaths(graph, PathQuery{VRFID: "vrf-1", MaxHops: 1, MaxPaths: 5}); len(one) != 0 {
		t.Fatalf("maxHops=1 should not reach target: %+v", one)
	}
	if limited := ComputeAttackPaths(graph, PathQuery{VRFID: "vrf-1", MaxHops: 4, MaxPaths: 1}); len(limited) != 1 {
		t.Fatalf("maxPaths=1 returned %d paths", len(limited))
	}
	if none := ComputeAttackPaths(graph, PathQuery{VRFID: "vrf-1", FromEntityID: "s1", ToEntityID: "high"}); len(none) != 0 {
		t.Fatalf("high-deception target should be pruned: %+v", none)
	}
	if noVRF := ComputeAttackPaths(graph, PathQuery{FromEntityID: "s1", ToEntityID: "id1"}); len(noVRF) != 0 {
		t.Fatalf("missing VRF should return no paths: %+v", noVRF)
	}
}

func TestComputeUnexploredFrontierFiltersAndSorts(t *testing.T) {
	graph := pathTestGraph()
	frontier := ComputeUnexploredFrontier(graph, FrontierQuery{VRFID: "vrf-1", Limit: 25, MaxDeceptionScore: 60})
	if len(frontier) != 3 {
		t.Fatalf("frontier = %d items, want 3 (s1,h1,h2): %+v", len(frontier), frontier)
	}
	seen := map[string]FrontierItem{}
	for _, item := range frontier {
		seen[item.EntityID] = item
		if item.EntityID == "high" || item.EntityID == "sup" || item.EntityID == "other" || item.EntityID == "id1" {
			t.Fatalf("unexpected frontier item %+v", item)
		}
	}
	if _, ok := seen["h1"]; !ok {
		t.Fatalf("missing h1 in frontier: %+v", frontier)
	}
	if seen["h1"].OutgoingEdges != 1 || seen["h1"].IncomingEdges != 1 {
		t.Fatalf("h1 edge counts = %+v, want out=1 in=1 (superseded edge excluded)", seen["h1"])
	}
	if frontier[0].EntityID == "" || frontier[0].DeceptionScore > frontier[len(frontier)-1].DeceptionScore {
		t.Fatalf("frontier not sorted: %+v", frontier)
	}
	limited := ComputeUnexploredFrontier(graph, FrontierQuery{VRFID: "vrf-1", Limit: 1, MaxDeceptionScore: 60})
	if len(limited) != 1 {
		t.Fatalf("limited frontier = %d, want 1", len(limited))
	}
	if all := ComputeUnexploredFrontier(graph, FrontierQuery{VRFID: "vrf-1", Limit: 25, MaxDeceptionScore: 100}); len(all) != 4 {
		t.Fatalf("max deception 100 frontier = %d, want 4 (includes high)", len(all))
	}
}
