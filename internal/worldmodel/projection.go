package worldmodel

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/cyberstrike/cyberstrike/internal/events"
)

// Node is the projection's read-only node summary.
type Node struct {
	EntityID   string
	EntityType string
	VRFID      string
	VersionSeq uint64
}

// Edge is the projection's read-only edge summary.
type Edge struct {
	EdgeID     string
	Src        string
	Dst        string
	Type       string
	VersionSeq uint64
}

// Projection is the in-memory read-only graph. It is loaded from the
// canonical tables and then updated solely from outbox events.
type Projection struct {
	mu    sync.RWMutex
	nodes map[string]Node
	edges map[string]Edge
	out   map[string][]string
	in    map[string][]string
}

func NewProjection() *Projection {
	return &Projection{
		nodes: make(map[string]Node),
		edges: make(map[string]Edge),
		out:   make(map[string][]string),
		in:    make(map[string][]string),
	}
}

// Load rebuilds the projection from the database at startup.
func (p *Projection) Load(ctx context.Context, db *sql.DB) error {
	nodes, err := db.QueryContext(ctx, `SELECT entity_id, entity_type, vrf_id, version_seq FROM canonical_nodes`)
	if err != nil {
		return fmt.Errorf("worldmodel: load projection nodes: %w", err)
	}
	snapshot := NewProjection()
	for nodes.Next() {
		var n Node
		var typ int32
		if err := nodes.Scan(&n.EntityID, &typ, &n.VRFID, &n.VersionSeq); err != nil {
			nodes.Close()
			return fmt.Errorf("worldmodel: scan projection node: %w", err)
		}
		n.EntityType = entityTypeName(typ)
		snapshot.nodes[n.EntityID] = n
	}
	if err := nodes.Err(); err != nil {
		nodes.Close()
		return err
	}
	nodes.Close()

	edges, err := db.QueryContext(ctx, `SELECT edge_id, src_entity_id, dst_entity_id, edge_type, version_seq FROM canonical_edges`)
	if err != nil {
		return fmt.Errorf("worldmodel: load projection edges: %w", err)
	}
	defer edges.Close()
	for edges.Next() {
		var e Edge
		if err := edges.Scan(&e.EdgeID, &e.Src, &e.Dst, &e.Type, &e.VersionSeq); err != nil {
			return fmt.Errorf("worldmodel: scan projection edge: %w", err)
		}
		snapshot.addEdge(e)
	}
	if err := edges.Err(); err != nil {
		return err
	}
	p.mu.Lock()
	p.nodes, p.edges, p.out, p.in = snapshot.nodes, snapshot.edges, snapshot.out, snapshot.in
	p.mu.Unlock()
	return nil
}

// HandleEvent implements events.Handler.
func (p *Projection) HandleEvent(ctx context.Context, ev events.Event) error {
	switch ev.Topic {
	case "world.entity.upserted":
		var e EntityEvent
		if err := json.Unmarshal(ev.Payload, &e); err != nil {
			return fmt.Errorf("worldmodel: projection entity event: %w", err)
		}
		p.mu.Lock()
		p.nodes[e.EntityID] = Node{EntityID: e.EntityID, EntityType: e.EntityType, VRFID: e.VRFID, VersionSeq: e.VersionSeq}
		p.mu.Unlock()
	case "world.edge.upserted":
		var e EdgeEvent
		if err := json.Unmarshal(ev.Payload, &e); err != nil {
			return fmt.Errorf("worldmodel: projection edge event: %w", err)
		}
		p.mu.Lock()
		p.addEdgeLocked(Edge{EdgeID: e.EdgeID, Src: e.SrcEntityID, Dst: e.DstEntityID, Type: e.EdgeType, VersionSeq: e.VersionSeq})
		p.mu.Unlock()
	}
	return nil
}

func (p *Projection) addEdge(e Edge) { p.addEdgeLocked(e) }

func (p *Projection) addEdgeLocked(e Edge) {
	if old, ok := p.edges[e.EdgeID]; ok {
		p.removeAdjLocked(old)
	}
	p.edges[e.EdgeID] = e
	p.out[e.Src] = append(p.out[e.Src], e.EdgeID)
	p.in[e.Dst] = append(p.in[e.Dst], e.EdgeID)
}

func (p *Projection) removeAdjLocked(e Edge) {
	p.out[e.Src] = removeString(p.out[e.Src], e.EdgeID)
	p.in[e.Dst] = removeString(p.in[e.Dst], e.EdgeID)
}

func removeString(list []string, target string) []string {
	for i, v := range list {
		if v == target {
			return append(list[:i], list[i+1:]...)
		}
	}
	return list
}

// Snapshot returns copies for callers.
func (p *Projection) Snapshot() ([]Node, []Edge) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	nodes := make([]Node, 0, len(p.nodes))
	for _, n := range p.nodes {
		nodes = append(nodes, n)
	}
	edges := make([]Edge, 0, len(p.edges))
	for _, e := range p.edges {
		edges = append(edges, e)
	}
	return nodes, edges
}

// Counts is a small diagnostic helper for tests.
func (p *Projection) Counts() (nodes, edges int) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.nodes), len(p.edges)
}

func entityTypeName(v int32) string {
	name, ok := map[int32]string{
		1: "ENTITY_TYPE_NETWORK_NAMESPACE", 2: "ENTITY_TYPE_HOST", 3: "ENTITY_TYPE_ENDPOINT",
		4: "ENTITY_TYPE_SESSION", 5: "ENTITY_TYPE_IDENTITY", 6: "ENTITY_TYPE_SECRET",
		7: "ENTITY_TYPE_PROCESS", 8: "ENTITY_TYPE_SECURITY_CONTROL", 9: "ENTITY_TYPE_FOOTPRINT",
		10: "ENTITY_TYPE_ARTIFACT", 11: "ENTITY_TYPE_GROUP", 12: "ENTITY_TYPE_BUSINESS_ASSET",
		13: "ENTITY_TYPE_DECEPTION_SIGNAL",
	}[v]
	if !ok {
		return fmt.Sprintf("ENTITY_TYPE_%d", v)
	}
	return name
}
