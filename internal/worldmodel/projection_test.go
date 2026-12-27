package worldmodel

import (
	"context"
	"testing"

	"github.com/cyberstrike/cyberstrike/internal/events"
)

func TestProjectionAppliesEvents(t *testing.T) {
	ctx := context.Background()
	p := NewProjection()
	entity := func(id, typ string, version uint64) events.Event {
		return events.Event{Topic: "world.entity.upserted", Payload: []byte(
			`{"entity_id":"` + id + `","entity_type":"` + typ + `","vrf_id":"vrf-1","version_seq":` + itoa(version) + `}`)}
	}
	if err := p.HandleEvent(ctx, entity("host-1", "ENTITY_TYPE_HOST", 1)); err != nil {
		t.Fatalf("host event: %v", err)
	}
	if err := p.HandleEvent(ctx, entity("session-1", "ENTITY_TYPE_SESSION", 2)); err != nil {
		t.Fatalf("session event: %v", err)
	}
	edge := events.Event{Topic: "world.edge.upserted",
		Payload: []byte(`{"edge_id":"e1","src_entity_id":"session-1","dst_entity_id":"host-1","edge_type":"EDGE_TYPE_CONTROLS","version_seq":3}`)}
	if err := p.HandleEvent(ctx, edge); err != nil {
		t.Fatalf("edge event: %v", err)
	}
	nodes, edges := p.Snapshot()
	if len(nodes) != 2 || len(edges) != 1 {
		t.Fatalf("projection = %d nodes, %d edges; want 2, 1", len(nodes), len(edges))
	}
	if err := p.HandleEvent(ctx, entity("host-1", "ENTITY_TYPE_HOST", 4)); err != nil {
		t.Fatalf("host update: %v", err)
	}
	nodes, _ = p.Snapshot()
	for _, n := range nodes {
		if n.EntityID == "host-1" && n.VersionSeq != 4 {
			t.Fatalf("host version = %d, want 4", n.VersionSeq)
		}
	}
	// Non-world topics are ignored by the projection.
	if err := p.HandleEvent(ctx, events.Event{Topic: "task.state_changed", Payload: []byte(`{}`)}); err != nil {
		t.Fatalf("unrelated event: %v", err)
	}
}

func itoa(v uint64) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}
