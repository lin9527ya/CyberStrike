// Package board builds the deterministic, redacted, taint-fenced world-model
// projection consumed by AI agents and MCP resources. Field ordering and
// entity ordering are canonical so the static/quasi-static prompt prefix stays
// byte-stable across runs (KV-cache friendly).
package board

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/redact"
)

const ProjectionVersion = "canonical-v1"

type Entity struct {
	ID               string   `json:"id"`
	EntityType       string   `json:"entity_type"`
	OriginalID       string   `json:"entity_id"` // ULID, not target PII; needed for tool references
	Epoch            uint64   `json:"epoch"`
	ROEScope         string   `json:"roe_scope,omitempty"`
	DeceptionScore   uint32   `json:"deception_score"`
	StateDirty       bool     `json:"state_dirty"`
	IP               string   `json:"ip,omitempty"`
	Port             uint32   `json:"port,omitempty"`
	OSFamily         string   `json:"os_family,omitempty"`
	OSBuild          string   `json:"os_build,omitempty"`
	Arch             string   `json:"arch,omitempty"`
	Privileged       bool     `json:"privileged,omitempty"`
	Domain           string   `json:"domain,omitempty"`
	SecretKind       string   `json:"secret_kind,omitempty"`
	SecurityControls []string `json:"security_controls,omitempty"`
	UntrustedRefs    []string `json:"untrusted_refs,omitempty"`
}

type Edge struct {
	EdgeID   string `json:"edge_id"`
	Source   string `json:"source"`
	Target   string `json:"target"`
	EdgeType string `json:"edge_type"`
}

type TrustedDelta struct {
	Entities []Entity `json:"entities"`
	Edges    []Edge   `json:"edges"`
}

type Projection struct {
	ProjectionVersion string       `json:"projection_version"`
	VRF               string       `json:"vrf,omitempty"`
	WorldVersion      uint64       `json:"world_version"`
	TrustedDelta      TrustedDelta `json:"trusted_delta"`
	FenceOpen         string       `json:"untrusted_target_data_fence,omitempty"`
	UntrustedPayload  string       `json:"untrusted_payload,omitempty"`
	FenceClose        string       `json:"untrusted_target_data_fence_close,omitempty"`

	untrustedRaw string
}

type Builder struct {
	Redactor         *redact.Redactor
	MaxEntities      int
	MaxUntrustedSize int
	Now              func() time.Time
}

func (b *Builder) defaults() {
	if b.MaxEntities <= 0 {
		b.MaxEntities = 200
	}
	if b.MaxUntrustedSize <= 0 {
		b.MaxUntrustedSize = 32 << 10
	}
	if b.Now == nil {
		b.Now = func() time.Time { return time.Now().UTC() }
	}
}

func shortEnum(s, prefix string) string {
	return strings.TrimPrefix(s, prefix)
}

func propMap(raw string) map[string]any {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return nil
	}
	return m
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func strField(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok && strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func boolField(m map[string]any, key string) bool {
	v, _ := m[key].(bool)
	return v
}

func numField(m map[string]any, key string) float64 {
	switch n := m[key].(type) {
	case float64:
		return n
	case json.Number:
		f, _ := n.Float64()
		return f
	default:
		return 0
	}
}

func enumShort(v any, prefix string) string {
	s, _ := v.(string)
	return strings.TrimPrefix(s, prefix)
}

type untrustedCollector struct {
	next  int
	data  map[string]map[string]string
	size  int
	limit int
	err   error
}

func newCollector(limit int) *untrustedCollector {
	return &untrustedCollector{data: map[string]map[string]string{}, limit: limit}
}

func (u *untrustedCollector) add(fields map[string]string) string {
	if len(fields) == 0 || u.err != nil {
		return ""
	}
	ref := fmt.Sprintf("UT_%04d", u.next+1)
	u.next++
	u.data[ref] = fields
	if raw, _ := json.Marshal(fields); len(raw) > 0 {
		u.size += len(raw)
		if u.size > u.limit {
			u.err = errors.New("board: untrusted payload exceeds size limit")
		}
	}
	return ref
}

// Build creates the redacted projection from a world graph snapshot.
func (b *Builder) Build(vrf string, graph *pb.GetWorldGraphResponse) (*Projection, error) {
	b.defaults()
	if b.Redactor == nil {
		return nil, errors.New("board: redactor required")
	}
	if graph == nil {
		graph = &pb.GetWorldGraphResponse{}
	}
	p := &Projection{
		ProjectionVersion: ProjectionVersion, VRF: vrf,
		WorldVersion: graph.GetWorldVersion(),
		TrustedDelta: TrustedDelta{Entities: []Entity{}, Edges: []Edge{}},
	}
	nodes := append([]*pb.GraphNode(nil), graph.GetNodes()...)
	sort.SliceStable(nodes, func(i, j int) bool {
		if nodes[i].GetVrfId() != nodes[j].GetVrfId() {
			return nodes[i].GetVrfId() < nodes[j].GetVrfId()
		}
		if nodes[i].GetEntityId() != nodes[j].GetEntityId() {
			return nodes[i].GetEntityId() < nodes[j].GetEntityId()
		}
		return nodes[i].GetEntityType() < nodes[j].GetEntityType()
	})
	collector := newCollector(b.MaxUntrustedSize)
	idMap := map[string]string{}
	projected := 0
	for _, n := range nodes {
		if n == nil {
			continue
		}
		if vrf != "" && n.GetVrfId() != vrf {
			continue
		}
		if projected >= b.MaxEntities {
			break
		}
		projected++
		typ := shortEnum(n.GetEntityType(), "ENTITY_TYPE_")
		props := propMap(n.GetPropsJson())
		entity := Entity{
			OriginalID: n.GetEntityId(), EntityType: typ,
			Epoch: n.GetEpoch(), ROEScope: shortEnum(n.GetRoeScope(), "ROE_SCOPE_"),
			DeceptionScore: n.GetDeceptionScore(), StateDirty: n.GetStateDirty(),
		}
		switch typ {
		case "HOST":
			host := asMap(props["host"])
			hostname := strField(host, "hostname")
			if hostname == "" {
				entity.ID = "H_UNKNOWN_" + shortID(n.GetEntityId())
			} else {
				syn, err := b.Redactor.ProjectHostname(hostname)
				if err != nil {
					return nil, err
				}
				entity.ID = syn
			}
			entity.OSFamily = strField(host, "os_family")
			entity.OSBuild = strField(host, "os_build")
			entity.Arch = strField(host, "arch")
			if ref := collector.add(hostUntrusted(host)); ref != "" {
				entity.UntrustedRefs = append(entity.UntrustedRefs, ref)
			}
		case "ENDPOINT":
			ep := asMap(props["endpoint"])
			ip := strField(ep, "ip")
			if ip != "" {
				syn, err := b.Redactor.ProjectIP(ip)
				if err == nil {
					entity.ID = syn
					entity.IP = syn
				} else {
					entity.ID = "E_ENDPOINT_" + shortID(n.GetEntityId())
				}
			} else {
				entity.ID = "E_ENDPOINT_" + shortID(n.GetEntityId())
			}
			entity.Port = uint32(numField(ep, "port"))
			if ref := collector.add(endpointUntrusted(ep)); ref != "" {
				entity.UntrustedRefs = append(entity.UntrustedRefs, ref)
			}
		case "IDENTITY":
			id := asMap(props["identity"])
			name := strField(id, "name", "sid_or_arn")
			if name != "" {
				syn, err := b.Redactor.ProjectUsername(name)
				if err != nil {
					return nil, err
				}
				entity.ID = syn
			} else {
				entity.ID = "U_UNKNOWN_" + shortID(n.GetEntityId())
			}
			entity.Privileged = boolField(id, "is_privileged")
			if dom := strField(id, "domain"); dom != "" {
				sd, err := b.Redactor.ProjectDomain(dom)
				if err == nil {
					entity.Domain = sd
				}
			}
		case "SECRET":
			sec := asMap(props["secret"])
			ref := strField(sec, "vault_ref", "secret_id")
			if ref != "" {
				syn, err := b.Redactor.ProjectSecretHandle(ref)
				if err != nil {
					return nil, err
				}
				entity.ID = syn
			} else {
				entity.ID = "SREF_" + shortID(n.GetEntityId())
			}
			entity.SecretKind = enumShort(sec["kind"], "SECRET_KIND_")
		case "SESSION":
			sess := asMap(props["session"])
			sid := strField(sess, "session_id")
			if sid != "" {
				syn, err := b.Redactor.ProjectSession(sid)
				if err != nil {
					return nil, err
				}
				entity.ID = syn
			} else {
				entity.ID = "SESS_" + shortID(n.GetEntityId())
			}
		case "PROCESS":
			proc := asMap(props["process"])
			entity.ID = "E_PROCESS_" + shortID(n.GetEntityId())
			if ref := collector.add(processUntrusted(proc)); ref != "" {
				entity.UntrustedRefs = append(entity.UntrustedRefs, ref)
			}
		case "ARTIFACT":
			art := asMap(props["artifact"])
			entity.ID = "E_ARTIFACT_" + shortID(n.GetEntityId())
			if ref := collector.add(artifactUntrusted(art)); ref != "" {
				entity.UntrustedRefs = append(entity.UntrustedRefs, ref)
			}
		case "SECURITY_CONTROL":
			sc := asMap(props["security_control"])
			entity.ID = "E_CONTROL_" + shortID(n.GetEntityId())
			if v := strField(sc, "product", "vendor"); v != "" {
				entity.SecurityControls = append(entity.SecurityControls, v)
			}
		default:
			entity.ID = fmt.Sprintf("E_%s_%s", typ, shortID(n.GetEntityId()))
		}
		if entity.ID == "" {
			entity.ID = "E_" + shortID(n.GetEntityId())
		}
		idMap[n.GetEntityId()] = entity.ID
		p.TrustedDelta.Entities = append(p.TrustedDelta.Entities, entity)
	}
	edges := append([]*pb.GraphEdge(nil), graph.GetEdges()...)
	sort.SliceStable(edges, func(i, j int) bool {
		if edges[i].GetEdgeId() != edges[j].GetEdgeId() {
			return edges[i].GetEdgeId() < edges[j].GetEdgeId()
		}
		if edges[i].GetSrcEntityId() != edges[j].GetSrcEntityId() {
			return edges[i].GetSrcEntityId() < edges[j].GetSrcEntityId()
		}
		return edges[i].GetDstEntityId() < edges[j].GetDstEntityId()
	})
	for _, e := range edges {
		if e == nil {
			continue
		}
		src, ok1 := idMap[e.GetSrcEntityId()]
		dst, ok2 := idMap[e.GetDstEntityId()]
		if !ok1 || !ok2 {
			continue
		}
		p.TrustedDelta.Edges = append(p.TrustedDelta.Edges, Edge{
			EdgeID: e.GetEdgeId(), Source: src, Target: dst,
			EdgeType: shortEnum(e.GetEdgeType(), "EDGE_TYPE_"),
		})
	}
	if collector.err != nil {
		return nil, collector.err
	}
	if len(collector.data) > 0 {
		for _, fields := range collector.data {
			for k, v := range fields {
				fields[k] = b.Redactor.ProjectText(v)
			}
		}
		raw, err := json.Marshal(collector.data)
		if err != nil {
			return nil, err
		}
		p.untrustedRaw = string(raw)
		fence, err := redact.NewTaintFence()
		if err != nil {
			return nil, err
		}
		p.FenceOpen = fence.Open
		p.FenceClose = fence.Close
		p.UntrustedPayload = fence.WrapPayload(p.untrustedRaw)
	}
	return p, nil
}

func shortID(id string) string {
	if len(id) > 8 {
		return id[len(id)-8:]
	}
	return id
}

func hostUntrusted(host map[string]any) map[string]string {
	out := map[string]string{}
	// Hostnames are redacted identifiers; free text fields such as observed
	// OS build strings are target-derived and stay in the untrusted block.
	if v := strField(host, "os_build"); v != "" {
		out["host.os_build"] = v
	}
	return out
}

func endpointUntrusted(ep map[string]any) map[string]string {
	out := map[string]string{}
	for _, k := range []string{"banner", "service_fingerprint", "proto"} {
		if v := strField(ep, k); v != "" {
			out["endpoint."+k] = v
		}
	}
	return out
}

func processUntrusted(proc map[string]any) map[string]string {
	out := map[string]string{}
	for _, k := range []string{"name", "path", "user"} {
		if v := strField(proc, k); v != "" {
			out["process."+k] = v
		}
	}
	return out
}

func artifactUntrusted(art map[string]any) map[string]string {
	out := map[string]string{}
	for _, k := range []string{"summary", "mime_type"} {
		if v := strField(art, k); v != "" {
			out["artifact."+k] = v
		}
	}
	return out
}

// CanonicalJSON returns deterministic JSON for the projection.
func (p *Projection) CanonicalJSON() ([]byte, error) {
	return json.Marshal(p)
}

// StableHash hashes trusted and untrusted data while ignoring the per-request
// random fence token, so equal world states produce equal hashes.
func (p *Projection) StableHash() string {
	trusted, _ := json.Marshal(p.TrustedDelta)
	h := sha256.New()
	h.Write(trusted)
	h.Write([]byte{0})
	h.Write([]byte(p.untrustedRaw))
	return hex.EncodeToString(h.Sum(nil))
}

// UntrustedJSON exposes the raw untrusted map for tests/observability without
// the random fence token.
func (p *Projection) UntrustedJSON() string { return p.untrustedRaw }
