package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/board"
)

func (s *Server) ResourceTemplates() []ResourceTemplate {
	out := []ResourceTemplate{
		{URITemplate: "artifact://{artifact_id}", Name: "Artifact metadata summary", Description: "Redacted metadata and sha256 summary of one artifact", MimeType: "application/json"},
		{URITemplate: "world://vrf/{vrf}/graph", Name: "VRF world graph projection", Description: "Deterministic redacted and taint-fenced subgraph projection", MimeType: "application/json"},
		{URITemplate: "world://vrf/{vrf}/roe", Name: "VRF RoE and envelopes", Description: "Active policy rules and tactical envelopes boundary summary", MimeType: "application/json"},
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].URITemplate < out[j].URITemplate })
	return out
}

func (s *Server) handleResourcesList(ctx context.Context, _ json.RawMessage) (map[string]any, error) {
	resources := []Resource{
		{URI: "cyberstrike://capabilities", Name: "AI capability registry", Description: "AI-allowed capabilities with typed schemas and OPSEC metadata", MimeType: "application/json"},
		{URI: "world://graph", Name: "World graph (all VRFs)", Description: "Deterministic redacted and taint-fenced world projection", MimeType: "application/json"},
		{URI: "world://policy/roe", Name: "Policy and RoE boundary", Description: "Active policy rules and envelope boundary summary", MimeType: "application/json"},
	}
	if g, err := s.client.GetWorldGraph(ctx, &pb.GetWorldGraphRequest{}); err == nil {
		vrfSet := map[string]bool{}
		for _, n := range g.GetNodes() {
			if n.GetVrfId() != "" {
				vrfSet[n.GetVrfId()] = true
			}
		}
		vrfs := make([]string, 0, len(vrfSet))
		for v := range vrfSet {
			vrfs = append(vrfs, v)
		}
		sort.Strings(vrfs)
		for _, vrf := range vrfs {
			resources = append(resources,
				Resource{URI: "world://vrf/" + vrf + "/graph", Name: "World graph (" + vrf + ")", Description: "Deterministic redacted and taint-fenced VRF projection", MimeType: "application/json"},
				Resource{URI: "world://vrf/" + vrf + "/roe", Name: "RoE and envelopes (" + vrf + ")", Description: "Policy rules and tactical envelope boundaries for this VRF", MimeType: "application/json"},
			)
		}
	}
	sort.SliceStable(resources, func(i, j int) bool { return resources[i].URI < resources[j].URI })
	return map[string]any{"resources": resources}, nil
}

func (s *Server) resourceContent(uri, text string) ResourceReadResult {
	return ResourceReadResult{Contents: []ResourceContent{{URI: uri, MimeType: "application/json", Text: text}}}
}

func (s *Server) handleResourcesRead(ctx context.Context, raw json.RawMessage) (any, *RPCError) {
	var p struct {
		URI string `json:"uri"`
	}
	if err := json.Unmarshal(raw, &p); err != nil || strings.TrimSpace(p.URI) == "" {
		return nil, &RPCError{Code: -32602, Message: "uri required"}
	}
	uri := strings.TrimSpace(p.URI)
	writeJSON := func(v any) (any, *RPCError) {
		raw, err := json.Marshal(v)
		if err != nil {
			return nil, &RPCError{Code: -32603, Message: err.Error()}
		}
		return s.resourceContent(uri, string(raw)), nil
	}
	switch {
	case uri == "cyberstrike://capabilities":
		res, err := s.toolListCapabilities(ctx)
		if err != nil {
			return nil, &RPCError{Code: -32603, Message: err.Error()}
		}
		return writeJSON(res)
	case uri == "world://graph":
		g, err := s.client.GetWorldGraph(ctx, &pb.GetWorldGraphRequest{})
		if err != nil {
			return nil, &RPCError{Code: -32603, Message: err.Error()}
		}
		b := &board.Builder{Redactor: s.redactor, Now: s.now}
		proj, err := b.Build("", g)
		if err != nil {
			return nil, &RPCError{Code: -32603, Message: err.Error()}
		}
		return writeJSON(proj)
	case uri == "world://policy/roe":
		res, err := s.roeResource(ctx, "")
		if err != nil {
			return nil, &RPCError{Code: -32603, Message: err.Error()}
		}
		return writeJSON(res)
	case strings.HasPrefix(uri, "world://vrf/"):
		rest := strings.TrimPrefix(uri, "world://vrf/")
		parts := strings.SplitN(rest, "/", 2)
		if len(parts) != 2 || parts[0] == "" {
			return nil, &RPCError{Code: -32602, Message: "invalid world resource uri"}
		}
		vrf, leaf := parts[0], parts[1]
		switch leaf {
		case "graph":
			proj, err := s.buildProjection(ctx, vrf, 200)
			if err != nil {
				return nil, &RPCError{Code: -32603, Message: err.Error()}
			}
			return writeJSON(proj)
		case "roe":
			res, err := s.roeResource(ctx, vrf)
			if err != nil {
				return nil, &RPCError{Code: -32603, Message: err.Error()}
			}
			return writeJSON(res)
		default:
			return nil, &RPCError{Code: -32602, Message: "unknown world resource leaf " + leaf}
		}
	case strings.HasPrefix(uri, "artifact://"):
		id := strings.TrimPrefix(uri, "artifact://")
		res, err := s.toolArtifactSummary(ctx, id)
		if err != nil {
			return nil, &RPCError{Code: -32603, Message: err.Error()}
		}
		return writeJSON(res)
	default:
		return nil, &RPCError{Code: -32602, Message: "unknown resource uri " + uri}
	}
}

func (s *Server) roeResource(ctx context.Context, vrf string) (map[string]any, error) {
	out := map[string]any{"vrf": vrf}
	rulesResp, err := s.client.ListPolicyRules(ctx, &pb.ListPolicyRulesRequest{})
	if err != nil {
		return nil, errors.New("mcp: list policy rules: " + err.Error())
	}
	out["policy_version"] = rulesResp.GetPolicyVersion()
	out["policy_hash"] = rulesResp.GetPolicyHash()
	out["roe_version"] = rulesResp.GetRoeVersion()
	rules := []map[string]any{}
	for _, r := range rulesResp.GetRules() {
		if r == nil {
			continue
		}
		rules = append(rules, map[string]any{
			"id": r.GetId(), "track": r.GetTrack(), "priority": r.GetPriority(),
			"action": r.GetAction(), "reason": r.GetReason(),
		})
	}
	sort.SliceStable(rules, func(i, j int) bool { return fmt.Sprint(rules[i]["id"]) < fmt.Sprint(rules[j]["id"]) })
	out["rules"] = rules
	envResp, err := s.client.ListEnvelopes(ctx, &pb.ListEnvelopesRequest{VrfId: vrf})
	if err == nil {
		envs := []map[string]any{}
		for _, e := range envResp.GetEnvelopes() {
			if e == nil {
				continue
			}
			item := map[string]any{
				"envelope_id": e.GetEnvelopeId(), "status": e.GetStatus(),
				"capability_ids": e.GetCapabilityIds(), "intent_tags": e.GetIntentTags(),
				"max_noise_tier": e.GetMaxNoiseTier(), "risk_budget": e.GetRiskBudget(),
				"risk_spent": e.GetRiskSpent(), "target_entity_count": len(e.GetTargetEntityIds()),
			}
			cidrs := []string{}
			for _, c := range e.GetTargetCidrs() {
				if syn, err := s.redactor.ProjectCIDR(c); err == nil {
					cidrs = append(cidrs, syn)
				}
			}
			if len(cidrs) > 0 {
				item["target_cidrs"] = cidrs
			}
			if e.GetExpiresAt() != nil {
				item["expires_at"] = e.GetExpiresAt().AsTime().UTC().Format(time.RFC3339)
			}
			envs = append(envs, item)
		}
		sort.SliceStable(envs, func(i, j int) bool {
			return fmt.Sprint(envs[i]["envelope_id"]) < fmt.Sprint(envs[j]["envelope_id"])
		})
		out["envelopes"] = envs
	}
	return out, nil
}
