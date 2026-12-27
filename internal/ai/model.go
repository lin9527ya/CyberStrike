package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/cyberstrike/cyberstrike/internal/roles"
)

type ModelEndpoint struct {
	Name                string `yaml:"name" json:"name"`
	Tier                string `yaml:"tier" json:"tier"` // fast | deep | local
	Endpoint            string `yaml:"endpoint" json:"endpoint"`
	Model               string `yaml:"model" json:"model"`
	APIKeyEnv           string `yaml:"api_key_env" json:"api_key_env"`
	Local               bool   `yaml:"local" json:"local"`
	RPM                 int    `yaml:"rpm" json:"rpm"`
	MaxTokens           int    `yaml:"max_tokens" json:"max_tokens"`
	InputMicrosPerMTok  int64  `yaml:"input_micros_per_mtok" json:"input_micros_per_mtok"`
	OutputMicrosPerMTok int64  `yaml:"output_micros_per_mtok" json:"output_micros_per_mtok"`
}

type ModelConfig struct {
	Models []ModelEndpoint `yaml:"models" json:"models"`
}

func ParseModelConfig(data []byte) (ModelConfig, error) {
	var cfg ModelConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return ModelConfig{}, fmt.Errorf("ai: parse model config: %w", err)
	}
	seen := map[string]bool{}
	for i := range cfg.Models {
		ep := &cfg.Models[i]
		ep.Name = strings.TrimSpace(ep.Name)
		ep.Tier = strings.ToLower(strings.TrimSpace(ep.Tier))
		ep.Endpoint = strings.TrimSpace(ep.Endpoint)
		ep.Model = strings.TrimSpace(ep.Model)
		if ep.Name == "" {
			return ModelConfig{}, errors.New("ai: model endpoint name required")
		}
		if seen[ep.Name] {
			return ModelConfig{}, fmt.Errorf("ai: duplicate model endpoint %q", ep.Name)
		}
		seen[ep.Name] = true
		if ep.Tier == "" {
			if ep.Local {
				ep.Tier = "local"
			} else {
				return ModelConfig{}, fmt.Errorf("ai: endpoint %q missing tier", ep.Name)
			}
		}
		if ep.Tier != "fast" && ep.Tier != "deep" && ep.Tier != "local" {
			return ModelConfig{}, fmt.Errorf("ai: endpoint %q has invalid tier %q", ep.Name, ep.Tier)
		}
		if ep.Tier == "local" {
			ep.Local = true
		}
		if ep.Endpoint == "" {
			return ModelConfig{}, fmt.Errorf("ai: endpoint %q missing URL", ep.Name)
		}
		if ep.RPM < 0 {
			return ModelConfig{}, fmt.Errorf("ai: endpoint %q has negative rpm", ep.Name)
		}
	}
	if len(cfg.Models) == 0 {
		return ModelConfig{}, errors.New("ai: model config has no endpoints")
	}
	sort.SliceStable(cfg.Models, func(i, j int) bool { return cfg.Models[i].Name < cfg.Models[j].Name })
	return cfg, nil
}

type ChatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type CompletionRequest struct {
	AgentID         string
	Role            roles.Role
	Tier            string
	LocalOnly       bool
	Messages        []ChatMessage
	MaxOutputTokens int
	Temperature     float64
}

type ToolCall struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments,omitempty"`
}

type CompletionResponse struct {
	Content          string     `json:"content"`
	ToolCalls        []ToolCall `json:"tool_calls,omitempty"`
	Model            string     `json:"model,omitempty"`
	Endpoint         string     `json:"endpoint,omitempty"`
	PromptTokens     int        `json:"prompt_tokens,omitempty"`
	CompletionTokens int        `json:"completion_tokens,omitempty"`
	CostMicros       int64      `json:"cost_micros,omitempty"`
}

type ModelClient interface {
	Complete(ctx context.Context, endpoint ModelEndpoint, req CompletionRequest) (CompletionResponse, error)
}

// HTTPModelClient speaks an OpenAI-compatible /chat/completions JSON API.
type HTTPModelClient struct {
	Client *http.Client
	Env    func(string) string
}

func (c *HTTPModelClient) env(name string) string {
	if c.Env != nil {
		return c.Env(name)
	}
	return os.Getenv(name)
}

func (c *HTTPModelClient) Complete(ctx context.Context, ep ModelEndpoint, req CompletionRequest) (CompletionResponse, error) {
	httpClient := c.Client
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 60 * time.Second}
	}
	maxTokens := req.MaxOutputTokens
	if maxTokens <= 0 {
		maxTokens = ep.MaxTokens
	}
	if maxTokens <= 0 {
		maxTokens = 1024
	}
	body := map[string]any{
		"model":       ep.Model,
		"messages":    req.Messages,
		"max_tokens":  maxTokens,
		"temperature": req.Temperature,
		"stream":      false,
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return CompletionResponse{}, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, ep.Endpoint, bytes.NewReader(raw))
	if err != nil {
		return CompletionResponse{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if ep.APIKeyEnv != "" {
		if key := strings.TrimSpace(c.env(ep.APIKeyEnv)); key != "" {
			httpReq.Header.Set("Authorization", "Bearer "+key)
		}
	}
	resp, err := httpClient.Do(httpReq)
	if err != nil {
		return CompletionResponse{}, fmt.Errorf("model %s: request failed: %w", ep.Name, err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return CompletionResponse{}, fmt.Errorf("model %s: read response: %w", ep.Name, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet := string(respBody)
		if len(snippet) > 300 {
			snippet = snippet[:300]
		}
		return CompletionResponse{}, fmt.Errorf("model %s: HTTP %d: %s", ep.Name, resp.StatusCode, snippet)
	}
	var decoded struct {
		Model   string `json:"model"`
		Choices []struct {
			Message struct {
				Content   string `json:"content"`
				ToolCalls []struct {
					Function struct {
						Name      string `json:"name"`
						Arguments string `json:"arguments"`
					} `json:"function"`
				} `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
		Usage struct {
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(respBody, &decoded); err != nil {
		return CompletionResponse{}, fmt.Errorf("model %s: invalid response JSON: %w", ep.Name, err)
	}
	if len(decoded.Choices) == 0 {
		return CompletionResponse{}, fmt.Errorf("model %s: no choices in response", ep.Name)
	}
	out := CompletionResponse{
		Content: decoded.Choices[0].Message.Content,
		Model:   ep.Model, Endpoint: ep.Name,
		PromptTokens: decoded.Usage.PromptTokens, CompletionTokens: decoded.Usage.CompletionTokens,
	}
	if decoded.Model != "" {
		out.Model = decoded.Model
	}
	for _, tc := range decoded.Choices[0].Message.ToolCalls {
		args := map[string]any{}
		if strings.TrimSpace(tc.Function.Arguments) != "" {
			if err := json.Unmarshal([]byte(tc.Function.Arguments), &args); err != nil {
				return CompletionResponse{}, fmt.Errorf("model %s: invalid tool arguments: %w", ep.Name, err)
			}
		}
		out.ToolCalls = append(out.ToolCalls, ToolCall{Name: tc.Function.Name, Arguments: args})
	}
	out.CostMicros = int64(out.PromptTokens)*ep.InputMicrosPerMTok/1_000_000 +
		int64(out.CompletionTokens)*ep.OutputMicrosPerMTok/1_000_000
	return out, nil
}

// ModelRouter implements tiered routing, cache-sticky affinity, RPM avoidance
// and deterministic fallback.
type ModelRouter struct {
	mu        sync.Mutex
	endpoints []ModelEndpoint
	client    ModelClient
	usage     map[string][]time.Time
	sticky    map[string]string
	Now       func() time.Time
}

func NewRouter(cfg ModelConfig, client ModelClient) (*ModelRouter, error) {
	if client == nil {
		return nil, errors.New("ai: model client required")
	}
	eps := append([]ModelEndpoint(nil), cfg.Models...)
	sort.SliceStable(eps, func(i, j int) bool { return eps[i].Name < eps[j].Name })
	if len(eps) == 0 {
		return nil, errors.New("ai: model router has no endpoints")
	}
	return &ModelRouter{
		endpoints: eps, client: client,
		usage: map[string][]time.Time{}, sticky: map[string]string{},
		Now: func() time.Time { return time.Now().UTC() },
	}, nil
}

func defaultTier(role roles.Role) string {
	switch role {
	case roles.Planner, roles.Evasion:
		return "deep"
	case roles.OfflineAnalyst:
		return "local"
	default:
		return "fast"
	}
}

func (r *ModelRouter) candidates(req CompletionRequest) []ModelEndpoint {
	tier := strings.ToLower(strings.TrimSpace(req.Tier))
	if tier == "" {
		tier = defaultTier(req.Role)
	}
	localOnly := req.LocalOnly || tier == "local"
	var exact, fallback []ModelEndpoint
	for _, ep := range r.endpoints {
		if localOnly {
			if ep.Local {
				exact = append(exact, ep)
			}
			continue
		}
		if ep.Tier == tier {
			exact = append(exact, ep)
		} else if !ep.Local && tier != "local" {
			fallback = append(fallback, ep)
		} else if ep.Local {
			// Local endpoints remain a last-resort fallback for non-local
			// tiers only when explicitly configured; keep them out by default
			// to avoid silently downgrading capability to privacy-safe local
			// models when a cloud route was requested.
			_ = ep
		}
	}
	order := append(exact, fallback...)
	// Cache-sticky affinity first when eligible. Exact-tier endpoints retain
	// their deterministic name order ahead of fallback tiers.
	r.mu.Lock()
	stickyName := r.sticky[req.AgentID]
	r.mu.Unlock()
	if stickyName != "" {
		for i := range order {
			if order[i].Name == stickyName {
				ep := order[i]
				rest := append(append([]ModelEndpoint(nil), order[:i]...), order[i+1:]...)
				order = append([]ModelEndpoint{ep}, rest...)
				break
			}
		}
	}
	return order
}

func (r *ModelRouter) allow(ep ModelEndpoint, now time.Time) bool {
	if ep.RPM <= 0 {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	window := r.usage[ep.Name]
	kept := window[:0]
	for _, t := range window {
		if now.Sub(t) < time.Minute {
			kept = append(kept, t)
		}
	}
	r.usage[ep.Name] = kept
	return len(kept) < ep.RPM
}

func (r *ModelRouter) record(ep ModelEndpoint, now time.Time) {
	r.mu.Lock()
	r.usage[ep.Name] = append(r.usage[ep.Name], now)
	r.mu.Unlock()
}

// Complete routes one completion request, trying deterministic fallbacks.
func (r *ModelRouter) Complete(ctx context.Context, req CompletionRequest) (CompletionResponse, error) {
	order := r.candidates(req)
	if len(order) == 0 {
		if req.LocalOnly || strings.EqualFold(req.Tier, "local") {
			return CompletionResponse{}, errors.New("ai: no local model endpoint configured for local-only request")
		}
		return CompletionResponse{}, errors.New("ai: no model endpoint configured")
	}
	now := r.Now()
	var errs []string
	for _, ep := range order {
		if err := ctx.Err(); err != nil {
			return CompletionResponse{}, err
		}
		if !r.allow(ep, now) {
			errs = append(errs, ep.Name+": rpm limit")
			continue
		}
		r.record(ep, now)
		resp, err := r.client.Complete(ctx, ep, req)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		if resp.Endpoint == "" {
			resp.Endpoint = ep.Name
		}
		if resp.Model == "" {
			resp.Model = ep.Model
		}
		if resp.CostMicros == 0 {
			resp.CostMicros = int64(resp.PromptTokens)*ep.InputMicrosPerMTok/1_000_000 +
				int64(resp.CompletionTokens)*ep.OutputMicrosPerMTok/1_000_000
		}
		r.mu.Lock()
		r.sticky[req.AgentID] = ep.Name
		r.mu.Unlock()
		return resp, nil
	}
	return CompletionResponse{}, fmt.Errorf("ai: all model endpoints failed: %s", strings.Join(errs, "; "))
}
