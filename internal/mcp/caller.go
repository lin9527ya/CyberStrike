package mcp

import "context"

// RoleCaller adapts a role-bound Server to the orchestration runtime's
// ToolInvoker interface. It is the only path the AI runtime uses to reach
// Teamserver for capabilities.
type RoleCaller struct{ S *Server }

func (c RoleCaller) ListTools(ctx context.Context) ([]Tool, error) { return c.S.ListTools(ctx) }

func (c RoleCaller) Invoke(ctx context.Context, name string, args map[string]any) (map[string]any, error) {
	return c.S.CallTool(ctx, c.S.Role(), name, args)
}
