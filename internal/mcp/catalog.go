package mcp

import (
	"sort"

	"github.com/cyberstrike/cyberstrike/internal/roles"
)

// StaticToolCatalog returns a read-only, role-ordered description of the
// static MCP tools exposed by each role. It never includes capability tools
// (those depend on the Teamserver capability registry) and performs no I/O;
// Web governance uses it for the AI runtime drawer.
func StaticToolCatalog() []map[string]any {
	static := staticTools()
	out := make([]map[string]any, 0, len(roles.All()))
	for _, role := range roles.All() {
		names := append([]string(nil), roleStaticToolNames[role]...)
		sort.Strings(names)
		tools := make([]map[string]any, 0, len(names))
		for _, name := range names {
			t, ok := static[name]
			if !ok {
				continue
			}
			tools = append(tools, map[string]any{"name": t.Name, "description": t.Description})
		}
		out = append(out, map[string]any{"role": string(role), "tools": tools})
	}
	return out
}
