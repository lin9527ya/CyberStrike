// Package roles defines the five isolated AI agent roles used by the MCP
// adapter and orchestration runtime. Roles are deliberately plain strings so
// they can be embedded in MCP JSON and Agent Runtime checkpoints.
package roles

import "strings"

type Role string

const (
	Recon          Role = "recon"
	Planner        Role = "planner"
	Executor       Role = "executor"
	Evasion        Role = "evasion"
	OfflineAnalyst Role = "offline_analyst"
)

var all = []Role{Recon, Planner, Executor, Evasion, OfflineAnalyst}

func Parse(s string) (Role, bool) {
	r := Role(strings.ToLower(strings.TrimSpace(s)))
	for _, x := range all {
		if r == x {
			return r, true
		}
	}
	return "", false
}

func All() []Role { return append([]Role(nil), all...) }

func Valid(s string) bool {
	_, ok := Parse(s)
	return ok
}
