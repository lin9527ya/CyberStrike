package server

import (
	"context"
	"database/sql"
	"sync"
)

// projectEventFilter filters outbox events to the caller's assigned projects.
// Admin/unscoped sessions receive the unrestricted zero-value filter.
type projectEventFilter struct {
	restricted      bool
	allowedProjects map[string]bool
	db              *sql.DB

	once         sync.Once
	sessions     map[string]string
	tasks        map[string]string
	listeners    map[string]string
	envelopes    map[string]string
	footprints   map[string]string
	playbookRuns map[string]string
	entities     map[string]string
	edges        map[string]string
	observations map[string]string
	artifacts    map[string]string
}

func (c *ControlServer) newProjectEventFilter(ctx context.Context) *projectEventFilter {
	all, allowed := c.effectiveAccountPrincipal(ctx).projectScope()
	if all {
		return &projectEventFilter{}
	}
	return &projectEventFilter{restricted: true, allowedProjects: allowed, db: c.app.store.DB()}
}

func (f *projectEventFilter) projectAllowed(vrf string) bool {
	if !f.restricted {
		return true
	}
	return vrf != "" && f.allowedProjects[vrf]
}

func loadStringMap(db *sql.DB, query string) map[string]string {
	out := map[string]string{}
	rows, err := db.Query(query)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var k, v sql.NullString
		if rows.Scan(&k, &v) == nil && k.Valid {
			out[k.String] = v.String
		}
	}
	return out
}

func (f *projectEventFilter) load() {
	f.once.Do(func() {
		f.sessions = loadStringMap(f.db, `SELECT session_id, vrf_id FROM sessions`)
		f.listeners = loadStringMap(f.db, `SELECT listener_id, vrf_id FROM listeners`)
		f.envelopes = loadStringMap(f.db, `SELECT envelope_id, vrf_id FROM envelopes`)
		f.footprints = loadStringMap(f.db, `SELECT footprint_id, session_id FROM footprints`)
		f.playbookRuns = loadStringMap(f.db, `SELECT run_id, session_id FROM playbook_runs`)
		f.tasks = loadStringMap(f.db, `SELECT task_id, session_id FROM tasks`)
		f.entities = loadStringMap(f.db, `SELECT entity_id, vrf_id FROM canonical_nodes`)
		f.observations = loadStringMap(f.db, `SELECT obs_id, vrf_id FROM observations`)
		f.edges = loadStringMap(f.db, `SELECT e.edge_id, COALESCE(n.vrf_id, '') FROM canonical_edges e LEFT JOIN canonical_nodes n ON n.entity_id = e.src_entity_id`)
		f.artifacts = loadStringMap(f.db, `SELECT b.artifact_id, COALESCE(NULLIF(b.vrf_id, ''), ts.vrf_id, s.vrf_id, '') FROM blobs b LEFT JOIN tasks t ON t.task_id = b.created_by_task_id LEFT JOIN sessions ts ON ts.session_id = t.session_id LEFT JOIN sessions s ON s.session_id = b.source_session_id`)
	})
}

func (f *projectEventFilter) sessionAllowed(sessionID string) bool {
	if sessionID == "" {
		return false
	}
	f.load()
	if vrf, ok := f.sessions[sessionID]; ok {
		return f.projectAllowed(vrf)
	}
	// Live sessions created after the filter snapshot fall back to one query.
	var vrf string
	if err := f.db.QueryRow(`SELECT vrf_id FROM sessions WHERE session_id = ?`, sessionID).Scan(&vrf); err == nil {
		return f.projectAllowed(vrf)
	}
	return false
}

// allowed reports whether an outbox event may be delivered to the scoped
// account. Aggregate types that are global (operators, vault, server keys,
// playbook definitions) are hidden from project-scoped accounts.
func (f *projectEventFilter) allow(aggregateType, aggregateID string) bool {
	if !f.restricted {
		return true
	}
	f.load()
	switch aggregateType {
	case "session":
		return f.projectAllowed(f.sessions[aggregateID])
	case "listener":
		return f.projectAllowed(f.listeners[aggregateID])
	case "envelope":
		return f.projectAllowed(f.envelopes[aggregateID])
	case "task":
		return f.sessionAllowed(f.tasks[aggregateID])
	case "footprint":
		return f.sessionAllowed(f.footprints[aggregateID])
	case "playbook_run":
		return f.sessionAllowed(f.playbookRuns[aggregateID])
	case "project":
		return f.allowedProjects[aggregateID]
	case "world.entity":
		return f.projectAllowed(f.entities[aggregateID])
	case "world.edge":
		return f.projectAllowed(f.edges[aggregateID])
	case "world.observation":
		return f.projectAllowed(f.observations[aggregateID])
	case "artifact":
		vrf, ok := f.artifacts[aggregateID]
		if !ok && aggregateID != "" {
			var queried string
			if err := f.db.QueryRow(`SELECT COALESCE(NULLIF(b.vrf_id, ''), ts.vrf_id, s.vrf_id, '') FROM blobs b LEFT JOIN tasks t ON t.task_id = b.created_by_task_id LEFT JOIN sessions ts ON ts.session_id = t.session_id LEFT JOIN sessions s ON s.session_id = b.source_session_id WHERE b.artifact_id = ?`, aggregateID).Scan(&queried); err == nil {
				vrf = queried
			}
		}
		return f.projectAllowed(vrf)
	default:
		return false
	}
}

func (c *ControlServer) artifactProject(ctx context.Context, artifactID string) (string, bool) {
	var vrf sql.NullString
	err := c.app.store.DB().QueryRowContext(ctx, `
SELECT COALESCE(NULLIF(b.vrf_id, ''), ts.vrf_id, s.vrf_id, '')
FROM blobs b
LEFT JOIN tasks t ON t.task_id = b.created_by_task_id
LEFT JOIN sessions ts ON ts.session_id = t.session_id
LEFT JOIN sessions s ON s.session_id = b.source_session_id
WHERE b.artifact_id = ?`, artifactID).Scan(&vrf)
	if err != nil {
		return "", false
	}
	return vrf.String, true
}
