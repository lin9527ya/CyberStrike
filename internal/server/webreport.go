package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/report"
)

// handleWebReport renders an engagement report (HTML/Markdown/JSON/ATT&CK
// Navigator layer) directly from Teamserver read models. It is read-only and
// shares the operator API auth/role matrix (auditor GET allowed).
func (w *connectWeb) handleWebReport(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeWebJSON(rw, http.StatusMethodNotAllowed, map[string]any{"error": "仅支持 GET"})
		return
	}
	ctx, _, err := w.authorizeOperatorAPI(r)
	if err != nil {
		writeWebAuthError(rw, err)
		return
	}
	q := r.URL.Query()
	format := strings.ToLower(strings.TrimSpace(q.Get("format")))
	if format == "" {
		format = "html"
	}
	switch format {
	case "html", "md", "markdown", "json", "navigator", "attack-navigator":
	default:
		writeWebJSON(rw, http.StatusBadRequest, map[string]any{"error": "format 必须是 html、md、json 或 navigator"})
		return
	}
	limit := func(name string, def, max uint32) uint32 {
		raw := strings.TrimSpace(q.Get(name))
		if raw == "" {
			return def
		}
		n, convErr := strconv.ParseUint(raw, 10, 32)
		if convErr != nil || n == 0 {
			return def
		}
		if uint32(n) > max {
			return max
		}
		return uint32(n)
	}
	vrf := strings.TrimSpace(q.Get("vrf"))
	sessions, err := w.control.ListSessions(ctx, &pb.ListSessionsRequest{IncludeClosed: true})
	if err != nil {
		writeWebAuthError(rw, err)
		return
	}
	graph, err := w.control.GetWorldGraph(ctx, &pb.GetWorldGraphRequest{VrfId: vrf})
	if err != nil {
		writeWebAuthError(rw, err)
		return
	}
	tasks, err := w.control.ListTasks(ctx, &pb.ListTasksRequest{Limit: limit("tasks_limit", 500, 5000)})
	if err != nil {
		writeWebAuthError(rw, err)
		return
	}
	footprints, err := w.control.ListFootprints(ctx, &pb.ListFootprintsRequest{})
	if err != nil {
		writeWebAuthError(rw, err)
		return
	}
	events, err := w.control.ListEvents(ctx, &pb.ListEventsRequest{Limit: limit("events_limit", 1000, 10000)})
	if err != nil {
		writeWebAuthError(rw, err)
		return
	}
	payloads, err := w.control.ListPayloads(ctx, &pb.ListPayloadsRequest{})
	if err != nil {
		writeWebAuthError(rw, err)
		return
	}
	snap := report.Build(report.Input{
		GeneratedAt: time.Now().UTC(), VRF: vrf,
		Sessions: sessions.GetSessions(), Graph: graph, Tasks: tasks.GetTasks(),
		Footprints: footprints.GetFootprints(), Events: events.GetEvents(), Payloads: payloads.GetPayloads(),
	})
	stamp := snap.GeneratedAt.Format("20060102-150405")
	switch format {
	case "html":
		body := []byte(snap.HTML())
		rw.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'")
		rw.Header().Set("Content-Type", "text/html; charset=utf-8")
		rw.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="cyberstrike-report-%s.html"`, stamp))
		rw.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = rw.Write(body)
		}
	case "md", "markdown":
		rw.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		rw.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="cyberstrike-report-%s.md"`, stamp))
		rw.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = rw.Write([]byte(snap.Markdown()))
		}
	case "json":
		body, _ := json.MarshalIndent(snap, "", "  ")
		rw.Header().Set("Content-Type", "application/json; charset=utf-8")
		rw.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="cyberstrike-report-%s.json"`, stamp))
		rw.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = rw.Write(body)
		}
	case "navigator", "attack-navigator":
		body, _ := snap.NavigatorLayer()
		rw.Header().Set("Content-Type", "application/json; charset=utf-8")
		rw.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="attack-navigator-layer-%s.json"`, stamp))
		rw.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = rw.Write(body)
		}
	}
}
