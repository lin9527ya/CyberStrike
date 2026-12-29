package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

// StartEvents subscribes to Teamserver outbox events and emits MCP
// notifications for settlements, approvals, preemptions, entity splits and
// subscribed resource updates. It reconnects with a bounded backoff.
func (s *Server) StartEvents(ctx context.Context) {
	go func() {
		cursor, err := s.latestSeq(ctx)
		if err != nil {
			cursor = 0
		}
		for ctx.Err() == nil {
			stream, err := s.client.WatchEvents(ctx, &pb.WatchEventsRequest{SinceSeq: cursor})
			if err != nil {
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Second):
				}
				continue
			}
			for {
				resp, err := stream.Recv()
				if err != nil {
					break
				}
				ev := resp.GetEvent()
				if ev == nil {
					continue
				}
				if ev.GetSeq() > cursor {
					cursor = ev.GetSeq()
				}
				s.ProcessEvent(ev)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(500 * time.Millisecond):
			}
		}
	}()
}

// ProcessEvent maps one Teamserver outbox event to MCP notifications.
func (s *Server) ProcessEvent(ev *pb.Event) {
	if ev == nil {
		return
	}
	payload := map[string]any{}
	if len(ev.GetPayloadJson()) > 0 {
		_ = json.Unmarshal(ev.GetPayloadJson(), &payload)
	}
	switch ev.GetTopic() {
	case "task.state_changed":
		state := str(payload["state"])
		if isTerminalName(state) {
			tid := str(payload["task_id"])
			params := map[string]any{
				"ticket_id": tid, "status": strings.TrimPrefix(state, "TASK_STATE_"),
				"error_code": str(payload["error_code"]), "capability_id": str(payload["capability_id"]),
			}
			if sid := str(payload["session_id"]); sid != "" {
				if syn, err := s.redactor.ProjectSession(sid); err == nil {
					params["session_ref"] = syn
				}
			}
			s.Notify("notifications/task_settled", params)
		}
	case "approval.decided":
		params := map[string]any{
			"task_id": str(payload["task_id"]), "approval_id": str(payload["approval_id"]),
			"approval_state": str(payload["approval_state"]),
			"reason":         s.redactor.ProjectText(str(payload["reason"])),
			"decided_by":     s.redactor.ProjectText(str(payload["decided_by"])),
			"capability_id":  str(payload["capability_id"]),
		}
		s.Notify("notifications/approval_decided", params)
	case "lease.preempted":
		params := map[string]any{
			"old_holder":    s.redactor.ProjectText(str(payload["old_holder"])),
			"actor_id":      s.redactor.ProjectText(str(payload["actor_id"])),
			"fencing_token": payload["fencing_token"], "cancelled_tasks": payload["cancelled_tasks"],
		}
		if sid := ev.GetAggregateId(); sid != "" {
			if syn, err := s.redactor.ProjectSession(sid); err == nil {
				params["session_ref"] = syn
			}
		}
		s.Notify("notifications/lease_preempted", params)
	case "entity.split", "world.entity.split", "world.entity_split":
		s.Notify("notifications/entity_split", map[string]any{
			"aggregate_id": s.redactor.ProjectText(ev.GetAggregateId()),
			"payload":      s.projectEventValue(payload, 0),
		})
	case "world.entity.upserted", "world.edge.upserted", "world.observation.appended", "analyzer.graph_diff.applied", "artifact.created":
		s.notifyResourceUpdates(ev, payload)
	}
}

func (s *Server) projectEventValue(v any, depth int) any {
	if depth > 8 {
		return v
	}
	switch x := v.(type) {
	case string:
		return s.redactor.ProjectText(x)
	case []any:
		for i := range x {
			x[i] = s.projectEventValue(x[i], depth+1)
		}
		return x
	case map[string]any:
		for k, val := range x {
			x[k] = s.projectEventValue(val, depth+1)
		}
		return x
	default:
		return v
	}
}

func (s *Server) notifyResourceUpdates(ev *pb.Event, payload map[string]any) {
	s.mu.Lock()
	subs := make([]string, 0, len(s.subscribed))
	for uri := range s.subscribed {
		subs = append(subs, uri)
	}
	s.mu.Unlock()
	vrf := str(payload["vrf_id"])
	artID := str(payload["artifact_id"])
	for _, uri := range subs {
		notify := false
		switch {
		case uri == "world://graph":
			notify = true
		case strings.HasPrefix(uri, "world://vrf/"):
			rest := strings.TrimPrefix(uri, "world://vrf/")
			parts := strings.SplitN(rest, "/", 2)
			uriVrf := ""
			if len(parts) > 0 {
				uriVrf = parts[0]
			}
			if vrf == "" || vrf == uriVrf {
				notify = true
			}
		case strings.HasPrefix(uri, "artifact://"):
			if ev.GetTopic() == "artifact.created" && artID != "" && uri == "artifact://"+artID {
				notify = true
			}
		}
		if notify {
			s.Notify("notifications/resources/updated", map[string]any{"uri": uri})
		}
	}
}
