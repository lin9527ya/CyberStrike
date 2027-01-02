package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/task"
)

// Server-side job registry integration for Workhorse async BOF jobs
// (linux.bof_async). The implant remains the source of truth for job state;
// task results from action=start/poll/stop update the server registry so the
// existing ListJobs/CancelJob APIs can display and cancel sensor jobs.

func validBofAsyncJobID(id string) bool {
	if !strings.HasPrefix(id, "bofjob-") || len(id) < 8 || len(id) > 128 {
		return false
	}
	for _, r := range id {
		if r == '-' || r == '_' || r == '.' ||
			(r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			continue
		}
		return false
	}
	return true
}

func bofAsyncAction(params []byte) string {
	var p struct {
		Action string `json:"action"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return ""
	}
	action := strings.ToLower(strings.TrimSpace(p.Action))
	if action == "" {
		return "start"
	}
	return action
}

func bofAsyncFieldString(fields map[string]*structpb.Value, key string) string {
	if fields == nil {
		return ""
	}
	v := fields[key]
	if v == nil {
		return ""
	}
	return v.GetStringValue()
}

func isTerminalBofAsyncState(state string) bool {
	switch strings.ToUpper(strings.TrimSpace(state)) {
	case "COMPLETED", "FAILED", "STOPPED":
		return true
	default:
		return false
	}
}

func mapBofAsyncJobState(state string) string {
	switch strings.ToUpper(strings.TrimSpace(state)) {
	case "COMPLETED":
		return jobStateCompleted
	case "STOPPED":
		return jobStateCancelled
	default:
		return jobStateFailed
	}
}

// observeTaskResult registers and updates async BOF jobs in the server job
// registry from committed task results.
func (a *App) observeTaskResult(_ context.Context, ev task.ResultEvent) {
	if a == nil || a.jobManager() == nil || ev.CapabilityID != "linux.bof_async" {
		return
	}
	action := bofAsyncAction(ev.ParamsJSON)
	if action == "" {
		return
	}
	var fields map[string]*structpb.Value
	if ev.ErrorCode == "OK" && len(ev.Payload) > 0 && ev.PayloadType == "google.protobuf.Struct" {
		var st structpb.Struct
		if err := proto.Unmarshal(ev.Payload, &st); err == nil {
			fields = st.GetFields()
		}
	}
	jobID := bofAsyncFieldString(fields, "job_id")
	if action == "start" {
		if ev.ErrorCode != "OK" || ev.FinalState != task.StateCommitted || !validBofAsyncJobID(jobID) {
			return
		}
		if a.jobManager().isActive(jobID) || a.jobManager().get(jobID) != nil {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var vrfID string
		if err := a.store.DB().QueryRowContext(ctx, `SELECT vrf_id FROM sessions WHERE session_id = ?`, ev.SessionID).Scan(&vrfID); err != nil {
			if a.logger != nil {
				a.logger.Warn("bof_async job register: load session failed", "session_id", ev.SessionID, "job_id", jobID, "err", err)
			}
			return
		}
		entry := bofAsyncFieldString(fields, "entry")
		operator := strings.TrimSpace(ev.ActorID)
		if operator == "" {
			operator = "operator"
		}
		meta, _ := json.Marshal(map[string]any{
			"task_id": ev.TaskID, "job_id": jobID, "entry": entry,
		})
		_, err := a.registerJob(ctx, jobSpec{
			JobID: jobID, Kind: jobKindBofAsync, SessionID: ev.SessionID, VRFID: vrfID,
			Summary: "async BOF " + entry, Operator: operator, Target: entry,
			TraceID: ev.TraceID, ParamsJSON: string(meta),
			Cancel: func(reason string) error {
				return a.stopBofAsyncJob(jobID, ev.SessionID, vrfID, operator, ev.TraceID, reason)
			},
		})
		if err != nil {
			if a.logger != nil {
				a.logger.Warn("bof_async job register failed", "session_id", ev.SessionID, "job_id", jobID, "err", err)
			}
			return
		}
		state := bofAsyncFieldString(fields, "state")
		if isTerminalBofAsyncState(state) {
			a.finishJob(jobID, mapBofAsyncJobState(state), bofAsyncFieldString(fields, "error"))
		}
		return
	}
	if action != "poll" && action != "stop" {
		return
	}
	if !validBofAsyncJobID(jobID) || !a.jobManager().isActive(jobID) {
		return
	}
	if ev.ErrorCode != "OK" || ev.FinalState != task.StateCommitted {
		detail := strings.TrimSpace(ev.ErrorDetail)
		if detail == "" {
			detail = ev.ErrorCode
		}
		a.finishJob(jobID, jobStateFailed, "bof_async "+action+": "+detail)
		return
	}
	state := bofAsyncFieldString(fields, "state")
	if isTerminalBofAsyncState(state) {
		a.finishJob(jobID, mapBofAsyncJobState(state), bofAsyncFieldString(fields, "error"))
	}
}

// stopBofAsyncJob dispatches a governed linux.bof_async action=stop task for an
// active server-tracked async BOF job. Human --force semantics downgrade the
// OPSEC HITL requirement; RoE hard denials still reject the stop task.
func (a *App) stopBofAsyncJob(jobID, sessionID, vrfID, operator, traceID, reason string) error {
	if a == nil || a.tasks == nil {
		return fmt.Errorf("bof_async cancel: task engine unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := a.requireActiveProject(ctx, vrfID); err != nil {
		return err
	}
	operator = strings.TrimSpace(operator)
	if operator == "" {
		operator = "operator"
	}
	params, _ := json.Marshal(map[string]any{"action": "stop", "job_id": jobID})
	tk, err := a.tasks.Create(ctx, task.CreateInput{
		SessionID: sessionID, CapabilityID: "linux.bof_async", ParamsJSON: params,
		IdempotencyKey: "bof-async-stop-" + jobID, TraceID: traceID,
		ActorID: operator, ActorKind: pb.ActorKind_ACTOR_KIND_HUMAN, ActorPriority: 1, Force: true,
	})
	if err != nil {
		return err
	}
	if tk.GetState() == pb.TaskState_TASK_STATE_REJECTED_POLICY || tk.GetState() == pb.TaskState_TASK_STATE_REJECTED_HUMAN {
		return fmt.Errorf("bof_async stop rejected by policy")
	}
	_ = reason
	return nil
}
