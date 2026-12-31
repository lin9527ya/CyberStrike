package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/capability"
	"github.com/cyberstrike/cyberstrike/internal/id"
	"github.com/cyberstrike/cyberstrike/internal/pivot"
	"github.com/cyberstrike/cyberstrike/internal/pki"
	"github.com/cyberstrike/cyberstrike/internal/store"
	"github.com/cyberstrike/cyberstrike/internal/task"
)

const (
	ptyMaxRecordingBytes = 8 << 20
	ptyMaxActive         = 32
	ptyMaxCols           = 500
	ptyMaxRows           = 200
)

// asciicastRecorder captures PTY input/output as Asciicast v2 JSONL. It is
// bounded so a long-lived shell cannot exhaust memory; once the cap is hit the
// recording is marked truncated and further events are dropped.
type asciicastRecorder struct {
	mu        sync.Mutex
	started   time.Time
	now       func() time.Time
	limit     int
	buf       bytes.Buffer
	truncated bool
	closed    bool
}

func newAsciicastRecorder(cols, rows uint32, title string, started time.Time) *asciicastRecorder {
	if cols == 0 {
		cols = 100
	}
	if rows == 0 {
		rows = 30
	}
	if started.IsZero() {
		started = time.Now().UTC()
	}
	rec := &asciicastRecorder{started: started, now: time.Now, limit: ptyMaxRecordingBytes}
	header := struct {
		Version   int    `json:"version"`
		Width     uint32 `json:"width"`
		Height    uint32 `json:"height"`
		Timestamp int64  `json:"timestamp"`
		Title     string `json:"title,omitempty"`
	}{Version: 2, Width: cols, Height: rows, Timestamp: started.Unix(), Title: title}
	raw, _ := json.Marshal(header)
	rec.buf.Write(raw)
	rec.buf.WriteByte('\n')
	return rec
}

func (r *asciicastRecorder) add(kind string, data []byte) {
	if r == nil || len(data) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.truncated {
		return
	}
	event, err := json.Marshal([]any{r.now().Sub(r.started).Seconds(), kind, string(data)})
	if err != nil {
		return
	}
	if r.buf.Len()+len(event)+1 > r.limit {
		r.truncated = true
		return
	}
	r.buf.Write(event)
	r.buf.WriteByte('\n')
}

func (r *asciicastRecorder) RecordOutput(data []byte) { r.add("o", data) }
func (r *asciicastRecorder) RecordInput(data []byte)  { r.add("i", data) }

func (r *asciicastRecorder) Close() (data []byte, truncated bool) {
	if r == nil {
		return nil, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	return append([]byte(nil), r.buf.Bytes()...), r.truncated
}

type ptyCloseInfo struct {
	ArtifactID string
	Bytes      int64
	Truncated  bool
	Reason     string
	IsReset    bool
	Duration   time.Duration
}

type ptySession struct {
	id          string
	sessionID   string
	vrfID       string
	operator    string
	shell       string
	term        string
	traceID     string
	jobID       string
	cols        uint32
	rows        uint32
	warning     string
	startedAt   time.Time
	app         *App
	mgr         *ptyManager
	stream      *pivot.Stream
	rec         *asciicastRecorder
	finished    atomic.Bool
	closeOnce   sync.Once
	closeResult ptyCloseInfo
	mu          sync.Mutex
}

func (s *ptySession) ID() string            { return s.id }
func (s *ptySession) TraceID() string       { return s.traceID }
func (s *ptySession) Shell() string         { return s.shell }
func (s *ptySession) Stream() *pivot.Stream { return s.stream }

func (s *ptySession) RecordOutput(data []byte) {
	if s == nil || s.rec == nil {
		return
	}
	if s.app != nil && s.jobID != "" {
		s.app.addJobBytes(s.jobID, 0, uint64(len(data)))
	}
	s.rec.RecordOutput(data)
}

func (s *ptySession) WriteInput(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	if s.finished.Load() {
		return errors.New("pty: session is closed")
	}
	if err := s.stream.Send(data); err != nil {
		return err
	}
	if s.rec != nil {
		s.rec.RecordInput(data)
	}
	if s.app != nil && s.jobID != "" {
		s.app.addJobBytes(s.jobID, uint64(len(data)), 0)
	}
	return nil
}

func (s *ptySession) Resize(cols, rows uint32) error {
	if cols == 0 || rows == 0 || cols > ptyMaxCols || rows > ptyMaxRows {
		return errors.New("pty: invalid terminal size")
	}
	if s.finished.Load() {
		return errors.New("pty: session is closed")
	}
	s.mu.Lock()
	s.cols, s.rows = cols, rows
	s.mu.Unlock()
	return s.stream.Resize(cols, rows)
}

// RequestClose sends Ctrl-D to request a graceful shell exit; a short timer
// resets the remote stream if the shell does not exit. RequestClose(true)
// terminates immediately via Finalize.
func (s *ptySession) RequestClose(reset bool) {
	if reset {
		s.Finalize("operator_reset", true)
		return
	}
	if s.finished.Load() {
		return
	}
	if err := s.stream.Send([]byte{4}); err != nil {
		s.stream.Reset()
		return
	}
	time.AfterFunc(2*time.Second, func() {
		if !s.finished.Load() {
			s.stream.Reset()
		}
	})
}

// Finalize closes the remote stream, stores the bounded Asciicast recording as
// a content-addressed artifact, emits outbox/audit close records, and removes
// the session from the active manager. Safe to call multiple times.
func (s *ptySession) Finalize(reason string, isReset bool) ptyCloseInfo {
	if s == nil {
		return ptyCloseInfo{}
	}
	s.closeOnce.Do(func() {
		s.finished.Store(true)
		if isReset && s.stream != nil {
			s.stream.Reset()
		}
		if s.stream != nil {
			s.stream.Close()
		}
		duration := time.Since(s.startedAt)
		if duration < 0 {
			duration = 0
		}
		info := ptyCloseInfo{Reason: reason, IsReset: isReset, Duration: duration}
		data, truncated := s.rec.Close()
		info.Truncated = truncated
		artifactID, size, err := s.persistRecording(data, truncated, reason, isReset, duration)
		if err != nil {
			if s.app != nil && s.app.logger != nil {
				s.app.logger.Warn("pty recording persist failed", "pty_id", s.id, "err", err)
			}
		} else {
			info.ArtifactID = artifactID
			info.Bytes = size
		}
		if s.mgr != nil {
			s.mgr.unregister(s.id)
		}
		if s.app != nil && s.jobID != "" {
			s.app.finishJob(s.jobID, ptyJobState(reason), reason)
		}
		s.closeResult = info
	})
	return s.closeResult
}

func (s *ptySession) persistRecording(data []byte, truncated bool, reason string, isReset bool, duration time.Duration) (string, int64, error) {
	if s.app == nil || s.app.blobs == nil || s.app.store == nil {
		return "", 0, errors.New("pty: artifact store unavailable")
	}
	artifactID, size, err := s.app.blobs.Put(data)
	if err != nil {
		return "", 0, err
	}
	path, err := s.app.blobs.Path(artifactID)
	if err != nil {
		return "", 0, err
	}
	now := time.Now().UTC()
	detail, _ := json.Marshal(map[string]any{
		"pty_id": s.id, "session_id": s.sessionID, "artifact_id": artifactID,
		"recording_bytes": size, "recording_truncated": truncated,
		"duration_ms": duration.Milliseconds(), "shell": s.shell, "term": s.term,
		"cols": s.cols, "rows": s.rows, "reason": reason, "is_reset": isReset,
		"operator": s.operator,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.app.store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO blobs (artifact_id, size_bytes, mime_type, storage_path, summary, parse_status, created_by_task_id, created_at, source_session_id, vrf_id)
VALUES (?, ?, 'application/x-asciicast', ?, ?, 'PENDING', '', ?, ?, ?)
ON CONFLICT(artifact_id) DO NOTHING`,
			artifactID, size, path, fmt.Sprintf("pty recording session=%s shell=%s", s.sessionID, s.shell),
			now.UnixMilli(), s.sessionID, s.vrfID); err != nil {
			return err
		}
		if _, err := store.AppendOutbox(ctx, tx, "pty.closed", "session", s.sessionID, s.traceID, detail, now.UnixMilli()); err != nil {
			return err
		}
		return store.AppendAudit(ctx, tx, s.traceID, "HUMAN", s.operator, "pty.close", "session", s.sessionID, detail, now.UnixMilli())
	}); err != nil {
		return "", 0, err
	}
	return artifactID, size, nil
}

func ptyJobState(reason string) string {
	switch reason {
	case "operator_cancel", "operator_reset", "server_shutdown":
		return jobStateCancelled
	case "open_send_failed":
		return jobStateFailed
	default:
		return jobStateCompleted
	}
}

type ptyManager struct {
	app    *App
	mu     sync.Mutex
	active map[string]*ptySession
}

func newPtyManager(app *App) *ptyManager {
	return &ptyManager{app: app, active: make(map[string]*ptySession)}
}

func (a *App) ptyManager() *ptyManager {
	a.ptyOnce.Do(func() { a.ptyMgr = newPtyManager(a) })
	return a.ptyMgr
}

func (m *ptyManager) register(s *ptySession) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.active) >= ptyMaxActive {
		return errors.New("too many active PTY sessions")
	}
	m.active[s.id] = s
	return nil
}

func (m *ptyManager) unregister(ptyID string) {
	m.mu.Lock()
	delete(m.active, ptyID)
	m.mu.Unlock()
}

// CloseAll finalizes every active PTY session (used on Teamserver shutdown).
func (m *ptyManager) CloseAll(reason string) {
	m.mu.Lock()
	list := make([]*ptySession, 0, len(m.active))
	for _, s := range m.active {
		list = append(list, s)
	}
	m.mu.Unlock()
	for _, s := range list {
		s.Finalize(reason, true)
	}
}

type ptyOpenParams struct {
	SessionID  string
	Shell      string
	Term       string
	EnvelopeID string
	Cols       uint32
	Rows       uint32
	Force      bool
}

func normalizePtyOpenParams(req ptyOpenParams) (ptyOpenParams, error) {
	req.SessionID = strings.TrimSpace(req.SessionID)
	if req.SessionID == "" {
		return req, status.Error(codes.InvalidArgument, "session_id required")
	}
	req.Shell = strings.TrimSpace(req.Shell)
	if len(req.Shell) > 256 || strings.ContainsAny(req.Shell, "\x00\r\n") {
		return req, status.Error(codes.InvalidArgument, "invalid shell path")
	}
	req.Term = strings.TrimSpace(req.Term)
	if req.Term == "" {
		req.Term = "xterm-256color"
	}
	if len(req.Term) > 64 || strings.ContainsAny(req.Term, "\x00\r\n") {
		return req, status.Error(codes.InvalidArgument, "invalid TERM value")
	}
	req.EnvelopeID = strings.TrimSpace(req.EnvelopeID)
	if len(req.EnvelopeID) > 128 {
		return req, status.Error(codes.InvalidArgument, "envelope_id too long")
	}
	if req.Cols == 0 {
		req.Cols = 100
	}
	if req.Rows == 0 {
		req.Rows = 30
	}
	if req.Cols > ptyMaxCols {
		req.Cols = ptyMaxCols
	}
	if req.Rows > ptyMaxRows {
		req.Rows = ptyMaxRows
	}
	return req, nil
}

// openPty enforces human-only access (AI/MCP certificates and auditor accounts
// are rejected), evaluates the deterministic policy pipeline with the
// linux.pty (Linux openpty / Windows ConPTY) plugin descriptor, and opens the PTY stream through the L3 pivot
// multiplexer. REQUIRE_HITL results require force=true (human OPSEC override)
// or a covering tactical envelope; RoE hard denials are never bypassed.
func (c *ControlServer) openPty(ctx context.Context, params ptyOpenParams) (*ptySession, *pb.PolicyVerdict, string, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, nil, "", err
	}
	if principal, ok := controlPrincipalFromContext(ctx); ok {
		if principal.Role != pki.RoleOperator {
			return nil, nil, "", status.Errorf(codes.PermissionDenied, "role %q is not permitted to open PTY", principal.Role)
		}
	} else {
		tp := c.effectiveAccountPrincipal(ctx)
		if !controlAccountMethodAllowed(tp.Role, "Pty") {
			return nil, nil, "", status.Errorf(codes.PermissionDenied, "account role %q is not permitted to open PTY", tp.Role)
		}
	}
	actorID, actorKind, actorPriority := actorFromContext(ctx, operator)
	if actorKind != pb.ActorKind_ACTOR_KIND_HUMAN {
		return nil, nil, "", status.Error(codes.PermissionDenied, "PTY glass cabinet is human-only; AI/MCP actors are forbidden")
	}
	req, err := normalizePtyOpenParams(params)
	if err != nil {
		return nil, nil, "", err
	}
	var vrfID, sessionState string
	err = c.app.store.DB().QueryRowContext(ctx, `SELECT vrf_id, state FROM sessions WHERE session_id = ?`, req.SessionID).
		Scan(&vrfID, &sessionState)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, "", status.Errorf(codes.NotFound, "session %q not found", req.SessionID)
	}
	if err != nil {
		return nil, nil, "", status.Error(codes.Internal, err.Error())
	}
	if sessionState == "CLOSED" || sessionState == "REVOKED" {
		return nil, nil, "", status.Errorf(codes.FailedPrecondition, "session %s is %s", req.SessionID, sessionState)
	}
	if err := c.requireProjectAccess(ctx, vrfID); err != nil {
		return nil, nil, "", err
	}
	if c.app.tasks == nil {
		return nil, nil, "", status.Error(codes.FailedPrecondition, "task policy engine unavailable")
	}
	plugin := capability.LinuxPTYPlugin
	verdict, err := c.app.tasks.SimulatePolicy(ctx, task.EvalRequest{
		SessionID: req.SessionID, CapabilityID: plugin.ID, ParamsJSON: []byte("{}"),
		ActorID: actorID, ActorKind: actorKind, ActorPriority: actorPriority,
		Force: req.Force, EnvelopeID: req.EnvelopeID, CapabilityOverride: &plugin,
	})
	if err != nil {
		return nil, nil, "", mapTaskError(err)
	}
	warning := ""
	switch verdict.GetVerdict() {
	case pb.PolicyVerdictKind_POLICY_VERDICT_KIND_ALLOW:
	case pb.PolicyVerdictKind_POLICY_VERDICT_KIND_ALLOW_WITH_WARNING:
		warning = verdict.GetReason()
		if warning == "" {
			warning = "PTY allowed with OPSEC warning"
		}
	case pb.PolicyVerdictKind_POLICY_VERDICT_KIND_REQUIRE_HITL,
		pb.PolicyVerdictKind_POLICY_VERDICT_KIND_DENY_WITH_ALTERNATIVE:
		return nil, nil, "", status.Errorf(codes.FailedPrecondition,
			"PTY requires explicit human confirmation (%s: %s); retry with force/--force or a covering envelope",
			verdict.GetMatchedRuleId(), verdict.GetReason())
	case pb.PolicyVerdictKind_POLICY_VERDICT_KIND_HARD_DENY:
		return nil, nil, "", status.Errorf(codes.PermissionDenied,
			"PTY denied by policy (%s: %s)", verdict.GetMatchedRuleId(), verdict.GetReason())
	default:
		return nil, nil, "", status.Errorf(codes.FailedPrecondition,
			"PTY policy verdict %s: %s", verdict.GetVerdict().String(), verdict.GetReason())
	}
	if c.app.pivot == nil {
		return nil, nil, "", status.Error(codes.FailedPrecondition, "pivot manager unavailable")
	}
	ps, err := c.app.pivot.OpenPty(ctx, req.SessionID, req.Shell, req.Term, req.Cols, req.Rows)
	if err != nil {
		if errors.Is(err, pivot.ErrTooManyStreams) || errors.Is(err, pivot.ErrBackpressure) {
			return nil, nil, "", status.Error(codes.ResourceExhausted, err.Error())
		}
		return nil, nil, "", status.Error(codes.FailedPrecondition, err.Error())
	}
	waitCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	openErr := ps.WaitOpen(waitCtx)
	cancel()
	if openErr != nil {
		ps.Close()
		return nil, nil, "", status.Errorf(codes.FailedPrecondition, "PTY open failed on implant: %v", openErr)
	}
	now := c.now()
	ptyID := id.New()
	traceID := id.New()
	shell := req.Shell
	if shell == "" {
		shell = "/bin/sh"
	}
	mgr := c.app.ptyManager()
	session := &ptySession{
		id: ptyID, sessionID: req.SessionID, vrfID: vrfID, operator: operator,
		shell: shell, term: req.Term, traceID: traceID,
		cols: req.Cols, rows: req.Rows, warning: warning, startedAt: now,
		app: c.app, mgr: mgr, stream: ps,
		rec: newAsciicastRecorder(req.Cols, req.Rows,
			fmt.Sprintf("pty %s session %s shell %s", ptyID, req.SessionID, shell), now),
	}
	if err := mgr.register(session); err != nil {
		ps.Reset()
		ps.Close()
		return nil, nil, "", status.Error(codes.ResourceExhausted, err.Error())
	}
	detail, _ := json.Marshal(map[string]any{
		"pty_id": ptyID, "session_id": req.SessionID, "shell": session.shell, "term": session.term,
		"cols": req.Cols, "rows": req.Rows, "force": req.Force, "envelope_id": req.EnvelopeID,
		"policy_verdict": verdict.GetVerdict().String(), "matched_rule": verdict.GetMatchedRuleId(),
		"policy_reason": verdict.GetReason(), "warning": warning,
	})
	jobID := id.New()
	session.jobID = jobID
	job, jobErr := c.app.registerJob(ctx, jobSpec{
		JobID: jobID, Kind: jobKindPTY, SessionID: req.SessionID, VRFID: vrfID, Operator: operator,
		Target: req.SessionID, TraceID: traceID, ParamsJSON: string(detail),
		Summary: fmt.Sprintf("pty shell=%s term=%s %dx%d", session.shell, session.term, req.Cols, req.Rows),
		Cancel: func(string) error {
			session.Finalize("operator_cancel", true)
			return nil
		},
	})
	if jobErr != nil {
		ps.Reset()
		ps.Close()
		mgr.unregister(ptyID)
		if errors.Is(jobErr, errJobLimit) {
			return nil, nil, "", status.Error(codes.ResourceExhausted, jobErr.Error())
		}
		return nil, nil, "", status.Error(codes.Internal, jobErr.Error())
	}
	_ = job
	if err := c.app.store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := store.AppendOutbox(ctx, tx, "pty.opened", "session", req.SessionID, traceID, detail, now.UnixMilli()); err != nil {
			return err
		}
		return store.AppendAudit(ctx, tx, traceID, "HUMAN", operator, "pty.open", "session", req.SessionID, detail, now.UnixMilli())
	}); err != nil {
		ps.Reset()
		ps.Close()
		mgr.unregister(ptyID)
		c.app.finishJob(job.jobID, jobStateFailed, err.Error())
		return nil, nil, "", status.Error(codes.Internal, err.Error())
	}
	return session, verdict, warning, nil
}

func ptyCloseToPB(info ptyCloseInfo) *pb.PtyClose {
	return &pb.PtyClose{
		IsReset: info.IsReset, RecordingArtifactId: info.ArtifactID,
		RecordingBytes: uint64(info.Bytes), RecordingTruncated: info.Truncated, Reason: info.Reason,
	}
}

// Pty bridges an operator PTY stream to the human-only glass-cabinet plugin on
// the implant over the L3 pivot mux. The first request must be PtyOpen.
func (c *ControlServer) Pty(stream grpc.BidiStreamingServer[pb.PtyRequest, pb.PtyResponse]) error {
	ctx := stream.Context()
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	open := first.GetOpen()
	if open == nil {
		return status.Error(codes.InvalidArgument, "first pty message must be open")
	}
	session, verdict, warning, err := c.openPty(ctx, ptyOpenParams{
		SessionID: open.GetSessionId(), Shell: open.GetShell(), Term: open.GetTerm(),
		EnvelopeID: open.GetEnvelopeId(), Cols: open.GetCols(), Rows: open.GetRows(), Force: open.GetForce(),
	})
	if err != nil {
		return err
	}
	verdictJSON := ""
	if raw, merr := protojson.Marshal(verdict); merr == nil {
		verdictJSON = string(raw)
	}
	if err := stream.Send(&pb.PtyResponse{Body: &pb.PtyResponse_Open{Open: &pb.PtyOpenResult{
		Ok: true, PtyId: session.ID(), TraceId: session.TraceID(), Warning: warning, PolicyVerdictJson: verdictJSON,
	}}}); err != nil {
		session.Finalize("open_send_failed", true)
		return err
	}
	return c.runPtyGrpc(ctx, session, stream)
}

func (c *ControlServer) runPtyGrpc(ctx context.Context, s *ptySession, stream grpc.BidiStreamingServer[pb.PtyRequest, pb.PtyResponse]) error {
	defer func() {
		if !s.finished.Load() {
			s.Finalize("stream_closed", true)
		}
	}()
	reqCh := make(chan *pb.PtyRequest, 8)
	recvDone := make(chan error, 1)
	go func() {
		for {
			req, err := stream.Recv()
			if err != nil {
				recvDone <- err
				return
			}
			select {
			case reqCh <- req:
			case <-ctx.Done():
				return
			}
		}
	}()
	ps := s.stream
	for {
		select {
		case <-ctx.Done():
			s.Finalize("context_canceled", true)
			return nil
		case err := <-recvDone:
			info := s.Finalize("operator_disconnected", true)
			if err != nil && !errors.Is(err, io.EOF) {
				_ = stream.Send(&pb.PtyResponse{Body: &pb.PtyResponse_Close{Close: ptyCloseToPB(info)}})
				return nil
			}
			_ = stream.Send(&pb.PtyResponse{Body: &pb.PtyResponse_Close{Close: ptyCloseToPB(info)}})
			return nil
		case req := <-reqCh:
			switch body := req.Body.(type) {
			case *pb.PtyRequest_Data:
				if err := s.WriteInput(body.Data.GetData()); err != nil {
					info := s.Finalize("input_failed", true)
					_ = stream.Send(&pb.PtyResponse{Body: &pb.PtyResponse_Error{Error: &pb.PtyError{Code: "E_PTY", Message: err.Error()}}})
					_ = stream.Send(&pb.PtyResponse{Body: &pb.PtyResponse_Close{Close: ptyCloseToPB(info)}})
					return nil
				}
			case *pb.PtyRequest_Resize:
				if err := s.Resize(body.Resize.GetCols(), body.Resize.GetRows()); err != nil {
					_ = stream.Send(&pb.PtyResponse{Body: &pb.PtyResponse_Error{Error: &pb.PtyError{Code: "E_PTY", Message: err.Error()}}})
				}
			case *pb.PtyRequest_Close:
				if body.Close.GetIsReset() {
					info := s.Finalize("operator_reset", true)
					_ = stream.Send(&pb.PtyResponse{Body: &pb.PtyResponse_Close{Close: ptyCloseToPB(info)}})
					return nil
				}
				s.RequestClose(false)
			}
		case ev := <-ps.Incoming():
			if ev.Closed {
				info := s.Finalize("remote_closed", ev.Reset)
				_ = stream.Send(&pb.PtyResponse{Body: &pb.PtyResponse_Close{Close: ptyCloseToPB(info)}})
				return nil
			}
			if len(ev.Data) > 0 {
				s.RecordOutput(ev.Data)
				if err := stream.Send(&pb.PtyResponse{Body: &pb.PtyResponse_Data{Data: &pb.PtyData{Data: ev.Data}}}); err != nil {
					s.Finalize("operator_disconnected", true)
					return nil
				}
				_ = ps.Consume(len(ev.Data))
			}
		case <-ps.Done():
			info := s.Finalize("remote_closed", true)
			_ = stream.Send(&pb.PtyResponse{Body: &pb.PtyResponse_Close{Close: ptyCloseToPB(info)}})
			return nil
		}
	}
}
