// Package tui implements the hand-written terminal UI for c2ctl. It keeps the
// model independent of terminal I/O so snapshots, key handling and command
// generation can be tested without a real TTY; Run wires it to raw stdin/stdout
// through a Backend (implemented by the Go SDK in cmd/c2ctl).
package tui

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"google.golang.org/protobuf/encoding/protojson"
)

// Backend is the subset of Teamserver operations the TUI needs. It matches the
// pkg/sdk Go SDK methods, so cmd/c2ctl can adapt it with a thin wrapper.
type Backend interface {
	ServerInfo(ctx context.Context) (*pb.GetServerInfoResponse, error)
	ListSessions(ctx context.Context, includeClosed bool) ([]*pb.SessionSummary, error)
	ListTasks(ctx context.Context, sessionID string, limit uint32) ([]*pb.Task, error)
	ListApprovals(ctx context.Context, includeDecided bool) ([]*pb.Approval, error)
	ListCapabilities(ctx context.Context) ([]*pb.CapabilityInfo, error)
	ListEvents(ctx context.Context, sinceSeq uint64, limit uint32) ([]*pb.Event, error)
	CreateTask(ctx context.Context, req CreateTaskRequest) (*pb.Task, error)
	DecideApproval(ctx context.Context, taskID string, approve bool, reason string) (*pb.Task, error)
	CancelSessionTasks(ctx context.Context, sessionID string, cascade bool, reason string) ([]string, []*pb.Task, error)
	WatchEvents(ctx context.Context, sinceSeq uint64, handler func(*pb.Event), onState func(connected bool, err error)) error
}

// CreateTaskRequest mirrors the SDK task input (params are raw JSON bytes).
type CreateTaskRequest struct {
	SessionID    string
	CapabilityID string
	ParamsJSON   []byte
	Force        bool
	EnvelopeID   string
}

// Snapshot is one refresh payload. Nil slices mean "do not replace" for the
// corresponding model field, except Sessions/Approvals where every refresh
// supplies the complete filtered list.
type Snapshot struct {
	Info         *pb.GetServerInfoResponse
	Sessions     []*pb.SessionSummary
	Tasks        []*pb.Task
	TasksSession string
	Approvals    []*pb.Approval
	Capabilities []*pb.CapabilityInfo
	Events       []*pb.Event
	Initial      bool
}

// TabKind selects the right-hand main pane.
type TabKind int

const (
	TabTasks TabKind = iota
	TabEvents
	TabApprovals
	TabHelp
)

func (t TabKind) String() string {
	switch t {
	case TabTasks:
		return "Tasks"
	case TabEvents:
		return "Events"
	case TabApprovals:
		return "Approvals"
	case TabHelp:
		return "Help"
	default:
		return "Tasks"
	}
}

type inputMode int

const (
	modeNormal inputMode = iota
	modeRunPrompt
	modeForcePrompt
	modeFilterPrompt
	modeRejectPrompt
	modeConfirmCancel
)

// CommandKind identifies a side-effecting action emitted by HandleKey.
type CommandKind int

const (
	CommandRunTask CommandKind = iota + 1
	CommandDecideApproval
	CommandCancelSessionTasks
)

// Command is a queued RPC action executed by Run.
type Command struct {
	Kind         CommandKind
	SessionID    string
	CapabilityID string
	ParamsJSON   []byte
	Force        bool
	TaskID       string
	Approve      bool
	Reason       string
	Cascade      bool
}

// KeyResult tells the controller what to do after a key press.
type KeyResult struct {
	Command *Command
	Quit    bool
	Refresh bool
}

// Model is the TUI state machine.
type Model struct {
	backend  Backend
	server   string
	operator string
	now      func() time.Time

	info         *pb.GetServerInfoResponse
	sessions     []*pb.SessionSummary
	tasks        []*pb.Task
	tasksSession string
	approvals    []*pb.Approval
	capabilities []*pb.CapabilityInfo
	events       []*pb.Event
	maxEventSeq  uint64

	sessionSel   int
	taskSel      int
	eventSel     int
	approvalSel  int
	focusLeft    bool
	tab          TabKind
	mode         inputMode
	input        []rune
	filter       string
	pendingTask  string
	detailOpen   bool
	detailTitle  string
	detailLines  []string
	detailScroll int

	status      string
	statusErr   bool
	streamLive  bool
	streamErr   string
	refreshing  bool
	lastRefresh time.Time
}

func NewModel(backend Backend, server, operator string, now func() time.Time) *Model {
	if now == nil {
		now = func() time.Time { return time.Now() }
	}
	return &Model{
		backend: backend, server: server, operator: operator, now: now,
		focusLeft: true, tab: TabTasks,
	}
}

func (m *Model) Backend() Backend       { return m.backend }
func (m *Model) Tab() TabKind           { return m.tab }
func (m *Model) FocusLeft() bool        { return m.focusLeft }
func (m *Model) Mode() inputMode        { return m.mode }
func (m *Model) Filter() string         { return m.filter }
func (m *Model) Status() (string, bool) { return m.status, m.statusErr }
func (m *Model) Events() []*pb.Event    { return m.events }
func (m *Model) Sessions() []*pb.SessionSummary {
	return m.visibleSessions()
}
func (m *Model) Approvals() []*pb.Approval { return m.approvals }
func (m *Model) Tasks() []*pb.Task         { return m.tasks }

// VisibleSessions exposes the filtered session list for tests/controller.
func (m *Model) VisibleSessions() []*pb.SessionSummary { return m.visibleSessions() }

func (m *Model) visibleSessions() []*pb.SessionSummary {
	needle := strings.ToLower(strings.TrimSpace(m.filter))
	if needle == "" {
		return m.sessions
	}
	out := make([]*pb.SessionSummary, 0, len(m.sessions))
	for _, s := range m.sessions {
		hay := strings.ToLower(strings.Join([]string{
			s.GetSessionId(), s.GetHostname(), s.GetUsername(), s.GetListenerId(), s.GetVrfId(),
			strings.Join(s.GetIps(), " "), s.GetState(), s.GetParentSessionId(),
		}, " "))
		if strings.Contains(hay, needle) {
			out = append(out, s)
		}
	}
	return out
}

func (m *Model) SelectedSessionID() string {
	if s := m.SelectedSession(); s != nil {
		return s.GetSessionId()
	}
	return ""
}

func (m *Model) SelectedSession() *pb.SessionSummary {
	list := m.visibleSessions()
	if len(list) == 0 {
		return nil
	}
	idx := m.sessionSel
	if idx < 0 {
		idx = 0
	}
	if idx >= len(list) {
		idx = len(list) - 1
	}
	return list[idx]
}

func (m *Model) SelectedTask() *pb.Task {
	if len(m.tasks) == 0 || m.tasksSession != m.SelectedSessionID() {
		return nil
	}
	idx := clampIndex(m.taskSel, len(m.tasks))
	return m.tasks[idx]
}

func (m *Model) SelectedEvent() *pb.Event {
	if len(m.events) == 0 {
		return nil
	}
	idx := clampIndex(m.eventSel, len(m.events))
	return m.events[idx]
}

func (m *Model) SelectedApproval() *pb.Approval {
	if len(m.approvals) == 0 {
		return nil
	}
	idx := clampIndex(m.approvalSel, len(m.approvals))
	return m.approvals[idx]
}

func clampIndex(idx, n int) int {
	if n <= 0 {
		return 0
	}
	if idx < 0 {
		return 0
	}
	if idx >= n {
		return n - 1
	}
	return idx
}

func (m *Model) SetStatus(msg string, isErr bool) {
	m.status = strings.TrimSpace(msg)
	m.statusErr = isErr
}

func (m *Model) SetStreamState(live bool, err error) {
	m.streamLive = live
	if err != nil {
		m.streamErr = err.Error()
	} else if live {
		m.streamErr = ""
	}
}

func (m *Model) StreamState() (bool, string) { return m.streamLive, m.streamErr }

func sameApproval(a, b *pb.Approval) bool {
	return a != nil && b != nil && a.GetTaskId() == b.GetTaskId()
}

func satisfyTasksSession(m *Model) {
	if m.tasksSession != m.SelectedSessionID() {
		m.tasks = nil
		m.taskSel = 0
		m.tasksSession = ""
	}
}

// ApplySnapshot merges one refresh payload while preserving selections by ID.
func (m *Model) ApplySnapshot(snap Snapshot) {
	prevSessionID := m.SelectedSessionID()
	prevTaskID := ""
	if t := m.SelectedTask(); t != nil {
		prevTaskID = t.GetTaskId()
	}
	prevApprovalTask := ""
	if a := m.SelectedApproval(); a != nil {
		prevApprovalTask = a.GetTaskId()
	}
	if snap.Info != nil {
		m.info = snap.Info
	}
	if snap.Capabilities != nil || snap.Initial {
		m.capabilities = snap.Capabilities
	}
	if snap.Initial && snap.Events != nil {
		m.SetInitialEvents(snap.Events)
	}
	m.sessions = snap.Sessions
	m.approvals = snap.Approvals
	// Restore session selection by ID.
	visible := m.visibleSessions()
	m.sessionSel = 0
	if prevSessionID != "" {
		for i, s := range visible {
			if s.GetSessionId() == prevSessionID {
				m.sessionSel = i
				break
			}
		}
	}
	satisfyTasksSession(m)
	if snap.TasksSession == m.SelectedSessionID() {
		m.tasks = snap.Tasks
		m.tasksSession = snap.TasksSession
		m.taskSel = 0
		if prevTaskID != "" {
			for i, t := range m.tasks {
				if t.GetTaskId() == prevTaskID {
					m.taskSel = i
					break
				}
			}
		}
		m.taskSel = clampIndex(m.taskSel, len(m.tasks))
	}
	// Restore approval selection by task id.
	m.approvalSel = 0
	if prevApprovalTask != "" {
		for i, a := range m.approvals {
			if a.GetTaskId() == prevApprovalTask {
				m.approvalSel = i
				break
			}
		}
	}
	m.approvalSel = clampIndex(m.approvalSel, len(m.approvals))
	if m.eventSel >= len(m.events) {
		m.eventSel = 0
	}
	m.lastRefresh = m.now()
}

func (m *Model) SetInitialEvents(events []*pb.Event) {
	seen := map[uint64]bool{}
	var all []*pb.Event
	for _, ev := range events {
		if ev == nil || seen[ev.GetSeq()] {
			continue
		}
		seen[ev.GetSeq()] = true
		all = append(all, ev)
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].GetSeq() > all[j].GetSeq() })
	if len(all) > eventsBufferLimit {
		all = all[:eventsBufferLimit]
	}
	m.events = all
	m.eventSel = 0
	for _, ev := range all {
		if ev.GetSeq() > m.maxEventSeq {
			m.maxEventSeq = ev.GetSeq()
		}
	}
}

const eventsBufferLimit = 500

// AddEvent inserts one live event newest-first, deduping by sequence.
func (m *Model) AddEvent(ev *pb.Event) {
	if ev == nil || ev.GetSeq() == 0 || ev.GetSeq() <= m.maxEventSeq {
		return
	}
	m.maxEventSeq = ev.GetSeq()
	if m.eventSel > 0 {
		m.eventSel++
	}
	m.events = append([]*pb.Event{ev}, m.events...)
	if len(m.events) > eventsBufferLimit {
		m.events = m.events[:eventsBufferLimit]
	}
	if m.eventSel >= len(m.events) {
		m.eventSel = len(m.events) - 1
	}
}

// MaxEventSeq returns the highest delivered sequence (for resubscription).
func (m *Model) MaxEventSeq() uint64 { return m.maxEventSeq }

func (m *Model) Capabilities() []*pb.CapabilityInfo { return m.capabilities }

func (m *Model) movePaneSelection(delta int) bool {
	if m.detailOpen {
		m.detailScroll += delta
		if m.detailScroll < 0 {
			m.detailScroll = 0
		}
		return false
	}
	if m.focusLeft {
		list := m.visibleSessions()
		if len(list) == 0 {
			return false
		}
		before := m.SelectedSessionID()
		m.sessionSel = clampIndex(m.sessionSel+delta, len(list))
		if m.SelectedSessionID() != before {
			m.tasks = nil
			m.tasksSession = ""
			m.taskSel = 0
			return true // tasks for the new session must be refreshed
		}
		return false
	}
	switch m.tab {
	case TabTasks:
		n := 0
		if m.tasksSession == m.SelectedSessionID() {
			n = len(m.tasks)
		}
		if n > 0 {
			m.taskSel = clampIndex(m.taskSel+delta, n)
		}
	case TabEvents:
		if len(m.events) > 0 {
			m.eventSel = clampIndex(m.eventSel+delta, len(m.events))
		}
	case TabApprovals:
		if len(m.approvals) > 0 {
			m.approvalSel = clampIndex(m.approvalSel+delta, len(m.approvals))
		}
	}
	return false
}

func (m *Model) clampDetailScroll(max int) {
	if m.detailScroll > max {
		m.detailScroll = max
	}
	if m.detailScroll < 0 {
		m.detailScroll = 0
	}
}

func (m *Model) startPrompt(mode inputMode) {
	m.mode = mode
	m.input = nil
}

func (m *Model) cancelPrompt() {
	if m.mode == modeConfirmCancel {
		m.SetStatus("canceled", false)
	}
	m.mode = modeNormal
	m.input = nil
}

func (m *Model) completeCapability() {
	if m.mode != modeRunPrompt && m.mode != modeForcePrompt {
		return
	}
	text := string(m.input)
	if strings.ContainsAny(text, " \t") || len(m.capabilities) == 0 {
		return
	}
	prefix := strings.ToLower(strings.TrimSpace(text))
	var matches []string
	for _, c := range m.capabilities {
		id := c.GetId()
		if id == "" || !strings.HasPrefix(strings.ToLower(id), prefix) {
			continue
		}
		matches = append(matches, id)
	}
	if len(matches) == 0 {
		return
	}
	next := matches[0]
	if prefix != "" {
		for _, id := range matches {
			if strings.ToLower(id) > prefix {
				next = id
				break
			}
		}
		// If exact match exists and is not the only one, stay on it but allow
		// Tab to rotate to the next match.
		if len(matches) > 1 && strings.EqualFold(next, text) {
			for i, id := range matches {
				if strings.EqualFold(id, text) && i+1 < len(matches) {
					next = matches[i+1]
					break
				}
			}
		}
	}
	m.input = append([]rune(next), ' ')
}

func (m *Model) submitPrompt() (*Command, bool) {
	text := strings.TrimSpace(string(m.input))
	switch m.mode {
	case modeRunPrompt, modeForcePrompt:
		force := m.mode == modeForcePrompt
		if text == "" {
			m.cancelPrompt()
			return nil, false
		}
		capID := text
		params := "{}"
		if idx := strings.IndexAny(text, " \t"); idx >= 0 {
			capID = strings.TrimSpace(text[:idx])
			params = strings.TrimSpace(text[idx+1:])
			if params == "" {
				params = "{}"
			}
		}
		if !json.Valid([]byte(params)) {
			m.SetStatus("invalid JSON params: "+params, true)
			return nil, false
		}
		sess := m.SelectedSession()
		if sess == nil {
			m.SetStatus("select a session first", true)
			return nil, false
		}
		cmd := &Command{
			Kind: CommandRunTask, SessionID: sess.GetSessionId(),
			CapabilityID: capID, ParamsJSON: []byte(params), Force: force,
		}
		m.mode = modeNormal
		m.input = nil
		m.tab = TabTasks
		m.focusLeft = false
		return cmd, false
	case modeFilterPrompt:
		newFilter := strings.TrimSpace(string(m.input))
		before := m.SelectedSessionID()
		m.filter = newFilter
		m.mode = modeNormal
		m.input = nil
		visible := m.visibleSessions()
		m.sessionSel = 0
		satisfyTasksSession(m)
		if before != m.SelectedSessionID() && len(visible) > 0 {
			// selection may now point at a different first session
		}
		if newFilter == "" {
			m.SetStatus("filter cleared", false)
		} else {
			m.SetStatus(fmt.Sprintf("filter: %s (%d sessions)", newFilter, len(visible)), false)
		}
		return nil, true
	case modeRejectPrompt:
		reason := strings.TrimSpace(string(m.input))
		if reason == "" {
			reason = "rejected by TUI operator"
		}
		taskID := m.pendingTask
		m.mode = modeNormal
		m.input = nil
		m.pendingTask = ""
		if taskID == "" {
			m.SetStatus("no approval selected", true)
			return nil, false
		}
		return &Command{Kind: CommandDecideApproval, TaskID: taskID, Approve: false, Reason: reason}, false
	}
	m.mode = modeNormal
	m.input = nil
	return nil, false
}

// HandleKey applies one key press to the state machine.
func (m *Model) HandleKey(k Key) KeyResult {
	if k.Type == KeyCtrlC {
		return KeyResult{Quit: true}
	}
	if m.detailOpen {
		switch k.Type {
		case KeyEsc, KeyRune:
			if k.Type == KeyEsc || k.Rune == 'v' || k.Rune == 'q' || k.Rune == '\n' {
				m.detailOpen = false
				m.detailLines = nil
				m.detailTitle = ""
				m.detailScroll = 0
				return KeyResult{}
			}
		case KeyUp:
			m.movePaneSelection(-1)
		case KeyDown:
			m.movePaneSelection(1)
		case KeyPageUp:
			m.movePaneSelection(-10)
		case KeyPageDown:
			m.movePaneSelection(10)
		case KeyTab:
			m.detailOpen = false
			m.focusLeft = !m.focusLeft
		}
		return KeyResult{}
	}
	if m.mode != modeNormal {
		return m.handlePromptKey(k)
	}
	switch k.Type {
	case KeyRune:
		switch k.Rune {
		case 'q':
			return KeyResult{Quit: true}
		case 'j':
			return KeyResult{Refresh: m.movePaneSelection(1)}
		case 'k':
			return KeyResult{Refresh: m.movePaneSelection(-1)}
		case '1':
			m.tab = TabTasks
			m.focusLeft = false
		case '2':
			m.tab = TabEvents
			m.focusLeft = false
		case '3':
			m.tab = TabApprovals
			m.focusLeft = false
		case '4', '?':
			m.tab = TabHelp
			m.focusLeft = false
		case 'e':
			m.startPrompt(modeRunPrompt)
		case '!':
			m.startPrompt(modeForcePrompt)
		case '/':
			m.startPrompt(modeFilterPrompt)
			m.input = []rune(m.filter)
		case 'r':
			m.SetStatus("refreshing...", false)
			return KeyResult{Refresh: true}
		case 'c':
			sess := m.SelectedSession()
			if sess == nil {
				m.SetStatus("select a session first", true)
				break
			}
			m.mode = modeConfirmCancel
			m.input = nil
		case 'a':
			if m.tab != TabApprovals {
				m.SetStatus("switch to Approvals (3) to decide", true)
				break
			}
			ap := m.SelectedApproval()
			if ap == nil || ap.GetState() != "PENDING" {
				m.SetStatus("no pending approval selected", true)
				break
			}
			return KeyResult{Command: &Command{
				Kind: CommandDecideApproval, TaskID: ap.GetTaskId(), Approve: true,
				Reason: "approved by TUI operator",
			}}
		case 'd':
			if m.tab != TabApprovals {
				m.SetStatus("switch to Approvals (3) to decide", true)
				break
			}
			ap := m.SelectedApproval()
			if ap == nil || ap.GetState() != "PENDING" {
				m.SetStatus("no pending approval selected", true)
				break
			}
			m.pendingTask = ap.GetTaskId()
			m.startPrompt(modeRejectPrompt)
		case 'v':
			return m.openDetail()
		case '\n', '\r':
			if !m.focusLeft {
				return m.openDetail()
			}
		case 'g':
			if m.focusLeft {
				m.sessionSel = 0
				satisfyTasksSession(m)
				return KeyResult{Refresh: true}
			}
		case 'G':
			if m.focusLeft && len(m.visibleSessions()) > 0 {
				m.sessionSel = len(m.visibleSessions()) - 1
				satisfyTasksSession(m)
				return KeyResult{Refresh: true}
			}
		}
	case KeyTab:
		m.focusLeft = !m.focusLeft
	case KeyUp:
		return KeyResult{Refresh: m.movePaneSelection(-1)}
	case KeyDown:
		return KeyResult{Refresh: m.movePaneSelection(1)}
	case KeyPageUp:
		return KeyResult{Refresh: m.movePaneSelection(-10)}
	case KeyPageDown:
		return KeyResult{Refresh: m.movePaneSelection(10)}
	case KeyEsc:
		if m.filter != "" {
			m.filter = ""
			m.sessionSel = 0
			satisfyTasksSession(m)
			m.SetStatus("filter cleared", false)
			return KeyResult{Refresh: true}
		}
	case KeyEnter:
		if !m.focusLeft {
			return m.openDetail()
		}
	}
	return KeyResult{}
}

func (m *Model) handlePromptKey(k Key) KeyResult {
	if m.mode == modeConfirmCancel {
		switch k.Type {
		case KeyEsc:
			m.cancelPrompt()
		case KeyRune:
			switch k.Rune {
			case 'y', 'Y':
				sess := m.SelectedSession()
				m.mode = modeNormal
				if sess == nil {
					m.SetStatus("select a session first", true)
					return KeyResult{}
				}
				return KeyResult{Command: &Command{
					Kind: CommandCancelSessionTasks, SessionID: sess.GetSessionId(),
					Cascade: true, Reason: "canceled by TUI operator",
				}}
			case 'n', 'N':
				m.cancelPrompt()
			}
		case KeyEnter:
			m.cancelPrompt()
		}
		return KeyResult{}
	}
	switch k.Type {
	case KeyEsc:
		m.mode = modeNormal
		m.input = nil
		m.pendingTask = ""
		m.SetStatus("canceled", false)
	case KeyEnter:
		cmd, refresh := m.submitPrompt()
		return KeyResult{Command: cmd, Refresh: refresh}
	case KeyBackspace:
		if len(m.input) > 0 {
			m.input = m.input[:len(m.input)-1]
		}
	case KeyTab:
		m.completeCapability()
	case KeyRune:
		if utf8.ValidRune(k.Rune) && len(m.input) < 512 {
			m.input = append(m.input, k.Rune)
		}
	}
	return KeyResult{}
}

func (m *Model) openDetail() KeyResult {
	if m.focusLeft {
		return KeyResult{}
	}
	switch m.tab {
	case TabTasks:
		t := m.SelectedTask()
		if t == nil {
			m.SetStatus("no task selected", true)
			break
		}
		m.detailOpen = true
		m.detailTitle = fmt.Sprintf("Task %s", t.GetTaskId())
		m.detailLines = taskDetailLines(t)
		m.detailScroll = 0
	case TabEvents:
		ev := m.SelectedEvent()
		if ev == nil {
			m.SetStatus("no event selected", true)
			break
		}
		m.detailOpen = true
		m.detailTitle = fmt.Sprintf("Event #%d %s", ev.GetSeq(), ev.GetTopic())
		m.detailLines = eventDetailLines(ev)
		m.detailScroll = 0
	case TabApprovals:
		ap := m.SelectedApproval()
		if ap == nil {
			m.SetStatus("no approval selected", true)
			break
		}
		m.detailOpen = true
		m.detailTitle = fmt.Sprintf("Approval %s", ap.GetApprovalId())
		m.detailLines = approvalDetailLines(ap)
		m.detailScroll = 0
	}
	return KeyResult{}
}

// MoveSelectionForTest is a small helper for tests/controllers to drive the
// selection without synthesizing key events.
func (m *Model) MoveSelectionForTest(delta int) bool { return m.movePaneSelection(delta) }

// CurrentDetail returns the overlay title/lines (for tests).
func (m *Model) CurrentDetail() (string, []string, bool) {
	return m.detailTitle, m.detailLines, m.detailOpen
}

// PromptText returns the active prompt mode and input (for tests).
func (m *Model) PromptText() (string, string) {
	label := ""
	switch m.mode {
	case modeRunPrompt:
		label = "run"
	case modeForcePrompt:
		label = "force"
	case modeFilterPrompt:
		label = "filter"
	case modeRejectPrompt:
		label = "reject"
	case modeConfirmCancel:
		label = "confirm"
	}
	return label, string(m.input)
}

func taskDetailLines(t *pb.Task) []string {
	lines := []string{
		fmt.Sprintf("Task:       %s", t.GetTaskId()),
		fmt.Sprintf("State:      %s", t.GetState()),
		fmt.Sprintf("Session:    %s", t.GetSessionId()),
		fmt.Sprintf("Capability: %s@%s", t.GetCapabilityId(), t.GetCapabilityVersion()),
		fmt.Sprintf("Trace:      %s", t.GetTraceId()),
	}
	if a := t.GetActor(); a != nil {
		lines = append(lines, fmt.Sprintf("Actor:      %s (%s priority=%d)", a.GetActorId(), a.GetKind(), a.GetPriority()))
	}
	if t.GetFencingToken() > 0 {
		lines = append(lines, fmt.Sprintf("Fencing:    %d", t.GetFencingToken()))
	}
	if t.GetEnvelopeId() != "" {
		lines = append(lines, fmt.Sprintf("Envelope:   %s", t.GetEnvelopeId()))
	}
	if t.GetApprovalId() != "" {
		lines = append(lines, fmt.Sprintf("Approval:   %s", t.GetApprovalId()))
	}
	lines = append(lines, fmt.Sprintf("Error:      %s %s", t.GetErrorCode(), t.GetErrorDetail()))
	lines = append(lines, fmt.Sprintf("Created:    %s  Updated: %s", tsString(t.GetCreatedAt()), tsString(t.GetUpdatedAt())))
	if v := t.GetPolicyVerdict(); v != nil && v.GetVerdict() != pb.PolicyVerdictKind_POLICY_VERDICT_KIND_UNSPECIFIED {
		lines = append(lines, fmt.Sprintf("Policy:     %s rule=%s reason=%s", v.GetVerdict(), v.GetMatchedRuleId(), v.GetReason()))
	}
	if t.GetResultArtifactId() != "" {
		lines = append(lines, fmt.Sprintf("Artifact:   %s", t.GetResultArtifactId()))
	}
	if len(t.GetResultPayload()) > 0 {
		lines = append(lines, "Result:")
		lines = append(lines, strings.Split(formatTaskResult(t.GetResultPayload(), t.GetResultPayloadType()), "\n")...)
	}
	return lines
}

func approvalDetailLines(a *pb.Approval) []string {
	return []string{
		fmt.Sprintf("Approval:   %s", a.GetApprovalId()),
		fmt.Sprintf("Task:       %s", a.GetTaskId()),
		fmt.Sprintf("Session:    %s", a.GetSessionId()),
		fmt.Sprintf("Capability: %s", a.GetCapabilityId()),
		fmt.Sprintf("State:      %s", a.GetState()),
		fmt.Sprintf("Requested:  %s by %s", tsString(a.GetRequestedAt()), a.GetRequestedBy()),
		fmt.Sprintf("Decided:    %s by %s", tsString(a.GetDecidedAt()), a.GetDecidedBy()),
		fmt.Sprintf("Reason:     %s", a.GetReason()),
	}
}

func eventDetailLines(ev *pb.Event) []string {
	lines := []string{
		fmt.Sprintf("Seq:       %d", ev.GetSeq()),
		fmt.Sprintf("Event ID:  %s", ev.GetEventId()),
		fmt.Sprintf("Topic:     %s", ev.GetTopic()),
		fmt.Sprintf("Aggregate: %s/%s", ev.GetAggregateType(), ev.GetAggregateId()),
		fmt.Sprintf("Trace:     %s", ev.GetTraceId()),
		fmt.Sprintf("Occurred:  %s", tsString(ev.GetOccurredAt())),
		"Payload:",
	}
	payload := strings.TrimSpace(string(ev.GetPayloadJson()))
	if payload == "" {
		lines = append(lines, "(empty)")
		return lines
	}
	var buf bytes.Buffer
	if json.Indent(&buf, []byte(payload), "", "  ") == nil {
		lines = append(lines, strings.Split(buf.String(), "\n")...)
	} else {
		lines = append(lines, strings.Split(payload, "\n")...)
	}
	return lines
}

func formatTaskResult(payload []byte, payloadType string) string {
	if len(payload) == 0 {
		return ""
	}
	// Common structured results: pretty-print protobuf JSON when known.
	if msg := resultMessage(payloadType); msg != nil {
		if err := protojsonUnmarshalKnown(payload, msg); err == nil {
			if out, err := (protojson.MarshalOptions{Multiline: true, Indent: "  ", UseProtoNames: true}).Marshal(msg); err == nil {
				return string(out)
			}
		}
	}
	if json.Valid(payload) {
		var buf bytes.Buffer
		if json.Indent(&buf, payload, "", "  ") == nil {
			s := buf.String()
			if len(s) > 64<<10 {
				s = s[:64<<10] + "\n... (truncated)"
			}
			return s
		}
	}
	if utf8.Valid(payload) && isPrintable(payload) {
		s := string(payload)
		if len(s) > 64<<10 {
			s = s[:64<<10] + "\n... (truncated)"
		}
		return s
	}
	return fmt.Sprintf("<%s: %d bytes; open with `c2ctl task get` for full detail>", payloadType, len(payload))
}

func isPrintable(b []byte) bool {
	for _, c := range b {
		if c == '\n' || c == '\r' || c == '\t' {
			continue
		}
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}
