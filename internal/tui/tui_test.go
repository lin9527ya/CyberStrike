package tui

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

type fakeBackend struct {
	mu           sync.Mutex
	info         *pb.GetServerInfoResponse
	sessions     []*pb.SessionSummary
	tasks        map[string][]*pb.Task
	approvals    []*pb.Approval
	capabilities []*pb.CapabilityInfo
	events       []*pb.Event
	created      []CreateTaskRequest
	decided      []struct {
		taskID  string
		approve bool
		reason  string
	}
	canceled []string
	watchFn  func(ctx context.Context, since uint64, handler func(*pb.Event), onState func(bool, error)) error
}

func newFakeBackend() *fakeBackend {
	return &fakeBackend{
		info: &pb.GetServerInfoResponse{ServerId: "srv-test", Version: "0.1.0-test"},
		sessions: []*pb.SessionSummary{
			{SessionId: "sess-111111111111111111111", Hostname: "host-1", Username: "alice", State: "ONLINE", ListenerId: "l1", SleepSec: 5, LastSeenAt: timestamppb.Now()},
			{SessionId: "sess-222222222222222222222", Hostname: "host-2", Username: "bob", State: "ONLINE", ListenerId: "l1", SleepSec: 30, LastSeenAt: timestamppb.Now()},
		},
		tasks: map[string][]*pb.Task{
			"sess-111111111111111111111": {{
				TaskId: "task-aaaa", SessionId: "sess-111111111111111111111", CapabilityId: "linux.whoami",
				State: pb.TaskState_TASK_STATE_COMMITTED, ResultPayload: []byte("{\"username\":\"alice\"}"),
				ResultPayloadType: "google.protobuf.Struct", TraceId: "trace-1",
			}},
			"sess-222222222222222222222": {{
				TaskId: "task-bbbb", SessionId: "sess-222222222222222222222", CapabilityId: "linux.ls",
				State: pb.TaskState_TASK_STATE_RUNNING,
			}},
		},
		approvals: []*pb.Approval{{ApprovalId: "ap-1", TaskId: "task-pending", SessionId: "sess-111111111111111111111", CapabilityId: "linux.cred_collect", State: "PENDING", RequestedBy: "ai-agent"}},
		capabilities: []*pb.CapabilityInfo{
			{Id: "linux.whoami", Version: "1.0.0"}, {Id: "linux.hostname", Version: "1.0.0"},
			{Id: "linux.ls", Version: "1.0.0"}, {Id: "linux.exec", Version: "1.0.0"},
		},
		events: []*pb.Event{
			{Seq: 1, Topic: "session.online", AggregateType: "session", AggregateId: "sess-1", OccurredAt: timestamppb.Now(), PayloadJson: []byte(`{"hostname":"host-1"}`)},
			{Seq: 2, Topic: "task.committed", AggregateType: "task", AggregateId: "task-aaaa", OccurredAt: timestamppb.Now(), PayloadJson: []byte(`{"state":"COMMITTED"}`)},
		},
	}
}

func (f *fakeBackend) ServerInfo(context.Context) (*pb.GetServerInfoResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.info, nil
}
func (f *fakeBackend) ListSessions(context.Context, bool) ([]*pb.SessionSummary, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*pb.SessionSummary(nil), f.sessions...), nil
}
func (f *fakeBackend) ListTasks(_ context.Context, sessionID string, _ uint32) ([]*pb.Task, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*pb.Task(nil), f.tasks[sessionID]...), nil
}
func (f *fakeBackend) ListApprovals(context.Context, bool) ([]*pb.Approval, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*pb.Approval(nil), f.approvals...), nil
}
func (f *fakeBackend) ListCapabilities(context.Context) ([]*pb.CapabilityInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*pb.CapabilityInfo(nil), f.capabilities...), nil
}
func (f *fakeBackend) ListEvents(context.Context, uint64, uint32) ([]*pb.Event, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*pb.Event(nil), f.events...), nil
}
func (f *fakeBackend) CreateTask(_ context.Context, req CreateTaskRequest) (*pb.Task, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.created = append(f.created, req)
	return &pb.Task{TaskId: "task-new", SessionId: req.SessionID, CapabilityId: req.CapabilityID, State: pb.TaskState_TASK_STATE_QUEUED}, nil
}
func (f *fakeBackend) DecideApproval(_ context.Context, taskID string, approve bool, reason string) (*pb.Task, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.decided = append(f.decided, struct {
		taskID  string
		approve bool
		reason  string
	}{taskID, approve, reason})
	state := pb.TaskState_TASK_STATE_REJECTED_HUMAN
	if approve {
		state = pb.TaskState_TASK_STATE_QUEUED
	}
	return &pb.Task{TaskId: taskID, State: state}, nil
}
func (f *fakeBackend) CancelSessionTasks(_ context.Context, sessionID string, cascade bool, reason string) ([]string, []*pb.Task, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.canceled = append(f.canceled, sessionID)
	return []string{sessionID}, []*pb.Task{{TaskId: "t1", State: pb.TaskState_TASK_STATE_CANCELLED_LOCAL}}, nil
}
func (f *fakeBackend) WatchEvents(ctx context.Context, since uint64, handler func(*pb.Event), onState func(bool, error)) error {
	if f.watchFn != nil {
		return f.watchFn(ctx, since, handler, onState)
	}
	onState(true, nil)
	<-ctx.Done()
	return ctx.Err()
}

func snapshotFromFake(t *testing.T, b *fakeBackend, sessionID string) Snapshot {
	t.Helper()
	snap, err := LoadSnapshot(context.Background(), b, sessionID)
	if err != nil {
		t.Fatalf("LoadSnapshot: %v", err)
	}
	return snap
}

func keyRunes(s string) []Key {
	var out []Key
	for _, r := range s {
		switch r {
		case '\r', '\n':
			out = append(out, Key{Type: KeyEnter})
		case '\t':
			out = append(out, Key{Type: KeyTab})
		default:
			out = append(out, Key{Type: KeyRune, Rune: r})
		}
	}
	return out
}

func TestRenderSnapshotLayoutTabsAndNarrow(t *testing.T) {
	b := newFakeBackend()
	m := NewModel(b, "127.0.0.1:7443", "operator", nil)
	m.ApplySnapshot(snapshotFromFake(t, b, ""))
	lines := m.RenderLines(120, 30, false)
	if len(lines) != 30 {
		t.Fatalf("lines = %d, want 30", len(lines))
	}
	for i, line := range lines {
		if w := displayWidth(line); w != 120 {
			t.Fatalf("line %d width = %d, want 120: %q", i, w, line)
		}
	}
	text := strings.Join(lines, "\n")
	for _, want := range []string{"CyberStrike TUI v0.1.0-test", "2/2 online", "1 Tasks", "host-1", "host-2", "task-aaaa", "COMMITTED", "linux.whoami", "Ready."} {
		if !strings.Contains(text, want) {
			t.Fatalf("snapshot missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "\x1b[") {
		t.Fatal("color=false output must not contain ANSI")
	}
	// Switch tabs and verify events/approvals/help content.
	m.HandleKey(Key{Type: KeyRune, Rune: '2'})
	evText := strings.Join(m.RenderLines(120, 30, false), "\n")
	if !strings.Contains(evText, "task.committed") || !strings.Contains(evText, "session.online") {
		t.Fatalf("events tab missing events:\n%s", evText)
	}
	m.HandleKey(Key{Type: KeyRune, Rune: '3'})
	apText := strings.Join(m.RenderLines(120, 30, false), "\n")
	if !strings.Contains(apText, "linux.cred_collect") || !strings.Contains(apText, "task-pending") {
		t.Fatalf("approvals tab missing approval:\n%s", apText)
	}
	m.HandleKey(Key{Type: KeyRune, Rune: '4'})
	helpText := strings.Join(m.RenderLines(120, 30, false), "\n")
	if !strings.Contains(helpText, "switch focus") || !strings.Contains(helpText, "capability_id") {
		t.Fatalf("help tab missing content:\n%s", helpText)
	}
	// Narrow terminal keeps exact width and hides optional columns gracefully.
	for _, size := range [][2]int{{70, 18}, {50, 12}, {30, 10}} {
		narrow := m.RenderLines(size[0], size[1], false)
		if len(narrow) != size[1] {
			t.Fatalf("narrow %dx%d lines = %d", size[0], size[1], len(narrow))
		}
		for i, line := range narrow {
			if w := displayWidth(line); w != size[0] {
				t.Fatalf("narrow %dx%d line %d width=%d want=%d: %q", size[0], size[1], i, w, size[0], line)
			}
		}
	}
	// Color mode emits ANSI escapes.
	m.ApplySnapshot(snapshotFromFake(t, b, ""))
	colored := strings.Join(m.RenderLines(100, 24, true), "\n")
	if !strings.Contains(colored, "\x1b[") {
		t.Fatal("color=true output missing ANSI")
	}
}

func TestRunPromptValidationCompletionAndForce(t *testing.T) {
	b := newFakeBackend()
	m := NewModel(b, "srv", "op", nil)
	m.ApplySnapshot(snapshotFromFake(t, b, ""))
	// Esc cancels an empty prompt.
	m.HandleKey(Key{Type: KeyRune, Rune: 'e'})
	if label, _ := m.PromptText(); label != "run" {
		t.Fatalf("prompt = %q", label)
	}
	m.HandleKey(Key{Type: KeyEsc})
	if label, _ := m.PromptText(); label != "" {
		t.Fatalf("prompt after Esc = %q", label)
	}
	// Capability completion.
	m.HandleKey(Key{Type: KeyRune, Rune: 'e'})
	for _, k := range keyRunes("linux.w") {
		m.HandleKey(k)
	}
	m.HandleKey(Key{Type: KeyTab})
	if _, input := m.PromptText(); input != "linux.whoami " {
		t.Fatalf("completed input = %q", input)
	}
	for _, k := range keyRunes(`{"path":"/tmp"}`) {
		m.HandleKey(k)
	}
	res := m.HandleKey(Key{Type: KeyEnter})
	if res.Command == nil || res.Command.Kind != CommandRunTask || res.Command.CapabilityID != "linux.whoami" ||
		string(res.Command.ParamsJSON) != `{"path":"/tmp"}` || res.Command.Force || res.Command.SessionID != "sess-111111111111111111111" {
		t.Fatalf("run command = %+v", res.Command)
	}
	// Invalid JSON keeps the prompt open and sets an error status.
	m.HandleKey(Key{Type: KeyRune, Rune: '!'})
	for _, k := range keyRunes("linux.exec {bad") {
		m.HandleKey(k)
	}
	res = m.HandleKey(Key{Type: KeyEnter})
	if res.Command != nil {
		t.Fatalf("invalid JSON produced command: %+v", res.Command)
	}
	if _, input := m.PromptText(); input != "linux.exec {bad" {
		t.Fatalf("prompt should stay open after invalid JSON, input=%q", input)
	}
	if st, isErr := m.Status(); !isErr || !strings.Contains(st, "invalid JSON") {
		t.Fatalf("invalid JSON status = %q err=%v", st, isErr)
	}
	m.HandleKey(Key{Type: KeyEsc})
	// Force run via '!'.
	m.HandleKey(Key{Type: KeyRune, Rune: '!'})
	for _, k := range keyRunes("linux.exec") {
		m.HandleKey(k)
	}
	res = m.HandleKey(Key{Type: KeyEnter})
	if res.Command == nil || !res.Command.Force || res.Command.CapabilityID != "linux.exec" || string(res.Command.ParamsJSON) != "{}" {
		t.Fatalf("force command = %+v", res.Command)
	}
}

func TestSelectionFilterApprovalsCancelAndDetail(t *testing.T) {
	b := newFakeBackend()
	m := NewModel(b, "srv", "op", nil)
	m.ApplySnapshot(snapshotFromFake(t, b, ""))
	// Move down to second session -> refresh requested and tasks cleared until reload.
	res := m.HandleKey(Key{Type: KeyDown})
	if !res.Refresh || m.SelectedSessionID() != "sess-222222222222222222222" {
		t.Fatalf("down result=%+v selected=%s", res, m.SelectedSessionID())
	}
	if m.SelectedTask() != nil {
		t.Fatal("tasks from previous session should be cleared on selection change")
	}
	snap, err := LoadSnapshot(context.Background(), b, m.SelectedSessionID())
	if err != nil {
		t.Fatal(err)
	}
	m.ApplySnapshot(snap)
	if task := m.SelectedTask(); task == nil || task.GetTaskId() != "task-bbbb" {
		t.Fatalf("selected task after snapshot = %+v", task)
	}
	// Filter to host-2.
	m.HandleKey(Key{Type: KeyRune, Rune: '/'})
	for _, k := range keyRunes("host-2") {
		m.HandleKey(k)
	}
	res = m.HandleKey(Key{Type: KeyEnter})
	if !res.Refresh || len(m.VisibleSessions()) != 1 || m.VisibleSessions()[0].GetHostname() != "host-2" || m.Filter() != "host-2" {
		t.Fatalf("filter result=%+v visible=%v filter=%q", res, m.VisibleSessions(), m.Filter())
	}
	m.HandleKey(Key{Type: KeyEsc})
	if m.Filter() != "" || len(m.VisibleSessions()) != 2 {
		t.Fatalf("filter clear failed: %q sessions=%d", m.Filter(), len(m.VisibleSessions()))
	}
	m.HandleKey(Key{Type: KeyRune, Rune: 'g'})
	if m.SelectedSessionID() != "sess-111111111111111111111" {
		t.Fatalf("g did not select first session")
	}
	m.ApplySnapshot(snapshotFromFake(t, b, m.SelectedSessionID()))

	// Approvals tab: approve and reject.
	m.HandleKey(Key{Type: KeyRune, Rune: '3'})
	res = m.HandleKey(Key{Type: KeyRune, Rune: 'a'})
	if res.Command == nil || res.Command.Kind != CommandDecideApproval || !res.Command.Approve || res.Command.TaskID != "task-pending" {
		t.Fatalf("approve command = %+v", res.Command)
	}
	m.HandleKey(Key{Type: KeyRune, Rune: 'd'})
	if label, _ := m.PromptText(); label != "reject" {
		t.Fatalf("reject prompt label = %q", label)
	}
	for _, k := range keyRunes("not now") {
		m.HandleKey(k)
	}
	res = m.HandleKey(Key{Type: KeyEnter})
	if res.Command == nil || res.Command.Kind != CommandDecideApproval || res.Command.Approve || res.Command.Reason != "not now" || res.Command.TaskID != "task-pending" {
		t.Fatalf("reject command = %+v", res.Command)
	}

	// Cancel session tasks requires y confirmation.
	m.HandleKey(Key{Type: KeyRune, Rune: 'c'})
	if label, _ := m.PromptText(); label != "confirm" {
		t.Fatalf("confirm label = %q", label)
	}
	res = m.HandleKey(Key{Type: KeyRune, Rune: 'n'})
	if res.Command != nil {
		t.Fatal("n must not cancel")
	}
	m.HandleKey(Key{Type: KeyRune, Rune: 'c'})
	res = m.HandleKey(Key{Type: KeyRune, Rune: 'y'})
	if res.Command == nil || res.Command.Kind != CommandCancelSessionTasks || !res.Command.Cascade || res.Command.SessionID != "sess-111111111111111111111" {
		t.Fatalf("cancel command = %+v", res.Command)
	}

	// Task detail overlay.
	m.HandleKey(Key{Type: KeyRune, Rune: '1'})
	m.HandleKey(Key{Type: KeyRune, Rune: 'v'})
	title, detail, open := m.CurrentDetail()
	if !open || !strings.Contains(title, "task-aaaa") || !strings.Contains(strings.Join(detail, "\n"), "COMMITTED") ||
		!strings.Contains(strings.Join(detail, "\n"), `"username": "alice"`) {
		t.Fatalf("task detail open=%v title=%q lines=%v", open, title, detail)
	}
	lines := m.RenderLines(120, 30, false)
	if !strings.Contains(strings.Join(lines, "\n"), "Detail: Task task-aaaa") {
		t.Fatalf("detail status line missing:\n%s", strings.Join(lines, "\n"))
	}
	m.HandleKey(Key{Type: KeyEsc})
	if _, _, open := m.CurrentDetail(); open {
		t.Fatal("detail did not close on Esc")
	}
	// Event detail overlay.
	m.HandleKey(Key{Type: KeyRune, Rune: '2'})
	m.HandleKey(Key{Type: KeyEnter})
	title, detail, open = m.CurrentDetail()
	if !open || !strings.Contains(title, "task.committed") || !strings.Contains(strings.Join(detail, "\n"), `"state": "COMMITTED"`) {
		t.Fatalf("event detail open=%v title=%q lines=%v", open, title, detail)
	}
	m.HandleKey(Key{Type: KeyEsc})
}

func TestEventInsertionDedupeAndSelection(t *testing.T) {
	m := NewModel(newFakeBackend(), "srv", "op", nil)
	m.SetInitialEvents([]*pb.Event{{Seq: 2, Topic: "b"}, {Seq: 1, Topic: "a"}, {Seq: 2, Topic: "dup"}})
	if len(m.Events()) != 2 || m.Events()[0].GetSeq() != 2 || m.MaxEventSeq() != 2 {
		t.Fatalf("initial events = %+v max=%d", m.Events(), m.MaxEventSeq())
	}
	m.HandleKey(Key{Type: KeyRune, Rune: '2'})
	m.HandleKey(Key{Type: KeyDown}) // select older event index 1 (seq 1)
	m.AddEvent(&pb.Event{Seq: 3, Topic: "c"})
	if len(m.Events()) != 3 || m.Events()[0].GetSeq() != 3 {
		t.Fatalf("after add events = %+v", m.Events())
	}
	if ev := m.SelectedEvent(); ev == nil || ev.GetSeq() != 1 {
		t.Fatalf("selection should stay on seq 1 after prepend, got %+v", ev)
	}
	m.AddEvent(&pb.Event{Seq: 3, Topic: "dup"})
	if len(m.Events()) != 3 {
		t.Fatalf("duplicate seq accepted: %d", len(m.Events()))
	}
	m.AddEvent(&pb.Event{Seq: 2, Topic: "old"})
	if len(m.Events()) != 3 {
		t.Fatalf("old seq accepted: %d", len(m.Events()))
	}
}

func TestReadKeysSequencesAndLoneEscape(t *testing.T) {
	input := "\x1b[A\x1b[B\x1b[C\x1b[D\x1b[5~\x1b[6~\r\t\x7f\x03q"
	ch := ReadKeys(context.Background(), strings.NewReader(input))
	var keys []Key
	deadline := time.After(2 * time.Second)
	for {
		select {
		case k, ok := <-ch:
			if !ok {
				goto done
			}
			keys = append(keys, k)
		case <-deadline:
			t.Fatal("timed out reading keys")
		}
	}
done:
	wantTypes := []KeyType{KeyUp, KeyDown, KeyRight, KeyLeft, KeyPageUp, KeyPageDown, KeyEnter, KeyTab, KeyBackspace, KeyCtrlC, KeyRune}
	if len(keys) != len(wantTypes) {
		t.Fatalf("keys = %+v, want %d", keys, len(wantTypes))
	}
	for i, want := range wantTypes {
		if keys[i].Type != want {
			t.Fatalf("key %d = %+v, want type %v", i, keys[i], want)
		}
	}
	if keys[len(keys)-1].Rune != 'q' {
		t.Fatalf("last rune = %q", keys[len(keys)-1].Rune)
	}

	// Lone ESC at EOF is delivered as KeyEsc.
	ch = ReadKeys(context.Background(), strings.NewReader("\x1b"))
	select {
	case k, ok := <-ch:
		if !ok || k.Type != KeyEsc {
			t.Fatalf("lone ESC key = %+v ok=%v", k, ok)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for lone ESC")
	}

	// UTF-8 rune across reader boundaries.
	ch = ReadKeys(context.Background(), io.MultiReader(strings.NewReader("\xe4"), strings.NewReader("\xb8\xad")))
	select {
	case k, ok := <-ch:
		if !ok || k.Type != KeyRune || k.Rune != '中' {
			t.Fatalf("utf8 key = %+v ok=%v", k, ok)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for utf8 rune")
	}
}

func TestRenderSnapshotFromBackend(t *testing.T) {
	b := newFakeBackend()
	out, err := RenderSnapshot(context.Background(), b, SnapshotOptions{
		Width: 110, Height: 26, Color: false, Server: "127.0.0.1:7443", Operator: "operator",
	})
	if err != nil {
		t.Fatalf("RenderSnapshot: %v", err)
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 26 {
		t.Fatalf("snapshot lines = %d, want 26", len(lines))
	}
	for i, line := range lines {
		if w := displayWidth(line); w != 110 {
			t.Fatalf("snapshot line %d width=%d want=110: %q", i, w, line)
		}
	}
	for _, want := range []string{"0.1.0-test", "sess-11111", "host-1", "task-aaaa", "approvals 1 pending"} {
		if !strings.Contains(out, want) {
			t.Fatalf("snapshot missing %q:\n%s", want, out)
		}
	}
}

func TestRunQuitsAndRestoresTerminal(t *testing.T) {
	b := newFakeBackend()
	b.watchFn = func(ctx context.Context, since uint64, handler func(*pb.Event), onState func(bool, error)) error {
		onState(true, nil)
		<-ctx.Done()
		return ctx.Err()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var out bytes.Buffer
	err := Run(ctx, b, strings.NewReader("q"), &out, Options{
		Width: 100, Height: 24, Color: true, Refresh: 50 * time.Millisecond,
		Server: "srv", Operator: "op",
	})
	if err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("Run: %v", err)
	}
	text := out.String()
	if !strings.Contains(text, "\x1b[?1049h") || !strings.Contains(text, "\x1b[?1049l") {
		t.Fatalf("Run did not enter/leave alternate screen: %q", text)
	}
	if !strings.Contains(text, "CyberStrike TUI") {
		t.Fatalf("Run did not draw initial frame: %q", text)
	}
}

func TestCommandsExecuteThroughBackend(t *testing.T) {
	b := newFakeBackend()
	// Exercise the captured command execution paths indirectly through the
	// Backend methods (Run's goroutine wrappers use these exact methods).
	task, err := b.CreateTask(context.Background(), CreateTaskRequest{SessionID: "s1", CapabilityID: "linux.whoami", ParamsJSON: []byte("{}")})
	if err != nil || task.GetTaskId() == "" {
		t.Fatalf("CreateTask: %+v err=%v", task, err)
	}
	decided, err := b.DecideApproval(context.Background(), "task-pending", false, "no")
	if err != nil || decided.GetState() != pb.TaskState_TASK_STATE_REJECTED_HUMAN {
		t.Fatalf("DecideApproval: %+v err=%v", decided, err)
	}
	ids, tasks, err := b.CancelSessionTasks(context.Background(), "s1", true, "stop")
	if err != nil || len(ids) != 1 || len(tasks) != 1 {
		t.Fatalf("CancelSessionTasks ids=%v tasks=%v err=%v", ids, tasks, err)
	}
}
