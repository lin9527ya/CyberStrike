package tui

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

// Options configures an interactive Run.
type Options struct {
	Width    int
	Height   int
	Color    bool
	Refresh  time.Duration
	Resize   <-chan [2]uint32
	Server   string
	Operator string
	Now      func() time.Time
}

// SnapshotOptions configures RenderSnapshot.
type SnapshotOptions struct {
	Width     int
	Height    int
	Color     bool
	Server    string
	Operator  string
	SessionID string
	Now       func() time.Time
}

// LoadSnapshot fetches the initial TUI snapshot (sessions, approvals,
// capabilities, recent events for the selected/first session).
func LoadSnapshot(ctx context.Context, backend Backend, selectedSessionID string) (Snapshot, error) {
	snap := Snapshot{Initial: true}
	info, err := backend.ServerInfo(ctx)
	if err != nil {
		return snap, err
	}
	snap.Info = info
	caps, err := backend.ListCapabilities(ctx)
	if err != nil {
		return snap, err
	}
	snap.Capabilities = caps
	events, err := backend.ListEvents(ctx, 0, 500)
	if err != nil {
		return snap, err
	}
	snap.Events = events
	sessions, err := backend.ListSessions(ctx, false)
	if err != nil {
		return snap, err
	}
	snap.Sessions = sessions
	approvals, err := backend.ListApprovals(ctx, false)
	if err != nil {
		return snap, err
	}
	snap.Approvals = approvals
	target := strings.TrimSpace(selectedSessionID)
	if target == "" && len(sessions) > 0 {
		target = sessions[0].GetSessionId()
	}
	if target != "" {
		tasks, err := backend.ListTasks(ctx, target, 100)
		if err != nil {
			return snap, err
		}
		snap.Tasks = tasks
		snap.TasksSession = target
	}
	return snap, nil
}

func loadRefreshSnapshot(ctx context.Context, backend Backend, selectedSessionID string) (Snapshot, error) {
	snap := Snapshot{}
	sessions, err := backend.ListSessions(ctx, false)
	if err != nil {
		return snap, err
	}
	snap.Sessions = sessions
	approvals, err := backend.ListApprovals(ctx, false)
	if err != nil {
		return snap, err
	}
	snap.Approvals = approvals
	target := strings.TrimSpace(selectedSessionID)
	if target == "" && len(sessions) > 0 {
		target = sessions[0].GetSessionId()
	}
	if target != "" {
		tasks, err := backend.ListTasks(ctx, target, 100)
		if err != nil {
			return snap, err
		}
		snap.Tasks = tasks
		snap.TasksSession = target
	}
	return snap, nil
}

// RenderSnapshot renders one non-interactive frame (used by `c2ctl tui
// --snapshot` and tests).
func RenderSnapshot(ctx context.Context, backend Backend, opts SnapshotOptions) (string, error) {
	if opts.Width <= 0 {
		opts.Width = 120
	}
	if opts.Height <= 0 {
		opts.Height = 32
	}
	m := NewModel(backend, opts.Server, opts.Operator, opts.Now)
	snap, err := LoadSnapshot(ctx, backend, opts.SessionID)
	if err != nil {
		return "", err
	}
	m.ApplySnapshot(snap)
	return m.RenderSnapshot(opts.Width, opts.Height, opts.Color), nil
}

type refreshResult struct {
	snap    Snapshot
	err     error
	initial bool
}

type streamState struct {
	live bool
	err  error
}

type cmdResult struct {
	text    string
	isErr   bool
	refresh bool
}

// Run drives the interactive full-screen UI. The caller must put the terminal
// into raw mode (cmd/c2ctl does this); Run owns the alternate screen and
// cursor visibility and always restores them on exit.
func Run(ctx context.Context, backend Backend, in io.Reader, out io.Writer, opts Options) error {
	if backend == nil {
		return fmt.Errorf("tui: nil backend")
	}
	if opts.Width <= 0 {
		opts.Width = 100
	}
	if opts.Height <= 0 {
		opts.Height = 30
	}
	if opts.Height < 10 {
		opts.Height = 10
	}
	if opts.Refresh <= 0 {
		opts.Refresh = 2 * time.Second
	}
	if ctx == nil {
		ctx = context.Background()
	}
	width, height := opts.Width, opts.Height
	m := NewModel(backend, opts.Server, opts.Operator, opts.Now)

	// Buffered channels keep producers non-blocking if the main loop is drawing.
	refreshCh := make(chan refreshResult, 2)
	eventCh := make(chan *pb.Event, 256)
	streamCh := make(chan streamState, 8)
	cmdCh := make(chan cmdResult, 8)
	refreshKick := make(chan struct{}, 1)
	keyCh := ReadKeys(ctx, in)

	if _, err := io.WriteString(out, "\x1b[?1049h\x1b[?25l"); err != nil {
		return err
	}
	defer func() {
		_, _ = io.WriteString(out, "\x1b[?25h\x1b[?1049l")
	}()

	draw := func() {
		lines := m.RenderLines(width, height, opts.Color)
		frame := "\x1b[H" + strings.Join(lines, "\r\n")
		_, _ = io.WriteString(out, frame)
	}
	draw()

	inFlight := false
	dirty := false
	initialPending := true
	watcherStarted := false
	var refreshTimer *time.Timer

	scheduleRefresh := func(delay time.Duration) {
		if refreshTimer != nil {
			return
		}
		if delay < time.Millisecond {
			delay = time.Millisecond
		}
		refreshTimer = time.AfterFunc(delay, func() {
			select {
			case refreshKick <- struct{}{}:
			default:
			}
		})
	}

	startRefresh := func(initial bool) {
		if inFlight {
			dirty = true
			return
		}
		inFlight = true
		selected := m.SelectedSessionID()
		go func() {
			cctx, cancel := context.WithTimeout(ctx, 12*time.Second)
			defer cancel()
			var snap Snapshot
			var err error
			if initial {
				snap, err = LoadSnapshot(cctx, backend, selected)
			} else {
				snap, err = loadRefreshSnapshot(cctx, backend, selected)
			}
			select {
			case refreshCh <- refreshResult{snap: snap, err: err, initial: initial}:
			case <-ctx.Done():
			}
		}()
	}

	startWatcher := func() {
		if watcherStarted {
			return
		}
		watcherStarted = true
		since := m.MaxEventSeq()
		go func() {
			for ctx.Err() == nil {
				err := backend.WatchEvents(ctx, since, func(ev *pb.Event) {
					if ev.GetSeq() > since {
						since = ev.GetSeq()
					}
					select {
					case eventCh <- ev:
					case <-ctx.Done():
					}
				}, func(connected bool, err error) {
					select {
					case streamCh <- streamState{live: connected, err: err}:
					case <-ctx.Done():
					}
				})
				if ctx.Err() != nil {
					return
				}
				select {
				case streamCh <- streamState{live: false, err: err}:
				default:
				}
				timer := time.NewTimer(500 * time.Millisecond)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
			}
		}()
	}

	runCommand := func(cmd *Command) {
		go func() {
			cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
			defer cancel()
			switch cmd.Kind {
			case CommandRunTask:
				task, err := backend.CreateTask(cctx, CreateTaskRequest{
					SessionID: cmd.SessionID, CapabilityID: cmd.CapabilityID,
					ParamsJSON: cmd.ParamsJSON, Force: cmd.Force,
				})
				if err != nil {
					select {
					case cmdCh <- cmdResult{text: "run failed: " + err.Error(), isErr: true}:
					case <-ctx.Done():
					}
					return
				}
				msg := fmt.Sprintf("task %s created: %s (%s)", task.GetTaskId(), task.GetState(), cmd.CapabilityID)
				if cmd.Force {
					msg += " [force]"
				}
				if task.GetState() == pb.TaskState_TASK_STATE_PENDING_APPROVAL {
					msg += " - awaiting approval (tab 3)"
				}
				select {
				case cmdCh <- cmdResult{text: msg, refresh: true}:
				case <-ctx.Done():
				}
			case CommandDecideApproval:
				task, err := backend.DecideApproval(cctx, cmd.TaskID, cmd.Approve, cmd.Reason)
				if err != nil {
					select {
					case cmdCh <- cmdResult{text: "approval failed: " + err.Error(), isErr: true}:
					case <-ctx.Done():
					}
					return
				}
				action := "rejected"
				if cmd.Approve {
					action = "approved"
				}
				select {
				case cmdCh <- cmdResult{text: fmt.Sprintf("task %s %s -> %s", cmd.TaskID, action, task.GetState()), refresh: true}:
				case <-ctx.Done():
				}
			case CommandCancelSessionTasks:
				ids, tasks, err := backend.CancelSessionTasks(cctx, cmd.SessionID, cmd.Cascade, cmd.Reason)
				if err != nil {
					select {
					case cmdCh <- cmdResult{text: "cancel failed: " + err.Error(), isErr: true}:
					case <-ctx.Done():
					}
					return
				}
				select {
				case cmdCh <- cmdResult{text: fmt.Sprintf("canceled %d task(s) across %d session(s)", len(tasks), len(ids)), refresh: true}:
				case <-ctx.Done():
				}
			}
		}()
	}

	ticker := time.NewTicker(opts.Refresh)
	defer ticker.Stop()
	scheduleRefresh(time.Millisecond) // initial load

	for {
		select {
		case <-ctx.Done():
			if refreshTimer != nil {
				refreshTimer.Stop()
			}
			return nil
		case k, ok := <-keyCh:
			if !ok {
				return nil
			}
			res := m.HandleKey(k)
			if res.Quit {
				return nil
			}
			if res.Command != nil {
				if res.Command.Kind == CommandRunTask {
					m.SetStatus("submitting task...", false)
				}
				runCommand(res.Command)
			}
			if res.Refresh {
				dirty = true
				scheduleRefresh(time.Millisecond)
			}
			draw()
		case ev := <-eventCh:
			if ev != nil {
				m.AddEvent(ev)
				dirty = true
				scheduleRefresh(150 * time.Millisecond)
				draw()
			}
		case st := <-streamCh:
			m.SetStreamState(st.live, st.err)
			draw()
		case res := <-cmdCh:
			m.SetStatus(res.text, res.isErr)
			if res.refresh {
				dirty = true
				scheduleRefresh(50 * time.Millisecond)
			}
			draw()
		case <-refreshKick:
			refreshTimer = nil
			if inFlight {
				dirty = true
				continue
			}
			initial := initialPending
			if initial {
				initialPending = false
			}
			dirty = false
			startRefresh(initial)
		case rr := <-refreshCh:
			inFlight = false
			if rr.err != nil {
				if rr.initial {
					m.SetStatus("initial load failed: "+rr.err.Error(), true)
				} else {
					m.SetStatus("refresh failed: "+rr.err.Error(), true)
				}
			} else {
				if strings.HasPrefix(m.status, "initial load failed") || strings.HasPrefix(m.status, "refresh failed") {
					m.SetStatus("", false)
				}
				m.ApplySnapshot(rr.snap)
			}
			if rr.initial {
				startWatcher()
			}
			if dirty {
				dirty = false
				scheduleRefresh(120 * time.Millisecond)
			}
			draw()
		case <-ticker.C:
			dirty = true
			scheduleRefresh(time.Millisecond)
		case size, ok := <-opts.Resize:
			if !ok {
				opts.Resize = nil
				continue
			}
			if size[0] > 0 && size[1] > 0 {
				width, height = int(size[0]), int(size[1])
				if height < 10 {
					height = 10
				}
				draw()
			}
		}
	}
}
