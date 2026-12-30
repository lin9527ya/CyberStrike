package tui

import (
	"fmt"
	"strings"
	"unicode"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

const (
	ansiReset    = "\x1b[0m"
	styleReverse = "\x1b[7m"
	styleHeader  = "\x1b[1;36m"
	styleBold    = "\x1b[1m"
	styleDim     = "\x1b[2m"
	styleRed     = "\x1b[31m"
	styleYellow  = "\x1b[33m"
	styleCyan    = "\x1b[36m"
)

func runeWidth(r rune) int {
	if r == 0 || r == '\n' || r == '\r' || r == '\t' {
		return 0
	}
	if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) || r == '\u200b' {
		return 0
	}
	if r >= 0x1100 && (r <= 0x115f || r == 0x2329 || r == 0x232a ||
		(r >= 0x2e80 && r <= 0xa4cf && r != 0x303f) ||
		(r >= 0xac00 && r <= 0xd7a3) || (r >= 0xf900 && r <= 0xfaff) ||
		(r >= 0xfe30 && r <= 0xfe6f) || (r >= 0xff00 && r <= 0xff60) || (r >= 0xffe0 && r <= 0xffe6) ||
		(r >= 0x1f300 && r <= 0x1f64f) || (r >= 0x1f900 && r <= 0x1f9ff)) {
		return 2
	}
	return 1
}

func displayWidth(s string) int {
	w := 0
	for _, r := range s {
		if r == '\t' {
			w += 4
			continue
		}
		w += runeWidth(r)
	}
	return w
}

func sanitizeCell(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\t", " ")
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			b.WriteRune('?')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func truncateWidth(s string, width int) string {
	if width <= 0 {
		return ""
	}
	s = sanitizeCell(s)
	var b strings.Builder
	w := 0
	for _, r := range s {
		rw := runeWidth(r)
		if rw == 0 {
			b.WriteRune(r)
			continue
		}
		if w+rw > width {
			break
		}
		b.WriteRune(r)
		w += rw
	}
	return b.String()
}

func padRight(s string, width int) string {
	if width <= 0 {
		return ""
	}
	s = truncateWidth(s, width)
	if dw := displayWidth(s); dw < width {
		s += strings.Repeat(" ", width-dw)
	}
	return s
}

func fitLine(s string, width int) string {
	if width <= 0 {
		return ""
	}
	return padRight(s, width)
}

func wrapText(s string, width int) []string {
	if width <= 0 {
		return nil
	}
	s = strings.ReplaceAll(s, "\r", "")
	rawLines := strings.Split(s, "\n")
	var out []string
	for _, raw := range rawLines {
		if raw == "" {
			out = append(out, "")
			continue
		}
		var cur strings.Builder
		w := 0
		for _, r := range raw {
			if r == '\t' {
				r = ' '
			}
			rw := runeWidth(r)
			if rw == 0 {
				continue
			}
			if w+rw > width {
				out = append(out, cur.String())
				cur.Reset()
				w = 0
			}
			cur.WriteRune(r)
			w += rw
		}
		out = append(out, cur.String())
	}
	return out
}

func shortID(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func shortTaskState(state pb.TaskState) string {
	name := strings.TrimPrefix(state.String(), "TASK_STATE_")
	if name == "" || name == "UNSPECIFIED" {
		return "-"
	}
	return name
}

func shortSessionState(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func style(s, code string, color bool) string {
	if !color || code == "" {
		return s
	}
	return code + s + ansiReset
}

// RenderLines returns exactly rows fixed-width lines (ANSI sequences only when
// color is true). Each plain line's visual width equals cols.
func (m *Model) RenderLines(cols, rows int, color bool) []string {
	if cols < 20 {
		cols = 20
	}
	if rows < 6 {
		rows = 6
	}
	bodyRows := rows - 4
	if bodyRows < 2 {
		bodyRows = 2
	}
	header := m.renderHeader(cols)
	leftWidth := cols * 38 / 100
	if leftWidth < 26 {
		leftWidth = 26
	}
	if leftWidth > 58 {
		leftWidth = 58
	}
	if cols-leftWidth-3 < 24 {
		leftWidth = cols - 27
		if leftWidth < 12 {
			leftWidth = 12
		}
	}
	rightWidth := cols - leftWidth - 3
	if rightWidth < 1 {
		rightWidth = 1
	}
	leftLines, leftSel := m.renderSessionsPane(leftWidth, bodyRows)
	rightLines, rightSel := m.renderRightPane(rightWidth, bodyRows)

	lines := make([]string, 0, rows)
	lines = append(lines, style(header, styleHeader, color))
	lines = append(lines, style(strings.Repeat("-", cols), styleDim, color))
	for i := 0; i < bodyRows; i++ {
		left := leftLines[i]
		right := rightLines[i]
		if color {
			if m.focusLeft && i == leftSel && !m.detailOpen {
				left = style(left, styleReverse, true)
			} else if !m.focusLeft && i == rightSel && !m.detailOpen {
				right = style(right, styleReverse, true)
			}
		}
		lines = append(lines, left+" | "+right)
	}
	statusLine := m.renderStatusLine(cols)
	statusStyle := ""
	if m.mode != modeNormal {
		statusStyle = styleYellow
	} else if m.statusErr {
		statusStyle = styleRed
	} else if m.detailOpen {
		statusStyle = styleCyan
	}
	lines = append(lines, style(statusLine, statusStyle, color))
	hints := fitLine(m.renderHints(), cols)
	lines = append(lines, style(hints, styleDim, color))
	for len(lines) < rows {
		lines = append(lines, strings.Repeat(" ", cols))
	}
	if len(lines) > rows {
		lines = lines[:rows]
	}
	return lines
}

func (m *Model) renderHeader(cols int) string {
	online := 0
	for _, s := range m.sessions {
		if strings.EqualFold(s.GetState(), "ONLINE") {
			online++
		}
	}
	pending := 0
	for _, a := range m.approvals {
		if a.GetState() == "PENDING" {
			pending++
		}
	}
	stream := "CONNECTING"
	if m.streamLive {
		stream = "LIVE"
	} else if m.streamErr != "" {
		stream = "RECONNECTING"
	}
	version := ""
	if m.info != nil && m.info.GetVersion() != "" {
		version = " v" + m.info.GetVersion()
	}
	last := "-"
	if !m.lastRefresh.IsZero() {
		last = m.lastRefresh.UTC().Format("15:04:05")
	}
	parts := []string{
		"CyberStrike TUI" + version,
		"srv " + m.server,
		"op " + m.operator,
		fmt.Sprintf("%d/%d online", online, len(m.sessions)),
		fmt.Sprintf("tasks %d", len(m.tasks)),
		fmt.Sprintf("approvals %d pending", pending),
		fmt.Sprintf("events %d", len(m.events)),
		"stream " + stream,
		"refresh " + last,
	}
	return fitLine(strings.Join(parts, " | "), cols)
}

func (m *Model) renderStatusLine(cols int) string {
	var line string
	switch m.mode {
	case modeRunPrompt:
		line = "run> " + string(m.input) + "_"
	case modeForcePrompt:
		line = "force> " + string(m.input) + "_"
	case modeFilterPrompt:
		line = "filter> " + string(m.input) + "_"
	case modeRejectPrompt:
		line = "reject reason> " + string(m.input) + "_"
	case modeConfirmCancel:
		sess := m.SelectedSession()
		name := ""
		if sess != nil {
			name = shortID(sess.GetSessionId(), 12)
			if sess.GetHostname() != "" {
				name += " (" + sess.GetHostname() + ")"
			}
		}
		line = "Cancel active tasks for " + name + " and descendants? [y/N]"
	default:
		if m.detailOpen {
			line = "Detail: " + m.detailTitle + " (Up/Down scroll, Esc/v close)"
		} else if m.status != "" {
			line = m.status
		} else if m.filter != "" {
			line = "Filter: " + m.filter + " (Esc clears)"
		} else {
			line = "Ready."
		}
	}
	return fitLine(line, cols)
}

func (m *Model) renderHints() string {
	switch m.mode {
	case modeRunPrompt, modeForcePrompt:
		return "Enter submit | Tab complete capability | Esc cancel | example: linux.whoami   or   linux.ls {\"path\":\"/\"}"
	case modeFilterPrompt:
		return "Enter apply filter | Esc cancel | empty string clears filter"
	case modeRejectPrompt:
		return "Enter submit rejection | Esc cancel | empty reason uses default"
	case modeConfirmCancel:
		return "y confirm cancel | n/Esc abort"
	}
	if m.detailOpen {
		return "Up/Down scroll | PgUp/PgDn page | Esc/v close detail"
	}
	focus := "Sessions"
	if !m.focusLeft {
		focus = m.tab.String()
	}
	return fmt.Sprintf("Focus:%s | Tab switch | 1 Tasks 2 Events 3 Approvals 4 Help | Up/Down select | e run | ! force | c cancel | a/d approval | v detail | / filter | r refresh | q quit", focus)
}

type sessionLayout struct {
	showUser, showSleep bool
	sidW, hostW, userW  int
	stateW, sleepW      int
}

func computeSessionLayout(width int) sessionLayout {
	if width >= 50 {
		// sid(12) + host + user(10) + state(6) + sleep(4) + 4 gaps = 36 fixed
		if host := width - 36; host >= 10 {
			return sessionLayout{showUser: true, showSleep: true, sidW: 12, hostW: host, userW: 10, stateW: 6, sleepW: 4}
		}
	}
	if width >= 34 {
		// sid(12) + host + state(6) + 2 gaps = 20 fixed
		if host := width - 20; host >= 8 {
			return sessionLayout{sidW: 12, hostW: host, stateW: 6}
		}
	}
	sidW := 12
	if width < 20 {
		sidW = width / 2
	}
	return sessionLayout{sidW: sidW, hostW: maxInt(1, width-sidW-1)}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func (m *Model) sessionRow(s *pb.SessionSummary, selected bool, layout sessionLayout, width int) string {
	marker := " "
	if selected {
		marker = ">"
	}
	id := shortID(s.GetSessionId(), maxInt(1, layout.sidW-2))
	sid := marker + " " + id
	var parts []string
	parts = append(parts, padRight(sid, layout.sidW))
	parts = append(parts, padRight(s.GetHostname(), layout.hostW))
	if layout.showUser {
		parts = append(parts, padRight(s.GetUsername(), layout.userW))
	}
	parts = append(parts, padRight(shortSessionState(strings.ToUpper(s.GetState())), layout.stateW))
	if layout.showSleep {
		parts = append(parts, padRight(fmt.Sprintf("%ds", s.GetSleepSec()), layout.sleepW))
	}
	line := strings.Join(parts, " ")
	return fitLine(line, width)
}

func (m *Model) renderSessionsPane(width, bodyRows int) ([]string, int) {
	layout := computeSessionLayout(width)
	lines := make([]string, 0, bodyRows)
	header := ""
	{
		marker := " "
		sid := marker + " " + "SID"
		var parts []string
		parts = append(parts, padRight(sid, layout.sidW))
		parts = append(parts, padRight("HOST", layout.hostW))
		if layout.showUser {
			parts = append(parts, padRight("USER", layout.userW))
		}
		parts = append(parts, padRight("STATE", layout.stateW))
		if layout.showSleep {
			parts = append(parts, padRight("SLEEP", layout.sleepW))
		}
		header = fitLine(strings.Join(parts, " "), width)
	}
	lines = append(lines, header)
	visible := m.visibleSessions()
	selLine := -1
	if len(visible) == 0 {
		msg := "(no sessions)"
		if m.filter != "" {
			msg = "(no sessions match filter)"
		}
		lines = append(lines, fitLine(msg, width))
	} else {
		maxData := bodyRows - 1
		if maxData < 1 {
			maxData = 1
		}
		sel := clampIndex(m.sessionSel, len(visible))
		start := 0
		if sel >= maxData {
			start = sel - maxData + 1
		}
		for i := start; i < len(visible) && len(lines) < bodyRows; i++ {
			selected := i == sel
			if selected {
				selLine = len(lines)
			}
			lines = append(lines, m.sessionRow(visible[i], selected, layout, width))
		}
	}
	for len(lines) < bodyRows {
		lines = append(lines, strings.Repeat(" ", width))
	}
	if len(lines) > bodyRows {
		lines = lines[:bodyRows]
	}
	return lines, selLine
}

func (m *Model) tabBar(width int) string {
	labels := []struct {
		key  string
		name string
		tab  TabKind
	}{
		{"1", "Tasks", TabTasks}, {"2", "Events", TabEvents},
		{"3", "Approvals", TabApprovals}, {"4", "Help", TabHelp},
	}
	var parts []string
	for _, l := range labels {
		text := l.key + " " + l.name
		if l.tab == m.tab {
			text = "[" + text + "]"
		}
		parts = append(parts, text)
	}
	return fitLine(strings.Join(parts, "  "), width)
}

func (m *Model) renderRightPane(width, bodyRows int) ([]string, int) {
	lines := make([]string, 0, bodyRows)
	lines = append(lines, m.tabBar(width))
	content := make([]string, 0, bodyRows-1)
	sel := -1
	if m.detailOpen {
		content, sel = m.renderDetailPane(width, bodyRows-1)
	} else {
		switch m.tab {
		case TabTasks:
			content, sel = m.renderTasksPane(width, bodyRows-1)
		case TabEvents:
			content, sel = m.renderEventsPane(width, bodyRows-1)
		case TabApprovals:
			content, sel = m.renderApprovalsPane(width, bodyRows-1)
		case TabHelp:
			content = renderHelpPane(width, bodyRows-1)
		}
	}
	lines = append(lines, content...)
	for len(lines) < bodyRows {
		lines = append(lines, strings.Repeat(" ", width))
	}
	if len(lines) > bodyRows {
		lines = lines[:bodyRows]
	}
	if sel >= 0 {
		sel++ // account for tab bar row
	}
	return lines, sel
}

func (m *Model) renderDetailPane(width, rows int) ([]string, int) {
	var wrapped []string
	for _, l := range m.detailLines {
		wrapped = append(wrapped, wrapText(l, width)...)
	}
	if len(wrapped) == 0 {
		wrapped = []string{"(empty)"}
	}
	bodyRows := rows - 1
	if bodyRows < 1 {
		bodyRows = 1
	}
	maxScroll := len(wrapped) - bodyRows
	if maxScroll < 0 {
		maxScroll = 0
	}
	if m.detailScroll > maxScroll {
		m.detailScroll = maxScroll
	}
	if m.detailScroll < 0 {
		m.detailScroll = 0
	}
	start := m.detailScroll
	end := start + bodyRows
	if end > len(wrapped) {
		end = len(wrapped)
	}
	out := []string{fitLine(m.detailTitle, width)}
	for i := start; i < end; i++ {
		out = append(out, fitLine(wrapped[i], width))
	}
	return out, -1
}

func (m *Model) renderTasksPane(width, rows int) ([]string, int) {
	sess := m.SelectedSession()
	if sess == nil {
		return singlePaneMessage("(no session selected)", width, rows), -1
	}
	if m.tasksSession != sess.GetSessionId() {
		return singlePaneMessage("(loading tasks...)", width, rows), -1
	}
	if len(m.tasks) == 0 {
		return singlePaneMessage("(no tasks for this session)", width, rows), -1
	}
	taskShort := 12
	stateW := 16
	if width < 58 {
		stateW = 12
	}
	capW := width - (taskShort + 1 + stateW + 1)
	if capW < 8 {
		capW = 8
		stateW = width - taskShort - 1 - capW - 1
		if stateW < 4 {
			stateW = 4
		}
	}
	header := padRight("  TASK", taskShort) + " " + padRight("STATE", stateW) + " " + padRight("CAPABILITY", capW)
	lines := []string{fitLine(header, width)}
	maxRows := rows - 1
	if maxRows < 1 {
		maxRows = 1
	}
	sel := clampIndex(m.taskSel, len(m.tasks))
	start := 0
	if sel >= maxRows {
		start = sel - maxRows + 1
	}
	selLine := -1
	for i := start; i < len(m.tasks) && len(lines) < rows; i++ {
		t := m.tasks[i]
		marker := " "
		if i == sel {
			marker = ">"
			selLine = len(lines)
		}
		line := padRight(marker+" "+shortID(t.GetTaskId(), taskShort-2), taskShort) + " " +
			padRight(shortTaskState(t.GetState()), stateW) + " " +
			padRight(t.GetCapabilityId(), maxInt(1, width-(taskShort+1+stateW+1)))
		lines = append(lines, fitLine(line, width))
	}
	return lines, selLine
}

func singlePaneMessage(msg string, width, rows int) []string {
	lines := []string{fitLine(msg, width)}
	for len(lines) < rows {
		lines = append(lines, strings.Repeat(" ", width))
	}
	return lines[:rows]
}

func (m *Model) renderEventsPane(width, rows int) ([]string, int) {
	if len(m.events) == 0 {
		return singlePaneMessage("(no events yet)", width, rows), -1
	}
	seqW := 7
	timeW := 8
	wide := width >= 74
	var header string
	if wide {
		topicW := 26
		targetW := width - (seqW + 1 + timeW + 1 + topicW + 1)
		if targetW < 10 {
			targetW = 10
		}
		header = padRight("  SEQ", seqW) + " " + padRight("TIME", timeW) + " " + padRight("TOPIC", topicW) + " " + padRight("TARGET", targetW)
	} else {
		topicW := maxInt(8, width-(seqW+1+timeW+1))
		header = padRight("  SEQ", seqW) + " " + padRight("TIME", timeW) + " " + padRight("TOPIC", topicW)
	}
	lines := []string{fitLine(header, width)}
	maxRows := rows - 1
	if maxRows < 1 {
		maxRows = 1
	}
	sel := clampIndex(m.eventSel, len(m.events))
	start := 0
	if sel >= maxRows {
		start = sel - maxRows + 1
	}
	selLine := -1
	for i := start; i < len(m.events) && len(lines) < rows; i++ {
		ev := m.events[i]
		marker := " "
		if i == sel {
			marker = ">"
			selLine = len(lines)
		}
		ts := "--:--:--"
		if t := ev.GetOccurredAt(); t != nil {
			ts = t.AsTime().UTC().Format("15:04:05")
		}
		seq := fmt.Sprintf("%s %d", marker, ev.GetSeq())
		if wide {
			topicW := 26
			targetW := maxInt(1, width-(seqW+1+timeW+1+topicW+1))
			line := padRight(seq, seqW) + " " + padRight(ts, timeW) + " " + padRight(ev.GetTopic(), topicW) + " " +
				padRight(ev.GetAggregateType()+"/"+ev.GetAggregateId(), targetW)
			lines = append(lines, fitLine(line, width))
		} else {
			topicW := maxInt(1, width-(seqW+1+timeW+1))
			line := padRight(seq, seqW) + " " + padRight(ts, timeW) + " " + padRight(ev.GetTopic(), topicW)
			lines = append(lines, fitLine(line, width))
		}
	}
	return lines, selLine
}

func (m *Model) renderApprovalsPane(width, rows int) ([]string, int) {
	if len(m.approvals) == 0 {
		return singlePaneMessage("(no pending approvals)", width, rows), -1
	}
	stateW := 10
	taskW := 12
	sessionW := 10
	wide := width >= 74
	var lines []string
	if wide {
		capW := width - (stateW + 1 + taskW + 1 + sessionW + 1)
		if capW < 10 {
			capW = 10
		}
		header := padRight("  STATE", stateW) + " " + padRight("CAPABILITY", capW) + " " + padRight("TASK", taskW) + " " + padRight("SESSION", sessionW)
		lines = append(lines, fitLine(header, width))
		maxRows := rows - 1
		if maxRows < 1 {
			maxRows = 1
		}
		sel := clampIndex(m.approvalSel, len(m.approvals))
		start := 0
		if sel >= maxRows {
			start = sel - maxRows + 1
		}
		selLine := -1
		for i := start; i < len(m.approvals) && len(lines) < rows; i++ {
			a := m.approvals[i]
			marker := " "
			if i == sel {
				marker = ">"
				selLine = len(lines)
			}
			capline := maxInt(1, width-(stateW+1+taskW+1+sessionW+1))
			line := padRight(marker+" "+a.GetState(), stateW) + " " + padRight(a.GetCapabilityId(), capline) + " " +
				padRight(shortID(a.GetTaskId(), taskW), taskW) + " " + padRight(shortID(a.GetSessionId(), sessionW), sessionW)
			lines = append(lines, fitLine(line, width))
		}
		return lines, selLine
	}
	capW := maxInt(8, width-(stateW+1+taskW+1))
	header := padRight("  STATE", stateW) + " " + padRight("CAPABILITY", capW) + " " + padRight("TASK", taskW)
	lines = append(lines, fitLine(header, width))
	maxRows := rows - 1
	if maxRows < 1 {
		maxRows = 1
	}
	sel := clampIndex(m.approvalSel, len(m.approvals))
	start := 0
	if sel >= maxRows {
		start = sel - maxRows + 1
	}
	selLine := -1
	for i := start; i < len(m.approvals) && len(lines) < rows; i++ {
		a := m.approvals[i]
		marker := " "
		if i == sel {
			marker = ">"
			selLine = len(lines)
		}
		line := padRight(marker+" "+a.GetState(), stateW) + " " + padRight(a.GetCapabilityId(), maxInt(1, width-(stateW+1+taskW+1))) + " " +
			padRight(shortID(a.GetTaskId(), taskW), taskW)
		lines = append(lines, fitLine(line, width))
	}
	return lines, selLine
}

func renderHelpPane(width, rows int) []string {
	text := `CyberStrike TUI keys
Tab          switch focus Sessions <-> Main
1 2 3 4      Tasks / Events / Approvals / Help
Up Down j k  move selection
PgUp PgDn    move 10 rows
g G          jump to first/last session (Sessions focus)
e            run capability: capability_id [json params]
!            force run (human --force; RoE hard denials still apply)
c            cancel active tasks for selected session (confirm)
a / d        approve / reject selected PENDING approval
v / Enter    open detail for selected task/event/approval
/            filter sessions (host/user/id/listener/ip/state)
Esc          clear filter / close detail / cancel prompt
r            refresh now
q            quit (Ctrl+C always quits)
Events stream reconnects automatically from the last seq.`
	var lines []string
	for _, l := range wrapText(text, width) {
		lines = append(lines, fitLine(l, width))
	}
	for len(lines) < rows {
		lines = append(lines, strings.Repeat(" ", width))
	}
	if len(lines) > rows {
		lines = lines[:rows]
	}
	return lines
}

// Snapshot renders a one-shot plain/colored frame from a loaded snapshot.
func (m *Model) RenderSnapshot(width, height int, color bool) string {
	lines := m.RenderLines(width, height, color)
	return strings.Join(lines, "\n") + "\n"
}
