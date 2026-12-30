// Package pivot implements the server-side L3 stream multiplexer that carries
// SOCKS5/TCP tunnels over the implant poll channel.
package pivot

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"

	"google.golang.org/protobuf/proto"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/wire"
)

const (
	maxStreamsPerSession       = 64
	incomingBuffer             = 1024
	maxOutboundBytesPerSession = 4 << 20
	initialStreamCredit        = 64 << 10
	maxPivotChunk              = 16 << 10
)

var (
	ErrSessionNotFound = errors.New("pivot: session not found")
	ErrTooManyStreams  = errors.New("pivot: too many streams")
	ErrBackpressure    = errors.New("pivot: outbound queue full")
)

// Event is one thing the implant reported for a stream.
type Event struct {
	Data   []byte
	Closed bool
	Reset  bool
}

// Stream is one logical TCP stream carried by a session's poll channel.
type Stream struct {
	mgr       *Manager
	sessionID string
	id        uint32
	opened    chan error
	incoming  chan Event
	done      chan struct{}
	closeOnce sync.Once

	creditMu     sync.Mutex
	sendCredit   int64
	creditSignal chan struct{}
	peer         string
}

func (s *Stream) ID() uint32             { return s.id }
func (s *Stream) Peer() string           { return s.peer }
func (s *Stream) Incoming() <-chan Event { return s.incoming }
func (s *Stream) Done() <-chan struct{}  { return s.done }

func (s *Stream) WaitOpen(ctx context.Context) error {
	select {
	case err := <-s.opened:
		return err
	case <-s.done:
		return errors.New("pivot: stream closed")
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Send delivers data while honouring the per-stream credit window granted by
// the implant. When credit is exhausted the caller blocks until the implant
// returns CREDIT frames after writing bytes to the target socket.
func (s *Stream) Send(data []byte) error {
	for len(data) > 0 {
		n := len(data)
		if n > maxPivotChunk {
			n = maxPivotChunk
		}
		if err := s.takeCredit(n); err != nil {
			return err
		}
		chunk := append([]byte(nil), data[:n]...)
		if err := s.mgr.enqueue(s.sessionID, s.id, &pb.PivotMessage{
			Body: &pb.PivotMessage_Data{Data: &pb.PivotData{Data: chunk}},
		}); err != nil {
			// The frame was not queued; restore credit so a retry/close path
			// does not leak the window.
			s.addCredit(int64(n))
			return err
		}
		data = data[n:]
	}
	return nil
}

func (s *Stream) takeCredit(n int) error {
	for {
		s.creditMu.Lock()
		if s.sendCredit >= int64(n) {
			s.sendCredit -= int64(n)
			s.creditMu.Unlock()
			return nil
		}
		s.creditMu.Unlock()
		select {
		case <-s.creditSignal:
		case <-s.done:
			return errors.New("pivot: stream closed while waiting for credit")
		}
	}
}

func (s *Stream) addCredit(n int64) {
	if n <= 0 {
		return
	}
	s.creditMu.Lock()
	s.sendCredit += n
	if s.sendCredit > initialStreamCredit {
		s.sendCredit = initialStreamCredit
	}
	s.creditMu.Unlock()
	select {
	case s.creditSignal <- struct{}{}:
	default:
	}
}

// Consume returns flow-control credit to the implant after the operator side
// consumed n bytes from the stream. It must be called after the data has been
// passed to the caller's transport (or discarded).
func (s *Stream) Consume(n int) error {
	if n <= 0 {
		return nil
	}
	return s.mgr.enqueue(s.sessionID, s.id, &pb.PivotMessage{
		Body: &pb.PivotMessage_Credit{Credit: &pb.PivotCredit{CreditBytes: uint32(n)}},
	})
}

// Resize sends a terminal window-size update for a PTY stream. TCP streams
// ignore the request on the implant side.
func (s *Stream) Resize(cols, rows uint32) error {
	if cols == 0 || rows == 0 || cols > 500 || rows > 200 {
		return errors.New("pivot: invalid terminal size")
	}
	select {
	case <-s.done:
		return errors.New("pivot: stream closed")
	default:
	}
	return s.mgr.enqueue(s.sessionID, s.id, &pb.PivotMessage{
		Body: &pb.PivotMessage_PtyResize{PtyResize: &pb.PivotPtyResize{Cols: cols, Rows: rows}},
	})
}

func (s *Stream) CloseWrite() error {
	return s.mgr.enqueue(s.sessionID, s.id, &pb.PivotMessage{
		Body: &pb.PivotMessage_Close{Close: &pb.PivotClose{HalfClose: true}},
	})
}

func (s *Stream) Reset() {
	_ = s.mgr.enqueue(s.sessionID, s.id, &pb.PivotMessage{
		Body: &pb.PivotMessage_Close{Close: &pb.PivotClose{IsReset: true}},
	})
	s.Close()
}

func (s *Stream) Close() {
	s.closeOnce.Do(func() {
		close(s.done)
		s.mgr.removeStream(s.sessionID, s.id)
	})
}

func (s *Stream) deliverOpen(err error) {
	select {
	case s.opened <- err:
	default:
	}
}

func (s *Stream) deliverEvent(ev Event) {
	select {
	case s.incoming <- ev:
	case <-s.done:
	default:
		s.Close()
	}
}

type sessionState struct {
	nextID        uint32
	streams       map[uint32]*Stream
	reverses      map[uint32]*ReverseListener
	outbound      []*pb.Frame
	outboundBytes int
	nextSeq       uint64
}

// Manager owns all streams and per-session outbound pivot frames.
type Manager struct {
	mu       sync.Mutex
	sessions map[string]*sessionState
	logger   *slog.Logger
}

func NewManager(logger *slog.Logger) *Manager {
	if logger == nil {
		logger = slog.Default()
	}
	return &Manager{sessions: make(map[string]*sessionState), logger: logger}
}

func (m *Manager) sessionLocked(sessionID string) *sessionState {
	ss := m.sessions[sessionID]
	if ss == nil {
		ss = &sessionState{nextID: 1, streams: make(map[uint32]*Stream)}
		m.sessions[sessionID] = ss
	}
	return ss
}

// Open reserves a server-initiated TCP stream id and queues PivotOpen.
func (m *Manager) Open(ctx context.Context, sessionID, host string, port uint32) (*Stream, error) {
	if sessionID == "" || host == "" || port == 0 || port > 65535 {
		return nil, errors.New("pivot: session_id, host and port are required")
	}
	return m.openStream(ctx, sessionID, &pb.PivotOpen{Protocol: "tcp", Host: host, Port: port})
}

// OpenPty reserves a stream id for the human-only glass-cabinet PTY plugin.
// The stream rides the same L3 flow-controlled channel as TCP pivots.
func (m *Manager) OpenPty(ctx context.Context, sessionID, shell, term string, cols, rows uint32) (*Stream, error) {
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return nil, errors.New("pivot: session_id is required")
	}
	shell = strings.TrimSpace(shell)
	term = strings.TrimSpace(term)
	if len(shell) > 256 || strings.ContainsAny(shell, "\x00\r\n") {
		return nil, errors.New("pivot: invalid pty shell")
	}
	if len(term) > 64 || strings.ContainsAny(term, "\x00\r\n") {
		return nil, errors.New("pivot: invalid pty term")
	}
	if cols == 0 {
		cols = 100
	}
	if rows == 0 {
		rows = 30
	}
	if cols > 500 || rows > 200 {
		return nil, errors.New("pivot: pty window too large")
	}
	return m.openStream(ctx, sessionID, &pb.PivotOpen{
		Protocol: "pty", Shell: shell, Term: term, Cols: cols, Rows: rows,
	})
}

// ReverseListener represents a target-side listener that relays accepted TCP
// connections back through a single Tunnel RPC. The control stream confirms
// the bind result; each accepted connection becomes its own inbound Stream.
type ReverseListener struct {
	mgr       *Manager
	sessionID string
	control   *Stream
	accept    chan *Stream
}

func (l *ReverseListener) Control() *Stream         { return l.control }
func (l *ReverseListener) Accepted() <-chan *Stream { return l.accept }
func (l *ReverseListener) WaitOpen(ctx context.Context) error {
	return l.control.WaitOpen(ctx)
}

func (l *ReverseListener) Close() {
	if l == nil || l.control == nil {
		return
	}
	l.mgr.removeReverse(l.sessionID, l.control.id)
	l.control.Reset()
	l.control.Close()
}

func (m *Manager) OpenReverse(ctx context.Context, sessionID, bindHost string, bindPort uint32) (*ReverseListener, error) {
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return nil, errors.New("pivot: session_id is required")
	}
	bindHost = strings.TrimSpace(bindHost)
	if bindHost == "" {
		bindHost = "127.0.0.1"
	}
	if len(bindHost) > 255 || strings.ContainsAny(bindHost, "\x00\r\n") {
		return nil, errors.New("pivot: invalid bind host")
	}
	if bindPort == 0 || bindPort > 65535 {
		return nil, errors.New("pivot: bind_port must be 1..65535")
	}
	control, err := m.openStream(ctx, sessionID, &pb.PivotOpen{
		Protocol: "reverse", Host: bindHost, Port: bindPort,
	})
	if err != nil {
		return nil, err
	}
	listener := &ReverseListener{mgr: m, sessionID: sessionID, control: control, accept: make(chan *Stream, 16)}
	m.mu.Lock()
	ss := m.sessions[sessionID]
	if ss == nil || ss.streams[control.id] == nil {
		m.mu.Unlock()
		control.Close()
		return nil, ErrSessionNotFound
	}
	if ss.reverses == nil {
		ss.reverses = make(map[uint32]*ReverseListener)
	}
	ss.reverses[control.id] = listener
	m.mu.Unlock()
	return listener, nil
}

func (m *Manager) removeReverse(sessionID string, id uint32) {
	m.mu.Lock()
	if ss := m.sessions[sessionID]; ss != nil && ss.reverses != nil {
		delete(ss.reverses, id)
	}
	m.mu.Unlock()
}

func newStream(m *Manager, sessionID string, id uint32) *Stream {
	return &Stream{
		mgr: m, sessionID: sessionID, id: id,
		opened: make(chan error, 1), incoming: make(chan Event, incomingBuffer),
		done: make(chan struct{}), sendCredit: initialStreamCredit,
		creditSignal: make(chan struct{}, 1),
	}
}

func (m *Manager) openStream(ctx context.Context, sessionID string, open *pb.PivotOpen) (*Stream, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	ss := m.sessionLocked(sessionID)
	if len(ss.streams) >= maxStreamsPerSession {
		return nil, ErrTooManyStreams
	}
	id := ss.nextID
	ss.nextID += 2
	if _, exists := ss.streams[id]; exists {
		return nil, errors.New("pivot: stream id collision")
	}
	s := newStream(m, sessionID, id)
	ss.streams[id] = s
	if err := m.enqueueLocked(ss, id, &pb.PivotMessage{
		Body: &pb.PivotMessage_Open{Open: open},
	}); err != nil {
		delete(ss.streams, id)
		return nil, err
	}
	return s, nil
}

func (m *Manager) enqueue(sessionID string, streamID uint32, msg *pb.PivotMessage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ss := m.sessions[sessionID]
	if ss == nil {
		return ErrSessionNotFound
	}
	return m.enqueueLocked(ss, streamID, msg)
}

func (m *Manager) enqueueLocked(ss *sessionState, streamID uint32, msg *pb.PivotMessage) error {
	payload, err := wire.MarshalDeterministic(msg)
	if err != nil {
		return fmt.Errorf("pivot: marshal: %w", err)
	}
	if ss.outboundBytes+len(payload) > maxOutboundBytesPerSession {
		return ErrBackpressure
	}
	ss.nextSeq++
	header := &pb.FrameHeader{
		Version: wire.FrameVersion, Type: pb.FrameType_FRAME_TYPE_PIVOT,
		Priority: pb.FramePriority_FRAME_PRIORITY_PIVOT, StreamId: uint64(streamID),
		Sequence: ss.nextSeq, PayloadSize: uint32(len(payload)),
	}
	ss.outbound = append(ss.outbound, &pb.Frame{Header: header, Payload: payload})
	ss.outboundBytes += len(payload)
	return nil
}

// HandleFrame routes a PIVOT frame received from the implant.
func (m *Manager) HandleFrame(sessionID string, frame *pb.Frame) error {
	if frame == nil || frame.GetHeader() == nil {
		return nil
	}
	var msg pb.PivotMessage
	if err := proto.Unmarshal(frame.GetPayload(), &msg); err != nil {
		return fmt.Errorf("pivot: bad frame payload: %w", err)
	}
	id := uint32(frame.GetHeader().GetStreamId())
	m.mu.Lock()
	var s *Stream
	if ss := m.sessions[sessionID]; ss != nil {
		s = ss.streams[id]
		if s == nil {
			if res := msg.GetOpenResult(); res != nil && res.GetOk() && res.GetParentStreamId() != 0 {
				if listener := ss.reverses[uint32(res.GetParentStreamId())]; listener != nil && len(ss.streams) < maxStreamsPerSession {
					s = newStream(m, sessionID, id)
					s.peer = res.GetPeer()
					ss.streams[id] = s
					select {
					case listener.accept <- s:
					default:
						delete(ss.streams, id)
						s.closeOnce.Do(func() { close(s.done) })
						s = nil
					}
				}
			}
		}
	}
	m.mu.Unlock()
	if s == nil {
		return nil
	}
	switch body := msg.Body.(type) {
	case *pb.PivotMessage_OpenResult:
		res := body.OpenResult
		if res.GetOk() {
			s.deliverOpen(nil)
		} else {
			msg := res.GetError()
			if msg == "" {
				msg = "tunnel open failed"
			}
			s.deliverOpen(errors.New(msg))
		}
	case *pb.PivotMessage_Data:
		s.deliverEvent(Event{Data: append([]byte(nil), body.Data.GetData()...)})
	case *pb.PivotMessage_Close:
		s.deliverEvent(Event{Closed: true, Reset: body.Close.GetIsReset()})
	case *pb.PivotMessage_Credit:
		s.addCredit(int64(body.Credit.GetCreditBytes()))
	}
	return nil
}

// DrainOutbound returns queued pivot frames for one poll response.
func (m *Manager) DrainOutbound(sessionID string, maxFrames, maxBytes int) []*pb.Frame {
	if maxFrames <= 0 {
		maxFrames = 32
	}
	if maxBytes <= 0 {
		maxBytes = 256 << 10
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	ss := m.sessions[sessionID]
	if ss == nil || len(ss.outbound) == 0 {
		return nil
	}
	var frames []*pb.Frame
	bytes := 0
	n := 0
	for _, f := range ss.outbound {
		if n >= maxFrames {
			break
		}
		if bytes > 0 && bytes+len(f.Payload) > maxBytes {
			break
		}
		frames = append(frames, f)
		bytes += len(f.Payload)
		n++
	}
	if n == 0 {
		return nil
	}
	ss.outbound = ss.outbound[n:]
	ss.outboundBytes -= bytes
	if len(ss.outbound) == 0 {
		ss.outbound = nil
	}
	return frames
}

// ActiveStreams is a diagnostic count.
func (m *Manager) ActiveStreams(sessionID string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ss := m.sessions[sessionID]; ss != nil {
		return len(ss.streams)
	}
	return 0
}

// StreamInfo is a read-only diagnostic snapshot of one active L3 pivot stream.
type StreamInfo struct {
	SessionID     string `json:"sessionId"`
	StreamID      uint32 `json:"streamId"`
	QueuedInbound int    `json:"queuedInbound"`
	SendCredit    int64  `json:"sendCredit"`
}

// Snapshot returns all active streams and per-session outbound queue stats.
func (m *Manager) Snapshot() (streams []StreamInfo, outboundFrames map[string]int, outboundBytes map[string]int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	outboundFrames = make(map[string]int)
	outboundBytes = make(map[string]int)
	for sid, ss := range m.sessions {
		if ss == nil {
			continue
		}
		if len(ss.outbound) > 0 {
			outboundFrames[sid] = len(ss.outbound)
			outboundBytes[sid] = ss.outboundBytes
		}
		ids := make([]uint32, 0, len(ss.streams))
		for id := range ss.streams {
			ids = append(ids, id)
		}
		for i := 1; i < len(ids); i++ {
			for j := i; j > 0 && ids[j] < ids[j-1]; j-- {
				ids[j], ids[j-1] = ids[j-1], ids[j]
			}
		}
		for _, id := range ids {
			s := ss.streams[id]
			if s == nil {
				continue
			}
			s.creditMu.Lock()
			credit := s.sendCredit
			s.creditMu.Unlock()
			streams = append(streams, StreamInfo{
				SessionID:     sid,
				StreamID:      s.id,
				QueuedInbound: len(s.incoming),
				SendCredit:    credit,
			})
		}
	}
	return streams, outboundFrames, outboundBytes
}

// CloseSession tears down every active stream and drops queued outbound
// frames for a session after transport loss, revocation or close.
func (m *Manager) CloseSession(sessionID string) {
	m.mu.Lock()
	ss := m.sessions[sessionID]
	delete(m.sessions, sessionID)
	m.mu.Unlock()
	if ss == nil {
		return
	}
	for _, s := range ss.streams {
		s.closeOnce.Do(func() { close(s.done) })
	}
}

func (m *Manager) removeStream(sessionID string, id uint32) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ss := m.sessions[sessionID]; ss != nil {
		delete(ss.streams, id)
	}
}
