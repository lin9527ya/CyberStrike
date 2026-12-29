package ai

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/cyberstrike/cyberstrike/internal/roles"
)

const (
	StatusReady     = "READY"
	StatusParked    = "PARKED"
	StatusSuspended = "SUSPENDED"
	StatusCompleted = "COMPLETED"
	StatusFailed    = "FAILED"
)

// TicketState is the durable local mirror of one async TaskTicket.
type TicketState struct {
	TicketID     string `json:"ticket_id"`
	Status       string `json:"status"`
	CapabilityID string `json:"capability_id,omitempty"`
	SessionRef   string `json:"session_ref,omitempty"`
	ErrorCode    string `json:"error_code,omitempty"`
	ErrorDetail  string `json:"error_detail,omitempty"`
	SubmittedAt  string `json:"submitted_at,omitempty"`
}

func ticketStateFromMap(m map[string]any) TicketState {
	return TicketState{
		TicketID: strAny(m["ticket_id"]), Status: strAny(m["status"]),
		CapabilityID: strAny(m["capability_id"]), SessionRef: strAny(m["session_ref"]),
		ErrorCode: strAny(m["error_code"]), ErrorDetail: strAny(m["error_detail"]),
	}
}

// Checkpoint is the zero-token parked state of one agent.
type Checkpoint struct {
	Version               int                    `json:"version"`
	AgentID               string                 `json:"agent_id"`
	Role                  roles.Role             `json:"role"`
	Goal                  string                 `json:"goal"`
	VRF                   string                 `json:"vrf,omitempty"`
	Status                string                 `json:"status"`
	Steps                 int                    `json:"steps"`
	ModelCalls            int                    `json:"model_calls"`
	PromptTokens          int                    `json:"prompt_tokens"`
	CompletionTokens      int                    `json:"completion_tokens"`
	CostMicros            int64                  `json:"cost_micros"`
	ConsecutiveNoProgress int                    `json:"consecutive_no_progress"`
	LastResultHash        string                 `json:"last_result_hash,omitempty"`
	Scratchpad            []string               `json:"scratchpad,omitempty"`
	Constraints           []string               `json:"constraints,omitempty"`
	PendingTickets        []TicketState          `json:"pending_tickets,omitempty"`
	Tickets               map[string]TicketState `json:"tickets,omitempty"`
	ApprovalCards         []ApprovalCard         `json:"approval_cards,omitempty"`
	LastWorldVersion      uint64                 `json:"last_world_version,omitempty"`
	LastModel             string                 `json:"last_model,omitempty"`
	SuspendReason         string                 `json:"suspend_reason,omitempty"`
	CreatedAt             time.Time              `json:"created_at"`
	UpdatedAt             time.Time              `json:"updated_at"`
}

type CheckpointStore struct {
	Dir string
	Key []byte
}

func (s *CheckpointStore) sanitize(agentID string) string {
	var b strings.Builder
	for _, r := range agentID {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := b.String()
	if out == "" {
		out = "agent"
	}
	return out
}

func (s *CheckpointStore) path(agentID string) string {
	return filepath.Join(s.Dir, "checkpoint-"+s.sanitize(agentID)+".json")
}

var checkpointSealedMagic = []byte("CSCKPT01")

func sealCheckpoint(key, raw []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := append([]byte(nil), checkpointSealedMagic...)
	out = append(out, nonce...)
	return aead.Seal(out, nonce, raw, checkpointSealedMagic), nil
}

func openCheckpoint(key, sealed []byte) ([]byte, error) {
	if len(sealed) < len(checkpointSealedMagic)+chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead {
		return nil, errors.New("ai: sealed checkpoint too short")
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	body := sealed[len(checkpointSealedMagic):]
	return aead.Open(nil, body[:chacha20poly1305.NonceSizeX], body[chacha20poly1305.NonceSizeX:], checkpointSealedMagic)
}

func (s *CheckpointStore) Load(agentID string) (*Checkpoint, error) {
	raw, err := os.ReadFile(s.path(agentID))
	if errors.Is(err, os.ErrNotExist) {
		return nil, os.ErrNotExist
	}
	if err != nil {
		return nil, err
	}
	if len(s.Key) > 0 && bytes.HasPrefix(raw, checkpointSealedMagic) {
		plain, derr := openCheckpoint(s.Key, raw)
		if derr != nil {
			return nil, fmt.Errorf("ai: decrypt checkpoint: %w", derr)
		}
		raw = plain
	}
	var cp Checkpoint
	if err := json.Unmarshal(raw, &cp); err != nil {
		return nil, fmt.Errorf("ai: corrupt checkpoint: %w", err)
	}
	if cp.Tickets == nil {
		cp.Tickets = map[string]TicketState{}
	}
	return &cp, nil
}

func (s *CheckpointStore) Save(cp *Checkpoint) error {
	if cp == nil {
		return errors.New("ai: nil checkpoint")
	}
	cp.Version = 1
	cp.UpdatedAt = time.Now().UTC()
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return err
	}
	if len(s.Key) > 0 {
		raw, err = sealCheckpoint(s.Key, raw)
		if err != nil {
			return err
		}
	}
	tmp := s.path(cp.AgentID) + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path(cp.AgentID))
}

// TrajectoryEntry is one append-only reasoning/audit record.
type TrajectoryEntry struct {
	Seq             int64          `json:"seq"`
	Time            string         `json:"time"`
	Event           string         `json:"event"`
	AgentID         string         `json:"agent_id"`
	Role            string         `json:"role"`
	Step            int            `json:"step,omitempty"`
	InputHash       string         `json:"input_hash,omitempty"`
	Model           string         `json:"model,omitempty"`
	Hypothesis      string         `json:"hypothesis,omitempty"`
	Tool            string         `json:"tool,omitempty"`
	Arguments       map[string]any `json:"arguments,omitempty"`
	TicketID        string         `json:"ticket_id,omitempty"`
	Status          string         `json:"status,omitempty"`
	Wakeup          string         `json:"wakeup,omitempty"`
	ApprovalCard    *ApprovalCard  `json:"approval_card,omitempty"`
	PolicyVerdict   string         `json:"policy_verdict,omitempty"`
	MatchedRule     string         `json:"matched_rule,omitempty"`
	Alternatives    []string       `json:"alternatives,omitempty"`
	WorldVersion    uint64         `json:"world_version,omitempty"`
	PromptTokens    int            `json:"prompt_tokens,omitempty"`
	CompletionToken int            `json:"completion_tokens,omitempty"`
	CostMicros      int64          `json:"cost_micros,omitempty"`
	Error           string         `json:"error,omitempty"`
	Digest          string         `json:"digest,omitempty"`
	Detail          map[string]any `json:"detail,omitempty"`
}

type TrajectoryLedger struct {
	mu      sync.Mutex
	path    string
	nextSeq int64
	key     []byte
}

func OpenTrajectory(dataDir, agentID string) (*TrajectoryLedger, error) {
	ledger, err := OpenTrajectoryWithKey(dataDir, agentID, nil)
	return ledger, err
}

// OpenTrajectoryWithKey opens the append-only trajectory ledger. When key is
// non-nil (32 bytes) each JSON line is sealed at rest with XChaCha20-Poly1305
// (prefix "CSTRAJ1:") so trajectories cannot leak target text even if the
// agentd data directory is copied.
func OpenTrajectoryWithKey(dataDir, agentID string, key []byte) (*TrajectoryLedger, error) {
	if key != nil && len(key) != chacha20poly1305.KeySize {
		return nil, errors.New("ai: trajectory key must be 32 bytes")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	safe := (&CheckpointStore{Dir: dataDir}).sanitize(agentID)
	path := filepath.Join(dataDir, "trajectory-"+safe+".jsonl")
	next := int64(1)
	if f, err := os.Open(path); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
		for sc.Scan() {
			line := sc.Bytes()
			if len(key) > 0 && bytes.HasPrefix(line, trajSealedMagic) {
				if plain, derr := openTrajectoryLine(key, line); derr == nil {
					line = plain
				}
			}
			var e TrajectoryEntry
			if json.Unmarshal(line, &e) == nil && e.Seq >= next {
				next = e.Seq + 1
			}
		}
		_ = f.Close()
	}
	return &TrajectoryLedger{path: path, nextSeq: next, key: append([]byte(nil), key...)}, nil
}

var trajSealedMagic = []byte("CSTRAJ1:")

func sealTrajectoryLine(key, raw []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := append([]byte(nil), trajSealedMagic...)
	out = append(out, nonce...)
	return aead.Seal(out, nonce, raw, trajSealedMagic), nil
}

func openTrajectoryLine(key, line []byte) ([]byte, error) {
	body := line[len(trajSealedMagic):]
	if len(body) < chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead {
		return nil, errors.New("ai: sealed trajectory line too short")
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, body[:chacha20poly1305.NonceSizeX], body[chacha20poly1305.NonceSizeX:], trajSealedMagic)
}

func (l *TrajectoryLedger) Append(e TrajectoryEntry) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e.Time == "" {
		e.Time = time.Now().UTC().Format(time.RFC3339Nano)
	}
	e.Seq = l.nextSeq
	l.nextSeq++
	raw, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if len(l.key) > 0 {
		raw, err = sealTrajectoryLine(l.key, raw)
		if err != nil {
			return err
		}
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(append(raw, '\n')); err != nil {
		return err
	}
	return nil
}

func (l *TrajectoryLedger) Path() string { return l.path }

func (l *TrajectoryLedger) Entries() ([]TrajectoryEntry, error) {
	f, err := os.Open(l.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	var out []TrajectoryEntry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(strings.TrimSpace(string(line))) == 0 {
			continue
		}
		if len(l.key) > 0 && bytes.HasPrefix(line, trajSealedMagic) {
			plain, derr := openTrajectoryLine(l.key, line)
			if derr != nil {
				return nil, fmt.Errorf("ai: decrypt trajectory line: %w", derr)
			}
			line = plain
		}
		var e TrajectoryEntry
		if err := json.Unmarshal(line, &e); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, sc.Err()
}
