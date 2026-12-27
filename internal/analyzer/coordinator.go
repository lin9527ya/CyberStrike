package analyzer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/sandbox"
)

const (
	DefaultPollInterval  = 500 * time.Millisecond
	DefaultWorkerTimeout = 15 * time.Second
	workerCPUSeconds     = 15
	workerFileSizeBytes  = 16 << 20
	workerOpenFiles      = 64
	workerMaxOutput      = 4 << 20
)

// Record tracks one idempotent (artifact_id, parser_version) parse outcome.
type Record struct {
	Status        string `json:"status"` // applied or failed
	ArtifactID    string `json:"artifact_id"`
	ParserVersion string `json:"parser_version"`
	Detector      string `json:"detector,omitempty"`
	Facts         int    `json:"facts,omitempty"`
	Entities      int    `json:"entities,omitempty"`
	Edges         int    `json:"edges,omitempty"`
	Duplicate     bool   `json:"duplicate,omitempty"`
	Error         string `json:"error,omitempty"`
	Sandbox       string `json:"sandbox,omitempty"`
	UpdatedAt     string `json:"updated_at"`
}

type coordinatorState struct {
	LastSeq uint64            `json:"last_seq"`
	Records map[string]Record `json:"records"`
}

// Coordinator polls Teamserver outbox events, runs each artifact through an
// isolated analyzer worker and applies the validated Graph Diff.
type Coordinator struct {
	Client        pb.ControlServiceClient
	DataDir       string
	WorkerPath    string
	ParserVersion string
	PollInterval  time.Duration
	WorkerTimeout time.Duration
	Logger        *slog.Logger
	Now           func() time.Time
}

func (c *Coordinator) applyDefaults() error {
	if c.Client == nil {
		return errors.New("analyzer: control client required")
	}
	if strings.TrimSpace(c.DataDir) == "" {
		return errors.New("analyzer: data-dir required")
	}
	if strings.TrimSpace(c.ParserVersion) == "" {
		c.ParserVersion = "m5.0"
	}
	if strings.TrimSpace(c.WorkerPath) == "" {
		c.WorkerPath = "analyzer-worker"
	}
	if p, err := filepath.Abs(c.WorkerPath); err == nil {
		c.WorkerPath = p
	}
	if _, err := os.Stat(c.WorkerPath); err != nil {
		return fmt.Errorf("analyzer: worker binary %q: %w", c.WorkerPath, err)
	}
	if c.PollInterval <= 0 {
		c.PollInterval = DefaultPollInterval
	}
	if c.WorkerTimeout <= 0 {
		c.WorkerTimeout = DefaultWorkerTimeout
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	if c.Now == nil {
		c.Now = func() time.Time { return time.Now().UTC() }
	}
	if err := os.MkdirAll(c.DataDir, 0o700); err != nil {
		return err
	}
	return nil
}

func (c *Coordinator) statePath() string { return filepath.Join(c.DataDir, "state.json") }

func (c *Coordinator) loadState() (*coordinatorState, error) {
	st := &coordinatorState{Records: map[string]Record{}}
	raw, err := os.ReadFile(c.statePath())
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, st); err != nil {
		return nil, fmt.Errorf("analyzer: corrupt state file: %w", err)
	}
	if st.Records == nil {
		st.Records = map[string]Record{}
	}
	return st, nil
}

func (c *Coordinator) saveState(st *coordinatorState) error {
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := c.statePath() + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, c.statePath())
}

// Run drains events repeatedly. With once=true it returns after no more
// events are pending; otherwise it polls until ctx is cancelled.
func (c *Coordinator) Run(ctx context.Context, once bool) error {
	if err := c.applyDefaults(); err != nil {
		return err
	}
	for {
		processed, err := c.ProcessPending(ctx)
		if err != nil {
			if once {
				return err
			}
			c.Logger.Warn("analyzer poll failed", "err", err)
		} else if once && processed == 0 {
			return nil
		}
		if once {
			continue
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(c.PollInterval):
		}
	}
}

// ProcessPending fetches all currently available events and processes unseen
// artifact.created events. It returns the number of newly processed artifacts.
func (c *Coordinator) ProcessPending(ctx context.Context) (int, error) {
	if err := c.applyDefaults(); err != nil {
		return 0, err
	}
	st, err := c.loadState()
	if err != nil {
		return 0, err
	}
	processed := 0
	for {
		resp, err := c.Client.ListEvents(ctx, &pb.ListEventsRequest{SinceSeq: st.LastSeq, Limit: 200})
		if err != nil {
			return processed, fmt.Errorf("analyzer: list events: %w", err)
		}
		if len(resp.GetEvents()) == 0 {
			return processed, nil
		}
		for _, ev := range resp.GetEvents() {
			if ev.GetSeq() <= st.LastSeq {
				continue
			}
			if ev.GetTopic() == "artifact.created" {
				artifactID := artifactIDFromEvent(ev)
				if artifactID == "" {
					c.Logger.Warn("analyzer: artifact.created missing artifact_id", "event_id", ev.GetEventId(), "seq", ev.GetSeq())
				} else {
					key := artifactID + ":" + c.ParserVersion
					if _, done := st.Records[key]; !done {
						rec := c.processArtifact(ctx, artifactID)
						st.Records[key] = rec
						processed++
						if rec.Status == "failed" {
							c.Logger.Warn("analyzer: artifact parse failed", "artifact_id", artifactID, "error", rec.Error)
						} else {
							c.Logger.Info("analyzer: graph diff applied", "artifact_id", artifactID,
								"facts", rec.Facts, "entities", rec.Entities, "edges", rec.Edges, "duplicate", rec.Duplicate)
						}
					}
				}
			}
			st.LastSeq = ev.GetSeq()
			if err := c.saveState(st); err != nil {
				return processed, fmt.Errorf("analyzer: save state: %w", err)
			}
		}
	}
}

func artifactIDFromEvent(ev *pb.Event) string {
	var payload struct {
		ArtifactID string `json:"artifact_id"`
	}
	if len(ev.GetPayloadJson()) > 0 {
		if err := json.Unmarshal(ev.GetPayloadJson(), &payload); err != nil {
			return ""
		}
	}
	aid := strings.ToLower(strings.TrimSpace(payload.ArtifactID))
	if aid == "" {
		aid = strings.ToLower(strings.TrimSpace(ev.GetAggregateId()))
	}
	if !validArtifactID(aid) {
		return ""
	}
	return aid
}

func validArtifactID(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func (c *Coordinator) processArtifact(ctx context.Context, artifactID string) Record {
	rec := Record{ArtifactID: artifactID, ParserVersion: c.ParserVersion, Status: "failed"}
	fail := func(err error, sandboxDiag string) Record {
		rec.Error = err.Error()
		rec.Sandbox = sandboxDiag
		rec.UpdatedAt = c.Now().Format(time.RFC3339Nano)
		return rec
	}
	callCtx, cancel := context.WithTimeout(ctx, c.WorkerTimeout)
	defer cancel()
	artifact, err := c.Client.GetArtifact(callCtx, &pb.GetArtifactRequest{ArtifactId: artifactID})
	if err != nil {
		return fail(fmt.Errorf("analyzer: get artifact: %w", err), "")
	}
	data := artifact.GetData()
	if len(data) > MaxArtifactBytes {
		return fail(fmt.Errorf("analyzer: artifact size %d exceeds %d byte limit", len(data), MaxArtifactBytes), "")
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != artifactID {
		return fail(errors.New("analyzer: artifact content hash mismatch"), "")
	}
	tmpBase := filepath.Join(c.DataDir, "tmp")
	if err := os.MkdirAll(tmpBase, 0o700); err != nil {
		return fail(err, "")
	}
	workDir, err := os.MkdirTemp(tmpBase, "parse-*")
	if err != nil {
		return fail(err, "")
	}
	defer os.RemoveAll(workDir)
	blobPath := filepath.Join(workDir, "artifact.bin")
	if err := os.WriteFile(blobPath, data, 0o400); err != nil {
		return fail(err, "")
	}
	res := sandbox.Run(callCtx, sandbox.Options{
		Path: c.WorkerPath,
		Args: []string{
			"--blob", blobPath,
			"--artifact-id", artifactID,
			"--parser-version", c.ParserVersion,
		},
		Dir:            workDir,
		Timeout:        c.WorkerTimeout,
		MaxOutputBytes: workerMaxOutput,
		NetworkIsolate: true,
		CPUSeconds:     workerCPUSeconds,
		FileSizeBytes:  workerFileSizeBytes,
		OpenFiles:      workerOpenFiles,
		CoreLimitZero:  true,
	})
	if !res.Passed() {
		return fail(errors.New("analyzer-worker: "+res.Diagnostic()), res.Diagnostic())
	}
	var diff pb.GraphDiff
	if err := (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(res.Stdout, &diff); err != nil {
		return fail(fmt.Errorf("analyzer: worker output failed strict schema validation: %w", err), "")
	}
	if err := validateDiff(&diff, artifactID, c.ParserVersion); err != nil {
		return fail(err, "")
	}
	applied, err := c.Client.ApplyGraphDiff(callCtx, &pb.ApplyGraphDiffRequest{Diff: &diff})
	if err != nil {
		return fail(fmt.Errorf("analyzer: apply graph diff: %w", err), "")
	}
	rec.Status = "applied"
	rec.Detector = diff.GetDetector()
	rec.Facts = len(diff.GetFacts())
	rec.Entities = int(applied.GetEntitiesUpserted())
	rec.Edges = int(applied.GetEdgesUpserted())
	rec.Duplicate = applied.GetDuplicate()
	rec.UpdatedAt = c.Now().Format(time.RFC3339Nano)
	return rec
}

func validateDiff(diff *pb.GraphDiff, artifactID, parserVersion string) error {
	if diff == nil {
		return errors.New("analyzer: worker returned nil diff")
	}
	if strings.ToLower(diff.GetArtifactId()) != artifactID || strings.ToLower(diff.GetSha256()) != artifactID {
		return errors.New("analyzer: graph diff artifact/sha256 mismatch")
	}
	if diff.GetParserVersion() != parserVersion {
		return fmt.Errorf("analyzer: graph diff parser_version %q mismatch", diff.GetParserVersion())
	}
	if len(diff.GetFacts()) > MaxFacts || len(diff.GetEdges()) > MaxFacts {
		return errors.New("analyzer: graph diff exceeds fact/edge limit")
	}
	if strings.TrimSpace(diff.GetDetector()) == "" {
		return errors.New("analyzer: graph diff missing detector")
	}
	for _, f := range diff.GetFacts() {
		if f == nil || f.GetEntityType() == pb.EntityType_ENTITY_TYPE_UNSPECIFIED || strings.TrimSpace(f.GetAnchorType()) == "" ||
			strings.TrimSpace(f.GetAnchorValue()) == "" || strings.TrimSpace(f.GetClaimKey()) == "" || len(f.GetClaimValueJson()) > 64<<10 ||
			!json.Valid([]byte(f.GetClaimValueJson())) {
			return errors.New("analyzer: graph diff contains invalid fact")
		}
	}
	for _, e := range diff.GetEdges() {
		if e == nil || e.GetEdgeType() == pb.EdgeType_EDGE_TYPE_UNSPECIFIED ||
			strings.TrimSpace(e.GetSrcAnchorValue()) == "" || strings.TrimSpace(e.GetDstAnchorValue()) == "" {
			return errors.New("analyzer: graph diff contains invalid edge")
		}
	}
	return nil
}
