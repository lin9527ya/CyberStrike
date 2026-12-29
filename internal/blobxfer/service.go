// Package blobxfer implements M8-3 in-band chunked blob transfers on the
// implant-facing poll channel (FRAME_TYPE_BLOB chunks + BLOB_INIT /
// BLOB_FINALIZE control messages).
//
// Chunk bytes are written with pwrite to a staging file; a SACK bitmap lives
// in memory and is checkpointed to the blob_transfers table only every few
// megabytes (or on state changes), so a 64 MiB upload does not create one
// SQLite write per chunk. Finalize verifies size and SHA-256, hands the
// payload to the task engine as the owning task's result, and the blob store
// seals it into its content-addressed directory. Transfers resume after
// reconnects and teamserver restarts through the checkpointed bitmap.
package blobxfer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/blob"
	"github.com/cyberstrike/cyberstrike/internal/oob"
	"github.com/cyberstrike/cyberstrike/internal/store"
	"github.com/cyberstrike/cyberstrike/internal/transfer"
)

const (
	KindTaskResult = "task_result"

	StateInit         = "INIT"
	StateTransferring = "TRANSFERRING"
	StateCommitted    = "COMMITTED"
	StateAborted      = "ABORTED"

	DefaultChunkSize      = 64 << 10
	MinChunkSize          = 4 << 10
	MaxChunkSize          = 256 << 10
	MaxChunksPerTransfer  = 8192
	MaxTransferBytes      = 64 << 20
	MaxActivePerSession   = 4
	DefaultCheckpointSize = 4 << 20
	checkpointInterval    = 2 * time.Second
)

// ResultSink is the slice of task.Engine the transfer service needs to check
// whether a task can still accept a result and to commit a verified payload.
type ResultSink interface {
	TaskAcceptsResult(ctx context.Context, taskID, sessionID string) (bool, error)
	HandleResults(ctx context.Context, sessionID string, results []*pb.TaskResult) error
}

// oobGrant is the in-memory OOB upload handoff for one active transfer.
type oobGrant struct {
	TransferID string
	Endpoint   string
	Token      string
	ChunkSize  uint32
	ChunkCount uint32
}

type transferRecord struct {
	ID             string
	SessionID      string
	TaskID         string
	Kind           string
	State          string
	TotalBytes     int64
	ChunkSize      uint32
	TotalChunks    int
	ReceivedBytes  uint64
	ExpectedSHA256 string
	ArtifactID     string
	PayloadType    string
	Detail         string
	ErrorCode      pb.SemanticErrorCode
	Dedup          bool
	Sack           *transfer.SACK
	StagingPath    string
	OOB            *oobGrant

	checkpointedBytes uint64
	checkpointAt      time.Time
	ackPending        bool
}

// Service owns in-flight transfers for all sessions.
type Service struct {
	store      *store.Store
	blobs      *blob.Store
	sink       ResultSink
	stagingDir string
	logger     *slog.Logger
	now        func() time.Time

	maxTransferBytes    int64
	checkpointBytes     uint64
	maxActivePerSession int

	oobHub       *oob.Hub
	oobThreshold int64
	oobTTL       time.Duration

	mu     sync.Mutex
	active map[string]*transferRecord
}

func New(st *store.Store, blobs *blob.Store, sink ResultSink, stagingDir string, logger *slog.Logger) (*Service, error) {
	if st == nil {
		return nil, errors.New("blobxfer: nil store")
	}
	if blobs == nil {
		return nil, errors.New("blobxfer: nil blob store")
	}
	if strings.TrimSpace(stagingDir) == "" {
		return nil, errors.New("blobxfer: empty staging dir")
	}
	if logger == nil {
		logger = slog.Default()
	}
	if err := os.MkdirAll(stagingDir, 0o700); err != nil {
		return nil, fmt.Errorf("blobxfer: create staging dir: %w", err)
	}
	// Clean staging files that have no resumable transfer row (orphaned from a
	// prior crash/shred or completed/failed transfers). Active rows are kept so
	// restart resume continues to work from their checkpointed bitmap.
	svc := &Service{
		store: st, blobs: blobs, sink: sink, stagingDir: stagingDir, logger: logger,
		now:                 func() time.Time { return time.Now().UTC() },
		maxTransferBytes:    MaxTransferBytes,
		checkpointBytes:     DefaultCheckpointSize,
		maxActivePerSession: MaxActivePerSession,
		active:              make(map[string]*transferRecord),
	}
	svc.cleanupOrphanStaging(context.Background())
	return svc, nil
}

// cleanupOrphanStaging removes *.part files in stagingDir that do not belong
// to an INIT/TRANSFERRING row in blob_transfers. Files are zero-overwritten
// before deletion so partial target payloads do not linger on disk.
func (s *Service) cleanupOrphanStaging(ctx context.Context) {
	entries, err := os.ReadDir(s.stagingDir)
	if err != nil {
		return
	}
	live := map[string]bool{}
	if rows, qerr := s.store.DB().QueryContext(ctx, `
SELECT transfer_id FROM blob_transfers WHERE state IN ('INIT', 'TRANSFERRING')`); qerr == nil {
		for rows.Next() {
			var id string
			if rows.Scan(&id) == nil {
				live[id+".part"] = true
			}
		}
		rows.Close()
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".part") || live[e.Name()] {
			continue
		}
		path := filepath.Join(s.stagingDir, e.Name())
		_ = shredFile(path)
	}
}

func shredFile(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return os.Remove(path)
	}
	if fi, serr := f.Stat(); serr == nil && fi.Size() > 0 {
		buf := make([]byte, 64<<10)
		var off int64
		for off < fi.Size() {
			n := int64(len(buf))
			if fi.Size()-off < n {
				n = fi.Size() - off
			}
			if _, werr := f.WriteAt(buf[:n], off); werr != nil {
				break
			}
			off += n
		}
	}
	_ = f.Close()
	return os.Remove(path)
}

// StagingDir returns the directory holding in-flight .part files.
func (s *Service) StagingDir() string { return s.stagingDir }

// ConfigureOOB enables automatic OOB handoff for blob results using hub.
// Transfers larger than threshold bytes (or any transfer on a listener with
// oob_handoff=1) receive an OOB offer in BlobInitAck; threshold <= 0 disables
// the size trigger while still honoring per-listener preference. Passing a
// nil hub disables OOB entirely.
func (s *Service) ConfigureOOB(hub *oob.Hub, threshold int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.oobHub = hub
	s.oobThreshold = threshold
	if s.oobTTL <= 0 {
		s.oobTTL = 30 * time.Minute
	}
}

func (s *Service) prepareOOB(ctx context.Context, sessionID string, totalBytes int64) *oobGrant {
	if s.oobHub == nil || totalBytes <= 0 {
		return nil
	}
	var listenerURL string
	var prefer int
	if err := s.store.DB().QueryRowContext(ctx, `
SELECT l.url, l.oob_handoff FROM sessions s JOIN listeners l ON l.listener_id = s.listener_id
WHERE s.session_id = ?`, sessionID).Scan(&listenerURL, &prefer); err != nil {
		return nil
	}
	if prefer == 0 && (s.oobThreshold <= 0 || totalBytes <= s.oobThreshold) {
		return nil
	}
	chunkSize := oob.ChunkSize
	chunkCount := int((totalBytes + int64(chunkSize) - 1) / int64(chunkSize))
	if chunkCount <= 0 || chunkCount > 4096 {
		return nil
	}
	base := strings.TrimRight(strings.TrimSpace(listenerURL), "/")
	if base == "" {
		return nil
	}
	ttl := s.oobTTL
	if ttl <= 0 {
		ttl = 30 * time.Minute
	}
	offer, err := s.oobHub.Offer(base, chunkCount, ttl)
	if err != nil {
		s.logger.Warn("blobxfer: create oob offer failed", "session_id", sessionID, "err", err)
		return nil
	}
	return &oobGrant{
		TransferID: offer.TransferID, Endpoint: offer.Endpoint, Token: offer.Token,
		ChunkSize: uint32(chunkSize), ChunkCount: uint32(offer.ChunkCount),
	}
}

func validTransferID(id string) bool {
	if len(id) < 8 || len(id) > 64 {
		return false
	}
	for _, c := range id {
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

func validSHA256Hex(v string) bool {
	if len(v) != 64 {
		return false
	}
	_, err := hex.DecodeString(v)
	return err == nil
}

func (s *Service) blobExistsLocked(ctx context.Context, artifactID string) bool {
	var one int
	err := s.store.DB().QueryRowContext(ctx, `SELECT 1 FROM blobs WHERE artifact_id = ?`, artifactID).Scan(&one)
	return err == nil
}

// InitTransfer opens a new uplink transfer or resumes an existing one. It is
// idempotent per transfer_id: re-sending BlobInit returns the current state
// and SACK bitmap so the sender retransmits only missing chunks.
func (s *Service) InitTransfer(ctx context.Context, sessionID string, in *pb.BlobInit) *pb.BlobInitAck {
	ack := &pb.BlobInitAck{}
	if in != nil {
		ack.TransferId = in.GetTransferId()
	}
	if in == nil || !validTransferID(in.GetTransferId()) {
		ack.Error = "invalid transfer id"
		return ack
	}
	kind := in.GetKind()
	if kind == "" {
		kind = KindTaskResult
	}
	if kind != KindTaskResult {
		ack.Error = "unsupported transfer kind"
		return ack
	}
	if strings.TrimSpace(in.GetTaskId()) == "" {
		ack.Error = "task_id required"
		return ack
	}
	total := in.GetTotalBytes()
	chunk := in.GetChunkSize()
	if chunk == 0 {
		chunk = DefaultChunkSize
	}
	if chunk < MinChunkSize || chunk > MaxChunkSize {
		ack.Error = "invalid chunk_size"
		return ack
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if t := s.active[in.GetTransferId()]; t != nil {
		if t.SessionID != sessionID {
			ack.Error = "transfer belongs to another session"
			return ack
		}
		if !initParamsMatch(t, in, kind, chunk, total) {
			ack.Error = "transfer parameters mismatch"
			return ack
		}
		if t.OOB != nil && (s.oobHub == nil || !s.oobHub.HasTransfer(t.OOB.TransferID)) {
			t.OOB = nil
		}
		return fillInitAck(t, ack)
	}

	existing, err := s.loadRowLocked(ctx, in.GetTransferId())
	if err != nil {
		s.logger.Warn("blobxfer: load transfer failed", "transfer_id", in.GetTransferId(), "err", err)
		ack.Error = "transfer lookup failed"
		return ack
	}
	if existing != nil {
		if existing.SessionID != sessionID {
			ack.Error = "transfer belongs to another session"
			return ack
		}
		if !initParamsMatch(existing, in, kind, chunk, total) {
			ack.Error = "transfer parameters mismatch"
			return ack
		}
		if existing.State == StateCommitted || existing.State == StateAborted {
			return fillInitAck(existing, ack)
		}
		s.active[existing.ID] = existing
		return fillInitAck(existing, ack)
	}

	if total <= 0 || total > s.maxTransferBytes {
		ack.Error = fmt.Sprintf("invalid total_bytes %d", total)
		return ack
	}
	totalChunks := int((total + int64(chunk) - 1) / int64(chunk))
	if totalChunks > MaxChunksPerTransfer {
		ack.Error = "too many chunks"
		return ack
	}
	expected := strings.ToLower(strings.TrimSpace(in.GetSha256()))
	if expected != "" && !validSHA256Hex(expected) {
		ack.Error = "invalid sha256"
		return ack
	}
	activeForSession := 0
	for _, t := range s.active {
		if t.SessionID == sessionID {
			activeForSession++
		}
	}
	if activeForSession >= s.maxActivePerSession {
		ack.Error = "too many active transfers"
		return ack
	}
	if s.sink != nil {
		ok, err := s.sink.TaskAcceptsResult(ctx, in.GetTaskId(), sessionID)
		if err != nil {
			ack.Error = "task lookup failed"
			return ack
		}
		if !ok {
			ack.Error = "task_not_active"
			return ack
		}
	}
	sack, err := transfer.NewSACK(totalChunks, int64(chunk))
	if err != nil {
		ack.Error = "invalid transfer dimensions"
		return ack
	}
	now := s.now()
	t := &transferRecord{
		ID: in.GetTransferId(), SessionID: sessionID, TaskID: in.GetTaskId(), Kind: kind,
		State: StateInit, TotalBytes: total, ChunkSize: chunk, TotalChunks: totalChunks,
		ExpectedSHA256: expected, PayloadType: in.GetPayloadType(), Detail: in.GetDetail(),
		ErrorCode: in.GetErrorCode(), Sack: sack,
		StagingPath:  filepath.Join(s.stagingDir, in.GetTransferId()+".part"),
		checkpointAt: now,
	}
	if expected != "" && s.blobExistsLocked(ctx, expected) {
		t.Dedup = true
		t.ArtifactID = expected
	}
	if err := s.insertRowLocked(ctx, t, now); err != nil {
		s.logger.Warn("blobxfer: insert transfer failed", "transfer_id", t.ID, "err", err)
		ack.Error = "transfer init failed"
		return ack
	}
	t.OOB = s.prepareOOB(ctx, sessionID, total)
	s.active[t.ID] = t
	return fillInitAck(t, ack)
}

func initParamsMatch(t *transferRecord, in *pb.BlobInit, kind string, chunk uint32, total int64) bool {
	if t.Kind != kind || t.TaskID != in.GetTaskId() {
		return false
	}
	if t.TotalBytes != total || t.ChunkSize != chunk {
		return false
	}
	expected := strings.ToLower(strings.TrimSpace(in.GetSha256()))
	if t.ExpectedSHA256 != "" && expected != "" && t.ExpectedSHA256 != expected {
		return false
	}
	return true
}

func fillInitAck(t *transferRecord, ack *pb.BlobInitAck) *pb.BlobInitAck {
	ack.TransferId = t.ID
	ack.ChunkSize = t.ChunkSize
	ack.TotalChunks = uint32(t.TotalChunks)
	ack.DedupHit = t.Dedup
	ack.ArtifactId = t.ArtifactID
	ack.ReceivedBytes = uint32(t.ReceivedBytes)
	if t.Sack != nil {
		ack.SackBitmap = t.Sack.Bytes()
	}
	ack.State = t.State
	if t.OOB != nil {
		ack.OobEndpoint = t.OOB.Endpoint
		ack.OobToken = t.OOB.Token
		ack.OobChunkSize = t.OOB.ChunkSize
		ack.OobChunkCount = t.OOB.ChunkCount
		ack.OobTransferId = t.OOB.TransferID
	}
	return ack
}

func fillBlobAck(t *transferRecord, ack *pb.BlobAck) {
	ack.TransferId = t.ID
	ack.ChunkSize = t.ChunkSize
	ack.TotalChunks = uint32(t.TotalChunks)
	ack.ReceivedBytes = uint32(t.ReceivedBytes)
	ack.Complete = t.State == StateCommitted
	ack.ArtifactId = t.ArtifactID
	if t.Sack != nil {
		ack.SackBitmap = t.Sack.Bytes()
		ack.NextOffset = uint64(t.Sack.PrefixChunks()) * uint64(t.ChunkSize)
	}
}

// HandleChunk validates and writes one blob chunk at offset chunk_index *
// chunk_size. Duplicate chunks are acknowledged again and otherwise ignored.
func (s *Service) HandleChunk(ctx context.Context, sessionID string, chunk *pb.BlobChunk) error {
	if chunk == nil || !validTransferID(chunk.GetTransferId()) {
		return errors.New("blobxfer: invalid transfer id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.active[chunk.GetTransferId()]
	if t == nil {
		return fmt.Errorf("blobxfer: unknown transfer %s", chunk.GetTransferId())
	}
	if t.SessionID != sessionID {
		return errors.New("blobxfer: transfer belongs to another session")
	}
	if t.State != StateInit && t.State != StateTransferring {
		return fmt.Errorf("blobxfer: transfer state %s does not accept chunks", t.State)
	}
	if t.Dedup {
		return errors.New("blobxfer: dedup transfer expects finalize")
	}
	idx := int(chunk.GetChunkIndex())
	if idx < 0 || idx >= t.TotalChunks {
		return fmt.Errorf("blobxfer: chunk index %d out of range [0,%d)", idx, t.TotalChunks)
	}
	offset := int64(idx) * int64(t.ChunkSize)
	if chunk.GetOffset() != uint64(offset) {
		return fmt.Errorf("blobxfer: chunk %d offset %d != %d", idx, chunk.GetOffset(), offset)
	}
	expectedLen := int64(t.ChunkSize)
	if idx == t.TotalChunks-1 {
		expectedLen = t.TotalBytes - offset
	}
	if int64(len(chunk.GetData())) != expectedLen {
		return fmt.Errorf("blobxfer: chunk %d length %d != %d", idx, len(chunk.GetData()), expectedLen)
	}
	if chunk.GetLast() != (idx == t.TotalChunks-1) {
		return fmt.Errorf("blobxfer: chunk %d last flag mismatch", idx)
	}
	if want := chunk.GetCrc32(); want != 0 && crc32.ChecksumIEEE(chunk.GetData()) != want {
		return fmt.Errorf("blobxfer: chunk %d crc32 mismatch", idx)
	}
	if t.Sack.Has(idx) {
		t.ackPending = true
		return nil
	}
	if err := writeStagingChunk(t.StagingPath, offset, chunk.GetData()); err != nil {
		return fmt.Errorf("blobxfer: write chunk %d: %w", idx, err)
	}
	if t.Sack.Set(idx) {
		t.ReceivedBytes += uint64(len(chunk.GetData()))
	}
	transitioned := false
	if t.State == StateInit {
		t.State = StateTransferring
		transitioned = true
	}
	t.ackPending = true
	if transitioned || t.ReceivedBytes-t.checkpointedBytes >= s.checkpointBytes || s.now().Sub(t.checkpointAt) >= checkpointInterval {
		s.checkpointLocked(ctx, t)
	}
	return nil
}

func writeStagingChunk(path string, offset int64, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteAt(data, offset)
	return err
}

func (s *Service) checkpointLocked(ctx context.Context, t *transferRecord) {
	nowMS := s.now().UnixMilli()
	bitmap := t.Sack.Bytes()
	err := s.store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
UPDATE blob_transfers SET state = ?, received_bytes = ?, ack_bitmap = ?, updated_at = ? WHERE transfer_id = ?`,
			t.State, int64(t.ReceivedBytes), bitmap, nowMS, t.ID)
		return err
	})
	if err != nil {
		s.logger.Warn("blobxfer: checkpoint failed", "transfer_id", t.ID, "err", err)
		return
	}
	t.checkpointedBytes = t.ReceivedBytes
	t.checkpointAt = s.now()
}

// DrainAcks returns BlobAck control messages for transfers of sessionID that
// received chunks or duplicate chunks since the last call.
func (s *Service) DrainAcks(sessionID string) []*pb.ControlMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	var ids []string
	for id, t := range s.active {
		if t.SessionID == sessionID && t.ackPending && (t.State == StateInit || t.State == StateTransferring) {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	out := make([]*pb.ControlMessage, 0, len(ids))
	for _, id := range ids {
		t := s.active[id]
		t.ackPending = false
		ack := &pb.BlobAck{}
		fillBlobAck(t, ack)
		out = append(out, &pb.ControlMessage{Body: &pb.ControlMessage_BlobAck{BlobAck: ack}})
	}
	return out
}

// Finalize verifies a completed transfer and commits its payload as the
// owning task's result via the ResultSink. It is idempotent once committed.
func (s *Service) Finalize(ctx context.Context, sessionID string, fin *pb.BlobFinalize) *pb.BlobFinalizeAck {
	ack := &pb.BlobFinalizeAck{}
	if fin != nil {
		ack.TransferId = fin.GetTransferId()
	}
	if fin == nil || !validTransferID(fin.GetTransferId()) {
		ack.Error = "invalid transfer id"
		return ack
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	t := s.active[fin.GetTransferId()]
	if t == nil {
		row, err := s.loadRowLocked(ctx, fin.GetTransferId())
		if err != nil {
			ack.Error = "transfer lookup failed"
			return ack
		}
		if row == nil {
			ack.Error = "unknown transfer"
			return ack
		}
		if row.SessionID != sessionID {
			ack.Error = "transfer belongs to another session"
			return ack
		}
		if row.State == StateCommitted {
			ack.Committed, ack.ArtifactId, ack.State = true, row.ArtifactID, row.State
			return ack
		}
		if row.State == StateAborted {
			ack.Error, ack.State = "transfer aborted", row.State
			return ack
		}
		t = row
		s.active[t.ID] = t
	}
	if t.SessionID != sessionID {
		ack.Error = "transfer belongs to another session"
		return ack
	}
	if t.State == StateCommitted {
		ack.Committed, ack.ArtifactId, ack.State = true, t.ArtifactID, t.State
		return ack
	}
	if t.State == StateAborted {
		ack.Error, ack.State = "transfer aborted", t.State
		return ack
	}

	expected := t.ExpectedSHA256
	if finSha := strings.ToLower(strings.TrimSpace(fin.GetSha256())); finSha != "" {
		if !validSHA256Hex(finSha) {
			ack.Error = "invalid sha256"
			return ack
		}
		if expected != "" && expected != finSha {
			s.abortLocked(ctx, t)
			ack.Error, ack.State = "sha256 mismatch", StateAborted
			return ack
		}
		expected = finSha
	}
	if s.sink == nil {
		ack.Error = "no result sink configured"
		return ack
	}
	ok, err := s.sink.TaskAcceptsResult(ctx, t.TaskID, t.SessionID)
	if err != nil {
		ack.Error = "task lookup failed"
		return ack
	}
	if !ok {
		s.abortLocked(ctx, t)
		ack.Error, ack.State = "task_not_active", StateAborted
		return ack
	}

	var payload []byte
	if oobKey := fin.GetOobKey(); len(oobKey) > 0 {
		if t.OOB == nil {
			ack.Error = "oob offer missing or expired"
			return ack
		}
		if len(oobKey) != 32 {
			ack.Error = "invalid oob key"
			return ack
		}
		data, err := s.fetchOOBPayloadLocked(ctx, t, oobKey)
		if err != nil {
			ack.Error = err.Error()
			return ack
		}
		if int64(len(data)) != t.TotalBytes {
			s.abortLocked(ctx, t)
			ack.Error, ack.State = "size mismatch", StateAborted
			return ack
		}
		sum := sha256.Sum256(data)
		got := hex.EncodeToString(sum[:])
		if expected == "" {
			expected = got
		}
		if got != expected {
			s.abortLocked(ctx, t)
			ack.Error, ack.State = fmt.Sprintf("sha256 mismatch: got %s want %s", got, expected), StateAborted
			return ack
		}
		if t.TotalBytes > s.maxTransferBytes {
			s.abortLocked(ctx, t)
			ack.Error, ack.State = "payload exceeds maximum transfer size", StateAborted
			return ack
		}
		payload = data
	} else if t.Dedup {
		if t.ExpectedSHA256 == "" {
			ack.Error = "dedup transfer is missing an expected hash"
			return ack
		}
		data, err := s.blobs.Get(t.ExpectedSHA256)
		if err != nil {
			s.logger.Warn("blobxfer: dedup payload unavailable", "transfer_id", t.ID, "artifact_id", t.ExpectedSHA256, "err", err)
			ack.Error = "dedup payload unavailable"
			return ack
		}
		sum := sha256.Sum256(data)
		if int64(len(data)) != t.TotalBytes || hex.EncodeToString(sum[:]) != t.ExpectedSHA256 {
			s.abortLocked(ctx, t)
			ack.Error, ack.State = "dedup payload does not match transfer metadata", StateAborted
			return ack
		}
		payload = data
		expected = t.ExpectedSHA256
	} else {
		if !t.Sack.Complete() {
			ack.Error = fmt.Sprintf("incomplete transfer: %d of %d chunks acknowledged",
				t.TotalChunks-len(t.Sack.Missing()), t.TotalChunks)
			return ack
		}
		// Stream the staging file through SHA-256 without buffering the whole
		// payload twice. Once verified, hand the payload to the task engine
		// (which spools results above inlineResultLimit into the blob store).
		f, err := os.Open(t.StagingPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				ack.Error = "staging file missing"
			} else {
				ack.Error = "staging read failed"
			}
			return ack
		}
		hasher := sha256.New()
		written, copyErr := io.Copy(hasher, f)
		if copyErr != nil {
			_ = f.Close()
			ack.Error = "staging read failed"
			return ack
		}
		if written != t.TotalBytes {
			_ = f.Close()
			s.abortLocked(ctx, t)
			ack.Error, ack.State = "size mismatch", StateAborted
			return ack
		}
		got := hex.EncodeToString(hasher.Sum(nil))
		if expected == "" {
			expected = got
		}
		if got != expected {
			_ = f.Close()
			s.abortLocked(ctx, t)
			ack.Error, ack.State = fmt.Sprintf("sha256 mismatch: got %s want %s", got, expected), StateAborted
			return ack
		}
		if t.TotalBytes > s.maxTransferBytes {
			_ = f.Close()
			s.abortLocked(ctx, t)
			ack.Error, ack.State = "payload exceeds maximum transfer size", StateAborted
			return ack
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			_ = f.Close()
			ack.Error = "staging seek failed"
			return ack
		}
		data, err := io.ReadAll(io.LimitReader(f, t.TotalBytes+1))
		_ = f.Close()
		if err != nil {
			ack.Error = "staging read failed"
			return ack
		}
		if int64(len(data)) != t.TotalBytes {
			s.abortLocked(ctx, t)
			ack.Error, ack.State = "size mismatch", StateAborted
			return ack
		}
		payload = data
	}

	res := &pb.TaskResult{
		TaskId: t.TaskID, ErrorCode: t.ErrorCode, Payload: payload,
		PayloadType: t.PayloadType, Detail: t.Detail,
	}
	if err := s.sink.HandleResults(ctx, t.SessionID, []*pb.TaskResult{res}); err != nil {
		s.logger.Warn("blobxfer: commit failed", "transfer_id", t.ID, "task_id", t.TaskID, "err", err)
		ack.Error = "commit failed"
		return ack
	}

	t.State = StateCommitted
	t.ArtifactID = expected
	t.ReceivedBytes = uint64(t.TotalBytes)
	nowMS := s.now().UnixMilli()
	bitmap := t.Sack.Bytes()
	if err := s.store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
UPDATE blob_transfers SET state = ?, received_bytes = ?, ack_bitmap = ?, artifact_id = ?, updated_at = ? WHERE transfer_id = ?`,
			t.State, int64(t.ReceivedBytes), bitmap, t.ArtifactID, nowMS, t.ID)
		return err
	}); err != nil {
		s.logger.Warn("blobxfer: commit checkpoint failed", "transfer_id", t.ID, "err", err)
	}
	delete(s.active, t.ID)
	_ = shredFile(t.StagingPath)
	if t.OOB != nil && s.oobHub != nil {
		s.oobHub.DeleteTransfer(t.OOB.TransferID)
		t.OOB = nil
	}
	ack.Committed, ack.ArtifactId, ack.State = true, t.ArtifactID, StateCommitted
	return ack
}

// fetchOOBPayloadLocked pulls the uploaded ciphertext chunks from the OOB hub,
// decrypts each with the transfer key (AAD binds transfer ID + index) and
// concatenates the plaintext for SHA-256 verification.
func (s *Service) fetchOOBPayloadLocked(ctx context.Context, t *transferRecord, key []byte) ([]byte, error) {
	if s.oobHub == nil || t.OOB == nil {
		return nil, errors.New("oob hub unavailable")
	}
	chunks, err := s.oobHub.FetchChunks(t.OOB.TransferID, t.OOB.Token)
	if err != nil {
		return nil, fmt.Errorf("oob fetch: %v", err)
	}
	var out bytes.Buffer
	for i, blobChunk := range chunks {
		plain, openErr := oob.OpenChunk(key, t.OOB.TransferID, uint32(i), blobChunk)
		if openErr != nil {
			return nil, fmt.Errorf("oob decrypt chunk %d failed", i)
		}
		if len(plain) > int(t.OOB.ChunkSize) {
			return nil, errors.New("oob chunk exceeds chunk_size")
		}
		out.Write(plain)
	}
	return out.Bytes(), nil
}

func (s *Service) abortLocked(ctx context.Context, t *transferRecord) {
	t.State = StateAborted
	delete(s.active, t.ID)
	if t.OOB != nil && s.oobHub != nil {
		s.oobHub.DeleteTransfer(t.OOB.TransferID)
		t.OOB = nil
	}
	_ = shredFile(t.StagingPath)
	nowMS := s.now().UnixMilli()
	bitmap := t.Sack.Bytes()
	if err := s.store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
UPDATE blob_transfers SET state = ?, received_bytes = ?, ack_bitmap = ?, updated_at = ? WHERE transfer_id = ?`,
			t.State, int64(t.ReceivedBytes), bitmap, nowMS, t.ID)
		return err
	}); err != nil {
		s.logger.Warn("blobxfer: abort checkpoint failed", "transfer_id", t.ID, "err", err)
	}
}

func (s *Service) insertRowLocked(ctx context.Context, t *transferRecord, now time.Time) error {
	nowMS := now.UnixMilli()
	bitmap := t.Sack.Bytes()
	return s.store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
INSERT INTO blob_transfers (transfer_id, session_id, task_id, kind, direction, state, total_bytes,
    chunk_size, total_chunks, received_bytes, ack_bitmap, payload_type, detail, error_code,
    expected_sha256, artifact_id, created_at, updated_at)
VALUES (?, ?, ?, ?, 'UPLINK', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			t.ID, t.SessionID, t.TaskID, t.Kind, t.State, t.TotalBytes, t.ChunkSize, t.TotalChunks,
			int64(t.ReceivedBytes), bitmap, t.PayloadType, t.Detail, int32(t.ErrorCode),
			t.ExpectedSHA256, t.ArtifactID, nowMS, nowMS)
		return err
	})
}

func (s *Service) loadRowLocked(ctx context.Context, transferID string) (*transferRecord, error) {
	var (
		t         transferRecord
		bitmap    []byte
		errorCode int32
		createdMS int64
		updatedMS int64
	)
	err := s.store.DB().QueryRowContext(ctx, `
SELECT transfer_id, session_id, task_id, kind, state, total_bytes, chunk_size, total_chunks,
       received_bytes, ack_bitmap, payload_type, detail, error_code, expected_sha256,
       artifact_id, created_at, updated_at
FROM blob_transfers WHERE transfer_id = ?`, transferID).Scan(
		&t.ID, &t.SessionID, &t.TaskID, &t.Kind, &t.State, &t.TotalBytes, &t.ChunkSize,
		&t.TotalChunks, &t.ReceivedBytes, &bitmap, &t.PayloadType, &t.Detail, &errorCode,
		&t.ExpectedSHA256, &t.ArtifactID, &createdMS, &updatedMS)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	t.ErrorCode = pb.SemanticErrorCode(errorCode)
	sack, err := transfer.SACKFromBytes(t.TotalChunks, int64(t.ChunkSize), bitmap)
	if err != nil {
		return nil, err
	}
	t.Sack = sack
	// Dedup transfers record the already-present artifact id at Init; committed
	// normal transfers also end with artifact_id == sha256, which is harmless
	// because Dedup is only consulted in non-committed states.
	t.Dedup = t.ArtifactID != "" && t.ArtifactID == t.ExpectedSHA256
	t.StagingPath = filepath.Join(s.stagingDir, t.ID+".part")
	t.checkpointedBytes = t.ReceivedBytes
	t.checkpointAt = s.now()
	return &t, nil
}
