package blobxfer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"hash/crc32"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/blob"
	"github.com/cyberstrike/cyberstrike/internal/oob"
	"github.com/cyberstrike/cyberstrike/internal/store"
)

type fakeSink struct {
	mu        sync.Mutex
	accepts   map[string]bool
	results   []*pb.TaskResult
	sessions  []string
	commitErr error
}

func (f *fakeSink) TaskAcceptsResult(_ context.Context, taskID, _ string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.accepts[taskID], nil
}

func (f *fakeSink) HandleResults(_ context.Context, sessionID string, results []*pb.TaskResult) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.commitErr != nil {
		return f.commitErr
	}
	f.sessions = append(f.sessions, sessionID)
	f.results = append(f.results, results...)
	return nil
}

func (f *fakeSink) setAccept(taskID string, ok bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.accepts[taskID] = ok
}

func (f *fakeSink) resultCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.results)
}

func newTestService(t *testing.T, sink *fakeSink) (*Service, *store.Store, *blob.Store, string) {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "teamserver.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	if err := store.Migrate(ctx, db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	st := store.New(db)
	t.Cleanup(func() { _ = st.Close() })
	blobs, err := blob.New(filepath.Join(t.TempDir(), "blobs"))
	if err != nil {
		t.Fatalf("blob store: %v", err)
	}
	staging := filepath.Join(t.TempDir(), "staging")
	svc, err := New(st, blobs, sink, staging, nil)
	if err != nil {
		t.Fatalf("blobxfer.New: %v", err)
	}
	return svc, st, blobs, staging
}

func testPayload() []byte {
	out := make([]byte, 3*4096+100)
	for i := range out {
		out[i] = byte((i*31 + i/7) % 251)
	}
	return out
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func initReq(transferID, taskID string, payload []byte, chunk uint32) *pb.BlobInit {
	return &pb.BlobInit{
		TransferId: transferID, TaskId: taskID, Kind: KindTaskResult,
		TotalBytes: int64(len(payload)), ChunkSize: chunk, PayloadType: "cyberstrike.v1.FileContentResult",
		Sha256: sha256Hex(payload), Detail: "streamed", ErrorCode: pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_OK,
	}
}

func chunkReq(transferID string, index int, payload []byte, chunk uint32) *pb.BlobChunk {
	start := index * int(chunk)
	if start >= len(payload) {
		return &pb.BlobChunk{TransferId: transferID, ChunkIndex: uint32(index), Offset: uint64(start)}
	}
	end := start + int(chunk)
	if end > len(payload) {
		end = len(payload)
	}
	data := payload[start:end]
	return &pb.BlobChunk{
		TransferId: transferID, ChunkIndex: uint32(index), Offset: uint64(start), Data: data,
		Crc32: crc32.ChecksumIEEE(data), Last: end == len(payload),
	}
}

func dbTransferState(t *testing.T, st *store.Store, transferID string) (state, artifactID string, received int64, bitmap []byte) {
	t.Helper()
	row := st.DB().QueryRow(`SELECT state, artifact_id, received_bytes, ack_bitmap FROM blob_transfers WHERE transfer_id = ?`, transferID)
	if err := row.Scan(&state, &artifactID, &received, &bitmap); err != nil {
		t.Fatalf("load blob_transfers row %s: %v", transferID, err)
	}
	return state, artifactID, received, bitmap
}

func TestInitChunksAckAndFinalize(t *testing.T) {
	ctx := context.Background()
	sink := &fakeSink{accepts: map[string]bool{"task-1": true}}
	svc, st, _, staging := newTestService(t, sink)
	payload := testPayload()
	const chunk = 4096
	const txID = "tx-happy-0001"

	ack := svc.InitTransfer(ctx, "sess-1", initReq(txID, "task-1", payload, chunk))
	if ack.Error != "" || ack.State != StateInit || ack.ChunkSize != chunk || ack.TotalChunks != 4 || ack.DedupHit {
		t.Fatalf("init ack = %+v", ack)
	}
	if ack.ReceivedBytes != 0 || len(ack.SackBitmap) != 1 {
		t.Fatalf("fresh ack bitmap = %v received=%d", ack.SackBitmap, ack.ReceivedBytes)
	}

	// Out-of-order chunks: 2, 0, 3.
	for _, idx := range []int{2, 0, 3} {
		if err := svc.HandleChunk(ctx, "sess-1", chunkReq(txID, idx, payload, chunk)); err != nil {
			t.Fatalf("chunk %d: %v", idx, err)
		}
	}
	acks := svc.DrainAcks("sess-1")
	if len(acks) != 1 {
		t.Fatalf("acks=%d, want 1", len(acks))
	}
	ba := acks[0].GetBlobAck()
	if ba.GetTransferId() != txID || ba.GetChunkSize() != chunk || ba.GetTotalChunks() != 4 || ba.GetComplete() {
		t.Fatalf("blob ack = %+v", ba)
	}
	if ba.GetReceivedBytes() != uint32(4096+4096+100) {
		t.Fatalf("received=%d, want %d", ba.GetReceivedBytes(), 4096+4096+100)
	}
	// Bits 0, 2, 3 are set; bit 1 is missing. Prefix chunks = 1.
	if len(ba.GetSackBitmap()) != 1 || ba.GetSackBitmap()[0] != 0x0d {
		t.Fatalf("sack bitmap = %x, want 0d", ba.GetSackBitmap())
	}
	if ba.GetNextOffset() != 4096 {
		t.Fatalf("next_offset=%d, want 4096", ba.GetNextOffset())
	}
	if again := svc.DrainAcks("sess-1"); len(again) != 0 {
		t.Fatalf("acks not drained: %d", len(again))
	}

	// Duplicate chunk is accepted and acknowledged again without double count.
	if err := svc.HandleChunk(ctx, "sess-1", chunkReq(txID, 2, payload, chunk)); err != nil {
		t.Fatalf("duplicate chunk: %v", err)
	}
	dupAcks := svc.DrainAcks("sess-1")
	if len(dupAcks) != 1 || dupAcks[0].GetBlobAck().GetReceivedBytes() != uint32(4096+4096+100) {
		t.Fatalf("duplicate ack = %+v", dupAcks)
	}

	// Invalid chunks are rejected before touching the staging file.
	if err := svc.HandleChunk(ctx, "sess-1", chunkReq(txID, 1, payload, 8192)); err == nil {
		t.Fatal("wrong offset accepted")
	}
	if err := svc.HandleChunk(ctx, "sess-1", chunkReq(txID, 9, payload, chunk)); err == nil {
		t.Fatal("out-of-range index accepted")
	}
	badCRC := chunkReq(txID, 1, payload, chunk)
	badCRC.Crc32 ^= 0xffffffff
	if err := svc.HandleChunk(ctx, "sess-1", badCRC); err == nil {
		t.Fatal("crc mismatch accepted")
	}
	badLen := chunkReq(txID, 1, payload, chunk)
	badLen.Data = badLen.Data[:10]
	badLen.Crc32 = crc32.ChecksumIEEE(badLen.Data)
	if err := svc.HandleChunk(ctx, "sess-1", badLen); err == nil {
		t.Fatal("short chunk accepted")
	}
	badSession := chunkReq(txID, 1, payload, chunk)
	if err := svc.HandleChunk(ctx, "sess-other", badSession); err == nil {
		t.Fatal("chunk from another session accepted")
	}

	// Finalize before the hole is filled must fail without aborting.
	early := svc.Finalize(ctx, "sess-1", &pb.BlobFinalize{TransferId: txID, Sha256: sha256Hex(payload)})
	if early.Committed || !strings.Contains(early.Error, "incomplete transfer") {
		t.Fatalf("early finalize = %+v", early)
	}
	if state, _, _, _ := dbTransferState(t, st, txID); state != StateTransferring {
		t.Fatalf("state after incomplete finalize = %s", state)
	}

	// Fill the hole and finalize.
	if err := svc.HandleChunk(ctx, "sess-1", chunkReq(txID, 1, payload, chunk)); err != nil {
		t.Fatalf("chunk 1: %v", err)
	}
	done := svc.Finalize(ctx, "sess-1", &pb.BlobFinalize{TransferId: txID, Sha256: sha256Hex(payload)})
	if !done.Committed || done.ArtifactId != sha256Hex(payload) || done.Error != "" || done.State != StateCommitted {
		t.Fatalf("finalize ack = %+v", done)
	}
	if sink.resultCount() != 1 {
		t.Fatalf("sink results = %d, want 1", sink.resultCount())
	}
	got := sink.results[0]
	if got.GetTaskId() != "task-1" || got.GetPayloadType() != "cyberstrike.v1.FileContentResult" ||
		got.GetDetail() != "streamed" || !bytes.Equal(got.GetPayload(), payload) {
		t.Fatalf("committed result = %+v", got)
	}
	if _, err := os.Stat(filepath.Join(staging, txID+".part")); !os.IsNotExist(err) {
		t.Fatalf("staging file still present after commit: %v", err)
	}
	state, artifact, received, bitmap := dbTransferState(t, st, txID)
	if state != StateCommitted || artifact != sha256Hex(payload) || received != int64(len(payload)) || len(bitmap) != 1 || bitmap[0] != 0x0f {
		t.Fatalf("committed row = state=%s artifact=%s received=%d bitmap=%x", state, artifact, received, bitmap)
	}

	// Idempotent finalize/init after commit (also exercises the DB load path).
	again := svc.Finalize(ctx, "sess-1", &pb.BlobFinalize{TransferId: txID})
	if !again.Committed || again.ArtifactId != artifact {
		t.Fatalf("repeat finalize = %+v", again)
	}
	if sink.resultCount() != 1 {
		t.Fatalf("repeat finalize re-committed result (%d)", sink.resultCount())
	}
	reinit := svc.InitTransfer(ctx, "sess-1", initReq(txID, "task-1", payload, chunk))
	if reinit.Error != "" || reinit.State != StateCommitted || reinit.ArtifactId != artifact {
		t.Fatalf("re-init committed = %+v", reinit)
	}
}

func TestResumeAfterRestartUsesCheckpoint(t *testing.T) {
	ctx := context.Background()
	sink := &fakeSink{accepts: map[string]bool{"task-1": true}}
	svc1, st, blobs, staging := newTestService(t, sink)
	svc1.checkpointBytes = 1 // checkpoint every acknowledged chunk
	payload := testPayload()
	const chunk = 4096
	const txID = "tx-resume-0001"

	if ack := svc1.InitTransfer(ctx, "sess-1", initReq(txID, "task-1", payload, chunk)); ack.Error != "" {
		t.Fatalf("init: %+v", ack)
	}
	for _, idx := range []int{0, 2} {
		if err := svc1.HandleChunk(ctx, "sess-1", chunkReq(txID, idx, payload, chunk)); err != nil {
			t.Fatalf("chunk %d: %v", idx, err)
		}
	}
	state, _, received, bitmap := dbTransferState(t, st, txID)
	if state != StateTransferring || received != 8192 || len(bitmap) != 1 || bitmap[0] != 0x05 {
		t.Fatalf("checkpointed row = state=%s received=%d bitmap=%x", state, received, bitmap)
	}

	// Simulate a teamserver restart: a fresh Service on the same store/staging.
	svc2, err := New(st, blobs, sink, staging, nil)
	if err != nil {
		t.Fatalf("restart service: %v", err)
	}
	resumed := svc2.InitTransfer(ctx, "sess-1", initReq(txID, "task-1", payload, chunk))
	if resumed.Error != "" || resumed.State != StateTransferring || resumed.ReceivedBytes != 8192 ||
		len(resumed.SackBitmap) != 1 || resumed.SackBitmap[0] != 0x05 {
		t.Fatalf("resumed init ack = %+v", resumed)
	}
	// A chunk whose index is already in the checkpoint is a no-op.
	if err := svc2.HandleChunk(ctx, "sess-1", chunkReq(txID, 0, payload, chunk)); err != nil {
		t.Fatalf("replay chunk 0: %v", err)
	}
	if acks := svc2.DrainAcks("sess-1"); len(acks) != 1 || acks[0].GetBlobAck().GetReceivedBytes() != 8192 {
		t.Fatalf("replay ack = %+v", acks)
	}
	for _, idx := range []int{1, 3} {
		if err := svc2.HandleChunk(ctx, "sess-1", chunkReq(txID, idx, payload, chunk)); err != nil {
			t.Fatalf("resume chunk %d: %v", idx, err)
		}
	}
	done := svc2.Finalize(ctx, "sess-1", &pb.BlobFinalize{TransferId: txID, Sha256: sha256Hex(payload)})
	if !done.Committed || sink.resultCount() != 1 || !bytes.Equal(sink.results[0].GetPayload(), payload) {
		t.Fatalf("resumed finalize = %+v results=%d", done, sink.resultCount())
	}
}

func TestFinalizeRejectsHashMismatchAndAborts(t *testing.T) {
	ctx := context.Background()
	sink := &fakeSink{accepts: map[string]bool{"task-1": true, "task-2": true}}
	svc, st, _, staging := newTestService(t, sink)
	payload := testPayload()
	const chunk = 4096

	// Case 1: init without expected hash, finalize sends a wrong root hash.
	init1 := initReq("tx-badsha-0001", "task-1", payload, chunk)
	init1.Sha256 = ""
	if ack := svc.InitTransfer(ctx, "sess-1", init1); ack.Error != "" {
		t.Fatalf("init1: %+v", ack)
	}
	for i := 0; i < 4; i++ {
		if err := svc.HandleChunk(ctx, "sess-1", chunkReq("tx-badsha-0001", i, payload, chunk)); err != nil {
			t.Fatalf("chunk %d: %v", i, err)
		}
	}
	bad := svc.Finalize(ctx, "sess-1", &pb.BlobFinalize{TransferId: "tx-badsha-0001", Sha256: strings.Repeat("0", 64)})
	if bad.Committed || bad.State != StateAborted || !strings.Contains(bad.Error, "sha256 mismatch") {
		t.Fatalf("bad hash finalize = %+v", bad)
	}
	if sink.resultCount() != 0 {
		t.Fatalf("aborted transfer committed %d results", sink.resultCount())
	}
	if _, err := os.Stat(filepath.Join(staging, "tx-badsha-0001.part")); !os.IsNotExist(err) {
		t.Fatal("staging file kept after hash-mismatch abort")
	}
	if state, _, _, _ := dbTransferState(t, st, "tx-badsha-0001"); state != StateAborted {
		t.Fatalf("state = %s, want ABORTED", state)
	}
	if again := svc.Finalize(ctx, "sess-1", &pb.BlobFinalize{TransferId: "tx-badsha-0001"}); again.Committed || again.Error != "transfer aborted" {
		t.Fatalf("finalize aborted transfer = %+v", again)
	}

	// Case 2: init declares an expected hash that disagrees with finalize.
	init2 := initReq("tx-badsha-0002", "task-2", payload, chunk)
	init2.Sha256 = strings.Repeat("1", 64)
	if ack := svc.InitTransfer(ctx, "sess-1", init2); ack.Error != "" {
		t.Fatalf("init2: %+v", ack)
	}
	mismatch := svc.Finalize(ctx, "sess-1", &pb.BlobFinalize{TransferId: "tx-badsha-0002", Sha256: sha256Hex(payload)})
	if mismatch.Committed || mismatch.State != StateAborted || !strings.Contains(mismatch.Error, "sha256 mismatch") {
		t.Fatalf("mismatched finalize = %+v", mismatch)
	}
}

func TestFinalizeAbortsWhenTaskNoLongerActive(t *testing.T) {
	ctx := context.Background()
	sink := &fakeSink{accepts: map[string]bool{"task-1": true}}
	svc, st, _, staging := newTestService(t, sink)
	payload := testPayload()
	const chunk = 4096
	const txID = "tx-inactive-0001"
	if ack := svc.InitTransfer(ctx, "sess-1", initReq(txID, "task-1", payload, chunk)); ack.Error != "" {
		t.Fatalf("init: %+v", ack)
	}
	for i := 0; i < 4; i++ {
		if err := svc.HandleChunk(ctx, "sess-1", chunkReq(txID, i, payload, chunk)); err != nil {
			t.Fatalf("chunk %d: %v", i, err)
		}
	}
	sink.setAccept("task-1", false)
	fin := svc.Finalize(ctx, "sess-1", &pb.BlobFinalize{TransferId: txID, Sha256: sha256Hex(payload)})
	if fin.Committed || fin.Error != "task_not_active" || fin.State != StateAborted {
		t.Fatalf("finalize inactive = %+v", fin)
	}
	if state, _, _, _ := dbTransferState(t, st, txID); state != StateAborted {
		t.Fatalf("state = %s, want ABORTED", state)
	}
	if _, err := os.Stat(filepath.Join(staging, txID+".part")); !os.IsNotExist(err) {
		t.Fatal("staging file kept after task_not_active abort")
	}

	// A new Init for an inactive task is rejected before any transfer starts.
	rejected := svc.InitTransfer(ctx, "sess-1", initReq("tx-inactive-0002", "task-1", payload, chunk))
	if rejected.Error != "task_not_active" {
		t.Fatalf("inactive init = %+v", rejected)
	}
}

func TestDedupTransferSkipsChunksAndCommits(t *testing.T) {
	ctx := context.Background()
	sink := &fakeSink{accepts: map[string]bool{"task-1": true, "task-2": true}}
	svc, st, blobs, _ := newTestService(t, sink)
	payload := testPayload()
	sha := sha256Hex(payload)
	artifactID, _, err := blobs.Put(payload)
	if err != nil || artifactID != sha {
		t.Fatalf("seed blob: id=%s err=%v", artifactID, err)
	}
	path, err := blobs.Path(sha)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
INSERT INTO blobs (artifact_id, size_bytes, mime_type, storage_path, summary, parse_status, created_by_task_id, created_at)
VALUES (?, ?, 'application/x-protobuf', ?, 'seed', 'PENDING', '', ?)`, sha, len(payload), path, time.Now().UnixMilli())
		return err
	}); err != nil {
		t.Fatalf("seed blobs row: %v", err)
	}

	const txID = "tx-dedup-0001"
	ack := svc.InitTransfer(ctx, "sess-1", initReq(txID, "task-1", payload, 4096))
	if ack.Error != "" || !ack.DedupHit || ack.ArtifactId != sha {
		t.Fatalf("dedup init = %+v", ack)
	}
	if err := svc.HandleChunk(ctx, "sess-1", chunkReq(txID, 0, payload, 4096)); err == nil {
		t.Fatal("chunk accepted for dedup transfer")
	}
	fin := svc.Finalize(ctx, "sess-1", &pb.BlobFinalize{TransferId: txID, Sha256: sha})
	if !fin.Committed || fin.ArtifactId != sha {
		t.Fatalf("dedup finalize = %+v", fin)
	}
	if sink.resultCount() != 1 || !bytes.Equal(sink.results[0].GetPayload(), payload) {
		t.Fatalf("dedup commit results=%d", sink.resultCount())
	}
	if state, artifact, _, _ := dbTransferState(t, st, txID); state != StateCommitted || artifact != sha {
		t.Fatalf("dedup row = %s/%s", state, artifact)
	}
}

func TestInitValidationAndOwnership(t *testing.T) {
	ctx := context.Background()
	sink := &fakeSink{accepts: map[string]bool{"task-1": true}}
	svc, _, _, _ := newTestService(t, sink)
	svc.maxTransferBytes = 1 << 20
	svc.maxActivePerSession = 1
	payload := testPayload()
	const chunk = 4096

	badInits := []*pb.BlobInit{
		nil,
		{TransferId: "short", TaskId: "task-1", TotalBytes: 10},
		func() *pb.BlobInit { b := initReq("../evil-transfer", "task-1", payload, chunk); return b }(),
		func() *pb.BlobInit { b := initReq("tx-validation-01", "", payload, chunk); return b }(),
		func() *pb.BlobInit {
			b := initReq("tx-validation-01", "task-1", payload, chunk)
			b.Kind = "file"
			return b
		}(),
		func() *pb.BlobInit {
			b := initReq("tx-validation-01", "task-1", payload, chunk)
			b.TotalBytes = 0
			return b
		}(),
		func() *pb.BlobInit {
			b := initReq("tx-validation-01", "task-1", payload, chunk)
			b.TotalBytes = 2 << 20
			return b
		}(),
		func() *pb.BlobInit {
			b := initReq("tx-validation-01", "task-1", payload, chunk)
			b.ChunkSize = 100
			return b
		}(),
		func() *pb.BlobInit {
			b := initReq("tx-validation-01", "task-1", payload, chunk)
			b.Sha256 = "zz"
			return b
		}(),
	}
	for i, in := range badInits {
		if ack := svc.InitTransfer(ctx, "sess-1", in); ack.Error == "" {
			t.Fatalf("bad init #%d accepted: %+v", i, in)
		}
	}

	// One active transfer per session is allowed with the lowered limit.
	good := initReq("tx-valid-0001", "task-1", payload, chunk)
	if ack := svc.InitTransfer(ctx, "sess-1", good); ack.Error != "" {
		t.Fatalf("valid init: %+v", ack)
	}
	if ack := svc.InitTransfer(ctx, "sess-1", initReq("tx-valid-0002", "task-1", payload, chunk)); ack.Error != "too many active transfers" {
		t.Fatalf("second active init = %+v", ack)
	}
	// Another session is independent.
	if ack := svc.InitTransfer(ctx, "sess-2", initReq("tx-valid-0003", "task-1", payload, chunk)); ack.Error != "" {
		t.Fatalf("other session init: %+v", ack)
	}

	// Re-init idempotent; parameter changes are rejected; wrong session rejected.
	if ack := svc.InitTransfer(ctx, "sess-1", good); ack.Error != "" || ack.State != StateInit {
		t.Fatalf("idempotent init = %+v", ack)
	}
	changed := initReq("tx-valid-0001", "task-1", payload, chunk)
	changed.TotalBytes = int64(len(payload)) - 1
	if ack := svc.InitTransfer(ctx, "sess-1", changed); ack.Error != "transfer parameters mismatch" {
		t.Fatalf("changed params init = %+v", ack)
	}
	if ack := svc.InitTransfer(ctx, "sess-2", good); ack.Error != "transfer belongs to another session" {
		t.Fatalf("cross-session init = %+v", ack)
	}
	if fin := svc.Finalize(ctx, "sess-1", &pb.BlobFinalize{TransferId: "tx-missing-0001"}); fin.Error != "unknown transfer" {
		t.Fatalf("finalize unknown = %+v", fin)
	}
	if fin := svc.Finalize(ctx, "sess-2", &pb.BlobFinalize{TransferId: "tx-valid-0001"}); fin.Error != "transfer belongs to another session" {
		t.Fatalf("finalize cross-session = %+v", fin)
	}
}

func TestOOBHandoffUploadFinalizeExpandAndFallback(t *testing.T) {
	ctx := context.Background()
	sink := &fakeSink{accepts: map[string]bool{"task-oob": true, "task-oob2": true}}
	svc, st, _, _ := newTestService(t, sink)
	hub := oob.NewHub()
	base := time.Now().UTC()
	hub.Now = func() time.Time { return base }
	oobSrv := httptest.NewServer(hub)
	defer oobSrv.Close()
	if _, err := st.DB().ExecContext(ctx, `
INSERT INTO listeners (listener_id, name, url, vrf_id, allowed_cidrs_json, status, created_at, updated_at, oob_handoff)
VALUES ('lis-oob', 'oob-test', ?, 'vrf-oob', '["127.0.0.0/8"]', 'ACTIVE', 1, 1, 1)`, oobSrv.URL); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().ExecContext(ctx, `
INSERT INTO sessions (session_id, entity_id, implant_uuid, vrf_id, state, listener_id, last_seen_at, created_at)
VALUES ('sess-1', 'ent-1', 'imp-1', 'vrf-oob', 'ONLINE', 'lis-oob', 1, 1)`); err != nil {
		t.Fatal(err)
	}
	// Threshold high: the listener's prefer_oob flag forces the handoff.
	svc.ConfigureOOB(hub, 1<<30)

	const chunk = 64 << 10
	payload := make([]byte, 150*1024)
	for i := range payload {
		payload[i] = byte((i*23 + i/9) % 251)
	}
	txID := "tx-oob-handoff-1"
	init := initReq(txID, "task-oob", payload, chunk)
	ack := svc.InitTransfer(ctx, "sess-1", init)
	if ack.Error != "" {
		t.Fatalf("init: %s", ack.Error)
	}
	if ack.OobEndpoint == "" || ack.OobToken == "" || ack.OobTransferId == "" ||
		ack.OobChunkSize != uint32(oob.ChunkSize) || ack.OobChunkCount != 3 {
		t.Fatalf("init ack oob fields = %+v", ack)
	}
	if !strings.HasPrefix(ack.OobEndpoint, oobSrv.URL+"/oob/") {
		t.Fatalf("oob endpoint = %q", ack.OobEndpoint)
	}
	// Bad token is rejected by the hub and by the fetch API.
	if _, err := hub.FetchChunks(ack.OobTransferId, "wrong-token"); err == nil {
		t.Fatal("FetchChunks accepted a bad token")
	}
	badReq, _ := http.NewRequest(http.MethodPut, ack.OobEndpoint+"/0", bytes.NewReader([]byte("x")))
	badReq.Header.Set("Authorization", "Bearer wrong-token")
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusForbidden {
		t.Fatalf("bad token PUT status = %d, want 403", badResp.StatusCode)
	}

	key, err := oob.NewTransferKey()
	if err != nil {
		t.Fatal(err)
	}
	// Upload chunks out of order (2, 0, 1) as sealed ciphertext.
	for _, idx := range []int{2, 0, 1} {
		start := idx * oob.ChunkSize
		end := start + oob.ChunkSize
		if end > len(payload) {
			end = len(payload)
		}
		sealed, err := oob.SealChunk(key, ack.OobTransferId, uint32(idx), payload[start:end])
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest(http.MethodPut, ack.OobEndpoint+"/"+itoaTest(idx), bytes.NewReader(sealed))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+ack.OobToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("PUT chunk %d status = %d", idx, resp.StatusCode)
		}
	}
	// Wrong key fails decryption without committing or aborting.
	wrongKey := append([]byte(nil), key...)
	wrongKey[0] ^= 0xFF
	badFin := svc.Finalize(ctx, "sess-1", &pb.BlobFinalize{
		TransferId: txID, Sha256: sha256Hex(payload), OobKey: wrongKey,
	})
	if badFin.Committed || !strings.Contains(badFin.Error, "decrypt") || badFin.State == StateAborted {
		t.Fatalf("wrong key finalize = %+v", badFin)
	}
	if sink.resultCount() != 0 {
		t.Fatal("wrong key finalize committed a result")
	}
	// Correct key commits through the task result sink and burns the hub offer.
	fin := svc.Finalize(ctx, "sess-1", &pb.BlobFinalize{
		TransferId: txID, Sha256: sha256Hex(payload), OobKey: key,
	})
	if !fin.Committed || fin.State != StateCommitted || fin.ArtifactId != sha256Hex(payload) {
		t.Fatalf("oob finalize = %+v", fin)
	}
	state, artifact, _, _ := dbTransferState(t, st, txID)
	if state != StateCommitted || artifact != sha256Hex(payload) {
		t.Fatalf("db state = %s artifact=%s", state, artifact)
	}
	if hub.HasTransfer(ack.OobTransferId) {
		t.Fatal("oob offer was not burned after commit")
	}
	sink.mu.Lock()
	if len(sink.results) != 1 || !bytes.Equal(sink.results[0].GetPayload(), payload) {
		t.Fatalf("sink result mismatch: count=%d", len(sink.results))
	}
	sink.mu.Unlock()

	// Expired offer: re-init clears the offer and the sender can fall back to
	// in-band chunks and finalize without an oob key.
	tx2 := "tx-oob-expired-2"
	ack2 := svc.InitTransfer(ctx, "sess-1", initReq(tx2, "task-oob2", payload, chunk))
	if ack2.Error != "" || ack2.OobEndpoint == "" {
		t.Fatalf("second init = %+v", ack2)
	}
	hub.Now = func() time.Time { return base.Add(2 * time.Hour) }
	expiredAck := svc.InitTransfer(ctx, "sess-1", initReq(tx2, "task-oob2", payload, chunk))
	if expiredAck.Error != "" || expiredAck.OobEndpoint != "" {
		t.Fatalf("expired offer still advertised: %+v", expiredAck)
	}
	for i := 0; i < 3; i++ {
		if err := svc.HandleChunk(ctx, "sess-1", chunkReq(tx2, i, payload, chunk)); err != nil {
			t.Fatalf("fallback chunk %d: %v", i, err)
		}
	}
	fallbackFin := svc.Finalize(ctx, "sess-1", &pb.BlobFinalize{TransferId: tx2, Sha256: sha256Hex(payload)})
	if !fallbackFin.Committed {
		t.Fatalf("fallback finalize = %+v", fallbackFin)
	}
}

func itoaTest(v int) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}
