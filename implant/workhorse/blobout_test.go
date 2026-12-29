package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/oob"
)

func newTestBlobOutbox() *blobOutbox {
	o := newBlobOutbox()
	n := 0
	o.newID = func() string {
		n++
		return fmt.Sprintf("tx-test-%04d", n)
	}
	o.now = func() time.Time { return time.Unix(1700000000, 0) }
	o.chunkSize = 1024
	o.threshold = 100
	o.chunksPerPoll = 2
	return o
}

func blobTestPayload(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte((i*17 + i/5) % 251)
	}
	return out
}

func blobTestResult(taskID string, payload []byte) *pb.TaskResult {
	return &pb.TaskResult{
		TaskId: taskID, Payload: payload, PayloadType: "cyberstrike.v1.FileContentResult",
		Detail: "blob test", ErrorCode: pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_OK,
	}
}

func sha256HexBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func decodeChunkFrame(t *testing.T, f *pb.Frame) *pb.BlobChunk {
	t.Helper()
	if f.GetHeader().GetType() != pb.FrameType_FRAME_TYPE_BLOB ||
		f.GetHeader().GetPriority() != pb.FramePriority_FRAME_PRIORITY_BLOB {
		t.Fatalf("frame header = %+v, want BLOB/P3", f.GetHeader())
	}
	if int(f.GetHeader().GetPayloadSize()) != len(f.GetPayload()) {
		t.Fatalf("payload size %d != %d", f.GetHeader().GetPayloadSize(), len(f.GetPayload()))
	}
	var chunk pb.BlobChunk
	if err := proto.Unmarshal(f.GetPayload(), &chunk); err != nil {
		t.Fatalf("unmarshal chunk: %v", err)
	}
	return &chunk
}

func TestBlobOutboxStreamsInChunksWithAcksAndFinalize(t *testing.T) {
	o := newTestBlobOutbox()
	if o.ShouldStream(50) || !o.ShouldStream(101) {
		t.Fatal("threshold check is wrong")
	}
	payload := blobTestPayload(2500) // 3 chunks: 1024 + 1024 + 452
	res := blobTestResult("task-big", payload)
	b := o.Enqueue(res)
	if b == nil || b.id != "tx-test-0001" || b.totalChunks != 3 {
		t.Fatalf("enqueued = %+v", b)
	}
	if again := o.Enqueue(res); again != b || len(o.order) != 1 {
		t.Fatal("duplicate enqueue created a second transfer")
	}
	if !o.Pending() {
		t.Fatal("outbox should have a pending transfer")
	}

	// First poll: only BLOB_INIT, no chunk frames yet.
	controls, frames := o.Collect()
	if len(controls) != 1 || len(frames) != 0 {
		t.Fatalf("first collect controls=%d frames=%d, want 1/0", len(controls), len(frames))
	}
	init := controls[0].GetBlobInit()
	if init == nil || init.GetTransferId() != b.id || init.GetTaskId() != "task-big" || init.GetKind() != "task_result" ||
		init.GetTotalBytes() != int64(len(payload)) || init.GetChunkSize() != 1024 ||
		init.GetPayloadType() != "cyberstrike.v1.FileContentResult" || init.GetSha256() != sha256HexBytes(payload) ||
		init.GetDetail() != "blob test" || init.GetErrorCode() != pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_OK {
		t.Fatalf("init = %+v", init)
	}

	// Server accepts init, nothing received yet.
	o.HandleControl(&pb.ControlMessage{Body: &pb.ControlMessage_BlobInitAck{BlobInitAck: &pb.BlobInitAck{
		TransferId: b.id, ChunkSize: 1024, TotalChunks: 3, State: "INIT", SackBitmap: []byte{0},
	}}})

	// Second poll: chunks 0 and 1 (chunksPerPoll=2).
	controls, frames = o.Collect()
	if len(controls) != 0 || len(frames) != 2 {
		t.Fatalf("second collect controls=%d frames=%d, want 0/2", len(controls), len(frames))
	}
	for i, f := range frames {
		chunk := decodeChunkFrame(t, f)
		start := i * 1024
		end := start + 1024
		if chunk.GetTransferId() != b.id || int(chunk.GetChunkIndex()) != i || chunk.GetOffset() != uint64(start) {
			t.Fatalf("chunk %d header = %+v", i, chunk)
		}
		if !bytes.Equal(chunk.GetData(), payload[start:end]) {
			t.Fatalf("chunk %d data mismatch", i)
		}
		if chunk.GetCrc32() != crc32.ChecksumIEEE(payload[start:end]) || chunk.GetLast() {
			t.Fatalf("chunk %d crc/last wrong", i)
		}
	}

	// Server acknowledges only chunk 0 (chunk 1 was lost).
	o.HandleControl(&pb.ControlMessage{Body: &pb.ControlMessage_BlobAck{BlobAck: &pb.BlobAck{
		TransferId: b.id, ChunkSize: 1024, TotalChunks: 3, SackBitmap: []byte{0x01},
	}}})

	// Next poll resends missing chunk 1 and sends chunk 2 (last=true).
	_, frames = o.Collect()
	if len(frames) != 2 {
		t.Fatalf("third collect frames=%d, want 2", len(frames))
	}
	c1 := decodeChunkFrame(t, frames[0])
	c2 := decodeChunkFrame(t, frames[1])
	if c1.GetChunkIndex() != 1 || c2.GetChunkIndex() != 2 {
		t.Fatalf("resent indices = %d,%d, want 1,2", c1.GetChunkIndex(), c2.GetChunkIndex())
	}
	if !c2.GetLast() || len(c2.GetData()) != 452 || c2.GetOffset() != 2048 {
		t.Fatalf("last chunk = %+v len=%d", c2, len(c2.GetData()))
	}

	// All chunks acknowledged: next poll emits BLOB_FINALIZE and no frames.
	o.HandleControl(&pb.ControlMessage{Body: &pb.ControlMessage_BlobAck{BlobAck: &pb.BlobAck{
		TransferId: b.id, ChunkSize: 1024, TotalChunks: 3, SackBitmap: []byte{0x07},
	}}})
	controls, frames = o.Collect()
	if len(frames) != 0 || len(controls) != 1 {
		t.Fatalf("final collect controls=%d frames=%d, want 1/0", len(controls), len(frames))
	}
	fin := controls[0].GetBlobFinalize()
	if fin == nil || fin.GetTransferId() != b.id || fin.GetSha256() != sha256HexBytes(payload) {
		t.Fatalf("finalize = %+v", fin)
	}
	// No duplicate finalize while waiting for the ack.
	if c, f := o.Collect(); len(c) != 0 || len(f) != 0 {
		t.Fatalf("waiting collect = %d/%d, want 0/0", len(c), len(f))
	}

	o.HandleControl(&pb.ControlMessage{Body: &pb.ControlMessage_BlobFinalizeAck{BlobFinalizeAck: &pb.BlobFinalizeAck{
		TransferId: b.id, Committed: true, ArtifactId: sha256HexBytes(payload), State: "COMMITTED",
	}}})
	if !b.committed || o.Pending() {
		t.Fatalf("committed=%v pending=%v", b.committed, o.Pending())
	}
	if c, f := o.Collect(); len(c) != 0 || len(f) != 0 {
		t.Fatalf("finished collect emitted %d/%d", len(c), len(f))
	}
}

func TestBlobOutboxOutOfOrderBitmapAndDedup(t *testing.T) {
	o := newTestBlobOutbox()
	payload := blobTestPayload(2500)
	b := o.Enqueue(blobTestResult("task-ooo", payload))
	o.Collect()
	o.HandleControl(&pb.ControlMessage{Body: &pb.ControlMessage_BlobInitAck{BlobInitAck: &pb.BlobInitAck{
		TransferId: b.id, ChunkSize: 1024, TotalChunks: 3, State: "INIT",
	}}})

	// Server already has chunks 0 and 2 out of order; only chunk 1 is missing.
	o.HandleControl(&pb.ControlMessage{Body: &pb.ControlMessage_BlobAck{BlobAck: &pb.BlobAck{
		TransferId: b.id, SackBitmap: []byte{0x05}, ChunkSize: 1024, TotalChunks: 3,
	}}})
	_, frames := o.Collect()
	if len(frames) != 1 || decodeChunkFrame(t, frames[0]).GetChunkIndex() != 1 {
		t.Fatalf("missing-chunk resend frames=%d", len(frames))
	}

	// Dedup transfer: init ack says the artifact already exists, so no chunks
	// are sent and the outbox goes straight to finalize.
	payload2 := blobTestPayload(2000)
	sha2 := sha256HexBytes(payload2)
	b2 := o.Enqueue(blobTestResult("task-dedup", payload2))
	o.Collect()
	o.HandleControl(&pb.ControlMessage{Body: &pb.ControlMessage_BlobInitAck{BlobInitAck: &pb.BlobInitAck{
		TransferId: b2.id, ChunkSize: 1024, TotalChunks: 2, DedupHit: true, ArtifactId: sha2, State: "INIT",
	}}})
	controls, frames := o.Collect()
	for _, f := range frames {
		if f.GetHeader().GetTaskId() == "task-dedup" {
			t.Fatalf("dedup transfer sent chunk frame %d", decodeChunkFrame(t, f).GetChunkIndex())
		}
	}
	var sawFinalize bool
	for _, cm := range controls {
		if fin := cm.GetBlobFinalize(); fin != nil && fin.GetTransferId() == b2.id && fin.GetSha256() == sha2 {
			sawFinalize = true
		}
	}
	if !sawFinalize {
		t.Fatalf("dedup transfer did not finalize: %v", controls)
	}
}

func TestBlobOutboxTransportLossResyncsViaInit(t *testing.T) {
	o := newTestBlobOutbox()
	payload := blobTestPayload(2500)
	b := o.Enqueue(blobTestResult("task-loss", payload))
	o.Collect()
	o.HandleControl(&pb.ControlMessage{Body: &pb.ControlMessage_BlobInitAck{BlobInitAck: &pb.BlobInitAck{
		TransferId: b.id, ChunkSize: 1024, TotalChunks: 3, State: "INIT",
	}}})
	o.Collect() // sends chunks 0,1

	o.OnTransportLost()
	controls, frames := o.Collect()
	if len(frames) != 0 || len(controls) != 1 || controls[0].GetBlobInit() == nil {
		t.Fatalf("after transport loss controls=%d frames=%d, want just BlobInit", len(controls), len(frames))
	}
	// Server says chunk 0 was stored before the drop.
	o.HandleControl(&pb.ControlMessage{Body: &pb.ControlMessage_BlobInitAck{BlobInitAck: &pb.BlobInitAck{
		TransferId: b.id, ChunkSize: 1024, TotalChunks: 3, State: "TRANSFERRING", SackBitmap: []byte{0x01},
	}}})
	_, frames = o.Collect()
	if len(frames) != 2 {
		t.Fatalf("after resync frames=%d, want 2", len(frames))
	}
	if decodeChunkFrame(t, frames[0]).GetChunkIndex() != 1 || decodeChunkFrame(t, frames[1]).GetChunkIndex() != 2 {
		t.Fatal("resync did not skip acknowledged chunk 0")
	}

	// Finalize sent, then transport drops before its ack; a re-init returning
	// COMMITTED must finish the transfer without another finalize.
	o.HandleControl(&pb.ControlMessage{Body: &pb.ControlMessage_BlobAck{BlobAck: &pb.BlobAck{
		TransferId: b.id, SackBitmap: []byte{0x07}, ChunkSize: 1024, TotalChunks: 3,
	}}})
	if controls, _ := o.Collect(); len(controls) != 1 || controls[0].GetBlobFinalize() == nil {
		t.Fatalf("expected finalize, got %v", controls)
	}
	o.OnTransportLost()
	controls, _ = o.Collect()
	if len(controls) != 1 || controls[0].GetBlobInit() == nil {
		t.Fatalf("expected re-init after lost finalize ack, got %v", controls)
	}
	o.HandleControl(&pb.ControlMessage{Body: &pb.ControlMessage_BlobInitAck{BlobInitAck: &pb.BlobInitAck{
		TransferId: b.id, State: "COMMITTED", ArtifactId: sha256HexBytes(payload),
	}}})
	if !b.committed || o.Pending() {
		t.Fatalf("committed=%v pending=%v after COMMITTED init ack", b.committed, o.Pending())
	}
}

func TestBlobOutboxFailurePaths(t *testing.T) {
	o := newTestBlobOutbox()
	payload := blobTestPayload(500)
	// Init rejected outright (e.g. task already terminal).
	b := o.Enqueue(blobTestResult("task-dead", payload))
	o.Collect()
	o.HandleControl(&pb.ControlMessage{Body: &pb.ControlMessage_BlobInitAck{BlobInitAck: &pb.BlobInitAck{
		TransferId: b.id, Error: "task_not_active",
	}}})
	if !b.failed || o.Pending() {
		t.Fatalf("failed=%v pending=%v", b.failed, o.Pending())
	}

	// Transient finalize error re-syncs via init instead of failing.
	b2 := o.Enqueue(blobTestResult("task-retry", payload))
	o.Collect()
	o.HandleControl(&pb.ControlMessage{Body: &pb.ControlMessage_BlobInitAck{BlobInitAck: &pb.BlobInitAck{
		TransferId: b2.id, ChunkSize: 1024, TotalChunks: 1, DedupHit: true, State: "INIT",
	}}})
	if c, _ := o.Collect(); len(c) != 1 || c[0].GetBlobFinalize() == nil {
		t.Fatalf("expected finalize for dedup transfer, got %v", c)
	}
	o.HandleControl(&pb.ControlMessage{Body: &pb.ControlMessage_BlobFinalizeAck{BlobFinalizeAck: &pb.BlobFinalizeAck{
		TransferId: b2.id, Error: "commit failed",
	}}})
	if b2.failed || b2.initAck {
		t.Fatalf("transient error should reset for resync: failed=%v initAck=%v", b2.failed, b2.initAck)
	}
	if c, _ := o.Collect(); len(c) != 1 || c[0].GetBlobInit() == nil {
		t.Fatalf("expected re-init after transient error, got %v", c)
	}
	// Aborted finalize is fatal.
	o.HandleControl(&pb.ControlMessage{Body: &pb.ControlMessage_BlobInitAck{BlobInitAck: &pb.BlobInitAck{
		TransferId: b2.id, ChunkSize: 1024, TotalChunks: 1, DedupHit: true, State: "INIT",
	}}})
	o.Collect()
	o.HandleControl(&pb.ControlMessage{Body: &pb.ControlMessage_BlobFinalizeAck{BlobFinalizeAck: &pb.BlobFinalizeAck{
		TransferId: b2.id, Error: "sha256 mismatch", State: "ABORTED",
	}}})
	if !b2.failed || o.Pending() {
		t.Fatalf("aborted finalize: failed=%v pending=%v", b2.failed, o.Pending())
	}

	// Stale transfers are dropped after the timeout.
	now := time.Unix(1700000000, 0)
	o.now = func() time.Time { return now }
	b3 := o.Enqueue(blobTestResult("task-slow", payload))
	o.Collect()
	now = now.Add(blobTransferTimeout + time.Second)
	if c, f := o.Collect(); len(c) != 0 || len(f) != 0 || !b3.failed {
		t.Fatalf("timed-out transfer still active: controls=%d frames=%d failed=%v", len(c), len(f), b3.failed)
	}

	// Held transfers are bounded: finished entries are pruned oldest-first.
	o.maxHeld = 2
	for i := 0; i < 4; i++ {
		id := fmt.Sprintf("task-prune-%d", i)
		p := blobTestPayload(200)
		bo := o.Enqueue(blobTestResult(id, p))
		o.Collect()
		o.HandleControl(&pb.ControlMessage{Body: &pb.ControlMessage_BlobInitAck{BlobInitAck: &pb.BlobInitAck{
			TransferId: bo.id, ChunkSize: 1024, TotalChunks: 1, DedupHit: true, State: "INIT",
		}}})
		o.Collect()
		o.HandleControl(&pb.ControlMessage{Body: &pb.ControlMessage_BlobFinalizeAck{BlobFinalizeAck: &pb.BlobFinalizeAck{
			TransferId: bo.id, Committed: true, ArtifactId: sha256HexBytes(p),
		}}})
		if len(o.order) > o.maxHeld {
			t.Fatalf("held transfers = %d, want <= %d", len(o.order), o.maxHeld)
		}
	}
}

func TestBlobOutboxOOBUploadAndFinalize(t *testing.T) {
	o := newTestBlobOutbox()
	payload := blobTestPayload(2500)
	res := blobTestResult("task-oob", payload)
	b := o.Enqueue(res)
	controls, _ := o.Collect()
	if len(controls) != 1 || controls[0].GetBlobInit() == nil {
		t.Fatalf("first collect = %+v", controls)
	}
	hub := oob.NewHub()
	srv := httptest.NewServer(hub)
	defer srv.Close()
	offer, err := hub.Offer(srv.URL, 1, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	o.HandleControl(&pb.ControlMessage{Body: &pb.ControlMessage_BlobInitAck{BlobInitAck: &pb.BlobInitAck{
		TransferId: b.id, ChunkSize: 1024, TotalChunks: 3, State: "INIT", SackBitmap: []byte{0},
		OobEndpoint: offer.Endpoint, OobToken: offer.Token, OobChunkSize: uint32(offer.ChunkSize),
		OobChunkCount: uint32(offer.ChunkCount), OobTransferId: offer.TransferID,
	}}})
	if !b.oobActive || len(b.oobKey) != 32 {
		t.Fatalf("oob state active=%v key=%d", b.oobActive, len(b.oobKey))
	}
	// Waiting for UploadOOB: no in-band chunks or finalize yet.
	if c, f := o.Collect(); len(c) != 0 || len(f) != 0 {
		t.Fatalf("pre-upload collect = %d/%d, want 0/0", len(c), len(f))
	}
	o.UploadOOB(context.Background(), srv.Client())
	if !b.oobUploaded || b.oobDisabled {
		t.Fatalf("oob upload state uploaded=%v disabled=%v err=%s", b.oobUploaded, b.oobDisabled, b.lastError)
	}
	chunks, err := hub.FetchChunks(offer.TransferID, offer.Token)
	if err != nil || len(chunks) != 1 {
		t.Fatalf("fetch oob chunks = %d err=%v", len(chunks), err)
	}
	plain, err := oob.OpenChunk(b.oobKey, offer.TransferID, 0, chunks[0])
	if err != nil || !bytes.Equal(plain, payload) {
		t.Fatalf("oob chunk decrypt mismatch err=%v len=%d", err, len(plain))
	}
	controls, frames := o.Collect()
	if len(frames) != 0 || len(controls) != 1 {
		t.Fatalf("post-upload collect = %d/%d, want 1/0", len(controls), len(frames))
	}
	fin := controls[0].GetBlobFinalize()
	if fin == nil || len(fin.GetOobKey()) != 32 || !bytes.Equal(fin.GetOobKey(), b.oobKey) {
		t.Fatalf("finalize = %+v", fin)
	}
	o.HandleControl(&pb.ControlMessage{Body: &pb.ControlMessage_BlobFinalizeAck{BlobFinalizeAck: &pb.BlobFinalizeAck{
		TransferId: b.id, Committed: true, State: "COMMITTED",
	}}})
	if !b.committed {
		t.Fatal("oob transfer not committed")
	}
}

func TestBlobOutboxOOBFailureFallsBackToInBand(t *testing.T) {
	o := newTestBlobOutbox()
	payload := blobTestPayload(2500)
	b := o.Enqueue(blobTestResult("task-oob-fallback", payload))
	o.Collect()
	o.HandleControl(&pb.ControlMessage{Body: &pb.ControlMessage_BlobInitAck{BlobInitAck: &pb.BlobInitAck{
		TransferId: b.id, ChunkSize: 1024, TotalChunks: 3, State: "INIT",
		OobEndpoint: "http://127.0.0.1:1/oob/deadbeef", OobToken: "tok", OobChunkSize: 65536,
		OobChunkCount: 1, OobTransferId: "deadbeef",
	}}})
	o.UploadOOB(context.Background(), &http.Client{Timeout: 200 * time.Millisecond})
	if !b.oobDisabled || b.oobActive || b.oobUploaded {
		t.Fatalf("failed upload state disabled=%v active=%v uploaded=%v", b.oobDisabled, b.oobActive, b.oobUploaded)
	}
	controls, frames := o.Collect()
	if len(controls) != 0 || len(frames) != 2 {
		t.Fatalf("fallback collect = %d/%d, want 0/2", len(controls), len(frames))
	}
	for _, f := range frames {
		if c := decodeChunkFrame(t, f); c.GetTransferId() != b.id {
			t.Fatalf("fallback chunk transfer = %q", c.GetTransferId())
		}
	}
	o.HandleControl(&pb.ControlMessage{Body: &pb.ControlMessage_BlobAck{BlobAck: &pb.BlobAck{
		TransferId: b.id, SackBitmap: []byte{0x07},
	}}})
	controls, _ = o.Collect()
	if len(controls) != 1 || len(controls[0].GetBlobFinalize().GetOobKey()) != 0 {
		t.Fatalf("fallback finalize = %+v, want no oob_key", controls)
	}
}
