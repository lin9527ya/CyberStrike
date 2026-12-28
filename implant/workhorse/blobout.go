package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"strings"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/wire"
)

const (
	// blobResultThreshold: task result payloads larger than this are streamed
	// as FRAME_TYPE_BLOB chunks instead of one inline TaskResult frame.
	blobResultThreshold = 256 << 10
	blobChunkSize       = 64 << 10
	blobChunksPerPoll   = 8
	blobTransferTimeout = 10 * time.Minute
	blobMaxHeldResults  = 64
)

// outboundBlob tracks one task result being uploaded through the in-band
// chunked blob protocol (BLOB_INIT / FRAME_TYPE_BLOB / BLOB_FINALIZE).
type outboundBlob struct {
	id          string
	taskID      string
	payload     []byte
	payloadType string
	detail      string
	errorCode   pb.SemanticErrorCode
	sha256      string
	chunkSize   int
	totalChunks int

	ackBitmap []byte
	initAck   bool
	dedupHit  bool
	finalized bool
	committed bool
	failed    bool
	lastError string
	startedAt time.Time
}

// blobOutbox is owned by the poll loop (no locking) and decides how big task
// results are chunked, flow-controlled and resumed across reconnects.
type blobOutbox struct {
	order         []*outboundBlob
	byTask        map[string]*outboundBlob
	chunkSize     int
	chunksPerPoll int
	threshold     int
	maxHeld       int
	timeout       time.Duration
	now           func() time.Time
	newID         func() string
}

func newBlobOutbox() *blobOutbox {
	return &blobOutbox{
		byTask:        make(map[string]*outboundBlob),
		chunkSize:     blobChunkSize,
		chunksPerPoll: blobChunksPerPoll,
		threshold:     blobResultThreshold,
		maxHeld:       blobMaxHeldResults,
		timeout:       blobTransferTimeout,
		now:           time.Now,
		newID:         newTransferID,
	}
}

func newTransferID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("tx-%d", time.Now().UnixNano())
}

// ShouldStream reports whether a result payload of n bytes should go through
// the blob transfer path instead of an inline TaskResult.
func (o *blobOutbox) ShouldStream(n int) bool {
	return o.threshold > 0 && n > o.threshold
}

// Enqueue starts (or returns the existing) outbound transfer for a result.
// The result stays cached in the executed ring; only the payload is streamed.
func (o *blobOutbox) Enqueue(res *pb.TaskResult) *outboundBlob {
	if res == nil {
		return nil
	}
	taskID := res.GetTaskId()
	if b, ok := o.byTask[taskID]; ok {
		return b
	}
	payload := res.GetPayload()
	sum := sha256.Sum256(payload)
	chunk := o.chunkSize
	if chunk <= 0 {
		chunk = blobChunkSize
	}
	totalChunks := (len(payload) + chunk - 1) / chunk
	if totalChunks < 1 {
		totalChunks = 1
	}
	b := &outboundBlob{
		id: newBlobID(o), taskID: taskID, payload: payload,
		payloadType: res.GetPayloadType(), detail: res.GetDetail(), errorCode: res.GetErrorCode(),
		sha256: hex.EncodeToString(sum[:]), chunkSize: chunk, totalChunks: totalChunks,
		startedAt: o.now(),
	}
	o.order = append(o.order, b)
	o.byTask[taskID] = b
	o.prune()
	return b
}

func newBlobID(o *blobOutbox) string {
	if o.newID != nil {
		return o.newID()
	}
	return newTransferID()
}

// prune drops the oldest finished transfers once the held set grows past the
// bound, keeping memory flat over long-lived sessions with many big results.
func (o *blobOutbox) prune() {
	for len(o.order) > o.maxHeld {
		idx := -1
		for i, b := range o.order {
			if b.committed || b.failed {
				idx = i
				break
			}
		}
		if idx < 0 {
			return
		}
		delete(o.byTask, o.order[idx].taskID)
		o.order = append(o.order[:idx], o.order[idx+1:]...)
	}
}

// Pending reports whether any transfer still needs polling time.
func (o *blobOutbox) Pending() bool {
	for _, b := range o.order {
		if !b.committed && !b.failed {
			return true
		}
	}
	return false
}

// OnTransportLost asks every unfinished transfer to re-sync through BLOB_INIT
// after the next handshake; the server answers with its authoritative bitmap.
func (o *blobOutbox) OnTransportLost() {
	for _, b := range o.order {
		if b.committed || b.failed {
			continue
		}
		b.initAck = false
		b.finalized = false
	}
}

// Collect returns the control messages and blob frames to put into the next
// poll bundle. Controls must be placed before the returned frames.
func (o *blobOutbox) Collect() (controls []*pb.ControlMessage, frames []*pb.Frame) {
	now := o.now()
	for _, b := range o.order {
		if b.committed || b.failed {
			continue
		}
		if b.timeoutExceeded(now, o.timeout) {
			b.failed = true
			b.lastError = "blob transfer timed out"
			b.payload = nil
			continue
		}
		if !b.initAck {
			controls = append(controls, &pb.ControlMessage{
				Body: &pb.ControlMessage_BlobInit{BlobInit: &pb.BlobInit{
					TransferId: b.id, TaskId: b.taskID, Kind: "task_result",
					TotalBytes: int64(len(b.payload)), ChunkSize: uint32(b.chunkSize),
					PayloadType: b.payloadType, Sha256: b.sha256,
					Detail: b.detail, ErrorCode: b.errorCode,
				}},
			})
			continue
		}
		if b.dedupHit || b.allAcked() {
			if !b.finalized {
				b.finalized = true
				controls = append(controls, &pb.ControlMessage{
					Body: &pb.ControlMessage_BlobFinalize{BlobFinalize: &pb.BlobFinalize{
						TransferId: b.id, Sha256: b.sha256,
					}},
				})
			}
			continue
		}
		sent := 0
		for i := 0; i < b.totalChunks && sent < o.chunksPerPoll; i++ {
			if b.isAcked(i) {
				continue
			}
			if f := b.chunkFrame(i); f != nil {
				frames = append(frames, f)
				sent++
			}
		}
	}
	return controls, frames
}

func (b *outboundBlob) timeoutExceeded(now time.Time, timeout time.Duration) bool {
	return timeout > 0 && !b.startedAt.IsZero() && now.Sub(b.startedAt) > timeout
}

func (b *outboundBlob) isAcked(i int) bool {
	byteIdx := i / 8
	if byteIdx < 0 || byteIdx >= len(b.ackBitmap) {
		return false
	}
	return b.ackBitmap[byteIdx]&byte(1<<uint(i%8)) != 0
}

func (b *outboundBlob) allAcked() bool {
	for i := 0; i < b.totalChunks; i++ {
		if !b.isAcked(i) {
			return false
		}
	}
	return true
}

func (b *outboundBlob) setBitmap(raw []byte) {
	need := (b.totalChunks + 7) / 8
	if need < 0 {
		need = 0
	}
	next := make([]byte, need)
	copy(next, raw)
	b.ackBitmap = next
}

func (b *outboundBlob) chunkFrame(index int) *pb.Frame {
	start := index * b.chunkSize
	if start < 0 || start >= len(b.payload) {
		return nil
	}
	end := start + b.chunkSize
	if end > len(b.payload) {
		end = len(b.payload)
	}
	data := b.payload[start:end]
	chunk := &pb.BlobChunk{
		TransferId: b.id, ChunkIndex: uint32(index), Offset: uint64(start), Data: data,
		Crc32: crc32.ChecksumIEEE(data), Last: index == b.totalChunks-1,
	}
	payload, err := wire.MarshalDeterministic(chunk)
	if err != nil {
		return nil
	}
	return &pb.Frame{
		Header: &pb.FrameHeader{
			Version: wire.FrameVersion, Type: pb.FrameType_FRAME_TYPE_BLOB,
			Priority: pb.FramePriority_FRAME_PRIORITY_BLOB, Sequence: uint64(index + 1),
			TaskId: b.taskID, PayloadSize: uint32(len(payload)),
		},
		Payload: payload,
	}
}

func (o *blobOutbox) findByID(transferID string) *outboundBlob {
	if transferID == "" {
		return nil
	}
	for _, b := range o.order {
		if b.id == transferID {
			return b
		}
	}
	return nil
}

// HandleControl consumes the server's blob-related control replies.
func (o *blobOutbox) HandleControl(cm *pb.ControlMessage) {
	if cm == nil {
		return
	}
	if ack := cm.GetBlobInitAck(); ack != nil {
		b := o.findByID(ack.GetTransferId())
		if b == nil {
			return
		}
		if msg := ack.GetError(); msg != "" {
			b.failed = true
			b.lastError = msg
			b.payload = nil
			return
		}
		if ack.GetState() == "COMMITTED" {
			b.committed = true
			b.initAck = true
			b.finalized = false
			b.payload = nil
			return
		}
		b.initAck = true
		b.dedupHit = ack.GetDedupHit()
		if ack.GetChunkSize() > 0 {
			b.chunkSize = int(ack.GetChunkSize())
		}
		if ack.GetTotalChunks() > 0 {
			b.totalChunks = int(ack.GetTotalChunks())
		}
		b.setBitmap(ack.GetSackBitmap())
		return
	}
	if ack := cm.GetBlobAck(); ack != nil {
		b := o.findByID(ack.GetTransferId())
		if b == nil {
			return
		}
		if msg := ack.GetError(); msg != "" {
			b.lastError = msg
			if strings.Contains(msg, "unknown transfer") {
				b.initAck = false
				b.finalized = false
			}
			return
		}
		b.setBitmap(ack.GetSackBitmap())
		return
	}
	if ack := cm.GetBlobFinalizeAck(); ack != nil {
		b := o.findByID(ack.GetTransferId())
		if b == nil {
			return
		}
		if ack.GetCommitted() {
			b.committed = true
			b.finalized = false
			b.payload = nil
			return
		}
		msg := ack.GetError()
		b.lastError = msg
		b.finalized = false
		if ack.GetState() == "ABORTED" || msg == "task_not_active" || strings.Contains(msg, "mismatch") {
			b.failed = true
			b.payload = nil
			return
		}
		// Transient error (incomplete bitmap, commit failure, unknown
		// transfer): re-sync from BLOB_INIT on the next poll.
		b.initAck = false
	}
}
