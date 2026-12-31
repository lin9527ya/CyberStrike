package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/oob"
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

	// OOB auto handoff state (M9): when the server includes an OOB offer in
	// BlobInitAck the payload is uploaded as sealed chunks via HTTP PUT and
	// BlobFinalize carries oob_key. Any upload failure falls back to the
	// in-band chunk path for the same transfer.
	oobEndpoint   string
	oobToken      string
	oobTransferID string
	oobChunkSize  int
	oobChunkCount int
	oobKey        []byte
	oobActive     bool
	oobUploaded   bool
	oobDisabled   bool
	oobNextChunk  int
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
	limiter       *byteLimiter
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

// SetBlobKbps applies a soft upload budget (KiB/s) shared by in-band blob
// chunks and OOB chunk PUTs. Zero removes the limit.
func (o *blobOutbox) SetBlobKbps(kbps uint32) {
	if kbps == 0 {
		o.limiter = nil
		return
	}
	chunk := o.chunkSize
	if chunk <= 0 {
		chunk = blobChunkSize
	}
	// One second of budget, rounded up to at least one chunk and capped at
	// one poll's worth of chunks so a high limit preserves the normal
	// chunksPerPoll cadence instead of draining in one burst.
	burst := int(float64(kbps) * 1024)
	if burst < chunk {
		burst = chunk
	}
	maxBurst := chunk * o.chunksPerPoll
	if maxBurst < chunk {
		maxBurst = chunk
	}
	if burst > maxBurst {
		burst = maxBurst
	}
	o.limiter = newByteLimiter(kbps, burst, o.now)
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
		if b.oobActive {
			if !b.oobUploaded {
				// Wait for UploadOOB to push the sealed chunks; do not send
				// in-band chunk frames for a transfer using the OOB path.
				continue
			}
			if !b.finalized {
				b.finalized = true
				controls = append(controls, &pb.ControlMessage{
					Body: &pb.ControlMessage_BlobFinalize{BlobFinalize: &pb.BlobFinalize{
						TransferId: b.id, Sha256: b.sha256, OobKey: append([]byte(nil), b.oobKey...),
					}},
				})
			}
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
			if o.limiter != nil && !o.limiter.Allow(int64(b.chunkLen(i))) {
				// No upload budget right now: return what fits and keep the
				// remaining chunks for a later poll (the poll loop stays live).
				return controls, frames
			}
			if f := b.chunkFrame(i); f != nil {
				frames = append(frames, f)
				sent++
			}
		}
	}
	return controls, frames
}

// chunkLen returns the plaintext byte count for chunk index i.
func (b *outboundBlob) chunkLen(index int) int {
	start := index * b.chunkSize
	if start < 0 || start >= len(b.payload) {
		return 0
	}
	end := start + b.chunkSize
	if end > len(b.payload) {
		end = len(b.payload)
	}
	return end - start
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

// UploadOOB pushes sealed chunks for every active OOB-handoff transfer. A
// failed upload disables OOB for that transfer so Collect falls back to the
// in-band blob chunk path with the same transfer id.
func (o *blobOutbox) UploadOOB(ctx context.Context, client *http.Client) {
	for _, b := range o.order {
		if b.committed || b.failed || !b.oobActive || b.oobUploaded || b.oobDisabled {
			continue
		}
		done, err := b.uploadOOB(ctx, client, o.limiter)
		if err != nil {
			// Keep the sealed-segment progress only on transient rate limits;
			// a real HTTP failure falls back to in-band chunks on this transfer.
			b.lastError = err.Error()
			b.oobDisabled = true
			b.oobActive = false
			b.oobUploaded = false
			b.oobEndpoint, b.oobToken, b.oobTransferID = "", "", ""
			continue
		}
		if done {
			b.oobUploaded = true
		}
	}
}

func (b *outboundBlob) uploadOOB(ctx context.Context, client *http.Client, limiter *byteLimiter) (bool, error) {
	if len(b.oobKey) != 32 {
		return false, fmt.Errorf("oob key missing")
	}
	chunkSize := b.oobChunkSize
	if chunkSize <= 0 {
		chunkSize = oob.ChunkSize
	}
	if b.oobChunkCount <= 0 {
		return false, fmt.Errorf("oob chunk count missing")
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	// OOB hubs hosting chunks in external object storage may answer the
	// bearer-authenticated PUT with a 307 redirect to a presigned URL. Follow
	// up to five HTTP(S) hops but never forward the hub bearer token (or
	// cookies) to a different host/port.
	uploadClient := *client
	prevRedirect := client.CheckRedirect
	uploadClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return fmt.Errorf("oob upload: too many redirects")
		}
		if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
			return fmt.Errorf("oob upload: unsupported redirect scheme %q", req.URL.Scheme)
		}
		if len(via) > 0 {
			// The hub bearer token authenticates only the initial PUT; redirected
			// presigned URLs carry their own query signature and never need it.
			req.Header.Del("Authorization")
			req.Header.Del("Cookie")
		}
		if prevRedirect != nil {
			return prevRedirect(req, via)
		}
		return nil
	}
	if b.oobNextChunk < 0 {
		b.oobNextChunk = 0
	}
	for i := b.oobNextChunk; i < b.oobChunkCount; i++ {
		start := i * chunkSize
		if start >= len(b.payload) {
			return false, fmt.Errorf("oob chunk %d beyond payload", i)
		}
		end := start + chunkSize
		if end > len(b.payload) {
			end = len(b.payload)
		}
		if limiter != nil && !limiter.Allow(int64(end-start)) {
			return false, nil
		}
		sealed, err := oob.SealChunk(b.oobKey, b.oobTransferID, uint32(i), b.payload[start:end])
		if err != nil {
			return false, fmt.Errorf("oob seal chunk %d: %w", i, err)
		}
		url := strings.TrimRight(b.oobEndpoint, "/") + "/" + strconv.Itoa(i)
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, url, bytes.NewReader(sealed))
		if err != nil {
			return false, fmt.Errorf("oob put request: %w", err)
		}
		req.Header.Set("Authorization", "Bearer "+b.oobToken)
		req.Header.Set("Content-Type", "application/octet-stream")
		resp, err := uploadClient.Do(req)
		if err != nil {
			return false, fmt.Errorf("oob PUT %d: %w", i, err)
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return false, fmt.Errorf("oob PUT %d status %d", i, resp.StatusCode)
		}
		b.oobNextChunk = i + 1
	}
	return true, nil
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
		if ack.GetOobEndpoint() != "" && ack.GetOobToken() != "" && ack.GetOobTransferId() != "" &&
			ack.GetOobChunkCount() > 0 && !b.oobDisabled {
			b.oobEndpoint = ack.GetOobEndpoint()
			b.oobToken = ack.GetOobToken()
			b.oobTransferID = ack.GetOobTransferId()
			b.oobChunkSize = int(ack.GetOobChunkSize())
			if b.oobChunkSize <= 0 {
				b.oobChunkSize = oob.ChunkSize
			}
			b.oobChunkCount = int(ack.GetOobChunkCount())
			b.oobNextChunk = 0
			if len(b.oobKey) == 0 {
				key, err := oob.NewTransferKey()
				if err != nil {
					b.oobDisabled = true
					b.oobEndpoint, b.oobToken, b.oobTransferID = "", "", ""
					b.oobActive = false
				} else {
					b.oobKey = key
					b.oobActive = true
					b.oobUploaded = false
				}
			} else {
				b.oobActive = true
				b.oobUploaded = false
			}
		} else {
			b.oobEndpoint, b.oobToken, b.oobTransferID = "", "", ""
			b.oobActive = false
			b.oobUploaded = false
		}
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
