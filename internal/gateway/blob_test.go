package gateway

import (
	"context"
	"errors"
	"testing"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/wire"
)

type fakeBlobHandler struct {
	initSessions []string
	initReqs     []*pb.BlobInit
	chunks       []*pb.BlobChunk
	finals       []*pb.BlobFinalize
	chunkErr     error
}

func (f *fakeBlobHandler) InitTransfer(_ context.Context, sessionID string, in *pb.BlobInit) *pb.BlobInitAck {
	f.initSessions = append(f.initSessions, sessionID)
	f.initReqs = append(f.initReqs, in)
	return &pb.BlobInitAck{
		TransferId: in.GetTransferId(), ChunkSize: in.GetChunkSize(), TotalChunks: 2, State: "INIT",
	}
}

func (f *fakeBlobHandler) HandleChunk(_ context.Context, _ string, chunk *pb.BlobChunk) error {
	f.chunks = append(f.chunks, chunk)
	return f.chunkErr
}

func (f *fakeBlobHandler) Finalize(_ context.Context, _ string, fin *pb.BlobFinalize) *pb.BlobFinalizeAck {
	f.finals = append(f.finals, fin)
	return &pb.BlobFinalizeAck{TransferId: fin.GetTransferId(), Committed: true, ArtifactId: "artifact-id", State: "COMMITTED"}
}

func (f *fakeBlobHandler) DrainAcks(string) []*pb.ControlMessage { return nil }

func TestHandleBlobControlRoutesInitAndFinalize(t *testing.T) {
	h := &fakeBlobHandler{}
	g := &Gateway{blobHandler: h}
	ctx := context.Background()

	reply := g.handleBlobControl(ctx, "sess-1", &pb.ControlMessage{
		Body: &pb.ControlMessage_BlobInit{BlobInit: &pb.BlobInit{
			TransferId: "tx-12345678", TaskId: "task-1", TotalBytes: 100, ChunkSize: 65536,
		}},
	})
	ack := reply.GetBlobInitAck()
	if ack == nil || ack.GetTransferId() != "tx-12345678" || ack.GetTotalChunks() != 2 || ack.GetState() != "INIT" {
		t.Fatalf("init reply = %v", reply)
	}
	if len(h.initSessions) != 1 || h.initSessions[0] != "sess-1" {
		t.Fatalf("init sessions = %v", h.initSessions)
	}

	reply = g.handleBlobControl(ctx, "sess-1", &pb.ControlMessage{
		Body: &pb.ControlMessage_BlobFinalize{BlobFinalize: &pb.BlobFinalize{
			TransferId: "tx-12345678", Sha256: "deadbeef",
		}},
	})
	fack := reply.GetBlobFinalizeAck()
	if fack == nil || !fack.GetCommitted() || fack.GetArtifactId() != "artifact-id" {
		t.Fatalf("finalize reply = %v", reply)
	}
	if len(h.finals) != 1 || h.finals[0].GetTransferId() != "tx-12345678" {
		t.Fatalf("finalize requests = %v", h.finals)
	}

	// Unrelated control messages are left to the other handlers.
	if r := g.handleBlobControl(ctx, "sess-1", &pb.ControlMessage{
		Body: &pb.ControlMessage_Heartbeat{Heartbeat: &pb.Heartbeat{}},
	}); r != nil {
		t.Fatalf("heartbeat produced blob reply %v", r)
	}
	// Without a configured handler blob controls are ignored.
	g2 := &Gateway{}
	if r := g2.handleBlobControl(ctx, "sess-1", &pb.ControlMessage{
		Body: &pb.ControlMessage_BlobInit{BlobInit: &pb.BlobInit{TransferId: "tx-12345678"}},
	}); r != nil {
		t.Fatalf("nil handler produced reply %v", r)
	}
}

func TestHandleBlobChunkFrameRoutesAndClassifiesErrors(t *testing.T) {
	h := &fakeBlobHandler{}
	g := &Gateway{blobHandler: h}
	ctx := context.Background()

	chunk := &pb.BlobChunk{
		TransferId: "tx-12345678", ChunkIndex: 1, Offset: 65536, Data: []byte("hello"), Crc32: 42, Last: true,
	}
	payload, err := wire.MarshalDeterministic(chunk)
	if err != nil {
		t.Fatal(err)
	}
	frame := &pb.Frame{
		Header: &pb.FrameHeader{
			Version: wire.FrameVersion, Type: pb.FrameType_FRAME_TYPE_BLOB,
			Priority: pb.FramePriority_FRAME_PRIORITY_BLOB, PayloadSize: uint32(len(payload)),
		},
		Payload: payload,
	}
	if err := g.handleBlobChunkFrame(ctx, "sess-1", frame); err != nil {
		t.Fatalf("valid chunk frame: %v", err)
	}
	if len(h.chunks) != 1 || h.chunks[0].GetTransferId() != "tx-12345678" ||
		h.chunks[0].GetChunkIndex() != 1 || string(h.chunks[0].GetData()) != "hello" {
		t.Fatalf("routed chunks = %v", h.chunks)
	}

	// A chunk the handler rejects is logged and ignored (sender retransmits
	// it per the SACK bitmap), not turned into a poll-level protocol error.
	h.chunkErr = errors.New("crc mismatch")
	if err := g.handleBlobChunkFrame(ctx, "sess-1", frame); err != nil {
		t.Fatalf("handler rejection surfaced as frame error: %v", err)
	}

	// A malformed frame is a protocol error.
	bad := &pb.Frame{Payload: []byte{0xff, 0xff, 0xff}}
	if err := g.handleBlobChunkFrame(ctx, "sess-1", bad); err == nil {
		t.Fatal("malformed blob frame accepted")
	}
	// Without a handler nothing is parsed or rejected.
	g2 := &Gateway{}
	if err := g2.handleBlobChunkFrame(ctx, "sess-1", bad); err != nil {
		t.Fatalf("nil handler returned error: %v", err)
	}
}
