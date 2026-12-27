package wire

import (
	"bytes"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

var updateGolden = flag.Bool("update", false, "update golden files")

func fixedBundle(t *testing.T) *pb.FrameBundle {
	t.Helper()
	hb := &pb.Heartbeat{
		SessionId:    "session-001",
		SleepSec:     60,
		JitterPct:    20,
		SentAt:       timestamppb.New(time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)),
		AgentVersion: "workhorse/0.1.0",
	}
	payload, err := MarshalDeterministic(&pb.ControlMessage{
		Body: &pb.ControlMessage_Heartbeat{Heartbeat: hb},
	})
	if err != nil {
		t.Fatalf("marshal control message: %v", err)
	}
	return &pb.FrameBundle{
		Version: BundleVersion,
		Frames: []*pb.Frame{
			{
				Header: &pb.FrameHeader{
					Version:     FrameVersion,
					Type:        pb.FrameType_FRAME_TYPE_CONTROL,
					Priority:    pb.FramePriority_FRAME_PRIORITY_P0,
					StreamId:    1,
					Sequence:    1,
					Trace:       &pb.TraceContext{TraceId: "trace-001", SpanId: "span-001"},
					PayloadSize: uint32(len(payload)),
				},
				Payload: payload,
			},
		},
	}
}

func TestFrameBundleGolden(t *testing.T) {
	path := filepath.Join("testdata", "frame_bundle.golden.bin")
	want, err := os.ReadFile(path)
	if *updateGolden {
		got, encErr := EncodeFrameBundle(fixedBundle(t))
		if encErr != nil {
			t.Fatalf("encode: %v", encErr)
		}
		if mkErr := os.MkdirAll(filepath.Dir(path), 0o755); mkErr != nil {
			t.Fatalf("mkdir: %v", mkErr)
		}
		if writeErr := os.WriteFile(path, got, 0o644); writeErr != nil {
			t.Fatalf("write golden: %v", writeErr)
		}
		want = got
	} else if err != nil {
		t.Fatalf("read golden: %v", err)
	}

	got, err := EncodeFrameBundle(fixedBundle(t))
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("golden mismatch:\n got: %x\nwant: %x", got, want)
	}

	decoded, err := DecodeFrameBundle(want)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !proto.Equal(decoded, fixedBundle(t)) {
		t.Fatalf("decoded bundle differs from input")
	}
}

func TestValidateFrameRejectsMalformed(t *testing.T) {
	good := fixedBundle(t).Frames[0]
	tests := []struct {
		name  string
		frame *pb.Frame
	}{
		{name: "nil frame", frame: nil},
		{name: "nil header", frame: &pb.Frame{Payload: []byte{1}}},
		{
			name: "wrong version",
			frame: &pb.Frame{Header: &pb.FrameHeader{
				Version: 99, Type: pb.FrameType_FRAME_TYPE_CONTROL,
				Priority: pb.FramePriority_FRAME_PRIORITY_P0,
			}},
		},
		{
			name: "unspecified type",
			frame: &pb.Frame{Header: &pb.FrameHeader{
				Version: FrameVersion, Priority: pb.FramePriority_FRAME_PRIORITY_P0,
			}},
		},
		{
			name: "unspecified priority",
			frame: &pb.Frame{Header: &pb.FrameHeader{
				Version: FrameVersion, Type: pb.FrameType_FRAME_TYPE_CONTROL,
			}},
		},
		{
			name: "payload size mismatch",
			frame: &pb.Frame{
				Header: &pb.FrameHeader{
					Version: FrameVersion, Type: pb.FrameType_FRAME_TYPE_CONTROL,
					Priority: pb.FramePriority_FRAME_PRIORITY_P0, PayloadSize: 10,
				},
				Payload: []byte{1, 2, 3},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateFrame(tt.frame)
			if !errors.Is(err, ErrInvalidFrame) {
				t.Fatalf("want ErrInvalidFrame, got %v", err)
			}
		})
	}
	if err := ValidateFrame(good); err != nil {
		t.Fatalf("good frame rejected: %v", err)
	}
}

func FuzzDecodeFrameBundle(f *testing.F) {
	if golden, err := os.ReadFile(filepath.Join("testdata", "frame_bundle.golden.bin")); err == nil {
		f.Add(golden)
	}
	f.Add([]byte{})
	f.Add([]byte{0xff, 0x01, 0x02})

	f.Fuzz(func(t *testing.T, data []byte) {
		b, err := DecodeFrameBundle(data)
		if err != nil {
			return
		}
		// Any bundle accepted by the decoder must re-encode without error.
		if _, err := EncodeFrameBundle(b); err != nil {
			t.Fatalf("accepted bundle failed re-encode: %v", err)
		}
	})
}
