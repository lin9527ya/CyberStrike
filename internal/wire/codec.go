// Package wire contains deterministic encoding and structural validation for
// the L3 frame layer. Cryptography (L2) and carrier shaping (L1) live in their
// own packages and are intentionally not implemented here.
package wire

import (
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

const (
	// FrameVersion is the only L3 frame version understood by this package.
	FrameVersion uint32 = 1
	// BundleVersion is the only FrameBundle version understood here.
	BundleVersion uint32 = 1
)

// ErrInvalidFrame marks a structural contract violation.
var ErrInvalidFrame = errors.New("wire: invalid frame")

// MarshalDeterministic encodes a protobuf message with deterministic field
// order so equal facts produce byte-identical payloads.
func MarshalDeterministic(m proto.Message) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil message", ErrInvalidFrame)
	}
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("wire: marshal: %w", err)
	}
	return b, nil
}

// EncodeFrameBundle validates and deterministically serializes a bundle.
func EncodeFrameBundle(b *pb.FrameBundle) ([]byte, error) {
	if err := ValidateFrameBundle(b); err != nil {
		return nil, err
	}
	return MarshalDeterministic(b)
}

// DecodeFrameBundle parses and validates a bundle.
func DecodeFrameBundle(data []byte) (*pb.FrameBundle, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("%w: empty bundle", ErrInvalidFrame)
	}
	var b pb.FrameBundle
	if err := proto.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("wire: unmarshal: %w", err)
	}
	if err := ValidateFrameBundle(&b); err != nil {
		return nil, err
	}
	return &b, nil
}

// ValidateFrameBundle checks bundle-level invariants.
func ValidateFrameBundle(b *pb.FrameBundle) error {
	if b == nil {
		return fmt.Errorf("%w: nil bundle", ErrInvalidFrame)
	}
	if b.GetVersion() != BundleVersion {
		return fmt.Errorf("%w: bundle version %d (want %d)", ErrInvalidFrame, b.GetVersion(), BundleVersion)
	}
	for i, f := range b.GetFrames() {
		if err := ValidateFrame(f); err != nil {
			return fmt.Errorf("wire: frame[%d]: %w", i, err)
		}
	}
	return nil
}

// ValidateFrame checks the header fields and the declared payload_length.
func ValidateFrame(f *pb.Frame) error {
	if f == nil {
		return fmt.Errorf("%w: nil frame", ErrInvalidFrame)
	}
	h := f.GetHeader()
	if h == nil {
		return fmt.Errorf("%w: nil header", ErrInvalidFrame)
	}
	if h.GetVersion() != FrameVersion {
		return fmt.Errorf("%w: frame version %d (want %d)", ErrInvalidFrame, h.GetVersion(), FrameVersion)
	}
	if h.GetType() == pb.FrameType_FRAME_TYPE_UNSPECIFIED {
		return fmt.Errorf("%w: unspecified frame type", ErrInvalidFrame)
	}
	if h.GetPriority() == pb.FramePriority_FRAME_PRIORITY_UNSPECIFIED {
		return fmt.Errorf("%w: unspecified frame priority", ErrInvalidFrame)
	}
	if h.GetPayloadSize() != uint32(len(f.GetPayload())) {
		return fmt.Errorf("%w: payload_size %d != payload length %d", ErrInvalidFrame, h.GetPayloadSize(), len(f.GetPayload()))
	}
	return nil
}
