// Package transfer contains the M2 chunk-resume helpers: a bitmap SACK /
// selective acknowledgement tracker that survives out-of-order delivery and
// process restarts, independent of transport.
package transfer

import (
	"encoding/base64"
	"errors"
	"sort"
)

// SACK is a fixed-size chunk acknowledgement bitmap.
type SACK struct {
	ChunkSize int64
	Total     int
	bits      []byte
}

func NewSACK(total int, chunkSize int64) (*SACK, error) {
	if total < 0 || chunkSize <= 0 {
		return nil, errors.New("transfer: invalid SACK dimensions")
	}
	return &SACK{ChunkSize: chunkSize, Total: total, bits: make([]byte, (total+7)/8)}, nil
}

func (s *SACK) valid(i int) bool { return s != nil && i >= 0 && i < s.Total }

// Set records chunk i as acknowledged. It returns true when the bit changed.
func (s *SACK) Set(i int) bool {
	if !s.valid(i) {
		return false
	}
	mask := byte(1 << uint(i%8))
	if s.bits[i/8]&mask != 0 {
		return false
	}
	s.bits[i/8] |= mask
	return true
}

func (s *SACK) Has(i int) bool {
	if !s.valid(i) {
		return false
	}
	return s.bits[i/8]&byte(1<<uint(i%8)) != 0
}

// MarkPrefix marks all chunks before offset as acknowledged (used when
// migrating a legacy offset-only resume state).
func (s *SACK) MarkPrefix(offset int64) {
	if offset <= 0 {
		return
	}
	limit := int(offset / s.ChunkSize)
	if offset%s.ChunkSize != 0 {
		limit++
	}
	if limit > s.Total {
		limit = s.Total
	}
	for i := 0; i < limit; i++ {
		s.Set(i)
	}
}

func (s *SACK) Missing() []int {
	if s == nil {
		return nil
	}
	var out []int
	for i := 0; i < s.Total; i++ {
		if !s.Has(i) {
			out = append(out, i)
		}
	}
	return out
}

func (s *SACK) Complete() bool {
	if s == nil {
		return false
	}
	for i := 0; i < s.Total; i++ {
		if !s.Has(i) {
			return false
		}
	}
	return true
}

// PrefixChunks returns the number of contiguous acknowledged chunks from 0.
func (s *SACK) PrefixChunks() int {
	n := 0
	for i := 0; i < s.Total; i++ {
		if !s.Has(i) {
			break
		}
		n++
	}
	return n
}

// Ranges returns inclusive-exclusive ranges of acknowledged chunks. It is the
// compact wire form for a SACK bitmap (e.g. [[0,2],[4,5]] for {0,1,4}).
func (s *SACK) Ranges() [][2]int {
	var out [][2]int
	if s == nil {
		return out
	}
	start := -1
	for i := 0; i <= s.Total; i++ {
		present := i < s.Total && s.Has(i)
		if present && start < 0 {
			start = i
		}
		if !present && start >= 0 {
			out = append(out, [2]int{start, i})
			start = -1
		}
	}
	return out
}

// SACKFromRanges reconstructs a bitmap from range pairs.
func SACKFromRanges(total int, chunkSize int64, ranges [][2]int) (*SACK, error) {
	s, err := NewSACK(total, chunkSize)
	if err != nil {
		return nil, err
	}
	for _, rg := range ranges {
		start, end := rg[0], rg[1]
		if start < 0 || end < start || end > total {
			return nil, errors.New("transfer: SACK range out of bounds")
		}
		for i := start; i < end; i++ {
			s.Set(i)
		}
	}
	return s, nil
}

// Encode serializes the bitmap as base64 (suitable for the resume state JSON).
func (s *SACK) Encode() string {
	if s == nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(s.bits)
}

// Bytes returns a copy of the raw bitmap: bit i (LSB-first within each byte)
// is set when chunk i is acknowledged. This is the wire form carried in
// BlobAck.sack_bitmap / BlobInitAck.sack_bitmap and stored in checkpoints.
func (s *SACK) Bytes() []byte {
	if s == nil {
		return nil
	}
	return append([]byte(nil), s.bits...)
}

// SACKFromBytes restores a bitmap from the raw wire form.
func SACKFromBytes(total int, chunkSize int64, raw []byte) (*SACK, error) {
	s, err := NewSACK(total, chunkSize)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return s, nil
	}
	if len(raw) != len(s.bits) {
		return nil, errors.New("transfer: SACK bitmap length mismatch")
	}
	copy(s.bits, raw)
	return s, nil
}

// DecodeSACK restores a bitmap from state JSON, validating dimensions.
func DecodeSACK(total int, chunkSize int64, encoded string) (*SACK, error) {
	s, err := NewSACK(total, chunkSize)
	if err != nil {
		return nil, err
	}
	if encoded == "" {
		return s, nil
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	if len(raw) != len(s.bits) {
		return nil, errors.New("transfer: SACK bitmap length mismatch")
	}
	copy(s.bits, raw)
	return s, nil
}

// MissingRanges compresses missing chunk indices into ranges.
func (s *SACK) MissingRanges() [][2]int {
	var out [][2]int
	missing := s.Missing()
	sort.Ints(missing)
	for i := 0; i < len(missing); {
		start := missing[i]
		end := start + 1
		for i+1 < len(missing) && missing[i+1] == end {
			end++
			i++
		}
		out = append(out, [2]int{start, end})
		i++
	}
	return out
}
