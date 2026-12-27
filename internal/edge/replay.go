package edge

import (
	"crypto/sha256"
	"encoding/binary"
	"sync"
	"time"
)

const (
	bloomBits   = 1 << 20
	bloomHashes = 4
	replaySlot  = 60 * time.Second
)

type bloomFilter struct {
	bits []uint64
}

func newBloomFilter() *bloomFilter {
	return &bloomFilter{bits: make([]uint64, bloomBits/64)}
}

func (b *bloomFilter) positions(key string) [bloomHashes]uint64 {
	sum := sha256.Sum256([]byte(key))
	var out [bloomHashes]uint64
	h1 := binary.BigEndian.Uint64(sum[0:8])
	h2 := binary.BigEndian.Uint64(sum[8:16]) | 1
	for i := 0; i < bloomHashes; i++ {
		out[i] = (h1 + uint64(i)*h2) % bloomBits
	}
	return out
}

func (b *bloomFilter) test(key string) bool {
	for _, p := range b.positions(key) {
		if b.bits[p/64]&(1<<(p%64)) == 0 {
			return false
		}
	}
	return true
}

func (b *bloomFilter) add(key string) {
	for _, p := range b.positions(key) {
		b.bits[p/64] |= 1 << (p % 64)
	}
}

// replayGuard is a rotating in-memory Bloom filter. Tokens seen in the
// current or previous 60-second slot are rejected.
type replayGuard struct {
	mu      sync.Mutex
	now     func() time.Time
	buckets map[int64]*bloomFilter
}

func newReplayGuard() *replayGuard {
	return &replayGuard{now: time.Now, buckets: make(map[int64]*bloomFilter)}
}

// Seen reports whether key was already recorded and records it if not.
func (r *replayGuard) Seen(key string) bool {
	if key == "" {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	slice := r.now().Unix() / int64(replaySlot/time.Second)
	cur := r.buckets[slice]
	if cur == nil {
		cur = newBloomFilter()
		r.buckets[slice] = cur
	}
	prev := r.buckets[slice-1]
	if cur.test(key) || (prev != nil && prev.test(key)) {
		return true
	}
	cur.add(key)
	for k := range r.buckets {
		if k < slice-2 {
			delete(r.buckets, k)
		}
	}
	return false
}
