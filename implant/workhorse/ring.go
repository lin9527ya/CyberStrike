package main

import (
	"sync"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

// executedRing is the minimal implant-side at-most-once dedupe cache.
//
// It also remembers recently evicted task IDs for a bounded window so a
// Teamserver ProbeTaskState can tell "never received" apart from "executed
// but no longer cached" (UNKNOWN_EVICTED) without re-executing anything.
// ringByteBudget bounds the payload bytes retained by the executed ring so a
// session that streams many large results cannot grow memory without bound.
// Oldest entries are evicted into the same evicted-ID window used by probes.
const ringByteBudget = 64 << 20

type executedRing struct {
	mu        sync.Mutex
	limit     int
	byteLimit int
	bytes     int
	order     []string
	m         map[string]*pb.TaskResult
	evLimit   int
	evOrder   []string
	evicted   map[string]struct{}
}

func newExecutedRing(limit int) *executedRing {
	if limit <= 0 {
		limit = 128
	}
	return &executedRing{
		limit:     limit,
		byteLimit: ringByteBudget,
		m:         make(map[string]*pb.TaskResult),
		evLimit:   limit * 2,
		evicted:   make(map[string]struct{}),
	}
}

func (r *executedRing) Get(taskID string) *pb.TaskResult {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.m[taskID]
}

func resultSize(res *pb.TaskResult) int {
	if res == nil {
		return 0
	}
	return len(res.GetPayload()) + len(res.GetDetail())
}

func (r *executedRing) Put(res *pb.TaskResult) {
	if res == nil || res.GetTaskId() == "" {
		return
	}
	id := res.GetTaskId()
	r.mu.Lock()
	defer r.mu.Unlock()
	if old, exists := r.m[id]; exists {
		r.bytes += resultSize(res) - resultSize(old)
		if r.bytes < 0 {
			r.bytes = 0
		}
		r.m[id] = res
		r.forgetEvictedLocked(id)
		return
	}
	r.order = append(r.order, id)
	r.m[id] = res
	r.bytes += resultSize(res)
	r.forgetEvictedLocked(id)
	for len(r.order) > 1 && (len(r.order) > r.limit || (r.byteLimit > 0 && r.bytes > r.byteLimit)) {
		evict := r.order[0]
		r.order = r.order[1:]
		if old := r.m[evict]; old != nil {
			r.bytes -= resultSize(old)
			if r.bytes < 0 {
				r.bytes = 0
			}
		}
		delete(r.m, evict)
		r.rememberEvictedLocked(evict)
	}
}

// Probe reports the cached result for taskID, or whether the id was executed
// and later evicted from the ring.
func (r *executedRing) Probe(taskID string) (*pb.TaskResult, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if res, ok := r.m[taskID]; ok {
		return res, false
	}
	_, evicted := r.evicted[taskID]
	return nil, evicted
}

func (r *executedRing) rememberEvictedLocked(taskID string) {
	if taskID == "" {
		return
	}
	if _, exists := r.evicted[taskID]; exists {
		return
	}
	if len(r.evOrder) >= r.evLimit {
		delete(r.evicted, r.evOrder[0])
		r.evOrder = r.evOrder[1:]
	}
	r.evOrder = append(r.evOrder, taskID)
	r.evicted[taskID] = struct{}{}
}

func (r *executedRing) forgetEvictedLocked(taskID string) {
	if _, exists := r.evicted[taskID]; !exists {
		return
	}
	delete(r.evicted, taskID)
	for i, id := range r.evOrder {
		if id == taskID {
			r.evOrder = append(r.evOrder[:i], r.evOrder[i+1:]...)
			break
		}
	}
}
