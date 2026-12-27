package main

import (
	"sync"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

// executedRing is the minimal implant-side at-most-once dedupe cache.
type executedRing struct {
	mu    sync.Mutex
	limit int
	order []string
	m     map[string]*pb.TaskResult
}

func newExecutedRing(limit int) *executedRing {
	if limit <= 0 {
		limit = 128
	}
	return &executedRing{limit: limit, m: make(map[string]*pb.TaskResult)}
}

func (r *executedRing) Get(taskID string) *pb.TaskResult {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.m[taskID]
}

func (r *executedRing) Put(res *pb.TaskResult) {
	if res == nil || res.GetTaskId() == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.m[res.GetTaskId()]; exists {
		r.m[res.GetTaskId()] = res
		return
	}
	if len(r.order) >= r.limit {
		evict := r.order[0]
		r.order = r.order[1:]
		delete(r.m, evict)
	}
	r.order = append(r.order, res.GetTaskId())
	r.m[res.GetTaskId()] = res
}
