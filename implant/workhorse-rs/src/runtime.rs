use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::{mpsc, oneshot, Notify};

use crate::capability;
use crate::pb;
use crate::ratelimit::TaskStartLimiter;

const RING_LIMIT: usize = 128;
const RING_BYTE_BUDGET: usize = 16 << 20;
const EVICTED_LIMIT: usize = 256;
const CANCELLED_LIMIT: usize = 256;
const QUEUE_LIMIT: usize = 32;
const HARD_TIMEOUT_CAP_SECS: u64 = 30 * 60;

#[derive(Debug, Clone)]
pub struct CompletedTask {
    pub task_id: String,
    pub result: pb::TaskResult,
}

#[derive(Default)]
pub struct RingCache {
    order: VecDeque<String>,
    map: HashMap<String, pb::TaskResult>,
    bytes: usize,
    evicted_order: VecDeque<String>,
    evicted: HashSet<String>,
}

impl RingCache {
    pub fn get(&self, task_id: &str) -> Option<pb::TaskResult> {
        self.map.get(task_id).cloned()
    }

    pub fn put(&mut self, res: pb::TaskResult) {
        if res.task_id.is_empty() {
            return;
        }
        let id = res.task_id.clone();
        let new_size = res.payload.len() + res.detail.len();
        if let Some(old) = self.map.get(&id).cloned() {
            self.bytes = self.bytes.saturating_sub(old.payload.len() + old.detail.len());
            self.bytes += new_size;
            self.map.insert(id.clone(), res);
            self.forget_evicted(&id);
            return;
        }
        self.order.push_back(id.clone());
        self.map.insert(id.clone(), res);
        self.bytes += new_size;
        self.forget_evicted(&id);
        while self.order.len() > 1 && (self.order.len() > RING_LIMIT || self.bytes > RING_BYTE_BUDGET) {
            if let Some(evict) = self.order.pop_front() {
                if let Some(old) = self.map.remove(&evict) {
                    self.bytes = self.bytes.saturating_sub(old.payload.len() + old.detail.len());
                }
                self.remember_evicted(&evict);
            }
        }
    }

    fn remember_evicted(&mut self, task_id: &str) {
        if task_id.is_empty() || !self.evicted.insert(task_id.to_string()) {
            return;
        }
        if self.evicted_order.len() >= EVICTED_LIMIT {
            if let Some(old) = self.evicted_order.pop_front() {
                self.evicted.remove(&old);
            }
        }
        self.evicted_order.push_back(task_id.to_string());
    }

    fn forget_evicted(&mut self, task_id: &str) {
        if self.evicted.remove(task_id) {
            self.evicted_order.retain(|id| id != task_id);
        }
    }

    pub fn probe(&self, task_id: &str) -> (Option<pb::TaskResult>, bool) {
        if let Some(res) = self.map.get(task_id) {
            (Some(res.clone()), false)
        } else {
            (None, self.evicted.contains(task_id))
        }
    }
}

#[derive(Default)]
struct BoundedSet {
    order: VecDeque<String>,
    set: HashSet<String>,
}

impl BoundedSet {
    fn add(&mut self, id: &str) {
        if id.is_empty() || !self.set.insert(id.to_string()) {
            return;
        }
        if self.order.len() >= CANCELLED_LIMIT {
            if let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
            }
        }
        self.order.push_back(id.to_string());
    }
    fn contains(&self, id: &str) -> bool {
        self.set.contains(id)
    }
    fn remove(&mut self, id: &str) {
        if self.set.remove(id) {
            self.order.retain(|x| x != id);
        }
    }
}

pub enum AcceptOutcome {
    Started,
    Queued,
    Duplicate,
    Cancelled,
    Cached(pb::TaskResult),
    QueueFull(pb::TaskResult),
}

pub struct TaskRuntime {
    running: HashMap<String, oneshot::Sender<()>>,
    queued: VecDeque<pb::TaskDispatch>,
    cancelled: BoundedSet,
    ring: RingCache,
    boosted: HashSet<String>,
    max_workers: usize,
    tx: mpsc::UnboundedSender<CompletedTask>,
    notify: Arc<Notify>,
    start_limiter: TaskStartLimiter,
    tasks_completed: u64,
    tasks_failed: u64,
}

impl TaskRuntime {
    pub fn new(max_workers: usize) -> (Self, mpsc::UnboundedReceiver<CompletedTask>, Arc<Notify>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let notify = Arc::new(Notify::new());
        let rt = Self {
            running: HashMap::new(),
            queued: VecDeque::new(),
            cancelled: BoundedSet::default(),
            ring: RingCache::default(),
            boosted: HashSet::new(),
            max_workers: max_workers.clamp(1, 32),
            tx,
            notify: notify.clone(),
            start_limiter: TaskStartLimiter::new(),
            tasks_completed: 0,
            tasks_failed: 0,
        };
        (rt, rx, notify)
    }

    /// Applies a TrafficPolicy tasks_per_min bound (0 = unlimited).
    pub fn set_tasks_per_min(&mut self, per_min: u32) {
        self.start_limiter.set(per_min);
    }

    /// Returns (running, queued) task counts for telemetry.
    pub fn snapshot(&self) -> (usize, usize) {
        (self.running.len(), self.queued.len())
    }

    /// Returns (completed, failed) cumulative task counts.
    pub fn task_counts(&self) -> (u64, u64) {
        (self.tasks_completed, self.tasks_failed)
    }

    pub fn interactive_boosted(&self) -> bool {
        !self.boosted.is_empty()
    }

    pub fn active(&self) -> bool {
        !self.running.is_empty() || !self.queued.is_empty()
    }

    pub fn cached(&self, task_id: &str) -> Option<pb::TaskResult> {
        self.ring.get(task_id)
    }

    pub fn accept(&mut self, dispatch: pb::TaskDispatch) -> AcceptOutcome {
        let id = dispatch.task_id.clone();
        if self.cancelled.contains(&id) {
            return AcceptOutcome::Cancelled;
        }
        if let Some(cached) = self.ring.get(&id) {
            return AcceptOutcome::Cached(cached);
        }
        if self.running.contains_key(&id) || self.queued.iter().any(|q| q.task_id == id) {
            return AcceptOutcome::Duplicate;
        }
        if self.running.len() < self.max_workers && self.queued.is_empty() {
            self.spawn(dispatch);
            return AcceptOutcome::Started;
        }
        if self.queued.len() >= QUEUE_LIMIT {
            let res = error_result(&id, pb::SemanticErrorCode::Internal, "task queue full");
            return AcceptOutcome::QueueFull(res);
        }
        self.queued.push_back(dispatch);
        AcceptOutcome::Queued
    }

    fn spawn(&mut self, dispatch: pb::TaskDispatch) {
        let id = dispatch.task_id.clone();
        let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
        self.running.insert(id.clone(), cancel_tx);
        if dispatch.interactive_boost {
            self.boosted.insert(id.clone());
        }
        let tx = self.tx.clone();
        let notify = self.notify.clone();
        let (allowed, pace_wait) = self.start_limiter.allow(std::time::Instant::now());
        let pace_wait = if allowed { Duration::ZERO } else { pace_wait };
        tokio::spawn(async move {
            let _safepoint_worker = crate::safepoint::worker_enter();
            let timeout_secs = deadline_secs(&dispatch);
            let mut cancel_rx = cancel_rx;
            if !pace_wait.is_zero() {
                tokio::select! {
                    _ = &mut cancel_rx => {
                        let out = error_result(&id, pb::SemanticErrorCode::Cancelled, "task cancelled");
                        let _ = tx.send(CompletedTask { task_id: id.clone(), result: out });
                        notify.notify_waiters();
                        return;
                    }
                    _ = tokio::time::sleep(pace_wait) => {}
                }
            }
            let fut = capability::execute(&dispatch.capability_id, &dispatch.params);
            let result = tokio::select! {
                _ = cancel_rx => Err(capability::CapError::cancelled("task cancelled")),
                timed = tokio::time::timeout(Duration::from_secs(timeout_secs), fut) => match timed {
                    Ok(r) => r,
                    Err(_) => Err(capability::CapError::timeout("task timed out")),
                },
            };
            let out = match result {
                Ok(cr) => pb::TaskResult {
                    task_id: id.clone(),
                    error_code: pb::SemanticErrorCode::Ok as i32,
                    payload: cr.payload,
                    payload_type: cr.payload_type,
                    result_artifact_id: String::new(),
                    completed_at: Some(crate::capability::now_timestamp()),
                    detail: String::new(),
                },
                Err(e) => error_result(&id, e.code, &e.detail),
            };
            let _ = tx.send(CompletedTask { task_id: id, result: out });
            notify.notify_waiters();
        });
    }

    /// Records one finished task result in the dedupe ring and returns it so
    /// the poll loop can route large results into the blob outbox (inline
    /// `pending` vs FRAME_TYPE_BLOB) mirroring Go's queueResult.
    pub fn on_completed(&mut self, done: CompletedTask) -> Option<pb::TaskResult> {
        self.running.remove(&done.task_id);
        self.boosted.remove(&done.task_id);
        let mut out = None;
        if self.cancelled.contains(&done.task_id) {
            // Operator cancel won: drop the final result.
        } else {
            if done.result.error_code == pb::SemanticErrorCode::Ok as i32 {
                self.tasks_completed += 1;
            } else {
                self.tasks_failed += 1;
            }
            self.ring.put(done.result.clone());
            out = Some(done.result);
        }
        self.pump();
        out
    }

    fn pump(&mut self) {
        while self.running.len() < self.max_workers {
            let Some(next) = self.queued.pop_front() else { break };
            if self.cancelled.contains(&next.task_id) {
                continue;
            }
            self.spawn(next);
        }
    }

    /// CancelTask handling: returns an optional cached result to re-send and an
    /// optional TaskCancelled control reply.
    pub fn cancel(&mut self, task_id: &str) -> (Option<pb::TaskResult>, Option<pb::TaskCancelled>) {
        if let Some(cached) = self.ring.get(task_id) {
            return (Some(cached), None);
        }
        if let Some(cancel) = self.running.remove(task_id) {
            let _ = cancel.send(());
            self.boosted.remove(task_id);
            self.cancelled.add(task_id);
            return (None, Some(pb::TaskCancelled { task_id: task_id.to_string(), cancelled: true }));
        }
        let queued_idx = self.queued.iter().position(|q| q.task_id == task_id);
        if let Some(idx) = queued_idx {
            self.queued.remove(idx);
        }
        self.cancelled.add(task_id);
        (None, Some(pb::TaskCancelled { task_id: task_id.to_string(), cancelled: true }))
    }

    pub fn probe(&self, task_id: &str) -> pb::TaskStateReply {
        if self.running.contains_key(task_id) || self.queued.iter().any(|q| q.task_id == task_id) {
            return pb::TaskStateReply { task_id: task_id.to_string(), state: pb::TargetTaskState::Running as i32, cached_result: None };
        }
        let (cached, evicted) = self.ring.probe(task_id);
        if let Some(res) = cached {
            return pb::TaskStateReply {
                task_id: task_id.to_string(),
                state: pb::TargetTaskState::AlreadyExecuted as i32,
                cached_result: Some(res),
            };
        }
        let state = if evicted { pb::TargetTaskState::UnknownEvicted } else { pb::TargetTaskState::NotReceived };
        pb::TaskStateReply { task_id: task_id.to_string(), state: state as i32, cached_result: None }
    }

    #[cfg(test)]
    pub(crate) fn cached_payload(&self, task_id: &str) -> Option<Vec<u8>> {
        self.ring.map.get(task_id).map(|r| r.payload.clone())
    }

    pub fn abort_all(&mut self) {
        for (_, cancel) in self.running.drain() {
            let _ = cancel.send(());
        }
        self.queued.clear();
        self.boosted.clear();
    }
}

pub fn error_result(task_id: &str, code: pb::SemanticErrorCode, detail: &str) -> pb::TaskResult {
    pb::TaskResult {
        task_id: task_id.to_string(),
        error_code: code as i32,
        payload: Vec::new(),
        payload_type: String::new(),
        result_artifact_id: String::new(),
        completed_at: Some(crate::capability::now_timestamp()),
        detail: detail.to_string(),
    }
}

fn deadline_secs(dispatch: &pb::TaskDispatch) -> u64 {
    if let Some(ts) = dispatch.deadline.as_ref() {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
        let remaining = ts.seconds - now;
        if remaining <= 0 {
            return 1;
        }
        return (remaining as u64).min(HARD_TIMEOUT_CAP_SECS);
    }
    HARD_TIMEOUT_CAP_SECS
}

impl TaskRuntime {
    /// Task ids whose cached result has a non-empty payload, sorted for
    /// deterministic sleep-mask sealing.
    pub(crate) fn ring_ids_with_payload(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .ring
            .map
            .iter()
            .filter(|(_, r)| !r.payload.is_empty())
            .map(|(id, _)| id.clone())
            .collect();
        ids.sort();
        ids
    }

    /// Atomically replaces payloads of the listed ring entries with the
    /// closure output. All transformations are computed before any payload is
    /// replaced; on error the ring and previously prepared outputs are zeroed.
    pub(crate) fn map_ring_payloads_for(
        &mut self,
        ids: &[String],
        mut f: impl FnMut(&str, &[u8]) -> Result<Vec<u8>, String>,
    ) -> Result<(), String> {
        let mut updates: Vec<(String, Vec<u8>)> = Vec::new();
        for id in ids {
            let Some(res) = self.ring.map.get(id) else { continue };
            if res.payload.is_empty() {
                continue;
            }
            match f(id, &res.payload) {
                Ok(new_payload) => updates.push((id.clone(), new_payload)),
                Err(e) => {
                    for (_, mut b) in updates {
                        crate::stealth::zeroize(&mut b);
                    }
                    return Err(e);
                }
            }
        }
        for (id, new_payload) in updates {
            if let Some(res) = self.ring.map.get_mut(&id) {
                crate::stealth::zeroize(&mut res.payload);
                res.payload = new_payload;
            }
        }
        Ok(())
    }
}
