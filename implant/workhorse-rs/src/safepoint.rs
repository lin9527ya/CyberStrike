//! Sleep safe-point gate and three-tier adaptive sleep state machine.
//!
//! L1 Active: zero-duration / active dispatch loop; no cloak.
//! L2 Light: short sleeps or active work; sensitive heap stays sealed but code
//! page/protection transitions are skipped (avoids mprotect/VirtualProtect
//! storms on interactive or high-throughput sessions).
//! L3 Deep: long quiescent sleep (>= 5s, no running/queued tasks, no active
//! streams, no worker guards); code-region cloak and secret-page protection
//! are allowed only after a bounded cooperative quiescence check.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

pub const DEEP_SLEEP_MIN: Duration = Duration::from_secs(5);
pub const QUIESCE_WAIT: Duration = Duration::from_millis(50);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SleepTier {
    Active,
    Light,
    Deep,
}

impl SleepTier {
    pub fn as_str(self) -> &'static str {
        match self {
            SleepTier::Active => "L1_active",
            SleepTier::Light => "L2_light",
            SleepTier::Deep => "L3_deep",
        }
    }
}

static ACTIVE_WORKERS: AtomicUsize = AtomicUsize::new(0);
static SLEEP_PENDING: AtomicBool = AtomicBool::new(false);
static DEEP_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Dropping the guard marks one cooperative capability worker as finished.
pub struct WorkerGuard;

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        ACTIVE_WORKERS.fetch_sub(1, Ordering::SeqCst);
    }
}

pub fn worker_enter() -> WorkerGuard {
    ACTIVE_WORKERS.fetch_add(1, Ordering::SeqCst);
    WorkerGuard
}

pub fn active_workers() -> usize {
    ACTIVE_WORKERS.load(Ordering::SeqCst)
}

pub fn deep_active() -> bool {
    DEEP_ACTIVE.load(Ordering::SeqCst)
}

#[allow(dead_code)]
pub fn sleep_pending() -> bool {
    SLEEP_PENDING.load(Ordering::SeqCst)
}

/// Pure tier classification used both at runtime and in tests.
pub fn classify(
    duration: Duration,
    active_tasks: bool,
    active_streams: bool,
    workers: usize,
) -> (SleepTier, &'static str) {
    if duration.is_zero() {
        (SleepTier::Active, "zero duration")
    } else if active_tasks || active_streams {
        (SleepTier::Light, "active work")
    } else if workers > 0 {
        (SleepTier::Light, "workers active")
    } else if duration < DEEP_SLEEP_MIN {
        (SleepTier::Light, "short sleep")
    } else {
        (SleepTier::Deep, "quiescent deep sleep")
    }
}

/// Permission to proceed through one idle sleep. Holding a Deep permit keeps
/// `deep_active` true until dropped.
#[derive(Debug)]
pub struct SleepPermit {
    tier: SleepTier,
    reason: &'static str,
    deep: bool,
}

impl SleepPermit {
    pub fn tier(&self) -> SleepTier {
        self.tier
    }
    pub fn is_deep(&self) -> bool {
        self.deep
    }
    pub fn reason(&self) -> &'static str {
        self.reason
    }
}

impl Drop for SleepPermit {
    fn drop(&mut self) {
        if self.deep {
            DEEP_ACTIVE.store(false, Ordering::SeqCst);
            SLEEP_PENDING.store(false, Ordering::SeqCst);
        }
    }
}

pub fn begin_sleep(duration: Duration, active_tasks: bool, active_streams: bool) -> SleepPermit {
    begin_sleep_with(
        duration,
        active_tasks,
        active_streams,
        active_workers,
        QUIESCE_WAIT,
    )
}

pub(crate) fn begin_sleep_with<F: Fn() -> usize>(
    duration: Duration,
    active_tasks: bool,
    active_streams: bool,
    workers: F,
    wait: Duration,
) -> SleepPermit {
    let (tier0, reason) = classify(duration, active_tasks, active_streams, workers());
    if tier0 != SleepTier::Deep {
        return SleepPermit { tier: tier0, reason, deep: false };
    }
    if DEEP_ACTIVE.load(Ordering::SeqCst) {
        return SleepPermit { tier: SleepTier::Light, reason: "deep sleep already active", deep: false };
    }
    SLEEP_PENDING.store(true, Ordering::SeqCst);
    let deadline = Instant::now() + wait;
    loop {
        if workers() == 0 && !DEEP_ACTIVE.load(Ordering::SeqCst) {
            break;
        }
        if wait.is_zero() || Instant::now() >= deadline {
            SLEEP_PENDING.store(false, Ordering::SeqCst);
            return SleepPermit { tier: SleepTier::Light, reason: "safepoint timeout", deep: false };
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    DEEP_ACTIVE.store(true, Ordering::SeqCst);
    SLEEP_PENDING.store(false, Ordering::SeqCst);
    SleepPermit { tier: SleepTier::Deep, reason: "quiescent deep sleep", deep: true }
}
