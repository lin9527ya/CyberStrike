//! Task start token-bucket rate limiter matching Go Workhorse
//! `taskStartLimiter`: burst of one, then evenly spaced starts at
//! `tasks_per_min`. Zero disables pacing.

use std::time::{Duration, Instant};

#[derive(Debug)]
pub struct TaskStartLimiter {
    per_min: u32,
    tokens: f64,
    last: Instant,
}

impl Default for TaskStartLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl TaskStartLimiter {
    pub fn new() -> Self {
        Self { per_min: 0, tokens: 1.0, last: Instant::now() }
    }

    pub fn set(&mut self, per_min: u32) {
        self.per_min = per_min;
        self.tokens = 1.0;
        self.last = Instant::now();
    }

    pub fn per_min(&self) -> u32 {
        self.per_min
    }

    /// Returns (allowed, wait) where wait is how long until the next token.
    pub fn allow(&mut self, now: Instant) -> (bool, Duration) {
        if self.per_min == 0 {
            return (true, Duration::ZERO);
        }
        let rate = self.per_min as f64 / 60.0;
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * rate).min(1.0);
            self.last = now;
        }
        if self.tokens >= 1.0 - 1e-9 {
            self.tokens = (self.tokens - 1.0).max(0.0);
            return (true, Duration::ZERO);
        }
        let wait_sec = ((1.0 - self.tokens) / rate).max(0.01);
        (false, Duration::from_secs_f64(wait_sec))
    }
}
