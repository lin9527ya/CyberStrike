//! Zero-surface stubs replacing Pivot/Relay engines in the Ghost profile
//! (mirrors Go relay_ghost.go / p2p_ghost.go / build tag `ghost`).

use std::sync::Arc;

use crate::pb;

pub struct PivotManager;

impl PivotManager {
    pub fn new() -> Self {
        Self
    }
    pub fn handle_frame(self: &Arc<Self>, _frame: pb::Frame) {}
    pub fn drain_outbound(&self, _max_frames: usize, _max_bytes: usize) -> Vec<pb::Frame> {
        Vec::new()
    }
    pub fn active(&self) -> usize {
        0
    }
    pub fn pty_active(&self) -> usize {
        0
    }
    pub fn pending(&self) -> bool {
        false
    }
    pub fn close_all(&self) {}
}

pub struct RelayManager;

impl RelayManager {
    pub fn new() -> Self {
        Self
    }
    pub fn handle_frame(&self, _frame: pb::Frame) {}
    pub fn drain_outbound(&self, _max_frames: usize, _max_bytes: usize) -> Vec<pb::Frame> {
        Vec::new()
    }
    pub fn busy(&self) -> bool {
        false
    }
    pub fn close_all(&self) {}
}
