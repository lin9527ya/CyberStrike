//! Telemetry frame builder aligned with Go Workhorse telemetry.go. The gateway
//! stores the JSON snapshot as an untrusted observation; it never mutates
//! canonical entities directly.

use serde::Serialize;

use crate::pb;
use crate::wire;

pub const TELEMETRY_INTERVAL_SECS: u64 = 15 * 60;

#[derive(Debug, Clone, Serialize)]
pub struct TelemetrySnapshot {
    pub uptime_sec: i64,
    pub sleep_sec: u32,
    pub jitter_pct: u32,
    pub key_epoch: u32,
    pub poll_count: u64,
    pub tasks_completed: u64,
    pub tasks_failed: u64,
    pub tasks_running: usize,
    pub tasks_queued: usize,
    pub blob_pending: bool,
    pub pivots_active: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub traffic_blob_kbps: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub traffic_tasks_per_min: Option<u32>,
    pub interactive_boost: bool,
    /// Async BOF job summaries (state/output_bytes/deadline_at_ms/error) used
    /// by the server for automatic job reconciliation. Empty unless jobs exist.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub bof_jobs: Vec<serde_json::Value>,
}

pub fn build_telemetry_frame(snap: &TelemetrySnapshot) -> Result<pb::Frame, String> {
    let payload = serde_json::to_vec(snap).map_err(|e| format!("telemetry encode: {e}"))?;
    Ok(wire::make_frame(
        pb::FrameType::Telemetry,
        pb::FramePriority::TaskResult,
        0,
        "",
        payload,
    ))
}
