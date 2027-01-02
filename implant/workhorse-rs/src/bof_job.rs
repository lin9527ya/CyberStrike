//! Asynchronous isolated COFF BOF jobs (linux.bof_async).
//!
//! Each job runs the existing BOF helper binary in streaming mode
//! (`CS_WORKHORSE_BOF_HELPER=1` + `CS_WORKHORSE_BOF_STREAM=1`) so long-running
//! sensor BOFs do not occupy a Workhorse task worker, can stream Beacon output
//! incrementally via poll offsets, and can be stopped or timed out by killing
//! the isolated child process.

use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::Notify;

use rand::RngCore;
use serde_json::{json, Value};

use crate::bof::{bof_load_args, bof_load_data, encode_helper_request};
use crate::capability::{struct_result, CapError, CapResult, Params};
use crate::pb;

const HELPER_ENV: &str = "CS_WORKHORSE_BOF_HELPER";
const STREAM_ENV: &str = "CS_WORKHORSE_BOF_STREAM";

const MIN_LIFETIME_MS: i64 = 1_000;
const DEFAULT_LIFETIME_MS: i64 = 300_000;
const MAX_LIFETIME_MS: i64 = 1_800_000;
const MAX_OUTPUT_BYTES: usize = 1 << 20;
const MAX_ACTIVE_JOBS: usize = 8;
const MAX_RETAINED_JOBS: usize = 32;
const MAX_STDERR_BYTES: usize = 8 << 10;

struct JobState {
    job_id: String,
    entry: String,
    state: &'static str,
    started_at_ms: i64,
    updated_at_ms: i64,
    finished_at_ms: Option<i64>,
    deadline_at_ms: i64,
    output: Vec<u8>,
    truncated: bool,
    return_value: Option<u64>,
    error: String,
    exit_code: Option<i32>,
}

struct BofJob {
    id: String,
    state: Arc<Mutex<JobState>>,
    stop_tx: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
}

static JOBS: OnceLock<Mutex<Vec<Arc<BofJob>>>> = OnceLock::new();
static WAKE: OnceLock<Mutex<Option<Arc<Notify>>>> = OnceLock::new();

fn jobs() -> &'static Mutex<Vec<Arc<BofJob>>> {
    JOBS.get_or_init(|| Mutex::new(Vec::new()))
}

/// Register the main loop's wake notifier so terminal async BOF state changes
/// can wake an idle sleep immediately (event-driven telemetry/result flush).
pub(crate) fn set_wake_notify(notify: Arc<Notify>) {
    let cell = WAKE.get_or_init(|| Mutex::new(None));
    *cell.lock().unwrap() = Some(notify);
}

fn wake_main() {
    if let Some(cell) = WAKE.get() {
        if let Ok(guard) = cell.lock() {
            if let Some(notify) = guard.as_ref() {
                notify.notify_waiters();
            }
        }
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn new_job_id() -> String {
    let mut bytes = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!("bofjob-{}", hex::encode(bytes))
}

fn valid_job_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

fn find_job(id: &str) -> Option<Arc<BofJob>> {
    let list = jobs().lock().unwrap();
    list.iter().find(|j| j.id == id).cloned()
}

fn prune_finished() {
    let mut list = jobs().lock().unwrap();
    let mut finished = list
        .iter()
        .filter(|j| j.state.lock().unwrap().state != "RUNNING")
        .count();
    let mut i = 0;
    while finished > MAX_RETAINED_JOBS && i < list.len() {
        if list[i].state.lock().unwrap().state != "RUNNING" {
            list.remove(i);
            finished -= 1;
        } else {
            i += 1;
        }
    }
}

fn active_jobs() -> usize {
    let list = jobs().lock().unwrap();
    list.iter()
        .filter(|j| j.state.lock().unwrap().state == "RUNNING")
        .count()
}

fn append_output(st: &mut JobState, bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    let remaining = MAX_OUTPUT_BYTES.saturating_sub(st.output.len());
    if remaining == 0 {
        st.truncated = true;
        return;
    }
    let take = remaining.min(bytes.len());
    st.output.extend_from_slice(&bytes[..take]);
    if take < bytes.len() {
        st.truncated = true;
    }
}

fn snapshot_value(job: &Arc<BofJob>, action: &str, offset: usize) -> Value {
    let st = job.state.lock().unwrap();
    let offset = offset.min(st.output.len());
    let output = String::from_utf8_lossy(&st.output[offset..]).into_owned();
    let mut obj = json!({
        "supported": true,
        "action": action,
        "job_id": st.job_id,
        "entry": st.entry,
        "state": st.state,
        "output": output,
        "offset": offset,
        "next_offset": st.output.len(),
        "output_bytes": st.output.len(),
        "truncated": st.truncated,
        "started_at_ms": st.started_at_ms,
        "updated_at_ms": st.updated_at_ms,
        "deadline_at_ms": st.deadline_at_ms,
    });
    if let Some(v) = st.return_value {
        obj["return_value"] = json!(v);
    }
    if let Some(code) = st.exit_code {
        obj["exit_code"] = json!(code);
    }
    if !st.error.is_empty() {
        obj["error"] = json!(st.error);
    }
    if let Some(finished) = st.finished_at_ms {
        obj["finished_at_ms"] = json!(finished);
    }
    obj
}

fn summary_value(job: &Arc<BofJob>) -> Value {
    let st = job.state.lock().unwrap();
    let mut obj = json!({
        "job_id": st.job_id,
        "entry": st.entry,
        "state": st.state,
        "started_at_ms": st.started_at_ms,
        "updated_at_ms": st.updated_at_ms,
        "deadline_at_ms": st.deadline_at_ms,
        "output_bytes": st.output.len(),
        "truncated": st.truncated,
    });
    if let Some(v) = st.return_value {
        obj["return_value"] = json!(v);
    }
    if let Some(code) = st.exit_code {
        obj["exit_code"] = json!(code);
    }
    if !st.error.is_empty() {
        obj["error"] = json!(st.error);
    }
    if let Some(finished) = st.finished_at_ms {
        obj["finished_at_ms"] = json!(finished);
    }
    obj
}

fn reject_present(p: &Params, keys: &[&str]) -> Result<(), CapError> {
    for key in keys {
        if p.raw(key).is_some() {
            return Err(CapError::invalid(format!(
                "param {key:?} is not valid for this action"
            )));
        }
    }
    Ok(())
}

fn validate_entry(raw: &str) -> Result<String, CapError> {
    let entry = raw.trim();
    let entry = if entry.is_empty() { "go" } else { entry };
    if entry.len() > 128 {
        return Err(CapError::invalid("entry exceeds 128 bytes"));
    }
    if !entry
        .chars()
        .all(|c| c == '_' || c == '.' || c == '@' || c == '-' || c.is_ascii_alphanumeric())
    {
        return Err(CapError::invalid("entry contains invalid characters"));
    }
    Ok(entry.to_string())
}

async fn read_output_lines<R: tokio::io::AsyncRead + Unpin>(reader: R, state: Arc<Mutex<JobState>>) {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let mut lines = BufReader::new(reader).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        if line.is_empty() {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        match v.get("type").and_then(|t| t.as_str()) {
            Some("output") => {
                let text = v.get("text").and_then(|t| t.as_str()).unwrap_or("");
                let mut st = state.lock().unwrap();
                append_output(&mut st, text.as_bytes());
                st.updated_at_ms = now_ms();
            }
            Some("done") => {
                let mut finished = false;
                {
                    let mut st = state.lock().unwrap();
                    if st.state == "RUNNING" {
                        let ok = v.get("ok").and_then(|x| x.as_bool()).unwrap_or(false);
                        if ok {
                            st.state = "COMPLETED";
                            st.return_value = v.get("return_value").and_then(|x| x.as_u64());
                            if st.output.is_empty() {
                                if let Some(text) = v.get("output").and_then(|x| x.as_str()) {
                                    append_output(&mut st, text.as_bytes());
                                }
                            }
                        } else {
                            st.state = "FAILED";
                            st.error = v
                                .get("error")
                                .and_then(|x| x.as_str())
                                .filter(|s| !s.is_empty())
                                .unwrap_or("helper reported failure without detail")
                                .to_string();
                        }
                        let now = now_ms();
                        st.finished_at_ms = Some(now);
                        st.updated_at_ms = now;
                        finished = true;
                    }
                }
                if finished {
                    wake_main();
                }
            }
            _ => {}
        }
    }
}

async fn read_stderr_lines<R: tokio::io::AsyncRead + Unpin>(reader: R) -> String {
    use tokio::io::AsyncReadExt;
    let mut out = Vec::new();
    let mut buf = [0u8; 2048];
    let mut r = reader;
    loop {
        match r.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if out.len() < MAX_STDERR_BYTES {
                    let take = (MAX_STDERR_BYTES - out.len()).min(n);
                    out.extend_from_slice(&buf[..take]);
                }
            }
        }
    }
    String::from_utf8_lossy(&out).trim().to_string()
}

async fn start_job(p: &Params) -> Result<CapResult, CapError> {
    reject_present(p, &["job_id", "offset"])?;
    let data = bof_load_data(p)?;
    let args = bof_load_args(p)?;
    let entry = validate_entry(&p.string("entry", "go")?)?;
    let timeout_ms = p.i64("timeout_ms", DEFAULT_LIFETIME_MS)?;
    if !(MIN_LIFETIME_MS..=MAX_LIFETIME_MS).contains(&timeout_ms) {
        return Err(CapError::invalid(format!(
            "timeout_ms must be {MIN_LIFETIME_MS}..{MAX_LIFETIME_MS}"
        )));
    }
    prune_finished();
    if active_jobs() >= MAX_ACTIVE_JOBS {
        return Err(CapError::internal(format!(
            "too many active BOF jobs (limit {MAX_ACTIVE_JOBS})"
        )));
    }
    let mut data = data;
    let mut args = args;
    let req_json = encode_helper_request(&data, &args, &entry).map_err(CapError::internal)?;
    data.fill(0);
    args.fill(0);

    let exe = std::env::current_exe()
        .map_err(|e| CapError::internal(format!("bof_async: resolve helper executable: {e}")))?;
    let mut cmd = tokio::process::Command::new(exe);
    cmd.env(HELPER_ENV, "1")
        .env(STREAM_ENV, "1")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd
        .spawn()
        .map_err(|e| CapError::internal(format!("bof_async: start isolated worker: {e}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        use tokio::io::AsyncWriteExt;
        if let Err(e) = stdin.write_all(&req_json).await {
            let _ = child.kill().await;
            return Err(CapError::internal(format!(
                "bof_async: write helper request: {e}"
            )));
        }
        drop(stdin);
    }
    drop(req_json);

    let started = now_ms();
    let job_id = new_job_id();
    let deadline_at_ms = started + timeout_ms;
    let state = Arc::new(Mutex::new(JobState {
        job_id: job_id.clone(),
        entry: entry.clone(),
        state: "RUNNING",
        started_at_ms: started,
        updated_at_ms: started,
        finished_at_ms: None,
        deadline_at_ms,
        output: Vec::new(),
        truncated: false,
        return_value: None,
        error: String::new(),
        exit_code: None,
    }));
    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
    let job = Arc::new(BofJob {
        id: job_id.clone(),
        state: state.clone(),
        stop_tx: Mutex::new(Some(stop_tx)),
    });

    let stdout_handle = child
        .stdout
        .take()
        .map(|out| tokio::spawn(read_output_lines(out, state.clone())));
    let stderr_handle = child
        .stderr
        .take()
        .map(|err| tokio::spawn(read_stderr_lines(err)));
    let state_for_wait = state.clone();
    tokio::spawn(async move {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms as u64);
        let mut stopped = false;
        let mut timed_out = false;
        let mut exit_status: Option<std::process::ExitStatus> = None;
        let mut wait_error = String::new();
        loop {
            tokio::select! {
                _ = &mut stop_rx => {
                    stopped = true;
                    let _ = child.kill().await;
                    exit_status = child.wait().await.ok();
                    break;
                }
                _ = tokio::time::sleep_until(deadline) => {
                    timed_out = true;
                    let _ = child.kill().await;
                    exit_status = child.wait().await.ok();
                    break;
                }
                _ = tokio::time::sleep(Duration::from_millis(20)) => {
                    match child.try_wait() {
                        Ok(Some(status)) => {
                            exit_status = Some(status);
                            break;
                        }
                        Ok(None) => {}
                        Err(e) => {
                            wait_error = format!("wait isolated worker: {e}");
                            let _ = child.kill().await;
                            break;
                        }
                    }
                }
            }
        }
        if let Some(handle) = stdout_handle {
            let _ = tokio::time::timeout(Duration::from_millis(500), handle).await;
        }
        let stderr_text = match stderr_handle {
            Some(handle) => tokio::time::timeout(Duration::from_millis(500), handle)
                .await
                .ok()
                .and_then(|r| r.ok())
                .unwrap_or_default(),
            None => String::new(),
        };
        let mut st = state_for_wait.lock().unwrap();
        let mut finished = false;
        if st.state == "RUNNING" {
            let now = now_ms();
            if stopped {
                st.state = "STOPPED";
                st.error = "stopped by operator".to_string();
            } else if timed_out {
                st.state = "FAILED";
                st.error = format!("job timed out after {timeout_ms}ms");
            } else if !wait_error.is_empty() {
                st.state = "FAILED";
                st.error = wait_error;
            } else if let Some(status) = exit_status {
                if status.success() {
                    st.state = "FAILED";
                    st.error = "isolated worker exited without result".to_string();
                } else {
                    let code = status.code().unwrap_or(-1);
                    st.state = "FAILED";
                    st.exit_code = Some(code);
                    if stderr_text.is_empty() {
                        st.error = format!("isolated worker crashed (exit={code})");
                    } else {
                        st.error = format!("isolated worker crashed (exit={code}): {stderr_text}");
                    }
                }
            } else {
                st.state = "FAILED";
                st.error = "isolated worker failed".to_string();
            }
            st.finished_at_ms = Some(now);
            st.updated_at_ms = now;
            finished = true;
        }
        drop(st);
        if finished {
            wake_main();
        }
    });

    jobs().lock().unwrap().push(job.clone());
    Ok(struct_result(snapshot_value(&job, "start", 0)))
}

fn poll_job(p: &Params) -> Result<CapResult, CapError> {
    reject_present(p, &["path", "coff_base64", "args_base64", "entry", "timeout_ms"])?;
    let job_id = p.string("job_id", "")?;
    if !valid_job_id(&job_id) {
        return Err(CapError::invalid("job_id required and must be a valid id"));
    }
    let offset = p.i64("offset", 0)?;
    if !(0..=MAX_OUTPUT_BYTES as i64).contains(&offset) {
        return Err(CapError::invalid(format!(
            "offset must be 0..{MAX_OUTPUT_BYTES}"
        )));
    }
    let job = find_job(&job_id).ok_or_else(|| CapError {
        code: pb::SemanticErrorCode::NotFound,
        detail: format!("bof job {job_id} not found"),
    })?;
    Ok(struct_result(snapshot_value(&job, "poll", offset as usize)))
}

async fn stop_job(p: &Params) -> Result<CapResult, CapError> {
    reject_present(p, &["path", "coff_base64", "args_base64", "entry", "timeout_ms", "offset"])?;
    let job_id = p.string("job_id", "")?;
    if !valid_job_id(&job_id) {
        return Err(CapError::invalid("job_id required and must be a valid id"));
    }
    let job = find_job(&job_id).ok_or_else(|| CapError {
        code: pb::SemanticErrorCode::NotFound,
        detail: format!("bof job {job_id} not found"),
    })?;
    let terminal = {
        let st = job.state.lock().unwrap();
        st.state != "RUNNING"
    };
    if !terminal {
        if let Some(tx) = job.stop_tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
        for _ in 0..100 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            if job.state.lock().unwrap().state != "RUNNING" {
                break;
            }
        }
    }
    Ok(struct_result(snapshot_value(&job, "stop", 0)))
}

/// Summary snapshots of retained async BOF jobs (all states) for telemetry
/// reconciliation. Never includes output content.
pub(crate) fn telemetry_snapshot() -> Vec<Value> {
    prune_finished();
    let list = jobs().lock().unwrap().iter().cloned().collect::<Vec<_>>();
    list.iter().map(summary_value).collect()
}

fn list_jobs(p: &Params) -> Result<CapResult, CapError> {
    reject_present(p, &["job_id", "offset", "path", "coff_base64", "args_base64", "entry", "timeout_ms"])?;
    prune_finished();
    let list = jobs().lock().unwrap().iter().cloned().collect::<Vec<_>>();
    let active = list
        .iter()
        .filter(|j| j.state.lock().unwrap().state == "RUNNING")
        .count();
    let summaries: Vec<Value> = list.iter().map(summary_value).collect();
    Ok(struct_result(json!({
        "supported": true,
        "action": "list",
        "active": active,
        "count": summaries.len(),
        "jobs": summaries,
    })))
}

#[cfg(test)]
mod wake_tests {
    use super::*;

    #[tokio::test]
    async fn done_output_wakes_registered_notify() {
        let state = Arc::new(Mutex::new(JobState {
            job_id: "bofjob-waketest".to_string(),
            entry: "go".to_string(),
            state: "RUNNING",
            started_at_ms: 0,
            updated_at_ms: 0,
            finished_at_ms: None,
            deadline_at_ms: 0,
            output: Vec::new(),
            truncated: false,
            return_value: None,
            error: String::new(),
            exit_code: None,
        }));
        let notify = Arc::new(Notify::new());
        set_wake_notify(notify.clone());
        let waiter = tokio::spawn({
            let n = notify.clone();
            async move { n.notified().await }
        });
        tokio::task::yield_now().await;
        let input = b"{\"type\":\"done\",\"ok\":true,\"return_value\":9,\"output\":\"hi\"}\n".as_slice();
        read_output_lines(input, state.clone()).await;
        tokio::time::timeout(Duration::from_millis(500), waiter)
            .await
            .expect("wake notify timeout")
            .expect("wake task join");
        let st = state.lock().unwrap();
        assert_eq!(st.state, "COMPLETED");
        assert_eq!(st.return_value, Some(9));
        assert_eq!(String::from_utf8_lossy(&st.output), "hi");
    }
}

pub(crate) async fn run_bof_async(p: &Params) -> Result<CapResult, CapError> {
    p.reject_unknown(&[
        "action", "path", "coff_base64", "args_base64", "entry", "timeout_ms", "job_id", "offset",
    ])?;
    let action_raw = p.string("action", "start")?.trim().to_ascii_lowercase();
    let action = if action_raw.is_empty() { "start".to_string() } else { action_raw };
    match action.as_str() {
        "start" => start_job(p).await,
        "poll" => poll_job(p),
        "stop" => stop_job(p).await,
        "list" => list_jobs(p),
        _ => Err(CapError::invalid(
            "action must be start, poll, stop or list",
        )),
    }
}
