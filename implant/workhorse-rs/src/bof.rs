//! BOF (linux.bof) and BOF-PE (linux.bof_pe) execution tracks ported from Go
//! bof_*.go / internal/beacon / internal/coffload / internal/bofpe.

use std::io::{Read, Write};
use std::time::Duration;

use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::capability::{struct_result, CapError, CapResult, Params};
use crate::pb;

const HELPER_ENV: &str = "CS_WORKHORSE_BOF_HELPER";
const STREAM_ENV: &str = "CS_WORKHORSE_BOF_STREAM";
const MAX_COFF: usize = 8 << 20;
const MAX_ARGS: usize = 1 << 20;
const DEFAULT_TIMEOUT_MS: i64 = 30_000;
const MAX_TIMEOUT_MS: i64 = 600_000;
const MAX_HELPER_OUTPUT: usize = 4 << 20;
const MAX_HELPER_STDERR: usize = 64 << 10;
const MAX_PE_IMAGE: usize = 16 << 20;
const MAX_PE_ARGS: usize = 1 << 20;

#[cfg(not(all(windows, target_arch = "x86_64")))]
fn goos() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    }
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
fn goarch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "x86" => "386",
        "aarch64" => "arm64",
        other => other,
    }
}

#[derive(Debug, Clone)]
pub struct BofOutcome {
    pub entry: String,
    pub return_value: u64,
    pub output: String,
}

pub enum BofRunError {
    Timeout(String),
    Crashed(String),
    Internal(String),
}

#[derive(Serialize, Deserialize)]
pub(crate) struct HelperRequest {
    coff_base64: String,
    args_base64: String,
    entry: String,
    #[serde(default)]
    drip_delay_ms: u32,
}

#[derive(Serialize, Deserialize, Default)]
struct HelperResponse {
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    entry: String,
    #[serde(default)]
    return_value: u64,
    #[serde(default)]
    output: String,
    #[serde(default)]
    error: String,
}

/// Executes a COFF BOF in the current process. On Windows the Beacon API
/// compatibility callbacks and `DLL$Proc` imports are resolved; on other Unix
/// platforms no resolver is available (like Go's linux loader).
pub fn run_in_process(data: &[u8], args: &[u8], entry: &str) -> Result<BofOutcome, String> {
    run_in_process_with_sink(data, args, entry, None)
}

pub(crate) fn run_in_process_with_sink(
    data: &[u8],
    args: &[u8],
    entry: &str,
    sink: Option<crate::beacon::BeaconSink>,
) -> Result<BofOutcome, String> {
    #[cfg(windows)]
    {
        let beacon = crate::beacon::BeaconContext::new_with_sink(sink);
        let resolver = |name: &str| beacon.resolve(name);
        let result = (|| -> Result<BofOutcome, String> {
            let mut module = crate::coff::load_with_resolver(data, &resolver)?;
            let call = module.call_bof(entry, args);
            let output = beacon.output_string();
            module.close();
            let ret = call?;
            Ok(BofOutcome { entry: entry.to_string(), return_value: ret, output })
        })();
        beacon.close();
        result
    }
    #[cfg(all(unix, not(windows)))]
    {
        let _ = sink;
        let resolver = |_name: &str| -> Option<usize> { None };
        let mut module = crate::coff::load_with_resolver(data, &resolver)?;
        let call = module.call_bof(entry, args);
        module.close();
        let ret = call?;
        let output = String::new();
        Ok(BofOutcome { entry: entry.to_string(), return_value: ret, output })
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (data, args, entry, sink);
        Err("bof: unsupported platform".into())
    }
}

/// In-process COFF execution with native crash containment (Windows VEH or
/// Linux signal guard). Module memory is closed outside the guarded closure
/// even when the BOF faults.
#[cfg(any(all(windows, target_arch = "x86_64"), all(target_os = "linux", target_arch = "x86_64")))]
pub(crate) fn run_in_process_guarded(
    data: &[u8],
    args: &[u8],
    entry: &str,
) -> Result<BofOutcome, CapError> {
    #[cfg(windows)]
    {
        let beacon = crate::beacon::BeaconContext::new();
        let resolver = |name: &str| beacon.resolve(name);
        let mut module = match crate::coff::load_with_resolver(data, &resolver) {
            Ok(m) => m,
            Err(e) => {
                beacon.close();
                return Err(CapError::internal(e));
            }
        };
        let call = crate::crashguard::run_guarded(|| module.call_bof(entry, args));
        let output = beacon.output_string();
        module.close();
        beacon.close();
        match call {
            Ok(Ok(ret)) => Ok(BofOutcome { entry: entry.to_string(), return_value: ret, output }),
            Ok(Err(e)) => Err(CapError::internal(e)),
            Err(crash) => Err(CapError::plugin_crashed(format!("bof: plugin crashed: {crash}"))),
        }
    }
    #[cfg(all(unix, not(windows)))]
    {
        let resolver = |_name: &str| -> Option<usize> { None };
        let mut module = match crate::coff::load_with_resolver(data, &resolver) {
            Ok(m) => m,
            Err(e) => return Err(CapError::internal(e)),
        };
        let call = crate::crashguard::run_guarded(|| module.call_bof(entry, args));
        module.close();
        match call {
            Ok(Ok(ret)) => Ok(BofOutcome {
                entry: entry.to_string(),
                return_value: ret,
                output: String::new(),
            }),
            Ok(Err(e)) => Err(CapError::internal(e)),
            Err(crash) => Err(CapError::plugin_crashed(format!("bof: plugin crashed: {crash}"))),
        }
    }
}

#[cfg(any(all(windows, target_arch = "x86_64"), all(target_os = "linux", target_arch = "x86_64")))]
static IN_PROCESS_BOF_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

// ---------------------------------------------------------------------------
// Isolated helper child protocol (CS_WORKHORSE_BOF_HELPER=1)
// ---------------------------------------------------------------------------

fn read_stdin_bounded(max: usize, out: &mut Vec<u8>) -> std::io::Result<()> {
    let mut stdin = std::io::stdin();
    let mut buf = [0u8; 32 * 1024];
    loop {
        match stdin.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                if out.len() < max {
                    let take = (max - out.len()).min(n);
                    out.extend_from_slice(&buf[..take]);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

fn helper_err(msg: impl Into<String>) -> HelperResponse {
    HelperResponse { error: msg.into(), ..Default::default() }
}

fn write_stdout_line(line: &str) {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(line.as_bytes());
    let _ = out.write_all(b"\n");
    let _ = out.flush();
}

fn stream_sink() -> crate::beacon::BeaconSink {
    Box::new(|chunk: &[u8]| {
        for part in chunk.chunks(16 * 1024) {
            if part.is_empty() {
                continue;
            }
            let text = String::from_utf8_lossy(part);
            if let Ok(line) = serde_json::to_string(&json!({"type": "output", "text": text})) {
                write_stdout_line(&line);
            }
        }
    })
}

fn helper_main(stream: bool) -> HelperResponse {
    let mut raw = Vec::new();
    if let Err(e) = read_stdin_bounded(MAX_HELPER_OUTPUT, &mut raw) {
        return helper_err(format!("read helper request: {e}"));
    }
    let req: HelperRequest = match serde_json::from_slice(&raw) {
        Ok(r) => r,
        Err(e) => return helper_err(format!("decode helper request: {e}")),
    };
    crate::drip::configure(req.drip_delay_ms);
    let entry = if req.entry.is_empty() { "go".to_string() } else { req.entry };
    let data = if req.coff_base64.is_empty() {
        return helper_err("invalid params: path or coff_base64 required");
    } else {
        match base64::engine::general_purpose::STANDARD.decode(req.coff_base64.as_bytes()) {
            Ok(d) => {
                if d.len() > MAX_COFF {
                    return helper_err("invalid params: COFF object exceeds 8 MiB");
                }
                if d.is_empty() {
                    return helper_err("invalid params: path or coff_base64 required");
                }
                d
            }
            Err(e) => return helper_err(format!("invalid params: bad coff_base64: {e}")),
        }
    };
    let args: Vec<u8> = if req.args_base64.is_empty() {
        vec![0, 0, 0, 0]
    } else {
        match base64::engine::general_purpose::STANDARD.decode(req.args_base64.as_bytes()) {
            Ok(a) => {
                if a.len() > MAX_ARGS {
                    return helper_err("invalid params: args exceed 1 MiB");
                }
                a
            }
            Err(e) => return helper_err(format!("invalid params: bad args_base64: {e}")),
        }
    };
    let result = if stream {
        run_in_process_with_sink(&data, &args, &entry, Some(stream_sink()))
    } else {
        run_in_process(&data, &args, &entry)
    };
    match result {
        Ok(o) => HelperResponse {
            ok: true,
            entry: o.entry,
            return_value: o.return_value,
            output: o.output,
            error: String::new(),
        },
        Err(e) => HelperResponse { error: e, ..Default::default() },
    }
}

/// Encodes the helper stdin request shared by synchronous isolated execution
/// and asynchronous BOF jobs. The caller is responsible for zeroizing the
/// module/argument buffers it owns.
pub(crate) fn encode_helper_request(
    data: &[u8],
    args: &[u8],
    entry: &str,
) -> Result<Vec<u8>, String> {
    let req = HelperRequest {
        coff_base64: base64::engine::general_purpose::STANDARD.encode(data),
        args_base64: base64::engine::general_purpose::STANDARD.encode(args),
        entry: entry.to_string(),
        drip_delay_ms: crate::drip::configured_delay_ms(),
    };
    serde_json::to_vec(&req).map_err(|e| format!("bof: encode helper request: {e}"))
}

/// Runs the isolated BOF helper protocol when this process was spawned by
/// `run_bof`. Returns true after writing the helper response to stdout.
pub fn maybe_run_helper() -> bool {
    let enabled = std::env::var(HELPER_ENV)
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    if !enabled {
        return false;
    }
    let stream = std::env::var(STREAM_ENV)
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    let response = helper_main(stream);
    if stream {
        let line = json!({
            "type": "done",
            "ok": response.ok,
            "entry": response.entry,
            "return_value": response.return_value,
            "output": response.output,
            "error": response.error,
        });
        if let Ok(encoded) = serde_json::to_string(&line) {
            write_stdout_line(&encoded);
        }
    } else if let Ok(encoded) = serde_json::to_string(&response) {
        write_stdout_line(&encoded);
    }
    true
}

async fn read_bounded<R: tokio::io::AsyncRead + Unpin>(mut r: R, max: usize) -> Vec<u8> {
    use tokio::io::AsyncReadExt;
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match r.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if out.len() < max {
                    let take = (max - out.len()).min(n);
                    out.extend_from_slice(&buf[..take]);
                }
            }
        }
    }
    out
}

struct IsolatedRequest {
    data: Vec<u8>,
    args: Vec<u8>,
    entry: String,
    timeout_ms: u64,
}

async fn run_isolated(req: IsolatedRequest) -> Result<BofOutcome, BofRunError> {
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt;
    let exe = std::env::current_exe().map_err(|e| {
        BofRunError::Internal(format!("bof: resolve helper executable: {e}"))
    })?;
    let mut req = req;
    let req_json = encode_helper_request(&req.data, &req.args, &req.entry)
        .map_err(BofRunError::Internal)?;
    req.data.fill(0);
    req.args.fill(0);
    let mut cmd = tokio::process::Command::new(exe);
    cmd.env(HELPER_ENV, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd
        .spawn()
        .map_err(|e| BofRunError::Internal(format!("bof: start isolated worker: {e}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        if let Err(e) = stdin.write_all(&req_json).await {
            let _ = child.kill().await;
            return Err(BofRunError::Internal(format!("bof: write helper request: {e}")));
        }
        drop(stdin);
    }
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_task = tokio::spawn(async move {
        match stdout_pipe {
            Some(p) => read_bounded(p, MAX_HELPER_OUTPUT).await,
            None => Vec::new(),
        }
    });
    let err_task = tokio::spawn(async move {
        match stderr_pipe {
            Some(p) => read_bounded(p, MAX_HELPER_STDERR).await,
            None => Vec::new(),
        }
    });
    let status = match tokio::time::timeout(Duration::from_millis(req.timeout_ms), child.wait()).await {
        Ok(Ok(st)) => st,
        Ok(Err(e)) => {
            let _ = child.kill().await;
            let _ = out_task.await;
            let _ = err_task.await;
            return Err(BofRunError::Internal(format!("bof: wait isolated worker: {e}")));
        }
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            let _ = out_task.await;
            let _ = err_task.await;
            return Err(BofRunError::Timeout(format!(
                "bof: isolated worker timed out after {}ms",
                req.timeout_ms
            )));
        }
    };
    let stdout = out_task.await.unwrap_or_default();
    let stderr = err_task.await.unwrap_or_default();
    if !status.success() {
        let code = status.code().unwrap_or(-1);
        let mut detail = String::from_utf8_lossy(&stderr).trim().to_string();
        if detail.len() > 512 {
            detail.truncate(512);
            detail.push_str("...");
        }
        if detail.is_empty() {
            return Err(BofRunError::Crashed(format!(
                "bof: isolated worker crashed (exit={code})"
            )));
        }
        return Err(BofRunError::Crashed(format!(
            "bof: isolated worker crashed (exit={code}): {detail}"
        )));
    }
    let resp: HelperResponse = serde_json::from_slice(&stdout).map_err(|e| {
        BofRunError::Crashed(format!("bof: isolated worker crashed: malformed helper response: {e}"))
    })?;
    if !resp.ok {
        let msg = if resp.error.is_empty() {
            "helper reported failure without detail".to_string()
        } else {
            resp.error
        };
        return Err(BofRunError::Internal(format!("bof: {msg}")));
    }
    let entry = if resp.entry.is_empty() { req.entry } else { resp.entry };
    Ok(BofOutcome { entry, return_value: resp.return_value, output: resp.output })
}

// ---------------------------------------------------------------------------
// Capability wrappers
// ---------------------------------------------------------------------------

pub(crate) fn bof_load_data(p: &Params) -> Result<Vec<u8>, CapError> {
    if let Some(v) = p.raw("coff_base64") {
        match v {
            Value::String(s) => {
                if !s.is_empty() {
                    let data = base64::engine::general_purpose::STANDARD
                        .decode(s.as_bytes())
                        .map_err(|e| CapError::invalid(format!("bad coff_base64: {e}")))?;
                    if data.len() > MAX_COFF {
                        return Err(CapError::invalid("COFF object exceeds 8 MiB"));
                    }
                    if !data.is_empty() {
                        return Ok(data);
                    }
                }
            }
            _ => return Err(CapError::invalid("coff_base64 must be a string")),
        }
    }
    let target = p.string("path", "")?;
    if target.trim().is_empty() {
        return Err(CapError::invalid("path or coff_base64 required"));
    }
    let data = std::fs::read(&target)?;
    if data.len() > MAX_COFF {
        return Err(CapError::invalid("COFF object exceeds 8 MiB"));
    }
    Ok(data)
}

pub(crate) fn bof_load_args(p: &Params) -> Result<Vec<u8>, CapError> {
    if let Some(v) = p.raw("args_base64") {
        match v {
            Value::String(s) => {
                if !s.is_empty() {
                    let args = base64::engine::general_purpose::STANDARD
                        .decode(s.as_bytes())
                        .map_err(|e| CapError::invalid(format!("bad args_base64: {e}")))?;
                    if args.len() > MAX_ARGS {
                        return Err(CapError::invalid("args exceed 1 MiB"));
                    }
                    return Ok(args);
                }
            }
            _ => return Err(CapError::invalid("args_base64 must be a string")),
        }
    }
    // Beacon BOFs expect a 4-byte total-length header even with zero args.
    Ok(vec![0, 0, 0, 0])
}

fn bof_result(outcome: &BofOutcome) -> CapResult {
    crate::capability::msg_result(
        &pb::BofResult {
            entry: outcome.entry.clone(),
            return_value: outcome.return_value,
            output: outcome.output.clone(),
        },
        "cyberstrike.v1.BofResult",
    )
}

pub(crate) async fn run_bof(p: &Params) -> Result<CapResult, CapError> {
    p.reject_unknown(&[
        "path", "coff_base64", "args_base64", "entry", "timeout_ms", "in_process",
    ])?;
    let data = bof_load_data(p)?;
    let args = bof_load_args(p)?;
    let entry = p.string("entry", "go")?;
    let timeout_ms = p.i64("timeout_ms", DEFAULT_TIMEOUT_MS)?;
    if !(1..=MAX_TIMEOUT_MS).contains(&timeout_ms) {
        return Err(CapError::invalid(format!(
            "timeout_ms must be 1..{MAX_TIMEOUT_MS}"
        )));
    }
    let in_process = p.bool("in_process", false)?;
    if in_process {
        #[cfg(any(all(windows, target_arch = "x86_64"), all(target_os = "linux", target_arch = "x86_64")))]
        {
            if !crate::crashguard::supported() {
                return Err(CapError::internal("bof: in-process crash guard unavailable"));
            }
            let _lock = IN_PROCESS_BOF_LOCK.lock().await;
            let joined = tokio::task::spawn_blocking(move || {
                let mut data = data;
                let mut args = args;
                let result = run_in_process_guarded(&data, &args, &entry);
                data.fill(0);
                args.fill(0);
                result
            })
            .await
            .map_err(|e| CapError::internal(format!("bof: in-process worker join: {e}")))?;
            let outcome = joined?;
            return Ok(bof_result(&outcome));
        }
        #[cfg(not(any(all(windows, target_arch = "x86_64"), all(target_os = "linux", target_arch = "x86_64"))))]
        {
            let _ = (data, args, entry, timeout_ms);
            return Err(CapError::invalid(
                "in_process is only supported on windows/amd64 and linux/amd64; use process isolation",
            ));
        }
    }
    let outcome = run_isolated(IsolatedRequest {
        data,
        args,
        entry,
        timeout_ms: timeout_ms as u64,
    })
    .await
    .map_err(|e| match e {
        BofRunError::Timeout(msg) => CapError::timeout(msg),
        BofRunError::Crashed(msg) => CapError::plugin_crashed(msg),
        BofRunError::Internal(msg) => CapError::internal(msg),
    })?;
    Ok(bof_result(&outcome))
}

fn pe_load_data(p: &Params) -> Result<Vec<u8>, CapError> {
    let path_val = p.string("path", "")?.trim().to_string();
    let b64_val = p.string("pe_base64", "")?;
    let has_path = !path_val.is_empty();
    let has_b64 = !b64_val.trim().is_empty();
    if has_path == has_b64 {
        return Err(CapError::invalid(
            "linux.bof_pe requires exactly one of path or pe_base64",
        ));
    }
    if has_path {
        if path_val.len() > 1024 || path_val.contains('\0') {
            return Err(CapError::invalid("invalid pe path"));
        }
        let data = std::fs::read(&path_val)?;
        if data.is_empty() || data.len() > MAX_PE_IMAGE {
            return Err(CapError::invalid(format!(
                "pe image size {} outside 1..{MAX_PE_IMAGE}",
                data.len()
            )));
        }
        return Ok(data);
    }
    let data = base64::engine::general_purpose::STANDARD
        .decode(b64_val.as_bytes())
        .map_err(|_| CapError::invalid("pe_base64 is not valid base64"))?;
    if data.is_empty() || data.len() > MAX_PE_IMAGE {
        return Err(CapError::invalid(format!(
            "pe_base64 size {} outside 1..{MAX_PE_IMAGE}",
            data.len()
        )));
    }
    Ok(data)
}

fn pe_load_args(p: &Params) -> Result<Vec<u8>, CapError> {
    if let Some(v) = p.raw("args_base64") {
        match v {
            Value::String(s) => {
                if !s.is_empty() {
                    let decoded = base64::engine::general_purpose::STANDARD
                        .decode(s.as_bytes())
                        .map_err(|_| CapError::invalid("args_base64 is not valid base64"))?;
                    if decoded.len() > MAX_PE_ARGS {
                        return Err(CapError::invalid("args_base64 exceeds 1 MiB"));
                    }
                    return Ok(decoded);
                }
            }
            _ => return Err(CapError::invalid("args_base64 must be a string")),
        }
    }
    let args = p.string("args", "")?;
    if args.len() > MAX_PE_ARGS {
        return Err(CapError::invalid("args exceeds 1 MiB"));
    }
    Ok(args.into_bytes())
}

pub(crate) fn run_bof_pe(p: &Params) -> Result<CapResult, CapError> {
    let data = pe_load_data(p)?;
    let args = pe_load_args(p)?;
    let mut entry = p.string("entry", "go")?.trim().to_string();
    if entry.is_empty() {
        entry = "go".into();
    }
    if entry.len() > 128 {
        return Err(CapError::invalid("entry exceeds 128 bytes"));
    }
    if !entry
        .chars()
        .all(|c| c == '_' || c == '.' || c == '@' || c == '-' || c.is_ascii_alphanumeric())
    {
        return Err(CapError::invalid("entry contains invalid characters"));
    }
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        let started = std::time::Instant::now();
        let mut module = crate::pe::load(&data).map_err(CapError::internal)?;
        let res = crate::crashguard::run_guarded(|| module.call(&entry, &args));
        module.close();
        let stats = match res {
            Ok(Ok(stats)) => stats,
            Ok(Err(e)) => return Err(CapError::internal(e)),
            Err(crash) => {
                return Err(CapError::plugin_crashed(format!("bof_pe: plugin crashed: {crash}")))
            }
        };
        let duration_ms = started.elapsed().as_millis() as u64;
        Ok(struct_result(json!({
            "supported": true,
            "os": "windows",
            "arch": "amd64",
            "entry": stats.entry,
            "return_value": stats.return_value,
            "image_base": format!("0x{:x}", stats.image_base),
            "image_size": stats.image_size,
            "relocations": stats.relocations,
            "imports": stats.imports,
            "args_len": args.len(),
            "duration_ms": duration_ms,
        })))
    }
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    {
        let _ = data;
        Ok(struct_result(json!({
            "supported": false,
            "os": goos(),
            "arch": goarch(),
            "entry": entry,
            "args_len": args.len(),
            "image_len": data.len(),
            "note": "BOF-PE in-memory loading is only supported on windows/amd64 targets",
        })))
    }
}
