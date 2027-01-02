//! Optional runtime environment guard (anti-analysis gate).
//!
//! Disabled by default (`off`). When enabled, the guard runs once at startup
//! after `--self-test` and before the check-in delay / any network activity:
//! - `debugger`: silently exit when a debugger/tracer is attached.
//! - `sandbox`: also exit when a known analysis/instrumentation tool process is
//!   running (gdb, strace, x64dbg, wireshark, ...).
//! - `strict`: also exit under a hypervisor/VM (CPUID/DMI) or container marker.
//!
//! A detected environment causes a silent exit with status 0; nothing is
//! logged or sent to the network.

use std::fs;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Off,
    Debugger,
    Sandbox,
    Strict,
}

impl Mode {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "off" => Ok(Self::Off),
            "debugger" => Ok(Self::Debugger),
            "sandbox" => Ok(Self::Sandbox),
            "strict" => Ok(Self::Strict),
            other => Err(format!(
                "config: env_guard must be off|debugger|sandbox|strict, got {other:?}"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Debugger => "debugger",
            Self::Sandbox => "sandbox",
            Self::Strict => "strict",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingKind {
    Debugger,
    AnalysisTool,
    Hypervisor,
    Container,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub kind: FindingKind,
    pub detail: String,
}

#[derive(Debug, Default, Clone)]
pub(crate) struct ProbeState {
    pub debugger: Option<String>,
    pub analysis_tool: Option<String>,
    pub hypervisor: Option<String>,
    pub container: Option<String>,
}

/// Evaluate collected probe findings against the configured mode. Pure and
/// deterministic so threshold semantics can be unit tested.
pub(crate) fn evaluate(mode: Mode, probes: &ProbeState) -> Vec<Finding> {
    let mut out = Vec::new();
    if mode == Mode::Off {
        return out;
    }
    if let Some(detail) = &probes.debugger {
        out.push(Finding { kind: FindingKind::Debugger, detail: detail.clone() });
    }
    if matches!(mode, Mode::Sandbox | Mode::Strict) {
        if let Some(detail) = &probes.analysis_tool {
            out.push(Finding { kind: FindingKind::AnalysisTool, detail: detail.clone() });
        }
    }
    if mode == Mode::Strict {
        if let Some(detail) = &probes.hypervisor {
            out.push(Finding { kind: FindingKind::Hypervisor, detail: detail.clone() });
        }
        if let Some(detail) = &probes.container {
            out.push(Finding { kind: FindingKind::Container, detail: detail.clone() });
        }
    }
    out
}

/// Run the configured guard. `Ok(())` means proceed; `Err(findings)` means
/// the caller should exit silently before any network activity.
pub fn check(mode: Mode) -> Result<(), Vec<Finding>> {
    if mode == Mode::Off {
        return Ok(());
    }
    let probes = collect_probes();
    let findings = evaluate(mode, &probes);
    if findings.is_empty() {
        Ok(())
    } else {
        Err(findings)
    }
}

fn collect_probes() -> ProbeState {
    ProbeState {
        debugger: detect_debugger(),
        analysis_tool: detect_analysis_tool(),
        hypervisor: detect_hypervisor(),
        container: detect_container(),
    }
}

#[cfg(target_os = "linux")]
fn detect_debugger() -> Option<String> {
    if let Ok(text) = fs::read_to_string("/proc/self/status") {
        let pid = parse_tracer_pid(&text);
        if pid != 0 {
            return Some(format!("tracer_pid:{pid}"));
        }
    }
    if let Ok(entries) = fs::read_dir("/proc/self/task") {
        for entry in entries.flatten().take(256) {
            if let Ok(text) = fs::read_to_string(entry.path().join("status")) {
                let pid = parse_tracer_pid(&text);
                if pid != 0 {
                    return Some(format!("tracer_pid:{pid}"));
                }
            }
        }
    }
    None
}

#[cfg(windows)]
fn detect_debugger() -> Option<String> {
    use std::ffi::c_void;

    #[link(name = "kernel32")]
    extern "system" {
        fn IsDebuggerPresent() -> i32;
        fn CheckRemoteDebuggerPresent(process: *mut c_void, present: *mut i32) -> i32;
        fn GetCurrentProcess() -> *mut c_void;
    }
    #[link(name = "ntdll")]
    extern "system" {
        fn NtQueryInformationProcess(
            handle: *mut c_void,
            class: u32,
            info: *mut c_void,
            len: u32,
            retlen: *mut u32,
        ) -> i32;
    }

    unsafe {
        if IsDebuggerPresent() != 0 {
            return Some("IsDebuggerPresent".into());
        }
        let mut present: i32 = 0;
        if CheckRemoteDebuggerPresent(GetCurrentProcess(), &mut present) != 0 && present != 0 {
            return Some("CheckRemoteDebuggerPresent".into());
        }
        let process = GetCurrentProcess();
        let mut port: usize = 0;
        let status = NtQueryInformationProcess(
            process,
            7,
            &mut port as *mut _ as *mut c_void,
            std::mem::size_of::<usize>() as u32,
            std::ptr::null_mut(),
        );
        if status >= 0 && port != 0 {
            return Some("ProcessDebugPort".into());
        }
        let mut handle: usize = 0;
        let status = NtQueryInformationProcess(
            process,
            30,
            &mut handle as *mut _ as *mut c_void,
            std::mem::size_of::<usize>() as u32,
            std::ptr::null_mut(),
        );
        if status == 0 && handle != 0 {
            return Some("ProcessDebugObjectHandle".into());
        }
        let mut flags: u32 = 1;
        let status = NtQueryInformationProcess(
            process,
            31,
            &mut flags as *mut _ as *mut c_void,
            std::mem::size_of::<u32>() as u32,
            std::ptr::null_mut(),
        );
        if status == 0 && flags == 0 {
            return Some("ProcessDebugFlags".into());
        }
    }
    None
}

#[cfg(not(any(target_os = "linux", windows)))]
fn detect_debugger() -> Option<String> {
    None
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_tracer_pid(status: &str) -> u32 {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("TracerPid:") {
            return rest.trim().parse().unwrap_or(0);
        }
    }
    0
}

pub(crate) fn is_analysis_tool(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    let base = lower.strip_suffix(".exe").unwrap_or(&lower);
    matches!(
        base,
        "gdb"
            | "gdbserver"
            | "lldb"
            | "strace"
            | "ltrace"
            | "radare2"
            | "r2"
            | "rizin"
            | "rz-bin"
            | "ghidra"
            | "ghidrarun"
            | "frida"
            | "frida-server"
            | "frida-trace"
            | "tcpdump"
            | "tshark"
            | "wireshark"
            | "dumpcap"
            | "x64dbg"
            | "x32dbg"
            | "ollydbg"
            | "windbg"
            | "cdb"
            | "ntsd"
            | "ida"
            | "ida64"
            | "idaq"
            | "idaq64"
            | "procmon"
            | "procmon64"
            | "procexp"
            | "procexp64"
            | "tcpview"
            | "dbgview"
    )
}

#[cfg(target_os = "linux")]
fn detect_analysis_tool() -> Option<String> {
    let entries = fs::read_dir("/proc").ok()?;
    for entry in entries.flatten().take(4096) {
        let pid = entry.file_name();
        let pid = pid.to_string_lossy();
        if pid.is_empty() || !pid.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        if let Ok(comm) = fs::read_to_string(entry.path().join("comm")) {
            let comm = comm.trim();
            if is_analysis_tool(comm) {
                return Some(format!("{comm}:{pid}"));
            }
        }
    }
    None
}

#[cfg(windows)]
fn detect_analysis_tool() -> Option<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
    };

    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return None;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut found = None;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                if is_analysis_tool(&name) {
                    found = Some(format!("{name}:{}", entry.th32ProcessID));
                    break;
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
        found
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
fn detect_analysis_tool() -> Option<String> {
    None
}

#[cfg(target_arch = "x86_64")]
fn cpuid_hypervisor() -> Option<String> {
    use std::arch::x86_64::__cpuid;
    unsafe {
        let leaf1 = __cpuid(1);
        if leaf1.ecx & (1 << 31) == 0 {
            return None;
        }
        let leaf = __cpuid(0x4000_0000);
        let mut raw = [0u8; 12];
        raw[0..4].copy_from_slice(&leaf.ebx.to_le_bytes());
        raw[4..8].copy_from_slice(&leaf.ecx.to_le_bytes());
        raw[8..12].copy_from_slice(&leaf.edx.to_le_bytes());
        let vendor = String::from_utf8_lossy(&raw).trim_matches('\0').trim().to_string();
        Some(if vendor.is_empty() { "cpuid-hypervisor".into() } else { vendor })
    }
}

#[cfg(not(target_arch = "x86_64"))]
fn cpuid_hypervisor() -> Option<String> {
    None
}

#[cfg(target_os = "linux")]
fn detect_hypervisor() -> Option<String> {
    if let Some(vendor) = cpuid_hypervisor() {
        return Some(format!("cpuid:{vendor}"));
    }
    for path in [
        "/sys/class/dmi/id/product_name",
        "/sys/class/dmi/id/sys_vendor",
        "/sys/class/dmi/id/board_vendor",
        "/sys/class/dmi/id/bios_vendor",
    ] {
        if let Ok(raw) = fs::read_to_string(path) {
            let value = raw.trim();
            if dmi_vm_text(value) {
                return Some(format!("dmi:{value}"));
            }
        }
    }
    None
}

#[cfg(windows)]
fn detect_hypervisor() -> Option<String> {
    cpuid_hypervisor().map(|vendor| format!("cpuid:{vendor}"))
}

#[cfg(not(any(target_os = "linux", windows)))]
fn detect_hypervisor() -> Option<String> {
    None
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn dmi_vm_text(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    const MARKERS: &[&str] = &[
        "vmware",
        "virtualbox",
        "vbox",
        "qemu",
        "kvm",
        "xen",
        "virtual machine",
        "hyper-v",
        "parallels",
        "bhyve",
        "bochs",
        "innotek",
        "amazon ec2",
        "google compute",
        "google cloud",
        "openstack",
        "virtual platform",
    ];
    MARKERS.iter().any(|m| lower.contains(m))
}

#[cfg(target_os = "linux")]
fn detect_container() -> Option<String> {
    for (path, label) in [("/.dockerenv", "dockerenv"), ("/run/.containerenv", "containerenv")] {
        if std::path::Path::new(path).exists() {
            return Some(label.into());
        }
    }
    for path in ["/proc/1/cgroup", "/proc/self/cgroup"] {
        if let Ok(text) = fs::read_to_string(path) {
            if container_cgroup_text(&text) {
                return Some(format!("cgroup:{path}"));
            }
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn detect_container() -> Option<String> {
    None
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn container_cgroup_text(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    ["docker", "kubepods", "containerd", "libpod", "podman", "crio", "lxc"]
        .iter()
        .any(|m| lower.contains(m))
}
