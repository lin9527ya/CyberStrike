//! `linux.disk_enum`: read-only mounted filesystem/disk enumeration.
//! Linux parses `/proc/mounts` and `/proc/partitions`; Windows enumerates
//! logical drives through `GetLogicalDriveStringsW`/`GetDriveTypeW`.

use serde_json::{json, Value};

use super::{struct_result, CapError, CapResult, Params};

const DEFAULT_MAX_ITEMS: i64 = 64;
const MAX_ITEMS: i64 = 512;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DiskEntry {
    pub(crate) name: String,
    pub(crate) source: String,
    pub(crate) mount_point: String,
    pub(crate) filesystem: String,
    pub(crate) kind: String,
    pub(crate) options: String,
    pub(crate) read_only: bool,
    pub(crate) remote: bool,
}

fn clip_chars(s: &str, max: usize) -> String {
    s.trim().chars().take(max).collect()
}

#[cfg(any(target_os = "linux", test))]
fn decode_mount_escapes(s: &str) -> String {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() {
            let d = [b[i + 1], b[i + 2], b[i + 3]];
            if d.iter().all(|c| (b'0'..=b'7').contains(c)) {
                let v = ((d[0] - b'0') as u16) * 64
                    + ((d[1] - b'0') as u16) * 8
                    + (d[2] - b'0') as u16;
                if v <= 255 {
                    out.push(v as u8);
                    i += 4;
                    continue;
                }
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(any(target_os = "linux", test))]
fn mount_is_remote(source: &str, filesystem: &str) -> bool {
    if source.contains(':') {
        return true;
    }
    matches!(
        filesystem.to_ascii_lowercase().as_str(),
        "nfs"
            | "nfs4"
            | "cifs"
            | "smb3"
            | "smbfs"
            | "sshfs"
            | "fuse.sshfs"
            | "9p"
            | "ceph"
            | "glusterfs"
            | "afs"
            | "davfs"
            | "fuse.rclone"
    )
}

#[cfg(any(target_os = "linux", test))]
fn mount_is_read_only(options: &str) -> bool {
    options.split(',').any(|o| o.trim() == "ro")
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_proc_mounts(text: &str) -> Vec<DiskEntry> {
    let mut out = Vec::new();
    for raw_line in text.split('\n') {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        let name = decode_mount_escapes(fields[0]);
        let mount_point = decode_mount_escapes(fields[1]);
        let filesystem = fields[2].to_string();
        let options = fields[3].to_string();
        if name.is_empty() && mount_point.is_empty() {
            continue;
        }
        out.push(DiskEntry {
            name: clip_chars(&name, 512),
            source: "proc_mounts".into(),
            mount_point: clip_chars(&mount_point, 512),
            filesystem: clip_chars(&filesystem, 64),
            kind: "mount".into(),
            options: clip_chars(&options, 1024),
            read_only: mount_is_read_only(&options),
            remote: mount_is_remote(&name, &filesystem),
        });
    }
    out
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_proc_partitions(text: &str) -> Vec<DiskEntry> {
    let mut out = Vec::new();
    for raw_line in text.split('\n') {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        if fields[0] == "major" || fields[0].parse::<u64>().is_err() {
            continue;
        }
        if fields[1].parse::<u64>().is_err() || fields[2].parse::<u64>().is_err() {
            continue;
        }
        let name = fields[3].trim();
        if name.is_empty() {
            continue;
        }
        out.push(DiskEntry {
            name: clip_chars(name, 512),
            source: "proc_partitions".into(),
            mount_point: String::new(),
            filesystem: String::new(),
            kind: "partition".into(),
            options: String::new(),
            read_only: false,
            remote: false,
        });
    }
    out
}

pub(crate) fn finalize_disks(
    os_name: &str,
    sources: Vec<String>,
    disks: Vec<DiskEntry>,
    max_items: usize,
) -> Value {
    let mut clean_sources: Vec<String> = Vec::new();
    for s in sources {
        let s = clip_chars(&s, 32);
        if !s.is_empty() && !clean_sources.contains(&s) {
            clean_sources.push(s);
        }
    }
    clean_sources.sort();
    let mut cleaned: Vec<DiskEntry> = disks
        .into_iter()
        .filter_map(|d| {
            let kind = {
                let k = clip_chars(&d.kind, 32);
                if k.is_empty() { "unknown".to_string() } else { k }
            };
            let d = DiskEntry {
                name: clip_chars(&d.name, 512),
                source: clip_chars(&d.source, 32),
                mount_point: clip_chars(&d.mount_point, 512),
                filesystem: clip_chars(&d.filesystem, 64),
                kind,
                options: clip_chars(&d.options, 1024),
                read_only: d.read_only,
                remote: d.remote,
            };
            if d.name.is_empty() && d.mount_point.is_empty() {
                None
            } else {
                Some(d)
            }
        })
        .collect();
    cleaned.sort_by(|a, b| {
        (
            a.source.as_str(),
            a.name.as_str(),
            a.mount_point.as_str(),
            a.kind.as_str(),
            a.filesystem.as_str(),
            a.options.as_str(),
            a.read_only,
            a.remote,
        )
            .cmp(&(
                b.source.as_str(),
                b.name.as_str(),
                b.mount_point.as_str(),
                b.kind.as_str(),
                b.filesystem.as_str(),
                b.options.as_str(),
                b.read_only,
                b.remote,
            ))
    });
    cleaned.dedup();
    let truncated = cleaned.len() > max_items;
    if truncated {
        cleaned.truncate(max_items);
    }
    let list: Vec<Value> = cleaned
        .iter()
        .map(|d| {
            json!({
                "name": d.name,
                "source": d.source,
                "mount_point": d.mount_point,
                "filesystem": d.filesystem,
                "type": d.kind,
                "options": d.options,
                "read_only": d.read_only,
                "remote": d.remote,
            })
        })
        .collect();
    json!({
        "supported": true,
        "os": os_name,
        "sources": clean_sources,
        "count": list.len(),
        "truncated": truncated,
        "disks": list,
    })
}

#[cfg(target_os = "linux")]
fn disk_enum_platform(max_items: usize) -> Result<CapResult, CapError> {
    let mut sources = Vec::new();
    let mut disks = Vec::new();
    if let Some(text) = super::software::read_text_limited("/proc/mounts") {
        sources.push("proc_mounts".to_string());
        disks.extend(parse_proc_mounts(&text));
    }
    if let Some(text) = super::software::read_text_limited("/proc/partitions") {
        sources.push("proc_partitions".to_string());
        disks.extend(parse_proc_partitions(&text));
    }
    Ok(struct_result(finalize_disks(
        "linux", sources, disks, max_items,
    )))
}

#[cfg(windows)]
mod winplat {
    use super::*;

    const FILE_READ_ONLY_VOLUME: u32 = 0x0008_0000;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetLogicalDriveStringsW(n_buffer_length: u32, lp_buffer: *mut u16) -> u32;
        fn GetDriveTypeW(lp_root_path_name: *const u16) -> u32;
        fn GetVolumeInformationW(
            lp_root_path_name: *const u16,
            lp_volume_name_buffer: *mut u16,
            n_volume_name_size: u32,
            lp_volume_serial_number: *mut u32,
            lp_maximum_component_length: *mut u32,
            lp_file_system_flags: *mut u32,
            lp_file_system_name_buffer: *mut u16,
            n_file_system_name_size: u32,
        ) -> i32;
    }
    fn drive_kind(ty: u32) -> (&'static str, bool) {
        match ty {
            2 => ("removable", false),
            3 => ("fixed", false),
            4 => ("network", true),
            5 => ("cdrom", false),
            6 => ("ramdisk", false),
            _ => ("unknown", false),
        }
    }

    fn utf16_units_to_string(units: &[u16]) -> String {
        let mut end = units.len();
        while end > 0 && units[end - 1] == 0 {
            end -= 1;
        }
        String::from_utf16_lossy(&units[..end])
    }

    pub(super) fn disk_enum_platform(max_items: usize) -> Result<CapResult, CapError> {
        let mut sources = Vec::new();
        let mut disks = Vec::new();
        let mut buf = vec![0u16; 2048];
        let len = unsafe { GetLogicalDriveStringsW(buf.len() as u32, buf.as_mut_ptr()) };
        if len > 0 && (len as usize) < buf.len() {
            sources.push("windows_drives".to_string());
            let mut start = 0usize;
            while start < len as usize {
                let mut end = start;
                while end < len as usize && buf[end] != 0 {
                    end += 1;
                }
                if end > start {
                    let root_units = &buf[start..=end];
                    let root = utf16_units_to_string(root_units);
                    let name = root.trim_end_matches('\\').to_string();
                    if !name.is_empty() {
                        let ty = unsafe { GetDriveTypeW(root_units.as_ptr()) };
                        let (kind, remote) = drive_kind(ty);
                        let mut fs_buf = [0u16; 64];
                        let mut flags: u32 = 0;
                        let ok = unsafe {
                            GetVolumeInformationW(
                                root_units.as_ptr(),
                                std::ptr::null_mut(),
                                0,
                                std::ptr::null_mut(),
                                std::ptr::null_mut(),
                                &mut flags,
                                fs_buf.as_mut_ptr(),
                                fs_buf.len() as u32,
                            )
                        };
                        let filesystem = if ok != 0 {
                            utf16_units_to_string(&fs_buf)
                        } else {
                            String::new()
                        };
                        disks.push(DiskEntry {
                            name: clip_chars(&name, 512),
                            source: "windows_drives".into(),
                            mount_point: clip_chars(&root, 512),
                            filesystem: clip_chars(&filesystem, 64),
                            kind: kind.into(),
                            options: String::new(),
                            read_only: ok != 0 && (flags & FILE_READ_ONLY_VOLUME) != 0,
                            remote,
                        });
                    }
                }
                start = end + 1;
            }
        }
        Ok(struct_result(finalize_disks(
            "windows", sources, disks, max_items,
        )))
    }
}

#[cfg(windows)]
use winplat::disk_enum_platform;

#[cfg(not(any(target_os = "linux", windows)))]
fn disk_enum_platform(_max_items: usize) -> Result<CapResult, CapError> {
    Ok(struct_result(json!({
        "supported": false,
        "os": std::env::consts::OS,
        "note": "disk enumeration is only supported on Linux and Windows targets",
    })))
}

pub(crate) fn run(p: &Params) -> Result<CapResult, CapError> {
    p.reject_unknown(&["max_items"])?;
    let max_items = p.i64("max_items", DEFAULT_MAX_ITEMS)?;
    if !(1..=MAX_ITEMS).contains(&max_items) {
        return Err(CapError::invalid(format!(
            "max_items must be an integer in [1,{MAX_ITEMS}]"
        )));
    }
    disk_enum_platform(max_items as usize)
}
