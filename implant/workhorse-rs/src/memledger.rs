//! Fine-grained in-process memory region ledger.
//!
//! Dynamic module loaders (COFF BOF / BOF-PE) register each mapped arena with
//! its base, size, tier, cloak policy and tag before writing begins, and
//! unregister it only after the arena has been zeroed and released. The ledger
//! is the single source of truth for sleep-mask / cleanup bookkeeping so
//! fragmented or drip-loaded regions are never missed.

use std::sync::{Mutex, OnceLock};

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegionTier {
    Secret,
    CodeModule,
    TransientIo,
}

impl RegionTier {
    pub fn as_str(self) -> &'static str {
        match self {
            RegionTier::Secret => "secret",
            RegionTier::CodeModule => "code_module",
            RegionTier::TransientIo => "transient_io",
        }
    }
}

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloakPolicy {
    DeepEncrypt,
    ZeroizeOnly,
    Exempt,
}

impl CloakPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            CloakPolicy::DeepEncrypt => "deep_encrypt",
            CloakPolicy::ZeroizeOnly => "zeroize_only",
            CloakPolicy::Exempt => "exempt",
        }
    }
}

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegionProtect {
    ReadOnly,
    ReadWrite,
    ExecuteRead,
    ExecuteReadWrite,
    /// Region contains mixed per-page protections; cloak engine skips it.
    Mixed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegionRecord {
    pub id: u64,
    pub base: u64,
    pub size: u64,
    pub tier: RegionTier,
    pub policy: CloakPolicy,
    pub protect: RegionProtect,
    /// True when the region is parked/quiescent and safe for deep cloak.
    pub parked: bool,
    pub tag: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LedgerStats {
    pub regions: usize,
    pub code_regions: usize,
    pub secret_regions: usize,
    pub transient_regions: usize,
    pub total_bytes: u64,
    pub code_bytes: u64,
}

struct Ledger {
    next_id: u64,
    records: Vec<RegionRecord>,
}

fn ledger() -> &'static Mutex<Ledger> {
    static LEDGER: OnceLock<Mutex<Ledger>> = OnceLock::new();
    LEDGER.get_or_init(|| Mutex::new(Ledger { next_id: 1, records: Vec::new() }))
}

fn lock_ledger() -> std::sync::MutexGuard<'static, Ledger> {
    ledger().lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn clip_tag(tag: &str) -> String {
    tag.trim().chars().take(32).collect()
}

/// Records a live memory region and returns its monotonically increasing id.
pub fn register_region(
    base: u64,
    size: u64,
    tier: RegionTier,
    policy: CloakPolicy,
    protect: RegionProtect,
    parked: bool,
    tag: &str,
) -> u64 {
    let mut guard = lock_ledger();
    let id = guard.next_id;
    guard.next_id = guard.next_id.wrapping_add(1).max(1);
    guard.records.push(RegionRecord {
        id,
        base,
        size,
        tier,
        policy,
        protect,
        parked,
        tag: clip_tag(tag),
    });
    id
}

/// Removes a region from the ledger (call only after zeroizing/freeing it).
pub fn unregister_region(id: u64) -> Option<RegionRecord> {
    let mut guard = lock_ledger();
    let pos = guard.records.iter().position(|r| r.id == id)?;
    Some(guard.records.remove(pos))
}

pub fn snapshot() -> Vec<RegionRecord> {
    let guard = lock_ledger();
    let mut out = guard.records.clone();
    out.sort_by_key(|r| r.id);
    out
}

pub fn find_containing(addr: u64) -> Option<RegionRecord> {
    let guard = lock_ledger();
    guard
        .records
        .iter()
        .find(|r| r.size > 0 && addr >= r.base && addr - r.base < r.size)
        .cloned()
}

pub fn stats() -> LedgerStats {
    let guard = lock_ledger();
    let mut stats = LedgerStats { regions: guard.records.len(), ..LedgerStats::default() };
    for r in &guard.records {
        stats.total_bytes = stats.total_bytes.saturating_add(r.size);
        match r.tier {
            RegionTier::Secret => stats.secret_regions += 1,
            RegionTier::CodeModule => {
                stats.code_regions += 1;
                stats.code_bytes = stats.code_bytes.saturating_add(r.size);
            }
            RegionTier::TransientIo => stats.transient_regions += 1,
        }
    }
    stats
}
