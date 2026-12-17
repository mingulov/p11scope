//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Finding PKCS#11 function tables by reading the target's mapped memory. No provider
//! code is executed and nothing is copied: `/proc/<pid>/maps` says what is mapped,
//! `.dynsym` says which objects could hand out a table, and the target's own
//! non-executable pages are searched for the `CK_FUNCTION_LIST` signature. Table
//! layout comes from `pkcs11_module::tables_for`/`read_fn_pointers` — the same
//! authority the offline helper uses — so a scanned offset equals a manifest offset.

use crate::discovery::caller_registry::cold_admit_member;
use crate::discovery::elf_needed::read_elf_needed;
use crate::discovery::hooks::HookRegistry;
use crate::discovery::identity::{
    ExaminedObject, FileIdentity, MappedFile, Pin, file_inodes_are_unique, forwardable_getter,
    identity_of, pin_of,
};
#[cfg(test)]
use crate::discovery::overlay_witness::GAP_WITNESS_UNAVAILABLE;
use crate::discovery::overlay_witness::{
    OVERLAY_WITNESS_QUERIES_PER_SCAN, WitnessDiagnosis, WitnessFailure, WitnessOutcome,
    WitnessStage, WitnessVerdict, original_file_witness_required, prove_original_file_diagnosed,
    witness_unavailable_refusal,
};
use crate::discovery::retained_member::RetainedGroupMember;
use crate::discovery::scan_pass::{
    DecodeCursor, DecodeCursorKey, MappingFingerprintEntry, SweepFrontier,
};
use crate::discovery::sweep_attribution::is_caller_range;
use crate::process::leader_exit::LeaderExitReadBudget;
use crate::process::metered_io::LinkRead;
use crate::process::{ClosingProof, GenerationProof};
use crate::process::{
    MappedOpenError, MountNamespaceId, MountTableCache, PidPin, ProcessView, ProcessViewId,
};
pub use p11scope_manifest::elf::RxSegmentProof;
use p11scope_manifest::elf::{ElfAbi, ElfSnapshot, SymbolFact};
use p11scope_manifest::identity::{InspectedObject, open_object};
use p11scope_manifest::maps::{
    Device, MapEntry, MapIndex, MappedPath, ObjectKey, Resolved, parse_maps,
};
use pkcs11_module::{
    LinuxLayout, Surface, TableSet, TableSpan, function_name, read_function_pointer, read_word_le,
    table_bytes, tables_for,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::Read;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{FileExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

mod acquire;
mod bracket;
mod budget;
mod cache;
mod decode;
mod witness;

pub(crate) use self::acquire::*;
pub(crate) use self::bracket::*;
pub(crate) use self::budget::*;
pub(crate) use self::cache::*;
pub(crate) use self::decode::*;
pub(crate) use self::witness::*;
#[cfg(test)]
use super::identity;
use super::{kernel_identity, scan_pass};

#[cfg(test)]
const WORD: usize = 8;
#[cfg(test)]
const INTERFACE_BYTES: usize = 3 * WORD;

#[cfg(test)]
thread_local! {
    static READER_NEWLINES_SCANNED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static READER_BYTES_SCANNED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Newline terminators the mount-table reader actually scanned (test seam).
#[cfg(test)]
pub(crate) fn reader_newlines_scanned_for_test() -> u64 {
    READER_NEWLINES_SCANNED.with(std::cell::Cell::get)
}

/// Bytes the mount-table reader actually scanned for newlines (test seam).
#[cfg(test)]
pub(crate) fn reader_bytes_scanned_for_test() -> u64 {
    READER_BYTES_SCANNED.with(std::cell::Cell::get)
}

/// Reset the reader scan counters (test seam).
#[cfg(test)]
pub(crate) fn reset_reader_scan_counters_for_test() {
    READER_NEWLINES_SCANNED.with(|counter| counter.set(0));
    READER_BYTES_SCANNED.with(|counter| counter.set(0));
}

// v0.8.0: the inventory full-length mapped-byte reservation is retired
// with the other size gates. Unretained export checks map demand-paged
// under both policies and charge the structural table bytes after the
// parse (the Detailed shape below), so a large object is examined for
// the cost of its tables, not refused for the length of its file. File
// growth across the parse stays fenced by the caller's pin-before/after
// bracket; a stop reached during parsing keeps the window/deadline gap.

/// A previously retained file may already be watched by the instance hooks.
/// Read its exports without mapping it in the observer's shared mm. The
/// ordinary byte/deadline limits and the caller's post-read pin check remain.
#[cfg(test)]
fn read_retained_export_facts_budgeted(
    file: &File,
    wanted: &[&str],
    budget: &mut CaptureWorkBudget,
) -> Result<(ElfAbi, Vec<(String, u64)>), String> {
    if matches!(budget.policy(), DiscoveryPolicy::Inventory(_))
        && !budget.pass_owner_ref().has_active_scan()
    {
        return Err("read failed: inventory discovery requires an active scan".into());
    }
    let facts = read_elf_snapshot(file, budget)
        .and_then(|snapshot| Ok((snapshot.abi(), snapshot.exports_matching(wanted)?)));
    if let Some(reason) = budget.check_deadline_now() {
        return Err(format!("read failed: {reason}"));
    }
    facts
}

/// Demand-paged export facts for unretained files; retained files use bounded
/// reads to avoid invalidating the very instances the observer is watching.
/// Both policies share the sparse structural post-read charge.
#[cfg(test)]
fn read_export_facts_budgeted(
    file: &File,
    wanted: &[&str],
    budget: &mut CaptureWorkBudget,
) -> Result<(ElfAbi, Vec<(String, u64)>), String> {
    if budget.retained_mapped_identity(file).is_some() {
        return read_retained_export_facts_budgeted(file, wanted, budget);
    }
    let (abi, exports, charged) = p11scope_manifest::elf::read_export_facts(file, wanted)?;
    let remaining = budget.remaining_window_io().unwrap_or(0);
    if charged > remaining {
        budget.record_io(usize::try_from(remaining).unwrap_or(usize::MAX));
        return Err(format!("read failed: {IO_CEILING_REASON}"));
    }
    budget.record_io(usize::try_from(charged).unwrap_or(usize::MAX));
    Ok((abi, exports))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanLimits {
    pub per_object_bytes: u64,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InventoryWindowLimits {
    pub(crate) io_bytes: u64,
    pub(crate) work_units: u64,
    pub(crate) decoded_tables: usize,
    pub(crate) decoded_entries: usize,
    pub(crate) interfaces: usize,
}

impl InventoryWindowLimits {
    pub fn new(
        io_bytes: u64,
        work_units: u64,
        decoded_tables: usize,
        decoded_entries: usize,
        interfaces: usize,
    ) -> Result<Self, String> {
        if io_bytes == 0
            || work_units == 0
            || decoded_tables == 0
            || decoded_entries == 0
            || interfaces == 0
        {
            return Err("inventory discovery window limits must all be non-zero".into());
        }
        Ok(Self {
            io_bytes,
            work_units,
            decoded_tables,
            decoded_entries,
            interfaces,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InventoryRetainedLimits {
    table_keys: usize,
    runtime_keys: usize,
    interface_keys: usize,
    inspection_cache_entries: usize,
    export_cache_entries: usize,
    /// Accounted key/value payload bytes. This excludes allocator and BTree
    /// node overhead and is not a heap or RSS measurement.
    cache_bytes: u64,
}

impl InventoryRetainedLimits {
    pub fn new(
        table_keys: usize,
        runtime_keys: usize,
        interface_keys: usize,
        inspection_cache_entries: usize,
        export_cache_entries: usize,
        cache_bytes: u64,
    ) -> Result<Self, String> {
        if table_keys == 0
            || runtime_keys == 0
            || interface_keys == 0
            || inspection_cache_entries == 0
            || export_cache_entries == 0
            || cache_bytes == 0
        {
            return Err("inventory retained discovery limits must all be non-zero".into());
        }
        Ok(Self {
            table_keys,
            runtime_keys,
            interface_keys,
            inspection_cache_entries,
            export_cache_entries,
            cache_bytes,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InventoryDiscoveryLimits {
    pub(crate) per_operation_bytes: u64,
    pub(crate) window: InventoryWindowLimits,
    retained: InventoryRetainedLimits,
}

impl InventoryDiscoveryLimits {
    /// The retained-file ceilings, for pass-limit reshaping that keeps
    /// the run's retained maps.
    #[cfg(test)]
    pub(crate) fn retained(&self) -> InventoryRetainedLimits {
        self.retained
    }

    pub fn new(
        per_operation_bytes: u64,
        window: InventoryWindowLimits,
        retained: InventoryRetainedLimits,
    ) -> Result<Self, String> {
        if per_operation_bytes == 0 {
            return Err("inventory per-operation byte limit must be non-zero".into());
        }
        if per_operation_bytes > window.io_bytes {
            return Err(format!(
                "inventory per-operation byte limit {per_operation_bytes} exceeds the {}-byte window",
                window.io_bytes
            ));
        }
        Ok(Self {
            per_operation_bytes,
            window,
            retained,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoveryPolicy {
    DetailedLegacy,
    Inventory(InventoryDiscoveryLimits),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct WindowId(u64);

impl WindowId {
    pub const fn new(id: u64) -> Self {
        Self(id)
    }
}

#[derive(Debug, Clone)]
pub struct WindowToken {
    pub(crate) domain: Arc<BudgetDomain>,
    pub(crate) id: WindowId,
}

impl PartialEq for WindowToken {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id && Arc::ptr_eq(&self.domain, &other.domain)
    }
}

impl Eq for WindowToken {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanCheckpoint {
    pub(crate) token: WindowToken,
    pub(crate) serial: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowReceipt {
    pub(crate) id: WindowId,
    pub(crate) io_bytes: u64,
    pub(crate) work_units: u64,
    pub(crate) stop_reason: Option<&'static str>,
}

impl WindowReceipt {
    pub const fn id(&self) -> WindowId {
        self.id
    }

    pub const fn io_bytes(&self) -> u64 {
        self.io_bytes
    }

    pub const fn work_units(&self) -> u64 {
        self.work_units
    }

    pub const fn stop_reason(&self) -> Option<&'static str> {
        self.stop_reason
    }
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            // v0.8.0: both allowances are time/progress budgets enforced
            // incrementally as bytes stream, never whole-size gates (no
            // object is refused for its own size). 256 MiB bounds one
            // operation's reads (a snapshot, a hash, one module's data
            // pages); the 512 MiB total bounds the capture. Measured
            // (cgroup-256 Task 5, 2026-09-17): libxul.so is 183,575,264
            // bytes on disk with 63,639,548 readable data bytes, so the
            // old 64 MiB allowance starved its snapshots; 256 MiB holds
            // it with margin while still bounding the worst case.
            // Numeric literal: the artifact contract parses this
            // expression to check the docs quote it.
            per_object_bytes: 256 * 1024 * 1024,
            total_bytes: DETAILED_CAPTURE_IO_BYTES,
        }
    }
}

/// Entry counts plus accounted bytes for the carried file-fact maps,
/// for twins that assert the carried map is genuinely full. A named
/// struct (never a positional tuple): adding a map must break every
/// reader at compile time instead of silently shifting an index.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RetainedFileCounts {
    pub(crate) inspection: usize,
    pub(crate) export: usize,
    pub(crate) refusal: usize,
    pub(crate) loader: usize,
    pub(crate) preopen: usize,
    pub(crate) bytes: u64,
}

/// Carried decode-cursor counts. Named for the same reason as
/// [`RetainedFileCounts`]: positional indexing would silently survive
/// a shape change.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CursorCounts {
    pub(crate) cursors: usize,
    pub(crate) unfinished: usize,
}

/// One capture's concrete discovery allowance. Memory snapshots and file hashes
/// spend the same byte total; cardinality counters stop decoded-record amplification.
///
/// The pass budget itself (allowances, stops, windows, cursor) lives in
/// the owned [`super::scan_pass::ScanPassOwner`]; this struct keeps the
/// retained caches, identity stores and disclosure tallies and delegates
/// every budget interaction to it.
#[derive(Debug)]
pub struct CaptureWorkBudget {
    pass: super::scan_pass::ScanPassOwner,
    retained_mapped: crate::discovery::identity::RetainedMappedIdentities,
    kernel_anchor_exclusions: crate::discovery::kernel_identity::KernelAnchorExclusions,
    table_candidates: usize,
    decoded_table_entries: usize,
    admitted_tables: BTreeSet<TableIdentity>,
    /// Earlier passes' cached tables recognized as already admitted: the
    /// resumed sweep re-examines the read overlap, and a cached row
    /// re-decoded there is a repeat, not a new record. A side set, never
    /// capacity-counted.
    resumed_tables: BTreeSet<TableIdentity>,
    admitted_runtime_tables: BTreeSet<RuntimeTableIdentity>,
    // One current fingerprint per admitted runtime table position. This
    // map is bounded by admitted_runtime_tables, including invalid words
    // without placing their values in diagnostic/output records.
    runtime_table_contents: BTreeMap<(ProcessViewId, u64, u64, usize), (u64, u64)>,
    inspected_files: BTreeMap<InspectedFileKey, InspectedFile>,
    elf_export_facts: BTreeMap<InspectedFileKey, ElfExportFacts>,
    /// Over-cap ELF header-table refusals by file identity: a repeat
    /// scan of the unchanged file reuses the named refusal with zero
    /// reads instead of re-probing its header every pass.
    table_cap_refusals: BTreeMap<InspectedFileKey, String>,
    /// Dynamic loader facts one completed loader arm read and revalidated.
    /// A later arm of the same unchanged loader file reuses them instead of
    /// re-reading the whole loader for its locator, snapshot and both
    /// revalidation brackets.
    loader_elf_facts: BTreeMap<LoaderFactsKey, LoaderElfFacts>,
    /// Export facts one completed examination proved, keyed before any
    /// open (mount namespace plus maps and target identity). The pre-open
    /// consult hits here for unchanged files where the post-open cache
    /// never stores; every other filesystem never consults and never
    /// stores, keeping its flow byte-identical. Entries share the
    /// retained byte ceiling with the other file-fact maps (separate
    /// entry count, like the refusal map).
    preopen_file_facts: BTreeMap<PreopenFileKey, PreopenEntry>,
    /// Keys of this pass's file-fact maps that a lookup hit or an insertion
    /// touched. Carried entries missing here are dead for this pass (a
    /// changed pin, a replaced library, a remounted overlay) and are the
    /// only entries an insertion may reclaim. Taken into the carried
    /// `RetainedFileFacts` at the end of the pass so the next pass can
    /// prefer entries dead since then.
    touched_inspected_files: BTreeSet<InspectedFileKey>,
    touched_loader_elf_facts: BTreeSet<LoaderFactsKey>,
    touched_preopen_files: BTreeSet<PreopenFileKey>,
    /// The previous pass's touched keys, installed with a carried bundle.
    /// An entry the previous pass used but this pass has not reached yet
    /// is still live for a member walked later, so it is only a fallback
    /// eviction candidate; an entry untouched in both passes is reclaimed
    /// first.
    previous_touched_inspected_files: BTreeSet<InspectedFileKey>,
    previous_touched_loader_elf_facts: BTreeSet<LoaderFactsKey>,
    previous_touched_preopen_files: BTreeSet<PreopenFileKey>,
    /// Whether this budget installed a non-empty carried bundle. Only
    /// such a budget can hold a carried entry this pass has not touched;
    /// every other budget's entries were inserted here and are touched,
    /// so it refuses a full map or byte ceiling without scanning.
    carries_file_facts: bool,
    /// Test-only: pre-open consult hits served. Twins assert reuse
    /// counts through this without depending on byte or timing noise.
    #[cfg(test)]
    preopen_hits: u64,
    /// Test-only: insertion refusals that ran the untouched-entry
    /// eviction scan. Capture and engine budgets never carry file facts
    /// and must keep the O(1) refusal.
    #[cfg(test)]
    eviction_scans: u64,
    interface_records: usize,
    admitted_interfaces: BTreeSet<InterfaceIdentity>,
    /// Earlier passes' cached interfaces recognized as already admitted,
    /// like [`Self::resumed_tables`].
    resumed_interfaces: BTreeSet<InterfaceIdentity>,
    /// New distinct candidates refused by the cardinality ceilings. Sticky
    /// and never reset: the engine snapshots the pair around each scan, and
    /// a delta proves that scan refused something new (bounded/incomplete)
    /// even when the one-time exhaustion evidence was already published by
    /// an earlier scan. Repeat recognition never touches these.
    table_refusals: u64,
    interface_refusals: u64,
    table_exhaustion_reported: bool,
    interface_exhaustion_reported: bool,
    /// Deep scans this pass classified as kernel threads with no user
    /// memory (verified absence, never a refusal). Sticky and never reset:
    /// the pass summary discloses the count once instead of repeating one
    /// gap per thread.
    kernel_thread_absences: u64,
    retained_cache_bytes: u64,
    /// Processes whose memory re-scan failed while exiting (see
    /// [`crate::discovery::exit_rescan`]): capture-lifetime, read by the
    /// engine. It rides this budget because every production scan
    /// threads the capture's one budget.
    exit_rescans: crate::discovery::exit_rescan::ExitRescanLedger,
    /// `--exclude-module` inputs for this capture (set once before scanning,
    /// read by every member scan). Empty means "exclude nothing".
    excludes: Vec<PathBuf>,
    /// Files skipped as excluded by the operator, one record per (pid, file)
    /// encounter. Accumulated across member scans; the caller aggregates by
    /// file identity for process counts after all scans complete.
    excluded: Vec<ExcludedRecord>,
    /// `--forwarding-module` inputs for this capture (set once before
    /// scanning). Unlike excludes they filter nothing: evidence assembly
    /// matches them against mapped files to mark declared layers.
    forwarding: Vec<PathBuf>,
    /// File identities (`st_dev`, `st_ino`) of the program objects named
    /// by accepted manifests that hook table getters. Unlike `--module`
    /// they narrow nothing: a mapped file with one of these identities is
    /// memory-scanned for function tables like a provider, so a process
    /// that fetched its table before the capture is still counted.
    getter_objects: Vec<(u64, u64)>,
    /// Explicit `--identity-backend userspace`: the deep-scan witness
    /// stays off (no BPF load) and refused overlay ranges keep a named
    /// reason instead of proving.
    explicit_userspace: bool,
    /// Whether the view this scan examines is currently member-stop-held
    /// (frozen by this capture's first-map stop, likely mid-loader): an
    /// empty table decode under a freeze proves no absence, so completion
    /// and the verified-absence row withhold until a later pass re-reads.
    /// Set by the engine scan funnels per scan (never by the scan itself);
    /// inspect/probe budgets never hold and keep the default.
    scan_view_held: bool,
}

/// Retained-cache entry counts plus accounted bytes on a live
/// budget. A named struct (never a positional tuple): adding a cache
/// must break every reader at compile time, like
/// [`RetainedFileCounts`].
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BudgetRetainedCounts {
    pub(crate) tables: usize,
    pub(crate) runtime_tables: usize,
    pub(crate) interfaces: usize,
    pub(crate) inspected: usize,
    pub(crate) exports: usize,
    pub(crate) bytes: u64,
}

impl Default for CaptureWorkBudget {
    fn default() -> Self {
        Self::new(ScanLimits::default())
    }
}

pub struct ScanRequest<'a> {
    pub pid: u32,
    /// `--module` hints; empty means "every object exporting a registry symbol".
    pub hints: &'a [PathBuf],
    pub hooks: &'a HookRegistry,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannedEntry {
    pub name: &'static str,
    pub object: ObjectKey,
    pub object_path: String,
    pub file_offset: u64,
}

#[derive(Debug, Clone)]
pub struct ScannedTable {
    pub version: (u8, u8),
    /// "full" or "known_prefix" — the `WalkOutcome` label the manifest uses.
    pub walk: &'static str,
    pub entries: Vec<ScannedEntry>,
    /// Published names whose slot held a NULL pointer — evidence, not entries.
    pub null_entries: Vec<&'static str>,
    /// Entries this scan decoded but reconciliation could not bind to a comparable
    /// pinned object. Kept here so they stay counted
    /// as *seen* and are reported as skipped, exactly like the NULL ones: a
    /// record the scan read and could not use is evidence, not silence.
    pub unpinned: Vec<Skipped>,
    /// Address of the version word in the target, for interface cross-reference.
    pub address: u64,
    /// Exact object-relative location of that version word. Runtime addresses
    /// are generation-local and never identify a table across remaps.
    pub file_offset: Option<u64>,
    /// True only when a live provider export returned this table: the address
    /// came from an observed `C_GetFunctionList`, `C_GetInterfaceList` or
    /// `C_GetInterface` return,
    /// not from heuristic memory decode. Recorded at lowering time, when the
    /// process generation brackets the address — never reconstructed later
    /// from a retained address, which would be generation-local garbage.
    pub live_return: bool,
    /// True once a manifest structurally agreed with this table: a fallback
    /// proof verified version, name claims, and exact targets, so the table
    /// inherits the manifest's name authority. Derived per rebuild by the
    /// engine, which re-binds every fallback proof from current inputs —
    /// never decoded, never retained across input changes (a retired module
    /// takes its marks with it).
    pub manifest_supported: bool,
    /// True when the 3.x extension is structurally impossible: the full
    /// declared extent was readable, the 68-slot legacy prefix validated,
    /// and the first structural failure — unmapped, file-backed
    /// non-executable, or anonymous non-executable memory — falls in
    /// `68..92`, refuting the 92-wide and 104-wide layouts. Executable
    /// anonymous memory and executable unusable-path mappings never set
    /// it. Set only by `decode_candidate`; truncation,
    /// `decode_observed_words`, and anchor recovery never set it. A
    /// same-address re-decode unions it like the other monotonic
    /// observation flags — a later full-extent decode that refutes
    /// nothing cannot clear an earlier proof until a complete rescan
    /// replaces the module — but a remap onto a new address takes the
    /// fresh decode's verdict: the union never carries proof the fresh
    /// decode lacks (see `merge_scanned_module`). Ignored by `PartialEq`.
    pub extension_impossible: bool,
}

impl PartialEq for ScannedTable {
    fn eq(&self, other: &Self) -> bool {
        // Publication evidence is monotonic observation, not identity: a
        // heuristic instance and a live-returned instance of one table are
        // the same table, and `merge_scanned_module` unions their flags.
        // Comparing flags here would duplicate one table into rival
        // admissions whenever two sources decoded it.
        self.version == other.version
            && self.walk == other.walk
            && self.entries == other.entries
            && self.null_entries == other.null_entries
            && self.unpinned == other.unpinned
            && self.address == other.address
            && self.file_offset == other.file_offset
    }
}

impl Eq for ScannedTable {}

impl ScannedTable {
    /// Slots this table decoded: entries plus NULL holes plus records
    /// reconciliation moved aside. Stable across reconciliation, which
    /// moves entries to `unpinned` without changing the sum — so every
    /// consumer sizes this table by this count, never by re-reading the
    /// declared version's layout.
    pub(crate) fn decoded_slot_count(&self) -> usize {
        self.entries.len() + self.null_entries.len() + self.unpinned.len()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannedInterface {
    pub index: usize,
    /// "exact_standard" | "other" | "null" | "unreadable". "unreadable" covers all
    /// ways a name does not become text: the read failed, no NUL appeared before the
    /// mapping end or `INTERFACE_NAME_CAP`, or the pointer was outside this object's
    /// readable pages and was deliberately not dereferenced.
    pub name_class: &'static str,
    /// Kept for `inspect` and manifests only; never rendered in capture output.
    pub name_lossy: Option<String>,
    /// Exact bounded bytes used only for private cross-view alias identity.
    /// They are never rendered in capture output.
    pub name_private: Option<Vec<u8>>,
    pub flags: u64,
    /// Index into `ScannedModule::tables`. A triple is only accepted as an interface
    /// when its function-list pointer names a table this scan decoded, so this is
    /// `Some` today; the option keeps room for recording undecoded targets later.
    pub table: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    pub subject: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannedModule {
    /// The kernel `vm_file` identity of the file this scan opened and read
    /// (`identity::self_mapped_identity`), when `map_files` was readable:
    /// the later pin must reopen exactly this file (a maps key alone is
    /// not one file on btrfs). `None` when unreadable or not scanned.
    pub mapped_identity: Option<crate::discovery::identity::FileIdentity>,
    /// Whether this scan proved the maps key is this file's identity
    /// ([`MappedFile::key_is_identity`]): any range rendered under `key`
    /// in any process is this file, so shape coverage may credit it.
    /// False for synthesized modules (heap-lowered records, loader
    /// prearm, projections, manifests) and whenever the proof was
    /// unavailable.
    pub key_is_identity: bool,
    /// Capture-local owner of every table and target contribution in this module.
    pub view: ProcessViewId,
    pub mount_namespace: MountNamespaceId,
    pub key: ObjectKey,
    /// Scan evidence (F7b): this object's candidate group covers a
    /// shared executable file offset from two mappings at different
    /// addresses — a second load of the same file in this process
    /// (notably a `dlmopen` private-namespace double-load). Set by
    /// [`duplicate_exec_coverage`] at scan time; modules synthesized
    /// without group evidence (heap-lowered records, loader prearm,
    /// single-mapping projections) carry `false`.
    pub double_loaded: bool,
    /// The operator-named `--module` input the narrowing attributed this
    /// opened file to (verbatim path string, or an inode alias confirmed
    /// against the opened files), evaluated at scan time while the file is
    /// open. `None` with no `--module` inputs, when the narrowing
    /// attributes the object to no hint, or for modules synthesized without
    /// scan evidence. The planner reads it for the operator-named closure
    /// exception only; it changes no scan filtering.
    pub module_hint: Option<PathBuf>,
    /// Scan evidence: how many same-file loads this object's candidate
    /// group covers, from [`duplicate_exec_load_count`] — 1 for a
    /// single load, 2+ for overlapping executable file-offset coverage
    /// at distinct addresses (notably `dlmopen` private-namespace
    /// loads). The loader-timing gate compares this count across
    /// scans: a third load keeps `double_loaded` true on both sides
    /// but moves the count, and that new instance's first calls went
    /// unobserved. Modules synthesized without group evidence
    /// (heap-lowered records, loader prearm, single-mapping
    /// projections) carry 1. Merges keep the maximum — a partial pass
    /// that sees fewer loads is not fresh evidence of fewer loads —
    /// and only a complete-scan replacement lowers it.
    pub same_file_loads: u32,
    /// Scan evidence: the kernel witness proved this module's trigger
    /// range is the pre-copy-up lower file at this index of the
    /// mount-table candidate list (not the opened upper file). The pin
    /// recomputes the same list and reopens this index, and the
    /// proof-time `mapped_identity` binds it to the proof. `None` for
    /// every other module. The candidate path itself is never stored.
    pub pre_copy_up: Option<u32>,
    pub path: String,
    /// Scan evidence: this module's tables scan ran to completion in a real
    /// process scan with no truncating skip (`scan_skip_truncates`), I/O
    /// ceiling, budget/table-cap stop, short read or refusal on this module.
    /// The sole-complete-table grant requires it: "exactly one table" is only
    /// proven when the scan that found one finished. Default `false` for every
    /// synthesized module (heap-lowered records, loader prearm, projections,
    /// manifests); merges AND it and clear it when the union grows.
    pub tables_scan_finished: bool,
    /// Scan evidence: the pre-withhold decode stop verdict (`!decode_finished`
    /// at the scan site) — the scan hit I/O exhaustion, a stop, a short
    /// read or a refusal on this module. Unlike [`Self::tables_scan_finished`],
    /// an unproven (held, re-prove-debt) decode leaves this clear: the
    /// table-gap backstop requires it clear, so a stopped or refused module
    /// keeps its stop row only, while an unproven-but-unstopped module
    /// is still owed the backstop row. Default `false` for every
    /// synthesized module (no stop verdict); merges OR it — a stop on
    /// either side withholds — and the copy and the metadata
    /// restoration carry it, so no synthesized or metadata shell can
    /// clear a retained verdict or invent one.
    pub tables_decode_stopped: bool,
    /// Scan evidence: a table decode was attempted for this module at
    /// the scan site, whether or not it finished or found tables.
    /// `false` for modules synthesized without a decode attempt
    /// (mapping projections, loader prearm, kernel-record lowerings,
    /// manifests): the table-gap backstop owes them no row, since a
    /// gap for a module that was never decoded is a wrong result.
    /// Merges OR it — an attempt on either side counts.
    pub table_decode_attempted: bool,
    /// Scan evidence: what the file's ELF structure proves about its
    /// executable bytes (see `RawScanElfFacts`). Any verdict other
    /// than `CodeOnly` files the not-scanned RX gap instead of
    /// verified absence — in the scan for every examined module
    /// whatever tables decoded, and in the table-gap backstop for
    /// unproven-but-unstopped leftovers. `Unevaluated` for every
    /// synthesized module (no file was read — never `CodeOnly`,
    /// which claims a proof that was never taken); merges combine
    /// with `HoldsData` winning, then `Unproven`, and `Unevaluated`
    /// neutral (a never-read shell neither clears nor poisons the
    /// other side's verdict), and the copy and the metadata
    /// restoration carry it, so no synthesized or metadata shell can
    /// clear retained RX evidence or invent it.
    pub rx_segment_proof: RxSegmentProof,
    /// Scan evidence: the scan read and decoded every described RX data
    /// range of this object (see `DecodeCursor::rx_examined`). `false`
    /// for every synthesized module and whenever any range was not fully
    /// examined: the table-gap backstop then names the RX gap, while an
    /// examined module is owed no "not scanned" row. Merges AND it (a
    /// gap on either side withholds), and the copy and the metadata
    /// restoration carry it, so no synthesized or metadata shell can
    /// claim an examination that was never taken.
    pub rx_examined: bool,
    /// ABI used by the userspace memory decoder. Present only when this module
    /// came from `scan_process_view`; mapping and kernel-record projections do
    /// not manufacture this provenance.
    #[doc(hidden)]
    pub decoder_abi: Option<ElfAbi>,
    pub exports: Vec<String>,
    pub tables: Vec<ScannedTable>,
    pub interfaces: Vec<ScannedInterface>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanOutcome {
    Scanned {
        modules: Vec<ScannedModule>,
        skipped: Vec<Skipped>,
        scan_ms: u64,
    },
    /// `/proc/<pid>/mem` was not accessible (spec §4.1 step 3, §4.9) — never fatal.
    /// Objects are still identified from `maps` + `.dynsym`, so `inspect` can answer
    /// "which providers does this process map" without any ptrace access; their
    /// `tables` are empty because tables live only in memory.
    Unavailable {
        reason: &'static str,
        modules: Vec<ScannedModule>,
        skipped: Vec<Skipped>,
    },
}

impl ScanOutcome {
    /// Presentation requires the scanner's complete initial/final mapping
    /// bracket. This grants no absence, provider or call-attribution authority.
    /// Memory-unavailable and successfully empty scans can complete that bracket.
    pub(crate) fn mapping_scan_completed(&self) -> bool {
        let skipped = match self {
            Self::Scanned { skipped, .. } | Self::Unavailable { skipped, .. } => skipped,
        };
        !skipped.iter().any(|skip| {
            [
                INITIAL_MAPS_UNAVAILABLE_REASON,
                FINAL_MAPS_UNAVAILABLE_REASON,
                SCAN_GENERATION_CHANGED_REASON,
            ]
            .iter()
            .any(|reason| skip.reason.starts_with(reason))
        })
    }

    pub fn modules(&self) -> &[ScannedModule] {
        match self {
            Self::Scanned { modules, .. } | Self::Unavailable { modules, .. } => modules,
        }
    }

    pub fn skipped(&self) -> &[Skipped] {
        match self {
            Self::Scanned { skipped, .. } | Self::Unavailable { skipped, .. } => skipped,
        }
    }

    /// `Some(reason)` when the table scan could not run.
    pub fn unavailable_reason(&self) -> Option<&'static str> {
        match self {
            Self::Scanned { .. } => None,
            Self::Unavailable { reason, .. } => Some(reason),
        }
    }
}

#[cfg(test)]
impl ReplayProof {
    fn carried(self) -> Option<ScannedTable> {
        match self {
            Self::Carried(table) => Some(table),
            Self::Divergent | Self::Refused => None,
        }
    }
}

/// Returns every non-NULL function pointer in one complete table snapshot.
/// Addresses are capture-local and are used only to close the maps-A/maps-B
/// stability bracket; callers must not persist them as identity.
/// Test-only: production sizes reads by the decoded slot count
/// (`exact_table_addresses_n`).
#[cfg(test)]
pub(crate) fn exact_table_addresses(snapshot: &[u8], layout: LinuxLayout) -> Option<Vec<u64>> {
    let word = read_word_le(snapshot, layout, 0).ok()?;
    let (_, spans, _) = spans_for(word)?;
    exact_table_addresses_n(
        snapshot,
        layout,
        spans.iter().map(|span| span.fields().len()).sum(),
    )
}

/// Every 8-byte-aligned candidate in one snapshot, longest match kept on overlap.
/// The second return carries the one bounded exhaustion reason, if decoding stopped.
#[cfg(test)]
fn detect_tables(
    snapshot: &[u8],
    base_address: u64,
    maps: &MapIndex<'_>,
    budget: &mut CaptureWorkBudget,
) -> (Vec<ScannedTable>, Vec<String>) {
    detect_tables_for_layout(LinuxLayout::Lp64, snapshot, base_address, maps, budget)
}

#[cfg(test)]
fn detect_tables_for_layout(
    layout: LinuxLayout,
    snapshot: &[u8],
    base_address: u64,
    maps: &MapIndex<'_>,
    budget: &mut CaptureWorkBudget,
) -> (Vec<ScannedTable>, Vec<String>) {
    detect_tables_with_clock(
        layout,
        snapshot,
        base_address,
        maps,
        budget,
        None,
        &[],
        crate::attach::monotonic_ns,
    )
}

/// `CK_INTERFACE` triples in one snapshot that name a table this scan decoded.
/// The triple's own address is not recorded, so no `base_address` is needed here.
#[cfg(test)]
fn scan_interfaces(
    snapshot: &[u8],
    mem: &impl ScanMemory,
    tables: &[ScannedTable],
    maps: &MapIndex<'_>,
    key: ObjectKey,
    budget: &mut CaptureWorkBudget,
    operation_bytes: &mut u64,
) -> (Vec<ScannedInterface>, Vec<String>) {
    scan_interfaces_for_layout(
        LinuxLayout::Lp64,
        snapshot,
        0,
        mem,
        tables,
        maps,
        key,
        budget,
        operation_bytes,
        None,
    )
}

/// `entry.start..entry.end` from the target, in ≤1 MiB chunks. A partial read simply
/// advances and retries; only a failed or zero-length read ends the mapping, keeping
/// what was read so far. The second return says why it stopped short — everything past
/// that point went unscanned, and the caller must record that rather than imply it was
/// examined and found empty. Test-only: production always reads through
/// [`read_mapping_from`], even from offset zero.
#[cfg(test)]
fn read_mapping(
    mem: &impl ScanMemory,
    entry: &MapEntry,
    budget: &mut CaptureWorkBudget,
    operation_bytes: &mut u64,
) -> (Vec<u8>, Option<String>, bool) {
    read_mapping_from(mem, entry, 0, budget, operation_bytes)
}

/// Upper-layer candidate for a merged path, read back from a mount
/// table: the overlay mount with the longest mountpoint prefix of the
/// path contributes its `upperdir` joined with the path's remainder.
/// `None` when no overlay row covers the path, the row names no
/// upperdir, or the remainder escapes (fail closed). Shares the row
/// scan with [`lower_candidates_from_mountinfo`], so the same caller
/// rules apply: the same normalized merged path and mount table on
/// both sides of a comparison. Test-only: production reads through
/// [`upper_rooted_candidate_from_mountinfo`], and this wrapper's
/// suite pins the shared parse.
#[cfg(test)]
pub(crate) fn upper_candidate_from_mountinfo(
    mountinfo: &str,
    merged: &std::path::Path,
) -> Option<std::path::PathBuf> {
    upper_rooted_candidate_from_mountinfo(mountinfo, merged).map(|(_, candidate)| candidate)
}

/// Prove one witness-requiring provider file with the original-file
/// witness: `None` joins, `Some` refuses with the gap reason. Runs once
/// per file at the provider branch; every range of the group shares the
/// file, so the one verdict over the first witness-requiring range
/// covers all of them. A group whose ranges straddle a copy-up (one
/// process mapping the provider both before and after) joins its stale
/// ranges with the fresh ones on a same-file verdict; per-range proving
/// would exhaust the per-scan budget on honest multi-range joins, so
/// the mixed-mapping corner stays disclosed, not proved (see the
/// overlay copy-up section in `docs/known-limitations.md`). An
/// unavailable verdict with a diagnosis refuses with the canonical
/// prefix plus the plain-words stage; without one the reason stays the
/// exact canonical string.
/// The K1 twins' harness entry: one held query plus its refusal.
/// Production joins through `witness_join_with_copyup` (which adds the
/// copy-up fallback); the twins pin the witness-level rule underneath.
#[cfg(test)]
pub(crate) fn witness_join(
    io: &mut impl ScanIo,
    view: &ProcessView,
    file: &File,
    held: &MappedFile,
    key: ObjectKey,
    range: (u64, u64),
    budget: &mut CaptureWorkBudget,
) -> Option<String> {
    witness_refusal(&io.prove_original_file_diagnosed(view, file, held, key, range, budget))
}

// Test-only: force the pre-open facts consult on. Production gates it
// on overlayfs / 9p mounts (whose files lib tests never see); tests run
// on tmpfs and drive the consult with real target identity instead.
#[cfg(test)]
thread_local! {
    pub(crate) static FORCE_PREOPEN_FACTS_CONSULT: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}
// (device, inode) of the file the last `lower_proven_key` call was
// asked to bind (test seam).
#[cfg(test)]
thread_local! {
    static LOWER_PROVEN_RESOLVED: std::cell::Cell<Option<(u64, u64)>> =
        const { std::cell::Cell::new(None) };
}

/// The file the last `lower_proven_key` call received (test seam).
#[cfg(test)]
pub(crate) fn lower_proven_resolved_for_test() -> Option<(u64, u64)> {
    LOWER_PROVEN_RESOLVED.with(std::cell::Cell::get)
}

/// Reset the lower-resolve seam (test seam).
#[cfg(test)]
pub(crate) fn reset_lower_proven_resolved_for_test() {
    LOWER_PROVEN_RESOLVED.with(|seam| seam.set(None));
}

#[cfg(test)]
pub(crate) mod maps_read_test {
    use std::cell::RefCell;

    type Observer = Box<dyn FnMut(usize)>;
    thread_local! {
        static OBSERVER: RefCell<Option<Observer>> = RefCell::new(None);
    }

    struct Restore(Option<Observer>);
    impl Drop for Restore {
        fn drop(&mut self) {
            OBSERVER.with(|observer| observer.replace(self.0.take()));
        }
    }

    pub(crate) fn observe<T>(observer: impl FnMut(usize) + 'static, run: impl FnOnce() -> T) -> T {
        let previous = OBSERVER.with(|current| current.replace(Some(Box::new(observer))));
        let _restore = Restore(previous);
        run()
    }

    pub(super) fn returned(bytes: usize) {
        OBSERVER.with(|observer| {
            if let Some(observer) = observer.borrow_mut().as_mut() {
                observer(bytes);
            }
        });
    }
}

#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MapsSweepBudgetState {
    pub(crate) attempted_io_bytes: u64,
    pub(crate) stop: Option<&'static str>,
    pub(crate) stop_reported: bool,
    pub(crate) window: Option<(u64, Option<&'static str>)>,
    pub(crate) window_exhaustions: u64,
}

pub fn scan_pid(
    request: &ScanRequest<'_>,
    budget: &mut CaptureWorkBudget,
) -> Result<ScanOutcome, String> {
    let started = Instant::now();
    let view = match ProcessView::open_with_budget(ProcessViewId(0), request.pid, budget) {
        Ok(view) => view,
        Err(error) => {
            // Construction uses this scan's allowance too. Only the actual
            // budget stop state changes the public result scope; ordinary
            // identity/read failures remain errors. A deadline may have passed
            // inside the failed proof before its next budget clock poll.
            if let Some(reason) = budget
                .check_deadline_now()
                .or_else(|| budget.stopped_reason())
            {
                return Ok(scan_stopped_before_view(started, reason));
            }
            return Err(error);
        }
    };
    scan_process_view(request, &view, budget)
}

/// Scan through an already accepted process-generation pin. Capture discovery uses
/// this entry point so one monotonically allocated `ProcessViewId` owns every result.
pub fn scan_process_view(
    request: &ScanRequest<'_>,
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
) -> Result<ScanOutcome, String> {
    let result = scan_process_view_with_io(request, view, budget, &mut ProcScanIo::new());
    #[cfg(test)]
    crate::first_use_probe::scan_returned(view, true, budget, &result);
    result
}

/// The real scan over `view` with one scripted maps line and a
/// `/proc/<pid>/mem` open that fails with the no-errno `message` (as
/// `ProcScanIo::open_mem` wraps `with_filesystem` failures), for engine
/// tests that compose the scan's mem classification with the engine's
/// latch decision.
#[cfg(test)]
pub(crate) fn scan_with_wrapped_mem_failure_for_test(
    request: &ScanRequest<'_>,
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
    message: &str,
) -> Result<ScanOutcome, String> {
    struct WrappedMemFailure(String);
    impl ScanIo for WrappedMemFailure {
        type Memory = File;
        fn open_maps(
            &mut self,
            _: &ProcessView,
            _: &mut CaptureWorkBudget,
        ) -> std::io::Result<Box<dyn Read>> {
            Ok(Box::new(std::io::Cursor::new(
                b"00400000-00401000 r--p 00000000 08:01 1234 /bin/true\n".to_vec(),
            )))
        }
        fn open_mem(
            &mut self,
            _: &ProcessView,
            _: &mut CaptureWorkBudget,
        ) -> std::io::Result<File> {
            Err(std::io::Error::other(self.0.clone()))
        }
        fn final_generation(
            &mut self,
            view: &ProcessView,
            _: &mut CaptureWorkBudget,
        ) -> Result<(), String> {
            view.run_while_same(|| ())
        }
    }
    scan_process_view_with_io(
        request,
        view,
        budget,
        &mut WrappedMemFailure(message.into()),
    )
}

/// The live exit shape: [`scan_with_wrapped_mem_failure_for_test`]'s
/// scan whose closing bracket the same exit also fails — the re-read of
/// the maps refuses and the final generation check reports the original
/// process gone — so the bracket clears its modules.
/// The scripted maps line names no provider file, so the first read's
/// stashed listing is empty.
#[cfg(test)]
pub(crate) fn scan_with_exit_cut_bracket_for_test(
    request: &ScanRequest<'_>,
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
    message: &str,
) -> Result<ScanOutcome, String> {
    scan_with_exit_cut_bracket_maps_for_test(
        request,
        view,
        budget,
        message,
        b"00400000-00401000 r--p 00000000 08:01 1234 /bin/true\n".to_vec(),
    )
}

/// [`scan_with_exit_cut_bracket_for_test`] with the first read's maps
/// text supplied by the caller.
#[cfg(test)]
pub(crate) fn scan_with_exit_cut_bracket_maps_for_test(
    request: &ScanRequest<'_>,
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
    message: &str,
    maps: Vec<u8>,
) -> Result<ScanOutcome, String> {
    struct ExitCutBracket {
        message: String,
        maps_reads: usize,
        maps: Vec<u8>,
    }
    impl ScanIo for ExitCutBracket {
        type Memory = File;
        fn open_maps(
            &mut self,
            _: &ProcessView,
            _: &mut CaptureWorkBudget,
        ) -> std::io::Result<Box<dyn Read>> {
            self.maps_reads += 1;
            if self.maps_reads > 1 {
                return Err(std::io::Error::other(
                    "process generation changed before target access",
                ));
            }
            Ok(Box::new(std::io::Cursor::new(self.maps.clone())))
        }
        fn open_mem(
            &mut self,
            _: &ProcessView,
            _: &mut CaptureWorkBudget,
        ) -> std::io::Result<File> {
            Err(std::io::Error::other(self.message.clone()))
        }
        fn final_generation(
            &mut self,
            _: &ProcessView,
            _: &mut CaptureWorkBudget,
        ) -> Result<(), String> {
            Err("original process exited during cold filesystem proof".into())
        }
    }
    scan_process_view_with_io(
        request,
        view,
        budget,
        &mut ExitCutBracket {
            message: message.into(),
            maps_reads: 0,
            maps,
        },
    )
}

#[cfg(test)]
pub(crate) fn bracket_refusal_for_test(
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
) -> ScanOutcome {
    tests::bracket_refusal(view, budget)
}

#[cfg(test)]
pub(crate) fn final_maps_refusal_for_test(
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
    read_failure: bool,
) -> ScanOutcome {
    tests::final_maps_refusal(view, budget, read_failure)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[path = "export_linkage_tests.rs"]
mod export_linkage_tests;

#[cfg(test)]
#[path = "scan_kthread_tests.rs"]
mod scan_kthread_tests;

#[cfg(test)]
#[path = "hostile_tables_tests.rs"]
mod hostile_tables_tests;
