//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Pins objects — manifest-recorded or scan-discovered — to their current identity
//! without holding read leases. `check_unchanged` gives cheap, best-effort change
//! detection via `(ino, size, ctime)`; it is not a security boundary — the leased,
//! provenance-checked verification path it replaces was removed by
//! Productization Slice 1a (formerly `src/verify.rs`, restorable from history).
//!
//! Mount-table churn tolerance: view-local identity resolution re-reads the
//! view's `/proc/<pid>/mountinfo` exactly once when the fd's mount row is
//! missing from the first read, then re-resolves in the fresh table. Any other
//! resolution failure — or a mount still missing after the re-read — fails
//! with today's error text unchanged, so the retry only ever converts churn
//! flakes into successes and never masks a genuine failure.

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::{AsRawFd as _, RawFd};
use std::os::unix::fs::{FileExt as _, MetadataExt as _};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use p11scope_manifest::identity::{
    IdentityKind, InspectedObject, MappingFileKey, fd_mount_id, inspect_file_with_reader_exporting,
    is_missing_mount_id_error, mapping_file_key_in_mountinfo, maps_file_key, maps_object_key,
};
use p11scope_manifest::manifest::{Manifest, Resolution};
use scopekit_elf::ElfAbi;
use scopekit_heldfile::{open_object, open_regular};
use scopekit_identity::file::probe::{
    KernelSelfMappingProbe, SelfMappedFallback, SelfMappingProbe,
};
use scopekit_procfs::maps::{Device, MapEntry, ObjectKey};

use super::handle_table::{AcquireOutcome, DeferredReason, Filing, HandleTable, Held, TableHandle};
use super::refresh_queue::RetirementProof;

mod file_proofs_identity;
mod file_proofs_keys;
mod file_proofs_mounts;
mod file_proofs_open;
mod manifest_pin;
mod manifest_pin_read;
mod pins_aliases;
mod pins_basics;
mod pins_mutations;
mod pins_resolve;
mod pins_retire;
mod pins_table;
mod pins_views;
mod prearm_pin;
mod retained;
mod scanned_bind;
mod scanned_bind_modules;

pub(crate) use self::file_proofs_identity::*;
pub use self::file_proofs_keys::*;
use self::file_proofs_mounts::*;
pub use self::file_proofs_open::*;
pub use self::manifest_pin::*;
pub use self::manifest_pin_read::*;
pub use self::pins_table::*;
pub(crate) use self::prearm_pin::*;
pub use self::retained::*;
pub use self::scanned_bind::*;
pub use self::scanned_bind_modules::*;

use crate::discovery::scan::{
    COLLECTION_STOP_REASON, CaptureWorkBudget, INTERFACE_WINDOW_CEILING_REASON, IO_CEILING_REASON,
    InspectedFileKey, MOUNTINFO_PARK_REFUSED_REASON, SCAN_CLOCK_REASON, SCAN_DEADLINE_REASON,
    ScannedEntry, ScannedModule, Skipped, TABLE_WINDOW_CEILING_REASON, WORK_CEILING_REASON,
    standard_function_names,
};
use scopekit_procfs::maps_read::read_maps_or_refuse;
use scopekit_procfs::mountinfo::{MOUNTINFO_BYTE_STRIDE, MOUNTINFO_STRIDE, read_mountinfo};

#[cfg(test)]
thread_local! {
    static EXACT_ROWS_VISITED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static METERED_FDINFO_CALLS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static EXACT_BYTES_SCANNED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static EXACT_NEWLINES_SCANNED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static DELEGATE_ROW_LEN: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Mount-table rows the exact-id scan actually visited (test seam).
#[cfg(test)]
pub(crate) fn exact_rows_visited_for_test() -> u64 {
    EXACT_ROWS_VISITED.with(std::cell::Cell::get)
}

/// fdinfo reads the metered resolve actually issued (test seam).
#[cfg(test)]
pub(crate) fn metered_fdinfo_calls_for_test() -> u64 {
    METERED_FDINFO_CALLS.with(std::cell::Cell::get)
}

/// Table bytes the exact-id scan actually examined (test seam).
#[cfg(test)]
pub(crate) fn exact_bytes_scanned_for_test() -> u64 {
    EXACT_BYTES_SCANNED.with(std::cell::Cell::get)
}

/// Row terminators the exact-id scan actually examined (test seam).
#[cfg(test)]
pub(crate) fn exact_newlines_scanned_for_test() -> u64 {
    EXACT_NEWLINES_SCANNED.with(std::cell::Cell::get)
}

/// Reset the exact-scan counters (test seam).
#[cfg(test)]
pub(crate) fn reset_exact_scan_counters_for_test() {
    EXACT_ROWS_VISITED.with(|counter| counter.set(0));
    METERED_FDINFO_CALLS.with(|counter| counter.set(0));
    EXACT_BYTES_SCANNED.with(|counter| counter.set(0));
    EXACT_NEWLINES_SCANNED.with(|counter| counter.set(0));
    DELEGATE_ROW_LEN.with(|counter| counter.set(0));
}

/// Length of the matched row handed to the shared parser (test seam).
#[cfg(test)]
pub(crate) fn delegate_row_len_for_test() -> u64 {
    DELEGATE_ROW_LEN.with(std::cell::Cell::get)
}
use crate::manifest_input::{MAX_OBJECTS, MAX_TOTAL_OBJECT_BYTES, validate_structure};
use crate::process::{
    LoaderPid, LoaderPidMismatch, MappedOpenError, MountNamespaceId, MountTableCache, ProcessView,
    ProcessViewId,
};
use crate::semantics_edge::resources::{
    OWNED_ALLOCATION_PADDING, ResourceLease, SemanticResourceRefusal, SemanticResourceReserver,
};

impl Pin {
    /// Test-only field access: the `(ino, size, ctime)` the pin pins.
    #[cfg(test)]
    pub(crate) fn test_parts(&self) -> (u64, u64, (i64, i64)) {
        (self.ino, self.size, self.ctime)
    }

    /// Test-only copy with a replaced ctime: the real copy-up race
    /// shape (same file, rotated ctime).
    #[cfg(test)]
    pub(crate) fn test_with_ctime(&self, ctime: (i64, i64)) -> Pin {
        Pin { ctime, ..*self }
    }
}

#[cfg(test)]
pub(crate) mod provider_metadata_read_test;

#[cfg(test)]
pub(crate) mod prearm_pin_test;

/// Generates at least `append_bytes` of synthetic mount rows with
/// high mount IDs (9M+) and a fake device that never match a real
/// fd mount, so `mapping_file_key_in_mountinfo` still resolves
/// through the preserved real prefix; the lenient line scan skips
/// the rest. Each row is ~1 KiB, keeping entry counts under the
/// ceiling while the byte cap stays the binding limit.
#[cfg(test)]
fn synthetic_mountinfo_append(append_bytes: usize) -> String {
    let mut synthetic = String::new();
    let mut index: u32 = 0;
    while synthetic.len() < append_bytes {
        synthetic.push_str(&format!(
            "9{:06} 1 999:999 / /fake-p11-test-mount-{:06}-{} rw - tmpfs tmpfs rw\n",
            100_000 + index,
            index,
            "x".repeat(880),
        ));
        index = index.saturating_add(1);
    }
    synthetic
}

/// Generates at least `padding_bytes` of synthetic maps lines: each
/// is a well-formed line over the never-mapped `0x1000..0x2000`
/// range (an mmap without a hint never lands there on x86-64, so
/// the probe's stop-at-match skips every one), each ~1 KiB to keep
/// the line count — and the per-line work spend — proportional to
/// the bytes. Malformed lines would fail the proof closed, so the
/// generator keeps the exact five-field shape the probe parses.
#[cfg(test)]
fn synthetic_maps_padding(padding_bytes: usize) -> String {
    let mut synthetic = String::new();
    let mut index: u32 = 0;
    while synthetic.len() < padding_bytes {
        synthetic.push_str(&format!(
            "0000000000001000-0000000000002000 r--p 00000000 00:01 999999999 /fake-p11-test-maps-padding-{:06}-{}\n",
            index,
            "x".repeat(900),
        ));
        index = index.saturating_add(1);
    }
    synthetic
}

/// A [`ProbeBudget`](scopekit_heldfile::ProbeBudget) that
/// counts the bytes the probe read while delegating every decision
/// to the wrapped budget, so tests can assert how far the proof
/// reached without changing any allowance.
#[cfg(test)]
struct RecordingProbeBudget<'a> {
    inner: &'a mut dyn scopekit_heldfile::ProbeBudget,
    bytes: u64,
}

#[cfg(test)]
impl<'a> RecordingProbeBudget<'a> {
    fn new(inner: &'a mut dyn scopekit_heldfile::ProbeBudget) -> Self {
        Self { inner, bytes: 0 }
    }

    fn bytes(&self) -> u64 {
        self.bytes
    }
}

#[cfg(test)]
impl scopekit_heldfile::ProbeBudget for RecordingProbeBudget<'_> {
    fn probe_expired(&mut self) -> bool {
        self.inner.probe_expired()
    }

    fn probe_allowed_io(&mut self, operation_bytes: u64, wanted: usize) -> usize {
        self.inner.probe_allowed_io(operation_bytes, wanted)
    }

    fn probe_spend(&mut self) -> bool {
        self.inner.probe_spend()
    }

    fn probe_record_io(&mut self, bytes: usize) {
        self.bytes = self.bytes.saturating_add(bytes as u64);
        self.inner.probe_record_io(bytes);
    }
}

/// One private read-only probe page, unmapped on drop — the same
/// guard the kernel probe keeps, for the padded test probe below.
#[cfg(test)]
struct PaddedProbeMapping {
    base: *mut libc::c_void,
    len: usize,
}

#[cfg(test)]
impl Drop for PaddedProbeMapping {
    fn drop(&mut self) {
        // SAFETY: the padded probe mapped exactly this range with
        // mmap, owns it exclusively, and Drop runs once.
        unsafe {
            libc::munmap(self.base, self.len);
        }
    }
}

/// A scripted overlay branch over the production budget-charged maps
/// read: answers the overlayfs question affirmatively, mmaps one
/// page of the held fd like the kernel probe, then runs the
/// production bounded reader over test padding chained in front of
/// the real maps. Only the branch selection and the padding are
/// scripted; the mmap, the parse, the stop-at-match, the fail-closed
/// rules and every budget charge are the production path. Records
/// the kernel-rendered answer and the consumed bytes for the test.
#[cfg(test)]
struct PaddedOverlayProbe {
    padding_bytes: usize,
}

#[cfg(test)]
impl SelfMappingProbe for PaddedOverlayProbe {
    fn fd_is_on_overlayfs(&self, _file: &std::fs::File) -> bool {
        true
    }

    fn fd_is_on_btrfs(&self, _file: &std::fs::File) -> bool {
        false
    }

    fn kernel_maps_key(
        &self,
        file: &std::fs::File,
        budget: &mut dyn scopekit_heldfile::ProbeBudget,
    ) -> Option<scopekit_identity::file::keys::MapsFileKey> {
        use std::io::Read as _;
        use std::os::fd::AsRawFd as _;
        if !scopekit_identity::file::probe::has_mappable_bytes(file) {
            return None;
        }
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let len = usize::try_from(page).unwrap_or(4096).max(1);
        // SAFETY: one private read-only page of a borrowed valid fd
        // at offset 0; never PROT_EXEC; unmapped by the guard below.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        if base == libc::MAP_FAILED {
            return None;
        }
        let _mapping = PaddedProbeMapping { base, len };
        let Ok(maps) = std::fs::read("/proc/self/maps") else {
            return None;
        };
        let padding = synthetic_maps_padding(self.padding_bytes);
        let mut recording = RecordingProbeBudget::new(budget);
        let mut input = padding.as_bytes().chain(maps.as_slice());
        let answer = scopekit_identity::file::probe::read_self_maps_key_for_reader(
            base as u64,
            &mut recording,
            &mut input,
        );
        prearm_pin_test::record_overlay_probe_answer(
            answer.map(maps_object_key),
            recording.bytes(),
        );
        answer
    }
}

impl EntryMeta {
    /// Snapshot the meta of an already-built entry: every field straight
    /// across, `unique` scripted by the caller. Test-only re-proving for
    /// table twins.
    #[cfg(test)]
    fn from_entry(entry: &Entry, unique: bool) -> Self {
        Self {
            raw: entry.raw.clone(),
            mapping: entry.mapping,
            fd_dev: entry.fd_dev,
            pin: entry.pin,
            mapped: entry.mapped,
            path: entry.path.clone(),
            sha256: entry.sha256.clone(),
            build_id: entry.build_id.clone(),
            abi: entry.abi,
            exports: entry.exports.clone(),
            function_starts: entry.function_starts.clone(),
            getter_present: entry.getter_present,
            witness_fault: entry.witness_fault,
            overlay: entry.overlay,
            pre_copy_up: entry.pre_copy_up,
            collapsed: entry.collapsed,
            probed_maps_unproven: entry.probed_maps_unproven,
            probed_maps_key: entry.probed_maps_key,
            verified_ns: entry.last_ok_ns.get(),
            unique,
        }
    }
}

impl PinnedContentKey {
    /// A test key with a synthetic pin (`ino`) and digest.
    #[cfg(test)]
    pub(crate) fn for_test(ino: u64, sha256: &str) -> Self {
        Self {
            pin: Pin {
                ino,
                size: 0,
                ctime: (0, 0),
            },
            sha256: sha256.into(),
        }
    }
}

/// Whether inode numbers on a filesystem with this `fstatfs` magic name
/// one file per device, given the mount's super-options (`None` when the
/// mount table could not be read). Pure so every listed filesystem is
/// unit-testable without mounting it. Test-only: production reads the
/// kind from [`tmpfs_nonunique_kind`] instead.
#[cfg(test)]
pub(crate) fn inodes_name_one_file(f_type: u64, super_options: Option<&str>) -> bool {
    if nonunique_inode_kind(f_type).is_some() {
        return false;
    }
    if f_type != TMPFS_SUPER_MAGIC {
        return true;
    }
    tmpfs_nonunique_kind(super_options).is_none()
}

#[cfg(test)]
pub(crate) fn self_mapped_identity(file: &std::fs::File) -> Result<FileIdentity, String> {
    self_mapped_file(file).map(|mapped| mapped.identity)
}

impl PinnedObjects {
    /// Whether two pin sets carry identical changed-latch flags: the
    /// global bit and every entry's per-object bit, matched by
    /// capture-local id. Membership or id differences compare unequal
    /// (fail closed: the caller rebuilds instead of reusing). Test-only:
    /// production compares `changed_flags_snapshot` across the tick.
    #[cfg(test)]
    pub(crate) fn same_changed_flags(&self, other: &Self) -> bool {
        self.changed_flags_snapshot() == other.changed_flags_snapshot()
    }

    /// Test-only: overwrite the held entry of `id` with a clone of
    /// `source`'s entry, keeping every raw mapping. This crafts the
    /// forgery shape the identity layer defends against: the raw still
    /// observes its old tuple while the held file behind the ID is a
    /// distinct, self-consistent real file (its own pins validate).
    #[cfg(test)]
    pub(crate) fn overwrite_test_entry(&mut self, id: PinnedObjectId, source: PinnedObjectId) {
        let entry = self
            .by_id
            .get(&source)
            .expect("a retained source entry")
            .clone();
        *self.by_id.get_mut(&id).expect("a retained target entry") = entry;
    }

    /// Test-only proof backfill: record every entry offset of `modules` as
    /// a proven function start in its reconciled target pin, so synthetic
    /// fixtures (which use fake offsets no real ELF proves) bind under the
    /// strict rule. Preserves engine-logic coverage whose inputs predate the
    /// absolute target-safety contract; bind strictness itself is pinned by
    /// the focused refusal twins, which never call this. Entries whose
    /// target is not pinned here are skipped. Batched per target (one
    /// merge per pin): per-entry insert-and-sort is O(n^2 log n) and
    /// burns seconds on thousand-entry tables, starving live-child
    /// fixtures past their lifetime under load.
    #[cfg(test)]
    pub(crate) fn prove_scanned_entries_for_test(&mut self, modules: &[ScannedModule]) {
        let mut by_target: BTreeMap<PinnedObjectId, Vec<u64>> = BTreeMap::new();
        for module in modules {
            for table in &module.tables {
                for entry in &table.entries {
                    let Some(id) = self.id_for_scanned(module, entry.object, &entry.object_path)
                    else {
                        continue;
                    };
                    by_target.entry(id).or_default().push(entry.file_offset);
                }
            }
        }
        for (id, mut offsets) in by_target {
            let Some(pinned) = self.by_id.get_mut(&id) else {
                continue;
            };
            offsets.extend(pinned.function_starts.iter().copied());
            offsets.sort_unstable();
            offsets.dedup();
            pinned.function_starts = offsets.into();
        }
    }

    /// Test-only export witness: sets the pin's dynsym names so bound
    /// modules carry agreeing exports through bind, like a real scan
    /// pin's inspection. Panics when the pin is missing.
    #[cfg(test)]
    pub(crate) fn set_pin_exports_for_test(
        &mut self,
        id: PinnedObjectId,
        exports: Vec<(String, u64)>,
    ) {
        let entry = self.by_id.get_mut(&id).expect("exports need their pin");
        entry.exports = std::sync::Arc::from(exports);
        self.bump_revision();
    }

    /// Fault injection for the missing-pin tail twin: the pin is gone
    /// but the module stays planned. Mirrors production removal (raw
    /// filings dropped with index invalidation, proven targets
    /// scrubbed, revision bumped).
    #[cfg(test)]
    pub(crate) fn remove_pin_for_test(&mut self, id: PinnedObjectId) {
        self.raw_to_id.retain(|_, owner| *owner != id);
        self.scrub_proven_targets([id]);
        self.by_id.remove(&id);
        self.bump_revision();
    }

    /// Fault injection for the pin-omission settlement twins: latch an
    /// identity divergence for `key`, as a mid-window rotation, rejection
    /// or ambiguity would. Each latch is fail-closed on its own.
    #[cfg(test)]
    pub(crate) fn reject_key_for_test(&mut self, key: ObjectKey) {
        self.rejected_keys.insert(key);
        self.bump_revision();
    }

    /// Fault injection: latch a same-file generation rotation for `key`.
    #[cfg(test)]
    pub(crate) fn supersede_key_for_test(&mut self, key: ObjectKey) {
        self.superseded_keys.insert(key);
        self.bump_revision();
    }

    /// Fault injection: latch a physical-identity ambiguity for `key`.
    #[cfg(test)]
    pub(crate) fn mark_key_ambiguous_for_test(&mut self, key: ObjectKey) {
        self.ambiguous_keys.insert(key);
        self.bump_revision();
    }

    /// Test-only real-proof backfill: inspect `elf_path` through
    /// production ELF parsing and merge its proven function starts
    /// (`STT_FUNC`/FDE in `PF_X`) into every pin here. For synthetic
    /// pins that preserve maps/attribution scaffolding while carrying
    /// genuine proofs — unlike [`prove_scanned_entries_for_test`], which
    /// copies test-input offsets without inspecting any ELF bytes.
    #[cfg(test)]
    pub(crate) fn prove_elf_function_starts_for_test(&mut self, elf_path: &Path) {
        let file = scopekit_heldfile::open_object(elf_path).expect("the proof ELF opens");
        let inspected =
            p11scope_manifest::identity::inspect_file(&file).expect("the proof ELF inspects");
        assert!(
            !inspected.function_starts.is_empty(),
            "the proof ELF must carry function-start proofs or the check is vacuous"
        );
        for pinned in self.by_id.values_mut() {
            let mut starts = inspected.function_starts.clone();
            starts.extend(pinned.function_starts.iter().copied());
            starts.sort_unstable();
            starts.dedup();
            pinned.function_starts = starts.into();
        }
    }

    /// Entries this set retains: before cross-view sharing each entry
    /// holds its own fd, so this was the fd-reserve debit; sharing now
    /// debits only the rows an admission newly files instead.
    #[cfg(test)]
    fn entry_count_for_test(&self) -> usize {
        self.by_id.len()
    }

    /// File every entry's handle into `table` by open file (engine
    /// test helper): one row per distinct `Arc`, whatever the entries'
    /// scripted meta claims. Fixture pins that alias one fd converge
    /// on one row, so the test cap binds on fds like production.
    #[cfg(test)]
    pub(crate) fn adopt_existing_handles_into(&mut self, table: &mut HandleTable) {
        for entry in self.by_id.values_mut() {
            entry.file = table.adopt_existing(&entry.file).handle;
        }
    }

    /// File every entry through the production acquire step (fd-debit
    /// twin funnel): each entry's own file and meta take a real row,
    /// reinserted under the same id, so view ownership is untouched.
    /// Inode-uniqueness is recomputed on the same file; the verified
    /// stamp rides along. Panics on a deferral or a share: the twin
    /// never fills the table and files one row per admission.
    #[cfg(test)]
    pub(crate) fn acquire_existing_handles_into(
        &mut self,
        table: &mut HandleTable,
        reason: DeferredReason,
    ) {
        let entries = std::mem::take(&mut self.by_id);
        for (id, mut entry) in entries {
            let null = std::fs::File::open("/dev/null").unwrap();
            let old = std::mem::replace(&mut entry.file, TableHandle::for_test(Arc::new(null)));
            let sole = old.arc().clone();
            drop(old);
            let file = Arc::try_unwrap(sole).expect("acquire_existing_handles_into owns its files");
            let meta = EntryMeta {
                raw: entry.raw.clone(),
                mapping: entry.mapping,
                fd_dev: entry.fd_dev,
                pin: entry.pin,
                mapped: entry.mapped,
                path: entry.path.clone(),
                sha256: entry.sha256.clone(),
                build_id: entry.build_id.clone(),
                abi: entry.abi,
                exports: entry.exports.clone(),
                function_starts: entry.function_starts.clone(),
                getter_present: entry.getter_present,
                witness_fault: entry.witness_fault,
                overlay: entry.overlay,
                pre_copy_up: entry.pre_copy_up,
                collapsed: entry.collapsed,
                probed_maps_unproven: entry.probed_maps_unproven,
                probed_maps_key: entry.probed_maps_key,
                verified_ns: entry.last_ok_ns.get(),
                unique: file_inodes_are_unique(&file),
            };
            match table.acquire(file, &meta, reason) {
                AcquireOutcome::Held(held) => {
                    assert!(held.inserted, "one row per admission");
                    entry.file = held.handle;
                    entry.mapped = held.mapped;
                }
                AcquireOutcome::Deferred(reason) => {
                    panic!("the fd-debit twin never fills the table: deferred with {reason:?}")
                }
            }
            self.by_id.insert(id, entry);
        }
    }

    /// Every distinct held fd number in this set (test-only): entries
    /// sharing one `Arc` report once. For twins asserting a filed
    /// handle is the proved fd, never a reopen.
    #[cfg(test)]
    pub(crate) fn filed_fds_for_test(&self) -> BTreeSet<std::os::unix::io::RawFd> {
        use std::os::unix::io::AsRawFd as _;
        self.by_id
            .values()
            .map(|entry| entry.file.as_raw_fd())
            .collect()
    }

    /// (fd key, pin-time probed maps key, unproven flag) per filed
    /// entry (test-only): for twins asserting a retry completes the
    /// same maps proof the initial pin completes, end to end.
    #[cfg(test)]
    pub(crate) fn probed_maps_state_for_test(&self) -> Vec<(ObjectKey, Option<ObjectKey>, bool)> {
        self.by_id
            .values()
            .map(|entry| {
                (
                    entry.raw.key,
                    entry.probed_maps_key,
                    entry.probed_maps_unproven,
                )
            })
            .collect()
    }

    /// Test-only read of every view holding an ownership entry, so
    /// discarded-candidate oracles pin the absence of phantom owners.
    #[cfg(test)]
    pub(crate) fn ownership_views_for_test(&self) -> Vec<ProcessViewId> {
        self.ownership.keys().copied().collect()
    }

    /// Test-only read of every view holding a scan-record set, so
    /// retirement twins pin that no stale custody survives.
    #[cfg(test)]
    pub(crate) fn raw_ownership_views_for_test(&self) -> Vec<ProcessViewId> {
        self.raw_ownership.keys().copied().collect()
    }

    /// Test-only read of every view holding a refusal mark, so
    /// retirement twins pin that marks never outlive their view.
    #[cfg(test)]
    pub(crate) fn refused_views_for_test(&self) -> Vec<ProcessViewId> {
        let mut views: Vec<ProcessViewId> =
            self.refused_keys.iter().map(|(view, _)| *view).collect();
        views.sort();
        views.dedup();
        views
    }

    /// Test-only: a weak share of one entry's file, for proving the
    /// last strong share dropped (reclaim closes). Downgrades inside
    /// so the handle itself keeps nothing alive.
    #[cfg(test)]
    pub(crate) fn weak_file_for_test(
        &self,
        id: PinnedObjectId,
    ) -> Option<std::sync::Weak<std::fs::File>> {
        self.by_id
            .get(&id)
            .map(|entry| std::sync::Arc::downgrade(entry.file.arc()))
    }

    /// Re-file one manifest raw split by pre-6.8 overlayfs onto its probed
    /// maps key, at pin time.
    ///
    /// The subset pinning path files manifest-only pins with no scan join
    /// and no refile pass, so on a split the maps-domain raw must be filed
    /// at pin time or every later exact join misses. This mirrors
    /// [`refile_split_manifest_alias`](Self::refile_split_manifest_alias)
    /// onto the manifest's own entry: the fd raw is replaced (not kept
    /// alongside), because the helper records maps-domain keys and no
    /// downstream join needs the fd key, while a second manifest raw
    /// would break path resolution uniqueness. The entry re-keys with
    /// its raw (retargeting and merges read the entry) but keeps its
    /// retained fd (attach, unchanged checks and targets are unaffected);
    /// the reported key becomes maps-canonical exactly as on the scan
    /// path. Fail-closed: an unnormalizable path, a rejected key, a
    /// stale id, a path the id never filed, an already-claimed maps key,
    /// and anything but exactly one owned fd raw all file nothing, and a
    /// refused re-key leaves the pins (including versions) untouched.
    ///
    /// No production caller on this line: the pin-time probe feeds
    /// `Entry::probed_maps_key` and [`PinnedObjects::object_matches_key`]
    /// proves both the fd key and the maps key, so the drain keeps the
    /// fd raw primary. The helper and its tests stay pinned for the
    /// re-key contract itself.
    #[cfg(test)]
    pub(crate) fn refile_manifest_raw_onto_maps_key(
        &mut self,
        id: PinnedObjectId,
        maps_key: ObjectKey,
        path: &str,
    ) {
        if !self.by_id.contains_key(&id) || self.rejected_keys.contains(&maps_key) {
            return;
        }
        let Some(maps_raw) = RawObjectInstance::manifest(maps_key, path.to_string()) else {
            return;
        };
        if let Some(existing) = self.raw_to_id.get(&maps_raw)
            && *existing != id
        {
            return;
        }
        // The manifest raws this id already files for this path: the re-key
        // must replace exactly one fd raw. Zero means an unowned path (or
        // equal keys, or an idempotent re-call): file nothing. More than
        // one is ambiguity, not a split. Scan raws are never touched.
        let owned: Vec<RawObjectInstance> = self
            .raw_to_id
            .iter()
            .filter(|(raw, owner)| {
                **owner == id
                    && raw.mount_namespace.is_none()
                    && !raw.prearm
                    && raw.path == maps_raw.path
                    && raw.key != maps_key
            })
            .map(|(raw, _)| raw.clone())
            .collect();
        if owned.len() != 1 {
            return;
        }
        let Some(entry) = self.by_id.get_mut(&id) else {
            return;
        };
        // The entry re-keys with its raw: retargeting reads the summary
        // key and merges match entry keys, so a split-brain entry (fd)
        // with a maps raw refuses the union. Only the key changes (both
        // raws normalize the same path); the retained fd, mapping, pin
        // and digest are untouched.
        entry.raw = maps_raw.clone();
        self.bump_copy_version();
        self.raw_to_id.remove(&owned[0]);
        self.raw_to_id.insert(maps_raw, id);
    }

    /// Test-only: latch the changed flags exactly as a detecting
    /// `check_unchanged` would (one entry plus the global bit), without
    /// needing a real on-disk change. The candidate-reuse twin stages a
    /// between-builds latch with this.
    #[cfg(test)]
    pub(crate) fn latch_changed_for_test(&self) {
        if let Some(entry) = self.by_id.values().next() {
            entry.changed.set(true);
            entry.detected_ns.set(crate::attach::monotonic_ns());
        }
        self.changed.set(true);
    }
}

// Inactive collected graph-builder boundary. Ready is structural and borrowed;
// Engine installation must first supply its own persistent backing-lease sink.
use conservative_copy::conservative_pin_tree_bytes;
#[cfg(test)]
use conservative_copy::deallocate_drained_unique_arc;
#[allow(unused_imports)]
pub(crate) use conservative_copy::{
    ConservativePinSelection, GraphRefusal, GraphStep, InstalledModulesBacking,
    InstalledPinsBacking, PinnedConservativeCursor, RetainedScannedInputs, RetiredFileHandoff,
    ScannedInputMeasure, ScannedRebindCursor,
};

#[allow(dead_code)] // Staged pure builders, not yet selected by the live Engine.
mod conservative_copy;

/// Resolves `file` in this view's mount table, re-reading the table once when
/// the fd's mount row is missing (mount-table churn races the first read).
/// The fd stays open across the retry, so its mount cannot be detached
/// underneath the re-resolution, and the re-read runs under the same retained
/// view checks as the first read. The retry is purely opportunistic: success
/// returns the key, while persistent absence — or a failed non-stop re-read —
/// returns today's error text unchanged. A healable stop preempts with
/// itself instead (below). No other error retries.
#[cfg(test)]
fn identity_of_in_mountinfo_with_reread(
    file: &std::fs::File,
    mountinfo: &str,
    budget: &mut CaptureWorkBudget,
    reread: impl FnOnce(&mut CaptureWorkBudget) -> Result<String, String>,
) -> Result<MappingFileKey, String> {
    let first = identity_of_in_mountinfo(file, mountinfo, budget);
    reread_on_missing_mount(first, file, budget, reread)
}

/// The pre-6.8 overlayfs maps-identity split, and its exact fallback.
///
/// The one shared implementation lives in `p11scope_manifest::identity`
/// (trait and seam, real mmap probe, bounded `/proc/self/maps` reader with
/// its parser); the observer and `p11scope-discover` both use it. This
/// module keeps only a thin budget-charging adapter so the observer's
/// `CaptureWorkBudget` accounting stays exactly as it was: the adapter
/// delegates 1:1 — deadline poll, per-chunk and per-line work units, bytes
/// recorded — in the same order the inlined probe used, and every refusal
/// keeps its byte-identical message.
/// [`pin_manifest_objects_deferred_in_views_with_budget`] charging
/// already-retained capture-level pins (packet 6.13 round-3, finding 3):
/// inventory retains `--prearm-module` pins before manifests pin, so the
/// manifest side charges that usage against the shared 512-object/512-MiB
/// manifest+pre-arm budget (R2-D1-3). Mirrors the run path, where pre-arm
/// pinning charges already-pinned manifest usage instead.
/// Test-only since Phase 0: production files through the `_and_filing`
/// variant into its lane's table.
#[cfg(test)]
pub(crate) fn pin_manifest_objects_deferred_in_views_with_prior(
    m: &Manifest,
    views: &[ProcessView],
    budget: &mut CaptureWorkBudget,
    prior_objects: usize,
    prior_bytes: u64,
) -> Result<ManifestPinning, ManifestPinError> {
    pin_manifest_objects_deferred_in_views_with_probe(
        m,
        views,
        budget,
        &KernelSelfMappingProbe,
        prior_objects,
        prior_bytes,
    )
}

/// Pins count-manifest objects, sharing the scan's inspection cache and
/// actual read allowance. `prior_objects`/`prior_bytes` are
/// already-retained capture-level pins (packet 6.13 round-3, finding 3):
/// per-pass count-manifest pins coexist with the run-retained pre-arm
/// pins, so they charge the same shared object/byte budget.
/// Test-only since Task 5: production inspect files through
/// [`pin_count_manifest_objects_in_views_with_prior_and_table`].
#[cfg(test)]
pub(crate) fn pin_count_manifest_objects_in_views_with_prior(
    m: &Manifest,
    views: &[ProcessView],
    budget: &mut CaptureWorkBudget,
    prior_objects: usize,
    prior_bytes: u64,
) -> Result<ManifestPinning, ManifestPinError> {
    pin_manifest_objects_with_read_policy(
        m,
        views,
        budget,
        &KernelSelfMappingProbe,
        true,
        prior_objects,
        prior_bytes,
        Filing::Untracked,
    )
}

/// Test-only since Task 3 (C4 proves without filing): production
/// pre-arm pinning files through the `_and_filing` and `_proved`
/// variants.
#[cfg(test)]
pub(crate) fn pin_prearm_objects_in_views_with_budget(
    paths: &[PathBuf],
    views: &[ProcessView],
    named_pid: Option<u32>,
    prior_objects: usize,
    prior_bytes: u64,
    budget: &mut CaptureWorkBudget,
) -> Result<PrearmPinning, PrearmPinError> {
    let requests: Vec<PrearmPinRequest> =
        paths.iter().cloned().map(PrearmPinRequest::path).collect();
    pin_prearm_requests_in_views_with_budget(
        &requests,
        views,
        named_pid,
        prior_objects,
        prior_bytes,
        budget,
        Filing::Untracked,
    )
}

/// [`pin_scanned_view_objects`] with the tick's fd-reserve snapshot
/// budgeted inside the pin loop (view-collapse fix7 F1): before each
/// open the loop checks the projected headroom and stops with the
/// unprocessed objects pending under the named reserve gap instead of
/// opening into `EMFILE`. `None` keeps today's behavior (plus the fix6
/// A3 open-exhaustion waits): non-admission pin sites pass `None`.
/// Test-only: production admission scans file through
/// [`pin_scanned_view_objects_with_table`].
#[cfg(test)]
pub(crate) fn pin_scanned_view_objects_with_reserve(
    view: &ProcessView,
    modules: &[ScannedModule],
    budget: &mut CaptureWorkBudget,
    reserve: Option<&crate::fd_budget::FdReserveTick>,
) -> Result<(PinnedObjects, Vec<Skipped>), String> {
    pin_scanned_view_objects_with(
        view,
        modules,
        budget,
        &self_mapped_file,
        reserve,
        Filing::Untracked,
        &mut Vec::new(),
    )
}

/// [`bind_scanned_modules`], filing ownership claims only for views the
/// authority authorizes. Unauthorized views still bind — their exact
/// attached targets ride — but own no claims. Test-only: production
/// rebuilds use [`bind_scanned_modules_strict_gated`].
#[cfg(test)]
pub(crate) fn bind_scanned_modules_gated(
    modules: &[ScannedModule],
    pinned: &mut PinnedObjects,
    authority: &ClaimAuthority,
) -> (Vec<ReconciledModule>, Vec<Skipped>) {
    bind_scanned_modules_inner(modules, pinned, false, authority)
}

#[cfg(test)]
pub(crate) mod raw_key_scan_count;

#[cfg(test)]
#[path = "identity_raw_key_index_tests.rs"]
mod raw_key_index_tests;

#[cfg(test)]
pub(crate) mod test_fixture;

#[cfg(test)]
mod tests;
