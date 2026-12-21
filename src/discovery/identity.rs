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

use p11scope_manifest::elf::ElfAbi;
use p11scope_manifest::identity::{
    IdentityKind, InspectedObject, MappingFileKey, OpenObjectError, SelfMappedFallback,
    fd_mount_id, inspect_file_with_reader_exporting, is_missing_mount_id_error,
    mapping_file_key_in_mountinfo, open_object, open_object_errno, open_regular,
};
use p11scope_manifest::manifest::{Manifest, Resolution};
use p11scope_manifest::maps::{Device, MapEntry, ObjectKey};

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
pub(crate) use self::file_proofs_mounts::*;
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
    InspectedFileKey, MOUNTINFO_BYTE_STRIDE, MOUNTINFO_PARK_REFUSED_REASON, MOUNTINFO_STRIDE,
    SCAN_CLOCK_REASON, SCAN_DEADLINE_REASON, ScannedEntry, ScannedModule, Skipped,
    TABLE_WINDOW_CEILING_REASON, WORK_CEILING_REASON, read_maps_or_refuse, read_mountinfo,
    standard_function_names,
};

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
pub(crate) mod provider_metadata_read_test {
    //! Observer for actual provider metadata reads (held-fd `fstat`/`fstatfs`
    //! through `pin_of`/`same_kernel_file`/`InspectedFileKey::for_open_file`/
    //! `filesystem_without_unique_inodes`/`Entry::new`, the primitives behind
    //! `check_unchanged`, target retention, identity comparison, inode
    //! uniqueness classification and inspection cache keys).
    //! The scoped inventory transaction marks its final membership
    //! sample; the observer tags each read pre/post-sample so twins
    //! prove the permit-backed commit performs no provider I/O.
    use std::cell::{Cell, RefCell};

    type Observer = Box<dyn FnMut(bool)>;
    thread_local! {
        static OBSERVER: RefCell<Option<Observer>> = RefCell::new(None);
        static POST_SAMPLE: Cell<bool> = const { Cell::new(false) };
    }

    struct Restore(Option<Observer>);
    impl Drop for Restore {
        fn drop(&mut self) {
            OBSERVER.with(|observer| *observer.borrow_mut() = self.0.take());
        }
    }

    /// Run `action` with `observer(post_sample)` notified on every
    /// provider metadata read. The sample marker starts clear.
    pub(crate) fn observe<T>(
        observer: impl FnMut(bool) + 'static,
        action: impl FnOnce() -> T,
    ) -> T {
        POST_SAMPLE.with(|flag| flag.set(false));
        let _restore = Restore(OBSERVER.with(|slot| slot.replace(Some(Box::new(observer)))));
        action()
    }

    pub(crate) fn metadata_read() {
        let post_sample = POST_SAMPLE.with(|flag| flag.get());
        OBSERVER.with(|observer| {
            if let Some(observer) = observer.borrow_mut().as_mut() {
                observer(post_sample);
            }
        });
    }

    /// Mark the final membership sample: later reads in this
    /// observation are post-sample. Called from `sample_end` only.
    pub(crate) fn mark_sampled() {
        POST_SAMPLE.with(|flag| flag.set(true));
    }
}

/// Test-only one-shot file-change injector for the prearm pin path:
/// the next prearm prove bumps the proved file's mtime between the
/// pre-hash pin and the post-hash verification, driving the real
/// file-changed race (real pin mismatch, no budget touched). The
/// retry then re-proves the settled file through the production path.
#[cfg(test)]
pub(crate) mod prearm_pin_test {
    use std::cell::Cell;

    thread_local! {
        static INJECT_CHANGE_ONCE: Cell<bool> = const { Cell::new(false) };
        static PAD_MOUNTINFO: Cell<Option<(u32, usize)>> = const { Cell::new(None) };
        static PAD_OVERLAY_MAPS: Cell<Option<(u32, usize)>> = const { Cell::new(None) };
        static LAST_OVERLAY_PROBE: Cell<
            Option<(Option<p11scope_manifest::maps::ObjectKey>, u64)>,
        > = const { Cell::new(None) };
    }

    pub fn inject_file_change_once() {
        INJECT_CHANGE_ONCE.with(|flag| flag.set(true));
    }

    pub(crate) fn take_injected_file_change() -> bool {
        INJECT_CHANGE_ONCE.with(|flag| flag.replace(false))
    }

    /// Appends `append_bytes` of synthetic high-mount-ID rows to
    /// each of the next `reads` observer mount-table reads,
    /// preserving the real prefix byte-identical so mount
    /// resolution is unchanged. The chained bytes stream through
    /// the real reader, budget and identity path without touching
    /// the host mounts.
    pub fn inject_mountinfo_append_for_reads(reads: u32, append_bytes: usize) {
        PAD_MOUNTINFO.with(|slot| slot.set(Some((reads, append_bytes))));
    }

    pub(crate) fn take_mountinfo_append() -> Option<usize> {
        PAD_MOUNTINFO.with(|slot| match slot.get() {
            Some((remaining, append)) if remaining > 0 => {
                slot.set(if remaining == 1 {
                    None
                } else {
                    Some((remaining - 1, append))
                });
                Some(append)
            }
            _ => None,
        })
    }

    /// Runs the pin-time self-mapping proof down the overlay branch
    /// with `padding_bytes` of synthetic maps lines chained in front
    /// of the real maps on each of the next `pins` pin-time probes.
    /// Only the branch selection and the padding are scripted: the
    /// mmap, the production bounded reader, the parse and every
    /// budget charge are the production path.
    pub fn inject_overlay_maps_padding_for_pins(pins: u32, padding_bytes: usize) {
        PAD_OVERLAY_MAPS.with(|slot| slot.set(Some((pins, padding_bytes))));
    }

    pub(crate) fn take_overlay_maps_padding() -> Option<usize> {
        PAD_OVERLAY_MAPS.with(|slot| match slot.get() {
            Some((remaining, padding)) if remaining > 0 => {
                slot.set(if remaining == 1 {
                    None
                } else {
                    Some((remaining - 1, padding))
                });
                Some(padding)
            }
            _ => None,
        })
    }

    /// Whether a padded overlay probe is still armed: tests assert
    /// this is false at the end, so an unconsumed arm fails loudly
    /// instead of leaking into another test on the same thread.
    pub fn overlay_maps_padding_armed_for_test() -> bool {
        PAD_OVERLAY_MAPS.with(|slot| slot.get().is_some())
    }

    pub(crate) fn record_overlay_probe_answer(
        answer: Option<p11scope_manifest::maps::ObjectKey>,
        consumed_bytes: u64,
    ) {
        LAST_OVERLAY_PROBE.with(|slot| slot.set(Some((answer, consumed_bytes))));
    }

    /// The padded probe's kernel-rendered answer and the bytes the
    /// production reader consumed for it, or `None` when no padded
    /// probe ran. Tests assert the filed entry matches the answer
    /// and the consumed bytes crossed the asserted boundary, proving
    /// the padding was really in the proof's path.
    pub fn take_last_overlay_probe_for_test()
    -> Option<(Option<p11scope_manifest::maps::ObjectKey>, u64)> {
        LAST_OVERLAY_PROBE.with(|slot| slot.replace(None))
    }
}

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

/// A [`ProbeBudget`](p11scope_manifest::identity::ProbeBudget) that
/// counts the bytes the probe read while delegating every decision
/// to the wrapped budget, so tests can assert how far the proof
/// reached without changing any allowance.
#[cfg(test)]
struct RecordingProbeBudget<'a> {
    inner: &'a mut dyn p11scope_manifest::identity::ProbeBudget,
    bytes: u64,
}

#[cfg(test)]
impl<'a> RecordingProbeBudget<'a> {
    fn new(inner: &'a mut dyn p11scope_manifest::identity::ProbeBudget) -> Self {
        Self { inner, bytes: 0 }
    }

    fn bytes(&self) -> u64 {
        self.bytes
    }
}

#[cfg(test)]
impl p11scope_manifest::identity::ProbeBudget for RecordingProbeBudget<'_> {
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
        budget: &mut dyn p11scope_manifest::identity::ProbeBudget,
    ) -> Option<ObjectKey> {
        use std::io::Read as _;
        use std::os::fd::AsRawFd as _;
        if !p11scope_manifest::identity::has_mappable_bytes(file) {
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
        let answer = p11scope_manifest::identity::read_self_maps_key_for_reader(
            base as u64,
            &mut recording,
            &mut input,
        );
        prearm_pin_test::record_overlay_probe_answer(answer, recording.bytes());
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
        let file = p11scope_manifest::identity::open_object(elf_path).expect("the proof ELF opens");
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
pub(crate) use p11scope_manifest::identity::{KernelSelfMappingProbe, SelfMappingProbe};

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

/// Test-only count of whole raw-map walks made to answer per-object
/// raw-key queries, per test thread.
#[cfg(test)]
pub(crate) mod raw_key_scan_count {
    thread_local! {
        static SCANS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }

    pub(crate) fn bump() {
        SCANS.with(|scans| scans.set(scans.get() + 1));
    }

    pub(crate) fn reset() {
        SCANS.with(|scans| scans.set(0));
    }

    pub(crate) fn get() -> u64 {
        SCANS.with(std::cell::Cell::get)
    }
}

#[cfg(test)]
#[path = "identity_raw_key_index_tests.rs"]
mod raw_key_index_tests;

#[cfg(test)]
pub(crate) mod test_fixture {
    use super::*;
    use crate::discovery::scan::{ScannedEntry, ScannedTable};
    use p11scope_manifest::identity::mapping_file_key;

    pub(crate) const SHA: &str = "b4e608e4";
    /// The inode and the two overlay device numbers a two-container docker run
    /// really produced (`102:56317450` and `104:56317450`).
    pub(crate) const INODE: u64 = 56_317_450;
    pub(crate) const PATH: &str = "/usr/lib/softhsm/libsofthsm2.so";

    pub(crate) fn overlay(minor: u64) -> ObjectKey {
        ObjectKey {
            device: Device { major: 0, minor },
            inode: INODE,
        }
    }

    pub(crate) fn module(key: ObjectKey) -> ScannedModule {
        ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: ProcessViewId(key.device.minor as u32),
            mount_namespace: MountNamespaceId {
                device: 1,
                inode: key.device.minor,
            },
            key,
            path: PATH.into(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: Some(ElfAbi::Lp64),
            exports: vec!["C_GetFunctionList".into()],
            tables: vec![ScannedTable {
                version: (2, 40),
                walk: "full",
                entries: vec![ScannedEntry {
                    name: "C_Initialize",
                    object: key,
                    object_path: PATH.into(),
                    file_offset: 0x1000,
                }],
                null_entries: vec![],
                unpinned: vec![],
                address: 0x7000,
                file_offset: Some(0),
                live_return: false,
                manifest_supported: false,
                extension_impossible: false,
            }],
            interfaces: vec![],
        }
    }

    /// A pin set as `pin_scanned_objects` builds it, but written out directly: the
    /// two mappings this is about live in two mount namespaces, so reaching this
    /// state through the real scan needs two containers. Each entry is
    /// `(key, sha256, ctime)`; the pin's inode is the key's, as a real pin's always is.
    pub(crate) fn pin_set(entries: &[(ObjectKey, &str, i64)], overlay: bool) -> PinnedObjects {
        let mut result = PinnedObjects::empty();
        for (key, sha, ctime) in entries {
            let mut pins = view_pin(&module(*key), key.device.minor + 1, sha, *ctime, overlay);
            let entry = pins.by_id.pop_first().unwrap().1;
            result.insert_entry(entry, &mut Vec::new());
        }
        result
    }

    /// A scan pin over a real file: the pin and the mapping's device and
    /// inode come from the opened file itself, so retention,
    /// `check_unchanged` and the same-kernel-file proof behave as for a real
    /// scan pin. `key` overrides the raw maps key (one file seen through an
    /// overlay view); `sha256` is the digest the caller asserts for the bytes.
    pub(crate) fn real_scan_pin(
        path: &Path,
        key: Option<ObjectKey>,
        mount_id: u64,
        sha256: &str,
    ) -> PinnedObjects {
        let file = std::fs::File::open(path).unwrap();
        let metadata = file.metadata().unwrap();
        let fd_key = ObjectKey {
            device: Device {
                major: u64::from(libc::major(metadata.dev())),
                minor: u64::from(libc::minor(metadata.dev())),
            },
            inode: metadata.ino(),
        };
        let key = key.unwrap_or(fd_key);
        let path = path.to_str().unwrap();
        let raw = RawObjectInstance::scanned(&module(key), key, path).unwrap();
        let fd_dev = metadata.dev();
        let entry = Entry {
            mapping: MappingFileKey {
                mount_id,
                device_major: fd_key.device.major,
                device_minor: fd_key.device.minor,
                inode: fd_key.inode,
            },
            raw,
            fd_dev,
            pin: pin_of(&file).unwrap(),
            file: TableHandle::for_test(Arc::new(file)),
            mapped: None,
            path: path.into(),
            sha256: sha256.into(),
            build_id: None,
            abi: ElfAbi::Lp64,
            exports: Arc::from(Vec::new()),
            function_starts: Arc::from(Vec::new()),
            getter_present: false,
            witness_fault: false,
            overlay: false,
            pre_copy_up: false,
            collapsed: false,
            probed_maps_unproven: false,
            probed_maps_key: None,
            last_ok_ns: std::cell::Cell::new(None),
            changed: std::cell::Cell::new(false),
            detected_ns: std::cell::Cell::new(None),
        };
        let mut pins = PinnedObjects::empty();
        pins.insert_entry(entry, &mut Vec::new());
        pins
    }

    /// A small owned ELF for tests that need a real pinnable object. The
    /// test binary itself doubles as one while thin, but once instrumented
    /// (coverage) it grows to hundreds of megabytes and every pin of it
    /// pays a whole-file hash — so fast pinnable-object fixtures use this
    /// instead. Built once per process and shared: pins from different
    /// calls merge exactly like pins of one file. The file is gcc-built,
    /// never instrumented, and asserted small, so it stays fast under any
    /// test profile.
    pub(crate) fn small_owned_object() -> &'static Path {
        static OBJECT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
        OBJECT
            .get_or_init(|| {
                let dir = tempfile::tempdir().unwrap();
                let source = dir.path().join("small-owned-object.c");
                let path = dir.path().join("small-owned-object.so");
                std::fs::write(
                    &source,
                    "const char p11scope_small_owned_marker[] = \"SMALL-OWNED-0001\";\n\
                 int p11scope_small_owned_entry(void) { return 0; }\n",
                )
                .unwrap();
                assert!(
                    std::process::Command::new("gcc")
                        .args(["-shared", "-fPIC", "-o"])
                        .arg(&path)
                        .arg(&source)
                        .status()
                        .unwrap()
                        .success(),
                    "the small owned fixture must compile"
                );
                let len = std::fs::metadata(&path).unwrap().len();
                assert!(
                    len < 64 * 1024 * 1024,
                    "the small owned fixture must stay small: {len} bytes"
                );
                dir.keep().join("small-owned-object.so")
            })
            .as_path()
    }

    /// A large owned ELF for tests needing many distinct executable
    /// function starts (c1b admission twins with hundreds of endpoints).
    /// Like [`small_owned_object`] but with 3,000 tiny `STT_FUNC` bodies
    /// in one executable LOAD: gcc-built, never instrumented, cached per
    /// process. Offsets derived from its proof list are genuine
    /// `STT_FUNC`/FDE starts in a `PF_X` segment, never fabricated
    /// `0x1000 + i * 8`.
    pub(crate) fn large_owned_object() -> &'static Path {
        static OBJECT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
        OBJECT
            .get_or_init(|| {
                const COUNT: usize = 3000;
                let dir = tempfile::tempdir().unwrap();
                let source = dir.path().join("large-owned-object.c");
                let path = dir.path().join("large-owned-object.so");
                let mut text = String::with_capacity(COUNT * 64);
                for i in 0..COUNT {
                    use std::fmt::Write as _;
                    writeln!(text, "int p11scope_many_{i:04}(void) {{ return {i}; }}").unwrap();
                }
                std::fs::write(&source, text).unwrap();
                assert!(
                    std::process::Command::new("gcc")
                        .args(["-shared", "-fPIC", "-o"])
                        .arg(&path)
                        .arg(&source)
                        .status()
                        .unwrap()
                        .success(),
                    "the large owned fixture must compile"
                );
                let len = std::fs::metadata(&path).unwrap().len();
                assert!(
                    len < 64 * 1024 * 1024,
                    "the large owned fixture must stay small: {len} bytes"
                );
                dir.keep().join("large-owned-object.so")
            })
            .as_path()
    }

    /// A scan module over [`small_owned_object`]: the shape
    /// `mapped_object` builds for a real mapping (empty scan facts, no
    /// mapped identity), keyed by the fixture's own maps key so pinning it
    /// exercises the real open/identity path.
    pub(crate) fn small_owned_module(view: &ProcessView) -> ScannedModule {
        let path = small_owned_object();
        let file = open_object(path).unwrap();
        let mapping = mapping_file_key(&file).unwrap();
        let key = ObjectKey {
            device: Device {
                major: mapping.device_major,
                minor: mapping.device_minor,
            },
            inode: mapping.inode,
        };
        ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: view.id(),
            mount_namespace: view.mount_namespace(),
            key,
            path: path.display().to_string(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: None,
            exports: Vec::new(),
            tables: Vec::new(),
            interfaces: Vec::new(),
        }
    }

    /// Objects opened through a container's overlay mount — the shape this is about.
    pub(crate) fn pins(entries: &[(ObjectKey, &str, i64)]) -> PinnedObjects {
        pin_set(entries, true)
    }

    pub(crate) fn view_pin(
        module: &ScannedModule,
        mapping_mount_id: u64,
        sha256: &str,
        ctime: i64,
        overlay: bool,
    ) -> PinnedObjects {
        let raw = RawObjectInstance::scanned(module, module.key, &module.path).unwrap();
        let file = TableHandle::for_test(Arc::new(std::fs::File::open("/dev/null").unwrap()));
        let fd_dev = file.metadata().unwrap().dev();
        let entry = Entry {
            mapping: MappingFileKey {
                mount_id: mapping_mount_id,
                device_major: module.key.device.major,
                device_minor: module.key.device.minor,
                inode: module.key.inode,
            },
            raw,
            fd_dev,
            file,
            mapped: None,
            pin: Pin {
                ino: module.key.inode,
                size: 4096,
                ctime: (ctime, 7),
            },
            path: module.path.clone(),
            sha256: sha256.into(),
            build_id: None,
            abi: ElfAbi::Lp64,
            exports: Arc::from(Vec::new()),
            function_starts: Arc::from(Vec::new()),
            getter_present: false,
            witness_fault: false,
            overlay,
            pre_copy_up: module.pre_copy_up.is_some(),
            collapsed: false,
            probed_maps_unproven: false,
            probed_maps_key: None,
            last_ok_ns: std::cell::Cell::new(None),
            changed: std::cell::Cell::new(false),
            detected_ns: std::cell::Cell::new(None),
        };
        let mut pins = PinnedObjects::empty();
        pins.insert_entry(entry, &mut Vec::new());
        pins
    }

    /// A real file on a real filesystem for backing fixtures. Each name is a
    /// distinct kernel file; every file carries identical bytes (the
    /// btrfs-clone shape), so only the kernel file separates same-key fixtures.
    pub(crate) fn backing_file(dir: &tempfile::TempDir, name: &str) -> Arc<std::fs::File> {
        let path = dir.path().join(name);
        std::fs::write(&path, "p11scope-fixture:shared-provider-bytes").unwrap();
        Arc::new(std::fs::File::open(&path).unwrap())
    }

    /// Re-backs every entry in `pins` with `file`, keeping the forged
    /// pin/mapping/sha. Fixtures sharing `/dev/null` are one kernel file; tests
    /// forging a genuine collision or a distinct overlay instance must re-back
    /// with distinct real files instead. The pin-time device follows the new
    /// backing file, as `Entry::new` would record it.
    pub(crate) fn reback(pins: &mut PinnedObjects, file: &Arc<std::fs::File>) {
        let fd_dev = file.metadata().unwrap().dev();
        for entry in pins.by_id.values_mut() {
            entry.file = TableHandle::for_test(Arc::clone(file));
            entry.fd_dev = fd_dev;
        }
    }

    /// Marks the single entry of a one-object pin set as a
    /// witness-proven pre-copy-up observation, re-filing its raw.
    pub(crate) fn mark_pre_copy_up(pins: &mut PinnedObjects) {
        let (mut raw, id) = pins.raw_to_id.pop_first().expect("one raw to mark");
        raw.pre_copy_up = true;
        let entry = pins.by_id.get_mut(&id).expect("entry for the raw");
        entry.raw.pre_copy_up = true;
        entry.pre_copy_up = true;
        pins.raw_to_id.insert(raw, id);
    }

    /// Re-paths the single entry of a one-object pin set under `path`
    /// (normalized), re-filing its raw. The fd still opens the forged
    /// file; only the published path changes — the copy-up shape, where
    /// both sides file under the merge path.
    pub(crate) fn repath_single_pin(pins: &mut PinnedObjects, path: &str) {
        let normalized = super::normalize_target_path(path).expect("absolute fixture path");
        let (mut raw, id) = pins.raw_to_id.pop_first().expect("one raw to re-path");
        raw.path = normalized.clone();
        let entry = pins.by_id.get_mut(&id).expect("entry for the raw");
        entry.raw.path = normalized.clone();
        entry.path = normalized;
        pins.raw_to_id.insert(raw, id);
    }

    /// Records the object an open `fd` names, so a later check can prove
    /// the descriptor was closed without depending on the number staying
    /// free: parallel tests in the same process reuse fd numbers
    /// immediately, so `fcntl(fd, F_GETFD) == -1` after a drop is a race.
    /// Panics when `fd` is not open; call before the close/drop.
    pub(crate) fn record_open_fd(fd: std::os::fd::RawFd) -> (u64, u64) {
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: fstat only reads; `fd` is open by contract.
        assert_eq!(
            unsafe { libc::fstat(fd, &mut stat) },
            0,
            "record_open_fd needs an open fd, got {fd}"
        );
        (stat.st_dev as u64, stat.st_ino as u64)
    }

    /// Proves `fd` was closed after `record_open_fd`: the number is either
    /// free (fstat fails EBADF) or names a different object. Panics when
    /// the number still names the recorded object, which is exactly the
    /// skipped-close shape.
    ///
    /// Sound only while no other live object shares the recorded
    /// (st_dev, st_ino): record a unique object, e.g. a pinned
    /// `NamedTempFile` whose live link keeps its inode from being
    /// recycled. Never use this for pidfds: every pidfd to one pid
    /// shares one identity (see `PidfdClosureWitness`).
    pub(crate) fn assert_fd_closed(fd: std::os::fd::RawFd, recorded: (u64, u64)) {
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: fstat only reads; `fd` may be closed or reused by now.
        if unsafe { libc::fstat(fd, &mut stat) } != 0 {
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EBADF),
                "fstat on fd {fd} failed without EBADF"
            );
            return;
        }
        assert_ne!(
            (stat.st_dev as u64, stat.st_ino as u64),
            recorded,
            "fd {fd} still names the recorded object; the close was skipped"
        );
    }

    /// Proves a pidfd was closed without depending on the number staying
    /// free. Every pidfd to one pid shares one (st_dev, st_ino), so
    /// `assert_fd_closed` cannot tell the original from another test's
    /// pidfd to the same process; instead this holds a duplicate of the
    /// same open file description and compares with `kcmp KCMP_FILE`
    /// (same-process, needs no privilege): afterwards the number is
    /// either free (EBADF) or names a different description.
    pub(crate) struct PidfdClosureWitness {
        fd: std::os::fd::RawFd,
        witness: std::os::fd::OwnedFd,
    }

    impl PidfdClosureWitness {
        /// Duplicates `fd` as the comparison witness; the dup succeeding
        /// proves `fd` is open. Call before the close/drop.
        pub(crate) fn record(fd: std::os::fd::BorrowedFd<'_>) -> Self {
            use std::os::fd::AsRawFd as _;
            let raw = fd.as_raw_fd();
            let witness = fd
                .try_clone_to_owned()
                .expect("witness dup needs an open fd");
            Self { fd: raw, witness }
        }

        /// Proves the recorded pidfd was closed: panics when the number
        /// still names the same open file description (the skipped-close
        /// shape), or when the probe itself fails.
        pub(crate) fn assert_closed(&self) {
            use std::os::fd::AsRawFd as _;
            const KCMP_FILE: libc::c_long = 0;
            let pid = std::process::id() as libc::c_long;
            // SAFETY: a pure same-process comparison; sends nothing.
            let compared = unsafe {
                libc::syscall(
                    libc::SYS_kcmp,
                    pid,
                    pid,
                    KCMP_FILE,
                    self.fd as libc::c_long,
                    self.witness.as_raw_fd() as libc::c_long,
                )
            };
            assert_ne!(
                compared, 0,
                "fd {} still names the same open file description; the close was skipped",
                self.fd
            );
            if compared < 0 {
                assert_eq!(
                    std::io::Error::last_os_error().raw_os_error(),
                    Some(libc::EBADF),
                    "the kcmp probe itself failed"
                );
            }
            // compared > 0: the number now names a different open file
            // description, so the recorded pidfd was closed.
        }
    }

    /// Attaches the scan-time ownership a `real_scan_pin` + `absorb` fixture
    /// bypasses: the view's `ownership.pins` entry and its `raw_ownership`
    /// row. Runs exactly the two inserts `record_scanned_candidate` performs
    /// for an accepted entry; panics when the key/path names no pinned raw.
    pub(crate) fn record_scan_ownership(
        pins: &mut PinnedObjects,
        view: ProcessViewId,
        key: ObjectKey,
        path: &str,
    ) {
        let normalized =
            super::normalize_target_path(path).expect("test ownership path normalizes");
        let (raw, id) = pins
            .raw_to_id
            .iter()
            .find(|(raw, _)| raw.key == key && raw.path == normalized)
            .map(|(raw, id)| (raw.clone(), *id))
            .expect("test key/path names a pinned raw");
        pins.ownership.entry(view).or_default().pins.push(id);
        pins.raw_ownership.entry(view).or_default().file_fresh(raw);
    }

    /// Files a refused observation for `view` under `key`: the
    /// `record_scanned_candidate` refusal arm through a refusing
    /// cause. The view's own raw stays unfiled (a refusal proves
    /// nothing), so the key's other raws and pins are untouched.
    pub(crate) fn record_refusal(
        pins: &mut PinnedObjects,
        view: ProcessViewId,
        module: &ScannedModule,
        key: ObjectKey,
        path: &str,
        reason: &str,
    ) -> Vec<Skipped> {
        let raw =
            super::RawObjectInstance::scanned(module, key, path).expect("test refusal raw builds");
        let mut skipped = Vec::new();
        super::record_scanned_candidate(
            pins,
            view,
            raw,
            Err(PinOutcome::Unproven {
                cause: UnprovenCause::OpenFailed,
                reason: reason.to_string(),
            }),
            &mut skipped,
            false,
        );
        skipped
    }

    /// Owns every pinned raw under its key-derived view (fixture keys
    /// encode their view in device.minor, see `module()`): the
    /// `raw_ownership` rows `record_scanned_candidate` would have
    /// filed had each raw pinned under its own view's scan. For
    /// fixtures whose binding views differ from the key-derived
    /// views, prefer the explicit `own_all_raws_under`.
    pub(crate) fn own_all_raws(pins: &mut PinnedObjects) {
        let raws: Vec<_> = pins.raw_to_id.keys().cloned().collect();
        for raw in raws {
            let view = ProcessViewId(raw.key.device.minor as u32);
            pins.raw_ownership.entry(view).or_default().file_fresh(raw);
        }
    }

    /// Owns every pinned raw under `view`: the `raw_ownership` rows a
    /// scan of that view would have filed. Raw rows only, like
    /// `own_all_raws` — pin claims stay exactly as staged.
    pub(crate) fn own_all_raws_under(pins: &mut PinnedObjects, view: ProcessViewId) {
        let raws: Vec<_> = pins.raw_to_id.keys().cloned().collect();
        for raw in raws {
            pins.raw_ownership.entry(view).or_default().file_fresh(raw);
        }
    }

    /// The mount both halves of a forged pre-6.8 split resolve in: the scan
    /// pin and the manifest pin are one file in one mount namespace, so their
    /// mappings agree exactly.
    const SPLIT_MOUNT_ID: u64 = 7;

    /// A scan pin for a pre-6.8 overlayfs split: filed under the maps/backing
    /// key while the opened fd resolves to the overlay key — the shape
    /// `pin_scanned_object` accepts via the self-mapping probe.
    pub(crate) fn split_scan_pin(
        maps_key: ObjectKey,
        fd_key: ObjectKey,
        sha256: &str,
        ctime: i64,
    ) -> PinnedObjects {
        let modelled = module(maps_key);
        let raw = RawObjectInstance::scanned(&modelled, modelled.key, &modelled.path).unwrap();
        let file = TableHandle::for_test(Arc::new(std::fs::File::open("/dev/null").unwrap()));
        let fd_dev = file.metadata().unwrap().dev();
        let entry = Entry {
            mapping: MappingFileKey {
                mount_id: SPLIT_MOUNT_ID,
                device_major: fd_key.device.major,
                device_minor: fd_key.device.minor,
                inode: fd_key.inode,
            },
            raw,
            fd_dev,
            file,
            mapped: None,
            pin: Pin {
                ino: INODE,
                size: 4096,
                ctime: (ctime, 7),
            },
            path: modelled.path.clone(),
            sha256: sha256.into(),
            build_id: None,
            abi: ElfAbi::Lp64,
            exports: Arc::from(Vec::new()),
            function_starts: Arc::from(Vec::new()),
            getter_present: false,
            witness_fault: false,
            overlay: true,
            pre_copy_up: false,
            collapsed: false,
            probed_maps_unproven: false,
            probed_maps_key: None,
            last_ok_ns: std::cell::Cell::new(None),
            changed: std::cell::Cell::new(false),
            detected_ns: std::cell::Cell::new(None),
        };
        let mut pins = PinnedObjects::empty();
        pins.insert_entry(entry, &mut Vec::new());
        pins
    }

    /// A manifest pin as `pin_manifest_objects` files it: under the opened
    /// fd's key, with the same mapping, pin and digest as its scan pin.
    pub(crate) fn manifest_pin(fd_key: ObjectKey, sha256: &str, ctime: i64) -> PinnedObjects {
        let raw = RawObjectInstance::manifest(fd_key, PATH.to_string()).unwrap();
        let file = TableHandle::for_test(Arc::new(std::fs::File::open("/dev/null").unwrap()));
        let fd_dev = file.metadata().unwrap().dev();
        let entry = Entry {
            mapping: MappingFileKey {
                mount_id: SPLIT_MOUNT_ID,
                device_major: fd_key.device.major,
                device_minor: fd_key.device.minor,
                inode: fd_key.inode,
            },
            raw,
            fd_dev,
            file,
            mapped: None,
            pin: Pin {
                ino: INODE,
                size: 4096,
                ctime: (ctime, 7),
            },
            path: PATH.into(),
            sha256: sha256.into(),
            build_id: None,
            abi: ElfAbi::Lp64,
            exports: Arc::from(Vec::new()),
            function_starts: Arc::from(Vec::new()),
            getter_present: false,
            witness_fault: false,
            overlay: true,
            pre_copy_up: false,
            collapsed: false,
            probed_maps_unproven: false,
            probed_maps_key: None,
            last_ok_ns: std::cell::Cell::new(None),
            changed: std::cell::Cell::new(false),
            detected_ns: std::cell::Cell::new(None),
        };
        let mut pins = PinnedObjects::empty();
        pins.insert_entry(entry, &mut Vec::new());
        pins
    }

    /// A pre-arm pin as `pin_prearm_objects` files it: under the opened
    /// fd's key, with the same mapping, pin and digest as its scan pin. The
    /// pin's inode is the key's, as a real pin's always is.
    /// [`prearm_pin`] on a plain (non-overlay) filesystem: the
    /// same-file rotation fixtures. `prearm_pin` forges an overlayfs open,
    /// which is the copy-up shape a rotation must refuse.
    pub(crate) fn plain_prearm_pin(fd_key: ObjectKey, sha256: &str, ctime: i64) -> PinnedObjects {
        let mut pins = prearm_pin(fd_key, sha256, ctime);
        for entry in pins.by_id.values_mut() {
            entry.overlay = false;
        }
        pins
    }

    pub(crate) fn prearm_pin(fd_key: ObjectKey, sha256: &str, ctime: i64) -> PinnedObjects {
        let raw = RawObjectInstance::prearm(fd_key, PATH.to_string()).unwrap();
        let file = TableHandle::for_test(Arc::new(std::fs::File::open("/dev/null").unwrap()));
        let fd_dev = file.metadata().unwrap().dev();
        let entry = Entry {
            mapping: MappingFileKey {
                mount_id: SPLIT_MOUNT_ID,
                device_major: fd_key.device.major,
                device_minor: fd_key.device.minor,
                inode: fd_key.inode,
            },
            raw,
            fd_dev,
            file,
            mapped: None,
            pin: Pin {
                ino: fd_key.inode,
                size: 4096,
                ctime: (ctime, 7),
            },
            path: PATH.into(),
            sha256: sha256.into(),
            build_id: None,
            abi: ElfAbi::Lp64,
            exports: Arc::from(Vec::new()),
            function_starts: Arc::from(Vec::new()),
            getter_present: false,
            witness_fault: false,
            overlay: true,
            pre_copy_up: false,
            collapsed: false,
            probed_maps_unproven: false,
            probed_maps_key: None,
            last_ok_ns: std::cell::Cell::new(None),
            changed: std::cell::Cell::new(false),
            detected_ns: std::cell::Cell::new(None),
        };
        let mut pins = PinnedObjects::empty();
        pins.insert_entry(entry, &mut Vec::new());
        pins
    }

    /// A pre-arm pin for a pre-6.8 overlayfs split: filed under the opened
    /// fd's overlay key while carrying the pin-time probe's maps/backing
    /// rendering — the shape `pin_prearm_objects` records through the
    /// self-mapping probe when the kernel splits the two.
    pub(crate) fn split_prearm_pin(
        fd_key: ObjectKey,
        maps_key: ObjectKey,
        sha256: &str,
        ctime: i64,
    ) -> PinnedObjects {
        let mut pins = prearm_pin(fd_key, sha256, ctime);
        for entry in pins.by_id.values_mut() {
            entry.probed_maps_key = Some(maps_key);
        }
        pins
    }

    /// Re-points every entry's mount-resolved mapping at `key` in the
    /// forged split mount: two pre-arm spellings of one file resolving
    /// in one mount, so only the filed key separates them.
    pub(crate) fn remap_to_key(pins: &mut PinnedObjects, key: ObjectKey) {
        for entry in pins.by_id.values_mut() {
            entry.mapping = MappingFileKey {
                mount_id: SPLIT_MOUNT_ID,
                device_major: key.device.major,
                device_minor: key.device.minor,
                inode: key.inode,
            };
        }
    }

    /// A scripted self-mapping probe: `overlay`/`btrfs` answer the
    /// filesystem questions and `key` answers the kernel-rendered maps key,
    /// counting consultations. Real overlayfs/btrfs splits are unmountable
    /// without privileges, so unit tests script the kernel side.
    pub(crate) struct FakeSelfMappingProbe {
        pub(crate) overlay: bool,
        pub(crate) btrfs: bool,
        pub(crate) key: Option<ObjectKey>,
        pub(crate) fail_checks: bool,
        pub(crate) overlay_checks: std::cell::Cell<usize>,
        pub(crate) btrfs_checks: std::cell::Cell<usize>,
        pub(crate) probes: std::cell::Cell<usize>,
    }

    impl FakeSelfMappingProbe {
        pub(crate) fn new(overlay: bool, key: Option<ObjectKey>) -> Self {
            Self {
                overlay,
                btrfs: false,
                key,
                fail_checks: false,
                overlay_checks: std::cell::Cell::new(0),
                btrfs_checks: std::cell::Cell::new(0),
                probes: std::cell::Cell::new(0),
            }
        }

        pub(crate) fn new_btrfs(key: Option<ObjectKey>) -> Self {
            Self {
                overlay: false,
                btrfs: true,
                key,
                fail_checks: false,
                overlay_checks: std::cell::Cell::new(0),
                btrfs_checks: std::cell::Cell::new(0),
                probes: std::cell::Cell::new(0),
            }
        }

        pub(crate) fn failing_checks(key: Option<ObjectKey>) -> Self {
            Self {
                overlay: false,
                btrfs: false,
                key,
                fail_checks: true,
                overlay_checks: std::cell::Cell::new(0),
                btrfs_checks: std::cell::Cell::new(0),
                probes: std::cell::Cell::new(0),
            }
        }
    }

    impl super::SelfMappingProbe for FakeSelfMappingProbe {
        fn fd_is_on_overlayfs(&self, _file: &std::fs::File) -> bool {
            self.overlay_checks.set(self.overlay_checks.get() + 1);
            self.overlay
        }

        fn fd_is_on_btrfs(&self, _file: &std::fs::File) -> bool {
            self.btrfs_checks.set(self.btrfs_checks.get() + 1);
            self.btrfs
        }

        fn fd_is_on_overlayfs_checked(&self, file: &std::fs::File) -> Result<bool, String> {
            if self.fail_checks {
                return Err("fstatfs failed: injected".into());
            }
            Ok(self.fd_is_on_overlayfs(file))
        }

        fn fd_is_on_btrfs_checked(&self, file: &std::fs::File) -> Result<bool, String> {
            if self.fail_checks {
                return Err("fstatfs failed: injected".into());
            }
            Ok(self.fd_is_on_btrfs(file))
        }

        fn kernel_maps_key(
            &self,
            _file: &std::fs::File,
            _budget: &mut dyn p11scope_manifest::identity::ProbeBudget,
        ) -> Option<ObjectKey> {
            self.probes.set(self.probes.get() + 1);
            self.key
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_fixture::{
        FakeSelfMappingProbe, INODE, PATH, SHA, backing_file, manifest_pin, mark_pre_copy_up,
        module, overlay, own_all_raws, own_all_raws_under, pin_set, pins, plain_prearm_pin, reback,
        repath_single_pin, split_prearm_pin, view_pin,
    };
    use super::*;
    use crate::discovery::scan::ScannedEntry;
    use p11scope_manifest::identity::{IdentityKind, ObjectIdentity, mapping_file_key};
    use p11scope_manifest::manifest::{
        Acquisition, FunctionRecord, ObjectRecord, ProvenanceObject, SurfaceRecord, SurfaceSource,
        Version, WalkOutcome,
    };
    use std::cell::RefCell;

    /// Every production prearm detail maps to its finite pipeline
    /// stage; unknown details stay visible under `other` with their
    /// full text preserved at the call site.
    #[test]
    fn learned_pin_stage_names_every_production_detail() {
        let io_ceiling = crate::discovery::scan::IO_CEILING_REASON;
        let work_ceiling = crate::discovery::scan::WORK_CEILING_REASON;
        let mountinfo_ceiling = crate::discovery::scan::MOUNTINFO_CEILING_REASON;
        let cases = [
            (
                "file changed while it was being identified - retry",
                "bracket",
            ),
            ("cannot identify the file now (unexpected EOF)", "identify"),
            (
                "cannot identify the file now (manifest and pre-arm objects total more than the 512-byte limit)",
                "budget",
            ),
            (
                "mapping identity unavailable: mount 42 has no row",
                "identity",
            ),
            ("object path cannot be normalized", "normalize"),
            ("the pre-arm file locator no longer resolves", "open"),
            ("no exact retained process view exists for pid 7", "open"),
            (
                "/proc/self/fd/9: cannot open the file now (os error 9)",
                "open",
            ),
            (
                "/proc/1/root/lib: proc-root manifest locators must use canonical /proc/<pid>/root/<path> spelling",
                "open",
            ),
            ("--prearm-module paths must be absolute", "open"),
            ("fstat failed: os error 9", "open"),
            ("cannot open observer mount table: os error 24", "mountinfo"),
            ("cannot read mount table: os error 5", "mountinfo"),
            ("mount table is not valid UTF-8: bad byte", "mountinfo"),
            (mountinfo_ceiling, "mountinfo"),
            ("the target mount table is unreadable: gone", "mountinfo"),
            (io_ceiling, "budget"),
            (work_ceiling, "budget"),
            (
                "manifest and pre-arm objects total more than the 512-object limit",
                "budget",
            ),
            (
                "fstatfs failed while classifying overlayfs: os error 9",
                "prove",
            ),
            ("some future refusal nobody mapped yet", "other"),
        ];
        assert_eq!(cases.len(), 21);
        for (detail, stage) in cases {
            assert_eq!(
                super::learned_pin_stage(&format!("prearm object unavailable: {detail}")),
                stage,
                "detail: {detail}"
            );
        }
        // Unprefixed input maps by the same vocabulary (defensive: the
        // call sites only pass prearm-prefixed reasons).
        assert_eq!(
            super::learned_pin_stage("file changed while it was being identified - retry"),
            "bracket"
        );
        // The family gate: the internal refusal shape passes, the bare
        // public label does not.
        assert!(super::is_prearm_unavailable_reason(
            "prearm object unavailable: file changed while it was being identified - retry"
        ));
        assert!(!super::is_prearm_unavailable_reason(
            "prearm object unavailable"
        ));
    }

    #[test]
    fn drop_view_claims_keeps_pins_resolvable_without_claims() {
        // Claims-only removal: the view's pins stay resolvable (the
        // except-carry shape), the view owns nothing afterwards, and its
        // ids read as carried coverage. Another view's claims are
        // untouched, and dropping an already claimless view is a no-op.
        let first = module(overlay(90));
        let second = module(overlay(91));
        let mut pinned = pins(&[(first.key, SHA, 1), (second.key, SHA, 1)]);
        let (bound, skipped) = bind_scanned_modules(&[first, second], &mut pinned);
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(bound.len(), 2);
        let view = bound[0].scanned.view;
        let other = bound[1].scanned.view;
        let object = bound[0].object;
        let peer = bound[1].object;
        assert!(
            pinned.view_claims(view).is_some(),
            "the binder files claims before the drop"
        );
        pinned.drop_view_claims(view);
        assert!(
            pinned.view_claims(view).is_none(),
            "the drop removes the view's claims"
        );
        assert!(
            pinned.summary(object).is_some(),
            "the dropped view's pins stay resolvable"
        );
        assert!(
            pinned.carried_ids().contains(&object),
            "the dropped ids read as carried coverage"
        );
        assert!(
            pinned.view_claims(other).is_some(),
            "another view's claims are untouched"
        );
        assert!(
            !pinned.carried_ids().contains(&peer),
            "the peer's claimed ids are not carried"
        );
        pinned.drop_view_claims(view);
        assert!(
            pinned.view_claims(view).is_none() && pinned.summary(object).is_some(),
            "dropping an already claimless view is a no-op"
        );
    }

    #[test]
    fn claim_authority_derives_from_tick_events_once() {
        // Spec §3: ((live ∪ fresh) − retired) ∪ declined. Still-listed
        // retiring views lose; explicitly retained declined views win;
        // every other view owns nothing. All authorizes everything.
        let live = BTreeSet::from([ProcessViewId(1), ProcessViewId(2)]);
        let fresh = BTreeSet::from([ProcessViewId(3)]);
        let declined = BTreeSet::from([ProcessViewId(4)]);
        let retired = BTreeSet::from([ProcessViewId(2), ProcessViewId(5)]);
        let authority = ClaimAuthority::candidate(&live, &fresh, &declined, &retired);
        for view in [1, 3, 4] {
            assert!(
                authority.authorizes(ProcessViewId(view)),
                "live, fresh and declined views own claims: {view}"
            );
        }
        for view in [2, 5, 6] {
            assert!(
                !authority.authorizes(ProcessViewId(view)),
                "retired-tick and unknown views own nothing: {view}"
            );
        }
        let all = ClaimAuthority::All;
        for view in [1, 2, 5, 6] {
            assert!(
                all.authorizes(ProcessViewId(view)),
                "the fresh-scan authority authorizes every view: {view}"
            );
        }
        // The scrub set: ridden-but-unauthorized views plus views retired
        // by name this tick; nothing else is touched.
        let ridden = BTreeSet::from([ProcessViewId(1), ProcessViewId(2), ProcessViewId(6)]);
        assert_eq!(
            authority.denied(&ridden, &retired),
            vec![ProcessViewId(2), ProcessViewId(5), ProcessViewId(6)],
            "denied covers ridden-unauthorized plus retired-by-name"
        );
        assert!(
            all.denied(&ridden, &retired).is_empty(),
            "the fresh-scan authority scrubs nothing"
        );
    }

    #[test]
    fn gated_bind_files_claims_only_for_authorized_views() {
        // The one grant site: an unauthorized view's module still binds
        // (exact attached targets ride) but files no claims, while the
        // authorized co-owner on the same pin keeps its claims.
        let key = overlay(90);
        let module_r = module(key);
        let mut module_l = module(key);
        module_l.view = ProcessViewId(91);
        module_l.mount_namespace = crate::process::MountNamespaceId {
            device: 1,
            inode: 91,
        };
        let mut pins = view_pin(&module_l, 1000, SHA, 1, false);
        assert!(
            pins.absorb(view_pin(&module_r, 999, SHA, 1, false))
                .is_empty()
        );
        let authority = ClaimAuthority::candidate(
            &BTreeSet::from([ProcessViewId(91)]),
            &BTreeSet::new(),
            &BTreeSet::new(),
            &BTreeSet::from([ProcessViewId(90)]),
        );
        let (bound, skipped) =
            bind_scanned_modules_gated(&[module_r, module_l], &mut pins, &authority);
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(bound.len(), 2, "both modules bind");
        assert_eq!(
            bound[0].object, bound[1].object,
            "both views resolve one canonical pin"
        );
        assert!(
            pins.view_claims(ProcessViewId(90)).is_none(),
            "the unauthorized view files no claims"
        );
        assert!(
            pins.view_claims(ProcessViewId(91)).is_some(),
            "the authorized co-owner keeps its claims"
        );
    }

    #[test]
    fn small_owned_object_stays_pinnable() {
        let path = test_fixture::small_owned_object();
        let len = std::fs::metadata(path).unwrap().len();
        assert!(
            len < 64 * 1024 * 1024,
            "the fixture must stay small under any profile: {len} bytes"
        );
        // Same path twice: the process shares one file, so pins merge.
        assert_eq!(path, test_fixture::small_owned_object());
        let file = p11scope_manifest::identity::open_object(path).unwrap();
        let inspected = p11scope_manifest::identity::inspect_file(&file).unwrap();
        assert!(
            !inspected.executable_ranges.is_empty(),
            "the fixture is a real ELF with executable ranges"
        );
        // A module over it pins through the real open/identity path under
        // the default budget.
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
        let module = test_fixture::small_owned_module(&view);
        let mut budget = CaptureWorkBudget::default();
        let (pins, skipped) =
            pin_scanned_view_objects(&view, std::slice::from_ref(&module), &mut budget).unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        assert!(
            pins.id_for_scanned(&module, module.key, &module.path)
                .is_some(),
            "the fixture pin resolves"
        );
    }

    /// Owner 2c: a file larger than one I/O window resumes across
    /// passes instead of restarting at offset 0 forever (L3-2). Each
    /// attempt charges only not-yet-consumed bytes; the completed
    /// digest equals the one-shot hash and every byte is charged
    /// exactly once across all passes.
    #[test]
    fn whole_file_hash_resumes_past_one_window_instead_of_restarting() {
        use crate::discovery::scan::ScanLimits;
        let path = test_fixture::small_owned_object();
        let file = std::fs::File::open(path).unwrap();
        let len = file.metadata().unwrap().len();
        let window = len / 4;
        assert!(
            window >= 1024,
            "the fixture must span several test windows: {len} bytes"
        );
        let mapping = p11scope_manifest::identity::mapping_file_key(&file).expect("a mapping key");
        let before = pin_of(&file).unwrap();
        let mut budget = CaptureWorkBudget::new(ScanLimits {
            per_object_bytes: window,
            total_bytes: window,
        });
        let mut batch_spent = 0u64;
        let mut inspected = None;
        for _ in 0..64 {
            match inspect_count_manifest_file(&file, before, mapping, &mut budget, &mut batch_spent)
            {
                Ok(done) => {
                    inspected = Some(done);
                    break;
                }
                Err(_) => {
                    budget.pass_owner().end_pass();
                }
            }
        }
        let inspected = inspected.expect("the hash resumes past one window");
        let direct = p11scope_manifest::identity::inspect_file(&file).unwrap();
        assert_eq!(
            inspected.identity.sha256, direct.identity.sha256,
            "the resumed read hashed exactly the file bytes"
        );
        assert_eq!(
            batch_spent, len,
            "every byte charged exactly once across all passes"
        );
        assert_eq!(
            budget.attempted_io_bytes(),
            len,
            "the lifetime total counts actual reads once"
        );
        let key = crate::discovery::scan::InspectedFileKey::for_open_file(
            &file,
            object_key(mapping).device,
            object_key(mapping).inode,
            before,
        )
        .unwrap();
        assert_eq!(
            budget.pass_owner_ref().hash_resume_offset(&key),
            0,
            "completion drops the resume entry"
        );
    }

    /// One file observed through two device domains merges: on btrfs
    /// the mount-table device names the filesystem (e.g. 0:35)
    /// while fstat names the subvolume's anonymous device (e.g. 0:37).
    /// Two production scan pins of one real file through two views
    /// must merge into one object with no skip, no rejection and no
    /// ambiguity — a subvolume never collides with itself. Live: real
    /// file, real views of self, real mount table. Portable: the merge
    /// must hold on every filesystem (where the domains coincide the
    /// same assertions apply). The scripted twin below locks the same
    /// merge when the two observations disagree on device; the
    /// mount-table-vs-MAPS pair is out of scope here (the kernel
    /// probe is only required to agree with the mount-table key).
    #[test]
    fn one_file_two_domains_merges_without_ambiguity() {
        let view_a = ProcessView::open(ProcessViewId(101), std::process::id()).unwrap();
        let view_b = ProcessView::open(ProcessViewId(102), std::process::id()).unwrap();
        let module_a = test_fixture::small_owned_module(&view_a);
        let module_b = test_fixture::small_owned_module(&view_b);
        let mut budget = CaptureWorkBudget::default();
        let (pins_a, skipped_a) =
            pin_scanned_view_objects(&view_a, std::slice::from_ref(&module_a), &mut budget)
                .unwrap();
        let (pins_b, skipped_b) =
            pin_scanned_view_objects(&view_b, std::slice::from_ref(&module_b), &mut budget)
                .unwrap();
        assert!(skipped_a.is_empty(), "{skipped_a:?}");
        assert!(skipped_b.is_empty(), "{skipped_b:?}");
        let mut merged = pins_a;
        let skipped = merged.absorb(pins_b);
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(merged.pinned().count(), 1);
        assert!(
            merged
                .newly_rejected_keys(&PinnedObjects::empty())
                .is_empty()
        );
        assert!(merged.ambiguous_keys.is_empty());
    }

    /// Cross-table twin of the merge above: the same file resolved
    /// through a second mount table carries a different mount id while
    /// remaining one attach target. The twin holds a second open of
    /// the file, so the kernel-file proof compares two distinct fds.
    /// Exact and retained comparisons merge on proof (same pin,
    /// digest and kernel file), and the absorb merges too. Portable:
    /// the mount id is scripted on a clone of a real pin.
    #[test]
    fn same_file_across_mount_tables_compares_equal_on_proof() {
        let view = ProcessView::open(ProcessViewId(111), std::process::id()).unwrap();
        let module = test_fixture::small_owned_module(&view);
        let mut budget = CaptureWorkBudget::default();
        let (pins, skipped) =
            pin_scanned_view_objects(&view, std::slice::from_ref(&module), &mut budget).unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        let id_a = pins.pinned().next().unwrap().id;
        let entry_a = pins.by_id.get(&id_a).unwrap().clone();
        let mut entry_b = entry_a.clone();
        entry_b.mapping.mount_id = entry_a.mapping.mount_id.wrapping_add(1000);
        let mut other = PinnedObjects::empty();
        let mut insert_skipped = Vec::new();
        let id_b = other
            .insert_entry(entry_b, &mut insert_skipped)
            .expect("the lone twin files");
        assert!(insert_skipped.is_empty(), "{insert_skipped:?}");
        let second = std::sync::Arc::new(
            p11scope_manifest::identity::open_object(Path::new(&entry_a.path)).unwrap(),
        );
        reback(&mut other, &second);
        assert!(
            !entry_a.file.ptr_eq(&other.by_id.get(&id_b).unwrap().file),
            "the twin holds a distinct open of one file"
        );
        assert!(pins.exactly_matches(id_a, &other, id_b));
        let retained = RetainedInventoryTarget {
            entry: entry_a,
            changed: std::cell::Cell::new(false),
        };
        assert!(retained.same_object_as(&other, id_b));
        let mut merged = pins;
        let skipped = merged.absorb(other);
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(merged.pinned().count(), 1);
        assert!(merged.ambiguous_keys.is_empty());
    }

    /// Scripted two-domain twin of the merge above: two production
    /// scan pins of one real file through two views (two distinct
    /// opens), with the second observation carrying the other
    /// domain's device — the reported shape of one inode seen under
    /// two device numbers. Exact and retained comparisons merge on
    /// proof (same pin, digest and kernel file), and the absorb
    /// merges too. Portable: the divergent device is scripted on a
    /// real pin, so the escape is exercised on every filesystem.
    #[test]
    fn device_divergent_twin_of_one_file_merges_on_proof() {
        let view_a = ProcessView::open(ProcessViewId(121), std::process::id()).unwrap();
        let view_b = ProcessView::open(ProcessViewId(122), std::process::id()).unwrap();
        let module_a = test_fixture::small_owned_module(&view_a);
        let module_b = test_fixture::small_owned_module(&view_b);
        let mut budget = CaptureWorkBudget::default();
        let (pins_a, skipped_a) =
            pin_scanned_view_objects(&view_a, std::slice::from_ref(&module_a), &mut budget)
                .unwrap();
        let (mut pins_b, skipped_b) =
            pin_scanned_view_objects(&view_b, std::slice::from_ref(&module_b), &mut budget)
                .unwrap();
        assert!(skipped_a.is_empty(), "{skipped_a:?}");
        assert!(skipped_b.is_empty(), "{skipped_b:?}");
        let id_a = pins_a.pinned().next().unwrap().id;
        let id_b = pins_b.pinned().next().unwrap().id;
        let entry_a = pins_a.by_id.get(&id_a).unwrap().clone();
        assert!(
            !entry_a.file.ptr_eq(&pins_b.by_id.get(&id_b).unwrap().file),
            "the twin holds a distinct open of one file"
        );
        for entry in pins_b.by_id.values_mut() {
            entry.mapping.device_minor = entry.mapping.device_minor.wrapping_add(1);
        }
        let entry_b = pins_b.by_id.get(&id_b).unwrap();
        assert_ne!(
            (entry_a.mapping.device_major, entry_a.mapping.device_minor),
            (entry_b.mapping.device_major, entry_b.mapping.device_minor),
            "the twin carries the other domain's device"
        );
        assert!(pins_a.exactly_matches(id_a, &pins_b, id_b));
        let retained = RetainedInventoryTarget {
            entry: entry_a.clone(),
            changed: std::cell::Cell::new(false),
        };
        assert!(retained.same_object_as(&pins_b, id_b));
        let mut merged = pins_a;
        let skipped = merged.absorb(pins_b);
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(merged.pinned().count(), 1);
        assert!(
            merged
                .newly_rejected_keys(&PinnedObjects::empty())
                .is_empty()
        );
        assert!(merged.ambiguous_keys.is_empty());
    }

    /// Negative twin of the merge above: the same device-divergent
    /// locus, but the second observation is a different real file
    /// (different digest, different kernel file) re-filed under the
    /// first file's raw — a rebound path. The escape must refuse:
    /// the newcomer is refused as version skew, the kept object
    /// still names the first file's bytes, and nothing merges.
    #[test]
    fn device_divergent_twin_of_a_different_file_is_refused_as_skew() {
        let view_a = ProcessView::open(ProcessViewId(131), std::process::id()).unwrap();
        let view_b = ProcessView::open(ProcessViewId(132), std::process::id()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let other_path = second_owned_object(&dir);
        let module_a = test_fixture::small_owned_module(&view_a);
        let module_b = module_over_path(&view_b, &other_path);
        let mut budget = CaptureWorkBudget::default();
        let (pins_a, skipped_a) =
            pin_scanned_view_objects(&view_a, std::slice::from_ref(&module_a), &mut budget)
                .unwrap();
        let (mut pins_b, skipped_b) =
            pin_scanned_view_objects(&view_b, std::slice::from_ref(&module_b), &mut budget)
                .unwrap();
        assert!(skipped_a.is_empty(), "{skipped_a:?}");
        assert!(skipped_b.is_empty(), "{skipped_b:?}");
        let id_a = pins_a.pinned().next().unwrap().id;
        let entry_a = pins_a.by_id.get(&id_a).unwrap().clone();
        let (_raw_b, id_b) = pins_b.raw_to_id.pop_first().unwrap();
        let entry_b = pins_b.by_id.get(&id_b).unwrap();
        assert_ne!(
            entry_a.sha256, entry_b.sha256,
            "the twin needs distinct bytes"
        );
        assert!(
            !same_kernel_file(&entry_a.file, &entry_b.file),
            "the twin needs a distinct file"
        );
        pins_b.raw_to_id.insert(entry_a.raw.clone(), id_b);
        let twin = pins_b.by_id.get_mut(&id_b).unwrap();
        twin.mapping.device_minor = twin.mapping.device_minor.wrapping_add(1);
        let mut merged = pins_a;
        let skipped = merged.absorb(pins_b);
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(
            skipped[0]
                .reason
                .contains("divergent observation was not pinned"),
            "{skipped:?}"
        );
        assert_eq!(merged.pinned().count(), 1);
        assert_eq!(merged.by_id.get(&id_a).unwrap().sha256, entry_a.sha256);
        assert!(
            merged
                .newly_rejected_keys(&PinnedObjects::empty())
                .is_empty()
        );
        assert!(merged.ambiguous_keys.is_empty());
    }

    /// The kernel bridges the fstat/maps split: an fd key derived from
    /// fstat (the subvolume device) stands for the maps key (the
    /// filesystem device) exactly when the kernel renders this fd
    /// there, and the mountinfo-derived key matches directly. Live
    /// file, real probe.
    #[test]
    fn kernel_probe_bridges_fstat_key_to_maps_key() {
        use std::os::unix::fs::MetadataExt as _;
        let path = test_fixture::small_owned_object();
        let file = p11scope_manifest::identity::open_object(path).unwrap();
        let meta = file.metadata().unwrap();
        let mapping = p11scope_manifest::identity::mapping_file_key(&file).unwrap();
        let mut probe_budget = p11scope_manifest::identity::UnboundedProbeBudget;
        let maps_key = p11scope_manifest::identity::KernelSelfMappingProbe
            .kernel_maps_key(&file, &mut probe_budget)
            .expect("a mapped fixture renders a maps key");
        let mut budget = CaptureWorkBudget::default();
        assert!(opened_file_matches_maps(
            &file,
            object_key(mapping),
            maps_key,
            &mut budget,
            &KernelSelfMappingProbe,
        ));
        let fd_key = ObjectKey {
            device: Device {
                major: u64::from(libc::major(meta.dev())),
                minor: u64::from(libc::minor(meta.dev())),
            },
            inode: meta.ino(),
        };
        assert!(unresolved_fd_matches_maps(
            &file,
            fd_key,
            maps_key,
            &mut budget
        ));
        // The bridge branch, portably: the fd key names the fstat
        // domain while the maps key names the mount-table domain. On
        // btrfs they already differ; elsewhere the scripted device
        // stands in for the subvolume's anonymous device, so the
        // equal-keys fast path cannot accept first.
        let mut split_fd_key = fd_key;
        if split_fd_key == maps_key {
            split_fd_key.device.minor = split_fd_key.device.minor.wrapping_add(1);
            if split_fd_key == maps_key {
                split_fd_key.device.major = split_fd_key.device.major.wrapping_add(1);
            }
        }
        assert_ne!(split_fd_key, maps_key);
        assert!(
            unresolved_fd_matches_maps(&file, split_fd_key, maps_key, &mut budget),
            "the kernel rendering bridges the split identity"
        );
        // Negative: a foreign fd never stands for this maps key.
        let foreign_dir = tempfile::tempdir().unwrap();
        let foreign_path = second_owned_object(&foreign_dir);
        let foreign = p11scope_manifest::identity::open_object(&foreign_path).unwrap();
        assert!(
            !unresolved_fd_matches_maps(&foreign, split_fd_key, maps_key, &mut budget),
            "a foreign fd must refuse"
        );
    }

    /// Live dual-subvolume lock: one ELF on each of two btrfs
    /// subvolumes, each carrying the fstat-vs-mountinfo device split
    /// (fstat names the subvolume's anonymous device, the mount table
    /// the filesystem device), pins twice and merges per file with no
    /// ambiguity. Runs only in the privileged btrfs campaign, which
    /// stages the pair on its loop mount and exports
    /// `P11SCOPE_TEST_BTRFS_FILES=<elf>:<elf>`; unset fails closed so
    /// a wiring break never passes silently. Fail-closed: paths
    /// without the duality, or two paths on one subvolume, fail
    /// instead of passing vacuously. The mount-table-vs-MAPS pair is
    /// out of scope here (the kernel probe is only required to agree
    /// with the mount-table key).
    #[test]
    #[ignore = "privileged: btrfs two-subvolume merge lock, staged by the btrfs campaign (root, loop-mounted btrfs)"]
    fn btrfs_live_two_subvolumes_merge_per_file() {
        use std::os::unix::fs::MetadataExt as _;
        let pair = std::env::var("P11SCOPE_TEST_BTRFS_FILES")
            .expect("P11SCOPE_TEST_BTRFS_FILES is unset; the btrfs campaign stages the live pair");
        let Some((first, second)) = pair.split_once(':') else {
            panic!("P11SCOPE_TEST_BTRFS_FILES must be <elf>:<elf>, got {pair:?}");
        };
        assert!(!first.is_empty() && !second.is_empty());
        // Two subvolumes, not two files on one: the anonymous fstat
        // devices must differ.
        let first_dev = std::fs::metadata(first).unwrap().dev();
        let second_dev = std::fs::metadata(second).unwrap().dev();
        assert_ne!(
            first_dev, second_dev,
            "the live pair needs two btrfs subvolumes, got one device ({first_dev}) for {first:?} and {second:?}"
        );
        assert_two_domain_merge_for(first, ProcessViewId(301), ProcessViewId(302));
        assert_two_domain_merge_for(second, ProcessViewId(303), ProcessViewId(304));
    }

    /// Pin one ELF twice (two views) and assert the twin-domain merge.
    /// Fails unless the file exhibits btrfs device duality (fstat
    /// device distinct from the mount-table device) with the kernel
    /// rendering the mount-table key.
    fn assert_two_domain_merge_for(path: &str, first: ProcessViewId, second: ProcessViewId) {
        use std::os::unix::fs::MetadataExt as _;
        let file = p11scope_manifest::identity::open_object(Path::new(path)).unwrap();
        let meta = file.metadata().unwrap();
        let mapping = p11scope_manifest::identity::mapping_file_key(&file).unwrap();
        assert_ne!(
            (
                u64::from(libc::major(meta.dev())),
                u64::from(libc::minor(meta.dev()))
            ),
            (mapping.device_major, mapping.device_minor),
            "{path}: no btrfs device duality (fstat and mount table agree)"
        );
        let mut probe_budget = p11scope_manifest::identity::UnboundedProbeBudget;
        let maps_key = p11scope_manifest::identity::KernelSelfMappingProbe
            .kernel_maps_key(&file, &mut probe_budget)
            .expect("a mapped file renders a maps key");
        assert_eq!(maps_key, object_key(mapping), "{path}: probe disagrees");
        drop(file);
        let mut budget = CaptureWorkBudget::default();
        let mut merged = PinnedObjects::empty();
        for view_id in [first, second] {
            let view = ProcessView::open(view_id, std::process::id()).unwrap();
            let module = ScannedModule {
                table_decode_attempted: false,
                key_is_identity: false,
                module_hint: None,
                mapped_identity: None,
                double_loaded: false,
                same_file_loads: 1,
                pre_copy_up: None,
                view: view.id(),
                mount_namespace: view.mount_namespace(),
                key: maps_key,
                path: path.to_string(),
                tables_scan_finished: false,
                tables_decode_stopped: false,
                decoder_abi: None,
                exports: Vec::new(),
                tables: Vec::new(),
                interfaces: Vec::new(),
            };
            let (pins, skipped) =
                pin_scanned_view_objects(&view, std::slice::from_ref(&module), &mut budget)
                    .unwrap();
            assert!(skipped.is_empty(), "{path}: {skipped:?}");
            let skipped = merged.absorb(pins);
            assert!(skipped.is_empty(), "{path}: {skipped:?}");
        }
        assert_eq!(merged.pinned().count(), 1, "{path}");
        assert!(merged.ambiguous_keys.is_empty(), "{path}");
        assert!(
            merged
                .newly_rejected_keys(&PinnedObjects::empty())
                .is_empty(),
            "{path}"
        );
    }

    /// A second gcc-built fixture object with distinct bytes: the
    /// negative twins' different real file. Mirrors
    /// [`test_fixture::small_owned_object`] with its own marker so
    /// the digest differs; built per call into the caller's dir.
    fn second_owned_object(dir: &tempfile::TempDir) -> std::path::PathBuf {
        let source = dir.path().join("second-owned-object.c");
        let path = dir.path().join("second-owned-object.so");
        std::fs::write(
            &source,
            "const char p11scope_second_owned_marker[] = \"SECOND-OWNED-0001\";\n\
             int p11scope_second_owned_entry(void) { return 0; }\n",
        )
        .unwrap();
        assert!(
            std::process::Command::new("gcc")
                .args(["-shared", "-fPIC", "-o"])
                .arg(&path)
                .arg(&source)
                .status()
                .unwrap()
                .success(),
            "the second owned fixture must compile"
        );
        path
    }

    /// A scan module over an explicit object path: the shape
    /// [`test_fixture::small_owned_module`] builds, keyed by the
    /// path's own mount-table key so pinning it exercises the real
    /// open/identity path.
    fn module_over_path(view: &ProcessView, path: &std::path::Path) -> ScannedModule {
        let file = p11scope_manifest::identity::open_object(path).unwrap();
        let mapping = p11scope_manifest::identity::mapping_file_key(&file).unwrap();
        let key = ObjectKey {
            device: Device {
                major: mapping.device_major,
                minor: mapping.device_minor,
            },
            inode: mapping.inode,
        };
        ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: view.id(),
            mount_namespace: view.mount_namespace(),
            key,
            path: path.display().to_string(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: None,
            exports: Vec::new(),
            tables: Vec::new(),
            interfaces: Vec::new(),
        }
    }

    /// v0.8.0: a chrome-sized sparse object pins under a sufficient
    /// allowance (no per-object size gate), streaming its identity
    /// hash; a starved allowance degrades through the I/O ceiling's
    /// named gap instead of a size refusal.
    #[test]
    fn chrome_sized_object_pins_without_a_size_gate() {
        use crate::discovery::scan::ScanLimits;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("chrome-sized.so");
        std::fs::copy(test_fixture::small_owned_object(), &path).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(300 * 1024 * 1024)
            .unwrap();
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
        let file = open_object(&path).unwrap();
        let mapping = mapping_file_key(&file).unwrap();
        let key = ObjectKey {
            device: Device {
                major: mapping.device_major,
                minor: mapping.device_minor,
            },
            inode: mapping.inode,
        };
        let module = ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: view.id(),
            mount_namespace: view.mount_namespace(),
            key,
            path: path.display().to_string(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: None,
            exports: Vec::new(),
            tables: Vec::new(),
            interfaces: Vec::new(),
        };
        let mut budget = CaptureWorkBudget::new(ScanLimits {
            per_object_bytes: u64::MAX,
            total_bytes: u64::MAX,
        });
        let (pins, skipped) =
            pin_scanned_view_objects(&view, std::slice::from_ref(&module), &mut budget).unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        assert!(
            pins.id_for_scanned(&module, module.key, &module.path)
                .is_some(),
            "the large pin resolves"
        );

        let mut starved = CaptureWorkBudget::new(ScanLimits {
            per_object_bytes: 1024 * 1024,
            total_bytes: 1024 * 1024,
        });
        let (_, skipped) =
            pin_scanned_view_objects(&view, std::slice::from_ref(&module), &mut starved).unwrap();
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(
            skipped[0].reason.contains("attempted-I/O ceiling"),
            "a starved allowance keeps the named gap, got {:?}",
            skipped[0].reason
        );
        assert!(
            !skipped[0].reason.contains("too_large") && !skipped[0].reason.contains("limit is"),
            "no size wording may remain, got {:?}",
            skipped[0].reason
        );
    }

    #[test]
    fn forwarded_bootstrap_verifies_only_the_named_definition_at_its_offset() {
        let entry = ScannedEntry {
            name: "C_GetFunctionList",
            object: ObjectKey {
                device: Device { major: 8, minor: 1 },
                inode: 43,
            },
            object_path: "/opt/dep.so".into(),
            file_offset: 0xebe0,
        };
        // Exact definition: genuine interposition.
        assert!(forwarded_bootstrap_verified(
            &entry,
            &[("C_GetFunctionList".to_string(), 0xebe0)]
        ));
        // Right name, wrong offset: a stale mapping or hostile craft.
        assert!(!forwarded_bootstrap_verified(
            &entry,
            &[("C_GetFunctionList".to_string(), 0x20)]
        ));
        // Right offset, wrong name: another export sits there.
        assert!(!forwarded_bootstrap_verified(
            &entry,
            &[("C_Initialize".to_string(), 0xebe0)]
        ));
        // Non-provider target: no standard exports at all.
        assert!(!forwarded_bootstrap_verified(&entry, &[]));
        // An alias beside the definition still verifies.
        assert!(forwarded_bootstrap_verified(
            &entry,
            &[
                ("C_Initialize".to_string(), 0xebe0),
                ("C_GetFunctionList".to_string(), 0xebe0),
            ]
        ));
    }

    #[test]
    fn forwarded_bootstrap_check_never_verifies_another_name() {
        let entry = ScannedEntry {
            name: "C_Login",
            object: ObjectKey {
                device: Device { major: 8, minor: 1 },
                inode: 43,
            },
            object_path: "/opt/dep.so".into(),
            file_offset: 0x30,
        };
        assert!(!forwarded_bootstrap_verified(
            &entry,
            &[("C_Login".to_string(), 0x30)]
        ));
    }

    #[test]
    fn forwarded_interface_getter_verifies_only_the_named_definition_at_its_offset() {
        // Amendment 22:45 2026-11-11: the verified-forward check
        // generalizes past `C_GetFunctionList` to the two 3.x interface
        // getters, which interpose the same way under p11-kit-proxy.
        for name in ["C_GetInterface", "C_GetInterfaceList"] {
            let entry = ScannedEntry {
                name,
                object: ObjectKey {
                    device: Device { major: 8, minor: 1 },
                    inode: 43,
                },
                object_path: "/opt/dep.so".into(),
                file_offset: 0xebe0,
            };
            // Exact definition: genuine interposition.
            assert!(
                forwarded_bootstrap_verified(&entry, &[(name.to_string(), 0xebe0)]),
                "{name} verifies at its own definition"
            );
            // Right name, wrong offset: a stale mapping or hostile craft.
            assert!(
                !forwarded_bootstrap_verified(&entry, &[(name.to_string(), 0x20)]),
                "{name} refuses a wrong offset"
            );
            // Right offset, another getter's name: a decoy export sits there.
            let other = if name == "C_GetInterface" {
                "C_GetInterfaceList"
            } else {
                "C_GetInterface"
            };
            assert!(
                !forwarded_bootstrap_verified(&entry, &[(other.to_string(), 0xebe0)]),
                "{name} refuses another getter's definition"
            );
            // Non-provider target: no standard exports at all.
            assert!(
                !forwarded_bootstrap_verified(&entry, &[]),
                "{name} refuses an export-less target"
            );
        }
    }

    #[test]
    fn bind_verifies_cross_object_interface_getter_forwards() {
        // The REQUIRED companion: bind refuses a cross-object
        // `C_GetInterface`/`C_GetInterfaceList` forward the pinned
        // target's own `.dynsym` does not define at the forwarded
        // offset, and keeps a verified one — exactly like the
        // `C_GetFunctionList` bootstrap. Without this, the layout
        // exemption would trust decoy interface getters.
        const VERIFIED_OFFSET: u64 = 0xebe0;
        const MISDIRECTED_OFFSET: u64 = 0x20;
        let provider = overlay(220);
        let dependency = ObjectKey {
            inode: provider.inode + 1,
            ..provider
        };
        let mut scanned = module(provider);
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_GetInterface",
            object: dependency,
            object_path: PATH.into(),
            file_offset: VERIFIED_OFFSET,
        });
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_GetInterfaceList",
            object: dependency,
            object_path: PATH.into(),
            file_offset: MISDIRECTED_OFFSET,
        });
        let mut pinned = view_pin(&scanned, 1, SHA, 1, false);
        let mut dependency_module = scanned.clone();
        dependency_module.key = dependency;
        let dependency_pins = view_pin(&dependency_module, 2, SHA, 1, false);
        assert!(pinned.absorb(dependency_pins).is_empty());
        own_all_raws(&mut pinned);
        // The pinned target defines the interface getter at the
        // verified offset only; the misdirected offset is unproven.
        let target = pinned
            .id_for_scanned(&dependency_module, dependency, &dependency_module.path)
            .expect("the dependency is pinned");
        pinned.by_id.get_mut(&target).unwrap().exports =
            Arc::from(vec![("C_GetInterface".to_string(), VERIFIED_OFFSET)]);

        let (bound, skipped) = bind_scanned_modules(&[scanned], &mut pinned);

        assert_eq!(bound.len(), 1);
        let entries = &bound[0].scanned.tables[0].entries;
        assert!(
            entries.iter().any(|entry| {
                entry.name == "C_GetInterface" && entry.file_offset == VERIFIED_OFFSET
            }),
            "the verified interface forward binds: {entries:?}"
        );
        assert!(
            !entries
                .iter()
                .any(|entry| entry.name == "C_GetInterfaceList"),
            "the misdirected interface-list forward never binds: {entries:?}"
        );
        assert_eq!(skipped.len(), 1, "exactly the misdirected forward refuses");
        assert_eq!(skipped[0].subject, "C_GetInterfaceList");
        assert!(
            skipped[0].reason.contains("C_GetInterfaceList")
                && skipped[0].reason.contains("not attached"),
            "the refusal names the check and the outcome: {}",
            skipped[0].reason
        );
    }

    #[test]
    fn bind_refuses_run_learned_cross_object_entries_without_export_agreement() {
        // A run-learned table is an uncorroborated heuristic decode:
        // no live return, no manifest and no frame agreement stand
        // behind it yet. A cross-object entry it carries must prove it
        // is a function entry — export agreement or a proven function
        // start — or the bind refuses it. Without this, a provider
        // whose data mimics a table (haskoki's GHC static data) plants
        // uprobes at garbage offsets in whatever file the decode
        // resolved into (there: mid-instruction inside the python
        // executable), and the target dies executing them. The view
        // routes the lost row (the learned view names the learned
        // input; strictness comes from the caller's bool); the engine
        // test pins the wiring.
        const VERIFIED_OFFSET: u64 = 0xebe0;
        const DANGLING_OFFSET: u64 = 0x20;
        let provider = overlay(220);
        let dependency = ObjectKey {
            inode: provider.inode + 1,
            ..provider
        };
        let mut scanned = module(provider);
        scanned.view = crate::discovery::engine::Engine::RUN_LEARNED_VIEW_ID;
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_Login",
            object: dependency,
            object_path: PATH.into(),
            file_offset: VERIFIED_OFFSET,
        });
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_Sign",
            object: dependency,
            object_path: PATH.into(),
            file_offset: DANGLING_OFFSET,
        });
        let mut pinned = view_pin(&scanned, 1, SHA, 1, false);
        let mut dependency_module = scanned.clone();
        dependency_module.key = dependency;
        let dependency_pins = view_pin(&dependency_module, 2, SHA, 1, false);
        assert!(pinned.absorb(dependency_pins).is_empty());
        own_all_raws_under(
            &mut pinned,
            crate::discovery::engine::Engine::RUN_LEARNED_VIEW_ID,
        );
        // The pinned target defines the login forward at the verified
        // offset only; the sign offset is unproven.
        let target = pinned
            .id_for_scanned(&dependency_module, dependency, &dependency_module.path)
            .expect("the dependency is pinned");
        pinned.by_id.get_mut(&target).unwrap().exports =
            Arc::from(vec![("C_Login".to_string(), VERIFIED_OFFSET)]);
        // The provider proves its same-file entry as a function start,
        // so this twin stays focused on the cross-object rule.
        let provider_id = pinned
            .id_for_scanned(&scanned, provider, &scanned.path)
            .expect("the provider is pinned");
        pinned.by_id.get_mut(&provider_id).unwrap().function_starts = Arc::from(vec![0x1000]);

        let (bound, skipped) = bind_scanned_modules_strict(&[scanned], &mut pinned);

        assert_eq!(bound.len(), 1);
        let entries = &bound[0].scanned.tables[0].entries;
        assert!(
            entries.iter().any(|entry| entry.name == "C_Initialize"),
            "the proven same-file entry binds: {entries:?}"
        );
        assert!(
            entries
                .iter()
                .any(|entry| { entry.name == "C_Login" && entry.file_offset == VERIFIED_OFFSET }),
            "the export-verified run-learned forward binds: {entries:?}"
        );
        assert!(
            !entries.iter().any(|entry| entry.name == "C_Sign"),
            "the unverified run-learned forward never binds: {entries:?}"
        );
        assert_eq!(skipped.len(), 1, "exactly the unverified forward refuses");
        assert_eq!(
            skipped[0].subject,
            crate::render::LEARNED_SKIP_SUBJECT,
            "the lost stream names the learned input"
        );
        assert_eq!(
            skipped[0].reason,
            crate::render::LEARNED_TABLE_UNBOUND_REASON,
            "the lost stream names the learned outcome"
        );
        let unpinned = &bound[0].scanned.tables[0].unpinned;
        assert_eq!(unpinned.len(), 1, "the table keeps the entry detail");
        assert_eq!(unpinned[0].subject, "C_Sign");
        assert!(
            unpinned[0].reason.contains("not attached"),
            "the entry row names the outcome: {}",
            unpinned[0].reason
        );
    }

    #[test]
    fn bind_refuses_uncorroborated_cross_object_entries_in_ordinary_views() {
        // The same rule outside the run-learned fast path: a
        // transient proving scan carries the same uncorroborated
        // decode under its ordinary view, and binding it wins the
        // same fatal race whenever the candidate lands before the
        // prover exits. Corroboration, never the owning view, draws
        // the line. The view field is inert at this helper level; the
        // engine test pins the wiring.
        const VERIFIED_OFFSET: u64 = 0xebe0;
        const DANGLING_OFFSET: u64 = 0x20;
        let provider = overlay(220);
        let dependency = ObjectKey {
            inode: provider.inode + 1,
            ..provider
        };
        let mut scanned = module(provider);
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_Login",
            object: dependency,
            object_path: PATH.into(),
            file_offset: VERIFIED_OFFSET,
        });
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_Sign",
            object: dependency,
            object_path: PATH.into(),
            file_offset: DANGLING_OFFSET,
        });
        let mut pinned = view_pin(&scanned, 1, SHA, 1, false);
        let mut dependency_module = scanned.clone();
        dependency_module.key = dependency;
        let dependency_pins = view_pin(&dependency_module, 2, SHA, 1, false);
        assert!(pinned.absorb(dependency_pins).is_empty());
        own_all_raws(&mut pinned);
        let target = pinned
            .id_for_scanned(&dependency_module, dependency, &dependency_module.path)
            .expect("the dependency is pinned");
        pinned.by_id.get_mut(&target).unwrap().exports =
            Arc::from(vec![("C_Login".to_string(), VERIFIED_OFFSET)]);
        // The provider proves its same-file entry as a function start,
        // so this twin stays focused on the cross-object rule.
        let provider_id = pinned
            .id_for_scanned(&scanned, provider, &scanned.path)
            .expect("the provider is pinned");
        pinned.by_id.get_mut(&provider_id).unwrap().function_starts = Arc::from(vec![0x1000]);

        let (bound, skipped) = bind_scanned_modules_strict(&[scanned], &mut pinned);

        assert_eq!(bound.len(), 1);
        let entries = &bound[0].scanned.tables[0].entries;
        assert!(
            entries
                .iter()
                .any(|entry| { entry.name == "C_Login" && entry.file_offset == VERIFIED_OFFSET }),
            "the export-verified forward binds in an ordinary view: {entries:?}"
        );
        assert!(
            !entries.iter().any(|entry| entry.name == "C_Sign"),
            "the unverified forward never binds in an ordinary view: {entries:?}"
        );
        assert_eq!(skipped.len(), 1, "exactly the unverified forward refuses");
        assert_eq!(skipped[0].subject, "C_Sign");
        assert!(
            skipped[0].reason.contains("not attached"),
            "the refusal names the outcome: {}",
            skipped[0].reason
        );
    }

    #[test]
    fn bind_keeps_cross_object_entries_of_corroborated_tables() {
        // The twin guard: a table a live provider return produced
        // (or a manifest structurally agreed with) vouches for its
        // slots, so its cross-object entries keep the documented
        // behavior and bind without export proof — forwarding
        // providers reach their dependencies that way. Only
        // uncorroborated heuristic decodes refuse.
        const VERIFIED_OFFSET: u64 = 0xebe0;
        const DANGLING_OFFSET: u64 = 0x20;
        let provider = overlay(220);
        let dependency = ObjectKey {
            inode: provider.inode + 1,
            ..provider
        };
        let mut scanned = module(provider);
        scanned.tables[0].live_return = true;
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_Login",
            object: dependency,
            object_path: PATH.into(),
            file_offset: VERIFIED_OFFSET,
        });
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_Sign",
            object: dependency,
            object_path: PATH.into(),
            file_offset: DANGLING_OFFSET,
        });
        let mut pinned = view_pin(&scanned, 1, SHA, 1, false);
        let mut dependency_module = scanned.clone();
        dependency_module.key = dependency;
        let dependency_pins = view_pin(&dependency_module, 2, SHA, 1, false);
        assert!(pinned.absorb(dependency_pins).is_empty());
        own_all_raws(&mut pinned);
        let target = pinned
            .id_for_scanned(&dependency_module, dependency, &dependency_module.path)
            .expect("the dependency is pinned");
        pinned.by_id.get_mut(&target).unwrap().exports =
            Arc::from(vec![("C_Login".to_string(), VERIFIED_OFFSET)]);

        let (bound, skipped) = bind_scanned_modules_strict(&[scanned], &mut pinned);

        assert_eq!(bound.len(), 1);
        let entries = &bound[0].scanned.tables[0].entries;
        assert!(
            entries.iter().any(|entry| entry.name == "C_Sign"),
            "the corroborated forward binds without export proof: {entries:?}"
        );
        assert!(
            skipped.is_empty(),
            "no refusal for a corroborated table: {skipped:?}"
        );
    }

    #[test]
    fn bind_without_strict_scope_keeps_uncorroborated_cross_object_entries() {
        // The twin guard for the documented default bind helper (kept
        // for the semantics snapshot, which attaches nothing): a
        // non-getter cross-object entry binds without proof there
        // (only the bootstrap getters refuse unverified forwards).
        // Every engine candidate bind uses the strict variant above;
        // the strict rule must not leak into this default helper.
        const VERIFIED_OFFSET: u64 = 0xebe0;
        const DANGLING_OFFSET: u64 = 0x20;
        let provider = overlay(220);
        let dependency = ObjectKey {
            inode: provider.inode + 1,
            ..provider
        };
        let mut scanned = module(provider);
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_Login",
            object: dependency,
            object_path: PATH.into(),
            file_offset: VERIFIED_OFFSET,
        });
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_Sign",
            object: dependency,
            object_path: PATH.into(),
            file_offset: DANGLING_OFFSET,
        });
        let mut pinned = view_pin(&scanned, 1, SHA, 1, false);
        let mut dependency_module = scanned.clone();
        dependency_module.key = dependency;
        let dependency_pins = view_pin(&dependency_module, 2, SHA, 1, false);
        assert!(pinned.absorb(dependency_pins).is_empty());
        own_all_raws(&mut pinned);
        let target = pinned
            .id_for_scanned(&dependency_module, dependency, &dependency_module.path)
            .expect("the dependency is pinned");
        pinned.by_id.get_mut(&target).unwrap().exports =
            Arc::from(vec![("C_Login".to_string(), VERIFIED_OFFSET)]);

        let (bound, skipped) = bind_scanned_modules(&[scanned], &mut pinned);

        assert_eq!(bound.len(), 1);
        let entries = &bound[0].scanned.tables[0].entries;
        assert!(
            entries.iter().any(|entry| entry.name == "C_Sign"),
            "the unverified non-getter forward still binds by default: {entries:?}"
        );
        assert!(skipped.is_empty(), "no refusal by default: {skipped:?}");
    }

    #[test]
    fn bind_refuses_uncorroborated_same_file_entries_without_function_proof() {
        // F1: a same-file heuristic entry is as unproven as a cross-object
        // one — garbage "pointers" landing inside the provider's own file
        // still plant uprobes at unproven offsets. Strict bind must refuse
        // same-file uncorroborated entries without a function-entry proof
        // (export agreement or a proven function start), not bind them.
        const DANGLING_OFFSET: u64 = 0x20;
        let provider = overlay(220);
        let mut scanned = module(provider);
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_Sign",
            object: provider,
            object_path: PATH.into(),
            file_offset: DANGLING_OFFSET,
        });
        let mut pinned = view_pin(&scanned, 1, SHA, 1, false);
        own_all_raws(&mut pinned);

        let (bound, skipped) = bind_scanned_modules_strict(&[scanned], &mut pinned);

        assert_eq!(bound.len(), 1);
        let entries = &bound[0].scanned.tables[0].entries;
        assert!(
            entries.is_empty(),
            "unproven same-file entries never bind: {entries:?}"
        );
        assert_eq!(skipped.len(), 2, "both unproven same-file entries refuse");
        for skip in &skipped {
            assert!(
                skip.reason.contains("not attached"),
                "the refusal names the outcome: {}",
                skip.reason
            );
        }
    }

    #[test]
    fn bind_keeps_uncorroborated_same_file_entries_with_function_start_proof() {
        // The positive twin: a same-file uncorroborated entry whose
        // offset is a proven function start (an `STT_FUNC` definition
        // or `.eh_frame_hdr` FDE start — the NSS/Rust internal-slot
        // shape, where no standard-name export matches) binds. Only
        // unproven offsets refuse.
        const PROVEN_OFFSET: u64 = 0x1000;
        const DANGLING_OFFSET: u64 = 0x20;
        let provider = overlay(220);
        let mut scanned = module(provider);
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_Sign",
            object: provider,
            object_path: PATH.into(),
            file_offset: DANGLING_OFFSET,
        });
        let mut pinned = view_pin(&scanned, 1, SHA, 1, false);
        own_all_raws(&mut pinned);
        let provider_id = pinned
            .id_for_scanned(&scanned, provider, &scanned.path)
            .expect("the provider is pinned");
        pinned.by_id.get_mut(&provider_id).unwrap().function_starts =
            Arc::from(vec![PROVEN_OFFSET]);

        let (bound, skipped) = bind_scanned_modules_strict(&[scanned], &mut pinned);

        assert_eq!(bound.len(), 1);
        let entries = &bound[0].scanned.tables[0].entries;
        assert!(
            entries.iter().any(|entry| entry.name == "C_Initialize"),
            "the proven same-file entry binds: {entries:?}"
        );
        assert!(
            !entries.iter().any(|entry| entry.name == "C_Sign"),
            "the unproven same-file entry never binds: {entries:?}"
        );
        assert_eq!(skipped.len(), 1, "exactly the unproven entry refuses");
        assert_eq!(skipped[0].subject, "C_Sign");
    }

    #[test]
    fn bind_keeps_uncorroborated_cross_object_entries_with_function_start_proof() {
        // The cross-object positive twin: an uncorroborated entry whose
        // offset is a proven function start in its target — but whose
        // provisional name matches no export there (an internal-slot
        // forward) — binds. Target safety needs a proven function
        // entry, not a name match; the name stays provisional.
        const PROVEN_OFFSET: u64 = 0xebe0;
        const DANGLING_OFFSET: u64 = 0x20;
        let provider = overlay(220);
        let dependency = ObjectKey {
            inode: provider.inode + 1,
            ..provider
        };
        let mut scanned = module(provider);
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_Login",
            object: dependency,
            object_path: PATH.into(),
            file_offset: PROVEN_OFFSET,
        });
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_Sign",
            object: dependency,
            object_path: PATH.into(),
            file_offset: DANGLING_OFFSET,
        });
        let mut pinned = view_pin(&scanned, 1, SHA, 1, false);
        let mut dependency_module = scanned.clone();
        dependency_module.key = dependency;
        let dependency_pins = view_pin(&dependency_module, 2, SHA, 1, false);
        assert!(pinned.absorb(dependency_pins).is_empty());
        own_all_raws(&mut pinned);
        // No export matches either name; only the login offset is a
        // proven function start.
        let target = pinned
            .id_for_scanned(&dependency_module, dependency, &dependency_module.path)
            .expect("the dependency is pinned");
        pinned.by_id.get_mut(&target).unwrap().function_starts = Arc::from(vec![PROVEN_OFFSET]);
        let provider_id = pinned
            .id_for_scanned(&scanned, provider, &scanned.path)
            .expect("the provider is pinned");
        pinned.by_id.get_mut(&provider_id).unwrap().function_starts = Arc::from(vec![0x1000]);

        let (bound, skipped) = bind_scanned_modules_strict(&[scanned], &mut pinned);

        assert_eq!(bound.len(), 1);
        let entries = &bound[0].scanned.tables[0].entries;
        assert!(
            entries
                .iter()
                .any(|entry| { entry.name == "C_Login" && entry.file_offset == PROVEN_OFFSET }),
            "the function-proven forward binds without export agreement: {entries:?}"
        );
        assert!(
            !entries.iter().any(|entry| entry.name == "C_Sign"),
            "the unproven forward never binds: {entries:?}"
        );
        assert_eq!(skipped.len(), 1, "exactly the unproven forward refuses");
        assert_eq!(skipped[0].subject, "C_Sign");
    }

    #[test]
    fn bind_carries_proven_offsets_through_retention_and_refuses_never_proven() {
        // Retention re-binds retained modules through the strict path: an
        // offset the pin set proved when first bound carries that proof
        // without re-proof (no re-verification against possibly
        // disproved current evidence, no drop), while an offset that was
        // never proven is refused with the named counted gap and the
        // rest of the capture keeps its data (partial, never stop).
        const PROVEN_OFFSET: u64 = 0xebe0;
        const DANGLING_OFFSET: u64 = 0x20;
        let provider = overlay(220);
        let dependency = ObjectKey {
            inode: provider.inode + 1,
            ..provider
        };
        let mut scanned = module(provider);
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_Login",
            object: dependency,
            object_path: PATH.into(),
            file_offset: PROVEN_OFFSET,
        });
        let mut pinned = view_pin(&scanned, 1, SHA, 1, false);
        let mut dependency_module = scanned.clone();
        dependency_module.key = dependency;
        let dependency_pins = view_pin(&dependency_module, 2, SHA, 1, false);
        assert!(pinned.absorb(dependency_pins).is_empty());
        own_all_raws(&mut pinned);
        let target = pinned
            .id_for_scanned(&dependency_module, dependency, &dependency_module.path)
            .expect("the dependency is pinned");
        pinned.by_id.get_mut(&target).unwrap().function_starts = Arc::from(vec![PROVEN_OFFSET]);
        let provider_id = pinned
            .id_for_scanned(&scanned, provider, &scanned.path)
            .expect("the provider is pinned");
        pinned.by_id.get_mut(&provider_id).unwrap().function_starts = Arc::from(vec![0x1000]);

        // First bind proves both entries (no export matches either
        // name; the starts carry the proof).
        let (bound, skipped) = bind_scanned_modules_strict(&[scanned], &mut pinned);
        assert_eq!(bound.len(), 1);
        assert!(
            skipped.is_empty(),
            "the first bind proves every entry: {skipped:?}"
        );

        // Retention against disproved current evidence (the E07 splice
        // effect at bind level): the pins can no longer prove the
        // retained offsets, so a re-proof would refuse them. The pin
        // set travels through the retention clone first, proving the
        // carried proof moves with the pins.
        pinned.by_id.get_mut(&target).unwrap().function_starts = Arc::from(vec![]);
        pinned.by_id.get_mut(&target).unwrap().exports = Arc::from(vec![]);
        pinned.by_id.get_mut(&provider_id).unwrap().function_starts = Arc::from(vec![]);
        let mut retained = pinned.clone();
        // A fresh never-proven entry joins the retained module at the
        // retention re-bind (the merge appends a table; bind-level the
        // entry is the same input).
        let mut rebound = bound[0].scanned.clone();
        rebound.tables[0].entries.push(ScannedEntry {
            name: "C_Sign",
            object: dependency,
            object_path: PATH.into(),
            file_offset: DANGLING_OFFSET,
        });

        let (rebound, skipped) = bind_scanned_modules_strict(&[rebound], &mut retained);

        assert_eq!(
            rebound.len(),
            1,
            "the capture continues: partial, never stop"
        );
        let entries = &rebound[0].scanned.tables[0].entries;
        assert!(
            entries.iter().any(|entry| entry.name == "C_Initialize"),
            "the carried same-file entry keeps its data: {entries:?}"
        );
        assert!(
            entries
                .iter()
                .any(|entry| { entry.name == "C_Login" && entry.file_offset == PROVEN_OFFSET }),
            "the carried cross-object entry binds without re-proof: {entries:?}"
        );
        assert!(
            !entries.iter().any(|entry| entry.name == "C_Sign"),
            "the never-proven entry never binds: {entries:?}"
        );
        assert_eq!(skipped.len(), 1, "exactly the never-proven entry refuses");
        assert_eq!(skipped[0].subject, "C_Sign");
        assert!(
            skipped[0].reason.contains("not a proven function entry")
                && skipped[0].reason.contains("not attached"),
            "the refusal is the named counted gap: {}",
            skipped[0].reason
        );
    }

    #[test]
    fn bind_refuses_learned_entries_outside_executable_segments() {
        // Attach authority requires PF_X: proving a pin keeps only
        // executable offsets in its proof lists (exports and function
        // starts), so a learned entry at a data-segment offset can
        // never prove — not even when its name matches a data-segment
        // export — and the strict bind refuses it with the named gap.
        // Without this, a decode resolving into non-executable bytes
        // plants a uprobe there. The .text sibling binds in the same
        // candidate, proving the harness (not a broken pin) refuses.
        const TEXT_OFFSET: u64 = 0x1000;
        const DATA_OFFSET: u64 = 0x20;
        let provider = overlay(220);
        let scanned = module(provider);
        let dir = tempfile::tempdir().unwrap();
        let backing = dir.path().join("libdataentry.so");
        std::fs::write(&backing, "p11scope-fixture:data-entry-bytes").unwrap();
        let file = std::fs::File::open(&backing).unwrap();
        let metadata = file.metadata().unwrap();
        let inspected = InspectedObject {
            identity: ObjectIdentity {
                kind: IdentityKind::Sha256,
                value: Some("ab".repeat(32)),
                sha256: Some("ab".repeat(32)),
                reusable: true,
                note: None,
            },
            executable_ranges: vec![(0x1000, 0x2000)],
            abi: ElfAbi::Lp64,
            exports: vec![
                ("C_Initialize".to_string(), TEXT_OFFSET),
                ("C_Login".to_string(), DATA_OFFSET),
            ],
            definition_exports: vec![
                ("C_Initialize".to_string(), TEXT_OFFSET),
                ("C_Login".to_string(), DATA_OFFSET),
            ],
            getter_present: false,
            witness_fault: false,
            function_starts: vec![DATA_OFFSET, TEXT_OFFSET],
        };
        let raw = RawObjectInstance::scanned(&scanned, provider, &scanned.path).unwrap();
        let mapping = MappingFileKey {
            mount_id: 1,
            device_major: u64::from(libc::major(metadata.dev())),
            device_minor: u64::from(libc::minor(metadata.dev())),
            inode: metadata.ino(),
        };
        let pin = pin_of(&file).unwrap();
        let proved = ProvedEntry::prove(
            file,
            pin,
            scanned.path.clone(),
            &inspected,
            raw,
            mapping,
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            proved.meta.exports.as_ref(),
            &[("C_Initialize".to_string(), TEXT_OFFSET)],
            "the pin keeps only executable exports: {:?}",
            proved.meta.exports
        );
        assert_eq!(
            proved.meta.function_starts.as_ref(),
            &[TEXT_OFFSET],
            "the pin keeps only executable function starts: {:?}",
            proved.meta.function_starts
        );
        let entry = file_proved_pin(proved, &mut Filing::Untracked).unwrap();
        let mut pins = PinnedObjects::empty();
        let mut filing_skipped = Vec::new();
        let id = pins
            .insert_entry(entry, &mut filing_skipped)
            .expect("the proved entry files");
        own_all_raws(&mut pins);
        assert!(filing_skipped.is_empty(), "{filing_skipped:?}");
        assert_eq!(
            pins.id_for_scanned(&scanned, provider, &scanned.path),
            Some(id),
            "the filed pin routes the module"
        );
        let mut strict_scanned = scanned.clone();
        strict_scanned.tables[0].entries.push(ScannedEntry {
            name: "C_Login",
            object: provider,
            object_path: PATH.into(),
            file_offset: DATA_OFFSET,
        });
        let (bound, skipped) = bind_scanned_modules_strict(&[strict_scanned], &mut pins);
        assert_eq!(bound.len(), 1);
        let entries = &bound[0].scanned.tables[0].entries;
        assert!(
            entries.iter().any(|entry| entry.name == "C_Initialize"),
            "the proven .text entry binds: {entries:?}"
        );
        assert!(
            !entries.iter().any(|entry| entry.name == "C_Login"),
            "the data-offset entry never binds despite its name match: {entries:?}"
        );
        assert_eq!(skipped.len(), 1, "exactly the data-offset entry refuses");
        assert_eq!(skipped[0].subject, "C_Login");
        assert!(
            skipped[0].reason.contains("not a proven function entry")
                && skipped[0].reason.contains("not attached"),
            "the refusal is the named counted gap: {}",
            skipped[0].reason
        );
    }

    #[test]
    fn carried_proofs_follow_replace_absorb_remove() {
        // Carried proofs are keyed by capture-local ID lineage (the
        // strict bind above is their only producer): replacing a view's
        // pins scrubs the replaced IDs' pairs (the rescan may name
        // different files — fail closed, re-prove), absorbed incoming
        // proofs never transfer (the overlay heuristic can join
        // different files under one ID), and retiring a view scrubs
        // its unowned IDs' pairs. Survivors keep theirs throughout.
        let k1 = overlay(1);
        let k2 = overlay(2);
        let m1 = module(k1);
        let m2 = module(k2);
        let mut pins = image_pins(&[(k1, "aa", 1)]);
        own_all_raws(&mut pins);
        reconcile_scanned_modules(std::slice::from_ref(&m1), &mut pins);
        let mut second = image_pins(&[(k2, "bb", 2)]);
        own_all_raws(&mut second);
        reconcile_scanned_modules(std::slice::from_ref(&m2), &mut second);
        assert!(pins.absorb(second).is_empty());
        let id1 = pins
            .id_for_scanned(&m1, k1, &m1.path)
            .expect("view 1 resolves");
        let id2 = pins
            .id_for_scanned(&m2, k2, &m2.path)
            .expect("view 2 resolves");
        pins.proven_targets.insert((id1, 0x100));
        pins.proven_targets.insert((id2, 0x200));

        pins.replace_view_pins_proven(
            m1.view,
            PinnedObjects::empty(),
            &[],
            RetirementProof::IdentityChanged,
        );
        assert!(
            !pins.by_id.contains_key(&id1),
            "the replaced view loses its pin"
        );
        assert!(
            pins.proven_targets.iter().all(|(id, _)| *id != id1),
            "the replaced ID's proof scrubs with it: {:?}",
            pins.proven_targets
        );
        assert!(
            pins.proven_targets.contains(&(id2, 0x200)),
            "the survivor keeps its proof: {:?}",
            pins.proven_targets
        );

        let k3 = overlay(3);
        let mut incoming = image_pins(&[(k3, "cc", 3)]);
        own_all_raws(&mut incoming);
        let incoming_id = incoming
            .id_for_scanned(&module(k3), k3, PATH)
            .expect("the incoming pin resolves");
        incoming.proven_targets.insert((incoming_id, 0x300));
        assert!(pins.absorb(incoming).is_empty());
        assert!(
            pins.proven_targets.iter().all(|(_, off)| *off != 0x300),
            "an absorbed incoming proof never transfers: {:?}",
            pins.proven_targets
        );
        assert!(
            pins.proven_targets.contains(&(id2, 0x200)),
            "the absorb keeps this set's own proofs: {:?}",
            pins.proven_targets
        );

        pins.retire_view_only_if_proven_gone(m2.view, RetirementProof::Exited);
        assert!(
            !pins.by_id.contains_key(&id2),
            "the retired view loses its pin"
        );
        assert!(
            pins.proven_targets.is_empty(),
            "the retired ID's proof scrubs with it: {:?}",
            pins.proven_targets
        );
    }

    #[test]
    fn carried_proofs_survive_an_excepted_keep() {
        // The except path scrubs only its dropped set: a kept id's pin
        // stays resolvable and its proof survives the call, while the
        // view's own claims still drop. (Over-scrubbing the keep would
        // only force fail-closed re-proof, but the scrub set must stay
        // exactly the removed set.)
        let k1 = overlay(1);
        let k2 = overlay(2);
        let m1 = module(k1);
        let m2 = module(k2);
        let mut pins = image_pins(&[(k1, "aa", 1)]);
        reconcile_scanned_modules(std::slice::from_ref(&m1), &mut pins);
        let mut second = image_pins(&[(k2, "bb", 2)]);
        reconcile_scanned_modules(std::slice::from_ref(&m2), &mut second);
        assert!(pins.absorb(second).is_empty());
        own_all_raws(&mut pins);
        let id1 = pins
            .id_for_scanned(&m1, k1, &m1.path)
            .expect("view 1 resolves");
        let id2 = pins
            .id_for_scanned(&m2, k2, &m2.path)
            .expect("view 2 resolves");
        pins.proven_targets.insert((id1, 0x100));
        pins.proven_targets.insert((id2, 0x200));
        assert!(
            pins.view_claims(m1.view).is_some(),
            "the fixture files claims under view 1"
        );

        let removed = pins.retire_view_except_proven(
            m1.view,
            RetirementProof::Exited,
            &BTreeSet::from([id1]),
        );
        assert!(
            removed.is_some(),
            "the except call retires view 1 (not the empty early return)"
        );
        assert!(
            pins.view_claims(m1.view).is_none(),
            "the retired view files no claims"
        );
        assert!(
            pins.by_id.contains_key(&id1),
            "the kept pin stays resolvable"
        );
        assert!(
            pins.proven_targets.contains(&(id1, 0x100)),
            "the kept ID's proof survives the except call: {:?}",
            pins.proven_targets
        );
        assert!(
            pins.proven_targets.contains(&(id2, 0x200)),
            "the untouched pin's proof survives: {:?}",
            pins.proven_targets
        );
    }

    #[test]
    fn carried_proofs_scrub_on_overlay_canonicalization() {
        // The folded-away overlay twin merges by identical bytes, so its
        // entries re-prove against the kept entry; its carried pairs
        // scrub rather than remap (fail-closed). The kept twin's pairs
        // stay valid (its file is unchanged).
        let mut pins = pins(&[
            (overlay(1), SHA, 1),
            (overlay(2), SHA, 1),
            (overlay(3), "cc", 9),
        ]);
        let id_of = |pins: &PinnedObjects, key: ObjectKey| {
            pins.raw_to_id
                .iter()
                .find_map(|(raw, id)| (raw.key == key).then_some(*id))
                .expect("the raw resolves")
        };
        let kept = id_of(&pins, overlay(1));
        let folded = id_of(&pins, overlay(2));
        let third = id_of(&pins, overlay(3));
        pins.proven_targets.insert((kept, 0x100));
        pins.proven_targets.insert((folded, 0x200));
        pins.proven_targets.insert((third, 0x300));

        let (count, _) = canonicalize_scanned_overlays(&mut pins);

        assert_eq!(count, 1, "the identical-bytes twin folds");
        assert!(
            pins.proven_targets.iter().all(|(id, _)| *id != folded),
            "the folded ID's proof scrubs: {:?}",
            pins.proven_targets
        );
        assert!(
            pins.proven_targets.contains(&(kept, 0x100)),
            "the kept twin's proof survives: {:?}",
            pins.proven_targets
        );
        assert!(
            pins.proven_targets.contains(&(third, 0x300)),
            "the untouched pin's proof survives: {:?}",
            pins.proven_targets
        );
    }

    #[test]
    fn carried_proofs_scrub_on_key_rejection() {
        // A rejected key refutes its entries' identities, so their
        // carried proofs scrub with them. The surviving key's proofs stay.
        let k1 = overlay(1);
        let k2 = overlay(2);
        let mut pins = image_pins(&[(k1, SHA, 1), (k2, SHA, 2)]);
        own_all_raws(&mut pins);
        let id1 = pins
            .id_for_scanned(&module(k1), k1, PATH)
            .expect("key 1 resolves");
        let id2 = pins
            .id_for_scanned(&module(k2), k2, PATH)
            .expect("key 2 resolves");
        pins.proven_targets.insert((id1, 0x100));
        pins.proven_targets.insert((id2, 0x200));

        pins.reject_key(k1);

        assert!(
            !pins.by_id.contains_key(&id1),
            "the rejected key loses its pin"
        );
        assert!(
            pins.proven_targets.iter().all(|(id, _)| *id != id1),
            "the rejected ID's proof scrubs: {:?}",
            pins.proven_targets
        );
        assert!(
            pins.proven_targets.contains(&(id2, 0x200)),
            "the surviving key's proof stays: {:?}",
            pins.proven_targets
        );
    }

    /// An overlay copy-up key the capture rejected, with the
    /// witness-proven lower file kept: the pre pins first under the
    /// lower path, an identical plain observation merges its raw
    /// onto the pre's id, and a divergent same-key observation under
    /// another path fails the key closed. The merged plain raw stays
    /// routable to the kept lower file. Returns the pins, the
    /// rejected key, the lower path and the lower digest.
    fn rejected_copyup_pins() -> (PinnedObjects, ObjectKey, &'static str, &'static str) {
        const LOWER_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const OTHER_SHA: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        const LOWER_PATH: &str = "/usr/lib/softhsm/lower/libsofthsm2.so";
        let key = overlay(81);
        let mut pins = image_pins(&[(key, LOWER_SHA, 1)]);
        repath_single_pin(&mut pins, LOWER_PATH);
        mark_pre_copy_up(&mut pins);
        let mut plain = image_pins(&[(key, LOWER_SHA, 1)]);
        repath_single_pin(&mut plain, LOWER_PATH);
        let skipped = pins.absorb(plain);
        assert!(
            skipped.is_empty(),
            "the identical plain merges onto the kept pre: {skipped:?}"
        );
        assert_eq!(pins.pinned().count(), 1, "the merge mints no second object");
        let divergent = image_pins(&[(key, OTHER_SHA, 1)]);
        let skipped = pins.absorb(divergent);
        assert!(
            skipped.is_empty(),
            "the divergent locus fails the key silently: {skipped:?}"
        );
        assert!(
            pins.rejects(key),
            "the divergent locus fails the key closed"
        );
        assert_eq!(
            pins.raw_to_id.len(),
            2,
            "the pre raw and the merged plain raw stay routable"
        );
        (pins, key, LOWER_PATH, LOWER_SHA)
    }

    #[test]
    fn rejected_dependency_key_refuses_its_entries_but_keeps_valid_ones() {
        // Overlay copy-up with a witness-kept lower file: the
        // dependency key is rejected, yet its merged plain raw still
        // resolves to the kept lower pin. A wrapper module's entry
        // into that key must refuse with the reconciled row — binding
        // it would credit calls at the upper file's offsets under the
        // lower file's name — while the wrapper's valid entry binds
        // and owns the only claim. Both the default and the strict
        // bind refuse: the check lives in the shared inner binder.
        let (mut pins, dependency, lower_path, lower_sha) = rejected_copyup_pins();
        let provider = overlay(80);
        let mut wrapper = module(provider);
        wrapper.mount_namespace = module(dependency).mount_namespace;
        wrapper.tables[0].live_return = true;
        wrapper.tables[0].entries.push(ScannedEntry {
            name: "C_Login",
            object: dependency,
            object_path: lower_path.into(),
            file_offset: 0x2000,
        });
        let probe = pins
            .id_for_scanned(&wrapper, dependency, lower_path)
            .expect("the rejected key still resolves (the bug shape)");
        assert_eq!(
            pins.summary(probe).map(|pin| pin.sha256),
            Some(lower_sha),
            "the rejected key resolves to the witness-kept lower file"
        );
        let skipped = pins.absorb(view_pin(&wrapper, 3, SHA, 9, false));
        assert!(skipped.is_empty(), "the wrapper pins cleanly: {skipped:?}");
        for (name, (bound, skipped)) in [
            (
                "default",
                bind_scanned_modules(&[wrapper.clone()], &mut pins.clone()),
            ),
            (
                "strict",
                bind_scanned_modules_strict(&[wrapper.clone()], &mut pins.clone()),
            ),
        ] {
            assert_eq!(bound.len(), 1, "{name}: the wrapper module binds");
            let entries = &bound[0].scanned.tables[0].entries;
            assert_eq!(
                entries.len(),
                1,
                "{name}: only the valid entry binds: {entries:?}"
            );
            assert_eq!(entries[0].name, "C_Initialize");
            assert_eq!(
                bound[0].entry_objects[0].len(),
                1,
                "{name}: only the valid entry owns a target"
            );
            assert_eq!(skipped.len(), 1, "{name}: one entry refuses: {skipped:?}");
            assert_eq!(skipped[0].subject, "C_Login");
            assert!(
                skipped[0]
                    .reason
                    .contains("could not be reconciled to a comparable pinned object"),
                "{name}: the rejected dependency keeps the reconciled row: {}",
                skipped[0].reason
            );
        }
    }

    #[test]
    fn rejected_module_key_refuses_the_module_at_the_bind_choke() {
        // The bind choke refuses a rejected module key itself, not
        // just its entries: rebuild and snapshot binds carry no
        // engine pre-filter, so a module whose own key failed closed
        // must drop here with the identity row even though its plain
        // raw still resolves to the witness-kept lower file.
        let (mut pins, dependency, lower_path, _) = rejected_copyup_pins();
        let mut module = module(dependency);
        module.path = lower_path.into();
        assert!(
            pins.id_for_scanned(&module, dependency, lower_path)
                .is_some(),
            "the rejected module key still resolves (the bug shape)"
        );
        let (bound, skipped) = bind_scanned_modules(&[module], &mut pins);
        assert!(bound.is_empty(), "the rejected module never binds");
        assert_eq!(skipped.len(), 1, "one module refuses: {skipped:?}");
        assert!(
            skipped[0]
                .reason
                .contains("module has no comparable pinned identity"),
            "the rejected module keeps the identity row: {}",
            skipped[0].reason
        );
    }

    #[test]
    fn scanned_rebind_cursor_refuses_rejected_dependency_entries() {
        // The collected-graph rebind cursor is a second
        // attach-granting binder: it resolves modules and entries by
        // direct `raw_to_id` lookup. A rejected dependency key's
        // merged plain raw still resolves to the witness-kept lower
        // file, so the cursor must refuse those entries with the
        // reconciled row — binding them would credit calls at the
        // upper file's offsets under the lower file's name — while
        // the wrapper's valid entry binds and owns the only claim.
        // Same bug shape as the `bind_scanned_modules` choke,
        // through `poll_scanned_rebind` to Ready.
        use crate::semantics_edge::resources::SemanticResourcePool;
        let (mut pins, dependency, lower_path, _) = rejected_copyup_pins();
        let provider = overlay(80);
        let mut wrapper = module(provider);
        wrapper.mount_namespace = module(dependency).mount_namespace;
        wrapper.tables[0].live_return = true;
        wrapper.tables[0].entries.push(ScannedEntry {
            name: "C_Login",
            object: dependency,
            object_path: lower_path.into(),
            file_offset: 0x2000,
        });
        let skipped = pins.absorb(view_pin(&wrapper, 3, SHA, 9, false));
        assert!(skipped.is_empty(), "the wrapper pins cleanly: {skipped:?}");
        assert!(
            pins.rejects(dependency),
            "the fixture still fails the dependency closed"
        );
        let pool = SemanticResourcePool::default();
        let reserve = pool.reserver();
        let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
        let mut cursor = PinnedConservativeCursor::new();
        finish_conservative_copy(&pins, &mut cursor, &selection, &reserve);
        assert!(
            cursor
                .pinned()
                .expect("the pins copy is ready")
                .rejects(dependency),
            "the pins copy carries the rejection"
        );
        let raw = vec![wrapper.clone()];
        let (mut input, _) = retained_rebind_inputs(&pool, &raw, false);
        let mut rebind = ScannedRebindCursor::new();
        finish_scanned_rebind(&mut cursor, &mut input, &mut rebind, &reserve);
        let modules = rebind.modules().expect("the rebind is ready");
        assert_eq!(modules.len(), 1, "the wrapper module binds");
        let entries = &modules[0].scanned.tables[0].entries;
        assert_eq!(entries.len(), 1, "only the valid entry binds: {entries:?}");
        assert_eq!(entries[0].name, "C_Initialize");
        assert_eq!(
            modules[0].entry_objects[0].len(),
            1,
            "only the valid entry owns a target"
        );
        let skips = rebind.skipped().expect("skips ride with the rebind");
        assert_eq!(skips.len(), 1, "one entry refuses: {skips:?}");
        assert_eq!(skips[0].subject, "C_Login");
        assert!(
            skips[0]
                .reason
                .contains("could not be reconciled to a comparable pinned object"),
            "the rejected dependency keeps the reconciled row: {}",
            skips[0].reason
        );
        let claims = cursor
            .reference_rebind_claims_for_test(wrapper.view)
            .expect("the wrapper view files claims");
        assert_eq!(
            claims.targets.len(),
            1,
            "only the valid entry owns a claim: {:?}",
            claims.targets
        );
        assert_eq!(claims.targets[0].1, 0x1000);
    }

    #[test]
    fn scanned_rebind_cursor_refuses_rejected_module_keys() {
        // The cursor's provider arm refuses a rejected module key
        // itself, not just its entries: the collected-graph seal
        // carries no engine pre-filter, so a module whose own key
        // failed closed must drop here with the identity row even
        // though its plain raw still resolves to the witness-kept
        // lower file.
        use crate::semantics_edge::resources::SemanticResourcePool;
        let (pins, dependency, lower_path, _) = rejected_copyup_pins();
        let mut module = module(dependency);
        module.path = lower_path.into();
        assert!(
            pins.id_for_scanned(&module, dependency, lower_path)
                .is_some(),
            "the rejected module key still resolves (the bug shape)"
        );
        let pool = SemanticResourcePool::default();
        let reserve = pool.reserver();
        let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
        let mut cursor = PinnedConservativeCursor::new();
        finish_conservative_copy(&pins, &mut cursor, &selection, &reserve);
        let raw = vec![module];
        let (mut input, _) = retained_rebind_inputs(&pool, &raw, false);
        let mut rebind = ScannedRebindCursor::new();
        finish_scanned_rebind(&mut cursor, &mut input, &mut rebind, &reserve);
        let modules = rebind.modules().expect("the rebind is ready");
        assert!(
            modules.is_empty(),
            "the rejected module never binds: {modules:?}"
        );
        let skips = rebind.skipped().expect("skips ride with the rebind");
        assert_eq!(skips.len(), 1, "one module refuses: {skips:?}");
        assert_eq!(skips[0].subject, lower_path);
        assert!(
            skips[0]
                .reason
                .contains("module has no comparable pinned identity"),
            "the rejected module keeps the identity row: {}",
            skips[0].reason
        );
    }

    #[test]
    fn scanned_rebind_cursor_routes_learned_refusals_to_the_learned_row() {
        // The cursor funnels every skip for a run-persistent learned
        // module to the finite learned-tables row: a path-carrying
        // row would collapse to the generic discovery row and hide
        // which capture input lost its tables. The table keeps the
        // per-entry detail for its local consumers, exactly like
        // `bind_scanned_modules`.
        use crate::discovery::engine::Engine;
        use crate::semantics_edge::resources::SemanticResourcePool;
        let (mut pins, dependency, lower_path, _) = rejected_copyup_pins();
        let provider = overlay(70);
        let mut scanned = module(provider);
        scanned.view = Engine::RUN_LEARNED_VIEW_ID;
        scanned.mount_namespace = module(dependency).mount_namespace;
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_Login",
            object: dependency,
            object_path: lower_path.into(),
            file_offset: 0x2000,
        });
        let skipped = pins.absorb(view_pin(&scanned, 1, SHA, 1, false));
        assert!(
            skipped.is_empty(),
            "the learned module pins cleanly: {skipped:?}"
        );
        let mut rejected_module = module(dependency);
        rejected_module.view = Engine::RUN_LEARNED_VIEW_ID;
        rejected_module.path = lower_path.into();
        let pool = SemanticResourcePool::default();
        let reserve = pool.reserver();
        let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
        let mut cursor = PinnedConservativeCursor::new();
        finish_conservative_copy(&pins, &mut cursor, &selection, &reserve);
        let raw = vec![scanned, rejected_module];
        let (mut input, _) = retained_rebind_inputs(&pool, &raw, false);
        let mut rebind = ScannedRebindCursor::new();
        finish_scanned_rebind(&mut cursor, &mut input, &mut rebind, &reserve);
        let modules = rebind.modules().expect("the rebind is ready");
        assert_eq!(modules.len(), 1, "the learned module binds");
        let entries = &modules[0].scanned.tables[0].entries;
        assert_eq!(entries.len(), 1, "only the valid entry binds: {entries:?}");
        assert_eq!(entries[0].name, "C_Initialize");
        let unpinned = &modules[0].scanned.tables[0].unpinned;
        assert_eq!(
            unpinned.len(),
            1,
            "the table keeps the per-entry detail: {unpinned:?}"
        );
        assert_eq!(unpinned[0].subject, "C_Login");
        assert!(
            unpinned[0]
                .reason
                .contains("could not be reconciled to a comparable pinned object"),
            "the table row keeps its detail: {}",
            unpinned[0].reason
        );
        let skips = rebind.skipped().expect("skips ride with the rebind");
        assert_eq!(
            skips.len(),
            2,
            "the refused entry and module each file one row: {skips:?}"
        );
        for skip in skips {
            assert_eq!(skip.subject, crate::render::LEARNED_SKIP_SUBJECT);
            assert_eq!(
                skip.reason,
                crate::render::LEARNED_TABLE_UNBOUND_REASON,
                "every learned refusal names the learned input: {skips:?}"
            );
        }
    }

    #[test]
    fn learned_view_entry_refusals_file_the_learned_row() {
        // Every per-entry refusal arm names the finite learned-tables
        // row for a run-persistent learned module: a path-carrying
        // row would collapse to the generic discovery row and hide
        // which capture input lost its tables (the module-level arms
        // already do this). The table keeps the per-entry detail for
        // its local consumers; the lost stream names the learned
        // input once per refused entry. One entry per arm refuses
        // while the proven same-file entry binds.
        const VERIFIED_OFFSET: u64 = 0xebe0;
        const MISDIRECTED_OFFSET: u64 = 0x20;
        const DANGLING_OFFSET: u64 = 0x30;
        let provider = overlay(70);
        let dependency = ObjectKey {
            inode: provider.inode + 1,
            ..provider
        };
        let unpinned = overlay(71);
        let mut scanned = module(provider);
        scanned.view = crate::discovery::engine::Engine::RUN_LEARNED_VIEW_ID;
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_GetInterfaceList",
            object: dependency,
            object_path: PATH.into(),
            file_offset: MISDIRECTED_OFFSET,
        });
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_Sign",
            object: dependency,
            object_path: PATH.into(),
            file_offset: DANGLING_OFFSET,
        });
        scanned.tables[0].entries.push(ScannedEntry {
            name: "C_Verify",
            object: unpinned,
            object_path: PATH.into(),
            file_offset: 0x3000,
        });
        let mut pinned = view_pin(&scanned, 1, SHA, 1, false);
        let mut dependency_module = scanned.clone();
        dependency_module.key = dependency;
        let dependency_pins = view_pin(&dependency_module, 2, SHA, 1, false);
        assert!(pinned.absorb(dependency_pins).is_empty());
        let provider_id = pinned
            .id_for_scanned(&scanned, provider, &scanned.path)
            .expect("the provider is pinned");
        pinned.by_id.get_mut(&provider_id).unwrap().exports =
            Arc::from(vec![("C_Initialize".to_string(), 0x1000)]);
        let target = pinned
            .id_for_scanned(&dependency_module, dependency, &dependency_module.path)
            .expect("the dependency is pinned");
        pinned.by_id.get_mut(&target).unwrap().exports =
            Arc::from(vec![("C_GetInterface".to_string(), VERIFIED_OFFSET)]);
        let (bound, skipped) = bind_scanned_modules_strict(&[scanned], &mut pinned);
        assert_eq!(bound.len(), 1, "the learned module binds");
        let entries = &bound[0].scanned.tables[0].entries;
        assert_eq!(
            entries.len(),
            1,
            "only the proven same-file entry binds: {entries:?}"
        );
        assert_eq!(entries[0].name, "C_Initialize");
        let unpinned_rows = &bound[0].scanned.tables[0].unpinned;
        assert_eq!(
            unpinned_rows.len(),
            3,
            "the table keeps one row per refused entry: {unpinned_rows:?}"
        );
        assert_eq!(unpinned_rows[0].subject, "C_GetInterfaceList");
        assert!(
            unpinned_rows[0].reason.contains("forwarded offset"),
            "the forward arm keeps its detail: {}",
            unpinned_rows[0].reason
        );
        assert_eq!(unpinned_rows[1].subject, "C_Sign");
        assert!(
            unpinned_rows[1]
                .reason
                .contains("not a proven function entry"),
            "the strict arm keeps its detail: {}",
            unpinned_rows[1].reason
        );
        assert_eq!(unpinned_rows[2].subject, "C_Verify");
        assert!(
            unpinned_rows[2]
                .reason
                .contains("could not be reconciled to a comparable pinned object"),
            "the unreconciled arm keeps its detail: {}",
            unpinned_rows[2].reason
        );
        assert_eq!(
            skipped.len(),
            3,
            "one lost row per refused entry: {skipped:?}"
        );
        for skip in &skipped {
            assert_eq!(skip.subject, crate::render::LEARNED_SKIP_SUBJECT);
            assert_eq!(
                skip.reason,
                crate::render::LEARNED_TABLE_UNBOUND_REASON,
                "every arm names the learned input: {skipped:?}"
            );
        }
    }

    #[test]
    fn carried_proofs_scrub_on_prune_view_pins() {
        // Pruning a view to its surviving modules reclaims the retired
        // module's pin; its carried proof scrubs with it while the
        // survivor's proof stays.
        let ka = ObjectKey {
            device: Device { major: 0, minor: 1 },
            inode: 101,
        };
        let kb = ObjectKey {
            device: Device { major: 0, minor: 1 },
            inode: 102,
        };
        let ma = module(ka);
        let mb = module(kb);
        assert_eq!(ma.view, mb.view, "both modules share the pruned view");
        let mut pins = image_pins(&[(ka, "aa", 1), (kb, "bb", 2)]);
        reconcile_scanned_modules(&[ma.clone(), mb.clone()], &mut pins);
        own_all_raws(&mut pins);
        let ida = pins
            .id_for_scanned(&ma, ka, &ma.path)
            .expect("module a resolves");
        let idb = pins
            .id_for_scanned(&mb, kb, &mb.path)
            .expect("module b resolves");
        pins.proven_targets.insert((ida, 0x100));
        pins.proven_targets.insert((idb, 0x200));

        pins.prune_view_pins_to_modules_proven(
            ma.view,
            &[ma],
            &[],
            RetirementProof::IdentityChanged,
        );

        assert!(
            !pins.by_id.contains_key(&idb),
            "the retired module loses its pin"
        );
        assert!(
            pins.proven_targets.iter().all(|(id, _)| *id != idb),
            "the retired ID's proof scrubs: {:?}",
            pins.proven_targets
        );
        assert!(
            pins.proven_targets.contains(&(ida, 0x100)),
            "the surviving module's proof stays: {:?}",
            pins.proven_targets
        );
    }

    #[test]
    fn carried_proofs_retire_with_unreferenced_alias() {
        // Both split refiles retire their unlinked alias through this
        // step: an entry no raw and no claim references anymore takes
        // its carried proofs with it, while a still-referenced entry
        // stays untouched with its proofs.
        let k1 = overlay(1);
        let k2 = overlay(2);
        let mut pins = image_pins(&[(k1, SHA, 1), (k2, SHA, 2)]);
        own_all_raws(&mut pins);
        let id1 = pins
            .id_for_scanned(&module(k1), k1, PATH)
            .expect("id 1 resolves");
        let id2 = pins
            .id_for_scanned(&module(k2), k2, PATH)
            .expect("id 2 resolves");
        pins.proven_targets.insert((id1, 0x100));
        pins.proven_targets.insert((id2, 0x200));
        // The refile already moved id 1's alias away: unlink its raw.
        let raw1 = pins
            .raw_to_id
            .iter()
            .find_map(|(raw, id)| (*id == id1).then(|| raw.clone()))
            .expect("id 1 files a raw");
        pins.raw_to_id.remove(&raw1);

        pins.retire_unreferenced_alias(id1);
        assert!(
            !pins.by_id.contains_key(&id1),
            "the unreferenced alias retires"
        );
        assert!(
            pins.proven_targets.iter().all(|(id, _)| *id != id1),
            "the retired alias's proof scrubs: {:?}",
            pins.proven_targets
        );

        pins.retire_unreferenced_alias(id2);
        assert!(pins.by_id.contains_key(&id2), "the referenced entry stays");
        assert!(
            pins.proven_targets.contains(&(id2, 0x200)),
            "the referenced entry keeps its proof: {:?}",
            pins.proven_targets
        );
    }

    /// `retain_only` reaches the same end state as one
    /// `remove_unowned_object` per dropped id, across every layer
    /// (entries, raw map, raw custody, proofs, claims), and hands the
    /// dropped entries back instead of dropping them: their files
    /// close wherever the caller sends them, never inside the split.
    #[test]
    fn retain_only_matches_per_id_removal_and_hands_back_the_dropped_entries() {
        let mut base = pin_set(
            &[
                (overlay(102), SHA, 7),
                (overlay(104), SHA, 9),
                (overlay(106), SHA, 11),
                (overlay(108), SHA, 13),
            ],
            false,
        );
        let ids: Vec<PinnedObjectId> = base.by_id.keys().copied().collect();
        assert_eq!(ids.len(), 4);
        for (view, id) in [(1u32, ids[0]), (1, ids[1]), (2, ids[2]), (2, ids[3])] {
            let claims = base.ownership.entry(ProcessViewId(view)).or_default();
            claims.tables.push(id);
            claims.targets.push((id, 0x40));
            claims.pins.push(id);
            base.proven_targets.insert((id, 0x40));
        }
        let raws: Vec<RawObjectInstance> = base.raw_to_id.keys().cloned().collect();
        for (n, raw) in raws.into_iter().enumerate() {
            base.raw_ownership
                .entry(ProcessViewId(1 + (n as u32 % 2)))
                .or_default()
                .file_fresh(raw);
        }
        let keep: BTreeSet<PinnedObjectId> = [ids[1], ids[3]].into_iter().collect();
        let dropped_paths: Vec<String> = {
            let mut paths: Vec<String> = [ids[0], ids[2]]
                .iter()
                .map(|id| base.by_id[id].path.clone())
                .collect();
            paths.sort();
            paths
        };

        let mut reference = base.clone();
        for id in [ids[0], ids[2]] {
            assert!(reference.remove_unowned_object(id));
        }
        let mut split = base.clone();
        let before = split.revision;
        let displaced = split.retain_only(&keep);

        assert_eq!(displaced.len(), 2);
        assert_eq!(displaced.paths_for_test(), dropped_paths);
        assert!(
            split.revision > before,
            "a membership change bumps the revision"
        );
        assert!(split.same_pin_content(&reference));
        assert_eq!(
            split.by_id.keys().collect::<Vec<_>>(),
            reference.by_id.keys().collect::<Vec<_>>()
        );
        assert_eq!(split.raw_to_id.map, reference.raw_to_id.map);
        assert_eq!(split.raw_ownership, reference.raw_ownership);
        assert_eq!(split.proven_targets, reference.proven_targets);
        assert_eq!(split.ownership, reference.ownership);
        assert_eq!(split.raw_to_id.len(), 2, "only the kept objects' raws stay");

        let mut whole = base.clone();
        let revision = whole.revision;
        let all: BTreeSet<PinnedObjectId> = ids.iter().copied().collect();
        assert!(whole.retain_only(&all).is_empty());
        assert_eq!(
            whole.revision, revision,
            "keeping everything changes nothing"
        );
        assert!(whole.same_pin_content(&base));
    }

    /// The Final candidate may reuse the First build only when the rescan
    /// produced pin content identical to the first scan's, so the content
    /// comparison must see through scan-local id assignment (insertion
    /// order) while catching every identity-relevant difference.
    #[test]
    fn same_pin_content_sees_through_id_order_and_catches_each_mutation() {
        let one = pin_set(&[(overlay(102), SHA, 7), (overlay(104), SHA, 9)], false);
        let reordered = pin_set(&[(overlay(104), SHA, 9), (overlay(102), SHA, 7)], false);
        assert!(
            one.same_pin_content(&one),
            "a pin set matches its own content"
        );
        assert!(
            one.same_pin_content(&reordered),
            "scan-local id assignment order is not content"
        );

        let digest = pin_set(
            &[(overlay(102), "beefcafe", 7), (overlay(104), SHA, 9)],
            false,
        );
        assert!(!one.same_pin_content(&digest), "a digest change is content");
        let ctime = pin_set(&[(overlay(102), SHA, 8), (overlay(104), SHA, 9)], false);
        assert!(
            !one.same_pin_content(&ctime),
            "a pin ctime change is content"
        );
        let fewer = pin_set(&[(overlay(102), SHA, 7)], false);
        assert!(!one.same_pin_content(&fewer), "a missing pin is content");

        let mut rejected = pin_set(&[(overlay(102), SHA, 7), (overlay(104), SHA, 9)], false);
        rejected.reject_key(overlay(102));
        assert!(
            !one.same_pin_content(&rejected),
            "a rejected key is content"
        );

        let mut refused = pin_set(&[(overlay(102), SHA, 7), (overlay(104), SHA, 9)], false);
        refused
            .refused_keys
            .insert((ProcessViewId(77), overlay(102)));
        assert!(
            !one.same_pin_content(&refused),
            "a refused view/key pair is content"
        );

        let mut flagged = pin_set(&[(overlay(102), SHA, 7), (overlay(104), SHA, 9)], false);
        {
            let entry = flagged.by_id.values_mut().next().unwrap();
            entry.witness_fault = true;
        }
        assert!(
            !one.same_pin_content(&flagged),
            "a witness-flag change is content"
        );

        let mut exported = pin_set(&[(overlay(102), SHA, 7), (overlay(104), SHA, 9)], false);
        {
            let entry = exported.by_id.values_mut().next().unwrap();
            entry.exports = Arc::from(vec![("C_Initialize".to_string(), 0x1000)]);
        }
        assert!(
            !one.same_pin_content(&exported),
            "an exports change is content"
        );

        let mut raw_owned = pin_set(&[(overlay(102), SHA, 7), (overlay(104), SHA, 9)], false);
        {
            let raw = raw_owned.raw_to_id.keys().next().unwrap().clone();
            raw_owned
                .raw_ownership
                .entry(ProcessViewId(77))
                .or_default()
                .file_fresh(raw);
        }
        assert!(
            !one.same_pin_content(&raw_owned),
            "a raw-ownership change is content"
        );

        let changed = pin_set(&[(overlay(102), SHA, 7), (overlay(104), SHA, 9)], false);
        changed.changed.set(true);
        assert!(
            !one.same_pin_content(&changed),
            "a changed-byte latch is content"
        );

        let mut proven = pin_set(&[(overlay(102), SHA, 7), (overlay(104), SHA, 9)], false);
        {
            let id = proven
                .raw_to_id
                .iter()
                .find_map(|(raw, id)| (raw.key == overlay(102)).then_some(*id))
                .expect("the raw resolves");
            proven.proven_targets.insert((id, 0x100));
        }
        assert!(
            !one.same_pin_content(&proven),
            "a carried proof is content: the strict bind keeps it without re-proof"
        );
        let mut reordered_proven =
            pin_set(&[(overlay(104), SHA, 9), (overlay(102), SHA, 7)], false);
        {
            let id = reordered_proven
                .raw_to_id
                .iter()
                .find_map(|(raw, id)| (raw.key == overlay(102)).then_some(*id))
                .expect("the raw resolves");
            reordered_proven.proven_targets.insert((id, 0x100));
        }
        assert!(
            proven.same_pin_content(&reordered_proven),
            "carried proofs compare by raw-backed file, not scan-local id"
        );
    }

    /// The reuse fence compares the committed changed-latch flags across
    /// the tick's two builds, so the comparison must catch a global or a
    /// per-entry latch on either side — including a newly latched entry
    /// under an already-true global — while identical latches match.
    #[test]
    fn same_changed_flags_catches_global_and_per_entry_latches() {
        let one = pin_set(&[(overlay(102), SHA, 7), (overlay(104), SHA, 9)], false);
        assert!(
            one.same_changed_flags(&one),
            "a pin set matches its own flags"
        );
        let clean = pin_set(&[(overlay(102), SHA, 7), (overlay(104), SHA, 9)], false);
        assert!(one.same_changed_flags(&clean), "two clean pin sets match");

        let latched = pin_set(&[(overlay(102), SHA, 7), (overlay(104), SHA, 9)], false);
        latched.changed.set(true);
        assert!(
            !one.same_changed_flags(&latched),
            "a global latch breaks the match"
        );
        one.changed.set(true);
        assert!(
            one.same_changed_flags(&latched),
            "identical global latches match"
        );
        one.changed.set(false);

        let entry_latched = pin_set(&[(overlay(102), SHA, 7), (overlay(104), SHA, 9)], false);
        entry_latched
            .by_id
            .values()
            .next()
            .unwrap()
            .changed
            .set(true);
        assert!(
            !one.same_changed_flags(&entry_latched),
            "a per-entry latch breaks the match"
        );
        one.by_id.values().next().unwrap().changed.set(true);
        assert!(
            one.same_changed_flags(&entry_latched),
            "identical per-entry latches match"
        );

        // A newly latched entry under an already-true global: the global
        // bit alone cannot see it, the per-entry bits must.
        entry_latched.changed.set(true);
        let both_global = pin_set(&[(overlay(102), SHA, 7), (overlay(104), SHA, 9)], false);
        both_global.changed.set(true);
        assert!(
            !entry_latched.same_changed_flags(&both_global),
            "a per-entry difference under identical globals breaks the match"
        );

        let fewer = pin_set(&[(overlay(102), SHA, 7)], false);
        assert!(
            !one.same_changed_flags(&fewer),
            "membership differences fail closed"
        );
    }

    /// Seeded property twin for `same_pin_content`: random pin sets always
    /// match an identical rebuild (any insertion order), and one random
    /// mutation from the catalog always breaks the match. The generator
    /// is a fixed-seed xorshift — no new dependency for two properties.
    #[test]
    fn same_pin_content_holds_over_random_pin_sets_and_mutations() {
        fn xorshift(state: &mut u64) -> u64 {
            let mut x = *state;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *state = x;
            x
        }
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        // Restoration (controller ruling 18:58): every mutation arm must
        // actually run, so the refused-pairs arm is counted.
        let mut arm_rounds = [0u32; 6];
        for round in 0..200u64 {
            let count = 1 + (xorshift(&mut state) % 3) as usize;
            let mut entries: Vec<(ObjectKey, String, i64)> = Vec::new();
            for i in 0..count {
                entries.push((
                    overlay(200 + round * 4 + i as u64),
                    format!("{:x}", xorshift(&mut state) & 0xffff),
                    (xorshift(&mut state) % 1000) as i64,
                ));
            }
            let refs: Vec<(ObjectKey, &str, i64)> = entries
                .iter()
                .map(|(k, s, c)| (*k, s.as_str(), *c))
                .collect();
            let base = pin_set(&refs, false);
            let mut twin_entries = refs.clone();
            twin_entries.reverse();
            let twin = pin_set(&twin_entries, false);
            assert!(
                base.same_pin_content(&twin),
                "round {round}: identical content must match in any order"
            );

            let arm = xorshift(&mut state) % 6;
            arm_rounds[arm as usize] += 1;
            let mutated = match arm {
                0 => {
                    let mut m = pin_set(&refs, false);
                    m.by_id.values_mut().next().unwrap().sha256.push('x');
                    m
                }
                1 => {
                    let mut m = pin_set(&refs, false);
                    m.by_id.values_mut().next().unwrap().pin.ctime.0 += 1;
                    m
                }
                2 => {
                    let mut m = pin_set(&refs, false);
                    m.by_id.values_mut().next().unwrap().abi = ElfAbi::Ilp32;
                    m
                }
                3 => {
                    let mut m = pin_set(&refs, false);
                    m.reject_key(refs[0].0);
                    m
                }
                4 => {
                    let mut m = pin_set(&refs, false);
                    m.refused_keys.insert((ProcessViewId(90), refs[0].0));
                    m
                }
                _ => {
                    let mut extra = refs.clone();
                    extra.push((overlay(900 + round), "extra", 1));
                    pin_set(&extra, false)
                }
            };
            assert!(
                !base.same_pin_content(&mutated),
                "round {round}: one mutation must break the match"
            );
        }
        assert!(
            arm_rounds.iter().all(|rounds| *rounds > 0),
            "every mutation arm ran, the refused-pairs arm included: {arm_rounds:?}"
        );
    }

    #[test]
    fn retained_target_charge_is_bounded_before_the_first_copy() {
        let mut pins = test_fixture::real_scan_pin(
            Path::new("/usr/bin/true"),
            None,
            1,
            "bank-pre-copy-charge",
        );
        let id = pins.pinned().next().unwrap().id;
        assert_eq!(
            pins.retained_target_copy_allocation_charge(PinnedObjectId(u32::MAX)),
            None
        );
        let entry = pins.by_id.get_mut(&id).unwrap();
        entry.raw.path = String::with_capacity(4096);
        entry.raw.path.push_str("/raw/namespace/provider.so");
        entry.path = String::with_capacity(1024);
        entry.path.push_str("/display/provider.so");
        entry.sha256.reserve(2048);
        entry.build_id = Some(String::with_capacity(512));
        entry.build_id.as_mut().unwrap().push_str("owned-build-id");
        let before = pins.revision();
        let bound = pins.retained_target_copy_allocation_charge(id).unwrap();
        let original = &pins.by_id[&id];
        let expected = [
            Some(&original.raw.path),
            Some(&original.path),
            Some(&original.sha256),
            original.build_id.as_ref(),
        ]
        .into_iter()
        .flatten()
        .map(|text| text.capacity() + 32)
        .sum::<usize>();
        assert_eq!(bound, expected);
        assert!(
            bound > pins.summary(id).unwrap().path.len() + 1024,
            "raw namespace text and spare capacities must be included"
        );
        assert_eq!(pins.revision(), before, "preallocation lookup is read-only");
        let retained = pins.retain_inventory_target(id).unwrap();
        assert!(
            retained.retained_copy_allocation_charge().unwrap() <= bound,
            "fresh String clones may trim capacity, but cannot exceed the pre-copy bound"
        );
        assert_eq!(retained.entry.raw.path, "/raw/namespace/provider.so");
        assert_eq!(retained.entry.path, "/display/provider.so");
        assert_eq!(pins.revision(), before);
    }

    #[test]
    fn retained_provider_copy_charge_covers_each_actual_cloned_allocation() {
        let pins = test_fixture::real_scan_pin(
            Path::new("/usr/bin/true"),
            None,
            1,
            "provider-copy-charge",
        );
        let id = pins.pinned().next().unwrap().id;
        let mut target = pins.retain_inventory_target(id).unwrap();
        target.entry.raw.path.reserve(129);
        target.entry.path.reserve(257);
        target.entry.sha256.reserve(513);
        let mut build_id = String::with_capacity(128);
        build_id.push_str("a-real-owned-build-id");
        target.entry.build_id = Some(build_id);
        for allocation_case in 0..3 {
            match allocation_case {
                1 => target.entry.build_id = None,
                2 => {
                    // Tiny fresh allocations also exercise the pinned clone
                    // bound; these strings are allocation inputs, not proof.
                    target.entry.raw.path = "r".to_owned();
                    target.entry.path = "p".to_owned();
                    target.entry.sha256 = "s".to_owned();
                    target.entry.build_id = Some("b".to_owned());
                }
                _ => {}
            }
            let charge = target.retained_copy_allocation_charge().unwrap();
            let copy = target.share();
            let sources = [
                Some(&target.entry.raw.path),
                Some(&target.entry.path),
                Some(&target.entry.sha256),
                target.entry.build_id.as_ref(),
            ];
            let copies = [
                Some(&copy.entry.raw.path),
                Some(&copy.entry.path),
                Some(&copy.entry.sha256),
                copy.entry.build_id.as_ref(),
            ];
            let mut actual = 0;
            let mut expected = 0;
            for (source, copy) in sources.into_iter().zip(copies) {
                assert_eq!(source.is_some(), copy.is_some());
                if let (Some(source), Some(copy)) = (source, copy) {
                    assert_eq!(source, copy);
                    assert!(
                        copy.capacity() <= source.capacity(),
                        "pinned fresh String clone bound"
                    );
                    if !source.is_empty() {
                        assert_ne!(source.as_ptr(), copy.as_ptr());
                    }
                    if source.capacity() != 0 {
                        expected += source.capacity()
                            + crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING;
                    }
                    if copy.capacity() != 0 {
                        actual += copy.capacity()
                            + crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING;
                    }
                }
            }
            assert_eq!(
                charge, expected,
                "both independently cloned path fields are included"
            );
            assert!(charge >= actual);
            assert!(target.entry.file.ptr_eq(&copy.entry.file));
            assert!(Arc::ptr_eq(&target.entry.exports, &copy.entry.exports));
        }
    }

    type BeforeHashHook = Box<dyn FnOnce(&mut CaptureWorkBudget)>;

    thread_local! {
        static BEFORE_HASH_HOOK: RefCell<Option<BeforeHashHook>> = RefCell::new(None);
    }

    struct BeforeHashHookGuard;

    impl BeforeHashHookGuard {
        fn install(hook: impl FnOnce(&mut CaptureWorkBudget) + 'static) -> Self {
            BEFORE_HASH_HOOK.with(|slot| {
                assert!(slot.borrow_mut().replace(Box::new(hook)).is_none());
            });
            Self
        }
    }

    impl Drop for BeforeHashHookGuard {
        fn drop(&mut self) {
            BEFORE_HASH_HOOK.with(|slot| {
                slot.borrow_mut().take();
            });
        }
    }

    pub(super) fn run_before_hash_test_hook(budget: &mut CaptureWorkBudget) {
        let hook = BEFORE_HASH_HOOK.with(|slot| slot.borrow_mut().take());
        if let Some(hook) = hook {
            hook(budget);
        }
    }

    fn set_pin_abi(pins: &mut PinnedObjects, key: ObjectKey, abi: ElfAbi) {
        let entry = pins
            .by_id
            .values_mut()
            .find(|entry| entry.raw.key == key)
            .expect("fixture pin");
        entry.abi = abi;
    }

    /// The backing identity a pre-6.8 kernel prints for an overlay mapping:
    /// `00:15` is 0:21, the measured 6.1 rendering of the `overlay(41)` fd.
    fn backing_key() -> ObjectKey {
        ObjectKey {
            device: Device {
                major: 0,
                minor: 21,
            },
            inode: INODE,
        }
    }

    fn probe_tempfile() -> (tempfile::TempDir, std::fs::File) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("probed.so");
        std::fs::write(&path, "p11scope-self-mapping-probe:page-one").unwrap();
        let file = std::fs::File::open(&path).unwrap();
        (dir, file)
    }

    #[test]
    fn equal_fd_and_maps_keys_accept_without_consulting_the_probe() {
        let (_dir, file) = probe_tempfile();
        let probe = FakeSelfMappingProbe::new(true, None);
        let mut budget = CaptureWorkBudget::default();
        assert!(opened_file_matches_maps(
            &file,
            overlay(41),
            overlay(41),
            &mut budget,
            &probe,
        ));
        assert_eq!(probe.overlay_checks.get(), 0);
        assert_eq!(probe.probes.get(), 0);
    }

    #[test]
    fn overlay_probe_match_accepts_a_split_identity() {
        let (_dir, file) = probe_tempfile();
        let probe = FakeSelfMappingProbe::new(true, Some(backing_key()));
        let mut budget = CaptureWorkBudget::default();
        assert!(opened_file_matches_maps(
            &file,
            overlay(41),
            backing_key(),
            &mut budget,
            &probe,
        ));
        assert_eq!(probe.probes.get(), 1);
    }

    #[test]
    fn overlay_probe_mismatch_refuses() {
        let (_dir, file) = probe_tempfile();
        let probe = FakeSelfMappingProbe::new(true, Some(overlay(43)));
        let mut budget = CaptureWorkBudget::default();
        assert!(!opened_file_matches_maps(
            &file,
            overlay(41),
            backing_key(),
            &mut budget,
            &probe,
        ));
    }

    #[test]
    fn non_overlay_mismatch_refuses_without_probing() {
        let (_dir, file) = probe_tempfile();
        let probe = FakeSelfMappingProbe::new(false, Some(backing_key()));
        let mut budget = CaptureWorkBudget::default();
        assert!(!opened_file_matches_maps(
            &file,
            overlay(41),
            backing_key(),
            &mut budget,
            &probe,
        ));
        assert_eq!(probe.overlay_checks.get(), 1);
        assert_eq!(probe.probes.get(), 0);
    }

    #[test]
    fn inconclusive_probe_refuses() {
        let (_dir, file) = probe_tempfile();
        let probe = FakeSelfMappingProbe::new(true, None);
        let mut budget = CaptureWorkBudget::default();
        assert!(!opened_file_matches_maps(
            &file,
            overlay(41),
            backing_key(),
            &mut budget,
            &probe,
        ));
    }

    #[test]
    fn overlay_probe_skips_unmappable_files_without_probing() {
        let empty = tempfile::NamedTempFile::new().unwrap();
        let file = std::fs::File::open(empty.path()).unwrap();
        let probe = FakeSelfMappingProbe::new(true, Some(backing_key()));
        let mut budget = CaptureWorkBudget::default();
        assert!(!opened_file_matches_maps(
            &file,
            overlay(41),
            backing_key(),
            &mut budget,
            &probe,
        ));
        assert_eq!(probe.probes.get(), 0);
    }

    #[test]
    fn self_mapped_fallback_key_returns_a_differing_probed_key() {
        let (_dir, file) = probe_tempfile();
        let probe = FakeSelfMappingProbe::new(true, Some(backing_key()));
        let mut budget = CaptureWorkBudget::default();
        assert_eq!(
            self_mapped_fallback_key(&file, overlay(41), &mut budget, &probe),
            Some(backing_key())
        );
    }

    #[test]
    fn self_mapped_fallback_key_stays_none_without_a_retry_worth_making() {
        let (_dir, file) = probe_tempfile();
        let mut budget = CaptureWorkBudget::default();
        let refused = FakeSelfMappingProbe::new(false, Some(backing_key()));
        assert_eq!(
            self_mapped_fallback_key(&file, overlay(41), &mut budget, &refused),
            None
        );
        assert_eq!(refused.probes.get(), 0);
        let inconclusive = FakeSelfMappingProbe::new(true, None);
        assert_eq!(
            self_mapped_fallback_key(&file, overlay(41), &mut budget, &inconclusive),
            None
        );
        let same = FakeSelfMappingProbe::new(true, Some(overlay(41)));
        assert_eq!(
            self_mapped_fallback_key(&file, overlay(41), &mut budget, &same),
            None,
            "a probe that repeats the fd key must not trigger a same-key retry"
        );
    }

    // The maps-line parser tests moved with the parser to
    // `p11scope_manifest::identity`; the adapter below is covered through
    // the real-probe tests against the shared kernel probe.

    /// Independent oracle for the real probe: map the file here and read the
    /// kernel's own maps line for that address with a deliberately minimal
    /// parse, so the probe's read path and parser are both checked. Compared
    /// against the maps rendering, never fstat: on btrfs the same file's
    /// st_dev (anonymous subvolume device, observed 0:37) differs from its
    /// maps s_dev (observed 00:23) — the reason retained identity resolves
    /// through mountinfo.
    fn maps_key_for_fresh_mapping(file: &std::fs::File) -> ObjectKey {
        use std::os::fd::AsRawFd as _;
        let addr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        assert_ne!(addr, libc::MAP_FAILED, "the oracle mapping must succeed");
        let addr = addr as u64;
        let text = std::fs::read_to_string("/proc/self/maps").unwrap();
        let mut found = None;
        for line in text.lines() {
            let mut fields = line.split_whitespace();
            let range = fields.next().unwrap();
            let (start, end) = range.split_once('-').unwrap();
            let (start, end) = (
                u64::from_str_radix(start, 16).unwrap(),
                u64::from_str_radix(end, 16).unwrap(),
            );
            if start <= addr && addr < end {
                let device = fields.nth(2).unwrap();
                let inode: u64 = fields.next().unwrap().parse().unwrap();
                let (major, minor) = device.split_once(':').unwrap();
                found = Some(ObjectKey {
                    device: Device {
                        major: u64::from_str_radix(major, 16).unwrap(),
                        minor: u64::from_str_radix(minor, 16).unwrap(),
                    },
                    inode,
                });
                break;
            }
        }
        assert_eq!(unsafe { libc::munmap(addr as *mut libc::c_void, 4096) }, 0);
        found.expect("the fresh mapping has a maps line")
    }

    #[test]
    fn real_probe_reports_the_key_maps_shows_for_a_plain_mapping() {
        let (_dir, file) = probe_tempfile();
        let mut budget = CaptureWorkBudget::default();
        let io_before = budget.attempted_io_bytes();
        let probed = KernelSelfMappingProbe
            .kernel_maps_key(&file, &mut super::BudgetAdapter(&mut budget))
            .expect("a plain temp file probes");
        assert!(
            budget.attempted_io_bytes() > io_before,
            "the probe's /proc/self/maps read is charged to the capture budget"
        );
        assert_eq!(probed, maps_key_for_fresh_mapping(&file));
        assert_eq!(
            probed.inode,
            file.metadata().unwrap().ino(),
            "the same file keeps its inode in both renderings"
        );
    }

    /// A retained pre-exec interpreter has no target mapping to compare yet.
    /// On old overlayfs kernels its fd key must not become the live hook key.
    #[test]
    fn preexec_loader_key_uses_the_exact_kernel_maps_identity_on_overlay() {
        let (_dir, file) = probe_tempfile();
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
        let maps_key = ObjectKey {
            device: Device {
                major: 0,
                minor: 21,
            },
            inode: 712_355,
        };
        let probe = FakeSelfMappingProbe::new(true, Some(maps_key));
        let mut budget = CaptureWorkBudget::default();
        assert_eq!(
            preexec_object_key_with(&view, &file, &mut budget, &probe).unwrap(),
            maps_key,
            "the live loader record will name the maps identity, not the overlay fd device"
        );
    }

    /// A retained pre-exec interpreter on btrfs splits like an old
    /// overlayfs one: its fd key must not become the live hook key
    /// without the kernel proof.
    #[test]
    fn preexec_loader_key_uses_the_exact_kernel_maps_identity_on_btrfs() {
        let (_dir, file) = probe_tempfile();
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
        let maps_key = ObjectKey {
            device: Device {
                major: 0,
                minor: 23,
            },
            inode: 712_355,
        };
        let probe = FakeSelfMappingProbe::new_btrfs(Some(maps_key));
        let mut budget = CaptureWorkBudget::default();
        assert_eq!(
            preexec_object_key_with(&view, &file, &mut budget, &probe).unwrap(),
            maps_key,
            "the live loader record will name the maps identity, not the btrfs fd device"
        );
        assert_eq!(probe.probes.get(), 1, "btrfs consults the kernel probe");
    }

    #[test]
    fn preexec_loader_key_refuses_an_inconclusive_overlay_probe() {
        let (_dir, file) = probe_tempfile();
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
        let probe = FakeSelfMappingProbe::new(true, None);
        assert!(
            preexec_object_key_with(&view, &file, &mut CaptureWorkBudget::default(), &probe)
                .is_err(),
            "an unproven fd identity cannot authorize a future mapped loader"
        );
    }

    #[test]
    fn preexec_loader_key_keeps_the_mount_identity_off_overlayfs() {
        let (_dir, file) = probe_tempfile();
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
        let probe = FakeSelfMappingProbe::new(false, None);
        let mut budget = CaptureWorkBudget::default();
        let fd_key = retained_object_key(&view, &file, &mut budget).unwrap();
        assert_eq!(
            preexec_object_key_with(&view, &file, &mut budget, &probe).unwrap(),
            fd_key
        );
        assert_eq!(probe.probes.get(), 0, "ordinary mounts need no extra probe");
    }

    #[test]
    fn preexec_loader_key_asks_the_kernel_when_membership_checks_fail() {
        // A failed fstatfs never authorizes the plain fd key: the
        // unplaced file goes to the kernel probe, and an
        // inconclusive probe refuses instead of proving a future
        // mapping — while a kernel answer is used when it answers.
        let (_dir, file) = probe_tempfile();
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
        let probe = FakeSelfMappingProbe::failing_checks(None);
        assert!(
            preexec_object_key_with(&view, &file, &mut CaptureWorkBudget::default(), &probe)
                .is_err(),
            "an unplaced fd with an inconclusive probe refuses"
        );
        assert_eq!(
            probe.probes.get(),
            1,
            "the membership failure consults the kernel probe"
        );
        let maps_key = ObjectKey {
            device: Device {
                major: 0,
                minor: 21,
            },
            inode: 712_355,
        };
        let probe = FakeSelfMappingProbe::failing_checks(Some(maps_key));
        assert_eq!(
            preexec_object_key_with(&view, &file, &mut CaptureWorkBudget::default(), &probe)
                .unwrap(),
            maps_key,
            "a kernel answer names the maps identity past the failure"
        );
    }

    #[test]
    fn preexec_loader_key_refuses_an_exhausted_capture_budget() {
        let (_dir, file) = probe_tempfile();
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
        let mut budget = CaptureWorkBudget::default();
        assert!(!budget.charge(u64::MAX));
        assert!(preexec_object_key(&view, &file, &mut budget).is_err());
    }

    #[test]
    fn real_probe_refuses_an_empty_file() {
        let empty = tempfile::NamedTempFile::new().unwrap();
        let file = std::fs::File::open(empty.path()).unwrap();
        let mut budget = CaptureWorkBudget::default();
        assert_eq!(
            KernelSelfMappingProbe.kernel_maps_key(&file, &mut super::BudgetAdapter(&mut budget)),
            None
        );
    }

    #[test]
    fn real_probe_refuses_an_unmappable_fd() {
        use std::os::unix::fs::OpenOptionsExt as _;
        let (dir, _) = probe_tempfile();
        // O_PATH fds cannot back a mapping, so mmap fails and the probe is
        // inconclusive rather than wrong.
        let unmappable = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_CLOEXEC)
            .open(dir.path().join("probed.so"))
            .unwrap();
        let mut budget = CaptureWorkBudget::default();
        assert_eq!(
            KernelSelfMappingProbe
                .kernel_maps_key(&unmappable, &mut super::BudgetAdapter(&mut budget)),
            None
        );
    }

    #[test]
    fn real_probe_refuses_when_the_budget_is_exhausted() {
        let (_dir, file) = probe_tempfile();
        let mut budget = CaptureWorkBudget::default();
        assert!(
            !budget.charge(u64::MAX),
            "an oversized charge trips the ceiling"
        );
        assert_eq!(
            KernelSelfMappingProbe.kernel_maps_key(&file, &mut super::BudgetAdapter(&mut budget)),
            None
        );
        // Ruling 11:38: the tripped interval renews — the probe
        // admits again instead of stalling permanently.
        assert_eq!(budget.pass_owner().end_pass(), Some(WORK_CEILING_REASON));
        KernelSelfMappingProbe
            .kernel_maps_key(&file, &mut super::BudgetAdapter(&mut budget))
            .expect("the renewed interval readmits the probe");
    }

    /// H-3: one cache reads a view's mount table once and serves every later
    /// identity from it, giving the same keys as a fresh read each time. A
    /// table the kernel reports changed is read again; another view reads its
    /// own.
    #[test]
    fn a_cached_mount_table_is_read_once_and_again_after_a_change() {
        let witness = crate::process::MountChangeWitness::new();
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
        let files: Vec<_> = ["/proc/self/exe", "/bin/sh", "/proc/self/status"]
            .iter()
            .map(|path| std::fs::File::open(path).unwrap())
            .collect();
        let mut budget = CaptureWorkBudget::default();
        let fresh: Vec<_> = files
            .iter()
            .map(|file| retained_object_key(&view, file, &mut budget).unwrap())
            .collect();

        let mut unchanged = MountTableCache::default();
        let before = crate::process::mountinfo_reads_for_test();
        let cached: Vec<_> = files
            .iter()
            .map(|file| {
                retained_object_key_cached(&view, file, &mut unchanged, &mut budget).unwrap()
            })
            .collect();
        assert_eq!(cached, fresh);
        let unchanged_reads = crate::process::mountinfo_reads_for_test() - before;

        let mut changing = MountTableCache::with_change_detector_for_test(|_| true);
        let before = crate::process::mountinfo_reads_for_test();
        for (file, key) in files.iter().zip(&fresh) {
            assert_eq!(
                retained_object_key_cached(&view, file, &mut changing, &mut budget).unwrap(),
                *key
            );
        }
        assert_eq!(crate::process::mountinfo_reads_for_test() - before, 3);

        let other = ProcessView::open(ProcessViewId(1), std::process::id()).unwrap();
        let before = crate::process::mountinfo_reads_for_test();
        retained_object_key_cached(&other, &files[0], &mut unchanged, &mut budget).unwrap();
        retained_object_key_cached(&other, &files[1], &mut unchanged, &mut budget).unwrap();
        let other_reads = crate::process::mountinfo_reads_for_test() - before;
        // A mount change elsewhere on the host must be read again; only an
        // unchanged table has to be read exactly once per view.
        if !witness.changed() {
            assert_eq!(unchanged_reads, 1, "one read serves every identity");
            assert_eq!(other_reads, 1, "another view reads its own table, once");
        }
    }

    #[test]
    fn open_view_object_refuses_an_identity_matching_mountinfo_prefix() {
        let temporary = tempfile::NamedTempFile::new().unwrap();
        let full = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
        let (path, prefix) = [temporary.path(), Path::new("/proc/self/status")]
            .into_iter()
            .find_map(|path| {
                let file = open_regular(path).ok()?;
                let mut prefix = String::new();
                let mut budget = CaptureWorkBudget::default();
                for line in full.lines() {
                    prefix.push_str(line);
                    prefix.push('\n');
                    if identity_of_in_mountinfo(&file, &prefix, &mut budget).is_ok() {
                        return (prefix.len() < full.len()).then_some((path, prefix));
                    }
                }
                None
            })
            .expect("a controlled regular file must have a matching non-final mount row");
        let file = open_regular(path).unwrap();
        assert!(
            identity_of_in_mountinfo(&file, &prefix, &mut CaptureWorkBudget::default()).is_ok(),
            "the prefix contains this opened fd's matching mount ID"
        );
        assert!(
            !full[prefix.len()..].is_empty(),
            "a table suffix must exist"
        );

        let leg_budget = || {
            CaptureWorkBudget::new(crate::discovery::scan::ScanLimits {
                per_object_bytes: u64::try_from(prefix.len()).unwrap(),
                total_bytes: u64::try_from(prefix.len() + 1).unwrap(),
            })
        };
        // A view nobody keeps across passes (no parking grant, controller
        // ruling N3) refuses one-shot with the refusal reason and parks
        // nothing: no resume is promised.
        let transient = ProcessView::open(ProcessViewId(1), std::process::id()).unwrap();
        let refused = open_view_object(&transient, path, &mut leg_budget())
            .expect_err("an incomplete table never yields a key");
        assert_eq!(
            refused,
            crate::discovery::scan::mount_table_read_reason(
                std::process::id(),
                crate::discovery::scan::MOUNTINFO_CEILING_REASON
            )
        );
        assert_eq!(transient.parked_mount_table_bytes_for_test(), None);

        // The retained view (its owner grants parking) parks instead, and
        // the next pass resumes from the parked bytes to the same object.
        let pool = crate::semantics_edge::resources::SemanticResourcePool::default();
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
        view.grant_mount_table_parking(pool.reserver());
        let witness = crate::process::MountChangeWitness::new();
        let reads = crate::process::mountinfo_reads_for_test();
        let mut budget = leg_budget();
        let error = open_view_object(&view, path, &mut budget)
            .expect_err("the real identity caller must return no key from an incomplete table");
        // The mount table is bounded by the per-object leg: a budget too
        // small to prove the complete table refuses at the mountinfo
        // byte ceiling, never with a key (controller ruling 18:58, A).
        assert!(error.contains("mountinfo byte ceiling"), "{error}");
        // Exactly the parked-resume outcome, never the one-shot refusal
        // (both texts carry "mountinfo byte ceiling"): this pass read the
        // leg plus its one probe byte and parked them on the view.
        let parked = u64::try_from(prefix.len() + 1).unwrap();
        assert_eq!(
            error,
            crate::discovery::scan::mount_table_read_reason(
                std::process::id(),
                &format!(
                    "{} ({parked} bytes read so far)",
                    crate::discovery::scan::MOUNTINFO_RESUME_REASON
                ),
            )
        );
        assert_eq!(view.parked_mount_table_bytes_for_test(), Some(parked));

        let (opened, key) = open_view_object(&view, path, &mut CaptureWorkBudget::default())
            .expect("the same caller accepts the EOF-proven complete table");
        assert_eq!(
            key,
            object_key(identity_of(&opened, &mut CaptureWorkBudget::default()).unwrap())
        );
        // Pass 2 resumed the parked read: one table open across both
        // passes, and the slot is empty again.
        if !witness.changed() {
            assert_eq!(crate::process::mountinfo_reads_for_test() - reads, 1);
        }
        assert_eq!(view.parked_mount_table_bytes_for_test(), None);
    }

    #[test]
    fn a_missing_mount_id_re_reads_the_table_once_before_failing() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let observer = mapping_file_key(&file).unwrap();
        // A table that names every mount except this fd's own: the resolver
        // reports the mount missing, exactly as under mount-table churn.
        assert_ne!(
            observer.mount_id, 999999,
            "fixture assumes the fd's mount row is absent from the stale table"
        );
        let stale = "999999 1 8:1 / /other rw - ext4 /dev/other rw\n";
        let fresh = format!(
            "{} 1 9:9 / /target rw - ext4 /dev/target rw\n",
            observer.mount_id
        );
        let rereads = RefCell::new(0usize);
        let mut budget = CaptureWorkBudget::default();
        let found = identity_of_in_mountinfo_with_reread(&file, stale, &mut budget, |_| {
            *rereads.borrow_mut() += 1;
            Ok(fresh.clone())
        })
        .expect("one re-read must heal a churned mount row");
        assert_eq!(*rereads.borrow(), 1, "the table is re-read exactly once");
        assert_eq!(found.mount_id, observer.mount_id);
        assert_eq!(
            (found.device_major, found.device_minor),
            (9, 9),
            "the key must resolve in the re-read table, not the stale one"
        );
        assert_eq!(found.inode, observer.inode, "inode still comes from fstat");
    }

    #[test]
    fn a_persistently_missing_mount_id_keeps_todays_error() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let observer = mapping_file_key(&file).unwrap();
        assert_ne!(
            observer.mount_id, 999999,
            "fixture assumes the fd's mount row is absent from the stale table"
        );
        let stale = "999999 1 8:1 / /other rw - ext4 /dev/other rw\n";
        let rereads = RefCell::new(0usize);
        let mut budget = CaptureWorkBudget::default();
        let error = identity_of_in_mountinfo_with_reread(&file, stale, &mut budget, |_| {
            *rereads.borrow_mut() += 1;
            Ok(stale.to_string())
        })
        .expect_err("a mount missing from both reads must still fail");
        assert_eq!(*rereads.borrow(), 1, "the table is re-read exactly once");
        assert_eq!(
            error,
            format!(
                "mapping identity unavailable: fd mount {} is missing from the mount table",
                observer.mount_id
            ),
            "persistent absence keeps today's error text byte-for-byte"
        );
    }

    #[test]
    fn failed_re_read_keeps_the_first_error() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let observer = mapping_file_key(&file).unwrap();
        assert_ne!(
            observer.mount_id, 999999,
            "fixture assumes the fd's mount row is absent from the stale table"
        );
        let stale = "999999 1 8:1 / /other rw - ext4 /dev/other rw\n";
        let rereads = RefCell::new(0usize);
        let mut budget = CaptureWorkBudget::default();
        let error = identity_of_in_mountinfo_with_reread(&file, stale, &mut budget, |_| {
            *rereads.borrow_mut() += 1;
            Err("stale".into())
        })
        .expect_err("a failed re-read must keep the first missing-mount error");
        assert_eq!(*rereads.borrow(), 1, "the table is re-read exactly once");
        assert_eq!(
            error,
            format!(
                "mapping identity unavailable: fd mount {} is missing from the mount table",
                observer.mount_id
            ),
            "a failed re-read keeps the first error text byte-for-byte"
        );
    }

    #[test]
    fn failed_re_read_with_a_park_refusal_reports_the_refusal() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let observer = mapping_file_key(&file).unwrap();
        assert_ne!(
            observer.mount_id, 999999,
            "fixture assumes the fd's mount row is absent from the stale table"
        );
        let stale = "999999 1 8:1 / /other rw - ext4 /dev/other rw\n";
        let refused = format!(
            "{} ({} bytes read so far)",
            crate::discovery::scan::MOUNTINFO_PARK_REFUSED_REASON,
            11
        );
        let error = identity_of_in_mountinfo_with_reread(
            &file,
            stale,
            &mut CaptureWorkBudget::default(),
            |_| Err(refused.clone()),
        )
        .expect_err("a refused re-read must report the refusal");
        assert_eq!(
            error, refused,
            "a pool refusal preempts the unverified missing-mount claim"
        );
    }

    /// Re-read preemption twin (finding 2): a healable stop during the
    /// mount-table re-read preempts the first missing-mount error — the
    /// stop is transient-global and must wait, while any other re-read
    /// failure keeps the first error unchanged.
    #[test]
    fn stopped_re_read_preempts_with_the_stop() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let observer = mapping_file_key(&file).unwrap();
        assert_ne!(
            observer.mount_id, 999999,
            "fixture assumes the fd's mount row is absent from the stale table"
        );
        let stale = "999999 1 8:1 / /other rw - ext4 /dev/other rw\n";
        let stops = [
            WORK_CEILING_REASON,
            SCAN_DEADLINE_REASON,
            SCAN_CLOCK_REASON,
            IO_CEILING_REASON,
            TABLE_WINDOW_CEILING_REASON,
            INTERFACE_WINDOW_CEILING_REASON,
        ];
        for stop in stops {
            for error in [
                stop.to_string(),
                crate::discovery::scan::mount_table_read_reason(7, stop),
            ] {
                let rereads = RefCell::new(0usize);
                let outcome = identity_of_in_mountinfo_with_reread(
                    &file,
                    stale,
                    &mut CaptureWorkBudget::default(),
                    |_| {
                        *rereads.borrow_mut() += 1;
                        Err(error.clone())
                    },
                )
                .expect_err("a stopped re-read fails");
                assert_eq!(*rereads.borrow(), 1, "the table is re-read exactly once");
                assert_eq!(
                    outcome, error,
                    "a healable [{stop}] preempts the missing-mount error"
                );
            }
        }
    }

    /// Re-read preemption at the cached-table site: a stop during the
    /// retry read surfaces as the stop (bare here — a proof step trips
    /// first), never as the missing mount the retry was chasing.
    #[test]
    fn identity_in_cached_table_stop_during_reread_preempts() {
        let view = ProcessView::open(ProcessViewId(25), std::process::id()).unwrap();
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let observer = mapping_file_key(&file).unwrap();
        assert_ne!(
            observer.mount_id, 999999,
            "fixture assumes the fd's mount row is absent from the stale table"
        );
        let stale = "999999 1 8:1 / /other rw - ext4 /dev/other rw\n";
        let first = identity_of_in_mountinfo(&file, stale, &mut CaptureWorkBudget::default());
        assert!(
            matches!(&first, Err(error) if is_missing_mount_id_error(error)),
            "premise: the first resolution misses the mount"
        );
        let mut mounts = MountTableCache::default();
        let mut budget = CaptureWorkBudget::with_work_ceiling(1);
        assert!(budget.charge(1));
        let error = identity_in_cached_table(&view, &file, first, &mut mounts, &mut budget)
            .expect_err("a stopped re-read fails");
        assert_eq!(
            error, WORK_CEILING_REASON,
            "the stop preempts the missing-mount error"
        );
    }

    /// Channel twin (finding 2): a mount-table read failure inside the
    /// retained-key lookup propagates as the error (bare here — a proof
    /// step trips first), never masked or defaulted.
    #[test]
    fn retained_object_key_cached_propagates_a_mount_table_stop() {
        let view = ProcessView::open(ProcessViewId(26), std::process::id()).unwrap();
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mut mounts = MountTableCache::default();
        let mut budget = CaptureWorkBudget::with_work_ceiling(1);
        assert!(budget.charge(1));
        let error = retained_object_key_cached(&view, &file, &mut mounts, &mut budget)
            .expect_err("a stopped read fails");
        assert_eq!(error, WORK_CEILING_REASON, "the stop propagates bare");
    }

    #[test]
    fn other_resolution_errors_do_not_re_read_the_table() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let observer = mapping_file_key(&file).unwrap();
        // The mount row is present but corrupt: no re-read can heal it.
        let corrupt = format!(
            "{} 1 not-a-device / /target rw - ext4 /dev/target rw\n",
            observer.mount_id
        );
        let rereads = RefCell::new(0usize);
        let mut budget = CaptureWorkBudget::default();
        let error = identity_of_in_mountinfo_with_reread(&file, &corrupt, &mut budget, |_| {
            *rereads.borrow_mut() += 1;
            Ok(corrupt.clone())
        })
        .expect_err("an invalid mount device must still fail");
        assert_eq!(*rereads.borrow(), 0, "only a missing mount id retries");
        assert!(
            error.contains("invalid mount device"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn a_foreign_mount_id_resolves_through_the_loader_table() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let observer = mapping_file_key(&file).unwrap();
        // A retained table that names every mount except this fd's own:
        // the shape a private mount namespace leaves behind.
        let stale = "999999 1 8:1 / /other rw - ext4 /dev/other rw\n";
        let found = identity_with_loader_fallback(
            &file,
            Some(stale),
            Some(LoaderPid::for_self_for_test().expect("pin the live test process")),
            &mut CaptureWorkBudget::default(),
        )
        .expect("the loader table must heal the foreign mount id");
        assert_eq!(found.mount_id, observer.mount_id);
        assert_eq!(
            (found.device_major, found.device_minor),
            (observer.device_major, observer.device_minor),
            "the key must resolve in the loader table, not the stale one"
        );
        assert_eq!(found.inode, observer.inode, "inode still comes from fstat");
    }

    /// A different live process that sees the same mount must not
    /// satisfy the loader fallback: the lookup is bound to the loading
    /// process's incarnation, not to any pid whose table names the
    /// mount id: accepting the substitute would misattribute the file.
    #[test]
    fn a_substituted_loader_sharing_the_mount_must_not_resolve() {
        struct LiveChild(std::process::Child);
        impl Drop for LiveChild {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let observer = mapping_file_key(&file).unwrap();
        // A retained table that names every mount except this fd's own:
        // the shape a private mount namespace leaves behind.
        let stale = "999999 1 8:1 / /other rw - ext4 /dev/other rw\n";
        // A substitute: another live process in the shared mount
        // namespace, never the loader — its table names the same mount.
        // The pin claims the substitute's pid with a different
        // incarnation's start time: exactly what a PID reuse leaves
        // behind, without waiting for the kernel to recycle the number.
        let substitute = LiveChild(
            std::process::Command::new("sleep")
                .arg("30")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("spawn a substitute process sharing the mount namespace"),
        );
        let pid = substitute.0.id();
        let pin = LoaderPid::for_test(
            pid,
            crate::process::process_start_time(pid)
                .expect("read the substitute start time")
                .wrapping_add(1),
            crate::process::mount_namespace_id(pid).expect("read the substitute mount namespace"),
        );
        let error = identity_with_loader_fallback(
            &file,
            Some(stale),
            Some(pin),
            &mut CaptureWorkBudget::default(),
        )
        .expect_err("a substituted loader must not resolve the foreign mount id");
        assert_eq!(
            error,
            format!(
                "mapping identity unavailable: fd mount {} is missing from the mount table",
                observer.mount_id
            ),
            "a refused substitution keeps the first error text byte-for-byte"
        );
    }

    /// A loader that exited after the drain pinned it refuses the
    /// lookup: the pin's incarnation is gone, so its table — even if
    /// the pid number already named another process — is never read.
    #[test]
    fn an_exited_loader_pin_refuses_the_lookup() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let observer = mapping_file_key(&file).unwrap();
        let stale = "999999 1 8:1 / /other rw - ext4 /dev/other rw\n";
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn a short-lived loader");
        let pid = child.id();
        let pin = LoaderPid::for_test(
            pid,
            crate::process::process_start_time(pid).expect("read the loader start time"),
            crate::process::mount_namespace_id(pid).expect("read the loader mount namespace"),
        );
        child.kill().expect("stop the loader before the lookup");
        child.wait().expect("reap the loader before the lookup");
        let error = identity_with_loader_fallback(
            &file,
            Some(stale),
            Some(pin),
            &mut CaptureWorkBudget::default(),
        )
        .expect_err("an exited loader must not resolve the foreign mount id");
        assert_eq!(
            error,
            format!(
                "mapping identity unavailable: fd mount {} is missing from the mount table",
                observer.mount_id
            ),
            "a refused exit keeps the first error text byte-for-byte"
        );
    }

    /// The pin refusal names its trigger without naming the pid: exit
    /// or reuse, and namespace departure, refuse with distinct finite
    /// reasons (the fallback caller still keeps the first error text).
    #[test]
    fn loader_pin_mismatch_names_the_refusal_trigger() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mut budget = CaptureWorkBudget::default();
        assert_eq!(
            identity_of_in_loader_table(&file, &LoaderPid::dead_for_test(u32::MAX), &mut budget,)
                .unwrap_err(),
            "loader process exited or its pid was reused; mount lookup refused",
        );
        let live = LoaderPid::for_self_for_test().expect("pin the live test process");
        let namespace = live.mount_namespace_for_test();
        let moved_pin = LoaderPid::for_test(
            live.pid(),
            live.start_time_for_test(),
            MountNamespaceId {
                device: namespace.device ^ 1,
                inode: namespace.inode,
            },
        );
        assert_eq!(
            identity_of_in_loader_table(&file, &moved_pin, &mut budget,).unwrap_err(),
            "loader process left its mount namespace; mount lookup refused",
        );
    }

    /// The pin brackets the lookup on both sides: a loader that was
    /// alive at the pre-check but is gone after the table read still
    /// refuses — its row is never trusted. The injected verifier runs
    /// exactly twice, before the open and after the resolution.
    #[test]
    fn loader_pin_brackets_the_lookup_before_and_after() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let pin = LoaderPid::for_self_for_test().expect("pin the live test process");
        let mut budget = CaptureWorkBudget::default();
        let mut calls = 0;
        let error = identity_of_in_loader_table_with_verifier(&file, &pin, &mut budget, |_| {
            calls += 1;
            if calls == 1 {
                Ok(())
            } else {
                Err("injected post-lookup exit".to_string())
            }
        })
        .expect_err("a loader lost mid-lookup must not resolve");
        assert_eq!(error, "injected post-lookup exit");
        assert_eq!(calls, 2, "the pin is proved before and after the lookup");
    }

    /// A mount table with `decoys` non-matching rows and the fd's match
    /// as the final row: decoy ids sit far above any real mount id, and
    /// the builder refuses to emit a decoy that collides with the match.
    fn mount_table_with_match_last(mount_id: &str, decoys: usize) -> String {
        let mut table = String::new();
        for index in 0..decoys {
            let id = 1_000_000u64 + index as u64;
            assert_ne!(
                id.to_string(),
                mount_id,
                "decoys must not match the fd mount"
            );
            table.push_str(&format!(
                "{id} 1 8:1 / /decoy{index} rw - ext4 /dev/decoy rw\n"
            ));
        }
        table.push_str(&format!(
            "{mount_id} 1 9:9 / /target rw - ext4 /dev/target rw\n"
        ));
        table
    }

    /// The exact-id scan strides like the table read: 131 rows take
    /// three credits (64/64/3) with one stop poll between each pair of
    /// strides, and the match on the last row still resolves.
    #[test]
    fn exact_mount_scan_strides_64_rows_per_credit() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        let table = mount_table_with_match_last(&mount_id, 130);
        let mut budget = CaptureWorkBudget::default();
        let mut polls = 0;
        let key = mapping_file_key_in_mountinfo_metered_with(&file, &table, &mut budget, |_| {
            polls += 1;
            None
        })
        .expect("the match on the last row must resolve");
        assert_eq!((key.device_major, key.device_minor), (9, 9));
        assert_eq!(polls, 2, "one stop poll between each pair of strides");
        assert_eq!(
            budget.work_units_count(),
            1 + 64 + 64 + 3 + 1,
            "fdinfo row, three strides, delegate re-read: {}",
            budget.work_units_count()
        );
    }

    /// A stop landing between two scan strides refuses with only the
    /// finished strides charged: tripping on the first inter-stride
    /// poll charges the fdinfo row plus the first 64-row stride, and
    /// the match later in the table is never reached.
    #[test]
    fn exact_mount_scan_stop_between_strides_refuses() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        let table = mount_table_with_match_last(&mount_id, 130);
        let mut budget = CaptureWorkBudget::default();
        let mut polls = 0;
        let error = mapping_file_key_in_mountinfo_metered_with(&file, &table, &mut budget, |_| {
            polls += 1;
            (polls == 1).then_some(crate::discovery::scan::SCAN_DEADLINE_REASON)
        })
        .unwrap_err();
        assert_eq!(error, crate::discovery::scan::SCAN_DEADLINE_REASON);
        assert_eq!(
            budget.work_units_count(),
            1 + 64,
            "fdinfo row plus the first 64-row stride: {}",
            budget.work_units_count()
        );
    }

    /// 64 rows resolve in a single credit with no inter-stride poll;
    /// the 65th row opens a second credit with one poll between.
    #[test]
    fn exact_mount_scan_strides_on_the_64_row_boundary() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        for (decoys, polls_want, units_want) in [(63, 0, 1 + 64 + 1), (64, 1, 1 + 64 + 1 + 1)] {
            let table = mount_table_with_match_last(&mount_id, decoys);
            let mut budget = CaptureWorkBudget::default();
            let mut polls = 0;
            mapping_file_key_in_mountinfo_metered_with(&file, &table, &mut budget, |_| {
                polls += 1;
                None
            })
            .expect("the boundary match must resolve");
            assert_eq!(polls, polls_want, "decoys: {decoys}");
            assert_eq!(budget.work_units_count(), units_want, "decoys: {decoys}");
        }
    }

    /// A budget exhausted mid-scan refuses the resolution: with only
    /// 70 units left, the fdinfo row and the first stride fit, and the
    /// second stride names the work ceiling.
    #[test]
    fn exact_mount_scan_budget_exhaustion_refuses() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        let table = mount_table_with_match_last(&mount_id, 130);
        let mut budget = CaptureWorkBudget::default();
        assert!(budget.charge(budget.work_ceiling() - 70));
        let error =
            mapping_file_key_in_mountinfo_metered_with(&file, &table, &mut budget, |_| None)
                .unwrap_err();
        assert_eq!(error, crate::discovery::scan::WORK_CEILING_REASON);
    }

    /// A match on the first row stops after the first stride: no later
    /// stride is read, charged, or stop-polled, however long the table.
    #[test]
    fn exact_mount_scan_stops_at_the_first_match() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        let mut table = format!("{mount_id} 1 9:9 / /target rw - ext4 /dev/target rw\n");
        for index in 0..130 {
            table.push_str(&format!(
                "{} 1 8:1 / /decoy{index} rw - ext4 /dev/decoy rw\n",
                1_000_000u64 + index
            ));
        }
        let mut budget = CaptureWorkBudget::default();
        let mut polls = 0;
        let key = mapping_file_key_in_mountinfo_metered_with(&file, &table, &mut budget, |_| {
            polls += 1;
            None
        })
        .expect("the first-row match must resolve");
        assert_eq!((key.device_major, key.device_minor), (9, 9));
        assert_eq!(polls, 0, "no second stride, no inter-stride poll");
        assert_eq!(
            budget.work_units_count(),
            1 + 64 + 1,
            "fdinfo row, one stride, delegate re-read: {}",
            budget.work_units_count()
        );
    }

    /// INV-2 visit bound: an exhausted allowance refuses before visiting
    /// any row or reading fdinfo. Zero remaining units must visit zero
    /// rows and issue zero fdinfo reads.
    #[test]
    fn exact_mount_scan_zero_allowance_visits_nothing() {
        reset_exact_scan_counters_for_test();
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        let table = mount_table_with_match_last(&mount_id, 130);
        let mut budget = CaptureWorkBudget::default();
        assert!(budget.charge(budget.work_ceiling()));
        let error =
            mapping_file_key_in_mountinfo_metered_with(&file, &table, &mut budget, |_| None)
                .unwrap_err();
        assert_eq!(error, crate::discovery::scan::WORK_CEILING_REASON);
        assert_eq!(
            exact_rows_visited_for_test(),
            0,
            "no row visited without allowance: {}",
            exact_rows_visited_for_test()
        );
        assert_eq!(
            metered_fdinfo_calls_for_test(),
            0,
            "no fdinfo read without allowance: {}",
            metered_fdinfo_calls_for_test()
        );
    }

    /// INV-2 seam bound: the exact-id scan itself refuses before
    /// visiting any row when the allowance is exactly exhausted (no
    /// sticky stop yet). Driving the seam directly with zero remaining
    /// units must visit zero rows.
    #[test]
    fn exact_mount_scan_seam_refuses_before_visiting_any_row() {
        reset_exact_scan_counters_for_test();
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        let table = mount_table_with_match_last(&mount_id, 130);
        let mut budget = CaptureWorkBudget::default();
        assert!(budget.charge(budget.work_ceiling()));
        assert!(budget.stopped_reason().is_none());
        let error =
            scan_mount_table_for_row_with(&table, &mount_id, &mut budget, |_| None).unwrap_err();
        assert_eq!(error, crate::discovery::scan::WORK_CEILING_REASON);
        assert_eq!(
            exact_rows_visited_for_test(),
            0,
            "no row visited without allowance: {}",
            exact_rows_visited_for_test()
        );
    }

    /// INV-2 twins: 64 rows visit 64 with no inter-stride poll; the 65th
    /// row visits 65 with one poll between. Visit counts equal charged
    /// rows exactly.
    #[test]
    fn exact_mount_scan_64_65_row_twins_visit_rows_per_credit() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        for (decoys, polls_want, units_want, rows_want) in
            [(63, 0, 1 + 64 + 1, 64), (64, 1, 1 + 64 + 1 + 1, 65)]
        {
            reset_exact_scan_counters_for_test();
            let table = mount_table_with_match_last(&mount_id, decoys);
            let mut budget = CaptureWorkBudget::default();
            let mut polls = 0;
            mapping_file_key_in_mountinfo_metered_with(&file, &table, &mut budget, |_| {
                polls += 1;
                None
            })
            .expect("the twin match must resolve");
            assert_eq!(polls, polls_want, "decoys: {decoys}");
            assert_eq!(budget.work_units_count(), units_want, "decoys: {decoys}");
            assert_eq!(exact_rows_visited_for_test(), rows_want, "decoys: {decoys}");
            assert_eq!(
                metered_fdinfo_calls_for_test(),
                1,
                "one fdinfo read per resolution: decoys {decoys}"
            );
        }
    }

    /// INV-2 stop bound: tripping on the first inter-stride poll visits
    /// only the finished stride. 131 rows stopping at poll 1 visit 64
    /// rows, charge fdinfo plus 64, and never reach the later match.
    #[test]
    fn exact_mount_scan_stop_between_strides_visits_only_finished_stride() {
        reset_exact_scan_counters_for_test();
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        let table = mount_table_with_match_last(&mount_id, 130);
        let mut budget = CaptureWorkBudget::default();
        let mut polls = 0;
        let error = mapping_file_key_in_mountinfo_metered_with(&file, &table, &mut budget, |_| {
            polls += 1;
            (polls == 1).then_some(crate::discovery::scan::SCAN_DEADLINE_REASON)
        })
        .unwrap_err();
        assert_eq!(error, crate::discovery::scan::SCAN_DEADLINE_REASON);
        assert_eq!(
            budget.work_units_count(),
            1 + 64,
            "fdinfo row plus the first 64-row stride: {}",
            budget.work_units_count()
        );
        assert_eq!(
            exact_rows_visited_for_test(),
            64,
            "only the finished stride is visited: {}",
            exact_rows_visited_for_test()
        );
    }

    /// INV-2 lookahead bound: an exhausted allowance refuses before
    /// scanning any row byte, not just before counting the visit. A
    /// 100 KiB first row with zero remaining units must scan zero
    /// bytes and zero terminators — the iterator lookahead that finds
    /// the row end is itself scan work.
    #[test]
    fn exact_mount_scan_zero_allowance_scans_no_row_bytes() {
        reset_exact_scan_counters_for_test();
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        let long_row = format!(
            "9000001 1 8:1 / /{} rw - ext4 /dev/decoy rw\n",
            "x".repeat(100_000)
        );
        let table = format!("{long_row}{}", mount_table_with_match_last(&mount_id, 2));
        let mut budget = CaptureWorkBudget::default();
        assert!(budget.charge(budget.work_ceiling()));
        assert!(budget.stopped_reason().is_none());
        let error =
            scan_mount_table_for_row_with(&table, &mount_id, &mut budget, |_| None).unwrap_err();
        assert_eq!(error, crate::discovery::scan::WORK_CEILING_REASON);
        assert_eq!(
            exact_rows_visited_for_test(),
            0,
            "no row visited without allowance: {}",
            exact_rows_visited_for_test()
        );
        assert_eq!(
            exact_bytes_scanned_for_test(),
            0,
            "no row byte scanned without allowance: {}",
            exact_bytes_scanned_for_test()
        );
        assert_eq!(
            exact_newlines_scanned_for_test(),
            0,
            "no terminator scanned without allowance: {}",
            exact_newlines_scanned_for_test()
        );
    }

    /// The scan seam counts every examined byte and terminator: two
    /// decoys plus the last-row match pin exact literals for rows,
    /// bytes, newlines, and charged units.
    #[test]
    fn exact_mount_scan_counts_scanned_bytes_and_terminators() {
        reset_exact_scan_counters_for_test();
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        let table = mount_table_with_match_last(&mount_id, 2);
        let mut budget = CaptureWorkBudget::default();
        let row = scan_mount_table_for_row_with(&table, &mount_id, &mut budget, |_| None)
            .expect("the last-row match must resolve")
            .expect("the match row is found");
        assert_eq!(
            row,
            format!("{mount_id} 1 9:9 / /target rw - ext4 /dev/target rw")
        );
        assert_eq!(
            exact_rows_visited_for_test(),
            3,
            "two decoys plus the match: {}",
            exact_rows_visited_for_test()
        );
        assert_eq!(
            exact_bytes_scanned_for_test(),
            table.len() as u64,
            "every table byte examined once: {}",
            exact_bytes_scanned_for_test()
        );
        assert_eq!(
            exact_newlines_scanned_for_test(),
            3,
            "every row terminator examined: {}",
            exact_newlines_scanned_for_test()
        );
        assert_eq!(budget.work_units_count(), 3);
    }

    /// Row shapes match `str::lines`: a CRLF terminator is consumed
    /// and stripped, so the returned match carries no carriage return
    /// and every consumed byte is counted exactly once.
    #[test]
    fn exact_mount_scan_strips_a_crlf_terminator() {
        reset_exact_scan_counters_for_test();
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        assert_ne!("9000001", mount_id, "decoys must not match the fd mount");
        let table = format!(
            "9000001 1 8:1 / /decoy rw - ext4 /dev/decoy rw\r\n{mount_id} 1 9:9 / /target rw - ext4 /dev/target rw\r\n"
        );
        let mut budget = CaptureWorkBudget::default();
        let row = scan_mount_table_for_row_with(&table, &mount_id, &mut budget, |_| None)
            .expect("the CRLF match must resolve")
            .expect("the match row is found");
        assert_eq!(
            row,
            format!("{mount_id} 1 9:9 / /target rw - ext4 /dev/target rw")
        );
        assert_eq!(exact_rows_visited_for_test(), 2);
        assert_eq!(exact_bytes_scanned_for_test(), table.len() as u64);
        assert_eq!(exact_newlines_scanned_for_test(), 2);
        assert_eq!(budget.work_units_count(), 2);
    }

    /// A final partial row without a terminator still resolves, and an
    /// empty table resolves nothing with no scan at all.
    #[test]
    fn exact_mount_scan_resolves_an_unterminated_final_row() {
        reset_exact_scan_counters_for_test();
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        assert_ne!("9000001", mount_id, "decoys must not match the fd mount");
        let table = format!(
            "9000001 1 8:1 / /decoy rw - ext4 /dev/decoy rw\n{mount_id} 1 9:9 / /target rw - ext4 /dev/target rw"
        );
        let mut budget = CaptureWorkBudget::default();
        let row = scan_mount_table_for_row_with(&table, &mount_id, &mut budget, |_| None)
            .expect("the unterminated match must resolve")
            .expect("the match row is found");
        assert_eq!(
            row,
            format!("{mount_id} 1 9:9 / /target rw - ext4 /dev/target rw")
        );
        assert_eq!(exact_rows_visited_for_test(), 2);
        assert_eq!(exact_bytes_scanned_for_test(), table.len() as u64);
        assert_eq!(exact_newlines_scanned_for_test(), 1);
        assert_eq!(budget.work_units_count(), 2);

        reset_exact_scan_counters_for_test();
        let mut budget = CaptureWorkBudget::default();
        assert_eq!(
            scan_mount_table_for_row_with("", &mount_id, &mut budget, |_| None).unwrap(),
            None
        );
        assert_eq!(exact_rows_visited_for_test(), 0);
        assert_eq!(exact_bytes_scanned_for_test(), 0);
        assert_eq!(exact_newlines_scanned_for_test(), 0);
        assert_eq!(budget.work_units_count(), 0);
    }

    /// INV-2 byte bound: one row credit must not cover a 100 KiB first
    /// row. A single matching row of 100 KiB with one unit left refuses
    /// after its first 8 KiB byte stride instead of scanning the whole
    /// row for one credit.
    #[test]
    fn exact_mount_scan_one_credit_refuses_a_100kib_first_row() {
        reset_exact_scan_counters_for_test();
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        let table = format!(
            "{mount_id} 1 9:9 / /{} rw - ext4 /dev/target rw\n",
            "x".repeat(100_000)
        );
        assert!(
            table.len() > 100_000,
            "the first row must exceed one byte stride by far: {}",
            table.len()
        );
        let mut budget = CaptureWorkBudget::default();
        assert!(budget.charge(budget.work_ceiling() - 1));
        let error =
            scan_mount_table_for_row_with(&table, &mount_id, &mut budget, |_| None).unwrap_err();
        assert_eq!(error, crate::discovery::scan::WORK_CEILING_REASON);
        assert_eq!(
            exact_rows_visited_for_test(),
            1,
            "the row credit is spent before its byte stride refuses: {}",
            exact_rows_visited_for_test()
        );
        assert_eq!(
            exact_bytes_scanned_for_test(),
            8 * 1024,
            "only the first byte stride is scanned on one credit: {}",
            exact_bytes_scanned_for_test()
        );
        assert_eq!(
            exact_newlines_scanned_for_test(),
            0,
            "the terminator past the stride is never reached: {}",
            exact_newlines_scanned_for_test()
        );
    }

    /// INV-2 stop bound inside a row: a stop landing during a long
    /// first row refuses instead of scanning the whole row between
    /// inter-stride polls. Tripping on the first poll must refuse a
    /// 100 KiB first-row match after at most one byte stride.
    #[test]
    fn exact_mount_scan_stop_during_long_first_row_refuses() {
        reset_exact_scan_counters_for_test();
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        let table = format!(
            "{mount_id} 1 9:9 / /{} rw - ext4 /dev/target rw\n",
            "x".repeat(100_000)
        );
        let mut budget = CaptureWorkBudget::default();
        let mut polls = 0;
        let error = scan_mount_table_for_row_with(&table, &mount_id, &mut budget, |_| {
            polls += 1;
            (polls == 1).then_some(crate::discovery::scan::SCAN_DEADLINE_REASON)
        })
        .unwrap_err();
        assert_eq!(error, crate::discovery::scan::SCAN_DEADLINE_REASON);
        assert_eq!(polls, 1, "the byte stride polls the stop: {polls}");
        assert_eq!(
            exact_bytes_scanned_for_test(),
            8 * 1024,
            "only the first byte stride is scanned before the stop: {}",
            exact_bytes_scanned_for_test()
        );
        assert_eq!(
            exact_newlines_scanned_for_test(),
            0,
            "the terminator past the stop is never reached: {}",
            exact_newlines_scanned_for_test()
        );
    }

    /// INV-2 byte-stride twins: a row totalling exactly 8 KiB scanned
    /// bytes charges its row credit only, while one byte more charges
    /// an additional byte credit with one stop poll. Sizes and totals
    /// are literals.
    #[test]
    fn exact_mount_scan_8kib_twins_charge_byte_strides() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        let prefix = format!("{mount_id} 1 9:9 / /");
        let suffix = " rw - ext4 /dev/target rw\n";
        for (total_want, units_want, polls_want) in [(8 * 1024, 1, 0), (8 * 1024 + 1, 2, 1)] {
            reset_exact_scan_counters_for_test();
            let fill = total_want - prefix.len() - suffix.len();
            let table = format!("{prefix}{}{suffix}", "x".repeat(fill));
            assert_eq!(table.len(), total_want, "total: {total_want}");
            let mut budget = CaptureWorkBudget::default();
            let mut polls = 0;
            let row = scan_mount_table_for_row_with(&table, &mount_id, &mut budget, |_| {
                polls += 1;
                None
            })
            .expect("the twin match must resolve")
            .expect("the twin row is found");
            assert_eq!(row, table.trim_end_matches('\n'), "total: {total_want}");
            assert_eq!(budget.work_units_count(), units_want, "total: {total_want}");
            assert_eq!(polls, polls_want, "total: {total_want}");
            assert_eq!(
                exact_bytes_scanned_for_test(),
                total_want as u64,
                "total: {total_want}"
            );
            assert_eq!(exact_newlines_scanned_for_test(), 1, "total: {total_want}");
        }
    }

    /// The shared parser receives a bounded row: a 100 KiB match still
    /// resolves to its device, but the delegate input is truncated to
    /// one byte stride so its whole-row re-read stays within its one
    /// credit.
    #[test]
    fn exact_mount_scan_delegate_receives_a_bounded_row() {
        reset_exact_scan_counters_for_test();
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        let table = format!(
            "{mount_id} 1 9:9 / /{} rw - ext4 /dev/target rw\n",
            "x".repeat(100_000)
        );
        let mut budget = CaptureWorkBudget::default();
        let key = mapping_file_key_in_mountinfo_metered_with(&file, &table, &mut budget, |_| None)
            .expect("the long match must resolve with ample budget");
        assert_eq!((key.device_major, key.device_minor), (9, 9));
        assert!(
            delegate_row_len_for_test() <= 8 * 1024,
            "the delegate input stays within one byte stride: {}",
            delegate_row_len_for_test()
        );
    }

    /// Healthy parity: the metered resolver agrees with the shared
    /// parser on an ordinary short-row table.
    #[test]
    fn exact_mount_scan_metered_matches_unmetered_on_healthy_table() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        let table = mount_table_with_match_last(&mount_id, 5);
        let mut budget = CaptureWorkBudget::default();
        let metered =
            mapping_file_key_in_mountinfo_metered_with(&file, &table, &mut budget, |_| None)
                .expect("the metered healthy table must resolve");
        let unmetered = mapping_file_key_in_mountinfo(&file, &table)
            .expect("the shared healthy table must resolve");
        assert_eq!(metered, unmetered);
    }

    /// Exhaustion through the threaded resolution path (not just the
    /// scan seam): the production caller charges its own budget, so a
    /// spent allowance refuses with the prefixed ceiling reason.
    #[test]
    fn threaded_mount_resolution_budget_exhaustion_refuses() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        let table = mount_table_with_match_last(&mount_id, 130);
        let mut budget = CaptureWorkBudget::default();
        assert!(budget.charge(budget.work_ceiling() - 70));
        let error = identity_of_in_mountinfo(&file, &table, &mut budget).unwrap_err();
        assert_eq!(
            error,
            format!(
                "mapping identity unavailable: {}",
                crate::discovery::scan::WORK_CEILING_REASON
            )
        );
    }

    #[test]
    fn a_gone_loader_keeps_the_observer_error() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let observer = mapping_file_key(&file).unwrap();
        let stale = "999999 1 8:1 / /other rw - ext4 /dev/other rw\n";
        let error = identity_with_loader_fallback(
            &file,
            Some(stale),
            Some(LoaderPid::dead_for_test(u32::MAX)),
            &mut CaptureWorkBudget::default(),
        )
        .expect_err("a loader that is already gone must still fail");
        assert_eq!(
            error,
            format!(
                "mapping identity unavailable: fd mount {} is missing from the mount table",
                observer.mount_id
            ),
            "a failed fallback keeps the first error text byte-for-byte"
        );
    }

    #[test]
    fn a_foreign_mount_id_without_a_loader_keeps_the_observer_error() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let observer = mapping_file_key(&file).unwrap();
        let stale = "999999 1 8:1 / /other rw - ext4 /dev/other rw\n";
        let error = identity_with_loader_fallback(
            &file,
            Some(stale),
            None,
            &mut CaptureWorkBudget::default(),
        )
        .expect_err("no loader pid means no fallback");
        assert_eq!(
            error,
            format!(
                "mapping identity unavailable: fd mount {} is missing from the mount table",
                observer.mount_id
            ),
            "operator pins keep today's error text byte-for-byte"
        );
    }

    #[test]
    fn a_loader_fallback_never_heals_another_error() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let observer = mapping_file_key(&file).unwrap();
        // The mount row is present but corrupt: no loader table can heal it.
        let corrupt = format!(
            "{} 1 not-a-device / /target rw - ext4 /dev/target rw\n",
            observer.mount_id
        );
        let error = identity_with_loader_fallback(
            &file,
            Some(&corrupt),
            Some(LoaderPid::for_self_for_test().expect("pin the live test process")),
            &mut CaptureWorkBudget::default(),
        )
        .expect_err("an invalid mount device must still fail");
        assert!(
            error.contains("invalid mount device"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn a_loader_table_read_is_budgeted() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let observer = mapping_file_key(&file).unwrap();
        let stale = "999999 1 8:1 / /other rw - ext4 /dev/other rw\n";
        let mut budget = CaptureWorkBudget::new(crate::discovery::scan::ScanLimits {
            per_object_bytes: 0,
            total_bytes: 0,
        });
        let error = identity_with_loader_fallback(
            &file,
            Some(stale),
            Some(LoaderPid::for_self_for_test().expect("pin the live test process")),
            &mut budget,
        )
        .expect_err("a stopped budget must refuse the loader read");
        assert_eq!(
            error,
            format!(
                "mapping identity unavailable: fd mount {} is missing from the mount table",
                observer.mount_id
            ),
            "a budgeted-out fallback keeps the first error text byte-for-byte"
        );
    }

    #[test]
    fn a_scan_object_changed_after_pinning_is_not_accepted() {
        use crate::discovery::scan::ScannedModule;
        use std::io::Write as _;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("changed-after-pin.so");
        std::fs::copy("/bin/sh", &path).unwrap();
        let file = open_object(&path).unwrap();
        let mapping = mapping_file_key(&file).unwrap();
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
        let module = ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: view.id(),
            mount_namespace: view.mount_namespace(),
            key: ObjectKey {
                device: Device {
                    major: mapping.device_major,
                    minor: mapping.device_minor,
                },
                inode: mapping.inode,
            },
            path: path.display().to_string(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: None,
            exports: Vec::new(),
            tables: Vec::new(),
            interfaces: Vec::new(),
        };
        let changed_path = path.clone();
        let _hook = BeforeHashHookGuard::install(move |_| {
            let mut changed = std::fs::OpenOptions::new()
                .append(true)
                .open(changed_path)
                .unwrap();
            changed.write_all(&[0]).unwrap();
        });

        let (pinned, skipped) = pin_scanned_view_objects(
            &view,
            std::slice::from_ref(&module),
            &mut CaptureWorkBudget::default(),
        )
        .unwrap();

        assert_eq!(pinned.pinned().count(), 0, "a changed hash has no pin");
        assert_eq!(skipped.len(), 1, "the changed object is reported once");
        assert_eq!(
            skipped[0].reason,
            "file changed while it was being identified - retry"
        );
    }

    #[test]
    fn a_deadline_expiring_at_the_actual_hash_gate_reads_no_object_bytes() {
        use crate::discovery::scan::SCAN_DEADLINE_REASON;
        use std::cell::Cell;
        use std::rc::Rc;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("deadline-at-hash.so");
        std::fs::copy("/bin/sh", &path).unwrap();
        let file = open_object(&path).unwrap();
        let mapping = mapping_file_key(&file).unwrap();
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
        let mut module = test_fixture::module(object_key(mapping));
        module.view = view.id();
        module.mount_namespace = view.mount_namespace();
        module.path = path.display().to_string();
        module.tables.clear();
        let before_hash = Rc::new(Cell::new(None));
        let observed = before_hash.clone();
        let _hook = BeforeHashHookGuard::install(move |budget| {
            observed.set(Some(budget.attempted_io_bytes()));
            budget.set_deadline(Some(0));
        });
        let mut budget = CaptureWorkBudget::default();
        let (pinned, skipped) =
            pin_scanned_view_objects(&view, std::slice::from_ref(&module), &mut budget).unwrap();
        let metadata_bytes = before_hash
            .get()
            .expect("the actual hash boundary was reached");
        assert!(
            metadata_bytes > 0,
            "mount identity was proved before cancellation"
        );
        assert_eq!(
            budget.attempted_io_bytes(),
            metadata_bytes,
            "no hash byte was read"
        );
        assert_eq!(budget.stopped_reason(), Some(SCAN_DEADLINE_REASON));
        assert_eq!(pinned.pinned().count(), 0);
        assert_eq!(skipped.len(), 1);
        // An expired per-tick deadline defers the pin (named cause,
        // pending retry on a fresh deadline) instead of refusing it: a
        // refusal would reject the key, nuking live views' verified
        // coverage for transient time pressure.
        assert_eq!(skipped[0].subject, PIN_WAIT_SUBJECT);
        assert!(
            skipped[0].reason.contains(SCAN_DEADLINE_REASON),
            "{skipped:?}"
        );
        assert!(
            skipped[0].reason.contains("waits for the next tick"),
            "{skipped:?}"
        );

        let (healthy, skipped) =
            pin_scanned_view_objects(&view, &[module], &mut CaptureWorkBudget::default()).unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(
            healthy.pinned().count(),
            1,
            "fresh healthy hashing still succeeds"
        );
    }

    #[test]
    fn identical_file_bytes_are_read_once_per_capture() {
        use crate::discovery::scan::ScannedModule;
        use std::io::Write as _;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cached-read.so");
        std::fs::copy("/bin/sh", &path).unwrap();
        let file = open_object(&path).unwrap();
        let file_len = file.metadata().unwrap().len();
        assert!(file_len > 0, "the fixture must have bytes worth caching");
        let mapping = mapping_file_key(&file).unwrap();
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
        let module = ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: view.id(),
            mount_namespace: view.mount_namespace(),
            key: ObjectKey {
                device: Device {
                    major: mapping.device_major,
                    minor: mapping.device_minor,
                },
                inode: mapping.inode,
            },
            path: path.display().to_string(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: None,
            exports: Vec::new(),
            tables: Vec::new(),
            interfaces: Vec::new(),
        };
        let mut budget = CaptureWorkBudget::default();

        // First pin reads the whole file (plus the mount table).
        let (pinned, skipped) =
            pin_scanned_view_objects(&view, std::slice::from_ref(&module), &mut budget).unwrap();
        assert_eq!(pinned.pinned().count(), 1);
        assert!(skipped.is_empty());
        let charged_first = budget.attempted_io_bytes();
        assert!(
            charged_first >= file_len,
            "first pin charges the file read: {charged_first} >= {file_len}"
        );

        // Repeat pin of the unchanged file: mount-table bytes only, no file re-read.
        let (pinned, skipped) =
            pin_scanned_view_objects(&view, std::slice::from_ref(&module), &mut budget).unwrap();
        assert_eq!(pinned.pinned().count(), 1);
        assert!(skipped.is_empty());
        let charged_second = budget.attempted_io_bytes() - charged_first;
        assert!(
            charged_second < file_len,
            "repeat pin must not re-read {file_len} file bytes (charged {charged_second})"
        );

        // A changed file (new size pin) is read and charged again.
        let mut changed = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        changed.write_all(&[0]).unwrap();
        drop(changed);
        let new_len = std::fs::metadata(&path).unwrap().len();
        assert_eq!(new_len, file_len + 1);
        let (pinned, skipped) =
            pin_scanned_view_objects(&view, std::slice::from_ref(&module), &mut budget).unwrap();
        assert_eq!(pinned.pinned().count(), 1);
        assert!(skipped.is_empty());
        let charged_third = budget.attempted_io_bytes() - charged_first - charged_second;
        assert!(
            charged_third >= new_len,
            "changed file is read again: {charged_third} >= {new_len}"
        );
    }

    #[test]
    fn same_size_content_rewrite_rotates_the_pin_and_rereads() {
        use crate::discovery::scan::ScannedModule;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("same-size.so");
        std::fs::copy("/bin/sh", &path).unwrap();
        let file = open_object(&path).unwrap();
        let file_len = file.metadata().unwrap().len();
        assert!(file_len > 0, "the fixture must have bytes worth caching");
        let mapping = mapping_file_key(&file).unwrap();
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
        let module = ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: view.id(),
            mount_namespace: view.mount_namespace(),
            key: ObjectKey {
                device: Device {
                    major: mapping.device_major,
                    minor: mapping.device_minor,
                },
                inode: mapping.inode,
            },
            path: path.display().to_string(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: None,
            exports: Vec::new(),
            tables: Vec::new(),
            interfaces: Vec::new(),
        };
        let mut budget = CaptureWorkBudget::default();

        let (pinned, skipped) =
            pin_scanned_view_objects(&view, std::slice::from_ref(&module), &mut budget).unwrap();
        assert_eq!(pinned.pinned().count(), 1);
        assert!(skipped.is_empty());
        let charged_first = budget.attempted_io_bytes();
        let old_pin = pin_of(&open_object(&path).unwrap()).unwrap();

        // Rewrite the content without changing the size: the pin must rotate
        // on ctime alone. The loop only absorbs coarse-timestamp filesystems;
        // a pin that ignored ctime would never rotate and still fail below.
        let mut bytes = std::fs::read(&path).unwrap();
        assert!(bytes.len() > 1024, "the fixture must cover both edits");
        let mut new_pin = None;
        for _ in 0..500 {
            bytes[64] = bytes[64].wrapping_add(1);
            bytes[1024] = bytes[1024].wrapping_add(1);
            std::fs::write(&path, &bytes).unwrap();
            let candidate = pin_of(&open_object(&path).unwrap()).unwrap();
            assert_eq!(candidate.size, file_len, "the rewrite keeps the size");
            if candidate != old_pin {
                new_pin = Some(candidate);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let new_pin = new_pin.expect("the same-size rewrite rotates the pin");
        assert_ne!(new_pin, old_pin);

        // The rescan accepts the rotated file and charges the re-read.
        let (pinned, skipped) =
            pin_scanned_view_objects(&view, std::slice::from_ref(&module), &mut budget).unwrap();
        assert_eq!(pinned.pinned().count(), 1);
        assert!(skipped.is_empty());
        let charged_second = budget.attempted_io_bytes() - charged_first;
        assert!(
            charged_second >= file_len,
            "rotated file is read again: {charged_second} >= {file_len}"
        );
    }

    #[test]
    fn borrowed_fd_pin_matches_file_pin() {
        // The witness finalize re-check stats a borrowed fd: the same
        // `(ino, size, ctime)` identity `pin_of` reads from the File.
        use std::os::unix::io::AsFd as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fd-pin.so");
        std::fs::write(&path, [0x7fu8, b'E', b'L', b'F']).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        assert_eq!(pin_of_fd(file.as_fd()).unwrap(), pin_of(&file).unwrap());
    }

    #[test]
    fn decoder_abi_mismatch_refuses_the_module_before_ownership() {
        let key = overlay(210);
        let mut scanned = module(key);
        scanned.decoder_abi = Some(ElfAbi::Ilp32);
        let mut pinned = view_pin(&scanned, 1, SHA, 1, false);
        own_all_raws(&mut pinned);

        let (bound, skipped) = bind_scanned_modules(&[scanned.clone()], &mut pinned);

        assert!(bound.is_empty());
        assert_eq!(skipped.len(), 1);
        assert_eq!(skipped[0].subject, scanned.path);
        assert!(skipped[0].reason.contains("decoder ABI disagrees"));
        assert!(pinned.ownership.is_empty(), "a refused decode owns nothing");
    }

    #[test]
    fn matching_ilp32_decoder_abi_binds_but_a_lp64_dependency_does_not() {
        let provider = overlay(211);
        let dependency = ObjectKey {
            inode: provider.inode + 1,
            ..provider
        };
        let mut scanned = module(provider);
        scanned.decoder_abi = Some(ElfAbi::Ilp32);
        scanned.tables[0].entries[0].object = dependency;

        let mut pinned = view_pin(&scanned, 1, SHA, 1, false);
        set_pin_abi(&mut pinned, provider, ElfAbi::Ilp32);
        let mut dependency_module = scanned.clone();
        dependency_module.key = dependency;
        let dependency_pins = view_pin(&dependency_module, 2, SHA, 1, false);
        assert!(pinned.absorb(dependency_pins).is_empty());
        own_all_raws(&mut pinned);

        set_pin_abi(&mut pinned, dependency, ElfAbi::Ilp32);
        let mut matching = pinned.clone();
        let (bound, skipped) = bind_scanned_modules(&[scanned.clone()], &mut matching);
        assert!(skipped.is_empty());
        assert_eq!(bound.len(), 1);
        assert_eq!(bound[0].scanned.tables[0].entries.len(), 1);
        assert_eq!(bound[0].entry_objects[0].len(), 1);
        let ownership = matching.ownership.values().next().unwrap();
        assert_eq!(ownership.tables.len(), 1);
        assert_eq!(ownership.targets.len(), 1);

        set_pin_abi(&mut pinned, dependency, ElfAbi::Lp64);
        let (bound, skipped) = bind_scanned_modules(&[scanned], &mut pinned);

        assert_eq!(bound.len(), 1, "matching ILP32 provider is retained");
        assert!(bound[0].scanned.tables[0].entries.is_empty());
        assert_eq!(skipped.len(), 1);
        assert!(skipped[0].reason.contains("different target ABI"));
        assert_eq!(pinned.ownership.values().next().unwrap().tables.len(), 1);
        assert!(pinned.ownership.values().next().unwrap().targets.is_empty());
    }

    #[test]
    fn retained_view_object_open_rejects_a_fifo_without_data_open() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt as _;

        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("interpreter");
        let fifo_name = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_name.as_ptr(), 0o600) }, 0);
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();

        let error = open_view_object(&view, &fifo, &mut CaptureWorkBudget::default())
            .expect_err("a FIFO is not a loader object");
        assert!(error.contains("not a regular file"), "{error}");
    }

    /// The same objects, opened on a real filesystem rather than through an overlay.
    fn image_pins(entries: &[(ObjectKey, &str, i64)]) -> PinnedObjects {
        pin_set(entries, false)
    }

    fn manifest_pins(key: ObjectKey, sha256: &str, ctime: i64) -> PinnedObjects {
        let mut pins = pin_set(&[(key, sha256, ctime)], true);
        let (raw, id) = pins.raw_to_id.pop_first().expect("one scan raw alias");
        assert!(raw.mount_namespace.is_some());
        let raw = RawObjectInstance::manifest(key, PATH.into()).expect("absolute manifest path");
        pins.by_id.get_mut(&id).expect("entry for raw alias").raw = raw.clone();
        pins.raw_to_id.insert(raw, id);
        pins
    }

    fn count_manifest_file() -> (
        tempfile::TempDir,
        PathBuf,
        Manifest,
        p11scope_manifest::identity::InspectedObject,
    ) {
        use std::io::Write as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("count-object.so");
        std::fs::copy("/bin/sh", &path).unwrap();
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(&vec![0u8; 1 << 20])
            .unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let mapping = mapping_file_key(&file).unwrap();
        let inspected = inspect_file_with_reader_exporting(
            &file,
            |file, bytes, offset| file.read_at(bytes, offset),
            &standard_function_names(),
        )
        .unwrap();
        let mut manifest = manifest_for(object_key(mapping));
        manifest.schema = p11scope_manifest::manifest::SCHEMA.into();
        manifest.module_path = path.to_str().unwrap().into();
        manifest.objects[0].path = manifest.module_path.clone();
        manifest.objects[0].identity = inspected.identity.clone();
        manifest.provenance_objects[0].path = manifest.module_path.clone();
        manifest.provenance_objects[0].identity = inspected.identity.clone();
        manifest.surfaces[0].functions[0].resolution = Resolution::NullPointer;
        assert!(validate_structure(&manifest).is_empty());
        (dir, path, manifest, inspected)
    }

    fn count_manifest_read_budget() -> CaptureWorkBudget {
        let bytes = std::fs::metadata("/proc/self/mountinfo")
            .unwrap()
            .len()
            .max(std::fs::read("/proc/self/mountinfo").unwrap().len() as u64)
            + (64 << 10);
        CaptureWorkBudget::new(crate::discovery::scan::ScanLimits {
            per_object_bytes: 8 << 20,
            total_bytes: bytes,
        })
    }

    fn cache_count_inspection(
        path: &Path,
        inspected: p11scope_manifest::identity::InspectedObject,
        budget: &mut CaptureWorkBudget,
    ) {
        let file = std::fs::File::open(path).unwrap();
        let key = object_key(mapping_file_key(&file).unwrap());
        let cache_key =
            InspectedFileKey::for_open_file(&file, key.device, key.inode, pin_of(&file).unwrap())
                .unwrap();
        assert!(budget.note_inspected_file(cache_key, inspected));
    }

    #[test]
    fn count_manifest_cold_identity_reads_obey_the_collection_allowance() {
        let (_dir, path, manifest, _) = count_manifest_file();
        let mut budget = count_manifest_read_budget();
        assert!(std::fs::metadata(path).unwrap().len() > budget.limits().total_bytes);
        let pinning =
            pin_count_manifest_objects_in_views_with_prior(&manifest, &[], &mut budget, 0, 0)
                .expect("a cold identity hash past the allowance gaps the object");
        assert_eq!(pinning.pins.pinned().count(), 0);
        assert_eq!(pinning.skipped.len(), 1);
        assert!(budget.attempted_io_bytes() <= budget.limits().total_bytes);
    }

    #[test]
    fn count_manifest_cache_hit_needs_no_second_whole_file_read() {
        let (_dir, path, manifest, inspected) = count_manifest_file();
        let mut budget = count_manifest_read_budget();
        cache_count_inspection(&path, inspected, &mut budget);
        let result =
            pin_count_manifest_objects_in_views_with_prior(&manifest, &[], &mut budget, 0, 0)
                .unwrap();
        assert!(result.stale.is_empty());
        assert_eq!(result.pins.pinned().count(), 1);
        assert!(budget.attempted_io_bytes() < std::fs::metadata(path).unwrap().len());
    }

    #[test]
    fn count_manifest_changed_file_revalidates_and_charges_the_new_bytes() {
        use std::io::Write as _;
        let (_dir, path, manifest, inspected) = count_manifest_file();
        let mut budget = CaptureWorkBudget::default();
        cache_count_inspection(&path, inspected, &mut budget);
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(&[1])
            .unwrap();
        let result =
            pin_count_manifest_objects_in_views_with_prior(&manifest, &[], &mut budget, 0, 0)
                .unwrap();
        assert_eq!(result.stale.len(), 1);
        assert_eq!(result.pins.pinned().count(), 0);
        assert!(
            budget.attempted_io_bytes() >= std::fs::metadata(path).unwrap().len(),
            "a changed pin must miss the inspection cache and pay for the fresh hash"
        );
    }

    #[test]
    fn manifest_pinning_with_prior_enforces_combined_object_cap() {
        // Packet 6.13 round-3 (re-audit finding 3, N+1): one real retained
        // pre-arm pin plus a 512-object manifest exceeds the shared
        // 512-object budget — the manifest side refuses with the combined
        // limit message, before opening anything.
        let dir = tempfile::tempdir().unwrap();
        let prearm_path = dir.path().join("prearm-real.so");
        std::fs::copy("/bin/sh", &prearm_path).unwrap();
        let prearm = pin_prearm_objects_in_views_with_budget(
            std::slice::from_ref(&prearm_path),
            &[],
            None,
            0,
            0,
            &mut CaptureWorkBudget::default(),
        )
        .expect("one real pre-arm pin");
        let prior_objects = prearm.pins.pinned().count();
        let prior_bytes = prearm.pins.pinned_object_bytes();
        assert_eq!(prior_objects, 1);

        let (_manifest_dir, _path, mut manifest, _) = count_manifest_file();
        let identity = manifest.objects[0].identity.clone();
        for id in 1..(MAX_OBJECTS as u32) {
            manifest.objects.push(ObjectRecord {
                id,
                path: format!("/nonexistent-613r3/obj-{id}"),
                identity: identity.clone(),
            });
        }
        assert_eq!(manifest.objects.len(), MAX_OBJECTS);
        assert!(
            validate_structure(&manifest).is_empty(),
            "the N+1 manifest is structurally valid, so only the budget can refuse it"
        );
        let result = pin_manifest_objects_deferred_in_views_with_prior(
            &manifest,
            &[],
            &mut CaptureWorkBudget::default(),
            prior_objects,
            prior_bytes,
        );
        assert!(
            result.is_err(),
            "1 retained + 512 manifest objects exceed the shared cap"
        );
        let error = result.unwrap_err();
        assert!(
            matches!(error, ManifestPinError::Fatal(_)),
            "a budget refusal is Fatal, not Invalid: {error:?}"
        );
        let limit = format!("{MAX_OBJECTS}-object limit");
        assert!(
            error
                .problems()
                .iter()
                .any(|problem| problem.contains(&limit)),
            "refusal names the combined object cap: {:?}",
            error.problems()
        );
    }

    #[test]
    fn manifest_pinning_with_prior_accepts_combined_object_boundary() {
        // Boundary twin: 511 already-retained objects plus one manifest
        // object sit exactly at the shared cap and pin; one more prior
        // refuses. The accept case guards against over-refusal.
        let (_dir, _path, manifest, _) = count_manifest_file();
        let pinning = pin_manifest_objects_deferred_in_views_with_prior(
            &manifest,
            &[],
            &mut CaptureWorkBudget::default(),
            MAX_OBJECTS - 1,
            0,
        )
        .expect("511 retained + 1 manifest object is exactly the cap");
        assert!(pinning.stale.is_empty());
        assert_eq!(pinning.pins.pinned().count(), 1);
        let result = pin_manifest_objects_deferred_in_views_with_prior(
            &manifest,
            &[],
            &mut CaptureWorkBudget::default(),
            MAX_OBJECTS,
            0,
        );
        assert!(
            result.is_err(),
            "512 retained + 1 manifest object exceed the shared cap"
        );
        let limit = format!("{MAX_OBJECTS}-object limit");
        assert!(
            result
                .unwrap_err()
                .problems()
                .iter()
                .any(|problem| problem.contains(&limit)),
            "refusal names the combined object cap"
        );
    }

    #[test]
    fn manifest_pinning_with_prior_enforces_combined_byte_cap() {
        // Byte twin: a manifest object pins exactly at the shared byte cap
        // and refuses one byte past it.
        let (_dir, path, manifest, _) = count_manifest_file();
        let size = std::fs::metadata(&path).unwrap().len();
        pin_manifest_objects_deferred_in_views_with_prior(
            &manifest,
            &[],
            &mut CaptureWorkBudget::default(),
            0,
            MAX_TOTAL_OBJECT_BYTES - size,
        )
        .expect("bytes exactly at the shared cap pin");
        let result = pin_manifest_objects_deferred_in_views_with_prior(
            &manifest,
            &[],
            &mut CaptureWorkBudget::default(),
            0,
            MAX_TOTAL_OBJECT_BYTES - size + 1,
        );
        let pinning = result.expect("one byte past the shared cap gaps the object");
        assert_eq!(pinning.pins.pinned().count(), 0);
        assert_eq!(pinning.skipped.len(), 1);
        let limit = format!("{MAX_TOTAL_OBJECT_BYTES}-byte limit");
        assert!(
            pinning
                .skipped
                .iter()
                .any(|skip| skip.reason.contains(&limit)),
            "gap names the combined byte cap"
        );
    }

    #[test]
    fn count_manifest_pinning_with_prior_enforces_combined_cap() {
        // The per-pass count reader charges the same shared budget: a full
        // retained set plus one count object refuses before any read.
        let (_dir, _path, manifest, _) = count_manifest_file();
        let result = pin_count_manifest_objects_in_views_with_prior(
            &manifest,
            &[],
            &mut CaptureWorkBudget::default(),
            MAX_OBJECTS,
            0,
        );
        assert!(
            result.is_err(),
            "512 retained + 1 count object exceed the shared cap"
        );
        let limit = format!("{MAX_OBJECTS}-object limit");
        assert!(
            result
                .unwrap_err()
                .problems()
                .iter()
                .any(|problem| problem.contains(&limit)),
            "refusal names the combined object cap"
        );
    }

    #[test]
    fn count_manifest_same_digest_other_file_cannot_reuse_the_inspection() {
        let (dir, path, mut manifest, inspected) = count_manifest_file();
        let other = dir.path().join("distinct.so");
        std::fs::copy(&path, &other).unwrap();
        let mut budget = count_manifest_read_budget();
        cache_count_inspection(&path, inspected, &mut budget);
        let key = object_key(mapping_file_key(&std::fs::File::open(&other).unwrap()).unwrap());
        manifest.module_path = other.to_str().unwrap().into();
        manifest.objects[0].path = manifest.module_path.clone();
        manifest.provenance_objects[0].path = manifest.module_path.clone();
        manifest.provenance_objects[0].device_major = key.device.major;
        manifest.provenance_objects[0].device_minor = key.device.minor;
        manifest.provenance_objects[0].inode = key.inode;
        let pinning =
            pin_count_manifest_objects_in_views_with_prior(&manifest, &[], &mut budget, 0, 0)
                .expect("a non-witnessed file gaps instead of reusing the inspection");
        assert_eq!(pinning.pins.pinned().count(), 0);
        assert_eq!(pinning.skipped.len(), 1);
    }

    #[test]
    #[ignore = "private count-manifest cache helper; invoked by count_manifest_full_and_tail_share_the_scan_inspection_cache"]
    fn count_manifest_actual_full_copy_and_tail_fit_the_cached_read_allowance() {
        let paths = [
            std::env::var("P11SCOPE_COUNT_MANIFEST_FULL")
                .expect("an actual full-copy helper manifest"),
            std::env::var("P11SCOPE_COUNT_MANIFEST_TAIL").expect("an actual tail helper manifest"),
        ];
        let manifests: Vec<_> = paths
            .iter()
            .map(|path| crate::discovery::engine::read_manifest_file(Path::new(path)).unwrap())
            .collect();
        let mut budget = count_manifest_read_budget();
        let mut held = Vec::new();
        let mut file_bytes = Vec::new();
        for (manifest, expected) in manifests.iter().zip([68, 32]) {
            assert!(validate_structure(manifest).is_empty());
            let targets: BTreeSet<_> = manifest
                .surfaces
                .iter()
                .flat_map(|surface| &surface.functions)
                .filter_map(|function| match function.resolution {
                    Resolution::Resolved {
                        object,
                        file_offset,
                    } => Some((object, file_offset)),
                    _ => None,
                })
                .collect();
            assert_eq!(targets.len(), expected);
            assert_eq!(manifest.objects.len(), 1);
            let path = Path::new(&manifest.module_path);
            let file = std::fs::File::open(path).unwrap();
            file_bytes.push(file.metadata().unwrap().len());
            let inspected = inspect_file_with_reader_exporting(
                &file,
                |file, bytes, offset| file.read_at(bytes, offset),
                &standard_function_names(),
            )
            .unwrap();
            assert_eq!(inspected.identity, manifest.objects[0].identity);
            assert_eq!(inspected.abi, ElfAbi::Lp64);
            cache_count_inspection(path, inspected, &mut budget);
            held.push(file);
        }
        assert!(file_bytes[0] > budget.limits().total_bytes);
        for manifest in &manifests {
            let result =
                pin_count_manifest_objects_in_views_with_prior(manifest, &[], &mut budget, 0, 0)
                    .unwrap();
            assert!(result.stale.is_empty());
            assert_eq!(result.pins.pinned().count(), 1);
            assert!(result.pins.check_unchanged().unwrap());
        }
        assert!(budget.attempted_io_bytes() < file_bytes[0]);
        println!(
            "COUNT_MANIFEST_INPUTS full_bytes={} tail_bytes={} count_pin_io={} allowance={}",
            file_bytes[0],
            file_bytes[1],
            budget.attempted_io_bytes(),
            budget.limits().total_bytes
        );
        drop(held);
    }

    fn manifest_for(key: ObjectKey) -> Manifest {
        let identity = ObjectIdentity {
            kind: IdentityKind::GnuBuildId,
            value: Some("fixture".into()),
            sha256: Some(SHA.repeat(8)),
            reusable: true,
            note: None,
        };
        Manifest {
            schema: "test".into(),
            module_path: PATH.into(),
            objects: vec![ObjectRecord {
                id: 0,
                path: PATH.into(),
                identity: identity.clone(),
            }],
            provenance_objects: vec![ProvenanceObject {
                path: PATH.into(),
                device_major: key.device.major,
                device_minor: key.device.minor,
                inode: key.inode,
                identity,
            }],
            interface_list: Acquisition::Absent,
            surfaces: vec![SurfaceRecord {
                source: SurfaceSource::LegacyFunctionList,
                acquisition: Acquisition::Ok,
                version: Some(Version {
                    major: 2,
                    minor: 40,
                }),
                walk: WalkOutcome::Full,
                functions: vec![FunctionRecord {
                    name: "C_Initialize".into(),
                    resolution: Resolution::Resolved {
                        object: 0,
                        file_offset: 0x1000,
                    },
                }],
            }],
            vendor_interfaces: vec![],
            alias_groups: vec![],
            selection_evidence: Default::default(),
            getters: Vec::new(),
        }
    }

    fn unavailable_pins(key: ObjectKey, views: &[u64]) -> (PinnedObjects, Vec<Skipped>) {
        let mut raw = image_pins(&[(key, "aaaaaaaa", 1)])
            .by_id
            .pop_first()
            .unwrap()
            .1
            .raw;
        let mut pins = PinnedObjects::empty();
        let mut skipped = Vec::new();
        for view in views {
            raw.mount_namespace = Some(MountNamespaceId {
                device: 1,
                inode: *view,
            });
            record_scanned_candidate(
                &mut pins,
                ProcessViewId(*view as u32),
                raw.clone(),
                Err(PinOutcome::Unproven {
                    cause: UnprovenCause::IdentityUnreadable,
                    reason: format!("/private/view-{view}.so: unavailable"),
                }),
                &mut skipped,
                true,
            );
        }
        (pins, skipped)
    }

    fn ambiguity_count(skipped: &[Skipped]) -> usize {
        skipped
            .iter()
            .filter(|skip| skip.reason.contains("physical identity is ambiguous"))
            .count()
    }

    #[test]
    fn fstatfs_failure_is_an_error_not_non_overlay() {
        let error = on_overlayfs(-1).expect_err("an invalid fd must not mean non-overlay");
        assert!(error.contains("fstatfs failed"), "{error}");
    }

    #[test]
    fn only_not_found_is_a_deferred_open_staleness() {
        assert_eq!(
            classify_locator_error(std::io::ErrorKind::NotFound),
            Some(ManifestStaleReason::OpenStale)
        );
        for fatal in [
            std::io::ErrorKind::PermissionDenied,
            std::io::ErrorKind::InvalidData,
            std::io::ErrorKind::OutOfMemory,
            std::io::ErrorKind::Other,
        ] {
            assert_eq!(classify_locator_error(fatal), None, "{fatal:?}");
        }
    }

    #[test]
    fn retained_mount_table_controls_manifest_mapping_identity() {
        let file = open_object(Path::new("/bin/sh")).unwrap();
        let observer =
            identity_of_manifest(&file, None, &mut CaptureWorkBudget::default()).unwrap();
        let target_major = observer.device_major.saturating_add(1);
        let target_minor = observer.device_minor.saturating_add(1);
        let target_mountinfo = format!(
            "{} 1 {target_major}:{target_minor} / /target rw - ext4 /dev/target rw\n",
            observer.mount_id
        );

        let retained = identity_of_manifest(
            &file,
            Some(&target_mountinfo),
            &mut CaptureWorkBudget::default(),
        )
        .unwrap();
        assert_eq!(retained.mount_id, observer.mount_id);
        assert_eq!(
            (retained.device_major, retained.device_minor),
            (target_major, target_minor),
            "manifest identity must use the retained view table, not observer mountinfo"
        );
        assert_eq!(retained.inode, observer.inode);
    }

    #[test]
    fn raw_grouping_normalizes_path_aliases_but_keeps_mount_namespaces_distinct() {
        let key = overlay(102);
        let mut plain = module(key);
        plain.path = "/usr/lib/softhsm/libsofthsm2.so".into();
        let mut alias = plain.clone();
        alias.path = "/usr/lib/./softhsm/../softhsm/libsofthsm2.so".into();
        assert_eq!(
            RawObjectInstance::scanned(&plain, key, &plain.path),
            RawObjectInstance::scanned(&alias, key, &alias.path)
        );

        alias.mount_namespace.inode += 1;
        assert_ne!(
            RawObjectInstance::scanned(&plain, key, &plain.path),
            RawObjectInstance::scanned(&alias, key, &alias.path)
        );
    }

    #[test]
    fn absorbing_same_open_file_once_rejected_as_incomparable_merges() {
        // Both fixtures open /dev/null: one kernel file seen through two mount
        // tables is the cross-namespace shape, so it merges. The genuine
        // collision assertions this test used to carry moved to
        // absorbing_same_key_distinct_files_still_rejects_the_collision_group.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let mut first = image_pins(&[(key, "aaaaaaaa", 1)]);
        let mut second = image_pins(&[(key, "aaaaaaaa", 1)]);
        second.by_id.values_mut().next().unwrap().mapping.mount_id += 1;

        let skipped = first.absorb(second);

        assert_eq!(first.pinned().count(), 1, "{skipped:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
    }

    #[test]
    fn absorbing_same_open_file_across_mount_namespaces_merges() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        // Two mount tables, one kernel file: each view opened the same path.
        let first_file = backing_file(&dir, "provider.so");
        let second_file = Arc::new(std::fs::File::open(dir.path().join("provider.so")).unwrap());
        let mut first = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut first, &first_file);
        let mut second = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut second, &second_file);
        second.by_id.values_mut().next().unwrap().mapping.mount_id += 1;

        let skipped = first.absorb(second);

        assert_eq!(first.pinned().count(), 1, "{skipped:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
    }

    /// A same-file merge preserves the dropped entry's pin-time maps
    /// rendering on the kept entry: one file in one mount renders one way,
    /// so the proof stays true for the kept fd and the split re-filing
    /// reads it there.
    #[test]
    fn absorbing_same_file_preserves_the_probed_maps_rendering() {
        use super::test_fixture::{PATH, SHA, manifest_pin, overlay, split_prearm_pin};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let mut kept = manifest_pin(fd_key, SHA, 1);
        let id = kept.id_for_manifest(fd_key, PATH).unwrap();
        assert!(
            !kept.object_matches_key(
                id,
                maps_key.device.major,
                maps_key.device.minor,
                maps_key.inode
            ),
            "no maps rendering before the merge"
        );
        let incoming = split_prearm_pin(fd_key, maps_key, SHA, 1);
        assert!(kept.absorb(incoming).is_empty());
        assert!(
            kept.object_matches_key(
                id,
                maps_key.device.major,
                maps_key.device.minor,
                maps_key.inode
            ),
            "the kept entry answers the proved maps rendering after the merge"
        );
    }

    /// A late same-file scan pin joins its split pre-arm object at absorb
    /// (run-tree learned shapes on pre-6.8 overlayfs): the pre-arm entry
    /// carries the pin-time maps proof, so the scan's maps key merges into
    /// the kept object instead of minting a second one — which re-keyed the
    /// provider mid-run, retired every attached slot and opened a ~1 s
    /// probe outage while workers kept calling.
    #[test]
    fn absorbing_split_scan_pin_merges_into_probed_prearm_object() {
        use super::test_fixture::{
            PATH, SHA, backing_file, overlay, reback, split_prearm_pin, split_scan_pin,
        };
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut kept = split_prearm_pin(fd_key, maps_key, SHA, 1);
        reback(&mut kept, &file);
        let id = kept
            .id_for_prearm(fd_key, PATH)
            .expect("pre-arm files under the fd key");
        let mut scan = split_scan_pin(maps_key, fd_key, SHA, 1);
        reback(&mut scan, &file);
        let skipped = kept.absorb(scan);
        assert!(
            skipped.is_empty(),
            "proved same-file merge files no skip: {skipped:?}"
        );
        assert_eq!(
            kept.pinned().count(),
            1,
            "one file stays one object across the split"
        );
        assert_eq!(
            kept.id_for_prearm(fd_key, PATH),
            Some(id),
            "the fd key still routes to the kept object"
        );
        assert!(
            kept.raw_keys_for(id).contains(&maps_key),
            "the maps domain resolves on the kept object"
        );
        assert_eq!(
            kept.summary(id).map(|pin| pin.key),
            Some(maps_key),
            "the entry re-keys with its raw: retargeting and merges read maps-canonical"
        );
    }

    /// Characterization twin: a different file under the same maps device
    /// keeps today's behavior — two objects, no join. The split merge must
    /// never fire on the device or the digest alone.
    #[test]
    fn absorbing_split_scan_pin_for_a_different_file_keeps_two_objects() {
        use super::test_fixture::{
            INODE, SHA, backing_file, overlay, reback, split_prearm_pin, split_scan_pin,
        };
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let other = backing_file(&dir, "other.so");
        let mut kept = split_prearm_pin(fd_key, maps_key, SHA, 1);
        reback(&mut kept, &file);
        // Same bytes, same maps device, but its own inode under both the
        // maps rendering and the opened fd.
        let other_inode = INODE + 1;
        let other_maps_key = p11scope_manifest::maps::ObjectKey {
            device: maps_key.device,
            inode: other_inode,
        };
        let other_fd_key = p11scope_manifest::maps::ObjectKey {
            device: fd_key.device,
            inode: other_inode,
        };
        let mut scan = split_scan_pin(other_maps_key, other_fd_key, SHA, 1);
        reback(&mut scan, &other);
        let skipped = kept.absorb(scan);
        assert!(
            skipped.is_empty(),
            "a clean split files no skip: {skipped:?}"
        );
        assert_eq!(
            kept.pinned().count(),
            2,
            "distinct files never join across the split"
        );
    }

    /// Guard twin (F1): same proved maps key, distinct file — the
    /// `ordinary_identity_equal` conjunct must refuse the join. Without it
    /// the arm would alias two overlay instances rendering one key.
    #[test]
    fn absorbing_split_scan_pin_with_same_maps_key_but_different_file_keeps_two_objects() {
        use super::test_fixture::{
            INODE, PATH, SHA, backing_file, overlay, reback, split_prearm_pin, split_scan_pin,
        };
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let other = backing_file(&dir, "other.so");
        let mut kept = split_prearm_pin(fd_key, maps_key, SHA, 1);
        reback(&mut kept, &file);
        let kept_id = kept
            .id_for_prearm(fd_key, PATH)
            .expect("pre-arm files under the fd key");
        // Same maps key as the kept proof, but a different kernel file
        // (own inode under the opened fd, same bytes).
        let other_fd_key = p11scope_manifest::maps::ObjectKey {
            device: fd_key.device,
            inode: INODE + 1,
        };
        let mut scan = split_scan_pin(maps_key, other_fd_key, SHA, 1);
        reback(&mut scan, &other);
        let skipped = kept.absorb(scan);
        assert!(
            skipped.is_empty(),
            "a clean split files no skip: {skipped:?}"
        );
        assert_eq!(
            kept.pinned().count(),
            2,
            "distinct files never join even under one proved maps key"
        );
        assert_eq!(
            kept.summary(kept_id).map(|pin| pin.key),
            Some(fd_key),
            "the kept entry stays fd-keyed when identity refuses"
        );
    }

    /// Guard twin: same proved maps key and same file, but a different
    /// digest — the digest conjunct must refuse the join.
    #[test]
    fn absorbing_split_scan_pin_with_same_maps_key_but_different_digest_keeps_two_objects() {
        use super::test_fixture::{
            PATH, SHA, backing_file, overlay, reback, split_prearm_pin, split_scan_pin,
        };
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut kept = split_prearm_pin(fd_key, maps_key, SHA, 1);
        reback(&mut kept, &file);
        let kept_id = kept
            .id_for_prearm(fd_key, PATH)
            .expect("pre-arm files under the fd key");
        let mut scan = split_scan_pin(maps_key, fd_key, "deadbeef", 1);
        reback(&mut scan, &file);
        let skipped = kept.absorb(scan);
        assert!(
            skipped.is_empty(),
            "a clean split files no skip: {skipped:?}"
        );
        assert_eq!(
            kept.pinned().count(),
            2,
            "a digest mismatch never joins even under one proved maps key"
        );
        assert_eq!(
            kept.summary(kept_id).map(|pin| pin.key),
            Some(fd_key),
            "the kept entry stays fd-keyed when the digest refuses"
        );
    }

    /// Guard twin: same proved maps key and same file, but a different pin
    /// (ctime) — the pin conjunct must refuse the join.
    #[test]
    fn absorbing_split_scan_pin_with_same_maps_key_but_different_pin_keeps_two_objects() {
        use super::test_fixture::{
            PATH, SHA, backing_file, overlay, reback, split_prearm_pin, split_scan_pin,
        };
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut kept = split_prearm_pin(fd_key, maps_key, SHA, 1);
        reback(&mut kept, &file);
        let kept_id = kept
            .id_for_prearm(fd_key, PATH)
            .expect("pre-arm files under the fd key");
        let mut scan = split_scan_pin(maps_key, fd_key, SHA, 2);
        reback(&mut scan, &file);
        let skipped = kept.absorb(scan);
        assert!(
            skipped.is_empty(),
            "a clean split files no skip: {skipped:?}"
        );
        assert_eq!(
            kept.pinned().count(),
            2,
            "a pin mismatch never joins even under one proved maps key"
        );
        assert_eq!(
            kept.summary(kept_id).map(|pin| pin.key),
            Some(fd_key),
            "the kept entry stays fd-keyed when the pin refuses"
        );
    }

    /// Guard twin: same proved maps key and same file, but a different
    /// held-fd device — the fd_dev conjunct must refuse the join.
    #[test]
    fn absorbing_split_scan_pin_with_same_maps_key_but_different_fd_dev_keeps_two_objects() {
        use super::test_fixture::{
            PATH, SHA, backing_file, overlay, reback, split_prearm_pin, split_scan_pin,
        };
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut kept = split_prearm_pin(fd_key, maps_key, SHA, 1);
        reback(&mut kept, &file);
        let kept_id = kept
            .id_for_prearm(fd_key, PATH)
            .expect("pre-arm files under the fd key");
        let mut scan = split_scan_pin(maps_key, fd_key, SHA, 1);
        reback(&mut scan, &file);
        for entry in scan.by_id.values_mut() {
            entry.fd_dev = entry.fd_dev.wrapping_add(1);
        }
        let skipped = kept.absorb(scan);
        assert!(
            skipped.is_empty(),
            "a clean split files no skip: {skipped:?}"
        );
        assert_eq!(
            kept.pinned().count(),
            2,
            "an fd_dev mismatch never joins even under one proved maps key"
        );
        assert_eq!(
            kept.summary(kept_id).map(|pin| pin.key),
            Some(fd_key),
            "the kept entry stays fd-keyed when fd_dev refuses"
        );
    }

    /// Ambiguity twin: two pre-arm entries proving the same maps key for
    /// the same file — the exactly-one-match arm must abstain and keep
    /// the split (fail closed), filing the scan as a third object.
    #[test]
    fn absorbing_split_scan_pin_with_two_matching_prearm_entries_keeps_split() {
        use super::test_fixture::{
            SHA, backing_file, overlay, reback, split_prearm_pin, split_scan_pin,
        };
        let fd_key = overlay(41);
        let other_fd_key = overlay(42);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut kept = split_prearm_pin(fd_key, maps_key, SHA, 1);
        reback(&mut kept, &file);
        let mut second = split_prearm_pin(other_fd_key, maps_key, SHA, 1);
        reback(&mut second, &file);
        // Same complete opened-file identity as the first pre-arm entry
        // (same mapping, pin, digest, device): both prove the maps key
        // for the scan, so the arm faces genuine ambiguity.
        for entry in second.by_id.values_mut() {
            entry.mapping.device_major = fd_key.device.major;
            entry.mapping.device_minor = fd_key.device.minor;
            entry.mapping.inode = fd_key.inode;
        }
        assert!(
            kept.absorb(second).is_empty(),
            "two fd keys file two pre-arm objects"
        );
        assert_eq!(kept.pinned().count(), 2, "two proved pre-arm entries");
        let mut scan = split_scan_pin(maps_key, fd_key, SHA, 1);
        reback(&mut scan, &file);
        let skipped = kept.absorb(scan);
        assert!(
            skipped.is_empty(),
            "ambiguity falls through to the split, filing no skip: {skipped:?}"
        );
        assert_eq!(
            kept.pinned().count(),
            3,
            "ambiguous proofs never join: the scan files beside both"
        );
    }

    /// Idempotency twin (B1): after the split merge, re-absorbing the
    /// same pre-arm pin and re-filing must leave one object with one
    /// pre-arm raw per path. Live learned staging re-absorbs pinned
    /// pre-arm pins on every candidate; a second pre-arm raw would make
    /// the refile refuse the repair.
    #[test]
    fn absorbing_split_merge_reabsorbs_prearm_idempotently() {
        use super::test_fixture::{
            PATH, SHA, backing_file, overlay, reback, split_prearm_pin, split_scan_pin,
        };
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut kept = split_prearm_pin(fd_key, maps_key, SHA, 1);
        reback(&mut kept, &file);
        let id = kept
            .id_for_prearm(fd_key, PATH)
            .expect("pre-arm files under the fd key");
        let mut scan = split_scan_pin(maps_key, fd_key, SHA, 1);
        reback(&mut scan, &file);
        assert!(kept.absorb(scan).is_empty());
        assert_eq!(kept.pinned().count(), 1, "the split merges once");
        let prearm_count = kept
            .raw_to_id
            .iter()
            .filter(|(raw, _)| raw.mount_namespace.is_none() && raw.prearm && raw.path == PATH)
            .count();
        assert_eq!(prearm_count, 1, "one pre-arm raw per path after the merge");
        let mut again = split_prearm_pin(fd_key, maps_key, SHA, 1);
        reback(&mut again, &file);
        let _ = kept.absorb(again);
        kept.refile_split_prearm_alias(PATH);
        assert_eq!(
            kept.pinned().count(),
            1,
            "re-absorb plus refile stays one object"
        );
        assert_eq!(
            kept.id_for_prearm(fd_key, PATH),
            Some(id),
            "the fd key still routes to the kept object"
        );
    }

    /// The runtime post-rekey split shape without merging: the scan pin
    /// files first, then the fd-keyed pre-arm pin files beside it (a
    /// late learned staging after the live object re-keyed
    /// maps-canonical). Returns the pins plus the scan object's id.
    fn unmerged_split_pair(
        fd_key: ObjectKey,
        maps_key: ObjectKey,
        prearm_file: &std::sync::Arc<std::fs::File>,
        scan_file: &std::sync::Arc<std::fs::File>,
    ) -> (PinnedObjects, PinnedObjectId) {
        use super::test_fixture::{SHA, reback, split_prearm_pin, split_scan_pin};
        let mut scan = split_scan_pin(maps_key, fd_key, SHA, 1);
        reback(&mut scan, scan_file);
        let mut pins = PinnedObjects::empty();
        assert!(pins.absorb(scan).is_empty());
        let mut prearm = split_prearm_pin(fd_key, maps_key, SHA, 1);
        reback(&mut prearm, prearm_file);
        assert!(pins.absorb(prearm).is_empty());
        assert_eq!(pins.pinned().count(), 2, "the split files two objects");
        let scan_id = pins
            .pinned()
            .find(|pin| pin.key == maps_key)
            .expect("the scan object files under the maps key")
            .id;
        (pins, scan_id)
    }

    /// A learned note under the fd key joins its planned same-file scan
    /// object across the overlay split (the pre-6.8 ghost row): the
    /// pin-time self-mapping proof plus complete opened-file identity
    /// resolve it to the planned object.
    #[test]
    fn split_note_resolves_to_planned_same_file_object() {
        use super::test_fixture::{backing_file, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (pins, scan_id) = unmerged_split_pair(fd_key, maps_key, &file, &file);
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[scan_id]),
            Some(scan_id),
            "the fd-keyed note resolves to the planned scan object"
        );
    }

    /// Characterization twin: a note for a genuinely different file
    /// (own keys under both domains) never resolves to the planned
    /// object — it keeps its own terminal row, in both directions.
    #[test]
    fn split_note_for_a_distinct_file_resolves_to_nothing() {
        use super::test_fixture::{INODE, backing_file, overlay};
        use p11scope_manifest::maps::ObjectKey;
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let other = backing_file(&dir, "other.so");
        let (mut pins, _) = unmerged_split_pair(fd_key, maps_key, &file, &file);
        let other_inode = INODE + 1;
        let other_fd_key = ObjectKey {
            device: fd_key.device,
            inode: other_inode,
        };
        let other_maps_key = ObjectKey {
            device: maps_key.device,
            inode: other_inode,
        };
        let (other_pins, _) = unmerged_split_pair(other_fd_key, other_maps_key, &other, &other);
        assert!(pins.absorb(other_pins).is_empty());
        assert_eq!(pins.pinned().count(), 4, "two files stay four objects");
        let scan_id = pins
            .pinned()
            .find(|pin| pin.key == maps_key)
            .expect("file A's scan object")
            .id;
        let other_scan_id = pins
            .pinned()
            .find(|pin| pin.key == other_maps_key)
            .expect("file B's scan object")
            .id;
        assert_eq!(
            pins.resolve_split_note_target(other_fd_key, &[scan_id]),
            None,
            "the other file's note never resolves to this plan"
        );
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[other_scan_id]),
            None,
            "this file's note never resolves to the other plan"
        );
    }

    /// Guard twin (btrfs shape): same proved maps key, same inode
    /// number and bytes, but a different held-fd device — the identity
    /// conjuncts must refuse the join, so the note keeps its own row.
    #[test]
    fn split_note_with_same_maps_key_but_different_file_resolves_to_nothing() {
        use super::test_fixture::{SHA, backing_file, overlay, reback, split_prearm_pin};
        let fd_key = overlay(41);
        let other_fd_key = overlay(42);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let other = backing_file(&dir, "other.so");
        let (mut pins, scan_id) = unmerged_split_pair(fd_key, maps_key, &file, &file);
        let mut foreign = split_prearm_pin(other_fd_key, maps_key, SHA, 1);
        reback(&mut foreign, &other);
        for entry in foreign.by_id.values_mut() {
            entry.fd_dev = entry.fd_dev.wrapping_add(1);
        }
        assert!(pins.absorb(foreign).is_empty());
        assert_eq!(
            pins.resolve_split_note_target(other_fd_key, &[scan_id]),
            None,
            "a different file never resolves even under one proved maps key"
        );
    }

    /// Without the pin-time self-mapping proof there is no split to
    /// resolve: the note keeps its own row (fail closed).
    #[test]
    fn split_note_without_pintime_proof_resolves_to_nothing() {
        use super::test_fixture::{SHA, backing_file, overlay, prearm_pin, reback, split_scan_pin};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut scan = split_scan_pin(maps_key, fd_key, SHA, 1);
        reback(&mut scan, &file);
        let mut pins = PinnedObjects::empty();
        assert!(pins.absorb(scan).is_empty());
        let mut prearm = prearm_pin(fd_key, SHA, 1);
        reback(&mut prearm, &file);
        assert!(pins.absorb(prearm).is_empty());
        assert_eq!(pins.pinned().count(), 2, "the split files two objects");
        let scan_id = pins
            .pinned()
            .find(|pin| pin.key == maps_key)
            .expect("the scan object")
            .id;
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[scan_id]),
            None,
            "an unproven note never resolves"
        );
    }

    /// The identity delegation: same proved maps key and same file
    /// shape, but a different digest — the digest conjunct must refuse
    /// the join, so the note keeps its own row.
    #[test]
    fn split_note_with_digest_mismatch_resolves_to_nothing() {
        use super::test_fixture::{backing_file, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, scan_id) = unmerged_split_pair(fd_key, maps_key, &file, &file);
        pins.by_id.get_mut(&scan_id).expect("scan entry").sha256 = "deadbeef".into();
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[scan_id]),
            None,
            "a digest mismatch never resolves"
        );
    }

    /// Ambiguity twin: two planned scan objects proving the same maps
    /// key with the same identity (filed by hand — the absorb would
    /// merge them) — the exactly-one-match arm must abstain (fail
    /// closed). Unplanned twins never count: with one planned object
    /// the same pins resolve.
    #[test]
    fn split_note_with_two_matching_targets_resolves_to_nothing() {
        use super::test_fixture::{SHA, backing_file, overlay, reback, split_scan_pin};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, scan_id) = unmerged_split_pair(fd_key, maps_key, &file, &file);
        let mut twin = split_scan_pin(maps_key, fd_key, SHA, 1);
        reback(&mut twin, &file);
        let (_, entry) = twin.by_id.pop_first().unwrap();
        let raw = entry.raw.clone();
        let twin_id = PinnedObjectId(pins.next_id);
        pins.next_id = pins.next_id.checked_add(1).expect("test id space");
        pins.by_id.insert(twin_id, entry);
        pins.raw_to_id.insert(raw, twin_id);
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[scan_id, twin_id]),
            None,
            "ambiguous targets never resolve"
        );
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[scan_id]),
            Some(scan_id),
            "one planned target resolves; the unplanned twin never counts"
        );
    }

    /// A planned target across a heuristic collapse never resolves:
    /// the collapse proves no physical identity, so the note keeps
    /// its own row (fail closed).
    #[test]
    fn split_note_to_a_collapsed_target_resolves_to_nothing() {
        use super::test_fixture::{backing_file, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, scan_id) = unmerged_split_pair(fd_key, maps_key, &file, &file);
        pins.by_id.get_mut(&scan_id).expect("scan entry").collapsed = true;
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[scan_id]),
            None,
            "a collapsed target never resolves"
        );
    }

    /// A collapsed note pin never resolves either (same fail-closed
    /// rule on the candidate side).
    #[test]
    fn split_note_from_a_collapsed_pin_resolves_to_nothing() {
        use super::test_fixture::{backing_file, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, scan_id) = unmerged_split_pair(fd_key, maps_key, &file, &file);
        let fd_id = pins
            .pinned()
            .find(|pin| pin.key == fd_key)
            .expect("the fd object")
            .id;
        pins.by_id.get_mut(&fd_id).expect("fd entry").collapsed = true;
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[scan_id]),
            None,
            "a collapsed pin never resolves"
        );
    }

    /// Key-filter twin: identical opened-file identity (through
    /// honestly-unknown mount ids) but a maps key that misses the
    /// proved rendering — the key filter must refuse the join, so the
    /// note keeps its own row. (The stray's raw steals the fd filing
    /// in the raw map, so the stray is the unique owner and only the
    /// key filter stands between it and the join.)
    #[test]
    fn split_note_with_identity_but_key_miss_resolves_to_nothing() {
        use super::test_fixture::{SHA, backing_file, overlay, reback, split_prearm_pin};
        use p11scope_manifest::identity::MappingFileKey;
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, scan_id) = unmerged_split_pair(fd_key, maps_key, &file, &file);
        for entry in pins.by_id.values_mut() {
            entry.mapping.mount_id = 0;
            entry.probed_maps_key = None;
        }
        let mut stray = split_prearm_pin(fd_key, maps_key, SHA, 1);
        reback(&mut stray, &file);
        for entry in stray.by_id.values_mut() {
            entry.mapping = MappingFileKey {
                mount_id: 0,
                device_major: fd_key.device.major,
                device_minor: fd_key.device.minor,
                inode: fd_key.inode,
            };
            entry.probed_maps_key = Some(overlay(22));
        }
        let (_, entry) = stray.by_id.pop_first().unwrap();
        let raw = entry.raw.clone();
        let stray_id = PinnedObjectId(pins.next_id);
        pins.next_id = pins.next_id.checked_add(1).expect("test id space");
        pins.by_id.insert(stray_id, entry);
        pins.raw_to_id.insert(raw, stray_id);
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[scan_id]),
            None,
            "a proved rendering that misses the target key never resolves"
        );
    }

    /// An unproven pin never resolves even to an fd-keyed planned
    /// target it is otherwise identical to: without the pin-time
    /// proof there is no split to cross (fail closed). Exact matching
    /// catches this shape in production before the resolver runs; the
    /// resolver still refuses it alone.
    #[test]
    fn split_note_without_proof_never_resolves_to_an_fd_keyed_target() {
        use super::test_fixture::{backing_file, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, _) = unmerged_split_pair(fd_key, maps_key, &file, &file);
        let fd_id = pins
            .pinned()
            .find(|pin| pin.key == fd_key)
            .expect("the fd object")
            .id;
        pins.by_id
            .get_mut(&fd_id)
            .expect("fd entry")
            .probed_maps_key = None;
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[fd_id]),
            None,
            "an unproven pin never resolves, whatever the target"
        );
    }

    /// A note key under proven collision never resolves: the key is
    /// poisoned (two proven entries contradicted under it), so the
    /// note keeps its own row even beside a valid pin and target.
    #[test]
    fn split_note_under_proven_collision_resolves_to_nothing() {
        use super::test_fixture::{backing_file, overlay, prearm_pin, reback};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, scan_id) = unmerged_split_pair(fd_key, maps_key, &file, &file);
        let mut divergent = prearm_pin(fd_key, "deadbeef", 1);
        reback(&mut divergent, &file);
        let _ = pins.absorb(divergent);
        assert!(
            pins.rejected_keys.contains(&fd_key),
            "setup: the divergent pin poisons the fd key"
        );
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[scan_id]),
            None,
            "a poisoned key never resolves"
        );
    }

    /// The rejection guard itself: a rejected note key with live
    /// entries still filed under it (a planning-scratch routing mark
    /// surviving onto a live set) never resolves, even though a pin
    /// and a target would otherwise match.
    #[test]
    fn split_note_with_rejected_key_but_live_entries_resolves_to_nothing() {
        use super::test_fixture::{backing_file, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, scan_id) = unmerged_split_pair(fd_key, maps_key, &file, &file);
        pins.rejected_keys.insert(fd_key);
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[scan_id]),
            None,
            "a rejected key never resolves while entries live under it"
        );
    }

    /// The merged/re-keyed split shape: the pre-arm pin files first and
    /// the scan pin merges into it, so one object files under the maps
    /// key and retains the fd key as its pre-arm alias. Returns the pins
    /// plus the merged object's id.
    fn merged_split_pair(
        fd_key: ObjectKey,
        maps_key: ObjectKey,
        file: &std::sync::Arc<std::fs::File>,
    ) -> (PinnedObjects, PinnedObjectId) {
        use super::test_fixture::{SHA, reback, split_prearm_pin, split_scan_pin};
        let mut pins = split_prearm_pin(fd_key, maps_key, SHA, 1);
        reback(&mut pins, file);
        let mut scan = split_scan_pin(maps_key, fd_key, SHA, 1);
        reback(&mut scan, file);
        assert!(pins.absorb(scan).is_empty());
        assert_eq!(pins.pinned().count(), 1, "the split merges once");
        let merged_id = pins.pinned().next().expect("the merged object").id;
        assert_eq!(
            pins.pinned().next().expect("the merged object").key,
            maps_key,
            "the merged entry re-keys maps-canonical"
        );
        (pins, merged_id)
    }

    /// The refiled split shape: the scan pin files first, the fd-keyed
    /// pre-arm pin files beside it, then the live refile moves the fd
    /// alias onto the scan object and retires the emptied fd entry.
    /// Returns the pins plus the scan object's id.
    fn refiled_split_pair(
        fd_key: ObjectKey,
        maps_key: ObjectKey,
        file: &std::sync::Arc<std::fs::File>,
    ) -> (PinnedObjects, PinnedObjectId) {
        use super::test_fixture::PATH;
        let (mut pins, scan_id) = unmerged_split_pair(fd_key, maps_key, file, file);
        pins.refile_split_prearm_alias(PATH);
        assert_eq!(
            pins.pinned().count(),
            1,
            "the refile joins and retires the fd entry"
        );
        let survivor = pins.pinned().next().expect("the joined object").id;
        assert_eq!(survivor, scan_id, "the scan object keeps the alias");
        assert_eq!(
            pins.id_for_prearm(fd_key, PATH),
            Some(scan_id),
            "the fd alias routes to the scan object"
        );
        (pins, scan_id)
    }

    /// A learned note under the fd key joins its planned same-file
    /// object after the absorb merged and re-keyed it: the join follows
    /// the fd alias through the identity owner instead of requiring a
    /// canonical fd pin.
    #[test]
    fn split_note_resolves_through_a_merged_rekeyed_object() {
        use super::test_fixture::{backing_file, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (pins, merged_id) = merged_split_pair(fd_key, maps_key, &file);
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[merged_id]),
            Some(merged_id),
            "the fd-keyed note resolves to the merged object"
        );
    }

    /// A learned note under the fd key joins its planned same-file
    /// object after the live refile moved the fd alias onto the scan
    /// object and retired the fd entry: no fd pin remains, only the
    /// alias record on the planned object.
    #[test]
    fn split_note_resolves_through_a_refiled_alias_after_retire() {
        use super::test_fixture::{backing_file, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (pins, scan_id) = refiled_split_pair(fd_key, maps_key, &file);
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[scan_id]),
            Some(scan_id),
            "the fd-keyed note resolves through the retained alias"
        );
    }

    /// Witness context never vetoes a same-file alias join: a merged
    /// object the witness marked pre-copy-up still resolves its fd
    /// note (the flag is proven context on the same open file, and
    /// pre-marked twins fail closed through ambiguity instead).
    #[test]
    fn split_note_resolves_through_a_pre_marked_merged_object() {
        use super::test_fixture::{backing_file, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, merged_id) = merged_split_pair(fd_key, maps_key, &file);
        pins.by_id
            .get_mut(&merged_id)
            .expect("merged entry")
            .pre_copy_up = true;
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[merged_id]),
            Some(merged_id),
            "a pre mark never vetoes a same-file alias join"
        );
    }

    /// A note key nothing files resolves to nothing (the empty-owner
    /// arm): without an identity owner there is no join target.
    #[test]
    fn split_note_with_unfiled_key_resolves_to_nothing() {
        use super::test_fixture::{backing_file, overlay};
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (pins, scan_id) = unmerged_split_pair(overlay(41), maps_key, &file, &file);
        assert_eq!(
            pins.resolve_split_note_target(overlay(99), &[scan_id]),
            None,
            "an unfiled key never resolves"
        );
    }

    /// Key-filter twin with a unique owner: same proved shape and full
    /// identity, but the proof names a maps key no planned object
    /// answers — the key filter must refuse the join.
    #[test]
    fn split_note_with_unique_owner_but_key_miss_resolves_to_nothing() {
        use super::test_fixture::{SHA, backing_file, overlay, reback, split_prearm_pin};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, scan_id) = unmerged_split_pair(fd_key, maps_key, &file, &file);
        for entry in pins.by_id.values_mut() {
            entry.mapping.mount_id = 0;
            entry.probed_maps_key = None;
        }
        let mut stray = split_prearm_pin(fd_key, maps_key, SHA, 1);
        reback(&mut stray, &file);
        for entry in stray.by_id.values_mut() {
            entry.mapping.mount_id = 0;
            entry.probed_maps_key = Some(overlay(22));
        }
        let (_, entry) = stray.by_id.pop_first().unwrap();
        let raw = entry.raw.clone();
        let stray_id = PinnedObjectId(pins.next_id);
        pins.next_id = pins.next_id.checked_add(1).expect("test id space");
        pins.by_id.insert(stray_id, entry);
        pins.raw_to_id.insert(raw, stray_id);
        let orig_id = pins
            .pinned()
            .find(|pin| pin.key == fd_key && pin.id != stray_id)
            .expect("the original fd entry")
            .id;
        pins.by_id.remove(&orig_id);
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[scan_id]),
            None,
            "a proved rendering that misses the target key never resolves"
        );
    }

    /// A collapsed alias owner never routes a note: heuristic joins
    /// prove no physical identity, so the note keeps its own record.
    #[test]
    fn split_note_through_a_collapsed_merged_object_resolves_to_nothing() {
        use super::test_fixture::{backing_file, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, merged_id) = merged_split_pair(fd_key, maps_key, &file);
        pins.by_id
            .get_mut(&merged_id)
            .expect("merged entry")
            .collapsed = true;
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[merged_id]),
            None,
            "a collapsed owner never routes"
        );
    }

    /// A dangling alias filing (index corruption, impossible through
    /// paired removals) never vetoes the live owner: the join follows
    /// the live pin and ignores the dangling raw.
    #[test]
    fn split_note_ignores_a_dangling_alias_filing() {
        use super::test_fixture::{backing_file, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, scan_id) = unmerged_split_pair(fd_key, maps_key, &file, &file);
        // A corrupt map entry: a distinct raw spelling (different path,
        // same key — a hardlink-shaped second sighting) cross-linked at an
        // id the entry table never minted. It keys separately from the live
        // owner, so it must neither veto nor steal the healthy owner.
        let mut other = split_prearm_pin(fd_key, fd_key, SHA, 1);
        repath_single_pin(&mut other, "/lib/x86_64-linux-gnu/relocated-provider.so");
        let stray = other
            .raw_to_id
            .keys()
            .find(|raw| raw.key == fd_key)
            .expect("the forged raw")
            .clone();
        pins.raw_to_id.insert(stray, PinnedObjectId(424242));
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[scan_id]),
            Some(scan_id),
            "a dangling filing never vetoes the live owner"
        );
    }

    /// An alias owner outside the plan never resolves: the join needs
    /// a planned target, so the note keeps its own record.
    #[test]
    fn split_note_through_an_unplanned_alias_owner_resolves_to_nothing() {
        use super::test_fixture::{backing_file, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (pins, _) = refiled_split_pair(fd_key, maps_key, &file);
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[PinnedObjectId(424243)]),
            None,
            "an unplanned alias owner never resolves"
        );
    }

    /// Witness-divergent twins under one note key refuse the join: the
    /// plain and pre observations prove different files share the key,
    /// so neither routes the note alone.
    #[test]
    fn split_note_with_divergent_twins_under_one_key_resolves_to_nothing() {
        use super::test_fixture::{
            backing_file, mark_pre_copy_up, overlay, reback, split_prearm_pin,
        };
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let other = backing_file(&dir, "other.so");
        let (mut pins, scan_id) = unmerged_split_pair(fd_key, maps_key, &file, &file);
        let mut twin = split_prearm_pin(fd_key, maps_key, "deadbeef", 1);
        reback(&mut twin, &other);
        mark_pre_copy_up(&mut twin);
        assert!(pins.absorb(twin).is_empty());
        assert_eq!(
            pins.pinned().count(),
            3,
            "the divergent twin pair-files beside the plain pin"
        );
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[scan_id]),
            None,
            "divergent twins never resolve alone"
        );
    }

    /// Same-file second spelling: the merged split object plus a late
    /// same-file pin filed under a symlinked path spelling absorbs, and
    /// the note still joins the merged object — owners are one identity
    /// under two spellings, never ambiguity.
    #[test]
    fn split_note_with_same_file_second_spelling_pin_resolves_to_merged_object() {
        use super::test_fixture::{backing_file, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, merged_id) = merged_split_pair(fd_key, maps_key, &file);
        let mut late = split_prearm_pin(fd_key, maps_key, SHA, 1);
        reback(&mut late, &file);
        repath_single_pin(&mut late, "/lib/x86_64-linux-gnu/libsofthsm2.so");
        assert!(pins.absorb(late).is_empty());
        assert_eq!(
            pins.pinned().count(),
            2,
            "the second spelling pair-files beside the merged object"
        );
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[merged_id]),
            Some(merged_id),
            "same-file owners under two spellings still join"
        );
    }

    /// Divergent second spelling: the merged split object plus a late
    /// pin under another spelling for a DIFFERENT file never joins —
    /// two identities under one key stay refused.
    #[test]
    fn split_note_with_divergent_second_spelling_pin_resolves_to_nothing() {
        use super::test_fixture::{
            backing_file, mark_pre_copy_up, overlay, reback, repath_single_pin, split_prearm_pin,
        };
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let other = backing_file(&dir, "other.so");
        let (mut pins, merged_id) = merged_split_pair(fd_key, maps_key, &file);
        let mut late = split_prearm_pin(fd_key, maps_key, "deadbeef", 1);
        reback(&mut late, &other);
        repath_single_pin(&mut late, "/lib/x86_64-linux-gnu/libsofthsm2.so");
        mark_pre_copy_up(&mut late);
        assert!(pins.absorb(late).is_empty());
        assert_eq!(
            pins.pinned().count(),
            2,
            "the divergent spelling pair-files beside the merged object"
        );
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[merged_id]),
            None,
            "divergent identities under two spellings never resolve"
        );
    }

    /// Representation for a same-file second spelling: one identity
    /// under two spellings renders the canonical spelling's details,
    /// never ambiguity.
    #[test]
    fn note_representation_for_same_file_second_spelling_is_detailed() {
        use super::test_fixture::{SHA, backing_file, overlay, reback, repath_single_pin};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, _) = merged_split_pair(fd_key, maps_key, &file);
        let mut late = split_prearm_pin(fd_key, maps_key, SHA, 1);
        reback(&mut late, &file);
        repath_single_pin(&mut late, "/lib/x86_64-linux-gnu/libsofthsm2.so");
        assert!(pins.absorb(late).is_empty());
        match pins.note_representation(fd_key) {
            super::NoteRepresentation::Detailed(pin) => {
                assert_eq!(
                    pin.path, "/lib/x86_64-linux-gnu/libsofthsm2.so",
                    "the canonical spelling renders"
                );
                assert_eq!(pin.sha256, SHA, "the shared digest renders");
            }
            other => panic!("one identity never reports ambiguity, got {other:?}"),
        }
    }

    /// An exact-key note joins its unique planned canonical owner: the
    /// adopted key's own object, no split to cross.
    #[test]
    fn exact_note_resolves_to_unique_planned_canonical_owner() {
        use super::test_fixture::{backing_file, overlay};
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (pins, scan_id) = unmerged_split_pair(overlay(41), maps_key, &file, &file);
        assert_eq!(
            pins.resolve_exact_note_target(maps_key, &[scan_id]),
            Some(scan_id),
            "the adopted key joins its canonical owner"
        );
    }

    /// A poisoned adopted key never joins, even canonically: rejection
    /// vetoes the exact arm exactly as it vetoes the split arm.
    #[test]
    fn exact_note_with_rejected_key_resolves_to_nothing() {
        use super::test_fixture::{backing_file, overlay};
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, scan_id) = unmerged_split_pair(overlay(41), maps_key, &file, &file);
        pins.rejected_keys.insert(maps_key);
        assert_eq!(
            pins.resolve_exact_note_target(maps_key, &[scan_id]),
            None,
            "a rejected adopted key never resolves"
        );
    }

    /// Two planned canonical owners under one adopted key never join:
    /// the adoption itself is ambiguous, so no single row can take it.
    #[test]
    fn exact_note_with_two_planned_canonical_owners_resolves_to_nothing() {
        use super::test_fixture::{SHA, backing_file, overlay, reback, repath_single_pin};
        let fd_key = overlay(41);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut pins = split_prearm_pin(fd_key, fd_key, SHA, 1);
        reback(&mut pins, &file);
        let e_id = pins.pinned().next().expect("the pin").id;
        let mut twin = split_prearm_pin(fd_key, fd_key, SHA, 1);
        reback(&mut twin, &file);
        repath_single_pin(&mut twin, "/lib/x86_64-linux-gnu/libsofthsm2.so");
        let (_, entry) = twin.by_id.pop_first().expect("the twin entry");
        let raw = entry.raw.clone();
        let f_id = PinnedObjectId(pins.next_id);
        pins.next_id = pins.next_id.checked_add(1).expect("test id space");
        pins.by_id.insert(f_id, entry);
        pins.raw_to_id.insert(raw, f_id);
        assert_eq!(
            pins.resolve_exact_note_target(fd_key, &[e_id, f_id]),
            None,
            "two planned canonical owners never resolve alone"
        );
    }

    /// A collapsed canonical owner with no live claimant still joins:
    /// nothing contradicts the adoption, so the note folds onto the
    /// adopted row instead of publishing a phantom second row.
    #[test]
    fn exact_note_with_collapsed_canonical_owner_still_resolves() {
        use super::test_fixture::{backing_file, overlay};
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, scan_id) = unmerged_split_pair(overlay(41), maps_key, &file, &file);
        pins.by_id
            .get_mut(&scan_id)
            .expect("the scan entry")
            .collapsed = true;
        assert_eq!(
            pins.resolve_exact_note_target(maps_key, &[scan_id]),
            Some(scan_id),
            "an uncontradicted adoption still joins"
        );
    }

    /// A live divergent claimant vetoes the exact join: the adopted key
    /// names two identities, so neither row can take the note alone.
    #[test]
    fn exact_note_with_live_divergent_claimant_resolves_to_nothing() {
        use super::test_fixture::{
            backing_file, mark_pre_copy_up, overlay, reback, split_prearm_pin,
        };
        let fd_key = overlay(41);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let other = backing_file(&dir, "other.so");
        let mut pins = split_prearm_pin(fd_key, fd_key, SHA, 1);
        reback(&mut pins, &file);
        let e_id = pins.pinned().next().expect("the pin").id;
        let mut twin = split_prearm_pin(fd_key, fd_key, "deadbeef", 1);
        reback(&mut twin, &other);
        mark_pre_copy_up(&mut twin);
        assert!(pins.absorb(twin).is_empty());
        assert_eq!(
            pins.resolve_exact_note_target(fd_key, &[e_id]),
            None,
            "a divergent live claimant vetoes the exact join"
        );
    }

    /// A divergent live claimant against a collapsed adoption never
    /// joins: the single live group disagrees with the adopted
    /// object, so the agreement check refuses what the group count
    /// allows.
    #[test]
    fn exact_note_with_divergent_claimant_and_collapsed_adoption_resolves_to_nothing() {
        use super::test_fixture::{
            backing_file, mark_pre_copy_up, overlay, reback, split_prearm_pin,
        };
        let fd_key = overlay(41);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let other = backing_file(&dir, "other.so");
        let mut pins = split_prearm_pin(fd_key, fd_key, SHA, 1);
        reback(&mut pins, &file);
        let e_id = pins.pinned().next().expect("the pin").id;
        let mut twin = split_prearm_pin(fd_key, fd_key, "deadbeef", 1);
        reback(&mut twin, &other);
        mark_pre_copy_up(&mut twin);
        assert!(pins.absorb(twin).is_empty());
        pins.by_id
            .get_mut(&e_id)
            .expect("the adopted entry")
            .collapsed = true;
        assert_eq!(
            pins.resolve_exact_note_target(fd_key, &[e_id]),
            None,
            "a group divergent from the adoption never joins"
        );
    }

    /// A same-file live co-owner never vetoes the adopted join: one
    /// identity group agrees with the adoption, so the note folds
    /// onto the adopted row.
    #[test]
    fn exact_note_with_same_file_live_co_owner_resolves_to_planned_owner() {
        use super::test_fixture::{backing_file, overlay, reback, repath_single_pin};
        let fd_key = overlay(41);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut pins = split_prearm_pin(fd_key, fd_key, SHA, 1);
        reback(&mut pins, &file);
        let e_id = pins.pinned().next().expect("the pin").id;
        let mut twin = split_prearm_pin(fd_key, fd_key, SHA, 1);
        reback(&mut twin, &file);
        repath_single_pin(&mut twin, "/lib/x86_64-linux-gnu/libsofthsm2.so");
        let (_, entry) = twin.by_id.pop_first().expect("the twin entry");
        let raw = entry.raw.clone();
        let f_id = PinnedObjectId(pins.next_id);
        pins.next_id = pins.next_id.checked_add(1).expect("test id space");
        pins.by_id.insert(f_id, entry);
        pins.raw_to_id.insert(raw, f_id);
        assert_eq!(
            pins.resolve_exact_note_target(fd_key, &[e_id]),
            Some(e_id),
            "one identity group agreeing with the adoption joins"
        );
    }

    /// Disagreeing votes refuse the join: a planned alias votes its
    /// adoption while the same-file canonical pin's proof names a
    /// second planned object, so no single target can take the note.
    #[test]
    fn split_note_with_disagreeing_votes_resolves_to_nothing() {
        use super::test_fixture::{
            backing_file, overlay, reback, repath_single_pin, split_scan_pin,
        };
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let maps2_key = overlay(22);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, merged_id) = merged_split_pair(fd_key, maps_key, &file);
        let mut late = split_prearm_pin(fd_key, maps2_key, SHA, 1);
        reback(&mut late, &file);
        repath_single_pin(&mut late, "/lib/x86_64-linux-gnu/libsofthsm2.so");
        assert!(pins.absorb(late).is_empty());
        assert_eq!(
            pins.pinned().count(),
            2,
            "the second spelling pair-files beside the merged object"
        );
        let mut second = split_scan_pin(maps2_key, fd_key, SHA, 1);
        reback(&mut second, &file);
        let (_, entry) = second.by_id.pop_first().expect("the scan entry");
        let raw = entry.raw.clone();
        let second_id = PinnedObjectId(pins.next_id);
        pins.next_id = pins.next_id.checked_add(1).expect("test id space");
        pins.by_id.insert(second_id, entry);
        pins.raw_to_id.insert(raw, second_id);
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[merged_id, second_id]),
            None,
            "disagreeing votes never resolve"
        );
    }

    /// An unproven same-file member abstains without vetoing: the
    /// planned alias votes its adoption, the canonical pin offers no
    /// proof either way, and the note joins the voted object.
    #[test]
    fn split_note_with_unproven_same_file_member_still_joins() {
        use super::test_fixture::{backing_file, overlay, reback, repath_single_pin};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, merged_id) = merged_split_pair(fd_key, maps_key, &file);
        let mut late = split_prearm_pin(fd_key, maps_key, SHA, 1);
        reback(&mut late, &file);
        repath_single_pin(&mut late, "/lib/x86_64-linux-gnu/libsofthsm2.so");
        for entry in late.by_id.values_mut() {
            entry.probed_maps_key = None;
        }
        assert!(pins.absorb(late).is_empty());
        assert_eq!(
            pins.pinned().count(),
            2,
            "the unproven spelling pair-files beside the merged object"
        );
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[merged_id]),
            Some(merged_id),
            "an abstaining member never vetoes the voted join"
        );
    }

    /// No canonical adoption under the note key refuses: the planned
    /// object answers another key, so the exact arm has no owner to
    /// join even though the file matches.
    #[test]
    fn exact_note_with_no_canonical_adoption_resolves_to_nothing() {
        use super::test_fixture::{backing_file, overlay, reback, split_scan_pin};
        let fd_key = overlay(41);
        let maps2_key = overlay(22);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut pins = split_prearm_pin(fd_key, fd_key, SHA, 1);
        reback(&mut pins, &file);
        let mut other = split_scan_pin(maps2_key, fd_key, SHA, 1);
        reback(&mut other, &file);
        let (_, entry) = other.by_id.pop_first().expect("the scan entry");
        let raw = entry.raw.clone();
        let other_id = PinnedObjectId(pins.next_id);
        pins.next_id = pins.next_id.checked_add(1).expect("test id space");
        pins.by_id.insert(other_id, entry);
        pins.raw_to_id.insert(raw, other_id);
        assert_eq!(
            pins.resolve_exact_note_target(fd_key, &[other_id]),
            None,
            "no canonical adoption never resolves"
        );
    }

    /// Same file restaged under a second spelling merges: the exact
    /// note joins the one adopted object, and no second owner exists
    /// to force ambiguity.
    #[test]
    fn exact_note_with_same_file_group_resolves_to_planned_owner() {
        use super::test_fixture::{backing_file, overlay, reback, repath_single_pin};
        let fd_key = overlay(41);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut pins = split_prearm_pin(fd_key, fd_key, SHA, 1);
        reback(&mut pins, &file);
        let e_id = pins.pinned().next().expect("the pin").id;
        let mut late = split_prearm_pin(fd_key, fd_key, SHA, 1);
        reback(&mut late, &file);
        repath_single_pin(&mut late, "/lib/x86_64-linux-gnu/libsofthsm2.so");
        assert!(pins.absorb(late).is_empty());
        assert_eq!(
            pins.pinned().count(),
            1,
            "the same file restaged under another spelling merges"
        );
        assert_eq!(
            pins.resolve_exact_note_target(fd_key, &[e_id]),
            Some(e_id),
            "the merged adoption joins"
        );
    }

    /// Representation for a canonically filed note key: the pin's own
    /// path, digest and build id render on the unjoined row.
    #[test]
    fn note_representation_for_a_canonical_pin_shows_its_details() {
        use super::test_fixture::{PATH, SHA, backing_file, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (pins, _) = unmerged_split_pair(fd_key, maps_key, &file, &file);
        match pins.note_representation(fd_key) {
            super::NoteRepresentation::Detailed(pin) => {
                assert_eq!(pin.path, PATH, "the pin path renders");
                assert_eq!(pin.sha256, SHA, "the pin digest renders");
            }
            other => panic!("canonical pin must render details, got {other:?}"),
        }
    }

    /// Representation follows merges and re-keys through the retained
    /// alias: a merged object with no canonical fd pin still shows its
    /// details for the fd-keyed note.
    #[test]
    fn note_representation_for_a_merged_object_shows_its_details() {
        use super::test_fixture::{PATH, SHA, backing_file, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (pins, _) = merged_split_pair(fd_key, maps_key, &file);
        match pins.note_representation(fd_key) {
            super::NoteRepresentation::Detailed(pin) => {
                assert_eq!(pin.path, PATH, "the merged path renders");
                assert_eq!(pin.sha256, SHA, "the merged digest renders");
            }
            other => panic!("merged alias must render details, got {other:?}"),
        }
    }

    /// Representation for witness-divergent twins under one note key:
    /// ambiguous, details withheld — never the first twin's digest.
    #[test]
    fn note_representation_for_divergent_twins_is_ambiguous() {
        use super::test_fixture::{
            backing_file, mark_pre_copy_up, overlay, reback, split_prearm_pin,
        };
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let other = backing_file(&dir, "other.so");
        let (mut pins, _) = unmerged_split_pair(fd_key, maps_key, &file, &file);
        let mut twin = split_prearm_pin(fd_key, maps_key, "deadbeef", 1);
        reback(&mut twin, &other);
        mark_pre_copy_up(&mut twin);
        assert!(pins.absorb(twin).is_empty());
        assert!(
            matches!(
                pins.note_representation(fd_key),
                super::NoteRepresentation::Ambiguous
            ),
            "divergent twins stay ambiguous"
        );
    }

    /// Representation for a key nothing files: unpinned, details
    /// absent — never invented.
    #[test]
    fn note_representation_for_an_unfiled_key_is_unpinned() {
        use super::test_fixture::{backing_file, overlay};
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (pins, _) = unmerged_split_pair(overlay(41), maps_key, &file, &file);
        assert!(
            matches!(
                pins.note_representation(overlay(99)),
                super::NoteRepresentation::Unpinned
            ),
            "an unfiled key is unpinned"
        );
    }

    /// Representation for a collapsed alias owner: unpinned. Heuristic
    /// joins prove no physical identity, so no digest renders.
    #[test]
    fn note_representation_for_a_collapsed_owner_is_unpinned() {
        use super::test_fixture::{backing_file, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, merged_id) = merged_split_pair(fd_key, maps_key, &file);
        pins.by_id
            .get_mut(&merged_id)
            .expect("merged entry")
            .collapsed = true;
        assert!(
            matches!(
                pins.note_representation(fd_key),
                super::NoteRepresentation::Unpinned
            ),
            "a collapsed owner stays unpinned"
        );
    }

    /// Representation for a poisoned note key: ambiguous even with live
    /// entries under it — a rejection proves same-key divergence.
    #[test]
    fn note_representation_for_a_rejected_key_is_ambiguous() {
        use super::test_fixture::{backing_file, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, _) = unmerged_split_pair(fd_key, maps_key, &file, &file);
        pins.rejected_keys.insert(fd_key);
        assert!(
            matches!(
                pins.note_representation(fd_key),
                super::NoteRepresentation::Ambiguous
            ),
            "a rejected key stays ambiguous"
        );
    }

    /// Representation ignores dangling alias filings: the live owner's
    /// details render, the corrupt index entry never vetoes them.
    #[test]
    fn note_representation_ignores_a_dangling_alias_filing() {
        use super::test_fixture::{PATH, SHA, backing_file, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, _) = unmerged_split_pair(fd_key, maps_key, &file, &file);
        // A corrupt map entry: a distinct raw spelling (different path,
        // same key — a hardlink-shaped second sighting) cross-linked at an
        // id the entry table never minted. It keys separately from the live
        // owner, so it must neither veto nor steal the live details.
        let mut other = split_prearm_pin(fd_key, fd_key, SHA, 1);
        repath_single_pin(&mut other, "/lib/x86_64-linux-gnu/relocated-provider.so");
        let stray = other
            .raw_to_id
            .keys()
            .find(|raw| raw.key == fd_key)
            .expect("the forged raw")
            .clone();
        pins.raw_to_id.insert(stray, PinnedObjectId(424242));
        match pins.note_representation(fd_key) {
            super::NoteRepresentation::Detailed(pin) => {
                assert_eq!(pin.path, PATH, "the live path renders");
                assert_eq!(pin.sha256, SHA, "the live digest renders");
            }
            other => panic!("dangling filings never veto details, got {other:?}"),
        }
    }

    /// Divergence twin (B1): after the split merge, a later divergent
    /// same-maps-key scan (different digest/file) is refused without
    /// disturbing the merged pre-arm object.
    #[test]
    fn absorbing_divergent_scan_after_split_merge_keeps_merged_object() {
        use super::test_fixture::{
            INODE, PATH, SHA, backing_file, overlay, reback, split_prearm_pin, split_scan_pin,
        };
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let other = backing_file(&dir, "other.so");
        let mut kept = split_prearm_pin(fd_key, maps_key, SHA, 1);
        reback(&mut kept, &file);
        let mut scan = split_scan_pin(maps_key, fd_key, SHA, 1);
        reback(&mut scan, &file);
        assert!(kept.absorb(scan).is_empty());
        assert_eq!(kept.pinned().count(), 1, "the split merges once");
        let id = kept
            .id_for_prearm(fd_key, PATH)
            .expect("the merged object keeps its fd alias");
        let other_fd_key = p11scope_manifest::maps::ObjectKey {
            device: fd_key.device,
            inode: INODE + 1,
        };
        let mut divergent = split_scan_pin(maps_key, other_fd_key, "deadbeef", 1);
        reback(&mut divergent, &other);
        let skipped = kept.absorb(divergent);
        assert_eq!(
            kept.pinned().count(),
            1,
            "a divergent scan never nukes the merged object"
        );
        assert_eq!(
            kept.id_for_prearm(fd_key, PATH),
            Some(id),
            "the merged object keeps its fd alias after the refusal"
        );
        assert!(
            skipped
                .iter()
                .any(|skip| skip.reason.contains("already names a hashed observation")),
            "the divergent observation is refused, not merged: {skipped:?}"
        );
    }

    /// The cross-mount-namespace escape preserves no maps rendering: a maps
    /// key proved in another namespace must never ride along onto the kept
    /// entry.
    #[test]
    fn absorbing_across_mount_namespaces_preserves_no_maps_rendering() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let first_file = backing_file(&dir, "provider.so");
        let second_file = Arc::new(std::fs::File::open(dir.path().join("provider.so")).unwrap());
        let mut first = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut first, &first_file);
        let mut second = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut second, &second_file);
        let rendered = ObjectKey {
            device: Device { major: 0, minor: 9 },
            inode: INODE,
        };
        {
            let entry = second.by_id.values_mut().next().unwrap();
            entry.mapping.mount_id += 1;
            entry.probed_maps_key = Some(rendered);
        }
        let skipped = first.absorb(second);
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(first.pinned().count(), 1, "{skipped:?}");
        let id = first.pinned().next().unwrap().id;
        assert!(
            !first.object_matches_key(
                id,
                rendered.device.major,
                rendered.device.minor,
                rendered.inode
            ),
            "a maps rendering from another mount namespace never rides along"
        );
    }

    #[test]
    fn absorbing_same_key_distinct_files_still_rejects_the_collision_group() {
        // The btrfs-clone shape: identical bytes, forged same key, equal
        // pin+sha — but two kernel files, so the collision group still rejects.
        // (Reject assertions moved here from the rewritten merge test above.)
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let mut first = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut first, &backing_file(&dir, "first.so"));
        let committed = first.clone();
        let mut second = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut second, &backing_file(&dir, "second.so"));
        second.by_id.values_mut().next().unwrap().mapping.mount_id += 1;

        let skipped = first.absorb(second);

        assert_eq!(
            first.pinned().count(),
            0,
            "receiver-wins would let one incomparable fd lend its offsets to the other view"
        );
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(skipped[0].reason.contains("physical identity is ambiguous"));

        let rejected = first.newly_rejected_keys(&committed);
        assert_eq!(rejected, [key].into_iter().collect());
        let mut replay = committed;
        let replay_skips = replay.reapply_rejected_keys(&rejected);
        assert!(replay.rejects(key));
        assert_eq!(replay.pinned().count(), 0);
        assert_eq!(ambiguity_count(&replay_skips), 1, "{replay_skips:?}");
    }

    /// A fresh scan that proved a collision internally routes it as
    /// one: two contradictory proven inputs under one key reject the
    /// fresh set, and absorbing that set still refuses the key even
    /// though a plain pin is retained — the same routing as a
    /// collision that met across the absorb. The fresh scan's own
    /// ambiguity skip reports the gap; the absorb files no second
    /// one.
    #[test]
    fn absorbing_a_fresh_internal_collision_rejects_despite_a_retained_plain_pin() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let mut retained = image_pins(&[(key, "aaaaaaaa", 1)]);
        assert_eq!(retained.pinned().count(), 1);
        let mut one = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut one, &backing_file(&dir, "one.so"));
        let mut two = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut two, &backing_file(&dir, "two.so"));
        two.by_id.values_mut().next().unwrap().mapping.mount_id += 1;
        let mut fresh = PinnedObjects::empty();
        assert!(fresh.absorb(one).is_empty());
        let fresh_skips = fresh.absorb(two);
        assert!(fresh.rejects(key), "the fresh scan proved the collision");
        assert_eq!(fresh.pinned().count(), 0);
        assert!(
            fresh_skips
                .iter()
                .any(|skip| skip.reason.contains("physical identity is ambiguous")),
            "the fresh scan reports its proven gap: {fresh_skips:?}"
        );
        let skipped = retained.absorb(fresh);
        assert_eq!(
            retained.pinned().count(),
            0,
            "a proven collision refuses the key despite the retained plain pin"
        );
        assert!(retained.rejects(key));
        assert!(
            !retained.sweep_match_keys().contains_key(&key),
            "the ambiguous group never emits as a unique raw-key match"
        );
        assert!(
            skipped
                .iter()
                .all(|skip| !skip.reason.contains("physical identity is ambiguous")),
            "no second ambiguity skip for the carried collision: {skipped:?}"
        );
    }

    #[test]
    fn reproof_accepts_fresh_pins_of_unchanged_files() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let retained = image_pins(&[(key, "aaaaaaaa", 1)]);
        let fresh = image_pins(&[(key, "aaaaaaaa", 1)]);
        assert!(
            retained.fresh_pins_reprove(&fresh, &[module(key)]),
            "identical fresh pins reprove the retained identity"
        );
    }

    #[test]
    fn reproof_covers_entry_target_dependencies() {
        // A module whose table entry points into a distinct dependency
        // reproves only when the dependency merges too.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dependency = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE + 1,
        };
        let retained = image_pins(&[(key, "aaaaaaaa", 1), (dependency, "bbbbbbbb", 1)]);
        let fresh = image_pins(&[(key, "aaaaaaaa", 1), (dependency, "bbbbbbbb", 1)]);
        let mut scanned = module(key);
        scanned.tables[0].entries[0].object = dependency;
        assert!(
            retained.fresh_pins_reprove(&fresh, &[scanned]),
            "a merged dependency is part of the reproof"
        );
    }

    #[test]
    fn reproof_refuses_a_rewritten_digest() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let retained = image_pins(&[(key, "aaaaaaaa", 1)]);
        let fresh = image_pins(&[(key, "bbbbbbbb", 1)]);
        assert!(
            !retained.fresh_pins_reprove(&fresh, &[module(key)]),
            "a changed digest is not a reproof"
        );
    }

    #[test]
    fn reproof_refuses_same_key_distinct_files() {
        // The btrfs-clone shape: identical bytes and pins, two kernel files.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let mut retained = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut retained, &backing_file(&dir, "first.so"));
        let mut fresh = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut fresh, &backing_file(&dir, "second.so"));
        fresh.by_id.values_mut().next().unwrap().mapping.mount_id += 1;
        assert!(
            !retained.fresh_pins_reprove(&fresh, &[module(key)]),
            "equal maps keys over distinct files are not a reproof"
        );
    }

    #[test]
    fn reproof_refuses_without_a_fresh_pin() {
        // A pin failure never silently inherits the retained identity.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let retained = image_pins(&[(key, "aaaaaaaa", 1)]);
        assert!(
            !retained.fresh_pins_reprove(&PinnedObjects::empty(), &[module(key)]),
            "an unpinned observation is not a reproof"
        );
    }

    #[test]
    fn reproof_refuses_an_unretained_fresh_raw() {
        // A fresh observation naming a raw the retained set never filed
        // (a new dependency) is not a reproof: the ordinary identity
        // path must reconcile it instead.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dependency = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE + 1,
        };
        let retained = image_pins(&[(key, "aaaaaaaa", 1)]);
        let fresh = image_pins(&[(key, "aaaaaaaa", 1), (dependency, "bbbbbbbb", 1)]);
        let mut scanned = module(key);
        scanned.tables[0].entries[0].object = dependency;
        assert!(
            !retained.fresh_pins_reprove(&fresh, &[scanned]),
            "a fresh raw outside the retained set is not a reproof"
        );
    }

    #[test]
    fn reproof_refuses_a_same_file_moved_path() {
        // Same key, same pin, same digest — but the fresh observation
        // files under a path the retained set never saw. The identity
        // may still merge there, but it is not this observation's reproof.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let moved = "/usr/lib/moved/libsofthsm2.so";
        let retained = image_pins(&[(key, "aaaaaaaa", 1)]);
        let mut fresh = image_pins(&[(key, "aaaaaaaa", 1)]);
        test_fixture::repath_single_pin(&mut fresh, moved);
        let mut scanned = module(key);
        scanned.path = moved.into();
        scanned.tables[0].entries[0].object_path = moved.into();
        assert!(
            !retained.fresh_pins_reprove(&fresh, &[scanned]),
            "a moved path is not a reproof of the old observation"
        );
    }

    #[test]
    fn contradiction_accepts_agreeing_module_and_dependency() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dependency = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE + 1,
        };
        let retained = image_pins(&[(key, "aaaaaaaa", 1), (dependency, "bbbbbbbb", 1)]);
        let fresh = image_pins(&[(key, "aaaaaaaa", 1), (dependency, "bbbbbbbb", 1)]);
        for pins in [&retained, &fresh] {
            assert!(pins.raw_to_id.keys().any(|raw| raw.key == key));
            assert!(pins.raw_to_id.keys().any(|raw| raw.key == dependency));
        }
        let mut scanned = module(key);
        scanned.tables[0].entries[0].object = dependency;
        assert!(
            !retained.fresh_pins_contradict_module(&fresh, &scanned),
            "agreeing fresh pins contradict nothing"
        );
    }

    #[test]
    fn contradiction_flags_a_rewritten_digest() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let retained = image_pins(&[(key, "aaaaaaaa", 1)]);
        let fresh = image_pins(&[(key, "bbbbbbbb", 1)]);
        assert!(
            retained.fresh_pins_contradict_module(&fresh, &module(key)),
            "a changed digest is a contradiction"
        );
    }

    #[test]
    fn contradiction_flags_a_disproved_dependency() {
        // The owning module still agrees; only the entry target's file
        // changed. The module closure is still contradicted.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dependency = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE + 1,
        };
        let retained = image_pins(&[(key, "aaaaaaaa", 1), (dependency, "bbbbbbbb", 1)]);
        let fresh = image_pins(&[(key, "aaaaaaaa", 1), (dependency, "cccccccc", 1)]);
        let mut scanned = module(key);
        scanned.tables[0].entries[0].object = dependency;
        assert!(
            retained.fresh_pins_contradict_module(&fresh, &scanned),
            "a disproved dependency contradicts its module"
        );
    }

    #[test]
    fn contradiction_ignores_missing_evidence() {
        // No fresh pin at all: missing evidence, never a disproof.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dependency = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE + 1,
        };
        let retained = image_pins(&[(key, "aaaaaaaa", 1)]);
        assert!(
            !retained.fresh_pins_contradict_module(&PinnedObjects::empty(), &module(key)),
            "an unpinned observation is not a contradiction"
        );
        // A fresh pin for a raw the retained set never filed (a new
        // dependency): the ordinary identity path must reconcile it,
        // the incomplete scan must not refuse on it.
        let retained = image_pins(&[(key, "aaaaaaaa", 1)]);
        let fresh = image_pins(&[(key, "aaaaaaaa", 1), (dependency, "bbbbbbbb", 1)]);
        assert!(fresh.raw_to_id.keys().any(|raw| raw.key == dependency));
        assert!(retained.raw_to_id.keys().all(|raw| raw.key != dependency));
        let mut scanned = module(key);
        scanned.tables[0].entries[0].object = dependency;
        assert!(
            !retained.fresh_pins_contradict_module(&fresh, &scanned),
            "an unretained fresh raw is not a contradiction"
        );
    }

    #[test]
    fn absorbing_same_key_copyup_pair_keeps_both_proven_files() {
        // The copy-up shape: one maps key names two kernel files — the
        // plain upper observation and the witness-proven pre-copy-up
        // lower observation. The proven pair keeps both (routed by
        // digest through their separate raws), unlike the unproven
        // btrfs collision above. Either absorb order pairs.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let upper_file = backing_file(&dir, "upper.so");
        let lower_file = backing_file(&dir, "lower.so");
        for upper_first in [true, false] {
            let mut upper = image_pins(&[(key, "aaaaaaaa", 1)]);
            reback(&mut upper, &upper_file);
            let mut lower = image_pins(&[(key, "bbbbbbbb", 2)]);
            reback(&mut lower, &lower_file);
            mark_pre_copy_up(&mut lower);
            let (mut receiver, donor) = if upper_first {
                (upper, lower)
            } else {
                (lower, upper)
            };
            let skipped = receiver.absorb(donor);
            assert!(
                skipped.is_empty(),
                "upper_first={upper_first}: the proven pair absorbs silently: {skipped:?}"
            );
            assert_eq!(
                receiver.pinned().count(),
                2,
                "upper_first={upper_first}: both proven files stay pinned"
            );
            let mut summaries: Vec<_> = receiver.pinned().collect();
            summaries.sort_by(|left, right| left.sha256.cmp(right.sha256));
            assert_eq!(summaries[0].sha256, "aaaaaaaa");
            assert!(!summaries[0].pre_copy_up);
            assert_eq!(summaries[1].sha256, "bbbbbbbb");
            assert!(summaries[1].pre_copy_up);
            // Lookups route by proof: the pre module resolves the lower
            // pin, the plain module the upper pin.
            own_all_raws(&mut receiver);
            let mut lower_module = module(key);
            lower_module.pre_copy_up = Some(0);
            let mut upper_module = module(key);
            upper_module.pre_copy_up = None;
            let lower_id = receiver
                .id_for_scanned(&lower_module, key, &lower_module.path.clone())
                .expect("the pre module resolves");
            let upper_id = receiver
                .id_for_scanned(&upper_module, key, &upper_module.path.clone())
                .expect("the plain module resolves");
            assert_ne!(lower_id, upper_id, "upper_first={upper_first}");
            assert_eq!(receiver.summary(lower_id).unwrap().sha256, "bbbbbbbb");
            assert_eq!(receiver.summary(upper_id).unwrap().sha256, "aaaaaaaa");
        }
    }

    #[test]
    fn absorbing_third_identity_under_copyup_pair_refuses_only_the_newcomer() {
        // A proven pair admits exactly two: a third same-locus identity
        // (an upper rewritten mid-capture, or an unproven alias) is
        // refused with its own reason while the proven pair stays.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let mut pair = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut pair, &backing_file(&dir, "upper.so"));
        let mut lower = image_pins(&[(key, "bbbbbbbb", 2)]);
        reback(&mut lower, &backing_file(&dir, "lower.so"));
        mark_pre_copy_up(&mut lower);
        assert!(pair.absorb(lower).is_empty());
        assert_eq!(pair.pinned().count(), 2);
        let mut third = image_pins(&[(key, "cccccccc", 3)]);
        reback(&mut third, &backing_file(&dir, "third.so"));
        let skipped = pair.absorb(third);
        assert_eq!(pair.pinned().count(), 2, "the proven pair stays");
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(
            skipped[0]
                .reason
                .contains("already names a witness-proven copy-up pair"),
            "the newcomer keeps its own reason: {}",
            skipped[0].reason
        );
        assert!(!pair.rejects(key), "the key is not poisoned");
    }

    #[test]
    fn pre_copyup_pin_without_a_current_candidate_refuses_without_nuking() {
        // The pin recomputes the scan's candidate list from the target's
        // mount table and reopens the proven index. Here no overlay row
        // covers the path, so the proven index is gone: the lower pin is
        // refused with its own reason while the plain upper pin for the
        // same key stays — the failure never nukes the key.
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("upper.so");
        std::fs::copy("/bin/sh", &path).unwrap();
        let file = open_object(&path).unwrap();
        let mapping = mapping_file_key(&file).unwrap();
        let key = object_key(mapping);
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
        let mut upper = test_fixture::module(key);
        upper.view = view.id();
        upper.mount_namespace = view.mount_namespace();
        upper.path = path.display().to_string();
        upper.tables.clear();
        let mut lower = upper.clone();
        lower.pre_copy_up = Some(0);
        lower.mapped_identity = self_mapped_file(&file).ok().map(|mapped| mapped.identity);
        let (pinned, skipped) =
            pin_scanned_view_objects(&view, &[upper, lower], &mut CaptureWorkBudget::default())
                .unwrap();
        assert_eq!(pinned.pinned().count(), 1, "the upper pin stays");
        assert!(
            !pinned.pinned().next().unwrap().sha256.is_empty(),
            "the kept pin hashed"
        );
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(
            skipped[0]
                .reason
                .contains("not in the target's mount table"),
            "the lower pin keeps its own reason: {}",
            skipped[0].reason
        );
        assert!(!pinned.rejects(key), "the key is not poisoned");
    }

    #[test]
    fn absorbing_second_pre_copyup_refuses_only_the_newcomer() {
        // Two pre-copy-up observations for one locus (the lower file
        // re-pinned) never form a pair: the first-proven lower stays,
        // the newcomer is refused.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let mut first = image_pins(&[(key, "bbbbbbbb", 2)]);
        reback(&mut first, &backing_file(&dir, "lower.so"));
        mark_pre_copy_up(&mut first);
        let mut second = image_pins(&[(key, "cccccccc", 3)]);
        reback(&mut second, &backing_file(&dir, "relowered.so"));
        mark_pre_copy_up(&mut second);
        let skipped = first.absorb(second);
        assert_eq!(first.pinned().count(), 1, "the first-proven lower stays");
        assert_eq!(
            first.pinned().next().unwrap().sha256,
            "bbbbbbbb",
            "first wins, deterministically"
        );
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(
            skipped[0]
                .reason
                .contains("already names a witness-proven pre-copy-up file"),
            "the newcomer keeps its own reason: {}",
            skipped[0].reason
        );
        assert!(!first.rejects(key), "the key is not poisoned");
    }

    /// U (plain), U' (plain, different digest) and L (proven pre) for
    /// one locus, in every arrival order: each order keeps a pair
    /// (first plain wins) and refuses only the extra plain — the key
    /// is never poisoned, so pair admission is order-free. The two
    /// refusal texts differ by path (version skew before the proof,
    /// pair-full after it) but the pinned set never does.
    #[test]
    fn absorbing_copyup_triple_pairs_in_every_arrival_order() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let upper = backing_file(&dir, "upper.so");
        let upper2 = backing_file(&dir, "upper2.so");
        let lower = backing_file(&dir, "lower.so");
        // (sha, ctime, file, pre): U, U', L.
        let specs = [
            ("aaaaaaaa", 1, &upper, false),
            ("cccccccc", 1, &upper2, false),
            ("bbbbbbbb", 2, &lower, true),
        ];
        let orders: [[usize; 3]; 6] = [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ];
        for order in orders {
            let mut acc = PinnedObjects::empty();
            let mut skipped = Vec::new();
            for index in order {
                let (sha, ctime, file, pre) = specs[index];
                let mut pins = image_pins(&[(key, sha, ctime)]);
                reback(&mut pins, file);
                if pre {
                    mark_pre_copy_up(&mut pins);
                }
                skipped.extend(acc.absorb(pins));
            }
            let kept: Vec<_> = acc.pinned().collect();
            assert_eq!(kept.len(), 2, "order {order:?} keeps a pair");
            assert!(
                kept.iter()
                    .any(|pin| pin.pre_copy_up && pin.sha256 == "bbbbbbbb"),
                "order {order:?} keeps the proven pre"
            );
            let first_plain = order
                .iter()
                .map(|index| specs[*index].0)
                .find(|sha| *sha != "bbbbbbbb")
                .unwrap();
            assert!(
                kept.iter()
                    .any(|pin| !pin.pre_copy_up && pin.sha256 == first_plain),
                "order {order:?} keeps the first plain"
            );
            assert_eq!(skipped.len(), 1, "order {order:?}: {skipped:?}");
            assert!(
                skipped[0].reason.contains("was not pinned"),
                "order {order:?}: the extra plain is refused, not silent: {}",
                skipped[0].reason
            );
            assert!(!acc.rejects(key), "order {order:?} poisons the key");
        }
    }

    /// A copy-up that changes no bytes still admits the pair on the
    /// pre-copy-up marker alone: two rows sharing path identity, key,
    /// and digest, differing only by layer downstream.
    #[test]
    fn byte_identical_copyup_pair_admits_two_rows_sharing_the_digest() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let upper = backing_file(&dir, "upper.so");
        let lower = backing_file(&dir, "lower.so");
        // The same digest on both sides: chmod/touch semantics.
        let mut plain = image_pins(&[(key, "dddddddd", 1)]);
        reback(&mut plain, &upper);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(plain).is_empty());
        let mut pre = image_pins(&[(key, "dddddddd", 2)]);
        reback(&mut pre, &lower);
        mark_pre_copy_up(&mut pre);
        assert!(acc.absorb(pre).is_empty());
        let kept: Vec<_> = acc.pinned().collect();
        assert_eq!(kept.len(), 2, "the byte-identical pair admits both rows");
        assert!(
            kept.iter().all(|pin| pin.sha256 == "dddddddd"),
            "both rows share the digest"
        );
        assert_eq!(
            kept.iter().filter(|pin| pin.pre_copy_up).count(),
            1,
            "exactly one row is the proven pre"
        );
        assert!(!acc.rejects(key), "the shared digest poisons nothing");
    }

    /// A key rejected in one view (a same-digest collision) still
    /// files a witness-proven pre observation from another view, in
    /// both absorb orders: the carried rejection refuses plains but
    /// never drops the proven pre.
    #[test]
    fn absorbing_carried_rejection_spares_the_proven_pre() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let first_file = backing_file(&dir, "first.so");
        let second_file = backing_file(&dir, "second.so");
        let lower_file = backing_file(&dir, "lower.so");
        let rejected_view = || {
            let mut first = image_pins(&[(key, "aaaaaaaa", 1)]);
            reback(&mut first, &first_file);
            let mut second = image_pins(&[(key, "aaaaaaaa", 1)]);
            reback(&mut second, &second_file);
            second.by_id.values_mut().next().unwrap().mapping.mount_id += 1;
            let mut view = PinnedObjects::empty();
            view.absorb(first);
            view.absorb(second);
            assert!(view.rejects(key));
            assert_eq!(view.pinned().count(), 0);
            view
        };
        let proven_view = || {
            let mut proven = image_pins(&[(key, "bbbbbbbb", 2)]);
            reback(&mut proven, &lower_file);
            mark_pre_copy_up(&mut proven);
            proven
        };
        // Proven into rejected: the pre files lone under the rejected key.
        let mut acc = rejected_view();
        acc.absorb(proven_view());
        let kept: Vec<_> = acc.pinned().collect();
        assert_eq!(
            kept.len(),
            1,
            "the proven pre files despite the carried rejection"
        );
        assert!(kept[0].pre_copy_up && kept[0].sha256 == "bbbbbbbb");
        assert!(acc.rejects(key), "the key stays rejected for plains");
        // A later plain is still refused under the carried rejection.
        let mut late = image_pins(&[(key, "cccccccc", 3)]);
        reback(&mut late, &backing_file(&dir, "late.so"));
        acc.absorb(late);
        assert_eq!(
            acc.pinned().count(),
            1,
            "a later plain never pairs under a rejected key"
        );
        // Rejected into proven: the carried rejection spares the kept pre.
        let mut acc = proven_view();
        acc.absorb(rejected_view());
        let kept: Vec<_> = acc.pinned().collect();
        assert_eq!(kept.len(), 1, "the carried rejection spares the kept pre");
        assert!(kept[0].pre_copy_up && kept[0].sha256 == "bbbbbbbb");
        assert!(acc.rejects(key), "the carried rejection is still recorded");
    }

    /// U and U' share a digest but are different files (a forgery) and
    /// L is the proven pre: every arrival order ends with L lone and
    /// the key rejected — proof-first keeps the pair only until the
    /// forgery lands, then fails closed without dropping the proof.
    #[test]
    fn absorbing_forged_third_under_pair_rejects_but_spares_the_pre() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let upper = backing_file(&dir, "upper.so");
        let upper2 = backing_file(&dir, "upper2.so");
        let lower = backing_file(&dir, "lower.so");
        // (sha, ctime, file, pre, remap): U, U' (forged twin), L.
        let specs = [
            ("aaaaaaaa", 1, &upper, false, false),
            ("aaaaaaaa", 1, &upper2, false, true),
            ("bbbbbbbb", 2, &lower, true, false),
        ];
        let orders: [[usize; 3]; 6] = [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ];
        for order in orders {
            let mut acc = PinnedObjects::empty();
            for index in order {
                let (sha, ctime, file, pre, remap) = specs[index];
                let mut pins = image_pins(&[(key, sha, ctime)]);
                reback(&mut pins, file);
                if remap {
                    pins.by_id.values_mut().next().unwrap().mapping.mount_id += 1;
                }
                if pre {
                    mark_pre_copy_up(&mut pins);
                }
                acc.absorb(pins);
            }
            let kept: Vec<_> = acc.pinned().collect();
            assert_eq!(kept.len(), 1, "order {order:?} keeps only the proven pre");
            assert!(
                kept[0].pre_copy_up && kept[0].sha256 == "bbbbbbbb",
                "order {order:?} keeps L"
            );
            assert!(acc.rejects(key), "order {order:?} rejects the forged key");
        }
    }

    /// The same kernel file re-pinned with a different digest is a
    /// rewrite under a held observation, not version skew: the kept
    /// digest no longer matches the file, so the key still rejects.
    #[test]
    fn absorbing_rewritten_same_file_still_rejects() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut first = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut first, &file);
        let mut second = image_pins(&[(key, "bbbbbbbb", 2)]);
        reback(&mut second, &file);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(first).is_empty());
        let skipped = acc.absorb(second);
        assert!(acc.rejects(key));
        assert_eq!(acc.pinned().count(), 0);
        assert!(!skipped.is_empty(), "the rewrite is disclosed, not silent");
    }

    #[test]
    fn absorbing_same_file_same_digest_rotated_ctime_supersedes_the_stale_pin() {
        // The churn shape: generation 1 staged (a pre-arm proof), then a
        // live scan observes generation 2 of the same file with identical
        // bytes and a stepped ctime. The stale pin is superseded (rotated
        // in place under the kept id), never a group rejection: one touched file is not
        // an identity collision, and the key must stay routable so the
        // attach races on.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut staged = plain_prearm_pin(key, "aaaaaaaa", 1);
        reback(&mut staged, &file);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(staged).is_empty());
        let mut scan = image_pins(&[(key, "aaaaaaaa", 2)]);
        reback(&mut scan, &file);
        // The scan resolves the same mount view as the staging (one
        // file, one mount): align the forged mount ids.
        let staged_mapping = acc.by_id.values().next().unwrap().mapping;
        scan.by_id.values_mut().next().unwrap().mapping = staged_mapping;
        let kept = acc.pinned().next().unwrap().id;
        let skipped = acc.absorb(scan);
        assert!(!acc.rejects(key), "a touched file is not a collision");
        assert!(acc.supersedes(key), "the rotation is recorded");
        assert!(skipped.is_empty(), "supersede files no skip: {skipped:?}");
        assert_eq!(acc.pinned().count(), 1, "the fresh generation routes");
        assert!(acc.by_id.contains_key(&kept), "the id is stable");
        let routed = acc
            .sweep_match_keys()
            .get(&key)
            .copied()
            .expect("the key routes the fresh pin");
        assert_eq!(routed, kept, "the sweep routes the kept id");
        assert_eq!(
            acc.by_id.get(&routed).unwrap().pin.test_parts().2,
            (2, 7),
            "generation 2 is kept"
        );
        assert_eq!(
            acc.raw_to_id.values().filter(|id| **id == kept).count(),
            2,
            "staged and scan raws share the kept id"
        );
    }

    /// Sets every entry's pin to its backing file's real `fstat`, so the
    /// held-fd check judges the file as it is now (the forged fixture
    /// pins never match a real file).
    fn repin_to_backing_file(pins: &mut PinnedObjects) {
        for entry in pins.by_id.values_mut() {
            entry.pin = pin_of(&entry.file).unwrap();
        }
    }

    /// A metadata-only change (bytes identical, ctime stepped), like
    /// `touch -m` on a provider file.
    fn step_mtime(path: &std::path::Path, secs: u64) {
        std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(secs))
            .unwrap();
    }

    /// One staged provider pinned at its real current `fstat`, plus the
    /// scan observation of the same file a later absorb rotates in.
    fn staged_real_pin(
        dir: &tempfile::TempDir,
        name: &str,
        key: ObjectKey,
    ) -> (PinnedObjects, std::path::PathBuf, Arc<std::fs::File>) {
        let path = dir.path().join(name);
        let file = backing_file(dir, name);
        let mut staged = plain_prearm_pin(key, "aaaaaaaa", 1);
        reback(&mut staged, &file);
        repin_to_backing_file(&mut staged);
        (staged, path, file)
    }

    fn rotating_scan_for(
        acc: &PinnedObjects,
        key: ObjectKey,
        file: &Arc<std::fs::File>,
    ) -> PinnedObjects {
        let mut scan = image_pins(&[(key, "aaaaaaaa", 2)]);
        reback(&mut scan, file);
        let staged_mapping = acc.by_id.values().next().unwrap().mapping;
        scan.by_id.values_mut().next().unwrap().mapping = staged_mapping;
        repin_to_backing_file(&mut scan);
        scan
    }

    /// The churn freeze, at its seam: a detected change latches the
    /// history (the report's provider-changed flag and the per-object
    /// bracket), but the live-attach gate judges the pins as they are now.
    /// Once an in-place rotation re-proves the same bytes under the fresh
    /// ctime, the check passes again on the set and on the candidate
    /// clones built from it; the history stays latched on both.
    #[test]
    fn check_unchanged_passes_again_once_a_rotation_reproves_the_pin() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let (staged, path, file) = staged_real_pin(&dir, "provider.so", key);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(staged).is_empty());
        assert_eq!(
            acc.check_unchanged(),
            Ok(true),
            "the fresh staging validates"
        );
        assert!(!acc.provider_changed());
        step_mtime(&path, 1_000_000);
        assert_eq!(
            acc.check_unchanged(),
            Ok(false),
            "the touched file fails the held-fd check"
        );
        assert!(acc.provider_changed(), "the detection latches the history");
        let kept = acc.pinned().next().unwrap().id;
        let bracket = acc
            .change_bracket(kept)
            .expect("the detection is bracketed");
        let scan = rotating_scan_for(&acc, key, &file);
        assert!(acc.absorb(scan).is_empty());
        assert!(acc.supersedes(key), "the scan rotates the pin in place");
        assert_eq!(
            acc.check_unchanged(),
            Ok(true),
            "the re-proved pin passes the live-attach gate"
        );
        let candidate = acc.clone();
        assert_eq!(
            candidate.check_unchanged(),
            Ok(true),
            "a candidate clone judges the same current pins"
        );
        assert!(acc.provider_changed(), "the history stays latched");
        assert!(candidate.provider_changed(), "clones carry the history");
        let after = acc.change_bracket(kept).expect("the bracket stays");
        assert_eq!(
            (after.last_ok_ns, after.detected_ns, after.previous_ino),
            (
                bracket.last_ok_ns,
                bracket.detected_ns,
                bracket.previous_ino
            ),
            "the first detection keeps its bracket: a later pass never moves last-ok"
        );
    }

    /// Without a re-proof a stale pin keeps refusing: every check re-reads
    /// the held fd and refuses, on the set and on its clones, and repeated
    /// detections neither move the first bracket nor advance last-ok.
    #[test]
    fn check_unchanged_keeps_refusing_a_stale_pin_without_reproof() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let (staged, path, _file) = staged_real_pin(&dir, "provider.so", key);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(staged).is_empty());
        assert_eq!(acc.check_unchanged(), Ok(true));
        step_mtime(&path, 1_000_000);
        assert_eq!(acc.check_unchanged(), Ok(false));
        let kept = acc.pinned().next().unwrap().id;
        let first = acc
            .change_bracket(kept)
            .expect("the detection is bracketed");
        assert_eq!(
            acc.check_unchanged(),
            Ok(false),
            "a stale pin keeps refusing"
        );
        assert_eq!(
            acc.clone().check_unchanged(),
            Ok(false),
            "and so do its clones"
        );
        let again = acc.change_bracket(kept).expect("the bracket stays");
        assert_eq!(
            (again.last_ok_ns, again.detected_ns),
            (first.last_ok_ns, first.detected_ns),
            "repeated detections keep the first bracket"
        );
        assert!(acc.provider_changed());
    }

    /// Target custody follows the same gate: a stale pin refuses its
    /// retention, and once a rotation re-proves it the object retains
    /// again even though the set's history stays latched (the counter and
    /// selected attach paths need this custody to attach at all).
    #[test]
    fn retain_inventory_target_judges_the_object_as_it_is_now() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let (staged, path, file) = staged_real_pin(&dir, "provider.so", key);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(staged).is_empty());
        let kept = acc.pinned().next().unwrap().id;
        assert!(
            acc.retain_inventory_target(kept).is_ok(),
            "a fresh pin retains"
        );
        step_mtime(&path, 1_000_000);
        assert_eq!(acc.check_unchanged(), Ok(false));
        assert!(
            acc.retain_inventory_target(kept).is_err(),
            "a stale pin refuses custody"
        );
        let scan = rotating_scan_for(&acc, key, &file);
        assert!(acc.absorb(scan).is_empty());
        assert!(acc.provider_changed(), "the history stays latched");
        let retained = acc
            .retain_inventory_target(kept)
            .expect("the re-proved pin retains");
        assert_eq!(retained.check_unchanged(), Ok(true));
    }

    /// A changed object that left the set (here: a rewrite under the same
    /// key fails closed and evicts it) no longer blocks the objects that
    /// stayed: the gate judges what is pinned now, while the history keeps
    /// the change for the report.
    #[test]
    fn check_unchanged_judges_only_objects_still_pinned() {
        let stale_key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let other_key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE + 1,
        };
        let dir = tempfile::tempdir().unwrap();
        let (stale, stale_path, stale_file) = staged_real_pin(&dir, "stale.so", stale_key);
        let (other, _other_path, _other_file) = staged_real_pin(&dir, "other.so", other_key);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(stale).is_empty());
        assert!(acc.absorb(other).is_empty());
        assert_eq!(acc.pinned().count(), 2);
        step_mtime(&stale_path, 1_000_000);
        assert_eq!(acc.check_unchanged(), Ok(false));
        let mut rewrite = image_pins(&[(stale_key, "bbbbbbbb", 2)]);
        reback(&mut rewrite, &stale_file);
        repin_to_backing_file(&mut rewrite);
        assert!(!acc.absorb(rewrite).is_empty(), "the rewrite is disclosed");
        assert!(acc.rejects(stale_key), "the rewrite fails closed");
        assert_eq!(acc.pinned().count(), 1, "only the unchanged object stays");
        assert_eq!(
            acc.check_unchanged(),
            Ok(true),
            "the object that stayed is judged on its own pin"
        );
        assert!(acc.provider_changed(), "the history keeps the change");
    }

    #[test]
    fn absorbing_second_staging_of_a_touched_file_still_rejects() {
        // Two point-in-time proofs disagreeing (the drain never produces
        // this: settled identities skip re-staging): fail closed, like
        // today. Only a live scan supersedes a stale proof.
        // Engine-level twin: member_stop_rejected_staging_key_refuses_the_hold.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut first = plain_prearm_pin(key, "aaaaaaaa", 1);
        reback(&mut first, &file);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(first).is_empty());
        let mut second = plain_prearm_pin(key, "aaaaaaaa", 2);
        reback(&mut second, &file);
        let skipped = acc.absorb(second);
        assert!(acc.rejects(key), "proofs disagreeing still fail closed");
        assert!(!acc.supersedes(key), "no supersede without a live scan");
        assert_eq!(acc.pinned().count(), 0);
        assert!(
            !skipped.is_empty(),
            "the rejection is disclosed, not silent"
        );
    }

    #[test]
    fn absorbing_rotated_ctime_across_mount_views_still_rejects() {
        // Same file, same bytes, stepped ctime — but observed through a
        // different mount view (different mapping): the eviction would
        // drop a mount view the supersede cannot re-prove, so the
        // rotation fails closed. Named residual: multi-mount churn keeps
        // today's reject (single-mount churn supersedes).
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut staged = plain_prearm_pin(key, "aaaaaaaa", 1);
        reback(&mut staged, &file);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(staged).is_empty());
        let mut scan = image_pins(&[(key, "aaaaaaaa", 2)]);
        reback(&mut scan, &file);
        let mut view = acc.by_id.values().next().unwrap().mapping;
        view.mount_id = view.mount_id.wrapping_add(1);
        scan.by_id.values_mut().next().unwrap().mapping = view;
        let skipped = acc.absorb(scan);
        assert!(acc.rejects(key), "a cross-view rotation fails closed");
        assert!(!acc.supersedes(key), "no supersede across mount views");
        assert_eq!(acc.pinned().count(), 0);
        assert!(
            !skipped.is_empty(),
            "the rejection is disclosed, not silent"
        );
    }

    #[test]
    fn absorbing_unhashed_rotation_sides_still_rejects() {
        // A rotation both sides must hash: an empty digest proves no
        // bytes, so an unhashed side fails closed whichever side it is
        // on (either side alone, or both).
        for (kept_sha, scan_sha) in [("aaaaaaaa", ""), ("", "aaaaaaaa"), ("", "")] {
            let key = ObjectKey {
                device: Device { major: 8, minor: 1 },
                inode: INODE,
            };
            let dir = tempfile::tempdir().unwrap();
            let file = backing_file(&dir, "provider.so");
            let mut staged = plain_prearm_pin(key, kept_sha, 1);
            reback(&mut staged, &file);
            let mut acc = PinnedObjects::empty();
            assert!(acc.absorb(staged).is_empty());
            let mut scan = image_pins(&[(key, scan_sha, 2)]);
            reback(&mut scan, &file);
            let staged_mapping = acc.by_id.values().next().unwrap().mapping;
            scan.by_id.values_mut().next().unwrap().mapping = staged_mapping;
            let skipped = acc.absorb(scan);
            assert!(
                acc.rejects(key),
                "unhashed side {kept_sha:?}/{scan_sha:?} rejects"
            );
            assert!(!acc.supersedes(key), "no supersede without two digests");
            assert_eq!(acc.pinned().count(), 0);
            assert!(!skipped.is_empty(), "the rejection is disclosed");
        }
    }

    #[test]
    fn absorbing_rotation_against_a_proven_pre_rejects_and_spares_the_pre() {
        // A witness-proven pre-copy-up observation never supersedes: the
        // proof outranks the rotation, so the key fails closed. A kept
        // pre survives the rejection; a newcomer pre is not filed.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        // Newcomer pre against a kept plain: the key rejects and the
        // plain is evicted, while the unfiled pre stands nowhere.
        let mut staged = plain_prearm_pin(key, "aaaaaaaa", 1);
        reback(&mut staged, &file);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(staged).is_empty());
        let mut scan = image_pins(&[(key, "aaaaaaaa", 2)]);
        reback(&mut scan, &file);
        let staged_mapping = acc.by_id.values().next().unwrap().mapping;
        scan.by_id.values_mut().next().unwrap().mapping = staged_mapping;
        mark_pre_copy_up(&mut scan);
        let skipped = acc.absorb(scan);
        assert!(acc.rejects(key), "a newcomer pre fails the key closed");
        assert!(!acc.supersedes(key), "a pre never supersedes");
        assert_eq!(acc.pinned().count(), 0);
        assert!(!skipped.is_empty(), "the rejection is disclosed");
        // Plain newcomer against a kept pre: the key rejects and the
        // proven pre survives it.
        let mut staged = plain_prearm_pin(key, "aaaaaaaa", 1);
        reback(&mut staged, &file);
        mark_pre_copy_up(&mut staged);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(staged).is_empty());
        let mut scan = image_pins(&[(key, "aaaaaaaa", 2)]);
        reback(&mut scan, &file);
        let staged_mapping = acc.by_id.values().next().unwrap().mapping;
        scan.by_id.values_mut().next().unwrap().mapping = staged_mapping;
        let skipped = acc.absorb(scan);
        assert!(acc.rejects(key), "a kept pre fails the key closed");
        assert!(!acc.supersedes(key), "a pre never supersedes");
        assert_eq!(acc.pinned().count(), 1, "the proven pre survives");
        assert!(
            acc.by_id.values().next().unwrap().pre_copy_up,
            "the survivor is the pre"
        );
        // Nothing was evicted (the pre stands), so no skip files: the
        // spare-pre silence is today's behavior, unchanged here.
        assert!(
            skipped.is_empty(),
            "a spared pre discloses nothing: {skipped:?}"
        );
    }

    #[test]
    fn absorbing_same_mapping_distinct_files_still_rejects() {
        // Same maps key, same mount view, same digest, stepped ctime —
        // but two kernel files (non-unique inode numbers, or a forgery):
        // same_kernel_file refuses, so the group fails closed.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let mut staged = plain_prearm_pin(key, "aaaaaaaa", 1);
        reback(&mut staged, &backing_file(&dir, "first.so"));
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(staged).is_empty());
        let mut scan = image_pins(&[(key, "aaaaaaaa", 2)]);
        reback(&mut scan, &backing_file(&dir, "second.so"));
        let staged_mapping = acc.by_id.values().next().unwrap().mapping;
        scan.by_id.values_mut().next().unwrap().mapping = staged_mapping;
        let skipped = acc.absorb(scan);
        assert!(acc.rejects(key), "distinct files fail closed");
        assert!(!acc.supersedes(key), "no supersede across files");
        assert_eq!(acc.pinned().count(), 0);
        assert!(!skipped.is_empty(), "the rejection is disclosed");
    }

    #[test]
    fn absorbing_rotated_pin_fd_dev_divergent_scan_still_rejects() {
        // Same file, same digest, rotated pin — but the held-fd device
        // disagrees (the snapshot-twin shape: one mount view over two
        // subvolume devices; the divergence is forged here because one
        // file always records one device). The merge already failed on
        // the pin, and the rotation arm must not revive the device
        // disagreement: fail closed.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut staged = plain_prearm_pin(key, "aaaaaaaa", 1);
        reback(&mut staged, &file);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(staged).is_empty());
        let mut scan = image_pins(&[(key, "aaaaaaaa", 2)]);
        reback(&mut scan, &file);
        let staged_mapping = acc.by_id.values().next().unwrap().mapping;
        let entry = scan.by_id.values_mut().next().unwrap();
        entry.mapping = staged_mapping;
        entry.fd_dev = entry.fd_dev.wrapping_add(1);
        let skipped = acc.absorb(scan);
        assert!(acc.rejects(key), "a device disagreement fails closed");
        assert!(!acc.supersedes(key), "no supersede across devices");
        assert_eq!(acc.pinned().count(), 0);
        assert!(!skipped.is_empty(), "the rejection is disclosed");
    }

    /// Distinct, ordered proof instants for the rotation fixtures (the
    /// kept pin's verification precedes the incoming one), far from any
    /// real `CLOCK_MONOTONIC` reading so an absorb-time stamp never
    /// matches by accident.
    const ROTATION_KEPT_PROOF_NS: u64 = 1_000;
    const ROTATION_INCOMING_PROOF_NS: u64 = 2_000;

    #[test]
    fn absorbing_supersede_rotates_in_place_and_keeps_custody() {
        // In-place rotation: the kept id survives with the fresh pin and
        // merged raws; view ownership, claims and proven targets for it
        // are preserved (never scrubbed), while the rotation is recorded.
        // No slot retires and no second object is minted for one file.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut staged = plain_prearm_pin(key, "aaaaaaaa", 1);
        reback(&mut staged, &file);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(staged).is_empty());
        let kept = acc.pinned().next().unwrap().id;
        let kept_raw = acc.raw_to_id.iter().next().unwrap().0.clone();
        let view = crate::process::ProcessViewId(7);
        acc.raw_ownership
            .entry(view)
            .or_default()
            .file_fresh(kept_raw.clone());
        acc.ownership.entry(view).or_default().pins.push(kept);
        acc.ownership
            .entry(view)
            .or_default()
            .targets
            .push((kept, 0x1000));
        acc.proven_targets.insert((kept, 0x1000));
        let mut scan = image_pins(&[(key, "aaaaaaaa", 2)]);
        reback(&mut scan, &file);
        let staged_mapping = acc.by_id.values().next().unwrap().mapping;
        scan.by_id.values_mut().next().unwrap().mapping = staged_mapping;
        acc.by_id
            .get(&kept)
            .unwrap()
            .last_ok_ns
            .set(Some(ROTATION_KEPT_PROOF_NS));
        scan.by_id
            .values()
            .next()
            .unwrap()
            .last_ok_ns
            .set(Some(ROTATION_INCOMING_PROOF_NS));
        let skipped = acc.absorb(scan);
        assert!(!acc.rejects(key), "a touched file is not a collision");
        assert!(acc.supersedes(key), "the rotation is recorded");
        assert!(skipped.is_empty(), "{skipped:?}");
        assert!(acc.by_id.contains_key(&kept), "the id is stable");
        assert_eq!(
            acc.by_id.get(&kept).unwrap().pin.test_parts().2,
            (2, 7),
            "the pin rotates in place"
        );
        assert_eq!(
            acc.by_id.get(&kept).unwrap().last_ok_ns.get(),
            Some(ROTATION_INCOMING_PROOF_NS),
            "the rotated pin's proof is the incoming verification instant"
        );
        assert_eq!(
            acc.raw_to_id.get(&kept_raw),
            Some(&kept),
            "the kept raw survives"
        );
        assert_eq!(
            acc.raw_to_id.values().filter(|id| **id == kept).count(),
            2,
            "the scan raw merges onto the kept id"
        );
        assert!(
            acc.raw_ownership
                .get(&view)
                .is_some_and(|raws| raws.contains(&kept_raw)),
            "the kept raw ownership survives"
        );
        for claims in acc.ownership.values() {
            assert!(claims.pins.contains(&kept), "kept pin claims survive");
            assert!(
                claims.targets.iter().any(|(id, _)| *id == kept),
                "kept target claims survive"
            );
        }
        assert!(
            acc.proven_targets.contains(&(kept, 0x1000)),
            "kept proven targets survive"
        );
        assert_eq!(acc.pinned().count(), 1, "one file, one object");
    }

    #[test]
    fn absorbing_same_file_rotation_under_a_moved_path_still_rejects() {
        // Same file, same bytes, stepped ctime — but the observation
        // moved path (a rename): the retained spelling dangles, so the
        // rotation fails closed through the collision path instead of
        // superseding.
        // Engine-level twin: e07_same_key_renamed_path_replaces_stale_module.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut staged = plain_prearm_pin(key, "aaaaaaaa", 1);
        reback(&mut staged, &file);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(staged).is_empty());
        let mut scan = image_pins(&[(key, "aaaaaaaa", 2)]);
        reback(&mut scan, &file);
        let staged_mapping = acc.by_id.values().next().unwrap().mapping;
        scan.by_id.values_mut().next().unwrap().mapping = staged_mapping;
        repath_single_pin(&mut scan, "/usr/lib/softhsm/libsofthsm2-moved.so");
        let skipped = acc.absorb(scan);
        assert!(acc.rejects(key), "a moved path fails closed");
        assert!(!acc.supersedes(key), "no supersede across a rename");
        assert_eq!(acc.pinned().count(), 0);
        assert!(!skipped.is_empty(), "the rejection is disclosed");
    }

    /// Two scan views in different mount namespaces rotated onto one
    /// id, with custody filed through the production scan-aliasing path
    /// on both sides (raw row plus pin claim, as the run-learned commit
    /// does: absorb, then `alias_scanned_module_under`). View B carries
    /// a distinct mount namespace, so its raw differs from A's and the
    /// newcomer removal below must drain exactly that raw.
    struct TwoViewCustody {
        acc: PinnedObjects,
        kept: PinnedObjectId,
        raw_a: RawObjectInstance,
        raw_b: RawObjectInstance,
        module_a: ScannedModule,
        view_a: crate::process::ProcessViewId,
        view_b: crate::process::ProcessViewId,
    }

    fn aliased_two_view_rotation(dir: &tempfile::TempDir) -> TwoViewCustody {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let file = backing_file(dir, "provider.so");
        let view_a = crate::process::ProcessViewId(11);
        let view_b = crate::process::ProcessViewId(12);
        let mut module_a = module(key);
        module_a.view = view_a;
        let mut module_b = module(key);
        module_b.view = view_b;
        module_b.mount_namespace = crate::process::MountNamespaceId {
            device: 1,
            inode: 424242,
        };
        let mut first = view_pin(&module_a, key.device.minor + 1, "aaaaaaaa", 1, false);
        reback(&mut first, &file);
        let raw_a = first.raw_to_id.keys().next().unwrap().clone();
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(first).is_empty());
        let kept = acc.pinned().next().unwrap().id;
        acc.alias_scanned_module_under_capped(&module_a, view_a, usize::MAX);
        let mut second = view_pin(&module_b, key.device.minor + 1, "aaaaaaaa", 2, false);
        reback(&mut second, &file);
        let kept_mapping = acc.by_id.values().next().unwrap().mapping;
        second.by_id.values_mut().next().unwrap().mapping = kept_mapping;
        let raw_b = second.raw_to_id.keys().next().unwrap().clone();
        assert_ne!(raw_a, raw_b, "two namespaces file two raws");
        let skipped = acc.absorb(second);
        assert!(!acc.rejects(key), "a touched file is not a collision");
        assert!(acc.supersedes(key), "the rotation is recorded");
        assert!(skipped.is_empty(), "{skipped:?}");
        assert!(acc.by_id.contains_key(&kept), "the id is stable");
        assert_eq!(acc.raw_to_id.get(&raw_a), Some(&kept), "A's raw survives");
        assert_eq!(acc.raw_to_id.get(&raw_b), Some(&kept), "B's raw merges");
        acc.alias_scanned_module_under_capped(&module_b, view_b, usize::MAX);
        assert!(
            acc.module_aliased_under(&module_a, view_a),
            "the long-lived view stays aliased"
        );
        assert!(
            acc.module_aliased_under(&module_b, view_b),
            "the newcomer view is aliased before removal"
        );
        TwoViewCustody {
            acc,
            kept,
            raw_a,
            raw_b,
            module_a,
            view_a,
            view_b,
        }
    }

    #[test]
    fn absorbing_rotation_across_views_survives_newcomer_view_removal() {
        // Two scan views share one provider file: the long-lived view A
        // pins generation 1, the newcomer view B observes generation 2.
        // The rotation merges B's raw onto A's kept id; removing B then
        // prunes only B's raw — the fresh object, its alias and A's
        // module aliasing survive (no eviction orphans them).
        let dir = tempfile::tempdir().unwrap();
        let custody = aliased_two_view_rotation(&dir);
        let TwoViewCustody {
            mut acc,
            kept,
            raw_a,
            raw_b,
            module_a,
            view_a,
            view_b,
        } = custody;
        // The newcomer view goes: only its raw is pruned.
        let removed = acc.retire_view_only_if_proven_gone(view_b, RetirementProof::Exited);
        assert!(removed.is_some(), "the newcomer view removal must execute");
        assert!(
            removed.unwrap().pins.contains(&kept),
            "the retired claims name the kept id"
        );
        assert!(
            acc.by_id.contains_key(&kept),
            "the fresh object survives newcomer removal"
        );
        assert_eq!(
            acc.raw_to_id.get(&raw_a),
            Some(&kept),
            "the long-lived alias survives"
        );
        assert!(
            !acc.raw_to_id.contains_key(&raw_b),
            "the newcomer raw is pruned"
        );
        assert!(
            acc.module_aliased_under(&module_a, view_a),
            "the long-lived view stays aliased after newcomer removal"
        );
        assert!(
            !acc.raw_ownership.contains_key(&view_b),
            "the retired view files no raw rows"
        );
        assert_eq!(acc.pinned().count(), 1, "one file, one object");
    }

    #[test]
    fn absorbing_rotation_shared_alias_survives_newcomer_view_removal() {
        // Same-namespace views share one scan raw (a raw carries no
        // view): A pins generation 1, newcomer B observes generation 2,
        // both file custody through the production aliasing path.
        // Removing B must prune nothing — the shared raw stays retained
        // through A — while B's own ownership rows drop.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let view_a = crate::process::ProcessViewId(11);
        let view_b = crate::process::ProcessViewId(12);
        let mut module_a = module(key);
        module_a.view = view_a;
        let mut module_b = module(key);
        module_b.view = view_b;
        let mut first = view_pin(&module_a, key.device.minor + 1, "aaaaaaaa", 1, false);
        reback(&mut first, &file);
        let raw_a = first.raw_to_id.keys().next().unwrap().clone();
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(first).is_empty());
        let kept = acc.pinned().next().unwrap().id;
        acc.alias_scanned_module_under_capped(&module_a, view_a, usize::MAX);
        let mut second = view_pin(&module_b, key.device.minor + 1, "aaaaaaaa", 2, false);
        reback(&mut second, &file);
        let kept_mapping = acc.by_id.values().next().unwrap().mapping;
        second.by_id.values_mut().next().unwrap().mapping = kept_mapping;
        let raw_b = second.raw_to_id.keys().next().unwrap().clone();
        assert_eq!(raw_a, raw_b, "one namespace files one shared raw");
        let skipped = acc.absorb(second);
        assert!(!acc.rejects(key), "a touched file is not a collision");
        assert!(acc.supersedes(key), "the rotation is recorded");
        assert!(skipped.is_empty(), "{skipped:?}");
        acc.alias_scanned_module_under_capped(&module_b, view_b, usize::MAX);
        let removed = acc.retire_view_only_if_proven_gone(view_b, RetirementProof::Exited);
        assert!(removed.is_some(), "the newcomer view removal must execute");
        assert!(
            acc.by_id.contains_key(&kept),
            "the fresh object survives newcomer removal"
        );
        assert_eq!(
            acc.raw_to_id.get(&raw_a),
            Some(&kept),
            "the shared alias survives through the long-lived view"
        );
        assert!(
            acc.module_aliased_under(&module_a, view_a),
            "the long-lived view stays aliased after newcomer removal"
        );
        assert!(
            !acc.raw_ownership.contains_key(&view_b),
            "the retired view files no raw rows"
        );
        assert_eq!(acc.pinned().count(), 1, "one file, one object");
    }

    #[test]
    fn absorbing_rotation_newcomer_view_excepted_keep_spares_its_raw() {
        // The except-carry shape: the newcomer view retires with the
        // kept id in the keep set, so its raw is spared by the keep
        // disjunct even though no surviving view files it.
        let dir = tempfile::tempdir().unwrap();
        let custody = aliased_two_view_rotation(&dir);
        let TwoViewCustody {
            mut acc,
            kept,
            raw_a,
            raw_b,
            module_a,
            view_a,
            view_b,
        } = custody;
        let removed = acc.retire_view_except_proven(
            view_b,
            RetirementProof::Exited,
            &std::collections::BTreeSet::from([kept]),
        );
        assert!(removed.is_some(), "the newcomer view removal must execute");
        assert!(
            acc.by_id.contains_key(&kept),
            "the kept object stays resolvable"
        );
        assert_eq!(
            acc.raw_to_id.get(&raw_b),
            Some(&kept),
            "the excepted newcomer raw is spared"
        );
        assert_eq!(
            acc.raw_to_id.get(&raw_a),
            Some(&kept),
            "the long-lived alias survives"
        );
        assert!(
            acc.module_aliased_under(&module_a, view_a),
            "the long-lived view stays aliased"
        );
        assert_eq!(acc.pinned().count(), 1, "one file, one object");
    }

    #[test]
    fn absorbing_rotation_unowned_id_drains_its_retained_raw() {
        // No dangling raw-to-id rows: the long-lived view's claims are
        // dropped first (the post-bind scrub shape), so when the
        // newcomer view retires the kept id is unowned and both the id
        // and its still-filed raws drain, even the raw the surviving
        // view still files. Module aliasing then fails closed.
        let dir = tempfile::tempdir().unwrap();
        let custody = aliased_two_view_rotation(&dir);
        let TwoViewCustody {
            mut acc,
            kept,
            raw_a,
            raw_b,
            module_a,
            view_a,
            view_b,
        } = custody;
        acc.drop_view_claims(view_a);
        let removed = acc.retire_view_only_if_proven_gone(view_b, RetirementProof::Exited);
        assert!(removed.is_some(), "the newcomer view removal must execute");
        assert!(
            !acc.by_id.contains_key(&kept),
            "the unowned id is collected"
        );
        assert!(
            !acc.raw_to_id.contains_key(&raw_a),
            "the unowned id drains its retained raw"
        );
        assert!(
            !acc.raw_to_id.contains_key(&raw_b),
            "the newcomer raw is pruned"
        );
        assert!(
            !acc.module_aliased_under(&module_a, view_a),
            "aliasing fails closed once the raw drains"
        );
        assert_eq!(acc.pinned().count(), 0, "nothing is stranded");
    }

    #[test]
    fn prearm_alias_survives_its_only_view_retirement() {
        // Pre-arm aliases are view-independent operator inputs (like
        // manifest aliases): when the only claiming view retires, the
        // namespace-less retained chain keeps the id resolvable instead
        // of collecting it as unowned.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let view = crate::process::ProcessViewId(11);
        let mut staged = plain_prearm_pin(key, "aaaaaaaa", 1);
        reback(&mut staged, &file);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(staged).is_empty());
        let id = acc.pinned().next().unwrap().id;
        let raw = acc.raw_to_id.keys().next().unwrap().clone();
        assert!(
            raw.mount_namespace.is_none(),
            "the pre-arm alias files namespace-less"
        );
        acc.ownership.entry(view).or_default().pins.push(id);
        let removed = acc.retire_view_only_if_proven_gone(view, RetirementProof::Exited);
        assert!(removed.is_some(), "the retirement must execute");
        assert!(
            acc.by_id.contains_key(&id),
            "the pre-arm id survives its only view's retirement"
        );
        assert_eq!(
            acc.raw_to_id.get(&raw),
            Some(&id),
            "the pre-arm alias stays filed"
        );
        assert_eq!(acc.pinned().count(), 1, "one file, one object");
    }

    #[test]
    fn manifest_alias_survives_its_only_view_retirement() {
        // Manifest aliases file namespace-less like pre-arm aliases,
        // so the same retained chain keeps the id resolvable when its
        // only claiming view retires (no overlay rotation is involved:
        // a single absorb, then the retirement).
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let view = crate::process::ProcessViewId(11);
        let mut staged = manifest_pin(key, "aaaaaaaa", 1);
        reback(&mut staged, &file);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(staged).is_empty());
        let id = acc.pinned().next().unwrap().id;
        let raw = acc.raw_to_id.keys().next().unwrap().clone();
        assert!(
            raw.mount_namespace.is_none(),
            "the manifest alias files namespace-less"
        );
        acc.ownership.entry(view).or_default().pins.push(id);
        let removed = acc.retire_view_only_if_proven_gone(view, RetirementProof::Exited);
        assert!(removed.is_some(), "the retirement must execute");
        assert!(
            acc.by_id.contains_key(&id),
            "the manifest id survives its only view's retirement"
        );
        assert_eq!(
            acc.raw_to_id.get(&raw),
            Some(&id),
            "the manifest alias stays filed"
        );
        assert_eq!(acc.pinned().count(), 1, "one file, one object");
    }

    #[test]
    fn unrelated_retirement_spares_claimless_carried_pins() {
        // Unowned is computed from the REMOVED view's claims only: a
        // carried (claimless) pin that the removed view never claimed
        // cannot be collected by its retirement. (This is the mechanism
        // that makes provider-free eviction of claimless exploratory
        // views safe for carried coverage: empty claims prune nothing.)
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let view_v = crate::process::ProcessViewId(11);
        let view_w = crate::process::ProcessViewId(12);
        let mut module_v = module(key);
        module_v.view = view_v;
        let mut pins = view_pin(&module_v, key.device.minor + 1, "aaaaaaaa", 1, false);
        reback(&mut pins, &file);
        let carried_raw = pins.raw_to_id.keys().next().unwrap().clone();
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(pins).is_empty());
        let carried = acc.pinned().next().unwrap().id;
        acc.alias_scanned_module_under_capped(&module_v, view_v, usize::MAX);
        acc.drop_view_claims(view_v);
        assert!(
            acc.view_claims(view_v).is_none(),
            "the carried view files no claims"
        );
        acc.ownership.entry(view_w).or_default();
        let removed = acc.retire_view_only_if_proven_gone(view_w, RetirementProof::Exited);
        assert!(removed.is_some(), "the retirement must execute");
        assert!(
            acc.by_id.contains_key(&carried),
            "the unrelated retirement spares the carried pin"
        );
        assert_eq!(
            acc.raw_to_id.get(&carried_raw),
            Some(&carried),
            "the carried alias stays filed"
        );
        assert_eq!(acc.pinned().count(), 1, "one file, one object");
    }

    #[test]
    fn drop_view_claims_bumps_revision_once_per_claimed_drop() {
        // Revision discipline: dropping a claimed view bumps the
        // membership revision (pin sweeps must re-run); dropping an
        // already claimless view is a no-op that bumps nothing.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let view = crate::process::ProcessViewId(11);
        let mut module_v = module(key);
        module_v.view = view;
        let mut pins = view_pin(&module_v, key.device.minor + 1, "aaaaaaaa", 1, false);
        reback(&mut pins, &file);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(pins).is_empty());
        acc.alias_scanned_module_under_capped(&module_v, view, usize::MAX);
        assert!(
            acc.view_claims(view).is_some(),
            "the fixture files claims before the drop"
        );
        let before = acc.revision();
        acc.drop_view_claims(view);
        assert_eq!(
            acc.revision(),
            before + 1,
            "dropping a claimed view bumps the revision"
        );
        assert!(
            acc.view_claims(view).is_none(),
            "the drop removes the view's claims"
        );
        acc.drop_view_claims(view);
        assert_eq!(
            acc.revision(),
            before + 1,
            "dropping an already claimless view bumps nothing"
        );
    }

    /// The kept staging and the incoming scan of one touched file, with
    /// the mount ids aligned (one file, one mount) and the given overlay
    /// flags on each side.
    fn rotation_pair(
        dir: &tempfile::TempDir,
        key: ObjectKey,
        kept_overlay: bool,
        incoming_overlay: bool,
    ) -> (PinnedObjects, PinnedObjects) {
        let file = backing_file(dir, "provider.so");
        let mut staged = plain_prearm_pin(key, "aaaaaaaa", 1);
        reback(&mut staged, &file);
        for entry in staged.by_id.values_mut() {
            entry.overlay = kept_overlay;
        }
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(staged).is_empty());
        let mut scan = image_pins(&[(key, "aaaaaaaa", 2)]);
        reback(&mut scan, &file);
        let staged_mapping = acc.by_id.values().next().unwrap().mapping;
        for entry in scan.by_id.values_mut() {
            entry.mapping = staged_mapping;
            entry.overlay = incoming_overlay;
        }
        (acc, scan)
    }

    /// An overlayfs side never rotates: a data copy-up keeps the overlay
    /// `(dev, ino)`, the bytes and the path while only ctime moves, so the
    /// fd identity cannot tell the lower-backed kept fd from the upper
    /// file. Either side being an overlay open falls through to the
    /// disclosed fail-closed rejection, with no supersede and no merge.
    #[test]
    fn absorbing_overlay_ctime_rotation_still_rejects() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        for (kept_overlay, incoming_overlay) in [(true, true), (true, false), (false, true)] {
            let dir = tempfile::tempdir().unwrap();
            let (mut acc, scan) = rotation_pair(&dir, key, kept_overlay, incoming_overlay);
            let case = format!("kept_overlay={kept_overlay} incoming_overlay={incoming_overlay}");
            let skipped = acc.absorb(scan);
            assert!(acc.rejects(key), "{case}: the copy-up shape fails closed");
            assert!(!acc.supersedes(key), "{case}: no rotation is recorded");
            assert_eq!(acc.pinned().count(), 0, "{case}: no object routes");
            assert!(!skipped.is_empty(), "{case}: the rejection is disclosed");
        }
        // Control: the same pair without overlay rotates.
        let dir = tempfile::tempdir().unwrap();
        let (mut acc, scan) = rotation_pair(&dir, key, false, false);
        assert!(acc.absorb(scan).is_empty());
        assert!(acc.supersedes(key), "the plain pair rotates");
    }

    /// An object already seen changed keeps its first bracket through a
    /// rotation: the window never starts after the change or after its
    /// own end, and the incoming proof instant never overwrites it. The
    /// pin still rotates, so the live gate judges the re-proved pin.
    #[test]
    fn absorbing_rotation_keeps_a_latched_change_bracket() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let (mut acc, scan) = rotation_pair(&dir, key, false, false);
        let kept = acc.pinned().next().unwrap().id;
        acc.by_id
            .get(&kept)
            .unwrap()
            .last_ok_ns
            .set(Some(ROTATION_KEPT_PROOF_NS));
        // The forged pin never matches the backing file: the held-fd check
        // detects a change and latches this object.
        assert_eq!(acc.check_unchanged(), Ok(false));
        let before = acc.change_bracket(kept).expect("the change is bracketed");
        assert_eq!(before.last_ok_ns, ROTATION_KEPT_PROOF_NS);
        assert!(before.detected_ns >= before.last_ok_ns);
        let incoming_late = before.detected_ns.saturating_add(1_000_000_000);
        scan.by_id
            .values()
            .next()
            .unwrap()
            .last_ok_ns
            .set(Some(incoming_late));
        assert!(acc.absorb(scan).is_empty());
        assert!(acc.supersedes(key), "the pin rotates");
        assert_eq!(
            acc.by_id.get(&kept).unwrap().pin.test_parts().2,
            (2, 7),
            "the rotated pin is kept"
        );
        let after = acc.change_bracket(kept).expect("the bracket stays");
        assert_eq!(
            (after.last_ok_ns, after.detected_ns, after.previous_ino),
            (before.last_ok_ns, before.detected_ns, before.previous_ino),
            "the first bracket is untouched"
        );
        assert!(
            after.last_ok_ns <= after.detected_ns,
            "the window is ordered"
        );
        assert!(acc.provider_changed(), "the history stays latched");
    }

    /// The rotation carries the proof flags the ordinary merge carries: a
    /// collapse stays sticky and the pin-time maps rendering survives
    /// under the same full mapping, on both the rotating and the stale
    /// branch.
    #[test]
    fn absorbing_rotation_carries_collapse_and_maps_rendering() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let rendered = ObjectKey {
            device: Device {
                major: 0,
                minor: 77,
            },
            inode: INODE + 9,
        };
        for stale in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let (mut acc, mut scan) = rotation_pair(&dir, key, false, false);
            let kept = acc.pinned().next().unwrap().id;
            if stale {
                // The kept pin is the newer one: the scan is a stale look.
                acc.by_id.get_mut(&kept).unwrap().pin = scan.by_id.values().next().unwrap().pin;
                let mut older = plain_prearm_pin(key, "aaaaaaaa", 0);
                std::mem::swap(
                    &mut scan.by_id.values_mut().next().unwrap().pin,
                    &mut older.by_id.values_mut().next().unwrap().pin,
                );
            }
            for entry in scan.by_id.values_mut() {
                entry.collapsed = true;
                entry.probed_maps_key = Some(rendered);
            }
            assert!(acc.absorb(scan).is_empty());
            assert_eq!(acc.supersedes(key), !stale, "stale={stale}");
            let kept_entry = acc.by_id.get(&kept).unwrap();
            assert!(kept_entry.collapsed, "stale={stale}: the collapse carries");
            assert_eq!(
                kept_entry.probed_maps_key,
                Some(rendered),
                "stale={stale}: the maps rendering carries"
            );
        }
    }

    /// Two pin sets that differ only in a recorded rotation are different
    /// content: staging G1 plus a rotated scan G2 is not staging G2 plus a
    /// merged scan G2.
    #[test]
    fn same_pin_content_distinguishes_superseded_keys() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let one = image_pins(&[(key, "aaaaaaaa", 2)]);
        let mut rotated = one.clone();
        assert!(one.same_pin_content(&rotated));
        rotated.superseded_keys.insert(key);
        assert!(
            !one.same_pin_content(&rotated),
            "a recorded rotation is content"
        );
        assert!(!rotated.same_pin_content(&one), "in both directions");
    }

    #[test]
    fn absorbing_stale_rotation_observation_merges_without_superseding() {
        // A rotation observation older than the kept pin (a delayed scan
        // meeting a fresher staging) must not move the pin backwards:
        // its raw merges onto the kept entry, silently, with no marker
        // and no rejection.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut staged = plain_prearm_pin(key, "aaaaaaaa", 2);
        reback(&mut staged, &file);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(staged).is_empty());
        let kept = acc.pinned().next().unwrap().id;
        let mut scan = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut scan, &file);
        let staged_mapping = acc.by_id.values().next().unwrap().mapping;
        scan.by_id.values_mut().next().unwrap().mapping = staged_mapping;
        let skipped = acc.absorb(scan);
        assert!(!acc.rejects(key), "a stale look is not a collision");
        assert!(!acc.supersedes(key), "a stale look records no rotation");
        assert!(skipped.is_empty(), "{skipped:?}");
        assert!(acc.by_id.contains_key(&kept), "the id is stable");
        assert_eq!(
            acc.by_id.get(&kept).unwrap().pin.test_parts().2,
            (2, 7),
            "the pin never moves backwards"
        );
        assert_eq!(
            acc.raw_to_id.values().filter(|id| **id == kept).count(),
            2,
            "the stale raw merges onto the kept id"
        );
        assert_eq!(acc.pinned().count(), 1, "one file, one object");
    }

    #[test]
    fn absorbing_supersede_markers_carry_through_absorb() {
        // Supersede markers travel with the pins: absorbing a set that
        // superseded a key marks the key here too, whichever commit path
        // the pins take.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut staged = plain_prearm_pin(key, "aaaaaaaa", 1);
        reback(&mut staged, &file);
        let mut rotated = PinnedObjects::empty();
        assert!(rotated.absorb(staged).is_empty());
        let mut scan = image_pins(&[(key, "aaaaaaaa", 2)]);
        reback(&mut scan, &file);
        let staged_mapping = rotated.by_id.values().next().unwrap().mapping;
        scan.by_id.values_mut().next().unwrap().mapping = staged_mapping;
        assert!(rotated.absorb(scan).is_empty());
        assert!(rotated.supersedes(key), "the rotation is recorded");
        let mut acc = PinnedObjects::empty();
        let skipped = acc.absorb(rotated);
        assert!(skipped.is_empty(), "{skipped:?}");
        assert!(acc.supersedes(key), "the marker carries through absorb");
    }

    #[test]
    fn absorbing_rotation_with_several_kept_identities_fails_closed() {
        // In-place rotation needs a unique target: several kept
        // identities under one key fail closed even when every side
        // matches (unreachable through absorb — the pair arm only files
        // pre-involved seconds — so this crafts the shape directly).
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut staged = plain_prearm_pin(key, "aaaaaaaa", 1);
        reback(&mut staged, &file);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(staged).is_empty());
        let twin = acc.by_id.values().next().unwrap().clone();
        acc.by_id.insert(PinnedObjectId(424242), twin);
        let mut scan = image_pins(&[(key, "aaaaaaaa", 2)]);
        reback(&mut scan, &file);
        let staged_mapping = acc.by_id.values().next().unwrap().mapping;
        scan.by_id.values_mut().next().unwrap().mapping = staged_mapping;
        let skipped = acc.absorb(scan);
        assert!(acc.rejects(key), "several kept identities fail closed");
        assert!(!acc.supersedes(key), "no rotation without a unique target");
        assert!(!skipped.is_empty(), "the rejection is disclosed");
    }

    #[test]
    fn absorbing_same_generation_scan_merges_into_the_staged_pin() {
        // Control: without rotation (equal pins) the scan merges into
        // the staged pin instead of conflicting — the mount views agree,
        // so only a stepped ctime can reach the supersede arm.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut staged = plain_prearm_pin(key, "aaaaaaaa", 1);
        reback(&mut staged, &file);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(staged).is_empty());
        let mut scan = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut scan, &file);
        let staged_mapping = acc.by_id.values().next().unwrap().mapping;
        scan.by_id.values_mut().next().unwrap().mapping = staged_mapping;
        let skipped = acc.absorb(scan);
        assert!(!acc.rejects(key), "one generation never collides");
        assert!(!acc.supersedes(key), "a merge is not a rotation");
        assert_eq!(acc.pinned().count(), 1, "the generation merges");
        assert!(skipped.is_empty(), "a merge files no skip: {skipped:?}");
    }

    /// A pre-arm proof with a same-generation scan merged onto it is
    /// scan-covered even though its representative raw is the pre-arm
    /// alias: a later direct staging of the next generation (same file,
    /// same bytes, stepped ctime) rotates in place and keeps the scan
    /// custody, never rejecting the key and evicting the object.
    #[test]
    fn absorbing_rotation_after_scan_merge_keeps_scan_custody_alive() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut staged = plain_prearm_pin(key, "aaaaaaaa", 1);
        reback(&mut staged, &file);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(staged).is_empty());
        let kept = acc.pinned().next().unwrap().id;
        let staged_mapping = acc.by_id.values().next().unwrap().mapping;
        let mut scan = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut scan, &file);
        scan.by_id.values_mut().next().unwrap().mapping = staged_mapping;
        assert!(acc.absorb(scan).is_empty(), "generation 1 merges");
        assert!(
            acc.by_id.get(&kept).unwrap().raw.mount_namespace.is_none(),
            "the representative stays the pre-arm alias"
        );
        let scan_raws: Vec<RawObjectInstance> = acc
            .raw_to_id
            .iter()
            .filter(|(raw, id)| **id == kept && raw.mount_namespace.is_some())
            .map(|(raw, _)| raw.clone())
            .collect();
        assert_eq!(
            scan_raws.len(),
            1,
            "the scan alias is filed under the kept id"
        );
        let mut second = plain_prearm_pin(key, "aaaaaaaa", 2);
        reback(&mut second, &file);
        second.by_id.values_mut().next().unwrap().mapping = staged_mapping;
        let skipped = acc.absorb(second);
        assert!(!acc.rejects(key), "scan custody must not be evicted");
        assert!(skipped.is_empty(), "{skipped:?}");
        assert!(acc.supersedes(key), "the rotation is recorded");
        assert!(acc.by_id.contains_key(&kept), "the id is stable");
        assert_eq!(
            acc.by_id.get(&kept).unwrap().pin.test_parts().2,
            (2, 7),
            "generation 2 rotates in"
        );
        assert_eq!(
            acc.raw_to_id.get(&scan_raws[0]),
            Some(&kept),
            "the scan alias keeps routing to the kept id"
        );
        // Control: without the scan alias two point-in-time proofs still
        // fail closed.
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut first = plain_prearm_pin(key, "aaaaaaaa", 1);
        reback(&mut first, &file);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(first).is_empty());
        let mut second = plain_prearm_pin(key, "aaaaaaaa", 2);
        reback(&mut second, &file);
        assert!(!acc.absorb(second).is_empty());
        assert!(acc.rejects(key), "proof versus proof fails closed");
    }

    /// Drives the divergent-spelling rotation shape: the pre-arm proof
    /// files generation 1 under `prearm_spelling`, a same-generation
    /// scan merges under `scan_spelling`, and generation 2 stages under
    /// the scan spelling. The rotation accepts the incoming path (it
    /// exactly matches a filed alias of the kept id) and keeps the scan
    /// custody; the representative stays the pre-arm alias throughout.
    fn assert_rotation_accepts_a_retained_scan_spelling(
        prearm_spelling: &str,
        scan_spelling: &str,
    ) {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut staged = plain_prearm_pin(key, "aaaaaaaa", 1);
        reback(&mut staged, &file);
        repath_single_pin(&mut staged, prearm_spelling);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(staged).is_empty());
        let kept = acc.pinned().next().unwrap().id;
        let staged_mapping = acc.by_id.values().next().unwrap().mapping;
        let mut scan = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut scan, &file);
        scan.by_id.values_mut().next().unwrap().mapping = staged_mapping;
        repath_single_pin(&mut scan, scan_spelling);
        assert!(acc.absorb(scan).is_empty(), "generation 1 merges");
        let spellings: std::collections::BTreeSet<String> = acc
            .raw_to_id
            .iter()
            .filter(|(_, id)| **id == kept)
            .map(|(raw, _)| raw.path.clone())
            .collect();
        assert_eq!(spellings.len(), 2, "both spellings file under the kept id");
        assert!(
            spellings.contains(prearm_spelling) && spellings.contains(scan_spelling),
            "the filed spellings are the divergent pair: {spellings:?}"
        );
        assert!(
            acc.by_id.get(&kept).unwrap().raw.mount_namespace.is_none(),
            "the representative stays the pre-arm alias"
        );
        let mut second = plain_prearm_pin(key, "aaaaaaaa", 2);
        reback(&mut second, &file);
        second.by_id.values_mut().next().unwrap().mapping = staged_mapping;
        repath_single_pin(&mut second, scan_spelling);
        let skipped = acc.absorb(second);
        assert!(!acc.rejects(key), "scan custody must not be evicted");
        assert!(skipped.is_empty(), "{skipped:?}");
        assert!(acc.supersedes(key), "the rotation is recorded");
        assert!(acc.by_id.contains_key(&kept), "the id is stable");
        assert_eq!(
            acc.by_id.get(&kept).unwrap().pin.test_parts().2,
            (2, 7),
            "generation 2 rotates in"
        );
        assert!(
            acc.raw_to_id.iter().any(|(raw, id)| *id == kept
                && raw.mount_namespace.is_some()
                && raw.path == scan_spelling),
            "the scan spelling keeps routing to the kept id"
        );
    }

    #[test]
    fn absorbing_rotation_accepts_a_retained_scan_spelling_lib() {
        // Pre-arm representative `/usr/lib`, scan and incoming `/lib`.
        assert_rotation_accepts_a_retained_scan_spelling(
            "/usr/lib/softhsm/libsofthsm2.so",
            "/lib/softhsm/libsofthsm2.so",
        );
    }

    #[test]
    fn absorbing_rotation_accepts_a_retained_scan_spelling_usr_lib() {
        // The inverse order: pre-arm representative `/lib`, scan and
        // incoming `/usr/lib`.
        assert_rotation_accepts_a_retained_scan_spelling(
            "/lib/softhsm/libsofthsm2.so",
            "/usr/lib/softhsm/libsofthsm2.so",
        );
    }

    #[test]
    fn absorbing_rotation_under_an_unretained_spelling_still_rejects() {
        // True rename in the alias context: the pre-arm proof files
        // under `/usr/lib`, the same-generation scan merges under
        // `/lib`, and generation 2 stages under a third spelling that
        // matches no retained alias. The rotation fails closed through
        // the collision path instead of superseding.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut staged = plain_prearm_pin(key, "aaaaaaaa", 1);
        reback(&mut staged, &file);
        repath_single_pin(&mut staged, "/usr/lib/softhsm/libsofthsm2.so");
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(staged).is_empty());
        let staged_mapping = acc.by_id.values().next().unwrap().mapping;
        let mut scan = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut scan, &file);
        scan.by_id.values_mut().next().unwrap().mapping = staged_mapping;
        repath_single_pin(&mut scan, "/lib/softhsm/libsofthsm2.so");
        assert!(acc.absorb(scan).is_empty(), "generation 1 merges");
        let mut second = plain_prearm_pin(key, "aaaaaaaa", 2);
        reback(&mut second, &file);
        second.by_id.values_mut().next().unwrap().mapping = staged_mapping;
        repath_single_pin(&mut second, "/opt/renamed/libsofthsm2.so");
        let skipped = acc.absorb(second);
        assert!(acc.rejects(key), "an unretained spelling fails closed");
        assert!(!acc.supersedes(key), "no supersede across a rename");
        assert_eq!(acc.pinned().count(), 0);
        assert!(!skipped.is_empty(), "the rejection is disclosed");
    }

    #[test]
    fn btrfs_snapshot_twins_with_same_mapping_pin_and_digest_do_not_merge() {
        // The Btrfs snapshot shape: one mount, one shared mount-table
        // device, a kept inode number, size, change time and content —
        // so the same MappingFileKey, Pin and digest — but two kernel
        // files on two subvolumes. Every identity join must refuse;
        // merging would attach probes to one copy while the other copy's
        // callers stay unseen. The subvolume devices are forged: the host
        // filesystem gives both backing files one device, while on Btrfs
        // each subvolume has its own anonymous device from fstat.
        let key = ObjectKey {
            device: Device {
                major: 0,
                minor: 23,
            },
            inode: 257,
        };
        let dir = tempfile::tempdir().unwrap();
        let mut first = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut first, &backing_file(&dir, "first.so"));
        let mut second = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut second, &backing_file(&dir, "second.so"));
        first.by_id.values_mut().next().unwrap().fd_dev = 0x51;
        second.by_id.values_mut().next().unwrap().fd_dev = 0x52;

        let first_id = first.pinned().next().unwrap().id;
        let second_id = second.pinned().next().unwrap().id;
        let mut merged = Vec::new();
        if first.exactly_matches(first_id, &second, second_id) {
            merged.push("exactly_matches");
        }
        let retained = RetainedInventoryTarget {
            entry: first.by_id.get(&first_id).unwrap().clone(),
            changed: std::cell::Cell::new(false),
        };
        if retained.same_object_as(&second, second_id) {
            merged.push("same_object_as");
        }
        if first.owned_timing_key(first_id) == second.owned_timing_key(second_id) {
            merged.push("owned_timing_key");
        }
        let first_targets = BTreeSet::from([(first_id, 0u64)]);
        let second_targets = BTreeSet::from([(second_id, 0u64)]);
        if first.exactly_same_targets(&first_targets, &second, &second_targets) {
            merged.push("exactly_same_targets");
        }
        let skipped = first.absorb(second);
        if first.pinned().count() != 0 || skipped.len() != 1 {
            merged.push("absorb");
        }
        assert!(
            merged.is_empty(),
            "snapshot twins merged at: {}",
            merged.join(", ")
        );
    }

    #[test]
    fn same_file_opened_twice_with_same_device_still_merges() {
        // Healthy twin of the snapshot test above: the same file seen
        // twice carries one mapping, one pin-time device, one pin and one
        // digest, so every identity join still merges.
        let key = ObjectKey {
            device: Device {
                major: 0,
                minor: 23,
            },
            inode: 257,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut first = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut first, &file);
        let mut second = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut second, &file);

        let first_id = first.pinned().next().unwrap().id;
        let second_id = second.pinned().next().unwrap().id;
        assert!(first.exactly_matches(first_id, &second, second_id));
        let retained = RetainedInventoryTarget {
            entry: first.by_id.get(&first_id).unwrap().clone(),
            changed: std::cell::Cell::new(false),
        };
        assert!(retained.same_object_as(&second, second_id));
        assert_eq!(
            first.owned_timing_key(first_id),
            second.owned_timing_key(second_id)
        );
        let first_targets = BTreeSet::from([(first_id, 0u64)]);
        let second_targets = BTreeSet::from([(second_id, 0u64)]);
        assert!(first.exactly_same_targets(&first_targets, &second, &second_targets));
        // A getter-only manifest is corroborated by a scan whose tables hold
        // one of its getters at that place; an empty claim or a getter the
        // tables lack shares nothing.
        let scan_targets = BTreeSet::from([(first_id, 0u64), (first_id, 0x40)]);
        assert!(!first.exactly_same_targets(&scan_targets, &second, &second_targets));
        assert!(first.shares_targets(&scan_targets, &second, &second_targets));
        let partly = BTreeSet::from([(second_id, 0u64), (second_id, 0x80)]);
        assert!(first.shares_targets(&scan_targets, &second, &partly));
        assert!(!first.shares_targets(&scan_targets, &second, &BTreeSet::new()));
        assert!(!first.shares_targets(
            &scan_targets,
            &second,
            &BTreeSet::from([(second_id, 0x80u64)])
        ));
        let skipped = first.absorb(second);
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(first.pinned().count(), 1);
    }

    #[test]
    fn absorbing_same_key_unavailable_digest_still_rejects() {
        // One kernel file both sides — but one side never hashed, so the bytes
        // are unproven and the group still rejects.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut first = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut first, &file);
        let mut second = image_pins(&[(key, "", 1)]);
        reback(&mut second, &file);
        second.by_id.values_mut().next().unwrap().mapping.mount_id += 1;

        let skipped = first.absorb(second);

        assert_eq!(first.pinned().count(), 0);
        assert_eq!(ambiguity_count(&skipped), 1, "{skipped:?}");
    }

    #[test]
    fn owned_timing_key_matches_only_the_full_opened_identity() {
        let first_key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let other_key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE + 1,
        };
        let first = image_pins(&[(first_key, "aaaaaaaa", 1)]);
        let mut shifted = image_pins(&[(other_key, "bbbbbbbb", 2)]);
        assert!(
            shifted
                .absorb(image_pins(&[(first_key, "aaaaaaaa", 1)]))
                .is_empty()
        );
        let changed = image_pins(&[(first_key, "cccccccc", 1)]);

        let first_id = first.pinned().next().unwrap().id;
        let shifted_id = shifted
            .pinned()
            .find(|pin| pin.key == first_key)
            .unwrap()
            .id;
        let changed_id = changed.pinned().next().unwrap().id;

        assert_ne!(
            first_id, shifted_id,
            "the fixture uses different allocators"
        );
        assert_eq!(
            first.owned_timing_key(first_id),
            shifted.owned_timing_key(shifted_id),
            "capture-local numeric IDs do not define timing ownership"
        );
        assert_ne!(
            first.owned_timing_key(first_id),
            changed.owned_timing_key(changed_id),
            "an unequal full opened identity cannot inherit timing"
        );
    }

    #[test]
    fn fresh_view_aggregation_restores_the_stable_original_pin_in_both_orders() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let mut stable_module = module(key);
        stable_module.view = ProcessViewId(1);
        stable_module.mount_namespace.inode = 1;
        let mut stale_module = stable_module.clone();
        stale_module.view = ProcessViewId(2);
        stale_module.mount_namespace.inode = 2;
        // A stale view disagreeing on one key is a genuine collision: two files.
        let dir = tempfile::tempdir().unwrap();
        let mut stable = view_pin(&stable_module, 11, "aaaaaaaa", 1, false);
        reback(&mut stable, &backing_file(&dir, "stable.so"));
        let mut stale = view_pin(&stale_module, 12, "aaaaaaaa", 1, false);
        reback(&mut stale, &backing_file(&dir, "stale.so"));
        let original = stable
            .attach_path_for(stable.pinned().next().unwrap().id)
            .unwrap();

        for sources in [vec![&stable, &stale], vec![&stale, &stable]] {
            let (rejected, skipped) = PinnedObjects::aggregate_views(sources);
            assert_eq!(rejected.pinned().count(), 0);
            assert_eq!(ambiguity_count(&skipped), 1, "{skipped:?}");
        }

        let (mut rebuilt, skipped) = PinnedObjects::aggregate_views([&stable]);
        assert!(skipped.is_empty(), "{skipped:?}");
        own_all_raws(&mut rebuilt);
        let (modules, collapsed, lost) =
            reconcile_scanned_modules(std::slice::from_ref(&stable_module), &mut rebuilt);
        assert_eq!((collapsed, lost.len()), (0, 0), "{lost:?}");
        let plan = crate::plan::build_from_reconciled_modules(&modules);
        assert_eq!(plan.slots.len(), 1);
        assert_eq!(
            rebuilt.attach_path_for(plan.slots[0].object).unwrap(),
            original,
            "the retry must reuse the originally opened stable fd"
        );
        assert!(
            rebuilt
                .id_for_scanned(&stable_module, stable_module.key, &stable_module.path)
                .is_some(),
            "the stable raw alias must be rebuilt"
        );
    }

    #[test]
    fn fresh_view_aggregation_recomputes_collision_evidence_from_survivors() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let source = |view, mapping_mount_id| {
            let mut module = module(key);
            module.view = ProcessViewId(view);
            module.mount_namespace.inode = u64::from(view);
            view_pin(&module, mapping_mount_id, "aaaaaaaa", 1, false)
        };
        // Views colliding on one key are genuinely distinct files.
        let dir = tempfile::tempdir().unwrap();
        let mut stable = source(1, 11);
        reback(&mut stable, &backing_file(&dir, "stable.so"));
        let mut stale = source(2, 12);
        reback(&mut stale, &backing_file(&dir, "stale.so"));
        let mut remaining_collision = source(3, 13);
        reback(
            &mut remaining_collision,
            &backing_file(&dir, "remaining.so"),
        );

        let (_, initial) = PinnedObjects::aggregate_views([&stable, &stale]);
        assert_eq!(ambiguity_count(&initial), 1, "{initial:?}");

        let (restored, after_retirement) = PinnedObjects::aggregate_views([&stable]);
        assert_eq!(restored.pinned().count(), 1);
        assert_eq!(
            ambiguity_count(&after_retirement),
            0,
            "stale-view-caused collision evidence leaked into the retry"
        );

        let (still_rejected, remaining) =
            PinnedObjects::aggregate_views([&stable, &remaining_collision]);
        assert_eq!(still_rejected.pinned().count(), 0);
        assert_eq!(
            ambiguity_count(&remaining),
            1,
            "a collision between retained views must remain PARTIAL"
        );
    }

    #[test]
    fn fresh_view_aggregation_drops_retired_overlay_uncertainty_and_keeps_one_slot() {
        let stable_module = module(overlay(102));
        let stale_module = module(overlay(104));
        let stable = view_pin(&stable_module, 103, SHA, 1, true);
        let stale = view_pin(&stale_module, 105, SHA, 1, true);

        let (mut initial, mut initial_lost) = PinnedObjects::aggregate_views([&stable, &stale]);
        own_all_raws(&mut initial);
        let (modules, collapsed, lost) =
            reconcile_scanned_modules(&[stable_module.clone(), stale_module], &mut initial);
        initial_lost.extend(lost);
        assert_eq!(collapsed, 1);
        assert_eq!(
            crate::plan::build_from_reconciled_modules(&modules)
                .slots
                .len(),
            1
        );
        assert!(
            initial_lost
                .iter()
                .any(|skip| skip.reason.contains("cannot prove physical identity")),
            "{initial_lost:?}"
        );

        let (mut rebuilt, mut after_retirement) = PinnedObjects::aggregate_views([&stable]);
        own_all_raws(&mut rebuilt);
        let (modules, collapsed, lost) = reconcile_scanned_modules(&[stable_module], &mut rebuilt);
        after_retirement.extend(lost);
        assert_eq!(collapsed, 0);
        assert_eq!(
            crate::plan::build_from_reconciled_modules(&modules)
                .slots
                .len(),
            1
        );
        assert!(
            after_retirement
                .iter()
                .all(|skip| !skip.reason.contains("cannot prove physical identity")),
            "retired overlay uncertainty leaked into the retry: {after_retirement:?}"
        );
    }

    #[test]
    /// Controller ruling 11:38 (1): an unavailable pin failure never
    /// rejects a key group that already has a proven pin. The failed
    /// observation files its named skip; the proven peer stays pinned
    /// and admitted, with no ambiguity (ambiguity needs a proven
    /// collision).
    fn an_unavailable_identity_keeps_its_proven_peer_and_files_a_named_skip() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        for unavailable_first in [false, true] {
            let mut source = image_pins(&[(key, "aaaaaaaa", 1)]);
            let entry = source.by_id.pop_first().unwrap().1;
            let raw = entry.raw.clone();
            let mut pinned = PinnedObjects::empty();
            let mut skipped = Vec::new();
            if unavailable_first {
                record_scanned_candidate(
                    &mut pinned,
                    ProcessViewId(0),
                    raw.clone(),
                    Err(PinOutcome::Unproven {
                        cause: UnprovenCause::IdentityUnreadable,
                        reason: "mapping identity unavailable".to_string(),
                    }),
                    &mut skipped,
                    true,
                );
            }
            record_scanned_candidate(
                &mut pinned,
                ProcessViewId(0),
                raw.clone(),
                Ok(entry),
                &mut skipped,
                true,
            );
            if !unavailable_first {
                record_scanned_candidate(
                    &mut pinned,
                    ProcessViewId(0),
                    raw,
                    Err(PinOutcome::Unproven {
                        cause: UnprovenCause::IdentityUnreadable,
                        reason: "mapping identity unavailable".to_string(),
                    }),
                    &mut skipped,
                    true,
                );
            }
            assert_eq!(
                pinned.pinned().count(),
                1,
                "the proven peer survives the unavailable observation"
            );
            assert!(
                !pinned.rejects(key),
                "the key stays admitted without a proven collision"
            );
            let mut aggregate = PinnedObjects::empty();
            skipped.extend(aggregate.absorb(pinned));
            assert_eq!(aggregate.pinned().count(), 1);
            assert!(
                skipped
                    .iter()
                    .any(|skip| skip.reason.contains("mapping identity unavailable")),
                "the failed observation keeps its named skip: {skipped:?}"
            );
            assert!(
                skipped
                    .iter()
                    .all(|skip| !skip.reason.contains("physical identity is ambiguous")),
                "no ambiguity without a proven collision: {skipped:?}"
            );
        }
    }

    /// Twin (regression): a pin that fails for a view which died mid-pin
    /// is loss, not forgery evidence: it must not come back refused
    /// (refusals reject the whole key, silently dropping every live
    /// view's coverage of the file under churn).
    #[test]
    fn dead_view_pin_failure_is_not_a_refusal() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id();
        let view = ProcessView::open(ProcessViewId(7), pid).unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(
            view.original_exited(),
            Ok(true),
            "the fixture view died before its pin"
        );
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let mut module = module(key);
        module.path = "/nonexistent-v072-gone-test/libnope.so".into();
        let raw = RawObjectInstance::scanned(&module, key, &module.path).unwrap();
        let mut mounts = MountTableCache::default();
        let mut budget = CaptureWorkBudget::default();
        let outcome = pin_scanned_object(
            &view,
            raw,
            None,
            None,
            &|_| Err("test pinned identity never runs on a failed open".into()),
            &mut mounts,
            &mut budget,
        );
        assert!(
            !matches!(outcome, Err(PinOutcome::Unproven { .. })),
            "a dead view's pin failure must not refuse (it would reject a live key): {:?}",
            outcome.as_ref().map(|_| ()),
        );
    }

    /// Twin (control): the same failing pin on a live view still
    /// refuses, preserving fail-closed behavior where forgery evidence
    /// is possible.
    #[test]
    fn live_view_pin_failure_still_refuses() {
        let view = ProcessView::open(ProcessViewId(7), std::process::id()).unwrap();
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let mut module = module(key);
        module.path = "/nonexistent-v072-gone-test/libnope.so".into();
        let raw = RawObjectInstance::scanned(&module, key, &module.path).unwrap();
        let mut mounts = MountTableCache::default();
        let mut budget = CaptureWorkBudget::default();
        let outcome = pin_scanned_object(
            &view,
            raw,
            None,
            None,
            &|_| Err("test pinned identity never runs on a failed open".into()),
            &mut mounts,
            &mut budget,
        );
        assert!(
            matches!(outcome, Err(PinOutcome::Unproven { .. })),
            "a live view's pin failure must keep refusing: {:?}",
            outcome.as_ref().map(|_| ()),
        );
    }

    /// Twin (regression): a pin that fails only because the capture
    /// discovery budget is exhausted must wait for a fresh budget, like
    /// handle exhaustion does — never refuse (refusals reject the whole
    /// key, silently dropping every live view's coverage of the file
    /// under churn).
    /// Twin: a budget refusal against a zero cap is futile, not
    /// transient — no fresh pass can ever admit it — so it refuses
    /// (fail fast, named) instead of waiting forever in limbo.
    #[test]
    fn futile_zero_cap_budget_refusal_still_refuses() {
        let view = ProcessView::open(ProcessViewId(9), std::process::id()).unwrap();
        let (path, key) = maps_libc_line(std::process::id());
        let mut module = module(key);
        module.path = path;
        let raw = RawObjectInstance::scanned(&module, key, &module.path).unwrap();
        let mut mounts = MountTableCache::default();
        let mut budget = CaptureWorkBudget::with_work_ceiling(0);
        let outcome = pin_scanned_object(
            &view,
            raw,
            None,
            None,
            &|_| Err("test pinned identity never runs on a stopped budget".into()),
            &mut mounts,
            &mut budget,
        );
        assert!(
            matches!(outcome, Err(PinOutcome::Unproven { .. })),
            "a zero work cap can never heal, so it must refuse (fail fast): {:?}",
            outcome.as_ref().map(|_| ()),
        );
    }

    #[test]
    fn budget_exhausted_pin_failure_waits_instead_of_refusing() {
        let view = ProcessView::open(ProcessViewId(9), std::process::id()).unwrap();
        let (path, key) = maps_libc_line(std::process::id());
        let mut module = module(key);
        module.path = path;
        let raw = RawObjectInstance::scanned(&module, key, &module.path).unwrap();
        let mut mounts = MountTableCache::default();
        // Healable exhaustion: a live cap already spent (the next pass
        // brings a fresh budget), not a zero cap that can never admit.
        let mut budget = CaptureWorkBudget::with_work_ceiling(1);
        assert!(budget.charge(1));
        let outcome = pin_scanned_object(
            &view,
            raw,
            None,
            None,
            &|_| Err("test pinned identity never runs on a stopped budget".into()),
            &mut mounts,
            &mut budget,
        );
        assert!(
            matches!(outcome, Err(PinOutcome::Wait { .. })),
            "budget exhaustion must wait (it would reject a live key): {:?}",
            outcome.as_ref().map(|_| ()),
        );
    }

    /// Pre-copy-up consumer twin (finding 2): a pre-copy-up pin whose
    /// mount-table read meets a healable budget stop waits with that
    /// stop's exact cause (17:27 I3) — it never files ordinary
    /// unreadable evidence. One row per stop; the read is one-shot (an
    /// ungranted view), so every stop arrives as the wrapped
    /// mount-table error.
    #[test]
    fn pre_copy_up_mountinfo_stop_waits_with_its_exact_cause() {
        let view = ProcessView::open(ProcessViewId(21), std::process::id()).unwrap();
        let (path, key) = maps_libc_line(std::process::id());
        let spent_work = || {
            let mut budget = CaptureWorkBudget::with_work_ceiling(1);
            assert!(budget.charge(1));
            budget
        };
        let tiny_io = || {
            CaptureWorkBudget::new(crate::discovery::scan::ScanLimits {
                per_object_bytes: u64::MAX,
                total_bytes: 20,
            })
        };
        let past_deadline = || {
            let mut budget = CaptureWorkBudget::default();
            budget.set_deadline(Some(1));
            budget
        };
        let latched = |reason: &'static str| {
            let mut budget = CaptureWorkBudget::default();
            budget.pass_owner().set_scan_stop(reason);
            budget
        };
        // (site, budget, stop, cause, wrapped): the I/O ceiling trips
        // inside the table read itself (the proof steps charge no window
        // I/O), so it arrives wrapped; every other stop trips a proof
        // step first and arrives bare.
        let sites: Vec<(&str, CaptureWorkBudget, &str, WaitCause, bool)> = vec![
            (
                "work ceiling",
                spent_work(),
                WORK_CEILING_REASON,
                WaitCause::WorkCeiling,
                false,
            ),
            (
                "io ceiling",
                tiny_io(),
                IO_CEILING_REASON,
                WaitCause::IoCeiling,
                true,
            ),
            (
                "deadline",
                past_deadline(),
                SCAN_DEADLINE_REASON,
                WaitCause::Deadline,
                false,
            ),
            (
                "clock",
                latched(SCAN_CLOCK_REASON),
                SCAN_CLOCK_REASON,
                WaitCause::ClockUnavailable,
                false,
            ),
            (
                "table window",
                latched(TABLE_WINDOW_CEILING_REASON),
                TABLE_WINDOW_CEILING_REASON,
                WaitCause::TableWindowCeiling,
                false,
            ),
            (
                "interface window",
                latched(INTERFACE_WINDOW_CEILING_REASON),
                INTERFACE_WINDOW_CEILING_REASON,
                WaitCause::InterfaceWindowCeiling,
                false,
            ),
        ];
        for (site, mut budget, stop, cause, wrapped) in sites {
            let mut module = module(key);
            module.path = path.clone();
            module.pre_copy_up = Some(0);
            let raw = RawObjectInstance::scanned(&module, key, &module.path).unwrap();
            let mut mounts = MountTableCache::default();
            let outcome = pin_scanned_object(
                &view,
                raw,
                None,
                Some(0),
                &|_| Err("test pinned identity never runs on a stopped budget".into()),
                &mut mounts,
                &mut budget,
            );
            match outcome {
                Err(PinOutcome::Wait {
                    cause: actual,
                    reason,
                    ..
                }) => {
                    assert_eq!(actual, cause, "{site}: the wait names its exact cause");
                    if wrapped {
                        assert_eq!(
                            reason,
                            crate::discovery::scan::mount_table_read_reason(
                                std::process::id(),
                                stop
                            ),
                            "{site}: the read's own stop arrives wrapped"
                        );
                    } else {
                        assert_eq!(reason, stop, "{site}: a proof-step stop arrives bare");
                    }
                }
                other => panic!(
                    "{site}: a healable mount-table stop waits, never {:?}",
                    other.as_ref().map(|_| ())
                ),
            }
        }
    }

    /// Pre-copy-up control twin: a collection stop is never retried, so
    /// it keeps the fixed unreadable text byte for byte — the healable
    /// gate must not swallow it.
    #[test]
    fn pre_copy_up_mountinfo_collection_stop_keeps_the_fixed_text() {
        let view = ProcessView::open(ProcessViewId(22), std::process::id()).unwrap();
        let (path, key) = maps_libc_line(std::process::id());
        let mut module = module(key);
        module.path = path;
        module.pre_copy_up = Some(0);
        let raw = RawObjectInstance::scanned(&module, key, &module.path).unwrap();
        let mut mounts = MountTableCache::default();
        let mut budget = CaptureWorkBudget::default();
        budget
            .pass_owner()
            .set_scan_stop(crate::discovery::scan::COLLECTION_STOP_REASON);
        let outcome = pin_scanned_object(
            &view,
            raw,
            None,
            Some(0),
            &|_| Err("test pinned identity never runs on a stopped budget".into()),
            &mut mounts,
            &mut budget,
        );
        match outcome {
            Err(PinOutcome::Unproven { reason, .. }) => {
                assert_eq!(
                    reason, "the target mount table is unreadable; the pre-copy-up pin was refused",
                    "a collection stop keeps the fixed text byte for byte"
                );
            }
            other => panic!(
                "a collection stop is missing evidence, never a wait: {:?}",
                other.as_ref().map(|_| ())
            ),
        }
    }

    /// Pre-copy-up futile twin: a stop against a zero cap can never
    /// heal, so the outer futile rule refuses it — but the refusal names
    /// the actual stop instead of the fixed unreadable text.
    #[test]
    fn pre_copy_up_zero_cap_mountinfo_stop_names_its_stop() {
        let view = ProcessView::open(ProcessViewId(23), std::process::id()).unwrap();
        let (path, key) = maps_libc_line(std::process::id());
        let mut module = module(key);
        module.path = path;
        module.pre_copy_up = Some(0);
        let raw = RawObjectInstance::scanned(&module, key, &module.path).unwrap();
        let mut mounts = MountTableCache::default();
        let mut budget = CaptureWorkBudget::with_work_ceiling(0);
        let outcome = pin_scanned_object(
            &view,
            raw,
            None,
            Some(0),
            &|_| Err("test pinned identity never runs on a stopped budget".into()),
            &mut mounts,
            &mut budget,
        );
        match outcome {
            Err(PinOutcome::Unproven { reason, .. }) => {
                assert!(
                    reason.contains(crate::discovery::scan::WORK_CEILING_REASON),
                    "a futile stop refuses but names its stop: {reason}"
                );
            }
            other => panic!(
                "a zero cap refuses, never waits: {:?}",
                other.as_ref().map(|_| ())
            ),
        }
    }

    /// Gate table for the pre-copy-up mountinfo site: each healable stop
    /// detail keeps its exact wrapped text (the outer classifier waits on
    /// it); a collection stop and every non-stop error keep the fixed
    /// text byte for byte.
    #[test]
    fn pre_copy_up_mountinfo_gate_keeps_exact_stop_text() {
        let view = ProcessView::open(ProcessViewId(24), std::process::id()).unwrap();
        let wrapped = |detail: &str| {
            crate::discovery::scan::mount_table_read_reason(std::process::id(), detail)
        };
        for stop in [
            WORK_CEILING_REASON,
            SCAN_DEADLINE_REASON,
            SCAN_CLOCK_REASON,
            IO_CEILING_REASON,
            TABLE_WINDOW_CEILING_REASON,
            INTERFACE_WINDOW_CEILING_REASON,
        ] {
            let error = wrapped(stop);
            assert_eq!(
                PinOutcome::for_pre_copy_up_mountinfo_error(&view, error.clone()),
                PinOutcome::Unproven {
                    cause: UnprovenCause::IdentityUnreadable,
                    reason: error,
                },
                "healable [{stop}] preserves its text for the outer wait"
            );
            assert_eq!(
                PinOutcome::for_pre_copy_up_mountinfo_error(&view, stop.to_string()),
                PinOutcome::Unproven {
                    cause: UnprovenCause::IdentityUnreadable,
                    reason: stop.to_string(),
                },
                "bare healable [{stop}] preserves its text for the outer wait"
            );
        }
        for error in [
            wrapped(COLLECTION_STOP_REASON),
            "cannot open pid 7's mount table: os error 2".to_string(),
            crate::discovery::scan::MOUNTINFO_CEILING_REASON.to_string(),
            wrapped(crate::discovery::scan::MOUNTINFO_CEILING_REASON),
            wrapped(crate::discovery::scan::MOUNTINFO_RESUME_REASON),
            wrapped(crate::discovery::scan::MOUNTINFO_GENERATION_CHANGED_REASON),
            "synthetic stop nobody latches".to_string(),
            // The refusal sentence embedded mid-text never classifies:
            // matching is prefix-anchored, never substring.
            format!(
                "prefix {}",
                crate::discovery::scan::MOUNTINFO_PARK_REFUSED_REASON
            ),
            wrapped(&format!(
                "prefix {}",
                crate::discovery::scan::MOUNTINFO_PARK_REFUSED_REASON
            )),
        ] {
            assert_eq!(
                PinOutcome::for_pre_copy_up_mountinfo_error(&view, error),
                PinOutcome::for_mountinfo_unreadable(),
                "non-healable input keeps the fixed text"
            );
        }
        // A named pool park refusal waits as the resource refusal it is
        // (ruling N2), bare or mount-table-wrapped, never the fixed
        // unreadable text.
        let refused = |bytes: usize| {
            format!(
                "{} ({} bytes read so far)",
                crate::discovery::scan::MOUNTINFO_PARK_REFUSED_REASON,
                bytes
            )
        };
        for error in [refused(18), wrapped(&refused(1048577))] {
            assert_eq!(
                PinOutcome::for_pre_copy_up_mountinfo_error(&view, error.clone()),
                PinOutcome::Wait {
                    cause: WaitCause::ParkRefused,
                    retry: RetryOwner::ViewRescan,
                    reason: error,
                },
                "a park refusal waits with its exact text"
            );
        }
    }

    /// The merged-path view classifier gives the named pool park refusal
    /// its typed wait on live and dead views alike: a resource refusal
    /// preempts liveness, like handle exhaustion.
    #[test]
    fn view_error_park_refusal_waits_on_live_and_dead_views() {
        let live = ProcessView::open(ProcessViewId(242), std::process::id()).unwrap();
        assert!(live.still_the_same());
        let dead =
            crate::process::reused_process_view_for_test(ProcessViewId(243), std::process::id())
                .unwrap();
        assert!(!dead.still_the_same());
        let error = format!(
            "{} ({} bytes read so far)",
            crate::discovery::scan::MOUNTINFO_PARK_REFUSED_REASON,
            7
        );
        for view in [&live, &dead] {
            assert_eq!(
                PinOutcome::for_view_error(view, error.clone()),
                PinOutcome::Wait {
                    cause: WaitCause::ParkRefused,
                    retry: RetryOwner::ViewRescan,
                    reason: error.clone(),
                },
                "a park refusal waits whatever the view's liveness"
            );
        }
        assert_eq!(
            PinOutcome::for_view_error(&live, "mount table unreadable".into()),
            PinOutcome::Unproven {
                cause: UnprovenCause::IdentityUnreadable,
                reason: "mount table unreadable".into(),
            },
            "other view errors keep their missing-evidence shape"
        );
    }

    /// The map_files fallback routes a park refusal inside its unproven
    /// detail to the typed wait (keeping the composed gap text) instead
    /// of filing fallback-unproven; other details are unchanged. Both
    /// the bare sentence and the production mount-table wrapper classify.
    #[test]
    fn map_files_refusal_park_refusal_waits() {
        let bare = format!(
            "{} ({} bytes read so far)",
            crate::discovery::scan::MOUNTINFO_PARK_REFUSED_REASON,
            3
        );
        let wrapped = crate::discovery::scan::mount_table_read_reason(7, &bare);
        for detail in [bare, wrapped] {
            assert_eq!(
                PinOutcome::for_map_files_refusal(
                    "gap".into(),
                    PinMapFilesRefusal::Unproven(detail.clone())
                ),
                PinOutcome::Wait {
                    cause: WaitCause::ParkRefused,
                    retry: RetryOwner::ViewRescan,
                    reason: format!("gap (map_files fallback: {detail})"),
                },
                "a park refusal waits with the composed gap text"
            );
        }
        assert_eq!(
            PinOutcome::for_map_files_refusal(
                "gap".into(),
                PinMapFilesRefusal::Unproven("VMA identity unreadable: probe".into())
            ),
            PinOutcome::unproven(
                UnprovenCause::FallbackUnproven,
                "gap (map_files fallback: VMA identity unreadable: probe)".into()
            ),
            "other unproven details keep their shape"
        );
    }

    /// Twin: a Gone pin loss files its gap without rejecting the key,
    /// so other views' live pins on the same file survive churn.
    #[test]
    fn gone_pin_loss_keeps_live_pins_on_its_key() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let mut source = image_pins(&[(key, "aaaaaaaa", 1)]);
        let entry = source.by_id.pop_first().unwrap().1;
        let raw = entry.raw.clone();
        let mut pinned = PinnedObjects::empty();
        let mut skipped = Vec::new();
        record_scanned_candidate(
            &mut pinned,
            ProcessViewId(0),
            raw.clone(),
            Ok(entry),
            &mut skipped,
            true,
        );
        assert_eq!(pinned.pinned().count(), 1);
        record_scanned_candidate(
            &mut pinned,
            ProcessViewId(1),
            raw,
            Err(PinOutcome::Gone {
                evidence: ExitEvidence::ProcessGenerationExited,
                reason: "mapping identity unavailable".into(),
            }),
            &mut skipped,
            true,
        );
        assert_eq!(
            pinned.pinned().count(),
            1,
            "a gone view must not nuke live pins on its key"
        );
        assert!(
            skipped.iter().any(|skip| !skip.reason.is_empty()),
            "the gone observation still files its gap: {skipped:?}"
        );
    }

    /// Every typed retryable wait files under the fixed wait subject the
    /// defer-whole classifiers recognise. Deadline and I/O-ceiling stops
    /// are transient exactly like handle exhaustion: filing them under the
    /// object path would turn a fresh-pass retry into a terminal refusal.
    #[test]
    fn wait_causes_share_the_wait_subject() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let raw = image_pins(&[(key, "aaaaaaaa", 1)])
            .by_id
            .pop_first()
            .unwrap()
            .1
            .raw;
        for cause in [
            WaitCause::HandleExhaustion,
            WaitCause::ReserveStop,
            WaitCause::BudgetStop,
            WaitCause::ParkRefused,
            WaitCause::IoCeiling,
            WaitCause::WorkCeiling,
            WaitCause::Deadline,
            WaitCause::ClockUnavailable,
            WaitCause::TableWindowCeiling,
            WaitCause::InterfaceWindowCeiling,
        ] {
            let mut pinned = PinnedObjects::empty();
            let mut skipped = Vec::new();
            record_scanned_candidate(
                &mut pinned,
                ProcessViewId(0),
                raw.clone(),
                Err(PinOutcome::Wait {
                    cause,
                    retry: RetryOwner::ViewRescan,
                    reason: "wait for the next pass".to_string(),
                }),
                &mut skipped,
                true,
            );
            assert_eq!(skipped.len(), 1, "{cause:?} files exactly one skip");
            assert_eq!(
                skipped[0].subject, PIN_WAIT_SUBJECT,
                "{cause:?} must file the defer-whole wait subject"
            );
            assert!(!pinned.rejects(key), "{cause:?} never rejects the key");
        }
    }

    #[test]
    /// Controller ruling 11:38 (1): unavailable observations never
    /// reject, so a repeated unavailable member emits no ambiguity
    /// category — only proven collisions do. Both views keep their
    /// named skips and the key stays admitted.
    fn two_unavailable_same_key_observations_file_named_skips_without_ambiguity() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let raw = image_pins(&[(key, "aaaaaaaa", 1)])
            .by_id
            .pop_first()
            .unwrap()
            .1
            .raw;
        let mut aggregate = PinnedObjects::empty();
        let mut skipped = Vec::new();
        for view in 1..=2 {
            let mut pins = PinnedObjects::empty();
            let mut raw = raw.clone();
            raw.mount_namespace = Some(MountNamespaceId {
                device: 1,
                inode: view,
            });
            record_scanned_candidate(
                &mut pins,
                ProcessViewId(view as u32),
                raw,
                Err(PinOutcome::Unproven {
                    cause: UnprovenCause::IdentityUnreadable,
                    reason: format!("/private/view-{view}.so: ROUND1_UNAVAILABLE_ERROR_{view}"),
                }),
                &mut skipped,
                true,
            );
            skipped.extend(aggregate.absorb(pins));
        }

        assert_eq!(aggregate.pinned().count(), 0);
        assert!(
            !aggregate.rejects(key),
            "the key stays admitted without a proven collision"
        );
        for view in 1..=2 {
            assert!(
                skipped.iter().any(|skip| skip
                    .reason
                    .contains(&format!("ROUND1_UNAVAILABLE_ERROR_{view}"))),
                "view {view} keeps its named skip: {skipped:?}"
            );
        }
        assert!(
            skipped
                .iter()
                .all(|skip| !skip.reason.contains("physical identity is ambiguous")),
            "no ambiguity without a proven collision: {skipped:?}"
        );
    }

    /// Twin (B1 discriminator, controller ruling 17:27): an
    /// UNAVAILABLE observation and a REFUSED observation on one key
    /// stay distinct. The unavailable one files its named skip
    /// without refusing, so the lone refusal pairs with nothing —
    /// no ambiguity, no rejection — and a proven peer filed after
    /// still binds.
    #[test]
    fn unavailable_and_refused_observations_on_one_key_stay_distinct() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let mut source = image_pins(&[(key, "aaaaaaaa", 1)]);
        let entry = source.by_id.pop_first().unwrap().1;
        let raw = entry.raw.clone();
        let mut pins = PinnedObjects::empty();
        let mut skipped = Vec::new();
        record_scanned_candidate(
            &mut pins,
            ProcessViewId(1),
            raw.clone(),
            Err(PinOutcome::Unproven {
                cause: UnprovenCause::IdentityUnreadable,
                reason: "mapping identity unavailable: mount table unreadable".to_string(),
            }),
            &mut skipped,
            true,
        );
        record_scanned_candidate(
            &mut pins,
            ProcessViewId(2),
            raw.clone(),
            Err(PinOutcome::Unproven {
                cause: UnprovenCause::OpenFailed,
                reason: "TEST refused".to_string(),
            }),
            &mut skipped,
            true,
        );
        assert_eq!(
            pins.refused_keys,
            BTreeSet::from([(ProcessViewId(2), key)]),
            "only the refused observation refuses: {:?}",
            pins.refused_keys
        );
        assert!(
            pins.ambiguous_keys.is_empty(),
            "a lone refusal pairs with nothing: {:?}",
            pins.ambiguous_keys
        );
        assert!(
            !pins.rejects(key),
            "the key stays admitted without a proven collision"
        );
        assert!(
            skipped
                .iter()
                .any(|skip| skip.reason.contains("mount table unreadable")),
            "the unavailable observation keeps its named skip: {skipped:?}"
        );
        assert!(
            skipped
                .iter()
                .any(|skip| skip.reason.contains("TEST refused")),
            "the refused observation keeps its named skip: {skipped:?}"
        );
        record_scanned_candidate(
            &mut pins,
            ProcessViewId(3),
            raw,
            Ok(entry),
            &mut skipped,
            true,
        );
        assert_eq!(
            pins.pinned().count(),
            1,
            "a proven peer filed after still binds"
        );
        assert!(
            !pins.rejects(key),
            "the proven peer stays admitted: {skipped:?}"
        );
    }

    /// Re-exec channel for the self-chrooting pin fixture below. The parent
    /// half respawns this same test binary with these variables set; the child
    /// half enters a fresh mount namespace (via the `unshare(1)` launch),
    /// chroots to an empty directory and sleeps until the parent kills it. Its
    /// mappings keep their pre-chroot host paths, exactly like a sandboxed
    /// browser child jailed in a dead helper's `/proc/<pid>/fdinfo`: the
    /// retained target root cannot serve the mapped objects, and the foreign
    /// mount namespace correctly refuses the host-root fallback.
    const PIN_JAIL_MODE_ENV: &str = "P11SCOPE_PIN_JAIL_MODE";
    const PIN_JAIL_DIR_ENV: &str = "P11SCOPE_PIN_JAIL_DIR";
    const PIN_JAIL_PARENT_NS_ENV: &str = "P11SCOPE_PIN_JAIL_PARENT_NS";

    fn pin_jail_child_main() {
        let parent = std::env::var(PIN_JAIL_PARENT_NS_ENV).unwrap();
        let own = std::fs::read_link("/proc/self/ns/mnt")
            .unwrap()
            .display()
            .to_string();
        assert_ne!(
            own, parent,
            "the pin jail child must run in a fresh mount namespace"
        );
        let dir = std::env::var(PIN_JAIL_DIR_ENV).unwrap();
        let dir_c = std::ffi::CString::new(dir).unwrap();
        // SAFETY: a NUL-terminated path; chroot affects only this child.
        assert_eq!(
            unsafe { libc::chroot(dir_c.as_ptr()) },
            0,
            "pin jail child cannot chroot"
        );
        let slash = std::ffi::CString::new("/").unwrap();
        // SAFETY: a NUL-terminated path; chdir affects only this child.
        assert_eq!(
            unsafe { libc::chdir(slash.as_ptr()) },
            0,
            "pin jail child cannot chdir after chroot"
        );
        // Bounded sleep: the parent kills this child once pinned; the bound
        // only reaps orphans if the parent dies first.
        std::thread::sleep(std::time::Duration::from_secs(120));
    }

    /// A live child held inside an empty root directory. Killed and reaped on
    /// drop, on every exit path.
    struct PinJailChild {
        child: std::process::Child,
        dir: tempfile::TempDir,
    }

    /// Named-precondition gate for the pin-jail cell: root (chroot),
    /// `unshare(1)` and a mintable mount namespace. Any miss FAILS with
    /// its name; nothing here ever skips.
    fn pin_jail_preflight() -> Result<(), String> {
        // SAFETY: geteuid takes no arguments and has no side effects.
        if unsafe { libc::geteuid() } != 0 {
            return Err("PIN-JAIL-PREFLIGHT root: chroot and mount namespaces need root".into());
        }
        match std::process::Command::new("unshare")
            .args(["-m", "true"])
            .output()
        {
            Ok(output) if output.status.success() => Ok(()),
            Ok(output) => {
                let stderr = String::from_utf8_lossy(&output.stderr);
                if stderr.contains("Operation not permitted") {
                    Err(format!(
                        "PIN-JAIL-PREFLIGHT mountns: the kernel refused the fixture mount namespace: {}",
                        stderr.trim()
                    ))
                } else {
                    // Anything else proceeds so a real failure surfaces
                    // loudly at the launch below.
                    Ok(())
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Err(format!(
                "PIN-JAIL-PREFLIGHT mountns: unshare(1) is unavailable: {error}"
            )),
            Err(error) => Err(format!(
                "PIN-JAIL-PREFLIGHT mountns: cannot probe mount namespaces: {error}"
            )),
        }
    }

    impl PinJailChild {
        /// Spawn the child half of `test` via `unshare -m` so the whole
        /// child process starts in a fresh mount namespace, then chroots
        /// to `jail`: an empty directory for `"dir"` mode, or a live
        /// helper's `/proc/<pid>/fdinfo` for `"dangle"` mode (the caller
        /// kills the helper once the child is rooted, leaving the exact
        /// dead-helper jail a sandboxed browser child runs in). `owned`
        /// is caller scratch the child outlives (the `"dir"` target
        /// itself). The caller passes [`pin_jail_preflight`] first; a
        /// missing precondition fails there with its name, never here.
        fn spawn(
            mode: &str,
            test: &str,
            jail: std::path::PathBuf,
            owned: tempfile::TempDir,
        ) -> Self {
            // SAFETY: geteuid takes no arguments and has no side effects.
            assert_eq!(
                unsafe { libc::geteuid() },
                0,
                "this cell needs root (chroot)"
            );
            let parent_ns = std::fs::read_link("/proc/self/ns/mnt")
                .unwrap()
                .display()
                .to_string();
            let exe = std::env::current_exe().unwrap();
            let mut command = std::process::Command::new("unshare");
            command.arg("-m").arg(&exe).args([
                "--exact",
                test,
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ]);
            command
                .env(PIN_JAIL_MODE_ENV, mode)
                .env(PIN_JAIL_DIR_ENV, &jail)
                .env(PIN_JAIL_PARENT_NS_ENV, &parent_ns);
            let mut child = command.spawn().expect("spawn pin jail child");
            let pid = child.id();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
            loop {
                if std::fs::read_link(format!("/proc/{pid}/root")).is_ok_and(|link| link == jail) {
                    break;
                }
                if let Some(status) = child.try_wait().unwrap() {
                    panic!("pin jail child exited early: {status:?}");
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "pin jail child never entered {}",
                    jail.display()
                );
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Self { child, dir: owned }
        }

        fn pid(&self) -> u32 {
            self.child.id()
        }
    }

    impl Drop for PinJailChild {
        fn drop(&mut self) {
            // SAFETY: signal a known child pid; failure means it already exited.
            unsafe {
                libc::kill(self.child.id() as libc::pid_t, libc::SIGKILL);
            }
            let _ = self.child.wait();
        }
    }

    /// One mapped libc line from a `/proc/<pid>/maps` snapshot: the
    /// host-absolute path plus the maps-rendered key. The libc filename is
    /// probed, never hard-coded to a distribution path.
    fn maps_libc_line(pid: u32) -> (String, ObjectKey) {
        let maps = std::fs::read_to_string(format!("/proc/{pid}/maps"))
            .unwrap_or_else(|_| panic!("fixture process {pid} must have readable maps"));
        for line in maps.lines() {
            let mut fields = line.split_whitespace();
            let (Some(_range), Some(_perms), Some(_offset), Some(dev), Some(ino)) = (
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
            ) else {
                continue;
            };
            let path = fields.last().unwrap_or("");
            if !path.starts_with('/') || !path.contains("libc.so") {
                continue;
            }
            let (major, minor) = dev.split_once(':').unwrap();
            let key = ObjectKey {
                device: Device {
                    major: u64::from_str_radix(major, 16).unwrap(),
                    minor: u64::from_str_radix(minor, 16).unwrap(),
                },
                inode: ino.parse().unwrap(),
            };
            return (path.to_string(), key);
        }
        panic!("fixture process {pid} must map its libc");
    }

    fn pin_jail_module(
        view: &ProcessView,
        key: ObjectKey,
        path: &str,
    ) -> crate::discovery::scan::ScannedModule {
        crate::discovery::scan::ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: view.id(),
            mount_namespace: view.mount_namespace(),
            key,
            path: path.to_string(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: None,
            exports: Vec::new(),
            tables: Vec::new(),
            interfaces: Vec::new(),
        }
    }

    /// The jailed-sibling pin bug: one process view maps the same provider
    /// file through an unreachable target root (a sandboxed browser child
    /// jailed in a dead helper's `/proc/<pid>/fdinfo`, a chrooted daemon in
    /// a foreign mount namespace) while a sibling view opens it normally.
    /// The scan examines the jailed mapping through the VMA's own
    /// `map_files` link; the pin must reopen that same file the same way.
    /// A pin that cannot open its root must never poison the proven
    /// sibling's key: the group attaches on the proven file, and the
    /// jailed view's module binds to the merged pin. (Without the pin-side
    /// route the jailed view's open failure rejects the whole raw-key
    /// group, and a warm multi-process browser's provider is never
    /// discovered at all.)
    #[test]
    #[ignore = "root: self-chrooting pin child in a fresh mount namespace"]
    fn privileged_jailed_view_pins_through_map_files_without_poisoning_its_group() {
        if std::env::var_os(PIN_JAIL_MODE_ENV).is_some() {
            pin_jail_child_main();
            return;
        }
        pin_jail_preflight().unwrap();
        let cell = "discovery::identity::tests::privileged_jailed_view_pins_through_map_files_without_poisoning_its_group";
        // Both jail modes map the same libc file: each child re-executed
        // this same test binary, so its pre-chroot mappings are this
        // process's files under host-absolute paths.
        let own = std::process::id();
        let (own_path, own_key) = maps_libc_line(own);
        let hosted = std::fs::File::open(&own_path).unwrap();
        let mapping = mapping_file_key(&hosted).unwrap();
        assert_eq!(
            (mapping.device_major, mapping.device_minor, mapping.inode),
            (own_key.device.major, own_key.device.minor, own_key.inode),
            "the maps key must be the hosted file's mountinfo key"
        );
        let own_view = ProcessView::open(ProcessViewId(0), own).unwrap();
        let own_module = pin_jail_module(&own_view, own_key, &own_path);
        // Mode one: an empty directory root in a fresh mount namespace
        // (the chrooted-daemon shape: opens fail ENOENT, the host-root
        // fallback is correctly refused, the mount table stays readable).
        let dir_owned = tempfile::tempdir().unwrap();
        let dir_jail = dir_owned.path().canonicalize().unwrap();
        let dir_subject = PinJailChild::spawn("dir", cell, dir_jail, dir_owned);
        let dir_pid = dir_subject.pid();
        assert_eq!(
            std::fs::read_link(format!("/proc/{dir_pid}/root")).unwrap(),
            dir_subject.dir.path().canonicalize().unwrap(),
            "the dir jail child must stay inside its empty root"
        );
        // Mode two: a dead helper's `/proc/<pid>/fdinfo` root (the exact
        // sandboxed-browser-child shape: opens fail ESRCH and the mount
        // table reads kernel-empty).
        let mut helper = std::process::Command::new("sleep")
            .arg("300")
            .spawn()
            .expect("spawn pin jail helper");
        let helper_pid = helper.id();
        let scratch = tempfile::tempdir().unwrap();
        let dangle_subject = PinJailChild::spawn(
            "dangle",
            cell,
            std::path::PathBuf::from(format!("/proc/{helper_pid}/fdinfo")),
            scratch,
        );
        let dangle_pid = dangle_subject.pid();
        // SAFETY: signal a known helper pid; the wait below reaps it.
        unsafe {
            libc::kill(helper_pid as libc::pid_t, libc::SIGKILL);
        }
        let _ = helper.wait();
        assert!(
            std::fs::read_link(format!("/proc/{dangle_pid}/root")).is_ok(),
            "the dangling jail child must stay alive on its dead root"
        );
        assert_eq!(
            std::fs::read_to_string(format!("/proc/{dangle_pid}/mountinfo")).unwrap(),
            "",
            "the dangling jail must read a kernel-empty mount table"
        );
        let mut pins = Vec::new();
        let mut skipped = Vec::new();
        let mut modules = Vec::new();
        for (id, pid, what) in [(1u32, dir_pid, "dir"), (2u32, dangle_pid, "dangle")] {
            let (child_path, child_key) = maps_libc_line(pid);
            assert_eq!(child_path, own_path, "both views must map one libc path");
            assert_eq!(child_key, own_key, "both views must map one libc file");
            let child_view = ProcessView::open(ProcessViewId(id), pid).unwrap();
            assert_ne!(
                child_view.mount_namespace(),
                own_view.mount_namespace(),
                "the pin jail child must live in a fresh mount namespace"
            );
            let child_module = pin_jail_module(&child_view, child_key, &child_path);
            let (child_pins, child_skipped) = pin_scanned_view_objects(
                &child_view,
                std::slice::from_ref(&child_module),
                &mut CaptureWorkBudget::default(),
            )
            .unwrap();
            pins.push(child_pins);
            skipped.extend(child_skipped);
            modules.push((child_module, what));
        }
        let (own_pins, own_skipped) = pin_scanned_view_objects(
            &own_view,
            std::slice::from_ref(&own_module),
            &mut CaptureWorkBudget::default(),
        )
        .unwrap();
        assert!(own_skipped.is_empty(), "{own_skipped:?}");
        skipped.extend(own_skipped);
        let (aggregate, aggregate_skipped) =
            PinnedObjects::aggregate_views([&own_pins, &pins[0], &pins[1]]);
        skipped.extend(aggregate_skipped);
        // The merge is order-independent: jailed views first must attach
        // the group exactly like the proven sibling first.
        let (reversed, reversed_skipped) =
            PinnedObjects::aggregate_views([&pins[0], &pins[1], &own_pins]);
        skipped.extend(reversed_skipped);
        assert!(
            !reversed.rejects(own_key),
            "arrival order must not matter: {skipped:?}"
        );
        assert!(
            reversed
                .id_for_scanned(&own_module, own_key, &own_path)
                .is_some()
                && reversed
                    .id_for_scanned(&modules[0].0, own_key, &own_path)
                    .is_some()
                && reversed
                    .id_for_scanned(&modules[1].0, own_key, &own_path)
                    .is_some(),
            "every view binds in reverse arrival order: {skipped:?}"
        );
        assert!(
            !aggregate.rejects(own_key),
            "the jailed views must not reject their proven group: {skipped:?}"
        );
        assert!(
            aggregate
                .id_for_scanned(&own_module, own_key, &own_path)
                .is_some(),
            "the proven sibling binds: {skipped:?}"
        );
        for (module, what) in &modules {
            assert!(
                aggregate
                    .id_for_scanned(module, module.key, &module.path)
                    .is_some(),
                "the {what} jailed view binds the merged pin: {skipped:?}"
            );
        }
        assert!(
            skipped
                .iter()
                .all(|skip| !skip.reason.contains("physical identity is ambiguous")),
            "no collision ambiguity for one proven file: {skipped:?}"
        );
    }

    #[test]
    fn pin_map_files_trigger_fires_only_for_unreachable_or_foreign_roots() {
        let failure = |errno: Option<i32>, foreign: bool| MappedOpenError {
            reason: "opening object within retained target root: probe".into(),
            foreign_target_root: foreign.then(|| "/proc/1/fdinfo".into()),
            errno,
        };
        // Healthy: an unreachable root retries, and so does a file the
        // retained root cannot see under a foreign root.
        assert!(pin_map_files_fallback_triggered(&failure(
            Some(libc::ESRCH),
            true
        )));
        assert!(pin_map_files_fallback_triggered(&failure(
            Some(libc::ENOENT),
            true
        )));
        // An unreachable root retries whatever the root comparison
        // says: ESRCH under a live generation pin is a jail, not an
        // exit, even when the roots compare equal.
        assert!(pin_map_files_fallback_triggered(&failure(
            Some(libc::ESRCH),
            false
        )));
        // A genuinely missing file under the observer's own root never
        // retries, and neither does any other errno or a refusal that
        // carries no errno at all.
        assert!(!pin_map_files_fallback_triggered(&failure(
            Some(libc::ENOENT),
            false
        )));
        assert!(!pin_map_files_fallback_triggered(&failure(
            Some(libc::EACCES),
            true
        )));
        assert!(!pin_map_files_fallback_triggered(&failure(None, true)));
        assert!(!pin_map_files_fallback_triggered(&failure(None, false)));
    }

    #[test]
    fn pin_fallback_ranges_match_key_and_path_bytes_exactly() {
        use p11scope_manifest::maps::MapEntry;
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let module = test_fixture::module(key);
        let raw = RawObjectInstance::scanned(&module, key, &module.path).unwrap();
        let entry = |start: u64, end: u64, key: ObjectKey, path: Option<&str>| MapEntry {
            start,
            end,
            file_offset: 0,
            permissions: *b"r--p",
            device: key.device,
            inode: key.inode,
            raw_path: path.map(|path| path.as_bytes().to_vec()),
        };
        let same = entry(0x1000, 0x2000, key, Some(&module.path));
        let other_key = entry(
            0x2000,
            0x3000,
            ObjectKey {
                device: key.device,
                inode: key.inode + 1,
            },
            Some(&module.path),
        );
        let other_path = entry(0x3000, 0x4000, key, Some("/lib/other.so"));
        let deleted = entry(
            0x4000,
            0x5000,
            key,
            Some(&format!("{} (deleted)", module.path)),
        );
        let anonymous = entry(0x5000, 0x6000, key, None);
        let entries = [same, other_key, other_path, deleted, anonymous];
        let ranges = pin_fallback_ranges(&entries, &raw);
        assert_eq!(
            ranges.len(),
            1,
            "only the same-key same-path range opens: {ranges:?}"
        );
        assert_eq!((ranges[0].start, ranges[0].end), (0x1000, 0x2000));
        assert!(
            pin_fallback_ranges(&entries[1..], &raw).is_empty(),
            "no match without the same-key same-path range"
        );
    }

    /// One fresh-maps VMA range for the pin-proof tests: `key` selects
    /// the same-key group, `path` the exact-path open choice, and
    /// `permissions` the caller rule (`r-xp` on a `.so` path is a
    /// caller range).
    fn pin_proof_entry(
        start: u64,
        key: ObjectKey,
        path: Option<&str>,
        permissions: &[u8; 4],
    ) -> MapEntry {
        MapEntry {
            start,
            end: start + 0x1000,
            file_offset: 0,
            permissions: *permissions,
            device: key.device,
            inode: key.inode,
            raw_path: path.map(|path| path.as_bytes().to_vec()),
        }
    }

    /// A proven different file beside `held`: another device, another inode.
    fn pin_stranger(held: FileIdentity) -> FileIdentity {
        FileIdentity {
            dev: held.dev + 0x100,
            ino: held.ino + 1,
        }
    }

    /// The scanned raw instance and held identity for the pin-proof
    /// tests: the fixture provider path under an 8:1 key.
    fn pin_proof_setup() -> (ObjectKey, String, RawObjectInstance, FileIdentity) {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let module = module(key);
        let raw = RawObjectInstance::scanned(&module, key, &module.path).unwrap();
        let held = FileIdentity {
            dev: 0x801,
            ino: INODE,
        };
        (key, module.path, raw, held)
    }

    /// The fallback's proof-set selector under test: the complete
    /// fresh same-key group the pin proof must prove (the exact-path
    /// selection only chooses the range to open).
    fn proof_selection<'a>(entries: &'a [MapEntry], raw: &RawObjectInstance) -> Vec<&'a MapEntry> {
        pin_proof_ranges(entries, raw)
    }

    /// One scripted fresh `map_files` read for a proof range.
    #[derive(Clone, Copy)]
    enum ScriptedRead {
        /// The range serves this `vm_file` identity.
        Identity(FileIdentity),
        /// The read fails `EACCES`: a capability refusal skips best-effort.
        AccessDenied,
        /// The read fails generically: a range unmapped since skips too.
        Unmapped,
    }

    /// Script every selected range's fresh `map_files` identity. Every
    /// selected start needs a script; a missing one fails loud so a
    /// proof range can never pass by default.
    fn pin_scripted_proof<'a>(
        selected: &[&'a MapEntry],
        reads: &std::collections::BTreeMap<u64, ScriptedRead>,
    ) -> Vec<(&'a MapEntry, std::io::Result<FileIdentity>)> {
        selected
            .iter()
            .map(|entry| {
                let read = reads.get(&entry.start).unwrap_or_else(|| {
                    panic!(
                        "no scripted identity for range {:x}-{:x}",
                        entry.start, entry.end
                    )
                });
                let served = match read {
                    ScriptedRead::Identity(identity) => Ok(*identity),
                    ScriptedRead::AccessDenied => {
                        Err(std::io::Error::from_raw_os_error(libc::EACCES))
                    }
                    ScriptedRead::Unmapped => Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "scripted unmapped range",
                    )),
                };
                (*entry, served)
            })
            .collect()
    }

    #[test]
    fn pin_single_executable_overlay_range_needs_witness() {
        let (key, path, raw, held) = pin_proof_setup();
        let held_file = MappedFile {
            identity: held,
            fs_magic: Some(p11scope_manifest::identity::OVERLAYFS_SUPER_MAGIC),
        };
        let entries = [pin_proof_entry(0x1000, key, Some(&path), b"r-xp")];
        let selected = proof_selection(&entries, &raw);
        assert_eq!(selected.len(), 1, "the opened range is the proof set");
        let proof = pin_scripted_proof(
            &selected,
            &std::collections::BTreeMap::from([(0x1000, ScriptedRead::Identity(held))]),
        );
        let outcome = pin_proof_outcome(&held_file, &proof, 0, &raw);
        assert!(
            matches!(&outcome, Err(PinMapFilesRefusal::Unproven(reason)) if reason.contains("needs the original-file witness")),
            "a lone equal overlay caller stays unproven like the scan guard: {outcome:?}"
        );
    }

    #[test]
    fn pin_single_executable_unknown_filesystem_needs_witness() {
        let (key, path, raw, held) = pin_proof_setup();
        // No `statfs` magic: an unproven filesystem fails closed like overlayfs.
        let held_file = MappedFile {
            identity: held,
            fs_magic: None,
        };
        let entries = [pin_proof_entry(0x1000, key, Some(&path), b"r-xp")];
        let selected = proof_selection(&entries, &raw);
        assert_eq!(selected.len(), 1, "the opened range is the proof set");
        let proof = pin_scripted_proof(
            &selected,
            &std::collections::BTreeMap::from([(0x1000, ScriptedRead::Identity(held))]),
        );
        let outcome = pin_proof_outcome(&held_file, &proof, 0, &raw);
        assert!(
            matches!(&outcome, Err(PinMapFilesRefusal::Unproven(reason)) if reason.contains("needs the original-file witness")),
            "a lone equal caller on an unproven filesystem stays unproven: {outcome:?}"
        );
    }

    #[test]
    fn pin_first_executable_overlay_range_needs_witness() {
        let (key, path, raw, held) = pin_proof_setup();
        let held_file = MappedFile {
            identity: held,
            fs_magic: Some(p11scope_manifest::identity::OVERLAYFS_SUPER_MAGIC),
        };
        let entries = [
            pin_proof_entry(0x1000, key, Some(&path), b"r-xp"),
            pin_proof_entry(0x2000, key, Some(&path), b"r--p"),
        ];
        let selected = proof_selection(&entries, &raw);
        assert_eq!(selected.len(), 2, "both same-path ranges prove");
        let proof = pin_scripted_proof(
            &selected,
            &std::collections::BTreeMap::from([
                (0x1000, ScriptedRead::Identity(held)),
                (0x2000, ScriptedRead::Identity(held)),
            ]),
        );
        let outcome = pin_proof_outcome(&held_file, &proof, 0, &raw);
        assert!(
            matches!(&outcome, Err(PinMapFilesRefusal::Unproven(reason)) if reason.contains("needs the original-file witness") && reason.contains("1000-2000")),
            "the first range meets the same witness rule as a later one: {outcome:?}"
        );
    }

    #[test]
    fn pin_first_executable_unknown_filesystem_needs_witness() {
        let (key, path, raw, held) = pin_proof_setup();
        let held_file = MappedFile {
            identity: held,
            fs_magic: None,
        };
        let entries = [
            pin_proof_entry(0x1000, key, Some(&path), b"r-xp"),
            pin_proof_entry(0x2000, key, Some(&path), b"r--p"),
        ];
        let selected = proof_selection(&entries, &raw);
        assert_eq!(selected.len(), 2, "both same-path ranges prove");
        let proof = pin_scripted_proof(
            &selected,
            &std::collections::BTreeMap::from([
                (0x1000, ScriptedRead::Identity(held)),
                (0x2000, ScriptedRead::Identity(held)),
            ]),
        );
        let outcome = pin_proof_outcome(&held_file, &proof, 0, &raw);
        assert!(
            matches!(&outcome, Err(PinMapFilesRefusal::Unproven(reason)) if reason.contains("needs the original-file witness") && reason.contains("1000-2000")),
            "the first range on an unproven filesystem stays unproven: {outcome:?}"
        );
    }

    #[test]
    fn pin_later_executable_overlay_range_needs_witness() {
        // Control: a witness-requiring caller at a later position was
        // already refused; the fix must keep refusing it.
        let (key, path, raw, held) = pin_proof_setup();
        let held_file = MappedFile {
            identity: held,
            fs_magic: Some(p11scope_manifest::identity::OVERLAYFS_SUPER_MAGIC),
        };
        let entries = [
            pin_proof_entry(0x1000, key, Some(&path), b"r--p"),
            pin_proof_entry(0x2000, key, Some(&path), b"r-xp"),
        ];
        let selected = proof_selection(&entries, &raw);
        assert_eq!(selected.len(), 2, "both same-path ranges prove");
        let proof = pin_scripted_proof(
            &selected,
            &std::collections::BTreeMap::from([
                (0x1000, ScriptedRead::Identity(held)),
                (0x2000, ScriptedRead::Identity(held)),
            ]),
        );
        let outcome = pin_proof_outcome(&held_file, &proof, 0, &raw);
        assert!(
            matches!(&outcome, Err(PinMapFilesRefusal::Unproven(reason)) if reason.contains("needs the original-file witness") && reason.contains("2000-3000")),
            "a later equal overlay caller stays unproven: {outcome:?}"
        );
    }

    #[test]
    fn pin_non_overlay_equal_group_proves() {
        // Control: equality still proves off overlayfs, first range included.
        let (key, path, raw, held) = pin_proof_setup();
        let held_file = MappedFile {
            identity: held,
            fs_magic: Some(0xef53),
        };
        let entries = [
            pin_proof_entry(0x1000, key, Some(&path), b"r-xp"),
            pin_proof_entry(0x2000, key, Some(&path), b"r--p"),
        ];
        let selected = proof_selection(&entries, &raw);
        assert_eq!(selected.len(), 2, "both same-path ranges prove");
        let proof = pin_scripted_proof(
            &selected,
            &std::collections::BTreeMap::from([
                (0x1000, ScriptedRead::Identity(held)),
                (0x2000, ScriptedRead::Identity(held)),
            ]),
        );
        let outcome = pin_proof_outcome(&held_file, &proof, 0, &raw);
        assert_eq!(outcome, Ok(()), "an equal group off overlayfs proves");
    }

    #[test]
    fn pin_different_path_stranger_refuses() {
        // A same-key range at another pathname with a different physical
        // identity refuses the pin, like the scan-side guard refuses it.
        let (key, path, raw, held) = pin_proof_setup();
        let held_file = MappedFile {
            identity: held,
            fs_magic: Some(0xef53),
        };
        let entries = [
            pin_proof_entry(0x1000, key, Some(&path), b"r-xp"),
            pin_proof_entry(0x2000, key, Some("/lib/other.so"), b"r-xp"),
        ];
        let selected = proof_selection(&entries, &raw);
        assert_eq!(selected.len(), 2, "both same-key ranges prove");
        let opened = selected
            .iter()
            .position(|entry| entry.start == 0x1000)
            .unwrap();
        let proof = pin_scripted_proof(
            &selected,
            &std::collections::BTreeMap::from([
                (0x1000, ScriptedRead::Identity(held)),
                (0x2000, ScriptedRead::Identity(pin_stranger(held))),
            ]),
        );
        let outcome = pin_proof_outcome(&held_file, &proof, opened, &raw);
        assert!(
            matches!(&outcome, Err(PinMapFilesRefusal::Refused(reason)) if reason.contains("names more than one file")),
            "a different-path stranger refuses the whole key: {outcome:?}"
        );
    }

    #[test]
    fn pin_earlier_different_path_stranger_refuses() {
        // The contradictory range may sort before the opened one in maps
        // order; the proof still inspects it.
        let (key, path, raw, held) = pin_proof_setup();
        let held_file = MappedFile {
            identity: held,
            fs_magic: Some(0xef53),
        };
        let entries = [
            pin_proof_entry(0x1000, key, Some("/lib/other.so"), b"r-xp"),
            pin_proof_entry(0x2000, key, Some(&path), b"r-xp"),
        ];
        let selected = proof_selection(&entries, &raw);
        assert_eq!(selected.len(), 2, "both same-key ranges prove");
        let opened = selected
            .iter()
            .position(|entry| entry.start == 0x2000)
            .unwrap();
        let proof = pin_scripted_proof(
            &selected,
            &std::collections::BTreeMap::from([
                (0x1000, ScriptedRead::Identity(pin_stranger(held))),
                (0x2000, ScriptedRead::Identity(held)),
            ]),
        );
        let outcome = pin_proof_outcome(&held_file, &proof, opened, &raw);
        assert!(
            matches!(&outcome, Err(PinMapFilesRefusal::Refused(reason)) if reason.contains("names more than one file")),
            "an earlier different-path stranger refuses the whole key: {outcome:?}"
        );
    }

    #[test]
    fn pin_different_path_witness_requiring_caller_needs_witness() {
        // A same-key caller at another pathname whose equality needs the
        // original-file witness stays unproven; the opened data range
        // alone cannot prove it.
        let (key, path, raw, held) = pin_proof_setup();
        let held_file = MappedFile {
            identity: held,
            fs_magic: Some(p11scope_manifest::identity::OVERLAYFS_SUPER_MAGIC),
        };
        let entries = [
            pin_proof_entry(0x1000, key, Some(&path), b"r--p"),
            pin_proof_entry(0x2000, key, Some("/lib/other.so"), b"r-xp"),
        ];
        let selected = proof_selection(&entries, &raw);
        assert_eq!(selected.len(), 2, "both same-key ranges prove");
        let opened = selected
            .iter()
            .position(|entry| entry.start == 0x1000)
            .unwrap();
        let proof = pin_scripted_proof(
            &selected,
            &std::collections::BTreeMap::from([
                (0x1000, ScriptedRead::Identity(held)),
                (0x2000, ScriptedRead::Identity(held)),
            ]),
        );
        let outcome = pin_proof_outcome(&held_file, &proof, opened, &raw);
        assert!(
            matches!(&outcome, Err(PinMapFilesRefusal::Unproven(reason)) if reason.contains("needs the original-file witness") && reason.contains("2000-3000")),
            "a different-path overlay caller stays unproven: {outcome:?}"
        );
    }

    #[test]
    fn pin_same_path_stranger_refuses() {
        // Control: a same-path stranger was already refused; the fix
        // must keep refusing it with the same wording.
        let (key, path, raw, held) = pin_proof_setup();
        let held_file = MappedFile {
            identity: held,
            fs_magic: Some(0xef53),
        };
        let entries = [
            pin_proof_entry(0x1000, key, Some(&path), b"r-xp"),
            pin_proof_entry(0x2000, key, Some(&path), b"r-xp"),
        ];
        let selected = proof_selection(&entries, &raw);
        assert_eq!(selected.len(), 2, "both same-path ranges prove");
        let proof = pin_scripted_proof(
            &selected,
            &std::collections::BTreeMap::from([
                (0x1000, ScriptedRead::Identity(held)),
                (0x2000, ScriptedRead::Identity(pin_stranger(held))),
            ]),
        );
        let outcome = pin_proof_outcome(&held_file, &proof, 0, &raw);
        assert!(
            matches!(&outcome, Err(PinMapFilesRefusal::Refused(reason)) if reason.contains("names more than one file")),
            "a same-path stranger refuses the whole key: {outcome:?}"
        );
    }

    #[test]
    fn pin_healthy_same_file_alias_proves() {
        // Control: two pathnames over one file still prove together.
        let (key, path, raw, held) = pin_proof_setup();
        let held_file = MappedFile {
            identity: held,
            fs_magic: Some(0xef53),
        };
        let entries = [
            pin_proof_entry(0x1000, key, Some(&path), b"r-xp"),
            pin_proof_entry(0x2000, key, Some("/lib/other.so"), b"r-xp"),
        ];
        let selected = proof_selection(&entries, &raw);
        let opened = selected
            .iter()
            .position(|entry| entry.start == 0x1000)
            .unwrap();
        let proof = pin_scripted_proof(
            &selected,
            &std::collections::BTreeMap::from([
                (0x1000, ScriptedRead::Identity(held)),
                (0x2000, ScriptedRead::Identity(held)),
            ]),
        );
        let outcome = pin_proof_outcome(&held_file, &proof, opened, &raw);
        assert_eq!(outcome, Ok(()), "one file under two pathnames proves");
    }

    #[test]
    fn pin_opened_stranger_refuses_without_proven_file() {
        // The first held-versus-range inequality refusal: when the
        // opened range itself is another file, the pin refuses with its
        // own wording instead of proving anything.
        let (key, path, raw, held) = pin_proof_setup();
        let held_file = MappedFile {
            identity: held,
            fs_magic: Some(0xef53),
        };
        let entries = [
            pin_proof_entry(0x1000, key, Some(&path), b"r-xp"),
            pin_proof_entry(0x2000, key, Some(&path), b"r--p"),
        ];
        let selected = proof_selection(&entries, &raw);
        assert_eq!(selected.len(), 2, "both same-path ranges prove");
        let proof = pin_scripted_proof(
            &selected,
            &std::collections::BTreeMap::from([
                (0x1000, ScriptedRead::Identity(pin_stranger(held))),
                (0x2000, ScriptedRead::Identity(held)),
            ]),
        );
        let outcome = pin_proof_outcome(&held_file, &proof, 0, &raw);
        assert!(
            matches!(&outcome, Err(PinMapFilesRefusal::Refused(reason)) if reason.contains("was refused without a proven file")),
            "an opened stranger refuses without a proven file: {outcome:?}"
        );
    }

    #[test]
    fn pin_proof_ranges_cover_every_same_key_range() {
        // The proof set is every fresh range under the maps key,
        // whatever pathname spelling it carries — the scan's candidate
        // group for this key. Only another key stays out.
        let (key, path, raw, _) = pin_proof_setup();
        let other_key = ObjectKey {
            device: key.device,
            inode: key.inode + 1,
        };
        let entries = [
            pin_proof_entry(0x1000, key, Some(&path), b"r-xp"),
            pin_proof_entry(0x2000, key, Some("/lib/other.so"), b"r-xp"),
            pin_proof_entry(0x3000, key, Some(&format!("{path} (deleted)")), b"r--p"),
            pin_proof_entry(0x4000, other_key, Some(&path), b"r-xp"),
            pin_proof_entry(0x5000, key, None, b"r--p"),
        ];
        let selected = proof_selection(&entries, &raw);
        let starts: Vec<u64> = selected.iter().map(|entry| entry.start).collect();
        assert_eq!(
            starts,
            vec![0x1000, 0x2000, 0x3000, 0x5000],
            "the proof set is every same-key range: {selected:?}"
        );
    }

    #[test]
    fn pin_unreadable_later_range_keeps_best_effort_proof() {
        // Control: an unreadable later range — a refused capability or
        // a range unmapped since — still skips best-effort, exactly as
        // the scan-side guard skips it.
        let (key, path, raw, held) = pin_proof_setup();
        let held_file = MappedFile {
            identity: held,
            fs_magic: Some(0xef53),
        };
        let entries = [
            pin_proof_entry(0x1000, key, Some(&path), b"r-xp"),
            pin_proof_entry(0x2000, key, Some(&path), b"r-xp"),
            pin_proof_entry(0x3000, key, Some(&path), b"r--p"),
        ];
        let selected = proof_selection(&entries, &raw);
        assert_eq!(selected.len(), 3, "all same-path ranges prove");
        let proof = pin_scripted_proof(
            &selected,
            &std::collections::BTreeMap::from([
                (0x1000, ScriptedRead::Identity(held)),
                (0x2000, ScriptedRead::AccessDenied),
                (0x3000, ScriptedRead::Unmapped),
            ]),
        );
        let outcome = pin_proof_outcome(&held_file, &proof, 0, &raw);
        assert_eq!(outcome, Ok(()), "unreadable later ranges skip best-effort");
    }

    #[test]
    fn pin_unreadable_opened_range_refuses() {
        // Failure twin of the best-effort control above: failure to
        // prove the very file opened must refuse — only later ranges
        // skip. Every open-family errno refuses the same way.
        let (key, path, raw, held) = pin_proof_setup();
        let held_file = MappedFile {
            identity: held,
            fs_magic: Some(0xef53),
        };
        let entries = [
            pin_proof_entry(0x1000, key, Some(&path), b"r--p"),
            pin_proof_entry(0x2000, key, Some(&path), b"r--p"),
        ];
        // Healthy control: the same shape with a readable opened
        // range proves, so the refusals below turn on the read error.
        let healthy: Vec<(&MapEntry, std::io::Result<FileIdentity>)> =
            vec![(&entries[0], Ok(held)), (&entries[1], Ok(held))];
        assert_eq!(
            pin_proof_outcome(&held_file, &healthy, 0, &raw),
            Ok(()),
            "a readable equal opened range proves"
        );
        for errno in [libc::EACCES, libc::EPERM, libc::ENOENT] {
            let proof: Vec<(&MapEntry, std::io::Result<FileIdentity>)> = vec![
                (&entries[0], Err(std::io::Error::from_raw_os_error(errno))),
                (&entries[1], Ok(held)),
            ];
            let outcome = pin_proof_outcome(&held_file, &proof, 0, &raw);
            assert!(
                matches!(&outcome, Err(PinMapFilesRefusal::Unproven(reason)) if reason.contains("VMA identity unreadable")),
                "an unreadable opened range (errno {errno}) refuses unproven: {outcome:?}"
            );
        }
    }

    /// The scan-produced deleted raw instance for `key`: the scanner
    /// publishes the kernel's ` (deleted)` marker in
    /// `ScannedModule.path`, and normalization keeps it verbatim.
    fn pin_deleted_raw(key: ObjectKey) -> (String, RawObjectInstance) {
        let scanned = module(key);
        let deleted = format!("{} (deleted)", scanned.path);
        let raw = RawObjectInstance::scanned(&scanned, key, &deleted).unwrap();
        assert_eq!(
            raw.path, deleted,
            "the scanner's deleted marker survives normalization"
        );
        (deleted, raw)
    }

    #[test]
    fn pin_deleted_scanned_path_selects_no_fallback_range() {
        // A replaced file's still-mapped copy must never be opened by
        // the pin fallback: byte equality between the scan-produced
        // deleted path and its deleted maps entry is not a selection.
        let (key, path, raw, _) = pin_proof_setup();
        let (deleted, raw_deleted) = pin_deleted_raw(key);
        let entries = [
            pin_proof_entry(0x1000, key, Some(&deleted), b"r-xp"),
            pin_proof_entry(0x2000, key, Some(&path), b"r-xp"),
        ];
        assert!(
            pin_fallback_ranges(&entries, &raw_deleted).is_empty(),
            "a deleted scanned path opens no fallback range"
        );
        // Healthy twin: the ordinary path still selects exactly its
        // own range (and never the deleted rendering).
        let ranges = pin_fallback_ranges(&entries, &raw);
        assert_eq!(ranges.len(), 1, "the ordinary path still selects");
        assert_eq!(ranges[0].start, 0x2000);
    }

    #[test]
    fn pin_deleted_scanned_path_refuses_in_proof() {
        // Even with a like-for-like equal identity, a deleted raw
        // path refuses with the replaced-file gap instead of proving.
        let (key, path, raw, held) = pin_proof_setup();
        let (deleted, raw_deleted) = pin_deleted_raw(key);
        let held_file = MappedFile {
            identity: held,
            fs_magic: Some(0xef53),
        };
        let entries = [pin_proof_entry(0x1000, key, Some(&deleted), b"r--p")];
        let proof: Vec<(&MapEntry, std::io::Result<FileIdentity>)> = vec![(&entries[0], Ok(held))];
        let outcome = pin_proof_outcome(&held_file, &proof, 0, &raw_deleted);
        assert!(
            matches!(&outcome, Err(PinMapFilesRefusal::Refused(reason)) if reason.contains("replaced on disk while running")),
            "a deleted scanned path refuses with the replaced-file gap: {outcome:?}"
        );
        // Healthy twin: the identical shape under the ordinary path
        // proves.
        let live = [pin_proof_entry(0x1000, key, Some(&path), b"r--p")];
        let proof: Vec<(&MapEntry, std::io::Result<FileIdentity>)> = vec![(&live[0], Ok(held))];
        assert_eq!(
            pin_proof_outcome(&held_file, &proof, 0, &raw),
            Ok(()),
            "the ordinary-path twin still proves"
        );
    }

    #[test]
    fn pin_deleted_sibling_range_refuses() {
        // A same-key sibling that now renders deleted stays in the
        // proof set and refuses the pin on its own evidence, even
        // when the opened range itself is ordinary and equal.
        let (key, path, raw, held) = pin_proof_setup();
        let (deleted, _) = pin_deleted_raw(key);
        let held_file = MappedFile {
            identity: held,
            fs_magic: Some(0xef53),
        };
        let entries = [
            pin_proof_entry(0x1000, key, Some(&path), b"r--p"),
            pin_proof_entry(0x2000, key, Some(&deleted), b"r--p"),
        ];
        let selected = proof_selection(&entries, &raw);
        assert_eq!(
            selected.len(),
            2,
            "every same-key sibling stays in the proof set"
        );
        let proof: Vec<(&MapEntry, std::io::Result<FileIdentity>)> =
            vec![(&entries[0], Ok(held)), (&entries[1], Ok(held))];
        let outcome = pin_proof_outcome(&held_file, &proof, 0, &raw);
        assert!(
            matches!(&outcome, Err(PinMapFilesRefusal::Refused(reason)) if reason.contains("replaced on disk while running")),
            "a deleted sibling refuses with the replaced-file gap: {outcome:?}"
        );
    }

    #[test]
    fn pin_range_verdict_matches_scan_guard_arms() {
        // The per-range verdict shared with the scan-side guard: equal
        // callers on overlayfs (or an unproven filesystem) need the
        // witness, equality proves elsewhere, a proven different file
        // is a stranger, and unreadable ranges skip best-effort.
        use crate::discovery::scan::{RangeProofVerdict, range_proof_verdict};
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let held = FileIdentity {
            dev: 0x801,
            ino: INODE,
        };
        let caller = pin_proof_entry(0x1000, key, Some("/lib/prov.so"), b"r-xp");
        let data = pin_proof_entry(0x2000, key, Some("/lib/prov.so"), b"r--p");
        let text = pin_proof_entry(0x3000, key, Some("/lib/plain"), b"r-xp");
        let overlay = MappedFile {
            identity: held,
            fs_magic: Some(p11scope_manifest::identity::OVERLAYFS_SUPER_MAGIC),
        };
        let unknown = MappedFile {
            identity: held,
            fs_magic: None,
        };
        let ext4 = MappedFile {
            identity: held,
            fs_magic: Some(0xef53),
        };
        let equal: std::io::Result<FileIdentity> = Ok(held);
        let stranger: std::io::Result<FileIdentity> = Ok(pin_stranger(held));
        let denied: std::io::Result<FileIdentity> =
            Err(std::io::Error::from_raw_os_error(libc::EACCES));
        let unmapped: std::io::Result<FileIdentity> = Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "scripted unmapped range",
        ));
        assert_eq!(
            range_proof_verdict(&overlay, &caller, &equal),
            RangeProofVerdict::NeedsWitness,
            "an equal overlay caller needs the witness"
        );
        assert_eq!(
            range_proof_verdict(&unknown, &caller, &equal),
            RangeProofVerdict::NeedsWitness,
            "an equal caller on an unproven filesystem needs the witness"
        );
        assert_eq!(
            range_proof_verdict(&ext4, &caller, &equal),
            RangeProofVerdict::Proven,
            "equality proves off overlayfs"
        );
        assert_eq!(
            range_proof_verdict(&overlay, &data, &equal),
            RangeProofVerdict::Proven,
            "a non-caller range needs no witness"
        );
        assert_eq!(
            range_proof_verdict(&overlay, &text, &equal),
            RangeProofVerdict::Proven,
            "an executable non-provider mapping is not a caller"
        );
        assert_eq!(
            range_proof_verdict(&ext4, &caller, &stranger),
            RangeProofVerdict::Stranger(pin_stranger(held)),
            "a proven different file is a stranger"
        );
        assert_eq!(
            range_proof_verdict(&overlay, &caller, &denied),
            RangeProofVerdict::Skipped,
            "a refused capability skips best-effort"
        );
        assert_eq!(
            range_proof_verdict(&overlay, &caller, &unmapped),
            RangeProofVerdict::Skipped,
            "an unreadable range skips best-effort"
        );
    }

    #[test]
    fn unresolved_fd_comparison_accepts_equal_keys_and_refuses_strangers() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let metadata = file.metadata().unwrap();
        let fd_key = ObjectKey {
            device: Device {
                major: u64::from(libc::major(metadata.dev())),
                minor: u64::from(libc::minor(metadata.dev())),
            },
            inode: metadata.ino(),
        };
        let mut budget = CaptureWorkBudget::default();
        // Equal keys accept without consulting the probe.
        assert!(unresolved_fd_matches_maps(
            &file,
            fd_key,
            fd_key,
            &mut budget
        ));
        // A maps key the kernel never renders this fd at refuses: the
        // probe runs and reports no match.
        let stranger = ObjectKey {
            device: Device {
                major: 0,
                minor: 999,
            },
            inode: INODE,
        };
        assert!(!unresolved_fd_matches_maps(
            &file,
            fd_key,
            stranger,
            &mut budget
        ));
    }

    #[test]
    fn pin_proof_assembly_splices_the_opened_range_in_maps_order() {
        // The fallback reads the opened range first, then every sibling;
        // the proof must run in maps order with the opened index known.
        // Opened middle: the already-read identity lands back at its
        // maps position, siblings keep theirs.
        let (key, path, _, held) = pin_proof_setup();
        let entries = [
            pin_proof_entry(0x1000, key, Some(&path), b"r-xp"),
            pin_proof_entry(0x2000, key, Some(&path), b"r--p"),
            pin_proof_entry(0x3000, key, Some("/lib/other.so"), b"r-xp"),
        ];
        let group: Vec<&MapEntry> = entries.iter().collect();
        let first: &MapEntry = group[1];
        let marker = pin_stranger(held);
        let siblings = vec![(group[0], Ok(held)), (group[2], Ok(held))];
        let (proof, opened) =
            pin_proof_assembly(&group, 1, first, Ok(marker), siblings).expect("maps order splices");
        assert_eq!(opened, 1, "the opened index survives the splice");
        let starts: Vec<u64> = proof.iter().map(|(entry, _)| entry.start).collect();
        assert_eq!(starts, vec![0x1000, 0x2000, 0x3000], "maps order restored");
        for (slot, entry) in proof.iter().zip(group.iter()) {
            assert!(
                std::ptr::eq(slot.0, *entry),
                "slot {:x} keeps its range",
                entry.start
            );
        }
        assert_eq!(
            proof[opened].1.as_ref().ok(),
            Some(&marker),
            "the already-read identity lands at the opened slot"
        );
    }

    #[test]
    fn pin_proof_assembly_holds_at_first_and_last_positions() {
        // Opened first splices at the head, opened last appends: no
        // off-by-one at either end.
        let (key, path, _, held) = pin_proof_setup();
        let entries = [
            pin_proof_entry(0x1000, key, Some(&path), b"r-xp"),
            pin_proof_entry(0x2000, key, Some(&path), b"r--p"),
        ];
        let group: Vec<&MapEntry> = entries.iter().collect();
        let (head, opened) =
            pin_proof_assembly(&group, 0, group[0], Ok(held), vec![(group[1], Ok(held))])
                .expect("opened-first splices");
        assert_eq!(opened, 0);
        assert_eq!(head.len(), 2);
        assert!(std::ptr::eq(head[0].0, group[0]));
        assert!(std::ptr::eq(head[1].0, group[1]));
        let (tail, opened) =
            pin_proof_assembly(&group, 1, group[1], Ok(held), vec![(group[0], Ok(held))])
                .expect("opened-last splices");
        assert_eq!(opened, 1);
        assert_eq!(tail.len(), 2);
        assert!(std::ptr::eq(tail[0].0, group[0]));
        assert!(std::ptr::eq(tail[1].0, group[1]));
    }

    #[test]
    fn pin_proof_assembly_rejects_an_opened_range_outside_its_group() {
        // A racing VMA that left its group — or a wrong opened index —
        // fails closed instead of proving under a stale key.
        let (key, path, _, held) = pin_proof_setup();
        let entries = [
            pin_proof_entry(0x1000, key, Some(&path), b"r-xp"),
            pin_proof_entry(0x2000, key, Some(&path), b"r--p"),
        ];
        let group: Vec<&MapEntry> = entries.iter().collect();
        // Same values, another allocation: pointer identity decides.
        let elsewhere = [pin_proof_entry(0x2000, key, Some(&path), b"r--p")];
        let foreign: &MapEntry = &elsewhere[0];
        assert!(
            pin_proof_assembly(&group, 1, foreign, Ok(held), vec![(group[0], Ok(held))]).is_none(),
            "a foreign range pointer fails closed"
        );
        assert!(
            pin_proof_assembly(&group, 0, group[1], Ok(held), vec![(group[1], Ok(held))]).is_none(),
            "an opened index that misses its range fails closed"
        );
        assert!(
            pin_proof_assembly(&group, 7, group[0], Ok(held), vec![(group[1], Ok(held))]).is_none(),
            "an out-of-range opened index fails closed"
        );
    }

    #[test]
    fn pin_proof_assembly_rejects_misordered_or_short_siblings() {
        // The splice trusts no caller threading: siblings must be
        // exactly the group's other ranges in order.
        let (key, path, _, held) = pin_proof_setup();
        let entries = [
            pin_proof_entry(0x1000, key, Some(&path), b"r-xp"),
            pin_proof_entry(0x2000, key, Some(&path), b"r--p"),
            pin_proof_entry(0x3000, key, Some("/lib/other.so"), b"r-xp"),
        ];
        let group: Vec<&MapEntry> = entries.iter().collect();
        assert!(
            pin_proof_assembly(
                &group,
                1,
                group[1],
                Ok(held),
                vec![(group[2], Ok(held)), (group[0], Ok(held))]
            )
            .is_none(),
            "swapped siblings fail closed"
        );
        assert!(
            pin_proof_assembly(&group, 1, group[1], Ok(held), vec![(group[0], Ok(held))]).is_none(),
            "a dropped sibling fails closed"
        );
    }

    #[test]
    /// Controller ruling 11:38 (1): unavailable observations never
    /// reject, so later local ones publish no ambiguity category —
    /// only proven collisions do.
    fn unavailable_observations_across_aggregate_and_local_publish_no_ambiguity() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let mut aggregate = PinnedObjects::empty();
        let mut skipped = Vec::new();

        let (first, first_skips) = unavailable_pins(key, &[1]);
        skipped.extend(first_skips);
        skipped.extend(aggregate.absorb(first));
        assert_eq!(aggregate.pinned().count(), 0);
        assert_eq!(ambiguity_count(&skipped), 0);

        let (later, later_skips) = unavailable_pins(key, &[2, 3]);
        skipped.extend(later_skips);
        skipped.extend(aggregate.absorb(later));

        assert_eq!(aggregate.pinned().count(), 0);
        assert!(
            !aggregate.rejects(key),
            "the key stays admitted without a proven collision"
        );
        assert_eq!(
            ambiguity_count(&skipped),
            0,
            "no ambiguity without a proven collision: {skipped:?}"
        );
    }

    #[test]
    /// Controller ruling 11:38 (1): unavailable observations never
    /// reject, so later per-view ones publish no capture-wide
    /// ambiguity category — only proven collisions do.
    fn unavailable_observations_from_later_views_publish_no_capture_wide_ambiguity() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let mut aggregate = PinnedObjects::empty();
        let mut skipped = Vec::new();

        for views in [[10, 11], [20, 21]] {
            let (local, local_skips) = unavailable_pins(key, &views);
            skipped.extend(local_skips);
            skipped.extend(aggregate.absorb(local));
        }

        assert_eq!(aggregate.pinned().count(), 0);
        assert!(
            !aggregate.rejects(key),
            "the key stays admitted without a proven collision"
        );
        assert_eq!(
            ambiguity_count(&skipped),
            0,
            "no ambiguity without a proven collision: {skipped:?}"
        );
    }

    #[test]
    /// Controller ruling 11:38 (1): unavailable observations never
    /// reject, so distinct keys with unavailable members publish no
    /// ambiguity categories — only proven collisions do.
    fn unavailable_observations_on_distinct_keys_publish_no_ambiguity() {
        let first = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let second = ObjectKey {
            device: Device { major: 8, minor: 2 },
            inode: INODE + 1,
        };
        let mut aggregate = PinnedObjects::empty();
        let mut skipped = Vec::new();
        for (key, views) in [(first, [1, 2]), (second, [3, 4])] {
            let (local, local_skips) = unavailable_pins(key, &views);
            skipped.extend(local_skips);
            skipped.extend(aggregate.absorb(local));
        }

        assert!(
            !aggregate.rejects(first) && !aggregate.rejects(second),
            "both keys stay admitted without a proven collision"
        );
        assert_eq!(
            ambiguity_count(&skipped),
            0,
            "no ambiguity without a proven collision: {skipped:?}"
        );
    }

    /// Twin (V1/B3 killing test): a contradiction rejection survives
    /// absorb into the committed set — the committed key rejects, the
    /// peer pin stops resolving, and exactly one bounded ambiguity
    /// row publishes.
    #[test]
    fn contradiction_rejection_survives_absorb_into_the_committed_set() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let module_w = module(key);
        // Committed: W holds a proven pin for K.
        let mut committed = view_pin(&module_w, 1, SHA, 1, false);
        test_fixture::record_scan_ownership(&mut committed, module_w.view, key, PATH);
        assert!(
            committed.id_for_scanned(&module_w, key, PATH).is_some(),
            "W's pin resolves before the merge"
        );
        // Scratch: V refuses K, then contradicts itself by filing it.
        let mut source = image_pins(&[(key, "aaaaaaaa", 1)]);
        let entry = source.by_id.pop_first().unwrap().1;
        let raw = entry.raw.clone();
        let mut scratch = PinnedObjects::empty();
        let mut scratch_skips = Vec::new();
        record_scanned_candidate(
            &mut scratch,
            ProcessViewId(211),
            raw.clone(),
            Err(PinOutcome::Unproven {
                cause: UnprovenCause::OpenFailed,
                reason: "TEST refused".to_string(),
            }),
            &mut scratch_skips,
            false,
        );
        record_scanned_candidate(
            &mut scratch,
            ProcessViewId(211),
            raw,
            Ok(entry),
            &mut scratch_skips,
            false,
        );
        assert!(
            scratch.rejects(key),
            "the scratch store contradicts itself before the merge"
        );
        let mut all_skips = scratch_skips;
        all_skips.extend(committed.absorb(scratch));
        assert!(
            committed.rejects(key),
            "the contradiction rejects the committed key"
        );
        assert!(
            committed.id_for_scanned(&module_w, key, PATH).is_none(),
            "W's pin stops resolving after the merge"
        );
        assert_eq!(
            ambiguity_count(&all_skips),
            1,
            "exactly one bounded ambiguity row: {all_skips:?}"
        );
    }

    /// Twin (V3/B4 killing test): retiring a view drops its scan
    /// records with its claims — a reused numeric view ID resolves
    /// nothing through the previous generation's custody, even while
    /// a live peer owns the identical raw.
    #[test]
    fn reused_view_id_resolves_nothing_through_retired_scan_records() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let r = ProcessViewId(41);
        let l = ProcessViewId(42);
        let w = ProcessViewId(43);
        let module_for = |view| {
            let mut m = module(key);
            m.view = view;
            m
        };
        // R and L share one pin.
        let mut pins = PinnedObjects::empty();
        let mut skipped = Vec::new();
        for view in [r, l] {
            let filed = view_pin(&module_for(view), 1, SHA, 1, false);
            let entry = filed.by_id.values().next().unwrap().clone();
            let raw = entry.raw.clone();
            record_scanned_candidate(&mut pins, view, raw, Ok(entry), &mut skipped, true);
        }
        assert_eq!(pins.pinned().count(), 1, "R and L share one pin");
        let id = pins
            .id_for_scanned(&module_for(r), key, PATH)
            .expect("R resolves through its live records");
        // Retire R with carry, then L.
        pins.retire_view_except_proven(r, RetirementProof::Exited, &BTreeSet::from([id]));
        pins.retire_view_only_if_proven_gone(l, RetirementProof::Exited);
        // W pins the same raw again.
        let filed = view_pin(&module_for(w), 1, SHA, 1, false);
        let entry = filed.by_id.values().next().unwrap().clone();
        let raw = entry.raw.clone();
        record_scanned_candidate(&mut pins, w, raw.clone(), Ok(entry), &mut skipped, true);
        // The new generation under the reused ID R proves nothing:
        // its own pin stays unreadable, so it files a skip. (The
        // unavailable cause is the non-scrubbing failure here: a
        // scrubbing refusal would remove W's routing too.)
        record_scanned_candidate(
            &mut pins,
            r,
            raw,
            Err(PinOutcome::Unproven {
                cause: UnprovenCause::IdentityUnreadable,
                reason: "mapping identity unavailable: mount table unreadable".to_string(),
            }),
            &mut skipped,
            true,
        );
        assert!(
            pins.id_for_scanned(&module_for(r), key, PATH).is_none(),
            "the reused ID resolves nothing through retired records"
        );
    }

    /// Twin (V4 killing test): refusal marks belong to one process
    /// generation — retiring a view prunes its marks, so a reused
    /// numeric ID files cleanly and never contradiction-nukes a live
    /// peer's pin.
    #[test]
    fn reused_view_id_after_a_refusal_files_without_contradiction() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let v = ProcessViewId(51);
        let w = ProcessViewId(52);
        let mut module_w = module(key);
        module_w.view = w;
        let mut pins = PinnedObjects::empty();
        let mut skipped = Vec::new();
        // W holds a proven pin for K...
        let filed = view_pin(&module_w, 1, SHA, 1, false);
        let entry_w = filed.by_id.values().next().unwrap().clone();
        record_scanned_candidate(
            &mut pins,
            w,
            entry_w.raw.clone(),
            Ok(entry_w.clone()),
            &mut skipped,
            true,
        );
        // ...while V refuses K from its own unfiled raw, then retires
        // without ever filing (the early-return path).
        let mut module_v = module(key);
        module_v.view = v;
        module_v.mount_namespace = MountNamespaceId {
            device: 1,
            inode: 100,
        };
        let raw_v = RawObjectInstance::scanned(&module_v, key, "/v/lib.so").unwrap();
        record_scanned_candidate(
            &mut pins,
            v,
            raw_v,
            Err(PinOutcome::Unproven {
                cause: UnprovenCause::OpenFailed,
                reason: "TEST refused".to_string(),
            }),
            &mut skipped,
            true,
        );
        assert_eq!(
            pins.refused_keys,
            BTreeSet::from([(v, key)]),
            "V's refusal is marked"
        );
        pins.retire_view_only_if_proven_gone(v, RetirementProof::Exited);
        // The successor generation under V files K for the same file.
        record_scanned_candidate(
            &mut pins,
            v,
            entry_w.raw.clone(),
            Ok(entry_w),
            &mut skipped,
            true,
        );
        assert!(
            skipped
                .iter()
                .all(|skip| !skip.reason.contains("contradicts filed")),
            "no contradiction gap: {skipped:?}"
        );
        assert!(
            pins.id_for_scanned(&module_w, key, PATH).is_some(),
            "W's pin survives the successor's filing"
        );
        assert_eq!(
            pins.pinned().count(),
            1,
            "the identical proof merges onto W's pin"
        );

        // Second leg: a view that filed (ownership present) and
        // refused another key prunes its marks on that path too.
        let key2 = ObjectKey {
            device: Device { major: 8, minor: 2 },
            inode: INODE + 1,
        };
        let key3 = ObjectKey {
            device: Device { major: 8, minor: 3 },
            inode: INODE + 2,
        };
        let mut pins = PinnedObjects::empty();
        let mut skipped = Vec::new();
        let mut module2 = module(key2);
        module2.view = v;
        let filed = view_pin(&module2, 1, SHA, 1, false);
        let entry2 = filed.by_id.values().next().unwrap().clone();
        record_scanned_candidate(
            &mut pins,
            v,
            entry2.raw.clone(),
            Ok(entry2),
            &mut skipped,
            true,
        );
        let mut module3 = module(key3);
        module3.view = v;
        module3.mount_namespace = MountNamespaceId {
            device: 1,
            inode: 100,
        };
        let raw3 = RawObjectInstance::scanned(&module3, key3, "/v/other.so").unwrap();
        record_scanned_candidate(
            &mut pins,
            v,
            raw3,
            Err(PinOutcome::Unproven {
                cause: UnprovenCause::OpenFailed,
                reason: "TEST refused".to_string(),
            }),
            &mut skipped,
            true,
        );
        assert!(pins.ownership.contains_key(&v), "V holds ownership");
        assert_eq!(
            pins.refused_keys,
            BTreeSet::from([(v, key3)]),
            "V's refusal is marked"
        );
        pins.retire_view_only_if_proven_gone(v, RetirementProof::Exited);
        assert!(
            pins.refused_keys.is_empty(),
            "retirement prunes the marks: {:?}",
            pins.refused_keys
        );
    }

    /// A proven collision — two proven entries contradicting under one
    /// raw key — still rejects the key globally with exactly one
    /// bounded ambiguity row, even across a retained plain pin, and
    /// never publishes it twice.
    #[test]
    fn proven_collisions_publish_bounded_ambiguity_once() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        // The fresh side contradicts itself: same digest, two files.
        let mut first = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut first, &backing_file(&dir, "first.so"));
        let mut second = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut second, &backing_file(&dir, "second.so"));
        second.by_id.values_mut().next().unwrap().mapping.mount_id += 1;
        let mut fresh_skipped = first.absorb(second);
        assert!(first.rejects(key), "the fresh collision rejects its key");
        assert_eq!(first.pinned().count(), 0);
        assert_eq!(ambiguity_count(&fresh_skipped), 1, "{fresh_skipped:?}");

        // The retained plain pin does not suppress the proven
        // collision when the fresh side merges under it.
        let mut retained = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut retained, &backing_file(&dir, "retained.so"));
        let mut merged_skipped = retained.absorb(first);
        assert!(retained.rejects(key), "the proven collision replays");
        assert_eq!(retained.pinned().count(), 0);
        assert!(
            !retained.sweep_match_keys().contains_key(&key),
            "a rejected key never matches"
        );

        // Exactly one ambiguity row across every merge, with the
        // fixed public text and no private content.
        fresh_skipped.append(&mut merged_skipped);
        let ambiguity: Vec<_> = fresh_skipped
            .iter()
            .filter(|skip| skip.reason.contains("physical identity is ambiguous"))
            .collect();
        assert_eq!(ambiguity.len(), 1, "{fresh_skipped:?}");
        let public = crate::render::capture_skipped_out(ambiguity[0]);
        assert_eq!(
            public.reason,
            "physical identity is ambiguous; the collision group was not attached"
        );
        let rendered = serde_json::to_string(&public).unwrap();
        // Restoration (controller ruling 18:58, B): the leak checks
        // below judge the rendered ambiguity row itself, never an empty
        // or unrelated rendering.
        assert!(
            rendered.contains("physical identity is ambiguous"),
            "the rendered row is the ambiguity row: {rendered}"
        );
        for private in [
            "first.so",
            "second.so",
            "retained.so",
            dir.path().to_str().unwrap(),
        ] {
            assert!(
                !rendered.contains(private),
                "the public ambiguity row leaks {private}: {rendered}"
            );
        }

        // A second merge publishes nothing again.
        let again = retained.absorb(PinnedObjects::empty());
        assert!(
            again
                .iter()
                .all(|skip| !skip.reason.contains("physical identity is ambiguous")),
            "no second ambiguity row: {again:?}"
        );
    }

    /// Proven collisions publish per key: two independent collision
    /// groups produce exactly two bounded ambiguity rows, never one
    /// merged row that hides a key.
    #[test]
    fn distinct_proven_collision_keys_each_publish_once() {
        let dir = tempfile::tempdir().unwrap();
        let mut aggregate = PinnedObjects::empty();
        let mut skipped = Vec::new();
        let mut keys = Vec::new();
        for (n, (inode, first_name, second_name)) in [
            (INODE, "first-a.so", "second-a.so"),
            (INODE + 1, "first-b.so", "second-b.so"),
        ]
        .into_iter()
        .enumerate()
        {
            let key = ObjectKey {
                device: Device { major: 8, minor: 1 },
                inode,
            };
            keys.push(key);
            let mut first = image_pins(&[(key, "aaaaaaaa", 1)]);
            reback(&mut first, &backing_file(&dir, first_name));
            let mut second = image_pins(&[(key, "aaaaaaaa", 1)]);
            reback(&mut second, &backing_file(&dir, second_name));
            second.by_id.values_mut().next().unwrap().mapping.mount_id += 1;
            skipped.extend(first.absorb(second));
            // Restoration (controller ruling 18:58, C): the local
            // collision rejects its key before the aggregate merge, and
            // each key publishes its own row as it merges.
            assert!(first.rejects(key), "the local collision rejects {key:?}");
            skipped.extend(aggregate.absorb(first));
            assert_eq!(
                ambiguity_count(&skipped),
                n + 1,
                "key {n} publishes its own row: {skipped:?}"
            );
        }
        assert!(
            keys.iter().all(|key| aggregate.rejects(*key)),
            "both collisions replay into the aggregate"
        );
        assert_eq!(
            ambiguity_count(&skipped),
            2,
            "each proven collision key publishes once: {skipped:?}"
        );
    }

    #[test]
    fn same_raw_key_overlay_candidates_keep_the_explicit_partial_exception() {
        let key = ObjectKey {
            device: Device {
                major: 0,
                minor: 102,
            },
            inode: INODE,
        };
        // Two overlay instances are two files; one file would take the
        // same-open-file path instead of the overlay exception below.
        let dir = tempfile::tempdir().unwrap();
        let mut first = pins(&[(key, SHA, 1)]);
        reback(&mut first, &backing_file(&dir, "first.so"));
        let mut second = pins(&[(key, SHA, 1)]);
        reback(&mut second, &backing_file(&dir, "second.so"));
        second.by_id.values_mut().next().unwrap().mapping.mount_id += 1;

        let skipped = first.absorb(second);

        assert_eq!(first.pinned().count(), 1, "the overlay exception regressed");
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(
            skipped[0]
                .reason
                .contains("cannot prove physical identity across overlay instances"),
            "{skipped:?}"
        );
    }

    #[test]
    fn manifest_attestation_cannot_cross_a_scan_only_overlay_collapse() {
        let a = module(overlay(102));
        let b = module(overlay(104));
        let mut pinned = pins(&[(a.key, SHA, 1), (b.key, SHA, 1)]);
        own_all_raws(&mut pinned);

        let (_, collapsed, initial_uncertainty) =
            reconcile_scanned_modules(&[a.clone(), b.clone()], &mut pinned);
        assert_eq!(collapsed, 1);
        assert_eq!(initial_uncertainty.len(), 1, "{initial_uncertainty:?}");

        assert!(pinned.absorb(manifest_pins(b.key, SHA, 1)).is_empty());
        let (scanned, _, _) = reconcile_scanned_modules(&[a.clone(), b.clone()], &mut pinned);
        let scan_id = pinned
            .id_for_scanned(&a, a.key, &a.path)
            .expect("canonical scan pin");
        let manifest_id = pinned
            .id_for_manifest(b.key, PATH)
            .expect("exact manifest pin");
        let plan = crate::plan::build_from_sources(&scanned, &[manifest_for(b.key)], &pinned);
        let scan_slot = plan
            .slots
            .iter()
            .find(|slot| slot.object == scan_id)
            .expect("scan overlay slot");

        assert!(
            !scan_slot.semantic_authorized,
            "an exact manifest for overlay B must not authorize uncertain scan peer A"
        );
        assert_eq!(
            scan_slot.semantics,
            p11scope_ebpf_common::SlotSemantics::COUNT_ONLY
        );
        let manifest_slot = plan
            .slots
            .iter()
            .find(|slot| slot.object == manifest_id)
            .expect("manifest B remains a distinct pinned object");
        assert!(manifest_slot.semantic_authorized);
        assert_ne!(scan_id, manifest_id);
    }

    #[test]
    fn same_raw_key_overlay_exception_never_crosses_sources_in_either_absorb_order() {
        let key = overlay(102);
        // Two sources observing one key through different tables are two files;
        // one file would merge instead of exercising the cross-source reject.
        let dir = tempfile::tempdir().unwrap();
        let scan_file = backing_file(&dir, "scan.so");
        let manifest_file = backing_file(&dir, "manifest.so");
        for manifest_first in [false, true] {
            let mut scan = pins(&[(key, SHA, 1)]);
            reback(&mut scan, &scan_file);
            let mut manifest = manifest_pins(key, SHA, 1);
            reback(&mut manifest, &manifest_file);
            manifest
                .by_id
                .values_mut()
                .next()
                .expect("manifest entry")
                .mapping
                .mount_id += 1;
            let (mut first, second) = if manifest_first {
                (manifest, scan)
            } else {
                (scan, manifest)
            };

            let skipped = first.absorb(second);

            assert_eq!(
                first.pinned().count(),
                0,
                "cross-source overlay fallback must reject the same raw key ({manifest_first})"
            );
            assert_eq!(ambiguity_count(&skipped), 1, "{skipped:?}");
        }
    }

    #[test]
    fn overlay_merge_rejects_a_scan_peer_when_the_candidate_has_a_manifest_alias() {
        let key = overlay(102);
        // The peer from another mount table is another file; the same file
        // would merge instead of exercising the mixed-group reject.
        let dir = tempfile::tempdir().unwrap();
        let candidate = backing_file(&dir, "candidate.so");
        let mut pinned = pins(&[(key, SHA, 1)]);
        reback(&mut pinned, &candidate);
        // The scan and manifest halves are one file, so they share one
        // backing file (and pin-time device), as in production.
        let mut manifest = manifest_pins(key, SHA, 1);
        reback(&mut manifest, &candidate);
        assert!(pinned.absorb(manifest).is_empty());
        own_all_raws(&mut pinned);
        let id = pinned
            .id_for_scanned(&module(key), key, PATH)
            .expect("exact scan alias");
        assert_eq!(pinned.sources(id), ["scan", "manifest"]);

        let mut peer = pins(&[(key, SHA, 1)]);
        reback(&mut peer, &backing_file(&dir, "peer.so"));
        peer.by_id
            .values_mut()
            .next()
            .expect("scan peer")
            .mapping
            .mount_id += 1;
        let skipped = pinned.absorb(peer);

        assert_eq!(
            pinned.pinned().count(),
            0,
            "a mixed candidate group must not receive another scan peer through overlay equality"
        );
        assert_eq!(ambiguity_count(&skipped), 1, "{skipped:?}");
    }

    #[test]
    fn overlay_merge_rejects_a_mixed_incoming_group() {
        let key = overlay(102);
        // The incoming group observes the key through another table: another
        // file than the receiver's, so the join must reject.
        let dir = tempfile::tempdir().unwrap();
        let mut receiver = pins(&[(key, SHA, 1)]);
        reback(&mut receiver, &backing_file(&dir, "receiver.so"));
        let mut incoming = pins(&[(key, SHA, 1)]);
        let incoming_file = backing_file(&dir, "incoming.so");
        reback(&mut incoming, &incoming_file);
        incoming
            .by_id
            .values_mut()
            .next()
            .expect("incoming scan pin")
            .mapping
            .mount_id += 1;
        let mut incoming_manifest = manifest_pins(key, SHA, 1);
        reback(&mut incoming_manifest, &incoming_file);
        incoming_manifest
            .by_id
            .values_mut()
            .next()
            .expect("incoming manifest pin")
            .mapping
            .mount_id += 1;
        assert!(incoming.absorb(incoming_manifest).is_empty());
        own_all_raws(&mut incoming);
        let id = incoming
            .id_for_scanned(&module(key), key, PATH)
            .expect("incoming scan alias");
        assert_eq!(incoming.sources(id), ["scan", "manifest"]);

        let skipped = receiver.absorb(incoming);

        assert_eq!(
            receiver.pinned().count(),
            0,
            "a mixed incoming group must not use overlay equality to join a scan-only peer"
        );
        assert_eq!(ambiguity_count(&skipped), 1, "{skipped:?}");
    }

    #[test]
    fn absorbing_reconciled_view_claims_remaps_their_capture_local_ids() {
        let real = |minor| ObjectKey {
            device: Device { major: 8, minor },
            inode: INODE + minor,
        };
        let first_module = module(real(1));
        let mut first = image_pins(&[(real(1), "aaaaaaaa", 1)]);
        own_all_raws(&mut first);
        reconcile_scanned_modules(std::slice::from_ref(&first_module), &mut first);

        let incoming_module = module(real(17));
        let mut incoming = image_pins(&[(real(17), "bbbbbbbb", 2)]);
        own_all_raws(&mut incoming);
        reconcile_scanned_modules(std::slice::from_ref(&incoming_module), &mut incoming);
        first.absorb(incoming);

        let incoming_id = first
            .pinned()
            .find(|pin| pin.key == real(17))
            .expect("incoming pin survives")
            .id;
        assert_eq!(
            first
                .view_claims(ProcessViewId(17))
                .expect("incoming view claims survive")
                .pins,
            vec![incoming_id, incoming_id],
            "ownership kept the incoming set's pre-absorb ID"
        );
    }

    #[test]
    fn absorbing_one_view_claims_twice_stacks_no_further_copies() {
        let real = |minor| ObjectKey {
            device: Device { major: 8, minor },
            inode: INODE + minor,
        };
        let first_module = module(real(1));
        let mut first = image_pins(&[(real(1), "aaaaaaaa", 1)]);
        reconcile_scanned_modules(std::slice::from_ref(&first_module), &mut first);

        let incoming_module = module(real(17));
        let mut incoming = image_pins(&[(real(17), "bbbbbbbb", 2)]);
        reconcile_scanned_modules(std::slice::from_ref(&incoming_module), &mut incoming);
        first.absorb(incoming.clone());
        let snapshot = |set: &PinnedObjects| {
            let claims = set
                .view_claims(ProcessViewId(17))
                .expect("incoming view claims survive");
            (
                claims.tables.clone(),
                claims.targets.clone(),
                claims.pins.clone(),
            )
        };
        let after_first = snapshot(&first);
        assert!(
            !after_first.0.is_empty() && !after_first.1.is_empty() && !after_first.2.is_empty(),
            "the first absorb files table, target and pin claims to compare against"
        );
        first.absorb(incoming);
        assert_eq!(
            snapshot(&first),
            after_first,
            "re-absorbing one pin set files no further claim copies"
        );
    }

    #[test]
    fn rejecting_a_late_collision_removes_stale_view_claims() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let first_module = module(key);
        // A late collision is a genuinely different file disagreeing on one key.
        let dir = tempfile::tempdir().unwrap();
        let mut first = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut first, &backing_file(&dir, "first.so"));
        own_all_raws(&mut first);
        reconcile_scanned_modules(std::slice::from_ref(&first_module), &mut first);

        let mut collision = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut collision, &backing_file(&dir, "collision.so"));
        collision
            .by_id
            .values_mut()
            .next()
            .unwrap()
            .mapping
            .mount_id += 1;
        first.absorb(collision);

        let claims = first
            .view_claims(first_module.view)
            .expect("the accepted view remains represented");
        assert!(claims.tables.is_empty(), "stale table IDs: {claims:?}");
        assert!(claims.targets.is_empty(), "stale target IDs: {claims:?}");
        assert!(claims.pins.is_empty(), "stale pin IDs: {claims:?}");
    }

    /// Fixture pins bypass `record_scanned_candidate`, which attaches raw
    /// ownership at pin time in production. Restore the production shape so
    /// the cycle below exercises states real scans can reach.
    fn assert_pins_consistent(step: &str, pins: &PinnedObjects) {
        let by_id: BTreeSet<_> = pins.by_id.keys().copied().collect();
        let mut claimed = BTreeSet::new();
        for claims in pins.ownership.values() {
            claimed.extend(claims.tables.iter().copied());
            claimed.extend(claims.targets.iter().map(|(id, _)| *id));
            claimed.extend(claims.pins.iter().copied());
        }
        for id in &claimed {
            assert!(
                by_id.contains(id),
                "[{step}] claimed id {id:?} missing from by_id"
            );
        }
        for (raw, id) in &pins.raw_to_id {
            assert!(
                by_id.contains(id),
                "raw {raw:?} maps to an id missing from by_id: {id:?}"
            );
        }
        for raws in pins.raw_ownership.values() {
            for raw in raws {
                assert!(
                    pins.raw_to_id.contains_key(raw),
                    "owned raw {raw:?} missing from raw_to_id"
                );
            }
        }
        let manifest_backed: BTreeSet<_> = pins
            .raw_to_id
            .iter()
            .filter_map(|(raw, id)| raw.mount_namespace.is_none().then_some(*id))
            .collect();
        for id in by_id {
            assert!(
                claimed.contains(&id) || manifest_backed.contains(&id),
                "by_id id {id:?} is neither claimed nor manifest-backed"
            );
        }
    }

    /// MED-4: `replace_view_pins` retains `by_id` by surviving raws, so any
    /// raw-ownership gap would strand dangling claim ids (and stale owned
    /// raws). Production scans always attach raw ownership at pin time, but
    /// the replace path must not trust that: it scrubs both maps for ids its
    /// retain drops, mirroring `remove_view`.
    #[test]
    fn replace_absorb_remove_cycles_keep_claims_and_pins_consistent() {
        let real = |minor| ObjectKey {
            device: Device { major: 8, minor },
            inode: INODE + minor,
        };
        let first_module = module(real(1));
        let mut pins = image_pins(&[(real(1), "aaaaaaaa", 1)]);
        own_all_raws(&mut pins);
        reconcile_scanned_modules(std::slice::from_ref(&first_module), &mut pins);
        assert_pins_consistent("reconcile", &pins);

        let second_module = module(real(17));
        let mut incoming = image_pins(&[(real(17), "bbbbbbbb", 2)]);
        own_all_raws(&mut incoming);
        reconcile_scanned_modules(std::slice::from_ref(&second_module), &mut incoming);
        pins.absorb(incoming);
        assert_pins_consistent("absorb", &pins);

        let mut rescan = image_pins(&[(real(1), "aaaaaaaa", 1)]);
        own_all_raws(&mut rescan);
        reconcile_scanned_modules(std::slice::from_ref(&first_module), &mut rescan);
        pins.replace_view_pins_proven(
            first_module.view,
            rescan,
            &[],
            RetirementProof::IdentityChanged,
        );
        assert_pins_consistent("replace", &pins);

        // The gap shape: raw ownership lost while claims survive (never from
        // production scans, but the replace path must survive it anyway).
        // View 17 keeps its claims while its id loses every owned raw.
        pins.raw_ownership.clear();
        pins.replace_view_pins_proven(
            first_module.view,
            PinnedObjects::empty(),
            &[],
            RetirementProof::IdentityChanged,
        );
        assert_pins_consistent("replace-after-gap", &pins);
        assert!(
            pins.by_id.is_empty() && pins.raw_to_id.is_empty(),
            "unowned pins are collected, not stranded"
        );

        pins.retire_view_only_if_proven_gone(second_module.view, RetirementProof::Exited);
        assert_pins_consistent("remove", &pins);
    }

    /// C1b: only a key naming exactly one proven opened object may match a
    /// sweep. Collapsed overlay instances, same-key heuristic aliases, and
    /// rejected keys never do; one file seen through two mounts does.
    #[test]
    fn sweep_match_keys_name_exactly_one_proven_object() {
        let plain = pin_set(&[(overlay(1), SHA, 1)], false);
        let keys: Vec<ObjectKey> = plain.sweep_match_keys().into_keys().collect();
        assert_eq!(keys, vec![overlay(1)]);

        // Two overlay instances collapsed by the heuristic: neither key.
        let mut collapsed = pins(&[
            (overlay(1), SHA, 1),
            (overlay(2), SHA, 1),
            (overlay(3), "cc", 9),
        ]);
        let (count, _) = canonicalize_scanned_overlays(&mut collapsed);
        assert_eq!(count, 1);
        let keys: Vec<ObjectKey> = collapsed.sweep_match_keys().into_keys().collect();
        assert_eq!(
            keys,
            vec![overlay(3)],
            "only the uncollapsed instance matches"
        );

        let key = overlay(1);
        let view = |id: u32, mount: u64, overlay: bool| {
            let mut scanned = module(key);
            scanned.view = ProcessViewId(id);
            scanned.mount_namespace.inode = u64::from(id) + 100;
            view_pin(&scanned, mount, SHA, 1, overlay)
        };
        let dir = tempfile::tempdir().unwrap();

        // One kernel file through two mounts: the same-open-file proof.
        let shared = backing_file(&dir, "shared.so");
        let mut first = view(1, 11, false);
        reback(&mut first, &shared);
        let mut second = view(2, 12, false);
        reback(&mut second, &shared);
        let (merged, skipped) = PinnedObjects::aggregate_views([&first, &second]);
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(merged.sweep_match_keys().len(), 1);

        // Two kernel files under one key on overlay: the heuristic alias.
        let mut left = view(3, 13, true);
        reback(&mut left, &backing_file(&dir, "left.so"));
        let mut right = view(4, 14, true);
        reback(&mut right, &backing_file(&dir, "right.so"));
        let (aliased, _) = PinnedObjects::aggregate_views([&left, &right]);
        assert_eq!(aliased.pinned().count(), 1, "the heuristic merged them");
        assert!(aliased.sweep_match_keys().is_empty());

        // Two kernel files under one key off overlay: rejected.
        let mut one = view(5, 15, false);
        reback(&mut one, &backing_file(&dir, "one.so"));
        let mut two = view(6, 16, false);
        reback(&mut two, &backing_file(&dir, "two.so"));
        let (rejected, _) = PinnedObjects::aggregate_views([&one, &two]);
        assert!(rejected.rejects(key));
        assert!(rejected.sweep_match_keys().is_empty());
    }

    /// C1b defense in depth: `reject_key` drops a rejected key's raw
    /// aliases and insertion never files one key under two objects, so
    /// these states are unreachable through the public API today. The
    /// sweep-match filter must still fail closed on each of them by
    /// itself, never relying on those invariants.
    #[test]
    fn sweep_match_keys_fail_closed_on_states_the_invariants_forbid() {
        let id_of = |pins: &PinnedObjects, key: ObjectKey| {
            pins.raw_to_id
                .iter()
                .find_map(|(raw, id)| (raw.key == key).then_some(*id))
                .expect("a raw alias under the key")
        };
        let alias_raw = |pins: &PinnedObjects, key: ObjectKey| {
            let (raw, _) = pins.raw_to_id.first_key_value().expect("one scan raw");
            RawObjectInstance { key, ..raw.clone() }
        };

        // One key filed under two objects.
        let mut two_objects = pin_set(&[(overlay(1), SHA, 1), (overlay(2), "bb", 2)], false);
        assert_eq!(two_objects.sweep_match_keys().len(), 2);
        let other = id_of(&two_objects, overlay(2));
        let raw = alias_raw(&two_objects, overlay(1));
        let raw = RawObjectInstance {
            path: format!("{}.second", raw.path),
            ..raw
        };
        two_objects.raw_to_id.insert(raw, other);
        // overlay(2)'s object is now filed under two keys as well.
        assert!(
            two_objects.sweep_match_keys().is_empty(),
            "a key naming two objects never matches"
        );

        // One object filed under a second key (not collapsed): neither key.
        let mut aliased = pin_set(&[(overlay(1), SHA, 1)], false);
        let id = id_of(&aliased, overlay(1));
        let raw = alias_raw(&aliased, overlay(5));
        aliased.raw_to_id.insert(raw, id);
        assert!(
            aliased.sweep_match_keys().is_empty(),
            "an object aliased under another key matches under neither"
        );

        // A rejected key whose raw alias was (wrongly) left behind.
        let mut rejected = pin_set(&[(overlay(1), SHA, 1)], false);
        rejected.rejected_keys.insert(overlay(1));
        assert!(
            rejected.sweep_match_keys().is_empty(),
            "a rejected key never matches"
        );
    }

    /// The held side of the C1b comparison is the kernel's `vm_file` of a
    /// self-mapping, never `fstat`: with the privilege it equals the
    /// `map_files` identity of any other mapping of the same file (on
    /// btrfs `fstat` agrees too; on pre-6.8 overlayfs it would not, which
    /// is why it is not used); without it, both sides fail closed.
    #[test]
    fn a_key_is_its_files_identity_only_on_an_allowlisted_filesystem() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: 42,
        };
        let on = |identity, fs_magic| MappedFile { identity, fs_magic }.key_is_identity(key);
        let same = FileIdentity {
            dev: libc::makedev(8, 1),
            ino: 42,
        };
        // ext2/3/4, XFS, squashfs, EROFS: exactly the allowlist.
        for magic in [0xef53, 0x5846_5342, 0x7371_7368, 0xe0f5_e1e2] {
            assert!(on(same, Some(magic)), "{magic:#x}");
        }
        assert_eq!(KEY_IS_IDENTITY_FILESYSTEMS.len(), 4);
        // tmpfs (wrapping 32-bit inode numbers without inode64), btrfs,
        // overlayfs, bcachefs, FUSE, NFS, an unknown and an unread magic
        // always prove per range.
        for magic in [
            Some(0x0102_1994),
            Some(0x9123_683e),
            Some(0x794c_7630),
            Some(0xca45_1a4e),
            Some(0x6573_5546),
            Some(0x6969),
            Some(0x1234_5678),
            None,
        ] {
            assert!(!on(same, magic), "{magic:?}");
        }
        // The identity must be the key: another device or inode proves.
        assert!(!on(FileIdentity { dev: 37, ino: 42 }, Some(0xef53)));
        assert!(!on(
            FileIdentity {
                dev: libc::makedev(8, 1),
                ino: 43
            },
            Some(0xef53)
        ));
    }

    #[test]
    fn retained_mapped_identity_keeps_the_original_file_and_rejects_changes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("held.so");
        let other = dir.path().join("other.so");
        std::fs::write(&path, "same bytes").unwrap();
        std::fs::copy(&path, &other).unwrap();
        let mut pins = test_fixture::real_scan_pin(&path, None, 1, "digest");
        let entry = pins.by_id.values_mut().next().unwrap();
        // Script only the privileged calibration result. Its device differs
        // from fstat, ensuring reuse returns that proof, not a new identity
        // invented from a path, raw maps key or the lookup metadata.
        let calibrated = MappedFile {
            identity: FileIdentity { dev: 37, ino: 9 },
            fs_magic: Some(0x9123_683e),
        };
        entry.mapped = Some(calibrated);
        let original = Arc::downgrade(entry.file.arc());
        let id = pins.by_id.keys().next().copied().unwrap();
        let target = pins.retain_inventory_target(id).unwrap();
        let snapshot = RetainedMappedIdentities::from_targets([&target, &target]);
        assert_eq!(snapshot.files.len(), 1, "aliases share one retained proof");
        drop(target);
        drop(pins);
        assert!(original.upgrade().is_some(), "the original Arc stays held");

        let reopened = std::fs::File::open(&path).unwrap();
        assert_eq!(snapshot.identity_for(&reopened), Some(calibrated));
        assert_eq!(
            snapshot.identity_for(&std::fs::File::open(&other).unwrap()),
            None
        );
        // The held inode changes through a second open descriptor.
        let writer = std::fs::OpenOptions::new()
            .write(true)
            .open(format!("/proc/self/fd/{}", reopened.as_raw_fd()))
            .unwrap();
        writer.set_len(32).unwrap();
        assert_eq!(snapshot.identity_for(&reopened), None);
        std::fs::rename(&other, &path).unwrap();
        assert_eq!(
            snapshot.identity_for(&std::fs::File::open(&path).unwrap()),
            None
        );
        drop(snapshot);
        assert!(original.upgrade().is_none());
    }

    #[test]
    fn retained_mapped_identity_refuses_overlay_unknown_and_unproved_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("held.so");
        std::fs::write(&path, "provider").unwrap();
        let mut pins = test_fixture::real_scan_pin(&path, None, 1, "digest");
        let id = pins.by_id.keys().next().copied().unwrap();
        let file = std::fs::File::open(&path).unwrap();
        for (magic, overlay, collapsed, expected) in [
            (Some(0xef53), false, false, true),
            (Some(0x9123_683e), false, false, true),
            (Some(0xef53), true, false, false),
            (Some(0xef53), false, true, false),
            (Some(0x794c_7630), false, false, false),
            (Some(0x0102_1994), false, false, false),
            (Some(0x6573_5546), false, false, false),
            (Some(0x1234_5678), false, false, false),
            (None, false, false, false),
        ] {
            let entry = pins.by_id.get_mut(&id).unwrap();
            entry.mapped = Some(MappedFile {
                identity: FileIdentity { dev: 37, ino: 9 },
                fs_magic: magic,
            });
            entry.overlay = overlay;
            entry.collapsed = collapsed;
            let target = pins.retain_inventory_target(id).unwrap();
            let snapshot = RetainedMappedIdentities::from_targets([&target]);
            assert_eq!(
                snapshot.identity_for(&file).is_some(),
                expected,
                "{magic:?}, overlay={overlay}, collapsed={collapsed}"
            );
        }
        pins.by_id.get_mut(&id).unwrap().mapped = None;
        let target = pins.retain_inventory_target(id).unwrap();
        assert!(
            RetainedMappedIdentities::from_targets([&target])
                .files
                .is_empty()
        );
    }

    #[test]
    fn a_retained_pin_reuses_calibration_but_still_checks_the_scanned_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("libpinned.so");
        std::fs::copy("/bin/sh", &path).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let mapping = mapping_file_key(&file).unwrap();
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
        let calibrated = MappedFile {
            identity: FileIdentity { dev: 37, ino: 9 },
            fs_magic: Some(0x9123_683e),
        };
        let mut module = test_fixture::module(object_key(mapping));
        module.view = view.id();
        module.mount_namespace = view.mount_namespace();
        module.path = path.display().to_string();
        module.tables.clear();
        module.mapped_identity = Some(calibrated.identity);
        let (pins, skipped) = pin_scanned_view_objects_with(
            &view,
            std::slice::from_ref(&module),
            &mut CaptureWorkBudget::default(),
            &|_| Ok(calibrated),
            None,
            Filing::Untracked,
            &mut Vec::new(),
        )
        .unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        let id = pins.pinned().next().unwrap().id;
        let target = pins.retain_inventory_target(id).unwrap();
        let reusable = pins.by_id[&id].reusable_mapped_file().is_some();
        let probes = std::cell::Cell::new(0);
        let probe = |_: &std::fs::File| {
            probes.set(probes.get() + 1);
            Ok(calibrated)
        };
        let mut budget = CaptureWorkBudget::default()
            .with_retained_mapped_identities(RetainedMappedIdentities::from_targets([&target]));
        let (reused, skipped) = pin_scanned_view_objects_with(
            &view,
            std::slice::from_ref(&module),
            &mut budget,
            &probe,
            None,
            Filing::Untracked,
            &mut Vec::new(),
        )
        .unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(probes.get(), usize::from(!reusable));
        // Sweep matching uses the same retained proof, without a third probe.
        if reusable {
            assert_eq!(
                reused.object_mapped_identity(reused.pinned().next().unwrap().id),
                Ok(calibrated)
            );
        }
        module.mapped_identity = Some(FileIdentity { dev: 47, ino: 9 });
        let (refused, skipped) = pin_scanned_view_objects_with(
            &view,
            &[module],
            &mut budget,
            &probe,
            None,
            Filing::Untracked,
            &mut Vec::new(),
        )
        .unwrap();
        assert_eq!(probes.get(), 2 * usize::from(!reusable));
        assert_eq!(refused.pinned().count(), 0);
        assert!(
            skipped
                .iter()
                .any(|skip| skip.reason.contains("identity_mismatch"))
        );
    }

    /// File one real object with a scripted mapped proof, like
    /// `a_retained_pin_reuses_calibration_but_still_checks_the_scanned_file`.
    /// Returns the filed pins, their id and the scanned module.
    fn file_with_scripted_proof(
        path: &std::path::Path,
        calibrated: MappedFile,
    ) -> (PinnedObjects, PinnedObjectId, ScannedModule) {
        let file = std::fs::File::open(path).unwrap();
        let mapping = mapping_file_key(&file).unwrap();
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
        let mut module = test_fixture::module(object_key(mapping));
        module.view = view.id();
        module.mount_namespace = view.mount_namespace();
        module.path = path.display().to_string();
        module.tables.clear();
        module.mapped_identity = Some(calibrated.identity);
        let (pins, skipped) = pin_scanned_view_objects_with(
            &view,
            std::slice::from_ref(&module),
            &mut CaptureWorkBudget::default(),
            &|_| Ok(calibrated),
            None,
            Filing::Untracked,
            &mut Vec::new(),
        )
        .unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        let id = pins.pinned().next().unwrap().id;
        (pins, id, module)
    }

    /// A uniquely-numbered tmpfs file (/dev/shm, inode64 on any modern
    /// kernel) with a scripted tmpfs proof. Fails loudly without /dev/shm:
    /// the reuse under test needs a real tmpfs mount.
    fn tmpfs_pinnable_object(name: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir_in("/dev/shm").unwrap();
        let path = dir.path().join(name);
        std::fs::copy("/bin/sh", &path).unwrap();
        (dir, path)
    }

    #[test]
    fn tmpfs_unique_inode_pin_reuses_mapped_proof_without_reprobing() {
        let (_dir, path) = tmpfs_pinnable_object("libpinned.so");
        let calibrated = MappedFile {
            identity: FileIdentity { dev: 37, ino: 9 },
            fs_magic: Some(TMPFS_SUPER_MAGIC),
        };
        let (pins, id, module) = file_with_scripted_proof(&path, calibrated);
        // The entry site: a pin-unchanged unique-inode tmpfs proof reuses.
        assert!(pins.by_id[&id].reusable_mapped_file().is_some());
        // The lender site: the next pass borrows it without a fresh probe.
        let target = pins.retain_inventory_target(id).unwrap();
        let probes = std::cell::Cell::new(0);
        let probe = |_: &std::fs::File| {
            probes.set(probes.get() + 1);
            Ok(calibrated)
        };
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
        let mut budget = CaptureWorkBudget::default()
            .with_retained_mapped_identities(RetainedMappedIdentities::from_targets([&target]));
        let (reused, skipped) = pin_scanned_view_objects_with(
            &view,
            std::slice::from_ref(&module),
            &mut budget,
            &probe,
            None,
            Filing::Untracked,
            &mut Vec::new(),
        )
        .unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(probes.get(), 0);
        // Sweep matching uses the same retained proof, still probeless.
        assert_eq!(
            reused.object_mapped_identity(reused.pinned().next().unwrap().id),
            Ok(calibrated)
        );
        assert_eq!(probes.get(), 0);
    }

    #[test]
    fn tmpfs_pin_change_forces_a_fresh_mapped_probe() {
        let (_dir, path) = tmpfs_pinnable_object("libchanging.so");
        let calibrated = MappedFile {
            identity: FileIdentity { dev: 37, ino: 9 },
            fs_magic: Some(TMPFS_SUPER_MAGIC),
        };
        let (pins, id, _) = file_with_scripted_proof(&path, calibrated);
        assert!(pins.by_id[&id].reusable_mapped_file().is_some());
        // Any content change moves size/ctime, so the pin no longer matches.
        use std::io::Write as _;
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"x")
            .unwrap();
        assert!(pins.by_id[&id].reusable_mapped_file().is_none());
    }

    #[test]
    fn tmpfs_overlay_entry_keeps_fresh_mapped_probes() {
        let (_dir, path) = tmpfs_pinnable_object("liboverlay.so");
        let calibrated = MappedFile {
            identity: FileIdentity { dev: 37, ino: 9 },
            fs_magic: Some(TMPFS_SUPER_MAGIC),
        };
        let (mut pins, id, _) = file_with_scripted_proof(&path, calibrated);
        assert!(pins.by_id[&id].reusable_mapped_file().is_some());
        pins.by_id.get_mut(&id).unwrap().overlay = true;
        assert!(pins.by_id[&id].reusable_mapped_file().is_none());
    }

    #[test]
    fn unknown_stored_magic_never_reuses_mapped_proof() {
        let (_dir, path) = tmpfs_pinnable_object("lib9p.so");
        let calibrated = MappedFile {
            identity: FileIdentity { dev: 37, ino: 9 },
            // 9P (V9FS_SUPER_MAGIC): retention needs the proof itself to
            // be tmpfs, not just the fd under it.
            fs_magic: Some(0x0102_1997),
        };
        let (pins, id, _) = file_with_scripted_proof(&path, calibrated);
        assert!(pins.by_id[&id].reusable_mapped_file().is_none());
    }

    #[test]
    fn the_pin_refuses_a_reopened_file_that_is_not_the_one_the_scan_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("libpinned.so");
        std::fs::copy("/bin/sh", &path).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let mapping = mapping_file_key(&file).unwrap();
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
        let read = FileIdentity { dev: 37, ino: 9 };
        let module = |mapped_identity| ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: view.id(),
            mount_namespace: view.mount_namespace(),
            key: ObjectKey {
                device: Device {
                    major: mapping.device_major,
                    minor: mapping.device_minor,
                },
                inode: mapping.inode,
            },
            path: path.display().to_string(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: None,
            exports: Vec::new(),
            tables: Vec::new(),
            interfaces: Vec::new(),
        };
        let pin = |module: ScannedModule, pinned: Result<FileIdentity, String>| {
            let mut budget = CaptureWorkBudget::default();
            let (objects, skipped) = pin_scanned_view_objects_with(
                &view,
                std::slice::from_ref(&module),
                &mut budget,
                &|_| {
                    pinned.clone().map(|identity| MappedFile {
                        identity,
                        fs_magic: None,
                    })
                },
                None,
                Filing::Untracked,
                &mut Vec::new(),
            )
            .unwrap();
            (objects.pinned().count(), skipped)
        };

        // Same maps key, but the path now resolves to another subvolume's
        // file (btrfs): refused, never pinned as the scanned object.
        let (count, skipped) = pin(module(Some(read)), Ok(FileIdentity { dev: 47, ino: 9 }));
        assert_eq!(count, 0);
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(
            skipped[0].reason.contains("identity_mismatch"),
            "{skipped:?}"
        );
        // The file the scan read: pinned.
        let (count, skipped) = pin(module(Some(read)), Ok(read));
        assert_eq!((count, skipped.len()), (1, 0), "{skipped:?}");
        // An unreadable pin side keeps the key check as the proof.
        let (count, skipped) = pin(module(Some(read)), Err("EPERM".into()));
        assert_eq!((count, skipped.len()), (1, 0), "{skipped:?}");
        // No scanned identity (map_files unreadable at scan time): key only.
        let (count, skipped) = pin(module(None), Ok(FileIdentity { dev: 47, ino: 9 }));
        assert_eq!((count, skipped.len()), (1, 0), "{skipped:?}");
    }

    /// DR-C1b-3: a stat relative to the held `map_files` directory reads
    /// exactly what the full-path stat reads — the followed `vm_file`'s
    /// identity as root, the same `EPERM` unprivileged — and a range that
    /// is not one mapping is not found either way.
    #[test]
    fn a_held_map_files_directory_reads_what_the_path_reads() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("libdirfd.so");
        std::fs::write(&path, vec![0x5au8; 8192]).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        // SAFETY: a private read-only page of a valid fd, unmapped below.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        assert_ne!(base, libc::MAP_FAILED);
        let _guard = SelfMapping { base, len: 4096 };
        let start = base as u64;
        let pid = std::process::id();
        let held = MapFilesDir::open(pid).expect("the own map_files directory opens");
        for (low, high) in [(start, start + 4096), (start, start + 8192)] {
            let by_path = map_files_identity(pid, low, high);
            let by_dir = held.identity(low, high);
            match (&by_path, &by_dir) {
                (Ok(path_identity), Ok(dir_identity)) => {
                    assert_eq!(path_identity, dir_identity);
                    assert_eq!(dir_identity.ino, file.metadata().unwrap().ino());
                }
                (Err(path_error), Err(dir_error)) => {
                    assert_eq!(path_error.raw_os_error(), dir_error.raw_os_error());
                    assert_ne!(dir_error.raw_os_error(), Some(libc::ENOSYS));
                }
                _ => panic!("the two reads disagree: {by_path:?} vs {by_dir:?}"),
            }
        }
    }

    /// The stack-rendered `map_files` entry name is exactly what
    /// `format!("{start:x}-{end:x}")` produces, NUL-terminated with no
    /// interior NUL: every hex width, realistic mapping bounds, the `u64`
    /// extremes, and a deterministic pseudo-random sweep.
    #[test]
    fn stack_map_files_names_match_format() {
        fn check(start: u64, end: u64) {
            let mut name = [0u8; MAP_FILES_NAME_LEN];
            let len = write_map_files_name(start, end, &mut name);
            let expected = format!("{start:x}-{end:x}");
            assert_eq!(&name[..len], expected.as_bytes(), "{start:x}-{end:x}");
            assert_eq!(name[len], 0, "missing NUL terminator");
            assert!(
                !name[..len].contains(&0),
                "interior NUL in {start:x}-{end:x}"
            );
            assert_eq!(
                std::ffi::CStr::from_bytes_with_nul(&name[..len + 1])
                    .unwrap()
                    .to_str()
                    .unwrap(),
                expected
            );
        }

        let mut edges = vec![
            0,
            1,
            9,
            10,
            15,
            16,
            17,
            255,
            256,
            4095,
            4096,
            0x400000,
            0x7f0000000000,
            0x7fffffffffff,
            u64::MAX - 1,
            u64::MAX,
        ];
        for width in 0..16u32 {
            let bound = 1u64 << (4 * width);
            edges.extend([bound.saturating_sub(1), bound]);
            if width < 15 {
                edges.push(bound + 1);
            }
        }
        for &start in &edges {
            for &end in &edges {
                check(start, end);
            }
        }
        let mut state = 0x1234_5678_9abc_def1u64;
        for _ in 0..20_000 {
            let mut next = || {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state
            };
            check(next(), next());
        }
    }

    /// Heap allocations per 1,000 `map_files` entry names, `format!` +
    /// `CString` vs the stack writer (C7 A2 measurement; the counter is
    /// per thread, so this runs in the default suite; `--nocapture`
    /// prints the counts).
    #[test]
    fn map_files_name_allocation_count_per_thousand() {
        let (_, old_allocs, old_bytes) = crate::test_alloc::count_allocs_during(|| {
            for i in 0..1000u64 {
                let start = 0x7f00_0000_0000 + i * 0x1000;
                let name = std::ffi::CString::new(format!("{start:x}-{:x}", start + 0x1000))
                    .map_err(std::io::Error::other)
                    .unwrap();
                std::hint::black_box(name);
            }
        });
        let (_, stack_allocs, stack_bytes) = crate::test_alloc::count_allocs_during(|| {
            for i in 0..1000u64 {
                let start = 0x7f00_0000_0000 + i * 0x1000;
                let mut name = [0u8; MAP_FILES_NAME_LEN];
                let len = write_map_files_name(start, start + 0x1000, &mut name);
                std::hint::black_box((name, len));
            }
        });
        println!("format per 1000 names: {old_allocs} allocs, {old_bytes} bytes");
        println!("stack per 1000 names: {stack_allocs} allocs, {stack_bytes} bytes");
        assert!(
            old_allocs >= 1000,
            "format! + CString allocates per name: {old_allocs}"
        );
        assert_eq!(
            (stack_allocs, stack_bytes),
            (0, 0),
            "the stack writer must not allocate"
        );
    }

    /// Indicative wall time per `map_files` entry name, `format!` +
    /// `CString` vs the stack writer (a criterion-free loop, not a
    /// benchmark; run single-threaded:
    /// `test -- --ignored map_files_name_timing --test-threads=1 --nocapture`).
    #[test]
    #[ignore = "manual: indicative map_files-name timing loop, no pass/fail bar; run by hand single-threaded"]
    fn map_files_name_timing_per_thousand() {
        use std::time::Instant;

        const ROUNDS: u64 = 100_000;
        let start = Instant::now();
        for i in 0..ROUNDS {
            let bound = 0x7f00_0000_0000 + i * 0x1000;
            let name = std::ffi::CString::new(format!("{bound:x}-{:x}", bound + 0x1000))
                .map_err(std::io::Error::other)
                .unwrap();
            std::hint::black_box(name);
        }
        let old = start.elapsed();
        let start = Instant::now();
        for i in 0..ROUNDS {
            let bound = 0x7f00_0000_0000 + i * 0x1000;
            let mut name = [0u8; MAP_FILES_NAME_LEN];
            let len = write_map_files_name(bound, bound + 0x1000, &mut name);
            std::hint::black_box((name, len));
        }
        let stack = start.elapsed();
        println!(
            "format per 1000 names: {:.1} ns/name",
            old.as_nanos() as f64 / ROUNDS as f64
        );
        println!(
            "stack per 1000 names: {:.1} ns/name",
            stack.as_nanos() as f64 / ROUNDS as f64
        );
    }

    #[test]
    fn the_held_side_is_the_self_mapped_vm_file_and_fails_closed_unprivileged() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("libheld.so");
        std::fs::write(&path, vec![0x5au8; 8192]).unwrap();
        let held = std::fs::File::open(&path).unwrap();
        let empty_path = dir.path().join("empty.so");
        std::fs::write(&empty_path, b"").unwrap();
        assert!(self_mapped_identity(&std::fs::File::open(&empty_path).unwrap()).is_err());
        // An independent mapping of the same file, as a target would hold.
        let other = std::fs::File::open(&path).unwrap();
        // SAFETY: a private read-only page of a valid fd, unmapped below.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                other.as_raw_fd(),
                4096,
            )
        };
        assert_ne!(base, libc::MAP_FAILED);
        let _guard = SelfMapping { base, len: 4096 };
        let start = base as u64;
        let target = map_files_identity(std::process::id(), start, start + 4096);
        match self_mapped_identity(&held) {
            Ok(identity) => {
                assert_eq!(target.unwrap(), identity, "one file, one vm_file identity");
                let metadata = held.metadata().unwrap();
                assert_eq!(identity.ino, metadata.ino());
                // The same entry's statfs is the held file's filesystem.
                let mut buf = std::mem::MaybeUninit::<libc::statfs>::uninit();
                // SAFETY: a valid fd; `buf` is read only on success.
                assert_eq!(
                    unsafe { libc::fstatfs(held.as_raw_fd(), buf.as_mut_ptr()) },
                    0
                );
                // SAFETY: initialized by the successful `fstatfs`.
                // `f_type` is signed on glibc and unsigned on musl; the magic fits both.
                #[allow(clippy::unnecessary_cast)]
                let magic = (unsafe { buf.assume_init().f_type }) as u64 & 0xffff_ffff;
                assert_eq!(self_mapped_file(&held).unwrap().fs_magic, Some(magic));
            }
            Err(error) => {
                // Unprivileged: following map_files is EPERM on both sides.
                assert!(error.contains("Operation not permitted"), "{error}");
                assert_eq!(
                    target.unwrap_err().raw_os_error(),
                    Some(libc::EPERM),
                    "the target side fails closed the same way"
                );
            }
        }
    }

    #[test]
    fn object_checks_are_per_object_and_name_nonunique_inode_filesystems() {
        assert_eq!(nonunique_inode_kind(0x6573_5546), Some("fuse"));
        assert_eq!(nonunique_inode_kind(0x6969), Some("nfs"));
        assert_eq!(nonunique_inode_kind(0xef53), None, "ext4 inodes are unique");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("provider.so");
        std::fs::write(&path, b"provider bytes").unwrap();
        let pinned = super::test_fixture::real_scan_pin(&path, None, 1, SHA);
        let id = pinned.pinned().next().unwrap().id;
        assert_eq!(pinned.object_unchanged(id), Ok(true));
        assert_eq!(pinned.nonunique_inode_filesystem(id), Ok(None));
        std::fs::write(&path, b"replaced provider bytes").unwrap();
        assert_eq!(pinned.object_unchanged(id), Ok(false));
        assert!(
            !pinned.provider_changed(),
            "the per-object check does not latch the whole set"
        );
        assert!(pinned.object_unchanged(PinnedObjectId(999)).is_err());
    }

    #[test]
    fn unique_inode_decision_refuses_fuse_and_network_filesystems() {
        assert!(
            !inodes_name_one_file(0x6573_5546, None),
            "FUSE inode numbers are daemon-chosen"
        );
        assert!(
            !inodes_name_one_file(0x6969, None),
            "NFS inode numbers are server-assigned"
        );
        assert!(!inodes_name_one_file(0x517b, None));
        assert!(!inodes_name_one_file(0xff53_4d42, None));
        assert!(!inodes_name_one_file(0xfe53_4d42, None));
        assert!(!inodes_name_one_file(0x0102_1997, None));
        assert!(!inodes_name_one_file(0x00c3_6400, None));
        assert!(!inodes_name_one_file(0x5346_414f, None));
        assert!(!inodes_name_one_file(0x7375_7245, None));
    }

    #[test]
    fn unique_inode_decision_accepts_ordinary_filesystems() {
        assert!(inodes_name_one_file(0xef53, None), "ext4");
        assert!(inodes_name_one_file(0x5846_5342, None), "xfs");
        assert!(inodes_name_one_file(0x9123_683e, None), "btrfs");
        assert!(
            inodes_name_one_file(0x0102_1994, Some("rw,inode64")),
            "tmpfs inode64"
        );
    }

    #[test]
    fn unique_inode_decision_refuses_tmpfs_inode32() {
        assert!(
            !inodes_name_one_file(0x0102_1994, Some("rw,size=1024k,inode32")),
            "tmpfs inode32 wraps its 32-bit counter"
        );
        assert!(
            !inodes_name_one_file(0x0102_1994, None),
            "an unreadable mount table fails closed"
        );
    }

    #[test]
    fn unique_inode_decision_treats_neither_token_tmpfs_as_unique() {
        // Pins the disclosed fallback in `inodes_name_one_file`: a tmpfs
        // line showing neither `inode32` nor `inode64` (a kernel built
        // without CONFIG_TMPFS_INODE64, where tmpfs uses 32-bit inode
        // numbers) counts as unique, because refusing it would drop every
        // tmpfs object on such kernels. The residual (two live files
        // sharing a number plus an exact whole-pin and digest match) must
        // be named in the release known issues; flipping this leg is a
        // behaviour choice for the release line, not a silent edit.
        assert!(
            inodes_name_one_file(0x0102_1994, Some("rw,relatime")),
            "neither-token tmpfs counts as unique (see comment)"
        );
        assert!(
            inodes_name_one_file(0x0102_1994, Some("rw,size=1024k")),
            "super-options without either token stay unique"
        );
    }

    #[test]
    fn unique_inode_decision_matches_super_option_tokens_exactly() {
        assert!(
            inodes_name_one_file(0x0102_1994, Some("rw,noinode32x")),
            "inode32 must be a whole comma-separated token, not a substring"
        );
        assert!(
            !inodes_name_one_file(0x0102_1994, Some("inode32")),
            "a bare inode32 option still refuses"
        );
    }

    #[test]
    fn mount_super_options_reads_the_mount_table() {
        let table = "34 45 0:29 / /run rw,nosuid,nodev shared:13 - tmpfs tmpfs rw,size=1024k,inode32\n\
             41 45 0:7 / /dev rw,nosuid shared:2 - devtmpfs devtmpfs rw,size=1024k,mode=755\n";
        assert_eq!(
            mount_super_options(table, 34),
            Some("rw,size=1024k,inode32")
        );
        assert_eq!(
            mount_super_options(table, 41),
            Some("rw,size=1024k,mode=755")
        );
        assert_eq!(mount_super_options(table, 999), None, "absent mount");
        assert_eq!(
            mount_super_options("34 45 0:29 / /run rw,nosuid,nodev\n", 34),
            None,
            "a line without the separator is malformed"
        );
    }

    #[test]
    fn tmpfs_device_options_match_the_superblock_not_the_mount_id() {
        // The clone mount's ID (90210) is absent; the observer-visible
        // mount of the same tmpfs superblock (0:66) names the options.
        let table = "100 45 8:3 / / rw,relatime shared:1 - ext4 /dev/sda3 rw\n\
             555 45 0:66 / /mnt rw,relatime shared:44 - tmpfs tmpfs rw,inode64\n\
             90210 44 0:66 / /mnt rw,relatime shared:45 - tmpfs tmpfs rw,inode64\n";
        assert_eq!(
            mount_super_options_for_tmpfs_device(table, 0, 66),
            Some("rw,inode64"),
            "the observer row answers for the clone's device"
        );
        // A row whose mount ID equals the minor is not a device match.
        let decoy = "66 45 0:67 / /other rw,relatime shared:2 - tmpfs tmpfs rw,inode64\n";
        assert_eq!(
            mount_super_options_for_tmpfs_device(decoy, 0, 66),
            None,
            "mount IDs never satisfy a device match"
        );
        assert_eq!(
            mount_super_options_for_tmpfs_device(table, 0, 67),
            None,
            "a genuinely foreign superblock still misses"
        );
    }

    #[test]
    fn tmpfs_device_options_require_a_tmpfs_row() {
        // Same device, wrong filesystem type: btrfs subvolumes share a
        // device with independent inode numbering, so only a tmpfs row
        // may answer.
        let table = "555 45 0:66 / /mnt rw,relatime shared:44 - btrfs /dev/sda3 rw\n";
        assert_eq!(
            mount_super_options_for_tmpfs_device(table, 0, 66),
            None,
            "a non-tmpfs row never answers for a tmpfs fd"
        );
        // The options verdict stays with `tmpfs_nonunique_kind`: the
        // helper reports, never judges.
        let inode32 = "555 45 0:66 / /mnt rw,relatime shared:44 - tmpfs tmpfs rw,inode32\n";
        assert_eq!(
            mount_super_options_for_tmpfs_device(inode32, 0, 66),
            Some("rw,inode32")
        );
        assert_eq!(
            tmpfs_nonunique_kind(mount_super_options_for_tmpfs_device(inode32, 0, 66)),
            Some("tmpfs-inode32"),
            "an inode32 same-superblock row still refuses"
        );
    }

    #[test]
    fn tmpfs_device_options_skip_malformed_rows() {
        // Malformed rows never match, but they must not veto a valid
        // row later in the table either.
        let table = "555 45 0:66 / /mnt rw,relatime\n\
             556 45 bogus / /mnt rw,relatime shared:44 - tmpfs tmpfs rw\n\
             557 45 0:66 / /mnt rw,relatime shared:44 - tmpfs tmpfs\n\
             558 45 0:66 / /mnt rw,relatime shared:44 - tmpfs tmpfs rw,seclabel\n";
        assert_eq!(
            mount_super_options_for_tmpfs_device(table, 0, 66),
            Some("rw,seclabel"),
            "only the well-formed tmpfs row answers"
        );
        assert_eq!(
            mount_super_options_for_tmpfs_device("not a mountinfo row\n", 0, 66),
            None,
            "a table without rows never answers"
        );
    }

    /// The `st_dev` bridge decodes the userspace layout: `makedev`
    /// round-trips exactly, including past the raw-layout coincidence
    /// (major 0 minor 256) and past major 255. A raw-word decoder
    /// (`Device::from_kdev`) answers (1, 44) for `makedev(0, 300) and
    /// would look up the wrong mountinfo row.
    #[test]
    fn stat_dev_pair_decodes_userspace_words_past_both_boundaries() {
        for (major, minor) in [
            (0u32, 66u32),
            (0, 255),
            (0, 256),
            (0, 300),
            (8, 1),
            (259, 7),
            (300, 5),
        ] {
            let word = libc::makedev(major, minor);
            let decoded = stat_dev_pair(word);
            assert_eq!(
                (decoded.major, decoded.minor),
                (u64::from(major), u64::from(minor)),
                "makedev({major}, {minor}) must round-trip, got {decoded:?} from {word:#x}",
            );
        }
    }

    /// The trap this bridge exists to close: the raw decoder reads a
    /// userspace tmpfs word as a different device once the minor
    /// passes 255, so the same-superblock row is missed and uniqueness
    /// fails closed wrongly. Pinned so a future "simplification" back
    /// to `from_kdev` fails loudly here instead of shipping silent.
    #[test]
    fn stat_dev_pair_rejects_the_raw_word_decode() {
        let word = libc::makedev(0, 300);
        let raw = Device::from_kdev(word);
        assert_eq!(
            (raw.major, raw.minor),
            (1, 44),
            "the raw decoder misreads makedev(0, 300); the bridge must not use it"
        );
        let bridged = stat_dev_pair(word);
        assert_eq!(
            (bridged.major, bridged.minor),
            (0, 300),
            "the bridge answers the mountinfo pair"
        );
        let table = "555 45 0:300 / /mnt rw,relatime shared:44 - tmpfs tmpfs rw,inode64\n";
        assert_eq!(
            mount_super_options_for_tmpfs_device(table, bridged.major, bridged.minor),
            Some("rw,inode64"),
            "the bridged pair finds the high-minor row"
        );
        assert_eq!(
            mount_super_options_for_tmpfs_device(table, raw.major, raw.minor),
            None,
            "the raw-decoded pair finds nothing"
        );
    }

    /// The bounded procfs row reader refuses any row over 64 KiB before
    /// it reaches the match: a matching row of exactly 64 KiB whose
    /// newline lands in the next chunk is found, one byte longer is
    /// refused, and so is an unterminated over-long final row.
    #[test]
    fn metered_row_reader_refuses_rows_over_64_kib_before_matching() {
        let dir = tempfile::tempdir().unwrap();
        let cases = [
            (64 * 1024, true, true),
            (64 * 1024 + 1, true, false),
            (64 * 1024 + 1, false, false),
        ];
        for (length, terminated, accepted) in cases {
            let path = dir.path().join(format!("rows-{length}-{terminated}"));
            let mut text = b"short row\n".to_vec();
            let mut row = b"match".to_vec();
            row.resize(length, b'x');
            text.extend_from_slice(&row);
            if terminated {
                text.extend_from_slice(b"\ntrailer\n");
            }
            std::fs::write(&path, &text).unwrap();
            let found = metered_find_line(path.to_str().unwrap(), &mut || true, |line| {
                line.starts_with("match").then_some(line.len())
            })
            .expect("an unmetered read is never refused");
            if accepted {
                assert_eq!(
                    found,
                    Ok(Some(length)),
                    "a {length}-byte row is within the limit"
                );
            } else {
                assert!(
                    found.is_err(),
                    "a {length}-byte row (terminated {terminated}) is refused, got {found:?}"
                );
            }
        }
    }

    #[test]
    fn tmpfs_unresolved_mount_is_a_distinct_nonunique_kind() {
        // A tmpfs mount the table cannot resolve (absent row, malformed
        // line, container fd via the observer's table) fails closed but
        // must not borrow the `inode32` name: operators reading the gap
        // would otherwise chase a mount option that is not set.
        assert_eq!(tmpfs_nonunique_kind(None), Some("tmpfs-unresolved"));
        assert_eq!(
            tmpfs_nonunique_kind(Some("rw,size=1024k,inode32")),
            Some("tmpfs-inode32")
        );
        assert_eq!(tmpfs_nonunique_kind(Some("rw,inode64")), None);
        assert_eq!(tmpfs_nonunique_kind(Some("rw,relatime")), None);
    }

    /// A tmpfs file opened through a mount-namespace clone mount keeps
    /// unique inode numbers: the clone shares its superblock (and inode
    /// space) with the observer-visible mount while carrying a mount ID
    /// the observer's table never names. Uniqueness resolves through
    /// the same-device observer row; without that fallback the learned
    /// pin for a private-mount provider cannot even match itself and
    /// its loader note never joins (the witness private-mount cell).
    /// A file on a genuinely foreign superblock (no same-device row)
    /// still fails closed. The shared mount is driven to minor 256 or
    /// past, past the userspace/raw layout coincidence, so a raw-word
    /// decoder fails this cell instead of passing silently. Needs root:
    /// tmpfs mounts plus a child in a private mount namespace whose fds
    /// the parent reopens through `/proc/<child>/fd`.
    #[test]
    #[ignore = "privileged: clone-mount tmpfs uniqueness resolves through the same superblock (root, mount, unshare)"]
    fn privileged_clone_mount_tmpfs_file_keeps_unique_inodes() {
        use std::os::unix::fs::MetadataExt as _;
        use std::os::unix::io::AsRawFd as _;
        // SAFETY: every libc call below checks its return; fds are
        // owned exactly once (raw fds the child reports are opened
        // fresh by the parent, never taken over).
        assert_eq!(
            unsafe { libc::geteuid() },
            0,
            "this cell mounts tmpfs: run as root"
        );
        let dir = tempfile::tempdir().expect("cell dir");
        let mnt2 = dir.path().join("mnt2");
        std::fs::create_dir_all(&mnt2).expect("twin mnt dir");
        // Mount tmpfs instances until one lands at minor 256 or past:
        // the userspace and raw device layouts agree below 256, so only
        // a high minor distinguishes the decoders (the RED shape). The
        // loop reads the minor from mountinfo text, never through the
        // helper under test. Bounded: anonymous minors climb while
        // mounts stay live.
        let mut mounted: Vec<std::path::PathBuf> = Vec::new();
        let mnt = loop {
            if mounted.len() >= 600 {
                panic!("no tmpfs minor past 255 within 600 mounts");
            }
            let next = dir.path().join(format!("spam{}", mounted.len()));
            std::fs::create_dir_all(&next).expect("spam dir");
            let next_c =
                std::ffi::CString::new(next.to_str().expect("utf8 spam")).expect("spam cstr");
            assert_eq!(
                unsafe {
                    libc::mount(
                        c"tmpfs".as_ptr(),
                        next_c.as_ptr(),
                        c"tmpfs".as_ptr(),
                        0,
                        std::ptr::null(),
                    )
                },
                0,
                "mount tmpfs: {}",
                std::io::Error::last_os_error()
            );
            mounted.push(next);
            let spelling = mounted
                .last()
                .expect("just pushed")
                .to_str()
                .expect("utf8 spam");
            let table = std::fs::read_to_string("/proc/self/mountinfo").expect("observer table");
            let minor: u64 = table
                .lines()
                .find(|line| line.split_whitespace().nth(4) == Some(spelling))
                .and_then(|line| line.split_whitespace().nth(2))
                .and_then(|device| device.split_once(':').map(|(_, minor)| minor))
                .and_then(|minor| minor.parse().ok())
                .expect("the fresh mount names its minor");
            if minor >= 256 {
                break mounted.last().expect("just pushed").clone();
            }
        };
        struct UnmountAllOnDrop {
            paths: Vec<std::path::PathBuf>,
        }
        impl Drop for UnmountAllOnDrop {
            fn drop(&mut self) {
                for path in &self.paths {
                    if let Some(spelling) = path.to_str()
                        && let Ok(cstr) = std::ffi::CString::new(spelling)
                    {
                        unsafe {
                            libc::umount2(cstr.as_ptr(), 0);
                        }
                    }
                }
            }
        }
        let _mnts_guard = UnmountAllOnDrop { paths: mounted };
        let file_path = mnt.join("provider.so");
        let mnt2_c = std::ffi::CString::new(mnt2.to_str().expect("utf8 mnt2")).expect("mnt2 cstr");
        let file_c =
            std::ffi::CString::new(file_path.to_str().expect("utf8 file")).expect("file cstr");
        let twin_c =
            std::ffi::CString::new(mnt2.join("twin.so").to_str().expect("utf8 twin").to_owned())
                .expect("twin cstr");
        // The file lands on the tmpfs: writing before the mount would
        // hide it under the mountpoint.
        std::fs::write(&file_path, b"clone-mount-identity-bytes").expect("write tmpfs file");
        let mut ready = [0 as libc::c_int; 2];
        let mut done = [0 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(ready.as_mut_ptr()) }, 0, "ready pipe");
        assert_eq!(unsafe { libc::pipe(done.as_mut_ptr()) }, 0, "done pipe");
        // SAFETY: single-threaded test binary (the runner passes
        // `--test-threads=1`); the child runs syscalls only, then
        // `_exit`, touching nothing the parent allocated after this.
        let child = unsafe { libc::fork() };
        assert!(child >= 0, "fork: {}", std::io::Error::last_os_error());
        if child == 0 {
            // Child: privatize (nothing we mount may leak back), enter
            // a private mount namespace, open the shared file plus a
            // file on a private twin tmpfs, report both fd numbers,
            // then sleep until the parent is done.
            unsafe {
                libc::close(ready[0]);
                libc::close(done[1]);
            }
            let fail = |code: libc::c_int| -> ! {
                // SAFETY: terminal child exit; no cleanup runs here.
                unsafe { libc::_exit(code) };
            };
            // Unshare first, then privatize inside the copy: the
            // reverse order would flip propagation host-wide, and an
            // unprivatized copy would leak the twin mount back to the
            // parent through the shared peer.
            if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
                fail(12);
            }
            if unsafe {
                libc::mount(
                    std::ptr::null(),
                    c"/".as_ptr(),
                    std::ptr::null(),
                    libc::MS_PRIVATE | libc::MS_REC,
                    std::ptr::null(),
                )
            } != 0
            {
                fail(11);
            }
            if unsafe {
                libc::mount(
                    c"tmpfs".as_ptr(),
                    mnt2_c.as_ptr(),
                    c"tmpfs".as_ptr(),
                    0,
                    std::ptr::null(),
                )
            } != 0
            {
                fail(13);
            }
            let twin_fd =
                unsafe { libc::open(twin_c.as_ptr(), libc::O_CREAT | libc::O_WRONLY, 0o644) };
            if twin_fd < 0 {
                fail(14);
            }
            let bytes = b"twin-identity-bytes";
            if unsafe { libc::write(twin_fd, bytes.as_ptr().cast(), bytes.len()) }
                != bytes.len() as isize
            {
                fail(15);
            }
            unsafe {
                libc::close(twin_fd);
            }
            let shared = unsafe { libc::open(file_c.as_ptr(), libc::O_RDONLY) };
            if shared < 0 {
                fail(16);
            }
            let twin = unsafe { libc::open(twin_c.as_ptr(), libc::O_RDONLY) };
            if twin < 0 {
                fail(17);
            }
            let numbers = (shared as u32).to_le_bytes();
            let numbers2 = (twin as u32).to_le_bytes();
            let mut report = [0u8; 8];
            report[..4].copy_from_slice(&numbers);
            report[4..].copy_from_slice(&numbers2);
            if unsafe { libc::write(ready[1], report.as_ptr().cast(), 8) } != 8 {
                fail(18);
            }
            let mut byte = [0u8; 1];
            if unsafe { libc::read(done[0], byte.as_mut_ptr().cast(), 1) } != 1 {
                fail(19);
            }
            unsafe {
                libc::close(shared);
                libc::close(twin);
                libc::close(ready[1]);
                libc::close(done[0]);
                libc::_exit(0);
            }
        }
        unsafe {
            libc::close(ready[1]);
            libc::close(done[0]);
        }
        let mut report = [0u8; 8];
        let mut got = 0usize;
        while got < 8 {
            let step = unsafe { libc::read(ready[0], report[got..].as_mut_ptr().cast(), 8 - got) };
            assert!(step > 0, "child must report two fd numbers");
            got += step as usize;
        }
        unsafe {
            libc::close(ready[0]);
        }
        let shared_no = u32::from_le_bytes(report[..4].try_into().unwrap());
        let twin_no = u32::from_le_bytes(report[4..].try_into().unwrap());
        // Reopen the child's fds through /proc: the kernel preserves
        // the opening mount context, so these fds carry the clone and
        // twin mount IDs the observer's table never names.
        let shared = std::fs::File::open(format!("/proc/{child}/fd/{shared_no}"))
            .expect("reopen the clone-mount fd");
        let twin =
            std::fs::File::open(format!("/proc/{child}/fd/{twin_no}")).expect("reopen twin fd");
        let observer =
            std::fs::File::open(&file_path).expect("open the same file in this namespace");
        let mnt_id_of = |file: &std::fs::File| -> u64 {
            let text = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd()))
                .expect("fdinfo");
            text.lines()
                .find_map(|line| line.strip_prefix("mnt_id:\t"))
                .expect("mnt_id line")
                .parse()
                .expect("numeric mnt_id")
        };
        let table = std::fs::read_to_string("/proc/self/mountinfo").expect("observer table");
        let shared_mid = mnt_id_of(&shared);
        let twin_mid = mnt_id_of(&twin);
        let observer_mid = mnt_id_of(&observer);
        // Preconditions, or the verdicts below are vacuous: the clone
        // and twin IDs are foreign, the observer's own is not, and the
        // observer sees exactly the shared superblock (same device as
        // the clone fd, absent for the twin).
        assert!(
            mount_super_options(&table, shared_mid).is_none(),
            "the clone mount ID must be foreign: {shared_mid}"
        );
        assert!(
            mount_super_options(&table, twin_mid).is_none(),
            "the twin mount ID must be foreign: {twin_mid}"
        );
        assert!(
            mount_super_options(&table, observer_mid).is_some(),
            "the observer mount ID must resolve: {observer_mid}"
        );
        let shared_dev = stat_dev_pair(observer.metadata().expect("stat").dev());
        assert!(
            shared_dev.minor >= 256,
            "the shared mount must prove the high-minor shape, got {}:{}",
            shared_dev.major,
            shared_dev.minor
        );
        assert!(
            mount_super_options_for_tmpfs_device(&table, shared_dev.major, shared_dev.minor)
                .is_some(),
            "the observer must see the shared superblock"
        );
        let twin_stat = twin.metadata().expect("twin stat");
        let twin_dev = stat_dev_pair(twin_stat.dev());
        assert!(
            mount_super_options_for_tmpfs_device(&table, twin_dev.major, twin_dev.minor).is_none(),
            "no observer row may share the twin superblock"
        );
        // The verdicts: the clone-mount file keeps unique inodes
        // through its shared superblock; the genuinely foreign twin
        // still fails closed.
        assert!(
            file_inodes_are_unique(&shared),
            "a clone-mount tmpfs file names one file per (device, inode)"
        );
        assert!(
            file_inodes_are_unique(&observer),
            "the observer-side open stays unique"
        );
        assert!(
            !file_inodes_are_unique(&twin),
            "a genuinely foreign superblock still fails closed"
        );
        // The veto inputs above the verdict: the clone-side pin matches
        // itself (reflexivity the join's member check assumes) and
        // merges with the observer-side pin of the same file.
        let key = ObjectKey {
            device: shared_dev,
            inode: observer.metadata().expect("stat").ino(),
        };
        let spelling = file_path.to_str().expect("utf8 file").to_owned();
        let pin_file = |file: std::fs::File, mount_id: u64, prearm: bool| -> Entry {
            let metadata = file.metadata().expect("pin stat");
            let raw = if prearm {
                RawObjectInstance::prearm(key, spelling.clone()).expect("prearm raw")
            } else {
                RawObjectInstance::scanned(&module(key), key, &spelling).expect("scan raw")
            };
            Entry {
                mapping: MappingFileKey {
                    mount_id,
                    device_major: shared_dev.major,
                    device_minor: shared_dev.minor,
                    inode: key.inode,
                },
                raw,
                fd_dev: metadata.dev(),
                pin: pin_of(&file).expect("pin"),
                file: TableHandle::for_test(std::sync::Arc::new(file)),
                mapped: None,
                path: spelling.clone(),
                sha256: "clone-mount-test-digest".to_owned(),
                build_id: None,
                abi: ElfAbi::Lp64,
                exports: std::sync::Arc::from(Vec::new()),
                function_starts: std::sync::Arc::from(Vec::new()),
                getter_present: false,
                witness_fault: false,
                overlay: false,
                pre_copy_up: false,
                collapsed: false,
                probed_maps_unproven: false,
                probed_maps_key: None,
                last_ok_ns: std::cell::Cell::new(None),
                changed: std::cell::Cell::new(false),
                detected_ns: std::cell::Cell::new(None),
            }
        };
        let clone_pin = pin_file(shared, shared_mid, true);
        assert!(
            ordinary_identity_equal(&clone_pin, &clone_pin),
            "a clone-mount pin matches itself"
        );
        let observer_pin = pin_file(observer, observer_mid, false);
        assert!(
            ordinary_identity_equal(&clone_pin, &observer_pin),
            "the clone-mount pin merges with the observer-side pin"
        );
        let mut pins = PinnedObjects::empty();
        let mut skipped = Vec::new();
        let first = pins.insert_entry(clone_pin, &mut skipped);
        assert!(first.is_some(), "the clone pin files");
        let second = pins.insert_entry(observer_pin, &mut skipped);
        assert!(second.is_some(), "the observer pin files, never rejects");
        assert_eq!(
            pins.by_id.len(),
            1,
            "same-file cross-mount pins merge into one object"
        );
        assert!(skipped.is_empty(), "the merge files no gap: {skipped:?}");
        drop(pins);
        // Release the child, then prove nothing leaked: it exits
        // clean, the tmpfs unmounts, and the twin mount never escapes
        // the child's namespace.
        assert_eq!(
            unsafe { libc::write(done[1], [1u8].as_ptr().cast(), 1) },
            1,
            "release the child"
        );
        unsafe {
            libc::close(done[1]);
        }
        let mut status = 0 as libc::c_int;
        assert_eq!(
            unsafe { libc::waitpid(child, &mut status, 0) },
            child,
            "reap the child"
        );
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "the child exits clean, status {status}"
        );
        drop(_mnts_guard);
        let table = std::fs::read_to_string("/proc/self/mountinfo").expect("observer table");
        let spam_prefix = format!("{}/spam", dir.path().to_str().expect("utf8 cell dir"));
        assert!(
            !table.lines().any(|line| line
                .split_whitespace()
                .nth(4)
                .is_some_and(|mount| mount.starts_with(&spam_prefix))),
            "every spam tmpfs unmounts"
        );
        let mnt2_spelling = mnt2.to_str().expect("utf8 mnt2");
        assert!(
            !table.contains(mnt2_spelling),
            "the twin mount never escapes the child namespace"
        );
    }

    // Doc-accuracy pins (fs-identity r4): `docs/known-limitations.md`
    // discloses the filesystem-identity edge as the code behaves. Each
    // pin fails on its own old sentence (RED) and passes on the
    // reviewed wording (GREEN).
    const KNOWN_LIMITATIONS_MD: &str = include_str!("../../docs/known-limitations.md");

    #[test]
    fn known_limitations_discloses_snapshot_twin_refusal() {
        assert!(
            KNOWN_LIMITATIONS_MD
                .contains("Two Btrfs snapshot copies of one provider mapped at the same time")
                && KNOWN_LIMITATIONS_MD.contains("btrfs storage driver")
                && KNOWN_LIMITATIONS_MD.contains("the group is refused with an ambiguity gap"),
            "the snapshot-twin refusal is disclosed"
        );
    }

    #[test]
    fn known_limitations_names_the_real_exclude_flag() {
        assert!(
            !KNOWN_LIMITATIONS_MD.contains("--exclude-path"),
            "the doc must not name a flag that does not exist"
        );
        assert!(
            KNOWN_LIMITATIONS_MD.contains("`--exclude-module` path matching"),
            "the exclusion check names the real flag"
        );
    }

    #[test]
    fn known_limitations_drops_the_pin_time_classification_claim() {
        // Classification re-reads the observer's mount table at every
        // comparison (`filesystem_without_unique_inodes`), never once
        // at pin time.
        assert!(
            !KNOWN_LIMITATIONS_MD.contains("at pin time"),
            "the pin-time claim must not return"
        );
        assert!(
            KNOWN_LIMITATIONS_MD.contains("classified from the observer's table"),
            "observer-table classification is stated without a pin-time claim"
        );
    }

    #[test]
    fn known_limitations_states_the_detail_toggle_misreport_in_plain_words() {
        assert!(
            !KNOWN_LIMITATIONS_MD.contains("reports `Foreign` instead of `Changed`"),
            "internal refusal names must not leak into the doc"
        );
        assert!(
            KNOWN_LIMITATIONS_MD
                .contains("reports the provider as another file instead of a changed one"),
            "the detail-toggle misreport is stated in plain words"
        );
    }

    #[test]
    fn inode_uniqueness_classification_counts_as_a_provider_metadata_read() {
        // The `fstatfs` behind the uniqueness verdict reads provider
        // metadata, so the twins' no-provider-I/O proof must observe it.
        // (RED: unobserved before the tag.)
        use std::cell::Cell;
        use std::rc::Rc;
        let file = std::fs::File::open("/bin/sh").unwrap();
        let reads = Rc::new(Cell::new(0u32));
        let reads_in = Rc::clone(&reads);
        provider_metadata_read_test::observe(
            move |_post_sample| reads_in.set(reads_in.get() + 1),
            || {
                let _ = file_inodes_are_unique(&file);
            },
        );
        assert_eq!(
            reads.get(),
            1,
            "the fstatfs classification must be observed"
        );
    }

    #[test]
    fn overlay_canonicalization_remaps_existing_view_claims() {
        let a = module(overlay(102));
        let mut pinned = pins(&[(overlay(102), SHA, 1)]);
        own_all_raws(&mut pinned);
        reconcile_scanned_modules(std::slice::from_ref(&a), &mut pinned);

        let b = module(overlay(104));
        let mut incoming = pins(&[(overlay(104), SHA, 1)]);
        own_all_raws(&mut incoming);
        reconcile_scanned_modules(std::slice::from_ref(&b), &mut incoming);
        pinned.absorb(incoming);

        let modules = [a, b];
        reconcile_scanned_modules(&modules, &mut pinned);
        for module in modules {
            let claims = pinned.view_claims(module.view).expect("view claims");
            assert!(
                claims
                    .tables
                    .iter()
                    .chain(claims.targets.iter().map(|(id, _)| id))
                    .chain(&claims.pins)
                    .all(|id| pinned.by_id.contains_key(id)),
                "view {:?} retained a removed pre-collapse ID: {claims:?}",
                module.view
            );
        }
    }

    /// Models the measured common case: two containers from one image layer expose
    /// matching overlay metadata under different anonymous devices. Two slots caused
    /// doubled counts in the live lane; one slot restores its exact count oracle, but
    /// the unit predicate cannot prove physical identity and must publish uncertainty.
    #[test]
    fn common_shared_overlay_layer_is_one_module_and_one_slot_with_uncertainty() {
        let modules = vec![module(overlay(104)), module(overlay(102))];
        let mut pinned = pins(&[(overlay(104), SHA, 1), (overlay(102), SHA, 1)]);
        own_all_raws(&mut pinned);

        let (modules, collapsed, uncertainty) = reconcile_scanned_modules(&modules, &mut pinned);
        assert_eq!(collapsed, 1);
        assert_eq!(uncertainty.len(), 1, "{uncertainty:?}");
        assert!(uncertainty[0].subject.starts_with(PATH), "{uncertainty:?}");
        assert!(
            uncertainty[0]
                .reason
                .contains("cannot prove physical identity"),
            "{uncertainty:?}"
        );
        let plan = crate::plan::build_from_reconciled_modules(&modules);
        assert_eq!(plan.slots.len(), 1, "{:?}", plan.slots);
        assert_eq!(plan.modules.len(), 1, "{:?}", plan.modules);
        // One module reached by two mounts is not two modules claiming one target:
        // the slot keeps its semantics and the capture stays attributed.
        assert_eq!(plan.slots[0].module_ids.len(), 1);
        // Task 1.3: the unlinked table's ordinal label is gated to `unknown`,
        // and an unnamed slot cannot resolve one descriptor.
        assert_eq!(plan.slots[0].names, ["unknown"]);
        assert!(plan.slots[0].semantic_ambiguous);
        assert_eq!(plan.module_ambiguous, 0);
        assert_eq!(
            plan.entries_seen, 1,
            "duplicate view claims stay in ownership, not public table cardinality"
        );
        assert_eq!(plan.modules[0].tables.len(), 1);
        assert_eq!(plan.surfaces.len(), 1);
        // Every plan reference is a capture-local pin ID; attach has no raw-key or
        // pathname fallback.
        assert!(pinned.attach_path_for(plan.slots[0].object).is_ok());
        assert!(pinned.attach_path_for(plan.modules[0].object).is_ok());
        assert_eq!(
            pinned
                .view_claims(ProcessViewId(102))
                .expect("first view")
                .targets
                .len(),
            1
        );
        assert_eq!(
            pinned
                .view_claims(ProcessViewId(104))
                .expect("second view")
                .targets
                .len(),
            1
        );
    }

    /// Two mounts of two byte-identical filesystem images (squashfs, erofs, iso, a
    /// loop-mounted ext4) are two superblocks — two devices — holding two genuinely
    /// distinct kernel inodes that carry the image's inode number, size and ctime
    /// *verbatim*. Every content conjunct is satisfied by construction rather than by
    /// coincidence, so nothing about the bytes can separate them; a uprobe on one does
    /// not fire for the other, and merging them silently drops the second mount's calls.
    /// Non-overlay classification excludes this direct-image case. It does not make
    /// the inverse claim: overlay classification still cannot prove identity.
    #[test]
    fn two_mounts_of_one_filesystem_image_are_not_merged() {
        let image = |minor| ObjectKey {
            device: Device { major: 7, minor },
            inode: INODE,
        };
        let modules = vec![module(image(0)), module(image(1))];
        let mut pinned = image_pins(&[(image(0), SHA, 1), (image(1), SHA, 1)]);
        own_all_raws(&mut pinned);

        let (modules, collapsed, lost) = reconcile_scanned_modules(&modules, &mut pinned);
        assert_eq!((collapsed, lost), (0, vec![]));
        let plan = crate::plan::build_from_reconciled_modules(&modules);
        assert_eq!(plan.slots.len(), 2, "{:?}", plan.slots);
        assert_eq!(plan.modules.len(), 2, "{:?}", plan.modules);
    }

    /// The dangerous direction. Inode numbers are unique only per filesystem, so two
    /// genuinely different providers on two real devices can share one — and merging
    /// them would be a worse defect than the double-counting above.
    #[test]
    fn two_different_files_sharing_an_inode_number_are_never_merged() {
        let real = |minor| ObjectKey {
            device: Device { major: 8, minor },
            inode: INODE,
        };
        for mut pins in [
            // Same inode number, different bytes: two providers, two modules.
            pins(&[(real(1), SHA, 1), (real(17), "0badc0de", 1)]),
            // Same inode number and the same bytes, but not the same inode: two
            // copies of one build, each its own file and its own attach target.
            pins(&[(real(1), SHA, 1), (real(17), SHA, 2)]),
            // Nothing hashed either one, so nothing identifies them.
            pins(&[(real(1), "", 1), (real(17), "", 1)]),
        ] {
            own_all_raws(&mut pins);
            let modules = vec![module(real(1)), module(real(17))];
            let (modules, collapsed, lost) = reconcile_scanned_modules(&modules, &mut pins);
            assert_eq!((collapsed, lost), (0, vec![]));
            let plan = crate::plan::build_from_reconciled_modules(&modules);
            assert_eq!(plan.modules.len(), 2, "{:?}", plan.modules);
            assert_eq!(plan.slots.len(), 2, "{:?}", plan.slots);
        }
    }

    /// Two *different* providers — different digests, so never merged — in two
    /// containers, both forwarding into one shared dependency. The dependency is one
    /// target with the measured shared-overlay shape. It becomes one slot claimed by
    /// two modules, with explicit collapse uncertainty: Task 8's rule must still hold.
    /// Without rewriting *entry* objects this is two slots and `module_ambiguous` reads
    /// 0 — the ambiguity would vanish rather than be reported.
    #[test]
    fn one_dependency_reached_through_two_mounts_is_one_ambiguous_slot() {
        const DEP: u64 = 56_317_999;
        let dep = |minor| ObjectKey {
            device: Device { major: 0, minor },
            inode: DEP,
        };
        let forwarding = |device_minor, dependency| {
            let mut module = module(overlay(device_minor));
            module.tables[0].entries[0].object = dependency;
            module
        };
        let modules = vec![forwarding(102, dep(102)), forwarding(104, dep(104))];
        let mut pinned = pins(&[
            // The two providers happen to share an inode number too: only their
            // digests separate them, and that is enough.
            (overlay(102), "aaaaaaaa", 1),
            (overlay(104), "bbbbbbbb", 1),
            (dep(102), "dddddddd", 1),
            (dep(104), "dddddddd", 1),
        ]);
        own_all_raws(&mut pinned);

        let (modules, collapsed, uncertainty) = reconcile_scanned_modules(&modules, &mut pinned);
        assert_eq!(collapsed, 1);
        assert_eq!(uncertainty.len(), 1, "{uncertainty:?}");
        let plan = crate::plan::build_from_reconciled_modules(&modules);
        assert_eq!(plan.modules.len(), 2, "{:?}", plan.modules);
        assert_eq!(plan.slots.len(), 1, "{:?}", plan.slots);
        assert_eq!(plan.slots[0].module_ids.len(), 2);
        assert!(plan.slots[0].semantic_ambiguous);
        assert_eq!(
            plan.slots[0].semantics,
            p11scope_ebpf_common::SlotSemantics::COUNT_ONLY
        );
        assert_eq!(plan.module_ambiguous, 1);
    }

    /// The mapping that decoded nothing — its process's `/proc/<pid>/mem` was
    /// unreadable, or it was over the scan's byte caps — must not shadow the one
    /// that read the tables just because it was scanned first. Its emptiness is not
    /// a loss of its own: the object skip that caused it is already published.
    #[test]
    fn the_mapping_that_decoded_the_tables_is_the_one_kept() {
        let mut empty = module(overlay(104));
        empty.tables.clear();
        let modules = vec![empty, module(overlay(102))];
        let mut pinned = pins(&[(overlay(104), SHA, 1), (overlay(102), SHA, 1)]);
        own_all_raws(&mut pinned);

        let (modules, collapsed, uncertainty) = reconcile_scanned_modules(&modules, &mut pinned);
        assert_eq!(collapsed, 1);
        assert_eq!(uncertainty.len(), 1, "{uncertainty:?}");
        assert_eq!(modules.len(), 2, "both process views are retained");
        assert_eq!(
            crate::plan::build_from_reconciled_modules(&modules)
                .slots
                .len(),
            1
        );
    }

    /// Function tables are read from *per-process* memory, so two overlay candidates
    /// can decode different targets — a table patched in memory in one container, or a
    /// dependency mapped in only one mount namespace. Both views' targets must survive.
    #[test]
    fn all_process_views_overlay_target_union_is_retained() {
        let mut patched = module(overlay(104));
        let mut extra = patched.tables[0].entries[0].clone();
        extra.name = "C_Sign";
        extra.file_offset = 0x9000;
        patched.tables[0].entries.push(extra);
        let modules = vec![module(overlay(102)), patched];
        let mut pinned = pins(&[(overlay(102), SHA, 1), (overlay(104), SHA, 1)]);
        own_all_raws(&mut pinned);

        let (modules, collapsed, lost) = reconcile_scanned_modules(&modules, &mut pinned);
        assert_eq!(collapsed, 1);
        // Both views survive, so the only record is the unavoidable physical-
        // identity uncertainty; neither view's target is lost.
        assert_eq!(lost.len(), 1, "{lost:?}");
        assert!(lost[0].reason.contains("cannot prove physical identity"));
        let plan = crate::plan::build_from_reconciled_modules(&modules);
        assert_eq!(plan.slots.len(), 2);
        assert_eq!(
            plan.entries_seen, 2,
            "the shared entry is one record and the patched target extends its union"
        );

        // Reversed: the mapping that wins on count is missing a target the other had.
        let mut a = module(overlay(102));
        a.tables[0].entries[0].file_offset = 0x1000;
        let mut b = module(overlay(104));
        b.tables[0].entries[0].file_offset = 0x2000;
        b.tables[0].entries.push(ScannedEntry {
            name: "C_Sign",
            object: overlay(104),
            object_path: PATH.into(),
            file_offset: 0x3000,
        });
        let modules = vec![a, b];
        let mut pinned = pins(&[(overlay(102), SHA, 1), (overlay(104), SHA, 1)]);
        own_all_raws(&mut pinned);
        let (modules, _, lost) = reconcile_scanned_modules(&modules, &mut pinned);
        assert_eq!(lost.len(), 1, "only overlay uncertainty remains: {lost:?}");
        assert_eq!(
            crate::plan::build_from_reconciled_modules(&modules)
                .slots
                .len(),
            3,
            "the union of both process views must be attached"
        );
    }

    #[test]
    fn overlay_target_union_is_order_independent() {
        let mut existing = module(overlay(102));
        let mut extra = existing.tables[0].entries[0].clone();
        extra.name = "C_Sign";
        extra.file_offset = 0x3000;
        existing.tables[0].entries.push(extra);

        let mut incoming = module(overlay(104));
        incoming.tables[0].entries[0].file_offset = 0x2000;
        let modules = vec![existing, incoming];
        let mut pinned = pins(&[(overlay(102), SHA, 1), (overlay(104), SHA, 1)]);
        own_all_raws(&mut pinned);

        let (modules, _, lost) = reconcile_scanned_modules(&modules, &mut pinned);
        assert_eq!(lost.len(), 1, "only overlay uncertainty remains: {lost:?}");
        assert_eq!(
            crate::plan::build_from_reconciled_modules(&modules)
                .slots
                .len(),
            3
        );
    }

    /// B2: the pin-sweep gate's watermark. Membership mutations advance
    /// the revision; no-op removals do not; a sweep over an unchanged
    /// revision is a provable skip (counter, not timing).
    #[test]
    fn pin_revision_advances_on_membership_change_only() {
        let mut pins = PinnedObjects::empty();
        assert_eq!(pins.revision(), 0);
        // A merge ran: conservative bump even for an empty donor.
        let _ = pins.absorb(PinnedObjects::empty());
        assert_eq!(pins.revision(), 1);
        // A replace bumps twice (the replace plus the incoming merge).
        let _ = pins.replace_view_pins_proven(
            ProcessViewId(3),
            PinnedObjects::empty(),
            &[],
            RetirementProof::IdentityChanged,
        );
        assert_eq!(pins.revision(), 3);
        // Removing a view that was never there changes nothing.
        assert!(
            pins.retire_view_only_if_proven_gone(ProcessViewId(9), RetirementProof::Exited)
                .is_none()
        );
        assert_eq!(pins.revision(), 3);
        // The gate counts the skip; the next sweep needs a new revision.
        let mut gate = crate::timing::PinSweepGate::new();
        assert!(gate.should_sweep(pins.revision(), false));
        assert!(!gate.should_sweep(pins.revision(), false));
        assert_eq!((gate.sweeps(), gate.skips()), (1, 1));
        let _ = pins.absorb(PinnedObjects::empty());
        assert!(gate.should_sweep(pins.revision(), false));
        assert_eq!((gate.sweeps(), gate.skips()), (2, 1));
    }

    pub(super) fn conservative_cursor_fixture()
    -> (tempfile::TempDir, PinnedObjects, Vec<ScannedModule>) {
        let dir = tempfile::tempdir().unwrap();
        let mut source = PinnedObjects::empty();
        let mut modules = Vec::new();
        for index in 0..3 {
            let path = dir.path().join(format!("provider-{index}.so"));
            std::fs::copy("/usr/bin/true", &path).unwrap();
            let view = ProcessView::open(ProcessViewId(index + 1), std::process::id()).unwrap();
            // Btrfs st_dev names the subvolume, unlike maps/mountinfo. Obtain
            // the actual comparable key through the SAME retained view before
            // sending the row through ordinary opened-file pin validation.
            let key = view_object_key(&view, &path, &mut CaptureWorkBudget::default()).unwrap();
            let mut scanned = module(key);
            scanned.view = view.id();
            scanned.mount_namespace = view.mount_namespace();
            scanned.path = path.to_str().unwrap().into();
            for table in &mut scanned.tables {
                for entry in &mut table.entries {
                    entry.object_path = scanned.path.clone();
                }
            }
            let (pins, skipped) = pin_scanned_view_objects(
                &view,
                std::slice::from_ref(&scanned),
                &mut CaptureWorkBudget::default(),
            )
            .unwrap();
            assert!(skipped.is_empty(), "{skipped:?}");
            assert!(source.absorb(pins).is_empty());
            modules.push(scanned);
        }
        // A second ACTUAL process-view pin shares the first opened provider.
        // The controlled table rows exercise value transformation only; they
        // do not constitute a bootstrap/attachment receipt.
        let view = ProcessView::open(ProcessViewId(2), std::process::id()).unwrap();
        let mut shared = modules[0].clone();
        shared.view = view.id();
        let (pins, skipped) = pin_scanned_view_objects(
            &view,
            std::slice::from_ref(&shared),
            &mut CaptureWorkBudget::default(),
        )
        .unwrap();
        assert!(skipped.is_empty());
        assert!(source.absorb(pins).is_empty());
        modules.push(shared);
        assert!(bind_scanned_modules(&modules, &mut source).1.is_empty());
        let entry = source.by_id.values_mut().next().unwrap();
        entry.path.reserve(3000);
        entry.build_id = Some("nested-owned-build-id".repeat(64));
        (dir, source, modules)
    }

    fn conservative_selection(
        pool: &crate::semantics_edge::resources::SemanticResourcePool,
        retired: BTreeSet<ProcessViewId>,
        rejected: BTreeSet<ObjectKey>,
    ) -> ConservativePinSelection {
        let bytes = ConservativePinSelection::storage_bound(retired.len(), rejected.len()).unwrap();
        let storage = pool.reserve(bytes).unwrap();
        ConservativePinSelection::from_reserved_originals(
            retired,
            rejected,
            storage,
            &pool.reserver(),
        )
        .unwrap()
    }

    fn assert_conservative_value(expected: &PinnedObjects, actual: &PinnedObjects) {
        assert_eq!(actual.raw_to_id, expected.raw_to_id);
        assert_eq!(actual.refused_keys, expected.refused_keys);
        assert_eq!(actual.rejected_keys, expected.rejected_keys);
        assert_eq!(actual.proven_collision_keys, expected.proven_collision_keys);
        assert_eq!(actual.ambiguous_keys, expected.ambiguous_keys);
        assert_eq!(actual.ambiguity_published, expected.ambiguity_published);
        assert_eq!(actual.ownership, expected.ownership);
        assert_eq!(actual.raw_ownership, expected.raw_ownership);
        assert_eq!(actual.next_id, expected.next_id);
        assert_eq!(actual.overlay_uncertain, expected.overlay_uncertain);
        assert_eq!(actual.changed.get(), expected.changed.get());
        assert_eq!(actual.revision(), expected.revision());
        assert_eq!(actual.by_id.len(), expected.by_id.len());
        for (id, old) in &expected.by_id {
            let new = &actual.by_id[id];
            assert_eq!(new.raw, old.raw);
            assert_eq!(new.mapping, old.mapping);
            assert_eq!(new.pin, old.pin);
            assert_eq!(new.mapped, old.mapped);
            assert_eq!(new.path, old.path);
            assert_eq!(new.sha256, old.sha256);
            assert_eq!(new.build_id, old.build_id);
            assert_eq!(new.abi, old.abi);
            assert_eq!(new.overlay, old.overlay);
            assert_eq!(new.collapsed, old.collapsed);
            assert!(
                new.file.ptr_eq(&old.file),
                "the SAME opened File is retained"
            );
            assert!(Arc::ptr_eq(&new.exports, &old.exports));
        }
    }

    fn finish_conservative_copy(
        source: &PinnedObjects,
        cursor: &mut PinnedConservativeCursor,
        selection: &ConservativePinSelection,
        reserve: &crate::semantics_edge::resources::SemanticResourceReserver,
    ) {
        for _ in 0..4096 {
            if source
                .poll_conservative_copy(cursor, selection, reserve, 1)
                .unwrap()
                == GraphStep::Ready
            {
                return;
            }
        }
        panic!("the tiny real-file copy must finish over bounded credits");
    }

    /// Twin (V2/B2 killing test): the conservative copy carries
    /// refusal history — a source with refused pairs replays them,
    /// so filing the key for the refusing view afterwards still
    /// contradicts.
    #[test]
    fn conservative_copy_carries_refused_pairs_into_the_replay() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let mut source = image_pins(&[(key, "aaaaaaaa", 1)]);
        let entry = source.by_id.pop_first().unwrap().1;
        let raw = entry.raw.clone();
        let mut pins = PinnedObjects::empty();
        let mut skipped = Vec::new();
        // The refusing view's observation, then a peer view's proof.
        record_scanned_candidate(
            &mut pins,
            ProcessViewId(1),
            raw.clone(),
            Err(PinOutcome::Unproven {
                cause: UnprovenCause::OpenFailed,
                reason: "TEST refused".to_string(),
            }),
            &mut skipped,
            false,
        );
        record_scanned_candidate(
            &mut pins,
            ProcessViewId(2),
            raw.clone(),
            Ok(entry),
            &mut skipped,
            false,
        );
        assert_eq!(pins.pinned().count(), 1);
        assert_eq!(
            pins.refused_keys,
            BTreeSet::from([(ProcessViewId(1), key)]),
            "the source carries one refused pair"
        );
        let pool = SemanticResourcePool::default();
        let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
        let reserve = pool.reserver();
        let mut cursor = PinnedConservativeCursor::new();
        finish_conservative_copy(&pins, &mut cursor, &selection, &reserve);
        let copy = cursor.pinned().expect("the copy reaches Ready").clone();
        assert_eq!(
            copy.refused_keys, pins.refused_keys,
            "refusal history survives the copy"
        );
        assert!(
            !copy.refused_keys.is_empty(),
            "non-vacuous: the source refused"
        );
        // A later filing by the refusing view still contradicts.
        let entry = copy.by_id.values().next().unwrap().clone();
        let mut replayed = copy;
        let mut filed = Vec::new();
        record_scanned_candidate(
            &mut replayed,
            ProcessViewId(1),
            raw,
            Ok(entry),
            &mut filed,
            false,
        );
        assert!(
            replayed.rejects(key),
            "filing after the copied refusal group-rejects"
        );
        assert!(
            filed
                .iter()
                .any(|skip| skip.reason.contains("contradicts filed")),
            "the contradiction leaves a named gap: {filed:?}"
        );
    }

    #[test]
    fn conservative_copy_cursor_preserves_originals_and_peak() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        let (_dir, source, modules) = conservative_cursor_fixture();
        let rejected = modules[1].key;
        let pool = SemanticResourcePool::default();
        let selection = conservative_selection(
            &pool,
            BTreeSet::from([ProcessViewId(1)]),
            BTreeSet::from([rejected]),
        );
        let reserve = pool.reserver();
        let mut expected = source.clone();
        expected.retire_view_only_if_proven_gone(ProcessViewId(1), RetirementProof::Exited);
        let expected_skipped = expected.reapply_rejected_keys(&BTreeSet::from([rejected]));
        let source_revision = source.revision();
        let initial_charge = pool.snapshot().charged_bytes;
        let mut cursor = PinnedConservativeCursor::new();
        let (zero, allocations, bytes) = crate::test_alloc::count_allocs_during(|| {
            source.poll_conservative_copy(&mut cursor, &selection, &reserve, 0)
        });
        assert_eq!(zero.unwrap(), GraphStep::Yielded);
        assert_eq!((allocations, bytes), (0, 0));
        assert_eq!(pool.snapshot().charged_bytes, initial_charge);
        assert!(cursor.pinned().is_none());
        let ((), peak) = crate::test_alloc::requested_peak_during(|| {
            for _ in 0..4096 {
                let mut before = [0usize; 3];
                for (count, entry) in before.iter_mut().zip(source.by_id.values()) {
                    *count = Arc::strong_count(entry.file.arc());
                }
                let step = source
                    .poll_conservative_copy(&mut cursor, &selection, &reserve, 1)
                    .unwrap();
                for (old, entry) in before.into_iter().zip(source.by_id.values()) {
                    assert!(Arc::strong_count(entry.file.arc()).saturating_sub(old) <= 1);
                }
                if step == GraphStep::Ready {
                    break;
                }
            }
            let copy = cursor
                .pinned()
                .expect("bounded copy becomes structurally Ready");
            assert_conservative_value(&expected, copy);
            assert_eq!(cursor.skipped().unwrap(), expected_skipped);
            assert_eq!(source.revision(), source_revision);
            assert!(
                source
                    .by_id
                    .values()
                    .all(|entry| pin_of(&entry.file).unwrap() == entry.pin)
            );
            assert!(pool.snapshot().charged_bytes > initial_charge);
            // Ready borrows remain paid; no swap/take can strand canonical backing.
            for _ in 0..4096 {
                if cursor
                    .reclaim(Some(&source), &selection, &reserve, 1)
                    .unwrap()
                    == GraphStep::Ready
                {
                    break;
                }
            }
            assert!(cursor.pinned().is_none());
            assert_eq!(pool.snapshot().charged_bytes, initial_charge);
        });
        assert!(!peak.incomplete);
        assert_eq!(
            peak.live_bytes, 0,
            "all copied backing dies before its payment refunds"
        );
        assert_eq!(
            peak.live_blocks, 0,
            "empty B-tree roots are real retained allocations"
        );
        assert!(
            cursor.required_bytes().unwrap() >= peak.realloc_overlap_bytes.max(peak.peak_bytes)
        );
    }

    #[test]
    fn conservative_copy_cursor_carries_superseded_keys() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        let (_dir, mut source, modules) = conservative_cursor_fixture();
        let rotated = modules[0].key;
        source.superseded_keys.insert(rotated);
        let pool = SemanticResourcePool::default();
        let selection = conservative_selection(
            &pool,
            BTreeSet::from([ProcessViewId(1)]),
            BTreeSet::from([modules[1].key]),
        );
        let reserve = pool.reserver();
        let mut cursor = PinnedConservativeCursor::new();
        let mut ready = false;
        for _ in 0..4096 {
            match source.poll_conservative_copy(&mut cursor, &selection, &reserve, 1) {
                Ok(GraphStep::Ready) => {
                    ready = true;
                    break;
                }
                Ok(_) => {}
                Err(error) => panic!("the copy runs to Ready: {error:?}"),
            }
        }
        assert!(ready, "the copy runs to Ready");
        let copy = cursor.pinned().expect("a Ready copy resolves");
        assert!(copy.supersedes(rotated), "the copy carries superseded keys");
    }

    /// The copy's up-front bound pays for the superseded-key set it will
    /// rebuild: a source with many recorded rotations needs more than the
    /// same source without them, and the bound covers the measured peak.
    #[test]
    fn conservative_copy_bound_pays_for_superseded_keys() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        let required = |extra: u64| {
            let (_dir, mut source, modules) = conservative_cursor_fixture();
            for inode in 0..extra {
                source.superseded_keys.insert(ObjectKey {
                    device: Device { major: 9, minor: 9 },
                    inode: 1_000_000 + inode,
                });
            }
            let pool = SemanticResourcePool::default();
            let selection = conservative_selection(
                &pool,
                BTreeSet::from([ProcessViewId(1)]),
                BTreeSet::from([modules[1].key]),
            );
            let reserve = pool.reserver();
            let mut cursor = PinnedConservativeCursor::new();
            let ((), peak) = crate::test_alloc::requested_peak_during(|| {
                finish_conservative_copy(&source, &mut cursor, &selection, &reserve);
                assert_eq!(
                    cursor.pinned().unwrap().superseded_keys.len() as u64,
                    extra,
                    "every rotation is copied"
                );
                for _ in 0..4096 {
                    if cursor
                        .reclaim(Some(&source), &selection, &reserve, 1)
                        .unwrap()
                        == GraphStep::Ready
                    {
                        break;
                    }
                }
            });
            let bound = cursor.required_bytes().unwrap();
            assert!(
                bound >= peak.realloc_overlap_bytes.max(peak.peak_bytes),
                "extra={extra}: bound {bound} covers the peak {peak:?}"
            );
            bound
        };
        let base = required(0);
        let many = required(512);
        assert!(
            many >= base + 512 * std::mem::size_of::<ObjectKey>(),
            "the bound grows with the superseded keys: {base} -> {many}"
        );
    }

    #[test]
    fn conservative_copy_cursor_refuses_changed_resume_fences() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        for change in 0..7 {
            let (_dir, mut source, _) = conservative_cursor_fixture();
            let pool = SemanticResourcePool::default();
            let reserve = pool.reserver();
            let selection = conservative_selection(
                &pool,
                BTreeSet::from([ProcessViewId(1), ProcessViewId(9), ProcessViewId(20)]),
                BTreeSet::new(),
            );
            let mut cursor = PinnedConservativeCursor::new();
            assert_ne!(
                source
                    .poll_conservative_copy(&mut cursor, &selection, &reserve, 1)
                    .unwrap(),
                GraphStep::Ready
            );
            let foreign = source.clone();
            let other_selection = conservative_selection(
                &pool,
                BTreeSet::from([ProcessViewId(1), ProcessViewId(10), ProcessViewId(20)]),
                BTreeSet::new(),
            );
            let other_pool = SemanticResourcePool::default();
            let error = match change {
                0 => foreign.poll_conservative_copy(&mut cursor, &selection, &reserve, 1),
                1 => {
                    let membership = source.revision();
                    source.reset_derived_claims();
                    assert_eq!(source.revision(), membership);
                    source.poll_conservative_copy(&mut cursor, &selection, &reserve, 1)
                }
                2 => {
                    source.changed.set(true);
                    source.poll_conservative_copy(&mut cursor, &selection, &reserve, 1)
                }
                3 => source.poll_conservative_copy(&mut cursor, &other_selection, &reserve, 1),
                4 => source.poll_conservative_copy(
                    &mut cursor,
                    &selection,
                    &other_pool.reserver(),
                    1,
                ),
                5 => {
                    let membership = source.revision();
                    source.reset_scan_pin_claims();
                    assert_eq!(source.revision(), membership);
                    source.poll_conservative_copy(&mut cursor, &selection, &reserve, 1)
                }
                _ => {
                    source.revision = u64::MAX;
                    source.poll_conservative_copy(&mut cursor, &selection, &reserve, 1)
                }
            };
            assert!(matches!(
                error,
                Err(GraphRefusal::SourceChanged | GraphRefusal::Identity)
            ));
            assert!(cursor.pinned().is_none());
            if change == 0 || change == 3 || change == 4 {
                finish_conservative_copy(&source, &mut cursor, &selection, &reserve);
                assert!(
                    cursor.pinned().is_some(),
                    "foreign calls cannot consume the correct source's work"
                );
            }
        }
    }

    #[test]
    fn conservative_copy_cursor_exact_fit_short_and_overflow() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        assert!(ConservativePinSelection::storage_bound(usize::MAX, 0).is_none());
        assert!(
            conservative_pin_tree_bytes::<RawObjectInstance, PinnedObjectId>(usize::MAX).is_none()
        );
        // Packaging is not authority: reject foreign/short actual payment,
        // returning the SAME immutable original sets and lease untouched.
        for foreign in [false, true] {
            let owner = SemanticResourcePool::default();
            let other = SemanticResourcePool::default();
            let retired = BTreeSet::from([ProcessViewId(3)]);
            let rejected = BTreeSet::new();
            let required = ConservativePinSelection::storage_bound(1, 0).unwrap();
            let storage = owner
                .reserve(if foreign { required } else { required - 1 })
                .unwrap();
            let reserve = if foreign {
                other.reserver()
            } else {
                owner.reserver()
            };
            let charged = owner.snapshot().charged_bytes;
            let refusal = ConservativePinSelection::from_reserved_originals(
                retired, rejected, storage, &reserve,
            )
            .unwrap_err();
            assert_eq!(owner.snapshot().charged_bytes, charged);
            let (retired, rejected, storage) = refusal.into_originals();
            assert_eq!(retired, BTreeSet::from([ProcessViewId(3)]));
            assert!(rejected.is_empty());
            assert!(owner.reserver().covers(&storage, required - 1));
            assert_eq!(owner.snapshot().charged_bytes, charged);
        }
        let (_dir, source, _) = conservative_cursor_fixture();
        let pool = SemanticResourcePool::default();
        let reserve = pool.reserver();
        let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
        let baseline = pool.snapshot().charged_bytes;
        let mut cursor = PinnedConservativeCursor::new();
        for _ in 0..4096 {
            if cursor.required_bytes().is_some() {
                break;
            }
            assert_ne!(
                source
                    .poll_conservative_copy(&mut cursor, &selection, &reserve, 1)
                    .unwrap(),
                GraphStep::Ready
            );
        }
        let required = cursor
            .required_bytes()
            .expect("actual measured storage envelope");
        pool.reference_set_limit(baseline.checked_add(required).unwrap() - 1);
        let counts: Vec<_> = source
            .by_id
            .values()
            .map(|entry| Arc::strong_count(entry.file.arc()))
            .collect();
        let mut refused = false;
        for _ in 0..4096 {
            match source.poll_conservative_copy(&mut cursor, &selection, &reserve, 1) {
                Err(GraphRefusal::Storage(_)) => {
                    refused = true;
                    break;
                }
                Ok(step) => assert_ne!(step, GraphStep::Ready),
                Err(other) => panic!("unexpected copy refusal: {other:?}"),
            }
        }
        assert!(refused);
        assert!(cursor.pinned().is_none());
        assert_eq!(
            counts,
            source
                .by_id
                .values()
                .map(|entry| Arc::strong_count(entry.file.arc()))
                .collect::<Vec<_>>()
        );
        pool.reference_set_limit(baseline.checked_add(required).unwrap());
        finish_conservative_copy(&source, &mut cursor, &selection, &reserve);
        assert_conservative_value(&source, cursor.pinned().unwrap());
        assert_eq!(pool.snapshot().charged_bytes, baseline + required);
        for _ in 0..4096 {
            if cursor
                .reclaim(Some(&source), &selection, &reserve, 1)
                .unwrap()
                == GraphStep::Ready
            {
                break;
            }
        }
        assert_eq!(pool.snapshot().charged_bytes, baseline);
    }

    #[test]
    fn conservative_copy_cursor_refuses_final_file_close() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        let (_dir, source, _) = conservative_cursor_fixture();
        let id = *source.by_id.keys().next().unwrap();
        let actual_fd = source.file_for(id).unwrap().as_raw_fd();
        let pool = SemanticResourcePool::default();
        let reserve = pool.reserver();
        let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
        let baseline = pool.snapshot().charged_bytes;
        let mut cursor = PinnedConservativeCursor::new();
        finish_conservative_copy(&source, &mut cursor, &selection, &reserve);
        drop(source);
        // There is now no borrowed or separately retained share of this real
        // File. Reclamation may free copied text, but it cannot close the FD.
        for _ in 0..4096 {
            if cursor.retained_reclaim_file_for_test(id) == Some((4, Some(actual_fd))) {
                break;
            }
            assert_ne!(
                cursor.reclaim(None, &selection, &reserve, 1).unwrap(),
                GraphStep::Ready,
            );
        }
        let before = cursor.retained_reclaim_file_for_test(id);
        assert_eq!(before, Some((4, Some(actual_fd))));
        let held = pool.snapshot().charged_bytes;
        assert!(held > baseline);
        assert_eq!(
            cursor.reclaim(None, &selection, &reserve, 0).unwrap(),
            GraphStep::Yielded
        );
        assert_eq!(cursor.retained_reclaim_file_for_test(id), before);
        assert_eq!(pool.snapshot().charged_bytes, held);
        assert!(
            matches!(
                cursor.reclaim(None, &selection, &reserve, 1),
                Err(GraphRefusal::Identity)
            ),
            "no borrowed matching File alias permits a synchronous final close"
        );
        assert_eq!(cursor.retained_reclaim_file_for_test(id), before);
        assert_eq!(pool.snapshot().charged_bytes, held);
        // SAFETY: F_GETFD observes the original descriptor; no open/poll/native
        // work between dropping the source and this check can replace its slot.
        assert!(unsafe { libc::fcntl(actual_fd, libc::F_GETFD) } >= 0);
        assert!(cursor.pinned().is_none());
        // The paid cursor is intentionally still retained here. Eventual final
        // File handoff/abandonment belongs to the later Engine/native port.
    }

    #[test]
    fn conservative_copy_cursor_reclaims_unique_nested_and_guarded_shared_arc() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        let (_dir, mut source, _) = conservative_cursor_fixture();
        let id = *source.by_id.keys().next().unwrap();
        source.by_id.get_mut(&id).unwrap().exports = Arc::from(vec![
            ("controlled-first-label".repeat(8), 1),
            ("controlled-second-label".repeat(16), 2),
            ("controlled-third-label".repeat(32), 3),
        ]);
        let pool = SemanticResourcePool::default();
        let reserve = pool.reserver();
        // Only this entry's unique export backing is under test. Other real
        // entries are conservatively rejected before copying, so their final
        // File owners are not an unrelated pending handoff in this control.
        let rejected = source
            .by_id
            .iter()
            .filter_map(|(other, entry)| (*other != id).then_some(entry.raw.key))
            .collect();
        let selection = conservative_selection(&pool, BTreeSet::new(), rejected);
        let baseline = pool.snapshot().charged_bytes;
        let mut cursor = PinnedConservativeCursor::new();
        finish_conservative_copy(&source, &mut cursor, &selection, &reserve);
        assert_eq!(cursor.pinned().unwrap().by_id.len(), 1);
        let alias = source.exports_for(id);
        // Settle our File share under the borrowed LIVE actual source, then
        // stop BEFORE touching its exports. No final FD close is delegated to
        // the pure helper when the source goes away below.
        for _ in 0..4096 {
            let step = cursor
                .reclaim(Some(&source), &selection, &reserve, 1)
                .unwrap();
            assert_ne!(step, GraphStep::Ready);
            if cursor.retained_reclaim_file_for_test(id) == Some((5, None)) {
                break;
            }
        }
        assert_eq!(cursor.retained_reclaim_file_for_test(id), Some((5, None)));
        assert_eq!(cursor.retained_exports_for_test(id).unwrap().len(), 3);
        drop(source);
        let held = pool.snapshot().charged_bytes;
        let mut shared_refusal = false;
        for _ in 0..4096 {
            match cursor.reclaim(None, &selection, &reserve, 1) {
                Err(GraphRefusal::Identity) => {
                    shared_refusal = true;
                    break;
                }
                Ok(step) => assert_ne!(step, GraphStep::Ready),
                Err(other) => panic!("unexpected reclamation refusal: {other:?}"),
            }
        }
        assert!(
            shared_refusal,
            "an unknown shared last-drop race retains actual paid ownership"
        );
        assert!(pool.snapshot().charged_bytes > baseline);
        assert!(pool.snapshot().charged_bytes <= held);
        assert_eq!(alias.iter().filter(|(text, _)| !text.is_empty()).count(), 3);
        let weak = Arc::downgrade(&alias);
        drop(alias);
        assert!(matches!(
            cursor.reclaim(None, &selection, &reserve, 1),
            Err(GraphRefusal::Identity)
        ));
        assert!(pool.snapshot().charged_bytes > baseline);
        drop(weak);
        let mut prior = 3usize;
        for _ in 0..4096 {
            let step = cursor.reclaim(None, &selection, &reserve, 1).unwrap();
            let left = cursor.retained_exports_for_test(id).map_or(0, |exports| {
                exports.iter().filter(|(text, _)| !text.is_empty()).count()
            });
            assert!(
                prior.saturating_sub(left) <= 1,
                "one credit cannot destroy the complete nested array"
            );
            prior = left;
            if step == GraphStep::Ready {
                break;
            }
        }
        assert_eq!(prior, 0);
        assert_eq!(pool.snapshot().charged_bytes, baseline);
    }

    #[test]
    fn conservative_copy_cache_exhaustion_preserves_legacy_clone() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        use std::sync::atomic::AtomicU64;
        let counter = AtomicU64::new(u64::MAX - 1);
        assert!(mint_pin_copy_cache_id(&counter).is_some());
        assert!(mint_pin_copy_cache_id(&counter).is_none());
        assert!(mint_pin_copy_cache_id(&counter).is_none());
        let (_dir, mut source, _) = conservative_cursor_fixture();
        let ordinary = source.clone();
        assert!(source.copy_source != ordinary.copy_source);
        assert_conservative_value(&source, &ordinary);
        source.copy_source = None;
        let legacy = source.clone();
        assert_conservative_value(&source, &legacy);
        let pool = SemanticResourcePool::default();
        let reserve = pool.reserver();
        let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
        let mut cursor = PinnedConservativeCursor::new();
        let charged = pool.snapshot().charged_bytes;
        let (answer, allocations, _) = crate::test_alloc::count_allocs_during(|| {
            source.poll_conservative_copy(&mut cursor, &selection, &reserve, 1)
        });
        assert!(matches!(answer, Err(GraphRefusal::Identity)));
        assert_eq!(allocations, 0);
        assert_eq!(pool.snapshot().charged_bytes, charged);
        assert!(cursor.pinned().is_none());
    }

    #[test]
    fn conservative_copy_final_slice_release_does_not_walk_drained_elements() {
        use std::mem::{ManuallyDrop, align_of, needs_drop, size_of};
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Resource-free: suppressing this destructor cannot leak a payload.
        struct DropProbe;
        static DROPS: AtomicUsize = AtomicUsize::new(0);
        impl Drop for DropProbe {
            fn drop(&mut self) {
                DROPS.fetch_add(1, Ordering::Relaxed);
            }
        }
        const {
            assert!(needs_drop::<(String, u64)>());
            assert!(!needs_drop::<ManuallyDrop<(String, u64)>>());
            assert!(size_of::<(String, u64)>() == size_of::<ManuallyDrop<(String, u64)>>());
            assert!(align_of::<(String, u64)>() == align_of::<ManuallyDrop<(String, u64)>>());
        }
        let mut probes: Arc<[DropProbe]> = Arc::from([DropProbe, DropProbe, DropProbe]);
        assert!(Arc::get_mut(&mut probes).is_some());
        // SAFETY: resource-free elements, actual unique allocation/no Weak,
        // no live borrow or observer between the check and transfer.
        unsafe { deallocate_drained_unique_arc(probes) };
        assert_eq!(DROPS.load(Ordering::Relaxed), 0);

        let ((), peak) = crate::test_alloc::requested_peak_during(|| {
            let mut payloads: Arc<[(String, u64)]> = Arc::from([
                ("one owned allocation".repeat(64), 1),
                ("another owned allocation".repeat(128), 2),
            ]);
            let before = crate::test_alloc::armed_requested_snapshot();
            for item in Arc::get_mut(&mut payloads).unwrap() {
                drop(std::mem::take(&mut item.0));
                assert_eq!(item.0.capacity(), 0);
            }
            let drained = crate::test_alloc::armed_requested_snapshot();
            assert_eq!(before.live_blocks - drained.live_blocks, 2);
            assert!(before.live_bytes > drained.live_bytes);
            assert!(
                drained.live_bytes > 0,
                "the SAME slice allocation is still held"
            );
            assert!(Arc::get_mut(&mut payloads).is_some());
            // SAFETY: every payload has actually been freed above. Remaining
            // elements are valid zero-capacity Strings plus integers, exclusive
            // with no Weak; the final release skips their typed Drop loop.
            unsafe { deallocate_drained_unique_arc(payloads) };
        });
        assert!(!peak.incomplete);
        assert_eq!(peak.live_bytes, 0);
        assert_eq!(peak.live_blocks, 0);
    }

    fn retained_rebind_inputs(
        pool: &crate::semantics_edge::resources::SemanticResourcePool,
        originals: &[ScannedModule],
        short_backing: bool,
    ) -> (Option<RetainedScannedInputs>, usize) {
        // Real owned rows derived from the same normal pin fixture. Measure
        // the actual heterogeneous retained requests; no production bound or
        // receipt is supplied by this test-only input setup.
        let (owned, peak) = crate::test_alloc::requested_peak_during(|| {
            let mut owned = originals.to_vec();
            owned.reserve(7);
            if let Some(first) = owned.first_mut() {
                first.path.reserve(113);
                first.exports.reserve(5);
                if let Some(table) = first.tables.first_mut() {
                    table.entries.reserve(9);
                }
            }
            owned
        });
        assert!(!peak.incomplete);
        let storage_bytes = peak
            .live_bytes
            .checked_add(peak.live_blocks.checked_mul(64).unwrap())
            .unwrap()
            .checked_add(4096)
            .unwrap();
        let storage = pool
            .reserve(if short_backing { 1 } else { storage_bytes })
            .unwrap();
        let original_pointer = owned.as_ptr();
        let original_capacity = owned.capacity();
        let (result, allocations, bytes) = crate::test_alloc::count_allocs_during(|| {
            RetainedScannedInputs::from_reserved_originals(owned, storage)
        });
        assert_eq!(
            (allocations, bytes),
            (0, 0),
            "input packaging is an O(1) move"
        );
        let input = result.unwrap();
        assert_eq!(input.originals_for_test().as_ptr(), original_pointer);
        assert_eq!(input.original_capacity_for_test(), original_capacity);
        (Some(input), storage_bytes)
    }

    fn finish_scanned_rebind(
        pins: &mut PinnedConservativeCursor,
        input: &mut Option<RetainedScannedInputs>,
        rebind: &mut ScannedRebindCursor,
        reserve: &crate::semantics_edge::resources::SemanticResourceReserver,
    ) {
        for _ in 0..4096 {
            if pins
                .poll_scanned_rebind(input, rebind, reserve, 1, &ClaimAuthority::All)
                .unwrap()
                == GraphStep::Ready
            {
                return;
            }
        }
        panic!("the tiny retained scanned originals must bind over finite credits");
    }

    fn rebind_claim_lengths(pins: &PinnedConservativeCursor) -> [(usize, usize, usize); 3] {
        [ProcessViewId(1), ProcessViewId(2), ProcessViewId(3)].map(|view| {
            pins.reference_rebind_claims_for_test(view)
                .map_or((0, 0, 0), |claims| {
                    (claims.tables.len(), claims.targets.len(), claims.pins.len())
                })
        })
    }

    #[test]
    fn scanned_rebind_cursor_matches_original_binding() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        let (_dir, source, mut raw) = conservative_cursor_fixture();
        let missing = raw[2].key;
        let missing_path = raw[2].path.clone();
        // Same actual normalized provider; no filesystem reopen may be hidden
        // in the rebind lookup. Its real pin was accepted before this spelling.
        let canonical = PathBuf::from(&raw[0].path);
        raw[0].path = canonical
            .parent()
            .unwrap()
            .join("unused/../provider-0.so")
            .to_str()
            .unwrap()
            .into();
        raw[0].tables[0].entries[0].object_path = raw[0].path.clone();
        let duplicate = raw[0].tables[0].entries[0].clone();
        raw[0].tables[0]
            .entries
            .extend(std::iter::repeat_n(duplicate.clone(), 12));
        let mut absent_entry = duplicate;
        absent_entry.object = missing;
        absent_entry.object_path = missing_path;
        raw[0].tables[0].entries.push(absent_entry);
        raw[0]
            .exports
            .push("controlled heterogeneous input text".repeat(37));
        raw[0]
            .interfaces
            .push(crate::discovery::scan::ScannedInterface {
                index: 0,
                name_class: "other",
                name_lossy: Some("private fixture name".repeat(9)),
                name_private: Some(vec![1, 2, 3, 4]),
                flags: 0,
                table: Some(0),
            });
        raw[1].decoder_abi = Some(ElfAbi::Ilp32);
        let pool = SemanticResourcePool::default();
        let reserve = pool.reserver();
        let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::from([missing]));
        let baseline = pool.snapshot().charged_bytes;
        let mut pins = PinnedConservativeCursor::new();
        finish_conservative_copy(&source, &mut pins, &selection, &reserve);
        let mut expected = pins.pinned().unwrap().clone();
        expected.reset_derived_claims();
        let (expected_modules, expected_skips) = bind_scanned_modules(&raw, &mut expected);
        assert!(!expected_modules.is_empty());
        assert!(
            expected_skips.len() >= 3,
            "entry, ABI, and missing-provider negatives are genuine"
        );
        let (mut input, input_bytes) = retained_rebind_inputs(&pool, &raw, false);
        let pointer = input.as_ref().unwrap().originals_for_test().as_ptr();
        let held = pool.snapshot().charged_bytes;
        let mut rebind = ScannedRebindCursor::new();
        let (zero, allocations, bytes) = crate::test_alloc::count_allocs_during(|| {
            pins.poll_scanned_rebind(&mut input, &mut rebind, &reserve, 0, &ClaimAuthority::All)
        });
        assert_eq!(zero.unwrap(), GraphStep::Yielded);
        assert_eq!((allocations, bytes), (0, 0));
        assert_eq!(pool.snapshot().charged_bytes, held);
        assert_eq!(
            input.as_ref().unwrap().originals_for_test().as_ptr(),
            pointer
        );
        let ((), peak) = crate::test_alloc::requested_peak_during(|| {
            for _ in 0..4096 {
                let before_claims = rebind_claim_lengths(&pins);
                let mut before_refs = [0usize; 3];
                for (count, entry) in before_refs.iter_mut().zip(source.by_id.values()) {
                    *count = Arc::strong_count(&entry.exports);
                }
                let step = pins
                    .poll_scanned_rebind(&mut input, &mut rebind, &reserve, 1, &ClaimAuthority::All)
                    .unwrap();
                let after_claims = rebind_claim_lengths(&pins);
                let changed = before_claims
                    .into_iter()
                    .zip(after_claims)
                    .filter(|(before, after)| before != after)
                    .count();
                assert!(
                    changed <= 1,
                    "one credit cannot reset or bind every process view"
                );
                let growth = before_claims
                    .into_iter()
                    .zip(after_claims)
                    .map(|(before, after)| {
                        after.0.saturating_sub(before.0)
                            + after.1.saturating_sub(before.1)
                            + after.2.saturating_sub(before.2)
                    })
                    .sum::<usize>();
                assert!(
                    growth <= 2,
                    "one entry may add its target+pin, never a whole table of claims"
                );
                for (before, entry) in before_refs.into_iter().zip(source.by_id.values()) {
                    assert!(Arc::strong_count(&entry.exports).saturating_sub(before) <= 1);
                }
                if step == GraphStep::Ready {
                    break;
                }
            }
        });
        assert!(!peak.incomplete);
        assert!(input.is_none(), "the same original Vec was taken once");
        let actual_modules = rebind
            .modules()
            .expect("all originals and claims reach structural readiness");
        assert_eq!(actual_modules, expected_modules);
        assert_eq!(rebind.skipped().unwrap(), expected_skips);
        for (actual, expected) in actual_modules.iter().zip(&expected_modules) {
            assert!(Arc::ptr_eq(&actual.exports, &expected.exports));
            for (actual, expected) in actual.scanned.tables.iter().zip(&expected.scanned.tables) {
                assert_eq!(actual.live_return, expected.live_return);
                assert_eq!(actual.manifest_supported, expected.manifest_supported);
            }
        }
        assert_conservative_value(&expected, pins.pinned().unwrap());
        assert!(rebind.required_input_bytes().unwrap() <= input_bytes);
        assert!(
            rebind.required_bytes().unwrap() >= peak.peak_bytes.max(peak.realloc_overlap_bytes)
        );
        assert_eq!(
            pool.snapshot().charged_bytes,
            held + rebind.required_bytes().unwrap()
        );
        for _ in 0..4096 {
            if rebind.reclaim(Some(&mut pins), &reserve, 1).unwrap() == GraphStep::Ready {
                break;
            }
        }
        assert!(rebind.modules().is_none());
        for _ in 0..4096 {
            if pins
                .reclaim(Some(&source), &selection, &reserve, 1)
                .unwrap()
                == GraphStep::Ready
            {
                break;
            }
        }
        assert_eq!(pool.snapshot().charged_bytes, baseline);
    }

    /// Drive the conservative copy plus the terminal scanned rebind
    /// over `modules` and return both the direct bind and the rebind
    /// outcomes, so pre-copy-up twins assert equivalence without
    /// repeating the cursor dance.
    fn rebind_equivalence(
        source: &PinnedObjects,
        modules: &[ScannedModule],
    ) -> (
        Vec<ReconciledModule>,
        Vec<Skipped>,
        Vec<ReconciledModule>,
        Vec<Skipped>,
    ) {
        use crate::semantics_edge::resources::SemanticResourcePool;
        let pool = SemanticResourcePool::default();
        let reserve = pool.reserver();
        let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
        let mut pins = PinnedConservativeCursor::new();
        finish_conservative_copy(source, &mut pins, &selection, &reserve);
        let mut expected = pins.pinned().unwrap().clone();
        expected.reset_derived_claims();
        let (expected_modules, expected_skips) = bind_scanned_modules(modules, &mut expected);
        let (mut input, _) = retained_rebind_inputs(&pool, modules, false);
        let mut rebind = ScannedRebindCursor::new();
        finish_scanned_rebind(&mut pins, &mut input, &mut rebind, &reserve);
        let actual_modules = rebind.modules().unwrap().to_vec();
        let actual_skips = rebind.skipped().unwrap().to_vec();
        (
            expected_modules,
            expected_skips,
            actual_modules,
            actual_skips,
        )
    }

    /// The terminal scanned rebind preserves decode-attempt
    /// provenance: an unattempted hook-export module rebinds
    /// unattempted, an attempted one rebinds attempted.
    /// Reconstructing the module in the graph instead of moving it
    /// fails this twin.
    #[test]
    fn terminal_rebind_preserves_decode_attempt_provenance() {
        let (_dir, source, modules) = conservative_cursor_fixture();
        for attempted in [false, true] {
            let mut module = modules[0].clone();
            module.exports = vec!["C_GetFunctionList".to_string()];
            module.tables = vec![];
            module.interfaces = vec![];
            module.table_decode_attempted = attempted;
            let (_, _, actual, _) = rebind_equivalence(&source, std::slice::from_ref(&module));
            assert_eq!(actual.len(), 1, "attempted={attempted}: the module rebinds");
            assert_eq!(
                actual[0].scanned.table_decode_attempted, attempted,
                "attempted={attempted}: the rebind moves the bit untouched"
            );
        }
    }

    /// Re-file provider-0's pin in `source` as the witness-proven
    /// pre-copy-up side: the absorb-time shape `mark_pre_copy_up`
    /// stages for one-object sets, located by its filed plain raw.
    fn refile_provider_pin_as_pre_copy_up(source: &mut PinnedObjects, module: &ScannedModule) {
        let mut filed =
            RawObjectInstance::scanned(module, module.key, &module.path).expect("absolute path");
        filed.pre_copy_up = false;
        let id = source
            .raw_to_id
            .remove(&filed)
            .expect("provider-0 pin filed plain");
        let entry = source.by_id.get_mut(&id).expect("entry for the raw");
        entry.raw.pre_copy_up = true;
        entry.pre_copy_up = true;
        filed.pre_copy_up = true;
        source.raw_to_id.insert(filed, id);
    }

    #[test]
    fn scanned_rebind_resolves_pre_copy_up_provider_like_direct_bind() {
        // Only the pre-copy-up pin exists for provider-0 (its lower
        // row): direct bind resolves both pre modules, and the
        // terminal rebind must resolve them too instead of filing
        // the named MODULE_MISSING skip the install would swap in.
        let (_dir, mut source, mut raw) = conservative_cursor_fixture();
        raw[0].pre_copy_up = Some(0);
        raw[3].pre_copy_up = Some(0);
        refile_provider_pin_as_pre_copy_up(&mut source, &raw[0]);
        let subset = vec![raw[0].clone(), raw[3].clone()];
        let (expected_modules, expected_skips, actual_modules, actual_skips) =
            rebind_equivalence(&source, &subset);
        assert!(expected_skips.is_empty(), "{expected_skips:?}");
        assert_eq!(expected_modules.len(), 2);
        assert!(
            actual_skips
                .iter()
                .all(|skip| !skip.subject.contains("provider-0")),
            "pre-copy-up providers must rebind, got: {actual_skips:?}"
        );
        assert_eq!(actual_modules, expected_modules);
        assert_eq!(actual_skips, expected_skips);
    }

    #[test]
    fn scanned_rebind_routes_copy_up_pair_by_proof_like_direct_bind() {
        // The ruled plain+pre pair: the plain module resolves the
        // upper pin and the pre module the lower pin. The terminal
        // rebind must route by proof too instead of binding the
        // lower facts to the upper object.
        let (dir, mut source, mut raw) = conservative_cursor_fixture();
        let mut lower = image_pins(&[(raw[0].key, "bbbbbbbb", 2)]);
        reback(&mut lower, &backing_file(&dir, "lower-0.so"));
        // Same observation locus as provider-0's filed pin: the same
        // mount namespace, key and merge path, differing only by proof.
        let (mut locus, lower_old) = lower.raw_to_id.pop_first().expect("one forged raw");
        locus.mount_namespace = Some(raw[0].mount_namespace);
        locus.path = normalize_target_path(&raw[0].path).expect("absolute path");
        let entry = lower.by_id.get_mut(&lower_old).expect("entry for the raw");
        entry.raw.mount_namespace = locus.mount_namespace;
        entry.raw.path = locus.path.clone();
        entry.path = locus.path.clone();
        lower.raw_to_id.insert(locus, lower_old);
        mark_pre_copy_up(&mut lower);
        let absorbed = source.absorb(lower);
        assert!(absorbed.is_empty(), "{absorbed:?}");
        raw[0].pre_copy_up = Some(0);
        let lower_id = source
            .id_for_scanned(&raw[0], raw[0].key, &raw[0].path)
            .expect("the pre module resolves");
        let upper_id = source
            .id_for_scanned(&raw[3], raw[3].key, &raw[3].path)
            .expect("the plain module resolves");
        assert_ne!(lower_id, upper_id);
        assert!(
            source.summary(lower_id).unwrap().pre_copy_up,
            "direct bind routes the pre module to the lower pin"
        );
        assert!(
            !source.summary(upper_id).unwrap().pre_copy_up,
            "direct bind routes the plain module to the upper pin"
        );
        let subset = vec![raw[0].clone(), raw[3].clone()];
        let (expected_modules, expected_skips, actual_modules, actual_skips) =
            rebind_equivalence(&source, &subset);
        assert!(expected_skips.is_empty(), "{expected_skips:?}");
        assert_eq!(
            [expected_modules[0].object, expected_modules[1].object],
            [lower_id, upper_id]
        );
        assert_eq!(actual_modules, expected_modules);
        assert_eq!(actual_skips, expected_skips);
    }

    #[test]
    fn scanned_rebind_cursor_denies_carried_views_but_reconciles_their_rows() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        let (_dir, mut source, raw) = conservative_cursor_fixture();
        // Shape view 1 as carried: its row rides (the shared provider-0
        // pin stays resolvable through view 2's co-ownership) but it owns
        // no claims — the terminal input shape for a retired view.
        source.drop_view_claims(ProcessViewId(1));
        assert!(source.view_claims(ProcessViewId(1)).is_none());
        let pool = SemanticResourcePool::default();
        let reserve = pool.reserver();
        let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
        let mut pins = PinnedConservativeCursor::new();
        finish_conservative_copy(&source, &mut pins, &selection, &reserve);
        let (mut input, _) = retained_rebind_inputs(&pool, &raw, false);
        let mut rebind = ScannedRebindCursor::new();
        // The terminal authority authorizes the live views only — the
        // carried view's row rides the rebind but files nothing.
        let authority = ClaimAuthority::Views(BTreeSet::from([ProcessViewId(2), ProcessViewId(3)]));
        for _ in 0..4096 {
            if pins
                .poll_scanned_rebind(&mut input, &mut rebind, &reserve, 1, &authority)
                .unwrap()
                == GraphStep::Ready
            {
                break;
            }
        }
        let modules = rebind
            .modules()
            .expect("the carried row still reaches structural readiness");
        assert_eq!(
            modules.len(),
            raw.len(),
            "every row reconciles, carried included"
        );
        assert!(
            pins.reference_rebind_claims_for_test(ProcessViewId(1))
                .is_none(),
            "the carried view files no terminal claims"
        );
        for view in [ProcessViewId(2), ProcessViewId(3)] {
            let claims = pins
                .reference_rebind_claims_for_test(view)
                .unwrap_or_else(|| panic!("the live view keeps its terminal claims: {view:?}"));
            assert!(
                !claims.tables.is_empty() && !claims.pins.is_empty(),
                "the live view's terminal claims still name its objects: {view:?}"
            );
        }
    }

    #[test]
    fn scanned_rebind_cursor_refuses_unverified_forward_like_original_binding() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        const VERIFIED_OFFSET: u64 = 0xebe0;
        const MISDIRECTED_OFFSET: u64 = 0x20;
        let (_dir, mut source, mut raw) = conservative_cursor_fixture();
        // The pinned target's own exports define the bootstrap at the
        // verified offset only; the misdirected offset is unproven.
        let target = source
            .id_for_scanned(&raw[1], raw[1].key, &raw[1].path)
            .expect("the second provider is pinned");
        source.by_id.get_mut(&target).unwrap().exports = Arc::from(vec![
            ("C_GetFunctionList".to_string(), VERIFIED_OFFSET),
            ("C_GetInterface".to_string(), VERIFIED_OFFSET),
        ]);
        // A cross-object forward pair out of the first module: one
        // genuine interposition (binds), one wrong offset (refused) —
        // plus the interface-getter twins, which verify the same way.
        // Each interface getter appears both verified and misdirected,
        // so neither bind path can drop one getter's check unnoticed.
        let forward_key = raw[1].key;
        let forward_path = raw[1].path.clone();
        assert_ne!(forward_key, raw[0].key);
        raw[0].tables[0].entries.push(ScannedEntry {
            name: "C_GetFunctionList",
            object: forward_key,
            object_path: forward_path.clone(),
            file_offset: VERIFIED_OFFSET,
        });
        raw[0].tables[0].entries.push(ScannedEntry {
            name: "C_GetFunctionList",
            object: forward_key,
            object_path: forward_path.clone(),
            file_offset: MISDIRECTED_OFFSET,
        });
        raw[0].tables[0].entries.push(ScannedEntry {
            name: "C_GetInterface",
            object: forward_key,
            object_path: forward_path.clone(),
            file_offset: VERIFIED_OFFSET,
        });
        raw[0].tables[0].entries.push(ScannedEntry {
            name: "C_GetInterface",
            object: forward_key,
            object_path: forward_path.clone(),
            file_offset: MISDIRECTED_OFFSET,
        });
        raw[0].tables[0].entries.push(ScannedEntry {
            name: "C_GetInterfaceList",
            object: forward_key,
            object_path: forward_path,
            file_offset: MISDIRECTED_OFFSET,
        });
        let pool = SemanticResourcePool::default();
        let reserve = pool.reserver();
        let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
        let baseline = pool.snapshot().charged_bytes;
        let mut pins = PinnedConservativeCursor::new();
        finish_conservative_copy(&source, &mut pins, &selection, &reserve);
        // Both paths start from the same copied pins.
        let mut expected = pins.pinned().unwrap().clone();
        expected.reset_derived_claims();
        // The pushed cross-view forward names a file this view's scan
        // would have pinned: production owns it under the entry's view.
        own_all_raws_under(&mut expected, raw[0].view);
        let (expected_modules, expected_skips) = bind_scanned_modules(&raw, &mut expected);
        // The original binding proves the pair: verified binds, wrong offset
        // refuses with the shared reason.
        let expected_entries = &expected_modules[0].scanned.tables[0].entries;
        assert!(
            expected_entries.iter().any(|entry| {
                entry.name == "C_GetFunctionList" && entry.file_offset == VERIFIED_OFFSET
            }),
            "the verified forward binds: {expected_entries:?}"
        );
        assert!(
            !expected_entries.iter().any(|entry| {
                entry.name == "C_GetFunctionList" && entry.file_offset == MISDIRECTED_OFFSET
            }),
            "the misdirected forward never binds: {expected_entries:?}"
        );
        assert!(
            expected_skips.iter().any(|skip| {
                skip.subject == "C_GetFunctionList"
                    && skip.reason.contains(UNVERIFIED_FORWARD_REFUSAL)
            }),
            "the wrong offset refuses with the shared reason: {expected_skips:?}"
        );
        assert!(
            expected_entries.iter().any(|entry| {
                entry.name == "C_GetInterface" && entry.file_offset == VERIFIED_OFFSET
            }),
            "the verified interface forward binds: {expected_entries:?}"
        );
        assert!(
            !expected_entries.iter().any(|entry| {
                entry.name == "C_GetInterface" && entry.file_offset == MISDIRECTED_OFFSET
            }),
            "the misdirected interface forward never binds: {expected_entries:?}"
        );
        assert!(
            expected_skips.iter().any(|skip| {
                skip.subject == "C_GetInterface"
                    && skip.reason.contains("C_GetInterface")
                    && skip.reason.contains("not attached")
            }),
            "the misdirected interface forward refuses naming the check: {expected_skips:?}"
        );
        assert!(
            !expected_entries
                .iter()
                .any(|entry| entry.name == "C_GetInterfaceList"),
            "the misdirected interface-list forward never binds: {expected_entries:?}"
        );
        assert!(
            expected_skips.iter().any(|skip| {
                skip.subject == "C_GetInterfaceList"
                    && skip.reason.contains("C_GetInterfaceList")
                    && skip.reason.contains("not attached")
            }),
            "the misdirected interface list refuses naming the check: {expected_skips:?}"
        );
        // The cursor must reach the same binding over finite credits.
        let (mut input, _) = retained_rebind_inputs(&pool, &raw, false);
        let held = pool.snapshot().charged_bytes;
        let mut rebind = ScannedRebindCursor::new();
        let ((), peak) = crate::test_alloc::requested_peak_during(|| {
            finish_scanned_rebind(&mut pins, &mut input, &mut rebind, &reserve);
        });
        assert!(!peak.incomplete);
        let actual_modules = rebind
            .modules()
            .expect("the forward pair rebinds to structural readiness");
        assert_eq!(actual_modules, expected_modules);
        assert_eq!(rebind.skipped().unwrap(), expected_skips);
        // The cursor's own branch ran: same verified bind, same refusal text.
        let actual_entries = &actual_modules[0].scanned.tables[0].entries;
        assert!(
            actual_entries.iter().any(|entry| {
                entry.name == "C_GetFunctionList" && entry.file_offset == VERIFIED_OFFSET
            }),
            "the cursor binds the verified forward: {actual_entries:?}"
        );
        assert!(
            rebind.skipped().unwrap().iter().any(|skip| {
                skip.subject == "C_GetFunctionList"
                    && skip.reason.contains(UNVERIFIED_FORWARD_REFUSAL)
            }),
            "the cursor refuses the wrong offset: {:?}",
            rebind.skipped().unwrap()
        );
        assert!(
            actual_entries.iter().any(|entry| {
                entry.name == "C_GetInterface" && entry.file_offset == VERIFIED_OFFSET
            }),
            "the cursor binds the verified interface forward: {actual_entries:?}"
        );
        assert!(
            rebind.skipped().unwrap().iter().any(|skip| {
                skip.subject == "C_GetInterface"
                    && skip.reason.contains("C_GetInterface")
                    && skip.reason.contains("not attached")
            }),
            "the cursor refuses the misdirected interface forward: {:?}",
            rebind.skipped().unwrap()
        );
        assert!(
            rebind.skipped().unwrap().iter().any(|skip| {
                skip.subject == "C_GetInterfaceList"
                    && skip.reason.contains("C_GetInterfaceList")
                    && skip.reason.contains("not attached")
            }),
            "the cursor refuses the misdirected interface list: {:?}",
            rebind.skipped().unwrap()
        );
        // Byte accounting covers the new refusal suffix.
        assert!(
            rebind.required_bytes().unwrap() >= peak.peak_bytes.max(peak.realloc_overlap_bytes)
        );
        assert_eq!(
            pool.snapshot().charged_bytes,
            held + rebind.required_bytes().unwrap()
        );
        for _ in 0..4096 {
            if rebind.reclaim(Some(&mut pins), &reserve, 1).unwrap() == GraphStep::Ready {
                break;
            }
        }
        assert!(rebind.modules().is_none());
        for _ in 0..4096 {
            if pins
                .reclaim(Some(&source), &selection, &reserve, 1)
                .unwrap()
                == GraphStep::Ready
            {
                break;
            }
        }
        assert_eq!(pool.snapshot().charged_bytes, baseline);
    }

    #[test]
    fn scanned_rebind_cursor_keeps_claim_growth_paid() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        for exit in 0..3 {
            let (_dir, source, mut raw) = conservative_cursor_fixture();
            let entry = raw[0].tables[0].entries[0].clone();
            raw[0].tables[0]
                .entries
                .extend(std::iter::repeat_n(entry, 24));
            let pool = SemanticResourcePool::default();
            let reserve = pool.reserver();
            let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
            let baseline = pool.snapshot().charged_bytes;
            let mut pins = PinnedConservativeCursor::new();
            finish_conservative_copy(&source, &mut pins, &selection, &reserve);
            let pin_charge = pool.snapshot().charged_bytes;
            let view = raw[0].view;
            let old_capacity = pins
                .pinned()
                .unwrap()
                .view_claims(view)
                .unwrap()
                .pins
                .capacity();
            let (mut input, _) = retained_rebind_inputs(&pool, &raw, false);
            let mut rebind = ScannedRebindCursor::new();
            for _ in 0..4096 {
                assert_ne!(
                    pins.poll_scanned_rebind(
                        &mut input,
                        &mut rebind,
                        &reserve,
                        1,
                        &ClaimAuthority::All
                    )
                    .unwrap(),
                    GraphStep::Ready
                );
                if pins
                    .reference_rebind_claims_for_test(view)
                    .is_some_and(|claims| {
                        claims.pins.capacity() > old_capacity && !claims.targets.is_empty()
                    })
                {
                    break;
                }
            }
            assert!(input.is_none());
            assert!(
                pins.pinned().is_none(),
                "partial mutable claims are not a Ready output"
            );
            assert!(
                pins.reference_rebind_claims_for_test(view)
                    .unwrap()
                    .pins
                    .capacity()
                    > old_capacity
            );
            let claim_bytes = rebind.required_claim_bytes().unwrap();
            assert!(claim_bytes > 0);
            if exit == 2 {
                // This tests PAYMENT lifetime only, not a bounded abandonment
                // completion: that separate Engine/native obligation stays open.
                drop(rebind);
                assert_eq!(pool.snapshot().charged_bytes, pin_charge + claim_bytes);
                assert!(pins.pinned().is_none());
                assert!(
                    pins.reference_rebind_claims_for_test(view)
                        .unwrap()
                        .pins
                        .capacity()
                        > old_capacity
                );
                drop(pins);
                assert_eq!(pool.snapshot().charged_bytes, baseline);
                continue;
            }
            if exit == 1 {
                rebind.cancel();
                assert!(matches!(
                    pins.poll_scanned_rebind(
                        &mut input,
                        &mut rebind,
                        &reserve,
                        1,
                        &ClaimAuthority::All
                    ),
                    Err(GraphRefusal::Cancelled)
                ));
                assert!(pins.pinned().is_none());
            } else {
                finish_scanned_rebind(&mut pins, &mut input, &mut rebind, &reserve);
                assert!(rebind.modules().is_some());
            }
            for _ in 0..4096 {
                if rebind.reclaim(Some(&mut pins), &reserve, 1).unwrap() == GraphStep::Ready {
                    break;
                }
            }
            assert!(rebind.modules().is_none());
            drop(rebind);
            assert_eq!(pool.snapshot().charged_bytes, pin_charge + claim_bytes);
            assert!(
                pins.reference_rebind_claims_for_test(view)
                    .unwrap()
                    .pins
                    .capacity()
                    > old_capacity
            );
            for _ in 0..4096 {
                if pins
                    .reclaim(Some(&source), &selection, &reserve, 1)
                    .unwrap()
                    == GraphStep::Ready
                {
                    break;
                }
            }
            assert_eq!(pool.snapshot().charged_bytes, baseline);
        }

        // The module cursor can actually become the last export-slice owner.
        // Keep independent LIVE shares of the SAME Files so this setup does
        // not disguise a final FD close as pure per-credit export reclamation.
        let (_dir, mut source, raw) = conservative_cursor_fixture();
        let id = *source.by_id.keys().next().unwrap();
        source.by_id.get_mut(&id).unwrap().exports = Arc::from(vec![
            ("first retained module label".repeat(8), 1),
            ("second retained module label".repeat(16), 2),
            ("third retained module label".repeat(32), 3),
        ]);
        let file_guards: Vec<_> = source
            .by_id
            .values()
            .map(|entry| entry.file.clone())
            .collect();
        let pool = SemanticResourcePool::default();
        let reserve = pool.reserver();
        let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
        let baseline = pool.snapshot().charged_bytes;
        let mut pins = PinnedConservativeCursor::new();
        finish_conservative_copy(&source, &mut pins, &selection, &reserve);
        let (mut input, _) = retained_rebind_inputs(&pool, &raw[..1], false);
        let mut rebind = ScannedRebindCursor::new();
        finish_scanned_rebind(&mut pins, &mut input, &mut rebind, &reserve);
        assert_eq!(rebind.modules().unwrap().len(), 1);
        let alias = source.exports_for(id);
        drop(source);
        drop(pins);
        let mut refused = false;
        for _ in 0..4096 {
            match rebind.reclaim(None, &reserve, 1) {
                Err(GraphRefusal::Identity) => {
                    refused = true;
                    break;
                }
                Ok(step) => assert_ne!(step, GraphStep::Ready),
                Err(other) => panic!("unexpected last-owner refusal: {other:?}"),
            }
        }
        assert!(
            refused,
            "unknown shared exports retain their actual module owner and payment"
        );
        assert_eq!(alias.iter().filter(|(text, _)| !text.is_empty()).count(), 3);
        assert!(pool.snapshot().charged_bytes > baseline);
        let weak = Arc::downgrade(&alias);
        drop(alias);
        assert!(matches!(
            rebind.reclaim(None, &reserve, 1),
            Err(GraphRefusal::Identity)
        ));
        drop(weak);
        let mut prior = 3usize;
        for _ in 0..4096 {
            let step = rebind.reclaim(None, &reserve, 1).unwrap();
            let left = rebind
                .reference_pending_exports_for_test(id)
                .map_or(0, |exports| {
                    exports.iter().filter(|(text, _)| !text.is_empty()).count()
                });
            assert!(prior.saturating_sub(left) <= 1);
            prior = left;
            if step == GraphStep::Ready {
                break;
            }
        }
        assert_eq!(prior, 0);
        assert_eq!(pool.snapshot().charged_bytes, baseline);
        for file in &file_guards {
            // SAFETY: read-only check of each retained actual descriptor.
            assert!(unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) } >= 0);
        }
    }

    #[test]
    fn scanned_rebind_cursor_refuses_changed_inputs_and_short_pool() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        let (_dir, source, raw) = conservative_cursor_fixture();
        let pool = SemanticResourcePool::default();
        let reserve = pool.reserver();
        let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
        let mut pins = PinnedConservativeCursor::new();
        finish_conservative_copy(&source, &mut pins, &selection, &reserve);
        let (mut short, _) = retained_rebind_inputs(&pool, &raw, true);
        let pointer = short.as_ref().unwrap().originals_for_test().as_ptr();
        let before = pins.pinned().unwrap().clone();
        let mut invalid = ScannedRebindCursor::new();
        let mut refused = false;
        for _ in 0..4096 {
            match pins.poll_scanned_rebind(
                &mut short,
                &mut invalid,
                &reserve,
                1,
                &ClaimAuthority::All,
            ) {
                Err(GraphRefusal::Identity) => {
                    refused = true;
                    break;
                }
                Ok(step) => assert_ne!(step, GraphStep::Ready),
                Err(other) => panic!("unexpected input-backing refusal: {other:?}"),
            }
        }
        assert!(refused);
        assert!(invalid.required_input_bytes().unwrap() > 1);
        assert_eq!(
            short.as_ref().unwrap().originals_for_test().as_ptr(),
            pointer
        );
        assert_conservative_value(&before, pins.pinned().unwrap());
        for _ in 0..4096 {
            if invalid.reclaim(Some(&mut pins), &reserve, 1).unwrap() == GraphStep::Ready {
                break;
            }
        }
        drop(invalid);
        let original = short.take().unwrap();
        let (rows, lease) = original.into_originals();
        assert_eq!(rows.as_ptr(), pointer);
        assert!(reserve.covers(&lease, 1));
        drop(rows);
        drop(lease);

        let (mut input, _) = retained_rebind_inputs(&pool, &raw, false);
        let mut rebind = ScannedRebindCursor::new();
        pins.poll_scanned_rebind(&mut input, &mut rebind, &reserve, 1, &ClaimAuthority::All)
            .unwrap();
        assert!(input.is_some());
        // Equal-valued pins from the SAME original source remain a different
        // private candidate allocation. They cannot take this cursor/input.
        let mut foreign_pins = PinnedConservativeCursor::new();
        finish_conservative_copy(&source, &mut foreign_pins, &selection, &reserve);
        let held = pool.snapshot().charged_bytes;
        assert!(matches!(
            foreign_pins.poll_scanned_rebind(
                &mut input,
                &mut rebind,
                &reserve,
                1,
                &ClaimAuthority::All
            ),
            Err(GraphRefusal::Identity)
        ));
        assert!(input.is_some());
        assert_eq!(pool.snapshot().charged_bytes, held);
        assert_conservative_value(&before, foreign_pins.pinned().unwrap());
        drop(foreign_pins);
        let pointer = input.as_ref().unwrap().originals_for_test().as_ptr();
        let (rows, lease) = input.take().unwrap().into_originals();
        input = Some(RetainedScannedInputs::from_reserved_originals(rows, lease).unwrap());
        assert_eq!(
            input.as_ref().unwrap().originals_for_test().as_ptr(),
            pointer
        );
        assert!(
            matches!(
                pins.poll_scanned_rebind(
                    &mut input,
                    &mut rebind,
                    &reserve,
                    1,
                    &ClaimAuthority::All
                ),
                Err(GraphRefusal::Identity)
            ),
            "consuming/re-wrapping the SAME allocation cannot inherit an earlier sizing cursor"
        );
        for _ in 0..4096 {
            if rebind.reclaim(Some(&mut pins), &reserve, 1).unwrap() == GraphStep::Ready {
                break;
            }
        }
        drop(rebind);
        let mut rebind = ScannedRebindCursor::new();
        let before_rebind = pool.snapshot().charged_bytes;
        let other = SemanticResourcePool::default();
        let (foreign, allocations, bytes) = crate::test_alloc::count_allocs_during(|| {
            pins.poll_scanned_rebind(
                &mut input,
                &mut rebind,
                &other.reserver(),
                1,
                &ClaimAuthority::All,
            )
        });
        assert!(matches!(foreign, Err(GraphRefusal::Identity)));
        assert_eq!((allocations, bytes), (0, 0));
        assert!(input.is_some());
        assert_eq!(pool.snapshot().charged_bytes, before_rebind);
        for _ in 0..4096 {
            if rebind.required_bytes().is_some() {
                break;
            }
            assert_ne!(
                pins.poll_scanned_rebind(
                    &mut input,
                    &mut rebind,
                    &reserve,
                    1,
                    &ClaimAuthority::All
                )
                .unwrap(),
                GraphStep::Ready
            );
        }
        let required = rebind.required_bytes().unwrap();
        assert!(required > 1);
        pool.reference_set_limit(before_rebind.checked_add(required).unwrap() - 1);
        let mut refused = false;
        for _ in 0..4096 {
            match pins.poll_scanned_rebind(
                &mut input,
                &mut rebind,
                &reserve,
                1,
                &ClaimAuthority::All,
            ) {
                Err(GraphRefusal::Storage(_)) => {
                    refused = true;
                    break;
                }
                Ok(step) => assert_ne!(step, GraphStep::Ready),
                Err(other) => panic!("unexpected output/claim refusal: {other:?}"),
            }
        }
        assert!(refused);
        assert!(
            input.is_some(),
            "precharge refusal takes no original and resets no claims"
        );
        assert_conservative_value(&before, pins.pinned().unwrap());
        pool.reference_set_limit(before_rebind.checked_add(required).unwrap());
        finish_scanned_rebind(&mut pins, &mut input, &mut rebind, &reserve);
        assert!(input.is_none());
        assert_eq!(pool.snapshot().charged_bytes, before_rebind + required);
        assert!(rebind.modules().is_some());
    }

    #[test]
    fn scanned_rebind_cursor_moves_retained_pin_prefix_over_credits() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        for cancel in [false, true] {
            let (_dir, mut source, raw) = conservative_cursor_fixture();
            let repeated: Vec<_> = std::iter::repeat_n(raw[0].clone(), 64).collect();
            assert!(bind_scanned_modules(&repeated, &mut source).1.is_empty());
            let view = raw[0].view;
            let expected_prefix = source.view_claims(view).unwrap().pins.clone();
            assert!(expected_prefix.len() > 64);
            let pool = SemanticResourcePool::default();
            let reserve = pool.reserver();
            let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
            let baseline = pool.snapshot().charged_bytes;
            let (mut input, _) = retained_rebind_inputs(&pool, &raw[..1], false);
            let mut pins = PinnedConservativeCursor::new();
            let mut rebind = ScannedRebindCursor::new();
            let mut observed_growth = false;
            let mut released_original = false;
            let ((), peak) = crate::test_alloc::requested_peak_during(|| {
                finish_conservative_copy(&source, &mut pins, &selection, &reserve);
                let old_capacity = pins
                    .pinned()
                    .unwrap()
                    .view_claims(view)
                    .unwrap()
                    .pins
                    .capacity();
                let old_bytes = old_capacity * std::mem::size_of::<PinnedObjectId>();
                let mut previous = 0usize;
                for _ in 0..4096 {
                    let before = crate::test_alloc::armed_requested_snapshot();
                    let step = pins
                        .poll_scanned_rebind(
                            &mut input,
                            &mut rebind,
                            &reserve,
                            1,
                            &ClaimAuthority::All,
                        )
                        .unwrap();
                    let after = crate::test_alloc::armed_requested_snapshot();
                    let actual = &pins.reference_rebind_claims_for_test(view).unwrap().pins;
                    if !observed_growth && actual.capacity() > old_capacity {
                        observed_growth = true;
                        assert!(
                            actual.len() <= 1,
                            "a populated pin prefix cannot move in its allocation credit"
                        );
                        let new_bytes = actual.capacity() * std::mem::size_of::<PinnedObjectId>();
                        assert!(
                            after.live_bytes >= before.live_bytes + new_bytes,
                            "the old actual pin allocation remains held alongside fresh backing"
                        );
                        previous = actual.len();
                    } else if observed_growth && previous < expected_prefix.len() {
                        assert!(
                            actual.len() <= previous + 1,
                            "work1 moves at most one original pin claim"
                        );
                        previous = actual.len();
                    }
                    if observed_growth {
                        let prefix = actual.len().min(expected_prefix.len());
                        assert_eq!(&actual[..prefix], &expected_prefix[..prefix]);
                        if actual.len() >= expected_prefix.len()
                            && before.live_bytes.saturating_sub(after.live_bytes) >= old_bytes
                        {
                            released_original = true;
                        }
                    }

                    if cancel
                        && observed_growth
                        && !actual.is_empty()
                        && actual.len() < expected_prefix.len()
                    {
                        let current = &pins.reference_rebind_claims_for_test(view).unwrap().pins;
                        let custody = (current.as_ptr(), current.len(), current.capacity());
                        let held = pool.snapshot();
                        let allocated = crate::test_alloc::armed_requested_snapshot();
                        let pending = (
                            input.is_none(),
                            pins.pinned().is_none(),
                            rebind.modules().is_none(),
                        );
                        assert_eq!(pending, (true, true, true));
                        assert!(matches!(
                            rebind.reclaim(None, &reserve, 1),
                            Err(GraphRefusal::Identity)
                        ));
                        let current = &pins.reference_rebind_claims_for_test(view).unwrap().pins;
                        assert_eq!(
                            (current.as_ptr(), current.len(), current.capacity()),
                            custody
                        );
                        assert_eq!(&current[..], &expected_prefix[..current.len()]);
                        assert_eq!(pool.snapshot(), held);
                        assert_eq!(crate::test_alloc::armed_requested_snapshot(), allocated);
                        // Normal binding still advances: ownerless refusal did not switch the
                        // original live transfer into its reclaim phase.
                        assert_eq!(
                            pins.poll_scanned_rebind(
                                &mut input,
                                &mut rebind,
                                &reserve,
                                1,
                                &ClaimAuthority::All
                            )
                            .unwrap(),
                            GraphStep::Advanced
                        );
                        let current = &pins.reference_rebind_claims_for_test(view).unwrap().pins;
                        assert!(!current.is_empty() && current.len() < expected_prefix.len());
                        assert_eq!(&current[..], &expected_prefix[..current.len()]);
                        let custody = (current.as_ptr(), current.len(), current.capacity());
                        rebind.cancel();
                        let held = pool.snapshot();
                        let allocated = crate::test_alloc::armed_requested_snapshot();
                        assert!(matches!(
                            rebind.reclaim(None, &reserve, 1),
                            Err(GraphRefusal::Identity)
                        ));
                        let current = &pins.reference_rebind_claims_for_test(view).unwrap().pins;
                        assert_eq!(
                            (current.as_ptr(), current.len(), current.capacity()),
                            custody
                        );
                        assert_eq!(&current[..], &expected_prefix[..current.len()]);
                        assert_eq!(
                            (
                                input.is_none(),
                                pins.pinned().is_none(),
                                rebind.modules().is_none()
                            ),
                            pending
                        );
                        assert_eq!(pool.snapshot(), held);
                        assert_eq!(crate::test_alloc::armed_requested_snapshot(), allocated);
                        assert!(matches!(
                            pins.poll_scanned_rebind(
                                &mut input,
                                &mut rebind,
                                &reserve,
                                1,
                                &ClaimAuthority::All
                            ),
                            Err(GraphRefusal::Cancelled)
                        ));
                        break;
                    }
                    if step == GraphStep::Ready {
                        break;
                    }
                }
                assert!(observed_growth);
                if cancel {
                    assert!(rebind.modules().is_none());
                } else {
                    assert!(released_original);
                    assert!(rebind.modules().is_some());
                }
                for _ in 0..4096 {
                    let before = crate::test_alloc::armed_requested_snapshot();
                    let step = rebind.reclaim(Some(&mut pins), &reserve, 1).unwrap();
                    let after = crate::test_alloc::armed_requested_snapshot();
                    assert!(
                        before.live_blocks.saturating_sub(after.live_blocks) <= 1,
                        "work1 cancellation cannot destroy a populated original suffix"
                    );
                    if before.live_bytes.saturating_sub(after.live_bytes) >= old_bytes {
                        released_original = true;
                    }
                    if step == GraphStep::Ready {
                        break;
                    }
                }
                assert!(released_original);
                for _ in 0..4096 {
                    if pins
                        .reclaim(Some(&source), &selection, &reserve, 1)
                        .unwrap()
                        == GraphStep::Ready
                    {
                        break;
                    }
                }
            });
            assert!(!peak.incomplete);
            assert_eq!(peak.live_bytes, 0);
            assert_eq!(peak.live_blocks, 0);
            assert_eq!(pool.snapshot().charged_bytes, baseline);
        }
    }

    #[test]
    fn scanned_rebind_cursor_moves_original_skip_prefix_over_credits() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        for cancel in [false, true] {
            let (_dir, mut source, raw) = conservative_cursor_fixture();
            source.reject_key(raw[2].key);
            let mut negative = raw[0].clone();
            negative.tables[0].entries.clear();
            for ordinal in 0..64 {
                let mut entry = raw[0].tables[0].entries[0].clone();
                entry.object = raw[2].key;
                entry.object_path = format!(
                    "{}/unused-{ordinal}/../provider-2.so",
                    Path::new(&raw[2].path).parent().unwrap().display()
                );
                negative.tables[0].entries.push(entry);
            }
            // These are original, actual ordinary-binder negative records, with
            // distinct owned path reasons; no scalar debt or readiness is seeded.
            let (mut bound, skipped) = bind_scanned_modules(&[negative], &mut source);
            assert_eq!(skipped.len(), 64);
            let mut original = bound.remove(0).scanned;
            let expected_prefix = original.tables[0].unpinned.clone();
            assert_eq!(expected_prefix.len(), 64);
            let mut entry = raw[0].tables[0].entries[0].clone();
            entry.object = raw[2].key;
            entry.object_path = raw[2].path.clone();
            original.tables[0].entries.push(entry);
            let originals = [original];
            let pool = SemanticResourcePool::default();
            let reserve = pool.reserver();
            let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
            let baseline = pool.snapshot().charged_bytes;
            // Establish the retained-request envelope with the existing allocator
            // oracle, then admit a same-shape actual copy BEFORE its allocation.
            let (prepared, _) = retained_rebind_inputs(&pool, &originals, false);
            let (prepared_rows, storage) = prepared.unwrap().into_originals();
            drop(prepared_rows);
            let mut pins = PinnedConservativeCursor::new();
            let mut rebind = ScannedRebindCursor::new();
            let mut observed_growth = false;
            let mut released_original = false;
            let ((), peak) = crate::test_alloc::requested_peak_during(|| {
                let rows = originals.to_vec();
                let mut input =
                    Some(RetainedScannedInputs::from_reserved_originals(rows, storage).unwrap());
                finish_conservative_copy(&source, &mut pins, &selection, &reserve);
                let old_capacity = input.as_ref().unwrap().originals_for_test()[0].tables[0]
                    .unpinned
                    .capacity();
                assert_eq!(
                    old_capacity,
                    expected_prefix.len(),
                    "the actual owned clone has a tight prefix"
                );
                let old_bytes = old_capacity * std::mem::size_of::<Skipped>();
                let mut previous = 0usize;
                for _ in 0..4096 {
                    let before = crate::test_alloc::armed_requested_snapshot();
                    let step = pins
                        .poll_scanned_rebind(
                            &mut input,
                            &mut rebind,
                            &reserve,
                            1,
                            &ClaimAuthority::All,
                        )
                        .unwrap();
                    let after = crate::test_alloc::armed_requested_snapshot();
                    if let Some((capacity, actual)) = rebind.reference_current_unpinned_for_test() {
                        if !observed_growth && capacity > old_capacity {
                            observed_growth = true;
                            assert!(
                                actual.len() <= 1,
                                "allocation cannot copy the complete original skip prefix"
                            );
                            assert!(
                                after.live_bytes
                                    >= before.live_bytes
                                        + capacity * std::mem::size_of::<Skipped>(),
                                "old and fresh actual skip buffers overlap until prefix transfer finishes"
                            );
                            previous = actual.len();
                        } else if observed_growth && previous < expected_prefix.len() {
                            assert!(
                                actual.len() <= previous + 1,
                                "work1 moves at most one original skip record"
                            );
                            previous = actual.len();
                        }
                        if observed_growth {
                            let prefix = actual.len().min(expected_prefix.len());
                            assert_eq!(&actual[..prefix], &expected_prefix[..prefix]);
                            if actual.len() >= expected_prefix.len()
                                && before.live_bytes.saturating_sub(after.live_bytes) >= old_bytes
                            {
                                released_original = true;
                            }
                        }

                        if cancel
                            && observed_growth
                            && !actual.is_empty()
                            && actual.len() < expected_prefix.len()
                        {
                            let (capacity, current) =
                                rebind.reference_current_unpinned_for_test().unwrap();
                            let custody = (current.as_ptr(), current.len(), capacity);
                            let held = pool.snapshot();
                            let allocated = crate::test_alloc::armed_requested_snapshot();
                            let pending = (
                                input.is_none(),
                                pins.pinned().is_none(),
                                rebind.modules().is_none(),
                            );
                            assert_eq!(pending, (true, true, true));
                            assert!(matches!(
                                rebind.reclaim(None, &reserve, 1),
                                Err(GraphRefusal::Identity)
                            ));
                            let (capacity, current) =
                                rebind.reference_current_unpinned_for_test().unwrap();
                            assert_eq!((current.as_ptr(), current.len(), capacity), custody);
                            assert_eq!(current, &expected_prefix[..current.len()]);
                            assert_eq!(pool.snapshot(), held);
                            assert_eq!(crate::test_alloc::armed_requested_snapshot(), allocated);
                            // Normal binding still advances: ownerless refusal did not switch the
                            // original live transfer into its reclaim phase.
                            assert_eq!(
                                pins.poll_scanned_rebind(
                                    &mut input,
                                    &mut rebind,
                                    &reserve,
                                    1,
                                    &ClaimAuthority::All
                                )
                                .unwrap(),
                                GraphStep::Advanced
                            );
                            let (capacity, current) =
                                rebind.reference_current_unpinned_for_test().unwrap();
                            assert!(!current.is_empty() && current.len() < expected_prefix.len());
                            assert_eq!(current, &expected_prefix[..current.len()]);
                            let custody = (current.as_ptr(), current.len(), capacity);
                            rebind.cancel();
                            let held = pool.snapshot();
                            let allocated = crate::test_alloc::armed_requested_snapshot();
                            assert!(matches!(
                                rebind.reclaim(None, &reserve, 1),
                                Err(GraphRefusal::Identity)
                            ));
                            let (capacity, current) =
                                rebind.reference_current_unpinned_for_test().unwrap();
                            assert_eq!((current.as_ptr(), current.len(), capacity), custody);
                            assert_eq!(current, &expected_prefix[..current.len()]);
                            assert_eq!(
                                (
                                    input.is_none(),
                                    pins.pinned().is_none(),
                                    rebind.modules().is_none()
                                ),
                                pending
                            );
                            assert_eq!(pool.snapshot(), held);
                            assert_eq!(crate::test_alloc::armed_requested_snapshot(), allocated);
                            assert!(matches!(
                                pins.poll_scanned_rebind(
                                    &mut input,
                                    &mut rebind,
                                    &reserve,
                                    1,
                                    &ClaimAuthority::All
                                ),
                                Err(GraphRefusal::Cancelled)
                            ));
                            break;
                        }
                    }
                    if step == GraphStep::Ready {
                        break;
                    }
                }
                assert!(observed_growth);
                if !cancel {
                    assert!(released_original);
                    let module = &rebind.modules().unwrap()[0];
                    assert_eq!(
                        &module.scanned.tables[0].unpinned[..64],
                        expected_prefix.as_slice()
                    );
                    assert_eq!(module.scanned.tables[0].unpinned.len(), 65);
                    assert_eq!(rebind.skipped().unwrap().len(), 1);
                } else {
                    assert!(rebind.modules().is_none());
                }
                for _ in 0..4096 {
                    let before = crate::test_alloc::armed_requested_snapshot();
                    let step = rebind.reclaim(Some(&mut pins), &reserve, 1).unwrap();
                    let after = crate::test_alloc::armed_requested_snapshot();
                    assert!(
                        before.live_blocks.saturating_sub(after.live_blocks) <= 1,
                        "work1 cancellation cannot destroy a populated original suffix"
                    );
                    if before.live_bytes.saturating_sub(after.live_bytes) >= old_bytes {
                        released_original = true;
                    }
                    if step == GraphStep::Ready {
                        break;
                    }
                }
                assert!(released_original);
                for _ in 0..4096 {
                    if pins
                        .reclaim(Some(&source), &selection, &reserve, 1)
                        .unwrap()
                        == GraphStep::Ready
                    {
                        break;
                    }
                }
            });
            assert!(!peak.incomplete);
            assert_eq!(peak.live_bytes, 0);
            assert_eq!(peak.live_blocks, 0);
            assert_eq!(pool.snapshot().charged_bytes, baseline);
        }
    }

    fn drive_pins_installed_reclaim(
        cursor: &mut PinnedConservativeCursor,
        live: &PinnedObjects,
        selection: &ConservativePinSelection,
        handoff: &mut RetiredFileHandoff,
        reserve: &crate::semantics_edge::resources::SemanticResourceReserver,
    ) -> Result<(), GraphRefusal> {
        for _ in 0..4096 {
            match cursor.reclaim_installed(live, selection, handoff, reserve, 1) {
                Ok(GraphStep::Ready) => return Ok(()),
                Ok(_) => {}
                Err(error) => return Err(error),
            }
        }
        panic!("installed pins reclaim must finish over bounded credits");
    }

    fn drive_rebind_installed_reclaim(
        rebind: &mut ScannedRebindCursor,
        pins: &mut PinnedConservativeCursor,
        live: &PinnedObjects,
        handoff: &mut RetiredFileHandoff,
        reserve: &crate::semantics_edge::resources::SemanticResourceReserver,
    ) -> Result<(), GraphRefusal> {
        for _ in 0..4096 {
            match rebind.reclaim_installed(pins, live, handoff, reserve, 1) {
                Ok(GraphStep::Ready) => return Ok(()),
                Ok(_) => {}
                Err(error) => return Err(error),
            }
        }
        panic!("installed rebind reclaim must finish over bounded credits");
    }

    #[test]
    fn conservative_install_sink_keeps_leases_until_old_canonical_reclaimed() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        let (_dir, source, _) = conservative_cursor_fixture();
        let pool = SemanticResourcePool::default();
        let reserve = pool.reserver();
        let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
        let baseline = pool.snapshot().charged_bytes;
        let mut cursor = PinnedConservativeCursor::new();
        finish_conservative_copy(&source, &mut cursor, &selection, &reserve);
        let expected = source.clone();
        let before_install = pool.snapshot().charged_bytes;
        assert!(before_install > baseline);
        let mut canonical = source;
        let installed = cursor.install_ready(&mut canonical);
        assert!(
            installed.is_ok(),
            "install_ready accepts a Ready copy with no loan: {installed:?}"
        );
        let backing = installed.unwrap();
        // The swap moved leases; it refunded nothing.
        assert_eq!(pool.snapshot().charged_bytes, before_install);
        assert_conservative_value(&expected, &canonical);
        // The cursor now holds the old canonical.
        let old = cursor.installed_output_for_test();
        assert!(old.is_some(), "installed cursor retains the old canonical");
        assert_conservative_value(&expected, old.unwrap());
        assert_eq!(cursor.installed_state_for_test(), (true, true));
        assert!(cursor.pinned().is_none());
        assert!(cursor.loaned_output().is_none());
        // Nothing is retired, so every old file is live-aliased and the
        // handoff stays empty while the old canonical is reclaimed.
        assert_eq!(
            cursor.retired_entry_count(),
            None,
            "installed cursor answers no pre-install count"
        );
        let handoff = RetiredFileHandoff::reserve(0, &reserve);
        assert!(handoff.is_ok(), "empty handoff reserves: {handoff:?}");
        let mut handoff = handoff.unwrap();
        let handoff_bytes = RetiredFileHandoff::bytes(0);
        assert_eq!(
            pool.snapshot().charged_bytes,
            before_install + handoff_bytes
        );
        let outcome = drive_pins_installed_reclaim(
            &mut cursor,
            &canonical,
            &selection,
            &mut handoff,
            &reserve,
        );
        assert!(
            outcome.is_ok(),
            "old canonical reclaims against live: {outcome:?}"
        );
        // Leases stay charged through reclaim; only the backing drop refunds.
        assert_eq!(
            pool.snapshot().charged_bytes,
            before_install + handoff_bytes
        );
        assert_eq!(handoff.len_for_test(), 0);
        assert_eq!(cursor.installed_state_for_test(), (false, true));
        drop(handoff);
        assert_eq!(pool.snapshot().charged_bytes, before_install);
        drop(canonical);
        drop(backing);
        assert_eq!(pool.snapshot().charged_bytes, baseline);
    }

    #[test]
    fn conservative_install_sink_refuses_unready_cursor() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        let (_dir, source, raw) = conservative_cursor_fixture();
        let pool = SemanticResourcePool::default();
        let reserve = pool.reserver();
        let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
        let baseline = pool.snapshot().charged_bytes;
        let mut canonical = source.clone();
        // Fresh and mid-copy pins cursors are not Ready.
        let mut fresh = PinnedConservativeCursor::new();
        assert!(matches!(
            fresh.install_ready(&mut canonical),
            Err(GraphRefusal::Identity)
        ));
        assert_eq!(pool.snapshot().charged_bytes, baseline);
        let mut partial = PinnedConservativeCursor::new();
        assert_ne!(
            source
                .poll_conservative_copy(&mut partial, &selection, &reserve, 1)
                .unwrap(),
            GraphStep::Ready
        );
        assert!(matches!(
            partial.install_ready(&mut canonical),
            Err(GraphRefusal::Identity)
        ));
        // A refusal consumes nothing: the same cursor still installs at Ready.
        finish_conservative_copy(&source, &mut partial, &selection, &reserve);
        let held = pool.snapshot().charged_bytes;
        let installed = partial.install_ready(&mut canonical);
        assert!(
            installed.is_ok(),
            "refused cursor installs at Ready: {installed:?}"
        );
        let backing = installed.unwrap();
        assert_eq!(pool.snapshot().charged_bytes, held);
        drop(canonical);
        drop(backing);
        assert_eq!(pool.snapshot().charged_bytes, baseline);
        // A reclaimed pins cursor reports Cancelled, not Identity.
        let mut spent = PinnedConservativeCursor::new();
        finish_conservative_copy(&source, &mut spent, &selection, &reserve);
        for _ in 0..4096 {
            if spent
                .reclaim(Some(&source), &selection, &reserve, 1)
                .unwrap()
                == GraphStep::Ready
            {
                break;
            }
        }
        let mut canonical = source.clone();
        assert!(matches!(
            spent.install_ready(&mut canonical),
            Err(GraphRefusal::Cancelled)
        ));
        assert_eq!(pool.snapshot().charged_bytes, baseline);
        // An aborted pins cursor (rebind cancelled mid-bind, loan released).
        let (mut input, _) = retained_rebind_inputs(&pool, &raw, false);
        let mut pins = PinnedConservativeCursor::new();
        finish_conservative_copy(&source, &mut pins, &selection, &reserve);
        let mut aborted = ScannedRebindCursor::new();
        for _ in 0..4096 {
            if input.is_none() {
                break;
            }
            pins.poll_scanned_rebind(&mut input, &mut aborted, &reserve, 1, &ClaimAuthority::All)
                .unwrap();
        }
        assert!(input.is_none(), "admit takes the input before cancel");
        aborted.cancel();
        for _ in 0..4096 {
            if aborted.reclaim(Some(&mut pins), &reserve, 1).unwrap() == GraphStep::Ready {
                break;
            }
        }
        assert!(matches!(
            pins.install_ready(&mut canonical),
            Err(GraphRefusal::Cancelled)
        ));
        drop(aborted);
        drop(pins);
        // Rebind sink: fresh, mid-bind and cancelled refuse without charging.
        let (mut input2, _) = retained_rebind_inputs(&pool, &raw, false);
        let mut pins2 = PinnedConservativeCursor::new();
        finish_conservative_copy(&source, &mut pins2, &selection, &reserve);
        let mut rebind = ScannedRebindCursor::new();
        let mut modules = Vec::new();
        let charged = pool.snapshot().charged_bytes;
        assert!(matches!(
            rebind.install_ready(&mut modules),
            Err(GraphRefusal::Identity)
        ));
        assert_eq!(pool.snapshot().charged_bytes, charged);
        pins2
            .poll_scanned_rebind(&mut input2, &mut rebind, &reserve, 1, &ClaimAuthority::All)
            .unwrap();
        let charged = pool.snapshot().charged_bytes;
        assert!(matches!(
            rebind.install_ready(&mut modules),
            Err(GraphRefusal::Identity)
        ));
        assert_eq!(pool.snapshot().charged_bytes, charged);
        rebind.cancel();
        assert!(matches!(
            rebind.install_ready(&mut modules),
            Err(GraphRefusal::Cancelled)
        ));
        assert_eq!(pool.snapshot().charged_bytes, charged);
        // A reclaimed rebind reports Cancelled.
        let (mut input3, _) = retained_rebind_inputs(&pool, &raw, false);
        let mut pins3 = PinnedConservativeCursor::new();
        finish_conservative_copy(&source, &mut pins3, &selection, &reserve);
        let mut done = ScannedRebindCursor::new();
        finish_scanned_rebind(&mut pins3, &mut input3, &mut done, &reserve);
        for _ in 0..4096 {
            if done.reclaim(Some(&mut pins3), &reserve, 1).unwrap() == GraphStep::Ready {
                break;
            }
        }
        let charged = pool.snapshot().charged_bytes;
        assert!(matches!(
            done.install_ready(&mut modules),
            Err(GraphRefusal::Cancelled)
        ));
        assert_eq!(pool.snapshot().charged_bytes, charged);
        drop(done);
        drop(pins3);
        drop(input3);
        // A Ready rebind installs, moving its payment into the backing.
        let (mut input4, _) = retained_rebind_inputs(&pool, &raw, false);
        let mut pins4 = PinnedConservativeCursor::new();
        finish_conservative_copy(&source, &mut pins4, &selection, &reserve);
        let mut ready = ScannedRebindCursor::new();
        finish_scanned_rebind(&mut pins4, &mut input4, &mut ready, &reserve);
        assert!(input4.is_none());
        let held = pool.snapshot().charged_bytes;
        let installed = ready.install_ready(&mut modules);
        assert!(installed.is_ok(), "Ready rebind installs: {installed:?}");
        let backing = installed.unwrap();
        assert_eq!(pool.snapshot().charged_bytes, held);
        assert!(!modules.is_empty(), "installed modules reach the canonical");
        drop(modules);
        drop(ready);
        drop(pins4);
        drop(backing);
    }

    #[test]
    fn conservative_installed_reclaim_hands_off_absent_files_and_releases_live_aliases() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        let (_dir, source, _) = conservative_cursor_fixture();
        let pool = SemanticResourcePool::default();
        let reserve = pool.reserver();
        let selection = conservative_selection(
            &pool,
            BTreeSet::from([ProcessViewId(2), ProcessViewId(3)]),
            BTreeSet::new(),
        );
        let id_for = |provider: &str| {
            source
                .by_id
                .iter()
                .find(|(_, entry)| entry.path.contains(provider))
                .map(|(id, _)| *id)
                .unwrap()
        };
        let id_a = id_for("provider-0");
        let id_r1 = id_for("provider-1");
        let id_r2 = id_for("provider-2");
        // Sanity: A is claimed by surviving view 1; R ids only by retired views.
        let surviving: BTreeSet<PinnedObjectId> = source
            .ownership
            .iter()
            .filter(|(view, _)| **view == ProcessViewId(1))
            .flat_map(|(_, claims)| {
                claims
                    .tables
                    .iter()
                    .chain(claims.pins.iter())
                    .copied()
                    .chain(claims.targets.iter().map(|(id, _)| *id))
            })
            .collect();
        assert!(surviving.contains(&id_a));
        assert!(!surviving.contains(&id_r1) && !surviving.contains(&id_r2));
        let retired_claims: BTreeSet<PinnedObjectId> = source
            .ownership
            .iter()
            .filter(|(view, _)| **view != ProcessViewId(1))
            .flat_map(|(_, claims)| {
                claims
                    .tables
                    .iter()
                    .chain(claims.pins.iter())
                    .copied()
                    .chain(claims.targets.iter().map(|(id, _)| *id))
            })
            .collect();
        let weak_a = Arc::downgrade(source.by_id.get(&id_a).unwrap().file.arc());
        let weak_r1 = Arc::downgrade(source.by_id.get(&id_r1).unwrap().file.arc());
        let weak_r2 = Arc::downgrade(source.by_id.get(&id_r2).unwrap().file.arc());
        let fd_a = source.by_id.get(&id_a).unwrap().file.as_raw_fd();
        let fd_r1 = source.by_id.get(&id_r1).unwrap().file.as_raw_fd();
        let fd_r2 = source.by_id.get(&id_r2).unwrap().file.as_raw_fd();
        let mut cursor = PinnedConservativeCursor::new();
        finish_conservative_copy(&source, &mut cursor, &selection, &reserve);
        {
            let copy = cursor.pinned().unwrap();
            assert!(!copy.by_id.contains_key(&id_r1) && !copy.by_id.contains_key(&id_r2));
            assert!(copy.by_id.contains_key(&id_a));
        }
        // Handoff capacity: removed plus rejected ids of this copy.
        let count = cursor.retired_entry_count();
        assert_eq!(
            count,
            Some(retired_claims.len()),
            "retired count covers every removed claim"
        );
        let handoff = RetiredFileHandoff::reserve(count.unwrap(), &reserve);
        assert!(handoff.is_ok(), "handoff reserves: {handoff:?}");
        let mut handoff = handoff.unwrap();
        let mut canonical = source;
        let installed = cursor.install_ready(&mut canonical);
        assert!(installed.is_ok(), "Ready copy installs: {installed:?}");
        let backing = installed.unwrap();
        assert!(canonical.by_id.contains_key(&id_a));
        assert!(!canonical.by_id.contains_key(&id_r1));
        assert!(!canonical.by_id.contains_key(&id_r2));
        let outcome = drive_pins_installed_reclaim(
            &mut cursor,
            &canonical,
            &selection,
            &mut handoff,
            &reserve,
        );
        assert!(
            outcome.is_ok(),
            "installed reclaim hands off absent files: {outcome:?}"
        );
        // Kept entry: the old share dropped under the live alias.
        assert_eq!(
            weak_a.strong_count(),
            1,
            "live canonical holds the only A share"
        );
        // SAFETY: read-only checks of retained descriptors.
        assert!(unsafe { libc::fcntl(fd_a, libc::F_GETFD) } >= 0);
        // Retired entries: alive in the handoff, FDs still open.
        assert_eq!(handoff.len_for_test(), 2);
        for (weak, fd) in [(&weak_r1, fd_r1), (&weak_r2, fd_r2)] {
            assert!(
                weak.upgrade().is_some(),
                "retired file stays open in the handoff"
            );
            assert!(unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0);
        }
        // Lane-style close: one file per call until the chain is empty.
        let mut calls = 0;
        loop {
            calls += 1;
            if handoff.close_some(1) {
                break;
            }
            assert!(calls < 8, "bounded handoff close");
        }
        assert_eq!(calls, 2, "two files close in two single-file calls");
        assert!(weak_r1.upgrade().is_none() && weak_r2.upgrade().is_none());
        drop(canonical);
        drop(backing);
        drop(handoff);
    }

    #[test]
    fn scanned_installed_reclaim_drains_absent_exports_elementwise() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        let (_dir, mut source, modules) = conservative_cursor_fixture();
        // Retire view 3: provider-2's module is absent from the live output.
        let id_r = source
            .by_id
            .iter()
            .find(|(_, entry)| entry.path.contains("provider-2"))
            .map(|(id, _)| *id)
            .unwrap();
        // Old-canonical modules bind first, cloning this exclusive slice...
        source.by_id.get_mut(&id_r).unwrap().exports = Arc::from(vec![
            ("retired-first-export".repeat(8), 11),
            ("retired-second-export".repeat(16), 22),
            ("retired-third-export".repeat(32), 33),
        ]);
        let mut old_pins = source.clone();
        old_pins.reset_derived_claims();
        let (old_modules, _) = bind_scanned_modules(&modules, &mut old_pins);
        drop(old_pins);
        assert!(old_modules.iter().any(|module| module.object == id_r));
        // ...then the live pins move on, leaving the module the last owner.
        source.by_id.get_mut(&id_r).unwrap().exports =
            Arc::from(vec![("live-successor-export".into(), 44)]);
        let bound_exports = old_modules
            .iter()
            .find(|module| module.object == id_r)
            .unwrap()
            .exports
            .clone();
        assert_eq!(
            Arc::strong_count(&bound_exports),
            2,
            "old module plus this probe hold the only shares"
        );
        drop(bound_exports);
        let pool = SemanticResourcePool::default();
        let reserve = pool.reserver();
        let selection =
            conservative_selection(&pool, BTreeSet::from([ProcessViewId(3)]), BTreeSet::new());
        let mut pins = PinnedConservativeCursor::new();
        finish_conservative_copy(&source, &mut pins, &selection, &reserve);
        assert!(!pins.pinned().unwrap().by_id.contains_key(&id_r));
        // Surviving rows only (retired view excluded, like the Engine filter).
        let rows: Vec<ScannedModule> = modules
            .iter()
            .filter(|module| module.view != ProcessViewId(3))
            .cloned()
            .collect();
        assert_eq!(rows.len(), 3);
        let (mut input, _) = retained_rebind_inputs(&pool, &rows, false);
        let mut rebind = ScannedRebindCursor::new();
        finish_scanned_rebind(&mut pins, &mut input, &mut rebind, &reserve);
        assert!(input.is_none());
        let count = pins.retired_entry_count();
        assert_eq!(count, Some(1), "one retired claim bounds the handoff");
        let handoff = RetiredFileHandoff::reserve(count.unwrap(), &reserve);
        assert!(handoff.is_ok(), "handoff reserves: {handoff:?}");
        let mut handoff = handoff.unwrap();
        let mut canonical = source;
        let mut canonical_modules = old_modules;
        let pins_installed = pins.install_ready(&mut canonical);
        assert!(
            pins_installed.is_ok(),
            "loaned pins install: {pins_installed:?}"
        );
        let pins_backing = pins_installed.unwrap();
        let rebind_installed = rebind.install_ready(&mut canonical_modules);
        assert!(
            rebind_installed.is_ok(),
            "bound rebind installs: {rebind_installed:?}"
        );
        let modules_backing = rebind_installed.unwrap();
        // The retired module's exclusive slice drains one element per credit.
        let mut prior = 3usize;
        let mut done = false;
        let mut error = None;
        for _ in 0..4096 {
            match rebind.reclaim_installed(&mut pins, &canonical, &mut handoff, &reserve, 1) {
                Ok(GraphStep::Ready) => {
                    done = true;
                    break;
                }
                Ok(_) => {}
                Err(refused) => {
                    error = Some(refused);
                    break;
                }
            }
            let left = rebind
                .reference_pending_exports_for_test(id_r)
                .map_or(0, |exports| {
                    exports.iter().filter(|(text, _)| !text.is_empty()).count()
                });
            assert!(
                prior.saturating_sub(left) <= 1,
                "one credit drains at most one export"
            );
            prior = left;
        }
        assert!(
            error.is_none(),
            "installed rebind reclaim refused: {error:?}"
        );
        assert!(done, "installed rebind reclaim reaches Ready");
        assert_eq!(prior, 0, "exclusive slice fully drained");
        assert_eq!(
            handoff.len_for_test(),
            0,
            "module exports never enter the file handoff"
        );
        assert_eq!(pins.installed_state_for_test(), (true, true));
        // The retired file still hands off through the pins step.
        let outcome =
            drive_pins_installed_reclaim(&mut pins, &canonical, &selection, &mut handoff, &reserve);
        assert!(
            outcome.is_ok(),
            "installed pins reclaim hands off the file: {outcome:?}"
        );
        assert_eq!(handoff.len_for_test(), 1);
        drop(canonical);
        drop(canonical_modules);
        drop(pins_backing);
        drop(modules_backing);
        drop(handoff);
    }

    #[test]
    fn conservative_installed_reclaim_refuses_replaced_live_canonical() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        let (_dir, source, _) = conservative_cursor_fixture();
        let pool = SemanticResourcePool::default();
        let reserve = pool.reserver();
        let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
        let mut cursor = PinnedConservativeCursor::new();
        finish_conservative_copy(&source, &mut cursor, &selection, &reserve);
        // A non-installed cursor refuses installed reclaim outright.
        let handoff = RetiredFileHandoff::reserve(0, &reserve);
        assert!(handoff.is_ok(), "empty handoff reserves: {handoff:?}");
        let mut handoff = handoff.unwrap();
        assert!(matches!(
            cursor.reclaim_installed(&source, &selection, &mut handoff, &reserve, 1),
            Err(GraphRefusal::Identity)
        ));
        let mut canonical = source;
        let installed = cursor.install_ready(&mut canonical);
        assert!(installed.is_ok(), "Ready copy installs: {installed:?}");
        let backing = installed.unwrap();
        // One credit against the true live canonical advances.
        assert_eq!(
            cursor
                .reclaim_installed(&canonical, &selection, &mut handoff, &reserve, 1)
                .unwrap(),
            GraphStep::Advanced
        );
        // A replaced live canonical (fresh copy identity) refuses.
        let replaced = canonical.clone();
        assert!(matches!(
            cursor.reclaim_installed(&replaced, &selection, &mut handoff, &reserve, 1),
            Err(GraphRefusal::Identity)
        ));
        // The refusal kept every owner: resume against the true live.
        let outcome = drive_pins_installed_reclaim(
            &mut cursor,
            &canonical,
            &selection,
            &mut handoff,
            &reserve,
        );
        assert!(
            outcome.is_ok(),
            "reclaim resumes after refusal: {outcome:?}"
        );
        drop(canonical);
        drop(replaced);
        drop(backing);
        drop(handoff);
    }

    /// One joint-graph round at the identity seam: copy, rebind, install both
    /// into the canonical, then rebind reclaim before pins reclaim. Returns
    /// the round's backings, the post-install charge, and the round-local
    /// selection and handoff charges for exact baseline accounting.
    fn run_graph_round(
        pool: &crate::semantics_edge::resources::SemanticResourcePool,
        canonical: &mut PinnedObjects,
        canonical_modules: &mut Vec<ReconciledModule>,
        rows: &[ScannedModule],
        retired: BTreeSet<ProcessViewId>,
        rejected: BTreeSet<ObjectKey>,
        round: u32,
    ) -> (
        InstalledPinsBacking,
        InstalledModulesBacking,
        usize,
        usize,
        usize,
    ) {
        let reserve = pool.reserver();
        let selection_bytes =
            ConservativePinSelection::storage_bound(retired.len(), rejected.len()).unwrap();
        let selection = conservative_selection(pool, retired.clone(), rejected.clone());
        assert_eq!(
            selection.retired(),
            &retired,
            "round {round}: selection keeps retired views"
        );
        assert_eq!(
            selection.rejected(),
            &rejected,
            "round {round}: selection keeps rejected keys"
        );
        let mut pins = PinnedConservativeCursor::new();
        finish_conservative_copy(canonical, &mut pins, &selection, &reserve);
        let (mut input, _) = retained_rebind_inputs(pool, rows, false);
        let mut rebind = ScannedRebindCursor::new();
        finish_scanned_rebind(&mut pins, &mut input, &mut rebind, &reserve);
        assert!(input.is_none(), "round {round}: rebind takes its input");
        let count = pins.retired_entry_count();
        assert!(
            count.is_some(),
            "round {round}: loaned copy answers a retired count"
        );
        let handoff_bytes = RetiredFileHandoff::bytes(count.unwrap());
        let handoff = RetiredFileHandoff::reserve(count.unwrap(), &reserve);
        assert!(
            handoff.is_ok(),
            "round {round}: handoff reserves: {handoff:?}"
        );
        let mut handoff = handoff.unwrap();
        let pins_installed = pins.install_ready(canonical);
        assert!(
            pins_installed.is_ok(),
            "round {round}: loaned pins install: {pins_installed:?}"
        );
        let pins_backing = pins_installed.unwrap();
        let rebind_installed = rebind.install_ready(canonical_modules);
        assert!(
            rebind_installed.is_ok(),
            "round {round}: bound rebind installs: {rebind_installed:?}"
        );
        let modules_backing = rebind_installed.unwrap();
        let installed_charge = pool.snapshot().charged_bytes;
        // Order: pins reclaim while the loan is outstanding refuses.
        assert!(
            matches!(
                pins.reclaim_installed(canonical, &selection, &mut handoff, &reserve, 1),
                Err(GraphRefusal::Identity)
            ),
            "round {round}: pins reclaim refuses while the loan is held"
        );
        let outcome = drive_rebind_installed_reclaim(
            &mut rebind,
            &mut pins,
            canonical,
            &mut handoff,
            &reserve,
        );
        assert!(
            outcome.is_ok(),
            "round {round}: rebind reclaim releases the loan: {outcome:?}"
        );
        assert_eq!(
            pins.installed_state_for_test(),
            (true, true),
            "round {round}: loan released, phase stays Installed"
        );
        let outcome =
            drive_pins_installed_reclaim(&mut pins, canonical, &selection, &mut handoff, &reserve);
        assert!(
            outcome.is_ok(),
            "round {round}: pins reclaim hands off retired files: {outcome:?}"
        );
        // Lane-style close, then release every round-local owner.
        let mut calls = 0;
        loop {
            calls += 1;
            if handoff.close_some(256) {
                break;
            }
            assert!(calls < 64, "round {round}: bounded handoff close");
        }
        drop(handoff);
        drop(selection);
        drop(pins);
        drop(rebind);
        (
            pins_backing,
            modules_backing,
            installed_charge,
            selection_bytes,
            handoff_bytes,
        )
    }

    #[test]
    fn conservative_graph_install_and_reclaim_returns_pool_to_baseline() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        let (_dir, source, modules) = conservative_cursor_fixture();
        let pool = SemanticResourcePool::default();
        let baseline = pool.snapshot().charged_bytes;
        // Round-0 canonical: all rows bound against the pristine pins.
        let mut canonical = source;
        let mut pins0 = canonical.clone();
        pins0.reset_derived_claims();
        let (canonical_modules_init, skips0) = bind_scanned_modules(&modules, &mut pins0);
        assert!(skips0.is_empty(), "pristine rows all bind: {skips0:?}");
        drop(pins0);
        let mut canonical_modules = canonical_modules_init;
        // Round 1: retire view 1, reject view 2's key.
        let rows1: Vec<ScannedModule> = modules
            .iter()
            .filter(|module| module.view != ProcessViewId(1) && module.key != modules[1].key)
            .cloned()
            .collect();
        assert_eq!(rows1.len(), 2);
        let (pins_backing1, modules_backing1, installed1, sel1, ho1) = run_graph_round(
            &pool,
            &mut canonical,
            &mut canonical_modules,
            &rows1,
            BTreeSet::from([ProcessViewId(1)]),
            BTreeSet::from([modules[1].key]),
            1,
        );
        // Round 1 kept nothing but the live canonical's own leases.
        assert_eq!(pool.snapshot().charged_bytes, installed1 - sel1 - ho1);
        assert!(!canonical.ownership.contains_key(&ProcessViewId(1)));
        // Exact fit for one graph above the live canonical.
        let live1 = pool.snapshot().charged_bytes - baseline;
        let peak1 = pool.snapshot().peak_charged_bytes;
        pool.reference_set_limit(pool.snapshot().charged_bytes + (peak1 - baseline));
        // Round 2: retire view 2 (cumulative filter).
        let rows2: Vec<ScannedModule> = modules
            .iter()
            .filter(|module| {
                module.view != ProcessViewId(1)
                    && module.view != ProcessViewId(2)
                    && module.key != modules[1].key
            })
            .cloned()
            .collect();
        assert_eq!(rows2.len(), 1);
        let (pins_backing2, modules_backing2, installed2, sel2, ho2) = run_graph_round(
            &pool,
            &mut canonical,
            &mut canonical_modules,
            &rows2,
            BTreeSet::from([ProcessViewId(2)]),
            BTreeSet::new(),
            2,
        );
        drop(pins_backing1);
        drop(modules_backing1);
        // Round 2 kept nothing but the new live canonical's own leases.
        assert_eq!(
            pool.snapshot().charged_bytes,
            installed2 - sel2 - ho2 - live1
        );
        assert!(!canonical.ownership.contains_key(&ProcessViewId(2)));
        assert!(canonical.ownership.contains_key(&ProcessViewId(3)));
        // Tidy: live canonical released while still paid, then the bill.
        drop(canonical);
        drop(canonical_modules);
        drop(pins_backing2);
        drop(modules_backing2);
        assert_eq!(pool.snapshot().charged_bytes, baseline);
    }

    #[test]
    fn loaned_output_is_some_only_while_rebinding() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        let (_dir, source, raw) = conservative_cursor_fixture();
        let pool = SemanticResourcePool::default();
        let reserve = pool.reserver();
        let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
        let mut pins = PinnedConservativeCursor::new();
        assert!(pins.loaned_output().is_none(), "New loans nothing");
        assert_ne!(
            source
                .poll_conservative_copy(&mut pins, &selection, &reserve, 1)
                .unwrap(),
            GraphStep::Ready
        );
        assert!(pins.loaned_output().is_none(), "mid-copy loans nothing");
        finish_conservative_copy(&source, &mut pins, &selection, &reserve);
        assert!(pins.pinned().is_some());
        assert!(
            pins.loaned_output().is_none(),
            "Ready without a loan loans nothing"
        );
        let expected = pins.pinned().unwrap().clone();
        let (mut input, _) = retained_rebind_inputs(&pool, &raw, false);
        let mut rebind = ScannedRebindCursor::new();
        // Drive to admit (input taken) without finishing.
        for _ in 0..4096 {
            if input.is_none() {
                break;
            }
            assert_ne!(
                pins.poll_scanned_rebind(
                    &mut input,
                    &mut rebind,
                    &reserve,
                    1,
                    &ClaimAuthority::All
                )
                .unwrap(),
                GraphStep::Ready
            );
        }
        assert!(input.is_none(), "admit takes the input");
        assert!(pins.pinned().is_none(), "mid-bind hides the partial output");
        assert!(
            pins.loaned_output().is_some(),
            "admit exposes the loaned output"
        );
        // One more bind credit keeps the loan visible.
        assert_ne!(
            pins.poll_scanned_rebind(&mut input, &mut rebind, &reserve, 1, &ClaimAuthority::All)
                .unwrap(),
            GraphStep::Ready
        );
        assert!(
            pins.loaned_output().is_some(),
            "mid-bind keeps the loan visible"
        );
        finish_scanned_rebind(&mut pins, &mut input, &mut rebind, &reserve);
        assert!(rebind.modules().is_some());
        assert!(
            pins.pinned().is_some(),
            "completed bind keeps the Ready borrow"
        );
        let loaned = pins.loaned_output();
        assert!(loaned.is_some(), "completed bind still holds the loan");
        let mut bound = expected.clone();
        bound.reset_derived_claims();
        let (oracle_modules, _) = bind_scanned_modules(&raw, &mut bound);
        assert_conservative_value(&bound, loaned.unwrap());
        assert_eq!(rebind.modules().unwrap(), &oracle_modules);
        // Release the loan: the output is no longer loaned.
        for _ in 0..4096 {
            if rebind.reclaim(Some(&mut pins), &reserve, 1).unwrap() == GraphStep::Ready {
                break;
            }
        }
        assert!(
            pins.pinned().is_some(),
            "released loan restores the Ready borrow"
        );
        assert!(
            pins.loaned_output().is_none(),
            "released loan loans nothing"
        );
        // Install: neither borrow answers.
        let mut canonical = source.clone();
        let installed = pins.install_ready(&mut canonical);
        assert!(installed.is_ok(), "released pins install: {installed:?}");
        let backing = installed.unwrap();
        assert!(pins.pinned().is_none());
        assert!(
            pins.loaned_output().is_none(),
            "installed output is not a loan"
        );
        drop(canonical);
        drop(backing);
    }

    #[test]
    fn conservative_installed_reclaim_refuses_full_handoff_with_storage() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        let (_dir, source, _) = conservative_cursor_fixture();
        let pool = SemanticResourcePool::default();
        let reserve = pool.reserver();
        let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
        let mut cursor = PinnedConservativeCursor::new();
        finish_conservative_copy(&source, &mut cursor, &selection, &reserve);
        let mut canonical = source;
        let installed = cursor.install_ready(&mut canonical);
        assert!(installed.is_ok(), "Ready copy installs: {installed:?}");
        let backing = installed.unwrap();
        // Zero reserved slots: any absent file overflows the handoff.
        let handoff = RetiredFileHandoff::reserve(0, &reserve);
        assert!(handoff.is_ok(), "empty handoff reserves: {handoff:?}");
        let mut handoff = handoff.unwrap();
        // Forge the live canonical: same value identity, a stranger file at
        // the first entry, so the old share has no live alias to drop under.
        let id = *canonical.by_id.keys().next().unwrap();
        let fd = canonical.by_id.get(&id).unwrap().file.as_raw_fd();
        let stranger = canonical.by_id.values().nth(1).unwrap().file.clone();
        assert!(!canonical.by_id.get(&id).unwrap().file.ptr_eq(&stranger));
        canonical.by_id.get_mut(&id).unwrap().file = stranger;
        assert!(matches!(
            drive_pins_installed_reclaim(
                &mut cursor,
                &canonical,
                &selection,
                &mut handoff,
                &reserve
            ),
            Err(GraphRefusal::Storage(_))
        ));
        // The refusal kept every owner: nothing was dropped or pushed.
        assert_eq!(handoff.len_for_test(), 0);
        assert_eq!(cursor.installed_state_for_test(), (true, true));
        assert_eq!(
            cursor.retained_reclaim_file_for_test(id),
            Some((4, Some(fd)))
        );
        drop(canonical);
        drop(backing);
        drop(handoff);
    }

    #[test]
    fn scanned_input_measure_matches_cursor_input_accounting() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        let (_dir, source, raw) = conservative_cursor_fixture();
        let pool = SemanticResourcePool::default();
        let reserve = pool.reserver();
        let selection = conservative_selection(&pool, BTreeSet::new(), BTreeSet::new());
        let mut pins = PinnedConservativeCursor::new();
        finish_conservative_copy(&source, &mut pins, &selection, &reserve);
        let (mut input, _) = retained_rebind_inputs(&pool, &raw, false);
        // Direct unit: one group or element per step, true at module end.
        let capacity = input.as_ref().unwrap().original_capacity_for_test();
        let mut measure = ScannedInputMeasure::new(capacity).unwrap();
        assert!(measure.bytes() > 0, "seeded Vec envelope is positive");
        let mut steps = 0usize;
        for module in input.as_ref().unwrap().originals_for_test() {
            let mut module_steps = 0usize;
            loop {
                steps += 1;
                module_steps += 1;
                assert!(module_steps < 4096, "bounded steps per module");
                if measure.step(module).unwrap() {
                    break;
                }
            }
            assert!(
                module_steps >= 4,
                "header, exports, interfaces, tables measured"
            );
        }
        assert!(steps > raw.len());
        let total = measure.bytes();
        // The cursor charges exactly the same input total for the same rows.
        let mut rebind = ScannedRebindCursor::new();
        finish_scanned_rebind(&mut pins, &mut input, &mut rebind, &reserve);
        let required = rebind.required_input_bytes();
        assert!(
            required.is_some(),
            "bound rebind answers an input requirement"
        );
        assert_eq!(
            required.unwrap(),
            total,
            "cursor input accounting matches the standalone measure"
        );
    }

    #[test]
    fn scanned_input_measure_charges_the_operator_module_hint() {
        use crate::discovery::scan::ScannedModule;
        use std::os::unix::ffi::OsStrExt as _;
        let key = overlay(9);
        let plain = module(key);
        let mut named = module(key);
        named.module_hint = Some(PathBuf::from("/opt/operator/provider.so"));
        let measured = |source: &ScannedModule| {
            let mut measure = ScannedInputMeasure::new(1).unwrap();
            for _ in 0..4096 {
                if measure.step(source).unwrap() {
                    return measure.bytes();
                }
            }
            panic!("the tiny module must measure over finite steps");
        };
        let plain_bytes = measured(&plain);
        let named_bytes = measured(&named);
        let hint_len = named
            .module_hint
            .as_ref()
            .unwrap()
            .as_os_str()
            .as_bytes()
            .len();
        let expected = hint_len
            .checked_add(crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING)
            .unwrap();
        assert_eq!(
            named_bytes - plain_bytes,
            expected,
            "the hint bytes are reserved with the row"
        );
    }

    #[test]
    fn conservative_tree_bound_covers_std_btree_allocations() {
        fn tight_nodes(entries: usize) -> usize {
            if entries == 0 {
                0
            } else {
                1 + (entries - 1) / 5
            }
        }
        fn expected_bytes<K, V>(entries: usize) -> usize {
            fn align8(bytes: usize) -> usize {
                (bytes + 7) & !7
            }
            let node = 16
                + align8(std::mem::size_of::<K>() * 11)
                + align8(std::mem::size_of::<V>() * 11)
                + 12 * 8
                + crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING;
            tight_nodes(entries) * node
        }
        fn ascending(n: usize) -> Vec<u64> {
            (0..n as u64).collect()
        }
        fn descending(n: usize) -> Vec<u64> {
            (0..n as u64).rev().collect()
        }
        fn xorshifted(n: usize) -> Vec<u64> {
            let mut keys: Vec<u64> = (0..n as u64).collect();
            let mut state = 0x9E3779B97F4A7C15u64;
            for i in (1..n).rev() {
                state ^= state >> 12;
                state ^= state << 25;
                state ^= state >> 27;
                let j = (state.wrapping_mul(0x2545F4914F6CDD1D) >> 32) as usize % (i + 1);
                keys.swap(i, j);
            }
            keys
        }
        fn check_cover<K: Ord, V>(
            entries: usize,
            order: &[u64],
            mut key: impl FnMut(u64) -> K,
            mut value: impl FnMut(u64) -> V,
        ) {
            let bound = conservative_pin_tree_bytes::<K, V>(entries)
                .expect("tight bound fits for the test sizes");
            assert_eq!(
                bound,
                expected_bytes::<K, V>(entries),
                "tight node count for {entries} entries"
            );
            let (map, peak) = crate::test_alloc::requested_peak_during(|| {
                let mut map = std::collections::BTreeMap::new();
                for k in order {
                    map.insert(key(*k), value(*k));
                }
                map
            });
            assert_eq!(map.len(), entries, "all test keys inserted");
            assert!(!peak.incomplete, "allocation probe stayed complete");
            assert_eq!(peak.failed_requests, 0, "no failed test allocations");
            if entries == 0 {
                assert_eq!(peak.live_blocks, 0, "empty map allocates nothing");
            } else {
                assert!(peak.live_blocks > 0, "nonempty map retains nodes");
                assert!(peak.peak_bytes > 0, "nonempty map requests bytes");
            }
            let need = peak
                .peak_bytes
                .max(peak.live_bytes)
                .max(peak.realloc_overlap_bytes);
            assert!(
                bound >= need,
                "bound {bound} covers heap {need} for {entries} entries"
            );
            drop(map);
        }
        fn check_half_removed<K: Ord, V>(
            entries: usize,
            mut key: impl FnMut(u64) -> K,
            mut value: impl FnMut(u64) -> V,
        ) {
            let remaining = entries / 2;
            let full = conservative_pin_tree_bytes::<K, V>(entries)
                .expect("tight bound fits for the test sizes");
            assert_eq!(
                full,
                expected_bytes::<K, V>(entries),
                "tight node count for {entries} entries"
            );
            let rest = conservative_pin_tree_bytes::<K, V>(remaining)
                .expect("tight bound fits for the test sizes");
            assert_eq!(
                rest,
                expected_bytes::<K, V>(remaining),
                "tight node count for {remaining} entries"
            );
            let (map, peak) = crate::test_alloc::requested_peak_during(|| {
                let mut map = std::collections::BTreeMap::new();
                for k in 0..entries as u64 {
                    map.insert(key(k), value(k));
                }
                for k in (0..entries as u64).filter(|k| k % 2 == 0) {
                    map.remove(&key(k));
                }
                map
            });
            assert_eq!(map.len(), remaining, "half the test keys removed");
            assert!(!peak.incomplete, "allocation probe stayed complete");
            assert_eq!(peak.failed_requests, 0, "no failed test allocations");
            assert!(
                full >= peak.peak_bytes.max(peak.realloc_overlap_bytes),
                "full bound {full} covers insertion peak {}",
                peak.peak_bytes.max(peak.realloc_overlap_bytes),
            );
            assert!(
                rest >= peak.live_bytes,
                "remaining bound {rest} covers live {}",
                peak.live_bytes,
            );
            drop(map);
        }
        for entries in [0, 1, 5, 11, 12, 64, 4096] {
            for order in [ascending(entries), descending(entries), xorshifted(entries)] {
                check_cover::<u64, u64>(entries, &order, |k| k, |k| k.wrapping_mul(3));
                check_cover::<u64, ()>(entries, &order, |k| k, |_| ());
                check_cover::<u64, [u64; 16]>(entries, &order, |k| k, |k| [k; 16]);
                check_cover::<[u64; 4], [u64; 4]>(entries, &order, |k| [k, 0, 1, 2], |k| [k; 4]);
            }
            if entries >= 2 {
                check_half_removed::<u64, u64>(entries, |k| k, |k| k);
                check_half_removed::<u64, ()>(entries, |k| k, |_| ());
                check_half_removed::<u64, [u64; 16]>(entries, |k| k, |k| [k; 16]);
                check_half_removed::<[u64; 4], [u64; 4]>(entries, |k| [k, 0, 1, 2], |k| [k; 4]);
            }
        }
        #[repr(align(16))]
        struct OverAligned;
        assert!(
            conservative_pin_tree_bytes::<OverAligned, u64>(1).is_none(),
            "over-aligned keys refuse"
        );
        assert!(
            conservative_pin_tree_bytes::<u64, OverAligned>(1).is_none(),
            "over-aligned values refuse"
        );
        assert!(
            conservative_pin_tree_bytes::<u64, u64>(usize::MAX).is_none(),
            "huge maps refuse instead of wrapping"
        );
    }

    #[test]
    fn conservative_installed_reclaim_releases_session_shared_exports() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        // A Session-held clone of retired exports is released by dropping our
        // share; reclaim completes and the holder keeps its data.
        {
            let (_dir, mut source, _) = conservative_cursor_fixture();
            let pool = SemanticResourcePool::default();
            let reserve = pool.reserver();
            let selection = conservative_selection(
                &pool,
                BTreeSet::from([ProcessViewId(2), ProcessViewId(3)]),
                BTreeSet::new(),
            );
            let id_for = |provider: &str| {
                source
                    .by_id
                    .iter()
                    .find(|(_, entry)| entry.path.contains(provider))
                    .map(|(id, _)| *id)
                    .unwrap()
            };
            let id_r1 = id_for("provider-1");
            let id_r2 = id_for("provider-2");
            source.by_id.get_mut(&id_r1).unwrap().exports = Arc::from(vec![
                ("session-shared-r1-first".repeat(8), 11),
                ("session-shared-r1-second".repeat(8), 22),
            ]);
            source.by_id.get_mut(&id_r2).unwrap().exports =
                Arc::from(vec![("session-shared-r2-only".repeat(16), 33)]);
            let outside_r1 = source.by_id.get(&id_r1).unwrap().exports.clone();
            let outside_r2 = source.by_id.get(&id_r2).unwrap().exports.clone();
            assert_eq!(
                Arc::strong_count(&outside_r1),
                2,
                "old entry plus the Session holder"
            );
            assert_eq!(
                Arc::strong_count(&outside_r2),
                2,
                "old entry plus the Session holder"
            );
            let mut cursor = PinnedConservativeCursor::new();
            finish_conservative_copy(&source, &mut cursor, &selection, &reserve);
            let count = cursor.retired_entry_count().unwrap();
            let mut handoff = RetiredFileHandoff::reserve(count, &reserve).unwrap();
            let mut canonical = source;
            let backing = cursor.install_ready(&mut canonical).unwrap();
            let outcome = drive_pins_installed_reclaim(
                &mut cursor,
                &canonical,
                &selection,
                &mut handoff,
                &reserve,
            );
            assert!(outcome.is_ok(), "shared exports release: {outcome:?}");
            assert_eq!(handoff.len_for_test(), 2, "files hand off, exports do not");
            assert_eq!(Arc::strong_count(&outside_r1), 1);
            assert_eq!(Arc::strong_count(&outside_r2), 1);
            assert_eq!(outside_r1.len(), 2);
            assert!(outside_r1.iter().all(|(text, _)| !text.is_empty()));
            assert!(outside_r1[0].0.starts_with("session-shared-r1-first"));
            assert_eq!(outside_r2.len(), 1);
            assert!(outside_r2[0].0.starts_with("session-shared-r2-only"));
            drop(canonical);
            drop(backing);
            drop(handoff);
        }
        // An unknown Weak still refuses; dropping it lets the exclusive drain
        // finish.
        {
            let (_dir, mut source, _) = conservative_cursor_fixture();
            let pool = SemanticResourcePool::default();
            let reserve = pool.reserver();
            let selection = conservative_selection(
                &pool,
                BTreeSet::from([ProcessViewId(2), ProcessViewId(3)]),
                BTreeSet::new(),
            );
            let id_r1 = source
                .by_id
                .iter()
                .find(|(_, entry)| entry.path.contains("provider-1"))
                .map(|(id, _)| *id)
                .unwrap();
            source.by_id.get_mut(&id_r1).unwrap().exports =
                Arc::from(vec![("weak-guarded-export".repeat(8), 1)]);
            let mut cursor = PinnedConservativeCursor::new();
            finish_conservative_copy(&source, &mut cursor, &selection, &reserve);
            let count = cursor.retired_entry_count().unwrap();
            let mut handoff = RetiredFileHandoff::reserve(count, &reserve).unwrap();
            let mut canonical = source;
            let backing = cursor.install_ready(&mut canonical).unwrap();
            let weak = Arc::downgrade(
                &cursor
                    .installed_output_for_test()
                    .unwrap()
                    .by_id
                    .get(&id_r1)
                    .unwrap()
                    .exports,
            );
            let refused = drive_pins_installed_reclaim(
                &mut cursor,
                &canonical,
                &selection,
                &mut handoff,
                &reserve,
            );
            assert!(matches!(refused, Err(GraphRefusal::Identity)));
            assert_eq!(handoff.len_for_test(), 1);
            assert!(weak.upgrade().is_some(), "refused exports keep their data");
            drop(weak);
            let outcome = drive_pins_installed_reclaim(
                &mut cursor,
                &canonical,
                &selection,
                &mut handoff,
                &reserve,
            );
            assert!(
                outcome.is_ok(),
                "drain finishes after Weak drops: {outcome:?}"
            );
            assert_eq!(handoff.len_for_test(), 2);
            drop(canonical);
            drop(backing);
            drop(handoff);
        }
    }

    #[test]
    fn scanned_installed_reclaim_releases_session_shared_exports() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        // A Session-held clone of a retired module's exports is released by
        // dropping our share; reclaim completes and the holder keeps its data.
        {
            let (_dir, mut source, modules) = conservative_cursor_fixture();
            let id_r = source
                .by_id
                .iter()
                .find(|(_, entry)| entry.path.contains("provider-2"))
                .map(|(id, _)| *id)
                .unwrap();
            source.by_id.get_mut(&id_r).unwrap().exports = Arc::from(vec![
                ("session-shared-module-first".repeat(8), 11),
                ("session-shared-module-second".repeat(16), 22),
                ("session-shared-module-third".repeat(32), 33),
            ]);
            let mut old_pins = source.clone();
            old_pins.reset_derived_claims();
            let (old_modules, _) = bind_scanned_modules(&modules, &mut old_pins);
            drop(old_pins);
            assert!(old_modules.iter().any(|module| module.object == id_r));
            source.by_id.get_mut(&id_r).unwrap().exports =
                Arc::from(vec![("live-successor-export".into(), 44)]);
            let outside = old_modules
                .iter()
                .find(|module| module.object == id_r)
                .unwrap()
                .exports
                .clone();
            assert_eq!(
                Arc::strong_count(&outside),
                2,
                "old module plus the Session holder"
            );
            let pool = SemanticResourcePool::default();
            let reserve = pool.reserver();
            let selection =
                conservative_selection(&pool, BTreeSet::from([ProcessViewId(3)]), BTreeSet::new());
            let mut pins = PinnedConservativeCursor::new();
            finish_conservative_copy(&source, &mut pins, &selection, &reserve);
            assert!(!pins.pinned().unwrap().by_id.contains_key(&id_r));
            let rows: Vec<ScannedModule> = modules
                .iter()
                .filter(|module| module.view != ProcessViewId(3))
                .cloned()
                .collect();
            assert_eq!(rows.len(), 3);
            let (mut input, _) = retained_rebind_inputs(&pool, &rows, false);
            let mut rebind = ScannedRebindCursor::new();
            finish_scanned_rebind(&mut pins, &mut input, &mut rebind, &reserve);
            assert!(input.is_none());
            let count = pins.retired_entry_count();
            assert_eq!(count, Some(1), "one retired claim bounds the handoff");
            let mut handoff = RetiredFileHandoff::reserve(count.unwrap(), &reserve).unwrap();
            let mut canonical = source;
            let mut canonical_modules = old_modules;
            let pins_backing = pins.install_ready(&mut canonical).unwrap();
            let modules_backing = rebind.install_ready(&mut canonical_modules).unwrap();
            let outcome = drive_rebind_installed_reclaim(
                &mut rebind,
                &mut pins,
                &canonical,
                &mut handoff,
                &reserve,
            );
            assert!(
                outcome.is_ok(),
                "shared module exports release: {outcome:?}"
            );
            assert_eq!(
                handoff.len_for_test(),
                0,
                "module exports never enter the file handoff"
            );
            assert_eq!(pins.installed_state_for_test(), (true, true));
            assert_eq!(Arc::strong_count(&outside), 1);
            assert_eq!(outside.len(), 3);
            assert!(outside.iter().all(|(text, _)| !text.is_empty()));
            assert!(outside[0].0.starts_with("session-shared-module-first"));
            let outcome = drive_pins_installed_reclaim(
                &mut pins,
                &canonical,
                &selection,
                &mut handoff,
                &reserve,
            );
            assert!(outcome.is_ok(), "retired file still hands off: {outcome:?}");
            assert_eq!(handoff.len_for_test(), 1);
            drop(canonical);
            drop(canonical_modules);
            drop(pins_backing);
            drop(modules_backing);
            drop(handoff);
        }
        // An unknown Weak still refuses; dropping it lets the exclusive drain
        // finish.
        {
            let (_dir, mut source, modules) = conservative_cursor_fixture();
            let id_r = source
                .by_id
                .iter()
                .find(|(_, entry)| entry.path.contains("provider-2"))
                .map(|(id, _)| *id)
                .unwrap();
            source.by_id.get_mut(&id_r).unwrap().exports = Arc::from(vec![
                ("weak-guarded-module-first".repeat(8), 11),
                ("weak-guarded-module-second".repeat(8), 22),
            ]);
            let mut old_pins = source.clone();
            old_pins.reset_derived_claims();
            let (old_modules, _) = bind_scanned_modules(&modules, &mut old_pins);
            drop(old_pins);
            source.by_id.get_mut(&id_r).unwrap().exports =
                Arc::from(vec![("live-successor-export".into(), 44)]);
            let probe = old_modules
                .iter()
                .find(|module| module.object == id_r)
                .unwrap()
                .exports
                .clone();
            assert_eq!(Arc::strong_count(&probe), 2);
            drop(probe);
            let weak = Arc::downgrade(
                &old_modules
                    .iter()
                    .find(|module| module.object == id_r)
                    .unwrap()
                    .exports,
            );
            let pool = SemanticResourcePool::default();
            let reserve = pool.reserver();
            let selection =
                conservative_selection(&pool, BTreeSet::from([ProcessViewId(3)]), BTreeSet::new());
            let mut pins = PinnedConservativeCursor::new();
            finish_conservative_copy(&source, &mut pins, &selection, &reserve);
            let rows: Vec<ScannedModule> = modules
                .iter()
                .filter(|module| module.view != ProcessViewId(3))
                .cloned()
                .collect();
            let (mut input, _) = retained_rebind_inputs(&pool, &rows, false);
            let mut rebind = ScannedRebindCursor::new();
            finish_scanned_rebind(&mut pins, &mut input, &mut rebind, &reserve);
            let count = pins.retired_entry_count().unwrap();
            let mut handoff = RetiredFileHandoff::reserve(count, &reserve).unwrap();
            let mut canonical = source;
            let mut canonical_modules = old_modules;
            let pins_backing = pins.install_ready(&mut canonical).unwrap();
            let modules_backing = rebind.install_ready(&mut canonical_modules).unwrap();
            let refused = drive_rebind_installed_reclaim(
                &mut rebind,
                &mut pins,
                &canonical,
                &mut handoff,
                &reserve,
            );
            assert!(matches!(refused, Err(GraphRefusal::Identity)));
            assert_eq!(handoff.len_for_test(), 0);
            assert!(weak.upgrade().is_some(), "refused exports keep their data");
            drop(weak);
            let outcome = drive_rebind_installed_reclaim(
                &mut rebind,
                &mut pins,
                &canonical,
                &mut handoff,
                &reserve,
            );
            assert!(
                outcome.is_ok(),
                "drain finishes after Weak drops: {outcome:?}"
            );
            assert_eq!(handoff.len_for_test(), 0);
            let outcome = drive_pins_installed_reclaim(
                &mut pins,
                &canonical,
                &selection,
                &mut handoff,
                &reserve,
            );
            assert!(outcome.is_ok(), "retired file still hands off: {outcome:?}");
            assert_eq!(handoff.len_for_test(), 1);
            drop(canonical);
            drop(canonical_modules);
            drop(pins_backing);
            drop(modules_backing);
            drop(handoff);
        }
    }

    #[test]
    fn test_fixture_record_scan_ownership_adds_product_shape_ownership() {
        let shared_file = tempfile::NamedTempFile::new().unwrap();
        std::io::Write::write_all(&mut &shared_file, &[0x7fu8; 4096]).unwrap();
        let shared_path = shared_file.path().to_path_buf();
        let shared_path_text = shared_path.to_str().unwrap().to_string();
        let keys: Vec<ObjectKey> = (0..2u64)
            .map(|index| ObjectKey {
                device: Device {
                    major: 8,
                    minor: index,
                },
                inode: 1000 + index,
            })
            .collect();
        let mut pins = PinnedObjects::empty();
        for (index, key) in keys.iter().enumerate() {
            let absorbed = pins.absorb(test_fixture::real_scan_pin(
                &shared_path,
                Some(*key),
                index as u64,
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            ));
            assert!(absorbed.is_empty(), "distinct keys absorb cleanly");
        }
        assert!(pins.ownership.is_empty(), "absorb bypasses scan ownership");
        assert!(
            pins.raw_ownership.is_empty(),
            "absorb bypasses raw ownership"
        );
        for (index, key) in keys.iter().enumerate() {
            test_fixture::record_scan_ownership(
                &mut pins,
                ProcessViewId(index as u32),
                *key,
                &shared_path_text,
            );
        }
        assert_eq!(pins.ownership.len(), 2);
        assert_eq!(pins.raw_ownership.len(), 2);
        for (index, key) in keys.iter().enumerate() {
            let view = ProcessViewId(index as u32);
            let claims = pins.ownership.get(&view).unwrap();
            assert_eq!(claims.pins.len(), 1);
            let raws = pins.raw_ownership.get(&view).unwrap();
            assert_eq!(raws.len(), 1);
            let raw = raws.iter().next().unwrap();
            assert_eq!(raw.key, *key);
            assert_eq!(pins.raw_to_id.get(raw).copied(), Some(claims.pins[0]));
        }
    }

    /// The subset pinning path files manifest-only pins with no scan join
    /// and no refile pass: on a pre-6.8 overlayfs split the probed maps
    /// key must replace the fd raw at pin time, or every later exact join
    /// misses and the refresh universe stays empty (6.6.157 guests bind
    /// nothing). The fd raw is replaced (not kept alongside): the helper
    /// records maps-domain keys, so no downstream join needs the fd key,
    /// and a second manifest raw would break path resolution uniqueness.
    #[test]
    fn manifest_pinning_files_the_probed_maps_alias_on_split() {
        use super::test_fixture::{PATH, SHA, manifest_pin, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let mut pins = manifest_pin(fd_key, SHA, 1);
        let id = pins
            .id_for_manifest(fd_key, PATH)
            .expect("manifest pin files under the fd key");
        assert_eq!(
            pins.id_for_manifest(maps_key, PATH),
            None,
            "no maps alias before the probe files it"
        );
        pins.refile_manifest_raw_onto_maps_key(id, maps_key, PATH);
        assert_eq!(
            pins.id_for_manifest(maps_key, PATH),
            Some(id),
            "the probed maps alias joins"
        );
        assert_eq!(
            pins.id_for_manifest(fd_key, PATH),
            None,
            "the fd raw is replaced, not kept alongside"
        );
        assert!(
            pins.raw_keys_for(id).contains(&maps_key),
            "the maps domain resolves"
        );
        assert_eq!(
            pins.summary(id).map(|pin| pin.key),
            Some(maps_key),
            "the entry re-keys with its raw: retargeting and merges read the entry"
        );
    }

    /// Path resolution stays unique through the split: one path names one
    /// object even when the probe re-keys its raw.
    #[test]
    fn manifest_maps_alias_keeps_path_resolution_unique() {
        use super::test_fixture::{PATH, SHA, manifest_pin, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let mut pins = manifest_pin(fd_key, SHA, 1);
        let id = pins.id_for_manifest(fd_key, PATH).unwrap();
        pins.refile_manifest_raw_onto_maps_key(id, maps_key, PATH);
        assert_eq!(
            pins.id_for_path(PATH),
            Some(id),
            "one path still names one object after the re-key"
        );
    }

    /// A maps key already claimed by another object must not be stolen:
    /// the alias files nothing and the prior resolution stands.
    #[test]
    fn manifest_maps_alias_refuses_a_claimed_key() {
        use super::test_fixture::{PATH, SHA, manifest_pin, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let mut pins = manifest_pin(fd_key, SHA, 1);
        let id = pins.id_for_manifest(fd_key, PATH).unwrap();
        let other = manifest_pin(
            maps_key,
            "claimed0000000000000000000000000000000000000000000000000000000000",
            2,
        );
        assert!(pins.absorb(other).is_empty());
        let other_id = pins.id_for_manifest(maps_key, PATH).unwrap();
        assert_ne!(id, other_id);
        pins.refile_manifest_raw_onto_maps_key(id, maps_key, PATH);
        assert_eq!(
            pins.id_for_manifest(maps_key, PATH),
            Some(other_id),
            "the claimed key keeps its owner"
        );
        assert_eq!(
            pins.raw_keys_for(id),
            vec![fd_key],
            "no alias filed on conflict"
        );
    }

    /// Equal keys file nothing: the fd alias already resolves.
    #[test]
    fn manifest_maps_alias_ignores_equal_keys() {
        use super::test_fixture::{PATH, SHA, manifest_pin, overlay};
        let fd_key = overlay(41);
        let mut pins = manifest_pin(fd_key, SHA, 1);
        let id = pins.id_for_manifest(fd_key, PATH).unwrap();
        pins.refile_manifest_raw_onto_maps_key(id, fd_key, PATH);
        assert_eq!(pins.raw_keys_for(id), vec![fd_key]);
    }

    /// A re-key for a path the id never filed mints nothing: the probe
    /// must not fabricate a path association.
    #[test]
    fn manifest_maps_alias_refuses_an_unowned_path() {
        use super::test_fixture::{PATH, SHA, manifest_pin, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let mut pins = manifest_pin(fd_key, SHA, 1);
        let id = pins.id_for_manifest(fd_key, PATH).unwrap();
        pins.refile_manifest_raw_onto_maps_key(id, maps_key, "/other/path.so");
        assert_eq!(
            pins.id_for_manifest(fd_key, PATH),
            Some(id),
            "the owned raw is untouched"
        );
        assert_eq!(
            pins.id_for_manifest(maps_key, "/other/path.so"),
            None,
            "no path association is minted"
        );
    }

    #[test]
    fn one_bad_manifest_object_keeps_the_good_pin() {
        // Never-stop: one bad object must not abort the whole capture.
        // RED: currently Err(Fatal), dropping the good pin.
        let dir = tempfile::tempdir().unwrap();
        let good = dir.path().join("good.so");
        std::fs::copy("/bin/sh", &good).unwrap();
        let bad_dir = dir.path().join("bad-dir");
        std::fs::create_dir(&bad_dir).unwrap();
        let file = std::fs::File::open(&good).unwrap();
        let inspected = inspect_file_with_reader_exporting(
            &file,
            |file, bytes, offset| file.read_at(bytes, offset),
            &standard_function_names(),
        )
        .unwrap();
        let key = object_key(mapping_file_key(&file).unwrap());
        let mut manifest = manifest_for(key);
        manifest.schema = p11scope_manifest::manifest::SCHEMA.into();
        manifest.module_path = good.to_str().unwrap().into();
        manifest.objects[0].path = manifest.module_path.clone();
        manifest.objects[0].identity = inspected.identity.clone();
        manifest.provenance_objects[0].path = manifest.module_path.clone();
        manifest.provenance_objects[0].device_major = key.device.major;
        manifest.provenance_objects[0].device_minor = key.device.minor;
        manifest.provenance_objects[0].inode = key.inode;
        manifest.provenance_objects[0].identity = inspected.identity.clone();
        let bad_ino = std::fs::metadata(&bad_dir).unwrap().ino();
        manifest.objects.push(ObjectRecord {
            id: 1,
            path: bad_dir.to_str().unwrap().into(),
            identity: inspected.identity.clone(),
        });
        manifest.provenance_objects.push(ProvenanceObject {
            path: bad_dir.to_str().unwrap().into(),
            device_major: 0,
            device_minor: 0,
            inode: bad_ino,
            identity: inspected.identity.clone(),
        });
        manifest.surfaces[0].functions[0].resolution = Resolution::NullPointer;
        assert!(validate_structure(&manifest).is_empty());
        let pinning = pin_manifest_objects_deferred(&manifest)
            .expect("one bad object must not abort good pins");
        assert_eq!(pinning.pins.pinned().count(), 1);
        assert!(pinning.stale.is_empty());
        assert_eq!(pinning.skipped.len(), 1);
        assert_eq!(pinning.skipped[0].subject, bad_dir.to_str().unwrap());
        assert!(
            pinning.skipped[0]
                .reason
                .starts_with("manifest object unavailable"),
            "{}",
            pinning.skipped[0].reason
        );
    }

    #[test]
    fn two_good_manifest_objects_pin_together() {
        // Healthy twin: full coverage unchanged when every object pins.
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("first.so");
        let second = dir.path().join("second.so");
        std::fs::copy("/bin/sh", &first).unwrap();
        std::fs::copy("/bin/sh", &second).unwrap();
        let file = std::fs::File::open(&first).unwrap();
        let inspected = inspect_file_with_reader_exporting(
            &file,
            |file, bytes, offset| file.read_at(bytes, offset),
            &standard_function_names(),
        )
        .unwrap();
        let key = object_key(mapping_file_key(&file).unwrap());
        let second_file = std::fs::File::open(&second).unwrap();
        let second_inspected = inspect_file_with_reader_exporting(
            &second_file,
            |file, bytes, offset| file.read_at(bytes, offset),
            &standard_function_names(),
        )
        .unwrap();
        let second_key = object_key(mapping_file_key(&second_file).unwrap());
        let mut manifest = manifest_for(key);
        manifest.schema = p11scope_manifest::manifest::SCHEMA.into();
        manifest.module_path = first.to_str().unwrap().into();
        manifest.objects[0].path = manifest.module_path.clone();
        manifest.objects[0].identity = inspected.identity.clone();
        manifest.provenance_objects[0].path = manifest.module_path.clone();
        manifest.provenance_objects[0].device_major = key.device.major;
        manifest.provenance_objects[0].device_minor = key.device.minor;
        manifest.provenance_objects[0].inode = key.inode;
        manifest.provenance_objects[0].identity = inspected.identity.clone();
        manifest.objects.push(ObjectRecord {
            id: 1,
            path: second.to_str().unwrap().into(),
            identity: second_inspected.identity.clone(),
        });
        manifest.provenance_objects.push(ProvenanceObject {
            path: second.to_str().unwrap().into(),
            device_major: second_key.device.major,
            device_minor: second_key.device.minor,
            inode: second_key.inode,
            identity: second_inspected.identity.clone(),
        });
        manifest.surfaces[0].functions[0].resolution = Resolution::NullPointer;
        assert!(validate_structure(&manifest).is_empty());
        let pinning = pin_manifest_objects_deferred(&manifest).expect("two good objects pin");
        assert!(pinning.stale.is_empty());
        assert!(pinning.skipped.is_empty());
        assert_eq!(pinning.pins.pinned().count(), 2);
    }

    #[test]
    fn one_bad_prearm_path_keeps_the_good_pins() {
        // Never-stop: one bad --prearm-module path must not abort the rest.
        // RED: currently Err(Fatal), dropping the good pins.
        let dir = tempfile::tempdir().unwrap();
        let good = dir.path().join("good.so");
        std::fs::copy("/bin/sh", &good).unwrap();
        let bad_dir = dir.path().join("bad-dir");
        std::fs::create_dir(&bad_dir).unwrap();
        let mut budget = crate::discovery::scan::CaptureWorkBudget::default();
        let bad_path = bad_dir.clone();
        let pinning = pin_prearm_objects_in_views_with_budget(
            &[good.clone(), bad_dir],
            &[],
            None,
            0,
            0,
            &mut budget,
        )
        .expect("one bad prearm path must not abort good pins");
        assert_eq!(pinning.pins.pinned().count(), 1);
        assert_eq!(pinning.inputs.len(), 1);
        assert_eq!(pinning.skipped.len(), 1);
        assert_eq!(pinning.skipped[0].subject, bad_path.to_string_lossy());
        assert!(
            pinning.skipped[0]
                .reason
                .starts_with("prearm object unavailable"),
            "{}",
            pinning.skipped[0].reason
        );
    }

    #[test]
    fn two_good_prearm_paths_pin_together() {
        // Healthy twin: full coverage unchanged when every path pins.
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("first.so");
        let second = dir.path().join("second.so");
        std::fs::copy("/bin/sh", &first).unwrap();
        std::fs::copy("/bin/sh", &second).unwrap();
        let mut budget = crate::discovery::scan::CaptureWorkBudget::default();
        let pinning =
            pin_prearm_objects_in_views_with_budget(&[first, second], &[], None, 0, 0, &mut budget)
                .expect("two good prearm paths pin");
        assert_eq!(pinning.pins.pinned().count(), 2);
        assert_eq!(pinning.inputs.len(), 2);
        assert!(pinning.skipped.is_empty());
    }

    /// A learned file pins through its held fd (`/proc/self/fd/N`) while
    /// the record carries the readlink display path: the open never
    /// re-resolves a pathname, and identity still resolves under the
    /// display spelling.
    #[test]
    fn prearm_pin_request_opens_fd_path_but_records_display() {
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::io::AsRawFd;
        let dir = tempfile::tempdir().unwrap();
        let library = dir.path().join("learned.so");
        std::fs::copy("/bin/sh", &library).unwrap();
        let held = std::fs::File::open(&library).unwrap();
        let open = std::path::PathBuf::from(format!("/proc/self/fd/{}", held.as_raw_fd()));
        let display = library.to_string_lossy().into_owned();
        let mut budget = crate::discovery::scan::CaptureWorkBudget::default();
        let pinning = pin_prearm_requests_in_views_with_budget(
            &[PrearmPinRequest::open_with_display(
                open,
                display.clone(),
                None,
            )],
            &[],
            None,
            0,
            0,
            &mut budget,
            Filing::Untracked,
        )
        .expect("the held fd pins");
        assert!(pinning.skipped.is_empty(), "{:?}", pinning.skipped);
        assert_eq!(pinning.inputs.len(), 1);
        assert_eq!(pinning.inputs[0].path, display);
        let object = pinning
            .pins
            .id_for_prearm(pinning.inputs[0].key, &pinning.inputs[0].path)
            .expect("identity resolves under the display spelling");
        let pin = pinning.pins.summary(object).expect("pinned");
        let held_meta = held.metadata().unwrap();
        assert_eq!(pin.key.inode, held_meta.ino());
    }

    /// A retained pin over one file plus a second view's pin over the same
    /// file, with the retained proof's filesystem magic injected. The
    /// scripted `mapped` proof keeps the share twins filesystem-independent:
    /// reading it live would pin TMPDIR's filesystem instead of the
    /// allowlist boundary. `None` leaves the retained pin unproven.
    fn share_pair_for(
        path: &Path,
        magic: Option<u64>,
    ) -> (PinnedObjects, PinnedObjectId, PinnedObjects, PinnedObjectId) {
        let sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let mut retained = test_fixture::real_scan_pin(path, None, 0, sha);
        if let Some(entry) = retained.by_id.values_mut().next() {
            let metadata = entry.file.metadata().unwrap();
            entry.mapped = magic.map(|fs_magic| MappedFile {
                identity: FileIdentity {
                    dev: metadata.dev(),
                    ino: metadata.ino(),
                },
                fs_magic: Some(fs_magic),
            });
        }
        let incoming = test_fixture::real_scan_pin(path, None, 1, sha);
        let retained_id = *retained.by_id.keys().next().unwrap();
        let incoming_id = *incoming.by_id.keys().next().unwrap();
        (retained, retained_id, incoming, incoming_id)
    }

    /// Re-prove a fixture entry as a second view's pin: a fresh open of
    /// the same file (what another view's pin worker would hold) with
    /// scripted unique inodes — the filesystem seam, like
    /// `share_pair_for`'s scripted mapped magic. Every other proof bit
    /// comes straight from the fixture entry.
    fn reprove_for_test(entry: &Entry) -> ProvedEntry {
        ProvedEntry {
            file: entry.file.try_clone().expect("fixture fd dups"),
            meta: EntryMeta::from_entry(entry, true),
        }
    }

    /// Acquire one re-proven pin through the table, or fail with the
    /// named expectation. The live reason is immaterial while the
    /// table holds room: every twin below asserts `Held`.
    fn acquire_held_for_test(table: &mut HandleTable, proved: ProvedEntry, message: &str) -> Held {
        let ProvedEntry { file, meta } = proved;
        match table.acquire(file, &meta, DeferredReason::Live) {
            AcquireOutcome::Held(held) => held,
            AcquireOutcome::Deferred(reason) => {
                panic!("{message}: deferred with {reason:?}")
            }
        }
    }

    /// A scripted ext4 mapped proof under `key` (what a privileged
    /// `map_files` read would prove): same shape as `share_pair_for`'s
    /// injected proof, for table-level twins that file directly.
    fn mapped_proof_for_test(key: ObjectKey) -> MappedFile {
        let (Ok(major), Ok(minor)) = (
            u32::try_from(key.device.major),
            u32::try_from(key.device.minor),
        ) else {
            panic!("fixture device does not fit: {:?}", key.device);
        };
        MappedFile {
            identity: FileIdentity {
                dev: libc::makedev(major, minor),
                ino: key.inode,
            },
            fs_magic: Some(0xef53),
        }
    }

    /// Handle-table twin of `reviewed_one_scan_pin_per_physical_file`:
    /// one filed handle per physical file, shared across views. A second
    /// view's proven pin over the same file shares the resident fd
    /// instead of filing a new row, so the reserve debit counts zero new
    /// fds for it. Same fixtures, same ext4 `key_is_identity` proof.
    #[test]
    fn handle_table_share_lends_one_fd_per_physical_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lib.so");
        std::fs::write(&path, b"shared-bytes").unwrap();
        let (retained, retained_id, incoming, incoming_id) = share_pair_for(&path, Some(0xef53));
        let mut table = HandleTable::new(1000);
        let lender = acquire_held_for_test(
            &mut table,
            reprove_for_test(&retained.by_id[&retained_id]),
            "the lender admits",
        );
        assert!(lender.inserted);
        let borrower = acquire_held_for_test(
            &mut table,
            reprove_for_test(&incoming.by_id[&incoming_id]),
            "the same file shares",
        );
        assert!(!borrower.inserted, "a share files no new row");
        assert_eq!(table.len(), 1);
        assert!(
            std::sync::Arc::ptr_eq(lender.handle.arc(), borrower.handle.arc()),
            "the second view shares the retained pin's fd",
        );
        assert_eq!(
            borrower.mapped, lender.mapped,
            "the borrower inherits the resident proof",
        );
    }

    /// Healthy control for the share twin above: each view opens its own
    /// fd at pin time, before any sharing. Passes before and after the
    /// fix: sharing swaps the fd afterwards, construction still opens.
    #[test]
    fn reviewed_scan_pins_open_per_view_before_sharing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lib.so");
        std::fs::write(&path, b"shared-bytes").unwrap();
        let (retained, retained_id, incoming, incoming_id) = share_pair_for(&path, Some(0xef53));
        assert_eq!(retained.entry_count_for_test(), 1);
        assert_eq!(incoming.entry_count_for_test(), 1);
        assert!(
            !std::ptr::eq(
                retained.file_for(retained_id).unwrap(),
                incoming.file_for(incoming_id).unwrap(),
            ),
            "each view opens its own fd before sharing",
        );
    }

    /// Handle-table twin of
    /// `reviewed_shared_scan_pin_refuses_unproven_filesystem`: btrfs is
    /// retained by `may_retain` but is NOT on
    /// `KEY_IS_IDENTITY_FILESYSTEMS` (one maps device for every
    /// subvolume), so the same key there never shares. Same fixtures,
    /// same `0x9123683e` magic.
    #[test]
    fn handle_table_share_refuses_unproven_filesystem() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lib.so");
        std::fs::write(&path, b"shared-bytes").unwrap();
        let (retained, retained_id, incoming, incoming_id) =
            share_pair_for(&path, Some(0x9123_683e));
        let mut table = HandleTable::new(1000);
        let lender = acquire_held_for_test(
            &mut table,
            reprove_for_test(&retained.by_id[&retained_id]),
            "the lender admits",
        );
        assert!(lender.inserted);
        let borrower = acquire_held_for_test(
            &mut table,
            reprove_for_test(&incoming.by_id[&incoming_id]),
            "the borrower admits beside it",
        );
        assert!(borrower.inserted, "btrfs keys never share a pin");
        assert_eq!(table.len(), 2);
        assert!(
            !std::sync::Arc::ptr_eq(lender.handle.arc(), borrower.handle.arc()),
            "the unproven filesystem keeps its own fd",
        );
    }

    /// Handle-table twin of `reviewed_shared_scan_pin_refuses_without_proof`:
    /// a resident without a `mapped` proof lends nothing, even for the
    /// same file and key. Same fixtures.
    #[test]
    fn handle_table_share_refuses_without_proof() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lib.so");
        std::fs::write(&path, b"shared-bytes").unwrap();
        let (retained, retained_id, incoming, incoming_id) = share_pair_for(&path, None);
        let mut table = HandleTable::new(1000);
        let lender = acquire_held_for_test(
            &mut table,
            reprove_for_test(&retained.by_id[&retained_id]),
            "the lender admits",
        );
        assert!(lender.inserted);
        let borrower = acquire_held_for_test(
            &mut table,
            reprove_for_test(&incoming.by_id[&incoming_id]),
            "the borrower admits beside it",
        );
        assert!(borrower.inserted, "an unproven pin never lends its fd");
        assert_eq!(table.len(), 2);
    }

    /// Handle-table twin of
    /// `reviewed_shared_scan_pin_keeps_distinct_files_apart`: distinct
    /// files never share, however proven both pins are. Same fixtures,
    /// same distinct ext4 files.
    #[test]
    fn handle_table_share_keeps_distinct_files_apart() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("first.so");
        let second = dir.path().join("second.so");
        std::fs::write(&first, b"first-bytes").unwrap();
        std::fs::write(&second, b"second-bytes").unwrap();
        let (retained, retained_id, _, _) = share_pair_for(&first, Some(0xef53));
        let (_, _, incoming, incoming_id) = share_pair_for(&second, Some(0xef53));
        let mut table = HandleTable::new(1000);
        let lender = acquire_held_for_test(
            &mut table,
            reprove_for_test(&retained.by_id[&retained_id]),
            "the lender admits",
        );
        assert!(lender.inserted);
        let borrower = acquire_held_for_test(
            &mut table,
            reprove_for_test(&incoming.by_id[&incoming_id]),
            "the borrower admits beside it",
        );
        assert!(borrower.inserted, "a distinct file keeps its own fd");
        assert_eq!(table.len(), 2);
    }

    /// Handle-table twin of `reviewed_shared_scan_pin_releases_with_last_view`:
    /// a shared fd outlives each single share but closes with the last
    /// one — release on drop, through the shared `Arc`, with no
    /// explicit close path. Rows hold only `Weak`s, so the table never
    /// keeps a dead fd open. Same fixtures.
    #[test]
    fn handle_table_share_releases_with_last_view() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lib.so");
        std::fs::write(&path, b"shared-bytes").unwrap();
        let (retained, retained_id, incoming, incoming_id) = share_pair_for(&path, Some(0xef53));
        let mut table = HandleTable::new(1000);
        let lender = acquire_held_for_test(
            &mut table,
            reprove_for_test(&retained.by_id[&retained_id]),
            "the lender admits",
        );
        let borrower = acquire_held_for_test(
            &mut table,
            reprove_for_test(&incoming.by_id[&incoming_id]),
            "the same file shares",
        );
        assert!(!borrower.inserted);
        let weak = std::sync::Arc::downgrade(borrower.handle.arc());
        drop(borrower);
        assert!(
            weak.upgrade().is_some(),
            "one dropped share leaves the shared fd open",
        );
        drop(lender);
        assert!(
            weak.upgrade().is_none(),
            "the last dropped share closes the shared fd",
        );
        let stats = table.prune(usize::MAX);
        assert_eq!((stats.reaped, stats.pending), (1, 0));
        assert_eq!(table.len(), 0);
    }

    /// Handle-table twin of `reviewed_shared_scan_pin_refuses_pre_copy_up`:
    /// a witness-proven pre-copy-up observation pins the lower file
    /// behind the merged mapping: its key names another file, so it
    /// never shares (and is never lent to) a plain pin under the same
    /// key. Same fixtures.
    #[test]
    fn handle_table_share_refuses_pre_copy_up() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lib.so");
        std::fs::write(&path, b"shared-bytes").unwrap();
        let (retained, retained_id, mut incoming, incoming_id) =
            share_pair_for(&path, Some(0xef53));
        incoming.by_id.get_mut(&incoming_id).unwrap().pre_copy_up = true;
        let mut table = HandleTable::new(1000);
        let lender = acquire_held_for_test(
            &mut table,
            reprove_for_test(&retained.by_id[&retained_id]),
            "the lender admits",
        );
        assert!(lender.inserted);
        let borrower = acquire_held_for_test(
            &mut table,
            reprove_for_test(&incoming.by_id[&incoming_id]),
            "the borrower admits beside it",
        );
        assert!(borrower.inserted, "a pre-copy-up pin keeps its own fd");
        assert_eq!(table.len(), 2);
    }

    /// Task-6 shared-count twin (supersedes the fix6 A2 shared-count
    /// original): two views over one file file one row; dropping the
    /// second file's view and pruning leaves one row.
    #[test]
    fn handle_table_shared_files_count_once() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("first.so");
        let second = dir.path().join("second.so");
        std::fs::write(&first, b"first-bytes").unwrap();
        std::fs::write(&second, b"second-bytes").unwrap();
        let sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let retained = test_fixture::real_scan_pin(&first, None, 0, sha);
        let incoming = test_fixture::real_scan_pin(&second, None, 1, sha);
        let mut shared = test_fixture::real_scan_pin(&first, None, 1, sha);
        let shared_id = *shared.by_id.keys().next().unwrap();
        let retained_handle = retained.by_id.values().next().unwrap().file.clone();
        shared.by_id.get_mut(&shared_id).unwrap().file = retained_handle;
        let mut table = HandleTable::new(1000);
        let mut held = Vec::new();
        for pins in [&retained, &incoming, &shared] {
            for entry in pins.by_id.values() {
                held.push(table.adopt_existing(&entry.file));
            }
        }
        assert_eq!(table.len(), 2, "the shared pin adds no new row");
        drop(incoming);
        held.remove(1);
        table.prune(usize::MAX);
        assert_eq!(table.len(), 1, "two views over one file file one row");
    }

    /// Copies of `/bin/true` as pinnable scan modules for the pin-wait
    /// twins. Each module's key is the production maps-comparable
    /// resolution for its copy, so the pin path's own identity guard
    /// passes on any filesystem and the twins exercise only handle
    /// exhaustion, never identity resolution.
    fn pin_wait_modules(
        view: &ProcessView,
        dir: &Path,
        count: usize,
        budget: &mut CaptureWorkBudget,
    ) -> Vec<ScannedModule> {
        let bytes = std::fs::read("/bin/true").unwrap();
        let mut mounts = MountTableCache::default();
        (0..count)
            .map(|n| {
                let path = dir.join(format!("lib{n:03}.so"));
                std::fs::write(&path, &bytes).unwrap();
                let (_file, key) =
                    open_view_object_cached(view, &path, &mut mounts, budget).unwrap();
                let mut module = test_fixture::module(key);
                module.view = view.id();
                module.mount_namespace = view.mount_namespace();
                module.key = key;
                module.path = path.to_str().unwrap().to_string();
                module.tables = Vec::new();
                module
            })
            .collect()
    }

    /// Healthy control for the exhaustion twin below: with headroom every
    /// pin lands and no wait is filed. Green before and after the fix; a
    /// red here means the fixture (not the code) is wrong.
    #[test]
    fn reviewed_pin_open_headroom_pins_without_wait() {
        let dir = tempfile::tempdir().unwrap();
        let mut budget = CaptureWorkBudget::default();
        let view = ProcessView::open_with_budget(ProcessViewId(7), std::process::id(), &mut budget)
            .unwrap();
        let modules = pin_wait_modules(&view, dir.path(), 2, &mut budget);
        let (pins, skipped) = pin_scanned_view_objects(&view, &modules, &mut budget).unwrap();
        assert!(skipped.is_empty(), "headroom pins cleanly: {skipped:?}");
        assert_eq!(pins.entry_count_for_test(), 2);
        assert!(pins.rejected_keys.is_empty());
    }

    /// View-collapse fix6 A3: EMFILE/ENFILE while opening a
    /// library waits for the next tick — a counted named gap, never a
    /// permanent skip. With soft AND hard `RLIMIT_NOFILE` at 64, pinning
    /// 96 libraries exhausts the table mid-pass: every failure must file
    /// the wait gap, no waited key may be rejected (here or through
    /// `absorb` into the capture-lifetime set), and the same key pins
    /// cleanly once capacity frees. Runs in an isolated child: lowering
    /// the hard limit is process-global and irreversible.
    #[test]
    fn reviewed_pin_open_exhaustion_waits_and_retries() {
        const TEST: &str =
            "discovery::identity::tests::reviewed_pin_open_exhaustion_waits_and_retries";
        if !crate::test_support::isolation::enter(TEST, "pin-wait") {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let mut budget = CaptureWorkBudget::default();
        let view = ProcessView::open_with_budget(ProcessViewId(7), std::process::id(), &mut budget)
            .unwrap();
        let modules = pin_wait_modules(&view, dir.path(), 96, &mut budget);
        let current = crate::test_support::isolation::FdLimitGuard::current();
        assert!(
            current.rlim_max >= 64,
            "the box must allow a 64 hard fd limit for the pin-wait child"
        );
        let _limit = crate::test_support::isolation::FdLimitGuard::lower_both(64);
        let (pins, skipped) = pin_scanned_view_objects(&view, &modules, &mut budget).unwrap();
        let waited: Vec<_> = skipped
            .iter()
            .filter(|skip| skip.subject == "library file open")
            .collect();
        assert!(
            !waited.is_empty(),
            "exhaustion must wait, never skip silently: {skipped:?}"
        );
        assert_eq!(
            waited.len(),
            skipped.len(),
            "every failure under exhaustion is a wait: {skipped:?}"
        );
        assert!(
            waited
                .iter()
                .all(|skip| skip.reason.contains("waits for the next tick")),
            "the wait gap names the retry: {skipped:?}"
        );
        assert!(
            pins.rejected_keys.is_empty(),
            "waited keys are never rejected: {:?}",
            pins.rejected_keys
        );
        // The capture-lifetime set absorbs the waited pass without
        // inheriting any rejection for the waited keys.
        let mut engine_pins = PinnedObjects::empty();
        let absorb_skips = engine_pins.absorb(pins);
        assert!(
            engine_pins.rejected_keys.is_empty(),
            "absorb carries no wait rejection: {:?}",
            engine_pins.rejected_keys
        );
        drop(absorb_skips);
        drop(engine_pins);
        // Retry after capacity frees: the first module pins cleanly with
        // no skip at all, proving the wait left nothing sticky behind.
        let mut budget = CaptureWorkBudget::default();
        let (retry_pins, retry_skipped) =
            pin_scanned_view_objects(&view, &modules[..1], &mut budget).unwrap();
        assert!(
            retry_skipped.is_empty(),
            "the retry pins cleanly: {retry_skipped:?}"
        );
        assert_eq!(retry_pins.entry_count_for_test(), 1);
    }

    /// Healthy control for the intra-scan burst twin below: one pin with
    /// headroom and the tick threaded lands cleanly — the budget path
    /// changes nothing when the reserve holds. Green before and after.
    #[test]
    fn single_pin_scan_with_reserve_pins_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let mut budget = CaptureWorkBudget::default();
        let view = ProcessView::open_with_budget(ProcessViewId(7), std::process::id(), &mut budget)
            .unwrap();
        let modules = pin_wait_modules(&view, dir.path(), 1, &mut budget);
        let tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot");
        let (pins, skipped) =
            pin_scanned_view_objects_with_reserve(&view, &modules, &mut budget, Some(&tick))
                .unwrap();
        assert!(skipped.is_empty(), "headroom pins cleanly: {skipped:?}");
        assert_eq!(pins.entry_count_for_test(), 1);
        assert!(pins.rejected_keys.is_empty());
    }

    /// View-collapse fix7 F1 (blocking
    /// `multi_pin_scan_must_defer_before_emfile`, production-ized): the fd
    /// guard admits whole scans while the pin debit runs after the scan
    /// opened every file — one scan with many distinct pins hits `EMFILE`
    /// mid-scan. With soft AND hard `RLIMIT_NOFILE` at 256, blockers
    /// holding the table to exactly 8 projected pin-opens above the
    /// reserve, and the tick threaded into pinning, a single 64-pin scan
    /// must stop after exactly those 8: the rest wait under the named
    /// reserve gap, never rejected, never attempted (no `EMFILE` text
    /// anywhere — the stop comes first), and the whole scan retries
    /// cleanly once capacity frees. Runs in an isolated child: lowering
    /// the hard limit is process-global and irreversible.
    #[test]
    fn multi_pin_scan_must_defer_before_emfile() {
        const TEST: &str = "discovery::identity::tests::multi_pin_scan_must_defer_before_emfile";
        if !crate::test_support::isolation::enter(TEST, "pin-burst") {
            return;
        }
        const PINS: usize = 64;
        const HEADROOM: usize = 8;
        const SOFT: u64 = 256;
        // The 64 distinct modules are built before the limit drops: the
        // fixture's transient opens need room while the limit is high.
        let dir = tempfile::tempdir().unwrap();
        let mut budget = CaptureWorkBudget::default();
        let view = ProcessView::open_with_budget(ProcessViewId(7), std::process::id(), &mut budget)
            .unwrap();
        let modules = pin_wait_modules(&view, dir.path(), PINS, &mut budget);
        let current = crate::test_support::isolation::FdLimitGuard::current();
        assert!(
            current.rlim_max >= SOFT,
            "the box must allow a 256 hard fd limit for the pin-burst child"
        );
        let _limit = crate::test_support::isolation::FdLimitGuard::lower_both(SOFT);
        // Blockers hold the table to exactly HEADROOM projected pin-opens
        // above the reserve; real room stays ample (~136 free), so only
        // the projection can stop this scan — never a real `EMFILE`.
        let target_open = SOFT - crate::fd_budget::FD_RESERVE - HEADROOM as u64;
        let mut blockers = Vec::new();
        loop {
            let open = crate::fd_budget::open_fd_count_in(std::path::Path::new("/proc/self/fd"))
                .expect("a readable count while holding blockers") as u64;
            assert!(
                open <= target_open,
                "ambient fds already past the {target_open} target: {open}"
            );
            if open == target_open {
                break;
            }
            blockers.push(
                std::fs::File::open("/dev/null").expect("a blocker must open below the target"),
            );
        }
        let tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot");
        assert!(
            !crate::fd_budget::reserve_defers(Some(&tick)),
            "the blocked table still admits the scan"
        );
        let (pins, skipped) =
            pin_scanned_view_objects_with_reserve(&view, &modules, &mut budget, Some(&tick))
                .unwrap();
        assert_eq!(
            pins.entry_count_for_test(),
            HEADROOM,
            "the scan stops after exactly the projected headroom: {skipped:?}"
        );
        let waited: Vec<_> = skipped
            .iter()
            .filter(|skip| skip.subject == "library file open")
            .collect();
        assert_eq!(
            waited.len(),
            PINS - HEADROOM,
            "every unprocessed pin waits: {skipped:?}"
        );
        assert_eq!(
            waited.len(),
            skipped.len(),
            "nothing else is skipped: {skipped:?}"
        );
        assert!(
            waited
                .iter()
                .all(|skip| skip.reason.contains(PIN_RESERVE_STOP_DETAIL)),
            "the waits name the pre-emptive reserve stop: {skipped:?}"
        );
        assert!(
            !skipped
                .iter()
                .any(|skip| skip.reason.contains("Too many open files")),
            "no EMFILE: the stop came first: {skipped:?}"
        );
        assert!(
            pins.rejected_keys.is_empty(),
            "waited keys are never rejected: {:?}",
            pins.rejected_keys
        );
        // The capture-lifetime set absorbs the stopped pass without
        // inheriting any rejection for the waited keys.
        let mut engine_pins = PinnedObjects::empty();
        let absorb_skips = engine_pins.absorb(pins);
        assert!(
            engine_pins.rejected_keys.is_empty(),
            "absorb carries no wait rejection: {:?}",
            engine_pins.rejected_keys
        );
        drop(absorb_skips);
        drop(engine_pins);
        // Retry after capacity frees: the whole 64-pin scan pins cleanly
        // with no skip at all, proving the stop left nothing sticky.
        drop(blockers);
        let mut budget = CaptureWorkBudget::default();
        let tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot");
        let (retry_pins, retry_skipped) =
            pin_scanned_view_objects_with_reserve(&view, &modules, &mut budget, Some(&tick))
                .unwrap();
        assert!(
            retry_skipped.is_empty(),
            "the retry pins cleanly: {retry_skipped:?}"
        );
        assert_eq!(retry_pins.entry_count_for_test(), PINS);
    }

    /// Parked-fd decision-time twin (finding 3): a granted view's scan
    /// projects one fd of headroom for the mount-table park it may
    /// retain. With soft AND hard `RLIMIT_NOFILE` at 256 and blockers
    /// holding the table to exactly one projected open above the
    /// reserve, the scan defers whole under the named reserve gap before
    /// attempting any open — the park never sneaks past the reserve.
    /// Runs in an isolated child: lowering the hard limit is
    /// process-global and irreversible.
    #[test]
    fn granted_scan_projects_park_headroom_and_defers_whole() {
        const TEST: &str =
            "discovery::identity::tests::granted_scan_projects_park_headroom_and_defers_whole";
        if !crate::test_support::isolation::enter(TEST, "park-headroom") {
            return;
        }
        const PINS: usize = 4;
        const SOFT: u64 = 256;
        let dir = tempfile::tempdir().unwrap();
        let mut budget = CaptureWorkBudget::default();
        let view = ProcessView::open_with_budget(ProcessViewId(7), std::process::id(), &mut budget)
            .unwrap();
        let modules = pin_wait_modules(&view, dir.path(), PINS, &mut budget);
        let pool = crate::semantics_edge::resources::SemanticResourcePool::default();
        view.grant_mount_table_parking(pool.reserver());
        // A tiny leg, so any attempted mountinfo read would park at
        // its leg instead of completing.
        let mut budget = CaptureWorkBudget::new(crate::discovery::scan::ScanLimits {
            per_object_bytes: 10,
            total_bytes: u64::MAX,
        });
        let current = crate::test_support::isolation::FdLimitGuard::current();
        assert!(
            current.rlim_max >= SOFT,
            "the box must allow a 256 hard fd limit for the park-headroom child"
        );
        let _limit = crate::test_support::isolation::FdLimitGuard::lower_both(SOFT);
        // The exact boundary: one projected pin-open of headroom fits,
        // but the park headroom on top breaches.
        let target_open = SOFT - crate::fd_budget::FD_RESERVE - 1;
        let mut blockers = Vec::new();
        loop {
            let open = crate::fd_budget::open_fd_count_in(std::path::Path::new("/proc/self/fd"))
                .expect("a readable count while holding blockers") as u64;
            assert!(
                open <= target_open,
                "ambient fds already past the {target_open} target: {open}"
            );
            if open == target_open {
                break;
            }
            blockers.push(
                std::fs::File::open("/dev/null").expect("a blocker must open below the target"),
            );
        }
        let tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot");
        assert!(
            !crate::fd_budget::reserve_defers(Some(&tick)),
            "the blocked table still admits the scan"
        );
        let (pins, skipped) =
            pin_scanned_view_objects_with_reserve(&view, &modules, &mut budget, Some(&tick))
                .unwrap();
        assert_eq!(
            pins.entry_count_for_test(),
            0,
            "the scan stops before any open: {skipped:?}"
        );
        assert_eq!(skipped.len(), PINS, "every pin waits: {skipped:?}");
        assert!(
            skipped.iter().all(|skip| skip.subject == PIN_WAIT_SUBJECT),
            "the waits file the defer-whole subject: {skipped:?}"
        );
        assert!(
            skipped
                .iter()
                .all(|skip| skip.reason.contains(PIN_RESERVE_STOP_DETAIL)),
            "the waits name the pre-emptive reserve stop: {skipped:?}"
        );
        assert_eq!(
            view.parked_mount_table_bytes_for_test(),
            None,
            "no park sneaks past the reserve"
        );
        assert!(
            pins.rejected_keys.is_empty(),
            "waited keys are never rejected: {:?}",
            pins.rejected_keys
        );
    }

    /// Control for the park-headroom twin: with one more fd of headroom
    /// the same scan attempts its reads and parks at the tiny leg, so
    /// the deferral above is the reserve gate, not an inability to park.
    #[test]
    fn granted_scan_with_park_headroom_parks_at_the_leg() {
        const TEST: &str =
            "discovery::identity::tests::granted_scan_with_park_headroom_parks_at_the_leg";
        if !crate::test_support::isolation::enter(TEST, "park-control") {
            return;
        }
        const PINS: usize = 4;
        const SOFT: u64 = 256;
        let dir = tempfile::tempdir().unwrap();
        let mut budget = CaptureWorkBudget::default();
        let view = ProcessView::open_with_budget(ProcessViewId(7), std::process::id(), &mut budget)
            .unwrap();
        let modules = pin_wait_modules(&view, dir.path(), PINS, &mut budget);
        let pool = crate::semantics_edge::resources::SemanticResourcePool::default();
        view.grant_mount_table_parking(pool.reserver());
        let mut budget = CaptureWorkBudget::new(crate::discovery::scan::ScanLimits {
            per_object_bytes: 10,
            total_bytes: u64::MAX,
        });
        let current = crate::test_support::isolation::FdLimitGuard::current();
        assert!(
            current.rlim_max >= SOFT,
            "the box must allow a 256 hard fd limit for the park-control child"
        );
        let _limit = crate::test_support::isolation::FdLimitGuard::lower_both(SOFT);
        let target_open = SOFT - crate::fd_budget::FD_RESERVE - 2;
        let mut blockers = Vec::new();
        loop {
            let open = crate::fd_budget::open_fd_count_in(std::path::Path::new("/proc/self/fd"))
                .expect("a readable count while holding blockers") as u64;
            assert!(
                open <= target_open,
                "ambient fds already past the {target_open} target: {open}"
            );
            if open == target_open {
                break;
            }
            blockers.push(
                std::fs::File::open("/dev/null").expect("a blocker must open below the target"),
            );
        }
        let tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot");
        let (pins, skipped) =
            pin_scanned_view_objects_with_reserve(&view, &modules, &mut budget, Some(&tick))
                .unwrap();
        assert!(
            view.parked_mount_table_bytes_for_test().is_some(),
            "the tiny leg parks"
        );
        assert!(
            skipped.iter().all(|skip| skip.subject != PIN_WAIT_SUBJECT),
            "nothing waits on the reserve gate: {skipped:?}"
        );
        assert!(
            skipped.iter().all(|skip| skip
                .reason
                .contains(crate::discovery::scan::MOUNTINFO_RESUME_REASON)),
            "every pin names the leg it parked at: {skipped:?}"
        );
        assert!(
            pins.rejected_keys.is_empty(),
            "parked reads reject nothing: {:?}",
            pins.rejected_keys
        );
    }

    /// View-collapse fix8 F2 (blocking reserve probe, kept as the
    /// regression twin): with soft AND hard `RLIMIT_NOFILE` at 512, the
    /// table blocked to a 350 snapshot, and 300 distinct pins requested in
    /// ONE scan, the per-open projected-headroom guard (fix7) must stop
    /// the scan before any open fails — waits under the named reserve
    /// gap, never rejected, never attempted, no `EMFILE` text anywhere.
    /// Runs in an isolated child: lowering the hard limit is
    /// process-global and irreversible.
    #[test]
    fn review_many_distinct_pins_in_one_scan_respects_reserve() {
        const TEST: &str =
            "discovery::identity::tests::review_many_distinct_pins_in_one_scan_respects_reserve";
        if !crate::test_support::isolation::enter(TEST, "f2-reserve") {
            return;
        }
        const PINS: usize = 300;
        const SOFT: u64 = 512;
        const SNAPSHOT: u64 = 350;
        // The 300 distinct modules are built before the limit drops: the
        // fixture's transient opens need room while the limit is high.
        let dir = tempfile::tempdir().unwrap();
        let mut budget = CaptureWorkBudget::default();
        let view = ProcessView::open_with_budget(ProcessViewId(7), std::process::id(), &mut budget)
            .unwrap();
        let modules = pin_wait_modules(&view, dir.path(), PINS, &mut budget);
        let current = crate::test_support::isolation::FdLimitGuard::current();
        assert!(
            current.rlim_max >= SOFT,
            "the box must allow a 512 hard fd limit for the f2-reserve child"
        );
        let _limit = crate::test_support::isolation::FdLimitGuard::lower_both(SOFT);
        // Blockers hold the table at exactly the review's 350 snapshot;
        // real room stays ample (~162 free), so only the projection can
        // stop this scan — never a real `EMFILE`.
        let mut blockers = Vec::new();
        loop {
            let open = crate::fd_budget::open_fd_count_in(std::path::Path::new("/proc/self/fd"))
                .expect("a readable count while holding blockers") as u64;
            assert!(
                open <= SNAPSHOT,
                "ambient fds already past the {SNAPSHOT} target: {open}"
            );
            if open == SNAPSHOT {
                break;
            }
            blockers.push(
                std::fs::File::open("/dev/null").expect("a blocker must open below the target"),
            );
        }
        let tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot");
        assert!(
            !crate::fd_budget::reserve_defers(Some(&tick)),
            "the blocked table still admits the scan"
        );
        let (pins, skipped) =
            pin_scanned_view_objects_with_reserve(&view, &modules, &mut budget, Some(&tick))
                .unwrap();
        // 350 + 0 + 34 + 1 = 385: the 35th open would leave 127 free,
        // below the 128 reserve — so exactly 34 land and 266 wait.
        assert_eq!(
            pins.entry_count_for_test(),
            34,
            "the scan stops after exactly the projected headroom: {skipped:?}"
        );
        let waited: Vec<_> = skipped
            .iter()
            .filter(|skip| skip.subject == "library file open")
            .collect();
        assert_eq!(
            waited.len(),
            PINS - 34,
            "every unprocessed pin waits: {skipped:?}"
        );
        assert_eq!(
            waited.len(),
            skipped.len(),
            "nothing else is skipped: {skipped:?}"
        );
        assert!(
            waited
                .iter()
                .all(|skip| skip.reason.contains(PIN_RESERVE_STOP_DETAIL)),
            "the waits name the pre-emptive reserve stop: {skipped:?}"
        );
        assert!(
            !skipped
                .iter()
                .any(|skip| skip.reason.contains("Too many open files")),
            "no EMFILE: the stop came first: {skipped:?}"
        );
        assert!(
            pins.rejected_keys.is_empty(),
            "waited keys are never rejected: {:?}",
            pins.rejected_keys
        );
        // Retry after capacity frees: the whole 300-pin scan pins cleanly
        // with no skip at all, proving the stop left nothing sticky.
        drop(blockers);
        let mut budget = CaptureWorkBudget::default();
        let tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot");
        let (retry_pins, retry_skipped) =
            pin_scanned_view_objects_with_reserve(&view, &modules, &mut budget, Some(&tick))
                .unwrap();
        assert!(
            retry_skipped.is_empty(),
            "the retry pins cleanly: {retry_skipped:?}"
        );
        assert_eq!(retry_pins.entry_count_for_test(), PINS);
    }

    /// Handle-table twin (script A, no mid-scan change) of
    /// `review_one_scan_must_not_hold_more_than_a_thousand_libraries`:
    /// 1001 distinct files against a cap-1000 table stop after exactly
    /// 1000 rows: the rest wait under the named budget gap, never
    /// rejected, and the table holds exactly the cap. Same
    /// `pin_wait_modules` fixture, same rlimit raise and restore.
    #[test]
    fn handle_table_scan_stops_at_exactly_the_cap() {
        const TEST: &str = "discovery::identity::tests::handle_table_scan_stops_at_exactly_the_cap";
        if !crate::test_support::isolation::enter(TEST, "handle-cap") {
            return;
        }
        const PINS: usize = 1001;
        let dir = tempfile::tempdir().unwrap();
        let mut budget = CaptureWorkBudget::default();
        let view = ProcessView::open_with_budget(ProcessViewId(7), std::process::id(), &mut budget)
            .unwrap();
        let modules = pin_wait_modules(&view, dir.path(), PINS, &mut budget);
        let current = crate::test_support::isolation::FdLimitGuard::current();
        assert!(
            current.rlim_max >= 2048,
            "the box must allow a wide soft fd limit for the 1001-handle twin"
        );
        let _limit = crate::test_support::isolation::FdLimitGuard::raise_soft_to_hard();
        {
            let tick = crate::fd_budget::FdReserveTick::sample().expect("a readable snapshot");
            assert!(
                !crate::fd_budget::reserve_defers(Some(&tick)),
                "the wide-open table admits the scan"
            );
            let mut table = HandleTable::new(crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES);
            let (pins, skipped) = pin_scanned_view_objects_with_table(
                &view,
                &modules,
                &mut budget,
                Some(&tick),
                &mut table,
                DeferredReason::Live,
            )
            .unwrap();
            assert_eq!(
                table.len(),
                crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES,
                "the scan stops at exactly the handle cap: {skipped:?}"
            );
            assert_eq!(
                pins.entry_count_for_test(),
                crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES,
                "every row carries its entry: {skipped:?}"
            );
            let waited: Vec<_> = skipped
                .iter()
                .filter(|skip| skip.subject == "library file open")
                .collect();
            assert_eq!(
                waited.len(),
                PINS - crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES,
                "every over-cap pin waits: {skipped:?}"
            );
            assert_eq!(
                waited.len(),
                skipped.len(),
                "nothing else is skipped: {skipped:?}"
            );
            assert!(
                waited
                    .iter()
                    .all(|skip| skip.reason.contains(PIN_BUDGET_STOP_DETAIL)),
                "the waits name the pre-emptive budget stop: {skipped:?}"
            );
            assert!(
                pins.rejected_keys.is_empty(),
                "waited keys are never rejected: {:?}",
                pins.rejected_keys
            );
            assert_eq!(
                table.stats().admits,
                crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES as u64,
                "the scan inserts exactly the cap, never 1001"
            );
            assert_eq!(table.stats().shares, 0, "distinct files never share");
        }
    }

    /// Pre-open prune twin: a table that only *looks* full (every row
    /// dead) prunes before the fast path files a wait — the pin lands
    /// instead of stopping the scan under a false budget gap.
    #[test]
    fn handle_table_preopen_prunes_dead_rows_before_waiting() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let mut budget = CaptureWorkBudget::default();
        let view = ProcessView::open_with_budget(ProcessViewId(7), std::process::id(), &mut budget)
            .unwrap();
        let modules = pin_wait_modules(&view, dir.path(), 1, &mut budget);
        let mut table = HandleTable::new(1);
        // One dead row at the cap: the Held drops while its row stands.
        let fill = dir.path().join("fill.so");
        std::fs::write(&fill, b"fill-bytes").unwrap();
        let metadata = std::fs::metadata(&fill).unwrap();
        let maps = ObjectKey {
            device: Device {
                major: u64::from(libc::major(metadata.dev())),
                minor: u64::from(libc::minor(metadata.dev())),
            },
            inode: metadata.ino(),
        };
        let proved = ProvedEntry::for_test(
            std::fs::File::open(&fill).unwrap(),
            maps,
            "fill-digest",
            None,
        );
        let ProvedEntry { file, meta } = proved;
        let held = match table.acquire(file, &meta, DeferredReason::Live) {
            AcquireOutcome::Held(held) => held,
            AcquireOutcome::Deferred(reason) => {
                panic!("prefill admits: deferred with {reason:?}")
            }
        };
        assert!(held.inserted);
        drop(held);
        assert_eq!(table.len(), 1, "the dead row still stands");
        let prunes_before = table.stats().prunes;
        let (pins, skipped) = pin_scanned_view_objects_with_table(
            &view,
            &modules,
            &mut budget,
            None,
            &mut table,
            DeferredReason::Live,
        )
        .unwrap();
        assert_eq!(
            pins.entry_count_for_test(),
            1,
            "the pin lands after the prune: {skipped:?}"
        );
        assert!(
            !skipped
                .iter()
                .any(|skip| skip.reason.contains(PIN_BUDGET_STOP_DETAIL)),
            "no false budget stop: {skipped:?}"
        );
        assert!(
            table.stats().prunes > prunes_before,
            "the fast path pruned before deciding"
        );
    }

    /// Census twin: a stop from the pre-open shortcut counts in the
    /// census defers exactly like an acquire refusal — the `-v` census
    /// must not under-report budget stops.
    #[test]
    fn handle_table_preopen_stop_counts_in_census_defers() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let mut budget = CaptureWorkBudget::default();
        let view = ProcessView::open_with_budget(ProcessViewId(7), std::process::id(), &mut budget)
            .unwrap();
        let modules = pin_wait_modules(&view, dir.path(), 1, &mut budget);
        let mut table = HandleTable::new(1);
        // One live row at the cap: the pin cannot share, so the
        // pre-open shortcut stops the scan before any open.
        let fill = dir.path().join("fill.so");
        std::fs::write(&fill, b"fill-bytes").unwrap();
        let metadata = std::fs::metadata(&fill).unwrap();
        let maps = ObjectKey {
            device: Device {
                major: u64::from(libc::major(metadata.dev())),
                minor: u64::from(libc::minor(metadata.dev())),
            },
            inode: metadata.ino(),
        };
        let proved = ProvedEntry::for_test(
            std::fs::File::open(&fill).unwrap(),
            maps,
            "fill-digest",
            None,
        );
        let ProvedEntry { file, meta } = proved;
        let live = match table.acquire(file, &meta, DeferredReason::Live) {
            AcquireOutcome::Held(held) => held,
            AcquireOutcome::Deferred(reason) => {
                panic!("prefill admits: deferred with {reason:?}")
            }
        };
        assert!(live.inserted);
        let (_pins, skipped) = pin_scanned_view_objects_with_table(
            &view,
            &modules,
            &mut budget,
            None,
            &mut table,
            DeferredReason::Live,
        )
        .unwrap();
        assert!(
            skipped
                .iter()
                .any(|skip| skip.reason.contains(PIN_BUDGET_STOP_DETAIL)),
            "the shortcut stops the scan: {skipped:?}"
        );
        assert_eq!(table.stats().admits, 1, "no acquire ran past the shortcut");
        assert_eq!(
            table.stats().defers,
            1,
            "the pre-open stop counts in the census defers"
        );
        drop(live);
    }

    /// One-shot wording twin: a one-shot lane never retries, so its
    /// budget stop says the run does not retry instead of waiting
    /// for a next tick that never comes.
    #[test]
    fn handle_table_inspect_stop_names_no_retry() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let mut budget = CaptureWorkBudget::default();
        let view = ProcessView::open_with_budget(ProcessViewId(7), std::process::id(), &mut budget)
            .unwrap();
        let modules = pin_wait_modules(&view, dir.path(), 1, &mut budget);
        let mut table = HandleTable::new(1);
        // One live row at the cap: the Held is kept, so no prune can
        // free room and the fresh pin must stop.
        let fill = dir.path().join("fill.so");
        std::fs::write(&fill, b"fill-bytes").unwrap();
        let metadata = std::fs::metadata(&fill).unwrap();
        let maps = ObjectKey {
            device: Device {
                major: u64::from(libc::major(metadata.dev())),
                minor: u64::from(libc::minor(metadata.dev())),
            },
            inode: metadata.ino(),
        };
        let proved = ProvedEntry::for_test(
            std::fs::File::open(&fill).unwrap(),
            maps,
            "fill-digest",
            None,
        );
        let ProvedEntry { file, meta } = proved;
        let held = match table.acquire(file, &meta, DeferredReason::Live) {
            AcquireOutcome::Held(held) => held,
            AcquireOutcome::Deferred(reason) => {
                panic!("prefill admits: deferred with {reason:?}")
            }
        };
        assert!(held.inserted);
        let (pins, skipped) = pin_scanned_view_objects_with_table(
            &view,
            &modules,
            &mut budget,
            None,
            &mut table,
            DeferredReason::Inspect,
        )
        .unwrap();
        assert_eq!(
            pins.entry_count_for_test(),
            0,
            "the pin stops at the full table: {skipped:?}"
        );
        assert!(
            !skipped.iter().any(|skip| skip.reason.contains("next tick")),
            "no next tick in a one-shot lane: {skipped:?}"
        );
        assert!(
            skipped
                .iter()
                .any(|skip| skip.reason.contains("the run does not retry")),
            "the stop names the terminal wait: {skipped:?}"
        );
        drop(held);
    }

    /// Handle-table twin (script B, file replaced between two acquires
    /// of one maps key) of
    /// `review_one_scan_must_not_hold_more_than_a_thousand_libraries`:
    /// the replacement files its own row — never a silent share — with
    /// no gaps while the table holds room, and `len` stays within the
    /// cap. The 1001 case cannot return: routing is by proven file
    /// identity, and the cap is checked at every insert.
    #[test]
    fn handle_table_replacement_files_two_rows_without_exceeding_cap() {
        let dir = tempfile::tempdir().unwrap();
        let lower = dir.path().join("lib.so");
        let upper = dir.path().join("lib.so.1");
        std::fs::write(&lower, b"same-bytes").unwrap();
        std::fs::write(&upper, b"same-bytes").unwrap();
        // One maps key (the merged mapping), two kernel files, one
        // digest: only the proven file identity routes them apart.
        let maps = {
            let metadata = std::fs::metadata(&lower).unwrap();
            ObjectKey {
                device: Device {
                    major: u64::from(libc::major(metadata.dev())),
                    minor: u64::from(libc::minor(metadata.dev())),
                },
                inode: metadata.ino(),
            }
        };
        let mut table = HandleTable::new(2);
        let first = acquire_held_for_test(
            &mut table,
            ProvedEntry::for_test(
                std::fs::File::open(&lower).unwrap(),
                maps,
                "aa",
                Some(mapped_proof_for_test(maps)),
            ),
            "the lower file admits",
        );
        assert!(first.inserted);
        let second = acquire_held_for_test(
            &mut table,
            ProvedEntry::for_test(
                std::fs::File::open(&upper).unwrap(),
                maps,
                "aa",
                Some(mapped_proof_for_test(maps)),
            ),
            "the replacement admits beside it",
        );
        assert!(
            second.inserted,
            "a replaced file never silently shares the old row"
        );
        assert_eq!(table.len(), 2);
        assert!(
            table.len() <= 2,
            "the replacement stays within the cap, never 1001"
        );
    }

    /// Handle-table twin of `budget_stop_never_starves_a_fully_shared_scan`:
    /// a full table still shares: two borrowers over proven ext4 lender
    /// rows file no new rows and no gaps. The table is pre-filled with
    /// 998 live rows (same rlimit raise and restore as the 1001-handle
    /// twin); the two lenders carry the same ext4 `0xef53` proofs.
    #[test]
    fn handle_table_full_table_shares_without_gaps() {
        const TEST: &str =
            "discovery::identity::tests::handle_table_full_table_shares_without_gaps";
        if !crate::test_support::isolation::enter(TEST, "handle-full-share") {
            return;
        }
        const PREFILL: usize = 998;
        let dir = tempfile::tempdir().unwrap();
        let current = crate::test_support::isolation::FdLimitGuard::current();
        assert!(
            current.rlim_max >= 2048,
            "the box must allow a wide soft fd limit for the full-table twin"
        );
        let _limit = crate::test_support::isolation::FdLimitGuard::raise_soft_to_hard();
        let mut table = HandleTable::new(crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES);
        let mut live = Vec::new();
        for n in 0..PREFILL {
            let path = dir.path().join(format!("prefill{n:04}.so"));
            std::fs::write(&path, format!("prefill-{n}")).unwrap();
            let metadata = std::fs::metadata(&path).unwrap();
            let maps = ObjectKey {
                device: Device {
                    major: u64::from(libc::major(metadata.dev())),
                    minor: u64::from(libc::minor(metadata.dev())),
                },
                inode: metadata.ino(),
            };
            let held = acquire_held_for_test(
                &mut table,
                ProvedEntry::for_test(
                    std::fs::File::open(&path).unwrap(),
                    maps,
                    &format!("prefill-{n:04}"),
                    None,
                ),
                "prefill admits",
            );
            assert!(held.inserted);
            live.push(held);
        }
        assert_eq!(table.len(), PREFILL);
        // Two lenders with ext4 proofs fill the table exactly.
        let mut lenders = Vec::new();
        for name in ["lend-a.so", "lend-b.so"] {
            let path = dir.path().join(name);
            std::fs::write(&path, b"lender-bytes").unwrap();
            let metadata = std::fs::metadata(&path).unwrap();
            let maps = ObjectKey {
                device: Device {
                    major: u64::from(libc::major(metadata.dev())),
                    minor: u64::from(libc::minor(metadata.dev())),
                },
                inode: metadata.ino(),
            };
            let lender = acquire_held_for_test(
                &mut table,
                ProvedEntry::for_test(
                    std::fs::File::open(&path).unwrap(),
                    maps,
                    "lender",
                    Some(mapped_proof_for_test(maps)),
                ),
                "the lender admits",
            );
            assert!(lender.inserted);
            lenders.push((path, maps, lender));
        }
        assert_eq!(
            table.len(),
            crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES
        );
        // Both borrowers share at the cap: no rows, no gaps.
        for (path, maps, lender) in &lenders {
            let borrower = acquire_held_for_test(
                &mut table,
                ProvedEntry::for_test(std::fs::File::open(path).unwrap(), *maps, "lender", None),
                "a fully shared scan proceeds at the cap",
            );
            assert!(!borrower.inserted, "the share files no new row");
            assert!(
                std::sync::Arc::ptr_eq(lender.handle.arc(), borrower.handle.arc()),
                "the borrower shares the lender's fd",
            );
            assert_eq!(borrower.mapped, lender.mapped);
        }
        assert_eq!(
            table.len(),
            crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES
        );
        assert_eq!(
            table.stats().admits,
            crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES as u64
        );
        assert_eq!(table.stats().shares, 2);
    }

    /// A manifest over real files with real inspected identities: every
    /// object pins when the table holds room, so trusted tests fail on
    /// budget behavior, never on identity mismatch.
    fn manifest_for_files(paths: &[PathBuf]) -> Manifest {
        use p11scope_manifest::identity::{inspect_file, mapping_file_key, open_object};
        let mut objects = Vec::new();
        let mut provenance = Vec::new();
        for (id, path) in paths.iter().enumerate() {
            let file = open_object(path).unwrap();
            let inspected = inspect_file(&file).unwrap();
            let mapping = mapping_file_key(&file).unwrap();
            let spath = path.to_str().unwrap().to_string();
            objects.push(ObjectRecord {
                id: id as u32,
                path: spath.clone(),
                identity: inspected.identity.clone(),
            });
            provenance.push(ProvenanceObject {
                path: spath,
                device_major: mapping.device_major,
                device_minor: mapping.device_minor,
                inode: mapping.inode,
                identity: inspected.identity,
            });
        }
        Manifest {
            schema: p11scope_manifest::manifest::SCHEMA.into(),
            module_path: paths[0].to_str().unwrap().into(),
            objects,
            provenance_objects: provenance,
            interface_list: Acquisition::Absent,
            surfaces: vec![SurfaceRecord {
                source: SurfaceSource::LegacyFunctionList,
                acquisition: Acquisition::Ok,
                version: Some(Version {
                    major: 2,
                    minor: 40,
                }),
                walk: WalkOutcome::Full,
                functions: Vec::new(),
            }],
            vendor_interfaces: vec![],
            alias_groups: vec![],
            selection_evidence: Default::default(),
            getters: Vec::new(),
        }
    }

    /// Task-3 reservation twin (cap-4 seam, R=3): scans fill `cap - R`,
    /// trusted objects admit with zero trusted gaps, the next scan
    /// defers with the existing budget gap, manifests stay intact, and
    /// the reservation releases after the loop.
    #[test]
    fn handle_table_reservation_holds_rows_for_trusted() {
        let dir = tempfile::tempdir().unwrap();
        let mut budget = CaptureWorkBudget::default();
        let view = ProcessView::open_with_budget(ProcessViewId(7), std::process::id(), &mut budget)
            .unwrap();
        let bytes = std::fs::read("/bin/true").unwrap();
        let mut trusted_paths = Vec::new();
        for n in 0..3 {
            let path = dir.path().join(format!("trusted{n}.so"));
            std::fs::write(&path, &bytes).unwrap();
            trusted_paths.push(path);
        }
        let manifest = manifest_for_files(&trusted_paths);
        let modules = pin_wait_modules(&view, dir.path(), 2, &mut budget);
        let views = vec![view];
        let mut table = HandleTable::new(4);
        table.reserve_rows(3);
        assert_eq!(table.scan_cap(), 1);
        // Scans fill `cap - R`.
        let (pins, skipped) = pin_scanned_view_objects_with_table(
            &views[0],
            &modules[..1],
            &mut budget,
            None,
            &mut table,
            DeferredReason::Live,
        )
        .unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(pins.entry_count_for_test(), 1);
        assert_eq!(table.len(), 1);
        // Trusted objects admit into the reservation with zero gaps.
        let pinning = pin_manifest_objects_deferred_in_views_with_budget_and_filing(
            &manifest,
            &views,
            &mut budget,
            Filing::Acquire(&mut table, DeferredReason::Trusted),
        )
        .unwrap();
        assert_eq!(
            pinning.pins.entry_count_for_test(),
            3,
            "{:?}",
            pinning.skipped
        );
        assert!(
            pinning.skipped.is_empty(),
            "reserved trusted objects take no gaps: {:?}",
            pinning.skipped
        );
        assert_eq!(table.len(), 4);
        // The next scan defers with the existing budget gap.
        let (_pins, skipped) = pin_scanned_view_objects_with_table(
            &views[0],
            &modules[1..],
            &mut budget,
            None,
            &mut table,
            DeferredReason::Live,
        )
        .unwrap();
        assert_eq!(skipped.len(), 1);
        assert!(
            skipped[0].reason.contains(PIN_BUDGET_STOP_DETAIL),
            "the wait names the pre-emptive budget stop: {skipped:?}"
        );
        table.release_rows(3);
        assert_eq!(
            table.scan_cap(),
            4,
            "the reservation releases after the loop"
        );
    }

    /// Task-3 two-manifest twin: two manifests totalling more than 512
    /// objects reserve uncapped — R is the full total, all trusted
    /// objects fit, and scans admit into `cap - R`.
    #[test]
    fn handle_table_reservation_uncapped_past_512() {
        let dir = tempfile::tempdir().unwrap();
        let bytes = std::fs::read("/bin/true").unwrap();
        let mut first_paths = Vec::new();
        let mut second_paths = Vec::new();
        for n in 0..257 {
            let path = dir.path().join(format!("first{n:03}.so"));
            std::fs::write(&path, &bytes).unwrap();
            first_paths.push(path);
        }
        for n in 0..256 {
            let path = dir.path().join(format!("second{n:03}.so"));
            std::fs::write(&path, &bytes).unwrap();
            second_paths.push(path);
        }
        let first = manifest_for_files(&first_paths);
        let second = manifest_for_files(&second_paths);
        let first_path = dir.path().join("first.json");
        let second_path = dir.path().join("second.json");
        std::fs::write(&first_path, serde_json::to_vec(&first).unwrap()).unwrap();
        std::fs::write(&second_path, serde_json::to_vec(&second).unwrap()).unwrap();
        // R counts every trusted object with no 512 clamp.
        let reserved = crate::discovery::engine::count_trusted_reservation_rows(
            &[first_path, second_path],
            &[],
        );
        assert_eq!(reserved, 513);
        let mut budget = CaptureWorkBudget::default();
        let view = ProcessView::open_with_budget(ProcessViewId(7), std::process::id(), &mut budget)
            .unwrap();
        let mut table = HandleTable::new(600);
        table.reserve_rows(reserved.min(table.cap()));
        assert_eq!(table.scan_cap(), 87);
        // Scans admit into `cap - R` first, like the startup order.
        let views = vec![view];
        let modules = pin_wait_modules(&views[0], dir.path(), 88, &mut budget);
        let (pins, skipped) = pin_scanned_view_objects_with_table(
            &views[0],
            &modules[..87],
            &mut budget,
            None,
            &mut table,
            DeferredReason::Live,
        )
        .unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(pins.entry_count_for_test(), 87);
        assert_eq!(table.len(), 87);
        // All trusted objects fit with zero gaps.
        for manifest in [&first, &second] {
            let pinning = pin_manifest_objects_deferred_in_views_with_budget_and_filing(
                manifest,
                &views,
                &mut budget,
                Filing::Acquire(&mut table, DeferredReason::Trusted),
            )
            .unwrap();
            assert!(
                pinning.skipped.is_empty(),
                "reserved trusted objects take no gaps: {:?}",
                pinning.skipped
            );
        }
        assert_eq!(table.len(), 600);
        // The next scan defers with the existing budget gap.
        let (_pins, skipped) = pin_scanned_view_objects_with_table(
            &views[0],
            &modules[87..],
            &mut budget,
            None,
            &mut table,
            DeferredReason::Live,
        )
        .unwrap();
        assert_eq!(skipped.len(), 1);
        assert!(
            skipped[0].reason.contains(PIN_BUDGET_STOP_DETAIL),
            "the 88th scan pin waits: {skipped:?}"
        );
        table.release_rows(reserved.min(600));
        assert_eq!(table.scan_cap(), 600);
    }

    /// Task-3 trusted-permanent-gap twin (cap-4 seam, 6 trusted objects):
    /// 4 admit, 2 take the permanent trusted gap, good pins continue,
    /// no retry.
    #[test]
    fn handle_table_trusted_excess_takes_permanent_gap() {
        let dir = tempfile::tempdir().unwrap();
        let bytes = std::fs::read("/bin/true").unwrap();
        let mut paths = Vec::new();
        for n in 0..6 {
            let path = dir.path().join(format!("object{n}.so"));
            std::fs::write(&path, &bytes).unwrap();
            paths.push(path);
        }
        let manifest = manifest_for_files(&paths);
        let mut budget = CaptureWorkBudget::default();
        let view = ProcessView::open_with_budget(ProcessViewId(7), std::process::id(), &mut budget)
            .unwrap();
        let mut table = HandleTable::new(4);
        let pinning = pin_manifest_objects_deferred_in_views_with_budget_and_filing(
            &manifest,
            &[view],
            &mut budget,
            Filing::Acquire(&mut table, DeferredReason::Trusted),
        )
        .unwrap();
        assert_eq!(
            pinning.pins.entry_count_for_test(),
            4,
            "{:?}",
            pinning.skipped
        );
        assert_eq!(pinning.skipped.len(), 2, "{:?}", pinning.skipped);
        for skip in &pinning.skipped {
            assert_eq!(
                skip.reason,
                crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_TRUSTED,
                "excess trusted objects take the permanent gap"
            );
        }
        assert_eq!(table.len(), 4);
    }

    /// Owner 1 (admission refactor), behavior table over the
    /// identity-level entry points: an unproven observation — the view
    /// died mid-pin, a budget stopped the pin, the identity probe was
    /// inconclusive — files a named skip for its view and never rejects
    /// the raw key; the failed view binds nothing through a peer's
    /// proof. Only a PROVEN collision rejects the key (control row,
    /// unchanged). Each fault cell is RED pre-refactor: the failure
    /// rejects the key and nukes the proven peer, or the failed view
    /// binds through the peer.
    #[test]
    fn admission_owner1_unproven_observations_never_reject_nor_bind_through_peers() {
        use crate::discovery::scan::{IO_CEILING_REASON, WORK_CEILING_REASON};
        // Representative production failure outcomes, one per fault
        // class (the typed classification of each real site is pinned
        // by the companion classification table).
        let faults = [
            (
                "death",
                PinOutcome::Gone {
                    evidence: ExitEvidence::ProcessGenerationExited,
                    reason: "process generation exited during discovery".to_string(),
                },
            ),
            (
                "budget-io",
                PinOutcome::Wait {
                    cause: WaitCause::IoCeiling,
                    retry: RetryOwner::ViewRescan,
                    reason: IO_CEILING_REASON.to_string(),
                },
            ),
            (
                "budget-work",
                PinOutcome::Wait {
                    cause: WaitCause::WorkCeiling,
                    retry: RetryOwner::ViewRescan,
                    reason: WORK_CEILING_REASON.to_string(),
                },
            ),
            (
                "mismatch",
                PinOutcome::Unproven {
                    cause: UnprovenCause::IdentityMismatch,
                    reason: "identity_mismatch: the mapping is unavailable but the file now opens as a different one (compared via mountinfo)"
                        .to_string(),
                },
            ),
        ];
        let key = ObjectKey {
            device: Device {
                major: 8,
                minor: 210,
            },
            inode: INODE,
        };
        let module_a = module(key);
        let mut module_b = module(key);
        module_b.view = ProcessViewId(211);
        // The exact-raw shape: same mount namespace, key and path —
        // only the view differs — so the aggregate lookup cannot tell
        // the views apart without per-view proof.
        let raw_a = RawObjectInstance::scanned(&module_a, key, PATH).unwrap();
        let raw_b = RawObjectInstance::scanned(&module_b, key, PATH).unwrap();
        assert_eq!(raw_a, raw_b);
        let proven_peer = || {
            let mut pins = view_pin(&module_a, 1, SHA, 1, false);
            test_fixture::record_scan_ownership(&mut pins, module_a.view, key, PATH);
            pins
        };
        let failed_fresh = |outcome: &PinOutcome| {
            let mut fresh = PinnedObjects::empty();
            let mut skipped = Vec::new();
            record_scanned_candidate(
                &mut fresh,
                module_b.view,
                raw_b.clone(),
                Err(outcome.clone()),
                &mut skipped,
                true,
            );
            (fresh, skipped)
        };

        for (fault, outcome) in &faults {
            // Row `record`: the failure files a named skip, never a
            // key rejection. (No-nuke and fence legs are N/A here:
            // record neither binds nor merges.)
            let (fresh, skipped) = failed_fresh(outcome);
            assert!(
                !fresh.rejects(key),
                "record [{fault}]: an unproven observation must not reject the key"
            );
            // Controller ruling 17:27 (I3): every healable budget
            // wait files PIN_WAIT_SUBJECT, as on dev — so the
            // [budget-io] and [budget-work] rows keep their named
            // skip under the wait subject, not the object path.
            let want_subject = match outcome {
                PinOutcome::Wait { .. } => PIN_WAIT_SUBJECT,
                _ => PATH,
            };
            assert!(
                skipped.iter().any(|skip| skip.subject == want_subject),
                "record [{fault}]: the failed view keeps its named skip: {skipped:?}"
            );

            // Row `absorb`, leg A (no-nuke): the carried failure never
            // nukes the retained proven pin.
            let mut retained = proven_peer();
            let (fresh, _) = failed_fresh(outcome);
            let absorb_skips = retained.absorb(fresh);
            assert_eq!(
                retained.pinned().count(),
                1,
                "absorb [{fault}]: the proven peer survives the carried failure"
            );
            assert!(
                !retained.rejects(key),
                "absorb [{fault}]: the key stays admitted"
            );
            assert!(
                !absorb_skips
                    .iter()
                    .any(|skip| skip.reason.contains("ambiguous")),
                "absorb [{fault}]: no ambiguity without a proven collision: {absorb_skips:?}"
            );

            // Row `bind`, leg B (fence): the failed view's module — no
            // pin, no ownership, only a named skip — binds nothing
            // through the peer's identical raw.
            let mut pins = proven_peer();
            let (bound, binding_skips) =
                bind_scanned_modules(std::slice::from_ref(&module_b), &mut pins);
            assert!(
                bound.is_empty(),
                "bind [{fault}]: the failed view must not bind through the peer ({} bound)",
                bound.len()
            );
            assert!(
                binding_skips.iter().any(|skip| skip.subject == PATH),
                "bind [{fault}]: the unbound module stays a named skip: {binding_skips:?}"
            );
            // Peer control: the proving view still binds its own module.
            let mut pins = proven_peer();
            let (bound, _) = bind_scanned_modules(std::slice::from_ref(&module_a), &mut pins);
            assert_eq!(bound.len(), 1, "bind [{fault}]: the peer proof still binds");

            // Row `resolve`: direct `id_for_scanned` enforcement.
            let pins = proven_peer();
            assert!(
                pins.id_for_scanned(&module_b, key, PATH).is_none(),
                "resolve [{fault}]: no proof, no resolution"
            );
            assert!(
                pins.id_for_scanned(&module_a, key, PATH).is_some(),
                "resolve [{fault}]: the peer proof still resolves"
            );

            // Row `sweep`: the proven pin stays the unique raw-key
            // match after the failed observation merges.
            let mut pins = proven_peer();
            let peer_id = pins.id_for_scanned(&module_a, key, PATH).unwrap();
            let (fresh, _) = failed_fresh(outcome);
            pins.absorb(fresh);
            assert_eq!(
                pins.sweep_match_keys().get(&key),
                Some(&peer_id),
                "sweep [{fault}]: the proven pin stays routable"
            );
        }

        // Row `collision` (control, unchanged): two proven different
        // files under one key still reject the key globally.
        let dir = tempfile::tempdir().unwrap();
        let mut first = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut first, &backing_file(&dir, "first.so"));
        let mut second = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut second, &backing_file(&dir, "second.so"));
        second.by_id.values_mut().next().unwrap().mapping.mount_id += 1;
        first.absorb(second);
        assert!(first.rejects(key), "collision: the key still rejects");
        assert_eq!(first.pinned().count(), 0, "collision: no pin survives");
    }

    /// Owner 1 (admission refactor), classification table: every pin
    /// failure site names its closed cause. Each row feeds a site's
    /// classifier the exact production input and pins the cause plus
    /// the preserved reason text. Behavior preservation is proved by
    /// the unchanged suite staying green: every existing pin-failure
    /// test exercises its site through the new typed path and
    /// asserts identical skips and verdicts.
    #[test]
    fn admission_owner1_every_pin_failure_site_names_its_closed_cause() {
        use crate::discovery::scan::{
            COLLECTION_STOP_REASON, INTERFACE_WINDOW_CEILING_REASON, IO_CEILING_REASON,
            SCAN_CLOCK_REASON, SCAN_DEADLINE_REASON, TABLE_WINDOW_CEILING_REASON,
            WORK_CEILING_REASON,
        };

        // Inspect boundary: the closed stop vocabulary classifies
        // exactly; the reason text is preserved byte for byte.
        for (stop, cause) in [
            (IO_CEILING_REASON, WaitCause::IoCeiling),
            (WORK_CEILING_REASON, WaitCause::WorkCeiling),
            (SCAN_DEADLINE_REASON, WaitCause::Deadline),
            (SCAN_CLOCK_REASON, WaitCause::ClockUnavailable),
            (TABLE_WINDOW_CEILING_REASON, WaitCause::TableWindowCeiling),
            (
                INTERFACE_WINDOW_CEILING_REASON,
                WaitCause::InterfaceWindowCeiling,
            ),
        ] {
            let error = format!("read failed: {stop}");
            assert_eq!(
                PinOutcome::for_inspect_error(&error),
                PinOutcome::Wait {
                    cause,
                    retry: RetryOwner::ViewRescan,
                    reason: error.clone(),
                },
                "inspect [{stop}] waits for a fresh pass"
            );
        }
        // A collection stop is never retried: missing evidence, not
        // a wait.
        let stopped = format!("read failed: {COLLECTION_STOP_REASON}");
        assert_eq!(
            PinOutcome::for_inspect_error(&stopped),
            PinOutcome::Unproven {
                cause: UnprovenCause::CollectionStopped,
                reason: stopped.clone(),
            },
            "inspect [collection stop] is unproven, never a wait"
        );
        // Any other read or parse failure is missing evidence with
        // its exact text preserved.
        for error in [
            "read failed: Input/output error (os error 5)",
            "read failed: synthetic stop nobody latches",
            "metadata failed: stale handle",
            "not a regular file",
            "short read: 3 of 9 bytes",
            "ELF parse: corrupt segment ranges",
        ] {
            assert_eq!(
                PinOutcome::for_inspect_error(error),
                PinOutcome::Unproven {
                    cause: UnprovenCause::InspectFailed,
                    reason: error.to_string(),
                },
                "inspect [{error}] is missing evidence"
            );
        }

        // Opens: handle exhaustion waits whatever the view's
        // liveness; any other open failure on a dead view is Gone,
        // on a live view Unproven — with identical reason text.
        let live = ProcessView::open(ProcessViewId(240), std::process::id()).unwrap();
        assert!(live.still_the_same());
        let dead =
            crate::process::reused_process_view_for_test(ProcessViewId(241), std::process::id())
                .unwrap();
        assert!(!dead.still_the_same());
        let mapped = |errno: Option<i32>| MappedOpenError {
            reason: "opening object: probe".into(),
            foreign_target_root: None,
            errno,
        };
        for errno in [libc::EMFILE, libc::ENFILE] {
            for view in [&live, &dead] {
                let failure = mapped(Some(errno));
                assert_eq!(
                    PinOutcome::for_mapped_open_error(view, &failure),
                    PinOutcome::Wait {
                        cause: WaitCause::HandleExhaustion,
                        retry: RetryOwner::ViewRescan,
                        reason: failure.gap_reason(),
                    },
                    "mapped open [errno {errno}] waits"
                );
            }
        }
        let ordinary = mapped(Some(libc::ENOENT));
        assert_eq!(
            PinOutcome::for_mapped_open_error(&live, &ordinary),
            PinOutcome::Unproven {
                cause: UnprovenCause::OpenFailed,
                reason: ordinary.gap_reason(),
            },
            "mapped open [live] is missing evidence"
        );
        assert_eq!(
            PinOutcome::for_mapped_open_error(&dead, &ordinary),
            PinOutcome::Gone {
                evidence: ExitEvidence::ProcessGenerationExited,
                reason: ordinary.gap_reason(),
            },
            "mapped open [dead] is gone"
        );
        let object = |errno: Option<i32>| OpenObjectError {
            reason: "open failed: probe".into(),
            errno,
        };
        assert_eq!(
            PinOutcome::for_open_object_error(&live, object(Some(libc::EMFILE))),
            PinOutcome::Wait {
                cause: WaitCause::HandleExhaustion,
                retry: RetryOwner::ViewRescan,
                reason: "open failed: probe".into(),
            },
            "object open [exhausted] waits"
        );
        assert_eq!(
            PinOutcome::for_open_object_error(&live, object(Some(libc::EACCES))),
            PinOutcome::Unproven {
                cause: UnprovenCause::OpenFailed,
                reason: "open failed: probe".into(),
            },
            "object open [live] is missing evidence"
        );
        assert_eq!(
            PinOutcome::for_open_object_error(&dead, object(None)),
            PinOutcome::Gone {
                evidence: ExitEvidence::ProcessGenerationExited,
                reason: "open failed: probe".into(),
            },
            "object open [dead] is gone"
        );

        // View-level read failures pair with the liveness proof.
        assert_eq!(
            PinOutcome::for_view_error(&live, "mount table unreadable".into()),
            PinOutcome::Unproven {
                cause: UnprovenCause::IdentityUnreadable,
                reason: "mount table unreadable".into(),
            },
            "view error [live] is missing evidence"
        );
        assert_eq!(
            PinOutcome::for_view_error(&dead, "mount table unreadable".into()),
            PinOutcome::Gone {
                evidence: ExitEvidence::ProcessGenerationExited,
                reason: "mount table unreadable".into(),
            },
            "view error [dead] is gone"
        );

        // Map-files fallback arms keep their typed meaning.
        assert_eq!(
            PinOutcome::for_map_files_refusal(
                "gap".into(),
                PinMapFilesRefusal::Wait("handles out".into())
            ),
            PinOutcome::Wait {
                cause: WaitCause::HandleExhaustion,
                retry: RetryOwner::ViewRescan,
                reason: "gap (map_files fallback: handles out)".into(),
            },
            "fallback [wait] waits"
        );
        assert_eq!(
            PinOutcome::for_map_files_refusal(
                "gap".into(),
                PinMapFilesRefusal::Unproven("no range".into())
            ),
            PinOutcome::Unproven {
                cause: UnprovenCause::FallbackUnproven,
                reason: "gap (map_files fallback: no range)".into(),
            },
            "fallback [unproven] is missing evidence"
        );
        assert_eq!(
            PinOutcome::for_map_files_refusal(
                "gap".into(),
                PinMapFilesRefusal::Refused("two files".into())
            ),
            PinOutcome::Unproven {
                cause: UnprovenCause::FallbackRefused,
                reason: "two files".into(),
            },
            "fallback [refused] is missing evidence"
        );

        // Single-cause sites own their exact production text.
        let key = ObjectKey {
            device: Device {
                major: 8,
                minor: 210,
            },
            inode: INODE,
        };
        assert_eq!(
            PinOutcome::for_pre_proof_missing(
                "a pre-copy-up pin without a proven candidate index was refused"
            ),
            PinOutcome::Unproven {
                cause: UnprovenCause::ProofMissing,
                reason: "a pre-copy-up pin without a proven candidate index was refused".into(),
            },
            "pre-copy-up without a candidate has no proof"
        );
        assert_eq!(
            PinOutcome::for_mountinfo_unreadable(),
            PinOutcome::Unproven {
                cause: UnprovenCause::IdentityUnreadable,
                reason: "the target mount table is unreadable; the pre-copy-up pin was refused"
                    .into(),
            },
            "unreadable mount table is missing evidence"
        );
        assert_eq!(
            PinOutcome::for_pre_candidate_diverged(),
            PinOutcome::Unproven {
                cause: UnprovenCause::ProofMissing,
                reason: "the proven lower candidate is not in the target's mount table; the pin was refused"
                    .into(),
            },
            "diverged lower candidate has no proof"
        );
        assert_eq!(
            PinOutcome::for_mapping_unavailable("fstat failed".into()),
            PinOutcome::Unproven {
                cause: UnprovenCause::IdentityUnreadable,
                reason: "mapping identity unavailable: fstat failed".into(),
            },
            "unavailable mapping identity is missing evidence"
        );
        assert_eq!(
            PinOutcome::for_identity_mismatch(key, PATH, key),
            PinOutcome::Unproven {
                cause: UnprovenCause::IdentityMismatch,
                reason: format!(
                    "identity_mismatch: the mapping is {key:?} but {PATH} now opens as {key:?} \
                     (compared via mountinfo)"
                ),
            },
            "mismatching reopen is missing evidence"
        );
        assert_eq!(
            PinOutcome::for_fstat_error("fstat failed: bad fd".into()),
            PinOutcome::Unproven {
                cause: UnprovenCause::IdentityUnreadable,
                reason: "fstat failed: bad fd".into(),
            },
            "fstat failure is missing evidence"
        );
        assert_eq!(
            PinOutcome::for_scanned_check("identity_mismatch: probe".into()),
            PinOutcome::Unproven {
                cause: UnprovenCause::IdentityMismatch,
                reason: "identity_mismatch: probe".into(),
            },
            "scanned-check mismatch is missing evidence"
        );
        assert_eq!(
            PinOutcome::for_prove_error("fstatfs failed: probe".into()),
            PinOutcome::Unproven {
                cause: UnprovenCause::IdentityUnreadable,
                reason: "fstatfs failed: probe".into(),
            },
            "proof error is missing evidence"
        );
        assert_eq!(
            PinOutcome::for_changed_mid_read(),
            PinOutcome::Unproven {
                cause: UnprovenCause::ChangedMidRead,
                reason: "file changed while it was being identified - retry".into(),
            },
            "mid-read change is missing evidence"
        );
    }

    // ---- Scan-custody generation class: every custody mutation and copy
    // site decides from the typed `CustodyGeneration` tag, never from
    // ownership-claim presence. One killing test per site (see the site
    // table in the lane report).

    fn custody_key(minor: u64) -> ObjectKey {
        ObjectKey {
            device: Device { major: 8, minor },
            inode: INODE,
        }
    }

    fn custody_module(key: ObjectKey, view: ProcessViewId) -> ScannedModule {
        let mut m = module(key);
        m.view = view;
        m
    }

    /// Files `view`'s own proven pin for `key` through the production
    /// filing arm; returns the raw it filed.
    fn custody_file(
        pins: &mut PinnedObjects,
        view: ProcessViewId,
        key: ObjectKey,
    ) -> RawObjectInstance {
        let filed = view_pin(&custody_module(key, view), 1, SHA, 1, false);
        let entry = filed.by_id.values().next().unwrap().clone();
        let raw = entry.raw.clone();
        let mut skipped = Vec::new();
        record_scanned_candidate(pins, view, raw.clone(), Ok(entry), &mut skipped, true);
        assert!(skipped.is_empty(), "{skipped:?}");
        raw
    }

    /// The typed custody record for one view: its generation tag plus rows.
    fn custody_of(
        pins: &PinnedObjects,
        view: ProcessViewId,
    ) -> Option<(CustodyGeneration, Vec<RawObjectInstance>)> {
        pins.raw_ownership
            .get(&view)
            .map(|custody| (custody.generation(), custody.iter().cloned().collect()))
    }

    fn strict(pins: &PinnedObjects, key: ObjectKey, view: ProcessViewId) -> Option<PinnedObjectId> {
        pins.id_for_scanned(&custody_module(key, view), key, PATH)
    }

    fn carried(
        pins: &PinnedObjects,
        key: ObjectKey,
        view: ProcessViewId,
    ) -> Option<PinnedObjectId> {
        pins.id_for_scanned_with_carry(&custody_module(key, view), key, PATH, true)
    }

    const RETIRED_EXITED: CustodyGeneration =
        CustodyGeneration::Carried(CarryCause::Retired(RetirementProof::Exited));

    /// Sites: `retire_view_custody` (claims path) + strict/carry resolution.
    /// A retiring view's kept rows become typed carry by its proof; the
    /// strict resolver refuses them while a live peer's fresh custody holds
    /// the raw, and only a carried bind resolves through them.
    #[test]
    fn custody_retirement_tags_kept_rows_as_carry_by_their_proof() {
        let key = custody_key(31);
        let (r, l) = (ProcessViewId(31), ProcessViewId(32));
        let mut pins = PinnedObjects::empty();
        let raw = custody_file(&mut pins, r, key);
        custody_file(&mut pins, l, key);
        let id = strict(&pins, key, r).expect("R resolves through its fresh custody");
        assert_eq!(
            custody_of(&pins, r),
            Some((CustodyGeneration::Fresh, vec![raw.clone()]))
        );
        pins.retire_view_except_proven(r, RetirementProof::Exited, &BTreeSet::from([id]));
        assert_eq!(
            custody_of(&pins, r),
            Some((RETIRED_EXITED, vec![raw.clone()]))
        );
        assert_eq!(strict(&pins, key, r), None, "carry is never fresh proof");
        assert_eq!(
            carried(&pins, key, r),
            Some(id),
            "a carried bind rides its own carry"
        );
        assert_eq!(
            strict(&pins, key, l),
            Some(id),
            "the live peer keeps its proof"
        );

        // IdentityChanged never carries: no custody survives.
        let mut pins = PinnedObjects::empty();
        custody_file(&mut pins, r, key);
        custody_file(&mut pins, l, key);
        let id = strict(&pins, key, r).unwrap();
        pins.retire_view_except_proven(r, RetirementProof::IdentityChanged, &BTreeSet::from([id]));
        assert_eq!(custody_of(&pins, r), None);
    }

    /// Site: `drop_view_claims` retag (N1 class). Dropping a view's
    /// claims retags its fresh custody as carry, and the retag moves
    /// the revision exactly once; dropping an already-claimless
    /// carried view changes nothing.
    #[test]
    fn drop_view_claims_retag_moves_the_revision_once() {
        let key = custody_key(41);
        let (v, w) = (ProcessViewId(41), ProcessViewId(42));
        let mut pins = PinnedObjects::empty();
        let raw = custody_file(&mut pins, v, key);
        custody_file(&mut pins, w, key);
        let revision_before = pins.revision();
        pins.drop_view_claims(v);
        assert_eq!(
            custody_of(&pins, v),
            Some((
                CustodyGeneration::Carried(CarryCause::ClaimsDenied),
                vec![raw.clone()]
            )),
            "the drop retags fresh custody as carry"
        );
        assert_eq!(
            pins.revision(),
            revision_before + 1,
            "the retag bumps the revision exactly once"
        );
        pins.drop_view_claims(v);
        assert_eq!(
            custody_of(&pins, v),
            Some((
                CustodyGeneration::Carried(CarryCause::ClaimsDenied),
                vec![raw]
            )),
            "a second drop changes nothing"
        );
        assert_eq!(pins.revision(), revision_before + 1, "no change, no bump");
    }

    /// Site: `retire_view_custody` (claimless path). Synthetic or
    /// replace-preserved custody without claims is fresh proof while its
    /// view lives, and retiring that view ends it exactly like a view
    /// with claims: kept rows carry, the rest go.
    #[test]
    fn claimless_custody_is_fresh_until_its_view_retires() {
        let key = custody_key(33);
        let (v, w) = (ProcessViewId(33), ProcessViewId(34));
        let filed = view_pin(&custody_module(key, v), 1, SHA, 1, false);
        let mut pins = filed.clone();
        own_all_raws_under(&mut pins, v);
        assert!(pins.view_claims(v).is_none(), "the fixture files no claims");
        let raw = pins.raw_to_id.keys().next().unwrap().clone();
        let id = strict(&pins, key, v).expect("claimless fresh custody is proof");
        assert_eq!(
            strict(&pins, key, w),
            None,
            "claimless fresh custody fences a peer"
        );

        let mut gone = pins.clone();
        gone.retire_view_only_if_proven_gone(v, RetirementProof::Exited);
        assert_eq!(custody_of(&gone, v), None, "no carry: every row retires");

        let revision_before = pins.revision();
        pins.retire_view_except_proven(v, RetirementProof::Exited, &BTreeSet::from([id]));
        assert_eq!(
            custody_of(&pins, v),
            Some((RETIRED_EXITED, vec![raw.clone()]))
        );
        assert_eq!(
            strict(&pins, key, w),
            Some(id),
            "carry does not fence: the claimless carried pin stays resolvable"
        );
        // The tag is content: a retag that removes no row still moves
        // the revision, so an in-flight copy of the fresh tag is fenced.
        assert_eq!(
            pins.revision(),
            revision_before + 1,
            "a claimless retag bumps the revision exactly once"
        );
        // An already-carried set retires again without a retag: no bump.
        let revision_carried = pins.revision();
        pins.retire_view_except_proven(v, RetirementProof::Exited, &BTreeSet::from([id]));
        assert_eq!(custody_of(&pins, v), Some((RETIRED_EXITED, vec![raw])));
        assert_eq!(
            pins.revision(),
            revision_carried,
            "re-retiring carried custody changes nothing"
        );
    }

    /// Site: `drop_view_claims`. A denied view's custody rides as typed
    /// carry; a first cause is never overwritten.
    #[test]
    fn denied_view_custody_rides_as_typed_carry() {
        let key = custody_key(35);
        let (v, w) = (ProcessViewId(35), ProcessViewId(36));
        let mut pins = PinnedObjects::empty();
        let raw = custody_file(&mut pins, v, key);
        custody_file(&mut pins, w, key);
        let id = strict(&pins, key, v).unwrap();
        pins.drop_view_claims(v);
        assert_eq!(
            custody_of(&pins, v),
            Some((
                CustodyGeneration::Carried(CarryCause::ClaimsDenied),
                vec![raw.clone()]
            ))
        );
        assert_eq!(strict(&pins, key, v), None, "W's fresh custody fences V");
        assert_eq!(carried(&pins, key, v), Some(id));

        let mut retired = PinnedObjects::empty();
        custody_file(&mut retired, v, key);
        custody_file(&mut retired, w, key);
        let id = strict(&retired, key, v).unwrap();
        retired.retire_view_except_proven(v, RetirementProof::Exited, &BTreeSet::from([id]));
        retired.drop_view_claims(v);
        assert_eq!(custody_of(&retired, v), Some((RETIRED_EXITED, vec![raw])));
    }

    /// Site: the per-view proof fence. Only fresh custody fences: a peer
    /// rides the alias once its only custodian is carried, and is fenced
    /// while any fresh custodian holds the raw.
    #[test]
    fn only_fresh_custody_fences_a_peer() {
        let key = custody_key(37);
        let (v, w, x) = (ProcessViewId(37), ProcessViewId(38), ProcessViewId(39));
        let mut pins = PinnedObjects::empty();
        custody_file(&mut pins, v, key);
        let id = strict(&pins, key, v).unwrap();
        assert_eq!(strict(&pins, key, w), None, "fresh V fences W");
        pins.drop_view_claims(v);
        assert_eq!(
            strict(&pins, key, w),
            Some(id),
            "carried V does not fence W"
        );
        custody_file(&mut pins, x, key);
        assert_eq!(strict(&pins, key, w), None, "fresh X fences W again");
    }

    /// Sites: `ScanCustody::file_fresh` via the filing arm and
    /// `alias_scanned_module_under`. Fresh proof filed into a carried set
    /// starts a new generation: the old carry rows are discarded, never
    /// promoted.
    #[test]
    fn fresh_filing_into_carried_custody_starts_a_new_generation() {
        let (k1, k2) = (custody_key(41), custody_key(42));
        let (v, l) = (ProcessViewId(41), ProcessViewId(43));
        let mut pins = PinnedObjects::empty();
        custody_file(&mut pins, v, k1);
        custody_file(&mut pins, l, k1);
        let id = strict(&pins, k1, v).unwrap();
        pins.retire_view_except_proven(v, RetirementProof::Exited, &BTreeSet::from([id]));
        assert_eq!(custody_of(&pins, v).map(|(g, _)| g), Some(RETIRED_EXITED));
        let raw2 = custody_file(&mut pins, v, k2);
        assert_eq!(
            custody_of(&pins, v),
            Some((CustodyGeneration::Fresh, vec![raw2]))
        );
        assert_eq!(
            carried(&pins, k1, v),
            None,
            "the discarded carry resolves nothing"
        );

        let mut learned = PinnedObjects::empty();
        custody_file(&mut learned, l, k1);
        let raw1 = custody_file(&mut learned, v, k1);
        learned.drop_view_claims(v);
        // No budget pressure in this generation unit: the alias budget
        // is pinned by the reserved-alias twins, not here.
        let refused =
            learned.alias_scanned_module_under_capped(&custody_module(k1, v), v, usize::MAX);
        assert_eq!(refused, 0);
        assert_eq!(
            custody_of(&learned, v),
            Some((CustodyGeneration::Fresh, vec![raw1]))
        );
    }

    /// Sites: `absorb` and `ScanCustody::merge`. Incoming custody keeps its
    /// tag; mixed generations keep only the fresh rows.
    #[test]
    fn absorb_merges_custody_under_its_generation_tag() {
        let (k1, k2) = (custody_key(44), custody_key(45));
        let (v, l) = (ProcessViewId(44), ProcessViewId(46));
        let carried_set = |key: ObjectKey| {
            let mut pins = PinnedObjects::empty();
            custody_file(&mut pins, v, key);
            custody_file(&mut pins, l, key);
            let id = strict(&pins, key, v).unwrap();
            pins.retire_view_except_proven(v, RetirementProof::Exited, &BTreeSet::from([id]));
            pins
        };
        // Into a set without V: the carry arrives as carry.
        let mut empty = PinnedObjects::empty();
        assert!(empty.absorb(carried_set(k1)).is_empty());
        assert_eq!(custody_of(&empty, v).map(|(g, _)| g), Some(RETIRED_EXITED));
        // Fresh ours, carried theirs: the fresh rows win.
        let mut fresh = PinnedObjects::empty();
        let raw2 = custody_file(&mut fresh, v, k2);
        assert!(fresh.absorb(carried_set(k1)).is_empty());
        assert_eq!(
            custody_of(&fresh, v),
            Some((CustodyGeneration::Fresh, vec![raw2.clone()]))
        );
        // Carried ours, fresh theirs: the fresh rows win.
        let mut ours = carried_set(k1);
        let mut theirs = PinnedObjects::empty();
        custody_file(&mut theirs, v, k2);
        assert!(ours.absorb(theirs).is_empty());
        assert_eq!(
            custody_of(&ours, v),
            Some((CustodyGeneration::Fresh, vec![raw2]))
        );
    }

    /// Site: `replace_view_pins_inner`. Preserved rows rejoin under the
    /// generation that proved them; a rescan's fresh rows win over carry.
    #[test]
    fn replace_restores_preserved_rows_under_their_generation() {
        let key = custody_key(47);
        let (v, l) = (ProcessViewId(47), ProcessViewId(48));
        let mut pins = PinnedObjects::empty();
        let raw = custody_file(&mut pins, v, key);
        custody_file(&mut pins, l, key);
        let id = strict(&pins, key, v).unwrap();
        pins.drop_view_claims(v);
        let mut replaced = pins.clone();
        replaced.replace_view_pins_without_claims(v, PinnedObjects::empty(), &[id]);
        assert_eq!(
            custody_of(&replaced, v),
            Some((
                CustodyGeneration::Carried(CarryCause::ClaimsDenied),
                vec![raw.clone()]
            )),
            "a preserved carried row stays carry"
        );
        assert!(replaced.view_claims(v).is_none(), "no claim was restored");
        // Claims imply fresh custody (controller ruling N7, 02:24): when
        // the replace restores the view's claims, the preserved rows
        // rejoin as fresh proof, never as carry beside a claim.
        let mut reclaimed = pins.clone();
        reclaimed.replace_view_pins(v, PinnedObjects::empty(), &[id]);
        assert_eq!(
            reclaimed.view_claims(v).map(|claims| claims.pins.clone()),
            Some(vec![id]),
            "the replace restores the claim"
        );
        assert_eq!(
            custody_of(&reclaimed, v),
            Some((CustodyGeneration::Fresh, vec![raw.clone()])),
            "restored claims restore fresh custody"
        );
        assert!(reclaimed.claimed_views_with_carried_custody().is_empty());
        let mut rescanned = pins.clone();
        let mut incoming = PinnedObjects::empty();
        let fresh_raw = custody_file(&mut incoming, v, key);
        rescanned.replace_view_pins(v, incoming, &[id]);
        assert_eq!(
            custody_of(&rescanned, v),
            Some((CustodyGeneration::Fresh, vec![fresh_raw])),
            "the rescan's fresh proof wins"
        );
    }

    /// Site: the refusal arm's `view_filed`. A carried row from a previous
    /// generation does not make the view's refusal contradict a filing.
    #[test]
    fn carried_custody_does_not_count_as_this_generations_filing() {
        let key = custody_key(49);
        let (v, l) = (ProcessViewId(49), ProcessViewId(50));
        let mut pins = PinnedObjects::empty();
        custody_file(&mut pins, v, key);
        custody_file(&mut pins, l, key);
        let mut fresh = pins.clone();
        super::test_fixture::record_refusal(
            &mut fresh,
            v,
            &custody_module(key, v),
            key,
            PATH,
            "TEST refused",
        );
        assert!(
            fresh.ambiguous_keys.contains(&key),
            "control: a fresh filing contradicts"
        );
        pins.drop_view_claims(v);
        super::test_fixture::record_refusal(
            &mut pins,
            v,
            &custody_module(key, v),
            key,
            PATH,
            "TEST refused",
        );
        assert!(
            !pins.ambiguous_keys.contains(&key),
            "a carried row proves nothing about this generation"
        );
    }

    /// Sites: content equality and the loader fast path. The tag is
    /// content: a fresh-to-carry change is never "nothing moved".
    #[test]
    fn custody_generation_is_content() {
        let key = custody_key(51);
        let (v, l) = (ProcessViewId(51), ProcessViewId(52));
        let mut pins = PinnedObjects::empty();
        custody_file(&mut pins, v, key);
        custody_file(&mut pins, l, key);
        let mut denied = pins.clone();
        denied.drop_view_claims(v);
        denied.ownership = pins.ownership.clone();
        assert!(!pins.same_pin_content(&denied), "the tag is pin content");
        assert!(!pins.ownership_matches(&denied), "the tag is ownership");
        let loader = strict(&pins, key, v).unwrap();
        assert!(
            pins.preserves_provider_inputs_for_loader(&pins.clone(), loader),
            "control: an identical candidate preserves the inputs"
        );
        assert!(
            !pins.preserves_provider_inputs_for_loader(&denied, loader),
            "a retagged custody is not the same provider input"
        );
        assert!(
            !denied.preserves_provider_inputs_for_loader(&pins, loader),
            "nor in reverse"
        );
    }

    /// Sites: the conservative copy's custody output. The copy keeps a
    /// surviving view's tag and ends every retired view's custody, claims
    /// or not.
    #[test]
    fn conservative_copy_keeps_custody_tags_and_ends_retired_claimless_custody() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        let (k1, k2) = (custody_key(53), custody_key(54));
        let (v, l, c) = (ProcessViewId(53), ProcessViewId(55), ProcessViewId(56));
        let mut pins = PinnedObjects::empty();
        let raw = custody_file(&mut pins, v, k1);
        custody_file(&mut pins, l, k1);
        pins.drop_view_claims(v);
        let mut claimless = view_pin(&custody_module(k2, c), 1, SHA, 1, false);
        own_all_raws_under(&mut claimless, c);
        assert!(pins.absorb(claimless).is_empty());
        assert!(pins.view_claims(c).is_none() && custody_of(&pins, c).is_some());
        let pool = SemanticResourcePool::default();
        let selection = conservative_selection(&pool, BTreeSet::from([c]), BTreeSet::new());
        let reserve = pool.reserver();
        let mut cursor = PinnedConservativeCursor::new();
        finish_conservative_copy(&pins, &mut cursor, &selection, &reserve);
        let copy = cursor.pinned().expect("the copy reaches Ready");
        assert_eq!(
            custody_of(copy, v),
            Some((
                CustodyGeneration::Carried(CarryCause::ClaimsDenied),
                vec![raw]
            ))
        );
        assert_eq!(
            custody_of(copy, c),
            None,
            "the retired claimless view's custody ends"
        );
    }

    /// Shared-raw scrub class: a REFUSED observation fails only its own
    /// view's observation. A proven peer view that filed the same raw (same
    /// namespace, key and path) keeps its pin in either order, through
    /// absorb, and the key stays admitted; the refusing view's own custody
    /// row is dropped.
    #[test]
    fn a_refused_observation_keeps_a_peer_views_proven_pin_on_the_shared_raw() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let refused = || {
            Err(PinOutcome::Unproven {
                cause: UnprovenCause::FallbackRefused,
                reason: "map_files range refused".to_string(),
            })
        };
        for refused_first in [false, true] {
            let mut source = image_pins(&[(key, "aaaaaaaa", 1)]);
            let entry = source.by_id.pop_first().unwrap().1;
            let raw = entry.raw.clone();
            let mut pinned = PinnedObjects::empty();
            let mut skipped = Vec::new();
            let (peer, refuser) = (ProcessViewId(0), ProcessViewId(1));
            if refused_first {
                record_scanned_candidate(
                    &mut pinned,
                    refuser,
                    raw.clone(),
                    refused(),
                    &mut skipped,
                    true,
                );
            }
            record_scanned_candidate(
                &mut pinned,
                peer,
                raw.clone(),
                Ok(entry),
                &mut skipped,
                true,
            );
            if !refused_first {
                record_scanned_candidate(
                    &mut pinned,
                    refuser,
                    raw.clone(),
                    refused(),
                    &mut skipped,
                    true,
                );
            }
            assert_eq!(
                pinned.pinned().count(),
                1,
                "[refused_first={refused_first}] the proven peer survives the refusal"
            );
            assert!(pinned.raw_to_id.contains_key(&raw));
            assert!(
                pinned
                    .raw_ownership
                    .get(&peer)
                    .is_some_and(|custody| custody.contains(&raw)),
                "[refused_first={refused_first}] the peer keeps its custody row"
            );
            assert!(
                !pinned
                    .raw_ownership
                    .get(&refuser)
                    .is_some_and(|custody| custody.contains(&raw)),
                "[refused_first={refused_first}] the refusing view files nothing"
            );
            assert!(!pinned.rejects(key));
            assert!(pinned.refused_keys.contains(&(refuser, key)));
            assert!(
                skipped
                    .iter()
                    .any(|skip| skip.reason == "map_files range refused"),
                "the refusal keeps its named skip: {skipped:?}"
            );
            let mut aggregate = PinnedObjects::empty();
            skipped.extend(aggregate.absorb(pinned));
            assert_eq!(aggregate.pinned().count(), 1);
            assert!(!aggregate.rejects(key));
        }
    }

    /// Healthy twin of the shared-raw scrub: a refusal with no peer custody
    /// still scrubs the raw it alone filed (the self-contradiction path).
    #[test]
    fn a_refused_observation_without_a_peer_scrubs_its_own_filing() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let mut source = image_pins(&[(key, "aaaaaaaa", 1)]);
        let entry = source.by_id.pop_first().unwrap().1;
        let raw = entry.raw.clone();
        let mut pinned = PinnedObjects::empty();
        let mut skipped = Vec::new();
        let view = ProcessViewId(0);
        record_scanned_candidate(
            &mut pinned,
            view,
            raw.clone(),
            Ok(entry),
            &mut skipped,
            true,
        );
        record_scanned_candidate(
            &mut pinned,
            view,
            raw.clone(),
            Err(PinOutcome::Unproven {
                cause: UnprovenCause::FallbackRefused,
                reason: "map_files range refused".to_string(),
            }),
            &mut skipped,
            true,
        );
        assert!(
            !pinned.raw_to_id.contains_key(&raw),
            "the lone filing is scrubbed"
        );
        assert_eq!(pinned.pinned().count(), 0);
    }

    #[test]
    fn extract_proof_pins_carries_own_and_entry_pins_without_verdicts() {
        // Proof-scoped extraction: the own file entry (by object id)
        // plus the table-entry dependency entries (by content),
        // with their raw mappings — and nothing else (no foreign
        // entries, no rejections, no claims). An unknown object
        // extracts to nothing; a missing entry dependency merely
        // skips.
        use std::collections::BTreeSet;
        let key = overlay(880);
        let dep = overlay(881);
        let mut main = module(key);
        main.tables[0].entries.push(ScannedEntry {
            name: "C_Dependency",
            object: dep,
            object_path: PATH.into(),
            file_offset: 0x2200,
        });
        let mut store = PinnedObjects::empty();
        assert!(
            store
                .absorb(view_pin(&main, 8800, SHA, 1, false))
                .is_empty()
        );
        // One scan, one mount namespace: the dependency pin files
        // under the proving main's namespace, as production scans
        // do, so the entry raw resolves to it.
        let mut dep_module = module(dep);
        dep_module.mount_namespace = main.mount_namespace;
        assert!(
            store
                .absorb(view_pin(&dep_module, 8801, SHA, 1, false))
                .is_empty()
        );
        let foreign = overlay(882);
        assert!(
            store
                .absorb(view_pin(&module(foreign), 8802, SHA, 1, false))
                .is_empty()
        );
        store.reapply_rejected_keys(&BTreeSet::from([overlay(883)]));
        let own_id = store
            .id_for_scanned(&main, main.key, &main.path)
            .expect("the own file resolves");
        let dep_id = store
            .id_for_scanned(&main, dep, PATH)
            .expect("the entry dependency resolves");
        let foreign_id = store
            .id_for_scanned(&module(foreign), foreign, PATH)
            .expect("the foreign file resolves in the source");
        let extracted = store
            .extract_proof_pins(own_id, &main)
            .expect("the own file extracts");
        assert!(
            extracted.summary(own_id).is_some(),
            "the extraction carries the own file"
        );
        assert!(
            extracted.summary(dep_id).is_some(),
            "the extraction carries the entry dependency"
        );
        assert!(
            extracted.summary(foreign_id).is_none(),
            "the extraction carries no foreign entry"
        );
        assert_eq!(
            extracted.id_for_scanned(&main, main.key, &main.path),
            Some(own_id),
            "the own raw resolves in the extraction"
        );
        assert!(
            extracted.rejected_keys.is_empty(),
            "the extraction carries no verdicts"
        );
        assert!(
            extracted.ownership.is_empty(),
            "the extraction carries no claims"
        );
        assert_eq!(
            extracted.next_id, store.next_id,
            "the extraction preserves the id upper bound"
        );
        // An unknown object extracts to nothing, and a missing
        // dependency merely skips.
        assert!(
            PinnedObjects::empty()
                .extract_proof_pins(own_id, &main)
                .is_none(),
            "an unresolvable own file extracts to nothing"
        );
        assert!(
            store
                .extract_proof_pins(PinnedObjectId(4242), &main)
                .is_none(),
            "an unknown object extracts to nothing"
        );
        let mut store = PinnedObjects::empty();
        assert!(
            store
                .absorb(view_pin(&main, 8803, SHA, 1, false))
                .is_empty()
        );
        let solo_id = store
            .id_for_scanned(&main, main.key, &main.path)
            .expect("the solo file resolves");
        let partial = store
            .extract_proof_pins(solo_id, &main)
            .expect("the own file still extracts");
        let partial_own = partial
            .id_for_scanned(&main, main.key, &main.path)
            .expect("the own raw resolves in the partial extraction");
        assert!(
            partial.summary(partial_own).is_some(),
            "the partial extraction carries the own file"
        );
        assert!(
            partial.id_for_scanned(&main, dep, PATH).is_none(),
            "the missing dependency merely skips"
        );
    }

    #[test]
    fn extract_proof_pins_collects_every_wanted_id() {
        // Several wanted ids (the own file plus two table-entry
        // dependencies) extract together: every wanted entry and raw
        // mapping lands, foreign entries stay behind. Guards the
        // one-pass rewrite: a dropped wanted id loses an entry here.
        use std::collections::BTreeSet;
        let key = overlay(890);
        let dep_a = overlay(891);
        let dep_b = overlay(892);
        let mut main = module(key);
        main.tables[0].entries.push(ScannedEntry {
            name: "C_Dependency_A",
            object: dep_a,
            object_path: PATH.into(),
            file_offset: 0x2200,
        });
        main.tables[0].entries.push(ScannedEntry {
            name: "C_Dependency_B",
            object: dep_b,
            object_path: PATH.into(),
            file_offset: 0x2300,
        });
        let mut store = PinnedObjects::empty();
        assert!(
            store
                .absorb(view_pin(&main, 8900, SHA, 1, false))
                .is_empty()
        );
        // One scan, one mount namespace: each dependency pin files
        // under the proving main's namespace, as production scans
        // do, so the entry raws resolve to them.
        let mut dep_module_a = module(dep_a);
        dep_module_a.mount_namespace = main.mount_namespace;
        assert!(
            store
                .absorb(view_pin(&dep_module_a, 8901, SHA, 1, false))
                .is_empty()
        );
        let mut dep_module_b = module(dep_b);
        dep_module_b.mount_namespace = main.mount_namespace;
        assert!(
            store
                .absorb(view_pin(&dep_module_b, 8902, SHA, 1, false))
                .is_empty()
        );
        let foreign = overlay(893);
        assert!(
            store
                .absorb(view_pin(&module(foreign), 8903, SHA, 1, false))
                .is_empty()
        );
        let own_id = store
            .id_for_scanned(&main, main.key, &main.path)
            .expect("the own file resolves");
        let dep_a_id = store
            .id_for_scanned(&main, dep_a, PATH)
            .expect("dependency A resolves");
        let dep_b_id = store
            .id_for_scanned(&main, dep_b, PATH)
            .expect("dependency B resolves");
        let foreign_id = store
            .id_for_scanned(&module(foreign), foreign, PATH)
            .expect("the foreign file resolves in the source");
        let extracted = store
            .extract_proof_pins(own_id, &main)
            .expect("the own file extracts");
        let wanted = BTreeSet::from([own_id, dep_a_id, dep_b_id]);
        let extracted_ids: BTreeSet<PinnedObjectId> = extracted.by_id.keys().copied().collect();
        assert_eq!(
            extracted_ids, wanted,
            "the extraction carries exactly the wanted entries"
        );
        let mapped_ids: BTreeSet<PinnedObjectId> = extracted.raw_to_id.values().copied().collect();
        assert_eq!(
            mapped_ids, wanted,
            "the extraction maps exactly the wanted raws"
        );
        assert!(
            extracted.summary(foreign_id).is_none(),
            "the extraction carries no foreign entry"
        );
        assert!(
            extracted
                .id_for_scanned(&module(foreign), foreign, PATH)
                .is_none(),
            "the foreign raw resolves nowhere in the extraction"
        );
    }

    #[test]
    fn raw_aliased_ids_covers_owned_and_global_aliases_only() {
        // The prebuilt reclaim set: view-owned raws and global
        // (mount-namespace-less) raws name their objects; a raw
        // neither owned nor global names nothing.
        use std::collections::BTreeSet;
        let key = overlay(890);
        let main = module(key);
        let mut store = PinnedObjects::empty();
        assert!(
            store
                .absorb(view_pin(&main, 8900, SHA, 1, false))
                .is_empty()
        );
        let owned_id = store
            .id_for_scanned(&main, main.key, &main.path)
            .expect("the own file resolves");
        let view = crate::process::ProcessViewId(90);
        store
            .raw_ownership
            .entry(view)
            .or_default()
            .file_fresh(RawObjectInstance::scanned(&main, main.key, &main.path).unwrap());
        let global_key = overlay(891);
        let global_module = module(global_key);
        assert!(
            store
                .absorb(view_pin(&global_module, 8901, SHA, 1, false))
                .is_empty()
        );
        let global_id = store
            .id_for_scanned(&global_module, global_module.key, &global_module.path)
            .expect("the global file resolves");
        // Globalize its raw in place (production global raws come
        // from manifest/prearm pins; the shape is what matters).
        let global_raw =
            RawObjectInstance::scanned(&global_module, global_module.key, &global_module.path)
                .unwrap();
        let mut globalized = global_raw.clone();
        globalized.mount_namespace = None;
        store.raw_to_id.remove(&global_raw);
        store.raw_to_id.insert(globalized, global_id);
        let lone_key = overlay(892);
        let lone_module = module(lone_key);
        assert!(
            store
                .absorb(view_pin(&lone_module, 8902, SHA, 1, false))
                .is_empty()
        );
        let lone_id = store
            .id_for_scanned(&lone_module, lone_module.key, &lone_module.path)
            .expect("the lone file resolves");
        let aliased = store.raw_aliased_ids();
        assert_eq!(
            aliased,
            BTreeSet::from([owned_id, global_id]),
            "owned and global raws alias; the lone raw aliases nothing"
        );
        assert!(!aliased.contains(&lone_id), "the lone id stays reclaimable");
    }

    #[test]
    fn proving_pins_conflict_checks_own_and_entry_digests() {
        // Target-identity check: any shared raw observation (the
        // module's own file or a table-entry dependency) with both
        // digests present and unequal conflicts, so the harvest
        // refuses instead of aliasing against a different file.
        // Identical digests, missing entries and missing digests
        // never conflict (a missing digest proves no change).
        let key = overlay(893);
        let dep = overlay(894);
        let mut main = module(key);
        // Only the pushed dependency names a table entry: the
        // fixture's own-keyed entry would re-cover the own raw
        // through the entry loop and mask the own-leg mutant.
        main.tables[0].entries.clear();
        main.tables[0].entries.push(ScannedEntry {
            name: "C_Dependency",
            object: dep,
            object_path: PATH.into(),
            file_offset: 0x2200,
        });
        let mut dep_module = module(dep);
        dep_module.mount_namespace = main.mount_namespace;
        let store_for = |own_sha: &str, dep_sha: &str| {
            let mut store = PinnedObjects::empty();
            assert!(
                store
                    .absorb(view_pin(&main, 8930, own_sha, 1, false))
                    .is_empty()
            );
            assert!(
                store
                    .absorb(view_pin(&dep_module, 8931, dep_sha, 1, false))
                    .is_empty()
            );
            store
        };
        let own_a = "a1".repeat(32);
        let own_b = "b2".repeat(32);
        let dep_a = "c3".repeat(32);
        let dep_b = "d4".repeat(32);
        let source = store_for(&own_a, &dep_a);
        assert!(
            store_for(&own_b, &dep_a).proving_pins_conflict(&source, &main),
            "a different own-file digest conflicts"
        );
        assert!(
            store_for(&own_a, &dep_b).proving_pins_conflict(&source, &main),
            "a different entry-dep digest conflicts"
        );
        assert!(
            !store_for(&own_a, &dep_a).proving_pins_conflict(&source, &main),
            "identical digests never conflict"
        );
        assert!(
            !PinnedObjects::empty().proving_pins_conflict(&source, &main),
            "missing target entries never conflict"
        );
        assert!(
            !store_for("", "").proving_pins_conflict(&source, &main),
            "missing digests never conflict"
        );
    }

    fn refused_by_fallback() -> Result<Entry, PinOutcome> {
        Err(PinOutcome::Unproven {
            cause: UnprovenCause::FallbackRefused,
            reason: "map_files range refused".to_string(),
        })
    }

    /// Shared-raw scrub, stale-claim site: a view that filed a raw and
    /// then refused it, with a fresh peer sharing the raw, loses its own
    /// claim on the object with its custody row. The peer keeps both.
    mod refusal_shield;
}
