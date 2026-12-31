//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/scan.rs

use super::*;
use scopekit_procfs::mountinfo::MAX_MOUNTINFO_BYTES;
use std::time::Duration;

mod budget_admission;
mod budget_resume;
mod budget_test_views;

/// One operation's proof allowance on every pass: the pin-time
/// self-mapping probe reads through `allowed_io`, so its proof range
/// is this per-operation leg, never the ordinary maps scanner's byte
/// cap above. Equal to `ScanLimits::default().per_object_bytes` —
/// the initial pin and every retry offer the same range — pinned by
/// `learned_retry_total_covers_each_operation_proof_range`, which
/// derives the retry total from the default and fails on any drift.
pub(crate) const PROOF_PER_OPERATION_IO_BYTES: u64 = 256 * 1024 * 1024;

/// Worst-case re-proof I/O for one learned-pin retry: a full mount
/// table plus one full per-operation maps proof plus a chunk of
/// lookahead and margin. A retry re-proves only these two bounded
/// operations (the mountinfo re-read and the pin-time maps probe)
/// through its fresh isolated budget — never capture credit — so the
/// total covers their joint worst case instead of the capture total.
/// The total stays above the mount-table cap plus the probe's full
/// per-operation range, so a retry re-proves from scratch with the
/// same per-operation range the initial pass used: the shared total
/// never binds before the per-operation caps, so a retry never cuts
/// a proof the initial pin completes.
/// Over-limit tables refuse identically on both paths. Derived from
/// the caps above, never a smaller fixed number.
pub(crate) const LEARNED_RETRY_TOTAL_IO_BYTES: u64 =
    MAX_MOUNTINFO_BYTES + PROOF_PER_OPERATION_IO_BYTES + READ_CHUNK as u64;

// ponytail: this independent ceiling is the calibration knob if real providers hit it.
pub(crate) const DEFAULT_WORK_CEILING: u64 = 16 * 1024 * 1024;

/// Production Inventory per-pass attempted-I/O window. Calibrated 2026-11-09:
/// the trivial nodata harness maps 16.3 MiB of sub-8-MiB objects on Fedora
/// (14.8 MiB on dev) plus ~1 MiB of provider pin and snapshot reads, so the
/// old 16 MiB window tripped from pass 0 there and the fedora cgroup cell
/// attached zero endpoints. 64 MiB fits that closure with margin and covers
/// larger PKCS#11 hosts' closures; identity hashing charges the window
/// only (large providers pin while the window admits them), per-object
/// shortfalls on snapshots and memory reads name themselves without
/// stopping the pass, and the work-units, retained, and deadline bounds
/// still fence worst-case passes. May be raised when measured, never
/// lowered: the closure-fit test below pins the floor.
pub(crate) const INVENTORY_WINDOW_IO_BYTES: u64 = 64 << 20;

/// Production Detailed-capture attempted-I/O total: the whole window a
/// demand-paged export walk is charged to under `DetailedLegacy`
/// (same value as `ScanLimits::default().total_bytes`). Together with
/// [`INVENTORY_WINDOW_IO_BYTES`] this is the refusal threshold for
/// dynamic spans: a span (or walked total) larger than the policy's
/// production window refuses cached per object, without draining.
pub(crate) const DETAILED_CAPTURE_IO_BYTES: u64 = 512 << 20;

pub(crate) const IO_CEILING_REASON: &str = scopekit_procfs::maps_read::MAPS_IO_CEILING_REASON;

/// A single object outgrew its own allowance while the capture window
/// still admits: the object is refused, never the pass. Stays distinct
/// from [`IO_CEILING_REASON`], which stops the whole pass.
pub(crate) const PER_OBJECT_ALLOWANCE_REASON: &str =
    "per-object I/O allowance reached; remaining bytes of this object were not read";

pub(crate) const WORK_CEILING_REASON: &str = scopekit_procfs::mountinfo::MOUNTINFO_WORK_STOP;

pub(crate) const SCAN_DEADLINE_REASON: &str = scopekit_procfs::mountinfo::MOUNTINFO_DEADLINE_STOP;

pub(crate) const SCAN_CLOCK_REASON: &str =
    "monotonic clock read failed; remaining provider bytes were not scanned";

pub(crate) const TABLE_WINDOW_CEILING_REASON: &str =
    "discovery window table decode allowance reached; remaining table data was not decoded";

pub(crate) const INTERFACE_WINDOW_CEILING_REASON: &str =
    "discovery window interface decode allowance reached; remaining interface data was not decoded";

pub(crate) const COLLECTION_STOP_REASON: &str =
    "cgroup collection stopped or shared work allowance exhausted";

/// Debit window bytes for one export-facts step: a window too small
/// for the step drains its remainder and refuses with the I/O ceiling
/// gap, never a partial debit. Window-only: the demand-paged table
/// walk must not convert bytes to collection work (entries are
/// already charged via `spend`), or one pandoc-sized walk stops the
/// whole cgroup pass against the shared allowance.
pub(super) fn debit_window_io(budget: &mut CaptureWorkBudget, bytes: u64) -> Result<(), String> {
    let remaining = budget.remaining_window_io().unwrap_or(0);
    if bytes > remaining {
        budget.record_window_io(usize::try_from(remaining).unwrap_or(usize::MAX));
        return Err(format!("read failed: {IO_CEILING_REASON}"));
    }
    budget.record_window_io(usize::try_from(bytes).unwrap_or(usize::MAX));
    Ok(())
}

#[derive(Debug)]
pub(crate) struct BudgetDomain;

/// Cooperative collection control and shared work, used by the cgroup
/// serial collector. Returning false is sticky within the scan budget.
#[derive(Clone)]
pub(crate) struct CollectionWork(pub(crate) Arc<dyn Fn(u64) -> bool + Send + Sync>);

impl std::fmt::Debug for CollectionWork {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("CollectionWork")
    }
}

impl CollectionWork {
    pub(crate) fn new(checkpoint: impl Fn(u64) -> bool + Send + Sync + 'static) -> Self {
        Self(Arc::new(checkpoint))
    }
}

/// When the user's stop ends a scan of the machine: at once, but the first
/// scan of a run may finish for a moment, because without it the report is
/// empty. A second stop ends that too.
#[derive(Clone)]
pub(crate) struct ScanStop {
    stop: crate::run::StopToken,
    may_finish: Duration,
    /// A test's stop: after that many questions.
    #[cfg(test)]
    questions_left: Option<u32>,
}

/// How long after the signal the first scan may still go on. A scan of 250 processes
/// needs about 0.7 s.
pub(crate) const FIRST_SCAN_MAY_FINISH: Duration = Duration::from_secs(1);

impl std::fmt::Debug for ScanStop {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("ScanStop")
    }
}

impl ScanStop {
    pub(crate) fn new(stop: crate::run::StopToken, first_scan: bool) -> Self {
        Self {
            stop,
            may_finish: if first_scan {
                FIRST_SCAN_MAY_FINISH
            } else {
                Duration::ZERO
            },
            #[cfg(test)]
            questions_left: None,
        }
    }

    /// A stop that comes when `processes` have been looked at.
    #[cfg(test)]
    pub(crate) fn after(processes: u32) -> Self {
        Self {
            questions_left: Some(processes),
            ..Self::new(crate::run::mint_test_stop_token(false), true)
        }
    }

    fn ends_now(&mut self) -> bool {
        #[cfg(test)]
        if let Some(left) = &mut self.questions_left {
            let ends = *left == 0;
            *left = left.saturating_sub(1);
            return ends;
        }
        // Reading the memory maps before the first process can take longer
        // than the moment itself, so the signal's own time counts.
        self.stop.is_stopped()
            && (self.stop.is_second_stop() || self.stop.asked_ago() >= self.may_finish)
    }
}

impl CaptureWorkBudget {
    pub fn new(limits: ScanLimits) -> Self {
        Self {
            pass: super::scan_pass::ScanPassOwner::from_limits(limits),
            retained_mapped: crate::discovery::identity::RetainedMappedIdentities::default(),
            kernel_anchor_exclusions:
                crate::discovery::kernel_identity::KernelAnchorExclusions::default(),
            table_candidates: 0,
            decoded_table_entries: 0,
            admitted_tables: BTreeSet::new(),
            resumed_tables: BTreeSet::new(),
            admitted_runtime_tables: BTreeSet::new(),
            runtime_table_contents: BTreeMap::new(),
            inspected_files: BTreeMap::new(),
            elf_export_facts: BTreeMap::new(),
            table_cap_refusals: BTreeMap::new(),
            loader_elf_facts: BTreeMap::new(),
            preopen_file_facts: BTreeMap::new(),
            touched_inspected_files: BTreeSet::new(),
            touched_loader_elf_facts: BTreeSet::new(),
            touched_preopen_files: BTreeSet::new(),
            previous_touched_inspected_files: BTreeSet::new(),
            previous_touched_loader_elf_facts: BTreeSet::new(),
            previous_touched_preopen_files: BTreeSet::new(),
            carries_file_facts: false,
            #[cfg(test)]
            preopen_hits: 0,
            #[cfg(test)]
            eviction_scans: 0,
            interface_records: 0,
            admitted_interfaces: BTreeSet::new(),
            resumed_interfaces: BTreeSet::new(),
            table_refusals: 0,
            interface_refusals: 0,
            table_exhaustion_reported: false,
            interface_exhaustion_reported: false,
            kernel_thread_absences: 0,
            retained_cache_bytes: 0,
            exit_rescans: Default::default(),
            excludes: Vec::new(),
            excluded: Vec::new(),
            module_sightings: Default::default(),
            getter_objects: Vec::new(),
            explicit_userspace: false,
            overlay_answers: Default::default(),
            #[cfg(test)]
            file_facts_clock_ahead_ns: 0,
            scan_view_held: false,
            end_loses_nothing: false,
            progress: None,
            user_stop: None,
        }
    }

    /// The user's stop, for the budget of a scan of the whole machine.
    pub(crate) fn set_user_stop(&mut self, stop: Option<ScanStop>) {
        self.user_stop = stop;
    }

    /// The user's stop ends this scan: it begins no further process.
    pub(crate) fn user_stopped(&mut self) -> bool {
        self.user_stop.as_mut().is_some_and(ScanStop::ends_now)
    }

    /// Installs the stall-detection sink (inventory collector
    /// constructors only): completed bounded steps then bump it so a
    /// past-deadline wait can tell a progressing worker from a wedged one.
    pub(crate) fn set_progress(&mut self, progress: scopekit_cgroup::walk::CollectionProgress) {
        self.progress = Some(progress);
    }

    /// A clone of the installed sink, if any, for shard-work closures
    /// that cannot borrow this budget.
    pub(crate) fn progress_handle(&self) -> Option<scopekit_cgroup::walk::CollectionProgress> {
        self.progress.clone()
    }

    /// Records one completed bounded step with the installed sink, if any.
    /// Call sites hold `&self` only: bumping never needs the budget mutably.
    pub(crate) fn progress_bump(&self) {
        if let Some(progress) = &self.progress {
            progress.bump();
        }
    }

    pub(crate) fn exit_rescans(&self) -> &crate::discovery::exit_rescan::ExitRescanLedger {
        &self.exit_rescans
    }

    pub(crate) fn exit_rescans_mut(
        &mut self,
    ) -> &mut crate::discovery::exit_rescan::ExitRescanLedger {
        &mut self.exit_rescans
    }

    /// Mark this budget explicit-userspace: the deep-scan witness stays
    /// off and loads no BPF. Inventory sets it before collecting when
    /// `--identity-backend userspace` was selected.
    pub(crate) fn set_explicit_userspace(&mut self) {
        self.explicit_userspace = true;
    }

    /// Whether explicit userspace disables the deep-scan witness.
    pub(crate) fn explicit_userspace(&self) -> bool {
        self.explicit_userspace
    }

    /// What the kernel said about files on overlays in the passes so far.
    pub(crate) fn overlay_answers(&mut self) -> &mut crate::discovery::overlay_witness::Answers {
        &mut self.overlay_answers
    }

    /// Mark the view the next scan examines member-stop-held (or clear
    /// the mark). The scan takes (and clears) the mark on entry, so a
    /// mark never leaks into a later scan. Engine scan sites only.
    pub(crate) fn set_scan_view_held(&mut self, held: bool) {
        self.scan_view_held = held;
    }

    /// Whether the program of the next scan could use no file without hooks
    /// for as long as it ran ([`p11scope_unseen::UnseenPrograms::is_held`]):
    /// a scan that its end cuts short then missed nothing.
    pub(crate) fn set_end_loses_nothing(&mut self, held: bool) {
        self.end_loses_nothing = held;
    }

    /// Takes that mark for the scan now starting: each is for one scan.
    pub(crate) fn take_end_loses_nothing(&mut self) -> bool {
        std::mem::take(&mut self.end_loses_nothing)
    }

    /// Take the member-stop-held mark for the scan now starting,
    /// clearing it. The first thing the scan does, on every path, so
    /// each mark is consumed exactly once, by exactly one scan.
    pub(crate) fn take_scan_view_held(&mut self) -> bool {
        std::mem::take(&mut self.scan_view_held)
    }

    /// Set the capture's `--exclude-module` inputs before scanning.
    pub(crate) fn set_excludes(&mut self, excludes: Vec<PathBuf>) {
        self.excludes = excludes;
    }

    /// Set the getter manifests' program-object identities before
    /// scanning (see `getter_objects`).
    pub(crate) fn set_getter_objects(&mut self, objects: Vec<(u64, u64)>) {
        self.getter_objects = objects;
    }

    /// Whether `file` is a getter manifest's program object, which the
    /// scan reads for tables although it exports no hooked symbol.
    pub(crate) fn scans_getter_object(&self, file: &File) -> bool {
        use std::os::unix::fs::MetadataExt as _;
        !self.getter_objects.is_empty()
            && file
                .metadata()
                .is_ok_and(|meta| self.getter_objects.contains(&(meta.dev(), meta.ino())))
    }

    /// The monotonic time that ages the cached file facts, 0 when the clock
    /// cannot be read.
    pub(in crate::discovery::scan) fn file_facts_now(&self) -> u64 {
        let now = crate::attach::monotonic_ns().unwrap_or(0);
        #[cfg(test)]
        let now = now.saturating_add(self.file_facts_clock_ahead_ns);
        now
    }

    /// Lets the cached file facts grow older by `by`.
    #[cfg(test)]
    pub(crate) fn age_file_facts_for_test(&mut self, by: std::time::Duration) {
        self.file_facts_clock_ahead_ns += u64::try_from(by.as_nanos()).unwrap();
    }

    pub(crate) fn excludes(&self) -> &[PathBuf] {
        &self.excludes
    }

    pub(crate) fn push_excluded(&mut self, record: ExcludedRecord) {
        self.module_sightings().used(&record.via);
        self.excluded.push(record);
    }

    pub(crate) fn excluded(&self) -> &[ExcludedRecord] {
        &self.excluded
    }

    /// The `--exclude-module` inputs that no process was seen to use.
    pub(crate) fn unused_excludes(&self) -> Vec<PathBuf> {
        let used = self.module_sightings();
        let unused = self.excludes.iter().filter(|one| !used.was_used(one));
        unused.cloned().collect()
    }

    pub(crate) fn module_sightings(&self) -> &crate::discovery::named_files::Sightings {
        self.module_sightings.get_or_init(Default::default)
    }

    /// Adds this budget's sightings to another's record.
    pub(crate) fn with_module_sightings(
        mut self,
        sightings: &crate::discovery::named_files::Sightings,
    ) -> Self {
        self.module_sightings = std::sync::OnceLock::from(sightings.clone());
        self
    }

    pub(crate) fn set_collection_work(&mut self, work: CollectionWork) {
        self.pass.set_collection_work(work);
    }

    pub(crate) fn with_retained_mapped_identities(
        mut self,
        retained: crate::discovery::identity::RetainedMappedIdentities,
    ) -> Self {
        self.retained_mapped = retained;
        self
    }

    pub(crate) fn retained_mapped_identity(
        &self,
        file: &File,
    ) -> Option<scopekit_identity::file::mapped::MappedFile> {
        self.retained_mapped.identity_for(file)
    }

    pub(crate) fn retained_mapped_identities(
        &self,
    ) -> &crate::discovery::identity::RetainedMappedIdentities {
        &self.retained_mapped
    }

    pub(crate) fn with_kernel_anchor_exclusions(
        mut self,
        exclusions: crate::discovery::kernel_identity::KernelAnchorExclusions,
    ) -> Self {
        self.kernel_anchor_exclusions = exclusions;
        self
    }

    pub(crate) fn kernel_anchor_exclusions(
        &self,
    ) -> &crate::discovery::kernel_identity::KernelAnchorExclusions {
        &self.kernel_anchor_exclusions
    }

    pub(crate) fn has_collection_work(&self) -> bool {
        self.pass.has_collection_work()
    }
    pub(crate) fn poll_collection(&mut self, units: u64) -> bool {
        self.pass.poll_collection(units)
    }

    /// Set the work ceiling (tests of where a ceiling stops).
    #[cfg(test)]
    pub(crate) fn set_work_ceiling_for_test(&mut self, units: u64) {
        self.pass.set_work_ceiling_for_test(units);
    }

    #[cfg(test)]
    pub(crate) fn set_io_left_for_test(&mut self, bytes: u64) {
        self.pass.set_io_left_for_test(bytes);
    }

    /// A default budget whose work ceiling is `units` (tests of where a
    /// ceiling stops).
    #[cfg(test)]
    pub(crate) fn with_work_ceiling(units: u64) -> Self {
        let mut budget = Self::default();
        budget.pass.set_work_ceiling_for_test(units);
        budget
    }

    /// Set charged work directly (overflow tests). Tests only.
    #[cfg(test)]
    pub(crate) fn set_work_units_for_test(&mut self, units: u64) {
        self.pass.set_work_units_for_test(units);
    }

    /// Set the scan serial directly (overflow tests). Tests only.
    #[cfg(test)]
    pub(crate) fn set_next_scan_serial_for_test(&mut self, serial: u64) {
        self.pass.set_next_scan_serial_for_test(serial);
    }

    pub fn for_inventory(limits: InventoryDiscoveryLimits) -> Self {
        let mut budget = Self::new(ScanLimits {
            per_object_bytes: limits.per_operation_bytes,
            total_bytes: limits.window.io_bytes,
        });
        budget.pass = super::scan_pass::ScanPassOwner::inventory(limits);
        budget
    }

    pub fn policy(&self) -> DiscoveryPolicy {
        self.pass.policy()
    }

    /// The owned per-pass budget: allowances, stops, windows and the
    /// resume cursor. Pass boundaries renew through it.
    pub(crate) fn pass_owner(&mut self) -> &mut super::scan_pass::ScanPassOwner {
        &mut self.pass
    }

    /// The owned per-pass budget, shared read.
    pub(crate) fn pass_owner_ref(&self) -> &super::scan_pass::ScanPassOwner {
        &self.pass
    }

    pub fn begin_window(&mut self, id: WindowId, deadline_ns: u64) -> Result<WindowToken, String> {
        #[cfg(test)]
        crate::discovery::engine::inventory_coordinator::step_trace_test::step("window")?;
        self.pass.begin_window(id, deadline_ns)
    }

    pub fn begin_window_with_limits(
        &mut self,
        id: WindowId,
        window_limits: InventoryWindowLimits,
        deadline_ns: u64,
    ) -> Result<WindowToken, String> {
        self.pass
            .begin_window_with_limits(id, window_limits, deadline_ns)
    }

    pub fn checkpoint(&mut self, token: WindowToken) -> Result<ScanCheckpoint, String> {
        #[cfg(test)]
        crate::discovery::engine::inventory_coordinator::step_trace_test::step("checkpoint")?;
        self.pass.checkpoint(token)
    }

    pub fn finish_scan(&mut self, checkpoint: ScanCheckpoint) -> Result<(), String> {
        let done = self.pass.finish_scan(checkpoint);
        #[cfg(test)]
        crate::discovery::engine::inventory_coordinator::step_trace_test::step("finish_scan")?;
        done
    }

    pub fn finish_window(&mut self, token: WindowToken) -> Result<WindowReceipt, String> {
        let done = self.pass.finish_window(token);
        #[cfg(test)]
        crate::discovery::engine::inventory_coordinator::step_trace_test::step("finish_window")?;
        done
    }

    pub(super) fn may_mutate_retained_state(&self) -> bool {
        self.pass.may_mutate_retained_state()
    }

    /// The byte ceiling the file-fact maps share. Capture scans
    /// (DetailedLegacy) enforce the capture ceiling; without it every
    /// distinct scanned file stayed cached forever (v070-musl-rss).
    pub(super) fn retained_byte_limit(&self) -> u64 {
        self.pass
            .inventory_limits()
            .map_or(CAPTURE_RETAINED_CACHE_BYTES, |limits| {
                limits.retained.cache_bytes
            })
    }

    pub(crate) fn window_exhaustions(&self) -> u64 {
        self.pass.window_exhaustions()
    }

    pub fn limits(&self) -> ScanLimits {
        self.pass.limits()
    }

    pub fn work_ceiling(&self) -> u64 {
        self.pass.work_ceiling()
    }

    pub fn attempted_io_bytes(&self) -> u64 {
        self.pass.attempted_io_bytes()
    }

    pub fn remaining_window_io(&self) -> Result<u64, String> {
        self.pass.remaining_window_io()
    }

    pub(crate) fn allowed_io(&mut self, operation_bytes: u64, wanted: usize) -> usize {
        self.pass.allowed_io(operation_bytes, wanted)
    }

    /// The named gap for a zero allowance at this operation position:
    /// the per-object reason when only the per-object leg is spent,
    /// else the capture I/O ceiling. Agrees with `allowed_io`'s stop:
    /// the ceiling stops the pass, the per-object shortfall never does.
    pub(crate) fn io_shortfall_reason(&self, operation_bytes: u64) -> &'static str {
        self.pass.io_shortfall_reason(operation_bytes)
    }

    /// A metadata reader could not obtain its complete proof within the
    /// allowance returned by allowed_io. Keep the actual resource refusal
    /// distinct from a target read/identity error, preserving any earlier stop.
    pub(crate) fn note_io_refusal(&mut self) {
        self.pass.note_io_refusal()
    }

    pub(crate) fn record_io(&mut self, bytes: usize) {
        // A returned read is a completed bounded step: publish it for
        // stall detection (a wedged read never returns, so it never
        // bumps). No-op unless an inventory collector installed the sink.
        self.progress_bump();
        self.pass.record_io(bytes)
    }

    /// Window-only I/O debit for file-content reads: the demand-paged
    /// table walk and the bounded ELF snapshot reader. The bytes charge
    /// the window (and the capture total) without the 1 unit per 32
    /// bytes collection-work conversion. Parsed entries are charged
    /// separately through `spend`, so converting the bytes too would
    /// debit one pandoc-sized walk (55 MB = 1.7M units) against the
    /// 1 MiB cgroup collection allowance and stop the whole pass. Still
    /// polls the collection stop (0 units) so an operator stop or
    /// deadline reaches the read without charging it.
    pub(crate) fn record_window_io(&mut self, bytes: usize) {
        // A returned file-content read is likewise a completed bounded
        // step for stall detection (see `record_io`).
        self.progress_bump();
        self.pass.record_window_io(bytes)
    }

    pub fn charge(&mut self, units: u64) -> bool {
        self.pass.charge(units)
    }

    pub fn set_deadline(&mut self, deadline_ns: Option<u64>) {
        self.pass.set_deadline(deadline_ns)
    }

    #[cfg(test)]
    pub(crate) fn deadline_for_test(&self) -> Option<u64> {
        self.pass.deadline_for_test()
    }

    /// The existing deadline, without renewing a window or hiding the
    /// absence of one. Callers retain the normal stop/clock checks.
    pub(crate) fn effective_deadline_ns(&self) -> Option<u64> {
        self.pass.effective_deadline_ns()
    }

    pub(super) fn check_deadline(&mut self, now: Option<u64>) -> Option<&'static str> {
        self.pass.check_deadline(now)
    }

    pub(crate) fn check_deadline_now(&mut self) -> Option<&'static str> {
        self.pass.check_deadline_now()
    }

    pub(super) fn has_deadline(&self) -> bool {
        self.pass.has_deadline()
    }

    /// The pass allowance is used up, and the next pass gets a new one.
    pub(crate) fn waits_for_next_pass(&self) -> bool {
        self.pass.waits_for_next_pass()
    }

    /// This pass has spent `twelfths` of its allowance.
    pub(crate) fn spent_twelfths(&self, twelfths: u64) -> bool {
        self.pass.spent_twelfths(twelfths)
    }

    /// The capture's stop, sticky reason first and otherwise one clock poll:
    /// the single question every live admission asks before doing more work.
    pub(crate) fn stopped_now(&mut self) -> Option<&'static str> {
        self.pass.stopped_now()
    }

    /// One charged step of live map work, refused under the budget's own stop
    /// reason so a caller publishes what actually stopped it.
    pub(crate) fn spend(&mut self, units: u64) -> Result<(), &'static str> {
        self.pass.spend(units)
    }

    pub(crate) fn take_scan_stop_reason(&mut self) -> Option<&'static str> {
        self.pass.take_scan_stop_reason()
    }

    pub(super) fn scan_stopped(&self) -> bool {
        self.pass.scan_stopped()
    }

    /// Window-only allowance for identity hashing: a partial digest is
    /// never trusted, so the per-object leg must not refuse a large
    /// provider the window still admits. A spent window still stops the
    /// pass with the I/O ceiling, like `allowed_io`.
    pub(crate) fn allowed_capture_io(&mut self, wanted: usize) -> usize {
        self.pass.allowed_capture_io(wanted)
    }

    /// The capture's stop, without polling the clock: the pure read behind
    /// per-scan completeness snapshots. A set stop means the scan ran (or
    /// ended) bounded — whether this scan or an earlier one set it.
    pub(crate) fn stopped_reason(&self) -> Option<&'static str> {
        self.pass.stopped_reason()
    }

    /// Sticky cardinality refusals, for per-scan completeness snapshots.
    /// (Owner-approved 2026-09-27: the F-14 version-refusal leg is retired
    /// with the skip — future minors walk as known prefixes now.)
    pub(crate) fn refusal_counts(&self) -> (u64, u64) {
        (self.table_refusals, self.interface_refusals)
    }

    /// Record one kernel-thread verified absence (empty maps with
    /// PF_KTHREAD on the pinned generation). The pass summary discloses
    /// the count; saturates instead of wrapping.
    pub(crate) fn note_kernel_thread_absence(&mut self) {
        self.kernel_thread_absences = self.kernel_thread_absences.saturating_add(1);
    }

    /// Processes this pass examined and classified as kernel threads
    /// with no user memory (0 when none ran).
    pub(crate) fn kernel_thread_absences(&self) -> u64 {
        self.kernel_thread_absences
    }
}

pub(super) fn capture_scan_reason(reason: &str) -> bool {
    matches!(
        reason,
        WORK_CEILING_REASON | SCAN_DEADLINE_REASON | SCAN_CLOCK_REASON
    )
}

/// Budget-exhaustion reasons: the capture's own limits (owner
/// data-always rule 2026-11-09, controller R1). The failed-bracket keep
/// uses the work-excluded subset below; the full set stays for
/// [`names_capture_budget_stop`]. Maps byte/entry ceilings are truncated
/// snapshots, not an exhausted allowance, so they stay out of this set.
pub(super) fn bracket_budget_exhaustion(reason: &str) -> bool {
    BUDGET_EXHAUSTION_REASONS.contains(&reason)
}

/// Budget-exhaustion reasons that keep decoded modules past a failed
/// bracket: every [`bracket_budget_exhaustion`] reason EXCEPT the work
/// ceiling. A work-starved bracket clears (fail-closed, the v0.7.0
/// contract): the work budget is gone, so its modules' pins cannot
/// succeed, and publishing one named skip per unprovable module would
/// be noise next to the bracket row — so the bracket clears, stages
/// its resume cursor, and the next pass re-decodes with a renewed
/// allowance (deferred, not lost). Keeps for other starvations are
/// unchanged. The data-always scoping of this clear still needs an
/// explicit owner ruling on record (see the round report).
pub(super) fn bracket_keep_exhaustion(reason: &str) -> bool {
    bracket_budget_exhaustion(reason) && reason != WORK_CEILING_REASON
}

pub(super) const BUDGET_EXHAUSTION_REASONS: [&str; 7] = [
    WORK_CEILING_REASON,
    SCAN_DEADLINE_REASON,
    SCAN_CLOCK_REASON,
    IO_CEILING_REASON,
    TABLE_WINDOW_CEILING_REASON,
    INTERFACE_WINDOW_CEILING_REASON,
    COLLECTION_STOP_REASON,
];

/// Whether a skip reason names a capture-wide budget stop, alone or as
/// the detail of a refusal: such a stop is the capture's own limit, never
/// a process ending, so the ending-at-scan-start excuse keeps it.
pub(crate) fn names_capture_budget_stop(reason: &str) -> bool {
    BUDGET_EXHAUSTION_REASONS
        .iter()
        .any(|budget| reason.contains(budget))
}

/// Whether a skip reason names the renewing allowance of one pass.
pub(crate) fn names_pass_allowance(reason: &str) -> bool {
    reason.contains(WORK_CEILING_REASON) || reason.contains(IO_CEILING_REASON)
}

/// Whether a latched stop reason is a capture-wide budget stop: the exact
/// [`BUDGET_EXHAUSTION_REASONS`] membership behind the per-member
/// scheduling signal. Unlike [`names_capture_budget_stop`] (rendered-text
/// vocabulary for gap reporting) this matches the typed latch, so a
/// pathname containing diagnostic vocabulary can never classify as a
/// budget stop.
pub(crate) fn is_capture_budget_stop_reason(reason: &'static str) -> bool {
    BUDGET_EXHAUSTION_REASONS.contains(&reason)
}

/// The pass budget's consumed allowance at one instant: work units plus
/// attempted I/O bytes. The collector snapshots this when the deep-scan
/// loop starts and compares it at each member's entry: equality means
/// the turn began with the pass's standard allowance (no member work
/// preceded it), so a stop the turn then trips while doing the member's
/// own work is evidence of the member's own exhaustion rather than an
/// inherited shortage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BudgetConsumption {
    pub(crate) work_units: u64,
    pub(crate) attempted_io_bytes: u64,
}

impl CaptureWorkBudget {
    /// This budget's [`MapsShadowBudget`], as it stands now, with this
    /// budget's stall-detection sink attached so shard reads publish.
    pub(crate) fn maps_shadow(&self) -> MapsShadowBudget {
        let mut shadow = self.pass.maps_shadow();
        shadow.progress = self.progress_handle();
        shadow
    }

    /// A shard's private copy of this budget (C7 A5): every allowance,
    /// charge, window, deadline and stop as they stand now, and none of the
    /// retained caches or cardinality state (a confirmation never touches
    /// them). It spends and reads exactly as this budget would from here,
    /// so a shard that runs against it never has less left than this
    /// budget will have at the same point of a pid-order replay. Nothing it
    /// decides is published: the replay against this budget decides.
    pub(crate) fn shard_shadow(&self) -> Self {
        Self {
            pass: self.pass.clone(),
            progress: self.progress.clone(),
            ..Self::new(self.limits())
        }
    }

    /// What this budget has spent and whether it is stopped: the state a
    /// confirmation's decisions depend on (C7 A5). The limits, deadline
    /// and policy are fixed during a confirmation stage.
    pub(crate) fn confirm_mark(&self) -> ConfirmMark {
        self.pass.confirm_mark()
    }

    /// The state a confirmation can change, for serial-vs-sharded equality.
    #[cfg(test)]
    #[cfg(test)]
    pub(crate) fn confirm_state_for_test(&self) -> (MapsSweepBudgetState, u64) {
        self.pass.confirm_state_for_test()
    }

    /// The state a maps sweep can change, for serial-vs-sharded equality.
    #[cfg(test)]
    #[cfg(test)]
    pub(crate) fn maps_sweep_state_for_test(&self) -> MapsSweepBudgetState {
        self.pass.maps_sweep_state_for_test()
    }
}

/// A [`CaptureWorkBudget::confirm_mark`]: spent I/O and work, the window's
/// spent I/O and work, and whether a sticky stop is set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ConfirmMark {
    pub(crate) io_bytes: u64,
    pub(crate) work_units: u64,
    pub(crate) window: Option<(u64, u64)>,
    pub(crate) stopped: bool,
}

impl ConfirmMark {
    /// Whether a run that started from `self` (a shard's copy of a budget)
    /// was at least as permissive as one starting from `real` (the budget
    /// it was copied from, later): the same limits with no more spent, and
    /// not stopped unless `real` is. Every ceiling then trips in `real` no
    /// later than in the copy, so a run against `real` with the same
    /// answers asks for a prefix of what the copy's run read.
    pub(crate) fn covers(&self, real: &ConfirmMark) -> bool {
        let window = match (self.window, real.window) {
            (None, None) => true,
            (Some((io, work)), Some((real_io, real_work))) => io <= real_io && work <= real_work,
            _ => false,
        };
        window
            && self.io_bytes <= real.io_bytes
            && self.work_units <= real.work_units
            && (!self.stopped || real.stopped)
    }
}

#[cfg(test)]
mod collection_progress_tests {
    use super::*;
    use crate::discovery::scan::ScanLimits;
    use scopekit_cgroup::walk::CollectionProgress;

    fn fresh_budget() -> CaptureWorkBudget {
        CaptureWorkBudget::new(ScanLimits {
            per_object_bytes: 1 << 20,
            total_bytes: 1 << 20,
        })
    }

    #[test]
    fn recorded_io_advances_progress_sink() {
        let progress = CollectionProgress::new();
        let before = progress.get();
        let mut budget = fresh_budget();
        budget.set_progress(CollectionProgress::new());
        // A budget with a detached sink must not move the observed counter.
        budget.record_io(7);
        assert_eq!(progress.get(), before);
        budget.set_progress(progress.clone());
        budget.record_io(7);
        budget.record_window_io(9);
        assert_eq!(
            progress.get(),
            before + 2,
            "each completed read publishes progress"
        );
        budget.set_progress(CollectionProgress::new());
        budget.record_io(7);
        assert_eq!(
            progress.get(),
            before + 2,
            "detaching the sink stops publication"
        );
    }

    #[test]
    fn child_budgets_publish_to_parent_sink() {
        let progress = CollectionProgress::new();
        let before = progress.get();
        let mut budget = fresh_budget();
        budget.set_progress(progress.clone());
        let mut child = budget.shard_shadow();
        child.record_io(3);
        assert_eq!(
            progress.get(),
            before + 1,
            "shard shadows publish through the parent sink"
        );
    }
}
