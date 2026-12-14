//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan.rs

use super::*;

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

pub(crate) const IO_CEILING_REASON: &str =
    "capture attempted-I/O ceiling reached; remaining provider bytes were not read";

/// A single object outgrew its own allowance while the capture window
/// still admits: the object is refused, never the pass. Stays distinct
/// from [`IO_CEILING_REASON`], which stops the whole pass.
pub(crate) const PER_OBJECT_ALLOWANCE_REASON: &str =
    "per-object I/O allowance reached; remaining bytes of this object were not read";

pub(crate) const WORK_CEILING_REASON: &str =
    "capture discovery work ceiling reached; remaining provider bytes were not scanned";

pub(crate) const SCAN_DEADLINE_REASON: &str =
    "capture discovery deadline reached; remaining provider bytes were not scanned";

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
            forwarding: Vec::new(),
            getter_objects: Vec::new(),
            explicit_userspace: false,
            scan_view_held: false,
            progress: None,
        }
    }

    /// Installs the stall-detection sink (inventory collector
    /// constructors only): completed bounded steps then bump it so a
    /// past-deadline wait can tell a progressing worker from a wedged one.
    pub(crate) fn set_progress(
        &mut self,
        progress: crate::scope::inventory_cgroup::CollectionProgress,
    ) {
        self.progress = Some(progress);
    }

    /// A clone of the installed sink, if any, for shard-work closures
    /// that cannot borrow this budget.
    pub(crate) fn progress_handle(
        &self,
    ) -> Option<crate::scope::inventory_cgroup::CollectionProgress> {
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

    /// Mark the view the next scan examines member-stop-held (or clear
    /// the mark). The scan takes (and clears) the mark on entry, so a
    /// mark never leaks into a later scan. Engine scan sites only.
    pub(crate) fn set_scan_view_held(&mut self, held: bool) {
        self.scan_view_held = held;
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

    /// Set the capture's `--forwarding-module` inputs before scanning.
    pub(crate) fn set_forwarding(&mut self, forwarding: Vec<PathBuf>) {
        self.forwarding = forwarding;
    }

    pub(crate) fn forwarding(&self) -> &[PathBuf] {
        &self.forwarding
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

    pub(crate) fn excludes(&self) -> &[PathBuf] {
        &self.excludes
    }

    pub(crate) fn push_excluded(&mut self, record: ExcludedRecord) {
        self.excluded.push(record);
    }

    pub(crate) fn excluded(&self) -> &[ExcludedRecord] {
        &self.excluded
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
    ) -> Option<crate::discovery::identity::MappedFile> {
        self.retained_mapped.identity_for(file)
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
        self.pass.checkpoint(token)
    }

    pub fn finish_scan(&mut self, checkpoint: ScanCheckpoint) -> Result<(), String> {
        self.pass.finish_scan(checkpoint)
    }

    pub fn finish_window(&mut self, token: WindowToken) -> Result<WindowReceipt, String> {
        self.pass.finish_window(token)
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

    pub(crate) fn admit_table(&mut self, entries: usize) -> bool {
        if self.scan_stopped() {
            return false;
        }
        if matches!(self.pass.policy(), DiscoveryPolicy::Inventory(_)) {
            return true;
        }
        let Some(decoded) = self.decoded_table_entries.checked_add(entries) else {
            self.table_refusals = self.table_refusals.saturating_add(1);
            return false;
        };
        if self.table_candidates == MAX_TABLE_CANDIDATES || decoded > MAX_DECODED_TABLE_ENTRIES {
            self.table_refusals = self.table_refusals.saturating_add(1);
            return false;
        }
        self.table_candidates += 1;
        self.decoded_table_entries = decoded;
        true
    }

    pub(crate) fn admit_decoded_table(&mut self, entries: usize) -> bool {
        let DiscoveryPolicy::Inventory(_) = self.pass.policy() else {
            return true;
        };
        match self.pass.admit_table_decode(entries) {
            super::scan_pass::DecodeVerdict::Admitted => {
                self.table_candidates = self.table_candidates.saturating_add(1);
                self.decoded_table_entries = self.decoded_table_entries.saturating_add(entries);
                true
            }
            super::scan_pass::DecodeVerdict::Refused => {
                self.table_refusals = self.table_refusals.saturating_add(1);
                false
            }
            super::scan_pass::DecodeVerdict::Skipped => false,
        }
    }

    pub(crate) fn table_already_admitted(&self, id: &TableIdentity) -> bool {
        self.admitted_tables.contains(id) || self.resumed_tables.contains(id)
    }

    pub(crate) fn note_table_admitted(&mut self, id: TableIdentity) -> bool {
        if !self.may_mutate_retained_state() {
            return false;
        }
        if self.admitted_tables.contains(&id) {
            return true;
        }
        if self
            .pass
            .inventory_limits()
            .is_some_and(|limits| self.admitted_tables.len() >= limits.retained.table_keys)
        {
            self.table_refusals = self.table_refusals.saturating_add(1);
            return false;
        }
        self.admitted_tables.insert(id)
    }

    /// Recognize one earlier pass's cached table as already admitted:
    /// the resumed sweep re-examines the read overlap, and a cached row
    /// re-decoded there is a repeat, not a new record. Records into the
    /// side set the repeat check consults, never into the
    /// capacity-counted admitted set: cached rows must neither consume
    /// retained admission nor be refused by it (either way would starve
    /// genuinely new rows behind them). The re-decode work itself still
    /// charges the window through the normal admit path, so a window
    /// smaller than the overlap's re-decodes plus one new decode stalls
    /// (the same stall floor as an undersized pass allowance).
    pub(crate) fn note_resumed_table_admitted(&mut self, id: TableIdentity) {
        if !self.may_mutate_retained_state() {
            return;
        }
        self.resumed_tables.insert(id);
    }

    /// Recognize one earlier pass's cached interface as already
    /// admitted, like [`Self::note_resumed_table_admitted`].
    pub(crate) fn note_resumed_interface_admitted(&mut self, id: InterfaceIdentity) {
        if !self.may_mutate_retained_state() {
            return;
        }
        self.resumed_interfaces.insert(id);
    }

    pub(crate) fn runtime_table_already_admitted(&self, id: &RuntimeTableIdentity) -> bool {
        self.admitted_runtime_tables.contains(id)
    }

    pub(crate) fn note_runtime_table_admitted(&mut self, id: RuntimeTableIdentity) -> bool {
        if !self.may_mutate_retained_state() {
            return false;
        }
        if self.admitted_runtime_tables.contains(&id) {
            return true;
        }
        if self.pass.inventory_limits().is_some_and(|limits| {
            self.admitted_runtime_tables.len() >= limits.retained.runtime_keys
        }) {
            self.table_refusals = self.table_refusals.saturating_add(1);
            return false;
        }
        self.admitted_runtime_tables.insert(id)
    }

    pub(crate) fn inspected_file(&mut self, key: &InspectedFileKey) -> Option<InspectedFile> {
        let value = self.inspected_files.get(key).cloned();
        if value.is_some() {
            self.touched_inspected_files.insert(*key);
        }
        value
    }

    pub(crate) fn note_inspected_file(
        &mut self,
        key: InspectedFileKey,
        value: InspectedFile,
    ) -> bool {
        if !self.may_mutate_retained_state() {
            return false;
        }
        let bytes = inspected_cache_bytes(&key, &value);
        let entry_limit = self
            .pass
            .inventory_limits()
            .map(|limits| limits.retained.inspection_cache_entries)
            .or(Some(CAPTURE_INSPECTION_CACHE_ENTRIES));
        let byte_limit = self.retained_byte_limit();
        FileFactRetention {
            retained_cache_bytes: &mut self.retained_cache_bytes,
            #[cfg(test)]
            eviction_scans: &mut self.eviction_scans,
            byte_limit,
            entry_limit,
            carries_file_facts: self.carries_file_facts,
        }
        .retain(
            &mut self.inspected_files,
            TouchedKeys {
                current: &mut self.touched_inspected_files,
                previous: &self.previous_touched_inspected_files,
            },
            key,
            value,
            bytes,
            inspected_cache_bytes,
        )
    }

    pub(crate) fn loader_elf_facts_for(&mut self, key: &LoaderFactsKey) -> Option<LoaderElfFacts> {
        let value = self.loader_elf_facts.get(key).cloned();
        if value.is_some() {
            self.touched_loader_elf_facts.insert(*key);
        }
        value
    }

    /// Retains one loader's facts under its own entry allowance: the loader
    /// map is bounded by the export entry limit value, but counted
    /// separately from the export facts map, so export-map fullness can
    /// never refuse loader retention (a refused loader re-reads its file
    /// bytes on every arm, which is what exhausted the capture I/O budget
    /// before this cache existed). Bytes share the one retained
    /// cache-bytes ceiling with every other retained map.
    pub(crate) fn note_loader_elf_facts(
        &mut self,
        key: LoaderFactsKey,
        value: LoaderElfFacts,
    ) -> bool {
        if !self.may_mutate_retained_state() {
            return false;
        }
        let bytes = loader_cache_bytes(&key, &value);
        let entry_limit = self
            .pass
            .inventory_limits()
            .map(|limits| limits.retained.export_cache_entries)
            .or(Some(CAPTURE_EXPORT_CACHE_ENTRIES));
        let byte_limit = self.retained_byte_limit();
        FileFactRetention {
            retained_cache_bytes: &mut self.retained_cache_bytes,
            #[cfg(test)]
            eviction_scans: &mut self.eviction_scans,
            byte_limit,
            entry_limit,
            carries_file_facts: self.carries_file_facts,
        }
        .retain(
            &mut self.loader_elf_facts,
            TouchedKeys {
                current: &mut self.touched_loader_elf_facts,
                previous: &self.previous_touched_loader_elf_facts,
            },
            key,
            value,
            bytes,
            loader_cache_bytes,
        )
    }

    pub(crate) fn elf_export_facts_for(
        &mut self,
        key: &InspectedFileKey,
    ) -> Option<ElfExportFacts> {
        let value = self.elf_export_facts.get(key).cloned();
        if value.is_some() {
            self.touched_inspected_files.insert(*key);
        }
        value
    }

    pub(crate) fn table_cap_refusal_for(&mut self, key: &InspectedFileKey) -> Option<String> {
        let value = self.table_cap_refusals.get(key).cloned();
        if value.is_some() {
            self.touched_inspected_files.insert(*key);
        }
        value
    }

    /// Retains one gate refusal (table-cap, pre-parse format, or
    /// walked-table flood) under its file identity. Bounded like the
    /// export facts (the same entry-limit value, counted separately
    /// so facts-map fullness can never refuse refusal retention);
    /// bytes share the one retained cache-bytes ceiling with every
    /// other retained map.
    pub(crate) fn note_table_cap_refusal(&mut self, key: InspectedFileKey, reason: String) -> bool {
        if !self.may_mutate_retained_state() {
            return false;
        }
        let bytes = table_refusal_cache_bytes(&key, &reason);
        let entry_limit = self
            .pass
            .inventory_limits()
            .map(|limits| limits.retained.export_cache_entries)
            .or(Some(CAPTURE_EXPORT_CACHE_ENTRIES));
        let byte_limit = self.retained_byte_limit();
        FileFactRetention {
            retained_cache_bytes: &mut self.retained_cache_bytes,
            #[cfg(test)]
            eviction_scans: &mut self.eviction_scans,
            byte_limit,
            entry_limit,
            carries_file_facts: self.carries_file_facts,
        }
        .retain(
            &mut self.table_cap_refusals,
            TouchedKeys {
                current: &mut self.touched_inspected_files,
                previous: &self.previous_touched_inspected_files,
            },
            key,
            reason,
            bytes,
            |key, value: &String| table_refusal_cache_bytes(key, value),
        )
    }

    pub(crate) fn note_elf_export_facts(
        &mut self,
        key: InspectedFileKey,
        value: ElfExportFacts,
    ) -> bool {
        if !self.may_mutate_retained_state() {
            return false;
        }
        let bytes = export_cache_bytes(&key, &value);
        let entry_limit = self
            .pass
            .inventory_limits()
            .map(|limits| limits.retained.export_cache_entries)
            .or(Some(CAPTURE_EXPORT_CACHE_ENTRIES));
        let byte_limit = self.retained_byte_limit();
        FileFactRetention {
            retained_cache_bytes: &mut self.retained_cache_bytes,
            #[cfg(test)]
            eviction_scans: &mut self.eviction_scans,
            byte_limit,
            entry_limit,
            carries_file_facts: self.carries_file_facts,
        }
        .retain(
            &mut self.elf_export_facts,
            TouchedKeys {
                current: &mut self.touched_inspected_files,
                previous: &self.previous_touched_inspected_files,
            },
            key,
            value,
            bytes,
            export_cache_bytes,
        )
    }

    /// Test-only pre-open hit count, for twins that assert reuse.
    #[cfg(test)]
    pub(crate) fn preopen_hits_for_test(&self) -> u64 {
        self.preopen_hits
    }

    /// Look up pre-open facts by a key built before any open. Only a
    /// TTL-fresh entry hits; a stale one misses (the LRU reclaims it).
    /// A hit marks the key touched like the post-open lookup.
    pub(crate) fn preopen_facts_for(
        &mut self,
        key: &PreopenFileKey,
        now_ns: u64,
    ) -> Option<ElfExportFacts> {
        let entry = self.preopen_file_facts.get(key)?;
        if !preopen_entry_fresh(entry.stored_ns, now_ns) {
            return None;
        }
        self.touched_preopen_files.insert(*key);
        Some(entry.facts.clone())
    }

    /// Retain pre-open facts under their pre-open key. Same entry limit
    /// value as the export facts (separate count, like the refusal map)
    /// and the same shared byte ceiling.
    pub(crate) fn note_preopen_facts(&mut self, key: PreopenFileKey, value: PreopenEntry) -> bool {
        if !self.may_mutate_retained_state() {
            return false;
        }
        let bytes = preopen_cache_bytes(&key, &value);
        let entry_limit = self
            .pass
            .inventory_limits()
            .map(|limits| limits.retained.export_cache_entries)
            .or(Some(CAPTURE_EXPORT_CACHE_ENTRIES));
        let byte_limit = self.retained_byte_limit();
        FileFactRetention {
            retained_cache_bytes: &mut self.retained_cache_bytes,
            #[cfg(test)]
            eviction_scans: &mut self.eviction_scans,
            byte_limit,
            entry_limit,
            carries_file_facts: self.carries_file_facts,
        }
        .retain(
            &mut self.preopen_file_facts,
            TouchedKeys {
                current: &mut self.touched_preopen_files,
                previous: &self.previous_touched_preopen_files,
            },
            key,
            value,
            bytes,
            preopen_cache_bytes,
        )
    }

    /// Take every retained file-derived cache, leaving this budget with
    /// none and its byte counter zeroed. The cgroup collector carries
    /// the bundle into the next pass's fresh budget: each entry keeps its
    /// file identity and pin, so unchanged files are reused with no
    /// reads and changed files miss and are read again. This pass's
    /// touched keys travel with the entries.
    pub(crate) fn take_retained_file_facts(&mut self) -> RetainedFileFacts {
        self.previous_touched_inspected_files.clear();
        self.previous_touched_loader_elf_facts.clear();
        self.previous_touched_preopen_files.clear();
        RetainedFileFacts {
            inspected_files: std::mem::take(&mut self.inspected_files),
            elf_export_facts: std::mem::take(&mut self.elf_export_facts),
            table_cap_refusals: std::mem::take(&mut self.table_cap_refusals),
            loader_elf_facts: std::mem::take(&mut self.loader_elf_facts),
            preopen_file_facts: std::mem::take(&mut self.preopen_file_facts),
            decode_cursors: self.pass.take_decode_cursors(),
            retained_cache_bytes: std::mem::replace(&mut self.retained_cache_bytes, 0),
            touched_inspected_files: std::mem::take(&mut self.touched_inspected_files),
            touched_loader_elf_facts: std::mem::take(&mut self.touched_loader_elf_facts),
            touched_preopen_files: std::mem::take(&mut self.touched_preopen_files),
        }
    }

    /// Install file facts carried from an earlier pass, before this
    /// budget begins its window and scan. The destination must be a fresh
    /// budget, and every installed count and byte total must already fit
    /// its ceilings: reclamation assumes the carried maps were built
    /// under the same limits. A later changed pin simply misses.
    pub(crate) fn with_retained_file_facts(mut self, facts: RetainedFileFacts) -> Self {
        debug_assert!(
            self.inspected_files.is_empty()
                && self.elf_export_facts.is_empty()
                && self.table_cap_refusals.is_empty()
                && self.loader_elf_facts.is_empty()
                && self.preopen_file_facts.is_empty()
                && self.retained_cache_bytes == 0
                && self.previous_touched_inspected_files.is_empty()
                && self.previous_touched_loader_elf_facts.is_empty()
                && self.previous_touched_preopen_files.is_empty()
                && !self.carries_file_facts,
            "retained file facts install into a fresh budget"
        );
        if let Some(limits) = self.pass.inventory_limits() {
            debug_assert!(
                facts.inspected_files.len() <= limits.retained.inspection_cache_entries,
                "carried inspection entries exceed the destination ceiling"
            );
            debug_assert!(
                facts.elf_export_facts.len() <= limits.retained.export_cache_entries,
                "carried export entries exceed the destination ceiling"
            );
            debug_assert!(
                facts.table_cap_refusals.len() <= limits.retained.export_cache_entries,
                "carried refusals exceed the destination ceiling"
            );
            debug_assert!(
                facts.loader_elf_facts.len() <= limits.retained.export_cache_entries,
                "carried loader entries exceed the destination ceiling"
            );
            debug_assert!(
                facts.preopen_file_facts.len() <= limits.retained.export_cache_entries,
                "carried pre-open entries exceed the destination ceiling"
            );
            debug_assert!(
                facts.retained_cache_bytes <= limits.retained.cache_bytes,
                "carried bytes exceed the destination ceiling"
            );
        }
        debug_assert!(
            facts.decode_cursors.len() <= super::scan_pass::MAX_DECODE_CURSORS,
            "carried decode cursors exceed the shared cursor cap"
        );
        debug_assert_eq!(
            facts.retained_cache_bytes,
            file_fact_bytes(
                &facts.inspected_files,
                &facts.elf_export_facts,
                &facts.table_cap_refusals,
                &facts.loader_elf_facts,
                &facts.preopen_file_facts,
            )
            .saturating_add(decode_cursor_bytes_total(&facts.decode_cursors)),
            "the carried byte counter matches its entries"
        );
        self.touched_inspected_files.clear();
        self.touched_loader_elf_facts.clear();
        self.touched_preopen_files.clear();
        self.carries_file_facts = !(facts.inspected_files.is_empty()
            && facts.elf_export_facts.is_empty()
            && facts.table_cap_refusals.is_empty()
            && facts.loader_elf_facts.is_empty()
            && facts.preopen_file_facts.is_empty());
        self.previous_touched_inspected_files = facts.touched_inspected_files;
        self.previous_touched_loader_elf_facts = facts.touched_loader_elf_facts;
        self.previous_touched_preopen_files = facts.touched_preopen_files;
        self.inspected_files = facts.inspected_files;
        self.elf_export_facts = facts.elf_export_facts;
        self.table_cap_refusals = facts.table_cap_refusals;
        self.loader_elf_facts = facts.loader_elf_facts;
        self.preopen_file_facts = facts.preopen_file_facts;
        self.retained_cache_bytes = facts.retained_cache_bytes;
        // Installing arms resume even for an empty bundle: the collector
        // that installs is a multi-pass inventory pass, so progress it
        // makes this pass must carry a cursor for the next one.
        // Single-shot captures and engine native scans never install and
        // keep their exact stop wording.
        self.pass.install_decode_cursors(facts.decode_cursors);
        self
    }

    /// Look up this object's installed decode cursor (see
    /// [`super::scan_pass::ScanPassOwner::decode_cursor`]).
    pub(crate) fn decode_cursor(&self, key: &DecodeCursorKey) -> Option<&DecodeCursor> {
        self.pass.decode_cursor(key)
    }

    /// Test-only: process-liveness probes performed for decode-cursor
    /// reclamation on this budget's owner.
    #[cfg(test)]
    pub(crate) fn decode_liveness_probes(&self) -> u64 {
        self.pass.decode_liveness_probes()
    }

    /// Record (or advance) one object's decode cursor through the pass
    /// owner, joining the budget's shared retained-byte accounting (see
    /// [`super::scan_pass::ScanPassOwner::record_decode_cursor`]).
    /// Returns whether stored.
    /// Admit one resume-side syscall (see
    /// [`super::scan_pass::ScanPassOwner::admit_resume_syscall`]).
    pub(crate) fn admit_resume_syscall(&mut self) -> bool {
        self.pass.admit_resume_syscall()
    }

    pub(crate) fn record_decode_cursor(
        &mut self,
        key: DecodeCursorKey,
        cursor: DecodeCursor,
    ) -> bool {
        let limit = self.retained_byte_limit();
        let pass = &mut self.pass;
        let retained = &mut self.retained_cache_bytes;
        pass.record_decode_cursor(key, cursor, retained, limit)
    }

    /// `(done, total, tables)` for one view's cursors (see
    /// [`super::scan_pass::ScanPassOwner::view_scan_progress`]).
    pub(crate) fn view_scan_progress(
        &self,
        pid: u32,
        start_time: Option<u64>,
    ) -> Option<(usize, usize, usize)> {
        self.pass.view_scan_progress(pid, start_time)
    }

    /// The view's named in-progress gap, if it holds unfinished cursors
    /// (see [`super::scan_pass::ScanPassOwner::view_in_progress_gap`]).
    pub(crate) fn view_in_progress_gap(
        &self,
        pid: u32,
        start_time: Option<u64>,
    ) -> Option<(String, String)> {
        self.pass.view_in_progress_gap(pid, start_time)
    }

    /// Order one view's object groups oldest-unfinished-first (see
    /// [`super::scan_pass::ScanPassOwner::order_groups_for_resume`]).
    pub(crate) fn order_groups_for_resume<'a>(
        &self,
        pid: u32,
        start_time: Option<u64>,
        groups: BTreeMap<ObjectKey, Vec<&'a MapEntry>>,
    ) -> Vec<(ObjectKey, Vec<&'a MapEntry>)> {
        self.pass.order_groups_for_resume(pid, start_time, groups)
    }

    /// Order one pass's member pids oldest-unfinished-first (see
    /// [`super::scan_pass::ScanPassOwner::order_pids_for_resume`]).
    pub(crate) fn order_pids_for_resume(&self, pids: &mut Vec<u32>) {
        self.pass.order_pids_for_resume(pids)
    }

    /// Reserve capped selection slots for the oldest unfinished members
    /// (see [`super::scan_pass::ScanPassOwner::reserve_unfinished_selection`]).
    pub(crate) fn reserve_unfinished_selection(
        &self,
        selected: &mut Vec<u32>,
        eligible: &BTreeSet<u32>,
        cap: usize,
    ) {
        self.pass
            .reserve_unfinished_selection(selected, eligible, cap)
    }

    /// Whether this pass records decode cursors (see
    /// [`super::scan_pass::ScanPassOwner::resume_armed`]).
    pub(crate) fn resume_armed(&self) -> bool {
        self.pass.resume_armed()
    }

    /// Next decode-cursor sequence number (see
    /// [`super::scan_pass::ScanPassOwner::decode_cursors_seq_next`]).
    pub(crate) fn decode_cursors_seq_next(&self) -> u64 {
        self.pass.decode_cursors_seq_next()
    }

    /// Drop every cursor for `pid` through the pass owner, joining the
    /// budget's shared retained-byte accounting (see
    /// [`super::scan_pass::ScanPassOwner::drop_decode_cursors_for_pid`]).
    pub(crate) fn drop_decode_cursors_for_pid(&mut self, pid: u32) {
        let pass = &mut self.pass;
        let retained = &mut self.retained_cache_bytes;
        pass.drop_decode_cursors_for_pid(pid, retained)
    }

    /// Drop `pid`'s superseded cursors (see
    /// [`super::scan_pass::ScanPassOwner::drop_superseded_decode_cursors`]).
    pub(crate) fn drop_superseded_decode_cursors(&mut self, pid: u32, start_time: u64) {
        let pass = &mut self.pass;
        let retained = &mut self.retained_cache_bytes;
        pass.drop_superseded_decode_cursors(pid, start_time, retained)
    }

    /// Drop `pid`'s unmapped cursors (see
    /// [`super::scan_pass::ScanPassOwner::drop_unmapped_decode_cursors`]).
    pub(crate) fn drop_unmapped_decode_cursors(
        &mut self,
        pid: u32,
        start_time: u64,
        mapped: &BTreeSet<(Device, u64)>,
    ) {
        let pass = &mut self.pass;
        let retained = &mut self.retained_cache_bytes;
        pass.drop_unmapped_decode_cursors(pid, start_time, mapped, retained)
    }

    /// Drop `pid`'s stale object cursors (see
    /// [`super::scan_pass::ScanPassOwner::drop_stale_decode_cursors`]).
    pub(crate) fn drop_stale_decode_cursors(&mut self, pid: u32, device: Device, inode: u64) {
        let pass = &mut self.pass;
        let retained = &mut self.retained_cache_bytes;
        pass.drop_stale_decode_cursors(pid, device, inode, retained)
    }

    /// Arm the next table-sweep call to resume (see
    /// [`super::scan_pass::ScanPassOwner::set_table_resume`]).
    pub(crate) fn set_table_resume(
        &mut self,
        start_word: u64,
        anchors: Option<BTreeMap<u64, Vec<usize>>>,
    ) {
        self.pass.set_table_resume(start_word, anchors)
    }

    /// Take the armed table resume (see
    /// [`super::scan_pass::ScanPassOwner::take_table_resume`]).
    pub(crate) fn take_table_resume(&mut self) -> (u64, Option<BTreeMap<u64, Vec<usize>>>) {
        self.pass.take_table_resume()
    }

    /// Report words swept by the table call now returning (see
    /// [`super::scan_pass::ScanPassOwner::note_table_swept`]).
    pub(crate) fn note_table_swept(&mut self, words: u64, completed: bool) {
        self.pass.note_table_swept(words, completed)
    }

    /// Words the last table-sweep call swept plus whether it finished
    /// (see [`super::scan_pass::ScanPassOwner::take_table_swept`]).
    pub(crate) fn take_table_swept(&mut self) -> (u64, bool) {
        self.pass.take_table_swept()
    }

    /// Publish the anchor map the table prologue just computed (see
    /// [`super::scan_pass::ScanPassOwner::note_table_anchors`]).
    pub(crate) fn note_table_anchors(&mut self, anchors: BTreeMap<u64, Vec<usize>>) {
        self.pass.note_table_anchors(anchors)
    }

    /// Take the last table prologue's anchor map, if it ran (see
    /// [`super::scan_pass::ScanPassOwner::take_table_anchors_out`]).
    pub(crate) fn take_table_anchors_out(&mut self) -> Option<BTreeMap<u64, Vec<usize>>> {
        self.pass.take_table_anchors_out()
    }

    /// Arm the next interface-sweep call to resume (see
    /// [`super::scan_pass::ScanPassOwner::set_iface_resume`]).
    pub(crate) fn set_iface_resume(&mut self, start_word: u64) {
        self.pass.set_iface_resume(start_word)
    }

    /// Take the armed interface resume (see
    /// [`super::scan_pass::ScanPassOwner::take_iface_resume`]).
    pub(crate) fn take_iface_resume(&mut self) -> u64 {
        self.pass.take_iface_resume()
    }

    /// Report words swept by the interface call now returning (see
    /// [`super::scan_pass::ScanPassOwner::note_iface_swept`]).
    pub(crate) fn note_iface_swept(&mut self, words: u64, completed: bool) {
        self.pass.note_iface_swept(words, completed)
    }

    /// Words the last interface-sweep call swept plus whether it
    /// finished (see [`super::scan_pass::ScanPassOwner::take_iface_swept`]).
    pub(crate) fn take_iface_swept(&mut self) -> (u64, bool) {
        self.pass.take_iface_swept()
    }

    /// Note one examined-while-unknown interface-triple address (see
    /// [`super::scan_pass::ScanPassOwner::note_unlinked_triple`]).
    pub(crate) fn note_unlinked_triple(&mut self, address: u64, target_mapped: bool) {
        self.pass.note_unlinked_triple(address, target_mapped)
    }

    /// Drain this object's recorded unlinked triples (see
    /// [`super::scan_pass::ScanPassOwner::take_unlinked_triples`]).
    pub(crate) fn take_unlinked_triples(&mut self) -> Vec<u64> {
        self.pass.take_unlinked_triples()
    }

    #[cfg(test)]
    pub(crate) fn table_candidates_count(&self) -> usize {
        self.table_candidates
    }

    #[cfg(test)]
    pub(crate) fn decoded_table_entries_count(&self) -> usize {
        self.decoded_table_entries
    }

    #[cfg(test)]
    pub(crate) fn interface_records_count(&self) -> usize {
        self.interface_records
    }

    #[cfg(test)]
    pub(crate) fn work_units_count(&self) -> u64 {
        self.pass.work_units()
    }

    /// Snapshot the consumed allowance (see [`BudgetConsumption`]).
    pub(crate) fn consumption_snapshot(&self) -> BudgetConsumption {
        self.pass.consumption_snapshot()
    }

    #[cfg(test)]
    pub(crate) fn retained_counts(&self) -> BudgetRetainedCounts {
        BudgetRetainedCounts {
            tables: self.admitted_tables.len(),
            runtime_tables: self.admitted_runtime_tables.len(),
            interfaces: self.admitted_interfaces.len(),
            inspected: self.inspected_files.len(),
            exports: self.elf_export_facts.len(),
            bytes: self.retained_cache_bytes,
        }
    }

    #[cfg(test)]
    pub(crate) fn loader_cache_len(&self) -> usize {
        self.loader_elf_facts.len()
    }

    #[cfg(test)]
    pub(crate) fn preopen_cache_len(&self) -> usize {
        self.preopen_file_facts.len()
    }

    /// The byte counter recomputed from the retained entries themselves,
    /// for tests that pin the eviction accounting.
    #[cfg(test)]
    pub(crate) fn retained_file_bytes_recount(&self) -> u64 {
        file_fact_bytes(
            &self.inspected_files,
            &self.elf_export_facts,
            &self.table_cap_refusals,
            &self.loader_elf_facts,
            &self.preopen_file_facts,
        )
    }

    /// Test-only: how many insertion refusals ran the untouched-entry
    /// eviction scan.
    #[cfg(test)]
    pub(crate) fn eviction_scans_count(&self) -> u64 {
        self.eviction_scans
    }

    pub(super) fn table_exhaustion_reason(&mut self) -> Option<String> {
        if std::mem::replace(&mut self.table_exhaustion_reported, true) {
            None
        } else if let Some(limits) = self.pass.inventory_limits() {
            Some(format!(
                "capture retained table-key budget reached ({} file keys, {} runtime keys); remaining table data was not retained",
                limits.retained.table_keys, limits.retained.runtime_keys
            ))
        } else {
            Some(format!(
                "capture table decode ceiling reached ({MAX_TABLE_CANDIDATES} candidates, \
                 {MAX_DECODED_TABLE_ENTRIES} entries); remaining table data was not decoded"
            ))
        }
    }

    pub(crate) fn admit_interface(&mut self) -> bool {
        if self.scan_stopped() {
            return false;
        }
        if matches!(self.pass.policy(), DiscoveryPolicy::Inventory(_)) {
            return true;
        }
        if self.interface_records == MAX_INTERFACE_RECORDS {
            self.interface_refusals = self.interface_refusals.saturating_add(1);
            return false;
        }
        self.interface_records += 1;
        true
    }

    pub(crate) fn admit_decoded_interface(&mut self) -> bool {
        let DiscoveryPolicy::Inventory(_) = self.pass.policy() else {
            return true;
        };
        match self.pass.admit_interface_decode() {
            super::scan_pass::DecodeVerdict::Admitted => {
                self.interface_records = self.interface_records.saturating_add(1);
                true
            }
            super::scan_pass::DecodeVerdict::Refused => {
                self.interface_refusals = self.interface_refusals.saturating_add(1);
                false
            }
            super::scan_pass::DecodeVerdict::Skipped => false,
        }
    }

    pub(crate) fn interface_already_admitted(&self, id: &InterfaceIdentity) -> bool {
        self.admitted_interfaces.contains(id) || self.resumed_interfaces.contains(id)
    }

    pub(crate) fn note_interface_admitted(&mut self, id: InterfaceIdentity) -> bool {
        if !self.may_mutate_retained_state() {
            return false;
        }
        if self.admitted_interfaces.contains(&id) {
            return true;
        }
        if self
            .pass
            .inventory_limits()
            .is_some_and(|limits| self.admitted_interfaces.len() >= limits.retained.interface_keys)
        {
            self.interface_refusals = self.interface_refusals.saturating_add(1);
            return false;
        }
        self.admitted_interfaces.insert(id)
    }

    pub(super) fn interface_exhaustion_reason(&mut self) -> Option<String> {
        if std::mem::replace(&mut self.interface_exhaustion_reported, true) {
            None
        } else if let Some(limits) = self.pass.inventory_limits() {
            Some(format!(
                "capture retained interface-key budget reached ({} keys); remaining interface data was not retained",
                limits.retained.interface_keys
            ))
        } else {
            Some(format!(
                "capture interface decode ceiling reached ({MAX_INTERFACE_RECORDS} records); \
                 remaining interface data was not decoded"
            ))
        }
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
    use crate::scope::inventory_cgroup::CollectionProgress;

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
