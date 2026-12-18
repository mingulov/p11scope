//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/identity.rs

use super::*;

pub fn pin_scanned_objects(
    pid: u32,
    modules: &[ScannedModule],
    budget: &mut CaptureWorkBudget,
) -> Result<(PinnedObjects, Vec<Skipped>), String> {
    let id = modules
        .first()
        .map_or(ProcessViewId(0), |module| module.view);
    let view = ProcessView::open_with_budget(id, pid, budget)?;
    let (local, mut skipped) = pin_scanned_view_objects(&view, modules, budget)?;
    let mut aggregate = PinnedObjects::empty();
    skipped.extend(aggregate.absorb(local));
    Ok((aggregate, skipped))
}

/// Pin scanned modules without a lane table: test support for the
/// public integration-test API (plus in-crate fixture seeders).
/// Files through an unbounded per-call table, so every module
/// acquires exactly like the old row-less path but through a row.
/// Production scans file through the lane tables instead.
pub fn pin_scanned_view_objects(
    view: &ProcessView,
    modules: &[ScannedModule],
    budget: &mut CaptureWorkBudget,
) -> Result<(PinnedObjects, Vec<Skipped>), String> {
    // No lane table here (integration-test callers): an unbounded
    // per-call table, so every module acquires exactly like the old
    // row-less path but through a row — one module can file several
    // pins, so no finite cap is exact.
    let mut table = HandleTable::new(usize::MAX);
    pin_scanned_view_objects_with(
        view,
        modules,
        budget,
        &self_mapped_file,
        None,
        Filing::Acquire(&mut table, DeferredReason::Live),
        &mut Vec::new(),
    )
}

/// [`pin_scanned_view_objects`] with the filing destination for each
/// proven pin: every site files `Acquire` (refusing) into its lane's
/// table. `waits` collects the typed cause of every pin wait the
/// loop files, in scan order (N1: the defer-whole tail reads these,
/// never the gap text).
pub(crate) fn pin_scanned_view_objects_with_filing(
    view: &ProcessView,
    modules: &[ScannedModule],
    budget: &mut CaptureWorkBudget,
    reserve: Option<&crate::fd_budget::FdReserveTick>,
    filing: Filing<'_>,
    waits: &mut Vec<WaitCause>,
) -> Result<(PinnedObjects, Vec<Skipped>), String> {
    pin_scanned_view_objects_with(
        view,
        modules,
        budget,
        &self_mapped_file,
        reserve,
        filing,
        waits,
    )
}

/// [`pin_scanned_view_objects_with_filing`] for single-module pins
/// through the single `acquire()`: every proven pin acquires with the
/// caller's refusal reason, and a refusal stops the scan with this and
/// every remaining object waiting under the named budget gap — never
/// attempted past the cap, never rejected. The funnel reaches the same
/// core arm through `Filing::Acquire`.
pub(crate) fn pin_scanned_view_objects_with_table(
    view: &ProcessView,
    modules: &[ScannedModule],
    budget: &mut CaptureWorkBudget,
    reserve: Option<&crate::fd_budget::FdReserveTick>,
    table: &mut HandleTable,
    reason: DeferredReason,
) -> Result<(PinnedObjects, Vec<Skipped>), String> {
    pin_scanned_view_objects_with(
        view,
        modules,
        budget,
        &self_mapped_file,
        reserve,
        Filing::Acquire(table, reason),
        &mut Vec::new(),
    )
}

/// Reads a pinned fd's `vm_file` identity ([`self_mapped_file`]).
pub(super) type ReadPinnedIdentity<'a> = &'a dyn Fn(&std::fs::File) -> Result<MappedFile, String>;

/// [`pin_scanned_view_objects`] with the pinned fd's `vm_file` identity
/// read through `pinned_identity` (a seam: following `map_files` needs
/// privilege, so tests script it). `reserve` is the tick's fd-reserve
/// snapshot (fix7 F1, see the bridge above); `None` pins unbounded on
/// that axis. `filing` is where each proven pin files: a refusing
/// table row, no row, or a probe-local scratch dropped at return.
/// `waits` collects the typed cause of every pin wait the loop
/// files, in scan order — one entry per wait gap, so it aligns with
/// the filed [`PIN_WAIT_SUBJECT`] gaps.
pub(super) fn pin_scanned_view_objects_with(
    view: &ProcessView,
    modules: &[ScannedModule],
    budget: &mut CaptureWorkBudget,
    pinned_identity: ReadPinnedIdentity<'_>,
    reserve: Option<&crate::fd_budget::FdReserveTick>,
    mut filing: Filing<'_>,
    waits: &mut Vec<WaitCause>,
) -> Result<(PinnedObjects, Vec<Skipped>), String> {
    // Both the table-owning modules and every object a table entry points into: an
    // entry may land in a dependency the module itself only forwards to.
    let mut wanted = BTreeSet::new();
    // The `vm_file` identity each module's own scan read, where readable:
    // the pin must reopen exactly that file.
    let mut scanned_files: BTreeMap<RawObjectInstance, FileIdentity> = BTreeMap::new();
    // The proven mount-table candidate index per pre-copy-up raw: the pin
    // recomputes the same candidate list and reopens this index instead
    // of the merged path. The candidate path itself is never stored.
    let mut pre_opens: BTreeMap<RawObjectInstance, u32> = BTreeMap::new();
    let mut skipped = Vec::new();
    for module in modules {
        if module.view != view.id() || module.mount_namespace != view.mount_namespace() {
            return Err("scan result belongs to a different process view".into());
        }
        match RawObjectInstance::scanned(module, module.key, &module.path) {
            Some(raw) => {
                if let Some(identity) = module.mapped_identity {
                    scanned_files.insert(raw.clone(), identity);
                }
                if let Some(candidate) = module.pre_copy_up {
                    pre_opens.insert(raw.clone(), candidate);
                }
                wanted.insert(raw);
            }
            None => skipped.push(Skipped {
                subject: module.path.clone(),
                reason: "target path cannot be normalized; object was not pinned".into(),
            }),
        }
        for entry in module.tables.iter().flat_map(|table| &table.entries) {
            match RawObjectInstance::scanned(module, entry.object, &entry.object_path) {
                Some(raw) => {
                    wanted.insert(raw);
                }
                None => skipped.push(Skipped {
                    subject: entry.name.to_string(),
                    reason: "target path cannot be normalized; entry was not pinned".into(),
                }),
            }
        }
    }

    let exited = || "process generation exited during discovery".to_string();
    let mut pinned = PinnedObjects::empty();
    if wanted.is_empty() {
        if !view.still_the_same() {
            return Err(exited());
        }
        return Ok((pinned, skipped));
    }
    // One mount-table read serves every object pinned here (H-3).
    let mut mounts = MountTableCache::default();
    // Persistent fds this scan holds so far (fix7 F1): one per
    // successful pin — refused pins hold nothing, waited pins never
    // opened — so the projection below tracks exactly what the
    // admission debit will charge.
    let mut scan_opens: u64 = 0;
    // A granted view may also retain its mount-table park (one fd, at
    // most one per view): project headroom for it on every pin, since
    // the park lands mid-scan past the tick snapshot. Conservative by
    // one fd for a view parked on an earlier tick (that fd is already
    // in the snapshot): a scan-phase park this tick is
    // indistinguishable from it, and undercounting would sneak the
    // persistent fd past the reserve.
    let park_extra = u64::from(view.mount_table_parking_granted());
    // Probe-local scratch (`Filing::Scratch` only): proven pins that
    // build no entries and file no rows, dropped at return.
    let mut scratch = Vec::new();
    // One-shot lanes never retry: their wait rows name the terminal
    // wait instead of a next tick that never comes.
    let retries = !matches!(
        &filing,
        Filing::Acquire(
            _,
            DeferredReason::Inspect | DeferredReason::CountManifestOneShot
        )
    );
    let mut wanted = wanted.into_iter();
    for raw in wanted.by_ref() {
        // Opening through /proc/<pid>/root is a per-pid action (spec §4.5).
        if !view.still_the_same() {
            return Err(exited());
        }
        // Fix7 F1: budget the open before paying for it. When the next
        // open would breach the reserve, stop with this and every
        // remaining object pending under the named reserve gap — never
        // attempted, never rejected. The admission loops defer the
        // whole view on the wait subject, so the next tick retries the
        // full scan. `None` (or an unreadable snapshot inside) never
        // stops: fail open, exactly like the admission-level guard. The
        // projection adds the granted view's park headroom, so a park
        // the scan would retain also stops the scan first.
        if crate::fd_budget::reserve_defers_next_open(
            reserve,
            scan_opens.saturating_add(park_extra),
        ) {
            record_pin_stop(
                &mut pinned,
                view.id(),
                raw,
                wanted.by_ref(),
                &mut skipped,
                WaitCause::ReserveStop,
                PIN_RESERVE_STOP_DETAIL,
                retries,
                waits,
            );
            break;
        }
        // Pre-open fast path (acquire filings only): when the table
        // is full with no row under this maps key, the pin cannot
        // share, so it stops the scan before paying for the open. The
        // check prunes and rechecks first, so dead rows never file a
        // false stop. A routed key may still share; only the acquire
        // below decides.
        if let Filing::Acquire(table, _) = &mut filing
            && table.preopen_defers_pruned(&raw.key)
        {
            record_pin_stop(
                &mut pinned,
                view.id(),
                raw,
                wanted.by_ref(),
                &mut skipped,
                WaitCause::BudgetStop,
                PIN_BUDGET_STOP_DETAIL,
                retries,
                waits,
            );
            break;
        }
        let scanned = scanned_files.get(&raw).copied();
        let pre_open = pre_opens.get(&raw).copied();
        let candidate = pin_scanned_object(
            view,
            raw.clone(),
            scanned,
            pre_open,
            pinned_identity,
            &mut mounts,
            budget,
        );
        // Filing: every site acquires (a refusal stops the scan
        // with this and every remaining object pending under the named
        // budget gap).
        let candidate = match candidate {
            Ok(proved) => {
                scan_opens = scan_opens.saturating_add(1);
                match &mut filing {
                    Filing::Acquire(table, reason) => {
                        let ProvedEntry { file, meta } = proved;
                        match table.acquire(file, &meta, *reason) {
                            AcquireOutcome::Held(held) => Ok(Entry::from_held(meta, held)),
                            AcquireOutcome::Deferred(_) => {
                                record_pin_stop(
                                    &mut pinned,
                                    view.id(),
                                    raw,
                                    wanted.by_ref(),
                                    &mut skipped,
                                    WaitCause::BudgetStop,
                                    PIN_BUDGET_STOP_DETAIL,
                                    retries,
                                    waits,
                                );
                                break;
                            }
                        }
                    }
                    #[cfg(test)]
                    Filing::Untracked => {
                        let ProvedEntry { file, meta } = proved;
                        let held = Held::for_test(Arc::new(file), meta.mapped);
                        Ok(Entry::from_held(meta, held))
                    }
                    Filing::Scratch => {
                        scratch.push(proved);
                        continue;
                    }
                }
            }
            Err(failure) => Err(failure),
        };
        if let Err(PinOutcome::Wait { cause, .. }) = &candidate {
            waits.push(*cause);
        }
        record_scanned_candidate(
            &mut pinned,
            view.id(),
            raw,
            candidate,
            &mut skipped,
            retries,
        );
    }
    if !view.still_the_same() {
        return Err(exited());
    }
    Ok((pinned, skipped))
}

/// The fixed subject of the pin-open wait gap (fix6 A3): a library
/// open that hit handle exhaustion and waits for the next tick. The
/// admission loops match this subject to defer the whole view for
/// retry instead of admitting it partially.
pub(crate) const PIN_WAIT_SUBJECT: &str = "library file open";

/// The fixed detail when pinning stops BEFORE an open the fd reserve
/// cannot cover (view-collapse fix7 F1): the pin was never attempted,
/// so nothing about the file is claimed — it waits for the next tick
/// with the whole view, exactly like a fix6 A3 open-exhaustion wait
/// but without any open ever failing. Recorded under
/// [`PIN_WAIT_SUBJECT`] through the same [`PinOutcome::Wait`] arm (no
/// key rejection); the admission loops match this detail to file the
/// reserve tail instead of the fd-table-exhausted tail.
pub(crate) const PIN_RESERVE_STOP_DETAIL: &str =
    "capture file-descriptor reserve exhausted; the pin was not attempted";

/// The fixed detail when pinning stops BEFORE a pin the library-handle
/// budget cannot cover (view-collapse fix8 F2): like
/// [`PIN_RESERVE_STOP_DETAIL`], the pin was never attempted, so nothing
/// about the file is claimed — it waits for the next tick with the
/// whole view. Recorded under [`PIN_WAIT_SUBJECT`] through the same
/// [`PinOutcome::Wait`] arm (no key rejection); the admission loops
/// match this detail to file the budget tail instead of the
/// fd-table-exhausted tail.
pub(crate) const PIN_BUDGET_STOP_DETAIL: &str =
    "capture library-handle budget exhausted; the pin was not attempted";

/// How one scan pin attempt concluded (admission owner 1): the
/// identity owner's authoritative typed outcome. Every failure site
/// names its closed cause through one of the constructors below; the
/// human-readable `reason` keeps today's exact gap text. There is no
/// stringly catch-all: a site that cannot name its cause does not
/// compile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PinOutcome {
    /// Nothing was proven about the file for this view: the open
    /// failed, the identity was unreadable or inconclusive, the
    /// proof was missing, the file changed mid-read. Per-view
    /// missing evidence.
    Unproven {
        cause: UnprovenCause,
        reason: String,
    },
    /// A retryable stop: the pin waits for a fresh budget or a free
    /// handle and the retry owner re-attempts it. Never a verdict
    /// about the file.
    Wait {
        cause: WaitCause,
        retry: RetryOwner,
        reason: String,
    },
    /// The view died mid-pin, proved at classification time by the
    /// owning view no longer comparing same-generation. Missing
    /// evidence, not a suspicious file.
    Gone {
        evidence: ExitEvidence,
        reason: String,
    },
}

/// Why a pin proved nothing (one closed cause per failure class).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnprovenCause {
    /// The library file could not be opened (non-exhaustion errno,
    /// live view).
    OpenFailed,
    /// An identity fact could not be read: mount table, mapping key,
    /// fstat.
    IdentityUnreadable,
    /// The reopened file is observably not the scanned one.
    IdentityMismatch,
    /// A pre-copy-up pin without its proof-time candidate or identity.
    ProofMissing,
    /// The file changed while its bytes were read.
    ChangedMidRead,
    /// The identity bytes could not be read or parsed (non-stop).
    InspectFailed,
    /// The map_files fallback could not determine the file.
    FallbackUnproven,
    /// The map_files fallback determined not to serve the file.
    FallbackRefused,
    /// The collection stopped before the bytes were read: never
    /// retried, never a verdict.
    CollectionStopped,
}

/// Why a pin waits for a fresh pass (one closed cause per stop).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WaitCause {
    /// The capture resource pool refused to hold a mount-table park
    /// ([`MOUNTINFO_PARK_REFUSED_REASON`], ruling N2): the read was
    /// discarded and restarts next pass. A resource refusal, never
    /// target unreadability.
    ParkRefused,
    /// open(2) failed with EMFILE/ENFILE (fix6 A3).
    HandleExhaustion,
    /// The tick's fd-reserve snapshot cannot cover the next open.
    ReserveStop,
    /// The capture library-handle budget cannot cover the pin.
    BudgetStop,
    /// [`IO_CEILING_REASON`].
    IoCeiling,
    /// [`WORK_CEILING_REASON`].
    WorkCeiling,
    /// [`SCAN_DEADLINE_REASON`].
    Deadline,
    /// [`SCAN_CLOCK_REASON`].
    ClockUnavailable,
    /// [`TABLE_WINDOW_CEILING_REASON`].
    TableWindowCeiling,
    /// [`INTERFACE_WINDOW_CEILING_REASON`].
    InterfaceWindowCeiling,
}

/// Who re-attempts a waited pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RetryOwner {
    /// The admission loops defer the whole view; the next pass
    /// retries the full scan. (Owner 3 refines this into the
    /// refresh/loader queues.)
    ViewRescan,
}

/// How a mid-pin view death was proved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExitEvidence {
    /// The owning view no longer compares same-generation at
    /// classification time: the process generation exited mid-pin.
    ProcessGenerationExited,
}

impl PinOutcome {
    pub(super) fn unproven(cause: UnprovenCause, reason: String) -> Self {
        Self::Unproven { cause, reason }
    }

    pub(super) fn wait(cause: WaitCause, reason: String) -> Self {
        Self::Wait {
            cause,
            retry: RetryOwner::ViewRescan,
            reason,
        }
    }

    pub(super) fn gone(reason: String) -> Self {
        Self::Gone {
            evidence: ExitEvidence::ProcessGenerationExited,
            reason,
        }
    }

    /// The outcome's human-readable reason: today's exact gap text,
    /// preserved byte for byte by every constructor.
    pub(super) fn reason(&self) -> &str {
        match self {
            Self::Unproven { reason, .. }
            | Self::Wait { reason, .. }
            | Self::Gone { reason, .. } => reason,
        }
    }

    /// A pre-copy-up pin without its proof-time candidate index.
    pub(super) fn for_pre_proof_missing(reason: &str) -> Self {
        Self::unproven(UnprovenCause::ProofMissing, reason.to_string())
    }

    /// A pre-copy-up pin whose target mount table is unreadable.
    pub(super) fn for_mountinfo_unreadable() -> Self {
        Self::unproven(
            UnprovenCause::IdentityUnreadable,
            "the target mount table is unreadable; the pre-copy-up pin was refused".to_string(),
        )
    }

    /// A pre-copy-up pin whose mount-table read failed: a healable
    /// budget stop keeps its exact mount-table text, so the outer
    /// classifier waits on it with its exact cause (17:27 I3); a named
    /// pool park refusal waits as the resource refusal it is (ruling
    /// N2), never target unreadability; anything else is missing
    /// evidence with today's fixed text, byte for byte.
    pub(super) fn for_pre_copy_up_mountinfo_error(view: &ProcessView, error: String) -> Self {
        if mountinfo_detail_is_healable_stop(&error) {
            return Self::for_view_error(view, error);
        }
        if mountinfo_detail_is_park_refusal(&error) {
            return Self::wait(WaitCause::ParkRefused, error);
        }
        Self::for_mountinfo_unreadable()
    }

    /// A pre-copy-up pin whose proven lower candidate diverged.
    pub(super) fn for_pre_candidate_diverged() -> Self {
        Self::unproven(
            UnprovenCause::ProofMissing,
            "the proven lower candidate is not in the target's mount table; the pin was refused"
                .to_string(),
        )
    }

    /// Classifies a library-open failure: handle exhaustion waits,
    /// an open under a dead view is gone, everything else is missing
    /// evidence — each with today's reason, byte-identical.
    pub(super) fn for_open_object_error(view: &ProcessView, error: OpenObjectError) -> Self {
        if error
            .errno
            .is_some_and(crate::fd_budget::is_handle_exhaustion_errno)
        {
            return Self::wait(WaitCause::HandleExhaustion, error.reason);
        }
        if !view.still_the_same() {
            return Self::gone(error.reason);
        }
        Self::unproven(UnprovenCause::OpenFailed, error.reason)
    }

    /// A mapping identity that could not be read from the held fd.
    pub(super) fn for_mapping_unavailable(error: String) -> Self {
        Self::unproven(
            UnprovenCause::IdentityUnreadable,
            format!("mapping identity unavailable: {error}"),
        )
    }

    /// Classifies a view-level read failure: a named pool park refusal
    /// waits first (a resource refusal preempts liveness, like handle
    /// exhaustion); gone under a dead view, missing evidence under a
    /// live one.
    pub(super) fn for_view_error(view: &ProcessView, error: String) -> Self {
        if mountinfo_detail_is_park_refusal(&error) {
            return Self::wait(WaitCause::ParkRefused, error);
        }
        if !view.still_the_same() {
            return Self::gone(error);
        }
        Self::unproven(UnprovenCause::IdentityUnreadable, error)
    }

    /// The map_files fallback's typed arms, preserving its exact gap
    /// composition: only a handle-exhaustion wait keeps the outer
    /// gap prefix; unproven and refused arms keep their own text. A
    /// named pool park refusal inside an unproven detail waits as the
    /// resource refusal it is instead of filing fallback-unproven.
    pub(super) fn for_map_files_refusal(gap_reason: String, refusal: PinMapFilesRefusal) -> Self {
        match refusal {
            PinMapFilesRefusal::Wait(detail) => Self::wait(
                WaitCause::HandleExhaustion,
                format!("{gap_reason} (map_files fallback: {detail})"),
            ),
            PinMapFilesRefusal::Unproven(detail) if mountinfo_detail_is_park_refusal(&detail) => {
                Self::wait(
                    WaitCause::ParkRefused,
                    format!("{gap_reason} (map_files fallback: {detail})"),
                )
            }
            PinMapFilesRefusal::Unproven(detail) => Self::unproven(
                UnprovenCause::FallbackUnproven,
                format!("{gap_reason} (map_files fallback: {detail})"),
            ),
            PinMapFilesRefusal::Refused(reason) => {
                Self::unproven(UnprovenCause::FallbackRefused, reason)
            }
        }
    }

    /// Classifies a mapping-open failure: handle exhaustion waits,
    /// an open under a dead view is gone, everything else is missing
    /// evidence — each with today's reason, byte-identical.
    pub(super) fn for_mapped_open_error(view: &ProcessView, failure: &MappedOpenError) -> Self {
        if failure
            .errno
            .is_some_and(crate::fd_budget::is_handle_exhaustion_errno)
        {
            return Self::wait(WaitCause::HandleExhaustion, failure.gap_reason());
        }
        if !view.still_the_same() {
            return Self::gone(failure.gap_reason());
        }
        Self::unproven(UnprovenCause::OpenFailed, failure.gap_reason())
    }

    /// A reopened file observably different from the maps key.
    pub(super) fn for_identity_mismatch(maps: ObjectKey, path: &str, opened: ObjectKey) -> Self {
        Self::unproven(
            UnprovenCause::IdentityMismatch,
            format!(
                "identity_mismatch: the mapping is {maps:?} but {path} now opens as {opened:?} \
                 (compared via mountinfo)"
            ),
        )
    }

    /// An fstat-family read that failed on the held fd.
    pub(super) fn for_fstat_error(error: String) -> Self {
        Self::unproven(UnprovenCause::IdentityUnreadable, error)
    }

    /// A scanned-vs-pinned identity comparison that disagreed.
    pub(super) fn for_scanned_check(error: String) -> Self {
        Self::unproven(UnprovenCause::IdentityMismatch, error)
    }

    /// A pin proof assembly that failed on the held fd.
    pub(super) fn for_prove_error(error: String) -> Self {
        Self::unproven(UnprovenCause::IdentityUnreadable, error)
    }

    /// The identity-inspection boundary: reader stops classify by
    /// exact match against the closed stop vocabulary (the reader
    /// manufactures io errors from typed facts, which stringify
    /// here); anything else is a failed read or parse. A collection
    /// stop is never retried, so it is missing evidence, not a wait.
    pub(super) fn for_inspect_error(error: &str) -> Self {
        if let Some(stop) = error.strip_prefix("read failed: ") {
            let cause = match stop {
                IO_CEILING_REASON => Some(WaitCause::IoCeiling),
                WORK_CEILING_REASON => Some(WaitCause::WorkCeiling),
                SCAN_DEADLINE_REASON => Some(WaitCause::Deadline),
                SCAN_CLOCK_REASON => Some(WaitCause::ClockUnavailable),
                TABLE_WINDOW_CEILING_REASON => Some(WaitCause::TableWindowCeiling),
                INTERFACE_WINDOW_CEILING_REASON => Some(WaitCause::InterfaceWindowCeiling),
                _ => None,
            };
            if let Some(cause) = cause {
                return Self::wait(cause, error.to_string());
            }
            if stop == COLLECTION_STOP_REASON {
                return Self::unproven(UnprovenCause::CollectionStopped, error.to_string());
            }
        }
        Self::unproven(UnprovenCause::InspectFailed, error.to_string())
    }

    /// A file that changed while its bytes were read.
    pub(super) fn for_changed_mid_read() -> Self {
        Self::unproven(
            UnprovenCause::ChangedMidRead,
            "file changed while it was being identified - retry".to_string(),
        )
    }
}

/// Whether a pre-copy-up mount-table error names a healable budget
/// stop, exactly: the bare stop sentence (a budget-charging proof step
/// tripped before the table read) or the exact mount-table wrapper
/// with a healable detail (the read itself stopped). Mirrors the outer
/// pin classifier's six wait-mapped causes (`pin_scanned_object`); a
/// collection stop is never healable, and anything else keeps today's
/// fixed text.
pub(super) fn mountinfo_detail_is_healable_stop(error: &str) -> bool {
    matches!(
        error,
        WORK_CEILING_REASON
            | SCAN_DEADLINE_REASON
            | SCAN_CLOCK_REASON
            | IO_CEILING_REASON
            | TABLE_WINDOW_CEILING_REASON
            | INTERFACE_WINDOW_CEILING_REASON
    ) || crate::discovery::scan::parse_mount_table_read_reason(error).is_some_and(|(_, detail)| {
        matches!(
            detail,
            WORK_CEILING_REASON
                | SCAN_DEADLINE_REASON
                | SCAN_CLOCK_REASON
                | IO_CEILING_REASON
                | TABLE_WINDOW_CEILING_REASON
                | INTERFACE_WINDOW_CEILING_REASON
        )
    })
}

/// Whether a mount-table error is the named pool park refusal, exactly:
/// the bare refusal sentence or the exact mount-table wrapper around it.
/// Prefix-anchored like the healable matcher above, never a substring
/// match: producer advice embeds shell-quoted pathnames, and a path
/// containing the sentence must not classify as a refusal.
pub(super) fn mountinfo_detail_is_park_refusal(error: &str) -> bool {
    fn is_refusal(detail: &str) -> bool {
        detail == MOUNTINFO_PARK_REFUSED_REASON
            || detail
                .strip_prefix(MOUNTINFO_PARK_REFUSED_REASON)
                .is_some_and(|tail| tail.starts_with(" ("))
    }
    is_refusal(error)
        || crate::discovery::scan::parse_mount_table_read_reason(error)
            .is_some_and(|(_, detail)| is_refusal(detail))
}

impl UnprovenCause {
    /// Controller ruling 17:27 (B1): only unreadable identity facts
    /// are UNAVAILABLE observations — unknown, never contradicting:
    /// they file a named skip and publish no ambiguity, and never
    /// disprove a proven peer (ruling 11:38 (1)). Every other cause
    /// is a REFUSED or contradicting observation and keeps the I4
    /// fail-closed rules (refusal pairs publish ambiguity; filing
    /// after a refusal rejects the group). In particular
    /// `OpenFailed` refuses: the I4 refusal-pairing twins file it
    /// as a refusal.
    pub(super) fn is_unavailable(self) -> bool {
        matches!(self, Self::IdentityUnreadable)
    }
}

impl WaitCause {
    /// Whether this wait names a capture-budget stop: the typed
    /// counterpart of the `BUDGET_EXHAUSTION_REASONS` vocabulary
    /// behind `scan::is_capture_budget_stop_reason`. Handle-class
    /// waits (`HandleExhaustion`, `ReserveStop`, `BudgetStop`) are
    /// not capture-budget stops: the defer-whole tail and the
    /// pass-cursor member outcome treat them on the handles path,
    /// as before.
    pub(crate) fn is_capture_budget_stop(self) -> bool {
        matches!(
            self,
            Self::IoCeiling
                | Self::WorkCeiling
                | Self::Deadline
                | Self::ClockUnavailable
                | Self::TableWindowCeiling
                | Self::InterfaceWindowCeiling
        )
    }
}

/// Files one pre-emptive pin-loop stop (fix7 F1's reserve stop,
/// fix8 F2's budget stop): this object plus every remaining one waits
/// under the named `detail` gap — never attempted (or closed back out
/// before retention), never rejected.
#[allow(clippy::too_many_arguments)] // Pin-stop filing takes the whole candidate context.
pub(super) fn record_pin_stop(
    pinned: &mut PinnedObjects,
    view: ProcessViewId,
    raw: RawObjectInstance,
    remaining: impl Iterator<Item = RawObjectInstance>,
    skipped: &mut Vec<Skipped>,
    cause: WaitCause,
    detail: &str,
    retries: bool,
    waits: &mut Vec<WaitCause>,
) {
    let stop = || PinOutcome::wait(cause, detail.to_string());
    record_scanned_candidate(pinned, view, raw, Err(stop()), skipped, retries);
    waits.push(cause);
    for raw in remaining {
        record_scanned_candidate(pinned, view, raw, Err(stop()), skipped, retries);
        waits.push(cause);
    }
}

/// The exact winning open, including a lower witness when selected.
/// A witness index is only meaningful with its identity and this file.
#[derive(Debug)]
pub(crate) struct SelectedFile {
    pub(crate) file: std::fs::File,
    pub(crate) pin: Pin,
    pub(crate) lower: Option<(u32, MappedFile)>,
}

/// The lease checked the closing module against its issuer and winner.
/// Resolve the file through the same mount domain as the original pin
/// path, without opening a pathname again. Dependencies retain their
/// separate ordinary proof through pin_scanned_view_objects_with.
#[cfg_attr(not(test), expect(dead_code, reason = "called by staged scan input"))]
pub(crate) fn pin_selected_file(
    view: &ProcessView,
    module: &ScannedModule,
    selected: SelectedFile,
    pinned_identity: ReadPinnedIdentity<'_>,
    mounts: &mut MountTableCache,
    budget: &mut CaptureWorkBudget,
) -> Result<ProvedEntry, PinOutcome> {
    pin_held_file(
        view,
        module,
        selected,
        pinned_identity,
        mounts,
        budget,
        None,
    )
}

pub(crate) struct HeldInspection<'a> {
    pub(crate) value: Box<crate::discovery::scan::file_input::Inspection>,
    pub(crate) current: &'a dyn Fn() -> bool,
}

pub(super) struct Original<'a> {
    pub(super) pin: Pin,
    pub(super) inspection: Option<HeldInspection<'a>>,
}

pub(crate) fn pin_held_file(
    view: &ProcessView,
    module: &ScannedModule,
    selected: SelectedFile,
    pinned_identity: ReadPinnedIdentity<'_>,
    mounts: &mut MountTableCache,
    budget: &mut CaptureWorkBudget,
    inspection: Option<HeldInspection<'_>>,
) -> Result<ProvedEntry, PinOutcome> {
    let proof = (|| {
        let SelectedFile { file, pin, lower } = selected;
        let raw =
            RawObjectInstance::scanned(module, module.key, &module.path).ok_or_else(|| {
                PinOutcome::for_scanned_check("target path cannot be normalized".into())
            })?;
        let found = if lower.is_some() {
            identity_of(&file, budget).map_err(PinOutcome::for_mapping_unavailable)?
        } else {
            let ((), text) = view
                .open_then_cached_mountinfo(|_| Ok(()), mounts, budget)
                .map_err(|error| PinOutcome::for_view_error(view, error))?;
            let first = identity_of_in_mountinfo(&file, text, budget);
            identity_in_cached_table(view, &file, first, mounts, budget)
                .map_err(|error| PinOutcome::for_view_error(view, error))?
        };
        let witness = lower
            .filter(|_| inspection.is_some())
            .map(|(_, mapped)| mapped);
        prove_scanned_file(
            file,
            found,
            raw,
            module.mapped_identity,
            &|file| witness.map_or_else(|| pinned_identity(file), Ok),
            budget,
            Some(Original { pin, inspection }),
        )
    })();
    classify_scan_proof(view, budget, proof)
}
