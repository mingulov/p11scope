//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/attach/inventory/capture.rs

use super::*;
use crate::bpf_maps::Variant;

/// What one reading asks the kernel, and the library files that are held.
pub(super) trait WitnessSource {
    fn health(&mut self, until: Instant) -> CaptureHealth;
    /// Looks at some of the held files again, as [`recheck_pins`].
    fn recheck_files(&mut self, book: &mut CaptureBook, batch: &mut WitnessBatch, until: Instant);
    /// Reads the rows and their counts, as [`read_rows_asking`].
    fn read_rows(&mut self, book: &mut CaptureBook, batch: &mut WitnessBatch, window: ReadWindow);
}

impl WitnessSource for InventoryState {
    fn health(&mut self, until: Instant) -> CaptureHealth {
        let snapshot = InventoryState::health(self, until);
        CaptureHealth::from_snapshot(snapshot, self)
    }

    fn recheck_files(&mut self, book: &mut CaptureBook, batch: &mut WitnessBatch, until: Instant) {
        recheck_pins(self, book, batch, until);
    }

    fn read_rows(&mut self, book: &mut CaptureBook, batch: &mut WitnessBatch, window: ReadWindow) {
        let state = &*self;
        let capacity = state.endpoint_capacity();
        let mut io: &Ebpf = state.ebpf();
        let files = HeldFiles {
            answers: &|objects, until| file_answers(state, objects, until),
            same_file: &|one, other| {
                state.same_file(PinnedObjectId(one.index()), PinnedObjectId(other.index()))
            },
        };
        read_rows_asking(
            &mut io,
            book,
            batch,
            window,
            capacity,
            &mut monotonic_ns,
            files,
        );
    }
}

pub(super) fn read_witnesses_from(
    state: Option<&mut InventoryState>,
    book: &mut CaptureBook,
    phase: CapturePhase,
    window: ReadWindow,
) -> WitnessBatch {
    read_witnesses_of(state, book, phase, window)
}

pub(super) fn read_witnesses_of(
    source: Option<&mut impl WitnessSource>,
    book: &mut CaptureBook,
    phase: CapturePhase,
    window: ReadWindow,
) -> WitnessBatch {
    let mut batch = WitnessBatch {
        domain: book.domain,
        phase,
        rows: Vec::new(),
        integrity: Vec::new(),
        integrity_total: book.integrity_total,
        visited: 0,
        sweep_completed: false,
        sweeps_completed: book.cursor.sweeps_completed(),
        row_bound_reached: false,
        deadline_reached: false,
        read_failures: Vec::new(),
        unrecorded_rows: 0,
        sweep_gaps: false,
        counts: Vec::new(),
        refresh_sweep_completed: false,
        refresh_sweep_gaps: false,
        refresh_deadline_reached: false,
        refresh_sweeps_completed: book.cursor.refresh_sweeps_completed(),
        seen_rows: book.cursor.occupancy(),
        pair_limit: book.pair_limit,
        health: CaptureHealth::default(),
        health_regression: None,
        health_unproven: None,
        health_baseline_ns: book.health_ns,
        health_read_ns: 0,
        rows_anchor_ns: 0,
        rows_read_ns: 0,
        counts_read_ns: 0,
        changed_objects: Vec::new(),
        files: UnprovenFiles::default(),
        custody: book.custody(),
        custody_proven_ns: book.incarnation().map(|_| book.held_ns),
        lifecycle_proven_ns: book.drained_ns,
        lifecycle_loss: book.lifecycle_loss(),
        unsettled: book.stopping,
    };
    let Some(source) = source else {
        apply_health(
            &mut batch,
            HealthAssessment {
                regression: None,
                unproven: Some("the capture object is not held".into()),
            },
        );
        return batch;
    };
    // Health first, on its own fixed budget: a row quantum that spends
    // its deadline never turns into unproven health.
    let health_at = monotonic_ns();
    batch.health_read_ns = health_at;
    batch.health = source.health(crate::clock::now() + HEALTH_READ_BUDGET);
    let assessed = assess_health(book, &batch.health);
    book.observe_lifecycle(&batch.health);
    if assessed.unproven.is_none() {
        book.health_ns = health_at;
    }
    apply_health(&mut batch, assessed);
    // The rows keep at least half of the time.
    let now = crate::clock::now();
    let recheck_until = now + window.deadline.saturating_duration_since(now) / 2;
    source.recheck_files(book, &mut batch, recheck_until);
    source.read_rows(book, &mut batch, window);
    batch.custody = book.custody();
    batch.custody_proven_ns = book.incarnation().map(|_| book.held_ns);
    batch.lifecycle_proven_ns = book.drained_ns;
    batch.lifecycle_loss = book.lifecycle_loss();
    batch
}

/// Records one health assessment on the batch. Unproven health never
/// settles a read: a terminal read that cannot prove health cannot close
/// any watch as clean (C5 ends watches at the last read with proven
/// health, never at this one).
pub(super) fn apply_health(batch: &mut WitnessBatch, assessed: HealthAssessment) {
    batch.health_regression = assessed.regression;
    batch.health_unproven = assessed.unproven;
    batch.unsettled |= batch.health_unproven.is_some();
}

/// Rows a published binding alone does not make witnesses: a failed
/// endpoint's row is integrity evidence (its link may be suspect), and a
/// PID-scoped capture rejects any other tgid. The reason reaches the
/// report, so it carries no process number.
pub(super) fn witness_rejection(
    failed: &BTreeMap<u32, String>,
    scope_pid: Option<u32>,
    value: &CallerObjectUse,
) -> Option<String> {
    if let Some(reason) = failed.get(&value.witness_endpoint) {
        return Some(format!(
            "CALLER_USE witness endpoint {} failed its attach ({reason})",
            value.witness_endpoint
        ));
    }
    scope_pid
        .filter(|pid| value.host_tgid != *pid)
        .map(|_| "a CALLER_USE row is from a process outside the PID scope".into())
}

/// Rechecks at most `PIN_RECHECK_PER_READ` held pins until `deadline`, round-robin, and
/// tells the batch of those newly found changed or unreadable.
pub(super) fn recheck_pins(
    state: &mut InventoryState,
    book: &mut CaptureBook,
    batch: &mut WitnessBatch,
    deadline: Instant,
) {
    let (checked, next) = state.recheck_pins(book.recheck_after, PIN_RECHECK_PER_READ, deadline);
    book.recheck_after = next;
    for (object, answer) in checked {
        let unread = match answer {
            Ok(FileAnswer::Proven | FileAnswer::Reading) => continue,
            Ok(FileAnswer::Changed) => None,
            Ok(FileAnswer::Unreadable) | Err(_) => Some(Unread::Failed),
        };
        let Some(object) = book
            .published
            .values()
            .find(|attach| attach.index() == object.0)
            .copied()
        else {
            continue;
        };
        book.note_unproven(batch, object, unread);
    }
}

/// The row half of one witness read over any CALLER_USE IO (the real map
/// in production, scripted rows in tests): the witness quantum first — new
/// rows seed their count baselines as they report — then the count-refresh
/// quantum over the witnessed rows within the same window bounds.
#[cfg(test)]
pub(super) fn read_rows_from_with<I: CallerUseIo>(
    io: &mut I,
    book: &mut CaptureBook,
    batch: &mut WitnessBatch,
    window: ReadWindow,
    capacity: u32,
) {
    read_rows_from_with_clock(io, book, batch, window, capacity, &mut monotonic_ns);
}

#[cfg(test)]
pub(super) fn read_rows_from_with_clock<I: CallerUseIo>(
    io: &mut I,
    book: &mut CaptureBook,
    batch: &mut WitnessBatch,
    window: ReadWindow,
    capacity: u32,
    clock: &mut impl FnMut() -> u64,
) {
    let files = HeldFiles {
        answers: &|objects, _| {
            let proven = |object: &u32| (*object, FileAnswer::Proven);
            objects.iter().map(proven).collect()
        },
        same_file: &|_, _| false,
    };
    read_rows_asking(io, book, batch, window, capacity, clock, files);
}

/// `files` says which files are proven, after their rows were read.
pub(super) fn read_rows_asking<I: CallerUseIo>(
    io: &mut I,
    book: &mut CaptureBook,
    batch: &mut WitnessBatch,
    window: ReadWindow,
    capacity: u32,
    clock: &mut impl FnMut() -> u64,
    files: HeldFiles<'_>,
) {
    let published = &book.published;
    let failed = &book.failed;
    let scope_pid = book.scope_pid();
    batch.rows_anchor_ns = clock();
    let from_the_start = book.cursor.at_start();
    let mut read = book.cursor.read_with(
        io,
        window.max_rows,
        window.deadline,
        capacity,
        |endpoint| published.get(&endpoint).map(|object| object.index()),
        |_, value| witness_rejection(failed, scope_pid, value),
    );
    // The count-lookup stamp goes down before the refresh quantum
    // (round 5, anchor skew): every refreshed count is observed at or
    // after it, so a base read anchors at-or-before its own lookup.
    // The batch stamp stays after the quantum — binding horizons
    // prove their starts strictly after the rows' read finished.
    batch.counts_read_ns = clock();
    let mut refreshed = book
        .cursor
        .refresh_with(io, window.max_rows, window.deadline);
    batch.rows_read_ns = clock();
    let patience = match window.patience {
        FilePatience::PassFollows if book.stopping => FilePatience::Last,
        patience => patience,
    };
    let whole_round = from_the_start
        && read.sweep_completed
        && !read.sweep_gaps
        && refreshed.sweep_completed
        && !refreshed.sweep_gaps;
    book.keep_proven(
        batch,
        &mut read,
        &mut refreshed,
        patience,
        whole_round,
        files,
    );
    absorb_rows(book, batch, read);
    absorb_counts(book, batch, refreshed);
}

pub(super) fn absorb_rows(
    book: &mut CaptureBook,
    batch: &mut WitnessBatch,
    read: super::super::callers::CallerRowsRead,
) {
    for (key, value) in read.rows {
        let object = book.published[&value.witness_endpoint];
        batch.rows.push(WitnessRow {
            domain: book.domain,
            image: key.image,
            object,
            endpoint: EndpointId(value.witness_endpoint),
            host_tgid: value.host_tgid,
            recorded_at_ns: value.recorded_at_ns,
            entry_count: value.saturated_entry_count(),
        });
    }
    for (key, value, fault) in read.faults {
        let reason = row_fault_reason(&key, fault);
        batch
            .integrity
            .push(WitnessIntegrity { key, value, reason });
    }
    book.integrity_total = book
        .integrity_total
        .saturating_add(batch.integrity.len() as u64);
    batch.integrity_total = book.integrity_total;
    batch.visited = read.visited;
    batch.sweep_completed = read.sweep_completed;
    batch.sweeps_completed = book.cursor.sweeps_completed();
    batch.row_bound_reached = read.row_bound_reached;
    batch.deadline_reached = read.deadline_reached;
    batch.read_failures = read.read_failures;
    batch.unrecorded_rows = read.unrecorded;
    batch.sweep_gaps = read.sweep_gaps;
    batch.seen_rows = book.cursor.occupancy();
}

/// What one row fault means, for the witness and refresh absorbs alike.
pub(super) fn row_fault_reason(key: &CallerObjectKey, fault: CallerRowFault) -> String {
    match fault {
        CallerRowFault::InvalidKey => {
            "CALLER_USE key is invalid (no image or reserved bits)".into()
        }
        CallerRowFault::InvalidValue => {
            "CALLER_USE value is invalid for this capture's endpoint capacity".into()
        }
        CallerRowFault::Vanished => "CALLER_USE row vanished between key and lookup".into(),
        CallerRowFault::UnpublishedEndpoint => {
            "CALLER_USE witness endpoint was never published by this capture".into()
        }
        CallerRowFault::BindingMismatch { published } => format!(
            "CALLER_USE row names object {} but its witness endpoint is bound to object {published}",
            key.object_id
        ),
        CallerRowFault::Rejected(reason) => reason,
        CallerRowFault::CountDecrease { before, after } => format!(
            "CALLER_USE entry count decreased {before}->{after} for a tracked row (integrity gap; the published count stays {before})"
        ),
    }
}

/// Re-validates one refreshed row's endpoint binding (H-C3R2): the
/// refresh re-reads without validating, so a corrupt re-read faults
/// into integrity here instead of indexing `published`.
pub(super) fn refreshed_object(
    book: &CaptureBook,
    key: &CallerObjectKey,
    value: &CallerObjectUse,
) -> Result<AttachObjectId, super::super::callers::CallerRowFault> {
    match book.published.get(&value.witness_endpoint).copied() {
        Some(object) if object.index() == key.object_id => Ok(object),
        Some(object) => Err(super::super::callers::CallerRowFault::BindingMismatch {
            published: object.index(),
        }),
        None => Err(super::super::callers::CallerRowFault::UnpublishedEndpoint),
    }
}

pub(super) fn absorb_counts(
    book: &mut CaptureBook,
    batch: &mut WitnessBatch,
    refreshed: super::super::callers::CallerCountsRead,
) {
    let integrity_before = batch.integrity.len();
    for (key, value, _) in refreshed.updates {
        match refreshed_object(book, &key, &value) {
            Ok(object) => batch.counts.push(CallerCountUpdate {
                image: key.image,
                object,
                count: value.saturated_entry_count(),
            }),
            Err(fault) => {
                let reason = row_fault_reason(&key, fault);
                batch.integrity.push(WitnessIntegrity {
                    key,
                    value: Some(value),
                    reason,
                });
            }
        }
    }
    for (key, value, fault) in refreshed.gaps {
        let reason = row_fault_reason(&key, fault);
        batch
            .integrity
            .push(WitnessIntegrity { key, value, reason });
    }
    book.integrity_total = book
        .integrity_total
        .saturating_add((batch.integrity.len() - integrity_before) as u64);
    batch.integrity_total = book.integrity_total;
    batch.refresh_sweep_completed = refreshed.sweep_completed;
    batch.refresh_sweep_gaps = refreshed.sweep_gaps;
    batch.refresh_deadline_reached = refreshed.deadline_reached;
    batch.refresh_sweeps_completed = book.cursor.refresh_sweeps_completed();
    batch.read_failures.extend(refreshed.read_failures);
}

/// A rise in any watch-relevant counter since the last readable health
/// read (reported once: the baseline then moves on), and whether this
/// read proves health at all. Unreadable health is unproven, never a
/// regression, and leaves the baseline where it was, so a rise hidden
/// behind it is reported by the next readable read. A poisoned OWNER_CTL
/// is a regression on its transition and unproven while it lasts.
pub(super) fn assess_health(book: &mut CaptureBook, health: &CaptureHealth) -> HealthAssessment {
    let Some(current) = health
        .watch_counters()
        .filter(|_| health.failures.is_empty())
    else {
        let detail = if health.failures.is_empty() {
            "a health cell is missing".to_string()
        } else {
            health.failures.join("; ")
        };
        return HealthAssessment {
            regression: None,
            unproven: Some(format!("native capture health was unreadable: {detail}")),
        };
    };
    let previous = book.baseline.replace(current).unwrap_or_default();
    let mut rose = Vec::new();
    let mut compare = |name: &str, before: &[u64], after: &[u64]| {
        for (index, (before, after)) in before.iter().zip(after).enumerate() {
            if after > before {
                rose.push(format!("{name}[{index}] {before}->{after}"));
            }
        }
    };
    compare(
        "CALLER_EVIDENCE",
        &previous.caller_evidence,
        &current.caller_evidence,
    );
    compare(
        "USAGE_EVIDENCE",
        &previous.usage_evidence,
        &current.usage_evidence,
    );
    compare(
        "COOKIE_CTL(unavailable,create_failures,retry_exhausted)",
        &previous.identity,
        &current.identity,
    );
    compare(
        crate::bpf_maps::counters::evidence::LABEL,
        &previous.evidence,
        &current.evidence,
    );
    compare(
        "OWNER_CTL(admission_failures,reclamation_failures)",
        &previous.owner_failures,
        &current.owner_failures,
    );
    if current.owner_poisoned && !previous.owner_poisoned {
        rose.push("OWNER_CTL.poison set: scope_auth refuses every entry".into());
    }
    HealthAssessment {
        regression: (!rose.is_empty())
            .then(|| format!("native capture health counters rose: {}", rose.join(", "))),
        unproven: current
            .owner_poisoned
            .then(|| "OWNER_CTL is poisoned: scope_auth refuses every entry".to_string()),
    }
}

pub(super) fn query_cookie_in(
    ebpf: Option<&Ebpf>,
    domain: NativeDomainId,
    pin: &PidPin,
) -> CookieQuery {
    let Some(ebpf) = ebpf else {
        return CookieQuery::Unavailable("the capture object is not held".into());
    };
    let pidfd = match pin.pidfd() {
        Ok(pidfd) => pidfd,
        Err(error) => return CookieQuery::Unavailable(format!("{error}")),
    };
    if ebpf
        .shape("TASK_COOKIE")
        .is_none_or(|map| map.variant() != Variant::Unsupported)
    {
        return CookieQuery::Unavailable("TASK_COOKIE map unavailable".into());
    }
    query_cookie_with(
        domain,
        || pin.original_exited(),
        |value| {
            *value = crate::bpf_maps::identity_controls::task_cookie::of(ebpf, pidfd)
                .unwrap_or_else(|| Err(std::io::ErrorKind::Unsupported.into()))?;
            Ok(())
        },
    )
}

/// The query discipline: pidfd live before, one lookup, live after.
pub(super) fn query_cookie_with(
    domain: NativeDomainId,
    exited: impl Fn() -> std::result::Result<bool, String>,
    lookup: impl FnOnce(&mut u64) -> std::io::Result<()>,
) -> CookieQuery {
    match exited() {
        Ok(false) => {}
        Ok(true) => return CookieQuery::Exited,
        Err(error) => return CookieQuery::Unavailable(error),
    }
    let mut cookie = 0u64;
    let looked_up = lookup(&mut cookie);
    match exited() {
        Ok(false) => {}
        Ok(true) => return CookieQuery::Exited,
        Err(error) => return CookieQuery::Unavailable(error),
    }
    match looked_up {
        Ok(()) if cookie != 0 => CookieQuery::Cookie(DomainCookie::new(domain, cookie)),
        Ok(()) => CookieQuery::Unavailable("TASK_COOKIE holds a zero cell".into()),
        Err(error) if error.raw_os_error() == Some(libc::ENOENT) => CookieQuery::NoCookie,
        Err(error) if error.raw_os_error() == Some(libc::ESRCH) => CookieQuery::Exited,
        Err(error) => CookieQuery::Unavailable(format!("TASK_COOKIE lookup: {error}")),
    }
}
