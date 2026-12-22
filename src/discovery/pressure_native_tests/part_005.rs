
impl HeadLatchViolation {
    fn reason(&self) -> String {
        match self {
            HeadLatchViolation::AtCapacity { occupancy } => {
                format!("the head request was admitted at map capacity (occupancy {occupancy})")
            }
            HeadLatchViolation::SilentRemoval { cause: Some(cause) } => {
                format!("the head request was removed without service ({cause:?})")
            }
            HeadLatchViolation::SilentRemoval { cause: None } => {
                "the head request left the queue without a completion record".to_string()
            }
            HeadLatchViolation::ForeignGeneration { serial } => {
                format!("the head completion names a foreign generation ({serial})")
            }
            HeadLatchViolation::DroppedPassEscalation { serial } => {
                format!(
                    "the head request was shed by the repeated-drop escalation after failed inventory (serial {serial})"
                )
            }
            HeadLatchViolation::LedgerGap { detail } => {
                format!("head queue and ledger disagree ({detail})")
            }
        }
    }
}

/// Advances the head latch over one quantum: replays this quantum's
/// ledger slice in order (non-head entries skipped), then applies
/// the end-state checks. `freed_slot` (kill ticks only: the twin's
/// retirement completed this tick) excuses an at-capacity intake.
/// Service is proven only by a `Completed` record matching the
/// lineage; a `CompletedEscalated` record (repeated-drop shed after
/// failed inventory) is removal, and disappearance without either is
/// a silent removal even when the sticky row is present (the row
/// proves deferral carriage, not service). Returns the new latch
/// plus the first violation, if any. Pure: scripted tests drive
/// every transition.
fn head_latch_tick(
    state: &HeadLatch,
    head_pid: u32,
    requested: bool,
    freed_slot: bool,
    ledger: &[RefreshLedgerEntry],
) -> (HeadLatch, Option<HeadLatchViolation>) {
    let mut state = state.clone();
    for entry in ledger {
        if entry.pid != head_pid {
            continue;
        }
        match (&state, entry.kind) {
            (_, RefreshEventKind::Removed) => {
                return (
                    state,
                    Some(HeadLatchViolation::SilentRemoval { cause: entry.cause }),
                );
            }
            (_, RefreshEventKind::CompletedEscalated) => {
                return (
                    state,
                    Some(HeadLatchViolation::DroppedPassEscalation {
                        serial: entry.serial,
                    }),
                );
            }
            (HeadLatch::Unadmitted, RefreshEventKind::Admitted) => {
                if entry.occupancy >= MAX_PENDING_REFRESH && !freed_slot {
                    return (
                        state,
                        Some(HeadLatchViolation::AtCapacity {
                            occupancy: entry.occupancy,
                        }),
                    );
                }
                let mut lineage = BTreeSet::new();
                lineage.insert(entry.serial);
                state = HeadLatch::Admitted { lineage };
            }
            (HeadLatch::Serviced, RefreshEventKind::Admitted) => {
                if entry.occupancy >= MAX_PENDING_REFRESH && !freed_slot {
                    return (
                        state,
                        Some(HeadLatchViolation::AtCapacity {
                            occupancy: entry.occupancy,
                        }),
                    );
                }
                // Re-queue after service: fresh item, fresh proof
                // obligation.
                let mut lineage = BTreeSet::new();
                lineage.insert(entry.serial);
                state = HeadLatch::Admitted { lineage };
            }
            (HeadLatch::Admitted { .. }, RefreshEventKind::Admitted) => {
                return (
                    state,
                    Some(HeadLatchViolation::LedgerGap {
                        detail: "admission while already admitted",
                    }),
                );
            }
            (HeadLatch::Admitted { lineage }, RefreshEventKind::Renewed) => {
                let Some(prev) = entry.prev_serial else {
                    return (
                        state,
                        Some(HeadLatchViolation::LedgerGap {
                            detail: "renewal without previous serial",
                        }),
                    );
                };
                if !lineage.contains(&prev) {
                    return (
                        state,
                        Some(HeadLatchViolation::LedgerGap {
                            detail: "renewal of unknown generation",
                        }),
                    );
                }
                let mut lineage = lineage.clone();
                lineage.insert(entry.serial);
                state = HeadLatch::Admitted { lineage };
            }
            (HeadLatch::Unadmitted, RefreshEventKind::Renewed) => {
                return (
                    state,
                    Some(HeadLatchViolation::LedgerGap {
                        detail: "renewal without admission",
                    }),
                );
            }
            (HeadLatch::Serviced, RefreshEventKind::Renewed) => {
                return (
                    state,
                    Some(HeadLatchViolation::LedgerGap {
                        detail: "renewal after service",
                    }),
                );
            }
            (HeadLatch::Admitted { lineage }, RefreshEventKind::Completed) => {
                if !lineage.contains(&entry.serial) {
                    return (
                        state,
                        Some(HeadLatchViolation::ForeignGeneration {
                            serial: entry.serial,
                        }),
                    );
                }
                state = HeadLatch::Serviced;
            }
            (HeadLatch::Unadmitted, RefreshEventKind::Completed) => {
                return (
                    state,
                    Some(HeadLatchViolation::LedgerGap {
                        detail: "completion without admission",
                    }),
                );
            }
            (HeadLatch::Serviced, RefreshEventKind::Completed) => {
                return (
                    state,
                    Some(HeadLatchViolation::LedgerGap {
                        detail: "completion after service",
                    }),
                );
            }
        }
    }
    match (&state, requested) {
        (HeadLatch::Unadmitted, true) => (
            state,
            Some(HeadLatchViolation::LedgerGap {
                detail: "queue without admission record",
            }),
        ),
        (HeadLatch::Admitted { .. }, false) => (
            state,
            Some(HeadLatchViolation::SilentRemoval { cause: None }),
        ),
        (HeadLatch::Serviced, true) => (
            state,
            Some(HeadLatchViolation::LedgerGap {
                detail: "reappearance without re-admission",
            }),
        ),
        // Serviced and gone is terminal carriage; the row count at
        // rest is pinned by the boundary pins, not here.
        _ => (state, None),
    }
}

/// Whether the kill leg exits this tick: normally at first
/// admission sighting (latch left Unadmitted); when pre-admitted,
/// only at proven service (latch Serviced), since mere presence
/// was already established pre-kill.
fn kill_should_exit(latch: &HeadLatch, pre_kill_admitted: bool) -> bool {
    !matches!(latch, HeadLatch::Unadmitted)
        && (!pre_kill_admitted || matches!(latch, HeadLatch::Serviced))
}

/// Whether a pre-admitted kill leg ends at the engine budget
/// carrying the sticky row (controller ruling): service was never
/// disproven (every tick censused clean) but no completion arrived
/// within the window, so the row must exist at the boundary.
fn kill_budget_exit(pre_kill_admitted: bool, engine_ticks: u32) -> bool {
    pre_kill_admitted && engine_ticks >= 30
}

/// Whether the twin's retirement completed this tick: the pending
/// ticket was present before service and is gone after. Only this
/// frees a slot the twin itself created (the kill-leg admission
/// exemption needs exactly this fact).
fn slot_freed_this_tick(prev_ticket: bool, now_ticket: bool) -> bool {
    prev_ticket && !now_ticket
}

/// Outcome of one gap/kill service quantum for the head: the
/// advanced latch plus any latch or row violation. The live loops
/// unwrap both; scripted tests drive every arm through the real
/// post functions below.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ServiceQuantumViolation {
    Latch(HeadLatchViolation),
    Rows(&'static str),
}

struct ServiceQuantumOut {
    latch: HeadLatch,
    violation: Option<ServiceQuantumViolation>,
}

fn service_quantum_post(
    engine: &Engine,
    head_pid: u32,
    floor: usize,
    latch: &HeadLatch,
    freed_slot: bool,
) -> ServiceQuantumOut {
    let requested = engine.refresh_queue.contains_key(&head_pid);
    let rows = unfinished_rows(engine);
    let admitted = !matches!(latch, HeadLatch::Unadmitted);
    let slice = &engine.refresh_queue.refresh_ledger()[floor..];
    let (latch, latch_violation) = head_latch_tick(latch, head_pid, requested, freed_slot, slice);
    let violation = match latch_violation {
        Some(v) => Some(ServiceQuantumViolation::Latch(v)),
        None => head_row_violation(requested, admitted, rows).map(ServiceQuantumViolation::Rows),
    };
    ServiceQuantumOut { latch, violation }
}

/// The post-suffix drain as one censused quantum: no service window
/// goes unobserved between the last suffix tick and kill start. No
/// twin ticket exists pre-kill, so only below-capacity intake
/// legitimizes here.
fn gap_quantum_post(
    engine: &Engine,
    head_pid: u32,
    floor: usize,
    latch: &HeadLatch,
) -> ServiceQuantumOut {
    service_quantum_post(engine, head_pid, floor, latch, false)
}

/// One kill service quantum: same observation as the gap, plus the
/// twin's freed-slot fact for the designed single-tick free+admit
/// path.
fn kill_quantum_post(
    engine: &Engine,
    head_pid: u32,
    floor: usize,
    latch: &HeadLatch,
    freed_slot: bool,
) -> ServiceQuantumOut {
    service_quantum_post(engine, head_pid, floor, latch, freed_slot)
}

/// Outcome of one suffix service quantum: typed census and verdict
/// for the mechanics plus the latch transition for admission and
/// service over this tick's ledger slice. Pure over engine state:
/// the live loop and scripted tests call the same function.
struct SuffixQuantumOut {
    census: SuffixTickCensus,
    verdict: Result<SuffixTickVerdict, &'static str>,
    latch: HeadLatch,
    latch_violation: Option<HeadLatchViolation>,
}

fn suffix_quantum_post(
    engine: &Engine,
    owned: &BTreeSet<u32>,
    head_pid: u32,
    start: &SuffixTickStart,
    latch: &HeadLatch,
) -> SuffixQuantumOut {
    let admitted = !matches!(latch, HeadLatch::Unadmitted);
    let census = suffix_tick_census(engine, owned, Some(head_pid), start, admitted);
    let verdict = suffix_tick_verdict(census);
    // No twin ticket exists pre-kill: only below-capacity intake
    // legitimizes here.
    let slice = &engine.refresh_queue.refresh_ledger()[start.refresh_len..];
    let (latch, latch_violation) =
        head_latch_tick(latch, head_pid, census.head_requested, false, slice);
    SuffixQuantumOut {
        census,
        verdict,
        latch,
        latch_violation,
    }
}

/// Typed head-service state at a live boundary: loader tickets held
/// on the head's views, a queued request for the head pid,
/// arm-outcome records attributing the head pid since a trace floor,
/// and whether every live head view is arming-gated. Gated views
/// record nothing, so any attributed record proves an ungated attempt
/// ran, whatever its outcome kind. All four read clean while the
/// head is deferred (the kill-leg latch is the request field turning).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HeadServiceState {
    contexts: usize,
    requested: bool,
    arm_attempts: usize,
    all_gated: bool,
}

/// Read one head-service state from typed engine state against an
/// arm-outcome trace floor. The log is append-only, so the floor
/// slices exactly; live boundaries pass 0 (the head cannot be
/// attempted before it exists, so any head record pre-admission
/// violates). Read side-effect-free; never from log text.
fn head_service_state(engine: &Engine, head_pid: u32, trace_floor: usize) -> HeadServiceState {
    let views = head_view_ids(engine, head_pid);
    HeadServiceState {
        contexts: views
            .iter()
            .flat_map(|id| engine.loader_registry.ids_for_view(*id))
            .count(),
        requested: engine.refresh_queue.contains_key(&head_pid),
        arm_attempts: engine.arm_outcomes()[trace_floor..]
            .iter()
            .filter(|record| record.pid == Some(head_pid))
            .count(),
        all_gated: views.iter().all(|id| engine.loader_arming_gated(*id)),
    }
}

/// Typed per-tick suffix census for one service tick, witnessed from
/// the loader attempt ledger (recycled slots:
/// `loader_registry_reuses_freed_slots_and_retires_contexts`,
/// `loader_257th_arm_succeeds_after_one_retirement`; tombstoned slots
/// are free per `LoaderRegistry::free_slot`): live minted counts
/// before/after, resident view departures in the tick slice (releases
/// or evictions naming a tick-start resident id; transient
/// allocate/release pairs on never-resident ids are benign scheduling
/// noise), whether the resident view set (id, pid and allocation
/// generation) is unchanged, failed rearm attempts (ledger refusals,
/// rolled-back prepares and failed arm outcomes), successful prepares
/// split into foreign/occupied/valid, successful removes, implicit
/// retirements (tombstoned slots overwritten in place), whether every
/// view's ids balance against the slice, the widest per-view load,
/// and the head end-state (loader contexts held, request queued,
/// arm attempts recorded, map occupancy at both tick bounds for
/// forensics, sticky unfinished-row count). Identity, minted counts
/// and per-view maps exclude the head's views (tracking is
/// legitimate). Admission and service are judged by the latch over
/// the refresh ledger, not here: this census carries end-state only.
/// Read side-effect-free from the engine by [`suffix_tick_census`];
/// never from log text.
#[derive(Debug, Clone, Copy)]
struct SuffixTickCensus {
    minted_before: usize,
    minted_after: usize,
    resident_view_events: usize,
    views_stable: bool,
    failed_attempts: usize,
    foreign_prepares: usize,
    occupied_prepares: usize,
    prepares_ok: usize,
    removes_ok: usize,
    implicit_retires: usize,
    views_balanced: bool,
    max_contexts_per_view: usize,
    head_contexts: usize,
    head_requested: bool,
    head_arm_attempts: usize,
    map_start: usize,
    map_end: usize,
    unfinished_rows: usize,
    head_admitted: bool,
}

/// What one suffix tick did. Recycled-slot rearm is ordinary service,
/// not a stall: the serviced prefix retires first, and once the
/// 256-request rotation completes, further ticks rearm retired owned
/// views through recycled loader slots. Whether rearm lands inside
/// the fixed tick window depends on the host-speed-dependent
/// per-tick prefix (wall-quantum-bound), so the verdict pins the
/// causal shape, never a monotonic minted curve. `Rearmed` names net
/// growth, but every net-new context is proven by a validated
/// successful ledger `Prepare` (conservation plus per-prepare
/// validation), never by the attempt counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SuffixTickVerdict {
    /// The live set shrank: retirements outran any rearm.
    Retired,
    /// The live set held: an idle tick, or churn that netted flat.
    Steady,
    /// The live set grew through ledger-proven rearm.
    Rearmed,
}

/// Read one suffix tick's census from typed engine state against its
/// start snapshot. All three logs are append-only, so length
/// boundaries slice exactly the tick's entries; a shrunk log would
/// panic here rather than mis-slice. Ownership resolves through the
/// live views (the live path records without pid/owner stamping); a
/// prepare for a gone view counts foreign, fail-safe. Entries the
/// reader cannot attribute (a successful remove/prepare without
/// view/id, unreachable through the registry) are skipped from the
/// per-view maps, which unbalances the equation below instead of
/// passing silently.
///
/// The ledger slice replays in order. A successful remove that closes
/// an unmatched in-slice prepare of the same `(view, id)` is a
/// rolled-back arm (the `PrecheckFailed` shape): both events net out
/// of the per-view maps and the pair counts as one failed attempt, so
/// the tick fails as an arm failure rather than an imbalance.
fn suffix_tick_census(
    engine: &Engine,
    owned: &BTreeSet<u32>,
    head_pid: Option<u32>,
    start: &SuffixTickStart,
    head_admitted: bool,
) -> SuffixTickCensus {
    let end = suffix_tick_snapshot(engine, head_pid);
    let entries = engine.loader_registry.attempts();
    let slice = &entries[start.ledger_len..];
    let mut failed_attempts = 0usize;
    let mut prepares_ok = 0usize;
    let mut removes_ok = 0usize;
    let mut foreign_prepares = 0usize;
    let mut occupied_prepares = 0usize;
    let mut removed: BTreeMap<ProcessViewId, BTreeSet<u16>> = BTreeMap::new();
    let mut prepared: BTreeMap<ProcessViewId, BTreeSet<u16>> = BTreeMap::new();
    // Unmatched successful prepares per (view, id), in slice order.
    let mut unmatched: BTreeMap<(ProcessViewId, u16), usize> = BTreeMap::new();
    // First pass: refusals, prepares and removes with rollback
    // matching. Remove refusals stay silent: several retire paths
    // probe removal as control flow, and a failed remove changes
    // nothing, so conservation is unaffected.
    for entry in slice {
        match entry.kind {
            LoaderAttemptKind::Preflight | LoaderAttemptKind::Prepare
                if entry.refusal.is_some() =>
            {
                failed_attempts += 1;
            }
            LoaderAttemptKind::Prepare if entry.refusal.is_none() => {
                prepares_ok += 1;
                if let (Some(view), Some(id)) = (entry.view, entry.context_id) {
                    *unmatched.entry((view, id.get())).or_default() += 1;
                    prepared.entry(view).or_default().insert(id.get());
                }
            }
            LoaderAttemptKind::Remove if entry.refusal.is_none() => {
                removes_ok += 1;
                if let (Some(view), Some(id)) = (entry.view, entry.context_id) {
                    match unmatched.get_mut(&(view, id.get())) {
                        Some(open) if *open > 0 => {
                            *open -= 1;
                            failed_attempts += 1;
                            if *open == 0 {
                                unmatched.remove(&(view, id.get()));
                                if let Some(ids) = prepared.get_mut(&view) {
                                    ids.remove(&id.get());
                                }
                            }
                        }
                        _ => {
                            removed.entry(view).or_default().insert(id.get());
                        }
                    }
                }
            }
            _ => {}
        }
    }
    // Arm attempts on the deferred head are prohibited service no
    // matter how they end: gated views record nothing, so any typed
    // record attributing the head pid proves an ungated attempt ran,
    // even when it left no ticket behind (`Changed` without a bound
    // context, `Deferred`, `NotArmable`). Failing kinds count here
    // and in the global failure bucket; the verdict orders failed
    // attempts first.
    let mut head_arm_attempts = 0usize;
    for record in &engine.arm_outcomes()[start.trace_len..] {
        if arm_outcome_failed(record.kind) {
            failed_attempts += 1;
        }
        if head_pid.is_some_and(|pid| record.pid == Some(pid)) {
            head_arm_attempts += 1;
        }
    }
    // Unfiltered on purpose: head views resolve here so the match
    // below can route them to the head pins instead of foreign.
    let live_pids: BTreeMap<ProcessViewId, u32> = engine
        .view_table.views
        .iter()
        .map(|view| (view.id(), view.pid()))
        .collect();
    // Second pass: net successful prepares, each validated. Eligible
    // means a vacated view: every start id removed or overwritten
    // in this slice (retire-then-rearm may take a different slot than
    // the one retired; a tombstoned start id overwritten in place
    // also vacates, which `free_slot` allows). A view outside the
    // start set trips the view-set check first; it counts here as
    // occupied, deterministically.
    // Implicit retirements leave their start views: a tombstoned id
    // overwritten anywhere stops belonging to its start view.
    // Tombstoned sets are disjoint across views (each slot lives on
    // one view), so every overwritten id counts exactly once.
    let mut overwritten: BTreeMap<ProcessViewId, BTreeSet<u16>> = BTreeMap::new();
    for (view, dead) in &start.tombstoned {
        for id in dead {
            if prepared.values().any(|ids| ids.contains(id)) {
                overwritten.entry(*view).or_default().insert(*id);
            }
        }
    }
    let implicit_retires: usize = overwritten.values().map(BTreeSet::len).sum();
    for (view, ids) in &prepared {
        let start_ids = start.per_view.get(view).cloned().unwrap_or_default();
        let vacated = start_ids.iter().all(|id| {
            removed
                .get(view)
                .is_some_and(|retired| retired.contains(id))
                || overwritten.get(view).is_some_and(|gone| gone.contains(id))
        });
        for _id in ids {
            match live_pids.get(view) {
                Some(pid) if Some(*pid) == head_pid => {
                    // Head-governed: the head service pins own it.
                }
                Some(pid) if owned.contains(pid) => {
                    if !(start.per_view.contains_key(view) && vacated) {
                        occupied_prepares += 1;
                    }
                }
                _ => foreign_prepares += 1,
            }
        }
    }
    // Per-view conservation: each start view's end ids must equal
    // its retained ids plus its net slice prepares, with no
    // double-hold formed; views outside the start set must hold
    // nothing.
    let mut views_balanced = true;
    for (view, start_ids) in &start.per_view {
        let end_ids = end.per_view.get(view).cloned().unwrap_or_default();
        let removed_ids = removed.get(view).cloned().unwrap_or_default();
        let overwritten_ids = overwritten.get(view).cloned().unwrap_or_default();
        let prepared_ids = prepared.get(view).cloned().unwrap_or_default();
        let retired: BTreeSet<u16> = removed_ids.union(&overwritten_ids).copied().collect();
        let retained: BTreeSet<u16> = start_ids.difference(&retired).copied().collect();
        if !prepared_ids.is_disjoint(&retained)
            || end_ids != retained.union(&prepared_ids).copied().collect()
        {
            views_balanced = false;
            break;
        }
    }
    if views_balanced {
        for (view, end_ids) in &end.per_view {
            if !start.per_view.contains_key(view) && !end_ids.is_empty() {
                views_balanced = false;
                break;
            }
        }
    }
    let minted_before: usize = start.per_view.values().map(BTreeSet::len).sum();
    let minted_after: usize = end.per_view.values().map(BTreeSet::len).sum();
    let (head_contexts, head_requested) = match head_pid {
        Some(pid) => (
            head_loader_ids(engine, pid).len(),
            engine.refresh_queue.contains_key(&pid),
        ),
        None => (0, false),
    };
    // Resident departures: releases or evictions naming a tick-start
    // resident id. Allocations are not counted (admissions surface in
    // the identity check instead), and transient pairs on
    // never-resident ids are benign scheduling noise.
    let start_ids: BTreeSet<ProcessViewId> = start.per_view.keys().copied().collect();
    let resident_view_events = engine.view_log()[start.viewlog_len..]
        .iter()
        .filter(|entry| {
            matches!(
                entry.kind,
                super::ViewLogKind::Released | super::ViewLogKind::Evicted
            ) && start_ids.contains(&entry.view)
        })
        .count();
    SuffixTickCensus {
        minted_before,
        minted_after,
        resident_view_events,
        views_stable: end.views == start.views,
        failed_attempts,
        foreign_prepares,
        occupied_prepares,
        prepares_ok,
        removes_ok,
        implicit_retires,
        views_balanced,
        max_contexts_per_view: end.per_view.values().map(BTreeSet::len).max().unwrap_or(0),
        head_contexts,
        head_requested,
        head_arm_attempts,
        map_start: start.map_start,
        map_end: engine.refresh_queue.len(),
        unfinished_rows: unfinished_rows(engine),
        head_admitted,
    }
}

/// Classify one suffix tick from its typed census, direct cause
/// evidence before derived state: any resident view departure fails
/// first (no resident churn is expected; transient pairs on
/// never-resident ids are benign and uncounted); then an unstable
/// resident set (a lost view is not a retirement); failed rearm
/// attempts fail (no silent loss); the deferred head must suffer no
/// arm attempt and must hold no loader contexts (tracking views are
/// legitimate; service is deferred); the sticky row count must read
/// exactly one with or without a queued request (admission
/// legitimacy and service are judged by the latch, never here);
/// foreign and occupied prepares fail (rearm is owned-only onto
/// retired slots); the global conservation equation must hold exactly
/// (every net-new context proven by a successful prepare, counting
/// tombstone overwrites as implicit retirements); then per-view
/// balance (no cross-view compensation) and the single-per-view
/// tripwire. Anything else is ordinary FIFO service, named by net
/// delta. The global equation is implied by per-view balance; it
/// stays as defense in depth (and carries Devin's count-expressible
/// counterexample rows), with one table row pinning that it is
/// evaluated.
fn suffix_tick_verdict(census: SuffixTickCensus) -> Result<SuffixTickVerdict, &'static str> {
    if census.resident_view_events > 0 {
        return Err("a resident view was released or evicted during the suffix");
    }
    if !census.views_stable {
        return Err("the resident view set changed during the suffix");
    }
    if census.failed_attempts > 0 {
        return Err("a loader rearm attempt failed");
    }
    if census.head_arm_attempts > 0 {
        return Err("an arm attempt targeted the deferred head");
    }
    if census.head_contexts > 0 {
        return Err("the deferred head holds loader contexts");
    }
    // Sticky-row accounting only: admission legitimacy and service
    // are judged by the latch over the refresh ledger, never here.
    if let Some(reason) = head_row_violation(
        census.head_requested,
        census.head_admitted,
        census.unfinished_rows,
    ) {
        return Err(reason);
    }
    if census.foreign_prepares > 0 {
        return Err("a rearm prepared a non-owned view");
    }
    if census.occupied_prepares > 0 {
        return Err("a rearm targeted an occupied view");
    }
    if census
        .minted_after
        .saturating_add(census.removes_ok)
        .saturating_add(census.implicit_retires)
        != census.minted_before.saturating_add(census.prepares_ok)
    {
        return Err("loader contexts changed without ledger cause");
    }
    if !census.views_balanced {
        return Err("per-view loader contexts do not balance");
    }
    if census.max_contexts_per_view > 1 {
        return Err("a view holds two loader contexts");
    }
    match census.minted_after.cmp(&census.minted_before) {
        std::cmp::Ordering::Greater => Ok(SuffixTickVerdict::Rearmed),
        std::cmp::Ordering::Less => Ok(SuffixTickVerdict::Retired),
        std::cmp::Ordering::Equal => Ok(SuffixTickVerdict::Steady),
    }
}
