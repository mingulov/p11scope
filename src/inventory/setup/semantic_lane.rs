//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/setup.rs

use super::*;

/// Reborrow an acquisition handle for one more call.
pub(in crate::inventory) fn reborrow_acquisition<'a, 'b: 'a>(
    acquisition: &'a mut Option<&'b mut (dyn ImageAcquisition + 'b)>,
) -> Option<&'a mut (dyn ImageAcquisition + 'a)> {
    match acquisition {
        Some(handle) => Some(&mut **handle),
        None => None,
    }
}

/// The display borrow a stop disclosure warns through. The Joint
/// finish driver is associated functions without `self`, so the
/// method call sites build this from the split display borrow and
/// pass it down to the hold.
pub(in crate::inventory) struct WarnSink<'a> {
    pub(in crate::inventory) display: &'a mut Option<Display>,
}

impl WarnSink<'_> {
    pub(in crate::inventory) fn emit(&mut self, line: &str) {
        ClassicDriver::warn_recorded(self.display, line);
    }
}

/// Resolve the terminal decoder total for the verbose tails: the
/// seated lane's live drain while it reads, else the total retained
/// at lane release (the healthy wound-down path hands the live
/// session away before the tails print, so the live query alone
/// would read unknown on every real run). Unknown without either.
pub(in crate::inventory) fn resolve_joint_decoder_malformed(
    lane: Option<&crate::inventory_semantics::AttestedSemanticLane>,
    coordinator: &InventoryCoordinator<OsProcessSource>,
) -> Option<u64> {
    lane.and_then(|lane| lane.joint_decoder_malformed())
        .or_else(|| coordinator.joint_decoder_diagnosis())
}

/// The verbose end-of-run counts of the joint machinery, one line each, to
/// the caller's sink (the classic tail writes to stderr, the dashboard
/// shows a notice). Counts only, never in reports: which break side
/// dominates, how many endings refused below the fence, and per-key
/// gauges. Zeros when no semantic lane started.
pub(in crate::inventory) fn emit_joint_diagnosis(
    lane: Option<&crate::inventory_semantics::AttestedSemanticLane>,
    coordinator: &InventoryCoordinator<OsProcessSource>,
    emit: &mut dyn FnMut(&str),
) {
    let voids = coordinator.joint_void_diagnosis();
    let skip_eras = lane.map_or(0, |lane| lane.semantic_skip_eras());
    emit(&crate::inventory_semantics::joint_voids_line(
        voids.break_dispose,
        voids.break_ingest,
        voids.void_audit,
        voids.void_resync,
        voids.seal_below_fence,
        voids.keys_total,
        voids.keys_refused,
        voids.keys_tainted,
        voids.keys_pending,
        voids.audit_fault_changed_chain,
        voids.audit_fault_changed_reread,
        voids.audit_h3_loss,
        voids.audit_discarded,
        voids.audit_malformed,
        voids.audit_counter_unprovable,
        voids.audit_fault_unreadable,
        voids.audit_resource_unavailable,
        voids.audit_fault_absorbed_chain,
        voids.audit_fault_absorbed_reread,
        skip_eras,
        voids.voids_ended_joint_feed,
    ));
    let decoder = resolve_joint_decoder_malformed(lane, coordinator);
    emit(&crate::inventory_semantics::joint_decoder_line(decoder));
    let reentry = coordinator.joint_reentry_diagnosis();
    emit(&crate::inventory_semantics::joint_reentry_line(
        reentry.sibling_binds,
        reentry.incarnations,
        reentry.taint_lifts,
        reentry.quarantine_ends,
        reentry.uses_quorums,
    ));
    let subjects = coordinator.joint_audit_subject_diagnosis();
    emit(&crate::inventory_semantics::joint_audit_subjects_line(
        subjects.marks,
        subjects.audits,
        subjects.refusals_before_first_rearm,
        subjects.refusals_after_first_rearm,
    ));
    let bootstraps = coordinator.joint_seal_bootstrap_diagnosis();
    let drift_tolerated = lane.map_or(0, |lane| lane.take_drift_tolerated());
    let refresh_counts = lane.map_or_else(Default::default, |lane| lane.take_refresh_counts());
    emit(&crate::inventory_semantics::joint_bootstraps_line(
        &bootstraps,
        drift_tolerated,
        refresh_counts,
    ));
    let stages = coordinator.joint_seal_stage_diagnosis();
    emit(&crate::inventory_semantics::joint_seal_stages_line(&stages));
}

/// Lifetime counts for one honest stop disclosure, read from the
/// lane (plus the coordinator's binding count) before any handoff
/// that would clear them. Counts only; no identities, paths or
/// payloads.
pub(in crate::inventory) struct SemanticStopCounts {
    /// Whose calls the report is asked for when the line is written.
    pub(in crate::inventory) domain: crate::attach::capture::NativeDomainId,
    pub(in crate::inventory) refusals: [u64; 12],
    pub(in crate::inventory) overflow_refusals: u64,
    pub(in crate::inventory) collected: u64,
    pub(in crate::inventory) shed: u64,
    pub(in crate::inventory) lost: u64,
    pub(in crate::inventory) bindings: u64,
    pub(in crate::inventory) refused: u64,
    pub(in crate::inventory) hook_misses: u64,
    pub(in crate::inventory) eras: u64,
    pub(in crate::inventory) instances: u64,
    pub(in crate::inventory) admitted_reported: u64,
    pub(in crate::inventory) admitted_attached: u64,
    pub(in crate::inventory) marks_attempted: u64,
    pub(in crate::inventory) marks_refused_dup: u64,
    pub(in crate::inventory) marks_refused_cap: u64,
    pub(in crate::inventory) admission_binding_miss: u64,
    pub(in crate::inventory) birth_formed: u64,
    pub(in crate::inventory) birth_cooled: u64,
    pub(in crate::inventory) birth_oversized: u64,
    pub(in crate::inventory) birth_stashed: u64,
    pub(in crate::inventory) birth_merge_refused: u64,
}

impl SemanticStopCounts {
    /// Read the lane's lifetime counts for its stop disclosure. Every
    /// stop path reads here before its funnel line, so this first
    /// drains the router's undisclosed unarmed-at-cap tally into the
    /// funnel and its counted gap row: a refusal no later Births pass
    /// took is never lost with the lane.
    pub(in crate::inventory) fn read(
        lane: &mut crate::inventory_semantics::AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
    ) -> Self {
        coordinator.drain_retry_unarmed_at_cap(lane);
        let refusals = lane.scan_refusal_counts();
        let overflow_refusals = lane.admission_overflow_refusals();
        let (collected, _, shed, refused) = lane.semantic_stop_call_counts();
        let lost = lane.events_ring_loss_disclosed();
        let bindings = coordinator.semantic_binding_count() as u64;
        let (hook_misses, eras, instances) = lane.semantic_era_counts();
        let (admitted_reported, admitted_attached) = lane.admitted_mint_counts();
        let (marks_attempted, marks_refused_dup, marks_refused_cap, admission_binding_miss) =
            lane.admitted_mark_funnel_counts();
        let (birth_formed, birth_cooled) = lane.birth_offer_counts();
        let birth_oversized = lane.oversized_birth_shed();
        let birth_stashed = lane.stashed_birth_shed();
        let birth_merge_refused = lane.merge_refused_births();
        Self {
            domain: lane.domain(),
            refusals,
            overflow_refusals,
            collected,
            shed,
            lost,
            bindings,
            refused,
            hook_misses,
            eras,
            instances,
            admitted_reported,
            admitted_attached: admitted_attached as u64,
            marks_attempted,
            marks_refused_dup,
            marks_refused_cap,
            admission_binding_miss,
            birth_formed,
            birth_cooled,
            birth_oversized,
            birth_stashed,
            birth_merge_refused,
        }
    }

    /// Take over what the last commits added to the call numbers, so that one
    /// line holds numbers of one moment. They only grow, and a lane that is
    /// gone reads zero.
    pub(in crate::inventory) fn follow_last_commits(
        &mut self,
        lane: &crate::inventory_semantics::AttestedSemanticLane,
    ) {
        let (collected, _, shed, _) = lane.semantic_stop_call_counts();
        self.collected = self.collected.max(collected);
        self.shed = self.shed.max(shed);
        self.lost = self.lost.max(lane.events_ring_loss_disclosed());
    }
}

/// The single owner of the stop-time coverage-cause line: every
/// stop path calls this after its last commit that can set the
/// latch. Reads the lane shell's stop cell (never the capture,
/// never a snapshot): the cell holds the first-wins cause from
/// the H0 entry that latched it, so takes, drops and reaps of the
/// capture cannot lose it. Emits the line exactly once per lane,
/// and arms the lane's named-gate only by emitting — so an
/// unlatched call never blocks a later latch, and redundant calls
/// stay silent. Healthy lanes disclose nothing. Callers: the exit
/// hold, the legacy terminal sequence, the final handoff, the
/// join tail, the stale-staged retry, the legacy reap (joined
/// and failed arms), and the final dispatcher (seated and
/// retiring lanes).
pub(in crate::inventory) fn name_latched_coverage_cause(
    lane: &mut crate::inventory_semantics::AttestedSemanticLane,
    warn: &mut WarnSink<'_>,
) {
    if lane.coverage_cause_named() {
        return;
    }
    if let Some(cause) = lane.coverage_cell() {
        warn.emit(&crate::inventory_semantics::semantic_coverage_failed_line(
            lane.domain(),
            &cause,
        ));
        lane.mark_coverage_cause_named();
    }
}

/// One honest stop disclosure, shared by the legacy terminal
/// sequence and the Joint finish driver: the aggregate scan-refusal
/// gap (nothing recorded when nothing was refused) plus the
/// lifetime call-count line. Counts only; no identities, paths or
/// payloads. Never names coverage itself: the stop-path owner does
/// that at each path's end, reading the shell stop cell instead
/// of this snapshot.
pub(in crate::inventory) fn disclose_semantic_stop(
    counts: &SemanticStopCounts,
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    warn: &mut WarnSink<'_>,
) {
    record_semantic_stop_gaps(counts, coordinator);
    write_semantic_stop_lines(counts, coordinator, warn);
}

/// The rows of the stop disclosure. They need a later commit.
pub(in crate::inventory) fn record_semantic_stop_gaps(
    counts: &SemanticStopCounts,
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
) {
    coordinator.record_scan_refusals_gap_with_overflow(&counts.refusals, counts.overflow_refusals);
    // Scope round: disclose audit voids the last completion never
    // drained (an unfinished publication stands in front of them).
    // Idempotent: completions already drained disclose nothing new.
    coordinator.disclose_audit_void_gaps();
}

/// The lines of the stop disclosure. `joined` is what the report's rows
/// count, so they belong behind the last commit that can add calls.
pub(in crate::inventory) fn write_semantic_stop_lines(
    counts: &SemanticStopCounts,
    coordinator: &InventoryCoordinator<OsProcessSource>,
    warn: &mut WarnSink<'_>,
) {
    let joined = coordinator.registry().calls_counted(counts.domain);
    warn.emit(&crate::inventory_semantics::semantic_stop_line(
        counts.collected,
        joined,
        counts.shed,
        counts.lost,
        counts.bindings,
        counts.refused,
        counts.hook_misses,
        counts.eras,
        counts.instances,
        coordinator.registry().calls_refused_by_rule(),
    ));
    // Diagnostic-only settlement latency rides the same disclosure:
    // cumulative since enabling, silent unless the toggle enabled it.
    if let Some(summary) = coordinator.settlement_latency_summary() {
        warn.emit(&crate::inventory_semantics::settlement_latency_line(
            &summary,
        ));
    }
    // Diagnostic-only admitted-mint counts ride it too, behind the
    // stage-timings telemetry gate.
    if crate::inspect_system::stage_timings_requested() {
        warn.emit(&crate::inventory_semantics::admitted_mints_line(
            counts.admitted_reported,
            counts.admitted_attached,
            coordinator.joint_feeds() as u64,
            counts.marks_attempted,
            counts.marks_refused_dup,
            counts.marks_refused_cap,
            counts.admission_binding_miss,
        ));
        let taints = coordinator.contradiction_diagnosis();
        warn.emit(&crate::inventory_semantics::joint_taints_line(
            taints.duplicate_begin,
            taints.terminal_before_begin,
            taints.duplicate_terminal,
            taints.sequence_regression,
            taints.no_end_completed,
            taints.end_begin_mismatch,
            taints.call_and_end,
            taints.ambiguous_return,
            taints.floor_exhausted,
            taints.refused_overflow,
            taints.unclosed_endpoint,
            taints.negative_only_invalidated,
            taints.sighting_failure,
            taints.other_caller_refused,
            taints.claim_ambiguity,
            taints.claim_unmatched,
            taints.unclaimed_invalidation,
            taints.events,
            taints.first_cause,
        ));
        let births = coordinator.first_birth_capacity();
        warn.emit(&crate::inventory_semantics::joint_births_line(
            births.map_or("none", |latched| latched.arm),
            births.map_or(0, |latched| latched.records as u64),
            births.map_or(0, |latched| latched.grants as u64),
            births.map_or(0, |latched| latched.negatives as u64),
        ));
        warn.emit(&crate::inventory_semantics::joint_birth_funnel_line(
            counts.birth_formed,
            counts.birth_cooled,
            coordinator.joint_births_installed(),
            coordinator.joint_birth_funnel(),
            counts.birth_oversized,
            counts.birth_stashed,
            counts.birth_merge_refused,
        ));
        let seals = coordinator.seal_diagnosis();
        warn.emit(&crate::inventory_semantics::joint_seals_line(
            seals.attempts,
            seals.local_pending,
            seals.await_future_input,
            seals.delivery_ready,
            seals.complete,
            seals.refused,
            seals.last_refusal,
            seals.deliver.complete,
            seals.deliver.yielded,
            seals.deliver.held,
            seals.deliver.replayed,
            seals.deliver.disposed,
            seals.deliver.entry_zero,
            seals.deliver.entry_exhausted,
            seals.deliver.f_visits,
            seals.deliver.f_cleared,
            seals.deliver.f_progress,
            seals.deliver.f_retried,
            seals.deliver.f_stuck,
            seals.deliver.f_last_gap,
            seals.deliver.d_other,
        ));
    }
}

/// The shared once-gate predicate for winding stop disclosures: a
/// disclosure is still owed unless a stop path already disclosed it.
/// The stop path, the join tail and the exit hold consult this one
/// predicate, so a future edit cannot desync the callers; arming stays
/// at the call sites (the stop path and the hold arm, the join tail
/// deliberately never does, since a later stop still owes its
/// held-for-exit gap).
pub(in crate::inventory) fn stop_counts_owed(disclosed: bool) -> bool {
    !disclosed
}

/// Disclose a winding lane's stop counts unless a stop path already
/// disclosed them: the join tail, the stop path and the exit hold
/// share this one gate, so each winding discloses exactly once. The
/// gate only reads the flag: the stop path arms it, and the exit hold
/// arms the flag threaded to it, while the join tail deliberately
/// never arms it (a later stop still owes its held-for-exit gap).
pub(in crate::inventory) fn disclose_stop_counts_once(
    winding: &mut WindingLane,
    counts: &SemanticStopCounts,
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    warn: &mut WarnSink<'_>,
) {
    if !stop_counts_owed(winding.stop_disclosed()) {
        return;
    }
    disclose_semantic_stop(counts, coordinator, warn);
}

/// Run `start` (the semantic lane's seconds-long BPF load) while a worker
/// keeps draining the native lane's lifecycle ring. The lifecycle
/// producers are already live, and the ring is sized for non-draining
/// spans of at most 350 ms. The worker drains and holds, exactly as
/// during a pass's collection, plus bounded backlog extends buffered for
/// the first pass: nothing reaches the coordinator until the first pass
/// stages the held quanta in drain order, bounded by the same
/// held-record and held-batch caps (past them the ring fills and its loss
/// is counted as before). Those caps are shared with pass 0's own
/// collection: what the drainer holds is no longer free there, so the
/// total absorbed before pass 0 ends stays held cap plus ring; the caps'
/// size, not the drain, sets that headroom. Without a thread for the
/// drainer, `start` runs undrained.
///
/// `stop` is the user's stop and `deadline` the run's `--duration` end:
/// every tick extends only while no stop was asked for and `now` is before the deadline, like the collection-tick
/// gate, so a stop during the load turns every later tick drain-only;
/// the backlog stays queued and the stopped run ends before pass 0
/// (F9), so nothing attaches it. The drain itself always runs. `None`
/// keeps the old always-extend behavior for seams without a stop
/// source or deadline.
pub(crate) fn draining_lifecycle<Pin, L, T, F>(
    lane: Option<&mut NativeLane<L>>,
    stop: Option<&crate::run::StopToken>,
    deadline: Option<std::time::Instant>,
    start: F,
) -> T
where
    L: crate::inventory_capture::CaptureLane<Pin>,
    NativeLane<L>: Send,
    F: FnOnce() -> T,
{
    struct Done<'a>(&'a std::sync::atomic::AtomicBool);
    impl Drop for Done<'_> {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::Release);
        }
    }
    let Some(lane) = lane else {
        return start();
    };
    let done = std::sync::atomic::AtomicBool::new(false);
    // A stop or a passed deadline during the load turns every later
    // tick drain-only; the check runs per tick, like the
    // collection-tick gate.
    let may_extend = || {
        stop.is_none_or(|stop| !stop.is_stopped())
            && deadline.is_none_or(|end| crate::clock::now() < end)
    };
    crate::threads::scope(|threads| {
        let drainer = crate::threads::builder()
            .name("p11scope-lifecycle-drain".into())
            .spawn_scoped(threads, || {
                while !done.load(std::sync::atomic::Ordering::Acquire) {
                    lane.collecting_tick::<Pin>(may_extend());
                    crate::clock::sleep(SERVICE_TICK);
                }
                // One last quantum after the load: the first pass follows.
                lane.collecting_tick::<Pin>(may_extend());
            });
        // No drainer thread: the load runs undrained, exactly as before
        // the startup drain (the ring keeps what it can and counts the
        // rest). Say so once, so the counted ring loss has a cause.
        if let Err(error) = drainer {
            eprintln!(
                "p11scope: startup lifecycle drain unavailable ({}); \
                 the semantic start runs undrained",
                error.kind()
            );
        }
        // Released on return and on unwind, so the scope never waits on
        // a drainer whose load panicked.
        let _done = Done(&done);
        start()
    })
}

/// Optional lane startup: no manifests means no Detailed Session, maps,
/// links or cursor. A refused live startup keeps the shell lane for
/// its honest `unavailable` summary; broad Inventory runs either way.
/// Under `--key-operations` the lane first attempts a linked journal
/// start; a refused journal start keeps S1 with the finite journal
/// reason and retries ordinary. Every new-start boundary below
/// rechecks the stop: the run control (cgroup) when one is handed, and
/// always the coordinator's stop query, which reads the operator's live
/// signal counter on every scope (manifest and scan paths pass no run
/// control). A stop latching during settle, mints or an earlier start
/// therefore forbids later capture work (F1, D2), and a stop after a
/// refused journal start names the retry it skipped.
pub(in crate::inventory) fn start_semantic_lane(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    scope: &Scope,
    backend: crate::attach::BackendSelection,
    key_operations: bool,
    scan_subset: bool,
    run_control: Option<&scopekit_cgroup::walk::CollectionControl>,
) -> Option<crate::inventory_semantics::AttestedSemanticLane> {
    coordinator.begin_lane_start();
    let mut start = LaneStart::default();
    let lane = start_semantic_lane_over_unchanged(
        coordinator,
        scope,
        backend,
        key_operations,
        scan_subset,
        run_control,
        &mut start,
    );
    let seated = match &lane {
        _ if start.seated.is_none() => SeatedLane::Inert,
        Some(lane) if lane.is_live() && lane.key_tracking_linked() => SeatedLane::KeyTracking,
        _ => SeatedLane::Ordinary,
    };
    for library in coordinator.left_behind(scan_subset, start.seated.as_ref()) {
        coordinator.note_scope_gap(
            seated.pending_subject().into(),
            seated.left_out_reason(&library.path, library.why),
        );
    }
    // What starts later judges anew.
    coordinator.begin_lane_start();
    lane
}

fn start_semantic_lane_over_unchanged(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    scope: &Scope,
    backend: crate::attach::BackendSelection,
    key_operations: bool,
    scan_subset: bool,
    run_control: Option<&scopekit_cgroup::walk::CollectionControl>,
    start: &mut LaneStart,
) -> Option<crate::inventory_semantics::AttestedSemanticLane> {
    // Late-stop admission (F1): a stop latching after hook entry
    // still forbids new capture work (the coordinator's no-new-start
    // stop contract). An already-started attempt finishes its own
    // disposition; nothing later begins. The seal stays pending for
    // the terminal disclosure.
    let operator_stop = coordinator.stop_query();
    let stopped = || operator_stop() || run_control.is_some_and(|control| control.check().is_err());
    if stopped() {
        return None;
    }
    // Set once a journal start refused: a stop before the ordinary
    // retry then names the skipped retry (with the refusal's reason).
    let mut journal_refused: Option<String> = None;
    // The bytes rule before any semantic-lane BPF work: a stale or
    // mismatched embedded object degrades here with the plain mismatch
    // message (never the bare attachment code); broad inventory continues.
    if let Err(error) = crate::attach::checked_embedded_flavor() {
        let message = format!("{error:#}");
        coordinator.note_scope_gap(
            "semantic lane unavailable".into(),
            format!("{message}; broad inventory continues without instance semantics"),
        );
        inventory_diagnostic(&format!(
            "p11scope: {message}; broad inventory continues without instance semantics"
        ));
        return fallback_shell(coordinator, scope, backend, scan_subset);
    }
    coordinator.prepare_exe_index();
    if key_operations {
        let spec = crate::attach::journal::JournalSpec {
            key_sizes: coordinator.key_sizes_requested(),
        };
        // Guard refusals at the mints disclose and end the startup
        // here, exactly as without the flag: only a refused journal
        // *start* retries ordinary, never a refused subset. The
        // subset refusal additionally names its path's remedy (rerun
        // on the scan path, check-the-manifest when manifests were
        // supplied), since the flag asked for rows no subset can serve.
        match seal_start_unchanged(
            coordinator,
            scope,
            backend,
            scan_subset,
            true,
            Some(&spec),
            &stopped,
            start,
        ) {
            StartOutcome::NoSubset(refusals) => {
                // No scanned provider is proven: the next pass scans anew
                // and starts again, so nothing is unavailable yet.
                if !(scan_subset && coordinator.lane_start_left_any_out()) {
                    note_key_operations_subset_refused(coordinator, &refusals, scan_subset);
                }
                return None;
            }
            StartOutcome::Stopped => return None,
            StartOutcome::Sealed(lane) => {
                note_semantic_lane_sealed(true, key_operations);
                coordinator.note_semantic_sealed();
                return Some(*lane);
            }
            StartOutcome::Refused(journal_refusal) => {
                // The sizes-off and ordinary retries below are separate
                // new capture attempts: a stop latching during the
                // journal start forbids them, so neither begins; the
                // refused start still discloses its unavailability
                // first, then names the skipped retry.
                if stopped() {
                    note_retry_skipped_on_stop(
                        coordinator,
                        spec.key_sizes,
                        &journal_refusal,
                        stop_cause(run_control),
                    );
                    return None;
                }
                // A sizes-on refusal retries the journal once with
                // sizes off, so a length-program load failure (a
                // verifier budget on an untested kernel) costs only
                // sizes, never the key rows. The retry re-mints: the
                // refused start consumed its subsets.
                let mut refusal = journal_refusal;
                if spec.key_sizes {
                    let sizes_reason = key_operations_refusal_reason(&refusal);
                    let spec = crate::attach::journal::JournalSpec { key_sizes: false };
                    let retried = seal_start_unchanged(
                        coordinator,
                        scope,
                        backend,
                        scan_subset,
                        // Provisional: the ordinary mint that may follow
                        // records its gaps, and a gap here would stand
                        // beside a lane that one seats.
                        false,
                        Some(&spec),
                        &stopped,
                        start,
                    );
                    let retried = match retried {
                        StartOutcome::NoSubset(_)
                            if scan_subset && coordinator.lane_start_left_any_out() =>
                        {
                            return None;
                        }
                        StartOutcome::NoSubset(refusals) => {
                            StartOutcome::Refused(refusals.into_iter().next().unwrap_or(
                                crate::inventory_semantics::SemanticRefusal::Unavailable,
                            ))
                        }
                        other => other,
                    };
                    match retried {
                        StartOutcome::Sealed(lane) => {
                            coordinator.note_scope_gap(
                                "key sizes unavailable".into(),
                                format!(
                                    "{sizes_reason}; key operations continue without \
                                     operation-length sizes"
                                ),
                            );
                            inventory_diagnostic(&format!(
                                "p11scope: key sizes unavailable: {sizes_reason}; key operations \
                                 continue without operation-length sizes"
                            ));
                            coordinator.note_key_sizes_unavailable();
                            note_semantic_lane_sealed(true, key_operations);
                            coordinator.note_semantic_sealed();
                            return Some(*lane);
                        }
                        StartOutcome::Refused(retry_refusal) => {
                            // The sizes failure keeps its own named
                            // gap beside the key-operations gap below.
                            // Both journal attempts refused, so the
                            // sizes-off retry is named as refused: key
                            // operations do not continue behind it.
                            let retry_reason = key_operations_refusal_reason(&retry_refusal);
                            coordinator.note_scope_gap(
                                "key sizes unavailable".into(),
                                format!(
                                    "{sizes_reason}; sizes-off retry also refused \
                                     ({retry_reason})"
                                ),
                            );
                            inventory_diagnostic(&format!(
                                "p11scope: key sizes unavailable: {sizes_reason}; sizes-off \
                                 retry also refused ({retry_reason})"
                            ));
                            refusal = retry_refusal;
                        }
                        StartOutcome::NoSubset(_) | StartOutcome::Stopped => {
                            note_retry_skipped_on_stop(
                                coordinator,
                                true,
                                &refusal,
                                stop_cause(run_control),
                            );
                            return None;
                        }
                    }
                }
                let reason = key_operations_refusal_reason(&refusal);
                note_key_operations_unavailable(coordinator, &reason);
                journal_refused = Some(reason);
            }
        }
    }
    // A refused journal start consumed its subsets above; the retry
    // re-mints here. Recheck first (a stop latching during the
    // journal start forbids the retry) and again after the mints.
    let skip_ordinary = |coordinator: &mut InventoryCoordinator<OsProcessSource>| {
        if let Some(reason) = journal_refused.as_deref() {
            coordinator.note_scope_gap(
                KEY_OPERATIONS_RETRY_SKIPPED_SUBJECT.into(),
                ordinary_retry_skipped_reason(reason, stop_cause(run_control)),
            );
        }
    };
    if stopped() {
        skip_ordinary(coordinator);
        return None;
    }
    match seal_start_unchanged(
        coordinator,
        scope,
        backend,
        scan_subset,
        true,
        None,
        &stopped,
        start,
    ) {
        StartOutcome::NoSubset(_) => None,
        StartOutcome::Stopped => {
            skip_ordinary(coordinator);
            None
        }
        StartOutcome::Sealed(lane) => {
            note_semantic_lane_sealed(false, key_operations);
            coordinator.note_semantic_sealed();
            Some(*lane)
        }
        StartOutcome::Refused(refusal) => {
            // A stop latching during the start skips even the
            // fallback shell: no new work past the stop.
            if stopped() {
                return None;
            }
            coordinator.note_scope_gap(
                "semantic lane unavailable".into(),
                format!("{refusal}; broad inventory continues without instance semantics"),
            );
            fallback_shell(coordinator, scope, backend, scan_subset)
        }
    }
}

/// Bootstrap through the Detailed owner receipt, independently of the native
/// Inventory identity facade. Cgroup uses this same preparation inside its
/// original final-sample transaction, in commit_batch_inner.
pub(in crate::inventory) fn bind_semantic_callers(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    lane: &mut crate::inventory_semantics::AttestedSemanticLane,
) {
    bind_semantic_callers_inner(coordinator, lane, None);
}

pub(in crate::inventory) fn bind_semantic_callers_inner(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    lane: &mut crate::inventory_semantics::AttestedSemanticLane,
    collected: Option<(
        &mut crate::semantics_objects::journal::joint_driver::RawJointQuantum,
        &crate::attach::SessionDrainProducers,
    )>,
) {
    crate::inventory_semantics::bind_semantic_callers_inner(coordinator, lane, collected)
}

/// The wall bound of the terminal owner's settles: the finish settle
/// backstop in production; a test may pose a shorter one for its
/// thread.
pub(in crate::inventory) fn terminal_settle_bound() -> Duration {
    #[cfg(test)]
    if let Some(bound) = TERMINAL_SETTLE_BOUND_FOR_TEST.with(std::cell::Cell::get) {
        return bound;
    }
    crate::inventory_semantics::JOINT_FINISH_SETTLE_TIMEOUT
}

#[cfg(test)]
thread_local! {
    pub(super) static TERMINAL_SETTLE_BOUND_FOR_TEST: std::cell::Cell<Option<Duration>> =
        const { std::cell::Cell::new(None) };
}

/// Pose this thread's terminal settle bound (`None` restores the
/// production backstop).
#[cfg(test)]
pub(in crate::inventory) fn pose_terminal_settle_bound_for_test(bound: Option<Duration>) {
    TERMINAL_SETTLE_BOUND_FOR_TEST.with(|cell| cell.set(bound));
}

/// The stop disclosure of `lane` as the user reads it.
#[cfg(test)]
pub(crate) fn semantic_stop_lines_for_test(
    lane: &mut crate::inventory_semantics::AttestedSemanticLane,
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
) -> Vec<String> {
    take_warned_for_test();
    let counts = SemanticStopCounts::read(lane, coordinator);
    let mut display = None;
    let mut warn = WarnSink {
        display: &mut display,
    };
    disclose_semantic_stop(&counts, coordinator, &mut warn);
    take_warned_for_test()
}
