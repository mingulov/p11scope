
/// A tight pool refuses before expiry, and a later receiver refusal retains
/// the produced report/lease plus resolution state instead of re-expiring A.
#[test]
fn joint_machine_collected_finish_budget_refusal_preserves_originals() {
    let (mut fixture, observer, _foreign) = pending_h0_finish_fixture(false);
    let q = observe_pending_finish_q(&fixture, &observer);
    let before = PendingQCustody::observe(&fixture);
    let bytes = {
        let held = fixture.scene.real.h0.0.borrow();
        held.capture
            .pending_h0_at_q_storage_bytes(
                fixture.machine.retained_raw_for_test().unwrap(),
                fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .joint_capture()
                    .adapter(),
                &fixture.scene.producers,
                observer.discovery_domain(),
                &q,
            )
            .unwrap()
            .expect("one call waits at Q")
    };
    assert!(bytes > 0, "the report and all expiry temporaries are paid");
    let snapshot = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .semantic_resource_snapshot();
    let hold = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .reserve_semantic_storage(snapshot.limit_bytes - snapshot.charged_bytes - (bytes - 1))
        .unwrap();
    let tight = PendingQCustody::observe(&fixture);
    let (refused, allocations, _) =
        crate::test_alloc::count_allocs_during(|| -> Result<(), SemanticRefusal> {
            for _ in 0..128 {
                fixture.resolve_pending_q(&q, observer.discovery_domain(), 1)?;
            }
            panic!("the actual tight expiry precharge must refuse within the bounded service");
        });
    assert_eq!(refused, Err(SemanticRefusal::ProviderStorage));
    assert_eq!(
        allocations, 0,
        "preflight does not allocate uncharged expiry scratch"
    );
    tight.assert_unchanged(&fixture);
    drop(hold);
    before.assert_unchanged(&fixture);
    fixture.machine.reference_refuse_pending_q_merge_once();
    let (refused, peak) =
        crate::test_alloc::requested_peak_during(|| -> Result<(), SemanticRefusal> {
            for _ in 0..128 {
                fixture.resolve_pending_q(&q, observer.discovery_domain(), 1)?;
            }
            panic!("the actual receiver must expose its injected refusal after real expiry");
        });
    assert_eq!(refused, Err(SemanticRefusal::ProviderStorage));
    assert!(!peak.incomplete);
    assert!(
        peak.realloc_overlap_bytes <= bytes,
        "the declared bound includes actual old/new overlap"
    );
    assert_eq!(fixture.native.pending_q_resolutions, 1);
    assert_eq!(fixture.native.pending_q_calls, 1);
    assert!(fixture.scene.real.h0.0.borrow().capture.work.awaiting.is_empty());
    assert!(!fixture.scene.real.h0.0.borrow().capture.stop.stopped);
    let (report, paid) = fixture
        .machine
        .retained_pending_q_report_for_test()
        .unwrap();
    assert!(paid > 0);
    assert_eq!(report.awaiting_floor(), None);
    let calls = report.calls().collect::<Vec<_>>();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].token(), Some(before.pending[0].0));
    assert!(calls[0].collected_origin() == Some(before.pending[0].1));
    assert_eq!(
        calls[0].route(),
        crate::discovery::instances::Route::Unknown(
            crate::discovery::instances::UnknownReason::Unobserved
        )
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .semantic_resource_snapshot()
            .charged_bytes,
        before.charged + paid,
        "both original reports remain paid across receiver refusal"
    );
    let (ready, current) = fixture.machine.retained_h0_for_test().unwrap();
    assert_eq!(
        ready
            .iter()
            .filter(|outcome| matches!(outcome, TickOutcome::Call(_)))
            .count(),
        1
    );
    assert!(
        current
            .iter()
            .any(|receipt| receipt.endpoint().file_slot == 1)
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_h3_audit_state(),
        before.h3
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_h3_acknowledged_below(),
        before.acked
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .published_revision(),
        before.revision
    );
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .model()
            .project()
            == before.model
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .ledger()
            .roles_for_test(),
        before.roles
    );
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .invocation_claims_for_test()
            == before.claims
    );
    assert!(
        fixture
            .machine
            .retained_raw_for_test()
            .unwrap()
            .h0_identity()
            == before.raw
    );
    for _ in 0..128 {
        fixture
            .resolve_pending_q(&q, observer.discovery_domain(), 1)
            .unwrap();
        if fixture
            .machine
            .retained_pending_q_report_for_test()
            .is_none()
        {
            break;
        }
    }
    assert_eq!(
        fixture.native.pending_q_resolutions, 1,
        "retry only transfers the original report"
    );
    assert_eq!(fixture.native.pending_q_calls, 1);
    assert!(
        fixture
            .machine
            .retained_pending_q_report_for_test()
            .is_none()
    );
    assert_eq!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .semantic_resource_snapshot()
            .charged_bytes,
        before.charged,
        "drop incoming buffers before refunding their exact lease; the original accumulator stays paid"
    );
    fixture.published_labeled("pending-at-Q paid merge retry", None);
    assert_eq!(fixture.native.pending_q_resolutions, 1);

    // The final Stop is a separate mutation boundary. Zero work and a tight
    // pool refuse BEFORE it; a later receiver refusal retains its real output.
    let mut ending = MachineScene::new(1);
    ending.prime(1);
    ending.enable_finish_fixture(Vec::new());
    ending.begin_finish().unwrap();
    ending.reach_finish_stop_ready();
    let before_stop = FinishCustody::observe(&ending);
    ending.poll_finish(0).unwrap();
    before_stop.assert_unchanged(&ending);
    let bytes = ending.finish_storage_bytes();
    assert!(bytes > 0);
    let resource = ending
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .semantic_resource_snapshot();
    let hold = ending
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .reserve_semantic_storage(resource.limit_bytes - resource.charged_bytes - (bytes - 1))
        .unwrap();
    let tight = FinishCustody::observe(&ending);
    let (refused, allocations, _) =
        crate::test_alloc::count_allocs_during(|| ending.poll_finish(1));
    assert!(matches!(refused, Err(SemanticRefusal::ProviderStorage)));
    assert_eq!(
        allocations, 0,
        "no Stop output is allocated before its pool precharge"
    );
    tight.assert_unchanged(&ending);
    assert!(ending.machine.retained_finish_report_for_test().is_none());
    drop(hold);
    before_stop.assert_unchanged(&ending);
    ending.machine.reference_refuse_finish_q_merge_once();
    let mut refused = false;
    for _ in 0..128 {
        if let Err(reason) = ending.poll_finish(1) {
            assert_eq!(reason, SemanticRefusal::ProviderStorage);
            refused = true;
            break;
        }
    }
    assert!(refused);
    assert_eq!(ending.finish.as_ref().unwrap().stops, 1);
    assert!(ending.scene.real.h0.0.borrow().capture.stop.stopped);
    let (report, paid) = ending.machine.retained_finish_report_for_test().unwrap();
    assert_eq!(paid, bytes);
    assert!(report.current().is_empty());
    assert!(report.outcomes().iter().any(|outcome| matches!(outcome,
        TickOutcome::Invalidation(invalidation) if matches!(invalidation.scope(), InvalidationScope::Stopped)
    )));
    let report_facts = (
        report.allocated_below(),
        report.awaiting_floor(),
        report.shed_floor(),
        report.exhausted(),
        report.outcomes().len(),
    );
    let held = FinishCustody::observe(&ending);
    assert_eq!(held.charged, before_stop.charged + paid);
    assert_eq!(
        held.h3, before_stop.h3,
        "no H3 take before the Stop union transfers"
    );
    assert_eq!(held.revision, before_stop.revision);
    assert_eq!(held.roles, before_stop.roles);
    assert!(held.claims == before_stop.claims);
    assert!(held.model == before_stop.model);
    assert!(!ending.scene.real.lane.is_finished());
    assert!(
        ending
            .scene
            .real
            .lane
            .begin_owned_terminal_cleanup()
            .is_err()
    );
    ending.poll_finish(0).unwrap();
    held.assert_unchanged(&ending);
    let (same, same_paid) = ending.machine.retained_finish_report_for_test().unwrap();
    assert_eq!(same_paid, paid);
    assert_eq!(
        (
            same.allocated_below(),
            same.awaiting_floor(),
            same.shed_floor(),
            same.exhausted(),
            same.outcomes().len()
        ),
        report_facts
    );
    ending.poll_finish(1).unwrap();
    assert!(ending.machine.retained_finish_report_for_test().is_none());
    assert_eq!(
        ending.finish.as_ref().unwrap().stops,
        1,
        "retry only transfers the produced Stop report"
    );
    assert_eq!(
        ending
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .semantic_resource_snapshot()
            .charged_bytes,
        before_stop.charged,
        "the incoming Stop buffers drop before their temporary lease refunds"
    );
    ending.finish_published();
    assert_eq!(ending.finish.as_ref().unwrap().stops, 1);
}

/// Derived seal-poll bound from the seal charge model
/// ([`crate::semantics_objects::journal::seal_advance_units_bound`]):
/// one seal advance pays one unit per staged row and identity, its
/// prepaid decision work and one settlement credit, spread across polls
/// of `budget_per_poll` units each. `advances` counts the seal advances
/// the wait needs and `keys` the bound keys. Callers sample `rows` from
/// the live `seal_stage_diagnosis` at the wait's start and prove
/// per-poll progress (one paid scan unit or a decision) inside the loop,
/// so the bound can never hide a liveness bug. Never a bare constant.
fn seal_poll_bound(rows: usize, keys: usize, budget_per_poll: usize, advances: usize) -> usize {
    assert!(budget_per_poll > 0, "a seal poll needs a nonzero budget");
    crate::semantics_objects::journal::seal_advance_units_bound(rows, keys)
        .saturating_mul(advances)
        .div_ceil(budget_per_poll)
}

/// Drive one-unit machine polls until `done`, within a bound derived
/// from the seal charge model. Every poll must pay a seal scan unit
/// (a row, identity or prepaid decision unit) or decide (consumer progress
/// moves, the wait finishes, or the service leaves `Pending`); a poll
/// that does neither fails at once instead of burning the bound.
/// Returns the polls used and the final outcome. The wait must start
/// undecided, so an already-finished wait fails instead of passing
/// vacuously.
fn drive_machine_seal_polls(
    fixture: &mut MachineScene,
    rows: usize,
    advances: usize,
    label: &str,
    mut done: impl FnMut(&MachineScene) -> bool,
) -> (
    usize,
    Result<crate::inventory_semantics::JointServiceProgress, SemanticRefusal>,
) {
    use crate::inventory_semantics::JointServiceProgress;
    let keys = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .key_count_for_test();
    let bound = seal_poll_bound(rows, keys, 1, advances);
    assert!(
        !done(fixture),
        "{label}: the seal wait starts undecided (rows={rows})"
    );
    let mut polls = 0usize;
    loop {
        assert!(
            polls < bound,
            "{label}: the seal wait lands within its derived bound (polls={polls} bound={bound} rows={rows} advances={advances})"
        );
        let visits_before = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .seal_scan_units_for_test();
        let progress_before = fixture.machine.retained_consumer_progress_for_test();
        let outcome = fixture.service(1);
        polls += 1;
        let visits_after = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .seal_scan_units_for_test();
        let progress_after = fixture.machine.retained_consumer_progress_for_test();
        let finished = done(fixture);
        assert!(
            visits_after > visits_before
                || progress_after != progress_before
                || finished
                || !matches!(outcome, Ok(JointServiceProgress::Pending)),
            "{label}: poll {polls} of {bound} paid a seal scan unit or decided (units {visits_before}->{visits_after}, progress {progress_before:?}->{progress_after:?}, outcome {outcome:?})"
        );
        if finished || !matches!(outcome, Ok(JointServiceProgress::Pending)) {
            eprintln!("{label}: seal wait finished in {polls} polls (bound={bound} rows={rows})");
            return (polls, outcome);
        }
    }
}

/// Drive one-unit frame seals until one decides (anything but
/// `LocalPending`), within a bound derived from the barrier charge
/// model. Every yielded poll must spend its whole slice paying exactly
/// one scan unit with no consumer advance; anything else fails at
/// once instead of burning the bound. Returns the polls used, the
/// deciding outcome, its remaining budget, and the rows the deciding
/// poll examined.
fn drive_frame_seal_until_decided(
    frame: &mut IngestedJointQuantum,
    ports: &mut crate::discovery::engine::inventory_coordinator::semantics::JointPublicationPorts<
        '_,
    >,
    births: &mut impl JointBirthEvidenceSource,
    fault: &impl crate::semantics_objects::journal::FaultEpoch,
    rows: usize,
    label: &str,
) -> (usize, QuantumSealProgress, usize, usize) {
    let keys = ports.read().1.adapter().key_count_for_test();
    let bound = seal_poll_bound(rows, keys, 1, 1);
    let mut polls = 0usize;
    loop {
        assert!(
            polls < bound,
            "{label}: the frame seal decides within its derived bound (polls={polls} bound={bound} rows={rows})"
        );
        let before_visits = ports.read().1.adapter().barrier_row_visits_for_test();
        let before_units = ports.read().1.adapter().seal_scan_units_for_test();
        let before_progress = frame.consumer_progress_for_test();
        let mut remaining = 1;
        let outcome = frame
            .seal_next_bounded(ports, births, fault, &mut remaining)
            .unwrap();
        polls += 1;
        let visits = ports.read().1.adapter().barrier_row_visits_for_test() - before_visits;
        let units = ports.read().1.adapter().seal_scan_units_for_test() - before_units;
        if !matches!(outcome, QuantumSealProgress::LocalPending) {
            eprintln!(
                "{label}: frame seal decided in {polls} polls (bound={bound} rows={rows} outcome={outcome:?})"
            );
            return (polls, outcome, remaining, visits);
        }
        assert_eq!(
            remaining, 0,
            "{label}: a yielded poll spends its whole slice"
        );
        assert_eq!(
            units, 1,
            "{label}: a budget-1 yielded poll pays exactly one scan unit"
        );
        assert!(
            visits <= 1,
            "{label}: a budget-1 yielded poll examines at most one row"
        );
        assert_eq!(
            frame.consumer_progress_for_test(),
            before_progress,
            "{label}: a yielded poll advances no consumer"
        );
    }
}

/// Sampled void work at a void wait's start: every table the Idle void
/// path can charge (absence scan inputs, staged rows, keys, claims,
/// stuck scope, model rows, rejection backlog, taint marks). Sampled
/// once, before the first poll; the bound below prices each part from
/// the recovery charge model, never a bare constant.
#[derive(Debug)]
struct VoidSample {
    absence_bindings: usize,
    required_targets: usize,
    birth_witnesses: usize,
    open: usize,
    refused: usize,
    keys: usize,
    max_queued: usize,
    unbounded: usize,
    scope_domains: usize,
    stream_void: bool,
    sessions: usize,
    bindings: usize,
    call_keys: usize,
    deferred: usize,
    releases: usize,
    rej_queued: usize,
    rej_active: bool,
    taint_owed: bool,
}

fn sample_void(fixture: &MachineScene) -> VoidSample {
    let coordinator = &fixture.scene.real.scene.coordinator;
    let capture = coordinator.joint_capture();
    let diagnosis = capture.adapter().seal_stage_diagnosis();
    let model = capture.memory_lens();
    let (bindings, call_keys) = capture.model().domain_rows_for_test();
    let (rej_queued, rej_active) = capture.adapter().rejections_for_test();
    let (scope_domains, _, stream_void) = capture
        .adapter()
        .void_scope_for_test()
        .unwrap_or((0, 0, false));
    let mut absence_bindings = 0usize;
    while coordinator
        .joint_absence_binding(absence_bindings)
        .is_some()
    {
        absence_bindings += 1;
    }
    let births = fixture.machine.retained_births_for_test();
    VoidSample {
        absence_bindings,
        required_targets: fixture.scene.real.lane.subset().required().len(),
        birth_witnesses: births.pending_for_test().count() + births.ready_for_test().count(),
        open: diagnosis.open_staged as usize,
        refused: diagnosis.refused_staged as usize,
        keys: capture.adapter().joint_void_diagnosis().keys_total as usize,
        max_queued: capture.adapter().max_queued_claims_for_test(),
        unbounded: capture.adapter().unbounded_open_for_test(),
        scope_domains,
        stream_void,
        sessions: model.sessions.len as usize,
        bindings,
        call_keys,
        deferred: model.deferred_pending.len as usize + model.deferred_detached.len as usize,
        releases: model.deferred_releases.len as usize,
        rej_queued,
        rej_active,
        taint_owed: capture.adapter().has_taint_overflow_pending(),
    }
}

/// Derived Idle absence-scan bound: per binding, per required target, the
/// scan examines retained entries until one matches or they exhaust (one
/// poll each) plus one acquisition poll when none matches, then one poll
/// to exhaust the binding. Entries grow by acquisitions (at most one per
/// target dispatches it), so per-target polls price from the sampled
/// witnesses plus the targets themselves. Cited to the Idle scan arms.
fn void_scan_bound(bindings: usize, targets: usize, witnesses: usize) -> usize {
    bindings.saturating_mul(
        targets
            .saturating_mul(
                witnesses
                    .saturating_add(bindings.saturating_mul(targets))
                    .saturating_add(1),
            )
            .saturating_add(1),
    )
}

/// Derived void-work units for one recovery pass over the sampled tables
/// with `scope_domains` stuck domains (every key for a stream void):
/// classify reads and probes, preserve reads/decisions/bases, fence plus
/// model retirement, wipe reads/probes/applies, taint marks. Every term
/// cites its recovery phase; counts are sampled, costs are the model's
/// per-row charges (one unit per row/probe/decision, probes priced by
/// queued claims, views priced as bindings).
fn void_units_bound(sample: &VoidSample, scope_domains: usize) -> usize {
    let open = sample.open;
    let refused = sample.refused;
    let keys = sample.keys;
    let maxq = sample.max_queued;
    let unbounded = sample.unbounded;
    // Classify: one read per staged row, one probe per row (each probe
    // prices its identity's queued claims), one poll to exhaust each table.
    let classify = open
        .saturating_mul(1usize.saturating_add(maxq))
        .saturating_add(refused.saturating_mul(1usize.saturating_add(maxq)))
        .saturating_add(2);
    // Preserve: one read per wiped row (wiped ⊆ open); per unbounded row
    // one decision plus one probe; per touched image (images with
    // unbounded rows, at most one per row and images ⊆ keys) one basis
    // touch plus one unit per listed key (key lists ⊆ keys).
    let basis_images = keys.min(unbounded);
    let preserve = open
        .saturating_add(unbounded.saturating_mul(1usize.saturating_add(maxq)))
        .saturating_add(basis_images.saturating_mul(1usize.saturating_add(keys)));
    // One domain retirement (Void kind): start, views plus exhaust,
    // sessions (find, clears plus end, exhaust; clears ≤ bindings),
    // deferred origins plus exhausts, bindings plus exhaust, releases
    // (exhaust free), finish. Per-domain rows price from the sampled
    // global model rows (each domain holds at most the globals).
    let retire = 1usize
        .saturating_add(sample.bindings.saturating_add(1))
        .saturating_add(
            sample
                .sessions
                .saturating_mul(2)
                .saturating_add(sample.bindings)
                .saturating_add(1),
        )
        .saturating_add(if sample.deferred > 0 {
            sample.deferred.saturating_add(2)
        } else {
            0
        })
        .saturating_add(sample.bindings.saturating_add(1))
        .saturating_add(sample.releases)
        .saturating_add(1);
    // Fence: one unit per stuck domain plus its retirement.
    let fence = scope_domains.saturating_mul(1usize.saturating_add(retire));
    // Seal-time dooms (only with unbounded rows): every key may doom
    // (Abandon retirement: the Void rows plus fenced and removed calls,
    // each at most all call keys plus exhausts), and tainted images
    // drain every staged row plus one exhaust.
    let doom = if unbounded > 0 {
        keys.saturating_mul(
            retire.saturating_add(sample.call_keys.saturating_add(1).saturating_mul(2)),
        )
        .saturating_add(open.saturating_add(1).saturating_add(refused))
    } else {
        0
    };
    // Wipe: one read per wiped row (≤ open), one probe plus one apply
    // per unbounded row (only unbounded rows need excuse decisions),
    // one compact per refused row.
    let wipe = open
        .saturating_add(unbounded.saturating_mul(maxq.saturating_add(1)))
        .saturating_add(refused);
    // Taint-overflow marks (only when owed): one unit per key plus per
    // image (images ⊆ keys) plus one cursor wrap.
    let overflow = if sample.taint_owed {
        keys.saturating_mul(2).saturating_add(1)
    } else {
        0
    };
    classify
        .saturating_add(preserve)
        .saturating_add(fence)
        .saturating_add(doom)
        .saturating_add(wipe)
        .saturating_add(overflow)
}

/// Derived void-wait poll bound: the absence scan, the rejection backlog
/// (each rejection at most a full pass over every key), the void's own
/// pass over the stuck scope (every key for a stream void), plus one
/// completion poll (free Done transitions spend nothing). Returns the
/// bound with the scan allowance (pre-void polls spend no void units).
fn void_poll_bound(sample: &VoidSample) -> (usize, usize) {
    let scan = void_scan_bound(
        sample.absence_bindings,
        sample.required_targets,
        sample.birth_witnesses,
    );
    let full_pass = void_units_bound(sample, sample.keys);
    let rejections = sample
        .rej_queued
        .saturating_add(usize::from(sample.rej_active))
        .saturating_mul(full_pass);
    let scope = if sample.stream_void {
        sample.keys
    } else {
        sample.scope_domains
    };
    let bound = scan
        .saturating_add(rejections)
        .saturating_add(void_units_bound(sample, scope))
        .saturating_add(1);
    (bound, scan)
}

/// Drive budget-1 machine polls until no void work stands, within a bound
/// derived from the void charge model. Every poll with work outstanding
/// must spend exactly one recovery unit, unless it is a pre-void absence
/// scan poll (no recovery stood and no rejection pended, within the
/// sampled scan allowance) or the completing poll (nothing outstanding
/// after, spending nothing); anything else fails at once instead of
/// burning the bound. The wait must start with work outstanding, so an
/// already-clear void fails instead of passing vacuously. The machine
/// stays in Idle or the void-drain phases until the void clears, and
/// leaves them only once it clears. Returns the polls used.
fn drive_void_polls(fixture: &mut MachineScene, sample: &VoidSample, label: &str) -> usize {
    let (bound, scan) = void_poll_bound(sample);
    let units_start = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .recovery_units_for_test();
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .void_outstanding_for_test(),
        "{label}: the void wait starts with work outstanding ({sample:?})"
    );
    let mut polls = 0usize;
    loop {
        assert!(
            polls < bound,
            "{label}: the void wait lands within its derived bound (polls={polls} bound={bound} scan={scan} sample={sample:?})"
        );
        let capture = fixture.scene.real.scene.coordinator.joint_capture();
        let units_before = capture.adapter().recovery_units_for_test();
        let outstanding_before = capture.adapter().void_outstanding_for_test();
        let recovery_before = capture
            .adapter()
            .scoped_recovery_progress_for_test()
            .is_some();
        let rejections_before = capture.adapter().rejections_for_test();
        let phase_before = fixture.machine.diagnostic_snapshot_for_test().0;
        let outcome = fixture.service(1).expect("the void drain never refuses");
        polls += 1;
        let capture = fixture.scene.real.scene.coordinator.joint_capture();
        let units_after = capture.adapter().recovery_units_for_test();
        let outstanding_after = capture.adapter().void_outstanding_for_test();
        let recovery_after = capture
            .adapter()
            .scoped_recovery_progress_for_test()
            .is_some();
        let rejections_after = capture.adapter().rejections_for_test();
        let phase_after = fixture.machine.diagnostic_snapshot_for_test().0;
        assert!(
            units_after >= units_before,
            "{label}: poll {polls} never unspends void units (units {units_before}->{units_after})"
        );
        let spent = units_after - units_before;
        let adapter = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter();
        assert!(
            !(adapter.stream_broken_for_test() || adapter.invalidated_for_test()),
            "a scoped void breaks nothing and invalidates nothing"
        );
        assert!(
            matches!(phase_after, "Idle" | "Voiding" | "VoidingStaged") || !outstanding_after,
            "{label}: poll {polls} stays in Idle or the void drain until the void clears (phase {phase_before}->{phase_after})"
        );
        let pre_void_poll = !recovery_before
            && !recovery_after
            && rejections_before == (0, false)
            && rejections_after == (0, false)
            && polls <= scan;
        assert!(
            spent == 1 || (spent == 0 && (pre_void_poll || !outstanding_after)),
            "{label}: poll {polls} of {bound} spends its void unit or is the scan prefix or the completing poll (units {units_before}->{units_after}, outstanding {outstanding_before}->{outstanding_after}, recovery {recovery_before}->{recovery_after}, rejections {rejections_before:?}->{rejections_after:?}, phase {phase_before}->{phase_after}, outcome {outcome:?})"
        );
        if !outstanding_after {
            eprintln!(
                "{label}: void wait finished in {polls} polls (bound={bound} scan={scan} units={} sample={sample:?})",
                units_after - units_start
            );
            return polls;
        }
    }
}

/// Keep the original A BEGIN unfinished while the same image's B has a real
/// END. The next service call is the first visit to this original Audited
/// frame: its actual target snapshot has not been bound yet.
fn machine_with_first_future_consumer() -> (MachineScene, [u8; 224], [u8; 632], Vec<u64>) {
    let mut fixture = MachineScene::new(2);
    fixture.prime(2);
    let before = fixture.reduced();
    let pid = std::process::id();
    let (begin_a, end_a) = fixture.scene.encoded(pid, 0, "C_SignInit", 3);
    let (begin_b, end_b) = fixture.scene.encoded(pid, 1, "C_SignInit", 4);
    for bytes in [begin_a.to_vec(), begin_b.to_vec(), end_b.to_vec()] {
        fixture.scene.drain.source_mut().push_record(bytes);
    }
    fixture.reach_phase("Audited");
    assert_eq!(
        fixture.machine.retained_consumer_progress_for_test(),
        Some((0, 0, 0)),
        "the real frame is retained before its first publication poll binds targets"
    );
    assert_eq!(fixture.machine.audit_no_progress_trip_for_test(), None);
    assert_eq!(fixture.machine.finish_no_progress_trip_for_test(), None);
    (fixture, begin_a, end_a, before)
}
