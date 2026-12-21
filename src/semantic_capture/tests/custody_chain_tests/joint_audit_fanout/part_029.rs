
/// An Idle admission between polls rescans before collection: after the
/// re-arm's first absence scan completes its visits with the scoped void
/// outstanding, a direct binder admits a second caller without staging
/// EVENTS. The completing poll starts the void drain (its completion flag
/// clears as the Idle episode ends); the drain runs its units without
/// collecting; then the post-drain Idle polls must examine the admitted
/// caller's eligible target and re-complete before any collection runs —
/// the cached cursors reset on the admission revision move, and the
/// post-recovery skip yields to moved inputs. The unchanged-input re-arm
/// twin keeps guarding the pacing (no rescan without an admission).
#[test]
fn joint_machine_idle_admission_between_polls_rescans_before_collection() {
    use crate::discovery::caller_registry::CallerId;
    use crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding;

    // Rearm prefix (void outstanding, Idle) — the re-arm fence shape.
    let mut fixture = MachineScene::new(1);
    assert!(
        fixture.scene.producers.journal_linked(),
        "the fence is a linked-lane mechanism"
    );
    fixture.prime(1);
    let pid = std::process::id();
    fixture.scene.push(pid, 0, "C_SignInit", 2);
    fixture.scene.push(pid, 0, "C_SignUpdate", 3);
    fixture.scene.push(pid, 0, "C_SignFinal", 4);
    fixture.reach_phase("Births");
    fixture.reach_phase("Audited");
    let mut applied = false;
    for _ in 0..64 {
        match fixture.service(1) {
            Ok(crate::inventory_semantics::JointServiceProgress::Published) => break,
            Ok(crate::inventory_semantics::JointServiceProgress::Pending) => {}
            Err(reason) => panic!("the healthy commit must not refuse: {reason:?}"),
        }
        if fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .joint_publication_applied()
        {
            applied = true;
            break;
        }
    }
    assert!(applied, "the fenced quantum applies before the refusal");
    fixture.native.fail_native_once = Some(SemanticRefusal::Unavailable);
    assert_eq!(
        fixture.service(1024),
        Err(SemanticRefusal::Unavailable),
        "the posed refusal latches mid-tracking"
    );
    assert_eq!(
        fixture.machine.disposition_reason(),
        Some(SemanticRefusal::Unavailable)
    );
    assert_eq!(
        fixture.rearm("semantic_unavailable"),
        Some(false),
        "the tracked quantum re-arms (no demand was bound)"
    );
    assert_eq!(fixture.machine.diagnostic_snapshot_for_test().0, "Idle");
    fixture.scene.push(pid, 0, "C_CreateObject", 5);

    // Drive three polls to complete the first scan with the void
    // outstanding: two scan polls spend no void units, the third sets the
    // completion flag and voids one unit without collecting.
    let units_start = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .recovery_units_for_test();
    let reads_start = fixture.native.absence_reads.len();
    let collect_start = fixture.native.collect_calls;
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .void_outstanding_for_test(),
        "the re-arm leaves void work outstanding"
    );
    for poll in 1..=2 {
        let units_before = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .recovery_units_for_test();
        fixture.service(1).expect("the scan never refuses");
        let units_after = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .recovery_units_for_test();
        assert_eq!(
            units_after, units_before,
            "scan poll {poll} spends no void units"
        );
        assert_eq!(
            fixture.native.collect_calls, collect_start,
            "no collection runs during the scan"
        );
        assert_eq!(
            fixture.machine.diagnostic_snapshot_for_test().0,
            "Idle",
            "the scan stays Idle"
        );
    }
    let (_, rev_before, req_before, _, _, _) = fixture.machine.absence_episode_for_test();
    fixture
        .service(1)
        .expect("the completing poll never refuses");
    let (done, rev, req, binding, after, entry) = fixture.machine.absence_episode_for_test();
    assert_eq!(
        (binding, after, entry),
        (0, None, 0),
        "the exhausted scan resets the cursors"
    );
    assert_eq!(
        (rev, req),
        (rev_before, req_before),
        "no revision move: the reset is a completion, not an invalidation"
    );
    assert_eq!(
        fixture.machine.diagnostic_snapshot_for_test().0,
        "Voiding",
        "the completing poll starts the void drain"
    );
    assert!(
        !done,
        "the completion flag clears as its Idle episode ends (it re-arms at the rescan completion below)"
    );
    let units_after_scan = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .recovery_units_for_test();
    assert_eq!(
        units_after_scan,
        units_start + 1,
        "the completing poll voids one unit"
    );
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .void_outstanding_for_test(),
        "void work still stands after the scan"
    );
    assert_eq!(
        fixture.native.collect_calls, collect_start,
        "no collection runs before the void drains"
    );
    let reads_after_scan = fixture.native.absence_reads.len();
    assert!(
        reads_after_scan >= reads_start,
        "the scan ran (it may skip the born binding without acquiring)"
    );

    // Admit a second caller between polls without staging EVENTS.
    let rev_before = fixture
        .scene
        .real
        .scene
        .coordinator
        .semantic_absence_revision();
    let caller_b = CallerId(424242);
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .semantic_bindings()
            .get(caller_b)
            .is_none(),
        "the admitted caller is fresh"
    );
    let (domain, pin_b, image_b, module_b) = {
        let coordinator = &fixture.scene.real.scene.coordinator;
        let binding_a = coordinator
            .joint_absence_binding(0)
            .expect("the first binding stands");
        let domain = fixture.scene.real.lane.domain();
        assert_eq!(
            binding_a.domain(),
            domain,
            "the first binding is eligible on this lane"
        );
        let image_a = binding_a.image();
        let image_b = p11scope_ebpf_common::ImageIdentity {
            task_cookie: image_a.task_cookie.wrapping_add(1000),
            exec_id: image_a.exec_id,
        };
        let module_b = fixture.scene.real.modules[0].0.clone();
        (domain, binding_a.pin(), image_b, module_b)
    };
    let binding_b = SemanticCallerBinding::scripted(caller_b, module_b, domain, image_b, pin_b);
    fixture
        .scene
        .real
        .scene
        .coordinator
        .semantic_bindings_mut()
        .insert_for_test(binding_b)
        .expect("the fresh caller binds");
    let rev_after = fixture
        .scene
        .real
        .scene
        .coordinator
        .semantic_absence_revision();
    assert_eq!(
        rev_after,
        rev_before.wrapping_add(1),
        "admission bumps the revision once"
    );

    // The rescan must examine the admitted caller before any collection
    // runs. The void started on the completing poll, so the drain runs
    // first (no Idle polls, no visits, no collection); then the
    // post-drain Idle polls rescan from scratch and re-complete before
    // collecting. Completion only follows an exhaustive visit of every
    // binding in order, so re-completion proves the admitted index was
    // examined.
    let units_before_rescan = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .recovery_units_for_test();
    let collect_before_rescan = fixture.native.collect_calls;
    // Phase D: the scoped drain. Each poll spends its one scoped unit
    // while work stands (the completing poll spends nothing further);
    // the rescan cursors stay frozen and nothing collects.
    let mut drain_polls = 0usize;
    while fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .void_outstanding_for_test()
    {
        assert!(
            drain_polls < 64,
            "the scoped drain ends (hang guard; observed 12)"
        );
        let units_before = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .recovery_units_for_test();
        fixture.service(1).expect("the drain never refuses");
        let units_after = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .recovery_units_for_test();
        let still_outstanding = fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .void_outstanding_for_test();
        if still_outstanding {
            assert_eq!(
                units_after,
                units_before + 1,
                "drain poll {} spends its one scoped unit",
                drain_polls + 1,
            );
        } else {
            assert_eq!(
                units_after, units_before,
                "the completing drain poll spends nothing further"
            );
        }
        assert_eq!(
            fixture.native.collect_calls, collect_before_rescan,
            "no collection starts before the drain ends"
        );
        let (_, _, _, binding, _, _) = fixture.machine.absence_episode_for_test();
        assert_eq!(binding, 0, "no rescan visit runs during the drain");
        drain_polls += 1;
    }
    let drain_units = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .recovery_units_for_test()
        - units_before_rescan;
    assert_eq!(
        drain_units + 1,
        drain_polls,
        "one scoped unit per drain poll plus the free completion"
    );
    // Derived total bound: the measured drain units at one scoped unit
    // per poll, plus one visit per binding target step (targets and
    // bindings read live; each target costs at most one entry poll per
    // birth plus one advance), one completion poll and one slack poll.
    let mut nbindings = 0usize;
    while fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_absence_binding(nbindings)
        .is_some()
    {
        nbindings += 1;
    }
    let ntargets = fixture.scene.real.lane.subset().required().len();
    let bound = drain_units + nbindings * (ntargets * 2 + 1) + 2;
    // Phase R: the rescan. Every poll must advance the cursors or
    // complete (no silent spins); collection runs only once the flag
    // re-arms at re-completion.
    let mut rescan_polls = 0usize;
    let mut max_binding = 0usize;
    let mut first_collect_poll = None;
    let done_poll = loop {
        assert!(
            drain_polls + rescan_polls < bound,
            "the rescan lands within its derived bound (polls={} bound={bound} drain={drain_units} bindings={nbindings} targets={ntargets})",
            drain_polls + rescan_polls,
        );
        let before = fixture.machine.absence_episode_for_test();
        let collect_before = fixture.native.collect_calls;
        fixture.service(1).expect("the rescan never refuses");
        let (done, _, _, binding, after, entry) = fixture.machine.absence_episode_for_test();
        rescan_polls += 1;
        max_binding = max_binding.max(binding);
        if fixture.native.collect_calls > collect_before {
            assert!(
                first_collect_poll.is_none(),
                "first collection recorded once"
            );
            first_collect_poll = Some(rescan_polls);
        }
        if done {
            assert_eq!(
                (binding, after, entry),
                (0, None, 0),
                "re-completion resets the cursors"
            );
            break rescan_polls;
        }
        assert!(
            (binding, after, entry) != (before.3, before.4, before.5),
            "rescan poll {rescan_polls} advances the cursors"
        );
        assert_eq!(
            fixture.native.collect_calls, collect_before,
            "no collection starts before the rescan re-completes"
        );
    };
    assert!(
        max_binding >= nbindings,
        "the rescan walked past the admitted index {nbindings} (max {max_binding})"
    );
    // The admission set is exact: A plus the admitted B, nothing else.
    let binding_b = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_absence_binding(1)
        .expect("the admitted binding stands");
    assert_eq!(
        binding_b.image(),
        image_b,
        "the admitted index carries B's image"
    );
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_absence_binding(nbindings)
            .is_none(),
        "no binding past the admitted set"
    );
    // Collection waits for the rescan: the first collection runs at or
    // after re-completion, never before.
    if let Some(collect_poll) = first_collect_poll {
        assert!(
            collect_poll >= done_poll,
            "collection waits for re-completion (collect {collect_poll} done {done_poll})",
        );
    }
}

/// E9b: a scoped void sheds barrier-causing unbound staging — a stuck
/// foreign call (in-flight, never attested) bars seals; the trip
/// re-arms with scoped recovery that sheds the barrier with loss
/// while the held session keeps proof and seals exact after.
fn watchdog_entry_barrier_shed_scoped_void() {
    const ROW: &str = "E9b barrier shed in scoped void";
    let (mut fixture, end_a) = watchdog_prefix_scene(ROW);
    let foreign = push_unbound_foreign_call(&mut fixture, 50, false);
    let pid = std::process::id();
    fixture.scene.push(pid, 0, "C_SignInit", 5);
    fixture.scene.push(pid, 0, "C_SignUpdate", 6);
    fixture.scene.push(pid, 0, "C_SignFinal", 7);
    watchdog_drive_to_applied(&mut fixture);
    let stuck = watchdog_feed_states(&fixture, 0);
    assert_eq!(stuck.len(), 1, "{ROW}: one stuck incarnation");
    let (stuck_staged, stuck_disposed) = (stuck[0].1.1, stuck[0].1.6);
    let held = watchdog_feed_states(&fixture, 1);
    let (held_staged, held_disposed) = (held[0].1.1, held[0].1.6);
    assert!(
        stuck_staged > 0,
        "{ROW}: the stuck quantum stages its calls before recovery"
    );
    assert_eq!(
        held_staged, 1,
        "{ROW}: the held call is still staged at recovery"
    );
    let mut scene = WatchdogStuckScene {
        fixture,
        end_a,
        stuck_staged,
        stuck_disposed,
        held_staged,
        held_disposed,
    };
    watchdog_pose_audit_trip(&mut scene.fixture);
    assert_eq!(
        scene.fixture.rearm("semantic_unavailable"),
        Some(true),
        "{ROW}: the tripped quantum re-arms as published"
    );
    watchdog_assert_scoped_recovery(&scene, ROW);
    // The void consumes first (no new input); the held call seals in
    // the next quantum once the stuck call terminates. A standing
    // barrier bars the held seal too, so its exact seal proves the
    // shed.
    assert!(
        scene.fixture.machine.begin_commit(false).is_ok(),
        "{ROW}: the recovered lane accepts the next commit"
    );
    scene.fixture.published_labeled("watchdog-e9b-void", None);
    let voids: Vec<String> = watchdog_scope_gaps(&scene.fixture)
        .into_iter()
        .filter(|(subject, reason)| {
            subject == crate::inventory_present::JOINT_RETAINED_S1_SUBJECT
                && reason.contains("joint_void_")
        })
        .map(|(_, reason)| reason)
        .collect();
    assert!(
        !voids.is_empty(),
        "{ROW}: the Idle void ran and named its loss"
    );
    let held = watchdog_feed_states(&scene.fixture, 1);
    assert_eq!(
        held[0].1.1, 0,
        "{ROW}: the held call seals once the barrier sheds"
    );
    scene
        .fixture
        .scene
        .drain
        .source_mut()
        .push_record(scene.end_a.clone());
    scene
        .fixture
        .published_labeled("watchdog-e9b-terminal", None);
    let held = watchdog_feed_states(&scene.fixture, 1);
    assert_eq!(
        held[0].1.1, 0,
        "{ROW}: the held call seals past the shed barrier"
    );
    assert_eq!(
        held[0].1.6, scene.held_disposed,
        "{ROW}: the held seal disposes nothing"
    );
    assert_eq!(held[0].1.7, None, "{ROW}: the held feed records no fence");
    assert!(
        scene.fixture.machine.disposition_reason().is_none(),
        "{ROW}: the recovered lane never latches"
    );
    drop(foreign);
}

/// E10: an unapplied re-arm keeps carried history — a transient
/// refusal before anything applied abandons nothing staged (the
/// touched set is empty) and the held call stays staged; the lane
/// continues and the held call seals once the stuck call ends.
fn watchdog_entry_unapplied_rearm_keeps_carried() {
    const ROW: &str = "E10 unapplied re-arm keeps carried";
    use crate::semantics_key_use::FeedMode;
    let (mut fixture, end_a) = watchdog_prefix_scene(ROW);
    fixture.refuse_at_audited(5);
    assert!(
        !fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .joint_publication_applied(),
        "{ROW}: nothing applied before the refusal"
    );
    assert_eq!(
        fixture.rearm("semantic_unavailable"),
        Some(false),
        "{ROW}: the unapplied quantum re-arms"
    );
    let held = watchdog_feed_states(&fixture, 1);
    assert_eq!(
        held[0].1.1, 1,
        "{ROW}: the held call stays staged across the unapplied re-arm"
    );
    assert_eq!(held[0].1.6, 0, "{ROW}: the held feed disposes nothing");
    assert_eq!(
        held[0].1.0,
        FeedMode::Joint,
        "{ROW}: the held feed stays Joint"
    );
    assert_eq!(held[0].1.7, None, "{ROW}: the held feed records no fence");
    assert!(
        !watchdog_rearm_gap_reasons(&fixture).is_empty(),
        "{ROW}: the re-arm names its abandon"
    );
    fixture.scene.drain.source_mut().push_record(end_a.clone());
    assert!(
        fixture.machine.begin_commit(false).is_ok(),
        "{ROW}: the re-armed lane accepts the next commit"
    );
    fixture.published_labeled("watchdog-e10-recovery", None);
    let held = watchdog_feed_states(&fixture, 1);
    assert_eq!(held[0].1.1, 0, "{ROW}: the held call seals after recovery");
    assert_eq!(held[0].1.6, 0, "{ROW}: the held seal disposes nothing");
    assert!(
        fixture.machine.disposition_reason().is_none(),
        "{ROW}: the recovered lane never latches"
    );
    assert_eq!(
        fixture.machine.audit_no_progress_trip_for_test(),
        None,
        "{ROW}: no new trip stands after healthy work"
    );
}

/// A healthy session that stages in the abandoned quantum keeps its
/// fresh and carried work across a provenanced re-arm: A (file 0)
/// stalls with a retry while B (file 1) holds one carried and one
/// fresh head in the same quantum. The re-arm discards only A's
/// proven-stuck feed; B retains both heads for retry instead of
/// losing its whole queue to the touched set.
#[test]
fn watchdog_same_quantum_healthy_stage_survives_rearm() {
    const ROW: &str = "same-quantum healthy stage survives";
    use crate::inventory_semantics::JointServiceProgress;
    use crate::semantics_key_use::FeedMode;
    let (mut fixture, _end_a) = watchdog_prefix_scene(ROW);
    let pid = std::process::id();
    fixture.scene.push(pid, 0, "C_SignInit", 5);
    fixture.scene.push(pid, 0, "C_SignUpdate", 6);
    fixture.scene.push(pid, 0, "C_SignFinal", 7);
    fixture.scene.push(pid, 1, "C_SignUpdate", 8);
    watchdog_drive_to_applied(&mut fixture);
    let stuck = watchdog_feed_states(&fixture, 0);
    let held = watchdog_feed_states(&fixture, 1);
    assert!(stuck[0].1.1 > 0, "{ROW}: A stages fresh work");
    assert_eq!(
        held[0].1.1, 2,
        "{ROW}: B stages one carried plus one fresh head"
    );
    // A stalls with a retry while B stays unvisited: pose a retry
    // failure for A's domain and drive one delivery. A and B share
    // one caller (same pid), so match A's target by its staged
    // depth (three fresh heads) instead of by caller.
    let target_a = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .joint_history_targets()
        .map(|(target, _)| target)
        .find(|target| {
            fixture
                .scene
                .real
                .scene
                .coordinator
                .registry()
                .joint_staged_count(target)
                == Some(3)
        })
        .expect("A's three-head target");
    let failure = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .scripted_failure(
            crate::semantics_objects::journal::JournalGap::BoundNotReady,
            target_a.bootstrap(),
            crate::semantics_objects::ObjectEffects::default(),
        );
    // A is unfinished (Future, awaiting input) and B is Pending;
    // neither retried nor parked, so the posed failure alone proves
    // A stuck while B stays clean.
    let states = fixture.machine.frame_consumer_states_for_test();
    assert_eq!(
        states
            .iter()
            .map(|(_, state, _, _)| *state)
            .collect::<Vec<_>>(),
        ["Future", "Pending"],
        "{ROW}: A waits for input ahead of pending B"
    );
    assert!(
        states
            .iter()
            .all(|(_, _, streak, parked)| *streak == 0 && !*parked),
        "{ROW}: no streak or park before the posed failure"
    );
    fixture.machine.pose_frame_failure_for_test(failure);
    match fixture.service(1) {
        Ok(JointServiceProgress::Pending) => {}
        other => panic!("{ROW}: A's retry pends, got {other:?}"),
    }
    fixture.native.fail_native_once = Some(SemanticRefusal::Unavailable);
    assert_eq!(
        fixture.service(1),
        Err(SemanticRefusal::Unavailable),
        "{ROW}: the transient refusal latches"
    );
    assert_eq!(
        fixture.rearm("semantic_unavailable"),
        Some(true),
        "{ROW}: the applied quantum re-arms"
    );
    let stuck = watchdog_feed_states(&fixture, 0);
    let held = watchdog_feed_states(&fixture, 1);
    assert_eq!(stuck[0].1.1, 0, "{ROW}: A discards its staged queue");
    assert!(
        stuck[0].1.6 > 0,
        "{ROW}: A's stuck loss counts exactly its depth"
    );
    assert_eq!(
        held[0].1.1, 2,
        "{ROW}: B retains its carried and fresh heads across the re-arm"
    );
    assert_eq!(held[0].1.6, 0, "{ROW}: B disposes nothing");
    assert_eq!(held[0].1.0, FeedMode::Joint, "{ROW}: B stays Joint");
}

/// Table-driven entry-point coverage for per-session watchdog
/// recovery (seal-refactor design §4): every recovery/void entry
/// point degrades and counts only the stuck session while healthy
/// sessions keep staged proof, mode, fence state and exact rows, and
/// the lane continues. Rows E3–E5 pin behavior that must NOT change
/// (guard rows, green throughout). Each row runs in isolation; one
/// run reports every failing row at once.
#[test]
fn joint_watchdog_recovery_scopes_to_the_stuck_session() {
    let rows: [(WatchdogRecoveryEntry, fn()); 11] = [
        (
            WatchdogRecoveryEntry::TransientRearm,
            watchdog_entry_transient_rearm,
        ),
        (
            WatchdogRecoveryEntry::AuditTripRearm,
            watchdog_entry_audit_trip_rearm,
        ),
        (
            WatchdogRecoveryEntry::IdleScopedVoid,
            watchdog_entry_idle_scoped_void,
        ),
        (
            WatchdogRecoveryEntry::ExitHoldAbandon,
            watchdog_entry_exit_hold_abandon,
        ),
        (
            WatchdogRecoveryEntry::FinishTripRefusal,
            watchdog_entry_finish_trip_refusal,
        ),
        (
            WatchdogRecoveryEntry::SealCursorPark,
            watchdog_entry_seal_cursor_park,
        ),
        (
            WatchdogRecoveryEntry::BirthFunnelPastStuck,
            watchdog_entry_birth_funnel_past_stuck,
        ),
        (
            WatchdogRecoveryEntry::BoundedBulkDiscard,
            watchdog_entry_bounded_bulk_discard,
        ),
        (
            WatchdogRecoveryEntry::ConsumerParkNoTrip,
            watchdog_entry_consumer_park_no_trip,
        ),
        (
            WatchdogRecoveryEntry::BarrierShedScopedVoid,
            watchdog_entry_barrier_shed_scoped_void,
        ),
        (
            WatchdogRecoveryEntry::UnappliedRearmKeepsCarried,
            watchdog_entry_unapplied_rearm_keeps_carried,
        ),
    ];
    let mut failures = Vec::new();
    for (entry, run) in rows {
        if std::panic::catch_unwind(run).is_err() {
            failures.push(entry);
        }
    }
    assert!(
        failures.is_empty(),
        "watchdog recovery rows failing: {failures:?}"
    );
}

// Doc-accuracy pins (scoped watchdog recovery): the operator doc
// must describe the scoped behavior the table above pins — loss
// scoped to the stuck sessions, running audit trips re-arming, and
// the parked-consumer gap — never the pre-refactor whole-view stop.
// The positive phrases pin the replacement wording mandated by lane
// brief items 1a/1b/1c implementing Opus B2/I5 (the pre-refactor
// sentences they replace were the false claims the ruling ordered
// removed); each asserted phrase is one contiguous doc line because
// the prose is hard-wrapped.
const WATCHDOG_KNOWN_LIMITATIONS_MD: &str = include_str!("../../../../../docs/known-limitations.md");

fn contiguous_doc_section(start: &str, end: &str) -> String {
    let at = WATCHDOG_KNOWN_LIMITATIONS_MD
        .find(start)
        .unwrap_or_else(|| panic!("missing watchdog doc section start {start:?}"));
    let tail = &WATCHDOG_KNOWN_LIMITATIONS_MD[at..];
    let end_at = tail
        .find(end)
        .unwrap_or_else(|| panic!("missing watchdog doc section end {end:?}"));
    tail[..end_at]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn known_limitations_scopes_watchdog_loss_to_the_stuck_session() {
    let paragraph = contiguous_doc_section(
        "the watchdog discards the staged calls",
        "Sessions outside that batch",
    );
    assert!(
        !WATCHDOG_KNOWN_LIMITATIONS_MD.contains("lose per-key rows for the rest of the run"),
        "the whole-view stop claim must not return"
    );
    for phrase in [
        "the watchdog discards the staged calls of the sessions it proves stuck",
        "when it cannot tell, of every session with calls in the interrupted batch",
        "Those calls are counted under a named gap.",
    ] {
        assert!(
            paragraph.contains(phrase),
            "the scoped watchdog paragraph must carry {phrase:?}; got {paragraph:?}"
        );
    }
}

#[test]
fn known_limitations_names_the_parked_consumer_gap() {
    let paragraph = contiguous_doc_section(
        "consumer stalled without tripping the lane",
        "`--prearm-module` pins the named provider",
    );
    for phrase in [
        "joint stuck consumer parked",
        "gap naming the caller and the counted loss",
    ] {
        assert!(
            paragraph.contains(phrase),
            "the parked-consumer paragraph must carry {phrase:?}; got {paragraph:?}"
        );
    }
}

#[test]
fn known_limitations_running_audit_trips_rearm() {
    assert!(
        !WATCHDOG_KNOWN_LIMITATIONS_MD.contains("This ends tracking"),
        "a running audit trip re-arms instead of ending tracking"
    );
    let paragraph = contiguous_doc_section(
        "A stall that never clears",
        "The memory of refused processes holds",
    );
    for phrase in [
        "keeps re-arming about every 6 s",
        "does not stop the lane on its own",
    ] {
        assert!(
            paragraph.contains(phrase),
            "the audit-trip paragraph must carry {phrase:?}; got {paragraph:?}"
        );
    }
}

/// Storm twin: a dense burst of re-arms back to back still stops.
/// Thirty-two re-arms at one posed instant spend the window; the
/// next refusal keeps the latch and names the spent rate bound.
#[test]
fn joint_machine_dense_rearm_storm_stops_at_the_rate_bound() {
    let limit = crate::inventory_semantics::RUNNING_REARM_LIMIT;
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture
        .machine
        .set_rearm_clock_for_test(Some(POSED_REARM_START));
    for round in 0..limit {
        fixture.refuse_at_audited(2 + round as u64);
        assert_eq!(
            fixture.rearm("semantic_unavailable"),
            Some(false),
            "storm re-arm {round} is inside the window"
        );
    }
    assert_eq!(fixture.machine.running_rearms_for_test(), limit);
    fixture.refuse_at_audited(2 + limit as u64);
    assert_eq!(
        fixture.rearm("semantic_unavailable"),
        None,
        "the storm stops at the rate bound"
    );
    assert_eq!(
        fixture.machine.disposition_reason(),
        Some(SemanticRefusal::Unavailable),
        "the latch stands for the hold"
    );
    assert_eq!(
        fixture.machine.latched_phase_label(),
        Some("Audited"),
        "the exhausted stop names its phase"
    );
    assert_eq!(
        fixture.machine.running_rearms_for_test(),
        limit,
        "the exhausted stop names its spent count"
    );
    assert_eq!(
        fixture.machine.rearm_refusal_for_test(),
        Some(crate::inventory_semantics::RunningRearmRefusal::BoundSpent),
        "the exhausted stop names the spent rate bound"
    );
}
