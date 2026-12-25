
/// A loader pin skip during a real arm: dropped as NotArmable with no
/// unbound record for an ending group, kept as a named skip for a live one.
#[test]
fn loader_pin_skip_is_silent_only_for_an_ending_group() {
    for ending in [true, false] {
        let (child, mut engine, _modules) = engine_with_one_accepted_provider();
        let view = engine.view_table.views[0].id();
        if ending {
            engine.set_final_exit_for_test(view);
        }
        engine.loader.inject_loader_pin_skip_for_test = Some(Skipped {
            subject: "/lib/ld.so".into(),
            reason: "opening object within retained target root: injected loader pin skip".into(),
        });
        let armed = engine.arm_loader_or_partial(
            0,
            &mut ScriptedSession::default(),
            &mut true,
            &mut PendingViewRetirements::new(),
        );
        child.close();

        let _ = armed;
        let injected = engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.reason.ends_with("injected loader pin skip"));
        assert_eq!(
            injected, !ending,
            "ending {ending}: {:?}",
            engine.publish.counters.object_skips
        );
        if ending {
            assert_eq!(engine.loader_discovery().strategies.unavailable, 0);
        }
    }
}

/// A failed arm whose generation is then lost: an ending group files no
/// unbound loader record (the expected-exit rule), a live one does.
#[test]
fn lost_generation_after_a_failed_arm_records_nothing_only_for_an_ending_group() {
    for ending in [true, false] {
        let (child, mut engine, _modules) = engine_with_one_accepted_provider();
        engine.inputs.scope = Scope::System;
        let view = engine.view_table.views[0].id();
        if ending {
            engine.set_final_exit_for_test(view);
        }
        engine.loader.fail_next_loader_locate_for_test = true;
        engine.loader.lose_generation_after_arm_for_test = true;
        let armed = engine.arm_loader_or_partial(
            0,
            &mut ScriptedSession::default(),
            &mut true,
            &mut PendingViewRetirements::new(),
        );
        child.close();

        armed.expect("an unnamed scope returns");
        let aggregate = engine.loader_discovery();
        assert_eq!(
            aggregate.strategies.unavailable,
            u64::from(!ending),
            "ending {ending}: {:?}",
            engine.publish.counters.object_skips
        );
        assert_eq!(
            arming_skips(&engine).is_empty(),
            ending,
            "{:?}",
            engine.publish.counters.object_skips
        );
    }
}

/// The export-hook generation-change mark: silent for an ending group,
/// a named gap for a live one.
#[test]
fn export_generation_change_is_silent_only_for_an_ending_group() {
    for ending in [true, false] {
        let (child, mut engine, _modules) = engine_with_one_accepted_provider();
        let view = engine.view_table.views[0].id();
        if ending {
            engine.set_final_exit_for_test(view);
        }
        engine.mark_export_generation_change(view);
        child.close();

        let filed = engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live export hook"
                && skip.reason
                    == "the process generation changed around a dynamic export attachment"
        });
        assert_eq!(filed, !ending);
    }
}

/// Ending twin beside the `p2_*` refusal tests: a group already in its
/// final exit when its scan starts files no scan or pin refusal, while a
/// group live at scan start keeps them even when it exits mid-scan (`p2_*`).
#[test]
fn scan_refusal_on_a_group_ended_before_its_scan_files_no_gap() {
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(child.pid());
    let view = ProcessView::open(ProcessViewId::for_test(712), child.pid()).unwrap();
    child.close();

    let mut counters = DiscoveryCounters::default();
    let result = scan_and_pin_with(
        &view,
        &[],
        &HookRegistry::builtin(),
        &mut CaptureWorkBudget::default(),
        &mut counters,
        false,
        &mut crate::timing::StageTimings::default(),
        &mut TeardownDeferralBudget::new(),
        None,
        |_, _, _| {
            Ok::<_, String>(ScanOutcome::Scanned {
                modules: Vec::new(),
                skipped: vec![Skipped {
                    subject: "capture discovery".into(),
                    reason: crate::discovery::scan::MAPPING_CHANGED_REASON.into(),
                }],
                scan_ms: 0,
            })
        },
        None,
        crate::discovery::handle_table::Filing::Untracked,
    );
    let _ = result;
    assert!(
        counters.object_skips.is_empty(),
        "{:?}",
        counters.object_skips
    );
}

/// Owed deferrals of views that left are folded into one standing flag at
/// the next deferral, so the owed list stays bounded by retained views,
/// and a later settled rescan of the successor still withdraws nothing.
#[test]
fn folded_deferral_of_a_departed_view_keeps_the_records_standing() {
    let mut fixture = RefreshFairnessFixture::new();
    let view = fixture.engine.view_table.views[0].id();
    let defer = |engine: &mut Engine| {
        engine.scheduler.set_tick_quantum_ns_for_test(0);
        engine.scheduler.begin_deep_scan_tick(Some(0));
        let (_, _, _, skipped) =
            engine.scan_inventory_views(&BTreeSet::from([view]), "zero quantum", &mut || Some(0));
        engine.publish.counters.object_skips.extend(skipped);
    };
    defer(&mut fixture.engine);
    fixture.engine.view_table.views[0] = ProcessView::open(view, fixture.children[1].pid()).unwrap();
    defer(&mut fixture.engine);
    assert_eq!(fixture.engine.tick.quantum_deferred_views.len(), 1, "bounded");
    assert!(fixture.engine.tick.quantum_deferral_unsettled);
    fixture
        .engine
        .scheduler
        .set_tick_quantum_ns_for_test(u64::MAX);
    fixture.engine.scheduler.begin_deep_scan_tick(Some(0));
    let (scans, _, _, _) =
        fixture
            .engine
            .scan_inventory_views(&BTreeSet::from([view]), "rescan", &mut || Some(0));
    assert_eq!(scans.len(), 1);
    assert!(fixture.engine.tick.quantum_deferred_views.is_empty());
    fixture.engine.withdraw_completed_quantum_deferrals();
    assert!(
        fixture
            .engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.reason.contains("tick deep-scan quantum exhausted")),
        "the departed view's deferral still stands"
    );
}

/// One scan of a live `sleep` child whose scanner reports `module` and
/// `scan_skips`, with the group forced ending (or not) at scan start.
fn scan_child_with_forced_ending(
    ending: bool,
    edit: impl FnOnce(&mut ScannedModule),
    scan_skips: Vec<Skipped>,
    filing: crate::discovery::handle_table::Filing<'_>,
) -> DiscoveryCounters {
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(child.pid());
    let view = ProcessView::open(ProcessViewId::for_test(713), child.pid()).unwrap();
    let mut module = child_provider_modules(&view)[0].clone();
    module.tables.clear();
    edit(&mut module);
    let mut counters = DiscoveryCounters::default();
    FORCE_ENDING_AT_SCAN_START.with(|force| force.set(ending));
    let result = scan_and_pin_with(
        &view,
        &[],
        &HookRegistry::builtin(),
        &mut CaptureWorkBudget::default(),
        &mut counters,
        false,
        &mut crate::timing::StageTimings::default(),
        &mut TeardownDeferralBudget::new(),
        None,
        |_, _, _| {
            Ok::<_, String>(ScanOutcome::Scanned {
                modules: vec![module],
                skipped: scan_skips,
                scan_ms: 0,
            })
        },
        None,
        filing,
    );
    FORCE_ENDING_AT_SCAN_START.with(|force| force.set(false));
    child.close();

    result.expect("a live view scans and pins");
    counters
}

/// The pin half of the scan-start excuse: a pin refused on the process's
/// own root (here a mapped path its root does not hold) is dropped for a
/// group already ending at scan start and kept for a live group. A pin
/// skip that does not depend on the process (an unnormalizable path) is
/// kept either way.
#[test]
fn pin_skips_are_dropped_only_for_a_group_ending_at_scan_start() {
    let missing = "/p11scope-test-missing/provider.so";
    for ending in [true, false] {
        let counters = scan_child_with_forced_ending(
            ending,
            |module| module.path = missing.into(),
            Vec::new(),
            crate::discovery::handle_table::Filing::Untracked,
        );
        let refused: Vec<_> = counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == missing)
            .collect();
        if ending {
            assert!(refused.is_empty(), "ending: {:?}", counters.object_skips);
            assert_eq!(counters.ending_suppressed_skips, 1);
        } else {
            assert_eq!(refused.len(), 1, "live: {:?}", counters.object_skips);
            assert!(
                skip_is_ending_refusal(refused[0]),
                "the live refusal is one the excuse covers: {refused:?}"
            );
        }

        let counters = scan_child_with_forced_ending(
            ending,
            |module| module.path = "relative/provider.so".into(),
            Vec::new(),
            crate::discovery::handle_table::Filing::Untracked,
        );
        assert!(
            counters.object_skips.iter().any(|skip| {
                skip.subject == "relative/provider.so"
                    && skip.reason == "target path cannot be normalized; object was not pinned"
            }),
            "ending {ending}: {:?}",
            counters.object_skips
        );
    }
}

/// The excuse covers only per-process refusals: on a group ending at scan
/// start, a capture-wide budget stop (bare or as a refusal's detail)
/// stays published, while a plain mapping refusal is dropped.
#[test]
fn ending_scan_keeps_capture_budget_stops() {
    let deadline_refusal = format!(
        "memory scan refused: initial mapping validation unavailable: {SCAN_DEADLINE_REASON}"
    );
    let scan_skips = vec![
        Skipped {
            subject: "capture discovery".into(),
            reason: SCAN_DEADLINE_REASON.into(),
        },
        Skipped {
            subject: "capture discovery".into(),
            reason: deadline_refusal.clone(),
        },
        Skipped {
            subject: "capture discovery".into(),
            reason: crate::discovery::scan::MAPPING_CHANGED_REASON.into(),
        },
    ];
    for ending in [true, false] {
        let counters = scan_child_with_forced_ending(
            ending,
            |_| {},
            scan_skips.clone(),
            crate::discovery::handle_table::Filing::Untracked,
        );
        let has = |reason: &str| {
            counters
                .object_skips
                .iter()
                .any(|skip| skip.reason == reason)
        };
        assert!(has(SCAN_DEADLINE_REASON), "ending {ending}: bare stop kept");
        assert!(
            has(&deadline_refusal),
            "ending {ending}: budget refusal kept"
        );
        assert_eq!(
            has(crate::discovery::scan::MAPPING_CHANGED_REASON),
            !ending,
            "ending {ending}: {:?}",
            counters.object_skips
        );
    }
}

/// A pin wait is the handle budget's control signal: an ending group's
/// scan keeps it, so admission and refresh still defer the view and file
/// the counted handle gap instead of binding a partial pin set.
#[test]
fn ending_scan_keeps_pin_wait_skips() {
    for ending in [true, false] {
        let mut table = crate::discovery::handle_table::HandleTable::new(0);
        let counters = scan_child_with_forced_ending(
            ending,
            |_| {},
            Vec::new(),
            crate::discovery::handle_table::Filing::Acquire(
                table.filer(),
                crate::discovery::handle_table::DeferredReason::Live,
            ),
        );
        assert!(
            pins_waited_for_handles_budget(&counters.object_skips),
            "ending {ending}: {:?}",
            counters.object_skips
        );
        assert_eq!(counters.ending_suppressed_skips, 0);
    }
}

/// One scripted scan of `view` reporting `skips` with no modules,
/// running `before` inside the scan (after the scan-start excuse was
/// evaluated, before the outcome is filed) so the test controls whether
/// the group exits mid-scan. A dead or recycled view fails the pin phase
/// exactly like production; the engine files the scan counters on both
/// arms, so the filing assertions hold either way and `expect_ok` pins
/// which arm the shape takes.
fn scan_view_with_outcome_skips(
    view: &ProcessView,
    skips: Vec<Skipped>,
    before: impl FnOnce(),
    expect_ok: bool,
) -> DiscoveryCounters {
    let mut counters = DiscoveryCounters::default();
    let result = scan_and_pin_with(
        view,
        &[],
        &HookRegistry::builtin(),
        &mut CaptureWorkBudget::default(),
        &mut counters,
        false,
        &mut crate::timing::StageTimings::default(),
        &mut TeardownDeferralBudget::new(),
        None,
        |_, _, _| {
            before();
            Ok::<_, String>(ScanOutcome::Scanned {
                modules: Vec::new(),
                skipped: skips,
                scan_ms: 0,
            })
        },
        None,
        crate::discovery::handle_table::Filing::Untracked,
    );
    assert_eq!(
        result.is_ok(),
        expect_ok,
        "the scripted scan takes its expected arm"
    );
    counters
}

/// Every exit-shaped memory-scan refusal: the initial acquisition, the
/// mem-open gate and the final validation/generation bracket, each with
/// the generation wording the failing check files, plus the warm
/// filesystem-identification wording (the same `original_exited` check
/// through the mount-namespace path).
fn mid_scan_exit_race_reasons() -> Vec<String> {
    vec![
        "memory scan refused: final mapping validation unavailable: process generation changed before target access"
            .into(),
        "memory scan refused: final mapping validation unavailable: process generation changed during target access"
            .into(),
        "memory scan refused: process generation changed during acquisition: original process exited before proc acquisition"
            .into(),
        "memory scan refused: initial mapping validation unavailable: process generation changed before target access"
            .into(),
        "memory scan refused: initial mapping validation unavailable: process generation changed during target access"
            .into(),
        "memory scan refused: initial mapping validation unavailable: memory scan refused: process generation changed during acquisition: process generation changed during target access"
            .into(),
        "memory scan refused: process generation changed during acquisition: original process exited during proc acquisition"
            .into(),
        "memory scan refused: process generation changed during acquisition: original process exited while proc identity was read"
            .into(),
        "memory scan refused: initial mapping validation unavailable: original process exited while its filesystem was identified"
            .into(),
        "memory scan refused: final mapping validation unavailable: original process exited while its filesystem was identified"
            .into(),
    ]
}

fn mid_scan_exit_race_skips() -> Vec<Skipped> {
    mid_scan_exit_race_reasons()
        .into_iter()
        .map(|reason| Skipped {
            subject: "capture discovery".into(),
            reason,
        })
        .collect()
}

/// MT-SYSTEM ruling: a group that was live at scan start and provably
/// exited by the failed validation files no record for its exit race —
/// an exit is not undisclosed loss — but every race still counts in its
/// retry class. The scan-start excuse must not claim these: the group
/// was live when it was evaluated.
#[test]
fn mid_scan_exit_race_goes_silent_but_counted() {
    use crate::discovery::noise::DiscoveryNoiseClass;
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(child.pid());
    let pid = child.pid();
    let view = ProcessView::open(ProcessViewId::for_test(714), pid).unwrap();
    assert!(view.still_the_same(), "the group is live at scan start");
    let counters = scan_view_with_outcome_skips(
        &view,
        mid_scan_exit_race_skips(),
        || {
            child.close();
        },
        false,
    );
    assert_eq!(
        view.original_exited(),
        Ok(true),
        "the pin proves the original group exited"
    );
    assert!(
        crate::process::look(pid).gone(),
        "the pid names no live reuse"
    );
    for reason in mid_scan_exit_race_reasons() {
        assert!(
            !counters
                .object_skips
                .iter()
                .any(|skip| skip.reason == reason),
            "proven exit files no record for: {reason}; kept: {:?}",
            counters.object_skips
        );
    }
    assert_eq!(
        counters.noise.count(DiscoveryNoiseClass::MapsSnapshot),
        7,
        "the validation-bracket races count in their class"
    );
    assert_eq!(
        counters.noise.count(DiscoveryNoiseClass::ProcessEnded),
        3,
        "the acquisition races count in their class"
    );
    assert_eq!(counters.noise.total(), 10, "every race counts exactly once");
    assert_eq!(
        counters.ending_suppressed_skips, 0,
        "the mid-scan path silenced these, not the scan-start excuse"
    );
}

/// A generation change with a live group stays a loud named skip: the
/// pin disagrees (a transient read, a failed check), so the failure is
/// unexplained, never an exit.
#[test]
fn mid_scan_exit_race_with_live_group_stays_loud() {
    use crate::discovery::noise::DiscoveryNoiseClass;
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(child.pid());
    let view = ProcessView::open(ProcessViewId::for_test(715), child.pid()).unwrap();
    assert!(view.still_the_same(), "the group is live at scan start");
    let counters = scan_view_with_outcome_skips(&view, mid_scan_exit_race_skips(), || {}, true);
    assert_eq!(
        view.original_exited(),
        Ok(false),
        "the live group proves nothing exited"
    );
    for reason in mid_scan_exit_race_reasons() {
        assert!(
            counters
                .object_skips
                .iter()
                .any(|skip| skip.reason == reason),
            "a live group keeps its named skip for: {reason}; kept: {:?}",
            counters.object_skips
        );
    }
    assert_eq!(
        counters.noise.count(DiscoveryNoiseClass::MapsSnapshot),
        7,
        "loud races keep their class count"
    );
    assert_eq!(
        counters.noise.count(DiscoveryNoiseClass::ProcessEnded),
        3,
        "loud races keep their class count"
    );
    child.close();
}

/// A reused pid stays a loud named skip even though the pin reads the
/// original gone: a live process holds the pid now, and it was never
/// scanned. The stale start-time pin is the reuse shape (pin-says-gone,
/// pid-live); the silence proof must exclude it.
#[test]
fn mid_scan_exit_race_with_reused_pid_stays_loud() {
    use crate::discovery::noise::DiscoveryNoiseClass;
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(child.pid());
    let pid = child.pid();
    let view = crate::process::reused_process_view_for_test(ProcessViewId::for_test(716), pid).unwrap();
    assert!(
        !view.still_the_same(),
        "the stale pin reads the original gone"
    );
    assert_eq!(
        view.original_exited(),
        Ok(true),
        "the stale pin alone would claim an exit"
    );
    assert!(
        !crate::process::look(pid).gone(),
        "the pid names a live process"
    );
    let counters = scan_view_with_outcome_skips(&view, mid_scan_exit_race_skips(), || {}, false);
    for reason in mid_scan_exit_race_reasons() {
        assert!(
            counters
                .object_skips
                .iter()
                .any(|skip| skip.reason == reason),
            "a reused pid keeps its named skip for: {reason}; kept: {:?}",
            counters.object_skips
        );
    }
    assert_eq!(
        counters.noise.count(DiscoveryNoiseClass::MapsSnapshot),
        7,
        "loud races keep their class count"
    );
    assert_eq!(
        counters.noise.count(DiscoveryNoiseClass::ProcessEnded),
        3,
        "loud races keep their class count"
    );
    child.close();
}

/// A proven exit excuses only exit-shaped refusals: a proven reuse
/// crossing, a mapping change, a budget stop and an empty snapshot all
/// stay loud with their own reasons.
#[test]
fn mid_scan_proven_exit_keeps_non_exit_refusals_loud() {
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(child.pid());
    let pid = child.pid();
    let view = ProcessView::open(ProcessViewId::for_test(717), pid).unwrap();
    let reasons = vec![
        "memory scan refused: process generation changed during acquisition: proc acquisition crossed a process generation change"
            .to_string(),
        crate::discovery::scan::MAPPING_CHANGED_REASON.to_string(),
        format!(
            "memory scan refused: initial mapping validation unavailable: {SCAN_DEADLINE_REASON}"
        ),
        "memory scan refused: initial mapping validation unavailable: empty or truncated /proc maps snapshot"
            .to_string(),
    ];
    let skips: Vec<Skipped> = reasons
        .iter()
        .map(|reason| Skipped {
            subject: "capture discovery".into(),
            reason: reason.clone(),
        })
        .collect();
    let counters = scan_view_with_outcome_skips(
        &view,
        skips,
        || {
            child.close();
        },
        false,
    );
    assert_eq!(
        view.original_exited(),
        Ok(true),
        "the pin proves the original group exited"
    );
    assert!(
        crate::process::look(pid).gone(),
        "the pid names no live reuse"
    );
    for reason in &reasons {
        assert!(
            counters
                .object_skips
                .iter()
                .any(|skip| skip.reason == *reason),
            "a proven exit keeps non-exit refusals loud for: {reason}; kept: {:?}",
            counters.object_skips
        );
    }
    assert_eq!(
        counters.noise.total(),
        4,
        "every kept refusal counts exactly once"
    );
    assert_eq!(
        counters.ending_suppressed_skips, 0,
        "nothing was excused at all"
    );
}

/// Whether `/proc/<tgid>/maps` reads empty right now (or the pid is gone):
/// the test-side re-read of the TGID mm state. A zombie-leader group shows
/// empty maps while its members are alive.
fn proc_tgid_maps_is_empty(pid: u32) -> bool {
    use std::io::Read as _;
    let mut maps = match std::fs::File::open(format!("/proc/{pid}/maps")) {
        Ok(maps) => maps,
        Err(error) => return error.kind() == std::io::ErrorKind::NotFound,
    };
    let mut first = [0u8; 1];
    matches!(maps.read(&mut first), Ok(0))
}

/// A fallback-pinned zombie leader with live members stays loud: the pin
/// still matches its retained start time, the member walk is unresolved
/// without pidfd authority, and the TGID maps read empty while a member
/// runs user code — the exact shape where an empty-maps re-read would
/// claim an exit. The whole-group proof consults neither the maps nor the
/// unresolved observation, so every exit race keeps its record.
#[test]
fn mid_scan_exit_race_with_fallback_pinned_zombie_leader_stays_loud() {
    use crate::discovery::noise::DiscoveryNoiseClass;
    use crate::process::cold_view_tests::ColdLeaderSubject;
    use crate::process::leader_exit::{LeaderExitObservation, LeaderExitReadBudget};

    let mut group = ColdLeaderSubject::spawn(1);
    group.leave_leader();
    let pid = group.pid();
    assert!(
        crate::process::main_thread_finished(pid),
        "the leader is a real zombie"
    );
    group.call_three();
    let view =
        crate::process::start_time_pinned_process_view_for_test(ProcessViewId::for_test(718), pid).unwrap();
    assert!(
        view.retained_pin().pidfd().is_err(),
        "the view carries a start-time fallback pin"
    );
    assert!(
        proc_tgid_maps_is_empty(pid),
        "a zombie leader shows empty TGID maps while alive"
    );
    assert_eq!(
        view.retained_pin()
            .leader_exit_observation(&mut LeaderExitReadBudget::for_final_exit_proof(None)),
        LeaderExitObservation::Unresolved,
        "a fallback pin never resolves the member walk"
    );
    assert_eq!(
        view.original_exited(),
        Ok(false),
        "the zombie still matches its retained start time"
    );
    assert!(
        !mid_scan_exit_proven(&view, None),
        "no positive proof fires on a live group"
    );
    let counters = scan_view_with_outcome_skips(&view, mid_scan_exit_race_skips(), || {}, true);
    for reason in mid_scan_exit_race_reasons() {
        assert!(
            counters
                .object_skips
                .iter()
                .any(|skip| skip.reason == reason),
            "a fallback-pinned zombie leader keeps its named skip for: {reason}; kept: {:?}",
            counters.object_skips
        );
    }
    assert_eq!(
        counters.noise.count(DiscoveryNoiseClass::MapsSnapshot),
        7,
        "loud races keep their class count"
    );
    assert_eq!(
        counters.noise.count(DiscoveryNoiseClass::ProcessEnded),
        3,
        "loud races keep their class count"
    );
    assert_eq!(
        counters.ending_suppressed_skips, 0,
        "the scan-start excuse claimed nothing"
    );
    group.call_three();
}

/// A pidfd-pinned zombie leader with live members stays loud: its pidfd
/// still reads the generation running, the member walk proves a live
/// non-leader, and neither the final-exit walk nor `kill` ESRCH fires — a
/// zombie leader is not an exited group.
#[test]
fn mid_scan_exit_race_with_pidfd_pinned_zombie_leader_stays_loud() {
    use crate::discovery::noise::DiscoveryNoiseClass;
    use crate::process::cold_view_tests::ColdLeaderSubject;
    use crate::process::leader_exit::{LeaderExitObservation, LeaderExitReadBudget};

    let mut group = ColdLeaderSubject::spawn(1);
    group.leave_leader();
    let pid = group.pid();
    assert!(
        crate::process::main_thread_finished(pid),
        "the leader is a real zombie"
    );
    group.call_three();
    let view = ProcessView::open(ProcessViewId::for_test(719), pid).unwrap();
    assert!(
        view.retained_pin().pidfd().is_ok(),
        "the view carries pidfd authority"
    );
    assert_eq!(
        view.retained_pin()
            .leader_exit_observation(&mut LeaderExitReadBudget::for_final_exit_proof(None)),
        LeaderExitObservation::LiveNonleader,
        "the member walk proves the group alive"
    );
    assert_eq!(
        view.original_exited(),
        Ok(false),
        "the pidfd generation still runs"
    );
    assert!(
        !matches!(view.life_within(None), crate::process::Life::Ended(_)),
        "a live member fails the final-exit walk"
    );
    assert!(
        !crate::process::number_is_free(pid),
        "a zombie leader answers kill"
    );
    assert!(
        !mid_scan_exit_proven(&view, None),
        "no positive proof fires on a live group"
    );
    let counters = scan_view_with_outcome_skips(&view, mid_scan_exit_race_skips(), || {}, true);
    for reason in mid_scan_exit_race_reasons() {
        assert!(
            counters
                .object_skips
                .iter()
                .any(|skip| skip.reason == reason),
            "a pidfd-pinned zombie leader keeps its named skip for: {reason}; kept: {:?}",
            counters.object_skips
        );
    }
    assert_eq!(
        counters.noise.count(DiscoveryNoiseClass::MapsSnapshot),
        7,
        "loud races keep their class count"
    );
    assert_eq!(
        counters.noise.count(DiscoveryNoiseClass::ProcessEnded),
        3,
        "loud races keep their class count"
    );
    assert_eq!(
        counters.ending_suppressed_skips, 0,
        "the scan-start excuse claimed nothing"
    );
    group.call_three();
}

/// Whether the task `tid` of `pid` is present with a live, non-exiting
/// state word: the command-free liveness check for a group whose leader
/// must keep running (the fixture only serves commands past leader exit).
fn proc_task_is_live(pid: u32, tid: u32) -> bool {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/task/{tid}/stat")) else {
        return false;
    };
    let Some(end) = stat.rfind(')') else {
        return false;
    };
    stat[end + 1..]
        .split_whitespace()
        .next()
        .is_some_and(|state| matches!(state, "R" | "S" | "D" | "I"))
}
