
/// Slide twin: a full window expires and admits again. Thirty-two
/// re-arms at one posed instant fill the window; advancing the posed
/// clock past the 120 s window expires every stamp, so the next
/// refusal re-arms (total 33) and names one more gap. The slid stamp
/// starts a fresh window: 31 more rapid re-arms refill it, and the
/// next refusal stops at the rate bound again.
#[test]
fn joint_machine_full_rearm_window_expiry_admits_again() {
    let limit = crate::inventory_semantics::RUNNING_REARM_LIMIT;
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    let start = POSED_REARM_START;
    fixture.machine.set_rearm_clock_for_test(Some(start));
    for round in 0..limit {
        fixture.refuse_at_audited(2 + round as u64);
        assert_eq!(
            fixture.rearm("semantic_unavailable"),
            Some(false),
            "storm re-arm {round} is inside the window"
        );
    }
    assert_eq!(fixture.machine.running_rearms_for_test(), limit);
    fixture
        .machine
        .set_rearm_clock_for_test(Some(start + 121_000_000_000));
    fixture.refuse_at_audited(2 + limit as u64);
    assert_eq!(
        fixture.rearm("semantic_unavailable"),
        Some(false),
        "the first re-arm past the window slides it and continues"
    );
    assert_eq!(
        fixture.machine.running_rearms_for_test(),
        limit + 1,
        "the slid re-arm counts past the old per-run total"
    );
    assert_eq!(
        fixture
            .all_gap_subjects()
            .iter()
            .filter(|seen| *seen == QUANTUM_ABANDONED)
            .count(),
        (limit + 1) as usize,
        "one named gap per continued interruption"
    );
    for round in 0..(limit - 1) {
        fixture.refuse_at_audited(3 + limit as u64 + round as u64);
        assert_eq!(
            fixture.rearm("semantic_unavailable"),
            Some(false),
            "second-window re-arm {round} is inside the window"
        );
    }
    assert_eq!(
        fixture.machine.running_rearms_for_test(),
        2 * limit,
        "the second window refills to the bound"
    );
    fixture.refuse_at_audited(2 + 2 * limit as u64);
    assert_eq!(
        fixture.rearm("semantic_unavailable"),
        None,
        "the second full window stops at the rate bound"
    );
    assert_eq!(
        fixture.machine.rearm_refusal_for_test(),
        Some(crate::inventory_semantics::RunningRearmRefusal::BoundSpent),
        "the second stop names the spent rate bound"
    );
}

/// Soak2 twin: the heavy-soak cadence continues past its old stop
/// point. Soak2 runs A and B re-armed 32 times over 520 s and 496 s
/// (about 16 s apart); replaying that cadence for one re-arm past
/// the old per-run total must not stop: the 120 s window holds only
/// about 8 stamps at this pace.
#[test]
fn joint_machine_soak2_cadence_rearms_continue_past_thirty_two() {
    let limit = crate::inventory_semantics::RUNNING_REARM_LIMIT;
    for spacing in [16_000_000_000u64, 17_000_000_000u64] {
        let mut fixture = MachineScene::new(1);
        fixture.prime(1);
        let start = POSED_REARM_START;
        for round in 0..=limit {
            fixture
                .machine
                .set_rearm_clock_for_test(Some(start + spacing * u64::from(round)));
            fixture.refuse_at_audited(2 + round as u64);
            assert_eq!(
                fixture.rearm("semantic_unavailable"),
                Some(false),
                "soak2-cadence re-arm {round} at {}s spacing continues",
                spacing / 1_000_000_000,
            );
        }
        assert_eq!(
            fixture.machine.running_rearms_for_test(),
            limit + 1,
            "the soak2 cadence passes its old stop point at {}s spacing",
            spacing / 1_000_000_000,
        );
        assert_eq!(
            fixture.machine.rearm_refusal_for_test(),
            None,
            "no stop is recorded at {}s spacing",
            spacing / 1_000_000_000,
        );
    }
}

/// Stuck twin: a lane re-arming every pass still stops. At one
/// re-arm per 2.5 s pass, 32 re-arms land inside 80 s, within the
/// 120 s window, so the next refusal stops at the rate bound.
#[test]
fn joint_machine_every_pass_rearm_storm_stops_within_the_window() {
    let limit = crate::inventory_semantics::RUNNING_REARM_LIMIT;
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    let start = POSED_REARM_START;
    for round in 0..limit {
        fixture
            .machine
            .set_rearm_clock_for_test(Some(start + 2_500_000_000 * u64::from(round)));
        fixture.refuse_at_audited(2 + round as u64);
        assert_eq!(
            fixture.rearm("semantic_unavailable"),
            Some(false),
            "every-pass re-arm {round} is inside the window"
        );
    }
    fixture
        .machine
        .set_rearm_clock_for_test(Some(start + 2_500_000_000 * u64::from(limit)));
    fixture.refuse_at_audited(2 + limit as u64);
    assert_eq!(
        fixture.rearm("semantic_unavailable"),
        None,
        "the every-pass storm stops at the rate bound"
    );
    assert_eq!(
        fixture.machine.rearm_refusal_for_test(),
        Some(crate::inventory_semantics::RunningRearmRefusal::BoundSpent),
        "the every-pass stop names the spent rate bound"
    );
}

/// Clock twin: unposed, the re-arm window reads the boot clock, so
/// the window keeps wall time across a suspend.
#[test]
fn joint_machine_unposed_rearm_clock_reads_boottime() {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture.machine.set_rearm_clock_for_test(None);
    let before = crate::discovery::pause::boot_ns().expect("the boot clock reads");
    let now = fixture
        .machine
        .rearm_now()
        .expect("the unposed re-arm clock reads");
    let after = crate::discovery::pause::boot_ns().expect("the boot clock reads");
    assert!(
        before <= now && now <= after,
        "the unposed re-arm clock is a boot-clock reading"
    );
}

/// Clock twin: a failed boot-clock read stops the lane with its own
/// named refusal, never the spent-rate bound: no re-arm ran, so the
/// 32-interruptions sentence cannot be true, and the stop names the
/// clock in plain words instead.
#[test]
fn joint_machine_unreadable_rearm_clock_stops_with_its_own_refusal() {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture.machine.fail_rearm_clock_for_test();
    fixture.refuse_at_audited(2);
    assert_eq!(
        fixture.machine.rearm_now(),
        None,
        "the posed clock read fails"
    );
    assert_eq!(
        fixture.rearm("semantic_unavailable"),
        None,
        "an unreadable clock fails closed"
    );
    assert_eq!(
        fixture.machine.running_rearms_for_test(),
        0,
        "no re-arm ran, so no spent-rate sentence can be true"
    );
    assert_eq!(
        fixture.machine.rearm_refusal_for_test(),
        Some(crate::inventory_semantics::RunningRearmRefusal::ClockUnread),
        "the stop names the unreadable clock, not the spent rate bound"
    );
    assert_eq!(
        crate::inventory_semantics::RunningRearmRefusal::ClockUnread.describe(),
        "the clock could not be read",
        "the refusal carries its own plain-words clause"
    );
}

/// Count twin: N continuations publish one re-arm row whose repeats
/// is N. The staged gaps merge at publish time; the text names the
/// row once with its count, and JSON carries `repeats`.
#[test]
fn joint_machine_rearm_gaps_publish_one_row_with_repeats() {
    const REARMS: u64 = 5;
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture
        .machine
        .set_rearm_clock_for_test(Some(POSED_REARM_START));
    for round in 0..REARMS {
        fixture.refuse_at_audited(2 + round);
        assert_eq!(
            fixture.rearm("semantic_unavailable"),
            Some(false),
            "re-arm {round} continues past its interruption"
        );
    }
    fixture.assert_recovers("after counted re-arms", 2 + REARMS);
    let registry = fixture.scene.real.scene.coordinator.registry();
    let rows: Vec<u64> = registry
        .gaps()
        .iter()
        .zip(registry.gap_repeats().iter())
        .filter(|(gap, _)| gap.subject == QUANTUM_ABANDONED)
        .map(|(_, repeats)| *repeats)
        .collect();
    assert_eq!(
        rows,
        [REARMS],
        "the continuations publish one row counting every re-arm"
    );
}

/// Gap-pressure twin: the gap budget is filled past its bound
/// before a stuck-session re-arm. The per-trip named loss is
/// best-effort under pressure (first-N-wins retention suppresses the
/// re-arm row with the generic counter), while the loss counts
/// survive exactly at feed level (`history_disposed`, rendered as
/// unattributed `record_lost` rows independent of the gap budget).
#[test]
fn watchdog_rearm_loss_under_a_full_gap_cap_is_counted_not_named() {
    const ROW: &str = "gap-pressure re-arm";
    use crate::discovery::caller_registry::{DEFAULT_MAX_GAPS, RegistryGap};
    use crate::semantics_key_use::FeedMode;
    let mut scene = watchdog_stuck_scene(ROW);
    let (cap, retained_before, suppressed_before) = {
        let coordinator = &mut scene.fixture.scene.real.scene.coordinator;
        let cap = coordinator.registry().limits().max_gaps;
        assert_eq!(
            cap, DEFAULT_MAX_GAPS,
            "{ROW}: the scene runs the default gap bound"
        );
        let retained = coordinator.registry().gaps().len();
        let suppressed = coordinator.registry().gaps_suppressed();
        // Overfill past any bound the scene already consumed: 9000
        // distinct rows guarantee a full cap whatever staged before.
        for n in 0..9000 {
            coordinator.registry_mut().record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: format!("gap-pressure-filler-{n}"),
                reason: format!("filler row {n}"),
                budget: None,
                units: None,
            });
        }
        (cap, retained, suppressed)
    };
    scene.fixture.native.fail_native_once = Some(SemanticRefusal::Unavailable);
    assert_eq!(
        scene.fixture.service(1),
        Err(SemanticRefusal::Unavailable),
        "{ROW}: the transient refusal latches"
    );
    assert_eq!(
        scene.fixture.rearm("semantic_unavailable"),
        Some(true),
        "{ROW}: the applied quantum re-arms as published"
    );
    let staged_gaps = scene
        .fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .staged_gaps_for_test()
        .len();
    // Probe soundness: applying the staged rows must not move feed
    // state (the discard already ran at re-arm time).
    let staged_total_before = scene.fixture.staged_total();
    let disposed_total_before = scene.fixture.disposed_total();
    scene
        .fixture
        .scene
        .real
        .scene
        .coordinator
        .registry_mut()
        .publish();
    assert_eq!(
        scene.fixture.staged_total(),
        staged_total_before,
        "{ROW}: the probe publish moves no staged calls"
    );
    assert_eq!(
        scene.fixture.disposed_total(),
        disposed_total_before,
        "{ROW}: the probe publish moves no disposed history"
    );
    let registry = scene.fixture.scene.real.scene.coordinator.registry();
    assert_eq!(registry.gaps().len(), cap, "{ROW}: the cap stays full");
    assert_eq!(
        registry.gaps_suppressed() - suppressed_before,
        (retained_before + staged_gaps - cap) as u64,
        "{ROW}: every row past the bound counts suppressed exactly"
    );
    assert!(
        !registry
            .gaps()
            .iter()
            .any(|gap| gap.subject == QUANTUM_ABANDONED && gap.reason.contains("stuck session")),
        "{ROW}: the per-trip named loss does not survive a full cap"
    );
    // The loss counts survive exactly at feed level, where the
    // projection renders them as unattributed `record_lost` rows.
    let stuck = watchdog_feed_states(&scene.fixture, 0);
    assert_eq!(stuck.len(), 1, "{ROW}: one stuck incarnation");
    assert_eq!(
        stuck[0].1.1, 0,
        "{ROW}: the stuck feed empties after its counted disposal"
    );
    assert_eq!(
        stuck[0].1.6 - scene.stuck_disposed,
        scene.stuck_staged as u64,
        "{ROW}: the stuck loss counts exactly its staged depth"
    );
    let held = watchdog_feed_states(&scene.fixture, 1);
    assert_eq!(held.len(), 1, "{ROW}: one held incarnation");
    assert_eq!(
        held[0].1.1, scene.held_staged,
        "{ROW}: the held feed keeps its staged call across recovery"
    );
    assert_eq!(
        held[0].1.6, scene.held_disposed,
        "{ROW}: the held feed disposes nothing"
    );
    assert_eq!(
        held[0].1.0,
        FeedMode::Joint,
        "{ROW}: the held feed stays Joint"
    );
    assert_eq!(held[0].1.7, None, "{ROW}: the held feed records no fence");
}

/// Gap-pressure twin, park site: the gap budget is filled past its
/// bound before a consumer parks. The per-consumer named loss is
/// best-effort under pressure (first-N-wins retention suppresses the
/// park row with the generic counter), while the parked calls keep
/// their S1 counts and land exactly in the unattributed
/// `proof_refused_fallback` tallies (rows and tallies are independent
/// of the gap budget) and the frame still completes with no trip and
/// no re-arm.
#[test]
fn watchdog_park_loss_under_a_full_gap_cap_is_counted_not_named() {
    const ROW: &str = "gap-pressure park";
    use crate::discovery::caller_registry::{DEFAULT_MAX_GAPS, RegistryGap};
    use crate::inventory_semantics::JointServiceProgress;
    use crate::semantics_key_use::FeedMode;
    use crate::semantics_objects::journal::JournalGap;
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    let pid = std::process::id();
    fixture.scene.push(pid, 0, "C_SignInit", 2);
    fixture.scene.push(pid, 0, "C_SignUpdate", 3);
    fixture.scene.push(pid, 0, "C_SignFinal", 4);
    watchdog_drive_to_applied(&mut fixture);
    let target = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .joint_history_targets()
        .next()
        .expect("one stuck target")
        .0;
    let failure = fixture
        .scene
        .real
        .scene
        .coordinator
        .joint_capture()
        .adapter()
        .scripted_failure(
            JournalGap::BoundNotReady,
            target.bootstrap(),
            crate::semantics_objects::ObjectEffects::default(),
        );
    fixture.machine.pose_frame_failure_for_test(failure);
    let bound = std::time::Duration::from_secs(6);
    let margin = std::time::Duration::from_millis(100);
    fixture
        .machine
        .set_finish_no_progress_since_for_test(Some(std::time::Instant::now() - (bound + margin)));
    {
        let coordinator = &mut fixture.scene.real.scene.coordinator;
        assert_eq!(
            coordinator.registry().limits().max_gaps,
            DEFAULT_MAX_GAPS,
            "{ROW}: the scene runs the default gap bound"
        );
        for n in 0..9000 {
            coordinator.registry_mut().record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: format!("gap-pressure-filler-{n}"),
                reason: format!("filler row {n}"),
                budget: None,
                units: None,
            });
        }
    }
    let degraded_direct_total = |fixture: &MachineScene| -> u64 {
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .map(|record| record.feed.degraded_loss_direct())
            .sum()
    };
    let fallback_replayed_total = |fixture: &MachineScene| -> u64 {
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .map(|record| record.feed.fallback_replayed())
            .sum()
    };
    let staged_before = fixture.staged_total();
    let disposed_before = fixture.disposed_total();
    let degraded_before = degraded_direct_total(&fixture);
    let replayed_before = fallback_replayed_total(&fixture);
    let mut published = false;
    for _ in 0..64 {
        match fixture.service(1024) {
            Ok(JointServiceProgress::Published) => {
                published = true;
                break;
            }
            Ok(JointServiceProgress::Pending) => {}
            Err(_) => break,
        }
    }
    assert!(
        published,
        "{ROW}: the frame completes past its parked consumer"
    );
    assert_eq!(
        fixture.machine.audit_no_progress_trip_for_test(),
        None,
        "{ROW}: no trip stands"
    );
    assert_eq!(
        fixture.machine.running_rearms_for_test(),
        0,
        "{ROW}: no rearm consumed"
    );
    // Probe soundness: applying the staged rows must not move feed
    // state (the park already degraded the feed during the loop).
    let staged_after_loop = fixture.staged_total();
    let disposed_after_loop = fixture.disposed_total();
    let degraded_after_loop = degraded_direct_total(&fixture);
    let cap = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .limits()
        .max_gaps;
    let retained_probe = fixture.scene.real.scene.coordinator.registry().gaps().len();
    let suppressed_probe = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .gaps_suppressed();
    let staged_probe = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .staged_gaps_for_test()
        .len();
    fixture
        .scene
        .real
        .scene
        .coordinator
        .registry_mut()
        .publish();
    assert_eq!(
        fixture.staged_total(),
        staged_after_loop,
        "{ROW}: the probe publish moves no staged calls"
    );
    assert_eq!(
        fixture.disposed_total(),
        disposed_after_loop,
        "{ROW}: the probe publish moves no disposed history"
    );
    assert_eq!(
        degraded_direct_total(&fixture),
        degraded_after_loop,
        "{ROW}: the probe publish moves no degraded loss"
    );
    let registry = fixture.scene.real.scene.coordinator.registry();
    assert_eq!(registry.gaps().len(), cap, "{ROW}: the cap stays full");
    assert_eq!(
        registry.gaps_suppressed() - suppressed_probe,
        (retained_probe + staged_probe - cap) as u64,
        "{ROW}: every row past the bound counts suppressed exactly"
    );
    assert!(
        !registry
            .gaps()
            .iter()
            .any(|gap| gap.subject == "joint stuck consumer parked"),
        "{ROW}: the per-consumer named loss does not survive a full cap"
    );
    // The forced fallback replays every staged head S1-direct: the
    // calls keep their S1 counts and land in the unattributed
    // `proof_refused_fallback` tallies (no per-key row can be proved),
    // while no head is disposed or degraded-lost.
    assert_eq!(
        staged_after_loop, 0,
        "{ROW}: the parked feed stages nothing after"
    );
    assert_eq!(
        fallback_replayed_total(&fixture) - replayed_before,
        staged_before as u64,
        "{ROW}: the fallback replays exactly the parked depth S1-direct"
    );
    assert_eq!(
        disposed_after_loop - disposed_before,
        0,
        "{ROW}: the fallback disposes nothing"
    );
    assert_eq!(
        degraded_after_loop - degraded_before,
        0,
        "{ROW}: the fallback degrades nothing as loss"
    );
    let feed = watchdog_feed_states(&fixture, 0);
    assert_eq!(feed.len(), 1, "{ROW}: one stuck incarnation");
    assert_ne!(
        feed[0].1.0,
        FeedMode::Joint,
        "{ROW}: the parked feed leaves Joint"
    );
}

/// Late-terminal twin, claimed shape: A holds a `C_SignInit` call
/// open across scoped recovery while a healthy session holds the
/// same shape, so the scoped wipe spares A's BEGIN (healthy-claimant
/// rule) and the late terminal matches into a disclosed below-fence
/// deferral instead of tainting. No taint lands; the held sibling
/// seals exact at the void and a cross-image newcomer seals exact.
#[test]
fn watchdog_spared_late_terminal_falls_back_below_fence() {
    const ROW: &str = "taint late terminal";
    use crate::semantics_key_use::FeedMode;
    use p11scope_ebpf_common::ImageIdentity;
    let mut fixture = MachineScene::new(2);
    fixture.prime(2);
    let pid = std::process::id();
    // A holds a NON-NEUTRAL call open (its late terminal taints after
    // a wipe); B completes one call behind it.
    let (begin_a, end_a) = fixture.scene.encoded(pid, 0, "C_SignInit", 3);
    let (begin_b, end_b) = fixture.scene.encoded(pid, 1, "C_SignInit", 4);
    for bytes in [begin_a.to_vec(), begin_b.to_vec(), end_b.to_vec()] {
        fixture.scene.drain.source_mut().push_record(bytes);
    }
    fixture.published_labeled("watchdog-taint-prefix", None);
    let tainted = |fixture: &MachineScene, image: (u64, u64)| -> bool {
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .image_tainted_for_test(image)
    };
    assert!(
        !tainted(&fixture, (71, 0)),
        "{ROW}: the prefix taints nothing"
    );
    // Stuck A's quantum on file 0: drive the real commit to applied
    // with nonzero staged work.
    fixture.scene.push(pid, 0, "C_SignInit", 5);
    fixture.scene.push(pid, 0, "C_SignUpdate", 6);
    fixture.scene.push(pid, 0, "C_SignFinal", 7);
    watchdog_drive_to_applied(&mut fixture);
    let stuck = watchdog_feed_states(&fixture, 0);
    assert_eq!(stuck.len(), 1, "{ROW}: one stuck incarnation");
    let (stuck_staged, stuck_disposed) = (stuck[0].1.1, stuck[0].1.6);
    assert!(
        stuck_staged > 0,
        "{ROW}: the stuck quantum stages its calls before recovery"
    );
    fixture.native.fail_native_once = Some(SemanticRefusal::Unavailable);
    assert_eq!(
        fixture.service(1),
        Err(SemanticRefusal::Unavailable),
        "{ROW}: the transient refusal latches"
    );
    assert_eq!(
        fixture.rearm("semantic_unavailable"),
        Some(true),
        "{ROW}: the applied quantum re-arms as published"
    );
    // Recovery itself is taint-free: the stuck feed empties counted,
    // the held feed keeps staged proof.
    let stuck = watchdog_feed_states(&fixture, 0);
    assert_eq!(stuck[0].1.1, 0, "{ROW}: the stuck feed empties");
    assert_eq!(
        stuck[0].1.6 - stuck_disposed,
        stuck_staged as u64,
        "{ROW}: the stuck loss counts exactly its staged depth"
    );
    let held = watchdog_feed_states(&fixture, 1);
    assert_eq!(held.len(), 1, "{ROW}: one held incarnation");
    assert_eq!(held[0].1.1, 1, "{ROW}: the held call stays staged");
    let held_reduced_post_rearm = held[0].1.2;
    let held_disposed_post_rearm = held[0].1.6;
    assert!(
        !tainted(&fixture, (71, 0)),
        "{ROW}: recovery taints nothing"
    );
    // The void consumes first (no new input): the void severs the
    // ordering wait, so the held sibling seals on its intact history.
    assert!(
        fixture.machine.begin_commit(false).is_ok(),
        "{ROW}: the recovered lane accepts the next commit"
    );
    fixture.published_labeled("watchdog-taint-void", None);
    let voids: Vec<String> = watchdog_scope_gaps(&fixture)
        .into_iter()
        .filter(|(_, reason)| reason.contains("joint_void_"))
        .map(|(_, reason)| reason)
        .collect();
    assert!(
        !voids.is_empty(),
        "{ROW}: the Idle void ran and named its loss"
    );
    let held = watchdog_feed_states(&fixture, 1);
    assert_eq!(held.len(), 1, "{ROW}: one held incarnation at the void");
    assert_eq!(held[0].1.1, 0, "{ROW}: the held sibling seals at the void");
    assert_eq!(
        held[0].1.2 - held_reduced_post_rearm,
        1,
        "{ROW}: the sibling seals exactly its held call"
    );
    assert_eq!(
        held[0].1.0,
        FeedMode::Joint,
        "{ROW}: the sibling stays Joint"
    );
    assert_eq!(held[0].1.7, None, "{ROW}: the sibling records no fence");
    assert_eq!(
        held[0].1.6, held_disposed_post_rearm,
        "{ROW}: the sibling disposes nothing"
    );
    // Cross-image healthy session: a newcomer on a fresh image seals
    // exact while the stuck image heads for its taint.
    let _child = OwnedStoppedChild::new();
    let new_pid = _child.id();
    let new_caller = fixture.scene.real.bind(
        new_pid,
        ImageIdentity {
            task_cookie: 73,
            exec_id: 0,
        },
        0,
    );
    fixture.scene.push(new_pid, 0, "C_CreateObject", 100);
    // No new begin_commit: one commit session covers the void, the
    // newcomer and the terminal quanta (joins-helper shape).
    fixture.published_labeled("watchdog-taint-newcomer", None);
    let file0 = watchdog_feed_states(&fixture, 0);
    let newcomer = file0
        .iter()
        .find(|(caller, _)| *caller == new_caller)
        .unwrap_or_else(|| panic!("{ROW}: the newcomer holds a feed on file 0"));
    assert_eq!(
        newcomer.1.2, 1,
        "{ROW}: the newcomer's call seals exact cross-image"
    );
    assert_eq!(
        newcomer.1.0,
        FeedMode::Joint,
        "{ROW}: the newcomer stays Joint"
    );
    // Baselines before the late terminal lands.
    let file0_pre = watchdog_feed_states(&fixture, 0);
    let stuck_pre = file0_pre
        .iter()
        .find(|(caller, _)| *caller != new_caller)
        .unwrap_or_else(|| panic!("{ROW}: the stuck feed is present pre-terminal"))
        .1;
    let held_pre = watchdog_feed_states(&fixture, 1);
    let sibling_pre = held_pre
        .iter()
        .find(|(caller, _)| *caller != new_caller)
        .unwrap_or_else(|| panic!("{ROW}: the sibling feed is present pre-terminal"))
        .1;
    let gaps_pre: Vec<(String, String)> = watchdog_scope_gaps(&fixture);
    // The late non-neutral terminal arrives after the wipe: the spared
    // BEGIN matches against the already-fallen-back seal and defers its
    // resume below the void fence — disclosed, with no taint and no
    // counter movement on any feed.
    fixture.scene.drain.source_mut().push_record(end_a.to_vec());
    fixture.published_labeled("watchdog-taint-terminal", None);
    assert!(
        !tainted(&fixture, (71, 0)),
        "{ROW}: the spared BEGIN matches, so no taint lands"
    );
    assert!(
        !tainted(&fixture, (73, 0)),
        "{ROW}: the cross-image newcomer never taints"
    );
    let file0 = watchdog_feed_states(&fixture, 0);
    let stuck_post = file0
        .iter()
        .find(|(caller, _)| *caller != new_caller)
        .unwrap_or_else(|| panic!("{ROW}: the stuck feed is present post-terminal"))
        .1;
    assert_eq!(
        (stuck_post.1, stuck_post.2, stuck_post.3, stuck_post.6),
        (stuck_pre.1, stuck_pre.2, stuck_pre.3, stuck_pre.6),
        "{ROW}: the deferred completion moves no stuck counter"
    );
    // The terminal's own footprint is the below-fence resume
    // deferral (the seal already fell back at void delivery, before
    // the terminal arrived).
    let gaps_post: Vec<(String, String)> = watchdog_scope_gaps(&fixture);
    assert!(
        !gaps_pre
            .iter()
            .any(|(_, pre)| pre.contains("joint_resume_deferred_below_fence")),
        "{ROW}: no deferral before the terminal: {gaps_pre:?}"
    );
    assert!(
        gaps_post
            .iter()
            .any(|(_, post)| post.contains("joint_resume_deferred_below_fence")),
        "{ROW}: the terminal names its below-fence deferral: {gaps_post:?}"
    );
    // The sealed sibling and the newcomer are undisturbed by the
    // terminal: shared image, no shared fate without a wipe.
    let held = watchdog_feed_states(&fixture, 1);
    let sibling = held
        .iter()
        .find(|(caller, _)| *caller != new_caller)
        .unwrap_or_else(|| panic!("{ROW}: the sibling feed is present post-terminal"));
    assert_eq!(
        (sibling.1.1, sibling.1.2, sibling.1.3, sibling.1.6),
        (sibling_pre.1, sibling_pre.2, sibling_pre.3, sibling_pre.6),
        "{ROW}: the sealed sibling moves no counter past the terminal"
    );
    assert_eq!(
        sibling.1.0,
        FeedMode::Joint,
        "{ROW}: the sibling stays Joint"
    );
    assert_eq!(sibling.1.7, None, "{ROW}: the sibling records no fence");
    let newcomer_post = file0
        .iter()
        .find(|(caller, _)| *caller == new_caller)
        .unwrap_or_else(|| panic!("{ROW}: the newcomer feed is present post-terminal"));
    assert_eq!(
        newcomer_post.1.2, 1,
        "{ROW}: the newcomer still seals exactly one call"
    );
    assert!(
        fixture.machine.disposition_reason().is_none(),
        "{ROW}: the lane never latches"
    );
    drop(_child);
}
