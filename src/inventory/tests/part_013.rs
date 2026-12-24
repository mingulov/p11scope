
/// The D5 scene: a fresh substituted lane (no Joint seams) with a
/// legacy-tick spy, seated on the driver. Returns the tick spy.
fn seat_fresh_joint_candidate(
    driver: &mut ClassicDriver<'_>,
) -> std::rc::Rc<std::cell::Cell<usize>> {
    use std::cell::Cell;
    use std::rc::Rc;
    let ticks = Rc::new(Cell::new(0));
    let mut io = WindDownIo::completing();
    io.ticks = Rc::clone(&ticks);
    driver.seat_mut().install(wind_down_lane(io));
    ticks
}

#[test]
fn joint_lane_initializes_before_first_tick_pid() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let ticks = seat_fresh_joint_candidate(&mut driver);
    driver
        .seat_mut()
        .lane_mut()
        .expect("lane stays seated")
        .set_scripted_joint_init_for_test(Some(Ok(())));
    driver.initialize_joint_lane();
    {
        let lane = driver.seat().lane().expect("lane stays seated");
        assert_eq!(
            lane.joint_init_calls_for_test(),
            1,
            "D5 initializes the lane before its first tick"
        );
        assert!(
            lane.has_joint_machine(),
            "a successful init marks the lane Joint"
        );
    }
    assert_eq!(ticks.get(), 0, "initialization ticks no legacy quantum");
    // Exactly once: a second call is a no-op on a Joint lane.
    driver.initialize_joint_lane();
    assert_eq!(
        driver
            .seat()
            .lane()
            .expect("lane stays seated")
            .joint_init_calls_for_test(),
        1,
        "D5 initializes exactly once per lane"
    );
    assert_eq!(ticks.get(), 0, "still no legacy tick");
}

#[test]
fn joint_lane_initializes_before_first_tick_cgroup() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    // The D5 wiring is scope-blind: only the run scope differs.
    *driver.scope_mut() = InventoryRunScope::Cgroup;
    let ticks = seat_fresh_joint_candidate(&mut driver);
    driver
        .seat_mut()
        .lane_mut()
        .expect("lane stays seated")
        .set_scripted_joint_init_for_test(Some(Ok(())));
    driver.initialize_joint_lane();
    {
        let lane = driver.seat().lane().expect("lane stays seated");
        assert_eq!(
            lane.joint_init_calls_for_test(),
            1,
            "D5 initializes the lane before its first tick"
        );
        assert!(
            lane.has_joint_machine(),
            "a successful init marks the lane Joint"
        );
    }
    assert_eq!(ticks.get(), 0, "initialization ticks no legacy quantum");
    driver.initialize_joint_lane();
    assert_eq!(
        driver
            .seat()
            .lane()
            .expect("lane stays seated")
            .joint_init_calls_for_test(),
        1,
        "D5 initializes exactly once per lane"
    );
    assert_eq!(ticks.get(), 0, "still no legacy tick");
}

#[test]
fn joint_lane_initializes_before_first_tick_system() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    // The D5 wiring is scope-blind: only the run scope differs.
    *driver.scope_mut() = InventoryRunScope::System;
    *driver.inventory_scope_mut() = Some(InventoryScope::System);
    let ticks = seat_fresh_joint_candidate(&mut driver);
    driver
        .seat_mut()
        .lane_mut()
        .expect("lane stays seated")
        .set_scripted_joint_init_for_test(Some(Ok(())));
    driver.initialize_joint_lane();
    {
        let lane = driver.seat().lane().expect("lane stays seated");
        assert_eq!(
            lane.joint_init_calls_for_test(),
            1,
            "D5 initializes the lane before its first tick"
        );
        assert!(
            lane.has_joint_machine(),
            "a successful init marks the lane Joint"
        );
    }
    assert_eq!(ticks.get(), 0, "initialization ticks no legacy quantum");
    driver.initialize_joint_lane();
    assert_eq!(
        driver
            .seat()
            .lane()
            .expect("lane stays seated")
            .joint_init_calls_for_test(),
        1,
        "D5 initializes exactly once per lane"
    );
    assert_eq!(ticks.get(), 0, "still no legacy tick");
}

#[test]
fn joint_lane_after_legacy_tick_stays_legacy_and_disclosed() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let ticks = seat_fresh_joint_candidate(&mut driver);
    // No scripted init: the natural path on a substituted lane.
    driver.on_tick();
    assert_eq!(ticks.get(), 1, "the first hook ticks the legacy lane");
    driver.initialize_joint_lane();
    {
        let lane = driver.seat().lane().expect("lane stays seated");
        assert_eq!(
            lane.joint_init_calls_for_test(),
            1,
            "D5 attempts the init once"
        );
        assert!(
            !lane.has_joint_machine(),
            "a refused init stays off the Joint path"
        );
    }
    let joint_gaps: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|gap| gap.0 == "joint machine unavailable")
        .collect();
    assert_eq!(joint_gaps.len(), 1, "the refusal is disclosed once");
    assert!(
        joint_gaps[0].1.contains("semantic_unavailable"),
        "the gap names the refusal: {:?}",
        joint_gaps[0].1
    );
    // The legacy path continues: the staged gate held the second
    // hook, so clear it (the test's own driver) and tick again.
    driver.seat_mut().set_staged(false);
    driver.on_tick();
    assert_eq!(ticks.get(), 2, "a refused lane keeps legacy service");
}

#[test]
fn joint_linked_hook_pumps_live_discovery_alongside_machine() {
    // §6.06: one linked hook services the machine AND pumps live
    // DISCOVERY through the lane's owner seam. The substituted lane
    // refuses machine service (no live machine) yet the pump still
    // runs: transport monitoring survives machine refusals.
    use std::cell::Cell;
    use std::rc::Rc;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let discovery = Rc::new(Cell::new(0));
    let mut io = WindDownIo::completing();
    io.discovery = Rc::clone(&discovery);
    driver.seat_mut().install(wind_down_lane(io));
    driver
        .seat_mut()
        .lane_mut()
        .expect("lane stays seated")
        .set_scripted_joint_init_for_test(Some(Ok(())));
    driver.initialize_joint_lane();
    driver
        .seat_mut()
        .lane_mut()
        .expect("lane stays seated")
        .set_test_joint_linked(true);
    assert!(
        driver
            .seat()
            .lane()
            .expect("lane stays seated")
            .has_joint_machine(),
        "a successful init marks the lane Joint"
    );
    driver.on_tick();
    {
        let lane = driver.seat().lane().expect("lane stays seated");
        assert_eq!(
            lane.joint_service_calls_for_test(),
            1,
            "the hook attempts machine service"
        );
        assert_eq!(
            discovery.get(),
            1,
            "the same hook pumps linked live discovery"
        );
    }
    // No wedge, no latch: the second hook services both again.
    driver.on_tick();
    {
        let lane = driver.seat().lane().expect("lane stays seated");
        assert_eq!(
            lane.joint_service_calls_for_test(),
            2,
            "every hook services the machine"
        );
        assert_eq!(discovery.get(), 2, "every hook pumps linked discovery");
    }
}

#[test]
fn joint_unlinked_hook_skips_linked_discovery_pump() {
    // Negative control for the linked pump: the same fixture with
    // the linked flag off services the machine but never the pump
    // (unlinked DD stays with the machine's inline service).
    use std::cell::Cell;
    use std::rc::Rc;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let discovery = Rc::new(Cell::new(0));
    let mut io = WindDownIo::completing();
    io.discovery = Rc::clone(&discovery);
    driver.seat_mut().install(wind_down_lane(io));
    driver
        .seat_mut()
        .lane_mut()
        .expect("lane stays seated")
        .set_scripted_joint_init_for_test(Some(Ok(())));
    driver.initialize_joint_lane();
    driver.on_tick();
    let lane = driver.seat().lane().expect("lane stays seated");
    assert_eq!(
        lane.joint_service_calls_for_test(),
        1,
        "the hook attempts machine service"
    );
    assert_eq!(
        discovery.get(),
        0,
        "an unlinked lane never runs the linked pump"
    );
}

#[test]
fn linked_flag_without_machine_keeps_classic_discovery_service() {
    // Preservation: the linked flag on a non-Joint lane changes
    // nothing — the classic arm still services live discovery.
    use std::cell::Cell;
    use std::rc::Rc;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let discovery = Rc::new(Cell::new(0));
    let mut io = WindDownIo::completing();
    io.discovery = Rc::clone(&discovery);
    driver.seat_mut().install(wind_down_lane(io));
    driver
        .seat_mut()
        .lane_mut()
        .expect("lane stays seated")
        .set_test_joint_linked(true);
    driver.on_tick();
    let lane = driver.seat().lane().expect("lane stays seated");
    assert_eq!(
        lane.joint_service_calls_for_test(),
        0,
        "no machine service off the Joint path"
    );
    assert_eq!(
        discovery.get(),
        1,
        "the classic arm still services live discovery"
    );
}

#[test]
fn linked_hook_pump_first_share_with_spending_machine() {
    // R1: the pump runs first with `(remaining - 1).min(256)` and
    // spends its drained records; the machine sees the remainder
    // even when it wants the whole budget, so discovery still
    // advances. Order pinned: pump precedes machine service.
    use std::cell::Cell;
    use std::rc::Rc;
    use std::time::{Duration, Instant};
    for (remaining, expect_work) in [(1024usize, 256usize), (300, 256), (100, 99), (2, 1)] {
        let mut coordinator = coordinator();
        let discovery = Rc::new(Cell::new(0));
        let mut io = WindDownIo::completing();
        io.discovery = Rc::clone(&discovery);
        let mut lane = joint_lane(io, false);
        lane.set_test_joint_linked(true);
        lane.set_scripted_pump_drained_for_test(Some(expect_work));
        lane.set_scripted_service_spend_for_test(Some(usize::MAX));
        let mut budget = crate::inventory_semantics::JointWorkBudget {
            remaining_actions: remaining,
            deadline: Instant::now() + Duration::from_secs(10),
        };
        let mut tick_refusal = None;
        ClassicDriver::service_linked_joint_hook(
            &mut lane,
            &mut coordinator,
            &mut budget,
            None,
            &mut tick_refusal,
        );
        assert_eq!(
            lane.pump_work_seen_for_test(),
            &[expect_work],
            "remaining={remaining}: pump work is (remaining - 1).min(256)"
        );
        assert_eq!(
            lane.service_budget_seen_for_test(),
            &[remaining - expect_work],
            "remaining={remaining}: the machine sees remaining minus drained"
        );
        assert_eq!(
            lane.hook_order_for_test(),
            &["pump", "machine"],
            "remaining={remaining}: the pump precedes machine service"
        );
        assert_eq!(
            discovery.get(),
            1,
            "remaining={remaining}: discovery advances despite a greedy machine"
        );
        assert_eq!(
            budget.remaining_actions, 0,
            "remaining={remaining}: the machine spent the rest"
        );
        assert_eq!(
            tick_refusal, None,
            "remaining={remaining}: no refusal on the healthy path"
        );
        assert!(
            lane.has_joint_machine(),
            "remaining={remaining}: no latch on the healthy path"
        );
    }
}

#[test]
fn linked_hook_one_credit_skips_pump() {
    // R1: a one-credit hook skips the pump and advances the
    // machine, as in the unlinked rule.
    use std::cell::Cell;
    use std::rc::Rc;
    use std::time::{Duration, Instant};
    let mut coordinator = coordinator();
    let discovery = Rc::new(Cell::new(0));
    let mut io = WindDownIo::completing();
    io.discovery = Rc::clone(&discovery);
    let mut lane = joint_lane(io, false);
    lane.set_test_joint_linked(true);
    lane.set_scripted_pump_drained_for_test(Some(1));
    lane.set_scripted_service_spend_for_test(Some(1));
    let mut budget = crate::inventory_semantics::JointWorkBudget {
        remaining_actions: 1,
        deadline: Instant::now() + Duration::from_secs(10),
    };
    let mut tick_refusal = None;
    ClassicDriver::service_linked_joint_hook(
        &mut lane,
        &mut coordinator,
        &mut budget,
        None,
        &mut tick_refusal,
    );
    assert_eq!(
        lane.pump_work_seen_for_test(),
        &[] as &[usize],
        "one credit never pumps"
    );
    assert_eq!(
        lane.hook_order_for_test(),
        &["machine"],
        "one credit still advances the machine"
    );
    assert_eq!(
        lane.service_budget_seen_for_test(),
        &[1],
        "the machine sees the one credit"
    );
    assert_eq!(discovery.get(), 0, "no discovery service on one credit");
    assert_eq!(budget.remaining_actions, 0, "the machine spent it");
    assert_eq!(tick_refusal, None, "no refusal on the one-credit path");
}

#[test]
fn linked_hook_pump_fault_services_machine_without_latch() {
    // R1/D4: a pump fault never latches the machine; the machine
    // is still serviced on the same budget, and the fallback stop
    // reason keeps D4 precedence (the machine's refusal from the
    // same hook wins over the pump's Unavailable).
    use std::cell::Cell;
    use std::rc::Rc;
    use std::time::{Duration, Instant};
    // Fault alone: machine serviced, no latch, Unavailable kept.
    {
        let mut coordinator = coordinator();
        let discovery = Rc::new(Cell::new(0));
        let mut io = WindDownIo::completing();
        io.discovery = Rc::clone(&discovery);
        let mut lane = joint_lane(io, false);
        lane.set_test_joint_linked(true);
        lane.set_scripted_pump_fault_for_test(true);
        lane.set_scripted_service_spend_for_test(Some(0));
        let mut budget = crate::inventory_semantics::JointWorkBudget {
            remaining_actions: 1024,
            deadline: Instant::now() + Duration::from_secs(10),
        };
        let mut tick_refusal = None;
        ClassicDriver::service_linked_joint_hook(
            &mut lane,
            &mut coordinator,
            &mut budget,
            None,
            &mut tick_refusal,
        );
        assert_eq!(
            lane.hook_order_for_test(),
            &["pump", "machine"],
            "a faulting pump still runs first"
        );
        assert_eq!(lane.pump_work_seen_for_test(), &[256]);
        assert_eq!(
            lane.service_budget_seen_for_test(),
            &[768],
            "a fault charges the pump share, so the machine sees the remainder"
        );
        assert_eq!(discovery.get(), 1, "the faulting pump still ran");
        assert_eq!(
            tick_refusal,
            Some(crate::inventory_semantics::SemanticRefusal::Unavailable),
            "the pump fault names the fallback stop reason"
        );
        assert!(
            lane.has_joint_machine(),
            "a pump fault never latches the machine"
        );
        assert_eq!(
            lane.joint_disposition_reason(),
            None,
            "no disposition latched by a pump fault"
        );
    }
    // Precedence: the machine's refusal from the same hook wins.
    let mut coordinator2 = coordinator();
    let discovery2 = Rc::new(Cell::new(0));
    let mut io2 = WindDownIo::completing();
    io2.discovery = Rc::clone(&discovery2);
    let mut lane2 = joint_lane(io2, false);
    lane2.set_test_joint_linked(true);
    lane2.set_scripted_pump_fault_for_test(true);
    lane2.set_scripted_service_spend_for_test(Some(0));
    lane2.set_scripted_service_outcome_for_test(Some(Err(
        crate::inventory_semantics::SemanticRefusal::ProviderStorage,
    )));
    let mut budget2 = crate::inventory_semantics::JointWorkBudget {
        remaining_actions: 1024,
        deadline: Instant::now() + Duration::from_secs(10),
    };
    let mut tick_refusal2 = None;
    ClassicDriver::service_linked_joint_hook(
        &mut lane2,
        &mut coordinator2,
        &mut budget2,
        None,
        &mut tick_refusal2,
    );
    assert_eq!(
        tick_refusal2,
        Some(crate::inventory_semantics::SemanticRefusal::ProviderStorage),
        "the machine's refusal wins over the pump's Unavailable"
    );
    assert_eq!(
        lane2.hook_order_for_test(),
        &["pump", "machine"],
        "precedence still runs the pump first"
    );
}

#[test]
fn linked_hook_pump_over_work_charges_share_without_latch() {
    // Over-work: a pump that drains past its share refuses
    // `Unavailable`, yet still charges the share it was given, so
    // the machine sees the remainder and the hook keeps its
    // action bound. The machine is still serviced on the
    // same budget, and nothing latches.
    use std::cell::Cell;
    use std::rc::Rc;
    use std::time::{Duration, Instant};
    let mut coordinator = coordinator();
    let discovery = Rc::new(Cell::new(0));
    let mut io = WindDownIo::completing();
    io.discovery = Rc::clone(&discovery);
    let mut lane = joint_lane(io, false);
    lane.set_test_joint_linked(true);
    lane.set_scripted_pump_drained_for_test(Some(257));
    lane.set_scripted_service_spend_for_test(Some(0));
    let mut budget = crate::inventory_semantics::JointWorkBudget {
        remaining_actions: 1024,
        deadline: Instant::now() + Duration::from_secs(10),
    };
    let mut tick_refusal = None;
    ClassicDriver::service_linked_joint_hook(
        &mut lane,
        &mut coordinator,
        &mut budget,
        None,
        &mut tick_refusal,
    );
    assert_eq!(
        lane.hook_order_for_test(),
        &["pump", "machine"],
        "an over-work pump still runs first"
    );
    assert_eq!(lane.pump_work_seen_for_test(), &[256]);
    assert_eq!(
        lane.service_budget_seen_for_test(),
        &[768],
        "over-work charges the pump share, so the machine sees the remainder"
    );
    assert_eq!(discovery.get(), 1, "the over-work pump still ran");
    assert_eq!(
        tick_refusal,
        Some(crate::inventory_semantics::SemanticRefusal::Unavailable),
        "the over-work pump names the fallback stop reason"
    );
    assert!(
        lane.has_joint_machine(),
        "over-work never latches the machine"
    );
    assert_eq!(
        lane.joint_disposition_reason(),
        None,
        "no disposition latched by over-work"
    );
}

#[test]
fn linked_hook_after_finish_begins_pumps_nothing() {
    // Driver-level Finish pin: once Finish begins, hooks step the
    // finish and never pump linked discovery, so the discovery
    // counter stays put. The machine-level no-re-entry twin lives
    // beside the machine (`linked_finish_never_reenters_running_service`).
    use std::cell::Cell;
    use std::rc::Rc;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let discovery = Rc::new(Cell::new(0));
    let mut io = WindDownIo::completing();
    io.discovery = Rc::clone(&discovery);
    driver.seat_mut().install(wind_down_lane(io));
    driver
        .seat_mut()
        .lane_mut()
        .expect("lane stays seated")
        .set_scripted_joint_init_for_test(Some(Ok(())));
    driver.initialize_joint_lane();
    driver
        .seat_mut()
        .lane_mut()
        .expect("lane stays seated")
        .set_test_joint_linked(true);
    driver.on_tick();
    assert_eq!(discovery.get(), 1, "a running hook pumps linked discovery");
    driver
        .seat_mut()
        .lane_mut()
        .expect("lane stays seated")
        .set_scripted_finish_begin_for_test(Some(Ok(())));
    driver
        .seat_mut()
        .lane_mut()
        .expect("lane stays seated")
        .set_scripted_finish_poll_for_test(Some(Ok(
            crate::discovery::engine::inventory_coordinator::JointCommitProgress::Pending,
        )));
    driver.on_stop_requested();
    assert!(
        matches!(driver.seat().finish(), JointFinishDriver::Polling),
        "the stop begins the joint finish"
    );
    driver.on_tick();
    assert_eq!(
        discovery.get(),
        1,
        "no pump after Finish begins (first hook)"
    );
    driver.on_tick();
    assert_eq!(
        discovery.get(),
        1,
        "no pump after Finish begins (second hook)"
    );
    assert_eq!(
        driver
            .seat()
            .lane()
            .expect("lane stays seated")
            .pump_work_seen_for_test()
            .len(),
        1,
        "no pump call after Finish begins (driver-level freeze)"
    );
}

#[test]
fn joint_poll_commit_refused_poll_holds_lane_and_publishes() {
    // Structural contract (controller ruling E1: the semantic lane
    // must never end the broad inventory): a refused Joint commit
    // poll holds the lane for exit, discloses it once, commits the
    // pass's native evidence, and publishes, so later passes
    // continue on the legacy path. Replaces the old fail-the-call
    // pin, which is superseded by the ruling.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_joint_begin_for_test(Some(Ok(())));
    driver.seat_mut().install(lane);
    // The first call carries the engine change and begins; the
    // poll refuses without a live machine, and the refusal holds
    // the lane instead of failing the call.
    let first = driver.poll_commit(true);
    assert!(
        matches!(
            first,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "a refused poll publishes the pass past the held lane"
    );
    assert!(
        driver.seat().is_empty(),
        "the refused lane is held for exit"
    );
    assert!(
        !driver.seat().commit_pending(),
        "the held commit pends nothing"
    );
    assert_eq!(driver.spies().joint_commit_polls, 1, "the first call polls once");
    assert_eq!(
        driver.spies().commit_calls, 1,
        "the pass commits past the held lane"
    );
    let stops: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|gap| gap.0 == "semantic lane stopped")
        .collect();
    assert_eq!(stops.len(), 1, "the hold is disclosed once");
    assert_eq!(
        stops[0].1,
        "semantic_unavailable; broad inventory continues; semantic probes stay attached until exit",
        "the gap names the poll refusal"
    );
    // Later passes continue on the legacy path: no begin, no poll.
    let second = driver.poll_commit(false);
    assert!(
        matches!(
            second,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "later passes publish without the lane"
    );
    assert_eq!(
        driver.spies().commit_calls, 2,
        "every pass commits its native evidence"
    );
    assert_eq!(driver.spies().joint_commit_polls, 1, "no further joint poll runs");
}

#[test]
fn joint_poll_commit_rearmed_refusal_keeps_the_lane_seated() {
    // Owner rule "partial, never stop": a refused poll whose quantum
    // the machine re-arms past keeps the lane seated; the bound
    // demand published in the abandon, so the pass publishes with no
    // legacy commit and no stop gap. A later refusal no re-arm
    // admits still holds the lane, named.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_joint_begin_for_test(Some(Ok(())));
    lane.set_scripted_joint_rearm_for_test(Some(true));
    driver.seat_mut().install(lane);
    let first = driver.poll_commit(true);
    assert!(
        matches!(
            first,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "the re-armed pass publishes"
    );
    assert!(driver.seat().is_taken(), "the re-armed lane stays seated");
    assert!(!driver.seat().commit_pending(), "the bound demand is done");
    assert_eq!(driver.spies().commit_calls, 0, "no legacy commit past a re-arm");
    assert!(
        gaps(&mut driver)
            .iter()
            .all(|gap| gap.0 != "semantic lane stopped"),
        "a re-arm is not a stop"
    );
    // The next refusal finds no re-arm (scripted once): it holds.
    let second = driver.poll_commit(false);
    assert!(
        matches!(
            second,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "the held pass still publishes"
    );
    assert!(
        driver.seat().is_empty(),
        "the later refusal holds the lane"
    );
    let stops: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|gap| gap.0 == "semantic lane stopped")
        .collect();
    assert_eq!(stops.len(), 1, "the hold is disclosed once");
}

#[test]
fn joint_poll_commit_rearm_without_bound_demand_polls_again() {
    // A re-arm whose demand was not bound keeps the commit going on
    // the re-armed machine: the driver polls again in the same call
    // (here the poll refuses again and no second re-arm is admitted,
    // so the lane holds, named, and the pass still publishes).
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_joint_begin_for_test(Some(Ok(())));
    lane.set_scripted_joint_rearm_for_test(Some(false));
    driver.seat_mut().install(lane);
    let first = driver.poll_commit(true);
    assert!(
        matches!(
            first,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "the pass publishes"
    );
    assert_eq!(
        driver.spies().joint_commit_polls, 2,
        "the re-armed demand polls again"
    );
    assert!(
        driver.seat().is_empty(),
        "the second refusal holds the lane"
    );
    assert_eq!(driver.spies().commit_calls, 1, "the hold commits the pass once");
}

#[test]
fn joint_lane_stop_suffix_names_phase_rearms_and_the_spent_limit() {
    use crate::inventory_semantics::RunningRearmRefusal;
    // The stop gap's suffix, both hold sites: the latched phase,
    // the earlier re-arms, and — when the rate bound is spent —
    // a plain statement that the limit stopped the lane. The
    // limit sentence prints only for a bound-spent refusal: a
    // stop at a phase that never re-arms names its own cause
    // instead, even past earlier re-arms.
    assert_eq!(ClassicDriver::joint_lane_stop_suffix(None, 0, None), "");
    assert_eq!(
        ClassicDriver::joint_lane_stop_suffix(Some("Audited"), 0, None),
        " at Audited",
    );
    assert_eq!(
        ClassicDriver::joint_lane_stop_suffix(Some("Collecting"), 3, None),
        " at Collecting; the lane had already continued past 3 interruptions",
    );
    assert_eq!(
        ClassicDriver::joint_lane_stop_suffix(Some("Audited"), 1, None),
        " at Audited; the lane had already continued past 1 interruption",
    );
    assert_eq!(
        ClassicDriver::joint_lane_stop_suffix(
            Some("Audited"),
            crate::inventory_semantics::RUNNING_REARM_LIMIT,
            Some(RunningRearmRefusal::BoundSpent),
        ),
        " at Audited; the lane stops: it already continued past 32 interruptions in the last 2 minutes (the limit is 32 interruptions per 2 minutes)",
    );
    assert_eq!(
        ClassicDriver::joint_lane_stop_suffix(
            Some("BindingKeys"),
            crate::inventory_semantics::RUNNING_REARM_LIMIT,
            Some(RunningRearmRefusal::WrongPhase),
        ),
        " at BindingKeys; after continuing past 32 interruptions, the lane could not continue: only a refusal at the audit or staging step can be continued past",
    );
    assert_eq!(
        ClassicDriver::joint_lane_stop_suffix(
            Some("BindingKeys"),
            crate::inventory_semantics::RUNNING_REARM_LIMIT,
            None,
        ),
        " at BindingKeys; the lane had already continued past 32 interruptions",
        "no recorded refusal means no limit claim, even at the bound",
    );
    assert_eq!(
        ClassicDriver::joint_lane_stop_suffix(
            Some("Audited"),
            0,
            Some(RunningRearmRefusal::CannotResync),
        ),
        " at Audited; the lane could not continue: the journal stream could not re-sync",
    );
}

#[test]
fn joint_lane_stop_suffix_counts_rearms_at_the_rate_bound_stop() {
    use crate::inventory_semantics::RunningRearmRefusal;
    // The rate-bound stop names the window and its count: 32
    // interruptions inside the last 2 minutes stopped the lane.
    // A run whose total passed the window count discloses the
    // run total too, so a later stop cannot understate it.
    assert_eq!(
        crate::inventory_semantics::RUNNING_REARM_WINDOW,
        std::time::Duration::from_secs(120),
        "the stop sentence's 2-minute window matches the bound"
    );
    assert_eq!(
        ClassicDriver::joint_lane_stop_suffix(
            Some("Auditing"),
            crate::inventory_semantics::RUNNING_REARM_LIMIT,
            Some(RunningRearmRefusal::BoundSpent),
        ),
        " at Auditing; the lane stops: it already continued past 32 interruptions in the last 2 minutes (the limit is 32 interruptions per 2 minutes)",
    );
    assert_eq!(
        ClassicDriver::joint_lane_stop_suffix(
            Some("Auditing"),
            crate::inventory_semantics::RUNNING_REARM_LIMIT + 13,
            Some(RunningRearmRefusal::BoundSpent),
        ),
        " at Auditing; the lane stops: it already continued past 32 interruptions in the last 2 minutes (the limit is 32 interruptions per 2 minutes); 45 in this run",
    );
}
