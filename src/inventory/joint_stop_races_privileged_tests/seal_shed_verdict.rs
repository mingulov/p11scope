// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use super::*;

/// Shed branch (busy host, or the forced shed cell): q1 never
/// installed both feeds. The shed
/// is acceptable only as a counted, named gap (partial, never
/// stop): the held call stays in flight across the production
/// Finish (same skeleton as the full branch, minus the hold: with
/// no feeds there is no seal to hold), the Finish publishes, and
/// the verdict pins the exact shed records plus the end-state
/// equation. Silent shedding, or a Finish that abandons, is red.
#[allow(clippy::too_many_arguments)]
pub(super) fn seal_cell_shed_verdict(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    lane: crate::inventory_semantics::AttestedSemanticLane,
    tag: &str,
    process_a: &LedgerProcess,
    process_b: &LedgerProcess,
    release: &Path,
    q1_polls: u64,
    q1_feeds: usize,
) -> Result<()> {
    use crate::inventory_promotion::lifecycle::NativeCompletionSource as _;
    use crate::semantics_objects::journal::joint_audit::CAPTURE_ENDED_SUBJECT;
    let seal = coordinator.joint_seal_bootstrap_diagnosis();
    eprintln!(
        "JOINT_STOP {tag}: SHED feeds={q1_feeds} linked={} takes={:?} reverify={:?} \
             covers={} pin={} other={} shed={} merge_refused={}",
        coordinator.registry().journal_linked(),
        seal.take_failed,
        seal.reverify_failed,
        seal.covers_failed,
        seal.pin_failed,
        seal.other_failed,
        lane.shed_calls_disclosed(),
        lane.merge_refused_births(),
    );
    for gap in coordinator.registry().gaps().iter() {
        eprintln!(
            "JOINT_STOP {tag}: SHED gap {:?} {:?} caller={:?} module={:?} pid={:?} \
                 budget={:?}",
            gap.subject, gap.reason, gap.caller, gap.module, gap.pid, gap.budget,
        );
    }
    for gap in coordinator.registry().staged_gaps_for_test() {
        eprintln!(
            "JOINT_STOP {tag}: SHED staged {:?} {:?} caller={:?}",
            gap.subject, gap.reason, gap.caller,
        );
    }
    for (name, pid, module) in [
        ("a", process_a.pid(), "live-joint-held.so"),
        ("b", process_b.pid(), "soft-copy.so"),
    ] {
        match joint_edge_snapshot(coordinator, pid, module) {
            Ok(edge) => eprintln!(
                "JOINT_STOP {tag}: SHED edge_{name} joint={} reduced={} api={:?} \
                     started={:?} completed={:?} mechanisms={:?}",
                edge.joint,
                edge.reduced,
                edge.api_returns,
                edge.started,
                edge.completed,
                edge.mechanisms,
            ),
            Err(error) => eprintln!("JOINT_STOP {tag}: SHED edge_{name} missing: {error:#}"),
        }
        let out = if name == "a" {
            &process_a.out
        } else {
            &process_b.out
        };
        match ledger_calls(out) {
            Ok((per_function, total, bad)) => eprintln!(
                "JOINT_STOP {tag}: SHED ledger_{name} total={total} bad={bad} \
                     per_function={per_function:?}",
            ),
            Err(error) => {
                eprintln!("JOINT_STOP {tag}: SHED ledger_{name} unreadable: {error:#}")
            }
        }
    }
    // The S1 decision needs only installs and linkage: the typed
    // arms never report S1, so the gate leaves them unattributed
    // without consulting receipts, shed or any join.
    if matches!(
        joint_branch_from(
            coordinator.registry().joint_feeds(),
            coordinator.registry().journal_linked(),
            false,
            false,
            false
        ),
        JointBranch::S1
    ) {
        eprintln!("P11SCOPE_CELL_BRANCH={tag}:s1-precluded");
        anyhow::bail!(
            "{tag}: SHED: no journal feed: the cell needs a journal-build libtest \
                 (P11SCOPE_JOURNAL=1 P11SCOPE_BIRTH_MARKER=1); not attempted"
        );
    }
    ensure!(
        q1_feeds == 0,
        "{tag}: SHED: a partial install (1 feed) needs its own verdict, \
             not the 0-feed shed verdict (got {q1_feeds} feeds)"
    );
    {
        use crate::semantics_objects::journal::SealBootstrapCounts as Counts;
        let seal = coordinator.joint_seal_bootstrap_diagnosis();
        ensure!(
            seal.take_failed_total() == 0
                && seal.reverify_failed.iter().all(|count| *count == 0)
                && seal.covers_failed == 0
                && seal.pin_failed == 0
                && seal.other_failed == 0,
            "{tag}: SHED: control: the shed runs no seal (got takes={:?} \
                 reverify={:?} covers={} pin={} other={})",
            seal.take_failed,
            seal.reverify_failed,
            seal.covers_failed,
            seal.pin_failed,
            seal.other_failed,
        );
        let _ = Counts::take_index(crate::attach::BirthObservationRefusal::Stopped);
    }
    eprintln!(
        "JOINT_STOP {tag}: SHED: q1 shed in {q1_polls} polls; \
             the held call stays in flight across the stop"
    );
    // The production stop (no hold: no feeds, no seal to hold).
    // Every loop below is bounded.
    let mut driver = joint_finish_driver(coordinator, lane);
    driver.begin_final_joint_finish();
    let begin = match &driver.seat().finish() {
        JointFinishDriver::Polling => "polling",
        JointFinishDriver::Published => "published-at-begin",
        JointFinishDriver::Abandoned => "abandoned-at-begin",
        JointFinishDriver::NotBegun => "not-begun",
    }
    .to_string();
    ensure!(
        begin == "polling",
        "{tag}: SHED: the shed finish begins polling (got {begin}; \
             first_error={:?})",
        driver.joint_first_error(),
    );
    let mut finish_polls = 0u64;
    let finish = {
        let started = Instant::now();
        loop {
            if finish_polls >= 1000 || started.elapsed() > Duration::from_secs(120) {
                break "unpublished".to_string();
            }
            {
                let (seat, coordinator, first_error) = driver.step_parts();
                let _step = ClassicDriver::step_begun_joint_finish(seat, coordinator, first_error);
            }
            finish_polls += 1;
            {
                let seal = driver.coordinator().joint_seal_bootstrap_diagnosis();
                let drive = driver
                    .seat()
                    .lane()
                    .map(|lane| format!("{:?}", lane.joint_drive_state_for_test()));
                eprintln!(
                    "JOINT_STOP {tag}: SHED finish poll {finish_polls}: state={:?} \
                         drive={:?} takes_total={} shed={}",
                    driver.seat().finish(),
                    drive,
                    seal.take_failed_total(),
                    driver
                        .seat()
                        .lane()
                        .map_or(u64::MAX, |lane| lane.shed_calls_disclosed()),
                );
            }
            match &driver.seat().finish() {
                JointFinishDriver::Published => break "published".to_string(),
                JointFinishDriver::Abandoned => break "abandoned".to_string(),
                JointFinishDriver::Polling | JointFinishDriver::NotBegun => {}
            }
        }
    };
    let first_error = driver.joint_first_error().get().map(str::to_string);
    ensure!(
        finish == "published",
        "{tag}: SHED: partial, never stop: the shed finish publishes \
             (got {finish} after {finish_polls} polls; first_error={first_error:?})"
    );
    let lane_ref = driver.seat().lane().expect("lane");
    let latched = lane_ref.joint_finish_disposition_required();
    let latch_code = lane_ref
        .joint_disposition_reason()
        .map(|reason| reason.code().to_string());
    let finish_trip = lane_ref
        .joint_finish_no_progress_trip()
        .map(|trip| (trip.polls, trip.stalled.as_secs()));
    let audit_trip = lane_ref
        .joint_audit_no_progress_trip()
        .map(|trip| (trip.polls, trip.stalled.as_secs()));
    eprintln!(
        "JOINT_STOP {tag}: SHED finish={finish} after {finish_polls} polls; \
             first_error={first_error:?} latched={latched} latch={latch_code:?} \
             finish_trip={finish_trip:?} audit_trip={audit_trip:?}"
    );
    let h0_stop = {
        let (seat, coordinator, _) = driver.step_parts();
        let lane = seat.lane_mut().expect("lane");
        match lane.finish_semantic_stop() {
            Some(batch) => {
                coordinator.stage_semantic_batch(batch);
                lane.note_semantic_staged();
                match commit_semantic_finish(coordinator, lane) {
                    Ok(()) => {
                        lane.note_semantic_published();
                        if lane.is_finished() {
                            "committed".to_string()
                        } else {
                            "committed-unfinished".to_string()
                        }
                    }
                    Err(error) => format!("commit-refused:{error}"),
                }
            }
            None => {
                if lane.is_finished() {
                    "no-batch-finished".to_string()
                } else {
                    "no-batch-unfinished".to_string()
                }
            }
        }
    };
    let mut wound_polls = 0u64;
    let wound = loop {
        if wound_polls >= 600 {
            break "unwound".to_string();
        }
        let (seat, coordinator, _) = driver.step_parts();
        let lane = seat.lane_mut().expect("lane");
        match lane.poll_wound_down(coordinator, &mut std::io::sink()) {
            Ok(true) => break "joined".to_string(),
            Ok(false) => {}
            Err(refusal) => break format!("wound-refused:{refusal}"),
        }
        wound_polls += 1;
        std::thread::sleep(Duration::from_millis(10));
    };
    let domain = driver.seat().lane().expect("lane").domain();
    let take = driver
        .seat_mut()
        .lane_mut()
        .expect("lane")
        .take_joined_session();
    let taken = matches!(&take, Ok(Some(_)));
    let mut minted = false;
    if let Ok(Some(session)) = take {
        let mut minter = crate::attach::NativeCompletionMinter::new();
        minter.note_wound_down(domain, session);
        let started = Instant::now();
        loop {
            if let Some(completion) = minter.poll_completion(domain) {
                if completion.domain() == domain && minter.take_first_failure().is_none() {
                    minted = true;
                }
                break;
            }
            if started.elapsed() >= Duration::from_secs(30) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    // The held call stayed in flight across the stop; release it now
    // so it exits cleanly and flushes its ledger (its post-stop
    // return is never collected: the call itself was already counted
    // at entry).
    {
        let _release = std::fs::File::create(release)?;
    }
    process_a.wait_for("DONE ", Duration::from_secs(60))?;
    // Shed verdict: the exact shed records plus the end-state
    // equation. Every entered call is attributed, slot-refused,
    // instance-refused, disclosed-shed, or pregrant-history-lost;
    // a silent drop breaks the equation.
    let seal = driver.coordinator().joint_seal_bootstrap_diagnosis();
    let lane_shed = driver.seat().lane().expect("lane").shed_calls_disclosed();
    eprintln!(
        "JOINT_STOP {tag}: SHED end: takes={:?} reverify={:?} covers={} pin={} other={} \
             shed={lane_shed}",
        seal.take_failed,
        seal.reverify_failed,
        seal.covers_failed,
        seal.pin_failed,
        seal.other_failed,
    );
    let caller_a = caller_of(driver.coordinator(), process_a.pid())?;
    let caller_b = caller_of(driver.coordinator(), process_b.pid())?;
    let edge_a = joint_edge_snapshot(driver.coordinator(), process_a.pid(), "live-joint-held.so")?;
    let edge_b = joint_edge_snapshot(driver.coordinator(), process_b.pid(), "soft-copy.so")?;
    let (per_function_a, total_a, bad_a) = ledger_calls(&process_a.out)?;
    let (per_function_b, total_b, bad_b) = ledger_calls(&process_b.out)?;
    let (a_semantic, a_count_only) = ledger_semantic_split(&per_function_a);
    let (b_semantic, b_count_only) = ledger_semantic_split(&per_function_b);
    eprintln!(
        "JOINT_STOP {tag}: SHED end: ledger_a total={total_a} bad={bad_a} sem={a_semantic} \
             co={a_count_only} api={:?} | ledger_b total={total_b} bad={bad_b} sem={b_semantic} \
             co={b_count_only} api={:?}",
        edge_a.api_returns, edge_b.api_returns,
    );
    // Settle: accumulated sheds disclose before the row assertions
    // below. The lane finish + wound-down above publish the joint
    // commit but never reach the driver's terminal settle emitter,
    // so without this the unrouted accumulator stays silent here.
    driver
        .coordinator_mut()
        .registry_mut()
        .stage_settled_aggregates();
    driver.coordinator_mut().registry_mut().publish();
    for gap in driver.coordinator().registry().gaps().iter() {
        eprintln!(
            "JOINT_STOP {tag}: SHED end gap {:?} {:?} caller={:?}",
            gap.subject, gap.reason, gap.caller
        );
    }
    let unrouted = driver
        .coordinator()
        .registry()
        .settled_gaps_for_test()
        .iter()
        .cloned()
        .chain(driver.coordinator().registry().staged_gaps_for_test())
        .filter(|gap| gap.subject == "semantic calls unrouted")
        .collect::<Vec<_>>();
    let history_subject = crate::inventory_present::JOINT_RETAINED_S1_SUBJECT.to_string();
    let history = driver
        .coordinator()
        .registry()
        .gaps()
        .iter()
        .cloned()
        .chain(driver.coordinator().registry().staged_gaps_for_test())
        .filter(|gap| gap.subject == history_subject)
        .collect::<Vec<_>>();
    // This cell runs no stop-join loop, so there is no join-end
    // feed count to consult: join_fed is false by construction and
    // the branch decides from installs, linkage, starvation and
    // shed alone.
    let starved = receipt_starvation(driver.coordinator(), caller_a);
    let shed = lane_shed_split(driver.coordinator(), lane_shed);
    let branch = joint_branch_from(
        driver.coordinator().registry().joint_feeds(),
        driver.coordinator().registry().journal_linked(),
        false,
        starved.no_receipt + starved.partition > 0,
        shed.unproven > 0,
    );
    eprintln!(
        "JOINT_STOP {tag}: SHED branch={branch:?} feeds={} linked={} no_receipt={} \
             partition={} unproven_shed={} foreign_shed={}",
        driver.coordinator().registry().joint_feeds(),
        driver.coordinator().registry().journal_linked(),
        starved.no_receipt,
        starved.partition,
        shed.unproven,
        shed.foreign,
    );
    ensure!(
        matches!(branch, JointBranch::CallsShed),
        "{tag}: SHED: zero installs with the default link latch, no \
             starved receipt and unproven shed take the shed branch \
             (got {branch:?})",
    );
    ensure!(
        finish == "published",
        "{tag}: SHED: the shed finish publishes (got {finish} after {finish_polls} polls)"
    );
    ensure!(
        wound == "joined",
        "{tag}: SHED: the published lane winds down (got {wound} after {wound_polls} polls)"
    );
    ensure!(
        taken,
        "{tag}: SHED: the wound-down lane hands off its session"
    );
    ensure!(
        first_error.is_none(),
        "{tag}: SHED: no first error (got {first_error:?})"
    );
    ensure!(
        !latched,
        "{tag}: SHED: no latched disposition (got {latch_code:?})"
    );
    ensure!(
        finish_trip.is_none(),
        "{tag}: SHED: no finish no-progress trip (got {finish_trip:?})"
    );
    ensure!(
        audit_trip.is_none(),
        "{tag}: SHED: no audit no-progress trip (got {audit_trip:?})"
    );
    ensure!(
        begin == "polling",
        "{tag}: SHED: the finish begins polling (got {begin})"
    );
    ensure!(
        seal.take_failed_total() == 0
            && seal.reverify_failed.iter().all(|count| *count == 0)
            && seal.covers_failed == 0
            && seal.pin_failed == 0
            && seal.other_failed == 0,
        "{tag}: SHED: the shed still runs no seal (got takes={:?} reverify={:?} \
             covers={} pin={} other={})",
        seal.take_failed,
        seal.reverify_failed,
        seal.covers_failed,
        seal.pin_failed,
        seal.other_failed,
    );
    ensure!(
        unrouted.len() == 1,
        "{tag}: SHED: exactly one unrouted-shed gap (got {unrouted:?})"
    );
    let gap = &unrouted[0];
    ensure!(
        gap.caller.is_none() && gap.module.is_none() && gap.pid.is_none() && gap.budget.is_none(),
        "{tag}: SHED: the unrouted gap is caller-less (got {gap:?})"
    );
    let (total, labels, bindings) = parse_unrouted_reason(&gap.reason)?;
    ensure!(
        total == lane_shed,
        "{tag}: SHED: the gap counts the lane shed exactly \
             (gap {total} vs lane {lane_shed})"
    );
    ensure!(
        bindings == 2,
        "{tag}: SHED: the shed binds exactly the two fixture callers (got {bindings})"
    );
    let labelled: u64 = labels.iter().map(|(_, count)| count).sum();
    ensure!(
        labelled == total,
        "{tag}: SHED: every shed call names its cause exactly once \
             (labels {labels:?} sum {labelled} vs total {total})"
    );
    ensure!(
        history.len() == 1,
        "{tag}: SHED: exactly one pregrant history-loss gap (got {history:?})"
    );
    let expected_history = crate::discovery::caller_registry::RegistryGap {
        caller: None,
        module: None,
        pid: None,
        subject: history_subject,
        reason: "joint_pregrant_nonadmission_history_loss calls=1".to_string(),
        budget: None,
        units: None,
    };
    ensure!(
        history[0] == expected_history,
        "{tag}: SHED: the history-loss gap is exact (got {:?})",
        history[0],
    );
    let slot_a = count_disclosed_gaps(
        driver.coordinator(),
        "semantic input refused",
        "slot",
        Some(caller_a),
    );
    let slot_b = count_disclosed_gaps(
        driver.coordinator(),
        "semantic input refused",
        "slot",
        Some(caller_b),
    );
    let inst_a = driver
        .coordinator()
        .registry()
        .instance_calls_refused(caller_a);
    let inst_b = driver
        .coordinator()
        .registry()
        .instance_calls_refused(caller_b);
    let api_a = edge_a.api_returns.unwrap_or(0);
    let api_b = edge_b.api_returns.unwrap_or(0);
    ensure!(
        api_a <= a_semantic,
        "{tag}: SHED: a never over-attributes: api {api_a} <= sem {a_semantic}"
    );
    ensure!(
        api_b <= b_semantic,
        "{tag}: SHED: b never over-attributes: api {api_b} <= sem {b_semantic}"
    );
    ensure!(
        slot_a <= a_count_only,
        "{tag}: SHED: a never over-refuses: slot {slot_a} <= count-only {a_count_only}"
    );
    ensure!(
        slot_b <= b_count_only,
        "{tag}: SHED: b never over-refuses: slot {slot_b} <= count-only {b_count_only}"
    );
    let unrouted_entries =
        count_callerless_gap_entries(driver.coordinator(), "semantic calls unrouted");
    let capacity_entries =
        count_callerless_gap_entries(driver.coordinator(), "semantic call outcome capacity");
    let suppressed = driver.coordinator().registry().gaps_suppressed();
    ensure!(
        capacity_entries == 0,
        "{tag}: SHED: no capacity shed without a counter: {capacity_entries} entries"
    );
    ensure!(
        lane_shed == 0 || (unrouted_entries > 0 && suppressed == 0),
        "{tag}: SHED: shed calls are disclosed in a printed named gap: shed {lane_shed}, \
             entries {unrouted_entries}, suppressed {suppressed}"
    );
    let entered = total_a + total_b;
    ensure!(
        entered == api_a + api_b + lane_shed + slot_a + slot_b + inst_a + inst_b + 1,
        "{tag}: SHED: every entered call is attributed, slot-refused, instance-refused, \
             disclosed-shed or pregrant-history-lost: entered {entered} (a {total_a} + b \
             {total_b}) vs api {} + shed {lane_shed} + slot {} + inst {} + history 1",
        api_a + api_b,
        slot_a + slot_b,
        inst_a + inst_b,
    );
    let ended = driver
        .coordinator()
        .registry()
        .gaps()
        .iter()
        .cloned()
        .chain(driver.coordinator().registry().staged_gaps_for_test())
        .filter(|gap| gap.subject == CAPTURE_ENDED_SUBJECT)
        .collect::<Vec<_>>();
    ensure!(
        ended.is_empty(),
        "{tag}: SHED: no capture-ended gap without a seal (got {ended:?})"
    );
    let unavailable = driver
        .coordinator()
        .registry()
        .gaps()
        .iter()
        .cloned()
        .chain(driver.coordinator().registry().staged_gaps_for_test())
        .filter(|gap| gap.reason.contains("semantic_unavailable"))
        .collect::<Vec<_>>();
    ensure!(
        unavailable.is_empty(),
        "{tag}: SHED: no semantic_unavailable (got {unavailable:?})"
    );
    let abandon_gap = driver
        .coordinator()
        .registry()
        .gaps()
        .iter()
        .find(|gap| {
            gap.subject == "unfinished joint publication abandoned"
                || gap.subject == "for exit"
                || gap.subject == "for lane stop"
        })
        .map(|gap| format!("{}: {}", gap.subject, gap.reason));
    ensure!(
        abandon_gap.is_none(),
        "{tag}: SHED: no abandon gap without abandonment (got {abandon_gap:?})"
    );
    eprintln!(
        "P11SCOPE_CELL_BRANCH={tag}:shed:published:{finish_polls}:{wound_polls}:{}:{}",
        u8::from(taken),
        u8::from(minted),
    );
    eprintln!(
        "JOINT_STOP {tag}: SHED h0={h0_stop} taken={taken} minted={minted} \
             shed={lane_shed} entered={entered}"
    );
    Ok(())
}
