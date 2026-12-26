use super::sem1_feed::{
    WORKLOAD_MAIN, admit_mapped, enqueue_live_like, production_bind, settle_aggregates,
    workload_scene,
};
use super::*;
use crate::attach::image_query::ImageQueryRefusal;
use crate::discovery::caller_registry::RegistryGap;
use crate::discovery::caller_registry::instance_input::{InstanceLifecycle, InstanceReason};
use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
use std::io::Write as _;
use std::time::Duration;

/// (reason, repeats) of the `semantic calls unrouted` gaps published so far.
fn unrouted_reasons(scene: &RealScene) -> Vec<(String, u64)> {
    let registry = scene.scene.coordinator.registry();
    registry
        .settled_gaps_for_test()
        .iter()
        .zip(registry.gap_repeats().iter())
        .filter(|(gap, _)| gap.subject == "semantic calls unrouted")
        .map(|(gap, repeats)| (gap.reason.clone(), *repeats))
        .collect()
}

/// Total shed calls disclosed across the `semantic calls unrouted` gaps.
fn unrouted_total_shed(scene: &RealScene) -> u64 {
    unrouted_reasons(scene)
        .iter()
        .map(|(reason, repeats)| {
            reason
                .split_whitespace()
                .next()
                .and_then(|first| first.parse::<u64>().ok())
                .unwrap_or(0)
                * repeats
        })
        .sum()
}

/// The initial-coverage boundary gaps published so far.
fn boundary_gaps(scene: &RealScene) -> Vec<RegistryGap> {
    scene
        .scene
        .coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.reason == "before_semantic_boundary")
        .cloned()
        .collect()
}

/// Stage counted physical use for the caller's held provider edge.
fn stage_physical_use(scene: &mut RealScene, caller: CallerId, first_ns: u64, last_ns: u64) {
    let module = scene.modules[0].0.clone();
    scene
        .scene
        .coordinator
        .registry_mut()
        .note_counted_use(None, caller, &module, 2, first_ns, last_ns, 0);
}

/// One production discovery pass after the initial bind: the refresh
/// rotation re-proves bound callers (what ClassicDriver::apply runs),
/// then the lane ticks and the batch publishes.
fn discovery_pass(scene: &mut RealScene) {
    crate::inventory_semantics::bind_semantic_callers_inner(
        &mut scene.scene.coordinator,
        &mut scene.lane,
        None,
    );
    let batch = scene.tick();
    scene.publish(batch);
}

/// (id, caller, state, reason, first_seen_ns, last_seen_ns) per instance.
fn instance_summary(scene: &RealScene) -> Vec<(String, String, String, String, u64, u64)> {
    scene
        .scene
        .coordinator
        .registry()
        .instances()
        .map(|record| {
            (
                record.id.label(),
                record.caller.label(),
                record.state.label().to_string(),
                record
                    .reason
                    .map(|reason| reason.label().to_string())
                    .unwrap_or_else(|| "-".to_string()),
                record.first_seen_ns,
                record.last_seen_ns,
            )
        })
        .collect()
}

/// (instance, api_returns, historical_only_returns, lossy) per semantic row.
fn semantic_rows(scene: &RealScene) -> Vec<(String, Option<u64>, u64, bool)> {
    scene
        .scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .map(|row| {
            (
                row.id.label(),
                row.api_returns,
                row.historical_only_returns,
                row.lossy,
            )
        })
        .collect()
}

/// A caller whose task provably started after the scene's H0 was built.
fn spawn_post_attach_child() -> OwnedStoppedChild {
    std::thread::sleep(Duration::from_millis(100));
    OwnedStoppedChild::new()
}

#[test]
fn still_mapped_caller_keeps_one_instance_across_three_passes() {
    let mut scene = workload_scene();
    let pid = std::process::id();
    let caller = admit_mapped(&mut scene, pid);
    production_bind(&mut scene, caller, pid, image(7));
    for _ in 0..3 {
        crate::inventory_semantics::bind_semantic_callers_inner(
            &mut scene.scene.coordinator,
            &mut scene.lane,
            None,
        );
        for (name, mechanism) in WORKLOAD_MAIN.iter().take(2) {
            enqueue_live_like(&mut scene, pid, name, *mechanism);
        }
        let batch = scene.tick();
        scene.publish(batch);
    }
    assert_eq!(
        instance_summary(&scene).len(),
        1,
        "one unchanged mapping keeps one instance, got {:?}",
        instance_summary(&scene)
    );
    assert_eq!(
        semantic_rows(&scene).len(),
        1,
        "one instance renders one semantic row, got {:?}",
        semantic_rows(&scene)
    );
    let (id, api_returns, historical, lossy) = &semantic_rows(&scene)[0];
    assert_eq!(
        (id.as_str(), api_returns, historical, lossy),
        ("i0", &Some(6), &0, &false),
        "all six calls between the passes join the one instance"
    );
    let (_, _, state, reason, first, last) = &instance_summary(&scene)[0];
    assert_eq!(
        (state.as_str(), reason.as_str()),
        (InstanceLifecycle::Observed.label(), "-",),
        "the surviving instance stays observed, never retired"
    );
    assert!(
        last >= first,
        "the instance is touched across passes ({first}..{last})"
    );
    assert!(
        unrouted_reasons(&scene).is_empty(),
        "nothing sheds on the joined path: {:?}",
        unrouted_reasons(&scene)
    );
}

#[test]
fn epoch_bump_with_unchanged_mapping_keeps_one_instance() {
    // The live churn shape: only the per-file global epoch advances
    // between passes (unattributable mappings of the same file by other
    // processes, or the observer's own self-mapping probe) while the
    // process's own local epoch and the mapped file, addresses, offsets
    // and permissions stay identical. The mapping is unchanged and the
    // witness attributed nothing to this process, so the instance stays.
    let mut scene = workload_scene();
    let pid = std::process::id();
    let caller = admit_mapped(&mut scene, pid);
    production_bind(&mut scene, caller, pid, image(7));
    for (name, mechanism) in WORKLOAD_MAIN.iter().take(2) {
        enqueue_live_like(&mut scene, pid, name, *mechanism);
    }
    let batch = scene.tick();
    scene.publish(batch);
    for bump in 1..=2u32 {
        let (_, local, _) = scene.h0.0.borrow().io.scan_input(0);
        scene
            .h0
            .0
            .borrow_mut()
            .io
            .scan_inputs
            .insert(0, (0x1000_0000, local, bump));
        crate::inventory_semantics::bind_semantic_callers_inner(
            &mut scene.scene.coordinator,
            &mut scene.lane,
            None,
        );
        for (name, mechanism) in WORKLOAD_MAIN.iter().take(2) {
            enqueue_live_like(&mut scene, pid, name, *mechanism);
        }
        let batch = scene.tick();
        scene.publish(batch);
    }
    assert_eq!(
        instance_summary(&scene).len(),
        1,
        "mapping-stable bumps keep one instance, got {:?}",
        instance_summary(&scene)
    );
    assert_eq!(
        semantic_rows(&scene).len(),
        1,
        "one instance renders one semantic row, got {:?}",
        semantic_rows(&scene)
    );
    assert_eq!(
        semantic_rows(&scene)[0].1,
        Some(6),
        "all six calls across the bumps join the one instance, got {:?}",
        semantic_rows(&scene)
    );
    let (_, _, state, reason, _, _) = &instance_summary(&scene)[0];
    assert_eq!(
        (state.as_str(), reason.as_str()),
        (InstanceLifecycle::Observed.label(), "-"),
        "the surviving instance stays observed, never retired"
    );
    assert!(
        unrouted_reasons(&scene).is_empty(),
        "bumps shed nothing: {:?}",
        unrouted_reasons(&scene)
    );
}

#[test]
fn same_base_local_bump_mints_and_retires_prior() {
    // The local twin of the global-only continuity test: the process's
    // own epoch moves at the SAME base (an attributed mapping change,
    // e.g. a same-address unload+reload the witness saw). This mints a
    // successor and retires the prior load; the two bursts never join
    // across the reload.
    let mut scene = workload_scene();
    let pid = std::process::id();
    let caller = admit_mapped(&mut scene, pid);
    production_bind(&mut scene, caller, pid, image(7));
    for (name, mechanism) in WORKLOAD_MAIN.iter().take(2) {
        enqueue_live_like(&mut scene, pid, name, *mechanism);
    }
    let batch = scene.tick();
    scene.publish(batch);
    assert_eq!(
        instance_summary(&scene).len(),
        1,
        "one instance before the local move, got {:?}",
        instance_summary(&scene)
    );
    // Same base, new local epoch: the witness attributed a change here.
    let (base, local, global) = scene.h0.0.borrow().io.scan_input(0);
    scene
        .h0
        .0
        .borrow_mut()
        .io
        .scan_inputs
        .insert(0, (base, local + 1, global));
    for (name, mechanism) in WORKLOAD_MAIN.iter().take(2) {
        enqueue_live_like(&mut scene, pid, name, *mechanism);
    }
    discovery_pass(&mut scene);
    let instances = instance_summary(&scene);
    assert_eq!(
        instances.len(),
        2,
        "the local move mints exactly one successor, got {instances:?}"
    );
    assert_eq!(
        (instances[0].2.as_str(), instances[0].3.as_str()),
        (
            InstanceLifecycle::Retired.label(),
            InstanceReason::InstanceRetired.label(),
        ),
        "the prior load retires stating instance_retired, got {instances:?}"
    );
    assert_eq!(
        (instances[1].2.as_str(), instances[1].3.as_str()),
        (InstanceLifecycle::Observed.label(), "-"),
        "the successor stays observed, got {instances:?}"
    );
    let rows = semantic_rows(&scene);
    assert_eq!(
        rows.iter()
            .map(|(_, returns, _, _)| returns.unwrap_or(0))
            .sum::<u64>(),
        4,
        "each burst joins its own load, got {rows:?}"
    );
    assert_eq!(
        rows[0].1,
        Some(2),
        "the retired load keeps its history, got {rows:?}"
    );
    assert_eq!(
        rows[1].1,
        Some(2),
        "the successor joins only the post-move burst, got {rows:?}"
    );
}

#[test]
fn storage_null_move_mints_through_tick() {
    // Q1(b) through the production tick: a global-only advance observed
    // after INSTANCE_COUNT.storage_null moved mints a successor and
    // retires the prior load, even though the mapping and the process's
    // own epoch are unchanged. Fail closed on a possibly unattributed
    // mapping change. The bind runs first with the old inputs, so the
    // mint lands in the tick's own scan.
    let mut scene = workload_scene();
    let pid = std::process::id();
    let caller = admit_mapped(&mut scene, pid);
    production_bind(&mut scene, caller, pid, image(7));
    for (name, mechanism) in WORKLOAD_MAIN.iter().take(2) {
        enqueue_live_like(&mut scene, pid, name, *mechanism);
    }
    let batch = scene.tick();
    scene.publish(batch);
    assert_eq!(
        instance_summary(&scene).len(),
        1,
        "one instance before the storage move, got {:?}",
        instance_summary(&scene)
    );
    crate::inventory_semantics::bind_semantic_callers_inner(
        &mut scene.scene.coordinator,
        &mut scene.lane,
        None,
    );
    // Same base and local epoch, advanced global epoch, moved counter.
    let (base, local, global) = scene.h0.0.borrow().io.scan_input(0);
    scene
        .h0
        .0
        .borrow_mut()
        .io
        .scan_inputs
        .insert(0, (base, local, global + 1));
    scene.h0.0.borrow_mut().io.storage_null += 1;
    for (name, mechanism) in WORKLOAD_MAIN.iter().take(2) {
        enqueue_live_like(&mut scene, pid, name, *mechanism);
    }
    let batch = scene.tick();
    scene.publish(batch);
    let instances = instance_summary(&scene);
    assert_eq!(
        instances.len(),
        2,
        "the storage move mints exactly one successor, got {instances:?}"
    );
    assert_eq!(
        (instances[0].2.as_str(), instances[0].3.as_str()),
        (
            InstanceLifecycle::Retired.label(),
            InstanceReason::InstanceRetired.label(),
        ),
        "the prior load retires stating instance_retired, got {instances:?}"
    );
    assert_eq!(
        (instances[1].2.as_str(), instances[1].3.as_str()),
        (InstanceLifecycle::Observed.label(), "-"),
        "the successor stays observed, got {instances:?}"
    );
    let rows = semantic_rows(&scene);
    assert_eq!(
        rows.iter()
            .map(|(_, returns, _, _)| returns.unwrap_or(0))
            .sum::<u64>(),
        4,
        "each burst joins its own load, got {rows:?}"
    );
    assert_eq!(
        rows[0].1,
        Some(2),
        "the retired load keeps its history, got {rows:?}"
    );
    assert_eq!(
        rows[1].1,
        Some(2),
        "the successor joins only the post-move burst, got {rows:?}"
    );
}

#[test]
fn storage_null_move_mints_through_refresh() {
    // Q1(b) through the bind refresh: the same moved-counter mint, but
    // the discovery pass re-binds first, so the refresh scan observes
    // the advance before the tick collects the post-move burst.
    let mut scene = workload_scene();
    let pid = std::process::id();
    let caller = admit_mapped(&mut scene, pid);
    production_bind(&mut scene, caller, pid, image(7));
    for (name, mechanism) in WORKLOAD_MAIN.iter().take(2) {
        enqueue_live_like(&mut scene, pid, name, *mechanism);
    }
    let batch = scene.tick();
    scene.publish(batch);
    assert_eq!(
        instance_summary(&scene).len(),
        1,
        "one instance before the storage move, got {:?}",
        instance_summary(&scene)
    );
    // Same base and local epoch, advanced global epoch, moved counter.
    let (base, local, global) = scene.h0.0.borrow().io.scan_input(0);
    scene
        .h0
        .0
        .borrow_mut()
        .io
        .scan_inputs
        .insert(0, (base, local, global + 1));
    scene.h0.0.borrow_mut().io.storage_null += 1;
    for (name, mechanism) in WORKLOAD_MAIN.iter().take(2) {
        enqueue_live_like(&mut scene, pid, name, *mechanism);
    }
    discovery_pass(&mut scene);
    let instances = instance_summary(&scene);
    assert_eq!(
        instances.len(),
        2,
        "the storage move mints exactly one successor, got {instances:?}"
    );
    assert_eq!(
        (instances[0].2.as_str(), instances[0].3.as_str()),
        (
            InstanceLifecycle::Retired.label(),
            InstanceReason::InstanceRetired.label(),
        ),
        "the prior load retires stating instance_retired, got {instances:?}"
    );
    assert_eq!(
        (instances[1].2.as_str(), instances[1].3.as_str()),
        (InstanceLifecycle::Observed.label(), "-"),
        "the successor stays observed, got {instances:?}"
    );
    let rows = semantic_rows(&scene);
    assert_eq!(
        rows.iter()
            .map(|(_, returns, _, _)| returns.unwrap_or(0))
            .sum::<u64>(),
        4,
        "each burst joins its own load, got {rows:?}"
    );
    assert_eq!(
        rows[0].1,
        Some(2),
        "the retired load keeps its history, got {rows:?}"
    );
    assert_eq!(
        rows[1].1,
        Some(2),
        "the successor joins only the post-move burst, got {rows:?}"
    );
}

#[test]
fn absence_then_same_base_reload_mints() {
    // A scan that proves the module unmapped breaks continuity: the next
    // scan mints even when the reload lands at the same base with the
    // local epoch unchanged (a global-only reload the witness did not
    // attribute). Without the break this would continue the old ID and
    // join two load lifetimes under one instance.
    let mut scene = workload_scene();
    let pid = std::process::id();
    let caller = admit_mapped(&mut scene, pid);
    production_bind(&mut scene, caller, pid, image(7));
    for (name, mechanism) in WORKLOAD_MAIN.iter().take(2) {
        enqueue_live_like(&mut scene, pid, name, *mechanism);
    }
    let batch = scene.tick();
    scene.publish(batch);
    assert_eq!(
        instance_summary(&scene).len(),
        1,
        "one instance before the absence, got {:?}",
        instance_summary(&scene)
    );
    // The module vanishes mid-run: calls still join the current
    // observation, but the refresh scan proves it unmapped.
    scene.h0.0.borrow_mut().io.absent_files.insert(0);
    for (name, mechanism) in WORKLOAD_MAIN.iter().take(2) {
        enqueue_live_like(&mut scene, pid, name, *mechanism);
    }
    discovery_pass(&mut scene);
    assert_eq!(
        instance_summary(&scene).len(),
        1,
        "the absence alone mints nothing, got {:?}",
        instance_summary(&scene)
    );
    // The reload lands at the same base; only the global epoch moved.
    scene.h0.0.borrow_mut().io.absent_files.remove(&0);
    let (base, local, global) = scene.h0.0.borrow().io.scan_input(0);
    scene
        .h0
        .0
        .borrow_mut()
        .io
        .scan_inputs
        .insert(0, (base, local, global + 1));
    for (name, mechanism) in WORKLOAD_MAIN.iter().take(2) {
        enqueue_live_like(&mut scene, pid, name, *mechanism);
    }
    discovery_pass(&mut scene);
    let instances = instance_summary(&scene);
    assert_eq!(
        instances.len(),
        2,
        "the reload after proven absence mints, got {instances:?}"
    );
    assert_eq!(
        (instances[0].2.as_str(), instances[0].3.as_str()),
        (
            InstanceLifecycle::Retired.label(),
            InstanceReason::InstanceRetired.label(),
        ),
        "the pre-absence load retires stating instance_retired, got {instances:?}"
    );
    assert_eq!(
        (instances[1].2.as_str(), instances[1].3.as_str()),
        (InstanceLifecycle::Observed.label(), "-"),
        "the reloaded mapping stays observed, got {instances:?}"
    );
    let rows = semantic_rows(&scene);
    assert_eq!(
        rows.iter()
            .map(|(_, returns, _, _)| returns.unwrap_or(0))
            .sum::<u64>(),
        6,
        "all three bursts attribute exactly once, got {rows:?}"
    );
    assert_eq!(
        rows[0].1,
        Some(4),
        "the retired load keeps both pre-reload bursts, got {rows:?}"
    );
    assert_eq!(
        rows[1].1,
        Some(2),
        "the successor joins only the post-reload burst, got {rows:?}"
    );
}

#[test]
fn refresh_scan_overrun_with_empty_breaks_continuity() {
    // The bind-refresh twin of the absence reload: a refresh scan that
    // proves the module unmapped breaks continuity even when the scan
    // overruns its slice. The refusal is set aside as a deadline, but
    // the proven absence is recorded from the already-obtained result,
    // so the same-base reload mints instead of reviving the old ID. No
    // burst runs during the racing pass, so no tick-job or
    // joined-refresh scan exists — only the refresh path can record.
    let mut scene = workload_scene();
    let pid = std::process::id();
    let caller = admit_mapped(&mut scene, pid);
    production_bind(&mut scene, caller, pid, image(7));
    for (name, mechanism) in WORKLOAD_MAIN.iter().take(2) {
        enqueue_live_like(&mut scene, pid, name, *mechanism);
    }
    let batch = scene.tick();
    scene.publish(batch);
    assert_eq!(
        instance_summary(&scene).len(),
        1,
        "one instance before the absence, got {:?}",
        instance_summary(&scene)
    );
    // The module vanishes mid-run; the racing pass carries no burst, so
    // the bind rotation's refresh scan is the only scan that runs — and
    // it overruns its slice before proving the module unmapped.
    scene.h0.0.borrow_mut().io.absent_files.insert(0);
    scene.h0.0.borrow_mut().io.refresh_cost = Duration::from_millis(100);
    let scans_before_refresh = scene.h0.0.borrow().io.scan_results.len();
    discovery_pass(&mut scene);
    assert_eq!(
        scene.h0.0.borrow().capture.router().counters().joined,
        2,
        "the racing pass joins nothing new"
    );
    assert_eq!(
        instance_summary(&scene).len(),
        1,
        "the absence alone mints nothing, got {:?}",
        instance_summary(&scene)
    );
    {
        let held = scene.h0.0.borrow();
        let raced = &held.io.scan_results[scans_before_refresh..];
        assert_eq!(
            raced,
            &[Err(ImageQueryRefusal::Empty)],
            "the racing pass ran exactly the overrun refresh scan, got {raced:?}"
        );
    }
    // The reload lands at the same base; only the global epoch moved.
    scene.h0.0.borrow_mut().io.absent_files.remove(&0);
    scene.h0.0.borrow_mut().io.refresh_cost = Duration::ZERO;
    let (base, local, global) = scene.h0.0.borrow().io.scan_input(0);
    scene
        .h0
        .0
        .borrow_mut()
        .io
        .scan_inputs
        .insert(0, (base, local, global + 1));
    for (name, mechanism) in WORKLOAD_MAIN.iter().take(2) {
        enqueue_live_like(&mut scene, pid, name, *mechanism);
    }
    discovery_pass(&mut scene);
    let instances = instance_summary(&scene);
    assert_eq!(
        instances.len(),
        2,
        "the reload after the overrun absence mints, got {instances:?}"
    );
    assert_eq!(
        (instances[0].2.as_str(), instances[0].3.as_str()),
        (
            InstanceLifecycle::Retired.label(),
            InstanceReason::InstanceRetired.label(),
        ),
        "the pre-absence load retires stating instance_retired, got {instances:?}"
    );
    assert_eq!(
        (instances[1].2.as_str(), instances[1].3.as_str()),
        (InstanceLifecycle::Observed.label(), "-"),
        "the reloaded mapping stays observed, got {instances:?}"
    );
    let rows = semantic_rows(&scene);
    assert_eq!(
        rows.iter()
            .map(|(_, returns, _, _)| returns.unwrap_or(0))
            .sum::<u64>(),
        4,
        "both bursts attribute exactly once, got {rows:?}"
    );
    assert_eq!(
        rows[0].1,
        Some(2),
        "the retired load keeps the pre-absence burst, got {rows:?}"
    );
    assert_eq!(
        rows[1].1,
        Some(2),
        "the successor joins only the post-reload burst, got {rows:?}"
    );
}

#[test]
fn empty_scan_at_job_expiry_breaks_continuity() {
    // The tick-job twin of the absence reload: a scan that proves the
    // module unmapped breaks continuity even when the scan-job deadline
    // passes mid-scan. The expiry sheds the waiting burst, but the proven
    // absence is recorded from the already-obtained result, so the
    // same-base reload mints instead of reviving the old ID.
    let mut scene = workload_scene();
    let pid = std::process::id();
    let caller = admit_mapped(&mut scene, pid);
    production_bind(&mut scene, caller, pid, image(7));
    for (name, mechanism) in WORKLOAD_MAIN.iter().take(2) {
        enqueue_live_like(&mut scene, pid, name, *mechanism);
    }
    let batch = scene.tick();
    scene.publish(batch);
    assert_eq!(
        instance_summary(&scene).len(),
        1,
        "one instance before the absence, got {:?}",
        instance_summary(&scene)
    );
    // The next burst needs a fresh observation; its first scan refuses
    // without proving anything, so the job waits with the burst pending.
    let (base, local, global) = scene.h0.0.borrow().io.scan_input(0);
    scene
        .h0
        .0
        .borrow_mut()
        .io
        .scan_inputs
        .insert(0, (base, local, global + 1));
    for (name, mechanism) in WORKLOAD_MAIN.iter().take(2) {
        enqueue_live_like(&mut scene, pid, name, *mechanism);
    }
    scene.h0.0.borrow_mut().io.script.fail_file = Some(0);
    let batch = scene.tick();
    scene.publish(batch);
    scene.h0.0.borrow_mut().io.script.fail_file = None;
    assert_eq!(
        scene.h0.0.borrow().capture.router().counters().joined,
        2,
        "the waiting burst joins nothing before its observation"
    );
    assert_eq!(
        scene.lane.shed_calls_disclosed(),
        0,
        "route-waiting calls shed at the deadline, not before"
    );
    // The deadline passes mid-scan: the job is live when popped, the
    // scan proves the module unmapped, and the expiry sheds the burst.
    scene.h0.0.borrow_mut().io.absent_files.insert(0);
    scene
        .h0
        .0
        .borrow_mut()
        .io
        .script
        .advance_now(Duration::from_millis(1950));
    scene.h0.0.borrow_mut().io.scan_cost = Duration::from_millis(100);
    let scans_before_expiry = scene.h0.0.borrow().io.scan_results.len();
    let batch = scene.tick();
    scene.publish(batch);
    assert_eq!(
        scene.h0.0.borrow().capture.router().counters().joined,
        2,
        "the expired burst joins nothing"
    );
    assert_eq!(
        scene.lane.shed_calls_disclosed(),
        2,
        "the expiry sheds the waiting burst"
    );
    assert_eq!(
        instance_summary(&scene).len(),
        1,
        "the expiry alone mints nothing, got {:?}",
        instance_summary(&scene)
    );
    {
        let held = scene.h0.0.borrow();
        let raced = &held.io.scan_results[scans_before_expiry..];
        assert_eq!(
            raced,
            &[Err(ImageQueryRefusal::Empty)],
            "the expiry tick ran exactly the unmapped scan, got {raced:?}"
        );
    }
    // The reload lands at the same base; only the global epoch moved.
    scene.h0.0.borrow_mut().io.absent_files.remove(&0);
    scene.h0.0.borrow_mut().io.scan_cost = Duration::ZERO;
    for (name, mechanism) in WORKLOAD_MAIN.iter().take(2) {
        enqueue_live_like(&mut scene, pid, name, *mechanism);
    }
    discovery_pass(&mut scene);
    let instances = instance_summary(&scene);
    assert_eq!(
        instances.len(),
        2,
        "the reload after expiry-raced absence mints, got {instances:?}"
    );
    assert_eq!(
        (instances[0].2.as_str(), instances[0].3.as_str()),
        (
            InstanceLifecycle::Retired.label(),
            InstanceReason::InstanceRetired.label(),
        ),
        "the pre-absence load retires stating instance_retired, got {instances:?}"
    );
    assert_eq!(
        (instances[1].2.as_str(), instances[1].3.as_str()),
        (InstanceLifecycle::Observed.label(), "-"),
        "the reloaded mapping stays observed, got {instances:?}"
    );
    let rows = semantic_rows(&scene);
    assert_eq!(
        rows.iter()
            .map(|(_, returns, _, _)| returns.unwrap_or(0))
            .sum::<u64>(),
        4,
        "both joined bursts attribute exactly once, got {rows:?}"
    );
    assert_eq!(
        rows[0].1,
        Some(2),
        "the retired load keeps its own burst, got {rows:?}"
    );
    assert_eq!(
        rows[1].1,
        Some(2),
        "the successor joins only the post-reload burst, got {rows:?}"
    );
}
