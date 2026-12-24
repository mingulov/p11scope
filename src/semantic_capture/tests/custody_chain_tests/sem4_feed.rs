//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! sem-4: post-attach first-burst retention at the production H0 seam.
//!
//! Live shape (system run, process started after the observer): mapped by
//! the next pass, one burst before its first binding pass. The ticks drain
//! the burst with no binding pin, so every call sheds as unobserved and the
//! binding (passes later) finds nothing to join. A task that started after
//! the semantic lane attached has no unobserved earlier calls, so shedding
//! its first burst is not contracted (unlike pre-existing callers under
//! R-34): the pin-less calls must be retained until the binding lands, then
//! join as current calls with no boundary gap. Twin cases pin the contracted
//! shed for pre-attach tasks, the never-join on image mismatch (pid reuse,
//! exec), and the named reason when retention meets the pending budget.

use super::sem1_feed::{
    WORKLOAD_MAIN, admit_mapped, enqueue_live_like, production_bind, semantic_gap_subjects,
    settle_aggregates, workload_scene,
};
use super::*;
use crate::discovery::caller_registry::RegistryGap;
use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
use std::time::Duration;

/// Reasons of the `semantic calls unrouted` gaps published so far.
fn unrouted_reasons(scene: &RealScene) -> Vec<String> {
    semantic_gap_subjects(scene)
        .into_iter()
        .filter(|(subject, _)| subject == "semantic calls unrouted")
        .map(|(_, reason)| reason)
        .collect()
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
        .note_counted_use(caller, &module, 2, first_ns, last_ns, 0);
}

/// (api_returns, historical_only_returns, lossy, [(mechanism, calls)],
/// completed) of the first instance semantic row, if any.
type SemanticRowSummary = (Option<u64>, u64, bool, Vec<(u64, u64)>, u64);

fn semantic_row_summary(scene: &RealScene) -> Option<SemanticRowSummary> {
    let row = scene
        .scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .next()?;
    let semantics = row.semantics.as_ref();
    let mut mechanisms: Vec<(u64, u64)> = semantics
        .map(|state| {
            state
                .mechanisms()
                .iter()
                .map(|(id, stat)| (*id, stat.calls))
                .collect()
        })
        .unwrap_or_default();
    mechanisms.sort_unstable();
    Some((
        row.api_returns,
        row.historical_only_returns,
        row.lossy,
        mechanisms,
        semantics.map(|state| state.completed()).unwrap_or(0),
    ))
}

/// Shape one two-call burst for `pid` without serving H0 a scan target:
/// the records carry the image (as BPF would tag them), then the scripted
/// targets drop before the tick, exactly like a production tick over an
/// unbound caller.
fn burst_without_pin(scene: &mut RealScene, pid: u32, cookie: u64) {
    let pin = std::sync::Arc::new(
        scene
            .scene
            .coordinator
            .adapter()
            .live_pin(pid)
            .unwrap()
            .1
            .try_clone()
            .unwrap(),
    );
    scene
        .h0
        .0
        .borrow_mut()
        .io
        .targets
        .insert(pid, (pin, image(cookie)));
    for (name, mechanism) in WORKLOAD_MAIN.iter().take(2) {
        enqueue_live_like(scene, pid, name, *mechanism);
    }
    scene.h0.0.borrow_mut().io.targets.clear();
}

/// A caller whose task provably started after the scene's H0 was built:
/// the lane-attach stamp is taken at H0 construction, and the sleep
/// separates the child start from it by far more than the tick
/// granularity, so the test never depends on sub-tick timing.
fn spawn_post_attach_child() -> OwnedStoppedChild {
    std::thread::sleep(Duration::from_millis(100));
    OwnedStoppedChild::new()
}

#[test]
fn post_attach_first_burst_joins_without_boundary_gap() {
    let mut scene = workload_scene();
    let child = spawn_post_attach_child();
    let pid = child.id();
    let caller = admit_mapped(&mut scene, pid);
    burst_without_pin(&mut scene, pid, 7);
    let batch = scene.lane.tick(&[]).unwrap();
    scene.publish(batch);
    assert!(
        unrouted_reasons(&scene).is_empty(),
        "post-attach burst is retained for the imminent binding, not shed: {:?}",
        unrouted_reasons(&scene)
    );
    // Physical use is first observed after the drain that retained the
    // burst, as in the live run (counters read later in the pass).
    let first_ns = now_ns() + 1_000_000;
    stage_physical_use(&mut scene, caller, first_ns, first_ns + 1_000);
    production_bind(&mut scene, caller, pid, image(7));
    let batch = scene.tick();
    scene.publish(batch);
    let (api_returns, historical, lossy, mechanisms, completed) =
        semantic_row_summary(&scene).expect("the retained burst registers an instance row");
    assert_eq!(api_returns, Some(2), "both retained calls join as current");
    assert_eq!(
        historical, 0,
        "retained calls are current, never historical"
    );
    assert!(!lossy, "nothing was lost: the whole burst joined");
    assert_eq!(
        mechanisms,
        vec![(0x250, 2)],
        "the joined burst attributes CKM_SHA256"
    );
    assert_eq!(completed, 1, "the digest pair completes one operation");
    assert_eq!(
        scene
            .scene
            .coordinator
            .registry()
            .instance_semantic_occupied(),
        1,
        "the joined burst materializes semantic state"
    );
    assert!(
        boundary_gaps(&scene).is_empty(),
        "a fully joined post-attach burst leaves no boundary gap: {:?}",
        boundary_gaps(&scene)
    );
}

#[test]
fn pre_attach_first_burst_still_sheds_with_boundary_gap() {
    let mut scene = workload_scene();
    // The test runner started long before the lane: R-34 contracted shed.
    let pid = std::process::id();
    let caller = admit_mapped(&mut scene, pid);
    burst_without_pin(&mut scene, pid, 7);
    let batch = scene.lane.tick(&[]).unwrap();
    scene.publish(batch);
    // Settle: accumulated sheds disclose before the row assertion.
    settle_aggregates(&mut scene);
    assert_eq!(
        unrouted_reasons(&scene),
        vec!["2 calls shed without a route (unobserved=2) with 0 bindings".to_string()],
        "pre-attach pin-less calls shed immediately"
    );
    // Physical use predates the binding, as in the live run.
    let first_ns = now_ns().saturating_sub(1_000_000);
    stage_physical_use(&mut scene, caller, first_ns, first_ns + 1_000);
    production_bind(&mut scene, caller, pid, image(7));
    let batch = scene.tick();
    scene.publish(batch);
    let gaps = boundary_gaps(&scene);
    assert_eq!(gaps.len(), 1, "the shed burst keeps its boundary gap");
    assert_eq!(gaps[0].caller, Some(caller));
    assert_eq!(
        gaps[0].subject,
        "physical provider use preceded first observed semantic registration"
    );
    let (api_returns, _, _, mechanisms, _) =
        semantic_row_summary(&scene).expect("the binding still registers an instance row");
    assert_eq!(api_returns, None, "shed calls never return");
    assert!(mechanisms.is_empty(), "shed calls attribute nothing");
    assert_eq!(
        scene
            .scene
            .coordinator
            .registry()
            .instance_semantic_occupied(),
        0,
        "shed calls materialize nothing"
    );
}

#[test]
fn bound_caller_with_other_cookie_never_joins_retained_calls() {
    let mut scene = workload_scene();
    let child = spawn_post_attach_child();
    let pid = child.id();
    let caller = admit_mapped(&mut scene, pid);
    // The burst is retained under cookie 7 ...
    burst_without_pin(&mut scene, pid, 7);
    let batch = scene.lane.tick(&[]).unwrap();
    scene.publish(batch);
    // ... but the binding proves another task (pid reuse mints a new
    // cookie), so the retained calls must never join it.
    production_bind(&mut scene, caller, pid, image(9));
    let batch = scene.tick();
    scene.publish(batch);
    let (api_returns, _, _, mechanisms, _) =
        semantic_row_summary(&scene).expect("the binding still registers an instance row");
    assert_eq!(api_returns, None, "another task's calls never join");
    assert!(
        mechanisms.is_empty(),
        "another task's calls attribute nothing"
    );
    assert!(
        unrouted_reasons(&scene).is_empty(),
        "mismatched retained calls stay held, never shed as unobserved: {:?}",
        unrouted_reasons(&scene)
    );
}

#[test]
fn bound_caller_with_newer_exec_never_joins_retained_calls() {
    let mut scene = workload_scene();
    let child = spawn_post_attach_child();
    let pid = child.id();
    let caller = admit_mapped(&mut scene, pid);
    // The burst is retained under (cookie 7, exec 1) ...
    burst_without_pin(&mut scene, pid, 7);
    let batch = scene.lane.tick(&[]).unwrap();
    scene.publish(batch);
    // ... but the binding proves a later exec of the task, so the
    // pre-exec calls must never join it.
    let newer = ImageIdentity {
        task_cookie: 7,
        exec_id: 2,
    };
    production_bind(&mut scene, caller, pid, newer);
    let batch = scene.tick();
    scene.publish(batch);
    let (api_returns, _, _, mechanisms, _) =
        semantic_row_summary(&scene).expect("the binding still registers an instance row");
    assert_eq!(api_returns, None, "pre-exec calls never join the new exec");
    assert!(mechanisms.is_empty(), "pre-exec calls attribute nothing");
    assert!(
        unrouted_reasons(&scene).is_empty(),
        "mismatched retained calls stay held, never shed as unobserved: {:?}",
        unrouted_reasons(&scene)
    );
}

#[test]
fn retention_overflow_sheds_with_named_capacity_reason() {
    let mut scene = workload_scene();
    let child = spawn_post_attach_child();
    let pid = child.id();
    let _caller = admit_mapped(&mut scene, pid);
    // More retained records than the pending-join budget holds: the
    // first tick fills it, the second tick's record must shed named.
    let pin = std::sync::Arc::new(
        scene
            .scene
            .coordinator
            .adapter()
            .live_pin(pid)
            .unwrap()
            .1
            .try_clone()
            .unwrap(),
    );
    scene
        .h0
        .0
        .borrow_mut()
        .io
        .targets
        .insert(pid, (pin, image(7)));
    for _ in 0..1025 {
        enqueue_live_like(&mut scene, pid, "C_SignInit", 0x251);
    }
    scene.h0.0.borrow_mut().io.targets.clear();
    let batch = scene.lane.tick(&[]).unwrap();
    scene.publish(batch);
    let batch = scene.lane.tick(&[]).unwrap();
    scene.publish(batch);
    // Settle: accumulated sheds disclose before the row assertion.
    settle_aggregates(&mut scene);
    assert_eq!(
        unrouted_reasons(&scene),
        vec!["1 calls shed without a route (pending_capacity=1) with 0 bindings".to_string()],
        "retention past the pending budget sheds named and counted"
    );
    assert_eq!(
        scene.lane.shed_calls_disclosed(),
        1,
        "exactly the over-budget call is disclosed shed"
    );
}

#[test]
fn withheld_edge_with_claimed_children_names_the_children() {
    use crate::inventory_present::{Presentation, render_snapshot_with_verbosity};
    // Bind first so the burst joins without retention (post-registration
    // calls join on the contracted path): the edge keeps no per-edge
    // state while its instance child holds mechanism claims, the live
    // shape where the edge label must not deny the observed feed.
    let mut scene = workload_scene();
    let pid = std::process::id();
    let caller = admit_mapped(&mut scene, pid);
    production_bind(&mut scene, caller, pid, image(7));
    for (name, mechanism) in WORKLOAD_MAIN.iter().take(2) {
        enqueue_live_like(&mut scene, pid, name, *mechanism);
    }
    let batch = scene.tick();
    scene.publish(batch);
    let (_, _, _, mechanisms, _) =
        semantic_row_summary(&scene).expect("the bound burst registers an instance row");
    assert_eq!(
        mechanisms,
        vec![(0x250, 2)],
        "the fixture holds mechanism claims in its instance child"
    );
    let presentation = Presentation::capture(&scene.scene.coordinator, "system", 0, now_ns(), 2);
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    let module = scene
        .scene
        .coordinator
        .registry()
        .module_id_for(&scene.modules[0].0)
        .unwrap();
    let edge_line = snapshot
        .lines()
        .find(|line| line.starts_with(&format!("edge {} -> {}", caller.label(), module.label())))
        .unwrap_or_else(|| panic!("no edge line for the fixture pair:\n{snapshot}"));
    assert!(
        edge_line.contains("unknown (per-edge summary withheld; see semantic children)"),
        "the edge label points at the claimed children: {edge_line}"
    );
    assert!(
        snapshot
            .lines()
            .any(|line| { line.starts_with("  instance ") && line.contains("observed") }),
        "the instance child line shows the observed feed:\n{snapshot}"
    );
}

#[test]
fn successor_binding_at_horizon_sheds_never_bound_exec() {
    // A (7,1) burst retained before the bind still sheds at its own
    // horizon after (7,2) binds: the horizon exemption covers the exact
    // bound exec only, never a never-bound historical exec behind a
    // successor binding.
    let mut scene = workload_scene();
    let child = spawn_post_attach_child();
    let pid = child.id();
    let caller = admit_mapped(&mut scene, pid);
    // The burst is retained under (cookie 7, exec 1) ...
    burst_without_pin(&mut scene, pid, 7);
    let batch = scene.lane.tick(&[]).unwrap();
    scene.publish(batch);
    assert!(
        unrouted_reasons(&scene).is_empty(),
        "the pre-bind burst waits inside the horizon: {:?}",
        unrouted_reasons(&scene)
    );
    // ... then the binding proves a later exec of the task.
    let newer = ImageIdentity {
        task_cookie: 7,
        exec_id: 2,
    };
    production_bind(&mut scene, caller, pid, newer);
    let batch = scene.tick();
    scene.publish(batch);
    assert!(
        unrouted_reasons(&scene).is_empty(),
        "mismatched retained calls stay held before the horizon: {:?}",
        unrouted_reasons(&scene)
    );
    {
        let h0 = scene.h0.0.borrow();
        assert_eq!(
            h0.capture.retention.retained.len(),
            1,
            "only the drained image holds a marker"
        );
        assert!(
            h0.capture.retention.retained.contains_key(&(7, 1)),
            "the drained (7,1) holds its marker before the horizon"
        );
        let binding = h0
            .capture
            .tasks
            .bindings
            .get(&7)
            .expect("binding installed");
        assert!(
            binding.current && binding.image == newer,
            "the cookie binds the successor exec"
        );
    }
    // Past the horizon the never-bound exec sheds mid-run as Unobserved.
    scene
        .h0
        .0
        .borrow_mut()
        .io
        .script
        .advance_now(Duration::from_secs(31));
    let batch = scene.tick();
    scene.publish(batch);
    // Settle: accumulated sheds disclose before the row assertion.
    settle_aggregates(&mut scene);
    assert_eq!(
        unrouted_reasons(&scene),
        vec!["2 calls shed without a route (unobserved=2) with 1 bindings".to_string()],
        "the never-bound exec sheds at its own horizon despite the successor binding"
    );
    assert_eq!(
        scene.h0.0.borrow().capture.router().pending_len(),
        0,
        "the horizon expiry frees the pending budget mid-run"
    );
    assert!(
        !scene
            .h0
            .0
            .borrow()
            .capture
            .retention
            .retained
            .contains_key(&(7, 1)),
        "the shed exec leaves the retained membership"
    );
    // Stop stays finite and the full account reconciles.
    let joined = scene.h0.0.borrow().capture.router().counters().joined;
    let finish = scene.h0.finish(scene.lane.domain());
    scene.publish(finish);
    let shed = scene.lane.shed_calls_disclosed();
    assert_eq!(
        joined + shed,
        2,
        "joined + shed still equals the physical calls at stop"
    );
}

#[test]
fn repeated_exec_transitions_drop_historical_markers() {
    // H0-only marker-lifecycle regression: repeated exec transitions drop
    // their historical `retained` markers at the next prune. No
    // coordinator admission, no CallerId, no publish: the pin comes from
    // `PidPin::open` on a held post-attach child, transitions run through
    // `capture.refresh_with`, drains through `capture.tick_with`. (The
    // coordinator seam cannot express this churn: admission history
    // requires the same full image per caller, so a successor bind for an
    // admitted caller is refused; H0's `accept_scan` is the legal churn
    // seam.)
    use std::sync::Arc;
    let mut scene = workload_scene();
    let child = spawn_post_attach_child();
    let pid = child.id();
    let pin = Arc::new(crate::process::PidPin::open(pid).expect("pin the live child"));
    let slot = scene.h0.0.borrow().io.slot(0, "C_SignInit");
    let mut shed: u64 = 0;
    let mut joined: u64 = scene.h0.0.borrow().capture.router().counters().joined;
    for k in 1u64..=8 {
        let image = ImageIdentity {
            task_cookie: 7,
            exec_id: k,
        };
        // (a) bump the file-0 local epoch before the burst.
        {
            let mut h0 = scene.h0.0.borrow_mut();
            let (base, local, global) = h0.io.scan_input(0);
            h0.io.scan_inputs.insert(0, (base, local + 1, global));
        }
        // (b) burst pin-less, tick, assert HELD.
        {
            let mut h0 = scene.h0.0.borrow_mut();
            h0.io.targets.insert(pid, (pin.clone(), image));
        }
        for (name, mechanism) in WORKLOAD_MAIN.iter().take(2) {
            enqueue_live_like(&mut scene, pid, name, *mechanism);
        }
        let burst_tick = {
            let mut h0 = scene.h0.0.borrow_mut();
            h0.io.targets.remove(&pid);
            let HeldH0 { capture, io, .. } = &mut *h0;
            capture.tick_with(io).unwrap()
        };
        shed += burst_tick
            .calls()
            .filter(|call| matches!(call.route(), Route::Unknown(_)))
            .count() as u64;
        {
            let h0 = scene.h0.0.borrow();
            assert_eq!(
                h0.capture.router().pending_len(),
                2,
                "k={k}: burst HELD as pending"
            );
            assert_eq!(
                h0.capture.work.awaiting.len(),
                2,
                "k={k}: burst HELD in awaiting"
            );
            assert!(
                h0.capture.retention.retained.contains_key(&(7, k)),
                "k={k}: marker present"
            );
        }
        let stamp = scene
            .h0
            .0
            .borrow()
            .capture
            .retained_registration_ns(image)
            .unwrap();
        // (c) refresh the SAME image, assert the 2 JOIN.
        let same = {
            let mut h0 = scene.h0.0.borrow_mut();
            h0.io.targets.insert(pid, (pin.clone(), image));
            let HeldH0 { capture, io, .. } = &mut *h0;
            capture.refresh_with(io, pin.clone(), slot).unwrap()
        };
        assert!(
            same.scan_refusals.is_empty(),
            "k={k}: same-image refresh accepted"
        );
        shed += same
            .calls()
            .filter(|call| matches!(call.route(), Route::Unknown(_)))
            .count() as u64;
        {
            let h0 = scene.h0.0.borrow();
            let now_joined = h0.capture.router().counters().joined;
            assert_eq!(now_joined, joined + 2, "k={k}: the 2 JOIN");
            joined = now_joined;
            assert_eq!(
                h0.capture.router().pending_len(),
                0,
                "k={k}: pending drained"
            );
            assert!(
                h0.capture.work.awaiting.is_empty(),
                "k={k}: awaiting drained"
            );
            assert_eq!(
                h0.capture.retained_registration_ns(image),
                Some(stamp),
                "k={k}: drain stamp preserved"
            );
            let binding = h0
                .capture
                .tasks
                .bindings
                .get(&7)
                .expect("binding installed");
            assert!(
                binding.current && binding.image == image,
                "k={k}: bound to the burst image"
            );
        }
        assert_eq!(shed, 0, "k={k}: zero shed through the join");
        // (d) refresh the NEXT image (transition), tick (prune), assert membership.
        let next = ImageIdentity {
            task_cookie: 7,
            exec_id: k + 1,
        };
        let trans = {
            let mut h0 = scene.h0.0.borrow_mut();
            h0.io.targets.insert(pid, (pin.clone(), next));
            let HeldH0 { capture, io, .. } = &mut *h0;
            capture.refresh_with(io, pin.clone(), slot).unwrap()
        };
        assert!(
            trans.scan_refusals.is_empty(),
            "k={k}: successor refresh accepted"
        );
        shed += trans
            .calls()
            .filter(|call| matches!(call.route(), Route::Unknown(_)))
            .count() as u64;
        {
            let h0 = scene.h0.0.borrow();
            let binding = h0.capture.tasks.bindings.get(&7).expect("binding present");
            assert!(
                binding.current && binding.image == next,
                "k={k}: transition installed"
            );
        }
        let prune_tick = {
            let mut h0 = scene.h0.0.borrow_mut();
            let HeldH0 { capture, io, .. } = &mut *h0;
            capture.tick_with(io).unwrap()
        };
        shed += prune_tick
            .calls()
            .filter(|call| matches!(call.route(), Route::Unknown(_)))
            .count() as u64;
        {
            let h0 = scene.h0.0.borrow();
            let awaited: std::collections::BTreeSet<(u64, u64)> = h0
                .capture
                .work
                .awaiting
                .values()
                .map(|waiting| {
                    let held = waiting.record.base.event.image;
                    (held.task_cookie, held.exec_id)
                })
                .collect();
            eprintln!(
                "k={k}: retained={} awaited={} shed={shed}",
                h0.capture.retention.retained.len(),
                awaited.len()
            );
            assert!(
                h0.capture.retention.retained.len() <= awaited.len() + 1,
                "k={k}: retained {} <= awaited {} + 1",
                h0.capture.retention.retained.len(),
                awaited.len()
            );
        }
    }
    // Final: horizon advance, stop-line identity.
    {
        let mut h0 = scene.h0.0.borrow_mut();
        h0.io.script.advance_now(Duration::from_secs(31));
        let HeldH0 { capture, io, .. } = &mut *h0;
        let horizon_tick = capture.tick_with(io).unwrap();
        shed += horizon_tick
            .calls()
            .filter(|call| matches!(call.route(), Route::Unknown(_)))
            .count() as u64;
        assert_eq!(h0.capture.router().pending_len(), 0);
        assert!(h0.capture.work.awaiting.is_empty());
    }
    assert_eq!(joined, 16, "all 8 bursts joined");
    assert_eq!(shed, 0, "zero shed overall");
    let stop = scene.h0.0.borrow_mut().capture.stop();
    shed += stop
        .calls()
        .filter(|call| matches!(call.route(), Route::Unknown(_)))
        .count() as u64;
    assert_eq!(shed, 0, "stop adds no shed");
    assert!(
        scene.h0.0.borrow().capture.retention.retained.is_empty(),
        "no stranded markers"
    );
}

/// The line at the end names as joined what the rows count. Calls the report
/// refuses after the lane handed them over stand beside it.
#[test]
fn the_stop_line_counts_what_the_rows_count() {
    let mut scene = workload_scene();
    let child = spawn_post_attach_child();
    let pid = child.id();
    let caller = admit_mapped(&mut scene, pid);
    production_bind(&mut scene, caller, pid, image(7));
    let burst = |scene: &mut RealScene, calls: u64| {
        for _ in 0..calls {
            enqueue_live_like(scene, pid, "C_SignInit", 0x251);
        }
        let batch = scene.tick();
        scene.publish(batch);
    };
    burst(&mut scene, 3);
    let adapter = scene.scene.coordinator.adapter_mut();
    adapter.mark_leader_exit_pending(caller, Some(0));
    burst(&mut scene, 2);

    settle_aggregates(&mut scene);
    let (rows, ..) = semantic_row_summary(&scene).unwrap();
    assert_eq!(rows, Some(3));
    let gaps = scene.scene.coordinator.registry().settled_gaps_for_test();
    let refused = gaps
        .iter()
        .filter(|gap| gap.subject == "semantic input refused");
    assert_ne!(refused.count(), 0, "{gaps:?}");
    let handed_over = crate::inventory_semantics::ScriptedStopCounts {
        refusal_counts: [0; 12],
        collected_calls: 5,
        joined_calls: 5,
        scan_refusals: 0,
        overflow_refusals: 0,
    };
    scene
        .lane
        .set_scripted_stop_counts_for_test(Some(handed_over));
    let lines = crate::inventory::semantic_stop_lines_for_test(
        &mut scene.lane,
        &mut scene.scene.coordinator,
    );
    let line = &lines[0];
    assert!(line.contains("collected 5, joined 3, shed 0,"), "{line}");
    assert!(line.ends_with("calls not accepted 2"), "{line}");
}

/// The process changes its program after its caller was found and before the
/// first scan binds it. No call of another program goes to the old name, also
/// where both files have one name. A process that is back at its first program,
/// or that never left it, keeps its calls.
#[test]
fn the_first_binding_needs_the_program_the_caller_is_named_after() {
    use crate::discovery::caller_registry::REFUSED_FOLDER;
    let dir = tempfile::tempdir().unwrap();
    let program = |folder: &str| {
        let path = dir.path().join(folder).join("app");
        std::fs::create_dir(path.parent().unwrap()).unwrap();
        std::fs::copy("/bin/sh", &path).unwrap();
        path.display().to_string()
    };
    let (a, b) = (program("a"), program("b"));
    let wait = "read go";
    let courses = [
        (wait.to_string(), Some(&a), Some(1)),
        (format!("{wait}; exec {b} -c '{wait}'"), Some(&b), None),
        (
            format!("{wait}; exec {b} -c 'exec {a} -c \"{wait}\"'"),
            Some(&a),
            Some(1),
        ),
        (format!("{wait}; exec {b} -c 'exit'"), None, None),
    ];
    // Root cannot read a program on a user's own FUSE mount: here none, both,
    // only the first, only the second.
    let refused = [None, Some(""), Some("a"), Some("b")];
    for (refused, (course, last, counted)) in refused
        .into_iter()
        .flat_map(|refused| courses.iter().map(move |course| (refused, course)))
    {
        REFUSED_FOLDER.set(refused.map(|folder| dir.path().join(folder)));
        let mut scene = workload_scene();
        std::thread::sleep(Duration::from_millis(100));
        let mut child = std::process::Command::new(&a)
            .args(["-c", course])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let pid = child.id();
        // The whole argument list names one step: no other step of a course
        // has it. The program is read after it: a process that shows these
        // arguments runs that program already. Read the other way round, the
        // program before an `exec` can meet the arguments after it.
        let settle = |program: Option<&String>, script: &str| {
            let arguments = program.map(|program| format!("{program}\0-c\0{script}\0"));
            let wanted = (
                arguments.unwrap_or_default(),
                program.map(std::path::PathBuf::from),
            );
            let state = || {
                let line = std::fs::read_to_string(format!("/proc/{pid}/cmdline"));
                let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok();
                (line.unwrap_or_default(), exe)
            };
            for _ in 0..2_000 {
                if state() == wanted {
                    return;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            panic!("{course}: {:?} instead of {wanted:?}", state());
        };
        settle(Some(&a), course);
        let caller = admit_mapped(&mut scene, pid);
        if course != wait {
            std::io::Write::write_all(child.stdin.as_mut().unwrap(), b"go\n").unwrap();
            settle(*last, wait);
        }

        let coordinator = &mut scene.scene.coordinator;
        let pin = coordinator.adapter().shared_semantic_custody(caller);
        let now = ImageIdentity {
            task_cookie: 7,
            exec_id: 2,
        };
        let target = (pin.unwrap(), now);
        scene.h0.0.borrow_mut().io.targets.insert(pid, target);
        crate::inventory_semantics::bind_semantic_callers_inner(coordinator, &mut scene.lane, None);
        let bound = coordinator.semantic_bindings().get(caller).is_some();
        enqueue_live_like(&mut scene, pid, "C_SignInit", 0x251);
        let batch = scene.tick();
        scene.publish(batch);
        settle_aggregates(&mut scene);
        let _ = child.kill();
        child.wait().unwrap();
        assert_eq!(bound, counted.is_some(), "{course}");
        let rows = semantic_row_summary(&scene).and_then(|row| row.0);
        assert_eq!(rows, *counted, "{course}");

        let hidden = matches!(refused, Some("" | "a"));
        let coordinator = &scene.scene.coordinator;
        let record = coordinator.adapter().record(caller).unwrap();
        assert_eq!(record.shown_exe().is_none(), hidden, "{refused:?}");
        let report = crate::inventory::render_json(coordinator, "--system", 0, 1, 1).to_string();
        assert_eq!(!report.contains(&a), hidden, "{refused:?} {course}");
        if refused.is_some() {
            assert!(!report.contains(&b), "{refused:?} {course}");
        }
    }
    REFUSED_FOLDER.set(None);
}
