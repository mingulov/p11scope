
/// Mechanism twin for a skipped arm phase (seam-skipped arms, then a
/// closed tick): a live provider-owning view's export attach retries
/// via the typed deferred re-arm instead of filing a stale no-context
/// gap. Tick 1 admits with arms skipped by the seam (no gap, mark
/// stamped); tick 2 replays a closed tick after clearing the mark (no
/// gap, mark re-stamped); tick 3 runs open and consumes the mark,
/// arms, and attaches.
#[test]
fn skipped_arm_ticks_retry_newcomer_export_attach_without_a_stale_gap() {
    let mut engine = Engine::empty();
    let dir = tempfile::tempdir().expect("a scope directory");
    engine.inputs.scope = crate::scope::cgroup(dir.path()).expect("open scope directory");
    engine.turnover.max_scan_pids = 1024;
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    let mut session = ScriptedSession::with_records([], 0);
    let holder = b1_softhsm_holder();
    std::fs::write(
        dir.path().join("cgroup.procs"),
        format!("{}\n", holder.pid()),
    )
    .expect("a cgroup.procs");
    // Tick 1: admit with the arm phase skipped by the seam, retrying
    // until the holder owns provider exports: the first scans can race
    // holder startup (mapping-changed skips).
    engine.tick.skip_tick_arm_for_test = true;
    for _ in 0..6 {
        engine.request_refresh(holder.pid(), crate::attach::monotonic_ns());
        refresh_inventory_with(&mut engine, &mut session);
        let settled = engine.view_table.views.iter().any(|view| {
            view.pid() == holder.pid()
                && engine.publish.modules.iter().any(|module| {
                    module.scanned.view == view.id() && !module.scanned.exports.is_empty()
                })
        });
        if settled {
            break;
        }
    }
    engine.tick.skip_tick_arm_for_test = false;
    let view = engine
        .view_table.views
        .iter()
        .find(|view| view.pid() == holder.pid())
        .map(|view| view.id())
        .expect("premise: tick 1 admitted the holder");
    assert!(
        engine
            .publish.modules
            .iter()
            .any(|module| module.scanned.view == view && !module.scanned.exports.is_empty()),
        "premise: the holder scan owns provider exports"
    );
    assert!(
        engine.loader_registry.ids_for_view(view).is_empty(),
        "premise: the skipped arms bound no context"
    );
    assert!(
        !engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live export hook"),
        "no stale export gap for the skipped arm: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine
            .refresh_queue
            .get(&holder.pid())
            .is_some_and(|request| request.deferred_rearm == Some(view)),
        "the skipped arm owes its typed mark"
    );
    // Tick 2: the closed production tick, replayed after clearing the
    // seam's mark so only this tick's stamping can retry it.
    engine
        .refresh_queue
        .get_mut(&holder.pid())
        .expect("a queued refresh")
        .deferred_rearm = None;
    let mut collect: Box<DiscoveryCollector<'_>> = Box::new(Engine::collect_discovery_records);
    let mut tick_now = crate::attach::monotonic_ns;
    engine
        .refresh_inventory(
            &mut session,
            &mut false,
            &mut Vec::new(),
            &mut PendingViewRetirements::new(),
            &mut *collect,
            &mut PauseClosure::new(false),
            &mut tick_now,
        )
        .expect("the closed tick runs");
    assert!(
        !engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live export hook"),
        "no stale export gap on the closed tick: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine
            .refresh_queue
            .get(&holder.pid())
            .is_some_and(|request| request.deferred_rearm == Some(view)),
        "the closed tick re-stamps the skipped arm's mark"
    );
    // Tick 3 runs open and consumes the mark, arms, and attaches:
    // still no export gap.
    refresh_inventory_with(&mut engine, &mut session);
    assert!(
        !engine.loader_registry.ids_for_view(view).is_empty(),
        "the open tick armed the newcomer"
    );
    assert!(
        !engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live export hook"),
        "the re-arm attached with no gap: {:?}",
        engine.publish.counters.object_skips
    );
    holder.close();
}

/// Open-tick twin of the attempted-arm rule: arms ran (no skip), the
/// arm failed ordinarily, and the export attach files instead of
/// retrying — stamping on open ticks would mark this view and hide
/// the gap, so the tick gates stamping on the skipped arm phase.
#[test]
fn open_tick_attempted_arm_keeps_its_gap_without_a_mark() {
    let mut engine = Engine::empty();
    let dir = tempfile::tempdir().expect("a scope directory");
    engine.inputs.scope = crate::scope::cgroup(dir.path()).expect("open scope directory");
    engine.turnover.max_scan_pids = 1024;
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    let mut session = ScriptedSession::with_records([], 0);
    let holder = b1_softhsm_holder();
    std::fs::write(
        dir.path().join("cgroup.procs"),
        format!("{}\n", holder.pid()),
    )
    .expect("a cgroup.procs");
    // Admit with retries: the first scans can race holder startup
    // (mapping-changed skips), so loop under skipped arms until the
    // holder owns provider modules. Skipped arms stamp retries, never
    // filings, so the asserted open tick below starts clean.
    engine.tick.skip_tick_arm_for_test = true;
    for _ in 0..6 {
        engine.request_refresh(holder.pid(), crate::attach::monotonic_ns());
        refresh_inventory_with(&mut engine, &mut session);
        let settled = engine.view_table.views.iter().any(|view| {
            view.pid() == holder.pid()
                && engine.publish.modules.iter().any(|module| {
                    module.scanned.view == view.id() && !module.scanned.exports.is_empty()
                })
        });
        if settled {
            break;
        }
    }
    engine.tick.skip_tick_arm_for_test = false;
    let view = engine
        .view_table.views
        .iter()
        .find(|view| view.pid() == holder.pid())
        .map(|view| view.id())
        .expect("premise: the holder settled with provider modules");
    assert!(
        engine
            .publish.modules
            .iter()
            .any(|module| { module.scanned.view == view && !module.scanned.exports.is_empty() }),
        "premise: admission outlasted holder startup"
    );
    assert!(
        engine.loader_registry.ids_for_view(view).is_empty(),
        "premise: skipped arms bound no context"
    );
    engine.loader.fail_next_loader_locate_for_test = true;
    refresh_inventory_with(&mut engine, &mut session);
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live export hook"
                && skip.reason == "a refreshed provider had no unique attached loader context"),
        "an attempted arm files on open ticks: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine
            .refresh_queue
            .get(&holder.pid())
            .is_none_or(|request| request.deferred_rearm != Some(view)),
        "no mark when arms ran"
    );
    assert!(
        engine.getter.startup_arms_attempted.contains(&view),
        "nested-tick presentations join the typed attempt set"
    );
    holder.close();
}

/// Tick stride deferral mirrors H-1: with the stride forced to one on
/// a closed tick, two of three admitted views defer past export attach
/// with refreshes queued and no marks, so nothing files; the next open
/// tick arms and attaches all three with no gap.
#[test]
fn closed_tick_stride_deferral_resumes_without_loss() {
    let mut engine = Engine::empty();
    let dir = tempfile::tempdir().expect("a scope directory");
    engine.inputs.scope = crate::scope::cgroup(dir.path()).expect("open scope directory");
    engine.turnover.max_scan_pids = 1024;
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    let mut session = ScriptedSession::with_records([], 0);
    let holders = [
        b1_softhsm_holder(),
        b1_softhsm_holder(),
        b1_softhsm_holder(),
    ];
    let listing: String = holders
        .iter()
        .map(|holder| format!("{}\n", holder.pid()))
        .collect();
    std::fs::write(dir.path().join("cgroup.procs"), listing).expect("a cgroup.procs");
    engine.tick.skip_tick_arm_for_test = true;
    let pids: Vec<u32> = holders.iter().map(|holder| holder.pid()).collect();
    // Admit with retries: the first scans can race holder startup, and
    // every holder must own provider exports (hence a stamped mark and
    // a queued refresh) before the closed tick below.
    for _ in 0..6 {
        for pid in &pids {
            engine.request_refresh(*pid, crate::attach::monotonic_ns());
        }
        refresh_inventory_with(&mut engine, &mut session);
        let settled = pids.iter().all(|pid| {
            engine.view_table.views.iter().any(|view| {
                view.pid() == *pid
                    && engine.publish.modules.iter().any(|module| {
                        module.scanned.view == view.id() && !module.scanned.exports.is_empty()
                    })
            })
        });
        if settled {
            break;
        }
    }
    engine.tick.skip_tick_arm_for_test = false;
    assert_eq!(engine.view_table.views.len(), 3, "premise: all three admitted");
    for pid in &pids {
        engine
            .refresh_queue
            .get_mut(pid)
            .expect("a queued refresh")
            .deferred_rearm = None;
    }
    // Closed tick with the stride forced to one: exactly one view stamps.
    engine.getter.stamp_stride_for_test = Some(1);
    let mut collect: Box<DiscoveryCollector<'_>> = Box::new(Engine::collect_discovery_records);
    let mut tick_now = crate::attach::monotonic_ns;
    engine
        .refresh_inventory(
            &mut session,
            &mut false,
            &mut Vec::new(),
            &mut PendingViewRetirements::new(),
            &mut *collect,
            &mut PauseClosure::new(false),
            &mut tick_now,
        )
        .expect("the closed tick runs");
    let marked = pids
        .iter()
        .filter(|pid| {
            engine
                .refresh_queue
                .get(pid)
                .is_some_and(|request| request.deferred_rearm.is_some())
        })
        .count();
    assert_eq!(marked, 1, "exactly one view stamps under the forced stride");
    for pid in &pids {
        assert!(
            engine.refresh_queue.get(pid).is_some(),
            "every view stays re-driven"
        );
    }
    assert!(
        !engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live export hook"),
        "deferral files nothing: {:?}",
        engine.publish.counters.object_skips
    );
    // The next open tick arms and attaches all three with no gap.
    engine.getter.stamp_stride_for_test = None;
    refresh_inventory_with(&mut engine, &mut session);
    for pid in &pids {
        let view = engine
            .view_table.views
            .iter()
            .find(|view| view.pid() == *pid)
            .map(|view| view.id())
            .expect("the view survives");
        assert!(
            !engine.loader_registry.ids_for_view(view).is_empty(),
            "the open tick armed every view"
        );
    }
    assert!(
        !engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live export hook"),
        "the re-arm attached with no gap: {:?}",
        engine.publish.counters.object_skips
    );
    for holder in holders {
        holder.close();
    }
}
