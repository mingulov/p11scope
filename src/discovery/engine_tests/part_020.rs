
/// Control twin: a pressure-selected user process still admits. The
/// kthread exclusion must not swallow selected user service: the
/// fixture positively identifies the test process as a user process
/// (flags word without PF_KTHREAD), and the selected transaction
/// serves it. Green before and after the filter.
#[test]
fn selected_user_process_still_admits() {
    let self_pid = std::process::id();
    let proc = tempfile::tempdir().expect("a proc fixture");
    let dir = proc.path().join(self_pid.to_string());
    std::fs::create_dir(&dir).expect("a pid dir");
    std::fs::write(
        dir.join("stat"),
        format!("{self_pid} (test) S 0 0 0 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 0 0"),
    )
    .expect("a user stat");
    let (mut engine, _scope) = engine_over_cgroup_naming(&[self_pid]);
    engine.turnover.max_scan_pids = 1024;
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    engine.inputs.proc_root = proc.path().to_path_buf();
    assert!(
        engine.request_refresh(self_pid, None),
        "the user request queues"
    );
    let serial = engine
        .refresh_queue
        .get(&self_pid)
        .expect("the queued request")
        .serial;
    engine.pressure.pressure_selected = Some(PressureSelection {
        pid: self_pid,
        serial,
    });
    refresh_inventory_once(&mut engine);
    assert!(
        engine.view_table.views.iter().any(|view| view.pid() == self_pid),
        "a selected user process still admits: {:?}",
        engine
            .view_table.views
            .iter()
            .map(|view| view.pid())
            .collect::<Vec<_>>()
    );
}

/// Task 9.2-fix5 item A. A `--cgroup` capture re-enumerates its members
/// every tick, and a workload that forks one short-lived subprocess per
/// unit of work leaves some of them gone before discovery can open or scan
/// them. That is the ordinary end of a process, on the same authority
/// `queue_retirement` and the fix4 record rule already use — not a
/// discovery loss. Measured on the pkcs11-check `--isolation file` shape:
/// five public `discovery unavailable` records, one per vanished pid.
#[test]
fn a_scope_member_that_ended_before_discovery_reached_it_is_not_a_loss() {
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    let pid = child.pid();
    child.close();

    let (mut engine, _dir) = engine_over_cgroup_naming(&[pid]);
    refresh_inventory_once(&mut engine);

    let skips = engine.publish.counters.object_skips.clone();
    assert!(
        skips.is_empty(),
        "a generation that is provably gone is not a discovery loss: {skips:?}"
    );
}

/// …and when its fate is *not* proven the loss stays loud — but as one
/// record for the whole capture, not one per pid. The pid, the view and the
/// error belong in the diagnostic; carrying them in the deduplicated
/// `(subject, reason)` pair defeated `record_object_skips`'s own stated
/// deduplication and made the published count track the workload's fork
/// rate. Lane 11 published eleven of these on a capture an independent
/// oracle proved complete.
#[test]
fn unreadable_scope_members_stay_loud_as_one_deduplicated_record() {
    let mut noise = crate::discovery::noise::DiscoveryNoiseAggregator::default();
    let published: Vec<_> = [7u32, 9, 4242]
        .into_iter()
        .filter_map(|pid| unreadable_member_skip(pid, false, "scripted, unproven", &mut noise))
        .collect();
    assert_eq!(published.len(), 3, "an unproven fate is never silent");

    let mut engine = Engine::empty();
    for skip in &published {
        engine.mark_partial(&skip.subject, &skip.reason);
    }
    assert_eq!(
        engine.publish.counters.object_skips.len(),
        1,
        "three unreadable members are one loss, not three: {:?}",
        engine.publish.counters.object_skips
    );
    assert_eq!(
        render::capture_skipped_out(&engine.publish.counters.object_skips[0]).reason,
        "process exited mid-flight"
    );
    assert!(
        unreadable_member_skip(11, true, "scripted, proven gone", &mut noise).is_none(),
        "a generation that is provably gone is the ordinary end of a process"
    );
}

/// Twin (guard): a candidate naming only live views applies with no
/// generation mark and no silence note — the exited-generation fix must
/// not misfire when nothing is stale.
#[test]
fn a_candidate_naming_only_live_views_marks_no_generation_gap() {
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(child.pid());
    let view = ProcessView::open(ProcessViewId::for_test(18), child.pid()).unwrap();
    let id = view.id();
    let mut engine = Engine::empty();
    engine.view_table.views.push(view);
    let mut candidate = engine
        .live_candidate(PinnedObjects::empty(), Vec::new(), Vec::new())
        .expect("an empty candidate builds");
    candidate.views.insert(id);
    let mut session = ScriptedSession::default();
    let mut additions_allowed = true;
    engine
        .apply_candidate(&mut session, candidate, &mut additions_allowed, false, &[])
        .expect("a candidate over live views applies");
    assert!(
        engine.publish.counters.object_skips.iter().all(|skip| {
            skip.reason
                != "candidate generation changed before mutation; canonical identity, plan, and links were unchanged"
        }),
        "live views mark nothing: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine
            .publish.counters
            .noise
            .lines()
            .iter()
            .all(|line| !line.contains("candidate generation exited before mutation")),
        "no silence note when nothing was stale: {:?}",
        engine.publish.counters.noise.lines()
    );
    child.close();
}

/// v0.7.0 `--system` demo: a candidate that names a generation which
/// provably exited (reaped or zombie — the ordinary end of a process,
/// e.g. the mt_fork workload children) aborts its mutations but marks
/// no discovery gap: every call was already counted exactly, and the
/// terminal drain settles the links. Every mt-system capture drew
/// exactly one redacted `discovery unavailable` skip for this; the held
/// twin (nothing exits) stayed clean. The silence stays visible on -v.
#[test]
fn a_candidate_stale_only_by_exited_views_marks_no_generation_gap() {
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(child.pid());
    let view = ProcessView::open(ProcessViewId::for_test(19), child.pid()).unwrap();
    let id = view.id();
    let mut engine = Engine::empty();
    engine.view_table.views.push(view);
    child.close();

    assert!(
        !engine
            .view_table.views
            .iter()
            .any(|view| view.id() == id && view.still_the_same()),
        "the reaped child reads stale"
    );
    let mut candidate = engine
        .live_candidate(PinnedObjects::empty(), Vec::new(), Vec::new())
        .expect("an empty candidate builds");
    candidate.views.insert(id);
    let mut session = ScriptedSession::default();
    let mut additions_allowed = true;
    engine
        .apply_candidate(&mut session, candidate, &mut additions_allowed, false, &[])
        .expect("the aborted apply still returns");
    assert!(
        engine.publish.counters.object_skips.iter().all(|skip| {
            skip.reason
                != "candidate generation changed before mutation; canonical identity, plan, and links were unchanged"
        }),
        "an exited generation is not a discovery loss: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine
            .publish.counters
            .noise
            .lines()
            .iter()
            .any(|line| line.contains("candidate generation exited before mutation")),
        "the silent abort stays visible on the -v channel: {:?}",
        engine.publish.counters.noise.lines()
    );
}

/// Twin (guard): a dead stale view that owns a pending attach target
/// keeps the named mark. A newcomer that mapped a provider must never
/// vanish silently: its calls were never observed, so the aborted apply
/// is a real discovery gap even though the process exit is proven.
#[test]
fn a_dead_stale_view_with_a_new_attach_target_stays_loud() {
    let (mut fixture, view, module, pins) = loaded_seed_provider();
    let id = view.id();
    let mut engine = Engine::empty();
    engine.view_table.views.push(view);
    let mut candidate = engine
        .live_candidate(pins, vec![module.clone()], Vec::new())
        .expect("a seed candidate builds");
    candidate.views.insert(id);
    // The seed's table is not published yet, so stage its first attach
    // target exactly like the static-seed tests: the pending slot is
    // owned by the seed view through its plan module.
    let object = candidate
        .pinned
        .id_for_scanned(&module, module.key, &module.path)
        .unwrap();
    let owner = candidate
        .plan
        .modules
        .iter()
        .find(|summary| summary.object == object)
        .unwrap()
        .id;
    let file_offset = ElfSnapshot::read(candidate.pinned.file_for(object).unwrap())
        .unwrap()
        .defined_symbol("C_GetFunctionList")
        .unwrap()
        .unwrap()
        .file_offset;
    let slot = candidate
        .plan
        .add_provisional_get_function_list(plan::ProvisionalGetFunctionList {
            module: owner,
            object,
            object_path: module.path.clone(),
            file_offset,
        })
        .unwrap()
        .unwrap();
    candidate.delta.new.push(slot);
    assert!(
        !candidate.delta.new.is_empty(),
        "the seed candidate carries an attach target for the stale view"
    );
    fixture.child.kill().unwrap();
    fixture.child.wait().unwrap();
    assert!(
        !engine
            .view_table.views
            .iter()
            .any(|view| view.id() == id && view.still_the_same()),
        "the reaped seed runner reads stale"
    );
    let mut session = ScriptedSession::default();
    let mut additions_allowed = true;
    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut additions_allowed, false, &[])
        .expect("the aborted apply still returns");
    assert!(
        outcome.stale_views.contains(&id),
        "the dead view aborts the apply as stale: {:?}",
        outcome.stale_views
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.reason
                == "candidate generation changed before mutation; canonical identity, plan, and links were unchanged"
        }),
        "a dropped attach target keeps the named mark: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine
            .publish.counters
            .noise
            .lines()
            .iter()
            .all(|line| !line.contains("candidate generation exited before mutation")),
        "no silence note when a target is dropped: {:?}",
        engine.publish.counters.noise.lines()
    );
}

/// Twin (guard) of the exited-generation silence: one dead stale view
/// that owns no target plus a LIVE view whose newcomer owns a pending
/// attach target in `delta.new`. The abort defers the live attach and
/// loses its module from `attach_gap_ms`, so the apply must keep the
/// named mark: the silence is for an empty delta only.
#[test]
fn a_dead_stale_view_beside_a_live_newcomer_target_stays_loud() {
    let (_fixture, live_view, module, pins) = loaded_seed_provider();
    let live_id = live_view.id();
    let dead = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(dead.pid());
    let dead_view = ProcessView::open(ProcessViewId::for_test(4400), dead.pid()).unwrap();
    let dead_id = dead_view.id();
    let mut engine = Engine::empty();
    engine.view_table.views.push(live_view);
    engine.view_table.views.push(dead_view);
    let mut candidate = engine
        .live_candidate(pins, vec![module.clone()], Vec::new())
        .expect("a seed candidate builds");
    candidate.views.insert(live_id);
    candidate.views.insert(dead_id);
    let object = candidate
        .pinned
        .id_for_scanned(&module, module.key, &module.path)
        .unwrap();
    let owner = candidate
        .plan
        .modules
        .iter()
        .find(|summary| summary.object == object)
        .unwrap()
        .id;
    let file_offset = ElfSnapshot::read(candidate.pinned.file_for(object).unwrap())
        .unwrap()
        .defined_symbol("C_GetFunctionList")
        .unwrap()
        .unwrap()
        .file_offset;
    let slot = candidate
        .plan
        .add_provisional_get_function_list(plan::ProvisionalGetFunctionList {
            module: owner,
            object,
            object_path: module.path.clone(),
            file_offset,
        })
        .unwrap()
        .unwrap();
    candidate.delta.new.push(slot);
    dead.close();

    let mut session = ScriptedSession::default();
    let mut additions_allowed = true;
    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut additions_allowed, false, &[])
        .expect("the aborted apply still returns");
    assert_eq!(
        outcome.stale_views,
        BTreeSet::from([dead_id]),
        "only the reaped view aborts the apply; the newcomer's view is live"
    );
    assert!(
        !outcome.static_failures.is_empty(),
        "the live newcomer's module is lost from the gap accounting: {:?}",
        outcome.static_failures
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.reason
                == "candidate generation changed before mutation; canonical identity, plan, and links were unchanged"
        }),
        "a deferred live attach target keeps the named mark: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine
            .publish.counters
            .noise
            .lines()
            .iter()
            .all(|line| !line.contains("candidate generation exited before mutation")),
        "no silence note when a live target is deferred: {:?}",
        engine.publish.counters.noise.lines()
    );
}

/// The H2 silence gate, case by case: all-dead reads silent; anything
/// live, mixed, or unknown reads loud (fail-closed). Direct unit cover
/// for the predicate the candidate test above wires through the apply.
#[test]
fn stale_views_all_dead_fails_closed_on_any_live_or_unknown_view() {
    let live = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(live.pid());
    let live_view = ProcessView::open(ProcessViewId::for_test(20), live.pid()).unwrap();
    let dead = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(dead.pid());
    let dead_view = ProcessView::open(ProcessViewId::for_test(21), dead.pid()).unwrap();
    dead.close();

    // A pid reused by a live process: the original generation is gone
    // but the pid reads live.
    let reused_view =
        crate::process::reused_process_view_for_test(ProcessViewId::for_test(23), live.pid()).unwrap();
    // An unanswerable pin on a zombie: the generation reads dead but
    // the pin verdict is an error, so the set stays loud. The zombie is
    // never waited until the end, so its pid cannot be reused mid-test.
    let mut zombie = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(zombie.pid());
    let zombie_pid = zombie.pid();
    let zombie_view =
        crate::process::unprovable_process_view_for_test(ProcessViewId::for_test(24), zombie_pid).unwrap();
    zombie.inner_mut().kill().unwrap();
    for _ in 0..200 {
        if crate::process::look(zombie_pid).gone() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(
        crate::process::look(zombie_pid).gone(),
        "the unwaited zombie reads dead, so only the pin verdict keeps it loud"
    );
    // A number that another finished process holds: nothing runs under it.
    let mut later = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    wait_sleep_child_settled(later.pid());
    let later_view =
        crate::process::reused_process_view_for_test(ProcessViewId::for_test(25), later.pid())
            .unwrap();
    later.inner_mut().kill().unwrap();
    for _ in 0..200 {
        if crate::process::look(later.pid()).gone() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let views = [live_view, dead_view, reused_view, zombie_view, later_view];
    let extra: [&ProcessView; 0] = [];
    let set = |ids: &[ProcessViewId]| ids.iter().copied().collect::<BTreeSet<_>>();
    assert!(
        stale_views_all_dead(&set(&[ProcessViewId::for_test(21)]), &views, &extra),
        "a reaped generation reads dead"
    );
    assert!(
        !stale_views_all_dead(&set(&[ProcessViewId::for_test(20)]), &views, &extra),
        "a live generation reads live"
    );
    assert!(
        !stale_views_all_dead(&set(&[ProcessViewId::for_test(23)]), &views, &extra),
        "a pid reused by a live process reads live"
    );
    assert!(
        !stale_views_all_dead(&set(&[ProcessViewId::for_test(24)]), &views, &extra),
        "an unanswerable pin on a dead pid reads unproven"
    );
    assert!(
        stale_views_all_dead(&set(&[ProcessViewId::for_test(25)]), &views, &extra),
        "a number held by a finished process is nobody's who runs"
    );
    assert!(
        !stale_views_all_dead(
            &set(&[ProcessViewId::for_test(20), ProcessViewId::for_test(21)]),
            &views,
            &extra
        ),
        "one live generation keeps the set loud"
    );
    assert!(
        !stale_views_all_dead(&set(&[ProcessViewId::for_test(22)]), &views, &extra),
        "an unknown view reads unproven"
    );
    live.close();

    zombie.inner_mut().wait().unwrap();
    later.inner_mut().wait().unwrap();
}

#[test]
fn scan_pin_diagnostics_escape_target_controls() {
    let message =
        format_discovery_skip("/opt/p\u{1b}[2Jevil\r.so", "scan failed: \u{1b}[31mboom\r");
    assert_eq!(
        message,
        r"p11scope: discovery skipped /opt/p\u{1b}[2Jevil\r.so - scan failed: \u{1b}[31mboom\r"
    );
    assert!(!message.contains('\u{1b}') && !message.contains('\r'));
}

#[test]
fn unreadable_member_diagnostics_escape_target_controls() {
    let message = format_unreadable_member(4242, "detail: \u{1b}[2Jevil\r");
    assert_eq!(
        message,
        r"p11scope: discovery skipped pid 4242: detail: \u{1b}[2Jevil\r"
    );
    assert!(!message.contains('\u{1b}') && !message.contains('\r'));
}

#[test]
fn module_refusal_diagnostics_escape_target_controls() {
    let message = format_module_refusal("/opt/p\u{1b}[2Jevil\r.so", "capacity: \u{1b}[31mboom\r");
    assert_eq!(
        message,
        r"p11scope: module refused: /opt/p\u{1b}[2Jevil\r.so - capacity: \u{1b}[31mboom\r"
    );
    assert!(!message.contains('\u{1b}') && !message.contains('\r'));
}

#[test]
fn capacity_refusal_summary_names_up_to_three_providers_once() {
    assert_eq!(format_capacity_refusal_summary(&[]), None);
    assert_eq!(
        format_capacity_refusal_summary(&["/opt/trust.so"]),
        Some(
            "p11scope: 1 provider file(s) not watched (attach slots): /opt/trust.so - see Module gaps in the report"
                .into()
        )
    );
    assert_eq!(
        format_capacity_refusal_summary(&[
            "/opt/a.so",
            "/opt/b\u{1b}[2Jevil\r.so",
            "/opt/c.so",
            "/opt/d.so",
            "/opt/e.so"
        ]),
        Some(
            r"p11scope: 5 provider file(s) not watched (attach slots): /opt/a.so, /opt/b\u{1b}[2Jevil\r.so, /opt/c.so and 2 more - see Module gaps in the report"
                .into()
        )
    );
}

#[test]
fn slot_sizing_summary_speaks_only_when_downsized() {
    let unchanged = crate::capacity::size_detailed_slots(12, 16 * 1024 * 1024 * 1024);
    assert!(!unchanged.downsized());
    assert_eq!(format_slot_sizing_summary(&unchanged), None);
    // The 512 build never downsizes (its ceiling is the floor), so it
    // renders a synthetic downsized sizing; wide renders the real one.
    #[cfg(feature = "wide-detailed-2112")]
    let sizing = crate::capacity::size_detailed_slots(256, 2 * 1024 * 1024 * 1024);
    #[cfg(not(feature = "wide-detailed-2112"))]
    let sizing = crate::capacity::SlotSizing {
        requested_slots: 2_112,
        effective_slots: 662,
        possible_cpus: 256,
        mem_total_bytes: 2 * 1024 * 1024 * 1024,
        budget_bytes: 64 * 1024 * 1024,
        stats_bytes: 67_072_000,
    };
    assert!(sizing.downsized());
    assert_eq!(
        format_slot_sizing_summary(&sizing),
        Some(
            "p11scope: attach slots sized to 662 of 2112 (STATS budget 64 MiB at 256 possible CPUs, 2 GiB RAM)"
                .to_string()
        )
    );
}

#[test]
fn prefix_gap_stderr_names_partial_coverage_not_refusal() {
    // The terminal stderr verdict must agree with the report: a
    // prefix-admitted (or growth-omitted) module is partially
    // covered, never refused. Whole refusals keep their verb.
    for reason in [
        "2 of 67 template tables attached; calls through the others are not counted (closure_prefix)",
        "300 of 600 endpoints attached; calls through the others are not counted (provider_prefix)",
        "admitted module needs 2 more; only 512 attach slots are available; 511 are in use - 2 endpoints not attached; kept its 511 attached endpoints",
    ] {
        let message = format_module_refusal("/opt/prefix.so", reason);
        assert!(
            message.starts_with("p11scope: module partially covered: /opt/prefix.so - "),
            "a partial gap must not read refused: {message}"
        );
        assert!(message.contains(reason), "{message}");
    }
    let whole = format_module_refusal(
        "/opt/crowded.so",
        "module needs 150 more; only 512 attach slots are available - refusing to attach a prefix",
    );
    assert!(
        whole.starts_with("p11scope: module refused: /opt/crowded.so - "),
        "a whole refusal keeps its verb: {whole}"
    );
}

/// Task 9.2-fix5 item B, first half. The same `exec` transition, one step
/// earlier: when the whole image is replaced the moved hook address often
/// resolves to *no* mapping at all rather than to a moved one, so the
/// record is rejected here instead of at the identity check — and this
/// branch never learned what the identity branch already knows. Measured
/// on `run --pause never -- env LD_PRELOAD=<provider> harness`: a second
/// public `discovery unavailable` on a capture with 136/136 probes, 68
/// slots and every counter clean, attributed to this exact site.
#[test]
fn a_loader_hit_unmapped_by_a_queued_exec_refresh_is_not_a_discovery_loss() {
    let child = SettledChild::spawn();
    let pid = child.pid();
    let maps = child.maps();
    let armed = maps
        .iter()
        .find(|mapping| mapping.permissions[2] == b'x' && mapping.inode != 0)
        .expect("settled child maps its own executable text")
        .clone();
    // Below `mmap_min_addr`: never mapped, so the hook address resolves to
    // nothing at all rather than to a moved mapping.
    let unmapped = 0x1000;
    assert!(
        !maps
            .iter()
            .any(|mapping| (mapping.start..mapping.end).contains(&unmapped)),
        "the null page is not mapped"
    );

    let (mut engine, context, _) = engine_with_exec_refreshed_loader_for(pid, armed);
    let mut record = loader_record_for(context, pid);
    record.table_ptr = unmapped;
    let mut session = ScriptedSession::with_records([], 1);
    apply_ordinary_batch(&mut engine, &mut session, vec![record])
        .expect("an ordinary batch carrying one unmapped loader hit");

    let skips = engine.publish.counters.object_skips.clone();
    assert!(
        skips
            .iter()
            .all(|skip| skip.subject != "live loader discovery"),
        "an exec this capture already queued a refresh for explains the vanished \
             mapping; the hit is rejected, not lost: {skips:?}"
    );
    let [_, _, _, truncated] = engine.capture_facts().discovery_losses();
    assert_eq!(
        truncated, 0,
        "the queued refresh rescans the view whole, so this rejection is \
             counted by nothing"
    );
}

/// …and the exec record does not have to have been *seen* yet. Measured on
/// `run --pause auto -- env LD_PRELOAD=<provider> harness`: two loader hits
/// sit ahead of the exec record in the same ring batch, so neither
/// `pending_views` nor `refresh_requested` knows about the exec when they
/// are resolved. The armed mapping being gone from a live image is proof
/// enough on its own — only `exec` replaces an address space wholesale,
/// and `sched_process_exec` is attached unconditionally.
#[test]
fn a_loader_hit_whose_armed_image_is_gone_is_not_a_discovery_loss() {
    let child = SettledChild::spawn();
    let pid = child.pid();
    let maps = child.maps();
    let observed = maps
        .iter()
        .find(|mapping| mapping.permissions[2] == b'x' && mapping.inode != 0)
        .expect("settled child maps its own executable text")
        .clone();
    let mut armed = observed.clone();
    armed.start -= 0x1000_0000;
    armed.end -= 0x1000_0000;

    let (mut engine, context, _) = engine_with_exec_refreshed_loader_for(pid, armed);
    // Neither channel knows about the exec yet: the record is still behind
    // this hit in the ring.
    engine.retire.retirement_intents.clear();
    engine.refresh_queue.clear_for_test();
    let mut record = loader_record_for(context, pid);
    record.table_ptr = 0x1000;
    let mut session = ScriptedSession::with_records([], 1);
    apply_ordinary_batch(&mut engine, &mut session, vec![record])
        .expect("an ordinary batch carrying one hit from a replaced image");

    let skips = engine.publish.counters.object_skips.clone();
    assert!(
        skips
            .iter()
            .all(|skip| skip.subject != "live loader discovery"),
        "the armed mapping is gone from a live image, which only exec does: {skips:?}"
    );
}

/// fix5 review, finding 1. `refresh_requested` is not exec evidence: it is
/// also filled by `GenerationLost`, and `refresh_inventory` *retains* it
/// for every pid whose refresh failed, so on a live target whose refresh
/// keeps failing it is sticky for the rest of the capture. Silencing a
/// hit on it claims "the refresh rescans that view whole and re-arms it",
/// which is exactly what did not happen. Only a context armed before its
/// child exec'd has no mapping of its own to judge by.
#[test]
fn a_sticky_refresh_request_does_not_excuse_a_live_armed_mapping() {
    let child = SettledChild::spawn();
    let pid = child.pid();
    let maps = child.maps();
    // Armed on a mapping this live image still holds: nothing about it says
    // `exec`.
    let armed = maps
        .iter()
        .find(|mapping| mapping.permissions[2] == b'x' && mapping.inode != 0)
        .expect("settled child maps its own executable text")
        .clone();

    let (mut engine, context, _) = engine_with_exec_refreshed_loader_for(pid, armed);
    engine.retire.retirement_intents.clear();
    engine.request_refresh(pid, None);
    let mut record = loader_record_for(context, pid);
    record.table_ptr = 0x1000;
    let mut session = ScriptedSession::with_records([], 1);
    apply_ordinary_batch(&mut engine, &mut session, vec![record])
        .expect("an ordinary batch carrying one unresolvable hit");

    let skips = engine.publish.counters.object_skips.clone();
    assert!(
        skips
            .iter()
            .any(|skip| skip.subject == "live loader discovery"),
        "a stale refresh request is not proof that an exec replaced this image: {skips:?}"
    );
}

/// fix5 review, finding 2. fix4's identity branch excuses a moved mapping
/// only while the exec that moved it is queued as this view's
/// `ExecRefresh`. `same_object_remapped` already requires the mapping to
/// have moved, so "the armed mapping is absent from the live image" is
/// implied there and must not stand in for the queued refresh — that would
/// make fix4's precondition vacuous. The controller's ruling is that fix4's
/// decision stands.
#[test]
fn the_identity_branch_still_requires_a_queued_exec_refresh() {
    let child = SettledChild::spawn();
    let pid = child.pid();
    let maps = child.maps();
    let observed = maps
        .iter()
        .find(|mapping| mapping.permissions[2] == b'x' && mapping.inode != 0)
        .expect("settled child maps its own executable text")
        .clone();
    let mut armed = observed.clone();
    armed.start -= 0x1000_0000;
    armed.end -= 0x1000_0000;

    let (mut engine, context, _) = engine_with_exec_refreshed_loader_for(pid, armed);
    // No exec queued and no request outstanding: the mapping moved for a
    // reason this capture cannot name.
    engine.retire.retirement_intents.clear();
    engine.refresh_queue.clear_for_test();
    let mut record = loader_record_for(context, pid);
    record.table_ptr = observed.start + 0x10;
    let mut session = ScriptedSession::with_records([], 1);
    apply_ordinary_batch(&mut engine, &mut session, vec![record])
        .expect("an ordinary batch carrying one remapped hit");

    let skips = engine.publish.counters.object_skips.clone();
    assert!(
        skips
            .iter()
            .any(|skip| skip.subject == "live loader discovery"),
        "without a queued exec refresh a moved mapping is loss, as fix4 left it: {skips:?}"
    );
}

/// fix5 review, finding 3. The initial discovery pass has the same two
/// producers `refresh_inventory` does, and they were left carrying the pid
/// in their deduplication key and consulting no exit proof — so a
/// `--cgroup` capture attached to an already-churning workload reproduces
/// lane 11's multiplicity at capture start, before the live path ever runs.
#[test]
fn capture_start_members_that_ended_are_not_losses() {
    let pids: Vec<_> = (0..3)
        .map(|_| {
            let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
            let pid = child.pid();
            child.close();
            pid
        })
        .collect();
    let dir = tempfile::tempdir().expect("a scope directory");
    let listing: String = pids.iter().map(|pid| format!("{pid}\n")).collect();
    std::fs::write(dir.path().join("cgroup.procs"), listing).expect("a cgroup.procs");
    let args = CaptureArgs {
        track_short_lived: false,
        verbose: false,
        quiet: false,
        kind: crate::cli::Kind::Profile,
        modules: vec![],
        exclude_modules: vec![],
        manifests: vec![],
        prearm_modules: vec![],
        module_only: vec![],
        forwarding_modules: Vec::new(),
        hooks: HookRegistry::builtin(),
        scope: crate::cli::ScopeArg::Cgroup(dir.path().to_path_buf()),
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        ring_bytes: None,
        drain_interval: None,
        max_scan_pids: None,
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: BackendSelection::default(),
        count_internal_calls: false,
    };
    let scope = crate::scope::cgroup(dir.path()).expect("open scope directory");
    let engine = Engine::discover(&args, &scope, None).expect("an empty cgroup still captures");
    assert!(
        engine.plan().skipped.is_empty(),
        "three members that ended before capture start are not three losses: {:?}",
        engine.plan().skipped
    );
}

/// Controller ruling (remedies): `discover` wires a metrics capture without
/// an explicit `--counter-mode` to the refusal remedy hint, and only that.
#[test]
fn discover_wires_metrics_without_counter_mode_to_the_remedy_hint() {
    for (case, metrics, counter_mode, expected) in [
        (0, false, None, false),
        (1, true, None, true),
        (
            2,
            true,
            Some(p11scope_ebpf_common::CounterMode::Counts),
            false,
        ),
        (
            3,
            false,
            Some(p11scope_ebpf_common::CounterMode::Counts),
            false,
        ),
    ] {
        let dir = tempfile::tempdir().expect("a scope directory");
        std::fs::write(dir.path().join("cgroup.procs"), "").expect("an empty cgroup.procs");
        let args = CaptureArgs {
            track_short_lived: false,
            verbose: false,
            quiet: false,
            kind: crate::cli::Kind::Profile,
            modules: vec![],
            exclude_modules: vec![],
            manifests: vec![],
            prearm_modules: vec![],
            module_only: vec![],
            forwarding_modules: Vec::new(),
            hooks: HookRegistry::builtin(),
            scope: crate::cli::ScopeArg::Cgroup(dir.path().to_path_buf()),
            metrics,
            counter_mode,
            select_endpoint: None,
            duration: None,
            out: None,
            output_owner: None,
            out_is_stdout: false,
            max_events: None,
            ring_bytes: None,
            drain_interval: None,
            max_scan_pids: None,
            unsafe_requested: false,
            allow_confined_uretprobe: false,
            attach_backend: BackendSelection::default(),
            count_internal_calls: false,
        };
        let scope = crate::scope::cgroup(dir.path()).expect("open scope directory");
        let engine = Engine::discover(&args, &scope, None).expect("an empty cgroup still captures");
        assert_eq!(engine.selection.counter_hint, expected, "case {case}");
    }
}
