
/// Task-6 mixed-capture invariant: scans, manifest, pre-arm, learned
/// and refresh hold `len <= cap` after every tick, and every deferral
/// files a counted gap. One phase per tick-equivalent, all filing into
/// the engine's own table; a production capture interleaves the same
/// phases per tick. The first `len <= cap` assertion in the plan.
#[test]
fn handle_table_mixed_capture_holds_len_within_cap() {
    const CAP: usize = 4;
    // An owned child maps the providers: scanning this test process would
    // race every sibling that dlopens the E07 fixture. The first four are
    // mapped before the first tick; the fifth waits behind a gate file so
    // the refresh below still meets a genuinely late provider.
    let (seed, _seed_view, _seed_module, _seed_pins) = loaded_seed_provider();
    let bytes = std::fs::read(seed._dir.path().join("seed-provider.so")).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let gate = dir.path().join("load-late");
    let runner_source = dir.path().join("provider-runner.c");
    let runner = dir.path().join("provider-runner");
    std::fs::write(
        &runner_source,
        r#"
#include <dlfcn.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc < 3) return 2;
    for (int i = 2; i + 1 < argc; i++) {
        if (dlopen(argv[i], RTLD_NOW | RTLD_LOCAL) == 0) return 3;
    }
    while (access(argv[1], F_OK) != 0) usleep(5000);
    if (dlopen(argv[argc - 1], RTLD_NOW | RTLD_LOCAL) == 0) return 4;
    for (;;) pause();
}
"#,
    )
    .unwrap();
    assert!(
        std::process::Command::new("gcc")
            .arg("-o")
            .arg(&runner)
            .arg(&runner_source)
            .arg("-ldl")
            .status()
            .unwrap()
            .success(),
        "the provider runner must compile"
    );
    let providers: Vec<PathBuf> = (0..CAP + 1)
        .map(|n| {
            let path = dir.path().join(format!("provider-{n}.so"));
            std::fs::write(&path, &bytes).unwrap();
            path
        })
        .collect();
    let child = {
        struct OwnedChild(std::process::Child);
        impl Drop for OwnedChild {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        OwnedChild(
            std::process::Command::new(&runner)
                .arg(&gate)
                .args(&providers)
                .die_with_parent()
                .spawn()
                .unwrap(),
        )
    };
    let live_pid = child.0.id();
    let mapped = |path: &PathBuf| {
        std::fs::read_to_string(format!("/proc/{live_pid}/maps"))
            .is_ok_and(|maps| maps.contains(path.to_str().unwrap()))
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !providers[..CAP].iter().all(&mapped) {
        assert!(
            std::time::Instant::now() < deadline,
            "the owned provider process maps its first providers"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let mut engine = Engine::empty();
    engine.inputs.module_hints = providers[..CAP].to_vec();
    engine.set_table_cap_for_test(CAP);
    let tick_start = 1_000_000u64;
    engine
        .scheduler
        .set_tick_quantum_ns_for_test(3_600_000_000_000);
    engine.scheduler.begin_deep_scan_tick(Some(tick_start));
    let mut tick_now = || Some(tick_start);
    let max_scan_pids = engine.turnover.max_scan_pids;

    // Tick 1: admission scans the live providers. Admission stages;
    // production commits staged views through the candidate build, so
    // the test commits them the same way the F1 twin stages its view.
    // The staged pins stay held: their rows are tick 1's filing.
    let (new_views, _, _) = engine.admit_inventory_new_views(
        vec![live_pid],
        &AdmissionLedger::Free {
            backlog: BTreeSet::new(),
        },
        max_scan_pids,
        &mut tick_now,
    );
    assert!(
        engine.handles.handle_table.len() <= CAP,
        "tick 1: admission holds the cap"
    );
    assert!(
        !new_views.is_empty(),
        "admission must discover the live view or the refresh below is vacuous"
    );
    let mut views = BTreeSet::new();
    let mut staged_pins = Vec::new();
    for (view, _modules, pins) in new_views {
        views.insert(view.id());
        engine.retain_view_id(view.id()).unwrap();
        engine.view_table.views.push(view);
        staged_pins.push(pins);
    }

    // Tick 2: trusted manifest + pre-arm through the same funnels as
    // the C1/C2/C4 paths, against a fresh view of the live process.
    let dir = tempfile::tempdir().unwrap();
    let bytes = std::fs::read("/bin/true").unwrap();
    let mut trusted = Vec::new();
    for name in ["m1.so", "m2.so", "p1.so", "l1.so"] {
        let path = dir.path().join(name);
        std::fs::write(&path, &bytes).unwrap();
        trusted.push(path);
    }
    let mut budget = CaptureWorkBudget::default();
    let view = ProcessView::open(ProcessViewId::for_test(900), live_pid).unwrap();
    let mut trusted_gaps = 0usize;
    for manifest in [
        valid_manifest_for(&trusted[..1], &[0; 67]),
        valid_manifest_for(&trusted[1..2], &[0; 67]),
    ] {
        let pinning =
            crate::discovery::identity::pin_manifest_objects_deferred_in_views_with_budget_and_filing(
                &manifest,
                std::slice::from_ref(&view),
                &mut budget,
                crate::discovery::handle_table::Filing::Acquire(
                    engine.handle_table_mut().filer(),
                    crate::discovery::handle_table::DeferredReason::Trusted,
                ),
            )
            .expect("trusted manifests pin or gap per object");
        trusted_gaps += pinning.skipped.len();
    }
    let proved = crate::discovery::identity::pin_prearm_proved_in_views_with_budget(
        &trusted[2..3],
        std::slice::from_ref(&view),
        None,
        0,
        0,
        &mut budget,
    )
    .expect("pre-arm proves or gaps per object");
    let prearm = crate::discovery::identity::file_prearm_proved(proved, engine.handle_table_mut().filer());
    trusted_gaps += prearm.skipped.len();
    assert!(
        engine.handles.handle_table.len() <= CAP,
        "tick 2: trusted inputs hold the cap"
    );

    // Tick 3: learned staging + drain.
    let file = std::fs::File::open(&trusted[3]).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    engine.stage_learned_candidate(crate::fanotify::LearnedCandidate {
        file,
        stamp,
        display_path: trusted[3].to_string_lossy().into_owned(),
        changed_copy: false,
        brought_by: None,
        loader_exe: Some("/usr/bin/pkcs11-tool".to_string()),
        loader_unknown_reason: None,
        run_learned: false,
        proving_retained: false,
        loader_pid: None,
    });
    engine.service_learned_files();
    assert!(
        engine.handles.handle_table.len() <= CAP,
        "tick 3: learned holds the cap"
    );

    // Tick 4: a late provider plus refresh rescan. Top up first so the
    // refresh faces a full table deterministically, and re-arm the
    // tick: tick 1's quantum is long expired on the real clock, and
    // an expired quantum would skip the rescan instead of testing it.
    let topup_dir = tempfile::tempdir().unwrap();
    let topup = fill_handle_table_to_cap_for_test(&mut engine, topup_dir.path(), CAP);
    std::fs::write(&gate, b"load\n").unwrap();
    while !mapped(&providers[CAP]) {
        assert!(
            std::time::Instant::now() < deadline,
            "the owned provider process maps the late provider"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    engine.inputs.module_hints.push(providers[CAP].clone());
    // The F1 shape: the view stays retained but its scan state is
    // dropped, so the rescan below faces a full candidate (including
    // the late provider) instead of revalidating retained modules.
    engine.view_table.scan_inputs.clear();
    engine
        .scheduler
        .begin_deep_scan_tick(crate::attach::monotonic_ns());
    let mut refresh_now = crate::attach::monotonic_ns;
    let (_scans, _, _, _) = engine.scan_inventory_views(&views, "test refresh", &mut refresh_now);
    assert!(
        engine.handles.handle_table.len() <= CAP,
        "tick 4: refresh holds the cap"
    );
    assert!(
        engine.refresh_queue.contains_key(&live_pid),
        "the waited rescan pends for the next tick (a skipped rescan would not)"
    );

    // Pressure was real: over-cap demand deferred, and every deferral
    // surfaced as a counted gap.
    assert!(
        engine.handles.handle_table.stats().defers > 0,
        "over-cap demand must defer or the cap assertions are vacuous"
    );
    let engine_gaps = engine
        .publish.counters
        .object_skips
        .iter()
        .filter(|skip| skip.reason.contains("library-handle budget exhausted"))
        .count();
    assert!(
        engine_gaps + trusted_gaps > 0,
        "every deferral files a counted gap"
    );
    drop(topup);
    drop(seed);
    drop(child);
}

/// A loader arm that fails with the `ENOENT` an exiting group's
/// executable or mappings return, on a group in its final exit: the group
/// can never load anything again, so the arm is not armable — no
/// unbound loader context and no arming gap.
#[test]
fn loader_arm_failure_on_a_group_in_final_exit_files_no_loader_gap() {
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let view = engine.view_table.views[0].id();
    engine.set_final_exit_for_test(view);
    engine.loader.fail_next_loader_locate_for_test = true;
    let mut additions_allowed = true;
    let armed = engine.arm_loader_or_partial(
        0,
        &mut ScriptedSession::default(),
        &mut additions_allowed,
        &mut PendingViewRetirements::new(),
    );
    child.close();

    armed.expect("an ending group's arm returns");
    let aggregate = engine.loader_discovery();
    assert_eq!(
        aggregate.strategies.unavailable, 0,
        "an ending group files no unbound context: {:?}",
        engine.publish.counters.object_skips
    );
    assert_eq!(aggregate.dlopen_timing.none, 0);
    assert!(
        !engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live loader arming"),
        "an ending group files no arming gap: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Healthy twin: the same failure on a live group stays a disclosed
/// arming gap with its unbound context.
#[test]
fn loader_arm_failure_on_a_live_group_still_files_the_loader_gap() {
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    engine.loader.fail_next_loader_locate_for_test = true;
    let mut additions_allowed = true;
    let armed = engine.arm_loader_or_partial(
        0,
        &mut ScriptedSession::default(),
        &mut additions_allowed,
        &mut PendingViewRetirements::new(),
    );
    child.close();

    armed.expect("a failed arm still returns");
    let aggregate = engine.loader_discovery();
    assert_eq!(aggregate.strategies.unavailable, 1);
    assert_eq!(aggregate.dlopen_timing.none, 1);
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live loader arming"
                && skip.reason == "No such file or directory (os error 2)"
        }),
        "a live group's failed arm keeps its gap: {:?}",
        engine.publish.counters.object_skips
    );
}

/// An exported provider of a group in its final exit has no loader
/// context to hook through, and needs none: the export attach is complete
/// with nothing to attach, and no gap is filed.
#[test]
fn export_attach_without_context_on_a_group_in_final_exit_files_no_gap() {
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let view = engine.view_table.views[0].id();
    engine.publish.modules[0].scanned.exports = vec!["C_GetFunctionList".into()];
    engine.set_final_exit_for_test(view);
    let outcome = engine.attach_refreshed_exports(view, &mut ScriptedSession::default(), &mut true);
    child.close();

    assert_eq!(outcome, (false, true, false, false));
    assert!(
        !engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live export hook"),
        "{:?}",
        engine.publish.counters.object_skips
    );
}

/// Healthy twin: a live group's exported provider without a unique
/// attached context stays a disclosed export-hook gap.
#[test]
fn export_attach_without_context_on_a_live_group_still_files_the_gap() {
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let view = engine.view_table.views[0].id();
    engine.publish.modules[0].scanned.exports = vec!["C_GetFunctionList".into()];
    let outcome = engine.attach_refreshed_exports(view, &mut ScriptedSession::default(), &mut true);
    child.close();

    assert_eq!(outcome, (false, false, false, false));
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live export hook"
                && skip.reason == "a refreshed provider had no unique attached loader context"
        }),
        "{:?}",
        engine.publish.counters.object_skips
    );
}

/// NoneNoContext: zero contexts with an ordinary queued refresh (no typed
/// deferred mark) files. Queue presence alone is not proof of a deferred
/// re-arm — it also covers plain rescans — so it must never retry.
#[test]
fn export_attach_with_unmarked_queued_refresh_files_the_gap() {
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let view = engine.view_table.views[0].id();
    let pid = engine.view_table.views[0].pid();
    engine.publish.modules[0].scanned.exports = vec!["C_GetFunctionList".into()];
    assert!(engine.refresh_queue.is_empty());
    assert!(
        engine.request_refresh(pid, crate::attach::monotonic_ns()),
        "an ordinary rescan request queues"
    );
    assert!(
        engine
            .refresh_queue
            .get(&pid)
            .is_some_and(|request| request.deferred_rearm.is_none()),
        "ordinary requests carry no deferred mark"
    );
    let outcome = engine.attach_refreshed_exports(view, &mut ScriptedSession::default(), &mut true);
    child.close();
    assert_eq!(outcome, (false, false, false, false));
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live export hook"
                && skip.reason == "a refreshed provider had no unique attached loader context"
        }),
        "{:?}",
        engine.publish.counters.object_skips
    );
}

/// Fail-closed twin: two attached contexts are ambiguous even beside a
/// (stale or raced) deferred mark — the count wins, the gap still files.
#[test]
fn export_attach_with_two_attached_contexts_still_files_the_gap() {
    use scopekit_elf::SymbolFact;

    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let view = engine.view_table.views[0].id();
    let pid = engine.view_table.views[0].pid();
    engine.publish.modules[0].scanned.exports = vec!["C_GetFunctionList".into()];
    for hook in [0x2100u64, 0x2200u64] {
        let spec = LoaderContextSpec {
            view,
            loader: PinnedObjectId(9),
            mapping: Some(MapEntry {
                start: 0x4000,
                end: 0x5000,
                file_offset: 0x2000,
                permissions: *b"r-xp",
                device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
                inode: 7,
                raw_path: Some(b"/lib/ld.so".to_vec()),
            }),
            hook: SymbolFact {
                virtual_address: hook,
                file_offset: hook,
            },
            state_address: None,
        };
        let prepared = engine.loader_registry.preflight(spec).unwrap();
        let context = engine.loader_registry.prepare(prepared).unwrap();
        engine.loader_registry.mark_attached(context).unwrap();
    }
    assert_eq!(engine.loader_registry.ids_for_view(view).len(), 2);
    assert!(
        engine.request_refresh(pid, crate::attach::monotonic_ns()),
        "a refresh queues beside the ambiguity"
    );
    engine.refresh_queue.get_mut(&pid).unwrap().deferred_rearm = Some(view);
    let outcome = engine.attach_refreshed_exports(view, &mut ScriptedSession::default(), &mut true);
    child.close();
    assert_eq!(outcome, (false, false, false, false));
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live export hook"
                && skip.reason == "a refreshed provider had no unique attached loader context"
        }),
        "{:?}",
        engine.publish.counters.object_skips
    );
}

/// NoneNoContext with a non-empty registry: prepared-but-unattached contexts
/// are not a deferred re-arm, so even a marked queued refresh files.
#[test]
fn export_attach_with_unattached_contexts_and_mark_still_files_the_gap() {
    use scopekit_elf::SymbolFact;

    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let view = engine.view_table.views[0].id();
    let pid = engine.view_table.views[0].pid();
    engine.publish.modules[0].scanned.exports = vec!["C_GetFunctionList".into()];
    let spec = LoaderContextSpec {
        view,
        loader: PinnedObjectId(9),
        mapping: Some(MapEntry {
            start: 0x4000,
            end: 0x5000,
            file_offset: 0x2000,
            permissions: *b"r-xp",
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 7,
            raw_path: Some(b"/lib/ld.so".to_vec()),
        }),
        hook: SymbolFact {
            virtual_address: 0x2100,
            file_offset: 0x2100,
        },
        state_address: None,
    };
    let prepared = engine.loader_registry.preflight(spec).unwrap();
    let _context = engine.loader_registry.prepare(prepared).unwrap();
    assert_eq!(engine.loader_registry.ids_for_view(view).len(), 1);
    assert!(
        engine.request_refresh(pid, crate::attach::monotonic_ns()),
        "a refresh queues beside the unattached context"
    );
    engine.refresh_queue.get_mut(&pid).unwrap().deferred_rearm = Some(view);
    let outcome = engine.attach_refreshed_exports(view, &mut ScriptedSession::default(), &mut true);
    child.close();
    assert_eq!(outcome, (false, false, false, false));
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live export hook"
                && skip.reason == "a refreshed provider had no unique attached loader context"
        }),
        "{:?}",
        engine.publish.counters.object_skips
    );
}

/// View-scoped mark: a deferred re-arm owed to another view sharing the pid
/// does not retry this view — it files.
#[test]
fn export_attach_with_foreign_deferred_mark_files_the_gap() {
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let view = engine.view_table.views[0].id();
    let pid = engine.view_table.views[0].pid();
    engine.publish.modules[0].scanned.exports = vec!["C_GetFunctionList".into()];
    assert!(
        engine.request_refresh(pid, crate::attach::monotonic_ns()),
        "a refresh queues"
    );
    engine.refresh_queue.get_mut(&pid).unwrap().deferred_rearm = Some(ProcessViewId::for_test(999));
    assert_ne!(view, ProcessViewId::for_test(999), "the mark names another view");
    let outcome = engine.attach_refreshed_exports(view, &mut ScriptedSession::default(), &mut true);
    child.close();
    assert_eq!(outcome, (false, false, false, false));
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live export hook"
                && skip.reason == "a refreshed provider had no unique attached loader context"
        }),
        "{:?}",
        engine.publish.counters.object_skips
    );
}

/// Healthy twin: a typed deferred re-arm retries once with no gap, then the
/// landed re-arm attaches with no gap. Filing here would leave the stale
/// PARTIAL skip beside exact counts (metrics-cgroup flake).
#[test]
fn export_attach_with_deferred_rearm_mark_retries_then_attaches_without_a_gap() {
    use scopekit_elf::SymbolFact;

    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let view = engine.view_table.views[0].id();
    let pid = engine.view_table.views[0].pid();
    engine.publish.modules[0].scanned.exports = vec!["C_GetFunctionList".into()];
    assert!(
        engine.request_refresh(pid, crate::attach::monotonic_ns()),
        "the deferred arm's re-arm request queues"
    );
    engine.refresh_queue.get_mut(&pid).unwrap().deferred_rearm = Some(view);
    let outcome = engine.attach_refreshed_exports(view, &mut ScriptedSession::default(), &mut true);
    assert_eq!(outcome, (false, false, true, false));
    assert!(
        !engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live export hook"),
        "the retry files nothing: {:?}",
        engine.publish.counters.object_skips
    );
    // The re-arm lands next pass: one context attaches and the fresh arm
    // attempt consumes the mark.
    let spec = LoaderContextSpec {
        view,
        loader: PinnedObjectId(9),
        mapping: Some(MapEntry {
            start: 0x4000,
            end: 0x5000,
            file_offset: 0x2000,
            permissions: *b"r-xp",
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 7,
            raw_path: Some(b"/lib/ld.so".to_vec()),
        }),
        hook: SymbolFact {
            virtual_address: 0x2100,
            file_offset: 0x2100,
        },
        state_address: None,
    };
    let prepared = engine.loader_registry.preflight(spec).unwrap();
    let context = engine.loader_registry.prepare(prepared).unwrap();
    engine.loader_registry.mark_attached(context).unwrap();
    engine.refresh_queue.get_mut(&pid).unwrap().deferred_rearm = None;
    let outcome = engine.attach_refreshed_exports(view, &mut ScriptedSession::default(), &mut true);
    child.close();
    assert_ne!(
        outcome,
        (false, false, true, false),
        "the landed re-arm attaches instead of retrying"
    );
    // The no-unique-context gap stays absent across retry plus attach.
    // (Unrelated attach skips from the fake fixture pins, e.g. ELF
    // segment checks, are pinned by their own tests, not here.)
    assert!(
        !engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live export hook"
                && skip.reason == "a refreshed provider had no unique attached loader context"
        }),
        "no no-context gap across retry plus attach: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Capture-end settlement: a no-context row filed for a view whose
/// loader context later attaches (and whose exports then attach under
/// it) announced a retry that landed, so the row is withdrawn at
/// capture end — and the withdrawal keeps a typed late-attach row for
/// the unhooked window the late attach left. A view that never
/// attaches keeps its row.
#[test]
fn no_context_row_withdraws_at_capture_end_once_the_view_attaches() {
    use scopekit_elf::SymbolFact;

    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let view = engine.view_table.views[0].id();
    engine.publish.modules[0].scanned.exports = vec!["C_GetFunctionList".into()];
    let outcome = engine.attach_refreshed_exports(view, &mut ScriptedSession::default(), &mut true);
    assert_eq!(outcome, (false, false, false, false));
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live export hook"
                && skip.reason == "a refreshed provider had no unique attached loader context"
        }),
        "precondition: the transient filed its row: {:?}",
        engine.publish.counters.object_skips
    );
    // The arm lands on a later pass: one attached context, exports attach.
    let spec = LoaderContextSpec {
        view,
        loader: PinnedObjectId(9),
        mapping: Some(MapEntry {
            start: 0x4000,
            end: 0x5000,
            file_offset: 0x2000,
            permissions: *b"r-xp",
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 7,
            raw_path: Some(b"/lib/ld.so".to_vec()),
        }),
        hook: SymbolFact {
            virtual_address: 0x2100,
            file_offset: 0x2100,
        },
        state_address: None,
    };
    let prepared = engine.loader_registry.preflight(spec).unwrap();
    let context = engine.loader_registry.prepare(prepared).unwrap();
    engine.loader_registry.mark_attached(context).unwrap();
    // The landed context takes the unique-context branch (the fake
    // fixture pins may still refuse the export work itself, which is
    // a different, separately filed refusal).
    let _ = engine.attach_refreshed_exports(view, &mut ScriptedSession::default(), &mut true);
    engine.settle_terminal_drain();
    child.close();
    assert!(
        !engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live export hook"
                && skip.reason == "a refreshed provider had no unique attached loader context"
        }),
        "the landed retry withdraws its row at capture end: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        !engine.publish.plan.skipped.iter().any(|skip| {
            skip.subject == "live export hook"
                && skip.reason == "a refreshed provider had no unique attached loader context"
        }),
        "the plan row withdraws with the counter row: {:?}",
        engine.publish.plan.skipped
    );
}

/// Late-attach disclosure twin: the landed export retry above leaves a
/// typed late-attach row in every live store (hooks that attach late
/// miss the calls made before them, and no timing record spans the
/// unhooked window), so the capture stays PARTIAL on that row. Dropping
/// the keep-row turns every assertion below RED.
#[test]
fn no_context_row_landed_export_keeps_a_typed_late_attach_row() {
    use scopekit_elf::SymbolFact;

    const LATE_REASON: &str = "a refreshed provider attached late under its loader context; calls made before the attach were not counted";
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let view = engine.view_table.views[0].id();
    engine.publish.modules[0].scanned.exports = vec!["C_GetFunctionList".into()];
    let outcome = engine.attach_refreshed_exports(view, &mut ScriptedSession::default(), &mut true);
    assert_eq!(outcome, (false, false, false, false));
    let spec = LoaderContextSpec {
        view,
        loader: PinnedObjectId(9),
        mapping: Some(MapEntry {
            start: 0x4000,
            end: 0x5000,
            file_offset: 0x2000,
            permissions: *b"r-xp",
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 7,
            raw_path: Some(b"/lib/ld.so".to_vec()),
        }),
        hook: SymbolFact {
            virtual_address: 0x2100,
            file_offset: 0x2100,
        },
        state_address: None,
    };
    let prepared = engine.loader_registry.preflight(spec).unwrap();
    let context = engine.loader_registry.prepare(prepared).unwrap();
    engine.loader_registry.mark_attached(context).unwrap();
    let _ = engine.attach_refreshed_exports(view, &mut ScriptedSession::default(), &mut true);
    engine.settle_terminal_drain();
    child.close();
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| { skip.subject == "live export hook" && skip.reason == LATE_REASON }),
        "the landed retry keeps its late-attach counter row: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine
            .publish.plan
            .skipped
            .iter()
            .any(|skip| { skip.subject == "live export hook" && skip.reason == LATE_REASON }),
        "the plan row discloses the late attach: {:?}",
        engine.publish.plan.skipped
    );
    assert!(
        engine
            .publish.capture_facts
            .history
            .losses
            .contains_key(&("live export hook".to_string(), LATE_REASON.to_string())),
        "the history loss discloses the late attach: {:?}",
        engine.publish.capture_facts.history.losses
    );
    // A second settle files nothing more: the keep-row is deduplicated
    // and the withdrawn row stays gone.
    engine.settle_terminal_drain();
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == "live export hook" && skip.reason == LATE_REASON)
            .count(),
        1,
        "one late-attach row after a second settle: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Late-attach disclosure twin, getter subject: a landed manifest-getter
/// transient keeps its own typed row while the export subject (never
/// filed) keeps nothing — subjects settle independently.
#[test]
fn no_context_ledger_landed_getter_keeps_its_typed_late_attach_row() {
    const LATE_REASON: &str = "a manifest getter's process attached late under its loader context; calls made before the attach were not counted";
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let view = engine.view_table.views[0].id();
    engine.note_loader_context_gap(
        view,
        LoaderContextGapCause::MissingContext,
        LoaderContextGapSubject::ManifestGetter,
    );
    engine.mark_partial(
        "live manifest getter hook",
        "a manifest getter's process had no unique attached loader context",
    );
    engine.note_loader_context_attached(view, LoaderContextGapSubject::ManifestGetter);
    engine.settle_terminal_drain();
    child.close();
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live manifest getter hook" && skip.reason == LATE_REASON
        }),
        "the landed getter keeps its late-attach row: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.publish.plan.skipped.iter().any(|skip| {
            skip.subject == "live manifest getter hook" && skip.reason == LATE_REASON
        }),
        "the plan row discloses the late getter attach: {:?}",
        engine.publish.plan.skipped
    );
    assert!(
        engine.publish.capture_facts.history.losses.contains_key(&(
            "live manifest getter hook".to_string(),
            LATE_REASON.to_string()
        )),
        "the history loss discloses the late getter attach: {:?}",
        engine.publish.capture_facts.history.losses
    );
    assert!(
        !engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live export hook" && skip.reason.contains("attached late")
        }),
        "the never-filed export subject keeps nothing: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Late-attach guard twin: filings that never land (an ambiguity, a
/// still-unattached view) keep their original rows and gain no
/// late-attach row — the keep-row files only with a withdrawal.
#[test]
fn no_context_ledger_unlanded_filings_keep_no_late_attach_row() {
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let view = engine.view_table.views[0].id();
    engine.note_loader_context_gap(
        view,
        LoaderContextGapCause::Ambiguous,
        LoaderContextGapSubject::Export,
    );
    engine.mark_partial(
        "live export hook",
        "a refreshed provider had no unique attached loader context",
    );
    engine.note_loader_context_gap(
        view,
        LoaderContextGapCause::MissingContext,
        LoaderContextGapSubject::ManifestGetter,
    );
    engine.mark_partial(
        "live manifest getter hook",
        "a manifest getter's process had no unique attached loader context",
    );
    engine.settle_terminal_drain();
    child.close();
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live export hook"
                && skip.reason == "a refreshed provider had no unique attached loader context"
        }),
        "the ambiguity keeps its row: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live manifest getter hook"
                && skip.reason
                    == "a manifest getter's process had no unique attached loader context"
        }),
        "the unattached getter keeps its row: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        !engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.reason.contains("attached late")),
        "no late-attach row without a landing: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        !engine
            .publish.plan
            .skipped
            .iter()
            .any(|skip| skip.reason.contains("attached late")),
        "no late-attach plan row without a landing: {:?}",
        engine.publish.plan.skipped
    );
}

/// Settlement guard twin: a view that never gains a context keeps its
/// filed row at capture end.
#[test]
fn no_context_row_stays_at_capture_end_when_the_view_never_attaches() {
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let view = engine.view_table.views[0].id();
    engine.publish.modules[0].scanned.exports = vec!["C_GetFunctionList".into()];
    let outcome = engine.attach_refreshed_exports(view, &mut ScriptedSession::default(), &mut true);
    assert_eq!(outcome, (false, false, false, false));
    engine.settle_terminal_drain();
    child.close();
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live export hook"
                && skip.reason == "a refreshed provider had no unique attached loader context"
        }),
        "an unlanded arm keeps its row: {:?}",
        engine.publish.counters.object_skips
    );
}
