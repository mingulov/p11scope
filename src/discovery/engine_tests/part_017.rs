
/// The pure drain comparison counts any shrink below the low-water mark and
/// nothing else: each field shrinking counts, growth only does not, equal
/// does not, and a shrink wins even when another field grows.
#[test]
fn expected_target_exit_drain_counts_shrink_only() {
    let full = ExpectedTargetExitBlocked {
        views: 1,
        intents: 1,
        retirements: 1,
        ended: true,
        rejected: 1,
        loader_ids: 1,
        journal: true,
        batch: true,
        records: 1,
    };
    let shrink_cases: &[(&str, ExpectedTargetExitBlocked)] = &[
        ("views", ExpectedTargetExitBlocked { views: 0, ..full }),
        ("intents", ExpectedTargetExitBlocked { intents: 0, ..full }),
        (
            "retirements",
            ExpectedTargetExitBlocked {
                retirements: 0,
                ..full
            },
        ),
        (
            "ended",
            ExpectedTargetExitBlocked {
                ended: false,
                ..full
            },
        ),
        (
            "rejected",
            ExpectedTargetExitBlocked {
                rejected: 0,
                ..full
            },
        ),
        (
            "loader_ids",
            ExpectedTargetExitBlocked {
                loader_ids: 0,
                ..full
            },
        ),
        (
            "journal",
            ExpectedTargetExitBlocked {
                journal: false,
                ..full
            },
        ),
        (
            "batch",
            ExpectedTargetExitBlocked {
                batch: false,
                ..full
            },
        ),
        ("records", ExpectedTargetExitBlocked { records: 0, ..full }),
    ];
    for (name, current) in shrink_cases {
        assert!(
            current.drained_since(&full),
            "{name} shrinking counts as drain progress"
        );
    }
    let low = ExpectedTargetExitBlocked {
        views: 1,
        intents: 1,
        retirements: 1,
        ended: false,
        rejected: 1,
        loader_ids: 1,
        journal: false,
        batch: false,
        records: 1,
    };
    let growth_cases: &[(&str, ExpectedTargetExitBlocked)] = &[
        ("views", ExpectedTargetExitBlocked { views: 2, ..low }),
        ("intents", ExpectedTargetExitBlocked { intents: 2, ..low }),
        (
            "retirements",
            ExpectedTargetExitBlocked {
                retirements: 2,
                ..low
            },
        ),
        ("ended", ExpectedTargetExitBlocked { ended: true, ..low }),
        ("rejected", ExpectedTargetExitBlocked { rejected: 2, ..low }),
        (
            "loader_ids",
            ExpectedTargetExitBlocked {
                loader_ids: 2,
                ..low
            },
        ),
        (
            "journal",
            ExpectedTargetExitBlocked {
                journal: true,
                ..low
            },
        ),
        ("batch", ExpectedTargetExitBlocked { batch: true, ..low }),
        ("records", ExpectedTargetExitBlocked { records: 2, ..low }),
    ];
    for (name, current) in growth_cases {
        assert!(
            !current.drained_since(&low),
            "{name} growing alone does not count as drain progress"
        );
    }
    let all_grown = ExpectedTargetExitBlocked {
        views: 2,
        intents: 2,
        retirements: 2,
        ended: true,
        rejected: 2,
        loader_ids: 2,
        journal: true,
        batch: true,
        records: 2,
    };
    assert!(
        !all_grown.drained_since(&low),
        "growth in every field still does not count as drain progress"
    );
    assert!(
        !full.drained_since(&full),
        "equal snapshots do not count as drain progress"
    );
    assert!(
        !low.drained_since(&low),
        "equal snapshots do not count as drain progress"
    );
    assert!(
        (ExpectedTargetExitBlocked {
            views: 0,
            intents: 2,
            ..full
        })
        .drained_since(&full),
        "a shrink counts even when another field grows"
    );
    assert!(
        (ExpectedTargetExitBlocked {
            ended: false,
            views: 2,
            ..full
        })
        .drained_since(&full),
        "a clearing counts even when another field grows"
    );
}

/// Twin: once cancellation is requested, a stalled wait never trips: the
/// trip is suppressed after an operator stop. The all-clear latch still
/// runs everywhere.
#[test]
fn stalled_wait_with_cancellation_requested_does_not_trip() {
    let (mut engine, context) = Engine::retiring_loader_context(std::process::id());
    let view = ProcessViewId::for_test(0);
    engine.view_table.views.clear();
    engine.release_view_id(view);
    engine.retire.retirement_intents.clear();
    engine.view_table.scan_inputs.remove(&view);
    engine.arm_expected_target_exit(view);
    engine.expected_exit.expected_target_exit_since = Some(
        std::time::Instant::now()
            - EXPECTED_TARGET_EXIT_NO_PROGRESS_TIMEOUT
            - std::time::Duration::from_secs(1),
    );
    engine.set_cancel_flag(crate::run::mint_test_stop_token(true));
    let skips_before = engine.publish.counters.object_skips.clone();
    let mut session = ScriptedSession::default();
    engine
        .apply_quiesced_discovery(&mut session, Vec::new(), 0)
        .expect("a cancelled tick succeeds");
    assert!(
        !engine.expected_target_exit(),
        "a cancelled stall does not trip the bound"
    );
    assert!(
        engine.expected_exit.expected_target_exit_pending.is_some(),
        "the wait stays armed past cancellation"
    );
    assert_eq!(
        engine.publish.counters.object_skips.len(),
        skips_before.len(),
        "no trip mark once cancellation is requested: {:?}",
        engine.publish.counters.object_skips
    );
    engine
        .loader_registry
        .tombstone(context)
        .expect("tombstoning the drained loader context");
    engine
        .loader_registry
        .remove(context)
        .expect("draining the loader context");
    engine
        .apply_quiesced_discovery(&mut session, Vec::new(), 0)
        .expect("the draining batch succeeds");
    assert!(
        engine.expected_target_exit(),
        "the all-clear latches even when cancelled"
    );
    assert!(
        engine.expected_exit.expected_target_exit_pending.is_none(),
        "the all-clear disarms the wait"
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .all(|skip| !skip.reason.contains("cleanup was still pending")),
        "no trip reason on the all-clear path: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Twin: once the collected finish has started, a stalled wait never trips:
/// the trip is suppressed during the collected finish. The all-clear latch
/// still runs everywhere.
#[test]
fn stalled_wait_during_collected_finish_does_not_trip() {
    let (mut engine, context) = Engine::retiring_loader_context(std::process::id());
    let view = ProcessViewId::for_test(0);
    engine.view_table.views.clear();
    engine.release_view_id(view);
    engine.retire.retirement_intents.clear();
    engine.view_table.scan_inputs.remove(&view);
    engine.arm_expected_target_exit(view);
    engine.expected_exit.expected_target_exit_since = Some(
        std::time::Instant::now()
            - EXPECTED_TARGET_EXIT_NO_PROGRESS_TIMEOUT
            - std::time::Duration::from_secs(1),
    );
    engine.graph.collected_finish_actions = Some(usize::MAX);
    let skips_before = engine.publish.counters.object_skips.clone();
    let mut session = ScriptedSession::default();
    engine
        .apply_quiesced_discovery(&mut session, Vec::new(), 0)
        .expect("a finish tick succeeds");
    assert!(
        !engine.expected_target_exit(),
        "a stalled finish does not trip the bound"
    );
    assert!(
        engine.expected_exit.expected_target_exit_pending.is_some(),
        "the wait stays armed through the finish"
    );
    assert_eq!(
        engine.publish.counters.object_skips.len(),
        skips_before.len(),
        "no trip mark once the finish has started: {:?}",
        engine.publish.counters.object_skips
    );
    engine
        .loader_registry
        .tombstone(context)
        .expect("tombstoning the drained loader context");
    engine
        .loader_registry
        .remove(context)
        .expect("draining the loader context");
    engine
        .apply_quiesced_discovery(&mut session, Vec::new(), 0)
        .expect("the draining batch succeeds");
    assert!(
        engine.expected_target_exit(),
        "the all-clear latches even during the finish"
    );
    assert!(
        engine.expected_exit.expected_target_exit_pending.is_none(),
        "the all-clear disarms the wait"
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .all(|skip| !skip.reason.contains("cleanup was still pending")),
        "no trip reason on the all-clear path: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Twin: without the arm, empty views stay a loud failure — the yield
/// above covers only a settled expected removal, never a disappearance
/// nothing explains.
#[test]
fn unarmed_empty_views_still_fail_as_no_longer_retained() {
    let (mut engine, _context) = Engine::retiring_loader_context(std::process::id());
    let view = ProcessViewId::for_test(0);
    engine.view_table.views.clear();
    engine.release_view_id(view);
    engine.retire.retirement_intents.clear();
    engine.view_table.scan_inputs.remove(&view);
    assert!(engine.expected_exit.expected_target_exit_pending.is_none());
    let mut session = ScriptedSession::default();
    let error = engine
        .apply_quiesced_discovery(&mut session, Vec::new(), 0)
        .expect_err("unexplained empty views must still bail");
    assert!(
        format!("{error:#}").contains("the named process generation is no longer retained"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn expected_exit_requires_a_definitive_original_pin_result() {
    assert!(!retirement_ready_with(RetirementCause::ExpectedRemoval, || Ok(false)).unwrap());
    assert!(retirement_ready_with(RetirementCause::ExpectedRemoval, || Ok(true)).unwrap());
    assert!(
        retirement_ready_with(RetirementCause::ExpectedRemoval, || {
            Err("original pidfd poll failed".to_string())
        })
        .is_err(),
        "a transport error is loss, never exit evidence"
    );
    assert!(
        retirement_ready_with(RetirementCause::ExecRefresh, || {
            Err("must not poll".to_string())
        })
        .unwrap()
    );
}

/// Task 9.2 defect A. An ordinary dynamically linked target binds its live
/// loader context through the real arming path, so no capture publishes a
/// `discovery unavailable` skip for a loader that is plainly there. The
/// loader is located by reading only the retained executable's bounded
/// PT_INTERP metadata and matching `/proc/<pid>/maps`; `stat`'s `st_dev` is not
/// that representation: on a btrfs rootfs it is the subvolume's anonymous device,
/// so every comparison failed and every capture on such a host reported unavailable.
#[test]
fn an_ordinary_dynamic_target_binds_its_live_loader_context() {
    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let mut child = ChildGuard(
        std::process::Command::new("sh")
            .args(["-c", "printf R; kill -STOP $$"])
            .stdout(std::process::Stdio::piped())
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    let mut ready = [0_u8; 1];
    std::io::Read::read_exact(child.0.stdout.as_mut().unwrap(), &mut ready).unwrap();
    assert_eq!(ready, *b"R");
    let view = ProcessView::open(ProcessViewId::for_test(0), child.0.id()).unwrap();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Pid(child.0.id());
    engine.view_table.views.push(view);

    let mut session = ScriptedSession::default();
    let armed = engine.arm_loader_or_partial(
        0,
        &mut session,
        &mut true,
        &mut PendingViewRetirements::new(),
    );
    let contexts = engine.loader_registry.ids_for_view(ProcessViewId::for_test(0));
    let again = engine.arm_loader_or_partial(
        0,
        &mut session,
        &mut true,
        &mut PendingViewRetirements::new(),
    );
    child.0.kill().unwrap();
    child.0.wait().unwrap();
    armed.expect("arming an ordinary dynamic target is not a failure");
    assert!(!again.unwrap(), "an armed view changes nothing");
    assert_eq!(engine.loader.loader_arms, 1, "and is no second attempt");
    assert_eq!(
        engine.loader_registry.ids_for_view(ProcessViewId::for_test(0)),
        contexts
    );

    let skips = engine.publish.counters.object_skips.clone();
    let aggregate = engine.loader_discovery();
    assert_eq!(
        aggregate.strategies.debug_state_every_hit, 1,
        "the loader context must bind: {skips:?}"
    );
    assert_eq!(aggregate.strategies.unavailable, 0, "{skips:?}");
    assert_eq!(aggregate.dlopen_timing.none, 0, "{skips:?}");
    assert!(
        skips
            .iter()
            .all(|skip| render::capture_skipped_out(skip).reason != "discovery unavailable"),
        "an available loader never publishes a refused discovery skip: {skips:?}"
    );
}

/// Whole-group exit has no executable and no surviving filesystem owner.
/// Test the actual NotArmable guard before the separate generation postcheck.
#[test]
fn arming_a_view_without_an_executable_is_not_armable_not_partial() {
    assert_no_executable_loader_arm(false);
    assert_no_executable_loader_arm(true);
}

/// Its main thread has finished while another one runs, so the program goes on
/// without an executable link; a start time is not enough to arm it.
#[test]
fn a_start_time_only_zombie_cannot_bypass_full_image_custody() {
    let mut group = crate::process::cold_view_tests::ColdLeaderSubject::spawn(1);
    group.leave_leader();
    let pid = group.pid();
    let view =
        crate::process::start_time_pinned_process_view_for_test(ProcessViewId::for_test(0), pid)
            .unwrap();
    assert!(process::main_thread_finished(pid));
    assert!(view.still_the_same(), "another thread runs");
    assert_eq!(
        std::fs::read_link(format!("/proc/{pid}/exe")).map_err(|error| error.kind()),
        Err(std::io::ErrorKind::NotFound)
    );

    let mut engine = Engine::empty();
    engine.view_table.views.push(view);
    let mut session = ScriptedSession::default();
    let armed = engine.arm_loader_or_partial(
        0,
        &mut session,
        &mut true,
        &mut PendingViewRetirements::new(),
    );
    assert!(!armed.unwrap(), "weak custody never arms the dead leader");
    assert_eq!(
        engine.publish.counters.object_skips,
        [Skipped {
            subject: "live loader arming".into(),
            reason: "full-image custody requires the original pidfd".into(),
        }]
    );
    assert_eq!(
        engine.getter.loader_contexts,
        BTreeMap::from([(
            (ProcessViewId::for_test(0), LoaderAggregateKey::Unbound, false),
            LoaderContextClass {
                bound: false,
                initial_set: false,
            }
        ),])
    );
    assert!(
        engine
            .loader_registry
            .ids_for_view(ProcessViewId::for_test(0))
            .is_empty()
    );
    assert_eq!(engine.loader_discovery().strategies.unavailable, 1);
    group.call_three();
}

fn assert_no_executable_loader_arm(start_time_only: bool) {
    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let mut child = ChildGuard(
        std::process::Command::new("sleep")
            .arg("600")
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    wait_sleep_child_settled(child.0.id());
    let pid = child.0.id();
    let view = if start_time_only {
        crate::process::start_time_pinned_process_view_for_test(ProcessViewId::for_test(0), pid).unwrap()
    } else {
        ProcessView::open(ProcessViewId::for_test(0), pid).unwrap()
    };
    if !start_time_only {
        assert!(
            view.retained_pin().pidfd().is_ok(),
            "retain actual strong custody"
        );
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    child.0.kill().unwrap();
    // Exe disappearance can precede both stat's Z state and the original
    // pidfd's final readiness. Wait for the actual claimed zombie within the
    // same total bound. Never reap: the weak twin needs its unreaped start time.
    let exe = format!("/proc/{pid}/exe");
    while std::fs::read_link(&exe).is_ok() || !process::main_thread_finished(pid) {
        assert!(
            std::time::Instant::now() < deadline,
            "SIGKILLed child did not become an unreaped zombie"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    if !start_time_only {
        assert!(
            view.retained_pin()
                .wait_ready(Some(
                    deadline.saturating_duration_since(std::time::Instant::now())
                ))
                .unwrap(),
            "the retained original pidfd must prove whole-group exit"
        );
    }
    assert_eq!(
        std::fs::read_link(&exe).map_err(|error| error.kind()),
        Err(std::io::ErrorKind::NotFound),
        "the zombie fixture must present exe-ENOENT"
    );
    assert!(
        process::main_thread_finished(pid),
        "the fixture must retain stat Z"
    );
    assert!(!view.still_the_same());
    assert_eq!(view.original_exited(), Ok(true));

    let mut engine = Engine::empty();
    engine.view_table.views.push(view);
    let mut session = ScriptedSession::default();
    assert!(matches!(
        engine.arm_loader_for_view(
            0,
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
        ),
        Err(LoaderArmFailure::NotArmable)
    ));

    assert!(
        engine.publish.counters.object_skips.is_empty(),
        "NotArmable marks nothing: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.getter.loader_contexts.is_empty(),
        "NotArmable records no loader context"
    );
    assert!(
        engine
            .loader_registry
            .ids_for_view(ProcessViewId::for_test(0))
            .is_empty()
    );
    assert_eq!(engine.loader_discovery().strategies.unavailable, 0);
}

/// True when `/proc/<pid>/maps` text has an executable mapping of exactly
/// `image`. The kernel switches `/proc/<pid>/exe` in `begin_new_exec()`, before
/// `load_elf_binary()` maps the new image, so an exe link alone is not readiness.
fn maps_have_executable_image(maps: &str, image: &std::path::Path) -> bool {
    maps.lines().any(|line| {
        let mut fields = line.splitn(6, ' ');
        let _range = fields.next();
        let executable = fields
            .next()
            .is_some_and(|perms| perms.as_bytes().get(2) == Some(&b'x'));
        let path = fields.nth(3).map(str::trim_start);
        executable && path.is_some_and(|path| std::path::Path::new(path) == image)
    })
}

/// True when `maps` shows a settled child: the image has an executable
/// mapping and — for a dynamically linked image — its PT_INTERP loader has
/// one too (`None` loader: a static image, settled on the image alone).
/// Split out so the loader clause has a deterministic unit test;
/// `wait_sleep_child_settled` applies it to live `/proc` reads.
fn sleep_child_maps_settled(
    maps: &str,
    image: &std::path::Path,
    loader: Option<&std::path::Path>,
) -> bool {
    maps_have_executable_image(maps, image)
        && loader.is_none_or(|loader| maps_have_executable_image(maps, loader))
}

/// True when two consecutive full-maps snapshots show a stable child:
/// non-empty and byte-identical. Split out so the parked guarantee's
/// live test and unit test share one shape check.
fn maps_snapshots_stable(previous: &str, current: &str) -> bool {
    !current.is_empty() && previous == current
}

/// Spins of polling before a parked wait gives up loudly. Counted in
/// loop passes, not wall time, so a descheduled test thread cannot trip
/// it; startup resolves in a handful of wakeups.
const PARKED_MAX_SPINS: u32 = 10_000;

#[test]
fn exec_readiness_needs_the_new_images_executable_mapping() {
    let image = std::path::Path::new("/usr/bin/busybox");
    // The begin_new_exec() window: the exe link already names the image but
    // none of its segments are mapped yet.
    assert!(!maps_have_executable_image("", image));
    assert!(!maps_have_executable_image(
        "7ffd00000000-7ffd00021000 rw-p 00000000 00:00 0                          [stack]\n",
        image
    ));
    // A read-only first segment is not yet an executable mapping.
    assert!(!maps_have_executable_image(
        "560000000000-560000001000 r--p 00000000 00:23 42                         /usr/bin/busybox\n",
        image
    ));
    // Another file whose path merely ends like the image does not count.
    assert!(!maps_have_executable_image(
        "560000001000-560000002000 r-xp 00001000 00:23 43                         /opt/usr/bin/busybox\n",
        image
    ));
    assert!(maps_have_executable_image(
        "560000000000-560000001000 r--p 00000000 00:23 42                         /usr/bin/busybox\n\
         560000001000-560000090000 r-xp 00001000 00:23 42                         /usr/bin/busybox\n",
        image
    ));
}

#[test]
fn settle_readiness_needs_the_loaders_executable_mapping_too() {
    let image = std::path::Path::new("/usr/bin/sleep");
    let loader = std::path::Path::new("/lib64/ld-linux-x86-64.so.2");
    let image_row = "560000001000-560000002000 r-xp 00001000 00:23 42 /usr/bin/sleep\n";
    // Image mapped but the loader not yet: not settled (the loader clause).
    assert!(!sleep_child_maps_settled(image_row, image, Some(loader)));
    // A mapped-but-not-executable loader row does not count either.
    assert!(!sleep_child_maps_settled(
        "560000001000-560000002000 r-xp 00001000 00:23 42 /usr/bin/sleep\n\
         7f0000000000-7f0000001000 r--p 00000000 00:23 43 /lib64/ld-linux-x86-64.so.2\n",
        image,
        Some(loader),
    ));
    // Both executable: settled.
    assert!(sleep_child_maps_settled(
        "560000001000-560000002000 r-xp 00001000 00:23 42 /usr/bin/sleep\n\
         7f0000001000-7f0000002000 r-xp 00001000 00:23 43 /lib64/ld-linux-x86-64.so.2\n",
        image,
        Some(loader),
    ));
    // Static image (no loader): the image alone settles.
    assert!(sleep_child_maps_settled(image_row, image, None));
    // No image row: never settled, with or without a loader.
    assert!(!sleep_child_maps_settled("", image, Some(loader)));
    assert!(!sleep_child_maps_settled("", image, None));
}

#[test]
fn parked_fallback_needs_two_identical_nonempty_snapshots() {
    // Identical non-empty snapshots: stable.
    assert!(maps_snapshots_stable("a\n", "a\n"));
    // Anything empty: never stable (no maps read yet, or the race read air).
    assert!(!maps_snapshots_stable("", ""));
    assert!(!maps_snapshots_stable("", "a\n"));
    assert!(!maps_snapshots_stable("a\n", ""));
    // Any difference: the loader is still mapping.
    assert!(!maps_snapshots_stable("a\n", "a\nb\n"));
}

/// Task E1: a static executable (no PT_INTERP, so the locator returns
/// `None`) is NotArmable, not partial: silent `Ok(false)`, no mark, no
/// loader record, no `unavailable` growth.
#[test]
fn arming_a_static_executable_is_not_armable_not_partial() {
    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    // Canonicalized: the kernel may report the exe link through a
    // merged-/usr alias (e.g. /usr/bin/busybox for /bin/busybox).
    let busybox = std::fs::canonicalize("/bin/busybox").unwrap();
    let mut child = ChildGuard(
        std::process::Command::new(&busybox)
            .args(["sleep", "600"])
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    let pid = child.0.id();
    // Readiness: pre-exec the child is a fork of this dynamic test binary,
    // so only open the view once its exe link is the static busybox image.
    // The kernel switches that link in begin_new_exec(), before the new
    // image's segments are mapped, so also wait for its executable mapping.
    let exe = format!("/proc/{pid}/exe");
    let maps = format!("/proc/{pid}/maps");
    let mut spins = 0;
    let execed = || {
        std::fs::read_link(&exe).is_ok_and(|target| target == busybox)
            && std::fs::read_to_string(&maps)
                .is_ok_and(|maps| maps_have_executable_image(&maps, &busybox))
    };
    while !execed() {
        std::thread::sleep(std::time::Duration::from_millis(1));
        spins += 1;
        assert!(spins < 10_000, "busybox child never execed");
    }
    let view = ProcessView::open(ProcessViewId::for_test(0), pid).unwrap();

    let mut engine = Engine::empty();
    engine.view_table.views.push(view);
    let mut session = ScriptedSession::default();
    assert!(
        child.0.try_wait().unwrap().is_none(),
        "the static child is alive entering the arm"
    );
    let armed = engine.arm_loader_or_partial(
        0,
        &mut session,
        &mut true,
        &mut PendingViewRetirements::new(),
    );
    assert!(
        child.0.try_wait().unwrap().is_none(),
        "a NotArmable arm leaves the child alive"
    );
    child.0.kill().unwrap();
    child.0.wait().unwrap();
    assert!(!armed.unwrap(), "a static executable never arms");

    assert!(
        engine.publish.counters.object_skips.is_empty(),
        "NotArmable marks nothing: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.getter.loader_contexts.is_empty(),
        "NotArmable records no loader context"
    );
    assert!(
        engine
            .loader_registry
            .ids_for_view(ProcessViewId::for_test(0))
            .is_empty()
    );
    let aggregate = engine.loader_discovery();
    assert_eq!(aggregate.strategies.unavailable, 0);
    assert_eq!(aggregate.dlopen_timing.none, 0);
}

/// Task E1 pin: a genuine arm failure on a dynamic executable keeps
/// today's mark text byte-for-byte AND still records (unlike NotArmable).
/// The starved capture budget refuses the very first maps read.
#[test]
fn genuine_arm_failures_still_mark_partial() {
    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let mut child = ChildGuard(
        std::process::Command::new("sh")
            .args(["-c", "printf R; kill -STOP $$"])
            .stdout(std::process::Stdio::piped())
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    let mut ready = [0_u8; 1];
    std::io::Read::read_exact(child.0.stdout.as_mut().unwrap(), &mut ready).unwrap();
    assert_eq!(ready, *b"R");
    let pid = child.0.id();
    let view = ProcessView::open(ProcessViewId::for_test(0), pid).unwrap();
    let mut engine = Engine::empty();
    engine.view_table.views.push(view);
    engine.budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: ScanLimits::default().per_object_bytes,
        total_bytes: 0,
    });

    let mut session = ScriptedSession::default();
    let armed = engine.arm_loader_or_partial(
        0,
        &mut session,
        &mut true,
        &mut PendingViewRetirements::new(),
    );
    child.0.kill().unwrap();
    child.0.wait().unwrap();
    assert!(!armed.unwrap(), "a refused arm reports no change");

    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live loader arming"
                && skip.reason
                    == "capture attempted-I/O ceiling reached; remaining provider bytes were not read"
        }),
        "today's mark text is kept byte-for-byte: {:?}",
        engine.publish.counters.object_skips
    );
    assert_eq!(
        engine.loader_discovery().strategies.unavailable,
        1,
        "a genuine failure still records its context"
    );
}

/// An original that exited mid-arm leaves nothing to track: the dead view
/// can never produce a future loader hit, and its retirement (or the
/// descendant gap, when unmatched) already accounts the exit. The loader
/// aggregate stays silent exactly when the skip accounting does — no
/// `unavailable` growth, no mark — instead of filing a `loader_discovery`
/// gap for loads that cannot exist. Mirrors privileged run 43233958485
/// mt-system v6.12 (4 bound + 1 silent unbound, exact counts, hits=0):
/// a short-lived workload child lost the attach-precheck race after the
/// gate released, the prepared context was cancelled and removed, and the
/// stale record stuck to capture end. The reused-pid view makes the race
/// deterministic: a live pid (exe present at the arm entry check) with a
/// stale retained generation (postcheck lost, exit provable).
#[test]
fn arming_a_view_exited_mid_arm_is_silent_not_unavailable() {
    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let mut child = ChildGuard(
        std::process::Command::new("sleep")
            .arg("600")
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    wait_sleep_child_settled(child.0.id());
    let pid = child.0.id();
    let view = crate::process::reused_process_view_for_test(ProcessViewId::for_test(0), pid).unwrap();
    assert!(
        !view.still_the_same(),
        "the reused view must lose the generation postcheck"
    );
    assert_eq!(
        view.original_exited(),
        Ok(true),
        "the stale generation must prove the original exited"
    );
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Pid(pid);
    engine.view_table.views.push(view);

    let mut session = ScriptedSession::default();
    let armed = engine.arm_loader_or_partial(
        0,
        &mut session,
        &mut true,
        &mut PendingViewRetirements::new(),
    );
    child.0.kill().unwrap();
    child.0.wait().unwrap();
    armed.expect("an expected exit mid-arm is not an arm failure");

    assert!(
        engine.publish.counters.object_skips.is_empty(),
        "an expected exit marks nothing: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.getter.loader_contexts.is_empty(),
        "an exited view records no loader context"
    );
    assert!(
        engine
            .loader_registry
            .ids_for_view(ProcessViewId::for_test(0))
            .is_empty()
    );
    let aggregate = engine.loader_discovery();
    assert_eq!(aggregate.strategies.unavailable, 0);
    assert_eq!(aggregate.dlopen_timing.none, 0);
}

/// A quiescent child whose `execve` and dynamic-linker startup have already
/// completed before [`SettledChild::spawn`] returns. Writing `"ok\n"` from
/// `sh` proves `ld-linux` RELRO protections and initial mappings are static
/// before reading `/proc/<pid>/maps`, and blocking on `read _` prevents timed
/// `sleep` exits under parallel load.
pub(super) struct SettledChild {
    child: std::process::Child,
    _stdin: Option<std::process::ChildStdin>,
    live: bool,
}
