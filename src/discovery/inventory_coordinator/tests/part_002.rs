
pub(super) fn pin_prearm_proved_for_test(
    paths: &[PathBuf],
) -> crate::discovery::identity::PrearmProvedPinning {
    crate::discovery::identity::pin_prearm_proved_in_views_with_budget(
        paths,
        &[],
        None,
        0,
        0,
        &mut crate::discovery::scan::CaptureWorkBudget::default(),
    )
    .expect("test pre-arm proves")
}

/// Task-3 C4 twin: pre-arm pins file through `acquire()` without
/// reopening — the same fds the prove phase held — with per-object
/// trusted gaps for the excess and the reservation released after.
#[test]
fn handle_table_prearm_pins_file_through_acquire_without_reopening() {
    let dir = tempfile::tempdir().unwrap();
    let mut paths = Vec::new();
    for n in 0..2 {
        let path = dir.path().join(format!("prearm{n}.so"));
        std::fs::copy("/bin/sh", &path).unwrap();
        paths.push(path);
    }
    let proved = crate::discovery::identity::pin_prearm_proved_in_views_with_budget(
        &paths,
        &[],
        None,
        0,
        0,
        &mut crate::discovery::scan::CaptureWorkBudget::default(),
    )
    .expect("test pre-arm proves");
    assert!(proved.skipped.is_empty(), "{:?}", proved.skipped);
    assert_eq!(proved.proved.len(), 2);
    use std::os::unix::io::AsRawFd as _;
    let proved_fds: Vec<i32> = proved
        .proved
        .iter()
        .map(|object| object.proved.file.as_raw_fd())
        .collect();
    let mut coordinator = InventoryCoordinator::new_with_budget(
        Scope::Pid(std::process::id()),
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
        crate::capacity::inventory_endpoint_budget(None).unwrap(),
    )
    .unwrap();
    coordinator.set_prearm_pinning(proved);
    let prearm = coordinator.prearm_watch.prearm.as_ref().expect("pre-arm retained");
    assert_eq!(prearm.pins.pinned().count(), 2);
    assert_eq!(prearm.inputs.len(), 2);
    let held = prearm.pins.filed_fds_for_test();
    assert_eq!(held.len(), 2);
    for fd in &proved_fds {
        assert!(
            held.contains(fd),
            "the filed handle is the proved fd, never a reopen: {held:?} vs {proved_fds:?}"
        );
    }
    assert_eq!(
        coordinator.engine.handle_table_mut().scan_cap(),
        coordinator.engine.handle_table_mut().cap(),
        "the reservation releases after set_prearm_pinning"
    );
}

#[test]
fn prearm_proved_offsets_enter_the_inventory_attach_set() {
    // Absorb half: proved offsets appear in the inventory attach set
    // with retained-FD custody (the from_plan preconditions:
    // valid Inventory plan, retained pins, held-fd bytes, unchanged);
    // the watch opens unarmed over the declared proved set.
    let dir = tempfile::tempdir().unwrap();
    let provider = prearm_provider_with_proved_exports(dir.path(), "proved");
    let bytes = std::fs::read(&provider).unwrap();
    let pinning = pin_prearm_proved_for_test(&[provider]);
    assert_eq!(pinning.proved.len(), 1);
    let proved: BTreeSet<String> = pinning.proved[0]
        .input
        .proved
        .iter()
        .map(|(name, _)| name.clone())
        .collect();
    assert_eq!(
        proved,
        BTreeSet::from(["C_GetFunctionList".to_string(), "C_Initialize".to_string()]),
        "the fixture proves exactly its two standard-name functions"
    );
    let skipped: Vec<String> = pinning.proved[0]
        .input
        .non_executable
        .iter()
        .map(|(name, _)| name.clone())
        .collect();
    assert_eq!(skipped, Vec::<String>::new()); // Ruling A: OBJECT C_Finalize uncovered, in neither list.
    let proved_offsets: BTreeSet<u64> = pinning.proved[0]
        .input
        .proved
        .iter()
        .map(|(_, offset)| *offset)
        .collect();

    let mut coordinator = coordinator();
    coordinator.set_prearm_pinning(pinning);
    coordinator.absorb_prearm_plan(1_000);
    let delta = coordinator.take_target_delta();
    assert_eq!(
        delta.endpoints.len(),
        2,
        "both proved offsets attach, nothing else"
    );
    assert_eq!(delta.objects.len(), 1, "one retained object");
    assert_eq!(
        delta
            .endpoints
            .iter()
            .map(|endpoint| endpoint.file_offset)
            .collect::<BTreeSet<_>>(),
        proved_offsets,
    );
    for endpoint in &delta.endpoints {
        let target = coordinator
            .attach_set()
            .target(endpoint.object)
            .expect("every pre-arm endpoint resolves to a retained target");
        assert!(
            target.attach_path().starts_with("/proc/self/fd/"),
            "attach via the held FD, never a reopened pathname"
        );
        assert_eq!(
            std::fs::read(target.attach_path()).unwrap(),
            bytes,
            "the held FD reads the pinned bytes"
        );
        assert!(target.check_unchanged().unwrap());
    }
    let rows = coordinator.prearm_rows();
    assert_eq!(rows.len(), 1);
    let watch = rows[0]
        .watch
        .as_ref()
        .expect("an absorbed input has a watch");
    assert_eq!(watch.state, crate::render::PrearmWatchState::PinnedUnarmed);
    assert_eq!(watch.since_ns, None);
}

#[test]
fn prearm_never_mapped_watch_bounds_and_cancels() {
    // Never-mapped half: a never-mapped pre-arm input renders a bounded
    // watch and never attaches by guess; scope end closes the watch
    // exactly once.
    let dir = tempfile::tempdir().unwrap();
    let provider = prearm_provider_with_proved_exports(dir.path(), "never-mapped");
    let bytes = std::fs::read(&provider).unwrap();
    let pinning = pin_prearm_proved_for_test(&[provider]);
    let mut coordinator = coordinator();
    coordinator.set_prearm_pinning(pinning);
    coordinator.absorb_prearm_plan(1_000);

    // No-attach-by-guess guard: every absorbed endpoint resolves to a
    // held pin of this pinning (fd bytes), never by path.
    let delta = coordinator.take_target_delta();
    assert_eq!(delta.endpoints.len(), 2);
    for endpoint in &delta.endpoints {
        let target = coordinator
            .attach_set()
            .target(endpoint.object)
            .expect("retained target");
        assert!(target.attach_path().starts_with("/proc/self/fd/"));
        assert_eq!(std::fs::read(target.attach_path()).unwrap(), bytes);
    }

    // Open watch: pinned, unarmed, no arm instant, no end — and no
    // attach keys (its watch speaks).
    let rows = coordinator.prearm_rows();
    assert_eq!(rows.len(), 1);
    assert!(!rows[0].mapped);
    let watch = rows[0].watch.as_ref().unwrap();
    assert_eq!(watch.state, crate::render::PrearmWatchState::PinnedUnarmed);
    assert_eq!(watch.since_ns, None);
    assert_eq!(watch.until_ns, None);
    assert_eq!(watch.ended_by, None);
    assert!(rows[0].attached_at_ns.is_none());
    assert!(rows[0].unobserved_windows.is_none());

    // Real cancellation: scope end closes exactly once; the wait ended
    // unarmed — coverage was never claimed.
    coordinator.finish_prearm_watches(crate::render::PrearmWatchEnd::ScopeEnd, Some(9_000));
    let rows = coordinator.prearm_rows();
    let watch = rows[0].watch.as_ref().unwrap();
    assert_eq!(watch.state, crate::render::PrearmWatchState::Ended);
    assert_eq!(
        watch.ended_by,
        Some(crate::render::PrearmWatchEnd::ScopeEnd)
    );
    assert_eq!(watch.until_ns, Some(9_000));
    assert_eq!(watch.since_ns, None);
    coordinator.finish_prearm_watches(crate::render::PrearmWatchEnd::ScopeEnd, Some(10_000));
    let again = coordinator.prearm_rows();
    assert_eq!(
        again[0].watch.as_ref().unwrap().until_ns,
        Some(9_000),
        "until_ns is set exactly once"
    );
}

#[test]
fn prearm_same_path_replacement_keeps_pinned_inode_and_reports_change() {
    // Replacement half (mirrors RED-4 through the same retained owner):
    // rename-over keeps the old inode behind /proc/self/fd and discloses
    // the change as a bracket + ended watch + changed-identity gap.
    use std::os::unix::fs::MetadataExt as _;
    let dir = tempfile::tempdir().unwrap();
    let provider = prearm_provider_with_proved_exports(dir.path(), "replaced");
    let old_bytes = std::fs::read(&provider).unwrap();
    let old_ino = std::fs::metadata(&provider).unwrap().ino();
    let pinning = pin_prearm_proved_for_test(std::slice::from_ref(&provider));
    let mut coordinator = coordinator();
    coordinator.set_prearm_pinning(pinning);
    coordinator.absorb_prearm_plan(crate::attach::monotonic_ns().expect("monotonic clock"));

    std::thread::sleep(std::time::Duration::from_millis(20)); // ctime granularity margin
    let other_src = dir.path().join("other.c");
    std::fs::write(&other_src, "int g(void){return 2;}\n").unwrap();
    let other = dir.path().join("other.so");
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&other)
            .arg(&other_src)
            .status()
            .unwrap()
            .success()
    );
    std::fs::rename(&other, &provider).unwrap();

    // Custody: the held old inode survives, never retargeted.
    let delta = coordinator.take_target_delta();
    assert_eq!(delta.endpoints.len(), 2);
    for endpoint in &delta.endpoints {
        let target = coordinator.attach_set().target(endpoint.object).unwrap();
        assert_eq!(std::fs::read(target.attach_path()).unwrap(), old_bytes);
    }

    // Per-object disclosure: the refresh attributes exactly this object,
    // once (sticky).
    let changed = coordinator.refresh_prearm_object_changes();
    assert_eq!(
        changed.len(),
        1,
        "the refresh attributes the replaced object"
    );
    assert!(
        coordinator.refresh_prearm_object_changes().is_empty(),
        "change evidence is sticky: the second refresh reports nothing new"
    );

    // The watch ends with the bracket; the first end wins over the later
    // scope end.
    let stop = crate::attach::monotonic_ns().expect("monotonic clock");
    coordinator.finish_prearm_watches(crate::render::PrearmWatchEnd::ScopeEnd, Some(stop));
    let rows = coordinator.prearm_rows();
    let watch = rows[0].watch.as_ref().unwrap();
    assert_eq!(watch.state, crate::render::PrearmWatchState::Ended);
    assert_eq!(
        watch.ended_by,
        Some(crate::render::PrearmWatchEnd::ObjectChanged)
    );
    let bracket = watch
        .changed
        .as_ref()
        .expect("a detected change publishes its bracket");
    assert_eq!(bracket.previous_ino, old_ino);
    assert!(bracket.last_ok_ns > 0);
    assert!(
        bracket.detected_ns >= bracket.last_ok_ns,
        "the bracket orders last-ok before detection: {bracket:?}"
    );
    assert_eq!(watch.until_ns, Some(bracket.detected_ns));

    // Run-level loss accounting: the changed-identity gap names it (the
    // inventory idiom for declared-incomplete coverage).
    coordinator.registry_mut().publish();
    let gaps = coordinator.registry().gaps();
    assert!(
        gaps.iter().any(|gap| gap.subject
            == crate::discovery::inventory_attach_set::CHANGED_SUBJECT
            && gap.reason.contains("changed identity")),
        "a changed pre-arm object stages the changed-identity gap: {:?}",
        gaps.iter().map(|gap| &gap.subject).collect::<Vec<_>>()
    );
}

#[test]
fn prearm_absorb_without_pinning_changes_nothing() {
    // Guard: absorbing with no retained pinning is a no-op — a capture
    // without --prearm-module is untouched.
    let mut coordinator = coordinator();
    coordinator.absorb_prearm_plan(1_000);
    assert!(coordinator.take_target_delta().is_empty());
    assert!(coordinator.prearm_rows().is_empty());
}

#[test]
fn prearm_without_proved_offsets_is_unavailable_with_zero_endpoints() {
    // A pin with no proved offsets never arms, holds zero endpoints, and
    // is still disclosed (Detailed-lane parity: the fresh RED-4 wait).
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("prearm-empty.c");
    std::fs::write(&src, "int prearm_empty_marker;\n").unwrap();
    let provider = dir.path().join("prearm-empty.so");
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&provider)
            .arg(&src)
            .status()
            .unwrap()
            .success()
    );
    let pinning = pin_prearm_proved_for_test(&[provider]);
    assert!(pinning.proved[0].input.proved.is_empty());
    let mut coordinator = coordinator();
    coordinator.set_prearm_pinning(pinning);
    coordinator.absorb_prearm_plan(1_000);
    assert!(coordinator.take_target_delta().is_empty());
    let rows = coordinator.prearm_rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].watch.as_ref().unwrap().state,
        crate::render::PrearmWatchState::Unavailable
    );
    assert!(rows[0].attached_at_ns.is_none());
    assert!(rows[0].unobserved_windows.is_none());
}

#[test]
fn prearm_beyond_run_budget_is_refused_whole_with_declared_watch() {
    // No admission-cap change: past the run budget the pre-arm module is
    // refused whole by name (a plan-level refusal the attach set
    // verdicts refused and this absorb discloses as a run gap); the
    // watch keeps its declared set with zero linked endpoints (the
    // operator declaration stands). Positive half: a fitting budget
    // admits every proved offset. (The exact admit threshold is the
    // merge's inherited reserve rule, not this packet's to dictate.)
    for (budget_endpoints, admitted) in [(1u64, false), (4096u64, true)] {
        let dir = tempfile::tempdir().unwrap();
        let provider =
            prearm_provider_with_proved_exports(dir.path(), &format!("budget-{budget_endpoints}"));
        let pinning = pin_prearm_proved_for_test(&[provider]);
        let mut coordinator = InventoryCoordinator::new_with_budget(
            Scope::Pid(std::process::id()),
            HookRegistry::builtin(),
            Vec::new(),
            vec![],
            OsProcessSource,
            RegistryLimits::default_limits(),
            crate::capacity::inventory_endpoint_budget(Some(budget_endpoints)).unwrap(),
        )
        .unwrap();
        coordinator.set_prearm_pinning(pinning);
        let object = coordinator
            .prearm_watch.prearm
            .as_ref()
            .expect("pre-arm retained")
            .pins
            .pinned()
            .next()
            .unwrap()
            .id;
        coordinator.absorb_prearm_plan(1_000);
        let delta = coordinator.take_target_delta();
        coordinator.registry_mut().publish();
        let gaps = coordinator.registry().gaps();
        let refused = gaps
            .iter()
            .find(|gap| gap.subject == crate::discovery::inventory_attach_set::REFUSED_SUBJECT);
        let rows = coordinator.prearm_rows();
        assert_eq!(rows.len(), 1);
        let watch = rows[0].watch.as_ref().unwrap();
        assert_eq!(
            watch.state,
            crate::render::PrearmWatchState::PinnedUnarmed,
            "budget {budget_endpoints}: the declared watch stands"
        );
        assert_eq!(
            coordinator.prearm_declared_endpoints(object).unwrap().len(),
            2,
            "budget {budget_endpoints}: the declaration is intact"
        );
        if admitted {
            assert_eq!(delta.endpoints.len(), 2, "budget {budget_endpoints}");
            assert!(
                refused.is_none(),
                "budget {budget_endpoints}: no refusal gap"
            );
        } else {
            assert!(delta.endpoints.is_empty(), "budget {budget_endpoints}");
            let Some(gap) = refused else {
                panic!("budget {budget_endpoints}: the refusal gap names it");
            };
            assert!(
                gap.reason.contains("refused 2 proved offsets"),
                "budget {budget_endpoints}: the gap names the plan refusal: {}",
                gap.reason
            );
        }
    }
}

#[test]
fn prearm_receipt_stamps_arm_the_declared_set() {
    // Full declared set + every member's real stamp arms the watch at
    // the max stamp; attached_at merges from the lane's own stamps; the
    // never-mapped input carries no window (its watch speaks) and no
    // exactness is claimed without proof. Partial attachment stays
    // unarmed (R2-D1-4); without a use/health feed the watch stays
    // armed, never armed_idle (no quiet claim without the feed).
    use crate::attach::capture::AttachedEndpoint;
    let dir = tempfile::tempdir().unwrap();
    let provider = prearm_provider_with_proved_exports(dir.path(), "armed");
    let pinning = pin_prearm_proved_for_test(&[provider]);
    let mut coordinator = coordinator();
    coordinator.set_prearm_pinning(pinning);
    coordinator.absorb_prearm_plan(1_000);
    let delta = coordinator.take_target_delta();
    assert_eq!(delta.endpoints.len(), 2);
    coordinator.begin_capture_coverage(CaptureScopeCoverage::System);

    coordinator.note_extend_receipt(
        &ExtendReceipt {
            attached: vec![AttachedEndpoint {
                id: delta.endpoints[0].id,
                object: delta.endpoints[0].object,
                at_ns: 2_000,
            }],
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    assert_eq!(
        coordinator.prearm_rows()[0].watch.as_ref().unwrap().state,
        crate::render::PrearmWatchState::PinnedUnarmed,
        "partial attachment remains unarmed for the declared set"
    );

    coordinator.note_extend_receipt(
        &ExtendReceipt {
            attached: vec![
                AttachedEndpoint {
                    id: delta.endpoints[0].id,
                    object: delta.endpoints[0].object,
                    at_ns: 2_000,
                },
                AttachedEndpoint {
                    id: delta.endpoints[1].id,
                    object: delta.endpoints[1].object,
                    at_ns: 3_000,
                },
            ],
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    let rows = coordinator.prearm_rows();
    let watch = rows[0].watch.as_ref().unwrap();
    assert_eq!(watch.state, crate::render::PrearmWatchState::Armed);
    assert_eq!(watch.since_ns, Some(3_000));
    assert_eq!(rows[0].attached_at_ns, Some(3_000));
    assert!(
        rows[0].unobserved_windows.is_none(),
        "never-mapped pre-arm carries no window: its watch speaks"
    );
}

#[test]
fn prearm_armed_watch_clamps_to_frozen_stop() {
    // C1: the watch end is the frozen first-stop boundary from
    // `end_capture_coverage`, never a later publication read. Armed at
    // 3000, coverage ends at 5000, the terminal close samples 9000 (the
    // blind tail after detach): the published `until` stays 5000.
    use crate::attach::capture::AttachedEndpoint;
    let dir = tempfile::tempdir().unwrap();
    let provider = prearm_provider_with_proved_exports(dir.path(), "frozen-stop");
    let pinning = pin_prearm_proved_for_test(&[provider]);
    let mut coordinator = coordinator();
    coordinator.set_prearm_pinning(pinning);
    coordinator.absorb_prearm_plan(1_000);
    let delta = coordinator.take_target_delta();
    assert_eq!(delta.endpoints.len(), 2);
    coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            attached: vec![
                AttachedEndpoint {
                    id: delta.endpoints[0].id,
                    object: delta.endpoints[0].object,
                    at_ns: 2_000,
                },
                AttachedEndpoint {
                    id: delta.endpoints[1].id,
                    object: delta.endpoints[1].object,
                    at_ns: 3_000,
                },
            ],
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    assert_eq!(
        coordinator.prearm_rows()[0].watch.as_ref().unwrap().state,
        crate::render::PrearmWatchState::Armed,
    );
    coordinator.end_capture_coverage(5_000);
    coordinator.finish_prearm_watches(crate::render::PrearmWatchEnd::ScopeEnd, Some(9_000));
    let watch = *coordinator.prearm_rows()[0].watch.as_ref().unwrap();
    assert_eq!(watch.until_ns, Some(5_000));
    assert_eq!(
        watch.ended_by,
        Some(crate::render::PrearmWatchEnd::ScopeEnd)
    );
}

#[test]
fn prearm_armed_watch_truncates_for_health_loss() {
    // I2 (health_loss): a lossy capture truncates the armed interval at
    // the last proven-clean bound instead of riding to the natural end.
    // Armed at 3000, last clean read at 4000, health regressed after:
    // the watch ends `health_loss` with `until` 4000, not `scope_end`.
    use crate::attach::capture::AttachedEndpoint;
    let dir = tempfile::tempdir().unwrap();
    let provider = prearm_provider_with_proved_exports(dir.path(), "health-loss");
    let pinning = pin_prearm_proved_for_test(&[provider]);
    let mut coordinator = coordinator();
    coordinator.set_prearm_pinning(pinning);
    coordinator.absorb_prearm_plan(1_000);
    let delta = coordinator.take_target_delta();
    coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            attached: vec![
                AttachedEndpoint {
                    id: delta.endpoints[0].id,
                    object: delta.endpoints[0].object,
                    at_ns: 2_000,
                },
                AttachedEndpoint {
                    id: delta.endpoints[1].id,
                    object: delta.endpoints[1].object,
                    at_ns: 3_000,
                },
            ],
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    {
        let capture = coordinator.coverage.capture.as_mut().expect("native coverage");
        capture.last_clean_ns = Some(4_000);
        capture.health_unproven = Some("scripted witness health loss".to_string());
    }
    coordinator.end_capture_coverage(5_000);
    coordinator.finish_prearm_watches(crate::render::PrearmWatchEnd::ScopeEnd, Some(5_000));
    let watch = *coordinator.prearm_rows()[0].watch.as_ref().unwrap();
    assert_eq!(
        watch.ended_by,
        Some(crate::render::PrearmWatchEnd::HealthLoss)
    );
    assert_eq!(watch.until_ns, Some(4_000));
}

#[test]
fn prearm_armed_watch_truncates_for_scope_uncertain() {
    // I2 (scope_uncertain): custody loss truncates with the scope cause
    // at the same proven-clean bound.
    use crate::attach::capture::AttachedEndpoint;
    let dir = tempfile::tempdir().unwrap();
    let provider = prearm_provider_with_proved_exports(dir.path(), "scope-uncertain");
    let pinning = pin_prearm_proved_for_test(&[provider]);
    let mut coordinator = coordinator();
    coordinator.set_prearm_pinning(pinning);
    coordinator.absorb_prearm_plan(1_000);
    let delta = coordinator.take_target_delta();
    coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            attached: vec![
                AttachedEndpoint {
                    id: delta.endpoints[0].id,
                    object: delta.endpoints[0].object,
                    at_ns: 2_000,
                },
                AttachedEndpoint {
                    id: delta.endpoints[1].id,
                    object: delta.endpoints[1].object,
                    at_ns: 3_000,
                },
            ],
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    {
        let capture = coordinator.coverage.capture.as_mut().expect("native coverage");
        capture.last_clean_ns = Some(4_000);
        capture.unproven = Some("scripted custody loss".to_string());
    }
    coordinator.end_capture_coverage(5_000);
    coordinator.finish_prearm_watches(crate::render::PrearmWatchEnd::ScopeEnd, Some(5_000));
    let watch = *coordinator.prearm_rows()[0].watch.as_ref().unwrap();
    assert_eq!(
        watch.ended_by,
        Some(crate::render::PrearmWatchEnd::ScopeUncertain)
    );
    assert_eq!(watch.until_ns, Some(4_000));
}

#[test]
fn prearm_counter_rise_through_witness_batches_truncates() {
    // A counter rise through `note_witness_batch` truncates the armed
    // interval at the loss baseline even when a later clean sweep would
    // otherwise wash the loss away: armed at 3000, clean read at 3200,
    // regression dated at baseline 3200 (read 3600), clean read at 4000,
    // stop at 5000. The watch ends `health_loss` with `until` 3200, not
    // `scope_end` at 5000.
    use crate::attach::capture::AttachedEndpoint;
    let dir = tempfile::tempdir().unwrap();
    let provider = prearm_provider_with_proved_exports(dir.path(), "counter-rise");
    let pinning = pin_prearm_proved_for_test(&[provider]);
    let mut coordinator = coordinator();
    coordinator.set_prearm_pinning(pinning);
    coordinator.absorb_prearm_plan(1_000);
    let delta = coordinator.take_target_delta();
    coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            attached: vec![
                AttachedEndpoint {
                    id: delta.endpoints[0].id,
                    object: delta.endpoints[0].object,
                    at_ns: 2_000,
                },
                AttachedEndpoint {
                    id: delta.endpoints[1].id,
                    object: delta.endpoints[1].object,
                    at_ns: 3_000,
                },
            ],
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    assert_eq!(
        coordinator.prearm_rows()[0].watch.as_ref().unwrap().state,
        crate::render::PrearmWatchState::Armed,
    );
    let mut clean_before = witness_batch();
    clean_before.custody = ScopeCustody::System;
    clean_before.health_baseline_ns = 1_000;
    clean_before.health_read_ns = 3_200;
    clean_before.rows_anchor_ns = 3_201;
    clean_before.rows_read_ns = 3_201;
    clean_before.counts_read_ns = 3_201;
    coordinator.note_witness_batch(&clean_before);
    let mut regressed = witness_batch();
    regressed.custody = ScopeCustody::System;
    regressed.health_baseline_ns = 3_200;
    regressed.health_read_ns = 3_600;
    regressed.health_regression =
        Some("native capture health counters rose: EVIDENCE[1] 0->1".into());
    regressed.rows_anchor_ns = 3_601;
    regressed.rows_read_ns = 3_601;
    regressed.counts_read_ns = 3_601;
    coordinator.note_witness_batch(&regressed);
    let mut clean_after = witness_batch();
    clean_after.custody = ScopeCustody::System;
    clean_after.health_baseline_ns = 3_600;
    clean_after.health_read_ns = 4_000;
    clean_after.rows_anchor_ns = 4_001;
    clean_after.rows_read_ns = 4_001;
    clean_after.counts_read_ns = 4_001;
    coordinator.note_witness_batch(&clean_after);
    coordinator.end_capture_coverage(5_000);
    coordinator.finish_prearm_watches(crate::render::PrearmWatchEnd::ScopeEnd, Some(5_000));
    let watch = *coordinator.prearm_rows()[0].watch.as_ref().unwrap();
    assert_eq!(
        watch.ended_by,
        Some(crate::render::PrearmWatchEnd::HealthLoss)
    );
    assert_eq!(watch.until_ns, Some(3_200));
    assert!(
        watch.until_ns.is_some_and(|until| until <= 3_200),
        "truncation never rides past the loss baseline: {watch:?}"
    );
}

#[test]
fn prearm_mapped_rows_emit_pre_attach_and_undeclared_windows() {
    // Window-emission half: a registry module record matching the pinned
    // object (`mapped == true`) with the declared set stamped [1000 →
    // 3000] emits exactly one `pre_attach` window over the scope start;
    // one attached same-object endpoint outside the declared set adds
    // the `mapped_unattached` window without moving the declared attach
    // instant; partial stamps emit nothing (a subset maximum is not
    // readiness).
    use crate::attach::capture::AttachedEndpoint;
    let dir = tempfile::tempdir().unwrap();
    let provider = prearm_provider_with_proved_exports(dir.path(), "windowed");
    let pinning = pin_prearm_proved_for_test(&[provider]);
    let mut coordinator = coordinator();
    coordinator.set_prearm_pinning(pinning);
    let summary = coordinator
        .prearm_watch.prearm
        .as_ref()
        .expect("pre-arm retained")
        .pins
        .pinned()
        .next()
        .expect("one pinned object");
    let object = summary.id;
    let (key, sha256) = (summary.key, summary.sha256.to_string());
    coordinator.absorb_prearm_plan(1_000);
    let delta = coordinator.take_target_delta();
    assert_eq!(delta.endpoints.len(), 2);
    coordinator.begin_capture_coverage(CaptureScopeCoverage::System);

    // The mapped join: a registry module record naming the pinned file
    // (physical key + retained digest).
    coordinator.registry_mut().scripted_module_edge(
        ModuleKey::physical(
            key.device.major,
            key.device.minor,
            key.inode,
            Some(sha256),
            "/scripted/prearm.so",
        ),
        CallerId(7),
    );

    // Partial stamps: one member only — mapped but no window.
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            attached: vec![AttachedEndpoint {
                id: delta.endpoints[0].id,
                object: delta.endpoints[0].object,
                at_ns: 2_000,
            }],
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    let rows = coordinator.prearm_rows();
    assert!(rows[0].mapped);
    assert!(rows[0].attached_at_ns.is_none());
    assert!(
        rows[0].unobserved_windows.is_none(),
        "a subset maximum is not declared-set readiness"
    );

    // Full declared set: the base window over [scope start, max].
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            attached: vec![
                AttachedEndpoint {
                    id: delta.endpoints[0].id,
                    object: delta.endpoints[0].object,
                    at_ns: 2_000,
                },
                AttachedEndpoint {
                    id: delta.endpoints[1].id,
                    object: delta.endpoints[1].object,
                    at_ns: 3_000,
                },
            ],
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    let rows = coordinator.prearm_rows();
    assert_eq!(rows[0].attached_at_ns, Some(3_000));
    assert_eq!(
        rows[0].unobserved_windows,
        Some(vec![crate::render::UnobservedWindow {
            start_ns: 1_000,
            end_ns: 3_000,
            reason: crate::render::UnobservedReason::PreAttach,
        }]),
    );

    // One same-object endpoint outside the declared set (a later
    // scan-corroborated offset): absorbed straight into the attach
    // set, never into the declared watch.
    let declared = coordinator
        .prearm_declared_endpoints(object)
        .expect("the declared set stands");
    let extra_offset = declared.iter().map(|key| key.file_offset).max().unwrap() + 0x1000;
    let path = coordinator
        .prearm_watch.prearm
        .as_ref()
        .expect("retained pinning")
        .inputs[0]
        .path
        .clone();
    let budget = coordinator.attach_set.budget();
    let mut extra = crate::plan::AttachPlan::from_slots_with_policy(
        vec![crate::plan::Slot {
            index: 0,
            descriptor_index: 0,
            object,
            object_path: path.clone(),
            file_offset: extra_offset,
            names: vec!["C_Sign".to_string()],
            aliased: false,
            semantics: p11scope_ebpf_common::SlotSemantics::COUNT_ONLY,
            semantic_authorized: false,
            semantic_ambiguous: false,
            fork_safe: false,
            module_ids: vec![crate::plan::ModuleId(0)],
        }],
        crate::plan::AdmissionPolicy::Inventory(budget),
    )
    .expect("one extra slot lowers");
    extra.modules.push(crate::plan::ModuleSummary {
        id: crate::plan::ModuleId(0),
        object,
        key,
        path,
        tables: Vec::new(),
        interfaces: 0,
        source: "scan",
        corroborated: false,
        skipped: Vec::new(),
        admission_class: None,
    });
    let pins = coordinator
        .prearm_watch.prearm
        .as_ref()
        .expect("retained pinning")
        .pins
        .clone();
    let absorbed = coordinator.attach_set.absorb(&extra, &pins);
    assert_eq!(
        absorbed.delta.endpoints.len(),
        1,
        "the scan-corroborated offset joins the same object"
    );
    let extra_endpoint = absorbed.delta.endpoints[0];
    coordinator.note_extend_receipt(
        &ExtendReceipt {
            attached: vec![AttachedEndpoint {
                id: extra_endpoint.id,
                object: extra_endpoint.object,
                at_ns: 4_000,
            }],
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    let rows = coordinator.prearm_rows();
    assert_eq!(
        rows[0].attached_at_ns,
        Some(3_000),
        "the undeclared attach is disclosed, never folded into the declared instant"
    );
    assert_eq!(
        rows[0].unobserved_windows,
        Some(vec![
            crate::render::UnobservedWindow {
                start_ns: 1_000,
                end_ns: 3_000,
                reason: crate::render::UnobservedReason::PreAttach,
            },
            crate::render::UnobservedWindow {
                start_ns: 1_000,
                end_ns: 4_000,
                reason: crate::render::UnobservedReason::MappedUnattached,
            },
        ]),
    );
}
