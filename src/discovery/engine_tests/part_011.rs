
#[test]
fn leader_exit_assessment_settles_once_and_terminalizes_pending_views() {
    let view = ProcessViewId::for_test(22);
    let mut pending = [view].into_iter().collect();
    let mut counted = BTreeSet::new();
    let mut losses = 0;
    assert_eq!(
        settle_leader_exit_view(&mut pending, &mut counted, &mut losses, view, Ok(false),),
        LeaderExitAssessment::LinkLoss
    );
    assert_eq!(losses, 1);
    assert_eq!(
        settle_leader_exit_view(&mut pending, &mut counted, &mut losses, view, Ok(false),),
        LeaderExitAssessment::AlreadySettled
    );
    assert_eq!(losses, 1, "repeated leader records cannot double count");
    let clean = ProcessViewId::for_test(23);
    pending.insert(clean);
    assert_eq!(
        settle_leader_exit_view(&mut pending, &mut counted, &mut losses, clean, Ok(true),),
        LeaderExitAssessment::WholeGroupExit
    );
    assert_eq!(losses, 1, "ordinary whole-group exit is not a link loss");
    pending.insert(view);
    assert_eq!(
        settle_leader_exit_view(&mut pending, &mut counted, &mut losses, view, Ok(true),),
        LeaderExitAssessment::WholeGroupExit,
        "a later definitive whole-group exit remains ordinary retirement"
    );
    assert_eq!(losses, 1);
    let unresolved = ProcessViewId::for_test(24);
    pending.insert(unresolved);
    assert_eq!(
        settle_leader_exit_view(
            &mut pending,
            &mut counted,
            &mut losses,
            unresolved,
            Err("pidfd poll failed".into()),
        ),
        LeaderExitAssessment::Pending
    );
    assert!(pending.contains(&unresolved));
    finalize_pending_leader_exit_views(&mut pending, &mut counted, &mut losses);
    assert_eq!(
        losses, 2,
        "terminalization promotes unresolved evidence once"
    );
    finalize_pending_leader_exit_views(&mut pending, &mut counted, &mut losses);
    assert_eq!(losses, 2, "terminalization is sticky");
}

#[test]
fn leader_exit_dispatch_is_two_phase_and_uses_the_admitted_view() {
    let view = ProcessView::open(ProcessViewId::for_test(26), std::process::id()).unwrap();
    let pid = view.pid();
    let admitted = view.admitted_ns();
    let mut engine = Engine::empty();
    engine.view_table.views.push(view);
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_LEADER_EXIT;
    record.pid_tgid = u64::from(pid) << 32;
    record.hook_ts_ns = admitted;
    let mut pending_views = PendingViewRetirements::new();
    assert_eq!(
        engine.dispatch_lifecycle_record(
            &mut ScriptedSession::default(),
            &record,
            &mut pending_views
        ),
        None
    );
    assert!(pending_views.is_empty(), "dispatch does not retire yet");
    assert!(
        engine
            .leader_exit.pending_leader_exit_views
            .contains(&ProcessViewId::for_test(26)),
        "the matched event is assessed at the next settlement point"
    );
    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 0);
    assert_eq!(
        settle_leader_exit_view(
            &mut engine.leader_exit.pending_leader_exit_views,
            &mut engine.leader_exit.counted_leader_exit_views,
            &mut engine.leader_exit.task_uprobe_link_losses,
            ProcessViewId::for_test(26),
            engine.view_table.views[0].original_exited(),
        ),
        LeaderExitAssessment::LinkLoss
    );
    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 1);
}
fn exit_record_for(pid: u32, hook_ts_ns: u64) -> DiscoveryRecord {
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_LEADER_EXIT;
    record.pid_tgid = u64::from(pid) << 32;
    record.hook_ts_ns = hook_ts_ns;
    record
}

#[test]
fn exit_tap_captures_leader_exit_before_view_routing() {
    // Exit-tap twin: every LEADER_EXIT/_MAPPINGS record is tapped at
    // the top of dispatch, before view or ledger routing — so a
    // viewless pid (--pid captures included) is covered too. Other
    // lifecycle kinds never tap. Fails while dispatch taps nothing.
    let mut engine = Engine::empty();
    let mut pending_views = PendingViewRetirements::new();
    let mut exit = exit_record_for(4242, 200);
    engine.dispatch_lifecycle_record(&mut ScriptedSession::default(), &exit, &mut pending_views);
    assert_eq!(engine.exit_taps_for_test(), (1, 0));
    exit.kind = DISCOVERY_KIND_LEADER_EXIT_MAPPINGS;
    engine.dispatch_lifecycle_record(&mut ScriptedSession::default(), &exit, &mut pending_views);
    assert_eq!(engine.exit_taps_for_test(), (2, 0));
    exit.kind = DISCOVERY_KIND_EXEC;
    engine.dispatch_lifecycle_record(&mut ScriptedSession::default(), &exit, &mut pending_views);
    assert_eq!(
        engine.exit_taps_for_test(),
        (2, 0),
        "only exits tap, never EXEC"
    );
}

#[test]
fn exit_tap_queue_bounds_at_16384_with_counted_overflow() {
    // Tap-cap twin: the queue holds 16,384 taps, then drops the
    // incoming tap with a counted overflow; `take_exit_taps` drains
    // oldest-first. Fails while the intake is unwired.
    let mut engine = Engine::empty();
    for pid in 0..crate::history::EXIT_TAP_QUEUE_LIMIT as u32 {
        engine.note_exit_tap(1000 + pid, u64::from(pid));
    }
    assert_eq!(engine.exit_taps_for_test(), (16384, 0));
    // A genuinely new pid (outside the queued 1000..17384 range): its
    // incoming tap drops with a counted overflow. A queued pid would
    // replace instead, which is kept and uncounted.
    engine.note_exit_tap(99999, 99999);
    assert_eq!(
        engine.exit_taps_for_test(),
        (16384, 1),
        "the drop is counted, never silent"
    );
    let taps = engine.take_exit_taps(usize::MAX);
    assert_eq!(taps.len(), 16384);
    assert_eq!(
        taps[0],
        crate::history::ExitTap {
            pid: 1000,
            hook_ts_ns: 0
        }
    );
    assert_eq!(engine.exit_taps_for_test(), (0, 1));
}

#[test]
fn exit_tap_overflow_keeps_newest_same_pid_generation() {
    // F1 twin: queue full, pid exits twice with reuse — the incoming
    // (newest) tap for an already-queued pid replaces that pid's oldest
    // tap (uncounted: the later exit matches every generation the older
    // one matched, so nothing is lost), so the later exit still retires
    // both generations (self-healing). Fails while overflow drops
    // incoming: the later tap is lost and the successor leaks.
    let mut engine = Engine::empty();
    let limit = crate::history::EXIT_TAP_QUEUE_LIMIT;
    for i in 0..(limit - 1) as u32 {
        engine.note_exit_tap(2000 + i, u64::from(i));
    }
    engine.note_exit_tap(100, 20);
    assert_eq!(engine.exit_taps_for_test(), (16384, 0));
    engine.note_exit_tap(100, 40);
    assert_eq!(
        engine.exit_taps_for_test(),
        (16384, 0),
        "same-pid replacement keeps the newest tap, uncounted"
    );
    let taps = engine.take_exit_taps(usize::MAX);
    assert_eq!(taps.len(), 16384);
    assert_eq!(
        taps[0],
        crate::history::ExitTap {
            pid: 2000,
            hook_ts_ns: 0
        },
        "unrelated oldest filler is spared, not evicted"
    );
    assert!(
        taps.contains(&crate::history::ExitTap {
            pid: 100,
            hook_ts_ns: 40
        }),
        "newest same-pid tap must be kept"
    );
    assert!(
        !taps.contains(&crate::history::ExitTap {
            pid: 100,
            hook_ts_ns: 20
        }),
        "oldest same-pid tap is the one evicted"
    );
    let domain = crate::events::EventsDomain::test_standin(1);
    let mut registry = crate::history::Registry::new(domain, 16);
    let old_image = p11scope_ebpf_common::ImageIdentity {
        task_cookie: 90,
        exec_id: 0,
    };
    let new_image = p11scope_ebpf_common::ImageIdentity {
        task_cookie: 91,
        exec_id: 0,
    };
    let (old, _, _) = registry.admit(1, 100, old_image, 10);
    let (successor, _, _) = registry.admit(1, 100, new_image, 30);
    let old = old.unwrap();
    let successor = successor.unwrap();
    let kept: Vec<_> = taps.into_iter().filter(|tap| tap.pid == 100).collect();
    registry.note_exit_taps(kept, 8);
    let due = registry.retire_exits_due(8, 8, 10, false);
    assert_eq!(
        due,
        std::collections::BTreeSet::from([old, successor]),
        "kept later tap retires both generations"
    );
}

#[test]
fn disarmed_engine_ignores_leader_exits() {
    // Consumer-gating twin: an engine with intake disabled (a capture
    // that never transfers taps) drops exits at the tap — both direct
    // and through lifecycle dispatch — instead of filling the bounded
    // queue. Fails while intake ignores the switch: the queue fills.
    let mut engine = Engine::empty();
    engine.disable_exit_taps();
    engine.note_exit_tap(4242, 200);
    assert_eq!(engine.exit_taps_for_test(), (0, 0));
    let mut pending_views = PendingViewRetirements::new();
    let exit = exit_record_for(4242, 200);
    engine.dispatch_lifecycle_record(&mut ScriptedSession::default(), &exit, &mut pending_views);
    assert_eq!(
        engine.exit_taps_for_test(),
        (0, 0),
        "disarmed dispatch taps nothing"
    );
    assert!(engine.take_exit_taps(usize::MAX).is_empty());
}

#[test]
fn cgroup_ingress_admission_and_delayed_exit_are_generation_bounded() {
    let first = ProcessView::open(ProcessViewId::for_test(31), std::process::id()).unwrap();
    let pid = first.pid();
    let admitted = first.admitted_ns();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 1,
        path: PathBuf::from("/sys/fs/cgroup/test"),
        dir: Arc::new(File::open("/dev/null").unwrap()),
    };
    engine.view_table.views.push(first);
    engine.seed_initial_cgroup_views();
    assert_eq!(engine.pid_descendant_gaps(), 0);
    let second = ProcessView::open(ProcessViewId::for_test(32), pid).unwrap();
    engine.view_table.views.push(second);
    engine.record_cgroup_view_admissions([ProcessViewId::for_test(32)]);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    // A delayed exit for the first generation arrives after that view was
    // retired; its admission timestamp still authenticates it exactly once.
    engine.view_table.views.retain(|view| view.id() != ProcessViewId::for_test(31));
    let mut delayed: DiscoveryRecord = unsafe { std::mem::zeroed() };
    delayed.kind = DISCOVERY_KIND_LEADER_EXIT;
    delayed.pid_tgid = u64::from(pid) << 32;
    delayed.hook_ts_ns = admitted;
    let mut pending = PendingViewRetirements::new();
    engine.dispatch_lifecycle_record(&mut ScriptedSession::default(), &delayed, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    let mut short_lived: DiscoveryRecord = unsafe { std::mem::zeroed() };
    short_lived.kind = DISCOVERY_KIND_LEADER_EXIT;
    short_lived.pid_tgid = u64::from(pid.saturating_add(1)) << 32;
    short_lived.hook_ts_ns = admitted;
    engine.dispatch_lifecycle_record(&mut ScriptedSession::default(), &short_lived, &mut pending);
    engine.dispatch_lifecycle_record(&mut ScriptedSession::default(), &short_lived, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 2);
}

#[test]
fn cgroup_pruned_unadmitted_newcomer_counts_a_descendant_gap() {
    // Fail-closed births: a diff-discovered newcomer that departs before
    // admission (and whose exit record never drains, e.g. past the
    // terminal drain) must still count a gap, or an unprearmed fork
    // workload reads COMPLETE while missing calls.
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 1,
        path: PathBuf::from("/sys/fs/cgroup/test"),
        dir: Arc::new(File::open("/dev/null").unwrap()),
    };
    engine.mark_newcomer_arrival(4242, Some(100));
    assert_eq!(engine.pid_descendant_gaps(), 0);
    // 4242 is gone from the live enumeration without ever being admitted.
    engine.close_pruned_newcomer_gaps(&BTreeSet::new());
    assert_eq!(engine.pid_descendant_gaps(), 1);
    // A second sweep never double-counts the same birth.
    engine.close_pruned_newcomer_gaps(&BTreeSet::new());
    assert_eq!(engine.pid_descendant_gaps(), 1);
}

#[test]
fn cgroup_pruned_newcomer_skips_an_exit_matched_birth() {
    // No double count: a birth already matched to a drained unmatched
    // exit stays a single gap when its mark prunes.
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 1,
        path: PathBuf::from("/sys/fs/cgroup/test"),
        dir: Arc::new(File::open("/dev/null").unwrap()),
    };
    engine.mark_newcomer_arrival(4242, Some(100));
    let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit.kind = DISCOVERY_KIND_LEADER_EXIT;
    exit.pid_tgid = u64::from(4242u32) << 32;
    exit.hook_ts_ns = 200;
    let mut pending = PendingViewRetirements::new();
    engine.dispatch_lifecycle_record(&mut ScriptedSession::default(), &exit, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    engine.close_pruned_newcomer_gaps(&BTreeSet::new());
    assert_eq!(engine.pid_descendant_gaps(), 1);
}

#[test]
fn cgroup_finish_sweep_counts_a_never_admitted_never_exited_newcomer() {
    // End-of-run sweep: a marked newcomer that never admits and never
    // exit-matches still gaps at finish, so the view reads PARTIAL.
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 1,
        path: PathBuf::from("/sys/fs/cgroup/test"),
        dir: Arc::new(File::open("/dev/null").unwrap()),
    };
    engine.mark_newcomer_arrival(4242, Some(100));
    assert_eq!(engine.pid_descendant_gaps(), 0);
    engine.settle_frame_deferrals_at_capture_end();
    assert!(
        engine.pid_descendant_gaps() >= 1,
        "a remaining newcomer must gap at finish"
    );
}

/// Gap-noise split: only fresh mid-run admissions count admitted.
/// Exits, prune and finish sweeps bump the total alone, so the
/// remainder (total minus admitted) is the never-observed count and
/// the total never drops a gap.
#[test]
fn descendant_gap_admissions_split_from_never_observed() {
    let first = ProcessView::open(ProcessViewId::for_test(31), std::process::id()).unwrap();
    let pid = first.pid();
    let admitted = first.admitted_ns();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 1,
        path: PathBuf::from("/sys/fs/cgroup/test"),
        dir: Arc::new(File::open("/dev/null").unwrap()),
    };
    engine.view_table.views.push(first);
    engine.seed_initial_cgroup_views();
    assert_eq!(engine.pid_descendant_gaps(), 0);
    assert_eq!(engine.pid_descendant_gaps_admitted(), 0);
    // A fresh mid-run admission gaps admitted.
    let second = ProcessView::open(ProcessViewId::for_test(32), pid).unwrap();
    engine.view_table.views.push(second);
    engine.record_cgroup_view_admissions([ProcessViewId::for_test(32)]);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    assert_eq!(engine.pid_descendant_gaps_admitted(), 1);
    // Re-recording the same admission never double-counts either side.
    engine.record_cgroup_view_admissions([ProcessViewId::for_test(32)]);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    assert_eq!(engine.pid_descendant_gaps_admitted(), 1);
    // An unmatched exit gaps the total alone: never observed.
    let mut short_lived: DiscoveryRecord = unsafe { std::mem::zeroed() };
    short_lived.kind = DISCOVERY_KIND_LEADER_EXIT;
    short_lived.pid_tgid = u64::from(pid.saturating_add(1)) << 32;
    short_lived.hook_ts_ns = admitted;
    let mut pending = PendingViewRetirements::new();
    engine.dispatch_lifecycle_record(&mut ScriptedSession::default(), &short_lived, &mut pending);
    assert_eq!(engine.pid_descendant_gaps(), 2);
    assert_eq!(engine.pid_descendant_gaps_admitted(), 1);
    // A pruned newcomer gaps the total alone: never observed.
    engine.mark_newcomer_arrival(4242, Some(100));
    engine.close_pruned_newcomer_gaps(&BTreeSet::new());
    assert_eq!(engine.pid_descendant_gaps(), 3);
    assert_eq!(engine.pid_descendant_gaps_admitted(), 1);
    // PID scope admits nothing: both sides read zero.
    engine.inputs.scope = Scope::Pid(pid);
    assert_eq!(engine.pid_descendant_gaps(), 0);
    assert_eq!(engine.pid_descendant_gaps_admitted(), 0);
}

/// Gap-noise fold pipeline: folded pairs filed through the engine
/// publish and project to their folded reasons with every record
/// kept — one JSON row per underlying internal pair.
#[test]
fn folded_pairs_publish_and_project_with_every_record_kept() {
    use crate::render::capture_skipped_out;
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    let internals = [
        (
            "live discovery generation",
            "candidate generation changed before mutation; canonical identity, plan, and links were unchanged",
        ),
        (
            "live inventory generation",
            "an exact retained or newly opened process generation changed during inventory preflight",
        ),
        (
            "live inventory generation",
            "an exact retained or newly opened process generation changed during post-retirement preflight",
        ),
        (
            "live discovery generation",
            "a stale generation report was contradicted or unprovable on pin recheck; retirement deferred",
        ),
        (
            "live discovery record",
            "a structurally valid private terminal record failed exact live resolution",
        ),
        (
            "process view",
            "a process in scope could not be retained or scanned before it changed; a provider only that generation mapped was never discovered",
        ),
        (
            "capture discovery",
            "capture discovery work ceiling reached; remaining provider bytes were not scanned",
        ),
        (
            "capture discovery",
            "memory scan refused: initial mapping validation unavailable: capture discovery work ceiling reached; remaining provider bytes were not scanned",
        ),
        (
            "live loader arming",
            "capture discovery work ceiling reached; remaining provider bytes were not scanned",
        ),
        (
            "live export hook",
            "a refreshed provider had no unique attached loader context",
        ),
        (
            "live manifest getter hook",
            "a manifest getter's process had no unique attached loader context",
        ),
    ];
    for (subject, reason) in &internals {
        engine.note_object_skips(vec![Skipped {
            subject: (*subject).into(),
            reason: (*reason).into(),
        }]);
    }
    engine.record_publication_skips();
    assert_eq!(engine.publish.plan.skipped.len(), internals.len());
    let projected: Vec<_> = engine
        .publish.plan
        .skipped
        .iter()
        .map(capture_skipped_out)
        .collect();
    // One JSON row per underlying record: folding renames, never drops.
    assert_eq!(projected.len(), internals.len());
    let reasons: Vec<&str> = projected.iter().map(|skip| skip.reason.as_str()).collect();
    assert_eq!(
        reasons
            .iter()
            .filter(|reason| **reason == "process exited mid-flight")
            .count(),
        6,
        "{reasons:?}"
    );
    assert_eq!(
        reasons
            .iter()
            .filter(|reason| **reason == "scan budget exhausted")
            .count(),
        3,
        "{reasons:?}"
    );
    assert_eq!(
        reasons
            .iter()
            .filter(|reason| **reason == "no unique attached loader context")
            .count(),
        2,
        "{reasons:?}"
    );
    assert!(
        reasons
            .iter()
            .all(|reason| *reason != "discovery unavailable"),
        "no folded pair stays generic: {reasons:?}"
    );
}

/// Drift guard for all eight folded gap-noise pairs (six mid-flight,
/// two loader-context): filing sites without a cheap live seam pin
/// their exact strings in source, so a reword must update the
/// projection allowlist in the same patch instead of silently
/// unfolding back to generic. Each pair also asserts its
/// `capture_skipped_out` projection.
#[test]
fn folded_gap_noise_pairs_match_their_filing_sites() {
    let source = crate::test_support::split_sources::read("src/discovery/engine.rs");
    // (subject, reason, public reason): the seven pairs filed as
    // quoted literals in `engine.rs` source.
    let pairs: &[(&str, &str, &str)] = &[
        (
            "live discovery generation",
            "candidate generation changed before mutation; canonical identity, plan, and links were unchanged",
            "process exited mid-flight",
        ),
        (
            "live inventory generation",
            "an exact retained or newly opened process generation changed during inventory preflight",
            "process exited mid-flight",
        ),
        (
            "live inventory generation",
            "an exact retained or newly opened process generation changed during post-retirement preflight",
            "process exited mid-flight",
        ),
        (
            "live discovery generation",
            "a stale generation report was contradicted or unprovable on pin recheck; retirement deferred",
            "process exited mid-flight",
        ),
        (
            "live discovery record",
            "a structurally valid private terminal record failed exact live resolution",
            "process exited mid-flight",
        ),
        (
            "live export hook",
            "a refreshed provider had no unique attached loader context",
            "no unique attached loader context",
        ),
        (
            "live manifest getter hook",
            "a manifest getter's process had no unique attached loader context",
            "no unique attached loader context",
        ),
    ];
    for &(subject, reason, public) in pairs {
        let quoted_subject = format!("\"{subject}\"");
        let quoted_reason = format!("\"{reason}\"");
        assert!(
            source.contains(quoted_subject.as_str()),
            "folded pair ({subject}, {reason}) must keep its subject at its filing site"
        );
        assert!(
            source.contains(quoted_reason.as_str()),
            "folded pair ({subject}, {reason}) must keep its reason at its filing site"
        );
        let projected = crate::render::capture_skipped_out(&Skipped {
            subject: subject.into(),
            reason: reason.into(),
        });
        assert_eq!(
            projected.reason, public,
            "folded pair ({subject}, {reason})"
        );
    }
    // The eighth pair lives in split `UNREADABLE_MEMBER_*` constants,
    // so its filing site pins the constant definitions instead of one
    // quoted literal (the joined reason still asserts its projection).
    for marker in [
        "UNREADABLE_MEMBER_SUBJECT",
        "UNREADABLE_MEMBER_REASON",
        "\"process view\"",
        "\"a process in scope could not be retained or scanned before it changed; a provider",
        "only that generation mapped was never discovered",
    ] {
        assert!(
            source.contains(marker),
            "the unreadable-member filing site must keep {marker}"
        );
    }
    let projected = crate::render::capture_skipped_out(&Skipped {
        subject: "process view".into(),
        reason: "a process in scope could not be retained or scanned before it changed; a provider only that generation mapped was never discovered".into(),
    });
    assert_eq!(projected.reason, "process exited mid-flight");
}

/// Static guard: the no-unique-loader-context error texts are filing
/// literals only (mark_partial) — never matched as a retry predicate.
/// Retry vs file is decided by the typed `LoaderAttachResolution`
/// (registry count plus the deferred re-arm mark), so ambiguity and
/// unmarked states cannot share a text-matched retry arm. (The render
/// fold that projects these texts to the public row is classification
/// for display, not a retry decision, and lives in render.rs.)
#[test]
fn no_retry_predicate_matches_the_no_unique_context_text() {
    let source = crate::test_support::split_sources::read("src/discovery/engine.rs");
    for prefix in [
        "a manifest getter's process had no unique attached loader context",
        "a refreshed provider had no unique attached loader context",
    ] {
        for pattern in [
            format!("== \"{prefix}"),
            format!("!= \"{prefix}"),
            format!(".contains(\"{prefix}"),
        ] {
            assert!(
                !source.contains(pattern.as_str()),
                "engine.rs must not predicate on the filing text: {pattern}"
            );
        }
    }
}

/// Poll real /proc until `pid` reads zombie (state Z), bounded; panics past
/// the bound. The child must already be killed (else this proves nothing).
fn wait_until_zombie(pid: u32) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        let state = stat
            .rsplit_once(')')
            .and_then(|(_, tail)| tail.split_whitespace().next())
            .unwrap_or("?");
        if state == "Z" {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "pid {pid} never reached zombie state (last: {state})"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// One fixture `{proc_root}/{pid}/stat` line: `sleep` comm, `state`, `flags`,
/// `num_threads` (field 20), `starttime`. Mirrors a real stat line field for
/// field so the user-process, kthread, and liveness filters parse it like
/// live input; ppid is synthetic (nothing on this path reads parentage).
/// User fixtures pass `4194304` (never `PF_KTHREAD`); kthread fixtures OR
/// in `0x200000`. A whole-group zombie reads field 20 as 1; a zombie
/// leader with live workers reads 2 or more.
fn write_proc_stat_fixture(
    dir: &std::path::Path,
    pid: u32,
    state: &str,
    flags: u32,
    num_threads: u32,
    starttime: u64,
) {
    let pid_dir = dir.join(pid.to_string());
    std::fs::create_dir_all(&pid_dir).expect("fixture pid dir");
    let line = format!(
        "{pid} (sleep) {state} 1 1 1 0 -1 {flags} 0 0 0 0 0 0 0 0 20 0 {num_threads} 0 {starttime} 0 0\n"
    );
    std::fs::write(pid_dir.join("stat"), line).expect("fixture stat");
}

/// A tracked generation that exits but lingers unreaped (zombie, still
/// enumerated) must not be re-marked as a newcomer: its exit already matched
/// its admission, and re-marking files a spurious prune gap at reap.
/// (mt-system: workload children reaped after the tick gap +1 each.)
#[test]
fn tick_does_not_remark_lingering_zombie_of_tracked_generation() {
    let mut child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    wait_sleep_child_settled(child.pid());
    let pid = child.pid();
    let (mut engine, scope_dir) = engine_over_cgroup_naming(&[pid]);
    let view = ProcessView::open(ProcessViewId::for_test(7001), pid).expect("track the sleeper");
    engine.view_table.views.push(view);
    engine.view_table.ids.set_next(7002);
    engine.seed_initial_cgroup_views();
    assert_eq!(engine.pid_descendant_gaps(), 0);
    child.inner_mut().kill().expect("exit the sleeper");
    wait_until_zombie(pid);
    let procdir = tempfile::tempdir().expect("fixture proc root");
    let starttime = crate::process::process_start_time(pid).expect("zombie keeps starttime");
    write_proc_stat_fixture(procdir.path(), pid, "Z", 4194304, 1, starttime);
    engine.inputs.proc_root = procdir.path().to_path_buf();
    refresh_inventory_once(&mut engine);
    assert!(
        !engine.newcomer.newcomer_first_seen.contains_key(&pid),
        "lingering zombie re-marked as newcomer"
    );
    child.inner_mut().wait().expect("reap the sleeper");
    std::fs::write(scope_dir.path().join("cgroup.procs"), "").expect("empty scope");
    refresh_inventory_once(&mut engine);
    assert_eq!(
        engine.pid_descendant_gaps(),
        0,
        "reap of a tracked zombie filed a prune gap"
    );
}

/// An unreadable pid whose view pends removal this tick is the same dying
/// generation, never a running newcomer (a *running* new generation is always
/// stat-readable): it must not mark either.
#[test]
fn tick_does_not_remark_unreadable_pid_with_pending_view() {
    let mut child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    wait_sleep_child_settled(child.pid());
    let pid = child.pid();
    let (mut engine, scope_dir) = engine_over_cgroup_naming(&[pid]);
    let view = ProcessView::open(ProcessViewId::for_test(7003), pid).expect("track the sleeper");
    engine.view_table.views.push(view);
    engine.view_table.ids.set_next(7004);
    engine.seed_initial_cgroup_views();
    assert_eq!(engine.pid_descendant_gaps(), 0);
    child.inner_mut().kill().expect("exit the sleeper");
    wait_until_zombie(pid);
    // No fixture stat at all: reaped between enumeration and admission.
    // (fail-open user filter still desires it; the arrival filter skips it.)
    let procdir = tempfile::tempdir().expect("fixture proc root");
    engine.inputs.proc_root = procdir.path().to_path_buf();
    refresh_inventory_once(&mut engine);
    assert!(
        !engine.newcomer.newcomer_first_seen.contains_key(&pid),
        "unreadable tracked pid re-marked as newcomer"
    );
    child.inner_mut().wait().expect("reap the sleeper");
    std::fs::write(scope_dir.path().join("cgroup.procs"), "").expect("empty scope");
    refresh_inventory_once(&mut engine);
    assert_eq!(
        engine.pid_descendant_gaps(),
        0,
        "reap of an unreadable tracked pid filed a prune gap"
    );
}

/// A genuinely new RUNNING pid (no view) still marks: the arrival filter
/// only skips dead or dying-tracked pids.
#[test]
fn tick_still_marks_running_newcomer_without_view() {
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    let pid = child.pid();
    let (mut engine, _scope_dir) = engine_over_cgroup_naming(&[pid]);
    let procdir = tempfile::tempdir().expect("fixture proc root");
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).expect("live stat");
    let starttime = crate::process::process_start_time(pid).expect("live starttime");
    assert!(
        !stat.contains(" Z "),
        "sleeper must be running, got: {stat}"
    );
    write_proc_stat_fixture(procdir.path(), pid, "S", 4194304, 1, starttime);
    engine.inputs.proc_root = procdir.path().to_path_buf();
    refresh_inventory_once(&mut engine);
    // Marked, then possibly admitted in the same tick (admission consumes
    // the mark): either way the running newcomer is processed, never skipped.
    let marked = engine.newcomer.newcomer_first_seen.contains_key(&pid);
    let admitted = engine.view_table.views.iter().any(|view| view.pid() == pid);
    assert!(
        marked || admitted,
        "running newcomer without a view must still be processed (mark/admit)"
    );
}

/// An unreadable pid with NO tracked view still marks (fail-closed): it may
/// be a genuinely new generation racing exit; its exit record decides the gap.
#[test]
fn tick_still_marks_unreadable_pid_without_view() {
    let pid = FAKE_PID_FLOOR;
    assert!(
        std::fs::read_to_string(format!("/proc/{pid}/stat")).is_err(),
        "test pid must stay absent"
    );
    let (mut engine, _scope_dir) = engine_over_cgroup_naming(&[pid]);
    engine.inputs.proc_root = test_empty_proc_root();
    refresh_inventory_once(&mut engine);
    assert!(
        engine.newcomer.newcomer_first_seen.contains_key(&pid),
        "unreadable untracked pid must still mark (fail-closed)"
    );
}

/// An unreadable pid whose tracked view already settled (closed admission,
/// no longer pending) is the same dead generation, never a newcomer: a
/// readdir race may still list it just after reap; it must not mark.
#[test]
fn tick_does_not_remark_unreadable_pid_with_settled_view() {
    let mut child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    wait_sleep_child_settled(child.pid());
    let pid = child.pid();
    let (mut engine, scope_dir) = engine_over_cgroup_naming(&[pid]);
    let view = ProcessView::open(ProcessViewId::for_test(7007), pid).expect("track the sleeper");
    engine.view_table.views.push(view);
    engine.view_table.ids.set_next(7008);
    engine.seed_initial_cgroup_views();
    child.inner_mut().kill().expect("exit the sleeper");
    wait_until_zombie(pid);
    // Settle the view as an earlier tick would after observing the exit:
    // the admission closes (retained), the view drops.
    engine.close_cgroup_admissions_at_removal(&BTreeSet::from([ProcessViewId::for_test(7007)]));
    engine.view_table.views.retain(|view| view.id() != ProcessViewId::for_test(7007));
    // No fixture stat at all: reaped between enumeration and admission.
    let procdir = tempfile::tempdir().expect("fixture proc root");
    engine.inputs.proc_root = procdir.path().to_path_buf();
    refresh_inventory_once(&mut engine);
    assert!(
        !engine.newcomer.newcomer_first_seen.contains_key(&pid),
        "unreadable settled pid re-marked as newcomer"
    );
    child.inner_mut().wait().expect("reap the sleeper");
    std::fs::write(scope_dir.path().join("cgroup.procs"), "").expect("empty scope");
    refresh_inventory_once(&mut engine);
    assert_eq!(
        engine.pid_descendant_gaps(),
        0,
        "reap of an unreadable settled pid filed a prune gap"
    );
}

/// A pre-existing kernel thread that exits before the first live-tick walk
/// must still skip the gap ledger: initial discovery already listed it, so
/// its exit is proved like a walk-listed one. (Without the seed, early
/// kthread-idle bursts gap once each on wide scopes.)
#[test]
fn pre_walk_kthread_exit_skips_after_initial_seed() {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 1,
        path: PathBuf::from("/sys/fs/cgroup/test"),
        dir: Arc::new(File::open("/dev/null").unwrap()),
    };
    let procdir = tempfile::tempdir().expect("fixture proc root");
    write_proc_stat_fixture(procdir.path(), 4242, "S", 4194304 | 0x200000, 1, 100);
    std::fs::write(procdir.path().join("4242").join("maps"), "").expect("empty maps");
    engine.inputs.proc_root = procdir.path().to_path_buf();
    engine.seed_initial_kernel_threads(&[4242]);
    let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit.kind = DISCOVERY_KIND_LEADER_EXIT;
    exit.pid_tgid = u64::from(4242u32) << 32;
    exit.hook_ts_ns = 200;
    let mut pending = PendingViewRetirements::new();
    engine.dispatch_lifecycle_record(&mut ScriptedSession::default(), &exit, &mut pending);
    assert_eq!(
        engine.pid_descendant_gaps(),
        0,
        "seeded kthread exit must skip the gap ledger"
    );
}

/// Initial kthread seeding must read `engine.proc_root` rather than
/// hardcoded `/proc`: an empty fixture `proc_root` seeds nothing, while a
/// non-default fixture `proc_root` proves the kthread at origin 0.
#[test]
fn initial_kthread_seed_honours_engine_proc_root() {
    let mut engine = Engine::empty();
    engine.inputs.proc_root = test_empty_proc_root();
    engine.seed_initial_kernel_threads(&[4242]);
    assert!(
        !engine.newcomer.known_kernel_threads.contains_key(&4242),
        "empty proc_root must not seed any kthread"
    );
    let procdir = tempfile::tempdir().expect("fixture proc root");
    write_proc_stat_fixture(procdir.path(), 4242, "S", 4194304 | 0x200000, 1, 100);
    std::fs::write(procdir.path().join("4242").join("maps"), "").expect("empty maps");
    engine.inputs.proc_root = procdir.path().to_path_buf();
    engine.seed_initial_kernel_threads(&[4242]);
    assert_eq!(
        engine.newcomer.known_kernel_threads.get(&4242),
        Some(&0),
        "non-default proc_root must seed the kthread at origin 0"
    );
}

/// Without the seed, an unproved exit still gaps (fail-closed): the seed
/// only exempts generations initial discovery actually listed.
#[test]
fn unseeded_unknown_exit_still_gaps() {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 1,
        path: PathBuf::from("/sys/fs/cgroup/test"),
        dir: Arc::new(File::open("/dev/null").unwrap()),
    };
    let mut exit: DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit.kind = DISCOVERY_KIND_LEADER_EXIT;
    exit.pid_tgid = u64::from(4242u32) << 32;
    exit.hook_ts_ns = 200;
    let mut pending = PendingViewRetirements::new();
    engine.dispatch_lifecycle_record(&mut ScriptedSession::default(), &exit, &mut pending);
    assert_eq!(
        engine.pid_descendant_gaps(),
        1,
        "unproved exit must still gap (fail-closed)"
    );
}

/// A view id freed by an exited process and given to a later one is a new
/// admission, though the closed one is still on record.
#[test]
fn a_reused_view_id_counts_the_new_admission() {
    let first = ProcessView::open(ProcessViewId::for_test(31), std::process::id()).unwrap();
    let pid = first.pid();
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Cgroup {
        id: 1,
        path: PathBuf::from("/sys/fs/cgroup/test"),
        dir: Arc::new(File::open("/dev/null").unwrap()),
    };
    engine.view_table.views.push(first);
    engine.seed_initial_cgroup_views();
    engine.close_cgroup_admission(ProcessViewId::for_test(31), 100);
    engine.view_table.views.clear();
    let later = ProcessView::open(ProcessViewId::for_test(31), pid).unwrap();
    engine.view_table.views.push(later);
    engine.record_cgroup_view_admissions([ProcessViewId::for_test(31)]);
    assert_eq!(engine.pid_descendant_gaps(), 1);
    assert_eq!(engine.pid_descendant_gaps_admitted(), 1);
}
