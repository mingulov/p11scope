
#[test]
fn counter_modes_select_counter_policies_through_capture_policy() {
    // Builds without counter objects (SMALL) refuse every mode
    // by name instead of selecting it.
    let objects = env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") == "1";
    for mode in [
        p11scope_ebpf_common::CounterMode::Counts,
        p11scope_ebpf_common::CounterMode::Timestamps,
        p11scope_ebpf_common::CounterMode::Latency,
    ] {
        // Metrics profile/run select the counter policy for every mode.
        if objects {
            assert_eq!(
                capture_policy(Kind::Profile, true, false, Some(mode), false, None).unwrap(),
                CapturePolicy::Counter(mode),
                "{mode:?}"
            );
        } else {
            let error =
                capture_policy(Kind::Profile, true, false, Some(mode), false, None).unwrap_err();
            let text = format!("{error:#}");
            assert!(
                text.contains("counter-mode-unavailable-in-build"),
                "{mode:?}: {text}"
            );
            assert!(!text.contains("counter-mode-unwired"), "{text}");
        }
        // Every other combination refuses by name, never with the
        // removed blanket token.
        let requires_metrics = format!(
            "--counter-mode {} requires --mode metrics on profile or run",
            mode.name()
        );
        for (kind, metrics, unsafe_requested, expected) in [
            (Kind::Trace, false, false, requires_metrics.as_str()),
            (Kind::Trace, true, false, requires_metrics.as_str()),
            (Kind::Profile, false, false, requires_metrics.as_str()),
            (
                Kind::Profile,
                true,
                true,
                "--counter-mode cannot be combined with --unsafe-unvalidated-metadata",
            ),
        ] {
            let error = capture_policy(kind, metrics, unsafe_requested, Some(mode), false, None)
                .unwrap_err();
            let text = format!("{error:#}");
            assert_eq!(
                text, expected,
                "{mode:?} metrics={metrics} unsafe={unsafe_requested}"
            );
            assert!(!text.contains("counter-mode-unwired"), "{text}");
        }
    }
    // Omission keeps every legacy selection.
    assert_eq!(
        capture_policy(Kind::Profile, false, false, None, false, None).unwrap(),
        CapturePolicy::Allowlisted
    );
    assert_eq!(
        capture_policy(Kind::Profile, true, false, None, false, None).unwrap(),
        CapturePolicy::AggregateOnly
    );
    assert_eq!(
        capture_policy(Kind::Trace, false, false, None, false, None).unwrap(),
        CapturePolicy::Allowlisted
    );
}

// 614b P2#2: `--track-short-lived` refuses beside every counter
// mode at policy selection, before build/flavor checks, so a
// counter session can never arm the exe-identity read. Detailed
// selections keep accepting the flag.
#[test]
fn counter_modes_refuse_track_short_lived_through_capture_policy() {
    for mode in [
        p11scope_ebpf_common::CounterMode::Counts,
        p11scope_ebpf_common::CounterMode::Timestamps,
        p11scope_ebpf_common::CounterMode::Latency,
    ] {
        let error = capture_policy(Kind::Profile, true, false, Some(mode), true, None).unwrap_err();
        assert_eq!(
            format!("{error:#}"),
            format!(
                "--track-short-lived cannot be combined with --counter-mode {}: \
                     extensive mode arms Detailed captures only",
                mode.name()
            ),
            "{mode:?}"
        );
    }
    // Detailed positives: the flag alone changes no selection.
    assert_eq!(
        capture_policy(Kind::Profile, false, false, None, true, None).unwrap(),
        CapturePolicy::Allowlisted
    );
    assert_eq!(
        capture_policy(Kind::Profile, true, false, None, true, None).unwrap(),
        CapturePolicy::AggregateOnly
    );
    assert_eq!(
        capture_policy(Kind::Trace, false, false, None, true, None).unwrap(),
        CapturePolicy::Allowlisted
    );
}

// 6.15: endpoint selection details a counter broad only. The CLI
// refuses this first; the policy re-checks so no programmatic
// caller can arm a selection the driver cannot resolve. A
// selection beside a counter mode changes no policy by itself.
#[test]
fn select_endpoint_requires_counter_policy_through_capture_policy() {
    for (kind, metrics) in [
        (Kind::Profile, true),
        (Kind::Profile, false),
        (Kind::Trace, false),
    ] {
        let error = capture_policy(kind, metrics, false, None, false, Some("C_Sign")).unwrap_err();
        assert_eq!(
            format!("{error:#}"),
            "--select-endpoint requires --counter-mode counts|timestamps|latency \
                 on --mode metrics",
            "{kind:?}/{metrics}"
        );
    }
    // Beside a counter mode the selection rides along unchanged.
    // Builds without counter objects refuse by name instead.
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") == "1" {
        let mode = p11scope_ebpf_common::CounterMode::Counts;
        assert_eq!(
            capture_policy(
                Kind::Profile,
                true,
                false,
                Some(mode),
                false,
                Some("C_Sign")
            )
            .unwrap(),
            CapturePolicy::Counter(mode),
        );
    }
}

// 7.10b widening: the exe-identity read arms on every Detailed
// lane and scope that publishes a hint — the helper only needs
// the flag and the policy, since trace, metrics and exact-PID
// all publish now (gap splits on cgroup/system, target-exec
// hints on PID scope). Counter policies still never arm.
#[test]
fn extensive_arms_all_detailed_policies() {
    // Every Detailed policy arms with the flag set.
    for policy in [
        CapturePolicy::Allowlisted,
        CapturePolicy::UnsafeUnvalidatedMetadata,
        CapturePolicy::AggregateOnly,
    ] {
        assert!(extensive_effective(true, policy), "{policy:?}");
        assert!(!extensive_effective(false, policy), "{policy:?}");
    }
    // P2#2 confinement still holds inside the helper: a counter
    // policy never arms, whatever the other inputs.
    for mode in [
        p11scope_ebpf_common::CounterMode::Counts,
        p11scope_ebpf_common::CounterMode::Timestamps,
        p11scope_ebpf_common::CounterMode::Latency,
    ] {
        assert!(
            !extensive_effective(true, CapturePolicy::Counter(mode)),
            "{mode:?}"
        );
    }
}

#[test]
fn output_sink_open_marks_dash_stdout_for_trace() {
    // `-o -` on a trace opens no file but records stdout as the
    // complete sink; plain omission stays sink-less, and profile
    // (which refuses the dash at parse) never takes the arm.
    assert!(matches!(
        OutputSink::open(Kind::Trace, None, true),
        Ok(OutputSink::TraceStdout)
    ));
    assert!(matches!(
        OutputSink::open(Kind::Trace, None, false),
        Ok(OutputSink::None)
    ));
    assert!(matches!(
        OutputSink::open(Kind::Profile, None, false),
        Ok(OutputSink::None)
    ));
}

#[test]
fn counter_inputs_come_from_policy_and_counters_plan() {
    use crate::attach::CapturePolicy;
    use crate::discovery::engine::Engine;
    let mut engine = Engine::empty_for_test();
    let plan = crate::plan::AttachPlan::from_slots_with_policy(
        vec![],
        crate::plan::AdmissionPolicy::Counters(crate::capacity::CounterBudget::new(512).unwrap()),
    )
    .unwrap();
    engine.inject_counter_start_state_for_test(
        crate::attach::Scope::Pid(1),
        Vec::new(),
        plan,
        crate::discovery::identity::PinnedObjects::empty(),
        Vec::new(),
    );
    // Counter policy + Counters plan -> bounded inputs from the budget.
    let inputs = counter_inputs_for_capture(
        CapturePolicy::Counter(p11scope_ebpf_common::CounterMode::Counts),
        &engine,
    )
    .expect("counter plan builds inputs");
    assert_eq!(inputs.rows(), 512);
    assert_eq!(inputs.rv_keys(), 65536);
    // Non-counter policies never build inputs.
    for policy in [CapturePolicy::AggregateOnly, CapturePolicy::Allowlisted] {
        assert!(
            counter_inputs_for_capture(policy, &engine).is_none(),
            "{policy:?} builds no counter inputs"
        );
    }
    // Counter policy without a Counters plan builds nothing.
    let mut detailed = Engine::empty_for_test();
    detailed.inject_counter_start_state_for_test(
        crate::attach::Scope::Pid(1),
        Vec::new(),
        crate::plan::AttachPlan::from_slots(vec![]),
        crate::discovery::identity::PinnedObjects::empty(),
        Vec::new(),
    );
    assert!(
        counter_inputs_for_capture(
            CapturePolicy::Counter(p11scope_ebpf_common::CounterMode::Counts),
            &detailed
        )
        .is_none()
    );
}

/// Review P2: a PID-scoped capture refuses by name before its target is
/// even opened (this PID cannot exist).
#[test]
fn a_nested_observer_refuses_a_pid_capture_before_opening_its_target() {
    let _signal_guard = ActualSignalTestGuard::hold();
    let error = nested(|| {
        capture(&capture_args(ScopeArg::Pid(i32::MAX as u32)))
            .expect_err("a nested observer must refuse --pid")
    });
    let text = format!("{error:#}");
    assert!(
        text.starts_with(&format!(
            "pid-namespace-mismatch: refusing --pid {}:",
            i32::MAX
        )),
        "{text}"
    );
}

/// DR-RETRO-PIDNS-2: a `/proc` with no entry for this observer refuses
/// a --system capture by name before discovery or the uretprobe
/// self-probe, which would otherwise fail and point at the override.
#[test]
fn an_unserved_proc_refuses_a_system_capture_by_name() {
    let _signal_guard = ActualSignalTestGuard::hold();
    let unserved = crate::pidns::PidNumbering {
        observer: crate::pidns::ObserverPidNs::Unknown("/proc/self/ns/pid: ENOENT".into()),
        proc_view: crate::pidns::ProcView::Unserved("/proc/self: ENOENT".into()),
    };
    let error = crate::pidns::test_seam::with_numbering(unserved, || {
        capture(&capture_args(ScopeArg::System)).expect_err("an unserved /proc must refuse")
    });
    let text = format!("{error:#}");
    assert!(
        text.starts_with("pid-namespace-mismatch: refusing a --system capture: the mounted /proc"),
        "{text}"
    );
    assert!(!text.contains("--allow-uretprobe"), "{text}");
}

/// Review P3: the published evidence reads the observer's numbering,
/// so a nested capture can never seal `exact`/COMPLETE.
#[test]
fn a_nested_observers_evidence_names_its_numbering_as_a_gap() {
    let evidence = nested(|| terminal_evidence_for(render::SchedulingEvidence::default()));
    assert_eq!(evidence.pid_namespace.observer, "nested");
    assert!(
        evidence
            .gap_classes
            .observation
            .causes
            .contains(&"pid_namespace"),
        "{:?}",
        evidence.gap_classes
    );
    assert_eq!(evidence.completeness, "PARTIAL");
    let agreeing = terminal_evidence_for(render::SchedulingEvidence::default());
    assert_eq!(agreeing.pid_namespace.observer, "initial");
}

struct CgroupProofChild(std::process::Child);

impl Drop for CgroupProofChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn nested_own_numbering_for_test() -> crate::pidns::PidNumbering {
    crate::pidns::PidNumbering {
        observer: crate::pidns::ObserverPidNs::Nested,
        proc_view: crate::pidns::ProcView::Own,
    }
}

/// DR-K8S-5 carve-out: a nested observer, a `--cgroup` scope, an
/// empty plan, and every member visible and readable (two live
/// provider-free processes, the kind-e2e idle pod shape) ends as
/// an ordinary empty capture instead of the refusal.
#[test]
fn nested_cgroup_capture_with_all_members_proven_proceeds_empty() {
    let dir = tempfile::tempdir().expect("a scope directory");
    let a = CgroupProofChild(
        std::process::Command::new("sleep")
            .arg("120")
            .die_with_parent()
            .spawn()
            .expect("sleep a"),
    );
    let b = CgroupProofChild(
        std::process::Command::new("sleep")
            .arg("120")
            .die_with_parent()
            .spawn()
            .expect("sleep b"),
    );
    std::fs::write(
        dir.path().join("cgroup.procs"),
        format!("{}\n{}\n", a.0.id(), b.0.id()),
    )
    .expect("a cgroup.procs");
    let scope = crate::scope::cgroup(dir.path()).expect("open scope directory");
    let engine = Engine::discover(
        &capture_args(ScopeArg::Cgroup(dir.path().to_path_buf())),
        &scope,
        None,
    )
    .expect("discovery over two sleeps captures");
    assert!(engine.plan().modules.is_empty(), "sleeps map no provider");
    assert_eq!(
        engine.scanned_view_count(),
        2,
        "both members scanned into views"
    );
    assert!(
        engine.discovery().scan_unavailable.is_none(),
        "the scan ran"
    );
    assert!(
        empty_plan_is_clean(engine.plan()),
        "no loss may hide behind the fixture: {:?} {:?}",
        engine.plan().skipped,
        engine.plan().modules_skipped
    );
    refuse_nested_empty_capture_for_scope(
        &nested_own_numbering_for_test(),
        &ScopeArg::Cgroup(dir.path().to_path_buf()),
        "a --cgroup capture",
        &engine,
    )
    .expect("proven cgroup emptiness proceeds");
}

/// Twin: one cgroup member unreadable (its `cgroup.procs` denied)
/// keeps the refusal — the observer cannot tell "nothing there"
/// from "can't see". The denial probe mirrors the `scope_pids`
/// walk test: under a privilege that reads through mode 000 the
/// member is genuinely proven, so the capture genuinely proceeds.
#[test]
fn nested_cgroup_capture_with_an_unreadable_member_is_still_refused() {
    let dir = tempfile::tempdir().expect("a scope directory");
    let leaf = dir.path().join("leaf.scope");
    std::fs::create_dir(&leaf).expect("a leaf cgroup");
    std::fs::write(leaf.join("cgroup.procs"), "99999999\n").expect("a cgroup.procs");
    let mut permissions = std::fs::metadata(&leaf).unwrap().permissions();
    permissions.set_mode(0o000);
    std::fs::set_permissions(&leaf, permissions).unwrap();
    let denied = std::fs::read_dir(&leaf).is_err();
    let scope = crate::scope::cgroup(dir.path()).expect("open scope directory");
    let engine = Engine::discover(
        &capture_args(ScopeArg::Cgroup(dir.path().to_path_buf())),
        &scope,
        None,
    )
    .expect("discovery over a denied leaf captures");
    std::fs::set_permissions(&leaf, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        engine.plan().modules.is_empty(),
        "nothing mapped means no modules either way"
    );
    let verdict = refuse_nested_empty_capture_for_scope(
        &nested_own_numbering_for_test(),
        &ScopeArg::Cgroup(dir.path().to_path_buf()),
        "a --cgroup capture",
        &engine,
    );
    if !denied {
        verdict.expect("nothing was denied, so the empty cgroup proceeds");
        return;
    }
    let error = verdict.expect_err("a denied member keeps the refusal");
    let text = format!("{error:#}");
    assert!(
        text.starts_with("pid-namespace-mismatch: refusing a --cgroup capture:"),
        "{text}"
    );
}

/// Twin: a member listed as `0` (outside this PID namespace) is
/// not proven visible, so the refusal stays even when every other
/// member scanned cleanly.
#[test]
fn nested_cgroup_capture_with_an_invisible_member_is_still_refused() {
    let dir = tempfile::tempdir().expect("a scope directory");
    let a = CgroupProofChild(
        std::process::Command::new("sleep")
            .arg("120")
            .die_with_parent()
            .spawn()
            .expect("sleep a"),
    );
    std::fs::write(
        dir.path().join("cgroup.procs"),
        format!("0\n{}\n", a.0.id()),
    )
    .expect("a cgroup.procs");
    let scope = crate::scope::cgroup(dir.path()).expect("open scope directory");
    let engine = Engine::discover(
        &capture_args(ScopeArg::Cgroup(dir.path().to_path_buf())),
        &scope,
        None,
    )
    .expect("discovery over one sleep captures");
    assert!(
        engine.plan().modules.is_empty(),
        "one sleep maps no provider"
    );
    let error = refuse_nested_empty_capture_for_scope(
        &nested_own_numbering_for_test(),
        &ScopeArg::Cgroup(dir.path().to_path_buf()),
        "a --cgroup capture",
        &engine,
    )
    .expect_err("an invisible member keeps the refusal");
    let text = format!("{error:#}");
    assert!(
        text.starts_with("pid-namespace-mismatch: refusing a --cgroup capture:"),
        "{text}"
    );
}

/// The refusal names the plan gap that kept it: a denied member
/// reads as its cgroup.procs denial, not as an unnamed unknown.
/// Mirrors `nested_cgroup_capture_with_an_unreadable_member_is_still_refused`,
/// including its privilege branch.
#[test]
fn nested_cgroup_refusal_names_its_plan_gap() {
    let dir = tempfile::tempdir().expect("a scope directory");
    let leaf = dir.path().join("leaf.scope");
    std::fs::create_dir(&leaf).expect("a leaf cgroup");
    std::fs::write(leaf.join("cgroup.procs"), "99999999\n").expect("a cgroup.procs");
    let mut permissions = std::fs::metadata(&leaf).unwrap().permissions();
    permissions.set_mode(0o000);
    std::fs::set_permissions(&leaf, permissions).unwrap();
    let denied = std::fs::read_dir(&leaf).is_err();
    let scope = crate::scope::cgroup(dir.path()).expect("open scope directory");
    let engine = Engine::discover(
        &capture_args(ScopeArg::Cgroup(dir.path().to_path_buf())),
        &scope,
        None,
    )
    .expect("discovery over a denied leaf captures");
    std::fs::set_permissions(&leaf, std::fs::Permissions::from_mode(0o755)).unwrap();
    let verdict = refuse_nested_empty_capture_for_scope(
        &nested_own_numbering_for_test(),
        &ScopeArg::Cgroup(dir.path().to_path_buf()),
        "a --cgroup capture",
        &engine,
    );
    if !denied {
        verdict.expect("nothing was denied, so the empty cgroup proceeds");
        return;
    }
    let error = verdict.expect_err("a denied member keeps the refusal");
    let text = format!("{error:#}");
    assert!(text.contains("; gap: "), "{text}");
    assert!(text.contains("leaf.scope"), "{text}");
    assert!(text.contains("could not be "), "{text}");
    assert!(!text.contains('\n'), "the refusal stays one line: {text}");
}

/// The scan-unavailable reason outranks every plan gap: when the
/// memory scan could not run, the gaps below it are downstream.
#[test]
fn nested_empty_gap_prefers_scan_unavailable() {
    let dir = tempfile::tempdir().expect("a scope directory");
    let leaf = dir.path().join("leaf.scope");
    std::fs::create_dir(&leaf).expect("a leaf cgroup");
    std::fs::write(leaf.join("cgroup.procs"), "99999999\n").expect("a cgroup.procs");
    let mut permissions = std::fs::metadata(&leaf).unwrap().permissions();
    permissions.set_mode(0o000);
    std::fs::set_permissions(&leaf, permissions).unwrap();
    let scope = crate::scope::cgroup(dir.path()).expect("open scope directory");
    let engine = Engine::discover(
        &capture_args(ScopeArg::Cgroup(dir.path().to_path_buf())),
        &scope,
        None,
    )
    .expect("discovery over a denied leaf captures");
    std::fs::set_permissions(&leaf, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        nested_empty_gap(Some("ptrace"), engine.plan()),
        Some(crate::pidns::NestedEmptyGap::ScanUnavailable("ptrace")),
    );
}

/// A clean plan names nothing: the gap selector only fires on the
/// unclean state the refusal already required.
#[test]
fn nested_empty_gap_is_none_for_a_clean_plan() {
    let dir = tempfile::tempdir().expect("a scope directory");
    std::fs::write(dir.path().join("cgroup.procs"), "").expect("an empty cgroup.procs");
    let scope = crate::scope::cgroup(dir.path()).expect("open scope directory");
    let engine = Engine::discover(
        &capture_args(ScopeArg::Cgroup(dir.path().to_path_buf())),
        &scope,
        None,
    )
    .expect("discovery over an empty cgroup captures");
    assert!(empty_plan_is_clean(engine.plan()));
    assert_eq!(nested_empty_gap(None, engine.plan()), None);
}

/// A `--pid` scope keeps the refusal even over a proven-clean
/// engine: its kernel filter can never match outside the initial
/// namespace. (`--system` proceeds instead; see
/// `nested_system_capture_with_zero_modules_proceeds_empty`.)
#[test]
fn nested_pid_capture_keeps_the_refusal() {
    let dir = tempfile::tempdir().expect("a scope directory");
    std::fs::write(dir.path().join("cgroup.procs"), "").expect("an empty cgroup.procs");
    let scope = crate::scope::cgroup(dir.path()).expect("open scope directory");
    let engine = Engine::discover(
        &capture_args(ScopeArg::Cgroup(dir.path().to_path_buf())),
        &scope,
        None,
    )
    .expect("discovery over an empty cgroup captures");
    assert!(engine.plan().modules.is_empty());
    assert!(empty_plan_is_clean(engine.plan()));
    let error = refuse_nested_empty_capture_for_scope(
        &nested_own_numbering_for_test(),
        &ScopeArg::Pid(42),
        "--pid 42",
        &engine,
    )
    .expect_err("a pid scope keeps the refusal");
    let text = format!("{error:#}");
    assert!(
        text.starts_with("pid-namespace-mismatch: refusing --pid 42:"),
        "{text}"
    );
}

/// An idle node at capture start is normal (pods arrive later):
/// a nested observer's `--system` capture with zero modules
/// proceeds as an ordinary empty capture — PARTIAL with the
/// `pid_namespace` observation cause — instead of refusing.
/// The forced sweeps attach providers that appear mid-run.
#[test]
fn nested_system_capture_with_zero_modules_proceeds_empty() {
    let dir = tempfile::tempdir().expect("a scope directory");
    std::fs::write(dir.path().join("cgroup.procs"), "").expect("an empty cgroup.procs");
    let scope = crate::scope::cgroup(dir.path()).expect("open scope directory");
    let engine = Engine::discover(
        &capture_args(ScopeArg::Cgroup(dir.path().to_path_buf())),
        &scope,
        None,
    )
    .expect("discovery over an empty cgroup captures");
    assert!(engine.plan().modules.is_empty());
    assert!(empty_plan_is_clean(engine.plan()));
    refuse_nested_empty_capture_for_scope(
        &nested_own_numbering_for_test(),
        &ScopeArg::System,
        "a --system capture",
        &engine,
    )
    .expect("an idle nested --system capture proceeds, degraded with its gap");
}

/// An empty cgroup (no members at all, fully readable, no `0`
/// entries) proves vacuous emptiness: nothing is hidden, so the
/// capture proceeds and names its zero-member proof.
#[test]
fn nested_empty_cgroup_with_no_members_proceeds_vacuously() {
    let dir = tempfile::tempdir().expect("a scope directory");
    std::fs::write(dir.path().join("cgroup.procs"), "").expect("an empty cgroup.procs");
    let scope = crate::scope::cgroup(dir.path()).expect("open scope directory");
    let engine = Engine::discover(
        &capture_args(ScopeArg::Cgroup(dir.path().to_path_buf())),
        &scope,
        None,
    )
    .expect("discovery over an empty cgroup captures");
    assert!(engine.plan().modules.is_empty());
    assert!(empty_plan_is_clean(engine.plan()));
    assert_eq!(engine.scanned_view_count(), 0);
    refuse_nested_empty_capture_for_scope(
        &nested_own_numbering_for_test(),
        &ScopeArg::Cgroup(dir.path().to_path_buf()),
        "a --cgroup capture",
        &engine,
    )
    .expect("an empty cgroup proves vacuous emptiness");
}

/// The carved-out empty line keeps the existing nothing-found
/// sentence and names its proof: how many members were scanned.
#[test]
fn proven_cgroup_emptiness_names_its_scanned_members() {
    let hint = proven_cgroup_empty_hint(Path::new("/sys/fs/cgroup/x"), 2);
    assert!(hint.contains("no PKCS#11 modules discovered"), "{hint}");
    assert!(hint.contains("2 processes scanned"), "{hint}");
    assert!(hint.contains("p11scope doctor --cgroup"), "{hint}");
    let one = proven_cgroup_empty_hint(Path::new("/sys/fs/cgroup/x"), 1);
    assert!(one.contains("1 process scanned"), "{one}");
    assert!(!one.contains("processes scanned"), "{one}");
}
