
#[test]
fn prearm_terminal_pause_hold_empties_windows() {
    use crate::attach::BackendSelection;
    use crate::discovery::engine::session_fixture::ScriptedSession;
    use crate::discovery::hooks::HookRegistry;
    // A real provider shape (proved exports, so plan slots exist),
    // never mapped here: the hold alone carries the exactness.
    let dir = tempfile::tempdir().unwrap();
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/discovery-lifecycle.c");
    let provider = dir.path().join("hold-provider.so");
    assert!(
        std::process::Command::new("gcc")
            .args([
                "-std=c11",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-shared",
                "-fPIC",
                "-DDISCOVERY_LIFECYCLE_PROVIDER",
            ])
            .arg(&source)
            .arg("-o")
            .arg(&provider)
            .arg("-ldl")
            .status()
            .unwrap()
            .success()
    );
    let pid = std::process::id();
    let args = CaptureArgs {
        kind: Kind::Profile,
        modules: Vec::new(),
        exclude_modules: vec![],
        manifests: Vec::new(),
        prearm_modules: vec![provider],
        module_only: vec![],
        forwarding_modules: Vec::new(),
        hooks: HookRegistry::builtin(),
        scope: ScopeArg::Pid(pid),
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        track_short_lived: false,
        verbose: false,
        quiet: false,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        max_scan_pids: None,
        ring_bytes: None,
        drain_interval: None,
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: BackendSelection::default(),
        count_internal_calls: false,
    };
    let view = ProcessView::open(ProcessViewId::for_test(0), pid).expect("retain the self view");
    let mut engine =
        Engine::discover(&args, &Scope::Pid(pid), Some(view)).expect("pre-arm discover");
    assert!(engine.has_prearm_watches());
    assert!(
        !engine.plan().slots.is_empty(),
        "bare pre-arm must plan its proved exports"
    );
    engine.set_scope_start_ns(Some(50));
    let mut session = ScriptedSession::default();
    for slot in engine.plan().slots.iter() {
        session.scripted_links.insert(slot.index);
        session.scripted_stamps.insert(slot.index, 900);
    }
    let reports: Vec<metrics::SlotReport> = Vec::new();
    finish_prearm_terminal(
        &mut engine,
        &session,
        &[],
        CaptureEnd::DurationExpired,
        metrics::PrearmRead::trace(&Ok(reports), metrics::KernelEvidence::default()),
        0,
        Some(5000),
        Some(crate::discovery::pause::PauseGateHold {
            start_ns: Some(50),
            end_ns: Some(900),
            continuous: true,
        }),
        true,
        Some(1000),
    );
    let record = &engine.discovery().modules[0];
    assert_eq!(record.attached_at_ns, Some(Some(900)));
    assert_eq!(record.unobserved_windows, Some(Vec::new()));
}

#[test]
fn prearm_terminal_pause_hold_post_release_stamp_withholds_proof() {
    use crate::attach::BackendSelection;
    use crate::discovery::engine::session_fixture::ScriptedSession;
    use crate::discovery::hooks::HookRegistry;
    // Twin of the emptying terminal above with the declared stamps dated
    // after the barrier release (800): the child ran free before its
    // first pause stop, so no proof is emitted. This bare fixture never
    // maps the provider, so a withheld proof leaves the windows
    // undisclosed (`None`) rather than an explicit window — the
    // regression is that it is not `Some([])`.
    let dir = tempfile::tempdir().unwrap();
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/discovery-lifecycle.c");
    let provider = dir.path().join("hold-provider.so");
    assert!(
        std::process::Command::new("gcc")
            .args([
                "-std=c11",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-shared",
                "-fPIC",
                "-DDISCOVERY_LIFECYCLE_PROVIDER",
            ])
            .arg(&source)
            .arg("-o")
            .arg(&provider)
            .arg("-ldl")
            .status()
            .unwrap()
            .success()
    );
    let pid = std::process::id();
    let args = CaptureArgs {
        kind: Kind::Profile,
        modules: Vec::new(),
        exclude_modules: vec![],
        manifests: Vec::new(),
        prearm_modules: vec![provider],
        module_only: vec![],
        forwarding_modules: Vec::new(),
        hooks: HookRegistry::builtin(),
        scope: ScopeArg::Pid(pid),
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        track_short_lived: false,
        verbose: false,
        quiet: false,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        max_scan_pids: None,
        ring_bytes: None,
        drain_interval: None,
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: BackendSelection::default(),
        count_internal_calls: false,
    };
    let view = ProcessView::open(ProcessViewId::for_test(0), pid).expect("retain the self view");
    let mut engine =
        Engine::discover(&args, &Scope::Pid(pid), Some(view)).expect("pre-arm discover");
    assert!(engine.has_prearm_watches());
    engine.set_scope_start_ns(Some(50));
    let mut session = ScriptedSession::default();
    for slot in engine.plan().slots.iter() {
        session.scripted_links.insert(slot.index);
        session.scripted_stamps.insert(slot.index, 900);
    }
    let reports: Vec<metrics::SlotReport> = Vec::new();
    finish_prearm_terminal(
        &mut engine,
        &session,
        &[],
        CaptureEnd::DurationExpired,
        metrics::PrearmRead::trace(&Ok(reports), metrics::KernelEvidence::default()),
        0,
        Some(5000),
        Some(crate::discovery::pause::PauseGateHold {
            start_ns: Some(50),
            end_ns: Some(900),
            continuous: true,
        }),
        true,
        Some(800),
    );
    let record = &engine.discovery().modules[0];
    assert_eq!(record.attached_at_ns, Some(Some(900)));
    assert_eq!(record.unobserved_windows, None);
}

#[test]
fn prearm_terminal_pause_hold_missing_release_withholds_proof() {
    use crate::attach::BackendSelection;
    use crate::discovery::engine::session_fixture::ScriptedSession;
    use crate::discovery::hooks::HookRegistry;
    // Unboundable release (clock failure): the terminal forwards `None`
    // and the builder withholds every proof. Bare fixture, so the
    // withheld proof leaves windows undisclosed (`None`).
    let dir = tempfile::tempdir().unwrap();
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/discovery-lifecycle.c");
    let provider = dir.path().join("hold-provider.so");
    assert!(
        std::process::Command::new("gcc")
            .args([
                "-std=c11",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-shared",
                "-fPIC",
                "-DDISCOVERY_LIFECYCLE_PROVIDER",
            ])
            .arg(&source)
            .arg("-o")
            .arg(&provider)
            .arg("-ldl")
            .status()
            .unwrap()
            .success()
    );
    let pid = std::process::id();
    let args = CaptureArgs {
        kind: Kind::Profile,
        modules: Vec::new(),
        exclude_modules: vec![],
        manifests: Vec::new(),
        prearm_modules: vec![provider],
        module_only: vec![],
        forwarding_modules: Vec::new(),
        hooks: HookRegistry::builtin(),
        scope: ScopeArg::Pid(pid),
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        track_short_lived: false,
        verbose: false,
        quiet: false,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        max_scan_pids: None,
        ring_bytes: None,
        drain_interval: None,
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: BackendSelection::default(),
        count_internal_calls: false,
    };
    let view = ProcessView::open(ProcessViewId::for_test(0), pid).expect("retain the self view");
    let mut engine =
        Engine::discover(&args, &Scope::Pid(pid), Some(view)).expect("pre-arm discover");
    assert!(engine.has_prearm_watches());
    engine.set_scope_start_ns(Some(50));
    let mut session = ScriptedSession::default();
    for slot in engine.plan().slots.iter() {
        session.scripted_links.insert(slot.index);
        session.scripted_stamps.insert(slot.index, 900);
    }
    let reports: Vec<metrics::SlotReport> = Vec::new();
    finish_prearm_terminal(
        &mut engine,
        &session,
        &[],
        CaptureEnd::DurationExpired,
        metrics::PrearmRead::trace(&Ok(reports), metrics::KernelEvidence::default()),
        0,
        Some(5000),
        Some(crate::discovery::pause::PauseGateHold {
            start_ns: Some(50),
            end_ns: Some(900),
            continuous: true,
        }),
        true,
        None,
    );
    let record = &engine.discovery().modules[0];
    assert_eq!(record.attached_at_ns, Some(Some(900)));
    assert_eq!(record.unobserved_windows, None);
}

#[test]
fn prearm_stop_uses_first_stop_not_later_loop_end() {
    use crate::attach::FirstStop;
    // The earliest stop wins; a later loop-end sample never extends it.
    assert_eq!(
        prearm_stop_ns(FirstStop::Known(1000), Some(5000)),
        Some(1000)
    );
    assert_eq!(
        prearm_stop_ns(FirstStop::Known(5000), Some(1000)),
        Some(1000)
    );
    assert_eq!(prearm_stop_ns(FirstStop::Known(1000), None), Some(1000));
    assert_eq!(
        prearm_stop_ns(FirstStop::NotRequested, Some(5000)),
        Some(5000)
    );
    assert_eq!(prearm_stop_ns(FirstStop::NotRequested, None), None);
    // Round-3 (re-audit finding 2): a stop requested at an unknown
    // instant stays unknown — never backfilled with a later value.
    assert_eq!(prearm_stop_ns(FirstStop::Unknown, Some(5000)), None);
    assert_eq!(prearm_stop_ns(FirstStop::Unknown, None), None);
}

/// A report counts up to the stop, or up to an earlier reading when its
/// counts are stale.
#[test]
fn counted_until_is_the_earlier_of_the_stop_and_the_reading() {
    assert_eq!(counted_until(Some(1000), Some(2000)), Some(1000));
    assert_eq!(counted_until(Some(2000), Some(1000)), Some(1000));
    assert_eq!(counted_until(None, Some(1000)), None);
    assert_eq!(counted_until(Some(1000), None), None);
}

fn run_args(pause: cli::PausePolicy, command: &[&str]) -> RunArgs {
    RunArgs {
        track_short_lived: false,
        verbose: false,
        quiet: false,
        kind: Kind::Profile,
        modules: Vec::new(),
        exclude_modules: vec![],
        manifests: Vec::new(),
        prearm_modules: Vec::new(),
        module_only: vec![],
        forwarding_modules: Vec::new(),
        hooks: crate::discovery::hooks::HookRegistry::builtin(),
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        max_scan_pids: None,
        ring_bytes: None,
        drain_interval: None,
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        pause,
        attach_backend: BackendSelection::default(),
        kill_on_timeout: false,
        user: None,
        command: command.iter().map(OsString::from).collect(),
        count_internal_calls: false,
    }
}

// DR-RETRO-PIDNS-1: every product call site of `pidns::numbering()`,
// driven unprivileged through the per-thread seam with a nested
// observer. Each refusal fires before anything is forked or attached.
fn nested<R>(body: impl FnOnce() -> R) -> R {
    crate::pidns::test_seam::with_numbering(crate::pidns::test_seam::nested(), body)
}

/// Review P1: `run` refuses by name before resolving or forking its
/// command (the command here could not even run).
#[test]
fn a_nested_observer_refuses_run_before_anything_is_forked() {
    let _signal_guard = ActualSignalTestGuard::hold();
    let error = nested(|| {
        run_owned(&run_args(
            cli::PausePolicy::Never,
            &["/definitely/missing/p11scope-pidns"],
        ))
        .expect_err("a nested observer must refuse run")
    });
    let text = format!("{error:#}");
    assert!(
        text.starts_with("pid-namespace-mismatch: refusing run:"),
        "{text}"
    );
}

fn capture_args(scope: ScopeArg) -> CaptureArgs {
    CaptureArgs {
        track_short_lived: false,
        verbose: false,
        quiet: false,
        kind: Kind::Profile,
        modules: Vec::new(),
        exclude_modules: vec![],
        manifests: Vec::new(),
        prearm_modules: Vec::new(),
        module_only: vec![],
        forwarding_modules: Vec::new(),
        hooks: crate::discovery::hooks::HookRegistry::builtin(),
        scope,
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        max_scan_pids: None,
        ring_bytes: None,
        drain_interval: None,
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: BackendSelection::default(),
        count_internal_calls: false,
    }
}

#[test]
fn refused_multi_host_precedes_capture_sinks_and_empty_provider_discovery() {
    let _signal_guard = ActualSignalTestGuard::hold();
    use crate::attach::{MultiHostRefusal, MultiHostStage};
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("existing-trace.jsonl");
    for selection in [
        BackendSelection::Auto,
        BackendSelection::Multi,
        BackendSelection::Singles,
    ] {
        for errno in [libc::EOPNOTSUPP, libc::EPERM, libc::EINVAL] {
            std::fs::write(&output, b"keep existing output\n").unwrap();
            let mut args = capture_args(ScopeArg::System);
            args.kind = Kind::Trace;
            args.duration = Some(Duration::from_millis(1));
            args.out = Some(output.clone());
            args.attach_backend = selection;
            args.allow_confined_uretprobe = true;
            let refusal = MultiHostRefusal::for_test(MultiHostStage::SelfLink, Some(errno));
            let error = capture_with_host(&args, &|| Err(refusal)).unwrap_err();
            assert_eq!(
                error.downcast_ref::<MultiHostRefusal>(),
                Some(&refusal),
                "{error:#}"
            );
            assert_eq!(std::fs::read(&output).unwrap(), b"keep existing output\n");
            assert_eq!(
                std::fs::read_dir(dir.path()).unwrap().count(),
                1,
                "no sink temp or discovery artifact"
            );
        }
    }
}

#[test]
fn refused_multi_host_precedes_owned_workload_and_output() {
    let _signal_guard = ActualSignalTestGuard::hold();
    use crate::attach::{MultiHostRefusal, MultiHostStage};
    let dir = tempfile::tempdir().unwrap();
    let sentinel = dir.path().join("workload-ran");
    let output = dir.path().join("existing-profile.json");
    let script = format!("printf ran > '{}'", sentinel.display());
    for selection in [
        BackendSelection::Auto,
        BackendSelection::Multi,
        BackendSelection::Singles,
    ] {
        for errno in [libc::EOPNOTSUPP, libc::EPERM, libc::EINVAL] {
            std::fs::write(&output, b"keep existing report\n").unwrap();
            let mut args = run_args(cli::PausePolicy::Never, &["/bin/sh", "-c", &script]);
            args.duration = Some(Duration::from_millis(1));
            args.out = Some(output.clone());
            args.attach_backend = selection;
            args.allow_confined_uretprobe = true;
            let refusal = MultiHostRefusal::for_test(MultiHostStage::SelfLink, Some(errno));
            let error = run_owned_inner_with_host(&args, Arc::new(SignalState::new()), &|| {
                // Include an unreleased fork child; do not merely wait
                // for its sentinel command to execute. Other test
                // threads' children are excluded and none is reaped.
                // SAFETY: siginfo_t is a zeroable C output structure.
                let mut status: libc::siginfo_t = unsafe { std::mem::zeroed() };
                // SAFETY: a valid output pointer; WNOWAIT is read-only.
                let waited = unsafe {
                    libc::waitid(
                        libc::P_ALL,
                        0,
                        &mut status,
                        libc::WEXITED
                            | libc::WSTOPPED
                            | libc::WNOHANG
                            | libc::WNOWAIT
                            | libc::__WNOTHREAD,
                    )
                };
                assert_eq!(
                    (waited, io::Error::last_os_error().raw_os_error()),
                    (-1, Some(libc::ECHILD)),
                    "user workload was forked before host admission",
                );
                Err(refusal)
            })
            .unwrap_err();
            assert_eq!(
                error.downcast_ref::<MultiHostRefusal>(),
                Some(&refusal),
                "{error:#}"
            );
            assert!(!sentinel.exists(), "the user workload must not execute");
            assert_eq!(std::fs::read(&output).unwrap(), b"keep existing report\n");
        }
    }
}

/// 7.10b widening wins (controller ruling): an owned `run` accepts
/// `--track-short-lived` and arms the PID target-exec consumer for its
/// direct child via `engine.arm_extensive(..., Some(pid))` (pinned by
/// `owned_run_under_cgroup_scope_arms_pid_consumer_for_direct_child`);
/// the old pre-fork "records nothing beside run" refusal is gone. With
/// a runnable command the flag reaches host admission: a refusing host
/// is consulted and its refusal surfaces, never the flag message.
#[test]
fn owned_run_track_short_lived_reaches_host_admission() {
    use crate::attach::{MultiHostRefusal, MultiHostStage};
    let mut args = run_args(cli::PausePolicy::Never, &["/bin/true"]);
    args.track_short_lived = true;
    let probes = std::cell::Cell::new(0);
    let refusal = MultiHostRefusal::for_test(MultiHostStage::ProgramLoad, Some(libc::EACCES));
    let host = || {
        probes.set(probes.get() + 1);
        Err(refusal)
    };
    let error = run_owned_inner_with_host(&args, Arc::new(SignalState::new()), &host)
        .err()
        .unwrap();
    assert_eq!(
        error.downcast_ref::<MultiHostRefusal>(),
        Some(&refusal),
        "{error:#}"
    );
    assert_eq!(probes.get(), 1);
}

/// File learning arms under detailed policies only: aggregate
/// metrics and every counter mode stay unarmed.
#[test]
fn file_learning_arms_only_for_detailed_policies() {
    use p11scope_ebpf_common::CounterMode;
    assert!(file_learning_armed(CapturePolicy::Allowlisted));
    assert!(file_learning_armed(
        CapturePolicy::UnsafeUnvalidatedMetadata
    ));
    assert!(!file_learning_armed(CapturePolicy::AggregateOnly));
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        assert!(!file_learning_armed(CapturePolicy::Counter(mode)));
    }
}

/// 7.10b widening keeps the documented counter-mode refusal: beside
/// `--counter-mode` the flag is refused by name at policy selection,
/// before anything is forked or the host is consulted.
#[test]
fn owned_run_track_short_lived_refuses_beside_counter_mode_before_fork() {
    use p11scope_ebpf_common::CounterMode;
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        let mut args = run_args(cli::PausePolicy::Never, &["/bin/true"]);
        args.metrics = true;
        args.counter_mode = Some(mode);
        args.track_short_lived = true;
        let error = run_owned_inner_with_host(&args, Arc::new(SignalState::new()), &|| {
            panic!("host admission must not run for a refused flag combination")
        })
        .unwrap_err();
        assert!(
            format!("{error:#}").contains(&format!(
                "--track-short-lived cannot be combined with --counter-mode {}",
                mode.name()
            )),
            "{mode:?}: {error:#}"
        );
    }
}

/// The owned-`run` arm decision carries the effective flag plus the
/// direct child as the explicit owned target: a `false`/`None`
/// regression here disarms the PID target-exec consumer the owned
/// run must arm.
#[test]
fn owned_run_arm_decision_passes_effective_flag_and_direct_child() {
    // Every Detailed policy arms with the flag set, and carries the
    // child either way.
    for policy in [
        CapturePolicy::Allowlisted,
        CapturePolicy::UnsafeUnvalidatedMetadata,
        CapturePolicy::AggregateOnly,
    ] {
        assert_eq!(
            owned_extensive_arm(true, policy, 4242),
            (true, Some(4242)),
            "{policy:?}"
        );
        assert_eq!(
            owned_extensive_arm(false, policy, 4242),
            (false, Some(4242)),
            "{policy:?}"
        );
    }
    // A counter policy never arms, whatever the flag; the child is
    // still carried (the CLI combination already refused above).
    for mode in [
        p11scope_ebpf_common::CounterMode::Counts,
        p11scope_ebpf_common::CounterMode::Timestamps,
        p11scope_ebpf_common::CounterMode::Latency,
    ] {
        assert_eq!(
            owned_extensive_arm(true, CapturePolicy::Counter(mode), 4242),
            (false, Some(4242)),
            "{mode:?}"
        );
    }
}

#[test]
fn counter_capture_and_run_require_host_after_build_policy_validation() {
    let _signal_guard = ActualSignalTestGuard::hold();
    use crate::attach::{MultiHostRefusal, MultiHostStage};
    use p11scope_ebpf_common::CounterMode;
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        for backend in [
            BackendSelection::Auto,
            BackendSelection::Multi,
            BackendSelection::Singles,
        ] {
            for owned in [false, true] {
                let probes = std::cell::Cell::new(0);
                let refusal =
                    MultiHostRefusal::for_test(MultiHostStage::ProgramLoad, Some(libc::EACCES));
                let host = || {
                    probes.set(probes.get() + 1);
                    Err(refusal)
                };
                let error = if owned {
                    let mut args = run_args(cli::PausePolicy::Never, &["/bin/true"]);
                    args.metrics = true;
                    args.counter_mode = Some(mode);
                    args.attach_backend = backend;
                    run_owned_inner_with_host(&args, Arc::new(SignalState::new()), &host)
                        .err()
                        .unwrap()
                } else {
                    let mut args = capture_args(ScopeArg::System);
                    args.metrics = true;
                    args.counter_mode = Some(mode);
                    args.attach_backend = backend;
                    capture_with_host(&args, &host).unwrap_err()
                };
                if cfg!(p11scope_counter_objects) {
                    assert_eq!(
                        error.downcast_ref::<MultiHostRefusal>(),
                        Some(&refusal),
                        "{error:#}"
                    );
                    assert_eq!(probes.get(), 1);
                } else {
                    assert!(
                        error
                            .to_string()
                            .starts_with("counter-mode-unavailable-in-build:"),
                        "{error:#}"
                    );
                    assert_eq!(probes.get(), 0);
                }
            }
        }
    }
}

#[test]
fn counter_modes_pass_the_cli_gate_into_capture_setup() {
    let _signal_guard = ActualSignalTestGuard::hold();
    // Builds without counter objects (SMALL) refuse every mode
    // by name at the policy gate instead of reaching setup.
    let objects = env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") == "1";
    for mode in [
        p11scope_ebpf_common::CounterMode::Counts,
        p11scope_ebpf_common::CounterMode::Timestamps,
        p11scope_ebpf_common::CounterMode::Latency,
    ] {
        let mut args = capture_args(ScopeArg::Pid(i32::MAX as u32));
        args.metrics = true;
        args.counter_mode = Some(mode);
        // The blanket counter refusal is gone: the next refusal is the
        // nested-namespace poison inside real capture setup (still no
        // target or BPF work). Reaching it proves the mode passed CLI
        // selection.
        let error = nested(|| capture(&args)).expect_err("counter mode must reach real setup");
        let text = format!("{error:#}");
        assert!(!text.contains("counter-mode-unwired"), "{mode:?}: {text}");
        if objects {
            assert!(
                text.starts_with("pid-namespace-mismatch:"),
                "{mode:?}: {text}"
            );
        } else {
            assert!(
                text.starts_with("counter-mode-unavailable-in-build:"),
                "{mode:?}: {text}"
            );
        }
    }
}

#[test]
fn counter_modes_pass_the_cli_gate_into_owned_run_setup() {
    let _signal_guard = ActualSignalTestGuard::hold();
    // Builds without counter objects (SMALL) refuse every mode
    // by name at the policy gate instead of reaching setup.
    let objects = env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") == "1";
    for mode in [
        p11scope_ebpf_common::CounterMode::Counts,
        p11scope_ebpf_common::CounterMode::Timestamps,
        p11scope_ebpf_common::CounterMode::Latency,
    ] {
        let mut args = run_args(
            cli::PausePolicy::Never,
            &["/definitely/missing/p11scope-counter-cli-gate"],
        );
        args.metrics = true;
        args.counter_mode = Some(mode);
        // Same gate proof on the run path: the poison fires before
        // anything is resolved or forked.
        let error = nested(|| run_owned(&args)).expect_err("counter mode must reach real setup");
        let text = format!("{error:#}");
        assert!(!text.contains("counter-mode-unwired"), "{mode:?}: {text}");
        if objects {
            assert!(
                text.starts_with("pid-namespace-mismatch:"),
                "{mode:?}: {text}"
            );
        } else {
            assert!(
                text.starts_with("counter-mode-unavailable-in-build:"),
                "{mode:?}: {text}"
            );
        }
    }
}
