
/// Item 6: an auto PID run passes the host preflight on a host-wide
/// BPF refusal (no root) and falls back to the scan lane with a named
/// gap instead of failing. System scope stays fatal (see
/// `refused_multi_host_precedes_inventory_sinks_and_auto_fallback`).
#[test]
fn auto_pid_run_passes_preflight_to_scan_on_host_refusal() {
    use crate::attach::{BackendSelection, MultiHostRefusal, MultiHostStage};
    let refusal = MultiHostRefusal::for_test(MultiHostStage::ProgramLoad, Some(libc::EACCES));
    let mut stdout = Vec::new();
    let code = super::native_preparation_test::with(
        move |_, _, _, _| Err(refusal.into()),
        || {
            run_with_terminal_budget(
                InspectScope::Pid(std::process::id()),
                &[],
                &[],
                &[],
                &[],
                &[],
                &HookRegistry::builtin(),
                true,
                Some(1),
                None,
                inventory_endpoint_budget(None).unwrap(),
                None,
                None,
                false,
                None,
                None,
                None,
                None,
                CaptureMode::Auto,
                BackendSelection::Singles,
                None,
                false,
                &|| false,
                &|| false,
                false,
                &mut WriterStdout(&mut stdout),
                &DashboardIo::stdio(),
                DiagnosticRequest::disabled(),
                None,
                &|| {
                    Err(MultiHostRefusal::for_test(
                        MultiHostStage::ProgramLoad,
                        Some(libc::EACCES),
                    ))
                },
                None,
                None,
                false,
                false,
                false,
                None,
            )
        },
    )
    .expect("auto PID run falls back to scan on host refusal");
    assert_eq!(code, 0);
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_scan_fallback(&document);
}

/// The run's `--provider-info` request reaches native
/// preparation: `open_native_lane` reads the coordinator's
/// recorded flag and passes it to the lane preparation, for
/// both values. The hook observes the value and refuses, so
/// no BPF loads; Native mode propagates the refusal.
#[test]
fn open_native_lane_threads_provider_info_from_the_coordinator() {
    use crate::attach::BackendSelection;
    use std::cell::Cell;
    use std::rc::Rc;
    for requested in [false, true] {
        let mut coordinator = coordinator();
        coordinator.set_provider_info_requested(requested);
        let observed = Rc::new(Cell::new(None::<bool>));
        let seen = observed.clone();
        let result = super::native_preparation_test::with(
            move |_, _, _, provider_info| {
                seen.set(Some(provider_info));
                Err(anyhow::anyhow!("injected native unavailable for test"))
            },
            || {
                open_native_lane(
                    CaptureMode::Native,
                    BackendSelection::Auto,
                    Scope::System,
                    &mut coordinator,
                )
            },
        );
        assert!(result.is_err(), "the hook refusal propagates");
        assert_eq!(
            observed.get(),
            Some(requested),
            "requested={requested} reaches preparation"
        );
    }
}

/// Item 6: an auto PID capture whose native preparation hits a
/// host-wide BPF refusal (no root) falls back to the scan lane with a
/// named gap instead of failing. System scope stays fatal (see the
/// test above).
#[test]
fn auto_pid_capture_falls_back_to_scan_on_host_refusal() {
    use crate::attach::{BackendSelection, MultiHostRefusal, MultiHostStage};
    let mut coordinator = coordinator();
    let refusal = MultiHostRefusal::for_test(MultiHostStage::ProgramLoad, Some(libc::EACCES));
    let lane = open_native_lane_with(
        CaptureMode::Auto,
        BackendSelection::Auto,
        Scope::Pid(std::process::id()),
        &mut coordinator,
        |_, _, _| Err(refusal.into()),
    )
    .expect("auto PID capture falls back to scan on host refusal");
    assert!(lane.is_none(), "fallback leaves no native lane");
    coordinator.registry_mut().publish();
    let gaps: Vec<(String, String)> = coordinator
        .registry()
        .gaps()
        .iter()
        .map(|gap| (gap.subject.clone(), gap.reason.clone()))
        .collect();
    let (_, reason) = gaps
        .iter()
        .find(|(subject, _)| subject == "native usage feed unavailable")
        .expect("fallback records a named gap");
    // ProgramLoad EACCES is `Unproven` (verifier-shaped): sudo cannot
    // help, so the gap carries no sudo advice.
    assert!(!reason.contains("sudo"), "{reason}");
    assert!(
        reason.starts_with("live capture refused (live capture did not start: "),
        "{reason}"
    );
}

/// Item 6: the auto PID fallback advises sudo only when the typed
/// host cause is `Denied` (sudo cannot help an old kernel or a
/// verifier-shaped refusal).
#[test]
fn auto_pid_fallback_advises_sudo_only_for_denied() {
    use crate::attach::{BackendSelection, MultiHostRefusal, MultiHostStage};
    for (stage, errno, sudo) in [
        (MultiHostStage::ProgramLoad, Some(libc::EPERM), true),
        (MultiHostStage::SelfLink, Some(libc::EACCES), true),
        (MultiHostStage::ProgramLoad, Some(libc::EACCES), false),
        (MultiHostStage::ProgramLoad, Some(libc::ENOSYS), false),
        (MultiHostStage::SelfLink, Some(libc::EINVAL), false),
        (MultiHostStage::Anchor, None, false),
    ] {
        let mut coordinator = coordinator();
        let refusal = MultiHostRefusal::for_test(stage, errno);
        let lane = open_native_lane_with(
            CaptureMode::Auto,
            BackendSelection::Auto,
            Scope::Pid(std::process::id()),
            &mut coordinator,
            |_, _, _| Err(refusal.into()),
        )
        .expect("auto PID capture falls back to scan on host refusal");
        assert!(lane.is_none(), "fallback leaves no native lane");
        coordinator.registry_mut().publish();
        let gaps: Vec<(String, String)> = coordinator
            .registry()
            .gaps()
            .iter()
            .map(|gap| (gap.subject.clone(), gap.reason.clone()))
            .collect();
        let (_, reason) = gaps
            .iter()
            .find(|(subject, _)| subject == "native usage feed unavailable")
            .expect("fallback records a named gap");
        assert_eq!(
            reason.contains("sudo"),
            sudo,
            "{stage:?}/{errno:?}: {reason}"
        );
    }
}

/// Extract one top-level function body from this file's source for the
/// wiring pin below (the uretprobe loader-contract shape).
fn pin_body<'a>(
    source: &'a str,
    signature: &str,
    end: &str,
) -> std::result::Result<&'a str, String> {
    source
        .split_once(signature)
        .ok_or_else(|| format!("{signature} not found"))?
        .1
        .split_once(end)
        .map(|(body, _)| body)
        .ok_or_else(|| format!("{signature} body end not found"))
}

/// A flavor mismatch degrades the semantic lane instead of refusing the
/// inventory: the lane never goes live, and the gap carries the plain
/// mismatch message (never the bare attachment code). Fails while the
/// lane startup skips the flavor check.
#[test]
fn semantic_lane_degrades_on_flavor_mismatch_with_plain_message() {
    let planted = crate::attach::EmbeddedFlavor {
        stubbed: !cfg!(feature = "stub-object-attributes"),
        unsafe_present: cfg!(feature = "unsafe-unvalidated-metadata"),
    };
    let _guard = crate::attach::hold_embedded_flavor_for_test(Ok(planted));
    let mut coordinator = coordinator();
    let lane = super::start_semantic_lane(
        &mut coordinator,
        &Scope::Pid(std::process::id()),
        crate::attach::BackendSelection::Auto,
        false,
        false,
        None,
    );
    assert!(
        lane.as_ref().is_none_or(|lane| !lane.is_live()),
        "a flavor mismatch must not start a live lane"
    );
    coordinator.registry_mut().publish();
    let gaps: Vec<(String, String)> = coordinator
        .registry()
        .gaps()
        .iter()
        .map(|gap| (gap.subject.clone(), gap.reason.clone()))
        .collect();
    let (_, reason) = gaps
        .iter()
        .find(|(subject, _)| subject == "semantic lane unavailable")
        .expect("a flavor mismatch must note a semantic-lane gap");
    assert!(reason.contains("stale or mismatched"), "{reason}");
    assert!(reason.contains("FULL"), "{reason}");
    assert!(reason.contains("P0"), "{reason}");
    assert!(!reason.contains("semantic_attachment_refused"), "{reason}");
    let startup = pin_body(
        crate::test_support::split_sources::read("src/inventory/mod.rs"),
        "fn start_semantic_lane(",
        "\n}\n",
    )
    .unwrap();
    assert!(
        startup.contains("checked_embedded_flavor"),
        "the flavor check runs up front in start_semantic_lane"
    );
    assert!(
        startup.contains("inventory_diagnostic"),
        "the mismatch also reaches stderr"
    );
}

#[test]
fn inventory_selected_budget_reaches_native_preparation_and_fallback() {
    use crate::attach::BackendSelection;
    for n in [1, 4097, 6531, 8192] {
        let budget = inventory_endpoint_budget(Some(n)).unwrap();
        for mode in [CaptureMode::Scan, CaptureMode::Auto, CaptureMode::Native] {
            for backend in [
                BackendSelection::Auto,
                BackendSelection::Multi,
                BackendSelection::Singles,
            ] {
                let mut coordinator = InventoryCoordinator::new_with_budget(
                    Scope::System,
                    HookRegistry::builtin(),
                    Vec::new(),
                    vec![],
                    OsProcessSource,
                    RegistryLimits::default_limits(),
                    budget,
                )
                .unwrap();
                let prepared = std::cell::Cell::new(None);
                let result = open_native_lane_with(
                    mode,
                    backend,
                    InspectScope::System,
                    &mut coordinator,
                    |scope, actual_budget, actual_backend| {
                        assert!(matches!(
                            scope,
                            crate::attach::capture::CaptureScope::System
                        ));
                        assert_eq!(actual_backend, backend);
                        prepared.set(Some(actual_budget));
                        anyhow::bail!("controlled native preparation refusal")
                    },
                );
                assert_eq!(
                    prepared.get(),
                    (mode != CaptureMode::Scan).then_some(budget)
                );
                if mode == CaptureMode::Native {
                    let error = result
                        .err()
                        .expect("forced native must refuse preparation failure");
                    assert!(error.to_string().contains("--capture native"));
                } else {
                    assert!(result.unwrap().is_none());
                }
                assert_eq!(coordinator.attach_set().budget(), budget);
                coordinator.commit_batch(false).unwrap();
                let document = render_json(&coordinator, "system", 1, 2, 0);
                assert_eq!(document["budgets"]["inventory_endpoints"]["limit"], n);
                assert_eq!(document["budgets"]["endpoints"]["limit"], 1_048_576);
            }
        }
    }
}

/// A raw verifier dump must never land in a user-visible gap reason:
/// a 267 KiB dump once broke `inventory diff` (16,384-byte per-string
/// limit). The reason names the program, the errno and the processed
/// count, points at doctor, and stays far below the diff limit; the
/// synthetic log body must not survive. Both user-visible surfaces
/// (the auto-mode gap and the native-mode error) carry the summary.
#[test]
fn native_preparation_failure_keeps_a_bounded_named_reason() {
    const MARKER: &str = "SYNTHETIC_VERIFIER_BODY_MARKER_9f3c";
    let log = format!(
        "0: R1=ctx R10=fp0\n{MARKER} {}\nprocessed 1000001 insns (limit 1000000) max_states_per_insn 1\n",
        "x".repeat(300 * 1024)
    );
    assert!(
        log.len() > 267 * 1024,
        "the synthetic log must dwarf the dump"
    );
    let failure = || {
        anyhow::Error::from(aya::programs::ProgramError::LoadError {
            io_error: std::io::Error::from_raw_os_error(libc::E2BIG),
            verifier_log: aya_obj::VerifierLog::new(log.clone()),
        })
        .context("Inventory program interface_list_worker")
        .context("preparing Inventory: LoadProgram(\"interface_list_worker\", UProbe)")
    };
    let budget = inventory_endpoint_budget(None).unwrap();
    for mode in [CaptureMode::Auto, CaptureMode::Native] {
        let mut coordinator = InventoryCoordinator::new_with_budget(
            Scope::System,
            HookRegistry::builtin(),
            Vec::new(),
            vec![],
            OsProcessSource,
            RegistryLimits::default_limits(),
            budget,
        )
        .unwrap();
        let result = open_native_lane_with(
            mode,
            crate::attach::BackendSelection::Auto,
            InspectScope::System,
            &mut coordinator,
            |_, _, _| Err(failure()),
        );
        let reason = match mode {
            CaptureMode::Native => {
                let error = result
                    .err()
                    .expect("forced native must refuse preparation failure");
                assert!(error.to_string().contains("--capture native"));
                format!("{error:#}")
            }
            _ => {
                assert!(result.unwrap().is_none());
                coordinator.commit_batch(false).unwrap();
                let document = render_json(&coordinator, "system", 1, 2, 0);
                document["gaps"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|gap| gap["subject"] == "native usage feed unavailable")
                    .unwrap_or_else(|| panic!("{}", document["gaps"]))["reason"]
                    .as_str()
                    .unwrap()
                    .to_string()
            }
        };
        assert!(
            reason.len() < 16_384,
            "reason must fit the diff per-string limit: {} bytes",
            reason.len()
        );
        assert!(reason.contains("interface_list_worker"), "{reason}");
        assert!(reason.contains("E2BIG"), "{reason}");
        assert!(reason.contains("1000001"), "{reason}");
        assert!(reason.contains("doctor"), "{reason}");
        assert!(!reason.contains(MARKER), "raw log body leaked: {reason}");
        assert!(!reason.contains("SYNTHETIC"), "raw log body leaked");
    }
}

#[test]
fn invalid_inventory_endpoint_budget_precedes_runtime_sinks() {
    let dir = private_tempdir();
    let report = dir.path().join("report.json");
    let event_log = dir.path().join("events.jsonl");
    let diagnostics = dir.path().join("diagnostics.jsonl");
    for capture in [CaptureMode::Scan, CaptureMode::Auto, CaptureMode::Native] {
        for dashboard in [false, true] {
            let error = run(
                InspectScope::System,
                &[],
                &[],
                &[],
                &[],
                &[],
                &HookRegistry::builtin(),
                true,
                None,
                None,
                Some(131_073),
                None,
                Some(&report),
                dashboard,
                Some(&event_log),
                None,
                None,
                None,
                capture,
                crate::attach::BackendSelection::Auto,
                Some(&diagnostics),
                None,
                crate::cli::IdentityBackendSelection::Auto,
                false,
                crate::cli::CallerMetadataMode::None,
                false,
                false,
                false,
                false,
            )
            .unwrap_err();
            assert!(
                error.to_string().contains("--max-endpoints")
                    && error.to_string().contains("1-131072")
            );
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        }
    }
}

fn event_fault(kind: &'static str, after_ended: bool) -> crate::inventory_events::EventFault {
    crate::inventory_events::EventFault {
        kind,
        final_pass_only: false,
        after_ended,
        attempts: Default::default(),
    }
}

fn event_records(path: &Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn pass_event_failure_reaches_ordinary_finalization_with_and_without_report() {
    // Deterministic two-pass drive: the run stops after the second
    // pass publication (counted on this thread), so the pinned
    // count never races the run deadline against the cadence — a
    // loaded host can take seconds for one PID scan, and the old
    // 1 s cadence against an 1100 ms deadline then skipped the
    // second pass. The duration below is a pure backstop over
    // single-pass latency; the stop selects the count.
    with_inventory_test_poll_interval(Duration::from_millis(10), || {
        for with_report in [true, false] {
            reset_classic_pass_publications_for_test();
            let dir = private_tempdir();
            let events = dir.path().join("events.jsonl");
            let report = dir.path().join("report.json");
            let fault = event_fault("pass_committed", false);
            let attempts = fault.attempts.clone();
            let finalized = std::cell::Cell::new(false);
            let mut stdout = Vec::new();
            let result = run_with_terminal_inner(
                InspectScope::Pid(std::process::id()),
                &[],
                &HookRegistry::builtin(),
                true,
                None,
                None,
                Some(Duration::from_secs(30)),
                with_report.then_some(report.as_path()),
                false,
                Some(&events),
                None,
                None,
                None,
                CaptureMode::Scan,
                crate::attach::BackendSelection::Auto,
                &|| classic_pass_publications_for_test() >= 2,
                &|| {
                    finalized.set(true);
                    false
                },
                false,
                &mut WriterStdout(&mut stdout),
                &DashboardIo::stdio(),
                Some(fault),
            );
            assert!(
                finalized.get(),
                "a returned event error skipped the finalizer: {result:?}"
            );
            assert_eq!(result.unwrap(), 1);
            let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
            assert_eq!(document["observation"]["passes"], 2);
            // The retired file writer reports `failed` beside a
            // completed capture.
            assert_eq!(
                document["event_output"],
                serde_json::json!({
                    "status": "failed", "lines_lost": 0, "bytes_lost": 0,
                    "reason": "event_log_error",
                })
            );
            if with_report {
                assert_eq!(std::fs::read(&report).unwrap(), stdout);
            }
            assert_eq!(
                attempts
                    .borrow()
                    .iter()
                    .filter(|kind| *kind == "pass_committed")
                    .count(),
                1
            );
            assert!(!attempts.borrow().iter().any(|kind| kind == "ended"));
            assert_eq!(event_records(&events).first().unwrap()["kind"], "started");
        }
    })
}

#[test]
fn healthy_scan_outputs_agree_and_event_order_is_complete() {
    let dir = private_tempdir();
    let events = dir.path().join("events.jsonl");
    let report = dir.path().join("report.json");
    let mut stdout = Vec::new();
    let result = run_with_terminal_inner(
        InspectScope::Pid(std::process::id()),
        &[],
        &HookRegistry::builtin(),
        true,
        None,
        None,
        None,
        Some(&report),
        false,
        Some(&events),
        None,
        None,
        None,
        CaptureMode::Scan,
        crate::attach::BackendSelection::Auto,
        &|| false,
        &|| false,
        false,
        &mut WriterStdout(&mut stdout),
        &DashboardIo::stdio(),
        None,
    )
    .unwrap();
    assert_eq!(result, 0);
    assert_eq!(std::fs::read(&report).unwrap(), stdout);
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(
        document["event_output"],
        serde_json::json!({
            "status": "complete", "lines_lost": 0, "bytes_lost": 0, "reason": "none",
        })
    );
    let records = event_records(&events);
    assert_eq!(records.first().unwrap()["kind"], "started");
    assert_eq!(records.last().unwrap()["kind"], "ended");
    assert_eq!(
        records
            .iter()
            .filter(|record| record["kind"] == "pass_committed")
            .count(),
        1
    );
    assert_eq!(
        records
            .iter()
            .filter(|record| record["kind"] == "ended")
            .count(),
        1
    );
}

/// Sol-full F2: `-o` and `--event-log` naming one file must be refused
/// before either sink opens. The event open truncates, and finalization
/// would otherwise commit the snapshot over the finished JSONL stream
/// while both sinks report success.
#[test]
fn primary_output_collision_is_refused_before_either_sink_opens() {
    let dir = private_tempdir();
    let shared = dir.path().join("result.json");
    std::fs::write(&shared, b"existing event log\n").unwrap();
    let mut stdout = Vec::new();
    let result = run_with_terminal_inner(
        InspectScope::Pid(std::process::id()),
        &[],
        &HookRegistry::builtin(),
        true,
        None,
        None,
        None,
        Some(&shared),
        false,
        Some(&shared),
        None,
        None,
        None,
        CaptureMode::Scan,
        crate::attach::BackendSelection::Auto,
        &|| false,
        &|| false,
        false,
        &mut WriterStdout(&mut stdout),
        &DashboardIo::stdio(),
        None,
    );
    assert_eq!(std::fs::read(&shared).unwrap(), b"existing event log\n");
    assert!(
        result.unwrap_err().to_string().contains("aliases"),
        "same-path report/event destinations must be refused loudly"
    );
    assert!(stdout.is_empty());
}

/// Sol-full F2: a report inside the event rotation namespace
/// (`<live>.<seq>`) would replace a retained rotation at commit.
#[test]
fn primary_output_in_rotation_namespace_is_refused_before_event_creation() {
    let dir = private_tempdir();
    let events = dir.path().join("events.jsonl");
    let report = dir.path().join("events.jsonl.1");
    let mut stdout = Vec::new();
    let result = run_with_terminal_inner(
        InspectScope::Pid(std::process::id()),
        &[],
        &HookRegistry::builtin(),
        true,
        None,
        None,
        None,
        Some(&report),
        false,
        Some(&events),
        None,
        None,
        None,
        CaptureMode::Scan,
        crate::attach::BackendSelection::Auto,
        &|| false,
        &|| false,
        false,
        &mut WriterStdout(&mut stdout),
        &DashboardIo::stdio(),
        None,
    );
    let message = result.unwrap_err().to_string();
    assert!(
        message.contains("rotation"),
        "unexpected rotation-namespace refusal: {message}"
    );
    assert!(!events.exists(), "event stream must not be created");
    assert!(!report.exists(), "report must not be created");
    assert!(stdout.is_empty());
}

/// Sol-full F2: a report hardlinked to the live event file is the same
/// collision under distinct names; the pre-existing stream survives.
#[test]
fn primary_output_hardlink_alias_is_refused_without_truncation() {
    let dir = private_tempdir();
    let events = dir.path().join("events.jsonl");
    let report = dir.path().join("report.json");
    std::fs::write(&events, b"existing event log\n").unwrap();
    std::fs::hard_link(&events, &report).unwrap();
    let mut stdout = Vec::new();
    let result = run_with_terminal_inner(
        InspectScope::Pid(std::process::id()),
        &[],
        &HookRegistry::builtin(),
        true,
        None,
        None,
        None,
        Some(&report),
        false,
        Some(&events),
        None,
        None,
        None,
        CaptureMode::Scan,
        crate::attach::BackendSelection::Auto,
        &|| false,
        &|| false,
        false,
        &mut WriterStdout(&mut stdout),
        &DashboardIo::stdio(),
        None,
    );
    assert_eq!(std::fs::read(&events).unwrap(), b"existing event log\n");
    assert!(
        result.unwrap_err().to_string().contains("aliases"),
        "hardlinked report/event destinations must be refused loudly"
    );
    assert!(stdout.is_empty());
}

/// Sol-full F2 validator twins: normalized spellings and rotation names
/// collide without existing files; unrelated or absent destinations pass
/// and create nothing.
#[test]
fn primary_destination_aliases_reject_collisions_and_keep_unrelated() {
    let dir = private_tempdir();
    let events = dir.path().join("events.jsonl");
    let report = dir.path().join("report.json");
    validate_primary_destinations(Some(&report), Some(&events)).unwrap();
    assert!(!events.exists() && !report.exists());
    validate_primary_destinations(Some(&events), Some(&events)).unwrap_err();
    let dotted = dir.path().join("./events.jsonl");
    validate_primary_destinations(Some(&dotted), Some(&events)).unwrap_err();
    let rotated = dir.path().join("events.jsonl.2");
    validate_primary_destinations(Some(&rotated), Some(&events)).unwrap_err();
    // A non-canonical suffix is outside the rotation namespace.
    let padded = dir.path().join("events.jsonl.02");
    validate_primary_destinations(Some(&padded), Some(&events)).unwrap();
    validate_primary_destinations(None, Some(&events)).unwrap();
    validate_primary_destinations(Some(&report), None).unwrap();
    validate_primary_destinations(None, None).unwrap();
}

#[test]
fn initial_event_failure_remains_fail_fast() {
    let dir = private_tempdir();
    let events = dir.path().join("events.jsonl");
    let report = dir.path().join("report.json");
    std::fs::write(&report, "old report").unwrap();
    let finalized = std::cell::Cell::new(false);
    let fault = event_fault("started", false);
    let attempts = fault.attempts.clone();
    let mut stdout = Vec::new();
    let result = run_with_terminal_inner(
        InspectScope::Pid(std::process::id()),
        &[],
        &HookRegistry::builtin(),
        true,
        None,
        None,
        None,
        Some(&report),
        false,
        Some(&events),
        None,
        None,
        None,
        CaptureMode::Scan,
        crate::attach::BackendSelection::Auto,
        &|| false,
        &|| {
            finalized.set(true);
            false
        },
        false,
        &mut WriterStdout(&mut stdout),
        &DashboardIo::stdio(),
        Some(fault),
    );
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("started append failure")
    );
    assert!(!finalized.get());
    assert!(stdout.is_empty());
    assert_eq!(std::fs::read_to_string(&report).unwrap(), "old report");
    assert_eq!(attempts.borrow().as_slice(), ["started"]);
}

/// A partial final write must disclose the exact local prefix, including
/// when the event sink has independently failed.
#[test]
fn incomplete_stdout_discloses_exact_accepted_bytes() {
    struct Prefix {
        accepted: usize,
        total: usize,
    }
    impl std::io::Write for Prefix {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.accepted == 0 {
                self.total = bytes.len();
                let n = bytes.len().min(7);
                self.accepted = n;
                Ok(n)
            } else {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let view = Presentation::capture(&coordinator, "system", 1, 2, 1);
    let mut out = Prefix {
        accepted: 0,
        total: 0,
    };
    let result = finish_output(
        None,
        &mut EventLogState::new(None),
        &mut StreamState::new(),
        &view,
        true,
        false,
        &mut WriterStdout(&mut out),
        None,
        None,
    );
    assert_eq!(result.exit_code(), 1);
    let total = out.total;
    let mut notices = Vec::new();
    result.notices(None, &mut |s| notices.push(s.to_string()));
    assert!(
        notices.iter().any(|s| s.contains(&format!(
            "accepted 7 of {total} bytes; remaining {} not written",
            total - 7
        ))),
        "missing exact prefix account: {notices:?}"
    );
    assert!(!notices.iter().any(|s| s.contains("stdout complete")));
}

#[test]
fn scan_finalization_captures_after_loop_once() {
    use std::os::fd::AsRawFd;
    struct Recorded<'a> {
        inner: FdStdout<'a>,
        begins: usize,
    }
    impl FinalStdout for Recorded<'_> {
        fn begin_finalization(&mut self) {
            self.begins += 1;
            self.inner.begin_finalization();
        }
        fn write_document(&mut self, bytes: &[u8]) -> StdoutResult {
            assert_eq!(
                self.begins, 1,
                "scan stdout began before/after the wrong boundary"
            );
            self.inner.write_document(bytes)
        }
    }
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut stdout = Recorded {
        inner: FdStdout::new(file.as_raw_fd(), &|| 0),
        begins: 0,
    };
    let code = run_with_writer(
        InspectScope::System,
        &[],
        &HookRegistry::builtin(),
        true,
        Some(1),
        None,
        None,
        None,
        false,
        None,
        None,
        None,
        None,
        CaptureMode::Scan,
        crate::attach::BackendSelection::Auto,
        &|| false,
        &|| false,
        false,
        &mut stdout,
    )
    .unwrap();
    assert_eq!(code, 0);
    assert_eq!(stdout.begins, 1);
    let document: serde_json::Value =
        serde_json::from_slice(&std::fs::read(file.path()).unwrap()).unwrap();
    assert_eq!(document["schema"], DOC_ID);
    assert!(document["observation"].get("lane").is_none());
}
