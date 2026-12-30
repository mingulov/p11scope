
#[test]
fn dashboard_retries_restore_after_output_failure() {
    use std::os::fd::{AsRawFd as _, FromRawFd as _};
    let mut master = -1;
    let mut slave = -1;
    // SAFETY: valid output pointers; defaults create an owned PTY pair.
    assert_eq!(
        unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        },
        0
    );
    // SAFETY: openpty returned two distinct owned descriptors.
    let _master = unsafe { std::fs::File::from_raw_fd(master) };
    let slave = unsafe { std::fs::File::from_raw_fd(slave) };
    // SAFETY: the PTY is owned by this test; only its flow is stopped.
    assert_eq!(unsafe { libc::tcflow(slave.as_raw_fd(), libc::TCOOFF) }, 0);
    struct ResumeThenFail(i32);
    impl std::io::Write for ResumeThenFail {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            // SAFETY: this is the owned PTY, kept live through the run.
            assert_eq!(unsafe { libc::tcflow(self.0, libc::TCOON) }, 0);
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "injected stdout failure",
            ))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let account = std::rc::Rc::new(std::cell::Cell::new(None));
    let dir = private_tempdir();
    let notices = std::fs::File::create(dir.path().join("notices")).unwrap();
    let terminal = DashboardIo {
        output: slave.as_raw_fd(),
        input: None,
        account: Some(account.clone()),
        stderr_fd: notices.as_raw_fd(),
        stderr: StderrRoute::Leave,
    };
    let result = run_with_terminal(
        InspectScope::Pid(std::process::id()),
        &[],
        &HookRegistry::builtin(),
        true,
        None,
        None,
        None,
        None,
        true,
        None,
        None,
        None,
        None,
        CaptureMode::Scan,
        crate::attach::BackendSelection::Auto,
        &|| true,
        &|| false,
        true,
        &mut WriterStdout(&mut ResumeThenFail(slave.as_raw_fd())),
        &terminal,
    );
    let account = account
        .take()
        .expect("output failure skipped dashboard cleanup accounting");
    assert_eq!(result.unwrap(), 1);
    assert!(account.terminal.restore_retried);
    assert!(account.terminal.restored);
    let notices = std::fs::read_to_string(dir.path().join("notices")).unwrap();
    assert!(
        notices.contains("; screen restored; service ticks"),
        "final accounting preceded output/restore: {notices}"
    );
}

/// B2: the observation deadline never panics. A window that
/// overflows the clock degrades to no deadline (the classic wait's
/// `checked_add` shape in `run.rs`); a plain `Instant::now() +
/// window` would panic on `u64::MAX` here.
#[test]
fn an_overflowing_duration_degrades_to_no_deadline_without_panicking() {
    assert_eq!(deadline_for_duration(None), None);
    let end = deadline_for_duration(Some(Duration::from_secs(60)))
        .expect("a bounded window has a deadline");
    assert!(end > Instant::now());
    assert_eq!(
        deadline_for_duration(Some(Duration::from_secs(u64::MAX))),
        None,
        "an overflowing window degrades instead of panicking"
    );
    assert!(unbounded_dashboard_deadline() > Instant::now());
}

/// F4 (review): `inventory --system` outside the agreeing numbering
/// carries a scope-level gap in `gaps[]`, not just the field; an
/// agreeing numbering stages nothing.
#[test]
fn a_mismatched_numbering_is_a_scope_level_gap() {
    use crate::pidns::{ObserverPidNs, PidNumbering, ProcView};
    let mut quiet = coordinator();
    stage_numbering_gap(&mut quiet, &PidNumbering::agreeing());
    quiet.registry_mut().publish();
    assert!(
        render_json(&quiet, "system", 1, 2, 1)["gaps"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    for numbering in [
        PidNumbering {
            observer: ObserverPidNs::Nested,
            proc_view: ProcView::Own,
        },
        PidNumbering {
            observer: ObserverPidNs::Initial,
            proc_view: ProcView::Foreign("/proc/self: gone".into()),
        },
    ] {
        let mut coordinator = coordinator();
        stage_numbering_gap(&mut coordinator, &numbering);
        coordinator.registry_mut().publish();
        let document = render_json(&coordinator, "system", 1, 2, 1);
        let gaps = document["gaps"].as_array().unwrap();
        assert_eq!(gaps.len(), 1, "{document}");
        assert_eq!(gaps[0]["subject"], "pid namespace");
        assert_eq!(gaps[0]["caller"], serde_json::Value::Null);
        assert!(
            gaps[0]["reason"]
                .as_str()
                .unwrap()
                .contains("pid_namespace")
        );
    }
}

/// DR-RETRO-PIDNS-1 (review P4) and PIDNS-2 (review 5): the library
/// itself refuses a mismatched `inventory --pid` before anything is
/// scanned, and `inventory --system` publishes the numbering gap from
/// the observer's real `numbering()`, not a fixture.
#[test]
fn a_nested_observer_refuses_inventory_pid_and_gaps_inventory_system() {
    use crate::pidns::test_seam::{nested, with_numbering};
    let hooks = HookRegistry::builtin();
    let run = |scope: InspectScope, out: &mut Vec<u8>| {
        run_with_writer(
            scope,
            &[],
            &hooks,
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
            crate::cli::CaptureMode::Scan,
            crate::attach::BackendSelection::Auto,
            &|| false,
            &|| false,
            false,
            &mut WriterStdout(out),
        )
    };
    let mut out = Vec::new();
    let pid = std::process::id();
    let error = with_numbering(nested(), || run(InspectScope::Pid(pid), &mut out)).unwrap_err();
    assert!(error.is::<crate::pidns::NumberingMismatch>(), "{error:#}");
    assert!(
        format!("{error:#}").starts_with(&format!(
            "pid-namespace-mismatch: refusing inventory --pid {pid}:"
        )),
        "{error:#}"
    );
    assert!(out.is_empty(), "a refused inventory printed a document");

    let gap_subjects = |out: &[u8]| -> Vec<String> {
        let document: serde_json::Value = serde_json::from_slice(out).unwrap();
        document["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|gap| gap["subject"].as_str().unwrap_or_default().to_string())
            .collect()
    };
    let mut out = Vec::new();
    with_numbering(nested(), || run(InspectScope::System, &mut out)).unwrap();
    assert!(
        gap_subjects(&out)
            .iter()
            .any(|subject| subject == "pid namespace"),
        "{}",
        String::from_utf8_lossy(&out)
    );
    let mut out = Vec::new();
    with_numbering(crate::pidns::PidNumbering::agreeing(), || {
        run(InspectScope::System, &mut out)
    })
    .unwrap();
    assert!(
        !gap_subjects(&out)
            .iter()
            .any(|subject| subject == "pid namespace"),
        "an agreeing observer staged a numbering gap"
    );
}

#[test]
fn json_document_carries_the_exact_schema_id_and_clock_basis() {
    let mut coordinator = coordinator();
    let pid = std::process::id();
    let caller = coordinator
        .adapter_mut()
        .admit(pid, ImageAuthority::ScanPinned, 100)
        .unwrap();
    let key = ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 11), Some("sha0011".into()));
    coordinator.registry_mut().note_mapping(
        caller,
        pid,
        ModuleInfo {
            path: "/lib/a.so".into(),
            key: key.clone(),
            double_loaded: false,
            build_id: None,
            identity_source: Some("mountinfo".into()),
            admission: AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(2),
            admission_reasons: Vec::new(),
        },
        100,
    );
    coordinator.commit_batch(false).unwrap();
    let document = render_json(&coordinator, "pid:7", 90, 120, 1);
    assert_eq!(document["schema"], "p11scope/inventory/v1");
    assert_eq!(document["scope"], "pid:7");
    assert_eq!(document["clock"]["basis"], "CLOCK_MONOTONIC");
    assert_eq!(document["clock"]["unit"], "ns");
    assert_eq!(document["observation"]["passes"], 1);
    assert_eq!(document["observation"]["usage_feed"], false);
    assert_eq!(document["callers"].as_array().unwrap().len(), 1);
    assert_eq!(document["callers"][0]["id"], caller.label());
    assert_eq!(document["callers"][0]["image"]["authority"], "scan_pinned");
    assert_eq!(document["modules"].as_array().unwrap().len(), 1);
    assert_eq!(document["modules"][0]["paths"][0], "/lib/a.so");
    assert_eq!(
        document["edges"][0]["entries"]["observation"],
        "unknown (usage observation unavailable)"
    );
    assert_eq!(document["edges"][0]["entries"]["count"], 0);
    // Mappings are never reported as observed calls.
    assert!(document["edges"][0]["entries"]["last_seen_ns"].is_null());
    // The scan lane binds no native witness (Task 6 C4).
    assert_eq!(
        document["observation"]["native_witnesses"],
        serde_json::json!({
            "rows": 0, "bound": 0, "unbound": 0, "pending": 0, "integrity": 0,
            "unbound_reasons": {},
            "placement": {"edge": 0, "module": 0, "ambiguous": 0, "unresolved": 0},
            "unbound_images": 0, "unbound_images_saturated": false,
            "identity_unavailable": 0, "identity_budget_exhausted": false,
        })
    );
    assert!(document["modules"][0]["unbound_use"].is_null());
    assert!(document["budgets"]["native_preadmission"].is_null());
    // An unbound witness renders as module-level use with its reason,
    // and the census renders the unbound ratio's inputs.
    coordinator.registry_mut().note_unbound_witness_with_image(vec![key], 110, crate::discovery::native_binding::UnboundReason::BeforeAdmission, 0, None);
    let mut census = crate::discovery::native_binding::BindingCensus {
        rows: 3,
        bound: 1,
        pending: 1,
        ..Default::default()
    };
    census.unbound.insert(
        crate::discovery::native_binding::UnboundReason::BeforeAdmission,
        1,
    );
    coordinator.registry_mut().note_witness_census(census);
    coordinator.commit_batch(false).unwrap();
    let document = render_json(&coordinator, "pid:7", 90, 130, 2);
    assert_eq!(
        document["modules"][0]["unbound_use"],
        serde_json::json!({"first_ns": 110, "rows": 1, "reasons": {"before_admission": 1}, "entries": 0, "images": 0, "images_saturated": false, "pids": [], "pids_dropped": 0, "executables": []})
    );
    assert_eq!(
        document["observation"]["native_witnesses"],
        serde_json::json!({
            "rows": 3, "bound": 1, "unbound": 1, "pending": 1, "integrity": 0,
            "unbound_reasons": {"before_admission": 1},
            "placement": {"edge": 0, "module": 1, "ambiguous": 0, "unresolved": 0},
            "unbound_images": 0, "unbound_images_saturated": false,
            "identity_unavailable": 0, "identity_budget_exhausted": false,
        })
    );
    assert!(
        document["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|gap| gap["subject"] == "used by an unidentified caller image"),
        "{}",
        document["gaps"]
    );
}

#[test]
fn json_unbound_use_carries_folded_entry_counts() {
    let mut coordinator = coordinator();
    let pid = std::process::id();
    let caller = coordinator
        .adapter_mut()
        .admit(pid, ImageAuthority::ScanPinned, 100)
        .unwrap();
    let key = ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 11), Some("sha0011".into()));
    coordinator.registry_mut().note_mapping(
        caller,
        pid,
        ModuleInfo {
            path: "/lib/a.so".into(),
            key: key.clone(),
            double_loaded: false,
            build_id: None,
            identity_source: Some("mountinfo".into()),
            admission: AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(2),
            admission_reasons: Vec::new(),
        },
        100,
    );
    // A short-lived image used the module 744 times and exited before
    // any poll could bind it; the row stays unbound (no_live_caller).
    coordinator.registry_mut().note_unbound_witness_with_image(vec![key], 110, crate::discovery::native_binding::UnboundReason::NoLiveCaller, 744, None);
    coordinator.commit_batch(false).unwrap();
    let document = render_json(&coordinator, "pid:7", 90, 130, 2);
    assert_eq!(
        document["modules"][0]["unbound_use"]["entries"], 744,
        "unbound entry counts fold to the module: {}",
        document["modules"][0]["unbound_use"]
    );
}

#[test]
fn text_module_detail_states_unbound_entry_lower_bound() {
    let mut coordinator = coordinator();
    let pid = std::process::id();
    let caller = coordinator
        .adapter_mut()
        .admit(pid, ImageAuthority::ScanPinned, 100)
        .unwrap();
    let key = ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 11), Some("sha0011".into()));
    coordinator.registry_mut().note_mapping(
        caller,
        pid,
        ModuleInfo {
            path: "/lib/a.so".into(),
            key: key.clone(),
            double_loaded: false,
            build_id: None,
            identity_source: Some("mountinfo".into()),
            admission: AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(2),
            admission_reasons: Vec::new(),
        },
        100,
    );
    // Same short-lived unbound row as the JSON twin above.
    coordinator.registry_mut().note_unbound_witness_with_image(vec![key], 110, crate::discovery::native_binding::UnboundReason::NoLiveCaller, 744, None);
    coordinator.commit_batch(false).unwrap();
    // The module-detail statement lives in verbose Details; the concise
    // summary states the same bound as unattributed-use calls (pinned by
    // the singular/plural summary twins).
    let text = render_text_with_verbosity(
        &coordinator,
        "pid:7",
        90,
        130,
        2,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(
        text.contains("unidentified use: at least 744 entries observed\n"),
        "module detail states the unbound lower bound:\n{text}"
    );
}

#[test]
fn text_module_detail_omits_unidentified_use_for_identified_caller_rows() {
    use crate::discovery::caller_registry::tests::ScriptedSource;
    let source = ScriptedSource::default();
    source.spawn(7, 500);
    source.spawn(8, 600);
    let mut coordinator = InventoryCoordinator::new(
        Scope::System,
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        source,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    let bound = coordinator
        .adapter_mut()
        .admit(7, ImageAuthority::ScanPinned, 100)
        .unwrap();
    let mapped = coordinator
        .adapter_mut()
        .admit(8, ImageAuthority::ScanPinned, 100)
        .unwrap();
    let key = ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 11), Some("sha0011".into()));
    // The module registers through the mapped caller only, so the
    // bound caller's witness row has no mapping edge to it: its
    // caller is identified and the gap names it.
    coordinator.registry_mut().note_mapping(
        mapped,
        8,
        ModuleInfo {
            path: "/lib/a.so".into(),
            key: key.clone(),
            double_loaded: false,
            build_id: None,
            identity_source: Some("mountinfo".into()),
            admission: AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(2),
            admission_reasons: Vec::new(),
        },
        100,
    );
    // A retired caller gets no row from its use, so it stays at the module.
    coordinator
        .registry_mut()
        .retire_caller(bound, "caller retired".into(), 105);
    coordinator
        .registry_mut()
        .note_bound_witness(bound, vec![key], 110);
    coordinator.commit_batch(false).unwrap();
    let document = render_json(&coordinator, "pid:7", 90, 130, 2);
    assert_eq!(
        document["modules"][0]["unbound_use"]["reasons"],
        serde_json::json!({"no_mapping_edge": 1}),
        "identified-caller row recorded: {}",
        document["modules"][0]["unbound_use"]
    );
    assert_eq!(document["modules"][0]["unbound_use"]["entries"], 0);
    let text = render_text_with_verbosity(
        &coordinator,
        "pid:7",
        90,
        130,
        2,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(text.contains("/lib/a.so"), "module detail renders:\n{text}");
    assert!(
        !text.contains("unidentified use"),
        "identified-caller rows are not unidentified use:\n{text}"
    );
}

#[test]
fn text_module_detail_omits_unidentified_use_for_a_zero_entry_bound() {
    let mut coordinator = coordinator();
    let pid = std::process::id();
    let caller = coordinator
        .adapter_mut()
        .admit(pid, ImageAuthority::ScanPinned, 100)
        .unwrap();
    let key = ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 11), Some("sha0011".into()));
    coordinator.registry_mut().note_mapping(
        caller,
        pid,
        ModuleInfo {
            path: "/lib/a.so".into(),
            key: key.clone(),
            double_loaded: false,
            build_id: None,
            identity_source: Some("mountinfo".into()),
            admission: AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(2),
            admission_reasons: Vec::new(),
        },
        100,
    );
    // An unbound row that held no entries at drop: the record exists
    // but its lower bound carries no information.
    coordinator.registry_mut().note_unbound_witness_with_image(vec![key], 110, crate::discovery::native_binding::UnboundReason::NoLiveCaller, 0, None);
    coordinator.commit_batch(false).unwrap();
    let document = render_json(&coordinator, "pid:7", 90, 130, 2);
    assert_eq!(
        document["modules"][0]["unbound_use"]["reasons"],
        serde_json::json!({"no_live_caller": 1}),
        "unbound row recorded: {}",
        document["modules"][0]["unbound_use"]
    );
    let text = render_text(&coordinator, "pid:7", 90, 130, 2);
    assert!(
        !text.contains("unidentified use"),
        "a zero lower bound states nothing:\n{text}"
    );
}

#[test]
fn text_summary_states_unattributed_use_totals() {
    let mut coordinator = coordinator();
    let pid = std::process::id();
    let caller = coordinator
        .adapter_mut()
        .admit(pid, ImageAuthority::ScanPinned, 100)
        .unwrap();
    for (ino, sha, path) in [
        (11u64, "sha0011", "/lib/a.so"),
        (12u64, "sha0012", "/lib/b.so"),
    ] {
        let key = ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(8, 1, ino), Some(sha.into()));
        coordinator.registry_mut().note_mapping(
            caller,
            pid,
            ModuleInfo {
                path: path.into(),
                key: key.clone(),
                double_loaded: false,
                build_id: None,
                identity_source: Some("mountinfo".into()),
                admission: AdmissionState::Admitted,
                admission_class: Some("exact".into()),
                admission_endpoints: Some(2),
                admission_reasons: Vec::new(),
            },
            100,
        );
    }
    let key_a = ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 11), Some("sha0011".into()));
    let key_b = ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 12), Some("sha0012".into()));
    coordinator.registry_mut().note_unbound_witness_with_image(vec![key_a], 110, crate::discovery::native_binding::UnboundReason::NoLiveCaller, 744, None);
    coordinator.registry_mut().note_unbound_witness_with_image(vec![key_b.clone()], 111, crate::discovery::native_binding::UnboundReason::NoLiveCaller, 100, None);
    coordinator.registry_mut().note_unbound_witness_with_image(vec![key_b], 112, crate::discovery::native_binding::UnboundReason::BeforeAdmission, 56, None);
    coordinator.commit_batch(false).unwrap();
    let text = render_text_with_verbosity(
        &coordinator,
        "pid:7",
        90,
        130,
        2,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(text.contains("/lib/a.so"), "both modules render:\n{text}");
    assert!(text.contains("/lib/b.so"), "both modules render:\n{text}");
    let line = "unattributed use: at least 900 calls in 3 witness rows never bound to a caller";
    assert!(text.contains(line), "summary states the totals:\n{text}");
    let lines: Vec<_> = text.lines().collect();
    let coverage = lines
        .iter()
        .position(|candidate| candidate.starts_with("coverage:"))
        .expect("coverage line renders");
    let summary = lines
        .iter()
        .position(|candidate| candidate.contains("unattributed use:"))
        .expect("summary line renders");
    let details = lines
        .iter()
        .position(|candidate| candidate.starts_with("Details:"))
        .expect("details tail renders");
    assert!(
        coverage < summary && summary < details,
        "the hint sits in the summary head, ahead of the edge list:\n{text}"
    );
}

#[test]
fn text_summary_states_a_single_unattributed_row_in_singular() {
    let mut coordinator = coordinator();
    let pid = std::process::id();
    let caller = coordinator
        .adapter_mut()
        .admit(pid, ImageAuthority::ScanPinned, 100)
        .unwrap();
    let key = ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 11), Some("sha0011".into()));
    coordinator.registry_mut().note_mapping(
        caller,
        pid,
        ModuleInfo {
            path: "/lib/a.so".into(),
            key: key.clone(),
            double_loaded: false,
            build_id: None,
            identity_source: Some("mountinfo".into()),
            admission: AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(2),
            admission_reasons: Vec::new(),
        },
        100,
    );
    coordinator.registry_mut().note_unbound_witness_with_image(vec![key], 110, crate::discovery::native_binding::UnboundReason::NoLiveCaller, 744, None);
    coordinator.commit_batch(false).unwrap();
    let text = render_text(&coordinator, "pid:7", 90, 130, 2);
    assert!(
        text.contains("unattributed use: at least 744 calls in 1 witness row never bound"),
        "singular row renders:\n{text}"
    );
}

#[test]
fn text_summary_omits_unattributed_use_for_a_zero_entry_bound() {
    let mut coordinator = coordinator();
    let pid = std::process::id();
    let caller = coordinator
        .adapter_mut()
        .admit(pid, ImageAuthority::ScanPinned, 100)
        .unwrap();
    let key = ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 11), Some("sha0011".into()));
    coordinator.registry_mut().note_mapping(
        caller,
        pid,
        ModuleInfo {
            path: "/lib/a.so".into(),
            key: key.clone(),
            double_loaded: false,
            build_id: None,
            identity_source: Some("mountinfo".into()),
            admission: AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(2),
            admission_reasons: Vec::new(),
        },
        100,
    );
    coordinator.registry_mut().note_unbound_witness_with_image(vec![key], 110, crate::discovery::native_binding::UnboundReason::NoLiveCaller, 0, None);
    coordinator.commit_batch(false).unwrap();
    let document = render_json(&coordinator, "pid:7", 90, 130, 2);
    assert_eq!(
        document["modules"][0]["unbound_use"]["rows"], 1,
        "unbound row recorded: {}",
        document["modules"][0]["unbound_use"]
    );
    let text = render_text(&coordinator, "pid:7", 90, 130, 2);
    assert!(
        !text.contains("unattributed use:"),
        "a zero lower bound states nothing:\n{text}"
    );
}

#[test]
fn text_summary_omits_unattributed_use_for_identified_caller_rows() {
    use crate::discovery::caller_registry::tests::ScriptedSource;
    let source = ScriptedSource::default();
    source.spawn(7, 500);
    source.spawn(8, 600);
    let mut coordinator = InventoryCoordinator::new(
        Scope::System,
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        source,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    let bound = coordinator
        .adapter_mut()
        .admit(7, ImageAuthority::ScanPinned, 100)
        .unwrap();
    let mapped = coordinator
        .adapter_mut()
        .admit(8, ImageAuthority::ScanPinned, 100)
        .unwrap();
    let key = ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 11), Some("sha0011".into()));
    coordinator.registry_mut().note_mapping(
        mapped,
        8,
        ModuleInfo {
            path: "/lib/a.so".into(),
            key: key.clone(),
            double_loaded: false,
            build_id: None,
            identity_source: Some("mountinfo".into()),
            admission: AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(2),
            admission_reasons: Vec::new(),
        },
        100,
    );
    // A retired caller gets no row from its use, so it stays at the module.
    coordinator
        .registry_mut()
        .retire_caller(bound, "caller retired".into(), 105);
    coordinator
        .registry_mut()
        .note_bound_witness(bound, vec![key], 110);
    coordinator.commit_batch(false).unwrap();
    let document = render_json(&coordinator, "pid:7", 90, 130, 2);
    assert_eq!(
        document["modules"][0]["unbound_use"]["reasons"],
        serde_json::json!({"no_mapping_edge": 1}),
        "identified-caller row recorded: {}",
        document["modules"][0]["unbound_use"]
    );
    let text = render_text(&coordinator, "pid:7", 90, 130, 2);
    assert!(
        !text.contains("unattributed use:"),
        "identified-caller rows are attributed, never unattributed:\n{text}"
    );
}

#[test]
fn the_stop_line_reads_as_one_sentence() {
    let line = stop_line(&lane_summary(
        crate::inventory_capture::Retirement::Unsettled("budget passed".into()),
    ));
    assert_eq!(
        line,
        format!(
            "p11scope: native capture stopped after 2 passes: 4 endpoints attached \
                 (per-offset links), 0 failed; retirement unsettled: budget passed; settlement {}",
            crate::inventory_capture::SETTLEMENT
        )
    );
    assert!(!line.contains("  "), "{line}");
}

#[test]
fn the_stop_line_names_an_unproven_info_teardown() {
    let cleanup = crate::attach::capture::CleanupSummary {
        attempted: 4,
        closed: 4,
        info_teardown_unproven: true,
        info_scrub_error: Some("scrub refused: links retained".into()),
        ..Default::default()
    };
    let line = stop_line(&lane_summary(crate::inventory_capture::Retirement::Closed(
        cleanup,
    )));
    assert!(
        line.contains("info teardown unproven"),
        "the stop line names the unproven teardown: {line}"
    );
    assert!(
        line.contains("scrub refused: links retained"),
        "the stop line carries the concrete refusal: {line}"
    );
    assert!(!line.contains("  "), "{line}");
}

fn lane_summary(retirement: crate::inventory_capture::Retirement) -> LaneSummary {
    LaneSummary {
        backend: crate::attach::AttachWay::singles(),
        retirement,
        passes: 2,
        attached: 4,
        failed: 0,
        lifecycle: crate::inventory_capture::LifecycleTally {
            records: 40,
            ring_loss: 3,
            malformed: 0,
            failed_quanta: 0,
            recovery_rescans: 1,
        },
        lifecycle_high_water_bytes: None,
        removal: std::time::Duration::ZERO,
    }
}

#[test]
fn the_end_of_the_counting_is_told_only_when_the_removal_took_longer_than_a_second() {
    let mut summary = lane_summary(crate::inventory_capture::Retirement::Unsettled("".into()));
    summary.removal = std::time::Duration::from_millis(900);
    assert_eq!(counting_end_line(&summary), None);
    summary.removal = std::time::Duration::from_millis(4_700);
    let line = counting_end_line(&summary).unwrap();
    assert!(line.contains("until 4.7 s before this point"), "{line}");
}
