#[test]
fn pid_inspect_unchanged_executable_is_named() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    let (json, text) = staged_diagnosis(&mut ImageStage::new(), |_| {}, |_| {});
    assert_eq!(json["application_status"], "observed");
    assert_eq!(json["application"]["path"], "/opt/alpha/python3");
    assert_eq!(json["application"]["start_time"], 101);
    assert!(text.starts_with("python3 (PID 4242)"), "{text}");
    assert!(text.contains("/opt/alpha/python3"));
}
#[test]
fn inspect_mapping_is_not_usage() {
    let (json, text) = staged_diagnosis(&mut ImageStage::new(), |_| {}, |_| {});
    assert!(
        text.contains("activity was not captured by inspect"),
        "{text}"
    );
    assert!(json.get("calls").is_none());
    assert!(json["modules"][0].get("entries_observed").is_none());
    assert_eq!(json["modules"][0]["tables"][0]["entries"], 1);
}
#[test]
fn pid_inspect_os_reader_names_the_owned_process() {
    // Parallel libtest threads can remap this test process while /proc
    // streams its maps. The stopped owned child has a stable image/maps.
    let child =
        crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
    let pid = child.id();
    let mut bytes = Vec::new();
    run_with_writer(pid, &[], &[], &HookRegistry::builtin(), true, &mut bytes).unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let expected = std::fs::read_link(format!("/proc/{pid}/exe"))
        .unwrap()
        .to_string_lossy()
        .into_owned();
    assert_eq!(json["application_status"], "observed");
    assert_eq!(json["application"]["path"], expected);
    assert_eq!(
        json["application"]["start_time"],
        crate::process::process_start_time(pid).unwrap()
    );
}

#[test]
fn pid_inspect_initial_exe_unreadable_is_never_repaired() {
    let mut state = ImageStage::new();
    state.image = None;
    let (json, text) =
        staged_diagnosis(&mut state, |s| s.image = ImageStage::new().image, |_| {});
    assert!(json["application"].is_null());
    assert_eq!(json["application_status"], "unavailable");
    assert!(text.starts_with("Unknown executable (PID 4242)"));
}
#[test]
fn pid_inspect_unavailable_memory_preserves_named_mapping() {
    let mut state = ImageStage::new();
    let result = scan_and_pin_application_with(
        &mut state,
        |s| crate::process::Life::for_test(s.alive),
        |_| {
            Ok(ScanOutcome::Unavailable {
                reason: "ptrace",
                modules: sample().modules().to_vec(),
                skipped: Vec::new(),
            })
        },
        |_, _| Ok((PinnedObjects::empty(), Vec::new())),
    );
    let mut bytes = Vec::new();
    assert_eq!(
        emit_application_diagnosis(4242, true, &mut bytes, result, &[], &[]).unwrap(),
        0
    );
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["scan"]["status"], "unavailable");
    assert_eq!(json["application_status"], "observed");
    assert_eq!(json["application"]["path"], "/opt/alpha/python3");
    assert_eq!(json["modules"].as_array().unwrap().len(), 1);
}
#[test]
fn pid_inspect_same_path_distinct_provider_inodes_remain_separate() {
    let mut state = ImageStage::new();
    let mut outcome = sample();
    if let ScanOutcome::Scanned { modules, .. } = &mut outcome {
        let mut second = modules[0].clone();
        second.key = key(22);
        modules.push(second);
    }
    let result = scan_and_pin_application_with(
        &mut state,
        |s| crate::process::Life::for_test(s.alive),
        |_| Ok(outcome),
        |_, _| Ok((PinnedObjects::empty(), Vec::new())),
    );
    let mut bytes = Vec::new();
    assert_eq!(
        emit_application_diagnosis(4242, true, &mut bytes, result, &[], &[]).unwrap(),
        0
    );
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["application_status"], "observed");
    assert_eq!(json["modules"].as_array().unwrap().len(), 2);
    assert_eq!(json["modules"][0]["inode"], 11);
    assert_eq!(json["modules"][1]["inode"], 22);
    assert_eq!(json["modules"][0]["path"], json["modules"][1]["path"]);
}

#[test]
fn pid_inspect_final_mapping_failure_with_stable_exe_withholds_identity() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
    for read_failure in [false, true] {
        let mut context = (
            ProcessViewImageReader::new(&view),
            CaptureWorkBudget::default(),
        );
        let (outcome, (pins, skips), application) = scan_and_pin_application_with(
            &mut context,
            |context| context.0.view().life(),
            |context| {
                Ok(crate::discovery::scan::final_maps_refusal_for_test(
                    context.0.view(),
                    &mut context.1,
                    read_failure,
                ))
            },
            |context, outcome| {
                pin_scanned_view_objects(context.0.view(), outcome.modules(), &mut context.1)
            },
        )
        .unwrap();
        assert!(view.still_the_same());
        assert!(outcome.modules().is_empty());
        assert!(
            outcome
                .skipped()
                .iter()
                .any(|gap| gap.reason.contains("final mapping validation unavailable"))
        );
        let mut json = Vec::new();
        let mut text = Vec::new();
        assert_eq!(
            emit_application_diagnosis(
                view.pid(),
                true,
                &mut json,
                Ok((
                    outcome.clone(),
                    (PinnedObjects::empty(), skips.clone()),
                    application.clone(),
                )),
                &[],
                &[]
            )
            .unwrap(),
            0
        );
        assert_eq!(
            emit_application_diagnosis(
                view.pid(),
                false,
                &mut text,
                Ok((outcome, (pins, skips), application)),
                &[],
                &[]
            )
            .unwrap(),
            0
        );
        let json: serde_json::Value = serde_json::from_slice(&json).unwrap();
        let text = String::from_utf8(text).unwrap();
        assert_eq!(json["application_status"], "not_examined");
        assert!(json["application"].is_null());
        assert!(text.starts_with(&format!("Unknown executable (PID {})", view.pid())));
        assert!(text.contains("final mapping validation unavailable"));
    }
}

#[test]
fn pid_inspect_completed_empty_scans_retain_observed_identity() {
    let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
    for outcome in [
        ScanOutcome::Scanned {
            modules: Vec::new(),
            skipped: Vec::new(),
            scan_ms: 0,
        },
        ScanOutcome::Unavailable {
            reason: "ptrace",
            modules: Vec::new(),
            skipped: Vec::new(),
        },
    ] {
        let mut context = (
            ProcessViewImageReader::new(&view),
            CaptureWorkBudget::default(),
        );
        let (_, _, application) = scan_and_pin_application_with(
            &mut context,
            |context| context.0.view().life(),
            |_| Ok(outcome),
            |context, outcome| {
                pin_scanned_view_objects(context.0.view(), outcome.modules(), &mut context.1)
            },
        )
        .unwrap();
        let json = application_json(&application);
        assert_eq!(json["application_status"], "observed");
        assert_eq!(
            json["application"]["path"],
            crate::discovery::caller_registry::read_exe_identity(view.pid())
                .unwrap()
                .path
                .unwrap()
        );
    }
}

/// CLI-1: concise pid-inspect keeps the header, one line per
/// provider, folded skips, a coverage line and the `-v` hint.
#[test]
fn concise_pid_inspect_keeps_providers_coverage_and_hint() {
    let ScanOutcome::Scanned {
        modules, scan_ms, ..
    } = sample()
    else {
        panic!("sample is a completed scan");
    };
    let outcome = ScanOutcome::Scanned {
        modules,
        skipped: vec![
            Skipped {
                subject: "object A".into(),
                reason: "gone".into(),
            },
            Skipped {
                subject: "object B".into(),
                reason: "gone".into(),
            },
        ],
        scan_ms,
    };
    let out = render_text_with_verbosity(
        4242,
        &outcome,
        &PinnedObjects::empty(),
        crate::cli::TextVerbosity::Concise,
    );
    assert!(out.contains("1 provider file mapped"), "{out}");
    assert!(out.contains("/usr/lib/softhsm/libsofthsm2.so"), "{out}");
    assert!(out.contains("coverage: partial"), "{out}");
    assert!(!out.contains("identity   sha256"), "{out}");
    assert!(!out.contains("interface  ["), "{out}");
    assert!(!out.contains("skipped: object A"), "{out}");
    assert!(
        out.contains("skipped: 2 items could not be read - gone (--json lists each)"),
        "{out}"
    );
    assert!(out.contains(crate::cli::VERBOSE_HINT), "{out}");
}

/// CLI-1: pid-inspect skip groups use the singular for a count of
/// one (two skips, two reasons, two "1 item" lines).
#[test]
fn concise_pid_inspect_skip_groups_use_singular_for_one() {
    let ScanOutcome::Scanned {
        modules, scan_ms, ..
    } = sample()
    else {
        panic!("sample is a completed scan");
    };
    let outcome = ScanOutcome::Scanned {
        modules,
        skipped: vec![
            Skipped {
                subject: "object A".into(),
                reason: "gone".into(),
            },
            Skipped {
                subject: "object B".into(),
                reason: "moved".into(),
            },
        ],
        scan_ms,
    };
    let out = render_text_with_verbosity(
        4242,
        &outcome,
        &PinnedObjects::empty(),
        crate::cli::TextVerbosity::Concise,
    );
    assert!(
        out.contains("skipped: 1 item could not be read - gone (--json lists each)"),
        "{out}"
    );
    assert!(
        out.contains("skipped: 1 item could not be read - moved (--json lists each)"),
        "{out}"
    );
    assert!(!out.contains("1 items"), "{out}");
}

/// CLI-1: verbose pid-inspect keeps the full per-table listing.
#[test]
fn verbose_pid_inspect_keeps_full_per_table_detail() {
    let out = render_text_with_verbosity(
        4242,
        &sample(),
        &PinnedObjects::empty(),
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(out.contains("identity   sha256"), "{out}");
    assert!(out.contains("table      2.40"), "{out}");
    assert!(out.contains("interface  ["), "{out}");
    assert!(out.contains("coverage: complete"), "{out}");
    assert!(!out.contains(crate::cli::VERBOSE_HINT), "{out}");
}

/// CLI-1: quiet pid-inspect is the header and coverage only.
#[test]
fn quiet_pid_inspect_keeps_header_and_coverage_only() {
    let out = render_text_with_verbosity(
        4242,
        &sample(),
        &PinnedObjects::empty(),
        crate::cli::TextVerbosity::Quiet,
    );
    assert!(out.contains("1 provider file mapped"), "{out}");
    assert!(out.contains("coverage: complete"), "{out}");
    assert!(!out.contains("/usr/lib/softhsm/libsofthsm2.so"), "{out}");
    assert!(!out.contains(crate::cli::VERBOSE_HINT), "{out}");
}

/// F6: concise and verbose agree on function counts (NULL slots are
/// evidence, not functions, and `entries` already excludes them —
/// see `ScannedTable` docs). Both report 1 function for the sample
/// (1 entry + 1 NULL), with the NULL still annotated in verbose.
#[test]
fn pid_inspect_concise_and_verbose_agree_on_function_counts() {
    let outcome = sample();
    let concise = render_text_with_verbosity(
        4242,
        &outcome,
        &PinnedObjects::empty(),
        crate::cli::TextVerbosity::Concise,
    );
    let verbose = render_text_with_verbosity(
        4242,
        &outcome,
        &PinnedObjects::empty(),
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(
        concise.contains("1 function (1 table)"),
        "concise undercounts NULLs twice: {concise}"
    );
    assert!(!concise.contains("0 functions"), "{concise}");
    assert!(verbose.contains("1 function (fully walked)"), "{verbose}");
    assert!(
        verbose.contains("(NULL: C_GetFunctionStatus)"),
        "NULL annotation kept: {verbose}"
    );
}

/// Item 30: concise shows the executable path but not the image
/// identity line; quiet shows neither; verbose shows both.
#[test]
fn concise_and_quiet_hide_image_identity_line() {
    let application = InspectApplicationResult::Observed(
        crate::inspect_identity::validated_for_test("/bin/tool", 47, 9134),
    );
    for (verbosity, want_exe, want_image) in [
        (crate::cli::TextVerbosity::Concise, true, false),
        (crate::cli::TextVerbosity::Quiet, false, false),
        (crate::cli::TextVerbosity::Verbose, true, true),
    ] {
        let out = render_text_with_application(
            4242,
            &sample(),
            &PinnedObjects::empty(),
            &application,
            &[],
            &[],
            verbosity,
        );
        assert_eq!(
            out.contains("executable  /bin/tool"),
            want_exe,
            "{verbosity:?}: {out}"
        );
        assert_eq!(
            out.contains("image       dev"),
            want_image,
            "{verbosity:?}: {out}"
        );
        assert_eq!(
            out.contains("start-time"),
            want_image,
            "{verbosity:?}: {out}"
        );
    }
}

/// Item 30: concise states an unreadable-memory cause once, in the
/// coverage line; verbose keeps the paragraph, the mem skip and
/// coverage.
#[test]
fn concise_unavailable_states_cause_once_in_coverage() {
    let outcome = ScanOutcome::Unavailable {
        reason: "ptrace",
        modules: vec![],
        skipped: vec![Skipped {
            subject: "/proc/4242/mem".into(),
            reason: "Permission denied (os error 13)".into(),
        }],
    };
    let concise = render_text_with_verbosity(
        4242,
        &outcome,
        &PinnedObjects::empty(),
        crate::cli::TextVerbosity::Concise,
    );
    assert!(
        concise.contains(
            "coverage: partial - cannot read process memory (it needs CAP_SYS_PTRACE); \
                 providers listed from its memory map only"
        ),
        "{concise}"
    );
    assert!(!concise.contains("table scan unavailable"), "{concise}");
    assert!(!concise.contains("skipped: /proc/4242/mem"), "{concise}");
    let verbose = render_text_with_verbosity(
        4242,
        &outcome,
        &PinnedObjects::empty(),
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(verbose.contains("table scan unavailable"), "{verbose}");
    assert!(verbose.contains("skipped: /proc/4242/mem"), "{verbose}");
    assert!(verbose.contains("coverage: partial"), "{verbose}");
}

/// Item 30: a module with no walked tables reads as unscanned, not as
/// having no functions.
#[test]
fn concise_module_without_tables_reads_unscanned() {
    let outcome = ScanOutcome::Unavailable {
        reason: "ptrace",
        modules: vec![ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: crate::process::ProcessViewId::for_test(0),
            mount_namespace: crate::process::MountNamespaceId {
                device: 1,
                inode: 1,
            },
            key: key(11),
            path: "/usr/lib/softhsm/libsofthsm2.so".into(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: None,
            exports: vec!["C_GetFunctionList".into()],
            tables: vec![],
            interfaces: vec![],
        }],
        skipped: vec![],
    };
    let concise = render_text_with_verbosity(
        4242,
        &outcome,
        &PinnedObjects::empty(),
        crate::cli::TextVerbosity::Concise,
    );
    assert!(!concise.contains("0 functions (0 tables)"), "{concise}");
    assert!(concise.contains("not deep-scanned"), "{concise}");
}

/// F6: a `known_prefix` walk (newer functions unknown) downgrades
/// coverage to partial, even with no skips.
/// An interface name with a non-ASCII letter prints as it is,
/// like every other text view — never as escape codes.
#[test]
fn interface_line_prints_non_ascii_names_as_they_are() {
    let interface = crate::discovery::scan::ScannedInterface {
        index: 0,
        name_class: "exact_standard",
        name_lossy: Some("PKCS Paiement Sécurisé".into()),
        name_private: None,
        flags: 0,
        table: Some(0),
    };
    let line = interface_line(&interface, Some((2, 40)));
    assert!(
        line.contains("PKCS Paiement Sécurisé"),
        "non-ASCII names print as themselves: {line}"
    );
    assert!(!line.contains("\\u{"), "{line}");
}

#[test]
fn pid_inspect_partial_walk_downgrades_coverage_to_partial() {
    let mut outcome = sample();
    let ScanOutcome::Scanned { modules, .. } = &mut outcome else {
        panic!("sample is a completed scan");
    };
    modules[0].tables[0].walk = "known_prefix";
    for verbosity in [
        crate::cli::TextVerbosity::Concise,
        crate::cli::TextVerbosity::Verbose,
        crate::cli::TextVerbosity::Quiet,
    ] {
        let out =
            render_text_with_verbosity(4242, &outcome, &PinnedObjects::empty(), verbosity);
        assert!(
            out.contains("coverage: partial"),
            "{verbosity:?} hides a partial walk: {out}"
        );
        assert!(
            out.contains("only partly walked"),
            "{verbosity:?} names no walk reason: {out}"
        );
        assert!(!out.contains("coverage: complete"), "{verbosity:?}: {out}");
    }
}
