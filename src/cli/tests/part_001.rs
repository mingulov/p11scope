
    /// The shared test guard restores the previous level on drop, so
    /// a failing assertion cannot leak a level into unrelated tests.
    /// Compares against the level the guard recorded (not a racy
    /// pre-read), and polls boundedly: between the drop and the
    /// observation another verbosity test may briefly hold the lock.
    /// Ten rounds: a single round could pass for the wrong reason
    /// under load (observing a foreign hold), but not ten.
    #[test]
    fn verbosity_test_guard_restores_on_drop() {
        for round in 0..10 {
            let guard = VerbosityTestGuard::set(TextVerbosity::Verbose);
            let previous = guard.previous;
            assert_eq!(text_verbosity(), TextVerbosity::Verbose);
            drop(guard);
            let start = std::time::Instant::now();
            loop {
                let serial = TEXT_VERBOSITY_TEST_LOCK
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                if text_verbosity() == previous {
                    break;
                }
                assert!(
                    start.elapsed() < std::time::Duration::from_secs(3),
                    "round {round}: drop restores the level"
                );
                drop(serial);
                std::thread::yield_now();
            }
        }
    }

    /// The shared test lock is one lock: a second thread cannot take
    /// it while the guard lives, and can once the guard drops.
    #[test]
    fn verbosity_test_lock_is_shared_across_threads() {
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (drop_tx, drop_rx) = std::sync::mpsc::channel();
        let probe = std::thread::spawn(move || {
            held_rx.recv().expect("holder signals");
            let blocked = TEXT_VERBOSITY_TEST_LOCK.try_lock().is_err();
            drop_tx.send(()).expect("release signal");
            blocked
        });
        let guard = VerbosityTestGuard::set(TextVerbosity::Quiet);
        held_tx.send(()).expect("signal held");
        drop_rx.recv().expect("probe ran while held");
        assert!(probe.join().expect("probe thread"), "lock is held");
        drop(guard);
        // Other lock users may interleave under parallel runs; the
        // lock must still free promptly (holders are millisecond
        // scoped), so wait boundedly instead of asserting once.
        let start = std::time::Instant::now();
        loop {
            if TEXT_VERBOSITY_TEST_LOCK.try_lock().is_ok() {
                break;
            }
            assert!(
                start.elapsed() < std::time::Duration::from_secs(30),
                "drop releases the lock"
            );
            std::thread::yield_now();
        }
    }

    fn args(v: &[&str]) -> std::vec::IntoIter<String> {
        v.iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>()
            .into_iter()
    }

    #[test]
    fn track_short_lived_defaults_off_and_parses_on_profile_and_run() {
        let Command::Profile(plain) = parse(args(&["profile", "--pid", "4242"])).unwrap() else {
            panic!("profile must parse");
        };
        assert!(!plain.track_short_lived);
        let Command::Profile(armed) =
            parse(args(&["profile", "--pid", "4242", "--track-short-lived"])).unwrap()
        else {
            panic!("profile --track-short-lived must parse");
        };
        assert!(armed.track_short_lived);
        // 7.10b widening: an owned run arms the PID target-exec
        // consumer for its child, so the flag parses there.
        let Command::Run(run_armed) =
            parse(args(&["run", "--track-short-lived", "--", "true"])).unwrap()
        else {
            panic!("run --track-short-lived must parse");
        };
        assert!(run_armed.track_short_lived);
        let Command::Run(run_plain) = parse(args(&["run", "--", "true"])).unwrap() else {
            panic!("run must parse");
        };
        assert!(!run_plain.track_short_lived);
    }

    #[test]
    fn count_internal_calls_defaults_off_and_parses_on_profile_and_run() {
        let Command::Profile(plain) = parse(args(&["profile", "--pid", "4242"])).unwrap() else {
            panic!("profile must parse");
        };
        assert!(!plain.count_internal_calls);
        let Command::Profile(armed) = parse(args(&[
            "profile",
            "--pid",
            "4242",
            "--count-internal-calls",
        ]))
        .unwrap() else {
            panic!("profile --count-internal-calls must parse");
        };
        assert!(armed.count_internal_calls);
        let Command::Run(run_armed) =
            parse(args(&["run", "--count-internal-calls", "--", "true"])).unwrap()
        else {
            panic!("run --count-internal-calls must parse");
        };
        assert!(run_armed.count_internal_calls);
        let Command::Run(run_plain) = parse(args(&["run", "--", "true"])).unwrap() else {
            panic!("run must parse");
        };
        assert!(!run_plain.count_internal_calls);
    }

    #[test]
    fn count_internal_calls_is_refused_for_trace() {
        assert!(matches!(
            parse(args(&["trace", "--pid", "4242", "--count-internal-calls"])),
            Err(CliError::Usage { message: m, .. })
                if m.contains("--count-internal-calls is a profile/run option")
        ));
        assert!(matches!(
            parse(args(&["run", "--trace", "--count-internal-calls", "--", "true"])),
            Err(CliError::Usage { message: m, .. })
                if m.contains("--count-internal-calls is a profile/run option")
        ));
    }

    #[test]
    fn count_internal_calls_is_refused_for_inventory_family() {
        // Inventory counts entry observations (used-bits, entry firings),
        // key rows derive from completed application calls, and diff/cbom
        // project saved files: none of them can split internal calls, so
        // the profile/run option is refused with a pointer, not silently
        // ignored.
        assert!(matches!(
            parse(args(&["inventory", "--pid", "7", "--count-internal-calls"])),
            Err(CliError::Usage { message: m, .. })
                if m.contains("--count-internal-calls is a profile/run option")
        ));
        assert!(matches!(
            parse(args(&[
                "inventory",
                "--pid",
                "7",
                "--key-operations",
                "--count-internal-calls"
            ])),
            Err(CliError::Usage { message: m, .. })
                if m.contains("--count-internal-calls is a profile/run option")
        ));
        assert!(matches!(
            parse(args(&[
                "inventory",
                "diff",
                "before.json",
                "after.json",
                "--count-internal-calls"
            ])),
            Err(CliError::Usage { message: m, .. })
                if m.contains("--count-internal-calls is a profile/run option")
        ));
        assert!(matches!(
            parse(args(&["inventory", "cbom", "in.json", "--count-internal-calls"])),
            Err(CliError::Usage { message: m, .. })
                if m.contains("--count-internal-calls is a profile/run option")
        ));
    }

    #[test]
    fn inventory_cgroup_accepts_capture_modes_and_output_forms() {
        let outputs: &[&[&str]] = &[
            &[],
            &["--json"],
            &["--dashboard"],
            &["-o", "inventory.json"],
        ];
        for capture in ["scan", "auto", "native"] {
            for output in outputs {
                let mut argv = vec![
                    "inventory",
                    "--cgroup",
                    "/sys/fs/cgroup/owned.scope",
                    "--capture",
                    capture,
                    "--max-scan-pids",
                    "2",
                ];
                argv.extend_from_slice(output);
                let result = parse(args(&argv));
                let Ok(Command::Inventory(parsed)) = result else {
                    panic!("cgroup {capture} with {output:?} must parse: {result:?}");
                };
                assert_eq!(
                    parsed.scope,
                    ScopeArg::Cgroup(PathBuf::from("/sys/fs/cgroup/owned.scope"))
                );
                assert_eq!(parsed.max_scan_pids, Some(2));
                assert_eq!(parsed.json, output.contains(&"--json"));
                assert_eq!(parsed.dashboard, output.contains(&"--dashboard"));
                assert_eq!(
                    parsed.capture,
                    match capture {
                        "scan" => CaptureMode::Scan,
                        "auto" => CaptureMode::Auto,
                        "native" => CaptureMode::Native,
                        _ => unreachable!(),
                    }
                );
            }
        }
    }

    #[test]
    fn inventory_cgroup_accepts_non_utf8_operator_path() {
        use std::os::unix::ffi::OsStringExt;
        let result = parse(vec![
            OsString::from("inventory"),
            OsString::from("--cgroup"),
            OsString::from_vec(b"/sys/fs/cgroup/owned-\xff.scope".to_vec()),
            OsString::from("--capture"),
            OsString::from("scan"),
        ]);
        let Ok(Command::Inventory(parsed)) = result else {
            panic!("the byte path must parse: {result:?}");
        };
        assert_eq!(
            parsed.scope,
            ScopeArg::Cgroup(PathBuf::from(OsString::from_vec(
                b"/sys/fs/cgroup/owned-\xff.scope".to_vec()
            )))
        );
    }

    #[test]
    fn inventory_cgroup_help_names_scope_and_coverage_limit() {
        let help = HelpTopic::Inventory.text();
        assert!(help.contains("--cgroup <path>"), "{help}");
        assert!(help.contains("descendants"), "{help}");
        assert!(help.contains("Idle cgroup usage remains unknown"), "{help}");
        assert!(
            !help.contains("Quiet cgroup"),
            "cgroup idleness must not read as --quiet: {help}"
        );
    }

    #[test]
    fn inventory_help_states_manifest_s1_scope_and_opt_in_key_operations() {
        let help = HelpTopic::Inventory.text();
        assert!(
            help.contains("also tracks which key each operation used"),
            "{help}"
        );
        assert!(
            help.contains("Per-key results appear under object_observations"),
            "{help}"
        );
    }

    #[test]
    fn inventory_help_names_discover_for_run_time_tables() {
        let help = HelpTopic::Inventory.text();
        assert!(help.contains("example"), "{help}");
        assert!(
            help.contains(
                "Providers that build the table at run time need a manifest: run \
                 p11scope-discover --module <provider.so> -o <manifest.json> and pass \
                 --manifest <manifest.json>."
            ),
            "{help}"
        );
    }

    #[test]
    fn capture_needs_no_manifest_and_accepts_repeated_discovery_flags() {
        let Command::Profile(a) = parse(args(&[
            "profile",
            "--pid",
            "42",
            "--module",
            "/opt/a.so",
            "--module",
            "/opt/b.so",
            "--manifest",
            "/tmp/m1.json",
            "--manifest",
            "/tmp/m2.json",
            "--hook-symbol",
            "V_GetTable:interface",
        ]))
        .unwrap() else {
            panic!("expected profile")
        };
        assert_eq!(a.modules.len(), 2);
        assert_eq!(a.manifests.len(), 2);
        assert_eq!(a.hooks.abi("V_GetTable"), Some(HookAbi::Interface));
        assert_eq!(a.scope, ScopeArg::Pid(42));
    }

    #[test]
    fn dash_output_is_stdout_for_trace_and_refused_for_profile() {
        // Trace streams to stdout by default, so `-o -` is stdout.
        let Command::Trace(t) = parse(args(&["trace", "--pid", "42", "-o", "-"])).unwrap() else {
            panic!("expected trace")
        };
        assert_eq!(t.out, None);
        let Command::Run(r) =
            parse(args(&["run", "--trace", "-o", "-", "--", "/bin/true"])).unwrap()
        else {
            panic!("expected run")
        };
        assert_eq!(r.out, None);
        // Profile's report requires a file; the refusal says how to get
        // stdout output instead.
        for argv in [
            vec!["profile", "--pid", "42", "-o", "-"],
            vec!["run", "-o", "-", "--", "/bin/true"],
        ] {
            assert!(
                matches!(parse(args(&argv)), Err(CliError::Usage { message: m, .. }) if m.contains("-o -") && m.contains("omit -o")),
                "{argv:?}"
            );
        }
    }

    #[test]
    fn dash_output_marks_stdout_as_the_complete_trace_sink() {
        // `-o -` keeps out=None (no file) but records that stdout takes
        // the file's role, so the terminal EVIDENCE stays on stdout.
        let Command::Trace(t) = parse(args(&["trace", "--pid", "42", "-o", "-"])).unwrap() else {
            panic!("expected trace")
        };
        assert_eq!(t.out, None);
        assert!(t.out_is_stdout, "-o - must mark stdout as the sink");
        let Command::Run(r) =
            parse(args(&["run", "--trace", "-o", "-", "--", "/bin/true"])).unwrap()
        else {
            panic!("expected run")
        };
        assert_eq!(r.out, None);
        assert!(r.out_is_stdout, "-o - must mark stdout as the sink");
        // Plain omission and a real file stay unmarked.
        let Command::Trace(plain) = parse(args(&["trace", "--pid", "42"])).unwrap() else {
            panic!("expected trace")
        };
        assert!(!plain.out_is_stdout);
        let Command::Trace(filed) = parse(args(&["trace", "--pid", "42", "-o", "t.log"])).unwrap()
        else {
            panic!("expected trace")
        };
        assert!(!filed.out_is_stdout);
        let Command::Run(run_plain) = parse(args(&["run", "--trace", "--", "/bin/true"])).unwrap()
        else {
            panic!("expected run")
        };
        assert!(!run_plain.out_is_stdout);
    }

    #[test]
    fn dash_prefixed_output_path_is_refused_with_a_clear_message() {
        // 1.19: `profile -o --quiet` must not write a file named
        // `--quiet`; `-` alone stays what it is, and `./--quiet`
        // still works.
        for argv in [
            vec!["profile", "--pid", "42", "-o", "--quiet"],
            vec!["trace", "--pid", "42", "-o", "--quiet"],
            vec!["run", "-o", "--quiet", "--", "/bin/true"],
            vec!["inventory", "--pid", "42", "-o", "--quiet"],
            vec!["inventory", "diff", "a.json", "b.json", "-o", "--quiet"],
            vec!["inventory", "cbom", "a.json", "-o", "--quiet"],
        ] {
            assert!(
                matches!(parse(args(&argv)), Err(CliError::Usage { message: m, .. }) if m.contains("prefix a leading dash")),
                "{argv:?}"
            );
        }
        // `-` alone keeps today's meaning: stdout for trace/run.
        let Command::Trace(t) = parse(args(&["trace", "--pid", "42", "-o", "-"])).unwrap() else {
            panic!("expected trace")
        };
        assert!(t.out_is_stdout);
        // A leading `./` escapes the refusal.
        let Command::Trace(filed) =
            parse(args(&["trace", "--pid", "42", "-o", "./--quiet"])).unwrap()
        else {
            panic!("expected trace")
        };
        assert_eq!(
            filed.out.as_deref(),
            Some(std::path::Path::new("./--quiet"))
        );
    }

    #[test]
    fn output_owner_parses_uid_and_optional_gid_on_every_output_surface() {
        // UID alone hands the report to UID:UID; UID:GID names both.
        let Command::Profile(p) = parse(args(&[
            "profile",
            "--pid",
            "42",
            "-o",
            "p.json",
            "--output-owner",
            "1000",
        ]))
        .unwrap() else {
            panic!("expected profile")
        };
        assert_eq!(p.output_owner, Some((1000, 1000)));
        // Flag order never matters: the sink check runs at the end.
        let Command::Profile(swapped) = parse(args(&[
            "profile",
            "--pid",
            "42",
            "--output-owner",
            "1000:1001",
            "-o",
            "p.json",
        ]))
        .unwrap() else {
            panic!("expected profile")
        };
        assert_eq!(swapped.output_owner, Some((1000, 1001)));
        let Command::Trace(t) = parse(args(&[
            "trace",
            "--pid",
            "42",
            "-o",
            "t.log",
            "--output-owner",
            "1000",
        ]))
        .unwrap() else {
            panic!("expected trace")
        };
        assert_eq!(t.output_owner, Some((1000, 1000)));
        let Command::Run(r) = parse(args(&[
            "run",
            "-o",
            "r.json",
            "--output-owner",
            "1000:1001",
            "--",
            "/bin/true",
        ]))
        .unwrap() else {
            panic!("expected run")
        };
        assert_eq!(r.output_owner, Some((1000, 1001)));
        let Command::Inventory(i) = parse(args(&[
            "inventory",
            "--pid",
            "7",
            "-o",
            "i.json",
            "--output-owner",
            "1000",
        ]))
        .unwrap() else {
            panic!("expected inventory")
        };
        assert_eq!(i.output_owner, Some((1000, 1000)));
        // Inventory's other file sinks count too: the event stream and
        // the diagnostics file share the same trust gate and handover.
        let Command::Inventory(logged) = parse(args(&[
            "inventory",
            "--pid",
            "7",
            "--event-log",
            "e.jsonl",
            "--output-owner",
            "1000",
        ]))
        .unwrap() else {
            panic!("expected inventory")
        };
        assert_eq!(logged.output_owner, Some((1000, 1000)));
        let Command::Inventory(diagnosed) = parse(args(&[
            "inventory",
            "--system",
            "--diagnostics",
            "d.jsonl",
            "--output-owner",
            "1000:1001",
        ]))
        .unwrap() else {
            panic!("expected inventory")
        };
        assert_eq!(diagnosed.output_owner, Some((1000, 1001)));
        let Command::InventoryDiff(d) = parse(args(&[
            "inventory",
            "diff",
            "before.json",
            "after.json",
            "-o",
            "d.json",
            "--output-owner",
            "1000:1001",
        ]))
        .unwrap() else {
            panic!("expected inventory diff")
        };
        assert_eq!(d.output_owner, Some((1000, 1001)));
        let Command::InventoryCbom(c) = parse(args(&[
            "inventory",
            "cbom",
            "input.json",
            "-o",
            "c.json",
            "--output-owner",
            "1000",
        ]))
        .unwrap() else {
            panic!("expected inventory cbom")
        };
        assert_eq!(c.output_owner, Some((1000, 1000)));
        // Omission stays omission on every surface.
        let Command::Profile(plain) =
            parse(args(&["profile", "--pid", "42", "-o", "p.json"])).unwrap()
        else {
            panic!("expected profile")
        };
        assert_eq!(plain.output_owner, None);
    }

    #[test]
    fn output_owner_refuses_bad_values_repeats_and_sinkless_use() {
        // Malformed ids are refused by name, on every value shape.
        for bad in [
            "",
            "0",
            "1000:0",
            "0:1000",
            "4294967295",
            "1000:4294967295",
            "4294967296",
            "abc",
            "10x",
            "-1",
            " 1000",
            "1000 ",
            "1000:",
            ":1000",
            ":",
            "1000:1001:5",
        ] {
            assert!(
                matches!(
                    parse(args(&["profile", "--pid", "42", "-o", "p.json", "--output-owner", bad])),
                    Err(CliError::Usage { message: m, .. })
                        if m.contains("--output-owner") && m.contains("UID[:GID]"),
                ),
                "{bad:?} must be refused with the UID[:GID] shape"
            );
        }
        // A missing value and a repeat are refused like every scalar.
        assert!(matches!(
            parse(args(&["profile", "--pid", "42", "-o", "p.json", "--output-owner"])),
            Err(CliError::Usage { message: m, .. }) if m.contains("--output-owner requires a value"),
        ));
        assert!(matches!(
            parse(args(&[
                "profile",
                "--pid",
                "42",
                "-o",
                "p.json",
                "--output-owner",
                "1000",
                "--output-owner",
                "1001",
            ])),
            Err(CliError::Usage { message: m, .. }) if m.contains("--output-owner given twice"),
        ));
        // Without a file sink the flag would silently do nothing, so it
        // is refused: capture surfaces and the offline converters need
        // -o, inventory needs -o, --event-log or --diagnostics.
        for argv in [
            vec!["profile", "--pid", "42", "--output-owner", "1000"],
            vec!["trace", "--pid", "42", "-o", "-", "--output-owner", "1000"],
            vec!["run", "--output-owner", "1000", "--", "/bin/true"],
            vec![
                "inventory",
                "diff",
                "before.json",
                "after.json",
                "--output-owner",
                "1000",
            ],
            vec!["inventory", "cbom", "input.json", "--output-owner", "1000"],
        ] {
            assert!(
                matches!(
                    parse(args(&argv)),
                    Err(CliError::Usage { message: m, .. }) if m.contains("--output-owner needs -o"),
                ),
                "{argv:?} must refuse a sinkless --output-owner"
            );
        }
        for argv in [
            vec!["inventory", "--pid", "7", "--output-owner", "1000"],
            vec![
                "inventory",
                "--pid",
                "7",
                "--event-log",
                "-",
                "--output-owner",
                "1000",
            ],
        ] {
            assert!(
                matches!(
                    parse(args(&argv)),
                    Err(CliError::Usage { message: m, .. })
                        if m.contains("--output-owner needs an output file"),
                ),
                "{argv:?} must refuse a sinkless --output-owner"
            );
        }
        // Commands without -o refuse the flag outright.
        for argv in [
            vec!["inspect", "--pid", "42", "--output-owner", "1000"],
            vec!["doctor", "--output-owner", "1000"],
        ] {
            assert!(
                matches!(
                    parse(args(&argv)),
                    Err(CliError::Usage { message: m, .. }) if m.contains("unknown argument"),
                ),
                "{argv:?} must refuse --output-owner"
            );
        }
    }

    #[test]
    fn a_scalar_flag_given_twice_is_a_usage_error_naming_the_flag() {
        for (argv, flag) in [
            (
                vec![
                    "profile",
                    "--pid",
                    "42",
                    "--duration",
                    "5",
                    "--duration",
                    "10",
                ],
                "--duration",
            ),
            (vec!["profile", "--pid", "42", "-o", "a", "-o", "b"], "-o"),
            (vec!["profile", "--pid", "1", "--pid", "2"], "--pid"),
            (
                vec![
                    "profile", "--pid", "42", "--mode", "profile", "--mode", "metrics",
                ],
                "--mode",
            ),
            (
                vec![
                    "profile",
                    "--pid",
                    "42",
                    "--ring-bytes",
                    "1M",
                    "--ring-bytes",
                    "2M",
                ],
                "--ring-bytes",
            ),
            (
                vec![
                    "profile",
                    "--pid",
                    "42",
                    "--drain-interval-ms",
                    "50",
                    "--drain-interval-ms",
                    "100",
                ],
                "--drain-interval-ms",
            ),
            (
                vec![
                    "trace",
                    "--pid",
                    "42",
                    "--max-events",
                    "1",
                    "--max-events",
                    "2",
                ],
                "--max-events",
            ),
            (
                vec![
                    "run",
                    "--pause",
                    "never",
                    "--pause",
                    "auto",
                    "--",
                    "/bin/true",
                ],
                "--pause",
            ),
            (
                vec![
                    "profile",
                    "--pid",
                    "42",
                    "--attach-backend",
                    "auto",
                    "--attach-backend",
                    "multi",
                ],
                "--attach-backend",
            ),
            (
                vec!["profile", "--cgroup", "/x", "--cgroup", "/y"],
                "--cgroup",
            ),
            (
                vec![
                    "profile",
                    "--pid",
                    "42",
                    "--max-scan-pids",
                    "64",
                    "--max-scan-pids",
                    "128",
                ],
                "--max-scan-pids",
            ),
            (vec!["inspect", "--pid", "1", "--pid", "2"], "--pid"),
            (vec!["profile", "--system", "--system"], "--system"),
            (vec!["inventory", "--system", "--system"], "--system"),
            (vec!["inspect", "--system", "--system"], "--system"),
            (vec!["doctor", "--pid", "1", "--pid", "2"], "--pid"),
            (
                vec!["doctor", "--cgroup", "/x", "--cgroup", "/y"],
                "--cgroup",
            ),
        ] {
            assert!(
                matches!(parse(args(&argv)), Err(CliError::Usage { message: m, .. }) if m.contains(&format!("{flag} given twice"))),
                "{argv:?}"
            );
        }
        // Repeatable flags stay repeatable.
        let Command::Profile(a) = parse(args(&[
            "profile",
            "--pid",
            "42",
            "--module",
            "/opt/a.so",
            "--module",
            "/opt/b.so",
            "--manifest",
            "m1.json",
            "--manifest",
            "m2.json",
            "--hook-symbol",
            "V_GetTable:interface",
            "--hook-symbol",
            "C_Sign:functionlist",
        ]))
        .unwrap() else {
            panic!("expected profile")
        };
        assert_eq!(a.modules.len(), 2);
        assert_eq!(a.manifests.len(), 2);
    }

    #[test]
    fn empty_string_option_values_are_usage_errors() {
        for argv in [
            vec!["profile", "--pid", "42", "--module", ""],
            vec!["profile", "--pid", "42", "--manifest", ""],
            vec!["profile", "--cgroup", ""],
            vec!["profile", "--pid", "42", "-o", ""],
            vec!["run", "-o", "", "--", "/bin/true"],
            vec!["inspect", "--pid", "42", "--module", ""],
        ] {
            assert!(
                matches!(parse(args(&argv)), Err(CliError::Usage { message: m, .. }) if m.contains("requires a non-empty value")),
                "{argv:?}"
            );
        }
        // `--hook-symbol` already refuses an empty name; pin the usage error.
        assert!(matches!(
            parse(args(&["profile", "--pid", "42", "--hook-symbol", ""])),
            Err(CliError::Usage { message: m, .. }) if m.contains("empty symbol name")
        ));
    }

    #[test]
    fn pid_zero_is_a_usage_error_not_a_late_runtime_failure() {
        for argv in [
            vec!["profile", "--pid", "0"],
            vec!["trace", "--pid", "0"],
            vec!["inspect", "--pid", "0"],
            vec!["doctor", "--pid", "0"],
        ] {
            assert!(
                matches!(parse(args(&argv)), Err(CliError::Usage { message: m, .. }) if m.contains("--pid must be greater than zero")),
                "{argv:?}"
            );
        }
    }

    #[test]
    fn inspect_and_doctor_parse_with_their_own_rules() {
        let Command::Inspect(i) = parse(args(&["inspect", "--pid", "7", "--json"])).unwrap() else {
            panic!("expected inspect")
        };
        assert_eq!((i.scope, i.json), (InspectScope::Pid(7), true));
        assert_eq!(i.max_scan_pids, None);
        assert!(
            matches!(parse(args(&["inspect"])), Err(CliError::Usage { message: m, .. }) if m.contains("--pid"))
        );

        let Command::Doctor(d) = parse(args(&["doctor"])).unwrap() else {
            panic!("expected doctor")
        };
        assert_eq!((d.pid, d.cgroup), (None, None));
    }

    #[test]
    fn inspect_system_scope_parses_and_excludes_pid() {
        let Command::Inspect(i) = parse(args(&[
            "inspect",
            "--system",
            "--json",
            "--max-scan-pids",
            "8",
        ]))
        .unwrap() else {
            panic!("expected inspect")
        };
        assert_eq!(i.scope, InspectScope::System);
        assert!(i.json);
        assert_eq!(i.max_scan_pids, Some(8));
        // No scope at all names both spellings.
        assert!(
            matches!(parse(args(&["inspect"])), Err(CliError::Usage { message: m, .. })
                if m.contains("--pid") && m.contains("--system"))
        );
        // The mutual-exclusion refusal names both flags, whichever order.
        for argv in [
            vec!["inspect", "--pid", "7", "--system"],
            vec!["inspect", "--system", "--pid", "7"],
        ] {
            assert!(
                matches!(parse(args(&argv)), Err(CliError::Usage { message: m, .. })
                    if m.contains("--pid") && m.contains("--system") && m.contains("mutually exclusive")),
                "{argv:?}"
            );
        }
        // `--max-scan-pids` keeps the capture validation wording.
        assert!(matches!(
            parse(args(&["inspect", "--system", "--max-scan-pids", "0"])),
            Err(CliError::Usage { message: m, .. }) if m.contains("--max-scan-pids must be greater than zero")
        ));
        assert!(matches!(
            parse(args(&[
                "inspect",
                "--system",
                "--max-scan-pids",
                "1",
                "--max-scan-pids",
                "2"
            ])),
            Err(CliError::Usage { message: m, .. }) if m.contains("--max-scan-pids given twice")
        ));
    }

    #[test]
    fn inventory_endpoint_policy_checks_range_and_exact_payload() {
        let Ok(Command::Inventory(default)) = parse(args(&["inventory", "--system"])) else {
            panic!("expected inventory default");
        };
        assert_eq!(default.max_endpoints, None);
        for endpoints in [1_u64, 4097, 6531, 8192] {
            for capture in ["scan", "auto", "native"] {
                let value = endpoints.to_string();
                let parsed = parse(args(&[
                    "inventory",
                    "--pid",
                    "7",
                    "--max-endpoints",
                    &value,
                    "--capture",
                    capture,
                ]));
                let Ok(Command::Inventory(parsed)) = parsed else {
                    panic!("selected endpoint budget {endpoints} in {capture}: {parsed:?}");
                };
                assert_eq!(parsed.max_endpoints, Some(endpoints));
                let budget =
                    crate::capacity::inventory_endpoint_budget(parsed.max_endpoints).unwrap();
                assert_eq!(budget.endpoint_limit(), endpoints);
                assert_eq!(budget.payload_bytes(), endpoints * 8);
            }
        }
    }
