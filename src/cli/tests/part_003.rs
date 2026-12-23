
    #[test]
    fn inventory_quiet_parses_and_defaults_off() {
        // Opt-in on every scope, never narrowed to one scope.
        for scope in [
            vec!["--pid", "7"],
            vec!["--cgroup", "/sys/fs/cgroup/p11scope.slice"],
            vec!["--system"],
        ] {
            let mut argv = vec!["inventory", "--quiet"];
            argv.extend(scope);
            let Command::Inventory(parsed) = parse(args(&argv)).unwrap() else {
                panic!("{argv:?} should parse as inventory");
            };
            assert!(parsed.quiet, "{argv:?} should opt in");
        }
        // Absent means off.
        let Command::Inventory(parsed) = parse(args(&["inventory", "--pid", "7"])).unwrap() else {
            panic!("expected inventory");
        };
        assert!(!parsed.quiet, "the flag defaults off");
    }

    #[test]
    fn inventory_help_names_quiet_flag() {
        let help = HelpTopic::Inventory.text();
        assert!(help.contains("[--quiet]"), "{help}");
        assert!(
            help.contains("--quiet prints only the summary head"),
            "{help}"
        );
    }

    #[test]
    fn verbosity_flags_parse_on_every_user_facing_command() {
        // `-v` and `--verbose` spell the same flag; `--quiet` is the
        // scripts-only summary head. All four user-facing commands plus
        // trace (stderr notes only there) accept them; omission means off.
        let Command::Profile(profile) = parse(args(&["profile", "--pid", "7", "-v"])).unwrap()
        else {
            panic!("expected profile");
        };
        assert!(profile.verbose);
        assert!(!profile.quiet);
        let Command::Trace(trace) = parse(args(&[
            "trace",
            "--pid",
            "7",
            "--duration",
            "1s",
            "--verbose",
        ]))
        .unwrap() else {
            panic!("expected trace");
        };
        assert!(trace.verbose);
        assert!(!trace.quiet);
        let Command::Run(run) = parse(args(&["run", "--quiet", "--", "/bin/true"])).unwrap() else {
            panic!("expected run");
        };
        assert!(!run.verbose);
        assert!(run.quiet);
        let Command::Inspect(inspect) =
            parse(args(&["inspect", "--pid", "7", "--verbose"])).unwrap()
        else {
            panic!("expected inspect");
        };
        assert!(inspect.verbose);
        assert!(!inspect.quiet);
        let Command::Inspect(system) = parse(args(&["inspect", "--system", "-v"])).unwrap() else {
            panic!("expected inspect");
        };
        assert!(system.verbose);
        let Command::Inventory(inventory) = parse(args(&["inventory", "--system", "-v"])).unwrap()
        else {
            panic!("expected inventory");
        };
        assert!(inventory.verbose);
        assert!(!inventory.quiet);
        let Command::Inventory(plain) = parse(args(&["inventory", "--pid", "7"])).unwrap() else {
            panic!("expected inventory");
        };
        assert!(!plain.verbose, "verbose defaults off");
        assert!(!plain.quiet, "quiet defaults off");
    }

    #[test]
    fn quiet_and_verbose_together_are_refused_on_every_command() {
        for argv in [
            vec!["profile", "--pid", "7", "--quiet", "--verbose"],
            vec!["trace", "--pid", "7", "-v", "--quiet"],
            vec!["run", "-v", "--quiet", "--", "/bin/true"],
            vec!["inspect", "--pid", "7", "--quiet", "-v"],
            vec!["inspect", "--system", "--verbose", "--quiet"],
            vec!["inventory", "--pid", "7", "--quiet", "--verbose"],
            vec!["doctor", "--quiet", "--verbose"],
            vec!["inventory", "diff", "a.json", "b.json", "-v", "--quiet"],
        ] {
            let Err(CliError::Usage { message, .. }) = parse(args(&argv)) else {
                panic!("{argv:?} should refuse the contradictory pair");
            };
            assert!(
                message.contains("--quiet and --verbose are mutually exclusive"),
                "{argv:?}: {message}"
            );
        }
    }

    #[test]
    fn verbosity_level_resolves_flags_without_precedence() {
        assert_eq!(
            TextVerbosity::resolve(false, false).unwrap(),
            TextVerbosity::Concise
        );
        assert_eq!(
            TextVerbosity::resolve(true, false).unwrap(),
            TextVerbosity::Verbose
        );
        assert_eq!(
            TextVerbosity::resolve(false, true).unwrap(),
            TextVerbosity::Quiet
        );
        assert!(TextVerbosity::resolve(true, true).is_err());
        assert_eq!(TextVerbosity::default(), TextVerbosity::Concise);
        // Another test may have set the level that all tests share.
        let _serial = TEXT_VERBOSITY_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        assert_eq!(text_verbosity(), TextVerbosity::Concise);
    }

    #[test]
    fn verbosity_synopsis_and_notes_are_advertised() {
        for topic in [
            HelpTopic::Global,
            HelpTopic::Profile,
            HelpTopic::Trace,
            HelpTopic::Run,
            HelpTopic::Inspect,
            HelpTopic::Doctor,
            HelpTopic::Inventory,
        ] {
            let help = topic.text();
            assert!(help.contains("[-v]"), "{topic:?}: {help}");
            assert!(help.contains("[--quiet]"), "{topic:?}: {help}");
        }
        assert!(USAGE.contains("-v, --verbose shows full detail"), "{USAGE}");
        // HELP-1: no synopsis line wraps a terminal at 80 columns by
        // itself; the inventory usage wraps one option group per line.
        for line in USAGE.lines().filter(|line| line.contains("p11scope ")) {
            assert!(line.len() < 200, "overlong synopsis line: {line}");
        }
    }

    #[test]
    fn inventory_diagnostics_options_are_capture_only() {
        for (argv, expected) in [
            (
                vec!["profile", "--pid", "7", "--diagnostics", "debug.jsonl"],
                "unknown argument: --diagnostics",
            ),
            (
                vec!["trace", "--pid", "7", "--diagnostics-pid", "42"],
                "unknown argument: --diagnostics-pid",
            ),
            (
                vec![
                    "inventory",
                    "diff",
                    "before.json",
                    "after.json",
                    "--diagnostics",
                    "debug.jsonl",
                ],
                "unknown inventory diff option",
            ),
        ] {
            assert!(
                matches!(parse(args(&argv)), Err(CliError::Usage { message, .. })
                    if message.contains(expected)),
                "{argv:?}"
            );
        }
    }

    #[test]
    fn inventory_diagnostics_help_names_options_and_limits_scope() {
        // Global help shows one short line per scope; the full synopsis
        // lives in the scoped help.
        assert_eq!(inventory_usage_blocks(USAGE).len(), 3, "{USAGE}");
        let help = HelpTopic::Inventory.text();
        for block in inventory_usage_blocks(&help) {
            assert!(
                block.contains("[--diagnostics <f.jsonl> [--diagnostics-pid <n>]]"),
                "{block}"
            );
        }
        assert!(help.contains("without changing capture scope"), "{help}");
        assert!(help.contains("auto or native"), "{help}");
        assert!(help.contains("after capture stops"), "{help}");
        assert!(!inventory_diff_help().contains("--diagnostics"));
    }

    #[test]
    fn inventory_parses_dashboard_and_event_stream_options() {
        let Command::Inventory(i) = parse(args(&[
            "inventory",
            "--pid",
            "7",
            "--dashboard",
            "--event-log",
            "events.jsonl",
            "--event-rotate-bytes",
            "64K",
            "--event-max-files",
            "3",
        ]))
        .unwrap() else {
            panic!("expected inventory")
        };
        assert!(i.dashboard);
        assert_eq!(i.event_log, Some(PathBuf::from("events.jsonl")));
        assert_eq!(i.event_rotate_bytes, Some(65536));
        assert_eq!(i.event_max_files, Some(3));
        // Defaults are unset (the runner applies them).
        let Command::Inventory(plain) = parse(args(&["inventory", "--pid", "7"])).unwrap() else {
            panic!("expected inventory")
        };
        assert!(!plain.dashboard);
        assert_eq!(plain.event_log, None);
        assert_eq!(plain.event_rotate_bytes, None);
        assert_eq!(plain.event_max_files, None);
    }

    #[test]
    fn inventory_refuses_dangling_event_options_and_bad_sizes() {
        // Rotation/retention without a stream file is refused, never
        // silently ignored.
        for argv in [
            vec!["inventory", "--pid", "7", "--event-rotate-bytes", "1M"],
            vec!["inventory", "--pid", "7", "--event-max-files", "3"],
        ] {
            assert!(
                matches!(parse(args(&argv)), Err(CliError::Usage { message: m, .. })
                    if m.contains("require --event-log")),
                "{argv:?}"
            );
        }
        assert!(matches!(
            parse(args(&[
                "inventory", "--pid", "7",
                "--event-log", "e.jsonl",
                "--event-rotate-bytes", "0",
            ])),
            Err(CliError::Usage { message: m, .. }) if m.contains("--event-rotate-bytes: invalid value")
        ));
        assert!(matches!(
            parse(args(&[
                "inventory", "--pid", "7",
                "--event-log", "e.jsonl",
                "--event-max-files", "0",
            ])),
            Err(CliError::Usage { message: m, .. }) if m.contains("--event-max-files must be greater than zero")
        ));
        assert!(matches!(
            parse(args(&[
                "inventory", "--pid", "7",
                "--event-log", "a",
                "--event-log", "b",
            ])),
            Err(CliError::Usage { message: m, .. }) if m.contains("--event-log given twice")
        ));
    }

    #[test]
    fn inventory_event_stdout_accepts_dash_and_refuses_stdout_rivals() {
        // `--event-log -` streams events to stdout: accepted on its
        // own and beside `-o` (an independent file sink).
        for extra in [
            vec!["inventory", "--pid", "7", "--event-log", "-"],
            vec![
                "inventory",
                "--pid",
                "7",
                "--event-log",
                "-",
                "-o",
                "report.json",
            ],
        ] {
            let Command::Inventory(i) = parse(args(&extra)).unwrap() else {
                panic!("expected inventory for {extra:?}");
            };
            assert_eq!(i.event_log, Some(PathBuf::from("-")), "{extra:?}");
        }
        // `--json` and `--dashboard` also own stdout: refused beside `-`.
        for argv in [
            vec!["inventory", "--pid", "7", "--event-log", "-", "--json"],
            vec!["inventory", "--pid", "7", "--event-log", "-", "--dashboard"],
        ] {
            assert!(
                matches!(parse(args(&argv)), Err(CliError::Usage { message: m, .. })
                    if m.contains("--event-log -")),
                "{argv:?}"
            );
        }
        // Rotation/retention describe files: refused with `-`, which is
        // never rotated.
        for argv in [
            vec![
                "inventory",
                "--pid",
                "7",
                "--event-log",
                "-",
                "--event-rotate-bytes",
                "1M",
            ],
            vec![
                "inventory",
                "--pid",
                "7",
                "--event-log",
                "-",
                "--event-max-files",
                "3",
            ],
        ] {
            assert!(
                matches!(parse(args(&argv)), Err(CliError::Usage { message: m, .. })
                    if m.contains("--event-log -")),
                "{argv:?}"
            );
        }
    }

    #[test]
    fn inventory_event_interval_parses_and_requires_a_stream() {
        // Off by default; a duration value parses beside either sink.
        let Command::Inventory(plain) = parse(args(&["inventory", "--pid", "7"])).unwrap() else {
            panic!("expected inventory")
        };
        assert_eq!(plain.event_interval, None);
        for sink in ["events.jsonl", "-"] {
            let Command::Inventory(i) = parse(args(&[
                "inventory",
                "--pid",
                "7",
                "--event-log",
                sink,
                "--event-interval",
                "10s",
            ]))
            .unwrap() else {
                panic!("expected inventory for sink {sink}")
            };
            assert_eq!(i.event_interval, Some(std::time::Duration::from_secs(10)));
        }
        // Without a stream the cadence has nowhere to go: refused, never
        // silently ignored.
        assert!(matches!(
            parse(args(&["inventory", "--pid", "7", "--event-interval", "10s"])),
            Err(CliError::Usage { message: m, .. }) if m.contains("require --event-log")
        ));
        // Zero, repeated and malformed values are refused by name.
        assert!(matches!(
            parse(args(&[
                "inventory", "--pid", "7",
                "--event-log", "e.jsonl",
                "--event-interval", "0",
            ])),
            Err(CliError::Usage { message: m, .. })
                if m.contains("--event-interval must be greater than zero")
        ));
        assert!(matches!(
            parse(args(&[
                "inventory", "--pid", "7",
                "--event-log", "e.jsonl",
                "--event-interval", "10s",
                "--event-interval", "30s",
            ])),
            Err(CliError::Usage { message: m, .. }) if m.contains("--event-interval given twice")
        ));
        assert!(matches!(
            parse(args(&[
                "inventory", "--pid", "7",
                "--event-log", "e.jsonl",
                "--event-interval", "soon",
            ])),
            Err(CliError::Usage { message: m, .. }) if m.contains("--event-interval: invalid value")
        ));
    }

    #[test]
    fn event_bytes_accepts_plain_and_suffixed_sizes() {
        for (input, want) in [
            ("1", 1u64),
            ("4096", 4096),
            ("1000", 1000),
            ("256K", 262144),
            ("256k", 262144),
            ("1M", 1048576),
            ("64M", 67108864),
        ] {
            assert_eq!(parse_event_bytes(input), Ok(want), "input {input}");
        }
        for input in ["0", "0K", "1G", "1.5M", "abc", ""] {
            assert!(parse_event_bytes(input).is_err(), "input {input} must fail");
        }
    }

    #[test]
    fn doctor_rejects_unsupported_module_option() {
        assert!(matches!(
            parse(args(&["doctor", "--module", "/opt/provider.so"])),
            Err(CliError::Usage { message: m, .. }) if m.contains("doctor --module is not supported")
        ));
    }

    /// Item 31: the `doctor --module` refusal names the runnable
    /// `p11scope` command, like every sibling refusal.
    #[test]
    fn doctor_module_refusal_names_runnable_p11scope_command() {
        let Err(CliError::Usage { message, .. }) =
            parse(args(&["doctor", "--module", "/opt/provider.so"]))
        else {
            panic!("doctor --module must be refused");
        };
        assert_eq!(
            message,
            "doctor --module is not supported; use 'p11scope inspect --pid <n> --module \
             <provider.so>' to list mapped providers"
        );
    }

    /// Item 17: profile/trace/run helps say scan-only discovery names
    /// functions from the standard table without confirming them (the
    /// output names them; "counted but not named" contradicts it).
    #[test]
    fn scan_only_help_names_unconfirmed_standard_table_names() {
        let trace = trace_help();
        for help in [PROFILE_HELP, trace.as_str(), RUN_HELP] {
            assert!(
                help.contains(
                    "scan-only discovery names functions from the standard table without \
                     confirming them"
                ),
                "{help:.300}"
            );
            assert!(!help.contains("counted but not named"), "{help:.300}");
        }
    }

    #[test]
    fn doctor_extra_strict_defaults_off_and_parses() {
        let Command::Doctor(d) = parse(args(&["doctor"])).unwrap() else {
            panic!("expected doctor");
        };
        assert!(!d.extra_strict);
        let Command::Doctor(d) = parse(args(&["doctor", "--extra-strict"])).unwrap() else {
            panic!("expected doctor");
        };
        assert!(d.extra_strict);
        let Command::Doctor(d) =
            parse(args(&["doctor", "--pid", "123", "--extra-strict"])).unwrap()
        else {
            panic!("expected doctor");
        };
        assert!(d.extra_strict);
        assert_eq!(d.pid, Some(123));
    }

    #[test]
    fn doctor_rejects_system_scope_with_a_named_reason() {
        assert!(matches!(
            parse(args(&["doctor", "--system"])),
            Err(CliError::Usage { message: m, .. }) if m.contains("doctor --system is not supported")
        ));
    }

    #[test]
    fn scope_is_still_exactly_one_of_pid_or_cgroup_and_removed_flags_still_hint() {
        assert!(
            matches!(parse(args(&["profile"])), Err(CliError::Usage { message: m, .. }) if m.contains("exactly one"))
        );
        assert!(matches!(
            parse(args(&["profile", "--pid", "1", "--cgroup", "/sys/fs/cgroup/x"])),
            Err(CliError::Usage { message: m, .. }) if m.contains("mutually exclusive")
        ));
        assert!(matches!(
            parse(args(&["profile", "--pid", "1", "--provenance-module", "/opt/x.so"])),
            Err(CliError::Usage { message: m, .. }) if m.contains("removed in productization slice 1a")
        ));
    }

    #[test]
    fn system_scope_selects_the_whole_machine_with_no_path() {
        let Command::Profile(a) = parse(args(&["profile", "--system"])).unwrap() else {
            panic!("expected profile")
        };
        assert_eq!(a.scope, ScopeArg::System);
        let Command::Trace(t) = parse(args(&["trace", "--system", "--max-events", "10"])).unwrap()
        else {
            panic!("expected trace")
        };
        assert_eq!(t.scope, ScopeArg::System);
        assert_eq!(t.max_events, Some(10));
    }

    #[test]
    fn system_scope_is_mutually_exclusive_with_pid_and_cgroup() {
        for extra in [
            vec!["--pid", "1"],
            vec!["--cgroup", "/sys/fs/cgroup/x"],
            vec!["--pid", "1", "--cgroup", "/sys/fs/cgroup/x"],
        ] {
            let mut argv = vec!["profile", "--system"];
            argv.extend(extra);
            assert!(
                matches!(parse(args(&argv)), Err(CliError::Usage { message: m, .. }) if m.contains("mutually exclusive")),
                "{argv:?}"
            );
        }
        assert!(
            matches!(parse(args(&["profile"])), Err(CliError::Usage { message: m, .. }) if m.contains("--system"))
        );
    }

    #[test]
    fn a_malformed_hook_symbol_is_a_usage_error_naming_the_spec() {
        assert!(matches!(
            parse(args(&["profile", "--pid", "1", "--hook-symbol", "X:bogus"])),
            Err(CliError::Usage { message: m, .. }) if m.contains("functionlist")
        ));
    }

    #[test]
    fn duration_accepts_bare_seconds_and_suffixes() {
        assert_eq!(parse_duration("30").unwrap(), Duration::from_secs(30));
        assert_eq!(parse_duration("30s").unwrap(), Duration::from_secs(30));
        assert_eq!(parse_duration("5m").unwrap(), Duration::from_secs(300));
        assert_eq!(parse_duration("1h").unwrap(), Duration::from_secs(3600));
        for bad in ["", "5x", "-1", "s", "1.5m"] {
            assert!(parse_duration(bad).is_err(), "{bad}");
        }
    }

    /// B2: absurd durations are usage errors, never clock overflows. A
    /// bare `u64::MAX` used to parse and then panic `inventory` in
    /// `Instant::now() + window`; a suffixed value whose seconds
    /// overflow `u64` is refused by the checked multiplication.
    #[test]
    fn huge_durations_are_refused_at_the_cli_boundary() {
        for bad in ["18446744073709551615", "99999999999999999h"] {
            let error = parse_duration(bad).expect_err("a huge duration must be refused");
            assert!(
                error.contains("exceeds the maximum") || error.contains("overflows"),
                "{bad}: {error}"
            );
        }
        // The bound itself is exact: the maximum parses, one past it
        // does not, in bare and suffixed spellings alike.
        assert_eq!(
            parse_duration(&MAX_DURATION_SECS.to_string()).unwrap(),
            Duration::from_secs(MAX_DURATION_SECS)
        );
        assert_eq!(
            parse_duration("8784h").unwrap(),
            Duration::from_secs(MAX_DURATION_SECS)
        );
        assert!(parse_duration(&(MAX_DURATION_SECS + 1).to_string()).is_err());
        assert!(parse_duration("8785h").is_err());
        // Huge values stay usage errors (exit 2 surfaces) on every
        // capture, not panics or late runtime failures.
        for argv in [
            vec![
                "profile",
                "--pid",
                "42",
                "--duration",
                "18446744073709551615",
            ],
            vec!["trace", "--pid", "42", "--duration", "99999999999999999h"],
            vec![
                "run",
                "--duration",
                "18446744073709551615",
                "--",
                "/bin/true",
            ],
            vec![
                "inventory",
                "--pid",
                "7",
                "--duration",
                "18446744073709551615",
            ],
            vec!["inventory", "--system", "--duration", "99999999999999999h"],
        ] {
            assert!(
                matches!(parse(args(&argv)), Err(CliError::Usage { message: m, .. }) if m.contains("--duration: invalid value")),
                "{argv:?}"
            );
        }
    }

    #[test]
    fn zero_duration_is_a_usage_error_on_every_capture_surface() {
        for argv in [
            vec!["profile", "--pid", "42", "--duration", "0"],
            vec!["profile", "--pid", "42", "--duration", "0s"],
            vec!["profile", "--pid", "42", "--duration", "0m"],
            vec!["trace", "--pid", "42", "--duration", "0"],
            vec!["run", "--duration", "0h", "--", "/bin/true"],
        ] {
            assert!(
                matches!(parse(args(&argv)), Err(CliError::Usage { message: m, .. }) if m.contains("--duration must be greater than zero")),
                "{argv:?}"
            );
        }
        // Non-zero durations still parse.
        let Command::Profile(a) =
            parse(args(&["profile", "--pid", "42", "--duration", "30"])).unwrap()
        else {
            panic!("expected profile")
        };
        assert_eq!(a.duration, Some(Duration::from_secs(30)));
    }

    #[test]
    fn profile_requires_exactly_one_scope_and_no_manifest() {
        let a = parse_capture(
            Kind::Profile,
            args(&[
                "--manifest",
                "m.json",
                "--pid",
                "12",
                "--duration",
                "2m",
                "-o",
                "out.json",
            ]),
        )
        .unwrap();
        assert_eq!(a.scope, ScopeArg::Pid(12));
        assert_eq!(a.duration, Some(Duration::from_secs(120)));
        // A manifest is now optional: the scan is the default discovery source.
        let scan_only = parse_capture(Kind::Profile, args(&["--pid", "1"])).unwrap();
        assert!(scan_only.manifests.is_empty() && scan_only.modules.is_empty());
        assert_eq!(
            scan_only.hooks,
            crate::discovery::hooks::HookRegistry::builtin()
        );
        assert!(
            matches!(parse_capture(Kind::Profile, args(&["--manifest", "m", "--pid", "1", "--cgroup", "/sys/fs/cgroup/x"])), Err(CliError::Usage { message: m, .. }) if m.contains("mutually exclusive"))
        );
        assert!(
            matches!(parse_capture(Kind::Profile, args(&["--manifest", "m"])), Err(CliError::Usage { message: m, .. }) if m.contains("exactly one of --pid, --cgroup, or --system"))
        );
    }

    #[test]
    fn removed_flags_get_a_named_hint() {
        for flag in ["--provenance-module", "--trusted-workload"] {
            let err = parse_capture(
                Kind::Profile,
                args(&["--manifest", "m", "--pid", "1", flag, "x"]),
            )
            .unwrap_err();
            assert!(
                matches!(err, CliError::Usage { message: m, .. } if m.contains("removed in productization slice 1a")),
                "{flag}"
            );
        }
        assert!(
            matches!(parse_capture(Kind::Profile, args(&["--manifest", "m", "--pid", "1", "--mode", "trace"])), Err(CliError::Usage { message: m, .. }) if m.contains("trace is a subcommand"))
        );
    }

    #[test]
    fn trace_rejects_mode_and_accepts_the_rest() {
        assert!(matches!(
            parse_capture(
                Kind::Trace,
                args(&["--manifest", "m", "--pid", "1", "--mode", "metrics"])
            ),
            Err(CliError::Usage { .. })
        ));
        let a = parse_capture(
            Kind::Trace,
            args(&[
                "--manifest",
                "m",
                "--cgroup",
                "/sys/fs/cgroup/x",
                "--unsafe-unvalidated-metadata",
            ]),
        )
        .unwrap();
        assert!(a.unsafe_requested);
        assert_eq!(a.scope, ScopeArg::Cgroup(PathBuf::from("/sys/fs/cgroup/x")));
    }

    #[test]
    fn trace_takes_a_max_events_bound_and_profile_refuses_it() {
        let a = parse_capture(Kind::Trace, args(&["--pid", "1", "--max-events", "1"])).unwrap();
        assert_eq!(a.max_events, Some(1));
        assert!(matches!(
            parse_capture(
                Kind::Profile,
                args(&["--pid", "1", "--max-events", "1"])
            ),
            Err(CliError::Usage { message: m, .. }) if m.contains("--max-events is a trace option")
        ));
        assert!(matches!(
            parse_capture(Kind::Trace, args(&["--pid", "1", "--max-events", "x"])),
            Err(CliError::Usage { message: m, .. }) if m.contains("invalid number")
        ));
        assert!(matches!(
            parse_capture(Kind::Trace, args(&["--pid", "1", "--max-events", "0"])),
            Err(CliError::Usage { message: m, .. }) if m.contains("must be greater than zero")
        ));
    }

    #[test]
    fn max_scan_pids_is_an_optional_shared_capture_bound() {
        let Command::Profile(a) = parse(args(&[
            "profile",
            "--cgroup",
            "/x",
            "--max-scan-pids",
            "64",
        ]))
        .unwrap() else {
            panic!("expected profile")
        };
        assert_eq!(a.max_scan_pids, Some(64));
        let Command::Profile(bare) = parse(args(&["profile", "--cgroup", "/x"])).unwrap() else {
            panic!("expected profile")
        };
        assert_eq!(bare.max_scan_pids, None);
        // A shared capture option, like --ring-bytes: trace and run take it too.
        let Command::Trace(t) =
            parse(args(&["trace", "--pid", "42", "--max-scan-pids", "64"])).unwrap()
        else {
            panic!("expected trace")
        };
        assert_eq!(t.max_scan_pids, Some(64));
        let Command::Run(r) = parse(args(&["run", "--max-scan-pids", "64", "--", "true"])).unwrap()
        else {
            panic!("expected run")
        };
        assert_eq!(r.max_scan_pids, Some(64));
        assert!(matches!(
            parse(args(&["profile", "--pid", "42", "--max-scan-pids", "x"])),
            Err(CliError::Usage { message: m, .. }) if m.contains("invalid number")
        ));
        assert!(matches!(
            parse(args(&["profile", "--pid", "42", "--max-scan-pids", "0"])),
            Err(CliError::Usage { message: m, .. }) if m.contains("must be greater than zero")
        ));
        for help in [
            PROFILE_HELP.to_string(),
            INSPECT_HELP.to_string(),
            HelpTopic::Inventory.text(),
        ] {
            assert!(
                help.contains("--max-scan-pids"),
                "help names the scan cap flag"
            );
        }
    }

    #[test]
    fn metrics_counter_capabilities_accept_all_three_modes() {
        use std::os::unix::ffi::OsStringExt as _;
        let child = vec![
            OsString::from("/bin/echo"),
            OsString::from("--counter-mode"),
            OsString::from("latency"),
            OsString::from("--mode"),
            OsString::from("profile"),
            OsString::from_vec(b"child-\xff".to_vec()),
        ];
        for (mode, expected) in [
            ("counts", CounterMode::Counts),
            ("timestamps", CounterMode::Timestamps),
            ("latency", CounterMode::Latency),
        ] {
            for options in [
                ["--mode", "metrics", "--counter-mode", mode],
                ["--counter-mode", mode, "--mode", "metrics"],
            ] {
                let mut profile = vec!["profile", "--pid", "42"];
                profile.extend_from_slice(&options);
                let parsed = parse(args(&profile)).unwrap_or_else(|error| {
                    panic!("profile metrics must accept {mode}, {options:?}: {error:?}")
                });
                let Command::Profile(profile) = parsed else {
                    panic!("counter selection must remain a profile capture");
                };
                assert_eq!(profile.kind, Kind::Profile);
                assert_eq!(profile.scope, ScopeArg::Pid(42));
                assert!(profile.metrics && !profile.unsafe_requested);
                assert_eq!(profile.counter_mode, Some(expected));
                assert_eq!(profile.attach_backend, BackendSelection::Auto);

                let mut run = vec![OsString::from("run")];
                run.extend(options.iter().map(|option| OsString::from(*option)));
                run.push(OsString::from("--"));
                run.extend(child.iter().cloned());
                let parsed = parse(run).unwrap_or_else(|error| {
                    panic!("run metrics must accept {mode}, {options:?}: {error:?}")
                });
                let Command::Run(run) = parsed else {
                    panic!("counter selection must retain the owned run surface");
                };
                assert_eq!(run.kind, Kind::Profile);
                assert!(run.metrics && !run.unsafe_requested);
                assert_eq!(run.counter_mode, Some(expected));
                assert_eq!(run.pause, PausePolicy::Auto);
                assert_eq!(run.attach_backend, BackendSelection::Auto);
                assert_eq!(run.command, child, "child flags and bytes belong after --");
            }
        }
    }
