
    #[test]
    fn metrics_counter_capabilities_refuse_nonmetrics_and_repeats() {
        // Omission keeps the legacy path, rather than selecting the default
        // CounterMode variant as a new measurement request.
        for (argv, metrics) in [
            (vec!["profile", "--pid", "42"], false),
            (vec!["profile", "--pid", "42", "--mode", "metrics"], true),
        ] {
            let Command::Profile(profile) = parse(args(&argv)).unwrap() else {
                panic!("expected legacy profile surface");
            };
            assert_eq!(profile.kind, Kind::Profile);
            assert_eq!(profile.metrics, metrics);
            assert_eq!(profile.counter_mode, None);
            assert!(!profile.unsafe_requested);
            assert_eq!(profile.scope, ScopeArg::Pid(42));
        }
        for (argv, metrics) in [
            (
                vec!["run", "--", "/bin/echo", "--counter-mode", "counts"],
                false,
            ),
            (
                vec![
                    "run",
                    "--mode",
                    "metrics",
                    "--",
                    "/bin/echo",
                    "--counter-mode",
                    "counts",
                ],
                true,
            ),
        ] {
            let Command::Run(run) = parse(args(&argv)).unwrap() else {
                panic!("expected legacy owned run surface");
            };
            assert_eq!(run.kind, Kind::Profile);
            assert_eq!(run.metrics, metrics);
            assert_eq!(run.counter_mode, None);
            assert!(!run.unsafe_requested);
            assert_eq!(run.pause, PausePolicy::Auto);
            assert_eq!(run.command, ["/bin/echo", "--counter-mode", "counts"]);
        }

        let refuses = |argv: &[&str], reasons: &[&str]| {
            let error = parse(args(argv)).expect_err("counter option combination must refuse");
            let CliError::Usage { message, .. } = error else {
                panic!("{argv:?}: expected usage refusal, got {error:?}");
            };
            for reason in reasons {
                assert!(
                    message.contains(reason),
                    "{argv:?}: refusal must explain {reason:?}, got {message:?}"
                );
            }
        };
        for mode in ["counts", "timestamps", "latency"] {
            refuses(
                &["inventory", "--pid", "42", "--counter-mode", mode],
                &["--counter-mode"],
            );
            for argv in [
                vec!["profile", "--pid", "42", "--counter-mode", mode],
                vec![
                    "profile",
                    "--pid",
                    "42",
                    "--mode",
                    "profile",
                    "--counter-mode",
                    mode,
                ],
                vec![
                    "profile",
                    "--counter-mode",
                    mode,
                    "--mode",
                    "profile",
                    "--pid",
                    "42",
                ],
                vec!["trace", "--pid", "42", "--counter-mode", mode],
                vec!["run", "--counter-mode", mode, "--", "/bin/true"],
                vec!["run", "--trace", "--counter-mode", mode, "--", "/bin/true"],
                vec!["run", "--counter-mode", mode, "--trace", "--", "/bin/true"],
            ] {
                refuses(&argv, &["--counter-mode", "metrics"]);
            }
            for argv in [
                vec![
                    "profile",
                    "--pid",
                    "42",
                    "--mode",
                    "metrics",
                    "--unsafe-unvalidated-metadata",
                    "--counter-mode",
                    mode,
                ],
                vec![
                    "profile",
                    "--pid",
                    "42",
                    "--counter-mode",
                    mode,
                    "--mode",
                    "metrics",
                    "--unsafe-unvalidated-metadata",
                ],
                vec![
                    "run",
                    "--mode",
                    "metrics",
                    "--unsafe-unvalidated-metadata",
                    "--counter-mode",
                    mode,
                    "--",
                    "/bin/true",
                ],
                vec![
                    "run",
                    "--counter-mode",
                    mode,
                    "--mode",
                    "metrics",
                    "--unsafe-unvalidated-metadata",
                    "--",
                    "/bin/true",
                ],
            ] {
                refuses(&argv, &["--counter-mode", "unsafe"]);
            }
            refuses(
                &[
                    "profile",
                    "--pid",
                    "42",
                    "--mode",
                    "metrics",
                    "--counter-mode",
                    mode,
                    "--counter-mode",
                    mode,
                ],
                &["--counter-mode", "twice"],
            );
            refuses(
                &[
                    "run",
                    "--mode",
                    "metrics",
                    "--counter-mode",
                    mode,
                    "--counter-mode",
                    "latency",
                    "--",
                    "/bin/true",
                ],
                &["--counter-mode", "twice"],
            );
        }
        for mode in ["", "count", "COUNTS", "unknown"] {
            refuses(
                &[
                    "profile",
                    "--pid",
                    "42",
                    "--mode",
                    "metrics",
                    "--counter-mode",
                    mode,
                ],
                &["--counter-mode", "invalid"],
            );
            refuses(
                &[
                    "run",
                    "--mode",
                    "metrics",
                    "--counter-mode",
                    mode,
                    "--",
                    "/bin/true",
                ],
                &["--counter-mode", "invalid"],
            );
        }
        for argv in [
            vec![
                "profile",
                "--pid",
                "42",
                "--mode",
                "metrics",
                "--counter-mode",
            ],
            vec!["run", "--mode", "metrics", "--counter-mode"],
        ] {
            refuses(&argv, &["--counter-mode", "value"]);
        }
    }

    #[test]
    fn select_endpoint_accepts_one_function_on_profile_and_run_metrics() {
        // 6.15 CLI selection: one endpoint function name rides a
        // metrics+counter capture; omission keeps legacy behavior.
        for options in [
            vec![
                "profile",
                "--pid",
                "42",
                "--mode",
                "metrics",
                "--counter-mode",
                "counts",
                "--select-endpoint",
                "C_Sign",
            ],
            vec![
                "profile",
                "--select-endpoint",
                "C_Sign",
                "--counter-mode",
                "latency",
                "--mode",
                "metrics",
                "--pid",
                "42",
            ],
        ] {
            let Command::Profile(profile) = parse(args(&options)).unwrap_or_else(|error| {
                panic!("profile metrics must accept --select-endpoint, {options:?}: {error:?}")
            }) else {
                panic!("endpoint selection must remain a profile capture");
            };
            assert_eq!(profile.kind, Kind::Profile);
            assert!(profile.metrics);
            assert!(profile.counter_mode.is_some());
            assert_eq!(profile.select_endpoint.as_deref(), Some("C_Sign"));
        }
        // The child owns everything after `--`: its flags and bytes are
        // never consumed as an endpoint selection.
        let child = ["--select-endpoint", "C_Verify"];
        let argv: Vec<String> = ["run", "--mode", "metrics", "--counter-mode", "timestamps"]
            .into_iter()
            .map(str::to_string)
            .chain(["--".to_string(), "/bin/echo".to_string()])
            .chain(child.iter().map(|word| word.to_string()))
            .collect();
        let Command::Run(run) = parse(argv).unwrap_or_else(|error| {
            panic!("run metrics must accept a child carrying the flag bytes: {error:?}")
        }) else {
            panic!("endpoint selection must retain the owned run surface");
        };
        assert_eq!(run.select_endpoint, None);
        assert_eq!(
            run.command,
            [
                OsString::from("/bin/echo"),
                OsString::from("--select-endpoint"),
                OsString::from("C_Verify")
            ]
        );

        let argv = vec![
            "run",
            "--mode",
            "metrics",
            "--counter-mode",
            "latency",
            "--select-endpoint",
            "C_Encrypt",
            "--",
            "/bin/true",
        ];
        let Command::Run(run) = parse(args(&argv)).unwrap_or_else(|error| {
            panic!("run metrics must accept --select-endpoint, {argv:?}: {error:?}")
        }) else {
            panic!("endpoint selection must retain the owned run surface");
        };
        assert_eq!(run.kind, Kind::Profile);
        assert!(run.metrics);
        assert_eq!(run.select_endpoint.as_deref(), Some("C_Encrypt"));
        // Omission keeps the legacy path: no selection rides along.
        let Command::Profile(legacy) = parse(args(&[
            "profile",
            "--pid",
            "42",
            "--mode",
            "metrics",
            "--counter-mode",
            "counts",
        ]))
        .unwrap() else {
            panic!("expected legacy profile surface");
        };
        assert_eq!(legacy.select_endpoint, None);
    }

    #[test]
    fn select_endpoint_refuses_nonmetrics_repeats_and_bad_values() {
        let refuses = |argv: &[&str], reasons: &[&str]| {
            let error = parse(args(argv)).expect_err("endpoint selection must refuse");
            let CliError::Usage { message, .. } = error else {
                panic!("{argv:?}: expected usage refusal, got {error:?}");
            };
            for reason in reasons {
                assert!(
                    message.contains(reason),
                    "{argv:?}: refusal must explain {reason:?}, got {message:?}"
                );
            }
        };
        // Without metrics+counter selection the flag has no broad to detail.
        for argv in [
            vec!["profile", "--pid", "42", "--select-endpoint", "C_Sign"],
            vec![
                "profile",
                "--pid",
                "42",
                "--mode",
                "profile",
                "--select-endpoint",
                "C_Sign",
            ],
            vec![
                "profile",
                "--pid",
                "42",
                "--mode",
                "metrics",
                "--select-endpoint",
                "C_Sign",
            ],
            vec!["trace", "--pid", "42", "--select-endpoint", "C_Sign"],
            vec![
                "run",
                "--trace",
                "--select-endpoint",
                "C_Sign",
                "--",
                "/bin/true",
            ],
            vec!["run", "--select-endpoint", "C_Sign", "--", "/bin/true"],
        ] {
            refuses(&argv, &["--select-endpoint", "--counter-mode", "metrics"]);
        }
        // A counter-mode trace still refuses: selection details a metrics broad.
        refuses(
            &[
                "run",
                "--trace",
                "--mode",
                "metrics",
                "--counter-mode",
                "counts",
                "--select-endpoint",
                "C_Sign",
                "--",
                "/bin/true",
            ],
            &["--counter-mode", "metrics"],
        );
        // Scalar like the rest: repeats, empties and missing values refuse.
        refuses(
            &[
                "profile",
                "--pid",
                "42",
                "--mode",
                "metrics",
                "--counter-mode",
                "counts",
                "--select-endpoint",
                "C_Sign",
                "--select-endpoint",
                "C_Verify",
            ],
            &["--select-endpoint", "twice"],
        );
        refuses(
            &[
                "run",
                "--mode",
                "metrics",
                "--counter-mode",
                "counts",
                "--select-endpoint",
                "C_Sign",
                "--select-endpoint",
                "C_Sign",
                "--",
                "/bin/true",
            ],
            &["--select-endpoint", "twice"],
        );
        refuses(
            &[
                "profile",
                "--pid",
                "42",
                "--mode",
                "metrics",
                "--counter-mode",
                "counts",
                "--select-endpoint",
                "",
            ],
            &["--select-endpoint", "invalid"],
        );
        refuses(
            &[
                "profile",
                "--pid",
                "42",
                "--mode",
                "metrics",
                "--counter-mode",
                "counts",
                "--select-endpoint",
            ],
            &["--select-endpoint", "value"],
        );
        // Inventory owns no counter broad: the flag is not its option.
        refuses(
            &["inventory", "--pid", "42", "--select-endpoint", "C_Sign"],
            &["--select-endpoint"],
        );
    }

    #[test]
    fn select_endpoint_is_documented_on_profile_and_run_help() {
        for (topic, help) in [("profile", PROFILE_HELP), ("run", RUN_HELP)] {
            assert!(
                help.contains("--select-endpoint"),
                "{topic} help must document the endpoint-selection flag"
            );
        }
        assert!(
            !trace_help().contains("--select-endpoint"),
            "trace streams raw events and must not offer endpoint selection"
        );
    }

    #[test]
    fn attach_backend_flag_selects_the_static_backend_on_every_capture_surface() {
        let Command::Profile(a) = parse(args(&[
            "profile",
            "--pid",
            "42",
            "--attach-backend",
            "multi",
        ]))
        .unwrap() else {
            panic!("expected profile")
        };
        assert_eq!(a.attach_backend, BackendSelection::Multi);
        let Command::Trace(a) = parse(args(&[
            "trace",
            "--pid",
            "42",
            "--attach-backend",
            "singles",
        ]))
        .unwrap() else {
            panic!("expected trace")
        };
        assert_eq!(a.attach_backend, BackendSelection::Singles);
        let Command::Run(a) =
            parse(args(&["run", "--attach-backend", "multi", "--", "true"])).unwrap()
        else {
            panic!("expected run")
        };
        assert_eq!(a.attach_backend, BackendSelection::Multi);
        let Command::Profile(a) = parse(args(&["profile", "--pid", "42"])).unwrap() else {
            panic!("expected profile")
        };
        assert_eq!(a.attach_backend, BackendSelection::Auto);
        assert!(matches!(
            parse(args(&["profile", "--pid", "42", "--attach-backend", "uprobe-multi"])),
            Err(CliError::Usage { message: m, .. }) if m.contains("--attach-backend: invalid value")
        ));
        for help in [
            PROFILE_HELP.to_string(),
            trace_help(),
            RUN_HELP.to_string(),
            HelpTopic::Inventory.text(),
        ] {
            assert!(
                help.contains("--attach-backend"),
                "help names the backend flag"
            );
        }
    }

    #[test]
    fn run_takes_capture_options_a_pause_policy_and_the_trailing_command() {
        let Command::Run(a) = parse(args(&[
            "run",
            "--module",
            "/opt/a.so",
            "--manifest",
            "/tmp/m.json",
            "--hook-symbol",
            "V_GetTable:interface",
            "--mode",
            "metrics",
            "--duration",
            "5m",
            "-o",
            "out.json",
            "--unsafe-unvalidated-metadata",
            "--pause",
            "always",
            "--kill-on-timeout",
            "--",
            "/usr/bin/app",
            "--pid",
            "7",
        ]))
        .unwrap() else {
            panic!("expected run")
        };
        assert_eq!(a.kind, Kind::Profile);
        assert_eq!(a.modules, vec![PathBuf::from("/opt/a.so")]);
        assert_eq!(a.manifests, vec![PathBuf::from("/tmp/m.json")]);
        assert_eq!(a.hooks.abi("V_GetTable"), Some(HookAbi::Interface));
        assert!(a.metrics);
        assert_eq!(a.duration, Some(Duration::from_secs(300)));
        assert_eq!(a.out, Some(PathBuf::from("out.json")));
        assert!(a.unsafe_requested);
        assert_eq!(a.pause, PausePolicy::Always);
        assert!(a.kill_on_timeout);
        // Everything after `--` is the command verbatim, flags included: the
        // observer must never consume an argument meant for the child.
        assert_eq!(a.command, ["/usr/bin/app", "--pid", "7"]);
    }

    #[test]
    fn run_verbose_parses_short_and_long_and_defaults_off() {
        let Command::Run(a) = parse(args(&["run", "--", "/bin/true"])).unwrap() else {
            panic!("expected run")
        };
        assert!(!a.verbose);
        for flag in ["-v", "--verbose"] {
            let Command::Run(a) = parse(args(&["run", flag, "--", "/bin/true"])).unwrap() else {
                panic!("expected run")
            };
            assert!(a.verbose, "{flag} must opt in");
            assert_eq!(a.command, ["/bin/true"]);
        }
        // A `-v` after `--` is the child's own argument, never the flag.
        let Command::Run(a) = parse(args(&["run", "--", "/bin/true", "-v"])).unwrap() else {
            panic!("expected run")
        };
        assert!(!a.verbose);
        assert_eq!(a.command, ["/bin/true", "-v"]);
        // Shortened help since CLI-1: usage lines carry `[-v]`, the prose
        // names both spellings; topics keep the same shapes.
        for (topic, help) in [("global", USAGE), ("run", RUN_HELP)] {
            assert!(
                help.contains("[-v]"),
                "{topic} help must advertise the verbose flag"
            );
            assert!(
                help.contains("-v, --verbose"),
                "{topic} help must name both verbose spellings"
            );
        }
    }

    #[test]
    fn run_user_parses_name_and_uid_and_defaults_off() {
        let Command::Run(a) = parse(args(&["run", "--", "/bin/true"])).unwrap() else {
            panic!("expected run")
        };
        assert_eq!(a.user, None);
        for value in ["alice", "1000", "0", "root"] {
            let Command::Run(a) =
                parse(args(&["run", "--user", value, "--", "/bin/true"])).unwrap()
            else {
                panic!("expected run")
            };
            assert_eq!(
                a.user.as_deref(),
                Some(std::ffi::OsStr::new(value)),
                "{value}"
            );
            assert_eq!(a.command, ["/bin/true"]);
        }
        // A `--user` after `--` is the child's own argument, never the flag.
        let Command::Run(a) = parse(args(&["run", "--", "/bin/true", "--user", "alice"])).unwrap()
        else {
            panic!("expected run")
        };
        assert_eq!(a.user, None);
        assert_eq!(a.command, ["/bin/true", "--user", "alice"]);
        // Shortened help since CLI-1: global usage names the flag, the
        // document sentence and example live in the run topic.
        for (topic, help) in [("global", USAGE), ("run", RUN_HELP)] {
            assert!(
                help.contains("[--user <name|uid>]"),
                "{topic} help must advertise the user flag"
            );
        }
        assert!(
            RUN_HELP.contains("--user <name|uid> (root only, like strace -u)"),
            "run help must document the user flag"
        );
        assert!(
            RUN_HELP.contains(
                "sudo p11scope run --pause auto --user alice -- pkcs11-tool --module ... -L"
            ),
            "run help must carry the --user example"
        );
    }

    #[test]
    fn run_user_refusals_name_the_flag() {
        let Err(CliError::Usage { message, .. }) = parse(args(&[
            "run",
            "--user",
            "alice",
            "--user",
            "bob",
            "--",
            "/bin/true",
        ])) else {
            panic!("--user given twice must be refused");
        };
        assert_eq!(message, "--user given twice");
        let Err(CliError::Usage { message, .. }) = parse(args(&["run", "--user"])) else {
            panic!("--user without a value must be refused");
        };
        assert_eq!(message, "--user requires a value");
        let Err(CliError::Usage { message, .. }) =
            parse(args(&["run", "--user", "", "--", "/bin/true"]))
        else {
            panic!("--user with an empty value must be refused");
        };
        assert_eq!(message, "--user requires a non-empty value");
        // `--user` is a `run` option everywhere else, like `--pause`.
        let Err(CliError::Usage { message, .. }) =
            parse(args(&["profile", "--pid", "42", "--user", "alice"]))
        else {
            panic!("--user outside run must be refused");
        };
        assert!(
            message.contains("--user is a `p11scope run` option"),
            "{message:?}"
        );
    }

    /// M-9: paths and the `run` command are bytes; they survive parsing
    /// exactly, and a non-UTF-8 flag or number is a usage error.
    #[test]
    fn non_utf8_paths_and_run_arguments_pass_through_byte_for_byte() {
        use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
        let bytes = |raw: &[u8]| OsString::from_vec(raw.to_vec());
        let module = bytes(b"/opt/caf\xe9/pkcs11.so");
        let Command::Run(a) = parse([
            OsString::from("run"),
            OsString::from("--module"),
            module.clone(),
            OsString::from("-o"),
            bytes(b"out-\xff.json"),
            OsString::from("--"),
            OsString::from("/bin/echo"),
            bytes(b"caf\xe9"),
        ])
        .unwrap() else {
            panic!("expected run")
        };
        assert_eq!(a.modules, vec![PathBuf::from(module)]);
        assert_eq!(a.out.unwrap().as_os_str().as_bytes(), b"out-\xff.json");
        assert_eq!(
            a.command,
            vec![OsString::from("/bin/echo"), bytes(b"caf\xe9")]
        );

        let Command::Profile(p) = parse([
            OsString::from("profile"),
            OsString::from("--cgroup"),
            bytes(b"/sys/fs/cgroup/\xe9.slice"),
        ])
        .unwrap() else {
            panic!("expected profile")
        };
        assert_eq!(
            p.scope,
            ScopeArg::Cgroup(PathBuf::from(bytes(b"/sys/fs/cgroup/\xe9.slice")))
        );

        for argv in [
            vec![bytes(b"prof\xe9le")],
            vec![
                OsString::from("profile"),
                OsString::from("--pid"),
                bytes(b"1\xe9"),
            ],
            vec![
                OsString::from("profile"),
                OsString::from("--pid"),
                OsString::from("1"),
                bytes(b"--\xe9"),
            ],
        ] {
            assert!(
                matches!(parse(argv.clone()), Err(CliError::Usage { .. })),
                "{argv:?}"
            );
        }
    }

    #[test]
    fn run_trace_selects_the_trace_kind_and_omitted_pause_is_auto() {
        let Command::Run(a) = parse(args(&["run", "--trace", "--", "/bin/true"])).unwrap() else {
            panic!("expected run")
        };
        assert_eq!(a.kind, Kind::Trace);
        assert_eq!(a.pause, PausePolicy::Auto);
        assert!(!a.kill_on_timeout);
        assert!(!a.metrics);
        assert_eq!(a.command, ["/bin/true"]);
        // `--trace` streams raw events, so it has no `--mode`, whichever order
        // the two are typed in.
        for both in [
            vec!["run", "--trace", "--mode", "metrics", "--", "/bin/true"],
            vec!["run", "--mode", "metrics", "--trace", "--", "/bin/true"],
        ] {
            assert!(
                matches!(parse(args(&both)), Err(CliError::Usage { message: m, .. }) if m.contains("has no --mode")),
                "{both:?}"
            );
        }
    }

    #[test]
    fn run_rejects_scope_flags_an_empty_command_and_unknown_pause_values() {
        for scoped in [
            vec!["run", "--pid", "1", "--", "/bin/true"],
            vec!["run", "--cgroup", "/sys/fs/cgroup/x", "--", "/bin/true"],
            vec!["run", "--system", "--", "/bin/true"],
        ] {
            assert!(
                matches!(parse(args(&scoped)), Err(CliError::Usage { message: m, .. }) if m.contains("run has no --pid, --cgroup, or --system")),
                "{scoped:?}"
            );
        }
        for empty in [
            vec!["run"],
            vec!["run", "--pause", "auto"],
            vec!["run", "--"],
            vec!["run", "--", ""],
        ] {
            assert!(
                matches!(parse(args(&empty)), Err(CliError::Usage { message: m, .. }) if m.contains("-- CMD [ARGS...]")),
                "{empty:?}"
            );
        }
        assert!(matches!(
            parse(args(&["run", "--pause", "sometimes", "--", "/bin/true"])),
            Err(CliError::Usage { message: m, .. }) if m.contains("never|auto|always")
        ));
        assert!(matches!(
            parse(args(&["run", "--pause"])),
            Err(CliError::Usage { message: m, .. }) if m.contains("--pause requires a value")
        ));
        assert_eq!(
            parse(args(&["run", "--help"])).unwrap_err(),
            CliError::Help(HelpTopic::Run)
        );
    }

    #[test]
    fn pause_is_a_run_only_option() {
        for elsewhere in [
            vec!["profile", "--pid", "1", "--pause", "auto"],
            vec!["trace", "--pid", "1", "--pause", "never"],
            vec!["inspect", "--pid", "1", "--pause", "always"],
            vec!["doctor", "--pause", "auto"],
        ] {
            assert!(
                matches!(parse(args(&elsewhere)), Err(CliError::Usage { message: m, .. }) if m.contains("`p11scope run`")),
                "{elsewhere:?}"
            );
        }
    }

    #[test]
    fn each_pause_policy_spelling_parses_exactly() {
        for (spelling, expected) in [
            ("never", PausePolicy::Never),
            ("auto", PausePolicy::Auto),
            ("always", PausePolicy::Always),
        ] {
            let Command::Run(a) =
                parse(args(&["run", "--pause", spelling, "--", "/bin/true"])).unwrap()
            else {
                panic!("expected run")
            };
            assert_eq!(a.pause, expected, "{spelling}");
        }
    }

    #[test]
    fn help_is_not_an_error() {
        assert_eq!(
            parse_capture(Kind::Profile, args(&["--help"])).unwrap_err(),
            CliError::Help(HelpTopic::Profile)
        );
    }

    #[test]
    fn subcommand_help_is_scoped_to_that_subcommand() {
        // `profile --help` shows its own scope, never another subcommand's
        // usage; `doctor --help` likewise.
        let profile = HelpTopic::Profile.text();
        assert!(profile.contains("[--pid"), "{profile}");
        assert!(!profile.contains("p11scope trace"), "{profile}");
        let doctor = HelpTopic::Doctor.text();
        assert!(doctor.contains("p11scope doctor"), "{doctor}");
        assert!(!doctor.contains("p11scope profile"), "{doctor}");
        assert!(!doctor.contains("p11scope trace"), "{doctor}");
        // Every `--help` routes to its own topic.
        for (argv, topic) in [
            (vec!["profile", "--help"], HelpTopic::Profile),
            (vec!["trace", "--help"], HelpTopic::Trace),
            (vec!["run", "--help"], HelpTopic::Run),
            (vec!["inspect", "--help"], HelpTopic::Inspect),
            (vec!["doctor", "--help"], HelpTopic::Doctor),
            (vec!["inventory", "--help"], HelpTopic::Inventory),
            (
                vec!["inventory", "diff", "--help"],
                HelpTopic::InventoryDiff,
            ),
            (
                vec!["inventory", "cbom", "--help"],
                HelpTopic::InventoryCbom,
            ),
            (vec!["--help"], HelpTopic::Global),
            (vec!["-h"], HelpTopic::Global),
        ] {
            assert_eq!(
                parse(args(&argv)).unwrap_err(),
                CliError::Help(topic),
                "{argv:?}"
            );
        }
        // Scoped guidance carries its own example. Capture helps name the
        // offline helper for providers that build their table at run time;
        // doctor (no capture) names no helper workflow.
        for topic in [
            HelpTopic::Profile,
            HelpTopic::Trace,
            HelpTopic::Run,
            HelpTopic::Inspect,
        ] {
            let text = topic.text();
            assert!(text.contains("example"), "{topic:?}");
            assert!(
                text.contains(
                    "Providers that build the table at run time need a manifest: run \
                     p11scope-discover --module <provider.so> -o <manifest.json> and pass \
                     --manifest <manifest.json>."
                ),
                "{topic:?}"
            );
        }
        let doctor = HelpTopic::Doctor.text();
        assert!(doctor.contains("example"), "Doctor");
        assert!(!doctor.contains("p11scope-discover"), "Doctor");
    }
