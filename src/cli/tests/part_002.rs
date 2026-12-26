
    #[test]
    fn inventory_endpoint_policy_refuses_invalid_and_duplicate_values() {
        for value in ["0", "131073", "4294967296", "18446744073709551615"] {
            assert!(
                matches!(
                    parse(args(&["inventory", "--system", "--max-endpoints", value])),
                    Err(CliError::Usage { message, .. })
                        if message.contains("--max-endpoints") && message.contains("1-131072")
                ),
                "out-of-policy endpoint budget {value} names the accepted range"
            );
        }
        for value in ["oops", "1.5", "18446744073709551616"] {
            assert!(
                matches!(
                    parse(args(&["inventory", "--system", "--max-endpoints", value])),
                    Err(CliError::Usage { message, .. })
                        if message.contains("--max-endpoints") && message.contains("invalid number")
                ),
                "malformed endpoint budget {value} names the numeric error"
            );
        }
        assert!(matches!(
            parse(args(&[
                "inventory", "--system", "--max-endpoints", "4097", "--max-endpoints", "8192"
            ])),
            Err(CliError::Usage { message, .. }) if message.contains("--max-endpoints given twice")
        ));
    }

    #[test]
    fn max_endpoints_is_inventory_only_and_its_help_names_the_policy() {
        for command in ["inspect", "profile", "trace"] {
            assert!(matches!(
                parse(args(&[command, "--system", "--max-endpoints", "8192"])),
                Err(CliError::Usage { message, .. }) if message.contains("--max-endpoints")
            ));
        }
        assert!(matches!(
            parse(args(&["run", "--max-endpoints", "8192", "--", "/bin/true"])),
            Err(CliError::Usage { message, .. }) if message.contains("--max-endpoints")
        ));
        let help = HelpTopic::Inventory.text();
        assert!(help.contains("[--max-endpoints <n>]"), "{help}");
        // The line carries the live budget constants, never a hard-coded
        // copy, so a limit change moves the help with it.
        assert!(
            help.contains(&format!(
                "1-{}, default {}",
                crate::capacity::MAX_INVENTORY_ENDPOINT_LIMIT,
                crate::capacity::DEFAULT_INVENTORY_ENDPOINT_LIMIT
            )),
            "{help}"
        );
        assert!(!help.contains("1..=8192"), "{help}");
    }

    #[test]
    fn inventory_endpoint_policy_admits_the_raised_ceiling() {
        for endpoints in [20_000_u64, 32_768, 131_072] {
            let value = endpoints.to_string();
            let parsed = parse(args(&["inventory", "--system", "--max-endpoints", &value]));
            let Ok(Command::Inventory(parsed)) = parsed else {
                panic!("raised endpoint budget {endpoints}: {parsed:?}");
            };
            assert_eq!(parsed.max_endpoints, Some(endpoints));
            let budget = crate::capacity::inventory_endpoint_budget(parsed.max_endpoints).unwrap();
            assert_eq!(budget.endpoint_limit(), endpoints);
        }
        assert!(matches!(
            parse(args(&["inventory", "--system", "--max-endpoints", "131073"])),
            Err(CliError::Usage { message, .. })
                if message.contains("--max-endpoints") && message.contains("1-131072")
        ));
        let help = HelpTopic::Inventory.text();
        assert!(
            help.contains("1-131072") && help.contains("32768"),
            "help must name the raised policy"
        );
    }

    #[test]
    fn inventory_parses_scope_duration_and_output() {
        let Command::Inventory(i) = parse(args(&[
            "inventory",
            "--pid",
            "7",
            "--duration",
            "60s",
            "-o",
            "inventory.json",
        ]))
        .unwrap() else {
            panic!("expected inventory")
        };
        assert_eq!(i.scope, ScopeArg::Pid(7));
        assert_eq!(i.duration, Some(Duration::from_secs(60)));
        assert_eq!(i.out, Some(PathBuf::from("inventory.json")));
        assert!(!i.json);
        let Command::Inventory(i) = parse(args(&[
            "inventory",
            "--system",
            "--json",
            "--max-scan-pids",
            "8",
            "--duration",
            "5m",
        ]))
        .unwrap() else {
            panic!("expected inventory")
        };
        assert_eq!(i.scope, ScopeArg::System);
        assert!(i.json);
        assert_eq!(i.max_scan_pids, Some(8));
        assert_eq!(i.duration, Some(Duration::from_secs(300)));
        assert_eq!(i.out, None);
        // No scope at all names both spellings.
        assert!(
            matches!(parse(args(&["inventory"])), Err(CliError::Usage { message: m, .. })
                if m.contains("--pid") && m.contains("--system"))
        );
        // The mutual-exclusion refusal names both flags, whichever order.
        for argv in [
            vec!["inventory", "--pid", "7", "--system"],
            vec!["inventory", "--system", "--pid", "7"],
        ] {
            assert!(
                matches!(parse(args(&argv)), Err(CliError::Usage { message: m, .. })
                    if m.contains("--pid") && m.contains("--system") && m.contains("mutually exclusive")),
                "{argv:?}"
            );
        }
    }

    /// 2.40: the missing-scope refusal uses one wording on every
    /// scoped command, from the one scope resolver.
    #[test]
    fn missing_scope_uses_one_wording_on_every_scoped_command() {
        for argv in [
            vec!["inventory"],
            vec!["inspect"],
            vec!["profile", "--manifest", "m"],
            vec!["trace"],
        ] {
            assert!(
                matches!(parse(args(&argv)), Err(CliError::Usage { message: m, .. }) if m.contains("exactly one of")),
                "{argv:?}"
            );
        }
    }

    /// Task 6 C5.1: `--capture auto|scan|native`, default `auto` (plan
    /// §10 ruling D1); once only; anything else is a usage error.
    #[test]
    fn inventory_capture_defaults_to_auto_and_parses_each_lane() {
        let Command::Inventory(plain) = parse(args(&["inventory", "--system"])).unwrap() else {
            panic!("expected inventory")
        };
        assert_eq!(plain.capture, CaptureMode::Auto);
        for (word, mode) in [
            ("auto", CaptureMode::Auto),
            ("scan", CaptureMode::Scan),
            ("native", CaptureMode::Native),
        ] {
            let Command::Inventory(i) =
                parse(args(&["inventory", "--pid", "7", "--capture", word])).unwrap()
            else {
                panic!("expected inventory")
            };
            assert_eq!(i.capture, mode, "{word}");
            assert_eq!(mode.label(), word);
        }
        assert!(matches!(
            parse(args(&["inventory", "--system", "--capture", "bpf"])),
            Err(CliError::Usage { message: m, .. }) if m.contains("--capture") && m.contains("auto, scan or native")
        ));
        assert!(matches!(
            parse(args(&["inventory", "--system", "--capture"])),
            Err(CliError::Usage { message: m, .. }) if m.contains("--capture")
        ));
        assert!(matches!(
            parse(args(&[
                "inventory", "--system", "--capture", "scan", "--capture", "native"
            ])),
            Err(CliError::Usage { message: m, .. }) if m.contains("--capture given twice")
        ));
    }

    /// The inventory scan promise bounds its late edge: inventory
    /// rescans in passes, and a process that starts after its last
    /// pass is reported, not scanned. The promise names its scopes:
    /// cgroup coverage is transactional, not pass-based, so the
    /// reported-not-scanned bound holds for system and pid scopes.
    #[test]
    fn inventory_help_bounds_late_process_scanning() {
        let help = HelpTopic::Inventory.text();
        assert!(
            help.contains("a process that starts after its last pass is reported, not scanned"),
            "{help:.500}"
        );
        assert!(
            help.contains("is reported, not scanned (system and pid scopes)"),
            "the late-process bound must name the scopes it covers: {help:.500}"
        );
    }

    /// One wrapped synopsis block per inventory scope: the prefixed
    /// line plus its continuation lines, joined. The synopsis wraps
    /// one option group per line (HELP-1); flags live anywhere in
    /// their scope's block.
    fn inventory_usage_blocks(text: &str) -> Vec<String> {
        let lines: Vec<&str> = text.lines().collect();
        let mut blocks = Vec::new();
        for (start, line) in lines.iter().enumerate() {
            if !(line.contains("p11scope inventory --") && line.contains("[--")) {
                continue;
            }
            let mut block = line.to_string();
            for following in lines.iter().skip(start + 1) {
                if following.starts_with("                   [") {
                    block.push_str(following);
                } else {
                    break;
                }
            }
            blocks.push(block);
        }
        blocks
    }

    fn inventory_usage_block_for<'a>(blocks: &'a [String], prefix: &str) -> &'a str {
        let matches: Vec<&String> = blocks
            .iter()
            .filter(|block| block.starts_with(prefix))
            .collect();
        assert_eq!(matches.len(), 1, "missing or duplicate {prefix:?} block");
        matches[0]
    }

    /// The C8 harness probes `--capture` on a usage line that names
    /// `p11scope inventory` (`inventory-native-oracle.py probe-help`): every
    /// inventory scope usage line carries it, in global and scoped help alike.
    #[test]
    fn inventory_usage_lines_carry_the_capture_flag() {
        for text in [USAGE.to_string(), HelpTopic::Inventory.text()] {
            let blocks = inventory_usage_blocks(&text);
            assert_eq!(blocks.len(), 3, "{text}");
            for prefix in [
                "  p11scope inventory --pid ",
                "  p11scope inventory --cgroup ",
                "  p11scope inventory --system ",
            ] {
                let block = inventory_usage_block_for(&blocks, prefix);
                assert!(block.contains("[--capture auto|scan|native]"), "{block}");
            }
        }
    }

    #[test]
    fn inventory_diff_parser_accepts_offline_files_and_scoped_options() {
        for words in [
            vec!["inventory", "diff", "before.json", "after.json"],
            vec![
                "inventory",
                "diff",
                "--json",
                "before.json",
                "after.json",
                "-o",
                "report.json",
            ],
            vec!["inventory", "diff", "--", "-before.json", "-after.json"],
        ] {
            let command = parse(args(&words)).unwrap();
            assert!(format!("{command:?}").starts_with("InventoryDiff("));
        }
    }

    #[test]
    fn inventory_diff_help_has_its_own_offline_topic() {
        let Err(CliError::Help(topic)) = parse(args(&["inventory", "diff", "--help"])) else {
            panic!("diff help must select an offline help topic")
        };
        assert!(topic.text().contains("inventory diff BEFORE"));
        assert!(!topic.text().contains("--pid"));
    }

    #[test]
    fn inventory_diff_parses_verbosity_and_defaults_it_off() {
        let Command::InventoryDiff(plain) =
            parse(args(&["inventory", "diff", "before.json", "after.json"])).unwrap()
        else {
            panic!("expected diff")
        };
        assert!(!plain.verbose, "verbose defaults off");
        assert!(!plain.quiet, "quiet defaults off");
        let Command::InventoryDiff(verbose) = parse(args(&[
            "inventory",
            "diff",
            "-v",
            "before.json",
            "after.json",
        ]))
        .unwrap() else {
            panic!("expected diff")
        };
        assert!(verbose.verbose, "-v selects verbose");
        assert!(!verbose.quiet);
        let Command::InventoryDiff(quiet) = parse(args(&[
            "inventory",
            "diff",
            "before.json",
            "after.json",
            "--quiet",
        ]))
        .unwrap() else {
            panic!("expected diff")
        };
        assert!(!quiet.verbose);
        assert!(quiet.quiet, "--quiet selects quiet");
    }

    #[test]
    fn inventory_cbom_parser_accepts_one_offline_file_and_scoped_options() {
        for words in [
            vec!["inventory", "cbom", "input.json"],
            vec![
                "inventory",
                "cbom",
                "--json",
                "input.json",
                "-o",
                "out.cdx.json",
            ],
            vec!["inventory", "cbom", "--", "-input.json"],
        ] {
            let command = parse(args(&words)).unwrap();
            assert!(format!("{command:?}").starts_with("InventoryCbom("));
        }
        for words in [
            vec!["inventory", "cbom"],
            vec!["inventory", "cbom", "a.json", "b.json"],
            vec!["inventory", "cbom", "-"],
            vec!["inventory", "cbom", "a.json", "-o", "-"],
            vec!["inventory", "cbom", "a.json", "-v", "--quiet"],
        ] {
            assert!(parse(args(&words)).is_err(), "{words:?} must be refused");
        }
    }

    #[test]
    fn inventory_cbom_help_has_its_own_offline_topic() {
        let Err(CliError::Help(topic)) = parse(args(&["inventory", "cbom", "--help"])) else {
            panic!("cbom help must select an offline help topic")
        };
        assert!(topic.text().contains("inventory cbom INPUT"));
        assert!(!topic.text().contains("--pid"));
    }

    #[test]
    fn inventory_cbom_parses_verbosity_and_defaults_it_off() {
        let Command::InventoryCbom(plain) =
            parse(args(&["inventory", "cbom", "input.json"])).unwrap()
        else {
            panic!("expected cbom")
        };
        assert!(!plain.verbose, "verbose defaults off");
        assert!(!plain.quiet, "quiet defaults off");
        let Command::InventoryCbom(verbose) =
            parse(args(&["inventory", "cbom", "-v", "input.json"])).unwrap()
        else {
            panic!("expected cbom")
        };
        assert!(verbose.verbose, "-v selects verbose");
        assert!(!verbose.quiet);
        let Command::InventoryCbom(quiet) =
            parse(args(&["inventory", "cbom", "input.json", "--quiet"])).unwrap()
        else {
            panic!("expected cbom")
        };
        assert!(!quiet.verbose);
        assert!(quiet.quiet, "--quiet selects quiet");
    }

    #[test]
    fn inventory_help_states_the_auto_pid_scan_fallback() {
        let help = HelpTopic::Inventory.text();
        assert!(
            help.contains(
                "auto prefers native and falls back to scan with a named gap (needs root \
                 for live capture; without root a PID capture still reports its scan)"
            ),
            "{help}"
        );
    }

    #[test]
    fn dr04_caller_metadata_is_opt_in_and_accepts_split_and_equals_forms() {
        let default = parse(args(&["inventory", "--pid", "7"])).unwrap();
        assert!(format!("{default:?}").contains("caller_metadata: None"));
        for scope in [
            vec!["--pid", "7"],
            vec!["--system"],
            vec!["--cgroup", "/owned"],
        ] {
            for option in [
                vec!["--caller-metadata", "cgroup"],
                vec!["--caller-metadata=cgroup"],
            ] {
                let mut words = vec!["inventory"];
                words.extend_from_slice(&scope);
                words.extend_from_slice(&option);
                let parsed = parse(args(&words)).expect("explicit metadata option");
                assert!(format!("{parsed:?}").contains("caller_metadata: Cgroup"));
            }
        }
        assert!(
            parse(args(&[
                "inventory",
                "--system",
                "--caller-metadata",
                "runtime"
            ]))
            .is_err()
        );
        assert!(
            parse(args(&[
                "inventory",
                "--system",
                "--caller-metadata",
                "cgroup",
                "--caller-metadata=none"
            ]))
            .is_err()
        );
        assert!(parse(args(&["trace", "--pid", "7", "--caller-metadata=cgroup"])).is_err());
    }

    /// D3d RED: `inventory --identity-backend` selects the system sweep
    /// identity backend; `auto` by default, system scope only.
    #[test]
    fn d3d_identity_backend_defaults_to_auto_and_parses_each_value() {
        let Command::Inventory(plain) = parse(args(&["inventory", "--system"])).unwrap() else {
            panic!("expected inventory")
        };
        assert_eq!(
            plain.identity_backend,
            IdentityBackendSelection::Auto,
            "default identity selection is auto"
        );
        assert!(
            !plain.identity_backend_explicit,
            "implicit default is not an explicit selection"
        );
        for (word, expected) in [
            ("auto", IdentityBackendSelection::Auto),
            ("userspace", IdentityBackendSelection::Userspace),
            ("kernel", IdentityBackendSelection::Kernel),
        ] {
            let Command::Inventory(i) =
                parse(args(&["inventory", "--system", "--identity-backend", word])).unwrap()
            else {
                panic!("expected inventory")
            };
            assert_eq!(i.identity_backend, expected, "word {word}");
            assert!(i.identity_backend_explicit, "word {word} is explicit");
        }
    }

    /// D3d RED: duplicate/missing/invalid identity selection and explicit
    /// use outside system scope are usage errors.
    #[test]
    fn d3d_identity_backend_refuses_duplicate_missing_invalid_and_pid_scope() {
        assert!(matches!(
            parse(args(&["inventory", "--system", "--identity-backend", "both"])),
            Err(CliError::Usage { message: m, .. })
                if m.contains("--identity-backend: invalid value")
        ));
        assert!(matches!(
            parse(args(&[
                "inventory",
                "--system",
                "--identity-backend",
                "kernel",
                "--identity-backend",
                "userspace",
            ])),
            Err(CliError::Usage { message: m, .. }) if m.contains("--identity-backend given twice")
        ));
        assert!(matches!(
            parse(args(&["inventory", "--system", "--identity-backend"])),
            Err(CliError::Usage { message: m, .. })
                if m.contains("--identity-backend requires a value")
        ));
        assert!(matches!(
            parse(args(&["inventory", "--pid", "7", "--identity-backend", "kernel"])),
            Err(CliError::Usage { message: m, .. }) if m.contains("--identity-backend")
        ));
        assert!(matches!(
            parse(args(&[
                "inventory",
                "--cgroup",
                "/sys/fs/cgroup/owned.scope",
                "--identity-backend",
                "kernel",
            ])),
            Err(CliError::Usage { message: m, .. }) if m.contains("--identity-backend")
        ));
        // Implicit default under --pid parses and stays non-explicit.
        let Command::Inventory(pid) = parse(args(&["inventory", "--pid", "7"])).unwrap() else {
            panic!("expected inventory")
        };
        assert_eq!(pid.identity_backend, IdentityBackendSelection::Auto);
        assert!(!pid.identity_backend_explicit);
    }

    /// C5.11: `inventory --attach-backend` selects the native lane's attach
    /// backend; `auto` by default, each value parsed, repeats refused, and
    /// both usage lines carry it.
    #[test]
    fn inventory_attach_backend_defaults_to_auto_and_parses_each_value() {
        use crate::attach::BackendSelection;
        let Command::Inventory(plain) = parse(args(&["inventory", "--system"])).unwrap() else {
            panic!("expected inventory")
        };
        assert_eq!(plain.attach_backend, BackendSelection::Auto);
        for (word, expected) in [
            ("auto", BackendSelection::Auto),
            ("multi", BackendSelection::Multi),
            ("singles", BackendSelection::Singles),
        ] {
            let Command::Inventory(i) =
                parse(args(&["inventory", "--system", "--attach-backend", word])).unwrap()
            else {
                panic!("expected inventory")
            };
            assert_eq!(i.attach_backend, expected);
        }
        assert!(matches!(
            parse(args(&["inventory", "--system", "--attach-backend", "both"])),
            Err(CliError::Usage { .. })
        ));
        assert!(matches!(
            parse(args(&[
                "inventory", "--system", "--attach-backend", "multi", "--attach-backend", "singles"
            ])),
            Err(CliError::Usage { message: m, .. }) if m.contains("given twice")
        ));
        // Global help shows one short line per scope; the scoped help
        // carries the full per-scope synopsis.
        let global_blocks = inventory_usage_blocks(USAGE);
        assert_eq!(global_blocks.len(), 3, "{USAGE}");
        let scoped_blocks = inventory_usage_blocks(&HelpTopic::Inventory.text());
        assert_eq!(scoped_blocks.len(), 3);
        for prefix in [
            "  p11scope inventory --pid ",
            "  p11scope inventory --cgroup ",
            "  p11scope inventory --system ",
        ] {
            let block = inventory_usage_block_for(&scoped_blocks, prefix);
            assert!(
                block.contains("[--attach-backend auto|multi|singles]"),
                "{block}"
            );
        }
    }

    #[test]
    fn inventory_max_gaps_defaults_to_none_and_parses_when_set() {
        // Absent ⇒ None; the runner applies the 8192 default.
        let Command::Inventory(plain) = parse(args(&["inventory", "--pid", "7"])).unwrap() else {
            panic!("expected inventory")
        };
        assert_eq!(plain.max_gaps, None);
        let Command::Inventory(i) = parse(args(&[
            "inventory",
            "--system",
            "--json",
            "--max-gaps",
            "4096",
        ]))
        .unwrap() else {
            panic!("expected inventory")
        };
        assert_eq!(i.max_gaps, Some(4096));
    }

    #[test]
    fn inventory_refuses_bad_max_gaps() {
        assert!(matches!(
            parse(args(&["inventory", "--pid", "7", "--max-gaps", "0"])),
            Err(CliError::Usage { message: m, .. }) if m.contains("--max-gaps must be greater than zero")
        ));
        assert!(matches!(
            parse(args(&["inventory", "--pid", "7", "--max-gaps", "many"])),
            Err(CliError::Usage { message: m, .. }) if m.contains("--max-gaps: invalid number")
        ));
        assert!(matches!(
            parse(args(&[
                "inventory", "--pid", "7", "--max-gaps", "8", "--max-gaps", "9"
            ])),
            Err(CliError::Usage { message: m, .. }) if m.contains("--max-gaps given twice")
        ));
        assert!(matches!(
            parse(args(&["inventory", "--pid", "7", "--max-gaps", "65537"])),
            Err(CliError::Usage { message: m, .. }) if m.contains("--max-gaps must not exceed 65536")
        ));
        // The ceiling itself parses.
        let Command::Inventory(i) =
            parse(args(&["inventory", "--pid", "7", "--max-gaps", "65536"])).unwrap()
        else {
            panic!("expected inventory")
        };
        assert_eq!(i.max_gaps, Some(65536));
    }

    #[test]
    fn inventory_refuses_bad_duration_and_stdout_report() {
        assert!(matches!(
            parse(args(&["inventory", "--pid", "7", "--duration", "0"])),
            Err(CliError::Usage { message: m, .. }) if m.contains("--duration must be greater than zero")
        ));
        assert!(matches!(
            parse(args(&[
                "inventory", "--pid", "7", "--duration", "10", "--duration", "20"
            ])),
            Err(CliError::Usage { message: m, .. }) if m.contains("--duration given twice")
        ));
        assert!(matches!(
            parse(args(&["inventory", "--pid", "7", "--duration", "soon"])),
            Err(CliError::Usage { message: m, .. }) if m.contains("--duration: invalid value")
        ));
        assert!(matches!(
            parse(args(&["inventory", "--pid", "7", "-o", "a", "-o", "b"])),
            Err(CliError::Usage { message: m, .. }) if m.contains("-o given twice")
        ));
        // The report requires a file, like profile's.
        assert!(matches!(
            parse(args(&["inventory", "--pid", "7", "-o", "-"])),
            Err(CliError::Usage { message: m, .. }) if m.contains("-o - writes to stdout")
        ));
        assert!(matches!(
            parse(args(&["inventory", "--system", "--bogus"])),
            Err(CliError::Usage { message: m, .. }) if m.contains("unknown argument: --bogus")
        ));
    }

    #[test]
    fn inventory_diagnostics_accepts_native_and_auto() {
        for mode in ["auto", "native"] {
            let Command::Inventory(parsed) = parse(args(&[
                "inventory",
                "--system",
                "--capture",
                mode,
                "--diagnostics",
                "inventory-debug.jsonl",
                "--diagnostics-pid",
                "42",
            ]))
            .unwrap() else {
                panic!("expected inventory")
            };
            assert_eq!(parsed.scope, ScopeArg::System);
            assert_eq!(parsed.capture.label(), mode);
            assert_eq!(
                parsed.diagnostics,
                Some(PathBuf::from("inventory-debug.jsonl"))
            );
            assert_eq!(parsed.diagnostics_pid, Some(42));
        }
    }

    #[test]
    fn inventory_diagnostics_defaults_and_filter_preserve_capture_scope() {
        let Command::Inventory(plain) = parse(args(&["inventory", "--pid", "7"])).unwrap() else {
            panic!("expected inventory")
        };
        assert_eq!(plain.diagnostics, None);
        assert_eq!(plain.diagnostics_pid, None);
        let Command::Inventory(parsed) = parse(args(&[
            "inventory",
            "--pid",
            "7",
            "--diagnostics",
            "debug.jsonl",
            "--diagnostics-pid",
            "4294967295",
        ]))
        .unwrap() else {
            panic!("expected inventory")
        };
        assert_eq!(parsed.scope, ScopeArg::Pid(7));
        assert_eq!(parsed.capture, CaptureMode::Auto);
        assert_eq!(parsed.diagnostics_pid, Some(u32::MAX));
        let Command::Inventory(unfiltered) = parse(args(&[
            "inventory",
            "--system",
            "--diagnostics",
            "debug.jsonl",
        ]))
        .unwrap() else {
            panic!("expected inventory")
        };
        assert_eq!(unfiltered.diagnostics_pid, None);
    }

    #[test]
    fn inventory_diagnostics_preserves_path_bytes_and_rejects_non_utf8_pid() {
        use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
        let path = OsString::from_vec(b"debug-\xff.jsonl".to_vec());
        let Command::Inventory(parsed) = parse([
            OsString::from("inventory"),
            OsString::from("--system"),
            OsString::from("--diagnostics"),
            path.clone(),
        ])
        .unwrap() else {
            panic!("expected inventory")
        };
        assert_eq!(
            parsed.diagnostics.unwrap().as_os_str().as_bytes(),
            path.as_bytes()
        );
        assert!(matches!(
            parse([
                OsString::from("inventory"),
                OsString::from("--system"),
                OsString::from("--diagnostics-pid"),
                OsString::from_vec(b"42\xff".to_vec()),
            ]),
            Err(CliError::Usage { message, topic: HelpTopic::Inventory })
                if message.contains("--diagnostics-pid") && message.contains("not valid UTF-8")
        ));
    }

    #[test]
    fn inventory_diagnostics_refuses_invalid_combinations_and_values() {
        for (options, expected) in [
            (vec!["--diagnostics-pid", "42"], "requires --diagnostics"),
            (vec!["--diagnostics", "-"], "does not support stdout"),
            (
                vec!["--diagnostics", "debug.jsonl", "--capture", "scan"],
                "requires --capture auto or native",
            ),
            (
                vec!["--capture", "scan", "--diagnostics", "debug.jsonl"],
                "requires --capture auto or native",
            ),
            (vec!["--diagnostics", ""], "requires a non-empty value"),
            (vec!["--diagnostics"], "--diagnostics requires a value"),
            (
                vec!["--diagnostics", "a", "--diagnostics", "b"],
                "--diagnostics given twice",
            ),
            (
                vec!["--diagnostics-pid", "42", "--diagnostics-pid", "43"],
                "--diagnostics-pid given twice",
            ),
            (
                vec!["--diagnostics-pid"],
                "--diagnostics-pid requires a value",
            ),
            (
                vec!["--diagnostics-pid", "0"],
                "--diagnostics-pid must be greater than zero",
            ),
            (
                vec!["--diagnostics-pid", "-1"],
                "--diagnostics-pid: invalid number",
            ),
            (
                vec!["--diagnostics-pid", "4294967296"],
                "--diagnostics-pid: invalid number",
            ),
            (
                vec!["--diagnostics-pid", "many"],
                "--diagnostics-pid: invalid number",
            ),
        ] {
            let mut argv = vec!["inventory", "--system"];
            argv.extend(options);
            assert!(
                matches!(parse(args(&argv)), Err(CliError::Usage { message, topic: HelpTopic::Inventory })
                    if message.contains(expected)),
                "{argv:?} should report {expected}"
            );
        }
    }

    #[test]
    fn inventory_prearm_module_parses_and_refuses_scan() {
        // Repeatable input surface on inventory.
        let Command::Inventory(parsed) = parse(args(&[
            "inventory",
            "--pid",
            "7",
            "--prearm-module",
            "a.so",
            "--prearm-module",
            "b.so",
        ]))
        .unwrap() else {
            panic!("expected inventory")
        };
        assert_eq!(
            parsed.prearm_modules,
            vec![
                std::path::PathBuf::from("a.so"),
                std::path::PathBuf::from("b.so")
            ]
        );
        // Refused by name under `--capture scan`, like `--manifest`.
        for argv in [
            vec![
                "inventory",
                "--pid",
                "7",
                "--capture",
                "scan",
                "--prearm-module",
                "a.so",
            ],
            vec![
                "inventory",
                "--pid",
                "7",
                "--prearm-module",
                "a.so",
                "--capture",
                "scan",
            ],
        ] {
            assert!(
                matches!(parse(args(&argv)), Err(CliError::Usage { message, topic: HelpTopic::Inventory })
                    if message.contains("--prearm-module requires --capture auto or native")),
                "{argv:?} should refuse --prearm-module under scan"
            );
        }
    }

    #[test]
    fn inventory_key_operations_parses_and_defaults_off() {
        // Opt-in on every scope, never narrowed to one scope.
        for scope in [
            vec!["--pid", "7"],
            vec!["--cgroup", "/sys/fs/cgroup/p11scope.slice"],
            vec!["--system"],
        ] {
            let mut argv = vec!["inventory", "--key-operations"];
            argv.extend(scope);
            let Command::Inventory(parsed) = parse(args(&argv)).unwrap() else {
                panic!("{argv:?} should parse as inventory");
            };
            assert!(parsed.key_operations, "{argv:?} should opt in");
        }
        // Absent means off.
        let Command::Inventory(parsed) = parse(args(&["inventory", "--pid", "7"])).unwrap() else {
            panic!("expected inventory");
        };
        assert!(!parsed.key_operations, "the flag defaults off");
    }

    #[test]
    fn inventory_key_operations_refuses_scan() {
        // Refused by name under `--capture scan`, like `--manifest`,
        // whichever order the flags arrive in.
        for argv in [
            vec![
                "inventory",
                "--pid",
                "7",
                "--capture",
                "scan",
                "--key-operations",
            ],
            vec![
                "inventory",
                "--pid",
                "7",
                "--key-operations",
                "--capture",
                "scan",
            ],
        ] {
            assert!(
                matches!(parse(args(&argv)), Err(CliError::Usage { message, topic: HelpTopic::Inventory })
                    if message.contains("--key-operations requires --capture auto or native")),
                "{argv:?} should refuse --key-operations under scan"
            );
        }
    }

    #[test]
    fn inventory_help_names_key_operations_flag() {
        // The flag, its scope, and its capture requirement are
        // documented where the inventory flag surface is pinned.
        let help = HelpTopic::Inventory.text();
        assert!(help.contains("[--key-operations]"), "{help}");
        assert!(help.contains("--key-operations"), "{help}");
        assert!(help.contains("needs --capture auto or native"), "{help}");
    }
