
    #[test]
    fn every_flag_is_documented_in_some_help() {
        // Global help shows short usage lines; scoped help carries the
        // full synopsis and notes. Every usable flag must appear in at
        // least one help text, so shortening one help cannot orphan it.
        let all = [
            HelpTopic::Global,
            HelpTopic::Profile,
            HelpTopic::Trace,
            HelpTopic::Run,
            HelpTopic::Inspect,
            HelpTopic::Doctor,
            HelpTopic::Inventory,
            HelpTopic::InventoryDiff,
            HelpTopic::InventoryCbom,
        ]
        .iter()
        .map(|topic| topic.text())
        .collect::<Vec<_>>()
        .join("\n");
        for flag in [
            "--help",
            "-h",
            "--version",
            "-V",
            "--pid",
            "--cgroup",
            "--system",
            "--module",
            "--exclude-module",
            "--manifest",
            "--prearm-module",
            "--hook-symbol",
            "--mode",
            "--counter-mode",
            "--select-endpoint",
            "--duration",
            "--max-events",
            "--max-scan-pids",
            "--max-gaps",
            "--max-endpoints",
            "--ring-bytes",
            "--drain-interval-ms",
            "--attach-backend",
            "--identity-backend",
            "--capture",
            "--caller-metadata",
            "--key-operations",
            "--dashboard",
            "--event-log",
            "--event-rotate-bytes",
            "--event-max-files",
            "--diagnostics",
            "--diagnostics-pid",
            "--trace",
            "--pause",
            "--kill-on-timeout",
            "--unsafe-unvalidated-metadata",
            "--allow-uretprobe-on-confined-target",
            "--track-short-lived",
            "--extra-strict",
            "-v",
            "--verbose",
            "--quiet",
            "--json",
            "-o",
            "--output-owner",
        ] {
            assert!(all.contains(flag), "no help documents {flag}");
        }
        // Removed flags stay refused by name, never documented as usable.
        for dead in ["--provenance-module", "--trusted-workload"] {
            assert!(!all.contains(dead), "help documents removed {dead}");
        }
    }

    /// What the help-completeness probe asks the real parser per flag:
    /// `parse` success (the flag parses past CLI into runtime checks),
    /// help routing (exit 0), or a usage refusal.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum HelpProbe {
        Accepted,
        Help,
        Refused,
    }

    /// Every flag the observer parser knows, with a sample value for
    /// value-taking flags (`None` for bare switches). This extends the
    /// `every_flag_is_documented_in_some_help` list with `--user`,
    /// `--forwarding-module` and `--event-interval`, which that older
    /// list predates.
    const HELP_PROBE_FLAGS: [(&str, Option<&str>); 50] = [
        ("--help", None),
        ("-h", None),
        ("--version", None),
        ("-V", None),
        ("--pid", Some("4242")),
        ("--cgroup", Some("/sys/fs/cgroup/test.scope")),
        ("--system", None),
        ("--module", Some("provider.so")),
        ("--exclude-module", Some("provider.so")),
        ("--manifest", Some("provider.so")),
        ("--prearm-module", Some("provider.so")),
        ("--forwarding-module", Some("provider.so")),
        ("--hook-symbol", Some("C_GetFunctionList")),
        ("--mode", Some("profile")),
        ("--counter-mode", Some("counts")),
        ("--select-endpoint", Some("C_Initialize")),
        ("--duration", Some("30s")),
        ("--max-events", Some("100")),
        ("--max-scan-pids", Some("8")),
        ("--max-gaps", Some("16")),
        ("--max-endpoints", Some("100")),
        ("--ring-bytes", Some("1M")),
        ("--drain-interval-ms", Some("500")),
        ("--attach-backend", Some("auto")),
        ("--identity-backend", Some("auto")),
        ("--capture", Some("scan")),
        ("--caller-metadata", Some("none")),
        ("--key-operations", None),
        ("--dashboard", None),
        ("--event-log", Some("events.jsonl")),
        ("--event-rotate-bytes", Some("1M")),
        ("--event-max-files", Some("3")),
        ("--event-interval", Some("5s")),
        ("--diagnostics", Some("diag.jsonl")),
        ("--diagnostics-pid", Some("4242")),
        ("--trace", None),
        ("--pause", Some("auto")),
        ("--kill-on-timeout", None),
        ("--user", Some("alice")),
        ("--unsafe-unvalidated-metadata", None),
        ("--allow-uretprobe-on-confined-target", None),
        ("--track-short-lived", None),
        ("--count-internal-calls", None),
        ("--extra-strict", None),
        ("-v", None),
        ("--verbose", None),
        ("--quiet", None),
        ("--json", None),
        ("-o", Some("out.json")),
        ("--output-owner", Some("1000")),
    ];

    const HELP_PROBE_TOPICS: [HelpTopic; 9] = [
        HelpTopic::Global,
        HelpTopic::Profile,
        HelpTopic::Trace,
        HelpTopic::Run,
        HelpTopic::Inspect,
        HelpTopic::Doctor,
        HelpTopic::Inventory,
        HelpTopic::InventoryDiff,
        HelpTopic::InventoryCbom,
    ];

    /// Companion options a probe needs so the probed flag — and only it —
    /// decides the outcome: `--counter-mode` needs `--mode metrics`,
    /// `--select-endpoint` needs both, the event-file tunables need
    /// `--event-log`, `--diagnostics-pid` needs `--diagnostics`, and
    /// `--output-owner` needs `-o`.
    fn help_probe_prereq(flag: &str) -> &'static [&'static str] {
        match flag {
            "--counter-mode" => &["--mode", "metrics"],
            "--select-endpoint" => &["--mode", "metrics", "--counter-mode", "counts"],
            "--event-rotate-bytes" | "--event-max-files" | "--event-interval" => {
                &["--event-log", "events.jsonl"]
            }
            "--diagnostics-pid" => &["--diagnostics", "diag.jsonl"],
            "--output-owner" => &["-o", "out.json"],
            _ => &[],
        }
    }

    /// Full probe argv for one topic and flag: a minimal valid base, the
    /// prerequisites, then the flag with its sample value. `run` needs two
    /// bases (`--max-events` parses only beside `--trace`, while `--mode`
    /// and friends parse only without it). Scope flags replace the base
    /// scope instead of doubling it — a second scope is refused, which
    /// would misclassify an accepted flag — and `--capture` likewise
    /// replaces the inventory base mode.
    fn help_probe_argv(topic: HelpTopic, flag: &str) -> Vec<Vec<String>> {
        let (_, sample) = HELP_PROBE_FLAGS
            .iter()
            .find(|(name, _)| *name == flag)
            .expect("probe flag must come from the universe");
        let tail: Vec<String> = help_probe_prereq(flag)
            .iter()
            .map(ToString::to_string)
            .chain(std::iter::once(flag.to_string()))
            .chain(sample.iter().map(ToString::to_string))
            .collect();
        let argv = |base: &[&str], suffix: &[&str]| {
            base.iter()
                .map(ToString::to_string)
                .chain(tail.clone())
                .chain(suffix.iter().map(ToString::to_string))
                .collect::<Vec<_>>()
        };
        match topic {
            HelpTopic::Global => vec![argv(&[], &[])],
            HelpTopic::Profile => vec![match flag {
                "--pid" | "--cgroup" | "--system" => argv(&["profile"], &[]),
                _ => argv(&["profile", "--pid", "4242"], &[]),
            }],
            HelpTopic::Trace => vec![match flag {
                "--pid" | "--cgroup" | "--system" => argv(&["trace"], &[]),
                _ => argv(&["trace", "--pid", "4242"], &[]),
            }],
            HelpTopic::Run => vec![
                argv(&["run"], &["--", "true"]),
                argv(&["run", "--trace"], &["--", "true"]),
            ],
            HelpTopic::Inspect => vec![match flag {
                "--pid" | "--cgroup" | "--system" => argv(&["inspect"], &[]),
                _ => argv(&["inspect", "--pid", "4242"], &[]),
            }],
            HelpTopic::Doctor => vec![argv(&["doctor"], &[])],
            HelpTopic::Inventory => vec![match flag {
                "--pid" | "--cgroup" | "--system" => argv(&["inventory", "--capture", "auto"], &[]),
                "--capture" => argv(&["inventory", "--system"], &[]),
                _ => argv(&["inventory", "--system", "--capture", "auto"], &[]),
            }],
            HelpTopic::InventoryDiff => {
                vec![argv(
                    &["inventory", "diff", "before.json", "after.json"],
                    &[],
                )]
            }
            HelpTopic::InventoryCbom => vec![argv(&["inventory", "cbom", "input.json"], &[])],
        }
    }

    /// Asks the real parser whether `topic` routes `flag`: accepted on any
    /// probe base wins over help routing, which wins over refusal.
    fn help_probe_classify(topic: HelpTopic, flag: &str) -> HelpProbe {
        let mut routed_help = false;
        for argv in help_probe_argv(topic, flag) {
            match parse(argv) {
                Ok(_) => return HelpProbe::Accepted,
                Err(CliError::Help(_)) => routed_help = true,
                Err(CliError::Usage { .. }) => {}
            }
        }
        if routed_help {
            HelpProbe::Help
        } else {
            HelpProbe::Refused
        }
    }

    /// A flag occurrence with word boundaries on both sides, so `--mode`
    /// never matches inside `--counter-mode` and `-o` never matches inside
    /// `per-offset`.
    fn help_mentions(help: &str, flag: &str) -> bool {
        fn edge(byte: Option<u8>, leading: bool) -> bool {
            match byte {
                None => true,
                Some(b' ' | b'\n' | b'\t' | b'(' | b'[' | b',' | b'"' | b'/') => true,
                Some(sep) => {
                    !leading && matches!(sep, b')' | b']' | b'<' | b'=' | b'|' | b'.' | b':' | b';')
                }
            }
        }
        let bytes = help.as_bytes();
        help.match_indices(flag).any(|(at, _)| {
            edge(at.checked_sub(1).map(|i| bytes[i]), true)
                && edge(bytes.get(at + flag.len()).copied(), false)
        })
    }

    /// Flags the parser routes but scoped help leaves out on purpose, each
    /// with its reason: `--help`/`-h` work after every command, yet
    /// repeating them in all nine help texts would be noise — global help
    /// documents the routing once (`--help and --version also answer to -h
    /// and -V`) and the `help_routes_and_channels` integration test pins
    /// every topic.
    fn hidden_help_flag(topic: HelpTopic, flag: &str) -> Option<&'static str> {
        if topic == HelpTopic::Global || (flag != "--help" && flag != "-h") {
            return None;
        }
        Some("documented once in global help; routing pinned per topic by help_routes_and_channels")
    }

    /// Refused flags a scoped help may still name, each with its reason:
    /// inspect's notes point at the capture `--manifest` workflow (quoting
    /// the helper's own `-o`), and run's notes name the scope flags only
    /// to say run takes no scope.
    fn cross_referenced_flag(topic: HelpTopic, flag: &str) -> Option<&'static str> {
        match (topic, flag) {
            (HelpTopic::Inspect, "--manifest") => Some(
                "inspect notes point at the capture workflow (p11scope-discover -o <manifest.json>, \
                 capture --manifest); inspect itself takes no manifest",
            ),
            (HelpTopic::Inspect, "-o") => Some(
                "the -o in inspect notes belongs to the quoted helper invocation \
                 (p11scope-discover -o <manifest.json>); inspect itself takes no -o",
            ),
            (HelpTopic::Run, "--pid" | "--cgroup" | "--system") => {
                Some("run notes name the scope flags only to say run takes no scope")
            }
            _ => None,
        }
    }

    /// Every flag the shared parser accepts for a command appears in that
    /// command's help, or is explicitly marked hidden with a reason
    /// (`hidden_help_flag`). The accepted set comes from probing the real
    /// parser, never from a second hand-kept list, so a flag added to
    /// `capture_option` (or any `parse_*`) without help coverage fails here.
    #[test]
    fn every_accepted_flag_appears_in_its_command_help() {
        for topic in HELP_PROBE_TOPICS {
            let help = topic.text();
            for (flag, _) in HELP_PROBE_FLAGS {
                match help_probe_classify(topic, flag) {
                    HelpProbe::Accepted | HelpProbe::Help => {
                        assert!(
                            help_mentions(&help, flag) || hidden_help_flag(topic, flag).is_some(),
                            "{topic:?} routes {flag} but its help neither documents it nor marks it hidden"
                        );
                    }
                    HelpProbe::Refused => {}
                }
            }
        }
        // The hidden list stays honest: every entry must still route, and
        // every reason must say why. A refused flag needs no hidden entry.
        for topic in HELP_PROBE_TOPICS {
            for (flag, _) in HELP_PROBE_FLAGS {
                if let Some(reason) = hidden_help_flag(topic, flag) {
                    assert!(
                        !reason.is_empty(),
                        "{topic:?} hides {flag} without a reason"
                    );
                    assert!(
                        matches!(
                            help_probe_classify(topic, flag),
                            HelpProbe::Accepted | HelpProbe::Help
                        ),
                        "{topic:?} no longer routes hidden {flag} ({reason})"
                    );
                }
            }
        }
    }

    /// The other direction: scoped help must not offer a flag its parser
    /// refuses (a cross-reference listed in `cross_referenced_flag` is the
    /// only exception). Global help is an index over every command, so it
    /// is exempt here; its byte pin owns its exact text.
    #[test]
    fn scoped_help_names_no_refused_flag() {
        for topic in HELP_PROBE_TOPICS {
            if topic == HelpTopic::Global {
                continue;
            }
            let help = topic.text();
            for (flag, _) in HELP_PROBE_FLAGS {
                assert!(
                    !help_mentions(&help, flag)
                        || matches!(
                            help_probe_classify(topic, flag),
                            HelpProbe::Accepted | HelpProbe::Help
                        )
                        || cross_referenced_flag(topic, flag).is_some(),
                    "{topic:?} help names {flag}, which its parser refuses"
                );
            }
        }
        // Cross-references stay honest: each must still probe refused (an
        // accepted flag is documented normally and needs no exemption).
        for topic in HELP_PROBE_TOPICS {
            for (flag, _) in HELP_PROBE_FLAGS {
                if let Some(reason) = cross_referenced_flag(topic, flag) {
                    assert!(
                        !reason.is_empty(),
                        "{topic:?} exempts {flag} without a reason"
                    );
                    assert_eq!(
                        help_probe_classify(topic, flag),
                        HelpProbe::Refused,
                        "{topic:?} now routes exempted {flag} ({reason})"
                    );
                }
            }
        }
    }

    /// The probe universe itself stays accurate: every entry must be routed
    /// by at least one command (a typo or a removed flag probes refused
    /// everywhere) and shown by at least one help (or hidden with a reason).
    #[test]
    fn help_probe_universe_stays_accurate() {
        for (flag, _) in HELP_PROBE_FLAGS {
            assert!(
                HELP_PROBE_TOPICS.iter().any(|topic| matches!(
                    help_probe_classify(*topic, flag),
                    HelpProbe::Accepted | HelpProbe::Help
                )),
                "probe flag {flag} is routed by no command (typo or removed flag?)"
            );
            assert!(
                HELP_PROBE_TOPICS
                    .iter()
                    .any(|topic| help_mentions(&topic.text(), flag)
                        || hidden_help_flag(*topic, flag).is_some()),
                "probe flag {flag} is documented by no help"
            );
        }
    }

    /// The global help's offline-helper line names `--isolation`, like the
    /// helper's own `--help` and usage.md do.
    #[test]
    fn global_help_names_discover_isolation() {
        assert!(
            USAGE.contains(
                "p11scope-discover --module <provider.so> [-o <manifest.json>] [--isolation trusted|isolated]"
            ),
            "global help omits the helper's --isolation flag: {USAGE}"
        );
    }

    #[test]
    fn global_help_text_is_pinned_byte_for_byte() {
        // FNV-1a over the UTF-8 bytes, so USAGE cannot drift silently.
        let mut hash: u64 = 14695981039346656037;
        for byte in USAGE.bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(1099511628211);
        }
        // Short global help (description, task list, short usage lines,
        // three examples): notes moved into scoped help, every flag kept
        // somewhere (see every_flag_is_documented_in_some_help). The
        // late-process scope bound moved with the notes into
        // inventory help (see inventory_help_bounds_late_process_scanning).
        // 2740 / 0xba5954dfb55f7904 (run `--user`): diff vs the
        // 2720/0x80058f0fef22a940 pin is exactly ` [--user <name|uid>]`
        // on the run synopsis line (+20); no other drift.
        // 2900 / 0x503e1b5b770a1434 (inventory cbom): diff vs the
        // 2740/0xba5954dfb55f7904 pin is exactly the `inventory cbom`
        // task line (+64), its usage line (+81) and `, inventory cbom`
        // on the live-gate line (+15); no other drift.
        // 2913 / 0x10e2dd34bc1280dd (paused run example): diff vs the
        // 2900/0x503e1b5b770a1434 pin is exactly ` --pause auto` on the
        // run example line (+13); no other drift.
        // 3051 / 0x7e7075c0c7f701ba (qualified JSON routes): diff vs the
        // 2913/0x10e2dd34bc1280dd pin is exactly the completeness line
        // split into the short text line plus the `Complete JSON:` route
        // line naming --json/-o/-o -/--event-log per command (+138); no
        // other drift.
        // 3089 / 0x3817fa600ead7f15 (trace-text reword): diff vs the
        // 3051/0x7e7075c0c7f701ba pin is exactly ` [-o <out>]` on the run
        // synopsis line (+11) plus the `Complete output:` route line
        // reword separating the JSON routes from the trace text stream
        // (+27); no other drift.
        // 3120 / 0x4fd7de9d62ec35ad (discover isolation): diff vs the
        // 3089/0x3817fa600ead7f15 pin is exactly
        // ` [--isolation trusted|isolated]` on the discover line (+31);
        // no other drift.
        // 3152 / 0xc83ab24b6cef5974 (learn off switch): diff vs the
        // 3120/0x4fd7de9d62ec35ad pin is exactly
        // `, P11SCOPE_DISABLE_FILE_LEARNING` on the Environment line
        // (+32); no other drift.
        // 3150 / 0x2652cac918725293 (ascii human output): diff vs the
        // 3152/0xc83ab24b6cef5974 pin is exactly `<…>` to `<...>` on
        // the four duration synopsis lines (+0, same byte length) and
        // the em dash to `-` on the discovery line (-2); no other drift.
        // 3204 / 0xdc26231ff48b5f5c (run 130 clause): diff vs the
        // 3150/0x2652cac918725293 pin is exactly ` (130 when a second
        // Ctrl-C abandoned observer cleanup)` on the exit-codes line
        // (+54); no other drift.
        assert_eq!(USAGE.len(), 3204);
        assert_eq!(hash, 0xdc26231ff48b5f5c);
        assert_eq!(HelpTopic::Global.text(), USAGE.to_string());
    }

    /// F4: help uses plain words (HELP-3/KEY-6), not internal names.
    /// No parser change; JSON keeps the machine tokens.
    #[test]
    fn help_uses_plain_words_without_internal_names() {
        let inventory = HelpTopic::Inventory.text();
        let trace = trace_help();
        let diff = inventory_diff_help();
        let cbom = inventory_cbom_help();
        let helps = [
            ("USAGE", USAGE),
            ("PROFILE_HELP", PROFILE_HELP),
            ("TRACE_HELP", trace.as_str()),
            ("RUN_HELP", RUN_HELP),
            ("INSPECT_HELP", INSPECT_HELP),
            ("DOCTOR_HELP", DOCTOR_HELP),
            ("INVENTORY_HELP", inventory.as_str()),
            ("INVENTORY_DIFF_HELP", diff.as_str()),
            ("INVENTORY_CBOM_HELP", cbom.as_str()),
        ];
        for (name, help) in helps {
            for jargon in [
                "corroborated against the scan",
                "semantics-unverified",
                "STATIC HINT",
                "pid_descendant_gaps",
                "helper 181",
                "broad slot",
                "broad-counter",
                "selected_detail",
                "linked journal session",
                "journal object",
                "Subset preparation",
                "positive instance delivery",
                "pre-arms its proved offsets",
                "attaches proved offsets",
                "extensive mode",
            ] {
                assert!(
                    !help.contains(jargon),
                    "{name} still contains jargon {jargon:?}"
                );
            }
        }
        // The plain replacements land where the jargon was. Notes live in
        // scoped help; global help stays short.
        let trace = trace_help();
        for help in [PROFILE_HELP, trace.as_str(), RUN_HELP] {
            assert!(
                help.contains("checked against the scan when possible"),
                "{help:.200}"
            );
            assert!(
                help.contains(
                    "scan-only discovery names functions from the standard table without \
                     confirming them"
                ),
                "{help:.200}"
            );
            assert!(
                help.contains("watches the file from before it loads"),
                "{help:.200}"
            );
        }
        assert!(
            PROFILE_HELP.contains("also records exec-time detail"),
            "profile documents the flag in scope-neutral words"
        );
        for help in [PROFILE_HELP, RUN_HELP] {
            assert!(help.contains("exactly one watched function"), "{help:.200}");
            assert!(help.contains("counter values"), "{help:.200}");
            assert!(help.contains("bpf_loop helper"), "{help:.200}");
            assert!(!help.contains("helper 181"), "{help:.200}");
            assert!(help.contains("recorded in the report;"), "{help:.200}");
            assert!(!help.contains("counter-mode-unwired"), "{help:.200}");
        }
        assert!(USAGE.contains("Environment (advanced; normally unset)"));
        assert!(!USAGE.contains("helper 181"));
        assert!(
            inventory.contains("also tracks which key each operation used"),
            "{inventory:.500}"
        );
        assert!(
            inventory.contains("Per-key results appear under object_observations"),
            "{inventory:.500}"
        );
    }

    #[test]
    fn help_states_manifest_attestation_and_scan_only_limits() {
        let trace = trace_help();
        for help in [PROFILE_HELP, trace.as_str(), RUN_HELP] {
            for statement in [
                "--manifest is explicit operator attestation of exact accepted function-name/offset claims",
                "scan-only discovery names functions from the standard table without confirming them",
                "aggregate counts/RVs/latency remain available",
            ] {
                assert!(
                    help.contains(statement),
                    "missing help statement: {statement}"
                );
            }
        }
    }

    #[test]
    fn help_names_counter_mode_availability() {
        for help in [PROFILE_HELP, RUN_HELP] {
            for statement in [
                "--counter-mode counts|timestamps|latency selects the metrics measurement for profile or run with --mode metrics.",
                "counts reports calls and errors without timing; timestamps adds total and max call time; latency adds a latency histogram.",
                "Omit --counter-mode to keep existing metrics behavior.",
                "can refuse with a named reason, including on kernels without bpf_loop helper support",
                "where the kernel verifier rejects the counter programs",
            ] {
                assert!(
                    help.contains(statement),
                    "missing help statement: {statement}"
                );
            }
            assert!(
                !help.contains("counter-mode-unwired"),
                "help still states the removed refusal"
            );
            // The refusal list is non-exhaustive: the old exhaustive sentence
            // also overclaimed by omitting the verifier refusal.
            assert!(
                !help.contains(
                    "Selections refuse with a named reason on kernels without bpf_loop (helper 181), on builds without counter objects, and past the mode's endpoint ceiling."
                ),
                "help still states the exhaustive refusal list"
            );
        }
        assert!(
            PROFILE_HELP.contains("[--counter-mode counts|timestamps|latency]"),
            "profile --help never names --counter-mode"
        );
        assert!(
            RUN_HELP.contains("[--counter-mode counts|timestamps|latency]"),
            "run --help never names --counter-mode"
        );
    }

    #[test]
    fn ring_bytes_accepts_plain_and_suffixed_powers_of_two() {
        for (input, want) in [
            ("4096", 4096u32),
            ("262144", 262144),
            ("256K", 262144),
            ("256k", 262144),
            ("1M", 1048576),
            ("64M", 67108864),
        ] {
            let Command::Profile(a) =
                parse(args(&["profile", "--pid", "42", "--ring-bytes", input])).unwrap()
            else {
                panic!("expected profile for {input}");
            };
            assert_eq!(a.ring_bytes, Some(want), "input {input}");
        }
    }

    #[test]
    fn ring_bytes_rejects_non_power_of_two_and_out_of_range() {
        for input in [
            "0", "1000", "1K", "3M", "100K", "128M", "1G", "1.5M", "abc", "",
        ] {
            assert!(
                parse(args(&["profile", "--pid", "42", "--ring-bytes", input])).is_err(),
                "input {input} must be rejected"
            );
        }
    }

    #[test]
    fn drain_interval_ms_accepts_bounded_values() {
        for (input, want_ms) in [("5", 5u64), ("50", 50), ("200", 200), ("60000", 60000)] {
            let Command::Profile(a) = parse(args(&[
                "profile",
                "--pid",
                "42",
                "--drain-interval-ms",
                input,
            ]))
            .unwrap() else {
                panic!("expected profile for {input}");
            };
            assert_eq!(
                a.drain_interval,
                Some(Duration::from_millis(want_ms)),
                "input {input}"
            );
        }
    }

    #[test]
    fn drain_interval_ms_rejects_out_of_range() {
        for input in [
            "0",
            "4",
            "61000",
            "99999999999999999999999",
            "abc",
            "50ms",
            "",
        ] {
            assert!(
                parse(args(&[
                    "profile",
                    "--pid",
                    "42",
                    "--drain-interval-ms",
                    input
                ]))
                .is_err(),
                "input {input} must be rejected"
            );
        }
    }

    #[test]
    fn new_capture_flags_default_to_none() {
        let Command::Profile(a) = parse(args(&["profile", "--pid", "42"])).unwrap() else {
            panic!("expected profile")
        };
        assert_eq!(a.ring_bytes, None);
        assert_eq!(a.drain_interval, None);
    }

    #[test]
    fn run_and_trace_accept_the_new_capture_flags() {
        let Command::Run(r) = parse(args(&[
            "run",
            "--ring-bytes",
            "1M",
            "--drain-interval-ms",
            "100",
            "--",
            "true",
        ]))
        .unwrap() else {
            panic!("expected run")
        };
        assert_eq!(r.ring_bytes, Some(1048576));
        assert_eq!(r.drain_interval, Some(Duration::from_millis(100)));
        let Command::Trace(t) = parse(args(&[
            "trace",
            "--pid",
            "42",
            "--ring-bytes",
            "512K",
            "--drain-interval-ms",
            "25",
        ]))
        .unwrap() else {
            panic!("expected trace")
        };
        assert_eq!(t.ring_bytes, Some(524288));
        assert_eq!(t.drain_interval, Some(Duration::from_millis(25)));
    }

    #[test]
    fn help_documents_the_new_capture_flags() {
        let trace = trace_help();
        for help in [PROFILE_HELP, trace.as_str(), RUN_HELP] {
            for statement in [
                "--ring-bytes",
                "--drain-interval-ms",
                "(default 32M",
                "; 4K..64M, a power of two",
            ] {
                assert!(help.contains(statement), "missing help text: {statement}");
            }
        }
        // Metrics (and counter) captures keep the 4M ring; trace has no
        // metrics mode.
        let metrics = "4M with --mode metrics, which writes no per-call records";
        assert!(PROFILE_HELP.contains(metrics) && RUN_HELP.contains(metrics));
        assert!(!trace.contains(metrics));
    }

    // v070-event-stdout pin: `docs/usage.md` documents the `--event-log -`
    // stdout stream and `--event-interval` totals next to the file
    // stream, with the container example.
    #[test]
    fn usage_doc_documents_event_stdout_and_interval() {
        const USAGE_MD: &str = include_str!("../../../docs/usage.md");
        for statement in [
            "--event-log -",
            "--event-interval",
            "docker run",
            "the text summary moves to stderr",
        ] {
            assert!(
                USAGE_MD.contains(statement),
                "missing usage text: {statement}"
            );
        }
    }

    // SYSPLAN residual F-17 (RED): the hidden 10M default trace cap is
    // surfaced in help, rendered from the live constant.
    #[test]
    fn help_surfaces_default_trace_event_cap() {
        let help = trace_help();
        let live = grouped_count(crate::run::DEFAULT_TRACE_MAX_EVENTS);
        assert!(
            help.contains(&live),
            "help never names the default trace event cap {live}"
        );
        assert_eq!(live, "10,000,000", "the default cap moved; update the pin");
        assert!(
            help.contains("TRUNCATED"),
            "help never explains the TRUNCATED line"
        );
    }

    #[test]
    fn help_counts_group_with_thousands_separators() {
        for (value, expected) in [
            (0, "0"),
            (7, "7"),
            (64, "64"),
            (999, "999"),
            (1000, "1,000"),
            (16384, "16,384"),
            (250000, "250,000"),
            (2000000, "2,000,000"),
            (10000000, "10,000,000"),
        ] {
            assert_eq!(grouped_count(value), expected, "value={value}");
        }
        assert_eq!(mib_or_bytes(67_108_864), "64 MiB");
        assert_eq!(mib_or_bytes(1024), "1024 bytes");
    }

    #[test]
    fn diff_help_publishes_the_live_input_bounds() {
        use crate::inventory_diff::input::{
            DEFAULT_INPUT_BYTES, DEFAULT_INPUT_DEPTH, DEFAULT_INPUT_NODES, DEFAULT_INPUT_ROWS,
            DEFAULT_INPUT_STRING_BYTES,
        };
        let help = inventory_diff_help();
        for expected in [
            mib_or_bytes(DEFAULT_INPUT_BYTES as u64),
            grouped_count(DEFAULT_INPUT_ROWS as u64),
            grouped_count(DEFAULT_INPUT_STRING_BYTES as u64),
            grouped_count(DEFAULT_INPUT_DEPTH as u64),
            grouped_count(DEFAULT_INPUT_NODES as u64),
        ] {
            assert!(help.contains(&expected), "missing {expected:?}: {help}");
        }
    }

    // SYSPLAN residual F-26 (RED): every P11SCOPE_* behavior switch is
    // listed in --help/usage.
    #[test]
    fn help_lists_every_p11scope_env_switch() {
        for var in [
            "P11SCOPE_BROAD_ADMIT",
            "P11SCOPE_LOADER_ENV_SANITIZED",
            "P11SCOPE_DISABLE_FILE_LEARNING",
        ] {
            assert!(USAGE.contains(var), "help never names {var}");
        }
    }

    // SYSPLAN residual F-26 (GREEN): help and the evidence table agree —
    // a switch added to one without the other fails here.
    #[test]
    fn help_and_evidence_env_table_agree() {
        for (name, _) in crate::render::P11SCOPE_ENV_VARS {
            assert!(USAGE.contains(name), "help never names {name}");
        }
        const USAGE_MD: &str = include_str!("../../../docs/usage.md");
        for (name, _) in crate::render::P11SCOPE_ENV_VARS {
            assert!(USAGE_MD.contains(name), "usage.md never names {name}");
        }
    }

    // SYSPLAN residual F-30 (RED): docs/usage.md documents every CLI flag
    // USAGE advertises, so help and the usage doc cannot drift apart.
    #[test]
    fn usage_doc_documents_every_cli_flag() {
        const USAGE_MD: &str = include_str!("../../../docs/usage.md");
        for flag in cli_flags_in(USAGE) {
            assert!(
                USAGE_MD.contains(&flag),
                "docs/usage.md never documents {flag}"
            );
        }
    }

    /// Every `--flag` token advertised in `text` (`--mode`, not `--mode's`).
    fn cli_flags_in(text: &str) -> Vec<String> {
        let mut flags = Vec::new();
        for token in text.split(|c: char| c.is_whitespace() || c == '[' || c == ']') {
            let token = token.trim_matches(|c| c == ',' || c == '.' || c == ')');
            let flag = token.split('=').next().unwrap_or("");
            if flag.len() > 2
                && flag.starts_with("--")
                && flag[2..]
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c == '-')
                && !flags.contains(&flag.to_string())
            {
                flags.push(flag.to_string());
            }
        }
        flags
    }
