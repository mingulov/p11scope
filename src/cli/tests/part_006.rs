
    #[test]
    fn exclude_module_parses_repeatable_on_profile_run_inspect_and_inventory() {
        let Command::Profile(a) = parse(args(&[
            "profile",
            "--pid",
            "42",
            "--exclude-module",
            "/opt/a.so",
            "--exclude-module",
            "libp11-kit.so.0",
        ]))
        .unwrap() else {
            panic!("expected profile")
        };
        assert_eq!(
            a.exclude_modules,
            vec![PathBuf::from("/opt/a.so"), PathBuf::from("libp11-kit.so.0")]
        );
        let Command::Run(r) = parse(args(&[
            "run",
            "--exclude-module",
            "libp11-kit.so.0",
            "--",
            "/bin/true",
        ]))
        .unwrap() else {
            panic!("expected run")
        };
        assert_eq!(r.exclude_modules, vec![PathBuf::from("libp11-kit.so.0")]);
        let Command::Inspect(i) = parse(args(&[
            "inspect",
            "--pid",
            "42",
            "--exclude-module",
            "/opt/a.so",
        ]))
        .unwrap() else {
            panic!("expected inspect")
        };
        assert_eq!(i.exclude_modules, vec![PathBuf::from("/opt/a.so")]);
        let Command::Inventory(v) = parse(args(&[
            "inventory",
            "--system",
            "--exclude-module",
            "libp11-kit.so.0",
        ]))
        .unwrap() else {
            panic!("expected inventory")
        };
        assert_eq!(v.exclude_modules, vec![PathBuf::from("libp11-kit.so.0")]);
    }

    #[test]
    fn forwarding_module_parses_repeatable_on_profile_run_trace_and_inventory() {
        let Command::Profile(a) = parse(args(&[
            "profile",
            "--pid",
            "42",
            "--forwarding-module",
            "/opt/shim.so",
            "--forwarding-module",
            "pkcs11-spy.so",
        ]))
        .unwrap() else {
            panic!("expected profile")
        };
        assert_eq!(
            a.forwarding_modules,
            vec![
                PathBuf::from("/opt/shim.so"),
                PathBuf::from("pkcs11-spy.so")
            ]
        );
        let Command::Run(r) = parse(args(&[
            "run",
            "--forwarding-module",
            "pkcs11-spy.so",
            "--",
            "/bin/true",
        ]))
        .unwrap() else {
            panic!("expected run")
        };
        assert_eq!(r.forwarding_modules, vec![PathBuf::from("pkcs11-spy.so")]);
        let Command::Trace(t) = parse(args(&[
            "trace",
            "--pid",
            "42",
            "--forwarding-module",
            "s.so",
        ]))
        .unwrap() else {
            panic!("expected trace")
        };
        assert_eq!(t.forwarding_modules, vec![PathBuf::from("s.so")]);
        let Command::Inventory(v) = parse(args(&[
            "inventory",
            "--system",
            "--forwarding-module",
            "pkcs11-spy.so",
        ]))
        .unwrap() else {
            panic!("expected inventory")
        };
        assert_eq!(v.forwarding_modules, vec![PathBuf::from("pkcs11-spy.so")]);
    }

    /// The declaration only affects counting, and `inspect` never counts:
    /// the flag is refused there, keeping the scan surface unchanged.
    #[test]
    fn forwarding_module_is_refused_on_inspect() {
        let result = parse(args(&[
            "inspect",
            "--pid",
            "42",
            "--forwarding-module",
            "s.so",
        ]));
        assert!(
            result.is_err(),
            "inspect takes no --forwarding-module: {result:?}"
        );
    }

    #[test]
    fn forwarding_module_conflicts_with_exclude() {
        let error = validate_forwarding(
            &[PathBuf::from("/opt/shim.so")],
            &[PathBuf::from("/opt/shim.so")],
        )
        .expect_err("same input must conflict");
        assert!(
            error.contains("--forwarding-module") && error.contains("--exclude-module"),
            "the conflict names both flags: {error}"
        );
        let error = validate_forwarding(
            &[PathBuf::from("/opt/shim.so")],
            &[PathBuf::from("shim.so")],
        )
        .expect_err("bare-name basename match must conflict");
        assert!(
            error.contains("--forwarding-module") && error.contains("--exclude-module"),
            "the conflict names both flags: {error}"
        );
    }

    #[test]
    fn forwarding_module_path_must_exist() {
        let error = validate_forwarding(
            &[PathBuf::from("/opt/definitely-missing-shim-7f3a.so")],
            &[],
        )
        .expect_err("a missing path must fail");
        assert!(
            error.contains("--forwarding-module") && error.contains("does not exist"),
            "a missing path names the flag: {error}"
        );
        assert!(
            validate_forwarding(&[PathBuf::from("bare-name.so")], &[]).is_ok(),
            "bare names need no existence"
        );
    }

    #[test]
    fn forwarding_module_help_names_flag() {
        for topic in [
            HelpTopic::Profile,
            HelpTopic::Run,
            HelpTopic::Trace,
            HelpTopic::Inventory,
        ] {
            assert!(
                topic.text().contains("--forwarding-module"),
                "{topic:?} help names the flag"
            );
        }
    }

    /// Controller ruling (remedies): every remedy a refusal can name is a
    /// real flag where it is shown. Trace shares the capture surface for
    /// `--module` and `--exclude-module`, but has no `--mode metrics`, so
    /// the `--counter-mode` remedy never shows there.
    #[test]
    fn refusal_remedies_are_valid_flags_on_trace() {
        let Command::Trace(t) = parse(args(&[
            "trace",
            "--pid",
            "42",
            "--module",
            "a.so",
            "--exclude-module",
            "b.so",
        ]))
        .unwrap() else {
            panic!("expected trace")
        };
        assert_eq!(t.modules, vec![PathBuf::from("a.so")]);
        assert_eq!(t.exclude_modules, vec![PathBuf::from("b.so")]);
        assert!(!t.metrics);
        assert_eq!(t.counter_mode, None);
        assert!(parse(args(&["trace", "--pid", "42", "--mode", "metrics"])).is_err());
    }

    #[test]
    fn validate_excludes_refuses_missing_paths_and_module_conflicts() {
        let slice_of = std::slice::from_ref;
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("libreal.so.1.2");
        std::fs::write(&real, b"fake").unwrap();
        let link = dir.path().join("liblink.so");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        // Missing path is a usage error.
        let missing = dir.path().join("nope.so");
        assert!(validate_excludes(&[], &[missing]).is_err());
        // Bare names need no existence.
        assert!(validate_excludes(&[], &[PathBuf::from("libp11-kit.so.0")]).is_ok());
        // Exact conflict.
        assert!(validate_excludes(slice_of(&real), slice_of(&real)).is_err());
        // Same file via symlink.
        assert!(validate_excludes(slice_of(&real), slice_of(&link)).is_err());
        // Bare-name basename conflict.
        assert!(validate_excludes(slice_of(&real), &[PathBuf::from("libreal.so.1.2")]).is_err());
        // No conflict.
        assert!(validate_excludes(slice_of(&real), &[PathBuf::from("other.so")]).is_ok());
        assert!(validate_excludes(&[], slice_of(&real)).is_ok());
    }

    /// A `--prearm-module` matching an `--exclude-module` is refused at
    /// startup with the same named-error shape as the `--module` conflict.
    #[test]
    fn validate_prearm_excludes_refuses_prearm_conflicts() {
        let slice_of = std::slice::from_ref;
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("libreal.so.1.2");
        std::fs::write(&real, b"fake").unwrap();
        let link = dir.path().join("liblink.so");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        // Exact conflict, same shape as --module.
        let error = validate_prearm_excludes(slice_of(&real), slice_of(&real))
            .expect_err("prearm naming an excluded file is refused");
        assert!(error.contains("--prearm-module"), "{error}");
        assert!(error.contains("--exclude-module"), "{error}");
        assert!(
            error.contains("refusing a module that is both included and excluded"),
            "{error}"
        );
        // Same file via symlink.
        assert!(validate_prearm_excludes(slice_of(&real), slice_of(&link)).is_err());
        // Bare-name basename conflict.
        assert!(
            validate_prearm_excludes(slice_of(&real), &[PathBuf::from("libreal.so.1.2")]).is_err()
        );
        // No conflict.
        assert!(validate_prearm_excludes(slice_of(&real), &[PathBuf::from("other.so")]).is_ok());
        assert!(validate_prearm_excludes(&[], slice_of(&real)).is_ok());
    }

    /// PA-5 I3 symlink twin: a prearm via a symlink is matched by the
    /// resolved basename, not just the given basename. `liblink.so` ->
    /// `libreal.so.1.2`, excluded by bare name `libreal.so.1.2`.
    #[test]
    fn validate_prearm_excludes_matches_resolved_basename_through_symlink() {
        let slice_of = std::slice::from_ref;
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("libreal.so.1.2");
        std::fs::write(&real, b"fake").unwrap();
        let link = dir.path().join("liblink.so");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let error = validate_prearm_excludes(slice_of(&link), &[PathBuf::from("libreal.so.1.2")])
            .expect_err("resolved basename matches through the symlink");
        assert!(error.contains("--prearm-module"), "{error}");
        assert!(error.contains("--exclude-module"), "{error}");
        assert!(
            error.contains("refusing a module that is both included and excluded"),
            "{error}"
        );
    }

    /// PA-5 I3 soname twin: `--prearm-module …/p11-kit-proxy.so`
    /// `--exclude-module libp11-kit.so.0`. The proxy is a symlink to
    /// `libp11-kit.so.0.4.8` whose ELF soname is `libp11-kit.so.0`; neither
    /// the given nor the resolved basename matches, only the soname.
    #[test]
    fn validate_prearm_excludes_matches_proxy_soname() {
        let candidates = [
            "/usr/lib/x86_64-linux-gnu/p11-kit-proxy.so",
            "/usr/lib64/p11-kit-proxy.so",
        ];
        let Some(proxy) = candidates.iter().map(PathBuf::from).find(|p| p.is_file()) else {
            // No p11-kit proxy on this host: nothing to conflict.
            return;
        };
        let error = validate_prearm_excludes(
            std::slice::from_ref(&proxy),
            &[PathBuf::from("libp11-kit.so.0")],
        )
        .expect_err("proxy soname matches the exclusion");
        assert!(error.contains("--prearm-module"), "{error}");
        assert!(error.contains("libp11-kit.so.0"), "{error}");
        assert!(
            error.contains("refusing a module that is both included and excluded"),
            "{error}"
        );
    }

    /// A real v0.7.1 discovery manifest (official release helper,
    /// SoftHSM) parses, validates clean, and passes the
    /// `--exclude-module` check; the attested basename still conflicts.
    /// See `tests/fixtures/upgrade/README.md` for provenance.
    #[test]
    fn v071_manifest_accepted_and_excludes_checked() {
        const MANIFEST: &[u8] =
            include_bytes!("../../../tests/fixtures/upgrade/v071-manifest-softhsm.json");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v071-softhsm.json");
        std::fs::write(&path, MANIFEST).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let manifest = crate::discovery::engine::parse_manifest_text(&text, &path)
            .expect("the runtime --manifest parser accepts the v0.7.1 manifest");
        assert_eq!(manifest.schema, p11scope_manifest::manifest::SCHEMA);
        assert!(
            crate::manifest_input::validate_structure(&manifest).is_empty(),
            "real manifest validates clean"
        );
        assert!(!manifest.surfaces.is_empty());
        assert!(!crate::manifest_input::is_getter_only(&manifest));
        assert!(
            validate_manifest_excludes(std::slice::from_ref(&path), &[PathBuf::from("other.so")])
                .is_ok()
        );
        assert!(
            validate_manifest_excludes(
                std::slice::from_ref(&path),
                &[PathBuf::from("libsofthsm2.so")]
            )
            .is_err()
        );
    }

    /// A `--manifest` attesting an excluded provider is refused at startup
    /// with the same named-error shape; unreadable manifests are left for
    /// discovery to report precisely.
    #[test]
    fn validate_manifest_excludes_refuses_manifest_conflicts() {
        let slice_of = std::slice::from_ref;
        let dir = tempfile::tempdir().unwrap();
        let provider = dir.path().join("libattested.so.1");
        std::fs::write(&provider, b"fake").unwrap();
        let manifest = dir.path().join("attested.json");
        std::fs::write(
            &manifest,
            format!(
                "{{\"module_path\": \"{}\", \"objects\": [{{\"id\": 0, \"path\": \"{}\"}}]}}",
                provider.display(),
                provider.display()
            ),
        )
        .unwrap();
        // Attested module path matching an exclusion is refused.
        let error = validate_manifest_excludes(slice_of(&manifest), slice_of(&provider))
            .expect_err("a manifest attesting an excluded provider is refused");
        assert!(error.contains("--manifest"), "{error}");
        assert!(error.contains("libattested.so.1"), "{error}");
        assert!(error.contains("--exclude-module"), "{error}");
        assert!(
            error.contains("refusing a module that is both included and excluded"),
            "{error}"
        );
        // Bare-name match on the attested basename.
        assert!(
            validate_manifest_excludes(slice_of(&manifest), &[PathBuf::from("libattested.so.1")])
                .is_err()
        );
        // No conflict.
        assert!(
            validate_manifest_excludes(slice_of(&manifest), &[PathBuf::from("other.so")]).is_ok()
        );
        // Unreadable or unparsable manifests are skipped, never misreported.
        let missing = dir.path().join("nope.json");
        assert!(validate_manifest_excludes(slice_of(&missing), slice_of(&provider)).is_ok());
        let broken = dir.path().join("broken.json");
        std::fs::write(&broken, b"not json").unwrap();
        assert!(validate_manifest_excludes(slice_of(&broken), slice_of(&provider)).is_ok());
    }

    #[test]
    fn bare_argv_prints_global_help() {
        assert_eq!(parse(args(&[])), Err(CliError::Help(HelpTopic::Global)));
    }

    #[test]
    fn help_routes_to_topics() {
        for (words, topic) in [
            (vec!["help"], HelpTopic::Global),
            (vec!["help", "profile"], HelpTopic::Profile),
            (vec!["help", "trace"], HelpTopic::Trace),
            (vec!["help", "run"], HelpTopic::Run),
            (vec!["help", "inspect"], HelpTopic::Inspect),
            (vec!["help", "doctor"], HelpTopic::Doctor),
            (vec!["help", "inventory"], HelpTopic::Inventory),
            (vec!["help", "inventory", "diff"], HelpTopic::InventoryDiff),
            (vec!["help", "inventory", "cbom"], HelpTopic::InventoryCbom),
        ] {
            assert_eq!(parse(args(&words)), Err(CliError::Help(topic)), "{words:?}");
        }
        let Err(CliError::Usage { message, topic }) = parse(args(&["help", "frobnicate"])) else {
            panic!("unknown help topic must be a usage error");
        };
        assert!(message.contains("unknown help topic"), "{message}");
        assert_eq!(topic, HelpTopic::Global);
    }

    // 7.10b widening: an owned run arms the PID target-exec
    // consumer for its child, so the flag parses there (the old
    // "records nothing beside run" refusal is gone).
    #[test]
    fn run_accepts_track_short_lived() {
        let Command::Run(armed) =
            parse(args(&["run", "--track-short-lived", "--", "true"])).unwrap()
        else {
            panic!("run --track-short-lived must parse");
        };
        assert!(armed.track_short_lived);
        let Command::Profile(profile_armed) =
            parse(args(&["profile", "--pid", "4242", "--track-short-lived"])).unwrap()
        else {
            panic!("profile --track-short-lived must parse");
        };
        assert!(profile_armed.track_short_lived);
    }

    // 7.10b finding-32 fix: run help documents the flag on its own
    // surface, so help and the parser agree (no "records nothing"
    // contradiction). The counter-mode refusal stays. Both sentences
    // are pinned exactly: the flag description must stay true for the
    // owned child (no "short-lived processes" overclaim), and the
    // refusal sentence must name the policy.
    #[test]
    fn run_help_documents_track_short_lived() {
        let run = HelpTopic::Run.text();
        let flag_sentence = "--track-short-lived also records exec-time detail (extra detail; default off): the kernel records exec-time\nexecutable identity and the child's own execs are grouped by linkage.";
        assert!(run.contains(flag_sentence), "{run}");
        assert!(
            run.contains("Refused beside --counter-mode: it arms Detailed captures only."),
            "{run}"
        );
    }

    // 7.10b widening: profile help no longer confines the flag to
    // cgroup/system captures; it names the --pid arming too.
    #[test]
    fn profile_help_describes_widened_track_short_lived() {
        let profile = HelpTopic::Profile.text();
        assert!(profile.contains("--track-short-lived"), "{profile}");
        assert!(
            !profile.contains("elsewhere it records nothing"),
            "{profile}"
        );
        assert!(
            profile.contains("on --pid it groups the target's own execs"),
            "{profile}"
        );
    }

    // 7.10b widening: trace arms the flag, so trace help documents it.
    #[test]
    fn trace_help_documents_track_short_lived() {
        let trace = HelpTopic::Trace.text();
        assert!(trace.contains("--track-short-lived"), "{trace}");
        assert!(
            trace.contains("on --pid it groups the target's own execs"),
            "{trace}"
        );
    }

    #[test]
    fn invalid_duration_names_examples() {
        let error = parse_duration("5x").expect_err("5x is not a duration");
        assert!(error.contains("(use 30, 30s, 5m or 1h)"), "{error}");
        for argv in [
            vec!["profile", "--pid", "4242", "--duration", "5x"],
            vec!["inventory", "--pid", "4242", "--duration", "5x"],
        ] {
            let Err(CliError::Usage { message, .. }) = parse(args(&argv)) else {
                panic!("{argv:?} must be a usage error");
            };
            assert!(
                message.contains("--duration: invalid value \"5x\""),
                "{message}"
            );
            assert!(message.contains("(use 30, 30s, 5m or 1h)"), "{message}");
            assert!(!message.contains('\n'), "{message}");
        }
    }

    #[test]
    fn doctor_system_names_pid_or_cgroup() {
        let Err(CliError::Usage { message, topic }) = parse(args(&["doctor", "--system"])) else {
            panic!("doctor --system must be a usage error");
        };
        assert!(
            message.contains("--pid") && message.contains("--cgroup"),
            "{message}"
        );
        assert!(!message.contains("takes no capture scope"), "{message}");
        assert_eq!(topic, HelpTopic::Doctor);
    }

    #[test]
    fn doctor_module_names_mapped_providers() {
        let Err(CliError::Usage { message, .. }) = parse(args(&["doctor", "--module", "x.so"]))
        else {
            panic!("doctor --module must be a usage error");
        };
        assert!(message.contains("to list mapped providers"), "{message}");
        assert!(!message.contains("module-specific discovery"), "{message}");
    }

    #[test]
    fn doctor_accepts_verbose_and_quiet() {
        let Command::Doctor(verbose) = parse(args(&["doctor", "-v"])).unwrap() else {
            panic!("doctor -v must parse");
        };
        assert!(verbose.verbose && !verbose.quiet);
        let Command::Doctor(quiet) = parse(args(&["doctor", "--quiet"])).unwrap() else {
            panic!("doctor --quiet must parse");
        };
        assert!(quiet.quiet && !quiet.verbose);
        let Command::Doctor(plain) = parse(args(&["doctor"])).unwrap() else {
            panic!("doctor must parse");
        };
        assert!(!plain.verbose && !plain.quiet);
        assert!(
            matches!(
                parse(args(&["doctor", "-v", "--quiet"])),
                Err(CliError::Usage { .. })
            ),
            "doctor must refuse -v with --quiet"
        );
    }

    #[test]
    fn global_help_is_short_with_examples_and_exit_line() {
        assert!(USAGE.lines().count() < 45, "{}", USAGE.lines().count());
        for line in USAGE.lines() {
            assert!(line.len() < 200, "overlong global help line: {line}");
        }
        assert!(USAGE.contains("p11scope help [command]"), "{USAGE}");
        for example in [
            "sudo p11scope run --pause auto -- pkcs11-tool --module /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so -L",
            "sudo p11scope profile --pid 4242 --duration 30s -o profile.json",
            "sudo p11scope inventory --system --duration 30s",
        ] {
            assert!(USAGE.contains(example), "{USAGE}");
        }
        assert_eq!(USAGE.matches("exit codes:").count(), 1, "{USAGE}");
    }

    #[test]
    fn every_help_carries_one_exit_code_line() {
        for topic in [
            HelpTopic::Global,
            HelpTopic::Profile,
            HelpTopic::Trace,
            HelpTopic::Run,
            HelpTopic::Inspect,
            HelpTopic::Doctor,
            HelpTopic::Inventory,
            HelpTopic::InventoryDiff,
            HelpTopic::InventoryCbom,
        ] {
            let help = topic.text();
            assert_eq!(
                help.matches("exit codes:").count(),
                1,
                "{topic:?} must carry exactly one exit-code line"
            );
        }
    }

    /// Audit test 7: every `exit codes:` line lists 130 where a second
    /// signal can abandon the run — profile/trace/run link cleanup
    /// (130), the global run clause, and the inventory detach (128 +
    /// signal).
    #[test]
    fn exit_code_lines_list_130_where_a_second_signal_abandons() {
        for topic in [HelpTopic::Profile, HelpTopic::Trace, HelpTopic::Run] {
            let help = topic.text();
            let line = help
                .lines()
                .find(|line| line.starts_with("exit codes:"))
                .unwrap();
            assert!(
                line.contains("130"),
                "{topic:?} can exit 130 on a second Ctrl-C: {line}"
            );
        }
        let global = HelpTopic::Global.text();
        let line = global
            .lines()
            .find(|line| line.starts_with("exit codes:"))
            .unwrap();
        assert!(
            line.contains("130"),
            "the global run clause names observer-side 130: {line}"
        );
        let help = HelpTopic::Inventory.text();
        let line = help
            .lines()
            .find(|line| line.starts_with("exit codes:"))
            .unwrap();
        assert!(
            line.contains("128"),
            "inventory can exit 128+signal during the detach: {line}"
        );
    }

    /// Fix2 B3: every `exit codes:` line names every exit-1 class the
    /// command can actually produce — the behavioral derivation tests
    /// (failing-writer injections per class) prove the code side; this
    /// test pins the words so the line cannot silently drop a class
    /// again.
    #[test]
    fn exit_code_lines_name_every_exit_1_class() {
        let line_for = |topic: HelpTopic| {
            topic
                .text()
                .lines()
                .find(|line| line.starts_with("exit codes:"))
                .unwrap()
                .to_string()
        };
        // Capture commands fail in capture, report delivery, or probe
        // detach; run's observing class covers its child-startup,
        // pause, settlement and handoff errors too.
        for (topic, first) in [
            (HelpTopic::Profile, "capture"),
            (HelpTopic::Trace, "capture"),
            (HelpTopic::Run, "observing"),
        ] {
            let line = line_for(topic);
            for class in [first, "report", "detach"] {
                assert!(
                    line.contains(class),
                    "{topic:?} exit 1 must name its {class} failures: {line}"
                );
            }
        }
        // Inspect and doctor fail reading/checking, or writing the
        // report afterwards.
        for topic in [HelpTopic::Inspect, HelpTopic::Doctor] {
            let line = line_for(topic);
            assert!(
                line.contains("report"),
                "{topic:?} exit 1 must name report-write failures: {line}"
            );
        }
        // Inventory fails observing nothing, writing no sink, or
        // diagnosing.
        let inventory = line_for(HelpTopic::Inventory);
        for class in ["inventory", "output", "diagnostics"] {
            assert!(
                inventory.contains(class),
                "inventory exit 1 must name its {class} failures: {inventory}"
            );
        }
        // Offline converters already name input/output failures; the
        // global line stays the generic umbrella.
        for topic in [HelpTopic::InventoryDiff, HelpTopic::InventoryCbom] {
            let line = line_for(topic);
            assert!(
                line.contains("input/output failures exit 1"),
                "{topic:?} must keep naming input/output failures: {line}"
            );
        }
        let global = line_for(HelpTopic::Global);
        assert!(
            global.contains("1 the command failed"),
            "the global line stays the generic umbrella: {global}"
        );
    }

    #[test]
    fn capture_examples_show_sudo_and_parse() {
        let run = HelpTopic::Run.text();
        for example in [
            "sudo p11scope run --pause auto -- pkcs11-tool --module /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so -L",
            "sudo p11scope run --pause auto -- pkcs11-tool --module /usr/lib64/pkcs11/libsofthsm2.so -L",
        ] {
            assert!(run.contains(example), "{run}");
        }
        assert!(!run.contains("/absolute/path/to/program"), "{run}");
        // 7.10b: run help documents the flag now (pinned by
        // run_help_documents_track_short_lived).
        let inventory = HelpTopic::Inventory.text();
        assert!(
            inventory.contains("sudo p11scope inventory --system --duration 30s"),
            "{inventory}"
        );
        // The sudo examples parse once the privilege prefix is stripped.
        for words in [
            "p11scope run --pause auto -- pkcs11-tool --module /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so -L",
            "p11scope run --pause auto -- pkcs11-tool --module /usr/lib64/pkcs11/libsofthsm2.so -L",
            "p11scope inventory --system --duration 30s",
        ] {
            parse(args(&words.split_whitespace().skip(1).collect::<Vec<_>>()))
                .unwrap_or_else(|error| panic!("{words} must parse: {error:?}"));
        }
    }

    #[test]
    fn global_help_qualifies_json_routes() {
        assert!(
            USAGE.contains("--json on inspect/inventory"),
            "global help must name which commands take --json: {USAGE}"
        );
        assert!(
            USAGE.contains("-o FILE on profile/run/inventory"),
            "global help must name the -o JSON route: {USAGE}"
        );
        assert!(
            USAGE.contains("trace streams text"),
            "global help must state trace streams text: {USAGE}"
        );
        assert!(
            USAGE.contains("--event-log"),
            "global help must name the inventory event stream: {USAGE}"
        );
        assert!(
            USAGE.contains("doctor is text-only"),
            "global help must state doctor has no JSON: {USAGE}"
        );
        assert!(
            !USAGE.contains("--json and -o are always complete"),
            "global help must not claim --json is universal: {USAGE}"
        );
    }

    #[test]
    fn json_flag_refusal_points_to_the_commands_json_route() {
        for (argv, route) in [
            (vec!["profile", "--pid", "7", "--json"], "-o FILE"),
            (vec!["trace", "--pid", "7", "--json"], "-o"),
            (vec!["run", "--json", "--", "/bin/true"], "-o FILE"),
            (vec!["doctor", "--json"], "text-only"),
        ] {
            let Err(CliError::Usage { message, .. }) = parse(args(&argv)) else {
                panic!("{argv:?} must refuse --json");
            };
            assert!(
                message.contains("unknown argument: --json"),
                "{argv:?}: {message}"
            );
            assert!(message.contains(route), "{argv:?}: {message}");
        }
        parse(args(&["inspect", "--pid", "7", "--json"])).unwrap();
        parse(args(&["inventory", "--pid", "7", "--json"])).unwrap();
    }

    #[test]
    fn docs_qualify_json_routes() {
        const README: &str = include_str!("../../../README.md");
        const USAGE_MD: &str = include_str!("../../../docs/usage.md");
        const OVERVIEW_MD: &str = include_str!("../../../docs/overview.md");
        for (name, text) in [
            ("README.md", README),
            ("docs/usage.md", USAGE_MD),
            ("docs/overview.md", OVERVIEW_MD),
        ] {
            // Backticks and line wraps are layout; the wording is the contract.
            let flat = text.replace('`', "").replace('\n', " ");
            assert!(
                flat.contains("--json on inspect/inventory"),
                "{name} must name which commands take --json"
            );
            assert!(
                flat.contains("doctor is text-only"),
                "{name} must state doctor has no JSON"
            );
        }
        assert!(
            !README.contains("--json` is always complete"),
            "README must not claim --json is universal"
        );
        assert!(
            !USAGE_MD.contains("`--json` and `-o` are always complete"),
            "usage.md must not claim --json is universal"
        );
        assert!(
            !OVERVIEW_MD.contains("`--json` and `-o` are always"),
            "overview.md must not claim --json is universal"
        );
    }

    #[test]
    fn manifest_attested_paths_fifo_yields_no_candidates() {
        // A --manifest FIFO must not hang the startup conflict check:
        // it is not a regular file, so it attests nothing (discovery
        // reports the manifest precisely). The writer feeds one valid
        // document; the read must refuse it rather than parse it.
        use std::os::unix::ffi::OsStrExt as _;
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("manifest.json");
        let raw = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: NUL-free path, mode bits only.
        assert_eq!(unsafe { libc::mkfifo(raw.as_ptr(), 0o644) }, 0);
        let writer = std::thread::spawn({
            let fifo = fifo.clone();
            move || {
                std::fs::write(
                    &fifo,
                    br#"{"module_path": "/lib/a.so", "objects": [{"path": "/lib/b.so"}]}"#,
                )
                .unwrap();
            }
        });
        let paths = manifest_attested_paths(&fifo);
        // A transient self-reader, opened only after the code ran: it
        // releases a writer the code never read from (the fixed path
        // refuses without opening), so the join below always completes.
        // When the code consumed the writer, this open and close is a
        // no-op on an empty writerless fifo.
        let releaser = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&fifo)
            .unwrap();
        writer.join().unwrap();
        drop(releaser);
        assert!(paths.is_empty(), "a FIFO attests no paths: {paths:?}");
    }

    #[test]
    fn manifest_attested_paths_deep_nesting_yields_no_candidates() {
        // The startup conflict check parses the operator's manifest
        // into a Value with no size bound: deeply nested input must
        // fail closed with no candidates, never crash. Plain brackets
        // hit serde_json's recursion limit; the RUSTSEC-2026-0650
        // proof-of-concept shape (inert without serde's `raw_value`
        // feature, which this workspace does not enable) parses but
        // names no module path.
        let dir = tempfile::tempdir().unwrap();
        let brackets = dir.path().join("brackets.json");
        std::fs::write(
            &brackets,
            format!("{}1{}", "[".repeat(10_000), "]".repeat(10_000)),
        )
        .unwrap();
        assert!(manifest_attested_paths(&brackets).is_empty());
        let probe = dir.path().join("probe.json");
        std::fs::write(
            &probe,
            crate::inventory_diff::input::rustsec_2026_0650_probe(400),
        )
        .unwrap();
        let paths = manifest_attested_paths(&probe);
        assert!(paths.is_empty(), "deep nesting attests no paths: {paths:?}");
    }

    // ------------------------------------------------------------------
    // --key-sizes opt-in (v0.8.0 keymeta, spec §10.5).
    // ------------------------------------------------------------------

    #[test]
    fn inventory_key_sizes_defaults_off() {
        // Absent means off, on every scope and in every build flavor.
        for scope in [
            vec!["--pid", "7"],
            vec!["--cgroup", "/sys/fs/cgroup/p11scope.slice"],
            vec!["--system"],
        ] {
            let mut argv = vec!["inventory"];
            argv.extend(scope);
            let Command::Inventory(parsed) = parse(args(&argv)).unwrap() else {
                panic!("{argv:?} should parse as inventory");
            };
            assert!(!parsed.key_sizes, "{argv:?} should default off");
        }
        // --key-operations alone never implies --key-sizes.
        let Command::Inventory(parsed) =
            parse(args(&["inventory", "--pid", "7", "--key-operations"])).unwrap()
        else {
            panic!("expected inventory");
        };
        assert!(!parsed.key_sizes, "key-operations alone leaves sizes off");
    }
