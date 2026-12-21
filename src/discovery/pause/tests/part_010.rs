
    /// SIGINT during a held `auto` pause ends the run by signal with its
    /// report, not with a `pause coordination cancelled` error; under
    /// `always` the run fails with that error and still writes the report. The child
    /// preloads the provider and then sleeps, so its startup loader hit
    /// holds deterministically; the one-shot hook raises a real SIGINT at
    /// that first proven hold (the child is stopped then). The cancelled
    /// cycle counts one partial, the child is resumed and settled by the
    /// forwarded signal, and the `-o` report is written with exit 130.
    /// (A fast `-L` child can finish between the resume and the forward
    /// and exit 0 instead; the sleep keeps the settlement exact.)
    #[test]
    #[ignore = "privileged: SIGINT during a held auto pause still writes the run report (root, BPF, SoftHSM)"]
    fn privileged_pause_sigint_during_hold_still_writes_report_lp64() {
        let _signal_guard = crate::run::ActualSignalTestGuard::hold();
        let dir = wrapper_work_dir("sigint-hold");
        let conf = wrapper_token(&dir);
        let _env = WrapperEnvGuard::set(&conf);
        let module = wrapper_softhsm_lib();
        // The direct child preloads the provider (its startup load holds)
        // and then sleeps past any forwarding race, so the forwarded
        // SIGINT deterministically settles it.
        let tool: Vec<std::ffi::OsString> = vec![
            "/usr/bin/env".into(),
            format!("SOFTHSM2_CONF={}", conf.display()).into(),
            format!("LD_PRELOAD={module}").into(),
            "/usr/bin/sleep".into(),
            "30".into(),
        ];
        // Default flags: parsed exactly as the operator types them, with
        // no --pause flag, so the CLI default is what the run exercises.
        let mut argv: Vec<std::ffi::OsString> = vec![
            "run".into(),
            "-o".into(),
            dir.join("sigint-hold.json").into(),
            "--".into(),
        ];
        argv.extend(tool);
        let parsed = crate::cli::parse(argv).expect("the default run parses");
        let crate::cli::Command::Run(args) = parsed else {
            panic!("expected an owned run");
        };
        assert_eq!(args.pause, PausePolicy::Auto, "omission is auto");
        let _hook = SigintWhileHeldGuard::arm();
        let outcome =
            crate::run::run_owned(&args).expect("the stopped run still completes with its report");
        assert_eq!(outcome.child_exit_code, Some(128 + libc::SIGINT));
        assert_eq!(outcome.evidence.pause, "partial");
        assert_eq!(outcome.evidence.pause_attempts, 1);
        assert_eq!(outcome.evidence.pause_partial, 1);
        assert_eq!(outcome.evidence.pause_confirmed, 0);
        assert_eq!(
            outcome.evidence.pause_refused, None,
            "a handed-back auto cycle is a signal end, not a refusal"
        );
        assert_eq!(
            outcome.evidence.pause_confirmed + outcome.evidence.pause_partial,
            outcome.evidence.pause_attempts,
            "pause counters do not add up"
        );
        assert_eq!(outcome.evidence.completeness, "PARTIAL");
        let document: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(dir.join("sigint-hold.json")).expect("report exists"),
        )
        .expect("valid JSON");
        assert!(
            document["functions"].as_array().is_some(),
            "the report carries the function table"
        );

        // The `always` twin: a required pause keeps refusing. The same stop
        // during the same hold fails the run with the cancellation, but the
        // calls already captured still publish (data always): the report is
        // written and never reads as a complete paused capture.
        let mut argv: Vec<std::ffi::OsString> = vec![
            "run".into(),
            "--pause".into(),
            "always".into(),
            "-o".into(),
            dir.join("sigint-hold-always.json").into(),
            "--".into(),
        ];
        argv.extend([
            "/usr/bin/env".into(),
            format!("SOFTHSM2_CONF={}", conf.display()).into(),
            format!("LD_PRELOAD={module}").into(),
            "/usr/bin/sleep".into(),
            "30".into(),
        ]);
        let parsed = crate::cli::parse(argv).expect("the always run parses");
        let crate::cli::Command::Run(args) = parsed else {
            panic!("expected an owned run");
        };
        assert_eq!(args.pause, PausePolicy::Always);
        drop(_hook);
        let _hook = SigintWhileHeldGuard::arm();
        let error = crate::run::run_owned(&args)
            .expect_err("a required pause refuses a stop during its hold");
        assert!(
            format!("{error:#}").contains("pause coordination cancelled"),
            "the refusal names the cancellation: {error:#}"
        );
        let always: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(dir.join("sigint-hold-always.json"))
                .expect("a refused required pause still publishes its report"),
        )
        .expect("valid JSON");
        assert!(
            always["functions"].as_array().is_some(),
            "the refused run's report carries the function table"
        );
        let evidence = &always["evidence"];
        assert_eq!(
            evidence["completeness"], "PARTIAL",
            "a refused required pause is never a complete capture"
        );
        assert_eq!(
            evidence["pause"], "partial",
            "a refused required pause never reads as a confirmed pause"
        );
        assert_eq!(evidence["pause_attempts"], 1);
        assert_eq!(evidence["pause_confirmed"], 0);
        assert_eq!(
            evidence["pause_partial"], 1,
            "the refused cycle counts as one partial attempt"
        );
        assert_eq!(
            evidence["pause_unavailable"], 0,
            "a refused cycle counts partial, never unavailable"
        );
        assert_eq!(
            evidence["pause_refused"], "interrupted",
            "a stop during the hold refuses as interrupted"
        );
        assert_eq!(
            evidence["pause_confirmed"]
                .as_u64()
                .expect("confirmed count")
                + evidence["pause_partial"].as_u64().expect("partial count")
                + evidence["pause_unavailable"]
                    .as_u64()
                    .expect("unavailable count"),
            evidence["pause_attempts"].as_u64().expect("attempt count"),
            "pause counters do not add up"
        );
    }

    /// A second exec after the provider already loads: the owned task maps
    /// SoftHSM under its first image (via `LD_PRELOAD`) and then execs the
    /// workload. The exec refresh keeps the observation exact and confirmed.
    #[test]
    #[ignore = "privileged: run --pause auto through a preload-then-exec wrapper with a SoftHSM workload (root, BPF, SoftHSM, pkcs11-tool)"]
    fn privileged_pause_auto_preloaded_exec_matches_direct_count_lp64() {
        let _signal_guard = crate::run::ActualSignalTestGuard::hold();
        let dir = wrapper_work_dir("preload");
        let conf = wrapper_token(&dir);
        let _env = WrapperEnvGuard::set(&conf);
        let module = wrapper_softhsm_lib();
        let (direct, direct_doc) = wrapper_profile(
            PausePolicy::Auto,
            wrapper_pkcs11_tool(module),
            &dir.join("direct.json"),
        );
        assert_eq!(direct.child_exit_code, Some(0));
        let oracle = wrapper_total_calls(&direct_doc);
        assert!(oracle > 0, "the oracle workload must observe calls");
        assert_sigstop_lattice(&direct.evidence);
        let script = format!("exec /usr/bin/pkcs11-tool --module {module} -O --login --pin 1234");
        let wrapped = vec![
            std::ffi::OsString::from("/usr/bin/env"),
            std::ffi::OsString::from(format!("SOFTHSM2_CONF={}", conf.display())),
            std::ffi::OsString::from(format!("LD_PRELOAD={module}")),
            std::ffi::OsString::from("/bin/sh"),
            std::ffi::OsString::from("-c"),
            std::ffi::OsString::from(script),
        ];
        let (outcome, document) =
            wrapper_profile(PausePolicy::Auto, wrapped, &dir.join("wrapped.json"));
        assert_eq!(outcome.child_exit_code, Some(0));
        assert_eq!(
            wrapper_total_calls(&document),
            oracle,
            "the preloaded exec must observe exactly the direct count"
        );
        assert_sigstop_lattice(&outcome.evidence);
    }
