
    /// H5 transfer seam: a coordinator-held terminal batch still owns its
    /// records while the retry reconciles, so the nested pull budget seeds
    /// against it. At full occupancy the retry reads nothing fresh: the
    /// batch stays retained and the ring stays queued for a later turn.
    #[test]
    fn coordinator_held_terminal_batch_counts_against_nested_pull_budget() {
        // Retain a full-capacity prefix into the coordinator-held batch,
        // then install it so the engine holds full occupancy.
        let (child, mut engine, owner, mut session) = pause_credit_harness();
        session.dequeues.extend((0..DISCOVERY_HELD_CAP).map(|_| {
            Ok(Some(DiscoveryItem::Record(loader_record_for(
                owner,
                child.pid(),
            ))))
        }));
        session
            .dequeues
            .push_back(Err(anyhow::anyhow!("scripted ring read failed")));
        session.dequeues.extend((0..8u32).map(|index| {
            Ok(Some(DiscoveryItem::Record(exec_record_for(
                6_000_000 + index,
            ))))
        }));
        let mut terminal_batch = None;
        with_session_io(&mut engine, &mut session, &child, |io| {
            io.apply_batch(Vec::new(), None, true, false, &mut terminal_batch)
                .expect("the prefix retains")
        });
        assert_eq!(
            terminal_batch
                .as_ref()
                .expect("prefix retained")
                .record_count(),
            DISCOVERY_HELD_CAP
        );
        engine
            .install_terminal_batch(terminal_batch.take().expect("prefix retained"), Vec::new())
            .expect("the pending journal accepts its batch");
        assert_eq!(engine.discovery_held_len(), DISCOVERY_HELD_CAP);
        // The retry's ring reads would succeed: drop the scripted error so
        // only the shared allowance stands between the drain and the spares.
        assert!(
            session
                .dequeues
                .pop_front()
                .expect("scripted error queued")
                .is_err()
        );
        assert_eq!(session.dequeues.len(), 8);
        // The retry reconciles the batch coordinator-side before seeding
        // its nested budget: at full occupancy it reads nothing fresh.
        with_session_io(&mut engine, &mut session, &child, |io| {
            io.apply_batch(Vec::new(), None, true, false, &mut terminal_batch)
                .expect_err("full occupancy refuses fresh acquisition");
        });
        assert_eq!(
            session.dequeues.len(),
            8,
            "a refused retry never reads the ring"
        );
        assert_eq!(
            engine.discovery_held_len(),
            0,
            "the refused batch returns coordinator-side"
        );
        assert_eq!(
            terminal_batch
                .as_ref()
                .expect("batch retained")
                .record_count(),
            DISCOVERY_HELD_CAP,
            "nothing acquired past the shared allowance"
        );
    }

    /// Names of the production items calling `needle` (definition
    /// lines excluded): the audited set. Test-attributed callers are
    /// skipped when `test_ok`, else fail loudly.
    fn callers_of(needle: &str, test_ok: bool) -> std::collections::BTreeSet<String> {
        use crate::test_support::split_sources as ss;
        let bare = needle.trim_end_matches('(');
        let mut out = std::collections::BTreeSet::new();
        // Definition lines are signatures, never body text, so a
        // body containing the needle holds a call (neither audited
        // helper recurses: the expected sets below prove it).
        for item in ss::production_items_in("src/run.rs") {
            if item.kind == "impl" || !item.body.contains(needle) {
                continue;
            }
            let key = match (item.kind.as_str(), item.ty.as_deref()) {
                ("fn", Some(ty)) => format!("{ty}::{name}", name = item.name),
                (kind, _) => format!("{kind} {name}", name = item.name),
            };
            let full = ss::item_body("src/run.rs", &key);
            let marker = format!("fn {name}(", name = item.name);
            let test = full
                .lines()
                .take_while(|line| !line.contains(&marker))
                .any(|line| matches!(line.trim(), "#[test]" | "#[cfg(test)]"));
            if test {
                assert!(test_ok, "production {bare} call sits in a test item");
                continue;
            }
            out.insert(item.name.clone());
        }
        out
    }

    /// `run` frees its owned PID only after the pause authorization is gone.
    /// The `PAUSE_PIDS` entry is keyed by (tgid, generation token), both
    /// taken from the PID number, so a process reusing the number while an
    /// entry is armed would be stopped by the discovery hook. Reaping (which
    /// frees the number) therefore always follows the coordinator's terminal
    /// cleanup, which removes the authorization. This pins the funnel:
    /// `Owned::finish` requests the stop gate and cleans up before it
    /// settles, settlement has that one call site, and every other
    /// production reap precedes the first arm (setup and preflight
    /// failures return before the coordinator exists). Observer-side ends
    /// settle through `settle_observer_end_without_kill`, which is called
    /// only from `settle_owned_child`, so its reaps stay inside the same
    /// post-cleanup funnel. The staged commit it delegates to,
    /// `commit_staged_observer_handoff`, is likewise called only from
    /// there, so the race reap stays in the funnel too.
    /// The capture loops route every end (exit, error, signal, timeout,
    /// kill-on-timeout, second SIGINT) through that same finish; that
    /// routing is an audited property of `run.rs`, documented here:
    /// - `capture_profile`/`capture_trace` return only through
    ///   `finish_capture_error`, `finish_quiesce_error` or
    ///   `finish_capture_with`, each of which runs `Owned::finish` (cleanup
    ///   then settlement) before any reap or detach;
    /// - pre-arm failures (`combine_setup_failure`, the preflight closure)
    ///   reap before `Owned` exists, when no entry was ever armed;
    /// - the staged duration commit (`commit_staged_duration_handoff`)
    ///   reaps a post-seal exit only after `run_loop` returned;
    /// - `OwnedChild::drop` reaps only what that funnel left behind.
    #[test]
    fn owned_reap_follows_pause_cleanup_before_settlement() {
        use crate::test_support::item_pins::absent_elsewhere;
        use crate::test_support::split_sources as ss;
        // The core ordering: cleanup before settlement in the one finish.
        let finish = ss::item_body("src/run.rs", "Owned::finish");
        let cleanup = finish
            .find("self.coordinator.cleanup(")
            .expect("finish cleans up");
        let settle = finish.find("settle_owned_child(").expect("finish settles");
        assert!(
            cleanup < settle,
            "Owned::finish must remove the pause authorization before settling the child"
        );
        // The stop gate is requested in the same finish before
        // settlement, so the links' background move never outruns it.
        let stop = finish
            .find("stop_gate().request_stop()")
            .expect("finish requests the stop gate");
        assert!(
            stop < settle,
            "Owned::finish must request the stop gate before settling the child"
        );
        // The single funnel: settlement is defined once and called from
        // finish only (test calls live past the tests-mod anchor).
        assert_eq!(
            finish.matches("settle_owned_child(").count(),
            1,
            "settle_owned_child must keep its definition plus the one finish call"
        );
        absent_elsewhere(
            "settle_owned_child(",
            &["Owned::finish"],
            "settle_owned_child must keep its definition plus the one finish call",
        );
        // The observer-side settlement is defined once and called from
        // settle_owned_child only, so its reaps stay in the funnel.
        let settle_body = ss::item_body("src/run.rs", "fn settle_owned_child");
        assert_eq!(
            settle_body
                .matches("settle_observer_end_without_kill(")
                .count(),
            1,
            "settle_observer_end_without_kill must keep its definition plus the one settle call"
        );
        absent_elsewhere(
            "settle_observer_end_without_kill(",
            &["fn settle_owned_child"],
            "settle_observer_end_without_kill must keep its definition plus the one settle call",
        );
        // The staged observer-side commit is defined once and called from
        // the observer-side settlement only, so its race reap stays in
        // the funnel.
        let observer = ss::item_body("src/run.rs", "fn settle_observer_end_without_kill");
        assert_eq!(
            observer.matches("commit_staged_observer_handoff(").count(),
            1,
            "commit_staged_observer_handoff must keep its definition plus the one settle call"
        );
        absent_elsewhere(
            "commit_staged_observer_handoff(",
            &["fn settle_observer_end_without_kill"],
            "commit_staged_observer_handoff must keep its definition plus the one settle call",
        );
        // The staged duration commit reaps a child that exited after the
        // report sealed. It runs once, after the run loop's finish (pause
        // cleanup and settlement), from the owned run only.
        let owned_run = ss::item_body("src/run.rs", "fn run_owned_inner_with_host");
        assert_eq!(
            owned_run.matches("commit_staged_duration_handoff(").count(),
            1,
            "commit_staged_duration_handoff must keep its definition plus the one owned-run call"
        );
        absent_elsewhere(
            "commit_staged_duration_handoff(",
            &["fn run_owned_inner_with_host"],
            "commit_staged_duration_handoff must keep its definition plus the one owned-run call",
        );
        // Order, not just count: the one call sits in the owned run after
        // `run_loop` returns (cleanup and settlement already ran there).
        let loop_call = owned_run
            .find("let evidence = run_loop(")
            .expect("owned run calls run_loop");
        let commit_call = owned_run
            .find("commit_staged_duration_handoff(")
            .expect("owned run commits the staged duration handoff");
        assert!(
            loop_call < commit_call,
            "the staged duration commit must follow run_loop in the owned run"
        );
        // No new direct reaps: every production terminate_and_reap call
        // stays in its audited function.
        let reapers = callers_of("terminate_and_reap(", true);
        assert_eq!(
            reapers,
            std::collections::BTreeSet::from([
                "abort_pending_handoff".to_string(),
                "combine_setup_failure".to_string(),
                "commit_staged_duration_handoff".to_string(),
                "commit_staged_observer_handoff".to_string(),
                "run_owned_inner_with_host".to_string(),
                "settle_observer_end_without_kill".to_string(),
                "settle_owned_child".to_string(),
                "wait_for".to_string(),
            ]),
            "a reap moved outside its audited function: {reapers:?}"
        );
        // The wait_for kill arm stays dead: every production call passes
        // false, and production calls come only from the post-cleanup
        // settle paths.
        for item in ss::production_items_in("src/run.rs") {
            for line in item.body.lines() {
                if line.contains("wait_for(") && !line.contains("fn wait_for(") {
                    assert!(
                        line.contains(", false)"),
                        "wait_for must never take the kill arm: {line:?}"
                    );
                }
            }
        }
        let waiters = callers_of("wait_for(", false);
        assert_eq!(
            waiters,
            std::collections::BTreeSet::from([
                // The terminal pre-seal probe: it only sees a child that
                // `settle_owned_child` already staged, so after cleanup.
                "reap_exited_staged_handoff_before_seal".to_string(),
                "settle_after_signal_with_grace_and".to_string(),
                "stage_handoff".to_string(),
            ]),
            "wait_for must stay inside the settle paths: {waiters:?}"
        );
        // Pre-arm reaps: setup failures and the preflight closure run
        // before Owned (and its coordinator) exists, so no entry is armed.
        // All these sites live in the owned run, so the order pins
        // within the one item.
        let owned = owned_run
            .find("let mut owned = Owned {")
            .expect("Owned construction");
        let mut combines = 0;
        for (offset, _) in owned_run.match_indices("combine_setup_failure(") {
            combines += 1;
            assert!(
                offset < owned,
                "setup failure must precede the owned coordinator"
            );
        }
        assert_eq!(combines, 7, "the seven setup-failure sites precede Owned");
        absent_elsewhere(
            "combine_setup_failure(",
            &["fn run_owned_inner_with_host"],
            "setup failure must precede the owned coordinator",
        );
        let mut reaps = 0;
        for (offset, _) in owned_run.match_indices("terminate_and_reap(") {
            reaps += 1;
            assert!(
                offset < owned,
                "the preflight reap must precede the owned coordinator"
            );
        }
        assert_eq!(reaps, 1, "one preflight reap precedes Owned");
    }

    /// SoftHSM2 provider layouts across hosts (Debian multiarch, the
    /// `/usr/lib` layout of the vng guests, Fedora `/usr/lib64`). The first
    /// present one wins; the run fails loudly when none is installed.
    fn wrapper_softhsm_lib() -> &'static str {
        const CANDIDATES: &[&str] = &[
            "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
            "/usr/lib/softhsm/libsofthsm2.so",
            "/usr/lib64/pkcs11/libsofthsm2.so",
        ];
        CANDIDATES
            .iter()
            .copied()
            .find(|path| std::path::Path::new(path).is_file())
            .expect("a SoftHSM2 provider must be installed for the wrapper cells")
    }

    /// A fresh SoftHSM token for one cell. Each cell owns its token directory,
    /// so cells never share token state even when run back to back.
    fn wrapper_token(dir: &std::path::Path) -> std::path::PathBuf {
        let tokens = dir.join("tokens");
        std::fs::create_dir_all(&tokens).expect("token dir");
        let conf = dir.join("softhsm2.conf");
        std::fs::write(
            &conf,
            format!(
                "directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n",
                tokens.display()
            ),
        )
        .expect("token conf");
        let output = std::process::Command::new("/usr/bin/softhsm2-util")
            .env("SOFTHSM2_CONF", &conf)
            .args([
                "--init-token",
                "--free",
                "--label",
                "pausewrap",
                "--so-pin",
                "5678",
                "--pin",
                "1234",
            ])
            .output()
            .expect("spawn softhsm2-util");
        assert!(
            output.status.success(),
            "token init: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        wrapper_chown_invoker(dir);
        conf
    }

    /// Root-created token state is unusable to the owned child, which runs as
    /// the sudo invoker. Hand the cell dir to that account. Without sudo (or
    /// unprivileged) there is nothing to hand over, and the run itself refuses
    /// loudly below.
    fn wrapper_chown_invoker(dir: &std::path::Path) {
        let (Ok(uid), Ok(gid)) = (std::env::var("SUDO_UID"), std::env::var("SUDO_GID")) else {
            return;
        };
        // SAFETY: reading the effective uid has no preconditions.
        if uid == "0" || unsafe { libc::geteuid() } != 0 {
            return;
        }
        let status = std::process::Command::new("chown")
            .arg("-R")
            .arg(format!("{uid}:{gid}"))
            .arg(dir)
            .status()
            .expect("spawn chown");
        assert!(status.success(), "handing the cell dir to the invoker");
    }

    /// `run` passes `SOFTHSM2_CONF` through to its child environment, so
    /// the direct oracle needs it in the observer's environment. Restored on
    /// drop; privileged cells run `--exact --test-threads=1`.
    struct WrapperEnvGuard {
        previous: Option<std::ffi::OsString>,
    }

    impl WrapperEnvGuard {
        fn set(conf: &std::path::Path) -> Self {
            let previous = std::env::var_os("SOFTHSM2_CONF");
            // SAFETY: the cell runs alone; nothing else in this process
            // touches the environment while the guard is alive.
            unsafe { std::env::set_var("SOFTHSM2_CONF", conf) };
            Self { previous }
        }
    }

    impl Drop for WrapperEnvGuard {
        fn drop(&mut self) {
            // SAFETY: as above.
            unsafe {
                match self.previous.take() {
                    Some(previous) => std::env::set_var("SOFTHSM2_CONF", previous),
                    None => std::env::remove_var("SOFTHSM2_CONF"),
                }
            }
        }
    }

    fn wrapper_work_path(cell: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("pause-wrap-{cell}-{}", std::process::id()))
    }

    fn wrapper_work_dir(cell: &str) -> std::path::PathBuf {
        let dir = wrapper_work_path(cell);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("cell dir");
        let_the_invoker_reach_the_cell_dir();
        dir
    }

    /// The campaign runner points TMPDIR at a root-only dir. The child runs
    /// as the invoker and could not open a library or token below it.
    /// Search only: names stay hidden, and every higher ancestor is
    /// traversable already.
    fn let_the_invoker_reach_the_cell_dir() {
        use std::os::unix::fs::PermissionsExt as _;
        // SAFETY: reading the effective uid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let tmp = std::env::temp_dir();
        let mut permissions = std::fs::metadata(&tmp).expect("stat campaign TMPDIR").permissions();
        permissions.set_mode(permissions.mode() | 0o001);
        std::fs::set_permissions(&tmp, permissions).expect("search bit on campaign TMPDIR");
    }

    fn wrapper_pkcs11_tool(module: &str) -> Vec<std::ffi::OsString> {
        vec![
            "/usr/bin/pkcs11-tool".into(),
            "--module".into(),
            module.into(),
            "-O".into(),
            "--login".into(),
            "--pin".into(),
            "1234".into(),
        ]
    }

    fn wrapper_profile(
        pause: PausePolicy,
        command: Vec<std::ffi::OsString>,
        out: &std::path::Path,
    ) -> (crate::run::OwnedRunOutcome, serde_json::Value) {
        wrapper_profile_inner(pause, command, out, Vec::new(), Vec::new())
    }

    /// The pre-armed twin: the named provider is armed before the fork,
    /// so a grandchild that loads it mid-run is hooked from its first
    /// call instead of racing discovery's admission passes.
    fn wrapper_profile_prearmed(
        pause: PausePolicy,
        command: Vec<std::ffi::OsString>,
        out: &std::path::Path,
        module: &str,
    ) -> (crate::run::OwnedRunOutcome, serde_json::Value) {
        let path = std::path::PathBuf::from(module);
        wrapper_profile_inner(pause, command, out, vec![path.clone()], vec![path])
    }

    fn wrapper_profile_inner(
        pause: PausePolicy,
        command: Vec<std::ffi::OsString>,
        out: &std::path::Path,
        modules: Vec<std::path::PathBuf>,
        prearm_modules: Vec<std::path::PathBuf>,
    ) -> (crate::run::OwnedRunOutcome, serde_json::Value) {
        let args = crate::cli::RunArgs {
            track_short_lived: false,
            verbose: false,
            quiet: false,
            kind: crate::cli::Kind::Profile,
            modules,
            exclude_modules: vec![],
            manifests: Vec::new(),
            prearm_modules,
            module_only: vec![],
            forwarding_modules: Vec::new(),
            hooks: crate::discovery::hooks::HookRegistry::builtin(),
            metrics: false,
            counter_mode: None,
            select_endpoint: None,
            duration: None,
            out: Some(out.to_path_buf()),
            output_owner: None,
            out_is_stdout: false,
            max_events: None,
            max_scan_pids: None,
            ring_bytes: None,
            drain_interval: None,
            unsafe_requested: false,
            allow_confined_uretprobe: false,
            pause,
            attach_backend: crate::attach::BackendSelection::default(),
            kill_on_timeout: false,
            user: None,
            command,
            count_internal_calls: false,
        };
        let outcome = crate::run::run_owned(&args).expect("owned run completes");
        let text = std::fs::read_to_string(out).expect("report exists");
        let document: serde_json::Value = serde_json::from_str(&text).expect("valid JSON");
        (outcome, document)
    }

    fn wrapper_total_calls(document: &serde_json::Value) -> u64 {
        document["functions"]
            .as_array()
            .expect("functions array")
            .iter()
            .map(|function| function["calls"].as_u64().expect("call count"))
            .sum()
    }

    fn assert_sigstop_lattice(evidence: &crate::render::Evidence) {
        assert_eq!(
            evidence.pause_confirmed + evidence.pause_partial,
            evidence.pause_attempts,
            "pause counters do not add up"
        );
        assert!(evidence.pause_attempts > 0, "auto attempted nothing");
        assert_eq!(evidence.pause_partial, 0, "every stop must confirm");
        assert_eq!(evidence.pause, "sigstop");
        assert_eq!(evidence.pause_confirmed, evidence.pause_attempts);
    }

    /// `run --pause auto -- env VAR=… pkcs11-tool …`: the same task execs a
    /// second image before loading the provider. The pause follows that exec
    /// chain, so the wrapper observes exactly the direct run's calls with
    /// every stop confirmed.
    #[test]
    #[ignore = "privileged: run --pause auto through env with a SoftHSM workload (root, BPF, SoftHSM, pkcs11-tool)"]
    fn privileged_pause_auto_env_wrapper_matches_direct_count_lp64() {
        let _signal_guard = crate::run::ActualSignalTestGuard::hold();
        let dir = wrapper_work_dir("env");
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
        let mut wrapped = vec![
            std::ffi::OsString::from("/usr/bin/env"),
            std::ffi::OsString::from(format!("SOFTHSM2_CONF={}", conf.display())),
        ];
        wrapped.extend(wrapper_pkcs11_tool(module));
        let (outcome, document) =
            wrapper_profile(PausePolicy::Auto, wrapped, &dir.join("wrapped.json"));
        assert_eq!(outcome.child_exit_code, Some(0));
        assert_eq!(
            wrapper_total_calls(&document),
            oracle,
            "the env wrapper must observe exactly the direct count"
        );
        assert_sigstop_lattice(&outcome.evidence);
    }

    /// `run --pause auto -- sh -c 'exec …'`: the shell replaces itself with
    /// the workload in the same task. Same oracle and lattice as the env cell.
    #[test]
    #[ignore = "privileged: run --pause auto through sh -c exec with a SoftHSM workload (root, BPF, SoftHSM, pkcs11-tool)"]
    fn privileged_pause_auto_shexec_wrapper_matches_direct_count_lp64() {
        let _signal_guard = crate::run::ActualSignalTestGuard::hold();
        let dir = wrapper_work_dir("shexec");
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
            "the sh -c exec wrapper must observe exactly the direct count"
        );
        assert_sigstop_lattice(&outcome.evidence);
    }

    /// `run --pause auto -- sh -c '… & wait'`: the provider loads in a
    /// grandchild inside the run-tree cgroup scope, so the pause+tree
    /// follows it. The grandchild's calls land ledger-exact; the
    /// grandchild retires between admission passes, so the verdict is
    /// honestly PARTIAL with one descendant gap. Only the owned child
    /// carries a pause row: the kernel stops no grandchild, and one
    /// late epoch goes partial (at most one; see the bound below)
    /// while every live window stays protected by a confirmed stop.
    /// The background `& wait` form forces the fork on every shell:
    /// some shells replace themselves with a lone `sh -c` command
    /// instead of forking. The trailing `exec sleep 2` settles the
    /// terminal drain: without it the grandchild's exit can land past
    /// the drain's read position on some hosts and the gap counts via
    /// the fail-closed sweep instead of the exit ledger.
    #[test]
    #[ignore = "privileged: run --pause auto through a forking sh wrapper with a SoftHSM workload (root, BPF, SoftHSM, pkcs11-tool)"]
    fn privileged_pause_auto_shfork_wrapper_reports_honest_gap_lp64() {
        let _signal_guard = crate::run::ActualSignalTestGuard::hold();
        let dir = wrapper_work_dir("shfork");
        let conf = wrapper_token(&dir);
        let _env = WrapperEnvGuard::set(&conf);
        let module = wrapper_softhsm_lib();
        let (direct, direct_doc) = wrapper_profile_prearmed(
            PausePolicy::Auto,
            wrapper_pkcs11_tool(module),
            &dir.join("direct.json"),
            module,
        );
        assert_eq!(direct.child_exit_code, Some(0));
        let oracle = wrapper_total_calls(&direct_doc);
        assert!(oracle > 0, "the oracle proves the token can produce calls");
        assert_sigstop_lattice(&direct.evidence);
        let script = format!(
            "/usr/bin/pkcs11-tool --module {module} -O --login --pin 1234 & wait; exec sleep 2"
        );
        let wrapped = vec![
            std::ffi::OsString::from("/bin/sh"),
            std::ffi::OsString::from("-c"),
            std::ffi::OsString::from(script),
        ];
        let (outcome, document) = wrapper_profile_prearmed(
            PausePolicy::Auto,
            wrapped,
            &dir.join("wrapped.json"),
            module,
        );
        assert_eq!(
            outcome.child_exit_code,
            Some(0),
            "the grandchild workload must succeed"
        );
        assert_eq!(
            wrapper_total_calls(&document),
            oracle,
            "the grandchild's calls land ledger-exact"
        );
        assert!(
            outcome.evidence.pause_attempts > 0,
            "auto attempted nothing"
        );
        assert_eq!(
            outcome.evidence.pause_confirmed + outcome.evidence.pause_partial,
            outcome.evidence.pause_attempts,
            "pause counters do not add up"
        );
        assert!(
            outcome.evidence.pause_partial <= 1,
            "at most one stop goes partial: {}",
            outcome.evidence.pause_partial
        );
        assert_eq!(
            outcome.evidence.unprotected_live_windows, 0,
            "every live window was protected by a confirmed stop"
        );
        assert_eq!(outcome.evidence.completeness, "PARTIAL");
        assert_eq!(
            outcome.evidence.pid_descendant_gaps, 1,
            "the retired grandchild is one honest gap"
        );
    }

    /// `--pause never` twin: the wrapper shape without any pause completes and
    /// publishes the neutral lattice. Call counts stay out of this cell: an
    /// unpaused child can outrun discovery under load, so exact counts are
    /// verified live, not pinned here.
    #[test]
    #[ignore = "privileged: run --pause never through env with a SoftHSM workload (root, BPF, SoftHSM, pkcs11-tool)"]
    fn privileged_pause_never_env_wrapper_publishes_neutral_lattice_lp64() {
        let _signal_guard = crate::run::ActualSignalTestGuard::hold();
        let dir = wrapper_work_dir("never");
        let conf = wrapper_token(&dir);
        let _env = WrapperEnvGuard::set(&conf);
        let module = wrapper_softhsm_lib();
        let (direct, _) = wrapper_profile(
            PausePolicy::Never,
            wrapper_pkcs11_tool(module),
            &dir.join("direct.json"),
        );
        assert_eq!(direct.child_exit_code, Some(0));
        assert_eq!(direct.evidence.pause, "none");
        assert_eq!(direct.evidence.pause_attempts, 0);
        let mut wrapped = vec![
            std::ffi::OsString::from("/usr/bin/env"),
            std::ffi::OsString::from(format!("SOFTHSM2_CONF={}", conf.display())),
        ];
        wrapped.extend(wrapper_pkcs11_tool(module));
        let (outcome, _) = wrapper_profile(PausePolicy::Never, wrapped, &dir.join("wrapped.json"));
        assert_eq!(outcome.child_exit_code, Some(0));
        assert_eq!(outcome.evidence.pause, "none");
        assert_eq!(outcome.evidence.pause_attempts, 0);
    }

    /// First-contact default: `run` with no `--pause` flag counts a fast
    /// child that dlopens SoftHSM exactly. The oracle is the same workload
    /// under explicit `--pause auto`; the `--pause never` twin completes
    /// with the neutral lattice and at most the oracle's calls (an
    /// unpaused child misses the early burst, never invents calls).
    #[test]
    #[ignore = "privileged: run with default flags counts a fast SoftHSM child exactly (root, BPF, SoftHSM, pkcs11-tool)"]
    fn privileged_pause_default_flags_count_fast_child_exact_lp64() {
        let _signal_guard = crate::run::ActualSignalTestGuard::hold();
        let dir = wrapper_work_dir("default");
        let conf = wrapper_token(&dir);
        let _env = WrapperEnvGuard::set(&conf);
        let module = wrapper_softhsm_lib();
        // The audit's first-contact shape: list slots and exit fast.
        let tool: Vec<std::ffi::OsString> = vec![
            "/usr/bin/pkcs11-tool".into(),
            "--module".into(),
            module.into(),
            "-L".into(),
        ];
        // Default flags: parsed exactly as the operator types them, with
        // no --pause flag, so the CLI default is what the run exercises.
        let mut argv: Vec<std::ffi::OsString> = vec![
            "run".into(),
            "-o".into(),
            dir.join("default.json").into(),
            "--".into(),
        ];
        argv.extend(tool.clone());
        let parsed = crate::cli::parse(argv).expect("the default run parses");
        let crate::cli::Command::Run(default_args) = parsed else {
            panic!("expected an owned run");
        };
        assert_eq!(default_args.pause, PausePolicy::Auto, "omission is auto");
        let (oracle_outcome, oracle_doc) =
            wrapper_profile(PausePolicy::Auto, tool.clone(), &dir.join("oracle.json"));
        assert_eq!(oracle_outcome.child_exit_code, Some(0));
        let oracle = wrapper_total_calls(&oracle_doc);
        assert!(oracle > 0, "the oracle workload must observe calls");
        assert_sigstop_lattice(&oracle_outcome.evidence);
        let default_outcome =
            crate::run::run_owned(&default_args).expect("the default run completes");
        assert_eq!(default_outcome.child_exit_code, Some(0));
        let default_doc: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(dir.join("default.json")).expect("report exists"),
        )
        .expect("valid JSON");
        assert_eq!(
            wrapper_total_calls(&default_doc),
            oracle,
            "default flags must count the fast child exactly"
        );
        assert_sigstop_lattice(&default_outcome.evidence);
        let (never_outcome, never_doc) =
            wrapper_profile(PausePolicy::Never, tool, &dir.join("never.json"));
        assert_eq!(never_outcome.child_exit_code, Some(0));
        assert_eq!(never_outcome.evidence.pause, "none");
        assert_eq!(never_outcome.evidence.pause_attempts, 0);
        assert!(
            wrapper_total_calls(&never_doc) <= oracle,
            "an unpaused run misses calls, never invents them"
        );
    }

    /// A fatal (lifecycle) cycle that is not handed back closes its open
    /// attempt as one partial under either policy: a refused `always`
    /// cycle must never leave `attempts` ahead of the lattice and read as
    /// a confirmed `sigstop`. Idempotent once closed.
    #[test]
    fn failed_cycle_closes_its_open_attempt_as_partial() {
        for policy in [PausePolicy::Always, PausePolicy::Auto] {
            let mut coordinator = PauseCoordinator::for_test(policy, 41, 9, stopped());
            coordinator.begin_attempt();
            assert_eq!(
                coordinator.status(),
                PauseStatus::Sigstop,
                "open attempt alone"
            );
            coordinator.note_failed_cycle(false);
            coordinator.note_failed_cycle(false);
            let counters = coordinator.counters();
            assert_eq!(
                (counters.attempts, counters.confirmed, counters.partial),
                (1, 0, 1)
            );
            assert!(counters.valid());
            assert_eq!(coordinator.status(), PauseStatus::Partial, "{policy:?}");
        }
    }

    /// A failed cycle records why the pause did not hold: a stop was
    /// pending (`interrupted`) or the protection could not be completed
    /// (`refused`). The first record wins; a repeat call never rewrites
    /// it, mirroring the idempotent close.
    #[test]
    fn failed_cycle_records_whether_a_stop_was_pending() {
        for policy in [PausePolicy::Always, PausePolicy::Auto] {
            for (first, second, wanted) in [
                (true, false, PauseRefusal::Interrupted),
                (false, true, PauseRefusal::Refused),
            ] {
                let mut coordinator = PauseCoordinator::for_test(policy, 41, 9, stopped());
                assert_eq!(coordinator.refusal(), None, "{policy:?}");
                coordinator.begin_attempt();
                coordinator.note_failed_cycle(first);
                coordinator.note_failed_cycle(second);
                assert_eq!(coordinator.refusal(), Some(wanted), "{policy:?}");
                assert!(coordinator.counters().valid(), "{policy:?}");
            }
        }
        assert_eq!(PauseRefusal::Interrupted.name(), "interrupted");
        assert_eq!(PauseRefusal::Refused.name(), "refused");
    }

    /// A lifecycle failure that lands with no attempt open (after an
    /// earlier cycle confirmed) leaves the counters on the confirmed
    /// shape but still records the refusal, so the sealed report never
    /// hides a failed required pause behind `sigstop` counters alone.
    #[test]
    fn failed_cycle_without_an_open_attempt_still_records_the_refusal() {
        let mut coordinator = PauseCoordinator::for_test(PausePolicy::Always, 41, 9, stopped());
        coordinator.counters = PauseCounters {
            attempts: 1,
            confirmed: 1,
            partial: 0,
            unavailable: 0,
        };
        coordinator.note_failed_cycle(false);
        assert_eq!(
            coordinator.counters(),
            PauseCounters {
                attempts: 1,
                confirmed: 1,
                partial: 0,
                unavailable: 0,
            },
            "no open attempt means no count moves"
        );
        assert_eq!(coordinator.status(), PauseStatus::Sigstop);
        assert_eq!(coordinator.refusal(), Some(PauseRefusal::Refused));
    }

    /// Arms the SIGINT-while-held hook for one run; disarms on drop so a
    /// run that never holds (or errors first) leaves no armed hook behind.
    /// Privileged cells run `--exact --test-threads=1`.
    struct SigintWhileHeldGuard;

    impl SigintWhileHeldGuard {
        fn arm() -> Self {
            super::arm_test_sigint_while_held();
            Self
        }
    }

    impl Drop for SigintWhileHeldGuard {
        fn drop(&mut self) {
            super::disarm_test_sigint_while_held();
        }
    }
