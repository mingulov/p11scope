
    fn argv(exe: &str, args: &[&str]) -> AppHint {
        let mut cmd: Vec<u8> = Vec::new();
        cmd.extend_from_slice(exe.as_bytes());
        cmd.push(0);
        for arg in args {
            cmd.extend_from_slice(arg.as_bytes());
            cmd.push(0);
        }
        app_hint_for(Some(exe), None, Some(&cmd), None).expect("argv hint")
    }

    fn no_hint(exe: Option<&str>, comm: Option<&str>, cmd: Option<&[u8]>, cg: Option<&str>) {
        assert_eq!(app_hint_for(exe, comm, cmd, cg), None);
    }

    #[test]
    fn source_labels_are_stable() {
        assert_eq!(AppHintSource::Argv.label(), "argv");
        assert_eq!(AppHintSource::Comm.label(), "comm");
        assert_eq!(AppHintSource::Unit.label(), "unit");
        assert_eq!(AppHintSource::Snap.label(), "snap");
        assert_eq!(CMDLINE_PREFIX_BYTES, 4096);
        assert_eq!(HINT_VALUE_MAX_BYTES, 255);
    }

    #[test]
    fn python_explicit_script_basename_never_later_args() {
        let hint = argv("/usr/bin/python3", &["app/run.py", "--pin", "1234"]);
        assert_eq!(hint.value, "run.py");
        assert_eq!(hint.source, AppHintSource::Argv);
    }

    #[test]
    fn python_env_shebang_takes_argv1() {
        let hint = argv("/usr/bin/python3", &["./tool"]);
        assert_eq!(hint.value, "tool");
    }

    #[test]
    fn python_m_module() {
        let hint = argv("/usr/bin/python3", &["-m", "mypkg.mod"]);
        assert_eq!(hint.value, "mypkg.mod");
        assert_eq!(hint.source, AppHintSource::Argv);
    }

    #[test]
    fn python_m_attached_module() {
        let hint = argv("/usr/bin/python3", &["-mrestmod"]);
        assert_eq!(hint.value, "restmod");
    }

    #[test]
    fn python_w_and_x_values_are_skipped() {
        assert_eq!(
            argv("/usr/bin/python3", &["-W", "ignore", "app.py"]).value,
            "app.py"
        );
        assert_eq!(
            argv("/usr/bin/python3", &["-Wignore", "app.py"]).value,
            "app.py"
        );
        assert_eq!(
            argv("/usr/bin/python3", &["-X", "utf8", "app.py"]).value,
            "app.py"
        );
    }

    #[test]
    fn python_bundled_flags_then_script() {
        assert_eq!(argv("/usr/bin/python3", &["-Bu", "app.py"]).value, "app.py");
    }

    #[test]
    fn python_r_flag_takes_no_value() {
        // -R (hash randomization) takes no value: `python3 -R -c`
        // runs the program (verified live, probes-r2.txt).
        assert_eq!(argv("/usr/bin/python3", &["-R", "app.py"]).value, "app.py");
        assert_eq!(argv("/usr/bin/python3", &["-BR", "app.py"]).value, "app.py");
    }

    #[test]
    fn python_dashdash_ends_options() {
        assert_eq!(
            argv("/usr/bin/python3", &["--", "app.py", "-x"]).value,
            "app.py"
        );
    }

    #[test]
    fn python_hash_pycs_flag_consumes_its_value() {
        assert_eq!(
            argv(
                "/usr/bin/python3",
                &["--check-hash-based-pycs", "always", "app.py"]
            )
            .value,
            "app.py"
        );
    }

    #[test]
    fn python_help_and_version_flags_bail_but_verbose_runs() {
        // `python3 -V app.py` / `-h` / `-?` print and exit (verified
        // live, rc 0): the trailing token never runs, so it is never
        // a hint — alone or bundled. `-v` is verbose mode and runs
        // the script (verified live), so it keeps the hint.
        for flag in ["-V", "-h", "-?", "-uV", "-Vv"] {
            let mut cmd = b"python3\x00".to_vec();
            cmd.extend_from_slice(flag.as_bytes());
            cmd.extend_from_slice(b"\x00app.py\x00");
            no_hint(Some("/usr/bin/python3"), None, Some(&cmd), None);
        }
        assert_eq!(argv("/usr/bin/python3", &["-v", "app.py"]).value, "app.py");
        assert_eq!(argv("/usr/bin/python3", &["-Bv", "app.py"]).value, "app.py");
    }

    #[test]
    fn python_c_text_is_never_captured() {
        let mut cmd = b"python3\x00-c\x00print('--pin', 1)\x00".to_vec();
        no_hint(Some("/usr/bin/python3"), None, Some(&cmd), None);
        cmd = b"python3\x00-Bc\x00print(1)\x00".to_vec();
        no_hint(Some("/usr/bin/python3"), None, Some(&cmd), None);
    }

    #[test]
    fn python_m_rejects_digits_and_flags() {
        let mut cmd = b"python3\x00-m\x001234\x00".to_vec();
        no_hint(Some("/usr/bin/python3"), None, Some(&cmd), None);
        cmd = b"python3\x00-m\x00--pin\x00".to_vec();
        no_hint(Some("/usr/bin/python3"), None, Some(&cmd), None);
    }

    #[test]
    fn python_unknown_long_flag_bails() {
        let cmd = b"python3\x00--unknown\x00app.py\x00".to_vec();
        no_hint(Some("/usr/bin/python3"), None, Some(&cmd), None);
    }

    #[test]
    fn python_stdin_and_bare_invocation_yield_no_hint() {
        let mut cmd = b"python3\x00-\x00".to_vec();
        no_hint(Some("/usr/bin/python3"), None, Some(&cmd), None);
        cmd = b"python3\x00".to_vec();
        no_hint(Some("/usr/bin/python3"), None, Some(&cmd), None);
    }

    #[test]
    fn python_c_and_repl_yield_no_comm_hint() {
        // `python3 -c` / REPL: comm is `python3` while the exe
        // basename is `python3.14` — a useless label, and `-c` text
        // must never be captured. No script-position token matches.
        let mut cmd = b"python3\x00-c\x00print(1)\x00".to_vec();
        no_hint(
            Some("/usr/bin/python3.14"),
            Some("python3"),
            Some(&cmd),
            None,
        );
        cmd = b"python3\x00".to_vec();
        no_hint(
            Some("/usr/bin/python3.14"),
            Some("python3"),
            Some(&cmd),
            None,
        );
    }

    #[test]
    fn python_versioned_binary_is_gated_but_threaded_is_not() {
        assert_eq!(argv("/usr/bin/python3.14", &["app.py"]).value, "app.py");
        let cmd = b"python3.13t\x00app.py\x00".to_vec();
        no_hint(Some("/usr/bin/python3.13t"), None, Some(&cmd), None);
    }

    #[test]
    fn non_interpreter_gets_no_argv_read() {
        let cmd = b"pkcs11-tool\x00--pin\x001234\x00".to_vec();
        no_hint(Some("/usr/bin/pkcs11-tool"), None, Some(&cmd), None);
    }

    #[test]
    fn script_path_keeps_basename_only() {
        assert_eq!(
            argv("/usr/bin/python3", &["/opt/secret-proj/main.py"]).value,
            "main.py"
        );
    }

    #[test]
    fn non_utf8_script_is_lossy_but_bounded() {
        let cmd = b"python3\x00app\xff.py\x00".to_vec();
        let hint =
            app_hint_for(Some("/usr/bin/python3"), None, Some(&cmd), None).expect("lossy hint");
        assert_eq!(hint.value, "app\u{fffd}.py");
        let mut overlong = b"python3\x00".to_vec();
        overlong.extend(std::iter::repeat_n(b'a', HINT_VALUE_MAX_BYTES + 1));
        overlong.push(0);
        no_hint(Some("/usr/bin/python3"), None, Some(&overlong), None);
    }

    #[test]
    fn truncated_token_is_unusable_but_complete_prefix_is_fine() {
        let cut = b"python3\x00ap".to_vec();
        no_hint(Some("/usr/bin/python3"), None, Some(&cut), None);
        let partial = b"python3\x00app.py\x00--pi".to_vec();
        let hint = app_hint_for(Some("/usr/bin/python3"), None, Some(&partial), None)
            .expect("complete script token before the cut");
        assert_eq!(hint.value, "app.py");
    }

    #[test]
    fn shells_never_get_hints_not_even_for_direct_scripts() {
        // Owner correction 2026-11-08: a shell cannot load a PKCS#11
        // provider, so sh/bash/dash get no labels at all — no argv,
        // no comm, no cgroup read. "Which script launched the tool"
        // is the parent-chain lane's question, not this one.
        for exe in ["/bin/sh", "/usr/bin/dash", "/usr/bin/bash"] {
            let mut cmd = exe.as_bytes().to_vec();
            cmd.extend_from_slice(b"\x00deploy.sh\x00");
            no_hint(Some(exe), None, Some(&cmd), None);
        }
        let cmd = b"sh\x00-c\x00echo hi\x00".to_vec();
        no_hint(Some("/bin/sh"), None, Some(&cmd), None);
        // Not even a script-shaped comm or a service cgroup.
        no_hint(Some("/bin/sh"), Some("deploy.sh"), None, None);
        let svc = "0::/system.slice/backup-agent.service\n";
        no_hint(Some("/bin/sh"), None, None, Some(svc));
    }

    #[test]
    fn java_jar_and_main_class() {
        assert_eq!(
            argv("/usr/bin/java", &["-jar", "app.jar", "--pin", "1"]).value,
            "app.jar"
        );
        assert_eq!(
            argv("/usr/bin/java", &["com.example.App"]).value,
            "com.example.App"
        );
        assert_eq!(
            argv("/usr/bin/java", &["-cp", "lib/*", "com.App"]).value,
            "com.App"
        );
        assert_eq!(
            argv("/usr/bin/java", &["-Dkey=val", "-Xmx1g", "com.App"]).value,
            "com.App"
        );
    }

    #[test]
    fn java_module_entry_never_captures_app_args() {
        // `--module=<m>/<class>` is the main-entry option: the JDK
        // launcher hands every later token to the application, so the
        // parser must bail instead of capturing the first app arg.
        let mut cmd = b"java\x00--module=app/com.Main\x00secretpw\x00--pin\x001234\x00".to_vec();
        no_hint(Some("/usr/bin/java"), None, Some(&cmd), None);
        cmd = b"java\x00--module=app/com.Main\x00login\x00admin\x00".to_vec();
        no_hint(Some("/usr/bin/java"), None, Some(&cmd), None);
        // Separate `-m` form: same bail (control).
        cmd = b"java\x00-m\x00app/com.Main\x00secretpw\x00".to_vec();
        no_hint(Some("/usr/bin/java"), None, Some(&cmd), None);
        // Tabled self-contained `=` forms still skip to the class.
        assert_eq!(
            argv("/usr/bin/java", &["--class-path=lib/*", "com.App"]).value,
            "com.App"
        );
        assert_eq!(
            argv(
                "/usr/bin/java",
                &["--add-opens=java.base/java.lang=ALL-UNNAMED", "com.App"]
            )
            .value,
            "com.App"
        );
        assert_eq!(
            argv(
                "/usr/bin/java",
                &["--enable-native-access=ALL-UNNAMED", "com.App"]
            )
            .value,
            "com.App"
        );
        // `--source=` runs the next token as single-file source: the
        // program file, like a script.
        assert_eq!(
            argv("/usr/bin/java", &["--source=8", "App.java"]).value,
            "App.java"
        );
    }

    #[test]
    fn java_rejects_non_jar_and_unknown_flags() {
        let mut cmd = b"java\x00-jar\x00app.zip\x00".to_vec();
        no_hint(Some("/usr/bin/java"), None, Some(&cmd), None);
        cmd = b"java\x00-Zfoo\x00com.App\x00".to_vec();
        no_hint(Some("/usr/bin/java"), None, Some(&cmd), None);
        cmd = b"java\x00--future\x00com.App\x00".to_vec();
        no_hint(Some("/usr/bin/java"), None, Some(&cmd), None);
        // Unknown `=` options are not self-contained until tabled.
        cmd = b"java\x00--affinity=1\x00com.App\x00".to_vec();
        no_hint(Some("/usr/bin/java"), None, Some(&cmd), None);
        cmd = b"java\x0012bad\x00".to_vec();
        no_hint(Some("/usr/bin/java"), None, Some(&cmd), None);
    }

    #[test]
    fn java_help_and_version_flags_bail_but_showversion_runs() {
        // `java -version` / `-fullversion` / `-help` / `-?` / bare `-X`
        // print and exit (JDK launcher reference): the trailing token
        // never runs, so it is never a hint. `-showversion` and
        // `-XshowSettings` print and continue, so the main class still
        // runs and still labels.
        for flag in ["-version", "-fullversion", "-help", "-?", "-X"] {
            let mut cmd = b"java\x00".to_vec();
            cmd.extend_from_slice(flag.as_bytes());
            cmd.extend_from_slice(b"\x00com.App\x00");
            no_hint(Some("/usr/bin/java"), None, Some(&cmd), None);
        }
        assert_eq!(
            argv("/usr/bin/java", &["-showversion", "com.App"]).value,
            "com.App"
        );
        assert_eq!(
            argv("/usr/bin/java", &["-XshowSettings", "com.App"]).value,
            "com.App"
        );
    }

    #[test]
    fn node_script_beats_flags_and_preloads() {
        assert_eq!(argv("/usr/bin/node", &["app.js"]).value, "app.js");
        assert_eq!(
            argv("/usr/bin/node", &["--inspect", "app.js"]).value,
            "app.js"
        );
        assert_eq!(
            argv("/usr/bin/node", &["-r", "preload.js", "app.js"]).value,
            "app.js"
        );
        assert_eq!(
            argv("/usr/bin/node", &["--cpu-prof-name=x", "app.js"]).value,
            "app.js"
        );
        assert_eq!(argv("/usr/bin/node", &["./bin/cli"]).value, "cli");
    }

    #[test]
    fn node_never_eval_and_bails_on_unknown_or_bare_names() {
        let mut cmd = b"node\x00-e\x00code()\x00".to_vec();
        no_hint(Some("/usr/bin/node"), None, Some(&cmd), None);
        cmd = b"node\x00--future\x00app.js\x00".to_vec();
        no_hint(Some("/usr/bin/node"), None, Some(&cmd), None);
        cmd = b"node\x00cli\x00".to_vec();
        no_hint(Some("/usr/bin/node"), None, Some(&cmd), None);
        cmd = b"node\x00inspect\x00app.js\x00".to_vec();
        no_hint(Some("/usr/bin/node"), None, Some(&cmd), None);
    }

    #[test]
    fn node_run_equals_form_never_captures_script_args() {
        // `node --run=deploy -- ./cfg/prod.json` runs the package.json
        // script `deploy`; `./cfg/prod.json` is that script's argument,
        // not a node script. Only tabled self-contained `=` forms skip.
        let mut cmd = b"node\x00--run=deploy\x00--\x00./cfg/prod.json\x00".to_vec();
        no_hint(Some("/usr/bin/node"), None, Some(&cmd), None);
        cmd = b"node\x00--future=1\x00app.js\x00".to_vec();
        no_hint(Some("/usr/bin/node"), None, Some(&cmd), None);
        cmd = b"node\x00--run\x00deploy\x00app.js\x00".to_vec();
        no_hint(Some("/usr/bin/node"), None, Some(&cmd), None);
        // Tabled `=` forms still skip to the script.
        assert_eq!(
            argv("/usr/bin/node", &["--require=./preload.js", "app.js"]).value,
            "app.js"
        );
        assert_eq!(
            argv("/usr/bin/node", &["--inspect=127.0.0.1:9229", "app.js"]).value,
            "app.js"
        );
        assert_eq!(
            argv("/usr/bin/node", &["--test-timeout=5", "--test", "app.js"]).value,
            "app.js"
        );
    }

    #[test]
    fn node_eval_equals_forms_bail_and_eval_twins_use_scriptish_payloads() {
        // `--eval=<code>` / `--print=<code>` are real (verified live:
        // rc=0), and no script runs after them — after `--print=` the
        // next token is itself evaluated as code. The walker must bail
        // instead of capturing a later token as "the script".
        let mut cmd = b"node\x00--eval=console.log(1)\x00app.js\x00".to_vec();
        no_hint(Some("/usr/bin/node"), None, Some(&cmd), None);
        cmd = b"node\x00--print=1+1\x00app.js\x00".to_vec();
        no_hint(Some("/usr/bin/node"), None, Some(&cmd), None);
        // Scriptish payloads: these kill an abort→skip mutant (the eval
        // text itself would be captured as the "script").
        cmd = b"node\x00-e\x00script.js\x00".to_vec();
        no_hint(Some("/usr/bin/node"), None, Some(&cmd), None);
        cmd = b"node\x00--eval\x00script.js\x00".to_vec();
        no_hint(Some("/usr/bin/node"), None, Some(&cmd), None);
        cmd = b"node\x00--print\x00script.js\x00".to_vec();
        no_hint(Some("/usr/bin/node"), None, Some(&cmd), None);
        cmd = b"node\x00-p\x00script.js\x00".to_vec();
        no_hint(Some("/usr/bin/node"), None, Some(&cmd), None);
    }

    #[test]
    fn node_help_and_version_flags_bail_but_check_and_interactive_run() {
        // `node -v app.js` / `-h` print and exit (verified live, rc
        // 0): the trailing token never runs, so it is never a hint.
        // `-c` names the checked file and `-i` runs the script before
        // the REPL, so both keep the hint.
        for flag in ["-v", "-h"] {
            let mut cmd = b"node\x00".to_vec();
            cmd.extend_from_slice(flag.as_bytes());
            cmd.extend_from_slice(b"\x00app.js\x00");
            no_hint(Some("/usr/bin/node"), None, Some(&cmd), None);
        }
        assert_eq!(argv("/usr/bin/node", &["-c", "app.js"]).value, "app.js");
        assert_eq!(argv("/usr/bin/node", &["-i", "app.js"]).value, "app.js");
    }

    #[test]
    fn perl_and_ruby_direct_scripts_but_only_direct() {
        // Measured (perl, probes-r2.txt): the direct shebang and the
        // explicit `perl script` shape both put the script at argv[1];
        // ruby is the same shape by construction (no ruby on the probe
        // hosts). Direct shape only: any flag bails to a safe miss —
        // comm and cgroup still apply, and flagged argv grammars are a
        // documented later step, not a guess.
        assert_eq!(
            argv("/usr/bin/perl", &["tool.pl", "--pin", "1"]).value,
            "tool.pl"
        );
        assert_eq!(argv("/usr/bin/ruby", &["app.rb"]).value, "app.rb");
        let mut cmd = b"perl\x00-w\x00tool.pl\x00".to_vec();
        no_hint(Some("/usr/bin/perl"), None, Some(&cmd), None);
        cmd = b"ruby\x00-w\x00app.rb\x00".to_vec();
        no_hint(Some("/usr/bin/ruby"), None, Some(&cmd), None);
        // Versioned spellings are a known safe miss (deferred, not guessed).
        cmd = b"ruby3.2\x00app.rb\x00".to_vec();
        no_hint(Some("/usr/bin/ruby3.2"), None, Some(&cmd), None);
    }

    #[test]
    fn perl_title_padding_is_never_a_whitespace_hint() {
        // Live bytes: a `#!/usr/bin/perl -w` script doing
        // `$0="tool --pin 99"`, run under `env -i`. The rewritten
        // title token plus a 54-space padding token: an
        // all-whitespace basename is refused, never published.
        let mut cmd = b"tool --pin 99\x00".to_vec();
        cmd.extend_from_slice(&[b' '; 54]);
        cmd.push(0);
        assert_eq!(capture_basename(&[b' '; 54]), None);
        no_hint(Some("/usr/bin/perl"), None, Some(&cmd), None);
    }

    #[test]
    fn perl_and_ruby_never_eval_text() {
        let mut cmd = b"perl\x00-e\x00script.pl\x00".to_vec();
        no_hint(Some("/usr/bin/perl"), None, Some(&cmd), None);
        cmd = b"perl\x00-E\x00script.pl\x00".to_vec();
        no_hint(Some("/usr/bin/perl"), None, Some(&cmd), None);
        cmd = b"ruby\x00-e\x00script.rb\x00".to_vec();
        no_hint(Some("/usr/bin/ruby"), None, Some(&cmd), None);
    }

    #[test]
    fn comm_names_flagged_shebang_perl_and_ruby_apps() {
        // `#!/usr/bin/perl -w` puts the script at argv[2]: argv bails
        // on the flag, but comm still names the script — measured
        // live (comm `plain.pl`, probe-r3). The comm value must match
        // the script-position token of the same cmdline sample; a
        // rewritten title never matches (see below).
        let mut cmd = b"perl\x00-w\x00/x/tool\x00--pin\x001\x00".to_vec();
        let hint = app_hint_for(Some("/usr/bin/perl"), Some("tool"), Some(&cmd), None)
            .expect("perl comm hint");
        assert_eq!(hint.value, "tool");
        assert_eq!(hint.source, AppHintSource::Comm);
        cmd = b"ruby\x00-w\x00/x/myapp\x00".to_vec();
        let hint = app_hint_for(Some("/usr/bin/ruby"), Some("myapp"), Some(&cmd), None)
            .expect("ruby comm hint");
        assert_eq!(hint.value, "myapp");
        assert_eq!(hint.source, AppHintSource::Comm);
    }

    #[test]
    fn rewritten_title_comm_matches_no_script_token() {
        // Blocking privacy case: a `perl -w` script runs
        // `$0 = "sign --pin 4321"`. The rewritten cmdline arrives as
        // one token, so there is no script-position token and comm —
        // the process's own writable title — must never be published.
        let cmd = b"sign --pin 4321\x00".to_vec();
        no_hint(
            Some("/usr/bin/perl"),
            Some("sign --pin 4321"),
            Some(&cmd),
            None,
        );
    }

    #[test]
    fn pin_values_are_never_captured_in_any_position() {
        for (exe, args, script) in [
            (
                "/usr/bin/python3",
                vec!["job.py", "--pin", "1234"],
                "job.py",
            ),
            (
                "/usr/bin/python3",
                vec!["-m", "job", "--pin", "1234"],
                "job",
            ),
            ("/usr/bin/perl", vec!["job.pl", "--pin", "1234"], "job.pl"),
            ("/usr/bin/ruby", vec!["job.rb", "--pin", "1234"], "job.rb"),
            (
                "/usr/bin/java",
                vec!["-jar", "job.jar", "--pin", "1234"],
                "job.jar",
            ),
            ("/usr/bin/node", vec!["job.js", "--pin", "1234"], "job.js"),
        ] {
            let hint = argv(exe, &args);
            assert_eq!(hint.value, script, "script token for {exe}");
            assert!(
                !hint.value.contains("1234"),
                "pin leaked for {exe}: {hint:?}"
            );
        }
    }

    #[test]
    fn pin_values_after_module_entry_are_never_captured() {
        // Module-entry extension of the `--pin` matrix: after
        // `--module=`/`-m` every token belongs to the application, so
        // there is no hint at all — the pin value is unreachable.
        for args in [
            vec!["--module=app/com.Main", "--pin", "1234"],
            vec!["-m", "app/com.Main", "--pin", "1234"],
        ] {
            let mut cmd = b"java\x00".to_vec();
            for arg in &args {
                cmd.extend_from_slice(arg.as_bytes());
                cmd.push(0);
            }
            assert_eq!(
                app_hint_for(Some("/usr/bin/java"), None, Some(&cmd), None),
                None,
                "module-entry args for {args:?}"
            );
        }
    }

    #[test]
    fn comm_without_a_matching_cmdline_sample_is_not_a_hint() {
        // Bare comm proves nothing: the process writes its own title
        // (`$0`, prctl), so comm is a hint only when it equals the
        // first 15 bytes of the script-position token's basename from
        // the same cmdline sample. Direct shebangs resolve through
        // argv instead (full basename, untruncated).
        no_hint(Some("/usr/bin/python3"), Some("pkcs11-check"), None, None);
        no_hint(Some("/usr/bin/perl"), Some("direct-tool"), None, None);
        no_hint(Some("/usr/bin/ruby"), Some("myapp"), None, None);
        let hint = argv("/usr/bin/python3", &["/opt/venv/bin/pkcs11-check"]);
        assert_eq!(hint.value, "pkcs11-check");
        assert_eq!(hint.source, AppHintSource::Argv);
    }

    #[test]
    fn argv_beats_comm_and_equal_comm_falls_through() {
        let cmd = b"python3\x00other.py\x00".to_vec();
        let hint = app_hint_for(
            Some("/usr/bin/python3"),
            Some("pkcs11-check"),
            Some(&cmd),
            None,
        )
        .expect("argv wins");
        assert_eq!(
            (hint.value.as_str(), hint.source),
            ("other.py", AppHintSource::Argv)
        );
        no_hint(Some("/usr/bin/python3"), Some("python3"), None, None);
    }

    #[test]
    fn comm_is_eligible_only_for_python_perl_and_ruby() {
        // One predicate gates both the comm read and the comm hint:
        // java and node get no comm read at all.
        assert!(comm_eligible(Interpreter::Python));
        assert!(comm_eligible(Interpreter::Perl));
        assert!(comm_eligible(Interpreter::Ruby));
        assert!(!comm_eligible(Interpreter::Java));
        assert!(!comm_eligible(Interpreter::Node));
    }

    #[test]
    fn comm_is_refused_for_node_java_and_compiled_apps() {
        no_hint(Some("/usr/bin/node"), Some("MainThread"), None, None);
        no_hint(Some("/usr/bin/java"), Some("java-renamed"), None, None);
        no_hint(
            Some("/snap/firefox/9057/usr/lib/firefox/firefox"),
            Some("Privileged Cont"),
            None,
            None,
        );
    }

    #[test]
    fn cgroup_leaf_names_snaps_units_and_scopes_for_runtimes_only() {
        // Native executables keep the plain name: no packaging hints
        // (owner ruling 2026-11-08 — snap firefox stays `firefox`).
        let snap = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/snap.firefox.firefox-uuid.scope\n";
        no_hint(
            Some("/snap/firefox/9057/usr/lib/firefox/firefox"),
            None,
            None,
            Some(snap),
        );
        let svc = "0::/system.slice/backup-agent.service\n";
        no_hint(Some("/usr/bin/pkcs11-tool"), None, None, Some(svc));
        // A label ON a runtime is allowed: the same snap shape under node.
        let hint =
            app_hint_for(Some("/usr/bin/node"), None, None, Some(snap)).expect("snap hint on node");
        assert_eq!(hint.value, "snap firefox");
        assert_eq!(hint.source, AppHintSource::Snap);
        let hint =
            app_hint_for(Some("/usr/bin/python3"), None, None, Some(svc)).expect("unit hint");
        assert_eq!(hint.value, "backup-agent");
        assert_eq!(hint.source, AppHintSource::Unit);
        let scope = "0::/user.slice/app-org.gnome.Foo-1.scope\n";
        let hint =
            app_hint_for(Some("/usr/bin/python3"), None, None, Some(scope)).expect("scope hint");
        assert_eq!(hint.value, "app-org.gnome.Foo-1");
        assert_eq!(hint.source, AppHintSource::Unit);
    }

    #[test]
    fn cgroup_leaf_skips_generic_and_container_shapes() {
        for leaf in [
            "0::/user.slice/user-1000.slice/session-c2.scope\n",
            "0::/user.slice/user-1000.slice/user@1000.service\n",
            "0::/system.slice/system-getty.slice\n",
            "0::/init.scope\n",
            "11:memory:/docker/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
            "0::/system.slice/docker-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.scope\n",
            "0::/kubepods.slice/kubepods-pod3f4 underscored.scope\n",
            "0::/system.slice/crio-0123456789abcdef.scope\n",
            "0::/user.slice/user-1000.slice/user@1000.service/user.slice/podman-pause-67e26dd7.scope\n",
            "0::/system.slice/systemd-udevd.service/udev\n",
        ] {
            no_hint(Some("/usr/bin/python3"), None, None, Some(leaf));
        }
        no_hint(Some("/usr/bin/python3"), None, None, Some(""));
    }

    #[test]
    fn container_ancestors_suppress_unit_hints() {
        // Structural rule: a leaf is accepted only when every ancestor
        // component ends in `.slice`, except at most one
        // `user@<digits>.service`. The name list below stays as a second
        // check. A service inside a container is never a default-on
        // hint (DR04 owns container display under its opt-in).
        for cg in [
            "0::/system.slice/docker-0123abcd.scope/system.slice/hsm-agent.service\n",
            "0::/lxc.payload.tenant-a/system.slice/billing-worker.service\n",
            "0::/machine.slice/systemd-nspawn@tenant.service/payload/system.slice/sign.service\n",
            "0::/machine.slice/systemd-nspawn@tenant.service\n",
            // nixos-container layout: nspawn with `--keep-unit` under
            // `machine.slice/container@<name>.service`.
            "0::/machine.slice/container@tenant.service/system.slice/hsm-agent.service\n",
            // Docker cgroupfs driver on cgroup v2.
            "0::/docker/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef/system.slice/hsm-agent.service\n",
            // nspawn registered with machined (`payload` level present
            // or not).
            "0::/machine.slice/machine-tenant.scope/payload/system.slice/sign.service\n",
            "0::/machine.slice/machine-tenant.scope/system.slice/sign.service\n",
            // libvirt-lxc scope, legacy cgroupfs parent, nerdctl scope,
            // and an unknown custom parent: the rule is structural, so
            // no name list can enumerate them all.
            "0::/machine.slice/machine-lxc\\x2dtenant.scope/system.slice/agent.service\n",
            "0::/lxc/tenant/system.slice/agent.service\n",
            "0::/system.slice/nerdctl-0123456789abcdef.scope/system.slice/agent.service\n",
            "0::/tenant-a/system.slice/agent.service\n",
            // At most one `user@<digits>.service` ancestor: a nested
            // second one is not a plain user session.
            "0::/user.slice/user-1000.slice/user@1000.service/user@1001.service/agent.service\n",
        ] {
            no_hint(Some("/usr/bin/python3"), None, None, Some(cg));
        }
    }

    #[test]
    fn template_unit_instances_publish_the_template_only() {
        // The instance part is effectively a unit argument
        // (`job@tenant.service`): only `job@` is published.
        let cg = "0::/system.slice/job@tenant-a.service\n";
        let hint = app_hint_for(Some("/usr/bin/python3"), None, None, Some(cg)).expect("unit hint");
        assert_eq!(hint.value, "job@");
        assert_eq!(hint.source, AppHintSource::Unit);
        let cg = "0::/system.slice/getty@tty1.service\n";
        let hint = app_hint_for(Some("/usr/bin/python3"), None, None, Some(cg)).expect("unit hint");
        assert_eq!(hint.value, "getty@");
        // No template name at all: no hint.
        no_hint(
            Some("/usr/bin/python3"),
            None,
            None,
            Some("0::/system.slice/@foo.service\n"),
        );
    }

    #[test]
    fn hint_equal_to_basename_carries_no_information() {
        let svc = "0::/system.slice/colord.service\n";
        no_hint(Some("/usr/sbin/colord"), None, None, Some(svc));
    }

    #[test]
    fn cgroup_value_equal_to_runtime_basename_is_dropped() {
        let svc = "0::/system.slice/python3.service\n";
        no_hint(Some("/usr/bin/python3"), None, None, Some(svc));
    }

    #[test]
    fn overlong_values_are_refused_at_every_source() {
        // argv tokens already refuse >255 bytes; comm and the cgroup
        // leaf enforce the same bound. An overlong comm falls through
        // to the cgroup leaf like an empty one.
        let long_comm = "c".repeat(HINT_VALUE_MAX_BYTES + 1);
        no_hint(Some("/usr/bin/python3"), Some(&long_comm), None, None);
        let svc = "0::/system.slice/backup-agent.service\n";
        let hint = app_hint_for(Some("/usr/bin/python3"), Some(&long_comm), None, Some(svc))
            .expect("cgroup wins after an overlong comm");
        assert_eq!(hint.value, "backup-agent");
        assert_eq!(hint.source, AppHintSource::Unit);
        let leaf = format!("0::/system.slice/{}.service\n", "u".repeat(300));
        no_hint(Some("/usr/bin/python3"), None, None, Some(&leaf));
    }

    #[test]
    fn composed_values_are_bounded_at_construction() {
        // The guard itself: a composed value over NAME_MAX never
        // becomes a hint, whatever leaf it parsed from.
        let overlong = "s".repeat(HINT_VALUE_MAX_BYTES + 1);
        assert_eq!(bounded_hint(overlong, AppHintSource::Snap), None);
        let fitting = "s".repeat(HINT_VALUE_MAX_BYTES);
        assert_eq!(
            bounded_hint(fitting.clone(), AppHintSource::Snap),
            Some(AppHint {
                value: fitting,
                source: AppHintSource::Snap,
            })
        );
    }

    #[test]
    fn longest_valid_snap_label_stays_within_the_bound() {
        // `snap.<snap>.<app>-<id>.scope` needs 15 bytes besides the
        // snap name, so a 255-byte leaf holds at most a 240-char snap;
        // the composed `snap <snap>` value must still fit NAME_MAX.
        let snap = "s".repeat(240);
        let leaf = format!("0::/app.slice/snap.{snap}.a-b.scope\n");
        assert_eq!(leaf.trim().rsplit('/').next().unwrap().len(), 255);
        let hint = app_hint_for(Some("/usr/bin/python3"), None, None, Some(&leaf))
            .expect("longest snap hint");
        assert_eq!(hint.value, format!("snap {snap}"));
        assert!(hint.value.len() <= HINT_VALUE_MAX_BYTES);
    }

    #[test]
    fn argv_beats_cgroup_for_interpreters() {
        let cmd = b"python3\x00job.py\x00".to_vec();
        let snap = "0::/app.slice/snap.python.python-uuid.scope\n";
        let hint = app_hint_for(Some("/usr/bin/python3"), None, Some(&cmd), Some(snap))
            .expect("argv wins over cgroup");
        assert_eq!(hint.value, "job.py");
        assert_eq!(hint.source, AppHintSource::Argv);
    }

    #[test]
    fn torn_cmdline_samples_are_refused() {
        let sample = b"perl\x00tool.pl\x00".to_vec();
        assert_eq!(
            stable_cmdline_sample(Some(sample.clone()), Some(sample.clone())),
            Some(sample.clone()),
            "byte-equal samples are usable"
        );
        assert_eq!(
            stable_cmdline_sample(
                Some(b"perl\x00tool.pl\x00".to_vec()),
                Some(b"perl\x00toxic --pin 1\x00".to_vec()),
            ),
            None,
            "a title rewrite between the two reads tears the sample"
        );
        assert_eq!(stable_cmdline_sample(None, Some(sample.clone())), None);
        assert_eq!(
            stable_cmdline_sample(Some(sample), None),
            None,
            "a failed second read is no agreement"
        );
    }

    #[test]
    fn readers_sample_the_test_process_itself() {
        let pid = std::process::id();
        let comm = read_comm(pid).expect("own comm is readable");
        assert!(!comm.is_empty());
        let cmdline = read_cmdline_prefix(pid).expect("own cmdline is readable");
        assert!(cmdline.contains(&0));
        assert!(cmdline.len() <= CMDLINE_PREFIX_BYTES);
        let cgroup = read_cgroup_path(format!("/proc/{pid}/cgroup")).expect("own cgroup is readable");
        assert!(cgroup.contains("0::"));
    }

    #[test]
    fn sampled_generation_check_needs_matching_start_times() {
        // The sampler re-reads the process start time after its reads:
        // a changed (or unreadable) generation drops the hint instead
        // of attributing one generation's facts to another.
        assert!(sampled_generation_intact(Some(100), Some(100)));
        assert!(!sampled_generation_intact(Some(100), Some(101)));
        assert!(!sampled_generation_intact(Some(100), None));
        assert!(!sampled_generation_intact(None, Some(100)));
        assert!(!sampled_generation_intact(None, None));
    }
