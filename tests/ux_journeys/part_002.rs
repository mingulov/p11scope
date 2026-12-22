
/// HIGH-2: a target whose mappings cannot be read (pid 1 belongs to root)
/// is the documented hard error — exit 1, empty stdout, one stderr line
/// with the cause and the fix — never a clean "0 provider files mapped".
#[test]
fn high2_inspect_of_an_unreadable_target_exits_1_with_the_fix() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    for args in [
        &["inspect", "--pid", "1"][..],
        &["inspect", "--pid", "1", "--json"][..],
    ] {
        let inspect = run(args);
        assert_eq!(inspect.code, Some(1), "{args:?}: {}", inspect.stdout);
        assert!(inspect.stdout.is_empty(), "{args:?}: {}", inspect.stdout);
        assert!(
            inspect.stderr.contains("sudo p11scope inspect --pid 1"),
            "{args:?}: {}",
            inspect.stderr
        );
    }
}

/// M-3: `--cgroup` must name a cgroup v2 directory. A plain directory (a
/// typo, or `/`) used to pass scope validation, so a privileged capture ran
/// its full duration against an inode no task ever matches and exited 0
/// with an empty report — or, for `/`, walked the whole filesystem. It is
/// refused up front now, by capture and doctor alike, whatever the
/// privilege. `/sys/fs/cgroup` itself is cgroup v2 and still passes scope
/// validation (whatever the capture then needs).
#[test]
fn m3_cgroup_scope_must_be_a_cgroup_v2_directory() {
    let plain = tempfile::tempdir().unwrap();
    let plain = plain.path().to_str().unwrap().to_string();
    for path in [plain.as_str(), "/"] {
        let refused = run(&["profile", "--cgroup", path, "--duration", "1"]);
        assert_eq!(refused.code, Some(1), "{path}: {}", refused.stderr);
        assert!(
            refused.stderr.contains("not a cgroup v2 directory"),
            "{path}: {}",
            refused.stderr
        );
        let doctor = run(&["doctor", "--cgroup", path]);
        assert!(
            doctor
                .stdout
                .lines()
                .any(|line| line.starts_with("cgroup path")
                    && line.contains("FAIL")
                    && line.contains("not a cgroup v2 directory")),
            "{path}: {}",
            doctor.stdout
        );
    }
    let real = run(&["profile", "--cgroup", "/sys/fs/cgroup", "--duration", "1"]);
    assert!(
        !real.stderr.contains("not a cgroup v2 directory"),
        "{}",
        real.stderr
    );
}

/// M-9: Linux arguments are bytes. A non-UTF-8 argument used to panic in
/// `std::env::args()` (exit 101) before parsing even started — for a
/// `--module` path, and for a `run` child argument `run` promises to pass
/// through exactly. Paths and the `run` command keep their bytes; a flag or
/// number that is not UTF-8 is an ordinary usage error.
#[test]
fn m9_non_utf8_arguments_never_panic() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;
    let run_os = |args: &[&OsStr]| {
        let output = Command::new(bin()).args(args).output().unwrap();
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    };
    let target = SleepTarget::spawn();
    let pid = target.pid();
    let os = |text: &str| OsStr::new(text).to_owned();
    let module = OsStr::from_bytes(b"/opt/caf\xe9/pkcs11.so").to_owned();

    let (code, stderr) = run_os(&[
        &os("inspect"),
        &os("--pid"),
        &os(&pid),
        &os("--module"),
        &module,
    ]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(!stderr.contains("panicked"), "{stderr}");

    let (code, stderr) = run_os(&[
        &os("run"),
        &os("--"),
        &os("/bin/echo"),
        OsStr::from_bytes(b"caf\xe9"),
    ]);
    assert!(matches!(code, Some(0) | Some(1)), "{code:?}: {stderr}");
    assert!(!stderr.contains("panicked"), "{stderr}");

    for args in [
        vec![OsStr::from_bytes(b"prof\xe9le").to_owned()],
        vec![
            os("profile"),
            os("--pid"),
            OsStr::from_bytes(b"12\xe9").to_owned(),
        ],
    ] {
        let refs: Vec<&OsStr> = args.iter().map(|arg| arg.as_os_str()).collect();
        let (code, stderr) = run_os(&refs);
        assert_eq!(code, Some(2), "{args:?}: {stderr}");
        assert!(!stderr.contains("panicked"), "{stderr}");
    }
}

/// SE-09: an eligible profile without --duration names Ctrl-C at startup;
/// an ineligible host refuses by name before that notice.
#[test]
fn se09_profile_without_duration_names_ctrl_c_on_stderr() {
    use std::io::Read as _;
    use std::process::Stdio;
    let host_refusal = multi_host::refusal();
    let target = SleepTarget::spawn();
    let mut child = Command::new(bin())
        .args(["profile", "--pid", &target.pid()])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .die_with_parent()
        .spawn()
        .expect("spawn p11scope profile");
    // On eligible hosts the notice precedes discovery; give it time to land,
    // then stop like an operator. A host refusal has already exited 1.
    std::thread::sleep(std::time::Duration::from_secs(3));
    let _ = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGINT) };
    let mut waited = 0;
    while waited < 120 && child.try_wait().expect("poll profile").is_none() {
        std::thread::sleep(std::time::Duration::from_millis(250));
        waited += 1;
    }
    if child.try_wait().expect("poll profile").is_none() {
        let _ = child.kill();
        let _ = child.wait();
        panic!("profile without --duration did not stop on SIGINT");
    }
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .expect("piped stderr")
        .read_to_string(&mut stderr)
        .expect("read profile stderr");
    match host_refusal {
        Some(reason) => {
            assert_eq!(
                child.try_wait().expect("profile status").unwrap().code(),
                Some(1)
            );
            assert_eq!(stderr, format!("p11scope: {reason}\n"));
        }
        None => {
            assert!(
                stderr.contains("profile captures until interrupted (Ctrl-C)"),
                "{stderr}"
            );
            assert_eq!(
                stderr
                    .lines()
                    .filter(|line| line.contains("no --duration given"))
                    .count(),
                1,
                "exactly one no-duration line: {stderr}"
            );
        }
    }
}

/// SE-08: `-o -` never creates a file literally named `-`. Trace
/// treats it as stdout (its default); profile refuses it with a usage
/// error saying how to write to stdout.
#[test]
fn se08_dash_output_never_creates_a_file_named_dash() {
    let dir = tempfile::tempdir().unwrap();
    let run_in = |args: &[&str]| {
        Command::new(bin())
            .args(args)
            .current_dir(dir.path())
            .output()
            .unwrap_or_else(|error| panic!("run p11scope {args:?}: {error}"))
    };
    // Profile refuses: exit 2, names `-o -`, says how to get stdout.
    let refused = run_in(&["profile", "--pid", "1", "-o", "-"]);
    assert_eq!(refused.status.code(), Some(2));
    let stderr = String::from_utf8(refused.stderr).expect("stderr is UTF-8");
    assert!(stderr.contains("-o -"), "{stderr}");
    assert!(stderr.contains("omit -o"), "{stderr}");
    assert_scoped_hint(&stderr, "profile");
    // Trace accepts `-o -` as stdout: never exit 2, never a file.
    let target = SleepTarget::spawn();
    let pid = target.pid();
    let traced = run_in(&["trace", "--pid", &pid, "-o", "-", "--duration", "1"]);
    assert_ne!(traced.status.code(), Some(2));
    assert!(
        !dir.path().join("-").exists(),
        "a file literally named `-` was created"
    );
    let litter: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert!(litter.is_empty(), "{litter:?}");
}

/// SE-07: a scalar flag given twice is a usage error (exit 2) naming
/// the flag, instead of silent last-wins.
#[test]
fn se07_repeated_scalar_flag_is_a_usage_error_exit_2() {
    let target = SleepTarget::spawn();
    let pid = target.pid();
    let cases: Vec<(Vec<String>, &str)> = [
        (
            vec![
                "profile",
                "--pid",
                &pid,
                "--duration",
                "5",
                "--duration",
                "10",
            ],
            "--duration",
        ),
        (
            vec!["profile", "--pid", &pid, "-o", "a.json", "-o", "b.json"],
            "-o",
        ),
        (vec!["profile", "--pid", "1", "--pid", "2"], "--pid"),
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
    ]
    .into_iter()
    .map(|(args, flag)| {
        (
            args.into_iter().map(str::to_string).collect::<Vec<_>>(),
            flag,
        )
    })
    .collect();
    for (argv, flag) in &cases {
        let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
        let usage = run(&refs);
        assert_eq!(usage.code, Some(2), "{argv:?}: {}", usage.stderr);
        assert!(
            usage.stderr.contains(&format!("{flag} given twice")),
            "{argv:?}: {}",
            usage.stderr
        );
        assert_scoped_hint(&usage.stderr, argv[0].as_str());
    }
}

/// SE-06: empty-string option values are usage errors (exit 2),
/// naming the flag.
#[test]
fn se06_empty_option_values_are_usage_errors_exit_2() {
    let target = SleepTarget::spawn();
    let pid = target.pid();
    let cases: Vec<(Vec<String>, &str)> = [
        (vec!["profile", "--pid", &pid, "--module", ""], "--module"),
        (
            vec!["profile", "--pid", &pid, "--manifest", ""],
            "--manifest",
        ),
        (vec!["profile", "--cgroup", ""], "--cgroup"),
        (vec!["profile", "--pid", &pid, "-o", ""], "-o"),
        (
            vec!["profile", "--pid", &pid, "--hook-symbol", ""],
            "empty symbol name",
        ),
    ]
    .into_iter()
    .map(|(args, flag)| {
        (
            args.into_iter().map(str::to_string).collect::<Vec<_>>(),
            flag,
        )
    })
    .collect();
    for (argv, flag) in &cases {
        let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
        let usage = run(&refs);
        assert_eq!(usage.code, Some(2), "{argv:?}: {}", usage.stderr);
        assert!(usage.stderr.contains(flag), "{argv:?}: {}", usage.stderr);
        assert_scoped_hint(&usage.stderr, argv[0].as_str());
    }
}

/// SE-05: `--pid 0` names no process; it is a usage error (exit 2),
/// not a late runtime pin failure (exit 1).
#[test]
fn se05_pid_zero_is_a_usage_error_exit_2() {
    for argv in [
        vec!["profile", "--pid", "0"],
        vec!["trace", "--pid", "0"],
        vec!["inspect", "--pid", "0"],
    ] {
        let usage = run(&argv);
        assert_eq!(usage.code, Some(2), "{argv:?}: {}", usage.stderr);
        assert!(
            usage.stderr.contains("--pid must be greater than zero"),
            "{argv:?}: {}",
            usage.stderr
        );
        assert_scoped_hint(&usage.stderr, argv[0]);
    }
}

/// SE-04: `--duration 0` (bare or suffixed) is a usage error, not a
/// zero-length capture: exit 2 with a clear message on every surface.
#[test]
fn se04_zero_duration_is_a_usage_error_exit_2() {
    let target = SleepTarget::spawn();
    let pid = target.pid();
    let cases: Vec<Vec<String>> = [
        vec!["profile", "--pid", &pid, "--duration", "0"],
        vec!["profile", "--pid", &pid, "--duration", "0s"],
        vec!["profile", "--pid", &pid, "--duration", "0m"],
        vec!["trace", "--pid", &pid, "--duration", "0"],
        vec!["run", "--duration", "0", "--", "/bin/true"],
    ]
    .into_iter()
    .map(|args| args.into_iter().map(str::to_string).collect())
    .collect();
    for argv in &cases {
        let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
        let usage = run(&refs);
        assert_eq!(usage.code, Some(2), "{argv:?}: {}", usage.stderr);
        assert!(
            usage
                .stderr
                .contains("--duration must be greater than zero"),
            "{argv:?}: {}",
            usage.stderr
        );
        assert_scoped_hint(&usage.stderr, argv[0].as_str());
    }
}

/// `run --user` with an unknown account refuses like a usage error
/// (exit 2) before anything is resolved, forked, or attached. Without
/// root the privilege refusal lands first; as root the unknown
/// account names itself.
#[test]
fn run_unknown_user_is_a_usage_error_exit_2() {
    let usage = run(&["run", "--user", "p11scope-no-such-user", "--", "/bin/true"]);
    assert_eq!(usage.code, Some(2), "{}", usage.stderr);
    let expected = if unsafe { libc::geteuid() } == 0 {
        "--user p11scope-no-such-user: unknown account"
    } else {
        "--user needs root"
    };
    assert!(usage.stderr.contains(expected), "{}", usage.stderr);
    assert_scoped_hint(&usage.stderr, "run");
}

/// A missing `--exclude-module` path refuses after parsing like a
/// usage error (exit 2) with the scoped hint, before any capture, on
/// every command that validates excludes.
#[test]
fn missing_exclude_path_is_a_usage_error_exit_2() {
    let missing = "/no/such/p11scope-missing.so";
    for (argv, command) in [
        (
            vec!["profile", "--pid", "42", "--exclude-module", missing],
            "profile",
        ),
        (
            vec!["run", "--exclude-module", missing, "--", "/bin/true"],
            "run",
        ),
        (
            vec!["inspect", "--pid", "42", "--exclude-module", missing],
            "inspect",
        ),
        (
            vec!["inventory", "--pid", "42", "--exclude-module", missing],
            "inventory",
        ),
    ] {
        let usage = run(&argv);
        assert_eq!(usage.code, Some(2), "{argv:?}: {}", usage.stderr);
        assert!(
            usage
                .stderr
                .contains(&format!("--exclude-module {missing} does not exist")),
            "{argv:?}: {}",
            usage.stderr
        );
        assert_scoped_hint(&usage.stderr, command);
    }
}

/// B2: a huge `--duration` is a usage error, never a panic. A bare
/// `u64::MAX` used to parse and then panic `inventory` in
/// `Instant::now() + window` (exit 101, no report); both huge spellings
/// now exit 2 with the invalid-value message on every surface.
#[test]
fn b2_huge_duration_is_a_usage_error_not_a_panic() {
    let target = SleepTarget::spawn();
    let pid = target.pid();
    let cases: Vec<Vec<String>> = [
        vec![
            "profile",
            "--pid",
            &pid,
            "--duration",
            "18446744073709551615",
        ],
        vec!["profile", "--pid", &pid, "--duration", "99999999999999999h"],
        vec!["trace", "--pid", &pid, "--duration", "18446744073709551615"],
        vec!["run", "--duration", "99999999999999999h", "--", "/bin/true"],
        vec![
            "inventory",
            "--pid",
            &pid,
            "--duration",
            "18446744073709551615",
        ],
        vec!["inventory", "--system", "--duration", "99999999999999999h"],
    ]
    .into_iter()
    .map(|args| args.into_iter().map(str::to_string).collect())
    .collect();
    for argv in &cases {
        let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
        let usage = run(&refs);
        assert_eq!(usage.code, Some(2), "{argv:?}: {}", usage.stderr);
        assert!(
            usage.stderr.contains("--duration: invalid value"),
            "{argv:?}: {}",
            usage.stderr
        );
        assert!(
            !usage.stderr.contains("panicked"),
            "{argv:?}: {}",
            usage.stderr
        );
        assert_scoped_hint(&usage.stderr, argv[0].as_str());
    }
}

/// Static guard: every dual-outcome test in this file reads
/// `P11SCOPE_REQUIRE_CAPTURE` through `require_capture_positive`, so the
/// privileged root run cannot pass on the refusal branch. A new
/// dual-outcome test that forgets the call fails here by name.
///
/// Exempt by design, not by omission:
/// - `j2_unprivileged_profile_names_inspect_and_next_step`,
///   `t3_f7_attach_refusal_points_at_doctor` and
///   `high1_missing_privilege_is_named_and_never_offers_the_override` pin
///   the unprivileged refusal itself and assert nothing once capture
///   exists; requiring capture there would invert their purpose.
/// - `high4_a_closed_stdout_reader_never_panics` asserts on both paths and
///   only uses availability to pick the expected doctor code.
#[test]
fn every_capture_branch_names_the_require_guard() {
    let path = format!("{}/tests/ux_journeys.rs", env!("CARGO_MANIFEST_DIR"));
    let source = split_sources::load_joined(Path::new(""), &path).expect("read this test's source");
    assert!(
        source.contains("fn require_capture_positive"),
        "the require guard is missing from {path}"
    );
    assert!(
        source.contains("P11SCOPE_REQUIRE_CAPTURE"),
        "the require guard no longer reads the variable in {path}"
    );
    let exempt = [
        "j2_unprivileged_profile_names_inspect_and_next_step",
        "t3_f7_attach_refusal_points_at_doctor",
        "high1_missing_privilege_is_named_and_never_offers_the_override",
        "high4_a_closed_stdout_reader_never_panics",
    ];
    let mut seen = Vec::new();
    for segment in source.split("#[test]") {
        let Some(name) = test_fn_name(segment) else {
            continue;
        };
        seen.push(name.to_string());
        if name == "every_capture_branch_names_the_require_guard" {
            continue;
        }
        if segment.contains("capture_available()") && !exempt.contains(&name) {
            assert!(
                segment.contains("require_capture_positive"),
                "{name} branches on capture availability without reading \
                 P11SCOPE_REQUIRE_CAPTURE"
            );
        }
    }
    for name in exempt {
        assert!(
            seen.iter().any(|found| found == name),
            "exemption {name} names no test in {path}"
        );
    }
}

/// The `fn` name of a `#[test]` segment, if the segment holds a test.
fn test_fn_name(segment: &str) -> Option<&str> {
    let rest = segment.split("fn ").nth(1)?;
    let end = rest.find(|c: char| !c.is_alphanumeric() && c != '_')?;
    Some(&rest[..end])
}

/// Static guard: the staged-binary override `bin()` reads is the dedicated
/// `P11SCOPE_E2E_OBSERVER` variable. A stray matrix export must not silently
/// switch the binary in an ordinary `cargo test`, so `bin()` must not read
/// that variable. (The needle is spelled in two halves so this guard does
/// not match its own source.)
#[test]
fn observer_override_uses_the_dedicated_variable() {
    let path = format!("{}/tests/ux_journeys.rs", env!("CARGO_MANIFEST_DIR"));
    let source = split_sources::load_joined(Path::new(""), &path).expect("read this test's source");
    assert!(
        source.contains(r#"std::env::var("P11SCOPE_E2E_OBSERVER")"#),
        "bin() must read P11SCOPE_E2E_OBSERVER in {path}"
    );
    assert!(
        !source.contains(&["P11SCOPE", "BIN"].join("_")),
        "bin() must not read the matrix override variable in {path}"
    );
}
