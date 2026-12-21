
/// Canary builds select FULL or P0 explicitly in both safe and diagnostic
/// lanes. The release caller passes its capture mode through (FULL by
/// default). Behavioral argv/oracle controls live in the dual-build caller
/// suite.
#[test]
fn canary_builds_bind_declared_capture_mode() {
    let canaries = read("scripts/verify-canaries.sh");
    let builds = between(
        &canaries,
        "echo \"=== build ===\"",
        "P11SCOPE_DEFAULT=\"$WORK/default-build/release/p11scope\"",
    );
    for marker in [
        "set -- --release --workspace",
        "[ \"$CAPTURE_MODE\" != p0 ] || set -- \"$@\" --features stub-object-attributes",
        "canary_features=unsafe-unvalidated-metadata",
        "[ \"$CAPTURE_MODE\" != p0 ] || canary_features=$canary_features,stub-object-attributes",
        "--release --workspace --features \"$canary_features\"",
    ] {
        assert!(
            builds.contains(marker),
            "canary capture-mode build misses {marker}"
        );
    }
    assert!(
        read("scripts/build-release.sh")
            .contains("scripts/verify-canaries.sh --capture-mode \"${RELEASE_CAPTURE_MODE-full}\"")
    );
}

/// The attach-e2e lane's explicit P0 option builds P0 bytes (with or
/// without the skip-attribution diagnostic), so live attach qualification
/// can load on 1M-budget kernels.
#[test]
fn attach_e2e_build_is_p0_only() {
    let attach = read("scripts/verify-attach-e2e.sh");
    assert!(
        attach.contains("e2e_features=\"stub-object-attributes\""),
        "attach e2e build must shut the attribute gate"
    );
    assert!(
        attach.contains("e2e_features=\"skip-attribution,stub-object-attributes\""),
        "attach e2e diagnose build must shut the attribute gate"
    );
}

#[test]
fn receipt_receipt_lane14_release_work_is_private_and_single_owner() {
    let release = read("scripts/build-release.sh");
    let canaries = read("scripts/verify-canaries.sh");
    let attach = read("scripts/verify-attach-e2e.sh");

    for public_override in [
        "P11SCOPE_RECEIPT_BODY",
        "P11SCOPE_RECEIPT_DIST",
        "P11SCOPE_RECEIPT_OFFICIAL_TARGET",
    ] {
        assert!(
            !release.contains(public_override),
            "release exposes public re-entry/path override {public_override}"
        );
    }
    for relationship in [
        "WORK=$RECEIPT_ROOT/work",
        "DIST=\"$WORK/dist\"",
        "OFFICIAL_TARGET=\"$WORK/release-official\"",
        "CANARY_WORK=\"$WORK/canaries\"",
        "ATTACH_WORK=$WORK",
        "DISCOVER_BASE=$WORK",
        "DISCOVER_WORK=\"$DISCOVER_BASE/discover\"",
    ] {
        assert!(
            release.contains(relationship),
            "release misses private path relationship {relationship}"
        );
    }
    for invocation in [
        "P11SCOPE_RECEIPT_WORK=\"$CANARY_WORK\" sh scripts/verify-canaries.sh",
        "P11SCOPE_RECEIPT_WORK=\"$ATTACH_WORK\" sh scripts/verify-attach-e2e.sh",
        "P11SCOPE_RECEIPT_WORK=\"$DISCOVER_BASE\" \\\n    sh scripts/verify-discover-containers.sh",
        "\"$CANARY_WORK\"/feature-build/release/build/p11scope-*/out/p11scope-ebpf",
    ] {
        assert!(
            release.contains(invocation),
            "release misses private nested invocation {invocation}"
        );
    }
    assert_eq!(release.matches("trap receipt_finalize EXIT").count(), 1);
    assert_eq!(release.matches("release_body_cleanup").count(), 2);
    assert!(!release.contains(". scripts/cleanup-traps.sh"));
    assert!(!release.contains("$PWD/$WORK"));

    for (script, source, default) in [
        ("verify-canaries", canaries, "target/canaries"),
        ("verify-attach-e2e", attach, "target/e2e"),
    ] {
        assert!(
            source.contains(&format!("WORK=${{P11SCOPE_RECEIPT_WORK-{default}}}")),
            "{script} lost its standalone default"
        );
        assert!(
            source.contains("case $WORK in /*) ;; *)"),
            "{script} accepts a relative supplied work path"
        );
        assert!(
            !source.contains("$PWD/$WORK"),
            "{script} composes an absolute work path with cwd"
        );
    }

    let fixture = tempfile::tempdir().expect("create Lane 14 poisoned-environment fixture");
    let bin = fixture.path().join("bin");
    let protected = fixture.path().join("protected");
    let sentinel = protected.join("sentinel");
    let tripwire = fixture.path().join("tripwire.log");
    fs::create_dir(&bin).unwrap();
    fs::create_dir(&protected).unwrap();
    fs::write(&sentinel, b"must survive\n").unwrap();
    write_executable_stub_via_waited_child(
        &bin.join("rm"),
        b"#!/bin/sh\nprintf '%s\\n' rm >> \"$P11SCOPE_RECEIPT_TRIPWIRE_LOG\"\nexit 97\n",
        0o700,
    );
    let output = Command::new("/bin/sh")
        .arg("scripts/build-release.sh")
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .env("P11SCOPE_RECEIPT_BODY", "1")
        .env("P11SCOPE_RECEIPT_WORK", protected.join("work"))
        .env("P11SCOPE_RECEIPT_DIST", &protected)
        .env("P11SCOPE_RECEIPT_OFFICIAL_TARGET", &protected)
        .env("P11SCOPE_RECEIPT_TRIPWIRE_LOG", &tripwire)
        .output()
        .expect("run Lane 14 with poisoned public re-entry environment");
    assert_eq!(output.status.code(), Some(2));
    assert!(
        !tripwire.exists(),
        "poisoned rootless invocation reached rm"
    );
    assert_eq!(fs::read(&sentinel).unwrap(), b"must survive\n");
}

#[test]
fn lane14_container_ownership_follows_creation_not_names() {
    let output = Command::new("python3")
        .args([
            "-I",
            "tests/python/test_prepared_container_driver.py",
            "PreparedContainerDriverTests",
        ])
        .output()
        .expect("run the complete native container-driver suite");
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success(), "container-driver suite: {report}");
    let count = report
        .lines()
        .find_map(|line| {
            line.strip_prefix("Ran ")?
                .split_whitespace()
                .next()?
                .parse::<usize>()
                .ok()
        })
        .unwrap_or(0);
    assert!(
        count > 0 && !report.contains("skipped="),
        "container-driver suite must run nonempty without skips: {report}"
    );
}

#[test]
fn receipt_receipt_lane14_capture_binding_is_literal_and_checker_evidence_framed() {
    let release = read("scripts/build-release.sh");

    // csf_19fb2f: `find … '*observed*.json' | sort | head -n 1` always chose
    // the attach-e2e lane's observed-scan.json (ASCII: `-` < `.`, `c` < `t`),
    // never the release's own observed-static-smoke.json, and whole-body
    // stdout stood in for checker evidence. The ratified receipt architecture
    // forbids glob, find|head, path-order authority, and stdout-as-capture.
    assert!(
        release.contains(
            "cp \"$WORK/observed-static-smoke.json\" \"$RECEIPT_ROOT/artifacts/capture.json\""
        ),
        "capture.json is not bound to the literal static-smoke output path"
    );
    assert!(
        !release.contains("head -n 1"),
        "path-order authority still selects a receipt artifact"
    );
    assert!(
        !release
            .contains("cp \"$RECEIPT_ROOT/stdout.log\" \"$RECEIPT_ROOT/artifacts/checker.log\""),
        "aggregate body stdout still stands in for checker evidence"
    );

    // Review findings (csf_19fb2f): the framed record must also be RETAINED
    // -- the receipt copies $WORK/checker.log, records the three checker
    // facts rows, and the observed-set guard both exists and collates in C
    // so a healthy run cannot false-refuse under a UTF-8 ambient locale.
    assert!(
        release.contains("cp \"$WORK/checker.log\" \"$RECEIPT_ROOT/artifacts/checker.log\""),
        "the framed checker record is not retained as the receipt's checker.log"
    );
    for fact in [
        "receipt_fact checker_argv \"$t4_checker_argv\"",
        "receipt_fact checker_status \"$t4_checker_status\"",
        "receipt_fact checker_log_sha256 \"$(receipt_digest \"$RECEIPT_ROOT/artifacts/checker.log\")\"",
    ] {
        assert!(release.contains(fact), "receipt misses facts row {fact:?}");
    }
    assert!(
        release.contains("-name '*observed*.json' -print | LC_ALL=C sort)"),
        "the observed-set guard must collate in C, not the ambient locale"
    );
    assert!(
        release.contains(
            "|| { echo \"unexpected observed capture set under work: $t4_observed\" >&2; exit 1; }"
        ),
        "the observed-set guard refusal is missing from the receipt step"
    );

    // The framed checker record carries the exact argv line, the checker's
    // own captured stdout/stderr, and a terminal status line. Execute the
    // real framing block from release_body against a stub checker, then
    // parse and validate the structure it wrote.
    let framing = format!(
        "t4_checker_argv={}",
        between(
            &release,
            "\nt4_checker_argv=",
            "\necho \"static p11scope smoke attach OK"
        )
    );
    let fixture = tempfile::tempdir().expect("create checker-framing fixture");
    let work = fixture.path().join("work");
    fs::create_dir(&work).expect("create framing work directory");
    let stub = fixture.path().join("stub-checker");
    write_executable_stub_via_waited_child(
        &stub,
        b"#!/bin/sh\nprintf 'checker-stdout\\n'\nprintf 'checker-stderr\\n' >&2\nexit \"${P11SCOPE_TASK8_CHECKER_STATUS:-0}\"\n",
        0o700,
    );
    let runner = fixture.path().join("run-framing.sh");
    fs::write(
        &runner,
        format!(
            "#!/bin/sh\nset -eu\nT4_TOOL_python3={stub}\nWORK={work}\n{framing}\n",
            stub = stub.display(),
            work = work.display(),
        ),
    )
    .expect("write framing runner");

    let framed_checker_evidence = |log: &str| {
        let lines: Vec<&str> = log.lines().collect();
        if lines.len() < 2 {
            return false;
        }
        let argv_ok = lines[0]
            .strip_prefix("argv\t")
            .is_some_and(|argv| argv.contains("scripts/check-capture-evidence.py"));
        let status_ok = lines[lines.len() - 1]
            .strip_prefix("status\t")
            .is_some_and(|status| !status.is_empty() && status.bytes().all(|b| b.is_ascii_digit()));
        argv_ok && status_ok
    };

    let success = Command::new("/bin/sh")
        .arg(&runner)
        .output()
        .expect("run the checker framing block");
    assert!(
        success.status.success(),
        "framing block failed on a clean checker: stdout={} stderr={}",
        String::from_utf8_lossy(&success.stdout),
        String::from_utf8_lossy(&success.stderr)
    );
    let log = fs::read_to_string(work.join("checker.log")).expect("read framed checker.log");
    let lines: Vec<&str> = log.lines().collect();
    assert_eq!(
        lines[0],
        format!(
            "argv\t{} -I scripts/check-capture-evidence.py clean-metrics-manifest-only {}/observed-static-smoke.json spike/expected.txt",
            stub.display(),
            work.display()
        ),
        "framed record must open with the exact checker argv"
    );
    assert!(
        lines.contains(&"checker-stdout"),
        "framed record must capture the checker's stdout: {log:?}"
    );
    assert!(
        lines.contains(&"checker-stderr"),
        "framed record must capture the checker's stderr: {log:?}"
    );
    assert_eq!(
        lines[lines.len() - 1],
        "status\t0",
        "framed record must close with the checker's status"
    );
    assert!(framed_checker_evidence(&log));

    // A checker failure keeps its status in the frame and fails the body
    // with that same status.
    fs::remove_file(work.join("checker.log")).expect("reset framed checker.log");
    let failure = Command::new("/bin/sh")
        .arg(&runner)
        .env("P11SCOPE_TASK8_CHECKER_STATUS", "3")
        .output()
        .expect("run the checker framing block with a failing checker");
    assert_eq!(
        failure.status.code(),
        Some(3),
        "a checker failure must fail the release body with the checker's status"
    );
    let failed_log =
        fs::read_to_string(work.join("checker.log")).expect("read failed framed checker.log");
    assert_eq!(
        failed_log.lines().last(),
        Some("status\t3"),
        "the framed record must retain the checker's failure status: {failed_log:?}"
    );
    assert!(framed_checker_evidence(&failed_log));

    // Non-empty is not the bar: an unframed aggregate stdout log -- the
    // pre-fix checker.log shape -- must be rejected as checker evidence.
    let aggregate = "=== release privacy gate ===\ncanaries OK\n\
        === p11scope: dynamic-build attach correctness ===\n\
        static p11scope smoke attach OK: {}\n=== build-release: ALL OK ===\n";
    assert!(
        !framed_checker_evidence(aggregate),
        "an unframed aggregate stdout log must be rejected as checker evidence"
    );
}

#[test]
fn receipt_receipt_lane14_observed_set_guard_refuses_decoys_in_any_locale() {
    // Execute the real observed-set guard block from receipt_receipt_run.
    // UTF-8 collation orders observed.json BEFORE observed-scan.json (the
    // hyphen is ignored at the primary level), so a guard sorting in the
    // ambient locale false-refuses a healthy release; the guard must accept
    // the exact 3-name set under any locale and refuse a planted 4th decoy
    // and a missing member.
    let release = read("scripts/build-release.sh");
    let guard = format!(
        "t4_observed=$(find{}",
        between(
            &release,
            "\n    t4_observed=$(find",
            "\n    cp \"$WORK/observed-static-smoke.json\""
        )
    );
    let fixture = tempfile::tempdir().expect("create observed-set guard fixture");
    let work = fixture.path().join("work");
    fs::create_dir(&work).expect("create guard work directory");
    let runner = fixture.path().join("run-guard.sh");
    fs::write(
        &runner,
        format!(
            "#!/bin/sh\nset -eu\nRECEIPT_ROOT={root}\n{guard}\necho guard-ok\n",
            root = fixture.path().display(),
        ),
    )
    .expect("write guard runner");
    let run = |locale: &str| {
        Command::new("/bin/sh")
            .arg(&runner)
            .env("LC_ALL", locale)
            .output()
            .expect("run the observed-set guard block")
    };

    for name in [
        "observed-scan.json",
        "observed-static-smoke.json",
        "observed.json",
    ] {
        fs::write(work.join(name), b"evidence\n").expect("populate guard work directory");
    }
    for locale in ["C", "en_US.UTF-8"] {
        let output = run(locale);
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("guard-ok"),
            "guard refused the exact observed set under LC_ALL={locale}: stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fs::write(work.join("observed-decoy.json"), b"decoy\n").expect("plant decoy");
    let decoy = run("en_US.UTF-8");
    assert_eq!(
        decoy.status.code(),
        Some(1),
        "guard accepted a planted 4th *observed*.json"
    );
    assert!(
        String::from_utf8_lossy(&decoy.stderr)
            .contains("unexpected observed capture set under work"),
        "guard refusal must name the unexpected observed set"
    );
    fs::remove_file(work.join("observed-decoy.json")).expect("remove decoy");

    fs::remove_file(work.join("observed.json")).expect("remove a set member");
    let missing = run("C");
    assert_eq!(
        missing.status.code(),
        Some(1),
        "guard accepted a missing observed-set member"
    );
}

/// The build inputs the release driver refuses to inherit. Cargo and rustup
/// read every one of them, so a non-empty inherited value silently re-steers
/// the official build away from the recorded source tree.
const TASK7_BUILD_INPUT_VARIABLES: &[&str] = &[
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_TARGET_DIR",
    "CARGO_BUILD_TARGET",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "RUSTUP_TOOLCHAIN",
    "RUSTC_WRAPPER",
    "CC",
    "CFLAGS",
];

/// A one-commit repository holding the driver under test. The driver `cd`s to
/// its own parent and demands a fully clean worktree, so the preflight must be
/// exercised against a tree it owns rather than against this checkout.
fn task7_pristine_driver_repo() -> tempfile::TempDir {
    let repo = tempfile::tempdir().expect("create pristine release-driver repository");
    fs::create_dir(repo.path().join("scripts")).expect("create pristine scripts directory");
    for name in [
        "build-release.sh",
        "lib.sh",
        "check-capture-evidence.py",
        "lane-build-release-oracle-1.py",
        "lane-build-release-oracle-2.py",
        "lane-build-release-oracle-3.py",
    ] {
        fs::copy(
            format!("scripts/{name}"),
            repo.path().join("scripts").join(name),
        )
        .unwrap_or_else(|error| panic!("copy scripts/{name} into the pristine repo: {error}"));
    }
    for arguments in [
        vec!["init", "--quiet", "-b", "task7"],
        vec!["add", "-A"],
        vec![
            "-c",
            "user.email=task7@example.invalid",
            "-c",
            "user.name=task7",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "--quiet",
            "-m",
            "pristine release driver",
        ],
    ] {
        let status = Command::new("git")
            .arg("-C")
            .arg(repo.path())
            // No auto maintenance: git >= 2.47 runs it detached after a
            // commit, and its lock files race the temp-dir cleanup.
            .args(["-c", "maintenance.auto=false", "-c", "gc.auto=0"])
            .args(&arguments)
            .status()
            .unwrap_or_else(|error| panic!("run git {arguments:?}: {error}"));
        assert!(status.success(), "git {arguments:?} failed");
    }
    repo
}

/// Tripwires for the mutating and build commands a preflight refusal reaches,
/// or must never reach. The log path is baked into each stub rather than read
/// from the environment: the seal drops every variable a stub could inherit,
/// so an environment-driven tripwire would pass vacuously.
fn task7_tripwire_bin(log: &std::path::Path) -> tempfile::TempDir {
    let bin = tempfile::tempdir().expect("create release preflight tripwires");
    for command in [
        "cargo", "docker", "file", "jq", "rm", "rustup", "setpriv", "sudo",
    ] {
        let path = bin.path().join(command);
        let completion = if command == "rm" {
            let prefix = std::env::temp_dir()
                .join("p11scope-receipt-seal-")
                .display()
                .to_string()
                .replace('\'', "'\"'\"'");
            format!(
                "[ \"$#\" -eq 2 ] && [ \"$1\" = -rf ] || exit 97\n\
                 prefix='{prefix}'\n\
                 case \"$2\" in \"$prefix\"??????) ;; *) exit 97 ;; esac\n\
                 suffix=${{2#\"$prefix\"}}\n\
                 case \"$suffix\" in *[!A-Za-z0-9]*) exit 97 ;; esac\n\
                 exec /bin/rm -rf -- \"$2\"\n"
            )
        } else {
            "exit 97\n".to_string()
        };
        write_executable_stub_via_waited_child(
            &path,
            format!(
                "#!/bin/sh\necho \"${{0##*/}}\" >> {log}\n{completion}",
                log = log.display()
            )
            .as_bytes(),
            0o700,
        );
    }
    bin
}

/// The one command a sealed refusal does legitimately reach: `receipt_finalize`
/// removes the sealed bin directory before publishing terminal status. Any other
/// name in the log is a command that escaped the refusal.
const TASK7_EXPECTED_TRIPWIRES: &str = "rm\n";

/// Runs the pristine driver against an absent evidence root, with every
/// refused build input cleared and only `inherited` restored.
fn task7_run_preflight(
    repo: &tempfile::TempDir,
    home: Option<&std::path::Path>,
    bin: &tempfile::TempDir,
    root: &std::path::Path,
    inherited: &[(&str, &str)],
) -> std::process::Output {
    let mut command = Command::new("/bin/sh");
    command
        .arg(repo.path().join("scripts/build-release.sh"))
        .arg(root)
        // Match the exact temporary root used by the cleanup tripwire.
        // The release driver otherwise defaults an unset TMPDIR to /var/tmp.
        .env("TMPDIR", std::env::temp_dir())
        // The whole reached-command inventory must resolve through the
        // caller's PATH for the seal to be built at all; the tripwires only
        // shadow the build and mutating commands ahead of it.
        .env(
            "PATH",
            format!(
                "{}:{}:/usr/local/sbin:/usr/sbin:/sbin:/usr/local/bin:/usr/bin:/bin",
                bin.path().display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        );
    match home {
        Some(home) => command.env("HOME", home),
        None => command.env_remove("HOME"),
    };
    for name in TASK7_BUILD_INPUT_VARIABLES {
        command.env_remove(name);
    }
    for (name, value) in inherited {
        command.env(name, value);
    }
    command
        .output()
        .expect("run the release driver input-trust preflight")
}

/// A mode-0700 campaign parent the driver accepts, plus its tripwire log path.
fn task7_campaign() -> tempfile::TempDir {
    let campaign = tempfile::tempdir().expect("create release preflight campaign parent");
    fs::set_permissions(campaign.path(), fs::Permissions::from_mode(0o700))
        .expect("make the campaign parent private");
    campaign
}

#[test]
fn release_preflight_refuses_an_untracked_cargo_config_before_the_body() {
    // An untracked `.cargo/config.toml` is invisible to `git ls-files`, to the
    // source ledger, and to the tracked-cleanliness gate, yet Cargo obeys it.
    // The driver must refuse it before it touches a build command.
    let repo = task7_pristine_driver_repo();
    let campaign = task7_campaign();
    let tripwire = campaign.path().join("tripwire.log");
    let bin = task7_tripwire_bin(&tripwire);
    let home = tempfile::tempdir().expect("create release preflight home");
    fs::create_dir(home.path().join(".cargo")).expect("create untracked cargo home");
    fs::write(
        home.path().join(".cargo/config.toml"),
        b"[build]\nrustflags = [\"-C\", \"target-feature=-crt-static\"]\n",
    )
    .expect("write the untracked cargo config");

    let output = task7_run_preflight(
        &repo,
        Some(home.path()),
        &bin,
        &campaign.path().join("evidence"),
        &[],
    );
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(
        output.status.code(),
        Some(77),
        "untracked cargo config must refuse with 77: stderr={stderr:?}"
    );
    assert!(
        stderr.contains("untracked cargo config"),
        "refusal must name the untracked cargo config: stderr={stderr:?}"
    );
    assert_eq!(
        fs::read_to_string(&tripwire).unwrap_or_default(),
        TASK7_EXPECTED_TRIPWIRES,
        "refusal reached a command beyond the finalizer's sealed-directory removal"
    );
    let residue = Command::new("git")
        .arg("-C")
        .arg(repo.path())
        .args(["status", "--porcelain=v1", "--untracked-files=all"])
        .output()
        .expect("inspect the pristine repository after the refusal");
    assert!(
        residue.stdout.is_empty(),
        "refusal mutated its own worktree: {:?}",
        String::from_utf8_lossy(&residue.stdout)
    );
}

#[test]
fn release_preflight_refuses_every_inherited_build_input_variable() {
    // Each of the ten re-steers Cargo, rustup, or the C toolchain. One shared
    // clean fixture proves the refusal is per-variable and not an accident of
    // the earlier untracked-config gate.
    let repo = task7_pristine_driver_repo();
    let campaign = task7_campaign();
    let tripwire = campaign.path().join("tripwire.log");
    let bin = task7_tripwire_bin(&tripwire);
    let home = tempfile::tempdir().expect("create release preflight home");

    for (index, variable) in TASK7_BUILD_INPUT_VARIABLES.iter().enumerate() {
        let output = task7_run_preflight(
            &repo,
            Some(home.path()),
            &bin,
            &campaign.path().join(format!("evidence-{index}")),
            &[(variable, "/task7/poisoned")],
        );
        let stderr = String::from_utf8_lossy(&output.stderr);

        assert_eq!(
            output.status.code(),
            Some(77),
            "inherited {variable} must refuse with 77: stderr={stderr:?}"
        );
        assert!(
            stderr.contains(&format!("refusing inherited {variable}")),
            "refusal must name {variable}: stderr={stderr:?}"
        );
        assert!(
            !stderr.contains("untracked cargo config"),
            "{variable} refusal was preempted by the cargo-config gate: stderr={stderr:?}"
        );
        assert!(
            !tripwire.exists(),
            "inherited {variable} reached a command: {:?}",
            fs::read_to_string(&tripwire).unwrap_or_default()
        );
        assert!(
            !campaign.path().join(format!("evidence-{index}")).exists(),
            "inherited {variable} was refused only after the evidence root existed"
        );
    }
}

#[test]
fn release_preflight_refuses_an_unevaluable_cargo_home() {
    // Without HOME the preflight cannot name the effective cargo home, while
    // Cargo can still reach one through the passwd database. Checking
    // `/.cargo` instead would vouch for a location Cargo never reads.
    let repo = task7_pristine_driver_repo();
    let campaign = task7_campaign();
    let tripwire = campaign.path().join("tripwire.log");
    let bin = task7_tripwire_bin(&tripwire);
    let output = task7_run_preflight(&repo, None, &bin, &campaign.path().join("evidence"), &[]);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(
        output.status.code(),
        Some(77),
        "an unevaluable cargo home must refuse with 77: stderr={stderr:?}"
    );
    assert!(
        stderr.contains("cannot evaluate the effective cargo home"),
        "refusal must name the unevaluable cargo home: stderr={stderr:?}"
    );
    assert_eq!(
        fs::read_to_string(&tripwire).unwrap_or_default(),
        TASK7_EXPECTED_TRIPWIRES,
        "unevaluable cargo home reached a command beyond the sealed-directory removal"
    );
}

#[test]
fn release_finalizer_rechecks_cargo_configs_with_pinned_tools() {
    let release = read("scripts/build-release.sh");
    let finalize = between(
        &release,
        "\nreceipt_finalize() {",
        "\nreceipt_receipt_run() {",
    );

    // The finalizer writes the terminal receipt. A PATH-priority shadow
    // dropped mid-run must never be the binary that decides, or writes, it --
    // it runs even once the ledger recheck has already failed the run.
    assert!(
        finalize.contains(
            "\"$T4_TOOL_python3\" -I scripts/lane-build-release-oracle-3.py \"$RECEIPT_ROOT\""
        ),
        "finalizer validates the evidence root through an unpinned or unisolated interpreter"
    );
    for tool in [
        "cargo",
        "docker",
        "file",
        "jq",
        "python3",
        "rustup",
        "setpriv",
        "sudo",
        "sha256sum",
    ] {
        for indent in ["\n    ", "\n        "] {
            assert!(
                !finalize.contains(&format!("{indent}{tool} ")),
                "receipt_finalize invokes bare {tool} instead of its pinned path"
            );
        }
    }

    // Out-of-repo cargo configs are a TOCTOU: the body is long and the
    // effective cargo home stays writable throughout it. A `[build]`
    // rustc-wrapper or a target linker planted there is honoured by the
    // pinned cargo and overridden by none of the command-local values, so
    // the scan has to run again before the receipt is published.
    assert!(
        finalize.contains("receipt_cargo_config_scan"),
        "finalizer never re-scans for cargo configs planted during the body"
    );
    assert!(
        !release.contains("receipt_refuse_cargo_config"),
        "cargo-config check still exits from inside its helper, so finalization cannot reuse it"
    );
    assert_eq!(
        release.matches("receipt_cargo_config_scan").count(),
        3,
        "cargo-config scan must be one definition with a preflight and a finalization call site"
    );
}

#[test]
fn release_preflight_pins_its_tools_before_the_first_digest() {
    // Every recorded digest must come from the pinned sha256sum, including
    // the driver/checker hashes and the source input ledger.
    let release = read("scripts/build-release.sh");
    let pinned = release
        .find("receipt_pin_tool \"$t4_found\" \"T4_TOOL_$t4_tool\"")
        .expect("preflight pins the nine recorded tools");
    let first_digest = release
        .find("RECEIPT_DRIVER_HASH=$(receipt_digest")
        .expect("preflight digests the driver");
    assert!(
        pinned < first_digest,
        "the first digest runs before the tool-pinning loop, so it resolves sha256sum through PATH"
    );
}

// Shared native expectations preserve the two residual Rust contracts while
// the complete actual-CLI fixture lives in tests/fixtures/release-seal.
fn task11_expected_values(name: &str) -> Vec<String> {
    let mut expected: BTreeMap<String, Vec<String>> =
        serde_json::from_str(&read("tests/fixtures/release-seal/expected.json"))
            .expect("read the shared Task11 expectations");
    expected
        .remove(name)
        .unwrap_or_else(|| panic!("missing Task11 expectation: {name}"))
}

#[test]
fn release_seal_denies_the_caller_path_to_every_reached_command() {
    // Like every other native suite: this ~55 s, ~1000-exec class must not
    // run concurrently with sibling heavy suites (self-inflicted contention).
    let _native_suite_guard = NATIVE_SUITE_GATE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let output = Command::new("python3")
        .args([
            "-I",
            "tests/python/test_release_seal.py",
            "ReleaseSealTests",
            "ReleaseArtifactLedgerTests",
        ])
        .output()
        .expect("run the complete native release-seal suite");
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success(), "release-seal suite: {report}");
    let count = report
        .lines()
        .find_map(|line| {
            line.strip_prefix("Ran ")?
                .split_whitespace()
                .next()?
                .parse::<usize>()
                .ok()
        })
        .unwrap_or(0);
    assert!(
        count > 0 && !report.contains("skipped="),
        "release-seal suite must run nonempty without skips: {report}"
    );
}
