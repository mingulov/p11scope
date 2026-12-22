
#[test]
fn receipt_receipt_drivers_execute_behavioral_self_tests() {
    const COMMON_CASES: &[&str] = &[
        "complete-success-status-0-last-once",
        "input-mutation-rejected-nonzero-status-last-once",
        "cleanup-query-failure-rejected-nonzero-status-last-once",
        "existing-root-rejected-status-77-no-touch-before-body",
        "nonprivate-parent-rejected-status-77-no-touch-before-body",
        "symlink-root-rejected-status-77-no-touch-before-body",
        "foreign-root-rejected-status-77-no-touch-before-body",
        "canonical-caller-owned-0700-parent-and-absent-root-required",
        "campaign-is-canonical-root-dirname-not-env-override",
        "missing-ephemeral-identity-rejected-nonzero-status-last-once",
        "root-artifacts-work-device-inode-mutation-rejected",
        "exact-root-tree-and-0700-directory-modes-accepted",
        "unexpected-top-level-entry-rejected",
        "0600-evidence-config-and-retained-executables-validated",
        "0700-private-executable-only-while-run-validated",
        "status-0-written-once-last",
        "missing-status-rejected",
        "early-status-rejected",
        "duplicate-status-rejected",
        "changed-head-rejected",
        "changed-input-ledger-rejected",
        "foreign-terminal-artifact-rejected",
        "missing-capture-evidence-rejected",
        "missing-checker-evidence-rejected",
        "root-preflight-blocks-body-cargo-runtime",
        "lock-contention-status-77-blocks-body-cargo-runtime",
        "released-exact-lock-success-status-0",
        "0600-lock-identity-held-through-status-validated",
        "retained-fixture-tree-validated",
        "retained-status-sequence-validated",
        "retained-source-input-ledgers-validated",
    ];
    const LANE07_CASES: &[&str] = &[
        "freeze-CONFIG-PID_FILTER-CGROUP_FILTER-DESCRIPTORS-ASYNC_FUNCTIONS-MECH_SHAPE-ATTR_BOOL_BITS-TEMPLATE_TAIL-exact-accepted",
        "freeze-missing-rejected",
        "freeze-duplicate-rejected",
        "freeze-inventory-mutation-rejected",
        "g1-161-93-186-exact-accepted",
        "g1-missing-rejected",
        "g1-duplicate-rejected",
        "g1-cardinality-mutation-rejected",
        "g2-68-2-4-exact-accepted",
        "g2-missing-rejected",
        "g2-duplicate-rejected",
        "g2-cardinality-mutation-rejected",
        "g3-68-68-136-C_GenerateRandom-200000-exact-accepted",
        "g3-missing-rejected",
        "g3-duplicate-rejected",
        "g3-cardinality-mutation-rejected",
        "g3-call-mutation-rejected",
        "g4-988-104-208-inflight-9-start-failures-8-exact-accepted",
        "g4-missing-rejected",
        "g4-duplicate-rejected",
        "g4-cardinality-mutation-rejected",
        "g4-counter-mutation-rejected",
        "g5-988-104-208-calls-11-rv-failures-9-unregistered-6-async-orphans-1-exact-accepted",
        "g5-missing-rejected",
        "g5-duplicate-rejected",
        "g5-cardinality-mutation-rejected",
        "g5-counter-mutation-rejected",
    ];
    const LANE09_CASES: &[&str] = &[
        "broad-and-a-only-b-only-68-68-136-exact-accepted",
        "broad-cardinality-mutation-rejected",
        "leaf-cardinality-mutation-rejected",
        "broad-2-C_GetFunctionList-2-uncertainty-2-leaves-1-C_GetFunctionList-1-uncertainty-0-exact-accepted",
        "multiplier-function-uncertainty-mutation-rejected",
        "image-container-identity-mutation-rejected",
    ];
    const LANE10_CASES: &[&str] = &[
        "fork-68-68-136-C_CloseSession-4-C_Digest-20-C_DigestInit-20-C_Finalize-5-C_GetInfo-1-C_GetSlotList-4-C_Initialize-5-C_OpenSession-4-and-four-capability-rows-exact-accepted",
        "fork-cardinality-mutation-rejected",
        "fork-function-count-mutation-rejected",
        "C_GetFunctionList-bootstrap-relation-exact-accepted",
        "capability-row-cardinality-mutation-rejected",
        "scan-uncorroborated-1-relationship-exact-accepted",
        "scan-uncorroborated-relationship-mutation-rejected",
    ];
    const LANE11_CASES: &[&str] = &[
        "subset-oracle-and-both-state-files-absent-start-end-exact-accepted",
        "initial-isolation-state-rejected",
        "terminal-isolation-state-rejected",
        "equal-sibling-head-tree-clean-ledgers-exact-accepted",
        "sibling-head-tree-clean-ledger-mutation-rejected",
        "equal-venv-package-ledgers-exact-accepted",
        "venv-package-ledger-mutation-rejected",
        "nonoracle-total-change-accepted",
    ];
    const LANE14_CASES: &[&str] = &[
        "single-terminal-owner-and-bound-child-facts-exact-accepted",
        "nested-lane14-facts-interface-without-second-status-exact-accepted",
        "second-terminal-owner-rejected",
        "missing-nested-facts-rejected",
        "replaced-nested-facts-rejected",
        "p11scope-p11scope-discover-p11scope-discover-glibc-p11scope-discover-musl-exact-accepted",
        "executable-inventory-mutation-rejected",
        "softhsm-record-count-68-exact-accepted",
        "softhsm-record-count-mutation-rejected",
        "fixture-68-92-104-exact-accepted",
        "fixture-cardinality-mutation-rejected",
        "static-smoke-68-68-136-exact-accepted",
        "static-smoke-cardinality-mutation-rejected",
        "fixed-private-work-descendants-exact-accepted",
        "caller-path-overrides-rejected-before-mutation",
        "same-shell-single-finalizer-exact-accepted",
        "cleanup-failure-upgrades-one-status-written-last",
        "absolute-nested-work-and-legacy-defaults-exact-accepted",
        "untracked-build-input-rejected-status-77-no-touch-before-body",
        "recorded-tool-replaced-between-preflight-and-finalization-rejected",
        "path-change-resolving-a-different-binary-rejected",
        "literal-static-smoke-capture-path-exact-accepted",
        "decoy-observed-json-under-work-rejected",
        "aggregate-stdout-as-checker-evidence-rejected",
        "sealed-command-inventory-pinned-before-root-and-git-decisions",
        "sealed-environment-allowlist-exact-accepted",
        "forged-seal-marker-rejected",
        "inventory-wide-tool-ledger-exact-accepted",
        "sealed-bin-removed-before-terminal-status",
        "nightly-toolchain-closure-exact-accepted",
        "isolated-python-invocations-exact-accepted",
        "tab-or-newline-root-rejected-status-77",
    ];
    let lane16_compiler_refusal = format!(
        "cargo-not-Rust-{}-rejected",
        read(".release-rust-version").trim()
    );
    let lane16_cases: &[&str] = &[
        "never-68-68-136-one-timing-zero-loss-ambiguity-inflight-child-false-none-0-0-0-exact-accepted",
        "auto-68-68-136-one-timing-zero-loss-ambiguity-inflight-child-false-sigstop-confirmed-positive-partial-0-exact-accepted",
        "never-structural-row-mutation-rejected",
        "auto-structural-row-mutation-rejected",
        "never-call-timing-performance-change-accepted",
        "auto-call-timing-performance-change-accepted",
        "bare-observer-rejected",
        "path-observer-rejected",
        "outside-ROOT-work-target-release-observer-rejected",
        lane16_compiler_refusal.as_str(),
        "cargo-without-locked-workspace-release-rejected",
        "private-CARGO_TARGET_DIR-ROOT-work-target-exact-accepted",
        "missing-observer-identity-ledger-rejected",
        "missing-cargo-identity-ledger-rejected",
    ];

    let drivers = [
        (
            "lane02",
            "scripts/verify-receipt-lane02.sh",
            "verify-receipt-lane02 self-test: OK",
            None,
        ),
        (
            "lane07",
            "scripts/verify-induced-gaps.sh",
            "verify-induced-gaps Task 4 receipt self-test: OK",
            Some(LANE07_CASES),
        ),
        (
            "lane09",
            "scripts/matrix/verify-shared-layer.sh",
            "verify-shared-layer Task 4 receipt self-test: OK",
            Some(LANE09_CASES),
        ),
        (
            "lane10",
            "scripts/matrix/verify-fork-scope.sh",
            "verify-fork-scope Task 4 receipt self-test: OK",
            Some(LANE10_CASES),
        ),
        (
            "lane11",
            "scripts/matrix/verify-oracle.sh",
            "verify-oracle Task 4 receipt self-test: OK",
            Some(LANE11_CASES),
        ),
        (
            "lane14",
            "scripts/build-release.sh",
            "build-release Task 4 receipt self-test: OK",
            Some(LANE14_CASES),
        ),
        (
            "lane16",
            "scripts/verify-receipt-lane16.sh",
            "verify-receipt-lane16 Task 4 receipt self-test: OK",
            Some(lane16_cases),
        ),
    ];
    let mut failures = Vec::new();

    let guard = tempfile::tempdir().expect("create unconditional Task 4 command tripwires");
    for command in [
        "bpftool",
        "cargo",
        "docker",
        "file",
        "p11scope",
        "p11scope-discover",
        "rustup",
        "setpriv",
        "sudo",
        "systemctl",
        "systemd-run",
    ] {
        let path = guard.path().join(command);
        write_executable_stub_via_waited_child(
            &path,
            b"#!/bin/sh\nprintf '%s\\n' \"${0##*/}\" >> \"$P11SCOPE_RECEIPT_TRIPWIRE_LOG\"\nexit 97\n",
            0o700,
        );
    }
    let lane14_guard = tempfile::tempdir().expect("create Lane 14 first-mutator tripwire");
    let lane14_rm = lane14_guard.path().join("rm");
    write_executable_stub_via_waited_child(
        &lane14_rm,
        b"#!/bin/sh\nprintf '%s\\n' \"${0##*/}\" >> \"$P11SCOPE_RECEIPT_TRIPWIRE_LOG\"\nexit 97\n",
        0o700,
    );

    // A comment or unreachable branch containing `--self-test` must not turn
    // off the guard. The first mutator is caught, its sentinel survives, and
    // set -e proves the later Cargo/product runtime commands are unreachable.
    let bypass = tempfile::tempdir().expect("create unreachable-dispatch fixture");
    let bypass_script = bypass.path().join("comment-only-self-test.sh");
    let bypass_log = bypass.path().join("tripwire.log");
    let protected = bypass.path().join("protected");
    let sentinel = protected.join("sentinel");
    fs::create_dir(&protected).expect("create protected fixture directory");
    fs::write(&sentinel, b"must survive byte-identical\n").expect("write protected sentinel");
    fs::write(
        &bypass_script,
        b"#!/bin/sh\nset -eu\n# --self-test\n[ \"${1-}\" = --unreachable ] && exit 0\nrm -rf \"$P11SCOPE_RECEIPT_PROTECTED\"\ncargo build\np11scope run\n",
    )
    .expect("write unreachable-dispatch fixture");
    let bypass_output = Command::new("/bin/sh")
        .arg(&bypass_script)
        .arg("--self-test")
        .env(
            "PATH",
            format!(
                "{}:{}:/usr/bin:/bin",
                lane14_guard.path().display(),
                guard.path().display()
            ),
        )
        .env("P11SCOPE_RECEIPT_TRIPWIRE_LOG", &bypass_log)
        .env("P11SCOPE_RECEIPT_PROTECTED", &protected)
        .output()
        .expect("run unreachable-dispatch fixture");
    assert_eq!(bypass_output.status.code(), Some(97));
    assert_eq!(read(bypass_log.to_str().unwrap()), "rm\n");
    assert_eq!(
        fs::read(&sentinel).unwrap(),
        b"must survive byte-identical\n"
    );

    for (lane, script, marker, lane_cases) in drivers {
        let fixture = tempfile::tempdir().expect("create retained Task 4 self-test fixture");
        let report = fixture.path().join("report.tsv");
        let tripwire_log = fixture.path().join("tripwire.log");
        let mut command = Command::new("/bin/sh");
        command.args([script, "--self-test"]);
        let path = if lane == "lane14" {
            format!(
                "{}:{}:/usr/bin:/bin",
                lane14_guard.path().display(),
                guard.path().display()
            )
        } else {
            format!("{}:/usr/bin:/bin", guard.path().display())
        };
        command
            .env("PATH", path)
            .env("P11SCOPE_RECEIPT_TRIPWIRE_LOG", &tripwire_log)
            .env("P11SCOPE_RECEIPT_SELF_TEST_REPORT", &report)
            // No toolchain behind the self-test boundary: answer
            // splitsources.read() from the header chain.
            .env("P11SCOPE_SPLIT_TOOL", "off")
            .env("CARGO", guard.path().join("cargo"))
            .env("DOCKER", guard.path().join("docker"))
            .env("RUSTUP", guard.path().join("rustup"))
            .env("SUDO", guard.path().join("sudo"));
        let output = command
            .output()
            .unwrap_or_else(|error| panic!("run {lane} self-test: {error}"));
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let tripped = fs::read_to_string(&tripwire_log).unwrap_or_default();
        if !tripped.is_empty() {
            failures.push(format!(
                "{lane} ({script}) crossed the self-test boundary: {tripped:?}"
            ));
        }
        if !output.status.success() || !(stdout.contains(marker) || stderr.contains(marker)) {
            failures.push(format!(
                "{lane} ({script}): status={:?}, marker={marker:?}, stdout={stdout:?}, stderr={stderr:?}",
                output.status.code()
            ));
        }
        if let Some(lane_cases) = lane_cases {
            match fs::symlink_metadata(&report) {
                Ok(metadata) => {
                    if !metadata.file_type().is_file()
                        || metadata.nlink() != 1
                        || metadata.permissions().mode() & 0o777 != 0o600
                    {
                        failures.push(format!(
                            "{lane} retained report must be one mode-0600 regular file"
                        ));
                    }
                    let contents = fs::read_to_string(&report).unwrap_or_default();
                    let mut observed = BTreeMap::new();
                    for line in contents.lines() {
                        *observed.entry(line).or_insert(0usize) += 1;
                    }
                    for case in COMMON_CASES.iter().chain(lane_cases.iter()) {
                        let row = format!("{case}\tOK");
                        if observed.remove(row.as_str()) != Some(1) {
                            failures.push(format!(
                                "{lane} report must retain exactly one {row:?} result"
                            ));
                        }
                    }
                    if !observed.is_empty() {
                        failures.push(format!(
                            "{lane} report contains duplicate or uncontracted rows: {observed:?}"
                        ));
                    }
                }
                Err(error) => failures.push(format!(
                    "{lane} did not retain its fixture/status/ledger report: {error}"
                )),
            }
        }
    }

    assert!(
        failures.is_empty(),
        "Task 4 receipt self-test contract failures:\n{}",
        failures.join("\n")
    );
}

#[test]
fn linux_permission_denial_classifier_accepts_eacces_and_eperm_only() {
    let status = Command::new("sh")
        .args([
            "-c",
            ". scripts/lib.sh; \
             printf '%s\n' 'open failed: Permission denied' | is_linux_permission_denial && \
             printf '%s\n' 'BPF_MAP_CREATE failed: Operation not permitted' | is_linux_permission_denial && \
             ! printf '%s\n' 'BPF_MAP_CREATE failed: Invalid argument' | is_linux_permission_denial",
        ])
        .status()
        .expect("exercise the Linux permission-denial classifier");
    assert!(
        status.success(),
        "the denial classifier rejected its contract"
    );
}

/// `scripts/attach-pod.sh` runs `p11scope profile --cgroup` against a pod the
/// operator names, so every name it accepts reaches a kubectl JSONPath filter
/// and a cgroup search. Its refusals are the contract, and they must hold with
/// no cluster, no sudo and no privileges.
#[test]
fn attach_pod_refuses_bad_arguments() {
    let output = Command::new("sh")
        .args(["scripts/attach-pod.sh", "--self-test"])
        .output()
        .expect("run attach-pod self-test");
    assert!(
        output.status.success(),
        "attach-pod self-test failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("attach-pod argument self-test: OK"));

    let script = read("scripts/attach-pod.sh");
    // The rewritten script attaches by cgroup and copies nothing: no provider
    // directory leaves the pod, and no manifest is rewritten into its mount view.
    assert!(
        script.contains("profile --cgroup"),
        "attach-pod must attach by cgroup"
    );
    for gone in [
        "rewrite_container_manifest",
        "provider-safe",
        "--trusted-workload",
    ] {
        assert!(!script.contains(gone), "attach-pod still references {gone}");
    }
}

/// F1 (Sol-full): `scripts/attach-pod.sh` must resolve the pod cgroup through
/// the shared kubelet-anchored resolver, never first-match-anywhere. A foreign
/// subtree with a colliding scope name is created FIRST so an unanchored
/// traversal meets it first (the hijack shape); the wrapper must still select
/// exactly the UID-bound kubelet pod cgroup, report the decoy, and refuse
/// ambiguity and absence loudly. The healthy twin (no decoy) proves the
/// harness and the normal path. Driven end to end with stub kubectl/timeout/
/// sudo/observer against a fabricated `P11SCOPE_CGROUP_ROOT`; a stub `find`
/// remaps the legacy hardcoded `/sys/fs/cgroup` lookup onto the fixture so a
/// first-match-anywhere regression fails by selecting the foreign scope.
/// Needs no cluster, no sudo and no privileges; the script refuses root
/// callers, so there is no drivable positive as root.
#[test]
fn attach_pod_selects_only_the_validated_pod_cgroup() {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("attach-pod scope selection needs a non-root caller (the script refuses root)");
        return;
    }
    const CID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const UID: &str = "0123abcd-4567-89ef-0123-456789abcdef";
    const OTHER_UID: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    let work = tempfile::tempdir().expect("create attach-pod scope fixture");
    let stub = work.path().join("stub");
    let cg = work.path().join("cg");
    let argv_path = work.path().join("argv");
    fs::create_dir(&stub).expect("create stub bin directory");
    let scope_name = format!("cri-containerd-{CID}.scope");
    // The foreign subtree is created first so an unanchored traversal meets it
    // first, exactly the hijack shape.
    let foreign_scope = cg.join("aaa-foreign.slice").join(&scope_name);
    let real_pod = cg
        .join("kubepods.slice")
        .join(format!("kubepods-pod{}.slice", UID.replace('-', "_")));
    fs::create_dir_all(&foreign_scope).expect("create foreign decoy scope");
    fs::create_dir_all(real_pod.join(&scope_name)).expect("create real pod scope");
    fs::write(cg.join("cgroup.controllers"), "").expect("write cgroup v2 sentinel");

    let real_find = String::from_utf8(
        Command::new("sh")
            .args(["-c", "command -v find"])
            .output()
            .expect("locate the real find")
            .stdout,
    )
    .expect("real find path is UTF-8");
    let real_find = real_find.trim().to_string();
    assert!(
        !real_find.is_empty() && !real_find.contains([' ', '\'', '\n']),
        "unsafe real find path: {real_find:?}"
    );
    let write_stub = |name: &str, body: &str| {
        write_executable_stub_via_waited_child(
            &stub.join(name),
            format!("#!/bin/sh\n{body}").as_bytes(),
            0o700,
        );
    };
    write_stub(
        "timeout",
        r#"while [ $# -gt 0 ]; do
    case $1 in
        --signal=*|--kill-after=*) shift ;;
        --signal|--kill-after) shift 2 ;;
        -*) shift ;;
        *) break ;;
    esac
done
shift
exec "$@"
"#,
    );
    write_stub(
        "sudo",
        r#"[ "${1-}" = "-n" ] && shift
exec "$@"
"#,
    );
    // The legacy lookup hardcodes /sys/fs/cgroup; remap it onto the fixture so
    // a first-match-anywhere regression selects the foreign scope instead of
    // failing on absence. The resolver passes $CGROUP_ROOT (never the literal
    // /sys/fs/cgroup), so this stub passes its calls through untouched.
    write_stub(
        "find",
        &format!(
            r#"if [ "${{1-}}" = /sys/fs/cgroup ]; then shift; exec {real_find} "$P11SCOPE_CGROUP_ROOT" "$@"; fi
exec {real_find} "$@"
"#
        ),
    );
    write_stub(
        "kubectl",
        r#"case " $* " in
    *"containerStatuses[0].name"*) printf '%s' "good-name" ;;
    *"metadata.uid"*) printf '%s' "$FETCH_UID" ;;
    *"containerID"*) printf '%s' "containerd://$FETCH_CID" ;;
esac
"#,
    );
    write_stub(
        "observer",
        r#"printf '%s\n' "$@" > "$OBSERVER_ARGV"
exit 0
"#,
    );
    let stub_path = format!(
        "{}:{}",
        stub.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let run = |fetch_uid: &str| {
        let _ = fs::remove_file(&argv_path);
        Command::new("sh")
            .args([
                "scripts/attach-pod.sh",
                "--pod",
                "good",
                "--namespace",
                "default",
                "--",
                "--mode",
                "metrics",
            ])
            .env("PATH", &stub_path)
            .env("P11SCOPE_OBSERVER", stub.join("observer"))
            .env("P11SCOPE_CGROUP_ROOT", &cg)
            .env("FETCH_UID", fetch_uid)
            .env("FETCH_CID", CID)
            .env("OBSERVER_ARGV", &argv_path)
            .output()
            .expect("run attach-pod.sh")
    };
    let selected_cgroup = || {
        let argv = fs::read_to_string(&argv_path).expect("observer must record its argv");
        let argv: Vec<&str> = argv.lines().collect();
        let position = argv
            .iter()
            .position(|line| *line == "--cgroup")
            .expect("observer argv has no --cgroup");
        argv.get(position + 1).expect("--cgroup value").to_string()
    };
    let log_of = |output: &std::process::Output| {
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    };

    // Hijack refused: the foreign decoy is reported and ignored, and the
    // wrapper selects exactly the UID-bound kubelet pod cgroup.
    let hijacked = run(UID);
    let log = log_of(&hijacked);
    assert!(
        hijacked.status.success(),
        "a foreign decoy must not block the real pod: {log}"
    );
    let selected = selected_cgroup();
    assert!(
        !selected.contains("aaa-foreign"),
        "the foreign scope hijacked the observation: {selected}"
    );
    assert_eq!(
        selected,
        real_pod.display().to_string(),
        "the wrapper must select the validated pod cgroup"
    );
    assert!(
        log.contains("ignored 1 match"),
        "the foreign decoy was not reported: {log}"
    );

    // Healthy twin: with no decoy the same single match is selected.
    fs::remove_dir_all(cg.join("aaa-foreign.slice")).expect("remove the foreign decoy");
    let healthy = run(UID);
    let log = log_of(&healthy);
    assert!(
        healthy.status.success(),
        "the single valid match must be selected: {log}"
    );
    assert_eq!(
        selected_cgroup(),
        real_pod.display().to_string(),
        "the healthy twin must select the same pod cgroup"
    );

    // Ambiguity refused: the requested UID itself matching two valid kubelet
    // pod cgroups is never guessed.
    let ambiguous_pod = cg
        .join("kubelet.slice/kubelet-kubepods.slice")
        .join(format!(
            "kubelet-kubepods-pod{}.slice",
            UID.replace('-', "_")
        ));
    fs::create_dir_all(ambiguous_pod.join(&scope_name)).expect("create the ambiguous pod");
    let ambiguous = run(UID);
    let log = log_of(&ambiguous);
    assert_eq!(
        ambiguous.status.code(),
        Some(1),
        "an ambiguous container id must be refused: {log}"
    );
    assert!(
        log.contains("refusing"),
        "the ambiguous match was not refused loudly: {log}"
    );

    // Absence refused: the same container id under pods carrying other UIDs is
    // not the requested pod.
    let missing = run(OTHER_UID);
    let log = log_of(&missing);
    assert_eq!(
        missing.status.code(),
        Some(1),
        "a uid mismatch must be refused: {log}"
    );
    assert!(
        log.contains("could not locate the pod cgroup"),
        "the uid mismatch was not refused as absent: {log}"
    );
}

#[test]
fn immutable_policy_maps() {
    const BPF_F_RDONLY_PROG: u32 = 1 << 7;
    const FLAGS: usize = 4;
    let definitions = embedded_map_definitions();

    for name in [
        "CONFIG",
        "PID_FILTER",
        "DESCRIPTORS",
        "ASYNC_FUNCTIONS",
        "MECH_SHAPE",
    ] {
        assert_eq!(definitions[name][FLAGS], BPF_F_RDONLY_PROG, "{name}");
    }
    assert!(
        !definitions.contains_key("SLOT_SEMANTICS"),
        "the static slot policy must be selected by attach cookie"
    );
    assert_eq!(definitions["CGROUP_FILTER"][FLAGS], 0);
    assert_eq!(definitions["TAIL_CALLS"][FLAGS], 0);
    if cfg!(feature = "unsafe-unvalidated-metadata") {
        // docs/privacy/allowlist-v1.md: the policy-boolean lookup is
        // "Unsafe diagnostic only", so the diagnostic object carries
        // ATTR_BOOL_BITS — still immutable like every other policy map.
        assert!(
            definitions.contains_key("ATTR_BOOL_BITS"),
            "diagnostic object misses unsafe-only map ATTR_BOOL_BITS"
        );
        assert_eq!(
            definitions["ATTR_BOOL_BITS"][FLAGS], BPF_F_RDONLY_PROG,
            "ATTR_BOOL_BITS"
        );
    } else {
        assert!(!definitions.contains_key("ATTR_BOOL_BITS"));
    }
    for name in [
        "STATS",
        "START",
        "RV_COUNTS",
        "EVENTS",
        "EVIDENCE",
        "DISCOVERY",
        "DISCOVERY_STATE",
        "COUNTERS",
        "PAUSE_PIDS",
    ] {
        assert_eq!(definitions[name][FLAGS], 0, "dynamic map {name}");
    }
}

/// In-place count-only downgrade (A′): the Detailed/journal object
/// carries a per-slot `SLOT_COUNT_ONLY` switch the entry/return
/// programs read. It is a plain `Array<u32>` over the slot universe,
/// flags 0, never frozen: userspace flips 0->1 while the slot's link
/// is live instead of detaching and reattaching.
#[test]
fn slot_count_only_switch_is_a_never_frozen_u32_array() {
    const BPF_MAP_TYPE_ARRAY: u32 = 2;
    const ENTRIES: usize = 3;
    const FLAGS: usize = 4;
    let definitions = embedded_map_definitions();
    let wide = cfg!(feature = "wide-detailed-2112");
    let switch = definitions
        .get("SLOT_COUNT_ONLY")
        .expect("the Detailed/journal object carries SLOT_COUNT_ONLY");
    assert_eq!(switch[0], BPF_MAP_TYPE_ARRAY, "map type");
    assert_eq!(switch[1], 4, "key size");
    assert_eq!(switch[2], 4, "value size");
    assert_eq!(
        switch[ENTRIES],
        if wide { 2_112 } else { 512 },
        "one cell per slot"
    );
    assert_eq!(switch[FLAGS], 0, "never frozen");
}

/// Independent marker expectation from the switch requests and the build
/// inputs, never from the build's own output.
fn artifact_expected_marker_enabled() -> bool {
    fn small_requested() -> bool {
        option_env!("P11SCOPE_SMALL_RING").is_some_and(|value| value == "1" || value == "true")
            || option_env!("P11SCOPE_SMALL_STATE_MAPS")
                .is_some_and(|value| value == "1" || value == "true")
            || option_env!("P11SCOPE_SMALL_DISCOVERY_RING")
                .is_some_and(|value| value == "1" || value == "true")
    }
    let journal_selected = match option_env!("P11SCOPE_JOURNAL") {
        None => {
            !cfg!(feature = "unsafe-unvalidated-metadata")
                && !small_requested()
                && option_env!("P11SCOPE_JOURNAL_PROOF") != Some("1")
                && option_env!("P11SCOPE_IMAGE_BANK_PROOF") != Some("1")
                && option_env!("P11SCOPE_COUNTER_ARTIFACTS") != Some("1")
        }
        Some("1") => true,
        Some("0") => false,
        Some(other) => panic!("malformed P11SCOPE_JOURNAL request {other:?}"),
    };
    match option_env!("P11SCOPE_BIRTH_MARKER") {
        None => journal_selected,
        Some("1") => true,
        Some("0") => false,
        Some(other) => panic!("malformed P11SCOPE_BIRTH_MARKER request {other:?}"),
    }
}

/// Frozen-variant selection for gate-1 Detailed objects: the positive
/// variant plus the two negative controls (the gate-0 counterpart that
/// differs by the six gate maps, and the other gate geometry that
/// differs by capacity). `None` means no frozen inventory compares the
/// shape, which fails the test loudly instead of skipping it: gate-1
/// diagnostic builds have no frozen variant.
fn gate_frozen_variant(
    wide: bool,
    unsafe_build: bool,
) -> Option<(&'static str, &'static str, &'static str)> {
    match (wide, unsafe_build) {
        (false, false) => Some(("default-gate", "default", "wide-gate")),
        (true, false) => Some(("wide-gate", "wide", "default-gate")),
        (_, true) => None,
    }
}

#[test]
fn gate_frozen_variant_covers_safe_shapes_only() {
    assert_eq!(
        gate_frozen_variant(false, false),
        Some(("default-gate", "default", "wide-gate"))
    );
    assert_eq!(
        gate_frozen_variant(true, false),
        Some(("wide-gate", "wide", "default-gate"))
    );
    assert_eq!(gate_frozen_variant(false, true), None);
    assert_eq!(gate_frozen_variant(true, true), None);
}

/// The frozen inventory in `scripts/check-bpf-map-defs.py` is what the G3
/// privacy lane, the induced-gaps lane, and the Lane 14 receipt compare a built
/// object against, so it must match the object this crate embeds — `--self-test`
/// only ever checked the freeze against itself. Under
/// `unsafe-unvalidated-metadata` the embedded object is the diagnostic one.
#[test]
fn frozen_policy_inventory_matches_embedded_object() {
    if cfg!(feature = "unsafe-unvalidated-metadata") {
        let parsed = aya_obj::Object::parse(p11scope::EBPF_OBJECT)
            .expect("parse the embedded diagnostic object");
        let btf = parsed.btf.expect("diagnostic global helpers require BTF");
        assert!(
            parsed.btf_ext.is_some(),
            "diagnostic function info is missing"
        );
        for helper in [
            "p11_decode_params",
            "p11_walk_template",
            "p11_walk_template_types",
        ] {
            btf.id_by_type_name_kind(helper, aya_obj::btf::BtfKind::Func)
                .unwrap_or_else(|error| {
                    panic!("missing diagnostic BTF function {helper}: {error}")
                });
        }
    }
    let directory = tempfile::tempdir().expect("temporary inventory directory");
    let object = directory.path().join("p11scope-ebpf");
    fs::write(&object, p11scope::EBPF_OBJECT).expect("write embedded eBPF object");
    let wide = cfg!(feature = "wide-detailed-2112");
    let unsafe_build = cfg!(feature = "unsafe-unvalidated-metadata");
    let marker = artifact_expected_marker_enabled();
    // The loader-gate selection is read from the embedded object
    // itself (the bank-B map is present only in gate builds), never
    // from ambient build environment.
    let parsed = aya_obj::Object::parse(p11scope::EBPF_OBJECT)
        .expect("parse embedded object for gate selection");
    let gate = parsed.maps.contains_key("TASK_COOKIE_B");
    if !gate {
        // Gate-0 objects carry no global-data maps; the checker admits
        // the bank zero key only because gate objects need it.
        let data_maps: Vec<&str> = parsed
            .maps
            .keys()
            .map(String::as_str)
            .filter(|name| {
                name.starts_with(".rodata") || name.starts_with(".data") || name.starts_with(".bss")
            })
            .collect();
        assert!(
            data_maps.is_empty(),
            "gate-0 object carries global-data maps: {data_maps:?}"
        );
    }
    if marker && unsafe_build && !gate {
        eprintln!(
            "explicit-marker test shape on a journalless unsafe build; no frozen variant covers it"
        );
        return;
    }
    let (variant, other_metadata, other_capacity) = if gate {
        gate_frozen_variant(wide, unsafe_build)
            .unwrap_or_else(|| panic!("gate-1 diagnostic build has no frozen inventory variant"))
    } else {
        match (wide, unsafe_build) {
            (false, false) if marker => ("default", "diagnostic", "wide-default"),
            (false, false) => ("default-no-marker", "default", "wide-default"),
            (false, true) => ("diagnostic", "default", "wide-diagnostic"),
            (true, false) if marker => ("wide", "wide-default", "default"),
            (true, false) => ("wide-default", "wide", "default"),
            (true, true) => ("wide-diagnostic", "wide-default", "diagnostic"),
        }
    };
    // Stage A plus image continuity: four additional private maps, one
    // pre-mm hook and one same-object task iterator. H7 slice B adds the
    // three subordinate-custody maps (OBJECT_START, OBJECT_DESCRIPTORS,
    // OBJECT_ZERO) with no new programs. Selected detailed adds the
    // three SELECTED_* maps and the bootstrap/cgroup-migrate programs.
    // The birth-marker control map and the PID-scope start-time witness
    // (PID_START_TICK) add two maps without a new program in carriable
    // builds; journalless builds omit them, and the unsafe
    // decoder maps add two more maps with five extra programs.
    // The 7.3+ exec-release and 6/7-argument copy_vma variants add one
    // program each; one of each pair loads. The loader gate adds six
    // maps (bank B, select word, gate rows/control/ack) with no new
    // program; the bank zero key rides .rodata, outside the map count.
    // The ring cross-check adds the PRODUCED submitted-counter map to
    // every object, so every count below is one above its pre-ringcheck
    // value; the gate count also repairs its birth off-by-one (the
    // comment always said default plus five, the tuple said 48). The
    // in-place downgrade adds the SLOT_COUNT_ONLY switch map to every
    // Detailed/journal object, so every count below is one above its
    // pre-switch value. v081 nesting suppression adds SLOT_OBJECT and
    // NEST to every Detailed/journal object, so every count below is
    // two above its pre-nesting value. The internal-counts map adds
    // INTERNAL on top, one more above the nesting value.
    let (maps, programs) = if gate {
        (55, 22)
    } else if unsafe_build {
        (49, 27)
    } else if wide {
        if marker { (49, 22) } else { (47, 22) }
    } else if marker {
        (49, 22)
    } else {
        (47, 22)
    };
    let report = run_ok(
        "python3",
        &[
            "-I",
            "scripts/check-bpf-map-defs.py",
            "--inventory",
            variant,
            object.to_str().unwrap(),
        ],
    );
    // Printed, not just carried in the assert message: the hosted step runs with
    // --nocapture so this line is the wave's exit evidence in the job log.
    println!("{report}");
    assert!(
        report.contains(&format!(
            "inventory {variant}: maps={maps} programs={programs} OK"
        )),
        "{report}"
    );
    // The count line alone would still print if `--inventory` stopped validating.
    // Both the metadata shape and the capacity profile must reject this object.
    for other in [other_metadata, other_capacity] {
        let control = Command::new("python3")
            .args([
                "-I",
                "scripts/check-bpf-map-defs.py",
                "--inventory",
                other,
                object.to_str().unwrap(),
            ])
            .output()
            .expect("run the inventory negative control");
        let reason = String::from_utf8_lossy(&control.stderr);
        assert!(
            !control.status.success() && reason.contains(&format!("{other} map inventory differs")),
            "the {other} freeze must reject the {variant} object BY COMPARING IT: any other \
             non-zero exit (an unknown variant, a missing file) would satisfy a bare status \
             check while nothing was compared. stderr was: {reason}"
        );
    }
}

/// The Detailed programs gate every capture access on the STOP_GATE
/// admission discipline: a STOP_GATE relocation, a compare-exchange read
/// before the first capture-map or native-helper access, and a balancing
/// decrement on every exit path. The static entry/return programs and the
/// discovery, lifecycle and native fork programs enter through the gate;
/// the template continuation and the interface-list worker carry admission
/// across their tail calls instead of re-checking. Under
/// `unsafe-unvalidated-metadata` the embedded object is the diagnostic one.
#[test]
fn static_detailed_programs_honor_the_stop_gate() {
    let directory = tempfile::tempdir().expect("temporary stop-gate object");
    let object = directory.path().join("p11scope-ebpf");
    fs::write(&object, p11scope::EBPF_OBJECT).expect("write embedded eBPF object");
    let variant = if cfg!(feature = "unsafe-unvalidated-metadata") {
        "unsafe"
    } else {
        "default"
    };
    let output = Command::new("python3")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["-I", "tests/python/test_stop_gate_object.py", "--object"])
        .arg(&object)
        .args(["--variant", variant])
        .output()
        .expect("execute stop-gate object contracts");
    assert!(
        output.status.success(),
        "stop-gate contracts: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
