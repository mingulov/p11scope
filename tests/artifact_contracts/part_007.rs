
#[test]
fn release_runs_every_python3_in_isolated_mode() {
    // Shadow finding 6's independent carrier: the pinned interpreter was
    // launched without isolated mode, so an external `sitecustomize` or a
    // shadowed module on PYTHONPATH executed inside both capture approval and
    // the inline finalizer. The seal drops those variables; `-I` also refuses
    // them for any invocation that ever runs outside it, and drops the user
    // site directory and the script directory from sys.path as well.
    let release = read("scripts/build-release.sh");
    assert!(
        release.contains("    python3 -I scripts/lane-build-release-oracle-1.py \"$REPORT\""),
        "the --self-test model runner is not isolated"
    );
    let sites: Vec<&str> = release
        .match_indices("T4_TOOL_python3")
        .map(|(at, _)| &release[at..])
        .collect();
    // Eleven since the official journal object gained its map-policy check.
    assert_eq!(
        sites.len(),
        11,
        "the pinned-interpreter call sites moved; re-check each one for -I"
    );
    for site in sites {
        let rest = site
            .strip_prefix("T4_TOOL_python3")
            .and_then(|rest| rest.strip_prefix('"').or(Some(rest)))
            .unwrap();
        assert!(
            rest.starts_with(" -I "),
            "an unisolated pinned python3 invocation: {:?}",
            &site[..site.len().min(90)]
        );
    }
    // The framed checker record names the argv it actually ran.
    assert!(
        release.contains("t4_checker_argv=\"$T4_TOOL_python3 -I scripts/check-capture-evidence.py"),
        "the framed checker argv does not match the isolated invocation"
    );

    // Production mutation caught: removing `-I` from
    // `scripts/verify-attach-e2e.sh:16` must fail this contract. Strip shell
    // comments before checking so documentation does not count as a command;
    // `command -v python3` is a lookup, not an interpreter invocation.
    for path in [
        "scripts/lib.sh",
        "scripts/verify-canaries.sh",
        "scripts/verify-attach-e2e.sh",
        "scripts/verify-discover-containers.sh",
    ] {
        let source = read(path);
        assert_python3_isolated(path, &source).unwrap();
        if path == "scripts/verify-discover-containers.sh" {
            assert_lane14_selected_python_isolated(&source).unwrap();
            for invocation in [
                "\"$LANE14_PYTHON\" -I scripts/prepared-dependency-evidence.py capture \\",
                "\"$LANE14_PYTHON\" -I scripts/prepared-dependency-evidence.py recheck \\",
            ] {
                assert!(
                    source.contains(invocation),
                    "selected Lane 14 Python call is not isolated"
                );
                let unisolated = source.replacen(invocation, &invocation.replace(" -I", ""), 1);
                assert!(
                    assert_lane14_selected_python_isolated(&unisolated).is_err(),
                    "removing isolation from either selected Lane 14 call must fail"
                );
            }
        }
    }
    assert_python3_isolated("lookup", "command -v python3").unwrap();
    assert_python3_isolated("lookup", "LANE14_PYTHON=$(command -v python3) || exit 77").unwrap();
    assert!(
        assert_python3_isolated("compound", "command -v python3; python3 script.py").is_err(),
        "a lookup must not exempt an unisolated execution on the same line"
    );
}

#[test]
fn release_root_with_a_real_tab_is_refused_before_creation() {
    let repo = task7_pristine_driver_repo();
    let campaign = task7_campaign();
    let home = tempfile::tempdir().expect("create release preflight home");
    let bin = task7_tripwire_bin(&campaign.path().join("tripwire.log"));
    let root = campaign.path().join("evidence\troot");
    let output = task7_run_preflight(&repo, Some(home.path()), &bin, &root, &[]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(77),
        "a real tab in the root path must refuse with 77: stderr={stderr:?}"
    );
    assert!(!root.exists(), "the tabbed root was created before refusal");
}

#[test]
fn release_refuses_a_forged_seal_marker() {
    // A caller who merely exports the marker must not skip the seal: the
    // exact-name-set self-check refuses the extra variables it inherited.
    let repo = task7_pristine_driver_repo();
    let campaign = task7_campaign();
    let home = tempfile::tempdir().expect("create forged-marker home");
    let root = campaign.path().join("evidence");
    let mut command = Command::new("/bin/sh");
    command
        .arg(repo.path().join("scripts/build-release.sh"))
        .arg(&root)
        .env("HOME", home.path())
        .env("P11SCOPE_RECEIPT_SEALED", "1");
    for name in TASK7_BUILD_INPUT_VARIABLES {
        command.env_remove(name);
    }
    let output = command
        .output()
        .expect("run the driver with a forged marker");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(77),
        "a forged seal marker must refuse: stderr={stderr:?}"
    );
    assert!(
        stderr.contains("unsealed or forged"),
        "the refusal must name the forged seal: stderr={stderr:?}"
    );
    assert!(
        !root.exists(),
        "the forged marker created an evidence root before refusing"
    );

    // The forgery that matters: a caller who reproduces the seal's shape --
    // a private 0700 directory holding exactly the inventory as symlinks,
    // PATH pointing at it, all four markers set -- but keeps one variable of
    // its own. Only the exact-name-set check separates that from the real
    // seal, and it must refuse before any root exists.
    let forged_bin = campaign.path().join("forged-bin");
    fs::create_dir(&forged_bin).expect("create the forged sealed bin");
    fs::set_permissions(&forged_bin, fs::Permissions::from_mode(0o700)).unwrap();
    for tool in task11_expected_values("tool_inventory") {
        let resolved = Command::new("/bin/sh")
            .arg("-c")
            .arg(format!("command -v {tool}"))
            .output()
            .expect("resolve an inventory tool");
        assert!(
            resolved.status.success(),
            "inventory member {tool} is absent from this host's PATH"
        );
        std::os::unix::fs::symlink(
            String::from_utf8_lossy(&resolved.stdout).trim(),
            forged_bin.join(tool),
        )
        .expect("link the forged sealed bin");
    }
    let forged_root = campaign.path().join("forged-evidence");
    let forged = Command::new("/bin/sh")
        .env_clear()
        .arg(repo.path().join("scripts/build-release.sh"))
        .arg(&forged_root)
        .env("PATH", &forged_bin)
        .env("HOME", home.path())
        .env("TMPDIR", campaign.path())
        .env("LC_ALL", "C")
        .env("P11SCOPE_RECEIPT_SEALED", "1")
        .env("P11SCOPE_RECEIPT_SEALED_BIN", &forged_bin)
        .env("P11SCOPE_RECEIPT_CALLER_PATH", "/forged")
        .env("P11SCOPE_RECEIPT_CALLER_ARGV0", "forged")
        .env("PYTHONPATH", "/task11/forged-python")
        .output()
        .expect("run the driver with a reproduced seal plus one extra variable");
    let forged_stderr = String::from_utf8_lossy(&forged.stderr);
    assert_eq!(
        forged.status.code(),
        Some(77),
        "one variable outside the allowlist must refuse: stderr={forged_stderr:?}"
    );
    assert!(
        forged_stderr.contains("unsealed or forged"),
        "the refusal must name the forged seal: stderr={forged_stderr:?}"
    );
    assert!(
        !forged_root.exists(),
        "the forged seal created an evidence root before refusing"
    );
}

#[test]
fn release_pins_its_reached_command_inventory_and_sealed_environment() {
    let release = read("scripts/build-release.sh");
    let expected_inventory = task11_expected_values("tool_inventory");
    let expected_environment = task11_expected_values("sealed_environment");

    let inventory: Vec<&str> = between(&release, "\nRECEIPT_TOOL_INVENTORY='", "'")
        .split_whitespace()
        .collect();
    assert_eq!(
        inventory, expected_inventory,
        "the driver's reached-command inventory drifted from the contract"
    );
    let mut ordered = expected_inventory.clone();
    ordered.sort_unstable();
    assert_eq!(
        ordered, expected_inventory,
        "the inventory must stay in LC_ALL=C order: the seal compares it to `ls -A1` directly"
    );
    assert_eq!(
        between(&release, "\nRECEIPT_SEALED_ENVIRONMENT='", "'")
            .lines()
            .collect::<Vec<_>>(),
        expected_environment,
        "the driver's sealed-environment allowlist drifted from the contract"
    );

    // The seal is built in the unsealed parent, before any root, lock, git,
    // tool, or cargo-config decision -- and after the ten explicit refusals,
    // which stay recognisable named signals rather than becoming a silent drop.
    let bootstrap = between(&release, "\nreceipt_seal_and_reexec() {", "\n}\n");
    let refusal = bootstrap
        .find("echo \"refusing inherited $t4_var\" >&2; exit 77;")
        .expect("the bootstrap refuses each inherited build input by name");
    let reexec = bootstrap
        .find("exec \"$t4_seal_env\" -i")
        .expect("the bootstrap re-execs under an emptied environment");
    assert!(
        refusal < reexec,
        "the inherited-build-input refusals must precede the re-exec"
    );
    let seal = release
        .find("receipt_seal_and_reexec \"$1\"")
        .expect("the driver seals its environment before the receipt chain");
    for later in [
        "\n    receipt_prepare_root \"$1\"",
        "RECEIPT_HEAD=$(git rev-parse HEAD)",
        "RECEIPT_CONFIGS=$(receipt_cargo_config_scan)",
        "\"$T4_TOOL_sudo\" -n true",
    ] {
        assert!(
            seal < release
                .find(later)
                .unwrap_or_else(|| panic!("missing {later}")),
            "the seal must precede {later}"
        );
    }

    // The ledger covers every inventory member, not the nine-name floor.
    assert!(
        release.contains("for t4_tool in $RECEIPT_TOOL_INVENTORY; do"),
        "the tool ledger still walks a hand-maintained name list"
    );
    assert!(
        release.contains("PATH=\"$P11SCOPE_RECEIPT_CALLER_PATH\" command -v"),
        "the ledger never re-resolves the caller's PATH, so a divergence cannot refuse"
    );
    // The nightly closure is rechecked at finalization, so it lives in the
    // ledger the finalizer compares, not in a one-shot preflight block.
    let ledger = between(&release, "\nreceipt_tool_ledger() {", "\n}\n");
    assert!(
        ledger.contains("receipt_nightly_closure || return 1"),
        "the rechecked tool ledger does not bind the nightly closure"
    );
    let ledger = between(&release, "\nreceipt_nightly_closure() {", "\n}\n");
    for row in [
        "toolchain_nightly_cargo",
        "toolchain_nightly_rustc",
        "toolchain_nightly_sysroot",
        "toolchain_nightly_rust_src",
        "toolchain_bpf_linker",
    ] {
        assert!(
            ledger.contains(row),
            "the rechecked tool ledger omits {row}"
        );
    }
    assert!(
        ledger.contains("nightly-2026-05-20"),
        "the ledger does not name the pinned nightly toolchain"
    );
    assert!(
        ledger.contains("receipt_tree_digest \"$t4_src\""),
        "the rust-src closure does not use the typed tree digest"
    );
    assert!(
        ledger.contains("librustc_driver*.so"),
        "the sysroot closure does not require the top-level compiler driver"
    );

    // Complete every fallible cleanup before publishing a successful receipt.
    let finalize = between(
        &release,
        "\nreceipt_finalize() {",
        "\nreceipt_receipt_run() {",
    );
    let status = finalize
        .find("\"$T4_TOOL_mv\" -T -- \"$t4_pending\" \"$RECEIPT_ROOT/status\"")
        .expect("finalization atomically publishes the synchronized status");
    let removal = finalize
        .find("\"$T4_TOOL_rm\" -rf \"$P11SCOPE_RECEIPT_SEALED_BIN\"")
        .expect("finalization removes the sealed bin directory");
    let sync = finalize
        .find("\"$T4_TOOL_sync\" -f \"$t4_pending\"")
        .expect("finalization synchronizes staged status before publication");
    assert!(
        sync < removal && removal < status,
        "status publication must follow synchronization and sealed tool cleanup"
    );
}

#[test]
fn container_provider_streams_are_byte_capped() {
    // A hostile image controls how many bytes the copy step reads. Under the
    // cap succeeds; reaching the cap and an empty stream both refuse, so a
    // truncated archive can never become an attach plan.
    let status = Command::new("sh")
        .args([
            "-c",
            ". scripts/lib.sh; \
             out=$(mktemp) || exit 1; \
             MAX_CONTAINER_TAR_BYTES=64; \
             capped_container_tar \"$out\" printf 'small' 2>/dev/null && \
             ! capped_container_tar \"$out\" sh -c 'head -c 4096 /dev/zero' 2>/dev/null && \
             ! capped_container_tar \"$out\" true 2>/dev/null; \
             result=$?; rm -f \"$out\"; exit $result",
        ])
        .status()
        .expect("exercise the container stream cap");
    assert!(status.success(), "container tar cap rejected its contract");

    // Only the knative lane still copies anything out of a container, because
    // it attaches before the pod exists and the memory scan has nothing to
    // read. Every other container lane discovers by scanning the container's
    // own mapped bytes, so it must not copy a provider at all.
    let path = "scripts/matrix/verify-knative.sh";
    let script = read(path);
    assert!(script.contains("capped_container_tar"), "{path}");
    assert!(!script.contains(". > \"$WORK/provider.tar\""), "{path}");
    for path in [
        "scripts/matrix/verify-docker.sh",
        "scripts/matrix/verify-shared-layer.sh",
        "scripts/matrix/verify-kind-pod.sh",
        "scripts/attach-pod.sh",
    ] {
        let script = read(path);
        for banned in [
            "capped_container_tar",
            "discover_copied_provider",
            "--manifest",
        ] {
            assert!(
                !script.contains(banned),
                "{path} still uses {banned}: the scan reads the container's own memory"
            );
        }
    }
}

#[test]
fn capture_readiness_is_rechecked_after_observer_exit() {
    let output = Command::new("sh")
        .args([
            "-c",
            r#"
set -eu
. scripts/lib.sh
log=$(mktemp)
trap 'rm -f "$log"' EXIT
grep_calls=0
grep() {
    grep_calls=$((grep_calls + 1))
    if [ "$grep_calls" -eq 1 ]; then
        printf '%s\n' 'capture - privacy=aggregate-only' > "$log"
        return 1
    fi
    command grep "$@"
}
kill() { return 1; }
SPID=42
wait_for_capture_ready "$log" aggregate-only metrics
[ "$grep_calls" -eq 2 ]
"#,
        ])
        .output()
        .expect("exercise capture readiness exit race");
    assert!(
        output.status.success(),
        "final readiness recheck failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn capture_readiness_accepts_the_attach_complete_line() {
    // Since cb59e2e the profile/metrics live frame (and its ` - privacy=`
    // marker) is drawn only on a terminal, so an observer logging to a file
    // announces readiness with `capture_ready_line` alone. Lanes without a
    // pty (build-release.sh, verify-attach-e2e.sh) must synchronize on it.
    let ready = Command::new("sh")
        .args([
            "-c",
            r#"
set -eu
. scripts/lib.sh
log=$(mktemp)
trap 'rm -f "$log"' EXIT
printf '%s\n' 'p11scope: discovery: 1 module(s), 68 attach slot(s), scan 8ms, conflicts 0, uncorroborated 0' \
    'p11scope: capturing: 136 probes attached; stop with Ctrl-C' > "$log"
wait_for_capture_ready "$log" aggregate-only metrics
"#,
        ])
        .output()
        .expect("exercise attach-complete readiness");
    assert!(
        ready.status.success(),
        "attach-complete line is not readiness: {}",
        String::from_utf8_lossy(&ready.stderr)
    );
    // Discovery alone is not readiness: an observer that exits before it
    // attaches still fails the barrier.
    let not_ready = Command::new("sh")
        .args([
            "-c",
            r#"
set -eu
. scripts/lib.sh
log=$(mktemp)
trap 'rm -f "$log"' EXIT
printf '%s\n' 'p11scope: discovery: 1 module(s), 68 attach slot(s), scan 8ms, conflicts 0, uncorroborated 0' > "$log"
kill() { return 1; }
SPID=42
wait_for_capture_ready "$log" aggregate-only metrics
"#,
        ])
        .output()
        .expect("exercise discovery-only readiness");
    assert!(
        !not_ready.status.success(),
        "a discovery-only log passed the readiness barrier"
    );
}

#[test]
fn container_manifest_rewrite_refuses_escapes_and_rewrites_paths() {
    // Discovery runs on a host copy of the container's provider directory, so
    // every attach path must be rewritten into the container's mount view --
    // and a path that escapes the copy must never become an attach plan.
    let status = Command::new("sh")
        .args([
            "-c",
            r#"
set -eu
. scripts/lib.sh
root=$(mktemp -d) || exit 1
trap 'rm -rf "$root"' EXIT
mkdir "$root/copy"
: > "$root/copy/provider.so"
: > "$root/copy/dep.so"
: > "$root/escape.so"
manifest() {
    printf '{"schema":"p11scope-manifest/5","module_path":"%s","objects":[{"id":0,"path":"%s"},{"id":1,"path":"%s"}]}\n' \
        "$root/copy/provider.so" "$root/copy/provider.so" "$1" > "$root/in.json"
}
manifest "$root/copy/dep.so"
rewrite_container_manifest "$root/in.json" "$root/out.json" "$root/copy" /proc/42/root/usr/lib
grep -Fq '"module_path": "/proc/42/root/usr/lib/provider.so"' "$root/out.json"
grep -Fq '"path": "/proc/42/root/usr/lib/dep.so"' "$root/out.json"
# set -e ignores a `!`-negated command, so every refusal is an explicit branch.
if grep -Fq "$root/copy" "$root/out.json"; then echo "copy path leaked"; exit 1; fi
manifest "$root/copy/../escape.so"
if rewrite_container_manifest "$root/in.json" "$root/bad.json" "$root/copy" /proc/42/root/usr/lib 2>/dev/null; then echo "escape accepted"; exit 1; fi
printf '{"schema":"p11scope-manifest/3","module_path":"x","objects":[]}\n' > "$root/in.json"
if rewrite_container_manifest "$root/in.json" "$root/bad.json" "$root/copy" /proc/42/root/usr/lib 2>/dev/null; then echo "schema v3 accepted"; exit 1; fi
"#,
        ])
        .status()
        .expect("exercise the container manifest rewrite");
    assert!(
        status.success(),
        "container manifest rewrite broke its contract"
    );
}

#[test]
fn pidfd_signal_is_bound_to_recorded_identity() {
    let output = Command::new("sh")
        .args([
            "-c",
            r#"
set -eu
. scripts/lib.sh
sleep 30 & pinned_pid=$!
trap 'kill -KILL "$pinned_pid" 2>/dev/null || true; wait "$pinned_pid" 2>/dev/null || true' EXIT
pinned_start=$(process_starttime "$pinned_pid")
pinned_sid=$(process_session_id "$pinned_pid")
if signal_verified_process TERM "$pinned_pid" "$((pinned_start + 1))" 2>/dev/null; then
    exit 1
fi
if signal_verified_process TERM "$pinned_pid" "$pinned_start" "$((pinned_sid + 1))" 2>/dev/null; then
    exit 1
fi
kill -0 "$pinned_pid"
signal_verified_process STOP "$pinned_pid" "$pinned_start" "$pinned_sid"
attempt=0
while [ "$attempt" -lt 100 ]; do
    state=$(awk '$1 == "State:" { print $2; exit }' "/proc/$pinned_pid/status")
    [ "$state" = T ] && break
    attempt=$((attempt + 1))
    sleep 0.01
done
[ "$state" = T ]
signal_verified_process CONT "$pinned_pid" "$pinned_start" "$pinned_sid"
signal_verified_process TERM "$pinned_pid" "$pinned_start" "$pinned_sid"
if wait "$pinned_pid"; then exit 1; else status=$?; fi
[ "$status" -eq 143 ]
pinned_pid=
trap - EXIT
"#,
        ])
        .output()
        .expect("exercise pidfd identity signal helper");
    assert!(
        output.status.success(),
        "pidfd helper failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn body_signal_reaches_the_pinned_leader_before_session_inventory() {
    let gate = read("scripts/matrix/verify-knative.sh");
    let signal = between(
        &gate,
        "lane13_signal_body_group() {",
        "\n\nlane13_outer_terminal_failure() {",
    );
    let directory = tempfile::tempdir().expect("temporary body-signal directory");
    let script = directory.path().join("body-signal.sh");
    fs::write(
        &script,
        format!(
            r#"#!/bin/sh
set -eu
LANE13_BODY_PID=41
LANE13_BODY_STARTTIME=42
LANE13_BODY_SID=41
process_matches_session() {{ return 0; }}
process_matches_starttime() {{ return 0; }}
signal_verified_process() {{ printf '%s %s %s %s\n' "$1" "$2" "$3" "$4" >> {signals}; }}
snapshot_user_process_session() {{ return 1; }}
lane13_signal_body_group() {{{signal}
set +e
lane13_signal_body_group TERM
status=$?
set -e
[ "$status" -ne 0 ]
grep -Fqx 'TERM 41 42 41' {signals}
"#,
            signal = signal,
            signals = directory.path().join("signals").display(),
        ),
    )
    .expect("write body-signal regression");
    let output = Command::new("sh")
        .arg(&script)
        .output()
        .expect("exercise body signal before inventory");
    assert!(
        output.status.success(),
        "body leader was not signalled first: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn body_signal_never_authorizes_a_reused_sid_without_its_recorded_leader() {
    let gate = read("scripts/matrix/verify-knative.sh");
    let signal = between(
        &gate,
        "lane13_signal_body_group() {",
        "\n\nlane13_outer_terminal_failure() {",
    );
    let directory = tempfile::tempdir().expect("temporary reused-SID directory");
    let script = directory.path().join("reused-sid.sh");
    fs::write(
        &script,
        format!(
            r#"#!/bin/sh
set -eu
LANE13_BODY_PID=41
LANE13_BODY_STARTTIME=42
LANE13_BODY_SID=41
process_matches_session() {{ return 1; }}
process_matches_starttime() {{ return 1; }}
signal_verified_process() {{ printf '%s %s %s %s\n' "$1" "$2" "$3" "${{4-}}" >> {signals}; }}
snapshot_user_process_session() {{ printf '%s\n' '[{{"pid":999993,"starttime":100,"ppid":1,"pgid":999993,"sid":41,"exe_sha256":"foreign","argv":["foreign"]}}]'; }}
lane13_signal_body_group() {{{signal}
set +e
lane13_signal_body_group TERM
status=$?
set -e
[ "$status" -ne 0 ]
[ ! -e {signals} ]
"#,
            signal = signal,
            signals = directory.path().join("signals").display(),
        ),
    )
    .expect("write reused-SID regression");
    let output = Command::new("sh")
        .arg(&script)
        .output()
        .expect("exercise body SID authorization");
    assert!(
        output.status.success(),
        "body signal authorized a reused SID: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn subset_oracle_requires_independent_calls_and_clean_capture() {
    run_ok(
        "python3",
        &[
            "-I",
            "tests/python/test_subset_oracle.py",
            "SubsetOracleTests",
        ],
    );
}

#[test]
fn loss_share_measure_oracle_pins_trace_burst_capacity_and_window() {
    run_ok(
        "python3",
        &[
            "-I",
            "tests/python/test_loss_share_measure.py",
            "-v",
            "TraceStreamTests",
            "BurstParseTests",
            "EventPathTests",
            "RingBytesTests",
            "TraceMatchTests",
            "WindowValidityTests",
            "LoadavgTests",
            "SchedulingEvidenceCheckTests",
            "LossAttributionTests",
            "CancelProbeTests",
        ],
    );
}

#[test]
fn audit_oracle_regressions_pin_owned_coverage_and_phase_timers() {
    run_ok(
        "python3",
        &[
            "-I",
            "tests/python/test_audit_oracle.py",
            "-v",
            "OwnedCoverageTests",
            "PhaseTimerTests",
        ],
    );
}

#[test]
fn native_helper_suite_recorded_launcher_requires_authenticated_generations_and_bounded_cleanup() {
    run_native_python_suite(
        "tests/python/test_root_recorded_launcher.py",
        "RecordedLauncherTests",
    );
}

#[test]
fn owned_process_group_native_cases_preserve_bounded_authenticated_cleanup() {
    let cases = ["OwnedProcessGroupTests"];
    let mut args = vec!["-I", "tests/python/test_owned_process_group.py", "-v"];
    args.extend(cases);
    run_ok("python3", &args);
}

#[test]
fn native_helper_suite_abi_routing_driver_preserves_runtime_ownership_and_failure_evidence() {
    let shell = read("tests/shell/test_abi_routing_driver.sh");
    assert!(
        !shell.contains("test_prepared_abi_driver.py"),
        "the ABI shell lifecycle suite must not embed the prepared ABI Python suite"
    );
    let _native_suite_guard = NATIVE_SUITE_GATE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    // SLACK hang guard for the whole shell suite; the 2 s forced-cleanup
    // grace stays literal.
    let bound = slack_timeout(40);
    let output = run_ok(
        "timeout",
        &[
            "--signal=TERM",
            "--kill-after=2",
            &bound,
            "sh",
            "tests/shell/test_abi_routing_driver.sh",
        ],
    );
    assert!(
        output.lines().any(|line| {
            line == "PASS: abi-routing production-path driver custody and launcher behavior"
        }),
        "the ABI shell lifecycle suite must emit its explicit PASS marker: {output}"
    );
}

#[test]
fn abi_routing_example_prepares_unowned_identity_before_either_attach() {
    let attach = split_sources::read_ordered("src/attach.rs");
    let example = read("examples/abi-routing.rs");
    let wrapper = split_sources::item_inner("src/attach.rs", "fn prepare_qualification_identity");
    assert_abi_routing_identity_contract(wrapper, &attach, &example).unwrap();

    let swallowed = wrapper.replacen(
        "    prepare_identity(ebpf, &Scope::Pid(pid.get()), None, LOADER_GATE_BUILD)\n",
        "    let _ = prepare_identity(ebpf, &Scope::Pid(pid.get()), None, LOADER_GATE_BUILD);\n    Ok(())\n",
        1,
    );
    assert_ne!(wrapper, swallowed, "swallowed-error mutation must apply");
    assert!(
        assert_abi_routing_identity_contract(&swallowed, &attach, &example).is_err(),
        "qualification identity wrapper must return preparation failures"
    );

    let preparation = "    p11scope::attach::prepare_qualification_identity(&mut ebpf, child_pid)\n        .context(\"preparing qualification identity maps\")?;\n";
    let omitted = example.replacen(preparation, "", 1);
    assert_ne!(example, omitted, "omitted-preparation mutation must apply");
    assert!(
        assert_abi_routing_identity_contract(wrapper, &attach, &omitted).is_err(),
        "ABI-routing must prepare identity maps"
    );

    let late = omitted.replacen(
        "    runtime.entry_link = Some((spec.entry, entry_link));\n",
        &format!("    runtime.entry_link = Some((spec.entry, entry_link));\n{preparation}"),
        1,
    );
    assert_ne!(omitted, late, "late-preparation mutation must apply");
    assert!(
        assert_abi_routing_identity_contract(wrapper, &attach, &late).is_err(),
        "ABI-routing identity preparation must precede both attachments"
    );
}

#[test]
fn native_helper_suite_prepared_abi_driver_binds_admission_build_handoff_and_finalization() {
    run_native_python_suite(
        "tests/python/test_prepared_abi_driver.py",
        "PreparedAbiDriverTests",
    );
}

#[test]
fn ia32_lifecycle_native_cases_preserve_owned_launch_and_cleanup() {
    run_ok(
        "python3",
        &[
            "-I",
            "tests/python/test_ia32_lifecycle.py",
            "Ia32LifecycleTests",
        ],
    );
}

#[test]
fn oracle_lifecycle_uses_owned_bounded_cleanup_and_failure_receipts() {
    run_ok(
        "python3",
        &[
            "-I",
            "tests/python/test_oracle_lifecycle.py",
            "OracleLifecycleTests",
        ],
    );
}

#[test]
fn user_process_session_snapshot_only_tolerates_initial_disappearance() {
    run_ok(
        "python3",
        &[
            "-I",
            "tests/python/test_process_session_snapshot.py",
            "ProcessSessionSnapshotTests",
        ],
    );
}

#[test]
fn user_process_session_snapshot_dying_members() {
    run_ok(
        "python3",
        &[
            "-I",
            "tests/python/test_process_session_dying_members.py",
            "DyingMemberSnapshotTests",
        ],
    );
}

#[test]
fn snapshot_omits_a_zombie_member_and_lists_the_live_leader() {
    let output = Command::new("sh")
        .args([
            "-c",
            r#"
set -eu
. scripts/lib.sh
work=$(mktemp -d)
leader=
trap 'if [ -n "$leader" ]; then kill -KILL "$leader" 2>/dev/null || true; fi; rm -rf "$work"' EXIT
launch_user_recorded_process_group "$work/leader.pid" "$work/leader.log" \
    sh -c 'sleep 0.2 & echo $! > "$1/zombie.pid"; exec sleep 30' sh "$work"
leader=$USER_PROCESS_PID
sid=$USER_PROCESS_SID
attempt=0
while [ ! -s "$work/zombie.pid" ]; do
    attempt=$((attempt + 1))
    [ "$attempt" -lt 100 ] || { echo "zombie pid file never appeared" >&2; exit 1; }
    sleep 0.05
done
zombie=$(cat "$work/zombie.pid")
attempt=0
while [ "$(awk '$1 == "State:" { print $2; exit }' "/proc/$zombie/status")" != Z ]; do
    attempt=$((attempt + 1))
    [ "$attempt" -lt 100 ] || { echo "child never became a zombie" >&2; exit 1; }
    sleep 0.05
done
snapshot_user_process_session "$sid" > "$work/members.json"
python3 - "$work/members.json" "$leader" <<'PY'
import json
import sys

members = json.load(open(sys.argv[1], encoding="utf-8"))
assert len(members) == 1, members
assert members[0]["pid"] == int(sys.argv[2])
assert members[0]["argv"] == ["sleep", "30"]
assert set(members[0]) == {"pid", "starttime", "ppid", "pgid", "sid", "exe_sha256", "argv"}
PY
[ "$(awk '$1 == "State:" { print $2; exit }' "/proc/$zombie/status")" = Z ]
kill -KILL "$leader"
wait "$USER_PROCESS_LAUNCH_PID" 2>/dev/null || true
leader=
attempt=0
while [ "$attempt" -lt 100 ]; do
    [ "$(snapshot_user_process_session "$sid")" = "[]" ] && break
    attempt=$((attempt + 1))
    sleep 0.05
done
[ "$(snapshot_user_process_session "$sid")" = "[]" ]
trap - EXIT
rm -rf "$work"
"#,
        ])
        .output()
        .expect("exercise zombie-member snapshot");
    assert!(
        output.status.success(),
        "zombie-member snapshot failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
