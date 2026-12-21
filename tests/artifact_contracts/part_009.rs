
#[test]
fn port_forward_leader_exit_race_does_not_abort_under_nounset() {
    let gate = read("scripts/matrix/verify-knative.sh");
    let terminate = between(&gate, "terminate_port_forward() {", "\ncleanup() {")
        .trim_end()
        .strip_suffix('}')
        .expect("terminate function closing brace");
    let directory = tempfile::tempdir().expect("temporary leader-race directory");
    fs::write(
        directory.path().join("authorized.json"),
        r#"[{"pid":999991,"starttime":10,"ppid":1,"pgid":30,"sid":30,"exe_sha256":"leader","argv":["kubectl"]}]"#,
    )
    .expect("write leader authorization snapshot");
    let script = directory.path().join("leader-race.sh");
    fs::write(
        &script,
        format!(
            r#"#!/bin/sh
set -eu
WORK={work}
PF_LAUNCH_PID=999991
PF_PID=999991
PF_STARTTIME=10
PF_PGID=30
PF_SID=30
PF_GROUP_SNAPSHOT=$WORK/authorized.json
PF_GROUP_SNAPSHOT_AFTER=
matches=0
process_matches_starttime() {{ matches=$((matches + 1)); [ "$matches" -le 2 ]; }}
process_matches_session() {{ return 0; }}
signal_verified_process() {{ printf '%s\n' "$1" >> "$WORK/signals"; }}
snapshot_user_process_session() {{ printf '[]'; }}
wait() {{ return 0; }}
sleep() {{ :; }}
terminate_port_forward() {{{terminate}
}}
terminate_port_forward
: > "$WORK/after"
[ -e "$WORK/after" ]
grep -Fqx TERM "$WORK/signals"
! grep -Fqx KILL "$WORK/signals"
"#,
            work = directory.path().display(),
            terminate = terminate,
        ),
    )
    .expect("write leader-race regression");
    let output = Command::new("sh")
        .arg(&script)
        .output()
        .expect("exercise leader exit race");
    assert!(
        output.status.success(),
        "leader exit triggered nounset abort: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn port_forward_term_during_launch_reaps_the_trap_visible_generation() {
    let gate = read("scripts/matrix/verify-knative.sh");
    let terminate = between(&gate, "terminate_port_forward() {", "\ncleanup() {")
        .trim_end()
        .strip_suffix('}')
        .expect("terminate function closing brace");
    let cleanup = between(&gate, "cleanup() {", "\n. scripts/cleanup-traps.sh")
        .trim_end()
        .strip_suffix('}')
        .expect("cleanup function closing brace");
    let directory = tempfile::tempdir().expect("temporary launch-interrupt directory");
    let gate_script = directory.path().join("gate.sh");
    let check_script = directory.path().join("check.sh");
    let bin = directory.path().join("bin");
    fs::create_dir(&bin).expect("create Python wrapper directory");
    let python_wrapper = bin.join("python3");
    write_executable_stub_via_waited_child(
        &python_wrapper,
        r#"#!/bin/sh
if [ "$1" = -I ] && [ "$2" = scripts/lane-lib-oracle-3.py ] && [ "$#" -gt 6 ]; then
    case ${4-} in
        ''|*[!0-9]*) ;;
        *)
            [ -e "$PF_TEST_WORK/validation" ] || : > "$PF_TEST_WORK/validation"
            while [ ! -e "$PF_TEST_WORK/release" ]; do :; done
            ;;
    esac
fi
exec "$PF_TEST_REAL_PYTHON" "$@"
"#
        .as_bytes(),
        0o755,
    );
    fs::write(
        &gate_script,
        format!(
            r#"#!/bin/sh
set -eu
. scripts/lib.sh
WORK={work}
KUBECONFIG="$WORK/kubeconfig"
SPID=
SUPERVISOR_PID=
SUPERVISOR_STARTTIME=
ROOT_LAUNCH_PID=
ROOT_PROCESS_PID=
ROOT_PROCESS_STARTTIME=
PF_LAUNCH_PID=
PF_PID=
PF_STARTTIME=
PF_PGID=
PF_SID=
PF_GROUP_SNAPSHOT=
CLUSTER_CREATED=
IMAGE_CREATED=
PATH="$WORK/bin:$PATH"
export PATH
PF_TEST_WORK="$WORK"
PF_TEST_REAL_PYTHON="{python}"
export PF_TEST_WORK PF_TEST_REAL_PYTHON
terminate_port_forward() {{
{terminate}
}}
cleanup() {{
{cleanup}
}}
. scripts/cleanup-traps.sh
( while [ ! -e "$WORK/validation" ]; do :; done; : > "$WORK/term-sent"; kill -TERM "$$"; : > "$WORK/release" ) &
PF_PENDING_STATUS=
trap 'PF_PENDING_STATUS=${{PF_PENDING_STATUS:-130}}' INT
trap 'PF_PENDING_STATUS=${{PF_PENDING_STATUS:-143}}' TERM
set +e
launch_user_recorded_process_group "$WORK/identity.json" "$WORK/portforward.log" \
    sh -c 'trap "exit 0" TERM; while :; do :; done'
launch_status=$?
set -e
PF_LAUNCH_PID=$USER_PROCESS_LAUNCH_PID
PF_PID=$USER_PROCESS_PID
PF_STARTTIME=$USER_PROCESS_STARTTIME
PF_PGID=$USER_PROCESS_PGID
PF_SID=$USER_PROCESS_SID
PF_GROUP_SNAPSHOT=
. scripts/cleanup-traps.sh
[ -z "$PF_PENDING_STATUS" ] || exit "$PF_PENDING_STATUS"
exit "$launch_status"
"#,
            work = directory.path().display(),
            terminate = terminate,
            cleanup = cleanup,
            python = Command::new("sh")
                .args(["-c", "command -v python3"])
                .output()
                .expect("locate system Python")
                .stdout
                .strip_suffix(b"\n")
                .expect("system Python newline")
                .iter()
                .map(|&byte| char::from(byte))
                .collect::<String>(),
        ),
    )
    .expect("write launch-interrupt gate");
    fs::write(
        &check_script,
        format!(
            r#"#!/bin/sh
set -eu
. scripts/lib.sh
WORK={work}
sh "$WORK/gate.sh" & gate=$!
attempt=0
while [ ! -e "$WORK/term-sent" ] && [ "$attempt" -lt 1000 ]; do
    attempt=$((attempt + 1))
    sleep 0.01
done
[ -e "$WORK/term-sent" ]
if wait "$gate"; then exit 1; else status=$?; fi
[ "$status" -eq 143 ]
set -- $(python3 - "$WORK/identity.json" <<'PY'
import json
import sys
record = json.load(open(sys.argv[1], encoding="utf-8"))
assert set(record) == {{"pid", "starttime", "pgid", "sid", "argv"}}
assert record["pid"] == record["pgid"] == record["sid"]
print(record["pid"], record["starttime"], record["sid"])
PY
)
! process_matches_starttime "$1" "$2"
[ "$(snapshot_user_process_group "$3")" = "[]" ]
"#,
            work = directory.path().display(),
        ),
    )
    .expect("write launch-interrupt check");
    // SLACK hang guard: the script's own waits are event-driven or faked,
    // so expiry can only mean a hang, never a slow pass.
    let bound = slack_timeout(10);
    let output = Command::new("timeout")
        .args([bound.as_str(), "sh"])
        .arg(&check_script)
        .output()
        .expect("exercise launch-interrupt cleanup");
    assert!(
        output.status.success(),
        "launch-interrupt cleanup failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn mutated_process_group_record_never_signals_the_live_decoy_or_unvalidated_owner() {
    let directory = tempfile::tempdir().expect("temporary record-mutation directory");
    let bin = directory.path().join("bin");
    fs::create_dir(&bin).expect("create Python wrapper directory");
    let python_wrapper = bin.join("python3");
    write_executable_stub_via_waited_child(
        &python_wrapper,
        r#"#!/bin/sh
if [ "$1" = -I ] && [ "$2" = scripts/lane-lib-oracle-3.py ] && [ "$#" -gt 6 ]; then
    case ${4-} in
        ''|*[!0-9]*) ;;
        *) [ -e "$PF_TEST_WORK/mutated" ||
    "$PF_TEST_REAL_PYTHON" -I - "$3" "$PF_TEST_WORK" <<'PY'
import json
import os
import subprocess
import sys

def stat(pid):
    raw = open(f"/proc/{pid}/stat", "rb").read()
    _, separator, tail = raw.rpartition(b") ")
    if not separator:
        raise ValueError("malformed proc stat")
    fields = tail.split()
    return int(fields[19]), int(fields[2])


record_path, work = sys.argv[1:]
original = json.load(open(record_path, encoding="utf-8"))
json.dump(original, open(os.path.join(work, "original.json"), "w", encoding="utf-8"))
decoy = subprocess.Popen(
    [
        "sh",
        "-c",
        'trap "printf decoy > \\\"$1\\\"; exit 0" TERM; while :; do :; done',
        "sh",
        os.path.join(work, "decoy-signalled"),
    ],
    start_new_session=True,
    stdin=subprocess.DEVNULL,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)
starttime, pgid = stat(decoy.pid)
replacement = {"pid": decoy.pid, "starttime": starttime, "pgid": pgid, "argv": ["decoy"]}
json.dump(replacement, open(os.path.join(work, "decoy.json"), "w", encoding="utf-8"))
json.dump(replacement, open(record_path, "w", encoding="utf-8"))
open(os.path.join(work, "mutated"), "w", encoding="utf-8").close()
PY
        ;;
    esac
fi
exec "$PF_TEST_REAL_PYTHON" "$@"
"#
        .as_bytes(),
        0o755,
    );
    let script = directory.path().join("lifecycle.sh");
    fs::write(
        &script,
        format!(
            r#"#!/bin/sh
set -eu
. scripts/lib.sh
WORK={work}
PATH="$WORK/bin:$PATH"
PF_TEST_WORK="$WORK"
PF_TEST_REAL_PYTHON="{python}"
export PATH PF_TEST_WORK PF_TEST_REAL_PYTHON
real_pid=
real_starttime=
decoy_pid=
decoy_starttime=
cleanup() {{
    [ -z "$real_pid" ] || signal_verified_process KILL "$real_pid" "$real_starttime" 2>/dev/null || true
    [ -z "$decoy_pid" ] || signal_verified_process KILL "$decoy_pid" "$decoy_starttime" 2>/dev/null || true
    [ -z "${{USER_PROCESS_LAUNCH_PID-}}" ] || wait "$USER_PROCESS_LAUNCH_PID" 2>/dev/null || true
}}
trap cleanup EXIT
if launch_user_recorded_process_group "$WORK/identity.json" "$WORK/portforward.log" \
    sh -c 'trap "printf real > \"$1\"; exit 0" TERM; while :; do :; done' sh "$WORK/real-signalled"; then
    exit 1
fi
[ -e "$WORK/mutated" ]
set -- $(python3 - "$WORK/original.json" "$WORK/decoy.json" <<'PY'
import json
import sys
for path in sys.argv[1:]:
    record = json.load(open(path, encoding="utf-8"))
    print(record["pid"], record["starttime"], record["pgid"])
PY
)
real_pid=$1
real_starttime=$2
real_pgid=$3
decoy_pid=$4
decoy_starttime=$5
decoy_pgid=$6
process_matches_starttime "$real_pid" "$real_starttime"
process_matches_starttime "$decoy_pid" "$decoy_starttime"
[ ! -e "$WORK/real-signalled" ]
[ ! -e "$WORK/decoy-signalled" ]
signal_verified_process KILL "$real_pid" "$real_starttime"
wait "$USER_PROCESS_LAUNCH_PID" 2>/dev/null || true
signal_verified_process KILL "$decoy_pid" "$decoy_starttime"
owners_live() {{
    process_matches_starttime "$real_pid" "$real_starttime" || process_matches_starttime "$decoy_pid" "$decoy_starttime"
}}
attempt=0
while owners_live && [ "$attempt" -lt 100 ]; do
    attempt=$((attempt + 1))
    sleep 0.01
done
! process_matches_starttime "$real_pid" "$real_starttime"
! process_matches_starttime "$decoy_pid" "$decoy_starttime"
[ "$(snapshot_user_process_group "$real_pgid")" = "[]" ]
[ "$(snapshot_user_process_group "$decoy_pgid")" = "[]" ]
real_pid=
decoy_pid=
trap - EXIT
"#,
            work = directory.path().display(),
            python = run_ok("sh", &["-c", "command -v python3"]).trim(),
        ),
    )
    .expect("write record-mutation lifecycle");
    // SLACK hang guard: the script's own waits are event-driven or faked,
    // so expiry can only mean a hang, never a slow pass.
    let bound = slack_timeout(10);
    let output = Command::new("timeout")
        .args([bound.as_str(), "sh"])
        .arg(&script)
        .output()
        .expect("exercise record-mutation failure path");
    assert!(
        output.status.success(),
        "record mutation signalled an unvalidated process: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn partial_owner_signal_failures_are_bounded_and_do_not_skip_cleanup() {
    let gate = read("scripts/matrix/verify-knative.sh");
    let terminate = between(&gate, "terminate_port_forward() {", "\ncleanup() {")
        .trim_end()
        .strip_suffix('}')
        .expect("terminate function closing brace");
    let directory = tempfile::tempdir().expect("temporary partial-owner directory");
    let script = directory.path().join("lifecycle.sh");
    fs::write(
        &script,
        format!(
            r#"#!/bin/sh
set -u
. scripts/lib.sh
WORK={work}
PF_LAUNCH_PID=999991
PF_PID=999991
PF_STARTTIME=10
PF_PGID=
PF_SID=30
PF_GROUP_SNAPSHOT=
process_matches_starttime() {{ return 0; }}
signal_verified_process() {{ printf '%s %s %s\n' "$1" "$2" "$3" >> "$WORK/signals"; return 1; }}
snapshot_user_process_session() {{ printf '%s\n' '[{{"pid":999991,"starttime":10,"ppid":1,"pgid":30,"sid":30,"exe_sha256":"x","argv":["x"]}}]'; }}
sleep() {{ :; }}
wait() {{ : > "$WORK/waited"; return 0; }}
terminate_port_forward() {{
{terminate}
}}
after_cleanup() {{ : > "$WORK/after"; }}
CLEANUP_STATUS=0
cleanup_step terminate_port_forward
cleanup_step after_cleanup
[ "$CLEANUP_STATUS" -ne 0 ]
grep -Fqx 'TERM 999991 10' "$WORK/signals"
grep -Fqx 'KILL 999991 10' "$WORK/signals"
[ ! -e "$WORK/waited" ]
[ -e "$WORK/after" ]
"#,
            work = directory.path().display(),
            terminate = terminate,
        ),
    )
    .expect("write partial-owner lifecycle");
    // SLACK hang guard: the script's own waits are event-driven or faked,
    // so expiry can only mean a hang, never a slow pass.
    let bound = slack_timeout(5);
    let output = Command::new("timeout")
        .args([bound.as_str(), "sh"])
        .arg(&script)
        .output()
        .expect("exercise partial-owner signal failures");
    assert!(
        output.status.success(),
        "partial-owner signal failure skipped cleanup: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn port_forward_reaps_an_authorized_child_after_its_leader_exits() {
    let gate = read("scripts/matrix/verify-knative.sh");
    let terminate = between(&gate, "terminate_port_forward() {", "\ncleanup() {")
        .trim_end()
        .strip_suffix('}')
        .expect("terminate function closing brace");
    let directory = tempfile::tempdir().expect("temporary leader-exit directory");
    let script = directory.path().join("lifecycle.sh");
    fs::write(
        &script,
        format!(
            r#"#!/bin/sh
set -eu
. scripts/lib.sh
WORK={work}
launch_user_recorded_process_group "$WORK/portforward.pid" "$WORK/portforward.log" \
    sh -c 'trap "" HUP; sleep 30 & : > "$1/ready"; while [ ! -e "$1/release" ]; do :; done' sh "$WORK"
PF_LAUNCH_PID=$USER_PROCESS_LAUNCH_PID
PF_PID=$USER_PROCESS_PID
PF_STARTTIME=$USER_PROCESS_STARTTIME
PF_PGID=$USER_PROCESS_PGID
PF_SID=$USER_PROCESS_SID
sid=$PF_SID
[ -e "$WORK/ready" ] || {{
    attempt=0
    while [ ! -e "$WORK/ready" ] && [ "$attempt" -lt 1000 ]; do
        attempt=$((attempt + 1))
        sleep 0.01
    done
}}
[ -e "$WORK/ready" ]
snapshot_user_process_session "$PF_SID" > "$WORK/authorized.json"
PF_GROUP_SNAPSHOT="$WORK/authorized.json"
python3 - "$PF_GROUP_SNAPSHOT" "$PF_PID" <<'PY'
import json
import sys

members = json.load(open(sys.argv[1], encoding="utf-8"))
assert len(members) == 2
assert any(member["pid"] == int(sys.argv[2]) for member in members)
PY
: > "$WORK/release"
wait "$PF_LAUNCH_PID"
! process_matches_starttime "$PF_PID" "$PF_STARTTIME"
[ "$(snapshot_user_process_session "$PF_SID")" != "[]" ]
terminate_port_forward() {{
{terminate}
}}
set +e
terminate_port_forward
status=$?
set -e
[ "$status" -ne 0 ]
[ "$(snapshot_user_process_session "$sid")" = "[]" ]
[ -z "$PF_PID" ]
[ -z "$PF_SID" ]
[ -z "$USER_PROCESS_LAUNCH_PID" ]
[ -z "$USER_PROCESS_PID" ]
[ -z "$USER_PROCESS_STARTTIME" ]
[ -z "$USER_PROCESS_PGID" ]
[ -z "$USER_PROCESS_INITIAL_STARTTIME" ]
[ -z "$USER_PROCESS_PIDFILE" ]
"#,
            work = directory.path().display(),
            terminate = terminate,
        ),
    )
    .expect("write leader-exit lifecycle");
    // SLACK hang guard: the script's own waits are event-driven or faked,
    // so expiry can only mean a hang, never a slow pass.
    let bound = slack_timeout(10);
    let output = Command::new("timeout")
        .args([bound.as_str(), "sh"])
        .arg(&script)
        .output()
        .expect("exercise leader-exit cleanup");
    assert!(
        output.status.success(),
        "leader-exit cleanup failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn port_forward_term_ignoring_leader_is_nonpass_without_skipping_cleanup() {
    let gate = read("scripts/matrix/verify-knative.sh");
    let terminate = between(&gate, "terminate_port_forward() {", "\ncleanup() {")
        .trim_end()
        .strip_suffix('}')
        .expect("terminate function closing brace");
    let cleanup = between(&gate, "cleanup() {", "\n. scripts/cleanup-traps.sh")
        .trim_end()
        .strip_suffix('}')
        .expect("cleanup function closing brace");
    let directory = tempfile::tempdir().expect("temporary forced-kill directory");
    let script = directory.path().join("lifecycle.sh");
    fs::write(
        &script,
        format!(
            r#"#!/bin/sh
set -u
WORK={work}
(
    set -eu
    . scripts/lib.sh
    WORK={work}
    KUBECONFIG="$WORK/kubeconfig"
    SPID=1
    SUPERVISOR_PID=123
    SUPERVISOR_STARTTIME=456
    ROOT_LAUNCH_PID=
    ROOT_PROCESS_PID=
    ROOT_PROCESS_STARTTIME=
    CLUSTER_CREATED=
    IMAGE_CREATED=
    launch_user_recorded_process_group "$WORK/identity.json" "$WORK/portforward.log" \
        sh -c 'trap "" TERM; while :; do :; done'
    PF_LAUNCH_PID=$USER_PROCESS_LAUNCH_PID
    PF_PID=$USER_PROCESS_PID
    PF_STARTTIME=$USER_PROCESS_STARTTIME
    PF_PGID=$USER_PROCESS_PGID
    PF_SID=$USER_PROCESS_SID
    snapshot_user_process_session "$PF_SID" > "$WORK/authorized.json"
    PF_GROUP_SNAPSHOT="$WORK/authorized.json"
    signal_verified_root_process() {{ : > "$WORK/root-cleanup"; }}
    terminate_port_forward() {{
{terminate}
}}
    cleanup() {{
{cleanup}
}}
    cleanup
) > "$WORK/cleanup.log" 2>&1
status=$?
[ "$status" -ne 0 ]
grep -Fqx 'port-forward required or received SIGKILL' "$WORK/cleanup.log"
[ -e "$WORK/root-cleanup" ]
. scripts/lib.sh
set -- $(python3 - "$WORK/identity.json" <<'PY'
import json
import sys
record = json.load(open(sys.argv[1], encoding="utf-8"))
print(record["pid"], record["starttime"], record["pgid"])
PY
)
! process_matches_starttime "$1" "$2"
    [ "$(snapshot_user_process_session "$3")" = "[]" ]
"#,
            work = directory.path().display(),
            terminate = terminate,
            cleanup = cleanup,
        ),
    )
    .expect("write forced-kill lifecycle");
    // SLACK hang guard: the script's own waits are event-driven or faked,
    // so expiry can only mean a hang, never a slow pass.
    let bound = slack_timeout(20);
    let output = Command::new("timeout")
        .args([bound.as_str(), "sh"])
        .arg(&script)
        .output()
        .expect("exercise forced-kill cleanup");
    assert!(
        output.status.success(),
        "forced-kill cleanup failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn capture_evidence_checker_self_test() {
    let output = Command::new("python3")
        .args(["scripts/check-capture-evidence.py", "--self-test"])
        .output()
        .expect("run capture-evidence checker self-test");
    assert!(
        output.status.success(),
        "capture-evidence checker self-test failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 checker output");
    for marker in [
        "unexpected positive function rejected: OK",
        "scan-only SoftHSM2 names are export-linked and exact: OK",
        "scan-only per-name exact count required: OK",
        "function rows carry an exact target and sorted unique ordinals: OK",
        "verdict_detail and gap_classes are recomputed from the counters: OK",
        "clean metrics multiplier is exact: OK",
        "clean metrics discovery source is exact in all three lanes: OK",
        "lane13 manifest-only shared overlay is exact: OK",
        "lane13 rejects widened skips, discovery, modes, and concrete gaps: OK",
        "lane13 rejects nested skips, provenance, malformed scalars, and aliases: OK",
        "lane13 rejects nested overlays and malformed build IDs: OK",
        "lane13 rejects a multiplier argument: OK",
        // The scan contributes three per-source table records, while exact
        // target occurrences remain deduplicated across scan and manifest.
        "canary baseline matrix 1056/104/208 with 16 mixed surfaces: OK",
        "canary scan contribution is required: OK",
        "canary freeze lane is manifest-only 1056/104/208 with 13 surfaces: OK",
        "canary safe exact allowances: OK",
        "canary unsafe exact allowances: OK",
        "canary aggregate exact baseline: OK",
        "canary retired version skip fails closed: OK",
        "induced G1 exact allowances: OK",
        "induced G2 exact allowances: OK",
        "induced G3 exact allowances: OK",
        "induced G3 rejects state-map contamination: OK",
        "induced G3 exact function counts required: OK",
        "induced G4 exact allowances: OK",
        "induced G5 exact allowances: OK",
        "induced G5 exact 11 calls and 9 RV failures: OK",
        "induced G4/G5 require no discovery skip: OK",
        "induced lanes require disclosed ring_bytes/drain_interval_ms: OK",
        "unrelated evidence gap rejected: OK",
    ] {
        assert!(stdout.contains(marker), "checker self-test misses {marker}");
    }
}

#[test]
fn knative_lane_uses_the_exact_manifest_only_shared_overlay_oracle() {
    let gate = read("scripts/matrix/verify-knative.sh");
    let invocation = [
        "python3 scripts/check-capture-evidence.py lane13-knative-metrics \\",
        "    \"$WORK/observed.json\" spike/expected.txt",
    ]
    .join("\n");
    assert!(
        gate.contains(&invocation),
        "lane 13 must use its exact manifest-only shared-overlay oracle"
    );
    assert!(
        !gate.contains("clean-metrics-manifest-only"),
        "lane 13 must not silently discard the required shared-overlay uncertainty"
    );

    let checker = read("scripts/check-capture-evidence.py");
    let lane13_dispatch = between(
        &checker,
        "if argv[0] == \"lane13-knative-metrics\"",
        "elif argv[0] == \"shared-layer-metrics\"",
    );
    assert!(
        checker.contains("validate_lane13_knative_metrics(lane13, {\"C_Initialize\": 1})"),
        "checker self-test must exercise the lane-13 oracle"
    );
    assert!(
        lane13_dispatch.contains("len(argv) == 3"),
        "lane 13 dispatch must accept exactly output and expected arguments"
    );
    assert!(
        !lane13_dispatch.contains("multiplier"),
        "lane 13 must not accept a multiplier"
    );
}

#[test]
fn every_script_parses_with_sh_n() {
    for path in [
        "scripts/lib.sh",
        "scripts/gates.sh",
        "scripts/cleanup-traps.sh",
        "scripts/bench-overhead.sh",
        "scripts/bench-stagea-overhead.sh",
        "scripts/bench-count-overhead.sh",
        "scripts/bench-discovery.sh",
        "scripts/build-release.sh",
        "scripts/attach-pod.sh",
        "scripts/tsprobe.sh",
        "scripts/verify-attach-e2e.sh",
        "scripts/verify-inspect-doctor.sh",
        "scripts/verify-canaries.sh",
        "scripts/verify-induced-gaps.sh",
        "scripts/verify-discover-containers.sh",
        "scripts/verify-capability-tier.sh",
        "scripts/verify-receipt-lane02.sh",
        "scripts/matrix/verify-docker.sh",
        "scripts/matrix/verify-fork-scope.sh",
        "scripts/matrix/verify-oracle.sh",
        "scripts/matrix/verify-shared-layer.sh",
        "scripts/matrix/verify-kind-pod.sh",
        "scripts/matrix/verify-knative.sh",
        "scripts/matrix/verify-proxy-stack.sh",
    ] {
        let status = Command::new("sh")
            .args(["-n", path])
            .status()
            .unwrap_or_else(|error| panic!("sh -n {path}: {error}"));
        assert!(status.success(), "sh -n failed for {path}");
    }
}

#[test]
fn lane02_initial_set_uses_a_direct_needed_harness() {
    let driver = read("scripts/verify-receipt-lane02.sh");
    assert!(driver.contains("HARNESS_INITIAL=$ROOT/bin/harness-initial"));
    assert!(driver.contains("-Wl,--no-as-needed"));
    assert!(driver.contains("set -- \"$@\" \"$HARNESS_INITIAL\" \"$MODULE\" \"$go\""));
    assert!(!driver.contains("set -- \"$@\" /usr/bin/env \"LD_PRELOAD=$MODULE\""));
}

#[test]
fn lane02_cleanup_covers_both_harness_executables() {
    let driver = read("scripts/verify-receipt-lane02.sh");
    assert_eq!(
        driver.matches("\"$HARNESS\" \"$HARNESS_INITIAL\"").count(),
        2,
        "absence and termination must inspect both exact harness paths"
    );
    for site in [
        "sudo -n python3 -I scripts/lane-receipt-lane02-oracle-6.py \"$HARNESS\" \"$HARNESS_INITIAL\"",
        "sudo -n python3 -I scripts/lane-receipt-lane02-oracle-7.py \"$HARNESS\" \"$HARNESS_INITIAL\"",
    ] {
        assert!(
            driver.contains(site),
            "missing isolated harness oracle call site: {site}"
        );
    }
    for oracle in [
        read("scripts/lane-receipt-lane02-oracle-6.py"),
        read("scripts/lane-receipt-lane02-oracle-7.py"),
    ] {
        assert!(oracle.contains("argv[0] in wanted"));
        assert!(oracle.contains("os.fsencode(exe) == argv[0]"));
    }
    // The oracle's refusal check: without it, `exit 77` alone is ambiguous
    // between the env-hygiene refusal and a missing prerequisite, and reordering
    // the two loops would silently restore that masking.
    assert!(
        driver.contains(r#"grep -Fq "refusing inherited RUSTFLAGS" "$self_root/early.err""#),
        "the lane02 self-test must assert which refusal it reached"
    );
}

#[test]
fn lane02_checker_and_driver_self_tests_execute() {
    let checker = run_ok(
        "python3",
        &["scripts/check-capture-evidence.py", "--self-test"],
    );
    assert!(
        checker.contains("lane02 owned-run metrics self-test: OK"),
        "checker self-test misses Lane02 marker: {checker}"
    );
    let driver = run_ok("sh", &["scripts/verify-receipt-lane02.sh", "--self-test"]);
    assert!(
        driver.contains("verify-receipt-lane02 self-test: OK"),
        "driver self-test misses marker: {driver}"
    );
}
