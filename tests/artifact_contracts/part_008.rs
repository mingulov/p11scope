
// The zombie-member snapshot with a gated pidfile writer: the writer
// publishes zombie.pid only after the reader creates the gate, so a read
// without a wait fails deterministically with the CI signature (cat ENOENT
// on zombie.pid, ci 43404056467). The gate precedes the fork: the loop's
// own foreground sleeps would reap the zombie before the exec. The launcher
// records leader.pid before it
// execs the child, so launch return never synchronizes with the child's own
// pidfile write; the wait below (the live-member sibling's pattern) is that
// synchronization point. This twin pins that the snapshot oracle holds even
// when the writer runs late.
#[test]
fn snapshot_tolerates_a_delayed_zombie_pidfile() {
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
    sh -c 'until [ -e "$1/gate" ]; do sleep 0.05; done; sleep 0.2 & echo $! > "$1/zombie.pid"; exec sleep 30' sh "$work"
leader=$USER_PROCESS_PID
sid=$USER_PROCESS_SID
: > "$work/gate"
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
        .expect("exercise delayed-pidfile zombie-member snapshot");
    assert!(
        output.status.success(),
        "delayed-pidfile zombie-member snapshot failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn snapshot_lists_live_members_with_exact_argv() {
    let output = Command::new("sh")
        .args([
            "-c",
            r#"
set -eu
. scripts/lib.sh
work=$(mktemp -d)
leader=
sleeper=
trap 'for victim in "$leader" "$sleeper"; do [ -n "$victim" ] && kill -KILL "$victim" 2>/dev/null || true; done; rm -rf "$work"' EXIT
launch_user_recorded_process_group "$work/leader.pid" "$work/leader.log" \
    sh -c 'sleep 30 & echo $! > "$1/sleeper.pid"; wait' sh "$work"
leader=$USER_PROCESS_PID
sid=$USER_PROCESS_SID
attempt=0
while [ ! -s "$work/sleeper.pid" ]; do
    attempt=$((attempt + 1))
    [ "$attempt" -lt 100 ] || { echo "sleeper pid file never appeared" >&2; exit 1; }
    sleep 0.05
done
sleeper=$(cat "$work/sleeper.pid")
snapshot_user_process_session "$sid" > "$work/members.json"
python3 - "$work/members.json" "$leader" "$sleeper" <<'PY'
import json
import re
import sys

members = json.load(open(sys.argv[1], encoding="utf-8"))
leader, sleeper = int(sys.argv[2]), int(sys.argv[3])
assert len(members) == 2, members
by_pid = {member["pid"]: member for member in members}
assert set(by_pid) == {leader, sleeper}
for member in members:
    assert set(member) == {"pid", "starttime", "ppid", "pgid", "sid", "exe_sha256", "argv"}
    assert member["pgid"] == leader and member["sid"] == leader
    assert re.fullmatch(r"[0-9a-f]{64}", member["exe_sha256"])
assert by_pid[sleeper]["argv"] == ["sleep", "30"]
assert by_pid[leader]["argv"][0:2] == ["sh", "-c"]
assert len(by_pid[leader]["argv"]) == 5
assert by_pid[leader]["exe_sha256"] != by_pid[sleeper]["exe_sha256"]
PY
kill -TERM "$sleeper"
wait "$USER_PROCESS_LAUNCH_PID" 2>/dev/null || true
leader=
sleeper=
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
        .expect("exercise live-member snapshot");
    assert!(
        output.status.success(),
        "live-member snapshot failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn snapshot_never_omits_a_live_execing_member_and_still_fails() {
    let directory = tempfile::tempdir().expect("temporary exec-race directory");
    let script = directory.path().join("exec-race.sh");
    let exec_a = directory.path().join("exec_a.py");
    let exec_b = directory.path().join("exec_b.py");
    fs::write(
        &exec_a,
        format!(
            "import os\nimport sys\nos.execv(sys.executable, [\"python3\", \"{}\", \"marker-b\"])\n",
            exec_b.display(),
        ),
    )
    .expect("write exec-a leg");
    fs::write(
        &exec_b,
        format!(
            "import os\nimport sys\nos.execv(sys.executable, [\"python3\", \"{}\", \"marker-a\"])\n",
            exec_a.display(),
        ),
    )
    .expect("write exec-b leg");
    fs::write(
        &script,
        r#"#!/bin/sh
set -eu
. scripts/lib.sh
leader=
trap 'if [ -n "$leader" ]; then kill -KILL "$leader" 2>/dev/null || true; fi' EXIT
launch_user_recorded_process_group "$WORK/leader.pid" "$WORK/leader.log" \
    python3 "$WORK/exec_a.py"
leader=$USER_PROCESS_PID
starttime=$USER_PROCESS_STARTTIME
sid=$USER_PROCESS_SID
attempt=0
while ! tr '\0' ' ' < "/proc/$leader/cmdline" 2>/dev/null | grep -Fq marker; do
    attempt=$((attempt + 1))
    [ "$attempt" -lt 100 ] || { echo "leader never started execing" >&2; exit 1; }
    sleep 0.05
done
failures=0
successes=0
attempt=0
while [ "$attempt" -lt 100 ]; do
    attempt=$((attempt + 1))
    if snapshot_user_process_session "$sid" > "$WORK/members.json"; then
        successes=$((successes + 1))
        python3 - "$WORK/members.json" "$leader" "$starttime" "$WORK" <<'PY'
import json
import sys

members = json.load(open(sys.argv[1], encoding="utf-8"))
leader, starttime, work = int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
assert len(members) == 1, members
member = members[0]
assert (member["pid"], member["starttime"], member["sid"]) == (leader, starttime, leader)
shapes = (
    ["python3", work + "/exec_a.py", "marker-a"],
    ["python3", work + "/exec_b.py", "marker-b"],
)
assert member["argv"] in shapes, member["argv"]
PY
    else
        failures=$((failures + 1))
    fi
done
[ "$failures" -ge 1 ]
[ "$successes" -ge 1 ]
process_matches_starttime "$leader" "$starttime"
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
"#,
    )
    .expect("write exec-race script");
    // SLACK hang guard: the script's own waits are event-driven or bounded,
    // so expiry can only mean a hang, never a slow pass.
    let bound = slack_timeout(30);
    let output = Command::new("timeout")
        .args([bound.as_str(), "sh"])
        .arg(&script)
        .env("WORK", directory.path())
        .output()
        .expect("exercise exec-race snapshot");
    assert!(
        output.status.success(),
        "exec-race snapshot failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn snapshot_fails_for_zombie_leader_with_live_thread() {
    let directory = tempfile::tempdir().expect("temporary thread-group directory");
    let script = directory.path().join("thread-group.sh");
    fs::write(
        &script,
        r#"#!/bin/sh
set -eu
. scripts/lib.sh
work=$(mktemp -d)
leader=
trap 'if [ -n "$leader" ]; then kill -KILL "$leader" 2>/dev/null || true; wait "$leader" 2>/dev/null || true; fi; rm -rf "$work"' EXIT
cat > "$work/thread-leader.c" <<'C'
#include <pthread.h>
#include <unistd.h>
static void *sleeper(void *arg) {
    (void)arg;
    sleep(30);
    return NULL;
}
int main(void) {
    pthread_t thread;
    if (pthread_create(&thread, NULL, sleeper, NULL) != 0) return 1;
    sleep(1);
    pthread_exit(NULL);
    return 0;
}
C
cc -pthread -O2 -o "$work/thread-leader" "$work/thread-leader.c"
launch_user_recorded_process_group "$work/leader.pid" "$work/leader.log" "$work/thread-leader"
leader=$USER_PROCESS_PID
sid=$USER_PROCESS_SID
attempt=0
while :; do
    tgid_state=$(awk '$1 == "State:" { print $2; exit }' "/proc/$leader/status")
    task_count=$(ls -d "/proc/$leader/task/"[0-9]* 2>/dev/null | wc -l)
    live_tasks=$(for task in "/proc/$leader/task/"[0-9]*; do awk '$1 == "State:" { print $2; exit }' "$task/status" 2>/dev/null; done | grep -Ev '^(Z|X|x)$' | wc -l)
    [ "$tgid_state" = Z ] && [ "$task_count" = 2 ] && [ "$live_tasks" = 1 ] && break
    attempt=$((attempt + 1))
    [ "$attempt" -lt 100 ] || { echo "thread-group never reached zombie-leader/live-thread state" >&2; exit 1; }
    sleep 0.05
done
python3 -c 'import sys; open(f"/proc/{sys.argv[1]}/exe", "rb")' "$leader" 2>/dev/null && { echo "zombie leader exe unexpectedly readable" >&2; exit 1; } || true
if snapshot_user_process_session "$sid" > "$work/members.json" 2> "$work/snapshot.err"; then
    echo "snapshot unexpectedly succeeded for zombie leader with live thread" >&2
    cat "$work/members.json" >&2
    exit 1
fi
[ "$(cat "$work/members.json")" != "[]" ]
grep -Fq "cannot close process-group member $leader" "$work/snapshot.err"
[ "$(awk '$1 == "State:" { print $2; exit }' "/proc/$leader/status")" = Z ]
live_after=$(for task in "/proc/$leader/task/"[0-9]*; do awk '$1 == "State:" { print $2; exit }' "$task/status" 2>/dev/null; done | grep -Ev '^(Z|X|x)$' | wc -l)
[ "$live_after" = 1 ]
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
    )
    .expect("write thread-group script");
    // SLACK hang guard: the script's own waits are event-driven or bounded,
    // so expiry can only mean a hang, never a slow pass.
    let bound = slack_timeout(20);
    let output = Command::new("timeout")
        .args(["--kill-after=2s", bound.as_str(), "sh"])
        .arg(&script)
        .output()
        .expect("exercise thread-group snapshot");
    assert!(
        output.status.success(),
        "thread-group snapshot failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn user_process_session_lifecycle_is_identity_pinned() {
    let output = Command::new("sh")
        .args([
            "-c",
            r#"
set -eu
. scripts/lib.sh
work=$(mktemp -d)
leader=
trap 'if [ -n "$leader" ]; then kill -KILL "$leader" 2>/dev/null || true; wait "$leader" 2>/dev/null || true; fi; rm -rf "$work"' EXIT
launch_user_recorded_process_group "$work/portforward.pid" "$work/portforward.log" \
    sh -c 'trap "" TERM; sleep 30 & wait'
leader=$USER_PROCESS_PID
[ "$USER_PROCESS_LAUNCH_PID" = "$leader" ]
[ "$USER_PROCESS_PGID" = "$leader" ]
[ "$USER_PROCESS_SID" = "$leader" ]
env | grep -Fqx "USER_PROCESS_SID=$leader"
python3 - "$work/portforward.pid" "$leader" "$USER_PROCESS_STARTTIME" <<'PY'
import json
import sys

record = json.load(open(sys.argv[1], encoding="utf-8"))
assert record["pid"] == int(sys.argv[2])
assert record["starttime"] == int(sys.argv[3])
assert set(record) == {"pid", "starttime", "pgid", "sid", "argv"}
assert record["pid"] == record["pgid"] == record["sid"]
assert record["argv"] == ["sh", "-c", 'trap "" TERM; sleep 30 & wait']
PY
# The leader record appears before its background child is forked, so a
# snapshot taken immediately can see one member instead of two. Wait
# (bounded) for the child to join before the exact assertions below; if
# it never does, those assertions still fail with their full output.
snapshot_attempt=0
while [ "$snapshot_attempt" -lt 100 ]; do
    [ "$(snapshot_user_process_session "$USER_PROCESS_SID" | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')" = "2" ] && break
    snapshot_attempt=$((snapshot_attempt + 1))
    sleep 0.1
done
snapshot_user_process_session "$USER_PROCESS_SID" > "$work/ready.json"
python3 - "$work/ready.json" "$leader" <<'PY'
import json
import sys

members = json.load(open(sys.argv[1], encoding="utf-8"))
assert len(members) == 2
assert {member["pgid"] for member in members} == {int(sys.argv[2])}
assert {member["sid"] for member in members} == {int(sys.argv[2])}
assert any(member["pid"] == int(sys.argv[2]) for member in members)
assert all(member["exe_sha256"] and isinstance(member["argv"], list) for member in members)
PY
if signal_verified_process TERM "$leader" "$((USER_PROCESS_STARTTIME + 1))" 2>/dev/null; then
    exit 1
fi
kill -0 "$leader"
signal_verified_process TERM "$leader" "$USER_PROCESS_STARTTIME"
sleep 0.05
kill -0 "$leader"
signal_verified_process KILL "$leader" "$USER_PROCESS_STARTTIME"
if wait "$USER_PROCESS_LAUNCH_PID"; then exit 1; else status=$?; fi
[ "$status" -eq 137 ]
leader=
snapshot_user_process_session "$USER_PROCESS_SID" > "$work/after-leader.json"
python3 - "$work/after-leader.json" <<'PY' | while read -r pid starttime; do
import json
import sys

for member in json.load(open(sys.argv[1], encoding="utf-8")):
    print(member["pid"], member["starttime"])
PY
    signal_verified_process KILL "$pid" "$starttime"
done
attempt=0
while [ "$attempt" -lt 100 ]; do
    [ "$(snapshot_user_process_session "$USER_PROCESS_SID")" = "[]" ] && break
    attempt=$((attempt + 1))
    sleep 0.01
done
[ "$(snapshot_user_process_session "$USER_PROCESS_SID")" = "[]" ]
trap - EXIT
rm -rf "$work"
"#,
        ])
        .output()
        .expect("exercise user process-group lifecycle helpers");
    assert!(
        output.status.success(),
        "user process-group lifecycle failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn failed_user_process_group_validation_never_reauthorizes_a_pid() {
    let output = Command::new("sh")
        .args([
            "-c",
            r#"
set -eu
real_python=$(command -v python3)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
python3() {
    if [ "$1" = -I ] && [ "$2" = scripts/lane-lib-oracle-3.py ]; then
        case ${4-} in
            ''|*[!0-9]*) command "$real_python" "$@"; return ;;
        esac
        "$real_python" -I - "$3" <<'PY'
import json
import sys

path = sys.argv[1]
record = json.load(open(path, encoding="utf-8"))
record["starttime"] += 1
open(path, "w", encoding="utf-8").write(json.dumps(record) + "\n")
PY
    fi
    command "$real_python" "$@"
}
. scripts/lib.sh
# Bounded poll (200 x 50ms): the child below always exits (done file appears,
# work dir is removed, or its own 200 x 50ms bound), so a slow host delays but
# never hangs this capture behind the background launcher subshell's wait.
if launch_user_recorded_process_group "$work/identity.json" "$work/child.log" \
    sh -c '(sleep 0.2; : > "$1") & trap "printf killed; exit 9" TERM; n=0; while [ ! -e "$1" ] && [ -d "${1%/*}" ] && [ "$n" -lt 200 ]; do n=$((n + 1)); sleep 0.05; done; [ -e "$1" ] && printf survived' \
    sh "$work/done"; then
    exit 1
fi
attempt=0
while [ "$attempt" -lt 200 ]; do
    grep -Fqx survived "$work/child.log" 2>/dev/null && break
    attempt=$((attempt + 1))
    sleep 0.05
done
grep -Fqx survived "$work/child.log"
"#,
        ])
        .output()
        .expect("exercise failed process-group validation");
    assert!(
        output.status.success(),
        "failed process-group validation signalled a new identity: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn lane13_port_forward_snapshot_requires_authenticated_identity() {
    let gate = read("scripts/matrix/verify-knative.sh");
    let validator = between(
        &gate,
        "lane13_validate_port_forward_snapshot() {",
        "\nlane13_preserve_diagnostics() {",
    )
    .trim_end()
    .strip_suffix('}')
    .expect("port-forward snapshot validator closing brace");
    let directory = tempfile::tempdir().expect("temporary snapshot fixture directory");
    let ordinary = directory.path().join("ordinary.json");
    fs::write(
        &ordinary,
        r#"[{"pid":999991,"starttime":100,"ppid":1,"pgid":999991,"sid":41,"exe_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","argv":["kubectl","port-forward","-n","kourier-system","svc/kourier-internal","31234:80"]}]"#,
    )
    .expect("write ordinary snapshot fixture");
    let snap = directory.path().join("snap.json");
    fs::write(
        &snap,
        r#"[{"pid":999991,"starttime":100,"ppid":1,"pgid":999991,"sid":41,"exe_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","argv":["/snap/kubectl/3833/kubectl","port-forward","-n","kourier-system","svc/kourier-internal","31234:80"]}]"#,
    )
    .expect("write Snap snapshot fixture");
    let wrong_digest = directory.path().join("wrong-digest.json");
    fs::write(
        &wrong_digest,
        r#"[{"pid":999991,"starttime":100,"ppid":1,"pgid":999991,"sid":41,"exe_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","argv":["/snap/kubectl/3833/kubectl","port-forward","-n","kourier-system","svc/kourier-internal","31234:80"]}]"#,
    )
    .expect("write wrong-digest fixture");
    let another_revision = directory.path().join("another-revision.json");
    fs::write(
        &another_revision,
        r#"[{"pid":999991,"starttime":100,"ppid":1,"pgid":999991,"sid":41,"exe_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","argv":["/snap/kubectl/4000/kubectl","port-forward","-n","kourier-system","svc/kourier-internal","31234:80"]}]"#,
    )
    .expect("write another-revision fixture");
    let tmp = directory.path().join("tmp.json");
    fs::write(
        &tmp,
        r#"[{"pid":999991,"starttime":100,"ppid":1,"pgid":999991,"sid":41,"exe_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","argv":["/tmp/kubectl","port-forward","-n","kourier-system","svc/kourier-internal","31234:80"]}]"#,
    )
    .expect("write temporary-path fixture");
    let altered_tail = directory.path().join("altered-tail.json");
    fs::write(
        &altered_tail,
        r#"[{"pid":999991,"starttime":100,"ppid":1,"pgid":999991,"sid":41,"exe_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","argv":["kubectl","port-forward","-n","kourier-system","svc/kourier-internal","31234:81"]}]"#,
    )
    .expect("write altered-tail fixture");
    let extra_member = directory.path().join("extra-member.json");
    fs::write(
        &extra_member,
        r#"[{"pid":999991,"starttime":100,"ppid":1,"pgid":999991,"sid":41,"exe_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","argv":["kubectl","port-forward","-n","kourier-system","svc/kourier-internal","31234:80"]},{"pid":999992,"starttime":101,"ppid":999991,"pgid":999991,"sid":41,"exe_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","argv":["child"]}]"#,
    )
    .expect("write extra-member fixture");
    let changed_pid = directory.path().join("changed-pid.json");
    fs::write(
        &changed_pid,
        r#"[{"pid":999992,"starttime":100,"ppid":1,"pgid":999992,"sid":41,"exe_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","argv":["kubectl","port-forward","-n","kourier-system","svc/kourier-internal","31234:80"]}]"#,
    )
    .expect("write changed-PID fixture");
    let changed_starttime = directory.path().join("changed-starttime.json");
    fs::write(
        &changed_starttime,
        r#"[{"pid":999991,"starttime":101,"ppid":1,"pgid":999991,"sid":41,"exe_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","argv":["kubectl","port-forward","-n","kourier-system","svc/kourier-internal","31234:80"]}]"#,
    )
    .expect("write changed-starttime fixture");
    let changed_sid = directory.path().join("changed-sid.json");
    fs::write(
        &changed_sid,
        r#"[{"pid":999991,"starttime":100,"ppid":1,"pgid":999991,"sid":42,"exe_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","argv":["kubectl","port-forward","-n","kourier-system","svc/kourier-internal","31234:80"]}]"#,
    )
    .expect("write changed-SID fixture");
    let script = directory.path().join("snapshot-contract.sh");
    fs::write(
        &script,
        format!(
            r#"#!/bin/sh
set -eu
lane13_validate_port_forward_snapshot() {{{validator}
}}
run() {{
    fixture=$1
    expected_status=$2
    expected_argv0=$3
    expected_digest=$4
    leader_pid=$5
    leader_starttime=$6
    leader_sid=$7
    set +e
    lane13_validate_port_forward_snapshot "$fixture" "$leader_pid" "$leader_starttime" "$leader_sid" "$expected_argv0" "$expected_digest" 31234
    actual_status=$?
    set -e
    [ "$actual_status" -eq "$expected_status" ]
}}
ordinary_digest=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
snap_digest=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
run {ordinary} 0 kubectl "$ordinary_digest" 999991 100 41
run {snap} 0 /snap/kubectl/3833/kubectl "$snap_digest" 999991 100 41
run {wrong_digest} 1 /snap/kubectl/3833/kubectl "$snap_digest" 999991 100 41
run {another_revision} 1 /snap/kubectl/3833/kubectl "$snap_digest" 999991 100 41
run {tmp} 1 kubectl "$ordinary_digest" 999991 100 41
run {altered_tail} 1 kubectl "$ordinary_digest" 999991 100 41
run {extra_member} 1 kubectl "$ordinary_digest" 999991 100 41
run {changed_pid} 1 kubectl "$ordinary_digest" 999991 100 41
run {changed_starttime} 1 kubectl "$ordinary_digest" 999991 100 41
run {changed_sid} 1 kubectl "$ordinary_digest" 999991 100 41
"#,
            validator = validator,
            ordinary = ordinary.display(),
            snap = snap.display(),
            wrong_digest = wrong_digest.display(),
            another_revision = another_revision.display(),
            tmp = tmp.display(),
            altered_tail = altered_tail.display(),
            extra_member = extra_member.display(),
            changed_pid = changed_pid.display(),
            changed_starttime = changed_starttime.display(),
            changed_sid = changed_sid.display(),
        ),
    )
    .expect("write snapshot contract script");
    let output = Command::new("sh")
        .arg(&script)
        .output()
        .expect("exercise port-forward snapshot validator");
    assert!(
        output.status.success(),
        "snapshot validator contract failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn lane13_port_forward_resolver_binds_launch_and_validator() {
    let gate = read("scripts/matrix/verify-knative.sh");
    let resolver = between(
        &gate,
        "lane13_resolve_port_forward() {",
        "\nlane13_validate_port_forward_snapshot() {",
    )
    .trim_end()
    .strip_suffix('}')
    .expect("port-forward resolver closing brace");
    let launch_binding = between(
        &gate,
        "lane13_resolve_port_forward\nset +e\n",
        "pf_launch_status=$?",
    );
    let validator_binding = between(
        &gate,
        "lane13_validate_port_forward_snapshot \"$PF_GROUP_SNAPSHOT\"",
        "\nprocess_matches_starttime",
    );
    let directory = tempfile::tempdir().expect("temporary resolver fixture directory");
    let calls = directory.path().join("calls");
    fs::create_dir(&calls).expect("create resolver call directory");
    let script = directory.path().join("resolver-contract.sh");
    fs::write(
        &script,
        format!(
            r#"#!/bin/sh
set -eu
WORK={work}
CALLS={calls}
SNAP_PATH=/snap/kubectl/3833/kubectl
RESOLUTION=
PF_COMMAND=
PF_EXPECTED_ARGV0=
PF_EXPECTED_EXE_SHA256=
lane13_sha256() {{
    case "$1" in
        /tmp/ordinary-kubectl) printf '%s\n' aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa ;;
        "$SNAP_PATH") printf '%s\n' bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb ;;
        *) return 1 ;;
    esac
}}
command() {{
    case "$1:$RESOLUTION" in
        -v:ordinary) printf '%s\n' /tmp/ordinary-kubectl ;;
        -v:snap|-v:snap-invalid) printf '%s\n' /snap/bin/kubectl ;;
        *) return 1 ;;
    esac
}}
readlink() {{
    case "$RESOLUTION" in
        ordinary) printf '%s\n' /tmp/ordinary-kubectl ;;
        snap) printf '%s\n' "$SNAP_PATH" ;;
        snap-invalid) printf '%s\n' /snap/kubectl/not-a-revision/kubectl ;;
        *) return 1 ;;
    esac
}}
test() {{
    case "$1:$2" in
        -f:/tmp/ordinary-kubectl|-f:$SNAP_PATH) return 0 ;;
        -L:*) return 1 ;;
        *) return 1 ;;
    esac
}}
lane13_resolve_port_forward() {{{resolver}
}}
assert() {{
    expected=$1
    actual=$2
    case "$actual" in
        "$expected") ;;
        *) echo "assertion failed: expected=$expected actual=$actual" >&2; exit 1 ;;
    esac
}}
resolve() {{
    RESOLUTION=$1
    set +e
    lane13_resolve_port_forward
    status=$?
    set -e
    assert "$2" "$status"
}}
resolve ordinary 0
assert kubectl "$PF_COMMAND"
assert kubectl "$PF_EXPECTED_ARGV0"
assert aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa "$PF_EXPECTED_EXE_SHA256"
resolve snap 0
assert /snap/bin/kubectl "$PF_COMMAND"
assert "$SNAP_PATH" "$PF_EXPECTED_ARGV0"
assert bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb "$PF_EXPECTED_EXE_SHA256"
snap_argv0=$PF_EXPECTED_ARGV0
snap_digest=$PF_EXPECTED_EXE_SHA256
resolve snap-invalid 1
launch_user_recorded_process_group() {{ printf '%s\n' "$*" > "$CALLS/launch"; }}
PORT=31234
{launch_binding}
assert "$WORK/portforward.pid $WORK/portforward.log /snap/bin/kubectl port-forward -n kourier-system svc/kourier-internal 31234:80" "$(cat "$CALLS/launch")"
lane13_validate_port_forward_snapshot() {{ printf '%s\n' "$*" > "$CALLS/validator"; }}
PF_GROUP_SNAPSHOT=$WORK/portforward.group.before.json
PF_PID=999991
PF_STARTTIME=100
PF_SID=41
PF_EXPECTED_ARGV0=$snap_argv0
PF_EXPECTED_EXE_SHA256=$snap_digest
lane13_validate_port_forward_snapshot "$PF_GROUP_SNAPSHOT"{validator_binding}
assert "$PF_GROUP_SNAPSHOT 999991 100 41 $snap_argv0 $snap_digest 31234" "$(cat "$CALLS/validator")"
"#,
            work = directory.path().display(),
            calls = calls.display(),
            resolver = resolver,
            launch_binding = launch_binding,
            validator_binding = validator_binding,
        ),
    )
    .expect("write resolver contract script");
    let output = Command::new("sh")
        .arg(&script)
        .output()
        .expect("exercise resolver and binding contract");
    assert!(
        output.status.success(),
        "resolver and binding contract failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn port_forward_never_signals_a_member_absent_from_its_authorization_snapshot() {
    let gate = read("scripts/matrix/verify-knative.sh");
    let terminate = between(&gate, "terminate_port_forward() {", "\ncleanup() {");
    let terminate = terminate
        .trim_end()
        .strip_suffix('}')
        .expect("terminate function closing brace");
    let directory = tempfile::tempdir().expect("temporary lifecycle test directory");
    let script = directory.path().join("lifecycle.sh");
    fs::write(
        &script,
        format!(
r#"#!/bin/sh
set -eu
. scripts/lib.sh
WORK={work}
PF_LAUNCH_PID=
sleep 0.01 & PF_LAUNCH_PID=$!
PF_PID=999991
PF_STARTTIME=10
PF_PGID=20
PF_SID=30
PF_GROUP_SNAPSHOT=
match_live=1
snapshot_count=0
process_matches_starttime() {{ [ "$match_live" -eq 1 ]; }}
signal_verified_process() {{
    printf '%s %s %s\n' "$1" "$2" "$3" >> "$WORK/signals"
    [ "$1" != TERM ] || match_live=0
}}
snapshot_user_process_session() {{
    snapshot_count=$((snapshot_count + 1))
    if [ "$snapshot_count" -eq 1 ] && [ "$match_live" -eq 1 ]; then
        printf '%s\n' '[{{"pid":999991,"starttime":10,"ppid":1,"pgid":20,"sid":30,"exe_sha256":"leader","argv":["kubectl"]}}]'
    else
        printf '%s\n' '[{{"pid":999992,"starttime":11,"ppid":1,"pgid":20,"sid":31,"exe_sha256":"late","argv":["foreign"]}}]'
    fi
}}
terminate_port_forward() {{
{terminate}
}}
set +e
terminate_port_forward
status=$?
set -e
[ "$status" -ne 0 ]
grep -Fqx 'TERM 999991 10' "$WORK/signals"
! grep -Fq '999992' "$WORK/signals"
"#,
            work = directory.path().display(),
            terminate = terminate,
        ),
    )
    .expect("write lifecycle test script");
    let output = Command::new("sh")
        .arg(&script)
        .output()
        .expect("exercise port-forward authorization lifecycle");
    assert!(
        output.status.success(),
        "late process-group member was signalled: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn port_forward_uses_live_leader_snapshot_after_leader_exit_without_reauthorizing_sid() {
    let gate = read("scripts/matrix/verify-knative.sh");
    let terminate = between(&gate, "terminate_port_forward() {", "\ncleanup() {")
        .trim_end()
        .strip_suffix('}')
        .expect("terminate function closing brace");
    let directory = tempfile::tempdir().expect("temporary vanished-leader directory");
    fs::write(
        directory.path().join("authorized.json"),
        r#"[{"pid":999991,"starttime":10,"ppid":1,"pgid":30,"sid":30,"exe_sha256":"leader","argv":["kubectl"]},{"pid":999992,"starttime":11,"ppid":999991,"pgid":30,"sid":30,"exe_sha256":"child","argv":["child"]}]"#,
    )
    .expect("write immutable authorization snapshot");
    let script = directory.path().join("vanished-leader.sh");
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
process_matches_starttime() {{ return 1; }}
process_matches_session() {{ [ "$1" = 999992 ]; }}
signal_verified_process() {{ printf '%s %s %s %s\n' "$1" "$2" "$3" "${{4-}}" >> "$WORK/signals"; }}
snapshot_user_process_session() {{
    [ -e "$WORK/signals" ] || {{ printf '%s\n' '[{{"pid":999993,"starttime":12,"ppid":1,"pgid":30,"sid":30,"exe_sha256":"foreign","argv":["foreign"]}}]'; return; }}
    printf '[]'
}}
wait() {{ return 0; }}
sleep() {{ :; }}
terminate_port_forward() {{{terminate}
}}
set +e
terminate_port_forward
status=$?
set -e
[ "$status" -ne 0 ]
grep -Fqx 'TERM 999992 11 30' "$WORK/signals"
! grep -Fq '999993' "$WORK/signals"
"#,
            work = directory.path().display(),
            terminate = terminate,
        ),
    )
    .expect("write vanished-leader regression");
    let output = Command::new("sh")
        .arg(&script)
        .output()
        .expect("exercise immutable port-forward authorization");
    assert!(
        output.status.success(),
        "port-forward reauthorized a reused SID: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
