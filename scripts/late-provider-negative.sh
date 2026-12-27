#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
# Cell N4: node-wide never-seen late provider stays UNSUPPORTED (dev host
# primary, fedora optional repeat; no kind, host observer, initial PID namespace).
#
# Owned container O runs its ledger inside one `inventory --system --duration`
# capture (healthy twin in the same JSON); at T+20s container L starts with a
# never-scanned provider file (holder `ledger-private`: a fresh 0700 copy no
# earlier capture could contain) and runs its ledger to completion inside the
# window. The oracle requires O exact and gap-free and L scanned AND reported:
# a named gap from the frozen vocabulary referencing the late module, or L's
# edge to the late module stating an unwatched prefix (since_ns greater than
# the mapping's first_seen_ns) with entries within L's ledger total. Silently
# zero FAILs. Passing N4 keeps the NON-PASS/UNSUPPORTED verdict (G33): the
# boundary is REPORTED, never turned positive.
#
# The CONTROLLER runs every docker/dockerd/sudo command below. Workers only run
# `sh $0 --self-test`, which is unprivileged (PATH stubs) and proves the arg
# refusals, the pins, the cleanup trap and the oracle mutations.
set -eu
cd "$(dirname "$0")/.."
# shellcheck source=scripts/cell-lib.sh
. scripts/cell-lib.sh
# An inventory capture is ready once pass 0 has its summary line.
CELL_READY='^p11scope: pass 0: [0-9]* scanned'

ORACLE=scripts/container-cells-oracle.py
HOLDER_DOCKERFILE=deploy/Dockerfile.holder
# Pinned base reused from deploy/Dockerfile.holder (both FROM lines); the
# self-test requires the Dockerfile to carry exactly this digest twice.
HOLDER_BASE=ubuntu:26.04@sha256:3595d7fc4286a33fad0fd853a4063e654287a9c3787437d7937c94ca3f7a804e
PROVIDER_PATH=/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so
# Fresh provider path inside the late container (holder `ledger-private`
# copies the provider into a 0700 directory at startup).
LATE_MODULE=/tmp/private/libsofthsm2.so
ITERS_O_DEFAULT=400
ITERS_L_DEFAULT=250
DURATION_DEFAULT=60
LATE_DELAY_DEFAULT=20

usage() {
    cat >&2 <<'EOF'
usage: scripts/late-provider-negative.sh --host dev|fedora-private --observer BIN [options]
       scripts/late-provider-negative.sh --self-test | --help

  Cell N4 driver. One `inventory --system --duration` capture on the host
  while owned container O ledgers; container L (never-seen provider path)
  starts mid-capture and ledgers inside the window. Checks n4.json with
  scripts/container-cells-oracle.py late-reported.

  --host dev            use the local docker daemon (dev host)
  --host fedora-private run ON fedora as user against a task-owned private
                        dockerd (own data-root/exec-root/pidfile/socket under
                        --task-root, --bridge=none --iptables=false)
  --observer BIN        host release p11scope binary (run through sudo -n)
  --image NAME          holder image (default p11scope-ctr-shared:$TOKEN);
                        when present it is shared with the D1 build and kept
                        (noted in facts.log); when missing on dev it is built
                        from deploy/Dockerfile.holder and removed after
  --token TOKEN         run token, short [a-z0-9-] (default <time>-<pid>)
  --iters-o N           ledger iterations for O (default 400)
  --iters-l N           ledger iterations for L (default 250)
  --duration S          inventory capture seconds (default 60)
  --late-delay S        seconds after capture start to start L (default 20;
                        must be less than --duration)
  --task-root DIR       fedora-private only: existing task root directory
  --bundle-dir DIR      fedora-private only: bundle from the D1 --bundle mode
  --work DIR            evidence directory (must not exist; default fresh 0700
                        under $TMPDIR)
  --keep                keep containers (and an owned image) for debugging
                        (prints the delete commands); the private daemon
                        always stops
  --self-test           unprivileged checks (PATH stubs, no docker)
  --help                this text

Capture flags (confirmed against `inventory --help`, src/cli.rs): the capture
is `inventory --system --duration S --caller-metadata none -o n4.json`
(src/cli.rs usage lines for --system carry --duration and --identity-backend;
N4 leaves --identity-backend at its default auto).

Exit codes: 0 PASS, 1 FAIL, 2 usage, 3 UNRUN (cell not run, see SUMMARY reason).
Every run prints a final SUMMARY line: SUMMARY cell=N4 host=... verdict=... reason="...".

CONTROLLER (run order, after R-D1):
  # N4 on the dev host (from the repo root; BIN = host release binary).
  # Exact dev rerun (run-1 flags: iters 400/250, duration 60, late-delay 20;
  # run 1 built its own image, so --image is omitted):
  sh scripts/late-provider-negative.sh --host dev --observer BIN --token <TOKEN> --iters-o 400 --iters-l 250 --duration 60 --late-delay 20
  # Variant sharing the D1 build instead of building a second image:
  sh scripts/late-provider-negative.sh --host dev --observer BIN --image p11scope-ctr-shared:<D1-TOKEN> --token <TOKEN>
  # N4 on fedora (optional; needs the D1 bundle plus this driver there):
  scp scripts/late-provider-negative.sh scripts/container-cells-oracle.py scripts/lib.sh scripts/cell-lib.sh scripts/cleanup-traps.sh fedora:/home/user/p11scope-ctr-<TOKEN>/scripts/
  ssh fedora sh /home/user/p11scope-ctr-<TOKEN>/scripts/late-provider-negative.sh --host fedora-private --task-root /home/user/p11scope-ctr-<TOKEN> --bundle-dir /home/user/p11scope-ctr-<TOKEN>/bundle --observer /home/user/p11scope-ctr-<TOKEN>/p11scope --token <TOKEN>
EOF
    exit 2
}

self_test() {
    [ "$#" -eq 0 ] || usage
    command -v python3 >/dev/null || { echo "python3 required" >&2; exit 1; }
    [ "$(grep -c "FROM $HOLDER_BASE" "$HOLDER_DOCKERFILE")" -eq 2 ] \
        || { echo "holder base pin drifted" >&2; exit 1; }
    [ "$ITERS_O_DEFAULT" -eq 400 ] && [ "$ITERS_L_DEFAULT" -eq 250 ] \
        && [ "$DURATION_DEFAULT" -eq 60 ] && [ "$LATE_DELAY_DEFAULT" -eq 20 ] \
        || { echo "N4 defaults drifted" >&2; exit 1; }
    [ "$LATE_MODULE" = "/tmp/private/libsofthsm2.so" ] \
        || { echo "late module path drifted" >&2; exit 1; }
    # Capture flags this cell runs, against the product help text.
    # The help text comes through the split-aware reader (stdin keeps the
    # grep dialect byte-identical), so file splits cannot move it.
    _cli_source() {
        python3 -c 'import signal, sys; signal.signal(signal.SIGPIPE, signal.SIG_DFL); sys.path.insert(0, "scripts/lib"); import splitsources; sys.stdout.write(splitsources.read("src/cli.rs"))'
    }
    _cli_source | grep -q 'p11scope inventory --system .*\[--duration' \
        || { echo "inventory --system --duration left src/cli.rs" >&2; exit 1; }
    _cli_source | grep -q '\[--identity-backend auto|userspace|kernel\]' \
        || { echo "inventory --identity-backend left src/cli.rs" >&2; exit 1; }
    st_refuses "n4 driver" "" "--host" "--host bogus" "--host dev" \
               "--host dev --observer" "--host dev --observer /nonexistent" \
               "--host dev --observer /bin/true --token UPPER" \
               "--host dev --observer /bin/true --token -x" \
               "--host dev --observer /bin/true --iters-o 0" \
               "--host dev --observer /bin/true --iters-l 01" \
               "--host dev --observer /bin/true --duration 60 --late-delay 60" \
               "--host dev --observer /bin/true --duration 60 --late-delay 61" \
               "--host dev --observer /bin/true --late-delay x" \
               "--host fedora-private --observer /bin/true" \
               "--host fedora-private --observer /bin/true --task-root /tmp" \
               "--bogus" "--keep --bogus"
    # The oracle call bounds L's entries by its ledger and O's entries
    # by its own. The bracketed letters keep this grep from matching
    # its own line.
    grep -q -- '--iters-l "\$ITERS_[L]"' "$0" \
        || { echo "oracle call lost --iters-l" >&2; exit 1; }
    grep -q -- '--iters-o "\$ITERS_[O]"' "$0" \
        || { echo "oracle call lost --iters-o" >&2; exit 1; }
    st_help "--host dev --observer BIN" "--host fedora-private --task-root" \
                  "inventory --system --duration" "--identity-backend" \
                  "SUMMARY cell=N4" "p11scope-ctr-shared:<D1-TOKEN>" \
                  "--iters-o 400 --iters-l 250 --duration 60 --late-delay 20"
    n4_stub_self_test
    python3 -I "$ORACLE" --self-test
    echo "late-provider-negative self-test: OK"
    exit 0
}

n4_stub_self_test() {
    stub=$(mktemp -d "${TMPDIR:-/tmp}/p11scope-n4-stub-XXXXXX")
    # shellcheck disable=SC2064
    trap "rm -rf '$stub'" EXIT
    st_sudo_stubs
    st_dockerd_argv
    st_observer_sudo
    # N4 records the storage driver without gating on it (the late-provider
    # boundary is not overlay-specific).
    cat > "$stub/docker" <<'EOF'
#!/bin/sh
if [ "$1" = "info" ]; then printf '%s\n' "$STUB_DRIVER"; exit 0; fi
echo "unexpected docker call: $*" >&2; exit 1
EOF
    chmod +x "$stub/docker"
    : > "$stub/facts.log"
    STUB_DRIVER=btrfs PRIVATE=0 PATH="$stub:$PATH" FACTS=$stub/facts.log record_docker_facts \
        || { echo "non-overlay driver refused" >&2; exit 1; }
    grep -q "driver=btrfs" "$stub/facts.log" \
        || { echo "driver not recorded" >&2; exit 1; }
    st_ledger 250
    st_bundle
    st_name_free n4-o-t
    STUB_IMAGE_PRESENT=1 PATH="$stub:$PATH" image_present img:t \
        || { echo "present image missed" >&2; exit 1; }
    if STUB_IMAGE_PRESENT=0 PATH="$stub:$PATH" image_present img:t >/dev/null 2>&1; then
        echo "missing image claimed present" >&2
        exit 1
    fi
    # Cleanup trap: its own containers always; a shared D1 image is kept.
    cat > "$stub/docker" <<'EOF'
#!/bin/sh
printf '%s\n' "docker $*" >> "$STUB_CALLS"
EOF
    chmod +x "$stub/docker"
    : > "$stub/calls-own.txt"
    STUB_CALLS=$stub/calls-own.txt PRIVATE=0 PATH="$stub:$PATH" \
        N4_O=n4-o-t N4_L=n4-l-t N4_IMAGE=img:t IMAGE_SHARED=0 cleanup_owned \
        || { echo "cleanup_owned failed" >&2; exit 1; }
    grep -q "docker rm -f n4-o-t n4-l-t" "$stub/calls-own.txt" \
        || { echo "cleanup lost its container removal" >&2; exit 1; }
    grep -q "docker image rm -f img:t" "$stub/calls-own.txt" \
        || { echo "cleanup lost its owned image removal" >&2; exit 1; }
    : > "$stub/calls-shared.txt"
    STUB_CALLS=$stub/calls-shared.txt PRIVATE=0 PATH="$stub:$PATH" \
        N4_O=n4-o-t N4_L=n4-l-t N4_IMAGE=img:t IMAGE_SHARED=1 cleanup_owned \
        || { echo "cleanup_owned failed" >&2; exit 1; }
    grep -q "docker rm -f n4-o-t n4-l-t" "$stub/calls-shared.txt" \
        || { echo "cleanup lost its container removal" >&2; exit 1; }
    if grep -q "docker image rm" "$stub/calls-shared.txt"; then
        echo "cleanup removed a shared image" >&2
        exit 1
    fi
    st_daemon_stop
    # Mid-capture proof: L must start strictly after the capture did.
    start=$(date -u -d '2026-10-25T12:00:00Z' +%s)
    l_started_after "$start" "2026-10-25T12:00:20.123456789Z" \
        || { echo "mid-capture start refused" >&2; exit 1; }
    if l_started_after "$start" "2026-10-25T11:59:59Z" >/dev/null 2>&1; then
        echo "pre-capture L start accepted" >&2
        exit 1
    fi
    if l_started_after "$start" "not-a-date" >/dev/null 2>&1; then
        echo "garbage L start accepted" >&2
        exit 1
    fi
    # Inventory readiness: pass 0's summary line, never the profile-only
    # capture line or a progress line.
    WORK=$stub
    printf '%s\n' 'p11scope: sweeping 440 process maps (cap 256)...' \
        'p11scope: pass 0: 256 scanned (1 maps-matched; 0 native, 256 scan-pinned)' > "$stub/ready.err"
    wait_ready ready 999999 || { echo "pass-0 readiness missed" >&2; exit 1; }
    printf '%s\n' 'p11scope: capturing: 3 probes attached; stop with Ctrl-C' \
        'p11scope: sweeping 440 process maps (cap 256)...' > "$stub/early.err"
    if wait_ready early 999999 >/dev/null 2>&1; then
        echo "inventory readiness accepted without pass 0" >&2
        exit 1
    fi
    rm -rf "$stub"
    trap - EXIT
}

# ------------------------------------------------------------------ run path

# N4 records the storage driver but never gates on it: the never-seen late
# provider boundary is about scan/admission timing, not overlay identity.
record_docker_facts() {
    drv=$(dcli info --format '{{.Driver}} {{.ServerVersion}}' 2>/dev/null) \
        || { echo "docker info failed" >&2; return 1; }
    fact "docker-info=$drv"
    driver_only=$(dcli info --format '{{.Driver}}' 2>/dev/null) \
        || { echo "docker info failed" >&2; return 1; }
    fact "driver=$driver_only"
    fact "cgroup-driver=$(dcli info --format '{{.CgroupDriver}}' 2>/dev/null)"
    docker_root=$(dcli info --format '{{.DockerRootDir}}' 2>/dev/null) \
        || { echo "docker info failed" >&2; return 1; }
    fact "docker-root=$docker_root backing-fs=$(stat -f -c '%T' "$docker_root" 2>/dev/null)"
}

image_present() {
    dcli image inspect "$1" >/dev/null 2>&1
}

# Its own containers always; the image only when this run owns it (a shared
# D1 build is kept and was noted in facts.log).
cleanup_owned() {
    dcli rm -f "$N4_O" "$N4_L" >/dev/null 2>&1 || true
    if [ "${IMAGE_SHARED:-0}" -eq 0 ]; then
        dcli image rm -f "$N4_IMAGE" >/dev/null 2>&1 || true
    fi
}

# True when the RFC3339 container start is strictly after the capture-start
# epoch: proves L never appeared in an earlier scan of this run.
l_started_after() {
    started=$(date -u -d "$2" +%s 2>/dev/null) \
        || { echo "bad container start: $2" >&2; return 1; }
    [ "$started" -gt "$1" ] || { echo "L started at $2, not mid-capture" >&2; return 1; }
}

cell_label() {
    echo "cell=N4 host=${HOST-none}"
}

keep_message() {
    if [ "${IMAGE_SHARED:-0}" -eq 1 ]; then
        echo "kept containers ${N4_O-} ${N4_L-} (--keep); shared image ${N4_IMAGE-} was already kept: delete with: docker rm -f ${N4_O-} ${N4_L-}" >&2
    else
        echo "kept containers ${N4_O-} ${N4_L-} and image ${N4_IMAGE-} (--keep): delete with: docker rm -f ${N4_O-} ${N4_L-}; docker image rm -f ${N4_IMAGE-}" >&2
    fi
}

cleanup() {
    container_cleanup
}

HOST=
OBSERVER=
IMAGE=
TOKEN=
ITERS_O=$ITERS_O_DEFAULT
ITERS_L=$ITERS_L_DEFAULT
DURATION=$DURATION_DEFAULT
LATE_DELAY=$LATE_DELAY_DEFAULT
TASK_ROOT=
BUNDLE_DIR=
WORK_OPT=
KEEP=0

while [ "$#" -gt 0 ]; do
    case $1 in
        --self-test) [ "$#" -eq 1 ] || usage; self_test ;;
        -h|--help) usage ;;
        --host) [ "$#" -ge 2 ] || usage; [ -z "$HOST" ] || usage; HOST=$2; shift 2 ;;
        --observer) [ "$#" -ge 2 ] || usage; [ -z "$OBSERVER" ] || usage; OBSERVER=$2; shift 2 ;;
        --image) [ "$#" -ge 2 ] || usage; [ -z "$IMAGE" ] || usage; IMAGE=$2; shift 2 ;;
        --token) [ "$#" -ge 2 ] || usage; [ -z "$TOKEN" ] || usage; TOKEN=$2; shift 2 ;;
        --iters-o) [ "$#" -ge 2 ] || usage; ITERS_O=$2; shift 2 ;;
        --iters-l) [ "$#" -ge 2 ] || usage; ITERS_L=$2; shift 2 ;;
        --duration) [ "$#" -ge 2 ] || usage; DURATION=$2; shift 2 ;;
        --late-delay) [ "$#" -ge 2 ] || usage; LATE_DELAY=$2; shift 2 ;;
        --task-root) [ "$#" -ge 2 ] || usage; [ -z "$TASK_ROOT" ] || usage; TASK_ROOT=$2; shift 2 ;;
        --bundle-dir) [ "$#" -ge 2 ] || usage; [ -z "$BUNDLE_DIR" ] || usage; BUNDLE_DIR=$2; shift 2 ;;
        --work) [ "$#" -ge 2 ] || usage; [ -z "$WORK_OPT" ] || usage; WORK_OPT=$2; shift 2 ;;
        --keep) KEEP=1; shift ;;
        *) echo "unknown argument: $1" >&2; usage ;;
    esac
done

[ -n "$HOST" ] || usage
case $HOST in
    dev) PRIVATE=0 ;;
    fedora-private) PRIVATE=1 ;;
    *) usage ;;
esac
[ -n "$OBSERVER" ] || usage
[ -x "$OBSERVER" ] || { echo "observer $OBSERVER is not executable" >&2; exit 2; }
[ -z "$TOKEN" ] || valid_token "$TOKEN" || usage
TOKEN=${TOKEN:-$(date +%s)-$$}
valid_token "$TOKEN" || usage
valid_count "$ITERS_O" || usage
valid_count "$ITERS_L" || usage
valid_count "$DURATION" || usage
valid_count "$LATE_DELAY" || usage
[ "$LATE_DELAY" -lt "$DURATION" ] || usage
if [ "$PRIVATE" -eq 1 ]; then
    [ -n "$TASK_ROOT" ] && [ -n "$BUNDLE_DIR" ] || usage
    [ -d "$TASK_ROOT" ] || { echo "task root $TASK_ROOT is not a directory" >&2; exit 2; }
    case $TASK_ROOT in
        *' '*) echo "task root must not contain spaces" >&2; exit 2 ;;
    esac
else
    [ -z "$TASK_ROOT$BUNDLE_DIR" ] || usage
fi

. scripts/lib.sh
require_non_root_caller || unrun "run as a non-root user with passwordless sudo"
for command in docker python3 stat sha256sum awk grep date; do
    command -v "$command" >/dev/null || unrun "$command required"
done
if [ "$PRIVATE" -eq 1 ]; then
    for command in dockerd df; do
        command -v "$command" >/dev/null || unrun "$command required"
    done
fi
sudo -n true 2>/dev/null || unrun "passwordless sudo required (sudo -n true)"

if [ -n "$WORK_OPT" ]; then
    [ ! -e "$WORK_OPT" ] || { echo "work dir $WORK_OPT already exists" >&2; exit 2; }
    mkdir -m 0700 "$WORK_OPT"
    WORK=$(cd "$WORK_OPT" && pwd -P)
else
    WORK=$(mktemp -d "${TMPDIR:-/tmp}/p11scope-n4-XXXXXX")
    chmod 0700 "$WORK"
fi
FACTS=$WORK/facts.log
SUMMARY_JSONL=$WORK/summary.jsonl
: >"$FACTS"
: >"$SUMMARY_JSONL"
. scripts/cleanup-traps.sh

N4_O=n4-o-$TOKEN
N4_L=n4-l-$TOKEN
if [ "$PRIVATE" -eq 1 ] && [ -z "$IMAGE" ]; then
    [ -f "$BUNDLE_DIR/image-name.txt" ] || unrun "bundle $BUNDLE_DIR has no image-name.txt"
    N4_IMAGE=$(cat "$BUNDLE_DIR/image-name.txt")
else
    N4_IMAGE=${IMAGE:-p11scope-ctr-shared:$TOKEN}
fi
CAPTURE_PIDS=
# Until this run loads or builds the image, it is not this run's to remove.
IMAGE_SHARED=1

fact "cell=N4 host=$HOST token=$TOKEN date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
fact "observer=$OBSERVER sha256=$(sha256sum "$OBSERVER" | awk '{print $1}')"
fact "image=$N4_IMAGE containers=$N4_O,$N4_L iters=$ITERS_O,$ITERS_L duration=$DURATION late-delay=$LATE_DELAY"
fact "kernel=$(uname -sr) $(uname -m)"
fact "kind: not used (docker-only cell); kubectl: not used (docker-only cell)"

if [ "$PRIVATE" -eq 1 ]; then
    fstype=$(df -T "$TASK_ROOT" 2>/dev/null | awk 'NR==2 {print $2}')
    fact "task-root=$TASK_ROOT fstype=${fstype-unknown}"
    [ "$fstype" != "tmpfs" ] || unrun "task root $TASK_ROOT is memory-backed; use a disk filesystem"
    verify_bundle "$BUNDLE_DIR" || unrun "bundle $BUNDLE_DIR failed verification"
    fact "bundle=$BUNDLE_DIR sha256=$(awk '{print $1}' "$BUNDLE_DIR/sha256sum.txt")"
    fact "downloads: none (private daemon loads the verified bundle; no network)"
    start_private_daemon || unrun "private dockerd failed to start"
    fact "dockerd-log=$TASK_ROOT/dockerd.log"
fi

record_docker_facts || unrun "docker info failed"
assert_name_free "$N4_O" || unrun "container $N4_O already exists"
assert_name_free "$N4_L" || unrun "container $N4_L already exists"
# Owned from here: the names are free, so the trap removes only what this
# run creates. A refusal above must delete nothing.
OWNED=1

if [ "$PRIVATE" -eq 1 ]; then
    IMAGE_SHARED=0
    load_bundle "$N4_IMAGE" || unrun "bundle load failed"
    fact "downloads: none (bundle load only)"
elif image_present "$N4_IMAGE"; then
    IMAGE_SHARED=1
    fact "image-shared=yes ($N4_IMAGE reused from the D1 build; kept after)"
else
    IMAGE_SHARED=0
    build_image "$N4_IMAGE" || fail_cell "image build failed"
    fact "downloads: base $HOLDER_BASE; apt archive packages per $HOLDER_DOCKERFILE (gcc, softhsm2; unpinned, repeatable not bit-reproducible)"
fi
fact "image-id=$(dcli inspect --format '{{.Id}}' "$N4_IMAGE")"

say "=== start owned container O ($ITERS_O) ==="
dcli run -d --name "$N4_O" "$N4_IMAGE" ledger "$ITERS_O" || fail_cell "container $N4_O failed to start"
wait_docker_log "$N4_O" '^READY ' 120 || fail_cell "container $N4_O never became ready"
PID_O=$(container_pid "$N4_O") || fail_cell "no pid for $N4_O"
STAT_O=$(prov_stat "$PID_O" "$PROVIDER_PATH") || fail_cell "cannot stat O provider"
SHA_O=$(prov_sha "$PID_O" "$PROVIDER_PATH") || fail_cell "cannot hash O provider"
[ -n "$SHA_O" ] || fail_cell "empty O provider hash"
fact "pid-o=$PID_O stat-o=$STAT_O sha-o=$SHA_O late-module=$LATE_MODULE"

say "=== start inventory capture ($DURATION s) ==="
obs inventory --system --duration "$DURATION" --caller-metadata none \
    -o "$WORK/n4.json" >"$WORK/n4.out" 2>"$WORK/n4.err" &
PID_CAP=$!
CAPTURE_PIDS="$PID_CAP"
wait_ready n4 "$PID_CAP" || fail_cell "inventory capture never became ready"
CAPTURE_START=$(date +%s)
fact "capture-start-epoch=$CAPTURE_START"
release_gate "$PID_O" || fail_cell "gate release failed for $N4_O"

say "=== at T+$LATE_DELAY s: start late container L ($ITERS_L) ==="
sleep "$LATE_DELAY"
dcli run -d --user 65534 --name "$N4_L" "$N4_IMAGE" ledger-private "$ITERS_L" \
    || fail_cell "container $N4_L failed to start"
wait_docker_log "$N4_L" '^READY ' 120 || fail_cell "container $N4_L never became ready"
PID_L=$(container_pid "$N4_L") || fail_cell "no pid for $N4_L"
STAT_L=$(prov_stat "$PID_L" "$LATE_MODULE") || fail_cell "cannot stat L provider"
SHA_L=$(prov_sha "$PID_L" "$LATE_MODULE") || fail_cell "cannot hash L provider"
[ -n "$SHA_L" ] || fail_cell "empty L provider hash"
STARTED_L=$(dcli inspect --format '{{.State.StartedAt}}' "$N4_L") || fail_cell "no start time for $N4_L"
fact "pid-l=$PID_L stat-l=$STAT_L sha-l=$SHA_L started-l=$STARTED_L"
[ "$STAT_L" != "$STAT_O" ] || fail_cell "L provider is not a fresh file (stat $STAT_L)"
l_started_after "$CAPTURE_START" "$STARTED_L" || fail_cell "L did not start mid-capture"
release_gate "$PID_L" || fail_cell "gate release failed for $N4_L"

say "=== wait for both ledgers and the capture ==="
wait_docker_log "$N4_O" '^LEDGER ' "$DURATION" || fail_cell "O ledger never completed"
kill -0 "$PID_CAP" 2>/dev/null || fail_cell "O ledger completed outside the capture window"
wait_docker_log "$N4_L" '^LEDGER ' "$DURATION" || fail_cell "L ledger never completed"
kill -0 "$PID_CAP" 2>/dev/null || fail_cell "L ledger completed outside the capture window"
wait "$PID_CAP" || fail_cell "inventory capture failed"
reclaim_root_output "$WORK/n4.json" || fail_cell "cannot reclaim n4.json"
python3 -I -c 'import json,sys; json.load(open(sys.argv[1]))' "$WORK/n4.json" \
    || fail_cell "n4.json is not valid JSON"
save_logs "$N4_O" "$WORK/logs-o.txt" || fail_cell "cannot read $N4_O logs"
save_logs "$N4_L" "$WORK/logs-l.txt" || fail_cell "cannot read $N4_L logs"
ledger_is "$WORK/logs-o.txt" "$ITERS_O" || fail_cell "O ledger is not 6x$ITERS_O"
ledger_is "$WORK/logs-l.txt" "$ITERS_L" || fail_cell "L ledger is not 6x$ITERS_L"
grep -h '^LEDGER ' "$WORK/logs-o.txt" "$WORK/logs-l.txt" >>"$FACTS"

say "=== oracle ==="
if python3 -I "$ORACLE" late-reported "$WORK/n4.json" \
        --pid-o "$PID_O" --pid-l "$PID_L" --late-module "$LATE_MODULE" \
        --iters-l "$ITERS_L" --iters-o "$ITERS_O" \
        >"$WORK/oracle.json" 2>"$WORK/oracle.err"; then
    cat "$WORK/oracle.json" >>"$SUMMARY_JSONL"
    cat "$WORK/oracle.json" >>"$FACTS"
    cat "$WORK/oracle.err" >>"$FACTS"
    pass_cell "N4 late boundary reported (NON-PASS retained)"
else
    cat "$WORK/oracle.err" >&2 || true
    cat "$WORK/oracle.err" >>"$FACTS" || true
    fail_cell "oracle refused the N4 evidence"
fi
