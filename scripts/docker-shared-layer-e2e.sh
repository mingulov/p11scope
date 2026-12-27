#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
# Cell D1: Docker shared layers / storage driver / copy-up (dev host AND fedora).
#
# Two containers A and B start from one holder image (deploy/Dockerfile.holder,
# reused verbatim: pinned ubuntu:26.04 base, SoftHSM2, ledgered `gated` client),
# so both map the provider through overlay lower layers. The observer lists one
# module for both. Two inventory captures plus a cgroup profile then span a
# write of the same bytes in B only, which gives B a file of its own. A second
# process of B that mapped the old file makes its calls after that and is
# counted on the first module; a process of B that starts after it is counted on
# a second one. Every inventory without the kernel's answer assigns nothing and
# says so. The span profile of B keeps the calls of the old file and names the
# new one as not attached. After
# B restarts, fresh captures open their anchor from the upper copy and
# attribute B exactly. The observer is the host release binary run through
# `sudo -n` in the initial PID namespace.
#
# The CONTROLLER runs every docker/dockerd/sudo command below. Workers only run
# `sh $0 --self-test`, which is unprivileged (PATH stubs) and proves the arg
# refusals, the pins, the cleanup trap and the oracle mutations.
set -eu
cd "$(dirname "$0")/.."
# shellcheck source=scripts/cell-lib.sh
. scripts/cell-lib.sh

ORACLE=scripts/container-cells-oracle.py
HOLDER_DOCKERFILE=deploy/Dockerfile.holder
# Pinned base reused from deploy/Dockerfile.holder (both FROM lines); the
# self-test requires the Dockerfile to carry exactly this digest twice.
HOLDER_BASE=ubuntu:26.04@sha256:3595d7fc4286a33fad0fd853a4063e654287a9c3787437d7937c94ca3f7a804e
PROVIDER_PATH=/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so
ITERS_A_DEFAULT=400
ITERS_B_DEFAULT=250
B2_ITERS=1
DURATION_DEFAULT=30
SPAN_DEFAULT=60
# The second mapper in B: the ledgered client on the image's own token, held
# at a gate nobody releases (it only has to map the upper copy).
# The round-2 twin: a second pre-copy-up mapper in B whose own gate is held
# until after the copy-up. gated.c runs one round per process, so B-pre
# itself cannot re-ledger; the twin's in-span round is on the old file.
GATED=/usr/local/bin/p11scope-ledger-gated
B2_GATE=/tmp/gate-b2
B3_GATE=/tmp/gate-b3

usage() {
    cat >&2 <<'EOF'
usage: scripts/docker-shared-layer-e2e.sh --host dev|fedora-private --observer BIN [options]
       scripts/docker-shared-layer-e2e.sh --bundle OUTDIR [--image NAME] [--token TOKEN]
       scripts/docker-shared-layer-e2e.sh --self-test | --help

  Cell D1 driver. Run modes share one flow:
  build (or load) the holder image, start containers A and B, capture
  pre-copy-up evidence, start two inventory captures plus a cgroup
  profile that span B's same-bytes copy-up, a held round-2 gate released
  after it, and a second mapper of the upper copy that ledgers one
  round, restart B, capture fresh evidence, and check it with
  scripts/container-cells-oracle.py copy-up.

  --host dev            use the local docker daemon (dev host)
  --host fedora-private run ON fedora as user against a task-owned private
                        dockerd (own data-root/exec-root/pidfile/socket under
                        --task-root, --bridge=none --iptables=false)
  --observer BIN        host release p11scope binary (run through sudo -n)
  --image NAME          image name (default p11scope-ctr-shared:$TOKEN)
  --token TOKEN         run token, short [a-z0-9-] (default <time>-<pid>)
  --iters-a N           ledger iterations for A (default 400)
  --iters-b N           ledger iterations for B (default 250)
  --duration S          profile capture seconds (default 30)
  --span S              spanning inventory seconds (default 60; pass 0 takes
                        5-10 s on a busy host and the oracle needs two passes
                        after the second mapper is ready)
  --task-root DIR       fedora-private only: existing task root directory
  --bundle-dir DIR      fedora-private only: bundle from --bundle mode
  --work DIR            evidence directory (must not exist; default fresh 0700
                        under $TMPDIR)
  --keep                keep containers/image for debugging (prints the delete
                        commands); the private daemon always stops
  --bundle OUTDIR       build the image on the dev host, save it as
                        OUTDIR/image.tar, and write OUTDIR/sha256sum.txt plus
                        the image name/id (OUTDIR must not exist)
  --self-test           unprivileged checks (PATH stubs, no docker)
  --help                this text

Exit codes: 0 PASS, 1 FAIL, 2 usage, 3 UNRUN (cell not run, see SUMMARY reason).
Every run prints a final SUMMARY line: SUMMARY cell=D1 host=... verdict=... reason="...".

CONTROLLER (run order):
  # D1 on the dev host (from the repo root; BIN = host release binary).
  # Exact dev rerun (run-4 flags: iters 400/250, duration 30, span 60):
  sh scripts/docker-shared-layer-e2e.sh --host dev --observer BIN --token <TOKEN> --iters-a 400 --iters-b 250 --duration 30 --span 60
  # D1 bundle for fedora (on the dev host):
  sh scripts/docker-shared-layer-e2e.sh --bundle /tmp/ctr-bundle-<TOKEN> --image p11scope-ctr-shared:<TOKEN>
  scp -r /tmp/ctr-bundle-<TOKEN> fedora:/home/user/p11scope-ctr-<TOKEN>/bundle
  scp BIN fedora:/home/user/p11scope-ctr-<TOKEN>/p11scope
  ssh fedora mkdir -p /home/user/p11scope-ctr-<TOKEN>/scripts
  scp scripts/docker-shared-layer-e2e.sh scripts/container-cells-oracle.py scripts/lib.sh scripts/cell-lib.sh scripts/cleanup-traps.sh fedora:/home/user/p11scope-ctr-<TOKEN>/scripts/
  # D1 on fedora (as user; run `sudo -n true` first in the session):
  ssh fedora sh /home/user/p11scope-ctr-<TOKEN>/scripts/docker-shared-layer-e2e.sh --host fedora-private --task-root /home/user/p11scope-ctr-<TOKEN> --bundle-dir /home/user/p11scope-ctr-<TOKEN>/bundle --observer /home/user/p11scope-ctr-<TOKEN>/p11scope --token <TOKEN>
EOF
    exit 2
}

self_test() {
    [ "$#" -eq 0 ] || usage
    command -v python3 >/dev/null || { echo "python3 required" >&2; exit 1; }
    # The Dockerfile pin this cell reuses: both stages, exactly this digest.
    [ "$(grep -c "FROM $HOLDER_BASE" "$HOLDER_DOCKERFILE")" -eq 2 ] \
        || { echo "holder base pin drifted" >&2; exit 1; }
    [ "$ITERS_A_DEFAULT" -eq 400 ] && [ "$ITERS_B_DEFAULT" -eq 250 ] \
        || { echo "ledger defaults drifted" >&2; exit 1; }
    st_kernel_lanes
    st_refuses "d1 driver" "" "--host" "--host bogus" "--host dev" \
               "--host dev --observer" "--host dev --observer /nonexistent" \
               "--host dev --observer /bin/true --token UPPER" \
               "--host dev --observer /bin/true --token -x" \
               "--host dev --observer /bin/true --iters-a 0" \
               "--host dev --observer /bin/true --iters-b 01" \
               "--host dev --observer /bin/true --duration x" \
               "--host dev --observer /bin/true --span 0" \
               "--host fedora-private --observer /bin/true" \
               "--host fedora-private --observer /bin/true --task-root /tmp" \
               "--host fedora-private --observer /bin/true --task-root /tmp --bundle-dir /tmp --bundle-dir /tmp" \
               "--bundle" "--bundle /tmp --bundle /tmp" "--bogus" "--keep --bogus"
    # The oracle call proves the copy-up from facts.log. The bracketed letter
    # keeps this grep from matching its own line.
    grep -q -- '--facts-log "\$FACT[S]"' "$0" \
        || { echo "oracle call lost --facts-log" >&2; exit 1; }
    grep -q -- '--b-pre-round2-pid "\$PID_B[3]"' "$0" \
        || { echo "oracle call lost --b-pre-round2-pid" >&2; exit 1; }
    grep -q -- '--span-profile "\$WORK/d1-span-b.jso[n]"' "$0" \
        || { echo "oracle call lost --span-profile" >&2; exit 1; }
    grep -q 'release_gate "\$PID_B3" "\$B3_GAT[E]"' "$0" \
        || { echo "round-2 twin gate is not released from the host" >&2; exit 1; }
    grep -q 'release_gate "\$PID_B2" "\$B2_GAT[E]"' "$0" \
        || { echo "second mapper gate is not released from the host" >&2; exit 1; }
    grep -q 'lower-stack-b=\$LOWER_STACK_[B]' "$0" \
        || { echo "facts lost the lower-stack-b depth" >&2; exit 1; }
    grep -q 'round2-passes-at-ma[p]=' "$0" \
        || { echo "the copy-up no longer waits for the spans to scan the round-2 twin" >&2; exit 1; }
    # The B2/twin ledger monotonic stamps the oracle's calls-before-watch
    # honesty proof reads from facts.log.
    grep -q 'b2-ledger-start-mono-n[s]=' "$0" \
        || { echo "facts lost the B2 ledger start stamp" >&2; exit 1; }
    grep -q 'b2-ledger-end-mono-n[s]=' "$0" \
        || { echo "facts lost the B2 ledger end stamp" >&2; exit 1; }
    grep -q 'twin-ledger-start-mono-n[s]=' "$0" \
        || { echo "facts lost the twin ledger start stamp" >&2; exit 1; }
    grep -q 'twin-ledger-end-mono-n[s]=' "$0" \
        || { echo "facts lost the twin ledger end stamp" >&2; exit 1; }
    st_help "--host dev --observer BIN" "--host fedora-private --task-root" \
                  "--bundle OUTDIR" "scp -r" "sudo -n true" "SUMMARY cell=D1" \
                  "--iters-a 400 --iters-b 250 --duration 30 --span 60"
    d1_stub_self_test
    python3 -I "$ORACLE" --self-test
    echo "docker-shared-layer-e2e self-test: OK"
    exit 0
}

d1_stub_self_test() {
    stub=$(mktemp -d "${TMPDIR:-/tmp}/p11scope-d1-stub-XXXXXX")
    # shellcheck disable=SC2064
    trap "rm -rf '$stub'" EXIT
    st_sudo_stubs
    st_dockerd_argv
    st_overlay_gate
    st_observer_sudo
    st_release_gate
    st_ledger 400
    st_bundle
    st_name_free d1-a-t
    # Cleanup trap: its own containers and image, nothing else.
    cat > "$stub/docker" <<'EOF'
#!/bin/sh
printf '%s\n' "docker $*" >> "$STUB_CALLS"
EOF
    chmod +x "$stub/docker"
    : > "$stub/calls.txt"
    # shellcheck disable=SC2034
    STUB_CALLS=$stub/calls.txt PRIVATE=0 PATH="$stub:$PATH" \
        D1_A=d1-a-t D1_B=d1-b-t D1_IMAGE=img:t IMAGE_CREATED=1 cleanup_owned \
        || { echo "cleanup_owned failed" >&2; exit 1; }
    grep -q "docker rm -f d1-a-t d1-b-t" "$stub/calls.txt" \
        || { echo "cleanup lost its container removal" >&2; exit 1; }
    grep -q "docker image rm -f img:t" "$stub/calls.txt" \
        || { echo "cleanup lost its image removal" >&2; exit 1; }
    : > "$stub/calls.txt"
    STUB_CALLS=$stub/calls.txt PRIVATE=0 PATH="$stub:$PATH" \
        D1_A=d1-a-t D1_B=d1-b-t D1_IMAGE=img:t IMAGE_CREATED= cleanup_owned \
        || { echo "cleanup_owned failed" >&2; exit 1; }
    grep -q "docker rm -f d1-a-t d1-b-t" "$stub/calls.txt" \
        || { echo "cleanup lost its container removal" >&2; exit 1; }
    if grep -q "docker image rm" "$stub/calls.txt"; then
        echo "cleanup removed an image it did not create" >&2; exit 1
    fi
    unset IMAGE_CREATED
    st_daemon_stop
    # Counting log waiter: the restarted container must print its 2nd LEDGER.
    cat > "$stub/docker" <<'EOF'
#!/bin/sh
if [ "$1" = "logs" ]; then printf '%s\n' "$STUB_LOGS"; exit 0; fi
echo "unexpected docker call: $*" >&2; exit 1
EOF
    chmod +x "$stub/docker"
    STUB_LOGS="READY pid=1
LEDGER one
READY pid=1
LEDGER two" PRIVATE=0 PATH="$stub:$PATH" wait_docker_log_count c '^LEDGER ' 2 1 \
        || { echo "two LEDGER lines missed" >&2; exit 1; }
    if STUB_LOGS="READY pid=1
LEDGER one" PRIVATE=0 PATH="$stub:$PATH" wait_docker_log_count c '^LEDGER ' 2 1 \
            >/dev/null 2>&1; then
        echo "one LEDGER line counted as two" >&2
        exit 1
    fi
    st_cgroup_and_mounts
    # Timed-inventory passes: pass summary lines only, never progress lines.
    WORK=$stub
    printf '%s\n' 'p11scope: sweeping 440 process maps (cap 256)...' \
        'p11scope: pass 0: 256 scanned (1 maps-matched; 0 native, 256 scan-pinned)' \
        'p11scope: pass 0: 24 gaps (0 budget refusals, 0 suppressed)' \
        'p11scope: pass 1: 254 scanned (1 maps-matched; 0 native, 254 scan-pinned)' > "$stub/span.err"
    [ "$(pass_count span)" -eq 2 ] || { echo "pass count $(pass_count span), want 2" >&2; exit 1; }
    [ "$(pass_count absent)" -eq 0 ] || { echo "a missing capture counted passes" >&2; exit 1; }
    wait_passes span 999999 2 || { echo "two completed passes missed" >&2; exit 1; }
    if wait_passes span 999999 3 >/dev/null 2>&1; then
        echo "an exited capture waited for a third pass" >&2
        exit 1
    fi
    rm -rf "$stub"
    trap - EXIT
}

# ------------------------------------------------------------------ run path

# Its own containers and image, nothing else (the trap calls this).
cleanup_owned() {
    dcli rm -f "$D1_A" "$D1_B" >/dev/null 2>&1 || true
    if [ -n "${IMAGE_CREATED-}" ]; then
        dcli image rm -f "$D1_IMAGE" >/dev/null 2>&1 || true
    fi
}

# CLOCK_MONOTONIC nanoseconds (the observer's clock basis for
# `since_ns`): the B2/twin ledger start/end stamps let the oracle prove
# the ledgered calls completed before the span edge's watch began.
mono_ns() {
    python3 -I -c 'import time; print(time.clock_gettime_ns(time.CLOCK_MONOTONIC))'
}

cell_label() {
    echo "cell=D1 host=${HOST-none}"
}

keep_message() {
    echo "kept containers ${D1_A-} ${D1_B-} and image ${D1_IMAGE-} (--keep): delete with: docker rm -f ${D1_A-} ${D1_B-}; docker image rm -f ${D1_IMAGE-}" >&2
}

cleanup() {
    container_cleanup
}

wait_docker_log_count() {
    i=0
    while [ "$i" -lt "$(($4 * 2))" ]; do
        n=$(dcli logs "$1" 2>&1 | grep -c "$2" || true)
        if [ "${n:-0}" -ge "$3" ]; then
            return 0
        fi
        sleep 0.5
        i=$((i + 1))
    done
    echo "container $1 never printed $3 x $2" >&2
    return 1
}

start_inventory() {
    # -v: per-pass stderr lines are verbose-only (pass 0's headline excepted);
    # pass_count/wait_passes need every pass's line. The JSON (-o) is unchanged.
    obs inventory --system --identity-backend "$2" --duration "$3" --caller-metadata none \
        -v -o "$4" >"$WORK/$1.out" 2>"$WORK/$1.err" &
    CAPTURE_PIDS="${CAPTURE_PIDS-} $!"
    STARTED_PID=$!
}

# Completed passes of a timed inventory. It prints no capture readiness
# line; pass 0's summary line means its anchors are held.
pass_count() {
    n=$(grep -c '^p11scope: pass [0-9]*: [0-9]* scanned' "$WORK/$1.err" 2>/dev/null) || true
    printf '%s\n' "${n:-0}"
}

wait_passes() {
    i=0
    while [ "$i" -lt 360 ]; do
        [ "$(pass_count "$1")" -lt "$3" ] || return 0
        kill -0 "$2" 2>/dev/null || break
        sleep 0.5
        i=$((i + 1))
    done
    echo "capture $1 completed $(pass_count "$1") passes, want $3" >&2
    grep -v 'deep-scanning' "$WORK/$1.err" | tail -20 >&2
    return 1
}

# A second process in B maps the provider after the copy-up, so it maps the
# upper copy while B's first process keeps the lower one. The driver
# releases its gate after both spanning legs admit it, so its one
# ledgered round counts fresh calls on the upper edge.
start_second_mapper() {
    dcli exec "$D1_B" sh -c "SOFTHSM2_CONF=/tmp/softhsm2.conf exec $GATED $PROVIDER_PATH $B2_ITERS 200 $B2_GATE" \
        >"$WORK/b2.log" 2>&1 &
    CAPTURE_PIDS="${CAPTURE_PIDS-} $!"
}

# A second pre-copy-up mapper in B: it maps the lower copy (like B's first
# process) and holds at its own gate until the driver releases it from the
# host after the copy-up, so its in-span round measures the stale ledger:
# counted on the old edge where scanned, honestly gapped where not.
start_round2_mapper() {
    dcli exec "$D1_B" sh -c "SOFTHSM2_CONF=/tmp/softhsm2.conf exec $GATED $PROVIDER_PATH $ITERS_B 200 $B3_GATE" \
        >"$WORK/b3.log" 2>&1 &
    CAPTURE_PIDS="${CAPTURE_PIDS-} $!"
}

HOST=
OBSERVER=
IMAGE=
TOKEN=
ITERS_A=$ITERS_A_DEFAULT
ITERS_B=$ITERS_B_DEFAULT
DURATION=$DURATION_DEFAULT
SPAN=$SPAN_DEFAULT
TASK_ROOT=
BUNDLE_DIR=
WORK_OPT=
KEEP=0
BUNDLE_OUT=

while [ "$#" -gt 0 ]; do
    case $1 in
        --self-test) [ "$#" -eq 1 ] || usage; self_test ;;
        -h|--help) usage ;;
        --host) [ "$#" -ge 2 ] || usage; [ -z "$HOST" ] || usage; HOST=$2; shift 2 ;;
        --observer) [ "$#" -ge 2 ] || usage; [ -z "$OBSERVER" ] || usage; OBSERVER=$2; shift 2 ;;
        --image) [ "$#" -ge 2 ] || usage; [ -z "$IMAGE" ] || usage; IMAGE=$2; shift 2 ;;
        --token) [ "$#" -ge 2 ] || usage; [ -z "$TOKEN" ] || usage; TOKEN=$2; shift 2 ;;
        --iters-a) [ "$#" -ge 2 ] || usage; ITERS_A=$2; shift 2 ;;
        --iters-b) [ "$#" -ge 2 ] || usage; ITERS_B=$2; shift 2 ;;
        --duration) [ "$#" -ge 2 ] || usage; DURATION=$2; shift 2 ;;
        --span) [ "$#" -ge 2 ] || usage; SPAN=$2; shift 2 ;;
        --task-root) [ "$#" -ge 2 ] || usage; [ -z "$TASK_ROOT" ] || usage; TASK_ROOT=$2; shift 2 ;;
        --bundle-dir) [ "$#" -ge 2 ] || usage; [ -z "$BUNDLE_DIR" ] || usage; BUNDLE_DIR=$2; shift 2 ;;
        --work) [ "$#" -ge 2 ] || usage; [ -z "$WORK_OPT" ] || usage; WORK_OPT=$2; shift 2 ;;
        --keep) KEEP=1; shift ;;
        --bundle) [ "$#" -ge 2 ] || usage; [ -z "$BUNDLE_OUT" ] || usage; BUNDLE_OUT=$2; shift 2 ;;
        *) echo "unknown argument: $1" >&2; usage ;;
    esac
done

[ -z "$BUNDLE_OUT" ] || {
    [ -z "$HOST$OBSERVER$TASK_ROOT$BUNDLE_DIR$WORK_OPT" ] && [ "$KEEP" -eq 0 ] || usage
    [ ! -e "$BUNDLE_OUT" ] || { echo "bundle dir $BUNDLE_OUT already exists" >&2; exit 2; }
    [ -z "$TOKEN" ] || valid_token "$TOKEN" || usage
    TOKEN=${TOKEN:-$(date +%s)-$$}
    valid_token "$TOKEN" || usage
    D1_IMAGE=${IMAGE:-p11scope-ctr-shared:$TOKEN}
    PRIVATE=0
    for command in docker python3 sha256sum; do
        command -v "$command" >/dev/null || { echo "$command required" >&2; exit 3; }
    done
    mkdir -p "$BUNDLE_OUT"
    WORK=$BUNDLE_OUT
    FACTS=$BUNDLE_OUT/bundle.log
    : >"$FACTS"
    build_image "$D1_IMAGE" || { echo "image build failed" >&2; exit 1; }
    save_bundle "$BUNDLE_OUT" "$D1_IMAGE" || { echo "bundle save failed" >&2; exit 1; }
    say "BUNDLE dir=$BUNDLE_OUT image=$D1_IMAGE"
    exit 0
}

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
valid_count "$ITERS_A" || usage
valid_count "$ITERS_B" || usage
valid_count "$DURATION" || usage
valid_count "$SPAN" || usage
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
for command in docker python3 stat sha256sum awk grep; do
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
    WORK=$(mktemp -d "${TMPDIR:-/tmp}/p11scope-d1-XXXXXX")
    chmod 0700 "$WORK"
fi
FACTS=$WORK/facts.log
SUMMARY_JSONL=$WORK/summary.jsonl
: >"$FACTS"
: >"$SUMMARY_JSONL"
. scripts/cleanup-traps.sh

D1_A=d1-a-$TOKEN
D1_B=d1-b-$TOKEN
if [ "$PRIVATE" -eq 1 ] && [ -z "$IMAGE" ]; then
    [ -f "$BUNDLE_DIR/image-name.txt" ] || unrun "bundle $BUNDLE_DIR has no image-name.txt"
    D1_IMAGE=$(cat "$BUNDLE_DIR/image-name.txt")
else
    D1_IMAGE=${IMAGE:-p11scope-ctr-shared:$TOKEN}
fi
CAPTURE_PIDS=

fact "cell=D1 host=$HOST token=$TOKEN date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
fact "observer=$OBSERVER sha256=$(sha256sum "$OBSERVER" | awk '{print $1}')"
fact "image=$D1_IMAGE containers=$D1_A,$D1_B iters=$ITERS_A,$ITERS_B duration=$DURATION span=$SPAN"
fact "kernel=$(uname -sr) $(uname -m)"
LANE=$(lane_for_kernel "$(uname -r)") || unrun "kernel $(uname -r) has no R4 lane row"
fact "lane=$LANE"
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

docker_info=$(dcli info --format '{{.Driver}} {{.ServerVersion}}' 2>/dev/null) \
    || unrun "docker info failed"
fact "docker-info=$docker_info"
cgroup_driver=$(dcli info --format '{{.CgroupDriver}}' 2>/dev/null) \
    || unrun "docker info failed"
fact "cgroup-driver=$cgroup_driver"
docker_root=$(dcli info --format '{{.DockerRootDir}}' 2>/dev/null) \
    || unrun "docker info failed"
fact "docker-root=$docker_root backing-fs=$(stat -f -c '%T' "$docker_root" 2>/dev/null)"
require_overlay2 || unrun "storage driver is not overlay2/overlayfs; D1 rows are overlay-specific"
grep -E ' overlay ' /proc/mounts | head -5 >>"$FACTS" || true
assert_name_free "$D1_A" || unrun "container $D1_A already exists"
assert_name_free "$D1_B" || unrun "container $D1_B already exists"
# Owned from here: names proven free, so anything the trap removes below
# was created by this run. Anything before this point that refuses must
# delete nothing.
OWNED=1
IMAGE_BEFORE_ID=$(dcli inspect --format '{{.Id}}' "$D1_IMAGE" 2>/dev/null || true)
if [ "$PRIVATE" -eq 1 ]; then
    load_bundle "$D1_IMAGE" || unrun "bundle load failed"
    fact "downloads: none (bundle load only)"
else
    build_image "$D1_IMAGE" || fail_cell "image build failed"
    fact "downloads: base $HOLDER_BASE; apt archive packages per $HOLDER_DOCKERFILE (gcc, softhsm2; unpinned, repeatable not bit-reproducible)"
fi
fact "image-id=$(dcli inspect --format '{{.Id}}' "$D1_IMAGE")"
IMAGE_AFTER_ID=$(dcli inspect --format '{{.Id}}' "$D1_IMAGE" 2>/dev/null || true)
if [ -n "$IMAGE_AFTER_ID" ] && [ "$IMAGE_BEFORE_ID" != "$IMAGE_AFTER_ID" ]; then
    IMAGE_CREATED=1
fi

say "=== start containers A ($ITERS_A) and B ($ITERS_B) ==="
dcli run -d --name "$D1_A" "$D1_IMAGE" ledger "$ITERS_A" || fail_cell "container $D1_A failed to start"
dcli run -d --name "$D1_B" "$D1_IMAGE" ledger "$ITERS_B" || fail_cell "container $D1_B failed to start"
wait_docker_log "$D1_A" '^READY ' 120 || fail_cell "container $D1_A never became ready"
wait_docker_log "$D1_B" '^READY ' 120 || fail_cell "container $D1_B never became ready"
PID_A=$(container_pid "$D1_A") || fail_cell "no pid for $D1_A"
PID_B_PRE=$(container_pid "$D1_B") || fail_cell "no pid for $D1_B"
CG_A=$(cg_of_pid "$PID_A") || fail_cell "no cgroup for $D1_A"
CG_B=$(cg_of_pid "$PID_B_PRE") || fail_cell "no cgroup for $D1_B"
fact "pid-a=$PID_A cgroup-a=$CG_A pid-b-pre=$PID_B_PRE cgroup-b=$CG_B"
fact "cid-a=$(dcli inspect --format '{{.Id}}' "$D1_A") cid-b=$(dcli inspect --format '{{.Id}}' "$D1_B")"
STAT_A_PRE=$(prov_stat "$PID_A") || fail_cell "cannot stat A provider"
STAT_B_PRE=$(prov_stat "$PID_B_PRE") || fail_cell "cannot stat B provider"
SHA_A_PRE=$(prov_sha "$PID_A") || fail_cell "cannot hash A provider"
SHA_B_PRE=$(prov_sha "$PID_B_PRE") || fail_cell "cannot hash B provider"
[ -n "$SHA_A_PRE" ] && [ -n "$SHA_B_PRE" ] || fail_cell "empty provider hash"
fact "stat-a-pre=$STAT_A_PRE sha-a-pre=$SHA_A_PRE"
LOWER_STACK_B=$(lower_stack_of_pid "$PID_B_PRE") || fail_cell "no lower stack for $D1_B"
fact "stat-b-pre=$STAT_B_PRE sha-b-pre=$SHA_B_PRE lower-stack-b=$LOWER_STACK_B"
[ "$SHA_A_PRE" = "$SHA_B_PRE" ] || fail_cell "A and B provider bytes differ pre-copy-up"
UPPER_A=$(upper_of_pid "$PID_A") || fail_cell "no overlay upper layer for $D1_A"
UPPER_B=$(upper_of_pid "$PID_B_PRE") || fail_cell "no overlay upper layer for $D1_B"
fact "upper-a=$UPPER_A upper-b=$UPPER_B"
[ "$UPPER_A" != "$UPPER_B" ] || fail_cell "A and B share one upper layer"
if upper_has "$UPPER_A"; then fail_cell "A provider is already in its upper layer"; fi
if upper_has "$UPPER_B"; then fail_cell "B provider is already in its upper layer"; fi

say "=== pre-copy-up captures ==="
run_inventory kernel "$WORK/d1-pre-kernel.json" || fail_cell "pre kernel inventory failed"
run_inventory userspace "$WORK/d1-pre-userspace.json" || fail_cell "pre userspace inventory failed"
start_profile pre-a "$CG_A" "$DURATION" "$WORK/d1-pre-a.json"
PID_CAP_A=$STARTED_PID
start_profile pre-b "$CG_B" "$DURATION" "$WORK/d1-pre-b.json"
PID_CAP_B=$STARTED_PID
wait_ready pre-a "$PID_CAP_A" || fail_cell "pre profile A never became ready"
wait_ready pre-b "$PID_CAP_B" || fail_cell "pre profile B never became ready"
release_gate "$PID_A" || fail_cell "gate release failed for $D1_A"
release_gate "$PID_B_PRE" || fail_cell "gate release failed for $D1_B"
wait_docker_log "$D1_A" '^LEDGER ' "$DURATION" || fail_cell "A ledger never completed"
kill -0 "$PID_CAP_A" 2>/dev/null || fail_cell "A ledger completed outside the capture window"
wait_docker_log "$D1_B" '^LEDGER ' "$DURATION" || fail_cell "B ledger never completed"
kill -0 "$PID_CAP_B" 2>/dev/null || fail_cell "B ledger completed outside the capture window"
wait "$PID_CAP_A" || fail_cell "pre profile A failed"
wait "$PID_CAP_B" || fail_cell "pre profile B failed"
reclaim_root_output "$WORK/d1-pre-a.json" "$WORK/d1-pre-b.json" || fail_cell "cannot reclaim pre profiles"
save_logs "$D1_A" "$WORK/logs-a-pre.txt" || fail_cell "cannot read $D1_A logs"
save_logs "$D1_B" "$WORK/logs-b-pre.txt" || fail_cell "cannot read $D1_B logs"
ledger_is "$WORK/logs-a-pre.txt" "$ITERS_A" || fail_cell "A ledger is not 6x$ITERS_A"
ledger_is "$WORK/logs-b-pre.txt" "$ITERS_B" || fail_cell "B ledger is not 6x$ITERS_B"
grep -h '^LEDGER ' "$WORK/logs-a-pre.txt" "$WORK/logs-b-pre.txt" >>"$FACTS"

say "=== spanning captures: anchors opened before the copy-up ==="
start_inventory span-kernel kernel "$SPAN" "$WORK/d1-span-kernel.json"
PID_SPAN_K=$STARTED_PID
start_inventory span-userspace userspace "$SPAN" "$WORK/d1-span-userspace.json"
PID_SPAN_U=$STARTED_PID
wait_passes span-kernel "$PID_SPAN_K" 1 || fail_cell "spanning kernel capture never completed pass 0"
wait_passes span-userspace "$PID_SPAN_U" 1 || fail_cell "spanning userspace capture never completed pass 0"

say "=== round-2 twin in B maps the lower copy (gate held) ==="
start_round2_mapper
wait_file_line "$WORK/b3.log" '^READY ' 60 || fail_cell "round-2 twin in $D1_B never became ready"
PID_B3=$(pid_in_cgroup_with "$CG_B" "$B3_GATE") || fail_cell "no host pid for the round-2 twin"
maps_provider "$PID_B3" || fail_cell "round-2 twin does not map the provider"
STAT_B3=$(prov_stat "$PID_B3") || fail_cell "cannot stat the round-2 twin's provider"
[ "$STAT_B3" = "$STAT_B_PRE" ] || fail_cell "round-2 twin does not map the lower copy (stat $STAT_B3, want $STAT_B_PRE)"
fact "pid-b3=$PID_B3 stat-b3=$STAT_B3"
# Let the spans settle on the twin before the copy-up, so that its hooks and
# the ones of the old file are the same.
R2M_K0=$(pass_count span-kernel)
R2M_U0=$(pass_count span-userspace)
fact "round2-passes-at-map=$R2M_K0,$R2M_U0"
wait_passes span-kernel "$PID_SPAN_K" "$((R2M_K0 + 2))" \
    || fail_cell "spanning kernel capture ran fewer than two passes after the round-2 twin mapped"
wait_passes span-userspace "$PID_SPAN_U" "$((R2M_U0 + 2))" \
    || fail_cell "spanning userspace capture ran fewer than two passes after the round-2 twin mapped"

say "=== cgroup profile of B spanning the copy-up ==="
start_profile d1-span-b "$CG_B" "$SPAN" "$WORK/d1-span-b.json"
PID_SPAN_P=$!
wait_ready d1-span-b "$PID_SPAN_P" || fail_cell "span profile of B never became ready"

say "=== same-bytes copy-up in B only (OQ5) ==="
STAT_B_COPY_PRE=$(prov_stat "$PID_B_PRE") || fail_cell "cannot re-stat B provider"
dcli exec "$D1_B" sh -c 'p=/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so; cp "$p" /tmp/p && cat /tmp/p > "$p" && rm /tmp/p' \
    || fail_cell "copy-up exec failed in $D1_B"
STAT_B_POST=$(prov_stat "$PID_B_PRE") || fail_cell "cannot stat B provider after copy-up"
SHA_B_POST=$(prov_sha "$PID_B_PRE") || fail_cell "cannot hash B provider after copy-up"
STAT_A_CHECK=$(prov_stat "$PID_A") || fail_cell "cannot re-stat A provider"
fact "stat-b-copy-pre=$STAT_B_COPY_PRE stat-b-post=$STAT_B_POST sha-b-post=$SHA_B_POST stat-a-check=$STAT_A_CHECK"
upper_has "$UPPER_B" || fail_cell "copy-up left no provider in B's upper layer"
if upper_has "$UPPER_A"; then fail_cell "A provider was copied up during B copy-up"; fi
UPPER_STAT_B=$(upper_stat "$UPPER_B") || fail_cell "cannot stat B upper provider"
UPPER_SHA_B=$(upper_sha "$UPPER_B") || fail_cell "cannot hash B upper provider"
fact "upper-stat-b=$UPPER_STAT_B upper-sha-b=$UPPER_SHA_B"
[ "$UPPER_SHA_B" = "$SHA_B_PRE" ] || fail_cell "B upper provider bytes differ (not same-bytes)"
[ "$SHA_B_POST" = "$SHA_B_PRE" ] || fail_cell "copy-up changed bytes (not same-bytes)"
[ "$STAT_A_CHECK" = "$STAT_A_PRE" ] || fail_cell "A provider moved during B copy-up"

say "=== release the round-2 twin's gate (it ledgers while B2 is set up) ==="
release_gate "$PID_B3" "$B3_GATE" || fail_cell "gate release failed for the round-2 twin"
fact "twin-ledger-start-mono-ns=$(mono_ns) span-passes-at-twin-start=$(pass_count span-kernel),$(pass_count span-userspace)"

say "=== second mapper in B maps the upper copy ==="
start_second_mapper
wait_file_line "$WORK/b2.log" '^READY ' 60 || fail_cell "second mapper in $D1_B never became ready"
PID_B2=$(pid_in_cgroup_with "$CG_B" "$B2_GATE") || fail_cell "no host pid for the second mapper"
maps_provider "$PID_B2" || fail_cell "second mapper does not map the provider"
maps_provider "$PID_B_PRE" || fail_cell "B's first process no longer maps the provider"
STAT_B2=$(prov_stat "$PID_B2") || fail_cell "cannot stat the second mapper's provider"
SPAN_K0=$(pass_count span-kernel)
SPAN_U0=$(pass_count span-userspace)
fact "pid-b2=$PID_B2 stat-b2=$STAT_B2 span-passes-at-b2-ready=$SPAN_K0,$SPAN_U0"
wait_passes span-kernel "$PID_SPAN_K" "$((SPAN_K0 + 2))" \
    || fail_cell "spanning kernel capture ran fewer than two passes after the second mapper"
wait_passes span-userspace "$PID_SPAN_U" "$((SPAN_U0 + 2))" \
    || fail_cell "spanning userspace capture ran fewer than two passes after the second mapper"
say "=== release the second mapper's gate (one fresh round on the upper edge) ==="
release_gate "$PID_B2" "$B2_GATE" || fail_cell "gate release failed for the second mapper"
fact "b2-ledger-start-mono-ns=$(mono_ns) span-passes-at-b2-start=$(pass_count span-kernel),$(pass_count span-userspace)"
wait_file_line "$WORK/b2.log" '^LEDGER ' 60 || fail_cell "second mapper ledger never completed"
ledger_is "$WORK/b2.log" "$B2_ITERS" || fail_cell "second mapper ledger is not 6x$B2_ITERS"
fact "b2-ledger-end-mono-ns=$(mono_ns) span-passes-at-b2-end=$(pass_count span-kernel),$(pass_count span-userspace)"
grep -h '^LEDGER ' "$WORK/b2.log" >>"$FACTS"
kill -0 "$PID_SPAN_P" 2>/dev/null || fail_cell "span profile of B ended before the second mapper ledgered"
say "=== round-2 twin ledger completes inside the span ==="
wait_file_line "$WORK/b3.log" '^LEDGER ' 60 || fail_cell "round-2 twin ledger never completed"
ledger_is "$WORK/b3.log" "$ITERS_B" || fail_cell "round-2 twin ledger is not 6x$ITERS_B"
fact "twin-ledger-end-mono-ns=$(mono_ns) span-passes-at-twin-end=$(pass_count span-kernel),$(pass_count span-userspace)"
grep -h '^LEDGER ' "$WORK/b3.log" >>"$FACTS"
kill -0 "$PID_SPAN_P" 2>/dev/null || fail_cell "span profile of B ended before the round-2 twin ledgered"
R2_K0=$(pass_count span-kernel)
R2_U0=$(pass_count span-userspace)
fact "round2-passes-at-ledger=$R2_K0,$R2_U0"
wait_passes span-kernel "$PID_SPAN_K" "$((R2_K0 + 2))" \
    || fail_cell "spanning kernel capture ran fewer than two passes after the round-2 ledger"
wait_passes span-userspace "$PID_SPAN_U" "$((R2_U0 + 2))" \
    || fail_cell "spanning userspace capture ran fewer than two passes after the round-2 ledger"
if ! maps_provider "$PID_B2" || ! maps_provider "$PID_B_PRE" || ! maps_provider "$PID_B3"; then
    fail_cell "a B mapper stopped mapping the provider inside the span"
fi
wait "$PID_SPAN_K" || fail_cell "spanning kernel capture failed"
wait "$PID_SPAN_U" || fail_cell "spanning userspace capture failed"
wait "$PID_SPAN_P" || fail_cell "span profile of B failed"
for span in d1-span-kernel d1-span-userspace d1-span-b; do
    reclaim_root_output "$WORK/$span.json" || fail_cell "cannot reclaim $span"
    python3 -I -c 'import json,sys; json.load(open(sys.argv[1]))' "$WORK/$span.json" \
        || fail_cell "$span is not valid JSON"
done
fact "span-passes-total=$(pass_count span-kernel),$(pass_count span-userspace)"

say "=== restart B so it maps the upper copy ==="
dcli restart "$D1_B" >/dev/null || fail_cell "restart failed for $D1_B"
i=0
while [ "$(save_logs "$D1_B" "$WORK/logs-b-post.txt" && grep -c '^READY ' "$WORK/logs-b-post.txt")" -lt 2 ] \
        && [ "$i" -lt 240 ]; do
    sleep 0.5
    i=$((i + 1))
done
[ "$(grep -c '^READY ' "$WORK/logs-b-post.txt")" -ge 2 ] || fail_cell "restarted $D1_B never became ready"
PID_B_POST=$(container_pid "$D1_B") || fail_cell "no pid for restarted $D1_B"
CG_B_POST=$(cg_of_pid "$PID_B_POST") || fail_cell "no cgroup for restarted $D1_B"
STAT_B_RESTART=$(prov_stat "$PID_B_POST") || fail_cell "cannot stat restarted B provider"
SHA_B_RESTART=$(prov_sha "$PID_B_POST") || fail_cell "cannot hash restarted B provider"
UPPER_B_RESTART=$(upper_of_pid "$PID_B_POST") || fail_cell "no overlay upper layer for restarted $D1_B"
UPPER_STAT_B_RESTART=$(upper_stat "$UPPER_B_RESTART") || fail_cell "cannot stat restarted B upper provider"
fact "pid-b-post=$PID_B_POST cgroup-b-post=$CG_B_POST stat-b-restart=$STAT_B_RESTART sha-b-restart=$SHA_B_RESTART upper-b-restart=$UPPER_B_RESTART upper-stat-b-restart=$UPPER_STAT_B_RESTART"
[ "$UPPER_B_RESTART" = "$UPPER_B" ] || fail_cell "restarted B has upper layer $UPPER_B_RESTART, want $UPPER_B"
[ "$UPPER_STAT_B_RESTART" = "$UPPER_STAT_B" ] || fail_cell "restarted B upper provider is $UPPER_STAT_B_RESTART, want $UPPER_STAT_B"
[ "$SHA_B_RESTART" = "$SHA_B_PRE" ] || fail_cell "restarted B bytes differ"

say "=== fresh captures after the restart ==="
run_inventory kernel "$WORK/d1-fresh-kernel.json" || fail_cell "fresh kernel inventory failed"
run_inventory userspace "$WORK/d1-fresh-userspace.json" || fail_cell "fresh userspace inventory failed"
start_profile post-b "$CG_B_POST" "$DURATION" "$WORK/d1-post-b.json"
PID_CAP_BP=$STARTED_PID
wait_ready post-b "$PID_CAP_BP" || fail_cell "post profile B never became ready"
release_gate "$PID_B_POST" || fail_cell "gate release failed for restarted $D1_B"
wait_docker_log_count "$D1_B" '^LEDGER ' 2 "$DURATION" || fail_cell "restarted B ledger never completed"
kill -0 "$PID_CAP_BP" 2>/dev/null || fail_cell "restarted B ledger completed outside the capture window"
wait "$PID_CAP_BP" || fail_cell "post profile B failed"
reclaim_root_output "$WORK/d1-post-b.json" || fail_cell "cannot reclaim post profile B"
save_logs "$D1_B" "$WORK/logs-b-post.txt" || fail_cell "cannot read restarted $D1_B logs"
awk '/^READY /{n++} n>=2' "$WORK/logs-b-post.txt" >"$WORK/logs-b-post-run.txt"
ledger_is "$WORK/logs-b-post-run.txt" "$ITERS_B" || fail_cell "restarted B ledger is not 6x$ITERS_B"
grep -h '^LEDGER ' "$WORK/logs-b-post.txt" >>"$FACTS"

say "=== oracle ==="
if python3 -I "$ORACLE" copy-up --lane "$LANE" \
        --pre-kernel "$WORK/d1-pre-kernel.json" \
        --pre-userspace "$WORK/d1-pre-userspace.json" \
        --span-kernel "$WORK/d1-span-kernel.json" \
        --span-userspace "$WORK/d1-span-userspace.json" \
        --fresh-kernel "$WORK/d1-fresh-kernel.json" \
        --fresh-userspace "$WORK/d1-fresh-userspace.json" \
        --pre-profile-a "$WORK/d1-pre-a.json" \
        --pre-profile-b "$WORK/d1-pre-b.json" \
        --post-profile-b "$WORK/d1-post-b.json" \
        --span-profile "$WORK/d1-span-b.json" \
        --pid-a "$PID_A" --pid-b-pre "$PID_B_PRE" --pid-b-span "$PID_B2" \
        --pid-b-post "$PID_B_POST" \
        --iters-a "$ITERS_A" --iters-b "$ITERS_B" --iters-b2 "$B2_ITERS" \
        --facts-log "$FACTS" \
        --b-pre-round2-pid "$PID_B3" \
        >"$WORK/oracle.json" 2>"$WORK/oracle.err"; then
    cat "$WORK/oracle.json" >>"$SUMMARY_JSONL"
    cat "$WORK/oracle.json" >>"$FACTS"
    cat "$WORK/oracle.err" >>"$FACTS"
    pass_cell "D1 lane $LANE copy-up verdict recorded"
else
    cat "$WORK/oracle.err" >&2 || true
    cat "$WORK/oracle.err" >>"$FACTS" || true
    fail_cell "oracle refused the D1 evidence"
fi
