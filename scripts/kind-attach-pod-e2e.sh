#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
# Cell K2: attach-pod.sh against a kind pod, from the kind node container.
#
# A private kind cluster runs the test-only workloads (deploy/k8s/e2e/
# workloads.yaml, ledger-a plus the idle negative control). The kind node
# container is provisioned for scripts/attach-pod.sh, run there verbatim: a
# non-root user with passwordless sudo (sudo itself is installed into the
# node, a recorded download), kubectl with API access, the static observer
# and the attach tree layout (scripts/ beside lib.sh, the observer where
# attach-pod.sh looks). Legs, all through kind-e2e-oracle.py with
# --expect-observer nested (the node is a container, so the observer is
# always in a nested PID namespace):
#   primary  attach to ledger-a, release its gate from the node (never
#            kubectl/docker exec into the captured pod: runc exec stages
#            count as pid_descendant_gaps), count exactly 6x400
#   negative attach to idle: no module, no call, with a visibility line
#            from k8s-profile-entry proving the pod was seen
#   scan     attach to idle, then exec a ledger run inside it (the provider
#            is mapped AFTER attach): the controller releases the workload's
#            gate after its READY plus a settle delay, so discovery always
#            arms before the burst. Every ledger function must count exactly
#            its LEDGER successful value (leg counted-exact, whatever the
#            disclosure causes) or zero with a named disclosure for the miss
#            (legs absent/attached-zero); loss, partial counts and silent
#            zeros fail. Setup calls on other functions are allowed and
#            reported as extra_calls.
#
# The CONTROLLER runs every docker/kind/kubectl command below. Workers only run
# `sh $0 --self-test`, which is unprivileged (PATH stubs) and proves the arg
# refusals, the pins, the private kubeconfig, the cleanup trap and the oracle
# hooks.
set -eu
cd "$(dirname "$0")/.."
# shellcheck source=scripts/cell-lib.sh
. scripts/cell-lib.sh
# shellcheck source=scripts/pod-cell-lib.sh
. scripts/pod-cell-lib.sh

# Shared helpers first: the self-test below exercises the wait/dump
# functions, so they must exist before it runs.
. scripts/lib.sh

ORACLE=scripts/kind-e2e-oracle.py
HOLDER_DOCKERFILE=deploy/Dockerfile.holder
# Pinned base reused from deploy/Dockerfile.holder (both FROM lines); the
# self-test requires the Dockerfile to carry exactly this digest twice.
HOLDER_BASE=ubuntu:26.04@sha256:3595d7fc4286a33fad0fd853a4063e654287a9c3787437d7937c94ca3f7a804e
WORKLOADS=deploy/k8s/e2e/workloads.yaml
WL_NS=p11scope-e2e
K2_USER=p11k2
K2_ROOT=/opt/k2
# kind's node container exports KUBECONFIG=/etc/kubernetes/admin.conf, which
# only root can read; the caller's kubectl runs name the caller's own copy.
K2_KUBECONFIG=/home/p11k2/.kube/config
ITERS_A_DEFAULT=400
ITERS_SCAN_DEFAULT=250
DURATION_DEFAULT=30
NEG_DURATION_DEFAULT=5
# The scan twin covers an exec'd token init plus a 250-iteration ledger.
SCAN_DURATION_DEFAULT=90
# Settle between the scan workload's READY (provider mapped, setup done)
# and its gate release: discovery arms inside this window, so the burst
# never starts on unarmed probes. Anchored at READY, never at exec start:
# a fixed-from-exec sleep lets slow token init eat the margin (a 245/250
# partial on a 9s setup), while READY-anchored settle is guaranteed.
SCAN_SETTLE_DEFAULT=10

usage() {
    cat >&2 <<'EOF'
usage: scripts/kind-attach-pod-e2e.sh --observer BIN [options]
       scripts/kind-attach-pod-e2e.sh --self-test | --help

  Cell K2 driver. Private kind cluster + holder image + test workloads,
  node provisioned for attach-pod.sh, then the primary (ledger-a exact),
  negative (idle) and scan-limit (late provider) legs, all checked with
  scripts/kind-e2e-oracle.py --expect-observer nested.

  --observer BIN        static x86-64 p11scope binary, copied into the node
                        (reuse the K1 build target/x86_64-unknown-linux-musl/release/p11scope)
  --token TOKEN         run token, short [a-z0-9-] (default <time>-<pid>)
  --duration S          primary capture seconds (default 30)
  --node-image IMG      kind node image (default: kind's own; recorded)
  --work DIR            evidence directory (must not exist; default fresh 0700
                        under $TMPDIR)
  --keep                keep the cluster and images for debugging (prints the
                        delete commands)
  --self-test           unprivileged checks (PATH stubs, no docker/kind/kubectl)
  --help                this text

Exit codes: 0 PASS, 1 FAIL, 2 usage, 3 UNRUN (cell not run, see SUMMARY reason).
Every run prints a final SUMMARY line: SUMMARY cell=K2 verdict=... reason="...".

CONTROLLER (from the repo root; BIN = the K1-built static binary):
  sh scripts/kind-attach-pod-e2e.sh --observer BIN --token <TOKEN>
EOF
    exit 2
}

self_test() {
    [ "$#" -eq 0 ] || usage
    command -v python3 >/dev/null || { echo "python3 required" >&2; exit 1; }
    # The Dockerfile pin this cell reuses: both stages, exactly this digest.
    [ "$(grep -c "FROM $HOLDER_BASE" "$HOLDER_DOCKERFILE")" -eq 2 ] \
        || { echo "holder base pin drifted" >&2; exit 1; }
    [ "$(grep -c 'image: p11scope-holder:1$' "$WORKLOADS")" -eq 6 ] \
        || { echo "workloads.yaml lost an image anchor" >&2; exit 1; }
    for tree_file in scripts/attach-pod.sh scripts/k8s-profile-entry.sh \
                     scripts/lib.sh .release-rust-version; do
        [ -f "$tree_file" ] || { echo "node tree file missing: $tree_file" >&2; exit 1; }
    done
    [ "$ITERS_A_DEFAULT" -eq 400 ] && [ "$ITERS_SCAN_DEFAULT" -eq 250 ] \
        && [ "$SCAN_SETTLE_DEFAULT" -eq 10 ] \
        || { echo "ledger defaults drifted" >&2; exit 1; }
    st_refuses "k2 driver" "" "--observer" "--observer /nonexistent" \
               "--observer /bin/true --observer /bin/true" \
               "--observer /bin/true --token" \
               "--observer /bin/true --token UPPER" \
               "--observer /bin/true --token -x" \
               "--observer /bin/true --token $(printf 'a%.0s' 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41)" \
               "--observer /bin/true --duration 0" \
               "--observer /bin/true --duration 01" \
               "--observer /bin/true --duration x" \
               "--observer /bin/true --node-image" \
               "--observer /bin/true --work /tmp --work /tmp" \
               "--bogus" "--keep --bogus" "--self-test extra"
    st_help "--observer BIN" "kind-attach-pod-e2e.sh --observer" \
                  "SUMMARY cell=K2"
    python3 -I "$ORACLE" --self-test
    k2_stub_self_test
    echo "kind-attach-pod-e2e self-test: OK"
    exit 0
}

# Every docker/kind/kubectl/timeout call below is a PATH stub: no daemon, no
# network, no cluster. STUB_CALLS records each call; STUB_FAIL names one
# substring whose call fails; the STUB_*_CANNED vars shape the answers.
k2_stub_self_test() {
    stub=$(mktemp -d "${TMPDIR:-/tmp}/p11scope-k2-stub-XXXXXX")
    # shellcheck disable=SC2064
    trap "rm -rf '$stub'" EXIT
    : > "$stub/observer"
    chmod +x "$stub/observer"
    mkdir -p "$stub/work"
    : > "$stub/work/facts.log"
    st_pod_stubs
    : > "$stub/calls.txt"
    st_pod_cluster p11scope-k2-t
    # The holder build stages the K1 context and records the image id.
    : > "$stub/calls.txt"
    WORK=$stub/work FACTS=$stub/work/facts.log HOLD_IMAGE=img:t \
        STUB_CALLS=$stub/calls.txt PATH="$stub:$PATH" build_holder >/dev/null \
        || { echo "holder build refused" >&2; exit 1; }
    grep -q "docker build -q -f deploy/Dockerfile.holder -t img:t" "$stub/calls.txt" \
        || { echo "holder build argv drifted" >&2; exit 1; }
    grep -q "holder-image=img:t id=sha256:image-id-stub" "$stub/work/facts.log" \
        || { echo "holder image id not recorded" >&2; exit 1; }
    [ -f "$stub/work/context-holder/tests/fixtures/public-cli/gated.c" ] \
        || { echo "holder context lost gated.c" >&2; exit 1; }
    [ -f "$stub/work/context-holder/deploy/holder-entry.sh" ] \
        || { echo "holder context lost holder-entry.sh" >&2; exit 1; }
    if WORK=$stub/work FACTS=$stub/work/facts.log HOLD_IMAGE=img:t STUB_FAIL="build" \
            STUB_CALLS=$stub/calls.txt PATH="$stub:$PATH" build_holder >/dev/null 2>&1; then
        echo "failed holder build accepted" >&2
        exit 1
    fi
    STUB_FAIL=

    k2_provision_self_test "$stub"
    k2_capture_self_test "$stub"
    k2_oracle_self_test "$stub"
    k2_scan_self_test "$stub"
    k2_cleanup_self_test "$stub"
    rm -rf "$stub"
    trap - EXIT
}

# Node provisioning replays end to end against the stubs: the user, the sudo
# download, the sudoers file, kubectl both present and missing, the
# kubeconfig, and the attach tree layout.
k2_provision_self_test() {
    pst_stub=$1
    : > "$pst_stub/calls.txt"
    WORK=$pst_stub/work FACTS=$pst_stub/work/facts.log NODE=node-stub \
        OBSERVER=$pst_stub/observer STUB_NODE_KUBECTL=1 STUB_CALLS=$pst_stub/calls.txt \
        PATH="$pst_stub:$PATH" provision_node \
        || { echo "provisioning refused" >&2; exit 1; }
    for marker in "useradd -m -s /bin/sh p11k2" "apt-get install -y sudo" \
                  "/etc/sudoers.d/p11k2" "chmod 440" "sudo -n true" \
                  "admin.conf" "wait --for=condition=Ready" \
                  "get pod ledger-a" \
                  "exec node-stub sh -c command -v kubectl" \
                  "/opt/k2/scripts/attach-pod.sh" "/opt/k2/scripts/lib.sh" \
                  "/opt/k2/target/release/p11scope"; do
        grep -q "$marker" "$pst_stub/calls.txt" \
            || { echo "provisioning lost: $marker" >&2; exit 1; }
    done
    # kind's node container exports KUBECONFIG=/etc/kubernetes/admin.conf
    # (root-only), so every kubectl the caller runs must name its own copy:
    # the default-config probe and attach-pod.sh both get it explicitly.
    grep -q "docker exec -u p11k2 -e KUBECONFIG=/home/p11k2/.kube/config node-stub kubectl -n p11scope-e2e get pod ledger-a" \
        "$pst_stub/calls.txt" \
        || { echo "default-config probe inherits the node's root-only KUBECONFIG" >&2; exit 1; }
    : > "$pst_stub/calls.txt"
    WORK=$pst_stub/work NODE=node-stub STUB_CALLS=$pst_stub/calls.txt PATH="$pst_stub:$PATH" \
        start_attach k2-t ledger-a 5 /tmp/k2-t.json
    wait "$STARTED_PID" || { echo "stubbed attach failed" >&2; exit 1; }
    grep -q "docker exec -u p11k2 -e KUBECONFIG=/home/p11k2/.kube/config -w /opt/k2 node-stub sh /opt/k2/scripts/attach-pod.sh" \
        "$pst_stub/calls.txt" \
        || { echo "attach-pod.sh inherits the node's root-only KUBECONFIG" >&2; exit 1; }
    grep -q "node-sudo-version=1.9.16p2-1" "$pst_stub/work/facts.log" \
        || { echo "sudo download version not recorded" >&2; exit 1; }
    grep -q "node-kubectl=Client Version: v0.0.0-stub (node image)" "$pst_stub/work/facts.log" \
        || { echo "node kubectl version not recorded" >&2; exit 1; }
    if grep -q "docker cp .*/usr/local/bin/kubectl" "$pst_stub/calls.txt"; then
        echo "present node kubectl was overwritten" >&2
        exit 1
    fi
    # Missing node kubectl: the host's is copied in and recorded.
    : > "$pst_stub/calls.txt"
    WORK=$pst_stub/work FACTS=$pst_stub/work/facts.log NODE=node-stub \
        OBSERVER=$pst_stub/observer STUB_NODE_KUBECTL=0 STUB_CALLS=$pst_stub/calls.txt \
        PATH="$pst_stub:$PATH" provision_node \
        || { echo "provisioning without node kubectl refused" >&2; exit 1; }
    grep -q "docker cp .*/usr/local/bin/kubectl" "$pst_stub/calls.txt" \
        || { echo "missing node kubectl was not copied in" >&2; exit 1; }
    grep -q "(copied from host" "$pst_stub/work/facts.log" \
        || { echo "copied kubectl not recorded" >&2; exit 1; }
    # Each provisioning step fails the run, never skipped silently.
    for step in useradd "apt-get" "sudoers.d" "sudo -n true" "admin.conf" \
                "condition=Ready" "attach-pod.sh"; do
        if WORK=$pst_stub/work FACTS=$pst_stub/work/facts.log NODE=node-stub \
                OBSERVER=$pst_stub/observer STUB_NODE_KUBECTL=1 STUB_FAIL="$step" \
                STUB_CALLS=$pst_stub/calls.txt PATH="$pst_stub:$PATH" provision_node \
                >/dev/null 2>&1; then
            echo "failed provisioning step accepted: $step" >&2
            exit 1
        fi
    done
    STUB_FAIL=
    # A failed in-node wait dumps the namespace's pods and events
    # through the host kubectl before refusing.
    : > "$pst_stub/calls.txt"
    if WORK=$pst_stub/work FACTS=$pst_stub/work/facts.log NODE=node-stub \
            OBSERVER=$pst_stub/observer STUB_NODE_KUBECTL=1 \
            STUB_FAIL="wait --for=condition=Ready" \
            STUB_CALLS=$pst_stub/calls.txt PATH="$pst_stub:$PATH" provision_node \
            >"$pst_stub/provision-fail.out" 2>&1; then
        echo "failed in-node wait accepted" >&2
        exit 1
    fi
    STUB_FAIL=
    grep -q "workloads never became Ready inside the node" "$pst_stub/provision-fail.out" \
        || { echo "in-node wait failure went unnamed" >&2; exit 1; }
    grep -q "kubectl -n p11scope-e2e get pods -o wide" "$pst_stub/calls.txt" \
        || { echo "in-node wait lost the wide pod listing" >&2; exit 1; }
    grep -q "kubectl -n p11scope-e2e get events --sort-by=.metadata.creationTimestamp" \
        "$pst_stub/calls.txt" \
        || { echo "in-node wait lost the namespace events" >&2; exit 1; }
}

# Capture waiters, pod identity and the LEDGER rule, all without a cluster.
k2_capture_self_test() {
    stub=$1
    st_pod_capture
    st_ledger 400
    # Report fetch: kind mounts the node's /tmp as tmpfs, which `docker cp`
    # cannot read, so the report is streamed out with `docker exec cat`; a
    # missing or empty report fails the capture.
    : > "$stub/calls.txt"
    (sleep 0 &
     STUB_NODE_FILE='{"schema":"stub"}' WORK=$stub/work NODE=node-stub \
        STUB_CALLS=$stub/calls.txt PATH="$stub:$PATH" \
        finish_attach fetch /tmp/k2-fetch.json "$stub/work/k2-fetch.json" $!) \
        || { echo "report fetch refused" >&2; exit 1; }
    [ "$(cat "$stub/work/k2-fetch.json")" = '{"schema":"stub"}' ] \
        || { echo "report fetch lost the node report" >&2; exit 1; }
    for fetch_bad in "" " "; do
        rm -f "$stub/work/k2-fetch-bad.json"
        if (sleep 0 &
            STUB_NODE_FILE=$fetch_bad WORK=$stub/work NODE=node-stub \
                STUB_CALLS=$stub/calls.txt PATH="$stub:$PATH" \
                finish_attach fetch /tmp/k2-fetch.json "$stub/work/k2-fetch-bad.json" $!) \
                >/dev/null 2>&1; then
            echo "missing or empty node report accepted: '$fetch_bad'" >&2
            exit 1
        fi
    done
    # Scan workload and gate: the workload exec carries no gate of its own
    # (the burst must not start on unarmed probes), and the gate is a
    # separate controller touch after READY; a failed touch fails the run.
    : > "$stub/calls.txt"
    WORK=$stub/work STUB_CALLS=$stub/calls.txt PATH="$stub:$PATH" \
        start_scan_workload
    wait "$SCAN_EXEC_PID" || { echo "stubbed scan workload failed" >&2; exit 1; }
    grep -q "kubectl -n p11scope-e2e exec idle -- sh -c exec holder-entry ledger 250" \
        "$stub/calls.txt" \
        || { echo "scan workload argv drifted" >&2; exit 1; }
    if grep "kubectl " "$stub/calls.txt" | grep -q "sleep"; then
        echo "scan workload still carries its own gate sleep" >&2
        exit 1
    fi
    : > "$stub/calls.txt"
    STUB_CALLS=$stub/calls.txt PATH="$stub:$PATH" release_scan_gate \
        || { echo "gate release refused" >&2; exit 1; }
    grep -q "kubectl -n p11scope-e2e exec idle -- touch /tmp/gate" \
        "$stub/calls.txt" \
        || { echo "gate release missed the pod path" >&2; exit 1; }
    if STUB_FAIL="touch" STUB_CALLS=$stub/calls.txt PATH="$stub:$PATH" \
            release_scan_gate >/dev/null 2>&1; then
        echo "failed gate release accepted" >&2
        exit 1
    fi
    STUB_FAIL=
}

# The oracle hooks: the exact subcommand argv the legs use, and an oracle
# refusal fails the leg.
k2_oracle_self_test() {
    ost_stub=$1
    : > "$ost_stub/calls.txt"
    ORACLE=$ost_stub/oracle STUB_ORACLE_STATUS=0 STUB_CALLS=$ost_stub/calls.txt \
        oracle_profile "$ost_stub/k2.json" 400 >/dev/null \
        || { echo "profile hook refused" >&2; exit 1; }
    ORACLE=$ost_stub/oracle STUB_ORACLE_STATUS=0 STUB_CALLS=$ost_stub/calls.txt \
        oracle_negative "$ost_stub/k2-negative.json" "$ost_stub/doctor.err" >/dev/null \
        || { echo "negative hook refused" >&2; exit 1; }
    grep -q -- "--expect-observer nested profile-exact $ost_stub/k2.json 400" "$ost_stub/calls.txt" \
        || { echo "profile hook argv drifted" >&2; exit 1; }
    grep -q -- "--expect-observer nested negative $ost_stub/k2-negative.json $ost_stub/doctor.err" \
        "$ost_stub/calls.txt" || { echo "negative hook argv drifted" >&2; exit 1; }
    if ORACLE=$ost_stub/oracle STUB_ORACLE_STATUS=1 STUB_CALLS=$ost_stub/calls.txt \
            oracle_profile "$ost_stub/k2.json" 400 >/dev/null 2>&1; then
        echo "refusing profile oracle accepted" >&2
        exit 1
    fi
    if ORACLE=$ost_stub/oracle STUB_ORACLE_STATUS=1 STUB_CALLS=$ost_stub/calls.txt \
            oracle_negative "$ost_stub/k2-negative.json" "$ost_stub/doctor.err" >/dev/null 2>&1; then
        echo "refusing negative oracle accepted" >&2
        exit 1
    fi
}

# The scan-limit rule: the scan leg's report is judged against its own
# LEDGER line. Each ledger function must count exactly its LEDGER
# successful value (leg counted-exact, whatever the disclosure causes) or
# zero with a named disclosure for the miss (legs absent/attached-zero);
# loss, partial counts and silent zeros fail. The run3/run4 fixtures copy
# the live shapes (single vs doubled function tables, setup calls,
# causes); unknown causes are recorded, never gated.
k2_scan_self_test() {
    sst_stub=$1
    # The scan exec log the check reads the LEDGER line from: READY plus
    # one LEDGER line with the six gated.c functions at $2 successful each
    # ($2 = missing writes no LEDGER line; $3 = complete flag).
    scan_exec() {
        printf 'READY pid=14\n' >"$sst_stub/$1.log"
        if [ "$2" = "missing" ]; then
            return 0
        fi
        se_fns=""
        for name in C_GenerateRandom C_DigestInit C_Digest C_FindObjectsInit C_FindObjects C_FindObjectsFinal; do
            se_fns="$se_fns{\"name\":\"$name\",\"attempts\":$2,\"successful\":$2},"
        done
        se_fns=${se_fns%,}
        printf 'LEDGER {"schema":"p11scope/public-cli-ledger/v1","pid":14,"complete":%s,"functions":[%s]}\n' \
            "${3-true}" "$se_fns" >>"$sst_stub/$1.log"
    }
    # $1 base, $2 causes JSON, $3 calls in every ledger row, $4 modules JSON.
    scan_fixture() {
        cat > "$sst_stub/$1.json" <<EOF
{"pid_namespace":{"observer":"nested","kernel_pids":"initial","proc_pids":"observer"},"evidence":{"verdict_detail":"concrete_gap","gap_classes":{"observation":{"causes":$2,"status":"lossy"}}},"capture":{"scope":"cgroup","modules":$4},"functions":[{"calls":$3,"errors":0,"names":["C_GenerateRandom"]},{"calls":$3,"errors":0,"names":["C_DigestInit"]},{"calls":$3,"errors":0,"names":["C_Digest"]},{"calls":$3,"errors":0,"names":["C_FindObjectsInit"]},{"calls":$3,"errors":0,"names":["C_FindObjects"]},{"calls":$3,"errors":0,"names":["C_FindObjectsFinal"]}]}
EOF
    }
    # scan_pass BASE EXEC WANT_LEG: the shape must pass with that leg.
    scan_pass() {
        sp_out=$(PATH="$sst_stub:$PATH" scan_limit_check "$sst_stub/$1.json" "$sst_stub/$2.log" 2>"$sst_stub/$1.err") \
            || { echo "scan shape refused: $1 ($(cat "$sst_stub/$1.err"))" >&2; exit 1; }
        sp_leg=$(printf '%s' "$sp_out" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["leg"])')
        if [ "$sp_leg" != "$3" ]; then
            echo "scan leg is $sp_leg, want $3: $1" >&2
            exit 1
        fi
    }
    # scan_fail BASE EXEC WANT_REASON: the shape must fail naming that reason.
    scan_fail() {
        if PATH="$sst_stub:$PATH" scan_limit_check "$sst_stub/$1.json" "$sst_stub/$2.log" >/dev/null 2>"$sst_stub/$1.err"; then
            echo "scan shape accepted: $1" >&2
            exit 1
        fi
        if ! grep -q -F "$3" "$sst_stub/$1.err"; then
            echo "scan failure misnamed (want [$3]): $1 ($(cat "$sst_stub/$1.err"))" >&2
            exit 1
        fi
    }
    sst_provider='[{"path":"/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so"}]'
    scan_exec exec250 250
    scan_exec exec100 100
    scan_exec execmissing missing
    scan_exec execincomplete 250 false
    # Live run 3: single table, 250 each, nested discovery skip + exec gaps.
    scan_fixture run3 '["skipped","pid_namespace","pid_descendant_gaps"]' 250 "$sst_provider"
    # Live run 4: doubled tables (setup calls plus zero ledger rows, then
    # 250 ledger rows), six causes. Counts must sum across the duplicate
    # rows; the 16 setup calls are reported, never subtracted.
    cat > "$sst_stub/run4.json" <<'EOF'
{"pid_namespace":{"observer":"nested","kernel_pids":"initial","proc_pids":"observer"},"evidence":{"verdict_detail":"concrete_gap","gap_classes":{"observation":{"causes":["skipped","pid_namespace","unprotected_live_windows","discovery_truncated","loader_discovery","pid_descendant_gaps"],"status":"lossy"}}},"capture":{"scope":"cgroup","modules":[{"path":"/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so"}]},"functions":[{"calls":2,"errors":0,"names":["C_Initialize"]},{"calls":2,"errors":0,"names":["C_Finalize"]},{"calls":1,"errors":0,"names":["C_GetFunctionList"]},{"calls":3,"errors":0,"names":["C_GetSlotList"]},{"calls":3,"errors":0,"names":["C_GetTokenInfo"]},{"calls":1,"errors":0,"names":["C_InitPIN"]},{"calls":2,"errors":0,"names":["C_OpenSession"]},{"calls":2,"errors":0,"names":["C_Login"]},{"calls":0,"errors":0,"names":["C_GenerateRandom"]},{"calls":0,"errors":0,"names":["C_DigestInit"]},{"calls":0,"errors":0,"names":["C_Digest"]},{"calls":0,"errors":0,"names":["C_FindObjectsInit"]},{"calls":0,"errors":0,"names":["C_FindObjects"]},{"calls":0,"errors":0,"names":["C_FindObjectsFinal"]},{"calls":250,"errors":0,"names":["C_GenerateRandom"]},{"calls":250,"errors":0,"names":["C_DigestInit"]},{"calls":250,"errors":0,"names":["C_Digest"]},{"calls":250,"errors":0,"names":["C_FindObjectsInit"]},{"calls":250,"errors":0,"names":["C_FindObjects"]},{"calls":250,"errors":0,"names":["C_FindObjectsFinal"]}]}
EOF
    # A burst split across the attach: three functions exact, three zero.
    cat > "$sst_stub/split.json" <<'EOF'
{"pid_namespace":{"observer":"nested","kernel_pids":"initial","proc_pids":"observer"},"evidence":{"verdict_detail":"concrete_gap","gap_classes":{"observation":{"causes":["pid_namespace","unprotected_live_windows"],"status":"lossy"}}},"capture":{"scope":"cgroup","modules":[{"path":"/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so"}]},"functions":[{"calls":250,"errors":0,"names":["C_GenerateRandom"]},{"calls":250,"errors":0,"names":["C_DigestInit"]},{"calls":250,"errors":0,"names":["C_Digest"]},{"calls":0,"errors":0,"names":["C_FindObjectsInit"]},{"calls":0,"errors":0,"names":["C_FindObjects"]},{"calls":0,"errors":0,"names":["C_FindObjectsFinal"]}]}
EOF
    scan_fixture live '["pid_namespace","unprotected_live_windows"]' 250 "$sst_provider"
    scan_fixture absent '["pid_namespace","pid_descendant_gaps","discovery","slots"]' 0 '[]'
    scan_fixture silent '["pid_namespace"]' 0 '[]'
    scan_fixture exec-only '["pid_namespace","pid_descendant_gaps"]' 0 '[]'
    scan_fixture silent-attached '["pid_namespace","pid_descendant_gaps"]' 0 "$sst_provider"
    scan_fixture attached-zero '["pid_namespace","unprotected_live_windows","skipped"]' 0 "$sst_provider"
    scan_fixture exact '["pid_namespace"]' 250 "$sst_provider"
    scan_fixture bogus '["pid_namespace","totally_bogus_future_cause"]' 250 "$sst_provider"
    scan_fixture partial '["pid_namespace"]' 100 "$sst_provider"
    scan_fixture ledgermismatch '["skipped","pid_namespace","pid_descendant_gaps"]' 250 "$sst_provider"
    scan_fixture ledger100 '["pid_namespace","skipped"]' 100 "$sst_provider"
    scan_fixture lossexact '["pid_namespace","event_loss"]' 250 "$sst_provider"
    scan_fixture losszero '["pid_namespace","event_loss"]' 0 '[]'
    scan_fixture nonumbering '["discovery"]' 0 '[]'
    # Duplicate rows for one function sum: 100 + 150 per ledger function
    # is exact, so a max-for-sum count would refuse it.
    python3 -I - "$sst_stub/run3.json" "$sst_stub/dupsum.json" <<'PY'
import json, sys
document = json.load(open(sys.argv[1], encoding="utf-8"))
rows = []
for row in document["functions"]:
    rows.append(dict(row, calls=100))
    rows.append(dict(row, calls=150))
document["functions"] = rows
json.dump(document, open(sys.argv[2], "w", encoding="utf-8"))
PY
    # A ledger function whose counted calls all returned errors is not the
    # ledger's successful calls; errors on setup rows stay recorded only.
    python3 -I - "$sst_stub/run4.json" "$sst_stub/ledgererr.json" "$sst_stub/setuperr.json" <<'PY'
import json, sys
document = json.load(open(sys.argv[1], encoding="utf-8"))
ledger = json.loads(json.dumps(document))
for row in ledger["functions"]:
    if row["names"] == ["C_Digest"] and row["calls"] == 250:
        row["errors"] = 1
json.dump(ledger, open(sys.argv[2], "w", encoding="utf-8"))
setup = json.loads(json.dumps(document))
for row in setup["functions"]:
    if row["names"] == ["C_Login"]:
        row["errors"] = 2
json.dump(setup, open(sys.argv[3], "w", encoding="utf-8"))
PY
    scan_pass run4 exec250 counted-exact
    scan_pass run3 exec250 counted-exact
    scan_pass live exec250 counted-exact
    scan_pass exact exec250 counted-exact
    scan_pass bogus exec250 counted-exact
    scan_pass absent exec250 absent
    scan_pass attached-zero exec250 attached-zero
    scan_pass ledger100 exec100 counted-exact
    scan_pass dupsum exec250 counted-exact
    scan_pass setuperr exec250 counted-exact
    scan_fail ledgererr exec250 "scan ledger errors"
    for cause in discovery slots unprotected_live_windows skipped; do
        scan_fixture "only-$cause" "[\"pid_namespace\",\"$cause\"]" 0 '[]'
        scan_pass "only-$cause" exec250 absent
    done
    for bad in silent exec-only silent-attached; do
        scan_fail "$bad" exec250 "late provider silently zero"
    done
    scan_fail partial exec250 "partial scan count"
    # A partial names its disclosure causes, so the next undercount carries
    # its context instead of bare counts.
    scan_fail partial exec250 "(causes ['pid_namespace'])"
    scan_fail split exec250 "partial scan count"
    scan_fail ledgermismatch exec100 "partial scan count"
    scan_fail lossexact exec250 "scan loss"
    scan_fail losszero exec250 "scan loss"
    # A nested capture without its pid_namespace cause is not this cell.
    scan_fail nonumbering exec250 "nested capture without its pid_namespace cause"
    # Without the scan leg's LEDGER line there is nothing to compare with.
    scan_fail run3 execmissing "scan ledger"
    scan_fail run3 execincomplete "scan ledger incomplete"
    # The run 4 verdict reports the ledger total plus the setup calls, never
    # subtracted: 1500 counted, 16 extra.
    rv4_out=$(PATH="$sst_stub:$PATH" scan_limit_check "$sst_stub/run4.json" "$sst_stub/exec250.log") \
        || { echo "run4 verdict refused" >&2; exit 1; }
    printf '%s' "$rv4_out" | python3 -I -c '
import json, sys
verdict = json.load(sys.stdin)
assert verdict["leg"] == "counted-exact", verdict
assert verdict["counted_calls"] == 1500, verdict
assert sum(verdict["extra_calls"].values()) == 16, verdict
assert verdict["extra_calls"]["C_Login"] == 2, verdict
assert verdict["errors"] == 0, verdict
assert verdict["modules"] == 1, verdict
assert set(verdict["ledger"]) == {"C_GenerateRandom", "C_DigestInit", "C_Digest", "C_FindObjectsInit", "C_FindObjects", "C_FindObjectsFinal"}, verdict
assert set(verdict["ledger"].values()) == {250}, verdict
' || { echo "run4 verdict content wrong: $rv4_out" >&2; exit 1; }
}

# Cleanup deletes its own cluster and image, keeps nothing by default, and
# the --keep path prints the exact delete commands.
k2_cleanup_self_test() {
    stub=$1
    st_pod_cleanup "img:t"
}

# ------------------------------------------------------------------ run path

cell_label() {
    echo "cell=K2"
}

build_holder() {
    holder_pin_ok || return 1
    stage_holder_context "$WORK/context-holder"
    timeout --signal=TERM --kill-after=10s 1200s \
        docker build -q -f "$HOLDER_DOCKERFILE" -t "$HOLD_IMAGE" "$HCTX" || return 1
    HOLD_ID=$(docker inspect --format '{{.Id}}' "$HOLD_IMAGE") \
        || { echo "holder image id failed" >&2; return 1; }
    fact "holder-image=$HOLD_IMAGE id=$HOLD_ID base=$HOLDER_BASE"
}

# Provision the node container for attach-pod.sh: a non-root caller with
# passwordless sudo (sudo is installed into the node, a recorded download),
# kubectl with API access, and the attach tree (scripts beside lib.sh, the
# observer where attach-pod.sh looks). kubectl is already on the node image;
# the host's is copied in only if that ever changes.
provision_node() {
    docker exec "$NODE" sh -c 'id p11k2 2>/dev/null || useradd -m -s /bin/sh p11k2' \
        || { echo "node user setup failed" >&2; return 1; }
    docker exec "$NODE" sh -c 'apt-get update && apt-get install -y sudo' \
        >"$WORK/apt-sudo.log" 2>&1 || { echo "node sudo install failed" >&2; return 1; }
    SUDO_VERSION=$(docker exec "$NODE" dpkg-query -W -f='${Version}\n' sudo) \
        || { echo "node sudo version failed" >&2; return 1; }
    [ -n "$SUDO_VERSION" ] || { echo "node sudo has no version" >&2; return 1; }
    fact "node-sudo-version=$SUDO_VERSION (apt download; see apt-sudo.log)"
    docker exec "$NODE" sh -c 'echo "p11k2 ALL=(ALL) NOPASSWD: ALL" > /etc/sudoers.d/p11k2; chmod 440 /etc/sudoers.d/p11k2' \
        || { echo "node sudoers setup failed" >&2; return 1; }
    docker exec -u "$K2_USER" "$NODE" sudo -n true \
        || { echo "node passwordless sudo failed" >&2; return 1; }
    # `command` is a shell builtin: probe through the node's shell, never
    # bare through exec (a bare probe always fails, forcing the copy branch
    # even when the node image ships kubectl).
    if docker exec "$NODE" sh -c 'command -v kubectl' >/dev/null 2>&1; then
        NODE_KUBECTL=$(docker exec "$NODE" kubectl version --client) \
            || { echo "node kubectl version failed" >&2; return 1; }
        fact "node-kubectl=$NODE_KUBECTL (node image)"
    else
        HOST_KUBECTL=$(command -v kubectl) \
            || { echo "host kubectl missing" >&2; return 1; }
        docker cp "$HOST_KUBECTL" "$NODE:/usr/local/bin/kubectl" \
            || { echo "kubectl copy into the node failed" >&2; return 1; }
        NODE_KUBECTL=$(docker exec "$NODE" kubectl version --client) \
            || { echo "node kubectl version failed" >&2; return 1; }
        fact "node-kubectl=$NODE_KUBECTL (copied from host $HOST_KUBECTL)"
    fi
    docker exec "$NODE" sh -c "mkdir -p /home/p11k2/.kube && cp /etc/kubernetes/admin.conf $K2_KUBECONFIG && chown -R p11k2 /home/p11k2/.kube" \
        || { echo "node kubeconfig setup failed" >&2; return 1; }
    docker exec -u "$K2_USER" "$NODE" kubectl --kubeconfig "$K2_KUBECONFIG" \
        -n "$WL_NS" wait --for=condition=Ready pod --all --timeout=240s \
        || { dump_pod_scheduling "$WL_NS"; echo "workloads never became Ready inside the node" >&2; return 1; }
    # attach-pod.sh resolves kubectl through the caller's environment: prove
    # that path, not just the explicit --kubeconfig one.
    docker exec -u "$K2_USER" -e "KUBECONFIG=$K2_KUBECONFIG" "$NODE" kubectl -n "$WL_NS" get pod ledger-a >/dev/null \
        || { echo "default node kubeconfig cannot read pods" >&2; return 1; }
    docker exec "$NODE" mkdir -p "$K2_ROOT/scripts" "$K2_ROOT/target/release" \
        || { echo "node tree setup failed" >&2; return 1; }
    docker cp scripts/attach-pod.sh "$NODE:$K2_ROOT/scripts/attach-pod.sh" || return 1
    docker cp scripts/k8s-profile-entry.sh "$NODE:$K2_ROOT/scripts/k8s-profile-entry.sh" || return 1
    docker cp scripts/lib.sh "$NODE:$K2_ROOT/scripts/lib.sh" || return 1
    docker cp .release-rust-version "$NODE:$K2_ROOT/.release-rust-version" || return 1
    docker cp "$OBSERVER" "$NODE:$K2_ROOT/target/release/p11scope" || return 1
    docker exec "$NODE" chmod -R a+rX "$K2_ROOT" \
        || { echo "node tree permissions failed" >&2; return 1; }
    docker exec -u "$K2_USER" "$NODE" sh -c "test -x $K2_ROOT/target/release/p11scope && test -f $K2_ROOT/scripts/lib.sh" \
        || { echo "node tree unreadable to $K2_USER" >&2; return 1; }
    fact "node-tree=$K2_ROOT scripts=attach-pod.sh,k8s-profile-entry.sh,lib.sh observer=target/release/p11scope"
}

wait_file_line() {
    wf_i=0
    while [ "$wf_i" -lt $(($3 * 2)) ]; do
        grep -q "$2" "$1" 2>/dev/null && return 0
        sleep 0.5
        wf_i=$((wf_i + 1))
    done
    echo "$1 never printed $2" >&2
    return 1
}

# The late-provider rule: the scan leg's report is judged against its own
# LEDGER line (the exec log). Each ledger function must count exactly its
# LEDGER successful value -- summed across duplicate rows -- or zero. All
# exact passes as counted-exact whatever the disclosure causes; all zero
# passes only with a disclosure naming the miss (the late provider never
# attached, or attached after the burst); any other shape fails as a
# partial count, a false failure rather than a false pass, as the K3
# boundary does. Loss fails every leg; every other cause is recorded in
# the verdict, never gated, so a new disclosure cause cannot refuse a
# good run the way the frozen vocabulary did.
scan_limit_check() {
    python3 -I - "$1" "$2" <<'PY'
import json, sys
report_path, exec_path = sys.argv[1], sys.argv[2]
# Loss: the observation dropped, corrupted or unattributed counted data,
# so the numbers are untrustworthy even when they match. Any of these
# observation causes (src/render.rs gap_classes, :1403-1508) refuses the
# leg, whatever the counts.
SCAN_LOSS_CAUSES = {
    "event_loss",             # render.rs:1439 (oracle gates == 0)
    "discovery_ring_loss",    # render.rs:1471
    "in_flight_at_end",       # render.rs:1425 (oracle gates == 0)
    "attach_failures",        # render.rs:1415
    "provider_changed",       # render.rs:1446 (R-39: later calls unjoined)
    "kernel_control",         # render.rs:1449 ("loss, never attribution")
    "discovery_state_failures",  # render.rs:1472
    "discovery_read_failures",   # render.rs:1477
    "task_uprobe_link_losses",   # render.rs:1483
    "start_insert_failures",  # render.rs:1440
    "unmatched_returns",      # render.rs:1441
    "rv_update_failures",     # render.rs:1442
    "malformed_records",      # render.rs:1445
    "scheduling.terminal_drain_truncated",  # render.rs:1490
    "scheduling.sink_dropped_bytes",        # render.rs:1495
    "trace_truncated",        # render.rs:1500
}
# A zero leg is honest only with a disclosure naming the miss (R-42/R-45:
# a silent zero still fails): the late provider never attached -- nothing
# discovered, planned or scanned, modules or subjects skipped -- or it
# attached after the burst -- a live window, a loader race, truncated
# discovery records.
SCAN_ZERO_DISCLOSURE = {
    "discovery",              # render.rs:1403 no modules discovered
    "slots",                  # render.rs:1404 no slots planned
    "scan_unavailable",       # render.rs:1405 no scan ran
    "modules_skipped",        # render.rs:1410 discovery skipped modules
    "skipped",                # render.rs:1416 named evidence.skipped entries
    "unprotected_live_windows",  # render.rs:1466 live attach window
    "discovery_truncated",    # render.rs:1482 discovery records truncated
    "loader_discovery",       # render.rs:1489 loader timing unproven
}
ledgers = []
with open(exec_path, encoding="utf-8") as handle:
    for line in handle:
        if line.startswith("LEDGER "):
            ledgers.append(json.loads(line[len("LEDGER "):]))
if len(ledgers) != 1:
    raise SystemExit(f"scan ledger ambiguous: want 1 LEDGER line in {exec_path}, got {len(ledgers)}")
ledger = ledgers[0]
if ledger.get("complete") is not True:
    raise SystemExit("scan ledger incomplete: the burst never finished")
expected = {row["name"]: row["successful"] for row in ledger.get("functions") or []}
if not expected:
    raise SystemExit("scan ledger names no functions")
document = json.load(open(report_path, encoding="utf-8"))
causes = set(document["evidence"]["gap_classes"]["observation"]["causes"])
if "pid_namespace" not in causes:
    raise SystemExit("nested capture without its pid_namespace cause")
loss = causes & SCAN_LOSS_CAUSES
if loss:
    raise SystemExit(f"scan loss refuses the leg: {sorted(loss)}")
counted = {name: 0 for name in expected}
ledger_errors = {name: 0 for name in expected}
extra_calls = {}
for row in document["functions"]:
    for name in row["names"]:
        if name in counted:
            counted[name] += row["calls"]
            ledger_errors[name] += row["errors"]
        else:
            extra_calls[name] = extra_calls.get(name, 0) + row["calls"]
extra_calls = {name: calls for name, calls in extra_calls.items() if calls}
errors = sum(row["errors"] for row in document["functions"])
modules = document["capture"]["modules"]
exact = [name for name in expected if 0 < expected[name] == counted[name]]
zero = [name for name in expected if counted[name] == 0]
if len(exact) == len(expected):
    # The ledger counts successful calls; a counted call that returned an
    # error is not one of them (errors on setup rows stay recorded only).
    errored = {name: value for name, value in ledger_errors.items() if value}
    if errored:
        raise SystemExit(f"scan ledger errors: {errored} on ledger functions")
    leg, disclosure = "counted-exact", []
elif len(zero) == len(expected):
    disclosure = sorted(causes & SCAN_ZERO_DISCLOSURE)
    if not disclosure:
        raise SystemExit(f"late provider silently zero: 0 calls, {len(modules)} module(s), causes {sorted(causes)}")
    leg = "absent" if not modules else "attached-zero"
else:
    raise SystemExit(f"partial scan count: {counted} vs ledger {expected} (causes {sorted(causes)})")
print(json.dumps({"check": "scan-limit", "ok": True, "leg": leg,
                  "ledger": expected, "counted": counted,
                  "counted_calls": sum(counted.values()),
                  "extra_calls": extra_calls, "errors": errors,
                  "modules": len(modules), "causes": sorted(causes),
                  "disclosure": disclosure}, sort_keys=True))
PY
}

oracle_negative() {
    python3 -I "$ORACLE" --expect-observer nested negative "$1" "$2"
}

# attach NAME POD DURATION NODE_OUT: background the node's attach-pod.sh; the
# capture's stdout/stderr land in WORK/NAME.{out,err}. STARTED_PID is the new
# local `docker exec`, which lives exactly as long as the capture in the node;
# CAPTURE_PIDS keeps every live one for cleanup.
start_attach() {
    docker exec -u "$K2_USER" -e "KUBECONFIG=$K2_KUBECONFIG" -w "$K2_ROOT" "$NODE" sh "$K2_ROOT/scripts/attach-pod.sh" \
        --pod "$2" --namespace "$WL_NS" -- --duration "$3" -o "$4" \
        >"$WORK/$1.out" 2>"$WORK/$1.err" &
    CAPTURE_PIDS="${CAPTURE_PIDS-} $!"
    STARTED_PID=$!
}

# start_scan_workload: exec the scan ledger inside the idle pod; the gate
# stays closed until release_scan_gate opens it, so the burst never starts
# on unarmed probes. The workload's stdout/stderr land in
# WORK/k2-scan-exec.log; SCAN_EXEC_PID is the local kubectl, kept in
# CAPTURE_PIDS for cleanup like every capture.
start_scan_workload() {
    kc -n "$WL_NS" exec idle -- sh -c "exec holder-entry ledger $ITERS_SCAN_DEFAULT" \
        >"$WORK/k2-scan-exec.log" 2>&1 &
    CAPTURE_PIDS="${CAPTURE_PIDS-} $!"
    SCAN_EXEC_PID=$!
}

# release_scan_gate: open the scan workload's gate from the controller, after
# its READY plus the settle delay. holder-entry deletes any pre-created gate
# at startup, so the touch must come after READY, never before the exec; the
# touch exec's own runc stages are expected in this leg (the workload itself
# is an exec) and excluded from the disclosure set.
release_scan_gate() {
    kc -n "$WL_NS" exec idle -- touch /tmp/gate
}

# finish_attach NAME NODE_OUT LOCAL PID: the capture must exit 0, then its
# report is streamed out of the node.
finish_attach() {
    fa_status=0
    wait "$4" || fa_status=$?
    [ "$fa_status" -eq 0 ] || {
        echo "capture $1 exited $fa_status" >&2
        cat "$WORK/$1.err" >&2
        return 1
    }
    # kind mounts the node's /tmp as tmpfs, which `docker cp` cannot read:
    # stream the report out instead, and refuse a missing or blank one.
    docker exec "$NODE" cat "$2" >"$3" || return 1
    grep -q '[^[:space:]]' "$3" || { echo "capture $1 wrote an empty report" >&2; return 1; }
}

# Its own cluster and image, nothing else (the trap calls this).
delete_owned() {
    [ -z "${CLUSTER_CREATED-}" ] || timeout --signal=TERM --kill-after=10s 300s \
        kind delete cluster --name "$CLUSTER" --kubeconfig "$KUBECONFIG" >/dev/null 2>&1 || true
    [ -z "${IMAGES_BUILT-}" ] || docker image rm -f "$HOLD_IMAGE" >/dev/null 2>&1 || true
}

keep_message() {
    [ -z "${CLUSTER_CREATED-}" ] || echo "kept cluster $CLUSTER (--keep): KUBECONFIG=$KUBECONFIG; delete with: kind delete cluster --name $CLUSTER --kubeconfig $KUBECONFIG" >&2
    [ -z "${IMAGES_BUILT-}" ] || echo "kept image $HOLD_IMAGE (--keep); delete with: docker image rm -f $HOLD_IMAGE" >&2
}

cleanup() {
    pod_cleanup
}

OBSERVER=
TOKEN=
DURATION=$DURATION_DEFAULT
NODE_IMAGE=
WORK_OPT=
KEEP=0

while [ "$#" -gt 0 ]; do
    case $1 in
        --observer) [ "$#" -ge 2 ] || usage; [ -z "$OBSERVER" ] || usage; OBSERVER=$2; shift 2 ;;
        --token) [ "$#" -ge 2 ] || usage; [ -z "$TOKEN" ] || usage; TOKEN=$2; shift 2 ;;
        --duration) [ "$#" -ge 2 ] || usage; DURATION=$2; shift 2 ;;
        --node-image) [ "$#" -ge 2 ] || usage; [ -z "$NODE_IMAGE" ] || usage; NODE_IMAGE=$2; shift 2 ;;
        --work) [ "$#" -ge 2 ] || usage; [ -z "$WORK_OPT" ] || usage; WORK_OPT=$2; shift 2 ;;
        --keep) KEEP=1; shift ;;
        --self-test) [ "$#" -eq 1 ] || usage; self_test ;;
        -h|--help) usage ;;
        *) echo "unknown argument: $1" >&2; usage ;;
    esac
done

[ -n "$OBSERVER" ] || usage
[ -x "$OBSERVER" ] || usage
[ -n "$TOKEN" ] || TOKEN=$(date +%s)-$$
valid_token "$TOKEN" || usage
valid_count "$DURATION" || usage

require_non_root_caller
[ "$(uname -m)" = x86_64 ] || { echo "the observer binary is x86-64 only" >&2; exit 1; }
for command in docker kind kubectl python3 timeout; do
    command -v "$command" >/dev/null || { echo "$command required" >&2; exit 1; }
done

CLUSTER=p11scope-k2-$TOKEN
HOLD_IMAGE=p11scope-k2-holder:$TOKEN
if [ -n "$WORK_OPT" ]; then
    [ ! -e "$WORK_OPT" ] || { echo "$WORK_OPT already exists" >&2; exit 1; }
    mkdir -m 0700 "$WORK_OPT"
    WORK=$(cd "$WORK_OPT" && pwd -P)
else
    WORK=$(mktemp -d "${TMPDIR:-/tmp}/p11scope-k2-XXXXXX")
fi
KUBECONFIG=$WORK/kubeconfig
export KUBECONFIG
FACTS=$WORK/facts.log
SUMMARY_JSONL=$WORK/summary.jsonl
: >"$SUMMARY_JSONL"
CLUSTER_CREATED=
IMAGES_BUILT=
CAPTURE_PIDS=
. scripts/cleanup-traps.sh

fact "cell=K2 token=$TOKEN date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
fact "observer=$OBSERVER sha256=$(sha256sum "$OBSERVER" | awk '{print $1}')"
fact "image=$HOLD_IMAGE duration=$DURATION"
record_tool_facts || unrun "tool versions unavailable"
assert_cluster_free "$CLUSTER" || unrun "cluster $CLUSTER already exists"

say "=== build holder image $HOLD_IMAGE ==="
# Set before the build, as for the cluster below: a build that fails or is
# interrupted half-way may already have tagged an image of this run.
IMAGES_BUILT=1
build_holder || unrun "holder image build failed"

say "=== create kind cluster $CLUSTER (private kubeconfig) ==="
# Set before create: a create killed half-way must still be deleted. The name
# was proven unused above and carries this run's token.
CLUSTER_CREATED=1
timeout --signal=TERM --kill-after=10s 900s kind create cluster --name "$CLUSTER" \
    --kubeconfig "$KUBECONFIG" --wait 180s \
    ${NODE_IMAGE:+--image "$NODE_IMAGE"} || unrun "kind cluster creation failed"
NODE=$(node_name) || unrun "kind cluster has no single node"
record_node_facts || unrun "node image identity unavailable"
say "=== load holder image ==="
timeout --signal=TERM --kill-after=10s 1200s \
    python3 -I scripts/kubernetes-runtime.py load-images --cluster "$CLUSTER" \
    ${NODE_IMAGE:+--node-image "$NODE_IMAGE"} "$HOLD_IMAGE" || unrun "image load failed"

say "=== apply workloads ==="
sed "s#image: p11scope-holder:1\$#image: $HOLD_IMAGE#" "$WORKLOADS" > "$WORK/workloads.yaml"
[ "$(grep -c "image: $HOLD_IMAGE" "$WORK/workloads.yaml")" -eq 6 ] \
    || unrun "workloads render lost an image anchor"
kc apply -f "$WORK/workloads.yaml" || unrun "workloads apply failed"
wait_for_workload_pods || unrun "workloads never became Ready"
wait_log ledger-a '^READY ' 120 || unrun "ledger-a never became ready"

say "=== provision the node for attach-pod.sh ==="
provision_node || unrun "node provisioning failed"

say "=== primary: attach to ledger-a, exactly 6x$ITERS_A_DEFAULT ==="
start_attach k2 ledger-a "$DURATION" /tmp/k2.json
PID_CAP=$STARTED_PID
wait_ready k2 "$PID_CAP" || fail_cell "primary capture never became ready"
release_pod ledger-a || fail_cell "gate release failed for ledger-a"
wait_log ledger-a '^LEDGER ' 120 || fail_cell "ledger-a ledger never completed"
kill -0 "$PID_CAP" 2>/dev/null || fail_cell "ledger-a ledger completed outside the capture window"
finish_attach k2 /tmp/k2.json "$WORK/k2.json" "$PID_CAP" || fail_cell "primary capture failed"
pod_ledger_is ledger-a "$ITERS_A_DEFAULT" || fail_cell "ledger-a ledger is not 6x$ITERS_A_DEFAULT"
grep -h '^LEDGER ' "$WORK/logs-ledger-a.txt" >>"$FACTS"
RESULT=$(oracle_profile "$WORK/k2.json" "$ITERS_A_DEFAULT") \
    || fail_cell "primary oracle refused"
record "$RESULT"

say "=== negative twin: attach to idle ==="
UID_IDLE=$(pod_uid idle) || fail_cell "no uid for idle"
start_attach k2-negative idle "$NEG_DURATION_DEFAULT" /tmp/k2-negative.json
PID_NEG=$STARTED_PID
wait_ready k2-negative "$PID_NEG" || fail_cell "negative capture never became ready"
finish_attach k2-negative /tmp/k2-negative.json "$WORK/k2-negative.json" "$PID_NEG" \
    || fail_cell "negative capture failed"
# The visibility line: attach-pod.sh prints no process counts, so the entry
# script proves the idle pod was seen and readable on the same node.
docker exec -u "$K2_USER" -w "$K2_ROOT" "$NODE" sudo -n env \
    "P11SCOPE_OBSERVER=$K2_ROOT/target/release/p11scope" \
    sh "$K2_ROOT/scripts/k8s-profile-entry.sh" --pod-uid "$UID_IDLE" --command doctor \
    >"$WORK/k2-doctor.out" 2>"$WORK/k2-doctor.err" || fail_cell "idle visibility probe failed"
RESULT=$(oracle_negative "$WORK/k2-negative.json" "$WORK/k2-doctor.err") \
    || fail_cell "negative oracle refused"
record "$RESULT"

say "=== scan-limit twin: a ledger mapped after attach is never silently zero ==="
start_attach k2-scan idle "$SCAN_DURATION_DEFAULT" /tmp/k2-scan.json
PID_SCAN=$STARTED_PID
wait_ready k2-scan "$PID_SCAN" || fail_cell "scan capture never became ready"
# The gate is released by the controller after READY plus the settle delay
# (holder-entry deletes any pre-created gate at startup, so the touch must
# come after READY); the workload and touch execs' runc stages are expected
# and excluded from the disclosure set.
start_scan_workload
EXEC_PID=$SCAN_EXEC_PID
wait_file_line "$WORK/k2-scan-exec.log" '^READY ' 120 \
    || fail_cell "scan ledger never became ready"
sleep "$SCAN_SETTLE_DEFAULT"
release_scan_gate >"$WORK/k2-scan-gate.log" 2>&1 \
    || fail_cell "scan gate release failed"
wait_file_line "$WORK/k2-scan-exec.log" '^LEDGER ' 120 \
    || fail_cell "scan ledger never completed"
kill -0 "$PID_SCAN" 2>/dev/null || fail_cell "scan ledger completed outside the capture window"
kill "$EXEC_PID" 2>/dev/null || true
ledger_is "$WORK/k2-scan-exec.log" "$ITERS_SCAN_DEFAULT" \
    || fail_cell "scan ledger is not 6x$ITERS_SCAN_DEFAULT"
grep -h '^LEDGER ' "$WORK/k2-scan-exec.log" >>"$FACTS"
finish_attach k2-scan /tmp/k2-scan.json "$WORK/k2-scan.json" "$PID_SCAN" \
    || fail_cell "scan capture failed"
RESULT=$(scan_limit_check "$WORK/k2-scan.json" "$WORK/k2-scan-exec.log" 2>"$WORK/k2-scan-check.err") \
    || fail_cell "scan-limit twin failed: $(cat "$WORK/k2-scan-check.err")"
record "$RESULT"
fact "scan-limit=$RESULT"

summarize PASS "K2 attach-pod from the kind node captured ledger-a exactly; idle negative and scan-limit twins held"
