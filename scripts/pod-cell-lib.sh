#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
# The self-test parts read $stub, which their callers set.
# shellcheck disable=SC2154
# Parts shared by the pod cells, cold-pod-e2e.sh and kind-attach-pod-e2e.sh.
# Source it from the repository root, after scripts/cell-lib.sh. The run paths
# use WORK, FACTS, NODE, WL_NS and SUMMARY_JSONL.

# stage_holder_context DIR: the minimal context of the holder image.
stage_holder_context() {
    HCTX=$1
    mkdir -p "$HCTX/tests/fixtures/public-cli" "$HCTX/deploy"
    cp tests/fixtures/public-cli/gated.c "$HCTX/tests/fixtures/public-cli/"
    cp tests/fixtures/pkcs11-types.h "$HCTX/tests/fixtures/"
    cp tests/fixtures/public-cli/patch-unmapped.c "$HCTX/tests/fixtures/public-cli/"
    cp deploy/holder-entry.sh "$HCTX/deploy/"
}

kc() {
    timeout --signal=TERM --kill-after=10s 300s kubectl "$@"
}

record() {
    printf '%s\n' "$1" | tee -a "$SUMMARY_JSONL"
}

assert_cluster_free() {
    clusters=$(kind get clusters 2>/dev/null) \
        || { echo "kind get clusters failed" >&2; return 1; }
    if printf '%s\n' "$clusters" | grep -Fqx "$1"; then
        echo "kind cluster $1 already exists; refusing to reuse or delete it" >&2
        return 1
    fi
}

# The cluster's single node (single-node cluster, exactly one line).
node_name() {
    nodes=$(kind get nodes --name "$CLUSTER" 2>/dev/null) \
        || { echo "kind get nodes failed" >&2; return 1; }
    [ "$(printf '%s\n' "$nodes" | grep -c .)" -eq 1 ] \
        || { echo "want exactly one node, got: $nodes" >&2; return 1; }
    printf '%s\n' "$nodes"
}

record_tool_facts() {
    kv=$(kind version) || { echo "kind version failed" >&2; return 1; }
    fact "kind-version=$kv"
    cv=$(kubectl version --client) || { echo "kubectl version failed" >&2; return 1; }
    fact "kubectl-version=$cv"
    di=$(docker info --format '{{.Driver}} {{.ServerVersion}}') \
        || { echo "docker info failed" >&2; return 1; }
    fact "docker-info=$di"
    cg=$(docker info --format '{{.CgroupDriver}}') \
        || { echo "docker info failed" >&2; return 1; }
    fact "cgroup-driver=$cg"
    dr=$(docker info --format '{{.DockerRootDir}}') \
        || { echo "docker info failed" >&2; return 1; }
    fact "docker-root=$dr backing-fs=$(stat -f -c '%T' "$dr" 2>/dev/null)"
    fact "kernel=$(uname -sr) $(uname -m)"
}

record_node_facts() {
    NODE_IMAGE_REF=$(docker inspect "$NODE" --format '{{.Config.Image}}') \
        || { echo "node image ref failed" >&2; return 1; }
    NODE_IMAGE_ID=$(docker inspect "$NODE" --format '{{.Image}}') \
        || { echo "node image id failed" >&2; return 1; }
    NODE_DIGESTS=$(docker image inspect "$NODE_IMAGE_REF" --format '{{.RepoDigests}}' 2>/dev/null || true)
    fact "node=$NODE image-ref=$NODE_IMAGE_REF image-id=$NODE_IMAGE_ID repo-digests=$NODE_DIGESTS"
}

wait_log() {
    wl_i=0
    while [ "$wl_i" -lt $(($3 * 2)) ]; do
        kc -n "$WL_NS" logs "$1" 2>/dev/null | grep -q "$2" && return 0
        sleep 0.5
        wl_i=$((wl_i + 1))
    done
    echo "pod $1 never printed $2" >&2
    kc -n "$WL_NS" logs "$1" >&2 || true
    return 1
}

pod_uid() {
    pu=$(kc -n "$WL_NS" get pod "$1" -o jsonpath='{.metadata.uid}') || return 1
    case $pu in ''|*[!0-9a-f-]*) echo "bad uid for $1: $pu" >&2; return 1 ;; esac
    printf '%s\n' "$pu"
}

# The pod's main pid as the node (and so the hostPID observer) numbers it.
node_pid() {
    np_cid=$(kc -n "$WL_NS" get pod "$1" -o jsonpath='{.status.containerStatuses[0].containerID}') \
        || return 1
    np_cid=${np_cid#containerd://}
    case $np_cid in ''|*[!0-9a-f]*) echo "bad container id for $1" >&2; return 1 ;; esac
    np=$(docker exec "$NODE" crictl inspect -o go-template --template '{{.info.pid}}' "$np_cid") \
        || return 1
    case $np in ''|*[!0-9]*) echo "bad node pid for $1: $np" >&2; return 1 ;; esac
    printf '%s\n' "$np"
}

# Create the workload's gate file from the node, through its own root: a
# `kubectl exec touch` would add short-lived processes to the captured pod,
# which the capture rightly counts as pid_descendant_gaps.
release_pod() {
    rel_pid=$(node_pid "$1") || return 1
    docker exec "$NODE" touch "/proc/$rel_pid/root/tmp/gate" || return 1
}

pod_ledger_is() {
    kc -n "$WL_NS" logs "$1" > "$WORK/logs-$1.txt" || return 1
    ledger_is "$WORK/logs-$1.txt" "$2" || {
        echo "$1 did not ledger $2 clean iterations" >&2
        return 1
    }
}

oracle_profile() {
    python3 -I "$ORACLE" --expect-observer nested profile-exact "$1" "$2"
}

# The EXIT trap of a pod cell, called first thing from its cleanup(). The cell
# says in delete_owned and keep_message what it made.
pod_cleanup() {
    CLEANUP_STATUS=$?
    trap - EXIT INT TERM
    set +e
    for capture_pid in ${CAPTURE_PIDS-}; do
        kill "$capture_pid" 2>/dev/null
    done
    if [ "${KEEP-0}" -eq 1 ]; then
        keep_message
    else
        delete_owned
    fi
    echo "evidence directory: ${WORK-unknown}" >&2
    exit "$CLEANUP_STATUS"
}

# ----------------------------------------------------------------- self-tests
# The callers set $stub (a fresh directory) for the functions below.

# Every docker/kind/kubectl/timeout call is a PATH stub: no daemon, no
# network, no cluster. STUB_CALLS records each call; STUB_FAIL names one
# substring whose call fails; the other STUB_* variables shape the answers.
st_pod_stubs() {
    cat > "$stub/timeout" <<'EOF'
#!/bin/sh
while [ $# -gt 0 ]; do
    case $1 in
        --signal=*|--kill-after=*) shift ;;
        --signal|--kill-after) shift 2 ;;
        -*) shift ;;
        *) break ;;
    esac
done
shift
exec "$@"
EOF
    cat > "$stub/docker" <<'EOF'
#!/bin/sh
printf '%s\n' "docker $*" >> "$STUB_CALLS"
if [ -n "${STUB_FAIL-}" ]; then
    case "$*" in *"$STUB_FAIL"*) exit 1 ;; esac
fi
case " $* " in
    *" dpkg-query "*) printf '%s\n' "1.9.16p2-1" ;;
    *" kubectl version --client"*) printf '%s\n' "Client Version: v0.0.0-stub" ;;
    *" command -v kubectl "*) [ "${STUB_NODE_KUBECTL-1}" = 1 ]; exit $? ;;
    *" crictl inspect "*) printf '%s\n' "${STUB_NODE_PID-1234}" ;;
    *" exec node-stub cat /tmp/"*)
        [ -n "${STUB_NODE_FILE-}" ] || exit 1
        printf '%s\n' "$STUB_NODE_FILE" ;;
    *"{{.Driver}} {{.ServerVersion}}"*) printf '%s\n' "overlayfs 29.8.1" ;;
    *"{{.CgroupDriver}}"*) printf '%s\n' "systemd" ;;
    *"{{.DockerRootDir}}"*) printf '%s\n' "/var/lib/docker" ;;
    *"{{.Config.Image}}"*) printf '%s\n' "kindest/node:stub" ;;
    *"{{.Image}}"*) printf '%s\n' "sha256:node-image-id-stub" ;;
    *"{{.RepoDigests}}"*) printf '%s\n' "[kindest/node@sha256:stubdigest]" ;;
    *"{{.Id}}"*) printf '%s\n' "sha256:image-id-stub" ;;
    *" build "*) printf '%s\n' "sha256:build-id-stub" ;;
esac
exit 0
EOF
    cat > "$stub/kind" <<'EOF'
#!/bin/sh
printf '%s\n' "kind $*" >> "$STUB_CALLS"
if [ -n "${STUB_FAIL-}" ]; then
    case "$*" in *"$STUB_FAIL"*) exit 1 ;; esac
fi
case " $* " in
    " get clusters "*) printf '%s\n' "${STUB_CLUSTERS-}" ;;
    " get nodes "*) printf '%s\n' "${STUB_NODES-}" ;;
esac
exit 0
EOF
    cat > "$stub/kubectl" <<'EOF'
#!/bin/sh
printf '%s\n' "kubectl $*" >> "$STUB_CALLS"
if [ -n "${STUB_FAIL-}" ]; then
    case "$*" in *"$STUB_FAIL"*) exit 1 ;; esac
fi
case " $* " in
    *" version --client"*) printf '%s\n' "Client Version: v0.0.0-stub" ;;
    *" logs "*) printf '%s\n' "${STUB_LOGS-}" ;;
    *containerStatuses\[0\].containerID*) printf '%s' "${STUB_CID-}" ;;
    *metadata.uid*) printf '%s' "${STUB_UID-}" ;;
esac
exit 0
EOF
    cat > "$stub/oracle" <<'EOF'
#!/usr/bin/env python3
import os
import sys
with open(os.environ["STUB_CALLS"], "a", encoding="utf-8") as handle:
    handle.write(" ".join(sys.argv[1:]) + "\n")
print('{"check":"stub","ok":true}')
sys.exit(int(os.environ["STUB_ORACLE_STATUS"]))
EOF
    chmod +x "$stub/timeout" "$stub/docker" "$stub/kind" "$stub/kubectl" "$stub/oracle"
}

# st_pod_cluster CLUSTER: the cluster guard, the single node and the facts.
st_pod_cluster() {
    # A cluster of our name is refused before anything is created or deleted.
    if STUB_CLUSTERS="$1" STUB_CALLS=$stub/calls.txt PATH="$stub:$PATH" \
            assert_cluster_free "$1" >/dev/null 2>&1; then
        echo "existing cluster name accepted" >&2
        exit 1
    fi
    STUB_CLUSTERS="other" STUB_CALLS=$stub/calls.txt PATH="$stub:$PATH" \
        assert_cluster_free "$1" \
        || { echo "free cluster name refused" >&2; exit 1; }
    # Exactly one node, never zero or two.
    got=$(CLUSTER=$1 STUB_NODES="$1-control-plane" \
        STUB_CALLS=$stub/calls.txt PATH="$stub:$PATH" node_name) \
        || { echo "single node refused" >&2; exit 1; }
    [ "$got" = "$1-control-plane" ] || { echo "node resolved to $got" >&2; exit 1; }
    for nodes in "" "n1
n2"; do
        if CLUSTER=$1 STUB_NODES="$nodes" STUB_CALLS=$stub/calls.txt \
                PATH="$stub:$PATH" node_name >/dev/null 2>&1; then
            echo "bad node list accepted: [$nodes]" >&2
            exit 1
        fi
    done
    # Tool facts record every version line the harness contract names.
    : > "$stub/calls.txt"
    WORK=$stub/work FACTS=$stub/work/facts.log STUB_CALLS=$stub/calls.txt \
        PATH="$stub:$PATH" record_tool_facts \
        || { echo "tool facts refused" >&2; exit 1; }
    for marker in "kind-version=" "kubectl-version=Client Version" \
                  "docker-info=overlayfs 29.8.1" "cgroup-driver=systemd" \
                  "docker-root=/var/lib/docker" "kernel="; do
        grep -q "$marker" "$stub/work/facts.log" \
            || { echo "facts lost: $marker" >&2; exit 1; }
    done
    if STUB_FAIL="version" WORK=$stub/work FACTS=$stub/work/facts.log \
            STUB_CALLS=$stub/calls.txt PATH="$stub:$PATH" \
            record_tool_facts >/dev/null 2>&1; then
        echo "failed tool facts accepted" >&2
        exit 1
    fi
    # Clear the failure hook: a leftover STUB_FAIL would refuse later stub calls.
    STUB_FAIL=
    # Node facts record the kind node image digest the harness contract names.
    WORK=$stub/work FACTS=$stub/work/facts.log NODE=node-stub \
        STUB_CALLS=$stub/calls.txt PATH="$stub:$PATH" record_node_facts \
        || { echo "node facts refused" >&2; exit 1; }
    grep -Fq "node=node-stub image-ref=kindest/node:stub image-id=sha256:node-image-id-stub repo-digests=[kindest/node@sha256:stubdigest]" "$stub/work/facts.log" \
        || { echo "node image digest not recorded" >&2; exit 1; }
    if WORK=$stub/work FACTS=$stub/work/facts.log NODE=node-stub STUB_FAIL="inspect" \
            STUB_CALLS=$stub/calls.txt PATH="$stub:$PATH" \
            record_node_facts >/dev/null 2>&1; then
        echo "failed node facts accepted" >&2
        exit 1
    fi
    STUB_FAIL=
}

# Capture readiness, pod log waits, pod identity and the gate release.
st_pod_capture() {
    # Profile readiness: the capture line only.
    printf '%s\n' 'pod cgroup: /sys/fs/cgroup/x' \
        'p11scope: capturing: 3 probes attached; stop with Ctrl-C' > "$stub/work/ready.err"
    WORK=$stub/work wait_ready ready 999999 \
        || { echo "capture readiness missed" >&2; exit 1; }
    printf '%s\n' 'pod cgroup: /sys/fs/cgroup/x' > "$stub/work/early.err"
    if WORK=$stub/work wait_ready early 999999 >/dev/null 2>&1; then
        echo "readiness accepted without the capture line" >&2
        exit 1
    fi
    # Pod log waits through the stubbed kc.
    STUB_LOGS="READY pid=1
LEDGER good" STUB_CALLS=$stub/calls.txt PATH="$stub:$PATH" \
        wait_log ledger-a '^LEDGER ' 5 \
        || { echo "pod LEDGER wait missed" >&2; exit 1; }
    if STUB_LOGS="READY pid=1" STUB_CALLS=$stub/calls.txt PATH="$stub:$PATH" \
            wait_log ledger-a '^LEDGER ' 1 >/dev/null 2>&1; then
        echo "absent LEDGER waited out as present" >&2
        exit 1
    fi
    # Pod identity: the container id reaches crictl on the node, and a
    # malformed id or uid is refused before it gets there.
    cst_cid=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
    : > "$stub/calls.txt"
    got=$(STUB_CID="containerd://$cst_cid" STUB_NODE_PID=4321 NODE=node-stub \
        STUB_CALLS=$stub/calls.txt PATH="$stub:$PATH" node_pid ledger-a) \
        || { echo "node pid refused" >&2; exit 1; }
    [ "$got" = 4321 ] || { echo "node pid resolved to $got" >&2; exit 1; }
    grep -q "crictl inspect .* $cst_cid" "$stub/calls.txt" \
        || { echo "container id never reached crictl" >&2; exit 1; }
    for bad_cid in "" "containerd://xyz" "docker://$cst_cid"; do
        if STUB_CID="$bad_cid" NODE=node-stub STUB_CALLS=$stub/calls.txt \
                PATH="$stub:$PATH" node_pid ledger-a >/dev/null 2>&1; then
            echo "bad container id accepted: $bad_cid" >&2
            exit 1
        fi
    done
    # Gate release: from the node through /proc/<pid>/root, never exec
    # into a captured pod; a failed release fails the run.
    : > "$stub/calls.txt"
    STUB_CID="containerd://$cst_cid" STUB_NODE_PID=4321 NODE=node-stub \
        STUB_CALLS=$stub/calls.txt PATH="$stub:$PATH" release_pod ledger-b \
        || { echo "gate release refused" >&2; exit 1; }
    grep -q "touch /proc/4321/root/tmp/gate" "$stub/calls.txt" \
        || { echo "gate release missed the node path" >&2; exit 1; }
    if grep "kubectl " "$stub/calls.txt" | grep -q "touch"; then
        echo "gate release touched through the pod" >&2
        exit 1
    fi
    if STUB_CID="containerd://$cst_cid" STUB_NODE_PID=4321 NODE=node-stub \
            STUB_FAIL="touch" STUB_CALLS=$stub/calls.txt \
            PATH="$stub:$PATH" release_pod ledger-b >/dev/null 2>&1; then
        echo "failed gate release accepted" >&2
        exit 1
    fi
    STUB_FAIL=
    cst_uid=0123abcd-4567-89ef-0123-456789abcdef
    got=$(STUB_UID="$cst_uid" STUB_CALLS=$stub/calls.txt PATH="$stub:$PATH" \
        pod_uid ledger-b) || { echo "pod uid refused" >&2; exit 1; }
    [ "$got" = "$cst_uid" ] || { echo "pod uid resolved to $got" >&2; exit 1; }
    for bad_uid in "" "UPPER" "01_23"; do
        if STUB_UID="$bad_uid" STUB_CALLS=$stub/calls.txt PATH="$stub:$PATH" \
                pod_uid ledger-b >/dev/null 2>&1; then
            echo "bad pod uid accepted: $bad_uid" >&2
            exit 1
        fi
    done
}

# st_pod_cleanup IMAGES: cleanup deletes its own cluster and these images, and
# --keep prints the delete commands.
st_pod_cleanup() {
    : > "$stub/calls.txt"
    CLUSTER=p11scope-pod-t KUBECONFIG=$stub/work/kubeconfig CLUSTER_CREATED=1 \
        OBS_IMAGE=obs:t HOLD_IMAGE=img:t IMAGES_BUILT=1 STUB_CALLS=$stub/calls.txt \
        PATH="$stub:$PATH" delete_owned \
        || { echo "delete_owned failed" >&2; exit 1; }
    grep -q "kind delete cluster --name p11scope-pod-t" "$stub/calls.txt" \
        || { echo "cleanup lost its cluster deletion" >&2; exit 1; }
    grep -q "docker image rm -f $1" "$stub/calls.txt" \
        || { echo "cleanup lost its image removal" >&2; exit 1; }
    # A run that died before the cluster existed still removes what it built.
    : > "$stub/calls.txt"
    CLUSTER=p11scope-pod-t KUBECONFIG=$stub/work/kubeconfig CLUSTER_CREATED= \
        OBS_IMAGE=obs:t HOLD_IMAGE=img:t IMAGES_BUILT=1 STUB_CALLS=$stub/calls.txt \
        PATH="$stub:$PATH" delete_owned \
        || { echo "delete_owned failed" >&2; exit 1; }
    if grep -q "kind delete cluster" "$stub/calls.txt"; then
        echo "cleanup deleted a cluster it never created" >&2
        exit 1
    fi
    grep -q "docker image rm -f $1" "$stub/calls.txt" \
        || { echo "cleanup lost its image removal" >&2; exit 1; }
    keep_out=$(CLUSTER=p11scope-pod-t KUBECONFIG=$stub/work/kubeconfig CLUSTER_CREATED=1 \
        OBS_IMAGE=obs:t HOLD_IMAGE=img:t IMAGES_BUILT=1 keep_message 2>&1)
    case $keep_out in
        *"kind delete cluster --name p11scope-pod-t"*"docker image rm -f $1"*) ;;
        *) echo "keep path lost its delete commands: $keep_out" >&2; exit 1 ;;
    esac
}
