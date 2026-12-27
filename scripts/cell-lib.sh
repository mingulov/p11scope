#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
# The self-test parts read $stub, which their callers set.
# shellcheck disable=SC2154
# Parts every end-to-end cell has, and those of the container cells
# (docker-shared-layer-e2e.sh, docker-copyup-changed-e2e.sh,
# late-provider-negative.sh); the pod cells add scripts/pod-cell-lib.sh. Source
# it from the repository root, and scripts/lib.sh for the private daemon's pin.
# A script names its own cell in cell_label(); the
# run paths use WORK and FACTS.

# ------------------------------------------------------------------ all cells

valid_token() {
    case $1 in
        ''|*[!a-z0-9-]*|-*|*-) return 1 ;;
        *) [ "${#1}" -le 40 ] ;;
    esac
}

valid_count() {
    case $1 in
        ''|*[!0-9]*|0*) return 1 ;;
        *) [ "${#1}" -le 7 ] ;;
    esac
}

say() {
    printf '%s\n' "$1"
}

fact() {
    printf '%s\n' "$1" >>"$FACTS"
}

summarize() {
    line="SUMMARY $(cell_label) verdict=$1 reason=\"$2\""
    printf '%s\n' "$line"
    if [ -n "${FACTS-}" ]; then
        printf '%s\n' "$line" >>"$FACTS"
    fi
}

unrun() {
    summarize UNRUN "$1"
    exit 3
}

fail_cell() {
    summarize FAIL "$1"
    exit 1
}

# Exactly one complete gated JSON ledger with 6xN successes (gated.c prints
# `READY pid=` once and one `LEDGER {...}` line with complete/attempts/successful).
ledger_is() {
    python3 -I - "$1" "$2" <<'PY'
import json, sys
path, iters = sys.argv[1], int(sys.argv[2])
ledgers = []
ready = 0
with open(path, encoding="utf-8") as handle:
    for line in handle:
        if line.startswith("READY "):
            ready += 1
        elif line.startswith("LEDGER "):
            ledgers.append(json.loads(line[len("LEDGER "):]))
if ready < 1 or len(ledgers) != 1:
    raise SystemExit(f"want >=1 READY and 1 LEDGER, got {ready} and {len(ledgers)}")
ledger = ledgers[0]
if ledger.get("schema") != "p11scope/public-cli-ledger/v1":
    raise SystemExit("bad ledger schema")
if ledger.get("complete") is not True:
    raise SystemExit("ledger incomplete")
functions = ledger.get("functions")
if not isinstance(functions, list) or len(functions) != 6:
    raise SystemExit("want 6 ledger functions")
names = set()
for row in functions:
    if row.get("attempts") != iters or row.get("successful") != iters:
        raise SystemExit(f"ledger row is not 6x{iters}: {row}")
    names.add(row.get("name"))
if len(names) != 6:
    raise SystemExit("ledger function names are not distinct")
PY
}

# The line in a capture's stderr that says it is ready. An inventory capture
# has no such line, so its cell replaces this one.
CELL_READY='p11scope: capturing:'

# wait_ready NAME PID: WORK/NAME.err shows that line while PID still runs.
wait_ready() {
    i=0
    while [ "$i" -lt 360 ]; do
        if grep -q "$CELL_READY" "$WORK/$1.err" 2>/dev/null; then
            return 0
        fi
        kill -0 "$2" 2>/dev/null || break
        sleep 0.5
        i=$((i + 1))
    done
    echo "capture $1 never became ready" >&2
    cat "$WORK/$1.err" >&2
    return 1
}

wait_file_line() {
    i=0
    while [ "$i" -lt "$(($3 * 2))" ]; do
        grep -q "$2" "$1" 2>/dev/null && return 0
        sleep 0.5
        i=$((i + 1))
    done
    echo "$1 never printed $2" >&2
    return 1
}

holder_pin_ok() {
    [ "$(grep -c "FROM $HOLDER_BASE" "$HOLDER_DOCKERFILE")" -eq 2 ] \
        || { echo "holder base pin drifted" >&2; return 1; }
}

# ------------------------------------------------------- self-tests of all cells
# The callers set $stub (a fresh directory) where a function below uses it.

# st_refuses DRIVER ARGS...: each argument string is refused with exit 2.
st_refuses() {
    st_driver=$1
    shift
    for bad in "$@"; do
        status=0
        # shellcheck disable=SC2086
        sh "$0" $bad >/dev/null 2>&1 || status=$?
        [ "$status" -eq 2 ] || {
            echo "$st_driver exited $status (want 2) for: [$bad]" >&2
            exit 1
        }
    done
}

# st_help MARKER...: --help still carries these controller lines.
st_help() {
    help=$(sh "$0" --help 2>&1 || true)
    for marker in "$@"; do
        case $help in
            *"$marker"*) ;;
            *) echo "help lost its controller line: $marker" >&2; exit 1 ;;
        esac
    done
}

# One LEDGER line of the six gated functions, all with N successes. $2 is the
# `complete` flag, $3 the successes of the first function.
st_ledger_line() {
    st_line='LEDGER {"schema":"p11scope/public-cli-ledger/v1","pid":1,"complete":'$2',"functions":['
    st_ok=$3
    st_sep=
    for st_name in C_GenerateRandom C_DigestInit C_Digest C_FindObjectsInit C_FindObjects C_FindObjectsFinal; do
        st_line=$st_line$st_sep'{"name":"'$st_name'","attempts":'$1',"successful":'$st_ok'}'
        st_ok=$1
        st_sep=,
    done
    printf '%s]}\n' "$st_line"
}

# st_ledger N: the LEDGER rule takes one complete ledger of 6xN and nothing
# incomplete, short, failed, in the old format or missing.
st_ledger() {
    { echo "READY pid=1"; st_ledger_line "$1" true "$1"; } > "$stub/good.log"
    printf '%s\n' 'READY pid=1' "LEDGER iterations=$1 nonzero_rv=0" > "$stub/legacy.log"
    { echo "READY pid=1"; st_ledger_line "$1" false "$1"; } > "$stub/incomplete.log"
    printf '%s\n' "LEDGER {\"schema\":\"p11scope/public-cli-ledger/v1\",\"pid\":1,\"complete\":true,\"functions\":[{\"name\":\"C_GenerateRandom\",\"attempts\":$(($1 - 1)),\"successful\":$(($1 - 1))}]}" \
        > "$stub/short.log"
    st_ledger_line "$1" true "$(($1 - 1))" > "$stub/failed.log"
    printf '%s\n' 'READY pid=1' > "$stub/missing.log"
    PATH="$stub:$PATH" ledger_is "$stub/good.log" "$1" \
        || { echo "good LEDGER refused" >&2; exit 1; }
    for bad in legacy incomplete short failed missing; do
        if PATH="$stub:$PATH" ledger_is "$stub/$bad.log" "$1" >/dev/null 2>&1; then
            echo "bad LEDGER accepted: $bad" >&2
            exit 1
        fi
    done
}

# ------------------------------------------------------------ container cells

pass_cell() {
    summarize PASS "$1"
    exit 0
}

# R4 lane from the kernel release (per-lane overlay outcome table: A = 6.1/6.6,
# overlay files keyed by the backing inode; B = 6.8/6.12/6.18/7.x, keyed by the
# overlay inode, as every kernel since 6.8). A release the table does not name
# is UNRUN: no row, so no verdict is possible.
lane_for_kernel() {
    case ${1-$(uname -r)} in
        6.1.*|6.6.*) printf 'A\n' ;;
        6.8.*|6.12.*|6.18.*|7.*) printf 'B\n' ;;
        *) return 1 ;;
    esac
}

# Docker through the selected daemon: the local one on dev, the task-owned
# private socket (root-owned, hence sudo) on fedora.
dcli() {
    if [ "${PRIVATE:-0}" -eq 1 ]; then
        sudo -n docker -H "unix://$TASK_ROOT/docker.sock" "$@"
    else
        docker "$@"
    fi
}

# The host observer always runs through passwordless sudo, args verbatim.
obs() {
    sudo -n "$OBSERVER" "$@"
}

# The exact private-daemon command (single source for start, facts and test).
dockerd_argv() {
    printf '%s\n' "dockerd --data-root $TASK_ROOT/docker-data --exec-root $TASK_ROOT/docker-exec --pidfile $TASK_ROOT/dockerd.pid -H unix://$TASK_ROOT/docker.sock --bridge=none --iptables=false"
}

# D1 rows are overlay-specific: overlay2 (classic store) or overlayfs (the
# containerd snapshotter); any other storage driver is UNRUN, recorded.
require_overlay2() {
    drv=$(dcli info --format '{{.Driver}}' 2>/dev/null) \
        || { echo "docker info failed" >&2; return 1; }
    case $drv in
        overlay2|overlayfs) ;;
        *) echo "storage driver is $drv, want overlay2 or overlayfs" >&2; return 1 ;;
    esac
}

assert_name_free() {
    names=$(dcli ps -a --format '{{.Names}}' 2>/dev/null) \
        || { echo "docker ps failed" >&2; return 1; }
    if printf '%s\n' "$names" | grep -Fxq "$1"; then
        echo "container $1 already exists; refusing to reuse or delete it" >&2
        return 1
    fi
}

# The bundle a --bundle run wrote: tarball gated by its sha256 list plus name.
verify_bundle() {
    [ -f "$1/image.tar" ] && [ -f "$1/sha256sum.txt" ] && [ -f "$1/image-name.txt" ] \
        || { echo "bundle $1 is incomplete" >&2; return 1; }
    (cd "$1" && sha256sum -c sha256sum.txt) || return 1
}

# build_image IMAGE: the holder image, from the checkout.
build_image() {
    holder_pin_ok || return 1
    dcli build -q -f "$HOLDER_DOCKERFILE" -t "$1" . || return 1
}

# save_bundle DIR IMAGE
save_bundle() {
    printf '%s\n' "$2" >"$1/image-name.txt"
    dcli inspect --format '{{.Id}}' "$2" >"$1/image-id.txt" || return 1
    dcli save -o "$1/image.tar" "$2" || return 1
    (cd "$1" && sha256sum image.tar >sha256sum.txt) || return 1
    fact "bundle: $1 image=$2 id=$(cat "$1/image-id.txt") sha256=$(awk '{print $1}' "$1/sha256sum.txt")"
}

# load_bundle IMAGE: from BUNDLE_DIR, whose name file must say IMAGE.
load_bundle() {
    verify_bundle "$BUNDLE_DIR" || return 1
    want=$(cat "$BUNDLE_DIR/image-name.txt")
    [ "$want" = "$1" ] \
        || { echo "bundle image $want is not $1" >&2; return 1; }
    dcli load -i "$BUNDLE_DIR/image.tar" || return 1
    dcli image inspect "$1" >/dev/null || return 1
}

# The daemon is signalled only while process_matches_starttime (scripts/lib.sh)
# holds. Never kill -0: the daemon runs as root, so kill -0 from the caller
# fails EPERM while it lives (a false "already dead" that would skip SIGKILL
# and leak it) and succeeds on a reused pid (signaling the wrong one).

# The private daemon always stops (even with --keep: fedora leaves nothing
# running) and its state is removed.
stop_private_daemon() {
    if [ -f "$TASK_ROOT/dockerd.pid" ]; then
        pid=$(cat "$TASK_ROOT/dockerd.pid")
        case $pid in
            ''|*[!0-9]*) echo "bad dockerd pid: $pid" >&2; return 1 ;;
        esac
        if [ ! -f "$TASK_ROOT/dockerd.start" ]; then
            echo "dockerd pid $pid has no start-time pin; refusing to signal" >&2
            return 1
        fi
        pin=$(cat "$TASK_ROOT/dockerd.start")
        if process_matches_starttime "$pid" "$pin"; then
            sudo -n kill "$pid" 2>/dev/null || true
            i=0
            while process_matches_starttime "$pid" "$pin" && [ "$i" -lt 30 ]; do
                sleep 1
                i=$((i + 1))
            done
            if process_matches_starttime "$pid" "$pin"; then
                sudo -n kill -9 "$pid" 2>/dev/null || true
                sleep 2
            fi
            if process_matches_starttime "$pid" "$pin"; then
                echo "dockerd $pid survived SIGKILL" >&2
                return 1
            fi
        else
            echo "dockerd $pid already gone or reused; not signaling" >&2
        fi
    fi
    sudo -n rm -rf "$TASK_ROOT/docker-data" "$TASK_ROOT/docker-exec" \
        "$TASK_ROOT/docker.sock" "$TASK_ROOT/dockerd.pid" "$TASK_ROOT/dockerd.start"
}

# Record which process the pid file names, by its start time.
pin_private_daemon() {
    pin_pid=$(cat "$TASK_ROOT/dockerd.pid" 2>/dev/null || true)
    pin_start=$(process_starttime "$pin_pid" 2>/dev/null || true)
    [ -n "$pin_pid" ] && [ -n "$pin_start" ] || return 1
    printf '%s\n' "$pin_start" >"$TASK_ROOT/dockerd.start"
}

start_private_daemon() {
    [ ! -e "$TASK_ROOT/docker.sock" ] \
        || { echo "socket $TASK_ROOT/docker.sock already exists" >&2; return 1; }
    [ ! -e "$TASK_ROOT/dockerd.pid" ] \
        || { echo "pidfile $TASK_ROOT/dockerd.pid already exists" >&2; return 1; }
    mkdir -p "$TASK_ROOT/docker-data" "$TASK_ROOT/docker-exec"
    dockerd_argv | tee -a "$FACTS"
    # shellcheck disable=SC2086
    sudo -n $(dockerd_argv) >"$TASK_ROOT/dockerd.log" 2>&1 &
    DAEMON_STARTED=1
    i=0
    while [ "$i" -lt 120 ]; do
        if dcli info >/dev/null 2>&1; then
            pin_private_daemon && return 0
            echo "dockerd answered but has no pinnable pid" >&2
            return 1
        fi
        # Pin the daemon as soon as it has named itself: one that never
        # answers must still be stopped.
        pin_private_daemon || true
        sleep 1
        i=$((i + 1))
    done
    echo "private dockerd never answered; see $TASK_ROOT/dockerd.log" >&2
    return 1
}

# What the capture that this script started as PID is made of. Prints nothing
# unless PID is still this script's child (a finished capture's number may be
# somebody else's by now); else "own", then "observer PID STARTTIME" for the
# observer behind it, or "starting" while sudo has not run the observer yet.
capture_parts() {
    python3 -I - "$1" "$$" "$OBSERVER" <<'EOF'
import os, sys
root, shell, observer = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
name = os.fsencode(os.path.basename(observer))[:15]
table, children = {}, {}
for entry in os.listdir("/proc"):
    if not entry.isdigit():
        continue
    try:
        with open(f"/proc/{entry}/stat", "rb") as handle:
            head, tail = handle.read().rsplit(b") ", 1)
    except OSError:
        continue
    fields = tail.split()
    table[int(entry)] = (head.split(b" (", 1)[1], int(fields[1]), int(fields[19]))
    children.setdefault(int(fields[1]), []).append(int(entry))
if root not in table or table[root][1] != shell:
    raise SystemExit(0)
print("own")
pending, found, starting = [root], False, False
while pending:
    pid = pending.pop()
    if table[pid][0] == name:
        print("observer", pid, table[pid][2])
        found = True
        continue
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as handle:
            starting |= os.fsencode(observer) in handle.read().split(b"\0")
    except OSError:
        pass
    pending.extend(children.get(pid, []))
if starting and not found:
    print("starting")
EOF
}

# End every capture this script still has. The observer runs as root behind
# sudo, and sudo forwards no signal that comes from its own process group, so
# ending what the shell started leaves the observer running until its
# --duration is over. It gets one TERM of its own, a bounded wait and then
# KILL, each only while it is the process that was found (start time).
end_captures() {
    running=
    started=
    for capture_pid in ${CAPTURE_PIDS-}; do
        tries=0
        parts=$(capture_parts "$capture_pid")
        while [ "$tries" -lt 50 ]; do
            case $parts in *starting*) ;; *) break ;; esac
            sleep 0.1
            tries=$((tries + 1))
            parts=$(capture_parts "$capture_pid")
        done
        case $parts in own*) started="$started $capture_pid" ;; esac
        running="$running $(printf '%s\n' "$parts" | awk '$1 == "observer" { print $2 ":" $3 }')"
    done
    for one in $running; do
        if process_matches_starttime "${one%:*}" "${one#*:}"; then
            sudo -n kill -TERM "${one%:*}" 2>/dev/null || true
        fi
    done
    for one in $running; do
        end_wait "${one%:*}" "${one#*:}" "${CAPTURE_STOP_TICKS:-300}" && continue
        echo "observer ${one%:*} did not end on TERM; killing it" >&2
        sudo -n kill -KILL "${one%:*}" 2>/dev/null || true
        end_wait "${one%:*}" "${one#*:}" 50 \
            || echo "observer ${one%:*} survived SIGKILL" >&2
    done
    for capture_pid in $started; do
        kill "$capture_pid" 2>/dev/null
    done
}

# end_wait PID STARTTIME TICKS: true once that process has ended, within TICKS
# tenths of a second.
end_wait() {
    ticks=0
    while process_matches_starttime "$1" "$2" && pid_alive "$1"; do
        [ "$ticks" -lt "$3" ] || return 1
        sleep 0.1
        ticks=$((ticks + 1))
    done
}

# The EXIT trap of a container cell, called first thing from its cleanup(). The
# cell says in keep_message what --keep left and in cleanup_owned what it made.
container_cleanup() {
    CLEANUP_STATUS=$?
    trap - EXIT INT TERM
    set +e
    end_captures
    # A run that refused before it owned its names made nothing: it neither
    # removes nor offers for removal what carries those names.
    if [ -n "${OWNED-}" ]; then
        if [ "${KEEP:-0}" -eq 1 ] && [ "${PRIVATE:-0}" -eq 0 ]; then
            keep_message
        else
            cleanup_owned
        fi
    fi
    if [ "${PRIVATE:-0}" -eq 1 ] && [ -n "${DAEMON_STARTED-}" ]; then
        stop_private_daemon || true
    fi
    if [ -n "${WORK-}" ]; then
        echo "evidence directory: $WORK" >&2
    fi
    exit "$CLEANUP_STATUS"
}

container_pid() {
    pid=$(dcli inspect --format '{{.State.Pid}}' "$1" 2>/dev/null) \
        || { echo "docker inspect failed for $1" >&2; return 1; }
    case $pid in
        ''|*[!0-9]*|0) echo "bad pid for $1: $pid" >&2; return 1 ;;
    esac
    printf '%s\n' "$pid"
}

prov_stat() {
    sudo -n stat -c '%d:%i %s' "/proc/$1/root${2:-$PROVIDER_PATH}"
}

prov_sha() {
    sudo -n sha256sum "/proc/$1/root${2:-$PROVIDER_PATH}" | awk '{print $1}'
}

# Cgroup v2 path of a container process, verified as a directory.
# D1_CGROUP_FILE/D1_CGROUP_ROOT are self-test hooks (attach-pod.sh pattern);
# production reads the node's own hierarchy.
cg_of_pid() {
    rel=$(awk -F: '$1 == "0" && $2 == "" {print $3}' \
        "${D1_CGROUP_FILE:-/proc/$1/cgroup}" 2>/dev/null) || return 1
    [ -n "$rel" ] || { echo "no cgroup v2 path for pid $1" >&2; return 1; }
    case $rel in
        /?*) ;;
        *) echo "bad cgroup path: $rel" >&2; return 1 ;;
    esac
    full=${D1_CGROUP_ROOT:-/sys/fs/cgroup}$rel
    [ -d "$full" ] || { echo "cgroup is not a directory: $full" >&2; return 1; }
    printf '%s\n' "$full"
}

# Overlay upper directory of a container's root mount. The overlay view keeps
# the origin inode number across copy-up when all layers share one
# filesystem, so copy-up is proven in the upper layer itself.
# D1_MOUNTINFO_FILE is a self-test hook.
upper_of_pid() {
    if [ -n "${D1_MOUNTINFO_FILE-}" ]; then
        info=$(cat "$D1_MOUNTINFO_FILE") || return 1
    else
        info=$(sudo -n cat "/proc/$1/mountinfo") || return 1
    fi
    up=$(printf '%s\n' "$info" | awk '
        $5 == "/" {
            for (i = 7; i <= NF && $i != "-"; i++) ;
            if ($(i + 1) != "overlay") { exit }
            n = split($(i + 3), opt, ",")
            for (j = 1; j <= n; j++) {
                if (opt[j] ~ /^upperdir=\//) { print substr(opt[j], 10); exit }
            }
        }')
    [ -n "$up" ] || { echo "no overlay upperdir on the root mount of pid $1" >&2; return 1; }
    printf '%s\n' "$up"
}

lower_stack_of_pid() {
    if [ -n "${D1_MOUNTINFO_FILE-}" ]; then
        info=$(cat "$D1_MOUNTINFO_FILE") || return 1
    else
        info=$(sudo -n cat "/proc/$1/mountinfo") || return 1
    fi
    depth=$(printf '%s\n' "$info" | awk '
        $5 == "/" {
            for (i = 7; i <= NF && $i != "-"; i++) ;
            if ($(i + 1) != "overlay") { exit }
            n = split($(i + 3), opt, ",")
            for (j = 1; j <= n; j++) {
                if (opt[j] ~ /^lowerdir=\//) {
                    stack = substr(opt[j], 10)
                    print gsub(/:/, ":", stack) + 1
                    exit
                }
            }
        }')
    [ -n "$depth" ] || { echo "no overlay lowerdir on the root mount of pid $1" >&2; return 1; }
    printf '%s\n' "$depth"
}

# A sudo that fails must not read as an absent file: a gate that wants the
# file absent would pass without having looked. Call it from the cell's own
# shell, so that fail_cell ends the run.
upper_has() {
    upper_answer=$(sudo -n sh -c 'if test -e "$1"; then echo there; else echo absent; fi' \
        sh "$1$PROVIDER_PATH") || upper_answer=
    case $upper_answer in
        there) return 0 ;;
        absent) return 1 ;;
        *) fail_cell "cannot look for the provider in the upper layer $1" ;;
    esac
}

upper_stat() {
    sudo -n stat -c '%d:%i %s' "$1$PROVIDER_PATH"
}

upper_sha() {
    sudo -n sha256sum "$1$PROVIDER_PATH" | awk '{print $1}'
}

# Create a container's gate file from the host through its own root: a
# `docker exec touch` would add short-lived processes to the captured
# cgroup, which the capture rightly counts as pid_descendant_gaps.
# The gate path defaults to the holder's /tmp/gate; the round-2 twin waits
# on its own gate file.
release_gate() {
    sudo -n touch "/proc/$1/root${2:-/tmp/gate}"
}

wait_docker_log() {
    i=0
    while [ "$i" -lt "$(($3 * 2))" ]; do
        if dcli logs "$1" 2>&1 | grep -q "$2"; then
            return 0
        fi
        sleep 0.5
        i=$((i + 1))
    done
    echo "container $1 never printed $2" >&2
    return 1
}

save_logs() {
    dcli logs "$1" >"$2" 2>&1 || return 1
}

run_inventory() {
    obs inventory --system --identity-backend "$1" --caller-metadata none \
        -o "$2" >"$2.out" 2>"$2.err" || { cat "$2.err" >&2; return 1; }
    reclaim_root_output "$2" || return 1
    python3 -I -c 'import json,sys; json.load(open(sys.argv[1]))' "$2" || return 1
}

start_profile() {
    obs profile --cgroup "$2" --duration "$3" -o "$4" >"$WORK/$1.out" 2>"$WORK/$1.err" &
    CAPTURE_PIDS="${CAPTURE_PIDS-} $!"
    STARTED_PID=$!
}

# Host PID of the process in cgroup $1 whose command line contains $2.
pid_in_cgroup_with() {
    for p in $(cat "$1/cgroup.procs"); do
        if sudo -n cat "/proc/$p/cmdline" 2>/dev/null | tr '\0' ' ' | grep -Fq -- "$2"; then
            printf '%s\n' "$p"
            return 0
        fi
    done
    echo "no process in $1 runs $2" >&2
    return 1
}

maps_provider() {
    sudo -n grep -Fq "$PROVIDER_PATH" "/proc/$1/maps"
}

# -------------------------------------------------- self-tests of the containers
# The callers set $stub (a fresh directory) where a function below uses it.

st_kernel_lanes() {
    for kernel in 6.1.188:A 6.6.157:A 6.8.0-142-generic:B 6.12.111:B 6.18.5:B \
                  7.0.0-34-generic:B 7.2.9:B 7.3.1:B; do
        release=${kernel%:*}
        want=${kernel#*:}
        got=$(lane_for_kernel "$release") \
            || { echo "lane_for_kernel refused $release" >&2; exit 1; }
        [ "$got" = "$want" ] || { echo "lane $release -> $got (want $want)" >&2; exit 1; }
    done
    for kernel in 5.15.221 6.9.1 6.7.0 "" "garbage"; do
        if lane_for_kernel "$kernel" >/dev/null 2>&1; then
            echo "lane_for_kernel accepted $kernel" >&2
            exit 1
        fi
    done
}

st_sudo_stubs() {
    cat > "$stub/sudo" <<'EOF'
#!/bin/sh
[ "${1-}" = "-n" ] && shift
exec "$@"
EOF
    cat > "$stub/echo-sudo" <<'EOF'
#!/bin/sh
printf 'SUDO'
printf ' %s' "$@"
printf '\n'
EOF
    chmod +x "$stub/sudo" "$stub/echo-sudo"
}

st_dockerd_argv() {
    # The private dockerd command carries its own roots and no network.
    argv=$(TASK_ROOT=$stub/task dockerd_argv)
    for pin in "--data-root $stub/task/docker-data" \
               "--exec-root $stub/task/docker-exec" \
               "--pidfile $stub/task/dockerd.pid" \
               "unix://$stub/task/docker.sock" \
               "--bridge=none" "--iptables=false"; do
        case $argv in
            *"$pin"*) ;;
            *) echo "dockerd argv lost its pin: $pin" >&2; exit 1 ;;
        esac
    done
}

st_overlay_gate() {
    # Storage-driver gate: overlay2 (classic store) and overlayfs (the
    # containerd image store snapshotter, Docker 29 default) proceed;
    # anything else is UNRUN.
    cat > "$stub/docker" <<'EOF'
#!/bin/sh
if [ "$1" = "info" ]; then printf '%s\n' "$STUB_DRIVER"; exit 0; fi
echo "unexpected docker call: $*" >&2; exit 1
EOF
    chmod +x "$stub/docker"
    STUB_DRIVER=overlay2 PRIVATE=0 PATH="$stub:$PATH" require_overlay2 \
        || { echo "overlay2 wrongly refused" >&2; exit 1; }
    STUB_DRIVER=overlayfs PRIVATE=0 PATH="$stub:$PATH" require_overlay2 \
        || { echo "overlayfs wrongly refused" >&2; exit 1; }
    if STUB_DRIVER=btrfs PRIVATE=0 PATH="$stub:$PATH" require_overlay2 \
            >/dev/null 2>&1; then
        echo "btrfs wrongly accepted" >&2
        exit 1
    fi
}

st_observer_sudo() {
    # The observer always runs through `sudo -n`, args verbatim.
    mkdir -p "$stub/echobin"
    cp "$stub/echo-sudo" "$stub/echobin/sudo"
    chmod +x "$stub/echobin/sudo"
    got=$(OBSERVER=/nonexistent/p11scope PATH="$stub/echobin:$stub" obs inventory --system)
    case $got in
        "SUDO -n /nonexistent/p11scope inventory --system") ;;
        *) echo "observer command lost sudo -n: $got" >&2; exit 1 ;;
    esac
}

# After st_observer_sudo: it uses the same echoing sudo.
st_release_gate() {
    # Gate releases go through the host's /proc view: the holder default and
    # a mapper's own gate file.
    got=$(PATH="$stub/echobin:$stub" release_gate 9999)
    [ "$got" = "SUDO -n touch /proc/9999/root/tmp/gate" ] \
        || { echo "default gate release drifted: $got" >&2; exit 1; }
    got=$(PATH="$stub/echobin:$stub" release_gate 9999 /tmp/gate-named)
    [ "$got" = "SUDO -n touch /proc/9999/root/tmp/gate-named" ] \
        || { echo "named gate release drifted: $got" >&2; exit 1; }
}

st_bundle() {
    # Bundle verification: the sha256 list gates the tarball.
    printf 'fake-tarball-bytes' > "$stub/image.tar"
    printf 'img:t\n' > "$stub/image-name.txt"
    (cd "$stub" && sha256sum image.tar > sha256sum.txt)
    (cd "$stub" && verify_bundle .) \
        || { echo "good bundle refused" >&2; exit 1; }
    printf 'x' >> "$stub/image.tar"
    if (cd "$stub" && verify_bundle .) >/dev/null 2>&1; then
        echo "corrupt bundle accepted" >&2
        exit 1
    fi
}

# st_name_free NAME: a taken container name is refused.
st_name_free() {
    # Existing names are refused before anything is created or deleted.
    cat > "$stub/docker" <<'EOF'
#!/bin/sh
if [ "$1" = "ps" ]; then printf '%s\n' "$STUB_NAMES"; exit 0; fi
if [ "$1" = "image" ] && [ "$2" = "inspect" ]; then
    [ "$STUB_IMAGE_PRESENT" = 1 ] && exit 0 || exit 1
fi
echo "unexpected docker call: $*" >&2; exit 1
EOF
    chmod +x "$stub/docker"
    if STUB_NAMES="$1" PATH="$stub:$PATH" assert_name_free "$1" >/dev/null 2>&1; then
        echo "existing container name accepted" >&2
        exit 1
    fi
    STUB_NAMES="" PATH="$stub:$PATH" assert_name_free "$1" \
        || { echo "free container name refused" >&2; exit 1; }
}

st_daemon_stop() {
    # Private-daemon stop: the daemon dies and its state is removed.
    mkdir -p "$stub/task/docker-data" "$stub/task/docker-exec"
    sleep 60 &
    # shellcheck disable=SC2034
    sleeper=$!
    printf '%s' "$sleeper" > "$stub/task/dockerd.pid"
    process_starttime "$sleeper" > "$stub/task/dockerd.start"
    : > "$stub/task/docker.sock"
    PATH="$stub:$PATH" TASK_ROOT=$stub/task stop_private_daemon \
        || { echo "stop_private_daemon failed" >&2; kill "$sleeper" 2>/dev/null || true; exit 1; }
    if kill -0 "$sleeper" 2>/dev/null; then
        echo "private daemon survived its stop" >&2
        kill "$sleeper" 2>/dev/null || true
        exit 1
    fi
    for gone in docker-data docker-exec docker.sock dockerd.pid dockerd.start; do
        [ ! -e "$stub/task/$gone" ] || { echo "daemon state survived: $gone" >&2; exit 1; }
    done
    # A reused pid (stale pin) is never signaled; owned state still goes.
    mkdir -p "$stub/task2/docker-data" "$stub/task2/docker-exec"
    sleep 60 &
    other=$!
    printf '%s' "$other" > "$stub/task2/dockerd.pid"
    printf '%s' "$(($(process_starttime "$other") + 1))" > "$stub/task2/dockerd.start"
    : > "$stub/task2/docker.sock"
    PATH="$stub:$PATH" TASK_ROOT=$stub/task2 stop_private_daemon \
        >/dev/null 2>&1 \
        || { echo "stale-pin stop failed" >&2; kill "$other" 2>/dev/null || true; exit 1; }
    kill -0 "$other" 2>/dev/null \
        || { echo "stale pin signaled a live foreign pid" >&2; exit 1; }
    for gone in docker-data docker-exec docker.sock dockerd.pid dockerd.start; do
        [ ! -e "$stub/task2/$gone" ] || { echo "stale-pin state survived: $gone" >&2; exit 1; }
    done
    kill "$other" 2>/dev/null || true
    # No pin at all: refuse everything, keep every file.
    mkdir -p "$stub/task3"
    sleep 60 &
    nopin=$!
    printf '%s' "$nopin" > "$stub/task3/dockerd.pid"
    : > "$stub/task3/docker.sock"
    if PATH="$stub:$PATH" TASK_ROOT=$stub/task3 stop_private_daemon \
            >/dev/null 2>&1; then
        echo "unpinned stop wrongly proceeded" >&2
        kill "$nopin" 2>/dev/null || true
        exit 1
    fi
    kill -0 "$nopin" 2>/dev/null \
        || { echo "unpinned stop killed" >&2; exit 1; }
    for kept in dockerd.pid docker.sock; do
        [ -e "$stub/task3/$kept" ] || { echo "unpinned stop deleted $kept" >&2; exit 1; }
    done
    kill "$nopin" 2>/dev/null || true
    # The pid file may appear only as the daemon answers: it is read then too.
    mkdir -p "$stub/late/bin" "$stub/late/task"
    printf '#!/bin/sh\nexit 0\n' > "$stub/late/bin/dockerd"
    cat > "$stub/late/bin/docker" <<'EOF'
#!/bin/sh
echo "$STUB_PID" > "$STUB_PIDFILE"
EOF
    chmod +x "$stub/late/bin/dockerd" "$stub/late/bin/docker"
    sleep 60 &
    named=$!
    PATH="$stub/late/bin:$stub:$PATH" TASK_ROOT=$stub/late/task PRIVATE=1 \
        STUB_PID=$named STUB_PIDFILE=$stub/late/task/dockerd.pid \
        FACTS=$stub/late/facts.log start_private_daemon >/dev/null \
        || { echo "an answering daemon was refused" >&2; kill "$named" 2>/dev/null || true; exit 1; }
    kill "$named" 2>/dev/null || true
    [ -s "$stub/late/task/dockerd.start" ] || { echo "answering daemon not pinned" >&2; exit 1; }
    # A daemon that never answers is pinned all the same, so it is stopped.
    mkdir -p "$stub/hung/bin" "$stub/hung/task"
    cat > "$stub/hung/bin/dockerd" <<'EOF'
#!/bin/sh
while [ "$1" != "--pidfile" ]; do shift; done
echo $$ > "$2"
exec /bin/sleep 60
EOF
    printf '#!/bin/sh\nexit 1\n' > "$stub/hung/bin/docker"
    printf '#!/bin/sh\nexec /bin/sleep 0.01\n' > "$stub/hung/bin/sleep"
    chmod +x "$stub/hung/bin/dockerd" "$stub/hung/bin/docker" "$stub/hung/bin/sleep"
    if PATH="$stub/hung/bin:$stub:$PATH" TASK_ROOT=$stub/hung/task PRIVATE=1 \
            FACTS=$stub/hung/facts.log start_private_daemon >/dev/null 2>&1; then
        echo "a daemon that never answered was accepted" >&2
        exit 1
    fi
    hung=$(cat "$stub/hung/task/dockerd.pid") \
        || { echo "stub dockerd never started" >&2; exit 1; }
    PATH="$stub:$PATH" TASK_ROOT=$stub/hung/task stop_private_daemon >/dev/null 2>&1 \
        || { echo "hung daemon not stopped" >&2; kill "$hung" 2>/dev/null || true; exit 1; }
    if kill -0 "$hung" 2>/dev/null; then
        echo "hung daemon survived its stop" >&2
        kill "$hung" 2>/dev/null || true
        exit 1
    fi
}

st_cgroup_and_mounts() {
    # Cgroup resolution: v2 path only, verified as a directory.
    mkdir -p "$stub/cg/system.slice/docker-abc.scope"
    printf '0::/system.slice/docker-abc.scope\n' > "$stub/cgroup"
    got=$(D1_CGROUP_FILE=$stub/cgroup D1_CGROUP_ROOT=$stub/cg cg_of_pid 1234) \
        || { echo "v2 cgroup refused" >&2; exit 1; }
    [ "$got" = "$stub/cg/system.slice/docker-abc.scope" ] \
        || { echo "cgroup resolved to $got" >&2; exit 1; }
    printf '1:name=systemd:/docker/abc\n' > "$stub/cgroup-v1"
    if D1_CGROUP_FILE=$stub/cgroup-v1 D1_CGROUP_ROOT=$stub/cg cg_of_pid 1234 \
            >/dev/null 2>&1; then
        echo "v1 cgroup accepted" >&2
        exit 1
    fi
    # Overlay upper directory: the root mount's upperdir only.
    printf '%s\n' \
        '612 540 0:140 / / rw,relatime master:1 - overlay overlay rw,lowerdir=/s/2/fs:/s/1/fs,upperdir=/s/9/fs,workdir=/s/9/work' \
        '613 612 0:141 / /proc rw - proc proc rw' > "$stub/mi-overlay"
    got=$(D1_MOUNTINFO_FILE=$stub/mi-overlay upper_of_pid 1234) \
        || { echo "overlay upperdir refused" >&2; exit 1; }
    [ "$got" = "/s/9/fs" ] || { echo "upperdir resolved to $got" >&2; exit 1; }
    printf '%s\n' '45 1 0:35 /@ / rw,noatime shared:1 - btrfs /dev/sda3 rw,upperdir=/x' > "$stub/mi-btrfs"
    printf '%s\n' '612 540 0:140 / / rw - overlay overlay ro,lowerdir=/s/2/fs:/s/1/fs' > "$stub/mi-ro"
    for mi in mi-btrfs mi-ro; do
        if D1_MOUNTINFO_FILE=$stub/$mi upper_of_pid 1234 >/dev/null 2>&1; then
            echo "upperdir accepted from $mi" >&2
            exit 1
        fi
    done
    # Lower-layer stack depth: the root mount's lowerdir entry count.
    got=$(D1_MOUNTINFO_FILE=$stub/mi-overlay lower_stack_of_pid 1234) \
        || { echo "overlay lower stack refused" >&2; exit 1; }
    [ "$got" = "2" ] || { echo "lower stack resolved to $got" >&2; exit 1; }
    if D1_MOUNTINFO_FILE=$stub/mi-btrfs lower_stack_of_pid 1234 >/dev/null 2>&1; then
        echo "lower stack accepted from btrfs" >&2
        exit 1
    fi
}
