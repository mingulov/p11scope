#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
# Shared helpers for the gate scripts: non-root caller check, cleanup traps,
# container tar cap, root process pinning/signalling, capture-ready wait.

# Observers run under sudo, so their published reports are root-owned 0600;
# `docker cp`/`podman cp` of a directory likewise lands 0700 root:root.
# Hand every path back to the caller before reading it. Recursive: a bare
# top-dir chown leaves 0600 children unreadable. chmod first so the walk
# can traverse mode-locked trees, then chown hands the tree over. Either
# step failing fails the reclaim. Callers pass globs for
# optionally-produced outputs, so unmatched expansions are skipped
# instead of failing the reclaim.
reclaim_root_output() {
    for _p in "$@"; do
        [ -e "$_p" ] || [ -L "$_p" ] || continue
        sudo -n chmod -R u+rwX "$_p" || return 1
        sudo -n chown -R "$(id -u):$(id -g)" "$_p" || return 1
    done
}

require_non_root_caller() {
    [ "$(id -u)" -ne 0 ] || {
        echo "run this gate as a non-root user with passwordless sudo" >&2
        return 1
    }
}

# Linux reports permission refusal as EACCES or EPERM depending on which
# privileged operation failed. Both are denial; neither authorizes proceeding.
is_linux_permission_denial() {
    grep -Eq 'Permission denied|Operation not permitted'
}

cleanup_step() {
    "$@"
    cleanup_step_status=$?
    if [ "$CLEANUP_STATUS" -eq 0 ] && [ "$cleanup_step_status" -ne 0 ]; then
        CLEANUP_STATUS=$cleanup_step_status
    fi
    return 0
}

# pid_alive PID: true while PID exists and has not exited. Not kill -0:
# the observer runs under sudo, whose front-end briefly holds every uid
# as root, and kill -0 from the caller then fails with EPERM although
# the observer lives (a false "observer died" with an empty stderr).
pid_alive() {
    [ -n "$1" ] || return 1
    state=$(sed -n 's/.*) \([A-Za-z]\) .*/\1/p' "/proc/$1/stat" 2>/dev/null)
    [ -n "$state" ] && [ "$state" != Z ] && [ "$state" != X ]
}

# signal_observer SIG: deliver SIG to the observer exactly once. A send
# refused with EPERM during sudo's root window was never delivered, so
# it is retried while the observer lives; one delivered signal stays one.
signal_observer() {
    [ -n "$OBSERVER_PID" ] || return 0
    tries=0
    while ! kill "-$1" "$OBSERVER_PID" 2>/dev/null; do
        pid_alive "$OBSERVER_PID" || return 0
        tries=$((tries + 1))
        [ "$tries" -lt 100 ] || { echo "could not signal observer $OBSERVER_PID with $1" >&2; return 1; }
        sleep 0.05
    done
    return 0
}

# The liveness and signal pair above, run for real on own children. NAME is
# the script that reports the result.
observer_control_self_test() {
    # Real /proc liveness: self and PID 1 exist; a reaped child does not.
    pid_alive "$$" || { echo "self-test FAIL: self not alive" >&2; return 1; }
    sleep 0.05 &
    dead=$!
    wait "$dead" 2>/dev/null || true
    pid_alive "$dead" 2>/dev/null && { echo "self-test FAIL: dead pid alive" >&2; return 1; }
    pid_alive 1 || { echo "self-test FAIL: init not alive" >&2; return 1; }
    # A same-UID PID 1 is legitimate inside a container. Do not assume
    # a signal-zero probe is denied there. Simulate only its refusal in
    # a subshell while pid_alive still has to read the live process.
    (
        # eval: a function of this name in plain sight makes shellcheck
        # suspect every real kill in every script that reads this file.
        eval 'kill() { return 1; }'
        pid_alive "$$"
    ) || { echo "self-test FAIL: signal refusal hid a live process" >&2; return 1; }
    # signal_observer: empty pid is a no-op; TERM stops a sleeper exactly once.
    OBSERVER_PID=
    signal_observer TERM || { echo "self-test FAIL: empty pid" >&2; return 1; }
    sleep 30 &
    OBSERVER_PID=$!
    signal_observer TERM || { echo "self-test FAIL: TERM undelivered" >&2; return 1; }
    sleep 0.2
    pid_alive "$OBSERVER_PID" && { echo "self-test FAIL: sleeper survived TERM" >&2; kill -KILL "$OBSERVER_PID" 2>/dev/null || true; return 1; }
    wait "$OBSERVER_PID" 2>/dev/null || true
    OBSERVER_PID=
    echo "$1 self-test: OK"
    return 0
}

verify_cell_usage() {
    echo "usage: $0 --self-test | --binary P11SCOPE --work DIR [--keep]" >&2
    exit 2
}

# verify_cell_args "$@": the command line of a verify cell,
# `--self-test | --binary P11SCOPE --work DIR [--keep]`. Sets MODE ("self" or
# empty), BINARY, WORK and KEEP; anything else exits 2, as does a live run
# whose observer is not executable.
verify_cell_args() {
    MODE="" BINARY="" WORK="" KEEP=0
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --self-test) MODE=self; shift ;;
            --binary) [ "$#" -ge 2 ] || verify_cell_usage; BINARY=$2; shift 2 ;;
            --work) [ "$#" -ge 2 ] || verify_cell_usage; WORK=$2; shift 2 ;;
            --keep) KEEP=1; shift ;;
            *) verify_cell_usage ;;
        esac
    done
    if [ "$MODE" = self ]; then
        [ -z "$BINARY$WORK" ] && [ "$KEEP" -eq 0 ] || verify_cell_usage
    else
        [ -n "$BINARY" ] && [ -n "$WORK" ] || verify_cell_usage
        [ -x "$BINARY" ] || { echo "observer is not executable: $BINARY" >&2; exit 2; }
    fi
}

# verify_cell_workdir DIR: the work dir of a root cell, made when absent; an
# existing one must be the caller's own real directory with mode 700 (exit 2
# otherwise). Leaves umask 077.
verify_cell_workdir() {
    umask 077
    if [ -e "$1" ] || [ -L "$1" ]; then
        [ -d "$1" ] && [ ! -L "$1" ] && [ "$(stat -Lc %u "$1")" = "$(id -u)" ] || {
            echo "work dir must be a caller-owned real directory: $1" >&2; exit 2
        }
        [ "$(stat -c %a "$1")" = 700 ] || {
            echo "work dir must have mode 700: $1" >&2; exit 2
        }
    else
        mkdir -p "$1"
        chmod 700 "$1"
    fi
}

# Folders these scripts empty. A script removes a folder it did not create in
# this very step only when one of them made exactly that folder: the mark lies
# beside it (DIR.p11scope-own), so nothing is added to what a build or a tool
# finds inside, and holds the folder's device and inode, so another folder put
# in its place later is not taken for ours. An empty folder may go. Anything
# else is refused, so a --work or OUT that names a user's folder loses nothing.
own_dir_remove() {
    [ -n "${1:-}" ] || { echo "no folder named to remove" >&2; return 1; }
    set -- "${1%/}"
    if [ -e "$1" ] || [ -L "$1" ]; then
        if [ -L "$1" ] || [ ! -d "$1" ] || { [ -n "$(ls -A -- "$1" 2>&1)" ] &&
            [ "$(cat -- "$1.p11scope-own" 2>/dev/null)" != "$(stat -c %d:%i -- "$1")" ]; }; then
            echo "refusing to remove $1: these scripts did not make it; name a new folder" >&2
            return 1
        fi
        rm -rf -- "$1" || return 1
    fi
    rm -f -- "$1.p11scope-own"
}

# own_dir_mark DIR: DIR is ours, for a later own_dir_remove.
own_dir_mark() {
    stat -c %d:%i -- "${1%/}" > "${1%/}.p11scope-own"
}

# own_dir_new DIR: DIR as a new empty folder of ours.
own_dir_new() {
    own_dir_remove "$1" && mkdir -p -- "$1" && own_dir_mark "$1"
}

# softhsm_private_conf CONF TOKENDIR: an empty TOKENDIR, in CONF the
# configuration of a disposable SoftHSM token there, and SOFTHSM2_CONF naming
# it, so that no run touches a system token. The caller initialises the token:
# label, PINs and what a failure means are its own.
softhsm_private_conf() {
    [ -n "$1" ] && [ -n "$2" ] || return 1
    export SOFTHSM2_CONF="$1"
    own_dir_new "$2" || return 1
    cat > "$1" <<EOF
directories.tokendir = $2
objectstore.backend = file
log.level = ERROR
slots.removable = false
slots.mechanisms = ALL
library.reset_on_fork = false
EOF
}

# True when this script or one of its parents holds LOCK with an exclusive
# flock. A lock file that merely exists, or that a stranger holds, is not it.
privileged_lock_held() {
    python3 -I - "$1" "$$" <<'EOF'
import os, sys
path, me = sys.argv[1], int(sys.argv[2])
try:
    inode = str(os.stat(path).st_ino)
except OSError:
    sys.exit(1)
holders = []
for line in open("/proc/locks"):
    fields = line.split()
    if "->" in fields:
        continue
    if (len(fields) >= 6 and fields[1] == "FLOCK" and fields[3] == "WRITE"
            and fields[5].rsplit(":", 1)[-1] == inode):
        holders.append(int(fields[4]))
chain, pid = {me}, me
while pid > 1:
    try:
        status = open(f"/proc/{pid}/status").read()
    except OSError:
        break
    pid = int(next(l.split()[1] for l in status.splitlines() if l.startswith("PPid:")))
    chain.add(pid)
sys.exit(0 if any(h in chain for h in holders) else 1)
EOF
}

# A controlled provider directory is a few megabytes. Cap the stream so a
# compromised or hostile image cannot fill the host filesystem through the
# copy step, and refuse a stream that reaches the cap rather than attaching
# from a silently truncated archive.
MAX_CONTAINER_TAR_BYTES=${MAX_CONTAINER_TAR_BYTES:-268435456}

capped_container_tar() {
    cct_out=$1
    shift
    "$@" | head -c "$MAX_CONTAINER_TAR_BYTES" > "$cct_out" || return 1
    cct_size=$(stat -Lc %s "$cct_out") || return 1
    [ "$cct_size" -gt 0 ] || {
        echo "container provider stream produced no bytes" >&2
        return 1
    }
    [ "$cct_size" -lt "$MAX_CONTAINER_TAR_BYTES" ] || {
        echo "container provider stream reached the $MAX_CONTAINER_TAR_BYTES byte cap" >&2
        return 1
    }
}

# Gate scripts source this library from the repository root. Capture that
# location before a caller changes cwd; the helper never consumes command stdin.
RECORDED_PROCESS_EXEC=$(pwd -P)/scripts/recorded-process-exec.py

recorded_process_control() {
    python3 -I "$RECORDED_PROCESS_EXEC" "$@"
}

# Read the coordinator's own Linux identity without forking, changing caller
# positional parameters, or retaining a modified IFS.
recorded_process_coordinator_identity() {
    RECORDED_COORDINATOR_PID=
    RECORDED_COORDINATOR_STARTTIME=
    if ! IFS= read -r _rp_coordinator_stat </proc/self/stat; then
        unset _rp_coordinator_stat
        return 1
    fi
    _rp_coordinator_pid=${_rp_coordinator_stat%% *}
    _rp_coordinator_tail=${_rp_coordinator_stat##*) }
    if [ "$_rp_coordinator_tail" = "$_rp_coordinator_stat" ]; then
        unset _rp_coordinator_stat _rp_coordinator_pid _rp_coordinator_tail
        return 1
    fi
    if ! IFS=' ' read -r _rp_coordinator_state _rp_coordinator_ppid _rp_coordinator_pgrp \
        _rp_coordinator_session _rp_coordinator_tty _rp_coordinator_tpgid _rp_coordinator_flags \
        _rp_coordinator_minflt _rp_coordinator_cminflt _rp_coordinator_majflt \
        _rp_coordinator_cmajflt _rp_coordinator_utime _rp_coordinator_stime \
        _rp_coordinator_cutime _rp_coordinator_cstime _rp_coordinator_priority \
        _rp_coordinator_nice _rp_coordinator_threads _rp_coordinator_itrealvalue \
        _rp_coordinator_starttime _rp_coordinator_rest <<EOF
$_rp_coordinator_tail
EOF
    then
        unset _rp_coordinator_stat _rp_coordinator_pid _rp_coordinator_tail \
            _rp_coordinator_state _rp_coordinator_ppid _rp_coordinator_pgrp \
            _rp_coordinator_session _rp_coordinator_tty _rp_coordinator_tpgid \
            _rp_coordinator_flags _rp_coordinator_minflt _rp_coordinator_cminflt \
            _rp_coordinator_majflt _rp_coordinator_cmajflt _rp_coordinator_utime \
            _rp_coordinator_stime _rp_coordinator_cutime _rp_coordinator_cstime \
            _rp_coordinator_priority _rp_coordinator_nice _rp_coordinator_threads \
            _rp_coordinator_itrealvalue _rp_coordinator_starttime _rp_coordinator_rest
        return 1
    fi
    case $_rp_coordinator_pid:$_rp_coordinator_starttime in
        ''|*[!0-9:]*|0:*|*:0)
            unset _rp_coordinator_stat _rp_coordinator_pid _rp_coordinator_tail \
                _rp_coordinator_state _rp_coordinator_ppid _rp_coordinator_pgrp \
                _rp_coordinator_session _rp_coordinator_tty _rp_coordinator_tpgid \
                _rp_coordinator_flags _rp_coordinator_minflt _rp_coordinator_cminflt \
                _rp_coordinator_majflt _rp_coordinator_cmajflt _rp_coordinator_utime \
                _rp_coordinator_stime _rp_coordinator_cutime _rp_coordinator_cstime \
                _rp_coordinator_priority _rp_coordinator_nice _rp_coordinator_threads \
                _rp_coordinator_itrealvalue _rp_coordinator_starttime _rp_coordinator_rest
            return 1
            ;;
    esac
    RECORDED_COORDINATOR_PID=$_rp_coordinator_pid
    RECORDED_COORDINATOR_STARTTIME=$_rp_coordinator_starttime
    unset _rp_coordinator_stat _rp_coordinator_pid _rp_coordinator_tail \
        _rp_coordinator_state _rp_coordinator_ppid _rp_coordinator_pgrp \
        _rp_coordinator_session _rp_coordinator_tty _rp_coordinator_tpgid \
        _rp_coordinator_flags _rp_coordinator_minflt _rp_coordinator_cminflt \
        _rp_coordinator_majflt _rp_coordinator_cmajflt _rp_coordinator_utime \
        _rp_coordinator_stime _rp_coordinator_cutime _rp_coordinator_cstime \
        _rp_coordinator_priority _rp_coordinator_nice _rp_coordinator_threads \
        _rp_coordinator_itrealvalue _rp_coordinator_starttime _rp_coordinator_rest
}

# 0: exact generation live; 1: gone/replaced/zombie; 2: observation unknown.
recording_launcher_active() {
    RECORDED_LAUNCHER_STATE=unknown
    [ "$#" -eq 2 ] || return 2
    if rla_state=$(recorded_process_control active "$1" "$2"); then rla_status=0; else rla_status=$?; fi
    case $rla_status:$rla_state in
        0:live|1:gone|1:zombie|1:replaced) RECORDED_LAUNCHER_STATE=$rla_state; return "$rla_status" ;;
        *) return 2 ;;
    esac
}

# Successful termination proves the original generation ended. Reaping remains
# the owning caller's job; a numeric wait here could wait on a reused child PID.
terminate_recording_launcher() {
    [ "$#" -ge 2 ] && [ "$#" -le 3 ] || return 2
    trl_pid=$1
    trl_starttime=$2
    trl_privilege=${3:-user}
    case $trl_privilege in user|root) ;; *) return 2 ;; esac
    if recording_launcher_active "$trl_pid" "$trl_starttime"; then
        trl_state=0
    else
        trl_state=$?
    fi
    case $trl_state in 1) return 0 ;; 0) ;; *) return 2 ;; esac
    for trl_signal in TERM KILL; do
        if ! signal_pinned_process "$trl_privilege" "$trl_signal" "$trl_pid" "$trl_starttime"; then
            if recording_launcher_active "$trl_pid" "$trl_starttime"; then return 1; else trl_state=$?; fi
            [ "$trl_state" -eq 1 ] && return 0
            return 2
        fi
        if recorded_process_control wait-gone "$trl_pid" "$trl_starttime" >/dev/null; then
            trl_state=0
        else
            trl_state=$?
        fi
        case $trl_state in 1) return 0 ;; 0) ;; *) return 2 ;; esac
    done
    return 1
}

# Publish every field in the calling shell before issuing the matching ACK.
# ROOT/USER_RECORD_IDENTITY contains the full pinned context (including the
# absolute monotonic deadline); CONTROL is its path and PHASE is trap-visible.
publish_recorded_process_fields() {
    if [ "$_rp_mode" = root ]; then
        ROOT_RECORD_CONTROL=$_rp_path ROOT_RECORD_IDENTITY=$_rp_context ROOT_RECORD_PHASE=$_rp_phase
        ROOT_LAUNCH_PID=$_rp_launcher ROOT_LAUNCH_STARTTIME=$_rp_launch_start
        ROOT_PROCESS_PID=$_rp_process ROOT_PROCESS_STARTTIME=$_rp_process_start
        export ROOT_RECORD_CONTROL ROOT_RECORD_IDENTITY ROOT_RECORD_PHASE ROOT_LAUNCH_PID \
            ROOT_LAUNCH_STARTTIME ROOT_PROCESS_PID ROOT_PROCESS_STARTTIME
    else
        USER_RECORD_CONTROL=$_rp_path USER_RECORD_IDENTITY=$_rp_context USER_RECORD_PHASE=$_rp_phase
        USER_PROCESS_LAUNCH_PID=$_rp_launcher USER_PROCESS_LAUNCH_STARTTIME=$_rp_launch_start
        USER_PROCESS_PID=$_rp_process USER_PROCESS_STARTTIME=$_rp_process_start
        export USER_RECORD_CONTROL USER_RECORD_IDENTITY USER_RECORD_PHASE USER_PROCESS_LAUNCH_PID \
            USER_PROCESS_LAUNCH_STARTTIME USER_PROCESS_PID USER_PROCESS_STARTTIME
    fi
}

recorded_process_launch_failed() {
    recorded_process_control cancel "$_rp_context" || return 1
    # No tuple is erased on failure. A caller trap owns bounded finalization.
    return 1
}

launch_recorded_process() {
    _rp_mode=$1 _rp_pidfile=$2 _rp_log=$3 _rp_stderr=$4
    shift 4
    [ "$#" -gt 0 ] || return 1
    if [ "$_rp_mode" = root ]; then
        [ -z "${ROOT_RECORD_CONTROL:-}" ] || return 1
    else
        [ -z "${USER_RECORD_CONTROL:-}" ] || return 1
    fi
    _rp_prepared=$(recorded_process_control prepare "$_rp_pidfile" 8) || return 1
    { IFS= read -r _rp_path; IFS= read -r _rp_context; } <<EOF
$_rp_prepared
EOF
    _rp_launcher= _rp_launch_start= _rp_process= _rp_process_start= _rp_phase=prepared
    publish_recorded_process_fields
    if ! recorded_process_coordinator_identity \
        || ! recorded_process_control bind-coordinator "$_rp_context" \
            "$RECORDED_COORDINATOR_PID" "$RECORDED_COORDINATOR_STARTTIME"; then
        recorded_process_control cleanup "$_rp_context" || return 1
        _rp_path= _rp_context= _rp_phase=finalized
        publish_recorded_process_fields
        return 1
    fi
    # Async POSIX shells otherwise replace inherited stdin with /dev/null.
    # Explicit duplication preserves it, without using it as a control channel.
    if [ "$_rp_mode" = root ]; then
        set -- python3 -I "$RECORDED_PROCESS_EXEC" exec "$_rp_context" launcher - \
            sudo -n python3 -I "$RECORDED_PROCESS_EXEC" exec "$_rp_context" root "$_rp_pidfile" "$@"
    else
        set -- python3 -I "$RECORDED_PROCESS_EXEC" exec "$_rp_context" user "$_rp_pidfile" "$@"
    fi
    if [ -n "$_rp_stderr" ]; then
        "$@" <&9 9<&- > "$_rp_log" 2> "$_rp_stderr" &
    else
        "$@" <&9 9<&- > "$_rp_log" 2>&1 &
    fi
    _rp_launcher=$!
    _rp_phase=spawned
    publish_recorded_process_fields
    if [ "$_rp_mode" = root ]; then _rp_self_phase=launcher; else _rp_self_phase=user; fi
    _rp_record=$(recorded_process_control read "$_rp_context" "$_rp_self_phase" self "$_rp_launcher" 0) \
        || { recorded_process_launch_failed; return 1; }
    # Strict native parsing has already required exactly these two integers.
    _rp_launch_start=${_rp_record#* }
    if [ "$_rp_mode" = user ]; then _rp_process=$_rp_launcher; _rp_process_start=$_rp_launch_start; fi
    # ACK publication itself can be interrupted. This phase conservatively
    # means execution may be authorized, even before the ACK helper returns.
    _rp_phase=$_rp_self_phase-acknowledging
    publish_recorded_process_fields
    recorded_process_control ack "$_rp_context" "$_rp_self_phase" "$_rp_launcher" "$_rp_launch_start" \
        || { recorded_process_launch_failed; return 1; }
    _rp_phase=$_rp_self_phase-acknowledged
    publish_recorded_process_fields
    if [ "$_rp_mode" = root ]; then
        _rp_record=$(recorded_process_control read "$_rp_context" root self 0 0) \
            || { recorded_process_launch_failed; return 1; }
        _rp_process=${_rp_record% *} _rp_process_start=${_rp_record#* } _rp_phase=root-acknowledging
        publish_recorded_process_fields
        recorded_process_control ack "$_rp_context" root "$_rp_process" "$_rp_process_start" \
            || { recorded_process_launch_failed; return 1; }
        _rp_phase=root-acknowledged
        publish_recorded_process_fields
    fi
    recorded_process_control read "$_rp_context" "$_rp_mode" committed "$_rp_process" "$_rp_process_start" >/dev/null \
        || { recorded_process_launch_failed; return 1; }
    recorded_process_control cleanup "$_rp_context" || return 1
    # A successful launch transfers its tuples to the caller. Only pending
    # attempts block the next launch; finalizers must not kill transferred roles.
    _rp_phase=committed _rp_path= _rp_context=
    publish_recorded_process_fields
}

launch_root_recorded_process() {
    [ "$#" -ge 3 ] || return 1
    _lrrp_pidfile=$1 _lrrp_log=$2
    shift 2
    launch_recorded_process root "$_lrrp_pidfile" "$_lrrp_log" "" "$@" 9<&0
}

launch_root_recorded_process_split() {
    [ "$#" -ge 4 ] && [ -n "$3" ] || return 1
    _lrrps_pidfile=$1 _lrrps_stdout=$2 _lrrps_stderr=$3
    shift 3
    launch_recorded_process root "$_lrrps_pidfile" "$_lrrps_stdout" "$_lrrps_stderr" "$@" 9<&0
}

launch_user_recorded_process() {
    [ "$#" -ge 3 ] || return 1
    _lurp_pidfile=$1 _lurp_log=$2
    shift 2
    launch_recorded_process user "$_lurp_pidfile" "$_lurp_log" "" "$@" 9<&0
}

finalize_recorded_process() {
    frp_mode=$1
    if [ "$frp_mode" = root ]; then
        frp_context=${ROOT_RECORD_IDENTITY:-} frp_launcher=${ROOT_LAUNCH_PID:-}
        frp_start=${ROOT_LAUNCH_STARTTIME:-} frp_pid=${ROOT_PROCESS_PID:-} frp_pstart=${ROOT_PROCESS_STARTTIME:-}
    else
        frp_context=${USER_RECORD_IDENTITY:-} frp_launcher=${USER_PROCESS_LAUNCH_PID:-}
        frp_start=${USER_PROCESS_LAUNCH_STARTTIME:-} frp_pid=${USER_PROCESS_PID:-} frp_pstart=${USER_PROCESS_STARTTIME:-}
    fi
    [ -n "$frp_context" ] || return 0
    recorded_process_control cancel "$frp_context" || return 1
    # The shell may have been interrupted between backgrounding and storing
    # $!. Even an empty tentative PID is not evidence that no wrapper exists.
    [ -n "$frp_launcher" ] && [ -n "$frp_start" ] || return 1
    if [ -n "$frp_pid" ]; then terminate_recording_launcher "$frp_pid" "$frp_pstart" "$frp_mode" || return 1; fi
    if [ -n "$frp_launcher" ]; then
        # Tentative $! alone never authorizes a signal, wait, or clearing custody.
        [ -n "$frp_start" ] || return 1
        terminate_recording_launcher "$frp_launcher" "$frp_start" "$frp_mode" || return 1
    fi
    recorded_process_control cleanup "$frp_context" || return 1
    if [ "$frp_mode" = root ]; then
        ROOT_RECORD_CONTROL= ROOT_RECORD_IDENTITY= ROOT_RECORD_PHASE=finalized
        ROOT_LAUNCH_PID= ROOT_LAUNCH_STARTTIME= ROOT_PROCESS_PID= ROOT_PROCESS_STARTTIME=
    else
        USER_RECORD_CONTROL= USER_RECORD_IDENTITY= USER_RECORD_PHASE=finalized
        USER_PROCESS_LAUNCH_PID= USER_PROCESS_LAUNCH_STARTTIME= USER_PROCESS_PID= USER_PROCESS_STARTTIME=
    fi
}

finalize_root_recorded_process() { finalize_recorded_process root; }
finalize_user_recorded_process() { finalize_recorded_process user; }

# Generic durable reader: it never acknowledges an unrelated workload record.
#
# The reading PRINCIPAL must match whoever created the record. The custody
# predicate in recorded-process-exec accepts owners `(0, os.getuid())` and reads
# no environment at all, so reading a user-created record through `sudo` narrows
# that set to {root} and refuses a record that is perfectly well formed --
# SUDO_UID does not help, because nothing consults it. Both wrappers below run
# the SAME strict predicate; only the principal differs. Do not "fix" a
# mismatch by widening the privileged reader's accepted ownership: that would
# let any user-created tuple satisfy a check whose whole purpose is to prove the
# record came from the privileged recorded process.
_wait_process_record() {
    wpr_sudo=$1 wpr_label=$2 wpr_pidfile=$3 wpr_launcher=$4 wpr_starttime=$5
    wpr_attempt=0
    while [ "$wpr_attempt" -lt 160 ]; do
        if wpr_record=$($wpr_sudo python3 -I "$RECORDED_PROCESS_EXEC" durable-read "$wpr_pidfile"); then
            printf '%s\n' "$wpr_record"
            return 0
        else wpr_status=$?; fi
        [ "$wpr_status" -eq 3 ] || return 2
        if recording_launcher_active "$wpr_launcher" "$wpr_starttime"; then :; else
            wpr_status=$?
            return "$wpr_status"
        fi
        wpr_attempt=$((wpr_attempt + 1))
        sleep 0.05
    done
    echo "$wpr_label process identity was not recorded" >&2
    return 1
}

wait_root_process_record() {
    [ "$#" -eq 3 ] || return 2
    _wait_process_record "sudo -n" root "$1" "$2" "$3"
}

# For a workload the lane deliberately runs as the invoking user -- e.g. a
# scope created by root but entered with --uid/--gid -- whose record is
# therefore user-owned.
wait_user_process_record() {
    [ "$#" -eq 3 ] || return 2
    _wait_process_record "" user "$1" "$2" "$3"
}

process_starttime() {
    pst_pid=$1
    case $pst_pid in ''|*[!0-9]*) return 1 ;; esac
    pst_value=$(awk '{ sub(/^[0-9]+ \(.*\) /, ""); split($0, tail, " "); print tail[20]; exit }' \
        "/proc/$pst_pid/stat" 2>/dev/null) || return 1
    case $pst_value in ''|*[!0-9]*) return 1 ;; esac
    printf '%s\n' "$pst_value"
}

root_process_starttime() {
    rpst_pid=$1
    case $rpst_pid in ''|*[!0-9]*) return 1 ;; esac
    rpst_value=$(sudo -n awk '{ sub(/^[0-9]+ \(.*\) /, ""); split($0, tail, " "); print tail[20]; exit }' \
        "/proc/$rpst_pid/stat" 2>/dev/null) || return 1
    case $rpst_value in ''|*[!0-9]*) return 1 ;; esac
    printf '%s\n' "$rpst_value"
}

process_matches_starttime() {
    pms_pid=$1
    pms_expected=$2
    pms_current=$(process_starttime "$pms_pid") || return 1
    [ "$pms_current" = "$pms_expected" ]
}

process_session_id() {
    psid_pid=$1
    case $psid_pid in ''|*[!0-9]*) return 1 ;; esac
    psid_value=$(awk '{ sub(/^[0-9]+ \(.*\) /, ""); split($0, tail, " "); print tail[4]; exit }' \
        "/proc/$psid_pid/stat" 2>/dev/null) || return 1
    case $psid_value in ''|*[!0-9]*) return 1 ;; esac
    printf '%s\n' "$psid_value"
}

process_matches_session() {
    pms_pid=$1
    pms_starttime=$2
    pms_sid=$3
    process_matches_starttime "$pms_pid" "$pms_starttime" \
        && [ "$(process_session_id "$pms_pid")" = "$pms_sid" ]
}

root_process_matches_starttime() {
    rpms_pid=$1
    rpms_expected=$2
    rpms_current=$(root_process_starttime "$rpms_pid") || return 1
    [ "$rpms_current" = "$rpms_expected" ]
}

signal_pinned_process() {
    spp_privilege=$1
    shift
    case $spp_privilege in
        user) spp_python='python3 -I' ;;
        root) spp_python='sudo -n python3 -I' ;;
        *) return 1 ;;
    esac
    $spp_python scripts/lane-lib-oracle-1.py "$@"
}

signal_verified_process() {
    signal_pinned_process user "$@"
}

signal_verified_root_process() {
    signal_pinned_process root "$@"
}

# Start a user-owned command as its own session/process group and retain the
# identity that makes a later pidfd signal safe across PID reuse.
launch_user_recorded_process_group() {
    lurpg_pidfile=$1
    lurpg_log=$2
    shift 2
    [ "$#" -gt 0 ] || return 1
    [ ! -e "$lurpg_pidfile" ] || {
        echo "user process-group identity file already exists" >&2
        return 1
    }
    umask 077
    USER_PROCESS_SID=
    export USER_PROCESS_SID
    python3 -I scripts/lane-lib-oracle-2.py "$lurpg_pidfile" "$@" > "$lurpg_log" 2>&1 &
    USER_PROCESS_LAUNCH_PID=$!
    # This direct child identity is trap-visible before the durable group
    # record appears. It is never refreshed after launch failure.
    USER_PROCESS_PID=$USER_PROCESS_LAUNCH_PID
    USER_PROCESS_STARTTIME=$(process_starttime "$USER_PROCESS_LAUNCH_PID" 2>/dev/null || true)
    USER_PROCESS_INITIAL_STARTTIME=$USER_PROCESS_STARTTIME
    USER_PROCESS_PGID=
    USER_PROCESS_PIDFILE=$lurpg_pidfile
    lurpg_attempt=0
    while [ ! -s "$lurpg_pidfile" ] && [ "$lurpg_attempt" -lt 160 ]; do
        kill -0 "$USER_PROCESS_LAUNCH_PID" 2>/dev/null || {
            echo "user process group exited before recording its identity" >&2
            USER_PROCESS_LAUNCH_PID=
            return 1
        }
        lurpg_attempt=$((lurpg_attempt + 1))
        sleep 0.05
    done
    [ -s "$lurpg_pidfile" ] || {
        echo "user process group identity was not recorded" >&2
        return 1
    }
    lurpg_record=$(python3 -I scripts/lane-lib-oracle-3.py "$lurpg_pidfile" "$USER_PROCESS_LAUNCH_PID" \
        "$USER_PROCESS_INITIAL_STARTTIME" "$@"
) || {
        lurpg_status=$?
        return "$lurpg_status"
    }
    set -- $lurpg_record
    [ "$#" -eq 4 ] || return 1
    USER_PROCESS_PID=$1
    USER_PROCESS_STARTTIME=$2
    USER_PROCESS_PGID=$3
    USER_PROCESS_SID=$4
    export USER_PROCESS_SID

    python3 -I scripts/lane-lib-oracle-4.py "$USER_PROCESS_PID" "$USER_PROCESS_STARTTIME" "$USER_PROCESS_PGID" "$USER_PROCESS_SID"
    lurpg_status=$?
    [ "$lurpg_status" -eq 0 ] || {
        return "$lurpg_status"
    }
}

# Emit a closed, sorted JSON projection of one current user-owned process
# session. A member proven dead mid-snapshot (zombie, dead, or reaped with
# no PID reuse) is omitted; any other race or unidentifiable member
# invalidates the snapshot.
snapshot_user_process_session() {
    sups_sid=$1
    case $sups_sid in ''|*[!0-9]*) return 1 ;; esac
    python3 -I scripts/lane-lib-oracle-5.py "$sups_sid"
}

snapshot_user_process_group() {
    snapshot_user_process_session "$@"
}

# This slice scans once, at attach time: a provider mapped later is not
# discovered. Every manifest-free lane therefore starts its workload first and
# waits here until the provider is really mapped, before the observer attaches.
# Reads /proc/<pid>/maps through sudo so the same helper works for a container
# process owned by another uid.
wait_for_mapped_provider() {
    wfmp_pid=$1
    wfmp_name=$2
    wfmp_attempt=0
    while [ "$wfmp_attempt" -lt 200 ]; do
        sudo -n grep -Fq "$wfmp_name" "/proc/$wfmp_pid/maps" 2>/dev/null && return 0
        kill -0 "$wfmp_pid" 2>/dev/null || sudo -n test -d "/proc/$wfmp_pid" || {
            echo "target $wfmp_pid exited before mapping $wfmp_name" >&2
            return 1
        }
        wfmp_attempt=$((wfmp_attempt + 1))
        sleep 0.05
    done
    echo "target $wfmp_pid never mapped $wfmp_name" >&2
    return 1
}

# The same wait for a --cgroup lane, where the process that maps the provider is
# inside a container and its host pid is not known up front. Descendants are
# searched too, exactly as `--cgroup` itself matches them: a pod cgroup holds no
# processes of its own, they live in its per-container leaves.
wait_for_cgroup_provider() {
    wfcp_cgroup=$1
    wfcp_name=$2
    MAPPED_PROVIDER_PID=
    wfcp_attempt=0
    while [ "$wfcp_attempt" -lt 200 ]; do
        for wfcp_pid in $(sudo -n find "$wfcp_cgroup" -name cgroup.procs -exec cat {} + 2>/dev/null); do
            if sudo -n grep -Fq "$wfcp_name" "/proc/$wfcp_pid/maps" 2>/dev/null; then
                MAPPED_PROVIDER_PID=$wfcp_pid
                return 0
            fi
        done
        wfcp_attempt=$((wfcp_attempt + 1))
        sleep 0.05
    done
    echo "no process in $wfcp_cgroup mapped $wfcp_name" >&2
    return 1
}

# Readiness: trace prints `CAPTURE privacy=<tier>`; profile/metrics print the
# attach-complete stderr line (src/run.rs capture_ready_line) once probes are
# attached and the capture loop starts. Their live frame, whose ` - privacy=`
# marker is also accepted, is drawn only on a terminal (cb59e2e), so an
# observer logging to a file announces readiness with the stderr line alone.
wait_for_capture_ready() {
    wcr_log=$1
    wcr_privacy=$2
    wcr_kind=$3
    wcr_attempt=0
    while [ "$wcr_attempt" -lt 160 ]; do
        case $wcr_kind in
            trace) grep -Fqx "CAPTURE privacy=$wcr_privacy" "$wcr_log" 2>/dev/null && return 0 ;;
            profile|metrics) grep -Fq -e " - privacy=$wcr_privacy" -e "p11scope: capturing: " "$wcr_log" 2>/dev/null && return 0 ;;
            *) echo "unknown readiness kind: $wcr_kind" >&2; return 1 ;;
        esac
        [ -z "${SPID-}" ] || kill -0 "$SPID" 2>/dev/null || {
            case $wcr_kind in
                trace) grep -Fqx "CAPTURE privacy=$wcr_privacy" "$wcr_log" 2>/dev/null && return 0 ;;
                profile|metrics) grep -Fq -e " - privacy=$wcr_privacy" -e "p11scope: capturing: " "$wcr_log" 2>/dev/null && return 0 ;;
            esac
            echo "observer exited before capture readiness: $wcr_log" >&2
            # Name the reason, not just the file: on a hosted runner the log is
            # discarded with the workspace, so a bare path is unactionable.
            tail -30 "$wcr_log" >&2 2>/dev/null || :
            return 1
        }
        wcr_attempt=$((wcr_attempt + 1))
        sleep 0.05
    done
    echo "observer never reported capture readiness: $wcr_log" >&2
    tail -30 "$wcr_log" >&2 2>/dev/null || :
    return 1
}

# Discover on the host copy of a container's provider directory and rewrite
# the manifest for the container's mount namespace:
#   discover_copied_provider SAFE_ROOT PROVIDER_BASENAME DISCOVER_BIN TARGET_DIR OUT_MANIFEST
discover_copied_provider() {
    dcp_module="$1/$2"
    test -f "$dcp_module" && [ ! -L "$dcp_module" ] || {
        echo "copied provider is not a regular file" >&2
        return 1
    }
    timeout --signal=TERM --kill-after=5s 60s "$3" --module "$dcp_module" -o "$5.raw" || return 1
    rewrite_container_manifest "$5.raw" "$5" "$1" "$4" || return 1
    rm -f "$5.raw"
}

# Container discovery runs on a host copy of the container's provider
# directory, so the manifest it emits names host paths. Point module_path
# and every attach object at the same file inside the container's mount
# namespace, refusing any object that escapes the copied directory.
rewrite_container_manifest() {
    timeout --signal=TERM --kill-after=5s 60s python3 -I scripts/lane-lib-oracle-6.py "$@"
}

# Scheduling diagnostics for a failed readiness wait: the namespace's
# wide pod listing plus its events, on stderr (the harness log keeps
# them; the workflow uploads a bounded tail). Uses the caller's `kc`
# (same cluster, same objects, whatever identity ran the wait). Never
# fails: a failed dump must not mask the wait failure it explains.
dump_pod_scheduling() {
    echo "--- kubectl -n $1 get pods -o wide ---" >&2
    if ! kc -n "$1" get pods -o wide >&2; then
        echo "kubectl get pods -o wide failed" >&2
    fi
    echo "--- kubectl -n $1 get events --sort-by=.metadata.creationTimestamp ---" >&2
    if ! kc -n "$1" get events --sort-by=.metadata.creationTimestamp >&2; then
        echo "kubectl get events failed" >&2
    fi
    return 0
}

# A workload wait failure must carry the scheduler's own evidence into the
# harness log; the runtime workflow uploads a bounded tail of that log.
# Shared by both kind harnesses (identical `kc` and `WL_NS` there).
wait_for_workload_pods() {
    if kc -n "$WL_NS" wait --for=condition=Ready pod --all --timeout=240s; then
        return 0
    fi
    echo "workload pods did not become Ready; scheduling diagnostics follow" >&2
    dump_pod_scheduling "$WL_NS"
    return 1
}
