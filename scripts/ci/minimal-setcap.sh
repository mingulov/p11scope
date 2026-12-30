#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
# minimal-setcap.sh P11SCOPE OUTDIR: the v0.7.0 least-privilege cell.
# Runs the observer as the unprivileged `nobody` user with exactly the
# minimal file-capability set (no sudo, no CAP_SYS_ADMIN) at the current
# kernel.perf_event_paranoid and at 3/4, and proves: doctor/profile-pid
# work, inventory --system and run work, the post-setup drop sheds
# CAP_SYS_ADMIN, a run child inherits nothing, and each missing
# capability gives its named line. Leaves OUTDIR/results.jsonl for
# check-cell-results.py.
# Apt prerequisites: binutils gcc libcap2-bin procps python3 softhsm2
# util-linux.
# Must run as root (setcap, sysctl, runuser); restores paranoid on exit.
# It changes the host-wide perf_event_paranoid sysctl while it runs, so
# serialize with any other paranoid changer (the privileged lock).
# Exit 0 means every row passed, 1 means a cell failed, 2 means a
# harness error, 77 means a prerequisite is missing.
set -u
if [ $# -ne 2 ]; then echo "usage: minimal-setcap.sh P11SCOPE OUTDIR" >&2; exit 2; fi
# shellcheck source=scripts/own-dir.sh
. "$(dirname "$0")/../own-dir.sh" || exit 2
P=$1; OUT=$2
[ -x "$P" ] || { echo "minimal-setcap: no executable observer: $P" >&2; exit 2; }
if [ "$(id -u)" != 0 ]; then echo "minimal-setcap: must run as root" >&2; exit 2; fi
for tool in gcc getcap runuser setcap strip sysctl timeout python3; do
  command -v "$tool" >/dev/null 2>&1 || { echo "minimal-setcap: missing prerequisite: $tool" >&2; exit 77; }
done
id nobody >/dev/null 2>&1 || { echo "minimal-setcap: missing prerequisite: nobody user" >&2; exit 77; }
SOFTHSM=""
for candidate in /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so /usr/lib64/pkcs11/libsofthsm2.so; do
  if [ -r "$candidate" ]; then SOFTHSM=$candidate; break; fi
done
[ -n "$SOFTHSM" ] || { echo "minimal-setcap: missing prerequisite: SoftHSM2 provider" >&2; exit 77; }
test -r /sys/kernel/btf/vmlinux || { echo "minimal-setcap: missing prerequisite: kernel BTF" >&2; exit 77; }
umask 022
mkdir -p "$OUT" || exit 2
OUT=$(cd "$OUT" && pwd) || exit 2
# The cell binaries run as `nobody`, so they must live outside the
# runner-owned tree: /home/runner is not traversable by nobody (exit
# 126 there). A 755 mktemp under a suid-capable tmp traverses
# everywhere; vng 1.41 guests mount /var/tmp nosuid,nodev (file caps
# ignored there, every nobody row capless), so probe /var/tmp then
# /tmp, skipping any nosuid mount.
CELLTMP=""
for _base in /var/tmp /tmp; do
  [ -d "$_base" ] || continue
  if findmnt -no OPTIONS -T "$_base" 2>/dev/null | tr ',' '\n' | grep -qx "nosuid"; then
    continue
  fi
  CELLTMP=$(mktemp -d "$_base/minimal-setcap.XXXXXX" 2>/dev/null) || continue
  break
done
[ -n "$CELLTMP" ] || { echo "minimal-setcap: harness error: no suid-capable tmp for CELLTMP (/var/tmp and /tmp nosuid or missing)" >&2; exit 2; }
chmod 755 "$CELLTMP" || exit 2
mkdir -p "$CELLTMP/bin" "$CELLTMP/nobody" "$CELLTMP/out" || exit 2
chmod 700 "$CELLTMP/nobody" "$CELLTMP/out"
chown nobody:nogroup "$CELLTMP/nobody" "$CELLTMP/out" 2>/dev/null \
  || chown nobody:nobody "$CELLTMP/nobody" "$CELLTMP/out" || exit 2
RESULTS=$OUT/results.jsonl
: >"$RESULTS"
FAILED=0
# -o outputs for the nobody runs: the trust check walks ancestors, so
# they must live outside the runner-owned tree. A nobody-owned 0700
# directory under root-owned /tmp passes; files move into OUT after.
NOBODYOUT=$(mktemp -d /tmp/nobody-out.XXXXXX) || exit 2
chmod 700 "$NOBODYOUT"
chown nobody:nogroup "$NOBODYOUT" 2>/dev/null || chown nobody:nobody "$NOBODYOUT" || exit 2
row() { # CELL PASS QUALIFICATION DETAIL
  pass=$2; qual=$3
  python3 -I -c 'import json,sys; print(json.dumps({"cell":sys.argv[1],"pass":sys.argv[2]=="1","qualification":sys.argv[3],"detail":sys.argv[4][:400]}))' "$1" "$pass" "$qual" "$4" >>"$RESULTS"
  [ "$pass" = 1 ] || FAILED=$((FAILED + 1))
}
SAVED_PARANOID=$(sysctl -n kernel.perf_event_paranoid)
restore_paranoid() { sysctl -w kernel.perf_event_paranoid="$SAVED_PARANOID" >/dev/null 2>&1 || true; }
cleanup() {
  restore_paranoid
  [ -n "${NOBODYOUT:-}" ] && rm -rf "$NOBODYOUT"
  # Keep the detailed row logs beside the results for failed-run
  # debugging (CELLTMP itself lives under /var/tmp or /tmp and is removed).
  if [ -n "${CELLTMP:-}" ] && [ -d "$CELLTMP/out" ]; then
    if own_dir_new "$OUT/logs"; then
      cp -r "$CELLTMP/out/." "$OUT/logs" 2>/dev/null || true
    fi
    rm -rf "$CELLTMP"
  fi
}
trap cleanup EXIT
cat >"$CELLTMP/workload.c" <<'EOF'
#include <dlfcn.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
typedef unsigned long CK_RV;
typedef struct CK_VERSION { unsigned char major, minor; } CK_VERSION;
typedef void *CK_VOID_PTR;
typedef struct CK_FUNCTION_LIST {
    CK_VERSION version;
    CK_RV (*C_Initialize)(CK_VOID_PTR pInitArgs);
    CK_RV (*C_Finalize)(CK_VOID_PTR pReserved);
} CK_FUNCTION_LIST;
typedef CK_RV (*C_GetFunctionList)(CK_FUNCTION_LIST **);
static volatile sig_atomic_t quiet;
static void on_usr1(int sig) { (void)sig; quiet = 1; }
int main(int argc, char **argv) {
    signal(SIGUSR1, on_usr1);
    int iters = argc > 1 ? atoi(argv[1]) : 200;
    const char *paths[] = {
        "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
        "/usr/lib64/pkcs11/libsofthsm2.so",
        NULL,
    };
    void *h = NULL;
    for (int i = 0; paths[i] && !h; i++)
        h = dlopen(paths[i], RTLD_NOW);
    if (!h) { fprintf(stderr, "dlopen failed\n"); return 1; }
    C_GetFunctionList get_list = (C_GetFunctionList)dlsym(h, "C_GetFunctionList");
    printf("ready pid=%d\n", (int)getpid());
    fflush(stdout);
    /* argv[2], when given, gates the first call: no call runs until that
       file exists (polled every 20 ms, up to 120 s). */
    if (argc > 2) {
        for (int t = 0; t < 6000 && access(argv[2], F_OK) != 0; t++)
            usleep(20000);
        if (access(argv[2], F_OK) != 0)
            return 0;
    }
    for (int i = 0; i < iters; i++) {
        while (quiet)
            pause();
        CK_FUNCTION_LIST *f = NULL;
        if (get_list && get_list(&f) == 0 && f) {
            f->C_Initialize(NULL);
            f->C_Finalize(NULL);
        }
        usleep(200000);
    }
    return 0;
}
EOF
gcc -O1 -o "$CELLTMP/workload" "$CELLTMP/workload.c" -ldl || exit 2
# SIGUSR1 quiesces the workload: it finishes its current call, then
# idles until killed, so a capture ending later sees no call in flight
# (an in-flight call at the stop is an honest partial, but a race of
# this harness, not a capability result).
# Late-dlopen variant for the post-shed dynamic path: prints ready
# immediately (so the observer attaches and sheds first), then waits
# (DELAY seconds, or until the trigger file at an absolute DELAY path
# exists, so the harness can release it only after it saw the shed),
# dlopens and prints "loaded". Early dlopen needs no dynamic work
# after the shed, so it cannot prove the shed kept a working grant.
cat >"$CELLTMP/workload-late.c" <<'EOF'
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
typedef unsigned long CK_RV;
typedef struct CK_VERSION { unsigned char major, minor; } CK_VERSION;
typedef void *CK_VOID_PTR;
typedef struct CK_FUNCTION_LIST {
    CK_VERSION version;
    CK_RV (*C_Initialize)(CK_VOID_PTR pInitArgs);
    CK_RV (*C_Finalize)(CK_VOID_PTR pReserved);
} CK_FUNCTION_LIST;
typedef CK_RV (*C_GetFunctionList)(CK_FUNCTION_LIST **);
int main(int argc, char **argv) {
    int iters = argc > 1 ? atoi(argv[1]) : 200;
    const char *wait_for = argc > 2 ? argv[2] : "5";
    const char *paths[] = {
        "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
        "/usr/lib64/pkcs11/libsofthsm2.so",
        NULL,
    };
    printf("ready pid=%d\n", (int)getpid());
    fflush(stdout);
    if (wait_for[0] == '/') {
        int waited = 0;
        while (access(wait_for, F_OK) != 0) {
            if (++waited > 2400) { fprintf(stderr, "late trigger never came\n"); return 1; }
            usleep(50000);
        }
    } else if (atoi(wait_for) > 0) {
        sleep((unsigned)atoi(wait_for));
    }
    void *h = NULL;
    for (int i = 0; paths[i] && !h; i++)
        h = dlopen(paths[i], RTLD_NOW);
    if (!h) { fprintf(stderr, "late dlopen failed\n"); return 1; }
    C_GetFunctionList get_list = (C_GetFunctionList)dlsym(h, "C_GetFunctionList");
    printf("loaded pid=%d\n", (int)getpid());
    fflush(stdout);
    for (int i = 0; i < iters; i++) {
        CK_FUNCTION_LIST *f = NULL;
        if (get_list && get_list(&f) == 0 && f) {
            f->C_Initialize(NULL);
            f->C_Finalize(NULL);
        }
        usleep(200000);
    }
    return 0;
}
EOF
gcc -O1 -o "$CELLTMP/workload-late" "$CELLTMP/workload-late.c" -ldl || exit 2
# Hermetic sleeper for the run-child cell: the owned child execs
# fd-pinned (/proc/self/fd/N, so comm is the fd number, never the
# program name), and a host uutils /bin/sleep can exit 1 under such an
# exec — match the run.rs build_sleeper precedent instead of /bin/sleep.
cat >"$CELLTMP/sleeper.c" <<'EOF'
#include <stdlib.h>
#include <unistd.h>
int main(int argc, char **argv) {
    unsigned secs = argc > 1 ? (unsigned)atoi(argv[1]) : 8;
    sleep(secs);
    return 0;
}
EOF
gcc -O1 -o "$CELLTMP/sleeper" "$CELLTMP/sleeper.c" || exit 2
# Capability-drop helper for the DaemonSet rows: root with exactly the
# shipped grant (SYS_ADMIN, SYS_PTRACE, DAC_READ_SEARCH), via bounding
# drops plus capset, then exec. capsh cannot restrict root across exec
# (a bare uid-0 exec re-grants full), so this tiny helper does it.
cat >"$CELLTMP/dropcaps.c" <<'EOF'
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <sys/syscall.h>
#include <sys/prctl.h>
#include <linux/capability.h>
#include <linux/prctl.h>
int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "usage: dropcaps MASK CMD...\n"); return 2; }
    unsigned long long keep = strtoull(argv[1], 0, 0);
    int last = -1;
    FILE *f = fopen("/proc/sys/kernel/cap_last_cap", "r");
    if (!f) { perror("cap_last_cap"); return 1; }
    if (fscanf(f, "%d", &last) != 1 || last < 0) { perror("cap_last_cap"); fclose(f); return 1; }
    fclose(f);
    for (int cap = 0; cap <= last; cap++) {
        int held = cap < 64 ? !!(keep & (1ULL << cap)) : 0;
        if (!held) {
            if (prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) && errno != EINVAL)
                { perror("PR_CAPBSET_DROP"); return 1; }
        }
    }
    struct __user_cap_header_struct hdr = { _LINUX_CAPABILITY_VERSION_3, 0 };
    struct __user_cap_data_struct data[2];
    if (syscall(SYS_capget, &hdr, data)) { perror("capget"); return 1; }
    data[0].effective &= (unsigned)(keep & 0xffffffffULL);
    data[0].permitted &= (unsigned)(keep & 0xffffffffULL);
    data[0].inheritable &= (unsigned)(keep & 0xffffffffULL);
    data[1].effective &= (unsigned)((keep >> 32) & 0xffffffffULL);
    data[1].permitted &= (unsigned)((keep >> 32) & 0xffffffffULL);
    data[1].inheritable &= (unsigned)((keep >> 32) & 0xffffffffULL);
    if (syscall(SYS_capset, &hdr, data)) { perror("capset"); return 1; }
    if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0)) { perror("ambient"); return 1; }
    execvp(argv[2], argv + 2);
    perror("exec");
    return 127;
}
EOF
gcc -O1 -o "$CELLTMP/dropcaps" "$CELLTMP/dropcaps.c" || exit 2
FULL_CAPS="cap_bpf,cap_checkpoint_restore,cap_dac_read_search,cap_perfmon,cap_sys_ptrace"
mkobserver() { # NAME CAPSPEC — copy staged under CELLTMP/bin with CAPSPEC=ep
  # A failed copy must abort: setcap would happily label the truncation.
  cp -p "$P" "$CELLTMP/bin/$1" || return 1
  # Strip the copies (never the original): six debug binaries exhaust a
  # small guest tmpfs; the stripped copies execute identically.
  strip "$CELLTMP/bin/$1" || return 1
  setcap "$2=ep" "$CELLTMP/bin/$1" || return 1
  getcap "$CELLTMP/bin/$1" | grep -q . || return 1
}
mkobserver full "$FULL_CAPS" || exit 2
mkobserver miss-cap_bpf "cap_checkpoint_restore,cap_dac_read_search,cap_perfmon,cap_sys_ptrace" || exit 2
mkobserver miss-cap_perfmon "cap_bpf,cap_checkpoint_restore,cap_dac_read_search,cap_sys_ptrace" || exit 2
mkobserver miss-cap_checkpoint_restore "cap_bpf,cap_dac_read_search,cap_perfmon,cap_sys_ptrace" || exit 2
mkobserver miss-cap_dac_read_search "cap_bpf,cap_checkpoint_restore,cap_perfmon,cap_sys_ptrace" || exit 2
mkobserver miss-cap_sys_ptrace "cap_bpf,cap_checkpoint_restore,cap_dac_read_search,cap_perfmon" || exit 2
# Plain copy without file caps for the DaemonSet rows: dropcaps narrows
# the bounding set first, and a file-cap binary whose grant exceeds the
# narrowed bounding set refuses exec (EPERM).
cp -p "$P" "$CELLTMP/bin/plain" || exit 2
strip "$CELLTMP/bin/plain" || exit 2
# Harness proof before the first nobody row: the staged observer must be
# traversable and executable by nobody, else every row would fail 126.
runuser -u nobody -- test -x "$CELLTMP/bin/full" || {
  echo "minimal-setcap: harness error: nobody cannot execute $CELLTMP/bin/full" >&2
  exit 2
}
as_nobody() { # runs "$@" as nobody with a private TMPDIR; caller redirects
  runuser -u nobody -- env TMPDIR="$CELLTMP/nobody" "$@"
}
# Positive control: file capabilities must survive on CELLTMP. A nosuid
# mount ignores them, and every nobody row would then run capless while
# the test -x pre-check above still passes. Build a hermetic cat (a
# /bin/cat copy breaks under uutils multicall: argv[0] selects the
# applet), grant one cap, run as nobody on /proc/self/status (its own
# status), and require a nonzero CapEff; anything else is a harness
# error.
cat >"$CELLTMP/capcheck.c" <<'EOF'
#include <stdio.h>
int main(int argc, char **argv) {
    if (argc < 2) return 2;
    FILE *f = fopen(argv[1], "r");
    if (!f) return 1;
    char buf[8192];
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, f)) > 0) {
        if (fwrite(buf, 1, n, stdout) != n) return 1;
    }
    fclose(f);
    return 0;
}
EOF
gcc -O1 -o "$CELLTMP/bin/capcheck" "$CELLTMP/capcheck.c" || exit 2
setcap "cap_sys_ptrace=ep" "$CELLTMP/bin/capcheck" || exit 2
if ! as_nobody "$CELLTMP/bin/capcheck" /proc/self/status 2>/dev/null | grep -qE "^CapEff:.*[1-9a-fA-F]"; then
  echo "minimal-setcap: harness error: file capabilities ignored on $CELLTMP (nosuid?)" >&2
  exit 2
fi
start_workload() { # ITERS LOG [GATE] — prints the workload pid; with GATE
  # the workload makes no call until that file exists
  "$CELLTMP/workload" "$1" ${3:+"$3"} >"$2" 2>&1 &
  local pid=$!
  for _ in $(seq 1 50); do
    grep -q "^ready pid=" "$2" 2>/dev/null && break
    sleep 0.2
  done
  grep -q "^ready pid=" "$2" || { echo "workload never became ready" >&2; return 1; }
  echo "$pid"
}
start_late_workload() { # ITERS DELAY|TRIGGER LOG — late-dlopen variant, prints pid
  "$CELLTMP/workload-late" "$1" "$2" >"$3" 2>&1 &
  local pid=$!
  for _ in $(seq 1 50); do
    grep -q "^ready pid=" "$3" 2>/dev/null && break
    sleep 0.2
  done
  grep -q "^ready pid=" "$3" || { echo "late workload never became ready" >&2; return 1; }
  echo "$pid"
}
stop_workload() { kill "$1" 2>/dev/null || true; wait "$1" 2>/dev/null || true; }
quiesce_after_capture() { # OPID ERRFILE WPID SECS [GATE] — once OPID
  # reports capturing, create GATE (releasing a gated workload's calls),
  # wait SECS (inside its duration) and quiesce WPID. Returns early when
  # OPID exits first (a refused capture never captures).
  for _ in $(seq 1 240); do
    grep -q "capturing:" "$2" 2>/dev/null && break
    _state=$(sed 's/.*) \([A-Z]\).*/\1/' /proc/"$1"/stat 2>/dev/null) || _state=""
    { [ -z "$_state" ] || [ "$_state" = "Z" ]; } && return 0
    sleep 0.25
  done
  [ -n "${5:-}" ] && : >"$5"
  sleep "$4"
  kill -USR1 "$3" 2>/dev/null || true
}
wait_loaded() { # LOG — the late workload's dlopen has returned
  for _ in $(seq 1 100); do
    grep -q "^loaded pid=" "$1" 2>/dev/null && return 0
    sleep 0.2
  done
  return 1
}
sample_shed() { # OPID LEAST MOST — LEAST to MOST tasks guard the library files and hold
  # CAP_LEASE and nothing else. Every other task holds the minimal live set and no
  # CAP_SYS_ADMIN, effective and permitted (an effective-only check
  # would miss a permitted surplus that re-grants it). The shed is
  # per-thread: the cleanup worker and its helpers predate it. Sets
  # SAMPLE (all tasks) and SAMPLE_BAD (failing tasks); fails on either
  # a bad task or no readable task.
  SAMPLE=""
  SAMPLE_BAD=""
  _guards=0
  for task in /proc/"$1"/task/*; do
    tid=${task#/proc/"$1"/task/}
    eff_hex=$(awk '/^CapEff:/{print $2}' "$task/status" 2>/dev/null) || continue
    prm_hex=$(awk '/^CapPrm:/{print $2}' "$task/status" 2>/dev/null) || continue
    [ -n "$eff_hex" ] && [ -n "$prm_hex" ] || continue
    SAMPLE="$SAMPLE $tid=$eff_hex/$prm_hex"
    comm=$(cat "$task/comm" 2>/dev/null) || continue
    # Nobody writes into a library here, so there is no p11scope-unhook.
    [ "$comm" != p11scope-lease ] || _guards=$((_guards + 1))
    if ! python3 -I - "$eff_hex" "$prm_hex" "$comm" <<'PY'; then
import sys
if sys.argv[3] == "p11scope-lease":
    sys.exit([int(word, 16) for word in sys.argv[1:3]] != [1 << 28] * 2)
eff = int(sys.argv[1], 16)
prm = int(sys.argv[2], 16)
live = {39, 40, 2, 38, 19}
assert all((eff >> bit) & 1 for bit in live), hex(eff)
assert not (eff >> 21) & 1, hex(eff)
assert all((prm >> bit) & 1 for bit in live), hex(prm)
assert not (prm >> 21) & 1, hex(prm)
PY
      SAMPLE_BAD="$SAMPLE_BAD $tid=$eff_hex/$prm_hex"
    fi
  done
  [ "$_guards" -ge "$2" ] && [ "$_guards" -le "$3" ] || SAMPLE_BAD="$SAMPLE_BAD guards=$_guards/$2-$3"
  [ -z "$SAMPLE_BAD" ] && [ -n "$SAMPLE" ]
}
paranoid_values() { # current, 3, 4 deduplicated
  printf "%s\n%s\n%s\n" "$SAVED_PARANOID" 3 4 | awk '!seen[$0]++'
}
write_dynamic_selection() {
  # Parametric rows outside the always-required 3/4 inventory. The file is
  # written before the rows run so check-cell-results can require the exact
  # dynamic inventory instead of rejecting the current-paranoid bonus rows.
  local file=$OUT/dynamic-selection.txt paranoid
  : >"$file" || exit 2
  for paranoid in $(paranoid_values); do
    case "$paranoid" in
      3|4) continue ;;
    esac
    printf '%s\n' \
      "doctor-minimal-p$paranoid" \
      "profile-pid-p$paranoid" \
      "missing-cap-cap_bpf-p$paranoid" \
      "missing-cap-cap_perfmon-p$paranoid" \
      "missing-cap-cap_checkpoint_restore-p$paranoid" \
      "missing-cap-cap_dac_read_search-p$paranoid" \
      "missing-cap-cap_sys_ptrace-p$paranoid" >>"$file" || exit 2
  done
}
run_doctor() { # PARANOID — doctor-minimal cell as nobody with the full set
  paranoid=$1
  sysctl -w kernel.perf_event_paranoid="$paranoid" >/dev/null || return 1
  as_nobody "$CELLTMP/bin/full" doctor -v >"$CELLTMP/out/doctor-p$paranoid.out" 2>&1
  rc=$?
  out=$CELLTMP/out/doctor-p$paranoid.out
  detail="exit=$rc paranoid=$paranoid"
  pass=1
  [ "$rc" -eq 0 ] || pass=0
  grep -q "verdict: capture available" "$out" || pass=0
  grep -qE "^effective capabilities \.+ ok" "$out" || pass=0
  grep -qE "^minimal setcap \.+ ok" "$out" || pass=0
  grep -qE "^uprobe attach \(self\) \.+ ok" "$out" || pass=0
  if [ "$paranoid" -ge 3 ]; then
    grep -q -- "--attach-backend singles" "$out" || pass=0
  else
    grep -q "suffice" "$out" || pass=0
  fi
  detail="$detail $(grep -E '^(effective capabilities|minimal setcap|uprobe attach \(self\))' "$out" | tr '\n' ';' | head -c 200)"
  row "doctor-minimal-p$paranoid" "$pass" qualified "$detail"
}
run_profile() { # PARANOID — profile-pid cell as nobody with the full set
  paranoid=$1
  sysctl -w kernel.perf_event_paranoid="$paranoid" >/dev/null || return 1
  wlog=$CELLTMP/out/workload-p$paranoid.log
  # Gated: the workload calls only once the capture reports capturing,
  # so no call straddles the export hooks' attach (a call entering
  # between the return and entry links is an honest discovery-update
  # partial, seen twice in about 40 CI captures; a race of this harness, not a
  # capability result).
  gate=$CELLTMP/gate-profile-p$paranoid
  rm -f "$gate"
  wpid=$(start_workload 120 "$wlog" "$gate") \
    || { row "profile-pid-p$paranoid" 0 qualified "workload never became ready"; return 0; }
  json=$NOBODYOUT/profile-p$paranoid.json
  as_nobody timeout 120 "$CELLTMP/bin/full" profile --pid "$wpid" --duration 8s -o "$json" \
    >"$CELLTMP/out/profile-p$paranoid.out" 2>"$CELLTMP/out/profile-p$paranoid.err" &
  opid=$!
  quiesce_after_capture "$opid" "$CELLTMP/out/profile-p$paranoid.err" "$wpid" 5 "$gate"
  wait "$opid"; rc=$?
  stop_workload "$wpid"
  mv -f "$json" "$CELLTMP/out/" 2>/dev/null || true
  json=$CELLTMP/out/profile-p$paranoid.json
  out=$CELLTMP/out/profile-p$paranoid.out
  detail="exit=$rc paranoid=$paranoid"
  pass=1
  [ "$rc" -eq 0 ] || pass=0
  # No-manifest standard-layout tables verify from scan (b52d0f669,
  # reviewed mech-nomanifest lane; owner rule: no manifest needed for
  # standard providers), so the attached SoftHSM capture is COMPLETE
  # (clean_proven), not partial-with-counts-complete.
  grep -q "^coverage: complete" "$out" || pass=0
  if python3 -I - "$json" <<'PY'; then
import json, sys
evidence = json.load(open(sys.argv[1]))["evidence"]
assert evidence["attach_mechanisms"] == ["uprobe-multi"], evidence["attach_mechanisms"]
assert evidence.get("attach_failures", []) == [], evidence.get("attach_failures")
PY
    detail="$detail mechanisms=[uprobe-multi]"
  else
    pass=0
  fi
  detail="$detail $(grep -E 'completed calls' "$out" | head -c 120)"
  row "profile-pid-p$paranoid" "$pass" qualified "$detail"
}
run_missing() { # PARANOID CAPNAME — one missing-capability line cell
  paranoid=$1; cap=$2
  sysctl -w kernel.perf_event_paranoid="$paranoid" >/dev/null || return 1
  lower=$(printf "%s" "$cap" | tr 'A-Z' 'a-z')
  wlog=$CELLTMP/out/workload-miss-$lower-p$paranoid.log
  gate=$CELLTMP/gate-miss-$lower-p$paranoid # gated as in run_profile
  rm -f "$gate"
  wpid=$(start_workload 120 "$wlog" "$gate") \
    || { row "missing-cap-$lower-p$paranoid" 0 qualified "workload never became ready"; return 0; }
  as_nobody timeout 120 "$CELLTMP/bin/miss-$lower" profile --pid "$wpid" --duration 6s \
    >"$CELLTMP/out/miss-$lower-p$paranoid.out" 2>"$CELLTMP/out/miss-$lower-p$paranoid.err" &
  opid=$!
  quiesce_after_capture "$opid" "$CELLTMP/out/miss-$lower-p$paranoid.err" "$wpid" 3 "$gate"
  wait "$opid"; rc=$?
  stop_workload "$wpid"
  err=$CELLTMP/out/miss-$lower-p$paranoid.err
  out=$CELLTMP/out/miss-$lower-p$paranoid.out
  detail="paranoid=$paranoid exit=$rc"
  pass=1
  grep -q "needs $cap" "$err" || pass=0
  case $cap in
    CAP_BPF|CAP_PERFMON)
      grep -q "Grant the minimal set: sudo setcap" "$err" || pass=0
      [ "$rc" -ne 0 ] || pass=0
      ;;
    CAP_CHECKPOINT_RESTORE)
      # Degraded proof only: the capture still counts calls completely
      # (mountinfo identity stands in for the map_files proof), and the
      # missing cap stays disclosed on stderr (the needs-line pinned
      # above). COMPLETE since b52d0f669 (no-manifest standard-layout
      # verification); the old partial line pinned the names-unconfirmed
      # attribution gap, now closed for standard tables.
      [ "$rc" -eq 0 ] || pass=0
      grep -qE "^[1-9][0-9]* completed calls" "$out" || pass=0
      grep -q "^coverage: complete" "$out" || pass=0
      ;;
    CAP_DAC_READ_SEARCH)
      # No target read: the coverage line must disclose the partial
      # scan, not just the stderr needs-line.
      [ "$rc" -eq 0 ] || pass=0
      grep -q "memory scan unavailable" "$out" || pass=0
      ;;
    CAP_SYS_PTRACE)
      # Cross-UID without ptrace refuses (exit 1) on the host and in
      # guests once nobody holds file caps (the old guest exit 0 was
      # the nosuid CELLTMP running capless, not a Yama divergence).
      grep -q "Grant the minimal set: sudo setcap" "$err" || pass=0
      [ "$rc" -eq 1 ] || pass=0
      ;;
    *)
      [ "$rc" -eq 0 ] || pass=0
      ;;
  esac
  detail="$detail $(grep -o "needs ${cap}[^;]*" "$err" | head -1 | head -c 200)"
  row "missing-cap-$lower-p$paranoid" "$pass" qualified "$detail"
}
write_dynamic_selection
for paranoid in $(paranoid_values); do
  run_doctor "$paranoid" || FAILED=1
  run_profile "$paranoid" || FAILED=1
  for cap in CAP_BPF CAP_PERFMON CAP_CHECKPOINT_RESTORE CAP_DAC_READ_SEARCH CAP_SYS_PTRACE; do
    run_missing "$paranoid" "$cap" || FAILED=1
  done
done
sysctl -w kernel.perf_event_paranoid="$SAVED_PARANOID" >/dev/null || exit 2
# inventory --system as nobody with the full set (current paranoid only),
# with a calling SoftHSM workload so the report must name its module
# and at least one caller edge (guards the 0-endpoint silent pass).
wlog=$CELLTMP/out/workload-inventory.log
wpid=$(start_workload 200 "$wlog") || exit 2
json=$NOBODYOUT/inventory-system.json
as_nobody timeout 300 "$CELLTMP/bin/full" inventory --system --duration 30s -o "$json" \
  >"$CELLTMP/out/inventory-system.out" 2>"$CELLTMP/out/inventory-system.err"
rc=$?
stop_workload "$wpid"
mv -f "$json" "$CELLTMP/out/" 2>/dev/null || true
json=$CELLTMP/out/inventory-system.json
pass=1
[ "$rc" -eq 0 ] || pass=0
if python3 -I - "$json" <<'PY'; then
import json, sys
doc = json.load(open(sys.argv[1]))
paths = [p for m in doc.get("modules", []) for p in m.get("paths", [])]
assert any("libsofthsm2" in p for p in paths), paths
assert len(doc.get("edges", [])) > 0, "no caller edges"
PY
  detail="exit=$rc module+edge present"
else
  pass=0
  detail="exit=$rc module or edge missing"
fi
row inventory-system "$pass" qualified "$detail"
# run as nobody with the full set (current paranoid only).
as_nobody timeout 120 "$CELLTMP/bin/full" run --duration 10s -- "$CELLTMP/workload" 40 \
  >"$CELLTMP/out/run.out" 2>"$CELLTMP/out/run.err"
rc=$?
pass=1
[ "$rc" -eq 0 ] || pass=0
grep -qE "[1-9][0-9]* completed calls" "$CELLTMP/out/run.out" || pass=0
detail="exit=$rc $(grep -E 'completed calls' "$CELLTMP/out/run.out" | head -c 160)"
row run-minimal "$pass" qualified "$detail"
# A run child inherits no capabilities (current paranoid only).
# $opid is a subshell above runuser (a backgrounded function does not
# exec-optimize, so the sleeper sits three forks down): find it by
# executable identity across the whole tree, then confirm it descends
# from this run. -ef compares by device+inode without forking, so the
# scan is one stat per process; match by identity, not by name, because
# the fd-pinned exec leaves comm as the fd number. The 30 s duration
# against a 25 s sleeper leaves a wide window past a slow attach; the
# capability snapshot is taken at find time because the observer reaps
# the child before the run ends.
as_nobody "$CELLTMP/bin/full" run --duration 30s -- "$CELLTMP/sleeper" 25 \
  >"$CELLTMP/out/run-child.out" 2>"$CELLTMP/out/run-child.err" &
opid=$!
is_descendant() {
  _p=$1
  while [ "$_p" != 1 ] && [ "$_p" != 0 ]; do
    [ "$_p" = "$2" ] && return 0
    _p=$(awk '/^PPid:/{print $2}' /proc/"$_p"/status 2>/dev/null) || return 1
    [ -n "$_p" ] || return 1
  done
  return 1
}
child=""; eff=""; amb=""; prm=""
for _ in $(seq 1 300); do
  for task in /proc/[0-9]*/exe; do
    [ "$task" -ef "$CELLTMP/sleeper" ] 2>/dev/null || continue
    cand=${task#/proc/}; cand=${cand%/exe}
    if is_descendant "$cand" "$opid"; then
      eff=$(awk '/^CapEff:/{print $2}' /proc/"$cand"/status 2>/dev/null)
      amb=$(awk '/^CapAmb:/{print $2}' /proc/"$cand"/status 2>/dev/null)
      prm=$(awk '/^CapPrm:/{print $2}' /proc/"$cand"/status 2>/dev/null)
      if [ -n "$eff" ] && [ -n "$amb" ] && [ -n "$prm" ]; then
        child=$cand
        break 2
      fi
    fi
  done
  # Stop polling once the run itself exits: a slow attach must not
  # burn the whole window before the child spawns. kill -0 alone is
  # not enough (it succeeds on an unreaped zombie), so also stop on
  # zombie state; the state parse anchors on the last ")" because the
  # comm field may contain spaces.
  ostate=$(sed 's/.*) \([A-Z]\).*/\1/' /proc/"$opid"/stat 2>/dev/null) || ostate=""
  { [ -z "$ostate" ] || [ "$ostate" = "Z" ]; } && break
  sleep 0.1
done
wait "$opid"; runrc=$?
pass=1
detail=""
if [ -z "$child" ]; then
  pass=0
  detail="no sleeper child of observer $opid appeared runexit=$runrc"
  detail="$detail err=$(tail -c 160 "$CELLTMP/out/run-child.err" 2>/dev/null | tr '\n' ';')"
else
  detail="child=$child CapEff=$eff CapPrm=$prm CapAmb=$amb runexit=$runrc"
  { [ "$eff" = "0000000000000000" ] && [ "$prm" = "0000000000000000" ] && [ "$amb" = "0000000000000000" ]; } || pass=0
fi
[ "$runrc" -eq 0 ] || pass=0
row run-child-drops-caps "$pass" qualified "$detail"
# Post-setup shed: a root observer holds exactly the minimal live set
# mid-capture (current paranoid only), and the shed set still serves a
# dynamic attach. The late workload dlopens only after the harness saw
# the shed on every task, so every counted call went through a probe
# attached after the shed: zero calls means the post-shed attach failed.
# The tasks are resampled after the dlopen (the attach may spawn work).
wlog=$CELLTMP/out/workload-postsetup.log
trigger=$CELLTMP/postsetup.go
wpid=$(start_late_workload 200 "$trigger" "$wlog") || exit 2
"$CELLTMP/bin/full" profile --pid "$wpid" --duration 20s \
  >"$CELLTMP/out/postsetup.out" 2>"$CELLTMP/out/postsetup.err" &
opid=$!
pass=1
detail=""
for _ in $(seq 1 60); do
  grep -q "capturing:" "$CELLTMP/out/postsetup.err" 2>/dev/null && break
  sleep 0.5
done
if ! grep -q "capturing:" "$CELLTMP/out/postsetup.err" 2>/dev/null; then
  pass=0
  detail="observer never reached capturing state"
elif ! sample_shed "$opid" 1 1; then
  pass=0
  detail="before dlopen: unexpected CapEff/CapPrm on tasks:$SAMPLE_BAD (all:$SAMPLE)"
else
  detail="before dlopen minimal-set-only:$SAMPLE"
  : >"$trigger"
  if ! wait_loaded "$wlog"; then
    pass=0
    detail="$detail; late workload never loaded the provider"
  else
    sleep 2
    if sample_shed "$opid" 1 1; then
      detail="$detail; after dlopen minimal-set-only:$SAMPLE"
    else
      pass=0
      detail="$detail; after dlopen unexpected CapEff/CapPrm:$SAMPLE_BAD (all:$SAMPLE)"
    fi
  fi
fi
: >"$trigger"
wait "$opid"; rc=$?
stop_workload "$wpid"
[ "$rc" -eq 0 ] || pass=0
grep -qE "[1-9][0-9]* completed calls" "$CELLTMP/out/postsetup.out" || pass=0
row postsetup-drops-sysadmin "$pass" qualified \
  "exit=$rc $(grep -E 'completed calls' "$CELLTMP/out/postsetup.out" | head -c 80); $detail"
# Inventory capture sheds through its own native lane: the same proof
# for a root observer mid-inventory. The report must count entries on
# the late provider's edge from the workload: those entries exist only
# through a probe attached after the shed. A system pass on a busy host
# can take several seconds, so the window leaves room for the passes
# that admit and attach the late provider.
wlog=$CELLTMP/out/workload-postsetup-inv.log
trigger=$CELLTMP/postsetup-inv.go
wpid=$(start_late_workload 200 "$trigger" "$wlog") || exit 2
# The report goes beside out (root-owned CELLTMP): the shed set holds
# no DAC_OVERRIDE for the nobody-owned out.
invjson=$CELLTMP/postsetup-inv.json
"$CELLTMP/bin/full" inventory --system --capture native --duration 40s -o "$invjson" \
  >"$CELLTMP/out/postsetup-inv.out" 2>"$CELLTMP/out/postsetup-inv.err" &
opid=$!
pass=1
detail=""
for _ in $(seq 1 60); do
  grep -q "native usage lane active" "$CELLTMP/out/postsetup-inv.err" 2>/dev/null && break
  sleep 0.5
done
if ! grep -q "native usage lane active" "$CELLTMP/out/postsetup-inv.err" 2>/dev/null; then
  pass=0
  detail="inventory never reached capture state"
# Another program of this machine may use a library already, such as p11-kit:
# its file has a guard before ours is loaded.
elif ! sample_shed "$opid" 0 1; then
  pass=0
  detail="before dlopen: unexpected CapEff/CapPrm on tasks:$SAMPLE_BAD (all:$SAMPLE)"
else
  detail="before dlopen minimal-set-only:$SAMPLE"
  : >"$trigger"
  if ! wait_loaded "$wlog"; then
    pass=0
    detail="$detail; late workload never loaded the provider"
  else
    sleep 2
    if sample_shed "$opid" 1 1; then
      detail="$detail; after dlopen minimal-set-only:$SAMPLE"
    else
      pass=0
      detail="$detail; after dlopen unexpected CapEff/CapPrm:$SAMPLE_BAD (all:$SAMPLE)"
    fi
  fi
fi
: >"$trigger"
wait "$opid"; rc=$?
stop_workload "$wpid"
cp -f "$invjson" "$CELLTMP/out/" 2>/dev/null || true
[ "$rc" -eq 0 ] || pass=0
if entries=$(python3 -I - "$invjson" "$wpid" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
pid = int(sys.argv[2])
modules = {m["id"] for m in doc.get("modules", [])
           if any("libsofthsm2" in p for p in m.get("paths", []))}
callers = {c["id"] for c in doc.get("callers", []) if c.get("pid") == pid}
assert modules, "late provider module missing"
assert callers, "late workload caller missing"
counts = [e["entries"]["count"] for e in doc.get("edges", [])
          if e.get("module") in modules and e.get("caller") in callers]
assert counts, "no edge from the late workload to the provider"
assert max(counts) > 0, f"late edge counted no entries: {counts}"
print(max(counts))
PY
); then
  detail="exit=$rc late edge entries=$entries; $detail"
else
  pass=0
  detail="exit=$rc late edge missing or uncounted; $detail"
fi
row postsetup-inventory-drops-sysadmin "$pass" qualified "$detail"
# Root `run` rows: the sudo drop re-owns the child without `--user`
# (SETUID/SETGID) and the parent signals across uids (KILL). Without
# those keeps the child dies EPERM and the run reports "original
# process exited before proc acquisition".
SUDO_IDS="SUDO_UID=$(id -u nobody) SUDO_GID=$(id -g nogroup 2>/dev/null || id -g nobody)"
env $SUDO_IDS timeout 120 "$CELLTMP/bin/full" run --duration 10s -- "$CELLTMP/workload" 40 \
  >"$CELLTMP/out/run-sudo.out" 2>"$CELLTMP/out/run-sudo.err"
rc=$?
pass=1
[ "$rc" -eq 0 ] || pass=0
grep -qE "[1-9][0-9]* completed calls" "$CELLTMP/out/run-sudo.out" || pass=0
row run-sudo "$pass" qualified "exit=$rc $(grep -E 'completed calls' "$CELLTMP/out/run-sudo.out" | head -c 120)"
timeout 120 "$CELLTMP/bin/full" run --user nobody --duration 10s -- "$CELLTMP/workload" 40 \
  >"$CELLTMP/out/run-user.out" 2>"$CELLTMP/out/run-user.err"
rc=$?
pass=1
[ "$rc" -eq 0 ] || pass=0
grep -qE "[1-9][0-9]* completed calls" "$CELLTMP/out/run-user.out" || pass=0
row run-user-nobody "$pass" qualified "exit=$rc $(grep -E 'completed calls' "$CELLTMP/out/run-user.out" | head -c 120)"
# --kill-on-timeout across uids: the observer must signal (KILL) the
# re-owned sleeper at duration end instead of leaving it running.
env $SUDO_IDS timeout 120 "$CELLTMP/bin/full" run --kill-on-timeout --duration 5s -- "$CELLTMP/sleeper" 60 \
  >"$CELLTMP/out/run-kill.out" 2>"$CELLTMP/out/run-kill.err"
rc=$?
pass=1
[ "$rc" -eq 0 ] || pass=0
grep -q "child still running" "$CELLTMP/out/run-kill.err" && pass=0
row run-kill-on-timeout "$pass" qualified "exit=$rc"
# Sudo `trace -o` into an invoker-owned directory: the preflight hands
# the stream over (CHOWN), then the first write chmods it private
# (FOWNER) — without FOWNER the handover breaks with EPERM.
SUDODIR=$(mktemp -d /tmp/trace-sudo-out.XXXXXX)
chmod 700 "$SUDODIR"
chown nobody:nogroup "$SUDODIR" 2>/dev/null || chown nobody:nobody "$SUDODIR"
wlog=$CELLTMP/out/workload-tracesudo.log
wpid=$(start_workload 120 "$wlog") || exit 2
env $SUDO_IDS timeout 120 "$CELLTMP/bin/full" trace --pid "$wpid" --duration 6s -o "$SUDODIR/trace.txt" \
  >"$CELLTMP/out/trace-sudo.out" 2>"$CELLTMP/out/trace-sudo.err"
rc=$?
stop_workload "$wpid"
pass=1
[ "$rc" -eq 0 ] || pass=0
[ -s "$SUDODIR/trace.txt" ] || pass=0
[ "$(stat -c %U "$SUDODIR/trace.txt")" = "nobody" ] || pass=0
[ "$(stat -c %a "$SUDODIR/trace.txt")" = "600" ] || pass=0
row trace-sudo-out "$pass" qualified "exit=$rc owner=$(stat -c %U:%a "$SUDODIR/trace.txt" 2>/dev/null)"
rm -rf "$SUDODIR"
# Sudo `inventory --event-log` without `-o` into an invoker-owned
# directory: the event stream shares the `-o` sudo handover (CHOWN to
# the invoker, then FOWNER to chmod it private), so the keep must carry
# the file-output bits for `--event-log` too — without them the open
# fails with EPERM. Scan keeps the run short and deterministic.
SUDODIR=$(mktemp -d /tmp/inventory-sudo-event-log.XXXXXX)
chmod 700 "$SUDODIR"
chown nobody:nogroup "$SUDODIR" 2>/dev/null || chown nobody:nobody "$SUDODIR"
wlog=$CELLTMP/out/workload-invsudo.log
wpid=$(start_workload 120 "$wlog") || exit 2
env $SUDO_IDS timeout 120 "$CELLTMP/bin/full" inventory --pid "$wpid" --capture scan --event-log "$SUDODIR/events.jsonl" \
  >"$CELLTMP/out/inventory-sudo-event-log.out" 2>"$CELLTMP/out/inventory-sudo-event-log.err"
rc=$?
stop_workload "$wpid"
pass=1
[ "$rc" -eq 0 ] || pass=0
[ -s "$SUDODIR/events.jsonl" ] || pass=0
[ "$(stat -c %U "$SUDODIR/events.jsonl")" = "nobody" ] || pass=0
[ "$(stat -c %a "$SUDODIR/events.jsonl")" = "600" ] || pass=0
row inventory-sudo-event-log "$pass" qualified "exit=$rc owner=$(stat -c %U:%a "$SUDODIR/events.jsonl" 2>/dev/null)"
rm -rf "$SUDODIR"
# Sudo stdio to an invoker-owned FIFO: under `sudo ... | cat` (and on
# user-owned terminals with old sudo) stdout/stderr are a pipe the
# invoking user owns, while the observer shed DAC_OVERRIDE at startup
# (no -o here). The observer must write through the inherited
# descriptors anyway: a /proc/self/fd/N reopen fails EACCES on the
# invoker-owned pipe, so the startup preserves private descriptions
# first. Each row drains a nobody-owned 0600 FIFO with cat and
# requires rc=0 plus the expected stdout and stderr text in the
# stream. The stderr twin (stdout to a file, stderr to a FIFO)
# requires the scan progress line, which a shed reopen loses
# silently while still exiting 0.
SUDODIR=$(mktemp -d /tmp/inventory-sudo-fifo.XXXXXX)
chmod 700 "$SUDODIR"
chown nobody:nogroup "$SUDODIR" 2>/dev/null || chown nobody:nobody "$SUDODIR"
mkfifo "$SUDODIR/out.fifo"
chown nobody:nogroup "$SUDODIR/out.fifo" 2>/dev/null || chown nobody:nobody "$SUDODIR/out.fifo"
chmod 600 "$SUDODIR/out.fifo"
wlog=$CELLTMP/out/workload-invsudofifo.log
wpid=$(start_workload 120 "$wlog") || exit 2
timeout 150 cat "$SUDODIR/out.fifo" >"$CELLTMP/out/inventory-sudo-fifo-out.fifo" 2>/dev/null &
catpid=$!
env $SUDO_IDS timeout 120 "$CELLTMP/bin/full" inventory --pid "$wpid" --capture scan \
  >"$SUDODIR/out.fifo" 2>&1
rc=$?
stop_workload "$wpid"
wait "$catpid" || true
pass=1
[ "$rc" -eq 0 ] || pass=0
grep -q "^inventory pid:" "$CELLTMP/out/inventory-sudo-fifo-out.fifo" || pass=0
grep -q "pass 0:" "$CELLTMP/out/inventory-sudo-fifo-out.fifo" || pass=0
row inventory-sudo-fifo-out "$pass" qualified "exit=$rc $(head -1 "$CELLTMP/out/inventory-sudo-fifo-out.fifo" 2>/dev/null | head -c 200)"
rm -rf "$SUDODIR"
wlog=$CELLTMP/out/workload-profilesudofifo.log
wpid=$(start_workload 120 "$wlog") || exit 2
SUDODIR=$(mktemp -d /tmp/profile-sudo-fifo.XXXXXX)
chmod 700 "$SUDODIR"
chown nobody:nogroup "$SUDODIR" 2>/dev/null || chown nobody:nobody "$SUDODIR"
mkfifo "$SUDODIR/out.fifo"
chown nobody:nogroup "$SUDODIR/out.fifo" 2>/dev/null || chown nobody:nobody "$SUDODIR/out.fifo"
chmod 600 "$SUDODIR/out.fifo"
timeout 150 cat "$SUDODIR/out.fifo" >"$CELLTMP/out/profile-sudo-fifo-out.fifo" 2>/dev/null &
catpid=$!
env $SUDO_IDS timeout 120 "$CELLTMP/bin/full" profile --pid "$wpid" --duration 8s \
  >"$SUDODIR/out.fifo" 2>&1
rc=$?
stop_workload "$wpid"
wait "$catpid" || true
pass=1
[ "$rc" -eq 0 ] || pass=0
grep -qE "[1-9][0-9]* completed calls" "$CELLTMP/out/profile-sudo-fifo-out.fifo" || pass=0
grep -q "capturing:" "$CELLTMP/out/profile-sudo-fifo-out.fifo" || pass=0
row profile-sudo-fifo-out "$pass" qualified "exit=$rc $(grep -E 'completed calls' "$CELLTMP/out/profile-sudo-fifo-out.fifo" | head -c 160)"
rm -rf "$SUDODIR"
wlog=$CELLTMP/out/workload-diffsudofifo.log
wpid=$(start_workload 120 "$wlog") || exit 2
env $SUDO_IDS timeout 120 "$CELLTMP/bin/full" inventory --pid "$wpid" --capture scan -o "$CELLTMP/out/diff-sudo-fifo-a.json" \
  >"$CELLTMP/out/diff-sudo-fifo-gen-a.out" 2>"$CELLTMP/out/diff-sudo-fifo-gen-a.err"
gena=$?
env $SUDO_IDS timeout 120 "$CELLTMP/bin/full" inventory --pid "$wpid" --capture scan -o "$CELLTMP/out/diff-sudo-fifo-b.json" \
  >"$CELLTMP/out/diff-sudo-fifo-gen-b.out" 2>"$CELLTMP/out/diff-sudo-fifo-gen-b.err"
genb=$?
stop_workload "$wpid"
SUDODIR=$(mktemp -d /tmp/inventory-diff-sudo-fifo.XXXXXX)
chmod 700 "$SUDODIR"
chown nobody:nogroup "$SUDODIR" 2>/dev/null || chown nobody:nobody "$SUDODIR"
mkfifo "$SUDODIR/out.fifo"
chown nobody:nogroup "$SUDODIR/out.fifo" 2>/dev/null || chown nobody:nobody "$SUDODIR/out.fifo"
chmod 600 "$SUDODIR/out.fifo"
timeout 150 cat "$SUDODIR/out.fifo" >"$CELLTMP/out/inventory-diff-sudo-fifo-out.fifo" 2>/dev/null &
catpid=$!
env $SUDO_IDS timeout 120 "$CELLTMP/bin/full" inventory diff "$CELLTMP/out/diff-sudo-fifo-a.json" "$CELLTMP/out/diff-sudo-fifo-b.json" \
  >"$SUDODIR/out.fifo" 2>&1
rc=$?
wait "$catpid" || true
pass=1
[ "$gena" -eq 0 ] || pass=0
[ "$genb" -eq 0 ] || pass=0
[ "$rc" -eq 0 ] || pass=0
grep -q "^Inventory comparison:" "$CELLTMP/out/inventory-diff-sudo-fifo-out.fifo" || pass=0
row inventory-diff-sudo-fifo-out "$pass" qualified "exit=$rc gen=$gena/$genb $(head -1 "$CELLTMP/out/inventory-diff-sudo-fifo-out.fifo" 2>/dev/null | head -c 160)"
rm -rf "$SUDODIR"
SUDODIR=$(mktemp -d /tmp/inventory-sudo-stderr-fifo.XXXXXX)
chmod 700 "$SUDODIR"
chown nobody:nogroup "$SUDODIR" 2>/dev/null || chown nobody:nobody "$SUDODIR"
mkfifo "$SUDODIR/err.fifo"
chown nobody:nogroup "$SUDODIR/err.fifo" 2>/dev/null || chown nobody:nobody "$SUDODIR/err.fifo"
chmod 600 "$SUDODIR/err.fifo"
wlog=$CELLTMP/out/workload-invsudostderrfifo.log
wpid=$(start_workload 120 "$wlog") || exit 2
timeout 150 cat "$SUDODIR/err.fifo" >"$CELLTMP/out/inventory-sudo-stderr-fifo.fifo" 2>/dev/null &
catpid=$!
env $SUDO_IDS timeout 120 "$CELLTMP/bin/full" inventory --pid "$wpid" --capture scan \
  >"$CELLTMP/out/inventory-sudo-stderr-fifo.out" 2>"$SUDODIR/err.fifo"
rc=$?
stop_workload "$wpid"
wait "$catpid" || true
pass=1
[ "$rc" -eq 0 ] || pass=0
grep -q "^inventory pid:" "$CELLTMP/out/inventory-sudo-stderr-fifo.out" || pass=0
grep -q "pass 0:" "$CELLTMP/out/inventory-sudo-stderr-fifo.fifo" || pass=0
row inventory-sudo-stderr-fifo "$pass" qualified "exit=$rc $(head -1 "$CELLTMP/out/inventory-sudo-stderr-fifo.fifo" 2>/dev/null | head -c 200)"
rm -rf "$SUDODIR"
# DaemonSet rows: root with exactly the shipped grant (SYS_ADMIN,
# SYS_PTRACE, DAC_READ_SEARCH). The observer must retain SYS_ADMIN as
# the only BPF/map_files grant instead of dropping to an unusable set.
DAEMONSET=0x280004
"$CELLTMP/dropcaps" "$DAEMONSET" "$CELLTMP/bin/plain" doctor \
  >"$CELLTMP/out/daemonset-doctor.out" 2>"$CELLTMP/out/daemonset-doctor.err"
rc=$?
pass=1
[ "$rc" -eq 0 ] || pass=0
grep -q "capture available" "$CELLTMP/out/daemonset-doctor.out" || pass=0
row daemonset-doctor "$pass" qualified "exit=$rc"
# Late dlopen forces the DaemonSet's kept SYS_ADMIN to serve a
# post-shed dynamic attach: early dlopen would pass even with the
# narrow-only shed that breaks it. The workload dlopens only once the
# observer reports capturing (a fixed delay raced a slow guest's
# startup and loaded before the loader hooks were live). The row asks
# for a positive call count (the narrow-only shed mutant counts 0).
wlog=$CELLTMP/out/workload-daemonset.log
trigger=$CELLTMP/daemonset.go
wpid=$(start_late_workload 120 "$trigger" "$wlog") || exit 2
"$CELLTMP/dropcaps" "$DAEMONSET" "$CELLTMP/bin/plain" profile --pid "$wpid" --duration 12s \
  >"$CELLTMP/out/daemonset-profile.out" 2>"$CELLTMP/out/daemonset-profile.err" &
opid=$!
for _ in $(seq 1 60); do
  grep -q "capturing:" "$CELLTMP/out/daemonset-profile.err" 2>/dev/null && break
  sleep 0.5
done
: >"$trigger"
loaded=0
wait_loaded "$wlog" && loaded=1
wait "$opid"; rc=$?
stop_workload "$wpid"
pass=1
[ "$rc" -eq 0 ] || pass=0
[ "$loaded" = 1 ] || pass=0
grep -qE "[1-9][0-9]* completed calls" "$CELLTMP/out/daemonset-profile.out" || pass=0
row daemonset-profile "$pass" qualified "exit=$rc $(grep -E 'completed calls' "$CELLTMP/out/daemonset-profile.out" | head -c 120)"
wlog=$CELLTMP/out/workload-daemonset-inv.log
wpid=$(start_workload 200 "$wlog") || exit 2
# The report goes beside out, not inside it: out is nobody-owned for
# the nobody rows, and the DaemonSet grant holds no DAC_OVERRIDE.
"$CELLTMP/dropcaps" "$DAEMONSET" "$CELLTMP/bin/plain" inventory --system --duration 30s -o "$CELLTMP/daemonset-inventory.json" \
  >"$CELLTMP/out/daemonset-inventory.out" 2>"$CELLTMP/out/daemonset-inventory.err"
rc=$?
stop_workload "$wpid"
cp -f "$CELLTMP/daemonset-inventory.json" "$CELLTMP/out/" 2>/dev/null || true
pass=1
[ "$rc" -eq 0 ] || pass=0
if python3 -I - "$CELLTMP/out/daemonset-inventory.json" <<'PY'; then
import json, sys
doc = json.load(open(sys.argv[1]))
paths = [p for m in doc.get("modules", []) for p in m.get("paths", [])]
assert any("libsofthsm2" in p for p in paths), paths
assert len(doc.get("edges", [])) > 0, "no caller edges"
PY
  detail="exit=$rc module+edge present"
else
  pass=0
  detail="exit=$rc module or edge missing"
fi
row daemonset-inventory "$pass" qualified "$detail"
trap - EXIT
cleanup
if [ "$FAILED" -ne 0 ]; then
  echo "minimal-setcap: $FAILED row(s) failed (see $RESULTS)" >&2
  exit 1
fi
echo "minimal-setcap: all rows passed"
exit 0