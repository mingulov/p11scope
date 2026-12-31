#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
# qualify-public-cli.sh P11SCOPE OUTDIR: independently ledgered public cells.
# Requires root for live cells. --control-gated OBSERVER OUTDIR FIXTURE [CELL]
# executes one bounded profile-pid, mt-exact, system or mt-system lifecycle unprivileged.
# P11SCOPE_PUBLIC_CLI_CELLS="cell ..." runs only the named gated lifecycle
# cells (profile-pid, metrics-pid, trace-pid, mt-exact, system) instead of
# the full campaign; anything else fails closed here as a usage error.
# P11SCOPE_QUALIFY_GATED_BIN=PATH P11SCOPE_QUALIFY_MT_BIN=PATH: prebuilt
# gated/mt workloads for tests-only hosts (no gcc); when both are set the
# gcc builds are skipped. Setting only one, or a missing file, fails
# closed before any campaign starts.
# Every terminal result has cell/pass/detail/qualification. Exit 1 means failed
# evidence (including unexpected passes), 2 means valid smoke/nonqualifying or
# expected-failure evidence, 0 qualifies the subset with no caveats.
# P11SCOPE_ALLOW_PID_DESCENDANT_GAPS=1 (ruling CI-GAP-1) discloses hosted
# runner noise on the system cells (`system`, `mt-system` and its mode
# twins `mt-system-metrics`, `mt-system-trace`) only; default 0 keeps
# every cell strict. Ruling U1: on `mt-system` only, the same flag
# also discloses the named {discovery subject, discovery unavailable}
# skips; each named cause prints its count, owned counts stay exact, and
# any other cause still fails.
# P11SCOPE_ALLOW_ROCKY_F1_GAP=1 (rocky F1 carve-out, controller ruling
# fix1; set only by the rocky inner-disk leg of
# qualify-public-cli-vng.sh) lets the oracle file the typed rocky-f1
# record for the exact F1 fanotify shape on `system`/`mt-system`
# after every later check passes; default 0 keeps them strict, any
# other cell stays strict, and any other shape still fails.
set -u
_SRC=${BASH_SOURCE[0]:-$0}
HERE=$(cd "$(dirname "$_SRC")" && pwd) || exit 64
ORACLE=$HERE/public-cli-oracle.py
# Every structured-evidence decision below is one judge of the typed
# loader (strict records, run-bound inputs, declared rules).
RECORDS=$HERE/qualify_records.py
# Every input this shell reads is declared once in runner_inputs.py, the
# declaration the release stage is built from; a missing one refuses here,
# before any cell.
[ -f "$HERE/runner_inputs.py" ] && [ -r "$HERE/runner_inputs.py" ] || { echo "qualify-public-cli.sh: required input missing: $HERE/runner_inputs.py" >&2; exit 64; }
python3 -I "$HERE/runner_inputs.py" check "$HERE/.." scripts/qualify-public-cli.sh run || exit 64
if [ "${1:-}" = "--list-cells" ] && [ $# = 1 ]; then
  printf '%s\n' doctor profile-pid names-pid verdict-pid metrics-pid trace-pid run-short run-cover run-prearm parent-chain mt-exact system mt-metrics mt-errors mt-shared mt-churn mt-trace counter-latency-mt mt-system mt-system-metrics metrics-shortlived-scope inventory-mt-pid inventory-mt-system inventory-provider-info-pid sigint second-sigint fifo-refused inventory-event-stdout profile-cgroup metrics-cgroup trace-cgroup inventory-cgroup counter-counts-pid counter-timestamps-pid counter-latency-pid counter-prearm-overlay one-file-stays one-file-ended one-file-identity counter-counts-system counter-timestamps-system counter-latency-system select-endpoint-pid select-endpoint-system profile-pid-ia32 run-ia32 startup-to-capturing
  exit 0
fi
CONTROL=0
CONTROL_KIND=gated
if [ "${1:-}" = --control-gated ]; then CONTROL=1; shift
elif [ "${1:-}" = --control-second-sigint ]; then CONTROL=1; CONTROL_KIND=signal; shift
elif [ "${1:-}" = --control-fifo ]; then CONTROL=1; CONTROL_KIND=fifo; shift
elif [ "${1:-}" = --control-event-stdout ]; then CONTROL=1; CONTROL_KIND=event; shift; fi
# The cell filter is validated before any setup, so a typo fails before a
# privileged campaign starts. Only the gated lifecycle cells are runnable
# as a subset; derived and smoke cells stay full-campaign-only.
if [ -n "${P11SCOPE_PUBLIC_CLI_CELLS:-}" ] && [ "$CONTROL" = 1 ]; then
  echo 'P11SCOPE_PUBLIC_CLI_CELLS cannot be combined with a --control mode' >&2
  exit 64
fi
if [ -n "${P11SCOPE_PUBLIC_CLI_CELLS:-}" ] && [ "${P11SCOPE_PUBLIC_CLI_ONLY_IA32:-0}" = 1 ]; then
  echo 'P11SCOPE_PUBLIC_CLI_CELLS cannot be combined with P11SCOPE_PUBLIC_CLI_ONLY_IA32=1' >&2
  exit 64
fi
# shellcheck disable=SC2086
for _cell in ${P11SCOPE_PUBLIC_CLI_CELLS:-}; do
  case $_cell in
    profile-pid|metrics-pid|trace-pid|mt-exact|system|mt-metrics|mt-errors|mt-shared|mt-churn|mt-trace|mt-system|mt-system-metrics|mt-system-trace|metrics-shortlived-scope|counter-prearm-overlay|one-file-stays|one-file-ended|one-file-identity|counter-latency-mt|inventory-mt-pid|inventory-mt-system|inventory-provider-info-pid) ;;
    *) echo "unsupported subset cell: $_cell (supported: profile-pid metrics-pid trace-pid mt-exact system mt-metrics mt-errors mt-shared mt-churn mt-trace mt-system mt-system-metrics mt-system-trace metrics-shortlived-scope counter-prearm-overlay one-file-stays one-file-ended one-file-identity counter-latency-mt inventory-mt-pid inventory-mt-system inventory-provider-info-pid)" >&2; exit 64 ;;
  esac
done
unset _cell
if [ "$CONTROL" = 1 ]; then
  if [ "$CONTROL_KIND" = signal ]; then
    [ $# = 2 ] || exit 64
    CONTROL_CELL=second-sigint
  elif [ "$CONTROL_KIND" = fifo ]; then
    [ $# = 3 ] || exit 64
    CONTROL_CELL=fifo-refused
  elif [ "$CONTROL_KIND" = event ]; then
    [ $# = 3 ] || exit 64
    CONTROL_CELL=inventory-event-stdout
  else
    [ $# -ge 3 ] && [ $# -le 4 ] || exit 64
    CONTROL_CELL=${4:-profile-pid}
    [[ "$CONTROL_CELL" = profile-pid || "$CONTROL_CELL" = mt-exact || "$CONTROL_CELL" = system || "$CONTROL_CELL" = mt-system ]] || exit 64
  fi
else
  [ $# = 2 ] || { echo 'usage: qualify-public-cli.sh P11SCOPE OUTDIR' >&2; exit 64; }
fi
P=$(realpath -e -- "$1") || exit 64
OUT=$2
RUNUID=${RUNUID:-1000}; RUNGID=${RUNGID:-1000}
ITERS=${ITERS:-500}; THREADS=${THREADS:-12}
if [ "$CONTROL" = 1 ]; then
  MODULE=${MODULE:-/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so}
  if [ "$CONTROL_KIND" != signal ]; then GATED=$(realpath -e -- "$3") || exit 64; fi
  READY_TICKS=10; LEDGER_TICKS=10; EXIT_TICKS=20
else
  [ "$(id -u)" = 0 ] || { echo 'must run as root' >&2; exit 64; }
  IA32_MODULE=${IA32_MODULE:-/usr/lib/i386-linux-gnu/softhsm/libsofthsm2.so}
  if [ "${P11SCOPE_PUBLIC_CLI_ONLY_IA32:-0}" = 1 ]; then
    # The ia32-only job carries no amd64 provider (libsofthsm2:i386
    # cannot coexist with it), so there is nothing to probe: take the
    # i386 module; the ia32 branch below validates the prereq and
    # fails harness-loud when it is missing.
    MODULE=$IA32_MODULE
  else
    MODULE_ARGS=(); [ -z "${MODULE+x}" ] || MODULE_ARGS=(--module "$MODULE")
    MODULE=$(python3 -I "$HERE/release-matrix-contract.py" --select-module "${MODULE_ARGS[@]}") || exit 64
  fi
  READY_TICKS=1800; LEDGER_TICKS=600; EXIT_TICKS=1800
fi
mkdir -p "$OUT" && chmod 755 "$OUT" && OUT=$(realpath -e -- "$OUT") && cd "$OUT" || exit 64
# This invocation's run id (a random nonce): every judged input must carry
# a stamp of it, and it names the private producer-output directory.
RUN_ID=$(cat /proc/sys/kernel/random/uuid) || exit 64
# setup_local_output: the product writes only into this invocation's own
# directory, created exclusively under $OUT or the configured local root,
# so two invocations sharing a root never see each other's reports.
setup_local_output() {
  LOCAL_BASE=$OUT
  if [ -n "${P11SCOPE_LOCAL_OUTPUT_ROOT:-}" ]; then
    LOCAL_BASE=$(python3 -I "$HERE/release-matrix-contract.py" --check-work-root "$P11SCOPE_LOCAL_OUTPUT_ROOT") || return 1
  fi
  LOCAL_OUTPUT=$LOCAL_BASE/run-$RUN_ID
  mkdir -m 755 -- "$LOCAL_OUTPUT"
}
setup_local_output || exit 64
product_output() { printf '%s/%s\n' "$LOCAL_OUTPUT" "$1"; }
# publish_output NAME: the published copy is this invocation's own
# completed report (a hard link beside it, or a verified copy off a
# separate local root); a missing report fails in both layouts.
publish_output() {
  if [ "$LOCAL_BASE" = "$OUT" ]; then ln -f -- "$LOCAL_OUTPUT/$1" "$OUT/$1"; return; fi
  python3 -I "$HERE/release-matrix-contract.py" --copy-file "$LOCAL_OUTPUT/$1" "$OUT/$1"
}
: > results.jsonl
# stamp_leg CELL PATH...: remove each destination, prove it absent, then
# stamp the run; a judged input must be written at or after the stamp.
stamp_leg() {
  local cell=$1 path; shift
  for path in "$cell.stamp" "$@"; do
    rm -f -- "$path" || return 1
    [ ! -e "$path" ] && [ ! -L "$path" ] || return 1
  done
  python3 -I "$RECORDS" stamp "$cell.stamp" "$RUN_ID" "$cell"
}
# shellcheck source=scripts/owned-children.sh
. "$HERE/owned-children.sh" || exit 64
# Owned cgroups for EXIT cleanup (prevents leaks if a cell fails before rmdir).
CGROUPS=()
cleanup() {
  local pid cg
  for pid in "${!CHILDREN[@]}"; do terminate "$pid"; done
  for cg in "${CGROUPS[@]:-}"; do rmdir "$cg" 2>/dev/null || true; done
  if [ -n "${OVERLAY:-}" ]; then umount -R -l -- "$OVERLAY" || true; fi
}
OVERLAY=''
trap cleanup EXIT
trap 'exit 1' HUP TERM INT
# clear_typed_sidecar CELL: delete the cell's typed-failure sidecar and
# prove it absent, so a reused output directory can never lend a previous
# run's typed record to this run's row. Every cell path that can emit a
# row for a sidecar-carrying cell calls this first (gated, judge before
# the oracle, counter_refused which never runs the oracle). Fails closed
# when removal fails.
clear_typed_sidecar() {
  rm -f -- "$1.typed-failure.json" || return 1
  [ ! -e "$1.typed-failure.json" ] && [ ! -L "$1.typed-failure.json" ] || return 1
}
result() {
  # Optional $5 carries the run id onto rows a typed sidecar
  # authenticates; rows without it serialize exactly as before.
  python3 -I - "$1" "$2" "$3" "${4:-command-contract}" "${5:-}" <<'PY' | tee -a results.jsonl
import json,sys
row={'cell':sys.argv[1],'pass':sys.argv[2]=='1','detail':sys.argv[3],'qualification':sys.argv[4]}
if sys.argv[5]:
    row['run_id']=sys.argv[5]
print(json.dumps(row))
PY
}
# Expected-failure reasons for known product gaps. Each names the gap and,
# where a fix is still pending, the product fix lane. Unexpected passes
# fail via summary() and the WP-1 template.
REASON_CGROUP="cgroup fork observation gaps; product fix lane for cgroup fork"
REASON_TRACE_CGROUP="cgroup trace lossy observation; product fix lane for cgroup trace"
REASON_IA32="ia32 prereq missing (libsofthsm2:i386 cannot coexist with amd64); ia32-only job"
REASON_COUNTER_SMALL="counter modes unavailable in this SMALL build (the build omits counter objects)"
# The documented build-gate refusal, byte-exact without the p11scope prefix
# (src/attach/counter_banks.rs check_counter_build; release builds emit
# the objects and can never print it). The probe and the per-cell arm
# share it.
COUNTER_BUILD_REFUSAL="counter-mode-unavailable-in-build: this build omits counter objects"
# No kernel can hold this pid (2^31 - 1 exceeds every pid_max), so the
# probe and the refusal arm never attach: the build gate fires first on
# builds without counter objects, and anything else fails later for
# another reason (bogus pid, privilege), which is the healthy arm.
COUNTER_BOGUS_PID=2147483647
asuser_conf() {
  local conf=$1; shift
  if [ "$CONTROL" = 1 ]; then SOFTHSM2_CONF="$conf" exec "$@"; fi
  exec setpriv --reuid="$RUNUID" --regid="$RUNGID" --clear-groups env SOFTHSM2_CONF="$conf" P11SCOPE_CGROUP_FORK_CHILD_CONF="${P11SCOPE_CGROUP_FORK_CHILD_CONF:-}" "$@"
}
asuser() {
  if [ "$CONTROL" = 1 ]; then exec "$@"; fi
  asuser_conf "$SOFTHSM2_CONF" "$@"
}
pin() {
  python3 -I "$HERE/mapped-provider-pin.py" "$MODULE"
}
receipt() {
  python3 -I - "$cell" "$scope" "$wl" "$gen" "$readygen" "$ready" "$capturing" "$released" "$observer_rc" "$workload_rc" "$before" "$after" <<'PY' > "$cell.receipt.json"
import json,re,sys
cell,scope,pid,gen,rgen,ready,capturing,released,observer,workload,before,after=sys.argv[1:]
lines=open(cell+'.wl').read().splitlines()
ready_pids=[int(m.group(1)) for line in lines if (m:=re.fullmatch(r'READY pid=(\d+)',line))]
print(json.dumps({'schema':'p11scope/public-cli-receipt/v1','cell':cell,'scope':scope,
 'count_domain':'owned-provider','launched_pid':int(pid),'generation':int(gen) if gen else None,
 'ready_generation':int(rgen) if rgen else None,'ready_pid':ready_pids[0] if len(ready_pids)==1 else None,
 'workload_ready':ready=='1','capture_ready':capturing=='1','gate_released':released=='1',
 'observer_exit':int(observer),'workload_exit':int(workload),
 'ledger_complete':sum(line.startswith('LEDGER ') for line in lines)==1,
 'provider_before':json.loads(before),'provider_after':json.loads(after)}))
PY
}
# Emit the final row for an oracle-judged cell, converting known product gaps
# to expected-failure. Args: cell oracle_rc oracle_json_line. There is one
# filing path: green expected-failure issues only from the oracle's typed
# known-failure record (exact rc and qualification equality), never from
# a detail substring, and the row carries the oracle row's run id so the
# typed sidecar authenticates it downstream; a record without a run
# binding files failed instead of green. Unknown failure signatures are
# never masked: they stay failed. Oracle passes, and trace-cgroup smoke
# where a gap was expected, become unexpected passes (red by
# construction: pass=true).
emit_judged() {
  local cell=$1 rc=$2 line=$3
  local reason=""
  case "$cell" in
    profile-cgroup) reason=$REASON_CGROUP ;;
    trace-cgroup) reason=$REASON_TRACE_CGROUP ;;
  esac
  if [ -z "$reason" ]; then
    printf '%s\n' "$line" | tee -a results.jsonl
    return "$rc"
  fi
  if [ -z "$line" ]; then
    result "$cell" 0 "oracle produced no output rc=$rc" failed; return 1
  fi
  local qual detail run_id
  qual=$(printf '%s' "$line" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["qualification"])') || qual=failed
  detail=$(printf '%s' "$line" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["detail"])') || detail="$line"
  run_id=$(printf '%s' "$line" | python3 -I -c 'import json,sys; v=json.load(sys.stdin).get("run_id"); print(v if isinstance(v,str) else "")') || run_id=""
  if [ "$rc" = 0 ]; then
    result "$cell" 1 "UNEXPECTED PASS ($reason may have landed): [$qual] $detail" expected-failure
    return 1
  fi
  if [ "$rc" = 1 ] && [ "$qual" = "expected-failure" ]; then
    if [ -z "$run_id" ]; then
      result "$cell" 0 "typed record without run binding: [$qual] $detail" failed
      return 1
    fi
    result "$cell" 0 "$reason: [$qual] $detail" expected-failure "$run_id"
    return 0
  fi
  if [ "$qual" = "failed" ]; then
    printf '%s\n' "$line" | tee -a results.jsonl
    return 1
  fi
  if [ "$cell" = trace-cgroup ] && [ "$rc" = 2 ]; then
    result "$cell" 1 "UNEXPECTED PASS ($reason may have landed): smoke [$qual] $detail" expected-failure
    return 1
  fi
  result "$cell" 0 "$detail" failed
  return 1
}
judge() {
  # Ruling CI-GAP-1: P11SCOPE_ALLOW_PID_DESCENDANT_GAPS=1 discloses hosted
  # runner noise on the system cells (`system`, `mt-system`) only. Every
  # other cell stays strict, and unset/0 keeps the system cells strict
  # (fedora, sm1, vng guests). Ruling U1 extends the `mt-system`
  # allowance to the named discovery-skip pair; `system` keeps the
  # CI-GAP-1 cause set.
  local -a extra=()
  # The mt-system mode twins (mt-system-metrics, mt-system-trace) run the
  # same workload and inherit its rulings.
  if [[ "${4:-}" = system || "${4:-}" = mt-system || "${4:-}" = mt-system-metrics || "${4:-}" = mt-system-trace ]] \
      && [ "${P11SCOPE_ALLOW_PID_DESCENDANT_GAPS:-0}" = 1 ]; then
    extra=(--allow-pid-descendant-gaps)
  fi
  # Rocky F1 carve-out (controller ruling fix1):
  # P11SCOPE_ALLOW_ROCKY_F1_GAP=1 (set only by the rocky inner-disk leg
  # of qualify-public-cli-vng.sh) lets the oracle open the gap gate for
  # the exact F1 fanotify shape on `system`/`mt-system`, run every later
  # check, and file the typed rocky-f1 record instead of passing.
  # Unset/0 keeps them strict, and any other cell stays strict.
  if [[ "${4:-}" = system || "${4:-}" = mt-system ]] \
      && [ "${P11SCOPE_ALLOW_ROCKY_F1_GAP:-0}" = 1 ]; then
    extra+=(--allow-rocky-f1-gap)
  fi
  # Flake-66: the 6.6 leg rarely reports PARTIAL with exactly one
  # redacted discovery skip on select-endpoint-system (short-lived
  # kernel tasks racing system discovery while every count stays
  # exact). Disclose exactly that record on 6.6 kernels; every other
  # cell and kernel stays strict, and any other gap still fails.
  if [ "${4:-}" = select-endpoint-system ] && [[ $(uname -r) =~ ^6\.6\. ]]; then
    extra+=(--allow-66-discovery-gap)
  fi
  # Ambient-burst lane, evidence-only: the harness census of
  # out-of-tree exits annotates system-cell failures for triage; the
  # cells stay strict with or without it (a missing census never
  # weakens the gate). The mt-system cells also bound multi-skip
  # qualification by the census baseline (a bound, not a match).
  if [[ "${4:-}" = system || "${4:-}" = mt-system || "${4:-}" = mt-system-metrics ]] \
      && [ -s "$4.census.jsonl" ]; then
    extra+=(--census "$4.census.jsonl")
  fi
  local out rc
  case "${4:-}" in
    inventory-mt-*)
      out=$(python3 -I "$HERE/inventory-mt-oracle.py" --report "$1" --ledger "$2" --receipt "$3" --cell "$4" --event-log "$4.eventlog.jsonl" "${extra[@]}"); rc=$? ;;
    inventory-provider-info-pid)
      out=$(python3 -I "$HERE/inventory-provider-info-oracle.py" --report "$1" --ledger "$2" --receipt "$3" --cell "$4" --event-log "$4.eventlog.jsonl" "${extra[@]}"); rc=$? ;;
    *)
      clear_typed_sidecar "${4:-}" || { result "${4:-}" 0 'typed sidecar cleanup failed' failed; return 1; }
      out=$(python3 -I "$ORACLE" --report "$1" --ledger "$2" --receipt "$3" --cell "$4" "${extra[@]}" --known-failing-sidecar "$4.typed-failure.json" --run-id "$RUN_ID"); rc=$? ;;
  esac
  emit_judged "$4" "$rc" "$out"
}
# The real lifecycle is also the unprivileged seam: clean every prior artifact,
# require both processes alive and capture readiness, then release exactly once.
gated() {
  local cell=$1 scope=$2 fixture=$3; shift 3
  local gate=$OUT/$cell.gate gate2=$OUT/$cell.gate2 ext=json
  case "$cell" in trace-*|mt-trace|mt-system-trace) ext=txt;; esac
  rm -f -- "$gate" "$gate2" "$cell.$ext" "$cell.wl" "$cell.stderr" "$cell.stdout" "$cell.receipt.json" "$cell.eventlog.jsonl" \
    "$cell.census.jsonl" "$cell.census.stop" "$cell.census.capturing" "$cell.census.settled" "$cell.census.ready" "$cell.census.stderr" \
    "$cell.barrier"
  clear_typed_sidecar "$cell" || { result "$cell" 0 'typed sidecar cleanup failed' failed; return 1; }
  local output; output=$(product_output "$cell.$ext")
  rm -f -- "$output"
  local before after gen='' readygen='' wl pp='' ready=0 capturing=0 released=0 observer_rc=125 workload_rc=125
  local barrier=$OUT/$cell.barrier holder='' barrier_kids
  local poll=waitfor settle=finish release=touch
  if [ "$scope" = system ]; then poll=waitfor_quiet settle=finish_quiet release=touch_quiet; fi
  before=$(pin) || { result "$cell" 0 'provider pin failed' failed; return 1; }
  case "$cell" in
    mt-exact) asuser "$fixture" "$MODULE" "$THREADS" 5 0 "$gate" > "$cell.wl" 2>&1 & ;;
    mt-metrics) asuser "$fixture" "$MODULE" 8 1000 "$gate" sessions 0 > "$cell.wl" 2>&1 & ;;
    mt-errors) asuser "$fixture" "$MODULE" 8 1000 "$gate" sessions 5 > "$cell.wl" 2>&1 & ;;
    mt-shared) asuser "$fixture" "$MODULE" 32 250 "$gate" shared 0 > "$cell.wl" 2>&1 & ;;
    mt-churn) asuser "$fixture" "$MODULE" 32 250 "$gate" churn 0 > "$cell.wl" 2>&1 & ;;
    mt-trace) asuser "$fixture" "$MODULE" 8 100 "$gate" sessions 0 > "$cell.wl" 2>&1 & ;;
    counter-latency-mt) asuser "$fixture" "$MODULE" 8 500 "$gate" sessions 0 > "$cell.wl" 2>&1 & ;;
    mt-system)
      # Worker-exit barrier: the fifo exists before launch (workers
      # open it pre-gate and block until the writer appears) and the
      # harness closes its writer only after the observer stopped and
      # the census trailer is durable, so no worker exit can land in
      # the capture window.
      mkfifo "$barrier" || { result "$cell" 0 'barrier fifo failed' failed; return 1; }
      MT_FORK_BARRIER=$barrier asuser "$fixture" "$MODULE" 4 8 250 "$gate" 0 > "$cell.wl" 2>&1 & ;;
    mt-system-metrics|mt-system-trace) asuser "$fixture" "$MODULE" 4 8 250 "$gate" 0 > "$cell.wl" 2>&1 & ;;
    inventory-mt-pid) asuser "$fixture" "$MODULE" 8 1000 "$gate" sessions 0 > "$cell.wl" 2>&1 & ;;
    inventory-mt-system) asuser "$fixture" "$MODULE" 4 8 250 "$gate" 0 > "$cell.wl" 2>&1 & ;;
    inventory-provider-info-pid) asuser "$fixture" "$MODULE" "$gate" "$gate2" > "$cell.wl" 2>&1 & ;;
    *) asuser "$fixture" "$MODULE" "$ITERS" 200 "$gate" > "$cell.wl" 2>&1 & ;;
  esac
  wl=$!; register "$wl" && gen=${CHILDREN[$wl]}
  case "$cell" in mt-system)
    # The writer holder spawns after the workload (never before): its
    # starttime then cannot precede the workload root, so the census
    # baseline never counts it as ambient allowance. The 10ms pause
    # forces at least one jiffy between the two spawns on any HZ>=100
    # kernel, so the ordering is strictly observable rather than a
    # usual tie. The holder is one exec'd sleep: no grandchildren to
    # leak the writer past the release; register it for the EXIT trap.
    # A setup failure here must also stop the waiting workload.
    if [ -n "${CHILDREN[$wl]:-}" ]; then
      sleep 0.01
      (exec sleep 86400 9<>"$barrier") & holder=$!
      if ! register "$holder"; then
        wait "$holder" 2>/dev/null || true
        terminate "$wl" || true
        result "$cell" 0 'barrier holder failed' failed; return 1
      fi
    fi ;;
  esac
  local census_pid=''
  case "$cell" in system|mt-system|mt-system-metrics) census_pid=pending;; esac
  if waitfor "$cell.wl" "^READY pid=$wl$" "$wl" "$READY_TICKS"; then
    ready=1; readygen=$(generation "$wl")
    # Ambient-burst lane: start the fork-free /proc census before the
    # observer exists and wait for its baseline, so every process born
    # inside the capture window gets ancestry. A census that never
    # becomes ready fails the cell on purpose: setup trouble means the
    # harness itself is broken, and a degraded cell must fail loud
    # rather than run silently uninstrumented.
    if [ "$census_pid" = pending ]; then
      python3 -I "$HERE/system-cell-census.py" --out "$cell.census.jsonl" --stop "$cell.census.stop" \
        --workload "$wl" --capturing "$cell.census.capturing" --settled "$cell.census.settled" \
        --ready "$cell.census.ready" --poll-ms 5 >"$cell.census.stderr" 2>&1 & census_pid=$!
      register "$census_pid" || true
      # Not READY_TICKS: a control run keeps that short, and a loaded host
      # starts the helper late. The wait ends at its ready line or its death.
      if ! waitfor "$cell.census.ready" "^ready$" "$census_pid" 1800; then
        terminate "$census_pid" || true; census_pid=''
        terminate "$wl" || true
        if [ -n "$holder" ]; then terminate "$holder" || true; fi
        result "$cell" 0 'census never became ready' failed; return 1
      fi
    fi
    local args=("${@//@PID@/$wl}")
    local evlog
    evlog=$(product_output "$cell.eventlog.jsonl")
    for ((i=0;i<${#args[@]}-1;i++)); do
      [ "${args[$i]}" != -o ] || args[$((i+1))]=$output
      [ "${args[$i]}" != --event-log ] || args[$((i+1))]=$evlog
    done
    # The inventory-mt stop below arrives by SIGINT (sigint_exact
    # precedent): reset an inherited SIGINT ignore so the observer's own
    # stop handler deterministically installs.
    local sigint_env=()
    case "$cell" in inventory-mt-*|inventory-provider-info-pid) sigint_env=(env --default-signal=INT);; esac
    "${sigint_env[@]}" "$P" "${args[@]}" > "$cell.stdout" 2> "$cell.stderr" & pp=$!; register "$pp" || true
    local ready_needle='p11scope: capturing:'
    case "$cell" in inventory-mt-*|inventory-provider-info-pid) ready_needle='native usage lane active';; esac
    if "$poll" "$cell.stderr" "$ready_needle" "$pp" "$READY_TICKS" && alive "$wl" && alive "$pp"; then
      capturing=1
      # Capture window opens here (shell builtin only: every fork during
      # a system capture is a descendant gap).
      if [ -n "$census_pid" ] && [ "$census_pid" != pending ]; then : >> "$cell.census.capturing"; fi
      # Inventory counts only calls made after an edge is native-matched, so
      # the inventory-mt cells hold the workload gate until every workload
      # edge is matched in the event stream. The wait follows the product's
      # own progress (pass heartbeats), not a wall budget on the match: the
      # stall budget fails a wedged observer, the overall backstop bounds a
      # product that progresses but never matches. Budgets sized at ~4x over
      # measured loaded upper bounds (pid started-based match <= 14.5s with
      # steady pass gaps <= 3.8s; system <= 22.5s with gaps <= 4.8s; the
      # gate window from lane-active is strictly inside those spans).
      local match_ok=1 match_stall=0 match_overall=0
      case "$cell" in
        inventory-mt-pid|inventory-provider-info-pid) match_stall=10; match_overall=60 ;;
        inventory-mt-system) match_stall=20; match_overall=90 ;;
      esac
      if [ "$match_stall" != 0 ]; then
        if python3 -I "$HERE/inventory-mt-gate.py" --event-log "$evlog" --wl "$cell.wl" --timeout "$match_stall" --overall-timeout "$match_overall" --observer-pid "$pp"; then
          match_ok=1
        else
          match_ok=0
        fi
      fi
      if [ "$match_ok" = 1 ] && "$release" "$gate"; then
        released=1
        case "$cell" in
          inventory-provider-info-pid)
            # Binder association settles over witness batches, not
            # instantly at match: priming calls flow while five passes
            # commit, then the ledgered sweep runs once association
            # holds it. A troubled settle fails loud here (fail-closed:
            # an unsettled sweep would gap instead of binding).
            if ! python3 -I "$HERE/inventory-mt-gate.py" --event-log "$evlog" --settle-passes 5 --timeout "$match_stall" --overall-timeout "$match_overall" --observer-pid "$pp"; then
              terminate "$wl" || true; terminate "$pp" || true
              result "$cell" 0 'association settle failed before gate2' failed; return 1
            fi
            if ! "$release" "$gate2"; then
              terminate "$wl" || true; terminate "$pp" || true
              result "$cell" 0 'gate2 release failed' failed; return 1
            fi
            ;;
        esac
        if "$poll" "$cell.wl" '^LEDGER ' "$wl" "$LEDGER_TICKS" 1; then
          case "$cell" in
            inventory-mt-*|inventory-provider-info-pid)
              # The workload is done (LEDGER holds its exact totals); let
              # the product count on its own cadence (two further passes
              # surely collected after the ledger, since pass collections
              # run sequentially), then stop it with SIGINT like
              # sigint_exact. A troubled settle still proceeds to the stop:
              # the unchanged oracle judges the stop-drain counts strictly.
              python3 -I "$HERE/inventory-mt-gate.py" --event-log "$evlog" --settle-passes 2 --timeout "$match_stall" --overall-timeout "$match_overall" --observer-pid "$pp" || true
              if alive "$pp"; then kill -INT "$pp" 2>/dev/null || true; fi
              ;;
          esac
          if "$settle" "$pp" "$EXIT_TICKS"; then observer_rc=$LAST_EXIT; else observer_rc=124; fi
        fi
      fi
    fi
  fi
  if [ -n "$pp" ] && [ -n "${CHILDREN[$pp]:-}" ]; then terminate "$pp"; observer_rc=$LAST_EXIT; fi
  # The observer is settled above, so the capture window is closed: mark
  # it before the harness tail (terminate sleeps) forks, or the tail
  # lands in-window and inflates the join. The harness root below keeps
  # any poll-quantum straggler out of the ambient join either way.
  if [ -n "$census_pid" ] && [ "$census_pid" != pending ]; then : >> "$cell.census.settled"; fi
  case "$cell" in
    mt-system)
      # Barrier hold: mt-system workers stay alive past LEDGER and are
      # reaped only after the census trailer below plus the release.
      : ;;
    mt-exact|mt-metrics|mt-errors|mt-shared|mt-churn|mt-trace|counter-latency-mt|mt-system-metrics|mt-system-trace)
      # The mt workloads self-exit after LEDGER; every other workload holds.
      if [ "$released" = 1 ] && finish "$wl" "$LEDGER_TICKS"; then
        workload_rc=$LAST_EXIT
      elif [ "$released" = 1 ]; then
        workload_rc=124
      else
        terminate "$wl"; workload_rc=$LAST_EXIT
      fi ;;
    *)
      terminate "$wl"; workload_rc=$LAST_EXIT ;;
  esac
  # Post-capture: stop the census and bind the observer and harness
  # pids for tree roots. A census that died mid-cell leaves its stderr
  # behind and the oracle fails the census arm closed on the incomplete
  # window.
  if [ -n "$census_pid" ] && [ "$census_pid" != pending ]; then
    : >> "$cell.census.stop"
    finish "$census_pid" "$READY_TICKS" || true
    if [ -n "$pp" ]; then printf '{"type": "observer", "pid": %d}\n' "$pp" >> "$cell.census.jsonl"; fi
    printf '{"type": "harness", "pid": %d}\n' "$$" >> "$cell.census.jsonl"
  fi
  case "$cell" in
    mt-system)
      # Pre-release liveness gate: a holder, root or worker that died
      # before the release must refuse loudly with a typed reason
      # instead of releasing and judging as normal. (Forks here are
      # post-capture: the observer settled and the census stopped.)
      if [ -n "$holder" ] && [ "$released" = 1 ]; then
        if ! alive "$holder"; then
          terminate "$wl" || true
          terminate "$holder" || true
          result "$cell" 0 'barrier holder died before release' failed; return 1
        fi
        if ! alive "$wl"; then
          terminate "$holder" || true
          terminate "$wl" || true
          result "$cell" 0 'workload root died before release' failed; return 1
        fi
        # The four expected pids come from the typed CHILD records;
        # each must be a live direct child of this root: zombies and
        # recycled pids fail closed (the children file lists zombies,
        # so a bare count would call them live).
        local _cline _crest _cpid barrier_ok=1
        local -a _cf barrier_want
        barrier_want=()
        while IFS= read -r _cline; do
          [[ $_cline =~ ^CHILD\ pid=([0-9]+)$ ]] && barrier_want+=( "${BASH_REMATCH[1]}" )
        done < "$cell.wl" 2>/dev/null
        [ "${#barrier_want[@]}" = 4 ] || barrier_ok=0
        for _cpid in "${barrier_want[@]}"; do
          _cline=
          IFS= read -r _cline < "/proc/$_cpid/stat" 2>/dev/null || { barrier_ok=0; break; }
          _crest=${_cline##*) }; read -ra _cf <<< "$_crest"
          [ "${_cf[0]:-Z}" != Z ] && [ "${_cf[0]:-Z}" != X ] && [ "${_cf[1]:-}" = "$wl" ] || { barrier_ok=0; break; }
        done
        # shellcheck disable=SC2207 # word splitting is intentional: one entry per child pid
        barrier_kids=( $(cat /proc/$wl/task/*/children 2>/dev/null) )
        [ "${#barrier_kids[@]}" = 4 ] || barrier_ok=0
        if [ "$barrier_ok" != 1 ]; then
          terminate "$holder" || true
          terminate "$wl" || true
          result "$cell" 0 'workload children died before release' failed; return 1
        fi
      fi
      # Release only now: p11scope has stopped and the census trailer
      # is durable, so no worker exit can land in the capture window;
      # then reap the released workers like any self-exiting workload.
      if [ -n "$holder" ]; then terminate "$holder" || true; fi
      if [ "$released" = 1 ] && finish "$wl" "$LEDGER_TICKS"; then
        workload_rc=$LAST_EXIT
      elif [ "$released" = 1 ]; then
        workload_rc=124
      else
        terminate "$wl"; workload_rc=$LAST_EXIT
      fi ;;
  esac
  after=$(pin) || after='null'
  receipt || { result "$cell" 0 'receipt publication failed' failed; return 1; }
  publish_output "$cell.$ext" || { result "$cell" 0 'output copy failed' failed; return 1; }
  case "$cell" in inventory-mt-*|inventory-provider-info-pid) publish_output "$cell.eventlog.jsonl" || { result "$cell" 0 'event-log copy failed' failed; return 1; };; esac
  judge "$cell.$ext" "$cell.wl" "$cell.receipt.json" "$cell"
}
# Counter-build probe, once per campaign (CONTROL modes skip it: they run
# no counter cell and their fake observers answer nothing here). 0 when
# the observer passes the counter gate (release build: the bogus pid fails
# later for another reason), 1 when it refuses with the exact documented
# build reason (SMALL build), 64 when the outcome is inconclusive (an
# observer that captures against a bogus pid, or refuses noisily, fails
# loud before any cell runs).
counter_build_supported() {
  local probe_out=$OUT/counter-build-probe.json rc=0
  rm -f -- "$probe_out" "$OUT/counter-build-probe.stdout" "$OUT/counter-build-probe.stderr"
  "$P" profile --mode metrics --counter-mode counts --pid "$COUNTER_BOGUS_PID" --duration 1 -o "$probe_out" \
    >"$OUT/counter-build-probe.stdout" 2>"$OUT/counter-build-probe.stderr" || rc=$?
  if [ "$rc" = 1 ] && [ ! -e "$probe_out" ] && [ ! -s "$OUT/counter-build-probe.stdout" ] \
      && printf 'p11scope: %s\n' "$COUNTER_BUILD_REFUSAL" | cmp -s - "$OUT/counter-build-probe.stderr"; then
    return 1
  fi
  if [ "$rc" != 0 ] && ! grep -qF "$COUNTER_BUILD_REFUSAL" "$OUT/counter-build-probe.stderr"; then
    return 0
  fi
  echo "counter build probe inconclusive rc=$rc" >&2
  return 64
}
# Exact-refusal control for one counter/select-endpoint cell on a build
# without counter objects: run the cell's observer args (pid cells take
# the same bogus pid the probe used — the build gate fires before pid
# validation, so no workload is needed) and require exit 1, silent
# stdout, the exact documented refusal on stderr, and no output file.
# Emits expected-failure on the exact refusal; anything else stays failed.
counter_refused() {
  local cell=$1; shift
  local args=() out="" prev="" arg
  for arg in "$@"; do
    if [ "$prev" = -o ]; then out=$arg; fi
    prev=$arg
    case $arg in @PID@) args+=("$COUNTER_BOGUS_PID");; *) args+=("$arg");; esac
  done
  [ -n "$out" ] || { result "$cell" 0 "refusal control without -o target" failed; return 1; }
  clear_typed_sidecar "$cell" || { result "$cell" 0 'typed sidecar cleanup failed' failed; return 1; }
  rm -f -- "$out" "$cell.stderr" "$cell.stdout"
  local rc=0
  "$P" "${args[@]}" >"$cell.stdout" 2>"$cell.stderr" || rc=$?
  if [ "$rc" = 1 ] && [ ! -e "$out" ] && [ ! -s "$cell.stdout" ] \
      && printf 'p11scope: %s\n' "$COUNTER_BUILD_REFUSAL" | cmp -s - "$cell.stderr"; then
    result "$cell" 0 "$REASON_COUNTER_SMALL: [$cell] exit=1 refusal=$COUNTER_BUILD_REFUSAL" expected-failure
    return 0
  fi
  result "$cell" 0 "expected the documented counter-build refusal, got rc=$rc stderr=$(head -c 200 "$cell.stderr" | tr '\n' ' ')" failed
  return 1
}
# Counter/select-endpoint cells branch on the build: builds with counter
# objects capture through the ordinary gated lifecycle; builds without
# them prove the exact refusal instead.
counter_cell() {
  local cell=$1 scope=$2 fixture=$3; shift 3
  if [ "$COUNTER_SUPPORTED" = 1 ]; then
    gated "$cell" "$scope" "$fixture" "$@"
    return $?
  fi
  counter_refused "$cell" "$@"
}
# provider_on_overlay TOP: a container's view of the provider, at
# TOP/merged/provider.so. It is unmounted at the next call or at the end.
provider_on_overlay() {
  local top=$1
  if [ -n "$OVERLAY" ]; then umount -R -l -- "$OVERLAY" || return 1; OVERLAY=''; fi
  mkdir -p -- "$top" && mount -t tmpfs -o mode=755 tmpfs "$top" && OVERLAY=$top \
    && mkdir "$top/lower" "$top/upper" "$top/work" "$top/merged" \
    && cp -- "$MODULE" "$top/lower/provider.so" && chmod 755 "$top/lower/provider.so" \
    && mount -t overlay -o "lowerdir=$top/lower,upperdir=$top/upper,workdir=$top/work" overlay "$top/merged"
}
# A provider named with --prearm-module on an overlay. Before 6.8 the maps
# of a program there show another device and inode than the opened file, and
# the counter modes showed no call at all.
counter_prearm_overlay_cell() {
  local cell=counter-prearm-overlay out detail pp rc=124 iters=43
  out=$(product_output "$cell.json")
  local module=$OUT/$cell.d/merged/provider.so
  local -a args=(run --mode metrics --counter-mode counts --prearm-module "$module" -o "$out" -- "$GATED" "$module" "$iters" 0 -)
  if [ "$COUNTER_SUPPORTED" != 1 ]; then counter_refused "$cell" "${args[@]}"; return; fi
  provider_on_overlay "$OUT/$cell.d" || { result "$cell" 0 'overlay setup failed' failed; return 1; }
  SUDO_UID=$RUNUID SUDO_GID=$RUNGID "$P" "${args[@]}" > "$cell.stdout" 2> "$cell.stderr" & pp=$!; register "$pp" || true
  if finish "$pp" "$EXIT_TICKS"; then rc=$LAST_EXIT; fi
  [ "$rc" = 0 ] || { result "$cell" 0 "run failed rc=$rc" failed; return 1; }
  publish_output "$cell.json" || { result "$cell" 0 'output copy failed' failed; return 1; }
  detail=$(python3 -I - "$out" "$iters" <<'PY'
import json, sys
names = ("C_GenerateRandom", "C_DigestInit", "C_Digest",
         "C_FindObjectsInit", "C_FindObjects", "C_FindObjectsFinal")
calls = dict.fromkeys(names, 0)
for row in json.load(open(sys.argv[1])).get("functions", []):
    for name in row.get("names", []):
        if name in calls:
            calls[name] += row.get("calls", 0)
print(calls)
sys.exit(any(count != int(sys.argv[2]) for count in calls.values()))
PY
  ) || { result "$cell" 0 "want $iters of each, got ${detail:-nothing}" failed; return 1; }
  result "$cell" 1 "$detail"
}
# one_file_cell SCENE: a container touches its library while p11scope watches,
# and a program loads the copy that this makes. The program that loaded the
# library before still runs (stays) or has ended (ended). `profile` and
# `inventory` watch the same scene, and both must have the calls of each.
one_file_cell() {
  local cell=one-file-$1 kind old='' new='' rc detail exits='' backend note=''
  local CG=/sys/fs/cgroup/p11scope-qual-one-file-$1-$$ module=$OUT/one-file-$1.d/merged/provider.so
  local -A observers=()
  rm -f -- "$cell".*.gate "$cell".*.wl "$cell.wl"
  # With one hook for many functions an older kernel faults in this very scene.
  backend=$(python3 -I "$ORACLE" one-file-backend) || backend=unknown
  case "$backend" in
    auto) ;;
    singles) note='; run with --attach-backend singles: with the default this kernel faults when the hooks leave a changed file' ;;
    *) backend=singles note="; run with --attach-backend singles: this kernel's type data could not be read, so nobody knows whether it faults with the default when the hooks leave a changed file" ;;
  esac
  provider_on_overlay "$OUT/$cell.d" || { result "$cell" 0 'overlay setup failed' failed; return 1; }
  mkdir "$CG" || { result "$cell" 0 "cgroup mkdir failed $CG" failed; return 1; }
  CGROUPS+=("$CG")
  # one_file_program NAME ITERS SLEEP_US: loads the library, enters the group and
  # waits at its gate. It enters late because `profile` looks once at a program
  # of a group and does not see a library that this one loads after the look.
  one_file_program() {
    ( asuser "$GATED" "$module" "$2" "$3" "$OUT/$cell.$1.gate" ) > "$cell.$1.wl" 2>&1 & STARTED=$!
    register "$STARTED" && waitfor "$cell.$1.wl" "^READY pid=$STARTED$" "$STARTED" "$READY_TICKS" \
      && echo "$STARTED" > "$CG/cgroup.procs"
  }
  one_file_scene() {
    one_file_program old 20 200000 || return 1; old=$STARTED
    for kind in profile inventory; do
      # Single hooks need an open file for each function that inventory allows.
      ( [ "$backend" = auto ] || ulimit -n 65536; exec "$P" "$kind" --cgroup "$CG" --attach-backend "$backend" --duration 50 -o "$(product_output "$cell.$kind.json")" ) > "$cell.$kind.stdout" 2> "$cell.$kind.stderr" & observers[$kind]=$!
      register "${observers[$kind]}" || true
    done
    for kind in profile inventory; do
      observer_gate "$kind" "$cell.$kind.stderr" "${observers[$kind]}" || return 1
    done
    sleep 5; touch "$OUT/$cell.old.gate"
    if [ "$1" = ended ]; then
      waitfor "$cell.old.wl" '^LEDGER ' "$old" "$LEDGER_TICKS" 1 || return 1
      terminate "$old"; sleep 3
    fi
    touch "$module" && one_file_program new 30 1000 || return 1; new=$STARTED
    sleep 8; touch "$OUT/$cell.new.gate"
    waitfor "$cell.new.wl" '^LEDGER ' "$new" "$LEDGER_TICKS" 1 || return 1
    grep -q '^LEDGER ' "$cell.old.wl" || return 1
    for kind in profile inventory; do
      if finish "${observers[$kind]}" "$EXIT_TICKS"; then exits+="$LAST_EXIT "; else exits+='124 '; fi
    done
  }
  one_file_scene "$1"; rc=$?
  local pid
  for pid in "${observers[@]}" $new $old; do
    if [ -n "${CHILDREN[$pid]:-}" ]; then terminate "$pid"; fi
  done
  rmdir "$CG" 2>/dev/null || true
  [ "$rc" = 0 ] && [ "$exits" = '0 0 ' ] || { result "$cell" 0 "scene failed rc=$rc observers=${exits:-none}$note" failed; return 1; }
  for kind in profile inventory; do
    publish_output "$cell.$kind.json" || { result "$cell" 0 'output copy failed' failed; return 1; }
  done
  detail=$(python3 -I "$ORACLE" one-file "$1" "$cell.profile.json" "$cell.inventory.json" "$cell.old.wl" "$cell.new.wl" 2>&1) \
    || { result "$cell" 0 "$detail$note" failed; return 1; }
  result "$cell" 1 "$detail$note"
}
# one_file_identity_cell: one file under several names and numbers, watched
# by every command. Three shapes share one scene: two overlays over one
# lower file with a copy-up of new bytes between two programs (the R69
# scene), one library in each of two btrfs subvolumes, one library under a
# bind mount. run watches each shape's programs alone; profile and metrics
# watch each shape alone in its cgroup (one paired run per shape); trace
# and inventory watch all shapes at once in one cgroup and attribute by
# pid/caller. The three run shapes run beside each other, then the three
# paired shapes beside each other, then the shared pair alone; each S1
# dance gets its own two views over the shared lower file. The S1
# dances wait two seconds after the observers are up (overlay files
# arm late) before any program runs.
# Every ledgered call must be in the rows. Guest-only: the scene mounts
# overlays, btrfs and binds, which never happens on a host.
one_file_identity_cell() {
  local cell=one-file-identity
  if [ "${P11SCOPE_VNG_GUEST:-0}" != 1 ]; then
    result "$cell" 1 'guest-only: no mounts changed on hosts; the guest legs prove it'
    return 0
  fi
  # Some kernels, as those of Rocky, are built without btrfs.
  if ! command -v mkfs.btrfs >/dev/null 2>&1 \
    || { ! grep -qw btrfs /proc/filesystems && ! modprobe btrfs 2>/dev/null; }; then
    result "$cell" 1 'no btrfs in this guest: the cell needs its btrfs shape; the mainline legs prove every shape'
    return 0
  fi
  local started=$SECONDS phase=$SECONDS
  ofi_mark() { echo "one-file-identity phase $1 took $((SECONDS-phase))s" >&2; phase=$SECONDS; }
  local top=$OUT/$cell.d
  local CGSH=/sys/fs/cgroup/p11scope-qual-one-file-identity-$$-sh
  local CG1=/sys/fs/cgroup/p11scope-qual-one-file-identity-$$-1
  local CG2=/sys/fs/cgroup/p11scope-qual-one-file-identity-$$-2
  local CG3=/sys/fs/cgroup/p11scope-qual-one-file-identity-$$-3
  local S1=$top/s1 S2=$top/btrfs S3=$top/bind
  local S1R=$top/s1-run S1P=$top/s1-pm S1S=$top/s1-shared
  local detail=''
  rm -rf -- "$top" || { result "$cell" 0 'setup cleanup failed' failed; return 1; }
  mkdir -p -- "$top" || { result "$cell" 0 'setup mkdir failed' failed; return 1; }
  mount -t tmpfs -o mode=755 tmpfs "$top" || { result "$cell" 0 'tmpfs setup failed' failed; return 1; }
  OVERLAY=$top
  mkdir "$CGSH" "$CG1" "$CG2" "$CG3" \
    || { result "$cell" 0 'cgroup mkdir failed' failed; return 1; }
  CGROUPS+=("$CGSH" "$CG1" "$CG2" "$CG3")
  # Static shapes once: btrfs with two subvolumes, one bind mount.
  truncate -s 256M "$top/btrfs.img" \
    && mkfs.btrfs -f -q -L p11s1 "$top/btrfs.img" \
    && mkdir "$S2" && mount -o loop "$top/btrfs.img" "$S2" \
    || { result "$cell" 0 'btrfs setup failed' failed; return 1; }
  python3 -I - "$S2" <<'PY' || { result "$cell" 0 'btrfs subvolumes failed' failed; return 1; }
import fcntl, os, struct, sys
# BTRFS_IOC_SUBVOL_CREATE over struct btrfs_ioctl_vol_args (4k: an s64
# fd plus a 4088-byte name).
nr = (1 << 30) | (4096 << 16) | (0x94 << 8) | 14
fd = os.open(sys.argv[1], os.O_DIRECTORY)
try:
    for name in (b"s1", b"s2"):
        fcntl.ioctl(fd, nr, bytearray(struct.pack("q4088s", 0, name)))
finally:
    os.close(fd)
PY
  # A filler first: the two libraries must have different inode numbers.
  # Same-numbered twins across subvolumes are two files the learn path
  # honestly refuses (ambiguous note key, never silent); the unit table
  # proves the owner tells them apart, and the live shape proves the
  # stat/maps split with countable files.
  cp -- "$MODULE" "$S2/s1/filler.so" \
    && cp -- "$MODULE" "$S2/s1/lib.so" && cp -- "$MODULE" "$S2/s2/lib.so" \
    && chmod 755 "$S2/s1/filler.so" "$S2/s1/lib.so" "$S2/s2/lib.so" \
    || { result "$cell" 0 'btrfs library setup failed' failed; return 1; }
  mkdir -p "$S3/src" "$S3/dst" && cp -- "$MODULE" "$S3/src/lib.so" \
    && chmod 755 "$S3/src/lib.so" && mount --bind "$S3/src" "$S3/dst" \
    || { result "$cell" 0 'bind setup failed' failed; return 1; }
  # The changed bytes for the copy-up: the same library with one added
  # byte, so its digest differs while its tables still parse.
  mkdir -p "$S1/low" && cp -- "$MODULE" "$S1/low/lib.so" \
    && cp -- "$MODULE" "$S1/v2.so" && printf '\n' >> "$S1/v2.so" \
    && chmod 755 "$S1/low/lib.so" \
    || { result "$cell" 0 'overlay lower setup failed' failed; return 1; }
  # Fresh two views over the one lower file; records the mount options.
  ofi_overlays() {
    local scene=$1
    umount -l -- "$scene/ma" 2>/dev/null || true
    umount -l -- "$scene/mb" 2>/dev/null || true
    rm -rf -- "$scene/ua" "$scene/wa" "$scene/ub" "$scene/wb"
    # No chmod on the merged files: that would copy them up before the
    # scene starts. The lower file's mode already lets readers in.
    mkdir -p -- "$scene/ua" "$scene/wa" "$scene/ub" "$scene/wb" "$scene/ma" "$scene/mb" \
      && mount -t overlay -o "lowerdir=$S1/low,upperdir=$scene/ua,workdir=$scene/wa" overlay "$scene/ma" \
      && mount -t overlay -o "lowerdir=$S1/low,upperdir=$scene/ub,workdir=$scene/wb" overlay "$scene/mb" || return 1
    S1_XINO=$(awk -v m="$scene/ma" '$5==m{print $NF}' /proc/self/mountinfo | head -1)
  }
  # ofi_start NAME LIB ITERS SLEEP_US GATE WL CG: in its cgroup, waits at its gate.
  ofi_start() {
    rm -f -- "$6" "$5" || return 1
    ( echo "$BASHPID" > "$7/cgroup.procs" && asuser "$GATED" "$2" "$3" "$4" "$5" ) > "$6" 2>&1 & STARTED=$!
    register "$STARTED" && waitfor "$6" "^READY pid=$STARTED$" "$STARTED" "$READY_TICKS"
  }
  # ofi_bg NAME CMD...: runs the dance in a subshell that ends its own
  # programs on the way out; the job's log stays in $top. Reports the
  # subshell pid in BG_STARTED for the parent to wait for.
  ofi_bg() {
    local name=$1; shift
    # The subshell starts with no owned children: without this its
    # exit trap would end jobs it inherited but never started.
    ( CHILDREN=()
      trap 'for p in "${!CHILDREN[@]}"; do terminate "$p" 2>/dev/null; done' EXIT
      "$@" ) >"$top/job-$name.log" 2>&1 &
    BG_STARTED=$!
  }
  # ofi_ledger WL PID PROG: waits for the program's ledger; on timeout
  # says where the program is stuck before failing.
  ofi_ledger() {
    waitfor "$1" '^LEDGER ' "$2" "$LEDGER_TICKS" 1 && return 0
    local state wchan
    state=$(awk '{print $3}' "/proc/$2/stat" 2>/dev/null) || state=exited
    [ -n "$state" ] || state=exited
    wchan=$(cat "/proc/$2/wchan" 2>/dev/null || echo gone)
    echo "LEDGER timeout for $3 (pid $2): state $state wchan $wchan" >&2
    sed -n '1,6p' "/proc/$2/stack" 2>/dev/null >&2 || true
    return 1
  }
  # ofi_keep: copies workload logs to OUT after each block, so a later
  # failure keeps the earlier evidence. Best effort; the final copy
  # still fails loud.
  ofi_keep() {
    local f
    for f in "$top"/*.wl; do
      [ -e "$f" ] || continue
      cp -- "$f" "$OUT/$cell.${f##*/}" 2>/dev/null || true
    done
  }
  # ofi_end: ends started programs after their ledgers, so the next
  # run's observer never sees them. A program that died early already
  # failed its ledger wait above.
  ofi_end() {
    local pid rc=0
    for pid in "$@"; do
      if [ -n "${CHILDREN[$pid]:-}" ]; then terminate "$pid" || rc=1; fi
    done
    return $rc
  }
  # ofi_run SHAPE: run watches the shape's programs alone. The loops are
  # milliseconds long, so the programs wait at gates until run captures.
  ofi_run() {
    local shape=$1 out pp rc1=125
    out=$(product_output "$cell.run-$shape.json")
    rm -f -- "$out" "$top/run-$shape."*.wl "$cell.run-$shape.stdout" "$cell.run-$shape.stderr"
    # The children write their own logs (whatever user they run as).
    case $shape in
      s1) : > "$top/run-s1.a.wl"; : > "$top/run-s1.b.wl"
        chmod 666 "$top/run-s1.a.wl" "$top/run-s1.b.wl" || return 1
        ;;
      s2) : > "$top/run-s2.c.wl"; : > "$top/run-s2.e.wl"
        chmod 666 "$top/run-s2.c.wl" "$top/run-s2.e.wl" || return 1
        ;;
      s3) : > "$top/run-s3.d.wl"; : > "$top/run-s3.f.wl"
        chmod 666 "$top/run-s3.d.wl" "$top/run-s3.f.wl" || return 1
        ;;
    esac
    case $shape in
      s1) ofi_overlays "$S1R" || return 1
        rm -f -- "$top/run-s1.ga" "$top/run-s1.gb" || return 1
        printf '%s\n' '#!/bin/sh' \
          "\"$GATED\" \"\$1/s1-run/ma/lib.so\" 12 200000 \"\$1/run-s1.ga\" > \"\$1/run-s1.a.wl\" 2>&1 &" \
          "\"$GATED\" \"\$1/s1-run/mb/lib.so\" 10 200000 \"\$1/run-s1.gb\" > \"\$1/run-s1.b.wl\" 2>&1 &" \
          'wait' > "$top/run-s1.sh" || return 1
        SUDO_UID=$RUNUID SUDO_GID=$RUNGID "$P" run -o "$out" -- sh "$top/run-s1.sh" "$top" \
          > "$cell.run-$shape.stdout" 2> "$cell.run-$shape.stderr" & pp=$!; register "$pp" || true
        waitfor "$top/run-s1.a.wl" '^READY ' "$pp" "$READY_TICKS" || return 1
        waitfor "$top/run-s1.b.wl" '^READY ' "$pp" "$READY_TICKS" || return 1
        waitfor "$cell.run-$shape.stderr" 'p11scope: capturing:' "$pp" "$READY_TICKS" || return 1
        touch "$top/run-s1.ga" "$top/run-s1.gb"
        sleep 1
        cp -- "$S1/v2.so" "$S1R/ma/lib.so" || return 1
        local pa pb
        pa=$(sed -n 's/^READY pid=//p' "$top/run-s1.a.wl" | head -1)
        pb=$(sed -n 's/^READY pid=//p' "$top/run-s1.b.wl" | head -1)
        [ -n "$pa" ] && [ -n "$pb" ] || return 1
        register "$pa" && register "$pb" || return 1
        ofi_ledger "$top/run-s1.a.wl" "$pa" run-s1.a || return 1
        ofi_ledger "$top/run-s1.b.wl" "$pb" run-s1.b || return 1
        terminate "$pa" && terminate "$pb" || return 1
        ;;
      s2) rm -f -- "$top/run-s2.gc" "$top/run-s2.ge" || return 1
        printf '%s\n' '#!/bin/sh' \
          "\"$GATED\" \"$S2/s1/lib.so\" 12 5000 \"\$1/run-s2.gc\" > \"\$1/run-s2.c.wl\" 2>&1 &" \
          "\"$GATED\" \"$S2/s2/lib.so\" 12 5000 \"\$1/run-s2.ge\" > \"\$1/run-s2.e.wl\" 2>&1 &" \
          'wait' > "$top/run-s2.sh" || return 1
        SUDO_UID=$RUNUID SUDO_GID=$RUNGID "$P" run -o "$out" -- sh "$top/run-s2.sh" "$top" \
          > "$cell.run-$shape.stdout" 2> "$cell.run-$shape.stderr" & pp=$!; register "$pp" || true
        waitfor "$top/run-s2.c.wl" '^READY ' "$pp" "$READY_TICKS" || return 1
        waitfor "$top/run-s2.e.wl" '^READY ' "$pp" "$READY_TICKS" || return 1
        waitfor "$cell.run-$shape.stderr" 'p11scope: capturing:' "$pp" "$READY_TICKS" || return 1
        touch "$top/run-s2.gc" "$top/run-s2.ge"
        local pc pe
        pc=$(sed -n 's/^READY pid=//p' "$top/run-s2.c.wl" | head -1)
        pe=$(sed -n 's/^READY pid=//p' "$top/run-s2.e.wl" | head -1)
        [ -n "$pc" ] && [ -n "$pe" ] || return 1
        register "$pc" && register "$pe" || return 1
        ofi_ledger "$top/run-s2.c.wl" "$pc" run-s2.c || return 1
        ofi_ledger "$top/run-s2.e.wl" "$pe" run-s2.e || return 1
        terminate "$pc" && terminate "$pe" || return 1
        ;;
      s3) rm -f -- "$top/run-s3.gd" "$top/run-s3.gf" || return 1
        printf '%s\n' '#!/bin/sh' \
          "\"$GATED\" \"$S3/dst/lib.so\" 12 5000 \"\$1/run-s3.gd\" > \"\$1/run-s3.d.wl\" 2>&1 &" \
          "\"$GATED\" \"$S3/src/lib.so\" 12 5000 \"\$1/run-s3.gf\" > \"\$1/run-s3.f.wl\" 2>&1 &" \
          'wait' > "$top/run-s3.sh" || return 1
        SUDO_UID=$RUNUID SUDO_GID=$RUNGID "$P" run -o "$out" -- sh "$top/run-s3.sh" "$top" \
          > "$cell.run-$shape.stdout" 2> "$cell.run-$shape.stderr" & pp=$!; register "$pp" || true
        waitfor "$top/run-s3.d.wl" '^READY ' "$pp" "$READY_TICKS" || return 1
        waitfor "$top/run-s3.f.wl" '^READY ' "$pp" "$READY_TICKS" || return 1
        waitfor "$cell.run-$shape.stderr" 'p11scope: capturing:' "$pp" "$READY_TICKS" || return 1
        touch "$top/run-s3.gd" "$top/run-s3.gf"
        local pd pf
        pd=$(sed -n 's/^READY pid=//p' "$top/run-s3.d.wl" | head -1)
        pf=$(sed -n 's/^READY pid=//p' "$top/run-s3.f.wl" | head -1)
        [ -n "$pd" ] && [ -n "$pf" ] || return 1
        register "$pd" && register "$pf" || return 1
        ofi_ledger "$top/run-s3.d.wl" "$pd" run-s3.d || return 1
        ofi_ledger "$top/run-s3.f.wl" "$pf" run-s3.f || return 1
        terminate "$pd" && terminate "$pf" || return 1
        ;;
    esac
    if finish "$pp" "$EXIT_TICKS"; then rc1=$LAST_EXIT; fi
    [ "$rc1" = 0 ] || return 1
    publish_output "$cell.run-$shape.json" || return 1
  }
  # ofi_pm SHAPE DUR CG: profile and metrics watch one shape in its cgroup.
  ofi_pm() {
    local shape=$1 dur=$2 cg=$3 prof='' met='' rc1=125 rc2=125
    local pout mout
    pout=$(product_output "$cell.profile-$shape.json"); mout=$(product_output "$cell.metrics-$shape.json")
    rm -f -- "$pout" "$mout" "$top/pm-$shape."*.wl "$cell.pm-$shape."*.stdout "$cell.pm-$shape."*.stderr
    local pa='' pb=''
    case $shape in
      s1) ofi_overlays "$S1P" || return 1
        ofi_start s1a "$S1P/ma/lib.so" 12 200000 "$top/pm-s1.ga" "$top/pm-s1.a.wl" "$cg" || return 1; pa=$STARTED
        ofi_start s1b "$S1P/mb/lib.so" 10 200000 "$top/pm-s1.gb" "$top/pm-s1.b.wl" "$cg" || return 1; pb=$STARTED
        ;;
      s2) ofi_start s2c "$S2/s1/lib.so" 12 5000 "$top/pm-s2.gc" "$top/pm-s2.c.wl" "$cg" || return 1; pa=$STARTED
        ofi_start s2e "$S2/s2/lib.so" 12 5000 "$top/pm-s2.ge" "$top/pm-s2.e.wl" "$cg" || return 1; pb=$STARTED
        ;;
      s3) ofi_start s3d "$S3/dst/lib.so" 12 5000 "$top/pm-s3.gd" "$top/pm-s3.d.wl" "$cg" || return 1; pa=$STARTED
        ofi_start s3f "$S3/src/lib.so" 12 5000 "$top/pm-s3.gf" "$top/pm-s3.f.wl" "$cg" || return 1; pb=$STARTED
        ;;
    esac
    ( exec "$P" profile --cgroup "$cg" --duration "$dur" -o "$pout" ) \
      > "$cell.pm-$shape.profile.stdout" 2> "$cell.pm-$shape.profile.stderr" & prof=$!; register "$prof" || true
    ( exec "$P" profile --mode metrics --cgroup "$cg" --duration "$dur" -o "$mout" ) \
      > "$cell.pm-$shape.metrics.stdout" 2> "$cell.pm-$shape.metrics.stderr" & met=$!; register "$met" || true
    observer_gate profile "$cell.pm-$shape.profile.stderr" "$prof" || return 1
    observer_gate metrics "$cell.pm-$shape.metrics.stderr" "$met" || return 1
    case $shape in
      s1) sleep 2; touch "$top/pm-s1.ga" "$top/pm-s1.gb"; sleep 1; cp -- "$S1/v2.so" "$S1P/ma/lib.so" || return 1
        ofi_ledger "$top/pm-s1.a.wl" "$pa" pm-s1.a || return 1
        ofi_ledger "$top/pm-s1.b.wl" "$pb" pm-s1.b || return 1
        ;;
      s2) touch "$top/pm-s2.gc" "$top/pm-s2.ge"
        ofi_ledger "$top/pm-s2.c.wl" "$pa" pm-s2.c || return 1
        ofi_ledger "$top/pm-s2.e.wl" "$pb" pm-s2.e || return 1
        ;;
      s3) touch "$top/pm-s3.gd" "$top/pm-s3.gf"
        ofi_ledger "$top/pm-s3.d.wl" "$pa" pm-s3.d || return 1
        ofi_ledger "$top/pm-s3.f.wl" "$pb" pm-s3.f || return 1
        ;;
    esac
    ofi_end "$pa" ${pb:+$pb} || return 1
    if finish "$prof" "$EXIT_TICKS"; then rc1=$LAST_EXIT; fi
    if finish "$met" "$EXIT_TICKS"; then rc2=$LAST_EXIT; fi
    [ "$rc1" = 0 ] && [ "$rc2" = 0 ] || return 1
    publish_output "$cell.profile-$shape.json" && publish_output "$cell.metrics-$shape.json" || return 1
  }
  ofi_mark setup
  # The three run shapes beside each other, then the three paired
  # shapes beside each other. Each job owns its files, mounts and
  # programs; the parent waits for every job before judging any.
  local j1='' j2='' j3='' r1=125 r2=125 r3=125
  ofi_bg run-s1 ofi_run s1; j1=$BG_STARTED; register "$j1" || true
  ofi_bg run-s2 ofi_run s2; j2=$BG_STARTED; register "$j2" || true
  ofi_bg run-s3 ofi_run s3; j3=$BG_STARTED; register "$j3" || true
  if wait "$j1"; then r1=0; else r1=$?; fi
  if wait "$j2"; then r2=0; else r2=$?; fi
  if wait "$j3"; then r3=0; else r3=$?; fi
  cat -- "$top/job-run-s1.log" "$top/job-run-s2.log" "$top/job-run-s3.log" >&2 2>/dev/null || true
  ofi_keep
  [ "$r1" = 0 ] || { result "$cell" 0 'run s1 failed' failed; return 1; }
  [ "$r2" = 0 ] || { result "$cell" 0 'run s2 failed' failed; return 1; }
  [ "$r3" = 0 ] || { result "$cell" 0 'run s3 failed' failed; return 1; }
  ofi_mark run-shapes
  ofi_bg pm-s1 ofi_pm s1 6 "$CG1"; j1=$BG_STARTED; register "$j1" || true
  ofi_bg pm-s2 ofi_pm s2 4 "$CG2"; j2=$BG_STARTED; register "$j2" || true
  ofi_bg pm-s3 ofi_pm s3 4 "$CG3"; j3=$BG_STARTED; register "$j3" || true
  if wait "$j1"; then r1=0; else r1=$?; fi
  if wait "$j2"; then r2=0; else r2=$?; fi
  if wait "$j3"; then r3=0; else r3=$?; fi
  cat -- "$top/job-pm-s1.log" "$top/job-pm-s2.log" "$top/job-pm-s3.log" >&2 2>/dev/null || true
  ofi_keep
  [ "$r1" = 0 ] || { result "$cell" 0 'profile+metrics s1 failed' failed; return 1; }
  [ "$r2" = 0 ] || { result "$cell" 0 'profile+metrics s2 failed' failed; return 1; }
  [ "$r3" = 0 ] || { result "$cell" 0 'profile+metrics s3 failed' failed; return 1; }
  ofi_mark pm-shapes
  # Shared trace+inventory over all shapes in the one cgroup.
  ofi_overlays "$S1S" || { result "$cell" 0 'shared overlay setup failed' failed; return 1; }
  local tout iout
  tout=$(product_output "$cell.trace.txt"); iout=$(product_output "$cell.inventory.json")
  rm -f -- "$tout" "$iout" "$top/trace."*.wl "$top/inventory."*.wl \
    "$cell.trace.stdout" "$cell.trace.stderr" "$cell.inventory.stdout" "$cell.inventory.stderr"
  local pa='' pb='' pc='' pd='' pe='' pf='' tr='' iv='' rc1=125 rc2=125
  ofi_start all-a "$S1S/ma/lib.so" 12 200000 "$top/all.ga" "$top/trace.a.wl" "$CGSH" \
    || { result "$cell" 0 'shared prog a failed' failed; return 1; }; pa=$STARTED
  ofi_start all-b "$S1S/mb/lib.so" 10 200000 "$top/all.gb" "$top/trace.b.wl" "$CGSH" \
    || { result "$cell" 0 'shared prog b failed' failed; return 1; }; pb=$STARTED
  ofi_start all-c "$S2/s1/lib.so" 12 5000 "$top/all.gc" "$top/trace.c.wl" "$CGSH" \
    || { result "$cell" 0 'shared prog c failed' failed; return 1; }; pc=$STARTED
  ofi_start all-e "$S2/s2/lib.so" 12 5000 "$top/all.ge" "$top/trace.e.wl" "$CGSH" \
    || { result "$cell" 0 'shared prog e failed' failed; return 1; }; pe=$STARTED
  ofi_start all-d "$S3/dst/lib.so" 12 5000 "$top/all.gd" "$top/trace.d.wl" "$CGSH" \
    || { result "$cell" 0 'shared prog d failed' failed; return 1; }; pd=$STARTED
  ofi_start all-f "$S3/src/lib.so" 12 5000 "$top/all.gf" "$top/trace.f.wl" "$CGSH" \
    || { result "$cell" 0 'shared prog f failed' failed; return 1; }; pf=$STARTED
  ( exec "$P" trace --cgroup "$CGSH" --duration 15 -o "$tout" ) \
    > "$cell.trace.stdout" 2> "$cell.trace.stderr" & tr=$!; register "$tr" || true
  ( exec "$P" inventory --cgroup "$CGSH" --duration 15 -o "$iout" ) \
    > "$cell.inventory.stdout" 2> "$cell.inventory.stderr" & iv=$!; register "$iv" || true
  observer_gate trace "$cell.trace.stderr" "$tr" || { result "$cell" 0 'trace not ready' failed; return 1; }
  observer_gate inventory "$cell.inventory.stderr" "$iv" || { result "$cell" 0 'inventory not ready' failed; return 1; }
  # The overlay files arm late: two seconds pass before any program
  # runs, and the window is long enough to confirm all six after that.
  sleep 2
  touch "$top/all.ga" "$top/all.gb" "$top/all.gc" "$top/all.ge" "$top/all.gd" "$top/all.gf"
  sleep 1; cp -- "$S1/v2.so" "$S1S/ma/lib.so" || { result "$cell" 0 'shared copy-up failed' failed; return 1; }
  ofi_ledger "$top/trace.a.wl" "$pa" shared.a \
    || { result "$cell" 0 'shared ledger a missing' failed; return 1; }
  ofi_ledger "$top/trace.b.wl" "$pb" shared.b \
    || { result "$cell" 0 'shared ledger b missing' failed; return 1; }
  ofi_ledger "$top/trace.c.wl" "$pc" shared.c \
    || { result "$cell" 0 'shared ledger c missing' failed; return 1; }
  ofi_ledger "$top/trace.e.wl" "$pe" shared.e \
    || { result "$cell" 0 'shared ledger e missing' failed; return 1; }
  ofi_ledger "$top/trace.d.wl" "$pd" shared.d \
    || { result "$cell" 0 'shared ledger d missing' failed; return 1; }
  ofi_ledger "$top/trace.f.wl" "$pf" shared.f \
    || { result "$cell" 0 'shared ledger f missing' failed; return 1; }
  # The programs stay alive until the observers finish: inventory
  # confirms one program per pass and must find them all living.
  if finish "$tr" "$EXIT_TICKS"; then rc1=$LAST_EXIT; fi
  if finish "$iv" "$EXIT_TICKS"; then rc2=$LAST_EXIT; fi
  ofi_end "$pa" "$pb" "$pc" "$pe" "$pd" "$pf" \
    || { result "$cell" 0 'shared prog cleanup failed' failed; return 1; }
  [ "$rc1" = 0 ] && [ "$rc2" = 0 ] || { result "$cell" 0 "shared observers rc=$rc1/$rc2" failed; return 1; }
  ofi_mark shared
  publish_output "$cell.trace.txt" && publish_output "$cell.inventory.json" || { result "$cell" 0 'shared output copy failed' failed; return 1; }
  # Both paired observers watched the same calls: each report judges the same logs.
  for shape in s1 s2 s3; do
    for prog in "$top/pm-$shape."*.wl; do
      base=${prog##*/pm-}
      cp -- "$prog" "$top/profile-$base" && cp -- "$prog" "$top/metrics-$base" || { result "$cell" 0 'ledger copy failed' failed; return 1; }
    done
  done
  for prog in a b c e d f; do
    cp -- "$top/trace.$prog.wl" "$top/inventory.$prog.wl" || { result "$cell" 0 'ledger copy failed' failed; return 1; }
  done
  # Judged copies beside the logs, and the recorded scene facts.
  for report in run-s1 run-s2 run-s3 profile-s1 profile-s2 profile-s3 metrics-s1 metrics-s2 metrics-s3; do
    cp -- "$OUT/$cell.$report.json" "$top/$report.json" || { result "$cell" 0 'report copy failed' failed; return 1; }
  done
  cp -- "$OUT/$cell.trace.txt" "$top/trace.txt" && cp -- "$OUT/$cell.inventory.json" "$top/inventory.json" \
    || { result "$cell" 0 'report copy failed' failed; return 1; }
  S1_MA=$S1S/ma/lib.so S1_MB=$S1S/mb/lib.so S1_LOW=$S1/low/lib.so S1_XINO=${S1_XINO:-} \
    S2_A=$S2/s1/lib.so S2_B=$S2/s2/lib.so S3_SRC=$S3/src/lib.so S3_DST=$S3/dst/lib.so \
    TOP=$top \
    python3 -I - "$top" <<'PY' || { result "$cell" 0 'facts failed' failed; return 1; }
import json, os, sys
top = sys.argv[1]
def stat(path):
    s = os.stat(path)
    return {"dev": [os.major(s.st_dev), os.minor(s.st_dev)], "ino": s.st_ino}
def mounts():
    out = {}
    for line in open("/proc/self/mountinfo"):
        f = line.split()
        out[f[4]] = {"id": f[0], "dev": f[2], "opts": f[-1]}
    return out
def targets(wl):
    maps = {}
    for line in open(wl):
        if line.startswith("TARGET "):
            row = json.loads(line[7:])
            maps[row["name"]] = {"dev": row["dev"], "ino": row["ino"]}
    return maps
mi = mounts()
s2a, s2b = stat(os.environ["S2_A"]), stat(os.environ["S2_B"])
c_maps = targets(os.path.join(top, "trace.c.wl"))
if not c_maps:
    sys.exit("no TARGET maps evidence for the btrfs program")
c_maps_dev = next(iter(c_maps.values()))["dev"]
s3_src, s3_dst = stat(os.environ["S3_SRC"]), stat(os.environ["S3_DST"])
s3_src_id = mi.get(os.environ["TOP"], {}).get("id")
s3_dst_id = mi.get(os.path.dirname(os.environ["S3_DST"]), {}).get("id")
facts = {
    "kernel": os.uname().release,
    "s1_xino": os.environ.get("S1_XINO", ""),
    "s1_lower": stat(os.environ["S1_LOW"]),
    "s1_ma": stat(os.environ["S1_MA"]),
    "s1_mb": stat(os.environ["S1_MB"]),
    "s2_ino_equal": s2a["ino"] == s2b["ino"],
    "s2_stat_maps_differ": s2a["dev"] != c_maps_dev,
    "s2_files": [s2a, s2b],
    "s3_same_file": s3_src == s3_dst,
    "s3_ids_differ": s3_src_id is not None and s3_dst_id is not None and s3_src_id != s3_dst_id,
    "s3_ids": [s3_src_id, s3_dst_id],
}
json.dump(facts, open(os.path.join(top, "facts.json"), "w"), indent=1)
PY
  rmdir "$CGSH" "$CG1" "$CG2" "$CG3" 2>/dev/null || true
  # The exit trap unmounts the scene; judged inputs stay in OUT either way.
  for f in "$top"/*.wl "$top"/facts.json; do
    [ -e "$f" ] || continue
    cp -- "$f" "$OUT/$cell.${f##*/}" || { result "$cell" 0 'evidence copy failed' failed; return 1; }
  done
  detail=$(python3 -I "$ORACLE" one-file-identity "$top" 2>&1) \
    || { result "$cell" 0 "$detail" failed; return 1; }
  echo "one-file-identity took $((SECONDS-started))s wall" >&2
  result "$cell" 1 "$detail"
}
# P11SCOPE_QUALIFY_VERBOSE=1 runs this capture with -v, so system.stderr
# names why a learned provider file was not examined.
system_cell() {
  gated system system "$GATED" profile --system ${P11SCOPE_QUALIFY_VERBOSE:+-v} --module "$MODULE" --duration 25 -o "$OUT/system.json"
}
# One metrics short-lived twin: a --system metrics capture beside N
# short-lived gated runs over a private provider copy, then the typed
# disclosure judge. Args: base priv iters gap dur prearm(0|1).
# Sets TWIN_DETAIL; returns 0 when the twin passes.
metrics_shortlived_twin() {
  local base=$1 priv=$2 iters=$3 gap=$4 dur=$5 prearm=$6
  local output; output=$(product_output "$base.json")
  rm -f -- "$output" "$base.stdout" "$base.stderr" "$base.wl".*
  TWIN_DETAIL='harness error'
  local -a args=(profile --system --mode metrics)
  if [ "$prearm" = 1 ]; then args+=(--prearm-module "$priv"); fi
  args+=(--duration "$dur" -o "$output")
  "$P" "${args[@]}" > "$base.stdout" 2> "$base.stderr" & local pp=$!; register "$pp" || true
  local n=0 ok=0 g
  if waitfor_quiet "$base.stderr" 'p11scope: capturing:' "$pp" "$READY_TICKS"; then
    while [ $n -lt "$iters" ]; do
      n=$((n+1))
      asuser "$GATED" "$priv" 1 0 - > "$base.wl.$n" 2>&1 & g=$!
      if wait "$g"; then ok=$((ok+1)); fi
      sleep "$gap"
    done
  fi
  local observer_rc=125
  if [ -n "${CHILDREN[$pp]:-}" ] && finish_quiet "$pp" "$EXIT_TICKS"; then observer_rc=$LAST_EXIT; fi
  if [ "$ok" != "$iters" ] || [ "$observer_rc" != 0 ]; then
    TWIN_DETAIL="workload ok=$ok/$iters observer_rc=$observer_rc"
    return 1
  fi
  publish_output "$base.json" || { TWIN_DETAIL='output copy failed'; return 1; }
  TWIN_DETAIL=$(python3 -I - "$output" "$base.stdout" "$base.wl" "$priv" "$iters" "$prearm" "$HERE/public-cli-oracle.py" <<'PY'
import glob, json, runpy, sys
report_path, stdout_path, wl_prefix, priv, iters, prearm, oracle_path = sys.argv[1:]
iters = int(iters)
oracle = runpy.run_path(oracle_path)
ROW = oracle["METRICS_SHORT_LIVED_SKIP"]
doc = json.load(open(report_path))
ev = doc["evidence"]
failures = []
def check(cond, msg):
    if not cond:
        failures.append(msg)
check(doc.get("schema") == "p11scope/observed-profile/v3-metrics", "schema")
check(ev.get("completeness") == "PARTIAL", "PARTIAL")
gaps = ev.get("pid_descendant_gaps")
check(type(gaps) is int and gaps >= 1, "gaps>=1")
causes = ev.get("gap_classes", {}).get("observation", {}).get("causes", [])
check("skipped" in causes and "pid_descendant_gaps" in causes, "causes")
rows = [s for s in ev.get("skipped", []) if s == ROW]
check(len(rows) == 1, "one scope row")
stdout_text = open(stdout_path, errors="replace").read()
check(ROW["reason"] in stdout_text, "cli names the row")
if prearm == "1":
    found = [m for m in ev.get("discovery", []) if m.get("path") == priv]
    check(len(found) == 1 and found[0].get("sources") == ["prearm"], "prearm discovery")
    if len(found) == 1:
        def key(dev, ino):
            return (tuple(dev) if isinstance(dev, list) else dev, ino)
        owners = {key(m.get("dev"), m.get("ino")): m.get("path")
                  for m in ev.get("discovery", [])}
        observed = {}
        for row in doc.get("functions", []):
            module = row.get("module")
            if not module:
                continue
            if owners.get(key(module.get("dev"), module.get("ino"))) != priv:
                continue
            for name in row.get("names", []):
                observed[name] = observed.get(name, 0) + row.get("calls", 0)
        observed = {name: count for name, count in observed.items() if count > 0}
        ledger = {}
        complete = 0
        for path in sorted(glob.glob(wl_prefix + ".*")):
            for line in open(path, errors="replace"):
                if line.startswith("LEDGER "):
                    entry = json.loads(line[7:])
                    complete += entry.get("complete") is True
                    for fn in entry.get("functions", []):
                        ledger[fn["name"]] = ledger.get(fn["name"], 0) + fn["successful"]
        check(complete == iters, "ledgers complete")
        expected = dict(ledger)
        for name in ("C_Initialize", "C_GetSlotList", "C_OpenSession", "C_Login",
                     "C_Logout", "C_CloseSession", "C_Finalize", "C_GetFunctionList"):
            expected[name] = expected.get(name, 0) + iters
        check(observed == expected, "exact priv counts")
print(("FAIL " if failures else "PASS ") + ";".join(failures) +
      f" gaps={gaps} rows={len(rows)}")
PY
  ) || { TWIN_DETAIL="judge crashed: $TWIN_DETAIL"; return 1; }
  [ "${TWIN_DETAIL#PASS }" != "$TWIN_DETAIL" ]
}
# Metrics short-lived scope (v0.7.2 disclosure): a private SoftHSM copy
# mapped only by short-lived gated runs. The no-prearm twin must file
# the typed scope row with nonzero gaps (PARTIAL, providers unseen);
# the prearm twin must count every short-lived run exactly at the
# private module while keeping the row, the gaps and PARTIAL.
metrics_shortlived_scope_cell() {
  local cell=metrics-shortlived-scope
  local priv=$OUT/metrics-shortlived-scope-priv.so
  rm -f -- "$priv"
  cp -- "$MODULE" "$priv" || { result "$cell" 0 'private provider copy failed' failed; return 1; }
  chmod 644 "$priv" || { result "$cell" 0 'private provider chmod failed' failed; return 1; }
  local iters=6 gap=2 dur=30
  local a_detail='' b_detail='' a_ok=0 b_ok=0
  if metrics_shortlived_twin "$cell.a" "$priv" "$iters" "$gap" "$dur" 0; then a_ok=1; fi
  a_detail=$TWIN_DETAIL
  if metrics_shortlived_twin "$cell.b" "$priv" "$iters" "$gap" "$dur" 1; then b_ok=1; fi
  b_detail=$TWIN_DETAIL
  if [ "$a_ok" = 1 ] && [ "$b_ok" = 1 ]; then
    result "$cell" 1 "noprearm: [$a_detail]; prearm: [$b_detail]"
  else
    result "$cell" 0 "noprearm: [$a_detail]; prearm: [$b_detail]" failed
  fi
}
summary() {
  python3 -I - "$@" <<'PY' | tee summary.txt
import json,sys
rows=[json.loads(line) for line in open('results.jsonl')]
expected=sys.argv[1:]; ids=[row['cell'] for row in rows]
valid=len(ids)==len(set(ids)) and set(ids)==set(expected)
failed=[r['cell'] for r in rows if not r['pass'] and r['qualification'] not in ('nonqualifying','expected-failure')]
failed+= [r['cell'] for r in rows if r['pass'] and r['qualification']=='expected-failure']
failed+= [r['cell'] for r in rows if r['pass'] and r['qualification']=='failed']
nonqual=[r['cell'] for r in rows if r['qualification']=='nonqualifying']
expectedfails=[r['cell'] for r in rows if r['qualification']=='expected-failure' and not r['pass']]
print('SUMMARY pass=%d fail=%d nonqualifying=%d expected=%d failed=%s terminal_rows_valid=%s' % (sum(r['pass'] for r in rows),len(failed),len(nonqual),len(expectedfails),failed,valid))
sys.exit(1 if failed or not valid else 2 if nonqual or expectedfails else 0)
PY
  return "${PIPESTATUS[0]}"
}

register_owned_descendants() {
  local parent=$1 file list candidate
  alive "$parent" || return 1
  for file in /proc/"$parent"/task/*/children; do
    list=''
    # proc children has no trailing newline; EOF still delivers its PID list.
    { IFS= read -r list < "$file"; } 2>/dev/null || [ -n "$list" ] || continue
    for candidate in $list; do register_owned_child "$candidate" "$parent" || true; done
  done
}
second_sigint() {
  local pp child='' rc=125 custody=0 cleanup_ok=1 pid
  local output; output=$(product_output sigint2.json)
  rm -f sigint2.json second-child.pid
  stamp_leg second-sigint "$output" "$OUT/sigint2.json" sig2.stdout sig2.stderr second-sigint.verdict.json || { result second-sigint 0 'run stamp failed' failed; return 1; }
  : > second-child.pid
  if [ "$CONTROL" = 0 ]; then chown "$RUNUID:$RUNGID" second-child.pid; fi
  chmod 600 second-child.pid
  # shellcheck disable=SC2016
  env --default-signal=INT SUDO_UID="$RUNUID" SUDO_GID="$RUNGID" "$P" run -o "$output" -- sh -c 'echo $$ > "$1"; trap "" INT TERM; exec sleep 60' sh "$OUT/second-child.pid" > sig2.stdout 2> sig2.stderr & pp=$!; register "$pp" || true
  if waitfor sig2.stderr 'p11scope: capturing:' "$pp" "$READY_TICKS" && await_signal_child second-child.pid "$pp"; then
    child=$CUSTODY_CHILD; custody=1
    sleep 1; kill -INT "$pp"; sleep 1; kill -INT "$pp"
    if finish "$pp" "$EXIT_TICKS"; then rc=$LAST_EXIT; else rc=124; fi
  else
    # Failed publication cannot pass, but kernel-authenticated descendants still
    # belong to this invocation and must be collected before their parent exits.
    register_owned_descendants "$pp" || true
  fi
  [ -n "${CHILDREN[$pp]:-}" ] && terminate "$pp"
  for pid in "${!CHILDREN[@]}"; do
    terminate "$pid" || cleanup_ok=0
  done
  publish_output sigint2.json || cleanup_ok=0
  local judged=0 detail
  detail=$(python3 -I "$RECORDS" second-sigint --stamp second-sigint.stamp --run-id "$RUN_ID" --verdict second-sigint.verdict.json --report "$output" --stderr sig2.stderr --rc "$rc" --custody "$custody" --cleanup "$cleanup_ok") && judged=1
  result second-sigint "$judged" "rc=$rc child_custody=$custody child=${child:-unknown} cleanup_complete=$cleanup_ok $(printf '%.300s' "$detail")"
}
fifo_refused() {
  local wl rc=125 judged=0 detail
  rm -f fifo; mkfifo fifo || return 1
  stamp_leg fifo-refused fifo.stdout fifo.stderr fifo-refused.verdict.json || { result fifo-refused 0 'run stamp failed' failed; return 1; }
  asuser "$GATED" "$MODULE" 100000000 1000 - > fifo.wl 2>&1 & wl=$!; register "$wl" || true
  if waitfor fifo.wl '^READY pid=' "$wl" "$READY_TICKS"; then
    # This negative must keep the actual FIFO destination, even in local-output mode.
    timeout 60 "$P" profile --pid "$wl" --duration 2 -o "$OUT/fifo" > fifo.stdout 2> fifo.stderr; rc=$?
  fi
  terminate "$wl"
  detail=$(python3 -I "$RECORDS" fifo-refusal --stamp fifo-refused.stamp --run-id "$RUN_ID" --verdict fifo-refused.verdict.json --stderr fifo.stderr --fifo "$OUT/fifo" --rc "$rc") && judged=1
  result fifo-refused "$judged" "rc=$rc $(printf '%.300s' "$detail")"
}
# Event stdout: `--event-log -` streams pure JSONL to stdout (Docker/
# Fluent Bit/Loki with no file mount) while the -o report agrees on
# the counts; a reader that closes early (`head -c`) sheds with
# counters, still commits its report, and exits 1.
inventory_event_stdout() {
  local wl rc1=125 rc2=125 full_out epipe_out judge_rc=1
  full_out=$(product_output event-stdout.json)
  epipe_out=$(product_output event-epipe.json)
  rm -f event-stdout.wl
  # Both report destinations (local and published) start absent, so only
  # this run's reports can be judged.
  stamp_leg inventory-event-stdout "$full_out" "$epipe_out" "$OUT/event-stdout.json" "$OUT/event-epipe.json" event-stdout.jsonl event-stdout.stderr event-epipe.stderr event-epipe.head event-stdout.judge inventory-event-stdout.verdict.json || { result inventory-event-stdout 0 'run stamp failed' failed; return 1; }
  asuser "$GATED" "$MODULE" 100000000 1000 - > event-stdout.wl 2>&1 & wl=$!; register "$wl" || true
  if waitfor event-stdout.wl '^READY pid=' "$wl" "$READY_TICKS"; then
    timeout 120 "$P" inventory --pid "$wl" --duration 6 -o "$full_out" --event-log - --event-interval 2s 2> event-stdout.stderr | cat > event-stdout.jsonl; rc1=${PIPESTATUS[0]}
    timeout 120 "$P" inventory --pid "$wl" --duration 4 -o "$epipe_out" --event-log - 2> event-epipe.stderr | head -c 200 > event-epipe.head; rc2=${PIPESTATUS[0]}
  fi
  terminate "$wl"
  local copied=1
  publish_output event-stdout.json || copied=0
  publish_output event-epipe.json || copied=0
  if [ "$copied" = 1 ]; then
    python3 -I "$RECORDS" event-stdout --stamp inventory-event-stdout.stamp --run-id "$RUN_ID" --verdict inventory-event-stdout.verdict.json --jsonl event-stdout.jsonl --full-report "$full_out" --epipe-report "$epipe_out" --epipe-head event-epipe.head --rc1 "$rc1" --rc2 "$rc2" > event-stdout.judge 2>&1 && judge_rc=0
  else
    echo 'report copy failed' > event-stdout.judge
  fi
  result inventory-event-stdout "$([ "$judge_rc" = 0 ] && echo 1 || echo 0)" "rc1=$rc1 rc2=$rc2 $(tail -n 1 event-stdout.judge 2>/dev/null | head -c 300)"
}
# Open a cell's workload gates only once the observer is ready and every
# named workload still runs. An inventory observer is ready after its first
# pass published (its endpoints attached): a fixed sleep let a loaded host
# run the whole workload before attach, so no row was ever read. The other
# kinds are ready when capturing starts.
observer_gate() {
  local kind=$1 stderr=$2 pp=$3; shift 3
  local pattern='p11scope: capturing:' pid
  [ "$kind" = inventory ] && pattern='^p11scope: pass 0: '
  waitfor "$stderr" "$pattern" "$pp" "$READY_TICKS" || return 1
  for pid in "$pp" "$@"; do alive "$pid" || return 1; done
}
# Cgroup capture: inside (cgroup-fork, parent+child) and outside (gated) use the
# same owned provider copy; a leak breaks equality. The fork child inherits the
# cgroup after attach and must be counted. The owned cgroup is removed afterwards.
cgroup_capture() {
  local cell=$1 kind=$2
  local ext=json; [ "$kind" = trace ] && ext=txt
  local CG=/sys/fs/cgroup/p11scope-qual-$cell-$$
  local inside_gate=$OUT/$cell-inside.gate outside_gate=$OUT/$cell-outside.gate
  rm -f -- "$inside_gate" "$outside_gate" "$cell.$ext" "$cell-inside.wl" "$cell-outside.wl" "$cell.stderr" "$cell.stdout" "$cell.receipt.json"
  local output; output=$(product_output "$cell.$ext")
  stamp_leg "$cell" "$output" "$OUT/$cell.$ext" "$cell.detail" "$cell.verdict.json" || { result "$cell" 0 'run stamp failed' failed; return 1; }
  local child_owned=''
  local before after gen='' childgen='' readygen='' inside='' outside='' child='' pp='' ready=0 capturing=0 released=0 observer_rc=125 workload_rc=125
  local scope=cgroup wl=''
  before=$(pin) || { result "$cell" 0 'provider pin failed' failed; return 1; }
  if [ -e "$CG" ]; then
    # cgroupfs files report st_size 0 even with content, so test -s is
    # always false here; read the content instead.
    if [ -n "$(cat "$CG/cgroup.procs" 2>/dev/null)" ]; then
      result "$cell" 0 "stale owned cgroup not empty $CG (prior leak, manual cleanup required)" failed; return 1
    fi
    rmdir "$CG" 2>/dev/null || { result "$cell" 0 "stale owned cgroup not removable $CG" failed; return 1; }
  fi
  mkdir -p "$CG" || { result "$cell" 0 "cgroup mkdir failed $CG" failed; return 1; }
  CGROUPS+=("$CG")
  # One token per workload: concurrent C_OpenSession/C_Login on a shared
  # SoftHSM token fails intermittently under the cgroup thundering herd.
  # The inside parent keeps the campaign token; the fork child and the
  # outside workload get their own pre-inited tokens.
  local tokdir=$OUT/$cell-tokens
  mkdir -p "$tokdir/child/tokens" "$tokdir/outside/tokens" || { result "$cell" 0 'cgroup token dir failed' failed; return 1; }
  printf 'directories.tokendir = %s/child/tokens\nobjectstore.backend = file\nlog.level = ERROR\n' "$tokdir" > "$tokdir/child/softhsm2.conf" || { result "$cell" 0 'cgroup token conf failed' failed; return 1; }
  printf 'directories.tokendir = %s/outside/tokens\nobjectstore.backend = file\nlog.level = ERROR\n' "$tokdir" > "$tokdir/outside/softhsm2.conf" || { result "$cell" 0 'cgroup token conf failed' failed; return 1; }
  SOFTHSM2_CONF=$tokdir/child/softhsm2.conf softhsm2-util --init-token --free --label qual --so-pin 5678 --pin 1234 >/dev/null || { result "$cell" 0 'cgroup token init failed' failed; return 1; }
  SOFTHSM2_CONF=$tokdir/outside/softhsm2.conf softhsm2-util --init-token --free --label qual --so-pin 5678 --pin 1234 >/dev/null || { result "$cell" 0 'cgroup token init failed' failed; return 1; }
  chown -R "$RUNUID:$RUNGID" "$tokdir/child/tokens" "$tokdir/outside/tokens" || { result "$cell" 0 'cgroup token chown failed' failed; return 1; }
  chmod 644 "$tokdir/child/softhsm2.conf" "$tokdir/outside/softhsm2.conf" || { result "$cell" 0 'cgroup token conf failed' failed; return 1; }
  # Launched iterations (per inside member, and for the outside
  # workload): the oracle checks each ledger against exactly these.
  local inside_iters=250 outside_iters=500
  P11SCOPE_CGROUP_FORK_CHILD_CONF=$tokdir/child/softhsm2.conf asuser "$CFORK" "$MODULE" "$inside_iters" 200 "$inside_gate" > "$cell-inside.wl" 2>&1 & inside=$!; register "$inside" && gen=${CHILDREN[$inside]}
  asuser_conf "$tokdir/outside/softhsm2.conf" "$GATED" "$MODULE" "$outside_iters" 200 "$outside_gate" > "$cell-outside.wl" 2>&1 & outside=$!; register "$outside" || true
  local inside_ready=0 outside_ready=0 in_cgroup=0
  if waitfor "$cell-inside.wl" "^READY pid=$inside$" "$inside" "$READY_TICKS"; then
    inside_ready=1; readygen=$(generation "$inside")
    if echo "$inside" > "$CG/cgroup.procs" 2>/dev/null && python3 -I "$RECORDS" cgroup-member --procs "$CG/cgroup.procs" --pid "$inside" > /dev/null; then
      in_cgroup=1
    fi
  fi
  if waitfor "$cell-outside.wl" "^READY pid=$outside$" "$outside" "$READY_TICKS"; then
    outside_ready=1
  fi
  if [ "$inside_ready" = 1 ] && [ "$outside_ready" = 1 ] && [ "$in_cgroup" = 1 ]; then
    ready=1
    local args=()
    if [ "$kind" = profile ]; then args=(profile --cgroup "$CG" --duration 12 -o "$output")
    elif [ "$kind" = metrics ]; then args=(profile --mode metrics --cgroup "$CG" --duration 12 -o "$output")
    elif [ "$kind" = trace ]; then args=(trace --cgroup "$CG" --duration 12 -o "$output")
    else args=(inventory --cgroup "$CG" --duration 12 -o "$output"); fi
    "$P" "${args[@]}" > "$cell.stdout" 2> "$cell.stderr" & pp=$!; register "$pp" || true
    local observer_started=0
    if observer_gate "$kind" "$cell.stderr" "$pp" "$inside" "$outside"; then
      observer_started=1; capturing=1
    fi
    if [ "$observer_started" = 1 ]; then
      if touch "$inside_gate" && touch "$outside_gate"; then
        released=1
        if waitfor "$cell-inside.wl" '^LEDGER ' "$inside" "$LEDGER_TICKS" 1 && waitfor "$cell-outside.wl" '^LEDGER ' "$outside" "$LEDGER_TICKS" 1; then
          child=$(grep -m1 '^CHILD pid=' "$cell-inside.wl" 2>/dev/null | sed 's/^CHILD pid=//')
          [[ "$child" =~ ^[1-9][0-9]*$ ]] || child=''
          # The fork child counts only as the kernel-verified live child
          # of the inside parent (never a generic registration).
          if [ -n "$child" ] && register_owned_child "$child" "$inside"; then childgen=${CHILDREN[$child]}; child_owned=$child; fi
          if finish "$pp" "$EXIT_TICKS"; then observer_rc=$LAST_EXIT; else observer_rc=124; fi
        fi
      fi
    fi
  fi
  if [ -n "$pp" ] && [ -n "${CHILDREN[$pp]:-}" ]; then terminate "$pp"; observer_rc=$LAST_EXIT; fi
  if [ -n "$inside" ]; then terminate "$inside"; workload_rc=$LAST_EXIT; wl=$inside; fi
  if [ -n "$outside" ] && [ -n "${CHILDREN[$outside]:-}" ]; then terminate "$outside" || true; fi
  if [ -n "$child" ] && [ -n "${CHILDREN[$child]:-}" ]; then terminate "$child" || true; fi
  after=$(pin) || after='null'
  rmdir "$CG" 2>/dev/null || true
  if [ -e "$CG" ]; then
    local leftover
    leftover=$(cat "$CG/cgroup.procs" 2>/dev/null || true)
    if [ -n "$leftover" ]; then
      # shellcheck disable=SC2086
      kill -KILL $leftover 2>/dev/null || true
      sleep 1
    fi
    rmdir "$CG" 2>/dev/null || true
  fi
  local cg_gone=0; [ ! -e "$CG" ] && cg_gone=1
  if [ "$cg_gone" != 1 ]; then result "$cell" 0 "owned cgroup not removed $CG (force cleanup attempted)" failed; return 1; fi
  if [ "$kind" = inventory ]; then
    publish_output "$cell.$ext" || { result "$cell" 0 'output copy failed' failed; return 1; }
    # stat(1) spells the type "overlayfs" (coreutils S_MAGIC_OVERLAYFS),
    # never the bare "overlay" of /proc/mounts.
    module_fs=$(stat -f -c %T "$MODULE" 2>/dev/null || echo unknown)
    python3 -I "$RECORDS" cgroup-inventory --stamp "$cell.stamp" --run-id "$RUN_ID" --verdict "$cell.verdict.json" --cell "$cell" --report "$output" --inside-wl "$cell-inside.wl" --outside-wl "$cell-outside.wl" --pin "$before" --inside-iters "$inside_iters" --outside-iters "$outside_iters" --module "$MODULE" --module-fs "$module_fs" --inside-pid "$inside" --inside-gen "$gen" --child-pid "${child_owned}" --child-gen "$childgen" --outside-pid "$outside" > "$cell.detail" 2>&1
    rc=$?
    detail=$(cat "$cell.detail" 2>/dev/null || echo "inventory check failed rc=$rc")
    detail="$detail observer_rc=$observer_rc"
    if [ "$rc" = 0 ] && [ "$observer_rc" = 0 ]; then
      result "$cell" 1 "$detail"
    else
      result "$cell" 0 "$detail" failed
    fi
    return 0
  fi
  if ! grep -qa '^LEDGER ' "$cell-outside.wl" 2>/dev/null; then result "$cell" 0 'outside ledger missing (leak test invalid)' failed; return 1; fi
  cp -- "$cell-inside.wl" "$cell.wl"
  receipt || { result "$cell" 0 'receipt publication failed' failed; return 1; }
  publish_output "$cell.$ext" || { result "$cell" 0 'output copy failed' failed; return 1; }
  judge "$cell.$ext" "$cell.wl" "$cell.receipt.json" "$cell"
}
# Exact run: the gated workload prints TARGET/READY/LEDGER to the captured
# stdout (the child inherits the observer's stdout). Judge with the exact
# oracle and require pause confirmed; pass comes from the oracle.
run_exact() {
  local cell=$1 fixture=$2 iters=$3
  rm -f -- "$cell.json" "$cell.wl" "$cell.stderr" "$cell.stdout" "$cell.receipt.json"
  local output; output=$(product_output "$cell.json")
  rm -f -- "$output"
  local before after wl='' pp='' ready=0 capturing=0 released=0 observer_rc=125 workload_rc=125
  # Run-tree (v0.7.0): owned runs capture the command's child
  # processes at cgroup scope.
  local gen='' readygen='' scope=cgroup
  before=$(pin) || { result "$cell" 0 'provider pin failed' failed; return 1; }
  SUDO_UID=$RUNUID SUDO_GID=$RUNGID "$P" run --pause auto -o "$output" -- "$fixture" "$MODULE" "$iters" 0 - > "$cell.stdout" 2> "$cell.stderr" & pp=$!; register "$pp" || true
  if finish "$pp" "$EXIT_TICKS"; then observer_rc=$LAST_EXIT; else observer_rc=124; fi
  workload_rc=$observer_rc
  [ -n "${CHILDREN[$pp]:-}" ] && { terminate "$pp"; observer_rc=$LAST_EXIT; workload_rc=$observer_rc; }
  after=$(pin) || after='null'
  cp -- "$cell.stdout" "$cell.wl" 2>/dev/null || : > "$cell.wl"
  if grep -qa '^READY pid=' "$cell.wl" 2>/dev/null; then ready=1; fi
  if grep -qa 'p11scope: capturing:' "$cell.stderr" 2>/dev/null; then capturing=1; fi
  wl=$(grep -m1 '^READY pid=' "$cell.wl" 2>/dev/null | sed 's/^READY pid=//')
  [[ "$wl" =~ ^[1-9][0-9]*$ ]] || wl=0
  receipt || { result "$cell" 0 'receipt publication failed' failed; return 1; }
  publish_output "$cell.json" || { result "$cell" 0 'output copy failed' failed; return 1; }
  judge "$cell.json" "$cell.wl" "$cell.receipt.json" "$cell"
}
run_prearm() {
  # Owned-run pre-arm exactness (packet 6.13, R2-D1-6): the pause-held
  # twin publishes unobserved_windows [] with exact ledger/trace counts;
  # the passive twin (--pause never) keeps its single pre_attach window.
  # On kernels before 6.8 the overlayfs scan/pre-arm split either
  # absorbs into the kept pre-arm object at absorb time (the same two
  # shapes as above) or joins live across an id change the exactness
  # proof cannot span (W8B-66: both twins disclose exactly
  # [late_discovery, mapped_unattached] instead). The oracle accepts
  # exactly these two disclosures per twin; anything else fails.
  local name policy ledger output rc pp detail
  stamp_leg run-prearm "$(product_output run-prearm-held.txt)" "$(product_output run-prearm-passive.txt)" run-prearm-held.txt run-prearm-passive.txt run-prearm-held.wl run-prearm-passive.wl run-prearm.verdict.json || { result run-prearm 0 'run stamp failed' prearm-exactness; return 1; }
  for name in held passive; do
    policy=auto; [ "$name" = passive ] && policy=never
    ledger=$OUT/run-prearm-$name.wl
    output=$(product_output "run-prearm-$name.txt")
    rm -f -- "run-prearm-$name.txt" "run-prearm-$name.wl" "run-prearm-$name.stderr" "run-prearm-$name.stdout"
    rm -f -- "$output"
    # The owned child runs demoted to SUDO_UID and opens the ledger
    # itself: pre-create it owned (same precedent as second-child.pid).
    : > "$ledger" && chown "$RUNUID:$RUNGID" "$ledger" && chmod 600 "$ledger" || { result run-prearm 0 "$name ledger setup failed" prearm-exactness; return 1; }
    # shellcheck disable=SC2086
    SUDO_UID=$RUNUID SUDO_GID=$RUNGID "$P" run --trace --pause "$policy" --prearm-module "$MODULE" -o "$output" -- "$PREARM_LOADER" "$MODULE" "$ledger" 3 1500 > "run-prearm-$name.stdout" 2> "run-prearm-$name.stderr" & pp=$!; register "$pp" || true
    if finish "$pp" "$EXIT_TICKS"; then rc=$LAST_EXIT; else rc=124; fi
    publish_output "run-prearm-$name.txt" || rc=1
    [ "$rc" = 0 ] || { result run-prearm 0 "$name twin failed rc=$rc" prearm-exactness; return 1; }
  done
  detail=$(python3 -I "$RECORDS" run-prearm --stamp run-prearm.stamp --run-id "$RUN_ID" --verdict run-prearm.verdict.json --held-report "$(product_output run-prearm-held.txt)" --held-ledger run-prearm-held.wl --passive-report "$(product_output run-prearm-passive.txt)" --passive-ledger run-prearm-passive.wl 2>&1) || { result run-prearm 0 "$(printf '%.600s' "$detail")" prearm-exactness; return 1; }
  result run-prearm 1 "$detail" prearm-exactness
}
# The launcher-chain cell (v0.7.0 parent-chain lane): a named parent
# launches the gated SoftHSM workload, and live pid inventory must
# report the chain in JSON, -v text and the concise default. The
# workload holds after its LEDGER, so one pair serves both legs.
parent_chain_cell() {
  local cell=parent-chain
  local gate=$OUT/$cell.gate
  rm -f -- "$gate" "$cell.json" "$cell-v.json" "$cell.wl" "$cell.stderr" "$cell.stdout" "$cell-v.stderr" "$cell-v.stdout"
  local output output_v
  output=$(product_output "$cell.json"); output_v=$(product_output "$cell-v.json")
  stamp_leg "$cell" "$output" "$output_v" "$OUT/$cell.json" "$OUT/$cell-v.json" "$cell.verdict.json" || { result "$cell" 0 'run stamp failed' failed; return 1; }
  local before wl='' pp='' parent='' observer_rc=125
  before=$(pin) || { result "$cell" 0 'provider pin failed' failed; return 1; }
  asuser "$CHAIN_PARENT" "$GATED" "$MODULE" "$ITERS" 200 "$gate" > "$cell.wl" 2>&1 & parent=$!; register "$parent" || { result "$cell" 0 'parent registration failed' failed; return 1; }
  local parent_gen=${CHILDREN[$parent]}
  if ! waitfor "$cell.wl" '^READY pid=' "$parent" "$READY_TICKS"; then result "$cell" 0 'workload never ready' failed; terminate "$parent" || true; return 1; fi
  wl=$(grep -m1 '^READY pid=' "$cell.wl" 2>/dev/null | sed 's/^READY pid=//')
  [[ "$wl" =~ ^[1-9][0-9]*$ ]] || { result "$cell" 0 'unparseable READY pid' failed; terminate "$parent" || true; return 1; }
  register_owned_child "$wl" "$parent" || { result "$cell" 0 'workload is not the named parent child' failed; terminate "$parent" || true; return 1; }
  local wl_gen=${CHILDREN[$wl]}
  "$P" inventory --pid "$wl" --duration 10 -o "$output" > "$cell.stdout" 2> "$cell.stderr" & pp=$!; register "$pp" || true
  sleep 2
  if ! alive "$pp"; then result "$cell" 0 'concise observer exited early' failed; terminate "$parent" || true; terminate "$wl" || true; return 1; fi
  touch "$gate" || { result "$cell" 0 'gate release failed' failed; terminate "$pp" || true; terminate "$parent" || true; terminate "$wl" || true; return 1; }
  if ! waitfor "$cell.wl" '^LEDGER ' "$wl" "$LEDGER_TICKS" 1; then result "$cell" 0 'ledger missing' failed; terminate "$pp" || true; terminate "$parent" || true; terminate "$wl" || true; return 1; fi
  if [ "$(grep -c '^LEDGER ' "$cell.wl")" != 1 ]; then result "$cell" 0 'ledger not exactly once' failed; terminate "$pp" || true; terminate "$parent" || true; terminate "$wl" || true; return 1; fi
  if finish "$pp" "$EXIT_TICKS"; then observer_rc=$LAST_EXIT; else observer_rc=124; fi
  [ "$observer_rc" = 0 ] || { result "$cell" 0 "concise observer rc=$observer_rc" failed; terminate "$parent" || true; terminate "$wl" || true; return 1; }
  publish_output "$cell.json" || { result "$cell" 0 'output copy failed' failed; terminate "$parent" || true; terminate "$wl" || true; return 1; }
  "$P" inventory --pid "$wl" --duration 10 -v -o "$output_v" > "$cell-v.stdout" 2> "$cell-v.stderr" & pp=$!; register "$pp" || true
  sleep 2
  if ! alive "$pp"; then result "$cell" 0 'verbose observer exited early' failed; terminate "$parent" || true; terminate "$wl" || true; return 1; fi
  if finish "$pp" "$EXIT_TICKS"; then observer_rc=$LAST_EXIT; else observer_rc=124; fi
  [ "$observer_rc" = 0 ] || { result "$cell" 0 "verbose observer rc=$observer_rc" failed; terminate "$parent" || true; terminate "$wl" || true; return 1; }
  publish_output "$cell-v.json" || { result "$cell" 0 'output copy failed' failed; terminate "$parent" || true; terminate "$wl" || true; return 1; }
  local detail
  detail=$(python3 -I "$RECORDS" parent-chain --stamp "$cell.stamp" --run-id "$RUN_ID" --verdict "$cell.verdict.json" --report "$output" --concise "$cell.stdout" --verbose "$cell-v.stdout" --workload-pid "$wl" --workload-gen "$wl_gen" --parent-pid "$parent" --parent-gen "$parent_gen" 2>&1) || { result "$cell" 0 "$(printf '%.600s' "$detail")" failed; terminate "$parent" || true; terminate "$wl" || true; return 1; }
  terminate "$parent" || true; terminate "$wl" || true
  result "$cell" 1 "$detail"
}
if [ "$CONTROL" = 1 ]; then
  if [ "$CONTROL_KIND" = signal ]; then second_sigint
  elif [ "$CONTROL_KIND" = fifo ]; then fifo_refused
  elif [ "$CONTROL_KIND" = event ]; then inventory_event_stdout
  elif [ "$CONTROL_CELL" = system ]; then system_cell
  elif [ "$CONTROL_CELL" = mt-system ]; then gated mt-system system "$GATED" profile --system --module "$MODULE" --duration 25 -o "$OUT/mt-system.json"
  else gated "$CONTROL_CELL" pid "$GATED" profile --pid @PID@ --duration 1 -o "$OUT/$CONTROL_CELL.json"; fi
  summary "$CONTROL_CELL"; exit $?
fi
if [ "${P11SCOPE_SOURCE_ONLY:-}" = 1 ]; then return 0 2>/dev/null || exit 0; fi
SRC=$HERE/../tests/fixtures/public-cli
FIX=$OUT/fix; mkdir -p "$FIX"
if [ -n "${P11SCOPE_QUALIFY_GATED_BIN:-}" ] || [ -n "${P11SCOPE_QUALIFY_MT_BIN:-}" ]; then
  [ -x "${P11SCOPE_QUALIFY_GATED_BIN:-}" ] && [ -x "${P11SCOPE_QUALIFY_MT_BIN:-}" ] || exit 65
  cp -- "$P11SCOPE_QUALIFY_GATED_BIN" "$FIX/gated" && cp -- "$P11SCOPE_QUALIFY_MT_BIN" "$FIX/mt" || exit 65
else
  # -I serves the shared pkcs11-types.h the fixtures include.
  gcc -O1 -I "$SRC/.." -o "$FIX/gated" "$SRC/gated.c" -ldl && gcc -O2 -I "$SRC/.." -o "$FIX/mt" "$SRC/mt.c" -ldl -lpthread || exit 65
fi
gcc -std=c11 -O2 -Wall -Wextra -Werror -o "$FIX/prearm-first-use" "$SRC/prearm-first-use.c" -ldl || exit 65
gcc -O1 -I "$SRC/.." -o "$FIX/cgroup-fork" "$SRC/cgroup-fork.c" -ldl || exit 65
if [ -n "${P11SCOPE_QUALIFY_CHAIN_PARENT_BIN:-}" ]; then
  [ -x "$P11SCOPE_QUALIFY_CHAIN_PARENT_BIN" ] || exit 65
  cp -- "$P11SCOPE_QUALIFY_CHAIN_PARENT_BIN" "$FIX/chain-parent" || exit 65
else
  gcc -O1 -o "$FIX/chain-parent" "$SRC/chain-parent.c" || exit 65
fi
gcc -O2 -Wall -Wextra -Werror -I "$SRC/.." -o "$FIX/mt_mixed" "$SRC/mt_mixed.c" -ldl -lpthread || exit 65
# -I serves the shared pkcs11-types.h that the included mt_mixed.c needs.
gcc -O2 -Wall -Wextra -Werror -I "$SRC/.." -o "$FIX/mt_fork" "$SRC/mt_fork.c" -ldl -lpthread || exit 65
gcc -O2 -Wall -Wextra -Werror -I "$SRC/.." -o "$FIX/provider_info" "$SRC/provider_info.c" -ldl || exit 65
GATED=$FIX/gated; MT=$FIX/mt; PREARM_LOADER=$FIX/prearm-first-use; CFORK=$FIX/cgroup-fork
CHAIN_PARENT=$FIX/chain-parent
MTM=$FIX/mt_mixed; MTF=$FIX/mt_fork; PINFO=$FIX/provider_info
chmod 755 "$FIX" "$GATED" "$MT" "$CFORK" "$CHAIN_PARENT" "$MTM" "$MTF" "$PINFO"
export SOFTHSM2_CONF=$OUT/softhsm2.conf
mkdir -p tokens
printf 'directories.tokendir = %s/tokens\nobjectstore.backend = file\nlog.level = ERROR\n' "$OUT" > softhsm2.conf
softhsm2-util --init-token --free --label qual --so-pin 5678 --pin 1234 >/dev/null || exit 65
chown -R "$RUNUID:$RUNGID" tokens; chmod 644 softhsm2.conf
sh -c 'kill -HUP $$' >/dev/null 2>&1; status=$?
[ "$status" = 129 ] || { echo "SIGHUP positive control failed rc=$status" >&2; exit 65; }
env --default-signal=INT sh -c 'kill -INT $$' >/dev/null 2>&1 & wait $!
[ $? = 130 ] || { echo 'SIGINT positive control failed' >&2; exit 65; }
# Counter support is a build property: probe once, before any campaign
# branch (the subset branch can select counter-latency-mt). CONTROL
# modes run no counter cell, so they skip the probe and their fake
# observers. Placed after every function definition it needs.
COUNTER_SUPPORTED=1
if [ "$CONTROL" = 0 ]; then
  if counter_build_supported; then COUNTER_SUPPORTED=1
  elif [ $? = 1 ]; then COUNTER_SUPPORTED=0
  else exit 64
  fi
fi
# Filtered subset (names validated above): run only the requested gated
# cells through the same lifecycles and judge exactly that set.
# scripts/ci/legacy32-shape.sh selects 'profile-pid system'.
if [ -n "${P11SCOPE_PUBLIC_CLI_CELLS:-}" ]; then
  # shellcheck disable=SC2086
  set -- $P11SCOPE_PUBLIC_CLI_CELLS
  for cell in "$@"; do
    case $cell in
      profile-pid) gated profile-pid pid "$GATED" profile --pid @PID@ --duration 12 -o "$OUT/profile-pid.json" ;;
      metrics-pid) gated metrics-pid pid "$GATED" profile --mode metrics --pid @PID@ --duration 12 -o "$OUT/metrics-pid.json" ;;
      trace-pid) gated trace-pid pid "$GATED" trace --pid @PID@ --duration 12 -o "$OUT/trace-pid.txt" ;;
      mt-exact) gated mt-exact pid "$MT" profile --pid @PID@ --duration 25 -o "$OUT/mt-exact.json" ;;
      system) system_cell ;;
      mt-metrics) gated mt-metrics pid "$MTM" profile --mode metrics --pid @PID@ --duration 12 -o "$OUT/mt-metrics.json" ;;
      mt-errors) gated mt-errors pid "$MTM" profile --pid @PID@ --duration 12 -o "$OUT/mt-errors.json" ;;
      mt-shared) gated mt-shared pid "$MTM" profile --pid @PID@ --duration 12 -o "$OUT/mt-shared.json" ;;
      mt-churn) gated mt-churn pid "$MTM" profile --pid @PID@ --duration 12 -o "$OUT/mt-churn.json" ;;
      mt-trace) gated mt-trace pid "$MTM" trace --pid @PID@ --duration 12 -o "$OUT/mt-trace.txt" ;;
      counter-latency-mt) counter_cell counter-latency-mt pid "$MTM" profile --mode metrics --counter-mode latency --pid @PID@ --duration 12 -o "$OUT/counter-latency-mt.json" ;;
      mt-system) gated mt-system system "$MTF" profile --system --module "$MODULE" --duration 25 -o "$OUT/mt-system.json" ;;
      mt-system-metrics) gated mt-system-metrics system "$MTF" profile --mode metrics --system --module "$MODULE" --duration 25 -o "$OUT/mt-system-metrics.json" ;;
      mt-system-trace) gated mt-system-trace system "$MTF" trace --system --module "$MODULE" --duration 25 -o "$OUT/mt-system-trace.txt" ;;
      metrics-shortlived-scope) metrics_shortlived_scope_cell ;;
      counter-prearm-overlay) counter_prearm_overlay_cell ;;
      one-file-stays) one_file_cell stays ;;
      one-file-ended) one_file_cell ended ;;
      one-file-identity) one_file_identity_cell ;;
      inventory-mt-pid) MT_MIXED_HOLD=1 gated inventory-mt-pid pid "$MTM" inventory --pid @PID@ --capture native --duration 120 --event-log "$OUT/inventory-mt-pid.eventlog.jsonl" -o "$OUT/inventory-mt-pid.json" ;;
      inventory-mt-system) MT_MIXED_HOLD=1 gated inventory-mt-system system "$MTF" inventory --system --module "$MODULE" --capture native --duration 120 --event-log "$OUT/inventory-mt-system.eventlog.jsonl" -o "$OUT/inventory-mt-system.json" ;;
      inventory-provider-info-pid) gated inventory-provider-info-pid pid "$PINFO" inventory --pid @PID@ --capture native --provider-info --duration 120 --event-log "$OUT/inventory-provider-info-pid.eventlog.jsonl" -o "$OUT/inventory-provider-info-pid.json" ;;
    esac
  done
  summary "$@"; exit $?
fi
# Ia32-only job (P11SCOPE_PUBLIC_CLI_ONLY_IA32=1): run only the two ia32 cells.
# The ia32 job installs libsofthsm2:i386 (which cannot coexist with amd64 in the
# main job) and must have the prereq; missing prereq here is a harness failure.
if [ "${P11SCOPE_PUBLIC_CLI_ONLY_IA32:-0}" = 1 ]; then
  IA32_MODULE=${IA32_MODULE:-/usr/lib/i386-linux-gnu/softhsm/libsofthsm2.so}
  IA32_OK=0
  if [ -r "$IA32_MODULE" ] && gcc -m32 -O1 -I "$SRC/.." -o "$FIX/gated32" "$SRC/gated.c" -ldl 2>/dev/null; then
    chmod 755 "$FIX/gated32"
    IA32_OK=1
  fi
  if [ "$IA32_OK" = 1 ]; then
    MODULE_BAK=$MODULE; MODULE=$IA32_MODULE
    gated profile-pid-ia32 pid "$FIX/gated32" profile --pid @PID@ --duration 12 -o "$OUT/profile-pid-ia32.json"
    run_exact run-ia32 "$FIX/gated32" 3
    MODULE=$MODULE_BAK
  else
    for cell in profile-pid-ia32 run-ia32; do
      result "$cell" 0 "ia32-only job missing prereq: $IA32_MODULE not readable or -m32 build failed" failed
    done
  fi
  summary profile-pid-ia32 run-ia32; exit $?
fi
"$P" doctor -v > doctor.out 2>&1; rc=$?
result doctor "$([ "$rc" = 0 ] && grep -q 'capture available' doctor.out && grep -qE '^uprobe-multi attach \(own libc\) \.+ ok([ \t].*)?$' doctor.out && grep -qE '^uretprobe vs seccomp \.+ ok([ \t].*)?$' doctor.out && echo 1 || echo 0)" "rc=$rc"
gated profile-pid pid "$GATED" profile --pid @PID@ --duration 12 -o "$OUT/profile-pid.json"
# The semantic assertions reuse the independently captured receipt, with their
# own cell binding; they cannot turn a failed capture into a second PASS.
for cell in names-pid verdict-pid; do
  python3 -I - "$cell" <<'PY' > "$cell.receipt.json"
import json,sys
d=json.load(open('profile-pid.receipt.json')); d['cell']=sys.argv[1]; print(json.dumps(d))
PY
  judge profile-pid.json profile-pid.wl "$cell.receipt.json" "$cell"
done
gated metrics-pid pid "$GATED" profile --mode metrics --pid @PID@ --duration 12 -o "$OUT/metrics-pid.json"
gated trace-pid pid "$GATED" trace --pid @PID@ --duration 12 -o "$OUT/trace-pid.txt"
run_exact run-short "$GATED" 3
run_exact run-cover "$GATED" 2000
run_prearm
parent_chain_cell
gated mt-exact pid "$MT" profile --pid @PID@ --duration 25 -o "$OUT/mt-exact.json"
system_cell
# Multi-threaded same-provider exact cells: N threads in one process (and, for
# mt-system, several processes) hammer the same provider concurrently; every
# count, error and per-CKR total is asserted exactly against the v2 ledger.
gated mt-metrics pid "$MTM" profile --mode metrics --pid @PID@ --duration 12 -o "$OUT/mt-metrics.json"
gated mt-errors pid "$MTM" profile --pid @PID@ --duration 12 -o "$OUT/mt-errors.json"
gated mt-shared pid "$MTM" profile --pid @PID@ --duration 12 -o "$OUT/mt-shared.json"
gated mt-churn pid "$MTM" profile --pid @PID@ --duration 12 -o "$OUT/mt-churn.json"
gated mt-trace pid "$MTM" trace --pid @PID@ --duration 12 -o "$OUT/mt-trace.txt"
counter_cell counter-latency-mt pid "$MTM" profile --mode metrics --counter-mode latency --pid @PID@ --duration 12 -o "$OUT/counter-latency-mt.json"
gated mt-system system "$MTF" profile --system --module "$MODULE" --duration 25 -o "$OUT/mt-system.json"
# The same multi-process workload in metrics mode: its forked children
# exit mid-capture, so a proof-backed zero-mapper retire must stay exact
# there too (retire-window lane, audits F1/G1). The trace twin
# (mt-system-trace) is subset-only: its smoke judge admits the
# ambient descendant-exit shapes but still reports Nonqualifying, so
# smoke never passes (v0.7.3 smoke ambient arm).
gated mt-system-metrics system "$MTF" profile --mode metrics --system --module "$MODULE" --duration 25 -o "$OUT/mt-system-metrics.json"
# Metrics short-lived scope (v0.7.2 disclosure): private provider mapped
# only by short-lived gated runs, without and with --prearm-module.
metrics_shortlived_scope_cell
# Inventory MT-exact cells: the held workload keeps its process alive across
# inventory passes; per-edge usage and the event-log stream are judged exact.
# The observer runs until the harness stops it after the ledger settles
# (sigint_exact shape); --duration is only the backstop behind that stop.
MT_MIXED_HOLD=1 gated inventory-mt-pid pid "$MTM" inventory --pid @PID@ --capture native --duration 120 --event-log "$OUT/inventory-mt-pid.eventlog.jsonl" -o "$OUT/inventory-mt-pid.json"
MT_MIXED_HOLD=1 gated inventory-mt-system system "$MTF" inventory --system --module "$MODULE" --capture native --duration 120 --event-log "$OUT/inventory-mt-system.eventlog.jsonl" -o "$OUT/inventory-mt-system.json"
# Provider-info exact cell: the single-process info workload above runs under
# `inventory --pid --capture native --provider-info`; the oracle asserts the
# C_GetInfo record, token/mechanism row counts and values, and serial/label
# absence exactly against the fixture ledger.
gated inventory-provider-info-pid pid "$PINFO" inventory --pid @PID@ --capture native --provider-info --duration 120 --event-log "$OUT/inventory-provider-info-pid.eventlog.jsonl" -o "$OUT/inventory-provider-info-pid.json"
# SIGINT exact: the workload does exactly K calls, emits LEDGER, then holds.
# SIGINT arrives after the ledger is complete; require exact counts, a proven
# drain and exact observation via the oracle.
sigint_exact() {
  local cell=sigint scope=pid gate=$OUT/sigint.gate
  rm -f -- "$gate" sigint.json sigint.wl sigint.stderr sigint.stdout sigint.receipt.json
  local output; output=$(product_output sigint.json)
  rm -f -- "$output"
  local before after gen='' readygen='' wl='' pp='' ready=0 capturing=0 released=0 observer_rc=125 workload_rc=125
  before=$(pin) || { result "$cell" 0 'provider pin failed' failed; return 1; }
  asuser "$GATED" "$MODULE" "$ITERS" 200 "$gate" > sigint.wl 2>&1 & wl=$!; register "$wl" && gen=${CHILDREN[$wl]}
  if waitfor sigint.wl "^READY pid=$wl$" "$wl" "$READY_TICKS"; then
    ready=1; readygen=$(generation "$wl")
    env --default-signal=INT "$P" profile --pid "$wl" --duration 120 -o "$output" > sigint.stdout 2> sigint.stderr & pp=$!; register "$pp" || true
    if waitfor sigint.stderr 'p11scope: capturing:' "$pp" "$READY_TICKS" && alive "$wl" && alive "$pp"; then
      capturing=1
      if touch "$gate"; then
        released=1
        if waitfor sigint.wl '^LEDGER ' "$wl" "$LEDGER_TICKS" 1; then
          sleep 1; kill -INT "$pp"
          if finish "$pp" "$EXIT_TICKS"; then observer_rc=$LAST_EXIT; else observer_rc=124; fi
        fi
      fi
    fi
  fi
  if [ -n "$pp" ] && [ -n "${CHILDREN[$pp]:-}" ]; then terminate "$pp"; observer_rc=$LAST_EXIT; fi
  terminate "$wl"; workload_rc=$LAST_EXIT
  after=$(pin) || after='null'
  receipt || { result "$cell" 0 'receipt publication failed' failed; return 1; }
  publish_output sigint.json || { result "$cell" 0 'output copy failed' failed; return 1; }
  judge sigint.json sigint.wl sigint.receipt.json sigint
}
sigint_exact
second_sigint
fifo_refused
inventory_event_stdout
# WP-4 breadth: cgroup scopes (S5).
cgroup_capture profile-cgroup profile
cgroup_capture metrics-cgroup metrics
cgroup_capture trace-cgroup trace
cgroup_capture inventory-cgroup inventory
# WP-4 breadth: counter modes and select-endpoint (S6).
counter_cell counter-counts-pid pid "$GATED" profile --mode metrics --counter-mode counts --pid @PID@ --duration 12 -o "$OUT/counter-counts-pid.json"
counter_cell counter-timestamps-pid pid "$GATED" profile --mode metrics --counter-mode timestamps --pid @PID@ --duration 12 -o "$OUT/counter-timestamps-pid.json"
counter_cell counter-latency-pid pid "$GATED" profile --mode metrics --counter-mode latency --pid @PID@ --duration 12 -o "$OUT/counter-latency-pid.json"
counter_prearm_overlay_cell
one_file_cell stays
one_file_cell ended
one_file_identity_cell
counter_cell counter-counts-system system "$GATED" profile --mode metrics --counter-mode counts --system --module "$MODULE" --duration 25 -o "$OUT/counter-counts-system.json"
counter_cell counter-timestamps-system system "$GATED" profile --mode metrics --counter-mode timestamps --system --module "$MODULE" --duration 25 -o "$OUT/counter-timestamps-system.json"
counter_cell counter-latency-system system "$GATED" profile --mode metrics --counter-mode latency --system --module "$MODULE" --duration 25 -o "$OUT/counter-latency-system.json"
counter_cell select-endpoint-pid pid "$GATED" profile --mode metrics --counter-mode counts --select-endpoint C_Digest --module "$MODULE" --pid @PID@ --duration 12 -o "$OUT/select-endpoint-pid.json"
counter_cell select-endpoint-system system "$GATED" profile --mode metrics --counter-mode counts --select-endpoint C_Digest --module "$MODULE" --system --duration 25 -o "$OUT/select-endpoint-system.json"
# WP-4 breadth: ia32 through the public command (S12). IA32_MODULE allows an
# unpacked i386 copy (apt i386 cannot coexist with amd64 in the main job); the
# ia32-only job (P11SCOPE_PUBLIC_CLI_ONLY_IA32=1 above) installs via apt.
IA32_MODULE=${IA32_MODULE:-/usr/lib/i386-linux-gnu/softhsm/libsofthsm2.so}
IA32_OK=0
if [ -r "$IA32_MODULE" ] && gcc -m32 -O1 -I "$SRC/.." -o "$FIX/gated32" "$SRC/gated.c" -ldl 2>/dev/null; then
  chmod 755 "$FIX/gated32"
  IA32_OK=1
fi
if [ "$IA32_OK" = 1 ]; then
  MODULE_BAK=$MODULE; MODULE=$IA32_MODULE
  gated profile-pid-ia32 pid "$FIX/gated32" profile --pid @PID@ --duration 12 -o "$OUT/profile-pid-ia32.json"
  # run-ia32 uses the 32-bit fixture and provider; run_exact reads $MODULE.
  run_exact run-ia32 "$FIX/gated32" 3
  MODULE=$MODULE_BAK
else
  for cell in profile-pid-ia32 run-ia32; do
    result "$cell" 0 "$REASON_IA32: $IA32_MODULE not readable or -m32 build failed; CI: ia32-only job with dpkg --add-architecture i386 && apt-get update && apt-get install -y libsofthsm2:i386 gcc-multilib libc6-dev-i386" expected-failure
  done
fi
# WP-4 breadth: startup latency as its own cell (S15). Bound is a harness
# parameter, not a user promise; record the three measured values.
# Default 45s: 7.2 guests measured 22213/23471/24553 ms (max 24.6s); 30s gives
# only 18% margin ((30-24.6)/30) and flakes on 7.3.1/busy runners. 45s gives
# 45% margin with 20s headroom, still far below the 180s capture ticks so hangs
# are caught. Override per environment with P11SCOPE_STARTUP_BOUND_S.
startup_cell() {
  local cell=startup-to-capturing bound_s=${P11SCOPE_STARTUP_BOUND_S:-${STARTUP_BOUND_S:-45}}
  local gate=$OUT/startup.gate
  rm -f -- "$gate" startup-to-capturing.json startup.wl startup.stderr startup.stdout
  local -a samples=()
  local trial_ok=1
  for _ in 1 2 3; do
    rm -f -- "$gate" startup.wl startup.stderr startup.stdout
    local wl pp start_ns end_ns delta_ms
    asuser "$GATED" "$MODULE" 500 200 "$gate" > startup.wl 2>&1 & wl=$!; register "$wl" || true
    if ! waitfor startup.wl "^READY pid=$wl$" "$wl" "$READY_TICKS"; then trial_ok=0; terminate "$wl" || true; break; fi
    start_ns=$(date +%s%N)
    "$P" profile --pid "$wl" --duration 2 -o "$OUT/startup-to-capturing.json" > startup.stdout 2> startup.stderr & pp=$!; register "$pp" || true
    if waitfor startup.stderr 'p11scope: capturing:' "$pp" "$READY_TICKS" && alive "$wl" && alive "$pp"; then
      end_ns=$(date +%s%N)
      delta_ms=$(( (end_ns - start_ns) / 1000000 ))
      samples+=("$delta_ms")
      touch "$gate" || true
      if finish "$pp" "$EXIT_TICKS"; then :; else trial_ok=0; fi
    else
      trial_ok=0
    fi
    [ -n "${CHILDREN[$pp]:-}" ] && terminate "$pp" || true
    terminate "$wl" || true
  done
  local detail="startup_ms=${samples[*]:-none} bound_s=$bound_s trials=${#samples[@]}"
  if [ "$trial_ok" != 1 ] || [ "${#samples[@]}" != 3 ]; then result "$cell" 0 "$detail" failed; return 1; fi
  local bound_ms=$(( bound_s * 1000 ))
  for ms in "${samples[@]}"; do
    if [ "$ms" -gt "$bound_ms" ]; then result "$cell" 0 "$detail over_bound_ms=$ms" failed; return 1; fi
  done
  result "$cell" 1 "$detail"
}
startup_cell
summary doctor profile-pid names-pid verdict-pid metrics-pid trace-pid run-short run-cover run-prearm parent-chain mt-exact system mt-metrics mt-errors mt-shared mt-churn mt-trace counter-latency-mt mt-system mt-system-metrics metrics-shortlived-scope inventory-mt-pid inventory-mt-system inventory-provider-info-pid sigint second-sigint fifo-refused inventory-event-stdout profile-cgroup metrics-cgroup trace-cgroup inventory-cgroup counter-counts-pid counter-timestamps-pid counter-latency-pid counter-prearm-overlay one-file-stays one-file-ended one-file-identity counter-counts-system counter-timestamps-system counter-latency-system select-endpoint-pid select-endpoint-system profile-pid-ia32 run-ia32 startup-to-capturing
exit $?
