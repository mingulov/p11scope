#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# fips-double-count-cell.sh P11SCOPE OUTDIR: NSS FIPS single-count cell.
#
# Lane v081-fips-double-count acceptance, run by the controller on Fedora
# after READY (root, BTF, nss-tools). In NSS FIPS mode every application
# call through the FC_* table internally calls the C_* implementation,
# and p11scope hooks both addresses: before the fix each call counted
# twice under one canonical name (r25: C_Sign 10+10 for 5 signs). After
# the fix each application call counts once, at the outermost entry.
#
# Cells (results.jsonl rows {cell,pass,qualification,detail}):
#   fips-fc-single    FC-table driver run: both tables discovered, every
#                     LEDGER name totals exactly its scripted count, at
#                     most one nonzero row per name, COMPLETE.
#   fips-c-single     C-table driver twin on the same DB: NSS FIPS
#                     rejects CKU_USER login via the C table (rv 259),
#                     so the workload runs TOLERATE=1 and the judge
#                     expects the aborted shape (no find/sign keys)
#                     with exactly that login error; the same
#                     exactness assertions apply to the attempted calls.
#   fips-internal-split
#                     FC-table driver rerun with --count-internal-calls:
#                     LEDGER totals unchanged (the option never enters
#                     them), every row carries internal_calls,
#                     layer_totals.internal.calls equals the rows' sum,
#                     and the total is nonzero (nesting provable).
#   fips-certutil     certutil -K (FIPS login+list) run over a DB with
#                     one generated key: rc 0, keys listed, no
#                     (provider, name) group with two nonzero rows.
# Every observed run passes --manifest for a p11scope-discover
# manifest of libsoftokn3 (generated here): without attested
# semantics the names stay unconfirmed and the report is PARTIAL,
# which the COMPLETE assertions below would fail.
# A cell whose prerequisites are missing is recorded nonqualifying with
# detail "SKIP (77): ..." and never passes. Exit: 0 every cell qualified;
# 1 a cell failed; 2 harness error; 77 a cell skipped and none failed.
#
# Owned state: OUTDIR/work holds the NSS FIPS DB (throwaway password in
# a 600 pwfile, deleted with the dir), the built workload and the
# reports. Nothing is written outside OUTDIR. Passwords never echo.
set -eu
umask 022

P11SCOPE=${1:?usage: $0 P11SCOPE OUTDIR}
OUTDIR=${2:?usage: $0 P11SCOPE OUTDIR}
WORK=$OUTDIR/work
RESULTS=$OUTDIR/results.jsonl
mkdir -p "$WORK"
: >"$RESULTS"

pass=0; fail=0; skip=0
record() { # cell pass qualification detail
  printf '{"cell": "%s", "pass": %s, "qualification": "%s", "detail": "%s"}\n' \
    "$1" "$2" "$3" "$4" >>"$RESULTS"
  case "$3" in qualified) pass=$((pass + 1)) ;; expected-failure) pass=$((pass + 1)) ;;
  failed) fail=$((fail + 1)) ;; *) skip=$((skip + 1)) ;; esac
}

# --- Prerequisites (one SKIP row per cell when any is missing) ---
missing=""
for tool in certutil modutil cc python3; do
  command -v "$tool" >/dev/null 2>&1 || missing="$missing $tool"
done
[ -x "$P11SCOPE" ] || missing="$missing observer-binary"
DISCOVER="$(dirname "$P11SCOPE")/p11scope-discover"
[ -x "$DISCOVER" ] || missing="$missing discover-helper"
[ "$(id -u)" = 0 ] || missing="$missing root"
if [ -n "$missing" ]; then
  for cell in fips-fc-single fips-c-single fips-internal-split fips-certutil; do
    record "$cell" false nonqualifying "SKIP (77): missing:$missing"
  done
  echo "SKIP (77): missing:$missing"
  exit 77
fi

# --- Workload build ---
cc -std=c11 -Wall -Wextra -O2 -o "$WORK/fips-fc-workload" tests/fixtures/fips-fc-workload.c
[ -x "$WORK/fips-fc-workload" ] || { echo "harness error: workload build failed" >&2; exit 2; }

# --- FIPS DB (throwaway password, pwfile-only, 600) ---
DB=$WORK/fipsdb
PW=$WORK/fips.pw
mkdir -p "$DB"
printf 'fips-cell-%s\n' "$$" >"$PW"
chmod 600 "$PW"
certutil -N -d "sql:$DB" -f "$PW" >/dev/null 2>&1 \
  || { echo "harness error: certutil -N failed" >&2; exit 2; }
modutil -fips true -dbdir "sql:$DB" >/dev/null 2>&1 \
  || { echo "harness error: modutil -fips failed" >&2; exit 2; }
modutil -list -dbdir "sql:$DB" 2>/dev/null | grep -qi "fips" \
  || { echo "harness error: FIPS module not listed" >&2; exit 2; }

# M1: `p11scope run` de-privileges the child to the invoking user
# (proven live: `sudo -n p11scope run -- id -u` prints the caller,
# not 0), so the root-made task dir (DB, pwfile, workload) must
# belong to that user before any observed run. Without SUDO_USER
# the child stays root and nothing needs handing over.
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
  chown -R -- "$SUDO_USER" "$WORK" \
    || { echo "harness error: cannot hand $WORK to $SUDO_USER" >&2; exit 2; }
fi

# SoftHSM-style provider path probe is N/A (NSS only); locate softokn.
SOFTOKN=""
for candidate in /usr/lib64/libsoftokn3.so /usr/lib/x86_64-linux-gnu/libsoftokn3.so; do
  [ -f "$candidate" ] && SOFTOKN=$candidate && break
done
[ -n "$SOFTOKN" ] || { echo "harness error: libsoftokn3.so not found" >&2; exit 2; }

# M2: manifest the provider, so attested semantics confirm the names
# (without it the report is PARTIAL and the COMPLETE assertions fail).
# The helper executes provider code in its own process; run it as the
# invoking user when one is known, else as this root.
MANIFEST=$WORK/softokn-manifest.json
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
  sudo -n -u "$SUDO_USER" "$DISCOVER" --module "$SOFTOKN" -o "$MANIFEST" >/dev/null 2>&1 \
    || { echo "harness error: p11scope-discover failed" >&2; exit 2; }
else
  "$DISCOVER" --module "$SOFTOKN" -o "$MANIFEST" >/dev/null 2>&1 \
    || { echo "harness error: p11scope-discover failed" >&2; exit 2; }
fi

judge_driver() { # report.json ledger_line tolerate
  python3 - "$1" "$2" "$3" <<'EOF'
import json, sys
report_path, ledger, tolerate = sys.argv[1], sys.argv[2], sys.argv[3] == "1"
names = {"init": "C_Initialize", "slots": "C_GetSlotList", "open": "C_OpenSession",
         "login": "C_Login", "find_init": "C_FindObjectsInit", "find": "C_FindObjects",
         "find_fini": "C_FindObjectsFinal", "sign_init": "C_SignInit", "sign": "C_Sign",
         "fini": "C_Finalize", "getinterfacelist": "C_GetInterfaceList",
         "getinterface": "C_GetInterface"}
want = {}
for token in ledger.split():
    if token == "LEDGER":
        continue
    key, value = token.split("=", 1)
    want[names[key]] = int(value)
report = json.load(open(report_path))
problems = []
if tolerate:
    aborted = [name for name in
               ("C_FindObjectsInit", "C_FindObjects", "C_FindObjectsFinal",
                "C_SignInit", "C_Sign") if want.get(name, 0) > 0]
    if aborted:
        problems.append("tolerated batch unexpectedly continued: %s" % ", ".join(aborted))
if report.get("evidence", {}).get("completeness") != "COMPLETE":
    problems.append("completeness is %r, want COMPLETE" % (report.get("evidence", {}).get("completeness"),))
by_name = {}
for row in report.get("functions", []):
    for name in row.get("names", []):
        by_name.setdefault(name, []).append(row)
both_seen = False
for name, expected in sorted(want.items()):
    rows = by_name.get(name, [])
    if expected == 0:
        continue
    total = sum(row.get("calls", 0) for row in rows)
    nonzero = [row for row in rows if row.get("calls", 0) > 0]
    if len({row.get("target", {}).get("file_offset") for row in rows}) > 1:
        both_seen = True
    if total != expected:
        problems.append("%s totals %d, LEDGER says %d" % (name, total, expected))
    if len(nonzero) > 1:
        problems.append("%s has %d nonzero rows (doubled pair survives)" % (name, len(nonzero)))
if tolerate:
    login_rows = by_name.get("C_Login", [])
    login_errors = sum(row.get("errors", 0) for row in login_rows)
    login_rvs = {rv for row in login_rows for rv in row.get("rv_names", {}).values()}
    if login_errors != 1:
        problems.append("tolerated C_Login shows %d errors, want exactly 1" % login_errors)
    if "CKR_USER_TYPE_INVALID" not in login_rvs:
        problems.append("tolerated C_Login lacks the CKR_USER_TYPE_INVALID return")
if not both_seen:
    problems.append("no LEDGER name shows two probed offsets: nesting was not provable")
if problems:
    print("FAIL: " + "; ".join(problems))
    sys.exit(1)
print("PASS")
EOF
}

judge_certutil() { # report.json
  python3 - "$1" <<'EOF'
import json, sys
report = json.load(open(sys.argv[1]))
groups = {}
for row in report.get("functions", []):
    module = json.dumps(row.get("module"), sort_keys=True)
    for name in row.get("names", []):
        groups.setdefault((module, name), []).append(row.get("calls", 0))
doubled = sorted("%s@%s" % (name, module) for (module, name), calls in groups.items()
                 if sum(1 for c in calls if c > 0) > 1)
if doubled:
    print("FAIL: doubled pairs survive: " + ", ".join(doubled))
    sys.exit(1)
print("PASS")
EOF
}

judge_internal() { # report.json
  python3 - "$1" <<'EOF'
import json, sys
report = json.load(open(sys.argv[1]))
problems = []
rows = report.get("functions", [])
missing = [i for i, row in enumerate(rows) if "internal_calls" not in row]
if missing:
    problems.append("%d/%d rows lack internal_calls" % (len(missing), len(rows)))
total = sum(row.get("internal_calls", 0) for row in rows)
layer = report.get("layer_totals", {}).get("internal", {}).get("calls")
if layer is None:
    problems.append("layer_totals.internal.calls missing")
elif layer != total:
    problems.append("layer_totals.internal.calls=%d, rows sum to %d" % (layer, total))
if total == 0:
    problems.append("no internal calls observed: nesting not provable")
if problems:
    print("FAIL: " + "; ".join(problems))
    sys.exit(1)
print("PASS (internal=%d)" % (total,))
EOF
}

run_failed_detail() { # ledger_out: p11scope passes the child status
  # through, so a nonzero run is the child's failure when the
  # workload says so and the observer's otherwise.
  if grep -q "^workload: " "$1" 2>/dev/null; then
    printf 'child failed (see %s)' "$1"
  else
    printf 'observer run failed (see %s)' "$1"
  fi
}

run_driver_cell() { # cell getlist tolerate [extra-observer-arg...]
  cell=$1; getlist=$2; tolerate=$3; shift 3
  out=$WORK/$cell.json
  ledger_out=$WORK/$cell.ledger
  if ! timeout 300 "$P11SCOPE" run --mode profile --pause auto --manifest "$MANIFEST" "$@" \
      -o "$out" -- \
      "$WORK/fips-fc-workload" "$SOFTOKN" "$getlist" "$DB" "$PW" 0 5 "$tolerate" \
      >"$ledger_out" 2>&1; then
    record "$cell" false failed "$(run_failed_detail "$ledger_out")"
    return 0
  fi
  ledger=$(grep -h "^LEDGER " "$ledger_out" | tail -n 1)
  [ -n "$ledger" ] || { record "$cell" false failed "workload printed no LEDGER"; return 0; }
  if result=$(judge_driver "$out" "$ledger" "$tolerate" 2>&1); then
    record "$cell" true qualified "$ledger"
  else
    record "$cell" false failed "$result ($ledger)"
  fi
}

run_driver_cell fips-fc-single FC_GetFunctionList 0
run_driver_cell fips-c-single C_GetFunctionList 1

# --- --count-internal-calls split cell: totals unchanged, split consistent ---
out=$WORK/fips-internal-split.json
ledger_out=$WORK/fips-internal-split.ledger
if ! timeout 300 "$P11SCOPE" run --mode profile --pause auto --manifest "$MANIFEST" \
    --count-internal-calls \
    -o "$out" -- "$WORK/fips-fc-workload" "$SOFTOKN" FC_GetFunctionList "$DB" "$PW" 0 5 0 \
    >"$ledger_out" 2>&1; then
  record fips-internal-split false failed "$(run_failed_detail "$ledger_out")"
else
  ledger=$(grep -h "^LEDGER " "$ledger_out" | tail -n 1)
  if [ -z "$ledger" ]; then
    record fips-internal-split false failed "workload printed no LEDGER"
  elif result=$(judge_driver "$out" "$ledger" 0 2>&1); then
    if split=$(judge_internal "$out" 2>&1); then
      record fips-internal-split true qualified "$ledger ($split)"
    else
      record fips-internal-split false failed "$split ($ledger)"
    fi
  else
    record fips-internal-split false failed "$result ($ledger)"
  fi
fi

# --- M4a: the certutil cell needs a key to list (`certutil -K`
# exits 255 on an empty DB). Generate after the driver cells so
# their find counts see the DB exactly as scripted, re-hand the DB
# to the invoking user (M1: root-made files are unreadable to the
# de-privileged child), then prove the listing works unobserved
# under the child identity. A dry failure here is harness/M1; the
# observed run below can then only fail on the observer or judges.
NOISE=$WORK/certutil-noise
head -c 256 /dev/urandom >"$NOISE" 2>/dev/null \
  || { echo "harness error: cannot collect keygen noise" >&2; exit 2; }
certutil -S -x -n fips-cell-key -s "CN=fips-cell-key" -t "u,u,u" \
  -k rsa -g 2048 -v 12 -d "sql:$DB" -f "$PW" -z "$NOISE" >/dev/null 2>&1 \
  || { echo "harness error: certutil keygen failed" >&2; exit 2; }
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
  chown -R -- "$SUDO_USER" "$DB" \
    || { echo "harness error: cannot hand $DB to $SUDO_USER" >&2; exit 2; }
  dry=$(sudo -n -u "$SUDO_USER" certutil -K -d "sql:$DB" -f "$PW" 2>/dev/null) \
    || { echo "harness error: key listing fails for $SUDO_USER" >&2; exit 2; }
else
  dry=$(certutil -K -d "sql:$DB" -f "$PW" 2>/dev/null) \
    || { echo "harness error: generated key not listed" >&2; exit 2; }
fi
[ -n "$dry" ] || { echo "harness error: empty key listing" >&2; exit 2; }

# --- certutil -K (FIPS login+list) structure cell ---
out=$WORK/fips-certutil.json
log=$WORK/fips-certutil.log
if timeout 300 "$P11SCOPE" run --mode profile --pause auto --manifest "$MANIFEST" \
    -o "$out" -- \
    certutil -K -d "sql:$DB" -f "$PW" >"$log" 2>&1; then
  if grep -q . "$log" 2>/dev/null && result=$(judge_certutil "$out" 2>&1); then
    record fips-certutil true qualified "rc 0, keys listed, $result"
  else
    record fips-certutil false failed "${result:-empty key listing}"
  fi
else
  record fips-certutil false failed "certutil -K failed"
fi

# --- Cleanup: the task dir (DB, pwfile, reports stay? No: reports are
# the evidence) --- keep OUTDIR (results.jsonl + reports), drop the
# password and the keygen noise; keep the DB (throwaway password,
# one cell key) beside the reports for reruns.
rm -f "$PW" "$NOISE"

cat "$RESULTS"
if [ "$fail" -gt 0 ]; then exit 1; fi
if [ "$skip" -gt 0 ]; then exit 77; fi
exit 0
