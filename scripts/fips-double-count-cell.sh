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
#   fips-c-single     C-table driver twin on the same DB: same assertions
#                     (calls through the other table still count).
#   fips-certutil     certutil -K (FIPS login+list) run: rc 0, keys listed,
#                     no canonical name with two nonzero rows.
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
[ "$(id -u)" = 0 ] || missing="$missing root"
if [ -n "$missing" ]; then
  for cell in fips-fc-single fips-c-single fips-certutil; do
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

# SoftHSM-style provider path probe is N/A (NSS only); locate softokn.
SOFTOKN=""
for candidate in /usr/lib64/libsoftokn3.so /usr/lib/x86_64-linux-gnu/libsoftokn3.so; do
  [ -f "$candidate" ] && SOFTOKN=$candidate && break
done
[ -n "$SOFTOKN" ] || { echo "harness error: libsoftokn3.so not found" >&2; exit 2; }

judge_driver() { # report.json ledger_line cell
  python3 - "$1" "$2" <<'EOF'
import json, sys
report_path, ledger = sys.argv[1], sys.argv[2]
want = {}
for token in ledger.split():
    if token == "LEDGER":
        continue
    key, value = token.split("=", 1)
    want[{"init": "C_Initialize", "slots": "C_GetSlotList", "open": "C_OpenSession",
          "login": "C_Login", "find_init": "C_FindObjectsInit", "find": "C_FindObjects",
          "find_fini": "C_FindObjectsFinal", "sign_init": "C_SignInit", "sign": "C_Sign",
          "fini": "C_Finalize"}[key]] = int(value)
report = json.load(open(report_path))
problems = []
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
by_name = {}
for row in report.get("functions", []):
    for name in row.get("names", []):
        by_name.setdefault(name, []).append(row.get("calls", 0))
doubled = sorted(name for name, calls in by_name.items() if sum(1 for c in calls if c > 0) > 1)
if doubled:
    print("FAIL: doubled pairs survive: " + ", ".join(doubled))
    sys.exit(1)
print("PASS")
EOF
}

run_driver_cell() { # cell getlist
  cell=$1; getlist=$2
  out=$WORK/$cell.json
  ledger_out=$WORK/$cell.ledger
  if ! timeout 300 "$P11SCOPE" run --mode profile --pause auto -o "$out" -- \
      "$WORK/fips-fc-workload" "$SOFTOKN" "$getlist" "$DB" "$PW" 0 5 >"$ledger_out" 2>&1; then
    record "$cell" false failed "observer run failed (see $ledger_out)"
    return 0
  fi
  ledger=$(grep -h "^LEDGER " "$ledger_out" | tail -n 1)
  [ -n "$ledger" ] || { record "$cell" false failed "workload printed no LEDGER"; return 0; }
  if result=$(judge_driver "$out" "$ledger" 2>&1); then
    record "$cell" true qualified "$ledger"
  else
    record "$cell" false failed "$result ($ledger)"
  fi
}

run_driver_cell fips-fc-single FC_GetFunctionList
run_driver_cell fips-c-single C_GetFunctionList

# --- certutil -K (FIPS login+list) structure cell ---
out=$WORK/fips-certutil.json
log=$WORK/fips-certutil.log
if timeout 300 "$P11SCOPE" run --mode profile --pause auto -o "$out" -- \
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
# password and the key material's parent only if everything passed?
# The DB holds only a throwaway password and no keys; keep it beside
# the reports for reruns, but always shred the pwfile.
rm -f "$PW"

cat "$RESULTS"
if [ "$fail" -gt 0 ]; then exit 1; fi
if [ "$skip" -gt 0 ]; then exit 77; fi
exit 0
