#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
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
#                     most one nonzero row per name, PARTIAL with exactly the typed NSS gaps.
#   fips-c-single     C-table driver twin on the same DB: NSS FIPS
#                     rejects CKU_USER login via the C table (rv 259),
#                     so the workload runs TOLERATE=1 and the judge
#                     expects the aborted shape (no find/sign keys)
#                     with exactly that login error; the same
#                     exactness assertions apply to the attempted calls.
#   fips-internal-split
#                     FC-table driver rerun with --count-internal-calls:
#                     the report passes the typed capture-evidence
#                     boundary, LEDGER totals unchanged (the option never
#                     enters them), every row carries internal_calls,
#                     layer_totals.internal.calls equals the rows' sum,
#                     and the total is nonzero (nesting provable).
#   fips-certutil     certutil -K (FIPS login+list) run over a DB with
#                     one generated key: rc 0, fixture key listed, a positive external
#                     C_FindObjects on the pinned module, and no
#                     (provider, name) group with two nonzero rows.
# Every observed run passes --manifest for a manifest of libsoftokn3
# (generated here with the manifest script). NSS softokn still reads
# PARTIAL (3 undecoded vendor interfaces; the manifest lists the C
# tables, the scan also finds the FC tables): the driver cells pin that
# exact typed gap shape (scripts/ci/fips_internal_checks.py
# --completeness), so any other gap cause or unobserved window fails.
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
  python3 -I -c 'import json,sys
cell, passed, qualification, detail = sys.argv[1:]
print(json.dumps({"cell": cell, "pass": {"true": True, "false": False}[passed],
                  "qualification": qualification, "detail": detail}))' "$@" >>"$RESULTS"
  case "$3" in qualified) pass=$((pass + 1)) ;; expected-failure) pass=$((pass + 1)) ;;
  failed) fail=$((fail + 1)) ;; *) skip=$((skip + 1)) ;; esac
}

# --- Prerequisites (one SKIP row per cell when any is missing) ---
missing=""
for tool in certutil modutil cc python3; do
  command -v "$tool" >/dev/null 2>&1 || missing="$missing $tool"
done
[ -x "$P11SCOPE" ] || missing="$missing observer-binary"
HERE_FIPS=$(cd "$(dirname "$0")" && pwd) || exit 2
MANIFEST_SCRIPT=${P11SCOPE_MANIFEST_SCRIPT:-$HERE_FIPS/p11scope-manifest.py}
[ -f "$MANIFEST_SCRIPT" ] || missing="$missing manifest-script"
[ "$(id -u)" = 0 ] || missing="$missing root"
if [ -n "$missing" ]; then
  for cell in fips-fc-single fips-c-single fips-internal-split fips-certutil; do
    if command -v python3 >/dev/null 2>&1; then
      record "$cell" false nonqualifying "SKIP (77): missing:$missing"
    else
      # No JSON encoder is available. Only fixed literal fields go here.
      printf '{"cell":"%s","pass":false,"qualification":"nonqualifying","detail":"SKIP (77): missing python3"}\n' "$cell" >>"$RESULTS"
    fi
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
# The script only reads the provider file; run it as the invoking user
# when one is known, else as this root, so the manifest is owned right.
MANIFEST=$WORK/softokn-manifest.json
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
  sudo -n -u "$SUDO_USER" python3 -I -S "$MANIFEST_SCRIPT" "$SOFTOKN" -o "$MANIFEST" >/dev/null 2>&1 \
    || { echo "harness error: manifest script failed" >&2; exit 2; }
else
  python3 -I -S "$MANIFEST_SCRIPT" "$SOFTOKN" -o "$MANIFEST" >/dev/null 2>&1 \
    || { echo "harness error: manifest script failed" >&2; exit 2; }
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
# The tolerated C-table driver prints no find/sign tokens after the
# expected login refusal. Those five omissions mean zero, not unknown;
# no other missing, repeated or unknown ledger field is valid.
unattempted = {"find_init", "find", "find_fini", "sign_init", "sign"}
tokens = ledger.split()
want = {}
if tokens[:1] != ["LEDGER"]:
    sys.exit("FAIL: missing LEDGER prefix")
for token in tokens[1:]:
    key, equal, value = token.partition("=")
    if not equal or key not in names or key in want or not value.isascii() or not value.isdecimal():
        sys.exit("FAIL: malformed, unknown or repeated LEDGER field: %s" % key)
    want[key] = int(value)
missing = names.keys() - want.keys()
if tolerate and missing == unattempted:
    want.update(dict.fromkeys(unattempted, 0))
elif missing:
    sys.exit("FAIL: missing LEDGER fields: %s" % ", ".join(sorted(missing)))
problems = []
if tolerate and any(want[key] for key in unattempted):
    problems.append("tolerated batch unexpectedly continued")
want = {names[key]: count for key, count in want.items()}
with open(report_path, encoding="utf-8") as source:
    report = json.load(source)
by_name = {}
for row in report.get("functions", []):
    for name in row.get("names", []):
        by_name.setdefault(name, []).append(row)
both_seen = False
for name, expected in sorted(want.items()):
    rows = by_name.get(name, [])
    total = sum(row.get("calls", 0) for row in rows)
    nonzero = [row for row in rows if row.get("calls", 0) > 0]
    # Names can repeat across providers. Only two actual offsets owned by
    # one identified module and an exercised ledger name prove this cell.
    targets = {}
    active_modules = set()
    for row in rows:
        module = row.get("module")
        if not isinstance(module, dict):
            continue
        dev = module.get("dev")
        ino = module.get("ino")
        offset = row.get("target", {}).get("file_offset")
        if not isinstance(dev, list) or len(dev) != 2 or not all(
                type(x) is int and 0 <= x < 2**64 for x in (*dev, ino, offset)):
            continue
        owner = (*dev, ino, module.get("sha256"))
        targets.setdefault(owner, set()).add(offset)
        if row.get("calls", 0) > 0:
            active_modules.add(owner)
    if expected > 0 and any(len(targets[owner]) >= 2 for owner in active_modules):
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

# Counts and typed completeness: NSS softokn is PARTIAL by its typed
# gap classes (vendor interfaces, manifest/scan table conflict), never
# COMPLETE; the exact shape is pinned by scripts/ci/fips_internal_checks.py.
judge_driver_full() { # report.json ledger_line tolerate
  local counts
  counts=$(judge_driver "$1" "$2" "$3" 2>&1) || { printf '%s\n' "$counts"; return 1; }
  python3 -I scripts/ci/fips_internal_checks.py --completeness "$1"
}

judge_certutil() { # report.json observed-stdout libsoftokn3
  python3 -I scripts/ci/fips_internal_checks.py --certutil "$1" "$2" "$3"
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
  if result=$(judge_driver_full "$out" "$ledger" "$tolerate" 2>&1); then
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
  elif result=$(judge_driver_full "$out" "$ledger" 0 2>&1); then
    if split=$(python3 -I scripts/ci/fips_internal_checks.py --judge "$out" 2>&1); then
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
listing=$WORK/fips-certutil.listing
log=$WORK/fips-certutil.log
# An earlier capture cannot witness this invocation. The private key
# listing stays out of logs/receipts. Diagnostics follow stderr only.
if [ -e "$out" ] || [ -L "$out" ] || [ -e "$listing" ] || [ -L "$listing" ] \
    || [ -e "$log" ] || [ -L "$log" ]; then
  record fips-certutil false failed "preexisting certutil capture or listing"
elif (umask 077; LC_ALL=C timeout 300 "$P11SCOPE" run --mode profile --pause auto --manifest "$MANIFEST" \
    -o "$out" -- \
    certutil -K -d "sql:$DB" -f "$PW" >"$listing" 2>"$log"); then
  if result=$(judge_certutil "$out" "$listing" "$SOFTOKN"); then
    record fips-certutil true qualified "rc 0, $result"
  else
    record fips-certutil false failed "$result"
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
