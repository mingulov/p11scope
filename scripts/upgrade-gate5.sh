#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# Gate 5: package upgrade from an official predecessor to this tree.
#
# Installs the pinned predecessor DEB or RPM, runs doctor plus one short
# capture, upgrades to packages built from this tree, runs doctor plus
# one short capture again, and proves old config/state survived.
#
# The observer keeps no /etc config or /var/lib state (docs/install.md):
# "old config and state" here means the operator's own files the upgrade
# must never touch: a canary in the per-user recovery dir
# (/var/tmp/p11scope-recovered-<euid>/) and a saved report-shaped JSON
# file. The cell hashes them before the upgrade and requires
# byte-identical bytes after.
#
# The unchanged default predecessor is 0.7.1. Select the immediately
# preceding release with --predecessor 0.8.1 only when qualifying 0.8.2.
#
# Usage (as root):
#   scripts/upgrade-gate5.sh --format deb \
#     --old /path/p11scope_0.7.1_amd64.deb \
#     --new /path/p11scope_0.8.1_amd64.deb \
#     --workdir /tmp/gate5-deb
#   scripts/upgrade-gate5.sh --format rpm \
#     --old /path/p11scope-0.7.1-1.x86_64.rpm \
#     --new /path/p11scope-0.8.1-1.x86_64.rpm \
#     --workdir /tmp/gate5-rpm
#
# Exit 0 on pass, 1 on fail. Writes typed JSON to $WORKDIR/gate5-result.json
# and the same to stdout.
set -eu

FORMAT=""; OLD=""; NEW=""; WORKDIR=""; SELF_TEST_DIR=""; PREDECESSOR=""
# Typed result fields; filled as the cell runs.  The binary path is absolute
# so a PATH shadow cannot make the cell attest a different executable.  Tests
# source this file and assign the variable only in their own shell; normal
# execution always reinitializes it here before main() runs.
P11SCOPE_BIN="/usr/bin/p11scope"
EXPECTED_NEW=""
OLD_VERSION=""; NEW_VERSION=""
OLD_PACKAGE_VERSION=""; NEW_PACKAGE_VERSION=""
OLD_INSTALLED_PACKAGE_VERSION=""; NEW_INSTALLED_PACKAGE_VERSION=""
DOCTOR_OLD_RC=-1; DOCTOR_NEW_RC=-1
CAPTURE_OLD_RC=-1; CAPTURE_NEW_RC=-1
CANARY_RECOVERY_SHA_BEFORE=""; CANARY_RECOVERY_SHA_AFTER=""
CANARY_REPORT_SHA_BEFORE=""; CANARY_REPORT_SHA_AFTER=""
OLD_LEFTOVER_DIRS=""; NEW_LEFTOVER_DIRS=""
FAIL_REASON=""
RESULT=""
SYNTHETIC=0
# Known v0.7.1 packaging wart (rpm, old phase only): `rpm -e` removes
# every owned file but leaves these 11 implicitly-created empty doc dirs
# (the rpm file list names only /usr/share/doc/p11scope itself plus
# files; dpkg tracks and removes every listed dir, so the deb leg
# expects none). Observed live on the official 0.7.1 rpm. The new
# (this tree) rpm owns every doc subdir, so the new phase expects no
# leftovers on either format. Sorted LC_ALL=C.
# The rust-1.99.1 / rust-nightly-2026-05-20 components are historical facts
# about the v0.7.1 package (v0.7.1 tag: .release-rust-version and
# crates/ebpf/rust-toolchain.toml); do NOT derive them from the current
# tree, which may have moved on. A toolchain bump keeps this pin as is.
RPM_EMPTY_DIR_WART="/usr/share/doc/p11scope /usr/share/doc/p11scope/LICENSES /usr/share/doc/p11scope/notices /usr/share/doc/p11scope/notices/licenses /usr/share/doc/p11scope/notices/licenses/cargo /usr/share/doc/p11scope/notices/licenses/package-files /usr/share/doc/p11scope/notices/licenses/rust-1.99.1 /usr/share/doc/p11scope/notices/licenses/rust-1.99.1/licenses /usr/share/doc/p11scope/notices/licenses/rust-nightly-2026-05-20 /usr/share/doc/p11scope/notices/licenses/rust-nightly-2026-05-20/licenses /usr/share/doc/p11scope/notices/licenses/upstream"
SHARED_PREFIXES="/ /usr /usr/bin /usr/share /usr/share/doc"

need_value() {
  [ "$2" -ge 2 ] || { echo "$1 requires a value" >&2; exit 2; }
}

parse_args() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --format) need_value "$1" "$#"; FORMAT="$2"; shift 2;;
      --old) need_value "$1" "$#"; OLD="$2"; shift 2;;
      --predecessor)
        need_value "$1" "$#"
        [ -z "$PREDECESSOR" ] || { echo "--predecessor may only be specified once" >&2; exit 2; }
        case "$2" in
          0.7.1|0.8.1) PREDECESSOR="$2"; shift 2;;
          *) echo "--predecessor must be 0.7.1 or 0.8.1" >&2; exit 2;;
        esac;;
      --new) need_value "$1" "$#"; NEW="$2"; shift 2;;
      --workdir) need_value "$1" "$#"; WORKDIR="$2"; shift 2;;
      --self-test)
        if [ $# -gt 1 ]; then SELF_TEST_DIR="$2"; shift 2
        else SELF_TEST_DIR="$(mktemp -d "${TMPDIR:-/tmp}/upgrade-gate5-selftest.XXXXXX")"; shift; fi;;
      *) echo "unknown arg: $1" >&2; exit 2;;
    esac
  done
}

emit_result() {
  status="$1"
  output="$2"
  GATE5_FORMAT="$FORMAT" \
  GATE5_OLD="$OLD" \
  GATE5_NEW="$NEW" \
  GATE5_BINARY="$P11SCOPE_BIN" \
  GATE5_OLD_VERSION="$OLD_VERSION" \
  GATE5_NEW_VERSION="$NEW_VERSION" \
  GATE5_OLD_PACKAGE_VERSION="$OLD_PACKAGE_VERSION" \
  GATE5_NEW_PACKAGE_VERSION="$NEW_PACKAGE_VERSION" \
  GATE5_OLD_INSTALLED_PACKAGE_VERSION="$OLD_INSTALLED_PACKAGE_VERSION" \
  GATE5_NEW_INSTALLED_PACKAGE_VERSION="$NEW_INSTALLED_PACKAGE_VERSION" \
  GATE5_DOCTOR_OLD_RC="$DOCTOR_OLD_RC" \
  GATE5_DOCTOR_NEW_RC="$DOCTOR_NEW_RC" \
  GATE5_CAPTURE_OLD_RC="$CAPTURE_OLD_RC" \
  GATE5_CAPTURE_NEW_RC="$CAPTURE_NEW_RC" \
  GATE5_CANARY_RECOVERY_SHA_BEFORE="$CANARY_RECOVERY_SHA_BEFORE" \
  GATE5_CANARY_RECOVERY_SHA_AFTER="$CANARY_RECOVERY_SHA_AFTER" \
  GATE5_CANARY_REPORT_SHA_BEFORE="$CANARY_REPORT_SHA_BEFORE" \
  GATE5_CANARY_REPORT_SHA_AFTER="$CANARY_REPORT_SHA_AFTER" \
  GATE5_OLD_LEFTOVER_DIRS="$OLD_LEFTOVER_DIRS" \
  GATE5_NEW_LEFTOVER_DIRS="$NEW_LEFTOVER_DIRS" \
  GATE5_FAIL_REASON="$FAIL_REASON" \
  GATE5_SYNTHETIC="$SYNTHETIC" \
  python3 - "$output" "$status" <<'PY'
import json
import os
import sys


def text(name):
    return os.environ.get(name, "")


def integer(name):
    try:
        return int(text(name))
    except ValueError:
        return -1


doctor_old = integer("GATE5_DOCTOR_OLD_RC")
doctor_new = integer("GATE5_DOCTOR_NEW_RC")
recovery_before = text("GATE5_CANARY_RECOVERY_SHA_BEFORE")
recovery_after = text("GATE5_CANARY_RECOVERY_SHA_AFTER")
report_before = text("GATE5_CANARY_REPORT_SHA_BEFORE")
report_after = text("GATE5_CANARY_REPORT_SHA_AFTER")
result = {
    "gate": 5,
    "format": text("GATE5_FORMAT"),
    "status": sys.argv[2],
    "old_package": text("GATE5_OLD"),
    "new_package": text("GATE5_NEW"),
    "binary": text("GATE5_BINARY"),
    "old_version": text("GATE5_OLD_VERSION"),
    "new_version": text("GATE5_NEW_VERSION"),
    "old_package_version": text("GATE5_OLD_PACKAGE_VERSION"),
    "new_package_version": text("GATE5_NEW_PACKAGE_VERSION"),
    "old_installed_package_version": text("GATE5_OLD_INSTALLED_PACKAGE_VERSION"),
    "new_installed_package_version": text("GATE5_NEW_INSTALLED_PACKAGE_VERSION"),
    "doctor_old_rc": doctor_old,
    "doctor_new_rc": doctor_new,
    "doctor_rcs_equal": doctor_old in (0, 1) and doctor_old == doctor_new,
    "capture_old_rc": integer("GATE5_CAPTURE_OLD_RC"),
    "capture_new_rc": integer("GATE5_CAPTURE_NEW_RC"),
    "canary_recovery_sha_before": recovery_before,
    "canary_recovery_sha_after": recovery_after,
    "canary_report_sha_before": report_before,
    "canary_report_sha_after": report_after,
    "canary_survived": bool(recovery_before)
    and recovery_before == recovery_after
    and bool(report_before)
    and report_before == report_after,
    "old_leftover_dirs": text("GATE5_OLD_LEFTOVER_DIRS").split(),
    "new_leftover_dirs": text("GATE5_NEW_LEFTOVER_DIRS").split(),
    "fail_reason": text("GATE5_FAIL_REASON"),
    "synthetic": text("GATE5_SYNTHETIC") == "1",
}
encoded = json.dumps(result, indent=2, sort_keys=True) + "\n"
with open(sys.argv[1], "w", encoding="utf-8") as out:
    out.write(encoded)
print(encoded, end="")
PY
}

fail() {
  FAIL_REASON="$1"
  if [ -n "$RESULT" ]; then
    emit_result "fail" "$RESULT"
  fi
  echo "GATE5 FAIL: $1" >&2
  exit 1
}

run_self_test() {
  dir="$1"
  mkdir -p "$dir" 2>/dev/null || { echo "self-test directory unavailable: $dir" >&2; exit 2; }
  SYNTHETIC=1
  FORMAT="selftest"
  OLD="old-package"
  NEW="new-package"
  OLD_VERSION="0.7.1"
  NEW_VERSION="0.7.3"
  OLD_PACKAGE_VERSION="0.7.1"
  NEW_PACKAGE_VERSION="0.7.3"
  OLD_INSTALLED_PACKAGE_VERSION="0.7.1"
  NEW_INSTALLED_PACKAGE_VERSION="0.7.3"
  DOCTOR_OLD_RC=0
  DOCTOR_NEW_RC=0
  CAPTURE_OLD_RC=0
  CAPTURE_NEW_RC=0
  CANARY_RECOVERY_SHA_BEFORE="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  CANARY_RECOVERY_SHA_AFTER="$CANARY_RECOVERY_SHA_BEFORE"
  CANARY_REPORT_SHA_BEFORE="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  CANARY_REPORT_SHA_AFTER="$CANARY_REPORT_SHA_BEFORE"
  OLD_LEFTOVER_DIRS="/w/old-a /w/old-b"
  NEW_LEFTOVER_DIRS=""
  emit_result "pass" "$dir/gate5-result.json"
  CANARY_REPORT_SHA_AFTER="cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
  FAIL_REASON="self-test mismatch"
  emit_result "fail" "$dir/gate5-result-mismatch.json"
  CANARY_REPORT_SHA_AFTER="$CANARY_REPORT_SHA_BEFORE"
  DOCTOR_NEW_RC=1
  FAIL_REASON="self-test doctor mismatch"
  emit_result "fail" "$dir/gate5-result-doctor-mismatch.json"
  DOCTOR_NEW_RC=0
  CANARY_RECOVERY_SHA_BEFORE=""
  CANARY_RECOVERY_SHA_AFTER=""
  FAIL_REASON="self-test empty hash"
  emit_result "fail" "$dir/gate5-result-empty-hash.json"
}

package_version() {
  if [ "$FORMAT" = deb ]; then
    dpkg-deb -f "$1" Version 2>/dev/null
  else
    rpm -qp --queryformat '%{VERSION}' "$1" 2>/dev/null
  fi
}

hash_file() {
  output="$(sha256sum "$1")" || return 1
  [ -n "$output" ] || return 1
  printf '%s' "${output%% *}"
}

installed_version() {
  version_output="$("$P11SCOPE_BIN" --version 2>/dev/null)" || return 1
  IFS= read -r first_line <<< "$version_output"
  # shellcheck disable=SC2086
  set -- $first_line
  [ "${1:-}" = "p11scope" ] && [ -n "${2:-}" ] || return 1
  printf '%s' "$2"
}

validate_inventory_report() {
  script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)" || return 1
  python3 "$script_dir/upgrade_artifact_validation.py" inventory "$1" "$script_dir/../docs/schema/inventory-v1.schema.json" 2>&1
}

install_old() {
  if [ "$FORMAT" = deb ]; then
    dpkg -i "$OLD" > "$WORKDIR/install-old.log" 2>&1
  else
    rpm -i --force "$OLD" > "$WORKDIR/install-old.log" 2>&1
  fi
}

upgrade_new() {
  if [ "$FORMAT" = deb ]; then
    dpkg -i "$NEW" > "$WORKDIR/install-new.log" 2>&1
  else
    rpm -U "$NEW" > "$WORKDIR/install-new.log" 2>&1
  fi
}

installed_package_version() {
  if [ "$FORMAT" = deb ]; then
    dpkg-query -W -f='${Version}' p11scope 2>/dev/null
  else
    rpm -q --queryformat '%{VERSION}' p11scope 2>/dev/null
  fi
}

run_doctor() {
  log="$1"
  if "$P11SCOPE_BIN" doctor > "$log" 2>&1; then
    return 0
  else
    return $?
  fi
}

find_provider_module() {
  for candidate in     /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so     /usr/lib64/pkcs11/libsofthsm2.so     /usr/lib/softhsm/libsofthsm2.so; do
    if [ -f "$candidate" ]; then
      printf '%s' "$candidate"
      return 0
    fi
  done
  return 1
}

run_capture() {
  output="$1"
  log="$2"
  module="$(find_provider_module)" || return 90
  target_out="$log.target"
  # Only the owned child's fresh stdout can carry the readiness line.
  # A traceback on stderr can quote the source containing print("ready").
  : > "$target_out" || return 91
  python3 -c 'import ctypes, sys, time; ctypes.CDLL(sys.argv[1]); print("ready", flush=True); time.sleep(20)' "$module" > "$target_out" 2> "$target_out.stderr" &
  target_pid=$!
  ready=0
  for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    kill -0 "$target_pid" 2>/dev/null || break
    if grep -Fxq -- ready "$target_out" 2>/dev/null; then
      ready=1
      break
    fi
    sleep 0.1
  done
  if [ "$ready" != 1 ] || ! kill -0 "$target_pid" 2>/dev/null; then
    kill "$target_pid" 2>/dev/null || true
    wait "$target_pid" 2>/dev/null || true
    return 91
  fi
  # OUTPUT_OWNER_ARGS is either empty or a numeric uid pair constructed above.
  # The scan target is the known SoftHSM workload: the resulting typed report
  # must carry at least one caller, provider module and caller-provider edge.
  # shellcheck disable=SC2086
  "$P11SCOPE_BIN" inventory --pid "$target_pid" --capture scan --json -o "$output" $OUTPUT_OWNER_ARGS > "$log" 2>&1
  rc=$?
  kill "$target_pid" 2>/dev/null || true
  wait "$target_pid" 2>/dev/null || true
  return "$rc"
}

recovery_dir() {
  printf '%s' "/var/tmp/p11scope-recovered-$EUID_VAL"
}

# Filesystem root the leftover scan probes under. Empty in production; the
# simulation suite overrides it (same sourcing seam as recovery_dir) so the
# pinned absolute leftover paths resolve inside a throwaway fake root.
package_fs_root() {
  printf '%s' ""
}

# Resolves the leftover probe tool. A separate function (same
# sourcing seam as recovery_dir/package_fs_root) so the simulation
# can fail the resolution without touching production PATH
# handling; production always resolves the system find.
find_bin() {
  command -v find || return 1
}

observe_uninstall_leftovers() {
  phase="$1"
  FIND_BIN="$(find_bin)" || fail "refused: find is missing, cannot probe $phase uninstall leftovers"
  if [ "$FORMAT" = deb ]; then
    owned="$(dpkg-query -L p11scope 2>/dev/null)" || fail "cannot list installed files before $phase uninstall"
  else
    owned="$(rpm -ql p11scope 2>/dev/null)" || fail "cannot list installed files before $phase uninstall"
  fi
  [ -n "$owned" ] || fail "installed file list empty before $phase uninstall"
  if [ "$FORMAT" = deb ]; then
    dpkg -r p11scope > "$WORKDIR/uninstall-$phase.log" 2>&1 || fail "$phase uninstall failed (see uninstall-$phase.log)"
  else
    rpm -e p11scope > "$WORKDIR/uninstall-$phase.log" 2>&1 || fail "$phase uninstall failed (see uninstall-$phase.log)"
  fi
  [ -e "$P11SCOPE_BIN" ] && fail "installed binary survived $phase uninstall"
  root="$(package_fs_root)"
  leftovers=""
  unexpected=""
  while IFS= read -r path; do
    [ -n "$path" ] || continue
    case "$path" in
      */.) path="${path%/.}"; [ -n "$path" ] || path="/";;
    esac
    case " $SHARED_PREFIXES " in
      *" $path "*) continue;;
    esac
    probe="$root$path"
    [ -e "$probe" ] || [ -L "$probe" ] || continue
    # Any non-directory in the surviving subtree (a file at the owned path
    # itself or nested below it) is unexpected content, never the wart.
    # Probe failures refuse with a typed reason: a failed probe must
    # never read as an empty set. The output is captured whole first
    # (no find|head pipe, so head closing early cannot SIGPIPE find
    # into a false failure); truncation applies afterwards.
    stray_out="$("$FIND_BIN" "$probe" -not -type d 2>/dev/null)" \
      || fail "$phase uninstall leftover probe failed for $path"
    stray="$(printf '%s' "$stray_out" | head -20)"
    if [ -n "$stray" ]; then
      while IFS= read -r hit; do
        [ -n "$hit" ] || continue
        hit="${hit#$root}"
        unexpected="$unexpected $hit"
      done <<EOF
$stray
EOF
      continue
    fi
    found="$("$FIND_BIN" "$probe" -type d 2>/dev/null)" \
      || fail "$phase uninstall leftover probe failed for $path"
    while IFS= read -r hit; do
      [ -n "$hit" ] || continue
      hit="${hit#$root}"
      leftovers="$leftovers $hit"
    done <<EOF
$found
EOF
  done <<EOF
$owned
EOF
  [ -n "$unexpected" ] && fail "$phase uninstall left unexpected content:$unexpected"
  leftovers="$(printf '%s' "$leftovers" | tr ' ' '\n' | LC_ALL=C sort -u | tr '\n' ' ' | sed 's/^ *//;s/ *$//')"
  # The wart is 0.7.1 old-phase rpm only. Both 0.8.1 and packages
  # built from this tree must leave no package-owned subdirectories.
  if [ "$FORMAT" = rpm ] && [ "$phase" = old ] && [ "$PREDECESSOR" = "0.7.1" ]; then
    wanted="$RPM_EMPTY_DIR_WART"
  else
    wanted=""
  fi
  [ "$leftovers" = "$wanted" ] || fail "$phase uninstall leftovers differ: got [$leftovers] want [$wanted]"
  if [ "$phase" = old ]; then OLD_LEFTOVER_DIRS="$leftovers"; else NEW_LEFTOVER_DIRS="$leftovers"; fi
}

verify_old_package_pin() {
  case "$PREDECESSOR" in
    0.7.1) entry="v071-$FORMAT";;
    0.8.1) entry="v081-$FORMAT";;
    *) fail "refused: unsupported predecessor";;
  esac
  manifest="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/upgrade-artifact-pins.json" || fail "refused: artifact pin manifest unavailable"
  want="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["artifacts"][sys.argv[2]]["sha256"])' "$manifest" "$entry" 2>/dev/null)" || fail "refused: artifact pin '$entry' unavailable"
  [ -n "$want" ] || fail "refused: artifact pin '$entry' unavailable"
  got="$(hash_file "$OLD" 2>/dev/null)" || fail "refused: old $FORMAT package unreadable"
  [ -n "$got" ] || fail "refused: old $FORMAT package unreadable"
  [ "$got" = "$want" ] || fail "refused: old $FORMAT package sha256 mismatch: got $got, want $want"
}

verify_v081_package_identity() {
  if [ "$FORMAT" = deb ]; then
    actual="$(dpkg-deb -f "$OLD" Package Architecture 2>/dev/null)" \
      || fail "cannot read old package identity"
    wanted="$(printf 'Package: p11scope\nArchitecture: amd64')"
  else
    actual="$(rpm -qp --queryformat '%{NAME} %{ARCH} %{RELEASE}' "$OLD" 2>/dev/null)" \
      || fail "cannot read old package identity"
    wanted="p11scope x86_64 1"
  fi
  [ "$actual" = "$wanted" ] || fail "old package identity is not the pinned 0.8.1 package"
}

run_gate_body() {
  verify_old_package_pin
  OLD_PACKAGE_VERSION="$(package_version "$OLD")" || fail "cannot read old package metadata"
  NEW_PACKAGE_VERSION="$(package_version "$NEW")" || fail "cannot read new package metadata"
  [ -n "$OLD_PACKAGE_VERSION" ] || fail "old package metadata version empty"
  [ -n "$NEW_PACKAGE_VERSION" ] || fail "new package metadata version empty"
  [ "$OLD_PACKAGE_VERSION" = "$PREDECESSOR" ] || fail "old package is version '$OLD_PACKAGE_VERSION', expected $PREDECESSOR"
  [ "$NEW_PACKAGE_VERSION" = "$EXPECTED_NEW" ] || fail "new package is version '$NEW_PACKAGE_VERSION', expected '$EXPECTED_NEW'"
  [ "$NEW_PACKAGE_VERSION" != "$PREDECESSOR" ] || fail "not an upgrade: predecessor and target are both $PREDECESSOR"
  if [ "$PREDECESSOR" = "0.8.1" ]; then
    [ "$NEW_PACKAGE_VERSION" = "0.8.2" ] || fail "predecessor 0.8.1 is only supported for target 0.8.2"
    verify_v081_package_identity
  else
    python3 -c 'import sys; v = lambda s: tuple(map(int, s.split("."))); sys.exit(v(sys.argv[1]) <= v(sys.argv[2]))' \
      "$NEW_PACKAGE_VERSION" "$PREDECESSOR" || fail "not an upgrade: target $NEW_PACKAGE_VERSION precedes $PREDECESSOR"
  fi

  # Canary state: recovery dir + saved report. Created before the old install
  # so even the old install must preserve them; hashed before upgrade.
  EUID_VAL="$(id -u)"
  WORKDIR_UID="$(stat -c %u "$WORKDIR")" || fail "cannot stat workdir"
  OUTPUT_OWNER_ARGS=""
  if [ "$EUID_VAL" = 0 ] && [ "$WORKDIR_UID" != 0 ]; then
    OUTPUT_OWNER_ARGS="--output-owner $WORKDIR_UID"
  fi
  RECOVERY_DIR="$(recovery_dir)"
  mkdir -p "$RECOVERY_DIR" || fail "cannot create recovery canary dir"
  chmod 700 "$RECOVERY_DIR" || fail "cannot secure recovery canary dir"
  CANARY_RECOVERY="$RECOVERY_DIR/gate5-canary-$FORMAT"
  printf 'gate5-canary %s old-state must survive\n' "$FORMAT" > "$CANARY_RECOVERY" || fail "cannot create recovery canary"
  chmod 600 "$CANARY_RECOVERY" || fail "cannot secure recovery canary"
  CANARY_REPORT="$WORKDIR/operator-report-$FORMAT.json"
  printf '{"gate":5,"format":"%s","operator":"saved report must survive"}\n' "$FORMAT" > "$CANARY_REPORT" || fail "cannot create saved-report canary"

  # 1. Install old.
  install_old || fail "old install failed (see install-old.log)"
  [ -x "$P11SCOPE_BIN" ] || fail "installed old binary missing at $P11SCOPE_BIN"
  # 1b. Check old uninstall, including the exact 0.7.1 RPM exception,
  # then reinstall pristine for the upgrade leg.
  observe_uninstall_leftovers old
  install_old || fail "old reinstall failed (see install-old.log)"
  [ -x "$P11SCOPE_BIN" ] || fail "reinstalled old binary missing at $P11SCOPE_BIN"
  # 2. Old installed version must match the selected predecessor.
  OLD_VERSION="$(installed_version)" || fail "cannot run installed old binary"
  [ "$OLD_VERSION" = "$PREDECESSOR" ] || fail "old version is '$OLD_VERSION', expected $PREDECESSOR"
  OLD_INSTALLED_PACKAGE_VERSION="$(installed_package_version)" || fail "package manager does not list old p11scope"
  [ "$OLD_INSTALLED_PACKAGE_VERSION" = "$OLD_VERSION" ] || fail "old package manager version is '$OLD_INSTALLED_PACKAGE_VERSION', expected '$OLD_VERSION'"
  # 3. Old doctor (no scope). rc 0 (all requested lanes passed) or 1 (a
  # requested lane unavailable, e.g. no CAP_BPF in a container) both prove
  # the binary runs and reports; only 2+ (usage/crash) or a missing Doctor
  # line fails.
  if run_doctor "$WORKDIR/doctor-old.out"; then
    DOCTOR_OLD_RC=0
  else
    DOCTOR_OLD_RC=$?
  fi
  [ "$DOCTOR_OLD_RC" = 0 ] || [ "$DOCTOR_OLD_RC" = 1 ] || fail "old doctor rc=$DOCTOR_OLD_RC"
  grep -q '^Doctor:' "$WORKDIR/doctor-old.out" || fail "old doctor output has no Doctor line"
  # 4. Old short capture: a scan of the known SoftHSM target (no BPF, so it
  # works on hosts and in containers, but with a positive provider payload).
  if run_capture "$WORKDIR/pre-upgrade.json" "$WORKDIR/capture-old.out"; then
    CAPTURE_OLD_RC=0
  else
    CAPTURE_OLD_RC=$?
  fi
  [ "$CAPTURE_OLD_RC" = 0 ] || fail "old capture rc=$CAPTURE_OLD_RC"
  validation_detail="$(validate_inventory_report "$WORKDIR/pre-upgrade.json")" || fail "old capture report failed typed validation: $validation_detail"
  # Hash canaries before upgrade; an empty hash is a failure, never equality.
  CANARY_RECOVERY_SHA_BEFORE="$(hash_file "$CANARY_RECOVERY")" || fail "cannot hash recovery canary before upgrade"
  CANARY_REPORT_SHA_BEFORE="$(hash_file "$CANARY_REPORT")" || fail "cannot hash saved-report canary before upgrade"
  [ -n "$CANARY_RECOVERY_SHA_BEFORE" ] || fail "recovery canary hash empty before upgrade"
  [ -n "$CANARY_REPORT_SHA_BEFORE" ] || fail "saved-report canary hash empty before upgrade"
  # 5. Upgrade to new.
  upgrade_new || fail "upgrade to new failed (see install-new.log)"
  [ -x "$P11SCOPE_BIN" ] || fail "installed new binary missing at $P11SCOPE_BIN"
  # 6. New installed version must match the tree.
  NEW_VERSION="$(installed_version)" || fail "cannot run installed new binary"
  [ "$NEW_VERSION" = "$EXPECTED_NEW" ] || fail "new version is '$NEW_VERSION', expected '$EXPECTED_NEW'"
  # 7. New doctor (same 0/1 acceptance as old) and no doctor-result regression.
  if run_doctor "$WORKDIR/doctor-new.out"; then
    DOCTOR_NEW_RC=0
  else
    DOCTOR_NEW_RC=$?
  fi
  [ "$DOCTOR_NEW_RC" = 0 ] || [ "$DOCTOR_NEW_RC" = 1 ] || fail "new doctor rc=$DOCTOR_NEW_RC"
  grep -q '^Doctor:' "$WORKDIR/doctor-new.out" || fail "new doctor output has no Doctor line"
  [ "$DOCTOR_NEW_RC" = "$DOCTOR_OLD_RC" ] || fail "doctor rc flipped $DOCTOR_OLD_RC->$DOCTOR_NEW_RC"
  # 8. New short capture (same pid-target scan as old).
  if run_capture "$WORKDIR/post-upgrade.json" "$WORKDIR/capture-new.out"; then
    CAPTURE_NEW_RC=0
  else
    CAPTURE_NEW_RC=$?
  fi
  [ "$CAPTURE_NEW_RC" = 0 ] || fail "new capture rc=$CAPTURE_NEW_RC"
  validation_detail="$(validate_inventory_report "$WORKDIR/post-upgrade.json")" || fail "new capture report failed typed validation: $validation_detail"
  # 9. Canaries byte-identical, with non-empty hashes on both sides.
  CANARY_RECOVERY_SHA_AFTER="$(hash_file "$CANARY_RECOVERY")" || fail "cannot hash recovery canary after upgrade"
  CANARY_REPORT_SHA_AFTER="$(hash_file "$CANARY_REPORT")" || fail "cannot hash saved-report canary after upgrade"
  [ -n "$CANARY_RECOVERY_SHA_AFTER" ] || fail "recovery canary hash empty after upgrade"
  [ -n "$CANARY_REPORT_SHA_AFTER" ] || fail "saved-report canary hash empty after upgrade"
  [ "$CANARY_RECOVERY_SHA_BEFORE" = "$CANARY_RECOVERY_SHA_AFTER" ] || fail "recovery canary changed across upgrade"
  [ "$CANARY_REPORT_SHA_BEFORE" = "$CANARY_REPORT_SHA_AFTER" ] || fail "saved-report canary changed across upgrade"
  # 10. Package manager agrees the new version is installed.
  NEW_INSTALLED_PACKAGE_VERSION="$(installed_package_version)" || fail "package manager does not list new p11scope"
  [ "$NEW_INSTALLED_PACKAGE_VERSION" = "$NEW_VERSION" ] || fail "package manager version is '$NEW_INSTALLED_PACKAGE_VERSION', expected '$NEW_VERSION'"
  # 11. Uninstall the new package and expect no leftover dirs (the
  # new packages own every doc subdir, unlike the 0.7.1 wart);
  # leaves the system clean.
  observe_uninstall_leftovers new

  emit_result "pass" "$RESULT"
  echo "GATE5 PASS ($FORMAT): $PREDECESSOR -> $NEW_VERSION, doctor+capture ok, canaries survived" >&2
}

main() {
  parse_args "$@"

  if [ -n "$SELF_TEST_DIR" ]; then
    [ -z "$FORMAT" ] && [ -z "$OLD" ] && [ -z "$NEW" ] && [ -z "$WORKDIR" ] && [ -z "$PREDECESSOR" ] || {
      echo "--self-test cannot be combined with gate arguments" >&2
      exit 2
    }
    run_self_test "$SELF_TEST_DIR"
    exit 0
  fi

  PREDECESSOR="${PREDECESSOR:-0.7.1}"
  [ "$FORMAT" = deb ] || [ "$FORMAT" = rpm ] || { echo "--format deb|rpm required" >&2; exit 2; }
  [ -n "$OLD" ] && [ -n "$NEW" ] && [ -n "$WORKDIR" ] || { echo "--old/--new/--workdir required" >&2; exit 2; }
  [ -f "$OLD" ] || { echo "old package missing: $OLD" >&2; exit 2; }
  [ -f "$NEW" ] || { echo "new package missing: $NEW" >&2; exit 2; }
  [ "$(id -u)" = 0 ] || { echo "must run as root (installs system packages)" >&2; exit 2; }
  if ! mkdir -p "$WORKDIR" 2>/dev/null; then
    echo "workdir unavailable: $WORKDIR" >&2
    exit 2
  fi
  RESULT="$WORKDIR/gate5-result.json"

  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
  if ! EXPECTED_NEW="$(python3 - "$REPO_ROOT/Cargo.toml" <<'PY'
import re
import sys

try:
    text = open(sys.argv[1], encoding="utf-8").read()
    package = text.split("[package]", 1)[1].split("\n[", 1)[0]
    found = re.search(r'^version\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"\s*$', package, re.M)
except (OSError, IndexError) as exc:
    print(f"cannot read tree version: {exc}", file=sys.stderr)
    raise SystemExit(1)
if not found:
    print("cannot parse strict tree version", file=sys.stderr)
    raise SystemExit(1)
print(found[1])
PY
)"; then
    fail "cannot read repo version"
  fi

  run_gate_body
}

# Source-only is available solely when the file is genuinely being sourced
# into another shell.  The environment variable alone can never suppress the
# gate in normal execution (BASH_SOURCE and $0 are the same there).
if [ "${BASH_SOURCE[0]}" != "$0" ] && [ "${P11SCOPE_GATE5_SOURCE_ONLY:-0}" = "1" ]; then
  :
else
  main "$@"
fi
