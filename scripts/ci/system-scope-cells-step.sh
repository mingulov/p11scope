#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# Gated system-scope capture cells for CI (extracted from the
# privileged-e2e job). Runs only under scripts/ci/run-private.sh: the
# cells read live capture/trace artifacts, so this script's stdio must
# stay inside the boundary wrapper.
[ "${RUN_PRIVATE_ACTIVE:-}" = "1" ] || {
    echo "system-scope-cells-step.sh: run only via scripts/ci/run-private.sh" >&2
    exit 2
}
set -euo pipefail
umask 022
ulimit -n 65536
test -x "$PWD/target/release/p11scope"
test -x "$PWD/target/release/p11scope-discover"
if pgrep -x 'cargo|rustc' >/dev/null; then
  echo "compiler still active before capture" >&2
  exit 1
else
  status=$?
  if [[ "$status" -ne 1 ]]; then
    echo "cannot verify a quiet capture host" >&2
    exit 1
  fi
fi
# shellcheck disable=SC2016
flock -n "$TMPDIR/hosted-system.lock" bash -c '
  set -euo pipefail
  binary="$PWD/target/release/p11scope"
  doctor_status=0
  sudo -n env TMPDIR="$TMPDIR" "$binary" doctor -v >"$TMPDIR/hosted-doctor.txt" 2>&1 || doctor_status=$?
  printf "%s\n" "$doctor_status" >"$TMPDIR/hosted-doctor-status.txt"
  python3 -I - "$TMPDIR/hosted-doctor.txt" "$doctor_status" << "PY"
import re
import sys
from pathlib import Path

if int(sys.argv[2]) not in (0, 1):
    raise RuntimeError("doctor did not finish with a supported verdict")
lines = Path(sys.argv[1]).read_text().splitlines()
for name in ("uprobe-multi attach (own libc)", "uretprobe vs seccomp"):
    rows = [line for line in lines if line.startswith(name)]
    if len(rows) != 1 or re.fullmatch(re.escape(name) + r" \.* ok(?:[ \t].*)?", rows[0]) is None:
        raise RuntimeError("functional doctor row missing, duplicated or not ok: " + name)
PY
  exec scripts/system-scope-measure.sh --scope both --mode both \
    --duration 8 --n-calls 20000 --binary "$binary" --no-build \
    --work "$TMPDIR/hosted-system-e2e"
'
