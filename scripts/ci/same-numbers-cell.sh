#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
# same-numbers-cell.sh P11SCOPE OUTDIR: do all commands give the same numbers?
# One PKCS#11 workload (tests/fixtures/same-numbers/driver.c) keeps its own
# record of its calls; run, metrics, profile, trace and inventory observe it,
# and every number they print must equal that record. The differences that are
# known today are listed in tests/fixtures/same-numbers/known-differences.json,
# exactly (same_numbers_compare.py). Providers: SoftHSM, NSS, NSS FIPS and
# the p11-kit proxy (which scenes each runs: same_numbers_cells.py).
# Must run as root; the driver, the only thing that loads a provider, runs as
# RUNUID:RUNGID. SAME_NUMBERS_SET=quick (every push) or full (the default;
# weekly and release candidate) picks the cells. Exit 0 means every cell passed, 1 that a cell failed, 2 a
# harness error, 77 a missing prerequisite.
set -u
HERE=$(cd "$(dirname "$0")" && pwd) || exit 2
REPO=$(cd "$HERE/../.." && pwd) || exit 2
if [ $# -ne 2 ]; then echo "usage: same-numbers-cell.sh P11SCOPE OUTDIR" >&2; exit 2; fi
P=$1; OUT=$2
[ -x "$P" ] || { echo "same-numbers-cell: no executable observer: $P" >&2; exit 2; }
if [ "$(id -u)" != 0 ]; then echo "same-numbers-cell: must run as root" >&2; exit 2; fi
RUNUID=${RUNUID:-${SUDO_UID:-}}
RUNGID=${RUNGID:-${SUDO_GID:-}}
case $RUNUID in ''|0|*[!0-9]*) echo "same-numbers-cell: RUNUID must be a user's uid, got '${RUNUID:-}'" >&2; exit 2 ;; esac
case $RUNGID in ''|0|*[!0-9]*) echo "same-numbers-cell: RUNGID must be a user's gid, got '${RUNGID:-}'" >&2; exit 2 ;; esac
export RUNUID RUNGID
SET=${SAME_NUMBERS_SET:-full}
case $SET in quick|full) ;; *) echo "same-numbers-cell: SAME_NUMBERS_SET is quick or full, got '$SET'" >&2; exit 2 ;; esac
for tool in gcc python3 setpriv certutil p11-kit; do
  command -v "$tool" >/dev/null 2>&1 || { echo "same-numbers-cell: missing prerequisite: $tool" >&2; exit 77; }
done
umask 022
mkdir -p "$OUT" || exit 2
OUT=$(cd "$OUT" && pwd) || exit 2
gcc -std=gnu17 -O1 -Wall -pthread -o "$OUT/driver" \
  "$REPO/tests/fixtures/same-numbers/driver.c" -ldl || exit 2
gcc -std=gnu17 -O1 -Wall -shared -fPIC -fvisibility=hidden -o "$OUT/asked.so" \
  "$REPO/tests/fixtures/same-numbers/asked.c" || exit 2
python3 -I "$HERE/same_numbers_run.py" "$P" "$OUT/driver" "$OUT" --set "$SET" || exit 2
python3 -I "$HERE/same_numbers_compare.py" "$OUT" --require "$SET" \
  --known "$REPO/tests/fixtures/same-numbers/known-differences.json"
