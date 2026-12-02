#!/bin/bash
# cell2.sh — pkcs11-tool with the OpenSC module (present on both hosts), 3 runs,
# one-run spy comparison. No reader/token is expected; exactness is on the call
# stream (no key rows), plus attribution. Falls back to SoftHSM only if the
# OpenSC module file is absent (says which).
# SPDX-License-Identifier: GPL-3.0-or-later
# Vendored into scripts/basic-matrix from tmp/controller/basic-matrix/cell2.sh
# (workspace rev 8fac54c65) for gate-20 host-matrix rows. Query modes below
# (--list-cells, --judge-path) are new; live driver behavior is unchanged.
set -u
if [ "${1:-}" = --list-cells ]; then echo cell2; exit 0; fi
if [ "${1:-}" = --judge-path ]; then echo scripts/basic-matrix/compare.py; exit 0; fi
T=${TASKDIR:?set TASKDIR}; P11=${P11:?set P11}
if [ -f /usr/lib64/pkcs11/opensc-pkcs11.so ]; then
  REAL=/usr/lib64/pkcs11/opensc-pkcs11.so; SEL=opensc-pkcs11.so; echo "MODULE=OpenSC $REAL"
elif [ -f /usr/lib64/opensc-pkcs11.so ]; then
  REAL=/usr/lib64/opensc-pkcs11.so; SEL=opensc-pkcs11.so; echo "MODULE=OpenSC $REAL"
else
  REAL=/usr/lib64/pkcs11/libsofthsm2.so; SEL=libsofthsm2.so; echo "MODULE=SoftHSM-fallback $REAL"
fi
for i in 1 2 3; do
  D=$T/cell2-r$i; mkdir -p "$D"
  timeout -s KILL 150 sudo -n PKCS11SPY="$REAL" PKCS11SPY_OUTPUT="$D/spy.log" \
    "$P11" run -o "$D/report.json" -- \
    pkcs11-tool --module /usr/lib64/pkcs11-spy.so -L --list-objects >"$D/tool.out" 2>"$D/tool.err"
  rc=$?
  echo "== cell2 r$i: tool/observer rc=$rc"
  head -n 6 "$D/tool.out"
  python3 "$T/bin/compare.py" "$D/report.json" "$SEL" "$D/spy.log" 2>&1 | tail -n 22
done
