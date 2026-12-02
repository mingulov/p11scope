#!/bin/bash
# cell1.sh LEG — pkcs11-tool --list-objects + --sign, 3 runs each, one-run spy comparison.
# LEG=direct (SoftHSM) or proxy (default host p11-kit config). No p11scope capture flags.
# SPDX-License-Identifier: GPL-3.0-or-later
# Vendored into scripts/basic-matrix from tmp/controller/basic-matrix/cell1.sh
# (workspace rev 8fac54c65) for gate-20 host-matrix rows. Query modes below
# (--list-cells, --judge-path) are new; live driver behavior is unchanged.
set -u
if [ "${1:-}" = --list-cells ]; then printf '%s\n' cell1-direct-list cell1-direct-sign cell1-proxy-list cell1-proxy-sign; exit 0; fi
if [ "${1:-}" = --judge-path ]; then echo scripts/basic-matrix/compare.py; exit 0; fi
leg=${1:?direct|proxy}
T=${TASKDIR:?set TASKDIR}; P11=${P11:?set P11}
PIN=1234
if [ "$leg" = direct ]; then REAL=/usr/lib64/pkcs11/libsofthsm2.so; SEL=libsofthsm2.so
else REAL=/usr/lib64/p11-kit-proxy.so; SEL=libp11-kit.so; fi
EVAL_OUT=$("$T/bin/mksoft.sh" "cell1$leg" $PIN "cell1-$leg") || exit 2
CONF=$(echo "$EVAL_OUT" | sed -n 's/^CONF=//p'); TOKEN=$(echo "$EVAL_OUT" | sed -n 's/^TOKEN=//p')
[ -f "$CONF" ] && [ -n "${TOKEN:-x}" ] || { echo "mksoft parse failed: [$EVAL_OUT]"; exit 2; }
head -c 100 /dev/urandom > "$T/cell1-$leg-data.bin"
echo "CONF=$CONF TOKEN=$TOKEN REAL=$REAL"
for op in list sign; do
  for i in 1 2 3; do
    D=$T/cell1-$leg-$op-r$i; mkdir -p "$D"
    if [ $op = list ]; then
      # shellcheck disable=SC2086
      set -- --list-objects --token-label "$TOKEN" --login --pin $PIN
    else
      set -- --sign --mechanism SHA256-RSA-PKCS --id 0001 --token-label "$TOKEN" \
        --login --pin $PIN --input-file "$T/cell1-$leg-data.bin" --output-file "$D/sig.bin"
    fi
    timeout -s KILL 150 sudo -n SOFTHSM2_CONF="$CONF" PKCS11SPY="$REAL" PKCS11SPY_OUTPUT="$D/spy.log" \
      "$P11" run -o "$D/report.json" -- \
      pkcs11-tool --module /usr/lib64/pkcs11-spy.so "$@" >"$D/tool.out" 2>"$D/tool.err"
    rc=$?
    echo "== $leg $op r$i: tool/observer rc=$rc"
    tail -n 3 "$D/tool.err" | head -n 3
    if [ $op = sign ] && [ $rc -eq 0 ]; then
      openssl pkey -in "$T/soft-cell1$leg/rsa.pem" -pubout -out "$D/rsa-pub.pem" 2>/dev/null
      openssl dgst -sha256 -verify "$D/rsa-pub.pem" -signature "$D/sig.bin" "$T/cell1-$leg-data.bin" 2>&1
    fi
    if [ $op = list ]; then
      echo "objects: priv=$(grep -c 'Private Key Object' "$D/tool.out") pub=$(grep -c 'Public Key Object' "$D/tool.out") cert=$(grep -c 'Certificate Object' "$D/tool.out")"
    fi
    python3 "$T/bin/compare.py" "$D/report.json" "$SEL" "$D/spy.log" 2>&1 | tail -n 25
  done
done
