#!/bin/bash
# cell6.sh IDX — `p11scope inventory --system --duration 120s` (default flags)
# while cell-1 (pkcs11-tool list+sign loop), cell-3 (ssh-keygen -D loop + ssh
# signs) and cell-5 (bare firefox + chromium client-cert flows) run
# concurrently, plus a soft_call long-lived anchor. Every workload keeps its
# own ground truth (spy logs per iteration, TLS server facts, STOP line) and
# records caller PIDs+start-times for the per-caller comparison.
# SPDX-License-Identifier: GPL-3.0-or-later
# Vendored into scripts/basic-matrix from tmp/controller/basic-matrix/cell6.sh
# (workspace rev 8fac54c65) for gate-20 host-matrix rows. Query modes below
# (--list-cells, --judge-path) are new; live driver behavior is unchanged.
set -u
if [ "${1:-}" = --list-cells ]; then printf '%s\n' cell6-shortlived cell6-softcall cell6-signs cell6-browsers; exit 0; fi
if [ "${1:-}" = --judge-path ]; then echo scripts/basic-matrix/cell6verdict.py; exit 0; fi
IDX=${1:?idx}
T=${TASKDIR:?set TASKDIR}; P11=${P11:?set P11}
VENV=${VENV:?set VENV}; FIXDIR=${FIXDIR:?set FIXDIR}; PWBPATH=${PWBPATH:?set PWBPATH}
PIN=1234
W=$T/cell6-r$IDX; rm -rf "$W"; mkdir -p "$W/spy"
EVAL_OUT=$("$T/bin/mksoft.sh" cell6r$IDX $PIN cell6) || exit 2
CONF=$(echo "$EVAL_OUT" | sed -n 's/^CONF=//p')
[ -f "$CONF" ] && [ -n "${TOKEN:-x}" ] || { echo "mksoft parse failed: [$EVAL_OUT]"; exit 2; }
head -c 100 /dev/urandom > "$W/data.bin"
export SOFTHSM2_CONF=$CONF PKCS11SPY=/usr/lib64/pkcs11/libsofthsm2.so
SPY=/usr/lib64/pkcs11-spy.so
# own sshd
S=$W/sshd; mkdir -p "$S"
export SOFTHSM2_CONF=$CONF
echo $PIN | ssh-keygen -D $SPY 2>/dev/null | grep -E '^(ssh-rsa|ecdsa-)' > "$S/authorized_keys" || true
ssh-keygen -q -t ed25519 -f "$S/ssh_host_ed25519_key" -N '' 2>/dev/null
PORT=0
for p in 22121 22122 22123 22124 22125; do
  if ! ss -ltn 2>/dev/null | grep -q ":$p "; then PORT=$p; break; fi
done
[ "$PORT" != 0 ] || { echo "no free sshd port"; exit 2; }
printf 'Port %s\nListenAddress 127.0.0.1\nHostKey %s/ssh_host_ed25519_key\nPidFile %s/sshd.pid\nAuthorizedKeysFile %s/authorized_keys\nPasswordAuthentication no\nChallengeResponseAuthentication no\nUsePAM no\nPubkeyAuthentication yes\nStrictModes no\n' "$PORT" "$S" "$S" "$S" > "$S/sshd_config"
/usr/bin/sshd -f "$S/sshd_config" -E "$S/sshd.log" || exit 2
printf '#!/bin/sh\necho %s\n' "$PIN" > "$S/askpass.sh"; chmod 700 "$S/askpass.sh"
echo "setup: CONF=$CONF PORT=$PORT keys=$(wc -l < "$S/authorized_keys")"
PIDS=$W/pids.jsonl; : > "$PIDS"
spawn_rec() { # NAME PID
  local st=""; st=$(awk '{print $22}' "/proc/$2/stat" 2>/dev/null || true)
  echo "{\"w\":\"$1\",\"pid\":$2,\"start\":${st:-null},\"t\":$(date +%s)}" >> "$PIDS"
}
cleanup() {
  kill "$(cat "$S/sshd.pid" 2>/dev/null)" 2>/dev/null || true
  pkill -f "cell6-r$IDX" 2>/dev/null || true
}
trap cleanup EXIT
# observer
sudo -n "$P11" inventory --system --duration 120s -o "$W/inv.json" >"$W/obs.out" 2>"$W/obs.err" &
OBS=$!
for _ in $(seq 1 60); do
  grep -q "p11scope: pass 0:" "$W/obs.err" 2>/dev/null && break
  kill -0 $OBS 2>/dev/null || { echo "OBSERVER DIED"; tail -n 10 "$W/obs.err"; exit 2; }
  sleep 2
done
grep -q "p11scope: pass 0:" "$W/obs.err" || { echo "NO PASS0"; kill $OBS; exit 2; }
echo "observer pass0 ok"
# long-lived anchor: 1 call/s slot lister, self-limited
python3 "$FIXDIR/soft_call_1s.py" /usr/lib64/pkcs11/libsofthsm2.so 1.0 150 >"$W/softcall.log" 2>&1 &
SOFT=$!; spawn_rec softcall $SOFT
# tools loop: 18 iterations x ~5s (~95s), alternate list/sign
(
  for n in $(seq 1 18); do
    if [ $((n % 2)) = 1 ]; then
      PKCS11SPY_OUTPUT="$W/spy/tools-$n.log" pkcs11-tool --module $SPY \
        --list-objects --token-label cell6 --login --pin $PIN >"$W/spy/tools-$n.out" 2>&1 &
      pid=$!; spawn_rec tools-list $pid; wait $pid
    else
      PKCS11SPY_OUTPUT="$W/spy/tools-$n.log" pkcs11-tool --module $SPY \
        --sign --mechanism SHA256-RSA-PKCS --id 0001 --token-label cell6 \
        --login --pin $PIN --input-file "$W/data.bin" --output-file "$W/spy/tools-$n.sig" \
        >"$W/spy/tools-$n.out" 2>&1 &
      pid=$!; spawn_rec tools-sign $pid; wait $pid
    fi
    sleep 5
  done
) &
LOOP1=$!
# ssh loop: keygen -D every ~12s (~90s), ssh sign at iters 2/5/7
(
  for n in $(seq 1 7); do
    echo $PIN | PKCS11SPY_OUTPUT="$W/spy/keygen-$n.log" ssh-keygen -D $SPY \
      >"$W/spy/keygen-$n.out" 2>&1 &
    pid=$!; spawn_rec keygen $pid; wait $pid
    if [ $n = 2 ] || [ $n = 5 ] || [ $n = 7 ]; then
      : > "$S/sshd.log"
      SSH_ASKPASS="$S/askpass.sh" SSH_ASKPASS_REQUIRE=force DISPLAY=:none \
        PKCS11SPY_OUTPUT="$W/spy/sshsign-$n.log" \
        ssh -p "$PORT" -I $SPY -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile="$S/known_hosts" \
        -o PreferredAuthentications=publickey -o BatchMode=no \
        user@127.0.0.1 true </dev/null >"$W/spy/sshsign-$n.out" 2>&1 &
      pid=$!; spawn_rec ssh $pid; wait $pid
      echo "ssh $n rc=$? accepted=$(grep -c 'Accepted publickey' "$S/sshd.log")"
    fi
    sleep 12
  done
) &
LOOP2=$!
# browsers sequential: firefox then chromium, bare flows
export TASKDIR VENV FIXDIR PWBPATH
timeout -s KILL 150 "$VENV/bin/python" "$T/bin/cell5.py" --bare firefox "$IDX" "cell6-r$IDX" \
  >"$W/browser-ff.out" 2>&1; echo "firefox bare rc=$?"
timeout -s KILL 150 "$VENV/bin/python" "$T/bin/cell5.py" --bare chromium "$IDX" "cell6-r$IDX" \
  >"$W/browser-cr.out" 2>&1; echo "chromium bare rc=$?"
wait $LOOP1; wait $LOOP2
kill -TERM $SOFT 2>/dev/null; wait $SOFT 2>/dev/null
echo "softcall: $(grep -E '^(STOP|READY)' "$W/softcall.log" | tr '\n' ' ')"
wait $OBS; echo "observer rc=$?"
trap - EXIT; cleanup
echo "cell6 r$IDX done"
