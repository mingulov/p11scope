#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
# run-tree-vng.sh TESTBIN OUTDIR KERNEL — run the run-tree CLI
# cells as root inside one virtme-ng guest booted on KERNEL (a mainline
# tag such as v6.6.157) via scripts/ci/run-run-tree.sh, and judge the
# rows exactly like the host leg (the nine run-tree cells, each qualified
# or a declared intermittent failure).
#
# The guest shares the host rootfs read-only and hides /tmp and /var/tmp,
# so TESTBIN and OUTDIR must live under /home. Inside the guest the cells
# run with TMPDIR on a guest-local tmpfs: the shared 9p tree slows
# capture cells and remaps ownership. OUTDIR receives cells/results.jsonl,
# cells/summary.txt, one cells/<test>.log per cell, run.log, uname.txt,
# vng-console.log, vng-boot-diag.log and the staged kernel-config. The
# vng invocation runs under scripts/ci/vng-boot-watch.sh: host KVM is
# probed (advisory: a denied open only selects TCG) before the boot,
# and a guest that prints nothing and writes no uname.txt within
# VNG_BOOT_TIMEOUT_S (default 300) trips VNG_BOOT_TIMEOUT with
# diagnostics instead of riding the blind 1200s timeout.
#
# Guest-local inputs: before the cells run, scripts/ci/guest-stage-local.sh
# copies TESTBIN, the observer (its compiled-in CARGO_BIN_EXE_p11scope
# path), SoftHSM, softhsm2-util, sh/dash/sleep/touch, ld.so.cache and the ldd
# closure of all of them onto a guest tmpfs and bind-mounts the copies
# over their 9p paths: each 9p read is a slow round trip, and under load
# that latency (not the product) failed the arming cells. The helper
# byte-asserts every copy and fstype-asserts every path, and fails closed:
# a guest that cannot stage never runs the cells on 9p. The per-run proof
# is OUTDIR/guest-stage-local.proof; the harness judges it strictly (see
# the gate below). RUN_TREE_OBSERVER overrides the observer path; the
# default is the p11scope next to the test's target/<profile>/deps
# directory, and a test binary outside a deps/ directory is refused.
#
# The pre-arm witness needs the running kernel's LTO status from
# /boot/config-{release}, but the shared rootfs only carries the host's
# configs. The harness stages the booted kernel's config from the vng
# cache as OUTDIR/kernel-config and the guest installs it over a tmpfs
# /boot before the cells run; without it the witness stays unavailable
# and the exact-count cells fail. RUN_TREE_VNG_CACHE overrides the cache
# root for tests.
#
# Exit codes: 0 every cell passed; 1 a cell failed; 2 harness error
# (bad usage, vng failure, wrong guest kernel, missing results,
# missing kernel config);
# 77 a prerequisite is missing (vng not on PATH).
#
# Apt prerequisites on a GitHub ubuntu-26.04 runner (installed by the
# calling workflow, not here): busybox-static qemu-system-x86 qemu-utils
# seabios ipxe-qemu gcc (the cells compile their runtime workload in the
# guest) softhsm2 (the guest shares the runner rootfs, so the provider
# cells see the runner's SoftHSM install). virtme-ng comes from pipx at
# the workflow's pinned CI_VNG_VERSION.
set -u

[ $# -eq 3 ] || { echo "usage: run-tree-vng.sh TESTBIN OUTDIR KERNEL" >&2; exit 2; }
TESTBIN=$(realpath -e -- "$1") || exit 2
OUT=$2
KERNEL=$3
case "$KERNEL" in v[0-9]*.[0-9]*.[0-9]*|v[0-9].[0-9]|v[0-9].[0-9][0-9]) ;; *)
    echo "run-tree-vng.sh: use an explicit stock kernel release: $KERNEL" >&2; exit 2;;
esac
command -v vng >/dev/null || { echo "run-tree-vng.sh: vng not on PATH" >&2; exit 77; }
command -v python3 >/dev/null || { echo "run-tree-vng.sh: python3 not on PATH" >&2; exit 77; }
[ -x "$TESTBIN" ] || { echo "run-tree-vng.sh: test binary not executable: $TESTBIN" >&2; exit 2; }
if [ "${RUN_TREE_VNG_TEST:-0}" != 1 ]; then
    case "$TESTBIN:$OUT" in /tmp/*|/var/tmp/*|*:/tmp/*|*:/var/tmp/*)
        echo "run-tree-vng.sh: test binary and OUTDIR must be under /home" >&2; exit 2;;
    esac
fi
HERE=$(cd "$(dirname "$0")" && pwd) || exit 2
# shellcheck source=scripts/bpf-guest-release.sh
. "$HERE/../bpf-guest-release.sh" || exit 2
STAGER="$HERE/guest-stage-local.sh"
[ -x "$STAGER" ] || { echo "run-tree-vng.sh: guest stager missing: $STAGER" >&2; exit 2; }
# The observer the test binary drives is its build-time CARGO_BIN_EXE
# sibling: target/<profile>/p11scope beside target/<profile>/deps/.
if [ -n "${RUN_TREE_OBSERVER:-}" ]; then
    OBSERVER=$RUN_TREE_OBSERVER
elif [ "$(basename "$(dirname "$TESTBIN")")" = deps ]; then
    OBSERVER="$(dirname "$(dirname "$TESTBIN")")/p11scope"
else
    echo "run-tree-vng.sh: test binary is not under a cargo deps/ directory; set RUN_TREE_OBSERVER to the p11scope it drives: $TESTBIN" >&2
    exit 2
fi
if [ -f "$OBSERVER" ] && [ -x "$OBSERVER" ]; then
    OBSERVER=$(realpath -e -- "$OBSERVER") || exit 2
else
    echo "run-tree-vng.sh: observer not executable: $OBSERVER (set RUN_TREE_OBSERVER)" >&2; exit 2
fi
RUNNER="$HERE/run-run-tree.sh"
[ -x "$RUNNER" ] || { echo "run-tree-vng.sh: cell runner missing: $RUNNER" >&2; exit 2; }
WATCH="$HERE/vng-boot-watch.sh"
[ -x "$WATCH" ] || { echo "run-tree-vng.sh: boot watch missing: $WATCH" >&2; exit 2; }
umask 022; mkdir -p "$OUT" && chmod 755 "$OUT"; OUT=$(realpath -e -- "$OUT") || exit 2
# Stage the booted kernel's config for the guest LTO gate: the vng cache
# holds exactly one config per kernel tag.
VNG_CACHE="${RUN_TREE_VNG_CACHE:-$HOME/.cache/virtme-ng}"
shopt -s nullglob
configs=("$VNG_CACHE/$KERNEL/amd64/boot"/config-*)
shopt -u nullglob
if [ "${#configs[@]}" != 1 ]; then
    echo "run-tree-vng.sh: want exactly one kernel config for $KERNEL in $VNG_CACHE, found ${#configs[@]}" >&2
    exit 2
fi
cp -p "${configs[0]}" "$OUT/kernel-config" || exit 2
grep -q CONFIG_LTO "$OUT/kernel-config" || {
    echo "run-tree-vng.sh: staged kernel config lacks CONFIG_LTO for $KERNEL" >&2
    exit 2
}

# Single-quote a path for the guest shell.
q() {
    printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

# Owned runs drop to the harness-declared invoker (the
# qualify-public-cli.sh RUNUID/RUNGID precedent): the guest has no
# sudo session, so bake the invoking ids into the guest script as
# SUDO_UID/SUDO_GID. The observer still validates them against the
# shared passwd database and refuses anything unresolvable. A root
# invoker names no non-root account: refuse here instead of baking
# SUDO_UID=0 for the cells to refuse.
RUNUID=$(id -u) || exit 2
RUNGID=$(id -g) || exit 2
case "$RUNUID:$RUNGID" in
    0:*|*:0)
        echo "run-tree-vng.sh: run unprivileged so the guest cells have a non-root drop target (got $RUNUID:$RUNGID)" >&2
        exit 2
        ;;
esac

{
    printf '#!/bin/sh\nset -u\n'
    printf 'OUT=%s\nTESTBIN=%s\nRUNNER=%s\nSTAGER=%s\nOBSERVER=%s\n' "$(q "$OUT")" "$(q "$TESTBIN")" "$(q "$RUNNER")" "$(q "$STAGER")" "$(q "$OBSERVER")"
    printf '# The guest has no invoker login session: the harness-baked drop target.\n'
    printf 'export SUDO_UID=%s SUDO_GID=%s\n' "$(q "$RUNUID")" "$(q "$RUNGID")"
    cat <<'INNER_EOF'
uname -r > "$OUT/uname.txt"
[ "$(id -u)" = 0 ] || { echo "guest root required"; exit 2; }
# The witness LTO gate reads /boot/config-{release}; the shared rootfs
# only has the host's, so install the staged booted-kernel config over a
# guest-local /boot before the cells run.
mount -t tmpfs -o mode=755 tmpfs /boot || exit 2
cp "$OUT/kernel-config" "/boot/config-$(uname -r)" || exit 2
grep -q CONFIG_LTO "/boot/config-$(uname -r)" || exit 2
T=/tmp/runtree-work
mkdir -p "$T" && mount -t tmpfs -o mode=700,size=2G tmpfs "$T" || exit 2
# The owned child runs as the baked drop target, not as root: hand it
# the workdir or every workload exec fails with EACCES.
chown "$SUDO_UID:$SUDO_GID" "$T" || exit 2
df -T "$T" | tail -n 1
# Guest-local inputs (fail closed): the guest never runs cells on 9p.
set -- --proof "$OUT/guest-stage-local.proof" --work /tmp/guest-stage --softhsm \
    --bin "testbin=$TESTBIN" --bin "sh=$(command -v sh)" --bin "sleep=$(command -v sleep)" \
    --bin "touch=$(command -v touch)" --bin "softhsm2-util=$(command -v softhsm2-util)" \
    --bin-opt "dash=/usr/bin/dash"
set -- "$@" --bin "observer=$OBSERVER"
bash "$STAGER" "$@" || { echo "guest-stage-local failed"; exit 2; }
# The test resolves its observer from P11SCOPE_E2E_OBSERVER first, else a
# compile-time path: pin it to the exact staged and proved observer.
export P11SCOPE_E2E_OBSERVER="$OBSERVER"
TMPDIR="$T" "$RUNNER" "$TESTBIN" "$OUT/cells" > "$OUT/run.log" 2>&1
rc=$?
echo "cells-done runtree_exit=$rc"
INNER_EOF
} > "$OUT/inner.sh"

s=$(date +%s)
if ! "$WATCH" --marker "$OUT/uname.txt" --console "$OUT/vng-console.log" --diag "$OUT/vng-boot-diag.log" -- \
    timeout -k 30 1200 vng --run "$KERNEL" --user root --cpus 4 --memory 4G \
    --rwdir "$OUT" --exec "sh $OUT/inner.sh" < /dev/null; then
    echo "run-tree-vng.sh: vng run failed or timed out on $KERNEL (see $OUT/vng-console.log)" >&2
    exit 2
fi
wall=$(( $(date +%s) - s ))
runtree_exit=$(sed -n 's/^cells-done runtree_exit=//p' "$OUT/vng-console.log" | tail -n 1)
if [ -z "$runtree_exit" ]; then
    echo "run-tree-vng.sh: guest never finished on $KERNEL (see $OUT/vng-console.log)" >&2
    exit 2
fi
if [ ! -f "$OUT/uname.txt" ]; then
    echo "run-tree-vng.sh: no guest uname on $KERNEL" >&2
    exit 2
fi
release=$(cat "$OUT/uname.txt")
if release_ok "$KERNEL" "$release"; then
    echo "# guest release $release (expected $KERNEL)"
else
    echo "run-tree-vng.sh: guest booted $release, expected $KERNEL" >&2
    exit 2
fi
case "$runtree_exit" in
    0|1) ;;
    *)
        echo "run-tree-vng.sh: cell runner exited $runtree_exit on $KERNEL (see $OUT/run.log)" >&2
        exit 2
        ;;
esac
if [ ! -s "$OUT/cells/results.jsonl" ] || [ ! -s "$OUT/cells/summary.txt" ]; then
    echo "run-tree-vng.sh: guest produced no cell results on $KERNEL" >&2
    exit 2
fi
# The guest proof is typed evidence, judged strictly: every line an exact
# ok/skipped record (5/3 tab-separated fields, absolute path, 64-hex
# sha256, fstype exactly tmpfs), the last line exactly "STAGE-OK <n>" with
# n equal to the ok count, no STAGE-FAILED or stray line, unique paths,
# and the labelled inputs the cells read all present (testbin and observer
# at the harness's own paths). No proof, a malformed one or an incomplete
# one is a harness error, never a verdict.
PROOF="$OUT/guest-stage-local.proof"
if ! python3 -I - "$PROOF" "$TESTBIN" "$OBSERVER" <<'PY'
import re, sys
import hashlib
path, testbin, observer = sys.argv[1:4]
REQUIRED = ("testbin", "observer", "sh", "sleep", "touch", "softhsm2-util",
            "softhsm", "ld.so.cache", "lib")
LABELS = r"[A-Za-z0-9._-]+(?:,[A-Za-z0-9._-]+)*"
OK = re.compile(r"ok\t(" + LABELS + r")\t(/[^\t\n]+)\t([0-9a-f]{64})\ttmpfs")
SKIP = re.compile(r"skipped\t[A-Za-z0-9._-]+\t/[^\t\n]+")
LAST = re.compile(r"STAGE-OK ([1-9][0-9]*)")
try:
    text = open(path, encoding="utf-8").read()
except OSError as err:
    sys.exit(f"proof unreadable: {err}")
if not text.endswith("\n"):
    sys.exit("proof does not end in a newline")
lines = text[:-1].split("\n")
last = LAST.fullmatch(lines[-1])
if not last:
    sys.exit("last line is not exactly STAGE-OK <n>")
rows = []
for line in lines[:-1]:
    m = OK.fullmatch(line)
    if m:
        rows.append(m.groups())
    elif not SKIP.fullmatch(line):
        sys.exit("malformed proof line: %r" % line)
if int(last.group(1)) != len(rows):
    sys.exit("STAGE-OK count %s != %d ok rows" % (last.group(1), len(rows)))
paths = [r[1] for r in rows]
if len(paths) != len(set(paths)):
    sys.exit("duplicate staged path")
by_label = {}
sums = {}
for labels, p, digest in rows:
    sums[p] = digest
    for label in labels.split(","):
        by_label.setdefault(label, []).append(p)
for need in REQUIRED:
    if need not in by_label:
        sys.exit("required input not staged: " + need)
if by_label["testbin"] != [testbin]:
    sys.exit("testbin row is not %s" % testbin)
if by_label["observer"] != [observer]:
    sys.exit("observer row is not %s" % observer)
# The host-side inputs are the same bytes the guest reads: the proof's
# digest must equal the digest recomputed here, so a well-formed proof
# of other bytes (stale or substituted) is refused.
for what, host in (("testbin", testbin), ("observer", observer)):
    with open(host, "rb") as handle:
        want = hashlib.sha256(handle.read()).hexdigest()
    if sums[host] != want:
        sys.exit("%s digest in the proof is not the host file's" % what)
PY
then
    echo "run-tree-vng.sh: guest inputs were not staged on tmpfs on $KERNEL (see $PROOF)" >&2
    exit 2
fi
# The rows must be exactly the fourteen run-tree cells: a truncated or
# hand-edited file is a harness error, never a partial pass.
if ! python3 -I - "$OUT/cells/results.jsonl" <<'PY'
import json,sys
rows=[json.loads(line) for line in open(sys.argv[1]) if line.strip()]
want={'privileged_run_tree_shell_wrapper_shows_grandchild_calls',
      'privileged_run_tree_double_fork_shows_reparented_calls',
      'privileged_run_tree_outliving_child_is_disclosed',
      'privileged_run_tree_many_children_land_exact',
      'privileged_run_tree_unprearmed_shortlived_descendants_reach_high_coverage',
      'privileged_run_tree_unprearmed_shortlived_never_pause_still_learns',
      'privileged_run_tree_unprearmed_shortlived_auto_pause_holds_first_mappers',
      'privileged_run_tree_unprearmed_shortlived_parallel_never_pause_covers_waves',
      'privileged_run_tree_arming_exhaustion_still_stages_and_counts',
      'privileged_run_tree_non_member_provider_is_never_staged',
      'privileged_run_tree_pause_never_stops_no_child_or_grandchild',
      'privileged_run_tree_children_show_mechanisms_and_sessions',
      'privileged_run_tree_library_touched_in_a_container_is_counted_on',
      'privileged_run_tree_a_list_that_only_a_forked_child_got_is_told'}
ids=[row['cell'] for row in rows]
if len(ids) != len(set(ids)) or set(ids) != want:
    sys.exit('row set is not exactly the fourteen run-tree cells')
PY
then
    echo "run-tree-vng.sh: bad row set on $KERNEL (see $OUT/cells/results.jsonl)" >&2
    exit 2
fi
all_pass=$(python3 -I -c '
import json,sys
rows=[json.loads(line) for line in open(sys.argv[1]) if line.strip()]
# A declared intermittent failure (run-run-tree.sh EXPECTED_FAILURES)
# lands as a qualified pass or as a non-passing expected-failure row with
# a known signature; a passing expected-failure row is inconsistent.
def ok(row):
    if row["qualification"] == "expected-failure":
        return not row["pass"]
    return row["pass"] and row["qualification"] == "qualified"
print("yes" if all(ok(row) for row in rows) else "no")
' "$OUT/cells/results.jsonl")
if [ "$runtree_exit" -eq 0 ] && [ "$all_pass" = yes ]; then
    echo "run-tree-vng.sh: PASS on $KERNEL in ${wall}s ($OUT/cells/results.jsonl)"
    exit 0
fi
if [ "$runtree_exit" -eq 1 ] && [ "$all_pass" = no ]; then
    echo "run-tree-vng.sh: FAIL on $KERNEL in ${wall}s (see $OUT/cells/results.jsonl)" >&2
    exit 1
fi
# The runner's exit disagrees with its rows: inconsistent, not a verdict.
echo "run-tree-vng.sh: runner exited $runtree_exit with all_pass=$all_pass on $KERNEL" >&2
exit 2
