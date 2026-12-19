#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# usage: capture-oracle.sh <scratch-dir> <corpus-dir>
# Capture tests/corpus/*.txt from base aa0b9aaf8 (v0.8.1; see oracle/README.md).
# The scratch tree is built by git archive (never committed); shims apply
# there only. Cargo runs through P11_LOCK_BIN (default below) with the
# caller's TMPDIR; the script refuses a memory-backed TMPDIR prefix.
# ORACLE_RESUME=1 reuses an existing scratch tree (setup already applied).
set -eu

BASE=aa0b9aaf8
P11_LOCK_BIN=${P11_LOCK_BIN:-/home/user/src/m/p11scope-ws/muse/bin/p11-lock}
# Remote output forwarding has truncated the stream tail (losing whole
# oracle lines); capture locally unless the caller overrides.
P11_LOCK_REMOTE_TEST=${P11_LOCK_REMOTE_TEST:-0}
export P11_LOCK_REMOTE_TEST
SCRATCH=${1:?usage: capture-oracle.sh <scratch-dir> <corpus-dir>}
CORPUS=${2:?usage: capture-oracle.sh <scratch-dir> <corpus-dir>}

case "${TMPDIR:-}" in
    ""|/tmp|/tmp/*|/dev/shm|/dev/shm/*)
        echo "capture-oracle: refuse TMPDIR '${TMPDIR:-unset}' (memory-backed or unset)" >&2
        exit 2
        ;;
esac
if [ -e "$SCRATCH" ] && [ "${ORACLE_RESUME:-0}" != 1 ]; then
    echo "capture-oracle: refusing existing $SCRATCH (remove it first)" >&2
    exit 2
fi

CRATE=$(CDPATH= cd -P "$(dirname "$0")/.." && pwd)
WORKTREE=$(CDPATH= cd -P "$CRATE/../../.." && pwd)
cd "$WORKTREE"
git rev-parse --verify --quiet "$BASE^{commit}" >/dev/null \
    || { echo "capture-oracle: base $BASE missing" >&2; exit 2; }
if git grep -l "oracle_elf_" "$BASE" -- src/ | grep -q .; then
    echo "capture-oracle: base already has oracle_elf_ tests" >&2
    exit 2
fi

if [ "${ORACLE_RESUME:-0}" = 1 ]; then
    [ -f "$SCRATCH/src/oracle_elf_needed.rs" ] \
        || { echo "capture-oracle: resume needs a set-up scratch" >&2; exit 2; }
else
mkdir -p "$SCRATCH"
git archive "$BASE" >"$SCRATCH.tar" || { echo "capture-oracle: git archive failed" >&2; exit 2; }
tar -x -f "$SCRATCH.tar" -C "$SCRATCH" || { echo "capture-oracle: extract failed" >&2; exit 2; }
rm -f "$SCRATCH.tar"
[ -f "$SCRATCH/src/lib.rs" ] || { echo "capture-oracle: no src/lib.rs after extract" >&2; exit 2; }
# Prepared (gitignored) patched-dependency sources: identical base, so
# identical inputs; the wrapper's hash checks still validate them.
cp -r "$WORKTREE/third-party/src" "$SCRATCH/third-party/src"
cp "$CRATE/tests/support/fixture.rs" "$SCRATCH/src/oracle_fixture.rs"
cp "$CRATE/oracle/src/oracle_elf_needed.rs" "$SCRATCH/src/oracle_elf_needed.rs"
cp "$CRATE/oracle/src/oracle_engine_elf.rs" "$SCRATCH/src/discovery/oracle_engine_elf.rs"
cp "$CRATE/oracle/src/oracle_engine_layout.rs" "$SCRATCH/src/discovery/oracle_engine_layout.rs"
cp "$CRATE/oracle/src/oracle_fanotify_elf.rs" "$SCRATCH/src/oracle_fanotify_elf.rs"
cp "$CRATE/oracle/src/oracle_run_elf.rs" "$SCRATCH/src/oracle_run_elf.rs"
printf '\n#[cfg(test)]\nmod oracle_fixture;\n#[cfg(test)]\nmod oracle_elf_needed;\n' >>"$SCRATCH/src/lib.rs"
printf '\n#[cfg(test)]\n#[path = "oracle_engine_elf.rs"]\nmod oracle_engine_elf;\n' >>"$SCRATCH/src/discovery/engine.rs"
printf '\n#[cfg(test)]\n#[path = "oracle_engine_layout.rs"]\nmod oracle_engine_layout;\n' >>"$SCRATCH/src/discovery/engine.rs"
printf '\n#[cfg(test)]\n#[path = "oracle_fanotify_elf.rs"]\nmod oracle_fanotify_elf;\n' >>"$SCRATCH/src/fanotify.rs"
printf '\n#[cfg(test)]\n#[path = "oracle_run_elf.rs"]\nmod oracle_run_elf;\n' >>"$SCRATCH/src/run.rs"
fi

cd "$SCRATCH"
run=0
prev=""
while [ "$run" -lt 3 ]; do
    run=$((run + 1))
    out="$SCRATCH/oracle-run$run.txt"
    # shellcheck disable=SC2086
    "$P11_LOCK_BIN" cargo test -p p11scope --lib ${ORACLE_OFFLINE:---offline} oracle_elf_ -- --nocapture \
        >"$out" 2>&1 || {
        echo "capture-oracle: run $run failed; see $out" >&2
        exit 1
    }
    grep "^ORACLE|" "$out" | LC_ALL=C sort >"$out.oracle"
    echo "capture-oracle: run $run ORACLE lines: $(wc -l <"$out.oracle")"
    # Completeness: every suite must contribute its full case list, and
    # every line must be well-formed (a truncated stream fails here).
    for suite in needed interp strtab launch loader_state layout; do
        case $suite in
            needed) want=35 ;;
            interp) want=34 ;;
            strtab) want=30 ;;
            launch) want=13 ;;
            loader_state) want=8 ;;
            layout) want=3 ;;
        esac
        got=$(grep -c "^ORACLE|$suite|" "$out.oracle" || true)
        [ "$got" -eq "$want" ] || {
            echo "capture-oracle: run $run suite $suite has $got lines, want $want" >&2
            exit 1
        }
    done
    if grep -v "^ORACLE|\(needed\|interp\|strtab\|launch\|loader_state\|layout\)|[^|]*|[^|]*|[0-9a-f]*|\(OK\|ERR\)|" "$out.oracle" | grep -q .; then
        echo "capture-oracle: run $run has malformed lines:" >&2
        grep -v "^ORACLE|\(needed\|interp\|strtab\|launch\|loader_state\|layout\)|[^|]*|[^|]*|[0-9a-f]*|\(OK\|ERR\)|" "$out.oracle" | cut -c1-120 >&2
        exit 1
    fi
    if [ -n "$prev" ] && ! cmp -s "$prev" "$out.oracle"; then
        echo "capture-oracle: run $run differs from run $((run - 1))" >&2
        exit 1
    fi
    prev="$out.oracle"
done

mkdir -p "$CORPUS"
gcc_version=$(gcc --version | head -1)
for suite in needed interp strtab launch loader_state layout; do
    target="$CORPUS/$suite.txt"
    lines=$(grep "^ORACLE|$suite|" "$prev" | LC_ALL=C sort)
    count=$(printf '%s\n' "$lines" | grep -c "^ORACLE|")
    {
        echo "# SPDX-License-Identifier: GPL-3.0-or-later"
        echo "# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>"
        echo "# suite: $suite; base: $BASE"
        case $suite in
            needed) echo "# limits: analysis=1048576 capture=67108864 names=255" ;;
        esac
        echo "# gcc: $gcc_version"
        echo "# cases: $count"
        printf '%s\n' "$lines"
    } >"$target"
    echo "capture-oracle: wrote $target ($count cases)"
done
