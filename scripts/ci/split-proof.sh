#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# split-proof.sh: the split-lane light gate (plan r1 5.1, hosted row).
# Subcommands: source-set | ledger [--baseline FILE] | movecheck. The config
# matrix lives in split-proof.yml until v073-regtools lands
# architecture/check-configs.toml. Run from the repository root.
# SPLIT_CARGO, SPLIT_TOOLCHAIN and SPLIT_TARGET_DIR adapt to the runner;
# SPLIT_EXTRA_FILES, SPLIT_LEDGER_TOOL and SPLIT_MOVECHECK_TOOL are local
# red-proof hooks, refused when GITHUB_ACTIONS=true.
set -eu
export LC_ALL=C
if [ "${GITHUB_ACTIONS:-}" = "true" ] && { [ -n "${SPLIT_EXTRA_FILES:-}" ] || [ -n "${SPLIT_LEDGER_TOOL:-}" ] || [ -n "${SPLIT_MOVECHECK_TOOL:-}" ]; }; then
    echo "split-proof: local test hooks are refused in CI" >&2
    exit 1
fi
CARGO_BIN=${SPLIT_CARGO:-cargo}
TOOLCHAIN=${SPLIT_TOOLCHAIN:-$(cat .release-rust-version)}
export CARGO_TARGET_DIR="${SPLIT_TARGET_DIR:-target}"
ROOT=$(git rev-parse --show-toplevel)
cd "$ROOT"
WORK=${TMPDIR:?}/split-proof-$$
mkdir -p "$WORK"
trap 'rm -rf "$WORK"' EXIT INT TERM
run_cargo() { # $1: cargo command line, word-split
    # shellcheck disable=SC2086
    "$CARGO_BIN" "+$TOOLCHAIN" $1
}
cmd_source_set() { # tracked in-scope .rs files are all compiled; the lib set is exactly the non-test set
    git ls-files -z -- '*.rs' >"$WORK/nul"
    tr '\0' '\n' <"$WORK/nul" >"$WORK/rs"
    git ls-files -- build.rs >>"$WORK/rs"
    grep -E '^(src/|tests/|crates/discover/|crates/manifest/|crates/bpf-multi/|build\.rs$)' "$WORK/rs" | grep -v '^tests/fixtures/' >"$WORK/univ" || true
    # Proof-gated exceptions, compiled only under P11SCOPE_JOURNAL_PROOF=1 /
    # P11SCOPE_IMAGE_BANK_PROOF=1 (privileged campaign), never in this build.
    printf '%s\n' 'src/semantics_objects/journal/root_proof_tests.rs' 'src/attach/image_bank_proof.rs' >"$WORK/exc"
    grep -v -x -F -f "$WORK/exc" "$WORK/univ" >"$WORK/univ2" || true
    mv "$WORK/univ2" "$WORK/univ"
    if [ -n "${SPLIT_EXTRA_FILES:-}" ]; then
        printf '%s\n' "$SPLIT_EXTRA_FILES" >>"$WORK/univ"
    fi
    sort -u -o "$WORK/univ" "$WORK/univ"
    [ -s "$WORK/univ" ] || { echo "split-proof source-set: empty universe" >&2; exit 1; }
    run_cargo "clean --locked -p p11scope -p p11scope-discover -p p11scope-manifest -p p11scope-bpf-multi"
    run_cargo "test --locked --offline --workspace --no-run --message-format=json" >"$WORK/artifacts.json"
    for d in "$CARGO_TARGET_DIR"/debug/deps/*.d "$CARGO_TARGET_DIR"/debug/build/*/*.d; do
        [ -e "$d" ] || continue
        sed -e ':a' -e 'N' -e '$!ba' -e 's/\\\n/ /g' -e 's/^[^:]*: //' "$d"
    done | tr -s '[:space:]' '\n' | grep '\.rs$' | sed "s|^$ROOT/||" | grep -v '^/' | grep -v -E '(^|/)\.\.(/|$)' | sort -u >"$WORK/compiled"
    comm -23 "$WORK/univ" "$WORK/compiled" >"$WORK/orphans"
    fail=0
    if [ -s "$WORK/orphans" ]; then
        sed 's/^/split-proof source-set: orphan: /' "$WORK/orphans" >&2
        fail=1
    fi
    meta=$(grep -o 'libp11scope-[A-Za-z0-9]*\.rlib' "$WORK/artifacts.json" | sort -u)
    meta=${meta#lib}
    libd=$CARGO_TARGET_DIR/debug/deps/${meta%.rlib}.d
    [ -f "$libd" ] || { echo "split-proof source-set: no single p11scope rlib dep-info for ${meta:-<none>}" >&2; exit 1; }
    sed -e ':a' -e 'N' -e '$!ba' -e 's/\\\n/ /g' -e 's/^[^:]*: //' "$libd" | tr -s '[:space:]' '\n' | grep '\.rs$' | sed "s|^$ROOT/||" | grep -v '^/' | grep -v -E '(^|/)\.\.(/|$)' | grep '^src/' | sort -u >"$WORK/libsrc"
    # Test paths: plan r1 T4 patterns plus the test-only files matching none
    # (listed once from dep-info at v0.7.2). src/test_support/** is NOT test
    # only: tests/prearm_witness_cli.rs links p11scope::test_support from the
    # production lib. v073-readers-r1 owns architecture/test-paths.txt: one
    # entry per line, '#' comments, entries with '*?[' are find -path
    # patterns ('**' equals '*'), others exact repo-relative paths.
    cat >"$WORK/testpaths" <<'EOF'
**/tests.rs
**/tests/**
**/*_tests.rs
**/*_tests/**
**/*_cells.rs
**/*_cells/**
src/caller_metadata/runtime/job_test_support.rs
src/attach/native_retirement_fixture.rs
src/inventory/semantics/joint_cells.rs
src/discovery/test_subject.rs
src/first_use_probe.rs
src/first_use_probe/native.rs
src/fixture_guard.rs
src/test_alloc.rs
src/metrics/k0_live_cells.rs
src/run/root_fence_runtime.rs
src/test_support/isolation.rs
EOF
    if [ -f architecture/test-paths.txt ]; then cp architecture/test-paths.txt "$WORK/testpaths"; fi
    : >"$WORK/patmatch"
    while IFS= read -r pat || [ -n "$pat" ]; do
        case "$pat" in ''|'#'*) continue ;; esac
        case "$pat" in *[*?[]*) (cd "$ROOT" && find . -path ./target -prune -o -path ./.git -prune -o -type f -path "./$pat" -print) ;; *) printf '%s\n' "$pat" ;; esac
    done <"$WORK/testpaths" | sed 's|^\./||' | sort -u >"$WORK/patmatch"
    grep '^src/' "$WORK/univ" | grep -v -x -F -f "$WORK/patmatch" | grep -v -x -F -e src/main.rs | sort -u >"$WORK/expected"
    out=$(comm -3 "$WORK/expected" "$WORK/libsrc")
    if [ -n "$out" ]; then
        printf '%s\n' "$out" | sed 's/^/split-proof source-set: libset: /' >&2
        fail=1
    fi
    echo "split-proof source-set: universe=$(grep -c . "$WORK/univ" || true) compiled=$(grep -c . "$WORK/compiled" || true) libsrc=$(grep -c . "$WORK/libsrc" || true) orphans=$(grep -c . "$WORK/orphans" || true)"
    [ "$fail" -eq 0 ]
}
cmd_ledger() { # strict lib ledger (default+P0); STUB until scripts/dev/test-ledger.py lands and this step is rewired
    tool=${SPLIT_LEDGER_TOOL:-scripts/dev/test-ledger.py}
    if [ -e "$tool" ]; then
        echo "split-proof ledger: $tool exists; rewire this step to it (plan r1 T5)" >&2
        exit 1
    fi
    base=
    case "${1:-}" in --baseline) base=${2:?} ;; '') ;; *) echo "usage: $0 ledger [--baseline FILE]" >&2; exit 2 ;; esac
    : >"$WORK/ledger"
    for cfg in default p0; do
        feat=""
        if [ "$cfg" = p0 ]; then feat="--no-default-features --features stub-object-attributes"; fi
        exe=$(run_cargo "test --locked --offline --lib --no-run --message-format=json $feat" | grep -o '"executable":"[^"]*"' | sed 's/^"executable":"//; s/"$//' | sort -u)
        [ "$(printf '%s\n' "$exe" | grep -c . || true)" -eq 1 ] || { echo "split-proof ledger: expected one $cfg lib test binary, got: $exe" >&2; exit 1; }
        "$exe" --list | sed -n 's/: test$//p' | sed "s/^/$cfg lib /" >>"$WORK/ledger"
        "$exe" --list --ignored | sed -n 's/: test$//p' | sed "s/^/$cfg lib /" >>"$WORK/ledger" || true
    done
    sort -u -o "$WORK/ledger" "$WORK/ledger"
    n=$(grep -c . "$WORK/ledger" || true)
    [ "$n" -gt 0 ] || { echo "split-proof ledger: empty listing" >&2; exit 1; }
    if [ -z "$base" ]; then echo "split-proof ledger: STUB (no test-ledger.py): $n lib tests listed (default+p0)"; exit 0; fi
    if [ ! -f "$base" ]; then cp "$WORK/ledger" "$base"; echo "split-proof ledger: recorded $n lib tests to $base"; exit 0; fi
    sort -u "$base" >"$WORK/base"
    out=$(comm -3 "$WORK/base" "$WORK/ledger")
    if [ -n "$out" ]; then
        printf '%s\n' "$out" | sed 's/^/split-proof ledger: diff: /' >&2
        echo "split-proof ledger: MISMATCH vs $base" >&2
        exit 1
    fi
    echo "split-proof ledger: identical to $base ($n lib tests)"
}
cmd_movecheck() { # STUB until crates/devtools/movecheck lands and this step is rewired
    tool=${SPLIT_MOVECHECK_TOOL:-crates/devtools/movecheck}
    if [ -e "$tool" ]; then
        echo "split-proof movecheck: $tool exists; rewire this step to it (plan r1 T5)" >&2
        exit 1
    fi
    echo "split-proof movecheck: STUB (no movecheck): ${GITHUB_SHA:-local} ${GITHUB_REF:-local}"
    git log --oneline -5
}
case "${1:-}" in
    source-set) shift; cmd_source_set "$@" ;;
    ledger) shift; cmd_ledger "$@" ;;
    movecheck) shift; cmd_movecheck "$@" ;;
    *) echo "usage: $0 {source-set|ledger|movecheck}" >&2; exit 2 ;;
esac
