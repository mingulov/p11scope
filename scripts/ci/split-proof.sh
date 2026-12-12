#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# split-proof.sh: the split-lane light gate (plan r1 5.1, hosted row).
# Subcommands: source-set | ledger [--baseline FILE] | movecheck [--base REF].
# The config matrix lives in split-proof.yml until v073-regtools lands
# architecture/check-configs.toml. Run from the repository root.
# SPLIT_CARGO, SPLIT_TOOLCHAIN and SPLIT_TARGET_DIR adapt to the runner;
# SPLIT_REFUSALS_PIN carries the workflow's allowlist epoch hash (required
# by movecheck). SPLIT_EXTRA_FILES and SPLIT_LEDGER_TOOL are local red-proof
# hooks, refused when GITHUB_ACTIONS=true.
set -eu
export LC_ALL=C
if [ "${GITHUB_ACTIONS:-}" = "true" ] && { [ -n "${SPLIT_EXTRA_FILES:-}" ] || [ -n "${SPLIT_LEDGER_TOOL:-}" ]; }; then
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
cmd_movecheck() { # every lane commit that claims a split verifies move-only
    ref=dev/v0.8.0-on-main
    if [ "${1:-}" = "--base" ]; then
        ref=${2:?}
        shift 2
    fi
    if [ $# -gt 0 ]; then echo "usage: $0 movecheck [--base REF]" >&2; exit 2; fi
    git rev-parse --verify --quiet "$ref" >/dev/null || { echo "split-proof movecheck: base $ref is not available (fetch it first)" >&2; exit 1; }
    base=$(git merge-base HEAD "$ref") || { echo "split-proof movecheck: no merge base of HEAD with $ref" >&2; exit 1; }
    # A commit claims a split when it adds a .rs file whose third line is a
    # valid split-from header, or renames one with edits; movecheck then
    # validates strictly. Commits that claim nothing are listed and skipped:
    # the gate proves splits move-only the way the split lanes ran the tool
    # (one base..head check per split commit), not that every lane edit is
    # a move. Missing or malformed headers on split-shaped adds, merges
    # touching Rust, and any repository inspection error fail closed.
    # Already-merged splits the tool refuses stay exact-matched in the
    # allowlist (full SHA, refusal kind, lane proof) pinned by content hash;
    # violations, unlisted refusals, kind mismatches, stale rows, obsolete
    # rows and allowlist growth all fail.
    TAB=$(printf '\t')
    allow=architecture/movecheck-refusals.tsv
    epoch_rows=22
    pin=${SPLIT_REFUSALS_PIN:-}
    case "$pin" in '') echo "split-proof movecheck: SPLIT_REFUSALS_PIN is not set (the workflow pins the allowlist hash)" >&2; exit 1 ;; esac
    case "$pin" in *[!0-9a-f]*|'') echo "split-proof movecheck: SPLIT_REFUSALS_PIN is not hex" >&2; exit 1 ;; esac
    [ "${#pin}" -eq 64 ] || { echo "split-proof movecheck: SPLIT_REFUSALS_PIN is not a sha256 hex digest" >&2; exit 1; }
    [ -f "$allow" ] || { echo "split-proof movecheck: no $allow" >&2; exit 1; }
    gothash=$(sha256sum <"$allow" | cut -d' ' -f1)
    [ "$gothash" = "$pin" ] || { echo "split-proof movecheck: $allow differs from the pinned epoch (want $pin, got $gothash); removals update the pin in split-proof.yml in the same commit" >&2; exit 1; }
    : >"$WORK/rows"
    while IFS= read -r line || [ -n "$line" ]; do
        case "$line" in ''|'#'*) continue ;; esac
        sha=${line%%"$TAB"*}
        rest=${line#*"$TAB"}
        kind=${rest%%"$TAB"*}
        proof=${rest#*"$TAB"}
        case "$rest" in "$line") echo "split-proof movecheck: malformed row (want sha<tab>kind<tab>proof): $line" >&2; exit 1 ;; esac
        case "$proof" in "$rest") echo "split-proof movecheck: malformed row (want sha<tab>kind<tab>proof): $line" >&2; exit 1 ;; esac
        case "$proof" in *"$TAB"*) echo "split-proof movecheck: malformed row (want sha<tab>kind<tab>proof): $line" >&2; exit 1 ;; esac
        case "$sha" in *[!0-9a-f]*|'') echo "split-proof movecheck: malformed row SHA: $line" >&2; exit 1 ;; esac
        [ "${#sha}" -eq 40 ] || { echo "split-proof movecheck: row SHA is not full-length: $line" >&2; exit 1; }
        [ -n "$kind" ] || { echo "split-proof movecheck: row has an empty kind: $line" >&2; exit 1; }
        ppath=${proof%:*}; pline=${proof##*:}
        [ -n "$ppath" ] && [ "$ppath" != "$proof" ] || { echo "split-proof movecheck: row proof is not path:line: $line" >&2; exit 1; }
        case "$pline" in ''|*[!0-9]*) echo "split-proof movecheck: row proof is not path:line: $line" >&2; exit 1 ;; esac
        [ "$pline" -gt 0 ] || { echo "split-proof movecheck: row proof is not path:line: $line" >&2; exit 1; }
        printf '%s\n' "$line" >>"$WORK/rows"
    done <"$allow"
    dup=$(cut -f1 "$WORK/rows" | sort | uniq -d)
    [ -z "$dup" ] || { echo "split-proof movecheck: duplicate row(s): $dup" >&2; exit 1; }
    rows=$(grep -c . "$WORK/rows" || true)
    [ "$rows" -le "$epoch_rows" ] || { echo "split-proof movecheck: allowlist grew to $rows rows (epoch is $epoch_rows); rows may only be removed" >&2; exit 1; }
    echo "split-proof movecheck: allowlist rows=$rows pin=sha256:$(printf '%s' "$pin" | cut -c1-12)... ok"
    git rev-list --reverse "$base..HEAD" >"$WORK/lane"
    total=$(grep -c . "$WORK/lane" || true)
    claims=0; verified=0; allowed=0; skipped=0; failed=0
    while IFS= read -r line || [ -n "$line" ]; do
        [ -n "$line" ] || continue
        sha=${line%%"$TAB"*}
        grep -q -x -F -e "$sha" "$WORK/lane" || { echo "split-proof movecheck: stale row: $sha is not in the checked range $base..HEAD" >&2; failed=$((failed + 1)); }
    done <"$WORK/rows"
    run_cargo "build --locked --offline --manifest-path crates/devtools/movecheck/Cargo.toml"
    bin=$CARGO_TARGET_DIR/debug/movecheck
    [ -x "$bin" ] || { echo "split-proof movecheck: $bin is not executable after the build" >&2; exit 1; }
    while IFS= read -r c || [ -n "$c" ]; do
        [ -n "$c" ] || continue
        short=$(git rev-parse --short "$c")
        if git rev-parse --verify --quiet "$c^2" >/dev/null 2>&1; then
            if added=$(git diff --name-only "$c^1" "$c" -- '*.rs' 2>"$WORK/merge.err"); then
                if [ -n "$added" ]; then
                    echo "split-proof movecheck: merge $short touches .rs files; keep the lane linear (rebase instead)" >&2
                    failed=$((failed + 1))
                fi
            else
                echo "split-proof movecheck: merge $short: cannot list merge changes" >&2
                cat "$WORK/merge.err" >&2
                failed=$((failed + 1))
            fi
            continue
        elif ! git rev-parse --verify --quiet "$c^1" >/dev/null 2>&1; then
            echo "split-proof movecheck: $short: cannot inspect commit parents" >&2
            failed=$((failed + 1))
            continue
        fi
        git show --format= --name-status --find-renames=50% "$c" -- '*.rs' >"$WORK/ns" || { echo "split-proof movecheck: $short: cannot list commit changes" >&2; failed=$((failed + 1)); continue; }
        : >"$WORK/added"; : >"$WORK/modified"; forceclaim=0
        while IFS= read -r ns || [ -n "$ns" ]; do
            st=${ns%%"$TAB"*}; paths=${ns#*"$TAB"}
            case "$st" in
                A) printf '%s\n' "$paths" >>"$WORK/added" ;;
                M) printf '%s\n' "$paths" >>"$WORK/modified" ;;
                R[0-9]*)
                    score=${st#R}; new=${paths#*"$TAB"}; old=${paths%%"$TAB"*}
                    case "$new" in *.rs) ;; *) continue ;; esac
                    if [ "$score" = "100" ]; then
                        echo "split-proof movecheck: $short pure rename R100 $old -> $new (byte-identical, no check needed)"
                    else
                        forceclaim=1
                        echo "split-proof movecheck: $short rename with edits R$score $old -> $new claims a check"
                    fi ;;
            esac
        done <"$WORK/ns"
        claimed=0; badheader=0
        while IFS= read -r f || [ -n "$f" ]; do
            [ -n "$f" ] || continue
            git show "$c:$f" >"$WORK/blob" 2>"$WORK/show.err" || { echo "split-proof movecheck: $short: added file $f is unreadable" >&2; cat "$WORK/show.err" >&2; failed=$((failed + 1)); badheader=1; continue; }
            hdr=$(sed -n '3p' "$WORK/blob")
            case "$hdr" in
                '//! split-from: '?*) claimed=$((claimed + 1)) ;;
                *split-from*)
                    echo "split-proof movecheck: $short FAILED: added $f has a malformed split-from header (line 3: $hdr)" >&2
                    failed=$((failed + 1)); badheader=1 ;;
                *)
                    dir=${f%/*}; stem=${dir##*/}; root=${dir%/*}/$stem.rs
                    if grep -q -x -F -e "$root" "$WORK/modified"; then
                        echo "split-proof movecheck: $short FAILED: added $f sits under modified $root without a split-from header" >&2
                        failed=$((failed + 1)); badheader=1
                    fi ;;
            esac
        done <"$WORK/added"
        if [ "$forceclaim" -ne 0 ]; then
            claimed=$((claimed + 1))
        fi
        if [ "$badheader" -ne 0 ]; then
            continue
        fi
        if [ "$claimed" -eq 0 ]; then
            skipped=$((skipped + 1))
            touched=$(git show --format= --name-only "$c" -- '*.rs' | grep -c . || true)
            echo "split-proof movecheck: $short no split claim ($touched .rs files, skipped)"
            continue
        fi
        claims=$((claims + 1))
        row=$(grep -e "^$c$TAB" "$WORK/rows" || true)
        if "$bin" --base "$c^" --head "$c" >"$WORK/mc.log" 2>&1; then
            if [ -n "$row" ]; then
                failed=$((failed + 1))
                rkind=${row#*"$TAB"}; rkind=${rkind%%"$TAB"*}
                echo "split-proof movecheck: $short verifies MOVE-ONLY but is still listed in $allow; remove its row (rows only shrink)" >&2
                if [ "$rkind" = '`#[path]` attribute in a compared file (loader unmodeled)' ]; then
                    echo "split-proof movecheck: $short: 81-T1 removes the \`#[path]\` rows (movecheck follows #[path], branch task/v081-t1-movecheck-path)" >&2
                fi
            else
                verified=$((verified + 1))
                verdict=$(grep '^verdict: ' "$WORK/mc.log" | tail -1)
                moved=$(grep '^moved: ' "$WORK/mc.log" | tail -1)
                echo "split-proof movecheck: $short MOVE-ONLY ($moved, $verdict)"
            fi
        else
            rc=$?
            if [ "$rc" -eq 1 ]; then
                failed=$((failed + 1))
                echo "split-proof movecheck: $short FAILED with violations (exit 1):" >&2
                cat "$WORK/mc.log" >&2
            else
                err=$(grep -m1 '^movecheck: error: ' "$WORK/mc.log" || true)
                case "$err" in
                    'movecheck: error: unsupported construct '*)
                        found=${err#movecheck: error: unsupported construct }
                        found=$(printf '%s' "$found" | sed 's/ at .*:[0-9][0-9]*$//') ;;
                    *)
                        failed=$((failed + 1))
                        echo "split-proof movecheck: $short FAILED with a processing error (exit $rc): $err" >&2
                        cat "$WORK/mc.log" >&2
                        continue ;;
                esac
                if [ -z "$row" ]; then
                    failed=$((failed + 1))
                    echo "split-proof movecheck: $short FAILED with an unlisted refusal (exit $rc): $err" >&2
                    cat "$WORK/mc.log" >&2
                else
                    rkind=${row#*"$TAB"}; rkind=${rkind%%"$TAB"*}
                    rproof=${row#*"$TAB"}; rproof=${rproof#*"$TAB"}
                    if [ "$found" = "$rkind" ]; then
                        allowed=$((allowed + 1))
                        echo "split-proof movecheck: $short ALLOWED (listed refusal: $found; proof: $rproof)"
                    else
                        failed=$((failed + 1))
                        echo "split-proof movecheck: $short FAILED: refusal class differs from its row (exit $rc)" >&2
                        echo "split-proof movecheck: $short row: $rkind" >&2
                        echo "split-proof movecheck: $short got: $found" >&2
                        cat "$WORK/mc.log" >&2
                    fi
                fi
            fi
        fi
    done <"$WORK/lane"
    echo "split-proof movecheck: base=$base lane=$total claimed=$claims verified=$verified allowed=$allowed skipped=$skipped failed=$failed"
    [ "$failed" -eq 0 ]
}
case "${1:-}" in
    source-set) shift; cmd_source_set "$@" ;;
    ledger) shift; cmd_ledger "$@" ;;
    movecheck) shift; cmd_movecheck "$@" ;;
    *) echo "usage: $0 {source-set|ledger|movecheck}" >&2; exit 2 ;;
esac
