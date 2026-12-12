#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# split-proof.sh: the split-lane light gate (plan r1 5.1, hosted row).
# Subcommands: source-set | ledger [--baseline FILE] | movecheck [--base REF].
# The config matrix lives in split-proof.yml until v073-regtools lands
# architecture/check-configs.toml. Run from the repository root.
# SPLIT_CARGO, SPLIT_TOOLCHAIN and SPLIT_TARGET_DIR adapt to the runner;
# SPLIT_REFUSALS_PIN and SPLIT_REFUSALS_EPOCH_PIN carry the workflow's
# allowlist pins (required by movecheck). SPLIT_EXTRA_FILES and
# SPLIT_LEDGER_TOOL are local red-proof hooks, refused when GITHUB_ACTIONS=true.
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
valid_sha256_pin() { # exactly one lowercase sha256 hex digest
    case "$1" in ''|*[!0-9a-f]*) return 1 ;; esac
    [ "${#1}" -eq 64 ]
}

parse_refusal_rows() { # $1: label, $2: input file, $3: validated data-row output
    label=$1 input=$2 output=$3
    : >"$output"
    while IFS= read -r line || [ -n "$line" ]; do
        case "$line" in ''|'#'*) continue ;; esac
        sha=${line%%"$TAB"*}
        rest=${line#*"$TAB"}
        kind=${rest%%"$TAB"*}
        proof=${rest#*"$TAB"}
        case "$rest" in "$line") echo "split-proof movecheck: malformed row in $label (want sha<tab>kind<tab>proof): $line" >&2; exit 1 ;; esac
        case "$proof" in "$rest") echo "split-proof movecheck: malformed row in $label (want sha<tab>kind<tab>proof): $line" >&2; exit 1 ;; esac
        case "$proof" in *"$TAB"*) echo "split-proof movecheck: malformed row in $label (want sha<tab>kind<tab>proof): $line" >&2; exit 1 ;; esac
        case "$sha" in *[!0-9a-f]*|'') echo "split-proof movecheck: malformed row SHA in $label: $line" >&2; exit 1 ;; esac
        [ "${#sha}" -eq 40 ] || { echo "split-proof movecheck: row SHA in $label is not full-length: $line" >&2; exit 1; }
        [ -n "$kind" ] || { echo "split-proof movecheck: row in $label has an empty kind: $line" >&2; exit 1; }
        ppath=${proof%:*}; pline=${proof##*:}
        [ -n "$ppath" ] && [ "$ppath" != "$proof" ] || { echo "split-proof movecheck: row proof in $label is not path:line: $line" >&2; exit 1; }
        case "$pline" in ''|*[!0-9]*) echo "split-proof movecheck: row proof in $label is not path:line: $line" >&2; exit 1 ;; esac
        if [ "$pline" -gt 0 ] 2>/dev/null; then :; else
            echo "split-proof movecheck: row proof in $label is not path:line: $line" >&2
            exit 1
        fi
        printf '%s\n' "$line" >>"$output"
    done <"$input"
    dup=$(cut -f1 "$output" | sort | uniq -d)
    [ -z "$dup" ] || { echo "split-proof movecheck: duplicate row(s) in $label: $dup" >&2; exit 1; }
}

cmd_movecheck() { # every lane commit structurally changing .rs files goes through movecheck
    ref=dev/v0.8.0-on-main
    if [ "${1:-}" = "--base" ]; then
        ref=${2:?}
        shift 2
    fi
    if [ $# -gt 0 ]; then echo "usage: $0 movecheck [--base REF]" >&2; exit 2; fi
    git rev-parse --verify --quiet "$ref" >/dev/null 2>&1 || { echo "split-proof movecheck: base $ref is not available (fetch it first)" >&2; exit 1; }
    if ! base=$(git merge-base HEAD "$ref" 2>"$WORK/git.err"); then
        echo "split-proof movecheck: no merge base of HEAD with $ref" >&2
        cat "$WORK/git.err" >&2
        exit 1
    fi
    # Structural routing is independent of headers and rename similarity:
    # rename detection is off, so a rename is always delete+add, and every
    # add/delete/typechange of a tracked .rs file invokes movecheck. The
    # split-from header is metadata consumed by movecheck, never the shell's
    # routing oracle; movecheck's header violations stay RED. Merges are
    # rejected before the tool under the linear-lane rule. Every repository
    # query status is checked explicitly: an inspection error is RED, never
    # evidence of a non-merge or of an untouched tree.
    # The approved refusals live in an immutable epoch file whose bytes are
    # pinned separately. The working allowlist must be byte-identical to
    # that epoch or a strict subset of its exact rows in order. Thus a pin
    # update can record a removal, but can never replace or add a row.
    TAB=$(printf '\t')
    allow=architecture/movecheck-refusals.tsv
    epochfile=architecture/movecheck-refusals-epoch.tsv
    epoch_rows_expected=22
    pin=${SPLIT_REFUSALS_PIN:-}
    epochpin=${SPLIT_REFUSALS_EPOCH_PIN:-}
    case "$pin" in '') echo "split-proof movecheck: SPLIT_REFUSALS_PIN is not set (the workflow pins the working allowlist hash)" >&2; exit 1 ;; esac
    case "$epochpin" in '') echo "split-proof movecheck: SPLIT_REFUSALS_EPOCH_PIN is not set (the workflow pins the immutable epoch hash)" >&2; exit 1 ;; esac
    valid_sha256_pin "$pin" || { echo "split-proof movecheck: SPLIT_REFUSALS_PIN is not a sha256 hex digest" >&2; exit 1; }
    valid_sha256_pin "$epochpin" || { echo "split-proof movecheck: SPLIT_REFUSALS_EPOCH_PIN is not a sha256 hex digest" >&2; exit 1; }
    if ! epochtouches=$(git log --full-history --format=%H --reverse "$base..HEAD" -- "$epochfile" 2>"$WORK/git.err"); then
        echo "split-proof movecheck: cannot inspect the immutable epoch history" >&2
        cat "$WORK/git.err" >&2
        exit 1
    fi
    if [ -n "$epochtouches" ]; then
        epochtouch_count=$(printf '%s\n' "$epochtouches" | grep -c . || true)
    else
        epochtouch_count=0
    fi
    if [ "$epochtouch_count" -gt 1 ]; then
        echo "split-proof movecheck: immutable epoch $epochfile changed in $epochtouch_count commits in $base..HEAD; it may only be created once" >&2
        exit 1
    fi
    if [ "$epochtouch_count" -eq 1 ]; then
        epochtouch=$(printf '%s\n' "$epochtouches" | sed -n '1p')
        if ! epochstatus=$(git diff --name-status --no-renames "$epochtouch^" "$epochtouch" -- "$epochfile" 2>"$WORK/git.err"); then
            echo "split-proof movecheck: cannot inspect the immutable epoch creation" >&2
            cat "$WORK/git.err" >&2
            exit 1
        fi
        if [ "$epochstatus" != "A$TAB$epochfile" ]; then
            echo "split-proof movecheck: immutable epoch $epochfile changed at $epochtouch; it may only be created once" >&2
            exit 1
        fi
    fi
    if ! git show "HEAD:$allow" >"$WORK/allow-file" 2>"$WORK/git.err"; then
        echo "split-proof movecheck: cannot read $allow at HEAD" >&2
        cat "$WORK/git.err" >&2
        exit 1
    fi
    if ! git show "HEAD:$epochfile" >"$WORK/epoch-file" 2>"$WORK/git.err"; then
        echo "split-proof movecheck: cannot read immutable epoch $epochfile at HEAD" >&2
        cat "$WORK/git.err" >&2
        exit 1
    fi
    gothash=$(sha256sum <"$WORK/allow-file" | cut -d' ' -f1)
    [ "$gothash" = "$pin" ] || { echo "split-proof movecheck: $allow differs from its pin (want $pin, got $gothash); removals update SPLIT_REFUSALS_PIN in split-proof.yml in the same commit" >&2; exit 1; }
    gotepochhash=$(sha256sum <"$WORK/epoch-file" | cut -d' ' -f1)
    [ "$gotepochhash" = "$epochpin" ] || { echo "split-proof movecheck: immutable epoch $epochfile differs from its pin (want $epochpin, got $gotepochhash); the epoch pin never changes" >&2; exit 1; }
    parse_refusal_rows "$epochfile" "$WORK/epoch-file" "$WORK/epoch-rows"
    parse_refusal_rows "$allow" "$WORK/allow-file" "$WORK/rows"
    epoch_rows=$(grep -c . "$WORK/epoch-rows" || true)
    rows=$(grep -c . "$WORK/rows" || true)
    [ "$epoch_rows" -eq "$epoch_rows_expected" ] || { echo "split-proof movecheck: immutable epoch holds $epoch_rows rows (want $epoch_rows_expected)" >&2; exit 1; }
    epochstate=byte-identical
    if ! cmp -s "$WORK/allow-file" "$WORK/epoch-file"; then
        epochstate="strict subset"
        if [ "$rows" -ge "$epoch_rows" ]; then
            echo "split-proof movecheck: $allow is not byte-identical to the epoch and is not a strict subset ($rows rows, epoch $epoch_rows)" >&2
            exit 1
        fi
        if ! outside=$(awk '
            NR==FNR { epoch[++epoch_count] = $0; next }
            {
                found = 0
                for (index = last + 1; index <= epoch_count; index++) {
                    if (epoch[index] == $0) { found = 1; last = index; break }
                }
                if (!found) print $0
            }
        ' "$WORK/epoch-rows" "$WORK/rows" 2>"$WORK/awk.err"); then
            echo "split-proof movecheck: cannot compare $allow with the immutable epoch" >&2
            cat "$WORK/awk.err" >&2
            exit 1
        fi
        if [ -n "$outside" ]; then
            printf '%s\n' "$outside" | sed 's/^/split-proof movecheck: row outside the immutable epoch or out of order: /' >&2
            exit 1
        fi
    fi
    echo "split-proof movecheck: allowlist rows=$rows epoch_rows=$epoch_rows epoch=$epochstate pins=sha256:$(printf '%s' "$pin" | cut -c1-12).../sha256:$(printf '%s' "$epochpin" | cut -c1-12)... ok"
    if ! git rev-list --reverse "$base..HEAD" >"$WORK/lane" 2>"$WORK/git.err"; then
        echo "split-proof movecheck: cannot list the checked range $base..HEAD" >&2
        cat "$WORK/git.err" >&2
        exit 1
    fi
    total=$(grep -c . "$WORK/lane" || true)
    checked=0; verified=0; allowed=0; skipped=0; failed=0
    while IFS= read -r line || [ -n "$line" ]; do
        [ -n "$line" ] || continue
        sha=${line%%"$TAB"*}
        grep -q -x -F -e "$sha" "$WORK/lane" || { echo "split-proof movecheck: stale row: $sha is not in the checked range $base..HEAD" >&2; failed=$((failed + 1)); }
    done <"$WORK/rows"
    if ! run_cargo "build --locked --offline --manifest-path crates/devtools/movecheck/Cargo.toml" >"$WORK/cargo.log" 2>&1; then
        echo "split-proof movecheck: cannot build movecheck" >&2
        cat "$WORK/cargo.log" >&2
        exit 1
    fi
    bin=$CARGO_TARGET_DIR/debug/movecheck
    [ -x "$bin" ] || { echo "split-proof movecheck: $bin is not executable after the build" >&2; exit 1; }
    while IFS= read -r c || [ -n "$c" ]; do
        [ -n "$c" ] || continue
        short=$(printf '%s' "$c" | cut -c1-12)
        if ! parentline=$(git rev-list --parents -n1 "$c" 2>"$WORK/git.err"); then
            echo "split-proof movecheck: $short: cannot inspect commit parents" >&2
            cat "$WORK/git.err" >&2
            failed=$((failed + 1))
            continue
        fi
        # Word-splitting is intended: rev-list prints only hex object names.
        # shellcheck disable=SC2086
        set -- $parentline
        if [ "${1:-}" != "$c" ]; then
            echo "split-proof movecheck: $short: malformed parent query output: $parentline" >&2
            failed=$((failed + 1))
            continue
        fi
        parent_count=$(($# - 1))
        if [ "$parent_count" -gt 1 ]; then
            if ! merge_rs=$(git diff --name-only "$c^1" "$c" -- '*.rs' 2>"$WORK/git.err"); then
                echo "split-proof movecheck: merge $short: cannot list merge changes" >&2
                cat "$WORK/git.err" >&2
                failed=$((failed + 1))
                continue
            fi
            if [ -n "$merge_rs" ]; then
                echo "split-proof movecheck: merge $short touches .rs files; keep the lane linear (rebase instead)" >&2
                failed=$((failed + 1))
            else
                skipped=$((skipped + 1))
                echo "split-proof movecheck: merge $short touches no .rs files, skipped"
            fi
            continue
        fi
        if [ "$parent_count" -eq 0 ]; then
            echo "split-proof movecheck: $short is a root commit; the per-commit movecheck base is unavailable" >&2
            failed=$((failed + 1))
            continue
        fi
        if ! git diff --name-status --no-renames "$c^" "$c" -- '*.rs' >"$WORK/ns" 2>"$WORK/git.err"; then
            echo "split-proof movecheck: $short: cannot list commit changes" >&2
            cat "$WORK/git.err" >&2
            failed=$((failed + 1))
            continue
        fi
        structural=0; badstatus=0; touched=0
        while IFS= read -r ns || [ -n "$ns" ]; do
            [ -n "$ns" ] || continue
            case "$ns" in
                *"$TAB"*) ;;
                *) echo "split-proof movecheck: $short: malformed name-status row: $ns" >&2; badstatus=1; continue ;;
            esac
            touched=$((touched + 1))
            st=${ns%%"$TAB"*}
            case "$st" in
                A|D|T) structural=1 ;;
                M) ;;
                *) echo "split-proof movecheck: $short: unexpected .rs status $st" >&2; badstatus=1 ;;
            esac
        done <"$WORK/ns"
        if [ "$badstatus" -ne 0 ]; then
            failed=$((failed + 1))
            continue
        fi
        if [ "$structural" -eq 0 ]; then
            skipped=$((skipped + 1))
            echo "split-proof movecheck: $short no structural .rs change ($touched .rs files, skipped)"
            continue
        fi
        checked=$((checked + 1))
        row=$(grep -e "^$c$TAB" "$WORK/rows" || true)
        if "$bin" --base "$c^" --head "$c" >"$WORK/mc.log" 2>&1; then
            if [ -n "$row" ]; then
                failed=$((failed + 1))
                echo "split-proof movecheck: $short verifies MOVE-ONLY but is still listed in $allow; remove its row (rows only shrink)" >&2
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
            elif [ "$rc" -ne 2 ]; then
                failed=$((failed + 1))
                echo "split-proof movecheck: $short FAILED with a processing error (exit $rc)" >&2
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
    echo "split-proof movecheck: base=$base lane=$total checked=$checked verified=$verified allowed=$allowed skipped=$skipped failed=$failed"
    [ "$failed" -eq 0 ]
}

case "${1:-}" in
    source-set) shift; cmd_source_set "$@" ;;
    ledger) shift; cmd_ledger "$@" ;;
    movecheck) shift; cmd_movecheck "$@" ;;
    *) echo "usage: $0 {source-set|ledger|movecheck}" >&2; exit 2 ;;
esac
