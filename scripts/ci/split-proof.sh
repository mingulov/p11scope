#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# split-proof.sh: the split-lane light gate (plan r1 5.1, hosted row).
# Subcommands: source-set | ledger [--baseline FILE] | movecheck.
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
    grep -E '^(src/|tests/|crates/discover/|crates/manifest/|crates/shared/scopekit-uprobe-multi/|build\.rs$)' "$WORK/rs" | grep -v '^tests/fixtures/' >"$WORK/univ" || true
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
    run_cargo "clean --locked -p p11scope -p p11scope-discover -p p11scope-manifest -p scopekit-uprobe-multi"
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

parse_nonmove_rows() { # $1: label, $2: input file, $3: validated data-row output
    label=$1 input=$2 output=$3
    : >"$output"
    while IFS= read -r line || [ -n "$line" ]; do
        case "$line" in ''|'#'*) continue ;; esac
        sha=${line%%"$TAB"*}
        reason=${line#*"$TAB"}
        case "$reason" in "$line") echo "split-proof movecheck: malformed row in $label (want sha<tab>reason): $line" >&2; exit 1 ;; esac
        case "$reason" in *"$TAB"*) echo "split-proof movecheck: malformed row in $label (want sha<tab>reason): $line" >&2; exit 1 ;; esac
        case "$sha" in *[!0-9a-f]*|'') echo "split-proof movecheck: malformed row SHA in $label: $line" >&2; exit 1 ;; esac
        [ "${#sha}" -eq 40 ] || { echo "split-proof movecheck: row SHA in $label is not full-length: $line" >&2; exit 1; }
        [ -n "$reason" ] || { echo "split-proof movecheck: row in $label has an empty reason: $line" >&2; exit 1; }
        printf '%s\n' "$line" >>"$output"
    done <"$input"
    dup=$(cut -f1 "$output" | sort | uniq -d)
    [ -z "$dup" ] || { echo "split-proof movecheck: duplicate row(s) in $label: $dup" >&2; exit 1; }
}

check_epoch_allowlist() { # verify one TSV allowlist against its immutable epoch; $1: allow, $2: epoch, $3: pin, $4: epoch pin, $5: expected rows, $6: parser, $7: file prefix, $8: pin env name, $9: epoch env name
    c_allow=$1 c_epoch=$2 c_pin=$3 c_epochpin=$4 c_expected=$5 c_parser=$6 c_prefix=$7 c_pinname=$8 c_epochname=$9
    case "$c_pin" in '') echo "split-proof movecheck: $c_pinname is not set (the workflow pins the working allowlist hash)" >&2; exit 1 ;; esac
    case "$c_epochpin" in '') echo "split-proof movecheck: $c_epochname is not set (the workflow pins the immutable epoch hash)" >&2; exit 1 ;; esac
    valid_sha256_pin "$c_pin" || { echo "split-proof movecheck: $c_pinname is not a sha256 hex digest" >&2; exit 1; }
    valid_sha256_pin "$c_epochpin" || { echo "split-proof movecheck: $c_epochname is not a sha256 hex digest" >&2; exit 1; }
    if ! c_touches=$(git log --full-history --format=%H --reverse "$base..HEAD" -- "$c_epoch" 2>"$WORK/git.err"); then
        echo "split-proof movecheck: cannot inspect the immutable epoch history" >&2
        cat "$WORK/git.err" >&2
        exit 1
    fi
    if [ -n "$c_touches" ]; then
        c_touch_count=$(printf '%s\n' "$c_touches" | grep -c . || true)
    else
        c_touch_count=0
    fi
    if [ "$c_touch_count" -gt 1 ]; then
        echo "split-proof movecheck: immutable epoch $c_epoch changed in $c_touch_count commits in $base..HEAD; it may only be created once" >&2
        exit 1
    fi
    if [ "$c_touch_count" -eq 1 ]; then
        c_touch=$(printf '%s\n' "$c_touches" | sed -n '1p')
        if ! c_status=$(git diff --name-status --no-renames "$c_touch^" "$c_touch" -- "$c_epoch" 2>"$WORK/git.err"); then
            echo "split-proof movecheck: cannot inspect the immutable epoch creation" >&2
            cat "$WORK/git.err" >&2
            exit 1
        fi
        if [ "$c_status" != "A$TAB$c_epoch" ]; then
            echo "split-proof movecheck: immutable epoch $c_epoch changed at $c_touch; it may only be created once" >&2
            exit 1
        fi
    fi
    if ! git show "HEAD:$c_allow" >"$WORK/$c_prefix-file" 2>"$WORK/git.err"; then
        echo "split-proof movecheck: cannot read $c_allow at HEAD" >&2
        cat "$WORK/git.err" >&2
        exit 1
    fi
    if ! git show "HEAD:$c_epoch" >"$WORK/$c_prefix-epoch-file" 2>"$WORK/git.err"; then
        echo "split-proof movecheck: cannot read immutable epoch $c_epoch at HEAD" >&2
        cat "$WORK/git.err" >&2
        exit 1
    fi
    c_got=$(sha256sum <"$WORK/$c_prefix-file" | cut -d' ' -f1)
    [ "$c_got" = "$c_pin" ] || { echo "split-proof movecheck: $c_allow differs from its pin (want $c_pin, got $c_got); removals update $c_pinname in split-proof.yml in the same commit" >&2; exit 1; }
    c_gotepoch=$(sha256sum <"$WORK/$c_prefix-epoch-file" | cut -d' ' -f1)
    [ "$c_gotepoch" = "$c_epochpin" ] || { echo "split-proof movecheck: immutable epoch $c_epoch differs from its pin (want $c_epochpin, got $c_gotepoch); the epoch pin never changes" >&2; exit 1; }
    # The parser holds a function name passed by the caller, never user input.
    # shellcheck disable=SC2086
    $c_parser "$c_epoch" "$WORK/$c_prefix-epoch-file" "$WORK/$c_prefix-epoch-rows"
    # shellcheck disable=SC2086
    $c_parser "$c_allow" "$WORK/$c_prefix-file" "$WORK/$c_prefix-rows"
    c_epoch_rows=$(grep -c . "$WORK/$c_prefix-epoch-rows" || true)
    c_rows=$(grep -c . "$WORK/$c_prefix-rows" || true)
    [ "$c_epoch_rows" -eq "$c_expected" ] || { echo "split-proof movecheck: immutable epoch holds $c_epoch_rows rows (want $c_expected)" >&2; exit 1; }
    c_state=byte-identical
    if ! cmp -s "$WORK/$c_prefix-file" "$WORK/$c_prefix-epoch-file"; then
        c_state="strict subset"
        if [ "$c_rows" -ge "$c_epoch_rows" ]; then
            echo "split-proof movecheck: $c_allow is not byte-identical to the epoch and is not a strict subset ($c_rows rows, epoch $c_epoch_rows)" >&2
            exit 1
        fi
        if ! c_outside=$(awk '
            NR==FNR { epoch[++epoch_count] = $0; next }
            {
                found = 0
                for (pos = last + 1; pos <= epoch_count; pos++) {
                    if (epoch[pos] == $0) { found = 1; last = pos; break }
                }
                if (!found) print $0
            }
        ' "$WORK/$c_prefix-epoch-rows" "$WORK/$c_prefix-rows" 2>"$WORK/$c_prefix-awk.err"); then
            echo "split-proof movecheck: cannot compare $c_allow with the immutable epoch" >&2
            cat "$WORK/$c_prefix-awk.err" >&2
            exit 1
        fi
        if [ -n "$c_outside" ]; then
            printf '%s\n' "$c_outside" | sed 's/^/split-proof movecheck: row outside the immutable epoch or out of order: /' >&2
            exit 1
        fi
    fi
    echo "split-proof movecheck: $c_allow rows=$c_rows epoch_rows=$c_epoch_rows epoch=$c_state pins=sha256:$(printf '%s' "$c_pin" | cut -c1-12).../sha256:$(printf '%s' "$c_epochpin" | cut -c1-12)... ok"
}

cmd_movecheck() { # one-time proof over the frozen ledger range; post-end commits are out of scope
    if [ $# -gt 0 ]; then echo "usage: $0 movecheck" >&2; exit 2; fi
    # The split proof covers exactly the frozen range recorded in
    # architecture/movecheck-range.tsv: base and end SHAs plus the full
    # `git rev-list base..end` list. The range is immutable (one pin, no
    # working/epoch split, no shrink): any drift in count or SHAs is RED
    # with a typed range reason, and an end that is not an ancestor of
    # HEAD means the proven history was rewritten, also RED. Commits after
    # the recorded end are out of scope and never need rows, so ordinary
    # future work stays green without allowlist growth.
    # There is no status routing: every in-range commit touching any .rs
    # file goes to movecheck, because an item moved between two existing
    # modules is two pure modifications yet a real move. The split-from
    # header is metadata consumed by movecheck, never the shell's routing
    # oracle; movecheck's header violations stay RED. Merges are rejected
    # before the tool under the linear-lane rule. Every repository query
    # status is checked explicitly: an inspection error is RED, never
    # evidence of a non-merge or of an untouched tree.
    # Two allowlists share one lifecycle. The approved refusals (split
    # commits movecheck cannot model) and the approved non-moves (ordinary
    # commits that change behavior) each live in an immutable epoch file
    # whose bytes are pinned separately. Each working allowlist must be
    # byte-identical to its epoch or a strict subset of its exact rows in
    # order. Thus a pin update can record a removal, but can never replace
    # or add a row. A commit listed in both files is RED: it is either a
    # refused split or a non-move, never both.
    # Both historical modes treat Git objects as immutable evidence, so the
    # shared hygiene guard runs before the first object read: replacement
    # objects, grafts, refs/replace/* and shallow history are all RED.
    export GIT_NO_REPLACE_OBJECTS=1
    python3 -I scripts/ci/movecheck-git-hygiene.py || exit 1
    TAB=$(printf '\t')
    rangefile=architecture/movecheck-range.tsv
    rangepin=${SPLIT_RANGE_PIN:-}
    case "$rangepin" in '') echo "split-proof movecheck: range SPLIT_RANGE_PIN is not set (the workflow pins the frozen range ledger hash)" >&2; exit 1 ;; esac
    valid_sha256_pin "$rangepin" || { echo "split-proof movecheck: range SPLIT_RANGE_PIN is not a sha256 hex digest" >&2; exit 1; }
    if ! git show "HEAD:$rangefile" >"$WORK/range-file" 2>"$WORK/git.err"; then
        echo "split-proof movecheck: range cannot read $rangefile at HEAD" >&2
        cat "$WORK/git.err" >&2
        exit 1
    fi
    rangegot=$(sha256sum <"$WORK/range-file" | cut -d' ' -f1)
    [ "$rangegot" = "$rangepin" ] || { echo "split-proof movecheck: range $rangefile differs from its pin (want $rangepin, got $rangegot); the frozen range never changes" >&2; exit 1; }
    : >"$WORK/range-list"
    rangebase=; rangeend=
    while IFS= read -r line || [ -n "$line" ]; do
        case "$line" in ''|'#'*) continue ;; esac
        if [ -z "$rangebase" ]; then
            case "$line" in "base$TAB"*) rangebase=${line#base"$TAB"} ;; *) echo "split-proof movecheck: range first data line is not base<tab>sha: $line" >&2; exit 1 ;; esac
            case "$rangebase" in *[!0-9a-f]*|'') echo "split-proof movecheck: range base is not a full SHA: $line" >&2; exit 1 ;; esac
            [ "${#rangebase}" -eq 40 ] || { echo "split-proof movecheck: range base is not a full SHA: $line" >&2; exit 1; }
        elif [ -z "$rangeend" ]; then
            case "$line" in "end$TAB"*) rangeend=${line#end"$TAB"} ;; *) echo "split-proof movecheck: range second data line is not end<tab>sha: $line" >&2; exit 1 ;; esac
            case "$rangeend" in *[!0-9a-f]*|'') echo "split-proof movecheck: range end is not a full SHA: $line" >&2; exit 1 ;; esac
            [ "${#rangeend}" -eq 40 ] || { echo "split-proof movecheck: range end is not a full SHA: $line" >&2; exit 1; }
        else
            case "$line" in *[!0-9a-f]*|'') echo "split-proof movecheck: range row is not a full SHA: $line" >&2; exit 1 ;; esac
            [ "${#line}" -eq 40 ] || { echo "split-proof movecheck: range row is not a full SHA: $line" >&2; exit 1; }
            printf '%s\n' "$line" >>"$WORK/range-list"
        fi
    done <"$WORK/range-file"
    [ -n "$rangebase" ] && [ -n "$rangeend" ] || { echo "split-proof movecheck: range ledger is missing its base/end lines" >&2; exit 1; }
    [ -s "$WORK/range-list" ] || { echo "split-proof movecheck: range ledger holds no commits" >&2; exit 1; }
    rangedup=$(sort "$WORK/range-list" | uniq -d)
    [ -z "$rangedup" ] || { echo "split-proof movecheck: range duplicate commit(s): $rangedup" >&2; exit 1; }
    if ! git merge-base --is-ancestor "$rangeend" HEAD 2>"$WORK/git.err"; then
        echo "split-proof movecheck: range end-not-ancestor: $rangeend is not an ancestor of HEAD (the proven history was rewritten)" >&2
        cat "$WORK/git.err" >&2
        exit 1
    fi
    if ! git merge-base --is-ancestor "$rangebase" "$rangeend" 2>"$WORK/git.err"; then
        echo "split-proof movecheck: range base-not-ancestor: $rangebase is not an ancestor of $rangeend" >&2
        cat "$WORK/git.err" >&2
        exit 1
    fi
    if ! git rev-list "$rangebase..$rangeend" >"$WORK/live-list" 2>"$WORK/git.err"; then
        echo "split-proof movecheck: range cannot list $rangebase..$rangeend" >&2
        cat "$WORK/git.err" >&2
        exit 1
    fi
    recorded=$(grep -c . "$WORK/range-list" || true)
    livecount=$(grep -c . "$WORK/live-list" || true)
    [ "$recorded" -eq "$livecount" ] || { echo "split-proof movecheck: range count-mismatch: ledger records $recorded commits, $rangebase..$rangeend lists $livecount" >&2; exit 1; }
    if ! cmp -s "$WORK/range-list" "$WORK/live-list"; then
        rangediff=$(awk 'NR==FNR{r[NR]=$0;next}{if($0!=r[FNR]){print FNR": want "r[FNR]" got "$0;exit}}' "$WORK/range-list" "$WORK/live-list")
        echo "split-proof movecheck: range sha-mismatch at ${rangediff:-unknown position}" >&2
        exit 1
    fi
    echo "split-proof movecheck: range base=$rangebase end=$rangeend commits=$recorded ok"
    base=$rangebase
    end=$rangeend
    allow=architecture/movecheck-refusals.tsv
    epochfile=architecture/movecheck-refusals-epoch.tsv
    epoch_rows_expected=22
    nmallow=architecture/movecheck-nonmoves.tsv
    nmepochfile=architecture/movecheck-nonmoves-epoch.tsv
    nmepoch_rows_expected=90
    pin=${SPLIT_REFUSALS_PIN:-}
    epochpin=${SPLIT_REFUSALS_EPOCH_PIN:-}
    nmpin=${SPLIT_NONMOVES_PIN:-}
    nmepochpin=${SPLIT_NONMOVES_EPOCH_PIN:-}
    check_epoch_allowlist "$allow" "$epochfile" "$pin" "$epochpin" "$epoch_rows_expected" parse_refusal_rows ref SPLIT_REFUSALS_PIN SPLIT_REFUSALS_EPOCH_PIN
    check_epoch_allowlist "$nmallow" "$nmepochfile" "$nmpin" "$nmepochpin" "$nmepoch_rows_expected" parse_nonmove_rows nm SPLIT_NONMOVES_PIN SPLIT_NONMOVES_EPOCH_PIN
    if ! git rev-list --reverse "$base..$end" >"$WORK/lane" 2>"$WORK/git.err"; then
        echo "split-proof movecheck: cannot list the checked range $base..$end" >&2
        cat "$WORK/git.err" >&2
        exit 1
    fi
    total=$(grep -c . "$WORK/lane" || true)
    debt_file=architecture/movecheck-historical-debt.json
    debt_pin=${SPLIT_HISTORICAL_DEBT_PIN:?missing historical debt epoch pin}
    debt_gate() {
        debt_action=$1
        shift
        python3 -I scripts/ci/movecheck-historical-debt.py "$debt_action" "$debt_file" "$debt_pin" "$base" "$end" "$@"
    }
    debt_gate pairs >"$WORK/debt-pairs"
    : >"$WORK/debt-results"
    while IFS="$TAB" read -r debt_commit debt_parent debt_state; do
        grep -q -x -F -e "$debt_commit" "$WORK/lane" || {
            echo "split-proof movecheck: historical debt outside the frozen lane: $debt_commit" >&2
            exit 1
        }
    done <"$WORK/debt-pairs"
    checked=0; verified=0; allowed=0; nonmoves=0; skipped=0; failed=0; debt=0; resolved=0
    while IFS= read -r line || [ -n "$line" ]; do
        [ -n "$line" ] || continue
        sha=${line%%"$TAB"*}
        grep -q -x -F -e "$sha" "$WORK/lane" || { echo "split-proof movecheck: stale row: $sha is not in the checked range $base..$end" >&2; failed=$((failed + 1)); }
    done <"$WORK/ref-rows"
    while IFS= read -r line || [ -n "$line" ]; do
        [ -n "$line" ] || continue
        sha=${line%%"$TAB"*}
        grep -q -x -F -e "$sha" "$WORK/lane" || { echo "split-proof movecheck: stale non-move row: $sha in $nmallow is not in the checked range $base..$end" >&2; failed=$((failed + 1)); }
    done <"$WORK/nm-rows"
    if [ "$failed" -eq 0 ] && [ "${SPLIT_HISTORICAL_AUDIT:-full}" = snapshot ]; then
        snapshot_rc=0
        debt_gate snapshot architecture/movecheck-historical-snapshot.json "${SPLIT_HISTORICAL_SNAPSHOT_PIN:?missing snapshot pin}" \
            "$WORK/lane" "$(git rev-parse HEAD:crates/devtools/movecheck)" "$TOOLCHAIN" "$pin" "$nmpin" || snapshot_rc=$?
        if [ "$snapshot_rc" -eq 0 ]; then
            return 0
        fi
        # A changed tool, release compiler or working list requires a fresh
        # full audit. Malformed or incomplete snapshot evidence fails closed.
        [ "$snapshot_rc" -eq 3 ] || exit "$snapshot_rc"
        echo "split-proof movecheck: historical snapshot inputs changed; full audit required"
    fi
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
        if ! rsfiles=$(git diff --name-only "$c^" "$c" -- '*.rs' 2>"$WORK/git.err"); then
            echo "split-proof movecheck: $short: cannot list commit changes" >&2
            cat "$WORK/git.err" >&2
            failed=$((failed + 1))
            continue
        fi
        if [ -z "$rsfiles" ]; then
            skipped=$((skipped + 1))
            echo "split-proof movecheck: $short touches no .rs files, skipped"
            continue
        fi
        checked=$((checked + 1))
        row=$(grep -e "^$c$TAB" "$WORK/ref-rows" || true)
        nmrow=$(grep -e "^$c$TAB" "$WORK/nm-rows" || true)
        if [ -n "$row" ] && [ -n "$nmrow" ]; then
            failed=$((failed + 1))
            echo "split-proof movecheck: $short is listed in both $allow and $nmallow; a commit is either a refused split or a non-move, never both" >&2
            continue
        fi
        rc=0
        "$bin" --base "$c^" --head "$c" >"$WORK/mc.log" 2>&1 || rc=$?
        debt_row=$(grep -e "^$c$TAB" "$WORK/debt-pairs" || true)
        if [ -n "$debt_row" ]; then
            if ! debt_state=$(debt_gate match "$2" "$c" "$rc" "$WORK/mc.log"); then
                echo "split-proof movecheck: $short CHANGED HISTORICAL DEBT (exit $rc)" >&2
                cat "$WORK/mc.log" >&2
                failed=$((failed + 1))
                continue
            fi
            case "$debt_state" in
                accepted-debt) debt=$((debt + 1));;
                resolved)
                    if [ -n "$row$nmrow" ]; then
                        echo "split-proof movecheck: $short resolved debt still has a working exception" >&2
                        failed=$((failed + 1))
                        continue
                    fi
                    resolved=$((resolved + 1))
                    verified=$((verified + 1));;
                *) echo "split-proof movecheck: $short invalid debt disposition" >&2; exit 1;;
            esac
            printf '%s\t%s\n' "$c" "$debt_state" >>"$WORK/debt-results"
            echo "split-proof movecheck: $short $debt_state (same frozen Git pair; not an equivalence proof for accepted debt)"
            continue
        fi
        if [ "$rc" -le 1 ] && ! python3 -I scripts/ci/movecheck-historical-debt.py complete "$c^" "$c" "$rc" "$WORK/mc.log"; then
            failed=$((failed + 1))
            continue
        fi
        if [ "$rc" -eq 0 ]; then
            if [ -n "$row" ]; then
                failed=$((failed + 1))
                echo "split-proof movecheck: $short verifies MOVE-ONLY but is still listed in $allow; remove its row (rows only shrink)" >&2
            elif [ -n "$nmrow" ]; then
                failed=$((failed + 1))
                echo "split-proof movecheck: $short verifies MOVE-ONLY but is still listed in $nmallow; remove its row (rows only shrink)" >&2
            else
                verified=$((verified + 1))
                verdict=$(grep '^verdict: ' "$WORK/mc.log" | tail -1)
                moved=$(grep '^moved: ' "$WORK/mc.log" | tail -1)
                echo "split-proof movecheck: $short MOVE-ONLY ($moved, $verdict)"
            fi
        else
            if [ "$rc" -eq 1 ]; then
                if [ -n "$nmrow" ]; then
                    nmreason=${nmrow#*"$TAB"}
                    nonmoves=$((nonmoves + 1))
                    echo "split-proof movecheck: $short ALLOWED (listed non-move, exit 1: $nmreason)"
                else
                    failed=$((failed + 1))
                    echo "split-proof movecheck: $short FAILED with violations (exit 1):" >&2
                    cat "$WORK/mc.log" >&2
                fi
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
                if [ -n "$nmrow" ]; then
                    nmreason=${nmrow#*"$TAB"}
                    nonmoves=$((nonmoves + 1))
                    echo "split-proof movecheck: $short ALLOWED (listed non-move, exit $rc $found; reason: $nmreason)"
                elif [ -z "$row" ]; then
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
    if ! debt_gate finish "$WORK/debt-results" || [ "$((checked + skipped))" -ne "$total" ] ||
        [ "$((verified + allowed + nonmoves + debt + failed))" -ne "$checked" ]; then
        echo "split-proof movecheck: incomplete or inconsistent frozen census" >&2
        failed=$((failed + 1))
    fi
    echo "split-proof movecheck: base=$base lane=$total checked=$checked verified=$verified allowed=$allowed nonmoves=$nonmoves skipped=$skipped unchanged_historical_debt=$debt resolved_historical=$resolved failed=$failed"
    [ "$failed" -eq 0 ]
}

case "${1:-}" in
    source-set) shift; cmd_source_set "$@" ;;
    ledger) shift; cmd_ledger "$@" ;;
    movecheck) shift; cmd_movecheck "$@" ;;
    *) echo "usage: $0 {source-set|ledger|movecheck}" >&2; exit 2 ;;
esac
