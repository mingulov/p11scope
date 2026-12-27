#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
# Receipt runs of verify-fork-scope.sh, verify-shared-layer.sh,
# verify-oracle.sh and verify-induced-gaps.sh. Source it from the repository
# root, after scripts/lib.sh. A receipt names its lane in RECEIPT_LABEL (file
# names under artifacts/) and its own script in RECEIPT_DRIVER.

receipt_prepare_root() {
    t4_candidate=$1
    case $t4_candidate in /*) ;; *) return 1 ;; esac
    case $t4_candidate in *'/../'*|*/..|*"\t"*|*"\n"*) return 1 ;; esac
    t4_parent=${t4_candidate%/*}; t4_leaf=${t4_candidate##*/}
    [ -n "$t4_parent" ] && [ -n "$t4_leaf" ] && [ -d "$t4_parent" ] || return 1
    t4_ancestor=$t4_parent
    while [ "$t4_ancestor" != / ]; do
        [ ! -L "$t4_ancestor" ] || return 1
        t4_ancestor=${t4_ancestor%/*}; [ -n "$t4_ancestor" ] || t4_ancestor=/
    done
    t4_parent=$(cd "$t4_parent" && pwd -P) || return 1
    [ "$t4_candidate" = "$t4_parent/$t4_leaf" ] || return 1
    case $t4_candidate in "$(pwd -P)"|"$(pwd -P)"/*) return 1 ;; esac
    [ "$(stat -Lc %u:%a "$t4_parent")" = "$(id -u):700" ] || return 1
    [ ! -e "$t4_candidate" ] && [ ! -L "$t4_candidate" ] || return 1
    umask 077; mkdir -m 700 "$t4_candidate" || return 1
    RECEIPT_ROOT=$t4_candidate; RECEIPT_CAMPAIGN=$t4_parent
    RECEIPT_ROOT_ID=$(stat -Lc %d:%i "$RECEIPT_ROOT") || return 1
}

# Fails when the file cannot be read: an empty digest would otherwise
# equal the empty digest recorded for the same missing file.
receipt_digest() {
    rd_line=$(sha256sum "$1") || return 1
    printf '%s\n' "${rd_line%% *}"
}
receipt_snapshot() {
    [ "$#" -eq 1 ] || return 2
    case $1 in initial|final) ;; *) return 2 ;; esac
    p11scope_prepared_snapshot "$P11SCOPE_PREPARED_PYTHON" \
        "$RECEIPT_ROOT/artifacts/$RECEIPT_LABEL.source.$1" \
        "$RECEIPT_PREPARED_PREFIX.$1.ledger.sha256"
}
receipt_fact() { printf '%s\t%s\n' "$1" "$2" >> "$RECEIPT_FACTS"; }

# receipt_open ROOT: create the evidence root and clear what the run records.
receipt_open() {
    receipt_prepare_root "$1" || { echo "invalid Task 4 evidence root" >&2; exit 77; }
    RECEIPT_FACTS=$RECEIPT_ROOT/facts.log
    : > "$RECEIPT_FACTS"; : > "$RECEIPT_ROOT/stdout.log"; : > "$RECEIPT_ROOT/stderr.log"
    chmod 600 "$RECEIPT_FACTS" "$RECEIPT_ROOT/stdout.log" "$RECEIPT_ROOT/stderr.log"
    mkdir -m 700 "$RECEIPT_ROOT/artifacts" "$RECEIPT_ROOT/work"
    RECEIPT_ARTIFACTS_ID=$(stat -Lc %d:%i "$RECEIPT_ROOT/artifacts")
    RECEIPT_WORK_ID=$(stat -Lc %d:%i "$RECEIPT_ROOT/work")
    RECEIPT_HEAD= RECEIPT_TREE= RECEIPT_DRIVER_HASH= RECEIPT_CHECKER_HASH= RECEIPT_SPLITSOURCES_HASH=
    RECEIPT_PREPARED_ADMITTED=0
    RECEIPT_PREPARED_PREFIX=$RECEIPT_ROOT/artifacts/$RECEIPT_LABEL.prepared
}

# receipt_lock: one receipt at a time per campaign directory, held on fd 9
# until the process ends.
receipt_lock() {
    [ ! -L "$RECEIPT_CAMPAIGN/.receipt.lock" ] || exit 77
    exec 9>>"$RECEIPT_CAMPAIGN/.receipt.lock"; chmod 600 "$RECEIPT_CAMPAIGN/.receipt.lock"
    [ "$(stat -Lc %d:%i:%u:%a:%h /proc/$$/fd/9)" = "$(stat -Lc %d:%i:%u:%a:%h "$RECEIPT_CAMPAIGN/.receipt.lock")" ] || exit 77
    [ "$(stat -Lc %u:%a:%h /proc/$$/fd/9)" = "$(id -u):600:1" ] || exit 77
    flock -n 9 || exit 77
    RECEIPT_LOCK_ID=$(stat -Lc %d:%i "$RECEIPT_CAMPAIGN/.receipt.lock")
}

# The source is what HEAD records: nothing modified, staged or untracked.
receipt_tree_clean() {
    rtc_status=$(git status --porcelain=v1 --untracked-files=all) || return 1
    [ -z "$rtc_status" ]
}

# The driver itself and the evidence checker with its source reader.
receipt_hash_sources() {
    RECEIPT_DRIVER_HASH=$(receipt_digest "$RECEIPT_DRIVER") || exit 77
    RECEIPT_CHECKER_HASH=$(receipt_digest scripts/check-capture-evidence.py) || exit 77
    RECEIPT_SPLITSOURCES_HASH=$(receipt_digest scripts/lib/splitsources.py) || exit 77
}
receipt_record_sources() {
    receipt_fact driver_sha256 "$RECEIPT_DRIVER_HASH"; receipt_fact checker_sha256 "$RECEIPT_CHECKER_HASH"; receipt_fact splitsources_sha256 "$RECEIPT_SPLITSOURCES_HASH"
}
receipt_check_sources() {
    rcs_result=0
    [ "$(receipt_digest "$RECEIPT_DRIVER" 2>/dev/null)" = "$RECEIPT_DRIVER_HASH" ] || rcs_result=1
    [ "$(receipt_digest scripts/check-capture-evidence.py 2>/dev/null)" = "$RECEIPT_CHECKER_HASH" ] || rcs_result=1
    [ "$(receipt_digest scripts/lib/splitsources.py 2>/dev/null)" = "$RECEIPT_SPLITSOURCES_HASH" ] || rcs_result=1
    return "$rcs_result"
}

# receipt_record_start EVIDENCE_ROOT_ARGUMENT
receipt_record_start() {
    receipt_fact started_utc "$(date -u +%Y-%m-%dT%H:%M:%SZ)"; receipt_fact argv "$0 $1"; receipt_fact cwd "$(pwd -P)"
    receipt_fact uid_gid "$(id -u):$(id -g)"; receipt_fact kernel "$(uname -srmo)"; receipt_fact head "$RECEIPT_HEAD"; receipt_fact tree "$RECEIPT_TREE"
    receipt_fact root_identity "$RECEIPT_ROOT_ID"; receipt_fact artifacts_identity "$RECEIPT_ARTIFACTS_ID"; receipt_fact work_identity "$RECEIPT_WORK_ID"
    receipt_fact lock_identity "$RECEIPT_LOCK_ID"; receipt_fact lock_holder "$$:$(process_starttime $$)"
}

# receipt_admit_inputs TOOL...: the tools exist, the prepared dependencies are
# admitted and the source is recorded as it stands before the body.
receipt_admit_inputs() {
    for tool in "$@"; do command -v "$tool" >/dev/null || exit 77; done
    . scripts/prepared-dependency-tools.sh
    . scripts/prepared-dependency-snapshot.sh
    p11scope_prepared_tools_select "$(command -v python3)" "$(command -v rustup)" || exit 77
    "$P11SCOPE_PREPARED_PYTHON" -I scripts/prepared-dependency-evidence.py capture \
        --prefix "$RECEIPT_PREPARED_PREFIX" \
        --stable-cargo "$P11SCOPE_PREPARED_STABLE_CARGO" \
        --stable-rustc "$P11SCOPE_PREPARED_STABLE_RUSTC" \
        --bpf-cargo "$P11SCOPE_PREPARED_BPF_CARGO" \
        --bpf-rustc "$P11SCOPE_PREPARED_BPF_RUSTC" || exit 77
    RECEIPT_PREPARED_ADMITTED=1
    receipt_snapshot initial > "$RECEIPT_ROOT/artifacts/source.start.tsv" || exit 77
    RECEIPT_SOURCE_HASH=$(receipt_digest "$RECEIPT_ROOT/artifacts/source.start.tsv")
    receipt_fact source_input_ledger_sha256 "$RECEIPT_SOURCE_HASH"
}

# receipt_begin EVIDENCE_ROOT TOOL...: everything before the body of the
# fork, shared-layer and induced-gaps receipts; sets the finalizer's trap.
receipt_begin() {
    t4_argument=$1
    shift
    receipt_open "$t4_argument"
    receipt_install_traps
    receipt_lock
    RECEIPT_HEAD=$(git rev-parse HEAD) || exit 77; RECEIPT_TREE=$(git rev-parse 'HEAD^{tree}') || exit 77
    git diff --quiet && git diff --cached --quiet || exit 77
    receipt_hash_sources
    receipt_record_start "$t4_argument"
    receipt_record_sources
    receipt_admit_inputs "$@"
    sudo -n true >/dev/null 2>&1 || exit 77
}

# receipt_retain_observed: keep the body's first observed capture and its
# output as the receipt's evidence.
receipt_retain_observed() {
    t4_capture=$(find "$RECEIPT_ROOT/work" -type f -name '*observed*.json' -print | sort | head -n 1)
    [ -n "$t4_capture" ] || exit 1
    cp "$t4_capture" "$RECEIPT_ROOT/artifacts/capture.json"
    cp "$RECEIPT_ROOT/stdout.log" "$RECEIPT_ROOT/artifacts/checker.log"
}

# Each check below returns 1 when the run's evidence does not hold.
receipt_check_identities() {
    rci_result=0
    [ "$(stat -Lc %d:%i "$RECEIPT_ROOT" 2>/dev/null)" = "$RECEIPT_ROOT_ID" ] || rci_result=1
    [ "$(stat -Lc %d:%i "$RECEIPT_ROOT/artifacts" 2>/dev/null)" = "$RECEIPT_ARTIFACTS_ID" ] || rci_result=1
    [ "$(stat -Lc %d:%i "$RECEIPT_ROOT/work" 2>/dev/null)" = "$RECEIPT_WORK_ID" ] || rci_result=1
    return "$rci_result"
}

receipt_check_inputs() {
    rcn_result=0
    if [ "${RECEIPT_PREPARED_ADMITTED-0}" -eq 1 ]; then
        if "$P11SCOPE_PREPARED_PYTHON" -I scripts/prepared-dependency-evidence.py \
            recheck --prefix "$RECEIPT_PREPARED_PREFIX"; then
            receipt_snapshot final > "$RECEIPT_ROOT/artifacts/source.end.tsv" || rcn_result=1
            cmp -s "$RECEIPT_ROOT/artifacts/source.start.tsv" \
                "$RECEIPT_ROOT/artifacts/source.end.tsv" || rcn_result=1
        else
            rcn_result=1
        fi
    else
        rcn_result=1
    fi
    [ -s "$RECEIPT_ROOT/artifacts/capture.json" ] || rcn_result=1
    [ -s "$RECEIPT_ROOT/artifacts/checker.log" ] || rcn_result=1
    return "$rcn_result"
}

# The retained tree is exactly this shape, private, with no links.
receipt_seal_tree() {
    rst_result=0
    find "$RECEIPT_ROOT" -type d -exec chmod 700 {} + 2>/dev/null || rst_result=1
    find "$RECEIPT_ROOT" -type f -exec chmod 600 {} + 2>/dev/null || rst_result=1
    python3 -I - "$RECEIPT_ROOT" <<'PY' || rst_result=1
import os, stat, sys
root=sys.argv[1]
if set(os.listdir(root)) != {"facts.log","stdout.log","stderr.log","artifacts","work"}: raise SystemExit("foreign root entry")
for directory, dirs, files in os.walk(root,followlinks=False):
    if stat.S_IMODE(os.lstat(directory).st_mode)!=0o700: raise SystemExit("directory mode")
    for name in dirs+files:
        if stat.S_ISLNK(os.lstat(os.path.join(directory,name)).st_mode): raise SystemExit("symlink")
    for name in files:
        mode=os.lstat(os.path.join(directory,name)).st_mode
        if not stat.S_ISREG(mode) or stat.S_IMODE(mode)!=0o600: raise SystemExit("file mode")
PY
    return "$rst_result"
}

receipt_publish_status() {
    tps_result=$1
    tps_pending=$RECEIPT_ROOT/.status.pending
    [ ! -e "$RECEIPT_ROOT/status" ] && [ ! -L "$RECEIPT_ROOT/status" ] \
        && [ ! -e "$tps_pending" ] && [ ! -L "$tps_pending" ] || return 1
    ( set -C; umask 077; printf '%s\n' "$tps_result" > "$tps_pending" ) || return 1
    chmod 600 "$tps_pending" || { rm -f -- "$tps_pending"; return 1; }
    sync -f "$tps_pending" 2>/dev/null || { rm -f -- "$tps_pending"; return 1; }
    receipt_fact terminal_status "$tps_result" || {
        rm -f -- "$tps_pending"
        return 1
    }
    sync -f "$RECEIPT_FACTS" 2>/dev/null || {
        rm -f -- "$tps_pending"
        return 1
    }
    mv "$tps_pending" "$RECEIPT_ROOT/status" || { rm -f -- "$tps_pending"; return 1; }
    sync -f "$RECEIPT_ROOT/status" "$RECEIPT_ROOT" 2>/dev/null || {
        rm -f -- "$RECEIPT_ROOT/status" "$tps_pending"
        return 1
    }
}

# A signal ends the run with its own status, through the finalizer once.
receipt_install_traps() {
    trap receipt_finalize EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap 'exit 129' HUP
}

# The finalizer of the fork, shared-layer and induced-gaps receipts.
receipt_finalize() {
    t4_result=$?
    trap - EXIT
    trap '' INT TERM HUP
    set +e
    receipt_check_identities || t4_result=1
    if [ "$t4_result" -ne 77 ]; then
        [ "$(git rev-parse HEAD 2>/dev/null)" = "$RECEIPT_HEAD" ] || t4_result=1
        [ "$(git rev-parse 'HEAD^{tree}' 2>/dev/null)" = "$RECEIPT_TREE" ] || t4_result=1
        git diff --quiet && git diff --cached --quiet || t4_result=1
        receipt_check_sources || t4_result=1
        receipt_check_inputs || t4_result=1
    fi
    receipt_seal_tree || t4_result=1
    receipt_fact ended_utc "$(date -u +%Y-%m-%dT%H:%M:%SZ)" || t4_result=1
    sync -f "$RECEIPT_FACTS" "$RECEIPT_ROOT/stdout.log" "$RECEIPT_ROOT/stderr.log" 2>/dev/null || t4_result=1
    if ! receipt_publish_status "$t4_result"; then
        rm -f -- "$RECEIPT_ROOT/status" "$RECEIPT_ROOT/.status.pending" 2>/dev/null
        t4_result=1
    fi
    exit "$t4_result"
}

# receipt_self_test LANE NAME: the receipt rules over synthetic evidence.
receipt_self_test() {
    rst_lane=$1 rst_name=$2
    shift 2
    [ "$#" -eq 0 ] || exit 2
    REPORT=${P11SCOPE_RECEIPT_SELF_TEST_REPORT-}
    if [ -z "$REPORT" ]; then RECEIPT_SELF_TMP=$(mktemp -d); trap 'rm -rf "$RECEIPT_SELF_TMP"' EXIT INT TERM; REPORT=$RECEIPT_SELF_TMP/report.tsv; fi
    umask 077
    python3 -I scripts/receipt_selftest.py "$rst_lane" "$REPORT"
    echo "$rst_name Task 4 receipt self-test: OK"
}
