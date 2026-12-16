#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# guest-stage-local.sh --proof FILE --work DIR [--softhsm] [--bin PATH]...
#                      [--bin-opt PATH]... [--file PATH]...
#
# Runs as root INSIDE a virtme-ng guest, before a latency-sensitive cell.
# The guest reads the test binary, the observer, SoftHSM and every shared
# library from the host over 9p, where each read is a slow round trip and
# a loaded runner turns that into spurious cell failures. This helper
# copies every file the cell reads onto a guest tmpfs and bind-mounts each
# copy over its 9p path, so the same paths now resolve to guest memory.
#
#   Every PATH may carry a label, LABEL=/abs/path, which the proof records
#   so the host gate can require named inputs (testbin, observer, sh, ...).
#   --bin PATH      a required executable; its ldd closure (the loader and
#                   every shared library) is staged with it
#   --bin-opt PATH  like --bin, but a PATH that does not exist is recorded
#                   as skipped (a distro without that tool)
#   --file PATH     a required data file, staged as is
#   --softhsm       also stage the SoftHSM provider, probed from the known
#                   Debian/Ubuntu and Fedora/RHEL directories (never one
#                   hard-coded path), with its ldd closure
#   --work DIR      mount point for the staging tmpfs (created here)
#   --proof FILE    per-run proof, strict format, one record per line:
#                     ok<TAB>labels<TAB>path<TAB>sha256<TAB>fstype
#                     skipped<TAB>label<TAB>path          (--bin-opt only)
#                   then a final "STAGE-OK <count>" (count = number of ok
#                   lines). labels is a comma list; closure libraries carry
#                   "lib", /etc/ld.so.cache carries "ld.so.cache", the
#                   SoftHSM module carries "softhsm".
#
# /etc/ld.so.cache is always staged. Every copy is byte-asserted (sha256
# of source and copy) and every staged path is fstype-asserted to be
# tmpfs after the bind. The helper fails CLOSED: any failure prints
# "guest-stage-local: ERROR <name>: detail" to stderr, writes
# "STAGE-FAILED <name>" to the proof and exits 2. It never falls back to
# leaving a path on 9p. Exit 0 only after STAGE-OK.
#
# Test seam (tests/python/test_guest_stage_local.py only): with
# GUEST_STAGE_TEST=1 the root check is skipped, and
# GUEST_STAGE_EXPECT_FSTYPE replaces "tmpfs" as the asserted type, so the
# script can run unprivileged against a fake `mount` on PATH. Outside the
# seam the asserted type is always tmpfs.
set -u

PROOF=""
WORK=""
SOFTHSM=0
REQ=()
OPT=()
DATA=()

fail() {
    # fail NAME DETAIL
    echo "guest-stage-local: ERROR $1: $2" >&2
    if [ -n "$PROOF" ]; then
        echo "STAGE-FAILED $1" >> "$PROOF" 2>/dev/null || true
    fi
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --proof) [ $# -ge 2 ] || fail usage "--proof needs a value"; PROOF=$2; shift 2;;
        --work) [ $# -ge 2 ] || fail usage "--work needs a value"; WORK=$2; shift 2;;
        --bin) [ $# -ge 2 ] || fail usage "--bin needs a value"; REQ+=("$2"); shift 2;;
        --bin-opt) [ $# -ge 2 ] || fail usage "--bin-opt needs a value"; OPT+=("$2"); shift 2;;
        --file) [ $# -ge 2 ] || fail usage "--file needs a value"; DATA+=("$2"); shift 2;;
        --softhsm) SOFTHSM=1; shift;;
        *) fail usage "unknown argument: $1";;
    esac
done
[ -n "$PROOF" ] || fail usage "--proof is required"
[ -n "$WORK" ] || fail usage "--work is required"
: > "$PROOF" || fail proof-unwritable "cannot write $PROOF"

WANT=tmpfs
if [ "${GUEST_STAGE_TEST:-0}" = 1 ]; then
    WANT=${GUEST_STAGE_EXPECT_FSTYPE:-tmpfs}
else
    [ "$(id -u)" = 0 ] || fail not-root "guest root required"
fi
for tool in ldd sha256sum stat realpath mount awk; do
    command -v "$tool" >/dev/null || fail missing-tool "$tool not on PATH"
done

fstype_of() { stat -f -c %T -- "$1"; }

mkdir -p "$WORK" || fail work-mkdir "cannot create $WORK"
mount -t tmpfs -o mode=755,size="${GUEST_STAGE_SIZE:-1G}" tmpfs "$WORK" \
    || fail work-mount "cannot mount tmpfs on $WORK"
t=$(fstype_of "$WORK") || fail work-fstype "stat failed on $WORK"
[ "$t" = "$WANT" ] || fail work-fstype "$WORK is $t, want $WANT"

# Collect the candidate list: explicit files, binaries, SoftHSM.
# The cells (tests/run_tree.rs softhsm_path) dlopen the first existing of
# these two paths, Debian/Ubuntu then Fedora/RHEL. Probe the SAME list in
# the SAME order so the staged module is the mapped one (a test pins the
# two lists equal). GUEST_STAGE_SOFTHSM_CANDIDATES is the test seam.
SOFTHSM_CANDIDATES=(
    /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so
    /usr/lib64/pkcs11/libsofthsm2.so
)
if [ "${GUEST_STAGE_TEST:-0}" = 1 ] && [ -n "${GUEST_STAGE_SOFTHSM_CANDIDATES+x}" ]; then
    read -r -a SOFTHSM_CANDIDATES <<< "$GUEST_STAGE_SOFTHSM_CANDIDATES"
fi
SOFTHSM_LIB=""
if [ "$SOFTHSM" = 1 ]; then
    for c in "${SOFTHSM_CANDIDATES[@]+"${SOFTHSM_CANDIDATES[@]}"}"; do
        if [ -f "$c" ]; then SOFTHSM_LIB=$c; break; fi
    done
    [ -n "$SOFTHSM_LIB" ] || fail softhsm-missing "no libsofthsm2.so in the paths the cells probe"
fi

# Items are parallel arrays: label, path. split_arg parses LABEL=/abs/path.
LBL=""; PTH=""
split_arg() {
    if [[ $1 =~ ^([A-Za-z0-9._-]+)=(/.*)$ ]]; then
        LBL=${BASH_REMATCH[1]}; PTH=${BASH_REMATCH[2]}
    else
        LBL="-"; PTH=$1
    fi
}
BIN_L=(); BIN_P=()
SKIPPED=()
for a in "${REQ[@]+"${REQ[@]}"}"; do
    split_arg "$a"
    [ -e "$PTH" ] || fail bin-missing "$PTH"
    BIN_L+=("$LBL"); BIN_P+=("$PTH")
done
for a in "${OPT[@]+"${OPT[@]}"}"; do
    split_arg "$a"
    if [ -e "$PTH" ]; then BIN_L+=("$LBL"); BIN_P+=("$PTH"); else SKIPPED+=("$LBL"$'\t'"$PTH"); fi
done
if [ -n "$SOFTHSM_LIB" ]; then BIN_L+=(softhsm); BIN_P+=("$SOFTHSM_LIB"); fi

IT_L=(ld.so.cache); IT_P=(/etc/ld.so.cache)
for a in "${DATA[@]+"${DATA[@]}"}"; do
    split_arg "$a"
    [ -e "$PTH" ] || fail file-missing "$PTH"
    IT_L+=("$LBL"); IT_P+=("$PTH")
done
# Labelled executables first, then their closure libraries (label "lib"),
# so a path reachable both ways keeps its explicit label.
CL_P=()
for i in "${!BIN_P[@]}"; do
    b=${BIN_P[$i]}
    IT_L+=("${BIN_L[$i]}"); IT_P+=("$b")
    out=$(ldd "$b" 2>&1)
    rc=$?
    if [ $rc -ne 0 ]; then
        case "$out" in
            *"not a dynamic executable"*|*"statically linked"*) continue;;
            *) fail ldd-failed "$b: $out";;
        esac
    fi
    case "$out" in
        *"not found"*) fail ldd-unresolved "$b: $out";;
    esac
    # Two line shapes: "libc.so.6 => /path (0x..)" and the bare loader
    # "/lib64/ld-linux-x86-64.so.2 (0x..)".
    while IFS= read -r lib; do
        [ -n "$lib" ] && CL_P+=("$lib")
    done < <(printf '%s\n' "$out" | awk '/=> \//{print $3} /^[[:space:]]*\//{print $1}')
done
for lib in "${CL_P[@]+"${CL_P[@]}"}"; do
    IT_L+=(lib); IT_P+=("$lib")
done

n=0
declare -A IDX=()
ST_P=(); ST_S=(); ST_L=()
for i in "${!IT_P[@]}"; do
    f=${IT_P[$i]}; lbl=${IT_L[$i]}
    r=$(realpath -e -- "$f") || fail unresolvable "$f"
    if [ -n "${IDX[$r]+x}" ]; then
        k=${IDX[$r]}
        case ",${ST_L[$k]}," in *",$lbl,"*) ;; *) ST_L[k]="${ST_L[$k]},$lbl";; esac
        continue
    fi
    [ -f "$r" ] || fail not-a-file "$f -> $r"
    dst="$WORK/f$n"
    cp -p -- "$r" "$dst" || fail copy-failed "$r"
    a=$(sha256sum -- "$r" | awk '{print $1}')
    b=$(sha256sum -- "$dst" | awk '{print $1}')
    [ -n "$a" ] && [ "$a" = "$b" ] || fail copy-differs "$r (source $a, copy $b)"
    mount --bind "$dst" "$r" || fail bind-failed "$r"
    IDX[$r]=$n
    ST_P+=("$r"); ST_S+=("$a"); ST_L+=("$lbl")
    n=$((n + 1))
done
# IT always holds /etc/ld.so.cache, so n >= 1 by construction.

# Prove, after every bind: the path is on tmpfs and still has the bytes.
# The proof is written once, at the end, so a proof-write failure is one
# site and "exit 0 only after STAGE-OK" holds.
LINES=""
for sk in "${SKIPPED[@]+"${SKIPPED[@]}"}"; do
    LINES="${LINES}skipped"$'\t'"${sk}"$'\n'
done
for i in "${!ST_P[@]}"; do
    r=${ST_P[$i]}; sum=${ST_S[$i]}
    t=$(fstype_of "$r") || fail fstype-failed "$r"
    [ "$t" = "$WANT" ] || fail not-tmpfs "$r is $t after bind, want $WANT"
    after=$(sha256sum -- "$r" | awk '{print $1}')
    [ "$after" = "$sum" ] || fail bound-differs "$r (want $sum, got $after)"
    LINES="${LINES}ok"$'\t'"${ST_L[$i]}"$'\t'"${r}"$'\t'"${sum}"$'\t'"${t}"$'\n'
done
printf '%sSTAGE-OK %s\n' "$LINES" "$n" >> "$PROOF" || fail proof-write "cannot write $PROOF"
echo "guest-stage-local: staged $n files on $WANT (proof $PROOF)"
