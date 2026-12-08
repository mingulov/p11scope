#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# vng-rocky-kernel.sh — fetch, verify and lay out a Rocky vendor kernel
# for the virtme-ng matrix, then resolve its vmlinuz for `vng --run`.
#
# Usage:
#   vng-rocky-kernel.sh fetch TAG [--cache DIR] [--sums FILE] [--mirror URL]
#   vng-rocky-kernel.sh kimg TAG [--cache DIR]
#
# TAG is a Rocky matrix tag, rocky-<distro>-<kver>, e.g.
# rocky-9.9-5.14.0-741.29.1.el9_9.x86_64. Only x86_64 kernels are
# supported. --cache defaults to $VNG_CACHE, then
# ${XDG_CACHE_HOME:-$HOME/.cache}/virtme-ng. --sums defaults to the
# checked-in pin tests/fixtures/rocky-kernel-sha256sums/<TAG>.sums.
# --mirror defaults to
# https://dl.rockylinux.org/pub/rocky/<distro>/BaseOS/x86_64/os/Packages/k/
# (ROCKY_MIRROR_BASE overrides the whole base URL).
#
# fetch downloads the pinned RPMs (skipping ones already verified in
# the cache), verifies every RPM's sha256 against the sums file on
# EVERY run — a cache hit never skips verification — then extracts
# vmlinuz, config and System.map plus the /lib/modules tree into
# <cache>/<TAG>/amd64/{boot,lib}, generates modules.dep with the host
# depmod, and prints `kimg=<vmlinuz path>` on stdout. RPM payload
# /boot entries are %ghost files created at install time, never in
# the payload: the boot files are taken from lib/modules/<kver>/
# inside the payload, and modules.dep is generated (never shipped).
# Layout is idempotent: a complete verified layout is reused, a
# partial one is rebuilt. kimg resolves an already laid-out TAG to
# its vmlinuz path and refuses otherwise (it never downloads).
# Human logs go to stderr; stdout carries only the kimg= line.
#
# Exit codes: 0 on success; 2 on bad usage, a missing tool, a failed
# download, a checksum mismatch or an unexpected RPM layout. Every
# failure names the TAG and the cause, never a silent skip.
#
# Apt prerequisites (installed by the calling workflow, not here):
# curl ca-certificates (download), rpm (rpm2cpio), cpio (payload
# extraction), kmod (depmod). No privilege is needed: everything
# lands under --cache.
set -eu

cmd=${1:-}
case "$cmd" in
    fetch|kimg) shift ;;
    *) echo "usage: vng-rocky-kernel.sh fetch|kimg TAG [--cache DIR] [--sums FILE] [--mirror URL]" >&2; exit 2 ;;
esac
TAG=${1:-}
[ -n "$TAG" ] || { echo "vng-rocky-kernel.sh: TAG is required" >&2; exit 2; }
shift || true
CACHE=""
SUMS=""
MIRROR="${ROCKY_MIRROR_BASE:-}"
while [ $# -gt 0 ]; do
    case "$1" in
        --cache) [ $# -ge 2 ] || { echo "vng-rocky-kernel.sh: --cache needs a value" >&2; exit 2; }; CACHE=$2; shift 2 ;;
        --cache=*) CACHE=${1#--cache=}; shift ;;
        --sums) [ $# -ge 2 ] || { echo "vng-rocky-kernel.sh: --sums needs a value" >&2; exit 2; }; SUMS=$2; shift 2 ;;
        --sums=*) SUMS=${1#--sums=}; shift ;;
        --mirror) [ $# -ge 2 ] || { echo "vng-rocky-kernel.sh: --mirror needs a value" >&2; exit 2; }; MIRROR=$2; shift 2 ;;
        --mirror=*) MIRROR=${1#--mirror=}; shift ;;
        --) shift; break ;;
        -*) echo "vng-rocky-kernel.sh: unknown option $1" >&2; exit 2 ;;
        *) echo "vng-rocky-kernel.sh: unexpected argument $1" >&2; exit 2 ;;
    esac
done
[ $# -eq 0 ] || { echo "vng-rocky-kernel.sh: unexpected argument $1" >&2; exit 2; }

# TAG stem: rocky-<distro>-<kver>, x86_64 only. The distro is the
# first dash field after the family prefix; the kver is the rest.
case "$TAG" in
    rocky-[0-9]*.[0-9]*-[0-9]*.x86_64) ;;
    *) echo "vng-rocky-kernel.sh: not a Rocky x86_64 matrix tag: $TAG" >&2; exit 2 ;;
esac
rest=${TAG#rocky-}
DISTRO=${rest%%-*}
KVER=${rest#*-}

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
if [ -z "$CACHE" ]; then
    if [ -n "${VNG_CACHE:-}" ]; then
        CACHE=$VNG_CACHE
    else
        CACHE=${XDG_CACHE_HOME:-$HOME/.cache}/virtme-ng
    fi
fi
if [ -z "$SUMS" ]; then
    SUMS=$SCRIPT_DIR/../../tests/fixtures/rocky-kernel-sha256sums/$TAG.sums
fi
if [ -z "$MIRROR" ]; then
    MIRROR=https://dl.rockylinux.org/pub/rocky/$DISTRO/BaseOS/x86_64/os/Packages/k/
fi
case "$MIRROR" in */) ;; *) MIRROR=$MIRROR/ ;; esac

AMD=$CACHE/$TAG/amd64
RPMS=$AMD/rpms
KIMG=$AMD/boot/vmlinuz-$KVER

# A complete layout: the three boot files plus a generated modules.dep.
layout_complete() {
    [ -f "$AMD/boot/vmlinuz-$KVER" ] \
        && [ -f "$AMD/boot/config-$KVER" ] \
        && [ -f "$AMD/boot/System.map-$KVER" ] \
        && [ -f "$AMD/lib/modules/$KVER/modules.dep" ]
}

if [ "$cmd" = kimg ]; then
    if layout_complete; then
        echo "kimg=$KIMG"
        exit 0
    fi
    echo "vng-rocky-kernel.sh: $TAG is not laid out under $CACHE (run fetch first)" >&2
    exit 2
fi

# fetch from here on.
[ -f "$SUMS" ] || { echo "vng-rocky-kernel.sh: sums file not found: $SUMS" >&2; exit 2; }
for tool in curl sha256sum rpm2cpio cpio depmod; do
    command -v "$tool" >/dev/null || { echo "vng-rocky-kernel.sh: $tool not on PATH (apt: curl rpm cpio kmod)" >&2; exit 2; }
done

# Validate the sums file before trusting any name from it: strict
# sha256sum lines, safe RPM basenames only (no directories, no
# escapes — the names become download URLs and cache paths).
names=$(sed -e 's/\r$//' "$SUMS" | while IFS= read -r line; do
    case "$line" in
        ""|"#"*) continue ;;
    esac
    sum=${line%% *}
    name=${line#* }
    name=${name# }
    case "$sum" in
        ""|*[!0-9a-f]*) echo "vng-rocky-kernel.sh: bad sums line in $SUMS: $line" >&2; exit 2 ;;
    esac
    [ "${#sum}" -eq 64 ] || { echo "vng-rocky-kernel.sh: bad sums line in $SUMS: $line" >&2; exit 2; }
    case "$name" in
        ""|*[!A-Za-z0-9.+_~-]*) echo "vng-rocky-kernel.sh: unsafe RPM name in $SUMS: $name" >&2; exit 2 ;;
    esac
    case "$name" in
        *.rpm) ;;
        *) echo "vng-rocky-kernel.sh: not an RPM name in $SUMS: $name" >&2; exit 2 ;;
    esac
    printf '%s\n' "$name"
done) || exit 2
[ -n "$names" ] || { echo "vng-rocky-kernel.sh: no RPM sums in $SUMS" >&2; exit 2; }

mkdir -p "$RPMS"
count=0
for name in $names; do
    count=$((count + 1))
    if [ ! -f "$RPMS/$name" ]; then
        echo "vng-rocky-kernel.sh: downloading $name for $TAG" >&2
        curl -fsSL --retry 5 --retry-all-errors --retry-delay 2 \
            -o "$RPMS/$name.tmp" "$MIRROR$name" || { rm -f "$RPMS/$name.tmp"; echo "vng-rocky-kernel.sh: download failed: $MIRROR$name" >&2; exit 2; }
        mv "$RPMS/$name.tmp" "$RPMS/$name"
    fi
done
# Verify on every run, cache hit or not, then prove the exact RPM set:
# a stray or missing file fails instead of riding along.
(cd "$RPMS" && sha256sum --check "$SUMS") || { echo "vng-rocky-kernel.sh: RPM integrity check failed: $TAG" >&2; exit 2; }
found=$(cd "$RPMS" && ls -1q -- *.rpm 2>/dev/null | wc -l)
if [ "$found" -ne "$count" ]; then
    echo "vng-rocky-kernel.sh: RPM set changed for $TAG (want $count, found $found; re-record the sums)" >&2
    exit 2
fi

if layout_complete; then
    echo "vng-rocky-kernel.sh: layout complete for $TAG" >&2
    echo "kimg=$KIMG"
    exit 0
fi

echo "vng-rocky-kernel.sh: laying out $TAG under $AMD" >&2
TMPD=$(mktemp -d "${TMPDIR:-/tmp}/vng-rocky.XXXXXX") || { echo "vng-rocky-kernel.sh: mktemp failed" >&2; exit 2; }
trap 'rm -rf "$TMPD"' EXIT INT TERM
for name in $names; do
    rpm2cpio "$RPMS/$name" | (cd "$TMPD" && cpio -idm --quiet) || { echo "vng-rocky-kernel.sh: extraction failed: $name" >&2; exit 2; }
done
for boot in vmlinuz config System.map; do
    [ -f "$TMPD/lib/modules/$KVER/$boot" ] || { echo "vng-rocky-kernel.sh: RPM layout changed: lib/modules/$KVER/$boot missing from $TAG payloads" >&2; exit 2; }
done
mkdir -p "$AMD/boot" "$AMD/lib/modules"
rm -rf "$AMD/lib/modules/$KVER"
cp -p "$TMPD/lib/modules/$KVER/vmlinuz" "$AMD/boot/vmlinuz-$KVER"
cp -p "$TMPD/lib/modules/$KVER/config" "$AMD/boot/config-$KVER"
cp -p "$TMPD/lib/modules/$KVER/System.map" "$AMD/boot/System.map-$KVER"
cp -rp "$TMPD/lib/modules/$KVER" "$AMD/lib/modules/$KVER"
depmod -b "$AMD" "$KVER" || { echo "vng-rocky-kernel.sh: depmod failed for $KVER" >&2; exit 2; }
rm -rf "$TMPD"
trap - EXIT INT TERM
layout_complete || { echo "vng-rocky-kernel.sh: layout incomplete after build for $TAG" >&2; exit 2; }
echo "kimg=$KIMG"
