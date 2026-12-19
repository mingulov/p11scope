#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# Disable the packages.microsoft.com apt source on a GitHub runner.
#
# The ubuntu-26.04 runner image ships that source, and its host answered
# `apt-get update` with 403 on 2026-12-17 (three jobs). No job installs
# anything from it, so every workflow runs this helper before each
# `apt-get update` instead of tolerating apt errors. It removes only the
# source entries that name the host: whole files when nothing else is in
# them, otherwise just the matching lines (.list) or stanzas (.sources).
#
# usage: apt-disable-ms-source.sh        (uses sudo unless already root)
# Environment (tests): P11_APT_DIR (default /etc/apt), P11_APT_SUDO
# (default sudo -n when not root; set empty to run without).
# Records on stderr: `apt-disable-ms-source: disabled FILE`; the final
# line is `apt-disable-ms-source: done N`. Exit status 0, or nonzero when
# an edit fails.
set -eu

apt_dir=${P11_APT_DIR:-/etc/apt}
if [ "${P11_APT_SUDO+set}" = set ]; then
    as_root=$P11_APT_SUDO
elif [ "$(id -u)" -eq 0 ]; then
    as_root=
else
    as_root="sudo -n"
fi
host=packages.microsoft.com
count=0

strip_file() {
    file=$1
    case $file in
        *.sources) filter='BEGIN{RS="";ORS="\n\n"} index($0,host)==0' ;;
        *) filter='index($0,host)==0' ;;
    esac
    [ -f "$file" ] || return 0
    grep -qF -- "$host" "$file" || return 0
    tmp=$(mktemp)
    awk -v host="$host" "$filter" "$file" >"$tmp"
    if grep -qvE '^[[:space:]]*(#.*)?$' "$tmp"; then
        $as_root cp -- "$tmp" "$file"
    else
        $as_root rm -f -- "$file"
    fi
    rm -f -- "$tmp"
    echo "apt-disable-ms-source: disabled $file" >&2
    count=$((count + 1))
}

for file in "$apt_dir/sources.list" "$apt_dir"/sources.list.d/*.list \
    "$apt_dir"/sources.list.d/*.sources; do
    strip_file "$file"
done
echo "apt-disable-ms-source: done $count" >&2
