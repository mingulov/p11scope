#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
# Sourced, not run.

# Folders these scripts empty. A script removes a folder it did not create in
# this very step only when one of them made exactly that folder: the mark lies
# beside it (DIR.p11scope-own), so nothing is added to what a build or a tool
# finds inside, and holds the folder's device and inode, so another folder put
# in its place later is not taken for ours. An empty folder may go. Anything
# else is refused, so a --work or OUT that names a user's folder loses nothing.
own_dir_remove() {
    [ -n "${1:-}" ] || { echo "no folder named to remove" >&2; return 1; }
    set -- "${1%/}"
    if [ -e "$1" ] || [ -L "$1" ]; then
        if [ -L "$1" ] || [ ! -d "$1" ] || { [ -n "$(ls -A -- "$1" 2>&1)" ] &&
            [ "$(cat -- "$1.p11scope-own" 2>/dev/null)" != "$(stat -c %d:%i -- "$1")" ]; }; then
            echo "refusing to remove $1: these scripts did not make it; name a new folder" >&2
            return 1
        fi
        rm -rf -- "$1" || return 1
    fi
    rm -f -- "$1.p11scope-own"
}

# own_dir_mark DIR: DIR is ours, for a later own_dir_remove.
own_dir_mark() {
    stat -c %d:%i -- "${1%/}" > "${1%/}.p11scope-own"
}

# own_dir_new DIR: DIR as a new empty folder of ours.
own_dir_new() {
    own_dir_remove "$1" && mkdir -p -- "$1" && own_dir_mark "$1"
}
