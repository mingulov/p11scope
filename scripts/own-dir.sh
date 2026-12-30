#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
# Sourced, not run.

# Folders these scripts empty. A script removes a folder it did not create in
# this very step only when one of them made exactly that folder: the mark lies
# beside it (DIR.p11scope-own), so nothing is added to what a build or a tool
# finds inside, and holds the folder's device, inode and creation time. A file
# system gives the inode of a removed folder to a new one, so only the time
# tells the two apart; where none is recorded, nothing that holds a file is
# removed. An empty folder may go. Anything else is refused, so a --work or OUT
# that names a user's folder loses nothing.
own_dir_id() {
    stat -c '%d:%i:%w' -- "$1"
}

own_dir_remove() {
    [ -n "${1:-}" ] || { echo "no folder named to remove" >&2; return 1; }
    set -- "${1%/}"
    if [ -e "$1" ] || [ -L "$1" ]; then
        if [ -L "$1" ] || [ ! -d "$1" ]; then
            echo "refusing to remove $1: these scripts did not make it; name a new folder" >&2
            return 1
        elif [ -z "$(ls -A -- "$1" 2>&1)" ]; then
            # rmdir, so that a file put there just now is not lost.
            rmdir -- "$1" || return 1
        else
            own_dir_now=$(own_dir_id "$1") || return 1
            case $own_dir_now in
                *:-|*:\?)
                    echo "refusing to remove $1: this file system records no creation time, so these scripts cannot tell that they made it; remove it yourself or name a new folder" >&2
                    return 1 ;;
            esac
            if [ "$(cat -- "$1.p11scope-own" 2>/dev/null)" != "$own_dir_now" ]; then
                echo "refusing to remove $1: these scripts did not make it; name a new folder" >&2
                return 1
            fi
            rm -rf -- "$1" || return 1
        fi
    fi
    rm -f -- "$1.p11scope-own"
}

# own_dir_mark DIR: DIR is ours, for a later own_dir_remove.
own_dir_mark() {
    own_dir_id "${1%/}" > "${1%/}.p11scope-own"
}

# own_dir_new DIR: DIR as a new empty folder of ours. The last folder is made
# without -p: one that appeared meanwhile is not marked as ours.
own_dir_new() {
    own_dir_remove "$1" && mkdir -p -- "$(dirname -- "${1%/}")" && mkdir -- "${1%/}" &&
        own_dir_mark "$1"
}
