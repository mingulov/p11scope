#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""One shared Git-hygiene guard for every movecheck proof path.

The historical snapshot audit, the historical full audit, the forward
prover and the advisory step all treat Git objects as immutable evidence,
so they must all refuse the same rewritten-history shapes before their
first object read: replacement objects, grafts (file or environment),
refs/replace/* entries, and shallow clones. Each entry point sets
GIT_NO_REPLACE_OBJECTS=1 in its own process first (a child cannot export
to its parent), then calls check(); the CLI form verifies the caller did.
"""
import os
import subprocess
import sys
from pathlib import Path


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args])


def check(root):
    """Refuse rewritten or incomplete Git history at root (raises ValueError)."""
    if os.environ.get("GIT_NO_REPLACE_OBJECTS") != "1":
        raise ValueError("replacement objects are not disabled "
                         "(GIT_NO_REPLACE_OBJECTS=1 is required)")
    if "GIT_GRAFT_FILE" in os.environ:
        raise ValueError("GIT_GRAFT_FILE is set; grafted Git history refused")
    graft = git(root, "rev-parse", "--path-format=absolute",
                "--git-path", "info/grafts")
    if os.path.lexists(os.fsdecode(graft.removesuffix(b"\n"))):
        raise ValueError(".git/info/grafts exists; grafted Git history refused")
    if git(root, "for-each-ref", "--format=%(refname)", "refs/replace/"):
        raise ValueError("refs/replace/* exists; replacement objects refused")
    if git(root, "rev-parse", "--is-shallow-repository") != b"false\n":
        raise ValueError("shallow repository; complete Git history required")


def main(argv):
    root = Path(argv[1]) if len(argv) > 1 else Path.cwd()
    check(root)
    print(f"movecheck git hygiene: {root} ok")


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        sys.exit(f"movecheck git hygiene: {exc}")
