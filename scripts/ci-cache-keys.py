# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Cache key components for the hosted CI jobs (v0.7.3 CI speed, piece 1).

Every hosted job that restores a cache needs the same two components the
inline workflow steps compute today:

- ``image``: the runner image (``ImageOS``-``ImageVersion``), so an image
  update starts every cache cold;
- ``cc``: the first 16 hex digits of the SHA-256 over the installed apt C
  toolchain versions (``dpkg-query -W`` for the pinned package list), so a
  toolchain update invalidates the target caches whose build scripts
  invoke it.

This script is the single implementation of both, so a typo in one job's
inline shell can no longer skew that job's keys silently. Its output lines
are ``NAME=value`` pairs for ``$GITHUB_OUTPUT``; the workflow keeps
composing the exact cache keys from them exactly as today, so existing
caches keep hitting byte for byte.

Usage:
  python3 -I scripts/ci-cache-keys.py >>"$GITHUB_OUTPUT"
  python3 -I scripts/ci-cache-keys.py --cc >>"$GITHUB_OUTPUT"

Without ``--cc`` only ``image`` is printed (jobs without the apt C
toolchain); with ``--cc`` both are. Any failure is a refusal (exit 1),
never a guessed component: a wrong component would serve a foreign
cache, and a blank one would poison the key.
"""

import hashlib
import os
import subprocess
import sys

# The exact package list the inline workflow steps digest. Order matters:
# the digest is over the dpkg output bytes in this order.
CC_PACKAGES = ("clang-18", "gcc", "gcc-multilib", "libseccomp-dev", "llvm")


class CacheKeyError(Exception):
    pass


def image_component(env):
    """``ImageOS-ImageVersion``; both must be present and non-blank."""
    image_os = env.get("ImageOS", "")
    image_version = env.get("ImageVersion", "")
    if not image_os.strip() or not image_version.strip():
        raise CacheKeyError("ImageOS/ImageVersion are not both set and non-blank")
    return f"{image_os}-{image_version}"


def cc_digest(dpkg_output):
    """First 16 hex digits of SHA-256 over the dpkg output bytes.

    Equivalent to the shell ``dpkg-query ... | sha256sum | cut -c1-16``:
    the hash runs over the same bytes, and the cut keeps the same prefix.
    """
    return hashlib.sha256(dpkg_output).hexdigest()[:16]


def run_dpkg_query():
    """The pinned ``dpkg-query -W`` invocation; refuses on any failure."""
    try:
        completed = subprocess.run(
            ["dpkg-query", "-W", "-f=${Package}=${Version}\n", *CC_PACKAGES],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
    except OSError as exc:
        raise CacheKeyError(f"dpkg-query failed to start: {exc}") from exc
    if completed.returncode != 0:
        detail = completed.stderr.decode("utf-8", "replace").strip()
        raise CacheKeyError(f"dpkg-query exited {completed.returncode}: {detail}")
    if not completed.stdout:
        raise CacheKeyError("dpkg-query printed no package versions")
    return completed.stdout


def components(with_cc, env, dpkg=None):
    """[("image", value), ...]; ``dpkg`` injects the query for tests."""
    result = [("image", image_component(env))]
    if with_cc:
        result.append(("cc", cc_digest(dpkg() if dpkg else run_dpkg_query())))
    return result


def main(argv):
    if argv == []:
        with_cc = False
    elif argv == ["--cc"]:
        with_cc = True
    else:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        pairs = components(with_cc, os.environ)
    except CacheKeyError as error:
        print(f"ci-cache-keys: {error}", file=sys.stderr)
        return 1
    for name, value in pairs:
        print(f"{name}={value}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
