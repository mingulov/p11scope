#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Single failure-emit path for the privacy canary checkers.

When a canary run fails, nothing derived from the capture may be uploaded
or printed: no diagnostics, no keys, no counts objects, no event text.
Every checker CLI routes all of its failure output through
emit_privacy_failure(), which prints exactly one fixed message built
only from a constant template plus two code-formatted integers, then
exits nonzero. Pass output stays separate and is audited literal by
literal (see the emit-site pin test); this module never renders
capture-derived content in any form.
"""
import sys

FAILURE_MESSAGES = {
    "canary_failed": (
        "privacy canary failed: {hits} hits in {files} files; "
        "diagnostics withheld"
    ),
}

_MAX_COUNT = 999999


def render_privacy_failure(hits=1, files=1):
    """The exact failure line; integers only, no capture content."""
    for value in (hits, files):
        if type(value) is not int or not 0 <= value <= _MAX_COUNT:
            raise TypeError("privacy failure counts must be bounded ints")
    return FAILURE_MESSAGES["canary_failed"].format(hits=hits, files=files)


def emit_privacy_failure(hits=1, files=1):
    """Print exactly the fixed failure message to stderr and exit 1.

    This is the single function through which every failure byte of a
    canary run flows. It never inspects, formats or echoes capture
    content: only the constant template and two validated integers.
    """
    print(render_privacy_failure(hits=hits, files=files), file=sys.stderr)
    raise SystemExit(1)
