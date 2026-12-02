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

PASS_MESSAGES = {
    "canary_passed": "privacy canary passed",
}

#: The wrapper failure line for a non-canary step: the wrapped command
#: is not a canary checker (cell drivers, record validators, release
#: assembly), so a canary-hits count would misattribute the failure.
#: A constant, like every other emitted line: no stdio, no counts
#: object, no capture content in any form.
STEP_FAILURE = "step failed; output withheld"

#: The wrapper pass line for a non-canary step: the wrapped command
#: is not a canary checker, so the canary pass line would misattribute
#: the pass. A constant, like every other emitted line.
STEP_PASSED = "step passed; output withheld"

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


def render_privacy_passed():
    """The exact pass line; a constant, no capture content."""
    return PASS_MESSAGES["canary_passed"]


def render_step_failure():
    """The exact non-canary failure line; a constant, no capture content."""
    return STEP_FAILURE


def render_step_passed():
    """The exact non-canary pass line; a constant, no capture content."""
    return STEP_PASSED


def emit_step_summary(returncode, summary_path, canary=False):
    """Write the constant step summary for a CI boundary wrapper run.

    The returncode selects pass/fail (zero passes, anything else
    fails); the step kind selects the constant: a canary step keeps
    its pass line or its hits/files counts, a non-canary step reports
    only that it passed or failed with its output withheld. Only the
    constant line is written and printed, to stdout on pass and stderr
    on failure. Renderer only: always succeeds when its arguments
    parse, so a summary failure can never mask the step code.
    """
    if returncode == 0:
        summary = render_privacy_passed() if canary else render_step_passed()
    elif canary:
        summary = render_privacy_failure()
    else:
        summary = render_step_failure()
    with open(summary_path, "w", encoding="utf-8") as stream:
        stream.write(summary + "\n")
    if returncode == 0:
        print(summary)
    else:
        print(summary, file=sys.stderr)
    return 0


_EMIT_USAGE = "usage: _canary_emit.py emit [--canary] RETURNCODE SUMMARY_PATH"


def _emit_main(argv):
    args = list(argv)
    canary = False
    if len(args) >= 2 and args[0] == "emit" and args[1] == "--canary":
        canary = True
        del args[1]
    if len(args) != 3 or args[0] != "emit":
        print(_EMIT_USAGE, file=sys.stderr)
        return 2
    try:
        returncode = int(args[1])
    except ValueError:
        print(_EMIT_USAGE, file=sys.stderr)
        return 2
    try:
        return emit_step_summary(returncode, args[2], canary=canary)
    except OSError as error:
        print(f"_canary_emit.py: cannot write summary: {error}",
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(_emit_main(sys.argv[1:]))


def guarded_main(main):
    """Run a checker CLI entry, collapsing every failure to the constant.

    Returns main()'s exit code when it is None or an int (success and
    pre-capture usage paths). Anything else -- any exception, a
    message-carrying SystemExit, a non-integer return -- emits only the
    fixed failure message. In particular a traceback can never reach
    uploaded logs through this entry point: tracebacks render the very
    exception text this gate exists to withhold.
    """
    try:
        code = main()
    except SystemExit as stop:
        if stop.code is None or stop.code == 0:
            return 0
        if type(stop.code) is int:
            return stop.code
        emit_privacy_failure()
    except Exception:
        emit_privacy_failure()
    if code is None or code == 0:
        return 0
    if type(code) is int:
        return code
    emit_privacy_failure()
