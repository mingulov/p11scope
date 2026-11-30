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


def emit_step_summary(returncode, summary_path):
    """Write the constant step summary for a CI boundary wrapper run.

    The returncode selects the constant (zero passes, anything else
    fails); only the constant line is written and printed, to stdout on
    pass and stderr on failure. Renderer only: always succeeds when its
    arguments parse, so a summary failure can never mask the step code.
    """
    if returncode == 0:
        summary = render_privacy_passed()
    else:
        summary = render_privacy_failure()
    with open(summary_path, "w", encoding="utf-8") as stream:
        stream.write(summary + "\n")
    if returncode == 0:
        print(summary)
    else:
        print(summary, file=sys.stderr)
    return 0


def _emit_main(argv):
    if len(argv) != 3 or argv[0] != "emit":
        print("usage: _canary_emit.py emit RETURNCODE SUMMARY_PATH",
              file=sys.stderr)
        return 2
    try:
        returncode = int(argv[1])
    except ValueError:
        print("usage: _canary_emit.py emit RETURNCODE SUMMARY_PATH",
              file=sys.stderr)
        return 2
    try:
        return emit_step_summary(returncode, argv[2])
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
