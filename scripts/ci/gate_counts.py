#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Central fail-closed validators for CI gate counts.

Every gate judge that scores a run selection or reads a suppression
counter uses these helpers instead of hand-rolled checks, so a new
gate cannot silently reintroduce a vacuous pass or a malformed count:

* valid_selection: a judged selection names >= 1 run and carries >= 1
  evidence row (an empty selection never qualifies).
* is_nonnegative_int: strict nonnegative-int shape (exact type: bool
  is not an int, floats and numeric strings are not ints).

Absence is the caller's decision: readers default a missing counter
to 0 (pre-suppression documents are legal); a PRESENT value must
pass is_nonnegative_int. Neither helper ever raises: unparsable
input refuses (False).
"""


def is_nonnegative_int(value):
    """True for a genuine int >= 0. Bool, float, str all refuse."""
    return type(value) is int and value >= 0


def valid_selection(total, items):
    """True unless the selection is empty: total < 1 or no rows.

    total is the declared run count: an exact int, or the CLI digit
    string (ASCII digits only; unicode digits, signs, blanks and
    floats refuse). items is the collected evidence rows. Never
    raises: anything unparsable or empty refuses.
    """
    if isinstance(total, bool):
        return False
    if isinstance(total, str):
        if not total.isascii() or not total.isdigit():
            return False
        total = int(total)
    if type(total) is not int or total < 1:
        return False
    try:
        return len(items) >= 1
    except TypeError:
        return False
