#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Mutation sweep for `check-callers.py`: drop each failure append (and
each early return) in turn, run the committed inventory test binaries,
and require at least one test to fail. Control-flow guards that own no
append are listed explicitly in HAND_MUTANTS. A surviving mutant is a
check no committed test kills. Restores the script after every mutant
and re-verifies the pristine green run at the end.

Usage: `python3 -I scripts/sweep.py CLOSURE_BIN NEGATIVES_BIN`
(binaries from `cargo test -p scopekit-uprobe-multi --no-run`).
Prints one line per mutant plus a killed/total summary; exits nonzero
when any mutant survives or the restore check fails.
"""

import re
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "check-callers.py"

# (label, old, new): control-flow guards with no failure append of
# their own. Each replacement must occur exactly once; the mutant must
# compile and must fail at least one committed test.
HAND_MUTANTS = [
    (
        "emit-ignores-scan-failures",
        "        if scan_failures:\n",
        "        if False:  # SWEEP-MUTANT\n",
    ),
]


def spans(lines):
    """(start, end_exclusive, label) per failure site.

    A site is a `failures.append(` call (paren-balanced span) or an
    early `return [(` verdict. Mutating a site replaces its span with
    `pass`, forcing the check to stay silent.
    """
    found = []
    for index, line in enumerate(lines):
        if "failures.append(" in line:
            depth = 0
            end = index
            for k in range(index, len(lines)):
                for char in lines[k]:
                    if char == "(":
                        depth += 1
                    elif char == ")":
                        depth -= 1
                end = k + 1
                if depth == 0:
                    break
            else:  # pragma: no cover - malformed script, cannot happen
                raise SystemExit(f"unbalanced append at line {index + 1}")
            code = re.search(r'"([a-z-]+)"', "".join(lines[index:end]))
            found.append((index, end, code.group(1) if code else "unknown"))
        elif re.match(r"\s*return\s+\[", line):
            found.append((index, index + 1, "early-return"))
    return found


def run(binary):
    completed = subprocess.run(
        [str(binary)], capture_output=True, text=True, timeout=600
    )
    return completed.returncode == 0


def main(argv):
    if len(argv) != 3:
        print("usage: sweep.py CLOSURE_BIN NEGATIVES_BIN", file=sys.stderr)
        return 2
    closure, negatives = Path(argv[1]), Path(argv[2])
    pristine = SCRIPT.read_bytes()
    lines = pristine.decode("utf-8").splitlines(keepends=True)
    sites = spans(lines)
    if not sites:
        print("no failure sites found", file=sys.stderr)
        return 2
    mutants = [(start, end, label, None, None) for start, end, label in sites]
    for label, old, new in HAND_MUTANTS:
        at = pristine.decode("utf-8").find(old)
        if at < 0 or pristine.decode("utf-8").count(old) != 1:
            print(f"hand mutant {label!r} matches nothing unique", file=sys.stderr)
            return 2
        mutants.append((-1, -1, label, old, new))
    print(f"sweeping {len(mutants)} mutants ({len(sites)} appends)")
    killed, survived = 0, []
    try:
        for number, (start, end, label, old, new) in enumerate(mutants, start=1):
            if old is None:
                indent = lines[start][: len(lines[start]) - len(lines[start].lstrip())]
                text = "".join(lines[:start] + [f"{indent}pass  # SWEEP-MUTANT\n"] + lines[end:])
            else:
                text = pristine.decode("utf-8").replace(old, new)
            try:
                compile(text, str(SCRIPT), "exec")
            except SyntaxError as error:
                print(f"[{number}/{len(mutants)}] BAD MUTANT {label}: {error}")
                return 2
            SCRIPT.write_text(text, encoding="utf-8")
            closure_ok = run(closure)
            negatives_ok = run(negatives)
            if not closure_ok or not negatives_ok:
                killed += 1
                print(f"[{number}/{len(mutants)}] KILLED {label} (closure_ok={closure_ok} negatives_ok={negatives_ok})", flush=True)
            else:
                survived.append(label)
                print(f"[{number}/{len(mutants)}] SURVIVED {label}", flush=True)
    finally:
        SCRIPT.write_bytes(pristine)
    if SCRIPT.read_bytes() != pristine:
        print("restore failed", file=sys.stderr)
        return 2
    print(f"restored pristine script ({len(pristine)} bytes)")
    closure_ok = run(closure)
    negatives_ok = run(negatives)
    print(f"pristine green: closure_ok={closure_ok} negatives_ok={negatives_ok}")
    print(f"sweep: {killed}/{len(mutants)} killed")
    if survived:
        print(f"survivors: {sorted(survived)}")
    return 0 if (not survived and closure_ok and negatives_ok) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
