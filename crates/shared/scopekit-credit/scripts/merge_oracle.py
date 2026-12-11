#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Merge scratch-oracle outcomes into the differential corpora.

The oracle executes the real base implementations on the corpus inputs
(see ORACLE.md). This script joins its `ORACLE|<case>|<input>|<outcome>`
lines with `tests/corpus/<case>.txt`:

- `merge --check`: report every line where the oracle disagrees with the
  recorded outcome (modulo sample fields and SKIP lines). A disagreement
  means the transcription or the oracle is wrong: investigate, fix the
  wrong side, re-run. Never merge a disagreement blindly.
- `merge --write`: rewrite the corpora with oracle outcomes, preserving
  the sample-count fields the oracle cannot observe (leader `n`,
  joint `s`) and leaving SKIP lines (time-travel vectors) untouched.

Usage (from the crate dir):
    python3 -I scripts/merge_oracle.py --check ORACLE_RUN.txt
    python3 -I scripts/merge_oracle.py --write ORACLE_RUN.txt
"""

import sys
from pathlib import Path

# Cases whose corpora the oracle covers, and per-case fields the oracle
# cannot observe (kept from the recorded line).
ORACLE_CASES = {
    "leaf": (),
    "slice": (),
    "retry": (),
    "scrub": (),
    "leader": ("n",),
    "recovery": (),
    "holder": (),
    "stride": (),
    "cert": (),
    "joint": ("s",),
    "cgroup": (),
    "scanpass": (),
    "fold": (),
    "rows64": (),
    "parse": (),
    "ready": (),
    "unpaced": (),
}

# Pattern/image cases with no executable oracle: transcription-verified,
# documented in ORACLE.md. The merge must never touch them.
INSPECTION_CASES = {"retained", "cadence", "intake", "work"}


def split_fields(outcome):
    return outcome.split(" ")


def main(argv):
    mode, oracle_path = argv[1], Path(argv[2])
    assert mode in ("--check", "--write"), mode
    root = Path(__file__).resolve().parent.parent
    corpus_dir = root / "tests" / "corpus"
    # Parallel libtest output merges `test ...` status text onto oracle
    # lines; the ORACLE marker itself is always contiguous (one println!).
    oracle_lines = []
    for line in oracle_path.read_text().splitlines():
        if "ORACLE|" in line:
            oracle_lines.append(line[line.index("ORACLE|"):].strip())
    by_case = {}
    for line in oracle_lines:
        _, case, rest = line.split("|", 2)
        oracle_input, oracle_out = rest.rsplit("|", 1)
        by_case.setdefault(case, []).append((oracle_input, oracle_out))
    failures = []
    for case, keep in sorted(ORACLE_CASES.items()):
        path = corpus_dir / f"{case}.txt"
        recorded = [
            line.strip() for line in path.read_text().splitlines()
            if line.strip() and not line.startswith("#")
        ]
        oracles = by_case.get(case, [])
        if len(oracles) != len(recorded):
            failures.append(
                f"{case}: oracle has {len(oracles)} lines, corpus has {len(recorded)}")
            continue
        merged = []
        for index, ((oracle_input, oracle_out), recorded_line) in enumerate(zip(oracles, recorded)):
            recorded_input, _, recorded_out = recorded_line.partition(" => ")
            if oracle_input != recorded_input:
                failures.append(
                    f"{case} line {index}: input drift:\n  oracle:   {oracle_input}\n  recorded: {recorded_input}")
                merged.append(recorded_line)
                continue
            if oracle_out == "SKIP":
                merged.append(recorded_line)
                continue
            oracle_fields = {
                kv.split("=", 1)[0]: kv.split("=", 1)[1]
                for kv in split_fields(oracle_out)
            }
            recorded_fields = {
                kv.split("=", 1)[0]: kv.split("=", 1)[1]
                for kv in split_fields(recorded_out)
            }
            # Every oracle-emitted field must match the recorded one,
            # except the kept sample fields (absent from oracle output).
            for key, value in oracle_fields.items():
                if recorded_fields.get(key) != value:
                    failures.append(
                        f"{case} line {index} ({oracle_input}): field {key}: "
                        f"oracle {value} != recorded {recorded_fields.get(key)}")
            final = oracle_out
            for key in keep:
                final += f" {key}={recorded_fields[key]}"
            in_order = " ".join(
                [f"{k}={v}" for k, v in
                 [(kv.split('=', 1)[0], kv.split('=', 1)[1]) for kv in split_fields(final)]]
            )
            merged.append(f"{oracle_input} => {in_order}")
        if mode == "--write" and not any(f.startswith(case + " ") or f.startswith(case + " line") for f in failures):
            header = [
                "# SPDX-License-Identifier: GPL-3.0-or-later",
                "# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>",
                f"# case: {case}",
                "# input => recorded outcome (oracle-backed; SKIP lines and",
                "# leader-n/joint-s sample fields stay transcription-counted; see ORACLE.md)",
            ]
            path.write_text("\n".join(header + merged) + "\n")
    # The merge must never touch inspection-only corpora.
    if mode == "--write":
        for case in sorted(INSPECTION_CASES):
            if case in by_case:
                failures.append(f"{case}: unexpected oracle output for inspection-only case")
    if failures:
        print(f"{len(failures)} oracle/recorded disagreement(s):")
        for failure in failures:
            print(f"- {failure}")
        return 1
    print(f"oracle agrees on all {sum(len(v) for v in by_case.values())} lines")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
