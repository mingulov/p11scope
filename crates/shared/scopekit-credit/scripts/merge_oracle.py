#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Merge scratch-oracle outcomes into the differential corpora.

The oracle executes the real base implementations on the corpus inputs
(see ORACLE.md). This script joins its `ORACLE|<case>|<input>|<outcome>`
lines with `tests/corpus/<case>.txt`, keyed by (case, input) so input
order never matters; duplicate keys on either side are rejected.

- `merge --check`: report every vector where the oracle disagrees with
  the recorded outcome (modulo sample fields and SKIP lines). A
  disagreement means the transcription or the oracle is wrong:
  investigate, fix the wrong side, re-run. Never merge blindly.
- `merge --write`: rewrite the corpora with oracle outcomes, preserving
  the sample-count fields the oracle cannot observe (leader `n`,
  joint `s`) and leaving SKIP vectors (time-travel) untouched. Output
  keeps corpus order.

The committed `tests/corpus/oracle.txt` is directly checkable:
    python3 -I scripts/merge_oracle.py --check tests/corpus/oracle.txt
must exit 0 (also wired as `api_guards::oracle_merge_check_is_clean`).
Raw run files work the same way.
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
    if len(argv) != 3 or argv[1] not in ("--check", "--write"):
        print(
            "usage: merge_oracle.py (--check|--write) <oracle-capture.txt>",
            file=sys.stderr,
        )
        return 2
    mode, oracle_path = argv[1], Path(argv[2])
    root = Path(__file__).resolve().parent.parent
    corpus_dir = root / "tests" / "corpus"
    # Parallel libtest output merges `test ...` status text onto oracle
    # lines; the ORACLE marker itself is always contiguous (one println!).
    # Keyed by (case, input): order never matters, duplicates are bugs.
    oracle = {}
    failures = []
    for line in oracle_path.read_text().splitlines():
        if line.startswith("#") or "ORACLE|" not in line:
            continue
        line = line[line.index("ORACLE|"):].strip()
        _, case, rest = line.split("|", 2)
        oracle_input, oracle_out = rest.rsplit("|", 1)
        key = (case, oracle_input)
        if key in oracle:
            failures.append(f"duplicate oracle line for {case}: {oracle_input}")
        oracle[key] = oracle_out
    for case, keep in sorted(ORACLE_CASES.items()):
        path = corpus_dir / f"{case}.txt"
        recorded = [
            line.strip() for line in path.read_text().splitlines()
            if line.strip() and not line.startswith("#")
        ]
        seen_inputs = set()
        merged = []
        for index, recorded_line in enumerate(recorded):
            recorded_input, _, recorded_out = recorded_line.partition(" => ")
            if recorded_input in seen_inputs:
                failures.append(f"{case} line {index}: duplicate corpus input")
                merged.append(recorded_line)
                continue
            seen_inputs.add(recorded_input)
            if (case, recorded_input) not in oracle:
                failures.append(f"{case} line {index}: no oracle line for input")
                merged.append(recorded_line)
                continue
            oracle_out = oracle[(case, recorded_input)]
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
                        f"{case} line {index} ({recorded_input}): field {key}: "
                        f"oracle {value} != recorded {recorded_fields.get(key)}")
            final = oracle_out
            for key in keep:
                final += f" {key}={recorded_fields[key]}"
            merged.append(f"{recorded_input} => {final}")
        # Oracle lines with no corpus vector are stale (input removed).
        for (oline_case, oline_input) in oracle:
            if oline_case != case:
                continue
            if not any(line.partition(" => ")[0] == oline_input for line in recorded):
                failures.append(f"{case}: oracle line without a corpus vector")
                break
        if mode == "--write" and not any(
            f.startswith(case + " ") or f.startswith(case + " line") for f in failures
        ):
            header = [
                "# SPDX-License-Identifier: GPL-3.0-or-later",
                "# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>",
                f"# case: {case}",
                "# input => recorded outcome (oracle-backed; SKIP lines and",
                "# leader-n/joint-s sample fields stay transcription-counted; see ORACLE.md)",
            ]
            path.write_text("\n".join(header + merged) + "\n")
    # The merge must never touch inspection-only corpora.
    oracle_cases = {case for case, _ in oracle}
    for case in sorted(INSPECTION_CASES):
        if case in oracle_cases:
            failures.append(f"{case}: unexpected oracle output for inspection-only case")
    # Unknown cases are typos, not data.
    for case in sorted(oracle_cases):
        if case not in ORACLE_CASES and case not in INSPECTION_CASES:
            failures.append(f"{case}: oracle output for an unknown case")
    if failures:
        print(f"{len(failures)} oracle/recorded disagreement(s):")
        for failure in failures:
            print(f"- {failure}")
        return 1
    print(f"oracle agrees on all {len(oracle)} vectors")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
