#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# Validate the four required system-scope capture records (extracted from
# the privileged-e2e job). Runs only under scripts/ci/run-private.sh: it
# reads capture evidence, so its stdio must stay inside the wrapper.
[ "${RUN_PRIVATE_ACTIVE:-}" = "1" ] || {
    echo "validate-system-records-step.sh: run only via scripts/ci/run-private.sh" >&2
    exit 2
}
set -euo pipefail
python3 -I - "$TMPDIR/hosted-system-e2e/matrix.json" <<'PY'
import json
import sys
from pathlib import Path

def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)

matrix = json.loads(Path(sys.argv[1]).read_text())
require(matrix.get("schema") == "p11scope/system-scope-matrix/v1", "matrix schema")
expected = {"pid/metrics", "pid/profile", "system/metrics", "system/profile"}
records = matrix["records"]
require(set(records) == expected, "four distinct capture records required")
for key in sorted(expected):
    row = records[key]
    condition = row["condition"]
    require(key == condition["scope"] + "/" + condition["mode"], "cell identity")
    require(condition["n_calls"] == 20000, "expected workload size")
    truth = row["truth_vs_observed"]
    require(truth["truth"]["C_GenerateRandom"] == 20000, "nonzero workload truth")
    require(truth["counts_match"] is True, "expected-count oracle failed")
    require(row["window"]["window_valid"] is True, "capture window oracle failed")
    harness = row["harness"]
    require(harness["observer_exit"] == 0, "observer exit")
    require(harness["observer_timed_out"] is False, "observer timeout")
    require(harness["observer_signal"] is None, "observer signal")
    evidence = row["evidence"]
    for name in ("event_loss", "semantic_capture_failures"):
        value = evidence["counters"][name]
        require(type(value) is int and value == 0, "capture loss counter: " + name)
    pending = evidence["in_flight_at_end"]
    require(type(pending) is int and pending == 0, "calls remain in flight")
    report = json.loads(Path(row["artifacts"]["report"]).read_text())
    require(report["evidence"]["drain_proven"] is True, "final drain unproven")
    print("PASS " + key + " expected_random_calls=20000")
PY
