#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# Release receipt summary for CI (extracted from the release-preview job).
# Runs only under scripts/ci/run-private.sh: it reads release receipts,
# so its stdio must stay inside the boundary wrapper. (Its step-summary
# file write is fixed IDs and constrained codes by construction.)
[ "${RUN_PRIVATE_ACTIVE:-}" = "1" ] || {
    echo "release-receipt-summary-step.sh: run only via scripts/ci/run-private.sh" >&2
    exit 2
}
set -euo pipefail
for receipt in "$RUNNER_TEMP/release-evidence/receipt" "$RUNNER_TEMP/release-evidence/receipt-p0"; do
python3 -I - "$receipt" "$GITHUB_STEP_SUMMARY" <<'PY'
from pathlib import Path
import re
import sys

# Publish only fixed IDs and constrained error codes, never raw logs.
import json

STAGES = {
    "=== release privacy gate ===": "privacy-gate",
    "=== p11scope: dynamic-build attach correctness ===": "dynamic-attach",
    "=== p11scope: isolated safe-only official static build ===": "static-build",
    "=== p11scope-discover: dynamic glibc + dynamic musl builds ===": "discover-containers",
    "--- smoke run: p11scope-discover (glibc), on host ---": "discover-host-smoke",
    "=== packaged discovery helper smoke ===": "packaged-helper-smoke",
    "=== p11scope: smoke run of the packaged STATIC artifact itself ===": "static-help-smoke",
    "=== official static hostile-target smoke ===": "static-hostile-smoke",
    "=== build-release: ALL OK ===": "body-complete",
}
SUBSTAGES = {
    "=== build ===": "build",
    "=== discover deterministic matrix providers ===": "canary-provider-discovery",
    "=== default-safe-profile (default profile) ===": "canary-default-safe-profile",
    "=== default-safe-trace (default trace) ===": "canary-default-safe-trace",
    "=== feature-safe-profile (feature profile) ===": "canary-feature-safe-profile",
    "=== feature-safe-trace (feature trace) ===": "canary-feature-safe-trace",
    "=== feature-unsafe-profile (feature-unsafe profile) ===": "canary-feature-unsafe-profile",
    "=== feature-unsafe-trace (feature-unsafe trace) ===": "canary-feature-unsafe-trace",
    "=== aggregate-only-metrics (default metrics) ===": "canary-aggregate-only-metrics",
    "=== live safe START policy: hostile exact-name and mechanism controls ===": "canary-safe-start",
    "=== live diagnostic START policy: distinct template faults ===": "canary-diagnostic-start",
    "=== owned-default-metrics (default owned metrics) ===": "canary-owned-default-metrics",
    "=== owned-feature-metrics (feature owned metrics) ===": "canary-owned-feature-metrics",
    "=== isolated seeded task-storage byte controls ===": "canary-task-storage",
    "=== assert capture-policy matrix ===": "canary-matrix-check",
    "=== softhsm token ===": "attach-token-setup",
    "=== observe (manifest-free: memory scan only) ===": "attach-scan",
    "=== observe (manifest corroborated against the scan) ===": "attach-manifest",
}
SIGNATURES = {
    "observer-readiness-custody-error": r"^capture-stopped-canary: observer-readiness: CustodyError$",
    "apt-dns-resolution": r"^W: Failed to fetch https?://\S+\s+Temporary failure resolving '[^']+'$",
    "apt-no-installation-candidate": r"^E: Package '[^']+' has no installation candidate$",
    "process-terminated": r"^Terminated$",
    "process-killed": r"^Killed$",
    "finalizer-artifact-ledger-unrecorded": r"^release artifact ledger was not recorded$",
    "cargo-compilation-failed": r"^error: could not compile ",
    "cargo-build-script-failed": r"^error: failed to run custom build command for ",
    "python-assertion-failed": r"^AssertionError(?::|$)",
    "capture-evidence-rejected": r"^capture evidence rejected:",
    "privacy-canary-failed": r"^privacy canary failed: [0-9]{1,6} hits in [0-9]{1,6} files; diagnostics withheld$",
    "canary-workload-identity-unavailable": r"^[a-z-]+ workload identity unavailable$",
    "canary-workload-exited-before-ready": r"^[a-z-]+ workload exited before complete READY$",
    "canary-workload-ready-missing": r"^[a-z-]+ workload never published complete READY$",
    "canary-workload-exited-before-oracle": r"^[a-z-]+ workload exited before START oracle completed$",
    "canary-workload-termination-failed": r"^[a-z-]+ workload could not be terminated$",
    "canary-workload-exit-mismatch": r"^[a-z-]+ workload exit status [0-9]{1,3}, expected SIGTERM status 143$",
}
PYTHON_SCRIPTS = {
    "capture-stopped-canary.py", "check-canary-evidence.py",
    "check-capture-evidence.py", "canary_process_custody.py",
    "dump-owned-bpf-maps.py", "qualify-task-storage-canary.py",
}
COUNTERS = {
    "event_loss", "start_insert_failures", "unmatched_returns", "rv_update_failures",
    "cgroup_scope_failures", "abi_refusals", "nest_untracked", "semantic_capture_failures",
    "unregistered_mechanisms", "unpublished_mechanisms", "template_tail_failures",
    "process_tracking_fallbacks", "process_tracking_failures", "process_tracking_evictions",
    "state_reconciliations", "session_cancel_ambiguities", "session_cancel_unknown_flags",
    "operation_state_imports", "auth_state_ambiguities", "async_target_failures",
    "async_orphans", "async_duplicates",
    "async_evictions", "fork_state_ambiguities", "semantic_state_drops", "mechanism_id_overflow",
    "semantic_history_drops",
    "pending_at_end", "malformed_records", "orphan_ops", "unmatched_closes",
    "shape_decode_failures", "shape_decode_total_failures", "discovery_conflicts",
    "discovery_uncorroborated", "module_ambiguous", "discovery_ring_loss",
    "discovery_state_failures", "discovery_read_failures", "discovery_truncated",
    "task_uprobe_link_losses", "coverage_retired_slots",
}
ERRNOS = {
    "EPERM": (1, "Operation not permitted"),
    "ENOENT": (2, "No such file or directory"),
    "ENOMEM": (12, "Cannot allocate memory"),
    "EACCES": (13, "Permission denied"),
    "EINVAL": (22, "Invalid argument"),
    "ENOSPC": (28, "No space left on device"),
    "EOPNOTSUPP": (95, "Operation not supported"),
    "ETIMEDOUT": (110, "Connection timed out"),
    "EDQUOT": (122, "Disk quota exceeded"),
}

def diagnostics(receipt):
    stage, substage = "unknown", "unknown"
    signals, rustc_codes, errnos = set(), set(), set()
    locations = set()
    counter_mismatches = set()
    stderr_state = "missing"
    for filename in ("stdout.log", "stderr.log"):
        path = receipt / filename
        if not path.is_file():
            continue
        nonempty, matched = False, False
        with path.open(encoding="utf-8", errors="replace") as stream:
            for raw in stream:
                line = raw.rstrip("\r\n")
                nonempty |= bool(line.strip())
                if filename == "stdout.log":
                    if line in STAGES:
                        stage, substage = STAGES[line], "unknown"
                    elif line in SUBSTAGES:
                        substage = SUBSTAGES[line]
                for label, pattern in SIGNATURES.items():
                    if re.search(pattern, line):
                        signals.add(label); matched = True
                counter = re.fullmatch(r"capture evidence rejected: ([a-z_]+): want (0|[1-9][0-9]{0,19}), got (0|[1-9][0-9]{0,19})", line)
                if counter and counter[1] in COUNTERS and len(counter_mismatches) < 64:
                    expected, observed = int(counter[2]), int(counter[3])
                    if expected < 2**64 and observed < 2**64:
                        counter_mismatches.add((counter[1], expected, observed))
                        matched = True
                location = re.fullmatch(r'  File "([^"\n]+)", line ([1-9][0-9]{0,5}), in [A-Za-z_][A-Za-z_0-9]*', line)
                if not location:
                    location = re.fullmatch(r'canary-failure-location: ([A-Za-z_][A-Za-z_0-9.-]*):([1-9][0-9]{0,5})', line)
                if location and len(locations) < 64:
                    script = Path(location[1]).name
                    if script in PYTHON_SCRIPTS:
                        locations.add((script, int(location[2])))
                        matched = True
                for code in re.findall(r"\berror\[(E[0-9]{4})\]:", line):
                    rustc_codes.add(code); matched = True
                for name, (number, message) in ERRNOS.items():
                    pattern = rf"\b{name}\b|\bos error {number}\b|{re.escape(message)}"
                    if re.search(pattern, line):
                        errnos.add(name); matched = True
        if filename == "stderr.log":
            stderr_state = "matched-signature" if matched else ("unknown" if nonempty else "empty")
    return dict(last_recorded_stage=stage, last_recorded_substage=substage,
                observed_signature_ids=sorted(signals), rustc_error_codes=sorted(rustc_codes),
                python_failure_locations=[dict(script=script, line=line) for script, line in sorted(locations)],
                counter_mismatches=[dict(counter=name, expected=expected, observed=observed)
                                    for name, expected, observed in sorted(counter_mismatches)],
                observed_errno_names=sorted(errnos), stderr_classification=stderr_state)

receipt, summary = map(Path, sys.argv[1:])
keys = ("head", "tree", "checker_status", "terminal_status",
        "release_artifacts_sha256")
facts = {}
path = receipt / "facts.log"
if path.is_file():
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        key, sep, value = line.partition("\t")
        if sep and key in keys:
            facts[key] = value if key not in facts else ""
status_file = receipt / "status"
status = status_file.read_text(encoding="ascii", errors="replace").strip() \
    if status_file.is_file() else ""
facts = {"status": status, **facts}
with summary.open("a", encoding="utf-8") as output:
    output.write("## Release receipt summary\n\n")
    for key in ("status", *keys):
        pattern = r"[0-9]+" if key.endswith("status") else \
            (r"[0-9a-f]{40}" if key in ("head", "tree") else r"[0-9a-f]{64}")
        value = facts.get(key, "")
        valid = bool(re.fullmatch(pattern, value))
        if valid and key.endswith("status"):
            valid = int(value) <= 255
        output.write(f"- {key}: `{value if valid else 'unavailable'}`\n")
report = diagnostics(receipt)
print("release-diagnostic: " + json.dumps(report, sort_keys=True))
with summary.open("a", encoding="utf-8") as output:
    output.write("\n## Release diagnostic summary\n\n```json\n")
    output.write(json.dumps(report, sort_keys=True, indent=2) + "\n```\n")
PY
done
