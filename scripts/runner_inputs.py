#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""The one declaration of the repository inputs each runner mode reads.

release-matrix-contract.py stages and binds exactly the inputs of the
`stage` modes (plus those runners and this file). Each runner calls

    python3 -I scripts/runner_inputs.py check ROOT RUNNER MODE

before any setup; a missing input refuses with exit 64 and its path.
tests/python/test_release_matrix_contract.py checks each mode against the
files its code references and runs every refusal (stdlib only).
"""
import os
import sys

STAGE, CHECKOUT = "stage", "checkout"
SELF = "scripts/runner_inputs.py"
# Runs a mode's self-test suite strictly, in a copy of that mode's declared
# inputs (no skip passes; an undeclared file is absent there).
_STRICT = "scripts/strict-selftest.py"

_PIN = "scripts/mapped-provider-pin.py"
_COUNTER = ("tests/fixtures/counter-banks.c", "tests/fixtures/counter-bank-growth.c")
_WRAP = ("tests/fixtures/operator-output/prepare-diagnostics-wrap.py",
         "tests/fixtures/operator-output/diagnostics-wrap-ledger.c",
         "tests/fixtures/public-cli/demotion-ledger.c", _PIN,
         # Sourced by the fixture build: it removes only a folder of its own.
         "scripts/own-dir.sh")
_CI = ("scripts/ci/build-counter-fixtures.sh", "scripts/ci/build-wrap-fixtures.sh",
       "scripts/ci/prepare-btrfs-tmpdir.sh", "scripts/ci/joint_stop_verdict.py")
# The ledger judgment the lib runner invokes through $REPO_ROOT when the CI
# workflow sets P11SCOPE_KNOWN_FAILING_RESULTS/HOST: the selection/verdict
# converter, the known-failing checker and its split-source reader, and
# the ignored-test scanner the converter loads. Genuine stage inputs; the
# checkers' validated-checkout reads are OUTSIDE_STAGE/PROSE in the contract
# suite, never stage inputs.
_LEDGER = ("scripts/check-known-failing.py", "scripts/ci/privileged-lib-results.py",
           "scripts/check-ignored-tests.py", "scripts/lib/splitsources.py")
_LIB = _CI + _COUNTER + _WRAP + _LEDGER + ("scripts/privileged_verdict.py", "scripts/run_limited_cell.py")
_PUBLIC = ("scripts/public-cli-oracle.py", "scripts/oracle_common.py",
           "scripts/check-capture-evidence.py", "scripts/_canary_emit.py",
           "scripts/json_schema.py",
           # Import closure of the staged check-capture-evidence.py (top-level `import splitsources`)
           # and the shared skip-reason sentences both checkers load by name.
           "scripts/lib/splitsources.py",
           "scripts/lib/report_reasons.py",
           "docs/schema/reasons-v3.json",
           "scripts/system-scope-measure.py", "scripts/trace_tail.py",
           # Sourced by the qualifier: the children it started.
           "scripts/owned-children.sh",
           "scripts/qualify_records.py", "scripts/release-matrix-contract.py", _PIN,
           "scripts/inventory-mt-oracle.py", "scripts/system-cell-census.py", "scripts/inventory-mt-gate.py",
           "scripts/inventory-provider-info-oracle.py", "scripts/ci/result_row.py",
           # Read by check-capture-evidence.py's self-test, which parses the
           # version-matrix fixture to pin the derived canary expectation.
           "tests/fixtures/discover/version_matrix.c",
           "tests/fixtures/public-cli/gated.c", "tests/fixtures/public-cli/mt.c",
           "tests/fixtures/public-cli/prearm-first-use.c", "tests/fixtures/public-cli/cgroup-fork.c",
           "tests/fixtures/public-cli/chain-parent.c", "tests/fixtures/public-cli/mt_mixed.c",
           "tests/fixtures/public-cli/mt_fork.c", "tests/fixtures/public-cli/provider_info.c",
           # Shared PKCS#11 types the converted fixtures above include.
           "tests/fixtures/pkcs11-types.h")
# The native lanes, their C8 gate and the oracle's capacity run (every
# capacity population compiles the catalog driver; synthetic ones also the
# version-matrix provider). One mode: a run may take any of these paths.
_NATIVE = ("scripts/inventory-native-oracle.py", "scripts/qualify-cgroup-trace.py", "scripts/cgroup-trace-oracle.py",
           "scripts/trace_tail.py",
           # The native qualifier makes its providers' manifests with the script.
           "scripts/p11scope-manifest.py",
           _PIN, "tests/fixtures/public-cli/inventory-ledger.c", "tests/fixtures/catalog-driver.c",
           # Shared PKCS#11 types the ledger fixture includes.
           "tests/fixtures/pkcs11-types.h",
           "tests/fixtures/discover/version_matrix.c")
# The canary object inputs release-matrix-contract.py hashes and stages for
# --object-input (sources, runtime sources, producer sources).
CANARY_SOURCE_FILES = ("scripts/verify-canaries.sh", "scripts/product-build.sh", "scripts/lib.sh",
    "scripts/lane-lib-oracle-1.py", "scripts/cleanup-traps.sh", "scripts/_loader.py",
    "scripts/_canary_emit.py", "scripts/json_schema.py",
    # The staged checker enforces the product schema above its own
    # directory; the object cells run it from the stage.
    "docs/schema/observed-profile-v3.schema.json",
    "scripts/capture-stopped-canary.py", "scripts/canary_process_custody.py",
    "scripts/check-canary-evidence.py", "scripts/trace_tail.py", "scripts/check-capture-evidence.py",
    "scripts/check-bpf-map-defs.py",
    # Import closure of the staged check-capture-evidence.py (top-level `import splitsources`)
    # and the shared skip-reason sentences it loads by name.
    "scripts/lib/splitsources.py",
    "scripts/lib/report_reasons.py",
    "docs/schema/reasons-v3.json",
    "scripts/dump-owned-bpf-maps.py", "scripts/qualify-task-storage-canary.py", ".release-rust-version",
    "scripts/fixtures/canary_workload.c", "scripts/fixtures/privacy-stack-workload.c")
CANARY_RUNTIME_SOURCES = ("scripts/fixtures/canary_workload.c", "tests/fixtures/discover/version_matrix.c",
    "scripts/build-task-storage-reader.sh", "scripts/native/dump-task-storage.c", "scripts/native/dump-task-storage.bpf.c")
CANARY_PRODUCER_SOURCES = ("scripts/verify-canaries.sh", "scripts/product-build.sh", "scripts/cargo.sh",
    "scripts/release-matrix-contract.py", ".release-rust-version", "build.rs", "build_support/kernel_objects.rs", "src/lib.rs")

# runner -> mode -> (where the mode runs, its inputs). A `stage` mode runs
# from the checkout-free release stage; a `checkout` mode only from a
# source checkout and is never staged.
RUNNERS = {
    "scripts/qualify-public-cli.sh": {"run": (STAGE, _PUBLIC)},
    "scripts/qualify-inventory-native.sh": {
        "run": (STAGE, _NATIVE),
        "self-test": (CHECKOUT, _NATIVE + ("tests/python/test_inventory_capacity_oracle.py", _STRICT))},
    # run: the campaign, judged by the verdict module; list:
    # --list/--list-integration print the curation, judged by that
    # same module and nothing else.
    "scripts/run-privileged-lib-tests.sh": {
        "run": (STAGE, _LIB),
        "list": (STAGE, ("scripts/privileged_verdict.py",))},
    "scripts/ci/build-counter-fixtures.sh": {"run": (STAGE, _COUNTER)},
    "scripts/ci/build-wrap-fixtures.sh": {"run": (STAGE, _WRAP)},
    "scripts/ci/prepare-btrfs-tmpdir.sh": {"run": (STAGE, ())},
}


def required(runner, mode):
    return RUNNERS[runner][mode][1]


def staged_sources():
    """The staged source list: every stage-mode runner and input, and this file."""
    names = {SELF}
    for runner, modes in RUNNERS.items():
        for where, inputs in modes.values():
            if where == STAGE:
                names.add(runner)
                names.update(inputs)
    return tuple(sorted(names))


def executable(name):
    """Declared shells are launched directly, so they need the execute bit."""
    return name.endswith(".sh")


def problems(root, runner, mode):
    """(path, state) for every input that is missing, unreadable or (a
    directly launched shell) not executable."""
    out = []
    for name in required(runner, mode):
        path = os.path.normpath(os.path.join(root, name))
        if not os.path.isfile(path):
            out.append((path, "missing"))
        elif not os.access(path, os.R_OK):
            out.append((path, "unreadable"))
        elif executable(name) and not os.access(path, os.X_OK):
            out.append((path, "not executable"))
    return out


def missing(root, runner, mode):
    return [path for path, _ in problems(root, runner, mode)]


def main(argv):
    if len(argv) != 4 or argv[0] != "check":
        print("usage: runner_inputs.py check ROOT RUNNER MODE", file=sys.stderr)
        return 2
    root, runner, mode = argv[1:]
    if mode not in RUNNERS.get(runner, {}):
        print("runner_inputs.py: undeclared runner mode: %s %s" % (runner, mode), file=sys.stderr)
        return 2
    gone = problems(root, runner, mode)
    for path, state in gone:
        print("%s: required input %s: %s" % (os.path.basename(runner), state, path), file=sys.stderr)
    return 64 if gone else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
