# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Deterministic partition of the workspace test gate across hosted CI jobs.

The workspace gate is one command:

    cargo +"$(cat .release-rust-version)" test --locked --offline --workspace --all-targets

and coverage runs the same selection under `cargo llvm-cov`. One integration
target, `artifact_contracts`, takes most of the wall time, so the hosted
pipeline runs that gate as several jobs. Every job passes this script the
SAME command; the script narrows `--all-targets` to one partition:

- `rest`: every target the gate selects except `artifact_contracts`
  (`--lib --bins --examples --benches` plus one `--test` per integration test
  target, read from `cargo metadata`, so a new test target joins `rest`
  without anyone editing the workflow). `rest` proves from the combined
  cargo output that every binary cargo ran printed a libtest summary
  with total > 0 (the one testless bin is pinned, not proved) and that
  every selected target ran a section (a silently skipped target fails).
- `rest:K/N`: shard K of N of `rest`. The integration test targets split
  by greedy longest-first over the checked-in weights
  (scripts/ci-rest-weights.json, keyed by target name; an unweighted
  target gets the default weight, so a new target is never left out);
  the bin/example/bench targets ride as one pseudo-item at the default
  weight. Lib unit tests (one lib holds fourteen thousand) pool across
  all libs and deal round-robin over sorted (binary, name) pairs, so no
  shard inherits a whole huge lib; each shard runs its chunk one lib at
  a time (`-p` plus `--exact`, since names repeat across libs) and
  proves each with libtest's own counts. Each shard proves its own
  subset the way `rest` does, so the N shards together prove the whole
  `rest` selection.
- `contracts:K/N`: shard K of N of `artifact_contracts`. The test list comes
  from the compiled binary (`-- --list --format terse`), the shards from a
  greedy longest-first assignment over the checked-in weights
  (scripts/ci-test-weights.json; an unweighted test gets the default weight,
  so a new test is never left out), and the shard runs its tests with
  `-- --exact NAME...`.

Fail closed: a contracts shard proves from libtest's own output that it ran
exactly its assigned tests (`running N tests` and the final `test result:`
line: passed + failed + ignored + measured == assigned, filtered out ==
listed - assigned). A shard with no tests is an error, never a silent green
(libtest with no filter would run everything; with a filter that matches
nothing it runs nothing and exits 0). Every shard computes the same plan
from the same list, so the N shards together run every listed test exactly
once; `plan` prints that partition and checks it. `rest` proves from the
combined output that every binary cargo ran printed a libtest summary
with total > 0, naming any binary that prints none or runs zero (the
testless p11scope bin is pinned, and a nonzero pin fails as stale),
and that every selected target ran (an expected target with no
`Running` section fails naming it).

Under `cargo llvm-cov` the script names the raw profiles after the partition
(LLVM_PROFILE_FILE_NAME) so profiles from different runners never collide,
and `coverage-pack` / `coverage-unpack` move a shard's profiles and
instrumented executables between runners for one merged
`cargo llvm-cov report`.

Usage:
  python3 -I scripts/ci-test-partition.py --self-test
  python3 -I scripts/ci-test-partition.py getter-read-sites -- CARGO_TEST_COMMAND...
  python3 -I scripts/ci-test-partition.py run --partition PART -- CARGO_COMMAND...
  python3 -I scripts/ci-test-partition.py plan --shards N (--list-file FILE | -- CARGO_COMMAND...)
  python3 -I scripts/ci-test-partition.py weights LIBTEST_JSON... > scripts/ci-test-weights.json
  python3 -I scripts/ci-test-partition.py coverage-pack --partition PART --target-dir DIR --output DIR
  python3 -I scripts/ci-test-partition.py coverage-unpack --contracts-shards N [--rest-shards R] --target-dir DIR INPUT_DIR

PART is `rest`, `rest:K/N` or `contracts:K/N` (1 <= K <= N).
`weights` reads `cargo test ... -- -Z unstable-options --format json
--report-time` output (RUSTC_BOOTSTRAP=1 lets a stable-built test binary
accept it).
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parents[1]
WEIGHTS = ROOT / "scripts" / "ci-test-weights.json"
REST_WEIGHTS = ROOT / "scripts" / "ci-rest-weights.json"
SHARDED_TARGET = "artifact_contracts"
# The bin/example/bench targets travel as one rest-shard item: they are
# selected by flags that name no single target, and together they run in
# seconds. Libs shard by test name instead (see list_lib_tests): one lib
# alone holds fourteen thousand tests.
REST_GROUPED_TARGETS = ("--bins", "--examples", "--benches")
# Names per lib --exact invocation: thousands of filters on one command
# line have failed silently under llvm-cov, so chunks stay small and each
# chunk is verified separately.
LIB_EXACT_CHUNK = 1000
SUBCOMMANDS = ("test", "llvm-cov")
# Selectors the partition owns. A command that already narrows the selection
# would be narrowed twice, and the union would no longer be the gate.
FORBIDDEN = {
    "--lib", "--bins", "--bin", "--examples", "--example", "--tests",
    "--test", "--benches", "--bench", "--doc", "-p", "--package",
    "--exclude", "--no-run", "--list",
}
RUNNING = re.compile(r"^running (\d+) tests?$")
RESULT = re.compile(
    r"^test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; "
    r"(\d+) measured; (\d+) filtered out;"
)
RUNNING_HEADER = re.compile(r"^\s*Running (\S+) (\S+) \((.*?)\)\s*$")
# Integration tests and benches print the target source without a kind word:
# `Running tests/foo.rs (target/debug/deps/foo-<hash>)`.
RUNNING_SRC_HEADER = re.compile(r"^\s*Running (\S+) \((.*?)\)\s*$")
BARE_RUNNING_HEADER = re.compile(r"^\s*Running (\S+)\s*$")
DOCTEST_HEADER = re.compile(r"^\s*Doc-tests (\S+)\s*$")
# A header-looking line that matches none of the known forms: failing
# closed keeps a future cargo format from merging its summary into the
# previous section and masking that section's verdict.
UNKNOWN_HEADER = re.compile(r"^\s*(Running|Doc-tests)\b")
# The one rest binary that legitimately holds no tests: the p11scope bin
# is CLI dispatch only (src/main.rs), so its total-0 summary is pinned,
# not proved. (binary stem, target source) from the Running header; a
# nonzero pinned binary fails the pin as stale, so the exemption cannot
# linger after a test is added.
REST_ZERO_TEST_PIN = ("p11scope", "src/main.rs")


class PartitionError(Exception):
    pass


def parse_partition(spec):
    """`rest` -> ("rest", None, None); `rest:K/N` / `contracts:K/N` -> (kind, K, N)."""
    if spec == "rest":
        return ("rest", None, None)
    for kind in ("rest", "contracts"):
        match = re.fullmatch(rf"{kind}:([1-9][0-9]*)/([1-9][0-9]*)", spec)
        if match:
            shard, shards = int(match[1]), int(match[2])
            if shard > shards:
                raise PartitionError(f"bad partition {spec!r}: shard {shard} > {shards}")
            return (kind, shard, shards)
    raise PartitionError(f"bad partition {spec!r}: want rest, rest:K/N or contracts:K/N")


def slug(spec):
    kind, shard, shards = parse_partition(spec)
    if kind == "contracts":
        return f"contracts-{shard}-of-{shards}"
    if shard is None:
        return "rest"
    return f"rest-{shard}-of-{shards}"


def check_command(command):
    """The gate command, unmodified except for its one `--all-targets`."""
    if len(command) < 3 or command[0] != "cargo" or not command[1].startswith("+"):
        raise PartitionError("command must be `cargo +TOOLCHAIN test|llvm-cov ...`")
    if command[2] not in SUBCOMMANDS:
        raise PartitionError(f"unsupported cargo subcommand {command[2]!r}")
    if "--" in command:
        raise PartitionError("the command must not carry test-binary arguments (`--`)")
    if command.count("--all-targets") != 1:
        raise PartitionError("the command must select --all-targets exactly once")
    if "--workspace" not in command:
        raise PartitionError("the command must select --workspace")
    for argument in command:
        if argument.split("=", 1)[0] in FORBIDDEN:
            raise PartitionError(f"the command already narrows the selection: {argument}")
    return command


def narrowed(command, selection):
    at = command.index("--all-targets")
    return command[:at] + selection + command[at + 1:]


def test_targets(metadata):
    """Integration test targets the gate runs, as {name: [package, ...]}."""
    members = set(metadata["workspace_members"])
    targets = {}
    for package in metadata["packages"]:
        if package["id"] not in members:
            continue
        for target in package["targets"]:
            if target["kind"] == ["test"] and target.get("test", True):
                targets.setdefault(target["name"], []).append(package["name"])
    return targets


def rest_selection(metadata):
    targets = test_targets(metadata)
    owners = targets.get(SHARDED_TARGET)
    if owners is None:
        raise PartitionError(f"no {SHARDED_TARGET} test target in the workspace")
    if len(owners) != 1:
        raise PartitionError(f"{SHARDED_TARGET} names test targets in {owners}")
    selection = ["--lib", "--bins", "--examples", "--benches"]
    for name in sorted(targets):
        if name != SHARDED_TARGET:
            selection += ["--test", name]
    return selection


def parse_list(output):
    """Test names from `--list --format terse`; anything unexpected fails."""
    names = []
    for line in output.splitlines():
        if not line.strip():
            continue
        if line.endswith(": test"):
            names.append(line[: -len(": test")])
        else:
            raise PartitionError(f"unexpected --list line: {line!r}")
    if not names:
        raise PartitionError("the test binary listed no tests")
    if len(set(names)) != len(names):
        raise PartitionError("the test binary listed a test twice")
    return names


def load_weights(path=WEIGHTS):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if data.get("target") != SHARDED_TARGET:
        raise PartitionError(f"{path}: weights are not for {SHARDED_TARGET}")
    default = data.get("default_seconds")
    seconds = data.get("seconds")
    if not isinstance(default, (int, float)) or default <= 0 or not isinstance(seconds, dict):
        raise PartitionError(f"{path}: malformed weights")
    for name, value in seconds.items():
        if not isinstance(value, (int, float)) or value <= 0:
            raise PartitionError(f"{path}: bad weight for {name}")
    return default, seconds


def load_rest_weights(path=REST_WEIGHTS):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if data.get("target") != "rest":
        raise PartitionError(f"{path}: weights are not for rest")
    default = data.get("default_seconds")
    seconds = data.get("seconds")
    if not isinstance(default, (int, float)) or default <= 0 or not isinstance(seconds, dict):
        raise PartitionError(f"{path}: malformed weights")
    for name, value in seconds.items():
        if not isinstance(value, (int, float)) or value <= 0:
            raise PartitionError(f"{path}: bad weight for {name}")
    return default, seconds


def plan(names, shards, weights):
    """Greedy longest-first: deterministic for a given set of names."""
    if shards < 1:
        raise PartitionError("need at least one shard")
    default, seconds = weights
    order = sorted(names, key=lambda name: (-seconds.get(name, default), name))
    loads = [0.0] * shards
    assigned = [[] for _ in range(shards)]
    for name in order:
        target = min(range(shards), key=lambda index: (loads[index], index))
        assigned[target].append(name)
        loads[target] += seconds.get(name, default)
    for index, tests in enumerate(assigned):
        if not tests:
            raise PartitionError(f"shard {index + 1}/{shards} would run no tests")
    every = [name for tests in assigned for name in tests]
    if sorted(every) != sorted(names) or len(set(every)) != len(every):
        raise PartitionError("internal: the plan is not a partition of the list")
    return [sorted(tests) for tests in assigned], loads


def verify_summary(output, assigned, listed):
    """libtest's own counts must say exactly the assigned tests ran.

    Exact libtest 1.99.1 selection semantics (positive filters first,
    then ignore handling without re-filtering): every assigned name
    matches, so running == assigned; every one of them reports exactly
    one terminal state, so passed + failed + ignored + measured ==
    assigned (an assigned ignored test reports ignored without
    running); and everything else is filtered, so filtered == listed -
    assigned — including unselected ignored tests, which stay part of
    filtered_out. Verified against real `rustc --test` binaries, not
    assumed; see the oracle fixtures in test_ci_test_partition.py.
    """
    lines = output.splitlines()
    running = [int(m[1]) for m in map(RUNNING.match, lines) if m]
    results = [m for m in map(RESULT.match, lines) if m]
    if not running or not results:
        raise PartitionError("no libtest summary in the shard output")
    # The binary prints its own `running` line first and its own result line
    # last; a nested libtest run inside a test can only print in between.
    if running[0] != assigned:
        raise PartitionError(f"libtest ran {running[0]} tests, the shard assigned {assigned}")
    passed, failed, ignored, measured, filtered = map(int, results[-1].groups())
    if passed + failed + ignored + measured != assigned:
        raise PartitionError(
            f"libtest accounted for {passed + failed + ignored + measured} tests, "
            f"the shard assigned {assigned}"
        )
    if filtered != listed - assigned:
        raise PartitionError(
            f"libtest filtered out {filtered} tests, expected {listed - assigned}"
        )


def rest_binary_stem(path):
    """Binary name minus the cargo metadata hash (`p11scope-<hash>`)."""
    return re.sub(r"-[0-9a-f]{16}$", "", path.rsplit("/", 1)[-1])


def rest_shard_items(metadata):
    """Shardable rest units: [(weight key, cargo selection, expected subset)].

    The bin/example/bench targets travel as one pseudo-item (weight key
    "", selected by REST_GROUPED_TARGETS); every other integration test
    target is its own item (weight key and `--test` name). Libs are not
    items: their tests pool by name at run time (see list_lib_tests).
    Expected subsets are (binary stem, package-relative source) pairs,
    package-aware so two packages may own same-named targets.
    `artifact_contracts` runs in the contracts partitions, never here.
    """
    members = set(metadata["workspace_members"])
    grouped = set()
    per_test = {}
    for package in metadata["packages"]:
        if package["id"] not in members:
            continue
        root = str(Path(package["manifest_path"]).parent) + "/"
        for target in package["targets"]:
            kind = tuple(target["kind"])
            if kind == ("test",) and target["name"] == SHARDED_TARGET:
                continue
            if kind in (("lib",), ("bin",), ("test",)) \
                    and not target.get("test", True):
                continue
            if kind not in (("bin",), ("example",), ("bench",), ("test",)):
                continue
            src = target["src_path"]
            src = src.removeprefix(root)
            stem = target["name"].replace("-", "_")
            if kind == ("test",):
                per_test.setdefault(target["name"], set()).add((stem, src))
            else:
                grouped.add((stem, src))
    items = [("", list(REST_GROUPED_TARGETS), grouped)]
    for name in sorted(per_test):
        items.append((name, ["--test", name], per_test[name]))
    return items


def rest_expected_targets(metadata):
    """(binary stem, package-relative source) cargo must run for rest.

    Lib, bin and integration-test targets run only when their `test` flag
    is set; rest selects tests by name but only names `test = true`
    targets, so a `test = false` test is never selected and never runs.
    Examples and benches run under `--examples`/`--benches` even with
    `test = false` (observed on cargo 1.99.1: every workspace example
    carries the default `test = false` and ran a section in the real
    rest output; benches on a scratch project), so they are always
    expected. The sharded `artifact_contracts` target runs in the
    contracts partitions, never here.
    """
    expected = set()
    for _key, _selection, subset in rest_shard_items(metadata):
        expected |= subset
    expected |= set(rest_lib_targets(metadata))
    return expected


def rest_plan(items, shards, weights):
    """Greedy longest-first assignment of rest items to shards.

    Deterministic for given metadata: items sort by (-weight, key) and
    each joins the least-loaded shard (lowest index on ties). The N
    shards partition the items: every item in exactly one shard. A shard
    that would run nothing is an error, never a silent green.
    """
    if shards < 1:
        raise PartitionError("need at least one shard")
    default, seconds = weights
    order = sorted(items, key=lambda item: (-seconds.get(item[0], default), item[0]))
    loads = [0.0] * shards
    assigned = [[] for _ in range(shards)]
    for item in order:
        target = min(range(shards), key=lambda index: (loads[index], index))
        assigned[target].append(item)
        loads[target] += seconds.get(item[0], default)
    for index, owned in enumerate(assigned):
        if not owned:
            raise PartitionError(f"rest shard {index + 1}/{shards} would run no targets")
    every = [item for owned in assigned for item in owned]
    if sorted(every) != sorted(items):
        raise PartitionError("internal: the rest plan is not a partition of the targets")
    return assigned, loads


def lib_package_features(metadata):
    """{manifest: [feature, ...]} the workspace enables on each member.

    From member-to-member dependency edges (normal and dev kinds; build
    edges do not unify under resolver v2): a per-package lib-chunk run
    must carry the same features the workspace-wide list resolved, or
    feature-gated tests vanish from the run universe (the list sees 284
    ebpf-common tests with `user`, the bare package run 283 without
    it). External-dependency features come from each package's own
    manifest in both invocations; a member edge disabling defaults
    refuses, since that resolution cannot be replicated by flags alone.
    """
    members = [package for package in metadata["packages"]
               if package["id"] in set(metadata["workspace_members"])]
    manifests = {str(Path(package["manifest_path"]).parent): package["manifest_path"]
                 for package in members}
    features = {}
    for package in members:
        for dep in package.get("dependencies", []):
            if dep.get("kind") not in (None, "dev"):
                continue
            target = manifests.get(dep.get("path") or "")
            if target is None:
                continue
            if not dep.get("uses_default_features", True):
                raise PartitionError(
                    f"cannot replicate default-features=false on {dep['name']} "
                    f"for the per-package lib runs")
            for feature in dep.get("features", []):
                features.setdefault(target, set()).add(feature)
    return {manifest: sorted(feats) for manifest, feats in features.items()}


def rest_lib_targets(metadata):
    """{(stem, src): (manifest, target)} for poolable lib targets.

    Only kind-lib targets with their `test` flag set pool: proc-macro
    and test=false libs run nowhere in rest today, so the pool must not
    adopt them either. The manifest selects the package for the chunk
    runs (a bare -p would fight --workspace).
    """
    members = set(metadata["workspace_members"])
    libs = {}
    for package in metadata["packages"]:
        if package["id"] not in members:
            continue
        root = str(Path(package["manifest_path"]).parent) + "/"
        for target in package["targets"]:
            if tuple(target["kind"]) != ("lib",) or not target.get("test", True):
                continue
            src = target["src_path"].removeprefix(root)
            libs[(target["name"].replace("-", "_"), src)] = (
                package["manifest_path"], target["name"])
    return libs


def list_lib_tests(command, env, runner, metadata):
    """{(stem, src): [test, ...]} for every poolable lib, from `--list`.

    A listed section that is not a poolable lib refuses, except
    proc-macro and test=false libs, which rest never ran and which print
    a note instead of joining the pool. A poolable lib with no section
    refuses naming it: every shard computes the same pool from the same
    list, so the N lib chunks together run every lib test exactly once.
    Ignored tests ride the pool like any other name: libtest reports a
    matched ignored test as ignored without running it, exactly as the
    unsharded gate does.
    """
    status, output = runner(
        narrowed(command, ["--lib"]) + ["--", "--list", "--format", "terse"], env,
        capture_stderr=True,
    )
    if status != 0:
        raise PartitionError(f"listing lib tests failed with status {status}")
    poolable = rest_lib_targets(metadata)
    members = set(metadata["workspace_members"])
    skipped = {}
    for package in metadata["packages"]:
        if package["id"] not in members:
            continue
        root = str(Path(package["manifest_path"]).parent) + "/"
        for target in package["targets"]:
            kind = tuple(target["kind"])
            if kind == ("proc-macro",) or (kind == ("lib",) and not target.get("test", True)):
                src = target["src_path"].removeprefix(root)
                skipped[(target["name"].replace("-", "_"), src)] = target["name"]
    listed = {}
    sections = []
    for line in output.splitlines():
        modern = RUNNING_HEADER.match(line)
        if modern is not None:
            _kind, src, binary = modern.groups()
            sections.append((rest_binary_stem(binary), src, []))
            continue
        srcheader = RUNNING_SRC_HEADER.match(line)
        if srcheader is not None:
            src, binary = srcheader.groups()
            sections.append((rest_binary_stem(binary), src, []))
            continue
        bare = BARE_RUNNING_HEADER.match(line)
        if bare is not None:
            sections.append((rest_binary_stem(bare.group(1)), None, []))
            continue
        if DOCTEST_HEADER.match(line) or UNKNOWN_HEADER.match(line):
            raise PartitionError(f"unexpected lib list header: {line.strip()}")
        if sections:
            sections[-1][2].append(line)
    for stem, src, lines in sections:
        key = (stem, src)
        if key in skipped:
            print(f"ci-test-partition: lib {skipped[key]} runs nowhere in rest; "
                  "not pooled", flush=True)
            continue
        if key not in poolable:
            raise PartitionError(f"listed an unexpected lib binary: {stem} ({src})")
        names = []
        for line in lines:
            if not line.strip():
                continue
            if line.endswith(": test"):
                names.append(line[: -len(": test")])
            else:
                raise PartitionError(f"unexpected lib --list line: {line!r}")
        if len(set(names)) != len(names):
            raise PartitionError(f"lib {key[0]} listed a test twice")
        if key in listed:
            raise PartitionError(f"lib {key[0]} listed twice")
        listed[key] = names
    missing = sorted(set(poolable) - set(listed))
    if missing:
        raise PartitionError(
            "lib tests never listed a section for: "
            + ", ".join(f"{stem} ({src})" for stem, src in missing))
    return listed


def lib_pool_chunks(listed, shards):
    """Round-robin of sorted ((stem, src), test) pairs into N chunks.

    Ignored tests ride the pool like any other name: libtest reports a
    matched ignored test as ignored without running it, exactly as the
    unsharded gate does. Deterministic for a given listing; the N chunks
    partition the pool.
    """
    if shards < 1:
        raise PartitionError("need at least one shard")
    pool = sorted((key, name) for key, names in listed.items() for name in names)
    chunks = [[] for _ in range(shards)]
    for index, pair in enumerate(pool):
        chunks[index % shards].append(pair)
    return chunks


def verify_rest_output(output, expected=None):
    """Every binary cargo ran proved a nonzero libtest selection.

    Cargo's `Running` headers (stderr) delimit one section per binary;
    the binary's own summary is its section's last `test result:` line
    (a nested libtest run inside a test can only print earlier). A
    `Doc-tests` header starts its own section so a doctest summary can
    never stand in for its lib's. A header-looking line that matches
    none of the known forms fails naming the line, so every section
    ends at the next header of any form. When `expected` (from
    `rest_expected_targets`) is given, every expected target must have
    run a section: a selected target cargo silently skips fails naming
    it instead of passing invisibly.
    """
    sections = []  # [(src, binary, [lines])]
    for line in output.splitlines():
        modern = RUNNING_HEADER.match(line)
        if modern is not None:
            _kind, src, binary = modern.groups()
            sections.append((src, binary, []))
            continue
        srcheader = RUNNING_SRC_HEADER.match(line)
        if srcheader is not None:
            src, binary = srcheader.groups()
            sections.append((src, binary, []))
            continue
        doctest = DOCTEST_HEADER.match(line)
        if doctest is not None:
            sections.append((None, f"Doc-tests {doctest.group(1)}", []))
            continue
        bare = BARE_RUNNING_HEADER.match(line)
        if bare is not None:
            sections.append((None, bare.group(1), []))
            continue
        if UNKNOWN_HEADER.match(line):
            raise PartitionError(f"unrecognized rest header: {line.strip()}")
        if sections:
            sections[-1][2].append(line)
    if not sections:
        raise PartitionError("no test binaries ran in the rest output")
    for src, binary, lines in sections:
        results = [match for match in map(RESULT.match, lines) if match]
        if not results:
            raise PartitionError(
                f"rest binary {binary} printed no libtest summary")
        passed, failed, ignored, measured, _filtered = map(
            int, results[-1].groups())
        total = passed + failed + ignored + measured
        pinned = (rest_binary_stem(binary), src) == REST_ZERO_TEST_PIN
        if total == 0 and not pinned:
            raise PartitionError(f"rest binary {binary} ran 0 tests")
        if total > 0 and pinned:
            raise PartitionError(
                f"rest binary {binary} ran {total} tests but is pinned as "
                "testless in REST_ZERO_TEST_PIN; delete the pin")
    if expected is not None:
        ran = {(rest_binary_stem(binary), src)
               for src, binary, _lines in sections if src is not None}
        for stem, src in sorted(expected):
            if (stem, src) not in ran:
                raise PartitionError(
                    f"rest never ran target {src} ({stem}): no Running section")


def run_capture(command, env=None, capture_stderr=False):
    """Run, echo output as it arrives, and return (status, output).

    With capture_stderr, cargo's stderr (the Running headers) joins the
    captured output so rest sections delimit; otherwise stderr flows to
    the console as before.
    """
    print("+ " + " ".join(command), flush=True)
    with subprocess.Popen(
        command, cwd=ROOT, env=env, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT if capture_stderr else None,
        text=True, encoding="utf-8", errors="replace",
    ) as process:
        captured = []
        for line in process.stdout:
            # Line by line: a hung or killed shard must still have its log.
            sys.stdout.write(line)
            sys.stdout.flush()
            captured.append(line)
        return process.wait(), "".join(captured)


class GetterRun(NamedTuple):
    status: int
    started: int
    passed: tuple[str, ...]
    ok: bool
    counts: tuple[int, ...]


def run_getters(command, runner=run_capture):
    """The ordinary partition cannot exercise the private getter counters."""
    prefix = "manifest_getter_failure_records::"
    private_map = "tests::read_site_map_is_private_to_the_diagnostic_detailed_build"
    default = [
        private_map,
        "read_producers::each_bounded_read_failure_has_its_own_getter_and_site",
        "tests::unwatched_publication_uses_the_public_verdict",
    ]
    enabled = [
        private_map,
        "tests::strict_loss_keeps_read_sites_outside_the_unchanged_profile",
        "read_producers::detailed_getter_producers_reference_the_private_map",
        "read_producers::list_direct_address_requires_nonzero_checked_base",
        "read_producers::getter_lookup_increments_its_own_cell",
        "read_sites::tests::only_a_gated_static_app_before_publication_uses_the_counters",
        "read_sites::tests::required_watch_survives_the_judgment_handoff",
        "read_sites::tests::requires_exactly_one_matching_fresh_map",
        "read_sites::tests::exact_typed_reads_cover_the_whole_map_and_propagate_failures",
        "read_sites::tests::a_missing_snapshot_or_private_loss_cannot_pass_a_clean_public_report",
    ]
    common = ["getter_reads::tests::read_site_cells_cover_each_getter_and_slot_exactly_once"]
    feature = ["--features", "getter-read-sites", "--target-dir", "target/getter-read-sites"]
    for package, flags, names in [
        ("p11scope", [], [prefix + name for name in default]),
        ("p11scope-ebpf-common", feature, common),
        ("p11scope", feature, [prefix + name for name in enabled]),
    ]:
        status, output = runner(command + ["--lib", "-p", package] + flags + [
            "--", "--exact", "--test-threads=1", "--color", "never", "--format", "pretty",
        ] + names)
        # Consume the complete stable libtest protocol on stdout. Cargo
        # diagnostics go to stderr. Extra rows must invalidate the run
        # even if all requested names and a passing summary are present.
        lines = [line for line in output.splitlines() if line]
        start = lines and RUNNING.fullmatch(lines[0])
        end = lines and re.fullmatch(RESULT.pattern + r" finished in \d+\.\d+s", lines[-1])
        rows = [re.fullmatch(r"test (\S+) \.\.\. ok", line) for line in lines[1:-1]]
        if not start or not end or not all(rows):
            raise PartitionError(f"getter diagnostics: malformed {package} run")
        observed = GetterRun(status, int(start[1]), tuple(sorted(row[1] for row in rows)),
                             end.string.startswith("test result: ok."), tuple(map(int, end.groups()[:4])))
        expected = GetterRun(0, len(names), tuple(sorted(names)), True, (len(names), 0, 0, 0))
        if observed != expected:
            raise PartitionError(f"getter diagnostics: incomplete {package} run: {observed=}, {expected=}")
    return 0


def cargo_metadata(command):
    query = command[:2] + ["metadata", "--no-deps", "--format-version", "1"]
    query += [flag for flag in ("--locked", "--offline") if flag in command]
    output = subprocess.run(query, cwd=ROOT, check=True, stdout=subprocess.PIPE, text=True)
    return json.loads(output.stdout)


def coverage_env(command, spec):
    env = dict(os.environ)
    if command[2] == "llvm-cov":
        env["LLVM_PROFILE_FILE_NAME"] = f"p11scope-{slug(spec)}-%p-%m.profraw"
    return env


def list_tests(command, env, runner):
    status, output = runner(
        narrowed(command, ["--test", SHARDED_TARGET]) + ["--", "--list", "--format", "terse"],
        env,
    )
    if status != 0:
        raise PartitionError(f"listing {SHARDED_TARGET} failed with status {status}")
    return parse_list(output)


def run_partition(spec, command, runner=run_capture, metadata=cargo_metadata,
                  weights=None, rest_weights=None):
    check_command(command)
    kind, shard, shards = parse_partition(spec)
    env = coverage_env(command, spec)
    if kind == "rest":
        meta = metadata(command)
        if shard is None:
            status, output = runner(
                narrowed(command, rest_selection(meta)), env,
                capture_stderr=True,
            )
            if status != 0:
                return status  # cargo or a test already failed the partition
            verify_rest_output(output, rest_expected_targets(meta))
            return status
        items = rest_shard_items(meta)
        assigned, loads = rest_plan(items, shards, rest_weights or load_rest_weights())
        mine = assigned[shard - 1]
        selection = [flag for _key, flags, _subset in mine for flag in flags]
        expected = set()
        for _key, _flags, subset in mine:
            expected |= subset
        print(
            f"ci-test-partition: {spec}: {len(expected)} of "
            f"{len(rest_expected_targets(meta))} rest targets, "
            f"estimated {loads[shard - 1]:.0f}s",
            flush=True,
        )
        status, output = runner(
            narrowed(command, selection), env,
            capture_stderr=True,
        )
        if status != 0:
            return status  # cargo or a test already failed the shard
        verify_rest_output(output, expected)
        listed = list_lib_tests(command, env, runner, meta)
        pool = sum(len(names) for names in listed.values())
        if pool == 0:
            print(f"ci-test-partition: {spec}: no lib tests pooled", flush=True)
            return status
        chunk = lib_pool_chunks(listed, shards)[shard - 1]
        if not chunk:
            print(f"ci-test-partition: {spec}: lib chunk is empty", flush=True)
            return status
        by_lib = {}
        for key, name in chunk:
            by_lib.setdefault(key, []).append(name)
        packages = rest_lib_targets(meta)
        package_features = lib_package_features(meta)
        print(f"ci-test-partition: {spec}: {len(chunk)} of {pool} lib tests "
              f"in {len(by_lib)} libs", flush=True)
        # One --exact run per lib (chunked): test names repeat across
        # libs, so a single --lib run would execute unassigned same-named
        # tests. The manifest selects the package (--workspace would fight
        # a -p selector), each run carries the features the workspace
        # enables on that package (or feature-gated tests vanish from
        # its universe), and chunks of LIB_EXACT_CHUNK names keep every
        # invocation's argv small.
        for key in sorted(by_lib):
            manifest, _target = packages[key]
            names = sorted(by_lib[key])
            flags = ["--manifest-path", manifest, "--lib"]
            if package_features.get(manifest):
                flags += ["--features", ",".join(package_features[manifest])]
            base = [arg for arg in narrowed(command, flags)
                    if arg != "--workspace"]
            for start in range(0, len(names), LIB_EXACT_CHUNK):
                piece = names[start:start + LIB_EXACT_CHUNK]
                status, output = runner(base + ["--", "--exact", *piece], env)
                if status != 0:
                    return status  # cargo or a test already failed the shard
                verify_summary(output, len(piece), len(listed[key]))
        return status
    names = list_tests(command, env, runner)
    assigned, loads = plan(names, shards, weights or load_weights())
    mine = assigned[shard - 1]
    print(
        f"ci-test-partition: {spec}: {len(mine)} of {len(names)} {SHARDED_TARGET} tests, "
        f"estimated {loads[shard - 1]:.0f}s",
        flush=True,
    )
    status, output = runner(
        narrowed(command, ["--test", SHARDED_TARGET]) + ["--", "--exact", *mine], env
    )
    if status != 0:
        return status  # cargo or a test already failed the shard
    verify_summary(output, len(mine), len(names))
    return status


def print_plan(names, shards, weights):
    assigned, loads = plan(names, shards, weights)
    default, seconds = weights
    for index, tests in enumerate(assigned):
        print(f"shard contracts:{index + 1}/{shards}: {len(tests)} tests, estimated {loads[index]:.0f}s")
        for name in sorted(tests, key=lambda n: (-seconds.get(n, default), n)):
            print(f"  {seconds.get(name, default):8.1f}s  {name}")
    every = [name for tests in assigned for name in tests]
    print(
        f"partition: {len(names)} listed, {len(every)} assigned, "
        f"{len(set(every))} distinct, each exactly once: {sorted(every) == sorted(names)}"
    )


def weights_from_reports(paths, floor=0.5):
    """A weights table from libtest JSON (--report-time) event streams."""
    times = {}
    for path in paths:
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            event = json.loads(line)
            if event.get("type") == "test" and "exec_time" in event:
                times[event["name"]] = max(times.get(event["name"], 0.0), event["exec_time"])
    if not times:
        raise PartitionError("no timed test events in the reports")
    light = sorted(value for value in times.values() if value < floor)
    default = round(max(sum(light) / len(light) if light else floor, 0.1), 1)
    seconds = {name: round(value, 1) for name, value in sorted(times.items()) if value >= floor}
    return {
        "target": SHARDED_TARGET,
        "default_seconds": default,
        "seconds": seconds,
    }


def coverage_objects(debug_dir):
    """Executables cargo-llvm-cov reads as objects, minus build-script output."""
    found = []
    for path in sorted(Path(debug_dir).rglob("*")):
        relative = path.relative_to(debug_dir)
        if relative.parts[0] in ("build", "incremental", ".fingerprint"):
            continue
        if path.suffix in (".d", ".rlib", ".rmeta", ".so") or path.is_symlink():
            continue
        if path.is_file():
            metadata = os.stat(path)
            if metadata.st_mode & 0o111:
                found.append(relative)
    return found


# A test that pins its own executable is refused once instrumented
# (the coverage libtest binary exceeds the scanner's object limit),
# so pinnable-object fixtures use the small owned object instead. The
# packer enforces the actual risk as a source guard: a self path
# (`current_exe()`, `/proc/self/exe`, or a same-function binding
# derived from one) must never reach a size-gated scanner entry — the
# path gates, the path-forwarding helpers, the scanned-module gates,
# or a test-binary copy. Re-exec spawns, comparisons, `real_scan_pin`
# (std-fs synthesized, no gate) and bounded reads are not pins.
_SELF_PIN_PATH_GATES = (
    "open_object", "open_rooted_object", "object_facts",
    "pin_as_manifest_object", "identity_and_key", "validated_identity",
    "validated_identity_with_probe", "identify",
    "stable_selection_maps_with_probe",
)
_SELF_PIN_STRUCT_GATES = (
    "pin_test_module", "pin_test_modules", "pin_scanned_object",
    "pin_scanned_objects", "pin_scanned_view_objects",
)
_SELF_PIN_HANDLE_INITS = ("Command::new", "File::open", "OpenOptions")
_SELF_PIN_FN = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?"
    r"(?:extern\s+(?:\"[^\"]*\"\s+)?)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*[\(\<]"
)
_SELF_PIN_LET = re.compile(r"\blet\s+(mut\s+)?(.+?)\s*=\s*", re.S)

# Self-pin flows the guard reports but excuses, as (file, test
# function). Each is benign by a mechanism its own test pins;
# `check_self_pin_allowlist` fails a stale entry loudly.
SELF_PIN_ALLOWLIST = frozenset({
    ("tests/manifest_pinning.rs",
     "a_retargeted_path_is_skipped_as_an_identity_mismatch"),
})


def _self_pin_stripped(text):
    """Blank strings, chars and comments; keep newlines and offsets.

    A `"/proc/self/exe"` literal survives: used as a path it is the
    source itself, and blanking it would blind the guard.
    """
    out = list(text)
    i, n = 0, len(text)

    def blank(a, b):
        for k in range(a, b):
            if out[k] != "\n":
                out[k] = " "

    def blank_string(a, b):
        blank(a, b)
        # Only the path spelling survives: a `current_exe()` inside a
        # string is a message, never a path value.
        segment = text[a:b]
        spelling = "/proc/self/exe"
        k = segment.find(spelling)
        while k >= 0:
            for t, ch in enumerate(spelling):
                out[a + k + t] = ch
            k = segment.find(spelling, k + 1)

    while i < n:
        ch = text[i]
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            j = n if j < 0 else j
            blank(i, j)
            i = j
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            blank(i, j)
            i = j
        elif ch == "r" and i + 1 < n and text[i + 1] in "#\"":
            match = re.match(r"r(#+)?\"", text[i:])
            if match:
                close = "\"" + (match.group(1) or "")
                j = text.find(close, i + match.end())
                j = n if j < 0 else j + len(close)
                blank_string(i, j)
                i = j
            else:
                i += 1
        elif ch in "\"'":
            if ch == "'" and re.match(r"'[A-Za-z_][A-Za-z0-9_]*[^']",
                                      text[i:i + 20]):
                i += 1  # a lifetime, not a char
                continue
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == ch:
                    j += 1
                    break
                if text[j] == "\n" and ch == "'":
                    break
                j += 1
            blank_string(i, j)
            i = j
        else:
            i += 1
    return "".join(out)


def _self_pin_fn_spans(text):
    """(name, start, end, body start line) for every fn item."""
    lines = text.splitlines(keepends=True)
    offsets = [0]
    for line in lines:
        offsets.append(offsets[-1] + len(line))
    spans = []
    for i, line in enumerate(lines):
        match = _SELF_PIN_FN.match(line)
        if not match:
            continue
        j, column, brace = i, match.end(), None
        while j < len(lines):
            for k, ch in enumerate(lines[j][column if j == i else 0:]):
                if ch == ";":
                    brace = None
                    j = len(lines)
                    break
                if ch == "{":
                    brace = offsets[j] + (column if j == i else 0) + k
                    j = len(lines)
                    break
            else:
                j += 1
                continue
            break
        if brace is None:
            continue
        depth, end = 0, None
        for k in range(brace, len(text)):
            if text[k] == "{":
                depth += 1
            elif text[k] == "}":
                depth -= 1
                if depth == 0:
                    end = k + 1
                    break
        if end is None:
            continue
        spans.append((match.group(1), offsets[i] + match.start(), end,
                      text.count("\n", 0, brace) + 1))
    return spans


def _self_pin_balanced(text, open_index):
    depth = 0
    for k in range(open_index, len(text)):
        if text[k] == "(":
            depth += 1
        elif text[k] == ")":
            depth -= 1
            if depth == 0:
                return text[open_index + 1:k], k
    return None, None


def _self_pin_stmt_end(text, i):
    depth, k = 0, i
    while k < len(text):
        ch = text[k]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == ";" and depth == 0:
            return k
        k += 1
    return -1


def _self_pin_used(name, expr):
    # A bare binding use, not a field (`x.name`) or a path (`name::x`).
    return re.search(r"(?<![\w\.:])%s\b(?!\s*::)" % re.escape(name),
                     expr) is not None


def _self_pin_tainted(expr, tainted):
    if "current_exe()" in expr or "/proc/self/exe" in expr:
        return True
    return any(_self_pin_used(name, expr) for name in tainted)


def _self_pin_tail(init):
    # A block's value is its tail expression; any other initializer is
    # judged whole (conservative through closures and chains).
    stripped = init.strip()
    if not stripped.startswith("{"):
        return init
    depth, end = 0, None
    for k, ch in enumerate(stripped):
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                end = k
                break
    inner = stripped[1:end if end is not None else len(stripped)]
    parts, depth, current = [], 0, []
    for ch in inner:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == ";" and depth == 0:
            parts.append("".join(current))
            current = []
        else:
            current.append(ch)
    parts.append("".join(current))
    tails = [part for part in (p.strip() for p in parts) if part]
    return tails[-1] if tails else ""


def _self_pin_lets(body):
    """(names, init, pos) for plain, tuple and single-wrap lets."""
    out = []
    for match in _SELF_PIN_LET.finditer(body):
        pattern = match.group(2).strip()
        names = []
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*\s*(?:::[^=]*)?", pattern):
            base = re.split(r"\s*:", pattern)[0]
            if base not in ("_", ""):
                names = [base]
        elif pattern.startswith("("):
            inner, _ = _self_pin_balanced(pattern, 0)
            if inner is not None:
                names = [ident for ident in
                         re.findall(r"[A-Za-z_][A-Za-z0-9_]*", inner)
                         if ident not in ("mut", "_")]
        else:
            wrapped = re.match(r"(?:Some|Ok|Err)\s*\(\s*(mut\s+)?"
                               r"([A-Za-z_][A-Za-z0-9_]*)\s*\)$", pattern)
            if wrapped and wrapped.group(2) != "_":
                names = [wrapped.group(2)]
            else:
                continue
        if not names:
            continue
        end = _self_pin_stmt_end(body, match.end())
        if end < 0:
            continue
        out.append((names, body[match.end():end], match.start()))
    return out


def _self_pin_scan_function(body):
    lets = _self_pin_lets(body)
    tainted = set()
    for _ in range(10):
        grown = False
        for names, init, _ in lets:
            if any(marker in init for marker in _SELF_PIN_HANDLE_INITS):
                continue  # a child or handle, never a path
            if _self_pin_tainted(_self_pin_tail(init), tainted):
                for name in names:
                    if name not in tainted:
                        tainted.add(name)
                        grown = True
        for found in re.finditer(r"\b(?:std::)?fs::copy\s*\(", body):
            args, _ = _self_pin_balanced(body, found.end() - 1)
            if args is None:
                continue
            parts = args.split(",", 1)
            if len(parts) == 2 and _self_pin_tainted(parts[0], tainted):
                target = re.search(r"[A-Za-z_][A-Za-z0-9_]*", parts[1])
                if target and target.group(0) not in tainted:
                    tainted.add(target.group(0))
                    grown = True
        for found in re.finditer(r"\bmapped_object\s*\(", body):
            args, _ = _self_pin_balanced(body, found.end() - 1)
            if args is not None and _self_pin_tainted(args, tainted):
                owners = [entry for entry in lets if entry[2] < found.start()
                          and _self_pin_stmt_end(body, entry[2]) > found.start()]
                for names, _, _ in owners[-1:]:
                    for name in names:
                        if name not in tainted:
                            tainted.add(name)
                            grown = True
        for found in re.finditer(r"\bScannedModule\s*\{", body):
            owners = [entry for entry in lets if entry[2] < found.start()
                      and _self_pin_stmt_end(body, entry[2]) > found.start()]
            if not owners:
                continue
            window = body[found.start():found.start() + 3000]
            if _self_pin_tainted(window, tainted):
                for name in owners[-1][0]:
                    if name not in tainted:
                        tainted.add(name)
                        grown = True
        if not grown:
            break
    violations = []
    for gate in _SELF_PIN_PATH_GATES + _SELF_PIN_STRUCT_GATES:
        # `tracker.identify(pid)` is a different function; the path
        # gate is never a method call.
        prefix = r"(?<![\w\.])" if gate == "identify" else r"\b"
        for found in re.finditer(prefix + r"%s\s*\(" % re.escape(gate),
                                 body):
            args, _ = _self_pin_balanced(body, found.end() - 1)
            if args is not None and _self_pin_tainted(args, tainted):
                lineno = body.count("\n", 0, found.start()) + 1
                violations.append((gate, lineno))
    for found in re.finditer(r"\b(?:std::)?fs::copy\s*\(", body):
        args, _ = _self_pin_balanced(body, found.end() - 1)
        if args is not None and _self_pin_tainted(args.split(",", 1)[0],
                                                  tainted):
            lineno = body.count("\n", 0, found.start()) + 1
            violations.append(("fs::copy", lineno))
    return violations


def scan_self_pins(root):
    """Every (file, line, function, gate) where a self path reaches a pin."""
    hits = []
    for top in ("src", "tests", "crates"):
        base = Path(root) / top
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*.rs")):
            if "target" in path.parts:
                continue
            try:
                raw = path.read_text(encoding="utf-8")
                if "current_exe" not in raw and "/proc/self/exe" not in raw:
                    continue
                text = _self_pin_stripped(raw)
                spans = _self_pin_fn_spans(text)
                for name, start, end, first in spans:
                    chars = list(text[start:end])
                    for _, inner, inner_end, _ in spans:
                        if start < inner and inner_end <= end:
                            for k in range(inner - start, inner_end - start):
                                if chars[k] != "\n":
                                    chars[k] = " "
                    for gate, lineno in _self_pin_scan_function("".join(chars)):
                        hits.append((path.relative_to(root).as_posix(),
                                     first + lineno - 1, name, gate))
            except PartitionError:
                raise
            except Exception as error:
                raise PartitionError(f"cannot scan {path}: {error}")
    return sorted(hits)


def self_pin_violations(root=None, hits=None):
    """Non-allowlisted self-pin hits under root (default: this checkout).

    Pass a scan's hits to reuse them instead of scanning again.
    """
    if hits is None:
        root = ROOT if root is None else Path(root)
        hits = scan_self_pins(root)
    return [hit for hit in hits
            if (hit[0], hit[2]) not in SELF_PIN_ALLOWLIST]


def check_self_pin_allowlist(root=None, hits=None):
    """Every allowlist entry must still violate, or it is stale.

    Pass a scan's hits to reuse them instead of scanning again.
    """
    if hits is None:
        root = ROOT if root is None else Path(root)
        hits = scan_self_pins(root)
    hit = {(rel, function) for rel, _, function, _ in hits}
    stale = sorted(SELF_PIN_ALLOWLIST - hit)
    if stale:
        raise PartitionError(
            "stale self-pin allowlist entries (fixed sites drop their entry): "
            + "; ".join(f"{rel}::{function}" for rel, function in stale)
        )


def coverage_pack(spec, target_dir, output_dir):
    target_dir, output_dir = Path(target_dir), Path(output_dir)
    scanned = scan_self_pins(ROOT)
    hits = self_pin_violations(hits=scanned)
    if hits:
        detail = "; ".join(f"{rel}:{line} ({function} -> {gate})"
                           for rel, line, function, gate in hits)
        raise PartitionError(
            "a test pins the test binary instead of the small owned fixture: "
            + detail
        )
    check_self_pin_allowlist(hits=scanned)
    prefix = f"p11scope-{slug(spec)}-"
    profiles = sorted(p for p in target_dir.glob("*.profraw") if p.name.startswith(prefix))
    strays = sorted(p.name for p in target_dir.glob("*.profraw") if not p.name.startswith(prefix))
    if not profiles:
        raise PartitionError(f"no {prefix}*.profraw in {target_dir}")
    if strays:
        raise PartitionError(f"profiles not named for {spec}: {strays}")
    objects = coverage_objects(target_dir / "debug")
    if not objects:
        raise PartitionError(f"no instrumented executables under {target_dir}/debug")
    output_dir.mkdir(parents=True, exist_ok=True)
    archive = output_dir / f"coverage-{slug(spec)}.tar"
    with tarfile.open(archive, "w") as tar:
        for profile in profiles:
            tar.add(profile, arcname=f"profraw/{profile.name}")
        for relative in objects:
            tar.add(target_dir / "debug" / relative, arcname=f"objects/{relative}")
    print(
        f"ci-test-partition: packed {len(profiles)} profiles and {len(objects)} "
        f"executables into {archive} ({archive.stat().st_size // 1_000_000} MB)"
    )
    return archive


def coverage_unpack(contracts_shards, target_dir, input_dir, rest_shards=1):
    """Every partition's archive, exactly once, into one report tree.

    Profiles land in the target dir (cargo-llvm-cov merges `*.profraw` there);
    each partition's executables land under `debug/<partition>/`, which the
    report's recursive object walk reads, so no partition's objects overwrite
    another's.
    """
    if rest_shards < 1:
        raise PartitionError("need at least one rest shard")
    target_dir, input_dir = Path(target_dir), Path(input_dir)
    rest = ["rest"] if rest_shards == 1 \
        else [f"rest:{k}/{rest_shards}" for k in range(1, rest_shards + 1)]
    expected = rest + [f"contracts:{k}/{contracts_shards}" for k in range(1, contracts_shards + 1)]
    archives = sorted(input_dir.rglob("coverage-*.tar"))
    by_name = {}
    for archive in archives:
        if archive.name in by_name:
            raise PartitionError(f"two archives named {archive.name}")
        by_name[archive.name] = archive
    wanted = {f"coverage-{slug(spec)}.tar": spec for spec in expected}
    if sorted(by_name) != sorted(wanted):
        raise PartitionError(
            f"coverage archives {sorted(by_name)} are not exactly the partitions {sorted(wanted)}"
        )
    target_dir.mkdir(parents=True, exist_ok=True)
    if list(target_dir.glob("*.profraw")):
        raise PartitionError(f"{target_dir} already holds profiles")
    profiles = 0
    for name, spec in sorted(wanted.items()):
        destination = target_dir / "debug" / slug(spec)
        if destination.exists():
            raise PartitionError(f"{destination} already exists")
        with tempfile.TemporaryDirectory(dir=target_dir) as staging:
            with tarfile.open(by_name[name]) as tar:
                tar.extractall(staging, filter="data")
            staged = Path(staging)
            for profile in sorted((staged / "profraw").glob("*.profraw")):
                if not profile.name.startswith(f"p11scope-{slug(spec)}-"):
                    raise PartitionError(f"{name} carries a foreign profile {profile.name}")
                shutil.move(profile, target_dir / profile.name)
                profiles += 1
            if not (staged / "objects").is_dir():
                raise PartitionError(f"{name} carries no executables")
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(staged / "objects", destination)
    print(f"ci-test-partition: unpacked {len(wanted)} partitions, {profiles} profiles")
    return profiles


# ---------------------------------------------------------------- self-test


def _expect_error(function, *args):
    try:
        function(*args)
    except PartitionError:
        return
    raise AssertionError(f"{function.__name__}{args!r} did not fail")


def _fake_metadata(extra=()):
    targets = [
        {"name": "p11scope", "kind": ["lib"], "test": True,
         "src_path": "/fake/src/lib.rs"},
        {"name": "p11scope", "kind": ["bin"], "test": True,
         "src_path": "/fake/src/main.rs"},
        {"name": "example", "kind": ["example"], "test": False,
         "src_path": "/fake/examples/example.rs"},
        {"name": SHARDED_TARGET, "kind": ["test"], "test": True,
         "src_path": "/fake/tests/artifact_contracts.rs"},
        {"name": "zeta", "kind": ["test"], "test": True,
         "src_path": "/fake/tests/zeta.rs"},
        {"name": "alpha", "kind": ["test"], "test": True,
         "src_path": "/fake/tests/alpha.rs"},
        {"name": "untested", "kind": ["test"], "test": False,
         "src_path": "/fake/tests/untested.rs"},
        {"name": "build-script-build", "kind": ["custom-build"], "test": False,
         "src_path": "/fake/build.rs"},
    ]
    return {
        "workspace_members": ["root", "member"],
        "packages": [
            {"id": "root", "name": "p11scope", "targets": targets,
             "manifest_path": "/fake/Cargo.toml"},
            {"id": "member", "name": "member",
             "targets": [{"name": "beta", "kind": ["test"], "test": True,
                          "src_path": "/fake/member/tests/beta.rs"}, *extra],
             "manifest_path": "/fake/member/Cargo.toml"},
            {"id": "dep", "name": "dep",
             "targets": [{"name": "outside", "kind": ["test"], "test": True,
                          "src_path": "/fake/dep/tests/outside.rs"}],
             "manifest_path": "/fake/dep/Cargo.toml"},
        ],
    }


def _full_rest_sections(extra=()):
    """Every fake rest target healthy: lib, pinned-zero bin, example, alpha, member beta, zeta."""
    return [
        ("p11scope-1a2b3c4d5e6f7890", "src/lib.rs", (10, 0, 0, 0)),
        ("p11scope-1a2b3c4d5e6f7891", "src/main.rs", (0, 0, 0, 0)),
        ("example-1a2b3c4d5e6f7892", "examples/example.rs", (1, 0, 0, 0)),
        ("alpha-1a2b3c4d5e6f7893", "tests/alpha.rs", (3, 0, 2, 0)),
        ("beta-1a2b3c4d5e6f7895", "tests/beta.rs", (3, 0, 0, 0)),
        ("zeta-1a2b3c4d5e6f7894", "tests/zeta.rs", (2, 0, 0, 0)),
        *extra,
    ]


class _FakeLibtest:
    """Answers --list and --exact like libtest; records what ran."""

    def __init__(self, names, nested=False, drop=None):
        self.names, self.nested, self.drop = names, nested, drop
        self.ran, self.commands = [], []

    def __call__(self, command, env, capture_stderr=False):
        self.commands.append((command, env, capture_stderr))
        args = command[command.index("--") + 1:]
        if args[:1] == ["--list"]:
            return 0, "".join(f"{name}: test\n" for name in self.names)
        assert args[0] == "--exact", args
        selected = [name for name in self.names if name in args[1:] and name != self.drop]
        self.ran.extend(selected)
        lines = [f"running {len(selected)} tests"]
        lines += [f"test {name} ... ok" for name in selected]
        if self.nested:
            lines += ["running 1 test", "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s"]
        lines.append(
            f"test result: ok. {len(selected)} passed; 0 failed; 0 ignored; 0 measured; "
            f"{len(self.names) - len(selected)} filtered out; finished in 0.01s"
        )
        return 0, "\n".join(lines) + "\n"


class _FakeRest:
    """Canned combined cargo output: Running headers plus libtest summaries."""

    def __init__(self, sections, status=0):
        # sections: [(binary, src, summary)] where summary is
        # (passed, failed, ignored, measured) or None for no summary.
        # A ("Doc-tests <lib>", None, summary) section renders a doctest
        # header. Header forms mirror real cargo 1.99.1 output: the
        # three-token `unittests` form for lib/bin/example targets, the
        # two-token form for integration tests and benches.
        self.sections, self.status = sections, status
        self.commands = []

    def __call__(self, command, env, capture_stderr=False):
        self.commands.append((command, env, capture_stderr))
        lines = []
        for binary, src, summary in self.sections:
            if src is None and binary.startswith("Doc-tests "):
                lines.append(f"     {binary}")
            elif src is None:
                lines.append(f"     Running target/debug/deps/{binary}")
            elif src.startswith(("tests/", "benches/")):
                lines.append(f"     Running {src} (target/debug/deps/{binary})")
            else:
                lines.append(f"     Running unittests {src} (target/debug/deps/{binary})")
            lines.append("")
            if summary is None:
                continue
            total = sum(summary)
            noun = "test" if total == 1 else "tests"
            lines.append(f"running {total} {noun}")
            passed, failed, ignored, measured = summary
            lines.append(
                f"test result: ok. {passed} passed; {failed} failed; "
                f"{ignored} ignored; {measured} measured; 0 filtered out; finished in 0.01s"
            )
        return self.status, "\n".join(lines) + "\n"


class _FakeRestShard:
    """Routes target runs, lib lists and lib --exact runs to canned outputs."""

    HASH = "1a2b3c4d5e6f7890"

    def __init__(self, target_sections, lib_listed, lib_manifests, drop_lib=None,
                 lib_ignored=None):
        self.target = _FakeRest(target_sections)
        self.lib_listed = lib_listed
        self.lib_manifests = lib_manifests
        self.drop_lib = drop_lib
        self.lib_ignored = lib_ignored or {}
        self.commands = []

    def __call__(self, command, env, capture_stderr=False):
        self.commands.append((command, env, capture_stderr))
        if "--list" in command:
            lines = []
            for (stem, src), names in sorted(self.lib_listed.items()):
                lines.append(f"     Running unittests {src} (target/debug/deps/{stem}-{self.HASH})")
                lines.append("")
                lines += [f"{name}: test" for name in names]
            return 0, "\n".join(lines) + "\n"
        if "--exact" in command:
            manifest = command[command.index("--manifest-path") + 1]
            key = next(key for key in self.lib_listed if self.lib_manifests[key] == manifest)
            listed = self.lib_listed[key]
            ignored_here = set(self.lib_ignored.get(key, []))
            names = [name for name in command[command.index("--exact") + 1:]
                     if name in listed and name != self.drop_lib]
            # True libtest semantics (see the t.rs oracle): matched
            # ignored tests report ignored without running; everything
            # unmatched, ignored or not, counts as filtered out.
            skipped = sum(1 for name in names if name in ignored_here)
            noun = "test" if len(names) == 1 else "tests"
            lines = [
                f"     Running unittests {key[1]} (target/debug/deps/{key[0]}-{self.HASH})",
                "",
                f"running {len(names)} {noun}",
            ]
            lines += [f"test {name} ... ok" for name in names if name not in ignored_here]
            lines += [f"test {name} ... ignored" for name in names if name in ignored_here]
            lines.append(
                f"test result: ok. {len(names) - skipped} passed; 0 failed; {skipped} ignored; "
                f"0 measured; {len(listed) - len(names)} filtered out; finished in 0.01s"
            )
            return 0, "\n".join(lines) + "\n"
        return self.target(command, env)


def self_test():
    gate = ["cargo", "+1.0.0", "test", "--locked", "--offline", "--workspace", "--all-targets"]
    cov = ["cargo", "+1.0.0", "llvm-cov", "--locked", "--offline", "--workspace", "--all-targets", "--no-report"]

    # Partition specs.
    assert parse_partition("rest") == ("rest", None, None)
    assert parse_partition("contracts:2/4") == ("contracts", 2, 4)
    for bad in ("", "contracts", "contracts:0/4", "contracts:5/4", "contracts:1/0",
                "contracts:01/4", "contract:1/4", "rest ", "contracts:1/4/"):
        _expect_error(parse_partition, bad)
    assert slug("contracts:3/4") == "contracts-3-of-4" and slug("rest") == "rest"

    # Command checks: the gate, unmodified but for its one --all-targets.
    check_command(gate)
    check_command(cov)
    for bad in (
        gate[:-1], gate + ["--all-targets"], gate + ["--"], gate[:5] + gate[6:],
        gate + ["--test", "x"], gate + ["-p", "x"], gate + ["--package=x"],
        gate + ["--exclude", "x"], gate + ["--lib"], gate + ["--no-run"],
        ["cargo", "test", "--workspace", "--all-targets"],
        ["cargo", "+1", "build", "--workspace", "--all-targets"],
    ):
        _expect_error(check_command, bad)

    # rest: every workspace integration target with test = true but the sharded one.
    selection = rest_selection(_fake_metadata())
    assert selection == ["--lib", "--bins", "--examples", "--benches",
                         "--test", "alpha", "--test", "beta", "--test", "zeta"], selection
    assert narrowed(gate, selection) == gate[:-1] + selection
    _expect_error(rest_selection, {"workspace_members": [], "packages": []})
    _expect_error(rest_selection, _fake_metadata(
        [{"name": SHARDED_TARGET, "kind": ["test"], "test": True}]))

    # --list parsing fails closed.
    assert parse_list("a: test\n\nb: test\n") == ["a", "b"]
    for bad in ("", "a: test\na: test\n", "a: benchmark\n", "warning: x\na: test\n"):
        _expect_error(parse_list, bad)

    # The plan: a deterministic partition, longest first, balanced.
    weights = (1.0, {"heavy": 100.0, "mid": 40.0, "mid2": 40.0, "small": 5.0})
    names = ["small", "heavy", "mid", "mid2"] + [f"t{i}" for i in range(20)]
    first, loads = plan(names, 3, weights)
    again, _ = plan(list(reversed(names)), 3, weights)
    assert first == again, "the plan depends on list order"
    every = [name for tests in first for name in tests]
    assert sorted(every) == sorted(names) and len(every) == len(set(every))
    assert first[0] == ["heavy"], first
    assert max(loads) - min(loads) <= 100.0
    assert abs(sum(loads) - (185.0 + 20.0)) < 1e-9
    _expect_error(plan, names, 0, weights)
    _expect_error(plan, ["a", "b"], 3, weights)  # an empty shard is an error

    # Summary verification.
    ok = ("running 2 tests\ntest a ... ok\ntest b ... ok\n\n"
          "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 3 filtered out; finished in 1s\n")
    verify_summary(ok, 2, 5)
    verify_summary(ok.replace("2 passed", "1 passed").replace("0 ignored", "1 ignored"), 2, 5)
    _expect_error(verify_summary, ok, 3, 6)
    _expect_error(verify_summary, ok, 2, 6)
    _expect_error(verify_summary, "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 3 filtered out;", 2, 5)
    _expect_error(verify_summary, "running 2 tests\n", 2, 5)
    nested = ("running 2 tests\nrunning 7 tests\n"
              "test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n"
              "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 3 filtered out;\n")
    verify_summary(nested, 2, 5)

    # End to end against a fake libtest: N shards run every test exactly once.
    listed = [f"case_{i:03d}" for i in range(37)]
    table = (0.2, {"case_000": 30.0, "case_001": 20.0, "case_002": 12.5})
    for shards in (1, 2, 4, 5):
        fake = _FakeLibtest(listed, nested=True)
        for shard in range(1, shards + 1):
            status = run_partition(f"contracts:{shard}/{shards}", gate, runner=fake,
                                   metadata=None, weights=table)
            assert status == 0
        assert sorted(fake.ran) == sorted(listed), (shards, len(fake.ran))
        for command, env, capture_stderr in fake.commands:
            assert command[:7] == gate[:6] + ["--test"] and command[7] == SHARDED_TARGET, command
            assert env.get("LLVM_PROFILE_FILE_NAME") == os.environ.get("LLVM_PROFILE_FILE_NAME")
            assert capture_stderr is False
    # A test that silently does not run makes its shard fail.
    dropped = _FakeLibtest(listed, drop="case_010")
    try:
        for shard in (1, 2):
            run_partition(f"contracts:{shard}/2", gate, runner=dropped, metadata=None, weights=table)
    except PartitionError:
        pass
    else:
        raise AssertionError("a dropped test went unnoticed")
    # rest runs the narrowed gate once; llvm-cov profiles are named per partition.
    seen = []

    def rest_ok(command, env, capture_stderr=False):
        seen.append((command, env, capture_stderr))
        _, output = _FakeRest(_full_rest_sections())(command, env)
        return 0, output

    status = run_partition("rest", cov, runner=rest_ok,
                           metadata=lambda c: _fake_metadata(), weights=table)
    assert status == 0 and len(seen) == 1
    assert seen[0][0] == narrowed(cov, ["--lib", "--bins", "--examples", "--benches",
                                        "--test", "alpha", "--test", "beta", "--test", "zeta"])
    assert seen[0][1]["LLVM_PROFILE_FILE_NAME"] == "p11scope-rest-%p-%m.profraw"
    assert seen[0][2] is True
    fake = _FakeLibtest(listed)
    run_partition("contracts:2/3", cov, runner=fake, metadata=None, weights=table)
    assert all(env["LLVM_PROFILE_FILE_NAME"] == "p11scope-contracts-2-of-3-%p-%m.profraw"
               for _, env, _ in fake.commands)

    # rest proves a nonzero selection per binary: every binary cargo ran
    # must print a libtest summary with total > 0, else the partition fails
    # naming the binary. The exit status rule stays: a failing run fails
    # without summary verification.
    healthy = _FakeRest(_full_rest_sections())
    assert run_partition("rest", gate, runner=healthy,
                         metadata=lambda c: _fake_metadata()) == 0
    # The expected set is exactly the runnable rest targets: the sharded
    # target, the test=false integration target, the build script and the
    # non-member package stay out, while the test=false example stays in.
    assert rest_expected_targets(_fake_metadata()) == {
        ("p11scope", "src/lib.rs"), ("p11scope", "src/main.rs"),
        ("example", "examples/example.rs"), ("alpha", "tests/alpha.rs"),
        ("beta", "tests/beta.rs"), ("zeta", "tests/zeta.rs"),
    }
    # Benches run under `--benches` even with `test = false`, so a
    # test=false bench is expected like the test=false example above;
    # test=false lib/bin targets never run under the rest selection.
    with_bench = _fake_metadata([{
        "name": "criterion-bench", "kind": ["bench"], "test": False,
        "src_path": "/fake/member/benches/criterion-bench.rs",
    }])
    assert ("criterion_bench", "benches/criterion-bench.rs") in \
        rest_expected_targets(with_bench)
    not_built = _fake_metadata([
        {"name": "member-lib", "kind": ["lib"], "test": False,
         "src_path": "/fake/member/src/lib.rs"},
        {"name": "member-bin", "kind": ["bin"], "test": False,
         "src_path": "/fake/member/src/main.rs"},
    ])
    selected = rest_expected_targets(not_built)
    assert ("member_lib", "src/lib.rs") not in selected
    assert ("member_bin", "src/main.rs") not in selected
    zero = _FakeRest([
        ("p11scope-1a2b3c4d5e6f7890", "src/lib.rs", (10, 0, 0, 0)),
        ("zeta-1a2b3c4d5e6f7892", "tests/zeta.rs", (0, 0, 0, 0)),
    ])
    try:
        run_partition("rest", gate, runner=zero,
                      metadata=lambda c: _fake_metadata())
    except PartitionError as error:
        assert "zeta-1a2b3c4d5e6f7892" in str(error), error
    else:
        raise AssertionError("a zero-test rest binary went unnoticed")
    missing = _FakeRest([
        ("p11scope-1a2b3c4d5e6f7890", "src/lib.rs", (10, 0, 0, 0)),
        ("alpha-1a2b3c4d5e6f7891", "tests/alpha.rs", None),
    ])
    try:
        run_partition("rest", gate, runner=missing,
                      metadata=lambda c: _fake_metadata())
    except PartitionError as error:
        assert "alpha-1a2b3c4d5e6f7891" in str(error), error
    else:
        raise AssertionError("a rest binary without a summary went unnoticed")
    failing = _FakeRest([
        ("p11scope-1a2b3c4d5e6f7890", "src/lib.rs", (10, 0, 0, 0)),
    ], status=101)
    assert run_partition("rest", gate, runner=failing,
                         metadata=lambda c: _fake_metadata()) == 101
    bare_zero = _FakeRest([
        ("bare-1a2b3c4d5e6f7893", None, (0, 0, 0, 0)),
    ])
    try:
        run_partition("rest", gate, runner=bare_zero,
                      metadata=lambda c: _fake_metadata())
    except PartitionError as error:
        assert "bare-1a2b3c4d5e6f7893" in str(error), error
    else:
        raise AssertionError("a bare-form zero-test binary went unnoticed")
    bare_healthy = _FakeRest(_full_rest_sections([
        ("bare-1a2b3c4d5e6f7893", None, (2, 0, 0, 0)),
    ]))
    assert run_partition("rest", gate, runner=bare_healthy,
                         metadata=lambda c: _fake_metadata()) == 0
    # The p11scope bin is CLI dispatch only (src/main.rs holds no tests),
    # so its total-0 summary is pinned, not proved: any other zero-test
    # binary still fails, and a nonzero bin fails the pin as stale.
    pinned_zero = _FakeRest(_full_rest_sections())
    assert run_partition("rest", gate, runner=pinned_zero,
                         metadata=lambda c: _fake_metadata()) == 0
    pinned_nonzero = _FakeRest([
        ("p11scope-1a2b3c4d5e6f7890", "src/main.rs", (1, 0, 0, 0)),
    ])
    try:
        run_partition("rest", gate, runner=pinned_nonzero,
                      metadata=lambda c: _fake_metadata())
    except PartitionError as error:
        assert "REST_ZERO_TEST_PIN" in str(error), error
    else:
        raise AssertionError("a stale zero-test pin went unnoticed")
    # A Doc-tests section is its own proof: its summary must not stand in
    # for the lib's, and a zero doctest run fails naming the doctests.
    doctest_healthy = _FakeRest(_full_rest_sections([
        ("Doc-tests p11scope", None, (4, 0, 0, 0)),
    ]))
    assert run_partition("rest", gate, runner=doctest_healthy,
                         metadata=lambda c: _fake_metadata()) == 0
    doctest_zero = _FakeRest([
        ("p11scope-1a2b3c4d5e6f7890", "src/lib.rs", (10, 0, 0, 0)),
        ("Doc-tests p11scope", None, (0, 0, 0, 0)),
    ])
    try:
        run_partition("rest", gate, runner=doctest_zero,
                      metadata=lambda c: _fake_metadata())
    except PartitionError as error:
        assert "Doc-tests p11scope" in str(error), error
    else:
        raise AssertionError("a zero-test doctest run went unnoticed")
    # A selected target cargo never runs leaves no section and must fail
    # naming it, instead of passing silently.
    skipped = _FakeRest([
        ("p11scope-1a2b3c4d5e6f7890", "src/lib.rs", (10, 0, 0, 0)),
        ("p11scope-1a2b3c4d5e6f7891", "src/main.rs", (0, 0, 0, 0)),
        ("example-1a2b3c4d5e6f7892", "examples/example.rs", (1, 0, 0, 0)),
        ("alpha-1a2b3c4d5e6f7893", "tests/alpha.rs", (3, 0, 0, 0)),
        ("beta-1a2b3c4d5e6f7895", "tests/beta.rs", (3, 0, 0, 0)),
    ])
    try:
        run_partition("rest", gate, runner=skipped,
                      metadata=lambda c: _fake_metadata())
    except PartitionError as error:
        assert "tests/zeta.rs" in str(error), error
    else:
        raise AssertionError("a selected target with no section went unnoticed")
    # The member target is expected and required: a run missing only
    # its section fails naming it, so member coverage cannot hide
    # behind a root target of the same name.
    member_missing = _FakeRest([
        section for section in _full_rest_sections()
        if not section[0].startswith("beta-")
    ])
    try:
        run_partition("rest", gate, runner=member_missing,
                      metadata=lambda c: _fake_metadata())
    except PartitionError as error:
        assert "tests/beta.rs" in str(error), error
    else:
        raise AssertionError("a missing member section went unnoticed")
    # An unrecognized header form fails closed naming the line: the
    # unknown section's healthy summary must not merge into the
    # previous section and mask its zero.
    def unknown_header(command, env, unknown, capture_stderr=False):
        head, tail = _full_rest_sections()[0], _full_rest_sections()[1:]
        _, before = _FakeRest([(head[0], head[1], (0, 0, 0, 0))])(command, env)
        _, after = _FakeRest(tail)(command, env)
        return 0, before + unknown + after

    for unknown in (
        "     Running test suites for extra-stuff\n\n"
        "running 3 tests\n"
        "test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; "
        "0 filtered out; finished in 0.01s\n",
        "     Doc-tests extra-stuff 1.0\n\n"
        "running 2 tests\n"
        "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; "
        "0 filtered out; finished in 0.01s\n",
    ):
        header = unknown.splitlines()[0].strip()
        try:
            run_partition("rest", gate,
                          runner=lambda c, e, capture_stderr=False, u=unknown: unknown_header(c, e, u),
                          metadata=lambda c: _fake_metadata())
        except PartitionError as error:
            assert header in str(error), error
        else:
            raise AssertionError(f"an unrecognized rest header went unnoticed: {header}")
    assert healthy.commands and healthy.commands[0][2] is True, \
        "rest must capture stderr so Running headers delimit binaries"

    # rest:K/N shards the rest targets: the grouped bin/example/bench
    # pseudo-item plus one item per integration test target, greedy by
    # weight, while lib tests pool by name and deal round-robin. Every
    # shard proves its own subset; a bad spec, an empty shard or a missing
    # target fails naming it.
    assert parse_partition("rest") == ("rest", None, None)
    assert parse_partition("rest:2/4") == ("rest", 2, 4)
    assert parse_partition("contracts:3/8") == ("contracts", 3, 8)
    assert slug("rest") == "rest"
    assert slug("rest:2/4") == "rest-2-of-4"
    assert slug("contracts:3/8") == "contracts-3-of-8"
    for bad in ("rest:0/2", "rest:3/2", "rest:1/0", "rest:x", "contracts:0/1",
                "contracts:2/1", "bogus", "rest:1/2/3"):
        _expect_error(parse_partition, bad)
    items = rest_shard_items(_fake_metadata())
    assert [key for key, _flags, _subset in items] == ["", "alpha", "beta", "zeta"]
    union = set()
    for _key, _flags, subset in items:
        union |= subset
    assert union | set(rest_lib_targets(_fake_metadata())) == \
        rest_expected_targets(_fake_metadata())
    assert rest_lib_targets(_fake_metadata()) == {
        ("p11scope", "src/lib.rs"): ("/fake/Cargo.toml", "p11scope")}
    rest_table = (0.5, {"zeta": 30.0, "alpha": 20.0})
    assigned, loads = rest_plan(items, 2, rest_table)
    assert [key for owned in assigned for key, _f, _s in owned] == ["zeta", "alpha", "", "beta"]
    assert loads == [30.0, 21.0]
    again, _ = rest_plan(list(reversed(items)), 2, rest_table)
    assert [[key for key, _f, _s in owned] for owned in again] == \
        [[key for key, _f, _s in owned] for owned in assigned]
    _expect_error(rest_plan, items, 5, rest_table)
    _expect_error(rest_plan, items, 0, rest_table)
    lib_listed = {("p11scope", "src/lib.rs"): ["l::one", "l::two", "l::three"]}
    lib_manifests = {("p11scope", "src/lib.rs"): "/fake/Cargo.toml"}
    chunks = lib_pool_chunks(lib_listed, 2)
    key = ("p11scope", "src/lib.rs")
    assert chunks == [
        [(key, "l::one"), (key, "l::two")],
        [(key, "l::three")],
    ]
    one = _FakeRestShard(
        [("zeta-1a2b3c4d5e6f7894", "tests/zeta.rs", (2, 0, 0, 0))],
        lib_listed, lib_manifests)
    assert run_partition("rest:1/2", gate, runner=one,
                         metadata=lambda c: _fake_metadata(),
                         rest_weights=rest_table) == 0
    assert one.commands[0][0] == narrowed(gate, ["--test", "zeta"])
    assert one.commands[0][2] is True
    assert one.commands[1][0] == narrowed(gate, ["--lib"]) + ["--", "--list", "--format", "terse"]
    assert one.commands[1][2] is True, "the lib list needs stderr for its Running headers"
    assert one.commands[2][0] == \
        [arg for arg in narrowed(gate, ["--manifest-path", "/fake/Cargo.toml", "--lib"])
         if arg != "--workspace"] + ["--", "--exact", "l::one", "l::two"]
    assert "--workspace" not in one.commands[2][0]
    two = _FakeRestShard(
        [
            ("p11scope-1a2b3c4d5e6f7891", "src/main.rs", (0, 0, 0, 0)),
            ("example-1a2b3c4d5e6f7892", "examples/example.rs", (1, 0, 0, 0)),
            ("alpha-1a2b3c4d5e6f7893", "tests/alpha.rs", (3, 0, 0, 0)),
            ("beta-1a2b3c4d5e6f7895", "tests/beta.rs", (3, 0, 0, 0)),
        ],
        lib_listed, lib_manifests)
    assert run_partition("rest:2/2", gate, runner=two,
                         metadata=lambda c: _fake_metadata(),
                         rest_weights=rest_table) == 0
    assert two.commands[0][0] == narrowed(
        gate, ["--test", "alpha", "--bins", "--examples", "--benches",
               "--test", "beta"])
    assert two.commands[2][0] == \
        [arg for arg in narrowed(gate, ["--manifest-path", "/fake/Cargo.toml", "--lib"])
         if arg != "--workspace"] + ["--", "--exact", "l::three"]
    featured = _fake_metadata()
    featured["packages"][1]["targets"].append(
        {"name": "memberlib", "kind": ["lib"], "test": True,
         "src_path": "/fake/member/src/lib.rs"})
    featured["packages"][0]["dependencies"] = [
        {"name": "member", "path": "/fake/member", "kind": None,
         "features": ["user"], "uses_default_features": True},
        {"name": "member", "path": "/fake/member", "kind": "build",
         "features": ["host"], "uses_default_features": True},
        {"name": "renamed", "path": "/fake/member", "kind": None,
         "features": ["extra"], "uses_default_features": True},
        {"name": "outside", "path": None, "kind": None,
         "features": ["nope"], "uses_default_features": True},
    ]
    assert lib_package_features(featured) == {"/fake/member/Cargo.toml": ["extra", "user"]}
    featured_lib = {("memberlib", "src/lib.rs"): ["m::one"],
                    ("p11scope", "src/lib.rs"): ["l::one"]}
    featured_manifests = {("memberlib", "src/lib.rs"): "/fake/member/Cargo.toml",
                          ("p11scope", "src/lib.rs"): "/fake/Cargo.toml"}
    featured_run = _FakeRestShard(
        [("zeta-1a2b3c4d5e6f7894", "tests/zeta.rs", (2, 0, 0, 0))],
        featured_lib, featured_manifests)
    assert run_partition("rest:1/2", gate, runner=featured_run,
                         metadata=lambda c: featured,
                         rest_weights=rest_table) == 0
    lib_run = featured_run.commands[2][0]
    assert lib_run[lib_run.index("--lib") + 1:lib_run.index("--lib") + 3] == \
        ["--features", "extra,user"], lib_run
    hostile = _fake_metadata()
    hostile["packages"][0]["dependencies"] = [
        {"name": "member", "path": "/fake/member", "kind": None,
         "features": [], "uses_default_features": False}]
    try:
        lib_package_features(hostile)
    except PartitionError as error:
        assert "default-features=false" in str(error), error
    else:
        raise AssertionError("a default-features=false edge went unrefused")
    short = _FakeRestShard(
        [
            ("p11scope-1a2b3c4d5e6f7891", "src/main.rs", (0, 0, 0, 0)),
            ("example-1a2b3c4d5e6f7892", "examples/example.rs", (1, 0, 0, 0)),
            ("alpha-1a2b3c4d5e6f7893", "tests/alpha.rs", (3, 0, 0, 0)),
        ],
        lib_listed, lib_manifests)
    try:
        run_partition("rest:2/2", gate, runner=short,
                      metadata=lambda c: _fake_metadata(), rest_weights=rest_table)
    except PartitionError as error:
        assert "tests/beta.rs" in str(error), error
    else:
        raise AssertionError("a rest shard missing its target went unnoticed")
    dropped = _FakeRestShard(
        [("zeta-1a2b3c4d5e6f7894", "tests/zeta.rs", (2, 0, 0, 0))],
        lib_listed, lib_manifests, drop_lib="l::two")
    try:
        run_partition("rest:1/2", gate, runner=dropped,
                      metadata=lambda c: _fake_metadata(), rest_weights=rest_table)
    except PartitionError as error:
        assert "l::two" in str(error) or "1 tests" in str(error), error
    else:
        raise AssertionError("a rest shard missing its lib test went unnoticed")
    # Twins for ignored accounting (libtest reports a matched ignored
    # test as ignored without running it, and keeps unselected ignored
    # tests in filtered_out): a shard with an unselected ignored test
    # passes, a shard selecting one passes with it reported ignored, and
    # a really missing test fails.
    ignored_lib = {key: ["l::one", "l::two", "l::skip"]}
    ignored_marks = {key: ["l::skip"]}
    with_ignored = _FakeRestShard(
        [("zeta-1a2b3c4d5e6f7894", "tests/zeta.rs", (2, 0, 0, 0))],
        ignored_lib, lib_manifests, lib_ignored=ignored_marks)
    assert run_partition("rest:1/2", gate, runner=with_ignored,
                         metadata=lambda c: _fake_metadata(),
                         rest_weights=rest_table) == 0
    assert with_ignored.commands[2][0] == \
        [arg for arg in narrowed(gate, ["--manifest-path", "/fake/Cargo.toml", "--lib"])
         if arg != "--workspace"] + ["--", "--exact", "l::one", "l::two"]
    with_ignored_two = _FakeRestShard(
        [
            ("p11scope-1a2b3c4d5e6f7891", "src/main.rs", (0, 0, 0, 0)),
            ("example-1a2b3c4d5e6f7892", "examples/example.rs", (1, 0, 0, 0)),
            ("alpha-1a2b3c4d5e6f7893", "tests/alpha.rs", (3, 0, 0, 0)),
            ("beta-1a2b3c4d5e6f7895", "tests/beta.rs", (3, 0, 0, 0)),
        ],
        ignored_lib, lib_manifests, lib_ignored=ignored_marks)
    assert run_partition("rest:2/2", gate, runner=with_ignored_two,
                         metadata=lambda c: _fake_metadata(),
                         rest_weights=rest_table) == 0
    assert with_ignored_two.commands[2][0] == \
        [arg for arg in narrowed(gate, ["--manifest-path", "/fake/Cargo.toml", "--lib"])
         if arg != "--workspace"] + ["--", "--exact", "l::skip"]
    seen_cov = _FakeRestShard(
        [("zeta-1a2b3c4d5e6f7894", "tests/zeta.rs", (2, 0, 0, 0))],
        lib_listed, lib_manifests)
    assert run_partition("rest:1/2", cov, runner=seen_cov,
                         metadata=lambda c: _fake_metadata(),
                         rest_weights=rest_table) == 0
    assert seen_cov.commands[0][1]["LLVM_PROFILE_FILE_NAME"] == \
        "p11scope-rest-1-of-2-%p-%m.profraw"

    # The checked-in table loads and is a real table.
    default, seconds = load_weights()
    assert default > 0 and len(seconds) >= 5, "scripts/ci-test-weights.json looks empty"
    rest_default, rest_seconds = load_rest_weights()
    assert rest_default > 0 and len(rest_seconds) >= 5, "scripts/ci-rest-weights.json looks empty"

    # weights: libtest JSON -> table.
    with tempfile.TemporaryDirectory() as temporary:
        report = Path(temporary) / "report.jsonl"
        report.write_text(
            '{ "type": "suite", "event": "started", "test_count": 3 }\n'
            '{ "type": "test", "name": "slow", "event": "ok", "exec_time": 12.34 }\n'
            '{ "type": "test", "name": "fast", "event": "ok", "exec_time": 0.01 }\n'
            '{ "type": "test", "name": "faster", "event": "ok", "exec_time": 0.03 }\n',
            encoding="utf-8",
        )
        table = weights_from_reports([report])
        assert table == {"target": SHARDED_TARGET, "default_seconds": 0.1,
                         "seconds": {"slow": 12.3}}, table

    # The packer archives whatever cargo-llvm-cov needs, however
    # large: the retired size tripwire mistook the instrumented
    # binary's size for self-pin failures. A sparse over-limit
    # executable packs (the full shape matrix lives in the
    # test_ci_test_partition.py suite).
    with tempfile.TemporaryDirectory() as temporary:
        tree = Path(temporary) / "llvm-cov-target"
        debug = tree / "debug"
        (debug / "deps").mkdir(parents=True)
        library = debug / "deps" / "liblarge.rlib"
        with library.open("wb") as output:
            output.truncate(256 * 1024 * 1024 + 1)
        library.chmod(0o755)
        fat = debug / "deps" / "coverage-test"
        with fat.open("wb") as output:
            output.truncate(256 * 1024 * 1024 + 1)
        fat.chmod(0o755)
        assert coverage_objects(debug) == [Path("deps/coverage-test")]

    # The self-pin guard: a direct pin, a test-binary copy and a
    # module-struct flow flag; spawns, comparisons and bounded reads
    # pass.
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        (root / "src").mkdir()
        (root / "src" / "v.rs").write_text(
            "fn t() {\n"
            "    let exe = std::env::current_exe().unwrap();\n"
            "    let key = object_facts(&exe).0;\n"
            "}\n",
            encoding="utf-8",
        )
        (root / "src" / "c.rs").write_text(
            "fn t() {\n"
            "    std::fs::copy(std::env::current_exe().unwrap(), &path).unwrap();\n"
            "}\n",
            encoding="utf-8",
        )
        (root / "src" / "s.rs").write_text(
            "fn t() {\n"
            "    let exe = std::env::current_exe().unwrap();\n"
            "    let module = ScannedModule { path: exe.display().to_string() };\n"
            "    let ok = pin_scanned_objects(pid, &[module], &mut budget).unwrap();\n"
            "}\n",
            encoding="utf-8",
        )
        (root / "src" / "b.rs").write_text(
            "fn t() {\n"
            "    let mut child = std::process::Command::new("
            "std::env::current_exe().unwrap());\n"
            "    let self_exe = std::env::current_exe().unwrap();\n"
            "    assert_ne!(other, self_exe);\n"
            "    let fd = std::fs::File::open(\"/proc/self/exe\").unwrap();\n"
            "    let slot = read_map_slot(&fd);\n"
            "}\n",
            encoding="utf-8",
        )
        hits = scan_self_pins(root)
        assert [(rel, fn) for rel, _, fn, _ in hits] == [
            ("src/c.rs", "t"), ("src/s.rs", "t"), ("src/v.rs", "t")], hits
        assert [gate for _, _, _, gate in hits] == [
            "fs::copy", "pin_scanned_objects", "object_facts"], hits
        assert self_pin_violations(root) == hits
        try:
            check_self_pin_allowlist(root)
        except PartitionError:
            pass  # the clean fixture holds no allowlisted site
        else:
            raise AssertionError("a clean tree must starve the allowlist")

    # coverage-pack / coverage-unpack round trip, fail-closed on gaps.
    with tempfile.TemporaryDirectory() as temporary:
        base = Path(temporary)
        artifacts = base / "artifacts"
        for spec in ("rest", "contracts:1/2", "contracts:2/2"):
            tree = base / slug(spec) / "llvm-cov-target"
            (tree / "debug" / "deps").mkdir(parents=True)
            (tree / "debug" / "build" / "x").mkdir(parents=True)
            (tree / "debug" / "incremental").mkdir()
            (tree / f"p11scope-{slug(spec)}-1-abc.profraw").write_bytes(b"raw")
            exe = tree / "debug" / "deps" / f"bin-{slug(spec)}"
            exe.write_bytes(b"\x7fELF")
            exe.chmod(0o755)
            (tree / "debug" / "p11scope").write_bytes(b"\x7fELF")
            (tree / "debug" / "p11scope").chmod(0o755)
            for skipped in ("deps/x.d", "deps/libx.rlib", "build/x/build-script-build",
                            "incremental/y"):
                (tree / "debug" / skipped).write_bytes(b"")
                (tree / "debug" / skipped).chmod(0o755)
            (tree / "debug" / "deps" / "data").write_bytes(b"")
            assert coverage_objects(tree / "debug") == [
                Path(f"deps/bin-{slug(spec)}"), Path("p11scope")], coverage_objects(tree / "debug")
            if spec == "rest":
                stray = tree / "p11scope-other-1-abc.profraw"
                stray.write_bytes(b"raw")
                _expect_error(coverage_pack, spec, tree, artifacts / slug(spec))
                stray.unlink()
            coverage_pack(spec, tree, artifacts / slug(spec))
        merged = base / "merged" / "llvm-cov-target"
        _expect_error(coverage_unpack, 3, merged, artifacts)  # wrong shard count
        assert coverage_unpack(2, merged, artifacts) == 3
        assert sorted(p.name for p in merged.glob("*.profraw")) == sorted(
            f"p11scope-{s}-1-abc.profraw" for s in ("rest", "contracts-1-of-2", "contracts-2-of-2"))
        for s in ("rest", "contracts-1-of-2", "contracts-2-of-2"):
            exe = merged / "debug" / s / "deps" / f"bin-{s}"
            assert exe.is_file() and os.stat(exe).st_mode & 0o111, exe
            assert (merged / "debug" / s / "p11scope").is_file()
        _expect_error(coverage_unpack, 2, merged, artifacts)  # never twice into one tree
        (artifacts / "rest" / "coverage-rest.tar").unlink()
        _expect_error(coverage_unpack, 2, base / "again", artifacts)  # a missing shard

    # coverage-unpack with sharded rest: rest:1/2, rest:2/2 plus one
    # contracts shard unpack exactly once; a bare rest archive no longer
    # satisfies it.
    with tempfile.TemporaryDirectory() as temporary:
        base = Path(temporary)
        artifacts = base / "artifacts"
        for spec in ("rest:1/2", "rest:2/2", "contracts:1/1"):
            tree = base / slug(spec) / "llvm-cov-target"
            (tree / "debug" / "deps").mkdir(parents=True)
            (tree / f"p11scope-{slug(spec)}-1-abc.profraw").write_bytes(b"raw")
            exe = tree / "debug" / "deps" / f"bin-{slug(spec)}"
            exe.write_bytes(b"\x7fELF")
            exe.chmod(0o755)
            coverage_pack(spec, tree, artifacts / slug(spec))
        merged = base / "merged" / "llvm-cov-target"
        assert coverage_unpack(1, merged, artifacts, 2) == 3
        assert sorted(p.name for p in merged.glob("*.profraw")) == sorted(
            f"p11scope-{s}-1-abc.profraw" for s in ("rest-1-of-2", "rest-2-of-2", "contracts-1-of-1"))
        _expect_error(coverage_unpack, 1, base / "again", artifacts)  # wants bare rest
        _expect_error(coverage_unpack, 1, base / "third", artifacts, 3)  # wrong rest count
        _expect_error(coverage_unpack, 1, merged, artifacts, 0)  # no rest shards

    print("ci-test-partition: self-test ok")


def main(argv):
    if argv[:1] == ["--self-test"] and len(argv) == 1:
        self_test()
        return 0
    if not argv:
        print(__doc__, file=sys.stderr)
        return 2
    command, rest = argv[0], argv[1:]
    cargo = []
    if "--" in rest:
        at = rest.index("--")
        rest, cargo = rest[:at], rest[at + 1:]
    options, positional = {}, []
    while rest:
        word = rest.pop(0)
        if word in ("--partition", "--shards", "--list-file", "--target-dir", "--output",
                    "--contracts-shards", "--rest-shards"):
            if not rest:
                raise PartitionError(f"{word} needs a value")
            options[word] = rest.pop(0)
        else:
            positional.append(word)
    if command == "getter-read-sites" and not options and not positional and cargo:
        return run_getters(cargo)
    if command == "run" and set(options) == {"--partition"} and not positional and cargo:
        return run_partition(options["--partition"], cargo)
    if command == "plan" and "--shards" in options and not positional:
        if "--list-file" in options and not cargo:
            names = parse_list(Path(options["--list-file"]).read_text(encoding="utf-8"))
        elif cargo and "--list-file" not in options:
            check_command(cargo)
            names = list_tests(cargo, dict(os.environ), run_capture)
        else:
            raise PartitionError("plan needs --list-file FILE or -- CARGO_COMMAND")
        print_plan(names, int(options["--shards"]), load_weights())
        return 0
    if command == "weights" and positional and not options and not cargo:
        print(json.dumps(weights_from_reports(positional), indent=2, sort_keys=True))
        return 0
    if command == "coverage-pack" and set(options) == {"--partition", "--target-dir", "--output"} \
            and not positional and not cargo:
        coverage_pack(options["--partition"], options["--target-dir"], options["--output"])
        return 0
    if command == "coverage-unpack" and set(options) <= {"--contracts-shards", "--target-dir", "--rest-shards"} \
            and {"--contracts-shards", "--target-dir"} <= set(options) \
            and len(positional) == 1 and not cargo:
        coverage_unpack(int(options["--contracts-shards"]), options["--target-dir"], positional[0],
                        int(options.get("--rest-shards", "1")))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except PartitionError as error:
        print(f"ci-test-partition: {error}", file=sys.stderr)
        sys.exit(1)
