# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Build-once, sharded nextest runs for the rest partition (v0.7.3 CI speed).

The hosted `tests` gate runs `rest` (everything except artifact_contracts)
through cargo-nextest: the build job compiles once, archives
(`nextest archive`), and proves the archive holds exactly the rest
selection; the run jobs execute slices of that archive
(`nextest run --partition slice:K/N`) and prove each executed exactly its
listed slice. The ci profile in .config/nextest.toml keeps the gate as
strict as the `cargo test --no-fail-fast` gate it replaces (no retries,
no fail-fast, the same parallelism).

Proving no narrowing (every layer fails closed):
- `ledger`: the archive's `nextest list` (full set with ignored flags)
  must equal the libtest `--list` / `--list --ignored` selection for the
  exact rest_selection() of ci-test-partition.py, as (binary ID, test,
  ignored) rows, and no artifact_contracts binary may be present.
- `union`: the N `nextest list --partition slice:K/N` outputs must union
  to the full list, each row exactly once.
- `run`: the run's `--message-format libtest-json` executed set must equal
  its `list --partition` set, with no failed or refused outcomes; the
  process exit status gates too (nextest exits nonzero on failure).

Usage:
  python3 -I scripts/ci-nextest-partition.py archive --archive FILE
  python3 -I scripts/ci-nextest-partition.py ledger --archive FILE --shards N
  python3 -I scripts/ci-nextest-partition.py run --archive FILE --partition K/N --events FILE
"""

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROFILE = "ci"
# --message-format libtest-json is experimental in nextest 0.9.152 and
# refuses without this variable (exit 95, no events file to verify).
LIBTEST_JSON_ENV = "NEXTEST_EXPERIMENTAL_LIBTEST_JSON"
EXCLUDE_FILTERSET = "not binary(=artifact_contracts)"
# Test target names whose tests snapshot the workspace tree: they need
# every concurrent writer quiet, so a slice containing them runs one
# test at a time. (A max-threads group cannot express "not concurrent
# with the writers", only "not concurrent with each other".)
SERIAL_SLICE_BINARIES = frozenset({"receipt_build_subjects"})
# Must match the toolchain scripts/build-release.sh pins
# (receipt_nightly_closure) and the run jobs install; the cross-check
# test fails loudly on drift.
NIGHTLY_TOOLCHAIN = "nightly-2026-05-20"


def assert_slice_tools():
    """The slice run needs the real nightly toolchain and bpf-linker.

    Receipt tests pin the nightly cargo/rustc/sysroot/rust-src closure
    plus CARGO_HOME/bin/bpf-linker through rustup; a minimal-only
    toolchain fails them cryptically mid-run, so refuse here in seconds
    with the requirement named.
    """
    probe = subprocess.run(
        ["rustup", "which", "--toolchain", NIGHTLY_TOOLCHAIN, "cargo"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env={**os.environ, "RUSTUP_AUTO_INSTALL": "0"},
    )
    if probe.returncode != 0:
        raise NextestPartitionError(
            f"slice runs need the {NIGHTLY_TOOLCHAIN} toolchain installed")
    cargo_home = Path(os.environ.get("CARGO_HOME", str(Path.home() / ".cargo")))
    linker = cargo_home / "bin" / "bpf-linker"
    if not (linker.is_file() and os.access(linker, os.X_OK)):
        raise NextestPartitionError(
            f"slice runs need an executable bpf-linker at {linker}")
# (package, kind, target) triples the index expects but that hold no
# tests on either side. Each entry must stay empty: a gained test
# fails the ledger as stale, forcing the entry's removal. Today only
# the p11scope bin (src/main.rs carries no unit tests).
EMPTY_BIN_ALLOWLIST = frozenset({("p11scope", "bin", "p11scope")})
# nextest list --message-format json documents these suite states; anything
# else is refused, never silently accepted.
LISTED_STATES = {"listed"}
# (type, event) pairs the run verifier accepts from --message-format
# libtest-json. Anything else (a timeout, an unknown event) fails the shard
# loudly: the test did not pass and must never read as green.
LIBTEST_SUITE_EVENTS = {"started", "ok", "failed"}
LIBTEST_TEST_EVENTS = {"started", "ok", "failed", "ignored"}


class NextestPartitionError(Exception):
    pass


def partition_module():
    """The libtest partitioner, reused for the rest definition it owns.

    The rest selection (targets, metadata walk, header grammars) stays
    single-sourced there: this script narrows nothing itself, it only
    compares nextest's view of rest against libtest's.
    """
    spec = importlib.util.spec_from_file_location(
        "ci_test_partition",
        ROOT / "scripts" / "ci-test-partition.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def release_toolchain():
    """The release compiler all hosted Cargo runs use."""
    try:
        return (ROOT / ".release-rust-version").read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise NextestPartitionError(f"cannot read .release-rust-version: {exc}") from exc


def run_capture(command, cwd=ROOT):
    """Run, echo the command, and return (status, combined output).

    Combined stdout+stderr, like the partitioner's rest capture: cargo
    prints Running headers to stderr and list lines to stdout, so only
    the merged stream correlates them.
    """
    print("+ " + " ".join(command), flush=True)
    try:
        completed = subprocess.run(
            command, cwd=cwd, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace",
        )
    except OSError as exc:
        raise NextestPartitionError(f"cannot run {' '.join(command)}: {exc}") from exc
    sys.stdout.write(completed.stdout)
    sys.stdout.flush()
    return completed.returncode, completed.stdout


def json_capture(command, cwd=ROOT):
    """Run, echo the command, and return (status, stdout bytes as text).

    Stdout only: nextest prints its JSON document to stdout and human
    progress to stderr (which stays on the console), so merging would
    corrupt the document.
    """
    print("+ " + " ".join(command), flush=True)
    try:
        completed = subprocess.run(
            command, cwd=cwd, stdout=subprocess.PIPE,
            stderr=None, text=True, encoding="utf-8", errors="replace",
        )
    except OSError as exc:
        raise NextestPartitionError(f"cannot run {' '.join(command)}: {exc}") from exc
    return completed.returncode, completed.stdout


def parse_partition(spec):
    """`K/N` -> (K, N); anything else, or K out of range, refuses."""
    match = re.fullmatch(r"([1-9][0-9]*)/([1-9][0-9]*)", spec)
    if not match:
        raise NextestPartitionError(f"bad partition {spec!r}: want K/N with 1 <= K <= N")
    index, total = int(match[1]), int(match[2])
    if index > total:
        raise NextestPartitionError(f"bad partition {spec!r}: shard {index} > {total}")
    return index, total


def expected_binary_id(package, kind, target):
    """nextest's stable binary-ID algorithm (nextest-metadata RustBinaryId).

    lib/proc-macro kinds collapse to the package name; integration tests
    are package::target; every other kind is package::kind/target.
    """
    if kind in ("lib", "proc-macro"):
        return package
    if kind == "test":
        return f"{package}::{target}"
    return f"{package}::{kind}/{target}"


def rest_binary_index(metadata):
    """{(stem, src): (package, kind, target)} for every rest binary.

    The same walk as rest_expected_targets (via rest_shard_items): lib,
    bin and test targets only when their `test` flag is set, examples and
    benches always, artifact_contracts never.
    """
    part = partition_module()
    members = set(metadata["workspace_members"])
    index = {}
    for package in metadata["packages"]:
        if package["id"] not in members:
            continue
        root = str(Path(package["manifest_path"]).parent) + "/"
        for target in package["targets"]:
            kind = tuple(target["kind"])
            if kind == ("test",) and target["name"] == part.SHARDED_TARGET:
                continue
            if kind in (("lib",), ("bin",), ("test",)) \
                    and not target.get("test", True):
                continue
            if kind not in (("lib",), ("bin",), ("example",), ("bench",), ("test",)):
                continue
            src = target["src_path"].removeprefix(root)
            index[(target["name"].replace("-", "_"), src)] = (
                package["name"], kind[0], target["name"])
    return index


def parse_libtest_lists(output, index):
    """{(binary ID, test): ignored?} from `cargo test -- --list` output.

    Cargo prints one Running section per binary (the partitioner's own
    header grammar delimits them); every section body must be terse list
    lines and nothing else. `index` maps each section to its target; a
    section for an unknown binary, or cargo chatter inside a section,
    refuses instead of being skipped.
    """
    part = partition_module()
    sections = []  # [(stem, src, [lines])]
    for line in output.splitlines():
        modern = part.RUNNING_HEADER.match(line)
        if modern is not None:
            _kind, src, binary = modern.groups()
            sections.append((part.rest_binary_stem(binary), src, []))
            continue
        srcheader = part.RUNNING_SRC_HEADER.match(line)
        if srcheader is not None:
            src, binary = srcheader.groups()
            sections.append((part.rest_binary_stem(binary), src, []))
            continue
        bare = part.BARE_RUNNING_HEADER.match(line)
        if bare is not None:
            sections.append((part.rest_binary_stem(bare.group(1)), None, []))
            continue
        if part.DOCTEST_HEADER.match(line) or part.UNKNOWN_HEADER.match(line):
            raise NextestPartitionError(f"unexpected list header: {line.strip()}")
        if sections:
            sections[-1][2].append(line)
    if not sections:
        raise NextestPartitionError("no test binaries listed")
    rows = {}
    for stem, src, lines in sections:
        key = (stem, src)
        if key not in index:
            raise NextestPartitionError(f"listed an unexpected binary: {stem} ({src})")
        package, kind, target = index[key]
        binary_id = expected_binary_id(package, kind, target)
        names = []
        for line in lines:
            if not line.strip():
                continue
            if line.endswith(": test"):
                names.append(line[: -len(": test")])
            else:
                raise NextestPartitionError(
                    f"unexpected --list line for {binary_id}: {line!r}")
        if len(set(names)) != len(names):
            raise NextestPartitionError(f"{binary_id} listed a test twice")
        for name in names:
            if (binary_id, name) in rows:
                raise NextestPartitionError(f"{binary_id} {name} listed twice")
            rows[(binary_id, name)] = False
    return rows


def parse_nextest_list(text, label, partition=False):
    """{(binary ID, test): ignored?} from `nextest list -T json`.

    Strict TestListSummary shape (kebab-case): every suite must be listed
    (a skipped suite hides tests), every testcase must match the (absent)
    filter, and every kind must be a plain test. Benches, doctests and
    filter mismatches refuse: they would run differently across runners.
    With partition=True (a `list --partition` document, which carries
    every test but marks other slices' rows as mismatches with reason
    `partition`), those rows are skipped instead: they are the other
    slices' share, accounted for by the union proof, and the test-count
    check is skipped with them.
    """
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise NextestPartitionError(f"{label}: malformed nextest list JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise NextestPartitionError(f"{label}: nextest list is not an object")
    suites = document.get("rust-suites")
    if not isinstance(suites, dict):
        raise NextestPartitionError(f"{label}: nextest list has no rust-suites map")
    rows = {}
    for binary_id, suite in suites.items():
        if not isinstance(suite, dict):
            raise NextestPartitionError(f"{label}: suite {binary_id} is malformed")
        if suite.get("status") not in LISTED_STATES:
            raise NextestPartitionError(
                f"{label}: suite {binary_id} is not listed: {suite.get('status')!r}")
        kind = suite.get("kind")
        if kind not in ("lib", "test", "bin", "example"):
            raise NextestPartitionError(
                f"{label}: suite {binary_id} has an unrunnable kind: {kind!r}")
        testcases = suite.get("testcases")
        if not isinstance(testcases, dict):
            raise NextestPartitionError(f"{label}: suite {binary_id} has no testcases map")
        for name, case in testcases.items():
            if not isinstance(case, dict):
                raise NextestPartitionError(f"{label}: {binary_id} {name} is malformed")
            matched = case.get("filter-match")
            if not isinstance(matched, dict):
                raise NextestPartitionError(
                    f"{label}: {binary_id} {name} has no filter-match: {matched!r}")
            if partition and matched.get("status") == "mismatch" \
                    and matched.get("reason") == "partition":
                continue
            if matched.get("status") != "matches":
                raise NextestPartitionError(
                    f"{label}: {binary_id} {name} does not match the filter: "
                    f"{matched!r}")
            if case.get("kind") != "test":
                raise NextestPartitionError(
                    f"{label}: {binary_id} {name} is not a plain test: {case.get('kind')!r}")
            if not isinstance(case.get("ignored"), bool):
                raise NextestPartitionError(f"{label}: {binary_id} {name} has no ignored flag")
            if (binary_id, name) in rows:
                raise NextestPartitionError(f"{label}: {binary_id} {name} listed twice")
            rows[(binary_id, name)] = case["ignored"]
    if not partition:
        count = document.get("test-count")
        if count != len(rows):
            raise NextestPartitionError(
                f"{label}: test-count {count} does not match {len(rows)} parsed rows")
    return rows


def parse_libtest_json_events(text):
    """({raw name: [terminal outcomes]}, suite failed?, problems) from run events.

    nextest qualifies every event name as `{package}::{target}${test}`,
    so attribution (which binary ran what) is exact; the verifier below
    resolves each event against the listed rows. A failed suite event
    fails the shard even when every test passed: the binary itself broke.
    """
    outcomes = {}
    problems = []
    suite_failed = False
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            event = json.loads(stripped)
        except json.JSONDecodeError:
            problems.append(f"line {lineno}: not JSON")
            continue
        if not isinstance(event, dict) or event.get("type") not in ("suite", "test"):
            problems.append(f"line {lineno}: not a libtest event")
            continue
        state = event.get("event")
        if event["type"] == "suite":
            if state not in LIBTEST_SUITE_EVENTS:
                problems.append(f"line {lineno}: unknown suite event {state!r}")
            elif state == "failed":
                suite_failed = True
            continue
        if state not in LIBTEST_TEST_EVENTS:
            problems.append(f"line {lineno}: unknown test event {state!r}")
            continue
        name = event.get("name")
        if not isinstance(name, str) or not name:
            problems.append(f"line {lineno}: test event without a name")
            continue
        if state == "started":
            continue
        outcomes.setdefault(name, []).append(state)
    for name in outcomes:
        outcomes[name].sort()
    return outcomes, suite_failed, problems


def split_event_name(raw):
    """(package, target, test) from a `{package}::{target}${test}` event name."""
    head, dollar, path = raw.partition("$")
    if not dollar or not path or "::" not in head:
        return None
    package, _, target = head.partition("::")
    if not package or not target or "::" in target:
        return None
    return package, target, path


def ledger_rows_from_libtest(toolchain):
    """({(binary ID, test): ignored?}, index) from the rest selection.

    Two libtest listings: `--list` (every test) and `--list --ignored`
    (ignored only); their difference is the runnable set. The selection
    is the partitioner's own rest_selection(), so the gate definition
    stays single-sourced. The returned index is that same gate's
    expected binary set, which the ledger checks third-side: a binary
    both listings dropped symmetrically still fails. Any nonzero list
    status fails the ledger.
    """
    part = partition_module()
    cargo = ["cargo", f"+{toolchain}"]
    base = cargo + ["test", "--locked", "--offline", "--workspace"]
    metadata = part.cargo_metadata(base + ["--all-targets"])
    index = rest_binary_index(metadata)
    selection = part.rest_selection(metadata)
    rows = None
    ignored = None
    for extra, label in (([], "all"), (["--ignored"], "ignored-only")):
        status, output = run_capture(
            base + selection + ["--", "--list", *extra, "--format", "terse"])
        if status != 0:
            raise NextestPartitionError(f"libtest --list {label} failed with status {status}")
        parsed = parse_libtest_lists(output, index)
        if extra:
            ignored = set(parsed)
        else:
            rows = parsed
    for key in ignored:
        if key not in rows:
            raise NextestPartitionError(f"ignored-only lists {key} missing from the full list")
        rows[key] = True
    return rows, index


def ledger_rows_from_nextest(archive):
    """{(binary ID, test): ignored?} from the archive's nextest list."""
    status, output = json_capture([
        "cargo", f"+{release_toolchain()}", "nextest", "list",
        "--archive-file", archive, "--run-ignored", "all",
        "-P", PROFILE, "-T", "json",
    ])
    if status != 0:
        raise NextestPartitionError(f"nextest list failed with status {status}")
    return parse_nextest_list(output, f"nextest list {archive}")


def assert_archive_layout(archive):
    """Every archive member sits under target/ (nextest's own rule).

    nextest refuses to read an archive with members outside target/,
    and the run shards extract at the workspace root, which lands the
    binaries at their build-time absolute paths only for target/-rooted
    members (target/debug/p11scope, ...). Supplements ride under the
    same root. Anything else fails the build loudly here, never
    surfaces as mysterious failures in the slices.
    """
    status, output = run_capture(["tar", "-tf", archive])
    if status != 0:
        raise NextestPartitionError(f"cannot list {archive} with tar")
    members = [line.removeprefix("./") for line in output.splitlines()
               if line and not line.endswith("/")]
    if not members:
        raise NextestPartitionError(f"archive {archive} holds no files")
    outside = sorted({line.split("/", 1)[0] for line in members} - {"target"})
    if outside:
        raise NextestPartitionError(
            f"archive {archive} escapes target/: {outside[0]}...")


def supplement_archive(archive):
    """Append runtime-read build outputs and prepared sources to the archive.

    nextest archives linked binaries plus top-level build outputs, but
    tests also read build-output subdirectories (journal ELFs, counter
    artifacts: baked OUT_DIR paths), re-execute the build-script driver
    (baked absolute path), and read prepared dependency sources
    (third-party/src: read relative to the checkout). None survives to
    run runners, so the build appends whole trees plus the drivers here
    (future subdirectories and sources ride automatically). Everything
    stays under target/ (nextest refuses other roots): prepared sources
    ride as target/prepared-sources and the run shard relocates them
    into place. Appending needs an uncompressed tar, hence the zstd
    round-trip through a temp file.
    """
    for helper in ("tar", "zstd"):
        if shutil.which(helper) is None:
            raise NextestPartitionError(
                f"cannot supplement {archive}: no {helper} on PATH")
    out_dirs = sorted((ROOT / "target" / "debug" / "build").glob("*/out"))
    if not out_dirs:
        raise NextestPartitionError(
            "no build output dirs under target/debug/build to supplement")
    build_dir = ROOT / "target" / "debug" / "build"
    drivers = sorted(build_dir.glob("p11scope-*/build-script-build"))
    drivers += sorted(build_dir.glob("p11scope-*/build_script_build"))
    drivers = [path for path in drivers if path.is_file()]
    if not drivers:
        raise NextestPartitionError(
            "no p11scope build-script driver to supplement")
    sources = ROOT / "third-party" / "src"
    if not sources.is_dir():
        raise NextestPartitionError(f"prepared sources missing: {sources}")
    tmpdir = Path(tempfile.mkdtemp(prefix="archive-supplement-"))
    try:
        staging = tmpdir / "staging" / "target" / "prepared-sources"
        shutil.copytree(sources, staging)
        plain = tmpdir / "rest.tar"
        with open(plain, "wb") as sink:
            step = subprocess.run(
                ["zstd", "-d", "-c", archive], stdout=sink,
                stderr=subprocess.PIPE, text=False)
        if step.returncode != 0:
            raise NextestPartitionError(f"cannot decompress {archive} with zstd")
        members = [str(path.relative_to(ROOT)) for path in out_dirs]
        members += [str(path.relative_to(ROOT)) for path in drivers]
        # Nested cargo target trees (build scratch) carry hardlinks and
        # other entries nextest's reader refuses; tests read only the
        # plain files beside them. Exclude by the CACHEDIR.TAG marker,
        # dereference any straggler links into plain content.
        excludes = []
        for out in out_dirs:
            for tag in out.rglob("CACHEDIR.TAG"):
                nested = tag.parent.relative_to(ROOT)
                excludes += ["--exclude", f"{nested}/*"]
        step = subprocess.run(
            ["tar", "-rf", str(plain), "-h", "--hard-dereference",
             *excludes, "-C", str(ROOT), *members,
             "-C", str(tmpdir / "staging"), "target/prepared-sources"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if step.returncode != 0:
            raise NextestPartitionError(
                f"cannot append supplements to {archive}: "
                f"{step.stderr.decode('utf-8', 'replace')[:200]}")
        step = subprocess.run(
            ["zstd", "-f", "-o", archive, str(plain)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if step.returncode != 0:
            raise NextestPartitionError(f"cannot recompress {archive} with zstd")
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
    print(f"ci-nextest-partition: supplemented {archive} with "
          f"{len(out_dirs)} build output dirs, {len(drivers)} drivers "
          f"and prepared sources", flush=True)


def run_archive(archive):
    """Build the workspace and archive the rest binaries (all but artifact_contracts)."""
    toolchain = release_toolchain()
    status, _output = run_capture([
        "cargo", f"+{toolchain}", "nextest", "archive",
        "--locked", "--offline", "--workspace", "--all-targets",
        "-E", EXCLUDE_FILTERSET, "-P", PROFILE,
        "--archive-file", archive,
    ])
    if status != 0:
        raise NextestPartitionError(f"nextest archive failed with status {status}")
    supplement_archive(archive)
    assert_archive_layout(archive)
    print(f"ci-nextest-partition: archived rest to {archive}", flush=True)
    return 0


def compare_ledger(libtest, nextest, index=None):
    """Every difference between the two rest views, as messages.

    Rows first, then the per-binary cut: each side's binary set must
    match the other's with a nonzero row count, and (when the gate's
    own binary index is passed) every indexed binary must hold rows
    on both sides, so a binary both listings dropped symmetrically
    still fails naming it. A row map cannot hold an empty binary, so
    absence is the zero case. The empty-bin allowlist excuses the
    known testless binaries, and goes stale loudly if one gains a row.
    """
    problems = []
    only_libtest = sorted(set(libtest) - set(nextest))
    only_nextest = sorted(set(nextest) - set(libtest))
    for binary_id, name in only_libtest[:10]:
        problems.append(f"libtest-only row: {binary_id} {name}")
    if len(only_libtest) > 10:
        problems.append(f"... and {len(only_libtest) - 10} more libtest-only rows")
    for binary_id, name in only_nextest[:10]:
        problems.append(f"nextest-only row: {binary_id} {name}")
    if len(only_nextest) > 10:
        problems.append(f"... and {len(only_nextest) - 10} more nextest-only rows")
    for key in sorted(set(libtest) & set(nextest)):
        if libtest[key] != nextest[key]:
            problems.append(
                f"ignored flag differs for {key[0]} {key[1]}: "
                f"libtest {libtest[key]}, nextest {nextest[key]}")
            if len(problems) > 20:
                problems.append("...")
                break
    for binary_id, _name in sorted(set(nextest)):
        if "artifact_contracts" in binary_id:
            problems.append(f"archive holds the sharded target: {binary_id}")
            break
    libtest_bins = {}
    for binary_id, _name in libtest:
        libtest_bins[binary_id] = libtest_bins.get(binary_id, 0) + 1
    nextest_bins = {}
    for binary_id, _name in nextest:
        nextest_bins[binary_id] = nextest_bins.get(binary_id, 0) + 1
    for binary_id in sorted(set(libtest_bins) - set(nextest_bins)):
        problems.append(
            f"binary lost every test: {binary_id} "
            f"({libtest_bins[binary_id]} libtest rows, none in the archive)")
    for binary_id in sorted(set(nextest_bins) - set(libtest_bins)):
        problems.append(
            f"binary outside the rest selection: {binary_id} "
            f"({nextest_bins[binary_id]} archive rows, none from libtest)")
    if index is not None:
        for package, kind, target in sorted(set(index.values())):
            binary_id = expected_binary_id(package, kind, target)
            if (package, kind, target) in EMPTY_BIN_ALLOWLIST:
                if binary_id in libtest_bins or binary_id in nextest_bins:
                    problems.append(
                        f"stale empty-bin entry: {binary_id} now lists tests")
                continue
            if binary_id not in libtest_bins:
                problems.append(
                    f"expected binary lists no tests via libtest: {binary_id}")
            if binary_id not in nextest_bins:
                problems.append(
                    f"expected binary holds no tests in the archive: {binary_id}")
    return problems


def run_ledger(archive, shards):
    """The archive holds exactly the rest selection, and slices union to it."""
    toolchain = release_toolchain()
    libtest, index = ledger_rows_from_libtest(toolchain)
    nextest = ledger_rows_from_nextest(archive)
    problems = compare_ledger(libtest, nextest, index)
    if problems:
        for problem in problems:
            print(f"ci-nextest-partition: ledger: {problem}", file=sys.stderr)
        raise NextestPartitionError(
            f"the archive does not hold exactly the rest selection "
            f"({len(libtest)} libtest rows, {len(nextest)} nextest rows)")
    binaries = {binary_id for binary_id, _name in nextest}
    print(f"ci-nextest-partition: ledger: {len(nextest)} rows match on both sides, "
          f"{sum(nextest.values())} ignored, {len(binaries)} binaries", flush=True)
    full = set(nextest)
    seen = {}
    for shard in range(1, shards + 1):
        status, output = json_capture([
            "cargo", f"+{toolchain}", "nextest", "list",
            "--archive-file", archive, "--run-ignored", "all",
            "--partition", f"slice:{shard}/{shards}",
            "-P", PROFILE, "-T", "json",
        ])
        if status != 0:
            raise NextestPartitionError(f"nextest list slice:{shard}/{shards} failed")
        rows = parse_nextest_list(output, f"slice:{shard}/{shards}", partition=True)
        for key in rows:
            if key in seen:
                raise NextestPartitionError(f"{key} is in two slices")
            seen[key] = shard
    if set(seen) != full:
        missing = sorted(full - set(seen))[:5]
        raise NextestPartitionError(f"slices miss {len(full - set(seen))} rows, e.g. {missing}")
    print(f"ci-nextest-partition: union: {shards} slices cover all {len(full)} rows", flush=True)
    return 0


def rest_binary_map(metadata):
    """{(package, target): [(binary ID, kind)]} for every rest binary.

    From cargo metadata (verbatim target names), so event attribution
    never guesses dash/underscore spellings or renamed lib targets.
    """
    part = partition_module()
    members = set(metadata["workspace_members"])
    binaries = {}
    for package in metadata["packages"]:
        if package["id"] not in members:
            continue
        for target in package["targets"]:
            kind = tuple(target["kind"])
            if kind == ("test",) and target["name"] == part.SHARDED_TARGET:
                continue
            if kind not in (("lib",), ("bin",), ("example",), ("bench",), ("test",)):
                continue
            binary_id = expected_binary_id(package["name"], kind[0], target["name"])
            binaries.setdefault((package["name"], target["name"]), []).append(
                (binary_id, kind[0]))
    return binaries


def verify_run(partition_rows, outcomes, suite_failed, event_problems, binaries):
    """Every way the executed set differs from the listed slice, as messages.

    Exact attribution: each event resolves through its embedded
    (package, target) to one listed binary (a same-named lib and test
    target disambiguate by path membership), and each listed runnable
    row must show exactly one ok event. Ignored rows may show ignored
    events or nothing at all, never an execution; anything else (an
    unlisted row, a missing execution, a failed suite) fails naming it.
    An ignored-only event that attributes to no listed row is skipped:
    nextest reports ignored tests beyond the slice, and an ignored
    event claims no execution. Per binary as well: every binary with
    a runnable row must own at
    least one attributed event, so a binary whose events all vanish
    fails naming the binary instead of hiding behind its rows. An
    all-ignored binary may own nothing: its listing is its presence
    proof, and nothing ran to report.
    """
    problems = [f"events file: {problem}" for problem in event_problems]
    if suite_failed:
        problems.append("a test binary reported suite failure")
    by_binary = {}
    for binary_id, name in partition_rows:
        by_binary.setdefault(binary_id, {})[name] = partition_rows[(binary_id, name)]
    seen = {}
    for raw, states in sorted(outcomes.items()):
        split = split_event_name(raw)
        if split is None:
            problems.append(f"event name does not qualify its binary: {raw[:100]}")
            continue
        package, target, path = split
        candidates = binaries.get((package, target), [])
        if not candidates:
            problems.append(f"event for a test outside the rest selection: {raw[:100]}")
            continue
        if len(candidates) == 1:
            binary_id = candidates[0][0]
        else:
            owners = [binary_id for binary_id, _kind in candidates
                      if path in by_binary.get(binary_id, {})]
            if len(owners) != 1:
                if all(state == "ignored" for state in states):
                    continue
                problems.append(f"event attributes ambiguously: {raw[:100]}")
                continue
            binary_id = owners[0]
        if path not in by_binary.get(binary_id, {}):
            if all(state == "ignored" for state in states):
                continue
            problems.append(f"executed but never listed: {binary_id} {path}")
            continue
        if (binary_id, path) in seen:
            problems.append(f"executed twice: {binary_id} {path}")
            continue
        seen[(binary_id, path)] = states
    for key in sorted(set(partition_rows) - set(seen)):
        if not partition_rows[key]:
            problems.append(f"listed runnable but never executed: {key[0]} {key[1]}")
    seen_bins = {binary_id for binary_id, _path in seen}
    for binary_id in sorted(set(by_binary) - seen_bins):
        if any(not ignored for ignored in by_binary[binary_id].values()):
            problems.append(
                f"binary listed runnable tests but executed none: {binary_id}")
    for (binary_id, path), states in sorted(seen.items()):
        if partition_rows[(binary_id, path)]:
            if any(state != "ignored" for state in states):
                problems.append(f"listed ignored but executed: {binary_id} {path}")
        elif states != ["ok"]:
            problems.append(f"{binary_id} {path}: terminal outcomes {sorted(set(states))}")
    return problems


def place_prepared_sources(extracted):
    """Copy the archive's prepared sources into the checkout tree.

    The build ships third-party/src as target/prepared-sources (nextest
    refuses other archive roots); the slice list-extracts to a fixed
    temp dir so this copy lands the sources where the tests read them.
    Archive bytes win over anything already there.
    """
    staged = Path(extracted) / "target" / "prepared-sources"
    if not staged.is_dir():
        raise NextestPartitionError(
            f"archive extraction lacks prepared sources: {staged}")
    shutil.copytree(staged, ROOT / "third-party" / "src", dirs_exist_ok=True)


def run_shard(archive, spec, events_path):
    """Run slice K/N from the archive and prove it executed its listed set."""
    assert_slice_tools()
    index, total = parse_partition(spec)
    toolchain = release_toolchain()
    list_extract = Path(tempfile.mkdtemp(prefix="nextest-list-"))
    try:
        status, listed_output = json_capture([
            "cargo", f"+{toolchain}", "nextest", "list",
            "--archive-file", archive, "--run-ignored", "all",
            "--extract-to", str(list_extract),
            "--partition", f"slice:{index}/{total}",
            "-P", PROFILE, "-T", "json",
        ])
        if status != 0:
            raise NextestPartitionError(
                f"nextest list slice:{spec} failed with status {status}")
        place_prepared_sources(list_extract)
    finally:
        shutil.rmtree(list_extract, ignore_errors=True)
    partition_rows = parse_nextest_list(listed_output, f"slice:{spec}", partition=True)
    if not partition_rows:
        raise NextestPartitionError(f"slice:{spec} lists no tests")
    runnable = sum(1 for ignored in partition_rows.values() if not ignored)
    print(f"ci-nextest-partition: slice:{spec}: {len(partition_rows)} tests "
          f"({runnable} runnable)", flush=True)
    # Extract at the workspace root: the archive's members are already
    # rooted at target/ (target/debug/p11scope, target/debug/deps/...),
    # so the destination is the PARENT of the target dir, and only the
    # workspace root lands the binaries where the build put them.
    # Integration tests spawn binaries and dlopen fixtures through
    # build-time absolute paths (env!("CARGO_BIN_EXE_*")), which only
    # resolve at <workspace>/target/... A temp-dir extraction, or an
    # extraction one level too deep (target/target/...), breaks every
    # such test with NotFound.
    target_dir = ROOT / "target"
    if target_dir.exists() and any(target_dir.iterdir()):
        raise NextestPartitionError(
            f"refusing to extract the archive over the existing {target_dir}")
    serial = any(binary_id.split("::")[-1] in SERIAL_SLICE_BINARIES
                 for binary_id, _name in partition_rows)
    run_command = [
        "cargo", f"+{toolchain}", "nextest", "run",
        "--archive-file", archive, "--extract-to", str(ROOT),
        "--partition", f"slice:{index}/{total}",
        "-P", PROFILE, "--run-ignored", "default", "--no-fail-fast",
        "--message-format", "libtest-json",
    ]
    if serial:
        run_command += ["--test-threads", "1"]
        print(f"ci-nextest-partition: slice:{spec}: serial run "
              f"(workspace snapshotter present)", flush=True)
    print("+ " + " ".join(run_command), flush=True)
    run_env = dict(os.environ, **{LIBTEST_JSON_ENV: "1"})
    try:
        with open(events_path, "w", encoding="utf-8") as sink:
            completed = subprocess.run(
                run_command, cwd=ROOT, stdout=sink, stderr=None,
                env=run_env, text=True,
                encoding="utf-8", errors="replace",
            )
    except OSError as exc:
        raise NextestPartitionError(f"cannot run nextest: {exc}") from exc
    run_status = completed.returncode
    try:
        events = Path(events_path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise NextestPartitionError(f"cannot read {events_path}: {exc}") from exc
    outcomes, suite_failed, event_problems = parse_libtest_json_events(events)
    metadata = partition_module().cargo_metadata(
        ["cargo", f"+{toolchain}", "--locked", "--offline"])
    binaries = rest_binary_map(metadata)
    problems = verify_run(partition_rows, outcomes, suite_failed, event_problems, binaries)
    if run_status != 0:
        problems.append(f"nextest run exited {run_status}")
    for problem in problems:
        print(f"ci-nextest-partition: slice:{spec}: {problem}", file=sys.stderr)
    if problems:
        raise NextestPartitionError(f"slice:{spec} failed ({len(problems)} problems)")
    print(f"ci-nextest-partition: slice:{spec}: all {runnable} runnable tests passed",
          flush=True)
    return 0


def main(argv):
    if not argv:
        print(__doc__, file=sys.stderr)
        return 2
    command, rest = argv[0], argv[1:]
    options = {}
    while len(rest) >= 2 and rest[0] in ("--archive", "--shards", "--partition", "--events"):
        if rest[0] in options:
            print(__doc__, file=sys.stderr)
            return 2
        options[rest[0]] = rest[1]
        rest = rest[2:]
    if rest:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        if command == "archive" and set(options) == {"--archive"}:
            return run_archive(options["--archive"])
        if command == "ledger" and set(options) == {"--archive", "--shards"}:
            shards = int(options["--shards"])
            if shards < 1:
                raise NextestPartitionError("need at least one shard")
            return run_ledger(options["--archive"], shards)
        if command == "run" and set(options) == {"--archive", "--partition", "--events"}:
            return run_shard(options["--archive"], options["--partition"], options["--events"])
    except (NextestPartitionError, ValueError) as error:
        print(f"ci-nextest-partition: {error}", file=sys.stderr)
        return 1
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))