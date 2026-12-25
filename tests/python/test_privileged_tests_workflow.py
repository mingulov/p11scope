#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""The privileged lib-cell runner and the shell the privileged jobs run.

The real runner and the real step scripts run against fake binaries: typed
results, skips, the curated cells, the provider and public-CLI declarations,
the hand-back of root-owned outputs and the FIPS receipt. The pins several
files share are checked at the top. The rules of the workflows themselves
are in tests/python/test_ci_reuse.py.
"""

import importlib.util
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "lib"))
import splitsources
PRIV_YML = ROOT / ".github" / "workflows" / "privileged-tests.yml"
LIB_YML = PRIV_YML.with_name("privileged-lib.yml")
KERNELS_YML = PRIV_YML.with_name("privileged-kernels.yml")
INSTALLED_YML = PRIV_YML.with_name("privileged-installed.yml")
FULL_YML = PRIV_YML.with_name("privileged-full.yml")
CAMPAIGN = ROOT / "tests" / "privileged-campaign.json"
CHECKER = ROOT / "scripts" / "check-known-failing.py"
CELL_CHECKER = ROOT / "scripts" / "ci" / "check-cell-results.py"
PRIVILEGED_RUNNER = ROOT / "scripts" / "run-privileged-lib-tests.sh"
MINIMAL_SETCAP = ROOT / "scripts" / "ci" / "minimal-setcap.sh"


def load_checker_module():
    spec = importlib.util.spec_from_file_location("known_failing_checker_workflow_test", CHECKER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def shell_array(source, name):
    match = re.search(rf"(?ms)^{re.escape(name)}=\(\n(.*?)^\)", source)
    if match is None:
        raise AssertionError(f"shell array {name} not found")
    return [line.strip() for line in match.group(1).splitlines()
            if line.strip() and not line.strip().startswith("#")]


def shell_function(source, name):
    match = re.search(rf"(?ms)^{re.escape(name)}\(\) \{{\n(.*?)^\}}", source)
    if match is None:
        raise AssertionError(f"shell function {name} not found")
    return match.group(0)


SELECTOR_BLOCK_END_ANCHOR = "    # test-anchor: selector-validation-block-end"


def selector_validation_block(source):
    start_token = '    for arg in ${SELECTORS[@]+"${SELECTORS[@]}"}; do\n        local matched=0 candidate\n'
    start = source.index(start_token)
    try:
        end = source.index("\n" + SELECTOR_BLOCK_END_ANCHOR, start)
    except ValueError:
        raise AssertionError(
            "selector validation end anchor moved; update "
            "SELECTOR_BLOCK_END_ANCHOR and the runner marker together"
        )
    return source[start:end]


def run_selector_validation(source, selector):
    block = selector_validation_block(source)
    harness = f"""set -u
DEFAULT_TESTS=(default-a)
ALTERNATIVE_TESTS=()
LONG_TESTS=()
BTRFS_TESTS=()
OVERLAY_TESTS=()
EXPECTED_FAILURE_TESTS=()
SKIP_TESTS=()
KNOWN_FAILING_TYPED_TESTS=(typed-known-a)
WIDE_DETAILED_2112_TESTS=()
PROG=run-privileged-lib-tests.sh
selector_matches() {{ [ "$1" = "$2" ]; }}
SELECTORS=({shlex.quote(selector)})
wide=0
include_long=0
include_btrfs=0
include_overlay=0
include_xfail=0
validate_selectors() {{
{block}
}}
validate_selectors
"""
    return subprocess.run(["bash", "-c", harness], capture_output=True, text=True, timeout=30)


def run_record_typed_verdict(source, verdict_dir, *arguments):
    function = shell_function(source, "record_typed_verdict")
    verdicts = verdict_dir / "verdicts.tsv"
    if verdicts.exists():
        verdicts.unlink()
    command = " ".join(shlex.quote(str(argument)) for argument in arguments)
    harness = f"""set -u
PROG=run-privileged-lib-tests.sh
TYPED_VERDICTS={shlex.quote(str(verdicts))}
{function}
record_typed_verdict {command}
"""
    result = subprocess.run(["bash", "-c", harness], capture_output=True, text=True, timeout=30)
    return result, verdicts.read_bytes() if verdicts.exists() else b""


def static_skip_print_block(source):
    # Two loops iterate selected_skipped; the print loop is the one
    # whose body echoes SKIP lines into the results file.
    echo = '        echo "SKIP ${SKIP_TESTS[$i]} :: ${SKIP_REASONS[$i]}" | tee -a "$results"\n'
    at = source.index(echo)
    start = source.rindex('    for i in ${selected_skipped[@]+"${selected_skipped[@]}"}; do\n', 0, at)
    end = source.index('\n    done', at)
    return source[start:end + len('\n    done')]


def run_static_skip_print(source, temp, results_path):
    block = static_skip_print_block(source)
    function = shell_function(source, "record_typed_verdict")
    verdicts = temp / "verdicts.tsv"
    harness = f"""set -u
PROG=run-privileged-lib-tests.sh
TYPED_VERDICTS={shlex.quote(str(verdicts))}
SKIP_TESTS=(static-cell-a)
SKIP_REASONS=(preflight-missing)
selected_skipped=(0)
results={shlex.quote(str(results_path))}
skipped=0
{function}
print_static_skips() {{
{block}
}}
print_static_skips
"""
    return subprocess.run(["bash", "-c", harness], capture_output=True, text=True, timeout=30)


def minimal_setcap_call_sites(source):
    """Production call lines for write_dynamic_selection, never its definition."""
    return [line for line in source.splitlines()
            if re.fullmatch(r"[ \t]*write_dynamic_selection([ \t;].*)?", line)]


def write_fake_privileged_libtest(path, runner_source, extra=(), missing=(),
                                list_fail_on=0):
    names = []
    for array in ("DEFAULT_TESTS", "ALTERNATIVE_TESTS", "LONG_TESTS", "BTRFS_TESTS",
                  "OVERLAY_TESTS", "EXPECTED_FAILURE_TESTS", "KNOWN_FAILING_TYPED_TESTS", "SKIP_TESTS"):
        names.extend(shell_array(runner_source, array))
    names = list(dict.fromkeys(names))
    dropped = set(missing)
    names = [name for name in names if name not in dropped]
    # A real binary carries exactly one feature alternative; the fake
    # models a default build (the first curated alternative) unless a
    # twin overrides the shape through extra/missing.
    alts = shell_array(runner_source, "ALTERNATIVE_TESTS")
    names = [name for name in names if name not in set(alts[1:])]
    for name in extra:
        if name not in names:
            names.append(name)
    script = f"""#!/usr/bin/env python3
import json
import os
import sys
NAMES = json.loads({json.dumps(json.dumps(names))})
LIST_FAIL_ON = {list_fail_on!r}
if sys.argv[1:] == ["--list", "--ignored", "--format", "terse"]:
    counter = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".list-count")
    try:
        with open(counter, encoding="utf-8") as handle:
            seen = int(handle.read().strip() or 0)
    except (OSError, ValueError):
        seen = 0
    with open(counter, "w", encoding="utf-8") as handle:
        handle.write(str(seen + 1))
    print("\\n".join(name + ": test" for name in NAMES))
    raise SystemExit(1 if LIST_FAIL_ON and seen + 1 == LIST_FAIL_ON else 0)
if len(sys.argv) >= 3 and sys.argv[1] == "--exact":
    if sys.argv[2] not in NAMES:
        print("test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s")
        raise SystemExit(101)
    print("P11SCOPE_TEST_LOCALE_RECEIPT=" + os.environ.get("LC_ALL", ""), flush=True)
    if os.environ.get("FAKE_LIBTEST_MODE") == "fail-typed":
        sidecar = os.environ.get("P11SCOPE_TYPED_FAILURE_PATH")
        if not sidecar:
            raise SystemExit(65)
        with open(sidecar, "w", encoding="utf-8") as output:
            json.dump({{"cell": "X", "branch": "exact_branch"}}, output)
            output.write("\\n")
        print("test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s")
        raise SystemExit(101)
    if os.environ.get("FAKE_LIBTEST_MODE") == "hang":
        import time
        time.sleep(40)
    print("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 123 filtered out; finished in 0.01s")
    raise SystemExit(0)
raise SystemExit(64)
"""
    path.write_text(script, encoding="utf-8")
    path.chmod(0o755)


def stage_mirror_bytes(root, relative, source_base=ROOT):
    """Stage one checkout file into the mirror, symlink-faithfully.

    A symlinked source refuses loudly instead of laundering outside
    bytes into ordinary in-tree bytes (the real checker rejects
    checkout escapes; the mirror must not accept what it refuses).
    """
    source = source_base / relative
    if source.is_symlink():
        raise AssertionError(f"mirror refuses symlinked source: {relative}")
    target = root / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(source.read_bytes())
    if relative.endswith(".rs"):
        # A split file is only whole with its generated include! parts.
        for part in splitsources.part_targets(source.read_text(encoding="utf-8")):
            stage_mirror_bytes(root, str(Path(relative).parent / part), source_base)
    return target


def ledger_row_kind(row):
    """The mirror identity kind of a known-failing ledger row.

    `external` rows (runner `host-matrix`) carry an external driver
    identity and no repo path; `repo` rows carry a repo path and no
    driver. Anything else is a typed mirror failure, never a skip:
    silently skipping an unknown kind would mask fixture drift.
    """
    has_path = "path" in row
    has_driver = "driver" in row
    if row.get("runner") == "host-matrix":
        if has_path or not has_driver:
            raise AssertionError(
                f"mirror refuses malformed host-matrix row: {row.get('test')!r}")
        return "external"
    if has_driver or not has_path:
        raise AssertionError(
            f"mirror refuses row with unknown identity kind: {row.get('test')!r}")
    return "repo"


def privileged_runner_mirror(temp, runner_source, omit=(), ledger_rows=None, extra_files=None):
    """A faithful miniature checkout for the real pipeline.

    Every staged file is copied from the real checkout, never
    synthesized: `omit` skips staging named paths and `ledger_rows`
    replaces the staged known-failing rows, so negative twins can
    reproduce a missing registry or an expired row instead of masking
    it. `extra_files` writes explicit fixture bytes last, for states no
    real file can supply (a final release document for a live target).
    """
    root = temp / "mirror-root"
    script = root / "scripts/run-privileged-lib-tests.sh"
    script.parent.mkdir(parents=True, exist_ok=True)
    script.write_text(runner_source, encoding="utf-8")
    script.chmod(0o755)
    staged_list = "tests/known-failing.json" not in omit
    for relative in ("scripts/check-known-failing.py", "scripts/check-ignored-tests.py",
                     "scripts/ci/privileged-lib-results.py",
                     "tests/ignored-tests.json", "tests/known-failing.json",
                     # The ledger judgment validates the list against the
                     # checkout before judging results: the typed issue
                     # registry and the suite registry rows register in.
                     "docs/known-limitations.md", "scripts/run-python-suites.py",
                     "scripts/typed-python-suite.py"):
        if relative in omit:
            continue
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text((ROOT / relative).read_text(encoding="utf-8"), encoding="utf-8")
    # The release documents govern registry and row semantics (a final
    # v0.7.2 requires the typed registry; rows expire at their final
    # target), so the mirror stages the whole directory: omitting them
    # would accept states the real checkout refuses.
    for document in sorted((ROOT / "docs/releases").glob("*.md")):
        relative = document.relative_to(ROOT).as_posix()
        if relative in omit:
            continue
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(document.read_bytes())
    # Every repo row's target path must exist in the mirror or
    # the ledger judgment refuses the checkout for missing paths. Rows
    # change over time; stage exactly what the staged list names.
    # External (host-matrix) rows name no repo path — their drivers
    # live outside the checkout — so there is nothing to mirror.
    listed = json.loads((ROOT / "tests/known-failing.json").read_text(encoding="utf-8"))
    if ledger_rows is not None and staged_list:
        (root / "tests/known-failing.json").write_text(
            json.dumps({"schema": listed["schema"], "rows": ledger_rows}, indent=2) + "\n",
            encoding="utf-8")
        listed = {"rows": ledger_rows}
    for row in listed.get("rows", []):
        if ledger_row_kind(row) == "external":
            continue
        if row["path"] in omit:
            continue
        target = stage_mirror_bytes(root, row["path"])
        if os.access(ROOT / row["path"], os.X_OK):
            target.chmod(0o755)
    # The ledger judgment also validates each cell row's runner script
    # against the checkout, so the mirror stages those too (a runner
    # naming no clean relative path stages nothing and the checker
    # refuses it, like a missing script).
    for row in listed.get("rows", []):
        if ledger_row_kind(row) == "external":
            continue
        runner = row.get("runner", "")
        if not runner.startswith("cell:"):
            continue
        runner_script = runner[len("cell:"):]
        parts = runner_script.split("/")
        if (not runner_script or runner_script.startswith("/")
                or any(part in ("", ".", "..") for part in parts)):
            continue
        if runner_script in omit or (root / runner_script).exists():
            continue
        target = stage_mirror_bytes(root, runner_script)
        if os.access(ROOT / runner_script, os.X_OK):
            target.chmod(0o755)
    # The row suites' import fixtures: discovery imports each suite to
    # list it, so the mirror stages the closure the probes read.
    for fixture in sorted((ROOT / "tests/fixtures/browser").glob("*.py")):
        relative = fixture.relative_to(ROOT).as_posix()
        if relative in omit:
            continue
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(fixture.read_bytes())
    # The runner preflights its declared inputs before any setup; stage
    # the declaration and every input it names for the run mode.
    inputs_spec = importlib.util.spec_from_file_location(
        "runner_inputs_workflow_test", ROOT / "scripts/runner_inputs.py")
    inputs_module = importlib.util.module_from_spec(inputs_spec)
    inputs_spec.loader.exec_module(inputs_module)
    for relative in (inputs_module.SELF,) + inputs_module.required(
            "scripts/run-privileged-lib-tests.sh", "run"):
        if relative in omit:
            continue
        target = stage_mirror_bytes(root, relative)
        if inputs_module.executable(relative):
            target.chmod(0o755)
    workflow_target = root / ".github/workflows"
    workflow_target.mkdir(parents=True, exist_ok=True)
    for workflow in (ROOT / ".github/workflows").glob("*.yml"):
        if f".github/workflows/{workflow.name}" in omit:
            continue
        (workflow_target / workflow.name).write_text(workflow.read_text(encoding="utf-8"), encoding="utf-8")
    for relative, payload in dict(extra_files or {}).items():
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(payload)
        if relative.endswith(".sh"):
            target.chmod(0o755)
    fakebin = temp / "fakebin"
    fakebin.mkdir(exist_ok=True)
    id_script = fakebin / "id"
    id_script.write_text("#!/bin/sh\nif [ \"$1\" = -u ]; then echo 0; exit 0; fi\nexec /usr/bin/id \"$@\"\n", encoding="utf-8")
    id_script.chmod(0o755)
    return root, script, fakebin


def non_c_utf8_locale():
    """A hosted non-C UTF-8 locale name, or None when the host has none.

    Prefers en_US.UTF-8 (present on CI ubuntu runners and dev hosts);
    otherwise takes the first non-C UTF-8 locale from `locale -a`. The
    C locales (C, C.UTF-8, POSIX) collate in byte order, so they can
    never exhibit the sort/comm collation divergence this guards. A
    candidate equal to ambient LC_ALL is only a last resort, so the
    locale receipt proves the child was forced instead of inheriting it.
    """
    try:
        result = subprocess.run(["locale", "-a"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    names = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    ordered = []
    for want in ("en_US.UTF-8", "en_US.utf8"):
        if want in names:
            ordered.append(want)
    for name in sorted(names):
        lowered = name.lower().replace("-", "")
        if lowered in ("c", "c.utf8", "posix"):
            continue
        if "utf8" in lowered and name not in ordered:
            ordered.append(name)
    ambient = os.environ.get("LC_ALL", "")
    for name in ordered:
        if name != ambient:
            return name
    return ordered[0] if ordered else None


def require_non_c_utf8_locale():
    """The locale the non-C pipeline test forces, failing closed without one.

    There is no skip path: a host without a non-C UTF-8 locale fails
    with the available list attached instead of silently dropping the
    regression guard.
    """
    name = non_c_utf8_locale()
    if name is not None:
        return name
    try:
        result = subprocess.run(["locale", "-a"], capture_output=True, text=True, timeout=30)
        available = result.stdout if result.returncode == 0 else "<locale -a failed>"
    except (OSError, subprocess.TimeoutExpired):
        available = "<locale -a unavailable>"
    raise AssertionError(
        "required non-C UTF-8 locale unavailable on this host; "
        f"locale -a: {available!r}")


def write_failing_tool_fake(fakebin, tool, fail_on):
    """A PATH-shadow `tool` that fails its Nth (1-based) invocation only.

    Earlier and later invocations pass through to the real tool, so one
    twin can fail exactly the first or exactly the second call of a tool
    the runner invokes twice. The real tool must exist; its absence is a
    loud test error, never a vacuous pass.
    """
    real = shutil.which(tool)
    if real is None:
        raise AssertionError(f"no real {tool} on PATH to pass through to")
    count = fakebin / f"{tool}-invocations"
    script = fakebin / tool
    script.write_text(
        "#!/bin/sh\n"
        f"count=$(cat {shlex.quote(str(count))} 2>/dev/null || echo 0)\n"
        "count=$((count + 1))\n"
        f"echo \"$count\" >{shlex.quote(str(count))}\n"
        f'if [ "$count" = "{fail_on}" ]; then\n'
        f'    echo "fake {tool}: injected failure on invocation $count" >&2\n'
        "    exit 127\n"
        "fi\n"
        f"exec {shlex.quote(real)} \"$@\"\n", encoding="utf-8")
    script.chmod(0o755)


def write_chown_handoff_fake(fakebin, sentinel, fail_path=None):
    """A PATH-shadow `chown` that records every call, failing one site.

    Every invocation appends its argv to `sentinel`. An invocation
    whose argv contains `fail_path` exits 127 after recording; all
    others exit 0. Nothing passes through to the real chown (which
    would fail as the unprivileged suite user), so each handoff
    negative twin fails exactly its own destination whatever earlier
    handoffs were inserted.
    """
    script = fakebin / "chown"
    lines = ["#!/bin/sh", f"printf '%s\\n' \"$@\" >>{shlex.quote(str(sentinel))}"]
    if fail_path is not None:
        lines.append("for arg in \"$@\"; do")
        lines.append(f"    if [ \"$arg\" = {shlex.quote(str(fail_path))} ]; then")
        lines.append(f"        echo \"fake chown: injected failure for {shlex.quote(str(fail_path))}\" >&2")
        lines.append("        exit 127")
        lines.append("    fi")
        lines.append("done")
    lines.append("exit 0")
    script.write_text("\n".join(lines) + "\n", encoding="utf-8")
    script.chmod(0o755)


def write_match_failing_tool_fake(fakebin, tool, pattern, stdout_text=None, rc=2):
    """A PATH-shadow `tool` that misbehaves when argv contains `pattern`.

    All other invocations pass through to the real tool, so one twin
    can fail exactly one shaped call however many other calls run. By
    default the fake exits 2 silently (the true tool-error shape); pass
    `stdout_text` and `rc` to emit malformed output with any status.
    """
    real = shutil.which(tool)
    if real is None:
        raise AssertionError(f"no real {tool} on PATH to pass through to")
    script = fakebin / tool
    emit = f'    printf "%s\\n" {shlex.quote(stdout_text)}\n' if stdout_text is not None else ""
    script.write_text(
        "#!/bin/sh\n"
        f'case "$*" in *{shlex.quote(pattern)}*)\n'
        f'    echo "fake {tool}: injected failure matching {shlex.quote(pattern)}" >&2\n'
        "    [ -t 0 ] || cat >/dev/null\n"
        f"{emit}"
        f"    exit {rc};;\n"
        "esac\n"
        f"exec {shlex.quote(real)} \"$@\"\n", encoding="utf-8")
    script.chmod(0o755)


def install_match_fakes(fakebin, match_fake_tools):
    """Install match fakes; each value is a pattern or (pattern, stdout, rc)."""
    for tool, spec in dict(match_fake_tools or {}).items():
        if isinstance(spec, str):
            write_match_failing_tool_fake(fakebin, tool, spec)
        else:
            pattern, stdout_text, rc = spec
            write_match_failing_tool_fake(fakebin, tool, pattern, stdout_text, rc)


def write_pass_then_noop_sort_fake(fakebin, pass_count):
    """A PATH-shadow `sort` that passes the first calls through, then
    exits 0 without writing anything (a lying zero-status tool). The
    runner must refuse the resulting stale store, never verify it."""
    real = shutil.which("sort")
    if real is None:
        raise AssertionError("no real sort on PATH to pass through to")
    counter = fakebin / "sort-invocations"
    script = fakebin / "sort"
    script.write_text(
        "#!/bin/sh\n"
        f'count=$(cat "{counter}" 2>/dev/null || echo 0)\n'
        "count=$((count + 1))\n"
        f'echo "$count" >"{counter}"\n'
        f'if [ "$count" -le {pass_count} ]; then\n'
        f'    exec "{real}" "$@"\n'
        "fi\n"
        'echo "fake sort: stale store (no-op)" >&2\n'
        "exit 0\n",
        encoding="utf-8",
    )
    script.chmod(0o755)


def write_stale_replay_sort_fake(fakebin, pass_count):
    """A PATH-shadow `sort` that replays the first store afterwards.

    Passes the first `pass_count` invocations through (saving the
    first `-o` output), then exits 0 after copying that stale store
    over the current `-o` target: the artifact exists but names the
    wrong binaries. The judge must refuse the mismatch, never verify.
    """
    real = shutil.which("sort")
    if real is None:
        raise AssertionError("no real sort on PATH to pass through to")
    counter = fakebin / "sort-invocations"
    saved = fakebin / "sort-first-sorted"
    script = fakebin / "sort"
    script.write_text(
        "#!/bin/sh\n"
        f'count=$(cat "{counter}" 2>/dev/null || echo 0)\n'
        "count=$((count + 1))\n"
        f'echo "$count" >"{counter}"\n'
        'target=""; prev=""\n'
        'for arg in "$@"; do\n'
        '    if [ "$prev" = "-o" ]; then target=$arg; fi\n'
        '    prev=$arg\n'
        "done\n"
        f'if [ "$count" -le {pass_count} ]; then\n'
        f'    "{real}" "$@"\n'
        '    rc=$?\n'
        f'    [ -n "$target" ] && [ -f "$target" ] && [ ! -f "{saved}" ] && cp "$target" "{saved}"\n'
        "    exit $rc\n"
        "fi\n"
        'echo "fake sort: replaying stale store" >&2\n'
        f'[ -n "$target" ] && [ -f "{saved}" ] && cp "{saved}" "$target"\n'
        "exit 0\n",
        encoding="utf-8",
    )
    script.chmod(0o755)


def write_truncating_find_fake(fakebin):
    """A PATH-shadow `find` emitting one NUL record, then failing.

    Models a partial scan: the truncated output looks plausible, but
    the nonzero status proves it is incomplete. Callers must refuse on
    the status, never verify the partial output. The truncation is
    NUL-aware (one record of a -print0 stream), never a newline cut.
    """
    real = shutil.which("find")
    if real is None:
        raise AssertionError("no real find on PATH to pass through to")
    script = fakebin / "find"
    script.write_text(
        "#!/bin/sh\n"
        f'"{real}" "$@" 2>/dev/null | python3 -c '
        "'import sys; records = sys.stdin.buffer.read().split(b\"\\0\"); "
        'sys.stdout.buffer.write(records[0] + b"\\0" if records else b"")\'\n'
        'echo "fake find: truncated scan" >&2\n'
        "exit 1\n", encoding="utf-8")
    script.chmod(0o755)


def run_privileged_runner_with_fake_binary(temp, runner_source, selector, mode, extra_env=None,
                                           fake_tools=None, match_fake_tools=None,
                                           omit=(), ledger_rows=None,
                                           extra_files=None, binary_extra=(), binary_missing=(),
                                           list_fail_on=0, extra_args=(),
                                           outdir_name="runner-out"):
    root, script, fakebin = privileged_runner_mirror(
        temp, runner_source, omit=omit, ledger_rows=ledger_rows, extra_files=extra_files)
    libtest = temp / "libtest-fake"
    write_fake_privileged_libtest(libtest, runner_source, extra=binary_extra,
                                  missing=binary_missing,
                                  list_fail_on=list_fail_on)
    for tool, fail_on in dict(fake_tools or {}).items():
        write_failing_tool_fake(fakebin, tool, fail_on)
    install_match_fakes(fakebin, match_fake_tools)
    outdir = temp / outdir_name
    typed_output = temp / "typed-results.json"
    env = dict(os.environ)
    env.update({
        "PATH": str(fakebin) + os.pathsep + env.get("PATH", ""),
        "FAKE_LIBTEST_MODE": mode,
        "P11SCOPE_KNOWN_FAILING_RESULTS": str(typed_output),
        "P11SCOPE_KNOWN_FAILING_HOST": "github",
    })
    if extra_env:
        env.update(extra_env)
    selectors = [selector] if isinstance(selector, str) else list(selector)
    result = subprocess.run(
        ["bash", str(script), str(libtest), str(outdir), *extra_args,
         "--exact-selectors", *selectors],
        cwd=root, env=env, capture_output=True, text=True, timeout=60)
    verdicts = outdir / "known-failing-verdicts.tsv"
    selection = outdir / "known-failing-selection.txt"
    return {
        "run": result,
        "outdir": outdir,
        "typed_output": typed_output,
        "verdicts": verdicts.read_bytes() if verdicts.exists() else b"",
        "selection": selection.read_text(encoding="utf-8") if selection.exists() else "",
    }


_IGNORED_SPEC = importlib.util.spec_from_file_location(
    "ignored_tests_fakes", Path(__file__).with_name("test_ignored_tests.py"))
_IGNORED = importlib.util.module_from_spec(_IGNORED_SPEC)
_IGNORED_SPEC.loader.exec_module(_IGNORED)


def run_list_integration_with_fake_binaries(temp, runner_source, match_fake_tools=None,
                                             truncate_find=False, fake_tools=None,
                                             deps_extra=(), noop_sort_after=None,
                                             replay_sort_after=None):
    root = temp / "mirror-root"
    script = root / "scripts/run-privileged-lib-tests.sh"
    script.parent.mkdir(parents=True, exist_ok=True)
    script.write_text(runner_source, encoding="utf-8")
    script.chmod(0o755)
    staged_verdict = root / "scripts/privileged_verdict.py"
    staged_verdict.write_bytes((ROOT / "scripts/privileged_verdict.py").read_bytes())
    staged_cell = root / "scripts/run_limited_cell.py"
    staged_cell.write_bytes((ROOT / "scripts/run_limited_cell.py").read_bytes())
    staged_inputs = root / "scripts/runner_inputs.py"
    staged_inputs.write_bytes((ROOT / "scripts/runner_inputs.py").read_bytes())
    fakebin = temp / "fakebin"
    fakebin.mkdir(exist_ok=True)
    install_match_fakes(fakebin, match_fake_tools)
    if truncate_find:
        write_truncating_find_fake(fakebin)
    if noop_sort_after is not None:
        write_pass_then_noop_sort_fake(fakebin, noop_sort_after)
    if replay_sort_after is not None:
        write_stale_replay_sort_fake(fakebin, replay_sort_after)
    for tool, fail_on in dict(fake_tools or {}).items():
        write_failing_tool_fake(fakebin, tool, fail_on)
    deps = temp / "deps"
    deps.mkdir(exist_ok=True)
    by_stem = {}
    for entry in shell_array(runner_source, "INTEGRATION_TESTS"):
        file, _, path = entry.partition(":")
        by_stem.setdefault(Path(file).stem, []).append(path)
    for stem, paths in by_stem.items():
        _IGNORED.write_fake_integration_binary(deps, stem, paths)
    for filename, payload in deps_extra:
        path = deps / filename
        if isinstance(payload, str):
            path.write_text(payload, encoding="utf-8")
            path.chmod(0o755)
        else:
            _IGNORED.write_fake_binary(path, payload)
    env = dict(os.environ)
    env["PATH"] = str(fakebin) + os.pathsep + env.get("PATH", "")
    result = subprocess.run(["bash", str(script), "--list-integration", str(deps)],
                            cwd=root, env=env, capture_output=True, text=True, timeout=120)
    return {"run": result, "entries": shell_array(runner_source, "INTEGRATION_TESTS")}


def run_list_with_fake_binary(temp, runner_source, fake_tools=None,
                              match_fake_tools=None, list_args=(),
                              binary_extra=(), binary_missing=(),
                              list_fail_on=0, extra_env=None):
    root, script, fakebin = privileged_runner_mirror(temp, runner_source)
    libtest = temp / "libtest-fake"
    write_fake_privileged_libtest(libtest, runner_source, extra=binary_extra,
                                  missing=binary_missing,
                                  list_fail_on=list_fail_on)
    for tool, fail_on in dict(fake_tools or {}).items():
        write_failing_tool_fake(fakebin, tool, fail_on)
    install_match_fakes(fakebin, match_fake_tools)
    env = dict(os.environ)
    env["PATH"] = str(fakebin) + os.pathsep + env.get("PATH", "")
    if extra_env:
        env.update(extra_env)
    result = subprocess.run(["bash", str(script), "--list", *list_args, str(libtest)],
                            cwd=root, env=env, capture_output=True, text=True, timeout=60)
    return {"run": result}


def matrix_substitute(value, matrix):
    def replace(match):
        key = match.group(1)
        if key not in matrix:
            raise AssertionError(f"workflow matrix has no key {key}")
        return str(matrix[key])
    resolved = re.sub(r"\$\{\{\s*matrix\.([A-Za-z0-9_]+)\s*\}\}", replace, value)
    if "${{" in resolved:
        raise AssertionError(f"unresolved workflow expression in {value!r}")
    return resolved


def expanded_option_sequence(invocation, matrix, conditional_nonqualifying,
                             conditional_expected=()):
    expanded = []
    for name, value in invocation.get("option_sequence", []):
        if name == "array-expansion":
            if value == "allow_extra":
                expanded.extend(("--allow-nonqualifying", cell) for cell in conditional_nonqualifying)
            elif value == "expected_extra":
                expanded.extend(("--expected-failure", cell) for cell in conditional_expected)
            else:
                raise AssertionError(f"unmodelled shell array expansion {value}")
        else:
            expanded.append((name, matrix_substitute(value, matrix)))
    return expanded


def run_real_cell_invocation(invocation, matrix, temp, host, conditional_nonqualifying=(),
                             conditional_expected=()):
    rows_path = temp / "results.jsonl"
    typed_output = temp / "known-failing-results.json"
    options = expanded_option_sequence(invocation, matrix, conditional_nonqualifying,
                                       conditional_expected)
    selected = []
    declarations = {}
    dynamic_file = temp / "dynamic-selection.txt"
    dynamic_cells = []
    if any(name == "--require-file" for name, _value in options):
        dynamic_cells = [] if host == "github" else [
            "doctor-minimal-p2", "profile-pid-p2",
            "missing-cap-cap_bpf-p2", "missing-cap-cap_perfmon-p2",
            "missing-cap-cap_checkpoint_restore-p2", "missing-cap-cap_dac_read_search-p2",
            "missing-cap-cap_sys_ptrace-p2"]
        dynamic_file.write_text("".join(cell + "\n" for cell in dynamic_cells), encoding="utf-8")
    for name, value in options:
        if name == "--intermittent-failure":
            # The checker selects the bare cell (CELL=LANE is
            # mandatory there); synthesize rows under the same name.
            value = value.partition("=")[0]
        if name in ("--require", "--expected-failure", "--intermittent-failure", "--allow-nonqualifying"):
            # Intermittent declarations name the owning lane (CELL=LANE);
            # the synthetic row carries the bare cell, like the real gate.
            cell = value.partition("=")[0] if name == "--intermittent-failure" else value
            if cell not in selected:
                selected.append(cell)
            if name != "--require":
                declarations[cell] = name
        elif name == "--require-file":
            for cell in dynamic_cells:
                if cell not in selected:
                    selected.append(cell)
        elif name == "--known-failing-results":
            value = str(typed_output)
        elif name == "--known-failing-host":
            value = host
    rows = []
    for cell in selected:
        declaration = declarations.get(cell)
        if declaration == "--allow-nonqualifying":
            rows.append({"cell": cell, "pass": False, "qualification": "nonqualifying", "detail": "synthetic smoke"})
        elif declaration in ("--expected-failure", "--intermittent-failure"):
            qualification = "expected-failure" if declaration == "--expected-failure" else "qualified"
            rows.append({"cell": cell, "pass": declaration == "--intermittent-failure",
                         "qualification": qualification, "detail": "synthetic declared outcome"})
        else:
            rows.append({"cell": cell, "pass": True, "qualification": "qualified", "detail": "synthetic pass"})
    # A conditionally declared known failure carries its ledger row's typed
    # record, bound to the synthetic run like the real cell's sidecar.
    ledger = json.loads((ROOT / "tests" / "known-failing.json").read_text(encoding="utf-8"))
    for row in rows:
        if row["cell"] not in conditional_expected:
            continue
        signature, = [entry["signature"] for entry in ledger["rows"]
                      if entry["cell"] == row["cell"]]
        row["run_id"] = "synthetic-run"
        (temp / f"{row['cell']}.typed-failure.json").write_text(json.dumps(
            {"cell": row["cell"], "run_id": row["run_id"], "signature": signature}),
            encoding="utf-8")
    rows_path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    args = [sys.executable, "-I", str(CELL_CHECKER), str(rows_path)]
    for name, value in options:
        if name == "--known-failing-results":
            value = str(typed_output)
        elif name == "--known-failing-host":
            value = host
        elif name == "--require-file":
            value = str(dynamic_file)
        args.extend((name, value))
    result = subprocess.run(args, capture_output=True, text=True, timeout=45)
    document = json.loads(typed_output.read_text(encoding="utf-8")) if typed_output.exists() else None
    return result, document, selected


def provider_matrix_entries(document, job):
    matrix = document["jobs"][job]["strategy"]["matrix"]
    entries = matrix.get("include")
    if not isinstance(entries, list) or not entries:
        raise AssertionError(f"{job} has no matrix include entries")
    return entries


def job_body(yml, name):
    """The YAML text of one top-level job (jobs are 2-space keys)."""
    bounds = [match.start() for match in
              re.finditer(r"^  \S[^:\n]*:", yml, re.M)]
    start = yml.index(f"  {name}:")
    following = [bound for bound in bounds if bound > start]
    end = min(following) if following else len(yml)
    return yml[start:end]


def public_cli_step():
    """The public-CLI part of the one job per kernel, up to its upload."""
    text = KERNELS_YML.read_text(encoding="utf-8")
    start = text.index("\n  kernel:\n") + 1
    return text[start:text.index("      - name: Upload the CLI results\n", start)]


class CampaignDataTests(unittest.TestCase):
    """Pins that several files share: the workflows' own rules are in
    tests/python/test_ci_reuse.py."""

    def test_public_cli_closed_sets_stay_in_step(self):
        # The campaign script's summary(), the release-matrix PUBLIC
        # map and the kernel job's two closed sets (uniform checker
        # flags + inline need set) must name the same cells: a cell
        # dropped from any one of them would self-skip on some leg.
        # The host-leg and uniform checker invocations must also
        # require the same set (the exact drift that once left the
        # provider-info cell host-only).
        import ast

        script = (ROOT / "scripts" / "qualify-public-cli.sh").read_text(
            encoding="utf-8"
        )
        match = re.search(r"^summary doctor .+$", script, re.M)
        self.assertIsNotNone(match, "qualify script has no summary line")
        summary = set(match.group(0).split()[1:])
        self.assertTrue(summary, "summary names no cells")
        contract = ast.parse(
            (ROOT / "scripts" / "release-matrix-contract.py").read_text(
                encoding="utf-8"
            )
        )
        public = None
        for node in ast.walk(contract):
            if (
                isinstance(node, ast.Assign)
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and node.targets[0].id == "PUBLIC"
            ):
                public = ast.literal_eval(node.value)
        self.assertIsInstance(public, dict, "PUBLIC map is not a literal dict")
        body = public_cli_step()
        need = set(
            re.findall(
                r"need = \{(.*?)\}", body, re.S
            )[0].replace('"', "").replace(",", " ").split()
        )
        # The inline need set is exactly the campaign summary: any
        # drift in either direction fails loudly here, not as a
        # silent self-skip on a guest leg.
        self.assertEqual(summary, need, "summary/need drift")
        host = re.search(
            r"run-cell-script\.sh public-cli-host .*?>(?:\"\$RUNNER_TEMP/qual\.log\")",
            body,
            re.S,
        )
        self.assertIsNotNone(host, "host leg has no checker invocation")
        host_requires = set(re.findall(r"--require (\S+)", host.group(0)))
        start = body.index('check-cell-results.py "$out/cells/results.jsonl"')
        uniform_lines = []
        for line in body[start:].splitlines()[1:]:
            uniform_lines.append(line)
            if not line.rstrip().endswith("\\"):
                break
        self.assertTrue(uniform_lines, "uniform checker invocation missing")
        uniform_requires = set(
            re.findall(r"--require (\S+)", "\n".join(uniform_lines))
        )
        self.assertTrue(uniform_requires, "uniform checker requires nothing")
        self.assertEqual(
            host_requires, uniform_requires, "host/uniform require drift"
        )
        self.assertTrue(
            uniform_requires <= need, "uniform requires outside the closed set"
        )
        self.assertIn("inventory-provider-info-pid", uniform_requires)
        self.assertIn("inventory-provider-info-pid", need)
        self.assertEqual(
            public.get("inventory-provider-info-pid"), "provider-info-exact"
        )

    def test_floor_file_is_consistent_with_the_runner(self):
        campaign = json.loads(CAMPAIGN.read_text(encoding="utf-8"))
        self.assertEqual(campaign.get("schema"), "p11scope/privileged-campaign/v1")
        floor = campaign["default_floor"]
        cells = campaign["default_cells"]
        self.assertEqual(floor, len(cells))
        self.assertEqual(len(cells), len(set(cells)))
        # The floor names are the runner's DEFAULT_TESTS plus the default
        # build's alternative member, in runner order.
        runner = (ROOT / "scripts" / "run-privileged-lib-tests.sh").read_text(encoding="utf-8")
        def array(name):
            body = re.search(rf"{name}=\(\n(.*?)\n\)", runner, re.S).group(1)
            return [line.strip() for line in body.splitlines()
                    if line.strip() and not line.strip().startswith("#")]
        expected = array("DEFAULT_TESTS") + ["attach::tests::full_root_load_refusal_is_classified"]
        self.assertEqual(cells, expected,
                         "campaign floor drifted from the runner: edit "
                         "tests/privileged-campaign.json default_cells in runner order "
                         "and set default_floor to the cell count")

    def test_pkcs11_check_campaign_pins_match_the_cell_script(self):
        # The external suite pins live in privileged-campaign.json (not lib
        # tests) and the cell script must match
        # them: exact version, exact smoke marker, four cells and floor.
        campaign = json.loads(CAMPAIGN.read_text(encoding="utf-8"))
        check = campaign["pkcs11_check"]
        self.assertEqual(check["version"], "0.3.5")
        self.assertEqual(check["smoke_marker"], "smoke")
        self.assertEqual(check["cells"], [
            "pkcs11-check-identical-results",
            "pkcs11-check-observer-clean",
            "pkcs11-check-manifest-exact",
            "pkcs11-check-default-coverage",
            "pkcs11-check-counter-equality",
        ])
        self.assertEqual(check["default_coverage_floor"], 1.0)
        self.assertNotIn("default_coverage_expected_failure", check)
        script = (ROOT / "scripts" / "ci" / "pkcs11-check-cell.sh").read_text(encoding="utf-8")
        self.assertIn("--marker smoke", script)
        # DEFAULT crash isolation: the suite invocations never pass
        # --isolation (comments and state-file names may mention it).
        invocations = [line for line in script.splitlines()
                       if 'echo "test --module' in line]
        self.assertEqual(len(invocations), 2)
        for line in invocations:
            self.assertNotIn("--isolation", line)
        self.assertIn("FLOOR=1.0", script)
        helper = (ROOT / "scripts" / "ci" / "pkcs11_check_cell_compare.py").read_text(encoding="utf-8")
        self.assertIn('PINNED_VERSION = "0.3.5"', helper)

    def test_pkcs11_check_install_uses_hashed_requirements(self):
        # Every job installs through --require-hashes from the campaign-pinned
        # requirements file (never a bare version-only pip install), and every
        # requirement there is ==-pinned with sha256 hashes, including
        # pkcs11-check at the campaign version.
        campaign = json.loads(CAMPAIGN.read_text(encoding="utf-8"))
        requirements = campaign["pkcs11_check"]["requirements"]
        self.assertEqual(requirements,
                         "scripts/ci/pkcs11-check-requirements.txt")
        text = (ROOT / requirements).read_text(encoding="utf-8")
        stanzas = []
        current = ""
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if stripped.endswith("\\"):
                current += stripped[:-1] + " "
                continue
            current += stripped
            stanzas.append(current)
            current = ""
        self.assertEqual(current, "", "dangling backslash in the requirements")
        self.assertTrue(stanzas, "no requirements found")
        seen = {}
        for stanza in stanzas:
            match = re.match(r"([A-Za-z0-9_.-]+)==([^ \t]+)", stanza)
            self.assertIsNotNone(match, f"unpinned requirement: {stanza[:80]}")
            hashes = re.findall(r"--hash=sha256:[0-9a-f]{64}", stanza)
            self.assertTrue(hashes, f"unhashed requirement: {stanza[:80]}")
            seen[match.group(1).lower().replace("_", "-")] = match.group(2)
        self.assertEqual(seen.get("pkcs11-check"),
                         campaign["pkcs11_check"]["version"])
        installing = set()
        for path in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
            document = yaml.safe_load(path.read_text(encoding="utf-8"))
            for job_name, job in document["jobs"].items():
                for step in job.get("steps", []):
                    run = step.get("run", "").replace("\\\n", " ")
                    for line in run.splitlines():
                        if "pip" not in line or " install " not in line:
                            continue
                        if "pkcs11-check" not in line:
                            continue
                        installing.add((path.name, job_name))
                        self.assertIn("--require-hashes", line, f"{path.name}:{job_name}")
                        self.assertIn(f"-r {requirements}", line, f"{path.name}:{job_name}")
        # The smoke cells, both FULL jobs and the pinned providers.
        self.assertGreaterEqual(len(installing), 3, installing)


class RealTypedWorkflowInvocationTests(unittest.TestCase):
    def setUp(self):
        self.document = yaml.safe_load(FULL_YML.read_text(encoding="utf-8"))
        checker = load_checker_module()
        self.invocations, problems = checker.workflow_invocations(ROOT)
        self.assertEqual([], problems)

    def typed_invocations(self, job):
        return [invocation for invocation in self.invocations
                if invocation["job"] == job and invocation["known_results"]]

    def test_every_public_cli_typed_invocation_runs_through_the_real_checker(self):
        # The kernel job also holds the run-tree, module-only and witness cells.
        public = {"cell:scripts/qualify-public-cli.sh", "cell:scripts/ci/minimal-setcap.sh",
                  "cell:scripts/ci/nest-verify-keysize.sh"}
        invocations = [item for item in self.typed_invocations("kernel") if item["runner"] in public]
        self.assertGreaterEqual(len(invocations), 4)
        self.assertEqual(
            {"cell:scripts/qualify-public-cli.sh", "cell:scripts/ci/minimal-setcap.sh",
             "cell:scripts/ci/nest-verify-keysize.sh"},
            {invocation["runner"] for invocation in invocations})
        for invocation in invocations:
            for host in ("github", "vng"):
                with self.subTest(runner=invocation["runner"], kind=invocation["kind"], host=host):
                    with tempfile.TemporaryDirectory() as temporary:
                        result, document, selected = run_real_cell_invocation(
                            invocation, {}, Path(temporary), host)
                    self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
                    self.assertIsNotNone(document)
                    self.assertTrue(document["complete"])
                    self.assertEqual(host, document["host"])
                    self.assertEqual(selected, [item["test"] for item in document["selection"]])
                    self.assertEqual(len(selected), len(document["results"]))

    def provider_runs(self):
        """(job, provider, discover row, invocation, matrix, suite probed)."""
        runner = "cell:scripts/ci/provider-matrix-cell.sh"
        # One step per provider in the installed cells.
        steps = [item for item in self.typed_invocations("installed-cells") if item["runner"] == runner]
        self.assertEqual(3, len(steps))
        for invocation in steps:
            [name] = {value.removesuffix("-run-observed") for value in invocation["required"]
                      if value.endswith("-run-observed")}
            probed = ("array-expansion", "allow_extra") not in invocation["option_sequence"]
            self.assertEqual(name != "nss-softokn", probed, name)
            yield "installed-cells", name, invocation, {}, probed
        # One matrix job for the FULL suite.
        [invocation] = self.typed_invocations("pkcs11-check-providers-full")
        for matrix in provider_matrix_entries(self.document, "pkcs11-check-providers-full"):
            yield "pkcs11-check-providers-full", matrix["provider"], invocation, matrix, True

    def test_every_provider_matrix_typed_invocation_runs_through_the_real_checker(self):
        for job, provider, invocation, matrix, probed in self.provider_runs():
            conditional = [] if probed else [provider + "-identical-results"]
            coverage = provider + "-default-run-coverage"
            if job == "pkcs11-check-providers-full":
                coverage += "-full"
            with self.subTest(job=job, provider=provider):
                with tempfile.TemporaryDirectory() as temporary:
                    result, document, selected = run_real_cell_invocation(
                        invocation, matrix, Path(temporary), "github", conditional)
                self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
                self.assertIsNotNone(document)
                self.assertTrue(document["complete"])
                self.assertEqual(selected, [item["test"] for item in document["selection"]])
                states = {item["test"]: item["state"] for item in document["results"]}
                identical = provider + "-identical-results"
                self.assertEqual("passed" if probed else "not_applicable", states[identical])
                self.assertEqual("passed", states[coverage])


VERDICT_COMMANDS = (
    "grep", "comm", "wc", "awk", "sed", "tail", "head", "basename",
    "dirname", "date", "find", "sort", "uniq", "cut", "tr", "xargs",
)

# (anchor, rationale). Anchor lines may name a verdict-computing command;
# every other such line fails the scan until it is classified here.
VERDICT_COMMAND_ALLOWLIST = (
    ("echo \"SKIP ${SKIP_TESTS[$i]} :: ${SKIP_REASONS[$i]}\" | tee -a \"$results\"",
     "the pinned static skip print (static config, byte-pinned below)"),
)

# (anchor, rationale) for status/stderr suppressions. Every `|| true`,
# `2>/dev/null` and `set +e` line must match a row.
VERDICT_SUPPRESSION_ALLOWLIST = (
    ("set +e # allowlist: pinned skip-print PIPESTATUS order",
     "the pre-existing sweep pins this block byte-exact; the explicit "
     "PIPESTATUS check below is the guard, -e would preempt it"),
    ("set -e # allowlist: re-enable after pinned skip-print loop",
     "restores fail-closed construction immediately after"),
    ("\"$BTRFS_TEARDOWN_MNT\" 2>/dev/null; then", "teardown probe; "
     "rc branched into a warning, never a pass"),
    ("umount \"$probe_mnt\" 2>/dev/null || umount -l", "probe-mount "
     "cleanup fallback; the probe already decided, teardown only"),
)

# (anchor, rationale) for command substitutions that are not module
# relays. `$(mktemp)` and `$(cat "$mod_...")` need no row.
VERDICT_SUBST_ALLOWLIST = (
    ('REPO_ROOT=$(cd "$root_arg/.." && pwd)',
     "one-time repository root resolution (builtins only)"),
    ('bin=$(CDPATH=\'\' cd "$bin_dir" && pwd)/"$bin_base"',
     "one-time binary path resolution (builtins only)"),
    ('outdir=$(CDPATH=\'\' cd "$outdir" && pwd)',
     "one-time outdir path resolution (builtins only)"),
)

# Deleted shell probes and tool-output variables: none may appear
# anywhere (definition, call, assignment or test).
VERDICT_DELETED_NAMES = (
    "binary_ignored_list", "file_has_exact_line", "file_count_exact_lines",
    "parse_decimal", "refuse_empty", "private_image_proof_name",
)

VERDICT_DELETED_VARS = (
    "fail", "pass", "xfail", "xpass", "ledger_ok", "result_line",
    "verdict", "joint_verdict", "verdict_rc", "missing_bin", "missing_cur",
    "present_wide", "alt_present", "count_status", "search_rc",
    "probe_rc", "probe_list", "probe_detail", "comm_rc", "comm_err",
    "bin_list", "cur_list", "actual_count", "actual_raw", "nofile",
    "nofile_text", "uid_text", "uid", "branch_suffix", "sig_line",
    "typed_sidecar", "matrix_note", "seconds", "start", "end", "count",
    "proof_present", "is_alt",
)


def joined_logical_lines(source):
    """Physical lines joined at backslash continuations (start, text)."""
    logical = []
    current, start = "", None
    for lineno, line in enumerate(source.splitlines(), 1):
        text = line.rstrip("\n")
        if start is None:
            start = lineno
        if text.endswith("\\") and not text.endswith("\\\\"):
            current += text[:-1] + " "
        else:
            logical.append((start, current + text))
            current, start = "", None
    if current:
        logical.append((start, current))
    return logical


def module_call_shape_ok(code):
    """A module call relays its status and carries no shell logic."""
    bare = code.replace("||", "")
    return (code.rstrip().endswith("|| mod_rc=$?")
            and ";" not in code and "$(" not in code
            and "`" not in code and "|" not in bare)


def scan_shell_verdict_violations(source, check_stale=True):
    """Every shell verdict-computing site, one line per violation."""
    violations = []
    if check_stale:
        for anchor, _rationale in (VERDICT_COMMAND_ALLOWLIST
                                   + VERDICT_SUPPRESSION_ALLOWLIST
                                   + VERDICT_SUBST_ALLOWLIST):
            if anchor not in source:
                violations.append(f"stale allowlist row: {anchor!r}")
    for lineno, line in joined_logical_lines(source):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        code = line.split(" #", 1)[0]
        module_call = '"$VERDICT_MOD"' in code
        module_ok = module_call and module_call_shape_ok(code)
        if not module_ok and re.search(
                r"\b(" + "|".join(VERDICT_COMMANDS) + r")\b", code):
            if not code.strip().startswith("record_tool"):
                if not any(anchor in line
                           for anchor, _r in VERDICT_COMMAND_ALLOWLIST):
                    violations.append(f"{lineno}: verdict command: "
                                      f"{stripped[:100]}")
        if re.search(r"set \+e|\|\| true|2>/dev/null", line):
            if not any(anchor in line
                       for anchor, _r in VERDICT_SUPPRESSION_ALLOWLIST):
                violations.append(f"{lineno}: unclassified suppression: "
                                  f"{stripped[:100]}")
        for match in re.finditer(r"\$\((?!\()", code):
            tail = code[match.start():]
            if re.match(r"\$\(cat \"\$mod_[a-z_]+\"\)", tail):
                continue
            if re.match(r"\$\(mktemp( -d)?( \"[^\";]*\")?\)", tail):
                continue
            if not any(anchor in line
                       for anchor, _r in VERDICT_SUBST_ALLOWLIST):
                violations.append(f"{lineno}: unclassified substitution: "
                                  f"{stripped[:100]}")
                break
        if re.search(r"\bmapfile\b", code):
            violations.append(f"{lineno}: mapfile reads tool output: "
                              f"{stripped[:100]}")
        for name in VERDICT_DELETED_NAMES:
            if name in code:
                violations.append(f"{lineno}: deleted probe {name}: "
                                  f"{stripped[:100]}")
        for name in VERDICT_DELETED_VARS:
            if re.search(r"\$[{{'\"]?%s\b" % name, code):
                violations.append(f"{lineno}: tool-output variable "
                                  f"${name}: {stripped[:100]}")
        if re.search(r"(?<![-.])\brc\b", code) and not (
                "|| rc=$?" in code or 'exit "$rc"' in code
                or stripped.startswith("local ")):
            violations.append(f"{lineno}: tool status outside dispatch: "
                              f"{stripped[:100]}")
        if module_call and not module_ok:
            violations.append(f"{lineno}: module call without relay: "
                              f"{stripped[:100]}")
        for match in re.finditer(r"\bmod_rc=", code):
            tail = code[match.start():]
            if not (tail.startswith("mod_rc=0")
                    or "|| mod_rc=$?" in code):
                violations.append(f"{lineno}: mod_rc outside relay idiom: "
                                  f"{stripped[:100]}")
                break
    return violations


#: Probes for the mirror row-identity kind switch: (name, row, expected
#: outcome). A return outcome is ("return", kind); a refusal is
#: ("raise", message). Every unknown identity shape must refuse, never
#: silently skip: skipping would mask fixture drift as green.
LEDGER_ROW_KIND_PROBES = (
    ("valid-external",
     {"runner": "host-matrix",
      "driver": {"name": "basic-matrix/cell2", "sha256": "s" * 64},
      "test": "cell2"},
     ("return", "external")),
    ("valid-repo",
     {"runner": "python-suite", "path": "tests/python/test_sample.py",
      "test": "Sample.test_x"},
     ("return", "repo")),
    ("host-with-path",
     {"runner": "host-matrix",
      "driver": {"name": "basic-matrix/cell2", "sha256": "s" * 64},
      "path": "tests/python/test_sample.py", "test": "cell2"},
     ("raise", "mirror refuses malformed host-matrix row: 'cell2'")),
    ("host-without-driver",
     {"runner": "host-matrix", "test": "cell2"},
     ("raise", "mirror refuses malformed host-matrix row: 'cell2'")),
    ("repo-with-both",
     {"runner": "python-suite", "path": "tests/python/test_sample.py",
      "driver": {"name": "basic-matrix/cell2", "sha256": "s" * 64},
      "test": "Sample.test_x"},
     ("raise", "mirror refuses row with unknown identity kind: 'Sample.test_x'")),
    ("repo-with-neither",
     {"runner": "python-suite", "test": "Sample.test_x"},
     ("raise", "mirror refuses row with unknown identity kind: 'Sample.test_x'")),
)

#: Mutations over the mirror kind switch. Each must flip at least one
#: probe outcome; a mutant that leaves all six probes unchanged is a
#: surviving mutant and fails the sweep.
MIRROR_KIND_MUTATIONS = {
    "runner-switch-false": ('    if row.get("runner") == "host-matrix":',
                            '    if False:'),
    "runner-switch-true": ('    if row.get("runner") == "host-matrix":',
                           '    if True:'),
    "host-guard-off": ("        if has_path or not has_driver:",
                       "        if False:"),
    "repo-guard-off": ("    if has_driver or not has_path:",
                      "    if False:"),
    "external-label": ('        return "external"', '        return "repo"'),
    "repo-label": ('    return "repo"', '    return "external"'),
}


def probe_kind_outcome(kind_func, row):
    """Run one kind probe: ("return", kind) or ("raise", message)."""
    try:
        return ("return", kind_func(row))
    except AssertionError as exc:
        return ("raise", str(exc))


def ledger_row_kind_source():
    """The exact `ledger_row_kind` source under test (this file)."""
    text = Path(__file__).read_text(encoding="utf-8")
    start = text.index("def ledger_row_kind(row):")
    end = text.index("\n\n\ndef ", start)
    return text[start:end] + "\n"


class LedgerRowKindTests(unittest.TestCase):
    def test_valid_external_row_is_external(self):
        row = {"runner": "host-matrix",
               "driver": {"name": "basic-matrix/cell2", "sha256": "s" * 64},
               "test": "cell2"}
        self.assertEqual(ledger_row_kind(row), "external")

    def test_valid_repo_row_is_repo(self):
        row = {"runner": "python-suite", "path": "tests/python/test_sample.py",
               "test": "Sample.test_x"}
        self.assertEqual(ledger_row_kind(row), "repo")

    def test_host_matrix_row_with_path_is_refused(self):
        row = {"runner": "host-matrix",
               "driver": {"name": "basic-matrix/cell2", "sha256": "s" * 64},
               "path": "tests/python/test_sample.py", "test": "cell2"}
        with self.assertRaisesRegex(AssertionError, "malformed host-matrix row"):
            ledger_row_kind(row)

    def test_host_matrix_row_without_driver_is_refused(self):
        with self.assertRaisesRegex(AssertionError, "malformed host-matrix row"):
            ledger_row_kind({"runner": "host-matrix", "test": "cell2"})

    def test_repo_row_with_both_identities_is_refused(self):
        row = {"runner": "python-suite", "path": "tests/python/test_sample.py",
               "driver": {"name": "basic-matrix/cell2", "sha256": "s" * 64},
               "test": "Sample.test_x"}
        with self.assertRaisesRegex(AssertionError, "unknown identity kind"):
            ledger_row_kind(row)

    def test_repo_row_with_neither_identity_is_refused(self):
        with self.assertRaisesRegex(AssertionError, "unknown identity kind"):
            ledger_row_kind({"runner": "python-suite", "test": "Sample.test_x"})

    def test_kind_switch_mutation_sweep(self):
        source = ledger_row_kind_source()
        namespace = {}
        exec(compile(source, "ledger_row_kind.py", "exec"), namespace)
        reference = namespace["ledger_row_kind"]
        expected = {name: probe_kind_outcome(reference, row)
                    for name, row, _want in LEDGER_ROW_KIND_PROBES}
        for _name, _row, want in LEDGER_ROW_KIND_PROBES:
            self.assertEqual(expected[_name], want, _name)
        killed = 0
        survivors = []
        for name, (old, new) in MIRROR_KIND_MUTATIONS.items():
            self.assertIn(old, source, name)
            self.assertEqual(source.count(old), 1, name)
            mutated_source = source.replace(old, new, 1)
            namespace = {}
            exec(compile(mutated_source, f"ledger_row_kind_{name}.py", "exec"),
                 namespace)
            mutant = namespace["ledger_row_kind"]
            flips = [probe for probe, row, _want in LEDGER_ROW_KIND_PROBES
                     if probe_kind_outcome(mutant, row) != expected[probe]]
            if flips:
                killed += 1
            else:
                survivors.append(name)
        self.assertEqual(survivors, [],
                         f"surviving mirror mutants: {survivors}")
        print(f"mirror kind-switch mutations: {killed}/{len(MIRROR_KIND_MUTATIONS)} killed")


class PrivilegedLibTypedRunnerBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.source = PRIVILEGED_RUNNER.read_text(encoding="utf-8")
        self.yml = LIB_YML.read_text(encoding="utf-8")

    def test_record_typed_verdict_emits_one_row_with_the_optional_sidecar_field(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            sidecar = temp / "typed-failure.json"
            result, payload = run_record_typed_verdict(
                self.source, temp, "inventory::privileged_tests::example", "FAIL", sidecar)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                ("inventory::privileged_tests::example\tFAIL\t" + str(sidecar) + "\n").encode(),
                payload)
            result, payload = run_record_typed_verdict(
                self.source, temp, "inventory::privileged_tests::example", "PASS")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(b"inventory::privileged_tests::example\tPASS\n", payload)
            for arguments in (("only-name",),
                              ("name", "FAIL", "sidecar", "fourth")):
                with self.subTest(arguments=arguments):
                    result, _payload = run_record_typed_verdict(self.source, temp, *arguments)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("at most one sidecar", result.stderr)

    def test_record_typed_verdict_refuses_an_unwritable_verdicts_file(self):
        function = shell_function(self.source, "record_typed_verdict")
        with tempfile.TemporaryDirectory() as temporary:
            verdicts = Path(temporary) / "verdicts.tsv"
            verdicts.mkdir()
            harness = (
                "set -u\nPROG=run-privileged-lib-tests.sh\n"
                f"TYPED_VERDICTS={shlex.quote(str(verdicts))}\n"
                + function
                + '\nrecord_typed_verdict "cell::a" FAIL\n'
            )
            result = subprocess.run(
                ["bash", "-c", harness], capture_output=True, text=True, timeout=30
            )
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("cannot append typed verdict", result.stderr)

    def test_static_skip_print_failure_fails_loudly(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            results = temp / "results.txt"
            ok = run_static_skip_print(self.source, temp, results)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertIn("SKIP static-cell-a", results.read_text(encoding="utf-8"))
            self.assertEqual(b"static-cell-a\tSKIP\n", (temp / "verdicts.tsv").read_bytes())
            blocked = temp / "blocked"
            blocked.mkdir()
            failed = run_static_skip_print(self.source, temp, blocked)
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn("static skip print failed", failed.stderr)

    def test_selector_validation_block_extracts_the_loop(self):
        block = selector_validation_block(self.source)
        self.assertTrue(block.strip(), "extracted block is empty")
        self.assertTrue(
            block.startswith("    for arg in ${SELECTORS[@]+"),
            "extractor lost the loop header",
        )
        self.assertIn("selector matches no curated test", block)
        self.assertTrue(block.rstrip().endswith("done"), block[-60:])

    def test_static_skip_print_block_extracts_the_loop(self):
        block = static_skip_print_block(self.source)
        self.assertTrue(
            block.startswith("    for i in ${selected_skipped[@]+"),
            "extractor lost the loop header",
        )
        self.assertIn('echo "SKIP ${SKIP_TESTS[$i]}', block)
        self.assertIn("PIPESTATUS", block)
        self.assertEqual(1, block.count("\n    done"), block[-120:])
        self.assertNotIn("selected_runnable", block)
        self.assertTrue(block.rstrip().endswith("done"), block[-60:])

    def test_selector_block_extraction_refuses_a_missing_marker(self):
        broken = self.source.replace(
            "\n" + SELECTOR_BLOCK_END_ANCHOR, "\n    # marker removed", 1
        )
        self.assertNotEqual(broken, self.source)
        with self.assertRaises(AssertionError):
            selector_validation_block(broken)

    def test_selected_runs_empty_unconditionally_and_matches_otherwise(self):
        matcher = shell_function(self.source, "selector_matches")
        selected = shell_function(self.source, "selected")
        harness = (
            "set -u\n"
            + matcher
            + "\n"
            + selected
            + "\nprobe() { selected \"$1\"; echo \"rc=$?\"; }\n"
            "SELECTORS=()\nEXACT_SELECTORS=0\n"
            'probe "anything-at-all"\n'
            'SELECTORS=("anchor_maps")\nEXACT_SELECTORS=0\n'
            'probe "attach::identity_iter::tests::anchor_maps_validate_real_handles"\n'
            'probe "unrelated::cell"\n'
            "EXACT_SELECTORS=1\n"
            'probe "attach::identity_iter::tests::anchor_maps_validate_real_handles"\n'
        )
        result = subprocess.run(
            ["bash", "-c", harness], capture_output=True, text=True, timeout=30
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            ["rc=0", "rc=0", "rc=1", "rc=1"], result.stdout.strip().splitlines()
        )

    def test_typed_known_tests_are_curated_selector_vocabulary(self):
        accepted = run_selector_validation(self.source, "typed-known-a")
        self.assertEqual(accepted.returncode, 0, accepted.stderr)
        unknown = run_selector_validation(self.source, "unknown-selector")
        self.assertNotEqual(unknown.returncode, 0)
        self.assertIn("selector matches no curated test", unknown.stderr)

    def test_real_runner_pipeline_preserves_the_sidecar_to_the_tsv_converter(self):
        selector = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, selector, "fail-typed")
            expected_tsv = selector.encode() + b"\tFAIL\t" + str(
                outcome["outdir"] / "evidence/0-anchor_maps_validate_real_handles/typed-failure.json").encode() + b"\n"
            self.assertEqual(expected_tsv, outcome["verdicts"])
            self.assertIn("check-known-failing: failing test not listed",
                          outcome["run"].stderr)
            self.assertTrue(outcome["typed_output"].is_file(),
                            outcome["run"].stdout + outcome["run"].stderr)
            document = json.loads(outcome["typed_output"].read_text(encoding="utf-8"))
            self.assertEqual(document["results"][0]["signature"], {"cell": "X", "branch": "exact_branch"})
            self.assertNotIn("selector matches no curated test", outcome["run"].stderr)
    def test_real_runner_pipeline_positive_passes_the_checker(self):
        selector = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, selector, "pass")
            self.assertEqual(outcome["run"].returncode, 0,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn("check-known-failing: results ok", outcome["run"].stdout)
            document = json.loads(outcome["typed_output"].read_text(encoding="utf-8"))
            self.assertEqual(document["results"][0]["state"], "passed")
            self.assertIsNone(document["results"][0]["signature"])
    def test_real_runner_pipeline_passes_the_checker_under_a_non_c_locale(self):
        locale_name = require_non_c_utf8_locale()
        selector = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, selector, "pass",
                extra_env={"LC_ALL": locale_name})
            self.assertEqual(outcome["run"].returncode, 0,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertNotIn("not in sorted order", outcome["run"].stderr)
            log = (outcome["outdir"] / "logs"
                   / (selector.rsplit("::", 1)[-1] + ".log")).read_text(encoding="utf-8")
            self.assertIn(f"P11SCOPE_TEST_LOCALE_RECEIPT={locale_name}", log)
            document = json.loads(outcome["typed_output"].read_text(encoding="utf-8"))
            self.assertEqual(document["results"][0]["state"], "passed")
            self.assertIsNone(document["results"][0]["signature"])
    def test_list_mode_verifies_identically_under_a_hostile_locale(self):
        # Curation comparison is locale-free by construction (byte-order
        # sets, no collation). Prove the locale is hostile first: two
        # curated names whose C order inverts under it. Then --list must
        # verify byte-identically under both.
        locale_name = require_non_c_utf8_locale()
        names = []
        for array in ("DEFAULT_TESTS", "ALTERNATIVE_TESTS", "LONG_TESTS",
                      "BTRFS_TESTS", "OVERLAY_TESTS",
                      "EXPECTED_FAILURE_TESTS", "KNOWN_FAILING_TYPED_TESTS",
                      "SKIP_TESTS"):
            names.extend(shell_array(self.source, array))
        self.assertTrue(names)
        payload = "\n".join(names) + "\n"
        c_order = subprocess.run(
            ["sort"], input=payload, capture_output=True, text=True,
            timeout=30, env={**os.environ, "LC_ALL": "C"}).stdout.splitlines()
        hostile_order = subprocess.run(
            ["sort"], input=payload, capture_output=True, text=True,
            timeout=30,
            env={**os.environ, "LC_ALL": locale_name}).stdout.splitlines()
        self.assertNotEqual(
            c_order, hostile_order,
            f"{locale_name} collates C-like; cannot prove hostility")
        with tempfile.TemporaryDirectory() as temporary:
            hostile = run_list_with_fake_binary(
                Path(temporary), self.source,
                extra_env={"LC_ALL": locale_name})
            self.assertEqual(hostile["run"].returncode, 0,
                             hostile["run"].stdout + hostile["run"].stderr)
            self.assertIn("verify: curation matches",
                          hostile["run"].stdout)
        with tempfile.TemporaryDirectory() as temporary:
            plain = run_list_with_fake_binary(
                Path(temporary), self.source, extra_env={"LC_ALL": "C"})
            self.assertEqual(plain["run"].returncode, 0,
                             plain["run"].stdout + plain["run"].stderr)
        self.assertEqual(hostile["run"].stdout, plain["run"].stdout)
    def test_no_shell_line_computes_a_verdict(self):
        # Every verdict comes from scripts/privileged_verdict.py judging
        # recorded tool outputs. Bash records (record_tool), relays module
        # outputs, and branches only on static config and module decisions:
        # (1) no verdict-computing command outside record lines; (2) no
        # status/stderr suppression outside the pinned rows; (3) no
        # command substitution except $(cat "$mod_...") and $(( ));
        # (4) no mapfile; (5) no deleted probe function or tool-output
        # variable anywhere; (6) every module call relays its status.
        # A new site fails here until it is classified in a table.
        violations = scan_shell_verdict_violations(self.source)
        shown = "\n".join(violations[:12])
        if len(violations) > 12:
            shown += f"\n... and {len(violations) - 12} more"
        self.assertEqual([], violations, f"shell verdict sites:\n{shown}")
        text = self.source
        self.assertEqual(1, text.count("LC_ALL=C sort -z"),
                         "discovery sort lost its C locale pin")
        sort_line = next(line for _lineno, line in
                         joined_logical_lines(text)
                         if "LC_ALL=C sort -z" in line)
        self.assertTrue(sort_line.strip().startswith("record_tool"),
                        "C-locale sort outside a record line")
        self.assertIsNone(
            re.search(r"(?m)^\s*wide=1\b", text),
            "wide mode reconnected: re-classify check_wide_curation")

    def test_shell_verdict_scan_flags_planted_violations(self):
        # Negative control for the scan above: planted verdict-shaped
        # lines must be reported, so a broken-always-pass scan fails.
        snippet = "\n".join((
            "count=$(grep -c needle \"$log\" || true)",
            "[ \"$ledger_ok\" -eq 1 ] || exit 1",
            "mapfile -t names <\"$file\"",
            "file_count_exact_lines \"$a\" \"$b\"",
            "python3 -I \"$VERDICT_MOD\" judge-cell --log x",
            "stem=$(basename \"$file\" .rs)",
        ))
        violations = scan_shell_verdict_violations(snippet, check_stale=False)
        self.assertEqual(9, len(violations),
                         f"expected every planted line flagged:\n{violations}")
        for token in ("grep", "ledger_ok", "mapfile", "file_count",
                      "VERDICT_MOD", "basename"):
            self.assertTrue(any(token in found for found in violations),
                            f"planted {token} not flagged")
    def test_curated_print_helper_emits_nothing_for_empty_arrays(self):
        function = shell_function(self.source, "print_array_or_nothing")
        harness = ("set -u\n" + function + "\nempty=()\n"
                   "print_array_or_nothing empty\n"
                   "filled=(alpha beta)\n"
                   "print_array_or_nothing filled\n")
        result = subprocess.run(["bash", "-c", harness], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual("alpha\nbeta\n", result.stdout)

    def test_skip_alignment_check_returns_one_on_mismatch(self):
        pair = shell_function(self.source, "check_pair_alignment")
        skip = shell_function(self.source, "check_skip_alignment")
        harness = (
            "set -u\nPROG=test\n" + pair + "\n" + skip + "\n"
            "SKIP_TESTS=(a)\nSKIP_REASONS=(ra rb)\n"
            "EXPECTED_FAILURE_TESTS=()\nXFAIL_REASONS=()\n"
            "XFAIL_SIGNATURES=()\nXFAIL_OWNERS=()\n"
            "check_skip_alignment; echo \"rc=$?\"\n"
        )
        result = subprocess.run(
            ["bash", "-c", harness], capture_output=True, text=True, timeout=30
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("rc=1", result.stdout)
        self.assertIn("differ in length", result.stderr)
    def test_record_tool_refuses_an_unwritable_status(self):
        record = shell_function(self.source, "record_tool")
        merged = shell_function(self.source, "record_tool_merged")
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            cases = (
                ("record_tool", record, "out.log", "err.log", "status"),
                ("record_tool_merged", merged, "merged.log", None, "status"),
            )
            for name, function, log, err, status in cases:
                with self.subTest(function=name):
                    missing = shlex.quote(str(temp / name / "status"))
                    if err is None:
                        invoke = (
                            f"{name} {shlex.quote(str(temp / name) + '-ok.log')}"
                            f" {missing} true"
                        )
                    else:
                        invoke = (
                            f"{name} {shlex.quote(str(temp / name) + '-ok.out')}"
                            f" {shlex.quote(str(temp / name) + '-ok.err')}"
                            f" {missing} true"
                        )
                    harness = (
                        "set -u\nPROG=test\nPRIVILEGED_VERDICT_NONCE=nonce\n"
                        + function
                        + f"\n{invoke}\n"
                    )
                    result = subprocess.run(
                        ["bash", "-c", harness],
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn("cannot record a tool status", result.stderr)

    def test_read_mod_reason_refuses_a_missing_reason(self):
        function = shell_function(self.source, "read_mod_reason")
        with tempfile.TemporaryDirectory() as temporary:
            missing = shlex.quote(str(Path(temporary) / "reason"))
            harness = (
                "set -u\nPROG=test\n"
                f"mod_reason_file={missing}\n"
                + function
                + "\nread_mod_reason\n"
            )
            result = subprocess.run(
                ["bash", "-c", harness],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("cannot read verdict reason", result.stderr)

    def test_read_mod_reason_refuses_an_empty_reason(self):
        function = shell_function(self.source, "read_mod_reason")
        with tempfile.TemporaryDirectory() as temporary:
            reason = Path(temporary) / "reason"
            reason.write_bytes(b"")
            harness = (
                "set -u\nPROG=test\n"
                f"mod_reason_file={shlex.quote(str(reason))}\n"
                + function
                + "\nread_mod_reason\n"
            )
            result = subprocess.run(
                ["bash", "-c", harness],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("empty verdict reason", result.stderr)

    def test_record_tool_refuses_an_unstampable_record(self):
        record = shell_function(self.source, "record_tool")
        merged = shell_function(self.source, "record_tool_merged")
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            cases = (
                ("record_tool", record, True),
                ("record_tool_merged", merged, False),
            )
            for name, function, split in cases:
                with self.subTest(function=name):
                    workdir = temp / name
                    workdir.mkdir()
                    (workdir / "status.nonce").mkdir()
                    def quoted(leaf):
                        return shlex.quote(str(workdir / leaf))
                    if split:
                        invoke = (
                            f"{name} {quoted('out')} {quoted('err')}"
                            f" {quoted('status')} true"
                        )
                    else:
                        invoke = (
                            f"{name} {quoted('log')}"
                            f" {quoted('status')} true"
                        )
                    harness = (
                        "set -u\nPROG=test\nPRIVILEGED_VERDICT_NONCE=nonce\n"
                        + function
                        + f"\n{invoke}\n"
                    )
                    result = subprocess.run(
                        ["bash", "-c", harness],
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn("cannot stamp a tool record", result.stderr)

    def test_curation_serialization_refuses_an_unwritable_dir(self):
        printer = shell_function(self.source, "print_array_or_nothing")
        writer = shell_function(self.source, "write_verdict_arrays")
        arrays = "\n".join(
            f"{name}=()"
            for name in (
                "DEFAULT_TESTS",
                "ALTERNATIVE_TESTS",
                "LONG_TESTS",
                "BTRFS_TESTS",
                "OVERLAY_TESTS",
                "EXPECTED_FAILURE_TESTS",
                "KNOWN_FAILING_TYPED_TESTS",
                "SKIP_TESTS",
                "WIDE_ONLY_TESTS",
                "PRIVATE_IMAGE_PROOF_NAMES",
                "WIDE_DETAILED_2112_TESTS",
            )
        )
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            good = temp / "good"
            good.mkdir()
            harness = (
                "set -u\nPROG=test\n"
                + printer
                + "\n"
                + writer
                + "\n"
                + arrays
                + "\nprobe() { write_verdict_arrays \"$1\"; echo \"rc=$?\"; }\n"
                f"probe {shlex.quote(str(temp / 'missing'))}\n"
                f"probe {shlex.quote(str(good))}\n"
            )
            result = subprocess.run(
                ["bash", "-c", harness], capture_output=True, text=True, timeout=30
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                ["rc=1", "rc=0"], result.stdout.strip().splitlines()
            )
            self.assertTrue((good / "DEFAULT_TESTS.txt").is_file())

    def test_curation_serialization_refuses_each_unwritable_member(self):
        printer = shell_function(self.source, "print_array_or_nothing")
        writer = shell_function(self.source, "write_verdict_arrays")
        arrays = tuple(re.findall(r"print_array_or_nothing (\w+) >", writer))
        # Every array a judge reads is written, so none can drop out unseen.
        self.assertTrue(arrays)
        self.assertEqual(
            set(re.findall(r'"\$workdir/([A-Z0-9_]+)\.txt"', self.source)),
            set(arrays))
        array_defs = "\n".join(f"{name}=()" for name in arrays)
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            for index, name in enumerate(arrays):
                with self.subTest(member=name):
                    workdir = temp / f"case-{index}"
                    workdir.mkdir()
                    (workdir / f"{name}.txt").mkdir()
                    harness = (
                        "set -u\nPROG=test\n"
                        + printer
                        + "\n"
                        + writer
                        + "\n"
                        + array_defs
                        + "\nprobe() { write_verdict_arrays \"$1\"; echo \"rc=$?\"; }\n"
                        f"probe {shlex.quote(str(workdir))}\n"
                    )
                    result = subprocess.run(
                        ["bash", "-c", harness],
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("rc=1", result.stdout)
                    # A dropped chain would continue into later members;
                    # the last chain is covered only by the static pin
                    # (its failure already sets the function status).
                    for later in arrays[index + 1 :]:
                        self.assertFalse(
                            (workdir / f"{later}.txt").exists(),
                            f"continued past failed {name}",
                        )

    def test_curation_refuses_an_extra_binary_entry(self):
        selector = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, selector, "pass",
                binary_extra=("zz::uncurated_extra",))
            self.assertEqual(1, outcome["run"].returncode,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn("curation drift", outcome["run"].stderr)
            self.assertIn("zz::uncurated_extra", outcome["run"].stderr)
            self.assertNotIn("RUN ", outcome["run"].stdout)
    def test_curation_refuses_a_missing_curated_entry(self):
        selector = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, selector, "pass",
                binary_missing=(selector,))
            self.assertNotEqual(outcome["run"].returncode, 0)
            self.assertIn("curation drift", outcome["run"].stderr)
            self.assertIn(selector, outcome["run"].stderr)
            self.assertNotIn("RUN ", outcome["run"].stdout)
    def test_curation_refuses_a_failing_binary_listing(self):
        selector = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, selector, "pass",
                list_fail_on=1)
            self.assertNotEqual(outcome["run"].returncode, 0)
            self.assertIn("curation comparison refused", outcome["run"].stderr)
            self.assertIn("cannot list ignored tests", outcome["run"].stderr)
            self.assertIn("libtest-fake", outcome["run"].stderr)
            self.assertNotIn("RUN ", outcome["run"].stdout)
    def test_curation_refusal_dominates_a_simultaneous_drift(self):
        selector = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, selector, "pass",
                list_fail_on=1, binary_extra=("zz::uncurated_extra",))
            self.assertNotEqual(outcome["run"].returncode, 0)
            self.assertIn("curation comparison refused", outcome["run"].stderr)
            self.assertNotIn("curation drift", outcome["run"].stderr)
            self.assertNotIn("RUN ", outcome["run"].stdout)
    def test_curation_refuses_a_whitespace_only_curated_member(self):
        selector = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
        injected = self.source.replace("DEFAULT_TESTS=(\n", "DEFAULT_TESTS=(\n\"   \"\n", 1)
        self.assertNotEqual(injected, self.source)
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), injected, selector, "pass", binary_missing=('"   "',))
            self.assertNotEqual(outcome["run"].returncode, 0)
            self.assertIn("curation drift", outcome["run"].stderr)
            self.assertNotIn("RUN ", outcome["run"].stdout)
    def test_locale_requirement_fails_closed_without_a_non_c_locale(self):
        with tempfile.TemporaryDirectory() as temporary:
            fakebin = Path(temporary) / "fakebin"
            fakebin.mkdir()
            locale_fake = fakebin / "locale"
            locale_fake.write_text("#!/bin/sh\nprintf 'C\\nPOSIX\\n'\n", encoding="utf-8")
            locale_fake.chmod(0o755)
            real_path = os.environ.get("PATH", "")
            os.environ["PATH"] = str(fakebin) + os.pathsep + real_path
            try:
                self.assertIsNone(non_c_utf8_locale())
                with self.assertRaises(AssertionError) as raised:
                    require_non_c_utf8_locale()
                self.assertIn("locale -a", str(raised.exception))
            finally:
                os.environ["PATH"] = real_path
    def test_empty_ledger_without_registry_uses_the_pre_registry_window(self):
        # Characterization of the checker's documented pre-registry
        # window: with no rows, no registry AND no final v0.7.2 document,
        # the empty list is valid. Staging the release document closes
        # the window (see the missing-registry-with-empty-ledger twin).
        # An empty ledger pairs with declaration-free workflows and no
        # known-failing ignored cells: the real checkout's intermittent
        # declarations and ignored known-failing cells name rows this
        # fixture deliberately omits, so the mirror stages consistent
        # copies derived from the real files.
        stripped = {
            f".github/workflows/{path.name}": "".join(
                line for line in path.read_text(encoding="utf-8").splitlines(keepends=True)
                if "--intermittent-failure" not in line).encode()
            for path in (ROOT / ".github/workflows").glob("*.yml")}
        ignored = json.loads((ROOT / "tests/ignored-tests.json").read_text(
            encoding="utf-8"))
        ignored["sites"] = [site for site in ignored["sites"]
                            if site.get("cell") != "known-failing"]
        selector = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, selector, "pass",
                omit=("docs/known-limitations.md", "docs/releases/v0.7.2.md"),
                ledger_rows=[],
                extra_files={
                    **stripped,
                    "tests/ignored-tests.json":
                        (json.dumps(ignored, indent=2) + "\n").encode(),
                })
            self.assertEqual(outcome["run"].returncode, 0,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn("pre-registry empty-list window", outcome["run"].stdout)
    def test_list_refuses_a_failing_membership_probe(self):
        alts = shell_array(self.source, "ALTERNATIVE_TESTS")
        self.assertTrue(len(alts) >= 2)
        with tempfile.TemporaryDirectory() as temporary:
            healthy = run_list_with_fake_binary(Path(temporary), self.source)
            self.assertEqual(healthy["run"].returncode, 0, healthy["run"].stderr)
            self.assertIn(alts[0], healthy["run"].stdout)
            self.assertNotIn(alts[1], healthy["run"].stdout)
        # In --list mode the alternative probes run before the curation
        # footer, so the first listing call is the first membership probe.
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_list_with_fake_binary(
                Path(temporary), self.source, list_fail_on=1)
            self.assertNotEqual(outcome["run"].returncode, 0)
            self.assertIn("membership probe failed", outcome["run"].stderr)
            self.assertIn(alts[0], outcome["run"].stderr)
            self.assertNotIn("verify: curation matches", outcome["run"].stdout)
    def test_list_omits_a_proven_absent_alternative(self):
        alts = shell_array(self.source, "ALTERNATIVE_TESTS")
        self.assertTrue(len(alts) >= 2)
        with tempfile.TemporaryDirectory() as temporary:
            root, script, fakebin = privileged_runner_mirror(
                Path(temporary), self.source)
            libtest = Path(temporary) / "libtest-fake"
            write_fake_privileged_libtest(libtest, self.source, missing=(alts[1],))
            env = dict(os.environ)
            env["PATH"] = str(fakebin) + os.pathsep + env.get("PATH", "")
            result = subprocess.run(["bash", str(script), "--list", str(libtest)],
                                    cwd=root, env=env, capture_output=True,
                                    text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn(alts[0], result.stdout)
            self.assertNotIn(alts[1], result.stdout)
            self.assertIn("verify: curation matches", result.stdout)
    def test_run_refuses_a_failing_membership_probe(self):
        alts = shell_array(self.source, "ALTERNATIVE_TESTS")
        self.assertTrue(alts)
        anchor = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
        with tempfile.TemporaryDirectory() as temporary:
            healthy = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, [alts[0], anchor], "pass")
            self.assertEqual(healthy["run"].returncode, 0,
                             healthy["run"].stdout + healthy["run"].stderr)
            self.assertIn(alts[0], healthy["selection"])
            self.assertIn(anchor, healthy["selection"])
        # Curation lists first, so the second listing call is the
        # first membership probe; the surviving ordinary cell must not
        # mask the dropped alternative.
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, [alts[0], anchor], "pass",
                list_fail_on=2)
            self.assertNotEqual(outcome["run"].returncode, 0)
            self.assertIn("membership probe failed", outcome["run"].stderr)
            self.assertIn(alts[0], outcome["run"].stderr)
            self.assertNotIn("RUN ", outcome["run"].stdout)
    def test_run_refuses_a_both_present_alternative_pair(self):
        alts = shell_array(self.source, "ALTERNATIVE_TESTS")
        self.assertTrue(len(alts) >= 2)
        selector = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, selector, "pass",
                binary_extra=(alts[1],))
            self.assertNotEqual(outcome["run"].returncode, 0)
            self.assertIn("curation refused", outcome["run"].stderr)
            self.assertIn(f"{len(alts)} of {len(alts)} feature alternatives present",
                          outcome["run"].stderr)
            self.assertNotIn("RUN ", outcome["run"].stdout)
    def test_list_refuses_a_both_present_alternative_pair(self):
        alts = shell_array(self.source, "ALTERNATIVE_TESTS")
        self.assertTrue(len(alts) >= 2)
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_list_with_fake_binary(
                Path(temporary), self.source, binary_extra=(alts[1],))
            self.assertNotEqual(outcome["run"].returncode, 0)
            self.assertIn("curation refused", outcome["run"].stderr)
            self.assertIn(f"{len(alts)} of {len(alts)} feature alternatives present",
                          outcome["run"].stderr)
            self.assertNotIn("verify: curation matches", outcome["run"].stdout)
    def test_run_refuses_a_zero_present_alternative_pair(self):
        alts = shell_array(self.source, "ALTERNATIVE_TESTS")
        self.assertTrue(len(alts) >= 2)
        selector = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, selector, "pass",
                binary_missing=(alts[0],))
            self.assertNotEqual(outcome["run"].returncode, 0)
            self.assertIn("curation refused", outcome["run"].stderr)
            self.assertIn(f"0 of {len(alts)} feature alternatives present",
                          outcome["run"].stderr)
            self.assertNotIn("RUN ", outcome["run"].stdout)
    def test_list_integration_refuses_a_failing_count_probe(self):
        with tempfile.TemporaryDirectory() as temporary:
            healthy = run_list_integration_with_fake_binaries(
                Path(temporary), self.source)
            self.assertEqual(healthy["run"].returncode, 0,
                             healthy["run"].stdout + healthy["run"].stderr)
            self.assertIn("verify: integration curation selects exactly one test per entry",
                          healthy["run"].stdout)
            self.assertTrue(healthy["entries"])
        victim_entry = healthy["entries"][0]
        victim_stem = Path(victim_entry.partition(":")[0]).stem
        failing = ("#!/bin/sh\necho 'fake binary: no listing' >&2\n"
                   "exit 1\n")
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_list_integration_with_fake_binaries(
                Path(temporary), self.source,
                deps_extra=((f"{victim_stem}-0123456789abcdef", failing),))
            self.assertEqual(2, outcome["run"].returncode,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn("cannot list ignored tests in",
                          outcome["run"].stderr)
            self.assertIn(victim_entry, outcome["run"].stderr)
            self.assertNotIn("verify:", outcome["run"].stdout)
    def test_list_integration_refuses_a_failing_candidate_search(self):
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_list_integration_with_fake_binaries(
                Path(temporary), self.source)
            self.assertEqual(outcome["run"].returncode, 0,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn("verify: integration curation selects exactly one test per entry",
                          outcome["run"].stdout)
            entries = outcome["entries"]
        # A second candidate for one stem: the truncated single record
        # would hide the ambiguity if the status were ignored.
        victim_stem = Path(entries[0].partition(":")[0]).stem
        stem_paths = [entry.partition(":")[2] for entry in entries
                      if Path(entry.partition(":")[0]).stem == victim_stem]
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_list_integration_with_fake_binaries(
                Path(temporary), self.source, truncate_find=True,
                deps_extra=((f"{victim_stem}-fedcba9876543210",
                             stem_paths),))
            self.assertEqual(2, outcome["run"].returncode,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn("candidate discovery failed", outcome["run"].stderr)
            self.assertNotIn("verify:", outcome["run"].stdout)

    def test_list_integration_refuses_a_stale_sorted_store(self):
        with tempfile.TemporaryDirectory() as temporary:
            probe = run_list_integration_with_fake_binaries(
                Path(temporary), self.source)
            entries = probe["entries"]
            self.assertTrue(entries)
        first_stem = Path(entries[0].partition(":")[0]).stem
        leading = 0
        for entry in entries:
            if Path(entry.partition(":")[0]).stem != first_stem:
                break
            leading += 1
        self.assertTrue(leading > 0)
        # Overlap device: the first stem's binary lists every path, so a
        # stale store verifies the wrong binaries instead of merely
        # failing their counts.
        everything = sorted({entry.partition(":")[2] for entry in entries})
        overlap = "".join(f"echo '{path}: test'\n" for path in everything)
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_list_integration_with_fake_binaries(
                Path(temporary), self.source,
                replay_sort_after=leading,
                deps_extra=((f"{first_stem}-0123456789abcdef",
                             "#!/bin/sh\n" + overlap),))
            self.assertEqual(2, outcome["run"].returncode,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn("sorted store does not match discovery",
                          outcome["run"].stderr)
            self.assertNotIn("verify:", outcome["run"].stdout)

    def test_list_integration_refuses_a_silent_sort_with_no_store(self):
        # Per-entry isolation: when sort silently stops writing, the
        # later entry finds its own store missing (not a stale one).
        with tempfile.TemporaryDirectory() as temporary:
            probe = run_list_integration_with_fake_binaries(
                Path(temporary), self.source)
            entries = probe["entries"]
            self.assertTrue(entries)
        first_stem = Path(entries[0].partition(":")[0]).stem
        leading = 0
        for entry in entries:
            if Path(entry.partition(":")[0]).stem != first_stem:
                break
            leading += 1
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_list_integration_with_fake_binaries(
                Path(temporary), self.source,
                noop_sort_after=leading)
            self.assertEqual(2, outcome["run"].returncode,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn("cannot read sorted candidates",
                          outcome["run"].stderr)
            self.assertNotIn("verify:", outcome["run"].stdout)

    def test_truncating_find_fake_emits_one_nul_record(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            fakebin = temp / "fakebin"
            fakebin.mkdir()
            write_truncating_find_fake(fakebin)
            (temp / "aaa").touch()
            (temp / "bbb").touch()
            result = subprocess.run(
                [str(fakebin / "find"), str(temp), "-maxdepth", "1",
                 "-print0"],
                capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout.count(b"\0"), 1)
            self.assertTrue(result.stdout.endswith(b"\0"))
            self.assertIn(b"truncated scan", result.stderr)

    def test_run_refuses_a_failing_cell_clock(self):
        selector = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
        cases = (
            (1, "cannot read run timestamp"),
            (2, "cannot read cell clock"),
        )
        for fail_on, message in cases:
            with tempfile.TemporaryDirectory() as temporary:
                outcome = run_privileged_runner_with_fake_binary(
                    Path(temporary), self.source, selector, "pass",
                    fake_tools={"date": fail_on})
                self.assertEqual(2, outcome["run"].returncode,
                                 f"date:{fail_on}: " +
                                 outcome["run"].stdout + outcome["run"].stderr)
                self.assertIn(message, outcome["run"].stderr)
                self.assertNotIn("PASS ", outcome["run"].stdout)
                self.assertNotIn("SUMMARY ", outcome["run"].stdout)

    def test_run_refuses_a_selection_that_leaves_nothing_to_run(self):
        cases = (
            shell_array(self.source, "LONG_TESTS")[0],  # no --include-long
            shell_array(self.source, "SKIP_TESTS")[0],  # skipped by name
        )
        for selector in cases:
            with tempfile.TemporaryDirectory() as temporary:
                outcome = run_privileged_runner_with_fake_binary(
                    Path(temporary), self.source, selector, "pass",
                    # A local run: no known-failing ledger that could refuse.
                    extra_env={"P11SCOPE_KNOWN_FAILING_RESULTS": "",
                               "P11SCOPE_KNOWN_FAILING_HOST": ""})
                output = outcome["run"].stdout + outcome["run"].stderr
                self.assertEqual(1, outcome["run"].returncode, output)
                self.assertIn("nothing left to run", outcome["run"].stderr)
                self.assertNotIn("campaign passed", output)

    def test_run_skips_counter_cells_when_fixtures_exit_77(self):
        counters = shell_array(self.source, "COUNTER_FIXTURE_TESTS")
        self.assertTrue(counters)
        helper = b"#!/bin/sh\necho fake helper: no cc here\nexit 77\n"
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, counters[0], "pass",
                extra_files={"scripts/ci/build-counter-fixtures.sh": helper})
            self.assertEqual(0, outcome["run"].returncode,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn(f"SKIP {counters[0]} :: cc cannot build the "
                          f"counter fixtures (fake helper: no cc here)",
                          outcome["run"].stdout)
            self.assertIn("SUMMARY pass=0 fail=0 skipped=1",
                          outcome["run"].stdout)
            self.assertNotIn("FAIL ", outcome["run"].stdout)

    def test_run_fails_loudly_when_counter_fixtures_fail(self):
        counters = shell_array(self.source, "COUNTER_FIXTURE_TESTS")
        self.assertTrue(counters)
        helper = b"#!/bin/sh\necho fake helper: exploded\nexit 1\n"
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, counters[0], "pass",
                extra_files={"scripts/ci/build-counter-fixtures.sh": helper})
            self.assertEqual(1, outcome["run"].returncode,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn("counter fixture build failed, see",
                          outcome["run"].stderr)
            self.assertNotIn("RUN ", outcome["run"].stdout)

    def test_run_skips_wrap_cells_when_fixtures_exit_77(self):
        wraps = shell_array(self.source, "WRAP_FIXTURE_TESTS")
        self.assertTrue(wraps)
        helper = b"#!/bin/sh\necho fake helper: no python3\nexit 77\n"
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, wraps[0], "pass",
                extra_args=("--include-long",),
                extra_files={"scripts/ci/build-wrap-fixtures.sh": helper})
            self.assertEqual(0, outcome["run"].returncode,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn(f"SKIP {wraps[0]} :: cc or python3 cannot build "
                          f"the wrap fixtures (fake helper: no python3)",
                          outcome["run"].stdout)
            self.assertNotIn("FAIL ", outcome["run"].stdout)

    def test_run_fails_loudly_when_wrap_fixtures_fail(self):
        wraps = shell_array(self.source, "WRAP_FIXTURE_TESTS")
        self.assertTrue(wraps)
        helper = b"#!/bin/sh\necho fake helper: exploded\nexit 1\n"
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, wraps[0], "pass",
                extra_args=("--include-long",),
                extra_files={"scripts/ci/build-wrap-fixtures.sh": helper})
            self.assertEqual(1, outcome["run"].returncode,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn("wrap fixture build failed, see",
                          outcome["run"].stderr)
            self.assertNotIn("RUN ", outcome["run"].stdout)

    def test_run_skips_btrfs_cells_when_setup_exits_77(self):
        cells = shell_array(self.source, "BTRFS_TESTS")
        self.assertTrue(cells)
        helper = b"#!/bin/sh\necho fake helper: no btrfs >&2\nexit 77\n"
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, cells[0], "pass",
                extra_args=("--include-btrfs",),
                extra_files={"scripts/ci/prepare-btrfs-tmpdir.sh": helper})
            self.assertEqual(0, outcome["run"].returncode,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn(f"SKIP {cells[0]} :: btrfs unavailable: "
                          f"fake helper: no btrfs",
                          outcome["run"].stdout)
            self.assertNotIn("FAIL ", outcome["run"].stdout)

    def test_run_fails_loudly_when_btrfs_setup_fails(self):
        cells = shell_array(self.source, "BTRFS_TESTS")
        self.assertTrue(cells)
        helper = b"#!/bin/sh\necho fake helper: exploded >&2\nexit 1\n"
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, cells[0], "pass",
                extra_args=("--include-btrfs",),
                extra_files={"scripts/ci/prepare-btrfs-tmpdir.sh": helper})
            self.assertEqual(1, outcome["run"].returncode,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn("btrfs setup failed, see", outcome["run"].stderr)
            self.assertNotIn("RUN ", outcome["run"].stdout)

    def test_run_skips_ia32_cell_when_m32_probe_fails(self):
        cells = [name for name in shell_array(self.source, "DEFAULT_TESTS")
                 if name.endswith("_ia32")]
        self.assertTrue(cells)
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, cells[0], "pass",
                fake_tools={"cc": 1})
            self.assertEqual(0, outcome["run"].returncode,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn(f"SKIP {cells[0]} :: host cc -m32 probe failed",
                          outcome["run"].stdout)
            self.assertIn("SUMMARY pass=0 fail=0 skipped=1",
                          outcome["run"].stdout)
            self.assertNotIn("FAIL ", outcome["run"].stdout)

    def test_run_skips_p11kit_cell_when_load_probe_fails(self):
        cells = [name for name in shell_array(self.source, "DEFAULT_TESTS")
                 if "broad_p11kit_admission_arithmetic" in name]
        self.assertTrue(cells)
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, cells[0], "pass",
                match_fake_tools={"python3": ("ctypes", "", 1)})
            self.assertEqual(0, outcome["run"].returncode,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn(f"SKIP {cells[0]} :: host python3 cannot load "
                          f"libp11-kit.so.0",
                          outcome["run"].stdout)
            self.assertNotIn("FAIL ", outcome["run"].stdout)

    def test_run_skips_ext4_cell_when_image_probe_fails(self):
        cells = [name for name in shell_array(self.source, "DEFAULT_TESTS")
                 if name.endswith("_never_attributed_on_ext4")]
        self.assertTrue(cells)
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, cells[0], "pass",
                fake_tools={"truncate": 1})
            self.assertEqual(0, outcome["run"].returncode,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn(f"SKIP {cells[0]} :: mkfs.ext4 could not make "
                          f"a probe image",
                          outcome["run"].stdout)
            self.assertNotIn("FAIL ", outcome["run"].stdout)

    def test_run_skips_ext4_cell_when_mount_probe_fails(self):
        cells = [name for name in shell_array(self.source, "DEFAULT_TESTS")
                 if name.endswith("_never_attributed_on_ext4")]
        self.assertTrue(cells)
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, cells[0], "pass",
                fake_tools={"mount": 1})
            self.assertEqual(0, outcome["run"].returncode,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn(f"SKIP {cells[0]} :: cannot loop-mount ext4",
                          outcome["run"].stdout)
            self.assertNotIn("FAIL ", outcome["run"].stdout)

    def test_run_fails_pair_staging_at_the_cp_half(self):
        cells = shell_array(self.source, "BTRFS_PAIR_TESTS")
        self.assertTrue(cells)
        helper = b'#!/bin/sh\necho "$2"\nexit 0\n'
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            root, script, fakebin = privileged_runner_mirror(
                temp, self.source,
                extra_files={"scripts/ci/prepare-btrfs-tmpdir.sh": helper})
            fake = fakebin / "btrfs"
            fake.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake.chmod(0o755)
            libtest = temp / "libtest-fake"
            write_fake_privileged_libtest(libtest, self.source)
            outdir = temp / "runner-out"
            env = dict(os.environ)
            env.update({
                "PATH": str(fakebin) + os.pathsep + env.get("PATH", ""),
                "FAKE_LIBTEST_MODE": "pass",
                "P11SCOPE_KNOWN_FAILING_RESULTS": str(temp / "typed-results.json"),
                "P11SCOPE_KNOWN_FAILING_HOST": "github",
            })
            result = subprocess.run(
                ["bash", str(script), str(libtest), str(outdir),
                 "--include-btrfs", "--exact-selectors", cells[0]],
                cwd=root, env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(1, result.returncode, result.stdout + result.stderr)
            self.assertIn("cannot stage the btrfs pair ELFs", result.stderr)
            self.assertNotIn("RUN ", result.stdout)

    def test_run_refuses_btrfs_pair_staging_failure(self):
        cells = shell_array(self.source, "BTRFS_PAIR_TESTS")
        self.assertTrue(cells)
        helper = b'#!/bin/sh\necho "$2"\nexit 0\n'
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, cells[0], "pass",
                extra_args=("--include-btrfs",),
                extra_files={"scripts/ci/prepare-btrfs-tmpdir.sh": helper})
            self.assertEqual(1, outcome["run"].returncode,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn("cannot create btrfs subvolumes under",
                          outcome["run"].stderr)
            self.assertNotIn("RUN ", outcome["run"].stdout)

    def test_list_integration_refuses_a_malformed_listing(self):
        with tempfile.TemporaryDirectory() as temporary:
            probe = run_list_integration_with_fake_binaries(
                Path(temporary), self.source)
            entries = probe["entries"]
            self.assertTrue(entries)
        victim_stem = Path(entries[0].partition(":")[0]).stem
        stem_paths = [entry.partition(":")[2] for entry in entries
                      if Path(entry.partition(":")[0]).stem == victim_stem]
        garbage = "".join(f"echo '{path}: test'\n" for path in stem_paths)
        garbage += "echo 'GARBAGE WITHOUT A TERSE MARKER'\n"
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_list_integration_with_fake_binaries(
                Path(temporary), self.source,
                deps_extra=((f"{victim_stem}-0123456789abcdef",
                             "#!/bin/sh\n" + garbage),))
            self.assertEqual(2, outcome["run"].returncode,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn("cannot parse ignored-test listing",
                          outcome["run"].stderr)
            self.assertNotIn("verify:", outcome["run"].stdout)

    def test_run_refuses_a_reused_nonempty_outdir(self):
        # A reused outdir can no longer contribute stale state: the
        # second run is refused before reading anything, even with
        # poisoned stale files planted in the first run's evidence.
        selector = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            first = run_privileged_runner_with_fake_binary(
                temp, self.source, selector, "pass",
                outdir_name="reuse-out")
            self.assertEqual(first["run"].returncode, 0,
                             first["run"].stdout + first["run"].stderr)
            outdir = temp / "reuse-out"
            poison = outdir / "evidence" / "0-anchor_maps_validate_real_handles"
            poison.mkdir(parents=True, exist_ok=True)
            (poison / "typed-failure.json").write_text(
                '{"cell": "POISON"}', encoding="utf-8")
            (poison / "proof.json").write_text("stale", encoding="utf-8")
            second = run_privileged_runner_with_fake_binary(
                temp, self.source, selector, "pass",
                outdir_name="reuse-out")
            self.assertEqual(second["run"].returncode, 2,
                             second["run"].stdout + second["run"].stderr)
            self.assertIn("exists and is not empty", second["run"].stderr)
            self.assertNotIn("RUN ", second["run"].stdout)
            self.assertNotIn("SUMMARY ", second["run"].stdout)

    def test_run_ends_a_cell_at_its_limit_and_says_so(self):
        selector = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
        self.assertIn("CELL_LIMIT_MIN=180\n", self.source)
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            outcome = run_privileged_runner_with_fake_binary(
                temp, self.source.replace("CELL_LIMIT_MIN=180\n", "CELL_LIMIT_MIN=2\n"),
                selector, "hang")
            self.assertNotEqual(outcome["run"].returncode, 0)
            self.assertRegex(
                outcome["run"].stdout,
                rf"FAIL {re.escape(selector)} rc=124 seconds=\d+ :: timed out after 2 s")
            log = (outcome["outdir"] / "logs" / (selector.rsplit("::", 1)[1] + ".log")).read_text()
            self.assertRegex(log, r"hung-cell: +thread \d+ .* wchan \S*nanosleep")

    def test_the_record_of_a_hung_cell_names_its_children_and_their_pipes(self):
        def living(*durations):
            found = []
            for entry in Path("/proc").iterdir():
                if entry.name.isdigit():
                    try:
                        words = (entry / "cmdline").read_bytes().split(b"\0")
                    except OSError:
                        continue
                    if words[0] == b"sleep" and words[1].decode(errors="replace") in durations:
                        found.append(words[1].decode())
            return sorted(found)

        # Two children in a pipe, and one more that the shell starts while it is being ended.
        # None holds this test's own pipes, so a child left behind cannot stall the test.
        run = subprocess.run(
            [sys.executable, "-I", str(ROOT / "scripts/run_limited_cell.py"), "2", "sh", "-c",
             'trap "sleep 27.73 >/dev/null 2>&1 & exit 0" TERM; '
             "sleep 27.71 2>/dev/null | sleep 27.72 >/dev/null 2>&1"],
            capture_output=True, text=True, timeout=40)
        self.assertEqual(living("27.71", "27.72", "27.73"), [], run.stderr)
        self.assertEqual(run.returncode, 124, run.stderr)
        self.assertEqual(
            len(re.findall(r"hung-cell: +thread \d+ sleep state S wchan \S*nanosleep", run.stderr)),
            2, run.stderr)
        self.assertRegex(run.stderr, r"hung-cell: +thread \d+ sh .* wchan \S*wait")
        self.assertRegex(run.stderr, r"hung-cell: +fd 1 pipe:\[\d+\] flags:")
        self.assertNotIn("still there at the end", run.stderr)

    def test_run_adopts_an_empty_outdir(self):
        selector = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            (temp / "empty-out").mkdir()
            outcome = run_privileged_runner_with_fake_binary(
                temp, self.source, selector, "pass",
                outdir_name="empty-out")
            self.assertEqual(outcome["run"].returncode, 0,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn(f"PASS {selector} rc=0", outcome["run"].stdout)

    def test_run_selects_owned_cell_into_pinned_target_tmp(self):
        selector = "metrics::counter_reader::tests::counter_cli_run_counts_with_owned_child_lp64"
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            old_umask = os.umask(0o022)
            try:
                outcome = run_privileged_runner_with_fake_binary(
                    temp, self.source, selector, "pass")
            finally:
                os.umask(old_umask)
            self.assertEqual(outcome["run"].returncode, 0,
                             outcome["run"].stdout + outcome["run"].stderr)
            target_tmp = outcome["outdir"] / "target-tmp"
            self.assertTrue(target_tmp.is_dir())
            self.assertEqual(stat.S_IMODE(target_tmp.stat().st_mode), 0o700)

    def test_run_hands_target_tmp_to_the_invoking_user(self):
        selector = "metrics::counter_reader::tests::counter_cli_run_counts_with_owned_child_lp64"
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            root, script, fakebin = privileged_runner_mirror(temp, self.source)
            libtest = temp / "libtest-fake"
            write_fake_privileged_libtest(libtest, self.source)
            sentinel = temp / "chown-args"
            fake = fakebin / "chown"
            fake.write_text(
                "#!/bin/sh\n"
                f"printf '%s\\n' \"$@\" >{shlex.quote(str(sentinel))}\n"
                "exit 0\n",
                encoding="utf-8",
            )
            fake.chmod(0o755)
            outdir = temp / "runner-out"
            env = dict(os.environ)
            env.update({
                "PATH": str(fakebin) + os.pathsep + env.get("PATH", ""),
                "FAKE_LIBTEST_MODE": "pass",
                "P11SCOPE_KNOWN_FAILING_RESULTS": str(temp / "typed-results.json"),
                "P11SCOPE_KNOWN_FAILING_HOST": "github",
                "SUDO_UID": "1234",
                "SUDO_GID": "5678",
            })
            result = subprocess.run(
                ["bash", str(script), str(libtest), str(outdir),
                 "--exact-selectors", selector],
                cwd=root, env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(
                ["1234:5678", str(outdir / "target-tmp")],
                sentinel.read_text(encoding="utf-8").splitlines(),
            )

    def test_run_hands_the_outdir_leaf_to_the_invoking_user(self):
        # OUTDIR is secured 0700 by the fresh-outdir judge; owned
        # children run as the sudo invoker and must traverse OUTDIR to
        # reach target-tmp and cell TMPDIRs. The runner hands the leaf
        # over before any cell runs: a root-only OUTDIR denies every
        # dropped-child cell (counter marker and staged fixtures land
        # Permission denied; pause tokens read unreadable and
        # C_Initialize fails GENERAL_ERROR).
        selector = "metrics::counter_reader::tests::counter_cli_run_counts_with_owned_child_lp64"
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            root, script, fakebin = privileged_runner_mirror(temp, self.source)
            libtest = temp / "libtest-fake"
            write_fake_privileged_libtest(libtest, self.source)
            sentinel = temp / "chown-args"
            fake = fakebin / "chown"
            fake.write_text(
                "#!/bin/sh\n"
                f"printf '%s\\n' \"$@\" >>{shlex.quote(str(sentinel))}\n"
                "exit 0\n",
                encoding="utf-8",
            )
            fake.chmod(0o755)
            outdir = temp / "runner-out"
            env = dict(os.environ)
            env.update({
                "PATH": str(fakebin) + os.pathsep + env.get("PATH", ""),
                "FAKE_LIBTEST_MODE": "pass",
                "P11SCOPE_KNOWN_FAILING_RESULTS": str(temp / "typed-results.json"),
                "P11SCOPE_KNOWN_FAILING_HOST": "github",
                "SUDO_UID": "1234",
                "SUDO_GID": "5678",
            })
            result = subprocess.run(
                ["bash", str(script), str(libtest), str(outdir),
                 "--exact-selectors", selector],
                cwd=root, env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(
                ["1234:5678", str(outdir),
                 "1234:5678", str(outdir / "target-tmp")],
                sentinel.read_text(encoding="utf-8").splitlines(),
            )

    def test_run_refuses_a_failing_outdir_handoff(self):
        # The OUTDIR-leaf handoff fails: the runner exits 1 before any
        # cell runs, having attempted only the leaf. Path-selected, so
        # later handoff insertions cannot retarget it.
        selector = "metrics::counter_reader::tests::counter_cli_run_counts_with_owned_child_lp64"
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            root, script, fakebin = privileged_runner_mirror(temp, self.source)
            libtest = temp / "libtest-fake"
            write_fake_privileged_libtest(libtest, self.source)
            sentinel = temp / "chown-args"
            outdir = temp / "runner-out"
            write_chown_handoff_fake(fakebin, sentinel, fail_path=str(outdir))
            env = dict(os.environ)
            env.update({
                "PATH": str(fakebin) + os.pathsep + env.get("PATH", ""),
                "FAKE_LIBTEST_MODE": "pass",
                "P11SCOPE_KNOWN_FAILING_RESULTS": str(temp / "typed-results.json"),
                "P11SCOPE_KNOWN_FAILING_HOST": "github",
                "SUDO_UID": "1234",
                "SUDO_GID": "5678",
            })
            result = subprocess.run(
                ["bash", str(script), str(libtest), str(outdir),
                 "--exact-selectors", selector],
                cwd=root, env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertNotIn("RUN ", result.stdout)
            self.assertEqual(
                ["1234:5678", str(outdir)],
                sentinel.read_text(encoding="utf-8").splitlines(),
            )

    def test_run_refuses_a_failing_target_tmp_handoff(self):
        # The target-tmp handoff fails: the runner exits 1 before any
        # cell runs. Path-selected on the target dir, and the
        # sentinel pins only that the target call was attempted last
        # (leaf-then-target order on success is pinned by the
        # positive twin), so this twin reds only on its own site's
        # mutants, never on a deleted earlier handoff.
        selector = "metrics::counter_reader::tests::counter_cli_run_counts_with_owned_child_lp64"
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            root, script, fakebin = privileged_runner_mirror(temp, self.source)
            libtest = temp / "libtest-fake"
            write_fake_privileged_libtest(libtest, self.source)
            sentinel = temp / "chown-args"
            outdir = temp / "runner-out"
            write_chown_handoff_fake(
                fakebin, sentinel, fail_path=str(outdir / "target-tmp"))
            env = dict(os.environ)
            env.update({
                "PATH": str(fakebin) + os.pathsep + env.get("PATH", ""),
                "FAKE_LIBTEST_MODE": "pass",
                "P11SCOPE_KNOWN_FAILING_RESULTS": str(temp / "typed-results.json"),
                "P11SCOPE_KNOWN_FAILING_HOST": "github",
                "SUDO_UID": "1234",
                "SUDO_GID": "5678",
            })
            result = subprocess.run(
                ["bash", str(script), str(libtest), str(outdir),
                 "--exact-selectors", selector],
                cwd=root, env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertNotIn("RUN ", result.stdout)
            calls = sentinel.read_text(encoding="utf-8").splitlines()
            self.assertEqual(
                ["1234:5678", str(outdir / "target-tmp")],
                calls[-2:],
            )

    def test_run_refuses_a_prebuilt_input_inside_the_outdir(self):
        selector = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            outdir = temp / "runner-out"
            staged = outdir / "prebuilt"
            staged.mkdir(parents=True)
            (staged / "workload").write_text("stale", encoding="utf-8")
            outcome = run_privileged_runner_with_fake_binary(
                temp, self.source, selector, "pass",
                extra_env={"P11SCOPE_DIAGNOSTICS_WRAP_PREBUILT_DIR": str(staged)})
            self.assertEqual(outcome["run"].returncode, 2,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn("overlaps the output directory", outcome["run"].stderr)
            self.assertNotIn("RUN ", outcome["run"].stdout)

    def test_run_refuses_a_binary_inside_the_outdir(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            root, script, fakebin = privileged_runner_mirror(
                temp, self.source)
            outdir = temp / "runner-out"
            nested = outdir / "nested"
            nested.mkdir(parents=True)
            libtest = nested / "libtest-fake"
            write_fake_privileged_libtest(libtest, self.source)
            env = dict(os.environ)
            env.update({
                "PATH": str(fakebin) + os.pathsep + env.get("PATH", ""),
                "FAKE_LIBTEST_MODE": "pass",
                "P11SCOPE_KNOWN_FAILING_RESULTS": str(temp / "typed-results.json"),
                "P11SCOPE_KNOWN_FAILING_HOST": "github",
            })
            selector = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
            result = subprocess.run(
                ["bash", str(script), str(libtest), str(outdir),
                 "--exact-selectors", selector],
                cwd=root, env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 2,
                             result.stdout + result.stderr)
            self.assertIn("overlaps the output directory", result.stderr)
            self.assertNotIn("RUN ", result.stdout)

    def test_fail_closed_exit_chains_are_pinned(self):
        # Presence only (non-behavioral): each race-only or otherwise
        # untriggerable `|| exit/return` arm below must keep its chain.
        # Deleting a chain changes a typed refusal into an ERR-trap
        # refusal (or silent continuation), so the count pins it.
        # Triggerable arms have behavioral twins instead and are
        # absent here (target-tmp, mktemp-indexed temp dirs, input
        # guards, membership case arms), except where a pin's message
        # is shared with a dead wide-curation duplicate that only the
        # count guards.
        pins = (
            ('outdir=$(CDPATH=\'\' cd "$outdir" && pwd) || exit 1', 1),
            ('} >"$TYPED_SELECTION" || exit 1', 1),
            (': >"$TYPED_VERDICTS" || exit 1', 1),
            ('mkdir -p "$logdir" "$eviddir" || exit 1', 1),
            ('tmpdir=$(mktemp -d "$outdir/tmp.XXXXXXXX") || exit 1', 1),
            ('chmod 0700 "$tmpdir" || exit 1', 1),
            ('>"$tmpdir/m32-probe.c" || exit 1', 1),
            ('cd "$REPO_ROOT" || exit 1', 1),
            ("cannot read integration decision", 2),
            ("cannot record integration failure", 2),
            ("bad integration decision", 2),
            ("cannot create $evdir", 1),
            ("cannot read cell status", 1),
            ("cannot read ledger gate decision", 1),
            ("cannot format typed verdict for", 1),
            ("cannot format typed verdict sidecar for", 1),
            ("cannot create integration failures file", 1),
            ("matches --include-long tests, skipped without the flag", 1),
            ("matches --include-btrfs tests, skipped without the flag", 1),
            ("matches --include-overlay tests, skipped without the flag", 1),
            ("matches --include-expected-failures tests, skipped without the flag", 1),
            ("wide-detailed-2112 is the default profile since v0.7.0", 2),
            ("--include-* flags do not apply", 1),
            ("cannot create temp dir", 3),
            ("cannot serialize the curated list", 2),
            ('[ "$mod_decision" = "proceed" ]', 1),
            ("cannot read preflight decision", 3),
            ("cannot read helper decision", 3),
            ("bad preflight decision", 1),
            ("bad helper decision", 3),
            ('[ "$mod_decision" = "ok" ]', 2),
            ('write_verdict_arrays "$workdir" || {', 2),
            ('record_tool "$workdir/hash.stdout" "$workdir/hash.stderr" \\', 2),
            ('record_tool "$workdir/terse.stdout" "$workdir/terse.stderr" \\', 2),
            ('record_tool "$log.verdict"', 1),
        )
        for anchor, count in pins:
            with self.subTest(anchor=anchor[:50]):
                self.assertEqual(count, self.source.count(anchor))
        # The last write's status is the function's own, so only this sees
        # its chain.
        writer = shell_function(self.source, "write_verdict_arrays")
        writes = [line for line in writer.splitlines()
                  if "print_array_or_nothing" in line]
        self.assertTrue(writes)
        self.assertEqual(
            [], [line for line in writes if not line.endswith(" || return 1")])

    def test_direct_execution_guard_stays_present(self):
        # Presence only (non-behavioral): the -eE + ERR trap backstop
        # must not be silently deleted. No verdict depends on it.
        self.assertIn('if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then',
                      self.source)
        self.assertIn("set -eE", self.source)
        self.assertIn("refused: unexpected command failure", self.source)
    def test_run_refuses_an_unreadable_uid(self):
        selector = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, selector, "pass",
                fake_tools={"id": 1})
            self.assertEqual(2, outcome["run"].returncode,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn("cannot read uid", outcome["run"].stderr)
            self.assertNotIn("RUN ", outcome["run"].stdout)
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, selector, "pass",
                match_fake_tools={"id": ("-u", "not-a-uid", 0)})
            self.assertEqual(2, outcome["run"].returncode,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn("non-decimal", outcome["run"].stderr)
            self.assertNotIn("RUN ", outcome["run"].stdout)
    def test_list_misalignment_refuses_with_rc_1(self):
        marker = '"needs a P11SCOPE_SMALL_STATE_MAPS=1'
        self.assertEqual(1, self.source.count(marker + " "))
        broken = "\n".join(
            line for line in self.source.splitlines(keepends=False)
            if not line.strip().startswith(marker))
        self.assertNotEqual(broken, self.source)
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_list_with_fake_binary(Path(temporary), broken)
            self.assertEqual(1, outcome["run"].returncode,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn("differ in length", outcome["run"].stderr)
    def test_list_integration_refuses_a_failing_candidate_sort(self):
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_list_integration_with_fake_binaries(
                Path(temporary), self.source,
                match_fake_tools={"sort": "candidates"})
            self.assertEqual(2, outcome["run"].returncode,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn("candidate sort failed", outcome["run"].stderr)
            self.assertNotIn("verify:", outcome["run"].stdout)
    def test_list_integration_refuses_a_missing_candidate_store(self):
        # The run nonce mints first, so the second mktemp call makes the
        # integration temp dir.
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_list_integration_with_fake_binaries(
                Path(temporary), self.source, fake_tools={"mktemp": 2})
            self.assertEqual(2, outcome["run"].returncode,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn("cannot create integration temp dir", outcome["run"].stderr)
            self.assertNotIn("verify:", outcome["run"].stdout)
    def test_list_integration_refuses_an_unreadable_candidate_store(self):
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_list_integration_with_fake_binaries(
                Path(temporary), self.source,
                match_fake_tools={"sort": ("candidates", "", 0)})
            self.assertEqual(2, outcome["run"].returncode,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn("cannot read sorted candidates", outcome["run"].stderr)
            self.assertNotIn("verify:", outcome["run"].stdout)
    def test_run_selects_the_stub_only_alternative(self):
        alts = shell_array(self.source, "ALTERNATIVE_TESTS")
        self.assertTrue(len(alts) >= 2)
        anchor = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, [alts[1], anchor], "pass",
                binary_missing=(alts[0],), binary_extra=(alts[1],))
            self.assertEqual(outcome["run"].returncode, 0,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn(alts[1], outcome["selection"])
            self.assertNotIn(alts[0], outcome["selection"])
            self.assertIn(anchor, outcome["selection"])
    def test_list_lists_the_stub_only_alternative(self):
        alts = shell_array(self.source, "ALTERNATIVE_TESTS")
        self.assertTrue(len(alts) >= 2)
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_list_with_fake_binary(
                Path(temporary), self.source,
                binary_missing=(alts[0],), binary_extra=(alts[1],))
            self.assertEqual(outcome["run"].returncode, 0,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn(alts[1], outcome["run"].stdout)
            self.assertNotIn(alts[0], outcome["run"].stdout)
            self.assertIn("verify: curation matches", outcome["run"].stdout)
    def test_run_omits_a_proven_absent_alternative(self):
        alts = shell_array(self.source, "ALTERNATIVE_TESTS")
        self.assertTrue(len(alts) >= 2)
        anchor = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, [alts[1], anchor], "pass")
            self.assertEqual(outcome["run"].returncode, 0,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertNotIn(alts[1], outcome["selection"])
            self.assertIn(anchor, outcome["selection"])
    def test_fake_libtest_rejects_an_unknown_exact_selector(self):
        with tempfile.TemporaryDirectory() as temporary:
            libtest = Path(temporary) / "libtest-fake"
            write_fake_privileged_libtest(libtest, self.source)
            result = subprocess.run(
                [str(libtest), "--exact",
                 "attach::tests::not_a_curated_cell", "--ignored"],
                capture_output=True, text=True, timeout=30)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("1 passed; 0 failed", result.stdout)
    def test_run_refuses_a_failing_probe_temp_file(self):
        alts = shell_array(self.source, "ALTERNATIVE_TESTS")
        self.assertTrue(alts)
        anchor = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
        # The run nonce, uid records and curation make the first three
        # temp dirs, so the fourth mktemp call is the first membership
        # probe's records.
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, [alts[0], anchor], "pass",
                fake_tools={"mktemp": 4})
            self.assertNotEqual(outcome["run"].returncode, 0)
            self.assertIn("membership probe failed", outcome["run"].stderr)
            self.assertIn("cannot create temp file", outcome["run"].stderr)
            self.assertIn(alts[0], outcome["run"].stderr)
            self.assertNotIn("RUN ", outcome["run"].stdout)
    def test_run_refuses_a_failing_nonce_mint(self):
        selector = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, selector, "pass",
                fake_tools={"mktemp": 1})
            self.assertEqual(outcome["run"].returncode, 2,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn("cannot mint a run nonce", outcome["run"].stderr)
            self.assertNotIn("RUN ", outcome["run"].stdout)

    def test_run_refuses_a_failing_resolve_temp_dir(self):
        selector = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
        # mktemp #1 mints the run nonce, so #2 is the resolve records dir.
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, selector, "pass",
                fake_tools={"mktemp": 2})
            self.assertEqual(outcome["run"].returncode, 2,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn("cannot create temp dir", outcome["run"].stderr)
            self.assertNotIn("RUN ", outcome["run"].stdout)

    def test_run_refuses_a_failing_curation_workdir(self):
        selector = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
        # mktemp #1 mints the run nonce and #2 stages resolve
        # records, so #3 is the curation workdir.
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, selector, "pass",
                fake_tools={"mktemp": 3})
            self.assertEqual(outcome["run"].returncode, 1,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn("cannot create temp dir", outcome["run"].stderr)
            self.assertNotIn("RUN ", outcome["run"].stdout)
            self.assertNotIn("verify: curation matches", outcome["run"].stdout)

    def test_curation_refuses_an_empty_curated_member(self):
        selector = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
        injected = self.source.replace("DEFAULT_TESTS=(\n", "DEFAULT_TESTS=(\n\"\"\n", 1)
        self.assertNotEqual(injected, self.source)
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), injected, selector, "pass", binary_missing=('""',))
            self.assertNotEqual(outcome["run"].returncode, 0)
            self.assertIn("curation refused", outcome["run"].stderr)
            self.assertIn("DEFAULT_TESTS", outcome["run"].stderr)
            self.assertNotIn("RUN ", outcome["run"].stdout)
    def test_mirror_omit_applies_to_declared_runner_inputs(self):
        selector = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, selector, "pass",
                omit=("scripts/runner_inputs.py",))
            self.assertEqual(64, outcome["run"].returncode,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn("required input missing", outcome["run"].stderr)
            self.assertIn("scripts/runner_inputs.py", outcome["run"].stderr)

    def test_mirror_staging_refuses_a_symlinked_source(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            outside = temp / "outside.txt"
            outside.write_bytes(b"outside-bytes")
            (temp / "evil.txt").symlink_to(outside)
            (temp / "plain.txt").write_text("in-tree", encoding="utf-8")
            root = temp / "mirror"
            with self.assertRaisesRegex(AssertionError, "symlinked source"):
                stage_mirror_bytes(root, "evil.txt", source_base=temp)
            self.assertFalse((root / "evil.txt").exists())
            target = stage_mirror_bytes(root, "plain.txt", source_base=temp)
            self.assertEqual(target.read_bytes(), b"in-tree")
            self.assertFalse(target.is_symlink())
    def test_pipeline_refuses_a_missing_row_target_path(self):
        selector = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
        listed = json.loads((ROOT / "tests/known-failing.json").read_text(encoding="utf-8"))
        path_rows = [row["path"] for row in listed["rows"] if "path" in row]
        self.assertTrue(path_rows, "the negative twin needs a real row path to drop")
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, selector, "pass",
                omit=(path_rows[0],))
            self.assertNotEqual(outcome["run"].returncode, 0)
            self.assertIn("path does not exist", outcome["run"].stderr)
    def test_mirror_refuses_rows_with_unknown_identity_kind(self):
        malformed = (
            {"runner": "host-matrix",
             "driver": {"name": "basic-matrix/cell2", "sha256": "s" * 64},
             "path": "tests/python/test_sample.py", "test": "cell2"},
            {"runner": "python-suite", "path": "tests/python/test_sample.py",
             "driver": {"name": "basic-matrix/cell2", "sha256": "s" * 64},
             "test": "Sample.test_x"},
            {"runner": "python-suite", "test": "Sample.test_x"},
        )
        for bad in malformed:
            with self.subTest(bad):
                with tempfile.TemporaryDirectory() as temporary:
                    with self.assertRaises(AssertionError):
                        privileged_runner_mirror(Path(temporary), self.source,
                                                 ledger_rows=[bad])
    def test_pipeline_refuses_a_missing_typed_registry(self):
        selector = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, selector, "pass",
                omit=("docs/known-limitations.md",))
            self.assertNotEqual(outcome["run"].returncode, 0)
            self.assertIn("no typed known-issue registry", outcome["run"].stderr)
    def test_pipeline_refuses_a_missing_registry_with_an_empty_ledger(self):
        selector = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, selector, "pass",
                omit=("docs/known-limitations.md",), ledger_rows=[])
            self.assertNotEqual(outcome["run"].returncode, 0)
            self.assertIn("the 0.7.2 release needs the typed known-issue registry",
                          outcome["run"].stderr)
            self.assertNotIn("no typed known-issue registry", outcome["run"].stderr)
    def test_pipeline_refuses_an_expired_ledger_row(self):
        selector = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
        listed = json.loads((ROOT / "tests/known-failing.json").read_text(encoding="utf-8"))
        self.assertTrue(listed["rows"], "the negative twin needs a real row to expire")
        target = listed["rows"][0]["target"]
        final = f"# v{target} (fixture: final)\nReleased; no draft marker.\n".encode()
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, selector, "pass",
                extra_files={f"docs/releases/v{target}.md": final})
            self.assertNotEqual(outcome["run"].returncode, 0)
            self.assertIn("already released", outcome["run"].stderr)
    def test_substring_selector_runs_its_match_without_exact_selectors(self):
        cell = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            root, script, fakebin = privileged_runner_mirror(temp, self.source)
            libtest = temp / "libtest-fake"
            write_fake_privileged_libtest(libtest, self.source)
            outdir = temp / "runner-out"
            env = dict(os.environ)
            env.update({
                "PATH": str(fakebin) + os.pathsep + env.get("PATH", ""),
                "FAKE_LIBTEST_MODE": "pass",
                "P11SCOPE_KNOWN_FAILING_RESULTS": str(temp / "typed-results.json"),
                "P11SCOPE_KNOWN_FAILING_HOST": "github",
            })
            result = subprocess.run(
                ["bash", str(script), str(libtest), str(outdir), "anchor_maps"],
                cwd=root, env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn(f"PASS {cell} rc=0", result.stdout)

    def test_exact_selectors_refuses_a_partial_name(self):
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, "anchor_maps", "pass")
            self.assertEqual(outcome["run"].returncode, 1,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn("selector matches no curated test",
                          outcome["run"].stderr)
            self.assertNotIn("RUN ", outcome["run"].stdout)

    def test_duplicate_selectors_run_the_cell_once(self):
        cell = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, [cell, cell], "pass")
            self.assertEqual(outcome["run"].returncode, 0,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertEqual(1, outcome["run"].stdout.count(f"RUN {cell}"))

    def test_multi_array_membership_runs_the_cell_once(self):
        cell = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
        injected = self.source.replace("LONG_TESTS=(\n", f"LONG_TESTS=(\n{cell}\n", 1)
        self.assertNotEqual(injected, self.source)
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), injected, cell, "pass",
                extra_args=("--include-long",))
            self.assertEqual(outcome["run"].returncode, 0,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertEqual(1, outcome["run"].stdout.count(f"RUN {cell}"))

    def test_run_misalignment_refuses_with_rc_1(self):
        marker = '"needs a P11SCOPE_SMALL_STATE_MAPS=1'
        self.assertEqual(1, self.source.count(marker + " "))
        broken = "\n".join(
            line for line in self.source.splitlines(keepends=False)
            if not line.strip().startswith(marker))
        self.assertNotEqual(broken, self.source)
        selector = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), broken, selector, "pass")
            self.assertEqual(1, outcome["run"].returncode,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn("differ in length", outcome["run"].stderr)
            self.assertNotIn("RUN ", outcome["run"].stdout)

    def test_run_selects_overlay_cells_with_the_flag(self):
        cell = "discovery::sweep_attribution::tests::d4_overlay_cells::privileged_k1_deep_scan_fresh_upper_joins"
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, cell, "pass",
                extra_args=("--include-overlay",))
            self.assertEqual(outcome["run"].returncode, 0,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn(f"PASS {cell} rc=0", outcome["run"].stdout)

    def test_run_reports_xfail_pass_as_xpass_with_the_flag(self):
        cell = "discovery::engine::tests::exit_loader_balanced_benign_transaction_needs_no_terminal_truncation"
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, cell, "pass",
                extra_args=("--include-expected-failures",))
            self.assertEqual(outcome["run"].returncode, 1,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn(f"XPASS {cell} rc=0", outcome["run"].stdout)

    def test_full512_flag_skips_wide_only_cells(self):
        wide_only = tuple(shell_array(self.source, "WIDE_ONLY_TESTS"))
        default = set(shell_array(self.source, "DEFAULT_TESTS"))
        cell = next(name for name in wide_only if name in default)
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, cell, "pass",
                extra_args=("--full-512",), binary_missing=wide_only)
            combined = outcome["run"].stdout + outcome["run"].stderr
            self.assertEqual(outcome["run"].returncode, 1, combined)
            self.assertNotIn("RUN ", outcome["run"].stdout)
            self.assertIn("selection is empty", combined)
            self.assertNotIn("curation drift", combined)

    def test_run_refuses_an_unknown_option(self):
        selector = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), self.source, selector, "pass",
                extra_args=("--bogus-option",))
            self.assertEqual(2, outcome["run"].returncode,
                             outcome["run"].stdout + outcome["run"].stderr)
            self.assertIn("unknown option", outcome["run"].stderr)
            self.assertNotIn("RUN ", outcome["run"].stdout)

    def test_a_typed_row_selector_reaches_execution_instead_of_selector_refusal(self):
        typed_name = "attach::inventory::activation::privileged_tests::detailed_sweep_test!"
        for array in ("DEFAULT_TESTS", "ALTERNATIVE_TESTS", "LONG_TESTS", "BTRFS_TESTS",
                      "OVERLAY_TESTS", "EXPECTED_FAILURE_TESTS", "SKIP_TESTS"):
            self.assertNotIn(typed_name, shell_array(self.source, array))
        injected = self.source.replace(
            "KNOWN_FAILING_TYPED_TESTS=(\n)",
            "KNOWN_FAILING_TYPED_TESTS=(\n" + typed_name + "\n)", 1)
        self.assertNotEqual(injected, self.source)
        with tempfile.TemporaryDirectory() as temporary:
            outcome = run_privileged_runner_with_fake_binary(
                Path(temporary), injected, typed_name, "fail-typed")
            self.assertNotIn("selector matches no curated test", outcome["run"].stderr)
            self.assertEqual(typed_name + "\n", outcome["selection"])
            rows = outcome["verdicts"].splitlines()
            self.assertEqual(1, len(rows))
            self.assertEqual(3, len(rows[0].split(b"\t")))
            self.assertEqual((typed_name + "\tXFAIL").encode(), rows[0].split(b"\t")[0] + b"\t" + rows[0].split(b"\t")[1])
    def test_typed_privileged_records_are_uploaded_for_ci_evidence(self):
        shard = job_body(self.yml, "privileged-shard")
        upload = shard.split("name: Upload the shard results and logs", 1)[1]
        for artifact in ("known-failing-results.json", "known-failing-selection.txt", "known-failing-verdicts.tsv"):
            self.assertIn(artifact, upload)


class PrivilegedShellMutationSweepTests(unittest.TestCase):
    def test_shell_boundary_mutation_sweep(self):
        source = PRIVILEGED_RUNNER.read_text(encoding="utf-8")
        failures = []
        killed = 0

        sidecar_mutant = source.replace('if [ "$#" -eq 3 ]; then', 'if false; then', 1)
        outcomes = {}
        for label, candidate in (("original", source), ("mutant", sidecar_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                result, payload = run_record_typed_verdict(
                    candidate, Path(temporary), "inventory::privileged_tests::example", "FAIL", "/sidecar.json")
            outcomes[label] = (result.returncode == 0 and payload ==
                               b"inventory::privileged_tests::example\tFAIL\t/sidecar.json\n")
        if outcomes["original"] and not outcomes["mutant"]:
            killed += 1
        else:
            failures.append(f"shell-sidecar-forwarding{outcomes}")

        selector_mutant = source.replace(
            ' "${EXPECTED_FAILURE_TESTS[@]}" "${SKIP_TESTS[@]}" "${KNOWN_FAILING_TYPED_TESTS[@]}";',
            ' "${EXPECTED_FAILURE_TESTS[@]}" "${SKIP_TESTS[@]}";', 1)
        outcomes = {}
        for label, candidate in (("original", source), ("mutant", selector_mutant)):
            if candidate == source:
                outcomes[label] = False
                continue
            accepted = run_selector_validation(candidate, "typed-known-a")
            outcomes[label] = accepted.returncode == 0
        original_accepted = run_selector_validation(source, "typed-known-a")
        outcomes["original"] = original_accepted.returncode == 0
        if outcomes["original"] and not outcomes["mutant"]:
            killed += 1
        else:
            failures.append(f"shell-typed-selector-validation{outcomes}")

        # The dynamic paranoid inventory must include every parametrized
        # row family; dropping one recreates an outside-selection failure.
        minimal_source = MINIMAL_SETCAP.read_text(encoding="utf-8")
        dynamic_mutant = minimal_source.replace(
            "missing-cap-cap_sys_ptrace-p$paranoid",
            "missing-cap-cap_sys_admin-p$paranoid", 1)
        outcomes = {}
        for label, candidate in (("original", minimal_source), ("mutant", dynamic_mutant)):
            function = shell_function(candidate, "write_dynamic_selection")
            harness = """set -u
OUT=$1
SAVED_PARANOID=2
paranoid_values() { printf "%s\n%s\n%s\n" "$SAVED_PARANOID" 3 4 | awk '!seen[$0]++'; }
@FUNCTION@
write_dynamic_selection
""".replace("@FUNCTION@", function)
            with tempfile.TemporaryDirectory() as temporary:
                run = subprocess.run(["bash", "-c", harness, "harness", temporary], capture_output=True, text=True)
                lines = []
                output = Path(temporary) / "dynamic-selection.txt"
                if output.exists():
                    lines = output.read_text(encoding="utf-8").splitlines()
                outcomes[label] = (run.returncode == 0 and len(lines) == 7 and
                                   "missing-cap-cap_sys_ptrace-p2" in lines)
        if outcomes["original"] and not outcomes["mutant"]:
            killed += 1
        else:
            failures.append(f"shell-dynamic-selection-inventory{outcomes}")

        # The static-skip print guard must see the pipeline status, not
        # the verdict call's: reverting the order silences the failure.
        order_mutant = source.replace(
            '        print_rc=("${PIPESTATUS[@]}")\n'
            '        if [ "${print_rc[0]}" -ne 0 ] || [ "${print_rc[1]}" -ne 0 ]; then\n'
            '            echo "$PROG: static skip print failed for index $i" >&2\n'
            '            return 1\n'
            '        fi\n'
            '        record_typed_verdict "${SKIP_TESTS[$i]}" SKIP',
            '        record_typed_verdict "${SKIP_TESTS[$i]}" SKIP\n'
            '        if [ "${PIPESTATUS[0]}" -ne 0 ]; then\n'
            '            echo "$PROG: static skip print failed for index $i" >&2\n'
            '            return 1\n'
            '        fi', 1)
        outcomes = {}
        for label, candidate in (("original", source), ("mutant", order_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                blocked = Path(temporary) / "blocked"
                blocked.mkdir()
                run = run_static_skip_print(candidate, Path(temporary), blocked)
                outcomes[label] = run.returncode != 0
        if outcomes["original"] and not outcomes["mutant"]:
            killed += 1
        else:
            failures.append(f"shell-skip-print-order{outcomes}")

        # The verdict arity guard rejects anything but 2-3 arguments;
        # dropping it lets a 4-argument call record a row.
        arity_mutant = source.replace('if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then', 'if false; then', 1)
        outcomes = {}
        for label, candidate in (("original", source), ("mutant", arity_mutant)):
            with tempfile.TemporaryDirectory() as temporary:
                result, _payload = run_record_typed_verdict(
                    candidate, Path(temporary), "name", "FAIL", "sidecar", "fourth")
                outcomes[label] = result.returncode != 0
        if outcomes["original"] and not outcomes["mutant"]:
            killed += 1
        else:
            failures.append(f"shell-verdict-arity{outcomes}")

        # The dynamic-selection production call site, not the function
        # definition, is the load-bearing line: removing the call while
        # keeping the definition must fail the call-site predicate.
        call_mutant = minimal_source.replace("\nwrite_dynamic_selection\n", "\n", 1)
        if (bool(minimal_setcap_call_sites(minimal_source))
                and not minimal_setcap_call_sites(call_mutant)):
            killed += 1
        else:
            failures.append("shell-dynamic-selection-call-site"
                            f"(original={bool(minimal_setcap_call_sites(minimal_source))},"
                            f"mutant={bool(minimal_setcap_call_sites(call_mutant))})")

        total = 6
        self.assertEqual([], failures, f"surviving shell mutants: {failures}; killed {killed}/{total}")
        print(f"privileged shell mutation sweep: {killed}/{total} killed")


# A step's own output directory: "$out", or "$out_<name>" where one job
# holds several result streams.
CHOWN_OUT = re.compile(r'sudo -n chown -R "\$\(id -un\):\$\(id -gn\)" "\$out(_[a-z]+)?"')
CAPTURED_RC = re.compile(r"\|\| (\w*rc)=\$\?$")


def privileged_handback_sites(document):
    """(job, step, command, rc name or None, run lines after the chown).

    One row per hand-back of a step's output (`chown "$out"`) that
    follows a root-run command (`sudo -n ...`, continuation lines
    joined): the command whose failure would otherwise abort the step
    before the hand-back and leave the upload unreadable.
    """
    sites = []
    for job_name, job in document["jobs"].items():
        for step in job.get("steps", []):
            lines = step.get("run", "").splitlines()
            for index, line in enumerate(lines):
                if not CHOWN_OUT.fullmatch(line.strip()):
                    continue
                end = index - 1
                start = end
                while start > 0 and lines[start - 1].rstrip().endswith("\\"):
                    start -= 1
                command = " ".join(part.strip().rstrip("\\").strip()
                                   for part in lines[start:end + 1])
                if not command.startswith("sudo -n "):
                    continue
                match = CAPTURED_RC.search(command)
                sites.append((job_name, step.get("name", ""), command,
                              match.group(1) if match else None,
                              lines[index + 1:]))
    return sites


class CellOutputHandbackTests(unittest.TestCase):
    """A failing root-run cell still hands its output back for upload.

    Before, a cell script that failed under `set -e` aborted the step
    before its `chown`, so the upload hit EACCES on root-owned files
    and the failure's evidence was lost (legacy32-shape, run
    50054264891). Every site now captures the rc, hands back, then
    exits with that same rc: the verdict is unchanged.
    """

    def setUp(self):
        self.document = {"jobs": {}}
        for path in (LIB_YML, KERNELS_YML, INSTALLED_YML, FULL_YML):
            self.document["jobs"].update(yaml.safe_load(path.read_text(encoding="utf-8"))["jobs"])

    def test_every_root_cell_captures_its_rc_and_judges_it_after_the_handback(self):
        sites = privileged_handback_sites(self.document)
        self.assertGreaterEqual(len(sites), 13, sites)
        jobs = {job for job, *_ in sites}
        for job in ("installed-cells", "root-integration", "kernel",
                    "pkcs11-check-providers-full"):
            self.assertIn(job, jobs)
        for job, step, command, rc_name, after in sites:
            with self.subTest(job=job, step=step):
                self.assertIsNotNone(
                    rc_name, f"{command!r} can abort before the hand-back")
                judged = [line for line in after
                          if re.search(r'"?\$\{?' + rc_name + r'\b', line)]
                self.assertTrue(
                    judged, f"{rc_name} is captured but never judged")

    def run_legacy32_step(self, rc, rows):
        """Run the real legacy32 step with a fake cell script and root."""
        job = self.document["jobs"]["installed-cells"]
        script = next(step["run"] for step in job["steps"]
                      if step.get("name") == "Run the legacy32 shape cells")
        self.assertNotIn("${{", script)
        temp = Path(tempfile.mkdtemp(prefix="legacy32-step-"))
        self.addCleanup(shutil.rmtree, temp, True)
        root = temp / "root"
        cell = root / "scripts" / "ci" / "legacy32-shape.sh"
        cell.parent.mkdir(parents=True)
        cell.write_text(
            "#!/bin/sh\n"
            'mkdir -p "$2"\n'
            f"printf '%s\\n' {' '.join(shlex.quote(json.dumps(row)) for row in rows)}"
            ' >"$2/results.jsonl"\n'
            f"exit {rc}\n", encoding="utf-8")
        cell.chmod(0o755)
        fakebin = temp / "bin"
        fakebin.mkdir()
        sentinel = temp / "chown-args"
        write_chown_handoff_fake(fakebin, sentinel)
        for name, body in (("sudo", '[ "$1" = -n ] && shift\nexec "$@"\n'),
                           ("dpkg-query", "echo 2.6.1-3\n")):
            fake = fakebin / name
            fake.write_text("#!/bin/sh\n" + body, encoding="utf-8")
            fake.chmod(0o755)
        inputs = temp / "runner" / "release-inputs"
        inputs.mkdir(parents=True)
        for name in ("p11scope", "p11scope-discover"):
            (inputs / name).write_text("binary\n", encoding="utf-8")
        subprocess.run("sha256sum p11scope p11scope-discover >SHA256SUMS",
                       shell=True, cwd=inputs, check=True)
        workspace = temp / "ws"
        workspace.mkdir()
        env = dict(os.environ)
        env.update({"PATH": str(fakebin) + os.pathsep + env.get("PATH", ""),
                    "RUNNER_TEMP": str(temp / "runner"),
                    "GITHUB_WORKSPACE": str(workspace)})
        result = subprocess.run(
            ["bash", "--noprofile", "--norc", "-e", "-o", "pipefail", "-c", script],
            cwd=root, env=env, capture_output=True, text=True, timeout=60)
        calls = (sentinel.read_text(encoding="utf-8").splitlines()
                 if sentinel.exists() else [])
        return result, calls, str(workspace / "legacy32-out")

    @staticmethod
    def legacy32_rows(failing=None):
        return [{"cell": cell, "pass": cell != failing, "detail": "stub",
                 "qualification": "failed" if cell == failing else "qualified"}
                for cell in ("legacy32-pid", "legacy32-system",
                             "stock-pid", "stock-system")]

    def test_legacy32_pass_hands_back_and_judges(self):
        result, calls, out = self.run_legacy32_step(0, self.legacy32_rows())
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(out, calls)
        self.assertIn("PASS legacy32-system qualified", result.stdout)

    def test_legacy32_failure_still_hands_back_with_its_rc(self):
        for rc in (1, 2):
            with self.subTest(rc=rc):
                result, calls, out = self.run_legacy32_step(
                    rc, self.legacy32_rows(failing="legacy32-system"))
                self.assertEqual(result.returncode, rc,
                                 result.stdout + result.stderr)
                self.assertIn(out, calls, "the evidence is handed back")
                self.assertNotIn("PASS legacy32-pid", result.stdout,
                                 "the verdict still stops at the cell rc")


class HostedFipsTests(unittest.TestCase):
    CELLS = ("fips-fc-single", "fips-c-single", "fips-internal-split", "fips-certutil")
    PRIVATE = "DO_NOT_PUBLISH_THIS_VALUE"

    def test_the_browser_job_uploads_one_fips_receipt_and_no_private_file(self):
        spec = yaml.safe_load(INSTALLED_YML.read_text(encoding="utf-8"))
        steps = {step.get("name"): step for step in spec["jobs"]["browser-cells"]["steps"]
                 if "name" in step}
        fips = steps["Qualify NSS FIPS observation on this host"]
        self.assertEqual(fips["id"], "nss_fips")
        self.assertTrue(fips["continue-on-error"], "Playwright must still run after a FIPS failure")
        self.assertIn('>"$private/harness.log" 2>&1', fips["run"])
        self.assertNotIn('cat "$private/', fips["run"])
        upload = steps["Upload the safe FIPS receipt"]
        self.assertEqual(upload["with"]["path"], "${{ runner.temp }}/nss-fips-receipt.json")
        self.assertEqual(upload["with"]["if-no-files-found"], "error")
        require = steps["Reject an unqualified NSS FIPS result"]
        self.assertIn("steps.nss_fips.outcome != 'success'", require["if"])
        self.assertIn("exit 1", require["run"])

    def receipt(self, change=None, harness_rc=0, bad_meta=False):
        import runpy
        fixture = runpy.run_path(str(ROOT / "tests/python/test_evidence_boundary.py"))
        pin = runpy.run_path(str(ROOT / "scripts/mapped-provider-pin.py"))["pin"]
        with tempfile.TemporaryDirectory(prefix="p11-fips-ci-") as temp:
            out = Path(temp)
            (out / "work").mkdir()
            rows = [{"cell": cell, "pass": True, "qualification": "qualified", "detail": self.PRIVATE}
                    for cell in self.CELLS]
            for cell in self.CELLS:
                value = {"evidence": {"completeness": "PARTIAL", "vendor_interfaces": 3,
                                      "discovery_conflicts": 1, "coverage_retired_slots": 0,
                                      "learned_proof_gaps": 0,
                                      "gap_classes": {
                                          "observation": {"status": "lossy", "causes": ["vendor_interfaces"]},
                                          "attribution": {"status": "withheld", "causes": ["discovery_conflicts", "semantic_unverified_slots"]},
                                          "semantics": {"status": "complete", "causes": []},
                                          "settlement": "proven", "open_calls": 0},
                                      "loader_discovery": {"hits": 2, self.PRIVATE: 3},
                                      "discovery": [{"path": self.PRIVATE, "unobserved_windows": [
                                          {"reason": "pre_attach"}]}]}}
                (out / "work" / f"{cell}.json").write_text(json.dumps(value), encoding="utf-8")
            provider = out / "fixture-provider"
            provider.write_bytes(b"disposable fixture identity for the hosted receipt")
            identity = {k: v for k, v in pin(provider).items() if k in ("dev", "ino", "sha256")}
            certutil = fixture["profile_with_row"](names=["C_FindObjects"], calls=1, module=identity)
            certutil["functions"][0]["target"]["object"] = dict(identity)
            (out / "work/fips-certutil.json").write_text(json.dumps(certutil), encoding="utf-8")
            listing = "< 0> rsa " + "1" * 40 + "   NSS FIPS DB:fips-cell-key\n"
            (out / "work/fips-certutil.listing").write_text(listing, encoding="utf-8")
            lines = [json.dumps(row) for row in rows] if change is None else change(rows, out)
            (out / "results.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
            return subprocess.run([sys.executable, "-I", str(ROOT / "scripts/ci/fips-ci-receipt.py"),
                                   str(out), str(harness_rc), "a" * 40, "b" * 64, "c" * 64,
                                   self.PRIVATE + " untrusted" if bad_meta else "6.17.0-1024-azure",
                                   "2:3.119-1ubuntu1", str(provider)],
                                  capture_output=True, text=True, timeout=20)

    def test_fips_receipt_collects_only_known_public_fields(self):
        run = self.receipt()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertNotIn(self.PRIVATE, run.stdout + run.stderr)
        self.assertNotIn("1" * 40, run.stdout + run.stderr)
        self.assertNotIn("fixture-provider", run.stdout + run.stderr)
        result = json.loads(run.stdout)
        self.assertTrue(result["qualified"])
        self.assertEqual({row["cell"] for row in result["cells"]}, set(self.CELLS))
        evidence = result["cells"][1]["evidence"]
        self.assertEqual(evidence["observation_causes"], ["vendor_interfaces"])
        self.assertEqual(evidence["window_reasons"], ["pre_attach"])
        self.assertEqual(evidence["loader"]["hits"], 2)

    def test_readable_but_empty_certutil_capture_cannot_qualify(self):
        def empty_certutil(rows, out):
            target = out / "work/fips-certutil.json"
            report = json.loads(target.read_text())
            report["functions"] = []
            target.write_text(json.dumps(report), encoding="utf-8")
            return [json.dumps(row) for row in rows]

        run = self.receipt(empty_certutil)
        self.assertNotEqual(run.returncode, 0)
        receipt = json.loads(run.stdout)
        self.assertFalse(receipt["qualified"])
        self.assertIn("certutil_evidence_rejected", receipt["issues"])
        self.assertFalse(receipt["cells"][-1]["pass"])
        self.assertEqual(receipt["cells"][-1]["qualification"], "failed")
        self.assertNotIn(self.PRIVATE, run.stdout + run.stderr)

    def test_certutil_proof_rejects_dry_text_wrong_provider_and_symlink(self):
        def fixture_change(case):
            def apply(rows, out):
                listing = out / "work/fips-certutil.listing"
                if case == "diagnostic":
                    listing.write_text(self.PRIVATE + "\n", encoding="utf-8")
                elif case == "symlink":
                    moved = out / "owned-duplicate"
                    listing.rename(moved)
                    listing.symlink_to(moved)
                else:
                    report = out / "work/fips-certutil.json"
                    content = json.loads(report.read_text())
                    owner = content["functions"][0]["module"]
                    owner["ino"] += 1
                    content["functions"][0]["target"]["object"] = dict(owner)
                    report.write_text(json.dumps(content), encoding="utf-8")
                return [json.dumps(row) for row in rows]
            return apply

        for case in ("diagnostic", "symlink", "different-provider"):
            with self.subTest(case=case):
                run = self.receipt(fixture_change(case))
                self.assertNotEqual(run.returncode, 0)
                self.assertIn("certutil_evidence_rejected", json.loads(run.stdout)["issues"])
                self.assertNotIn(self.PRIVATE, run.stdout + run.stderr)
                self.assertNotIn("1" * 40, run.stdout + run.stderr)

    def test_driver_report_contradicts_green_rows_but_retains_safe_diagnostics(self):
        def different_report(rows, out):
            target = out / "work/fips-c-single.json"
            report = json.loads(target.read_text())
            evidence = report["evidence"]
            evidence["gap_classes"]["observation"]["causes"].extend(
                ["loader_discovery", "skipped", self.PRIVATE])
            evidence["discovery"][0]["unobserved_windows"].append({"reason": self.PRIVATE})
            evidence["skipped"] = [{"name": "C_GetInfo", "reason": "function entry unavailable"},
                                   {"name": "C_GetInfo", "reason": self.PRIVATE}]
            evidence["loader_discovery"].update(benign_hits=2, state_read_failures=0,
                                               dlopen_timing={"known_pre_relocation": 1,
                                                              self.PRIVATE: 4})
            target.write_text(json.dumps(report), encoding="utf-8")
            return [json.dumps(row) for row in rows]

        run = self.receipt(different_report)
        self.assertNotEqual(run.returncode, 0)
        self.assertNotIn(self.PRIVATE, run.stdout + run.stderr)
        result = json.loads(run.stdout)
        self.assertIn("driver_evidence_rejected", result["issues"])
        self.assertFalse(result["qualified"])
        self.assertFalse(result["cells"][1]["pass"])
        self.assertEqual(result["cells"][1]["qualification"], "failed")
        evidence = result["cells"][1]["evidence"]
        self.assertEqual(evidence["observation_causes"], ["loader_discovery", "skipped", "vendor_interfaces"])
        self.assertEqual(evidence["unrecognized_observation_causes"], 1)
        self.assertEqual(evidence["unrecognized_window_reasons"], 1)
        self.assertEqual(evidence["skip_reasons"], {"function entry unavailable": 1})
        self.assertEqual(evidence["unrecognized_skip_rows"], 1)
        self.assertEqual(evidence["loader"]["benign_hits"], 2)
        self.assertEqual(evidence["loader"]["state_read_failures"], 0)
        self.assertEqual(evidence["loader"]["dlopen_timing"], {"known_pre_relocation": 1})

    def test_fips_receipt_fails_closed_without_echoing_untrusted_details(self):
        rows = lambda values: [json.dumps(row) for row in values]
        for change, code, bad_meta in (
                (None, 77, False), (None, 1, False), (None, 0, True),
                (lambda r, d: rows(r[:-1]), 0, False),
                (lambda r, d: rows([r[0], *r]), 0, False),
                (lambda r, d: rows([*r[:3], dict(r[-1], cell=self.PRIVATE)]), 0, False),
                (lambda r, d: rows([*r[:3], dict(r[-1], **{"pass": 1})]), 0, False),
                (lambda r, d: rows([*r[:3], dict(r[-1], **{"pass": False})]), 0, False),
                (lambda r, d: rows([*r[:3], dict(r[-1], qualification="nonqualifying")]), 0, False),
                (lambda r, d: [*rows(r[:3]), rows(r[-1:])[0][:-1] + ', "cell":"fips-certutil"}'], 0, False),
                (lambda r, d: [*rows(r[:3]), '{not json'], 0, False),
                (lambda r, d: ((d / "work/fips-certutil.json").unlink(), rows(r))[1], 0, False),
        ):
            with self.subTest(change=change, harness_rc=code, bad_meta=bad_meta):
                run = self.receipt(change, code, bad_meta)
                self.assertNotEqual(run.returncode, 0)
                self.assertFalse(json.loads(run.stdout)["qualified"])
                self.assertNotIn(self.PRIVATE, run.stdout + run.stderr)


if __name__ == "__main__":
    unittest.main()
