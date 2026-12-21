#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""ci-speed approach B fast-lane pins: branch filters, schedules, full inputs, skip gates, summary.

dev/v* working batches run lint, tests, contracts and privileged tests,
and skip coverage, packaging, upgrade-cells, the BPF guest matrix and the
shell self-tests of the scripts job. task/** pushes never start a full
workflow (split-proof.yml covers them); test/** keeps the full tier. The
skipped parts run on the daily schedule, on workflow_dispatch full=true
and at checkpoints; the skip-summary job names each with its last green
SHA. This suite pins every trigger, gate expression and the summary shape,
so a dropped exclusion, gate or summary line fails here rather than
silently restoring the flood or hiding a skip.
"""
import ast
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github/workflows"

FULL_PUSH_BRANCHES = ["**", "!split/**", "!task/**", "!integration/**"]
SPLIT_PUSH_BRANCHES = ["split/**", "task/**"]

# Run gated jobs unless this is a dev/v* working push or a default
# working-ref dispatch. PR, merge queue, schedule and explicit FULL stay full.
FULL_IF = ("!startsWith(github.ref, 'refs/heads/dev/v') || (github.event_name != 'push' "
           "&& (github.event_name != 'workflow_dispatch' || inputs.full == true))")
CI_FULL_IF = "needs.dedupe.outputs.tier == 'full'"
COVERAGE_IF = "needs.dedupe.outputs.run == 'true' && " + CI_FULL_IF
SUMMARY_IF = "needs.dedupe.outputs.run == 'true' && needs.dedupe.outputs.tier == 'fast'"
WORKING_PUSH = "github.event_name == 'push' && startsWith(github.ref, 'refs/heads/dev/v')"
WORKING_GROUP = WORKING_PUSH + " && format('work-{0}', github.ref) || format('run-{0}', github.run_id)"

CRON_SHAPE = re.compile(r"^[0-9]+ [0-9]+ \* \* \*$")

# Standalone workflow jobs carrying the full-route condition.
GATED_JOBS = (
    ("bpf-kernels.yml", "guest-load-checks"),
    ("bpf-kernels.yml", "gate1-build-check"),
    ("bpf-kernels.yml", "gate1-kernel-checks"),
    ("bpf-kernels.yml", "lib-kernel-cells"),
    ("upgrade-cells.yml", "package-v072"),
    ("upgrade-cells.yml", "upgrade-deb"),
    ("upgrade-cells.yml", "upgrade-rpm"),
    ("upgrade-cells.yml", "report-compat"),
    ("upgrade-cells.yml", "usr-local-shadow-deb"),
)

# Jobs that must never carry the fast lane (sampled: the always-run check
# jobs, the BPF host path, and every privileged-tests job).
UNGATED_JOBS = (
    ("ci.yml", "lint"),
    ("ci.yml", "tests"),
    ("ci.yml", "contracts"),
    ("ci.yml", "bpf-noninterference"),
    ("ci.yml", "audit"),
    ("bpf-kernels.yml", "kvm-probe"),
    ("bpf-kernels.yml", "bpf-load-build"),
    ("bpf-kernels.yml", "bpf-load-host"),
)


def load(name):
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))


def inner(condition):
    condition = condition.strip()
    if condition.startswith("${{") and condition.endswith("}}"):
        return condition[3:-2].strip()
    return condition


def check_branches(name, want):
    """The push branch list is exactly want (order matters)."""
    doc = load(name)
    got = doc[True]["push"].get("branches")
    if got != want:
        return [f"{name} push branches are {got}, want {want}"]
    return []


def check_no_push(name):
    doc = load(name)
    if "push" in (doc.get(True) or {}):
        return [f"{name} must have no push trigger"]
    return []


def check_schedule(name):
    doc = load(name)
    schedules = (doc.get(True) or {}).get("schedule") or []
    crons = [entry.get("cron") for entry in schedules
             if isinstance(entry, dict)]
    if len(crons) != 1 or not CRON_SHAPE.match(crons[0] or ""):
        return [f"{name} needs exactly one daily cron, got {crons}"]
    return []


def check_full_input(name, present):
    doc = load(name)
    inputs = (((doc.get(True) or {}).get("workflow_dispatch") or {})
              .get("inputs") or {})
    full = inputs.get("full")
    if present:
        if not isinstance(full, dict) or full.get("type") != "boolean" \
                or full.get("default") is not False:
            return [f"{name} needs a boolean full input defaulting to false"]
        return []
    if "full" in inputs:
        return [f"{name} must not take a full input"]
    return []


def check_job_if(name, job, want):
    """The job's if is exactly want (None means the key is absent)."""
    doc = load(name)
    got = doc["jobs"][job].get("if")
    got = None if got is None else inner(str(got))
    if got != want:
        return [f"{name}:{job} if is {got!r}, want {want!r}"]
    return []


def check_job_spans_fast_if(name, job):
    """No full-only condition is smuggled into an ungated job or its steps."""
    doc = load(name)
    if any(condition in str(doc["jobs"][job]) for condition in (FULL_IF, CI_FULL_IF)):
        return [f"{name}:{job} must not carry the fast lane"]
    return []


RUNTIME_FILES = ("ci.yml", "privileged-tests.yml", "bpf-kernels.yml",
                 "upgrade-cells.yml", "package-preview.yml", "split-proof.yml",
                 "daily-full-dispatch.yml")

SCRIPT_REF = re.compile(
    r"(?:^|[\s;&|(`$\"'=])((?:\./|\$GITHUB_WORKSPACE/)?scripts/"
    r"[A-Za-z0-9_./-]+\.(?:sh|py))(?![A-Za-z0-9_])")
GH_CALL = re.compile(r"(?:^|[\s;&|(`$\"'=])gh\s+(\S+)")
GH_API_ABSOLUTE = re.compile(r"gh\s+api\b[^|;]*repos/")
GH_API_VAR_URL = re.compile(r"gh\s+api\b[^|;]*?\$(\{?)([A-Za-z_][A-Za-z0-9_]*)\}?")
SHELL_ASSIGN = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)=[\"']?(repos/\S*)")
GH_MUTATING = re.compile(
    r"gh\s+workflow\s+run\b"
    r"|gh\s+api\b.*(?:-X\s+(?:POST|PUT|PATCH|DELETE)"
    r"|[\s\"']--method[\s=]+(?:POST|PUT|PATCH|DELETE))")


def check_job_script_checkout(name):
    """Every job that runs a repo-local script (or local action) checks
    out first. Every GitHub job starts in a fresh workspace; the workflow
    YAML being loaded does not populate it."""
    doc = load(name)
    problems = []
    for job, spec in (doc.get("jobs") or {}).items():
        if not isinstance(spec, dict):
            continue
        seen_checkout = False
        for step in spec.get("steps") or []:
            if not isinstance(step, dict):
                continue
            uses = str(step.get("uses") or "")
            if uses.startswith("actions/checkout@"):
                seen_checkout = True
                continue
            if uses.startswith("./") and not seen_checkout:
                problems.append(f"{name}:{job} uses local {uses} with no "
                                "checkout step before it")
            run = step.get("run")
            if not isinstance(run, str):
                continue
            for line in run.splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                for match in SCRIPT_REF.finditer(line):
                    if not seen_checkout:
                        problems.append(
                            f"{name}:{job} runs {match.group(1)} with no "
                            "checkout step before it")
    return problems


def check_gh_context(name):
    """gh calls in checkout-less jobs resolve the repo explicitly, and
    mutating gh calls always authenticate. `gh api` against an absolute
    repos/ path carries the repo in the URL; every other gh call in a job
    without a checkout needs -R/--repo on the call or GH_REPO in env.
    Reads on public repos work without a token (upgrade-cells relies on
    that); mutating calls (`gh workflow run`, non-GET `gh api`) need
    GH_TOKEN in job or workflow env."""
    doc = load(name)
    workflow_env = doc.get("env") or {}
    problems = []
    for job, spec in (doc.get("jobs") or {}).items():
        if not isinstance(spec, dict):
            continue
        steps = spec.get("steps") or []
        checkout = any(isinstance(step, dict)
                       and str(step.get("uses") or "").startswith("actions/checkout@")
                       for step in steps)
        env = dict(workflow_env)
        env.update(spec.get("env") or {})
        bodies = [str(step.get("run")) for step in steps
                  if isinstance(step, dict) and isinstance(step.get("run"), str)]
        repos_vars = set()
        for body in bodies:
            for line in body.splitlines():
                assigned = SHELL_ASSIGN.match(line)
                if assigned:
                    repos_vars.add(assigned.group(1))
        for body in bodies:
            for line in body.splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                for match in GH_CALL.finditer(line):
                    subcommand = match.group(1)
                    if not checkout and "GH_REPO" not in env:
                        absolute = GH_API_ABSOLUTE.search(line) is not None
                        if not absolute and subcommand == "api":
                            var = GH_API_VAR_URL.search(line)
                            absolute = var is not None and var.group(2) in repos_vars
                        if not absolute and "-R" not in line and "--repo" not in line:
                            problems.append(
                                f"{name}:{job} gh call needs -R/--repo "
                                f"without a checkout: {stripped[:80]}")
                    mutating = bool(GH_MUTATING.search(line))
                    if mutating and "GH_TOKEN" not in env:
                        problems.append(
                            f"{name}:{job} mutating gh call needs GH_TOKEN: "
                            f"{stripped[:80]}")
    return problems


def check_concurrency(name, group, cancel):
    doc = load(name)
    concurrency = doc.get("concurrency") or {}
    problems = []
    if concurrency.get("group") != group:
        problems.append(f"{name} concurrency group is "
                        f"{concurrency.get('group')!r}, want {group!r}")
    if concurrency.get("cancel-in-progress") != cancel:
        problems.append(f"{name} cancel-in-progress is "
                        f"{concurrency.get('cancel-in-progress')!r}, want {cancel!r}")
    return problems


EARLY_SOURCE_STEP = "Check pinned offline inputs and release runner inputs"
EARLY_SOURCE_TESTS = (
    ("tests/python/test_offline_dependencies.py",
     "OfflineDependenciesTests.test_maintained_recipe_matches_repository_inputs_and_both_shared_lock_identities"),
    ("tests/python/test_release_matrix_contract.py",
     "MatrixContract.test_every_runner_mode_declares_exactly_what_it_reads"),
)


def early_source_check_problems(steps):
    found = [i for i, step in enumerate(steps) if step.get("name") == EARLY_SOURCE_STEP]
    if len(found) != 1:
        return ["expected exactly one early release-input check"]
    index = found[0]
    if (index != 3 or not steps[0].get("uses", "").startswith("actions/checkout@")
            or "## UNRUN lanes" not in steps[1].get("run", "")
            or '>>"$GITHUB_ENV"' not in steps[2].get("run", "")
            or 'TMPDIR=$RUNNER_TEMP/private-tmp' not in steps[2].get("run", "")):
        return ["early release-input check must immediately follow checkout, scope and private TMPDIR"]
    step = steps[index]
    if step.get("shell") != "bash" or "if" in step or "continue-on-error" in step:
        return ["early release-input check must fail on both FAST and FULL with bash"]
    wanted = [f"python3 -IB {file} {selector}" for file, selector in EARLY_SOURCE_TESTS]
    if step.get("run", "").strip().splitlines() != wanted:
        return ["early release-input check must use both exact nonempty test selectors"]
    return []


class FastLaneTests(unittest.TestCase):
    def test_push_branches_exclude_split_and_task(self):
        for name in ("ci.yml", "privileged-tests.yml", "bpf-kernels.yml",
                     "upgrade-cells.yml"):
            with self.subTest(workflow=name):
                self.assertEqual(check_branches(name, FULL_PUSH_BRANCHES), [])

    def test_branch_check_catches_a_dropped_exclusion(self):
        self.assertEqual(check_branches("ci.yml", FULL_PUSH_BRANCHES), [])
        dropped = [branch for branch in FULL_PUSH_BRANCHES
                   if branch != "!task/**"]
        self.assertEqual(
            check_branches("ci.yml", dropped),
            [f"ci.yml push branches are {FULL_PUSH_BRANCHES}, want {dropped}"])

    def test_split_proof_covers_split_and_task(self):
        self.assertEqual(check_branches("split-proof.yml", SPLIT_PUSH_BRANCHES), [])

    def test_split_movecheck_uses_full_history_without_a_branch_fetch(self):
        steps = load("split-proof.yml")["jobs"]["movecheck"]["steps"]
        checkouts = [step for step in steps
                     if step.get("uses", "").startswith("actions/checkout@")]
        self.assertEqual(len(checkouts), 1)
        self.assertEqual(checkouts[0]["with"].get("fetch-depth"), 0)
        proof = [step for step in steps
                 if step.get("run") == "scripts/ci/split-proof.sh movecheck"]
        self.assertEqual(len(proof), 1)
        self.assertNotIn("if", proof[0])
        self.assertRegex(proof[0]["env"]["SPLIT_RANGE_PIN"], r"^[0-9a-f]{64}$")
        for step in steps:
            self.assertNotRegex(step.get("run", ""), r"\bgit\s+fetch\b")

    def test_split_scheduled_audit_checks_history_cold_and_advises_forward(self):
        workflow = load("split-proof.yml")
        self.assertEqual(len(workflow[True]["schedule"]), 1)
        self.assertEqual(workflow["concurrency"], {
            "group": "split-proof-${{ github.event_name }}-${{ github.ref }}",
            "cancel-in-progress": "${{ github.event_name == 'push' }}",
        })
        job = workflow["jobs"]["movecheck"]
        self.assertNotIn("if", job)
        historical, = [step for step in job["steps"] if step.get("run") == "scripts/ci/split-proof.sh movecheck"]
        self.assertNotIn("if", historical)
        self.assertEqual(historical["env"]["SPLIT_HISTORICAL_AUDIT"],
                         "${{ github.event_name == 'schedule' && 'full' || 'snapshot' }}")
        # Advisory forward policy (owner decision 2026-12-20): every pushed
        # edge is typed into the step summary, and only a false `Split:
        # pure-move` claim fails. The forward prover never runs as its own
        # blocking gate; it runs through the advisory wrapper after history.
        self.assertEqual([step for step in job["steps"]
                          if "scripts/ci/movecheck-forward.py" in step.get("run", "")], [])
        advisory, = [step for step in job["steps"]
                     if step.get("name") == "Advisory forward ownership over the pushed range"]
        self.assertNotIn("if", advisory)
        self.assertGreater(job["steps"].index(advisory),
                           job["steps"].index(historical))
        self.assertEqual(advisory["env"]["SPLIT_ADVISORY_BEFORE"],
                         "${{ github.event.before }}")
        self.assertEqual(advisory["env"]["SPLIT_ADVISORY_AFTER"],
                         "${{ github.sha }}")
        self.assertIn("scripts/ci/movecheck-advisory.py", advisory["run"])
        self.assertIn("--test-owner-tool", advisory["run"])
        self.assertIn('test -x "$owner"', advisory["run"])
        block = (WORKFLOWS / "split-proof.yml").read_text(encoding="utf-8")
        block = block.split("  movecheck:")[1].split("\n  ledger:")[0]
        self.assertIn("Split: pure-move", block)
        self.assertIn("advisory", block)
        self.assertIn("dev/v0.8.2", block)
        guard, = [step for step in job["steps"]
                  if "test_movecheck_historical_debt" in step.get("run", "")]
        self.assertIn("test_movecheck_advisory", guard["run"])
        self.assertIn("test_movecheck_git_hygiene", guard["run"])
        self.assertIn("scripts/ci/forward-test-owner/Cargo.toml", guard["run"])
        self.assertIn("test_native_test_only_routing", guard["run"])
        self.assertIn("test_native_ambiguous_test_loader_is_not_authority", guard["run"])
        self.assertEqual(guard["env"]["CARGO_TARGET_DIR"], "${{ github.workspace }}/target")

    def test_package_preview_has_no_push_trigger(self):
        self.assertEqual(check_no_push("package-preview.yml"), [])

    def test_daily_schedules(self):
        for name in ("ci.yml", "bpf-kernels.yml", "upgrade-cells.yml"):
            with self.subTest(workflow=name):
                self.assertEqual(check_schedule(name), [])

    def test_full_inputs(self):
        for name in ("ci.yml", "bpf-kernels.yml", "upgrade-cells.yml"):
            with self.subTest(workflow=name):
                self.assertEqual(check_full_input(name, True), [])
        for name in ("privileged-tests.yml", "package-preview.yml",
                     "split-proof.yml"):
            with self.subTest(workflow=name):
                self.assertEqual(check_full_input(name, False), [])

    def test_gated_jobs_carry_the_fast_lane(self):
        self.assertEqual(check_job_if("ci.yml", "coverage", COVERAGE_IF), [])
        self.assertEqual(check_job_if("ci.yml", "coverage-report-gate", CI_FULL_IF), [])
        for name, job in GATED_JOBS:
            with self.subTest(workflow=name, job=job):
                self.assertEqual(check_job_if(name, job, FULL_IF), [])

    def test_gate_check_catches_a_dropped_clause(self):
        self.assertEqual(check_job_if("ci.yml", "coverage", COVERAGE_IF), [])
        mutant = COVERAGE_IF.replace(" && " + CI_FULL_IF, "")
        self.assertEqual(
            check_job_if("ci.yml", "coverage", mutant),
            [f"ci.yml:coverage if is {COVERAGE_IF!r}, want {mutant!r}"])

    def test_ungated_jobs_stay_full(self):
        # The scripts job itself always runs (only its shell self-test
        # steps gate); its job-level if stays the plain dedupe gate.
        self.assertEqual(
            check_job_if("ci.yml", "scripts",
                         "needs.dedupe.outputs.run == 'true'"), [])
        for name, job in UNGATED_JOBS:
            with self.subTest(workflow=name, job=job):
                self.assertEqual(check_job_spans_fast_if(name, job), [])
        privileged = load("privileged-tests.yml")["jobs"]
        for job in privileged:
            with self.subTest(job=job):
                self.assertEqual(
                    check_job_spans_fast_if("privileged-tests.yml", job), [])

    def test_scripts_preflights_two_exact_tests_before_setup(self):
        steps = load("ci.yml")["jobs"]["scripts"]["steps"]
        self.assertEqual(early_source_check_problems(steps), [])
        for file, selector in EARLY_SOURCE_TESTS:
            with self.subTest(selector=selector):
                case, method = selector.split(".")
                source = ast.parse((ROOT / file).read_text(encoding="utf-8"))
                methods = [node for cls in source.body
                           if isinstance(cls, ast.ClassDef) and cls.name == case
                           for node in cls.body
                           if isinstance(node, ast.FunctionDef) and node.name == method]
                self.assertEqual(len(methods), 1, f"selector {selector} must name one real test")

    def test_scripts_preflight_refuses_missing_late_or_empty_checks(self):
        steps = load("ci.yml")["jobs"]["scripts"]["steps"]
        self.assertEqual(early_source_check_problems(steps), [])
        index = 3
        step = steps[index]
        first, second = step["run"].strip().splitlines()
        for name, mutant, reason in (
            ("removed", steps[:index] + steps[index + 1:], "exactly one"),
            ("after setup", steps[:index] + steps[index + 1:index + 2]
             + [step] + steps[index + 2:], "immediately follow"),
            ("typo", steps[:index] + [{**step, "run": f"{first}X\n{second}"}]
             + steps[index + 1:], "both exact nonempty"),
            ("empty selector", steps[:index] + [{**step, "run": f"{first.rsplit(' ', 1)[0]}\n{second}"}]
             + steps[index + 1:], "both exact nonempty"),
            ("full-only", steps[:index] + [{**step, "if": CI_FULL_IF}]
             + steps[index + 1:], "both FAST and FULL"),
        ):
            with self.subTest(change=name):
                self.assertIn(reason, "\n".join(early_source_check_problems(mutant)))

    def test_shell_self_test_steps_are_gated(self):
        steps = load("ci.yml")["jobs"]["scripts"]["steps"]
        gated = total = 0
        for step in steps:
            if not isinstance(step, dict) or not isinstance(step.get("run"), str):
                continue
            run = step["run"].strip()
            if run.endswith("--self-test") and ".sh --self-test" in run:
                total += 1
                if step.get("if") is not None and inner(str(step["if"])) == CI_FULL_IF:
                    gated += 1
            elif "--self-test" in run:
                self.assertNotIn(
                    CI_FULL_IF, str(step.get("if") or ""),
                    f"non-shell self-test must keep running: {run}")
        self.assertGreater(total, 0, "no shell self-test steps found")
        self.assertEqual(gated, total,
                         f"only {gated}/{total} shell self-tests are gated")

    def test_full_lanes_keep_running(self):
        steps = load("ci.yml")["jobs"]["scripts"]["steps"]
        full = [step for step in steps
                if isinstance(step, dict)
                and isinstance(step.get("run"), str)
                and ("scripts/verify-inspect-doctor.sh\n" in step["run"] + "\n"
                     or "verify-attach-e2e.sh --diagnose-skips" in step["run"]
                     or step["run"].strip() == "python3 -I scripts/check-known-failing.py")]
        self.assertEqual(len(full), 3, "full lanes changed shape")
        for step in full:
            self.assertNotIn(CI_FULL_IF, str(step.get("if") or ""))

    def test_skip_summary_job(self):
        doc = load("ci.yml")
        self.assertIn("skip-summary", doc["jobs"])
        self.assertEqual(
            check_job_if("ci.yml", "skip-summary", SUMMARY_IF), [])
        job = doc["jobs"]["skip-summary"]
        self.assertEqual(job.get("needs"), "dedupe")
        self.assertEqual(job.get("permissions"),
                         {"actions": "read", "contents": "read"})
        body = str(job["steps"])
        for marker in ("python3 -I scripts/ci/last-green.py",
                       '--branch "${GITHUB_REF#refs/heads/}"',
                       '--exclude-run "$GITHUB_RUN_ID"',
                       '--repo "$GITHUB_REPOSITORY"',
                       '--summary-file "$GITHUB_STEP_SUMMARY"'):
            self.assertIn(marker, body, f"summary lacks {marker!r}")

    def test_release_preview_skips_default_dev_dispatch(self):
        doc = load("ci.yml")
        got = inner(str(doc["jobs"]["release-preview"]["if"]))
        want = ("github.event_name == 'workflow_dispatch' "
                "&& inputs.delivery_task == 'checks' "
                "&& inputs.release_preview "
                "&& (!startsWith(github.ref, 'refs/heads/dev/v') "
                "|| inputs.full == true)")
        self.assertEqual(got, want)

    def test_daily_full_dispatcher(self):
        doc = load("daily-full-dispatch.yml")
        triggers = doc.get(True) or {}
        self.assertNotIn("push", triggers)
        self.assertNotIn("pull_request", triggers)
        self.assertEqual(check_schedule("daily-full-dispatch.yml"), [])
        self.assertIn("workflow_dispatch", triggers)
        self.assertEqual(
            check_concurrency("daily-full-dispatch.yml",
                              "daily-full-dispatch-${{ github.ref }}", True),
            [])
        self.assertEqual(
            (doc.get("permissions") or {}).get("actions"), "write")
        body = str(doc["jobs"]["dispatch"]["steps"])
        for marker in ("for workflow in ci.yml bpf-kernels.yml upgrade-cells.yml",
                       'gh workflow run "$workflow" --ref "$ref" -F full=true',
                       "git/ref/heads/$ref",
                       "retire this file",
                       "HTTP 404"):
            self.assertIn(marker, body, f"dispatcher lacks {marker!r}")


FAKE_GH = """#!/usr/bin/env python3
import os
import sys
with open(os.environ["GH_CALL_LOG"], "a", encoding="utf-8") as log:
    log.write(" ".join(sys.argv[1:]) + "\\n")
scenario = os.environ.get("GH_SCENARIO", "ok")
args = sys.argv[1:]
if args and args[0] == "api":
    if scenario in ("ok", "dispatch-fail"):
        print("abc123def456")
        sys.exit(0)
    messages = {
        "404": "gh: Not Found (HTTP 404)",
        "403": "gh: API rate limit exceeded for user (HTTP 403)",
        "500": "gh: Internal Server Error (HTTP 500)",
        "network": "failed to run external command: dial tcp: i/o timeout",
    }
    print(messages.get(scenario, "gh: boom"), file=sys.stderr)
    sys.exit(1)
if args[:2] == ["workflow", "run"]:
    if scenario == "dispatch-fail":
        print("gh: Unprocessable Entity (HTTP 422)", file=sys.stderr)
        sys.exit(1)
    sys.exit(0)
print(f"fake gh: unexpected call: {args}", file=sys.stderr)
sys.exit(2)
"""


def run_dispatcher_body(scenario):
    """Execute the committed dispatcher step body with a fake gh.

    Returns (returncode, stdout, stderr, summary text, gh call log).
    No network: every gh invocation is served by the fake."""
    body = load("daily-full-dispatch.yml")["jobs"]["dispatch"]["steps"][0]["run"]
    with tempfile.TemporaryDirectory(prefix="p11scope-dispatch-") as tmp:
        tmpdir = Path(tmp)
        bindir = tmpdir / "bin"
        bindir.mkdir()
        fake = bindir / "gh"
        fake.write_text(FAKE_GH, encoding="utf-8")
        fake.chmod(0o755)
        summary = tmpdir / "summary.md"
        summary.write_text("", encoding="utf-8")
        env = dict(os.environ)
        env.update(PATH=f"{bindir}{os.pathsep}{env['PATH']}",
                   GITHUB_REPOSITORY="o/r",
                   DEV_REF="dev/v0.8.2",
                   GITHUB_STEP_SUMMARY=str(summary),
                   RUNNER_TEMP=str(tmpdir),
                   GH_CALL_LOG=str(tmpdir / "calls.log"),
                   GH_SCENARIO=scenario)
        proc = subprocess.run(["bash", "-c", body], env=env,
                              capture_output=True, text=True, timeout=60)
        calls = ((tmpdir / "calls.log").read_text(encoding="utf-8")
                 if (tmpdir / "calls.log").exists() else "")
        return (proc.returncode, proc.stdout, proc.stderr,
                summary.read_text(encoding="utf-8"), calls)


class DispatcherBehaviorTests(unittest.TestCase):
    def test_ref_probe_404_skips_green(self):
        rc, out, _, summary, calls = run_dispatcher_body("404")
        self.assertEqual(rc, 0)
        self.assertIn("SKIP", out)
        self.assertIn("SKIP", summary)
        self.assertNotIn("workflow run", calls)

    def test_ref_probe_403_fails_red(self):
        rc, out, err, summary, calls = run_dispatcher_body("403")
        self.assertNotEqual(rc, 0)
        self.assertNotIn("SKIP", out + summary)
        self.assertIn("ref probe failed", out + err)
        self.assertNotIn("workflow run", calls)

    def test_ref_probe_500_fails_red(self):
        rc, _, _, summary, calls = run_dispatcher_body("500")
        self.assertNotEqual(rc, 0)
        self.assertNotIn("SKIP", summary)
        self.assertNotIn("workflow run", calls)

    def test_ref_probe_network_error_fails_red(self):
        rc, _, _, summary, calls = run_dispatcher_body("network")
        self.assertNotEqual(rc, 0)
        self.assertNotIn("SKIP", summary)
        self.assertNotIn("workflow run", calls)

    def test_dispatch_failure_fails_red(self):
        rc, _, _, _, _ = run_dispatcher_body("dispatch-fail")
        self.assertNotEqual(rc, 0)

    def test_happy_path_dispatches_all_three(self):
        rc, out, _, _, calls = run_dispatcher_body("ok")
        self.assertEqual(rc, 0)
        self.assertNotIn("SKIP", out)
        runs = [line for line in calls.splitlines()
                if line.startswith("workflow run ")]
        self.assertEqual(len(runs), 3)
        for line, workflow in zip(runs, ("ci.yml", "bpf-kernels.yml",
                                         "upgrade-cells.yml")):
            self.assertIn(workflow, line)
            self.assertIn("--ref dev/v0.8.2", line)
            self.assertIn("-F full=true", line)
            self.assertIn("-R o/r", line)

    def test_every_script_job_checks_out_first(self):
        for name in RUNTIME_FILES:
            with self.subTest(workflow=name):
                self.assertEqual(check_job_script_checkout(name), [])

    def test_every_gh_call_has_repo_and_token_context(self):
        for name in RUNTIME_FILES:
            with self.subTest(workflow=name):
                self.assertEqual(check_gh_context(name), [])

    def test_skip_summary_checkout_is_sparse_for_the_helper(self):
        steps = load("ci.yml")["jobs"]["skip-summary"]["steps"]
        checkouts = [step for step in steps
                     if isinstance(step, dict)
                     and str(step.get("uses") or "").startswith("actions/checkout@")]
        self.assertEqual(len(checkouts), 1)
        with_block = checkouts[0].get("with") or {}
        self.assertEqual(with_block.get("sparse-checkout"),
                         "scripts/ci/last-green.py")
        self.assertEqual(with_block.get("sparse-checkout-cone-mode"), False)

    def test_dispatcher_selects_repo_explicitly(self):
        steps = load("daily-full-dispatch.yml")["jobs"]["dispatch"]["steps"]
        body = str([step.get("run") for step in steps
                    if isinstance(step, dict)])
        self.assertIn('-R "$GITHUB_REPOSITORY"', body)

    def test_concurrency_groups(self):
        cancel = "${{ " + WORKING_PUSH + " }}"
        for name in ("ci", "bpf-kernels", "upgrade-cells"):
            with self.subTest(workflow=name):
                self.assertEqual(check_concurrency(
                    name + ".yml", name + "-${{ " + WORKING_GROUP + " }}", cancel), [])
        for name, group, cancel in (
                ("privileged-tests.yml", "privileged-tests-${{ github.run_id }}", False),
                ("package-preview.yml", "package-preview-${{ github.ref }}", True),
                ("split-proof.yml", "split-proof-${{ github.event_name }}-${{ github.ref }}",
                 "${{ github.event_name == 'push' }}")):
            with self.subTest(workflow=name):
                self.assertEqual(check_concurrency(name, group, cancel), [])

    def test_merge_qualification_is_never_the_light_push(self):
        for name in ("ci.yml", "privileged-tests.yml", "bpf-kernels.yml", "upgrade-cells.yml"):
            with self.subTest(workflow=name):
                triggers = load(name)[True]
                self.assertIn("pull_request", triggers)
                self.assertEqual(triggers["merge_group"], {"types": ["checks_requested"]})
                self.assertEqual(triggers["push"]["tags-ignore"], ["**"])
                self.assertIn("!integration/**", triggers["push"]["branches"])

    def test_full_check_names_require_the_actual_qualified_route(self):
        jobs = load("ci.yml")["jobs"]
        self.assertNotIn("coverage-report", jobs, "fallback IDs must never be the full context")
        report = jobs["coverage-report-gate"]
        self.assertEqual(report["needs"], ["dedupe", "coverage"])
        self.assertEqual(inner(report["name"]), CI_FULL_IF +
                         " && needs.coverage.result == 'success' && 'coverage-report' || 'coverage-report (not run)'")
        for (workflow, job) in GATED_JOBS:
            if workflow == "upgrade-cells.yml":
                self.assertEqual(inner(load(workflow)["jobs"][job]["name"]),
                                 f"({FULL_IF}) && '{job}' || '{job} (not requested)'")

    def test_full_kernel_check_names_preserve_expanded_contexts_only(self):
        jobs = load("bpf-kernels.yml")["jobs"]
        for fallback, stable in (("gate1-build-check", "bpf-load-gate1-build"),
                                 ("gate1-kernel-checks", "bpf-load-gate1-kernels"),
                                 ("guest-load-checks", "bpf-load-kernels"),
                                 ("lib-kernel-cells", "lib-cells-kernels")):
            with self.subTest(stable=stable):
                self.assertNotIn(stable, jobs)
                name = inner(jobs[fallback]["name"])
                self.assertTrue(name.endswith(f"|| '{fallback} (not requested)'"))
                if fallback == "gate1-build-check":
                    self.assertTrue(name.startswith(f"({FULL_IF}) && '{stable}'"))
                else:
                    self.assertIn(f"format('{stable} ({{0}})', matrix.kernel)", name)
        loads = inner(jobs["guest-load-checks"]["name"])
        self.assertIn("format('bpf-load-kernels ({0}, true, {1})', matrix.kernel, matrix.denial_branch)", loads)
        self.assertIn("(matrix.refusal_control || matrix.rocky) && format('bpf-load-kernels ({0}, true)', matrix.kernel)", loads)
        self.assertEqual(jobs["gate1-kernel-checks"]["needs"], "gate1-build-check")

    def test_runner_log_archive_preserves_failure_with_cancelled_fast_peers(self):
        body = load("ci.yml")["jobs"]["archive-log"]["steps"][0]["run"]
        with tempfile.TemporaryDirectory(prefix="p11scope-ci-log-") as temp:
            tmp = Path(temp)
            gh = tmp / "gh"
            gh.write_text("""#!/bin/bash
case "$*" in
  *'/jobs --jq '*'contracts-1'*) echo '1 2026-07-14T08:03:00Z failure' ;;
  *'/jobs --jq '*'contracts-2'*) echo '2 2026-07-14T08:03:00Z cancelled' ;;
  *'/jobs --jq '*'contracts-3'*) echo 'no usable job-id row' ;;
  *'/jobs/1/logs') echo 'first useful failure' ;;
  *) exit 1 ;;
esac
""", encoding="utf-8")
            gh.chmod(0o755)
            (tmp / "sleep").symlink_to("/bin/true")
            env = dict(os.environ, PATH=f"{tmp}{os.pathsep}{os.environ['PATH']}",
                       GITHUB_REPOSITORY="o/r", GITHUB_RUN_ID="42", RUNNER_TEMP=temp,
                       CHECK_TIER="fast", CHECK_JOBS="contracts-1 contracts-2")
            result = subprocess.run(["bash", "-e", "-o", "pipefail", "-c", body],
                                    env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            logs = tmp / "checks-logs"
            self.assertIn("first useful failure", (logs / "contracts-1.log").read_text())
            self.assertIn("cancelled", (logs / "contracts-2.cancelled.txt").read_text())
            self.assertFalse((logs / "contracts-2.log").exists())
            # FULL never silently treats a cancelled/missing peer as archived.
            full = tmp / "full"
            full.mkdir()
            result = subprocess.run(["bash", "-e", "-o", "pipefail", "-c", body],
                                    env=dict(env, CHECK_TIER="full", RUNNER_TEMP=str(full)),
                                    capture_output=True, text=True, timeout=30)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("contracts-2 (2) log fetch produced no content", result.stderr)

            # A nonempty but malformed list must give the typed diagnostic,
            # even under the runner's pipefail template, not die inside grep.
            malformed = tmp / "malformed"
            malformed.mkdir()
            result = subprocess.run(["bash", "-e", "-o", "pipefail", "-c", body],
                                    env=dict(env, CHECK_JOBS="contracts-3", RUNNER_TEMP=str(malformed)),
                                    capture_output=True, text=True, timeout=30)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("job contracts-3: no numeric job id among rows", result.stderr)
            self.assertEqual(list((malformed / "checks-logs").iterdir()), [])

            # The step's own shell options must also refuse a failed marker
            # write when a runner starts plain Bash.
            tee = tmp / "tee"
            tee.write_text("#!/bin/sh\necho 'test marker write refused' >&2\nexit 3\n",
                           encoding="utf-8")
            tee.chmod(0o755)
            failed_marker = tmp / "failed-marker"
            failed_marker.mkdir()
            result = subprocess.run(["bash", "-c", body],
                                    env=dict(env, CHECK_JOBS="contracts-2", RUNNER_TEMP=str(failed_marker)),
                                    capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 3, result.stdout + result.stderr)
            self.assertIn("test marker write refused", result.stderr)
            self.assertEqual(list((failed_marker / "checks-logs").iterdir()), [])

    def test_only_working_contract_shards_fail_fast(self):
        jobs = load("ci.yml")["jobs"]
        self.assertEqual(inner(jobs["contracts"]["strategy"]["fail-fast"]),
                         "needs.dedupe.outputs.tier == 'fast'")
        self.assertIs(jobs["coverage"]["strategy"]["fail-fast"], False)
        for name, job in GATED_JOBS:
            strategy = load(name)["jobs"][job].get("strategy")
            if strategy is not None:
                self.assertIs(strategy["fail-fast"], False)

    def test_cheap_checks_precede_expensive_toolchain_steps(self):
        jobs = load("ci.yml")["jobs"]
        scripts = [s.get("run", "") for s in jobs["scripts"]["steps"]]
        lint = [s.get("run", "") for s in jobs["lint"]["steps"]]
        for runs, cheap, expensive in (
                (scripts, "test_workflow_fast_lane.py", "rustup toolchain install"),
                (scripts, "test_hosted_delivery_dispatch.py", "rustup toolchain install"),
                (lint, "fmt --all -- --check", "install nightly")):
            with self.subTest(cheap=cheap):
                self.assertLess(next(i for i, step in enumerate(runs) if cheap in step),
                                next(i for i, step in enumerate(runs) if expensive in step))


if __name__ == "__main__":
    unittest.main()
