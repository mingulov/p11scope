#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""The rules of the CI workflows, and the plan and gate scripts behind them.

The rules are checked on the parsed workflows, never on their wording: what
runs, what is asked by a gate, what a stored key claims, how many runners one
commit takes and what a job is allowed to do.

    python3 -I tests/python/test_ci_reuse.py -v
"""

import ast
import importlib.util
import itertools
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PLAN = load("reuse_plan", "scripts/ci/reuse_plan.py")
GATE = load("reuse_gate", "scripts/ci/reuse_gate.py")
SHARDS = load("privileged_shards", "scripts/ci/privileged_shards.py")
TABLE = json.loads((ROOT / "scripts/ci/reuse-groups.json").read_text())


def parse(name):
    document = yaml.safe_load((WORKFLOWS / name).read_text())
    # YAML reads the key `on` as true.
    document["on"] = document.pop(True, document.get("on"))
    return document


ALL = {path.name: parse(path.name) for path in sorted(WORKFLOWS.glob("*.yml"))}
# The workflows that test a commit and reuse earlier results.
REUSING = {name: ALL[f"{name}.yml"] for name in TABLE["workflows"]}
TRACKED = sorted(subprocess.run(["git", "-C", str(ROOT), "ls-files"], check=True,
                                capture_output=True, text=True).stdout.splitlines())


def called(job):
    """The local workflow a job calls, or None."""
    uses = job.get("uses", "")
    return uses.rsplit("/", 1)[1] if uses.startswith("./.github/workflows/") else None


def needs(job):
    wanted = job.get("needs", [])
    return [wanted] if isinstance(wanted, str) else list(wanted)


def files_of(workflow, job_id):
    """(workflow file, job) pairs behind one job, a called workflow expanded."""
    job = ALL[f"{workflow}.yml"]["jobs"][job_id]
    name = called(job)
    if name is None:
        return [(f"{workflow}.yml", job)]
    return [(name, inner) for inner in ALL[name]["jobs"].values()]


def steps_of(workflow, job_id):
    return [(name, step) for name, job in files_of(workflow, job_id)
            for step in job.get("steps", [])]


class Plan(unittest.TestCase):
    TABLE = {
        "sets": {"known": ["docs/**"], "test_only": ["src/**/*tests/**"]},
        "variants": {"campaign": ["default", "long", "all"]},
        "workflows": {"w": {
            "gates": {"gate": ["code", "all"], "gate-full": ["full"]},
            "groups": {
                "code": {"jobs": ["build"], "include": ["src/**"], "exclude": ["@test_only"],
                         "variant": ["campaign"], "job_names": ["build", "check-1"]},
                "all": {"jobs": ["test"], "include": ["**"]},
                "full": {"jobs": ["full"], "include": ["src/**"], "on_request": True},
            }}},
    }
    ENTRIES = {"src/a.rs": "100644 aa", "src/x/tests/t.rs": "100644 bb", "docs/d.md": "100644 cc"}

    def plan(self, entries=None, lookup=lambda group, key: None, **options):
        return PLAN.plan(self.TABLE, "w", entries or self.ENTRIES, lookup, **options)

    def keys_after(self, path, content="100644 ff"):
        before = self.plan()["keys"]
        after = self.plan({**self.ENTRIES, path: content})["keys"]
        return {name for name in before if before[name] != after[name]}

    def test_without_a_stored_key_every_requested_group_runs(self):
        result = self.plan()
        self.assertEqual(result["state"], {"code": "run", "all": "run", "full": "off"})
        self.assertEqual(result["gates"], {"gate": "run", "gate-full": "off"})

    def test_a_stored_key_covers_the_group_and_names_the_run(self):
        result = self.plan(lookup=lambda group, key: 7)
        self.assertEqual(result["state"], {"code": "covered", "all": "covered", "full": "off"})
        self.assertEqual(result["covered_by"], {"code": 7, "all": 7})
        self.assertEqual(result["gates"]["gate"], "covered")

    def test_reuse_off_runs_although_a_key_is_stored(self):
        result = self.plan(lookup=lambda group, key: 7, reuse=False)
        self.assertEqual(result["state"]["code"], "run")

    def test_only_enable_and_idle(self):
        only = self.plan(only=["full"])
        self.assertEqual(only["state"], {"code": "off", "all": "off", "full": "run"})
        self.assertEqual(only["gates"], {"gate": "off", "gate-full": "run"})
        self.assertEqual(self.plan(enable=["full"])["state"]["full"], "run")
        self.assertEqual(set(self.plan(idle=True)["state"].values()), {"off"})
        with self.assertRaises(ValueError):
            self.plan(only=["nothing"])

    def test_a_key_follows_the_paths_of_its_group_only(self):
        self.assertEqual(self.keys_after("src/a.rs"), {"code", "all", "full"})
        self.assertEqual(self.keys_after("src/x/tests/t.rs"), {"all", "full"})
        self.assertEqual(self.keys_after("docs/d.md"), {"all"})
        self.assertEqual(self.keys_after("src/a.rs", "100755 aa"), {"code", "all", "full"})

    def test_a_path_that_no_group_names_changes_every_key(self):
        self.assertEqual(self.keys_after("new-folder/file"), {"code", "all", "full"})

    def test_a_kept_path_is_an_input_although_a_set_excludes_it(self):
        group = {"include": ["src/**"], "exclude": ["@test_only"], "keep": ["src/x/tests/**"]}
        self.assertEqual(PLAN.group_paths(self.TABLE, group, ["src/x/tests/t.rs", "src/y/tests/u.rs"]),
                         ["src/x/tests/t.rs"])

    def test_a_variant_changes_the_key(self):
        default = self.plan(variants={"campaign": "default"})["keys"]
        long = self.plan(variants={"campaign": "long"})["keys"]
        self.assertNotEqual(default["code"], long["code"])
        self.assertEqual(default["all"], long["all"])

    def test_a_product_input_that_the_table_calls_test_only_is_found(self):
        depinfo = (f"{ROOT}/target/p11scope: {ROOT}/src/main.rs {ROOT}/src/x/tests/t.rs /usr/lib/a\n"
                   f"{ROOT}/src/main.rs:\n")
        self.assertEqual(PLAN.test_only_inputs(TABLE, depinfo, ROOT), ["src/x/tests/t.rs"])


class Proof(unittest.TestCase):
    """A stored key only points at a run; the run has to prove it."""

    TABLE = Plan.TABLE
    ENTRIES = Plan.ENTRIES
    OTHER = {**Plan.ENTRIES, "src/a.rs": "100644 ee"}
    KEY = PLAN.group_key(Plan.TABLE, "w", "code", Plan.ENTRIES, {})
    NAME = PLAN.artifact_name("w", "code", KEY)

    def run_record(self, run_id=11, entries=None, **changes):
        finished = f"2026-10-01T00:00:{run_id:02d}Z"
        record = {"id": run_id, "path": ".github/workflows/w.yml", "event": "push",
                  "repository": {"id": 5}, "head_repository": {"id": 5},
                  "head_sha": f"{run_id:040x}",
                  "jobs": [{"name": "build", "conclusion": "success", "completed_at": finished},
                           {"name": "check-1", "conclusion": "success", "completed_at": finished},
                           {"name": "gate", "conclusion": "failure", "completed_at": finished}],
                  "entries": entries or self.ENTRIES}
        record.update(changes)
        return record

    def artifact(self, run_id=11, **changes):
        run = {"id": run_id, "repository_id": 5, "head_repository_id": 5}
        run.update(changes.pop("run", {}))
        return {"name": self.NAME, "expired": False, "workflow_run": run,
                "created_at": f"2026-10-01T00:00:{run_id:02d}Z", **changes}

    def red(self, run_id, **changes):
        return self.artifact(run_id, **{"name": "red-" + self.NAME, **changes})

    def api(self, runs, artifacts=None, broken=None, truncated=False, page=100):
        records = {record["id"]: record for record in runs}
        if artifacts is None:
            artifacts = [self.artifact(run_id) for run_id in records]

        def answer(path):
            if broken and broken in path:
                raise subprocess.CalledProcessError(1, "gh")
            if "/actions/artifacts?" in path:
                name = path.split("name=")[1].split("&")[0]
                return {"artifacts": [one for one in artifacts if one["name"] == name]}
            if "/git/trees/" in path:
                record = records[int(path.split("/git/trees/")[1].split("?")[0], 16)]
                tree = [{"path": name, "mode": value.split()[0], "sha": value.split()[1],
                         "type": "blob"} for name, value in record["entries"].items()]
                return {"truncated": truncated,
                        "tree": tree + [{"path": "src", "mode": "040000", "sha": "f", "type": "tree"}]}
            record = records[int(path.split("/actions/runs/")[1].split("/")[0])]
            if "/jobs?" in path:
                number = int(path.rsplit("page=", 1)[1])
                return {"total_count": len(record["jobs"]),
                        "jobs": record["jobs"][(number - 1) * page:number * page]}
            return {key: value for key, value in record.items() if key not in ("jobs", "entries")}
        return answer

    def lookup(self, api, repository_id="5", variants=None):
        return PLAN.covering_run(api, "o/r", repository_id, self.TABLE, "w", "code",
                                 self.ENTRIES, variants or {})

    def test_a_green_group_of_the_same_content_covers(self):
        # Another job of that run failed; this group did not.
        self.assertEqual(self.lookup(self.api([self.run_record()])), 11)
        self.assertEqual(self.lookup(self.api([self.run_record(event="schedule")], page=1)), 11)

    def test_a_marker_from_another_workflow_does_not_cover(self):
        for path in (".github/workflows/other.yml", ".github/workflows/w.yml.bak"):
            self.assertIsNone(self.lookup(self.api([self.run_record(path=path)])), path)

    def test_a_marker_from_a_red_or_unfinished_group_does_not_cover(self):
        for conclusion in ("failure", "cancelled", "skipped", None):
            jobs = [{"name": "build", "conclusion": "success"},
                    {"name": "check-1", "conclusion": conclusion}]
            with self.subTest(conclusion=conclusion):
                self.assertIsNone(self.lookup(self.api([self.run_record(jobs=jobs)])))
        self.assertIsNone(self.lookup(self.api([self.run_record(jobs=[
            {"name": "build", "conclusion": "success"}])])))

    def test_a_newer_failure_of_the_same_content_withdraws_the_green(self):
        green = self.artifact(11)  # its jobs finished at second 11
        for label, red, covered in (
                ("older failure", self.red(9), 11),
                ("newer failure", self.red(12), None),
                ("same moment", self.red(9, created_at="2026-10-01T00:00:11Z"), None),
                ("undated failure", self.red(9, created_at=None), None),
                ("a fork's failure", self.red(12, run={"head_repository_id": 6}), 11)):
            with self.subTest(label=label):
                self.assertEqual(self.lookup(self.api([self.run_record()], [green, red])), covered)
        api = self.api([self.run_record()], [green], broken="name=red-")
        self.assertIsNone(self.lookup(api))

    def test_every_job_has_to_be_newer_than_a_failure_of_another_run(self):
        """One repeated job does not make its group new, although the marker is stored anew."""
        green = self.artifact(11, created_at="2026-10-01T00:00:30Z")
        red = self.red(9, created_at="2026-10-01T00:00:20Z")
        record = self.run_record()
        self.assertIsNone(self.lookup(self.api([record], [green, red])))
        record["jobs"][0]["completed_at"] = "2026-10-01T00:00:25Z"
        self.assertIsNone(self.lookup(self.api([record], [green, red])))
        record["jobs"][1]["completed_at"] = "2026-10-01T00:00:26Z"
        self.assertEqual(self.lookup(self.api([record], [green, red])), 11)
        record["jobs"][1]["completed_at"] = None
        self.assertIsNone(self.lookup(self.api([record], [green, red])))

    def test_the_repeated_failed_jobs_of_a_run_count_against_its_own_failure(self):
        """The newest attempt's job results are the proof; a carried-over job keeps its time."""
        green = self.artifact(11, created_at="2026-10-01T00:00:30Z")
        own = self.red(11, created_at="2026-10-01T00:00:20Z")
        record = self.run_record()
        record["jobs"][1]["completed_at"] = "2026-10-01T00:00:25Z"
        self.assertEqual(self.lookup(self.api([record], [green, own])), 11)

    def test_a_failure_under_any_campaign_withdraws_every_campaign(self):
        values = ("default", "long", "all")
        keys = {value: PLAN.group_key(self.TABLE, "w", "code", self.ENTRIES, {"campaign": value})
                for value in values}
        for asked, failed in itertools.product(values, values):
            green = self.artifact(11, name=PLAN.artifact_name("w", "code", keys[asked]))
            for red_run, covered in ((12, None), (9, 11)):
                with self.subTest(asked=asked, failed=failed, red=red_run):
                    red = self.red(red_run, name=PLAN.red_name("w", "code", keys[failed]))
                    api = self.api([self.run_record()], [green, red])
                    # The proof recomputes the key of the asked campaign.
                    self.assertEqual(self.lookup(api, variants={"campaign": asked}), covered)

    def test_a_marker_whose_key_does_not_belong_to_its_commit_does_not_cover(self):
        self.assertIsNone(self.lookup(self.api([self.run_record(entries=self.OTHER)])))
        self.assertIsNone(self.lookup(self.api([self.run_record()], truncated=True)))

    def test_a_pull_request_run_or_another_repository_does_not_cover(self):
        for changes in ({"event": "pull_request"}, {"event": "merge_group"},
                        {"head_repository": {"id": 6}}, {"repository": {"id": 6}}):
            with self.subTest(changes=changes):
                self.assertIsNone(self.lookup(self.api([self.run_record(**changes)])))

    def test_an_artifact_of_a_fork_or_expired_or_renamed_is_not_followed(self):
        for artifact in (self.artifact(run={"head_repository_id": 6}), self.artifact(expired=True),
                         self.artifact(name="other"), {"name": self.NAME, "expired": False}):
            self.assertIsNone(self.lookup(self.api([self.run_record()], artifacts=[artifact])))

    def test_an_older_proof_counts_when_the_newest_marker_fails(self):
        runs = [self.run_record(11), self.run_record(12, path=".github/workflows/other.yml")]
        self.assertEqual(self.lookup(self.api(runs)), 11)

    def test_an_api_error_means_run(self):
        for broken in ("/artifacts?", "/actions/runs/11", "/jobs?", "/git/trees/"):
            with self.subTest(broken=broken):
                self.assertIsNone(self.lookup(self.api([self.run_record()], broken=broken)))
        self.assertIsNone(self.lookup(self.api([self.run_record()]), repository_id=""))
        self.assertIsNone(self.lookup(lambda path: {}))


class Gate(unittest.TestCase):
    TABLE = {"workflows": {"w": {
        "gates": {"gate": ["a", "b", "extra"]},
        "groups": {"a": {"jobs": ["a1", "a2"]}, "b": {"jobs": ["b"]},
                   "extra": {"jobs": ["x"], "optional": True}},
        "support": {"build": ["a", "b"]},
    }}}
    RUN = {"a": "run", "b": "run", "extra": "off"}

    def judge(self, state=None, **results):
        everything = {"plan": "success", "build": "success", "a1": "success", "a2": "success",
                      "b": "success", "x": "skipped"}
        everything.update(results)
        needed = {name: {"result": value} for name, value in everything.items() if value}
        return GATE.judge(self.TABLE, "w", "gate", state or self.RUN, needed)

    def test_all_green(self):
        self.assertEqual(self.judge(), (["a", "b"], []))

    def test_a_failed_cancelled_skipped_or_missing_job_is_red_and_stores_no_key(self):
        for result in ("failure", "cancelled", "skipped", None):
            with self.subTest(result=result):
                green, problems = self.judge(a2=result)
                self.assertEqual(green, ["b"])
                self.assertTrue(problems)

    def test_a_covered_group_is_green_without_running_and_stores_nothing(self):
        state = {**self.RUN, "a": "covered"}
        self.assertEqual(self.judge(state, a1="skipped", a2="skipped"), (["b"], []))
        self.assertTrue(self.judge(state, a1="failure", a2="skipped")[1])

    def test_a_required_group_that_was_not_requested_is_red(self):
        self.assertTrue(self.judge({**self.RUN, "b": "off"}, b="skipped")[1])

    def test_a_requested_optional_group_counts(self):
        state = {**self.RUN, "extra": "run"}
        self.assertEqual(self.judge(state, x="success"), (["a", "b", "extra"], []))
        self.assertTrue(self.judge(state, x="skipped")[1])

    def test_a_failed_plan_is_red(self):
        self.assertEqual(self.judge(plan="failure"), ([], ["plan: failure"]))

    def test_a_failed_build_is_red_and_stores_no_key(self):
        green, problems = self.judge(build="failure")
        self.assertEqual(green, [])
        self.assertTrue(problems)

    def test_only_a_failure_marks_a_group_red(self):
        def red(state=None, **results):
            needed = {name: {"result": value} for name, value in results.items()}
            return GATE.failed(self.TABLE, "w", "gate", state or self.RUN, needed)

        self.assertEqual(red(a1="failure", b="success"), ["a"])
        self.assertEqual(red(build="failure", a1="skipped", b="skipped"), ["a", "b"])
        self.assertEqual(red(a1="cancelled", b="skipped"), [])
        self.assertEqual(red({**self.RUN, "a": "covered"}, a1="failure"), [])

    def test_a_job_the_table_does_not_know_is_red(self):
        self.assertTrue(self.judge(newjob="success")[1])

    def test_the_command_writes_one_marker_and_output_per_green_group(self):
        with tempfile.TemporaryDirectory() as folder:
            needed = {name: {"result": "success"} for name in ("plan", "release-build", "full")}
            output = Path(folder, "output")
            environment = {**os.environ, "NEEDS": json.dumps(needed), "GITHUB_OUTPUT": str(output),
                           "PLAN_STATE": json.dumps({"full": "run"})}
            done = subprocess.run(
                [sys.executable, "-I", str(ROOT / "scripts/ci/reuse_gate.py"), "--workflow",
                 "privileged-tests", "--gate", "gate-full", "--markers", str(Path(folder, "m"))],
                env=environment, capture_output=True, text=True)
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            self.assertEqual(output.read_text(), "green_full=true\n")
            self.assertTrue(Path(folder, "m", "full.txt").is_file())


TRACKED_SET = set(TRACKED)
TARGETS = {Path(path).stem: path for path in TRACKED if re.fullmatch(r"tests/[^/]+\.rs", path)}
# Files that name tests and tools without running them. Nothing is followed
# from the list of release contents, the suite registry or the known failures;
# from the lib runner, which lists the cells it leaves to other jobs, only
# scripts are.
DATA_LISTS = {"scripts/runner_inputs.py", "scripts/run-python-suites.py",
              "scripts/check-known-failing.py"}
LABEL_LISTS = {"scripts/run-privileged-lib-tests.sh"}
ONLY_FOR = re.compile(r"(?:fromJSON\(needs\.plan\.outputs\.state\)\.\w+ == 'run'(?: \|\| )?)+")


def code_of(text, source):
    """The parts of a file that act: no comments and no docstrings."""
    if source.endswith(".py"):
        tree = ast.parse(text)
        docstrings = {id(node.value) for node in ast.walk(tree)
                      if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)}
        parts = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                parts += [f"import {alias.name}" for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                parts.append(f"import {node.module}")
            elif isinstance(node, ast.Constant) and isinstance(node.value, str) \
                    and id(node) not in docstrings:
                parts.append(node.value)
        return "\n".join(parts)
    if source.endswith(".c"):
        text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    comment = "//" if source.endswith((".rs", ".c")) else "#"
    return "\n".join(line for line in text.splitlines()
                     if not line.lstrip().startswith(comment))


def named_in(text, source=""):
    """The tracked files that a step or a source file names, by any route."""
    text = code_of(text, source)
    wanted = [ref.rstrip("./") for ref in
              re.findall(r"(?:scripts|tests|crates|deploy)/[A-Za-z0-9_./-]+", text)]
    # cargo test targets: `--test NAME` and `NAME:test` lists.
    for name in re.findall(r"--test[= ]+[\"']?([a-z0-9_]+)", text) + \
            re.findall(r"(?<![\w./:-])([a-z0-9_]+)::?[a-z0-9_]+", text):
        wanted += [TARGETS.get(name, "")]
    here = os.path.dirname(source)
    if source.endswith((".py", ".sh")):
        beside = [here, "scripts", "scripts/ci"]
        files = re.findall(r"([A-Za-z0-9_.-]+\.(?:py|sh))\b", text)
        files += [f"{module}.py" for module in
                  re.findall(r"(?m)^\s*(?:from|import) ([A-Za-z0-9_]+)", text)]
        wanted += [f"{folder}/{file}" for file in files for folder in beside]
    if source.endswith((".rs", ".c")):
        relative = re.findall(r'(?:#\[path = |include(?:_str|_bytes)?!\(\s*|#include )"([^"]+)"', text)
        for module in re.findall(r"(?m)^\s*(?:pub(?:\([a-z]+\))? )?mod ([a-z0-9_]+);", text):
            stem = source[:-3]
            relative += [f"{module}.rs", f"{module}/mod.rs",
                         f"{os.path.basename(stem)}/{module}.rs"]
        wanted += [os.path.normpath(os.path.join(here, ref)) for ref in relative]
    return {path for path in wanted if path in TRACKED_SET}


def inputs_of(workflow, spec, group):
    """Everything the jobs of one group, and the jobs that build for it, read."""
    jobs = list(spec["groups"][group]["jobs"])
    jobs += [job for job, users in spec["support"].items() if group in users]
    found = set()
    for job in jobs:
        for _file, step in steps_of(workflow, job):
            condition = step.get("if", "")
            if ONLY_FOR.fullmatch(condition) and f".{group} ==" not in condition:
                continue  # the step runs only when other groups do
            found |= named_in(step.get("run", ""))
            found |= named_in(json.dumps([step.get("with", {}), step.get("env", {})]))
    queue = sorted(found)
    while queue:
        path = queue.pop()
        if path in DATA_LISTS or not path.endswith((".sh", ".py", ".rs", ".c")):
            continue
        more_found = named_in((ROOT / path).read_text(errors="replace"), path)
        if path in LABEL_LISTS:
            more_found = {more for more in more_found if more.startswith("scripts/")}
        for more in more_found - found:
            found.add(more)
            queue.append(more)
    return found


class Table(unittest.TestCase):
    def test_every_tracked_file_is_named_by_a_group_or_known(self):
        self.assertEqual(PLAN.unnamed(TABLE, TRACKED), [])

    def test_a_changed_schema_text_repeats_no_root_group_and_a_changed_schema_does(self):
        """The code reads the schemas; their Markdown descriptions are documents."""
        texts = [path for path in TRACKED if path.startswith("docs/schema/") and path.endswith(".md")]
        schemas = [path for path in TRACKED if path.startswith("docs/schema/") and path.endswith(".json")]
        self.assertTrue(texts and schemas)
        entries = {path: "100644 before" for path in TRACKED}
        for name in TABLE["workflows"]["privileged-tests"]["groups"]:
            def key(changed):
                return PLAN.group_key(TABLE, "privileged-tests", name,
                                      {**entries, changed: "100644 after"}, {})
            stored = PLAN.group_key(TABLE, "privileged-tests", name, entries, {})
            with self.subTest(group=name):
                self.assertEqual([path for path in texts if key(path) != stored], [])
                self.assertEqual([path for path in schemas if key(path) == stored], [])

    def test_every_group_holds_what_its_jobs_really_use(self):
        """A key that misses an input would call a changed job covered."""
        for workflow, spec in TABLE["workflows"].items():
            for name, group in spec["groups"].items():
                if "**" in group["include"]:
                    continue
                with self.subTest(workflow=workflow, group=name):
                    used = inputs_of(workflow, spec, name)
                    self.assertEqual(sorted(used - set(PLAN.group_paths(TABLE, group, TRACKED))), [])

    def test_the_input_search_follows_every_route_a_job_uses(self):
        """Without this the check above could pass by finding nothing."""
        specs = TABLE["workflows"]
        for workflow, group, path in (
                ("privileged-tests", "installed", "tests/inventory_identity.rs"),  # target:test list
                ("privileged-tests", "kernels", "tests/run_tree.rs"),  # --test
                ("privileged-tests", "installed", "crates/discover/tests/fixture/version_matrix.c"),
                ("ci", "bpf_noninterference", "scripts/_loader.py"),  # import
                ("ci", "bpf_noninterference", "scripts/offline-dependencies.py")):  # file name
            with self.subTest(path=path):
                self.assertIn(path, inputs_of(workflow, specs[workflow], group))

    def test_the_campaigns_of_the_table_are_those_of_the_workflow(self):
        document = ALL["privileged-tests.yml"]
        options = document["on"]["workflow_dispatch"]["inputs"]["campaign"]["options"]
        self.assertEqual(TABLE["variants"]["campaign"], options)
        for name, group in TABLE["workflows"]["privileged-tests"]["groups"].items():
            passed = any("campaign" in document["jobs"][job].get("with", {}) for job in group["jobs"])
            with self.subTest(group=name):
                self.assertEqual("campaign" in group.get("variant", []), passed)

    def test_every_group_holds_its_own_workflow_files(self):
        for workflow, spec in TABLE["workflows"].items():
            for name, group in spec["groups"].items():
                wanted = PLAN.matcher(PLAN.expand(TABLE, group["include"]))
                files = {f"{workflow}.yml"}
                for job in group["jobs"]:
                    files |= {file for file, _job in files_of(workflow, job)}
                with self.subTest(workflow=workflow, group=name):
                    self.assertEqual([f for f in files if not wanted(f".github/workflows/{f}")], [])


def job_names(workflow, job_id):
    """The names GitHub reports for one job of a workflow."""
    def rows(job):
        matrix = job.get("strategy", {}).get("matrix")
        if matrix is None:
            return [{}]
        axes = {key: value for key, value in matrix.items() if key != "include"}
        found = [dict(zip(axes, values)) for values in itertools.product(*axes.values())] if axes else []
        return found + matrix.get("include", [])

    def named(key, job):
        template = job.get("name", key)
        for row in rows(job):
            name = template
            for axis, value in row.items():
                name = name.replace("${{ matrix.%s }}" % axis, str(value))
            yield name

    job = ALL[f"{workflow}.yml"]["jobs"][job_id]
    if called(job) is None:
        return list(named(job_id, job))
    prefix = job.get("name", job_id)
    return [f"{prefix} / {name}" for key, inner in ALL[called(job)]["jobs"].items()
            for name in named(key, inner)]


class Workflows(unittest.TestCase):
    def test_a_proof_asks_for_the_names_the_jobs_of_the_group_really_have(self):
        for workflow, spec in TABLE["workflows"].items():
            for name, group in spec["groups"].items():
                wanted = [one for job in group["jobs"] for one in job_names(workflow, job)]
                with self.subTest(workflow=workflow, group=name):
                    self.assertEqual(group["job_names"], wanted)
                    self.assertEqual(len(set(wanted)), len(wanted))
                    self.assertNotIn("${{", " ".join(wanted))

    def test_checks_that_change_without_a_change_of_the_code_are_never_reused(self):
        """Advisory databases move on their own."""
        advisory = re.compile(r"^[^#\n]*(cargo[^\n]* audit\b|check[^\n]* advisories\b|advisories\.sh)", re.M)
        where = {(name, job) for name, document in ALL.items()
                 for job, spec in document["jobs"].items() for step in spec.get("steps", [])
                 if advisory.search(step.get("run", ""))}
        self.assertEqual(where, {("ci.yml", "advisories"), ("package-preview.yml", "validate")})
        groups = TABLE["workflows"]["ci"]["groups"]
        self.assertIs(groups["advisories"]["reuse"], False)
        self.assertIn("advisories", TABLE["workflows"]["ci"]["gates"]["gate"])
        script = (ROOT / "scripts/ci/advisories.sh").read_text()
        self.assertEqual(len(re.findall(r"^cargo [^\n]*\baudit$", script, re.M)), 1)
        self.assertEqual(len(re.findall(r"^cargo [^\n]*check advisories$", script, re.M)), 2)


    def test_every_job_is_the_plan_a_gate_in_a_group_a_build_or_named_as_exempt(self):
        for workflow, spec in TABLE["workflows"].items():
            grouped = [job for group in spec["groups"].values() for job in group["jobs"]]
            self.assertEqual(len(grouped), len(set(grouped)), "a job in two groups")
            expected = {"plan", *spec["gates"], *grouped, *spec["support"], *spec["exempt"]}
            with self.subTest(workflow=workflow):
                self.assertEqual(set(REUSING[workflow]["jobs"]), expected)

    def test_each_gate_asks_every_job_of_its_groups(self):
        for workflow, spec in TABLE["workflows"].items():
            for gate, members in spec["gates"].items():
                job = REUSING[workflow]["jobs"][gate]
                wanted = {"plan"}
                for name in members:
                    wanted.update(spec["groups"][name]["jobs"])
                wanted.update(job for job, users in spec["support"].items()
                              if set(users) & set(members))
                with self.subTest(workflow=workflow, gate=gate):
                    self.assertEqual(set(needs(job)), wanted)
                    self.assertIn(f"--workflow {workflow} --gate {gate} ",
                                  " ".join(step.get("run", "") for step in job["steps"]))
        in_gates = lambda spec: sorted(name for members in spec["gates"].values() for name in members)
        for workflow, spec in TABLE["workflows"].items():
            self.assertEqual(in_gates(spec), sorted(spec["groups"]), workflow)

    def test_each_gate_stores_the_key_of_every_group_it_can_reuse(self):
        """And the red marker that withdraws it when the same content fails."""
        for workflow, spec in TABLE["workflows"].items():
            for gate, members in spec["gates"].items():
                stored = {"green": {}, "red": {}}
                for step in REUSING[workflow]["jobs"][gate]["steps"]:
                    if step.get("uses", "").startswith("actions/upload-artifact@"):
                        name = step["with"]["name"]
                        colour = "red" if name.startswith("red-") else "green"
                        group = name.split("-" + "${{")[0].split(f"reuse-{workflow}-")[1]
                        stored[colour][group] = step
                reusable = [name for name in members if spec["groups"][name].get("reuse", True)]
                for colour, marker in (("green", PLAN.artifact_name), ("red", PLAN.red_name)):
                    with self.subTest(workflow=workflow, gate=gate, colour=colour):
                        self.assertEqual(sorted(stored[colour]), sorted(reusable))
                        for name, step in stored[colour].items():
                            self.assertEqual(step["with"]["name"], marker(
                                workflow, name, f"${{{{ fromJSON(needs.plan.outputs.keys).{name} }}}}"))
                            self.assertEqual(step["with"]["retention-days"], 30)
                            self.assertIn(f"steps.judge.outputs.{colour}_{name} == 'true'", step["if"])
                            self.assertIn("!cancelled()", step["if"])

    def test_a_job_is_skipped_only_when_the_plan_says_so(self):
        for workflow, spec in TABLE["workflows"].items():
            jobs = REUSING[workflow]["jobs"]
            users = {job: [name] for name, group in spec["groups"].items() for job in group["jobs"]}
            users.update(spec["support"])
            for job_id, groups in users.items():
                condition = " ".join(jobs[job_id]["if"].split())
                with self.subTest(workflow=workflow, job=job_id):
                    self.assertIn("!cancelled() && needs.plan.result == 'success'", condition)
                    for name in groups:
                        self.assertIn(f"fromJSON(needs.plan.outputs.state).{name} == 'run'", condition)
                    self.assertNotRegex(condition, r"github\.(event_name|ref)")
                    self.assertIn("plan", needs(jobs[job_id]))

    def test_nothing_behind_a_stored_key_depends_on_the_event_or_the_ref(self):
        """A step skipped on one event would be claimed covered on another."""
        forbidden = re.compile(r"github\.(event_name|event\.|ref\b|ref_name|base_ref|head_ref)")
        for workflow, spec in TABLE["workflows"].items():
            for name, group in spec["groups"].items():
                if not group.get("reuse", True):
                    continue
                for job_id in group["jobs"]:
                    for file, job in files_of(workflow, job_id):
                        conditions = [str(step.get("if", "")) for step in job.get("steps", [])]
                        if called(REUSING[workflow]["jobs"][job_id]):
                            conditions.append(str(job.get("if", "")))
                        with self.subTest(file=file, group=name):
                            self.assertEqual([c for c in conditions if forbidden.search(c)], [])

    def test_the_plan_job_reports_a_covered_gate_in_a_step_of_that_name(self):
        for workflow, spec in TABLE["workflows"].items():
            job = REUSING[workflow]["jobs"]["plan"]
            covered = {step["name"]: step["if"] for step in job["steps"]
                       if step.get("name", "").startswith("covered: ")}
            self.assertEqual(covered, {
                f"covered: {gate}": f"steps.plan.outputs.{gate.replace('-', '_')} == 'covered'"
                for gate in spec["gates"]})
            self.assertIn(f"reuse_plan.py plan --workflow {workflow} ",
                          " ".join(step.get("run", "") for step in job["steps"]))


class Triggers(unittest.TestCase):
    def test_a_newer_run_cancels_the_older_one_of_its_kind(self):
        for name, document in ALL.items():
            triggers = set(document["on"])
            if not triggers & {"push", "pull_request"}:
                continue
            group = document.get("concurrency", {})
            with self.subTest(workflow=name):
                self.assertIn(group.get("cancel-in-progress"),
                              (True, "${{ github.event_name == 'push' }}"))
                self.assertIn("github.ref", group.get("group", ""))
                if "pull_request" in triggers:
                    self.assertIn("github.event.pull_request.number", group["group"])

    def test_a_tag_starts_no_test_workflow(self):
        for name, document in REUSING.items():
            with self.subTest(workflow=name):
                self.assertEqual(document["on"]["push"]["tags-ignore"], ["**"])

    def test_release_packaging_and_publishing_are_never_cancelled(self):
        for name in ("package-preview.yml", "container-publish.yml"):
            self.assertIs(ALL[name]["concurrency"]["cancel-in-progress"], False, name)

    def test_a_push_never_cancels_a_weekly_or_release_run(self):
        template = ALL["privileged-tests.yml"]["concurrency"]["group"]

        def group(event="workflow_dispatch", only="all", full=False, reuse=True, campaign="default"):
            if event != "workflow_dispatch":
                only, full, reuse, campaign = "", "", "", ""
            values = {"github.workflow": "p", "github.ref": "refs/heads/dev/x",
                      "github.event.pull_request.number": "", "github.event_name": event,
                      "inputs.only": only, "inputs.pkcs11_check_full": full,
                      "inputs.reuse": reuse, "inputs.campaign": campaign}
            return re.sub(r"\$\{\{(.*?)\}\}", lambda found: str(holds(found[1], values)),
                          " ".join(template.split()))

        push = group("push")
        apart = [group("schedule"), group(only="pkcs11-check-full"), group(full=True),
                 group(campaign="long")]
        self.assertEqual(len({push, *apart}), 5, [push, *apart])
        # A second start of the same kind does cancel the first.
        self.assertEqual(group(), push)
        self.assertEqual(group(full=True), group(full=True))

    def test_test_workflows_start_on_test_branches_pull_requests_and_weekly(self):
        for name, document in REUSING.items():
            with self.subTest(workflow=name):
                self.assertEqual(document["on"]["push"]["branches"], ["main", "dev/**", "test/**"])
                self.assertIn("pull_request", document["on"])
                [schedule] = document["on"]["schedule"]
                day = schedule["cron"].split()[4]
                self.assertNotEqual(day, "*", "no nightly runs")


def holds(condition, values):
    """A job condition of GitHub's expression language for these values."""
    text = " ".join(str(condition).split()).removeprefix("${{").removesuffix("}}")
    text = text.replace("||", " or ").replace("&&", " and ").replace("!cancelled()", "True")
    text = re.sub(r"!(?!=)", " not ", text)
    for name in sorted(values, key=len, reverse=True):
        text = text.replace(name, repr(values[name]))
    return eval(text.strip(), {"__builtins__": {}},  # noqa: S307 - the repository's own workflow
                {"startsWith": lambda value, prefix: value.startswith(prefix)})


class PullRequests(unittest.TestCase):
    def runs(self, name, event="pull_request", repo="o/r", branch="task/x"):
        return holds(REUSING[name]["jobs"]["plan"]["if"], {
            "github.event_name": event, "github.repository": "o/r",
            "github.event.pull_request.head.repo.full_name": repo, "github.head_ref": branch})

    def test_the_same_content_is_not_tested_twice(self):
        for name, document in REUSING.items():
            pushed = document["on"]["push"]["branches"]
            for branch in ("main", "dev/v1", "test/x", "task/x", "integration/x", "dependabot/x"):
                covered = any(branch == one or (one.endswith("/**") and branch.startswith(one[:-2]))
                              for one in pushed)
                with self.subTest(workflow=name, branch=branch):
                    self.assertEqual(self.runs(name, branch=branch), not covered)
                    # A fork's push runs nothing here, whatever its branch is called.
                    self.assertTrue(self.runs(name, repo="fork/r", branch=branch))
            for event in ("push", "schedule", "workflow_dispatch", "merge_group"):
                self.assertTrue(self.runs(name, event=event, branch=""), (name, event))

    def test_a_skipped_plan_skips_the_gates_and_a_failed_one_does_not(self):
        for workflow, spec in TABLE["workflows"].items():
            for gate in spec["gates"]:
                condition = REUSING[workflow]["jobs"][gate]["if"]
                output = "needs.plan.outputs." + gate.replace("-", "_")
                for result, decision, expected in (("skipped", "", False), ("failure", "", True),
                                                   ("success", "run", True), ("success", "covered", False)):
                    with self.subTest(workflow=workflow, gate=gate, plan=result, decision=decision):
                        self.assertEqual(holds(condition, {"needs.plan.result": result,
                                                           output: decision}), expected)


def width(workflow):
    """The most runners one run of a workflow can hold at once."""
    # A delivery route starts no test job: it does not run beside them.
    jobs = {name: job for name, job in ALL[workflow]["jobs"].items()
            if not name.endswith("-delivery")}
    before = {name: set(needs(job)) for name, job in jobs.items()}
    for _ in jobs:
        for name in before:
            before[name] |= {more for wanted in before[name] for more in before[wanted]}
    weight = {}
    for name, job in jobs.items():
        if called(job):
            weight[name] = width(called(job))
            continue
        matrix = job.get("strategy", {}).get("matrix")
        weight[name] = job["strategy"]["max-parallel"] if matrix else 1
    best = 0

    def extend(chosen, rest, total):
        nonlocal best
        best = max(best, total)
        for at, name in enumerate(rest):
            free = [other for other in rest[at + 1:]
                    if other not in before[name] and name not in before[other]]
            extend(chosen + [name], free, total + weight[name])

    extend([], list(jobs), 0)
    return best


class Runners(unittest.TestCase):
    def test_every_matrix_that_a_commit_starts_is_bounded(self):
        for name, document in ALL.items():
            for job_id, job in document["jobs"].items():
                if "matrix" not in job.get("strategy", {}):
                    continue
                if name in ("package-preview.yml", "docker-runtime.yml", "kubernetes-runtime.yml",
                            "container-publish.yml", "split-proof.yml"):
                    continue
                with self.subTest(workflow=name, job=job_id):
                    self.assertIn("max-parallel", job["strategy"])

    def test_one_commit_takes_at_most_ten_runners(self):
        widths = {name: width(f"{name}.yml") for name in TABLE["workflows"]}
        self.assertLessEqual(sum(widths.values()), 10, widths)


class Families(unittest.TestCase):
    """No test family and no kernel may disappear."""

    def commands(self):
        """(workflow, job, script text) of every run step."""
        for name, document in ALL.items():
            for job_id, job in document["jobs"].items():
                for step in job.get("steps", []):
                    if "run" in step:
                        yield name, job_id, step["run"]

    def jobs_running(self, pattern):
        return sorted({(name, job) for name, job, run in self.commands()
                       if re.search(pattern, run, re.M)})

    def test_each_family_runs_in_one_job(self):
        families = {
            "cargo tests but the contracts": (r"--partition rest\b", {"ci.yml"}),
            "contract shards": (r"--partition \"contracts:", {"ci.yml"}),
            "python suites": (r"^\s*python3 -I scripts/run-python-suites\.py\s*$", {"ci-scripts.yml"}),
            "lib cell shards": (r"privileged_shards\.py", {"privileged-lib.yml"}),
            "public CLI": (r"scripts/qualify-public-cli-vng\.sh", {"privileged-kernels.yml"}),
            "run-tree": (r"run-run-tree\.sh \"\$RUNTREE_TESTBIN", {"privileged-kernels.yml"}),
            "module-only CLI": (r"run-module-only-cli\.sh \"\$MODULE_ONLY_TESTBIN", {"privileged-kernels.yml"}),
            "witness CLI": (r"run-witness-cli\.sh \"\$WITNESS_TESTBIN", {"privileged-kernels.yml"}),
            "loader-gate journal load": (r"check-bpf-load-journal\.sh", {"privileged-kernels.yml"}),
            "guest load checks": (r"scripts/ci/load-all-kernels\.sh", {"privileged-kernels.yml"}),
            "old-kernel lib cells": (r"scripts/ci/lib-cells-vng\.sh", {"privileged-lib.yml"}),
            "system scale": (r"scripts/system-scope-measure\.sh", None),
            "privacy canaries": (r"scripts/verify-canaries\.sh\s*$|verify-canaries\.sh [^-]", None),
            "browser cells": (r"run-python-suites\.py test_browser_cells\.py", {"privileged-installed.yml"}),
        }
        for family, (pattern, files) in families.items():
            found = self.jobs_running(pattern)
            with self.subTest(family=family):
                self.assertTrue(found, "no job runs it")
                if files is not None:
                    self.assertEqual({name for name, _job in found}, files)

    def test_every_integration_target_of_a_root_cell_is_built_by_one_job(self):
        built = {}
        for name, job, run in self.commands():
            if name.startswith("privileged-"):
                for target in re.findall(r"--test ([a-z0-9_]+)", run):
                    built.setdefault(target, set()).add((name, job))
        for target in ("run_tree", "module_only_cli", "prearm_witness_cli"):
            self.assertEqual(built[target], {("privileged-tests.yml", "privileged-build")}, target)

    def test_every_pinned_kernel_is_still_tested(self):
        pinned = {path.stem for path in (ROOT / "tests/fixtures/vng-kernel-sha256sums").glob("*.sums")}
        script = (ROOT / "scripts/ci/load-all-kernels.sh").read_text()
        mainline = re.search(r'^MAINLINE="([^"]+)"', script, re.M)[1].split()
        refusal = [entry.split(":")[0] for entry in
                   re.search(r'^REFUSAL="([^"]+)"', script, re.M)[1].split()]
        matrix = ALL["privileged-kernels.yml"]["jobs"]["kernel"]["strategy"]["matrix"]
        self.assertEqual(set(matrix["kernel"]) - {"host"}, set(mainline))
        self.assertLessEqual(pinned, set(mainline) | set(refusal))
        [rocky] = matrix["include"]
        self.assertIn(f"ROCKY={rocky['kernel']}\n", script)

    def test_the_shards_split_the_lib_cells_without_loss_or_overlap(self):
        cells = list(json.loads((ROOT / "scripts/ci/privileged-cell-seconds.json").read_text())) + ["new::cell"]
        count = len(ALL["privileged-lib.yml"]["jobs"]["privileged-shard"]["strategy"]["matrix"]["shard"])
        self.assertEqual(ALL["privileged-lib.yml"]["env"]["SHARDS"], str(count))
        shards = SHARDS.split(cells, count, json.loads(SHARDS.DURATIONS.read_text()))
        self.assertEqual(sorted(sum(shards, [])), sorted(cells))
        self.assertTrue(all(shards))


class Toolchains(unittest.TestCase):
    def test_every_workflow_uses_the_same_tool_versions(self):
        for tool in (r"CI_TOOL_BPF_LINKER: ([0-9.]+)", r"\b(nightly-\d{4}-\d\d-\d\d)\b",
                     r"\b(clang-\d+)\b"):
            used = {}
            for name in ALL:
                for version in re.findall(tool, (WORKFLOWS / name).read_text()):
                    used.setdefault(version, set()).add(name)
            with self.subTest(tool=tool):
                self.assertEqual(len(used), 1, used)

    def test_every_downloaded_kernel_has_a_checksum_of_its_own_files(self):
        fixtures = ROOT / "tests/fixtures"
        for folder in ("vng-kernel-sha256sums", "rocky-kernel-sha256sums"):
            sums = sorted((fixtures / folder).glob("*.sums"))
            self.assertTrue(sums, folder)
            for path in sums:
                version = path.stem.removeprefix("rocky-9.9-").removeprefix("v")
                rows = path.read_text().splitlines()
                with self.subTest(file=path.name):
                    self.assertGreaterEqual(len(rows), 2)
                    for row in rows:
                        digest, name = row.split()
                        self.assertRegex(digest, r"^[0-9a-f]{64}$")
                        self.assertIn(version.split(".x86_64")[0], name)


class Permissions(unittest.TestCase):
    PINNED = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")

    def test_every_action_is_pinned_to_a_full_revision(self):
        for name, document in ALL.items():
            for job_id, job in document["jobs"].items():
                used = [job["uses"]] if "uses" in job else []
                used += [step["uses"] for step in job.get("steps", []) if "uses" in step]
                for uses in used:
                    if not uses.startswith("./"):
                        with self.subTest(workflow=name, job=job_id):
                            self.assertRegex(uses, self.PINNED)

    def test_the_test_workflows_only_read(self):
        files = {f"{name}.yml" for name in TABLE["workflows"]} | {"coverage.yml"}
        files |= {called(job) for name in TABLE["workflows"]
                  for job_id, job in REUSING[name]["jobs"].items()
                  if called(job) and job_id not in TABLE["workflows"][name]["exempt"]}
        for name in files:
            document = ALL[name]
            with self.subTest(workflow=name):
                self.assertEqual(document["permissions"], {"contents": "read"})
                for job_id, job in document["jobs"].items():
                    if job_id.endswith("-delivery"):
                        continue
                    granted = job.get("permissions", {})
                    self.assertLessEqual(set(granted), {"contents", "actions"}, job_id)
                    self.assertLessEqual(set(granted.values()), {"read"}, job_id)
                self.assertNotIn("secrets.", (WORKFLOWS / name).read_text())
                self.assertNotIn("pull_request_target", document["on"])

    def test_a_job_that_runs_a_repository_script_checks_it_out_first(self):
        for name, document in ALL.items():
            for job_id, job in document["jobs"].items():
                checked_out = False
                for step in job.get("steps", []):
                    checked_out = checked_out or step.get("uses", "").startswith("actions/checkout@")
                    if re.search(r"^[^#\n]*(?:^|\s|/)scripts/[\w./-]+\.(sh|py)", step.get("run", ""), re.M):
                        with self.subTest(workflow=name, job=job_id):
                            self.assertTrue(checked_out)


if __name__ == "__main__":
    unittest.main()
