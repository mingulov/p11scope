# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Meta-test for scripts/run-python-suites.py (audit F-62).

The registry must account for every tests/python suite, both ways, and a
DRIVEN suite's driver must still name it; each failure mode is exercised on
a synthetic tree so a regression in the checker cannot hide behind a clean
real tree.
Run: python3 -I tests/python/test_python_suite_registry.py -v
"""

import contextlib
import io
import json
import os
import runpy
import signal
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RUNNER = runpy.run_path(str(ROOT / "scripts" / "run-python-suites.py"))
problems_of = RUNNER["registry_problems"]


def reader(files):
    return files.get


class SuiteRegistryTests(unittest.TestCase):
    def test_the_checked_in_registry_covers_every_suite(self):
        self.assertEqual(RUNNER["check"](ROOT), [])

    def test_a_consistent_registry_has_no_problems(self):
        problems = problems_of(
            {"test_a.py", "test_b.py", "test_c.py"},
            [("test_a.py", [])],
            {"test_b.py": "tests/x.rs"},
            {"test_c.py": "needs hardware"},
            reader({"tests/x.rs": 'run_ok("python3", &["-I", "tests/python/test_b.py"])'}),
        )
        self.assertEqual(problems, [])

    def test_an_unregistered_suite_fails(self):
        problems = problems_of(
            {"test_a.py", "test_new.py"}, [("test_a.py", [])], {}, {}, reader({})
        )
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("test_new.py is not registered", problems[0])

    def test_a_registered_suite_that_is_gone_fails(self):
        problems = problems_of(set(), [("test_gone.py", [])], {}, {}, reader({}))
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("does not exist", problems[0])

    def test_a_driver_that_no_longer_names_its_suite_fails(self):
        for files in ({"tests/x.rs": "nothing here"}, {}):
            problems = problems_of(
                {"test_b.py"}, [], {"test_b.py": "tests/x.rs"}, {}, reader(files)
            )
            self.assertEqual(len(problems), 1, problems)
            self.assertIn("test_b.py: driver tests/x.rs", problems[0])

    def test_a_pattern_driver_naming_the_file_is_accepted(self):
        problems = problems_of(
            {"test_b.py"},
            [],
            {"test_b.py": "scripts/s.py"},
            {},
            reader({"scripts/s.py": '"-p", "test_b.py",'}),
        )
        self.assertEqual(problems, [])

    def test_a_suite_registered_twice_or_excluded_silently_fails(self):
        problems = problems_of(
            {"test_a.py", "test_c.py"},
            [("test_a.py", [])],
            {"test_a.py": "tests/x.rs"},
            {"test_c.py": " "},
            reader({"tests/x.rs": 'run_ok("python3", &["-I", "tests/python/test_a.py"])'}),
        )
        self.assertEqual(len(problems), 2, problems)
        self.assertIn("registered more than once", problems[0])
        self.assertIn("excluded without a reason", problems[1])

    def test_the_same_suite_may_run_with_different_arguments(self):
        problems = problems_of(
            {"test_a.py"},
            [("test_a.py", ["--bits", "32"]), ("test_a.py", ["--bits", "64"])],
            {},
            {},
            reader({}),
        )
        self.assertEqual(problems, [])

    def test_a_comment_only_reference_does_not_drive(self):
        for driver, text in (
            ("tests/x.rs", '// drives "tests/python/test_b.py"\nfn main() {}\n'),
            ("scripts/s.py", '# drives "tests/python/test_b.py"\n'),
        ):
            with self.subTest(driver=driver):
                problems = problems_of(
                    {"test_b.py"}, [], {"test_b.py": driver}, {},
                    reader({driver: text}),
                )
                self.assertEqual(len(problems), 1, problems)
                self.assertIn(f"test_b.py: driver {driver}", problems[0])

    def test_a_commented_out_invocation_still_reads_missing(self):
        for driver, text in (
            ("tests/x.rs",
             '// run_ok("python3", &["-I", "tests/python/test_b.py"])\n'),
            ("scripts/s.py",
             '# run_ok("python3", ["-I", "tests/python/test_b.py"])\n'),
        ):
            with self.subTest(driver=driver):
                problems = problems_of(
                    {"test_b.py"}, [], {"test_b.py": driver}, {},
                    reader({driver: text}),
                )
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("no longer names it", problems[0])

    def test_a_message_only_reference_does_not_drive(self):
        for driver, text in (
            ("tests/x.rs", 'panic!(r#"suite "tests/python/test_b.py" failed"#);\n'),
            ("tests/x.rs", 'assert!(!shell.contains("test_b.py"));\n'),
        ):
            with self.subTest(text=text[:40]):
                problems = problems_of(
                    {"test_b.py"}, [], {"test_b.py": driver}, {},
                    reader({driver: text}),
                )
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("without driving it", problems[0])

    def test_invocation_shaped_references_are_driven(self):
        shapes = [
            ("tests/x.rs", 'run_ok(\n"python3",\n&[\n"-I",\n"tests/python/test_b.py",\n"-v",\n]\n);'),
            ("tests/x.rs", '.args(["-I", "tests/python/test_b.py", "--object"])'),
            ("tests/x.rs", 'run_native_python_suite("tests/python/test_b.py", "BTests");'),
            ("tests/x.rs", 'run_native_python_suite(\n"tests/python/test_b.py",\n"BTests",\n);'),
            ("tests/x.rs", 'let test = repo.join("tests/python/test_b.py");'),
            ("tests/x.rs", 'let mut args = vec!["-I", "tests/python/test_b.py", "-v"];'),
            ("scripts/s.py", '["-s", str(root), "-p", "test_b.py",]'),
        ]
        for driver, text in shapes:
            with self.subTest(text=text[:40]):
                problems = problems_of(
                    {"test_b.py"}, [], {"test_b.py": driver}, {},
                    reader({driver: text}),
                )
                self.assertEqual(problems, [])

    def test_entry_object_runs_through_its_paired_driver(self):
        self.assertIn("test_entry_object.py", RUNNER["DRIVEN"])
        self.assertEqual(
            RUNNER["DRIVEN"]["test_entry_object.py"],
            "tests/entry_object_paired.rs",
        )

    def test_a_workflow_with_the_exact_runner_invocation_drives(self):
        text = (
            "jobs:\n"
            "  sweep:\n"
            "    steps:\n"
            '      - run: python3 -I scripts/run-python-suites.py test_b.py\n'
        )
        problems = problems_of(
            {"test_b.py"}, [], {"test_b.py": "w/nightly.yml"}, {},
            reader({"w/nightly.yml": text}),
        )
        self.assertEqual(problems, [])

    def test_a_workflow_echo_does_not_drive(self):
        text = '- run: echo "tests/python/test_b.py"\n'
        problems = problems_of(
            {"test_b.py"}, [], {"test_b.py": "w/nightly.yml"}, {},
            reader({"w/nightly.yml": text}),
        )
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("without driving it", problems[0])

    def test_a_workflow_env_var_does_not_drive(self):
        text = '        SUITE: "tests/python/test_b.py"\n'
        problems = problems_of(
            {"test_b.py"}, [], {"test_b.py": "w/nightly.yml"}, {},
            reader({"w/nightly.yml": text}),
        )
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("without driving it", problems[0])

    def test_a_commented_out_workflow_run_does_not_drive(self):
        text = ("# - run: python3 -I scripts/run-python-suites.py "
                "test_b.py\n")
        problems = problems_of(
            {"test_b.py"}, [], {"test_b.py": "w/nightly.yml"}, {},
            reader({"w/nightly.yml": text}),
        )
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("no longer names it", problems[0])

    def test_a_multiline_workflow_run_does_not_drive(self):
        text = ("      - run: |\n"
                "        python3 -I scripts/run-python-suites.py test_b.py\n")
        problems = problems_of(
            {"test_b.py"}, [], {"test_b.py": "w/nightly.yml"}, {},
            reader({"w/nightly.yml": text}),
        )
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("without driving it", problems[0])


class SuiteTimeoutTests(unittest.TestCase):
    """A hung suite is killed with its process group, not waited on."""

    def test_a_fast_suite_passes_through(self):
        returncode, timed_out = RUNNER["run_suite_process"](
            [sys.executable, "-I", "-c", "raise SystemExit(0)"], 30)
        self.assertEqual((returncode, timed_out), (0, False))

    def test_a_hung_suite_times_out_and_its_grandchild_dies(self):
        with tempfile.TemporaryDirectory() as tmp:
            pidfile = Path(tmp) / "grandchild.pid"
            script = (
                "import subprocess, sys, time\n"
                "child = subprocess.Popen(['sleep', '30'])\n"
                "open(sys.argv[1], 'w').write(str(child.pid))\n"
                "time.sleep(30)\n"
            )
            start = time.monotonic()
            returncode, timed_out = RUNNER["run_suite_process"](
                [sys.executable, "-I", "-c", script, str(pidfile)], 2)
            elapsed = time.monotonic() - start
            self.assertTrue(timed_out)
            self.assertEqual(returncode, 124)
            self.assertLess(elapsed, 20)
            grandchild = int(pidfile.read_text(encoding="utf-8"))
            try:
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    try:
                        os.kill(grandchild, 0)
                    except ProcessLookupError:
                        break
                    time.sleep(0.1)
                else:
                    self.fail(f"grandchild {grandchild} survived the timeout")
            finally:
                try:
                    os.kill(grandchild, signal.SIGKILL)
                except ProcessLookupError:
                    pass


def shard_main(argv):
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        status = RUNNER["main"](list(argv))
    return status, stdout.getvalue(), stderr.getvalue()


class SuiteShardTests(unittest.TestCase):
    def test_shards_partition_the_checked_in_registry(self):
        entries = list(RUNNER["RUN"])
        weights = RUNNER["load_weights"]()
        for total in (1, 2, 4, 5, 6, 8):
            assigned, _loads = RUNNER["shard_plan"](entries, total, weights)
            self.assertEqual(len(assigned), total)
            for shard in assigned:
                self.assertTrue(shard, f"shard of {total} runs nothing")
            every = [entry for shard in assigned for entry in shard]
            self.assertEqual(sorted(every), sorted(entries), f"N={total}")

    def test_shard_assignment_is_deterministic(self):
        entries = list(RUNNER["RUN"])
        weights = RUNNER["load_weights"]()
        first, _ = RUNNER["shard_plan"](entries, 6, weights)
        second, _ = RUNNER["shard_plan"](list(reversed(entries)), 6, weights)
        self.assertEqual(
            [sorted(shard) for shard in first],
            [sorted(shard) for shard in second],
        )

    def test_an_unweighted_suite_gets_the_default_weight(self):
        entries = [("test_new.py", []), ("test_old.py", [])]
        assigned, loads = RUNNER["shard_plan"](
            entries, 2, (1.0, {"test_old.py": 30.0}))
        self.assertEqual(
            sorted(entry for shard in assigned for entry in shard),
            sorted(entries))
        self.assertEqual(sorted(loads), [1.0, 30.0])

    def test_bad_shard_specs_refuse(self):
        for spec in ("0/2", "3/2", "1/0", "0/0", "a/b", "1", "/", "1/2/3",
                     "", "1/", "/2", " 1/2", "1 /2"):
            with self.subTest(spec=spec):
                with self.assertRaises(ValueError):
                    RUNNER["parse_shard"](spec)
        self.assertEqual(RUNNER["parse_shard"]("2/6"), (2, 6))
        self.assertEqual(RUNNER["parse_shard"]("1/1"), (1, 1))

    def test_a_shard_that_would_run_nothing_refuses(self):
        with self.assertRaises(ValueError):
            RUNNER["shard_plan"]([("test_a.py", [])], 2, (1.0, {}))

    def test_shard_with_suite_names_refuses(self):
        status, _out, err = shard_main(["--shard", "1/2", "test_a.py"])
        self.assertEqual(status, 2)
        self.assertIn("--shard", err)

    def test_shard_without_a_spec_refuses(self):
        status, _out, _err = shard_main(["--shard"])
        self.assertEqual(status, 2)

    def test_shard_list_union_equals_the_run_section(self):
        entries = list(RUNNER["RUN"])
        want = sorted(f"RUN       {name} {' '.join(args)}".rstrip()
                      for name, args in entries)
        for total in (1, 2, 6):
            got = []
            for index in range(1, total + 1):
                status, out, _err = shard_main(
                    ["--list", "--shard", f"{index}/{total}"])
                self.assertEqual(status, 0, (index, total))
                got.extend(out.splitlines())
            self.assertEqual(sorted(got), want, f"N={total}")

    def test_shard_list_with_a_bad_spec_refuses(self):
        status, _out, err = shard_main(["--list", "--shard", "9/6"])
        self.assertEqual(status, 2)
        self.assertIn("bad shard", err)

    def test_the_checked_in_weights_table_loads(self):
        default, seconds = RUNNER["load_weights"]()
        self.assertGreater(default, 0)
        self.assertGreaterEqual(len(seconds), 5)
        labels = {RUNNER["entry_label"](name, args)
                  for name, args in RUNNER["RUN"]}
        self.assertTrue(set(seconds) <= labels,
                        "weights name suites outside the registry")

    def test_malformed_weights_tables_refuse(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cases = {
                "missing.json": None,
                "text.json": "not json",
                "list.json": "[]",
                "schema.json": {"default_seconds": 1.0, "seconds": {}},
                "bool-default.json": {"schema": "p11scope/python-suite-weights/v1",
                                      "default_seconds": True, "seconds": {}},
                "zero-default.json": {"schema": "p11scope/python-suite-weights/v1",
                                      "default_seconds": 0, "seconds": {}},
                "bool-weight.json": {"schema": "p11scope/python-suite-weights/v1",
                                     "default_seconds": 1.0,
                                     "seconds": {"a": False}},
                "negative-weight.json": {"schema": "p11scope/python-suite-weights/v1",
                                         "default_seconds": 1.0,
                                         "seconds": {"a": -2.0}},
            }
            for name, body in cases.items():
                path = root / name
                if body is not None:
                    path.write_text(body if isinstance(body, str) else json.dumps(body),
                                    encoding="utf-8")
                with self.subTest(name=name):
                    with self.assertRaises(ValueError):
                        RUNNER["load_weights"](path)


def shard_document(path, selection, results, complete=True,
                   runner="python-suite", host="github"):
    document = {
        "schema": "p11scope/known-failing-results/v1",
        "runner": runner,
        "host": host,
        "complete": complete,
        "selection": selection,
        "results": results,
    }
    path.write_text(json.dumps(document), encoding="utf-8")


def selected(path, test, invocation=None):
    return {"path": path, "test": test,
            "invocation": invocation if invocation is not None else []}


class MergeShardTests(unittest.TestCase):
    def test_merge_joins_disjoint_documents(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            first = selected("tests/python/test_a.py", "A.test_one")
            second = selected("tests/python/test_b.py", "B.test_two", ["-v"])
            shard_document(root / "one.json", [first],
                           [{**first, "state": "passed", "signature": None}])
            shard_document(root / "two.json", [second],
                           [{**second, "state": "passed", "signature": None}])
            out = root / "merged" / "all.json"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                RUNNER["merge_shard_documents"](
                    [str(root / "one.json"), str(root / "two.json")], str(out))
            merged = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(merged["schema"],
                             "p11scope/known-failing-results/v1")
            self.assertEqual(merged["runner"], "python-suite")
            self.assertEqual(merged["host"], "github")
            self.assertIs(merged["complete"], True)
            self.assertEqual(merged["selection"], [first, second])
            self.assertEqual(len(merged["results"]), 2)
            self.assertIn("merged 2 shard documents", stdout.getvalue())

    def test_merge_ands_the_complete_flags(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            shard_document(root / "one.json",
                           [selected("tests/python/test_a.py", "A.t")], [],
                           complete=True)
            shard_document(root / "two.json",
                           [selected("tests/python/test_b.py", "B.t")], [],
                           complete=False)
            out = root / "all.json"
            with contextlib.redirect_stdout(io.StringIO()):
                RUNNER["merge_shard_documents"](
                    [str(root / "one.json"), str(root / "two.json")], str(out))
            merged = json.loads(out.read_text(encoding="utf-8"))
            self.assertIs(merged["complete"], False)

    def test_merge_refuses_a_runner_or_host_mismatch(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            shard_document(root / "one.json",
                           [selected("tests/python/test_a.py", "A.t")], [])
            shard_document(root / "other-runner.json",
                           [selected("tests/python/test_b.py", "B.t")], [],
                           runner="other")
            shard_document(root / "other-host.json",
                           [selected("tests/python/test_c.py", "C.t")], [],
                           host="other")
            out = root / "all.json"
            with self.assertRaises(ValueError):
                RUNNER["merge_shard_documents"](
                    [str(root / "one.json"), str(root / "other-runner.json")],
                    str(out))
            with self.assertRaises(ValueError):
                RUNNER["merge_shard_documents"](
                    [str(root / "one.json"), str(root / "other-host.json")],
                    str(out))
            self.assertFalse(out.exists())

    def test_merge_refuses_a_selection_claimed_twice(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            row = selected("tests/python/test_a.py", "A.t")
            shard_document(root / "one.json", [row], [])
            shard_document(root / "two.json", [dict(row)], [])
            with self.assertRaises(ValueError):
                RUNNER["merge_shard_documents"](
                    [str(root / "one.json"), str(root / "two.json")],
                    str(root / "all.json"))

    def test_merge_refuses_malformed_documents(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "text.json").write_text("not json", encoding="utf-8")
            (root / "list.json").write_text("[]", encoding="utf-8")
            (root / "keys.json").write_text(json.dumps({"schema": "x"}),
                                            encoding="utf-8")
            shard_document(root / "schema.json", [], [])
            wrong = json.loads((root / "schema.json").read_text(encoding="utf-8"))
            wrong["schema"] = "p11scope/other/v1"
            (root / "schema.json").write_text(json.dumps(wrong), encoding="utf-8")
            for name in ("text.json", "list.json", "keys.json", "schema.json"):
                with self.subTest(name=name):
                    with self.assertRaises(ValueError):
                        RUNNER["merge_shard_documents"](
                            [str(root / name)], str(root / "all.json"))

    def test_merge_refuses_its_output_as_an_input(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            shard_document(root / "one.json",
                           [selected("tests/python/test_a.py", "A.t")], [])
            with self.assertRaises(ValueError):
                RUNNER["merge_shard_documents"](
                    [str(root / "one.json")], str(root / "one.json"))

    def test_merge_cli_needs_an_output_and_an_input(self):
        self.assertEqual(shard_main(["--merge-shards"])[0], 2)
        self.assertEqual(shard_main(["--merge-shards", "out.json"])[0], 2)


if __name__ == "__main__":
    unittest.main()
