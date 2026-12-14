# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Tests for scripts/ci-nextest-partition.py (v0.7.3 CI speed, piece 4).

The ledger (nextest list vs libtest list), the slice-union proof and the
per-slice run verifier must agree on identical inputs and refuse every
narrowing shape: a missing row, a flag flip, an unknown binary, a
malformed document, a skipped suite, an unlisted execution. Each is
exercised on fixtures so a regression cannot hide behind one green tree.
The .config/nextest.toml safety core (no retries, no fail-fast) is pinned
here too: nextest defaults fail-fast to true, which would silently run
fewer tests than the gate it replaces.
Run: python3 -I tests/python/test_ci_nextest_partition.py -v
"""

import io
import json
import os
import runpy
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
NEXT = runpy.run_path(str(ROOT / "scripts/ci-nextest-partition.py"))

LIBTEST_LIST = """\
     Running unittests src/lib.rs (target/debug/deps/p11scope-aaaaaaaaaaaaaaaa)
a::one: test
a::two: test

     Running tests/alpha.rs (target/debug/deps/alpha-bbbbbbbbbbbbbbbb)
b::one: test
"""

LIBTEST_IGNORED = """\
     Running unittests src/lib.rs (target/debug/deps/p11scope-aaaaaaaaaaaaaaaa)

     Running tests/alpha.rs (target/debug/deps/alpha-bbbbbbbbbbbbbbbb)
b::one: test
"""

FAKE_METADATA = {
    "workspace_members": ["root"],
    "packages": [
        {"id": "root", "name": "p11scope",
         "targets": [
             {"name": "p11scope", "kind": ["lib"], "test": True,
              "src_path": "/fake/src/lib.rs"},
             {"name": "alpha", "kind": ["test"], "test": True,
              "src_path": "/fake/tests/alpha.rs"},
         ],
         "manifest_path": "/fake/Cargo.toml"},
    ],
}


def nextest_list_suites(suites):
    rows = sum(len(suite["testcases"]) for suite in suites.values())
    return json.dumps({
        "rust-build-meta": {},
        "test-count": rows,
        "rust-suites": suites,
    })


def nextest_suite(binary_id, kind, cases):
    return {
        "binary-id": binary_id,
        "binary-name": binary_id.split("::")[-1],
        "package-id": "root",
        "kind": kind,
        "binary-path": "/fake/x",
        "build-platform": "target",
        "cwd": "/fake",
        "status": "listed",
        "testcases": {
            name: {"kind": "test", "ignored": ignored,
                   "filter-match": {"status": "matches"}}
            for name, ignored in cases
        },
    }


def libtest_events(*outcomes):
    lines = ['{"type": "suite", "event": "started", "test_count": 3}']
    for name, state in outcomes:
        lines.append(json.dumps({"type": "test", "event": "started", "name": name}))
        lines.append(json.dumps({"type": "test", "event": state, "name": name}))
    lines.append('{"type": "suite", "event": "ok", "passed": 3, "failed": 0}')
    return "\n".join(lines) + "\n"


class BinaryIdTests(unittest.TestCase):
    def test_stable_algorithm_shapes(self):
        cases = [
            (("foo-lib", "lib", "foo_lib"), "foo-lib"),
            (("foo-derive", "proc-macro", "derive"), "foo-derive"),
            (("foo-lib", "test", "foo_test"), "foo-lib::foo_test"),
            (("foo-lib", "bin", "foo_bin"), "foo-lib::bin/foo_bin"),
            (("p11scope", "example", "identity_probe"),
             "p11scope::example/identity_probe"),
        ]
        for args, want in cases:
            with self.subTest(args=args):
                self.assertEqual(NEXT["expected_binary_id"](*args), want)

    def test_binary_map_uses_verbatim_target_names(self):
        binaries = NEXT["rest_binary_map"](FAKE_RUN_METADATA)
        self.assertEqual(binaries, {("p11scope", "p11scope"): [("p11scope", "lib")]})

    def test_partition_specs(self):
        self.assertEqual(NEXT["parse_partition"]("2/4"), (2, 4))
        for bad in ("0/2", "3/2", "1/0", "a/b", "1", "", "1/2/3"):
            with self.subTest(spec=bad):
                with self.assertRaises(NEXT["NextestPartitionError"]):
                    NEXT["parse_partition"](bad)


class LibtestListTests(unittest.TestCase):
    def test_sections_map_to_binary_ids(self):
        index = NEXT["rest_binary_index"](FAKE_METADATA)
        rows = NEXT["parse_libtest_lists"](LIBTEST_LIST, index)
        self.assertEqual(rows, {
            ("p11scope", "a::one"): False,
            ("p11scope", "a::two"): False,
            ("p11scope::alpha", "b::one"): False,
        })

    def test_ignored_only_lists_mark_nothing_by_themselves(self):
        index = NEXT["rest_binary_index"](FAKE_METADATA)
        rows = NEXT["parse_libtest_lists"](LIBTEST_IGNORED, index)
        self.assertEqual(rows, {("p11scope::alpha", "b::one"): False})

    def test_an_unexpected_binary_refuses(self):
        index = NEXT["rest_binary_index"](FAKE_METADATA)
        output = LIBTEST_LIST + (
            "     Running tests/stranger.rs "
            "(target/debug/deps/stranger-cccccccccccccccc)\n"
            "s::one: test\n"
        )
        with self.assertRaises(NEXT["NextestPartitionError"]):
            NEXT["parse_libtest_lists"](output, index)

    def test_cargo_chatter_inside_a_section_refuses(self):
        index = NEXT["rest_binary_index"](FAKE_METADATA)
        output = LIBTEST_LIST.replace("a::two: test\n", "a::two: test\nFinished dev\n")
        with self.assertRaises(NEXT["NextestPartitionError"]):
            NEXT["parse_libtest_lists"](output, index)

    def test_a_duplicate_test_refuses(self):
        index = NEXT["rest_binary_index"](FAKE_METADATA)
        output = LIBTEST_LIST.replace("a::two: test\n", "a::one: test\n")
        with self.assertRaises(NEXT["NextestPartitionError"]):
            NEXT["parse_libtest_lists"](output, index)

    def test_no_sections_refuses(self):
        index = NEXT["rest_binary_index"](FAKE_METADATA)
        with self.assertRaises(NEXT["NextestPartitionError"]):
            NEXT["parse_libtest_lists"]("nothing here\n", index)


class NextestListTests(unittest.TestCase):
    def test_a_valid_document_parses(self):
        text = nextest_list_suites({
            "p11scope": nextest_suite(
                "p11scope", "lib", [("a::one", False), ("a::two", False)]),
            "p11scope::alpha": nextest_suite(
                "p11scope::alpha", "test", [("b::one", True)]),
        })
        self.assertEqual(NEXT["parse_nextest_list"](text, "probe"), {
            ("p11scope", "a::one"): False,
            ("p11scope", "a::two"): False,
            ("p11scope::alpha", "b::one"): True,
        })

    def test_partition_documents_skip_other_slices(self):
        text = nextest_list_suites({
            "p11scope": nextest_suite(
                "p11scope", "lib", [("a::one", False), ("a::two", False)]),
        })
        document = json.loads(text)
        document["rust-suites"]["p11scope"]["testcases"]["a::two"]["filter-match"] = {
            "status": "mismatch", "reason": "partition"}
        rows = NEXT["parse_nextest_list"](json.dumps(document), "slice:1/2", partition=True)
        self.assertEqual(rows, {("p11scope", "a::one"): False})
        with self.assertRaises(NEXT["NextestPartitionError"]):
            NEXT["parse_nextest_list"](json.dumps(document), "full")
        document["rust-suites"]["p11scope"]["testcases"]["a::two"]["filter-match"] = {
            "status": "mismatch", "reason": "default-filter"}
        with self.assertRaises(NEXT["NextestPartitionError"]):
            NEXT["parse_nextest_list"](json.dumps(document), "slice:1/2", partition=True)

    def test_malformed_documents_refuse(self):
        good = {
            "p11scope": nextest_suite("p11scope", "lib", [("a::one", False)]),
        }
        cases = {
            "not json": "not json",
            "not an object": "[]",
            "no suites": json.dumps({"test-count": 0}),
            "skipped suite": None,
            "bad kind": None,
            "filter mismatch": None,
            "bench kind": None,
            "count mismatch": None,
        }
        skipped = json.loads(nextest_list_suites(good))
        skipped["rust-suites"]["p11scope"]["status"] = "skipped"
        cases["skipped suite"] = json.dumps(skipped)
        bad_kind = json.loads(nextest_list_suites(good))
        bad_kind["rust-suites"]["p11scope"]["kind"] = "bench"
        cases["bad kind"] = json.dumps(bad_kind)
        mismatch = json.loads(nextest_list_suites(good))
        mismatch["rust-suites"]["p11scope"]["testcases"]["a::one"]["filter-match"] = {
            "status": "mismatch", "reason": "default-filter"}
        cases["filter mismatch"] = json.dumps(mismatch)
        bench = json.loads(nextest_list_suites(good))
        bench["rust-suites"]["p11scope"]["testcases"]["a::one"]["kind"] = "bench"
        cases["bench kind"] = json.dumps(bench)
        count = json.loads(nextest_list_suites(good))
        count["test-count"] = 99
        cases["count mismatch"] = json.dumps(count)
        stringy = json.loads(nextest_list_suites(good))
        stringy["rust-suites"]["p11scope"]["testcases"]["a::one"]["filter-match"] = "Matches"
        cases["string filter-match"] = json.dumps(stringy)
        for name, text in cases.items():
            with self.subTest(name=name):
                with self.assertRaises(NEXT["NextestPartitionError"]):
                    NEXT["parse_nextest_list"](text, "probe")


class LedgerTests(unittest.TestCase):
    def test_identical_views_have_no_problems(self):
        rows = {("p11scope", "a::one"): False, ("p11scope::alpha", "b::one"): True}
        self.assertEqual(NEXT["compare_ledger"](dict(rows), dict(rows)), [])

    def test_missing_rows_are_named(self):
        libtest = {("p11scope", "a::one"): False, ("p11scope", "a::two"): False}
        nextest = {("p11scope", "a::one"): False, ("p11scope", "a::three"): False}
        problems = NEXT["compare_ledger"](libtest, nextest)
        self.assertTrue(any("a::two" in problem and "libtest-only" in problem
                            for problem in problems), problems)
        self.assertTrue(any("a::three" in problem and "nextest-only" in problem
                            for problem in problems), problems)

    def test_an_ignored_flag_flip_is_named(self):
        libtest = {("p11scope", "a::one"): False}
        nextest = {("p11scope", "a::one"): True}
        problems = NEXT["compare_ledger"](libtest, nextest)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("ignored flag differs", problems[0])

    def test_the_sharded_target_is_refused(self):
        rows = {("p11scope::artifact_contracts", "x"): False}
        problems = NEXT["compare_ledger"]({}, rows)
        sharded = [problem for problem in problems
                   if "holds the sharded target" in problem]
        self.assertEqual(len(sharded), 1, problems)

    def test_a_binary_losing_every_test_is_named(self):
        # The killing twin: delete all of one binary's archive rows.
        # The row diff would already flag each row; the binary cut
        # must name the binary that lost everything.
        libtest = {("p11scope", "a::one"): False,
                   ("p11scope::alpha", "b::one"): False,
                   ("p11scope::alpha", "b::two"): True}
        nextest = {("p11scope", "a::one"): False}
        problems = NEXT["compare_ledger"](libtest, nextest)
        binary = [problem for problem in problems
                  if "binary lost every test" in problem]
        self.assertEqual(len(binary), 1, problems)
        self.assertIn("p11scope::alpha", binary[0])
        self.assertIn("2 libtest rows", binary[0])

    def test_a_binary_outside_the_selection_is_named(self):
        libtest = {("p11scope", "a::one"): False}
        nextest = {("p11scope", "a::one"): False,
                   ("p11scope::alpha", "b::one"): False}
        problems = NEXT["compare_ledger"](libtest, nextest)
        binary = [problem for problem in problems
                  if "binary outside the rest selection" in problem]
        self.assertEqual(len(binary), 1, problems)
        self.assertIn("p11scope::alpha", binary[0])

    def test_an_indexed_binary_missing_from_both_is_named(self):
        # The symmetric killing twin: both listings drop a binary the
        # gate runs, so the rows agree and only the gate's own index
        # can catch it.
        rows = {("p11scope", "a::one"): False}
        index = {("p11scope", "src/lib.rs"): ("p11scope", "lib", "p11scope"),
                 ("alpha", "tests/alpha.rs"): ("p11scope", "test", "alpha")}
        problems = NEXT["compare_ledger"](dict(rows), dict(rows), index)
        self.assertEqual(len(problems), 2, problems)
        self.assertTrue(any("via libtest" in problem and "p11scope::alpha" in problem
                            for problem in problems), problems)
        self.assertTrue(any("in the archive" in problem and "p11scope::alpha" in problem
                            for problem in problems), problems)

    def test_an_indexed_binary_missing_from_the_archive_is_named(self):
        libtest = {("p11scope", "a::one"): False,
                   ("p11scope::alpha", "b::one"): False}
        nextest = {("p11scope", "a::one"): False}
        index = {("p11scope", "src/lib.rs"): ("p11scope", "lib", "p11scope"),
                 ("alpha", "tests/alpha.rs"): ("p11scope", "test", "alpha")}
        problems = NEXT["compare_ledger"](libtest, nextest, index)
        self.assertTrue(any("holds no tests in the archive" in problem
                            and "p11scope::alpha" in problem
                            for problem in problems), problems)

    def test_the_empty_bin_allowlist_excuses_and_goes_stale(self):
        index = {("p11scope_bin", "src/main.rs"): ("p11scope", "bin", "p11scope")}
        self.assertEqual(NEXT["compare_ledger"]({}, {}, index), [])
        grown = {("p11scope::bin/p11scope", "a::one"): False}
        problems = NEXT["compare_ledger"](dict(grown), dict(grown), index)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("stale empty-bin entry", problems[0])


BINARIES = {
    ("p11scope", "p11scope"): [("p11scope", "lib")],
    ("p11scope", "alpha"): [("p11scope::alpha", "test")],
}


class RunEventTests(unittest.TestCase):
    def test_terminal_outcomes_collect_per_name(self):
        outcomes, failed, problems = NEXT["parse_libtest_json_events"](
            libtest_events(("a::one", "ok"), ("a::two", "failed")))
        self.assertEqual(problems, [])
        self.assertFalse(failed)
        self.assertEqual(outcomes, {"a::one": ["ok"], "a::two": ["failed"]})

    def test_unknown_events_are_problems(self):
        outcomes, failed, problems = NEXT["parse_libtest_json_events"](
            '{"type": "test", "event": "timeout", "name": "a::one"}\n'
            'not json\n'
            '{"type": "suite", "event": "exploded"}\n')
        self.assertEqual(len(problems), 3, problems)
        self.assertFalse(failed)
        self.assertEqual(outcomes, {})

    def test_a_failed_suite_is_reported(self):
        _outcomes, failed, problems = NEXT["parse_libtest_json_events"](
            '{"type": "suite", "event": "started"}\n'
            '{"type": "suite", "event": "failed"}\n')
        self.assertEqual(problems, [])
        self.assertTrue(failed)

    def test_event_names_split_package_target_and_path(self):
        self.assertEqual(
            NEXT["split_event_name"]("p11scope::alpha$b::one"),
            ("p11scope", "alpha", "b::one"))
        self.assertEqual(
            NEXT["split_event_name"]("p11scope::p11scope$a::one"),
            ("p11scope", "p11scope", "a::one"))
        for bad in ("a::one", "p11scope::alpha", "p11scope::alpha$",
                    "p11scope$alpha$b", "pkg::a::b$c"):
            with self.subTest(bad=bad):
                self.assertIsNone(NEXT["split_event_name"](bad))

    def test_an_exact_run_verifies(self):
        rows = {("p11scope", "a::one"): False, ("p11scope::alpha", "b::one"): True}
        outcomes = {"p11scope::p11scope$a::one": ["ok"],
                    "p11scope::alpha$b::one": ["ignored"]}
        self.assertEqual(NEXT["verify_run"](rows, outcomes, False, [], BINARIES), [])

    def test_ignored_events_may_be_absent(self):
        rows = {("p11scope", "a::one"): False, ("p11scope::alpha", "b::one"): True}
        outcomes = {"p11scope::p11scope$a::one": ["ok"]}
        self.assertEqual(NEXT["verify_run"](rows, outcomes, False, [], BINARIES), [])

    def test_a_missing_execution_is_named(self):
        rows = {("p11scope", "a::one"): False, ("p11scope", "a::two"): False}
        outcomes = {"p11scope::p11scope$a::one": ["ok"]}
        problems = NEXT["verify_run"](rows, outcomes, False, [], BINARIES)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("a::two", problems[0])

    def test_an_unlisted_execution_is_named(self):
        rows = {("p11scope", "a::one"): False}
        outcomes = {"p11scope::p11scope$a::one": ["ok"],
                    "p11scope::alpha$zzz": ["ok"]}
        problems = NEXT["verify_run"](rows, outcomes, False, [], BINARIES)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("zzz", problems[0])

    def test_an_unknown_binary_is_named(self):
        rows = {("p11scope", "a::one"): False}
        outcomes = {"p11scope::p11scope$a::one": ["ok"],
                    "other::beta$q": ["ok"]}
        problems = NEXT["verify_run"](rows, outcomes, False, [], BINARIES)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("outside the rest selection", problems[0])

    def test_a_failed_outcome_is_named(self):
        rows = {("p11scope", "a::one"): False}
        outcomes = {"p11scope::p11scope$a::one": ["failed"]}
        problems = NEXT["verify_run"](rows, outcomes, False, [], BINARIES)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("a::one", problems[0])

    def test_a_failed_suite_is_named(self):
        rows = {("p11scope", "a::one"): False}
        outcomes = {"p11scope::p11scope$a::one": ["ok"]}
        problems = NEXT["verify_run"](rows, outcomes, True, [], BINARIES)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("suite failure", problems[0])

    def test_an_unexpected_ignored_event_is_named(self):
        rows = {("p11scope", "a::one"): False}
        outcomes = {"p11scope::p11scope$a::one": ["ignored"]}
        problems = NEXT["verify_run"](rows, outcomes, False, [], BINARIES)
        self.assertTrue(problems, "a runnable test reported ignored must fail")

    def test_event_problems_fail_the_run(self):
        rows = {("p11scope", "a::one"): False}
        outcomes = {"p11scope::p11scope$a::one": ["ok"]}
        problems = NEXT["verify_run"](rows, outcomes, False, ["line 9: not JSON"], BINARIES)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("line 9", problems[0])

    def test_a_binary_losing_every_event_is_named(self):
        # The run-side killing twin: every event of one binary
        # vanishes. Its rows already fail one by one; the binary cut
        # must name the binary that executed nothing.
        rows = {("p11scope", "a::one"): False,
                ("p11scope::alpha", "b::one"): False,
                ("p11scope::alpha", "b::two"): False}
        outcomes = {"p11scope::p11scope$a::one": ["ok"]}
        problems = NEXT["verify_run"](rows, outcomes, False, [], BINARIES)
        binary = [problem for problem in problems
                  if "executed none" in problem]
        self.assertEqual(len(binary), 1, problems)
        self.assertIn("p11scope::alpha", binary[0])

    def test_an_all_ignored_binary_may_own_no_events(self):
        # The positive twin: nothing ran, so nothing reports; the
        # listing is the presence proof and the run stays green.
        rows = {("p11scope", "a::one"): False,
                ("p11scope::alpha", "b::one"): True,
                ("p11scope::alpha", "b::two"): True}
        outcomes = {"p11scope::p11scope$a::one": ["ok"]}
        self.assertEqual(NEXT["verify_run"](rows, outcomes, False, [], BINARIES), [])

    def test_an_event_name_without_binary_is_named(self):
        rows = {("p11scope", "a::one"): False}
        outcomes = {"p11scope::p11scope$a::one": ["ok"],
                    "a::two": ["ok"]}
        problems = NEXT["verify_run"](rows, outcomes, False, [], BINARIES)
        self.assertTrue(any("does not qualify its binary" in problem
                            for problem in problems), problems)

    def test_ambiguous_attribution_is_named(self):
        binaries = {("p11scope", "dupe"): [("p11scope", "lib"),
                                           ("p11scope::dupe", "test")]}
        rows = {("p11scope", "shared"): False,
                ("p11scope::dupe", "shared"): False}
        # Two owners claim the path: attributing to either would hide
        # the other's execution.
        outcomes = {"p11scope::dupe$shared": ["ok"]}
        problems = NEXT["verify_run"](rows, outcomes, False, [], binaries)
        self.assertTrue(any("attributes ambiguously" in problem
                            for problem in problems), problems)
        # No owner claims the path: same refusal, no silent attribution.
        outcomes = {"p11scope::dupe$stray": ["ok"]}
        problems = NEXT["verify_run"](rows, outcomes, False, [], binaries)
        self.assertTrue(any("attributes ambiguously" in problem
                            for problem in problems), problems)

    def test_an_unlisted_ignored_event_passes(self):
        rows = {("p11scope", "a::one"): False}
        outcomes = {"p11scope::p11scope$a::one": ["ok"],
                    "p11scope::alpha$zzz": ["ignored"]}
        self.assertEqual(NEXT["verify_run"](rows, outcomes, False, [], BINARIES), [])

    def test_unattributable_ignored_events_pass(self):
        binaries = {("p11scope", "dupe"): [("p11scope", "lib"),
                                           ("p11scope::dupe", "test")]}
        rows = {("p11scope", "shared"): True,
                ("p11scope::dupe", "shared"): True}
        # Two owners claim the path, but the event claims no execution.
        outcomes = {"p11scope::dupe$shared": ["ignored"]}
        self.assertEqual(NEXT["verify_run"](rows, outcomes, False, [], binaries), [])
        # No owner claims the path (nextest reports ignored tests
        # beyond the slice): still no execution, still green.
        outcomes = {"p11scope::dupe$stray": ["ignored"]}
        self.assertEqual(NEXT["verify_run"](rows, outcomes, False, [], binaries), [])

    def test_aliased_execution_is_named_twice(self):
        binaries = {("p11scope", "dupe"): [("p11scope", "lib")],
                    ("p11scope", "other"): [("p11scope", "lib")]}
        rows = {("p11scope", "a::one"): False}
        outcomes = {"p11scope::dupe$a::one": ["ok"],
                    "p11scope::other$a::one": ["ok"]}
        problems = NEXT["verify_run"](rows, outcomes, False, [], binaries)
        self.assertTrue(any("executed twice" in problem for problem in problems),
                        problems)

    def test_an_ignored_row_with_execution_is_named(self):
        rows = {("p11scope", "a::one"): True}
        outcomes = {"p11scope::p11scope$a::one": ["ok"]}
        problems = NEXT["verify_run"](rows, outcomes, False, [], BINARIES)
        self.assertTrue(any("listed ignored but executed" in problem
                            for problem in problems), problems)

    def test_a_double_terminal_is_named(self):
        rows = {("p11scope", "a::one"): False}
        outcomes = {"p11scope::p11scope$a::one": ["ok", "ok"]}
        problems = NEXT["verify_run"](rows, outcomes, False, [], BINARIES)
        self.assertTrue(any("terminal outcomes" in problem for problem in problems),
                        problems)


class ConfigTests(unittest.TestCase):
    def test_the_safety_core_is_pinned(self):
        config = tomllib.loads((ROOT / ".config/nextest.toml").read_text(encoding="utf-8"))
        for profile in ("default", "ci"):
            with self.subTest(profile=profile):
                settings = config["profile"][profile]
                if profile == "ci":
                    settings = config["profile"][settings["inherits"]]
                self.assertEqual(settings["retries"], 0)
                self.assertEqual(settings["fail-fast"], False)
                self.assertEqual(settings["test-threads"], "num-cpus")
                self.assertEqual(settings["slow-timeout"], "60s")

    def test_no_termination_or_default_filter_creeps_in(self):
        text = (ROOT / ".config/nextest.toml").read_text(encoding="utf-8")
        for banned in ("terminate-after", "default-filter", "default_filter"):
            self.assertNotIn(banned, text)

    def test_the_fixture_lane_is_serial(self):
        config = tomllib.loads((ROOT / ".config/nextest.toml").read_text(encoding="utf-8"))
        self.assertEqual(config["test-groups"]["fixture-serial"]["max-threads"], 1)
        overrides = config["profile"]["default"]["overrides"]
        serial = [entry for entry in overrides
                  if entry.get("test-group") == "fixture-serial"]
        self.assertEqual(len(serial), 1, overrides)
        for name in ("fixture_provider", "stub_pool_first_mint",
                     "multi_wrapper_oracle"):
            self.assertIn(f"binary(={name})", serial[0]["filter"])


FAKE_RUN_METADATA = {
    "workspace_members": ["p11scope 0.0.0 (path+file:///fake)"],
    "packages": [
        {"id": "p11scope 0.0.0 (path+file:///fake)", "name": "p11scope",
         "targets": [
             {"name": "p11scope", "kind": ["lib"], "test": True,
              "src_path": "/fake/src/lib.rs"},
         ],
         "manifest_path": "/fake/Cargo.toml"},
    ],
}


class RunShardEnvTests(unittest.TestCase):
    def test_run_enables_libtest_json(self):
        seen = {}

        def fake_run(command, kwargs, listed, events_text):
            if "list" in command:
                return mock.Mock(returncode=0, stdout=listed)
            seen["env"] = kwargs.get("env")
            self.assertIn("--extract-to", command)
            kwargs["stdout"].write(events_text)
            return mock.Mock(returncode=0)

        status, _root = run_with_fake_root(fake_run)
        self.assertEqual(status, 0)
        self.assertEqual(seen["env"].get(NEXT["LIBTEST_JSON_ENV"]), "1")


def write_probe_tar(path, members):
    """A plain tar whose members mimic the real archive layout."""
    with tarfile.open(path, "w") as tar:
        for name in members:
            info = tarfile.TarInfo(name)
            body = b"probe"
            info.size = len(body)
            tar.addfile(info, io.BytesIO(body))


def run_with_fake_root(fake_run, preexisting=(), listed=None,
                       metadata=None, events_text=None,
                       simulate_list_extract=True, tools_ok=True):
    if listed is None:
        listed = nextest_list_suites({
            "p11scope": nextest_suite("p11scope", "lib", [("a::one", False)]),
        })
    if events_text is None:
        events_text = libtest_events(("p11scope::p11scope$a::one", "ok"))
    if metadata is None:
        metadata = FAKE_RUN_METADATA
    glb = NEXT["run_shard"].__globals__
    real_subprocess, real_root = glb["subprocess"], glb["ROOT"]
    real_partition_module = glb["partition_module"]

    def fake_capture(command, **kwargs):
        if not command or command[0] != "cargo":
            kwargs = {key: (real_subprocess.PIPE
                            if key in ("stdout", "stderr", "stdin")
                            and isinstance(value, mock.Mock) else value)
                      for key, value in kwargs.items()}
            return real_subprocess.run(command, **kwargs)
        if simulate_list_extract and "list" in command \
                and "--extract-to" in command:
            staged = Path(command[command.index("--extract-to") + 1])
            staged = staged / "target" / "prepared-sources" / "probe-tree"
            staged.mkdir(parents=True, exist_ok=True)
            (staged / "probe.rs").write_bytes(b"rs")
        return fake_run(command, kwargs, listed, events_text)

    fake_module = mock.Mock()
    fake_module.run = fake_capture
    fake_part = mock.Mock()
    fake_part.cargo_metadata = lambda command: metadata
    glb["subprocess"] = fake_module
    glb["partition_module"] = lambda: fake_part
    try:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "ws"
            root.mkdir()
            (root / ".release-rust-version").write_text("1.99.1\n")
            for rel in preexisting:
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("x")
            bindir = Path(temporary) / "bin"
            bindir.mkdir()
            rustup = bindir / "rustup"
            rustup.write_text("#!/bin/sh\nexit %d\n" % (0 if tools_ok else 1))
            rustup.chmod(0o755)
            home = Path(temporary) / "home" / ".cargo" / "bin"
            home.mkdir(parents=True)
            if tools_ok:
                linker = home / "bpf-linker"
                linker.write_bytes(b"x")
                linker.chmod(0o755)
            glb["ROOT"] = root
            events = str(Path(temporary) / "events.jsonl")
            patched = {"PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}",
                       "CARGO_HOME": str(Path(temporary) / "home" / ".cargo")}
            with mock.patch.dict(os.environ, patched):
                status = NEXT["run_shard"]("archive.tar.zst", "1/1", events)
            return status, root
    finally:
        glb["subprocess"] = real_subprocess
        glb["ROOT"] = real_root
        glb["partition_module"] = real_partition_module


class RunShardLayoutTests(unittest.TestCase):
    # The archive's members are target/-rooted (target/debug/p11scope,
    # target/debug/deps/..., verified against a real rest.tar.zst), so
    # --extract-to must name the workspace root: only that destination
    # lands the binaries at their build-time CARGO_BIN_EXE_* absolute
    # paths. One level too deep (target/target/...) reintroduces the
    # NotFound class, which these tests fail closed on.

    def test_extract_to_lands_bins_at_baked_paths(self):
        seen = {}

        def fake_run(command, kwargs, listed, events_text):
            if "list" in command:
                return mock.Mock(returncode=0, stdout=listed)
            operand = command[command.index("--extract-to") + 1]
            seen["operand"] = operand
            # Simulate nextest's extraction of the real member layout,
            # then require the baked-path binary to exist: one level
            # too deep lands it under target/target/... instead.
            with tarfile.open(seen["probe"]) as tar:
                tar.extractall(operand, filter="data")
            baked = Path(operand) / "target" / "debug" / "probe-bin"
            seen["baked"] = baked.is_file()
            kwargs["stdout"].write(events_text)
            return mock.Mock(returncode=0)

        with tempfile.TemporaryDirectory() as temporary:
            probe = str(Path(temporary) / "probe.tar")
            write_probe_tar(probe, ["target/debug/probe-bin",
                                    "target/debug/deps/probe-dep"])
            seen["probe"] = probe
            status, root = run_with_fake_root(fake_run)
        self.assertEqual(status, 0)
        self.assertEqual(seen["operand"], str(root))
        self.assertTrue(seen["baked"],
                        f"baked path missing after extraction to {seen['operand']}")

    def test_run_refuses_an_existing_target_dir(self):
        def fake_run(command, kwargs, listed, events_text):
            if "list" in command:
                return mock.Mock(returncode=0, stdout=listed)
            raise AssertionError("must refuse before running nextest")

        with self.assertRaises(NEXT["NextestPartitionError"]) as raised:
            run_with_fake_root(fake_run, preexisting=["target/debug/old"])
        self.assertIn("refusing to extract", str(raised.exception))

    def test_archive_layout_accepts_target_rooted_members(self):
        with tempfile.TemporaryDirectory() as temporary:
            probe = str(Path(temporary) / "probe.tar")
            write_probe_tar(probe, ["target/debug/p11scope",
                                    "target/debug/deps/p11scope-abc",
                                    "target/nextest/binaries-metadata.json",
                                    "target/prepared-sources/probe-tree/probe.rs"])
            self.assertIsNone(NEXT["assert_archive_layout"](probe))

    def test_archive_layout_refuses_escapes_and_empty_archives(self):
        with tempfile.TemporaryDirectory() as temporary:
            probe = str(Path(temporary) / "probe.tar")
            write_probe_tar(probe, ["target/debug/p11scope",
                                    "third-party/src/probe-tree/probe.rs"])
            with self.assertRaises(NEXT["NextestPartitionError"]) as raised:
                NEXT["assert_archive_layout"](probe)
            self.assertIn("escapes target/", str(raised.exception))
            probe = str(Path(temporary) / "probe2.tar")
            write_probe_tar(probe, ["target/debug/p11scope", "other/x"])
            with self.assertRaises(NEXT["NextestPartitionError"]) as raised:
                NEXT["assert_archive_layout"](probe)
            self.assertIn("escapes target/", str(raised.exception))
            empty = str(Path(temporary) / "empty.tar")
            write_probe_tar(empty, [])
            with self.assertRaises(NEXT["NextestPartitionError"]):
                NEXT["assert_archive_layout"](empty)

    def test_supplement_appends_build_outputs_and_sources(self):
        glb = NEXT["supplement_archive"].__globals__
        real_root = glb["ROOT"]
        try:
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary) / "ws"
                unit = root / "target" / "debug" / "build" / "p11scope-abc"
                out = unit / "out"
                (out / "journal-v1").mkdir(parents=True)
                (out / "journal-v1" / "probe-elf").write_bytes(b"elf")
                (out / "top-level.txt").write_bytes(b"top")
                (unit / "build-script-build").write_bytes(b"driver")
                nested = out / "journal-v1" / "nested-target"
                nested.mkdir()
                (nested / "CACHEDIR.TAG").write_bytes(b"tag")
                (nested / "scratch.o").write_bytes(b"scratch")
                os.link(out / "top-level.txt", out / "hardlinked.txt")
                os.symlink("top-level.txt", out / "linked.txt")
                src = root / "third-party" / "src" / "probe-tree"
                src.mkdir(parents=True)
                (src / "probe.rs").write_bytes(b"rs")
                base = str(Path(temporary) / "base.tar")
                write_probe_tar(base, ["target/debug/probe-bin"])
                archive = str(Path(temporary) / "rest.tar.zst")
                subprocess.run(["zstd", "-q", "-f", base, "-o", archive],
                               check=True, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE)
                glb["ROOT"] = root
                NEXT["supplement_archive"](archive)
                listed = subprocess.run(
                    ["tar", "--list", "--zstd", "-f", archive],
                    check=True, stdout=subprocess.PIPE, text=True).stdout
                for member in ("target/debug/probe-bin",
                               "target/debug/build/p11scope-abc/out/journal-v1/probe-elf",
                               "target/debug/build/p11scope-abc/out/top-level.txt",
                               "target/debug/build/p11scope-abc/out/hardlinked.txt",
                               "target/debug/build/p11scope-abc/out/linked.txt",
                               "target/debug/build/p11scope-abc/build-script-build",
                               "target/prepared-sources/probe-tree/probe.rs"):
                    self.assertIn(member, listed)
                self.assertNotIn("nested-target/scratch.o", listed)
                self.assertNotIn("CACHEDIR.TAG", listed)
        finally:
            glb["ROOT"] = real_root

    def test_supplement_refuses_missing_trees(self):
        glb = NEXT["supplement_archive"].__globals__
        real_root = glb["ROOT"]
        try:
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary) / "ws"
                root.mkdir()
                glb["ROOT"] = root
                with self.assertRaises(NEXT["NextestPartitionError"]) as raised:
                    NEXT["supplement_archive"]("rest.tar.zst")
                self.assertIn("no build output dirs", str(raised.exception))
                out = root / "target" / "debug" / "build" / "p11scope-abc" / "out"
                out.mkdir(parents=True)
                with self.assertRaises(NEXT["NextestPartitionError"]) as raised:
                    NEXT["supplement_archive"]("rest.tar.zst")
                self.assertIn("no p11scope build-script driver", str(raised.exception))
                (out.parent / "build_script_build").write_bytes(b"driver")
                with self.assertRaises(NEXT["NextestPartitionError"]) as raised:
                    NEXT["supplement_archive"]("rest.tar.zst")
                self.assertIn("prepared sources missing", str(raised.exception))
        finally:
            glb["ROOT"] = real_root

    def test_supplement_refuses_without_helpers(self):
        with tempfile.TemporaryDirectory() as temporary:
            with mock.patch.dict(os.environ, {"PATH": temporary}):
                with self.assertRaises(NEXT["NextestPartitionError"]) as raised:
                    NEXT["supplement_archive"]("rest.tar.zst")
                self.assertIn("no tar on PATH", str(raised.exception))

    def test_serial_binaries_are_real_test_targets(self):
        for name in NEXT["SERIAL_SLICE_BINARIES"]:
            self.assertTrue((ROOT / "tests" / f"{name}.rs").is_file(), name)

    def test_a_snapshotter_slice_runs_serially(self):
        listed = nextest_list_suites({
            "p11scope::receipt_build_subjects": nextest_suite(
                "p11scope::receipt_build_subjects", "test", [("t::x", False)]),
        })
        events = libtest_events(("p11scope::receipt_build_subjects$t::x", "ok"))
        metadata = {"workspace_members": FAKE_RUN_METADATA["workspace_members"],
                    "packages": [{
                        "id": "p11scope 0.0.0 (path+file:///fake)",
                        "name": "p11scope",
                        "targets": [{
                            "name": "receipt_build_subjects", "kind": ["test"],
                            "test": True,
                            "src_path": "/fake/tests/receipt_build_subjects.rs",
                        }],
                        "manifest_path": "/fake/Cargo.toml"}]}
        seen = {}

        def fake_run(command, kwargs, listed, events_text):
            if "list" in command:
                return mock.Mock(returncode=0, stdout=listed)
            seen["command"] = command
            kwargs["stdout"].write(events_text)
            return mock.Mock(returncode=0)

        status, _root = run_with_fake_root(
            fake_run, listed=listed, metadata=metadata, events_text=events)
        self.assertEqual(status, 0)
        self.assertIn("--test-threads", seen["command"])
        self.assertEqual(
            seen["command"][seen["command"].index("--test-threads") + 1], "1")

    def test_an_ordinary_slice_stays_parallel(self):
        seen = {}

        def fake_run(command, kwargs, listed, events_text):
            if "list" in command:
                return mock.Mock(returncode=0, stdout=listed)
            seen["command"] = command
            kwargs["stdout"].write(events_text)
            return mock.Mock(returncode=0)

        status, _root = run_with_fake_root(fake_run)
        self.assertEqual(status, 0)
        self.assertNotIn("--test-threads", seen["command"])

    def test_prepared_sources_land_in_the_checkout(self):
        seen = {}

        def fake_run(command, kwargs, listed, events_text):
            if "list" in command:
                return mock.Mock(returncode=0, stdout=listed)
            root = NEXT["run_shard"].__globals__["ROOT"]
            seen["placed"] = (root / "third-party" / "src"
                              / "probe-tree" / "probe.rs").is_file()
            kwargs["stdout"].write(events_text)
            return mock.Mock(returncode=0)

        status, _root = run_with_fake_root(fake_run)
        self.assertEqual(status, 0)
        self.assertTrue(seen["placed"])

    def test_run_refuses_without_extracted_prepared_sources(self):
        def fake_run(command, kwargs, listed, events_text):
            if "list" in command:
                return mock.Mock(returncode=0, stdout=listed)
            raise AssertionError("must refuse before running nextest")

        with self.assertRaises(NEXT["NextestPartitionError"]) as raised:
            run_with_fake_root(fake_run, simulate_list_extract=False)
        self.assertIn("lacks prepared sources", str(raised.exception))

    def test_nightly_constant_matches_provisioners(self):
        toolchain = NEXT["NIGHTLY_TOOLCHAIN"]
        release = (ROOT / "scripts" / "build-release.sh").read_text(encoding="utf-8")
        self.assertIn(f"--toolchain {toolchain} cargo", release)
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn(f"rustup toolchain install {toolchain}", workflow)

    def test_slice_tools(self):
        with tempfile.TemporaryDirectory() as temporary:
            bindir = Path(temporary) / "bin"
            bindir.mkdir()
            home = Path(temporary) / "home" / ".cargo"
            (home / "bin").mkdir(parents=True)
            patched = {"PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}",
                       "CARGO_HOME": str(home)}
            rustup = bindir / "rustup"
            rustup.write_text("#!/bin/sh\nexit 1\n")
            rustup.chmod(0o755)
            with mock.patch.dict(os.environ, patched):
                with self.assertRaises(NEXT["NextestPartitionError"]) as raised:
                    NEXT["assert_slice_tools"]()
                self.assertIn("toolchain installed", str(raised.exception))
            rustup.write_text("#!/bin/sh\nexit 0\n")
            with mock.patch.dict(os.environ, patched):
                with self.assertRaises(NEXT["NextestPartitionError"]) as raised:
                    NEXT["assert_slice_tools"]()
                self.assertIn("bpf-linker", str(raised.exception))
            linker = home / "bin" / "bpf-linker"
            linker.write_bytes(b"x")
            linker.chmod(0o755)
            with mock.patch.dict(os.environ, patched):
                self.assertIsNone(NEXT["assert_slice_tools"]())

    def test_run_refuses_without_slice_tools(self):
        def fake_run(command, kwargs, listed, events_text):
            raise AssertionError("must refuse before listing")

        with self.assertRaises(NEXT["NextestPartitionError"]) as raised:
            run_with_fake_root(fake_run, tools_ok=False)
        self.assertIn("toolchain installed", str(raised.exception))


class CliTests(unittest.TestCase):
    def test_usage_errors_exit_2(self):
        for argv in ([], ["bogus"], ["ledger", "--archive", "a"],
                    ["run", "--archive", "a", "--partition", "1/2"],
                    ["ledger", "--archive", "a", "--shards", "4", "--archive", "b"]):
            with self.subTest(argv=argv):
                self.assertEqual(NEXT["main"](list(argv)), 2)

    def test_zero_shards_is_a_refusal(self):
        self.assertEqual(NEXT["main"](["ledger", "--archive", "a", "--shards", "0"]), 1)


class RestWeightsTests(unittest.TestCase):
    def test_weights_name_real_test_targets(self):
        weights = json.loads((ROOT / "scripts/ci-rest-weights.json").read_text(encoding="utf-8"))
        self.assertEqual(weights["target"], "rest")
        toolchain = (ROOT / ".release-rust-version").read_text(encoding="utf-8").strip()
        metadata = json.loads(subprocess.run(
            ["cargo", f"+{toolchain}", "metadata", "--no-deps", "--offline",
             "--format-version", "1"],
            cwd=ROOT, stdout=subprocess.PIPE, text=True, check=True,
        ).stdout)
        members = set(metadata["workspace_members"])
        targets = set()
        for package in metadata["packages"]:
            if package["id"] not in members:
                continue
            for target in package["targets"]:
                if target["kind"] == ["test"] and target.get("test", True):
                    targets.add(target["name"])
        self.assertTrue(set(weights["seconds"]) <= targets,
                        "rest weights name targets outside the workspace")


if __name__ == "__main__":
    unittest.main()
