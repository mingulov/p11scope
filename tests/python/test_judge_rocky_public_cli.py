#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""The Rocky public-CLI judge runs the uniform gate plus the F1 record carve-out.

scripts/ci/judge-rocky-public-cli.py judges the Rocky vendor-kernel leg,
where `system` and `mt-system` land expected-failure on the oracle's
typed rocky-f1 record. These tests pin the judge's closed cell sets and
uniform declaration against privileged-kernels.yml, its F1 record against
the oracle behaviorally, and both outcomes: one allowed leg (the exact
F1 shape with run-bound records) and every declined shape (a missing
or stale sidecar, a wrong record field, another failed cell, an
unexpected pass, a closed-set violation).

Run: python3 -I tests/python/test_judge_rocky_public_cli.py -v
"""

import ast
import importlib.util
import json
import re
import runpy
import shlex
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
JUDGE = ROOT / "scripts" / "ci" / "judge-rocky-public-cli.py"
PRIV_YML = ROOT / ".github" / "workflows" / "privileged-kernels.yml"
ORACLE = ROOT / "scripts" / "public-cli-oracle.py"
SHELL = ROOT / "scripts" / "qualify-public-cli.sh"
VNG = ROOT / "scripts" / "qualify-public-cli-vng.sh"
FIXTURES = ROOT / "tests" / "fixtures" / "public-cli-rocky-f1"
RUN_ID = "judge-rocky-test-run"


def load_judge():
    spec = importlib.util.spec_from_file_location("judge_rocky_public_cli", JUDGE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def public_cli_job():
    """The public-CLI part of the one job per kernel, up to its upload."""
    text = PRIV_YML.read_text(encoding="utf-8")
    start = text.index("\n  kernel:\n") + 1
    return text[start:text.index("      - name: Upload the CLI results\n", start)]


def yml_set(job, name):
    match = re.search(name + r" = \{(.*?)\}", job, re.S)
    assert match is not None, "no %s set in the public-cli judge" % name
    return set(ast.literal_eval("{" + match.group(1) + "}"))


def inline_gate_source(job, rocky):
    """The public-CLI inline python with the leg interpolated.

    Extracts the heredoc behind the cells gate invocation (not the
    doctor check's), so the harness below runs the workflow's own
    gate text, never a copy.
    """
    start = job.index('python3 -I - "$out/cells/results.jsonl"')
    heredoc = job.index("<<'PY'", start)
    end = job.index("\n          PY", heredoc)
    block = job[job.index("\n", heredoc) + 1:end]
    return textwrap.dedent(block).replace("${{ matrix.rocky }}", rocky)


def yml_check_declaration(job):
    """The direct check-cell-results declaration in the public-cli job.

    The job carries two qualify-public-cli.sh invocations (the host
    run-cell-script call and the shared direct call); both must agree,
    and the direct call's declaration is what the rocky judge mirrors.
    """
    calls = []
    for match in re.finditer(r"^( *)python3 -I scripts/ci/check-cell-results\.py ",
                             job, re.M):
        lines = []
        for line in job[match.start():].splitlines():
            lines.append(line)
            if not line.rstrip().endswith("\\"):
                break
        tokens = shlex.split("\n".join(lines), comments=False, posix=True)
        if len(tokens) < 4 or tokens[3] != "$out/cells/results.jsonl":
            # The minimal-setcap gate judges another stream; only the
            # shared public-cli cells declaration is mirrored here.
            continue
        decl = {"smoke": [], "expected": [], "required": [],
                "intermittent": [], "runner": None, "host": None}
        cursor = 3
        while cursor < len(tokens):
            token = tokens[cursor]
            if token == "--allow-nonqualifying":
                decl["smoke"].append(tokens[cursor + 1])
                cursor += 2
            elif token == "--expected-failure":
                decl["expected"].append(tokens[cursor + 1])
                cursor += 2
            elif token == "--require":
                decl["required"].append(tokens[cursor + 1])
                cursor += 2
            elif token == "--intermittent-failure":
                decl["intermittent"].append(tokens[cursor + 1])
                cursor += 2
            elif token == "--known-failing-runner":
                decl["runner"] = tokens[cursor + 1]
                cursor += 2
            elif token == "--known-failing-host":
                decl["host"] = tokens[cursor + 1]
                cursor += 2
            elif token in ("--known-failing-results", "--require-file"):
                cursor += 2
            elif token == "fi":
                cursor += 1
            else:
                cursor += 1
        calls.append(decl)
    assert calls, "no direct check-cell-results call in the public-cli job"
    first = calls[0]
    for call in calls[1:]:
        assert call == first, "direct check-cell-results calls disagree"
    return first


class JudgeRockyPublicCliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        assert JUDGE.is_file(), "judge script is missing"
        cls.judge = load_judge()
        cls.oracle = runpy.run_path(str(ORACLE))

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="judge-rocky-")
        self.addCleanup(self.temp.cleanup)
        self.cells = Path(self.temp.name) / "cells"
        self.cells.mkdir()

    def write_leg(self, rows, sidecars=()):
        (self.cells / "results.jsonl").write_text(
            "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows),
            encoding="utf-8")
        for name, document in sidecars:
            if isinstance(document, str):
                (self.cells / name).write_text(document, encoding="utf-8")
            else:
                (self.cells / name).write_text(json.dumps(document),
                                               encoding="utf-8")

    def base_rows(self):
        rows = []
        for cell in sorted(self.judge.NEED):
            if cell in self.judge.ROCKY_F1_CELLS:
                rows.append({"cell": cell, "pass": False,
                             "qualification": "expected-failure",
                             "detail": "KNOWN-GAP (rocky-f1): filed",
                             "run_id": RUN_ID})
            elif cell in self.judge.SMOKE_CELLS:
                rows.append({"cell": cell, "pass": False,
                             "qualification": "nonqualifying",
                             "detail": "smoke"})
            elif cell in self.judge.EXPECTED_CELLS:
                rows.append({"cell": cell, "pass": False,
                             "qualification": "expected-failure",
                             "detail": "known"})
            else:
                rows.append({"cell": cell, "pass": True,
                             "qualification": "qualified",
                             "detail": "ok"})
        return rows

    def base_sidecars(self):
        return [(cell + ".typed-failure.json",
                 {"cell": cell, "run_id": RUN_ID,
                  "signature": self.judge.f1_record(cell)})
                for cell in sorted(self.judge.ROCKY_F1_CELLS)]

    def run_judge(self):
        return subprocess.run(
            [sys.executable, "-I", str(JUDGE), str(self.cells)],
            capture_output=True, text=True, timeout=120)

    def test_cell_sets_match_the_uniform_judge(self):
        job = public_cli_job()
        self.assertEqual(self.judge.NEED, yml_set(job, "need"))
        self.assertEqual(self.judge.SMOKE_CELLS, yml_set(job, "smoke_cells"))
        self.assertEqual(self.judge.EXPECTED_CELLS, yml_set(job, "expected_cells"))
        self.assertEqual(self.judge.INTERMITTENT_CELLS,
                         yml_set(job, "intermittent_cells"))
        self.assertEqual(self.judge.ROCKY_F1_CELLS, {"system", "mt-system"})
        self.assertLess(self.judge.ROCKY_F1_CELLS, self.judge.NEED)
        self.assertTrue(self.judge.ROCKY_F1_CELLS.isdisjoint(
            self.judge.SMOKE_CELLS | self.judge.EXPECTED_CELLS
            | self.judge.INTERMITTENT_CELLS))

    def test_rocky_expected_augmentation_matches_the_workflow(self):
        # The inline public-CLI gate admits the two carved rows on the
        # rocky leg only; the augmentation names exactly the carved
        # set, so a uniform change fails here until re-pinned.
        job = public_cli_job()
        self.assertIn('if "${{ matrix.rocky }}" == "true":', job)
        match = re.search(r"expected_cells = expected_cells \| (\{.*?\})",
                          job, re.S)
        self.assertIsNotNone(match, "no rocky expected augmentation")
        self.assertEqual(ast.literal_eval(match.group(1)),
                         set(self.judge.ROCKY_F1_CELLS))

    def test_inline_record_matches_the_judge(self):
        # The inline gate's record literal equals the judge's record
        # for each carved cell, so the two verifiers never drift.
        job = public_cli_job()
        match = re.search(r"f1_record = (\{.*?\})", job, re.S)
        self.assertIsNotNone(match, "no inline f1_record")
        record = ast.literal_eval(match.group(1))
        for cell in ("system", "mt-system"):
            self.assertEqual(dict(record, cell=cell),
                             self.judge.f1_record(cell))

    def run_inline_gate(self, rocky, rows, sidecars=()):
        for stale in self.cells.glob("*.typed-failure.json"):
            stale.unlink()
        self.write_leg(rows, sidecars)
        source = inline_gate_source(public_cli_job(), rocky)
        script = Path(self.temp.name) / ("inline-%s.py" % (rocky or "main"))
        script.write_text(source, encoding="utf-8")
        return subprocess.run(
            [sys.executable, "-I", str(script),
             str(self.cells / "results.jsonl")],
            capture_output=True, text=True, timeout=120, cwd=ROOT)

    def test_inline_gate_demands_the_record_on_rocky(self):
        # The inline gate admits a carved row only on its verified
        # run-bound record, never on the judge having run: the exact
        # leg passes, while the same rows without sidecars (a
        # neutered judge block) fail naming both cells.
        result = self.run_inline_gate("true", self.base_rows(),
                                      self.base_sidecars())
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.run_inline_gate("true", self.base_rows(), [])
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("carved cell system lacks a verified F1 record",
                      result.stderr)
        self.assertIn("carved cell mt-system lacks a verified F1 record",
                      result.stderr)

    def test_inline_gate_ignores_records_off_rocky(self):
        # Off the rocky leg the record check is inert: a mainline
        # leg with passing carved cells and no sidecars qualifies.
        rows = self.base_rows()
        for row in rows:
            if row["cell"] in self.judge.ROCKY_F1_CELLS:
                row.update({"pass": True, "qualification": "qualified",
                            "detail": "ok"})
                row.pop("run_id")
        result = self.run_inline_gate("", rows, [])
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_record_matches_the_oracle(self):
        # Behavioral pin, no literal to drift: the judge's record for
        # each carved cell equals what the oracle mints for the real
        # F1 evidence from the rocky CI leg.
        for cell in ("system", "mt-system"):
            with self.subTest(cell=cell):
                evidence = json.loads(
                    (FIXTURES / (cell + ".json")).read_text(
                        encoding="utf-8"))["evidence"]
                self.assertEqual(
                    self.oracle["rocky_f1_gap_signature"](evidence, cell),
                    self.judge.f1_record(cell))

    def test_uniform_declaration_matches_the_workflow(self):
        # The judge's uniform run mirrors the shared mainline
        # declaration cell for cell, extended by exactly the two
        # carved expected cells.
        decl = yml_check_declaration(public_cli_job())
        self.assertEqual(set(decl["smoke"]), set(self.judge.SMOKE_CELLS))
        self.assertEqual(set(decl["expected"]), set(self.judge.EXPECTED_CELLS))
        self.assertEqual(set(decl["required"]),
                         set(self.judge.NEED) - set(self.judge.EXPECTED_CELLS)
                         - set(self.judge.INTERMITTENT_CELLS))
        self.assertEqual(
            sorted(decl["intermittent"]),
            sorted("%s=%s" % (cell, lane)
                   for cell, lane in self.judge.INTERMITTENT_LANES.items()))
        self.assertEqual(set(self.judge.INTERMITTENT_LANES),
                         set(self.judge.INTERMITTENT_CELLS))
        argv = self.judge.uniform_gate_argv(self.cells)
        self.assertEqual(argv[:4],
                         [sys.executable, "-I",
                          str(ROOT / "scripts/ci/check-cell-results.py"),
                          str(self.cells / "results.jsonl")])
        got = {"smoke": [], "expected": [], "required": [],
               "intermittent": []}
        cursor = 4
        while cursor < len(argv):
            token = argv[cursor]
            if token == "--allow-nonqualifying":
                got["smoke"].append(argv[cursor + 1])
            elif token == "--expected-failure":
                got["expected"].append(argv[cursor + 1])
            elif token == "--require":
                got["required"].append(argv[cursor + 1])
            elif token == "--intermittent-failure":
                got["intermittent"].append(argv[cursor + 1])
            else:
                self.fail("unexpected uniform gate argument: %s" % token)
            cursor += 2
        self.assertEqual(set(got["smoke"]), set(decl["smoke"]))
        self.assertEqual(set(got["expected"]),
                         set(decl["expected"]) | set(self.judge.ROCKY_F1_CELLS))
        self.assertEqual(set(got["required"]), set(decl["required"]))
        self.assertEqual(sorted(got["intermittent"]),
                         sorted(decl["intermittent"]))

    def test_accepts_the_exact_f1_leg(self):
        self.write_leg(self.base_rows(), self.base_sidecars())
        result = self.run_judge()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ROCKY-F1 system ", result.stdout)
        self.assertIn("ROCKY-F1 mt-system ", result.stdout)
        self.assertIn("44 rows ok", result.stdout)

    def test_accepts_an_intermittent_landing(self):
        rows = self.base_rows()
        for row in rows:
            if row["cell"] == "counter-counts-system":
                row.update({"pass": False, "qualification": "expected-failure",
                            "detail": "burst"})
        self.write_leg(rows, self.base_sidecars())
        result = self.run_judge()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("1 of 4 intermittent failures", result.stdout)

    def declined(self, rows, sidecars, problem):
        self.write_leg(rows, sidecars)
        result = self.run_judge()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(problem, result.stderr, result.stdout)

    def test_rejects_an_unexpected_f1_pass(self):
        rows = self.base_rows()
        for row in rows:
            if row["cell"] == "system":
                row.update({"pass": True, "qualification": "qualified",
                            "detail": "ok"})
                row.pop("run_id")
        self.declined(rows, self.base_sidecars(),
                      "carved cell system is not a failed expected-failure row")

    def test_rejects_a_missing_sidecar(self):
        self.declined(self.base_rows(), [],
                      "missing F1 sidecar for system")

    def test_rejects_a_stale_sidecar(self):
        sidecars = [(name, dict(doc, run_id="another-run"))
                    for name, doc in self.base_sidecars()]
        self.declined(self.base_rows(), sidecars,
                      "typed failure record for system is not bound to this run")

    def test_rejects_a_foreign_sidecar(self):
        sidecars = []
        for name, doc in self.base_sidecars():
            forged = dict(doc)
            forged["cell"] = "mt-system" if doc["cell"] == "system" else "system"
            sidecars.append((name, forged))
        self.declined(self.base_rows(), sidecars,
                      "typed failure record for system is not a run-bound record")

    def test_rejects_a_malformed_sidecar(self):
        self.declined(self.base_rows(),
                      [("system.typed-failure.json", "not json\n"),
                       ("mt-system.typed-failure.json",
                        dict(self.base_sidecars()[1][1]))],
                      "typed failure record for system is missing or invalid JSON")

    def test_rejects_a_wrong_record_field(self):
        fields = {"branch": "rocky_f1_typo", "lane": "metrics",
                  "mode": "metrics", "known_gap": "rocky_f2",
                  "all_other_checks": "unknown"}
        for field, value in fields.items():
            with self.subTest(field=field):
                sidecars = []
                for name, doc in self.base_sidecars():
                    forged = {"cell": doc["cell"], "run_id": doc["run_id"],
                              "signature": dict(doc["signature"])}
                    if doc["cell"] == "system":
                        forged["signature"][field] = value
                    sidecars.append((name, forged))
                self.declined(self.base_rows(), sidecars,
                              "wrong F1 record for system")
        with self.subTest(field="extra-key"):
            sidecars = []
            for name, doc in self.base_sidecars():
                forged = {"cell": doc["cell"], "run_id": doc["run_id"],
                          "signature": dict(doc["signature"])}
                if doc["cell"] == "system":
                    forged["signature"]["gap_class"] = "lossy"
                sidecars.append((name, forged))
            self.declined(self.base_rows(), sidecars,
                          "wrong F1 record for system")
        with self.subTest(field="missing-key"):
            sidecars = []
            for name, doc in self.base_sidecars():
                forged = {"cell": doc["cell"], "run_id": doc["run_id"],
                          "signature": dict(doc["signature"])}
                if doc["cell"] == "system":
                    del forged["signature"]["all_other_checks"]
                sidecars.append((name, forged))
            self.declined(self.base_rows(), sidecars,
                          "wrong F1 record for system")

    def test_rejects_a_missing_carved_row(self):
        rows = [row for row in self.base_rows() if row["cell"] != "system"]
        self.declined(rows, self.base_sidecars(), "missing carved cell system")

    def test_rejects_a_third_carved_cell(self):
        # The closed set backstops the allowance: a third carved row
        # fails undeclared even with a well-formed record.
        rows = self.base_rows()
        for row in rows:
            if row["cell"] == "run-short":
                row.update({"pass": False, "qualification": "expected-failure",
                            "detail": "filed", "run_id": RUN_ID})
        sidecars = self.base_sidecars() + [
            ("run-short.typed-failure.json",
             {"cell": "run-short", "run_id": RUN_ID,
              "signature": self.judge.f1_record("run-short")})]
        self.write_leg(rows, sidecars)
        result = self.run_judge()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("uniform check-cell-results gate failed", result.stderr)
        self.assertIn("undeclared expected failures: run-short",
                      result.stderr)

    def test_rejects_a_dropped_uniform_row(self):
        # The uniform subprocess runs: dropping a non-carved row fails
        # the judge even with both records valid.
        rows = [row for row in self.base_rows() if row["cell"] != "doctor"]
        self.write_leg(rows, self.base_sidecars())
        result = self.run_judge()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("uniform check-cell-results gate failed", result.stderr)
        self.assertIn("missing required cells: doctor", result.stderr)

    def test_rejects_a_missing_cell(self):
        rows = [row for row in self.base_rows() if row["cell"] != "doctor"]
        self.declined(rows, self.base_sidecars(), "missing cell doctor")

    def test_rejects_an_extra_cell(self):
        rows = self.base_rows()
        rows.append({"cell": "intruder", "pass": True,
                     "qualification": "qualified", "detail": "ok"})
        self.declined(rows, self.base_sidecars(), "extra cell intruder")

    def test_rejects_a_duplicate_cell(self):
        rows = self.base_rows()
        rows.append(dict(rows[0]))
        self.declined(rows, self.base_sidecars(), "duplicate cell")

    def test_rejects_a_malformed_row(self):
        (self.cells / "results.jsonl").write_text("not json\n", encoding="utf-8")
        result = self.run_judge()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("line 1", result.stderr)

    def test_rejects_another_failed_cell(self):
        rows = self.base_rows()
        for row in rows:
            if row["cell"] == "run-short":
                row.update({"pass": False, "qualification": "failed",
                            "detail": "straddle"})
        self.write_leg(rows, self.base_sidecars())
        result = self.run_judge()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("uniform check-cell-results gate failed", result.stderr)
        self.assertIn("failed qualified cell run-short", result.stderr)

    def test_rejects_a_missing_expected_failure(self):
        rows = self.base_rows()
        for row in rows:
            if row["cell"] == "profile-cgroup":
                row.update({"pass": True, "qualification": "qualified",
                            "detail": "ok"})
        self.write_leg(rows, self.base_sidecars())
        result = self.run_judge()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("uniform check-cell-results gate failed", result.stderr)
        self.assertIn("missing expected failures: profile-cgroup", result.stderr)

    def test_rejects_a_missing_smoke_row(self):
        rows = [row for row in self.base_rows() if row["cell"] != "trace-pid"]
        self.write_leg(rows, self.base_sidecars())
        result = self.run_judge()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("uniform check-cell-results gate failed", result.stderr)
        self.assertIn("missing nonqualifying: trace-pid", result.stderr)

    def test_rejects_a_bad_intermittent_row(self):
        rows = self.base_rows()
        for row in rows:
            if row["cell"] == "select-endpoint-system":
                row.update({"pass": False, "qualification": "failed",
                            "detail": "broken"})
        self.write_leg(rows, self.base_sidecars())
        result = self.run_judge()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("uniform check-cell-results gate failed", result.stderr)
        self.assertIn("failed qualified cell select-endpoint-system",
                      result.stderr)

    def test_rejects_bad_usage(self):
        for argv in ([], ["a", "b"]):
            with self.subTest(argv=argv):
                result = subprocess.run(
                    [sys.executable, "-I", str(JUDGE), *argv],
                    capture_output=True, text=True, timeout=60)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("usage", result.stderr)
        result = subprocess.run(
            [sys.executable, "-I", str(JUDGE),
             str(self.cells / "absent")],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("cells dir not found", result.stderr)


class RockyPlumbingTests(unittest.TestCase):
    """The allowance flag reaches the oracle on the rocky leg only.

    Static pins (the exit-chain precedent): the harness maps
    P11SCOPE_ALLOW_ROCKY_F1_GAP to --allow-rocky-f1-gap for the two
    carved cells and no other, and only the rocky inner-disk leg of
    the vng wrapper sets it.
    """

    def test_harness_maps_rocky_env_to_flag_on_carved_cells_only(self):
        text = SHELL.read_text(encoding="utf-8")
        # The variable is read exactly once (the mapping guard); a
        # second read fails the pin. (Its two comments document it.)
        self.assertEqual(text.count('"${P11SCOPE_ALLOW_ROCKY_F1_GAP:-0}"'), 1)
        self.assertEqual(text.count("P11SCOPE_ALLOW_ROCKY_F1_GAP"), 3)
        match = re.search(
            r"# Rocky F1 carve-out.*?\n(.*?extra\+=\(--allow-rocky-f1-gap\)\n  fi\n)",
            text, re.S)
        self.assertIsNotNone(match, "no rocky env mapping in judge()")
        block = match.group(1)
        self.assertIn('[[ "${4:-}" = system || "${4:-}" = mt-system ]]',
                      block)
        self.assertIn('"${P11SCOPE_ALLOW_ROCKY_F1_GAP:-0}" = 1', block)
        self.assertNotIn("mt-system-metrics", block)
        self.assertNotIn("mt-system-trace", block)

    def test_vng_sets_rocky_env_on_rocky_leg_only(self):
        text = VNG.read_text(encoding="utf-8")
        # Assigned exactly once, on the rocky inner-disk command (the
        # header comment documents it); the mainline inner.sh heredoc
        # below never sets it.
        self.assertEqual(
            len(re.findall(r"^P11SCOPE_ALLOW_ROCKY_F1_GAP=1 ", text, re.M)), 1)
        disk, _, mainline = text.partition('cat > "$OUT/inner.sh"')
        self.assertIn("P11SCOPE_ALLOW_ROCKY_F1_GAP=1", disk)
        self.assertNotIn("P11SCOPE_ALLOW_ROCKY_F1_GAP", mainline)


if __name__ == "__main__":
    unittest.main(verbosity=2)
