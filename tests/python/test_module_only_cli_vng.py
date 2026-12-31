#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""The module-only CLI executor scripts (cases: cli_cells_cases.py).

tests/module_only_cli.rs holds the cells.

Run: python3 -I tests/python/test_module_only_cli_vng.py -v
"""

import json
import re
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from cli_cells_cases import ROOT, CliCellsCases  # noqa: E402


class ModuleOnlyCliScriptTests(CliCellsCases, unittest.TestCase):
    SOURCE = "tests/module_only_cli.rs"
    # The CI job installs no Kryoptic, so its runner leaves those cells out.
    NOT_RUN = "_kryoptic_"
    NAME = "module-only"
    TESTBIN = "module_only_cli"
    TEST_HOOK = "MODULE_ONLY_CLI_VNG_TEST"
    CACHE_ENV = "MODULE_ONLY_VNG_CACHE"
    # The run cell's demoted child must traverse the private TMPDIR.
    SCRATCH_MODE = "711"
    DROP_TARGET = True
    INTERMITTENT = False

    def known_failing(self):
        ledger = json.loads((ROOT / "tests/known-failing.json").read_text(encoding="utf-8"))
        rows = [row for row in ledger["rows"]
                if row["runner"] == "cell:scripts/ci/run-module-only-cli.sh"]
        cells = [row["cell"] for row in rows if row["cell"] in self.EXPECTED_CELLS]
        self.assertTrue(cells)
        return cells

    def test_the_known_failures_pass_and_no_other(self):
        known = self.known_failing()
        result, _ = self.run_script("v6.6.157", extra_env={"FAKE_KNOWN_FAILING": " ".join(known)})
        self.assertEqual(result.returncode, 0, result.stderr)
        other = next(cell for cell in self.EXPECTED_CELLS if cell not in known)
        result, _ = self.run_script(
            "v6.6.157", extra_env={"FAKE_KNOWN_FAILING": " ".join([*known, other])})
        self.assertEqual(result.returncode, 2, result.stderr)

    def test_the_wrapper_and_the_workflow_name_the_same_known_failures(self):
        wrapper = self.script.read_text(encoding="utf-8")
        declared = wrapper.split("INTERMITTENT=(", 1)[1].split(")", 1)[0].split()
        workflow = (ROOT / ".github/workflows/privileged-kernels.yml").read_text(encoding="utf-8")
        gate = re.findall(r"--expected-failure (privileged_every_call_\S+)", workflow)
        self.assertEqual(sorted(declared), sorted(gate))
        self.assertEqual(sorted(declared), sorted(self.known_failing()))

    def test_root_invoker_without_a_drop_target_is_a_harness_error(self):
        # A root invoker names no non-root account: fail fast in the
        # harness instead of baking SUDO_UID=0 for the run cell to refuse.
        for body in ("#!/bin/sh\necho 0\n",
                     "#!/bin/sh\nif [ \"$1\" = -g ]; then echo 0; else echo 1001; fi\n"):
            with self.subTest(id_stub=body):
                self.stub("id", body)
                result, out = self.run_script("v6.6.157")
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("non-root drop target", result.stderr)
                self.assertFalse((out / "inner.sh").is_file())


if __name__ == "__main__":
    unittest.main()
