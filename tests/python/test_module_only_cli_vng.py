#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""The module-only CLI executor scripts (cases: cli_cells_cases.py).

tests/module_only_cli.rs holds the cells.

Run: python3 -I tests/python/test_module_only_cli_vng.py -v
"""

import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from cli_cells_cases import CliCellsCases  # noqa: E402


class ModuleOnlyCliScriptTests(CliCellsCases, unittest.TestCase):
    SOURCE = "tests/module_only_cli.rs"
    EXPECTED_CELLS = [
        "privileged_profile_pid_module_only_exact_counts",
        "privileged_profile_pid_module_only_target_exit_ends_capture",
        "privileged_profile_system_module_only_exact_counts",
        "privileged_profile_system_module_only_unlisted_zero_records",
        "privileged_run_module_only_exact_counts",
    ]
    NAME = "module-only"
    TESTBIN = "module_only_cli"
    TEST_HOOK = "MODULE_ONLY_CLI_VNG_TEST"
    CACHE_ENV = "MODULE_ONLY_VNG_CACHE"
    # The run cell's demoted child must traverse the private TMPDIR.
    SCRATCH_MODE = "711"
    DROP_TARGET = True
    INTERMITTENT = False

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
