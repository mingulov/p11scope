#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""The pre-arm witness CLI executor scripts (cases: cli_cells_cases.py).

tests/prearm_witness_cli.rs holds the cells.

Run: python3 -I tests/python/test_witness_cli_vng.py -v
"""

import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from cli_cells_cases import CliCellsCases  # noqa: E402


class WitnessCliScriptTests(CliCellsCases, unittest.TestCase):
    SOURCE = "tests/prearm_witness_cli.rs"
    EXPECTED_CELLS = [
        "privileged_profile_pid_prearm_clean_exact_counts",
        "privileged_profile_cgroup_prearm_clean_exact_counts",
        "privileged_profile_system_prearm_clean_exact_counts",
        "privileged_profile_system_learned_provider_second_round_catches_oneshots",
        "privileged_profile_metrics_system_prearm_clean_exact_counts",
        "privileged_profile_pid_prearm_twin_exact_window",
        "privileged_trace_system_prearm_clean_exact_counts",
        "privileged_trace_system_prearm_shared_provider_honest_accounting",
        "privileged_profile_system_learned_provider_private_mount_is_learned_and_counted",
    ]
    NAME = "witness"
    TESTBIN = "prearm_witness_cli"
    TEST_HOOK = "WITNESS_CLI_VNG_TEST"
    CACHE_ENV = "WITNESS_VNG_CACHE"
    SCRATCH_MODE = "700"
    DROP_TARGET = False
    INTERMITTENT = True


if __name__ == "__main__":
    unittest.main()
