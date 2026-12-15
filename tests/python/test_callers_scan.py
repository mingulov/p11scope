# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Strict-parse and scan-refusal controls for the CALLERS scanner.

Unit seam for `parse_generated` in the shared hostenv scanner
(`crates/shared/scopekit-hostenv/scripts/callers_scan.py`): every
malformed-region branch returns its own typed error instead of a
silent empty/partial table, a bad battery regex fails at compile
time, and a degraded grep (exit > 1) raises instead of returning a
truncated hit list. The subprocess seam (checker/generator exit
codes and no-write refusals) is pinned in
`crates/shared/scopekit-hostenv/tests/checker_controls.rs`.

Run: python3 -I tests/python/test_callers_scan.py -v
"""

import importlib.util
import re
import shutil
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCAN_PATH = ROOT / "crates/shared/scopekit-hostenv/scripts/callers_scan.py"


def load_scan():
    spec = importlib.util.spec_from_file_location("callers_scan", SCAN_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SCAN = load_scan()
ROW = "| `src/sw.rs:8` | pub struct FdLease { pub owner: usize } | fd-lease | prod |  |"


def region(*body_lines):
    return "\n".join(
        ["# scratch", "", SCAN.GENERATED_BEGIN, *body_lines, SCAN.GENERATED_END, ""]
    )


def valid_region():
    return region(SCAN.TABLE_HEADER, SCAN.TABLE_SEPARATOR, ROW)


class ParseGeneratedTest(unittest.TestCase):
    def assert_error(self, text, needle):
        rows, errors = SCAN.parse_generated(text)
        self.assertTrue(
            any(needle in e for e in errors),
            f"expected an error containing {needle!r}, got rows={rows} errors={errors}",
        )
        return rows

    def test_valid_region_parses(self):
        rows, errors = SCAN.parse_generated(valid_region())
        self.assertEqual(errors, [])
        self.assertEqual(len(rows), 1)
        self.assertEqual(
            (rows[0]["path"], rows[0]["line"], rows[0]["klass"]),
            ("src/sw.rs", 8, "prod"),
        )

    def test_absent_region_is_empty_not_error(self):
        rows, errors = SCAN.parse_generated("# no markers here\n")
        self.assertEqual((rows, errors), ([], []))

    def test_malformed_marker_pairs(self):
        cases = {
            "begin only": region(SCAN.TABLE_HEADER).replace(SCAN.GENERATED_END + "\n", ""),
            "end only": valid_region().replace(SCAN.GENERATED_BEGIN + "\n", ""),
            "duplicate begin": valid_region().replace(
                SCAN.GENERATED_BEGIN + "\n",
                SCAN.GENERATED_BEGIN + "\n" + SCAN.GENERATED_BEGIN + "\n",
            ),
            "duplicate end": valid_region().replace(
                SCAN.GENERATED_END,
                SCAN.GENERATED_END + "\n" + SCAN.GENERATED_END,
            ),
            "end before begin": region(SCAN.TABLE_HEADER, SCAN.TABLE_SEPARATOR, ROW)
            .replace(SCAN.GENERATED_BEGIN, "@@SENTINEL@@")
            .replace(SCAN.GENERATED_END, SCAN.GENERATED_BEGIN)
            .replace("@@SENTINEL@@", SCAN.GENERATED_END),
        }
        for what, text in cases.items():
            with self.subTest(what=what):
                rows = self.assert_error(
                    text, "generated region markers are malformed"
                )
                self.assertEqual(rows, [])

    def test_header_mismatch(self):
        self.assert_error(
            region("| Siet | Call | Battery labels | Class | Notes |",
                   SCAN.TABLE_SEPARATOR, ROW),
            "generated table header mismatch",
        )

    def test_separator_missing(self):
        self.assert_error(
            region(SCAN.TABLE_HEADER, ROW),
            "generated table separator mismatch",
        )

    def test_separator_missing_at_region_end(self):
        self.assert_error(
            region(SCAN.TABLE_HEADER),
            "generated table separator",
        )

    def test_separator_duplicated(self):
        self.assert_error(
            region(SCAN.TABLE_HEADER, SCAN.TABLE_SEPARATOR,
                   SCAN.TABLE_SEPARATOR, ROW),
            "generated table separator mismatch",
        )

    def test_leading_zero_site_line_rejected(self):
        self.assert_error(
            valid_region().replace("`src/sw.rs:8`", "`src/sw.rs:08`"),
            "leading zeros",
        )

    def test_non_row_line_rejected(self):
        self.assert_error(
            region(SCAN.TABLE_HEADER, SCAN.TABLE_SEPARATOR,
                   "prose inside the region", ROW),
            "not a table row",
        )

    def test_wrong_cell_count_rejected(self):
        for what, row in {
            "four cells": "| `src/sw.rs:8` | pub struct FdLease | fd-lease | prod |",
            "six cells": ROW + " extra |",
        }.items():
            with self.subTest(what=what):
                self.assert_error(
                    region(SCAN.TABLE_HEADER, SCAN.TABLE_SEPARATOR, row),
                    "cells, expected 5",
                )

    def test_bad_site_cell_rejected(self):
        self.assert_error(
            region(SCAN.TABLE_HEADER, SCAN.TABLE_SEPARATOR,
                   ROW.replace("`src/sw.rs:8`", "`sw.rs:8`")),
            "unparseable generated site cell",
        )

    def test_empty_region_rejected(self):
        self.assert_error(region(), "generated region is empty (no table header)")


class ScanRefusalTest(unittest.TestCase):
    def make_root(self, with_src=True, with_crates=True):
        root = Path(tempfile.mkdtemp(prefix="callers-scan-"))
        self.addCleanup(shutil.rmtree, root, True)
        if with_src:
            (root / "src").mkdir()
        if with_crates:
            (root / "crates").mkdir()
        return root

    def test_bad_battery_regex_fails_at_compile(self):
        with self.assertRaises(re.error):
            SCAN.compile_patterns([("bad", r"a{2,1}")])

    def test_compile_then_attribute_labels(self):
        compiled = SCAN.compile_patterns(SCAN.EXACT_PATTERNS[:1])
        self.assertEqual(
            SCAN.attribute_patterns(compiled, "src/x.rs", "library_handle_budget_exhausted"),
            ["fd-handle-exhausted"],
        )

    def test_grep_failure_is_hard_refusal(self):
        root = self.make_root(with_src=False)
        with self.assertRaises(RuntimeError) as caught:
            SCAN.scan(str(root))
        self.assertIn("grep failed", str(caught.exception))

    def test_no_hits_is_empty_not_refusal(self):
        root = self.make_root()
        self.assertEqual(SCAN.scan(str(root)), [])

    def test_prod_hit_classified_prod_past_cfg_test_span(self):
        root = self.make_root()
        (root / "src/sw.rs").write_text(
            "pub struct Holder {\n"
            "    pub x: usize,\n"
            "}\n"
            "impl Holder {\n"
            "    #[cfg(test)]\n"
            "    pub fn state_for_test(&self) -> usize { self.x }\n"
            "}\n"
            "pub struct FdLease { pub owner: usize }\n"
        )
        self.assertEqual(
            SCAN.scan(str(root)),
            [("src/sw.rs", 8, "pub struct FdLease { pub owner: usize }",
              ["fd-lease"], "prod")],
        )


if __name__ == "__main__":
    unittest.main()
