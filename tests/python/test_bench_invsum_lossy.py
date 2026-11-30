#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""invsumcheck must reject lossy counts as exact (bench-v070 fail-closed).

The script's own rule says "Lossy ... is never exact (fail closed)" and the
sibling invcheck rejects lossy, but invsumcheck recorded exact=1 for lossy
(lower-bound) counts. Bench-labeling only; the report keeps the lossy flag.
"""
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/bench-v070-overhead.sh"


def extract_validator(work: Path) -> Path:
    """Materialize the script's own validate.py (no copies of its logic)."""
    text = SCRIPT.read_text(encoding="utf-8")
    start = text.index("write_validate_py() {")
    # The function ends at the first lone "}" after its heredoc terminator.
    end_marker = "\nPYEOF\n}\n"
    end = text.index(end_marker, start) + len(end_marker)
    snippet = text[start:end]
    extract = work / "extract.sh"
    extract.write_text(snippet, encoding="utf-8")
    result = subprocess.run(
        ["bash", "-c", f'WORK="{work}"; source "{extract}"; write_validate_py'],
        capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    validator = work / "validate.py"
    assert validator.is_file(), "validate.py was not materialized"
    return validator


class InvSumLossyTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(SCRIPT.is_file(), "scripts/bench-v070-overhead.sh is missing")
        self.temp = tempfile.TemporaryDirectory(prefix="bench-invsum-")
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.validator = extract_validator(self.work)
        self.module = self.work / "module.so"
        self.module.write_bytes(b"owned test module bytes")
        self.sha = hashlib.sha256(self.module.read_bytes()).hexdigest()

    def write_inventory(self, name, *, lossy, count=42, state="counted"):
        path = self.work / name
        document = {
            "callers": [{"id": "c0", "pid": 1234}],
            "modules": [{"id": "m0", "identity": {"sha256": self.sha}}],
            "edges": [{
                "caller": "c0", "module": "m0",
                "entries": {"count": count,
                            "coverage": {"state": state, "lossy": lossy}},
            }],
            "gaps": [],
        }
        path.write_text(json.dumps(document), encoding="utf-8")
        return path

    def run_validator(self, *args):
        return subprocess.run(
            [sys.executable, "-I", str(self.validator), *args],
            capture_output=True, text=True, timeout=30)

    def test_invsumcheck_rejects_lossy(self):
        """Killing test: a lossy lower-bound sum is never exact."""
        path = self.write_inventory("inv-lossy.json", lossy=True)
        result = self.run_validator(
            "invsumcheck", str(path), str(self.module), "42", "1234")
        self.assertEqual(
            result.returncode, 10,
            f"lossy sum accepted as exact: rc={result.returncode} "
            f"out={result.stdout!r} err={result.stderr!r}")

    def test_invsumcheck_accepts_counted_nonlossy(self):
        """Healthy twin: a counted non-lossy sum stays exact."""
        path = self.write_inventory("inv.json", lossy=False)
        result = self.run_validator(
            "invsumcheck", str(path), str(self.module), "42", "1234")
        self.assertEqual(
            result.returncode, 0,
            f"valid sum rejected: rc={result.returncode} err={result.stderr!r}")

    def test_invcheck_rejects_lossy_sibling(self):
        """Whole-class twin: the sibling invcheck already rejects lossy."""
        path = self.write_inventory("inv-lossy.json", lossy=True)
        result = self.run_validator(
            "invcheck", str(path), "1234", str(self.module), "42")
        self.assertEqual(
            result.returncode, 10,
            f"sibling stopped rejecting lossy: rc={result.returncode}")


if __name__ == "__main__":
    unittest.main()
