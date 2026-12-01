#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Privileged-runner curation message: the wide profile is the default build.

Since v0.7.0 made 2,112 slots the default profile, the wide-Detailed
curation refusal must not claim a default build lacks the wide cells or
tell the operator to rebuild with --features wide-detailed-2112: a
binary missing them was built --no-default-features.

Behavioral: drives the real `verify-wide-curation` emitter and asserts
the emitted refusal record, never the module's source text.
"""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VERDICT = ROOT / "scripts/privileged_verdict.py"

NONCE = "wide-curation-message-probe"
LIVE = (
    "curated but absent from the binary "
    "(a --no-default-features build lacks these; "
    "rebuild with default features):"
)
STALE = "a default build lacks these; rebuild with --features wide-detailed-2112"


def write_record(directory, name, stdout=b"", stderr=b"", rc=0):
    out = directory / f"{name}.stdout"
    err = directory / f"{name}.stderr"
    status = directory / f"{name}.rc"
    out.write_bytes(stdout)
    err.write_bytes(stderr)
    status.write_text(f"{rc}\n", encoding="utf-8")
    (directory / f"{name}.rc.nonce").write_text(NONCE, encoding="utf-8")
    return out, err, status


def tool_with_hash(temp, content=b"wide-curation-fixture-tool"):
    path = temp / "toolbin"
    path.write_bytes(content)
    digest = hashlib.sha256(content).hexdigest()
    out, err, status = write_record(
        temp, "toolhash", f"{digest}  {path}\n".encode("utf-8"), b"", 0
    )
    return str(path), str(out), str(err), str(status)


def run_wide_curation(temp, members, listing):
    """Drive the real emitter; members/listing shape the refusal."""
    out, err, status = write_record(temp, "terse", listing, b"", 0)
    names = temp / "members.txt"
    names.write_text(members, encoding="utf-8")
    toolbin, hout, herr, hrc = tool_with_hash(temp)
    record = temp / "verdict.json"
    env = dict(os.environ)
    env["PRIVILEGED_VERDICT_NONCE"] = NONCE
    result = subprocess.run(
        [sys.executable, "-I", str(VERDICT),
         "verify-wide-curation",
         "--terse-stdout", str(out),
         "--terse-stderr", str(err),
         "--terse-rc", str(status),
         "--tool", toolbin,
         "--hash-stdout", hout,
         "--hash-stderr", herr,
         "--hash-rc", hrc,
         "--members", str(names),
         "--record", str(record)],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
    )
    return result, record


class WideCurationMessageTest(unittest.TestCase):
    def test_refusal_names_no_default_features_as_the_cause(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result, record = run_wide_curation(
                temp, "w::missing\n", b"w::other: test\n")
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn(LIVE, result.stderr)
            self.assertIn("  w::missing", result.stderr)
            self.assertNotIn(STALE, result.stderr + result.stdout)
            stored = json.loads(record.read_text(encoding="utf-8"))
            self.assertEqual(stored["schema"], "privileged-verdict/v1")
            self.assertEqual(stored["judgment"], "verify-wide-curation")
            self.assertEqual(stored["decision"], "refused")
            self.assertEqual(stored["exit_code"], 1)
            self.assertEqual(stored["reason"], "wide-detailed curation refused")
            self.assertEqual(
                stored["data"], {"missing": ["w::missing"], "multi": []})
            self.assertIn(LIVE, stored["relay_stderr"])

    def test_present_member_verifies_without_refusal(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result, _ = run_wide_curation(
                temp, "w::m\n", b"w::m: test\n")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertNotIn(LIVE, result.stderr + result.stdout)
            self.assertNotIn(STALE, result.stderr + result.stdout)


if __name__ == "__main__":
    unittest.main()
