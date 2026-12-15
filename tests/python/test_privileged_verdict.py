#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Unit and end-to-end tests for scripts/privileged_verdict.py.

Every judgment is driven with recorded tool outputs (stdout, stderr and
status files, exactly what the runner's record step writes): a failed
tool refuses even when its output looks plausible, a malformed listing
refuses, rc 77 becomes a typed skip with its reason, and healthy inputs
pass. One end-to-end test runs the real script on a fixture binary.
"""

import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_privileged_tests_workflow as WORKFLOW

ROOT = WORKFLOW.ROOT
VERDICT = ROOT / "scripts/privileged_verdict.py"


TEST_NONCE = "test-run-nonce"


def write_record(directory, name, stdout=b"", stderr=b"", rc=0, nonce=TEST_NONCE):
    """One recorded tool invocation: stdout, stderr and status files.

    Stamps the status sibling with `nonce` (None leaves it missing,
    a malformed record).
    """
    out = directory / f"{name}.stdout"
    err = directory / f"{name}.stderr"
    status = directory / f"{name}.rc"
    out.write_bytes(stdout)
    err.write_bytes(stderr)
    status.write_text(f"{rc}\n", encoding="utf-8")
    if nonce is not None:
        (directory / f"{name}.rc.nonce").write_text(nonce, encoding="utf-8")
    return out, err, status


def run_verdict(*argv, env=None):
    merged = dict(os.environ)
    merged["PRIVILEGED_VERDICT_NONCE"] = TEST_NONCE
    if env:
        merged.update(env)
    return subprocess.run(
        [sys.executable, "-I", str(VERDICT), *argv],
        capture_output=True,
        text=True,
        timeout=60,
        env=merged,
    )


def record_of(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


class _BufferedStdioShim:
    """A sys.std* stand-in exposing `.buffer`, `.write` and `.flush`."""

    def __init__(self):
        self.buffer = io.BytesIO()

    def write(self, text):
        self.buffer.write(text.encode("utf-8"))

    def flush(self):
        pass

    def text(self):
        return self.buffer.getvalue().decode("utf-8")


def run_verdict_main(argv, fault=None, precreate_outdir=False, fail_open_write=None):
    """Run privileged_verdict.main() in-process with one fault injected.

    `fault` is an (attribute, exception) pair patched on the module's `os`;
    `fail_open_write` is a path whose open-for-write raises EACCES
    (euid-independent, unlike permission-bit tricks). `argv` may be a
    callable taking the staging temp dir and returning the argv list;
    then `fail_open_write` may likewise be a callable taking temp.
    Returns (exit_code, stdout_text, stderr_text).
    """
    sys.path.insert(0, str(ROOT / "scripts"))
    import builtins

    import privileged_verdict

    real_open = builtins.open

    with tempfile.TemporaryDirectory() as temporary:
        temp = Path(temporary)
        if precreate_outdir:
            (temp / "campaign-out").mkdir()
        if callable(argv):
            resolved = argv(temp)
            fail_path = fail_open_write(temp) if callable(fail_open_write) else None
        else:
            placeholders = (
                "campaign-out",
                os.path.join("nested", "campaign-out"),
            )
            resolved = [
                str(temp / arg) if arg in placeholders else arg for arg in argv
            ]
            fail_path = fail_open_write

        def guarded_open(path, mode="r", *args, **kwargs):
            if (
                fail_path is not None
                and isinstance(mode, str)
                and "w" in mode
                and os.fspath(path) == fail_path
            ):
                raise OSError(13, "Permission denied")
            return real_open(path, mode, *args, **kwargs)

        out_shim, err_shim = _BufferedStdioShim(), _BufferedStdioShim()
        patchers = [
            mock.patch.object(sys, "stdout", out_shim),
            mock.patch.object(sys, "stderr", err_shim),
            mock.patch.object(builtins, "open", guarded_open),
            mock.patch.dict(
                os.environ, {"PRIVILEGED_VERDICT_NONCE": TEST_NONCE}
            ),
        ]
        if fault is not None:
            name, exc = fault
            patchers.append(
                mock.patch.object(privileged_verdict.os, name, side_effect=exc)
            )
        for patcher in patchers:
            patcher.start()
        try:
            code = privileged_verdict.main(resolved)
        finally:
            for patcher in reversed(patchers):
                patcher.stop()
        return code, out_shim.text(), err_shim.text()


TERSE_OK = b"alpha::one: test\nbeta::two: test\n"


def tool_with_hash(temp, content=b"fake-tool-binary"):
    """A tool binary plus its recorded sha256sum triple."""
    path = temp / "toolbin"
    path.write_bytes(content)
    digest = hashlib.sha256(content).hexdigest()
    out, err, status = write_record(
        temp, "toolhash", f"{digest}  {path}\n".encode("utf-8"), b"", 0
    )
    return str(path), str(out), str(err), str(status)


class PrivilegedVerdictTests(unittest.TestCase):
    maxDiff = 4096

    def assertRecordSchema(self, path, judgment, decision, exit_code):
        record = record_of(path)
        self.assertEqual(
            sorted(record),
            [
                "data",
                "decision",
                "exit_code",
                "judgment",
                "reason",
                "relay_stderr",
                "relay_stdout",
                "schema",
            ],
        )
        self.assertEqual(record["schema"], "privileged-verdict/v1")
        self.assertEqual(record["judgment"], judgment)
        self.assertEqual(record["decision"], decision)
        self.assertEqual(record["exit_code"], exit_code)
        self.assertIsInstance(record["reason"], str)
        self.assertTrue(record["reason"])
        self.assertIsInstance(record["data"], dict)
        return record

    def test_record_schema_is_exact(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(temp, "terse", TERSE_OK, b"", 0)
            record = temp / "record.json"
            toolbin, hout, herr, hrc = tool_with_hash(temp)
            result = run_verdict(
                "probe-membership",
                "--terse-stdout",
                str(out),
                "--terse-stderr",
                str(err),
                "--terse-rc",
                str(status),
                "--tool",
                toolbin,
                "--hash-stdout",
                hout,
                "--hash-stderr",
                herr,
                "--hash-rc",
                hrc,
                "--member",
                "alpha::one",
                "--record",
                str(record),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            stored = record_of(record)
            self.assertEqual(
                sorted(stored),
                [
                    "data",
                    "decision",
                    "exit_code",
                    "judgment",
                    "reason",
                    "relay_stderr",
                    "relay_stdout",
                    "schema",
                ],
            )
            self.assertEqual(stored["schema"], "privileged-verdict/v1")

    def test_module_is_stdlib_only_and_locale_free(self):
        text = VERDICT.read_text(encoding="utf-8")
        self.assertNotIn("locale", text)
        self.assertNotIn("setlocale", text)
        self.assertNotIn("strxfrm", text)
        self.assertNotIn(
            "import ",
            text.replace("import argparse", "")
            .replace("import hashlib", "")
            .replace("import json", "")
            .replace("import os", "")
            .replace("import re", "")
            .replace("import sys", ""),
        )

    def test_csorted_matches_c_locale_sort(self):
        sys.path.insert(0, str(ROOT / "scripts"))
        import privileged_verdict

        lines = [
            "Zebra",
            "apple",
            "a::b",
            "a_1",
            "a-2",
            "a 3",
            "9lives",
            "_x",
            "éclair",
            "e",
            "",
            "A",
            "aa",
            "aA",
            "z::a::m",
            "Z::a",
        ]
        expected = subprocess.run(
            ["sort"],
            input="\n".join(lines) + "\n",
            capture_output=True,
            text=True,
            timeout=30,
            env={**os.environ, "LC_ALL": "C"},
        )
        self.assertEqual(expected.returncode, 0, expected.stderr)
        self.assertEqual(
            expected.stdout.splitlines(), privileged_verdict.csorted(lines)
        )

    def test_write_reason_refuses_an_unwritable_file(self):
        sys.path.insert(0, str(ROOT / "scripts"))
        import privileged_verdict

        with tempfile.TemporaryDirectory() as temporary:
            missing = Path(temporary) / "missing-dir" / "reason"
            with self.assertRaisesRegex(
                privileged_verdict.Refusal, "cannot write verdict reason"
            ):
                privileged_verdict.write_reason(missing, b"skip\n")

    def test_write_decision_refuses_an_unwritable_file(self):
        sys.path.insert(0, str(ROOT / "scripts"))
        import privileged_verdict

        with tempfile.TemporaryDirectory() as temporary:
            missing = Path(temporary) / "missing-dir" / "decision"
            with self.assertRaisesRegex(
                privileged_verdict.Refusal, "cannot write verdict decision"
            ):
                privileged_verdict.write_decision(missing, "ok")

    def test_tool_record_returns_the_stdout_stderr_rc_triple(self):
        sys.path.insert(0, str(ROOT / "scripts"))
        import privileged_verdict

        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(temp, "tool", b"out\n", b"err\n", 42)
            with mock.patch.dict(os.environ, {"PRIVILEGED_VERDICT_NONCE": TEST_NONCE}):
                triple = privileged_verdict.tool_record(
                    str(out), str(err), str(status), "probe"
                )
            self.assertEqual(triple, (b"out\n", b"err\n", 42))

    def test_probe_membership_present_is_zero(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(temp, "terse", TERSE_OK, b"", 0)
            record = temp / "record.json"
            toolbin, hout, herr, hrc = tool_with_hash(temp)
            result = run_verdict(
                "probe-membership",
                "--terse-stdout",
                str(out),
                "--terse-stderr",
                str(err),
                "--terse-rc",
                str(status),
                "--tool",
                toolbin,
                "--hash-stdout",
                hout,
                "--hash-stderr",
                herr,
                "--hash-rc",
                hrc,
                "--member",
                "beta::two",
                "--record",
                str(record),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "")
            self.assertEqual(result.stderr, "")
            self.assertRecordSchema(record, "probe-membership", "present", 0)

    def test_probe_membership_absent_is_one(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(temp, "terse", TERSE_OK, b"", 0)
            toolbin, hout, herr, hrc = tool_with_hash(temp)
            result = run_verdict(
                "probe-membership",
                "--terse-stdout",
                str(out),
                "--terse-stderr",
                str(err),
                "--terse-rc",
                str(status),
                "--tool",
                toolbin,
                "--hash-stdout",
                hout,
                "--hash-stderr",
                herr,
                "--hash-rc",
                hrc,
                "--member",
                "missing::cell",
            )
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(result.stdout, "")
            self.assertEqual(result.stderr, "")

    def test_probe_membership_refuses_a_failing_list_tool(self):
        # The tool printed a plausible listing and still failed: the
        # output proves nothing, so even the present member refuses.
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(
                temp, "terse", TERSE_OK, b"listing exploded\n", 2
            )
            record = temp / "record.json"
            toolbin, hout, herr, hrc = tool_with_hash(temp)
            result = run_verdict(
                "probe-membership",
                "--terse-stdout",
                str(out),
                "--terse-stderr",
                str(err),
                "--terse-rc",
                str(status),
                "--tool",
                toolbin,
                "--hash-stdout",
                hout,
                "--hash-stderr",
                herr,
                "--hash-rc",
                hrc,
                "--member",
                "alpha::one",
                "--record",
                str(record),
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("membership probe failed for alpha::one", result.stderr)
            self.assertIn("cannot list ignored tests", result.stderr)
            self.assertIn("listing exploded", result.stderr)
            self.assertRecordSchema(record, "probe-membership", "refused", 2)

    def test_probe_membership_refuses_a_malformed_listing(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(
                temp, "terse", b"alpha::one: test\nGARBAGE LINE\n", b"", 0
            )
            toolbin, hout, herr, hrc = tool_with_hash(temp)
            result = run_verdict(
                "probe-membership",
                "--terse-stdout",
                str(out),
                "--terse-stderr",
                str(err),
                "--terse-rc",
                str(status),
                "--tool",
                toolbin,
                "--hash-stdout",
                hout,
                "--hash-stderr",
                herr,
                "--hash-rc",
                hrc,
                "--member",
                "alpha::one",
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("membership probe failed for alpha::one", result.stderr)
            self.assertIn("cannot parse ignored-test listing", result.stderr)

    def test_probe_membership_skips_blank_framing_lines(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(
                temp, "terse", b"\nalpha::one: test\n\n", b"", 0
            )
            toolbin, hout, herr, hrc = tool_with_hash(temp)
            result = run_verdict(
                "probe-membership",
                "--terse-stdout",
                str(out),
                "--terse-stderr",
                str(err),
                "--terse-rc",
                str(status),
                "--tool",
                toolbin,
                "--hash-stdout",
                hout,
                "--hash-stderr",
                herr,
                "--hash-rc",
                hrc,
                "--member",
                "alpha::one",
            )
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_probe_membership_refuses_an_unreadable_record(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            toolbin, hout, herr, hrc = tool_with_hash(temp)
            result = run_verdict(
                "probe-membership",
                "--terse-stdout",
                str(temp / "nope.out"),
                "--terse-stderr",
                str(temp / "nope.err"),
                "--terse-rc",
                str(temp / "nope.rc"),
                "--tool",
                toolbin,
                "--hash-stdout",
                hout,
                "--hash-stderr",
                herr,
                "--hash-rc",
                hrc,
                "--member",
                "alpha::one",
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("cannot read", result.stderr)

    # -- curation --

    PROOFS = [
        f"attach::image_bank_proof::tests::privileged_image_bank_{name}"
        for name in (
            "verifier_stats",
            "exhaustion_262144_then_quota",
            "cut_262145th_leader_in_b",
            "concurrent_cut_counts_once",
            "held_return_across_cut",
            "late_incarnation_refused",
            "failure_modes_refuse_and_balance",
            "fork_burn_sentinel",
            "second_rollover",
            "omitted_route_refuses",
            "exec_query_span_cut",
            "attach_cookie_through_dispatcher",
            "inflight_cut_counts_once",
            "per_call_overhead",
        )
    ]

    def write_arrays(self, temp, **arrays):
        names = (
            "DEFAULT_TESTS",
            "ALTERNATIVE_TESTS",
            "LONG_TESTS",
            "BTRFS_TESTS",
            "OVERLAY_TESTS",
            "EXPECTED_FAILURE_TESTS",
            "KNOWN_FAILING_TYPED_TESTS",
            "SKIP_TESTS",
        )
        directory = temp / "arrays"
        directory.mkdir(exist_ok=True)
        args = []
        for name in names:
            path = directory / f"{name}.txt"
            members = arrays.get(name, [])
            path.write_text(
                "".join(f"{member}\n" for member in members), encoding="utf-8"
            )
            args += ["--array", f"{name}={path}"]
        return args

    def write_proof_and_wide(self, temp, wide=()):
        proof = temp / "proof.txt"
        proof.write_text("".join(f"{name}\n" for name in self.PROOFS), encoding="utf-8")
        wide_path = temp / "wide.txt"
        wide_path.write_text("".join(f"{name}\n" for name in wide), encoding="utf-8")
        return proof, wide_path

    def test_curation_healthy_default_verifies(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(
                temp, "terse", b"cell::a: test\ncell::alt_a: test\n", b"", 0
            )
            arrays = self.write_arrays(
                temp,
                DEFAULT_TESTS=["cell::a"],
                ALTERNATIVE_TESTS=["cell::alt_a", "cell::alt_b"],
                SKIP_TESTS=list(self.PROOFS),
            )
            proof, wide = self.write_proof_and_wide(temp)
            record = temp / "record.json"
            toolbin, hout, herr, hrc = tool_with_hash(temp)
            result = run_verdict(
                "verify-curation",
                "--terse-stdout",
                str(out),
                "--terse-stderr",
                str(err),
                "--terse-rc",
                str(status),
                "--tool",
                toolbin,
                "--hash-stdout",
                hout,
                "--hash-stderr",
                herr,
                "--hash-rc",
                hrc,
                "--flavor",
                "default",
                *arrays,
                "--proof-names",
                str(proof),
                "--wide-only",
                str(wide),
                "--verify-label",
                "default",
                "--record",
                str(record),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("private image-bank proof group not built", result.stdout)
            self.assertIn(
                "verify: curation matches the binary (2 tests)", result.stdout
            )
            self.assertEqual(result.stderr, "")
            stored = self.assertRecordSchema(record, "verify-curation", "verified", 0)
            self.assertEqual(stored["data"], {"tests": 2})

    def test_curation_drift_reports_both_directions(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(
                temp, "terse", b"cell::alt_a: test\ncell::uninvited: test\n", b"", 0
            )
            arrays = self.write_arrays(
                temp,
                DEFAULT_TESTS=["cell::a"],
                ALTERNATIVE_TESTS=["cell::alt_a", "cell::alt_b"],
                SKIP_TESTS=list(self.PROOFS),
            )
            proof, wide = self.write_proof_and_wide(temp)
            toolbin, hout, herr, hrc = tool_with_hash(temp)
            result = run_verdict(
                "verify-curation",
                "--terse-stdout",
                str(out),
                "--terse-stderr",
                str(err),
                "--terse-rc",
                str(status),
                "--tool",
                toolbin,
                "--hash-stdout",
                hout,
                "--hash-stderr",
                herr,
                "--hash-rc",
                hrc,
                "--flavor",
                "default",
                *arrays,
                "--proof-names",
                str(proof),
                "--wide-only",
                str(wide),
            )
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("curation drift against ", result.stderr)
            self.assertIn("curated but absent from the binary", result.stderr)
            self.assertIn("  cell::a", result.stderr)
            self.assertIn("ignored in the binary but not curated", result.stderr)
            self.assertIn("  cell::uninvited", result.stderr)
            self.assertNotIn("verify:", result.stdout)

    def _curation_with_x86_only_member(self, temp, host_arch):
        out, err, status = write_record(
            temp, "terse", b"cell::a: test\ncell::alt_a: test\n", b"", 0
        )
        arrays = self.write_arrays(
            temp,
            DEFAULT_TESTS=["cell::a"],
            ALTERNATIVE_TESTS=["cell::alt_a", "cell::alt_b"],
            BTRFS_TESTS=["cell::x86only"],
            SKIP_TESTS=list(self.PROOFS),
        )
        proof, wide = self.write_proof_and_wide(temp)
        x86_only = temp / "x86only.txt"
        x86_only.write_text("cell::x86only\n", encoding="utf-8")
        toolbin, hout, herr, hrc = tool_with_hash(temp)
        record = temp / "record.json"
        result = run_verdict(
            "verify-curation",
            "--terse-stdout",
            str(out),
            "--terse-stderr",
            str(err),
            "--terse-rc",
            str(status),
            "--tool",
            toolbin,
            "--hash-stdout",
            hout,
            "--hash-stderr",
            herr,
            "--hash-rc",
            hrc,
            "--flavor",
            "default",
            *arrays,
            "--proof-names",
            str(proof),
            "--wide-only",
            str(wide),
            "--host-arch",
            host_arch,
            "--x86-only",
            str(x86_only),
            "--record",
            str(record),
        )
        return result

    def test_curation_x86_only_member_absent_tolerated_on_aarch64(self):
        with tempfile.TemporaryDirectory() as temporary:
            result = self._curation_with_x86_only_member(
                Path(temporary), "aarch64"
            )
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_curation_x86_only_member_absent_is_drift_on_x86_64(self):
        with tempfile.TemporaryDirectory() as temporary:
            result = self._curation_with_x86_only_member(
                Path(temporary), "x86_64"
            )
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("curation drift against ", result.stderr)
            self.assertIn("  cell::x86only", result.stderr)

    def test_curation_both_present_alternatives_refuse(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(
                temp,
                "terse",
                b"cell::a: test\ncell::alt_a: test\ncell::alt_b: test\n",
                b"",
                0,
            )
            arrays = self.write_arrays(
                temp,
                DEFAULT_TESTS=["cell::a"],
                ALTERNATIVE_TESTS=["cell::alt_a", "cell::alt_b"],
                SKIP_TESTS=list(self.PROOFS),
            )
            proof, wide = self.write_proof_and_wide(temp)
            toolbin, hout, herr, hrc = tool_with_hash(temp)
            result = run_verdict(
                "verify-curation",
                "--terse-stdout",
                str(out),
                "--terse-stderr",
                str(err),
                "--terse-rc",
                str(status),
                "--tool",
                toolbin,
                "--hash-stdout",
                hout,
                "--hash-stderr",
                herr,
                "--hash-rc",
                hrc,
                "--flavor",
                "default",
                *arrays,
                "--proof-names",
                str(proof),
                "--wide-only",
                str(wide),
            )
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("2 of 2 feature alternatives present in ", result.stderr)

    def test_curation_empty_member_refuses_by_array_name(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(temp, "terse", b"", b"", 0)
            arrays = self.write_arrays(temp, LONG_TESTS=["ok", ""])
            proof, wide = self.write_proof_and_wide(temp)
            toolbin, hout, herr, hrc = tool_with_hash(temp)
            result = run_verdict(
                "verify-curation",
                "--terse-stdout",
                str(out),
                "--terse-stderr",
                str(err),
                "--terse-rc",
                str(status),
                "--tool",
                toolbin,
                "--hash-stdout",
                hout,
                "--hash-stderr",
                herr,
                "--hash-rc",
                hrc,
                "--flavor",
                "default",
                *arrays,
                "--proof-names",
                str(proof),
                "--wide-only",
                str(wide),
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("curation refused: empty member in LONG_TESTS", result.stderr)

    def test_curation_failing_list_tool_refuses(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(
                temp, "terse", b"cell::a: test\n", b"nope\n", 1
            )
            arrays = self.write_arrays(temp)
            proof, wide = self.write_proof_and_wide(temp)
            toolbin, hout, herr, hrc = tool_with_hash(temp)
            result = run_verdict(
                "verify-curation",
                "--terse-stdout",
                str(out),
                "--terse-stderr",
                str(err),
                "--terse-rc",
                str(status),
                "--tool",
                toolbin,
                "--hash-stdout",
                hout,
                "--hash-stderr",
                herr,
                "--hash-rc",
                hrc,
                "--flavor",
                "default",
                *arrays,
                "--proof-names",
                str(proof),
                "--wide-only",
                str(wide),
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn(
                "curation comparison refused: cannot list ignored tests in ",
                result.stderr,
            )

    def test_curation_malformed_listing_refuses(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(
                temp, "terse", b"cell::a: test\nno marker here\n", b"", 0
            )
            arrays = self.write_arrays(temp)
            proof, wide = self.write_proof_and_wide(temp)
            toolbin, hout, herr, hrc = tool_with_hash(temp)
            result = run_verdict(
                "verify-curation",
                "--terse-stdout",
                str(out),
                "--terse-stderr",
                str(err),
                "--terse-rc",
                str(status),
                "--tool",
                toolbin,
                "--hash-stdout",
                hout,
                "--hash-stderr",
                herr,
                "--hash-rc",
                hrc,
                "--flavor",
                "default",
                *arrays,
                "--proof-names",
                str(proof),
                "--wide-only",
                str(wide),
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn(
                "curation comparison refused: cannot parse ignored-test listing in ",
                result.stderr,
            )

    def test_curation_full512_tolerates_absent_wide_only(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(
                temp, "terse", b"cell::a: test\ncell::alt_a: test\n", b"", 0
            )
            arrays = self.write_arrays(
                temp,
                DEFAULT_TESTS=["cell::a", "cell::wide"],
                ALTERNATIVE_TESTS=["cell::alt_a", "cell::alt_b"],
                SKIP_TESTS=list(self.PROOFS),
            )
            proof, wide = self.write_proof_and_wide(temp, wide=["cell::wide"])
            toolbin, hout, herr, hrc = tool_with_hash(temp)
            result = run_verdict(
                "verify-curation",
                "--terse-stdout",
                str(out),
                "--terse-stderr",
                str(err),
                "--terse-rc",
                str(status),
                "--tool",
                toolbin,
                "--hash-stdout",
                hout,
                "--hash-stderr",
                herr,
                "--hash-rc",
                hrc,
                "--flavor",
                "full512",
                *arrays,
                "--proof-names",
                str(proof),
                "--wide-only",
                str(wide),
                "--verify-label",
                "full512",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(
                "verify: full-512 curation matches the binary (2 tests)", result.stdout
            )

    def test_curation_full512_refuses_a_present_wide_only_member(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(
                temp,
                "terse",
                b"cell::a: test\ncell::alt_a: test\ncell::wide: test\n",
                b"",
                0,
            )
            arrays = self.write_arrays(
                temp,
                DEFAULT_TESTS=["cell::a", "cell::wide"],
                ALTERNATIVE_TESTS=["cell::alt_a", "cell::alt_b"],
                SKIP_TESTS=list(self.PROOFS),
            )
            proof, wide = self.write_proof_and_wide(temp, wide=["cell::wide"])
            toolbin, hout, herr, hrc = tool_with_hash(temp)
            result = run_verdict(
                "verify-curation",
                "--terse-stdout",
                str(out),
                "--terse-stderr",
                str(err),
                "--terse-rc",
                str(status),
                "--tool",
                toolbin,
                "--hash-stdout",
                hout,
                "--hash-stderr",
                herr,
                "--hash-rc",
                hrc,
                "--flavor",
                "full512",
                *arrays,
                "--proof-names",
                str(proof),
                "--wide-only",
                str(wide),
            )
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("unexpectedly contains wide-only cells", result.stderr)
            self.assertIn("  cell::wide", result.stderr)

    def test_wide_curation_counts_duplicates_in_the_raw_listing(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(
                temp, "terse", b"w::m: test\nw::m: test\n", b"", 0
            )
            members = temp / "members.txt"
            members.write_text("w::m\n", encoding="utf-8")
            toolbin, hout, herr, hrc = tool_with_hash(temp)
            result = run_verdict(
                "verify-wide-curation",
                "--terse-stdout",
                str(out),
                "--terse-stderr",
                str(err),
                "--terse-rc",
                str(status),
                "--tool",
                toolbin,
                "--hash-stdout",
                hout,
                "--hash-stderr",
                herr,
                "--hash-rc",
                hrc,
                "--members",
                str(members),
            )
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("selected more than one test", result.stderr)
            self.assertIn("  w::m", result.stderr)

    def test_wide_curation_healthy_emits_the_static_footer(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(temp, "terse", b"w::m: test\n", b"", 0)
            members = temp / "members.txt"
            members.write_text("w::m\n", encoding="utf-8")
            toolbin, hout, herr, hrc = tool_with_hash(temp)
            result = run_verdict(
                "verify-wide-curation",
                "--terse-stdout",
                str(out),
                "--terse-stderr",
                str(err),
                "--terse-rc",
                str(status),
                "--tool",
                toolbin,
                "--hash-stdout",
                hout,
                "--hash-stderr",
                herr,
                "--hash-rc",
                hrc,
                "--members",
                str(members),
                "--total",
                "2112",
                "--verify-label",
                "wide",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(
                "verify: wide-detailed-2112 curation matches the binary (2112 tests)",
                result.stdout,
            )

    # -- integration --

    def write_discovery(
        self,
        temp,
        raw=b"/d/stem-1\0",
        raw_rc=0,
        raw_err=b"",
        sort_rc=0,
        sort_err=b"",
        drop_sorted=False,
        raw_sorted=None,
    ):
        raw_out, raw_err_path, raw_rc_path = write_record(
            temp, "raw", raw, raw_err, raw_rc
        )
        sort_out, sort_err_path, sort_rc_path = write_record(
            temp, "sort", b"", sort_err, sort_rc
        )
        sorted_path = temp / "candidates.sorted"
        if not drop_sorted:
            sorted_path.write_bytes(raw if raw_sorted is None else raw_sorted)
        return (
            raw_out,
            raw_err_path,
            raw_rc_path,
            sort_out,
            sort_err_path,
            sort_rc_path,
            sorted_path,
        )

    def resolve(self, temp, **overrides):
        paths = self.write_discovery(temp, **overrides)
        (raw_out, raw_err, raw_rc, sort_out, sort_err, sort_rc, sorted_path) = paths
        decision = temp / "decision"
        reason = temp / "reason"
        result = run_verdict(
            "resolve-integration-binary",
            "--stem",
            "stem",
            "--entry",
            "file.rs:path::cell",
            "--depsdir",
            "/d",
            "--raw-stdout",
            str(raw_out),
            "--raw-stderr",
            str(raw_err),
            "--raw-rc",
            str(raw_rc),
            "--sorted-stdout",
            str(sort_out),
            "--sorted-stderr",
            str(sort_err),
            "--sorted-rc",
            str(sort_rc),
            "--sorted-path",
            str(sorted_path),
            "--decision",
            str(decision),
            "--reason-file",
            str(reason),
        )
        return result, decision, reason

    def test_resolve_one_candidate_returns_its_path(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result, decision, reason = self.resolve(temp)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(decision.read_text(encoding="utf-8"), "one\n")
            self.assertEqual(reason.read_bytes(), b"/d/stem-1\n")

    def test_resolve_no_candidate_is_a_named_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result, decision, reason = self.resolve(temp, raw=b"")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(decision.read_text(encoding="utf-8"), "none\n")
            self.assertIn(
                "no test binary stem-* in /d", reason.read_text(encoding="utf-8")
            )

    def test_resolve_two_candidates_is_a_named_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result, decision, reason = self.resolve(temp, raw=b"/d/stem-1\0/d/stem-2\0")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(decision.read_text(encoding="utf-8"), "many\n")
            self.assertIn(
                "more than one test binary matches", reason.read_text(encoding="utf-8")
            )

    def test_resolve_failing_find_refuses(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result, _decision, _reason = self.resolve(
                temp, raw=b"/d/stem-1\0", raw_rc=1, raw_err=b"find: died\n"
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("candidate discovery failed for stem-* in /d", result.stderr)
            self.assertIn("find: died", result.stderr)

    def test_resolve_failing_sort_refuses(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result, _decision, _reason = self.resolve(
                temp, sort_rc=1, sort_err=b"sort: died\n"
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("candidate sort failed for stem-* in /d", result.stderr)

    def test_resolve_missing_sorted_store_refuses(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result, _decision, _reason = self.resolve(temp, drop_sorted=True)
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("cannot read sorted candidates", result.stderr)

    def test_resolve_torn_nul_stream_refuses(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result, _decision, _reason = self.resolve(temp, raw=b"/d/stem-1\0/d/stem-2")
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("candidate discovery failed", result.stderr)
            self.assertIn("torn candidate stream", result.stderr)

    def count_selects(self, temp, listing, path="path::cell", rc=0):
        out, err, status = write_record(temp, "terse", listing, b"", rc)
        decision = temp / "decision"
        reason = temp / "reason"
        toolbin, hout, herr, hrc = tool_with_hash(temp)
        result = run_verdict(
            "count-integration-selects",
            "--terse-stdout",
            str(out),
            "--terse-stderr",
            str(err),
            "--terse-rc",
            str(status),
            "--tool",
            toolbin,
            "--hash-stdout",
            hout,
            "--hash-stderr",
            herr,
            "--hash-rc",
            hrc,
            "--entry",
            "file.rs:path::cell",
            "--path",
            path,
            "--decision",
            str(decision),
            "--reason-file",
            str(reason),
        )
        return result, decision, reason

    def test_count_exactly_one_selects_ok(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result, decision, _reason = self.count_selects(
                temp, b"path::cell: test\nother: test\n"
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(decision.read_text(encoding="utf-8"), "ok\n")

    def test_count_ok_resets_a_stale_reason(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result, _decision, reason = self.count_selects(temp, b"other: test\n")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(reason.read_bytes(), "the failed first call must stain")
            result, decision, _reason = self.count_selects(
                temp, b"path::cell: test\nother: test\n"
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(decision.read_text(encoding="utf-8"), "ok\n")
            self.assertEqual(reason.read_bytes(), b"")

    def test_count_zero_selects_a_named_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result, decision, reason = self.count_selects(temp, b"other: test\n")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(decision.read_text(encoding="utf-8"), "failed\n")
            self.assertIn("selects 0 tests in ", reason.read_text(encoding="utf-8"))
            self.assertIn("(expected exactly 1)", reason.read_text(encoding="utf-8"))

    def test_count_duplicated_selects_a_named_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result, decision, reason = self.count_selects(
                temp, b"path::cell: test\npath::cell: test\n"
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(decision.read_text(encoding="utf-8"), "failed\n")
            self.assertIn("selects 2 tests", reason.read_text(encoding="utf-8"))

    def test_count_failing_list_tool_refuses(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result, _decision, _reason = self.count_selects(
                temp, b"path::cell: test\n", rc=1
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("cannot list ignored tests in ", result.stderr)

    def test_count_malformed_listing_refuses(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result, _decision, _reason = self.count_selects(
                temp, b"path::cell: test\njunk\n"
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("cannot parse ignored-test listing", result.stderr)

    def test_integration_footer_verifies_an_empty_failure_list(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            failures = temp / "failures"
            failures.write_text("", encoding="utf-8")
            result = run_verdict(
                "judge-integration",
                "--failures",
                str(failures),
                "--total",
                "3",
                "--depsdir",
                "/d",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(
                "verify: integration curation selects exactly "
                "one test per entry (3 entries)",
                result.stdout,
            )

    def test_integration_footer_refuses_a_missing_failures_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result = run_verdict(
                "judge-integration",
                "--failures",
                str(temp / "failures"),
                "--total",
                "3",
                "--depsdir",
                "/d",
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("cannot read integration failures", result.stderr)

    def test_integration_footer_refuses_with_the_failure_block(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            failures = temp / "failures"
            failures.write_text("e1 :: boom\n", encoding="utf-8")
            result = run_verdict(
                "judge-integration",
                "--failures",
                str(failures),
                "--total",
                "3",
                "--depsdir",
                "/d",
            )
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("integration curation refused against /d", result.stderr)
            self.assertIn("  e1 :: boom", result.stderr)
            self.assertNotIn("verify:", result.stdout)

    # -- helpers --

    def judge_helper(
        self, temp, helper, rc, stdout=b"", stderr=b"", outdir=None, expected=""
    ):
        out, err, status = write_record(temp, "helper", stdout, stderr, rc)
        decision = temp / "decision"
        reason = temp / "reason"
        result = run_verdict(
            "judge-helper",
            "--helper",
            helper,
            "--log-stdout",
            str(out),
            "--log-stderr",
            str(err),
            "--log-rc",
            str(status),
            "--outdir",
            str(outdir or temp),
            "--expected-path",
            expected,
            "--decision",
            str(decision),
            "--reason-file",
            str(reason),
        )
        return result, decision, reason

    def test_helper_77_is_a_typed_counter_skip(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result, decision, reason = self.judge_helper(
                temp, "counter", 77, stdout=b"setup\ncc: missing\n"
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(decision.read_text(encoding="utf-8"), "skip\n")
            self.assertEqual(
                reason.read_text(encoding="utf-8"),
                "cc cannot build the counter fixtures (cc: missing)\n",
            )

    def test_helper_77_is_a_typed_wrap_skip(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result, decision, reason = self.judge_helper(
                temp, "wrap", 77, stdout=b"no python3\n"
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(decision.read_text(encoding="utf-8"), "skip\n")
            self.assertIn(
                "cc or python3 cannot build the wrap fixtures",
                reason.read_text(encoding="utf-8"),
            )

    def test_helper_77_is_a_typed_btrfs_skip(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result, decision, reason = self.judge_helper(
                temp, "btrfs", 77, stderr=b"no btrfs here\n"
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(decision.read_text(encoding="utf-8"), "skip\n")
            self.assertEqual(
                reason.read_text(encoding="utf-8"), "btrfs unavailable: no btrfs here\n"
            )

    def test_helper_nonzero_is_a_labeled_build_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, _err, _status = write_record(temp, "helper", b"x", b"", 1)
            result, _decision, _reason = self.judge_helper(
                temp, "counter", 1, stdout=b"x"
            )
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("counter fixture build failed, see", result.stderr)
            self.assertIn(str(out), result.stderr)

    def test_helper_success_without_artifacts_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result, _decision, _reason = self.judge_helper(
                temp, "counter", 0, stdout=b"built\n"
            )
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn(
                "fixture build reported success but "
                "counter-bank-provider.so is missing",
                result.stderr,
            )

    def test_helper_success_with_artifacts_is_ok(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            fixtures = temp / "counter-fixtures"
            fixtures.mkdir()
            for name in (
                "counter-bank-provider.so",
                "counter-bank-driver",
                "counter-bank-growth-provider.so",
                "counter-bank-growth-driver",
            ):
                (fixtures / name).write_text("x", encoding="utf-8")
            result, decision, _reason = self.judge_helper(
                temp, "counter", 0, stdout=b"built\n"
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(decision.read_text(encoding="utf-8"), "ok\n")

    def test_helper_ok_resets_a_stale_reason(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            fixtures = temp / "counter-fixtures"
            fixtures.mkdir()
            for name in (
                "counter-bank-provider.so",
                "counter-bank-driver",
                "counter-bank-growth-provider.so",
                "counter-bank-growth-driver",
            ):
                (fixtures / name).write_text("x", encoding="utf-8")
            result, _decision, reason = self.judge_helper(
                temp, "counter", 77, stdout=b"setup\ncc: missing\n"
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(reason.read_bytes(), "the skip first call must stain")
            result, decision, _reason = self.judge_helper(
                temp, "counter", 0, stdout=b"built\n"
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(decision.read_text(encoding="utf-8"), "ok\n")
            self.assertEqual(reason.read_bytes(), b"")

    def test_helper_wrap_without_workload_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result, _decision, _reason = self.judge_helper(temp, "wrap", 0)
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn(
                "fixture build reported success but workload is missing",
                result.stderr,
            )

    def test_helper_wrap_with_workload_is_ok(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            fixtures = temp / "wrap-fixtures"
            fixtures.mkdir()
            workload = fixtures / "workload"
            workload.write_text("x", encoding="utf-8")
            workload.chmod(0o755)
            result, decision, _reason = self.judge_helper(
                temp, "wrap", 0, stdout=b"built\n"
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(decision.read_text(encoding="utf-8"), "ok\n")

    def test_helper_wrap_with_non_executable_workload_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            fixtures = temp / "wrap-fixtures"
            fixtures.mkdir()
            workload = fixtures / "workload"
            workload.write_text("x", encoding="utf-8")
            workload.chmod(0o644)
            result, _decision, _reason = self.judge_helper(
                temp, "wrap", 0, stdout=b"built\n"
            )
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn(
                "fixture build reported success but workload is missing",
                result.stderr,
            )

    def test_helper_btrfs_path_mismatch_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result, _decision, _reason = self.judge_helper(
                temp, "btrfs", 0, stdout=b"/elsewhere\n", expected="/d/btrfs-mnt"
            )
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn(
                "btrfs helper mounted an unexpected path: /elsewhere", result.stderr
            )

    def test_helper_btrfs_expected_path_is_ok(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result, decision, _reason = self.judge_helper(
                temp, "btrfs", 0, stdout=b"/d/btrfs-mnt\n", expected="/d/btrfs-mnt"
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(decision.read_text(encoding="utf-8"), "ok\n")

    # -- preflights --

    def judge_preflight(self, temp, kind, **rcs):
        args = ["judge-preflight", "--kind", kind]
        for name, rc in rcs.items():
            _out, _err, status = write_record(temp, name, b"", b"", rc)
            args += [f"--{name}-rc", str(status)]
        decision = temp / "decision"
        reason = temp / "reason"
        args += ["--decision", str(decision), "--reason-file", str(reason)]
        return run_verdict(*args), decision, reason

    def test_preflight_m32_ok_and_unavailable(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result, decision, _reason = self.judge_preflight(temp, "m32", probe=0)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(decision.read_text(encoding="utf-8"), "ok\n")
            result, decision, reason = self.judge_preflight(temp, "m32", probe=1)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(decision.read_text(encoding="utf-8"), "unavailable\n")
            self.assertIn(
                "host cc -m32 probe failed", reason.read_text(encoding="utf-8")
            )

    def test_preflight_p11kit_needs_both_steps(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result, decision, _reason = self.judge_preflight(
                temp, "p11kit", have_python=0, load=0
            )
            self.assertEqual(decision.read_text(encoding="utf-8"), "ok\n")
            result, decision, reason = self.judge_preflight(
                temp, "p11kit", have_python=0, load=1
            )
            self.assertEqual(decision.read_text(encoding="utf-8"), "unavailable\n")
            self.assertIn(
                "cannot load libp11-kit.so.0", reason.read_text(encoding="utf-8")
            )

    def test_preflight_ok_resets_a_stale_reason(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result, _decision, reason = self.judge_preflight(temp, "m32", probe=1)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(reason.read_bytes(), "the unavailable first call must stain")
            result, decision, _reason = self.judge_preflight(temp, "m32", probe=0)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(decision.read_text(encoding="utf-8"), "ok\n")
            self.assertEqual(reason.read_bytes(), b"")

    def test_preflight_ext4loop_names_the_missing_piece(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            cases = (
                (
                    {"have_mkfs": 1, "truncate": 0, "mkfs": 0, "mkdir": 0, "mount": 0},
                    "mkfs.ext4 not found",
                ),
                (
                    {"have_mkfs": 0, "truncate": 1, "mkfs": 0, "mkdir": 0, "mount": 0},
                    "could not make a probe image",
                ),
                (
                    {"have_mkfs": 0, "truncate": 0, "mkfs": 0, "mkdir": 0, "mount": 1},
                    "cannot loop-mount ext4",
                ),
            )
            for rcs, message in cases:
                result, decision, reason = self.judge_preflight(temp, "ext4loop", **rcs)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(decision.read_text(encoding="utf-8"), "unavailable\n")
                self.assertIn(message, reason.read_text(encoding="utf-8"))
            result, decision, _reason = self.judge_preflight(
                temp, "ext4loop", have_mkfs=0, truncate=0, mkfs=0, mkdir=0, mount=0
            )
            self.assertEqual(decision.read_text(encoding="utf-8"), "ok\n")

    # -- cells --

    OK_LINE = (
        b"test result: ok. 1 passed; 0 failed; 0 ignored; "
        b"0 measured; 123 filtered out; finished in 0.01s\n"
    )
    FAIL_LINE = (
        b"test result: FAILED. 0 passed; 1 failed; 0 ignored; "
        b"0 measured; 0 filtered out; finished in 0.01s\n"
    )

    def judge_cell(
        self,
        temp,
        log=OK_LINE,
        rc=0,
        start=b"100\n",
        end=b"105\n",
        start_rc=0,
        end_rc=0,
        extra=(),
        sidecar=None,
        env=None,
    ):
        log_path = temp / "cell.log"
        log_path.write_bytes(log)
        _out, _err, rc_path = write_record(temp, "cellrc", b"", b"", rc)
        _sout, _serr, start_rc_path = write_record(temp, "start", start, b"", start_rc)
        _eout, _eerr, end_rc_path = write_record(temp, "end", end, b"", end_rc)
        if sidecar is None:
            sidecar_path = temp / "typed-failure.json"
        else:
            sidecar_path = temp / "typed-failure.json"
            sidecar_path.write_bytes(sidecar)
        args = [
            "judge-cell",
            "--name",
            "cell::a",
            "--log",
            str(log_path),
            "--log-rc",
            str(rc_path),
            "--start-stdout",
            str(temp / "start.stdout"),
            "--start-rc",
            str(start_rc_path),
            "--end-stdout",
            str(temp / "end.stdout"),
            "--end-rc",
            str(end_rc_path),
            "--sidecar",
            str(sidecar_path),
            "--counters",
            str(temp / "counters.json"),
            "--verdicts",
            str(temp / "verdicts.tsv"),
            "--tee",
            str(temp / "results.txt"),
            *extra,
        ]
        return run_verdict(*args, env=env)

    def test_cell_healthy_passes_and_records(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            record = temp / "record.json"
            result = self.judge_cell(temp, extra=("--record", str(record)))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(
                "PASS cell::a rc=0 seconds=5 :: test result: ok.", result.stdout
            )
            self.assertEqual((temp / "verdicts.tsv").read_bytes(), b"cell::a\tPASS\n")
            counters = json.loads((temp / "counters.json").read_text(encoding="utf-8"))
            self.assertEqual(counters["pass"], 1)
            self.assertIn(
                "PASS cell::a", (temp / "results.txt").read_text(encoding="utf-8")
            )
            stored = self.assertRecordSchema(record, "judge-cell", "PASS", 0)
            self.assertEqual(stored["data"], {"rc": 0, "seconds": 5})

    def test_cell_counters_write_failure_refuses_typed(self):
        log = self.OK_LINE

        def stage(temp):
            (temp / "cell.log").write_bytes(log)
            _out, _err, rc_path = write_record(temp, "cellrc", b"", b"", 0)
            _sout, _serr, start_rc = write_record(temp, "start", b"100\n", b"", 0)
            _eout, _eerr, end_rc = write_record(temp, "end", b"105\n", b"", 0)
            return [
                "judge-cell",
                "--name",
                "cell::a",
                "--log",
                str(temp / "cell.log"),
                "--log-rc",
                str(rc_path),
                "--start-stdout",
                str(temp / "start.stdout"),
                "--start-rc",
                str(start_rc),
                "--end-stdout",
                str(temp / "end.stdout"),
                "--end-rc",
                str(end_rc),
                "--sidecar",
                str(temp / "typed-failure.json"),
                "--counters",
                str(temp / "counters.json"),
                "--verdicts",
                str(temp / "verdicts.tsv"),
                "--tee",
                str(temp / "results.txt"),
            ]

        code, _, err = run_verdict_main(
            stage, fail_open_write=lambda temp: str(temp / "counters.json")
        )
        self.assertEqual(code, 2)
        self.assertIn("cannot write campaign counters", err)

    def test_cell_verdicts_write_failure_refuses_typed(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            blocked = temp / "verdicts.tsv"
            blocked.mkdir()
            log_path = temp / "cell.log"
            log_path.write_bytes(self.OK_LINE)
            _out, _err, rc_path = write_record(temp, "cellrc", b"", b"", 0)
            _sout, _serr, start_rc = write_record(temp, "start", b"100\n", b"", 0)
            _eout, _eerr, end_rc = write_record(temp, "end", b"105\n", b"", 0)
            result = run_verdict(
                "judge-cell",
                "--name",
                "cell::a",
                "--log",
                str(log_path),
                "--log-rc",
                str(rc_path),
                "--start-stdout",
                str(temp / "start.stdout"),
                "--start-rc",
                str(start_rc),
                "--end-stdout",
                str(temp / "end.stdout"),
                "--end-rc",
                str(end_rc),
                "--sidecar",
                str(temp / "typed-failure.json"),
                "--counters",
                str(temp / "counters.json"),
                "--verdicts",
                str(blocked),
                "--tee",
                str(temp / "results.txt"),
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("cannot append typed verdict", result.stderr)

    def test_cell_results_tee_failure_refuses_typed(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            blocked = temp / "results.txt"
            blocked.mkdir()
            log_path = temp / "cell.log"
            log_path.write_bytes(self.OK_LINE)
            _out, _err, rc_path = write_record(temp, "cellrc", b"", b"", 0)
            _sout, _serr, start_rc = write_record(temp, "start", b"100\n", b"", 0)
            _eout, _eerr, end_rc = write_record(temp, "end", b"105\n", b"", 0)
            result = run_verdict(
                "judge-cell",
                "--name",
                "cell::a",
                "--log",
                str(log_path),
                "--log-rc",
                str(rc_path),
                "--start-stdout",
                str(temp / "start.stdout"),
                "--start-rc",
                str(start_rc),
                "--end-stdout",
                str(temp / "end.stdout"),
                "--end-rc",
                str(end_rc),
                "--sidecar",
                str(temp / "typed-failure.json"),
                "--counters",
                str(temp / "counters.json"),
                "--verdicts",
                str(temp / "verdicts.tsv"),
                "--tee",
                str(blocked),
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("cannot append results", result.stderr)

    def test_cell_failing_binary_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result = self.judge_cell(temp, log=self.FAIL_LINE, rc=101)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(
                "FAIL cell::a rc=101 seconds=5 :: test result: FAILED.", result.stdout
            )

    def test_cell_two_result_lines_fail(self):
        # The count probe: two "test result:" lines never pass, even
        # when the last one is the ok shape.
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result = self.judge_cell(temp, log=self.FAIL_LINE + self.OK_LINE, rc=0)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("FAIL cell::a rc=0", result.stdout)
            self.assertNotIn("PASS cell::a", result.stdout)

    def test_cell_trailing_junk_after_the_result_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result = self.judge_cell(temp, log=self.OK_LINE + b"tailing junk\n", rc=0)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("FAIL cell::a rc=0", result.stdout)

    def test_cell_wrong_shape_result_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result = self.judge_cell(temp, log=b"test result: ok. 2 passed\n", rc=0)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("FAIL cell::a rc=0", result.stdout)

    def test_cell_missing_result_line_is_named(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result = self.judge_cell(temp, log=b"some noise\n", rc=0)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("(no test result line)", result.stdout)
            self.assertIn("FAIL cell::a rc=0", result.stdout)

    def test_cell_failing_clock_refuses(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result = self.judge_cell(temp, start_rc=2)
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("cannot read cell clock", result.stderr)
            self.assertNotIn("PASS ", result.stdout)
            self.assertNotIn("FAIL ", result.stdout)

    def test_cell_empty_clock_output_refuses(self):
        # date printed nothing with rc 0: seconds=0 must not pass.
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result = self.judge_cell(temp, start=b"")
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("non-decimal cell start time", result.stderr)
            self.assertNotIn("PASS ", result.stdout)

    def test_cell_malformed_clock_output_refuses(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result = self.judge_cell(temp, end=b"soon\n")
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("non-decimal cell end time", result.stderr)

    def test_cell_missing_log_refuses(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            log_path = temp / "cell.log"
            _out, _err, rc_path = write_record(temp, "cellrc", b"", b"", 0)
            _sout, _serr, start_rc = write_record(temp, "start", b"1\n", b"", 0)
            _eout, _eerr, end_rc = write_record(temp, "end", b"2\n", b"", 0)
            result = run_verdict(
                "judge-cell",
                "--name",
                "cell::a",
                "--log",
                str(log_path),
                "--log-rc",
                str(rc_path),
                "--start-stdout",
                str(temp / "start.stdout"),
                "--start-rc",
                str(start_rc),
                "--end-stdout",
                str(temp / "end.stdout"),
                "--end-rc",
                str(end_rc),
                "--sidecar",
                str(temp / "typed-failure.json"),
                "--counters",
                str(temp / "counters.json"),
                "--verdicts",
                str(temp / "verdicts.tsv"),
                "--tee",
                str(temp / "results.txt"),
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("cannot read cell log", result.stderr)

    def test_cell_pass_with_a_failure_sidecar_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result = self.judge_cell(temp, sidecar=b'{"cell": "x"}\n')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("FAIL cell::a rc=0", result.stdout)
            self.assertIn(
                "typed-failure.json",
                (temp / "verdicts.tsv").read_text(encoding="utf-8"),
            )

    def test_cell_branch_suffix_last_line_wins(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result = self.judge_cell(
                temp,
                log=(b"P11SCOPE_CELL_BRANCH=first\nP11SCOPE_CELL_BRANCH=second\n")
                + self.OK_LINE,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("branch=second", result.stdout)

    def test_cell_branch_suffix_rejects_a_bad_token(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result = self.judge_cell(
                temp, log=b"P11SCOPE_CELL_BRANCH=has space\n" + self.OK_LINE
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("branch=INVALID", result.stdout)

    def test_cell_joint_qualified_passes(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            joint = temp / "joint.out"
            joint.write_text("qualified\ncell\n\nnote\n", encoding="utf-8")
            _out, _err, joint_rc = write_record(temp, "joint", b"", b"", 0)
            result = self.judge_cell(
                temp,
                log=self.FAIL_LINE,
                rc=101,
                extra=("--joint-stdout", str(joint), "--joint-rc", str(joint_rc)),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("PASS cell::a rc=101", result.stdout)

    def test_cell_joint_unqualified_fails_with_its_note(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            joint = temp / "joint.out"
            joint.write_text("denied\ncell\n\nwhy not\n", encoding="utf-8")
            _out, _err, joint_rc = write_record(temp, "joint", b"", b"", 0)
            result = self.judge_cell(
                temp, extra=("--joint-stdout", str(joint), "--joint-rc", str(joint_rc))
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("FAIL cell::a rc=0", result.stdout)
            self.assertIn("(JOINT denied [cell]: why not)", result.stdout)

    def test_cell_joint_without_a_verdict_fails_with_its_note(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            joint = temp / "joint.out"
            joint.write_text("only\ntwo\n", encoding="utf-8")
            _out, _err, joint_rc = write_record(temp, "joint", b"", b"", 0)
            result = self.judge_cell(
                temp, extra=("--joint-stdout", str(joint), "--joint-rc", str(joint_rc))
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("FAIL cell::a rc=0", result.stdout)
            self.assertIn("the verdict validator produced no verdict", result.stdout)

    def test_cell_xfail_signature_match_is_xfail(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result = self.judge_cell(
                temp,
                log=b"KABOOM happened\n" + self.FAIL_LINE,
                rc=101,
                extra=("--xfail-sig", "KABOOM", "--xfail-reason", "known boom"),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("XFAIL cell::a rc=101", result.stdout)
            self.assertIn("(expected: known boom; sig: KABOOM happened)", result.stdout)

    def test_cell_xfail_signature_mismatch_is_fail(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result = self.judge_cell(
                temp,
                log=self.FAIL_LINE,
                rc=101,
                extra=("--xfail-sig", "KABOOM", "--xfail-reason", "known boom"),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("EXPECTED-FAILURE SIGNATURE MISMATCH", result.stdout)
            self.assertIn("want sig: KABOOM", result.stdout)

    def test_cell_xfail_empty_signature_never_matches(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result = self.judge_cell(
                temp,
                log=self.FAIL_LINE,
                rc=101,
                extra=("--xfail-sig", "", "--xfail-reason", "x"),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("SIGNATURE MISMATCH", result.stdout)

    def test_cell_xfail_unexpected_pass_is_xpass(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result = self.judge_cell(
                temp, extra=("--xfail-sig", "KABOOM", "--xfail-reason", "known boom")
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("XPASS cell::a rc=0", result.stdout)
            self.assertIn("UNEXPECTED PASS; expected: known boom", result.stdout)

    def test_cell_typed_known_without_env_is_plain(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            env = {
                "P11SCOPE_KNOWN_FAILING_RESULTS": "",
                "P11SCOPE_KNOWN_FAILING_HOST": "",
            }
            result = self.judge_cell(temp, extra=("--typed-known",), env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("PASS cell::a rc=0", result.stdout)

    def test_cell_typed_known_pass_is_xpass(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            env = {
                "P11SCOPE_KNOWN_FAILING_RESULTS": "/tmp/r.json",
                "P11SCOPE_KNOWN_FAILING_HOST": "github",
            }
            result = self.judge_cell(temp, extra=("--typed-known",), env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("XPASS cell::a rc=0", result.stdout)
            self.assertIn("typed known-failing row", result.stdout)

    def test_cell_typed_known_fail_is_xfail(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            env = {
                "P11SCOPE_KNOWN_FAILING_RESULTS": "/tmp/r.json",
                "P11SCOPE_KNOWN_FAILING_HOST": "github",
            }
            result = self.judge_cell(
                temp, log=self.FAIL_LINE, rc=101, extra=("--typed-known",), env=env
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("XFAIL cell::a rc=101", result.stdout)

    # -- renders, gates and the campaign --

    def test_render_cell_skip_records_and_counts(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result = run_verdict(
                "render-cell-skip",
                "--name",
                "cell::a",
                "--reason",
                "no compiler",
                "--counters",
                str(temp / "counters.json"),
                "--verdicts",
                str(temp / "verdicts.tsv"),
                "--tee",
                str(temp / "results.txt"),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "SKIP cell::a :: no compiler\n")
            self.assertEqual((temp / "verdicts.tsv").read_bytes(), b"cell::a\tSKIP\n")
            counters = json.loads((temp / "counters.json").read_text(encoding="utf-8"))
            self.assertEqual(counters["skipped"], 1)
            self.assertIn(
                "SKIP cell::a", (temp / "results.txt").read_text(encoding="utf-8")
            )

    def test_render_cell_skip_refuses_an_empty_reason(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result = run_verdict(
                "render-cell-skip",
                "--name",
                "cell::a",
                "--reason",
                "",
                "--counters",
                str(temp / "counters.json"),
                "--verdicts",
                str(temp / "verdicts.tsv"),
                "--tee",
                str(temp / "results.txt"),
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("empty skip reason", result.stderr)

    def test_render_summary_adds_static_skips(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            (temp / "counters.json").write_text(
                json.dumps(
                    {"pass": 2, "fail": 0, "skipped": 1, "xfail": 0, "xpass": 0}
                ),
                encoding="utf-8",
            )
            result = run_verdict(
                "render-summary",
                "--counters",
                str(temp / "counters.json"),
                "--static-skipped",
                "4",
                "--tee",
                str(temp / "results.txt"),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(
                "SUMMARY pass=2 fail=0 skipped=5 xfail=0 xpass=0", result.stdout
            )
            self.assertIn(
                "SUMMARY pass=2", (temp / "results.txt").read_text(encoding="utf-8")
            )

    def test_render_summary_refuses_misshapen_counters(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            (temp / "counters.json").write_text('{"pass": 1}\n', encoding="utf-8")
            result = run_verdict(
                "render-summary",
                "--counters",
                str(temp / "counters.json"),
                "--static-skipped",
                "0",
                "--tee",
                str(temp / "results.txt"),
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("cannot read campaign counters", result.stderr)

    def test_render_summary_refuses_corrupt_counters(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            (temp / "counters.json").write_text("nope\n", encoding="utf-8")
            result = run_verdict(
                "render-summary",
                "--counters",
                str(temp / "counters.json"),
                "--static-skipped",
                "0",
                "--tee",
                str(temp / "results.txt"),
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("cannot read campaign counters", result.stderr)

    def test_gate_step_refuses_a_malformed_status_record(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            status = temp / "bad.rc"
            status.write_bytes(b"nope\n")
            (temp / "bad.rc.nonce").write_text(TEST_NONCE, encoding="utf-8")
            result = run_verdict(
                "gate-step",
                "--step",
                "converter",
                "--step-rc",
                str(status),
                "--decision",
                str(temp / "decision"),
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("not a status record", result.stderr)

    def test_gate_step_proceeds_only_on_zero(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            _out, _err, zero = write_record(temp, "zero", b"", b"", 0)
            _out, _err, nonzero = write_record(temp, "nonzero", b"", b"", 1)
            decision = temp / "decision"
            result = run_verdict(
                "gate-step",
                "--step",
                "converter",
                "--step-rc",
                str(zero),
                "--decision",
                str(decision),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(decision.read_text(encoding="utf-8"), "proceed\n")
            result = run_verdict(
                "gate-step",
                "--step",
                "converter",
                "--step-rc",
                str(nonzero),
                "--decision",
                str(decision),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(decision.read_text(encoding="utf-8"), "stop\n")

    def write_campaign(
        self,
        temp,
        conv_rc=0,
        chk_rc=0,
        conv_out=b"",
        chk_out=b"check-known-failing: results ok\n",
    ):
        (temp / "counters.json").write_text(
            json.dumps({"pass": 1, "fail": 0, "skipped": 0, "xfail": 0, "xpass": 0}),
            encoding="utf-8",
        )
        cout, cerr, crc = write_record(temp, "conv", conv_out, b"", conv_rc)
        hout, herr, hrc = write_record(temp, "chk", chk_out, b"", chk_rc)
        return (cout, cerr, crc, hout, herr, hrc)

    def test_campaign_without_ledger_passes_on_clean_counters(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            (temp / "counters.json").write_text(
                json.dumps(
                    {"pass": 1, "fail": 0, "skipped": 0, "xfail": 0, "xpass": 0}
                ),
                encoding="utf-8",
            )
            env = {
                "P11SCOPE_KNOWN_FAILING_RESULTS": "",
                "P11SCOPE_KNOWN_FAILING_HOST": "",
            }
            result = run_verdict(
                "judge-campaign",
                "--counters",
                str(temp / "counters.json"),
                "--converter-stdout",
                str(temp / "c.out"),
                "--converter-stderr",
                str(temp / "c.err"),
                "--converter-rc",
                str(temp / "c.rc"),
                env=env,
            )
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_campaign_half_ledger_env_fails_with_its_reason(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            (temp / "counters.json").write_text(
                json.dumps(
                    {"pass": 1, "fail": 0, "skipped": 0, "xfail": 0, "xpass": 0}
                ),
                encoding="utf-8",
            )
            env = {
                "P11SCOPE_KNOWN_FAILING_RESULTS": "/tmp/r.json",
                "P11SCOPE_KNOWN_FAILING_HOST": "",
            }
            result = run_verdict(
                "judge-campaign",
                "--counters",
                str(temp / "counters.json"),
                "--converter-stdout",
                str(temp / "c.out"),
                "--converter-stderr",
                str(temp / "c.err"),
                "--converter-rc",
                str(temp / "c.rc"),
                env=env,
            )
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("need both P11SCOPE_KNOWN_FAILING_RESULTS", result.stderr)

    def test_campaign_relays_the_ledger_and_passes(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            cout, cerr, crc, hout, herr, hrc = self.write_campaign(temp)
            record = temp / "record.json"
            env = {
                "P11SCOPE_KNOWN_FAILING_RESULTS": "/tmp/r.json",
                "P11SCOPE_KNOWN_FAILING_HOST": "github",
            }
            result = run_verdict(
                "judge-campaign",
                "--counters",
                str(temp / "counters.json"),
                "--converter-stdout",
                str(cout),
                "--converter-stderr",
                str(cerr),
                "--converter-rc",
                str(crc),
                "--checker-stdout",
                str(hout),
                "--checker-stderr",
                str(herr),
                "--checker-rc",
                str(hrc),
                "--record",
                str(record),
                env=env,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("check-known-failing: results ok", result.stdout)
            self.assertRecordSchema(record, "judge-campaign", "pass", 0)

    def test_campaign_failing_checker_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            cout, cerr, crc, hout, herr, hrc = self.write_campaign(
                temp, chk_rc=1, chk_out=b"results failing\n"
            )
            env = {
                "P11SCOPE_KNOWN_FAILING_RESULTS": "/tmp/r.json",
                "P11SCOPE_KNOWN_FAILING_HOST": "github",
            }
            result = run_verdict(
                "judge-campaign",
                "--counters",
                str(temp / "counters.json"),
                "--converter-stdout",
                str(cout),
                "--converter-stderr",
                str(cerr),
                "--converter-rc",
                str(crc),
                "--checker-stdout",
                str(hout),
                "--checker-stderr",
                str(herr),
                "--checker-rc",
                str(hrc),
                env=env,
            )
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("results failing", result.stdout)

    def test_campaign_unexpected_pass_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            (temp / "counters.json").write_text(
                json.dumps(
                    {
                        "pass": 1,
                        "fail": 0,
                        "skipped": 0,
                        "xfail": 0,
                        "xpass": 1,
                    }
                ),
                encoding="utf-8",
            )
            env = {
                "P11SCOPE_KNOWN_FAILING_RESULTS": "",
                "P11SCOPE_KNOWN_FAILING_HOST": "",
            }
            result = run_verdict(
                "judge-campaign",
                "--counters",
                str(temp / "counters.json"),
                "--converter-stdout",
                str(temp / "c.out"),
                "--converter-stderr",
                str(temp / "c.err"),
                "--converter-rc",
                str(temp / "c.rc"),
                env=env,
            )
            self.assertEqual(result.returncode, 1, result.stdout)

    def test_campaign_skipped_checker_fails(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            cout, cerr, crc, _hout, _herr, _hrc = self.write_campaign(temp, conv_rc=1)
            env = {
                "P11SCOPE_KNOWN_FAILING_RESULTS": "/tmp/r.json",
                "P11SCOPE_KNOWN_FAILING_HOST": "github",
            }
            result = run_verdict(
                "judge-campaign",
                "--counters",
                str(temp / "counters.json"),
                "--converter-stdout",
                str(cout),
                "--converter-stderr",
                str(cerr),
                "--converter-rc",
                str(crc),
                "--checker-skipped",
                env=env,
            )
            self.assertEqual(result.returncode, 1, result.stdout)

    def test_render_header_writes_the_block_and_relays_opt_ins(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(
                temp, "date", b"2026-11-30T00:00:00Z\n", b"", 0
            )
            env = {
                "P11SCOPE_TEST_TIME_SCALE": "2",
                "P11SCOPE_PRIV_LIFECYCLE_LOSS": "",
                "P11SCOPE_GETTER_STATIC_APP": "",
            }
            result = run_verdict(
                "render-header",
                "--date-stdout",
                str(out),
                "--date-stderr",
                str(err),
                "--date-rc",
                str(status),
                "--binary",
                "/b",
                "--include-long",
                "0",
                "--include-btrfs",
                "0",
                "--include-overlay",
                "0",
                "--include-xfail",
                "0",
                "--wide",
                "0",
                "--exact",
                "1",
                "--selectors",
                "cell::a",
                "--out",
                str(temp / "results.txt"),
                env=env,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            text = (temp / "results.txt").read_text(encoding="utf-8")
            self.assertIn(
                "# run-privileged-lib-tests.sh run: 2026-11-30T00:00:00Z\n", text
            )
            self.assertIn("# binary: /b\n", text)
            self.assertIn("# opt-in: P11SCOPE_TEST_TIME_SCALE=2\n", text)
            self.assertIn("# opt-in: P11SCOPE_TEST_TIME_SCALE=2", result.stderr)

    def test_render_header_refuses_a_failing_clock(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(temp, "date", b"", b"", 2)
            result = run_verdict(
                "render-header",
                "--date-stdout",
                str(out),
                "--date-stderr",
                str(err),
                "--date-rc",
                str(status),
                "--binary",
                "/b",
                "--include-long",
                "0",
                "--include-btrfs",
                "0",
                "--include-overlay",
                "0",
                "--include-xfail",
                "0",
                "--wide",
                "0",
                "--exact",
                "1",
                "--selectors",
                "<none>",
                "--out",
                str(temp / "results.txt"),
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("cannot read run timestamp", result.stderr)

    def test_render_header_refuses_an_unwritable_out_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(
                temp, "date", b"2026-11-30T00:00:00Z\n", b"", 0
            )
            blocked = temp / "results.txt"
            blocked.mkdir()
            result = run_verdict(
                "render-header",
                "--date-stdout",
                str(out),
                "--date-stderr",
                str(err),
                "--date-rc",
                str(status),
                "--binary",
                "/b",
                "--include-long",
                "0",
                "--include-btrfs",
                "0",
                "--include-overlay",
                "0",
                "--include-xfail",
                "0",
                "--wide",
                "0",
                "--exact",
                "1",
                "--selectors",
                "<none>",
                "--out",
                str(blocked),
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("cannot write results header", result.stderr)

    def test_render_header_refuses_a_malformed_stamp(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(temp, "date", b"soon\n", b"", 0)
            result = run_verdict(
                "render-header",
                "--date-stdout",
                str(out),
                "--date-stderr",
                str(err),
                "--date-rc",
                str(status),
                "--binary",
                "/b",
                "--include-long",
                "0",
                "--include-btrfs",
                "0",
                "--include-overlay",
                "0",
                "--include-xfail",
                "0",
                "--wide",
                "0",
                "--exact",
                "1",
                "--selectors",
                "<none>",
                "--out",
                str(temp / "results.txt"),
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("malformed run timestamp", result.stderr)

    def test_uid_gate_refuses_non_root_with_64(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(temp, "id", b"1000\n", b"", 0)
            result = run_verdict(
                "judge-uid",
                "--id-stdout",
                str(out),
                "--id-stderr",
                str(err),
                "--id-rc",
                str(status),
            )
            self.assertEqual(result.returncode, 64, result.stdout)
            self.assertIn("must be run as root", result.stderr)
            out, err, status = write_record(temp, "id0", b"0\n", b"", 0)
            result = run_verdict(
                "judge-uid",
                "--id-stdout",
                str(out),
                "--id-stderr",
                str(err),
                "--id-rc",
                str(status),
            )
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_nofile_gate_pins_the_floor(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            _sout, _serr, set_rc = write_record(temp, "set", b"", b"", 0)
            _gout, _gerr, get_rc = write_record(temp, "get", b"1024\n", b"", 0)
            result = run_verdict(
                "judge-nofile",
                "--set-stdout",
                str(temp / "set.stdout"),
                "--set-stderr",
                str(temp / "set.stderr"),
                "--set-rc",
                str(set_rc),
                "--get-stdout",
                str(temp / "get.stdout"),
                "--get-stderr",
                str(temp / "get.stderr"),
                "--get-rc",
                str(get_rc),
            )
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("RLIMIT_NOFILE stuck at 1024", result.stderr)

    def test_timescale_accepts_empty_and_one_to_four(self):
        with tempfile.TemporaryDirectory() as temporary:
            del temporary
            for value, code in (
                ("", 0),
                ("1", 0),
                ("4", 0),
                ("2.5", 0),
                ("0", 2),
                ("5", 2),
                ("abc", 2),
                ("1.", 2),
            ):
                result = run_verdict("judge-timescale", "--value", value)
                self.assertEqual(result.returncode, code, value)

    def test_staging_reports_the_failing_half(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            _aout, _aerr, a_rc = write_record(temp, "a", b"", b"disk exploded\n", 1)
            _bout, _berr, b_rc = write_record(temp, "b", b"", b"", 0)
            result = run_verdict(
                "judge-staging",
                "--mnt",
                "/m",
                "--stage",
                "subvol",
                "--a-stdout",
                str(temp / "a.stdout"),
                "--a-stderr",
                str(temp / "a.stderr"),
                "--a-rc",
                str(a_rc),
                "--b-stdout",
                str(temp / "b.stdout"),
                "--b-stderr",
                str(temp / "b.stderr"),
                "--b-rc",
                str(b_rc),
            )
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("cannot create btrfs subvolumes under /m", result.stderr)
            self.assertIn("disk exploded", result.stderr)

    def test_staging_reports_the_failing_second_half(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            _aout, _aerr, a_rc = write_record(temp, "a", b"", b"", 0)
            _bout, _berr, b_rc = write_record(temp, "b", b"", b"disk exploded\n", 1)
            result = run_verdict(
                "judge-staging",
                "--mnt",
                "/m",
                "--stage",
                "subvol",
                "--a-stdout",
                str(temp / "a.stdout"),
                "--a-stderr",
                str(temp / "a.stderr"),
                "--a-rc",
                str(a_rc),
                "--b-stdout",
                str(temp / "b.stdout"),
                "--b-stderr",
                str(temp / "b.stderr"),
                "--b-rc",
                str(b_rc),
            )
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("cannot create btrfs subvolumes under /m", result.stderr)
            self.assertIn("disk exploded", result.stderr)

    def test_cell_suffix_matches_the_shell_shape(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            log = temp / "cell.log"
            log.write_bytes(b"P11SCOPE_CELL_BRANCH=arm\nrest\n")
            result = run_verdict("cell-suffix", "--log", str(log))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, " branch=arm")
            missing = run_verdict("cell-suffix", "--log", str(temp / "absent.log"))
            self.assertEqual(missing.returncode, 0, missing.stderr)
            self.assertEqual(missing.stdout, "")

    def test_match_xfail_needs_a_nonempty_hit(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            log = temp / "cell.log"
            log.write_bytes(b"first\nKABOOM here\n")
            hit = run_verdict("match-xfail", "--log", str(log), "--sig", "KABOOM")
            self.assertEqual(hit.returncode, 0, hit.stderr)
            miss = run_verdict("match-xfail", "--log", str(log), "--sig", "absent")
            self.assertEqual(miss.returncode, 1)
            empty = run_verdict("match-xfail", "--log", str(log), "--sig", "")
            self.assertEqual(empty.returncode, 1)

    # -- artifact binding --

    def test_resolve_rejects_sorted_store_mismatching_raw(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result, _decision, _reason = self.resolve(
                temp, raw=b"/d/stem-2\0", raw_sorted=b"/d/stem-1\0"
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("sorted store does not match discovery", result.stderr)

    def test_resolve_accepts_reordered_sorted_store(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            result, decision, _reason = self.resolve(
                temp,
                raw=b"/d/stem-2\0/d/stem-1\0",
                raw_sorted=b"/d/stem-1\0/d/stem-2\0",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(decision.read_text(encoding="utf-8"), "many\n")

    def test_probe_membership_refuses_a_foreign_nonce(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(
                temp, "terse", TERSE_OK, b"", 0, nonce="another-run"
            )
            toolbin, hout, herr, hrc = tool_with_hash(temp)
            result = run_verdict(
                "probe-membership",
                "--terse-stdout",
                str(out),
                "--terse-stderr",
                str(err),
                "--terse-rc",
                str(status),
                "--tool",
                toolbin,
                "--member",
                "alpha::one",
                "--hash-stdout",
                str(hout),
                "--hash-stderr",
                str(herr),
                "--hash-rc",
                str(hrc),
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("nonce", result.stderr)

    def test_probe_membership_refuses_a_missing_nonce(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(temp, "terse", TERSE_OK, b"", 0, nonce=None)
            toolbin, hout, herr, hrc = tool_with_hash(temp)
            result = run_verdict(
                "probe-membership",
                "--terse-stdout",
                str(out),
                "--terse-stderr",
                str(err),
                "--terse-rc",
                str(status),
                "--tool",
                toolbin,
                "--member",
                "alpha::one",
                "--hash-stdout",
                str(hout),
                "--hash-stderr",
                str(herr),
                "--hash-rc",
                str(hrc),
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("nonce", result.stderr)

    def test_probe_membership_names_a_missing_nonce_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(temp, "terse", TERSE_OK, b"", 0, nonce=None)
            toolbin, hout, herr, hrc = tool_with_hash(temp)
            result = run_verdict(
                "probe-membership",
                "--terse-stdout",
                str(out),
                "--terse-stderr",
                str(err),
                "--terse-rc",
                str(status),
                "--tool",
                toolbin,
                "--member",
                "alpha::one",
                "--hash-stdout",
                str(hout),
                "--hash-stderr",
                str(herr),
                "--hash-rc",
                str(hrc),
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("cannot read record nonce", result.stderr)

    def test_curation_rejects_listing_for_another_binary(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(
                temp, "terse", b"cell::a: test\ncell::alt_a: test\n", b"", 0
            )
            arrays = self.write_arrays(
                temp,
                DEFAULT_TESTS=["cell::a"],
                ALTERNATIVE_TESTS=["cell::alt_a", "cell::alt_b"],
                SKIP_TESTS=list(self.PROOFS),
            )
            proof, wide = self.write_proof_and_wide(temp)
            toolbin = temp / "toolbin"
            toolbin.write_bytes(b"this-binary")
            other = temp / "otherbin"
            other.write_bytes(b"another-binary")
            digest = hashlib.sha256(b"another-binary").hexdigest()
            hout, herr, hrc = write_record(
                temp, "toolhash", f"{digest}  {other}\n".encode(), b"", 0
            )
            result = run_verdict(
                "verify-curation",
                "--terse-stdout",
                str(out),
                "--terse-stderr",
                str(err),
                "--terse-rc",
                str(status),
                "--tool",
                str(toolbin),
                "--flavor",
                "default",
                *arrays,
                "--proof-names",
                str(proof),
                "--wide-only",
                str(wide),
                "--hash-stdout",
                str(hout),
                "--hash-stderr",
                str(herr),
                "--hash-rc",
                str(hrc),
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("does not match", result.stderr)

    def test_curation_accepts_matching_binary_hash(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(
                temp, "terse", b"cell::a: test\ncell::alt_a: test\n", b"", 0
            )
            arrays = self.write_arrays(
                temp,
                DEFAULT_TESTS=["cell::a"],
                ALTERNATIVE_TESTS=["cell::alt_a", "cell::alt_b"],
                SKIP_TESTS=list(self.PROOFS),
            )
            proof, wide = self.write_proof_and_wide(temp)
            toolbin, hout, herr, hrc = tool_with_hash(temp)
            result = run_verdict(
                "verify-curation",
                "--terse-stdout",
                str(out),
                "--terse-stderr",
                str(err),
                "--terse-rc",
                str(status),
                "--tool",
                toolbin,
                "--flavor",
                "default",
                *arrays,
                "--proof-names",
                str(proof),
                "--wide-only",
                str(wide),
                "--verify-label",
                "default",
                "--hash-stdout",
                str(hout),
                "--hash-stderr",
                str(herr),
                "--hash-rc",
                str(hrc),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("verify: curation matches the binary", result.stdout)

    def test_curation_refuses_an_extra_binary_entry_only(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(
                temp,
                "terse",
                b"cell::a: test\ncell::alt_a: test\ncell::uninvited: test\n",
                b"",
                0,
            )
            arrays = self.write_arrays(
                temp,
                DEFAULT_TESTS=["cell::a"],
                ALTERNATIVE_TESTS=["cell::alt_a", "cell::alt_b"],
                SKIP_TESTS=list(self.PROOFS),
            )
            proof, wide = self.write_proof_and_wide(temp)
            toolbin, hout, herr, hrc = tool_with_hash(temp)
            result = run_verdict(
                "verify-curation",
                "--terse-stdout",
                str(out),
                "--terse-stderr",
                str(err),
                "--terse-rc",
                str(status),
                "--tool",
                toolbin,
                "--flavor",
                "default",
                *arrays,
                "--proof-names",
                str(proof),
                "--wide-only",
                str(wide),
                "--hash-stdout",
                str(hout),
                "--hash-stderr",
                str(herr),
                "--hash-rc",
                str(hrc),
            )
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("ignored in the binary but not curated", result.stderr)
            self.assertNotIn("curated but absent", result.stderr)

    def test_curation_refuses_a_missing_default_entry_only(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(
                temp, "terse", b"cell::alt_a: test\n", b"", 0
            )
            arrays = self.write_arrays(
                temp,
                DEFAULT_TESTS=["cell::a"],
                ALTERNATIVE_TESTS=["cell::alt_a", "cell::alt_b"],
                SKIP_TESTS=list(self.PROOFS),
            )
            proof, wide = self.write_proof_and_wide(temp)
            toolbin, hout, herr, hrc = tool_with_hash(temp)
            result = run_verdict(
                "verify-curation",
                "--terse-stdout",
                str(out),
                "--terse-stderr",
                str(err),
                "--terse-rc",
                str(status),
                "--tool",
                toolbin,
                "--flavor",
                "default",
                *arrays,
                "--proof-names",
                str(proof),
                "--wide-only",
                str(wide),
                "--hash-stdout",
                str(hout),
                "--hash-stderr",
                str(herr),
                "--hash-rc",
                str(hrc),
            )
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("curated but absent from the binary", result.stderr)
            self.assertIn("  cell::a", result.stderr)
            self.assertNotIn("ignored in the binary but not curated", result.stderr)

    def test_probe_membership_refuses_a_failing_hash_tool(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(temp, "terse", TERSE_OK, b"", 0)
            toolbin, _hout, _herr, _hrc = tool_with_hash(temp)
            hout, herr, hrc = write_record(temp, "toolhash", b"", b"no hash", 1)
            result = run_verdict(
                "probe-membership",
                "--terse-stdout",
                str(out),
                "--terse-stderr",
                str(err),
                "--terse-rc",
                str(status),
                "--tool",
                toolbin,
                "--member",
                "alpha::one",
                "--hash-stdout",
                str(hout),
                "--hash-stderr",
                str(herr),
                "--hash-rc",
                str(hrc),
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("cannot hash", result.stderr)

    def test_probe_membership_refuses_an_unreadable_subject(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(temp, "terse", TERSE_OK, b"", 0)
            toolbin, hout, herr, hrc = tool_with_hash(temp)
            os.unlink(toolbin)
            result = run_verdict(
                "probe-membership",
                "--terse-stdout",
                str(out),
                "--terse-stderr",
                str(err),
                "--terse-rc",
                str(status),
                "--tool",
                toolbin,
                "--member",
                "alpha::one",
                "--hash-stdout",
                str(hout),
                "--hash-stderr",
                str(herr),
                "--hash-rc",
                str(hrc),
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("cannot re-read", result.stderr)

    def test_curation_refuses_a_short_proof_list(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(
                temp, "terse", b"cell::a: test\ncell::alt_a: test\n", b"", 0
            )
            arrays = self.write_arrays(
                temp,
                DEFAULT_TESTS=["cell::a"],
                ALTERNATIVE_TESTS=["cell::alt_a", "cell::alt_b"],
                SKIP_TESTS=list(self.PROOFS)[:13],
            )
            proof, wide = self.write_proof_and_wide(temp)
            toolbin, hout, herr, hrc = tool_with_hash(temp)
            result = run_verdict(
                "verify-curation",
                "--terse-stdout",
                str(out),
                "--terse-stderr",
                str(err),
                "--terse-rc",
                str(status),
                "--tool",
                toolbin,
                "--flavor",
                "default",
                *arrays,
                "--proof-names",
                str(proof),
                "--wide-only",
                str(wide),
                "--hash-stdout",
                str(hout),
                "--hash-stderr",
                str(herr),
                "--hash-rc",
                str(hrc),
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("all 14 private image-proof names", result.stderr)

    def test_wide_curation_failing_list_tool_refuses(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(temp, "terse", b"", b"nope\n", 1)
            members = temp / "members.txt"
            members.write_text("w::m\n", encoding="utf-8")
            toolbin, hout, herr, hrc = tool_with_hash(temp)
            result = run_verdict(
                "verify-wide-curation",
                "--terse-stdout",
                str(out),
                "--terse-stderr",
                str(err),
                "--terse-rc",
                str(status),
                "--tool",
                toolbin,
                "--members",
                str(members),
                "--hash-stdout",
                str(hout),
                "--hash-stderr",
                str(herr),
                "--hash-rc",
                str(hrc),
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("cannot list ignored tests", result.stderr)

    # -- hash record strictness --

    def run_probe_with_hash_record(self, temp, member, hash_bytes):
        out, err, status = write_record(temp, "terse", TERSE_OK, b"", 0)
        toolbin = temp / "toolbin"
        toolbin.write_bytes(b"tool-binary-bytes")
        hout, herr, hrc = write_record(temp, "toolhash", hash_bytes, b"", 0)
        return run_verdict(
            "probe-membership",
            "--terse-stdout",
            str(out),
            "--terse-stderr",
            str(err),
            "--terse-rc",
            str(status),
            "--tool",
            str(toolbin),
            "--member",
            member,
            "--hash-stdout",
            str(hout),
            "--hash-stderr",
            str(herr),
            "--hash-rc",
            str(hrc),
        )

    def test_hash_wrong_recorded_path_refuses(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            digest = hashlib.sha256(b"tool-binary-bytes").hexdigest()
            result = self.run_probe_with_hash_record(
                temp, "alpha::one", f"{digest}  /elsewhere/otherbin\n".encode()
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("does not match", result.stderr)

    def test_hash_changed_subject_refuses(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            stale = hashlib.sha256(b"tool-binary-bytes-v1").hexdigest()
            toolbin = temp / "toolbin"
            toolbin.write_bytes(b"tool-binary-bytes-v2")
            out, err, status = write_record(temp, "terse", TERSE_OK, b"", 0)
            hout, herr, hrc = write_record(
                temp, "toolhash", f"{stale}  {toolbin}\n".encode(), b"", 0
            )
            result = run_verdict(
                "probe-membership",
                "--terse-stdout",
                str(out),
                "--terse-stderr",
                str(err),
                "--terse-rc",
                str(status),
                "--tool",
                str(toolbin),
                "--member",
                "alpha::one",
                "--hash-stdout",
                str(hout),
                "--hash-stderr",
                str(herr),
                "--hash-rc",
                str(hrc),
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("does not match", result.stderr)

    def test_hash_extra_line_refuses(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            digest = hashlib.sha256(b"tool-binary-bytes").hexdigest()
            toolbin = temp / "toolbin"
            record = f"{digest}  {toolbin}\nextra garbage after hash\n".encode()
            result = self.run_probe_with_hash_record(temp, "alpha::one", record)
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("malformed hash record", result.stderr)

    def test_hash_uppercase_hex_refuses(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            digest = hashlib.sha256(b"tool-binary-bytes").hexdigest().upper()
            toolbin = temp / "toolbin"
            record = f"{digest}  {toolbin}\n".encode()
            result = self.run_probe_with_hash_record(temp, "alpha::one", record)
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("malformed hash record", result.stderr)

    def test_hash_truncated_digest_refuses(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            digest = hashlib.sha256(b"tool-binary-bytes").hexdigest()[:32]
            toolbin = temp / "toolbin"
            record = f"{digest}  {toolbin}\n".encode()
            result = self.run_probe_with_hash_record(temp, "alpha::one", record)
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("malformed hash record", result.stderr)

    def test_hash_missing_path_refuses(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            digest = hashlib.sha256(b"tool-binary-bytes").hexdigest()
            record = f"{digest}\n".encode()
            result = self.run_probe_with_hash_record(temp, "alpha::one", record)
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("malformed hash record", result.stderr)

    def test_missing_nonce_environment_refuses(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(temp, "terse", TERSE_OK, b"", 0)
            toolbin, hout, herr, hrc = tool_with_hash(temp)
            env = {
                key: value
                for key, value in os.environ.items()
                if key != "PRIVILEGED_VERDICT_NONCE"
            }
            result = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    str(VERDICT),
                    "probe-membership",
                    "--terse-stdout",
                    str(out),
                    "--terse-stderr",
                    str(err),
                    "--terse-rc",
                    str(status),
                    "--tool",
                    toolbin,
                    "--member",
                    "alpha::one",
                    "--hash-stdout",
                    str(hout),
                    "--hash-stderr",
                    str(herr),
                    "--hash-rc",
                    str(hrc),
                ],
                capture_output=True,
                text=True,
                timeout=60,
                env=env,
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("verdict nonce not provided", result.stderr)

    def test_probe_wrong_subject_refuses(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(temp, "terse", TERSE_OK, b"", 0)
            toolbin = temp / "toolbin"
            toolbin.write_bytes(b"this-binary")
            other = temp / "otherbin"
            other.write_bytes(b"another-binary")
            digest = hashlib.sha256(b"another-binary").hexdigest()
            hout, herr, hrc = write_record(
                temp, "toolhash", f"{digest}  {other}\n".encode(), b"", 0
            )
            result = run_verdict(
                "probe-membership",
                "--terse-stdout",
                str(out),
                "--terse-stderr",
                str(err),
                "--terse-rc",
                str(status),
                "--tool",
                str(toolbin),
                "--member",
                "alpha::one",
                "--hash-stdout",
                str(hout),
                "--hash-stderr",
                str(herr),
                "--hash-rc",
                str(hrc),
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("does not match", result.stderr)

    def test_wide_wrong_subject_refuses(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(temp, "terse", b"w::m: test\n", b"", 0)
            members = temp / "members.txt"
            members.write_text("w::m\n", encoding="utf-8")
            toolbin = temp / "toolbin"
            toolbin.write_bytes(b"this-binary")
            other = temp / "otherbin"
            other.write_bytes(b"another-binary")
            digest = hashlib.sha256(b"another-binary").hexdigest()
            hout, herr, hrc = write_record(
                temp, "toolhash", f"{digest}  {other}\n".encode(), b"", 0
            )
            result = run_verdict(
                "verify-wide-curation",
                "--terse-stdout",
                str(out),
                "--terse-stderr",
                str(err),
                "--terse-rc",
                str(status),
                "--tool",
                str(toolbin),
                "--members",
                str(members),
                "--hash-stdout",
                str(hout),
                "--hash-stderr",
                str(herr),
                "--hash-rc",
                str(hrc),
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("does not match", result.stderr)

    def test_count_wrong_subject_refuses(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            out, err, status = write_record(
                temp, "terse", b"path::cell: test\n", b"", 0
            )
            toolbin = temp / "toolbin"
            toolbin.write_bytes(b"this-binary")
            other = temp / "otherbin"
            other.write_bytes(b"another-binary")
            digest = hashlib.sha256(b"another-binary").hexdigest()
            hout, herr, hrc = write_record(
                temp, "toolhash", f"{digest}  {other}\n".encode(), b"", 0
            )
            decision = temp / "decision"
            reason = temp / "reason"
            result = run_verdict(
                "count-integration-selects",
                "--terse-stdout",
                str(out),
                "--terse-stderr",
                str(err),
                "--terse-rc",
                str(status),
                "--tool",
                str(toolbin),
                "--entry",
                "file.rs:path::cell",
                "--path",
                "path::cell",
                "--decision",
                str(decision),
                "--reason-file",
                str(reason),
                "--hash-stdout",
                str(hout),
                "--hash-stderr",
                str(herr),
                "--hash-rc",
                str(hrc),
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("does not match", result.stderr)

    # -- fresh outdir and overlap --

    def test_fresh_outdir_creates_a_missing_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            target = temp / "campaign-out"
            result = run_verdict("ensure-fresh-outdir", "--path", str(target))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(target.is_dir())

    def test_fresh_outdir_adopts_an_empty_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            target = temp / "campaign-out"
            target.mkdir()
            result = run_verdict("ensure-fresh-outdir", "--path", str(target))
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_fresh_outdir_refuses_a_nonempty_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            target = temp / "campaign-out"
            target.mkdir()
            (target / "results.txt").write_text("stale", encoding="utf-8")
            result = run_verdict("ensure-fresh-outdir", "--path", str(target))
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("exists and is not empty", result.stderr)

    def test_fresh_outdir_refuses_a_non_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            target = temp / "campaign-out"
            target.write_text("stale", encoding="utf-8")
            result = run_verdict("ensure-fresh-outdir", "--path", str(target))
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("not a directory", result.stderr)

    def test_overlap_refuses_an_input_inside_the_outdir(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            outdir = temp / "out"
            outdir.mkdir()
            inside = outdir / "prebuilt"
            inside.mkdir()
            result = run_verdict(
                "refuse-input-overlap",
                "--outdir",
                str(outdir),
                "--input",
                str(inside),
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("overlaps the output directory", result.stderr)
            self.assertIn("prebuilt", result.stderr)

    def test_overlap_refuses_the_outdir_itself(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            outdir = temp / "out"
            outdir.mkdir()
            result = run_verdict(
                "refuse-input-overlap",
                "--outdir",
                str(outdir),
                "--input",
                str(outdir),
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("overlaps the output directory", result.stderr)

    def test_fresh_outdir_enforces_private_mode(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            target = temp / "campaign-out"
            target.mkdir()
            os.chmod(target, 0o755)
            result = run_verdict("ensure-fresh-outdir", "--path", str(target))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(os.stat(target).st_mode & 0o777, 0o700)

    def test_fresh_outdir_creates_missing_parents(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            target = temp / "nested" / "parents" / "campaign-out"
            result = run_verdict("ensure-fresh-outdir", "--path", str(target))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(target.is_dir())

    def test_fresh_outdir_parent_failure_refuses_typed(self):
        code, _, err = run_verdict_main(
            ["ensure-fresh-outdir", "--path", os.path.join("nested", "campaign-out")],
            fault=("makedirs", OSError(13, "Permission denied")),
        )
        self.assertEqual(code, 2)
        self.assertIn("cannot create output parent", err)

    def test_fresh_outdir_list_failure_refuses_typed(self):
        code, _, err = run_verdict_main(
            ["ensure-fresh-outdir", "--path", os.path.join("campaign-out")],
            fault=("listdir", OSError(13, "Permission denied")),
            precreate_outdir=True,
        )
        self.assertEqual(code, 2)
        self.assertIn("cannot inspect output directory", err)

    def test_overlap_follows_symlinked_input_paths(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            outdir = temp / "out"
            inner = outdir / "inner"
            inner.mkdir(parents=True)
            link = temp / "link"
            link.symlink_to(inner)
            result = run_verdict(
                "refuse-input-overlap",
                "--outdir",
                str(outdir),
                "--input",
                str(link),
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("overlaps the output directory", result.stderr)

    def test_overlap_accepts_symlink_resolving_outside(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            outdir = temp / "out"
            outdir.mkdir()
            outside = temp / "outside"
            outside.mkdir()
            link = outdir / "link"
            link.symlink_to(outside)
            result = run_verdict(
                "refuse-input-overlap",
                "--outdir",
                str(outdir),
                "--input",
                str(link),
            )
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_fresh_outdir_leaf_failure_refuses_typed(self):
        code, _, err = run_verdict_main(
            ["ensure-fresh-outdir", "--path", os.path.join("campaign-out")],
            fault=("mkdir", OSError(13, "Permission denied")),
        )
        self.assertEqual(code, 2)
        self.assertIn("cannot create output directory", err)

    def test_fresh_outdir_chmod_failure_refuses_typed(self):
        code, _, err = run_verdict_main(
            ["ensure-fresh-outdir", "--path", os.path.join("campaign-out")],
            fault=("chmod", OSError(1, "Operation not permitted")),
            precreate_outdir=True,
        )
        self.assertEqual(code, 2)
        self.assertIn("cannot secure output directory", err)

    def test_overlap_resolves_a_symlinked_outdir(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            real = temp / "real-out"
            inner = real / "inner"
            inner.mkdir(parents=True)
            link = temp / "link-out"
            link.symlink_to(real)
            result = run_verdict(
                "refuse-input-overlap",
                "--outdir",
                str(link),
                "--input",
                str(inner),
            )
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("overlaps the output directory", result.stderr)

    def test_overlap_accepts_disjoint_inputs(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            outdir = temp / "out"
            outdir.mkdir()
            outside = temp / "tools"
            outside.mkdir()
            result = run_verdict(
                "refuse-input-overlap",
                "--outdir",
                str(outdir),
                "--input",
                str(outside),
                "--input",
                "",
            )
            self.assertEqual(result.returncode, 0, result.stderr)

    # -- end to end --

    def test_end_to_end_list_mode_verifies_a_fixture_binary(self):
        runner = (ROOT / "scripts/run-privileged-lib-tests.sh").read_text(
            encoding="utf-8"
        )
        with tempfile.TemporaryDirectory() as temporary:
            outcome = WORKFLOW.run_list_with_fake_binary(Path(temporary), runner)
            self.assertEqual(
                outcome["run"].returncode,
                0,
                outcome["run"].stdout + outcome["run"].stderr,
            )
            self.assertIn("verify: curation matches the binary", outcome["run"].stdout)

    def test_end_to_end_run_mode_passes_a_fixture_cell(self):
        runner = (ROOT / "scripts/run-privileged-lib-tests.sh").read_text(
            encoding="utf-8"
        )
        selector = "attach::identity_iter::tests::anchor_maps_validate_real_handles"
        with tempfile.TemporaryDirectory() as temporary:
            outcome = WORKFLOW.run_privileged_runner_with_fake_binary(
                Path(temporary), runner, selector, "pass"
            )
            self.assertEqual(
                outcome["run"].returncode,
                0,
                outcome["run"].stdout + outcome["run"].stderr,
            )
            self.assertIn(f"PASS {selector} rc=0", outcome["run"].stdout)
            self.assertIn("SUMMARY pass=1 fail=0", outcome["run"].stdout)


if __name__ == "__main__":
    unittest.main()
