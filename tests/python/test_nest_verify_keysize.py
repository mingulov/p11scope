#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Nested-verify key-size cells: full-script self-test through fakes, plus check units.

Runs scripts/ci/nest-verify-keysize.sh end to end with a
self-stopping fake observer (canned docs per NESTVK_SELFTEST_SCENARIO),
a fake driver (LEDGER per FAKE_DRIVER_MODE) and a fake gated seed, and
asserts the shaped and relayed rows for every scenario: relayed (the
Firefox shape: verify rows complete once per LEDGER terminal, all
sized RSA-2048 once), unsized (the relay lost: the relayed pin must
fail), doubled (an inner counted as its own call: the relayed pin
must fail), wrong-counts, unobserved, a corrupt doc, driver failure,
a missing LEDGER and observer exit. Also unit-tests
scripts/ci/nest_verify_keysize_checks.py and pins the fixture
provider's compiled -O2 nesting shape. No privilege, no real
observer. Run as a script:

    python3 -I tests/python/test_nest_verify_keysize.py -v
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/ci/nest-verify-keysize.sh"

sys.path.insert(0, str(ROOT / "scripts/ci"))
import nest_verify_keysize_checks as checks  # noqa: E402


FAKE_OBSERVER = """#!/bin/sh
# Fake observer: seal line, self-stop after FAKE_OBSERVE_S, canned doc.
# NESTVK_SELFTEST_SCENARIO: relayed | departed | unsized | doubled |
# wrong-counts | unobserved | garbage-doc (each but garbage-doc writes a doc naming
# $FAKE_DRIVER as the fixture caller and $FAKE_PROVIDER as the subset
# provider, then exits $FAKE_OBS_EXIT).
out=""
prev=""
for arg in "$@"; do
    if [ "$prev" = "-o" ]; then out=$arg; fi
    prev=$arg
done
echo "p11scope: semantic lane ready; mechanisms and API results are recorded from now on (key operations: recorded only with --key-operations)" >&2
sleep "${FAKE_OBSERVE_S:-3}"
scenario=${NESTVK_SELFTEST_SCENARIO:-relayed}
fixture=${FAKE_DRIVER:?}
provider=${FAKE_PROVIDER:?}
if [ "$scenario" = garbage-doc ]; then
    echo "NOT JSON{{{" > "$out"
    exit "${FAKE_OBS_EXIT:-0}"
fi
caller() {
    printf '{"id": "%s", "retired": %s, "image": {"exe": {"path": "%s"}}}' \\
        "$1" "$2" "$3"
}
seed=$(caller cs true /nonexistent-gated)
mod='{"id": "m0", "paths": ["PROVIDER"]}'
sized='{"instance": "INST", "category": "verify", "completed": 6, "inferred_size": {"status": "inferred", "detail": {"kind": "rsa", "size_class": 2048, "modulus_bytes": 256, "evidence": "verify_input"}, "completions": 6}}'
unsized='{"instance": "INST", "category": "verify", "completed": 6, "inferred_size": {"status": "unknown", "detail": null, "completions": 0}}'
doubled='{"instance": "INST", "category": "verify", "completed": 12, "inferred_size": {"status": "inferred", "detail": {"kind": "rsa", "size_class": 2048, "modulus_bytes": 256, "evidence": "verify_input"}, "completions": 12}}'
outer='{"instance": "INST", "category": "verify_recover", "completed": N, "inferred_size": {"status": "unknown", "detail": null, "completions": 0}}'
pair() {
    printf '%s,%s' "$(printf '%s' "$outer" | sed "s/INST/$1/;s/N/$2/")" \
        "$(printf '%s' "$3" | sed "s/INST/$1/")"
}
case $scenario in
    relayed)
        callers="$(caller c0 true "$fixture"),$(caller c1 true "$fixture"),$seed"
        rows="$(pair i0 3 "$sized"),$(pair i1 3 "$sized")"
        status=populated ;;
    lost-caller)
        # One distinct caller holds both launches' completions. Totals
        # and per-operation sizes match, but caller attribution cannot.
        callers="$(caller c0 true "$fixture"),$seed"
        rows="$(pair i0 6 "$doubled")"
        status=populated ;;
    departed)
        # The real shape: exited drivers fold into the module's
        # departed_use and leave callers[] and instances[].
        callers="$seed"
        rows="$(pair i0 3 "$sized"),$(pair i1 3 "$sized")"
        status=populated ;;
    unsized)
        callers="$(caller c0 true "$fixture"),$(caller c1 true "$fixture"),$seed"
        rows="$(pair i0 3 "$unsized"),$(pair i1 3 "$unsized")"
        status=populated ;;
    doubled)
        callers="$(caller c0 true "$fixture"),$(caller c1 true "$fixture"),$seed"
        rows="$(pair i0 3 "$doubled"),$(pair i1 3 "$doubled")"
        status=populated ;;
    wrong-counts)
        callers="$(caller c0 true "$fixture"),$(caller c1 true "$fixture"),$seed"
        rows="$(pair i0 2 "$sized"),$(pair i1 3 "$sized")"
        status=populated ;;
    unobserved)
        callers="$(caller c0 true "$fixture"),$seed"
        rows=""
        status=unavailable ;;
    *) echo "unknown scenario: $scenario" >&2; exit 2 ;;
esac
mod=$(printf '%s' "$mod" | sed "s|PROVIDER|$provider|")
instances='{"id": "i0", "caller": "c0", "module": "m0"}, {"id": "i1", "caller": "c1", "module": "m0"}, {"id": "is", "caller": "cs", "module": "m0"}'
if [ "$scenario" = lost-caller ]; then
    instances='{"id":"i0","caller":"c0","module":"m0"},{"id":"is","caller":"cs","module":"m0"}'
fi
if [ "$scenario" = departed ]; then
    mod=$(printf '{"id": "m0", "paths": ["%s"], "departed_use": {"identities": [{"caller": "c0", "exe": {"path": "%s"}, "lifecycle": "exited"}, {"caller": "c1", "exe": {"path": "%s"}, "lifecycle": "exited"}], "folded_instances": [{"id": "i0", "caller": "c0"}, {"id": "i1", "caller": "c1"}]}}' "$provider" "$fixture" "$fixture")
    instances='{"id": "is", "caller": "cs", "module": "m0"}'
fi
if [ "$scenario" = unobserved ]; then
    obs='{"status": "unavailable", "reason": "bootstrap_unavailable", "key_operations": []}'
else
    obs=$(printf '{"status": "%s", "key_operations": [%s]}' "$status" "$rows")
fi
cat > "$out" <<EOF
{"callers": [$callers],
 "instances": [$instances],
 "modules": [$mod], "object_observations": $obs}
EOF
exit "${FAKE_OBS_EXIT:-0}"
"""

FAKE_DRIVER = """#!/bin/sh
# Fake driver: LEDGER per FAKE_DRIVER_MODE (ok | fail | noledger | orphan).
mode=${FAKE_DRIVER_MODE:-ok}
if [ "$mode" = fail ]; then
    echo "fake driver: verify failed rv=0x60" >&2
    exit 1
fi
if [ "$mode" = noledger ]; then
    echo "batch done, no ledger"
    exit 0
fi
FAKE_INIT=3
[ "$mode" = orphan ] && FAKE_INIT=1
echo "LEDGER init=1 slots=2 open=1 login=1 find_init=1 find=1 find_fini=1 verify_recover_init=${FAKE_INIT:-3} verify_recover=3 verify_signature_init=6 verify_signature=3 verify_signature_update=3 verify_signature_final=3 logout=1 close=1 fini=1"
exit 0
"""

FAKE_GATED = """#!/bin/sh
echo READY
exec sleep 300
"""


class NestVerifyScriptTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(
            prefix="p11scope-nest-verify-keysize-")
        self.directory = Path(self.temporary.name)
        self.fakes = self.directory / "fakes"
        self.fakes.mkdir()
        for name, content in (
                ("observer", FAKE_OBSERVER), ("driver", FAKE_DRIVER),
                ("gated", FAKE_GATED)):
            path = self.fakes / name
            path.write_text(content)
            path.chmod(0o755)
        self.provider = self.fakes / "provider.so"
        self.provider.write_bytes(b"fake provider")

    def tearDown(self):
        self.temporary.cleanup()

    def run_script(self, scenario="relayed", extra_env=None):
        outdir = self.directory / "out"
        env = dict(os.environ)
        env.update({
            "NESTVK_SELFTEST_NO_PRIV": "1",
            "NESTVK_SELFTEST_DRIVER_BIN": str(self.fakes / "driver"),
            "NESTVK_SELFTEST_GATED_BIN": str(self.fakes / "gated"),
            "NESTVK_SELFTEST_PROVIDER_BIN": str(self.provider),
            "NESTVK_SELFTEST_SCENARIO": scenario,
            "FAKE_DRIVER": str(self.fakes / "driver"),
            "FAKE_PROVIDER": str(self.provider),
            "FAKE_OBSERVE_S": "2",
            "SETTLE_S": "0",
            "DURATION": "12",
            "N_DRIVERS": "2",
            "N_VERIFY": "3",
            "DRIVER_SETTLE_MS": "0",
            "DRIVER_POST_MS": "0",
            "TMPDIR": str(self.directory),
        })
        env.update(extra_env or {})
        proc = subprocess.run(
            ["sh", str(SCRIPT), str(self.fakes / "observer"), str(outdir)],
            capture_output=True, text=True, timeout=300, env=env)
        rows = []
        results = outdir / "results.jsonl"
        if results.exists():
            rows = [json.loads(line) for line in
                    results.read_text().splitlines()]
        return proc, outdir, {row["cell"]: row for row in rows}

    def test_all_pass(self):
        proc, outdir, rows = self.run_script("relayed")
        self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
        self.assertEqual(set(rows), {"nest-keysize-shaped", "nest-keysize-relayed"})
        self.assertEqual((rows["nest-keysize-shaped"]["pass"],
                          rows["nest-keysize-shaped"]["qualification"]),
                         (True, "qualified"))
        self.assertEqual((rows["nest-keysize-relayed"]["pass"],
                          rows["nest-keysize-relayed"]["qualification"]),
                         (True, "qualified"))
        self.assertIn("completed=12 size completions=12",
                      rows["nest-keysize-relayed"]["detail"])
        for name in ("out.json", "observer.stderr", "drivers.log"):
            self.assertTrue((outdir / name).exists(), name)

    def test_matching_totals_do_not_replace_a_missing_caller(self):
        proc, _, rows = self.run_script("lost-caller")
        self.assertEqual(proc.returncode, 1, proc.stderr[-2000:])
        self.assertFalse(rows["nest-keysize-shaped"]["pass"])
        self.assertIn("1 fixture caller(s) for 2 driver launches",
                      rows["nest-keysize-shaped"]["detail"])
        self.assertTrue(rows["nest-keysize-relayed"]["pass"])

    def test_departed_callers_pass(self):
        # Exited drivers fold into modules[].departed_use and are
        # absent from callers[] and instances[] (the real doc shape):
        # the cell must still discover, retire and judge them.
        proc, _, rows = self.run_script("departed")
        self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
        self.assertEqual(rows["nest-keysize-shaped"]["detail"],
                         "spawned=2 D=2 retired, observations populated, "
                         "verify_recover completed=6, verify rows=2")
        self.assertTrue(rows["nest-keysize-relayed"]["pass"])

    def test_lost_relay_fails_relayed_only(self):
        # The RED twin of the relay: verify rows complete once but
        # unsized (the pre-relay fold) pass shaped and fail the
        # relayed pin, naming the unsized rows.
        proc, _, rows = self.run_script("unsized")
        self.assertEqual(proc.returncode, 1, proc.stderr[-2000:])
        self.assertTrue(rows["nest-keysize-shaped"]["pass"])
        self.assertFalse(rows["nest-keysize-relayed"]["pass"])
        self.assertIn("without an inferred RSA 2048 size",
                      rows["nest-keysize-relayed"]["detail"])

    def test_doubled_count_fails_relayed_only(self):
        # The RED twin of count-once: an inner counted as its own
        # call doubles the verify completions.
        proc, _, rows = self.run_script("doubled")
        self.assertEqual(proc.returncode, 1, proc.stderr[-2000:])
        self.assertTrue(rows["nest-keysize-shaped"]["pass"])
        self.assertFalse(rows["nest-keysize-relayed"]["pass"])
        self.assertIn("counted as its own call",
                      rows["nest-keysize-relayed"]["detail"])

    def test_wrong_counts_fails_shaped(self):
        proc, _, rows = self.run_script("wrong-counts")
        self.assertEqual(proc.returncode, 1, proc.stderr[-2000:])
        self.assertFalse(rows["nest-keysize-shaped"]["pass"])
        self.assertIn("LEDGER says 6",
                      rows["nest-keysize-shaped"]["detail"])

    def test_unobserved_fails_shaped(self):
        proc, _, rows = self.run_script("unobserved")
        self.assertEqual(proc.returncode, 1, proc.stderr[-2000:])
        self.assertFalse(rows["nest-keysize-shaped"]["pass"])
        self.assertIn("bootstrap_unavailable",
                      rows["nest-keysize-shaped"]["detail"])

    def test_corrupt_observer_doc_is_failed_rows(self):
        proc, _, rows = self.run_script("garbage-doc")
        self.assertEqual(proc.returncode, 1, proc.stderr[-2000:])
        self.assertFalse(rows["nest-keysize-shaped"]["pass"])
        self.assertFalse(rows["nest-keysize-relayed"]["pass"])
        self.assertIn("unparsable",
                      rows["nest-keysize-shaped"]["detail"])

    def test_driver_failure_fails_shaped(self):
        proc, _, rows = self.run_script(
            extra_env={"FAKE_DRIVER_MODE": "fail"})
        self.assertEqual(proc.returncode, 1)
        self.assertIn("driver failure", rows["nest-keysize-shaped"]["detail"])

    def test_missing_ledger_fails_shaped(self):
        proc, _, rows = self.run_script(
            extra_env={"FAKE_DRIVER_MODE": "noledger"})
        self.assertEqual(proc.returncode, 1)
        self.assertIn("driver failure", rows["nest-keysize-shaped"]["detail"])

    def test_orphan_recover_ledger_fails_shaped(self):
        # One Init for three recovers: two are orphan terminals, which
        # the product (correctly) does not count as operations.
        proc, _, rows = self.run_script(
            extra_env={"FAKE_DRIVER_MODE": "orphan"})
        self.assertEqual(proc.returncode, 1)
        self.assertIn("driver failure", rows["nest-keysize-shaped"]["detail"])

    def test_observer_exit_fails_shaped_only(self):
        proc, _, rows = self.run_script(
            "relayed", extra_env={"FAKE_OBS_EXIT": "3"})
        self.assertEqual(proc.returncode, 1)
        self.assertIn("observer exit 3", rows["nest-keysize-shaped"]["detail"])
        self.assertEqual(rows["nest-keysize-relayed"]["qualification"],
                         "qualified")

    def test_self_test_passes(self):
        proc = subprocess.run(
            ["sh", str(SCRIPT), "--self-test"],
            capture_output=True, text=True, timeout=60,
            env={**os.environ, "TMPDIR": str(self.directory)})
        self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
        self.assertIn("self-test: OK", proc.stdout)

    def test_hung_observer_records_timeout(self):
        proc, _, rows = self.run_script(
            "relayed", extra_env={"FAKE_OBSERVE_S": "15",
                                  "OBSERVER_TIMEOUT_S": "4"})
        self.assertEqual(proc.returncode, 1, proc.stderr[-2000:])
        self.assertEqual(set(rows), {"nest-keysize-shaped", "nest-keysize-relayed"})
        self.assertFalse(rows["nest-keysize-shaped"]["pass"])
        self.assertFalse(rows["nest-keysize-relayed"]["pass"])
        self.assertIn("observer exit 124",
                      rows["nest-keysize-shaped"]["detail"])

    def test_rerun_truncates_results(self):
        _, outdir, _ = self.run_script()
        first = (outdir / "results.jsonl").read_text().splitlines()
        self.assertGreater(len(first), 0)
        self.run_script()
        second = (outdir / "results.jsonl").read_text().splitlines()
        self.assertEqual(len(second), len(first))

    def test_usage_errors(self):
        proc = subprocess.run(["sh", str(SCRIPT)],
                              capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 2)
        outdir = self.directory / "outbad"
        env = dict(os.environ, NESTVK_SELFTEST_NO_PRIV="1", DURATION="0",
                   TMPDIR=str(self.directory))
        proc = subprocess.run(
            ["sh", str(SCRIPT), str(self.fakes / "observer"), str(outdir)],
            capture_output=True, text=True, timeout=60, env=env)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("positive integer", proc.stderr)

    def test_default_paths_exist(self):
        for rel in ("tests/fixtures/nest-verify/nest-verify-provider.c",
                    "tests/fixtures/nest-verify/nest-verify-driver.c",
                    "tests/fixtures/public-cli/gated.c",
                    "scripts/ci/nest_verify_keysize_checks.py"):
            self.assertTrue((ROOT / rel).exists(), rel)


class CheckHelperTests(unittest.TestCase):
    @staticmethod
    def _row(category="verify", completed=3, status="inferred", kind="rsa",
             size_class=2048, instance="i0"):
        return {"instance": instance, "category": category,
                "completed": completed,
                "inferred_size": {"status": status,
                                  "detail": {"kind": kind,
                                             "size_class": size_class},
                                  "completions": completed}}

    def test_sized_predicate_counts(self):
        self.assertTrue(checks.is_rsa2048_verify_row(self._row()))

    def test_each_wrong_field_is_refused(self):
        for label, row in [
            ("recover-category", self._row(category="verify_recover")),
            ("uncompleted", self._row(completed=0)),
            ("unknown", self._row(status="unknown")),
            ("conflicting", self._row(status="conflicting")),
            ("ec", self._row(kind="ec")),
            ("rsa3072", self._row(size_class=3072)),
            ("no-size", {"category": "verify", "completed": 1}),
            ("not-a-row", None),
        ]:
            with self.subTest(label=label):
                self.assertFalse(checks.is_rsa2048_verify_row(row))

    def test_expectations_ignores_seed_and_ambient(self):
        doc = {
            "callers": [
                {"id": "c0", "retired": True,
                 "image": {"exe": {"path": "/w/driver"}}},
                {"id": "cs", "retired": True,
                 "image": {"exe": {"path": "/w/gated"}}},
                {"id": "ca", "retired": True,
                 "image": {"exe": {"path": "/usr/bin/other"}}},
            ],
            "instances": [
                {"id": "i0", "caller": "c0", "module": "m0"},
                {"id": "is", "caller": "cs", "module": "m0"},
                {"id": "ia", "caller": "ca", "module": "m1"},
            ],
            "modules": [
                {"id": "m0", "paths": ["/w/nv-provider.so"]},
                {"id": "m1", "paths": ["/usr/lib/softhsm.so"]},
            ],
            "object_observations": {
                "status": "populated",
                "key_operations": [
                    self._row(instance="i0"),
                    self._row(instance="is"),
                    self._row(instance="ia"),
                ],
            },
        }
        exp = checks.expectations(doc, "/w/driver", "/w/nv-provider.so")
        self.assertEqual((exp["D"], exp["D_retired"]), (1, 1))
        self.assertEqual(len(exp["verify_rows"]), 1)
        self.assertEqual(len(exp["sized"]), 1)

    def _departed_doc(self, driver="/w/driver", exited_only=True):
        return {
            "callers": [],
            "instances": [],
            "modules": [{
                "id": "m0", "paths": ["/w/p.so"],
                "departed_use": {
                    "identities": [
                        {"caller": "c0", "exe": {"path": driver},
                         "lifecycle": "exited"},
                        {"caller": "c1", "exe": {"path": "/usr/bin/other"},
                         "lifecycle": "exited"},
                    ],
                    "folded_instances": [
                        {"id": "i0", "caller": "c0"},
                        {"id": "i1", "caller": "c1"},
                    ],
                },
            }],
            "object_observations": {
                "status": "populated",
                "key_operations": [
                    self._row(instance="i0"), self._row(instance="i1")],
            },
        }

    def test_expectations_reads_departed_callers(self):
        # Killing test for the dropped-fold class: a driver that
        # exited is only in modules[].departed_use.
        exp = checks.expectations(
            self._departed_doc(), "/w/driver", "/w/p.so")
        self.assertEqual((exp["D"], exp["D_retired"]), (1, 1))
        self.assertEqual(len(exp["verify_rows"]), 1)
        # Healthy twin: no fixture among the departed identities.
        exp = checks.expectations(
            self._departed_doc(driver="/w/else"), "/w/driver", "/w/p.so")
        self.assertEqual((exp["D"], exp["D_retired"]), (0, 0))
        self.assertEqual(exp["verify_rows"], [])
        # A departed identity at another module is not the subset's.
        doc = self._departed_doc()
        doc["modules"][0]["paths"] = ["/w/other.so"]
        exp = checks.expectations(doc, "/w/driver", "/w/p.so")
        self.assertEqual(exp["D"], 0)

    def test_expectations_counts_departed_once_beside_live(self):
        doc = self._departed_doc()
        doc["callers"] = [{"id": "c0", "retired": True,
                           "image": {"exe": {"path": "/w/driver"}}}]
        exp = checks.expectations(doc, "/w/driver", "/w/p.so")
        self.assertEqual((exp["D"], exp["D_retired"]), (1, 1))

    def test_expectations_rejects_bad_departed_use(self):
        for label, bad in [("dict", []), ("identities", {"identities": {}}),
                           ("folded", {"folded_instances": None})]:
            with self.subTest(label=label):
                doc = self._departed_doc()
                doc["modules"][0]["departed_use"] = bad
                with self.assertRaises(ValueError):
                    checks.expectations(doc, "/w/driver", "/w/p.so")

    def test_expectations_rejects_bad_docs(self):
        good = {
            "callers": [], "instances": [],
            "modules": [{"id": "m0", "paths": ["/w/p.so"]}],
            "object_observations": {"status": "populated",
                                    "key_operations": []},
        }
        for label, mutate in [
            ("not-a-dict", lambda doc: []),
            ("callers", lambda doc: doc.update(callers={})),
            ("instances", lambda doc: doc.update(instances=None)),
            ("modules", lambda doc: doc.pop("modules")),
            ("observations", lambda doc: doc.update(object_observations=[])),
            ("key-operations",
             lambda doc: doc["object_observations"].update(key_operations={})),
        ]:
            with self.subTest(label=label):
                doc = json.loads(json.dumps(good))
                mutated = mutate(doc)
                with self.assertRaises(ValueError):
                    checks.expectations(
                        mutated if mutated is not None else doc,
                        "/w/driver", "/w/p.so")

    def test_shaped_gates(self):
        base = {"D": 2, "D_retired": 2, "status": "populated",
                "reason": None, "verify_rows": [{}], "sized": [{}],
                "outer_completed": 6, "verify_completed": 12,
                "size_completions": 12, "sized_recover": []}
        self.assertTrue(checks.check_shaped(dict(base), 6, 2)[0])
        for label, key, value in [
            ("no-callers", "D", 0),
            ("unretired", "D_retired", 1),
            ("void", "status", "unavailable"),
            ("no-verify-rows", "verify_rows", []),
            ("undercount", "outer_completed", 5),
        ]:
            with self.subTest(label=label):
                exp = dict(base)
                exp[key] = value
                passed, _ = checks.check_shaped(exp, 6, 2)
                self.assertFalse(passed)

    def test_compiled_provider_keeps_the_nesting_call_at_o2(self):
        # The live cell builds this provider at -O2: if the compiler
        # folds an inner into its outer the inner entry probe never
        # fires, and a sibling jump (jmp instead of call) would run
        # the inner in the outer's frame. Pin the compiled shape (a
        # real call to each exported inner inside each outer), not
        # just the source.
        gcc = shutil.which("gcc")
        objdump = shutil.which("objdump")
        if gcc is None or objdump is None:
            raise unittest.SkipTest("gcc and objdump are required")
        src = ROOT / "tests/fixtures/nest-verify/nest-verify-provider.c"
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "provider.so"
            subprocess.run(
                [gcc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                 "-fPIC", "-shared", "-o", str(out), str(src)],
                check=True, capture_output=True, text=True)
            dis = subprocess.run(
                [objdump, "-d", str(out)],
                check=True, capture_output=True, text=True).stdout
        for outer, inner in (
                ("C_VerifyRecover", "C_Verify"),
                ("C_VerifySignature", "C_Verify"),
                ("C_VerifySignatureUpdate", "C_VerifyUpdate"),
                ("C_VerifySignatureFinal", "C_VerifyFinal")):
            with self.subTest(outer=outer):
                body = dis.split(f"<{outer}>:")[1].split("\n\n")[0]
                calls = [line for line in body.splitlines()
                         if f"<{inner}@plt>" in line]
                self.assertTrue(calls, f"{outer} must reach {inner} at -O2")
                self.assertTrue(
                    all("call" in line for line in calls),
                    f"{outer} must call {inner}, never jump: {calls}")
                self.assertIn(f"<{inner}@plt>:", dis)

    def test_relayed_gates(self):
        sized = self._row(completed=12)
        base = {"verify_rows": [sized], "sized": [sized],
                "verify_completed": 12, "size_completions": 12,
                "sized_recover": []}
        self.assertTrue(checks.check_relayed(dict(base), 12)[0])
        for label, key, value, fragment in [
            ("no-rows", "verify_rows", [], "no fixture verify rows"),
            ("doubled", "verify_completed", 24, "counted as its own call"),
            ("short", "verify_completed", 11, "LEDGER says 12"),
            ("unsized", "verify_rows", [self._row(status="unknown")],
             "without an inferred RSA 2048 size"),
            ("lost-relay", "size_completions", 11, "relay was lost"),
            ("sized-recover", "sized_recover",
             [self._row(category="verify_recover")],
             "sized verify_recover rows present"),
        ]:
            with self.subTest(label=label):
                exp = dict(base)
                exp[key] = value
                passed, detail = checks.check_relayed(exp, 12)
                self.assertFalse(passed)
                self.assertIn(fragment, detail)

    def test_expectations_counts_relay_totals(self):
        doc = {
            "callers": [{"id": "c0", "retired": True,
                         "image": {"exe": {"path": "/w/driver"}}}],
            "instances": [{"id": "i0", "caller": "c0", "module": "m0"}],
            "modules": [{"id": "m0", "paths": ["/w/p.so"]}],
            "object_observations": {
                "status": "populated",
                "key_operations": [
                    self._row(completed=4),
                    self._row(completed=2, status="unknown"),
                    {"instance": "i0", "category": "verify_recover",
                     "completed": 3,
                     "inferred_size": {"status": "inferred",
                                       "completions": 3}},
                    {"instance": "i0", "category": "verify",
                     "completed": 1},
                ],
            },
        }
        exp = checks.expectations(doc, "/w/driver", "/w/p.so")
        self.assertEqual(exp["verify_completed"], 7)
        self.assertEqual(exp["size_completions"], 6)
        self.assertEqual(exp["outer_completed"], 3)
        self.assertEqual(len(exp["sized_recover"]), 1)
        for bad in ("x", -1, None, True):
            with self.subTest(completions=bad):
                doc["object_observations"]["key_operations"][0][
                    "inferred_size"]["completions"] = bad
                with self.assertRaises(ValueError):
                    checks.expectations(doc, "/w/driver", "/w/p.so")

if __name__ == "__main__":
    unittest.main()
