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
# Fake observer: seal line, one pass line every 0.1 s until TERM, canned
# doc. FAKE_OBSERVE=hang ignores TERM; FAKE_OBSERVE=early ends by itself.
# NESTVK_SELFTEST_SCENARIO: relayed | departed | unsized | doubled |
# wrong-counts | unobserved | garbage-doc (each but garbage-doc writes a doc naming
# $FAKE_DRIVER as the fixture caller and $FAKE_PROVIDER as the subset
# provider, then exits $FAKE_OBS_EXIT).
out=""
prev=""
case " $* " in *" --duration "*) ;; *) echo "one pass only" >&2; exit 0 ;; esac
for arg in "$@"; do
    if [ "$prev" = "-o" ]; then out=$arg; fi
    prev=$arg
done
echo "p11scope: semantic lane ready; mechanisms and API results are recorded from now on (key operations: recorded only with --key-operations)" >&2
stop=0
trap 'stop=1' TERM
[ "${FAKE_OBSERVE:-}" = hang ] && trap '' TERM
pass=0
while [ "$stop" = 0 ]; do
    echo "p11scope: pass $pass: 1 scanned (0 maps-matched; 0 native, 1 scan-pinned)" >&2
    pass=$((pass + 1))
    if [ "${FAKE_OBSERVE:-}" = early ] && [ "$pass" -ge 3 ]; then break; fi
    sleep 0.1
done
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
    unseen)
        # The second driver ended before any scan: one row names it.
        callers="$(caller c0 true "$fixture"),$seed"
        rows="$(pair i0 3 "$sized")"
        gone=$(tail -n 1 "${FAKE_PIDS:?}")
        gaps=$(printf '{"subject": "caller exited before it could be identified", "pid": %s, "reason": "pid %s exited before demand admission; %s of its calls have no key details"}' "$gone" "$gone" "${FAKE_UNSEEN_CALLS:-35}")
        unattributed=${FAKE_UNSEEN_CALLS:-35}
        status=populated ;;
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
if [ "$scenario" = unseen ]; then
    obs=$(printf '{"status": "%s", "key_operations": [%s], "unattributed": [{"count": %s, "reason": "caller_unidentified"}]}' "$status" "$rows" "$unattributed")
elif [ "$scenario" = unobserved ]; then
    obs='{"status": "unavailable", "reason": "bootstrap_unavailable", "key_operations": []}'
else
    obs=$(printf '{"status": "%s", "key_operations": [%s]}' "$status" "$rows")
fi
cat > "$out" <<EOF
{"callers": [$callers],
 "gaps": [${gaps:-}],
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
echo "DRIVER pid=$$"
[ -z "${FAKE_PIDS:-}" ] || echo $$ >> "$FAKE_PIDS"
echo "LEDGER get_function_list=2 get_interface=1 init=1 slots=2 open=1 login=1 find_init=1 find=1 find_fini=1 verify_recover_init=${FAKE_INIT:-3} verify_recover=3 verify_signature_init=6 verify_signature=3 verify_signature_update=3 verify_signature_final=3 logout=1 close=1 fini=1"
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
            "SETTLE_S": "0",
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

    def test_a_lost_driver_is_accepted_only_when_asked_and_by_its_exact_calls(self):
        pids = str(self.directory / "pids")
        for extra, passes in (
                ({}, False),
                ({"NESTVK_UNSEEN_DRIVERS": "named"}, True),
                ({"NESTVK_UNSEEN_DRIVERS": "named",
                  "FAKE_UNSEEN_CALLS": "70"}, False)):
            with self.subTest(extra=extra):
                proc, _, rows = self.run_script(
                    "unseen", {"FAKE_PIDS": pids, **extra})
                self.assertEqual(rows["nest-keysize-shaped"]["pass"], passes,
                                 rows["nest-keysize-shaped"]["detail"])
                self.assertEqual(proc.returncode, 0 if passes else 1,
                                 proc.stderr[-2000:])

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
            "relayed", extra_env={"FAKE_OBSERVE": "hang",
                                  "OBSERVER_TIMEOUT_S": "4"})
        self.assertEqual(proc.returncode, 1, proc.stderr[-2000:])
        self.assertEqual(set(rows), {"nest-keysize-shaped", "nest-keysize-relayed"})
        self.assertFalse(rows["nest-keysize-shaped"]["pass"])
        self.assertFalse(rows["nest-keysize-relayed"]["pass"])
        self.assertIn("observer exit 124",
                      rows["nest-keysize-shaped"]["detail"])

    def test_stops_only_after_a_pass_begun_after_the_last_driver(self):
        _, outdir, rows = self.run_script("relayed")
        self.assertTrue(rows["nest-keysize-shaped"]["pass"])
        stderr = (outdir / "observer.stderr").read_text()
        self.assertGreaterEqual(stderr.count(" scanned ("), 2)

    def test_observer_that_ends_early_is_reported_not_waited_for(self):
        proc, _, _ = self.run_script(
            "relayed", extra_env={"FAKE_OBSERVE": "early", "SETTLE_S": "1"})
        self.assertIn("observer ended before a later scan pass", proc.stderr)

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
        env = dict(os.environ, NESTVK_SELFTEST_NO_PRIV="1", PASS_TIMEOUT_S="0",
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


class AttributionTests(unittest.TestCase):
    """check_attributed: the shaped row must see unattributed use.

    Each case starts from one fully attributed two-driver doc (both
    departed, each completing its own LEDGER share) and adds exactly
    one typed record of unattributed use; the judge must fail it. The
    recorded twin-A runs passed both rows while publishing these
    records (demand loss rows, key-unknown operations), so every case
    here is a former false green.
    """

    DRIVER, PROVIDER = "/w/driver", "/w/p.so"

    @staticmethod
    def _rows(instance, recover=3, verify=6):
        return [
            {"instance": instance, "category": "verify_recover",
             "completed": recover,
             "inferred_size": {"status": "unknown", "detail": None,
                               "completions": 0}},
            {"instance": instance, "category": "verify", "completed": verify,
             "inferred_size": {"status": "inferred",
                               "detail": {"kind": "rsa", "size_class": 2048},
                               "completions": verify}},
        ]

    def _doc(self):
        return {
            "callers": [],
            "instances": [],
            "gaps": [],
            "modules": [{
                "id": "m0", "paths": [self.PROVIDER],
                "departed_use": {
                    "identities": [
                        {"caller": "c0", "pid": 100,
                         "exe": {"path": self.DRIVER}, "lifecycle": "exited"},
                        {"caller": "c1", "pid": 101,
                         "exe": {"path": self.DRIVER}, "lifecycle": "exited"},
                    ],
                    "folded_instances": [
                        {"id": "i0", "caller": "c0"},
                        {"id": "i1", "caller": "c1"},
                    ],
                },
            }],
            "object_observations": {
                "status": "partial", "reason": "proof_refused_fallback",
                "key_operations": self._rows("i0") + self._rows("i1"),
                "unattributed": [], "unknown_key_operations": [],
            },
        }

    def _judge(self, doc):
        exp = checks.expectations(doc, self.DRIVER, self.PROVIDER)
        shaped = checks.check_shaped(exp, 6, 2)
        self.assertTrue(shaped[0], shaped[1])
        return checks.check_attributed(exp, 6, 12, 2)

    def test_fully_attributed_passes(self):
        passed, detail = self._judge(self._doc())
        self.assertTrue(passed, detail)
        self.assertEqual(detail, "attributed: per-driver exact, witness-only images 0")

    def test_each_demand_loss_subject_fails(self):
        for subject in sorted(checks.DEMAND_LOSS_SUBJECTS):
            with self.subTest(subject=subject):
                doc = self._doc()
                doc["gaps"].append({"subject": subject, "pid": 100,
                                    "reason": "pid 100: 1 calls"})
                passed, detail = self._judge(doc)
                self.assertFalse(passed)
                self.assertIn("1 demand-admission loss row(s)", detail)
                self.assertIn(subject, detail)
        # The subjects the product files for demand loss (pinned
        # verbatim; a renamed product subject must fail this pin).
        self.assertEqual(checks.DEMAND_LOSS_SUBJECTS, {
            "caller exited before it could be identified",
            "caller image moved before demand admission",
            "demand maps attribution failed",
            "calls expired before demand admission",
            "calls not attributed to a process",
        })

    def test_other_gap_subjects_do_not_fail(self):
        doc = self._doc()
        doc["gaps"] += [
            {"subject": "demand fallback to pass", "pid": None,
             "reason": "1 sources handed to the pass path"},
            {"subject": "caller admission failed", "pid": 7,
             "reason": "cannot pin caller pid 7"},
        ]
        self.assertTrue(self._judge(doc)[0])

    def test_unattributed_calls_fail(self):
        doc = self._doc()
        doc["object_observations"]["unattributed"] = [
            {"count": 60, "reason": "proof_refused_fallback"}]
        passed, detail = self._judge(doc)
        self.assertFalse(passed)
        self.assertEqual(detail, "60 unattributed key operation call(s)")

    def test_key_unknown_operations_fail(self):
        doc = self._doc()
        doc["object_observations"]["unknown_key_operations"] = [
            {"category": "verify", "completed": 12, "reason": "unbound"}]
        passed, detail = self._judge(doc)
        self.assertFalse(passed)
        self.assertIn("12 key operation(s) completed with no key", detail)

    def test_per_driver_shares_must_be_exact(self):
        # Totals match (6 recover, 12 verify) but one driver holds
        # another's completions: per-driver accounting must refuse.
        doc = self._doc()
        doc["object_observations"]["key_operations"] = (
            self._rows("i0", recover=2, verify=6)
            + self._rows("i1", recover=4, verify=6))
        passed, detail = self._judge(doc)
        self.assertFalse(passed)
        self.assertEqual(
            detail, "caller c0: verify_recover 2/3, verify 6 (drivers: [6])")
        doc["object_observations"]["key_operations"] = (
            self._rows("i0", recover=3, verify=4)
            + self._rows("i1", recover=3, verify=8))
        passed, detail = self._judge(doc)
        self.assertFalse(passed)
        self.assertEqual(
            detail, "caller c0: verify_recover 3/3, verify 4 (drivers: [4, 8])")

    def test_uneven_ledgers_refuse(self):
        exp = checks.expectations(self._doc(), self.DRIVER, self.PROVIDER)
        passed, detail = checks.check_attributed(exp, 7, 12, 2)
        self.assertFalse(passed)
        self.assertIn("do not split evenly", detail)

    def _unbound(self, doc, pid, reasons):
        doc["modules"][0]["unbound_use"] = {
            "entries": 48, "reasons": reasons, "rows": 1,
            "pids": [{"first_call_ns": 1, "pid_host": pid}]}
        return doc

    def test_witness_only_image_of_an_attributed_driver_is_allowed(self):
        for reason in sorted(checks.WITNESS_ONLY_REASONS):
            with self.subTest(reason=reason):
                doc = self._unbound(self._doc(), 101, {reason: 1})
                passed, detail = self._judge(doc)
                self.assertTrue(passed, detail)
                self.assertEqual(
                    detail, "attributed: per-driver exact, witness-only images 1")

    def test_witness_image_without_attribution_fails(self):
        for label, pid, reasons in [
            ("unknown-pid", 999, {"no_live_caller": 1}),
            ("other-reason", 101, {"exec_record_lost": 1}),
        ]:
            with self.subTest(label=label):
                doc = self._unbound(self._doc(), pid, reasons)
                passed, detail = self._judge(doc)
                self.assertFalse(passed)
                self.assertIn("used the provider unattributed", detail)
        # A driver with no rows of its own is not attributed: its
        # witness image fails even with a DR-05 reason.
        doc = self._unbound(self._doc(), 101, {"caller_exited": 1})
        doc["object_observations"]["key_operations"] = (
            self._rows("i0", recover=6, verify=12))
        exp = checks.expectations(doc, self.DRIVER, self.PROVIDER)
        self.assertFalse(checks.check_attributed(exp, 6, 12, 2)[0])

    def test_bad_attribution_fields_refuse(self):
        for label, mutate in [
            ("gaps", lambda doc: doc.update(gaps={})),
            ("unattributed", lambda doc: doc["object_observations"].update(
                unattributed=[{"count": "x"}])),
            ("unknown", lambda doc: doc["object_observations"].update(
                unknown_key_operations=[{"completed": -1}])),
            ("unbound", lambda doc: doc["modules"][0].update(unbound_use=[])),
        ]:
            with self.subTest(label=label):
                doc = self._doc()
                mutate(doc)
                with self.assertRaises(ValueError):
                    checks.expectations(doc, self.DRIVER, self.PROVIDER)

    def test_judge_main_fails_shaped_on_unattributed_use(self):
        # End to end through main(): a doc whose totals all match but
        # which discloses a demand loss row fails the shaped row and
        # leaves the relayed row passing.
        doc = self._doc()
        doc["gaps"].append({"subject": "caller exited before it could be identified",
                            "pid": 100, "reason": "pid 100 exited; 1 of its calls have no key details"})
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out.json"
            out.write_text(json.dumps(doc), encoding="utf-8")
            printed = subprocess.run(
                [sys.executable, "-I", str(ROOT / "scripts/ci/nest_verify_keysize_checks.py"),
                 "--judge", str(out), self.DRIVER, self.PROVIDER, "2", "0", "0", "6", "12"],
                check=True, capture_output=True, text=True).stdout.splitlines()
        self.assertEqual(printed[0], "0")
        self.assertIn("1 demand-admission loss row(s)", printed[1])
        self.assertEqual(printed[2], "1")

    def _judge_with_unseen_driver(self, change=lambda doc: None,
                                  launched="100:35,101:35,102:35"):
        # Three drivers; the third one ended before any scan read it. The
        # shape of the records is the one of a recorded run.
        doc = self._doc()
        doc["gaps"].append({
            "subject": "caller exited before it could be identified",
            "caller": None, "module": "m0", "pid": 102,
            "reason": "pid 102 exited before demand admission; "
                      "35 of its calls have no key details"})
        doc["object_observations"]["unattributed"] = [
            {"count": 35, "reason": "caller_unidentified"}]
        self._unbound(doc, 102, {"no_live_caller": 1})
        change(doc)
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out.json"
            out.write_text(json.dumps(doc), encoding="utf-8")
            printed = subprocess.run(
                [sys.executable, "-I", str(ROOT / "scripts/ci/nest_verify_keysize_checks.py"),
                 "--judge", str(out), self.DRIVER, self.PROVIDER, "3", "0", "0", "9", "18",
                 launched],
                check=True, capture_output=True, text=True).stdout.splitlines()
        return printed

    def test_a_driver_that_ended_unseen_is_accepted_by_its_name_only(self):
        printed = self._judge_with_unseen_driver()
        self.assertEqual((printed[0], printed[2]), ("1", "1"), printed)
        self.assertIn("1 driver(s) ended before their scan, by name", printed[1])

        def gap(**change):
            return lambda doc: doc["gaps"][0].update(change)
        refused = {
            "no row": lambda doc: doc["gaps"].clear(),
            "another subject": gap(subject="calls expired before demand admission"),
            "another pid": gap(pid=103),
            "another reason": gap(reason="pid 102 exited; 35 of its calls have no key details"),
            "too few calls": gap(
                reason="pid 102 exited before demand admission; 34 of its calls have no key details"),
            "too many calls": gap(
                reason="pid 102 exited before demand admission; 36 of its calls have no key details"),
            "two rows": lambda doc: doc["gaps"].append(dict(doc["gaps"][0])),
            "a second loss": lambda doc: doc["gaps"].append({
                "subject": "calls not attributed to a process", "pid": None,
                "reason": "1 calls"}),
            "more unattributed calls": lambda doc: doc["object_observations"].update(
                unattributed=[{"count": 36, "reason": "caller_unidentified"}]),
            "an attributed driver lost calls": lambda doc: doc["object_observations"].update(
                key_operations=self._rows("i0", recover=2) + self._rows("i1")),
        }
        for label, change in refused.items():
            with self.subTest(label=label):
                self.assertEqual(self._judge_with_unseen_driver(change)[0], "0")
        for launched in ("", "100:35,101:35,103:35", "102:35"):
            with self.subTest(launched=launched):
                self.assertEqual(
                    self._judge_with_unseen_driver(launched=launched)[0], "0")

    def test_not_every_driver_may_end_unseen(self):
        exp = {"fixture_pids": {}, "unattributed": 32, "witness_unattributed": [],
               "demand_loss": [(
                   "caller exited before it could be identified", 5,
                   "pid 5 exited before demand admission; 32 of its calls have no key details")]}
        self.assertEqual(checks.excuse_unseen_drivers(exp, {5: 32}), 0)

if __name__ == "__main__":
    unittest.main()
