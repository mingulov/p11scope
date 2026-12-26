#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""M13 system--manifest soak oracle twins: healthy and failing evidence.

The M13 vehicle (scripts/system-manifest-soak.sh) runs one long
`inventory --system --manifest` capture over owned SoftHSM workloads
and the oracle (scripts/system-manifest-soak-oracle.py) judges the
evidence directory into a verdict. Six fail-closed gates:

- finite_stop: the observer exited 0 on its own with a report whose
  observation window closed.
- workload_ledger: every workload finished (DONE status=ok) and its
  post-gate LEDGER call totals equal the report's per-caller edge
  entries on the owned provider copy exactly; no foreign caller holds
  edges on that copy.
- loss_accounting: no silent loss — the semantic stop line conserves
  (collected == joined + shed) with its separate lost term for
  kernel ring loss, every nonzero shed/refused/unrouted/lost
  count has a named gap, every gap is named (subject + reason), and
  gaps_suppressed == 0.
- resource_accounting: the 1 Hz RSS/FD trace spans the window, RSS
  stays within 256 MiB, and neither RSS nor FDs grow steadily.
- journal_disclosure: key operations stay honestly unavailable with
  the journal_unavailable reason (0.6.0 scope).
- clean_exit: observer, sampler and every workload exited 0.

Healthy and failing twins run unignored with small owned inputs only:
no observer, no SoftHSM, no privilege. Each red leg flips exactly one
gate so a passing suite proves every gate measures.
"""

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ORACLE_PATH = ROOT / "scripts" / "system-manifest-soak-oracle.py"

GO = 1_000_000_000
PIDS = (5001, 5002)
CALLS_MAIN = 500
CALLS_TEARDOWN = 13
CALLS_SETUP = 11


def _load(name, path):
    try:
        spec = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    except OSError:
        return None


ORACLE = _load("system_manifest_soak_oracle", ORACLE_PATH)


def require_oracle(test):
    """Fail naming the missing oracle (RED) or return the module."""
    if ORACLE is None:
        test.fail(f"soak oracle missing: {ORACLE_PATH} (implementation not present)")
    return ORACLE


def _workload_log(pid, cell, module, main=CALLS_MAIN,
                  teardown=CALLS_TEARDOWN, setup=CALLS_SETUP, status="ok"):
    lines = [f"READY cell={cell} pid={pid} start=111 gen=0 exe=/work/workload"]
    base = (f"cell={cell} pid={pid} start=111 gen=0 exe=/work/workload "
            f"module={module}")
    rows = [("C_Initialize", "-", setup, "setup", GO - 30_000_000_000, GO - 29_000_000_000),
            ("C_Sign", "0x1081", main, "main", GO + 1_000_000_000, GO + 100_000_000_000),
            ("C_CloseSession", "-", teardown, "teardown",
             GO + 101_000_000_000, GO + 102_000_000_000)]
    for fn, mech, count, phase, t0, t1 in rows:
        lines.append(f"LEDGER {base} fn={fn} mech={mech} n={count} bad=0 "
                     f"phase={phase} t0={t0} t1={t1}")
    lines.append(f"DONE cell={cell} pid={pid} start=111 gen=0 exe=/work/workload "
                 f"status={status}")
    return "\n".join(lines) + "\n"


def _resources(rows):
    out = ["# ms rss_kb hwm_kb fds"]
    out.extend(f"{ms} {rss} {hwm} {fds}" for ms, rss, hwm, fds in rows)
    return "\n".join(out) + "\n"


def _resources6(rows):
    out = ["# ms rss_kb hwm_kb fds pidfds bpf_fds"]
    out.extend(f"{ms} {rss} {hwm} {fds} {pidfds} {bpf}"
               for ms, rss, hwm, fds, pidfds, bpf in rows)
    return "\n".join(out) + "\n"


def make_green(root, *, horizon=1800, callers=PIDS, mode="live",
               shed=0, refused=0, unrouted=0, lost=0, not_accepted=0,
               no_key_operation=None, gaps=()):
    """Write a fully green fixture evidence directory; legs mutate copies."""
    root = Path(root)
    root.mkdir(parents=True, exist_ok=False)
    module = str(root / "provider" / "libsofthsm2-owned.so")
    end = GO + horizon * 1_000_000_000 + 60_000_000_000
    workloads = []
    caller_rows = []
    edge_rows = []
    for index, pid in enumerate(callers):
        cell = f"W{index}"
        (root / f"workload-{index}.log").write_text(
            _workload_log(pid, cell, module), encoding="utf-8")
        workloads.append({"pid": pid, "starttime": 111,
                          "log": f"workload-{index}.log", "exit": 0})
        caller_rows.append({"id": f"c{index}", "pid": pid})
        edge_rows.append({
            "caller": f"c{index}", "module": "m0",
            "entries": {
                "count": CALLS_MAIN + CALLS_TEARDOWN,
                "coverage": {"state": "counted", "since_ns": GO,
                             "until_ns": end, "first_ns": None,
                             "lossy": False, "reason": None, "detail": None},
            },
        })
    joined = len(callers) * 40
    collected = joined + shed + not_accepted
    (root / "observer.stderr").write_text(
        f"p11scope: pass 0: attached\n"
        f"p11scope: semantic calls: collected {collected}, joined {joined}, "
        f"shed {shed}, lost {lost}, bindings {len(callers)}, refused {refused}, "
        f"hook misses 0, eras 0, instances 0, calls not accepted {not_accepted}"
        + ("" if no_key_operation is None
           else f", of them no key operation {no_key_operation}") + "\n",
        encoding="utf-8")
    step_ms = (horizon + 60) * 1000 // 120
    (root / "resources.tsv").write_text(
        _resources([(n * step_ms, 52_000 + (n % 7), 54_000, 40)
                    for n in range(121)]),
        encoding="utf-8")
    report = {
        "scope": "system",
        "observation": {
            "started_ns": GO - 5_000_000_000, "ended_ns": end,
            "passes": 12,
            "semantic_capture": {
                "status": "active", "admitted_endpoints": 30,
                "refused_endpoints": 0, "continuity_cuts": 0,
                "unrouted_returns": unrouted, "stop_quiescence": "quiesced",
                "final_drain": True,
            },
        },
        "budgets": {
            "callers": {"limit": 4096, "occupied": len(callers), "refused": 0},
            "modules": {"limit": 4096, "occupied": 1, "refused": 0},
            "edges": {"limit": 32768, "occupied": len(callers), "refused": 0},
            "endpoints": {"limit": 4096, "occupied": 30, "refused": 0},
            "counters": {"cap": 1 << 62, "observed_edges": len(callers),
                         "saturated_edges": 0},
        },
        "callers": caller_rows,
        "modules": [{"id": "m0", "paths": [module]}],
        "edges": edge_rows,
        "semantic_edges": [],
        "object_observations": {"status": "unavailable",
                                "reason": "journal_unavailable"},
        "gaps": [{"subject": subject, "reason": reason} for subject, reason in gaps],
        "gaps_suppressed": 0,
    }
    (root / "report.json").write_text(json.dumps(report), encoding="utf-8")
    if mode == "live":
        installed = {"path": str(root / "p11scope"), "sha256_pre": "a" * 64,
                     "sha256_post": "a" * 64, "size": 64}
        stub = None
    else:
        installed = None
        stub = {"path": str(root / "stub.py"), "sha256": "c" * 64}
    run = {
        "schema": "p11scope/manifest-soak-run/v1",
        "cell_id": "soak-manifest.1800s", "mode": mode,
        "horizon_s": horizon, "require_duration_s": horizon,
        "observer_duration_s": horizon + 60, "callers": len(callers),
        "provider_copy": module, "workloads": workloads,
        "observer": {"exit": 0, "signal": None, "timed_out": False},
        "sampler": {"exit": 0, "signal": None},
        "timing": {"t_go_mono_ns": GO, "start_mono_ns": GO, "end_mono_ns": end},
        "installed": installed, "stub": stub,
        "artifacts": {"run": "run.json", "report": "report.json",
                      "resources": "resources.tsv", "stderr": "observer.stderr"},
    }
    (root / "run.json").write_text(json.dumps(run), encoding="utf-8")
    return root


def mutate_copy(base, name, mutate):
    target = base.parent / name
    if target.exists():
        shutil.rmtree(target)
    shutil.copytree(base, target)
    mutate(target)
    return target


def rewrite_json(path, transform):
    path = Path(path)
    value = json.loads(path.read_text(encoding="utf-8"))
    transform(value)
    path.write_text(json.dumps(value), encoding="utf-8")


class SoakOracleTest(unittest.TestCase):
    def setUp(self):
        self.oracle = require_oracle(self)
        self.tmp = tempfile.TemporaryDirectory(prefix="manifest-soak-twins-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.green = make_green(self.base / "green")

    def evaluate(self, directory):
        return self.oracle.evaluate(directory)

    def assert_gate(self, verdict, name, expected):
        self.assertEqual(verdict["gates"][name]["pass"], expected,
                         f"gate {name}: {verdict['gates'][name]['detail']}")

    def assert_red_only(self, verdict, name):
        self.assertEqual(verdict["verdict"], "FAIL")
        for gate in self.oracle.GATES:
            self.assert_gate(verdict, gate, gate != name)

    def test_green_control_passes_and_qualifies(self):
        verdict = self.evaluate(self.green)
        self.assertEqual(verdict["verdict"], "PASS", json.dumps(verdict["gates"]))
        self.assertTrue(verdict["qualifying"])
        for gate in self.oracle.GATES:
            self.assert_gate(verdict, gate, True)

    def test_green_short_horizon_passes(self):
        short = make_green(self.base / "short", horizon=300)
        verdict = self.evaluate(short)
        self.assertEqual(verdict["verdict"], "PASS", json.dumps(verdict["gates"]))

    def test_green_named_shed_is_accounted(self):
        counted = make_green(
            self.base / "shed", shed=100, gaps=[
                ("semantic calls unrouted",
                 "60 calls shed without a route (no_file=60) with 1 bindings"),
                ("semantic calls unrouted from other callers",
                 "40 calls shed without a route (no_file=40) from callers other "
                 "than the 1 bound callers")])
        verdict = self.evaluate(counted)
        self.assertEqual(verdict["verdict"], "PASS", json.dumps(verdict["gates"]))

    def test_green_named_events_loss_passes(self):
        disclosed = make_green(
            self.base / "events-lost", lost=100,
            gaps=[("native capture events lost", "kernel reserve failures")])
        verdict = self.evaluate(disclosed)
        self.assertEqual(verdict["verdict"], "PASS", json.dumps(verdict["gates"]))
        self.assertIn("lost=100", verdict["gates"]["loss_accounting"]["detail"])

    def test_red_events_loss_gap_does_not_name_unrouted(self):
        disclosed = make_green(
            self.base / "events-lost-unrouted", unrouted=7,
            gaps=[("native capture events lost", "kernel reserve failures")])
        verdict = self.evaluate(disclosed)
        self.assert_red_only(verdict, "loss_accounting")
        self.assertIn("unrouted_returns=7",
                      verdict["gates"]["loss_accounting"]["detail"])

    def test_red_events_loss_unknown_gap_fails_loss_accounting(self):
        unknown = make_green(
            self.base / "events-loss-unknown",
            gaps=[("native capture events loss unknown",
                   "counter could not be read")])
        verdict = self.evaluate(unknown)
        self.assert_red_only(verdict, "loss_accounting")
        self.assertIn("counts cannot be checked",
                      verdict["gates"]["loss_accounting"]["detail"])

    def test_red_loss_silent_events_loss(self):
        silent = make_green(self.base / "silent-events-lost", lost=40)
        verdict = self.evaluate(silent)
        self.assert_red_only(verdict, "loss_accounting")
        self.assertIn("events_lost=40", verdict["gates"]["loss_accounting"]["detail"])

    def test_green_dry_run_passes_but_never_qualifies(self):
        dry = make_green(self.base / "dry", horizon=8, mode="dry-run")
        verdict = self.evaluate(dry)
        self.assertEqual(verdict["verdict"], "PASS", json.dumps(verdict["gates"]))
        self.assertFalse(verdict["qualifying"])

    def test_stub_emits_entry_coverage_for_ledger_join(self):
        dry = make_green(self.base / "stub", horizon=8, mode="dry-run")
        manifest = dry / "manifest.json"
        manifest.write_text("{}", encoding="utf-8")
        result = subprocess.run(
            [sys.executable, "-I", str(ROOT / "scripts" / "fixtures" /
                                       "system-manifest-soak-stub.py"),
             "inventory", "--system", "--manifest", str(manifest),
             "--duration", "1", "--attach-delay", "0", "--json",
             "-o", str(dry / "report.json"),
             "--loopback-log", str(dry / "workload-0.log"),
             "--loopback-log", str(dry / "workload-1.log")],
            capture_output=True, text=True, timeout=10, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads((dry / "report.json").read_text(encoding="utf-8"))
        for edge in report["edges"]:
            self.assertNotIn("coverage", edge)
            self.assertEqual(edge["entries"]["coverage"]["state"], "counted")
        passed, detail = self.oracle.gate_workload_ledger(self.oracle.Evidence(dry))
        self.assertTrue(passed, detail)

    def test_vehicle_diagnostics_are_opt_in_in_both_observer_branches(self):
        vehicle = ROOT / "scripts" / "system-manifest-soak.sh"
        parsed = subprocess.run(["sh", str(vehicle), "--diagnostics", "--help"],
                                capture_output=True, text=True, check=False, timeout=10)
        self.assertEqual(parsed.returncode, 0, parsed.stderr)
        text = vehicle.read_text(encoding="utf-8")
        start = text.index('if [ "$MODE" = live ]; then\n    set -- "$INSTALLED_COPY" inventory')
        end = text.index('T_SPAWN=$(mono_ns)', start)
        command = text[start:end] + '\nprintf \'%s\\n\' "$OBS_ARGV_JSON"\n'
        work = self.base / "observer-argv"
        for mode in ("live", "dry-run"):
            for requested in (False, True):
                with self.subTest(mode=mode, requested=requested):
                    env = dict(os.environ, MODE=mode, WORK=str(work),
                               INSTALLED_COPY="/installed/p11scope", STUB_COPY="/stub.py",
                               OBSERVER_DURATION="30", CALLERS="2",
                               DIAGNOSTICS="1" if requested else "0")
                    result = subprocess.run(["sh", "-c", command], env=env,
                                            capture_output=True, text=True, check=False, timeout=10)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    argv = json.loads(result.stdout)
                    self.assertEqual(argv.count("--diagnostics"), int(requested))
                    if requested:
                        self.assertEqual(argv[argv.index("--diagnostics") + 1],
                                         str(work / "count-diagnostics.jsonl"))
                    self.assertEqual(argv[argv.index("--duration") + 1], "30")
                    self.assertEqual(argv[argv.index("-o") + 1], str(work / "report.json"))

    def test_stub_accepts_opt_in_diagnostics_without_native_evidence(self):
        dry = make_green(self.base / "stub-diagnostics", horizon=8, mode="dry-run")
        manifest = dry / "manifest.json"
        manifest.write_text("{}", encoding="utf-8")
        result = subprocess.run(
            [sys.executable, "-I", str(ROOT / "scripts" / "fixtures" /
                                       "system-manifest-soak-stub.py"),
             "inventory", "--system", "--manifest", str(manifest),
             "--duration", "1", "--attach-delay", "0", "--json",
             "-o", str(dry / "report.json"),
             "--diagnostics", str(dry / "count-diagnostics.jsonl"),
             "--loopback-log", str(dry / "workload-0.log"),
             "--loopback-log", str(dry / "workload-1.log")],
            capture_output=True, text=True, timeout=10, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads((dry / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(report["soak_stub"]["mode"], "dry-run-loopback")
        self.assertEqual(report["semantic_edges"], [])
        passed, detail = self.oracle.gate_workload_ledger(self.oracle.Evidence(dry))
        self.assertTrue(passed, detail)

    def test_vehicle_supports_fedora_softhsm_layout(self):
        vehicle = ROOT / "scripts" / "system-manifest-soak.sh"
        text = vehicle.read_text(encoding="utf-8")
        self.assertIn("/usr/lib64/pkcs11/libsofthsm2.so", text,
                      "the soak vehicle must try the Fedora SoftHSM layout")

    def test_vehicle_sampler_emits_fd_breakdown_columns(self):
        vehicle = ROOT / "scripts" / "system-manifest-soak.sh"
        text = vehicle.read_text(encoding="utf-8")
        self.assertIn("# ms rss_kb hwm_kb fds pidfds bpf_fds", text,
                      "the soak sampler must record the pidfd/BPF breakdown")
        self.assertIn("anon_inode:[pidfd]", text)
        self.assertIn("anon_inode:bpf[-_]", text,
                      "BPF links read anon_inode:bpf_link (underscore) while "
                      "maps/progs use a hyphen; the pattern must match both")

    def test_red_stop_rc(self):
        target = mutate_copy(self.green, "leg-stop-rc", lambda target: rewrite_json(
            target / "run.json", lambda run: run["observer"].update({"exit": 1})))
        self.assert_red_only(self.evaluate(target), "finite_stop")

    def test_red_stop_timeout(self):
        target = mutate_copy(self.green, "leg-stop-timeout", lambda target: rewrite_json(
            target / "run.json", lambda run: run["observer"].update({"timed_out": True})))
        self.assert_red_only(self.evaluate(target), "finite_stop")

    def test_red_stop_short_window(self):
        def shrink(target):
            rewrite_json(target / "run.json", lambda run: run["timing"].update(
                {"end_mono_ns": run["timing"]["start_mono_ns"] + 1_799_000_000_000}))
        self.assert_red_only(self.evaluate(mutate_copy(self.green, "leg-short", shrink)),
                             "finite_stop")

    def test_red_ledger_mismatch(self):
        def inflate(target):
            rewrite_json(target / "report.json",
                         lambda report: report["edges"][0]["entries"].update({"count": 1}))
        self.assert_red_only(self.evaluate(mutate_copy(self.green, "leg-mismatch", inflate)),
                             "workload_ledger")

    def test_green_entry_coverage_ignores_unrelated_edge_copy(self):
        rewrite_json(self.green / "report.json", lambda report: report["edges"][0].update(
            {"coverage": {"state": "unknown", "lossy": True}}))
        self.assert_gate(self.evaluate(self.green), "workload_ledger", True)

    def test_red_ledger_entry_coverage_cannot_be_masked_by_edge_copy(self):
        for state in ("unknown", "refused", "witnessed", "watched_no_use"):
            with self.subTest(state=state):
                def change_coverage(target):
                    def change(report):
                        for edge in report["edges"]:
                            edge["coverage"] = {"state": "counted", "lossy": False}
                        report["edges"][0]["entries"]["coverage"].update(
                            {"state": state, "lossy": None, "reason": "loss"})
                    rewrite_json(target / "report.json", change)
                target = mutate_copy(self.green, f"leg-coverage-{state}", change_coverage)
                verdict = self.evaluate(target)
                self.assert_red_only(verdict, "workload_ledger")
                self.assertIn(state, verdict["gates"]["workload_ledger"]["detail"])

    def test_red_ledger_lossy_entry_coverage(self):
        def mark_lossy(report):
            for edge in report["edges"]:
                edge["coverage"] = {"state": "counted", "lossy": False}
            report["edges"][0]["entries"]["coverage"]["lossy"] = True
        rewrite_json(self.green / "report.json", mark_lossy)
        self.assert_red_only(self.evaluate(self.green), "workload_ledger")

    def test_red_ledger_missing_entry_coverage_ignores_edge_copy(self):
        def drop_coverage(report):
            for edge in report["edges"]:
                edge["coverage"] = {"state": "counted", "lossy": False}
            report["edges"][0]["entries"].pop("coverage")
        rewrite_json(self.green / "report.json", drop_coverage)
        self.assert_red_only(self.evaluate(self.green), "workload_ledger")

    def test_red_ledger_missing_done(self):
        def drop_done(target):
            path = target / "workload-0.log"
            kept = [line for line in path.read_text(encoding="utf-8").splitlines()
                    if not line.startswith("DONE ")]
            path.write_text("\n".join(kept) + "\n", encoding="utf-8")
        self.assert_red_only(self.evaluate(mutate_copy(self.green, "leg-nodone", drop_done)),
                             "workload_ledger")

    def test_red_ledger_foreign_edge(self):
        def add_foreign(target):
            rewrite_json(target / "report.json", lambda report: report["edges"].append({
                "caller": "c9", "module": "m0",
                "entries": {"count": 5, "coverage": {"state": "counted", "lossy": False}}}))
        self.assert_red_only(self.evaluate(mutate_copy(self.green, "leg-foreign", add_foreign)),
                             "workload_ledger")

    def test_red_ledger_malformed_row_is_structured_fail(self):
        def corrupt(target):
            path = target / "workload-0.log"
            text = path.read_text(encoding="utf-8")
            path.write_text(text + "LEDGER this-token-has-no-equals-sign\n",
                            encoding="utf-8")
        self.assert_red_only(
            self.evaluate(mutate_copy(self.green, "leg-malformed", corrupt)),
            "workload_ledger")

    def test_red_loss_unconserved(self):
        def break_conservation(target):
            (target / "observer.stderr").write_text(
                "p11scope: semantic calls: collected 100, joined 40, shed 30, "
                "lost 0, bindings 2, refused 0, hook misses 0, eras 0, instances 0, "
                "calls not accepted 0\n", encoding="utf-8")
        self.assert_red_only(
            self.evaluate(mutate_copy(self.green, "leg-unconserved", break_conservation)),
            "loss_accounting")

    def test_red_loss_silent_shed(self):
        silent = make_green(self.base / "silent-shed", shed=50)
        self.assert_red_only(self.evaluate(silent), "loss_accounting")

    def test_red_loss_silent_not_accepted(self):
        silent = make_green(self.base / "silent-not-accepted", not_accepted=7)
        self.assert_red_only(self.evaluate(silent), "loss_accounting")

    def test_lost_calls_must_be_told_with_their_whole_number(self):
        missing = "calls missing from the key operations"
        shed = ("semantic calls unrouted",
                "7 calls shed without a route (no_file=7) with 1 bindings")
        matched = (missing, "2 calls: they could not be matched to the process "
                            "and its provider")
        unread = (missing, "4 calls were read but could not be told when the "
                           "recording ended")
        unknown = (missing, "4 calls of unknown processes: more calls came at "
                            "once than one step takes")
        more = (missing, "more calls may be missing: the last records could "
                         "not be read")
        for name, gaps, good in (
                ("all", (shed, matched, unread), True),
                ("unknown", (shed, matched, unknown), True),
                ("more", (shed, matched, unread, more), True),
                ("one-of-two", (shed, matched), False),
                ("too-much", (shed, matched, unread, unknown), False),
                ("no-number", (shed, more), False),
                ("shed-is-short", (("semantic calls unrouted",
                                    "1 calls shed without a route (no_file=1) "
                                    "with 1 bindings"), matched, unread), False)):
            with self.subTest(name):
                verdict = self.evaluate(make_green(
                    self.base / f"told-{name}", shed=7, not_accepted=7,
                    no_key_operation=1, gaps=gaps))
                if good:
                    self.assertEqual(verdict["verdict"], "PASS",
                                     json.dumps(verdict["gates"]))
                else:
                    self.assert_red_only(verdict, "loss_accounting")

    def test_red_loss_silent_unrouted(self):
        silent = make_green(self.base / "silent-unrouted", unrouted=7)
        self.assert_red_only(self.evaluate(silent), "loss_accounting")

    def test_red_loss_unnamed_gap(self):
        def blank_subject(target):
            rewrite_json(target / "report.json", lambda report: report.update(
                {"gaps": [{"subject": "", "reason": "x"}]}))
        self.assert_red_only(
            self.evaluate(mutate_copy(self.green, "leg-unnamed", blank_subject)),
            "loss_accounting")

    def test_red_loss_suppressed(self):
        def suppress(target):
            rewrite_json(target / "report.json", lambda report: report.update(
                {"gaps_suppressed": 3}))
        self.assert_red_only(
            self.evaluate(mutate_copy(self.green, "leg-suppressed", suppress)),
            "loss_accounting")

    def test_red_loss_refused_endpoints_silent(self):
        def refuse(target):
            rewrite_json(target / "report.json", lambda report: report["budgets"][
                "endpoints"].update({"refused": 4}))
        self.assert_red_only(
            self.evaluate(mutate_copy(self.green, "leg-refused", refuse)),
            "loss_accounting")

    def test_red_loss_budget_refusal_needs_named_subject(self):
        def refuse_unrelated(target):
            rewrite_json(target / "report.json", lambda report: (
                report["budgets"]["endpoints"].update({"refused": 4}),
                report.update({"gaps": [{"subject": "kernel threads",
                                          "reason": "verified absence"}]})))
        self.assert_red_only(
            self.evaluate(mutate_copy(self.green, "leg-refused-unrelated",
                                      refuse_unrelated)),
            "loss_accounting")

    def test_green_budget_refusal_with_named_gap_passes(self):
        counted = make_green(
            self.base / "budget-named",
            gaps=[("endpoint budget exhausted", "registry retains at most 8192")])
        rewrite_json(counted / "report.json", lambda report: report["budgets"][
            "endpoints"].update({"refused": 4}))
        verdict = self.evaluate(counted)
        self.assertEqual(verdict["verdict"], "PASS", json.dumps(verdict["gates"]))

    def test_red_resources_over_bound(self):
        def fatten(target):
            rows = [(n * 1000, 300_000, 300_000, 40) for n in range(1900)]
            (target / "resources.tsv").write_text(_resources(rows), encoding="utf-8")
        self.assert_red_only(
            self.evaluate(mutate_copy(self.green, "leg-fat", fatten)),
            "resource_accounting")

    def test_red_resources_steady_growth(self):
        def ramp(target):
            rows = [(n * 1000, 50_000 + n * 100, 60_000 + n * 100, 40)
                    for n in range(1900)]
            (target / "resources.tsv").write_text(_resources(rows), encoding="utf-8")
        self.assert_red_only(
            self.evaluate(mutate_copy(self.green, "leg-ramp", ramp)),
            "resource_accounting")

    def test_red_resources_fd_growth(self):
        def leak(target):
            rows = [(n * 1000, 52_000, 54_000, 40 + n) for n in range(1900)]
            (target / "resources.tsv").write_text(_resources(rows), encoding="utf-8")
        self.assert_red_only(
            self.evaluate(mutate_copy(self.green, "leg-fds", leak)),
            "resource_accounting")

    def test_red_resources_short_trace(self):
        def truncate(target):
            (target / "resources.tsv").write_text(
                _resources([(0, 52_000, 54_000, 40)]), encoding="utf-8")
        self.assert_red_only(
            self.evaluate(mutate_copy(self.green, "leg-trace", truncate)),
            "resource_accounting")

    def test_green_resources_arming_ramp_then_flat_passes(self):
        """An arming ramp that ends at GO is bounded, not growth.

        Live shape (proof mode): RSS climbs 41 MB to 248 MB while pass 0
        admits the system, FDs climb 30 to 410, then both hold flat with
        a small post-arming drift. Judged after the product-reported
        arming point, neither grows steadily.
        """
        base = make_green(self.base / "arming-base", horizon=120)
        rows = []
        for n in range(190):
            if n < 30:
                rss = 41_000 + n * 6900
                fds = 30 + n * 12
            else:
                rss = 248_000 + (n - 30) * 30 + (n % 5)
                fds = 410 + (n % 7) * 2
            rows.append((n * 1000, rss, rss + 5000, fds))

        def ramp(target):
            (target / "resources.tsv").write_text(
                _resources(rows), encoding="utf-8")
            rewrite_json(target / "run.json", lambda run: run["timing"].update(
                {"t_go_sampler_ms": 30000}))
        verdict = self.evaluate(mutate_copy(base, "leg-arming", ramp))
        self.assertEqual(verdict["verdict"], "PASS", json.dumps(verdict["gates"]))

    def test_green_resources_bounded_post_arming_oscillation_passes(self):
        """A bounded pass-synchronous FD sawtooth is not growth.

        Live shape: after GO the observer holds ~530 module files open
        during each pass's match phase and releases them, so FDs swing
        400 to 920 every few seconds with a flat envelope. Quartile
        medians alias the phase; the floor trend stays flat.
        """
        base = make_green(self.base / "sawtooth-base", horizon=120)
        rows = []
        for n in range(190):
            if n < 20:
                fds = 30 + n * 18
            else:
                fds = 400 if (n % 6) < 2 else 920
            rss = 248_000 + (n % 5)
            rows.append((n * 1000, rss, rss + 5000, fds))

        def sawtooth(target):
            (target / "resources.tsv").write_text(
                _resources(rows), encoding="utf-8")
            rewrite_json(target / "run.json", lambda run: run["timing"].update(
                {"t_go_sampler_ms": 20000}))
        verdict = self.evaluate(mutate_copy(base, "leg-sawtooth", sawtooth))
        self.assertEqual(verdict["verdict"], "PASS", json.dumps(verdict["gates"]))

    def test_red_resources_post_arming_fd_leak(self):
        """A real FD leak after arming still fails (mutation twin)."""
        base = make_green(self.base / "fdleak-base", horizon=120)
        rows = []
        for n in range(190):
            if n < 20:
                fds = 30 + n * 18
            else:
                fds = 400 + (n - 20) * 2
            rows.append((n * 1000, 52_000 + (n % 5), 54_000, fds))

        def leak(target):
            (target / "resources.tsv").write_text(
                _resources(rows), encoding="utf-8")
            rewrite_json(target / "run.json", lambda run: run["timing"].update(
                {"t_go_sampler_ms": 20000}))
        self.assert_red_only(
            self.evaluate(mutate_copy(base, "leg-fdleak", leak)),
            "resource_accounting")

    def test_red_resources_post_arming_rss_leak(self):
        """A real RSS leak after arming still fails (mutation twin)."""
        base = make_green(self.base / "rssleak-base", horizon=120)
        rows = []
        for n in range(190):
            fds = 30 + n * 2 if n < 20 else 410
            if n < 20:
                rss = 41_000 + n * 550
            else:
                rss = 52_000 + (n - 20) * 400
            rows.append((n * 1000, rss, rss + 2000, fds))

        def leak(target):
            (target / "resources.tsv").write_text(
                _resources(rows), encoding="utf-8")
            rewrite_json(target / "run.json", lambda run: run["timing"].update(
                {"t_go_sampler_ms": 20000}))
        self.assert_red_only(
            self.evaluate(mutate_copy(base, "leg-rssleak", leak)),
            "resource_accounting")

    def test_red_resources_missing_arming_point_judges_whole_trace(self):
        """Without a product-reported arming point the whole trace is
        judged (fail closed): an arming ramp with no GO stamp fails."""
        base = make_green(self.base / "nogo-base", horizon=120)
        rows = []
        for n in range(190):
            if n < 30:
                rss = 41_000 + n * 6900
                fds = 30 + n * 12
            else:
                rss = 248_000 + (n % 5)
                fds = 410 + (n % 7) * 2
            rows.append((n * 1000, rss, rss + 5000, fds))

        def ramp(target):
            (target / "resources.tsv").write_text(
                _resources(rows), encoding="utf-8")
        self.assert_red_only(
            self.evaluate(mutate_copy(base, "leg-nogo", ramp)),
            "resource_accounting")

    def test_green_resources_late_arming_falls_back_to_whole_trace(self):
        """Fewer than eight post-arming samples judges the whole trace;
        a flat trace still passes through the fallback."""
        base = make_green(self.base / "latego-base", horizon=120)
        rows = [(n * 1000, 52_000 + (n % 5), 54_000, 410) for n in range(190)]

        def late_go(target):
            (target / "resources.tsv").write_text(
                _resources(rows), encoding="utf-8")
            rewrite_json(target / "run.json", lambda run: run["timing"].update(
                {"t_go_sampler_ms": 185000}))
        verdict = self.evaluate(mutate_copy(base, "leg-latego", late_go))
        self.assertEqual(verdict["verdict"], "PASS", json.dumps(verdict["gates"]))

    def test_red_resources_post_arming_rss_leak_mid_base(self):
        """The same +68 MB post-arming leak fails on a mid base.

        Pairs with the low-base RSS leak twin: with a base-scaled
        margin this 150 MB-base leak passed while the identical leak on
        a 52 MB base failed. Absolute margins fail both; the peak
        (218 MB) stays under the 256 MB bound so only the growth gate
        can fail.
        """
        base = make_green(self.base / "rssleak-mid-base", horizon=120)
        rows = []
        for n in range(190):
            fds = 30 + n * 2 if n < 20 else 410
            if n < 20:
                rss = 41_000 + n * 550
            else:
                rss = 150_000 + (n - 20) * 400
            rows.append((n * 1000, rss, rss + 2000, fds))

        def leak(target):
            (target / "resources.tsv").write_text(
                _resources(rows), encoding="utf-8")
            rewrite_json(target / "run.json", lambda run: run["timing"].update(
                {"t_go_sampler_ms": 20000}))
        verdict = self.evaluate(mutate_copy(base, "leg-rssleak-mid", leak))
        self.assert_red_only(verdict, "resource_accounting")
        self.assertIn("RSS", verdict["gates"]["resource_accounting"]["detail"])

    def test_red_resources_post_arming_fd_leak_low_base(self):
        """A +150 FD post-arming leak fails on a low base (control twin)."""
        base = make_green(self.base / "fdleak-low-base", horizon=120)
        rows = []
        for n in range(190):
            if n < 20:
                fds = 30 + n
            else:
                fds = 40 + (n - 20) * 150 // 170
            rows.append((n * 1000, 52_000 + (n % 5), 54_000, fds))

        def leak(target):
            (target / "resources.tsv").write_text(
                _resources(rows), encoding="utf-8")
            rewrite_json(target / "run.json", lambda run: run["timing"].update(
                {"t_go_sampler_ms": 20000}))
        verdict = self.evaluate(mutate_copy(base, "leg-fdleak-low", leak))
        self.assert_red_only(verdict, "resource_accounting")
        self.assertIn("FDs", verdict["gates"]["resource_accounting"]["detail"])

    def test_red_resources_post_arming_fd_leak_high_base(self):
        """The same +150 FD post-arming leak fails on a high base.

        Pairs with the low-base twin: with a base-scaled margin this
        400-base leak passed (allowed 101) while the identical leak on
        a 40 base failed. Absolute margins fail both.
        """
        base = make_green(self.base / "fdleak-high-base", horizon=120)
        rows = []
        for n in range(190):
            if n < 20:
                fds = 30 + n * 18
            else:
                fds = 400 + (n - 20) * 150 // 170
            rows.append((n * 1000, 52_000 + (n % 5), 54_000, fds))

        def leak(target):
            (target / "resources.tsv").write_text(
                _resources(rows), encoding="utf-8")
            rewrite_json(target / "run.json", lambda run: run["timing"].update(
                {"t_go_sampler_ms": 20000}))
        verdict = self.evaluate(mutate_copy(base, "leg-fdleak-high", leak))
        self.assert_red_only(verdict, "resource_accounting")
        self.assertIn("FDs", verdict["gates"]["resource_accounting"]["detail"])

    def test_red_resources_post_arming_pidfd_leak(self):
        """A +80 retained-pidfd leak fails on a low and a high base.

        Total FDs stay flat and consistent (above pidfds + BPF), so only
        the pidfd gate can fail; the detail must name it.
        """
        for name, fds_base, pidfd_base in (("low", 100, 10), ("high", 450, 260)):
            with self.subTest(base=name):
                green = make_green(self.base / f"pidleak-{name}-base", horizon=120)
                rows = []
                for n in range(190):
                    if n < 20:
                        pidfd = pidfd_base
                    else:
                        pidfd = pidfd_base + (n - 20) * 80 // 170
                    rows.append((n * 1000, 52_000 + (n % 5), 54_000,
                                 fds_base, pidfd, 4))

                def leak(target):
                    (target / "resources.tsv").write_text(
                        _resources6(rows), encoding="utf-8")
                    rewrite_json(target / "run.json", lambda run: run["timing"].update(
                        {"t_go_sampler_ms": 20000}))
                verdict = self.evaluate(mutate_copy(green, f"leg-pidleak-{name}", leak))
                self.assert_red_only(verdict, "resource_accounting")
                self.assertIn("pidfds",
                              verdict["gates"]["resource_accounting"]["detail"])

    def test_red_resources_post_arming_bpf_leak(self):
        """A +72 BPF-FD leak fails on a low and a high base.

        Total FDs stay flat and consistent, so only the BPF gate can
        fail; the detail must name it. Sized at ~2x the margin, which
        is itself ~2x the max measured attach settling tail (+15).
        """
        for name, fds_base, bpf_base in (("low", 100, 4), ("high", 500, 127)):
            with self.subTest(base=name):
                green = make_green(self.base / f"bpfleak-{name}-base", horizon=120)
                rows = []
                for n in range(190):
                    if n < 20:
                        bpf = bpf_base
                    else:
                        bpf = bpf_base + (n - 20) * 72 // 170
                    rows.append((n * 1000, 52_000 + (n % 5), 54_000,
                                 fds_base, 260 if name == "high" else 10, bpf))

                def leak(target):
                    (target / "resources.tsv").write_text(
                        _resources6(rows), encoding="utf-8")
                    rewrite_json(target / "run.json", lambda run: run["timing"].update(
                        {"t_go_sampler_ms": 20000}))
                verdict = self.evaluate(mutate_copy(green, f"leg-bpfleak-{name}", leak))
                self.assert_red_only(verdict, "resource_accounting")
                self.assertIn("BPF", verdict["gates"]["resource_accounting"]["detail"])

    def test_green_resources_post_arming_flat_low_and_high_base(self):
        """A flat trace passes on a low and a high base (guard twin).

        Mirrors the leak twins' bases on every resource: the absolute
        margins must fail the leaks above without failing flat lines.
        """
        legs = (("low", 52_000, 40, 10, 4),
                ("high", 150_000, 400, 260, 127))
        for name, rss_base, fds_base, pidfd_base, bpf_base in legs:
            with self.subTest(base=name):
                green = make_green(self.base / f"flat-{name}-base", horizon=120)
                rows = [(n * 1000, rss_base + (n % 5), rss_base + 2000,
                         fds_base, pidfd_base, bpf_base) for n in range(190)]

                def flat(target):
                    (target / "resources.tsv").write_text(
                        _resources6(rows), encoding="utf-8")
                    rewrite_json(target / "run.json", lambda run: run["timing"].update(
                        {"t_go_sampler_ms": 20000}))
                verdict = self.evaluate(mutate_copy(green, f"leg-flat-{name}", flat))
                self.assertEqual(verdict["verdict"], "PASS",
                                 json.dumps(verdict["gates"]))

    def test_red_resources_late_go_hides_growth_fails(self):
        """A GO stamped 8 samples before the end cannot bless a ramp.

        The post-arming window must cover at least half the required
        window; with less evidence than that the growth verdict fails
        instead of judging only a flat tail.
        """
        base = make_green(self.base / "latego-hide-base", horizon=120)
        rows = []
        for n in range(190):
            if n < 30:
                rss = 41_000 + n * 6900
                fds = 30 + n * 12
            else:
                rss = 248_000 + (n % 5)
                fds = 410 + (n % 7) * 2
            rows.append((n * 1000, rss, rss + 5000, fds))

        def late_go(target):
            (target / "resources.tsv").write_text(
                _resources(rows), encoding="utf-8")
            rewrite_json(target / "run.json", lambda run: run["timing"].update(
                {"t_go_sampler_ms": 182000}))
        verdict = self.evaluate(mutate_copy(base, "leg-latego-hide", late_go))
        self.assert_red_only(verdict, "resource_accounting")
        self.assertIn("arming too late",
                      verdict["gates"]["resource_accounting"]["detail"])

    def test_red_resources_go_provenance_mismatch_fails(self):
        """A GO stamp must come from the vehicle's arming event.

        The vehicle stamps t_go_mono_ns and start_mono_ns from the same
        arming instant; a sampler-domain GO without that counterpart is
        not the vehicle's arming point, even at an otherwise valid time.
        """
        base = make_green(self.base / "goprovenance-base", horizon=120)
        rows = []
        for n in range(190):
            if n < 30:
                rss = 41_000 + n * 6900
                fds = 30 + n * 12
            else:
                rss = 248_000 + (n % 5)
                fds = 410 + (n % 7) * 2
            rows.append((n * 1000, rss, rss + 5000, fds))

        def forged_go(target):
            (target / "resources.tsv").write_text(
                _resources(rows), encoding="utf-8")

            def forge(run):
                run["timing"].update({"t_go_sampler_ms": 30000})
                run["timing"]["t_go_mono_ns"] += 1
            rewrite_json(target / "run.json", forge)
        verdict = self.evaluate(mutate_copy(base, "leg-goprovenance", forged_go))
        self.assert_red_only(verdict, "resource_accounting")
        self.assertIn("arming event",
                      verdict["gates"]["resource_accounting"]["detail"])

    def test_red_resources_pre_go_fd_leak_fails(self):
        """Growth before GO is judged against a pre-GO bound.

        A +2175 FD rise during arming fails even though the post-arming
        floor is flat: the arming window allows one full admission, not
        unbounded growth.
        """
        base = make_green(self.base / "prego-fd-base", horizon=120)
        rows = []
        for n in range(190):
            fds = 30 + n * 75 if n < 30 else 410
            rows.append((n * 1000, 52_000 + (n % 5), 54_000, fds))

        def leak(target):
            (target / "resources.tsv").write_text(
                _resources(rows), encoding="utf-8")
            rewrite_json(target / "run.json", lambda run: run["timing"].update(
                {"t_go_sampler_ms": 30000}))
        verdict = self.evaluate(mutate_copy(base, "leg-prego-fd", leak))
        self.assert_red_only(verdict, "resource_accounting")
        self.assertIn("pre-arming",
                      verdict["gates"]["resource_accounting"]["detail"])

    def test_red_resources_pre_go_rss_over_bound_fails(self):
        """Pre-GO samples stay under the absolute RSS bound.

        The arming ramp is expected, but a pre-GO peak over 256 MiB fails
        even when the post-arming trace is clean: the absolute bound
        covers the whole trace including arming.
        """
        base = make_green(self.base / "prego-rss-base", horizon=120)
        rows = []
        for n in range(190):
            rss = 41_000 + n * 7900 if n < 30 else 200_000 + (n % 5)
            rows.append((n * 1000, rss, rss + 5000, 410))

        def fat(target):
            (target / "resources.tsv").write_text(
                _resources(rows), encoding="utf-8")
            rewrite_json(target / "run.json", lambda run: run["timing"].update(
                {"t_go_sampler_ms": 30000}))
        verdict = self.evaluate(mutate_copy(base, "leg-prego-rss", fat))
        self.assert_red_only(verdict, "resource_accounting")
        self.assertIn("256 MiB", verdict["gates"]["resource_accounting"]["detail"])

    def test_red_resources_pre_go_pidfd_leak_fails(self):
        """Pre-GO pidfd growth is judged against its own bound.

        A 0 to 2400 pidfd rise during arming fails even though total
        FDs stay flat (other classes release as pidfds pin) and the
        post-arming floor is flat: the detail must name pidfds and the
        pre-arming window.
        """
        base = make_green(self.base / "prego-pid-base", horizon=120)
        rows = []
        for n in range(190):
            pidfd = n * 2400 // 29 if n < 30 else 2400
            rows.append((n * 1000, 52_000 + (n % 5), 54_000,
                         2500, pidfd, 4))

        def leak(target):
            (target / "resources.tsv").write_text(
                _resources6(rows), encoding="utf-8")
            rewrite_json(target / "run.json", lambda run: run["timing"].update(
                {"t_go_sampler_ms": 30000}))
        verdict = self.evaluate(mutate_copy(base, "leg-prego-pid", leak))
        self.assert_red_only(verdict, "resource_accounting")
        detail = verdict["gates"]["resource_accounting"]["detail"]
        self.assertIn("pidfds", detail)
        self.assertIn("pre-arming", detail)

    def test_red_resources_pre_go_bpf_leak_fails(self):
        """Pre-GO BPF-FD growth is judged against its own bound.

        A 0 to 600 BPF-FD rise during arming fails even though total
        FDs stay flat and the post-arming floor is flat: the detail
        must name BPF and the pre-arming window.
        """
        base = make_green(self.base / "prego-bpf-base", horizon=120)
        rows = []
        for n in range(190):
            bpf = n * 600 // 29 if n < 30 else 600
            rows.append((n * 1000, 52_000 + (n % 5), 54_000,
                         700, 10, bpf))

        def leak(target):
            (target / "resources.tsv").write_text(
                _resources6(rows), encoding="utf-8")
            rewrite_json(target / "run.json", lambda run: run["timing"].update(
                {"t_go_sampler_ms": 30000}))
        verdict = self.evaluate(mutate_copy(base, "leg-prego-bpf", leak))
        self.assert_red_only(verdict, "resource_accounting")
        detail = verdict["gates"]["resource_accounting"]["detail"]
        self.assertIn("BPF", detail)
        self.assertIn("pre-arming", detail)

    def test_red_resources_pre_go_fd_leak_short_window_fails(self):
        """A short pre-arming window is still judged against the pre-GO bound.

        GO lands 5 s in (5 pre samples): an FD 30 to 2000 rise during
        arming fails even though the post-arming floor is flat. The
        same step fails with GO at 30 s, so a PASS here would be a
        fail-open skip, not an honest verdict.
        """
        base = make_green(self.base / "prego-fd-short-base", horizon=120)
        rows = []
        for n in range(190):
            if n < 5:
                fds = 30 if n < 2 else 2000
            else:
                fds = 2000
            rows.append((n * 1000, 52_000 + (n % 5), 54_000, fds))

        def leak(target):
            (target / "resources.tsv").write_text(
                _resources(rows), encoding="utf-8")
            rewrite_json(target / "run.json", lambda run: run["timing"].update(
                {"t_go_sampler_ms": 5000}))
        verdict = self.evaluate(mutate_copy(base, "leg-prego-fd-short", leak))
        self.assert_red_only(verdict, "resource_accounting")
        detail = verdict["gates"]["resource_accounting"]["detail"]
        self.assertIn("FDs", detail)
        self.assertIn("pre-arming", detail)

    def test_red_resources_pre_go_pidfd_leak_short_window_fails(self):
        """A short pre-arming pidfd rise is judged against its own bound.

        GO lands 5 s in (5 pre samples): a 10 to 900 pidfd rise during
        arming fails even though total FDs stay flat and the
        post-arming floor is flat. The detail must name pidfds and the
        pre-arming window.
        """
        base = make_green(self.base / "prego-pid-short-base", horizon=120)
        rows = []
        for n in range(190):
            if n < 5:
                pidfd = 10 if n < 2 else 900
            else:
                pidfd = 900
            rows.append((n * 1000, 52_000 + (n % 5), 54_000,
                         2500, pidfd, 4))

        def leak(target):
            (target / "resources.tsv").write_text(
                _resources6(rows), encoding="utf-8")
            rewrite_json(target / "run.json", lambda run: run["timing"].update(
                {"t_go_sampler_ms": 5000}))
        verdict = self.evaluate(mutate_copy(base, "leg-prego-pid-short", leak))
        self.assert_red_only(verdict, "resource_accounting")
        detail = verdict["gates"]["resource_accounting"]["detail"]
        self.assertIn("pidfds", detail)
        self.assertIn("pre-arming", detail)

    def test_red_resources_pre_go_bpf_leak_short_window_fails(self):
        """A short pre-arming BPF-FD rise is judged against its own bound.

        GO lands 5 s in (5 pre samples): a 4 to 400 BPF-FD rise during
        arming fails even though total FDs stay flat and the
        post-arming floor is flat. The detail must name BPF and the
        pre-arming window.
        """
        base = make_green(self.base / "prego-bpf-short-base", horizon=120)
        rows = []
        for n in range(190):
            if n < 5:
                bpf = 4 if n < 2 else 400
            else:
                bpf = 400
            rows.append((n * 1000, 52_000 + (n % 5), 54_000,
                         700, 10, bpf))

        def leak(target):
            (target / "resources.tsv").write_text(
                _resources6(rows), encoding="utf-8")
            rewrite_json(target / "run.json", lambda run: run["timing"].update(
                {"t_go_sampler_ms": 5000}))
        verdict = self.evaluate(mutate_copy(base, "leg-prego-bpf-short", leak))
        self.assert_red_only(verdict, "resource_accounting")
        detail = verdict["gates"]["resource_accounting"]["detail"]
        self.assertIn("BPF", detail)
        self.assertIn("pre-arming", detail)

    def test_green_resources_pre_go_short_honest_arming_passes(self):
        """An honest arming ramp inside a short pre window still passes.

        GO lands 5 s in (5 pre samples): FDs rise 30 to 400 with the
        first pin batch while pidfds and BPF settle under their pre-GO
        margins, then all hold flat. The short-window bound must fail
        the retained rises above without failing honest admission.
        """
        base = make_green(self.base / "prego-short-honest-base", horizon=120)
        pre_fds = [30, 122, 215, 307, 400]
        pre_pid = [10, 72, 135, 197, 260]
        pre_bpf = [4, 34, 65, 96, 127]
        rows = []
        for n in range(190):
            if n < 5:
                fds, pidfd, bpf = pre_fds[n], pre_pid[n], pre_bpf[n]
            else:
                fds, pidfd, bpf = 400, 260, 127
            rows.append((n * 1000, 52_000 + (n % 5), 54_000,
                         fds, pidfd, bpf))

        def honest(target):
            (target / "resources.tsv").write_text(
                _resources6(rows), encoding="utf-8")
            rewrite_json(target / "run.json", lambda run: run["timing"].update(
                {"t_go_sampler_ms": 5000}))
        verdict = self.evaluate(mutate_copy(base, "leg-prego-short-honest", honest))
        self.assertEqual(verdict["verdict"], "PASS", json.dumps(verdict["gates"]))

    def test_red_resources_mixed_column_widths_fail_closed(self):
        """A trace mixing 4- and 6-column rows is refused, never mixed.

        A sampler restart mid-run changing column counts must fail the
        resource gate naming the mixed widths instead of silently
        judging a spliced series.
        """
        base = make_green(self.base / "mixed-width-base", horizon=120)
        lines = ["# ms rss_kb hwm_kb fds pidfds bpf_fds"]
        for n in range(190):
            if n < 95:
                lines.append(f"{n * 1000} {52_000 + (n % 5)} 54000 40")
            else:
                lines.append(f"{n * 1000} {52_000 + (n % 5)} 54000 40 10 4")

        def mix(target):
            (target / "resources.tsv").write_text(
                "\n".join(lines) + "\n", encoding="utf-8")
        verdict = self.evaluate(mutate_copy(base, "leg-mixed-width", mix))
        self.assert_red_only(verdict, "resource_accounting")
        self.assertIn("mixed resources row widths",
                      verdict["gates"]["resource_accounting"]["detail"])

    def test_green_resources_legacy_four_column_discloses_skipped_gates(self):
        """A legacy 4-column trace passes with the skip disclosure.

        Without the pidfd/BPF breakdown columns those gates are
        skipped and the detail says so; the verdict still judges RSS
        and total FDs.
        """
        verdict = self.evaluate(self.green)
        self.assertEqual(verdict["verdict"], "PASS", json.dumps(verdict["gates"]))
        self.assertIn("no FD breakdown columns",
                      verdict["gates"]["resource_accounting"]["detail"])

    def test_green_resources_late_go_fallback_names_short_post_window(self):
        """A GO with fewer than eight post samples falls back, and says so."""
        base = make_green(self.base / "f5-base", horizon=120)
        rows = [(n * 1000, 52_000 + (n % 5), 54_000, 410) for n in range(190)]

        def late_go(target):
            (target / "resources.tsv").write_text(
                _resources(rows), encoding="utf-8")
            rewrite_json(target / "run.json", lambda run: run["timing"].update(
                {"t_go_sampler_ms": 185000}))
        verdict = self.evaluate(mutate_copy(base, "leg-f5", late_go))
        self.assertEqual(verdict["verdict"], "PASS", json.dumps(verdict["gates"]))
        self.assertIn("only 5 post-arming samples <8",
                      verdict["gates"]["resource_accounting"]["detail"])

    def test_red_journal_populated_claim(self):
        def populate(target):
            rewrite_json(target / "report.json", lambda report: report.update(
                {"object_observations": {"status": "populated"}}))
        self.assert_red_only(
            self.evaluate(mutate_copy(self.green, "leg-populated", populate)),
            "journal_disclosure")

    def test_red_clean_workload_exit(self):
        def fail_workload(target):
            rewrite_json(target / "run.json",
                         lambda run: run["workloads"][0].update({"exit": 2}))
        self.assert_red_only(
            self.evaluate(mutate_copy(self.green, "leg-wexit", fail_workload)),
            "clean_exit")

    def test_red_missing_evidence_is_structured_fail(self):
        empty = self.base / "empty"
        empty.mkdir()
        verdict = self.evaluate(empty)
        self.assertEqual(verdict["verdict"], "FAIL")
        for gate in self.oracle.GATES:
            self.assert_gate(verdict, gate, False)

    def test_red_missing_report_is_hang_verdict(self):
        hung = mutate_copy(self.green, "leg-noreport",
                           lambda target: (target / "report.json").unlink())
        verdict = self.evaluate(hung)
        self.assertEqual(verdict["verdict"], "FAIL")
        for gate in self.oracle.GATES:
            self.assert_gate(verdict, gate, False)
        self.assertIn("report.json", verdict["gates"]["finite_stop"]["detail"])
        self.assertEqual(verdict["cell_id"], "soak-manifest.1800s")


if __name__ == "__main__":
    unittest.main()
