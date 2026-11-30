#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Liveness reckoning in the C1b cell judge (lane v072-live-misses, miss 1).

A fixture caller that exits between its READY line and the inventory pass
is invisible to the observer (never enumerated: no record, no loss, no
gap), so the judge must not read its absence as a caller miss. The judge
is scripts/qualify_c1b_judge.py — the exact production entry the live
cell reaches — driven here on synthetic observation directories; verdicts
are asserted on the typed verdict record (--verdict), never on prose.

Run: python3 -I tests/python/test_qualify_c1b_liveness.py -v
"""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
JUDGE = ROOT / "scripts" / "qualify_c1b_judge.py"
PROVIDER = "/mod/libsofthsm2.so"


def write_obs(obs, cell, ready, edged, live_lines=None, fake=(), scan=None, gaps=None,
              losses=None, retired=(), stderr_line="pass 9 maps-matched 299"):
    """Write a minimal synthetic observation directory for one cell.

    ready: READY pids; edged: pids with a mapped provider edge; live_lines:
    <cell>.liveness lines or None for no file; fake: collide fake pids.
    """
    (obs / f"{cell}.nprocs").write_text("501\n", encoding="utf-8")
    (obs / f"{cell}.rc").write_text("inspect rc=0\ninventory rc=0\n", encoding="utf-8")
    (obs / f"{cell}.ready").write_text(
        "".join(f"READY pid={pid}\n" for pid in sorted(ready)), encoding="utf-8"
    )
    (obs / f"{cell}.paths").write_text(f"{PROVIDER}\n", encoding="utf-8")
    callers = [
        {"id": f"c{pid}", "pid": pid, "retired": pid in retired} for pid in sorted(edged)
    ]
    modules = [{"id": "m0", "paths": [PROVIDER]}]
    edges = [
        {"caller": f"c{pid}", "module": "m0",
         "mapping": {"state": "mapped", "evidence": "maps_match"}}
        for pid in sorted(edged)
    ]
    if gaps is None:
        gaps = [{"subject": "discovery capped",
                 "reason": "attribution complete: all examined"}]
    (obs / f"{cell}.json").write_text(
        json.dumps({"callers": callers, "modules": modules, "edges": edges, "gaps": gaps}),
        encoding="utf-8",
    )
    if scan is None:
        scan = {"status": "complete", "enumerated": 501, "limit": 64, "deep_scanned": 4,
                "maps_matched": 299, "unexamined": 0, "unexamined_objects": 0,
                "snapshots_unavailable": 0, "attribution_losses": losses or {}}
    (obs / f"{cell}.inspect.json").write_text(
        json.dumps({"scan": scan, "skipped": [], "processes": []}), encoding="utf-8"
    )
    (obs / f"{cell}.stderr").write_text(stderr_line + "\n", encoding="utf-8")
    if live_lines is not None:
        (obs / f"{cell}.liveness").write_text(
            "".join(line + "\n" for line in live_lines), encoding="utf-8"
        )
    if fake:
        (obs / "collide.fake").write_text(
            "".join(f"{pid}\n" for pid in sorted(fake)), encoding="utf-8"
        )


def live_line(pid, comm="gated"):
    return f"pid={pid} alive=1 comm={comm} maps=1"


def run_judge(obs, cell):
    verdict = obs / "verdict.json"
    result = subprocess.run(
        [sys.executable, "-I", str(JUDGE), "--verdict", str(verdict), str(obs), cell],
        capture_output=True, text=True, cwd=ROOT, timeout=60,
    )
    result.record = json.loads(verdict.read_text(encoding="utf-8"))[cell]
    return result


def check_ok(record, prefix):
    found = [c for c in record["checks"] if c["name"].startswith(prefix)]
    assert found, f"no check starts with {prefix!r}"
    return all(c["ok"] for c in found)


def check_has(record, fragment):
    found = [c for c in record["checks"] if fragment in c["name"]]
    assert found, f"no check contains {fragment!r}"
    return all(c["ok"] for c in found)


class C1bLivenessJudgeTests(unittest.TestCase):
    def test_departed_caller_excluded_and_named(self):
        """The red shape with liveness: 299 edges + 1 reaped caller passes."""
        ready = list(range(6, 306))
        victim = ready[100]
        edged = [pid for pid in ready if pid != victim]
        live = [f"pid={victim} alive=0 evidence=esrch"]
        live += [live_line(pid) for pid in edged]
        with tempfile.TemporaryDirectory(prefix="p11scope c1b live ") as tmp:
            obs = Path(tmp)
            write_obs(obs, "cap", ready, edged, live)
            result = run_judge(obs, "cap")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(result.record["missing"], [])
        self.assertEqual(result.record["departed"],
                         [{"pid": victim, "state": "reaped", "evidence": "esrch"}])
        self.assertTrue(check_ok(result.record, "every fixture pid"))
        self.assertTrue(check_has(result.record, "fixture callers live"))
        self.assertIn("VERDICT: PASS", result.stdout)

    def test_live_but_missed_caller_fails(self):
        """A live caller without an edge is still a miss, never excluded."""
        ready = list(range(6, 306))
        victim = ready[100]
        edged = [pid for pid in ready if pid != victim]
        live = [live_line(pid) for pid in ready]
        with tempfile.TemporaryDirectory(prefix="p11scope c1b live ") as tmp:
            obs = Path(tmp)
            write_obs(obs, "cap", ready, edged, live)
            result = run_judge(obs, "cap")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(result.record["missing"], [victim])
        self.assertEqual(result.record["departed"], [])
        self.assertFalse(check_ok(result.record, "every fixture pid"))

    def test_no_liveness_file_judges_ready_strictly(self):
        """Old evidence (the red run's shape) is never retroactively absolved."""
        ready = list(range(6, 306))
        victim = ready[100]
        edged = [pid for pid in ready if pid != victim]
        with tempfile.TemporaryDirectory(prefix="p11scope c1b live ") as tmp:
            obs = Path(tmp)
            write_obs(obs, "cap", ready, edged, None)
            result = run_judge(obs, "cap")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(result.record["missing"], [victim])
        self.assertEqual(result.record["liveness"], "absent-strict")
        self.assertIn("judging the READY set strictly", result.stdout)

    def test_departure_without_evidence_not_excluded(self):
        """A pid the probe never reported stays live and strictly judged."""
        ready = list(range(6, 306))
        victim = ready[100]
        edged = [pid for pid in ready if pid != victim]
        live = [live_line(pid) for pid in edged]  # victim line missing
        with tempfile.TemporaryDirectory(prefix="p11scope c1b live ") as tmp:
            obs = Path(tmp)
            write_obs(obs, "cap", ready, edged, live)
            result = run_judge(obs, "cap")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(result.record["missing"], [victim])
        self.assertEqual(result.record["unprobed"], [victim])
        self.assertEqual(result.record["departed"], [])

    def test_pid_reuse_suspect_fails_loud(self):
        """An alive READY slot with the wrong comm fails, never passes."""
        ready = list(range(6, 306))
        victim = ready[100]
        edged = [pid for pid in ready if pid != victim]
        live = [live_line(pid) for pid in edged]
        live.append(f"pid={victim} alive=1 comm=bash maps=1")
        with tempfile.TemporaryDirectory(prefix="p11scope c1b live ") as tmp:
            obs = Path(tmp)
            write_obs(obs, "cap", ready, edged, live)
            result = run_judge(obs, "cap")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(result.record["suspects"],
                         [{"pid": victim, "comm": "bash", "want_comm": "gated"}])
        self.assertFalse(check_ok(result.record, "no pid-slot reuse"))

    def test_zombie_unmapped_excluded(self):
        """Alive but unmapped (zombie) is departed: unenumerable, excluded."""
        ready = list(range(6, 306))
        victim = ready[100]
        edged = [pid for pid in ready if pid != victim]
        live = [live_line(pid) for pid in edged]
        live.append(f"pid={victim} alive=1 comm=gated maps=0 evidence=alive_unmapped")
        with tempfile.TemporaryDirectory(prefix="p11scope c1b live ") as tmp:
            obs = Path(tmp)
            write_obs(obs, "cap", ready, edged, live)
            result = run_judge(obs, "cap")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(result.record["missing"], [])
        self.assertEqual(result.record["departed"],
                         [{"pid": victim, "state": "unmapped", "comm": "gated",
                           "evidence": "alive_unmapped"}])

    def test_mass_departure_breaks_live_floor(self):
        """Ten departures name every pid and fail the scenario floor."""
        ready = list(range(6, 306))
        dead = ready[:10]
        edged = [pid for pid in ready if pid not in dead]
        live = [f"pid={pid} alive=0 evidence=esrch" for pid in dead]
        live += [live_line(pid) for pid in edged]
        with tempfile.TemporaryDirectory(prefix="p11scope c1b live ") as tmp:
            obs = Path(tmp)
            write_obs(obs, "cap", ready, edged, live)
            result = run_judge(obs, "cap")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(result.record["missing"], [])
        self.assertEqual(len(result.record["departed"]), 10)
        self.assertFalse(check_has(result.record, "fixture callers live"))

    def test_malformed_liveness_fails_loud(self):
        """A corrupt liveness file fails the cell, never degrades silently."""
        ready = list(range(6, 306))
        live = [live_line(pid) for pid in ready]
        live.append("pid=600 alive=2 evidence=esrch")
        with tempfile.TemporaryDirectory(prefix="p11scope c1b live ") as tmp:
            obs = Path(tmp)
            write_obs(obs, "cap", ready, ready, live)
            result = run_judge(obs, "cap")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(result.record["liveness"], "malformed")
        self.assertFalse(check_ok(result.record, "liveness file malformed"))

    def test_deleted_doomed_departure_fails(self):
        """A dead doomed caller proves nothing about non-registration."""
        ready = list(range(6, 156))
        kept = ready[:100]
        doomed = ready[100:]
        scan = {"status": "partial", "enumerated": 351, "limit": 64, "deep_scanned": 64,
                "maps_matched": 100, "unexamined": 50, "unexamined_objects": 50,
                "snapshots_unavailable": 0,
                "attribution_losses": {"deleted_mapping": 50}}
        gaps = [{"subject": "discovery capped", "reason": "attribution partial"},
                {"subject": "maps attribution",
                 "reason": "deleted_mapping: 50 callers map only the unlinked name"}]
        live = [live_line(pid) for pid in kept]
        live += [f"pid={doomed[0]} alive=0 evidence=esrch"]
        live += [live_line(pid) for pid in doomed[1:]]
        with tempfile.TemporaryDirectory(prefix="p11scope c1b live ") as tmp:
            obs = Path(tmp)
            write_obs(obs, "deleted", ready, kept, live, scan=scan, gaps=gaps)
            result = run_judge(obs, "deleted")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertFalse(check_ok(result.record, "every doomed caller stayed live"))

    def test_collide_dead_fake_fails(self):
        """A dead collision mapper leaves no-false-edge unproven."""
        ready = list(range(6, 156))
        fake = [1000, 1001, 1002]
        live = [live_line(pid) for pid in ready]
        live.append("pid=1000 alive=0 evidence=esrch")
        live += [f"pid={pid} alive=1 comm=sleep maps=1" for pid in fake[1:]]
        with tempfile.TemporaryDirectory(prefix="p11scope c1b live ") as tmp:
            obs = Path(tmp)
            write_obs(obs, "collide", ready, ready, live, fake=fake,
                      losses={"identity_mismatch": 150})
            result = run_judge(obs, "collide")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(result.record["dead_fake"], [1000])
        self.assertFalse(check_ok(result.record, "every collision mapper stayed live"))

    def test_overlay_departed_excluded(self):
        """Overlay shares the universal-claim exclusion with cap."""
        ready = list(range(6, 306))
        victim = ready[100]
        edged = [pid for pid in ready if pid != victim]
        live = [f"pid={victim} alive=0 evidence=esrch"]
        live += [live_line(pid) for pid in edged]
        with tempfile.TemporaryDirectory(prefix="p11scope c1b live ") as tmp:
            obs = Path(tmp)
            write_obs(obs, "overlay", ready, edged, live)
            result = run_judge(obs, "overlay")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(result.record["missing"], [])
        self.assertEqual([r["pid"] for r in result.record["departed"]], [victim])


if __name__ == "__main__":
    unittest.main(verbosity=2)

