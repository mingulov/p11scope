#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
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
              losses=None, retired=(), stderr_line="pass 9 maps-matched 299",
              live_pre_lines=None, edge_states=None, members=None, callextra=(),
              extra_paths=(), module_extra_paths=(), departed_use=None):
    """Write a minimal synthetic observation directory for one cell.

    ready: READY pids; edged: pids with a provider edge; live_lines:
    <cell>.liveness (post-observer) lines or None for no file;
    live_pre_lines: <cell>.liveness.pre lines or None; fake: collide fake
    pids; edge_states: pid -> mapping state override (default mapped);
    members: inspect processes rows (default none); callextra: pids with
    a caller row but no edge; extra_paths: appended to the paths file;
    module_extra_paths: appended to m0's paths (bind cell);
    departed_use: m0's folded aggregate (default none).
    """
    (obs / f"{cell}.nprocs").write_text("501\n", encoding="utf-8")
    (obs / f"{cell}.rc").write_text("inspect rc=0\ninventory rc=0\n", encoding="utf-8")
    (obs / f"{cell}.ready").write_text(
        "".join(f"READY pid={pid}\n" for pid in sorted(ready)), encoding="utf-8"
    )
    (obs / f"{cell}.paths").write_text(
        "".join(f"{p}\n" for p in [PROVIDER, *extra_paths]), encoding="utf-8"
    )
    edge_states = edge_states or {}
    callers = [
        {"id": f"c{pid}", "pid": pid, "retired": pid in retired}
        for pid in sorted(set(edged) | set(callextra))
    ]
    modules = [{"id": "m0", "paths": [PROVIDER, *module_extra_paths],
                "departed_use": departed_use}]
    edges = [
        {"caller": f"c{pid}", "module": "m0",
         "mapping": {"state": edge_states.get(pid, "mapped"), "evidence": "maps_match",
                     **({"reason": "member was not scanned this pass; the mapping is neither confirmed nor refuted"}
                        if edge_states.get(pid) == "uncertain" else {})}}
        for pid in sorted(edged)
    ]
    notes = []
    if gaps is None:
        gaps = []
        notes = [{"kind": "attribution_complete", "subject": "discovery capped",
                  "reason": "attribution complete: all examined"}]
    (obs / f"{cell}.json").write_text(
        json.dumps({"callers": callers, "modules": modules, "edges": edges, "gaps": gaps, "notes": notes}),
        encoding="utf-8",
    )
    if scan is None:
        scan = {"status": "complete", "enumerated": 501, "limit": 64, "deep_scanned": 4,
                "maps_matched": 299, "unexamined": 0, "unexamined_objects": 0,
                "snapshots_unavailable": 0, "attribution_losses": losses or {}}
    (obs / f"{cell}.inspect.json").write_text(
        json.dumps({"scan": scan, "skipped": [], "processes": members or []}),
        encoding="utf-8",
    )
    (obs / f"{cell}.stderr").write_text(stderr_line + "\n", encoding="utf-8")
    if live_lines is not None:
        (obs / f"{cell}.liveness").write_text(
            "".join(line + "\n" for line in live_lines), encoding="utf-8"
        )
    if live_pre_lines is not None:
        (obs / f"{cell}.liveness.pre").write_text(
            "".join(line + "\n" for line in live_pre_lines), encoding="utf-8"
        )
    if fake:
        (obs / "collide.fake").write_text(
            "".join(f"{pid}\n" for pid in sorted(fake)), encoding="utf-8"
        )


def live_line(pid, comm="gated"):
    return f"pid={pid} alive=1 comm={comm} maps=1"


def folded_use(pids, mapped=True, saturated=False, dropped=0):
    """A departed_use aggregate folding pids (mapped or uncertain)."""
    n = len(pids)
    return {
        "callers": n,
        "edges": n,
        "mapping": {"state": {"mapped": n if mapped else 0, "ended": 0,
                              "uncertain": 0 if mapped else n}},
        "identities": [{"caller": f"c{pid}", "pid": pid} for pid in pids],
        "identities_saturated": saturated,
        "identities_dropped": dropped,
    }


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
        """Dead in both probes and absent everywhere: invisible, excluded."""
        ready = list(range(6, 306))
        victim = ready[100]
        edged = [pid for pid in ready if pid != victim]
        dead = f"pid={victim} alive=0 evidence=esrch"
        live = [dead] + [live_line(pid) for pid in edged]
        pre = [dead] + [live_line(pid) for pid in edged]
        with tempfile.TemporaryDirectory(prefix="p11scope c1b live ") as tmp:
            obs = Path(tmp)
            write_obs(obs, "cap", ready, edged, live, live_pre_lines=pre)
            result = run_judge(obs, "cap")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(result.record["missing"], [])
        self.assertEqual(result.record["departed"],
                         [{"pid": victim, "pre": "reaped", "post": "reaped"}])
        self.assertTrue(check_ok(result.record, "every fixture pid"))
        self.assertTrue(check_has(result.record, "live or attributed"))
        self.assertIn("VERDICT: PASS", result.stdout)

    def test_live_but_missed_caller_fails(self):
        """A live caller without an edge is still a miss, never excluded."""
        ready = list(range(6, 306))
        victim = ready[100]
        edged = [pid for pid in ready if pid != victim]
        live = [live_line(pid) for pid in ready]
        pre = [live_line(pid) for pid in ready]
        with tempfile.TemporaryDirectory(prefix="p11scope c1b live ") as tmp:
            obs = Path(tmp)
            write_obs(obs, "cap", ready, edged, live, live_pre_lines=pre)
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
        pre = [live_line(pid) for pid in ready]
        with tempfile.TemporaryDirectory(prefix="p11scope c1b live ") as tmp:
            obs = Path(tmp)
            write_obs(obs, "cap", ready, edged, live, live_pre_lines=pre)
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
        pre = [live_line(pid) for pid in ready]
        with tempfile.TemporaryDirectory(prefix="p11scope c1b live ") as tmp:
            obs = Path(tmp)
            write_obs(obs, "cap", ready, edged, live, live_pre_lines=pre)
            result = run_judge(obs, "cap")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(result.record["suspects"],
                         [{"pid": victim, "comm": "bash", "want_comm": "gated"}])
        self.assertFalse(check_ok(result.record, "no pid-slot reuse"))

    def test_zombie_unmapped_excluded(self):
        """Zombie in both probes (dead before any observation): excluded."""
        ready = list(range(6, 306))
        victim = ready[100]
        edged = [pid for pid in ready if pid != victim]
        zombie = f"pid={victim} alive=1 comm=gated maps=0 evidence=alive_unmapped"
        live = [live_line(pid) for pid in edged] + [zombie]
        pre = [live_line(pid) for pid in edged] + [zombie]
        with tempfile.TemporaryDirectory(prefix="p11scope c1b live ") as tmp:
            obs = Path(tmp)
            write_obs(obs, "cap", ready, edged, live, live_pre_lines=pre)
            result = run_judge(obs, "cap")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(result.record["missing"], [])
        self.assertEqual(result.record["departed"],
                         [{"pid": victim, "pre": "unmapped", "post": "unmapped"}])

    def test_mass_departure_breaks_live_floor(self):
        """Ten departures name every pid and fail the scenario floor."""
        ready = list(range(6, 306))
        dead = ready[:10]
        edged = [pid for pid in ready if pid not in dead]
        lines = [f"pid={pid} alive=0 evidence=esrch" for pid in dead]
        live = lines + [live_line(pid) for pid in edged]
        pre = lines + [live_line(pid) for pid in edged]
        with tempfile.TemporaryDirectory(prefix="p11scope c1b live ") as tmp:
            obs = Path(tmp)
            write_obs(obs, "cap", ready, edged, live, live_pre_lines=pre)
            result = run_judge(obs, "cap")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(result.record["missing"], [])
        self.assertEqual(len(result.record["departed"]), 10)
        self.assertFalse(check_has(result.record, "live or attributed"))

    def test_malformed_liveness_fails_loud(self):
        """A corrupt liveness file fails the cell, never degrades silently."""
        ready = list(range(6, 306))
        live = [live_line(pid) for pid in ready]
        live.append("pid=600 alive=2 evidence=esrch")
        pre = [live_line(pid) for pid in ready]
        with tempfile.TemporaryDirectory(prefix="p11scope c1b live ") as tmp:
            obs = Path(tmp)
            write_obs(obs, "cap", ready, ready, live, live_pre_lines=pre)
            result = run_judge(obs, "cap")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(result.record["liveness"], "malformed")
        self.assertFalse(check_ok(result.record, "liveness file malformed"))

    def test_malformed_pre_liveness_fails_loud(self):
        """A corrupt pre-observer file fails the cell just like post."""
        ready = list(range(6, 306))
        live = [live_line(pid) for pid in ready]
        pre = [live_line(pid) for pid in ready]
        pre.append("pid=600 alive=2 evidence=esrch")
        with tempfile.TemporaryDirectory(prefix="p11scope c1b live ") as tmp:
            obs = Path(tmp)
            write_obs(obs, "cap", ready, ready, live, live_pre_lines=pre)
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
        pre = [live_line(pid) for pid in ready]
        with tempfile.TemporaryDirectory(prefix="p11scope c1b live ") as tmp:
            obs = Path(tmp)
            write_obs(obs, "deleted", ready, kept, live, live_pre_lines=pre,
                      scan=scan, gaps=gaps)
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
        pre = [live_line(pid) for pid in ready]
        pre += [f"pid={pid} alive=1 comm=sleep maps=1" for pid in fake]
        with tempfile.TemporaryDirectory(prefix="p11scope c1b live ") as tmp:
            obs = Path(tmp)
            write_obs(obs, "collide", ready, ready, live, live_pre_lines=pre,
                      fake=fake, losses={"identity_mismatch": 150})
            result = run_judge(obs, "collide")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(result.record["dead_fake"], [1000])
        self.assertFalse(check_ok(result.record, "every collision mapper stayed live"))

    def test_overlay_departed_excluded(self):
        """Overlay shares the universal-claim exclusion with cap."""
        ready = list(range(6, 306))
        victim = ready[100]
        edged = [pid for pid in ready if pid != victim]
        dead = f"pid={victim} alive=0 evidence=esrch"
        live = [dead] + [live_line(pid) for pid in edged]
        pre = [dead] + [live_line(pid) for pid in edged]
        with tempfile.TemporaryDirectory(prefix="p11scope c1b live ") as tmp:
            obs = Path(tmp)
            write_obs(obs, "overlay", ready, edged, live, live_pre_lines=pre)
            result = run_judge(obs, "overlay")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(result.record["missing"], [])
        self.assertEqual([r["pid"] for r in result.record["departed"]], [victim])

    def test_observed_departed_with_uncertain_edge_fails(self):
        """The sm1-254 shape: caller row + uncertain edge + inspect member.

        A departed pid the product observed (unretired caller, uncertain
        maps_match edge, maps_matched inspect row) is an observed miss,
        never excludable — post-observer death proves nothing about
        pre-enumeration invisibility (Devin fix2 #2, killing test ii).
        """
        ready = list(range(6, 306))
        victim = ready[100]
        edged = [pid for pid in ready if pid != victim]
        live = [f"pid={victim} alive=0 evidence=esrch"]
        live += [live_line(pid) for pid in edged]
        pre = [live_line(pid) for pid in ready]
        members = [{"pid": victim, "status": "maps_matched"}]
        with tempfile.TemporaryDirectory(prefix="p11scope c1b live ") as tmp:
            obs = Path(tmp)
            write_obs(obs, "cap", ready, ready, live, live_pre_lines=pre,
                      edge_states={victim: "uncertain"}, members=members)
            result = run_judge(obs, "cap")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(result.record["missing"], [victim])
        self.assertEqual(result.record["departed"], [])
        observed = {o["pid"]: o["kinds"] for o in result.record["observed"]}
        self.assertIn(victim, observed)
        self.assertTrue({"caller", "edge", "member"} <= set(observed[victim]),
                        observed[victim])

    def test_observed_departed_caller_without_edge_fails(self):
        """An unretired caller row vetoes exclusion even with no edge.

        The caller row proves the product observed the pid; post-death
        cannot un-observe it (Devin fix2 #2, killing test i).
        """
        ready = list(range(6, 306))
        victim = ready[100]
        edged = [pid for pid in ready if pid != victim]
        live = [f"pid={victim} alive=0 evidence=esrch"]
        live += [live_line(pid) for pid in edged]
        pre = [live_line(pid) for pid in ready]
        with tempfile.TemporaryDirectory(prefix="p11scope c1b live ") as tmp:
            obs = Path(tmp)
            write_obs(obs, "cap", ready, edged, live, live_pre_lines=pre,
                      callextra=[victim])
            result = run_judge(obs, "cap")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(result.record["missing"], [victim])
        self.assertEqual(result.record["departed"], [])

    def test_observed_pre_dead_post_dead_vetoes_exclusion(self):
        """Dead in both probes but present in records: vetoed, FAIL.

        Pre+post death cannot exclude a pid the product observed (here
        a caller row + uncertain edge + member: reuse-shaped evidence).
        The veto, not the probes, has the last word.
        """
        ready = list(range(6, 306))
        victim = ready[100]
        dead = f"pid={victim} alive=0 evidence=esrch"
        live = [dead] + [live_line(pid) for pid in ready if pid != victim]
        pre = [dead] + [live_line(pid) for pid in ready if pid != victim]
        members = [{"pid": victim, "status": "maps_matched"}]
        with tempfile.TemporaryDirectory(prefix="p11scope c1b live ") as tmp:
            obs = Path(tmp)
            write_obs(obs, "cap", ready, ready, live, live_pre_lines=pre,
                      edge_states={victim: "uncertain"}, members=members)
            result = run_judge(obs, "cap")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(result.record["missing"], [victim])
        self.assertEqual(result.record["departed"], [])
        observed = {o["pid"]: o["kinds"] for o in result.record["observed"]}
        self.assertIn(victim, observed)

    def test_departure_during_observation_fails(self):
        """Alive pre-observer, dead post-observer, absent everywhere: FAIL.

        The death cannot be ordered before enumeration — no typed
        pre-enumeration record of invisibility exists — so the run
        must fail named, never pass by exclusion.
        """
        ready = list(range(6, 306))
        victim = ready[100]
        edged = [pid for pid in ready if pid != victim]
        live = [f"pid={victim} alive=0 evidence=esrch"]
        live += [live_line(pid) for pid in edged]
        pre = [live_line(pid) for pid in ready]
        with tempfile.TemporaryDirectory(prefix="p11scope c1b live ") as tmp:
            obs = Path(tmp)
            write_obs(obs, "cap", ready, edged, live, live_pre_lines=pre)
            result = run_judge(obs, "cap")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(result.record["missing"], [victim])
        self.assertEqual(result.record["departed"], [])
        unproven = {u["pid"]: u for u in result.record["unproven"]}
        self.assertIn(victim, unproven)

    def test_zombie_during_observation_fails(self):
        """Alive pre-observer, zombie post-observer, edgeless: FAIL.

        A zombie is dead but its death is unordered relative to
        enumeration; only a pre-observer zombie (dead before any
        observation) is excludable.
        """
        ready = list(range(6, 306))
        victim = ready[100]
        edged = [pid for pid in ready if pid != victim]
        live = [live_line(pid) for pid in edged]
        live.append(f"pid={victim} alive=1 comm=gated maps=0 evidence=alive_unmapped")
        pre = [live_line(pid) for pid in ready]
        with tempfile.TemporaryDirectory(prefix="p11scope c1b live ") as tmp:
            obs = Path(tmp)
            write_obs(obs, "cap", ready, edged, live, live_pre_lines=pre)
            result = run_judge(obs, "cap")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(result.record["missing"], [victim])
        self.assertEqual(result.record["departed"], [])

    def test_mapped_then_departed_counts_as_attributed(self):
        """Folded-mapped callers count: the aggregate proves the claim.

        Five callers attributed, then dead mid-run and folded (no live
        rows; departed_use proves every folded edge was mapped) keep the
        cell green: missing is empty and the floor counts them via
        credit (Devin fix2 #2 test iii in folded form, fix3 #3).
        """
        ready = list(range(6, 306))
        dead = ready[:5]
        edged = [pid for pid in ready if pid not in dead]
        live = [f"pid={pid} alive=0 evidence=esrch" for pid in dead]
        live += [live_line(pid) for pid in edged]
        pre = [live_line(pid) for pid in ready]
        members = [{"pid": pid, "status": "maps_matched"} for pid in dead]
        du = folded_use(dead, mapped=True)
        with tempfile.TemporaryDirectory(prefix="p11scope c1b live ") as tmp:
            obs = Path(tmp)
            write_obs(obs, "cap", ready, edged, live, live_pre_lines=pre,
                      members=members, departed_use=du)
            result = run_judge(obs, "cap")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(result.record["missing"], [])
        self.assertEqual(result.record["credited"], dead)
        self.assertTrue(check_has(result.record, "live or attributed"))

    def test_mapped_edge_with_post_death_passes_narrow_window(self):
        """Live mapped edge + post-observer death: attributed, pass.

        Death after the final render (narrow window before the
        post-probe) leaves the rows live: the mapped edge proves the
        claim directly, no fold involved.
        """
        ready = list(range(6, 306))
        victim = ready[100]
        live = [f"pid={victim} alive=0 evidence=esrch"]
        live += [live_line(pid) for pid in ready if pid != victim]
        pre = [live_line(pid) for pid in ready]
        with tempfile.TemporaryDirectory(prefix="p11scope c1b live ") as tmp:
            obs = Path(tmp)
            write_obs(obs, "cap", ready, ready, live, live_pre_lines=pre)
            result = run_judge(obs, "cap")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(result.record["missing"], [])

    def test_folded_uncertain_vetoes_exclusion(self):
        """A folded-uncertain pid is observed, never excludable (fix3 #3).

        No live rows, no member row (isolating the departed kind): the
        folded identity alone vetoes, and the uncertain aggregate
        denies credit. Dead in both probes yet still missing.
        """
        ready = list(range(6, 306))
        victim = ready[100]
        edged = [pid for pid in ready if pid != victim]
        dead = f"pid={victim} alive=0 evidence=esrch"
        live = [dead] + [live_line(pid) for pid in edged]
        pre = [dead] + [live_line(pid) for pid in edged]
        du = folded_use([victim], mapped=False)
        with tempfile.TemporaryDirectory(prefix="p11scope c1b live ") as tmp:
            obs = Path(tmp)
            write_obs(obs, "cap", ready, edged, live, live_pre_lines=pre,
                      departed_use=du)
            result = run_judge(obs, "cap")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(result.record["missing"], [victim])
        self.assertEqual(result.record["departed"], [])
        self.assertEqual(result.record["credited"], [])
        observed = {o["pid"]: o["kinds"] for o in result.record["observed"]}
        self.assertEqual(observed.get(victim), ["departed"])

    def test_saturated_fold_disables_exclusions(self):
        """Dropped folded identities veto everything (fix3 #3).

        identities_dropped > 0 means identities[] is incomplete: a
        dead-both-absent pid might be a dropped folded caller, so no
        exclusion is sound. Strict + loud.
        """
        ready = list(range(6, 306))
        victim = ready[100]
        edged = [pid for pid in ready if pid != victim]
        dead = f"pid={victim} alive=0 evidence=esrch"
        live = [dead] + [live_line(pid) for pid in edged]
        pre = [dead] + [live_line(pid) for pid in edged]
        du = folded_use([9999], mapped=True, dropped=1)
        with tempfile.TemporaryDirectory(prefix="p11scope c1b live ") as tmp:
            obs = Path(tmp)
            write_obs(obs, "cap", ready, edged, live, live_pre_lines=pre,
                      departed_use=du)
            result = run_judge(obs, "cap")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(result.record["missing"], [victim])
        self.assertEqual(result.record["departed"], [])
        self.assertTrue(result.record["veto_saturated"])
        self.assertIn("exclusions disabled", result.stdout)

    def test_read_error_never_excludes(self):
        """A failed maps read is strictness, never a departure (hy4f F5).

        alive=1 with maps=error (transient /proc failure, not a zombie)
        cannot prove unmappability: the pid is judged strictly, and a
        missing edge still fails.
        """
        ready = list(range(6, 306))
        victim = ready[100]
        edged = [pid for pid in ready if pid != victim]
        live = [live_line(pid) for pid in edged]
        live.append(f"pid={victim} alive=1 comm=gated maps=error evidence=maps_read_error")
        pre = [live_line(pid) for pid in ready]
        with tempfile.TemporaryDirectory(prefix="p11scope c1b live ") as tmp:
            obs = Path(tmp)
            write_obs(obs, "cap", ready, edged, live, live_pre_lines=pre)
            result = run_judge(obs, "cap")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(result.record["missing"], [victim])
        self.assertEqual(result.record["liveness"], "present")
        self.assertEqual(result.record["departed"], [])

    def test_bind_departed_excluded(self):
        """Bind shares cap's invisible-departure exclusion (hy4f F3)."""
        ready = list(range(6, 306))
        victim = ready[100]
        edged = [pid for pid in ready if pid != victim]
        dead = f"pid={victim} alive=0 evidence=esrch"
        live = [dead] + [live_line(pid) for pid in edged]
        pre = [dead] + [live_line(pid) for pid in edged]
        bindpath = "/wl/bindmnt/libsofthsm2.so"
        with tempfile.TemporaryDirectory(prefix="p11scope c1b live ") as tmp:
            obs = Path(tmp)
            write_obs(obs, "bind", ready, edged, live, live_pre_lines=pre,
                      extra_paths=[bindpath], module_extra_paths=[bindpath])
            result = run_judge(obs, "bind")
        self.assertEqual(result.record["missing"], [])
        self.assertEqual([r["pid"] for r in result.record["departed"]], [victim])

    def test_collide_caller_departure_excluded(self):
        """Collide callers share the exclusion; fakes still need life (F3)."""
        ready = list(range(6, 156))
        victim = ready[10]
        edged = [pid for pid in ready if pid != victim]
        fake = [1000, 1001, 1002]
        dead = f"pid={victim} alive=0 evidence=esrch"
        live = [dead] + [live_line(pid) for pid in edged]
        live += [f"pid={pid} alive=1 comm=sleep maps=1" for pid in fake]
        pre = [dead] + [live_line(pid) for pid in edged]
        pre += [f"pid={pid} alive=1 comm=sleep maps=1" for pid in fake]
        with tempfile.TemporaryDirectory(prefix="p11scope c1b live ") as tmp:
            obs = Path(tmp)
            write_obs(obs, "collide", ready, edged, live, live_pre_lines=pre,
                      fake=fake, losses={"identity_mismatch": 150})
            result = run_judge(obs, "collide")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(result.record["missing"], [])
        self.assertEqual(result.record["dead_fake"], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)

