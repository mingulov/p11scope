#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Cell judge for scripts/qualify-inventory-c1b.sh (C1b capped-discovery cells).

This is the exact production entry the live cell reaches: the script calls
`python3 -I scripts/qualify_c1b_judge.py OBS CELLS...` and exits nonzero
when any check fails. The regression twins
(tests/python/test_qualify_c1b_judge.py) drive `judge_cell` on synthetic
observation directories and assert on the typed verdict record.

Liveness reckoning (lane v072-live-misses, miss 1): a fixture caller that
exits between its READY line and the inventory pass is invisible to the
observer — it is never enumerated, so no member record, loss, or gap names
it, and "attribution complete" still holds over the live-enumerated set.
The `--inner` section therefore probes every READY pid (plus the collide
fake-mapper pids) after the inventory leg, while the namespace still holds
the workload, and writes `<cell>.liveness`, one typed line per pid:

    pid=600 alive=0 evidence=esrch
    pid=601 alive=1 comm=gated maps=1
    pid=602 alive=1 comm=gated maps=0 evidence=alive_unmapped

A departed caller (reaped, or alive but unmapped and therefore
unenumerable) is excluded from the universal attribution claims
(cap/bind/overlay/collide-mapped) as a named, typed record — never
silently. Non-attribution claims need live witnesses: a departed doomed
caller (`deleted`) or fake mapper (`collide`) fails its cell, because a
dead process proves nothing about non-registration. An alive pid whose
comm is not the fixture's (`gated` for callers, `sleep` for fake mappers)
is pid-slot reuse and fails loudly. With no liveness file (evidence that
predates the probe) the judge falls back to today's strict READY-set
semantics and says so; old evidence is never retroactively absolved.
"""

import argparse
import json
import re
import sys
from pathlib import Path

CALLER_COMM = "gated"
FAKE_COMM = "sleep"

# A fixture death between READY and the observer is tolerated the way the
# inner script tolerates stragglers (at most 1%): the live set must still
# field a full team, and every departure is individually named above.
LIVE_FLOOR = {"cap": 297, "bind": 297, "overlay": 297, "collide": 149}


class LivenessError(ValueError):
    """A malformed liveness file: the harness, not the observer, is at fault."""


def parse_liveness(text):
    """Parse `<cell>.liveness` into {pid: record}; malformed lines fail loud."""
    records = {}
    for lineno, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        fields = {}
        for token in line.split():
            if "=" not in token:
                raise LivenessError(f"line {lineno}: token without '=': {token!r}")
            key, _, value = token.partition("=")
            if not key or not value or key in fields:
                raise LivenessError(f"line {lineno}: bad token: {token!r}")
            fields[key] = value
        unknown = set(fields) - {"pid", "alive", "comm", "maps", "evidence"}
        if unknown:
            raise LivenessError(f"line {lineno}: unknown fields: {sorted(unknown)}")
        try:
            pid = int(fields.get("pid", ""))
        except ValueError:
            raise LivenessError(f"line {lineno}: bad pid: {fields.get('pid')!r}")
        if pid in records:
            raise LivenessError(f"line {lineno}: duplicate pid {pid}")
        alive = fields.get("alive")
        if alive == "0":
            if fields.get("evidence") != "esrch":
                raise LivenessError(f"line {lineno}: reaped pid {pid} needs evidence=esrch")
            records[pid] = {"pid": pid, "state": "reaped", "evidence": "esrch"}
        elif alive == "1":
            if fields.get("maps") == "1":
                if "comm" not in fields:
                    raise LivenessError(f"line {lineno}: live pid {pid} needs comm")
                records[pid] = {"pid": pid, "state": "live", "comm": fields["comm"]}
            elif fields.get("maps") == "0":
                if fields.get("evidence") != "alive_unmapped":
                    raise LivenessError(
                        f"line {lineno}: unmapped pid {pid} needs evidence=alive_unmapped"
                    )
                comm = fields.get("comm", "?")
                records[pid] = {
                    "pid": pid,
                    "state": "unmapped",
                    "comm": comm,
                    "evidence": "alive_unmapped",
                }
            else:
                raise LivenessError(f"line {lineno}: live pid {pid} needs maps=0|1")
        else:
            raise LivenessError(f"line {lineno}: pid {pid} needs alive=0|1")
    return records


class Judge:
    """One cell's checks: prints the human lines, keeps the typed record."""

    def __init__(self, obs, cell):
        self.obs = obs
        self.cell = cell
        self.record = {"cell": cell, "checks": [], "departed": [], "suspects": []}
        self.failed = False

    def emit(self, line):
        print(line)

    def check(self, ok, what):
        self.failed |= not ok
        self.record["checks"].append({"name": what, "ok": bool(ok)})
        self.emit(f"  [{'ok' if ok else 'FAIL'}] {what}")

    def reckon(self, ready, fake=()):
        """Split READY (+ fake) pids into live/departed/suspect; emit the block.

        Returns (live_ready, live_fake). Without a liveness file every pid
        is judged live (strict READY-set semantics) and the fallback is
        printed. A malformed file fails the cell.
        """
        path = self.obs / f"{self.cell}.liveness"
        if not path.exists():
            self.emit("  liveness: no file; judging the READY set strictly")
            self.record["liveness"] = "absent-strict"
            return set(ready), set(fake)
        try:
            records = parse_liveness(path.read_text())
        except LivenessError as exc:
            self.check(False, f"liveness file malformed: {exc}")
            self.record["liveness"] = "malformed"
            return set(ready), set(fake)
        live_ready, live_fake = set(), set()
        unprobed = []
        for pid, want_comm, live_set in (
            *[(pid, CALLER_COMM, live_ready) for pid in ready],
            *[(pid, FAKE_COMM, live_fake) for pid in fake],
        ):
            rec = records.get(pid)
            if rec is None:
                # The probe never reported this pid: no evidence, so no
                # exclusion — it stays in the live set and is judged
                # strictly. Loudly noted, never silent.
                unprobed.append(pid)
                live_set.add(pid)
            elif rec["state"] == "live":
                if rec["comm"] != want_comm:
                    self.record["suspects"].append(
                        {"pid": pid, "comm": rec["comm"], "want_comm": want_comm}
                    )
                else:
                    live_set.add(pid)
            else:
                self.record["departed"].append(rec)
        n_live = len(live_ready) + len(live_fake)
        n_dep = len(self.record["departed"])
        n_sus = len(self.record["suspects"])
        self.emit(f"  liveness: {n_live} live, {n_dep} departed, {n_sus} suspect")
        for rec in sorted(self.record["departed"], key=lambda r: r["pid"]):
            self.emit(f"  departed: pid={rec['pid']} {rec['state']} ({rec['evidence']})")
        for sus in sorted(self.record["suspects"], key=lambda r: r["pid"]):
            self.emit(
                f"  suspect: pid={sus['pid']} alive as comm={sus['comm']}, "
                f"want {sus['want_comm']} (pid-slot reuse?)"
            )
        if unprobed:
            self.emit(
                f"  liveness: {len(unprobed)} pids unprobed, judged strictly: "
                f"{sorted(unprobed)[:10]}"
            )
        self.record["liveness"] = "present"
        self.record["unprobed"] = sorted(unprobed)
        return live_ready, live_fake

    def check_suspects(self, suspects):
        self.check(
            not suspects,
            "no pid-slot reuse among fixture pids"
            + (f" (suspect: {sorted(s['pid'] for s in suspects)[:10]})" if suspects else ""),
        )


def judge_cell(obs, cell):
    """Judge one cell; return (failed, record). Prints the cell's lines."""
    judge = Judge(obs, cell)
    judge.emit(f"cell {cell}: {(obs / f'{cell}.nprocs').read_text().strip()} processes in the namespace")
    rc = (obs / f"{cell}.rc").read_text()
    judge.check("inventory rc=0" in rc, f"exit codes: {rc.split()}")
    ready = {int(m) for m in re.findall(r"READY pid=(\d+)", (obs / f"{cell}.ready").read_text())}
    paths = (obs / f"{cell}.paths").read_text().split()
    doc = json.loads((obs / f"{cell}.json").read_text())
    inspect = json.loads((obs / f"{cell}.inspect.json").read_text())
    callers = {c["id"]: c for c in doc["callers"] if not c["retired"]}
    modules = {m["id"]: m for m in doc["modules"]}
    by_pid = {c["pid"]: cid for cid, c in callers.items()}
    edges = {}
    for e in doc["edges"]:
        if e["caller"] in callers:
            edges.setdefault(callers[e["caller"]]["pid"], []).append(e)

    def provider_edge(pid):
        return [e for e in edges.get(pid, ())
                if e["mapping"]["state"] == "mapped"
                and any(p in paths for p in modules[e["module"]]["paths"])]

    gaps = doc["gaps"]
    capped = [g for g in gaps if g["subject"] == "discovery capped"]
    scan = inspect.get("scan", {})
    judge.emit(f"  inspect scan: { {k: scan.get(k) for k in ('status', 'enumerated', 'limit', 'deep_scanned', 'maps_matched', 'unexamined', 'unexamined_objects', 'snapshots_unavailable')} }")
    if scan.get("status") == "partial":
        skipped = inspect.get("skipped") or []
        judge.emit(f"  inspect skipped ({len(skipped)}): {[(entry.get('pid'), entry.get('subject'), (entry.get('reason') or '')[:160]) for entry in skipped[:25]]}")
        members = inspect.get("processes") or []
        tally = {}
        for member in members:
            tally[member.get("status")] = tally.get(member.get("status"), 0) + 1
        judge.emit(f"  inspect member statuses: {tally}")
        blamed = [(member.get("pid"), member.get("status"), (member.get("reason") or "")[:160]) for member in members if member.get("status") not in ("scanned", "maps_matched", "exited")]
        judge.emit(f"  inspect unattributed members ({len(blamed)}): {blamed[:25]}")
    judge.emit(f"  losses: {scan.get('attribution_losses')}")
    last = [line for line in (obs / f"{cell}.stderr").read_text().splitlines() if "maps-matched" in line]
    judge.emit(f"  last pass: {last[-1] if last else 'none'}")
    for g in capped:
        judge.emit(f"  gap: {g['subject']}: {g['reason'][:160]}")
    fake = set()
    if cell == "collide":
        fake = {int(x) for x in (obs / "collide.fake").read_text().split()}
    live, live_fake = judge.reckon(ready, fake)
    present = judge.record["liveness"] == "present"
    if present:
        judge.check_suspects(judge.record["suspects"])
    judge.record["ready"] = sorted(ready)
    judge.record["live"] = sorted(live)
    floor = LIVE_FLOOR.get(cell)
    if cell in ("cap", "bind"):
        missing = sorted(pid for pid in live if not provider_edge(pid))
        judge.record["missing"] = missing
        judge.check(len(ready) >= 297, f"{len(ready)} fixture callers ready (want 300; at most 1% stragglers, named in the load log)")
        if present:
            judge.check(len(live) >= floor, f"{len(live)} fixture callers live after the observer (want 300; {len(judge.record['departed'])} departed, named above)")
        judge.check(not missing, f"every fixture pid is a caller with a mapped provider edge (missing {len(missing)}: {missing[:10]})"
                  + (f" ({len(judge.record['departed'])} departed excluded: {sorted(r['pid'] for r in judge.record['departed'])[:10]})" if judge.record["departed"] else ""))
        # A capped loss that names only processes outside the fixture (the
        # namespace-init pid 1 mapping an object no deep scan examined that
        # pass) is honest coverage disclosure, not a caller miss: tolerate
        # it only when every fixture caller kept its mapped edge, no
        # maps-attribution gap names a live fixture pid, and no scope-level
        # maps-attribution loss exists. The missing-caller and
        # evidence-count checks above stay strict.
        maps_pids = {g.get("pid") for g in gaps if g["subject"] == "maps attribution" and g.get("pid") is not None}
        scope_maps_loss = any(g["subject"] == "maps attribution" and g.get("pid") is None for g in gaps)
        complete = all(g["reason"].startswith("attribution complete") for g in capped) and capped
        tolerated = (not missing and not (maps_pids & live) and not scope_maps_loss and capped
                     and not complete)
        judge.check(complete or tolerated,
              "discovery capped reads 'attribution complete' (no unexamined loss)"
              + (" (only non-fixture pids unexamined)" if tolerated else ""))
        judge.check(scan.get("status") == "complete", f"inspect scan status complete (got {scan.get('status')})")
        judge.check((scan.get("maps_matched") or 0) >= 290, f"inspect maps_matched >= 290 (got {scan.get('maps_matched')})")
        evidence = [e["mapping"].get("evidence") for pid in live for e in provider_edge(pid)]
        judge.check(evidence.count("maps_match") >= 290, f"{evidence.count('maps_match')} edges by maps_match, {evidence.count('deep_scan')} by deep_scan")
        if cell == "bind":
            bound = [p for p in paths if "bindmnt" in p][0]
            via_bind = [m for m in modules.values() if bound in m["paths"]]
            judge.check(bool(via_bind) and all(paths[0] in m["paths"] for m in via_bind),
                  "the bind path and the original path name one module (one dev/ino)")
    if cell == "deleted":
        kept = 100
        have = sorted(pid for pid in ready if provider_edge(pid))
        dead_doomed = sorted(pid for pid in sorted(ready)[kept:] if pid not in live)
        dead_kept = sorted(pid for pid in sorted(ready)[:kept] if pid not in live)
        judge.record["missing"] = []
        judge.check(len(ready) >= 149, f"{len(ready)} fixture callers ready (want 150)")
        if present:
            judge.check(not dead_doomed, f"every doomed caller stayed live (exited {len(dead_doomed)}: {dead_doomed[:10]}); non-registration unproven")
        judge.check(len(have) == kept, f"{len(have)} callers registered with an edge to the surviving name (want {kept})"
                  + (f" (departed kept: {dead_kept[:10]})" if dead_kept else ""))
        # The doomed callers started last: the highest 50 READY pids.
        doomed = sorted(ready)[kept:]
        judge.check(not [pid for pid in doomed if pid in by_pid],
              f"none of the {len(doomed)} callers mapping only the unlinked name registered")
        losses = scan.get("attribution_losses") or {}
        judge.check(losses.get("deleted_mapping") == 50, f"deleted_mapping losses {losses.get('deleted_mapping')} (want 50)")
        judge.check(scan.get("status") != "complete", "scan status is not complete")
        judge.check(any(g["subject"] == "maps attribution" and "deleted_mapping" in g["reason"] for g in gaps),
              "a 'maps attribution' gap names deleted_mapping")
    if cell == "overlay":
        missing = sorted(pid for pid in live if not provider_edge(pid))
        judge.record["missing"] = missing
        judge.check(len(ready) >= 297, f"{len(ready)} fixture callers ready (want 300)")
        if present:
            judge.check(len(live) >= floor, f"{len(live)} fixture callers live after the observer (want 300; {len(judge.record['departed'])} departed, named above)")
        judge.check(not missing, f"every ready caller through the overlay has a provider edge (missing {len(missing)}: {missing[:10]})"
                  + (f" ({len(judge.record['departed'])} departed excluded: {sorted(r['pid'] for r in judge.record['departed'])[:10]})" if judge.record["departed"] else ""))
        losses = scan.get("attribution_losses") or {}
        judge.check(not losses.get("identity_mismatch") and not losses.get("map_files_unavailable"),
              f"no identity loss (identity_mismatch {losses.get('identity_mismatch')}, map_files_unavailable {losses.get('map_files_unavailable')})")
        judge.check((scan.get("maps_matched") or 0) >= len(ready) - 1, f"inspect maps_matched {scan.get('maps_matched')}")
    if cell == "collide":
        mapped = sorted(pid for pid in live if provider_edge(pid))
        dead_fake = sorted(pid for pid in fake if pid not in live_fake)
        judge.record["missing"] = sorted(pid for pid in live if not provider_edge(pid))
        judge.record["dead_fake"] = dead_fake
        judge.check(len(ready) >= 149, f"{len(ready)} fixture callers ready (want 150)")
        if present:
            judge.check(len(live) >= floor, f"{len(live)} fixture callers live after the observer (want 150; {len(judge.record['departed'])} departed, named above)")
        live_word = "live" if present else "ready"
        judge.check(len(mapped) == len(live), f"{len(mapped)} of {len(live)} {live_word} provider callers registered with an edge")
        if present:
            judge.check(not dead_fake, f"every collision mapper stayed live (exited {len(dead_fake)}: {dead_fake[:10]}); no-false-edge unproven")
        false_edges = sorted(pid for pid in fake if provider_edge(pid))
        judge.check(not false_edges, f"no collision mapper has a provider edge (false: {false_edges[:10]})")
        losses = scan.get("attribution_losses") or {}
        judge.check((losses.get("identity_mismatch") or 0) >= 149,
              f"identity_mismatch losses {losses.get('identity_mismatch')} (want >= 149)")
    return judge.failed, judge.record


def main(argv):
    parser = argparse.ArgumentParser(description="Judge C1b capped-discovery cells.")
    parser.add_argument("obs", help="observation directory with <cell>.* files")
    parser.add_argument("cells", nargs="+", help="cells to judge")
    parser.add_argument("--verdict", default=None, help="write the typed verdict record as JSON")
    args = parser.parse_args(argv)
    obs = Path(args.obs)
    failed = False
    records = {}
    for cell in args.cells:
        cell_failed, record = judge_cell(obs, cell)
        failed |= cell_failed
        records[cell] = record
    print("VERDICT:", "FAIL" if failed else "PASS")
    if args.verdict:
        Path(args.verdict).write_text(json.dumps(records, indent=2, sort_keys=True) + "\n")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

