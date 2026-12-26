#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""Cell judge for scripts/qualify-inventory-c1b.sh (C1b capped-discovery cells).

This is the exact production entry the live cell reaches: the script calls
`python3 -I scripts/qualify_c1b_judge.py OBS CELLS...` and exits nonzero
when any check fails. The regression twins
(tests/python/test_qualify_c1b_liveness.py, subprocess-driven on synthetic
observation directories asserting the typed `--verdict` record, plus the
stdout pins in tests/python/test_qualify_inventory_judge.py) drive this
same module.

Liveness reckoning (lane v072-live-misses, miss 1): a caller dead before
the observer runs is invisible to it — never enumerated, so no member
record, loss, or gap names it. `--inner` therefore probes every READY pid
(plus the collide fake-mapper pids) twice: immediately before the
observer (`<cell>.liveness.pre`, the typed pre-enumeration record) and
after the inventory leg (`<cell>.liveness`), one typed line per pid:

    pid=600 alive=0 evidence=esrch
    pid=601 alive=1 comm=gated maps=1
    pid=602 alive=1 comm=gated maps=0 evidence=alive_unmapped
    pid=603 alive=1 comm=gated maps=error evidence=maps_read_error

Exclusion is fail-closed (Devin fix2 #2): a pid is excluded from the
universal claims (cap/bind/overlay/collide-mapped) only when it is dead
in BOTH probes (reaped or zombie — both are dead processes) AND absent
from every product record (caller rows, edges of any state, inspect
members, pid-keyed gaps). A caller row, an uncertain edge, a member row,
or a pid gap vetoes exclusion: observed pids are judged on their typed
state, and a death that cannot be ordered before enumeration (alive
pre-observer, dead after) fails named, never passes. A mapped edge
passes its pid whatever the probes say (death after attribution is
fine). A failed maps read proves nothing and never excludes (hy4f F5).
Non-attribution claims need live witnesses: a departed doomed caller
(`deleted`) or fake mapper (`collide`) fails its cell. A dead→alive
transition or a wrong comm is pid-slot reuse and fails loudly. With a
missing or malformed probe file the judge falls back to strict READY-set
semantics and says so; old evidence is never retroactively absolved.
"""

import argparse
import json
import re
import sys
from pathlib import Path

CALLER_COMM = "gated"
FAKE_COMM = "sleep"

# A caller proven invisible before enumeration is tolerated the way the
# inner script tolerates stragglers (at most 1%): the live-or-attributed
# set must still field a full team, and every exclusion is individually
# named above. Mapped-then-departed callers count: the edge proves them.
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
            elif fields.get("maps") == "error":
                if fields.get("evidence") != "maps_read_error":
                    raise LivenessError(
                        f"line {lineno}: unreadable pid {pid} needs evidence=maps_read_error"
                    )
                records[pid] = {
                    "pid": pid,
                    "state": "read_error",
                    "comm": fields.get("comm", "?"),
                    "evidence": "maps_read_error",
                }
            else:
                raise LivenessError(f"line {lineno}: live pid {pid} needs maps=0|1|error")
        else:
            raise LivenessError(f"line {lineno}: pid {pid} needs alive=0|1")
    return records


class Judge:
    """One cell's checks: prints the human lines, keeps the typed record."""

    def __init__(self, obs, cell):
        self.obs = obs
        self.cell = cell
        self.record = {
            "cell": cell,
            "checks": [],
            "departed": [],
            "suspects": [],
            "observed": [],
            "unproven": [],
        }
        self.failed = False

    def emit(self, line):
        print(line)

    def check(self, ok, what):
        self.failed |= not ok
        self.record["checks"].append({"name": what, "ok": bool(ok)})
        self.emit(f"  [{'ok' if ok else 'FAIL'}] {what}")

    def reckon(self, ready, fake, veto, veto_saturated=False):
        """Classify READY (+ fake) pids with pre/post probes + product veto.

        veto: {pid: [record kinds]} from product records (caller, edge,
        member, gap, departed). veto_saturated: folded identities are
        incomplete somewhere, so nothing is excludable. Returns
        (strict_ready, invisible, post_live_ready, post_live_fake).
        invisible (dead in BOTH probes and absent from every product
        record) is the only excludable shape; fakes are never excluded.
        strict_* is judged strictly (missing if edgeless); post_live_*
        is true post-observer aliveness for the witness rules. Without
        both probe files, or on a malformed file, every pid is judged
        strictly and the fallback is loud.
        """
        pre_path = self.obs / f"{self.cell}.liveness.pre"
        post_path = self.obs / f"{self.cell}.liveness"
        if not pre_path.exists() or not post_path.exists():
            which = [n for n, p in (("pre", pre_path), ("post", post_path)) if not p.exists()]
            if len(which) == 2:
                self.emit("  liveness: no files; judging the READY set strictly")
            else:
                self.emit(f"  liveness: no {which[0]}-observer file; no exclusions (strict)")
            self.record["liveness"] = "absent-strict"
            self.record["unprobed"] = []
            return set(ready), set(), set(ready), set(fake)
        try:
            pre = parse_liveness(pre_path.read_text())
            post = parse_liveness(post_path.read_text())
        except LivenessError as exc:
            self.check(False, f"liveness file malformed: {exc}")
            self.record["liveness"] = "malformed"
            return set(ready), set(), set(ready), set(fake)
        self.record["veto_saturated"] = bool(veto_saturated)
        if veto_saturated:
            self.emit("  liveness: folded identities saturated; exclusions disabled (strict)")
        dead = {"reaped", "unmapped"}
        strict_ready, invisible, post_live_ready, post_live_fake = set(), set(), set(), set()
        unprobed = []
        for pid, want_comm, is_fake in (
            *[(pid, CALLER_COMM, False) for pid in ready],
            *[(pid, FAKE_COMM, True) for pid in fake],
        ):
            r0, r1 = pre.get(pid), post.get(pid)
            if r0 is None or r1 is None:
                # The probe never reported this pid: no evidence, so no
                # exclusion — judged strictly. Loudly noted, never silent.
                unprobed.append(pid)
                if not is_fake:
                    strict_ready.add(pid)
                continue
            st0, st1 = r0["state"], r1["state"]
            if st1 == "live" and st0 in dead:
                # Dead before the observer, alive after: the kernel never
                # resurrects, so the slot was reused. Proven, always loud.
                self.record["suspects"].append(
                    {"pid": pid, "comm": r1["comm"], "want_comm": want_comm,
                     "transition": f"{st0}->live"}
                )
                continue
            if st1 == "live":
                if r1["comm"] != want_comm:
                    self.record["suspects"].append(
                        {"pid": pid, "comm": r1["comm"], "want_comm": want_comm}
                    )
                    continue
                if not is_fake:
                    strict_ready.add(pid)
                    post_live_ready.add(pid)
                else:
                    post_live_fake.add(pid)
                continue
            if st1 == "read_error":
                # A failed read proves nothing (hy4f F5): strict, never
                # excluded, with the pre/post states on record.
                self.record["unproven"].append({"pid": pid, "pre": st0, "post": st1})
                if not is_fake:
                    strict_ready.add(pid)
                continue
            # Post-dead (reaped or zombie): excludable only when also
            # dead pre-observer, absent from every product record, not a
            # fake (fakes need live witnesses), and the folded identities
            # are complete (a saturated fold hides folded callers).
            if st0 in dead and pid not in veto and not is_fake and not veto_saturated:
                invisible.add(pid)
                self.record["departed"].append({"pid": pid, "pre": st0, "post": st1})
            elif pid in veto:
                self.record["observed"].append({"pid": pid, "kinds": veto[pid]})
                if not is_fake:
                    strict_ready.add(pid)
            else:
                self.record["unproven"].append({"pid": pid, "pre": st0, "post": st1})
                if not is_fake:
                    strict_ready.add(pid)
        n_live = len(strict_ready) + len([p for p in fake if p in post_live_fake])
        self.emit(
            f"  liveness: {n_live} live, {len(invisible)} invisible, "
            f"{len(self.record['observed'])} observed, "
            f"{len(self.record['unproven'])} unproven, "
            f"{len(self.record['suspects'])} suspect"
        )
        for rec in sorted(self.record["departed"], key=lambda r: r["pid"]):
            self.emit(f"  invisible: pid={rec['pid']} pre={rec['pre']} post={rec['post']}")
        for rec in sorted(self.record["observed"], key=lambda r: r["pid"]):
            self.emit(f"  observed: pid={rec['pid']} ({', '.join(rec['kinds'])})")
        for rec in sorted(self.record["unproven"], key=lambda r: r["pid"]):
            self.emit(f"  unproven: pid={rec['pid']} pre={rec['pre']} post={rec['post']}")
        for sus in sorted(self.record["suspects"], key=lambda r: r["pid"]):
            extra = f" [{sus['transition']}]" if "transition" in sus else ""
            self.emit(
                f"  suspect: pid={sus['pid']} alive as comm={sus['comm']}, "
                f"want {sus['want_comm']} (pid-slot reuse?){extra}"
            )
        if unprobed:
            self.emit(
                f"  liveness: {len(unprobed)} pids unprobed, judged strictly: "
                f"{sorted(unprobed)[:10]}"
            )
        self.record["liveness"] = "present"
        self.record["unprobed"] = sorted(unprobed)
        return strict_ready, invisible, post_live_ready, post_live_fake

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
    complete_notes = [n for n in doc.get("notes") or [] if n.get("kind") == "attribution_complete"]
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
    for note in complete_notes:
        judge.emit(f"  note: {note['subject']}: {note['reason'][:160]}")
    fake = set()
    if cell == "collide":
        fake = {int(x) for x in (obs / "collide.fake").read_text().split()}
    # Product-visibility veto (Devin fix2 #2, fix3 #3): any record of a
    # pid — caller row (active or retired), edge of any state, inspect
    # member, pid-keyed gap of any subject, or folded departed identity —
    # proves the product observed it and vetoes any invisibility
    # exclusion. Kinds stay in first-seen order: caller, edge, member,
    # gap, departed.
    id_to_pid = {c["id"]: c["pid"] for c in doc["callers"]}
    veto = {}
    for c in doc["callers"]:
        veto.setdefault(c["pid"], []).append("caller")
    for e in doc["edges"]:
        if e["caller"] in id_to_pid:
            kinds = veto.setdefault(id_to_pid[e["caller"]], [])
            if "edge" not in kinds:
                kinds.append("edge")
    for m in inspect.get("processes") or []:
        if m.get("pid") is not None:
            kinds = veto.setdefault(m["pid"], [])
            if "member" not in kinds:
                kinds.append("member")
    for g in gaps:
        if g.get("pid") is not None:
            kinds = veto.setdefault(g["pid"], [])
            if "gap" not in kinds:
                kinds.append("gap")
    provider_modules = [m for m in modules.values()
                        if any(p in paths for p in m["paths"])]
    veto_saturated = False
    for m in modules.values():
        du = m.get("departed_use") or {}
        if du.get("identities_dropped") or du.get("identities_saturated"):
            # Folded identities are incomplete: absence from identities[]
            # proves nothing, so no pid can be excluded anywhere.
            veto_saturated = True
        for ident in du.get("identities", []):
            if ident.get("pid") is not None:
                kinds = veto.setdefault(ident["pid"], [])
                if "departed" not in kinds:
                    kinds.append("departed")
    strict, invisible, post_live, post_live_fake = judge.reckon(
        ready, fake, veto, veto_saturated)
    # Folded-mapped credit (Devin fix3 #3): a folded pid counts as mapped
    # only when some provider module proves every folded edge there was
    # mapped — exact all-mapped counts with exact identity coverage, never
    # a partial aggregate. Anything less stays observed-but-unattributed.
    credited = set()
    for m in provider_modules:
        du = m.get("departed_use") or {}
        state = (du.get("mapping") or {}).get("state") or {}
        folded_edges = du.get("edges", -1)
        identities = du.get("identities", [])
        if (not veto_saturated and folded_edges
                and state.get("mapped") == folded_edges
                and state.get("uncertain", -1) == 0
                and state.get("ended", -1) == 0
                and len(identities) == folded_edges):
            for ident in identities:
                if ident.get("pid") in ready:
                    credited.add(ident["pid"])
    if credited:
        judge.emit(f"  credited: folded-mapped {sorted(credited)}")
    judge.record["credited"] = sorted(credited)
    present = judge.record["liveness"] == "present"
    if present:
        judge.check_suspects(judge.record["suspects"])
    judge.record["ready"] = sorted(ready)
    judge.record["live"] = sorted(strict)
    mapped = {pid for pid in ready if provider_edge(pid)} | credited
    floor_set = post_live | mapped
    judge.record["floor"] = {"post_live": sorted(post_live), "mapped": sorted(mapped)}
    floor = LIVE_FLOOR.get(cell)
    if cell in ("cap", "bind"):
        missing = sorted(pid for pid in ready if not provider_edge(pid) and pid not in invisible and pid not in credited)
        judge.record["missing"] = missing
        judge.check(len(ready) >= 297, f"{len(ready)} fixture callers ready (want 300; at most 1% stragglers, named in the load log)")
        if present:
            judge.check(len(floor_set) >= floor, f"{len(floor_set)} fixture callers live or attributed after the observer (want 300; {len(invisible)} invisible excluded, named above)")
        judge.check(not missing, f"every fixture pid is a caller with a mapped provider edge (missing {len(missing)}: {missing[:10]})"
                  + (f" ({len(invisible)} invisible excluded: {sorted(invisible)[:10]})" if invisible else ""))
        # A capped loss that names only processes outside the fixture (the
        # namespace-init pid 1 mapping an object no deep scan examined that
        # pass) is honest coverage disclosure, not a caller miss: tolerate
        # it only when every fixture caller kept its mapped edge, no
        # maps-attribution gap names a fixture pid, and no scope-level
        # maps-attribution loss exists. (Invisible pids carry no gaps by
        # construction — a gap would veto their exclusion — so testing the
        # READY set is exact.) The missing-caller and evidence-count
        # checks above stay strict.
        maps_pids = {g.get("pid") for g in gaps if g["subject"] == "maps attribution" and g.get("pid") is not None}
        scope_maps_loss = any(g["subject"] == "maps attribution" and g.get("pid") is None for g in gaps)
        complete = bool(complete_notes) and not capped
        tolerated = (not missing and not (maps_pids & ready) and not scope_maps_loss and capped
                     and not complete)
        judge.check(complete or tolerated,
              "an attribution_complete note and no 'discovery capped' gap (no unexamined loss)"
              + (" (only non-fixture pids unexamined)" if tolerated else ""))
        judge.check(scan.get("status") == "complete", f"inspect scan status complete (got {scan.get('status')})")
        judge.check((scan.get("maps_matched") or 0) >= 290, f"inspect maps_matched >= 290 (got {scan.get('maps_matched')})")
        evidence = [e["mapping"].get("evidence") for pid in ready for e in provider_edge(pid)]
        judge.check(evidence.count("maps_match") >= 290, f"{evidence.count('maps_match')} edges by maps_match, {evidence.count('deep_scan')} by deep_scan")
        if cell == "bind":
            bound = [p for p in paths if "bindmnt" in p][0]
            via_bind = [m for m in modules.values() if bound in m["paths"]]
            judge.check(bool(via_bind) and all(paths[0] in m["paths"] for m in via_bind),
                  "the bind path and the original path name one module (one dev/ino)")
    if cell == "deleted":
        kept = 100
        have = sorted(pid for pid in ready if provider_edge(pid) or pid in credited)
        dead_doomed = sorted(pid for pid in sorted(ready)[kept:] if pid not in post_live)
        dead_kept = sorted(pid for pid in sorted(ready)[:kept] if pid not in post_live)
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
        missing = sorted(pid for pid in ready if not provider_edge(pid) and pid not in invisible and pid not in credited)
        judge.record["missing"] = missing
        judge.check(len(ready) >= 297, f"{len(ready)} fixture callers ready (want 300)")
        if present:
            judge.check(len(floor_set) >= floor, f"{len(floor_set)} fixture callers live or attributed after the observer (want 300; {len(invisible)} invisible excluded, named above)")
        judge.check(not missing, f"every ready caller through the overlay has a provider edge (missing {len(missing)}: {missing[:10]})"
                  + (f" ({len(invisible)} invisible excluded: {sorted(invisible)[:10]})" if invisible else ""))
        losses = scan.get("attribution_losses") or {}
        judge.check(not losses.get("identity_mismatch") and not losses.get("map_files_unavailable"),
              f"no identity loss (identity_mismatch {losses.get('identity_mismatch')}, map_files_unavailable {losses.get('map_files_unavailable')})")
        judge.check((scan.get("maps_matched") or 0) >= len(ready) - 1, f"inspect maps_matched {scan.get('maps_matched')}")
    if cell == "collide":
        dead_fake = sorted(pid for pid in fake if pid not in post_live_fake)
        missing = sorted(pid for pid in ready if not provider_edge(pid) and pid not in invisible and pid not in credited)
        judge.record["missing"] = missing
        judge.record["dead_fake"] = dead_fake
        judge.check(len(ready) >= 149, f"{len(ready)} fixture callers ready (want 150)")
        if present:
            judge.check(len(floor_set) >= floor, f"{len(floor_set)} fixture callers live or attributed after the observer (want 150; {len(invisible)} invisible excluded, named above)")
        judge.check(not missing, f"every ready provider caller registered or proved invisible (missing {len(missing)}: {missing[:10]})")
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

