#!/usr/bin/python3
# compare.py v2 — one-run comparison: pkcs11-spy log(s) vs observed-profile.json.
# Usage: compare.py REPORT BACKEND_SEL SPYLOG [SPYLOG...]
# BACKEND_SEL matches capture.modules[] by path substring (e.g. libsofthsm2.so).
# Strict rules (interface-acquisition pair, hostfill-41 precedent):
#  - backend table calls: obs[f] == spy[f] for every table function f, EXCEPT
#    C_GetFunctionList (obs = 1, or 0 with GI-acquisition proven by an
#    interface_selection table_match tuple) and C_GetInterface (backend 0,
#    or 1 equal to a real forwarded call when the scan walked that
#    backend's interface table, as with opensc).
#  - spy-layer table calls: obs_spy[f] == spy[f] (1:1 forwarding); the
#    tool->spy C_GetInterface is invisible (0 observed).
#  - errors: obs errors[f] == spy nonzero-rv[f] per function, both layers.
#  - interface_selection detections bounded: 0 iff spy GI is 0, else 1..2x
#    (each forwarded GI detected at one or both layers, timing-dependent).
#  - no counted unattributed/unknown rows anywhere; event_loss 0; pending 0.
#  - unobserved_windows/modules_skipped are printed for the report but never
#    soften a count mismatch: a disclosed miss is still a miss.
# PARTIAL/concrete_gap from the retire-window/interface disclosure is reported,
# not a failure: every disclosed cause must have its typed record.
# Zero-coverage guard (gate-4 judge fix): a zero count or zero table
# coverage on either side is a named miss, never EXACT —
# MISSING-EXPECTED (empty ground-truth side), MISSING-OBSERVED (empty
# report side), MISSING-BOTH (both empty, including negotiation-only
# pairs with no table call compared). Exit 1 like MISMATCH.
# Exit 0 iff EXACT.
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Vendored into scripts/basic-matrix from tmp/controller/basic-matrix/compare.py
# (workspace rev 8fac54c65) for gate-20 host-matrix rows. Typed-verdict
# additions below (--verdict-json, --verdict-vocabulary, VERDICTS,
# VERDICT_FIELDS, evaluate()) are new; the default stdout verdict path is
# unchanged.
import json
import re
import sys
from collections import Counter

CALL_RE = re.compile(r"^(\d+): (C_\w+)\s*$")
RET_RE = re.compile(r"^Returned:\s+(\S+)(?:\s+(\S+))?\s*$")

#: Verdict tokens this judge emits (stdout `VERDICT: ...` and the typed
#: `verdict` field of --verdict-json records). The known-failing checker
#: reads this vocabulary via --verdict-vocabulary; rows must use it verbatim.
VERDICTS = frozenset({
    "EXACT", "MISMATCH", "MISSING-EXPECTED", "MISSING-OBSERVED",
    "MISSING-BOTH",
})

#: Typed --verdict-json record field names, in emission order. Rows pin a
#: unanimous stable subset (see the gate-20 lane report); the checker
#: refuses unknown fields.
VERDICT_FIELDS = (
    "verdict", "spy_total", "obs_backend_total", "obs_spy_total",
    "exp_cover", "obs_cover", "isel_n", "gi_acq", "pending",
    "event_loss", "unattributed_n", "unknown_n", "bad",
)


def parse_spy(path):
    calls, errs = Counter(), Counter()
    seq = []
    cur = None
    with open(path, encoding="utf-8", errors="replace") as h:
        for line in h:
            line = line.rstrip("\n")
            m = CALL_RE.match(line)
            if m:
                cur = m.group(2)
                calls[cur] += 1
                seq.append([cur, None])
                continue
            m = RET_RE.match(line)
            if m and cur is not None and seq and seq[-1][1] is None:
                try:
                    rv = int(m.group(1), 0)
                except ValueError:
                    rv = -1
                seq[-1][1] = rv
                if rv != 0:
                    errs[cur] += 1
                cur = None
    unret = sum(1 for _, rv in seq if rv is None)
    return calls, errs, len(seq), unret


def evaluate(report_path, modsel, spy_paths):
    """Run the comparison, returning (record, lines, rc).

    `lines` is the exact legacy stdout (one string per print, in order);
    `record` is the typed verdict record (None when no module matches);
    `rc` is 0 iff EXACT, 1 for MISMATCH/MISSING-*, 2 for NO-MODULE.
    """
    lines = []
    r = json.load(open(report_path, encoding="utf-8"))
    mods = r["capture"].get("modules", [])
    back = [m for m in mods if modsel in (m.get("path") or "")]
    if not back:
        lines.append(f"NO-MODULE matching {modsel!r}: {[m.get('path') for m in mods]}")
        return None, lines, 2
    bsha = {m["sha256"] for m in back}
    spymods = [m for m in mods if "pkcs11-spy" in (m.get("path") or "")]
    ssha = {m["sha256"] for m in spymods}
    obs_b, err_b, obs_s, err_s = Counter(), Counter(), Counter(), Counter()
    unattrib, unknown, other, pend = [], [], Counter(), 0
    by_sha = {m["sha256"]: m.get("path") for m in mods}
    for f in r.get("functions", []):
        calls = f.get("calls", 0)
        if calls <= 0:
            continue
        pend += f.get("pending_returns", 0)
        m = f.get("module")
        if m is None or f.get("module_unresolved") or f.get("module_ambiguous"):
            unattrib.append((f.get("names"), calls))
            continue
        names = f.get("names") or ["unknown"]
        if names == ["unknown"]:
            unknown.append((f.get("target"), calls))
            continue
        nm, e = names[0], f.get("errors", 0)
        if len(names) > 1 or f.get("aliased"):
            lines.append(f"NOTE aliased row {names} calls={calls}")
        if m.get("sha256") in bsha:
            obs_b[nm] += calls
            err_b[nm] += e
        elif m.get("sha256") in ssha:
            obs_s[nm] += calls
            err_s[nm] += e
        else:
            other[by_sha.get(m.get("sha256"), "?")] += calls
    spy, serr = Counter(), Counter()
    for sp in spy_paths:
        c, e, n, u = parse_spy(sp)
        spy += c
        serr += e
        lines.append(f"spy {sp}: {n} calls, {u} without return line")
    ev = r.get("evidence", {})
    isel = (ev.get("interface_selection") or {}).get("tuples") or []
    isel_n = sum(t.get("count", 0) for t in isel)
    lines.append(f"backend: {[m.get('path') for m in back]}")
    lines.append(f"spy layer: {[m.get('path') for m in spymods]}")
    lines.append(f"other-module observed calls: {dict(other)}")
    lines.append(f"unattributed counted rows: {unattrib}")
    lines.append(f"unknown-name counted rows: {len(unknown)}")
    lines.append(f"completeness={ev.get('completeness')} verdict_detail={ev.get('verdict_detail')} "
          f"event_loss={ev.get('event_loss')} pending_returns={pend} "
          f"interface_selection_n={isel_n}")
    bad = 0

    def check(layer, obs, err, expect_fn, label):
        nonlocal bad
        lines.append(f"--- {label} (obs vs spy-expected) ---")
        for fn in sorted(set(spy) | set(obs)):
            if fn in ("C_GetFunctionList", "C_GetInterface"):
                continue
            s, o = spy.get(fn, 0), obs.get(fn, 0)
            se, oe = serr.get(fn, 0), err.get(fn, 0)
            ok = (s == o and se == oe)
            bad += not ok
            if not ok or True:
                lines.append(f"{fn:28s} calls s={s:<5d} o={o:<5d} errs s={se:<4d} o={oe:<4d} "
                      f"{'OK' if ok else 'MISMATCH'}")

    check("backend", obs_b, err_b, None, "backend table (excl GFL/GetInterface)")
    # Acquisition pair (negotiation-aware): the backend sees exactly one
    # C_GetFunctionList (the spy's unlogged acquisition) when acquired via
    # GFL, or zero when acquired via C_GetInterface (proven by an
    # interface_selection tuple with table_match on the backend). The spy
    # log carries GFL 1 iff the tool negotiated via GFL; the tool->spy GFL
    # itself is observed 1:1 on the spy layer.
    gfl_b, gfl_s = obs_b.get("C_GetFunctionList", 0), spy.get("C_GetFunctionList", 0)
    gfl_spyobs = obs_s.get("C_GetFunctionList", 0)
    bidx = [i for i, m in enumerate(mods) if m.get("sha256") in bsha]
    gi_acq = any(t.get("module") in bidx and t.get("table_match")
                 for t in isel)
    ok_gfl = ((gfl_b == 1 or (gfl_b == 0 and gi_acq))
              and gfl_s in (0, 1) and gfl_spyobs == gfl_s)
    lines.append(f"C_GetFunctionList: obs_backend={gfl_b} (expect 1, or 0 with "
          f"GI-acquisition proven={gi_acq}) spy={gfl_s} (expect 0/1) "
          f"obs_spy={gfl_spyobs} (expect ==spy) "
          f"{'OK' if ok_gfl else 'MISMATCH'}")
    bad += not ok_gfl
    gi_s = spy.get("C_GetInterface", 0)
    gi_ob = obs_b.get("C_GetInterface", 0)
    # The v3 export is outside the watched table: the observer never counts
    # tool->spy GetInterface (0 on the spy layer), but a backend whose
    # interface table the scan walked MAY carry a counted row (opensc does,
    # SoftHSM does not) — allow backend 0/1. Detection is opportunistic:
    # each forwarded GI is detected at one or both layers.
    ok_gi = (obs_s.get("C_GetInterface", 0) == 0
             and gi_ob in (0, min(1, gi_s))
             and (isel_n == 0 if gi_s == 0 else 1 <= isel_n <= 2 * gi_s))
    lines.append(f"C_GetInterface: obs_backend={gi_ob} (expect 0/1) obs_spy="
          f"{obs_s.get('C_GetInterface', 0)} (expect 0) spy={gi_s} "
          f"interface_selection_n={isel_n} (expect 0 if spy=0 else 1..2x) "
          f"{'OK' if ok_gi else 'MISMATCH'}")
    bad += not ok_gi
    for d in ev.get("discovery", []):
        for w in d.get("unobserved_windows") or []:
            lines.append(f"unobserved_window: {d.get('path')} {w.get('reason')}")
    for s in ev.get("modules_skipped") or []:
        lines.append(f"modules_skipped: {s.get('name')}: {(s.get('reason') or '')[:160]}")
    # Spy layer 1:1 (except tool->spy GFL, which answers locally).
    lines.append("--- spy layer (obs vs spy; GFL informational) ---")
    for fn in sorted(set(spy) | set(obs_s)):
        if fn in ("C_GetFunctionList", "C_GetInterface"):
            continue
        s, o = spy.get(fn, 0), obs_s.get(fn, 0)
        se, oe = serr.get(fn, 0), err_s.get(fn, 0)
        ok = (s == o and se == oe)
        bad += not ok
        lines.append(f"{fn:28s} calls s={s:<5d} o={o:<5d} errs s={se:<4d} o={oe:<4d} "
              f"{'OK' if ok else 'MISMATCH'}")
    lines.append(f"tool->spy C_GetFunctionList observed: {obs_s.get('C_GetFunctionList', 0)} "
          f"(informational: tool negotiation path)")
    lines.append(f"TOTAL spy={sum(spy.values())} obs_backend={sum(obs_b.values())} "
          f"obs_spy={sum(obs_s.values())}")
    exp_total = sum(spy.values())
    obs_total = sum(obs_b.values()) + sum(obs_s.values())
    table = ("C_GetFunctionList", "C_GetInterface")
    exp_cover = sum(n for f, n in spy.items() if f not in table)
    obs_cover = (sum(n for f, n in obs_b.items() if f not in table)
                 + sum(n for f, n in obs_s.items() if f not in table))
    if exp_total == 0 and obs_total == 0:
        missing = "MISSING-BOTH"
    elif exp_total == 0:
        missing = "MISSING-EXPECTED"
    elif obs_total == 0:
        missing = "MISSING-OBSERVED"
    elif exp_cover == 0 and obs_cover == 0:
        missing = "MISSING-BOTH"
    elif exp_cover == 0:
        missing = "MISSING-EXPECTED"
    elif obs_cover == 0:
        missing = "MISSING-OBSERVED"
    else:
        missing = None
    if missing is not None:
        lines.append(f"VERDICT: {missing}")
        record = {
            "verdict": missing,
            "spy_total": exp_total,
            "obs_backend_total": sum(obs_b.values()),
            "obs_spy_total": sum(obs_s.values()),
            "exp_cover": exp_cover,
            "obs_cover": obs_cover,
            "isel_n": isel_n,
            "gi_acq": bool(gi_acq),
            "pending": pend,
            "event_loss": ev.get("event_loss"),
            "unattributed_n": len(unattrib),
            "unknown_n": len(unknown),
            "bad": bad,
        }
        return record, lines, 1
    exact = (bad == 0 and not unattrib and not unknown
             and ev.get("event_loss") == 0 and pend == 0)
    verdict = "EXACT" if exact else "MISMATCH"
    lines.append(f"VERDICT: {verdict}")
    record = {
        "verdict": verdict,
        "spy_total": exp_total,
        "obs_backend_total": sum(obs_b.values()),
        "obs_spy_total": sum(obs_s.values()),
        "exp_cover": exp_cover,
        "obs_cover": obs_cover,
        "isel_n": isel_n,
        "gi_acq": bool(gi_acq),
        "pending": pend,
        "event_loss": ev.get("event_loss"),
        "unattributed_n": len(unattrib),
        "unknown_n": len(unknown),
        "bad": bad,
    }
    return record, lines, 0 if exact else 1


def main(argv):
    if len(argv) >= 2 and argv[1] == "--verdict-vocabulary":
        details = [name for name in VERDICT_FIELDS if name != "verdict"]
        print(json.dumps({"branch_values": sorted(VERDICTS),
                          "field_names": ["cell", "branch", *details]}))
        return 0
    verdict_json = None
    args = list(argv[1:])
    if "--verdict-json" in args:
        index = args.index("--verdict-json")
        if index + 1 >= len(args):
            print("compare.py: --verdict-json needs an output path", file=sys.stderr)
            return 2
        verdict_json = args.pop(index + 1)
        args.pop(index)
    report_path, modsel, spy_paths = args[0], args[1], args[2:]
    record, lines, rc = evaluate(report_path, modsel, spy_paths)
    for line in lines:
        print(line)
    if verdict_json is not None and record is not None:
        with open(verdict_json, "w", encoding="utf-8") as handle:
            json.dump(record, handle, sort_keys=True)
            handle.write("\n")
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv))
