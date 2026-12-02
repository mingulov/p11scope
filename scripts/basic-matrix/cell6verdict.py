#!/usr/bin/env python3
# cell6verdict.py — typed verdicts for basic-matrix cell6 aspects.
#
# Cell6 runs `p11scope inventory --system` while tool/ssh/browser workloads
# plus a softcall anchor execute. Two aspects have known-failing rows:
# cell6-softcall (slow-anchor undercount, KI-06) and cell6-browsers
# (system-browser late-attach race, KI-08). This judge reads one cell6 run
# directory (WDIR with inv.json, pids.jsonl, softcall.log; sibling
# bare-browser server.json files for ground truth) and emits strict typed
# JSON verdict records. It automates the manual judgments previously done
# via analyze6.py plus report text.
#
# Usage:
#   cell6verdict.py --evaluate WDIR --aspect softcall|browsers --verdict-json OUT
#   cell6verdict.py --verdict-vocabulary   (per-aspect signature vocabulary)
# SPDX-License-Identifier: GPL-3.0-or-later
import json
import re
import sys
from pathlib import Path

STOP_RE = re.compile(r"^STOP n=(\d+)\s*$", re.M)

#: Shortfall bound (calls) for a MILD vs SEVERE softcall undercount. The
#: rehearsal observed shortfalls 1..6 with complete coverage on both sides;
#: anything beyond is a different shape.
MILD_SHORTFALL_MAX = 6

#: Per-aspect branch vocabularies. Rows must use these verbatim.
SOFT_CALL_BRANCHES = frozenset({
    "EXACT", "MILD_UNDERCOUNT", "SEVERE_UNDERCOUNT", "OVERCOUNT",
    "NO_RECORD",
})
BROWSERS_BRANCHES = frozenset({
    "EXACT", "CHROMIUM_MISSED", "OTHER_MISMATCH",
})

#: Per-aspect typed record fields, in emission order. Row signatures use
#: `branch` for the verdict plus a unanimous stable subset of the details.
SOFT_CALL_FIELDS = (
    "branch", "stop_n", "observed_src", "live_rows", "departed_present",
    "departed_count", "departed_callers", "departed_edges",
    "coverage_counted", "coverage_lossy", "coverage_unknown_empty",
    "undercount", "shortfall_le_6",
)
BROWSERS_FIELDS = (
    "branch", "chromium_rows", "chromium_strings", "firefox_live_rows",
    "firefox_departed", "firefox_departed_idents", "bare_ok",
)


def _softcall_stop(wdir):
    try:
        text = (wdir / "softcall.log").read_text(encoding="utf-8",
                                                 errors="replace")
    except OSError:
        return None
    match = STOP_RE.search(text)
    return int(match.group(1)) if match else None


def _anchor_pids(wdir):
    try:
        lines = (wdir / "pids.jsonl").read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    out = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if rec.get("w") == "softcall":
            out.append((rec.get("pid"), rec.get("start")))
    return out


def evaluate_softcall(wdir):
    """Judge the softcall anchor aspect; returns (record, error).

    `record` is the typed verdict record, or None with `error` naming the
    missing ground truth (no STOP line, unreadable inventory).
    """
    wdir = Path(wdir)
    stop_n = _softcall_stop(wdir)
    if stop_n is None:
        return None, "softcall aspect needs a STOP n= line in softcall.log"
    try:
        inv = json.loads((wdir / "inv.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return None, f"softcall aspect cannot read inv.json: {exc}"
    anchors = _anchor_pids(wdir)
    live_rows = 0
    live_count = 0
    callers = {}
    for caller in inv.get("callers", []):
        callers[caller.get("id")] = caller
        for pid, start in anchors:
            if caller.get("pid") == pid and (caller.get("start_time") == start
                                             or start is None):
                if not caller.get("retired"):
                    live_rows += 1
                break
    edges_by_caller = {}
    for edge in inv.get("edges", []):
        edges_by_caller.setdefault(edge.get("caller"), []).append(edge)
    for caller in inv.get("callers", []):
        for pid, start in anchors:
            if caller.get("pid") == pid and (caller.get("start_time") == start
                                             or start is None):
                for edge in edges_by_caller.get(caller.get("id"), []):
                    entries = edge.get("entries") or {}
                    live_count += entries.get("count") or 0
                break
    departed_present = False
    departed_count = None
    departed_callers = 0
    departed_edges = 0
    coverage_counted = None
    coverage_lossy = None
    coverage_unknown_empty = None
    for module in inv.get("modules", []):
        paths = module.get("paths") or []
        if not any("libsofthsm" in (path or "") for path in paths):
            continue
        departed = module.get("departed_use")
        if not departed:
            continue
        departed_present = True
        entries = departed.get("entries") or {}
        departed_count = entries.get("count")
        departed_callers = departed.get("callers") or 0
        departed_edges = departed.get("edges") or 0
        coverage = entries.get("coverage") or {}
        coverage_counted = coverage.get("counted")
        coverage_lossy = coverage.get("lossy")
        unknown = coverage.get("unknown")
        coverage_unknown_empty = unknown == {}
        break
    if departed_present:
        observed = departed_count
        observed_src = "departed"
    elif live_rows > 0:
        observed = live_count
        observed_src = "live"
    else:
        observed = None
        observed_src = "none"
    if observed is None:
        branch = "NO_RECORD"
        undercount = False
        shortfall_le_6 = False
    elif observed == stop_n:
        branch = "EXACT"
        undercount = False
        shortfall_le_6 = True
    elif observed < stop_n:
        undercount = True
        shortfall = stop_n - observed
        shortfall_le_6 = shortfall <= MILD_SHORTFALL_MAX
        coverage_ok = (coverage_counted == 1 and coverage_lossy == 0
                       and coverage_unknown_empty)
        if shortfall_le_6 and (coverage_ok or observed_src == "live"):
            branch = "MILD_UNDERCOUNT"
        else:
            branch = "SEVERE_UNDERCOUNT"
    else:
        branch = "OVERCOUNT"
        undercount = False
        shortfall_le_6 = False
    record = {
        "branch": branch,
        "stop_n": stop_n,
        "observed_src": observed_src,
        "live_rows": live_rows,
        "departed_present": departed_present,
        "departed_count": departed_count,
        "departed_callers": departed_callers,
        "departed_edges": departed_edges,
        "coverage_counted": coverage_counted,
        "coverage_lossy": coverage_lossy,
        "coverage_unknown_empty": coverage_unknown_empty,
        "undercount": undercount,
        "shortfall_le_6": shortfall_le_6,
    }
    return record, None


def _sibling_servers(wdir):
    wdir = Path(wdir)
    parent = wdir.parent
    found = {}
    for browser in ("firefox", "chromium"):
        matches = sorted(parent.glob(f"{wdir.name}-{browser}-r*/server.json"))
        if not matches:
            return None, f"browsers aspect needs sibling {browser} server.json"
        try:
            facts = json.loads(matches[0].read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            return None, f"browsers aspect cannot read {matches[0]}: {exc}"
        found[browser] = facts
    return found, None


def evaluate_browsers(wdir):
    """Judge the system-browsers aspect; returns (record, error)."""
    wdir = Path(wdir)
    try:
        text = (wdir / "inv.json").read_text(encoding="utf-8")
    except OSError as exc:
        return None, f"browsers aspect cannot read inv.json: {exc}"
    try:
        inv = json.loads(text)
    except ValueError as exc:
        return None, f"browsers aspect cannot parse inv.json: {exc}"
    servers, error = _sibling_servers(wdir)
    if error is not None:
        return None, error
    bare_ok = all(server.get("handshakes_ok") == 1
                  and server.get("client_certs_presented") == 1
                  and server.get("requests_served") == 1
                  for server in servers.values())
    chromium_rows = 0
    firefox_live_rows = 0
    for caller in inv.get("callers", []):
        image = caller.get("image") or {}
        exe = ((image.get("exe") or {}).get("path")) or ""
        lowered = exe.lower()
        if "chrom" in lowered:
            chromium_rows += 1
        if "firefox" in lowered and not caller.get("retired"):
            firefox_live_rows += 1
    lowered_text = text.lower()
    chromium_strings = "chromium" in lowered_text or "chrome" in lowered_text
    firefox_departed = False
    firefox_departed_idents = 0
    for module in inv.get("modules", []):
        departed = module.get("departed_use")
        if not departed:
            continue
        if "firefox" not in json.dumps(departed).lower():
            continue
        firefox_departed = True
        for ident in departed.get("identities") or []:
            if "firefox" in json.dumps(ident).lower():
                firefox_departed_idents += 1
    if (chromium_rows == 0 and not chromium_strings and firefox_live_rows == 0
            and firefox_departed and bare_ok):
        branch = "CHROMIUM_MISSED"
    elif (chromium_rows > 0 or chromium_strings) and firefox_live_rows > 0 and bare_ok:
        branch = "EXACT"
    else:
        branch = "OTHER_MISMATCH"
    record = {
        "branch": branch,
        "chromium_rows": chromium_rows,
        "chromium_strings": chromium_strings,
        "firefox_live_rows": firefox_live_rows,
        "firefox_departed": firefox_departed,
        "firefox_departed_idents": firefox_departed_idents,
        "bare_ok": bare_ok,
    }
    return record, None


def vocabulary():
    return {
        "aspects": {
            "cell6-softcall": {
                "branch_values": sorted(SOFT_CALL_BRANCHES),
                "field_names": ["cell", *SOFT_CALL_FIELDS],
            },
            "cell6-browsers": {
                "branch_values": sorted(BROWSERS_BRANCHES),
                "field_names": ["cell", *BROWSERS_FIELDS],
            },
        }
    }


def main(argv):
    if len(argv) >= 2 and argv[1] == "--verdict-vocabulary":
        print(json.dumps(vocabulary(), sort_keys=True))
        return 0
    if len(argv) >= 2 and argv[1] == "--evaluate":
        try:
            wdir = argv[argv.index("--evaluate") + 1]
            aspect = argv[argv.index("--aspect") + 1]
            out = argv[argv.index("--verdict-json") + 1]
        except (ValueError, IndexError):
            print("cell6verdict.py --evaluate WDIR --aspect softcall|browsers "
                  "--verdict-json OUT", file=sys.stderr)
            return 2
        if aspect == "softcall":
            record, error = evaluate_softcall(wdir)
        elif aspect == "browsers":
            record, error = evaluate_browsers(wdir)
        else:
            print(f"cell6verdict.py: unknown aspect {aspect!r}", file=sys.stderr)
            return 2
        if error is not None:
            print(f"cell6verdict.py: {error}", file=sys.stderr)
            return 2
        Path(out).write_text(json.dumps(record, sort_keys=True) + "\n",
                             encoding="utf-8")
        print(json.dumps(record, sort_keys=True))
        return 0
    print("cell6verdict.py --evaluate WDIR --aspect softcall|browsers "
          "--verdict-json OUT", file=sys.stderr)
    print("cell6verdict.py --verdict-vocabulary", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
