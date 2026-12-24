#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Size-inference checks for the nested-verify key-size cell.

scripts/ci/nest-verify-keysize.sh runs N nest-verify drivers under
`inventory --system --key-operations --key-sizes` against the fixture
provider (tests/fixtures/nest-verify/), whose PKCS#11 3.2
C_VerifySignature / C_VerifySignatureFinal nest its own exported
C_Verify / C_VerifyFinal and whose C_VerifyRecover nests C_Verify,
over a 256-byte signature, and judges two rows from the observer
JSON:

* nest-keysize-shaped: fixture callers discovered and retired, key
  observations live, at least one fixture verify row, and the fixture
  verify_recover completions exactly the LEDGER total.
* nest-keysize-relayed: the fixture verify rows complete exactly the
  LEDGER VerifySignature terminals, every verify row is sized
  RSA-2048, the size completions are exactly that total, and no
  verify_recover row carries a size.

The shaped row also requires complete attribution (check_attributed):
no demand-admission loss row, no unattributed or key-unknown key
operation, every driver's own instances completing exactly its own
LEDGER share, and witness-only `unbound_use` images allowed only for
drivers the key-operations lane attributed (DR-05, see the function).
Matching totals alone never pass: a run whose output also discloses
unattributed use is not "every call attributed".

The relayed row pins both halves of the nested shape (the Firefox
NSS shape, reproduced without a browser): each same-provider inner
is suppressed (count-once: a doubled completion total would mean an
inner counted as a second application call) and its signature
length relays onto its outer's completion (sized once: a missing or
partial size total would mean the relay was lost). C_VerifyRecover
is a kindless outer that is not a relay outer, so it stays unsized.
One loss can be accepted, and only by its name: a driver that ended
before the scan pass that has to read its libraries
(excuse_unseen_drivers). The script asks for that in the guests only.
No privilege, no provider, no observer: pure functions over a
parsed doc. Suite: tests/python/test_nest_verify_keysize.py.
"""
import json
import os
import re
import sys

# Sibling import that also works under `python3 -I` (which omits the
# script directory from sys.path): resolve via this file's own dir.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gate_counts import is_nonnegative_int  # noqa: E402

LIVE_OBSERVATION_STATUSES = ("populated", "partial")

# Gap subjects of the demand-admission loss rows
# (src/discovery/inventory_coordinator/admission/): each names
# calls of a caller the key-operations lane could not attribute. The
# cell's lane requires only the fixture provider, so any such row is
# fixture use. Exact subject equality, never text search.
DEMAND_LOSS_SUBJECTS = frozenset((
    "caller exited before it could be identified",
    "caller image moved before demand admission",
    "demand maps attribution failed",
    "calls expired before demand admission",
    "calls not attributed to a process",
))

# Witness (CALLER_USE counter) reasons a module-level `unbound_use`
# image may carry for a driver the key-operations lane attributed:
# the per-pass witness poll missed the exited driver (DR-05,
# docs/known-limitations.md). Any other reason, or such an image for
# a pid the key-operations lane did not attribute, is unattributed use.
WITNESS_ONLY_REASONS = frozenset(("caller_exited", "no_live_caller"))


UNSEEN_DRIVER_SUBJECT = "caller exited before it could be identified"
UNSEEN_DRIVER_REASON = re.compile(
    r"pid ([0-9]+) exited before demand admission; "
    r"([0-9]+) of its calls have no key details(; exe .*)?")


def excuse_unseen_drivers(exp, launched):
    """Take the drivers that ended before a scan could read them out of
    the records `exp`, and return how many they are.

    Nobody can know afterwards which provider such a process used, so its
    calls are reported as one row with its pid and their number. Exactly
    that row is accepted: once for the driver, with exactly the calls of
    its LEDGER (`launched`: pid -> calls), and only when nothing else is
    reported for it. The same calls are in the unattributed total and are
    taken off it; what is left there fails the cell. Every other loss row stays and fails the cell. At
    least one driver has to be attributed."""
    attributed = set(exp["fixture_pids"].values())
    excused = {}
    for pid, calls in launched.items():
        rows = [row for row in exp["demand_loss"] if row[1] == pid]
        if pid in attributed or len(rows) != 1:
            continue
        match = UNSEEN_DRIVER_REASON.fullmatch(str(rows[0][2]))
        if (rows[0][0] == UNSEEN_DRIVER_SUBJECT and match
                and int(match[1]) == pid and int(match[2]) == calls):
            excused[pid] = int(match[2])
    if not excused or len(excused) >= len(launched):
        return 0
    exp["demand_loss"] = [
        row for row in exp["demand_loss"] if row[1] not in excused]
    exp["unattributed"] -= sum(excused.values())
    exp["witness_unattributed"] = [
        (pid, stray) for pid, stray in exp["witness_unattributed"]
        if pid not in excused or stray]
    return len(excused)


def parse_launched(raw):
    """The PID:CALLS list of the drivers, as a dict."""
    launched = {}
    for item in filter(None, raw.split(",")):
        pid, calls = item.split(":")
        launched[int(pid)] = int(calls)
    return launched


def is_rsa2048_verify_row(row):
    """True when a completed verify row infers an RSA 2048 size class.

    Replicates the browser predicate `_rsa2048_verify_rows`
    (tests/python/test_browser_cells.py) for one row: category
    verify, completed, `inferred_size` status inferred with detail
    kind rsa and size_class 2048.
    """
    if not isinstance(row, dict):
        return False
    if row.get("category") != "verify" or not row.get("completed"):
        return False
    size = row.get("inferred_size") or {}
    detail = size.get("detail") or {}
    return (size.get("status") == "inferred"
            and detail.get("kind") == "rsa"
            and detail.get("size_class") == 2048)


def _caller_exe(caller):
    image = caller.get("image") or {}
    exe = image.get("exe") or {}
    return exe.get("path")


def _departed_fixture_callers(doc, subset, driver_path):
    """Fixture callers and instances folded into module departed_use.

    A caller that exits is retired and folded into its module's
    `departed_use` aggregate (v0.7.2 departed-caller fold; see
    docs/cbom-export.md): it leaves `callers[]` and `instances[]`, and
    `modules[].departed_use.identities[]` (caller -> exe path) plus
    `folded_instances[]` (instance -> caller) keep the link. Returns
    (caller ids, instance ids) of the driver among them.
    """
    callers, instances = set(), set()
    for module in doc["modules"]:
        if not isinstance(module, dict) or module.get("id") not in subset:
            continue
        departed = module.get("departed_use")
        if departed is None:
            continue
        if not isinstance(departed, dict):
            raise ValueError(
                "missing or unparsable observer doc: 'departed_use'")
        identities = departed.get("identities", [])
        folded = departed.get("folded_instances", [])
        if not isinstance(identities, list) or not isinstance(folded, list):
            raise ValueError(
                "missing or unparsable observer doc: 'departed_use'")
        mine = {
            identity.get("caller") for identity in identities
            if isinstance(identity, dict)
            and (identity.get("exe") or {}).get("path") == driver_path
        }
        callers |= mine
        instances |= {
            entry.get("id") for entry in folded
            if isinstance(entry, dict) and entry.get("caller") in mine
        }
    return callers, instances


def _completed(row, where):
    completed = row.get("completed")
    if not is_nonnegative_int(completed):
        raise ValueError(f"missing or unparsable observer doc: {where}")
    return completed


def _size_completions(row, where):
    """The row's size completions: 0 for a row with no inferred_size
    object or no detail, else its parsed completions count."""
    size = row.get("inferred_size")
    if size is None:
        return 0
    if not isinstance(size, dict):
        raise ValueError(f"missing or unparsable observer doc: {where}")
    completions = size.get("completions", 0)
    if not is_nonnegative_int(completions):
        raise ValueError(f"missing or unparsable observer doc: {where}")
    return completions


def _carries_size(row):
    size = row.get("inferred_size")
    return isinstance(size, dict) and size.get("status") == "inferred"


def expectations(doc, driver_path, provider_path):
    """Recompute the cell's counts from the published records.

    Returns a dict with D (fixture callers discovered), D_retired,
    status/reason (key observations liveness), verify_rows (fixture
    verify key rows), sized (the predicate-matching subset),
    outer_completed (fixture verify_recover completions),
    verify_completed (fixture verify completions), size_completions
    (fixture verify size completions) and sized_recover (fixture
    verify_recover rows carrying an inferred size). Raises ValueError
    when the doc is missing or unparsable.
    """
    if not isinstance(doc, dict):
        raise ValueError("missing or unparsable observer doc")
    for key in ("callers", "instances", "modules", "object_observations"):
        if key == "object_observations":
            if not isinstance(doc.get(key), dict):
                raise ValueError(
                    "missing or unparsable observer doc: 'object_observations'")
            continue
        if not isinstance(doc.get(key), list):
            raise ValueError(
                f"missing or unparsable observer doc: {key!r}")
    observations = doc["object_observations"]
    key_operations = observations.get("key_operations")
    if not isinstance(key_operations, list):
        raise ValueError(
            "missing or unparsable observer doc: 'key_operations'")
    subset = {
        module.get("id")
        for module in doc["modules"]
        if isinstance(module, dict)
        and isinstance(module.get("paths"), list)
        and provider_path in module["paths"]
    }
    callers = {}
    for caller in doc["callers"]:
        if not isinstance(caller, dict) or "id" not in caller:
            continue
        callers[caller["id"]] = {
            "retired": bool(caller.get("retired")),
            "fixture": _caller_exe(caller) == driver_path,
        }
    fixtures = {
        instance.get("id")
        for instance in doc["instances"]
        if isinstance(instance, dict)
        and instance.get("module") in subset
        and callers.get(instance.get("caller"), {}).get("fixture")
    }
    departed_callers, departed_instances = _departed_fixture_callers(
        doc, subset, driver_path)
    fixtures |= departed_instances
    instance_caller = {
        instance.get("id"): instance.get("caller")
        for instance in doc["instances"]
        if isinstance(instance, dict) and instance.get("id") in fixtures
    }
    instance_caller.update(_departed_instance_callers(doc, subset))
    rows = [row for row in key_operations
            if isinstance(row, dict) and row.get("instance") in fixtures]
    verify_rows = [row for row in rows if row.get("category") == "verify"]
    sized = [row for row in verify_rows if is_rsa2048_verify_row(row)]
    outer_completed = sum(
        _completed(row, "verify_recover completed") for row in rows
        if row.get("category") == "verify_recover")
    verify_completed = sum(
        _completed(row, "verify completed") for row in verify_rows)
    size_completions = sum(
        _size_completions(row, "verify inferred_size") for row in verify_rows)
    sized_recover = [row for row in rows
                     if row.get("category") == "verify_recover"
                     and _carries_size(row)]
    per_caller = {}
    for row in rows:
        owner = instance_caller.get(row.get("instance"))
        tally = per_caller.setdefault(owner, {"verify_recover": 0, "verify": 0})
        if row.get("category") in tally:
            tally[row["category"]] += _completed(
                row, f"{row['category']} completed")
    exp = {"D": 0, "D_retired": 0, "status": observations.get("status"),
           "reason": observations.get("reason"), "verify_rows": verify_rows,
           "sized": sized, "outer_completed": outer_completed,
           "verify_completed": verify_completed,
           "size_completions": size_completions,
           "sized_recover": sized_recover}
    exp.update(_attribution_facts(
        doc, observations, subset, driver_path, departed_callers,
        callers, per_caller))
    for record in callers.values():
        if record["fixture"]:
            exp["D"] += 1
            exp["D_retired"] += record["retired"]
    # Folded departed callers are retired by definition and never
    # also live in callers[].
    folded_only = departed_callers - set(callers)
    exp["D"] += len(folded_only)
    exp["D_retired"] += len(folded_only)
    return exp


def _departed_instance_callers(doc, subset):
    """Folded instance -> caller for the subset modules' departed_use."""
    owners = {}
    for module in doc["modules"]:
        if not isinstance(module, dict) or module.get("id") not in subset:
            continue
        departed = module.get("departed_use")
        if not isinstance(departed, dict):
            continue
        for entry in departed.get("folded_instances", []):
            if isinstance(entry, dict):
                owners[entry.get("id")] = entry.get("caller")
    return owners


def _list_field(container, key, where):
    """A list field that may be absent (no rows); anything else but a
    list refuses."""
    value = container.get(key, [])
    if not isinstance(value, list):
        raise ValueError(f"missing or unparsable observer doc: {where}")
    return value


def _attribution_facts(doc, observations, subset, driver_path,
                       departed_callers, callers, per_caller):
    """The typed attribution records the shaped row judges: demand
    loss rows, unattributed and key-unknown key operations, the
    fixture callers' pids and per-caller tallies, and the subset
    modules' witness-only unbound images."""
    demand_loss = [
        (gap.get("subject"), gap.get("pid"), gap.get("reason"))
        for gap in _list_field(doc, "gaps", "'gaps'")
        if isinstance(gap, dict) and gap.get("subject") in DEMAND_LOSS_SUBJECTS
    ]
    unattributed = 0
    for entry in _list_field(observations, "unattributed", "'unattributed'"):
        if not isinstance(entry, dict) or not is_nonnegative_int(
                entry.get("count")):
            raise ValueError("missing or unparsable observer doc: 'unattributed'")
        unattributed += entry["count"]
    unknown_key = 0
    for row in _list_field(observations, "unknown_key_operations",
                           "'unknown_key_operations'"):
        if not isinstance(row, dict):
            raise ValueError(
                "missing or unparsable observer doc: 'unknown_key_operations'")
        unknown_key += _completed(row, "unknown_key_operations completed")
    fixture_pids = {}
    for caller in doc["callers"]:
        if (isinstance(caller, dict) and caller.get("id") in callers
                and callers[caller["id"]]["fixture"]):
            fixture_pids[caller["id"]] = caller.get("pid")
    for module in doc["modules"]:
        if not isinstance(module, dict) or module.get("id") not in subset:
            continue
        departed = module.get("departed_use")
        if not isinstance(departed, dict):
            continue
        for identity in departed.get("identities", []):
            if (isinstance(identity, dict)
                    and identity.get("caller") in departed_callers):
                fixture_pids.setdefault(identity["caller"], identity.get("pid"))
    attributed_pids = {
        pid for caller, pid in fixture_pids.items()
        if pid is not None and any(per_caller.get(caller, {}).values())
    }
    witness_only, witness_unattributed = [], []
    for module in doc["modules"]:
        if not isinstance(module, dict) or module.get("id") not in subset:
            continue
        unbound = module.get("unbound_use")
        if unbound is None:
            continue
        if not isinstance(unbound, dict):
            raise ValueError("missing or unparsable observer doc: 'unbound_use'")
        reasons = unbound.get("reasons", {})
        if not isinstance(reasons, dict):
            raise ValueError("missing or unparsable observer doc: 'unbound_use'")
        stray = sorted(set(reasons) - WITNESS_ONLY_REASONS)
        for entry in _list_field(unbound, "pids", "'unbound_use'"):
            if not isinstance(entry, dict):
                raise ValueError(
                    "missing or unparsable observer doc: 'unbound_use'")
            pid = entry.get("pid_host")
            if pid in attributed_pids and not stray:
                witness_only.append(pid)
            else:
                witness_unattributed.append((pid, stray))
        if stray and not unbound.get("pids"):
            witness_unattributed.append((None, stray))
    return {"demand_loss": demand_loss, "unattributed": unattributed,
            "unknown_key_completed": unknown_key,
            "per_caller": {caller: per_caller.get(caller, {
                "verify_recover": 0, "verify": 0})
                for caller in fixture_pids},
            "fixture_pids": fixture_pids,
            "witness_only": witness_only,
            "witness_unattributed": witness_unattributed}


def check_attributed(exp, expected, expected_sig, spawned):
    """Every fixture call attributed, from the typed records only: no
    demand-admission loss row, no unattributed or key-unknown key
    operation, each driver's own instances completing exactly its own
    verify_recover LEDGER share and the same verify count as every
    other driver (the drivers run identical batches; the verify total
    itself is the relayed row's), and witness-only
    unbound images only for drivers this lane attributed. The witness
    allowance is DR-05 (docs/known-limitations.md): the per-pass
    CALLER_USE poll misses a driver that exits between polls, so its
    module-level counter reads "used by an unidentified caller image"
    although every call is attributed here; such an image for a pid
    this lane did not attribute fails."""
    if exp["demand_loss"]:
        subject, pid, reason = exp["demand_loss"][0]
        return False, (
            f"{len(exp['demand_loss'])} demand-admission loss row(s); "
            f"first: {subject} (pid {pid}): {reason}")
    if exp["unattributed"]:
        return False, f"{exp['unattributed']} unattributed key operation call(s)"
    if exp["unknown_key_completed"]:
        return False, (
            f"{exp['unknown_key_completed']} key operation(s) completed "
            f"with no key (unknown_key_operations)")
    if spawned < 1 or expected % spawned or expected_sig % spawned:
        return False, (
            f"LEDGER totals {expected}/{expected_sig} do not split evenly "
            f"over {spawned} driver(s)")
    share = expected // spawned
    verify_counts = {tally["verify"] for tally in exp["per_caller"].values()}
    for caller, tally in sorted(exp["per_caller"].items(), key=str):
        if tally["verify_recover"] != share or len(verify_counts) > 1:
            return False, (
                f"caller {caller}: verify_recover {tally['verify_recover']}"
                f"/{share}, verify {tally['verify']} "
                f"(drivers: {sorted(verify_counts)})")
    if exp["witness_unattributed"]:
        pid, stray = exp["witness_unattributed"][0]
        return False, (
            f"{len(exp['witness_unattributed'])} witness image(s) used the "
            f"provider unattributed; first: pid {pid} reasons {stray}")
    return True, (
        f"attributed: per-driver exact, witness-only images "
        f"{len(exp['witness_only'])}")


def check_shaped(exp, expected, spawned):
    """Doc hygiene plus the outer exactness: discovered, all retired,
    observations live, a verify row present, and verify_recover
    completions exactly the LEDGER total."""
    if exp["D"] < 1:
        return False, f"no fixture caller records discovered (D={exp['D']})"
    if exp["D_retired"] != exp["D"]:
        return False, (
            f"fixture shape incomplete: {exp['D_retired']}/{exp['D']} retired")
    if exp["status"] not in LIVE_OBSERVATION_STATUSES:
        return False, (
            f"key observations {exp['status']} ({exp['reason']})")
    if not exp["verify_rows"]:
        return False, "no verify key rows on the fixture instances"
    if exp["outer_completed"] != expected:
        return False, (
            f"verify_recover completed {exp['outer_completed']}, "
            f"LEDGER says {expected}")
    # CallerId is minted per process incarnation and never reused. Each
    # successful driver LEDGER is a separate exec; aggregate totals can
    # still match if one incarnation receives another's completions.
    if exp["D"] != spawned:
        return False, f"{exp['D']} fixture caller(s) for {spawned} driver launches"
    return True, (
        f"D={exp['D']} retired, observations {exp['status']}, "
        f"verify_recover completed={exp['outer_completed']}, "
        f"verify rows={len(exp['verify_rows'])}")


def check_relayed(exp, expected):
    """Count-once plus relay: the fixture verify rows complete exactly
    the LEDGER VerifySignature terminals, all sized RSA-2048 with
    exactly that many size completions; verify_recover stays
    unsized. More completions than LEDGER mean a suppressed inner
    counted as its own call; fewer size completions mean a lost
    relay."""
    if not exp["verify_rows"]:
        return False, "no fixture verify rows to judge the relay"
    if exp["verify_completed"] != expected:
        return False, (
            f"verify completed {exp['verify_completed']}, LEDGER says "
            f"{expected}: a nested inner counted as its own call"
            if exp["verify_completed"] > expected else
            f"verify completed {exp['verify_completed']}, LEDGER says "
            f"{expected}")
    unsized = [row.get("inferred_size") for row in exp["verify_rows"]
               if not is_rsa2048_verify_row(row)]
    if unsized:
        return False, (
            f"{len(unsized)} fixture verify row(s) without an inferred "
            f"RSA 2048 size: {unsized!r}")
    if exp["size_completions"] != expected:
        return False, (
            f"verify size completions {exp['size_completions']}, "
            f"LEDGER says {expected}: the relay was lost or doubled")
    if exp["sized_recover"]:
        return False, (
            f"sized verify_recover rows present "
            f"({len(exp['sized_recover'])}): C_VerifyRecover is no "
            f"relay outer")
    return True, (
        f"verify rows={len(exp['verify_rows'])} all RSA-2048, "
        f"completed={exp['verify_completed']} "
        f"size completions={exp['size_completions']}")


def _one_line(text):
    return " ".join(str(text).split())


def main(argv):
    # --judge OUT_JSON DRIVER PROVIDER SPAWNED SIGN_FAIL OBS_EXIT
    # EXPECTED EXPECTED_SIG [PID:CALLS,...]: print shaped_pass,
    # shaped_detail, relayed_pass, relayed_detail.
    launched = parse_launched(argv.pop()) if len(argv) == 10 else {}
    if len(argv) != 9 or argv[0] != "--judge":
        raise SystemExit("usage: nest_verify_keysize_checks.py "
                         "--judge OUT_JSON DRIVER PROVIDER SPAWNED "
                         "SIGN_FAIL OBS_EXIT EXPECTED EXPECTED_SIG "
                         "[PID:CALLS,...]")
    (_, out_path, driver, provider, spawned, sign_fail, obs_exit,
     expected_raw, expected_sig_raw) = argv
    try:
        with open(out_path, encoding="utf-8") as handle:
            doc = json.load(handle)
    except (OSError, ValueError):
        doc = None
    try:
        expected = int(expected_raw)
        expected_sig = int(expected_sig_raw)
        expected_ok = expected >= 1 and expected_sig >= 1
    except ValueError:
        expected, expected_sig, expected_ok = 0, 0, False
    spawned = int(spawned)
    unseen, exp, bad_doc = 0, None, "missing or unparsable observer doc"
    if doc is not None:
        try:
            exp = expectations(doc, driver, provider)
        except ValueError as exc:
            bad_doc = str(exc)
    if (exp is not None and expected_ok and len(launched) == spawned
            and expected % spawned == 0 and expected_sig % spawned == 0):
        unseen = excuse_unseen_drivers(exp, launched)
        expected -= unseen * (expected // spawned)
        expected_sig -= unseen * (expected_sig // spawned)
    if int(sign_fail) > 0:
        shaped = (False, f"{sign_fail} driver failure(s)")
    elif int(obs_exit) != 0:
        shaped = (False, f"observer exit {obs_exit}")
    elif exp is None:
        shaped = (False, bad_doc)
    elif not expected_ok:
        shaped = (False, f"bad EXPECTED {expected_raw!r}")
    else:
        shaped = check_shaped(exp, expected, spawned - unseen)
        if shaped[0]:
            attributed = check_attributed(
                exp, expected, expected_sig, spawned - unseen)
            if not attributed[0]:
                shaped = attributed
    if exp is None:
        relayed = (False, bad_doc)
    elif not expected_ok:
        relayed = (False, "no successful driver LEDGER")
    else:
        relayed = check_relayed(exp, expected_sig)
    print(1 if shaped[0] else 0)
    ended = f"; {unseen} driver(s) ended before their scan, by name" if unseen else ""
    print(_one_line(f"spawned={spawned} {shaped[1]}{ended}"))
    print(1 if relayed[0] else 0)
    print(_one_line(relayed[1]))


if __name__ == "__main__":
    main(sys.argv[1:])
