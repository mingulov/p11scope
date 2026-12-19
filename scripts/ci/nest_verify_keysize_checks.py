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

The relayed row pins both halves of the nested shape (the Firefox
NSS shape, reproduced without a browser): each same-provider inner
is suppressed (count-once: a doubled completion total would mean an
inner counted as a second application call) and its signature
length relays onto its outer's completion (sized once: a missing or
partial size total would mean the relay was lost). C_VerifyRecover
is a kindless outer that is not a relay outer, so it stays unsized.
No privilege, no provider, no observer: pure functions over a
parsed doc. Suite: tests/python/test_nest_verify_keysize.py.
"""
import json
import os
import sys

# Sibling import that also works under `python3 -I` (which omits the
# script directory from sys.path): resolve via this file's own dir.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gate_counts import is_nonnegative_int  # noqa: E402

LIVE_OBSERVATION_STATUSES = ("populated", "partial")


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
    exp = {"D": 0, "D_retired": 0, "status": observations.get("status"),
           "reason": observations.get("reason"), "verify_rows": verify_rows,
           "sized": sized, "outer_completed": outer_completed,
           "verify_completed": verify_completed,
           "size_completions": size_completions,
           "sized_recover": sized_recover}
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
    # EXPECTED EXPECTED_SIG: print shaped_pass, shaped_detail,
    # relayed_pass, relayed_detail.
    if len(argv) != 9 or argv[0] != "--judge":
        raise SystemExit("usage: nest_verify_keysize_checks.py "
                         "--judge OUT_JSON DRIVER PROVIDER SPAWNED "
                         "SIGN_FAIL OBS_EXIT EXPECTED EXPECTED_SIG")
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
    if int(sign_fail) > 0:
        shaped = (False, f"{sign_fail} driver failure(s)")
    elif int(obs_exit) != 0:
        shaped = (False, f"observer exit {obs_exit}")
    elif doc is None:
        shaped = (False, "missing or unparsable observer doc")
    elif not expected_ok:
        shaped = (False, f"bad EXPECTED {expected_raw!r}")
    else:
        try:
            shaped = check_shaped(expectations(doc, driver, provider),
                                  expected, int(spawned))
        except ValueError as exc:
            shaped = (False, str(exc))
    if doc is None:
        relayed = (False, "missing or unparsable observer doc")
    elif not expected_ok:
        relayed = (False, "no successful driver LEDGER")
    else:
        try:
            relayed = check_relayed(
                expectations(doc, driver, provider), expected_sig)
        except ValueError as exc:
            relayed = (False, str(exc))
    print(1 if shaped[0] else 0)
    print(_one_line(f"spawned={spawned} {shaped[1]}"))
    print(1 if relayed[0] else 0)
    print(_one_line(relayed[1]))


if __name__ == "__main__":
    main(sys.argv[1:])
