# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""The numbers of one command's report, and of its screen.

Each reader returns (numbers, kinds, odd): numbers to compare with the
driver's record, the tables this command prints at all, and odd, the places
where the command disagrees with itself (the screen against the file, a sum
against its rows). odd is empty in a right report.

Nothing here decides what a report should have said: the word is the one the
command printed.
"""

import collections
import json
import re

from same_numbers_screen import children, inventory_screen, table_screen, word
from same_numbers_truth import Damaged, call_numbers, threads

# The return codes `trace` prints by name that the driver can produce.
RV = {
    "CKR_OK": 0x0, "CKR_SLOT_ID_INVALID": 0x3, "CKR_GENERAL_ERROR": 0x5,
    "CKR_ARGUMENTS_BAD": 0x7, "CKR_ATTRIBUTE_SENSITIVE": 0x11,
    "CKR_ATTRIBUTE_TYPE_INVALID": 0x12, "CKR_ATTRIBUTE_VALUE_INVALID": 0x13,
    "CKR_DEVICE_ERROR": 0x30, "CKR_FUNCTION_NOT_SUPPORTED": 0x54,
    "CKR_KEY_HANDLE_INVALID": 0x60, "CKR_KEY_FUNCTION_NOT_PERMITTED": 0x68,
    "CKR_MECHANISM_INVALID": 0x70, "CKR_MECHANISM_PARAM_INVALID": 0x71,
    "CKR_OBJECT_HANDLE_INVALID": 0x82, "CKR_OPERATION_ACTIVE": 0x90,
    "CKR_OPERATION_NOT_INITIALIZED": 0x91, "CKR_PIN_INCORRECT": 0xa0,
    "CKR_SESSION_HANDLE_INVALID": 0xb3, "CKR_SIGNATURE_INVALID": 0xc0,
    "CKR_SIGNATURE_LEN_RANGE": 0xc1,
    "CKR_TEMPLATE_INCOMPLETE": 0xd0, "CKR_TOKEN_NOT_PRESENT": 0xe0,
    "CKR_RANDOM_SEED_NOT_SUPPORTED": 0x120,
    "CKR_RANDOM_NO_RNG": 0x121, "CKR_USER_ALREADY_LOGGED_IN": 0x100,
    "CKR_BUFFER_TOO_SMALL": 0x150, "CKR_CRYPTOKI_NOT_INITIALIZED": 0x190,
    "CKR_CRYPTOKI_ALREADY_INITIALIZED": 0x191,
}
TRACE_CALL = re.compile(
    r"\d\d:\d\d:\d\d\.\d{6} .*?\(PID (\d+), TID (\d+)\)"
    r"(?: exe=\"[^\"]*\")?(?: sess#\d+)? (C_\w+)(?: (?:CKM_\w+|0x[0-9a-fA-F]+))?"
    r" -> (CKR_\w+|0x[0-9a-fA-F]+) [0-9.]+(?:ns|us|ms|s)")
# The summary `trace` writes after the events.
TRACE_SUMMARY = re.compile(
    r"(\d+) completed calls?; (\d+) returned errors?; "
    r"(\d+) entr(?:y|ies) without an observed return\.")
TRACE_REASON = re.compile(r"(C_\w+): ((?:CKR_\w+|0x[0-9a-fA-F]+) x\d+"
                          r"(?:, (?:CKR_\w+|0x[0-9a-fA-F]+) x\d+)*)")
TRACE_HEADERS = (
    "CAPTURE privacy=", "Trace - completed call events in arrival order",
    "Executable labels use verified observed paths", "Trace times are UTC.",
    "Calls on unverified functions are not decoded (names only).",
    "note: child programs of ", "note: 1 child program of ",
)
# The same for a library that was mapped before the recording began.
TRACE_MAPPED_BEFORE = re.compile(
    r"Mapped before the watch started, earlier calls are not counted: (.+)\.")
# trace's own words for a library that a program could use before its hooks
# were set. The product decides this from times, so the library may carry a
# pre_attach or a late_discovery window.
TRACE_EARLY_CALLS = re.compile(
    r"A program could use this library before all its functions were hooked, "
    r"calls until then are not counted: (.+)\.")
# trace says at its end which provider files have no manifest.
TRACE_ATTRIBUTION = re.compile(
    r"Attribution: \d+ of \d+ mapped provider files? (?:has|have) no manifest "
    r"\(.+\); (?:counts since probes attached are exact, )?"
    r"names are unconfirmed\.")
# The families as metadata_at_use spells them, with the size.
METADATA_FAMILY = {"aes": "aes", "ec": "ec", "generic": "generic_secret",
                   "rsa": "rsa"}
# The bits of the driver's keys, by family.
BITS = {"aes": 256, "generic_secret": 256, "rsa": 2048, "ec": 256}
# The key objects the driver generates, by CK_KEY_TYPE.
CKK = {31: "aes", 16: "generic_secret", 0: "rsa"}


def state_module(path, state):
    return path.startswith(str(state) + "/")


def code(name):
    return int(name, 16) if name.startswith("0x") else RV[name]


def same(odd, name, printed, expected):
    if printed != expected:
        odd[name] = f"{printed}, not {expected}"


def profile_numbers(report, meta, state, folder):
    """profile, metrics and run: the report document and the screen."""
    identity = lambda m: (m["sha256"], tuple(m["dev"]), m["ino"])
    paths = {identity(m): m["path"] for m in report["capture"]["modules"]}
    calls, errors = collections.Counter(), collections.Counter()
    failed = collections.Counter()
    everywhere, all_failed = collections.Counter(), collections.Counter()
    reasons = collections.Counter()
    elsewhere = pending = 0
    odd = {}
    system = meta["command"].endswith("-system")
    for function in report["functions"]:
        name = "|".join(function["names"])
        everywhere[name] += function["calls"]
        all_failed[name] += function["errors"]
        pending += function["in_flight"] + function["pending_returns"]
        counts = {int(rv, 16): n for rv, n in function["rv_counts"].items()}
        names = {int(rv, 16): label
                 for rv, label in function["rv_names"].items()}
        for rv, n in counts.items():
            label = names.get(rv) or f"{rv:#x}"
            if RV.get(label) != rv:
                odd[f"name of {name} {rv:#x}"] = str(names.get(rv))
            if rv:
                reasons[(name, label)] += n
        # The returns it counts by code are the calls it counts.
        same(odd, f"{name}: returns by code",
             (sum(counts.values()), counts.get(0, 0)),
             (function["calls"], function["calls"] - function["errors"]))
        if function["module"] is None and not function["calls"]:
            continue
        path = paths[identity(function["module"])]
        if path != meta["module"]:
            # A --system capture also sees the machine's other programs:
            # only the libraries of this run belong to the comparison.
            if not system or state_module(path, state):
                elsewhere += function["calls"]
            continue
        calls[name] += function["calls"]
        failed[name] += function["errors"]
        for rv, n in (function.get("rv_counts") or {}).items():
            if int(rv, 16):
                errors[(name, int(rv, 16))] += n
    numbers = call_numbers(calls, errors)
    # The errors column is its own field and is compared as it is printed.
    numbers["errors"] = sum(failed.values())
    numbers.update({f"errors {name}": n for name, n in failed.items()})
    for name, n in calls.items():
        numbers[f"succeeded {name}"] = n - failed[name]
    numbers["succeeded"] = numbers["calls"] - numbers["errors"]
    numbers["calls at another library"] = elsewhere
    numbers["in flight"] = pending
    evidence = report["evidence"]
    if not system:
        numbers["complete"] = evidence["completeness"]
    kinds = {"calls", "per-function", "in"}
    if not system:
        kinds.add("complete")
    metrics = meta["command"] == "metrics"
    total, total_failed = sum(everywhere.values()), sum(all_failed.values())
    layer = report["layer_totals"]["logical"]
    same(odd, "total of the layers: calls", layer["calls"], total)
    same(odd, "total of the layers: errors", layer["errors"], total_failed)
    mechanisms = {}
    if not metrics:
        numbers["sessions opened"] = report["sessions"]["opened"]
        numbers["sessions closed"] = report["sessions"]["closed"]
        numbers["sessions still open"] = report["sessions"]["balance"]
        numbers["logins"] = sum(report["logins"].values())
        contained = collections.Counter()
        for row in report["mechanisms"]:
            add_mechanisms(mechanisms, [row])
            by_module = row["by_module"]
            for column in ("calls", "errors"):
                same(odd, f"libraries of mechanism {row['mechanism']:#x}: "
                     f"{column}", sum(m[column] for m in by_module),
                     row[column])
        numbers.update(mechanism_numbers(mechanisms))
        kinds |= {"mechanism", "sessions", "logins"}
        # Each container and the sum of them.
        for cgroup in report["cgroups"]:
            contained["calls"] += cgroup["calls"]
            contained["errors"] += cgroup["errors"]
            for row in cgroup["mechanisms"]:
                contained[(row["mechanism"], "calls")] += row["calls"]
                contained[(row["mechanism"], "errors")] += row["errors"]
        same(odd, "containers: calls", contained["calls"], total)
        same(odd, "containers: errors", contained["errors"], total_failed)
        for mech, (n, bad) in mechanisms.items():
            same(odd, f"containers: mechanism {mech:#x} calls",
                 contained[(mech, "calls")], n)
            same(odd, f"containers: mechanism {mech:#x} errors",
                 contained[(mech, "errors")], bad)
    screen = table_screen(folder / "observer.out")
    same(odd, "screen: word", screen["word"], evidence["completeness"])
    same(odd, "screen: calls without a return", screen["pending"],
         sum(f["in_flight"] for f in report["functions"]))
    same(odd, "screen: totals", screen["summary"],
         (total, total_failed, sum(f["in_flight"]
                                   for f in report["functions"])))
    for what, printed, column in (("calls", screen["functions"], everywhere),
                                  ("errors", screen["failed"], all_failed)):
        for name in sorted(set(printed) | set(column)):
            same(odd, f"screen: {name} {what}", printed[name], column[name])
    for key in sorted(set(screen["reasons"]) | set(reasons)):
        same(odd, f"screen: {key[0]} {key[1]}", screen["reasons"][key],
             reasons[key])
    if not metrics:
        printed = collections.Counter()
        for row in report["mechanisms"]:
            printed[(row["name"], row["errors"])] += row["calls"]
        for key in sorted(set(screen["mechanisms"]) | set(printed)):
            same(odd, f"screen: {key[0]} with {key[1]} errors",
                 screen["mechanisms"][key], printed[key])
        sessions = report["sessions"]
        same(odd, "screen: sessions", screen["sessions"],
             (sessions["opened"], sessions["balance"]))
        same(odd, "screen: logins", screen["logins"], numbers["logins"])
    if meta["command"].endswith("-pid"):
        note = evidence.get("child_programs_not_included", "absent")
        numbers["child programs left out"] = "no" if note == "absent" \
            else "yes"
        same(odd, "screen: child programs", screen["children"],
             (numbers["child programs left out"],
              None if note == "absent" else note))
        kinds.add("child")
    return numbers, kinds, odd


def trace_numbers(path, meta, _state, folder):
    made = threads(folder / "work" / "truth.txt")
    printed = collections.Counter()
    calls = collections.Counter()
    errors = collections.Counter()
    reasons = collections.Counter()
    evidence = counts = summary = None
    in_reasons = False
    early = []
    mapped_before = []
    lines = path.read_text(encoding="utf-8").splitlines()
    for line in lines:
        match = TRACE_CALL.fullmatch(line)
        total = TRACE_SUMMARY.fullmatch(line)
        if match:
            pid, tid, name, rv = match.groups()
            printed[(pid, tid)] += 1
            calls[name] += 1
            if code(rv):
                errors[(name, code(rv))] += 1
        elif TRACE_EARLY_CALLS.fullmatch(line):
            early += TRACE_EARLY_CALLS.fullmatch(line)[1].split(", ")
        elif TRACE_ATTRIBUTION.fullmatch(line):
            continue
        elif TRACE_MAPPED_BEFORE.fullmatch(line):
            mapped_before += TRACE_MAPPED_BEFORE.fullmatch(line)[1].split(", ")
        elif total:
            summary = tuple(map(int, total.groups()))
        elif line == "CALLER ERROR REASONS:":
            in_reasons = True
        elif line.startswith("coverage: "):
            continue
        elif line.startswith("EVIDENCE "):
            evidence = json.loads(line[len("EVIDENCE "):])
        elif line.startswith("COUNT_EVIDENCE "):
            counts = json.loads(line[len("COUNT_EVIDENCE "):])
        elif in_reasons and (reason := TRACE_REASON.search(line)):
            for part in reason[2].split(", "):
                rv, n = part.split(" x")
                reasons[(reason[1], code(rv))] += int(n)
        elif line and not line.startswith(TRACE_HEADERS) and not in_reasons:
            raise Damaged(f"trace line not understood: {line[:120]}")
    if evidence is None or counts is None or summary is None:
        raise Damaged("the trace has no evidence lines")
    # The sentences name a gap of a library; they excuse no number below.
    for paths, reasons_allowed in ((early, ("late_discovery", "pre_attach")),
                                   (mapped_before, ("pre_attach",))):
        with_gap = {row["path"] for row in evidence.get("discovery", [])
                    if any(window["reason"] in reasons_allowed
                           for window in row.get("unobserved_windows") or [])}
        for library in paths:
            if library not in with_gap:
                raise Damaged(
                    f"early calls named without a window: {library[:120]}")
    # In this scene the program asks for asked.so's functions before its
    # hooks can be there: the trace has to say so by name.
    if meta["scene"] == "asked" and not any(
            path.endswith("/asked.so") for path in early):
        raise Damaged("the trace does not name asked.so for early calls")
    numbers = call_numbers(calls, errors)
    numbers["in flight"] = summary[2]
    numbers["complete"] = word(lines)
    odd = {}
    # A thread is shown no more calls than the driver made on it.
    same(odd, "events beyond what their thread did",
         sum((printed - made).values()), 0)
    same(odd, "totals: calls", summary[0], numbers["calls"])
    same(odd, "totals: errors", summary[1], numbers["errors"])
    same(odd, "count evidence", counts["raw_calls"], numbers["calls"])
    same(odd, "word of the evidence", evidence["completeness"],
         numbers["complete"])
    for key in sorted(set(reasons) | set(errors)):
        same(odd, f"reasons: {key[0]} {key[1]:#x}", reasons[key], errors[key])
    kinds = {"calls", "per-function", "complete", "in"}
    if meta["command"].endswith("-pid"):
        numbers["child programs left out"], count = children(lines)
        note = evidence.get("child_programs_not_included", "absent")
        same(odd, "note against the evidence",
             (numbers["child programs left out"], count),
             ("no", None) if note == "absent" else ("yes", note))
        kinds.add("child")
    return numbers, kinds, odd


def add_mechanisms(total, rows):
    for row in rows:
        calls, errors = total.get(row["mechanism"], (0, 0))
        total[row["mechanism"]] = (calls + row["calls"], errors + row["errors"])


def mechanism_numbers(mechanisms):
    numbers = {}
    for mech, (calls, errors) in mechanisms.items():
        numbers[f"mechanism {mech:#x} calls"] = calls
        if errors:
            numbers[f"mechanism {mech:#x} errors"] = errors
    return numbers


def family_of(row):
    """The family the report states for a key operation row. A row of which
    every operation failed has no completion to name it from; then what the
    report itself says the key was at the time."""
    family = (row.get("inferred_family") or {}).get("value")
    if family:
        return family
    if row["started"] and row["started"] == row["failed"]:
        return METADATA_FAMILY.get(
            str(row.get("metadata_at_use")).split("_")[0], "unknown")
    return "unknown"


def stated_bits(row, family):
    """The key size the report states for a row of this family, or None."""
    kind, _, text = str(row.get("metadata_at_use")).rpartition("_")
    if text.isdigit():
        return int(text) if METADATA_FAMILY.get(kind) == family else None
    detail = (row.get("inferred_size") or {}).get("detail") or {}
    if detail.get("size_class"):
        return detail["size_class"]
    if detail.get("kind") == "ec_class":
        return detail["octets"] * 4
    return None


def key_numbers(observations):
    keys = collections.Counter()
    for row in observations["key_operations"]:
        family = family_of(row)
        name = f"key {row['category']} {family}"
        keys[name] += row["started"]
        keys[f"{name} completed"] += row["completed"]
        keys[f"{name} failed"] += row["failed"]
        keys[f"{name} unfinished"] += (row["active"] + row["cancelled"]
                                       + row["unknown"])
        if stated_bits(row, family) == BITS.get(family):
            keys[f"{name} sized"] += row["started"]
    for row in observations["unknown_key_operations"]:
        name = f"key {row['category']}"
        # An operation that should have named a key and names none.
        if row["reason"] != "not_applicable":
            name += " without a key"
        keys[name] += row["completed"] + row["failed"] + row["active"] \
            + row["cancelled"] + row["unknown"]
        keys[f"{name} completed"] += row["completed"]
        keys[f"{name} failed"] += row["failed"]
        keys[f"{name} unfinished"] += (row["active"] + row["cancelled"]
                                       + row["unknown"])
        for mech in row["mechanisms"]:
            keys[f"{name} mechanism {mech['mechanism']:#x}"] += \
                mech["terminals"]
    for row in observations["objects"]:
        if row["creation"] not in ("generate", "generate_pair"):
            continue
        keys["key object generated"] += 1
        known = {name: value["value"]
                 for name, value in row["established"].items()}
        # A public half is named by what only its type has, the key type
        # itself is not always established.
        kind = CKK.get(known.get("key_type"))
        if known.get("ec_params") == "secp256r1":
            kind = "ec"
        elif known.get("modulus_bits"):
            kind = "rsa"
        if kind:
            # The curve names the size of an EC key; the others state it.
            bits = (BITS["ec"] if kind == "ec" else known.get("modulus_bits")
                    or (known.get("value_len") or 0) * 8)
            label = kind if bits == BITS[kind] else f"{kind} of {bits} bits"
            keys[f"key object {label}"] += 1
    return {name: n for name, n in keys.items() if n}


def inventory_numbers(path, meta, state, folder):
    report = json.loads(path.read_text(encoding="utf-8"))
    if report["schema"] != "p11scope/inventory/v1":
        raise Damaged(f"report schema {report['schema']!r}")
    paths = {m["id"]: m["paths"] for m in report["modules"]}
    mine = {i for i, p in paths.items() if meta["module"] in p}
    system = meta["command"].endswith("-system")
    # A row of a library the report does not list is a damaged report.
    counted = lambda i: bool(paths[i]) and (
        not system or state_module(paths[i][0], state))
    calls = at_no_program = elsewhere = 0
    everywhere = ended = unbound_entries = 0
    programs = set()
    mechanisms = {}
    for edge in report["edges"]:
        n = edge["entries"]["count"] or 0
        everywhere += n
        if edge["module"] in mine:
            calls += n
            if n:
                programs.add(edge["caller"])
        elif counted(edge["module"]):
            elsewhere += n
    departed = 0
    for module in report["modules"]:
        gone = module.get("departed_use")
        unbound = module.get("unbound_use")
        gone_entries = gone["entries"]["count"] if gone else 0
        no_program = unbound["entries"] if unbound else 0
        everywhere += gone_entries + no_program
        ended += gone_entries
        unbound_entries += no_program
        # Mechanisms are compared over every library of this run, as
        # profile's table is: behind the p11-kit proxy they are not at the
        # library the program loaded.
        if gone and (module["id"] in mine or counted(module["id"])):
            add_mechanisms(mechanisms, gone.get("mechanisms") or [])
        if module["id"] not in mine:
            if counted(module["id"]):
                elsewhere += gone_entries + no_program
            continue
        if gone:
            calls += gone_entries
            departed += gone["callers"]
        calls += no_program
        at_no_program += no_program
    for edge in report["semantic_edges"]:
        if edge["module"] in mine or counted(edge["module"]):
            add_mechanisms(mechanisms, edge["mechanisms"] or [])
    numbers = {"calls": calls, "calls at no program": at_no_program,
               "calls at another library": elsewhere,
               "programs": len(programs) + departed}
    screen = inventory_screen(folder / "observer.out")
    odd = {}
    same(odd, "total of the layers: entries",
         report["layer_totals"]["logical_entries"], everywhere)
    if screen["all entries"] is not None:
        same(odd, "screen: entries at all providers", screen["all entries"],
             everywhere)
    same(odd, "screen: entries of ended programs", screen["ended entries"],
         ended)
    if screen["unidentified"] is not None:
        same(odd, "screen: calls of unidentified callers",
             screen["unidentified"], unbound_entries)
    observations = report["object_observations"]
    if observations["status"] == "unavailable":
        numbers["key and session tables"] = "unavailable"
    else:
        numbers.update(key_numbers(observations))
        states = [s["status"] for s in observations["sessions"]]
        numbers["sessions opened"] = len(states)
        numbers["sessions closed"] = states.count("closed")
        same(odd, "screen: the line about keys", screen["keys"],
             (len(observations["objects"]), observations["revision"],
              observations["status"], len(states)))
        tallies = collections.Counter()
        for row in (observations["key_operations"]
                    + observations["unknown_key_operations"]):
            for column in ("completed", "failed", "active"):
                tallies[(row["category"], column)] += row[column]
        for key in sorted(set(tallies) | set(screen["tallies"])):
            same(odd, f"screen: {key[0]} {key[1]}", screen["tallies"][key],
                 tallies[key])
    if mechanisms:
        numbers.update(mechanism_numbers(mechanisms))
        kinds = {"mechanism"}
    else:
        numbers["mechanism tables"] = "unavailable"
        kinds = set()
    kinds |= {"calls", "programs", "key", "sessions"}
    # The word is the one inventory printed; the JSON has none.
    if not system:
        numbers["complete"] = screen["word"]
        kinds.add("complete")
    if meta["command"].endswith("-pid"):
        note = report.get("child_programs_not_included", "absent")
        numbers["child programs left out"] = "no" if note == "absent" \
            else "yes"
        same(odd, "screen: child programs", screen["children"],
             (numbers["child programs left out"],
              None if note == "absent" else note))
        kinds.add("child")
    return numbers, kinds, odd


def read_report(folder, meta, state):
    name = meta["command"].split("-")[0]
    if name == "trace":
        return trace_numbers(folder / "report.txt", meta, state, folder)
    if name == "inventory":
        return inventory_numbers(folder / "report.json", meta, state, folder)
    report = json.loads((folder / "report.json").read_text(encoding="utf-8"))
    schema = "p11scope/observed-profile/v3"
    if meta["command"] == "metrics":
        schema += "-metrics"
    if report["schema"] != schema:
        raise Damaged(f"report schema {report['schema']!r}")
    return profile_numbers(report, meta, state, folder)
