#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""What the evidence oracles share: strict evidence reading and the checks on
a provider's physical identity. Imported by the oracles, never run.

An oracle runs under `python3 -I`, which leaves its directory off sys.path:
it inserts that directory itself before the import.
"""

import argparse
import json
from pathlib import Path
import re
import stat


class EvidenceError(Exception):
    pass


def require(condition, detail):
    if not condition:
        raise EvidenceError(detail)


def integer(value):
    return type(value) is int and 0 <= value < 2**64


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key: " + key)
        result[key] = value
    return result


def parse(text):
    return json.loads(text, object_pairs_hook=unique_object)


def read(path):
    require(stat.S_ISREG(path.stat().st_mode), "evidence must be a regular file")
    require(path.stat().st_size <= 64 * 1024 * 1024, "evidence exceeds size limit")
    return path.read_text(encoding="utf-8")


def identity(value):
    require(isinstance(value, dict), "missing physical identity")
    dev = value.get("dev")
    require(isinstance(dev, list) and len(dev) == 2 and all(integer(x) for x in dev),
            "invalid device identity")
    require(integer(value.get("ino")) and value["ino"] > 0, "invalid inode identity")
    require(isinstance(value.get("sha256"), str) and
            re.fullmatch(r"[0-9a-f]{64}", value["sha256"]), "missing provider hash")
    return (*dev, value["ino"], value["sha256"])


def provider_pin(value):
    physical = identity(value)
    anchor = value.get("mapping")
    require(isinstance(anchor, dict) and isinstance(anchor.get("dev"), list) and
            all(integer(x) for x in anchor["dev"]) and anchor["dev"] == list(physical[:2]) and
            type(anchor.get("ino")) is int and anchor["ino"] == physical[2] and
            type(anchor.get("file_offset")) is int and anchor["file_offset"] == 0 and
            integer(anchor.get("length")) and anchor["length"] > 0 and
            anchor.get("permissions") == "r--p", "missing or invalid independent mapping anchor")
    file = value.get("file_identity")
    require(isinstance(file, dict), "missing private FD identity")
    dev = file.get("dev")
    require(isinstance(dev, list) and len(dev) == 2 and all(integer(x) for x in dev) and
            type(file.get("ino")) is int and file["ino"] == physical[2] and
            integer(file.get("size")) and file["size"] >= anchor["length"] and
            all(type(file.get(key)) is int for key in ("mtime_ns", "ctime_ns")),
            "invalid private FD identity")
    return physical, (*dev, file["ino"], file["size"], file["mtime_ns"], file["ctime_ns"])


def ownership(row):
    """Validate the v3 exclusive ownership relation; absence has no authority."""
    require({"module", "module_ambiguous", "module_unresolved"} <= set(row),
            "missing required row ownership evidence")
    ambiguous, unresolved = row["module_ambiguous"], row["module_unresolved"]
    require(type(ambiguous) is bool and type(unresolved) is bool, "invalid row ownership flag")
    module = row["module"]
    if module is None:
        require(ambiguous != unresolved, "null module requires exactly one ownership reason")
        return None
    require(not ambiguous and not unresolved, "nonnull module contradicts ownership reason")
    require(isinstance(module, dict) and {"dev", "ino", "sha256"} <= set(module),
            "missing module ownership identity")
    dev = module["dev"]
    require(isinstance(dev, list) and len(dev) == 2 and all(integer(x) for x in dev) and
            integer(module["ino"]) and module["ino"] > 0, "invalid module ownership identity")
    if module["sha256"] is None:
        return None
    return identity(module)


def judge_cell(description, judge, argv=None):
    """The command line of an inventory cell oracle: read the four inputs,
    print one typed result row, exit 0 only for a judged pass."""
    parser = argparse.ArgumentParser(description=description)
    for option in ("report", "ledger", "receipt", "cell", "event-log"):
        parser.add_argument("--" + option, required=True)
    args = parser.parse_args(argv)
    result = {"cell": args.cell, "pass": False, "detail": "", "qualification": "failed"}
    try:
        qualification, detail, proof = judge(read(Path(args.report)), read(Path(args.ledger)),
                                             parse(read(Path(args.receipt))),
                                             read(Path(args.event_log)), args.cell)
        result.update({"pass": True, "qualification": qualification, "detail": detail,
                       "proof": proof})
        code = 0
    except (EvidenceError, OSError, ValueError, TypeError, KeyError, AttributeError,
            AssertionError) as error:
        result["detail"] = str(error)
        code = 1
    print(json.dumps(result, sort_keys=True))
    return code
