#!/usr/bin/python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""sudo tripwire for the canary observer-verbosity probe.

Records every privileged invocation and succeeds without privilege. For
a stopped-canary launch it also plants the START mapdump the harness
links after safe-start lanes, since no real acquisition runs. The
reclaim_root_output pair is allowed only confined to the configured
work root (same rule as the other fake sudos); anything else shaped
like chown/chmod is refused loudly instead of succeeding silently.
"""
import json
import os
from pathlib import Path
import sys

config = json.loads(Path(os.environ["P11SCOPE_CANARY_ARGV_CONFIG"]).read_text())
row = {"kind": "sudo", "argv": sys.argv[1:], "cwd": os.getcwd()}
with Path(config["events"]).open("a", encoding="utf-8") as stream:
    stream.write(json.dumps(row, sort_keys=True) + "\n")

ROOT = Path(os.path.realpath(config["work_root"]))
arguments = sys.argv[1:]
stripped = arguments[1:] if arguments[:1] == ["-n"] else arguments


def confined(paths):
    return bool(paths) and all(
        Path(value).is_absolute()
        and ".." not in Path(value).parts
        and Path(value).is_relative_to(ROOT) for value in paths)


def refuse():
    print("unknown external sudo operation", file=sys.stderr)
    raise SystemExit(94)


if stripped[:1] == ["chown"]:
    if (stripped[1:2] == ["-R"]
            and stripped[2:3] == [f"{os.getuid()}:{os.getgid()}"]
            and confined(stripped[3:])):
        raise SystemExit(0)
    refuse()
if stripped[:1] == ["chmod"]:
    if stripped[1:3] == ["-R", "u+rwX"] and confined(stripped[3:]):
        raise SystemExit(0)
    refuse()
if "scripts/capture-stopped-canary.py" in arguments:
    lane, out_dir = None, None
    for index, token in enumerate(arguments):
        if token == "--lane" and index + 1 < len(arguments):
            lane = arguments[index + 1]
        elif token == "--out-dir" and index + 1 < len(arguments):
            out_dir = arguments[index + 1]
    if lane is None or out_dir is None:
        raise SystemExit("sudo stub: canary launch without --lane/--out-dir")
    (Path(out_dir) / f"mapdump_START_{lane}.json").write_text("{}\n", encoding="utf-8")
