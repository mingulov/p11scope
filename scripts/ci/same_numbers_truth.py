# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""The driver's own record of its calls, as the numbers a report is to print."""

import collections
from pathlib import Path

# The key type names of the driver as inventory names the families.
FAMILY = {"AES": "aes", "GENERIC": "generic_secret", "RSA": "rsa", "EC": "ec"}
# What a successful call of one of these mechanisms makes: the key operation
# that inventory lists for it and the key objects.
GENERATORS = {
    0x1080: ("generate_key", ("aes",)),
    0x350: ("generate_key", ("generic_secret",)),
    0x0: ("generate_key_pair", ("rsa", None)),
    0x1040: ("generate_key_pair", ("ec", None)),
}
# A verification that ends with one of these ends its operation with an error.
# Any other failure of a Sign or Verify call leaves the operation going.
ENDS_WITH_ERROR = (0xc0, 0xc1)


class Damaged(Exception):
    """A record that cannot be read as what it claims to be."""


def call_numbers(calls, errors):
    """calls {function: n}, errors {(function, rv): n}."""
    failed = collections.Counter()
    for (name, _), n in errors.items():
        failed[name] += n
    numbers = {"calls": sum(calls.values()),
               "errors": sum(failed.values()),
               "succeeded": sum(calls.values()) - sum(failed.values())}
    for name, n in calls.items():
        numbers[f"calls {name}"] = n
        numbers[f"errors {name}"] = failed[name]
        numbers[f"succeeded {name}"] = n - failed[name]
    numbers.update({f"error {name} {rv:#x}": n
                    for (name, rv), n in errors.items()})
    return numbers


def surviving_image(lines):
    """(pid, exec count) of the image that reaches the end of the scene."""
    first = lines[0].split()[1]
    return first, sum(line.split()[1::2] == [first, "exec"]
                      for line in lines)


def threads(path):
    """{(pid, tid): calls} of everything the driver did."""
    made = collections.Counter()
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        _, pid, tid, what, *_ = line.split()
        if what == "call":
            made[(pid, tid)] += 1
    return made


def library_version(path):
    """The libraryVersion the driver read with C_GetInfo, or None."""
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        fields = line.split()
        if fields[3] == "library":
            return fields[4]
    return None


def truth(path, command, image=None):
    """What the driver did, as the numbers one command is to print. With
    image, only what that one process image did."""
    attached = command not in ("run", "metrics")
    # --pid is that process: what its children call is not asked of it.
    only_first = command.endswith("-pid")
    first = None
    pids = set()
    calls = collections.Counter()
    errors = collections.Counter()
    uses = collections.Counter()
    failed = collections.Counter()
    keys = collections.Counter()
    last_key = {}
    opened = closed = logins = 0
    live = collections.Counter()
    programs = set()
    execs = collections.Counter()
    ended = False
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        phase, pid, tid, what, *rest = line.split()
        if what == "died":
            raise Damaged("the driver died: " + " ".join(rest))
        if what == "end":
            ended = True
        if what == "exec":
            execs[pid] += 1
        first = first or pid
        pids.add(pid)
        if only_first and pid != first:
            continue
        if image is not None and (pid, execs[pid]) != image:
            continue
        # An attached command starts after the getter call that loads the
        # library; the driver marks what came before that as "pre".
        if attached and phase == "pre":
            continue
        if what == "call":
            name, rv = rest[0], int(rest[1], 16)
            calls[name] += 1
            programs.add((pid, execs[pid]))
            if rv:
                errors[(name, rv)] += 1
            elif name == "C_Login":
                logins += 1
            elif name == "C_DigestInit":
                keys["key digest"] += 1
                keys["key digest completed"] += 1
                keys["key digest mechanism 0x250"] += 1
            if rv in ENDS_WITH_ERROR and name.startswith("C_Verify"):
                row = last_key[(pid, tid, "verify")]
                keys[f"{row} failed"] += 1
                keys[f"{row} completed"] -= 1
        elif what == "use":
            mech = int(rest[0], 16)
            uses[mech] += 1
            if int(rest[1], 16):
                failed[mech] += 1
        elif what == "key":
            op, family = rest[:2]
            row = f"key {op} {FAMILY[family]}"
            last_key[(pid, tid, op)] = row
            for column in ("", " completed", " sized"):
                keys[row + column] += 1
        elif what == "session":
            if rest[0] == "open":
                opened += 1
                live[pid] += 1
            elif rest[0] == "close":
                closed += 1
                live[pid] -= 1
            else:
                closed += live[pid]
                live[pid] = 0
    if not ended or not calls:
        raise Damaged("the driver did not reach the end of the scene")
    numbers = call_numbers(calls, errors)
    numbers["calls at another library"] = 0
    numbers["calls at no program"] = 0
    numbers["sessions opened"] = opened
    numbers["sessions closed"] = closed
    numbers["sessions still open"] = opened - closed
    numbers["logins"] = logins
    numbers["in flight"] = 0
    for mech, n in uses.items():
        numbers[f"mechanism {mech:#x} calls"] = n
        if failed[mech]:
            numbers[f"mechanism {mech:#x} errors"] = failed[mech]
    for mech, (op, objects) in GENERATORS.items():
        made = uses[mech] - failed[mech]
        if not made:
            continue
        for column in ("", " completed", f" mechanism {mech:#x}"):
            keys[f"key {op}{column}"] += made
        for family in objects:
            keys["key object generated"] += made
            if family:
                keys[f"key object {family}"] += made
    numbers.update({name: n for name, n in keys.items() if n})
    numbers["programs"] = len(programs)
    numbers["complete"] = "COMPLETE"
    numbers["child programs left out"] = (
        "yes" if only_first and pids - {first} else "no")
    return numbers
