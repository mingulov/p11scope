#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Probe rules read from built BPF objects, so they hold for what users load.

1. An ordinary return retires its START. After a return probe finds the row,
   every path to its end removes it; a row left behind is taken for the next
   call's.
2. A length stash never outlives a refused entry: the stashing subprogram
   writes or deletes the row on every path.
3. An info entry reads only the arguments its kind names (allowlist-v3), and
   no target memory. The entry programs are walked once for each value of the
   published kind, through every subprogram they call.

Arguments: the object files.
"""
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.dont_write_bytecode = True
from _loader import load_path

C = load_path(Path(__file__).with_name("check-bpf-counting-object.py"), "counting_contract")

RETIRE = frozenset({"p11_owner_start_remove", "p11_owner_start_remove_reason"})
# Where a probe's argument registers lie in pt_regs (x86-64): rdi, rsi, rdx,
# rcx, r8, r9. A 32-bit caller passes its arguments on the stack instead.
ARGUMENT_REGISTERS = {0x70: 0, 0x68: 1, 0x60: 2, 0x58: 3, 0x48: 4, 0x40: 5}
# info kind: the argument positions it may read; any other value: none
INFO_ARGUMENTS = {1: {0}, 2: {0, 1}, 3: {0, 1, 2}}
# Stand-ins for the two addresses the walk follows.
CONTEXT, KIND = 1 << 61, 1 << 62
LOAD = re.compile(r"[rw](\d+) = \*\(u\d+ \*\)\(r(\d+) ([+-]) (0x[0-9a-f]+)\)")
# helpers that copy from the target's memory
USER_READS = frozenset({"call 0x4", "call 0x70", "call 0x72"})


def always_retiring(bodies, calls):
    """The retiring functions, and those that reach no exit without one."""
    retiring = set(RETIRE)
    while True:
        more = {name for _, name, insns, graph, _ in bodies
                if name not in retiring and C.uncounted_exit(
                    None, 0, insns, graph,
                    {pc for pc, target in calls.get(name, {}).items() if target in retiring}) is None}
        if not more:
            return retiring
        retiring |= more


def check_retire(bodies, calls, failures):
    """Rule 1; the number of lookups checked."""
    retiring = always_retiring(bodies, calls)
    checked = 0
    for section, name, insns, graph, _ in bodies:
        if section != "uretprobe":
            continue
        local = calls.get(name, {})
        counts = {pc for pc, target in local.items() if target in retiring}
        for pc, target in local.items():
            if target == "p11_owner_start_get":
                checked += 1
                left = C.uncounted_exit(pc, 1, insns, graph, counts)
                if left is not None:
                    failures.append(f"{name}: a return keeps the START it found at {pc} "
                                    f"(exit at {left})")
    return checked


def check_length_stash(bodies, calls, failures):
    """Rule 2; the number of stashing subprograms."""
    checked = 0
    for _, name, insns, graph, facts in bodies:
        if "stash_length_entry" not in name:
            continue
        checked += 1
        writes = {pc for pc, text in insns
                  if text in ("call 0x2", "call 0x3") and pc not in calls.get(name, {})
                  and facts.get(pc, {}).get("r1", ())[:2] == ("map", "EVIDENCE_START")}
        left = C.uncounted_exit(None, 0, insns, graph, writes)
        if left is not None:
            failures.append(f"{name}: leaves an earlier length stash in place (exit at {left})")
    return checked


class Reads:
    """What one program reads of its arguments when the kind is `kind`."""

    def __init__(self, bodies, calls, kind):
        self.by_name = {name: (dict(insns), graph, facts)
                        for _, name, insns, graph, facts in bodies}
        self.starts = {name: insns[0][0] for _, name, insns, _, _ in bodies}
        self.calls, self.kind = calls, kind
        self.registers, self.stack, self.other, self.seen = set(), set(), set(), set()

    def walk(self, name, known):
        texts, graph, facts = self.by_name[name]
        local = self.calls.get(name, {})
        pending = [(self.starts[name], tuple(sorted(known.items())))]
        while pending:
            pc, items = pending.pop()
            if (name, pc, items) in self.seen:
                continue
            self.seen.add((name, pc, items))
            known = dict(items)
            text = texts[pc]
            after = C.step(text, known)
            successors = graph[pc]
            if match := LOAD.fullmatch(text):
                target, base, sign, offset = match.groups()
                base = known.get("r" + base, 0)
                offset = int(offset, 16) * (1 if sign == "+" else -1)
                if base == KIND:
                    after["r" + target] = self.kind
                elif CONTEXT <= base < CONTEXT + 0x200:
                    if base - CONTEXT + offset in ARGUMENT_REGISTERS:
                        self.registers.add(ARGUMENT_REGISTERS[base - CONTEXT + offset])
            elif match := C.JUMP.match(text):
                register, relation, other, immediate = match.groups()
                left = known.get("r" + register)
                right = known.get("r" + other) if other else int(immediate, 16)
                if left is not None and right is not None:
                    successors = [successors[0] if C.compare(left, relation, right)
                                  else successors[-1]]
            elif pc in local:
                target = local[pc]
                if target == "p11_read_ia32_arg":
                    self.stack.add(known.get("r2", "an unknown position"))
                elif target in self.by_name:
                    self.walk(target, {key: value for key, value in known.items()
                                       if key in {"r1", "r2", "r3", "r4", "r5"}})
            elif text in USER_READS:
                self.other.add(f"{name}: {text} at {pc}")
            elif text == "call 0x71" and CONTEXT <= known.get("r3", 0) < CONTEXT + 0x200:
                self.other.add(f"{name}: copies the registers at {pc}")
            elif text == "call 0x1" and facts.get(pc, {}).get("r1", ())[:2] == ("map", "INFO_KIND"):
                after["r0"] = KIND
            pending.extend((successor, tuple(sorted(after.items()))) for successor in successors)


def check_info_arguments(bodies, calls, failures):
    """Rule 3; the number of entry programs."""
    checked = 0
    for section, name, *_ in bodies:
        abi = name.removeprefix("p11_info_entry_")
        if section != "uprobe" or abi == name:
            continue
        checked += 1
        for kind in range(5):
            reads = Reads(bodies, calls, kind)
            reads.walk(name, {"r1": CONTEXT})
            allowed = INFO_ARGUMENTS.get(kind, set())
            registers, stack = (allowed, set()) if abi == "lp64" else (set(), allowed)
            if (reads.registers, reads.stack) != (registers, stack) or reads.other:
                failures.append(
                    f"{name}: kind {kind} reads registers {sorted(reads.registers)}, stack "
                    f"{sorted(reads.stack, key=str)} {sorted(reads.other)}; allowed {sorted(allowed)}")
    return checked


def check(path):
    found, calls = C.functions(path)
    bodies = [(section, name, insns, graph, C.STOP.counter_cell_facts(lines))
              for section, name, lines, insns, graph in found]
    failures = []
    counts = (check_retire(bodies, calls, failures),
              check_length_stash(bodies, calls, failures),
              check_info_arguments(bodies, calls, failures))
    return failures, counts


def main(paths):
    failed = []
    for path in paths:
        failures, (returns, stashes, entries) = check(path)
        print(f"{Path(path).name}: {returns} START lookup(s) on return, {stashes} length "
              f"stash(es), {entries} info entry program(s), {len(failures)} fault(s)")
        failed.extend(f"{Path(path).name}: {line}" for line in failures)
    if failed:
        raise SystemExit("\n".join(failed))


if __name__ == "__main__":
    main(sys.argv[1:])
