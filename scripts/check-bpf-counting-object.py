#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Counting rules read from built BPF objects, so they hold for what users load.

1. No count is added without an atomic. Programs on one CPU interleave since
   Linux 6.1, so a load, arithmetic, store of the same map cell loses updates.
   OWNED lists the cells one thread or task owns.
2. A lost record is counted. When a ring reservation or output, or an insert
   into a stash map, fails, every path looks a loss cell up before the
   function ends.
3. No info row outlives its thread. Where the info maps exist, the exec and
   exit programs both delete from them, and a stash row deleted there is
   counted as an abandoned call.

Arguments: the object files.
"""
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.dont_write_bytecode = True
from _loader import load_path

STOP = load_path(Path(__file__).with_name("check-stop-gate-object.py"), "stop_gate_contract")
D = STOP.D

# Maps whose rows one thread owns; a plain update of such a row cannot race.
PRIVATE = frozenset({"NEST", "START", "OBJECT_START", "INFO_START", "INFO_LIVE"})
LOSS = lambda name: "EVIDENCE" in name or name == "COUNTERS"
LOAD = re.compile(r"[rw](\d+) = \*\((u\d+) \*\)\(r(\d+) ([+-] 0x[0-9a-f]+)\)")
STORE = re.compile(r"\*\((u\d+) \*\)\(r(\d+) ([+-] 0x[0-9a-f]+)\) = [rw](\d+)")
ARITHMETIC = re.compile(r"[rw](\d+) (\+|-|\||&|\^)= (?:[rw]\d+|-?0x[0-9a-f]+)")
MOVE = re.compile(r"[rw](\d+) = [rw](\d+)")
DEFINES = re.compile(r"[rw](\d+)\s")
LOCAL_LABEL = re.compile(r"(?m)^[0-9a-f]+ <(?:LBB|Ltmp)[^>]*>:\n")
JUMP = re.compile(r"if [rw](\d+) (s?[<>]=?|==|!=) (?:[rw](\d+)|(-?0x[0-9a-f]+)) goto")
CONSTANT = re.compile(r"[rw](\d+) = (-?0x[0-9a-f]+)(?: ll)?")
ALU = re.compile(r"[rw](\d+) (\+|-|\||&|\^)= (?:[rw](\d+)|(-?0x[0-9a-f]+))")
SPILL = re.compile(r"\*\(u(?:32|64) \*\)\(r10 - (0x[0-9a-f]+)\) = [rw](\d+)")
RELOAD = re.compile(r"[rw](\d+) = \*\(u(?:32|64) \*\)\(r10 - (0x[0-9a-f]+)\)")
# helper number: (what a failure returns, maps it is checked on; None = any)
FALLIBLE = {
    "0x83": (0, None),  # ringbuf_reserve
    "0x82": (-1, None),  # ringbuf_output
    "0x2": (-1, frozenset({"INFO_START", "INFO_LIVE", "EVIDENCE_START"})),  # map_update_elem
}
# The pop re-inserts the row it just read and is its only writer.
CANNOT_FAIL = ("live_pop",)


def functions(path):
    """Each function of each section, and {function: {pc: callee}} for the
    calls within the object (the others are kernel helpers)."""
    disassembly = LOCAL_LABEL.sub("", STOP.disassemble(path))
    calls = {}
    for caller, _, pc, target in D.internal_call_targets(disassembly):
        calls.setdefault(caller, {})[pc] = target
    bodies = []
    for section, body in STOP.ENTRY.sections(disassembly).items():
        for name, lines in D.function_blocks(body).items():
            insns, graph = D.instruction_graph(lines)
            if insns:
                bodies.append((section, name, lines, insns, graph))
    return bodies, calls


def plain_updates(insns, graph, facts):
    """(map, offset, width) of every store into a shared map cell of a value
    loaded from that address and then changed by arithmetic."""
    texts = dict(insns)
    incoming = {insns[0][0]: {}}
    pending = [insns[0][0]]
    while pending:
        pc = pending.pop()
        state = incoming[pc].copy()
        text = texts[pc]

        def kill(register):
            state.pop(register, None)
            for key, value in list(state.items()):
                if value[0] == register:
                    state.pop(key)

        if "call " in text:
            for register in range(6):
                kill(str(register))
        elif match := LOAD.fullmatch(text):
            target, _, base, offset = match.groups()
            cell = facts.get(pc, {}).get("r" + base)
            kill(target)
            if cell and cell[0] == "cell" and target != base:
                state[target] = (base, offset, False, cell[1])
        elif match := ARITHMETIC.fullmatch(text):
            target = match.group(1)
            value = state.get(target)
            kill(target)
            if value:
                state[target] = (value[0], value[1], True, value[3])
        elif match := MOVE.fullmatch(text):
            target, source = match.groups()
            value = state.get(source)
            kill(target)
            if value and value[0] != target:
                state[target] = value
        elif not STORE.fullmatch(text) and (match := DEFINES.match(text)):
            kill(match.group(1))
        for successor in graph[pc]:
            merged = state.copy() if successor not in incoming else {
                key: value for key, value in incoming[successor].items()
                if state.get(key) == value}
            if incoming.get(successor) != merged:
                incoming[successor] = merged
                pending.append(successor)
    for pc, text in insns:
        if match := STORE.fullmatch(text):
            width, base, offset, source = match.groups()
            value = incoming.get(pc, {}).get(source)
            if value and value[2] and value[:2] == (base, offset) and value[3] not in PRIVATE:
                yield value[3], offset, width


def looks_up_loss(pc, text, facts):
    table = facts.get(pc, {}).get("r1")
    return text == "call 0x1" and bool(table) and table[0] == "map" and LOSS(table[1])


def compare(left, relation, right):
    if not relation.startswith("s"):
        left, right = left % 2**64, right % 2**64
    relation = relation.removeprefix("s")
    return {"==": left == right, "!=": left != right, ">": left > right,
            "<": left < right, ">=": left >= right, "<=": left <= right}[relation]


def step(text, known):
    """The registers and stack slots with a known constant after `text`."""
    known = dict(known)
    if "call " in text:
        for register in range(6):
            known.pop(f"r{register}", None)
    elif match := CONSTANT.fullmatch(text):
        known["r" + match.group(1)] = int(match.group(2), 16)
    elif match := SPILL.fullmatch(text):
        slot, source = match.groups()
        known.pop(slot, None)
        if "r" + source in known:
            known[slot] = known["r" + source]
    elif match := RELOAD.fullmatch(text):
        target, slot = match.groups()
        known.pop("r" + target, None)
        if slot in known:
            known["r" + target] = known[slot]
    elif match := MOVE.fullmatch(text):
        target, source = match.groups()
        known.pop("r" + target, None)
        if "r" + source in known:
            known["r" + target] = known["r" + source]
    elif match := ALU.fullmatch(text):
        target, operator, other, immediate = match.groups()
        left = known.pop("r" + target, None)
        right = known.get("r" + other) if other else int(immediate, 16)
        if left is not None and right is not None:
            known["r" + target] = {"+": left + right, "-": left - right, "|": left | right,
                                   "&": left & right, "^": left ^ right}[operator]
    elif not text.endswith("= 0x20") and (match := DEFINES.match(text)):
        known.pop("r" + match.group(1), None)
    return known


def constants_before(insns, graph):
    """What is constant on every way to each instruction."""
    texts = dict(insns)
    incoming = {insns[0][0]: {}}
    pending = [insns[0][0]]
    while pending:
        pc = pending.pop()
        state = step(texts[pc], incoming[pc])
        for successor in graph[pc]:
            merged = state if successor not in incoming else {
                key: value for key, value in incoming[successor].items()
                if state.get(key) == value}
            if incoming.get(successor) != merged:
                incoming[successor] = merged
                pending.append(successor)
    return incoming


def uncounted_exit(start, result, insns, graph, counts):
    """The exit reached, after the call at `start` returns `result`, without
    passing one of `counts`; or None."""
    texts = dict(insns)
    before = constants_before(insns, graph).get(start, {})
    entered = step(texts[start], before) | {"r0": result}
    pending = [(graph[start][0], tuple(sorted(entered.items())))]
    seen = set()
    while pending:
        pc, items = pending.pop()
        if (pc, items) in seen or pc in counts:
            continue
        seen.add((pc, items))
        known = dict(items)
        text = texts[pc]
        successors = graph[pc]
        if text == "exit":
            return pc
        if match := JUMP.match(text):
            register, relation, other, immediate = match.groups()
            left = known.get("r" + register)
            right = known.get("r" + other) if other else int(immediate, 16)
            if left is not None and right is not None:
                successors = [successors[0] if compare(left, relation, right)
                              else successors[-1]]
        state = tuple(sorted(step(text, known).items()))
        pending.extend((successor, state) for successor in successors)
    return None


def check(path):
    found, calls = functions(path)
    bodies = [(section, name, insns, graph, STOP.counter_cell_facts(lines))
              for section, name, lines, insns, graph in found]
    # Subprograms that count: a call to one counts too.
    counting = {name for _, name, insns, _, facts in bodies
                if any(looks_up_loss(pc, text, facts) for pc, text in insns)}
    # A subprogram that only returns the result hands the count to its callers.
    wrappers = {}
    for section, name, insns, _, _ in bodies:
        for (_, text), (_, following) in zip(insns, insns[1:]):
            if section == ".text" and following == "exit" and text.removeprefix("call ") in FALLIBLE:
                wrappers[name] = text.removeprefix("call ")
    failures, sites = [], 0
    for section, name, insns, graph, facts in bodies:
        for table, offset, width in plain_updates(insns, graph, facts):
            failures.append(f"{section}:{name}: non-atomic update of {table} {offset} ({width})")
        local = calls.get(name, {})
        counts = {pc for pc, text in insns
                  if looks_up_loss(pc, text, facts) or local.get(pc) in counting}
        for pc, text in insns:
            helper = wrappers.get(local[pc]) if pc in local else text.removeprefix("call ")
            if helper not in FALLIBLE or any(part in name for part in CANNOT_FAIL) or (
                    pc not in local and wrappers.get(name) == helper):
                continue
            failure, maps = FALLIBLE[helper]
            table = facts.get(pc, {}).get("r1")
            if maps is not None and not (table and table[0] == "map" and table[1] in maps):
                continue
            sites += 1
            lost = uncounted_exit(pc, failure, insns, graph, counts)
            if lost is not None:
                failures.append(f"{section}:{name}: failed call {helper} at {pc} on "
                                f"{table and table[-1]} is not counted (exit at {lost})")
    return failures + check_teardown(bodies, calls, counting), sites


TEARDOWN = ("raw_tp/sched_process_exec", "raw_tp/sched_process_exit")
INFO_ROWS = frozenset({"INFO_START", "INFO_LIVE"})


def check_teardown(bodies, calls, counting):
    """Rule 3 on one object: the faults, empty where there are no info maps."""
    by_name = {name: (insns, graph, facts) for _, name, insns, graph, facts in bodies}
    used = {value[1] for _, _, _, _, facts in bodies for state in facts.values()
            for value in state.values() if value[0] == "map"}
    if not used & INFO_ROWS:
        return []
    failures = []
    for root in TEARDOWN:
        pending = [name for section, name, *_ in bodies if section == root]
        assert pending, f"missing {root}"
        reached, deleted = set(), set()
        while pending:
            name = pending.pop()
            if name in reached:
                continue
            reached.add(name)
            insns, graph, facts = by_name[name]
            local = calls.get(name, {})
            pending.extend(local.values())
            counts = {pc for pc, text in insns
                      if looks_up_loss(pc, text, facts) or local.get(pc) in counting}
            for pc, text in insns:
                table = facts.get(pc, {}).get("r1")
                if text != "call 0x3" or pc in local or not table or table[-1] not in INFO_ROWS:
                    continue
                deleted.add(table[-1])
                if table[-1] == "INFO_START" and (
                        lost := uncounted_exit(pc, 0, insns, graph, counts)) is not None:
                    failures.append(f"{root}: {name}: abandoned stash row at {pc} is not "
                                    f"counted (exit at {lost})")
        if deleted != INFO_ROWS:
            failures.append(f"{root}: deletes only {sorted(deleted)} of the info rows")
    return failures


def main(paths):
    failed = []
    for path in paths:
        failures, sites = check(path)
        print(f"{Path(path).name}: {sites} fallible record site(s), {len(failures)} fault(s)")
        failed.extend(f"{Path(path).name}: {line}" for line in failures)
    if failed:
        raise SystemExit("\n".join(failed))


if __name__ == "__main__":
    main(sys.argv[1:])
