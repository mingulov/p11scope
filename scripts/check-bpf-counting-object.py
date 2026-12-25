#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Counting rules read from built BPF objects, so they hold for what users load.

1. No count is added without an atomic. Programs on one CPU interleave since
   Linux 6.1, so a load, arithmetic, store of the same map cell loses updates,
   also where a subprogram gets the cell's address from its caller. PRIVATE
   lists the maps whose rows one thread owns. A counter is never set, only
   added to: no plain store into a counting map, and no update that may
   replace a row of one.
2. A lost record is counted in its own cell. When a ring reservation or
   output, or a map update, fails, every path looks up the cell LOSS_CELLS
   names for that map before the function ends. A map without a name there is
   a fault, so a new stash map has to say where its losses go. The info stash
   also counts a nested overwrite and an unmatched return.
3. No info row outlives its thread. Every map that probe code fills is also
   deleted from by the exec and exit programs, unless ROWS_KEPT says why not,
   and an info stash row deleted there is counted as an abandoned call.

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
LOSS = lambda name: ("EVIDENCE" in name and name != "EVIDENCE_START") or name == "COUNTERS"
COUNTING = lambda name: LOSS(name) or name in {"STATS", "PRODUCED", "RV_COUNTS", "CALLER_USE"}
# A best-effort maximum, never a sum.
MAXIMA = frozenset({("STATS", 0x20)})
# failing map: (map, index) of the cell that counts it
LOSS_CELLS = {
    "DISCOVERY": ("COUNTERS", 0),
    "EVENTS": ("EVIDENCE", 0),
    "EVIDENCE_START": ("EVIDENCE", 9),
    "NEST": ("EVIDENCE", 12),
    "CALLER_USE": ("CALLER_EVIDENCE", 2),
    "INFO": ("INFO_EVIDENCE", 4),
    "INFO_START": ("INFO_EVIDENCE", 0),
    "INFO_LIVE": ("INFO_EVIDENCE", 0),
}
UNMATCHED_INFO = ("INFO_EVIDENCE", 1)
NESTED_INFO = ("INFO_EVIDENCE", 2)
ABANDONED_INFO = ("INFO_EVIDENCE", 5)
# Updated by the native code, which hands the status to its caller; RV_COUNTS
# is retried and counted as its own case.
NATIVE_ROWS = frozenset({"START", "OBJECT_START", "JOURNAL_START", "INSTANCE_START",
                         "DISCOVERY_STATE", "RV_COUNTS"})
ROWS_KEPT = {
    "CALLER_USE": "the rows are the result",
    "EVIDENCE_START": "a row is bound to its START stamp and refused when stale",
    **{name: "cleared by the native owner" for name in NATIVE_ROWS},
}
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
    "0x2": (-1, None),  # map_update_elem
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


def cell_lookups(name, cell, by_name, calls):
    """Whether an instruction of `name` looks up exactly the cell (map, index),
    given the constants known on the path that reaches it. A call to a
    subprogram that does so on every path counts too."""
    map_name, index = cell
    insns, _, facts = by_name[name]
    texts, order = dict(insns), [pc for pc, _ in insns]
    local = calls.get(name, {})

    def looks_up(pc, known):
        if target := local.get(pc):
            if target not in by_name:
                return False
            callee, graph, _ = by_name[target]
            arguments = {key: value for key, value in known.items()
                         if key in {"r1", "r2", "r3", "r4", "r5"}}
            return uncounted_exit(None, 0, callee, graph,
                                  cell_lookups(target, cell, by_name, calls),
                                  known=arguments) is None
        table = facts.get(pc, {}).get("r1")
        if texts[pc] != "call 0x1" or not table or table[:2] != ("map", map_name):
            return False
        position = order.index(pc)
        for earlier in reversed(order[max(0, position - 8):position]):
            if match := re.fullmatch(r"r2 \+= -(0x[0-9a-f]+)", texts[earlier]):
                return known.get(match.group(1)) == index
        return False

    return looks_up


def seeded_facts(found, calls):
    """(name, insns, graph, facts) of every subprogram entered with cell
    addresses in its argument registers, once for each distinct set of them."""
    by_name = {name: (lines, insns, graph) for _, name, lines, insns, graph in found}
    pending = [(name, lines, insns, graph, STOP.counter_cell_facts(lines))
               for _, name, lines, insns, graph in found]
    done, result = set(), []
    while pending:
        name, _, _, _, facts = pending.pop()
        for pc, target in calls.get(name, {}).items():
            seed = {key: value for key, value in facts.get(pc, {}).items()
                    if key in {"r1", "r2", "r3", "r4", "r5"} and value[0] == "cell"}
            entry = (target, tuple(sorted(seed.items())))
            if not seed or target not in by_name or entry in done:
                continue
            done.add(entry)
            lines, insns, graph = by_name[target]
            seeded = STOP.counter_cell_facts(lines, seed)
            result.append((target, insns, graph, seeded))
            pending.append((target, lines, insns, graph, seeded))
    return result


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


def uncounted_exit(start, result, insns, graph, counts, goals=None, known=()):
    """The exit (or one of `goals`) reached, after the call at `start` returns
    `result`, without passing one of `counts`; or None. A `start` of None walks
    from the first instruction, with `known` constant there."""
    texts = dict(insns)
    if start is None:
        pending = [(insns[0][0], tuple(sorted(dict(known).items())))]
    else:
        before = constants_before(insns, graph).get(start, {})
        entered = step(texts[start], before) | {"r0": result}
        pending = [(graph[start][0], tuple(sorted(entered.items())))]
    seen = set()
    while pending:
        pc, items = pending.pop()
        known = dict(items)
        if (pc, items) in seen or (counts(pc, known) if callable(counts) else pc in counts):
            continue
        seen.add((pc, items))
        text = texts[pc]
        successors = graph[pc]
        if pc in goals if goals is not None else text == "exit":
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


def check_counters(where, insns, graph, facts, failures):
    """Rule 1 on one function."""
    for table, offset, width in plain_updates(insns, graph, facts):
        failures.add(f"{where}: non-atomic update of {table} {offset} ({width})")
    flags = constants_before(insns, graph)
    for pc, text in insns:
        state = facts.get(pc, {})
        if match := STORE.fullmatch(text):
            cell = state.get("r" + match.group(2))
            offset = int(match.group(3).replace(" ", ""), 16)
            if cell and cell[0] == "cell" and COUNTING(cell[1]) and (cell[1], offset) not in MAXIMA:
                failures.add(f"{where}: plain store into the counter {cell[1]} at {pc}")
        table = state.get("r1")
        if text == "call 0x2" and table and table[0] == "map" and COUNTING(table[1]):
            if flags.get(pc, {}).get("r4") != 1:
                failures.add(f"{where}: update at {pc} may replace a row of {table[1]}")


def check(path):
    found, calls = functions(path)
    bodies = [(section, name, insns, graph, STOP.counter_cell_facts(lines))
              for section, name, lines, insns, graph in found]
    # A subprogram that only returns the result hands the count to its callers.
    wrappers = {}
    for section, name, insns, _, facts in bodies:
        for (pc, text), (_, following) in zip(insns, insns[1:]):
            if section == ".text" and following == "exit" and text.removeprefix("call ") in FALLIBLE:
                table = facts.get(pc, {}).get("r1")
                wrappers[name] = (text.removeprefix("call "), table and table[1])
    by_name = {name: (insns, graph, facts) for _, name, insns, graph, facts in bodies}
    failures, sites = set(), 0
    for name, insns, graph, facts in seeded_facts(found, calls):
        check_counters(f".text:{name}", insns, graph, facts, failures)
    for section, name, insns, graph, facts in bodies:
        check_counters(f"{section}:{name}", insns, graph, facts, failures)
        local = calls.get(name, {})
        for pc, text in insns:
            if pc in local:
                helper, table = wrappers.get(local[pc], (None, None))
            else:
                helper = text.removeprefix("call ")
                pointer = facts.get(pc, {}).get("r1")
                table = pointer[1] if pointer and pointer[0] == "map" else None
                if wrappers.get(name, (None,))[0] == helper:
                    continue
            if helper not in FALLIBLE or any(part in name for part in CANNOT_FAIL) or (
                    helper == "0x2" and (table is None or table in NATIVE_ROWS)):
                continue
            sites += 1
            if table not in LOSS_CELLS:
                failures.add(f"{section}:{name}: no loss cell is named for {table}")
                continue
            counts = cell_lookups(name, LOSS_CELLS[table], by_name, calls)
            lost = uncounted_exit(pc, FALLIBLE[helper][0], insns, graph, counts)
            if lost is not None:
                failures.add(f"{section}:{name}: failed call {helper} at {pc} on {table} is not "
                             f"counted in {LOSS_CELLS[table]} (exit at {lost})")
        check_info_stash(section, name, by_name, calls, failures)
    return sorted(failures) + check_teardown(bodies, calls), sites


def check_info_stash(section, name, by_name, calls, failures):
    """The info stash counts a nested overwrite and an unmatched return."""
    where, local = f"{section}:{name}", calls.get(name, {})
    insns, graph, facts = by_name[name]
    def on_stash(helper):
        return {pc for pc, text in insns if text == helper and pc not in local
                and facts.get(pc, {}).get("r1", ())[:2] == ("map", "INFO_START")}
    lookups, updates = on_stash("call 0x1"), on_stash("call 0x2")
    if updates:
        if uncounted_exit(None, 0, insns, graph, lookups, updates) is not None:
            failures.add(f"{where}: the info row is written without looking for one")
        nested = cell_lookups(name, NESTED_INFO, by_name, calls)
        for pc in lookups:
            if uncounted_exit(pc, 1, insns, graph, nested, updates) is not None:
                failures.add(f"{where}: a nested info overwrite is not counted")
    elif lookups:
        unmatched = cell_lookups(name, UNMATCHED_INFO, by_name, calls)
        for pc in lookups:
            if uncounted_exit(pc, 0, insns, graph, unmatched) is not None:
                failures.add(f"{where}: an unmatched info return is not counted")


TEARDOWN = ("raw_tp/sched_process_exec", "raw_tp/sched_process_exit")
def check_teardown(bodies, calls):
    """Rule 3 on one object."""
    by_name = {name: (insns, graph, facts) for _, name, insns, graph, facts in bodies}
    filled = {value[1] for _, name, insns, _, facts in bodies for pc, text in insns
              if text == "call 0x2" and pc not in calls.get(name, {})
              for key, value in facts.get(pc, {}).items() if key == "r1" and value[0] == "map"}
    kept = filled - set(ROWS_KEPT)
    if not kept:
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
            counts = cell_lookups(name, ABANDONED_INFO, by_name, calls)
            for pc, text in insns:
                table = facts.get(pc, {}).get("r1")
                if text != "call 0x3" or pc in local or not table or table[0] != "map":
                    continue
                deleted.add(table[1])
                if table[1] == "INFO_START" and (
                        lost := uncounted_exit(pc, 0, insns, graph, counts)) is not None:
                    failures.append(f"{root}: {name}: abandoned stash row at {pc} is not "
                                    f"counted (exit at {lost})")
        if kept - deleted:
            failures.append(f"{root}: leaves the rows of {sorted(kept - deleted)}")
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
