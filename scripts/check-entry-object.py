#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Partial compiled entry/return cookie, descriptor and ABI-routing contract.

This is a caller-wiring analysis, not a BPF interpreter or a native owner proof.
Instruction decoding, ELF inspection and relocation resolution belong to the
sibling checker. The final-sink extension uses finite descriptor index domains
and separate success obligations in the same transfer/worklist analysis.
The CLI exits 2 even when these bounded obligations pass, so this
module cannot silently replace the complete source guards.
"""

import argparse
from collections import Counter, deque
import enum
import json
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.dont_write_bytecode = True
from _loader import load_sibling


D = load_sibling("check-live-discovery-object.py")
SPAN = load_sibling("check-bpf-map-defs.py")
SCHEMA = "p11scope-entry-object/v1"
BASE_FIELDS = {3, 6, 7, 8, 9, 10, 11}
LOAD = re.compile(r"([rw]\d+) = \*\(u(8|16|32|64) \*\)\(r(\d+) ([+-]) 0x([0-9a-f]+)\)")
STORE = re.compile(r"\*\(u(8|16|32|64) \*\)\(r(\d+) ([+-]) 0x([0-9a-f]+)\) = ([rw]\d+|-?0x[0-9a-f]+)")
ATOMIC_POINTER = re.compile(r"\(u(32|64) \*\)\(r(\d+) ([+-]) 0x([0-9a-f]+)\)")
EXCHANGE_POINTER = re.compile(r"(?:cmpxchg|xchg)_(32|64)\(r(\d+) ([+-]) 0x([0-9a-f]+)")
# Exact LLVM atomic spellings (grounded against clang-18 emission
# plus llvm-objdump-18/-21 renderings; widths stay parametric).
# Anything else memory/atomic-shaped is unknown and refuses.
LOCK_ATOMIC = re.compile(r"lock \*\(u(32|64) \*\)\(r(\d+) ([+-]) 0x([0-9a-f]+)\) (\+=|&=|\|=|\^=) ([rw]\d+)")
CMPXCHG_ATOMIC = re.compile(r"([rw]\d+) = cmpxchg_(32|64)\(r(\d+) ([+-]) 0x([0-9a-f]+), ([rw]\d+), ([rw]\d+)\)")
XCHG_ATOMIC = re.compile(r"([rw]\d+) = xchg_(32|64)\(r(\d+) ([+-]) 0x([0-9a-f]+), ([rw]\d+)\)")
FETCH_ATOMIC = re.compile(r"([rw]\d+) = atomic_(fetch_add|fetch_and|fetch_or|fetch_xor)\(\(u(32|64) \*\)\(r(\d+) ([+-]) 0x([0-9a-f]+)\), ([rw]\d+)\)")


class RefusalReason(enum.Enum):
    """Typed verdict reasons. Exact members, asserted by equality."""

    UNKNOWN_MEM_WRITE = "unknown_mem_write"


class RefusalError(RuntimeError):
    """A refused program verdict as a typed record, not prose."""

    def __init__(self, reason, section, name, pc, text):
        super().__init__(f"{section}:{name}:{pc}: {reason.value} refused: {text}")
        self.reason = reason
        self.section = section
        self.name = name
        self.pc = pc
        self.text = text


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def reg(name):
    return "r" + name[1:]


def value(state, operand):
    return state.get(reg(operand)) if operand[0] in "rw" else ("constant", int(operand, 16))


def number_values(fact):
    if fact and fact[0] == "constant":
        return frozenset({fact[1] & ((1 << 64)-1)})
    return fact[1] if fact and fact[0] == "finite" else None


def number_fact(numbers):
    numbers = frozenset(numbers)
    if not numbers or len(numbers) > 9 or any(not 0 <= n < 1 << 64 for n in numbers):
        return None
    return ("constant", next(iter(numbers))) if len(numbers) == 1 else ("finite", numbers)


def number_operation(left, op, right, width):
    lhs, rhs = number_values(left), number_values(right)
    if lhs is None or rhs is None:
        return None
    if op == "+=" and right[0] == "constant" and right[1] < 0:
        rhs = {right[1]}  # An emitted signed immediate may subtract safely.
    mask, results = (1 << width)-1, set()
    for a in lhs:
        for b in rhs:
            a &= mask
            if op in ("<<=", ">>=") and not 0 <= b < width:
                return None
            if op == "+=": result = a+b
            elif op == "*=": result = a*b
            elif op == "<<=": result = a << b
            elif op == ">>=": result = a >> b
            elif op == "&=": result = a & (b & mask)
            elif op == "|=": result = a | (b & mask)
            elif op == "^=": result = a ^ (b & mask)
            else: return None
            # The proof does not turn overflow into a smaller safe index.
            if not 0 <= result <= mask:
                return None
            results.add(result)
    return number_fact(results)


def side_pointer(owner, offsets):
    offsets = frozenset(offsets)
    if not offsets or len(offsets) > 9:
        return None
    return ("side", owner, next(iter(offsets)) if len(offsets) == 1 else offsets)


def narrow(fact, width):
    if not fact:
        return None
    if fact[0] == "constant":
        return ("constant", fact[1] & ((1 << width) - 1))
    if fact[0] == "finite":
        return number_fact(n & ((1 << width)-1) for n in fact[1])
    if fact[0] == "bits":
        return ("bits", fact[1] & ((1 << width)-1))
    if fact[0] == "packed":
        return ("packed", fact[1], fact[2], fact[3] & ((1 << width)-1))
    if fact[0] == "flag_or":
        left, right = narrow(fact[1], width), narrow(fact[2], width)
        if left is None or right is None:
            return None
        for old, added in ((left, right), (right, left)):
            if old[0] == "list_flags":
                projection, numbers = packed_projection(added), number_values(added)
                if projection and projection[1] == "list" and projection[2] & ~4 == 0:
                    return (*old[:3], old[3] | {projection[0]}, old[4])
                if numbers is not None and all(n & ~0x1f == 0 for n in numbers):
                    bits = old[4]
                    for n in numbers: bits |= n
                    return (*old[:4], bits)
        return ("flag_or", left, right) if width > 8 else None
    if fact[0] in ("list_flags", "contribution", "side_flags") and width >= 16:
        return fact
    if fact[0] == "list_flags" and width == 8:
        return fact
    # In-place downgrade (A′): the raw switch flag is only
    # meaningful at 32 bits and up (a byte-narrowed flag would
    # mis-test nonzero cells).
    if fact[0] == "switch_flag" and width >= 32:
        return fact
    if width == 64 or fact[0] in ("field", "object_field"):
        return fact
    if width == 32:
        if fact[0] in ("object_index", "object_optional_index", "object_function"):
            return fact
        if fact[0] == "object_result":
            return fact
        if fact[0] == "finite":
            return number_fact(n & 0xffffffff for n in fact[1])
        if fact[0] in ("scalar", "retained"):
            return (fact[0], fact[1], 32)
        if fact[0] == "key_tail":
            return ("low", fact[1])
        if fact[0] == "cookie":
            return ("low", fact[1])
        if fact[0] in ("low", "high", "selected"):
            return fact
    return None


def address(state, base, sign, offset):
    fact = state.get("r" + base)
    if not fact:
        return None
    delta = int(offset, 16) * (1 if sign == "+" else -1)
    if fact[0] in ("stack", "context", "event"):
        return (fact[0], fact[1] + delta)
    if fact[0] == "descriptor":
        return ("descriptor", fact[1], delta)
    if fact[0] == "side":
        offsets = fact[2] if isinstance(fact[2], frozenset) else {fact[2]}
        return side_pointer(fact[1], (n+delta for n in offsets))
    if fact[0] == "owned":
        return (fact[0], fact[1], fact[2] + delta)
    if fact[0] in ("function_value", "external_key", "object_descriptor"):
        return (fact[0], fact[1], fact[2] + delta)
    return None


def join_fact(left, right):
    """Must-join of one register/stack fact. Different map-helper lookups can
    join at one shared counter writeback (as in SinkProof's ("result",
    "map")): the joined pointer is still a map value disjoint from the local
    frame; only which lookup produced it is forgotten. An unrefined original
    owner/side pointer is nullable, so joining its base with zero retains that
    nullable token; it never supplies a live/non-null lifetime fact."""
    if left == right:
        return left
    if isinstance(left, tuple) and left and isinstance(right, tuple) and right:
        lhs, rhs = number_values(left), number_values(right)
        if lhs is not None and rhs is not None:
            return number_fact(lhs | rhs)
        if left[0] == right[0] == "side" and left[1] == right[1]:
            lhs = left[2] if isinstance(left[2], frozenset) else {left[2]}
            rhs = right[2] if isinstance(right[2], frozenset) else {right[2]}
            return side_pointer(left[1], set(lhs) | set(rhs))
        if left[0] == right[0] == "result":
            return ("result", "map")
        if left[0] == right[0] == "contribution":
            return ("contribution", left[1] | right[1], left[2] | right[2])
        if left[0] == right[0] == "list_flags" and left[1:3] == right[1:3]:
            return ("list_flags", left[1], left[2], left[3] | right[3], left[4] | right[4])
        for flags, zero in ((left, right), (right, left)):
            if flags[0] == "contribution" and zero == ("constant", 0):
                return flags
        # Count-only seed join: 0 joined with a marker of identity I forms
        # the exact ('seed_value', I) disjunction (a foreign I is rejected
        # at the store by the identity match); third values and
        # cross-identity seed/marker pairs fall through to None.
        for first, second in ((left, right), (right, left)):
            if first == ("constant", 0) and second[0] == "entry_marker":
                return ("seed_value", second[1])
            if first[0] == "seed_value" and second == ("constant", 0):
                return first
            if (first[0] == "seed_value" and second[0] == "entry_marker"
                    and second[1] == first[1]):
                return first
        for pointer, zero in ((left, right), (right, left)):
            if pointer[0] in ("owned", "side", "function_value") and pointer[2] == 0 and zero == ("constant", 0):
                return pointer
    return None


def forget_stack(state, offset, size):
    for key in list(state):
        if isinstance(key, tuple) and key[0] == "stack":
            if key[1] < offset + size and offset < key[1] + key[2]:
                del state[key]


def forget_event_slot(state, offset, size):
    if offset < 0x6c and 0x68 < offset + size:
        state.pop(("event_slot",), None)


def forget_atomic_memory(state, text):
    """Read-modify-write effects precede and survive result-register handling."""
    match = ATOMIC_POINTER.search(text) or EXCHANGE_POINTER.search(text)
    pointer = address(state, *match.groups()[1:]) if match else None
    base = state.get("r" + match[2]) if match else None
    if pointer and pointer[0] == "stack":
        forget_stack(state, pointer[1], int(match[1]) // 8)
    elif pointer and pointer[0] == "event":
        forget_event_slot(state, pointer[1], int(match[1]) // 8)
    elif pointer is None and base is not None and base[0] == "result":
        # As for plain stores: a map helper's result (a counter or gate cell)
        # is disjoint from the BPF frame and the reserved event.
        return
    else:
        # Unsupported syntax/address cannot establish which tracked bytes survive.
        for key in list(state):
            if isinstance(key, tuple) and key[0] in ("stack", "event_slot"):
                del state[key]


def stack_read(state, pointer, size, offset=0):
    if pointer and pointer[0] == "stack":
        start = pointer[1] + offset
        for key, fact in state.items():
            if isinstance(key, tuple) and key[0] == "stack" and key[1] == start and key[2] >= size:
                return narrow(fact, size * 8)
    return None


def capture_read(state, pointer, size, offset=0):
    if pointer and pointer[0] == "owned":
        for key, fact in state.items():
            if (isinstance(key, tuple) and key[:3] == ("owned_word", pointer[1], pointer[2]+offset)
                    and key[3] >= size):
                return narrow(fact, size*8)
        return None
    return stack_read(state, pointer, size, offset)


def capture_pointer(pointer, offset):
    return ("owned", pointer[1], pointer[2]+offset) if pointer[0] == "owned" else ("stack", pointer[1]+offset)


def forget_owned(state, owner=None, offset=None, size=None):
    for key in list(state):
        if not (isinstance(key, tuple) and key[0] == "owned_word"):
            continue
        if owner is not None and key[1] != owner:
            continue
        if offset is None:
            # No range: kill the row (or every row). Unbounded:
            # rows live past any fixed cap.
            del state[key]
        elif key[2] < offset + size and offset < key[2] + key[3]:
            del state[key]


def _flow_result_clean(flow, site):
    """Whether a lookup site provably resolves a clean map.

    flow is a Consumer._flow stash: plain {pc: state} or proof
    {(pc, visit): {partition: state}}. Every recorded r1 for the
    site must agree on one allowlisted map; a missing site, a
    disagreement, or a missing table fails closed (not clean).
    Mid-run reads are sound: site r1 can only join toward
    dropped (never map to map), which stops result manufacture
    and re-queues every downstream reader against the final
    table (pinned by test_join_drops_map_disagreement).
    """
    if not isinstance(site, int) or flow is None:
        return False
    maps = set()
    for key, entry in flow.items():
        pc = key[0] if isinstance(key, tuple) else key
        if pc != site:
            continue
        states = entry.values() if isinstance(key, tuple) else (entry,)
        for state in states:
            r1 = state.get("r1") if isinstance(state, dict) else None
            maps.add(r1[1] if r1 is not None and r1[0] == "map" else None)
    return len(maps) == 1 and next(iter(maps)) in _CLEAN_NON_ROW_MAPS


def _owned_write_effect(state, base, pointer, width, flow=None):
    """ONE owned-row write choke point: every memory-writing instruction routes here.

    base is the written-through register fact (or None), pointer its
    address() resolution (or None), width the written byte count, and
    flow the live flow table for lookup-map resolution. A resolved
    owned pointer kills exactly its overlap across every owner token
    (tokens never prove disjointness); a resolved disjoint pointer
    keeps everything; anything else kills every reachable owned row
    unless the base is a lookup result whose site provably resolves
    a clean-map lookup in the flow table. retire_owner is the only
    other forgetter (row lifetime, not a write).
    """
    if pointer is not None and pointer[0] == "owned":
        forget_owned(state, None, pointer[2], width)
        return
    if pointer is not None:
        return
    if base is not None and base[0] == "result" \
            and _flow_result_clean(flow, base[1]):
        return
    forget_owned(state)


def _before_result_clean(consumer, before, reg):
    """Whether reg holds a proven-clean lookup result in a proof state."""
    base = before.get(reg)
    if base is None or base[0] != "result":
        return False
    return _flow_result_clean(getattr(consumer, "_flow", None), base[1])


# Helpers proven not to write caller stack memory. Each entry cites
# its kernel prototype (bpf_helper_defs.h / man bpf-helpers) and why
# no stack write is possible. Every other helper ID — buffer writers
# (0x4, 0x70-0x73), out-param writers (0xb8), stack callbacks (0xb5)
# and unknown IDs — invalidates all stack provenance. This is a
# separate table from _NON_WRITING_HELPERS on purpose: that set
# answers "writes nothing relevant to the gated rule", this one
# answers "writes no caller stack memory" (map writes are fine).
_STACK_CLEAN_HELPERS = frozenset({
    "call 0x1",  # bpf_map_lookup_elem(map, key): returns pointer; writes nothing.
    "call 0x2",  # bpf_map_update_elem(map, const key, const value, flags): map only.
    "call 0x3",  # bpf_map_delete_elem(map, key): map only.
    "call 0x5",  # bpf_ktime_get_ns(): scalar.
    "call 0xc",  # bpf_tail_call(ctx, map, index): jumps; writes nothing.
    "call 0xe",  # bpf_get_current_pid_tgid(): scalar.
    "call 0x25",  # bpf_current_task_under_cgroup(map, index): 0/1 test; map read.
    "call 0x2e",  # bpf_get_socket_cookie(skb/sock/ctx): scalar cookie.
    "call 0x50",  # bpf_get_current_cgroup_id(): scalar.
    "call 0x6d",  # bpf_send_signal(sig): no pointer args; writes nothing.
    "call 0x7f",  # bpf_seq_write(m, const data, len): data is const source.
    "call 0x82",  # bpf_ringbuf_output(ringbuf, data, size, flags): data is source.
    "call 0x83",  # bpf_ringbuf_reserve(map, size, flags): returns event pointer.
    "call 0x84",  # bpf_ringbuf_submit(data, flags): publishes; no caller write.
    "call 0x85",  # bpf_ringbuf_discard(data, flags): discards; no caller write.
    "call 0x9c",  # bpf_task_storage_get(map, task, value, flags): map storage.
    "call 0x9d",  # bpf_task_storage_delete(map, task): map only.
    "call 0x9e",  # bpf_get_current_task_btf(): returns pointer.
    "call 0xad",  # bpf_get_func_ip(ctx): scalar.
    "call 0xae",  # bpf_get_attach_cookie(ctx): scalar.
})


# Runtime byte counts above this scale are unknown size (fail
# closed); table widths are audited constants and never checked
# against it. Matches the forget-all default scale.
_EFFECT_SIZE_CAP = 0x1000

# Event-region bytes carrying the return-side user-type word.
_EVENT_USER_TYPE_REGION = (0x70, 0x74)


def _call_write_effects(consumer, state, pc, facts=None, bounds=None):
    """(stack, event, owned) caller-memory write effects of the call at pc.

    THE single call-effect model: every analysis that consumes
    memory facts (transfers, spill recovery, slot preservation,
    the gated-word gate) routes through here, and no other
    function computes call effects. Each side is "clean" (proven
    to write nothing there), ("forget", frozenset((lo, hi)))
    with resolved absolute byte intervals (owned intervals are
    row-relative), or "unknown" (may write
    anywhere: forget everything there). The DEFAULT at every
    helper call and every BPF-to-BPF call kills all memory facts
    the callee could reach; only a callee on the central
    allowlist, with its effect stated here and pinned by a test,
    keeps facts. Owned intervals are row-relative: tokens
    never prove disjointness.
    Helper calls: allowlisted IDs write no caller stack; map
    writers (0x2/0x3) may still write owned rows, so they are
    owned-unknown, while the other allowlisted IDs are
    owned-clean. Buffer helpers (and callee buffer effects)
    kill ONLY [base, base+size) when the base is fully
    resolved and the size is a non-negative constant within
    the page cap (half-open exact; size 0 kills nothing);
    any other shape kills all reachable facts. Every other
    ID is unknown everywhere. A ring reserve into EVENTS
    resets event tracking.
    Internal calls: memset resolves its length operand against
    its destination domain (unknown size or base fails closed);
    return-side tail fills with their boundary destination
    stated here keep the slot word; audited
    _CALLEE_GATED_FOOTPRINT (first) and _CALLEE_BOUNDS effects
    resolve per effect against the state; closed-summarized
    callees resolve their stated output (no output means the
    closure proof showed no caller-memory write at all).
    Unlisted targets (and unresolved calls) kill every
    reachable fact in every domain whatever their argument
    types. Absent effect args
    fail closed on every domain (transfers pass no facts map;
    analyses with full facts refine absent stack/owned args
    through the may-hold walks, same fail-closed direction;
    event has no established walk and always fails closed).
    Sizes: a non-negative constant at or below a page resolves
    precisely (size 0 writes nothing); negative, huge, or
    non-constant sizes are unknown size. Result-typed bases
    (unresolved maps) may be
    START, so they are owned-unknown; entry-context arg bases
    are owned-unknown while context-0 is clean. Disjoint-domain
    and dead-scalar bases reuse the established gated tag sets.
    """
    text = consumer.text.get(pc, "") or ""
    if bounds is None:
        bounds = _CALLEE_BOUNDS
    if pc in consumer.helper:
        return _helper_write_effects(consumer, state, pc, text, facts)
    target = consumer.calls.get(pc, "")
    if target == "memset":
        return _memset_write_effects(consumer, state, pc, facts)
    tail = getattr(consumer, "tail_boundary", None)
    if tail is not None and any(target.endswith(suffix) for suffix in (
            "object_tail_fill", "object_emit_find",
            "object_emit_get_attributes")) and state.get("r1") == tail:
        # Writes at/above the tail boundary never reach the slot
        # word ([0x68, 0x6c)) or the user-type word ([0x70,
        # 0x74)), whatever the dynamic extent; the boundary
        # itself stays a hard proof obligation at the call site.
        return ("clean", "clean", "clean")
    key = _normalize_callee(target) if target else None
    effects = _CALLEE_GATED_FOOTPRINT.get(key) if key else None
    if effects is None and key:
        effects = bounds.get(key)
    if effects is not None:
        return _listed_write_effects(consumer, state, pc, facts, effects)
    summary = getattr(consumer, "closed_callees", {}).get(target)
    if summary is not None:
        return _closed_write_effects(consumer, state, pc, facts, summary)
    return _unlisted_write_effects(consumer, state, pc, facts)


def _effect_size_valid(size):
    """Whether a runtime byte count resolves precisely.

    Non-negative constants at or below a page are exact (size
    0 writes nothing); negative, huge, or non-constant sizes
    are unknown size and fail closed. Table widths are audited
    constants, not runtime sizes, and never reach this check.
    """
    return (size is not None and size[0] == "constant"
            and 0 <= size[1] <= _EFFECT_SIZE_CAP)


def _resolve_effect_base(fact, facts=None):
    """Domain routing for one resolved effect base.

    Returns (domain, base) where domain is "stack", "event",
    "owned", "clean" (proven disjoint or dead), or "unknown"
    (may address any domain). Owned bases carry (begin, off);
    stack/event bases carry their absolute offset. Lookup
    results resolve through the clean-map allowlist when
    facts are available; without facts they fail closed.
    """
    tag = fact[0]
    if tag == "stack":
        return ("stack", fact[1])
    if tag == "rsp":
        return ("stack", fact[2])
    if tag == "event":
        return ("event", fact[1])
    if tag == "owned":
        return ("owned", (fact[1], fact[2]))
    if tag == "context":
        # Context-0 is the BPF context itself, never a row; other
        # entry-arg bases may be caller-passed rows.
        return ("clean", None) if _decode_arg_num(fact) == 0 else ("owned", None)
    if tag == "result":
        # A lookup result may hold owned rows unless its map is
        # proven clean; without facts the map is unresolvable.
        if facts is not None and _lookup_result_clean(facts, fact[1]):
            return ("clean", None)
        return ("owned", None)
    if tag in _GATED_CLEANMAP_FACTS or tag in _GATED_SCALAR_FACTS:
        return ("clean", None)
    return ("unknown", None)


def _resolve_effect(fact, lo, hi, facts=None):
    """Per-domain verdicts for one (base, lo, hi) effect.

    Returns (stack, event, owned) verdicts where each is "clean",
    ("forget", frozenset(intervals)), or "unknown". Dynamic
    extents (hi None) fail the target domain closed; unknown
    bases fail every domain closed. Owned intervals are
    row-relative (lo, hi): call-site tokens never prove
    runtime-row disjointness, so an overlapping write kills
    every token's row and disjointness comes only from exact
    intervals on one resolved base.
    """
    domain, base = _resolve_effect_base(fact, facts)
    if domain == "clean":
        return ("clean", "clean", "clean")
    if domain == "unknown":
        return ("unknown", "unknown", "unknown")
    if domain == "owned" and base is None:
        return ("clean", "clean", "unknown")
    if hi is None:
        verdict = "unknown"
    else:
        at = base[1] if domain == "owned" else base
        verdict = ("forget", frozenset({(at + lo, at + hi)}))
    if domain == "stack":
        return (verdict, "clean", "clean")
    if domain == "event":
        return ("clean", verdict, "clean")
    return ("clean", "clean", verdict)


def _join_effects(parts):
    """Join per-effect verdicts into one (stack, event, owned) verdict."""
    sides = []
    for index in range(3):
        unknown = any(part[index] == "unknown" for part in parts)
        if unknown:
            sides.append("unknown")
            continue
        intervals = frozenset().union(
            *(part[index][1] for part in parts
              if part[index] != "clean"))
        sides.append(("forget", intervals) if intervals else "clean")
    return tuple(sides)


def _absent_arg_effects(consumer, facts, arg, pc):
    """Fail-closed verdicts for an absent effect argument.

    Without a facts map every domain fails closed. With full
    facts the stack/owned may-hold walks may clear their domain
    (same fail-closed direction); event has no established walk
    and always fails closed.
    """
    stack = "clean" if facts is not None and not _may_hold_stack_ptr(
        consumer, facts, arg, pc) else "unknown"
    owned = "clean" if facts is not None and not _may_hold_owned(
        consumer, facts, arg, pc, None) else "unknown"
    return (stack, "unknown", owned)


def _listed_write_effects(consumer, state, pc, facts, effects):
    """Resolve audited (arg, lo, hi) effects against the state."""
    parts = []
    for arg, lo, hi in effects:
        fact = state.get(arg)
        if fact is None:
            parts.append(_absent_arg_effects(consumer, facts, arg, pc))
        else:
            parts.append(_resolve_effect(fact, lo, hi, facts))
    return _join_effects(parts)


def _closed_write_effects(consumer, state, pc, facts, summary):
    """Resolve a closed-summarized callee's stated output.

    No output means the closure proof showed no caller-memory
    write at all (scalar arguments, no maps, bounded helpers, so
    the caller frame, event region, and owned rows are all
    unreachable). A stated (reg, size) output resolves exactly
    like a listed effect; the size is derivation-audited, not a
    runtime value.
    """
    output = summary["output"]
    if output is None:
        return ("clean", "clean", "clean")
    reg, size = output
    fact = state.get(reg)
    if fact is None:
        return _absent_arg_effects(consumer, facts, reg, pc)
    return _resolve_effect(fact, 0, size, facts)


def _unlisted_write_effects(consumer, state, pc, facts):
    """Kill-all verdicts for unlisted and unresolved calls.

    An unlisted callee is not on the allowlist and has no
    proven effect summary: it kills every reachable fact in
    every domain whatever its argument types (scalar arguments
    included, since owned rows are globally reachable through
    map lookups inside the callee). Only a listed callee gets
    less. Unused parameters stay for the uniform call shape.
    """
    return ("unknown", "unknown", "unknown")


def _memset_write_effects(consumer, state, pc, facts):
    """Resolve the memset (r1, r3-byte) dynamic effect."""
    base, size = state.get("r1"), state.get("r3")
    if base is None:
        return _absent_arg_effects(consumer, facts, "r1", pc)
    domain, at = _resolve_effect_base(base, facts)
    if domain == "clean":
        return ("clean", "clean", "clean")
    if domain == "unknown":
        return ("unknown", "unknown", "unknown")
    if domain == "owned" and at is None:
        return ("clean", "clean", "unknown")
    if not _effect_size_valid(size):
        if domain == "stack":
            return ("unknown", "clean", "clean")
        if domain == "event":
            return ("clean", "unknown", "clean")
        return ("clean", "clean", "unknown")
    extent = size[1]
    if extent == 0:
        return ("clean", "clean", "clean")
    if domain == "stack":
        return (("forget", frozenset({(at, at + extent)})), "clean", "clean")
    if domain == "event":
        return ("clean", ("forget", frozenset({(at, at + extent)})), "clean")
    _, off = at
    return ("clean", "clean",
            ("forget", frozenset({(off, off + extent)})))


def _helper_write_effects(consumer, state, pc, text, facts):
    """Resolve one helper call against the state."""
    if text in _BUFFER_HELPERS:
        return _buffer_write_effects(consumer, state, pc, facts)
    if text in _STACK_CLEAN_HELPERS:
        # Allowlisted IDs write no caller stack. Map updates and
        # deletes are map-scoped for owned rows (only START holds
        # them; create-only updates touch no existing row), and
        # every other allowlisted ID is owned-clean by its cited
        # prototype. A ring reserve into EVENTS starts a fresh
        # event region (old content stale).
        owned = _map_write_owned(state, text)
        event = "unknown" if text == "call 0x83" and state.get("r1") == (
            "map", "EVENTS") else "clean"
        return ("clean", event, owned)
    return ("unknown", "unknown", "unknown")


def _map_write_owned(state, text):
    """Owned verdict for a map-update/delete helper."""
    if text not in ("call 0x2", "call 0x3"):
        return "clean"
    if text == "call 0x2" and state.get("r4") == ("constant", 1):
        # NOEXIST create-only: existing rows are untouched whether
        # the key exists (update fails) or not (a new row appears).
        return "clean"
    target = state.get("r1")
    if target is not None and target[0] == "map" \
            and target[1] != "START" and target[1] != ".maps":
        return "clean"
    return "unknown"


def _buffer_write_effects(consumer, state, pc, facts):
    """Resolve one buffer-helper (r1, r2-byte) call.

    Ruling precision: a fully resolved base with a valid size
    kills ONLY [base, base+size) in its domain (half-open
    exact; size 0 kills nothing); any other shape kills all
    reachable facts.
    """
    base, size = state.get("r1"), state.get("r2")
    if base is None:
        stack, _, owned = _absent_arg_effects(consumer, facts, "r1", pc)
        return (stack, "unknown", owned)
    domain, at = _resolve_effect_base(base, facts)
    if domain == "unknown":
        return ("unknown", "unknown", "unknown")
    if domain == "clean":
        return ("clean", "clean", "clean")
    if domain == "owned" and at is None:
        return ("clean", "clean", "unknown")
    if not _effect_size_valid(size):
        if domain == "stack":
            return ("unknown", "clean", "clean")
        if domain == "event":
            return ("clean", "unknown", "clean")
        return ("clean", "clean", "unknown")
    extent = size[1]
    if extent == 0:
        return ("clean", "clean", "clean")
    if domain == "stack":
        return (("forget", frozenset({(at, at + extent)})), "clean", "clean")
    if domain == "event":
        return ("clean", ("forget", frozenset({(at, at + extent)})), "clean")
    _, off = at
    return ("clean", "clean",
            ("forget", frozenset({(off, off + extent)})))


def sections(disassembly):
    parts = re.split(r"(?m)^Disassembly of section ([^:]+):\s*$", disassembly)
    return dict(zip(parts[1::2], parts[2::2]))


def joined(split, *names):
    """Section bodies with their headers, for section-aware call resolution.

    sections() strips the header lines, but internal_call_targets keys PCs by
    section: concatenated headerless bodies collide (e.g. two pc-0 function
    starts) and legitimate calls resolve to None. Same bodies, labeled.
    """
    chunks = []
    for name in names:
        body = split[name]
        if not body.endswith("\n"):
            body += "\n"
        chunks.append("Disassembly of section " + name + ":\n" + body)
    return "".join(chunks)


class Consumer:
    def __init__(self, section, name, lines, calls):
        self.section, self.name = section, name
        self.lines = lines
        self.insns, self.graph = D.instruction_graph(lines)
        self.text = dict(self.insns)
        self.calls = calls
        entries = D.instruction_entries(lines)
        self.maps = {pc: target for index, kind, target in D.relocation_targets(lines)
                     if kind == "64" for line, pc, _ in entries if line == index - 1}
        self.helper = {pc for _, pc, text in entries if text.startswith("85 00 ")}
        self.proof = None
        self.cursor = None

    def label(self, pc):
        return f"{self.section}:{self.name}:{pc}"

    @staticmethod
    def merge_facts(previous, state):
        return state.copy() if previous is None else {
            key: joined for key, fact in previous.items()
            if (joined := join_fact(fact, state.get(key))) is not None}

    def flow_edges(self, pc, before, after):
        return ((successor, after) for successor in self.graph[pc])

    def step(self, pc, incoming):
        state = self.transfer(pc, incoming)
        return self.proof.transfer(self, pc, incoming, state) if self.proof else state

    def transfer(self, pc, incoming):
        state = incoming.copy()
        text = self.text[pc]
        mem = _transfer_mem_write(text)
        if mem is not None:
            kind = mem[0]
            if kind == "unknown":
                # Fail closed and loud: an unparseable memory
                # write refuses the whole program with a typed
                # record (no state row could survive joins, so
                # the verdict is raised, never recorded).
                raise RefusalError(
                    RefusalReason.UNKNOWN_MEM_WRITE,
                    self.section, self.name, pc, text)
            _kind, width, base, sign, offset, extra = mem
            pointer = address(state, base, sign, offset)
            base_fact = state.get("r" + base)
            # Owned rows route through the single write choke
            # point (no-op here unless a subclass tracks them).
            # The call is intentionally duplicated in
            # _OwnedCaller.transfer: each layer guarantees its
            # own postconditions, and the base call is the
            # load-bearing one for every other subclass.
            _owned_write_effect(state, base_fact, pointer,
                                int(width) // 8,
                                getattr(self, "_flow", None))
            if kind == "store":
                if pointer and pointer[0] == "stack":
                    size = int(width) // 8
                    forget_stack(state, pointer[1], size)
                    fact = narrow(value(state, extra), int(width))
                    if fact is not None:
                        state[("stack", pointer[1], size)] = fact
                elif pointer and pointer[0] == "event":
                    forget_event_slot(state, pointer[1], int(width) // 8)
                    if pointer[1] == 0x68 and width == "32":
                        fact = narrow(value(state, extra), 32)
                        if fact is not None:
                            state[("event_slot",)] = fact
                elif pointer is None:
                    # An unresolved destination cannot preserve memory
                    # provenance: unless the base is a map-helper result
                    # (disjoint from the frame, as for atomics and the
                    # seed/owned facts), every tracked stack slot may
                    # have been clobbered.
                    if base_fact is None or base_fact[0] != "result":
                        for key in list(state):
                            if isinstance(key, tuple) and key[0] == "stack":
                                del state[key]
                    state.pop(("event_slot",), None)
            else:
                # Atomic stack/event semantics match
                # forget_atomic_memory exactly, without re-parsing.
                if pointer and pointer[0] == "stack":
                    forget_stack(state, pointer[1], int(width) // 8)
                elif pointer and pointer[0] == "event":
                    forget_event_slot(state, pointer[1], int(width) // 8)
                elif not (pointer is None and base_fact is not None
                           and base_fact[0] == "result"):
                    for key in list(state):
                        if isinstance(key, tuple) and key[0] == "stack":
                            del state[key]
                    state.pop(("event_slot",), None)
                if extra is not None:
                    state.pop(reg(extra), None)
            return state
        if pc in self.maps:
            match = re.match(r"([rw]\d+) =", text)
            require(match is not None, self.label(pc) + ": map load changed")
            state[reg(match[1])] = ("map", self.maps[pc])
        elif match := LOAD.fullmatch(text):
            dst, width, base, sign, offset = match.groups()
            pointer = address(state, base, sign, offset)
            fact = None
            if pointer:
                if pointer[0] == "stack":
                    fact = stack_read(state, pointer, int(width) // 8)
                elif pointer == ("context", 0x88) and width == "64":
                    fact = ("selector",)
                elif pointer[0] == "descriptor" and width == "8":
                    fact = ("field", pointer[2])
            state.pop(reg(dst), None)
            if fact is not None:
                state[reg(dst)] = fact
        elif text.startswith("call "):
            result = None
            if pc in self.helper:
                if text == "call 0xae" and state.get("r1") == ("context", 0):
                    result = ("cookie", (self.section, self.name))
                elif text == "call 0xe":
                    result = ("pid_tgid", (self.section, self.name))
                elif text == "call 0x5":
                    result = ("ktime_ns", (self.section, self.name))
                elif text == "call 0x1" and state.get("r1", (None,))[0] == "map":
                    result = ("descriptor", pc) if state["r1"][1] == "DESCRIPTORS" else ("result", pc)
                elif text == "call 0x83" and state.get("r1") == ("map", "EVENTS"):
                    result = ("event", 0)
            # Caller-memory write effects come from the single
            # _call_write_effects model (no hard-coded extents: widths
            # derive from the audited tables). Seed markers mirror
            # the stack verdict (same frame cells); the return-side
            # user-type word mirrors the event verdict over its
            # region. Keyed owner calls receive const keys and
            # retain them in subclasses.
            stack, event, owned = _call_write_effects(self, state, pc)
            if stack == "unknown":
                for key in list(state):
                    if isinstance(key, tuple) and key[0] == "stack":
                        del state[key]
            elif stack != "clean":
                for lo, hi in stack[1]:
                    if lo < hi:
                        forget_stack(state, lo, hi - lo)
            if event == "unknown":
                state.pop(("event_slot",), None)
            elif event != "clean":
                for lo, hi in event[1]:
                    if lo < hi:
                        forget_event_slot(state, lo, hi - lo)
            if owned == "unknown":
                _owned_write_effect(state, None, None, 0)
            elif owned != "clean":
                for lo, hi in owned[1]:
                    if lo < hi:
                        _owned_write_effect(state, None, ("owned", None, lo),
                                            hi - lo)
            if stack == "unknown":
                for key in list(state):
                    if isinstance(key, tuple) and key[0] == "seed_marker":
                        del state[key]
            elif stack != "clean":
                for lo, hi in stack[1]:
                    if lo >= hi:
                        continue
                    for key in list(state):
                        if isinstance(key, tuple) and key[0] == "seed_marker" \
                                and key[1] < hi and lo < key[1] + 8:
                            del state[key]
            if event == "unknown":
                state.pop(("event_user_type",), None)
            elif event != "clean":
                lo_region, hi_region = _EVENT_USER_TYPE_REGION
                for lo, hi in event[1]:
                    if lo < hi and lo < hi_region and lo_region < hi:
                        state.pop(("event_user_type",), None)
                        break
            for index in range(6):
                state.pop("r" + str(index), None)
            if result:
                state["r0"] = result
        elif match := re.fullmatch(r"([rw]\d+) (=|\+=|<<=|>>=|&=) ([rw]\d+|-?0x[0-9a-f]+)(?: ll)?", text):
            dst, op, src = match.groups()
            old, fact = state.get(reg(dst)), value(state, src)
            if op != "=":
                if op == "+=" and old and old[0] == "result":
                    # As in SinkProof: offset selection within a BPF map value
                    # (a verifier-bounded histogram index, say) cannot turn its
                    # address space into the local frame's.
                    fact = ("result", "map")
                elif old and fact and fact[0] == "constant":
                    amount = fact[1]
                    if op == "+=" and old[0] in ("stack", "context", "event", "constant"):
                        fact = (old[0], old[1] + amount)
                    elif op == "+=" and old[0] == "owned" and len(old) == 3 \
                            and isinstance(old[2], int):
                        # Row-relative pointer arithmetic stays row-relative
                        # (the arm shifter already shifts owned the same
                        # way); downstream range checks police row bounds.
                        fact = ("owned", old[1], old[2] + amount)
                    elif op == "<<=" and amount == 32 and old[0] == "cookie":
                        fact = ("low_shifted", old[1])
                    elif op == ">>=" and amount == 32 and old[0] in ("cookie", "low_shifted"):
                        fact = ("high" if old[0] == "cookie" else "low", old[1])
                    elif op == "&=" and amount == 0xffffffff and old[0] == "cookie":
                        fact = ("low", old[1])
                    else:
                        fact = None
                else:
                    fact = None
            if dst.startswith("w"):
                fact = narrow(fact, 32)
            state.pop(reg(dst), None)
            if fact is not None:
                state[reg(dst)] = fact
        elif match := re.match(r"[rw](\d+)\s", text):
            state.pop("r" + match[1], None)
        return state

    def proof_control_flow(self, start):
        """Expand each cyclic component into at most eight proved visits.

        Every backward edge within one component consumes a visit. Leaving a
        component cannot reset it and return: the component graph is acyclic.
        Overlapping/nested cycles share the same counter. A reachable ninth
        visit is a refusal, not an omitted path or a successful truncation.
        """
        reachable = D.reachable(self.graph, [start])
        reverse = {pc: [] for pc in reachable}
        for pc in reachable:
            for successor in self.graph[pc]:
                reverse[successor].append(pc)
        seen, order, pending = set(), [], [(start, False)]
        while pending:
            pc, finished = pending.pop()
            if finished:
                order.append(pc)
            elif pc not in seen:
                seen.add(pc)
                pending.append((pc, True))
                pending.extend((successor, False) for successor in self.graph[pc] if successor not in seen)
        components, cyclic = {}, set()
        for pc in reversed(order):
            if pc in components:
                continue
            component, members, pending = pc, set(), [pc]
            while pending:
                current = pending.pop()
                if current in components:
                    continue
                components[current] = component
                members.add(current)
                pending.extend(reverse[current])
            if len(members) > 1 or pc in self.graph[pc]:
                cyclic.add(component)
        graph, edges, overflow, pending = {}, {}, set(), [(start, 0)]
        while pending:
            node = pending.pop()
            if node in graph:
                continue
            pc, visit = node
            graph[node], edges[node] = [], {}
            if visit == 8:
                overflow.add(node)
                continue
            for successor in self.graph[pc]:
                same = components[successor] == components[pc]
                next_visit = visit + int(successor <= pc) if same and components[pc] in cyclic else 0
                edge = (successor, next_visit)
                edges[node][successor] = edge
                graph[node].append(edge)
                pending.append(edge)
        return graph, edges, overflow

    def facts(self, initial=None, proof=None):
        start = self.insns[0][0]
        initial = initial or {"r1": ("context", 0), "r10": ("stack", 0)}
        if proof is not None:
            # Topological worklist: validate only complete predecessor joins.
            # Success/lifecycle partitions belong to ONE role, never to all
            # combinations of captured arguments or machine states.
            graph, edges, overflow = self.proof_control_flow(start)
            degree = Counter(v for successors in graph.values() for v in successors)
            pending = deque(node for node in graph if not degree[node])
            order = []
            while pending:
                node = pending.popleft()
                order.append(node)
                for successor in graph[node]:
                    degree[successor] -= 1
                    if degree[successor] == 0:
                        pending.append(successor)
            require(len(order) == len(graph), self.name + ": final-sink cyclic expansion")
            incoming = {(start, 0): {proof.partition(initial): initial}}
            self.proof = proof
            # Live flow table for lookup-map resolution during
            # transfers; cleared on exit so no stale table can
            # clean a later direct transfer (fail closed).
            self._flow = incoming
            try:
                for node in order:
                    pc, _ = node
                    if node in overflow:
                        require(not incoming.get(node), self.label(pc) + ": final-sink loop exceeds eight visits or lacks proved progress")
                        continue
                    for state in incoming.get(node, {}).values():
                        self.cursor = node
                        after = self.step(pc, state)
                        for successor, edge in proof.edges(self, pc, state, after):
                            partition = proof.partition(edge)
                            destination = edges[node][successor]
                            previous = incoming.setdefault(destination, {}).get(partition)
                            incoming[destination][partition] = proof.join(previous, edge)
                proof.finish(self)
                result = {}
                for (pc, _), partitions in incoming.items():
                    for partition, state in partitions.items():
                        previous = result.setdefault(pc, {}).get(partition)
                        result[pc][partition] = proof.join(previous, state)
                return result
            finally:
                self.proof = None
                self._flow = None
        incoming = {start: initial}
        pending = deque([start])
        self._flow = incoming
        try:
            while pending:
                pc = pending.popleft()
                state = self.step(pc, incoming[pc])
                for successor, edge in self.flow_edges(pc, incoming[pc], state):
                    previous = incoming.get(successor)
                    merged = self.merge_facts(previous, edge)
                    if previous != merged:
                        incoming[successor] = merged
                        pending.append(successor)
            return incoming
        finally:
            self._flow = None


# Semantic inventory for the admitted compiled forms. PCs locate roles; no
# expected field or destination is inferred from the observed call sequence.
# CallStart offsets and lifecycle predicates are independent source contracts.
DESTINATIONS = {6: (8, 8), 7: (0x10, 8), 10: (0x28, 8),
                11: (0x38, 4), 8: (0x20, 8), 9: (0x30, 8),
                "join": (0x58, 8), "get": (0x30, 8), 16: (0x104, 4)}
LP64_OFFSETS = (0x70, 0x68, 0x60, 0x58, 0x48, 0x40)
BYTE_DOMAIN = frozenset(range(256))
# TAIL_CALLS_NO_PRIVATE_STACK_INDEX: an index no slot of TAIL_CALLS,
# STACK_GUARD, or PAIR_CALLS has (always falls through).
NO_PRIVATE_STACK_INDEX = 0xFFFFFFFF
BRANCH = re.compile(r"if ([rw]\d+) (==|!=|s>|>|s>=|>=|<|<=) ([rw]\d+|-?0x[0-9a-f]+) goto [+-]0x[0-9a-f]+")


def field_number(role):
    return 17 if role in ("join", "get") else role


def compare(left, op, right, width=64):
    left, right = left & ((1 << width) - 1), right & ((1 << width) - 1)
    if op.startswith("s"):
        left = left - (1 << width) if left >= 1 << (width - 1) else left
        right = right - (1 << width) if right >= 1 << (width - 1) else right
        op = op[1:]
    return {"==": left == right, "!=": left != right, ">": left > right,
            ">=": left >= right, "<": left < right, "<=": left <= right}[op]


def zero_partition(fact, op, width):
    """Taken-edge zero status only for an exact zero/nonzero partition.

    The comparison's right operand must be zero. Other predicates retain
    uncertainty: a signed nonpositive pointer can still be nonzero, and an
    unsigned >= 0 comparison admits both zero and nonzero on the same edge.
    """
    if op in ("==", "<="):
        return True
    if op in ("!=", ">"):
        return False
    if op == "s>" and width == 64 and fact[0] == "scalar" and fact[2] == 32:
        return False  # Every nonzero zero-extended u32 is positive as s64.
    return None


class SinkProof:
    """Additional facts and obligations for one semantic role in Consumer.

    Index domains and per-owner retirement denials union at joins; other facts
    intersect. Only this role's success and lifecycle/nonzero predicates
    partition a join. A successful capture must survive to its final sink;
    initialized bytes cannot satisfy it.
    """
    def __init__(self, role, abi, present, start, *, calls=None, reads=None,
                 helpers=None, insert=None, kind="entry", mode=0):
        self.role, self.field = role, field_number(role)
        self.abi, self.present, self.start = abi, present, start
        self.calls, self.reads, self.helpers = calls or {}, reads or {}, helpers or {}
        self.insert, self.kind, self.mode = insert, kind, mode
        self.lifecycle = {9: 1, "join": 13, "get": 12}.get(role)
        self.witnesses, self.read_witnesses = set(), set()
        self.boundaries = set()
        self.dispatches = ()
        self.decoder_required = False
        self.effect_start = None
        self.argument_calls = {}
        self.success_tag = 0 if kind == "result" else 1

    def partition(self, state):
        return tuple(state.get((key,)) for key in ("success", "nonnull", "life", "done", "inserted"))

    @staticmethod
    def join(previous, state):
        merged = state.copy() if previous is None else {
            k: joined for k, v in previous.items()
            if (joined := join_fact(v, state.get(k))) is not None}
        previous = previous or {}
        for key in previous.keys() & state.keys():
            if isinstance(key, tuple) and key[0] == "domain":
                merged[key] = previous[key] | state[key]
        for key in previous.keys() | state.keys():
            if isinstance(key, tuple) and key[0] == "retired_owner":
                merged[key] = True
                merged.pop(("live", key[1]), None)
        return merged

    @staticmethod
    def retire_owner(state, owner):
        # Aliases keep the original token across registers and spills. A later
        # nonnull test says nothing about that original row's ended lifetime.
        # Row content retires with the lifetime: a stale owned word could
        # otherwise load a dead constant and prune a live path.
        state.pop(("live", owner), None)
        state[("retired_owner", owner)] = True
        forget_owned(state, owner)

    def domain(self, state, field):
        return state.get(("domain", field), BYTE_DOMAIN)

    def scalar(self, field=None, width=None):
        return ("scalar", self.field if field is None else field,
                (32 if self.abi else 64) if width is None else width)

    def captured(self, state):
        state[("success",)] = True
        if self.lifecycle is not None:
            domain = self.domain(state, 3)
            if self.lifecycle not in domain:
                state[("life",)] = False
            elif domain == {self.lifecycle}:
                state[("life",)] = True

    def required(self, state):
        return (state.get(("success",)) and state.get(("life",)) is not False
                and (self.role != 8 or state.get(("nonnull",)) is not False))

    def fail(self, consumer, pc, message):
        return consumer.label(pc) + f": final-sink {self.role}: " + message

    def check_sink(self, consumer, pc, state):
        if not self.required(state):
            return
        if self.lifecycle is not None:
            require(state.get(("life",)) is True, self.fail(consumer, pc, "lifecycle predicate not proved"))
        if self.role == 8:
            require(state.get(("nonnull",)) is True, self.fail(consumer, pc, "nonzero pointer predicate not proved"))
        if self.role == "template":
            require(state.get(("done",)) is True, self.fail(consumer, pc, "successful ptr/count missed mode walker"))
        else:
            offset, size = DESTINATIONS[self.role]
            expected = ("selected", 16) if self.role == 16 else self.scalar(width=32 if size == 4 else (32 if self.abi else 64))
            actual = capture_read(state, self.start, size, offset)
            require(actual == expected, self.fail(consumer, pc, f"successful capture lost at START+{offset:#x}: {actual}"))
        self.witnesses.add(pc)

    def transfer(self, consumer, pc, before, state):
        text, target = consumer.text[pc], consumer.calls.get(pc, "")
        error = lambda message: self.fail(consumer, pc, message)
        if match := STORE.fullmatch(text):
            pointer = address(before, match[2], match[3], match[4])
            if pointer is None and before.get("r"+match[2], (None,))[0] != "result":
                require(self.effect_start is None, error("unresolved callee memory footprint"))
                # A map helper's result is disjoint from the BPF frame. An
                # otherwise unresolved destination may alias any saved sink.
                for key in list(state):
                    if isinstance(key, tuple) and key[0] == "stack":
                        del state[key]
            if self.effect_start and pointer:
                require(pointer[0] == "stack", error("unsupported callee memory destination"))
            if self.effect_start and pointer and pointer[0] == "stack" and pointer[1] < -512:
                allowed = set() if self.kind == "result" else {(self.effect_start[1]+0x100, 4)}
                if self.kind == "async":
                    allowed.add((self.effect_start[1]+0x104, 4))
                else:
                    allowed |= {(self.start[1], 8), (self.start[1]+8, 8)}
                require((pointer[1], int(match[1])//8) in allowed, error("callee START/Option write footprint"))
            source = value(before, match[5])
            if pointer and pointer[0] == "stack" and source \
                    and source[0] == "read_result":
                if before.get(("read_ok", source[1])):
                    state[("stack", pointer[1], int(match[1])//8)] = self.scalar(width=32)
                    self.captured(state)
                else:
                    state[("stack", pointer[1], int(match[1])//8)] = \
                        ("candidate", source[1], source[2], 32)
        mem = _transfer_mem_write(text)
        if self.effect_start and mem is not None and mem[0] in ("atomic", "unknown"):
            if mem[0] == "atomic":
                _kind, _width, base, sign, offset, _dst = mem
                pointer = address(before, base, sign, offset)
            else:
                base, pointer = None, None
            # As for plain stores: a map helper's result is disjoint from the
            # BPF frame, so a non-fetch counter add through it (loss evidence)
            # cannot touch a saved sink. Fetch forms also write a register.
            # The lock-prefix check is a family predicate inside a
            # classifier-gated branch, not write dispatch.
            counter = (text.startswith("lock ") and pointer is None
                       and base is not None and before.get("r" + base, (None,))[0] == "result")
            require(counter or (pointer and pointer[0] == "stack" and -512 <= pointer[1] < 0),
                    error("unsupported callee memory footprint"))
        if pc in self.dispatches:
            branch = BRANCH.fullmatch(text)
            expected = ("field", self.field) if self.present else ("constant", 255)
            require(branch and value(before, branch[1]) == expected,
                    error("scalar-read dispatch descriptor field provenance"))
        # Byte domains exist independently of register aliases and spills.
        if match := LOAD.fullmatch(text):
            dst, width, base, sign, offset = match.groups()
            pointer = address(before, base, sign, offset)
            if pointer == ("context", 0x88) and width == "64":
                state[reg(dst)] = ("constant", 0x23 if self.abi else 0x33)
            elif pointer and pointer[0] == "descriptor" and width == "8":
                state[("domain", pointer[2])] = BYTE_DOMAIN
            elif pointer == ("context", 0x98) and width == "64":
                state[reg(dst)] = ("rsp", 64, 0)
            elif self.kind == "return" and pointer and pointer[0] == "owned" and before.get(("live", pointer[1])):
                state[reg(dst)] = ("retained", pointer[2], int(width))
            elif pointer and pointer[0] == "function_value" and pointer[2] == 0 and width == "32" and before.get(("live", pointer[1])):
                state[reg(dst)] = ("selected", 16)
                if self.role == 16:
                    self.captured(state)
            if pc in self.reads:
                index = self.reads[pc]
                require(self.abi == 0 and pointer == ("context", LP64_OFFSETS[index])
                        and width == "64" and self.domain(before, self.field) == {index},
                        error("scalar-read LP64 field/index/context provenance"))
                state[reg(dst)] = self.scalar()
                self.captured(state)
                self.read_witnesses.add(index)
            fact = state.get(reg(dst))
            if fact and fact[0] == "candidate":
                # Payload loads are unusable until the corresponding success
                # edge promoted the helper/Option memory fact.
                state.pop(reg(dst), None)
        if pc not in consumer.maps and (match := re.fullmatch(r"([rw]\d+) (=|\+=|\*=|<<=|>>=|&=|\|=|\^=) ([rw]\d+|-?0x[0-9a-f]+)(?: ll)?", text)):
            dst, op, src = match.groups()
            old, rhs = before.get(reg(dst)), value(before, src)
            fact = None
            if op == "=" and rhs:
                fact = narrow(rhs, 32) if dst.startswith("w") or src.startswith("w") else rhs
            elif op == "+=" and old == ("result", "map"):
                # Offset selection within a BPF map value cannot turn its
                # address space into the local frame's address space.
                fact = old
            elif op == "+=" and old and old[0] == "side" and number_values(rhs) is not None:
                state.pop(reg(dst), None)
                offsets = old[2] if isinstance(old[2], frozenset) else {old[2]}
                amounts = {rhs[1]} if rhs[0] == "constant" and rhs[1] < 0 else number_values(rhs)
                fact = side_pointer(old[1], (a+b for a in offsets for b in amounts))
            elif old and rhs:
                if number_values(old) is not None and number_values(rhs) is not None:
                    state.pop(reg(dst), None)
                    fact = number_operation(old, op, rhs, 32 if dst.startswith("w") else 64)
                elif rhs[0] == "constant":
                    amount = rhs[1]
                    if old[0] in ("field", "object_field") and op == "&=" and amount == 255:
                        fact = old
                    elif old[0] == "field" and op == "<<=":
                        fact = ("stride", old[1], 1 << amount, 0, None)
                    elif old[0] == "stride" and op == "+=":
                        fact = (*old[:3], old[3] + amount, old[4])
                    elif old[0] == "stride" and op == "&=":
                        fact = (*old[:4], amount)
                    elif old == ("rsp", 64, 0) and op == "<<=" and amount == 32:
                        fact = ("rsp_shift",)
                    elif old == ("rsp_shift",) and op == ">>=" and amount == 32:
                        fact = ("rsp", 32, 0)
                    elif old[0] == "rsp" and op == "+=":
                        fact = ("rsp", old[1], old[2] + amount)
                    elif old[0] == "owned" and op == "+=":
                        fact = (old[0], old[1], old[2] + amount)
                elif old == ("rsp", 32, 0) and rhs[0] == "stride" and op == "+=":
                    fact = ("arg_address", rhs)
            if fact is not None:
                state[reg(dst)] = fact
        if pc in self.calls:
            role = self.calls[pc]
            field = field_number(role)
            require(target.endswith("capture_scalar"), error("scalar-read callee missing or changed"))
            require(before.get("r2") == ("context", 0), error("scalar-read context argument"))
            require(before.get("r4") == ("constant", self.abi), error("layout argument does not match admitted ABI"))
            require(before.get("r5") == self.start, error("scalar-read START argument"))
            index = before.get("r3")
            require(index == (("field", field) if self.present else ("constant", 255)),
                    error(f"scalar-read expected descriptor field {field}, got {index}"))
            pointer = before.get("r1")
            require(pointer and pointer[0] == "stack", error("scalar-read Option destination"))
            state[("stack", pointer[1], 8)] = ("option", pc, field)
            if self.present:
                state[("stack", pointer[1]+8, 8)] = ("candidate", pc, field, 32 if self.abi else 64)
            else:
                state[("stack", pointer[1], 8)] = ("constant", 0)
        if pc in self.argument_calls:
            field = self.argument_calls[pc]
            require(target.endswith("arg_u64") and before.get("r2") == ("context", 0)
                    and before.get("r3") == ("field", field)
                    and before.get("r4") == ("constant", self.abi),
                    error("scalar-read Result context/index/layout boundary"))
            output = before.get("r1")
            require(output and output[0] == "stack" and -512 <= output[1] <= -16,
                    error("scalar-read Result destination outside local frame"))
            forget_stack(state, output[1], 16)
            state[("stack", output[1], 8)] = ("argument_result", pc, field)
            state[("stack", output[1]+8, 8)] = ("candidate", pc, field, 32 if self.abi else 64)
        if pc in self.helpers and target == "p11_read_ia32_arg":
            field = self.helpers[pc]
            require(self.abi == 1,
                    error("ia32 scalar boundary used outside ia32 capture"))
            require(before.get("r1") == ("rsp", 64, 0),
                    error("ia32 scalar boundary stack pointer"))
            index = before.get("r2")
            require(index == ("field", field),
                    error("ia32 scalar boundary descriptor index"))
            state["r0"] = ("read_result", pc, field)
        elif pc in self.helpers:
            field = self.helpers[pc]
            domain = self.domain(before, field)
            expected = ("arg_address", ("stride", field, 4, 4, 0xfc)) if self.abi else ("rsp", 64, 8)
            source = before.get("r3")
            require(pc in consumer.helper and text == "call 0x70", error("scalar-read user helper missing"))
            require(source == expected and domain <= set(range(7)) and (self.abi or domain == {6}),
                    error("scalar-read RSP/index/stride source"))
            require(before.get(("span", source)) is True, error("scalar-read complete address span not proved"))
            size, output = before.get("r2"), before.get("r1")
            require(size == ("constant", 4 if self.abi else 8), error("scalar-read helper width"))
            require(output and output[0] == "stack", error("scalar-read output address"))
            require(-512 <= output[1] and output[1]+size[1] <= 0, error("scalar-read output outside local frame"))
            state[("stack", output[1], size[1])] = ("candidate", pc, field, size[1]*8)
            state["r0"] = ("read_result", pc, field)
        if pc in consumer.helper and text == "call 0x1":
            if before.get("r1", (None,))[0] == "map" and before["r1"][1] not in ("DESCRIPTORS", "ASYNC_FUNCTIONS", "OBJECT_DESCRIPTORS"):
                # Different counter-map lookups join at shared writebacks;
                # retain their common disjointness from the local frame.
                state["r0"] = ("result", "map")
            if before.get("r1") == ("map", "DESCRIPTORS") and not self.present:
                state["r0"] = ("constant", 0)
            if before.get("r1") == ("map", "ASYNC_FUNCTIONS"):
                if self.role == 16:
                    require(before.get(("string_low",)) and before.get(("string_high",)),
                            error("async user-string success/length bounds"))
                state["r0"] = ("function_value", pc, 0)
        if target == "p11_owner_start_get":
            state["r0"] = ("owned", pc, 0)
        if target in ("p11_owner_start_remove", "p11_owner_start_remove_reason"):
            owners = {fact[1] for fact in before.values()
                      if isinstance(fact, tuple) and fact and fact[0] == "owned"}
            if self.start[0] == "owned" and before.get(("live", self.start[1])):
                owners.add(self.start[1])
            for owner in owners:
                self.retire_owner(state, owner)
            for key in list(state):
                if isinstance(key, tuple) and key[0] == "live":
                    del state[key]
        if target == "p11_owner_start_insert":
            state["r0"] = ("insert_result", pc)
        if target.endswith("capture_async_target"):
            if self.role == 16:
                require(self.mode == 0 and before.get("r1") == self.scalar(16)
                        and before.get("r2") == self.start,
                        error(f"async target descriptor pointer/START boundary: "
                              f"pointer={before.get('r1')} START={before.get('r2')}"))
                # Conditional-success summary of the independently checked
                # callee. Only its successful selection creates this obligation.
                state[("owned_word", self.start[1], self.start[2]+0x104, 4) if self.start[0] == "owned"
                      else ("stack", self.start[1]+0x104, 4)] = ("selected", 16)
                self.captured(state)
                self.boundaries.add("async_name")
        if text == "call 0x72" and self.role == 16:
            require(pc in consumer.helper, error("async string read requires genuine helper provenance"))
            require(before.get("r3") == self.scalar(16) and before.get(("nonnull",)) is True
                    and before.get("r2") == ("constant", 29), error("async name pointer/nonzero/read bound"))
            output = before.get("r1")
            require(output and output[0] == "stack" and -512 <= output[1] and output[1]+29 <= 0,
                    error("async name output outside local frame"))
            self.boundaries.add("async_name")
            state["r0"] = ("string_result", pc)
            state.pop(("string_low",), None)
            state.pop(("string_high",), None)
        if target == "p11_decode_params":
            require(self.kind == "entry" and self.mode != "second"
                    and before.get("r3") == ("constant", 4 if self.abi else 8)
                    and before.get("r4") == capture_pointer(self.start, 0x40), error("layout/decoder word bytes or output"))
            if self.role == 8:
                require(before.get("r1") == self.scalar(8) and before.get(("nonnull",)) is True,
                        error("decoder mechanism field 8 pointer"))
                self.boundaries.add("decoder")
        if target == "p11_walk_template" or target == "p11_walk_template_types":
            ordinary = target == "p11_walk_template"
            require((ordinary and self.mode in (1, 3, "second")) or (not ordinary and self.mode == 2), error("mode walker callee"))
            destination = capture_pointer(self.start, 0xb0 if self.mode == "second" else 0x60)
            require(before.get("r3") == ("constant", 4 if self.abi else 8)
                    and before.get("r4") == destination, error("mode walker word bytes/output/owned START"))
            if self.role == "template":
                ptr, count = (14, 15) if self.mode == "second" else (12, 13)
                require(before.get("r1") == self.scalar(ptr) and before.get("r2") == self.scalar(count),
                        error("mode walker ptr/count fields"))
                require(before.get(("success",)), error("mode walker lacks successful capture"))
                state[("done",)] = True
                self.witnesses.add(pc)
        if (text == "call 0xc" and pc in consumer.helper
                and before.get("r2") in (("map", "TAIL_CALLS"), ("map", "STACK_GUARD"))
                and before.get("r3") == ("constant", NO_PRIVATE_STACK_INDEX)):
            # The kernel-stack opt-out: an index past every slot of either
            # program array (STACK_GUARD is also never populated), so the
            # kernel always falls through. It carries no mode and no data.
            # Which array each program may use is check-bpf-map-defs' rule.
            pass
        elif text == "call 0xc" and pc in consumer.helper:
            require(self.mode == 3 and (before.get(("inserted",)) is True
                    or self.start[0] == "owned" and before.get(("live", self.start[1])))
                    and before.get("r1") == ("context", 0)
                    and before.get("r2") == ("map", "PAIR_CALLS")
                    and before.get("r3") == ("constant", 0), error("mode pair tail needs live START and slot 0"))
            self.boundaries.add("tail")
        if self.kind == "return" and pc in self.retained_sites:
            offset, lifecycle, abi = self.retained_sites[pc]
            require(text == "call 0x70" and pc in consumer.helper
                    and self.abi == abi and before.get("r2") == ("constant", 4 if abi else 8), error("retained helper/layout/width"))
            require(before.get("r3") == ("retained", offset, 64), error("retained pointer source/lifetime"))
            if lifecycle is not None:
                require(self.domain(before, 3) == {lifecycle}, error("retained lifecycle field 3"))
            self.boundaries.add(pc)
        if self.kind in ("scalar", "result") and text == "exit":
            success = bool(before.get(("success",)))
            expected = self.success_tag if success else 1 - self.success_tag
            require(stack_read(before, self.start, 8) == ("constant", expected), error("scalar-read Option/Result discriminator"))
            if success:
                require(stack_read(before, self.start, 8, 8) == self.scalar(), error("scalar-read Option/Result success payload"))
                self.witnesses.add(pc)
        elif pc == self.insert:
            self.check_sink(consumer, pc, before)
            # The final value was checked at the insertion boundary. Later
            # scratch writes cannot retroactively corrupt that copied value.
            state[("success",)] = False
        elif self.kind in ("entry", "async") and text == "exit":
            # A successful read cannot evade its store by taking an early exit
            # while other indices provide the positive insertion witness.
            self.check_sink(consumer, pc, before)
        return state

    def edges(self, consumer, pc, before, after):
        text = consumer.text[pc]
        branch = BRANCH.fullmatch(text)
        for successor in consumer.graph[pc]:
            state = after.copy()
            if branch:
                left, op, right = value(before, branch[1]), branch[2], value(before, branch[3])
                width = 32 if branch[1].startswith("w") else 64
                require(branch[3][0] not in "rw" or branch[1][0] == branch[3][0],
                        self.fail(consumer, pc, "mixed branch operand widths"))
                if width == 32:
                    # A low32 predicate cannot refine a full pointer or an
                    # address formed by adding an offset to normalized RSP.
                    # Admit only facts independently bounded to 32 bits;
                    # constants are truncated by compare, never assumed equal
                    # to their full-register value. Option is the proved 0/1
                    # discriminator, not an unconstrained helper return value.
                    for fact in (left, right):
                        require(not fact or fact[0] in ("constant", "field", "object_field", "object_index", "object_function", "option", "argument_result", "low", "high", "selected")
                                or fact[0] in ("scalar", "retained") and fact[2] == 32
                                or fact[0] == "finite" and all(n <= 0xffffffff for n in fact[1])
                                or fact[0] == "packed" and fact[3] <= 0xffffffff
                                or fact == ("rsp", 32, 0),
                                self.fail(consumer, pc, f"branch width 32 cannot refine full-width fact {fact}"))
                taken = successor == D.relative_target(pc, text)
                zero_taken = zero_partition(left, op, width) if left and right == ("constant", 0) else None
                if left and right and left[0] == right[0] == "constant":
                    if compare(left[1], op, right[1], width) != taken:
                        continue
                elif number_values(left) is not None and number_values(right) is not None:
                    if branch[1] == branch[3] and compare(0, op, 0, width) != taken:
                        continue
                    pairs = {(a, b) for a in number_values(left) for b in number_values(right)
                             if compare(a, op, b, width) == taken}
                    if not pairs:
                        continue
                    # Matching abstract value sets do not establish aliases.
                    # Without a value-identity token, refine only each tested
                    # full-width register, never an independent register/spill.
                    for operand, values in ((branch[1], {a for a, _ in pairs}),
                                            (branch[3], {b for _, b in pairs})):
                        if operand.startswith("r"):
                            state[operand] = number_fact(values)
                elif left and right and left[0] == "field" and right[0] == "constant":
                    domain = frozenset(n for n in self.domain(before, left[1]) if compare(n, op, right[1], width) == taken)
                    if not domain:
                        continue
                    state[("domain", left[1])] = domain
                    if left[1] == 3 and self.lifecycle is not None:
                        if self.lifecycle not in domain:
                            state[("life",)] = False
                        elif domain == {self.lifecycle}:
                            state[("life",)] = True
                elif left and right and left[0] == "descriptor" and right == ("constant", 0):
                    if zero_taken is not None and taken == zero_taken:
                        continue
                elif right and right[0] == "read_result" \
                        and left == ("constant", 1 << 32) and op == ">":
                    if taken:
                        domain = self.domain(before, right[2]) & frozenset(range(7))
                        if not domain:
                            continue
                        state[("domain", right[2])] = domain
                        state[("read_ok", right[1])] = True
                        self.read_witnesses |= domain
                        for key, fact in list(state.items()):
                            if fact == right:
                                state[key] = self.scalar(width=32)
                        self.captured(state)
                elif left and left[0] == "read_result" and right == ("constant", 0xffffffff) and op == ">":
                    if not taken:
                        domain = self.domain(before, left[2]) & frozenset(range(7))
                        if not domain:
                            continue
                        state[("domain", left[2])] = domain
                        state[("read_ok", left[1])] = True
                        self.read_witnesses |= domain
                        for key, fact in list(state.items()):
                            if fact == left:
                                state[key] = self.scalar(width=32)
                        self.captured(state)
                elif left and right and left[0] in ("option", "argument_result", "read_result", "insert_result") and right[0] == "constant":
                    require(op in ("==", "!=") and right[1] in ((0, 1) if left[0] in ("option", "argument_result") else (0,)),
                            self.fail(consumer, pc, "unsupported success comparison"))
                    success_value = 1 if left[0] == "option" else 0
                    success = compare(success_value, op, right[1], width) == taken
                    # Both outcomes are possible, but their memory provenance
                    # differs. Failure never promotes a helper output.
                    if success:
                        if left[0] in ("option", "argument_result"):
                            domain = self.domain(before, left[2]) & frozenset(range(7))
                            if not domain:
                                continue
                            state[("domain", left[2])] = domain
                        if left[0] == "read_result":
                            # Invocation alone is not evidence of a usable
                            # argument. In particular, indices 0..5 must not
                            # hide a deleted LP64 index-6 success branch.
                            domain = self.domain(before, left[2]) & frozenset(range(7))
                            if not domain:
                                continue
                            state[("domain", left[2])] = domain
                            self.read_witnesses |= domain
                        for key, fact in list(state.items()):
                            if isinstance(fact, tuple) and fact[:2] == ("candidate", left[1]):
                                state[key] = ("scalar", fact[2], fact[3])
                        if left[0] == "insert_result":
                            if left[1] == self.insert:
                                state[("inserted",)] = True
                        elif (left[0] in ("read_result", "argument_result") or self.role != 16 and self.calls.get(left[1]) == self.role
                              or self.role == "template" and left[2] in (13, 15)):
                            self.captured(state)
                    else:
                        for key, fact in list(state.items()):
                            if isinstance(fact, tuple) and fact[:2] == ("candidate", left[1]):
                                del state[key]
                elif left and left[0] in ("owned", "function_value") and zero_taken is not None:
                    if taken != zero_taken:
                        if state.get(("retired_owner", left[1])):
                            state.pop(("live", left[1]), None)
                        else:
                            state[("live", left[1])] = True
                    else:
                        for key, fact in list(state.items()):
                            if fact == left:
                                state[key] = ("constant", 0)
                elif left and left[0] == "side" and zero_taken is not None:
                    if taken != zero_taken:
                        if left[2] == 0:
                            state[("side_live", left[1])] = True
                    else:
                        for key, fact in list(state.items()):
                            if fact == left:
                                state[key] = ("constant", 0)
                if self.role in (8, 16) and left == self.scalar() and zero_taken is not None:
                    state[("nonnull",)] = taken != zero_taken
                # Exact unsigned complete-span edges of the admitted forms.
                if left == ("rsp", 64, 0) and right == ("constant", -16) and op == ">" and not taken:
                    state[("span", ("rsp", 64, 8))] = True
                if left == ("rsp", 64, 0) and right == ("constant", -9) and op == ">" and not taken:
                    state[("address_no_wrap", 8)] = True
                if (left == ("rsp", 64, 15) and right == ("rsp", 64, 8) and op == ">=" and taken
                        and before.get(("address_no_wrap", 8))):
                    state[("span", ("rsp", 64, 8))] = True
                if left and left[0] == "arg_address" and right == ("constant", 0xfffffffc) and op == ">" and not taken:
                    state[("span", left)] = True
                if left == ("constant", 0xfffffffd) and right and right[0] == "arg_address" and op == ">" and taken:
                    state[("span", right)] = True
                if right and right[0] == "string_result" and op == "s>":
                    if left == ("constant", 1) and not taken:
                        state[("string_low",)] = True
                    if left == ("constant", 29) and taken:
                        state[("string_high",)] = True
                if left and left[0] == "string_result" and op == "s>" \
                        and right == ("constant", 28) and not taken:
                    state[("string_high",)] = True
            yield successor, state

    def finish(self, consumer):
        if self.present and self.role not in ("return", "mode"):
            require(self.witnesses, consumer.name + f": final-sink {self.role}: no positive successful sink witness")
        if self.present and (self.reads or self.helpers):
            require(self.read_witnesses == set(range(7)), consumer.name + f": scalar-read {self.role}: incomplete index coverage")
        if self.present and self.decoder_required:
            require("decoder" in self.boundaries, consumer.name + ": final-sink decoder: no positive boundary witness")
        if self.present and self.role == 16 and (self.kind == "async" or 16 in self.calls.values()):
            require("async_name" in self.boundaries, consumer.name + ": final-sink async name boundary missing")
        if self.mode == 3:
            require("tail" in self.boundaries, consumer.name + ": final-sink mode pair: tail boundary missing")


def ia32_register_transfer(text, incoming):
    """Conservative constant facts for the disassembled span proof."""
    state = list(incoming)
    if text.startswith("call "):
        state[:6] = [None] * 6
    elif "atomic" in text or "xchg" in text or text.startswith("lock "):
        state = [None] * 11
    elif match := re.fullmatch(r"([rw])(\d+) = (-?0x[0-9a-f]+)(?: ll)?", text):
        state[int(match[2])] = int(match[3], 16) & ((1 << (32 if match[1] == "w" else 64)) - 1)
    elif match := re.fullmatch(r"([rw])(\d+) = ([rw])(\d+)", text):
        fact = incoming[int(match[4])]
        state[int(match[2])] = (fact & 0xffffffff if fact is not None
                               and "w" in (match[1], match[3]) else fact)
    elif match := re.match(r"[rw](\d+)\s", text):
        state[int(match[1])] = None
    elif not (BRANCH.fullmatch(text) or STORE.fullmatch(text)
              or text == "exit" or re.fullmatch(r"goto [+-]0x[0-9a-f]+", text)):
        state = [None] * 11
    return tuple(state)


def ia32_reader_contract(internal_blocks, internal_calls):
    # The scalar-return summary depends on normalization of the supplied RSP,
    # independently of the index normalization also present in this body.
    require("p11_read_ia32_arg" in internal_blocks, "missing ia32 scalar reader")
    reader = D.instructions(internal_blocks["p11_read_ia32_arg"])
    pointer_writes = [text for _, text in reader if re.match(r"[rw]3 ", text)]
    require(reader[0][1] == "r3 = r1"
            and pointer_writes == ["r3 = r1", "r3 <<= 0x20", "r3 >>= 0x20", "r3 += r2"],
            "ia32 scalar reader stack-pointer normalization/address provenance")
    span = [pc for pc, text in reader if re.fullmatch(r"if r3 > r1 goto .*", text)]
    user_reads = [pc for pc, text in reader if text == "call 0x70"]
    require(len(span) == len(user_reads) == 1 and span[0] < user_reads[0],
            "ia32 scalar reader requires full-width address span before read")
    reader_consumer = Consumer(".text", "p11_read_ia32_arg", internal_blocks["p11_read_ia32_arg"],
                               internal_calls.get("p11_read_ia32_arg", {}))
    require(user_reads[0] in reader_consumer.helper, "ia32 reader span requires genuine user helper")
    require(reader_consumer.facts().get(span[0], {}).get("r1") == ("constant", 0xfffffffc),
            "ia32 reader span limit must cover the complete u32")
    SPAN.validate_ia32_span_paths(reader_consumer.graph, reader[0][0], span[0],
        D.relative_target(span[0], reader_consumer.text[span[0]]), user_reads[0], {},
        {pc for pc, text in reader if text == "exit"},
        register_transfer=lambda pc, state: ia32_register_transfer(reader_consumer.text[pc], state))
    ia32_reader_return_contract(reader_consumer)


def ia32_reader_return_contract(consumer):
    """Only a successful, guarded four-byte read may return a payload word.

    Track the u32 input, normalized RSP, slot expression and helper result
    independently. Rejected paths must retain the sentinel; merely finding
    guards or a u32 load somewhere in the body supplies no success summary.
    """
    initial = {"r1": ("reader_rsp", False), "r2": ("reader_index", False), "r10": ("stack", 0)}
    pending = [(consumer.insns[0][0], initial, frozenset())]
    seen, witnessed = set(), False
    payload = ("scalar", "ia32_reader", 32)
    while pending:
        pc, before, ancestors = pending.pop()
        error = lambda message: consumer.label(pc) + ": ia32 reader " + message
        require(pc in consumer.text and pc not in ancestors, error("payload path escapes or cycles"))
        signature = (pc, repr(sorted(before.items(), key=lambda pair: repr(pair[0]))))
        if signature in seen:
            continue
        seen.add(signature)
        text = consumer.text[pc]
        after = consumer.step(pc, before)
        if move := re.fullmatch(r"([rw]\d+) = ([rw]\d+)", text):
            fact = value(before, move[2])
            if "w" in (move[1][0], move[2][0]) and fact and fact[0] in ("reader_index", "reader_rsp"):
                after[reg(move[1])] = (fact[0], True)
        if arithmetic := re.fullmatch(r"(r\d+) (<<=|>>=|\+=) ([rw]\d+|-?0x[0-9a-f]+)", text):
            dst, op, operand = arithmetic.groups()
            left, right = before.get(dst), value(before, operand)
            if left and right == ("constant", 32) and op == "<<=" and left[0] in ("reader_index", "reader_rsp", "reader_offset"):
                after[dst] = ("reader_shift", left)
            elif left and left[0] == "reader_shift" and right == ("constant", 32) and op == ">>=":
                original = left[1]
                after[dst] = original[:-1] + (True,)
            elif left and left[0] == "reader_index" and op == "<<=" and right == ("constant", 2):
                after[dst] = ("reader_offset", 4, 0, False)
            elif left == ("reader_offset", 4, 0, False) and op == "+=" and right == ("constant", 4):
                after[dst] = ("reader_offset", 4, 4, False)
            elif left == ("reader_rsp", True) and op == "+=" and right == ("reader_offset", 4, 4, True):
                after[dst] = ("reader_address", 4, 4)
        if text.startswith("call "):
            require(pc in consumer.helper and text == "call 0x70", error("helper has unknown callee footprint"))
            output = before.get("r1")
            require(before.get(("reader_index_ok",)) and before.get(("reader_span_ok",))
                    and before.get("r3") == ("reader_address", 4, 4), error("index/address gate bypassed before helper"))
            require(before.get("r2") == ("constant", 4) and output and output[0] == "stack"
                    and -512 <= output[1] and output[1]+4 <= 0, error("helper output/width outside local frame"))
            after["r0"] = ("reader_rc", pc)
            after[("reader_output",)] = output
            after[("reader_success",)] = False
        if load := LOAD.fullmatch(text):
            output = address(before, load[3], load[4], load[5])
            require(load[2] == "32" and output == before.get(("reader_output",))
                    and before.get(("reader_index_ok",)) and before.get(("reader_span_ok",))
                    and before.get(("reader_success",)), error("payload load lacks successful index/span/helper proof"))
            after[reg(load[1])] = payload
        require(not STORE.fullmatch(text) and not ("atomic" in text or "xchg" in text or text.startswith("lock ")),
                error("payload leaf has an unsupported memory write"))
        if text == "exit":
            result = before.get("r0")
            require(result == ("constant", 1 << 32) or result == payload,
                    error("payload return is neither the failure sentinel nor the read u32"))
            witnessed |= result == payload
            continue
        for successor in consumer.graph[pc]:
            state = after.copy()
            if branch := BRANCH.fullmatch(text):
                left, op, right = value(before, branch[1]), branch[2], value(before, branch[3])
                taken = successor == D.relative_target(pc, text)
                if left == ("reader_index", True):
                    require(op == ">" and right == ("constant", 6), error("index gate must reject every value above six"))
                    state[("reader_index_ok",)] = not taken
                elif left == ("reader_address", 4, 4):
                    require(branch[1].startswith("r") and op == ">" and right == ("constant", 0xfffffffc),
                            error("payload address needs the complete four-byte span"))
                    state[("reader_span_ok",)] = not taken
                elif left and left[0] == "reader_rc":
                    require(branch[1].startswith("r") and op in ("==", "!=") and right == ("constant", 0),
                            error("helper result needs an exact full-width zero test"))
                    state[("reader_success",)] = taken == (op == "==")
                else:
                    require(left and right and left[0] == right[0] == "constant",
                            error("index/helper predicate provenance lost"))
                    if compare(left[1], op, right[1], 32 if branch[1].startswith("w") else 64) != taken:
                        continue
            pending.append((successor, state, ancestors | {pc}))
    require(witnessed, consumer.name + ": ia32 reader has no successful payload return")


def scalar_body_contract(internal_blocks, internal_calls, variant):
    def calls_contract(consumer, callees, helpers):
        # These summaries preserve caller memory only for the exact checked
        # effects. An unresolved pseudo-call has no such preservation claim.
        for pc, text in consumer.insns:
            if text.startswith("call "):
                require((pc in consumer.helper and text in helpers)
                        or (pc not in consumer.helper and consumer.calls.get(pc) in callees),
                        consumer.label(pc) + ": scalar-read unknown callee/helper footprint")

    ia32_reader_contract(internal_blocks, internal_calls)
    names = [name for name in internal_blocks if name.endswith("arg_u64")]
    require(len(names) == 1, "scalar-read Result callee inventory")
    name = names[0]
    argument_name = name
    consumer = Consumer(".text", name, internal_blocks[name], internal_calls.get(name, {}))
    calls_contract(consumer, {"p11_read_ia32_arg"}, {"call 0x70"})
    instructions = consumer.insns
    helper_reads = [pc for pc, text in instructions if pc in consumer.helper and text == "call 0x70"]
    require(len(helper_reads) == 1, "scalar-read LP64 user-helper inventory")
    ia32_calls = [pc for pc, target in consumer.calls.items() if target == "p11_read_ia32_arg"]
    require(len(ia32_calls) == 1, "scalar-read ia32 boundary inventory")
    reads = {}
    for pc, text in instructions:
        match = LOAD.fullmatch(text)
        if match and match[2] == "64" and match[3] == "2" and match[4] == "+":
            offset = int(match[5], 16)
            if offset in LP64_OFFSETS:
                reads[pc] = LP64_OFFSETS.index(offset)
    require(set(reads.values()) == set(range(6)), "scalar-read LP64 register-read inventory")
    for abi in (0, 1):
        proof = SinkProof(6, abi, True, ("stack", -0x1000), kind="result",
                          reads=reads if abi == 0 else {},
                          helpers={(ia32_calls[0] if abi else helper_reads[0]): 6})
        proof.effect_start = ("stack", -0x2000)
        initial = {"r1": proof.start, "r2": ("context", 0), "r3": ("field", 6),
                   "r4": ("constant", abi), "r10": ("stack", 0),
                   ("domain", 6): BYTE_DOMAIN}
        consumer.facts(initial, proof)
    names = [name for name in internal_blocks if name.endswith("capture_scalar")]
    require(len(names) == 1, "scalar-read Option callee inventory")
    name = names[0]
    consumer = Consumer(".text", name, internal_blocks[name], internal_calls.get(name, {}))
    calls_contract(consumer, {argument_name}, {"call 0x1"})
    argument_calls = [pc for pc, target in consumer.calls.items() if target.endswith("arg_u64")]
    require(len(argument_calls) == 1 and not any(pc in consumer.helper and text == "call 0x70"
            for pc, text in consumer.insns), "scalar-read Result boundary inventory")
    for abi in (0, 1):
        proof = SinkProof(6, abi, True, ("stack", -0x1000), kind="scalar")
        proof.argument_calls = {argument_calls[0]: 6}
        proof.effect_start = ("stack", -0x2000)
        initial = {"r1": proof.start, "r2": ("context", 0), "r3": ("field", 6),
                   "r4": ("constant", abi), "r5": proof.effect_start, "r10": ("stack", 0),
                   ("domain", 6): BYTE_DOMAIN}
        consumer.facts(initial, proof)
    names = [name for name in internal_blocks if name.endswith("capture_async_target")]
    require(len(names) <= 1, "final-sink async callee inventory")
    if names:
        name = names[0]
        pending, reached = [name], set()
        while pending:
            caller = pending.pop()
            for _, pc, text in D.instruction_entries(internal_blocks[caller]):
                if re.search(r"\bcall ", text) and not text.startswith("85 00 "):
                    require(pc in internal_calls.get(caller, {}),
                            f"final-sink async callee unresolved internal call: {caller}:{pc}")
            for target in internal_calls.get(caller, {}).values():
                if target not in reached:
                    reached.add(target)
                    pending.append(target)
        require(not any(target.endswith("capture_scalar") or target == "p11_read_ia32_arg"
                        for target in reached),
                "final-sink async callee reaches scalar/ia32 reader")
        consumer = Consumer(".text", name, internal_blocks[name], internal_calls.get(name, {}))
        for abi in (0, 1):
            proof = SinkProof(16, abi, True, ("stack", -0x1000), kind="async")
            proof.effect_start = proof.start
            initial = {"r1": proof.scalar(16), "r2": proof.start,
                       "r10": ("stack", 0), ("domain", 16): BYTE_DOMAIN}
            consumer.facts(initial, proof)



def scalar_bits(fact):
    """Possible one bits, used only for closed scalar effects, never indices."""
    if not isinstance(fact, tuple) or not fact:
        return None
    values = number_values(fact)
    if values is not None:
        result = 0
        for number in values:
            result |= number
        return result
    return fact[1] if fact and fact[0] == "bits" else None


class _ClosedEffectsProof(SinkProof):
    """Check actual callees before preserving a caller's private memory.

    Scalar inputs do not confer pointer authority. All memory accesses must
    resolve to this BPF frame, the exact Result output, or the reader's two
    readonly closure cells. Return bit bounds are a separate scalar domain;
    they cannot authorize a frame/private-row offset or bounded-loop visit.
    """
    def __init__(self, summaries, allowed, *, result=False):
        super().__init__("closed", 0, True, ("stack", -0x1000), kind="effects")
        self.summaries, self.allowed, self.result = summaries, allowed, result
        self.return_bits, self.exits = 0, set()

    def partition(self, state):
        return ()

    @staticmethod
    def join(previous, state):
        merged = SinkProof.join(previous, state)
        if previous is not None:
            for key in previous.keys() & state.keys():
                left, right = scalar_bits(previous[key]), scalar_bits(state[key])
                if key not in merged and left is not None and right is not None:
                    lhs, rhs = number_values(previous[key]), number_values(state[key])
                    values = lhs | rhs if lhs is not None and rhs is not None else None
                    # The local EC-parameter clearing loop has ten bytes.
                    # This larger finite domain is confined to local effects;
                    # it never widens the final-sink private-row index domain.
                    merged[key] = (("finite", values) if values is not None and len(values) <= 16
                                   else ("bits", left | right))
                if (isinstance(previous[key], tuple) and isinstance(state[key], tuple)
                        and previous[key] and state[key] and previous[key][0] in ("stack", "locals")
                        and state[key][0] in ("stack", "locals")):
                    lhs = {previous[key][1]} if previous[key][0] == "stack" else previous[key][1]
                    rhs = {state[key][1]} if state[key][0] == "stack" else state[key][1]
                    offsets = frozenset(lhs | rhs)
                    if len(offsets) <= 16:
                        merged[key] = (("stack", next(iter(offsets))) if len(offsets) == 1 else ("locals", offsets))
        return merged

    def transfer(self, consumer, pc, before, state):
        text, target = consumer.text[pc], consumer.calls.get(pc)
        error = lambda reason: consumer.label(pc) + ": closed callee " + reason
        require(pc not in consumer.maps, error("memory map relocation"))
        mem = _transfer_mem_write(text)
        require(mem is None or mem[0] not in ("atomic", "unknown"),
                error("memory atomic footprint"))
        memory = LOAD.fullmatch(text) or STORE.fullmatch(text)
        if memory:
            load = LOAD.fullmatch(text)
            width = int(memory[2] if load else memory[1])
            base, sign, offset = memory.groups()[2:5] if load else memory.groups()[1:4]
            pointer = address(before, base, sign, offset)
            original = before.get("r"+base)
            offsets = (original[1] if original and original[0] == "locals" else frozenset())
            delta = int(offset, 16) * (1 if sign == "+" else -1)
            local = pointer and pointer[0] == "stack" and -512 <= pointer[1] and pointer[1]+width//8 <= 0
            if offsets:
                require(all(-512 <= n+delta and n+delta+width//8 <= 0 for n in offsets),
                        error("memory local offset bounds"))
                local = True
                if not load:
                    for n in offsets:
                        forget_stack(state, n+delta, width//8)
            output = (self.result and pointer and pointer[0] == "stack"
                      and (pointer[1], width) in ((-0x1000, 64), (-0xff8, 64)))
            readonly = (self.result and load and pointer and pointer[0] == "stack"
                        and (pointer[1], width) in ((-0x2000, 64), (-0x3000, 8)))
            require(local or output or readonly, error("memory address/footprint"))
            if load and state.get(reg(memory[1])) is None:
                state[reg(memory[1])] = ("bits", (1 << width)-1)
        elif text.startswith("call "):
            if pc in consumer.helper:
                require(text == "call 0x70", error("unknown helper/callee footprint"))
                output, size = before.get("r1"), before.get("r2")
                widths = number_values(size)
                require(output and output[0] == "stack" and widths is not None
                        and widths <= {1, 4, 7, 8, 10} and -512 <= output[1] and output[1]+max(widths) <= 0
                        and scalar_bits(before.get("r3")) is not None,
                        error("memory user-read output/source footprint"))
                state.update((key, fact) for key, fact in before.items()
                             if isinstance(key, tuple) and key[0] == "stack")
                forget_stack(state, output[1], max(widths))
                state["r0"] = ("bits", (1 << 64)-1)
            else:
                require(target in self.summaries and self.summaries[target]["output"] is None,
                        error("unknown internal callee footprint"))
                require(all(scalar_bits(before.get("r"+str(i))) is not None for i in range(1, 6)),
                        error("private pointer/unknown scalar argument to callee"))
                state["r0"] = ("bits", self.summaries[target]["return_bits"])
        elif match := re.fullmatch(r"([rw]\d+) (=|\+=|\*=|<<=|>>=|&=|\|=|\^=) ([rw]\d+|-?0x[0-9a-f]+)(?: ll)?", text):
            dst, op, src = match.groups()
            left, right = before.get(reg(dst)), value(before, src)
            width = 32 if dst.startswith("w") else 64
            wordmask = (1 << width)-1
            if op == "=" and right and right[0] in ("stack", "locals"):
                require(width == 64 and not src.startswith("w"), error("narrow frame pointer"))
                state[reg(dst)] = right
            elif op == "+=" and left and left[0] in ("stack", "locals"):
                amounts = number_values(right)
                require(width == 64 and amounts is not None, error("memory variable frame offset"))
                if right[0] == "constant" and right[1] < 0:
                    amounts = {right[1]}
                offsets = {left[1]} if left[0] == "stack" else left[1]
                offsets = frozenset(a+b for a in offsets for b in amounts)
                require(len(offsets) <= 16 and all(-512 <= n <= 0 for n in offsets), error("memory frame offset bounds"))
                state[reg(dst)] = (("stack", next(iter(offsets))) if len(offsets) == 1 else ("locals", offsets))
            else:
                a, b = scalar_bits(left), scalar_bits(right)
                require(b is not None and (op == "=" or a is not None), error("unknown scalar operand"))
                exact = (narrow(right, width) if op == "=" else number_operation(left, op, right, width))
                if exact is None and number_values(left) is not None and number_values(right) is not None and op != "=":
                    results = [number_operation(("constant", a), op, ("constant", b), width)
                               for a in number_values(left) for b in number_values(right)]
                    if all(result is not None for result in results):
                        values = frozenset(result[1] for result in results)
                        if len(values) <= 16:
                            exact = ("finite", values)
                if exact is not None:
                    state[reg(dst)] = exact
                else:
                    if op == "=": bits = b
                    elif op == "&=": bits = a & b
                    elif op in ("|=", "^="): bits = a | b
                    elif op in ("<<=", ">>=") and right[0] == "constant" and 0 <= right[1] < width:
                        bits = a << right[1] if op == "<<=" else a >> right[1]
                    elif op in ("+=", "*="):
                        maximum = a+b if op == "+=" else a*b
                        bits = (1 << maximum.bit_length())-1 if maximum <= wordmask else wordmask
                    else:
                        bits = wordmask
                    state[reg(dst)] = ("bits", bits & wordmask)
        elif re.fullmatch(r"[rw]\d+ = -[rw]\d+", text):
            dst, src = text.split(" = -")
            require(scalar_bits(before.get(reg(src))) is not None, error("unknown negated scalar"))
            state[reg(dst)] = ("bits", (1 << (32 if dst.startswith("w") else 64))-1)
        else:
            require(text == "exit" or BRANCH.fullmatch(text) or re.fullmatch(r"goto [+-]0x[0-9a-f]+", text),
                    error("unknown instruction effect"))
        if text == "exit":
            if not self.result:
                bits = scalar_bits(before.get("r0"))
                require(bits is not None and bits & ~self.allowed == 0, error("return bits outside protocol"))
                self.return_bits |= bits
            self.exits.add(pc)
        return state

    def finish(self, consumer):
        require(self.exits, consumer.name + ": closed callee has no checked exit")


class _ClosedEffectsCaller(Consumer):
    """Fixed point for closed effects, without a loop-termination claim.

    Unlike final-sink loops, these local-only bodies need no iteration bound
    to establish disjoint writes and a return bit mask. Keep every arm unless
    an exact numeric predicate refutes it; equality to a literal refines only
    the tested register. No iteration ceiling truncates a reachable path.
    """
    merge_facts = staticmethod(_ClosedEffectsProof.join)

    def transfer(self, pc, incoming):
        return self.effect.transfer(self, pc, incoming, super().transfer(pc, incoming))

    def flow_edges(self, pc, before, after):
        branch = BRANCH.fullmatch(self.text[pc])
        for successor in self.graph[pc]:
            state = after.copy()
            if branch:
                left, right = value(before, branch[1]), value(before, branch[3])
                lhs, rhs = number_values(left), number_values(right)
                if lhs is not None and rhs is not None:
                    pairs = {(a, b) for a in lhs for b in rhs
                             if compare(a, branch[2], b, 32 if branch[1].startswith("w") else 64)
                             == (successor == D.relative_target(pc, self.text[pc]))}
                    if not pairs:
                        continue
                    # Refine only the tested registers. Equal abstract sets
                    # do not establish identity of independent scalar values.
                    for operand, values in ((branch[1], {a for a, _ in pairs}),
                                            (branch[3], {b for _, b in pairs})):
                        if operand.startswith("r"):
                            state[operand] = (("constant", next(iter(values))) if len(values) == 1
                                              else ("finite", frozenset(values)))
                elif (left and left[0] == "bits" and rhs is not None and len(rhs) == 1
                      and branch[2] in ("==", "!=") and branch[1].startswith("r")):
                    taken = successor == D.relative_target(pc, self.text[pc])
                    if taken == (branch[2] == "=="):
                        state[branch[1]] = ("constant", next(iter(rhs)))
            yield successor, state


def escape_inventory(disassembly, entries):
    """Typed pointer-escape inventory over live call paths.

    Returns (sites, clean, pointers, unresolved, dead):
    sites lists every (caller, pc, helper) 0x2/0x82 reachable
    from entries transitively through internal calls; clean
    lists value words proven pointer-free; pointers lists
    value words holding live (stack/rsp/owned/event) facts;
    unresolved lists payloads that cannot be proven
    pointer-free (non-stack values, absent words with
    reaching stores); dead counts absent words with no
    reaching store (soundly skipped: no store means the
    verifier rejects the read, so no value flows). Unknowns
    are typed records, never silent skips.
    """
    split = sections(disassembly)
    blocks = {}
    for section in ("uprobe", "uretprobe", ".text"):
        if section in split:
            blocks.update(D.function_blocks(split[section]))
    calls = {}
    for section in ("uprobe", "uretprobe", ".text"):
        if section not in split:
            continue
        extra = (section, ".text") if section != ".text" else (section,)
        for caller, _, pc, target in D.internal_call_targets(
                joined(split, *extra)):
            if target is not None:
                calls.setdefault(caller, {})[pc] = target
    reachable, pending = [], list(entries)
    seen = set(pending)
    while pending:
        name = pending.pop()
        if name in blocks:
            reachable.append(name)
        for target in calls.get(name, {}).values():
            if target != "memset" and target not in seen:
                seen.add(target)
                pending.append(target)
    sites, clean, pointers, unresolved, dead = [], [], [], [], []
    for name in sorted(reachable):
        section = next(
            section for section in ("uprobe", "uretprobe", ".text")
            if section in split
            and name in D.function_blocks(split[section]))
        consumer = Consumer(
            section, name, blocks[name], calls.get(name, {}))
        if section == ".text":
            initial = {"r10": ("stack", 0)}
            for index, reg in enumerate(["r1", "r2", "r3", "r4", "r5"]):
                initial[reg] = ("context", _ARG_STRIDE * (index + 1))
        else:
            initial = {"r1": ("context", 0), "r10": ("stack", 0)}
        facts = consumer.facts(initial)
        for pc, text in consumer.insns:
            if pc not in consumer.helper:
                continue
            if text == "call 0x2":
                reg = "r3"
            elif text == "call 0x82":
                reg = "r2"
            else:
                continue
            sites.append((name, pc, text))
            ptr = facts.get(pc, {}).get(reg)
            if ptr is None:
                unresolved.append((name, pc, f"{reg} absent"))
                continue
            if ptr[0] != "stack":
                unresolved.append((name, pc, f"{reg} {ptr[0]}"))
                continue
            for off in range(0, 512, 8):
                word = stack_read(facts.get(pc, {}), ptr, 8, off)
                if word is not None and word[0] in (
                        "stack", "rsp", "owned", "event"):
                    pointers.append((name, pc, off, word))
                elif word is not None:
                    clean.append((name, pc, off))
                elif _slot_may_hold_value(consumer, pc, ptr[1] + off):
                    unresolved.append((name, pc, f"+{off:#x} unknown"))
                else:
                    dead.append((name, pc, off))
    return (sorted(sites), sorted(clean), sorted(pointers, key=repr),
            sorted(unresolved), sorted(dead))


def _slot_may_hold_value(consumer, pc, slot):
    """Whether any prior write may have stored the slot.

    True on an exact r10 store to the slot or any
    unresolvable-base store/atomic before pc (fail closed);
    False only when no write can have produced a value.
    """
    for qpc, text in consumer.insns:
        if qpc >= pc:
            break
        if "atomic" in text or "xchg" in text or text.startswith("lock "):
            return True
        match = STORE.fullmatch(text)
        if not match:
            continue
        width, base, sign, offset, _ = match.groups()
        if base == "10":
            at = int(offset, 16) * (1 if sign == "+" else -1)
            if at < slot + 8 and slot < at + int(width) // 8:
                return True
        else:
            return True
    return False


def closed_entry_callees_contract(internal_blocks, internal_calls):
    """Closed effects/return bits, not target-read policy or publication proof."""
    require(all(name in internal_blocks for name in ("p11_alias_scan", "p11_stable_cell", "p11_request_cell")),
            "closed entry callee inventory")
    summaries = {}
    memset_body_contract(internal_blocks)
    allowed = {"p11_alias_scan": 0x401,
               "p11_stable_cell": (0x10 << 32) | 0x1ffffff,
               "p11_request_cell": (0x14 << 40) | (4 << 32) | 0xffffffff}
    for name, mask in allowed.items():
        consumer = _ClosedEffectsCaller(".text", name, internal_blocks[name], internal_calls.get(name, {}))
        proof = _ClosedEffectsProof(summaries, mask)
        consumer.effect = proof
        initial = {"r"+str(i): ("bits", (1 << 64)-1) for i in range(1, 6)}
        consumer.facts(initial | {"r10": ("stack", 0)})
        proof.finish(consumer)
        summaries[name] = {"return_bits": proof.return_bits, "output": None}
    readers = [name for name in internal_blocks if "object_entry_attributes" in name and "call_mut" in name]
    require(len(readers) == 1, "closed word-reader callee inventory")
    name = readers[0]
    for layout in (0, 1):
        consumer = _ClosedEffectsCaller(".text", name, internal_blocks[name], internal_calls.get(name, {}))
        proof = _ClosedEffectsProof({}, 0, result=True)
        consumer.effect = proof
        consumer.facts({"r1": ("stack", -0x1000), "r2": ("stack", -0x2000),
            "r3": ("bits", (1 << 64)-1), "r10": ("stack", 0),
            ("stack", -0x2000, 8): ("stack", -0x3000),
            ("stack", -0x3000, 1): ("constant", layout)})
        proof.finish(consumer)
    summaries[name] = {"return_bits": None, "output": ("r1", 16)}
    scalar_body_contract(internal_blocks, internal_calls, "default")
    arguments = [name for name in internal_blocks if name.endswith("arg_u64")]
    require(len(arguments) == 1, "closed scalar Result callee inventory")
    summaries[arguments[0]] = {"return_bits": None, "output": ("r1", 16), "argument": True}
    return summaries


class _SeedCaller(Consumer):
    """Caller-only summaries for the reviewed native APIs, never a native model.

    Identity writes its two-word output; a separate CFG check requires success
    and nonzero cookie before construction. Memset's exact emitted byte loop is
    checked below. Shadow marker facts join only proven zero/current-cookie
    values, so initialization cannot be inferred from an unknown merged word.
    This subclass leaves the historical checker and stop-gate Consumer unchanged.
    """
    def transfer(self, pc, incoming):
        state = super().transfer(pc, incoming)
        text, target = self.text[pc], self.calls.get(pc, "")
        identity = (self.section, self.name)
        mem = _transfer_mem_write(text)
        if mem is not None and mem[0] == "store":
            _kind, width, base, sign, offset, source = mem
            pointer = address(incoming, base, sign, offset)
            if pointer and pointer[0] == "stack":
                size = int(width) // 8
                for key in list(state):
                    if isinstance(key, tuple) and key[0] == "seed_marker" and key[1] < pointer[1]+size and pointer[1] < key[1]+8:
                        del state[key]
                fact = value(incoming, source)
                if width == "64" and fact in (("constant", 0), ("entry_marker", identity),
                                              ("seed_value", identity)):
                    state[("seed_marker", pointer[1])] = True
            elif pointer is None and incoming.get("r"+base, (None,))[0] != "result":
                for key in list(state):
                    if isinstance(key, tuple) and key[0] == "seed_marker":
                        del state[key]
        if mem is not None and mem[0] == "atomic":
            _kind, width, base, sign, offset, _dst = mem
            pointer = address(incoming, base, sign, offset)
            disjoint = incoming.get("r"+base, (None,))[0] == "result"
            for key in list(state):
                if isinstance(key, tuple) and key[0] == "seed_marker" and not disjoint:
                    if pointer is None or pointer[0] != "stack" or (key[1] < pointer[1]+int(width)//8 and pointer[1] < key[1]+8):
                        del state[key]
        # Unknown shapes never reach this layer: the base
        # transfer raises first, refusing the program.
        # Seed-marker invalidation comes from the base transfer's
        # central stack verdict; only zeroing installs stay here.
        if target == "memset":
            pointer, byte, size = (incoming.get(reg) for reg in ("r1", "r2", "r3"))
            if pointer and pointer[0] == "stack" and byte == ("constant", 0) and size and size[0] == "constant" and 0 < size[1] <= 32 and size[1] % 8 == 0:
                for offset in range(0, size[1], 8):
                    state[("stack", pointer[1]+offset, 8)] = ("constant", 0)
                    state[("seed_marker", pointer[1]+offset)] = True
        elif target == "p11_link_current_identity":
            pointer = incoming.get("r1")
            if pointer and pointer[0] == "stack":
                state[("stack", pointer[1], 8)] = ("image_cookie", identity, pc)
                state[("stack", pointer[1]+8, 8)] = ("image_exec", identity, pc)
                state["r0"] = ("identity_result", pc)
        elif target.endswith("object_marker_for"):
            if incoming.get("r1") == ("cookie", identity):
                state["r0"] = ("entry_marker", identity)
        elif target == "p11_owner_start_begin":
            state["r0"] = ("owned", pc, 0)
        if match := re.fullmatch(r"([rw]\d+) (=|<<=|>>=) ([rw]\d+|-?0x[0-9a-f]+)(?: ll)?", text):
            dst, op, src = match.groups()
            fact = value(incoming, src) if op == "=" else incoming.get(reg(dst))
            if fact and fact[0] == "identity_result" and (op == "=" or src == "0x20"):
                state[reg(dst)] = fact
        return state


class _OwnedCaller(_SeedCaller):
    """Track mutable START bytes separately from every local BPF frame.

    These are caller API footprints, not claims about native transaction bodies.
    Unknown aliases and callees erase the facts they might overwrite.
    """
    def transfer(self, pc, incoming):
        state = super().transfer(pc, incoming)
        text, target = self.text[pc], self.calls.get(pc, "")
        mem = _transfer_mem_write(text)
        if mem is not None and mem[0] == "store":
            _kind, width, base, sign, offset, src = mem
            pointer = address(incoming, base, sign, offset)
            size = int(width)//8
            _owned_write_effect(state, incoming.get("r" + base), pointer,
                                size, getattr(self, "_flow", None))
            if pointer and pointer[0] == "owned":
                fact = narrow(value(incoming, src), int(width))
                if fact is not None:
                    state[("owned_word", pointer[1], pointer[2], size)] = fact
                    # A later adjacent u32 shape update may overlap the high
                    # half of this initialized u64 without touching user_type.
                    if size == 8 and fact[0] == "constant":
                        for delta in (0, 4):
                            state[("owned_word", pointer[1], pointer[2]+delta, 4)] = ("constant", (fact[1] >> (delta*8)) & 0xffffffff)
        if match := LOAD.fullmatch(text):
            pointer = address(incoming, match[3], match[4], match[5])
            if pointer and pointer[0] == "owned":
                fact = capture_read(incoming, pointer, int(match[2])//8)
                state.pop(reg(match[1]), None)
                if fact is not None:
                    state[reg(match[1])] = fact
            elif pointer and pointer[0] == "side":
                if pointer[2] == 24 and match[2] == "32":
                    state[reg(match[1])] = ("object_index", pointer[1])
                elif pointer[2] in (385, 421) and match[2] == "8":
                    pair = int(pointer[2] == 421)
                    if incoming.get(("list_flags_safe", pointer[1], pair)):
                        state[reg(match[1])] = ("list_flags", pointer[1], pair, frozenset(), 0)
                elif pointer[2] == 428 and match[2] == "16":
                    origins = frozenset(key[1] for key, fact in incoming.items()
                        if isinstance(key, tuple) and key[0] == "contrib_published" and fact
                        and incoming.get(("contrib_side", key[1])) == pointer[1])
                    state[reg(match[1])] = ("side_flags", pointer[1], 0xfff, origins)
            elif pointer and pointer[0] == "object_descriptor":
                if match[2] == "8" and 4 <= pointer[2] < 16:
                    state[reg(match[1])] = ("object_field", pointer[1], pointer[2])
                elif match[2] == "32" and pointer[2] == 0:
                    state[reg(match[1])] = ("object_function", pointer[1])
        if mem is not None and mem[0] == "atomic":
            _kind, width, base, sign, offset, _dst = mem
            pointer = address(incoming, base, sign, offset)
            _owned_write_effect(state, incoming.get("r" + base), pointer,
                                int(width)//8,
                                getattr(self, "_flow", None))
            if pointer and pointer[0] == "owned":
                # This row is disjoint from the caller's local frame. The
                # base Consumer cannot identify it, so restore only those
                # memory facts after invalidating the exact owned footprint.
                state.update((key, fact) for key, fact in incoming.items()
                    if isinstance(key, tuple) and key[0] in ("stack", "seed_marker"))
        # Owned write effects come from the base transfer's central
        # verdict; row lifetime retires proof-side. Only result
        # facts stay here.
        if text.startswith("call "):
            if pc in self.helper and text == "call 0x1" and incoming.get("r1") == ("map", "OBJECT_DESCRIPTORS"):
                state["r0"] = ("object_descriptor", pc, 0)
            elif target == "p11_owner_start_get":
                state["r0"] = ("owned", pc, 0)
            elif target == "p11_object_side_get":
                state["r0"] = ("side", pc, 0)
        if match := re.fullmatch(r"(r\d+) \+= (-?0x[0-9a-f]+)", text):
            fact = incoming.get(match[1])
            if fact and fact[0] == "owned":
                state[match[1]] = (fact[0], fact[1], fact[2]+int(match[2],16))
            elif fact and fact[0] == "side":
                offsets = fact[2] if isinstance(fact[2], frozenset) else {fact[2]}
                state[match[1]] = side_pointer(fact[1], (n+int(match[2],16) for n in offsets))
        if match := re.fullmatch(r"([rw]\d+) = (w\d+)", text):
            state.pop(reg(match[1]), None)
            fact = narrow(value(incoming, match[2]), 32)
            if fact is not None:
                state[reg(match[1])] = fact
        if match := re.fullmatch(r"([rw]\d+) (\|=|&=) ([rw]\d+|-?0x[0-9a-f]+)", text):
            left, right = incoming.get(reg(match[1])), value(incoming, match[3])
            if left and left[0] == "object_result":
                if match[2] == "|=" and right and right[0] == "object_result":
                    state[reg(match[1])] = ("object_result", left[1] | right[1])
                elif (match[2], right) in (("&=", ("constant", 1)), ("|=", ("constant", 0))):
                    state[reg(match[1])] = left
            if match[2] == "|=":
                for old, added in ((left, right), (right, left)):
                    if old and old[0] == "list_flags":
                        projection = packed_projection(added)
                        numbers = number_values(added)
                        if projection and projection[1] == "list" and projection[2] & ~4 == 0:
                            state[reg(match[1])] = (*old[:3], old[3] | {projection[0]}, old[4])
                        elif added and added[0] == "packed" and added[2] == 32:
                            # The caller ORs the complete upper word, then
                            # stores u8. Retain that expression until the
                            # actual store truncates it; never bless its high
                            # object-flag bits as an eight-bit register value.
                            state[reg(match[1])] = ("flag_or", old, added)
                        elif numbers is not None and all(n & ~0x1f == 0 for n in numbers):
                            bits = 0
                            for n in numbers: bits |= n
                            state[reg(match[1])] = (*old[:4], old[4] | bits)
                        elif added and added[0] == "bits" and added[1] & ~0x1f == 0:
                            state[reg(match[1])] = (*old[:4], old[4] | added[1])
                    if old and old[0] == "side_flags":
                        flags = contribution_value(added)
                        numbers = number_values(added)
                        if flags:
                            state[reg(match[1])] = ("side_flags", old[1], old[2] | flags[2], old[3] | flags[1])
                        elif numbers is not None and all(n & ~0xfff == 0 for n in numbers):
                            bits = old[2]
                            for n in numbers: bits |= n
                            state[reg(match[1])] = ("side_flags", old[1], bits, old[3])
                lhs, rhs = contribution_value(left), contribution_value(right)
                if lhs is not None and rhs is not None and (left[0] != "constant" or right[0] != "constant"):
                    state[reg(match[1])] = ("contribution", lhs[1] | rhs[1], lhs[2] | rhs[2])
            elif left and left[0] == "side_flags" and right and right[0] == "constant":
                state[reg(match[1])] = ("side_flags", left[1], left[2] & right[1],
                                        left[3] if right[1] & 0x14 == 0x14 else frozenset())
        if match := re.fullmatch(r"([rw]\d+) (<<=|>>=|&=) (-?0x[0-9a-f]+)", text):
            fact = incoming.get(reg(match[1]))
            amount = int(match[3], 16)
            if fact and fact[0] == "packed":
                shift, mask = fact[2:]
                width = 32 if match[1].startswith("w") else 64
                mask &= (1 << width)-1
                if match[2] == "&=": mask &= amount
                elif 0 <= amount < width:
                    shift += amount if match[2] == ">>=" else -amount
                    mask = mask >> amount if match[2] == ">>=" else (mask << amount) & ((1 << width)-1)
                else:
                    shift, mask = -1000, (1 << 64)-1
                state[reg(match[1])] = (("packed", fact[1], shift, mask) if mask else ("constant", 0))
            elif fact and fact[0] == "bits":
                width = 32 if match[1].startswith("w") else 64
                mask = fact[1] & ((1 << width)-1)
                if match[2] == "&=": mask &= amount
                elif 0 <= amount < (32 if match[1].startswith("w") else 64):
                    mask = mask >> amount if match[2] == ">>=" else mask << amount
                else: mask = (1 << 64)-1
                state[reg(match[1])] = ("bits", mask & ((1 << width)-1))
        return state


PACKED_FIELDS = {"kind": (0, 8), "status": (8, 8), "value": (16, 16),
                 "list": (32, 8), "object": (40, 8)}


def packed_projection(fact):
    if not fact or fact[0] != "packed":
        return None
    for field, (shift, width) in PACKED_FIELDS.items():
        if fact[2] == shift and fact[3] < 1 << width:
            return fact[1], field, fact[3]
    return None


def packed_domain(state, token, field):
    key = ("packed_domain", token, field)
    if key in state:
        return state[key]
    mask = state.get(("packed_mask", token))
    require(mask is not None, "request publication missing scalar return provenance")
    shift, width = PACKED_FIELDS[field]
    bits = (mask >> shift) & ((1 << width)-1)
    if field == "value":
        return frozenset({0, 1}) if bits else frozenset({0})
    return frozenset(n for n in range(1 << width) if n & ~bits == 0)


def packed_complete(state, fact, token, field):
    projection = packed_projection(fact)
    if not projection or projection[:2] != (token, field):
        return False
    possible = 0
    domain = packed_domain(state, token, field)
    if field == "value":
        possible = ((state[("packed_mask", token)] >> 16) & 0xffff) if 1 in domain else 0
    else:
        for number in domain:
            possible |= number
    return possible & ~projection[2] == 0


def contribution_value(fact):
    projection = packed_projection(fact)
    if projection and projection[1] == "object" and projection[2] & ~0x14 == 0:
        return ("contribution", frozenset({projection[0]}), projection[2])
    if fact and fact[0] == "contribution":
        return fact
    if fact == ("constant", 0):
        return ("contribution", frozenset(), 0)
    return None


def finite_intervals(intervals, op, constant, taken):
    """Exact unsigned scalar partition; neither examples nor truncated aliases."""
    constant &= (1 << 64)-1
    result = []
    for low, high in intervals:
        cuts = sorted({low, high+1, max(low, min(high+1, constant)),
                       max(low, min(high+1, constant+1))})
        for begin, end in zip(cuts, cuts[1:]):
            if begin < end and compare(begin, op, constant) == taken:
                result.append((begin, end-1))
    return tuple(result)


class _OwnedSinkProof(SinkProof):
    def partition(self, state):
        intervals = state.get(("finite_values",))
        finite = None
        if intervals is not None:
            finite = "mixed"
            if all(high < 3 for _, high in intervals):
                finite = "valid"
            elif all(low >= 3 for low, _ in intervals):
                finite = "invalid"
        frame = state.get(("publication_frame",))
        publication = ((state.get("r0"), packed_domain(state, frame[0], "value")) if frame else None)
        return super().partition(state) + (state.get(("live", self.start[1])),
            state.get(("cleanup",)), state.get(("poisoned",)), state.get(("entry_pending",)),
            state.get(("entry_refusal",)), finite,
            bool(state.get(("object_pair_ok", 0))), bool(state.get(("object_pair_ok", 1))), publication)

    @staticmethod
    def join(previous, state):
        merged = SinkProof.join(previous, state)
        if previous is not None:
            for key in previous.keys() & state.keys():
                for origin, other, predecessor in ((previous[key], state[key], state), (state[key], previous[key], previous)):
                    if (isinstance(origin, tuple) and origin and origin[0] in ("object_index", "object_optional_index")
                            and other == ("constant", 0) and predecessor.get(("side_absent", origin[1]))):
                        merged[key] = ("object_optional_index", origin[1])
                if isinstance(key, tuple) and key[0] == "packed_domain":
                    merged[key] = previous[key] | state[key]
                left, right = previous[key], state[key]
                joined = merged.get(key)
                if (isinstance(left, tuple) and isinstance(right, tuple) and left and right
                        and left[0] == right[0] == "list_flags" and left[1:3] == right[1:3]):
                    origins = _OwnedSinkProof.flag_origin_join(previous, state, left[3], right[3], "list")
                    merged[key] = (*left[:3], origins, left[4] | right[4])
                if isinstance(joined, tuple) and joined and joined[0] == "contribution":
                    lhs, rhs = contribution_value(left), contribution_value(right)
                    if lhs is not None and rhs is not None:
                        origins = _OwnedSinkProof.flag_origin_join(previous, state, lhs[1], rhs[1])
                        merged[key] = ("contribution", origins, lhs[2] | rhs[2])
                if (isinstance(left, tuple) and isinstance(right, tuple) and left and right
                        and left[0] == right[0] == "side_flags" and left[1] == right[1]):
                    origins = _OwnedSinkProof.flag_origin_join(previous, state, left[3], right[3])
                    merged[key] = ("side_flags", left[1], left[2] | right[2], origins)
            expected = {key[1] for predecessor in (previous, state) for key in predecessor
                        if isinstance(key, tuple) and key[0] == "contrib_expected"}
            for token in expected:
                merged[("contrib_expected", token)] = True
                sides = {predecessor.get(("contrib_side", token)) for predecessor in (previous, state)
                         if predecessor.get(("contrib_expected", token))}
                if len(sides) == 1:
                    merged[("contrib_side", token)] = next(iter(sides))
                if all(not predecessor.get(("contrib_expected", token)) or predecessor.get(("contrib_published", token))
                       for predecessor in (previous, state)):
                    merged[("contrib_published", token)] = True
                else:
                    merged.pop(("contrib_published", token), None)
            cells = {key for predecessor in (previous, state) for key in predecessor
                     if isinstance(key, tuple) and key[0] == "publication_cell"}
            for key in cells:
                sources = [predecessor[key] for predecessor in (previous, state) if key in predecessor]
                require(len({source[0] for source in sources}) == 1, "request publication cell owner changed at join")
                merged[key] = (sources[0][0], frozenset().union(*(source[1] for source in sources)))
                if all(key not in predecessor or predecessor.get(("cell_live", key[1]))
                       for predecessor in (previous, state)):
                    merged[("cell_live", key[1])] = True
                else:
                    merged.pop(("cell_live", key[1]), None)
            for key in previous.keys() | state.keys():
                if isinstance(key, tuple) and key[0] in ("publication_list", "publication_list_lost"):
                    merged[key] = True
        if previous is not None and ("finite_values",) in previous and ("finite_values",) in state:
            merged[("finite_values",)] = tuple(sorted(set(previous[("finite_values",)]) | set(state[("finite_values",)])))
        return merged

    @staticmethod
    def flag_origin_join(previous, state, left, right, field=None):
        if field is not None:
            return frozenset(token for token in left | right
                if all(token in origins or ("packed_mask", token) in predecessor
                       and packed_domain(predecessor, token, field) == {0}
                       for predecessor, origins in ((previous, left), (state, right))))
        active = {frame[0] for predecessor in (previous, state)
                  if (frame := predecessor.get(("publication_frame",)))}
        return frozenset(token for token in left | right
            if all(token in origins or token not in active and not predecessor.get(("contrib_expected", token))
                   for predecessor, origins in ((previous, left), (state, right))))

    def begin_publication(self, consumer, pc, before, state, summary):
        error = lambda message: self.fail(consumer, pc, "request publication " + message)
        require(not before.get(("publication_frame",)), error("has a pending earlier cell"))
        pointer, count, tags = before.get("r1"), before.get("r2"), number_values(before.get("r3"))
        require(pointer and pointer[0] == "object_scalar" and pointer[2] in (8, 10)
                and count == ("object_scalar", pointer[1], pointer[2]+1, 32 if self.abi else 64)
                and pointer[3] == (32 if self.abi else 64), error("pair payload provenance"))
        pair = (pointer[2]-8)//2
        side = before.get(("object_table_side", pointer[1]))
        owner = before.get(("side_owner", side))
        require(owner is not None and before.get(("live", owner)) and before.get(("side_live", side))
                and before.get(("object_descriptor_live", pointer[1])) and before.get(("object_pair_ok", pair)),
                error("pair success/current owner lifetime"))
        require(tags is not None and all(tag & ~0x307 == 0 and ((tag >> 8) & 1) == self.abi for tag in tags),
                error("full-width tag/index/layout"))
        peer = 1-pair
        for tag in tags:
            expected = (("object_scalar", pointer[1], 8+2*peer, 32 if self.abi else 64),
                        ("object_scalar", pointer[1], 9+2*peer, 32 if self.abi else 64)) if tag & 512 else (("constant", 0), ("constant", 0))
            require((before.get("r4"), before.get("r5")) == expected
                    and (not tag & 512 or before.get(("object_pair_ok", peer))), error("peer pair/tag agreement"))
        for key in list(state):
            if isinstance(key, tuple) and key[0] in ("packed_mask", "packed_domain"):
                del state[key]
        token = (consumer.section, consumer.name, *(consumer.cursor or (pc, 0)))
        mask = summary["return_bits"]
        require(mask is not None and mask >> 48 == 0, error("closed callee return bits"))
        state[("packed_mask", token)] = mask
        state[("publication_frame",)] = (token, side, pair, frozenset(352+36*pair+4*(tag & 7) for tag in tags))
        state[("publication_words",)] = frozenset()
        state["r0"] = ("packed", token, 0, mask)

    def publication_store(self, consumer, pc, before, state, pointer, size, source):
        error = lambda message: self.fail(consumer, pc, "request publication " + message)
        frame = before.get(("publication_frame",))
        if pointer and pointer[0] == "side":
            offsets = pointer[2] if isinstance(pointer[2], frozenset) else {pointer[2]}
            overlaps = lambda base, width: any(n < base+width and base < n+size for n in offsets)
            for key, cell in before.items():
                if isinstance(key, tuple) and key[0] == "publication_cell" and cell[0] == pointer[1]:
                    if any(overlaps(base, 4) for base in cell[1]):
                        state.pop(("cell_live", key[1]), None)
            for pair in (0, 1):
                if overlaps(385+36*pair, 1):
                    state.pop(("list_flags_safe", pointer[1], pair), None)
                    # Every admitted later update uses the old byte plus the
                    # next cell's checked flags. A separate writer cannot
                    # manufacture an authentic snapshot of already lost bits.
                    current = (frame and frame[1:3] == (pointer[1], pair)
                               and offsets == {385+36*pair} and size == 1)
                    if before.get(("publication_list", pointer[1], pair)) and not current:
                        state[("publication_list_lost", pointer[1], pair)] = True
            if overlaps(428, 2):
                for key in list(state):
                    if isinstance(key, tuple) and key[0] == "contrib_published" and state.get(("contrib_side", key[1])) == pointer[1]:
                        state.pop(key, None)
        if pointer and pointer[0] == "side" and pointer[2] in (385, 421) and size == 1:
            pair = int(pointer[2] == 421)
            values = number_values(source)
            safe = ((values is not None and all(n & ~0x1f == 0 for n in values))
                    or source and source[0] == "bits" and source[1] & ~0x1f == 0
                    or source and source[0] == "list_flags" and source[1:3] == (pointer[1], pair))
            state.pop(("list_flags_safe", pointer[1], pair), None)
            if safe:
                state[("list_flags_safe", pointer[1], pair)] = True
        if pointer and pointer[0] == "side" and pointer[2] == 428 and size == 2:
            values = number_values(source)
            require((source and source[0] == "side_flags" and source[1] == pointer[1] and source[2] & ~0xfff == 0)
                    or values is not None and all(n & ~0xfff == 0 for n in values),
                    error("object/Get flags lost their bounded source"))
            origins = source[3] if source and source[0] == "side_flags" else frozenset()
            for key in list(state):
                if isinstance(key, tuple) and key[0] == "contrib_expected" and state.get(("contrib_side", key[1])) == pointer[1]:
                    state.pop(("contrib_published", key[1]), None)
                    if key[1] in origins:
                        state[("contrib_published", key[1])] = True
        if not frame:
            return
        token, side, pair, cells = frame
        refused = before.get("r0") == ("constant", 0)
        words = before.get(("publication_words",), frozenset())
        if pointer and pointer[0] == "side":
            offsets = pointer[2] if isinstance(pointer[2], frozenset) else frozenset({pointer[2]})
            field = next((field for field, delta, width in (("kind", 0, 1), ("status", 1, 1), ("value", 2, 2))
                          if size == width and offsets == frozenset(n+delta for n in cells)), None)
            if pointer[1] == side and field:
                require(field not in words, error("duplicate cell field write"))
                copied = packed_complete(before, source, token, field)
                zero = source == ("constant", 0)
                require(zero if refused else copied or zero and packed_domain(before, token, field) == {0},
                        error("same-cell field wiring/refusal zero"))
                state[("publication_words",)] = words | {field}
                if state[("publication_words",)] == {"kind", "status", "value"}:
                    state[("publication_cell", token)] = (side, cells)
                    state[("cell_live", token)] = True
                if state[("publication_words",)] == {"kind", "status", "value"} and not refused:
                    kinds, statuses, values = (packed_domain(before, token, field) for field in ("kind", "status", "value"))
                    require(kinds <= set(range(7)) and statuses <= set(range(11))
                            and (1 not in values or 0 not in kinds and statuses == {1}),
                            error("finite kind/status/value implication"))
            elif pointer[1] == side and offsets == {385+36*pair} and size == 1:
                require(words == {"kind", "status", "value"} and source and source[0] == "list_flags"
                        and source[1:3] == (side, pair)
                        and (source[4] & 4 if refused else token in source[3] or packed_domain(before, token, "list") == {0}),
                        error("list flags do not preserve the old list plus this cell's finite flags"))
                state[("publication_flags",)] = True
                state[("publication_list", side, pair)] = True
                if not refused and packed_domain(before, token, "object") != {0}:
                    state[("contrib_expected", token)] = True
                    state[("contrib_side", token)] = side
            else:
                require(False, error("cell/list write footprint"))
        elif pointer and pointer[0] == "stack" and words == {"kind", "status", "value"} and before.get(("publication_flags",)):
            flags = contribution_value(source)
            if flags and ((token not in flags[1]) if refused else
                          (token in flags[1] or packed_domain(before, token, "object") == {0})):
                state[("publication_contribution",)] = True
        self.finish_publication(state)

    @staticmethod
    def finish_publication(state):
        if (state.get(("publication_words",)) == {"kind", "status", "value"}
                and state.get(("publication_flags",)) and state.get(("publication_contribution",))):
            for key in (("publication_frame",), ("publication_words",), ("publication_flags",), ("publication_contribution",)):
                state.pop(key, None)

    def captured(self, state):
        super().captured(state)
        if self.role == 11:
            state[("finite_values",)] = ((0, (1 << (32 if self.abi else 64))-1),)

    def check_sink(self, consumer, pc, state):
        if state.get(("cleanup",)):
            require(state.get(("poisoned",)), self.fail(consumer, pc, "removed START lacks terminal fault"))
            return
        require(not state.get(("publication_frame",)), self.fail(consumer, pc, "request publication has pending cell/flags/contribution"))
        require(all(state.get(("cell_live", key[1])) for key in state
                    if isinstance(key, tuple) and key[0] == "publication_cell"),
                self.fail(consumer, pc, "request publication cell overwritten before live exit"))
        require(not any(isinstance(key, tuple) and key[0] == "publication_list_lost" for key in state),
                self.fail(consumer, pc, "request publication list flags overwritten before live exit"))
        require(all(state.get(("contrib_published", key[1])) for key in state
                    if isinstance(key, tuple) and key[0] == "contrib_expected"),
                self.fail(consumer, pc, "request publication contribution lost before side flags"))
        require(not state.get(("entry_pending",)) and not state.get(("entry_refusal",)),
                self.fail(consumer, pc, "entry refusal/pending adapter bypassed terminal cleanup"))
        if not state.get(("live", self.start[1])):
            require(not self.required(state), self.fail(consumer, pc, "capture lost owned START lifetime"))
            return
        if self.role == 11:
            actual = capture_read(state, self.start, 4, 0x38)
            intervals = state.get(("finite_values",))
            if not state.get(("success",)):
                require(actual == ("constant", 0xffffffff), self.fail(consumer, pc, "None lost USER_TYPE_NONE sentinel"))
            else:
                valid = intervals and all(high < 3 for _, high in intervals)
                invalid = intervals and all(low >= 3 for low, _ in intervals)
                require((valid and actual == self.scalar(width=32)) or (invalid and actual == ("constant", 0xffffffff)),
                        self.fail(consumer, pc, "user type full-width finite classification lost"))
                self.witnesses.add(pc)
            return
        super().check_sink(consumer, pc, state)

    def transfer(self, consumer, pc, before, state):
        text, target = consumer.text[pc], consumer.calls.get(pc, "")
        mem = _transfer_mem_write(text)
        if mem is not None and mem[0] in ("atomic", "unknown"):
            if mem[0] == "atomic":
                _kind, _width, base, sign, offset, _dst = mem
                pointer = address(before, base, sign, offset)
            else:
                base, pointer = None, None
            require(pointer and pointer[0] in ("stack", "owned")
                    or base is not None and before.get("r"+base, (None,))[0] == "result",
                    self.fail(consumer, pc, "request publication unknown/side atomic output footprint"))
        frame = before.get(("publication_frame",))
        if frame and (match := re.fullmatch(r"([rw]\d+) \|= ([rw]\d+|-?0x[0-9a-f]+)", text)):
            token = frame[0]
            flags = contribution_value(state.get(reg(match[1])))
            if flags is None:
                left, right = contribution_value(before.get(reg(match[1]))), contribution_value(value(before, match[2]))
                if left is not None and right is not None:
                    flags = ("contribution", left[1] | right[1], left[2] | right[2])
            if (before.get(("publication_words",)) == {"kind", "status", "value"}
                    and before.get(("publication_flags",)) and flags
                    and ((token not in flags[1]) if before.get("r0") == ("constant", 0)
                         else token in flags[1] or packed_domain(before, token, "object") == {0})):
                state[("publication_contribution",)] = True
                self.finish_publication(state)
        if target in ("memset", "p11_link_current_identity"):
            pointer = before.get("r1")
            length = before.get("r3") if target == "memset" else ("constant", 16)
            require(length and length[0] == "constant" and length[1] > 0
                    and (target != "memset" or before.get("r2") == ("constant", 0)),
                    self.fail(consumer, pc, "known output needs a bounded zero-fill/identity effect"))
            size = length[1]
            local = pointer and pointer[0] == "stack" and -512 <= pointer[1] and pointer[1]+size <= 0
            side = pointer[1] if pointer and pointer[0] == "side" else None
            owner = before.get(("side_owner", side))
            offsets = pointer[2] if pointer and pointer[0] == "side" else frozenset()
            offsets = offsets if isinstance(offsets, frozenset) else {offsets}
            private = (target == "memset" and side is not None and owner is not None
                       and before.get(("live", owner)) and before.get(("side_live", side))
                       and all((n, size) in ((64, 16), (96, 256)) for n in offsets))
            require(local or private, self.fail(consumer, pc,
                    "known output footprint leaves local storage/current side lifetime or reaches START/context"))
        summary = getattr(consumer, "closed_callees", {}).get(target)
        if pc in consumer.helper and text == "call 0x1" and before.get("r1") == ("map", "OBJECT_DESCRIPTORS"):
            index = stack_read(before, before.get("r2"), 4)
            side = index[1] if index and index[0] in ("object_index", "object_optional_index") else None
            owner = before.get(("side_owner", side))
            # Option::None still performs the readonly row-zero lookup; it
            # grants no row-field authority. The later side guard must refuse.
            require(index == ("constant", 0) or (side is not None and owner is not None and before.get(("live", owner))
                    and (index[0] == "object_optional_index" or before.get(("side_live", side)))),
                    self.fail(consumer, pc, "object descriptor key/current side lifetime"))
            state[("object_table_side", pc)] = side
        if summary:
            if summary["output"]:
                output = before.get(summary["output"][0])
                require(output and output[0] == "stack" and -512 <= output[1] <= -16,
                        self.fail(consumer, pc, "closed callee Result output outside local frame"))
                if summary.get("argument"):
                    index = before.get("r3")
                    side = before.get(("object_table_side", index[1])) if index and index[0] == "object_field" else None
                    owner = before.get(("side_owner", side))
                    require(before.get("r2") == ("context", 0) and before.get("r4") == ("constant", self.abi)
                            and index and index[0] == "object_field" and 8 <= index[2] <= 11
                            and before.get(("object_descriptor_live", index[1])) and before.get(("side_live", side))
                            and owner is not None and before.get(("live", owner)),
                            self.fail(consumer, pc, "closed scalar Result context/layout/index"))
                    origin = (pc, index[1], index[2], 32 if self.abi else 64)
                    state[("stack", output[1], 8)] = ("object_result", frozenset({origin}))
                    state[("stack", output[1]+8, 8)] = ("object_candidate", origin)
                    state[("object_pair_ok", (index[2]-8)//2)] = False
                else:
                    closure = before.get("r2")
                    layout = stack_read(before, closure, 8)
                    require(closure and closure[0] == "stack" and -512 <= closure[1] <= -8
                            and layout and layout[0] == "stack" and -512 <= layout[1] < 0
                            and stack_read(before, layout, 1) == ("constant", self.abi)
                            and (output[1]+16 <= closure[1] or closure[1]+8 <= output[1])
                            and (output[1]+16 <= layout[1] or layout[1]+1 <= output[1]),
                            self.fail(consumer, pc, "closed word Result readonly closure/layout/overlap"))
            else:
                private = {"owned", "side", "stack", "context", "event", "descriptor", "external_key", "result"}
                require(all(not before.get("r"+str(i)) or before["r"+str(i)][0] not in private for i in range(1, 6)),
                        self.fail(consumer, pc, "closed scalar callee received a private pointer"))
                if target == "p11_request_cell":
                    self.begin_publication(consumer, pc, before, state, summary)
                else:
                    state["r0"] = ("bits", summary["return_bits"])
        memory = LOAD.fullmatch(text) or STORE.fullmatch(text)
        if memory:
            base, sign, offset = memory.groups()[2:5] if LOAD.fullmatch(text) else memory.groups()[1:4]
            pointer = address(before, base, sign, offset)
            require(before.get("r"+base) != ("constant", 0),
                    self.fail(consumer, pc, "side memory access requires nonnull lifetime"))
            if STORE.fullmatch(text):
                require(pointer and pointer[0] in ("stack", "owned", "side")
                        or before.get("r"+base, (None,))[0] == "result",
                        self.fail(consumer, pc, "unknown entry write footprint"))
            if pointer and pointer[0] == "owned":
                require(before.get(("live", pointer[1])), self.fail(consumer, pc, "START access outside owned lifetime"))
            if pointer and pointer[0] == "side":
                owner = before.get(("side_owner", pointer[1]))
                require(owner is not None and before.get(("live", owner)) and before.get(("side_live", pointer[1])),
                        self.fail(consumer, pc, "side access requires nonnull current START lifetime"))
                size = int(memory[2] if LOAD.fullmatch(text) else memory[1])//8
                offsets = pointer[2] if isinstance(pointer[2], frozenset) else {pointer[2]}
                require(all(0 <= n and n+size <= 432 for n in offsets),
                        self.fail(consumer, pc, "side memory footprint outside the 432-byte row"))
            if pointer and pointer[0] == "object_descriptor":
                side = before.get(("object_table_side", pointer[1]))
                owner = before.get(("side_owner", side))
                require(before.get(("object_descriptor_live", pointer[1])) and owner is not None
                        and before.get(("live", owner)) and before.get(("side_live", side)),
                        self.fail(consumer, pc, "object descriptor nonnull/current START lifetime"))
                require(LOAD.fullmatch(text) and ((memory[2] == "32" and pointer[2] == 0)
                        or (memory[2] == "8" and 4 <= pointer[2] < 16)),
                        self.fail(consumer, pc, "object descriptor readonly field width"))
            if STORE.fullmatch(text):
                self.publication_store(consumer, pc, before, state, pointer, int(memory[1])//8,
                                       narrow(value(before, memory[5]), int(memory[1])))
        if target == "p11_object_side_get":
            identity, key = (consumer.section, consumer.name), before.get("r1")
            require(before.get(("live", self.start[1])) and key and key[0] == "stack"
                    and stack_read(before, key, 8) == ("pid_tgid", identity)
                    and stack_read(before, key, 4, 8) == ("low", identity)
                    and stack_read(before, key, 4, 12) == ("constant", 0)
                    and before.get("r3") == ("constant", 0),
                    self.fail(consumer, pc, "side query key/required flag/START lifetime"))
            descriptor = before.get("r2")
            require(not descriptor or descriptor[0] not in ("owned", "side", "stack", "context", "event", "descriptor", "external_key"),
                    self.fail(consumer, pc, "side query descriptor is a private pointer"))
            state[("side_owner", pc)] = self.start[1]
        if target == "p11_owner_start_remove" and before.get(("live", self.start[1])):
            state[("cleanup",)] = True
        if any(target.endswith(suffix) for suffix in ("object_record_entry_abi", "object_fill_entry",
                "object_entry_derive", "object_entry_results", "object_entry_find", "object_entry_attributes")):
            require(not before.get(("entry_pending",)), self.fail(consumer, pc, "pending entry adapter result"))
            state["r0"] = ("entry_adapter", pc)
            state[("entry_pending",)] = pc
        if target == "p11_object_fault":
            require(not before.get(("live", self.start[1])), self.fail(consumer, pc, "terminal fault bypassed START removal attempt"))
            if before.get(("cleanup",)):
                state[("poisoned",)] = True
        if text == "call 0xc" and before.get("r2") == ("map", "PAIR_CALLS"):
            self.check_sink(consumer, pc, before)
        return super().transfer(consumer, pc, before, state)

    def edges(self, consumer, pc, before, after):
        branch = BRANCH.fullmatch(consumer.text[pc])
        for successor, state in super().edges(consumer, pc, before, after):
            if branch:
                left, right = value(before, branch[1]), value(before, branch[3])
                zero_taken = zero_partition(left, branch[2], 64) if left and right == ("constant", 0) else None
                taken = successor == D.relative_target(pc, consumer.text[pc])
                if left and left[0] == "object_descriptor" and zero_taken is not None:
                    if taken != zero_taken:
                        state[("object_descriptor_live", left[1])] = True
                    else:
                        state.pop(("object_descriptor_live", left[1]), None)
                        for key, fact in list(state.items()):
                            if fact == left:
                                state[key] = ("constant", 0)
                if left and left[0] == "side" and left[2] == 0 and zero_taken is not None:
                    if taken == zero_taken:
                        state[("side_absent", left[1])] = True
                        state.pop(("side_live", left[1]), None)
                    else:
                        state.pop(("side_absent", left[1]), None)
                if left and left[0] == "object_field" and right and right[0] == "constant":
                    key = ("object_domain", left[1], left[2])
                    domain = frozenset(n for n in before.get(key, BYTE_DOMAIN)
                                       if compare(n, branch[2], right[1], 32 if branch[1].startswith("w") else 64) == taken)
                    if not domain:
                        continue
                    state[key] = domain
                if left and left[0] == "object_result" and right == ("constant", 0):
                    require(branch[2] in ("==", "!="), self.fail(consumer, pc, "object Result success predicate"))
                    success = taken == (branch[2] == "==")
                    if success:
                        possible = True
                        for origin in left[1]:
                            _, table, field, _ = origin
                            key = ("object_domain", table, field)
                            domain = before.get(key, BYTE_DOMAIN) & frozenset(range(7))
                            if not domain:
                                possible = False
                                break
                            state[key] = domain
                        if not possible:
                            continue
                        for key, fact in list(state.items()):
                            if isinstance(fact, tuple) and fact and fact[0] == "object_candidate" and fact[1] in left[1]:
                                _, table, field, width = fact[1]
                                state[key] = ("object_scalar", table, field, width)
                    for pair in (0, 1):
                        if {origin[2] for origin in left[1]} == {8+2*pair, 9+2*pair}:
                            state[("object_pair_ok", pair)] = success
                projection = packed_projection(left)
                if projection and right and right[0] == "constant":
                    token, field, mask = projection
                    domain = packed_domain(before, token, field)
                    if field == "value":
                        complete = packed_complete(before, left, token, field)
                        if complete and right[1] == 0 and branch[2] in ("==", "!=", ">", "<="):
                            domain = frozenset(n for n in domain if compare(n, branch[2], 0) == taken)
                    else:
                        domain = frozenset(n for n in domain if compare(n & mask, branch[2], right[1],
                                           32 if branch[1].startswith("w") else 64) == taken)
                    if not domain:
                        continue
                    state[("packed_domain", token, field)] = domain
                if left and left[0] == "entry_adapter" and zero_taken is not None:
                    require(branch[1].startswith("r"), self.fail(consumer, pc, "entry adapter result width"))
                    state.pop(("entry_pending",), None)
                    if (successor == D.relative_target(pc, consumer.text[pc])) == zero_taken:
                        state[("entry_refusal",)] = True
            if self.role == 11 and branch and before.get(("finite_values",)):
                left, op, right = value(before, branch[1]), branch[2], value(before, branch[3])
                scalar, constant = left, right
                if left and left[0] == "constant" and right and right[0] == "scalar" and right[1] == 11:
                    scalar, constant = right, left
                    op = {">": "<", ">=": "<=", "<": ">", "<=": ">=", "==": "==", "!=": "!="}.get(op)
                if scalar and scalar[0] == "scalar" and scalar[1] == 11 and constant and constant[0] == "constant":
                    require(op is not None and not op.startswith("s") and (self.abi or scalar[2] == 64),
                            self.fail(consumer, pc, "user type predicate narrowed full-width input"))
                    width = 32 if branch[1].startswith("w") else 64
                    boundary = constant[1] & ((1 << width)-1)
                    intervals = finite_intervals(before[("finite_values",)], op, boundary,
                        successor == D.relative_target(pc, consumer.text[pc]))
                    if not intervals:
                        continue
                    state[("finite_values",)] = intervals
            yield successor, state


def scalar_scope_flags_contract(disassembly):
    """Summarize only the actual scalar wrapper's own-stack/full-word effects.

    The real authority body remains scope_auth. This finite branch-first
    wrapper supplies its own 32-byte output, returns flags64 on Some and zero
    on None, and cannot write a caller's seed or perform a target read.
    """
    split = sections(disassembly)
    blocks = D.function_blocks(split.get(".text", ""))
    names = [name for name in blocks if name.endswith("scope_flags_word")]
    require(len(names) <= 1, "scalar scope flags wrapper inventory")
    if not names:
        return None  # Earlier objects call the already-modeled authority directly.
    name = names[0]
    insns = D.instructions(blocks[name])
    require(8 <= len(insns) <= 9 and insns[0][1] == "r1 = r10"
            and insns[1][1] == "r1 += -0x20"
            and re.fullmatch(r"call -?0x[0-9a-f]+", insns[2][1]),
            "scalar scope flags own-stack/call effects")
    authority = [candidate for candidate in blocks
                 if re.fullmatch(r"_RNv[0-9A-Za-z]+_13p11scope_ebpf10scope_auth", candidate)]
    calls = [(pc, target) for caller, _, pc, target in D.internal_call_targets(split[".text"])
             if caller == name and target is not None]
    require(len(authority) == 1 and len(calls) == 1 and calls[0][0] == insns[2][0]
            and calls[0][1] == authority[0],
            "scalar scope flags one actual scope_auth callee")
    roles = {"tag": [], "flags": [], "zero": [], "guard": [], "exit": [], "jump": []}
    for pc, text in insns[3:]:
        if text == "r1 = *(u64 *)(r10 - 0x20)": role = "tag"
        elif text == "r0 = *(u64 *)(r10 - 0x18)": role = "flags"
        elif text == "r0 = 0x0": role = "zero"
        elif re.fullmatch(r"if r1 (==|!=) 0x[01] goto .*", text): role = "guard"
        elif text == "exit": role = "exit"
        elif re.fullmatch(r"goto .*", text): role = "jump"
        else: raise RuntimeError("scalar scope flags unknown/full64/discriminant effect")
        roles[role].append(pc)
    require(all(len(roles[role]) == 1 for role in ("tag", "flags", "zero", "guard", "exit"))
            and len(roles["jump"]) <= 1, "scalar scope flags finite effect inventory")
    texts = dict(insns)
    _, graph = D.instruction_graph(blocks[name])
    entry, tag, flags, zero, guard, end = (insns[0][0], roles["tag"][0], roles["flags"][0],
                                        roles["zero"][0], roles["guard"][0], roles["exit"][0])
    for pc in roles["guard"] + roles["jump"]:
        target = D.relative_target(pc, texts[pc])
        require(target in texts and target > pc, "scalar scope flags finite forward branch")
    require(guard not in D.reachable(graph, [entry], blocked={tag}),
            "scalar scope flags initialized discriminant")
    target = D.relative_target(guard, texts[guard])
    other = next(edge for edge in graph[guard] if edge != target)
    condition = re.fullmatch(r"if r1 (==|!=) 0x([01]) goto .*", texts[guard])
    some_taken = (condition[2] == "1") == (condition[1] == "==")
    some, absent = (target, other) if some_taken else (other, target)
    require(flags in D.reachable(graph, [some]) and end in D.reachable(graph, [absent])
            and flags not in D.reachable(graph, [entry], blocked={guard})
            and flags not in D.reachable(graph, [absent])
            and end not in D.reachable(graph, [some], blocked={flags}),
            "scalar scope flags payload load before discriminant/refusal")
    require((guard not in D.reachable(graph, [entry], blocked={zero})
             or end not in D.reachable(graph, [absent], blocked={zero}))
            and zero not in D.reachable(graph, [flags])
            and end in D.reachable(graph, [flags]),
            "scalar scope flags zero-refusal/fullword return")
    return name


def memset_body_contract(blocks):
    require("memset" in blocks, "seeded START missing memset")
    memset = D.instructions(blocks["memset"])
    # Different objdump versions spell the same stored sub-register r2/w2.
    patterns = (r"if r3 == 0x0 goto .*", r"r4 = 0x0", r"r5 = r1", r"r5 \+= r4",
                r"\*\(u8 \*\)\(r5 \+ 0x0\) = (?:w2|r2)", r"r4 \+= 0x1", r"if r3 > r4 goto .*", r"exit")
    require(len(memset) == len(patterns) and all(re.fullmatch(pattern, instruction) for (_, instruction), pattern in zip(memset, patterns)),
            "seeded START memset byte-loop summary changed")
    require(D.relative_target(memset[0][0], memset[0][1]) == memset[-1][0]
            and D.relative_target(memset[-2][0], memset[-2][1]) == memset[2][0],
            "seeded START memset loop edges changed")


def seeded_start_contract(disassembly):
    """Actual ordinary-entry key/immutable-seed wiring, independent of old pins.

    The native transaction is exercised by the real C fixture and ELF/frame
    contracts, not summarized as a second owner algorithm here. This proves
    caller provenance and refusal edges; it is not kernel verifier acceptance.
    """
    scalar_scope = scalar_scope_flags_contract(disassembly)
    split = sections(disassembly)
    require(".text" in split and "uprobe" in split, "seeded START missing sections")
    blocks = D.function_blocks(split[".text"])
    memset_body_contract(blocks)
    calls = D.internal_call_targets(joined(split, "uprobe", ".text"))
    report = {}
    for name, lines in D.function_blocks(split["uprobe"]).items():
        if not name.startswith("p11_entry") or name == "p11_entry_template_second":
            continue
        # Unresolved edges stay absent, as before section-aware resolution: every
        # gate below fails closed on a missing callee instead.
        consumer = _SeedCaller("uprobe", name, lines, {pc: target for caller, _, pc, target in calls if caller == name and target is not None})
        if scalar_scope is not None:
            require(sum(target == scalar_scope for target in consumer.calls.values()) == 1,
                    name + ": seeded START one scalar scope call")
        begins = [pc for pc, target in consumer.calls.items() if target == "p11_owner_start_begin"]
        require(len(begins) == 1, name + ": seeded START constructor inventory")
        begin = begins[0]
        facts = consumer.facts()
        state = facts.get(begin, {})
        identity = (consumer.section, name)
        key, seed = state.get("r1"), state.get("r2")
        require(key and seed and key[0] == seed[0] == "stack" and key != seed,
                name + ": seeded START key/seed addresses")
        require(stack_read(state, key, 8) == ("pid_tgid", identity)
                and stack_read(state, key, 4, 8) == ("low", identity)
                and stack_read(state, key, 4, 12) == ("constant", 0), name + ": seeded START full owner key/padding")
        require(stack_read(state, seed, 8) == ("ktime_ns", identity), name + ": seeded START original timestamp")
        cookie, image = stack_read(state, seed, 8, 8), stack_read(state, seed, 8, 16)
        require(cookie and cookie[:2] == ("image_cookie", identity) and image == ("image_exec", identity, cookie[2]),
                name + ": seeded START current image words")
        require(sum(target == "p11_link_current_identity" for target in consumer.calls.values()) == 1,
                name + ": seeded START current identity inventory")
        require(state.get(("seed_marker", seed[1]+24)) is True, name + ": seeded START marker uninitialized/nonzero/unproven")
        entry = consumer.insns[0][0]
        before = D.reachable(consumer.graph, [entry], blocked={begin})
        can_reach_begin = {pc for pc in before if begin in D.reachable(consumer.graph, [pc])}
        require(sum(pc in can_reach_begin and pc in consumer.helper and text == "call 0x5" for pc, text in consumer.insns) == 1,
                name + ": seeded START must use one original timestamp")
        def guarded(expected, constant, success_taken):
            matches = []
            for pc, text in consumer.insns:
                branch = BRANCH.fullmatch(text)
                if branch and value(facts.get(pc, {}), branch[1]) == expected and value(facts.get(pc, {}), branch[3]) == ("constant", constant) and branch[2] in ("==", "!="):
                    taken = D.relative_target(pc, text)
                    success = taken if (branch[2] == "==") == success_taken else next(edge for edge in consumer.graph[pc] if edge != taken)
                    failure = next(edge for edge in consumer.graph[pc] if edge != success)
                    if begin in D.reachable(consumer.graph, [success]) and begin not in D.reachable(consumer.graph, [failure]) and begin not in D.reachable(consumer.graph, [entry], blocked={pc}):
                        matches.append(pc)
            require(len(matches) == 1, name + ": seeded START identity success/nonzero guard")
            return matches[0]
        identity_guard = guarded(("identity_result", cookie[2]), 1, True)
        cookie_guard = guarded(cookie, 0, False)
        witnesses = [pc for pc, target in consumer.calls.items() if target == "p11_instance_entry"]
        require(len(witnesses) == 1, name + ": seeded START witness inventory")
        witness = witnesses[0]
        witness_state = facts.get(witness, {})
        require(witness_state.get("r1") == key and witness_state.get("r3") == cookie and witness_state.get("r4") == image
                and begin not in D.reachable(consumer.graph, [entry], blocked={witness}),
                name + ": seeded START witness key/image provenance")
        for pc in can_reach_begin:
            target = consumer.calls.get(pc, "")
            require(not target or target in ("memset", "p11_link_current_identity", "p11_instance_entry")
                    or target.endswith(("scope_auth", "object_marker_for", "nest_entry"))
                    or (scalar_scope is not None and target == scalar_scope),
                    name + ": seeded START unknown pre-construction callee effects")
            require(pc not in consumer.helper or consumer.text[pc] in
                    ("call 0x1", "call 0x5", "call 0xc", "call 0xe", "call 0xae"),
                    name + ": seeded START private read before construction/unknown helper")
            require(not (pc in consumer.helper and consumer.text[pc] in ("call 0x70", "call 0x72"))
                    and not any(target.endswith(suffix) for suffix in ("capture_scalar", "capture_async_target", "object_fill_entry", "object_entry_attributes")),
                    name + ": seeded START private read before construction")
        captures = {pc for pc, text in consumer.insns
                    if (pc in consumer.helper and text in ("call 0x70", "call 0x72"))
                    or any(consumer.calls.get(pc, "").endswith(suffix) for suffix in
                           ("capture_scalar", "capture_async_target", "object_fill_entry", "object_entry_attributes", "p11_decode_params", "p11_walk_template", "p11_walk_template_types"))}
        require(captures, name + ": seeded START no capture boundary witness")
        null_guards = []
        for pc, text in consumer.insns:
            branch = BRANCH.fullmatch(text)
            if not branch or branch[2] not in ("==", "!=") or value(facts.get(pc, {}), branch[1]) != ("owned", begin, 0) or value(facts.get(pc, {}), branch[3]) != ("constant", 0):
                continue
            taken = D.relative_target(pc, text)
            failure = taken if branch[2] == "==" else next(edge for edge in consumer.graph[pc] if edge != taken)
            if not captures & D.reachable(consumer.graph, [failure]) and not captures & D.reachable(consumer.graph, [entry], blocked={pc}):
                null_guards.append(pc)
        require(len(null_guards) == 1, name + ": seeded START null refusal before private reads")
        aggregate_calls = [pc for pc, target in consumer.calls.items() if target == "p11_owner_start_aggregate"]
        require(len(aggregate_calls) == 1, name + ": aggregate START constructor inventory")
        aggregate = aggregate_calls[0]
        aggregate_state = facts.get(aggregate, {})
        require(aggregate_state.get("r1") == key
                and stack_read(aggregate_state, key, 8) == ("pid_tgid", identity)
                and stack_read(aggregate_state, key, 4, 8) == ("low", identity)
                and stack_read(aggregate_state, key, 4, 12) == ("constant", 0),
                name + ": aggregate START full owner key/padding")
        require(aggregate_state.get("r2") == ("ktime_ns", identity),
                name + ": aggregate START original scalar timestamp")
        report[name] = {"constructor": begin, "key": key[1], "seed": seed[1],
                        "identity_guard": identity_guard, "cookie_guard": cookie_guard, "witness": witness,
                        "null_guard": null_guards[0], "aggregate": aggregate}
    require("p11_entry" in report, "seeded START missing ordinary entry")
    return report


def final_sink_contract(consumer, variant, selectors, internal_blocks, internal_calls):
    name = consumer.name
    if name == "p11_return":
        return retained_contract(consumer, variant, selectors, internal_blocks, internal_calls)
    consumer = _OwnedCaller(consumer.section, name, consumer.lines, consumer.calls)
    consumer.closed_callees = closed_entry_callees_contract(internal_blocks, internal_calls)
    mode = {"p11_entry_template": 1, "p11_entry_template_pair": 3,
            "p11_entry_template_types": 2, "p11_entry_template_second": "second"}.get(name, 0)
    expected_roles = (14, 15) if mode == "second" else (6, 7, 10, 11, 9, 8) + ((16, "join", "get") if mode == 0 else (12, 13))
    scalar_calls = sorted(pc for pc, target in consumer.calls.items() if target.endswith("capture_scalar"))
    require(len(scalar_calls) == len(expected_roles), name + ": final-sink scalar-read inventory")
    calls = dict(zip(scalar_calls, expected_roles))
    constructors = [pc for pc, target in consumer.calls.items() if target == ("p11_owner_start_get" if mode == "second" else "p11_owner_start_begin")]
    require(len(constructors) == 1, name + ": final-sink owned START constructor inventory")
    start = ("owned", constructors[0], 0)
    if mode == 3:
        facts = consumer.facts()
        tails = [pc for pc, text in consumer.insns if pc in consumer.helper
                 and text == "call 0xc" and facts.get(pc, {}).get("r2") == ("map", "PAIR_CALLS")]
        require(len(tails) == 1, name + ": final-sink pair tail inventory")
        failure = D.reachable(consumer.graph, consumer.graph[tails[0]])
        counters = [pc for pc in failure if pc in consumer.helper and consumer.text[pc] == "call 0x1"
                    and facts.get(pc, {}).get("r1") == ("map", "EVIDENCE")
                    and stack_read(facts[pc], facts[pc].get("r2"), 4) == ("constant", 6)]
        require(len(counters) == 1 and D.counter_writeback_contract(consumer.lines, counters[0]),
                name + ": pair tail failure requires atomic evidence 6")
        exits = {pc for pc, text in consumer.insns if text == "exit"}
        require(not exits & D.reachable(consumer.graph, consumer.graph[tails[0]], blocked=set(counters)),
                name + ": pair tail failure bypasses evidence")
        require(not any(pc in failure and (target.startswith("p11_owner_start_")
                    or target.endswith(("capture_scalar", "capture_async_target"))
                    or target in ("p11_decode_params", "p11_walk_template", "p11_walk_template_types"))
                    for pc, target in consumer.calls.items()),
                name + ": pair tail failure must retain START and existing captures")
    if mode == 0:
        lifecycle = [pc for pc, text in consumer.insns if re.fullmatch(r"if r\d+ == 0xc goto .*", text)]
        require(len(lifecycle) == 1, name + ": final-sink async lifecycle continuation inventory")
        capture = next(pc for pc, role in calls.items() if role == 16)
        exits = {pc for pc, text in consumer.insns if text == "exit"}
        require(not exits & D.reachable(consumer.graph, [capture], blocked={lifecycle[0]}),
                name + ": final-sink async scalar failure bypasses lifecycle continuation")
    roles = ["template"] if mode == "second" else [6, 7, 10, 11, 8, 9]
    roles += [16, "join", "get"] if mode == 0 else ([] if mode == "second" else ["template"])
    for selector in selectors:
        abi = int(selector == 0x23)
        for present in (False, True):
            for role in roles:
                proof = _OwnedSinkProof(role, abi, present, start, calls=calls, mode=mode)
                proof.decoder_required = variant == "unsafe" and role == 8
                consumer.facts(proof=proof)
    return {"roles": roles, "mode": mode, "scenarios": len(selectors)*2}


class _ReturnCaller(_SeedCaller):
    """An outlined frame with explicit external key and START parameters."""
    identity = ("uretprobe", "p11_return")
    tail_boundary = ("event", 0x170)

    def transfer(self, pc, incoming):
        state = super().transfer(pc, incoming)
        text, target = self.text[pc], self.calls.get(pc, "")
        if pc in self.helper and text == "call 0xae" and incoming.get("r1") == ("context", 0):
            state["r0"] = ("cookie", self.identity)
        elif pc in self.helper and text == "call 0xe":
            state["r0"] = ("pid_tgid", self.identity)
        if match := LOAD.fullmatch(text):
            pointer = address(incoming, match[3], match[4], match[5])
            fact = None
            if pointer and pointer[0] == "external_key":
                fact = {0: ("pid_tgid", self.identity), 8: ("key_tail", self.identity)}.get(pointer[2]) if match[2] == "64" else None
            elif pointer and pointer[0] == "owned":
                fact = ("retained", pointer[2], int(match[2]))
            if fact:
                state[reg(match[1])] = fact
        mem = _transfer_mem_write(text)
        if mem is not None and mem[0] == "store":
            _kind, width, base, sign, offset, src = mem
            pointer = address(incoming, base, sign, offset)
            if pointer and pointer[0] == "stack" and width == "64" and value(incoming, src) == ("key_tail", self.identity):
                state[("stack", pointer[1], 4)] = ("low", self.identity)
                state[("stack", pointer[1]+4, 4)] = ("constant", 0)
        if mem is not None and mem[0] == "store":
            _kind, width, base, sign, offset, src = mem
            pointer = address(incoming, base, sign, offset)
            if pointer and pointer[0] == "event":
                size = int(width)//8
                if pointer[1] < 0x74 and 0x70 < pointer[1]+size:
                    state.pop(("event_user_type",), None)
                if pointer[1] == 0x70 and width == "32":
                    fact = narrow(value(incoming, src), 32)
                    if fact is not None:
                        state[("event_user_type",)] = fact
            elif pointer is None:
                state.pop(("event_user_type",), None)
        if mem is not None and mem[0] == "atomic":
            _kind, width, base, sign, offset, _dst = mem
            pointer = address(incoming, base, sign, offset)
            if pointer is None or pointer[0] == "event" and pointer[1] < 0x74 and 0x70 < pointer[1]+int(width)//8:
                state.pop(("event_user_type",), None)
        # Unknown shapes never reach this layer: the base
        # transfer raises first, refusing the program.
        # User-type invalidation comes from the base transfer's
        # central event verdict; only result facts stay here.
        if target == "p11_owner_start_get":
            state["r0"] = ("owned", pc, 0)
        elif target.endswith("scope_flags_word"):
            state["r0"] = ("scope_flags", self.identity)
        if match := re.fullmatch(r"(r\d+) \+= (-?0x[0-9a-f]+)", text):
            fact = incoming.get(match[1])
            if fact and fact[0] in ("owned", "side", "external_key"):
                state[match[1]] = (fact[0], fact[1], fact[2]+int(match[2],16))
        # The tail output boundary stays a hard proof obligation;
        # slot preservation for boundary-met tail fills comes from
        # the central model.
        if any(target.endswith(suffix) for suffix in ("object_tail_fill", "object_emit_find", "object_emit_get_attributes")):
            if self.tail_boundary is not None:
                require(incoming.get("r1") == self.tail_boundary, self.label(pc)+": return tail output boundary")
        return state


class _JournalReturnCaller(_ReturnCaller):
    """An outlined journal return frame: return dataflow without the
    Detailed tail-output pin. The journal END record lays out its tail
    differently, so the ("event", 0x170) boundary does not apply; the
    descriptor-source proof needs key/switch flow, not the tail
    boundary, and uses this subclass only for the journal object."""
    identity = ("uretprobe", "p11_return_journal")
    tail_boundary = None


class _ReturnRootProof(SinkProof):
    def __init__(self, abi, owner, targets):
        super().__init__("return", abi, True, ("owned", owner, 0), kind="return")
        self.retained_sites, self.targets = {}, targets

    def partition(self, state):
        return super().partition(state) + (state.get(("live", self.start[1])), state.get(("object_mode",)))

    def transfer(self, consumer, pc, before, state):
        text, target = consumer.text[pc], consumer.calls.get(pc, "")
        if match := LOAD.fullmatch(text):
            pointer = address(before, match[3], match[4], match[5])
            if pointer and pointer[0] == "owned":
                require(before.get(("live", pointer[1])),
                        consumer.label(pc) + ": return START read after retirement")
        if text.startswith("call "):
            allowed = target in ("p11_owner_start_get", "p11_owner_start_remove", "p11_object_fault") or target.endswith("scope_flags_word") or pc in self.targets
            require(allowed if pc not in consumer.helper else text in ("call 0x1", "call 0xc", "call 0xe", "call 0xae"),
                    consumer.label(pc)+": return unknown root callee/helper")
        if target.startswith("p11_owner_start_"):
            key = before.get("r1")
            require(key and key[0] == "stack" and stack_read(before, key, 8) == ("pid_tgid", consumer.identity)
                    and stack_read(before, key, 4, 8) == ("low", consumer.identity)
                    and stack_read(before, key, 4, 12) == ("constant", 0),
                    consumer.label(pc)+": return START lookup/cleanup key provenance")
        if pc in self.targets:
            role = self.targets[pc]
            require(before.get("r1") == ("context", 0) and before.get("r3") == self.start
                    and before.get(("live", self.start[1])) and before.get("r4") == ("scope_flags", consumer.identity)
                    and before.get("r5") == ("constant", self.abi),
                    consumer.label(pc)+": return context/START/flags/layout boundary")
            key = before.get("r2")
            require(key and key[0] == "stack" and stack_read(before, key, 8) == ("pid_tgid", consumer.identity)
                    and stack_read(before, key, 4, 8) == ("low", consumer.identity)
                    and stack_read(before, key, 4, 12) == ("constant", 0),
                    consumer.label(pc)+": return full caller key boundary")
            require(before.get(("object_mode",)) == (role == "object"),
                    consumer.label(pc)+": return marker routing boundary")
            self.boundaries.add(pc)
            # Each checked outlined return retires this same required START
            # on every terminal path. The caller may retain snapshots, but
            # returning from the callee cannot revive any saved row alias.
            self.retire_owner(state, self.start[1])
        return super().transfer(consumer, pc, before, state)

    def edges(self, consumer, pc, before, after):
        branch = BRANCH.fullmatch(consumer.text[pc])
        for successor, state in super().edges(consumer, pc, before, after):
            if branch and value(before, branch[1]) == ("retained", 0x108, 64) and value(before, branch[3]) == ("constant", 0):
                zero_taken = zero_partition(value(before, branch[1]), branch[2], 64)
                require(zero_taken is not None and branch[1].startswith("r"), consumer.label(pc)+": return marker full-word guard")
                state[("object_mode",)] = (successor == D.relative_target(pc, consumer.text[pc])) != zero_taken
            yield successor, state

    def finish(self, consumer):
        require(self.boundaries == set(self.targets), consumer.name+": return outlined boundary inventory")


class _ReturnProof(SinkProof):
    def __init__(self, abi, present, owner, role, sites):
        super().__init__("return", abi, present, ("owned", owner, 0), kind="return")
        self.return_role, self.retained_sites = role, sites
        self.submits = set()
        self.base_outputs = set()
        self.emission_roles = ("object_fill_return", "object_tail_fill", "object_emit_find", "object_emit_get_attributes")

    def partition(self, state):
        return super().partition(state) + tuple(state.get((key,)) for key in ("retired", "settled", "fault", "emitted", "reservation"))

    def transfer(self, consumer, pc, before, state):
        text, target = consumer.text[pc], consumer.calls.get(pc, "")
        error = lambda message: consumer.label(pc)+": return "+message
        if target in ("memset", "p11_link_current_identity"):
            pointer = before.get("r1")
            length = before.get("r3") if target == "memset" else ("constant", 16)
            require(length and length[0] == "constant" and length[1] > 0
                    and (target != "memset" or before.get("r2") == ("constant", 0)),
                    error("known output callee needs its bounded zero-fill/identity effect"))
            size = length[1]
            require(pointer and ((pointer[0] == "stack" and -512 <= pointer[1] and pointer[1]+size <= 0)
                    or (pointer[0] == "event" and 0 <= pointer[1]
                        and pointer[1]+size <= (608 if self.return_role == "object" else 368))),
                    error("known output footprint reaches immutable START/key/context or leaves owned storage"))
        if text.startswith("call "):
            allowed = target in ("memset", "p11_link_current_identity", "p11_owner_start_remove", "p11_object_fault",
                                 "p11_object_side_get", "p11_instance_return", "p11_root_current_tag") or any(target.endswith(role) for role in self.emission_roles)
            require(allowed if pc not in consumer.helper else text in ("call 0x1", "call 0x2", "call 0x5", "call 0xe",
                    "call 0x50", "call 0x70", "call 0x83", "call 0x84", "call 0x85", "call 0xae")
                    or self.return_role == "object" and text == "call 0x82", error("unknown callee/helper footprint"))
        if match := STORE.fullmatch(text):
            pointer = address(before, match[2], match[3], match[4])
            require(pointer and pointer[0] in ("stack", "event")
                    or _before_result_clean(consumer, before, "r"+match[2]), error("unknown or immutable START/key/context write"))
        mem = _transfer_mem_write(text)
        if mem is not None and mem[0] in ("atomic", "unknown"):
            if mem[0] == "atomic":
                _kind, _width, base, sign, offset, _dst = mem
                pointer = address(before, base, sign, offset)
                require(pointer and pointer[0] in ("stack", "event")
                        or _before_result_clean(consumer, before, "r"+base), error("immutable or unknown atomic footprint"))
            else:
                require(False, error("immutable or unknown atomic footprint"))
        if match := LOAD.fullmatch(text):
            pointer = address(before, match[3], match[4], match[5])
            if pointer and pointer[0] in ("owned", "side"):
                require(before.get(("live", self.start[1])), error("START read after retirement"))
        if target in ("p11_owner_start_remove", "p11_object_side_get", "p11_instance_return"):
            key = before.get("r1")
            require(key and key[0] == "stack" and stack_read(before, key, 8) == ("pid_tgid", consumer.identity)
                    and stack_read(before, key, 4, 8) == ("low", consumer.identity)
                    and stack_read(before, key, 4, 12) == ("constant", 0), error("full callee key provenance"))
        if target == "p11_owner_start_remove":
            require(before.get("r2") == ("constant", 1) and not before.get(("retired",)), error("required single retirement attempt"))
            state[("retired",)] = True
            state["r0"] = ("retire_result", pc)
        if target == "p11_object_side_get":
            require(before.get("r2") == ("high", consumer.identity)
                    and before.get("r3") in (("constant", 0), ("constant", 1)),
                    error("side query descriptor/required boundary"))
            state["r0"] = ("side", pc, 0)
        if target == "p11_object_fault":
            require(before.get(("retired",)), error("fault before retirement attempt"))
            state[("fault",)] = True
        if target == "p11_object_side_get" or any(target.endswith(suffix) for suffix in
                ("object_fill_return", "object_tail_fill", "object_emit_find", "object_emit_get_attributes")):
            require(self.return_role == "object" and before.get(("live", self.start[1])), error("side access after retirement"))
        for role in self.emission_roles:
            if target.endswith(role):
                side = before.get("r1" if role == "object_fill_return" else "r2")
                require(side == ("constant", 0) or side and side[0] == "side" and side[2] == 0,
                        error("side writer/read boundary needs the keyed query's original row"))
                state["r0"] = ("constant", 0) if side == ("constant", 0) else ("emission_result", role)
        if target == "p11_instance_return":
            require(before.get("r2") == ("event", 0x148), error("continuity output boundary"))
            require(before.get(("live", self.start[1])) if self.return_role == "object" else before.get(("settled",)),
                    error("continuity lifetime boundary"))
        if pc in self.retained_sites:
            require(before.get(("live", self.start[1])) if self.return_role == "object" else before.get(("settled",)),
                    error("retained read lifetime boundary"))
            output, size = before.get("r1"), before.get("r2")
            require(output and output[0] == "stack" and size and size[0] == "constant"
                    and -512 <= output[1] and output[1]+size[1] <= 0, error("retained read output outside local frame"))
        if text == "call 0x83" and pc in consumer.helper:
            require(before.get("r1") == ("map", "EVENTS")
                    and before.get("r2") == ("constant", 608 if self.return_role == "object" else 368), error("record reserve size"))
            require(before.get(("reservation",)) is None, error("reservation acquired twice"))
            state[("reservation",)] = "unchecked"
        if text == "call 0x82" and pc in consumer.helper:
            # A refused object join may preserve only its initialized ordinary
            # base. Output does not consume the original 608-byte reservation.
            require(self.return_role == "object"
                    and before.get("r1") == ("map", "EVENTS")
                    and before.get("r2") == ("event", 0)
                    and before.get("r3") == ("constant", 368)
                    and before.get("r4") == ("constant", 0)
                    and before.get(("reservation",)) == "live"
                    and before.get(("retired",)) and before.get(("settled",)) and before.get(("fault",)),
                    error("base output needs the bounded original base and checked retirement/fault"))
            require(before.get(("event_slot",)) == ("low", consumer.identity), error("Event.slot corrupted before submit (ordinary base output)"))
            require(before.get(("event_user_type",)) == ("retained", 0x38, 32), error("base output user_type was not copied unchanged"))
            self.base_outputs.add(pc)
        if text in ("call 0x84", "call 0x85") and pc in consumer.helper:
            require(before.get("r1") == ("event", 0) and before.get("r2") == ("constant", 0)
                    and before.get(("reservation",)) == "live", error("reservation disposal needs its original live record and zero flags"))
            state[("reservation",)] = "disposed"
        if text == "call 0x84" and pc in consumer.helper:
            require(before.get("r1") == ("event", 0) and before.get(("settled",)), error("submit before successful retirement"))
            require(before.get(("event_slot",)) == ("low", consumer.identity), error("Event.slot corrupted before submit"))
            require(before.get(("event_user_type",)) == ("retained", 0x38, 32), error("user_type was not copied unchanged"))
            if self.return_role == "object":
                require(before.get(("emitted",)) == frozenset(self.emission_roles), error("submit bypassed successful emission"))
            self.submits.add(pc)
        if text == "exit":
            require(before.get(("retired",)) and (before.get(("settled",)) or before.get(("fault",))),
                    error("exit bypassed checked retirement/fault"))
            require(before.get(("reservation",)) in (None, "disposed"), error("reservation left without disposal"))
        return super().transfer(consumer, pc, before, state)

    def edges(self, consumer, pc, before, after):
        branch = BRANCH.fullmatch(consumer.text[pc])
        for successor, state in super().edges(consumer, pc, before, after):
            if branch and value(before, branch[1]) == ("event", 0):
                require(branch[1].startswith("r") and branch[2] in ("==", "!=")
                        and value(before, branch[3]) == ("constant", 0)
                        and before.get(("reservation",)) == "unchecked",
                        consumer.label(pc) + ": return reservation needs its original full-width null test")
                absent = (successor == D.relative_target(pc, consumer.text[pc])) == (branch[2] == "==")
                state[("reservation",)] = None if absent else "live"
                if absent:
                    for key, fact in list(state.items()):
                        if fact == ("event", 0):
                            state[key] = ("constant", 0)
            if branch and (side := value(before, branch[1])) and side[0] == "side":
                require(branch[1].startswith("r") and branch[2] in ("==", "!=")
                        and value(before, branch[3]) == ("constant", 0),
                        consumer.label(pc) + ": return side pointer needs a full-width null test")
                if (successor == D.relative_target(pc, consumer.text[pc])) == (branch[2] == "=="):
                    for key, fact in list(state.items()):
                        if fact == side:
                            state[key] = ("constant", 0)
            if branch and (fact := value(before, branch[1])) and fact[0] == "emission_result":
                zero_taken = zero_partition(fact, branch[2], 64) if value(before, branch[3]) == ("constant", 0) else None
                require(zero_taken is not None, consumer.label(pc)+": return emission result guard")
                if (successor == D.relative_target(pc, consumer.text[pc])) != zero_taken:
                    state[("emitted",)] = before.get(("emitted",), frozenset()) | {fact[1]}
            if branch and (fact := value(before, branch[1])) and fact[0] == "retire_result":
                require(branch[1].startswith("r") and value(before, branch[3]) == ("constant", 0) and branch[2] in ("==", "!="),
                        consumer.label(pc)+": return retirement result guard")
                success = (successor == D.relative_target(pc, consumer.text[pc])) == (branch[2] == "==")
                state[("settled",)] = success
            yield successor, state

    def finish(self, consumer):
        require(self.submits, consumer.name+": return no positive submit witness")
        if self.return_role == "object":
            require(self.base_outputs, consumer.name+": return no checked refused-base output witness")
        if self.present:
            require(self.boundaries == {pc for pc, (_, _, abi) in self.retained_sites.items() if abi == self.abi},
                    consumer.name+": retained read inventory/layout differs")


def retained_contract(consumer, variant, selectors, internal_blocks, internal_calls):
    root = _ReturnCaller(consumer.section, consumer.name, consumer.lines, consumer.calls)
    gets = [pc for pc, target in root.calls.items() if target == "p11_owner_start_get"]
    require(len(gets) == 1, "return START lookup inventory")
    targets = {}
    bodies = {}
    for role in ("ordinary", "object"):
        names = [name for name in internal_blocks if name.endswith(role+"_return")]
        require(len(names) == 1, "return outlined callee inventory: "+role)
        name = names[0]
        sites = [pc for pc, target in root.calls.items() if target == name]
        require(len(sites) == 1, "return outlined caller inventory: "+role)
        targets[sites[0]] = role
        bodies[role] = _ReturnCaller(".text", name, internal_blocks[name], internal_calls.get(name, {}))
    for selector in selectors:
        root.facts(proof=_ReturnRootProof(int(selector == 0x23), gets[0], targets))
    # Literal role inventories: OpenSession, mechanism and ASYNC_GET_ID each
    # have one actual 4-byte and one 8-byte read. Provenance is checked below.
    inventory = {
        "ordinary": ((0x30,1,1), (0x20,None,1), (0x30,1,0), (0x30,12,1), (0x20,None,0), (0x30,12,0)),
        "object": ((0x30,12,1), (0x20,None,1), (0x30,1,1), (0x20,None,0), (0x30,1,0), (0x30,12,0)),
    }
    report = {}
    for role, body in bodies.items():
        helpers = [pc for pc, text in body.insns if text == "call 0x70" and pc in body.helper]
        require(len(helpers) == 6, body.name+": retained read helper inventory")
        sites = dict(zip(helpers, inventory[role]))
        retires = [pc for pc, target in body.calls.items() if target == "p11_owner_start_remove"]
        # LLVM clones the unconditional final cleanup for emission outcomes;
        # _ReturnProof still requires exactly one checked attempt per path.
        require(len(retires) == (1 if role == "ordinary" else 8), body.name+": return retirement inventory")
        for selector in selectors:
            abi = int(selector == 0x23)
            for present in (False, True):
                initial = {"r1": ("context", 0), "r2": ("external_key", root.identity, 0),
                           "r3": ("owned", gets[0], 0), "r4": ("scope_flags", root.identity),
                           "r5": ("constant", abi), "r10": ("stack", 0), ("live", gets[0]): True}
                body.facts(initial, proof=_ReturnProof(abi, present, gets[0], role, sites))
        result = consumer_contract(body, variant, internal_blocks, initial, outlined=True)
        result.update({"function": body.name, "retained_reads": sorted(sites), "retirements": retires})
        report[role] = result
    return {"retained_offsets": [0x20, 0x30], "scenarios": len(selectors)*2, "outlined": report}


def descriptor_contract(consumer, facts, lookup):
    """Check every materialized field at the null/non-null merge boundary."""
    pcs = [pc for pc, _ in consumer.insns]
    state = consumer.step(lookup, facts[lookup])
    index = pcs.index(lookup) + 1
    while index < len(pcs) and not consumer.text[pcs[index]].startswith(("if ", "goto ", "call ", "exit")):
        state = consumer.step(pcs[index], state)
        index += 1
    branch = pcs[index]
    match = re.fullmatch(r"if (r\d+) == 0x0 goto \+0x[0-9a-f]+", consumer.text[branch])
    require(match and state.get(match[1]) == ("descriptor", lookup), consumer.label(branch) + ": descriptor null guard")
    join = D.relative_target(branch, consumer.text[branch])
    nonnull = state.copy()
    loads = set()
    for pc in pcs[index + 1:pcs.index(join)]:
        text = consumer.text[pc]
        require(not text.startswith(("if ", "goto ", "call ", "exit")), consumer.label(pc) + ": descriptor merge is not finite")
        match = LOAD.fullmatch(text)
        if match:
            pointer = address(nonnull, match[3], match[4], match[5])
            require(pointer and pointer[:2] == ("descriptor", lookup) and match[2] == "8", consumer.label(pc) + ": descriptor field provenance")
            loads.add(pointer[2])
        previous = nonnull
        nonnull = consumer.step(pc, nonnull)
        if bit := re.fullmatch(r"([rw]\d+) &= 0x1", text):
            if previous.get(reg(bit[1])) == ("field", 5):
                nonnull[reg(bit[1])] = ("field_bit", 5, 1)
    lookups = [pc for pc, text in consumer.insns if pc in consumer.helper and text == "call 0x1"
               and facts.get(pc, {}).get("r1") == ("map", "DESCRIPTORS")]
    if consumer.section == ".text" and consumer.name.endswith(("ordinary_return", "object_return")):
        groups = [{3}]
    elif consumer.name == "p11_entry_template_second":
        groups = [{14, 15}]
    else:
        require(consumer.name.startswith("p11_entry"), consumer.name+": unexpected descriptor consumer")
        groups = [BASE_FIELDS | ({12, 13} if "template" in consumer.name else {16, 17}), {5}]
    require(len(lookups) == len(groups) and lookup in lookups, consumer.name+": descriptor lookup inventory")
    expected = groups[lookups.index(lookup)]
    require(loads == expected, consumer.label(lookup) + f": descriptor fields {loads}, expected {expected}")
    carried = set()
    for key, fact in nonnull.items():
        if not isinstance(fact, tuple) or fact[0] not in ("field", "field_bit"):
            continue
        # Ignore a register temporary killed before its first subsequent use.
        if isinstance(key, str):
            live = False
            for following in pcs[pcs.index(join):]:
                text = consumer.text[following]
                rhs = re.sub(r"^[rw]\d+ = ", "", text)
                if re.search(rf"\b{key}\b", rhs):
                    live = True
                    break
                if text.startswith("call ") and int(key[1:]) < 6:
                    live = int(key[1:]) > 0 and text not in ("call 0x5", "call 0xe")
                    break
                if re.match(rf"{key} =", text):
                    break
                if text.startswith(("if ", "goto ", "exit")):
                    live = True
                    break
            if not live:
                continue
        carried.add(fact[1])
        fallback = 0 if fact[1] < 6 else 255
        require(state.get(key) == ("constant", fallback), consumer.label(join) + f": COUNT_ONLY field {fact[1]} at {key}")
    require(carried == expected, consumer.label(join) + ": descriptor fields lost at merge")
    return sorted(expected)


def abi_contract(consumer, facts, variant):
    selectors = [pc for pc, text in consumer.insns if (m := LOAD.fullmatch(text))
                 and address(facts.get(pc, {}), m[3], m[4], m[5]) == ("context", 0x88)]
    require(len(selectors) == 1, consumer.name + ": selector load inventory")
    start = selectors[0]
    # The scenario proof below is valid only if genuine entry cannot bypass
    # this selector load on the way to any observation or admission site.
    bypass = D.reachable(consumer.graph, [consumer.insns[0][0]], blocked={start})
    observations = set()
    for pc, text in consumer.insns:
        state = facts.get(pc, {})
        target = consumer.calls.get(pc)
        if ((pc in consumer.helper and state.get("r1", (None, None))[0] == "map"
             and state["r1"][1] in ("STATS", "RV_COUNTS", "DESCRIPTORS", "EVENTS"))
                or target in ("p11_owner_start_get", "p11_owner_start_begin")
                or (target == "p11_owner_start_remove" and state.get("r2") == ("constant", 1))):
            observations.add(pc)
        match = LOAD.fullmatch(text)
        if match:
            pointer = address(state, match[3], match[4], match[5])
            if pointer and pointer[0] == "context" and pc != start:
                observations.add(pc)
    require(observations and not (observations & bypass), consumer.name + ": entry path bypasses ABI selector before observation/admission")
    accepted = {0x23, 0x33}
    if variant == "unsafe" and consumer.name == "p11_entry":
        accepted = {0x33}
    if consumer.name == "p11_entry_ia32":
        accepted = {0x23}
    for selector in (0, 0x23, 0x33, 0x100000023, 0x100000033):
        state = consumer.step(start, facts[start])
        state[reg(LOAD.fullmatch(consumer.text[start])[1])] = ("selector_case", selector)
        pending = [(consumer.graph[start][0], state, False, False, frozenset())]
        visited = set()
        admitted = False
        while pending:
            pc, state, cleaned, refused, ancestors = pending.pop()
            require(pc not in ancestors, consumer.label(pc) + ": cyclic ABI prefix")
            signature = (pc, repr(sorted(state.items(), key=lambda p: repr(p[0]))), cleaned, refused)
            if signature in visited:
                continue
            visited.add(signature)
            text, target = consumer.text[pc], consumer.calls.get(pc)
            map_name = state.get("r1")
            admission = (text == "call 0x1" and map_name == ("map", "STATS")) or target in ("p11_owner_start_get", "p11_owner_start_begin")
            if admission:
                require(selector in accepted and not refused, consumer.label(pc) + ": ABI refusal reaches admission")
                admitted = True
                continue
            if target == "p11_owner_start_remove":
                require(state.get("r2") == ("constant", 0), consumer.label(pc) + ": refusal cleanup must be optional")
                cleaned = True
            elif text == "call 0x1" and map_name == ("map", "EVIDENCE"):
                require(cleaned and stack_read(state, state.get("r2"), 4) == ("constant", 8), consumer.label(pc) + ": ABI refusal evidence key/order")
                require(D.counter_writeback_contract(consumer.lines, pc), consumer.label(pc) + ": ABI refusal counter update")
                refused = True
            elif target == "p11_object_fault":
                require(cleaned, consumer.label(pc)+": ABI fault before cleanup")
            elif text == "call 0x1" and map_name == ("map", "STOP_GATE"):
                # The stop-gate release epilogue: admitted paths stop at
                # admission above and never reach it, so only refusal paths
                # arrive here, and only after cleanup plus refusal evidence.
                require(cleaned and refused, consumer.label(pc) + ": gate release without ABI cleanup/refusal")
            elif text == "call 0x1" and map_name == ("map", "SLOT_OBJECT"):
                # v081 slot-object identity: the key is the probe-site
                # slot (no context-struct read precedes it on any path
                # here, else the argument rule below refuses), and both
                # key and value are arch-independent; the step below
                # still models the lookup effects.
                pass
            elif text.startswith("call "):
                require(False, consumer.label(pc) + ": unexpected helper before ABI admission")
            if m := LOAD.fullmatch(text):
                pointer = address(state, m[3], m[4], m[5])
                require(not pointer or pointer[0] != "context", consumer.label(pc) + ": argument read before ABI admission")
            if text == "exit":
                require(selector not in accepted and cleaned and refused, consumer.label(pc) + ": ABI exit lacks cleanup/refusal")
                continue
            after = consumer.step(pc, state)
            edges = consumer.graph[pc]
            branch = BRANCH.fullmatch(text)
            if branch:
                left, right = value(state, branch[1]), value(state, branch[3])
                taken = None
                if left and left[0] == "selector_case" and right and right[0] == "constant":
                    require(branch[1].startswith("r") and branch[2] in ("==", "!=") and right[1] in (0x23, 0x33),
                            consumer.label(pc)+": unsupported selector comparison")
                    taken = compare(selector, branch[2], right[1])
                elif left and right and left[0] == right[0] == "constant":
                    taken = compare(left[1], branch[2], right[1], 32 if branch[1].startswith("w") else 64)
                if taken is not None:
                    target = D.relative_target(pc, text)
                    edges = [target] if taken else [edge for edge in edges if edge != target]
            for successor in edges:
                pending.append((successor, after.copy(), cleaned, refused, ancestors | {pc}))
        require(admitted == (selector in accepted), consumer.name + ": selector acceptance differs")
    return sorted(accepted)


def incoming_parameter_unused(lines, parameter):
    """Prove the compiled callee kills an incoming parameter before any use.

    Default START get has no required argument after optimization. This narrow
    check examines every entry path up to the first definition, never the
    native owner's transaction semantics.
    """
    insns, graph = D.instruction_graph(lines)
    texts = dict(insns)
    pending, seen = [insns[0][0]], set()
    while pending:
        pc = pending.pop()
        if pc in seen:
            continue
        seen.add(pc)
        text = texts[pc]
        rhs = re.sub(r"^[rw]\d+ = ", "", text)
        if re.search(rf"\b[rw]{parameter}\b", rhs) or text.startswith("call "):
            return False
        if re.match(rf"[rw]{parameter} =", text) or text == "exit":
            continue
        pending.extend(graph[pc])
    return True


def operation_contract(consumer, facts, variant, internal_blocks):
    """Require distinct, reachable operations and their complete caller keys."""
    identity = getattr(consumer, "identity", (consumer.section, consumer.name))
    reachable = D.reachable(consumer.graph, [consumer.insns[0][0]])
    owner, maps, keys, values, records = Counter(), Counter(), set(), set(), []
    for pc, text in consumer.insns:
        state, target = facts.get(pc, {}), consumer.calls.get(pc, "")
        if target.startswith("p11_owner_start_"):
            require(pc in reachable, consumer.label(pc)+": unreachable START operation")
            key = state.get("r1")
            require(key and key[0] == "stack", consumer.label(pc)+": START key address")
            require(stack_read(state, key, 8) == ("pid_tgid", identity), consumer.label(pc)+": START pid_tgid provenance")
            require(stack_read(state, key, 4, 8) == ("low", identity), consumer.label(pc)+": START slot provenance")
            require(stack_read(state, key, 4, 12) == ("constant", 0), consumer.label(pc)+": START zero padding")
            keys.add(key)
            operation, argument = target.removeprefix("p11_owner_start_"), state.get("r2")
            if operation == "begin":
                require(argument and argument[0] == "stack" and argument != key
                        and stack_read(state, argument, 8) == ("ktime_ns", identity), consumer.label(pc)+": START immutable seed address/timestamp")
                values.add(argument)
                role = "begin"
            elif operation == "aggregate":
                require(argument == ("ktime_ns", identity), consumer.label(pc)+": START aggregate scalar timestamp")
                role = "aggregate"
            elif operation == "get" and variant == "default":
                require(incoming_parameter_unused(internal_blocks[target], 2), "default START get retains an unexpected required argument")
                role = "get0-specialized"
            else:
                require(operation in ("get", "remove") and argument in (("constant", 0), ("constant", 1)),
                        consumer.label(pc)+": START required argument/operation")
                role = operation+str(argument[1])
            owner[role] += 1
            records.append((pc, "START."+role))
        if pc in consumer.helper:
            name = state.get("r1", (None, None))
            if text != "call 0x82" and name[0] == "map" and name[1] in ("STATS", "RV_COUNTS", "DESCRIPTORS", "EVENTS"):
                require(pc in reachable, consumer.label(pc)+": unreachable map operation")
                maps[(name[1], text)] += 1
                records.append((pc, name[1]+"."+text))
            if text == "call 0x82":
                require(pc in reachable and consumer.section == ".text" and consumer.name.endswith("object_return")
                        and state.get("r1") == ("map", "EVENTS") and state.get("r2") == ("event", 0)
                        and state.get("r3") == ("constant", 368) and state.get("r4") == ("constant", 0),
                        consumer.label(pc)+": bounded ordinary-base output arguments")
                maps[("EVENTS", text)] += 1
                records.append((pc, "EVENTS.output"))
            if text in ("call 0x84", "call 0x85"):
                require(state.get("r1") == ("event", 0), consumer.label(pc)+": submitted/discarded event address")
                if text == "call 0x84":
                    require(state.get(("event_slot",)) == ("low", identity), consumer.label(pc)+": Event.slot corrupted before submit")
                maps[("EVENTS", text)] += 1
                records.append((pc, "EVENTS."+("submit" if text == "call 0x84" else "discard")))
    name = consumer.name
    outlined = consumer.section == ".text" and name.endswith(("ordinary_return", "object_return"))
    if outlined:
        expected_owner = Counter({"remove1": 8 if name.endswith("object_return") else 1})
    elif name == "p11_return":
        expected_owner = Counter({"remove0": 2, "get0-specialized" if variant == "default" else "get0": 1})
    elif name == "p11_entry_template_second":
        expected_owner = Counter({"remove0": 1, "get1": 1})
    else:
        strict = variant == "unsafe" and name in ("p11_entry", "p11_entry_ia32")
        expected_owner = Counter({"begin": 1, "aggregate": 1, "remove0": 3 if strict else 2, "remove1": 1})
    expected_maps = Counter()
    if name != "p11_return":
        expected_maps[("DESCRIPTORS", "call 0x1")] = 1 if outlined or name == "p11_entry_template_second" else 2
    if name not in ("p11_return", "p11_entry_template_second"):
        expected_maps[("STATS", "call 0x1")] = 1
    if outlined:
        expected_maps.update({("RV_COUNTS", "call 0x1"): 2, ("RV_COUNTS", "call 0x2"): 1,
                              ("EVENTS", "call 0x83"): 1, ("EVENTS", "call 0x84"): 1})
        if name.endswith("object_return"):
            expected_maps[("EVENTS", "call 0x82")] = 1
            expected_maps[("EVENTS", "call 0x85")] = 2
    require(owner == expected_owner, name+f": START operation inventory {owner}, expected {expected_owner}")
    require(maps == expected_maps, name+f": distinct map operation inventory differs: {maps}")
    require(len(keys) == 1 and len(values) == int("begin" in expected_owner), name+": START operation key/seed wiring differs")
    return records


class _SwitchConsumer(Consumer):
    """Must-facts plus the count-only switch state (in-place downgrade A′).

    A set SLOT_COUNT_ONLY cell narrows the call to descriptor 0 although
    the link cookie still names the downgraded semantic descriptor. The
    DESCRIPTORS lookups stay keyed by the cookie high word (the existing
    cookie-key proof covers them); this pass proves they sit on the
    switch-unset side only: every lookup must be unreachable by any
    feasible set-consistent path (switch evidence: one flag group over
    a shared cell value, null-lookup-fail, armed-clear, and
    proven-correlated diamonds). No joined switch must-facts exist:
    a bypass join could dilute them below what the evidence still
    proves, so the pass records edges only.
    The set arm's COUNT_ONLY content is reviewed and runtime-tested,
    not proved here.
    """

    def __init__(self, section, name, lines, calls, switch_pcs, identity):
        super().__init__(section, name, lines, calls)
        self.switch_pcs = switch_pcs
        self.switch_identity = identity
        self.flag_branches = {}
        self.armed_branches = {}
        self.null_branches = {}
        self.stored_branches = {}
        self.stored_gating_loads = {}

    def transfer(self, pc, incoming):
        state = super().transfer(pc, incoming)
        if self.text[pc].startswith("call "):
            target = self.calls.get(pc, "")
            if target.endswith("scope_flags_word"):
                state["r0"] = ("scope_flags", self.switch_identity)
            elif target.endswith("p11_owner_start_get"):
                state["r0"] = ("owned", pc, 0)
            elif target.endswith("p11_owner_start_begin"):
                state["r0"] = ("owned", pc, 0)
            elif target.endswith("p11_owner_start_remove") or target.endswith(
                    "p11_owner_start_remove_reason"):
                # Mirror the base lifetime rule: a removed row is dead,
                # so owned tokens stop resolving (a store through a
                # removed row's pointer must not count as a producer).
                # Entries begin a single row (pinned by the producer
                # proof), so dropping every owned token here is precise.
                for key in list(state):
                    if isinstance(state[key], tuple) and state[key] and state[key][0] == "owned":
                        del state[key]
            return state
        if match := LOAD.fullmatch(self.text[pc]):
            dst, width, base, sign, offset = match.groups()
            raw = incoming.get("r" + base)
            if (width == "32" and sign == "+" and offset == "0" and raw
                    and raw[0] == "result" and raw[1] in self.switch_pcs):
                state[reg(dst)] = ("switch_flag", self.switch_identity)
            # The START capture word (u32 at +0x100) carries the
            # entry-stored count-only bit; returns gate on it.
            if (width == "32" and sign == "+" and offset == "100" and raw
                    and raw[0] == "owned" and raw[2] == 0):
                state[reg(dst)] = ("stored_flag", self.switch_identity, pc)
            return state
        # Masked flag tests: unlike the raw switch cell (pure 0/nonzero,
        # never folded), bitfield flags must mask before testing. The
        # scope-flags word masks the armed bit (0x200); the stored
        # capture word masks the entry bit (0x100).
        if match := re.fullmatch(r"([rw]\d+) &= (-?0x[0-9a-f]+)", self.text[pc]):
            old = incoming.get(reg(match[1]))
            width = 32 if match[1].startswith("w") else 64
            mask = int(match[2], 16) & ((1 << width) - 1)
            if old and old[0] == "scope_flags":
                state[reg(match[1])] = ("scope_flags_masked", mask)
            elif old and old[0] == "stored_flag":
                state[reg(match[1])] = ("stored_flag_masked", mask, old[2])
        # The raw flag never folds (a masked flag would mis-test
        # nonzero cells); only ==/!= 0 refines it.
        return state

    def flow_edges(self, pc, before, after):
        branch = BRANCH.fullmatch(self.text[pc])
        if not branch:
            yield from super().flow_edges(pc, before, after)
            return
        left, op, right = value(before, branch[1]), branch[2], value(before, branch[3])
        taken = D.relative_target(pc, self.text[pc])
        for successor in self.graph[pc]:
            state = after.copy()
            self._refine_switch(state, pc, branch, left, op, right, successor == taken)
            yield (successor, state)

    def _refine_switch(self, state, pc, branch, left, op, right, is_taken):
        # Edge recording only: verdicts rest on the recorded
        # flag/null/armed/stored edges (switch evidence), never on
        # joined must-facts, which a bypass join can dilute.
        if left and left[0] == "result" and left[1] in self.switch_pcs and right == ("constant", 0):
            # A failed switch lookup reads as unset (fail open): no row
            # means the slot was never switched. Recorded for unset
            # evidence alongside the flag branches.
            if op in ("==", "!="):
                target = D.relative_target(pc, self.text[pc])
                falls = [s for s in self.graph[pc] if s != target]
                if len(falls) != 1:
                    # Degenerate branch (taken == falls): no fork, no
                    # evidence either way. Skipping is exact.
                    return
                self.null_branches[pc] = target if op == "==" else falls[0]
            return
        if left and left[0] == "switch_flag" and right == ("constant", 0) and op in ("==", "!="):
            target = D.relative_target(pc, self.text[pc])
            falls = [s for s in self.graph[pc] if s != target]
            if len(falls) != 1:
                return
            self.flag_branches[pc] = (target, falls[0]) if op == "!=" else (falls[0], target)
            return
        if (left and left[0] == "scope_flags_masked" and left[1] == 0x200
                and right == ("constant", 0) and op in ("==", "!=")):
            # The armed short-circuit is an explicitly allowed shape:
            # the bit-clear edge establishes narrowing-off WITHOUT a
            # switch read. Sound by the userspace arming invariant
            # (unarmed sessions never set a cell: downgrade refuses
            # when unarmed, maps start zeroed, replace clears), so
            # the clear edge counts as unset evidence exactly like a
            # live unset read. Any other mask or polarity establishes
            # nothing here and fails closed downstream.
            target = D.relative_target(pc, self.text[pc])
            falls = [s for s in self.graph[pc] if s != target]
            if len(falls) != 1:
                return
            self.armed_branches[pc] = (falls[0], target) if op == "==" else (target, falls[0])
            return
        if (left and left[0] == "stored_flag_masked" and left[1] == 0x100
                and right == ("constant", 0) and op in ("==", "!=")):
            # Returns gate on the entry-stored START bit, never a live
            # read: the bit-clear edge establishes ("stored", "unset").
            is_set = (op == "!=") == is_taken
            target = D.relative_target(pc, self.text[pc])
            falls = [s for s in self.graph[pc] if s != target]
            if len(falls) != 1:
                return
            self.stored_branches[pc] = (target, falls[0]) if op == "!=" else (falls[0], target)
            self.stored_gating_loads[pc] = left[2]
            state[("stored",)] = ("stored", "set" if is_set else "unset")
            return


def _capture_bit8(fact):
    """Bit 8 of a value fact: 1 (set), 0 (clear) or None (unknown)."""
    if not isinstance(fact, tuple) or not fact:
        return None
    if fact[0] == "constant":
        return (fact[1] >> 8) & 1
    if fact[0] == "finite":
        bits = {(n >> 8) & 1 for n in fact[1]}
        return bits.pop() if len(bits) == 1 else None
    return None


def _writes_reg(text, digits):
    """Whether a decoded instruction writes r<digits> (or w<digits>)."""
    return re.search(rf"(?:^|\s)[rw]{digits}\b\s*(?:(?<!=)=(?!=)|\+=|-=|\*=|/=|%=|&=|\|=|\^=|<<=|>>=|s>>=|s\*=|s/=|s%=)",
                      text) is not None


_NEST_WALK_BUDGET = 4000
_NEST_SRET_CREDIT_OFF = 4
_NEST_SRET_CREDIT_WIDTH = 4


def _nest_sret_payload_slots(consumer, facts):
    """Verified on_return out-param credit slots: {stack_off: [call_pc]}.

    A call qualifies iff its target names NestState::on_return and
    r1 resolves to a caller stack slot at the call: the verdict's
    credit word (u32 at slot + 4 on this toolchain; the tag word at
    +0 selects the arm) is then written by the callee. Several
    calls may share one slot (the journal reuses its verdict
    struct); anything else yields nothing (fail closed).
    """
    found = {}
    for pc, target in consumer.calls.items():
        if not target or "nest" not in target or not target.endswith("on_return"):
            continue
        base = facts.get(pc, {}).get("r1")
        if not (isinstance(base, tuple) and base[0] == "stack"):
            continue
        found.setdefault(base[1] + _NEST_SRET_CREDIT_OFF, []).append(pc)
    return found


def _nest_lookup_sites(consumer, facts, identity):
    """NEST-map lookups keyed by this thread: {call_pc: True}.

    A site qualifies iff it is `call 0x1` (map lookup) with r1 the
    NEST map and r2 a caller stack slot whose u64 content is
    pid_tgid-typed: the row read is then this thread's own NEST row.
    Anything else yields nothing (fail closed).
    """
    found = {}
    for pc in consumer.helper:
        if consumer.text.get(pc) != "call 0x1":
            continue
        state = facts.get(pc, {})
        if state.get("r1") != ("map", "NEST"):
            continue
        key = state.get("r2")
        if not (isinstance(key, tuple) and key[0] == "stack"):
            continue
        if state.get(("stack", key[1], 8)) != ("pid_tgid", identity):
            continue
        found[pc] = True
    return found


def _nest_cell_stores(consumer, facts, cell_off, cell_width):
    """Stores of one width resolving exactly to one stack cell."""
    out = []
    for pc, text in consumer.insns:
        match = STORE.fullmatch(text or "")
        if match is None or match[1] != str(cell_width * 8):
            continue
        base = facts.get(pc, {}).get("r" + match[2])
        if not (isinstance(base, tuple) and base[0] == "stack"):
            continue
        at = base[1] + int(match[4], 16) * (1 if match[3] == "+" else -1)
        if at == cell_off:
            out.append(pc)
    return out


def _nest_store_reaches(consumer, store_pc, use_pc, cell_off, cell_width, facts):
    """Whether a store reaches a use past no same-cell store."""
    succ = [s for s in consumer.graph.get(store_pc, []) if s != store_pc]
    others = set(_nest_cell_stores(consumer, facts, cell_off, cell_width)) - {store_pc}
    return use_pc in _creach(consumer, succ, blocked=others)


def _nest_key_feeding_defs(consumer, facts, key_pc, slot_off):
    """Reaching defs of a key slot word: [(store_pc, src_reg)].

    Exposed for the stored-handoff mutants: every store feeding the
    word plus the register it moves in.
    """
    out = []
    for spc in _nest_cell_stores(consumer, facts, slot_off, 4):
        if not _nest_store_reaches(consumer, spc, key_pc, slot_off, 4, facts):
            continue
        smatch = STORE.fullmatch(consumer.text[spc] or "")
        if smatch is None or smatch[5][0] not in "rw":
            continue
        out.append((spc, smatch[5]))
    return out


def _nest_writes_by_reg(consumer):
    """Textual register writes plus r0-defining calls, per register."""
    writes_by_reg = {}
    for wpc, wtext in consumer.insns:
        for digits in (str(d) for d in range(10)):
            if _writes_reg(wtext or "", digits):
                writes_by_reg.setdefault(digits, []).append(wpc)
    # Calls define r0 and clobber r1-r5 (r6-r9 are callee-saved).
    call_pcs = set(consumer.calls) | set(consumer.helper)
    writes_by_reg.setdefault("0", []).extend(sorted(call_pcs))
    return writes_by_reg, call_pcs


def _nest_reaching_writes(consumer, writes_by_reg, call_pcs, regname, pc):
    """Writes of one register reaching pc past kills (and call clobbers)."""
    writes = writes_by_reg.get(regname[1:], [])
    out = []
    for wpc in writes:
        blocked = set(writes) - {wpc, pc}
        if regname in ("r0", "r1", "r2", "r3", "r4", "r5"):
            blocked |= call_pcs - {wpc, pc}
        succ = [s for s in consumer.graph.get(wpc, []) if s != wpc]
        if pc not in _creach(consumer, succ, blocked=blocked):
            continue
        out.append(wpc)
    return out


def _nest_key_nest_loads(consumer, facts, key_pc, slot_off, identity):
    """u32 loads feeding a key slot word through mov-only chains.

    Exposed for the stored-handoff mutants: the credit-load shape
    the provenance exception excuses. Fact-typed registers stop
    the search; anything but a mov or a width-32 load stops it too.
    """
    writes_by_reg, call_pcs = _nest_writes_by_reg(consumer)
    found = set()
    seen = set()

    def visit(regname, pc):
        regname = reg(regname)
        if (regname, pc) in seen:
            return
        seen.add((regname, pc))
        if facts.get(pc, {}).get(regname) in (("low", identity), ("cookie", identity)):
            return
        for wpc in _nest_reaching_writes(consumer, writes_by_reg, call_pcs, regname, pc):
            wtext = consumer.text[wpc] or ""
            mov = re.fullmatch(r"([rw]\d+) = ([rw]\d+)", wtext)
            if mov:
                visit(mov[2], wpc)
                continue
            load = LOAD.fullmatch(wtext)
            if load and load[2] == "32":
                found.add(wpc)
    for spc, src in _nest_key_feeding_defs(consumer, facts, key_pc, slot_off):
        visit(src, spc)
    return sorted(found)


def _nest_slot_word_ok(consumer, facts, key_pc, slot_off, identity):
    """Whether a key slot word is ctx-slot- or NEST-derived on all paths.

    Tail-cascade exception for the owner-key shape contract: on
    cascade-complete paths the return credits the app-called
    wrapper, so the START key carries the wrapper's slot loaded
    from this thread's NEST row (NestState::frames[below].slot)
    instead of the context slot. Every reaching definition must
    classify COOKIE (engine-proven ("low"|"cookie", identity) at
    its own pc, mirroring narrow() for w-reg stores) or NEST (a
    u32 load whose base traces to a qualified NEST lookup site,
    or a u32 load of a verified on_return out-param credit
    slot), and both kinds must appear. Spilled values trace
    through covering stack stores. Constants, calls, entry
    values, uninitialized reads, non-NEST bases, partial spills,
    cycles and budget exhaustion all reject (fail closed).

    Soundness decomposition (no single layer proves it all):
    provenance comes from this walk, in-bounds access from the
    kernel verifier (the program loads), thread-privacy from the
    pid_tgid-keyed site, the right field from the source-mapped
    credit loads plus the on_return cascade unit tests, and the
    attribution from the post-READY kryoptic end-to-end cell. The
    walk is offset-blind by construction (computed frame bases),
    so a product bug routing a non-slot NEST word here would pass
    it; the shape-pinning mutants and the layers above are the
    backstop. The walk is also arm-blind: it accepts a credit
    load without proving the completing arm took it (the tag
    check is a product-logic property, covered by the cascade
    unit tests).
    """
    try:
        return _nest_slot_word_ok_inner(consumer, facts, key_pc, slot_off, identity)
    except RecursionError:
        return False


def _nest_slot_word_ok_inner(consumer, facts, key_pc, slot_off, identity):
    sites = _nest_lookup_sites(consumer, facts, identity)
    if not sites:
        return False
    sret = _nest_sret_payload_slots(consumer, facts)
    visiting = set()
    memo = {}
    budget = [_NEST_WALK_BUDGET]
    writes_by_reg, call_pcs = _nest_writes_by_reg(consumer)

    def reaching_writes(regname, pc):
        return _nest_reaching_writes(consumer, writes_by_reg, call_pcs, regname, pc)

    def visit_value(regname, pc):
        """Classify a value: COOKIE-typed or NEST-loaded, else None."""
        regname = reg(regname)
        key = ("value", regname, pc)
        if key in memo:
            return memo[key]
        if budget[0] <= 0 or key in visiting:
            return None
        budget[0] -= 1
        visiting.add(key)
        if facts.get(pc, {}).get(regname) in (("low", identity), ("cookie", identity)):
            visiting.discard(key)
            memo[key] = {"cookie"}
            return {"cookie"}
        out = set()
        for wpc in reaching_writes(regname, pc):
            got = classify_value_write(wpc, consumer.text[wpc])
            if got is None:
                visiting.discard(key)
                memo[key] = None
                return None
            out |= got
        visiting.discard(key)
        memo[key] = out or None
        return out or None

    def classify_value_write(wpc, wtext):
        if re.fullmatch(r"[rw]\d+ = -?0x[0-9a-f]+( ll)?", wtext or ""):
            return None
        mov = re.fullmatch(r"([rw]\d+) = ([rw]\d+)", wtext or "")
        if mov:
            return visit_value(mov[2], wpc)
        load = LOAD.fullmatch(wtext or "")
        if load:
            base_fact = facts.get(wpc, {}).get("r" + load[3])
            if isinstance(base_fact, tuple) and base_fact[0] == "stack":
                # Spilled value (the journal reloads the match result
                # through its frame): trace every reaching store that
                # fully covers the low word. A reaching partial
                # overlap, a non-register source, or an uninhabited
                # cell rejects (fail closed). A u32 load of a
                # verified on_return credit slot (the journal calls
                # on_return outlined with an out-param) classifies
                # NEST when the call reaches past no same-cell store.
                cell = base_fact[1] + int(load[5], 16) * (1 if load[4] == "+" else -1)
                out = set()
                if int(load[2]) // 8 == _NEST_SRET_CREDIT_WIDTH and cell in sret:
                    stores = _nest_cell_stores(
                        consumer, facts, cell, _NEST_SRET_CREDIT_WIDTH)
                    for call_pc in sret[cell]:
                        succ = [s for s in consumer.graph.get(call_pc, []) if s != call_pc]
                        if wpc in _creach(consumer, succ, blocked=set(stores)):
                            out.add("nest")
                for spc, stext in consumer.insns:
                    smatch = STORE.fullmatch(stext or "")
                    if smatch is None:
                        continue
                    sbase = facts.get(spc, {}).get("r" + smatch[2])
                    if not (isinstance(sbase, tuple) and sbase[0] == "stack"):
                        continue
                    sat = sbase[1] + int(smatch[4], 16) * (1 if smatch[3] == "+" else -1)
                    swidth = int(smatch[1]) // 8
                    if sat + swidth <= cell or sat >= cell + 4:
                        continue
                    if not _nest_store_reaches(consumer, spc, wpc, sat, swidth, facts):
                        continue
                    if sat > cell or sat + swidth < cell + 4:
                        return None
                    if smatch[5][0] not in "rw":
                        return None
                    got = visit_value(smatch[5], spc)
                    if got is None:
                        return None
                    out |= got
                return out or None
            if load[2] == "32":
                return visit_base(reg("r" + load[3]), wpc)
        return None

    def visit_base(regname, pc):
        """Whether a base register is NEST-row-derived at pc."""
        regname = reg(regname)
        key = ("base", regname, pc)
        if key in memo:
            return memo[key]
        if budget[0] <= 0 or key in visiting:
            return None
        budget[0] -= 1
        visiting.add(key)
        fact = facts.get(pc, {}).get(regname)
        if isinstance(fact, tuple) and fact[0] == "result" and fact[1] in sites:
            visiting.discard(key)
            memo[key] = {"nest"}
            return {"nest"}
        out = set()
        for wpc in reaching_writes(regname, pc):
            got = classify_base_write(wpc, consumer.text[wpc])
            if got is None:
                visiting.discard(key)
                memo[key] = None
                return None
            out |= got
        visiting.discard(key)
        memo[key] = out or None
        return out or None

    def classify_base_write(wpc, wtext):
        if wpc in sites and (wtext or "") == "call 0x1":
            return {"nest"}
        mov = re.fullmatch(r"([rw]\d+) = ([rw]\d+)", wtext or "")
        if mov:
            return visit_base(mov[2], wpc)
        arith = re.fullmatch(r"(r\d+) ([+-])= .*", wtext or "")
        if arith:
            # Provenance-preserving by the engine's own += rule and
            # the kernel's same-object pointer arithmetic: the offset
            # operand is not traced.
            return visit_base(arith[1], wpc)
        load = LOAD.fullmatch(wtext or "")
        if load:
            base_fact = facts.get(wpc, {}).get("r" + load[3])
            if not (isinstance(base_fact, tuple) and base_fact[0] == "stack"):
                return None
            width = int(load[2]) // 8
            cell = base_fact[1] + int(load[5], 16) * (1 if load[4] == "+" else -1)
            stores = [p for p in _nest_cell_stores(consumer, facts, cell, width)
                      if _nest_store_reaches(consumer, p, wpc, cell, width, facts)]
            if not stores:
                return None
            out = set()
            for spc in stores:
                smatch = STORE.fullmatch(consumer.text[spc] or "")
                if smatch is None or smatch[5][0] not in "rw":
                    return None
                got = visit_base(smatch[5], spc)
                if got is None:
                    return None
                out |= got
            return out or None
        return None

    verdicts = set()
    for spc, src in _nest_key_feeding_defs(consumer, facts, key_pc, slot_off):
        got = visit_value(src, spc)
        if got is None:
            return False
        verdicts |= got
    return verdicts == {"cookie", "nest"}


def owner_key_shape_contract(facts, begin_pc, identity, label, consumer=None):
    """Pin the owner-row key struct: pid_tgid + cookie low word + zero."""
    key = facts.get(begin_pc, {}).get("r1")
    require(isinstance(key, tuple) and key[0] == "stack",
            label + ": owner key is a caller stack struct")
    state = facts.get(begin_pc, {})
    require(state.get(("stack", key[1], 8)) == ("pid_tgid", identity),
            label + ": owner key carries pid_tgid")
    if state.get(("stack", key[1] + 8, 4)) != ("low", identity):
        ok = (consumer is not None and _nest_slot_word_ok(
            consumer, facts, begin_pc, key[1] + 8, identity))
        require(ok, label + ": owner key carries the cookie low word")
    require(state.get(("stack", key[1] + 12, 4)) == ("constant", 0),
            label + ": owner key carries the zero word")
    return key[1]


def _classify_capture_store(consumer, facts, store_pc, source, owner):
    """Split a +0x100 store into RMW (load-fed mask chain) or initial.

    Walks back over the value register: a straight-line chain of &= / |=
    ending in a load from the same owned row's +0x100 is
    read-modify-write (returns the mask ops); anything else (const def,
    call result, other load, crossed branch/call) is an initial
    full-word store.
    """
    if not re.fullmatch(r"[rw]\d+", source):
        return ("initial", [])
    digits = re.fullmatch(r"[rw](\d+)", source).group(1)
    rv = "r" + digits
    pcs = [pc for pc, _ in consumer.insns]
    pos = {pc: i for i, pc in enumerate(pcs)}
    rmw_op = re.compile(r"([rw]\d+) (&=|\|=) ([rw]\d+|-?0x[0-9a-f]+)")
    ops, terminal = [], None
    for q in reversed(pcs[:pos[store_pc]]):
        text = consumer.text[q]
        if text.startswith("call "):
            if int(digits) <= 5:
                terminal = ("call", q)
                break
            continue
        if BRANCH.fullmatch(text) or text.startswith("goto "):
            terminal = ("branch", q)
            break
        op = rmw_op.fullmatch(text)
        if op and reg(op[1]) == rv:
            ops.append((q, op[2], op[3]))
            continue
        if _writes_reg(text, digits):
            terminal = ("def", q, text)
            break
    if terminal is not None and terminal[0] == "def":
        load = LOAD.fullmatch(terminal[2])
        if load:
            dst, width, base, sign, offset = load.groups()
            if (reg(dst) == rv and width == "32" and sign == "+" and offset == "100"
                    and address(facts.get(terminal[1], {}), base, sign, offset)
                    == ("owned", owner, 0x100)):
                return ("rmw", ops)
    return ("initial", [])


def _require_rmw_preserves(consumer, facts, ops, label):
    """Pin a read-modify-write mask chain to preserve bit 8."""
    for q, op, operand in ops:
        if re.fullmatch(r"-?0x[0-9a-f]+", operand):
            mask = ("constant", int(operand, 16))
        else:
            mask = facts.get(q, {}).get(reg(operand))
        bit = _capture_bit8(mask)
        require(bit is not None and ((op == "|=" and bit == 0)
                                     or (op == "&=" and bit == 1)),
                consumer.label(q) + label)


def producer_store_contract(prog, consumer, facts, identity, evidence,
                            blocks=None):
    """Prove the entry stores the switch-gated bit to START +0x100.

    Cross-probe flow, producer half: the entry's owned START row must
    carry (switch-set ? 0x100 : 0) in its capture word (CallStart.capture
    at +0x100) on every row-bearing path, so the stored-gated consumers
    resolve the entry-observed bit. Three pins: the producing begin
    resolves its row by the owner key (pid_tgid + cookie low word +
    zero); every initial +0x100 store (value independent of +0x100
    loads) writes the gated join over a proven-correlated diamond with
    matching arm polarity; every read-modify-write +0x100 store
    preserves bit 8 through a straight-line mask chain and is dominated
    by an initial store. Correlation comes from the shared switch
    evidence, never from joined must-facts.
    Returns the producer inventory the tests pin.
    """
    label = consumer.name
    begins = [pc for pc, target in consumer.calls.items()
              if target.endswith("p11_owner_start_begin")]
    require(len(begins) == 1,
            label + ": producer requires exactly one producing begin")
    begin = begins[0]
    key_base = owner_key_shape_contract(facts, begin, identity, consumer.label(begin),
                                             consumer=consumer)
    stores = []
    for pc, text in consumer.insns:
        # Unknown-poisonous store classification: every memory write
        # that may hit the gated word must be an exact u32 store
        # (checked below); wide/narrow/partial overlaps, atomics and
        # unresolvable bases refuse instead of evading silently.
        match = STORE.fullmatch(text)
        verdict = _gated_store_class(consumer, facts, pc, text, begin)
        if verdict == ("reject-unresolved",):
            require(False, consumer.label(pc) + ": producer +0x100 store resolves its address")
        if verdict == ("reject-shape",):
            require(False, consumer.label(pc) + ": producer gated-word overwrite is an exact u32 store")
        if verdict == ("exact",):
            stores.append((pc, match[5]))
    require(stores, label + ": producer requires a START +0x100 store")
    initial, rmw, diamonds = [], [], {}
    for store_pc, source in stores:
        kind, ops = _classify_capture_store(consumer, facts, store_pc, source, begin)
        if kind == "rmw":
            _require_rmw_preserves(consumer, facts, ops,
                                   ": producer read-modify-write preserves the stored bit")
            rmw.append(store_pc)
            continue
        initial.append(store_pc)
    # Callee clobber rule: a call whose write set may hit the gated
    # word (unlisted/gated callee, hitting arg effect, START update
    # without NOEXIST) refuses unless an initial store
    # re-establishes the bits after it on every row-live path.
    for pc, text in consumer.insns:
        if not text.startswith("call "):
            continue
        clobbers, why = _gated_call_clobbers(consumer, facts, pc, blocks=blocks)
        if clobbers and not _call_reestablished(consumer, pc, begin, initial):
            require(False, consumer.label(pc) + ": producer call clobbers the gated word: "
                    + "; ".join(why))
    for store_pc in initial:
        source = next(source for pc, source in stores if pc == store_pc)
        rv = "r" + re.fullmatch(r"[rw](\d+)", source).group(1) if re.fullmatch(r"[rw]\d+", source) else None
        val = facts.get(store_pc, {}).get(rv) if rv else ("constant", int(source, 16))
        require(isinstance(val, tuple) and val and val[0] == "finite"
                and val[1] == frozenset({0, 0x100}),
                consumer.label(store_pc) + ": producer stores the 0/0x100 join")
        digits = re.fullmatch(r"[rw](\d+)", source).group(1)
        rv = "r" + digits
        const_write = re.compile(rf"[rw]{digits} = (-?0x[0-9a-f]+)")
        accepted = []
        for dpc, proven in evidence["diamonds"].items():
            taken = D.relative_target(dpc, consumer.text[dpc])
            falls = [s for s in consumer.graph.get(dpc, []) if s != taken]
            fall = falls[0]
            reach_taken = set(_creach(consumer, [taken]))
            reach_fall = set(_creach(consumer, [fall]))
            if store_pc not in reach_taken or store_pc not in reach_fall:
                continue
            # Every reaching definition of the value register must be
            # a plain const classified to exactly one arm; movs, loads,
            # ops, calls and post-join overwrites fail closed.
            writes = [wpc for wpc, wtext in consumer.insns
                      if _writes_reg(wtext, digits)
                      or (int(digits) <= 5 and wtext.startswith("call "))]
            clean_defs = [wpc for wpc in writes
                          if store_pc in _creach(
                              consumer,
                              [s for s in consumer.graph.get(wpc, []) if s != wpc],
                              blocked=set(writes) - {wpc})]
            arm_taken, arm_fall, usable = [], [], True
            for wpc in clean_defs:
                const = const_write.fullmatch(consumer.text[wpc])
                if not const:
                    usable = False
                    break
                in_taken = wpc in reach_taken and wpc not in reach_fall
                in_fall = wpc in reach_fall and wpc not in reach_taken
                if in_taken and not in_fall:
                    arm_taken.append(int(const[1], 16) & 0xffffffff)
                elif in_fall and not in_taken:
                    arm_fall.append(int(const[1], 16) & 0xffffffff)
                elif wpc in reach_taken and wpc in reach_fall:
                    # Ambiguous: defined inside both arms.
                    usable = False
                    break
                elif store_pc in _creach(consumer, [wpc], blocked={dpc}):
                    # Diamond-bypassing: reaches the store without
                    # passing dpc, so the diamond does not gate it.
                    usable = False
                    break
                # Pre-diamond definition: every path to the store
                # passes dpc, so the joined pre-value below covers
                # it (a conflicting value kills pre and fails).
            if not usable or len(arm_taken) > 1 or len(arm_fall) > 1:
                continue
            incoming = facts.get(dpc, {}).get(rv)
            pre = (incoming[1] & 0xffffffff
                   if isinstance(incoming, tuple) and incoming and incoming[0] == "constant"
                   else None)
            const_taken = arm_taken[0] if arm_taken else pre
            const_fall = arm_fall[0] if arm_fall else pre
            if const_taken is None or const_fall is None:
                continue
            taken_is_set = proven["set_edge"] == taken
            if (const_taken == 0x100) != taken_is_set or \
                    (const_fall == 0x100) != (not taken_is_set):
                continue
            accepted.append({"diamond": dpc, "taken_value": const_taken, "fall_value": const_fall,
                             "selector": proven["selector"], "correlated": True})
            break
        require(accepted, consumer.label(store_pc) + ": producer join is switch-gated")
        diamonds[store_pc] = accepted[0]
    entry = consumer.insns[0][0]
    for store_pc in rmw:
        require(store_pc not in _creach(consumer, [entry], blocked=set(initial)),
                consumer.label(store_pc) + ": producer read-modify-write follows an initial store")
    return {"producer_begin": begin, "producer_key_base": key_base,
            "producer_initial_stores": sorted(initial),
            "producer_rmw_stores": sorted(rmw), "producer_diamonds": diamonds}


def stored_handoff_contract(caller, facts, call_pc, identity):
    """Prove a caller hands its resolved START row to a stored consumer.

    Cross-probe flow, ownership half: the r3 argument at the call must
    be the owned row of the caller's own begin/get, resolved by the
    owner key (pid_tgid + cookie low word + zero) -- the same key shape
    the producer's begin uses, so both ends name the same row. Returns
    the resolving call pc the consumer proof must be seeded with.
    """
    resolvers = [pc for pc, target in caller.calls.items()
                 if target.endswith("p11_owner_start_begin") or target.endswith("p11_owner_start_get")]
    require(resolvers, caller.name + ": handoff requires a resolving begin/get")
    row = facts.get(call_pc, {}).get("r3")
    owners = [pc for pc in resolvers if row == ("owned", pc, 0)]
    require(len(owners) == 1,
            caller.label(call_pc) + ": handoff passes the resolved row as r3")
    key_base = owner_key_shape_contract(facts, owners[0], identity, caller.label(owners[0]),
                                             consumer=caller)
    return {"handoff_owner": owners[0], "handoff_key_base": key_base,
            "handoff_resolvers": sorted(resolvers)}


def _creach(consumer, starts, blocked=frozenset(), forbidden=frozenset()):
    """Cached reachability over one consumer's static CFG.

    Results are frozensets (callers must not mutate them) cached on
    the consumer object, whose lifetime bounds the cache: mutants
    rebuild consumers, so no stale entry can survive. Graph-only:
    sound regardless of fixpoint facts.
    """
    key = (tuple(sorted(starts)), frozenset(blocked), frozenset(forbidden))
    cache = consumer.__dict__.setdefault("_reach_cache", {})
    hit = cache.get(key)
    if hit is not None:
        return hit
    seen, pending = set(), list(starts)
    blocked, forbidden = set(blocked), set(forbidden)
    while pending:
        pc = pending.pop()
        if pc in seen or pc in blocked:
            continue
        seen.add(pc)
        for successor in consumer.graph.get(pc, ()):
            if (pc, successor) not in forbidden:
                pending.append(successor)
    result = frozenset(seen)
    cache[key] = result
    return result


def _dominates(consumer, entry, dominator, node):
    """Whether every entry->node path passes dominator (itself included)."""
    return node not in _creach(consumer, [entry], blocked={dominator})


def _writes_between(consumer, digits, lo, hi, follow_calls, exclude=()):
    """Register writes strictly between lo and hi on some lo->hi path.

    Calls count as clobbers for r1-r5 (caller-saved) when follow_calls
    is set; r6+ survive calls per the BPF ABI. Endpoints and excluded
    pcs (chain links) never count.
    """
    found = []
    for wpc, wtext in consumer.insns:
        if wpc == lo or wpc == hi or wpc in exclude:
            continue
        if _writes_reg(wtext, digits) or (follow_calls and wtext.startswith("call ")):
            if (wpc in _creach(consumer, [lo])
                    and hi in _creach(consumer, [wpc])):
                found.append(wpc)
    return found


def flag_consistency_group(prog, consumer):
    """The recorded flag branches testing one shared cell value.

    Returns members plus set/unset edge targets. Feasible paths agree
    within the group (same register, operator and zero comparison, no
    clobber or clobbering call on any path between adjacent members),
    so mixed set/unset evidence is infeasible and excluded downstream.
    """
    groups = {}
    for fpc in prog.flag_branches:
        fbranch = BRANCH.fullmatch(consumer.text[fpc])
        if not fbranch:
            continue
        freg, fop, frhs = fbranch.groups()
        if fop not in ("==", "!=") or frhs != "0x0":
            continue
        groups.setdefault((reg(freg), fop), []).append(fpc)
    require(len(groups) == 1,
            consumer.name + ": descriptor source producer evidence needs one flag group")
    (greg, _gop), members = next(iter(groups.items()))
    gx = int(greg[1:])
    members = sorted(members)
    entry = consumer.insns[0][0]
    for fpc in members:
        f_taken = D.relative_target(fpc, consumer.text[fpc])
        f_falls = [s for s in consumer.graph.get(fpc, []) if s != f_taken]
        require(len(f_falls) == 1 and f_falls[0] != f_taken,
                consumer.label(fpc) + ": descriptor source producer flag branch splits")
    # Every member must test the value of the same single cell load,
    # executed once, fed by the single switch lookup: two loads could
    # observe different values (concurrent switch), which would make
    # mixed evidence feasible and the exclusion below unsound.
    require(len(prog.switch_pcs) == 1,
            consumer.name + ": descriptor source producer evidence needs one switch lookup")
    (lookup,) = sorted(prog.switch_pcs)
    loads = set()
    for fpc in members:
        writes = [wpc for wpc, wtext in consumer.insns
                  if _writes_reg(wtext, str(gx))
                  or (gx <= 5 and wtext.startswith("call "))]
        clean = [wpc for wpc in writes
                 if wpc in _creach(consumer, [entry])
                 and fpc in _creach(
                     consumer,
                     [s for s in consumer.graph.get(wpc, []) if s != wpc],
                     blocked=set(writes) - {wpc})]
        require(len(clean) == 1,
                consumer.label(fpc) + ": descriptor source producer group shares one cell load")
        load = re.fullmatch(rf"[rw]{gx} = \*\(u32 \*\)\(r(\d+) \+ 0x0\)",
                            consumer.text[clean[0]])
        require(load is not None,
                consumer.label(fpc) + ": descriptor source producer group shares one cell load")
        loads.add(clean[0])
        base_writes = [wpc for wpc, wtext in consumer.insns
                       if _writes_reg(wtext, load[1])
                       or (int(load[1]) <= 5 and wtext.startswith("call "))]
        base_clean = [wpc for wpc in base_writes
                      if wpc in _creach(consumer, [entry])
                      and clean[0] in _creach(
                          consumer,
                          [s for s in consumer.graph.get(wpc, []) if s != wpc],
                          blocked=set(base_writes) - {wpc})]
        require(base_clean == [lookup],
                consumer.label(fpc) + ": descriptor source producer load reads the lookup row")
        require(clean[0] not in _creach(
                consumer,
                [s for s in consumer.graph.get(clean[0], []) if s != clean[0]]),
                consumer.label(fpc) + ": descriptor source producer load executes once")
    require(len(loads) == 1,
            consumer.name + ": descriptor source producer group shares one cell load")
    set_edges, unset_edges = set(), set()
    for fpc in members:
        set_target, unset_target = prog.flag_branches[fpc]
        set_edges.add((fpc, set_target))
        unset_edges.add((fpc, unset_target))
    return {"members": members, "set_edges": set_edges, "unset_edges": unset_edges}


def evidence_regions(graph, entry, set_edges, unset_edges):
    """Partition reachability by switch evidence.

    Returns (set_consistent, no_evidence): pcs reachable by a path
    that traverses a set edge but no unset edge, and pcs reachable
    avoiding every evidence edge. Mixed set/unset evidence is
    infeasible by the consistency pins, so verdicts exclude it.
    """
    seen_set, seen_clean = set(), set()
    pending = [(entry, False)]
    seen = set()
    while pending:
        pc, has_set = pending.pop()
        if (pc, has_set) in seen:
            continue
        seen.add((pc, has_set))
        if has_set:
            seen_set.add(pc)
        else:
            seen_clean.add(pc)
        for successor in graph.get(pc, ()):
            if (pc, successor) in unset_edges:
                continue
            pending.append((successor, has_set or (pc, successor) in set_edges))
    return seen_set, seen_clean


# Helpers that never write caller stack memory (IDs from kernel UAPI
# include/uapi/linux/bpf.h): lookups read keys and return pointers or
# scalars, clocks/cookies/ids return scalars, tail_call jumps,
# ringbuf writes maps, task queries return kernel pointers.
_NON_WRITING_HELPERS = frozenset({
    "call 0x1",  # map_lookup_elem
    "call 0x2",  # map_update_elem
    "call 0x25",  # current_task_under_cgroup (scalar test)
    "call 0x2e",  # get_socket_cookie
    "call 0x3",  # map_delete_elem
    "call 0x5",  # ktime_get_ns
    "call 0x50",  # get_current_cgroup_id
    # NOTE: no call 0x78 here: bpf_get_ns_current_pid_tgid writes its
    # nsdata out-param (man bpf-helpers), so it is a writer, not a
    # non-writer. Stack effects use _STACK_CLEAN_HELPERS instead.
    "call 0x82",  # ringbuf_output
    "call 0x83",  # ringbuf_reserve
    "call 0x84",  # ringbuf_submit
    "call 0x85",  # ringbuf_discard
    "call 0x9c",  # task_storage_get
    "call 0x9e",  # get_current_task_btf
    "call 0xae",  # get_attach_cookie
    "call 0xc",  # tail_call
    "call 0xe",  # get_current_pid_tgid
})

# Helpers writing a caller buffer: dst r1 of r2 bytes (legacy,
# user and kernel probe-read twins share the shape).
_BUFFER_HELPERS = frozenset({"call 0x4", "call 0x70", "call 0x71", "call 0x72", "call 0x73"})

# Internal callees with caller-memory write effects bounded by
# audited bodies: normalized name -> ((arg reg, lo, hi), ...) with
# half-open byte ranges relative to the argument value; () means
# an audited pure reader of caller memory (own spills and map
# writes only). hi None means a dynamic extent (caller-bounded
# index): the argument must resolve to non-frame memory, since a
# non-frame base plus any offset stays outside the frame while a
# frame base plus a dynamic offset is unboundable. Anything
# unlisted refuses. Bounds are re-derived from bodies by the
# callee audit test on every run; drift or a new target fails
# loudly instead of silently assuming.
_CALLEE_BOUNDS = {
    "p11_read_ia32_arg": (),
    "p11_alias_scan": (),
    "p11_instance_entry": (),
    "p11_object_side_get": (),
    "_RNv_13p11scope_ebpf23object_record_entry_abi": (),
    "p11_decode_params": (("r4", 0, 24),),
    "_RINv_13p11scope_ebpf18decode_params_implKb0_EB2_": (("r3", 0, 24),),
    "_RINv_13p11scope_ebpf18decode_params_implKb1_EB2_": (("r3", 0, 24),),
    "_RNv_13p11scope_ebpf20capture_async_target": (("r2", 0x100, 0x108),),
    "p11_walk_template": (("r4", 0, None),),
    "_RINv_13p11scope_ebpf18walk_template_implKb0_EB2_": (("r3", 0, None),),
    "_RINv_13p11scope_ebpf18walk_template_implKb1_EB2_": (("r3", 0, None),),
    "p11_walk_template_types": (("r4", 0, None),),
    "_RINv_13p11scope_ebpf19walk_template_typesKb0_EB2_": (("r3", 0, None),),
    "_RINv_13p11scope_ebpf19walk_template_typesKb1_EB2_": (("r3", 0, None),),
    "_RNv_13p11scope_ebpf10scope_auth": (("r1", 0, 32),),
    "p11_alias_capacity": (),
    "p11_stable_cell": (),
    "p11_owner_lease": (),
    "p11_owner_refund": (),
    "_RINv_20p11scope_ebpf_common14object_capture25classify_derive_mechanismNt_13p11scope_ebpf9BpfReaderEB1n_": (),
    "_RNv_13p11scope_ebpf16object_emit_find": (("r1", 0, None),),
    "_RNv_13p11scope_ebpf17async_get_id_fact": (("r5", 0, 8),),
    "_RNv_13p11scope_ebpf17object_marker_for": (),
    "_RNv_13p11scope_ebpf18object_fill_return": (("r1", 31, 430),),
    "p11_instance_coverage_cell": (),
    "p11_instance_scope_gap": (),
    "p11_object_fault": (),
    "p11_root_current_tag": (),
    "_RNv_13p11scope_ebpf16object_entry_kem": (("r2", 31, 430),),
    "_RNv_13p11scope_ebpf16object_tail_fill": (("r1", 0, None),),
    "_RNv_13p11scope_ebpf16scope_flags_word": (),
    "_RNv_13p11scope_ebpf17object_entry_find": (("r2", 80, 96),),
    "_RNv_13p11scope_ebpf17object_fill_entry": (("r2", 0, None),),
    "_RNv_13p11scope_ebpf19object_entry_derive": (("r2", 30, 64),),
    "_RNv_13p11scope_ebpf20object_entry_results": (("r2", 0, None),),
    "_RINv_20p11scope_ebpf_common14object_capture17classify_get_slotQNt_13p11scope_ebpf9BpfReaderQNCNvB1g_26object_emit_get_attributes0EB1g_": (("r3", 0, None),),
    "_RNv_13p11scope_ebpf26object_emit_get_attributes": (("r1", 0, None),),
    "p11_owner_start_aggregate": (),
    "p11_request_cell": (),
    "p11_owner_start_get": (),
    "p11_instance_return": (("r2", 0, 40),),
    "p11_link_current_identity": (("r1", 0, 16),),
    "p11_journal_return": (),
    "p11_journal_side_lookup": (),
    "p11_owner_current": (),
    "p11_journal_reserve": (),
    "p11_journal_submit": (),
    "p11_journal_settle_finish": (("r1", 64, 68),),
    "p11_journal_settle_prepare": (("r3", 0, 72),),
    "p11_owner_start_begin": (),
    "p11_owner_start_remove": (),
    "p11_journal_returning": (("r2", 0, 24),),
    "p11_owner_start_remove_reason": (),
    "_RNv_13p11scope_ebpf15ordinary_return": (),
    "_RNv_13p11scope_ebpf10nest_entry": (),
    "_RNvMs_Nt_20p11scope_ebpf_common4nestNt_9NestState8on_entry": (("r1", 0, None), ("r2", 0, None), ("r3", 0, None), ("r4", 0, None), ("r5", 0, None)),
    "_RNvMs_Nt_20p11scope_ebpf_common4nestNt_9NestState5drain": (("r1", 0, None),),
}

# Audited return taint per listed callee: normalized name -> whether
# the exit r0 may address caller memory (derive from an entry
# argument or from the callee's own r10 frame). Both walks consult
# this: an untainted return is fresh (a distinct call-site row
# under the engine's row model, never the queried begin row and
# never the caller's frame), so taint does not propagate through
# the call. Tainted or unlisted returns recurse into the pre-call
# arguments. Re-derived by the callee audit test alongside
# _CALLEE_BOUNDS.
_CALLEE_RETURN_TAINT = {
    "p11_read_ia32_arg": False,
    "p11_alias_scan": False,
    "p11_instance_entry": False,
    "p11_object_side_get": False,
    "_RNv_13p11scope_ebpf23object_record_entry_abi": False,
    "p11_decode_params": False,
    "_RINv_13p11scope_ebpf18decode_params_implKb0_EB2_": False,
    "_RINv_13p11scope_ebpf18decode_params_implKb1_EB2_": False,
    "_RNv_13p11scope_ebpf20capture_async_target": False,
    "p11_walk_template": False,
    "_RINv_13p11scope_ebpf18walk_template_implKb0_EB2_": False,
    "_RINv_13p11scope_ebpf18walk_template_implKb1_EB2_": False,
    "p11_walk_template_types": False,
    "_RINv_13p11scope_ebpf19walk_template_typesKb0_EB2_": False,
    "_RINv_13p11scope_ebpf19walk_template_typesKb1_EB2_": False,
    "_RNv_13p11scope_ebpf10scope_auth": False,
    "p11_alias_capacity": False,
    "p11_stable_cell": False,
    "p11_owner_lease": False,
    "p11_owner_refund": False,
    "_RINv_20p11scope_ebpf_common14object_capture25classify_derive_mechanismNt_13p11scope_ebpf9BpfReaderEB1n_": False,
    "_RNv_13p11scope_ebpf16object_emit_find": False,
    "_RNv_13p11scope_ebpf17async_get_id_fact": False,
    "_RNv_13p11scope_ebpf17object_marker_for": True,
    "_RNv_13p11scope_ebpf18object_fill_return": False,
    "p11_instance_coverage_cell": True,
    "p11_instance_scope_gap": False,
    "p11_object_fault": True,
    "p11_root_current_tag": False,
    "_RNv_13p11scope_ebpf16object_entry_kem": False,
    "_RNv_13p11scope_ebpf16object_tail_fill": False,
    "_RNv_13p11scope_ebpf16scope_flags_word": False,
    "_RNv_13p11scope_ebpf17object_entry_find": False,
    "_RNv_13p11scope_ebpf17object_fill_entry": False,
    "_RNv_13p11scope_ebpf19object_entry_derive": False,
    "_RNv_13p11scope_ebpf20object_entry_results": False,
    "_RINv_20p11scope_ebpf_common14object_capture17classify_get_slotQNt_13p11scope_ebpf9BpfReaderQNCNvB1g_26object_emit_get_attributes0EB1g_": False,
    "_RNv_13p11scope_ebpf26object_emit_get_attributes": False,
    "p11_owner_start_aggregate": False,
    "p11_request_cell": False,
    "p11_owner_start_get": False,
    "p11_instance_return": False,
    "p11_link_current_identity": False,
    "p11_journal_return": False,
    "p11_journal_side_lookup": False,
    "p11_owner_current": False,
    "p11_journal_reserve": False,
    "p11_journal_submit": False,
    "p11_journal_settle_finish": False,
    "p11_journal_settle_prepare": False,
    "p11_owner_start_begin": False,
    "p11_owner_start_remove": False,
    "p11_journal_returning": False,
    "p11_owner_start_remove_reason": False,
    "_RNv_13p11scope_ebpf15ordinary_return": False,
    "_RNv_13p11scope_ebpf10nest_entry": False,
    "_RNvMs_Nt_20p11scope_ebpf_common4nestNt_9NestState8on_entry": False,
    "_RNvMs_Nt_20p11scope_ebpf_common4nestNt_9NestState5drain": True,
}

# Audited owner manufacture per listed callee: normalized name ->
# whether the exit r0 may be an owned (START/begin-anchored) row.
# The owned walk consults this INSTEAD of frame taint: an audited
# cannot-return-owner call breaks owned taint, while begin/get
# results and unlisted/unknown calls are owned sources (tainted).
# Frame taint is not an owner proof (a fresh return can still be
# the queried begin row via the same map and key). Re-derived by
# the callee audit test alongside _CALLEE_BOUNDS.
_CALLEE_RETURN_OWNER = {
    "p11_read_ia32_arg": False,
    "p11_alias_scan": False,
    "p11_instance_entry": False,
    "p11_object_side_get": False,
    "_RNv_13p11scope_ebpf23object_record_entry_abi": False,
    "p11_decode_params": False,
    "_RINv_13p11scope_ebpf18decode_params_implKb0_EB2_": False,
    "_RINv_13p11scope_ebpf18decode_params_implKb1_EB2_": False,
    "_RNv_13p11scope_ebpf20capture_async_target": False,
    "p11_walk_template": False,
    "_RINv_13p11scope_ebpf18walk_template_implKb0_EB2_": False,
    "_RINv_13p11scope_ebpf18walk_template_implKb1_EB2_": False,
    "p11_walk_template_types": False,
    "_RINv_13p11scope_ebpf19walk_template_typesKb0_EB2_": False,
    "_RINv_13p11scope_ebpf19walk_template_typesKb1_EB2_": False,
    "_RNv_13p11scope_ebpf10scope_auth": False,
    "p11_alias_capacity": False,
    "p11_stable_cell": False,
    "p11_owner_lease": False,
    "p11_owner_refund": False,
    "_RINv_20p11scope_ebpf_common14object_capture25classify_derive_mechanismNt_13p11scope_ebpf9BpfReaderEB1n_": False,
    "_RNv_13p11scope_ebpf16object_emit_find": False,
    "_RNv_13p11scope_ebpf17async_get_id_fact": False,
    "_RNv_13p11scope_ebpf17object_marker_for": True,
    "_RNv_13p11scope_ebpf18object_fill_return": False,
    "p11_instance_coverage_cell": True,
    "p11_instance_scope_gap": False,
    "p11_object_fault": True,
    "p11_root_current_tag": False,
    "_RNv_13p11scope_ebpf16object_entry_kem": False,
    "_RNv_13p11scope_ebpf16object_tail_fill": False,
    "_RNv_13p11scope_ebpf16scope_flags_word": False,
    "_RNv_13p11scope_ebpf17object_entry_find": False,
    "_RNv_13p11scope_ebpf17object_fill_entry": False,
    "_RNv_13p11scope_ebpf19object_entry_derive": False,
    "_RNv_13p11scope_ebpf20object_entry_results": False,
    "_RINv_20p11scope_ebpf_common14object_capture17classify_get_slotQNt_13p11scope_ebpf9BpfReaderQNCNvB1g_26object_emit_get_attributes0EB1g_": False,
    "_RNv_13p11scope_ebpf26object_emit_get_attributes": False,
    "p11_owner_start_aggregate": False,
    "p11_request_cell": False,
    "p11_owner_start_get": True,
    "p11_instance_return": False,
    "p11_link_current_identity": False,
    "p11_journal_return": False,
    "p11_journal_side_lookup": False,
    "p11_owner_current": False,
    "p11_journal_reserve": False,
    "p11_journal_submit": False,
    "p11_journal_settle_finish": False,
    "p11_journal_settle_prepare": False,
    "p11_owner_start_begin": True,
    "p11_owner_start_remove": True,
    "p11_journal_returning": False,
    "p11_owner_start_remove_reason": False,
    "_RNv_13p11scope_ebpf15ordinary_return": True,
    "_RNv_13p11scope_ebpf10nest_entry": True,
    "_RNvMs_Nt_20p11scope_ebpf_common4nestNt_9NestState8on_entry": False,
    "_RNvMs_Nt_20p11scope_ebpf_common4nestNt_9NestState5drain": True,
}

# Audited return shape per listed callee: normalized name ->
# ("map-row", offs, map, nullable), ("arg", nums, nullable),
# ("stack",), ("map",), ("scalar",) or ("unknown",). The gated-word
# base classifier resolves nested r0 through this instead of
# treating every call result as unknown. Re-derived by the callee
# audit test alongside _CALLEE_BOUNDS.
_CALLEE_RETURN_SHAPE = {
    "p11_read_ia32_arg": ("unknown",),
    "p11_alias_scan": ("unknown",),
    "p11_instance_entry": ("scalar",),
    "p11_object_side_get": ("map-row", frozenset({0}), "OBJECT_START", True),
    "_RNv_13p11scope_ebpf23object_record_entry_abi": ("scalar",),
    "p11_decode_params": ("scalar",),
    "_RINv_13p11scope_ebpf18decode_params_implKb0_EB2_": ("scalar",),
    "_RINv_13p11scope_ebpf18decode_params_implKb1_EB2_": ("scalar",),
    "_RNv_13p11scope_ebpf20capture_async_target": ("map-row", frozenset({0}), None, False),
    "p11_walk_template": ("scalar",),
    "_RINv_13p11scope_ebpf18walk_template_implKb0_EB2_": ("scalar",),
    "_RINv_13p11scope_ebpf18walk_template_implKb1_EB2_": ("scalar",),
    "p11_walk_template_types": ("scalar",),
    "_RINv_13p11scope_ebpf19walk_template_typesKb0_EB2_": ("scalar",),
    "_RINv_13p11scope_ebpf19walk_template_typesKb1_EB2_": ("scalar",),
    "_RNv_13p11scope_ebpf10scope_auth": ("map-row", frozenset({0}), None, True),
    "p11_alias_capacity": ("scalar",),
    "p11_stable_cell": ("scalar",),
    "p11_owner_lease": ("scalar",),
    "p11_owner_refund": ("scalar",),
    "_RINv_20p11scope_ebpf_common14object_capture25classify_derive_mechanismNt_13p11scope_ebpf9BpfReaderEB1n_": ("scalar",),
    "_RNv_13p11scope_ebpf16object_emit_find": ("scalar",),
    "_RNv_13p11scope_ebpf17async_get_id_fact": ("scalar",),
    "_RNv_13p11scope_ebpf17object_marker_for": ("arg", (1,), True),
    "_RNv_13p11scope_ebpf18object_fill_return": ("scalar",),
    "p11_instance_coverage_cell": ("unknown",),
    "p11_instance_scope_gap": ("scalar",),
    "p11_object_fault": ("unknown",),
    "p11_root_current_tag": ("scalar",),
    "_RNv_13p11scope_ebpf16object_entry_kem": ("scalar",),
    "_RNv_13p11scope_ebpf16object_tail_fill": ("scalar",),
    "_RNv_13p11scope_ebpf16scope_flags_word": ("unknown",),
    "_RNv_13p11scope_ebpf17object_entry_find": ("scalar",),
    "_RNv_13p11scope_ebpf17object_fill_entry": ("scalar",),
    "_RNv_13p11scope_ebpf19object_entry_derive": ("scalar",),
    "_RNv_13p11scope_ebpf20object_entry_results": ("scalar",),
    "_RINv_20p11scope_ebpf_common14object_capture17classify_get_slotQNt_13p11scope_ebpf9BpfReaderQNCNvB1g_26object_emit_get_attributes0EB1g_": ("scalar",),
    "_RNv_13p11scope_ebpf26object_emit_get_attributes": ("scalar",),
    "p11_owner_start_aggregate": ("scalar",),
    "p11_request_cell": ("unknown",),
    "p11_owner_start_get": ("map-row", frozenset({0}), "START", True),
    "p11_instance_return": ("scalar",),
    "p11_link_current_identity": ("scalar",),
    "p11_journal_return": ("scalar",),
    "p11_journal_side_lookup": ("map-row", frozenset({0}), "JOURNAL_START", True),
    "p11_owner_current": ("map",),
    "p11_journal_reserve": ("map",),
    "p11_journal_submit": ("scalar",),
    "p11_journal_settle_finish": ("scalar",),
    "p11_journal_settle_prepare": ("scalar",),
    "p11_owner_start_begin": ("map-row", frozenset({0}), "START", True),
    "p11_owner_start_remove": ("scalar",),
    "p11_journal_returning": ("scalar",),
    "p11_owner_start_remove_reason": ("scalar",),
    "_RNv_13p11scope_ebpf15ordinary_return": ("map-row", frozenset({0}), None, True),
    "_RNv_13p11scope_ebpf10nest_entry": ("scalar",),
    "_RNvMs_Nt_20p11scope_ebpf_common4nestNt_9NestState8on_entry": ("scalar",),
    "_RNvMs_Nt_20p11scope_ebpf_common4nestNt_9NestState5drain": ("unknown",),
}

# Audited gated-word write per listed callee: normalized name ->
# whether the body may write a START +0x100 word through a
# non-argument channel (map, owned or unresolvable base, nested
# gated callee, or START update without NOEXIST create-only
# semantics). Arg-channeled writes stay caller-side. A True entry
# (or an unlisted callee) clobbers at call sites unless the bits
# are re-established after the call. Re-derived by the callee
# audit test alongside _CALLEE_BOUNDS.
_CALLEE_GATED = {
    "p11_read_ia32_arg": False,
    "p11_alias_scan": False,
    "p11_instance_entry": False,
    "p11_object_side_get": False,
    "_RNv_13p11scope_ebpf23object_record_entry_abi": False,
    "p11_decode_params": False,
    "_RINv_13p11scope_ebpf18decode_params_implKb0_EB2_": False,
    "_RINv_13p11scope_ebpf18decode_params_implKb1_EB2_": False,
    "_RNv_13p11scope_ebpf20capture_async_target": False,
    "p11_walk_template": False,
    "_RINv_13p11scope_ebpf18walk_template_implKb0_EB2_": False,
    "_RINv_13p11scope_ebpf18walk_template_implKb1_EB2_": False,
    "p11_walk_template_types": False,
    "_RINv_13p11scope_ebpf19walk_template_typesKb0_EB2_": False,
    "_RINv_13p11scope_ebpf19walk_template_typesKb1_EB2_": False,
    "_RNv_13p11scope_ebpf10scope_auth": False,
    "p11_alias_capacity": False,
    "p11_stable_cell": False,
    "p11_owner_lease": False,
    "p11_owner_refund": False,
    "_RINv_20p11scope_ebpf_common14object_capture25classify_derive_mechanismNt_13p11scope_ebpf9BpfReaderEB1n_": False,
    "_RNv_13p11scope_ebpf16object_emit_find": False,
    "_RNv_13p11scope_ebpf17async_get_id_fact": False,
    "_RNv_13p11scope_ebpf17object_marker_for": False,
    "_RNv_13p11scope_ebpf18object_fill_return": False,
    "p11_instance_coverage_cell": False,
    "p11_instance_scope_gap": False,
    "p11_object_fault": False,
    "p11_root_current_tag": False,
    "_RNv_13p11scope_ebpf16object_entry_kem": False,
    "_RNv_13p11scope_ebpf16object_tail_fill": False,
    "_RNv_13p11scope_ebpf16scope_flags_word": False,
    "_RNv_13p11scope_ebpf17object_entry_find": False,
    "_RNv_13p11scope_ebpf17object_fill_entry": False,
    "_RNv_13p11scope_ebpf19object_entry_derive": False,
    "_RNv_13p11scope_ebpf20object_entry_results": False,
    "_RINv_20p11scope_ebpf_common14object_capture17classify_get_slotQNt_13p11scope_ebpf9BpfReaderQNCNvB1g_26object_emit_get_attributes0EB1g_": False,
    "_RNv_13p11scope_ebpf26object_emit_get_attributes": False,
    "p11_owner_start_aggregate": False,
    "p11_request_cell": False,
    "p11_owner_start_get": False,
    "p11_instance_return": False,
    "p11_link_current_identity": False,
    "p11_journal_return": False,
    "p11_journal_side_lookup": False,
    "p11_owner_current": False,
    "p11_journal_reserve": False,
    "p11_journal_submit": False,
    "p11_journal_settle_finish": False,
    "p11_journal_settle_prepare": False,
    "p11_owner_start_begin": False,
    "p11_owner_start_remove": False,
    "p11_journal_returning": False,
    "p11_owner_start_remove_reason": False,
    "_RNv_13p11scope_ebpf15ordinary_return": False,
    "_RNv_13p11scope_ebpf10nest_entry": False,
    "_RNvMs_Nt_20p11scope_ebpf_common4nestNt_9NestState8on_entry": False,
    "_RNvMs_Nt_20p11scope_ebpf_common4nestNt_9NestState5drain": False,
}


def _normalize_callee(target):
    """Strip v0 crate hashes so both objects key identically.

    Leading and every inner `Nt<HASH>_` crate hash go; only
    build-unique hashes are removed, never path segments, so
    distinct functions can never merge (same path from two builds
    is exactly what must key together).
    """
    out = re.sub(r"^_(RINv|RNv)[A-Za-z0-9]+_(\d)", r"_\1_\2", target)
    return re.sub(r"(Nt)[A-Za-z0-9]+_(?=\d)", r"\1_", out)


def _transfer_mem_write(text):
    """Single memory-write classifier for transfer dispatch.

    Every instruction line goes through here before any
    register/ALU fallback. None for non-writes (register
    ops, loads, control, calls); ("store", width, base,
    sign, offset, src) for a parsed store (width/src mirror
    STORE groups); ("atomic", width, base, sign, offset,
    dst) for a parsed read-modify-write; dst is the result
    reg or None. Atomics come ONLY from the explicit
    allowlist grammars (LOCK_ATOMIC with +=, &=, |=, ^=),
    CMPXCHG_ATOMIC/XCHG_ATOMIC with exact arity,
    FETCH_ATOMIC with fetch_add/and/or/xor verbs):
    ("unknown", dst) for anything else memory-shaped
    (xadd spellings, malformed stores/locks, unknown
    verbs, smuggled substrings). This is the one place
    instruction spelling is read for write dispatch;
    transfers branch on its result.
    """
    if LOAD.fullmatch(text):
        return None
    store = STORE.fullmatch(text)
    if store:
        return ("store", store[1], store[2], store[3], store[4],
                store[5])
    lock = LOCK_ATOMIC.fullmatch(text)
    if lock:
        return ("atomic", lock[1], lock[2], lock[3], lock[4],
                None)
    exchange = CMPXCHG_ATOMIC.fullmatch(text) or XCHG_ATOMIC.fullmatch(text)
    if exchange:
        return ("atomic", exchange[2], exchange[3], exchange[4],
                exchange[5], exchange[1])
    fetch = FETCH_ATOMIC.fullmatch(text)
    if fetch:
        return ("atomic", fetch[3], fetch[4], fetch[5], fetch[6],
                fetch[1])
    if "*(" in text or "atomic" in text or "xadd" in text or "xchg" in text \
            or text.lstrip().startswith("lock "):
        dst = re.match(r"([rw]\d+)\s", text)
        return ("unknown", dst[1] if dst else None)
    return None


def _product_mem_write(text):
    """Memory-write target of one instruction, if any.

    None for non-writes (register ops, loads, control, calls);
    ("r10",) for a direct r10 store (precise syntactic path);
    ("resolve", base, sign, offset, width) for any other parsed
    memory write (non-r10 store, lock/atomic, cmpxchg/xchg);
    ("unknown",) for memory-shaped text that does not parse.
    A thin map over _transfer_mem_write (the single
    classifier); proof consumers keep this shape.
    """
    mem = _transfer_mem_write(text)
    if mem is None:
        return None
    if mem[0] == "unknown":
        return ("unknown",)
    kind, width, base, sign, off, _extra = mem
    if kind == "store" and base == "10":
        return ("r10",)
    return ("resolve", base, sign, off, int(width) // 8)


def _may_hold(consumer, facts, ref, pc, is_target, _seen=None, _returns=None,
              _returns_ok=False, _owned_calls=False):
    """Whether reg may hold a target pointer at pc.

    Taint analysis with r10 copies and present target facts as
    sources: is_target(fact) decides present facts: True (tainted),
    False (clean) or None (undecided: search reaching definitions
    as if absent). r10 counts as ("stack", 0). Constants, helper
    results and uninitialized entry values are clean (ABI scalars,
    map pointers, other frames, or uninitialized stack the
    verifier forbids dereferencing); plain moves and ALU recurse
    into the source value. Internal calls recurse into every
    pre-call argument (callees cannot manufacture this frame's
    pointers: the kernel verifier tags stack pointers per frame
    and confines r10 arithmetic to the callee's own frame, so only
    passed pointers carry over), except listed callees with an
    audited untainted return when _returns_ok consults the return
    table; under _owned_calls the call rule is instead
    owner-typed: begin/get results and unlisted/unknown calls are
    owned sources (tainted), and only an audited
    cannot-return-owner summary breaks the taint (frame taint is
    not consulted: a fresh return can still be the queried begin
    row via the same map and key). Loads recurse into the spilled
    slot's reaching stores. Revisits cut cycles: circulating
    values are seeded by the analyzed non-cyclic entries and
    uninitialized reads, so a revisit adds no new taint. ALU
    recurses into both inputs: either may carry the pointer.
    Results memoize per consumer, bounded by its lifetime like the
    reachability cache; the facts identity is rechecked on every
    hit so a reused id can never serve a stale answer. Memoized
    answers also assume the consulted return table: never mutate
    the table under a live consumer (tests use a fresh consumer
    per table). A state budget caps each top-level query;
    exhaustion fails closed.
    """
    tag = getattr(is_target, "_tag", is_target.__name__)
    if _seen is None:
        cache = consumer.__dict__.setdefault("_may_hold_cache", {})
        hit = cache.get((ref, pc, tag))
        if hit is not None and hit[0] is facts:
            return hit[1]
        answer = _may_hold(consumer, facts, ref, pc, is_target,
                            _seen={"__budget__": 4000}, _returns=_returns,
                            _returns_ok=_returns_ok, _owned_calls=_owned_calls)
        cache[(ref, pc, tag)] = (facts, answer)
        return answer
    seen = _seen

    def visit(r, p):
        # Cycle cuts namespace by query target: same-target revisits
        # add no new taint, while other targets' keys stay invisible
        # (sharing them would conflate answers across questions).
        key = ("reg", tag, r, p)
        if key in seen:
            return False
        if seen["__budget__"] <= 0:
            return True
        seen["__budget__"] -= 1
        seen[key] = True
        fact = ("stack", 0) if r == "r10" else facts.get(p, {}).get(r)
        if fact is not None:
            decision = is_target(fact)
            if decision is not None:
                return decision
        digits = r[1:]
        writes = [wpc for wpc, wtext in consumer.insns
                  if _writes_reg(wtext, digits)
                  or (int(digits) <= 5 and wtext.startswith("call "))]
        for wpc in writes:
            if wpc == p:
                continue
            mid = [s for s in consumer.graph.get(wpc, []) if s != wpc]
            if p not in _creach(consumer, mid, blocked=set(writes) - {wpc, p}):
                continue
            wtext = consumer.text[wpc]
            if wtext.startswith("call "):
                if wpc in consumer.helper:
                    if _owned_calls and wtext in ("call 0x1", "call 0x9c",
                                                  "call 0x9e") \
                            and not _lookup_result_clean(facts, wpc):
                        return True
                    continue
                if _owned_calls:
                    target = consumer.calls.get(wpc, "")
                    if target in ("p11_owner_start_begin", "p11_owner_start_get"):
                        return True
                    if _returns is None or _returns.get(_normalize_callee(target), True):
                        return True
                    continue
                if _returns_ok and _returns is not None \
                        and _returns.get(_normalize_callee(consumer.calls.get(wpc, ""))) is False:
                    continue
                for arg in ("r1", "r2", "r3", "r4", "r5"):
                    if visit(arg, wpc):
                        return True
                continue
            if re.fullmatch(r"[rw]\d+ = -?0x[0-9a-f]+( ll)?", wtext):
                continue
            narrow = re.fullmatch(r"[rw]\d+ &= (-?0x[0-9a-f]+)(?: ll)?", wtext)
            if narrow and 0 <= int(narrow[1], 16) < 1 << 32:
                # Masking below 2^32 destroys pointer-ness: the masked
                # value is a small scalar, never a live frame, map or
                # row address (masks at or above 2^32, including
                # negatives, still recurse).
                continue
            mov = re.fullmatch(r"([rw]\d+) = ([rw]\d+)", wtext)
            if mov:
                if visit(reg(mov[2]), wpc):
                    return True
                continue
            alu = re.fullmatch(
                r"([rw]\d+) (?:\+=|-=|\*=|/=|%=|&=|\|=|\^=|<<=|>>=|s>>=|s\*=|s/=|s%=) "
                r"([rw]\d+|-?0x[0-9a-f]+)(?: ll)?",
                wtext)
            if alu:
                if visit(r, wpc):
                    return True
                if alu[2][0] in "rw" and visit(reg(alu[2]), wpc):
                    return True
                continue
            load = LOAD.fullmatch(wtext)
            if load and load[3] == "10":
                if slot_content(int(load[5], 16) * (1 if load[4] == "+" else -1),
                                 wpc):
                    return True
                continue
            return True
        return False

    def slot_content(slot, loadpc):
        """Whether the slot value read at loadpc may hold a target.

        Only writes that may reach the load are considered (call
        and overlapping kills ignored: still an
        over-approximation); anything else cannot affect the
        loaded value. Same-slot stores contribute only when
        last-live (reaching definitions: a store overwritten on
        every path before the load never flows here).
        """
        key = ("slot", tag, slot, loadpc)
        if key in seen:
            return False
        if seen["__budget__"] <= 0:
            return True
        seen["__budget__"] -= 1
        seen[key] = True
        exact = set()
        for q, text in consumer.insns:
            store = STORE.fullmatch(text or "")
            if store and store[2] == "10" and store[1] == "64" \
                    and int(store[4], 16) * (1 if store[3] == "+" else -1) == slot \
                    and loadpc in _creach(consumer, [q]):
                exact.add(q)
        for q, text in consumer.insns:
            store = STORE.fullmatch(text or "")
            if store and store[2] == "10":
                width, off = int(store[1]) // 8, \
                    int(store[4], 16) * (1 if store[3] == "+" else -1)
                if off == slot and width == 8 and q in exact:
                    succs = [s for s in consumer.graph.get(q, []) if s != q]
                    if loadpc not in _creach(consumer, succs, blocked=exact - {q}):
                        continue
                    src = re.fullmatch(r"([rw])(\d+)", store[5] or "")
                    if src and visit("r" + src[2], q):
                        return True
                # Constant sources contribute data; partial writes
                # destroy pointer-ness (verifier marks the slot
                # miscellaneous scalar on partial overwrite).
                continue
            mem = _product_mem_write(text or "")
            if mem is None or mem[0] == "r10":
                continue
            if loadpc not in _creach(consumer, [q]):
                continue
            if mem[0] == "unknown":
                return True
            _tag, mbase, sign, off, width = mem
            # Shared seen: keys namespace by target, so the nested
            # stack query cannot conflate this walk's cuts, while the
            # shared budget still bounds mutual recursion.
            resolved = _resolve_mem_base(consumer, facts, mbase, q, seen)
            if resolved[0] == "unknown":
                # Unresolvable base may hit the slot, so the stored
                # value decides (least-fixpoint: a clean value cannot
                # taint, since surviving old content is covered by the
                # reaching stores; read-modify-write reads the old
                # value and always poisons).
                if store is None:
                    return True
                src = re.fullmatch(r"([rw])(\d+)", store[5] or "")
                if src and visit("r" + src[2], q):
                    return True
                continue
            if resolved[0] != "stack":
                continue
            o = resolved[1] + int(off, 16) * (1 if sign == "+" else -1)
            if o >= slot + 8 or slot >= o + width:
                continue
            if not store or store[1] != "64" or o != slot:
                # Partial overlap destroys pointer-ness except for
                # atomic read-modify-write, whose result is unknown.
                atom = text.lstrip().startswith("lock ") or "cmpxchg" in text \
                    or "xchg" in text or "atomic" in text or "xadd" in text
                if atom:
                    return True
                continue
            src = re.fullmatch(r"([rw])(\d+)", store[5] or "")
            if src and visit("r" + src[2], q):
                return True
        return False

    return visit(ref, pc)


def _stack_target(fact):
    """Three-valued stack-pointer test for one present fact."""
    if fact[0] == "stack":
        return True
    # Proven scalars and disjoint domains (mirrors owned_target):
    # words are never frame pointers; every ("result", ...) shape
    # is a map value.
    if fact[0] in ("map", "constant", "finite", "owned", "context", "event",
                   "descriptor", "side", "function_value", "external_key",
                   "object_descriptor", "field", "object_field", "scalar",
                   "result", "stored_flag", "stored_flag_masked",
                   "switch_flag", "scope_flags", "scope_flags_masked"):
        return False
    return None


def _may_hold_stack_ptr(consumer, facts, reg, pc, _seen=None):
    """Whether reg may hold an r10-derived pointer at pc.

    Consults _CALLEE_RETURN_TAINT at internal calls: a listed
    untainted return is fresh (never arg- or own-frame-derived),
    so it cannot address the caller's frame.
    """
    return _may_hold(consumer, facts, reg, pc, _stack_target, _seen,
                     _returns=_CALLEE_RETURN_TAINT, _returns_ok=True)


def _may_hold_owned(consumer, facts, reg, pc, begin, _seen=None):
    """Whether reg may hold an owned-row pointer (begin, or any owner).

    Call results consult _CALLEE_RETURN_OWNER (never frame taint):
    begin/get manufacture owner rows, unlisted calls may, and only
    an audited cannot-return-owner summary breaks the taint.
    """
    def owned_target(fact):
        if fact[0] == "owned" and (begin is None or fact[1] == begin):
            return True
        if fact[0] == "result":
            # Map-aware: a lookup result may hold owned rows
            # unless its map is proven clean (copies and spills
            # inherit through this rule).
            return not _lookup_result_clean(facts, fact[1])
        # Proven scalars and disjoint domains: descriptor/object
        # fields, scalar payloads and loaded/masked flag words are
        # words, never rows.
        if fact[0] in ("map", "constant", "finite", "stack", "context", "event",
                       "descriptor", "side", "function_value", "external_key",
                       "object_descriptor", "field", "object_field", "scalar",
                       "stored_flag", "stored_flag_masked",
                       "switch_flag", "scope_flags", "scope_flags_masked"):
            return False
        return None
    owned_target._tag = ("owned", begin)
    return _may_hold(consumer, facts, reg, pc, owned_target, _seen,
                     _returns=_CALLEE_RETURN_OWNER, _returns_ok=True,
                     _owned_calls=True)


def _reaching_defs(consumer, reg, pc):
    """Instructions that may define reg on a path to pc.

    Writers of the register plus every call for r0-r5 (calls
    clobber the argument registers); a writer counts when pc is
    forward-reachable from its non-self successors without passing
    another writer. Shared by the single-step offset helpers and
    the unknown-base helper scan so all three agree on the def
    set by construction.
    """
    digits = reg[1:]
    writes = [wpc for wpc, wtext in consumer.insns
              if _writes_reg(wtext, digits)
              or (int(digits) <= 5 and wtext.startswith("call "))]
    return [wpc for wpc in writes
            if pc in _creach(consumer, [s for s in consumer.graph.get(wpc, []) if s != wpc],
                             blocked=set(writes) - {wpc, pc})]


def _owned_arg_offset_single_step(consumer, facts, reg, pc):
    """Owned offset of reg at pc via one reaching definition.

    ("owned", K) names an owned row plus byte offset; ("disjoint",)
    proves a non-owned domain; ("unknown",) covers everything else.
    Reads present facts only: the call-site fact, the single
    successor-post fact, or one `+=`/`-=`/mov def composed with its
    present pre-fact through capture_pointer (the engine's own
    transfer, reused, never reimplemented). Multiple defs, absent
    pres, calls, loads past the post-fact, and any other shape fail
    closed to unknown. One level, no recursion, no fixpoint: this
    deliberately stops where a general offset tracker would start.
    """
    fact = facts.get(pc, {}).get(reg)
    if fact is not None:
        return ("owned", fact[2]) if fact[0] == "owned" else ("disjoint",)
    defs = _reaching_defs(consumer, reg, pc)
    if len(defs) != 1:
        return ("unknown",)
    (dpc,) = defs
    succ = [s for s in consumer.graph.get(dpc, []) if s != dpc]
    if len(succ) == 1:
        post = facts.get(succ[0], {}).get(reg)
        if post is not None:
            return ("owned", post[2]) if post[0] == "owned" else ("disjoint",)
    text = consumer.text[dpc]
    alu = re.fullmatch(r"[rw]\d+ ([+-])= (-?0x[0-9a-f]+)", text or "")
    if alu:
        pre = facts.get(dpc, {}).get(reg)
        if pre is not None and pre[0] == "owned":
            delta = int(alu[2], 16) * (1 if alu[1] == "+" else -1)
            return ("owned", capture_pointer(pre, delta)[2])
        return ("unknown",)
    mov = re.fullmatch(r"[rw]\d+ = ([rw])(\d+)", text or "")
    if mov:
        pre = facts.get(dpc, {}).get("r" + mov[2])
        if pre is None:
            return ("unknown",)
        return ("owned", pre[2]) if pre[0] == "owned" else ("disjoint",)
    return ("unknown",)


def _result_offset_single_step(consumer, facts, reg, pc):
    """Lookup-result offset of reg at pc via one reaching definition.

    ("result", site, off) names a map-value base plus byte offset;
    ("unknown",) covers everything else. A present precise
    ("result", site) fact is its lookup base plus zero; a present
    diluted ("result", "map") fact and an absent fact walk the
    single reaching def: a helper-lookup def is its own exact base,
    one `+=`/`-=`/mov def composes with its present precise
    pre-fact. Multiple defs, absent/diluted pres, non-lookup calls
    and any other shape fail closed to unknown. One level, no
    recursion, no fixpoint: the owned single-step pattern reused for
    the result domain (the engine forgets result offsets at `+=` and
    joins, so a diluted fact must re-resolve here or stay unknown).
    """
    fact = facts.get(pc, {}).get(reg)
    if fact is not None and fact != ("result", "map"):
        if fact[0] == "result" and isinstance(fact[1], int):
            return ("result", fact[1], 0)
        return ("unknown",)
    defs = _reaching_defs(consumer, reg, pc)
    if len(defs) != 1:
        return ("unknown",)
    (dpc,) = defs
    succ = [s for s in consumer.graph.get(dpc, []) if s != dpc]
    if len(succ) == 1:
        post = facts.get(succ[0], {}).get(reg)
        if post is not None and post != ("result", "map"):
            if post[0] == "result" and isinstance(post[1], int):
                return ("result", post[1], 0)
            return ("unknown",)
    text = consumer.text[dpc]
    if reg == "r0" and text == "call 0x1" and dpc in consumer.helper:
        return ("result", dpc, 0)
    alu = re.fullmatch(r"[rw]\d+ ([+-])= (-?0x[0-9a-f]+)", text or "")
    if alu:
        pre = facts.get(dpc, {}).get(reg)
        if pre is not None and pre[0] == "result" and isinstance(pre[1], int):
            delta = int(alu[2], 16) * (1 if alu[1] == "+" else -1)
            return ("result", pre[1], delta)
        return ("unknown",)
    mov = re.fullmatch(r"[rw]\d+ = ([rw])(\d+)", text or "")
    if mov:
        pre = facts.get(dpc, {}).get("r" + mov[2])
        if pre is not None and pre[0] == "result" and isinstance(pre[1], int):
            return ("result", pre[1], 0)
        return ("unknown",)
    return ("unknown",)


def _stack_rooted_single_step(consumer, facts, reg, pc):
    """Whether reg at pc derives from r10 via one reaching definition.

    ("stack-rooted",) proves the value is an r10 computation (any
    offset, even dynamic: the verifier bounds the dereference into
    the callee's own frame, which is disjoint from map rows);
    ("unknown",) covers everything else. A present stack fact is
    rooted; otherwise the single reaching def decides: any ALU
    assignment over a present stack pre-fact, or a mov from a
    present stack fact (r10 itself seeds ("stack", 0)). Multiple
    defs, absent/non-stack pres, loads, calls and any other shape
    fail closed to unknown. One level, no recursion, no fixpoint:
    the owned single-step pattern reused for the frame domain.
    """
    fact = facts.get(pc, {}).get(reg)
    if fact is not None:
        return ("stack-rooted",) if fact[0] == "stack" else ("unknown",)
    defs = _reaching_defs(consumer, reg, pc)
    if len(defs) != 1:
        return ("unknown",)
    (dpc,) = defs
    text = consumer.text[dpc]
    if re.fullmatch(r"[rw]\d+ \S+= .+", text or ""):
        pre = facts.get(dpc, {}).get(reg)
        if pre is not None and pre[0] == "stack":
            return ("stack-rooted",)
        return ("unknown",)
    mov = re.fullmatch(r"[rw]\d+ = ([rw])(\d+)", text or "")
    if mov:
        pre = facts.get(dpc, {}).get("r" + mov[2])
        if pre is not None and pre[0] == "stack":
            return ("stack-rooted",)
        return ("unknown",)
    return ("unknown",)


# Helper results for the gated-word base classifier: map lookup
# yields the looked-up row, task helpers yield task memory, reserve
# yields event memory (all disjoint from START rows); every other
# listed helper yields a scalar status (unreferenceable). Unknown
# IDs fail closed. Buffer helpers share the scalar result (their
# destination is classified separately by the caller).
_GATED_HELPER_CLASS = {
    "call 0x1": "lookup",
    "call 0x9c": "clean-map",
    "call 0x9e": "clean-map",
    "call 0x83": "clean-map",
}
_GATED_SCALAR_HELPERS = frozenset({
    "call 0x2", "call 0x3", "call 0x4", "call 0x5", "call 0xe",
    "call 0x25", "call 0x2e", "call 0x50", "call 0x70", "call 0x71",
    "call 0x72", "call 0x73", "call 0x78", "call 0x82", "call 0x84",
    "call 0x85", "call 0xae", "call 0xc",
})

# Argument seeds for context decoding (mirrors the audit seeding).
_ARG_STRIDE = 1048576
_CLASSIFY_MAX_DEPTH = 8

# Facts naming non-START memory (clean arms) and scalar words
# (dead arms: unreferenceable).
_GATED_CLEANMAP_FACTS = frozenset({
    "map", "descriptor", "side", "event", "function_value",
    "object_descriptor", "external_key",
})

# Maps proven to hold no owned rows. Owned rows are START map
# entries by construction: (owned,) facts are manufactured
# only by p11_owner_start_begin/get r0-installs, and those
# callees touch START alone among row maps (pinned lookup
# and NOEXIST-update inventory). Every other named map is a
# distinct object holding non-row values, by category:
# - counters/config/filters/state: scalar and flag values
#   (COUNTERS, CONFIG, STATS, RV_COUNTS, PRODUCED,
#   PAUSE_PIDS, PID_FILTER, PID_START_TICK, CGROUP_FILTER,
#   SLOT_COUNT_ONLY, STACK_GUARD, STOP_GATE, TAIL_CALLS,
#   PAIR_CALLS, DISCOVERY, DISCOVERY_STATE);
# - descriptors/shapes: typed descriptor records, never rows
#   (DESCRIPTORS, OBJECT_DESCRIPTORS, MECH_SHAPE,
#   ATTR_BOOL_BITS, OBJECT_ZERO, ASYNC_FUNCTIONS);
# - events/evidence: ring and event records
#   (EVENTS, EVIDENCE);
# - start/lifecycle state: start records, not (owned,) rows,
#   which live only in START (OBJECT_START, EVIDENCE_START,
#   INSTANCE_START, JOURNAL_START, JOURNAL_CLASSES,
#   JOURNAL_CTL, JOURNAL_MARKER_CTL).
# START itself, unresolved ".maps", and any unlisted name are
# NOT clean: lookups there may hold owned rows (fail closed).
# The relocation inventory test pins this set; a new map
# fails loudly until classified.
_CLEAN_NON_ROW_MAPS = frozenset({
    "ASYNC_FUNCTIONS", "ATTR_BOOL_BITS", "CGROUP_FILTER", "CONFIG",
    "COUNTERS", "DESCRIPTORS", "DISCOVERY", "DISCOVERY_STATE",
    "EVENTS", "EVIDENCE", "EVIDENCE_START", "INSTANCE_START",
    "INTERNAL", "JOURNAL_CLASSES", "JOURNAL_CTL", "JOURNAL_MARKER_CTL",
    "JOURNAL_START", "MECH_SHAPE", "NEST", "OBJECT_DESCRIPTORS",
    "OBJECT_START", "OBJECT_ZERO", "PAIR_CALLS", "PAUSE_PIDS",
    "PID_FILTER", "PID_START_TICK", "PRODUCED", "RV_COUNTS",
    "SLOT_COUNT_ONLY", "SLOT_OBJECT", "STACK_GUARD", "STATS", "STOP_GATE",
    "TAIL_CALLS",
})
# v081 double-count maps, classified: NEST holds per-thread nesting
# frames (slots/objects/flags), INTERNAL holds suppressed-call
# counters, SLOT_OBJECT holds dense object ids. All plain data;
# none holds owned (START) rows.
_GATED_SCALAR_FACTS = frozenset({
    "constant", "finite", "scalar", "pid_tgid", "ktime_ns", "cookie",
    "low", "high", "low_shifted", "seed_value", "selector",
    "stored_flag", "stored_flag_masked", "switch_flag",
    "scope_flags", "scope_flags_masked", "field", "object_field",
    "insert_result", "string_result", "read_result",
})


def _decode_arg_num(fact):
    """Entry-arg number for a context fact, or None if unattributable."""
    if fact[0] != "context" or not isinstance(fact[1], int):
        return None
    for n in range(0, 6):
        if abs(fact[1] - _ARG_STRIDE * n) < _ARG_STRIDE // 2:
            return n
    return None


def _lookup_map_name(facts, site):
    """Named map behind a lookup site, or None if unresolved."""
    r1 = facts.get(site, {}).get("r1") if isinstance(site, int) else None
    if r1 is not None and r1[0] == "map" and isinstance(r1[1], str) and r1[1] != ".maps":
        return r1[1]
    return None


def _lookup_result_clean(facts, site):
    """Whether a lookup result provably holds no owned rows.

    True only for a resolved site whose map is on the proven
    clean-map allowlist. START, unresolved sites, ".maps",
    joined/diluted forms, and unlisted names all fail closed
    (may hold owned rows).
    """
    if not isinstance(site, int):
        return False
    return _lookup_map_name(facts, site) in _CLEAN_NON_ROW_MAPS


def _classify_base(consumer, facts, ref, pc, width, store_off, shapes,
                   may_args=None):
    """Classify a memory-write base against the gated word.

    Returns ("clean", reasons), ("caller-side", args, reasons) or
    ("gated", reasons). Arms enumerate every reaching definition
    (bounded def sets, mov/ALU/spill chains to depth 8 with a
    per-path visited set, no fixpoint, no memo): result rows resolve
    their lookup offset, stack roots clear by frame disjointness,
    task/event and proven-clean-map rows clear by map, scalars are dead
    arms, and anything unresolvable fails closed to gated. A
    shape-preserving load/op/store triple clears first
    (map-independent). Arg arms stay caller-side (the caller checks
    its bounds tables) and must agree with the may-args callback
    when given. All-dead verdicts clear only unreachable stores.
    """
    reasons = []
    text = consumer.text.get(pc, "") or ""
    # Shape bypass (map-independent) only on a provable offset-0
    # base: the predicate anchors bit 8 at base+0x101, which names
    # the gated word only when base is the row itself.
    base = facts.get(pc, {}).get(ref)
    num = _decode_arg_num(base) if base is not None and base[0] == "context" else None
    anchored = base is not None and (
        (base[0] == "result" and isinstance(base[1], int))
        or (base[0] == "owned" and base[2] == 0)
        or (num is not None and base[1] == _ARG_STRIDE * num))
    if anchored and STORE.fullmatch(text) and _bit8_shape_holds(consumer, pc):
        return ("clean", ["shape-preserving"])
    arms = _classify_arms(consumer, facts, ref, pc, shapes, 0, frozenset(), True)
    arms = _resolve_cycles(arms)
    clean = True
    args = set()
    for arm in arms:
        if arm[0] in ("stack", "map", "dead"):
            continue
        if arm[0] == "arg":
            args.add(arm[1])
            continue
        if arm[0] == "unknown":
            reasons.append(f"{ref}@{pc}: unknown arm")
            clean = False
            continue
        if arm[0] == "owned":
            for off in arm[2]:
                total = off + store_off
                if total < 0 or total + width > 0x204 or \
                        not (total >= 0x104 or 0x100 >= total + width):
                    reasons.append(f"{ref}@{pc}: gated owned off={total:#x}")
                    clean = False
            continue
        _, amap, offs = arm
        if offs is None:
            # Dynamic offset through a row: the map alone decides,
            # and only a proven-clean allowlist map clears.
            if amap in _CLEAN_NON_ROW_MAPS:
                reasons.append(f"{ref}@{pc}: dynamic but map {amap}")
                continue
            reasons.append(f"{ref}@{pc}: gated dynamic map={amap}")
            clean = False
            continue
        for off in offs:
            total = off + store_off
            if total < 0 or total + width > 0x204:
                if amap in _CLEAN_NON_ROW_MAPS:
                    reasons.append(f"{ref}@{pc}: range but map {amap}")
                    continue
                reasons.append(f"{ref}@{pc}: gated range off={total:#x} map={amap}")
                clean = False
                continue
            if total >= 0x104 or 0x100 >= total + width:
                continue
            if amap in _CLEAN_NON_ROW_MAPS:
                reasons.append(f"{ref}@{pc}: overlap but map {amap}")
                continue
            reasons.append(f"{ref}@{pc}: gated overlap off={total:#x} map={amap}")
            clean = False
    if not clean:
        return ("gated", reasons)
    if args:
        if may_args is not None:
            have = set(may_args(consumer, facts, ref, pc))
            if not set(args) <= have:
                return ("gated", [f"{ref}@{pc}: arg arms {sorted(args)} exceed may-args {sorted(have)}"])
        return ("caller-side", tuple(sorted(args)), reasons)
    if arms and all(a[0] == "dead" for a in arms):
        entry = consumer.insns[0][0]
        if pc in _creach(consumer, [entry]):
            return ("gated", [f"{ref}@{pc}: reachable dead base"])
        return ("clean", ["unreachable dead base"])
    return ("clean", reasons)


def _classify_arms(consumer, facts, ref, pc, shapes, depth, seen, pure):
    """Arm set for (ref, pc): row/stack/arg/owned/map/dead/unknown/cycle.

    Cycle revisits return a ("cycle", pure) marker instead of
    unknown: pure mov/ALU/spill iteration preserves the entry
    channel, resolved by _resolve_cycles at the top level.
    """
    if depth > _CLASSIFY_MAX_DEPTH:
        return (("unknown",),)
    if (ref, pc) in seen:
        return (("cycle", pure),)
    fact = facts.get(pc, {}).get(ref)
    if fact is not None and fact != ("result", "map"):
        return _classify_present(consumer, facts, ref, pc, fact, shapes)
    out = set()
    defs = _reaching_defs(consumer, ref, pc)
    if not defs:
        return (("unknown",),)
    seen = seen | {(ref, pc)}
    for dpc in defs:
        out.update(_classify_def(consumer, facts, ref, pc, dpc, shapes,
                                 depth, seen, pure))
    return tuple(sorted(out, key=repr))


def _resolve_cycles(arms):
    """Map pure cycle markers onto the entry arms.

    A pure cycle iterates its entry value through mov/ALU/spill
    only: arg/stack/map/dead channels persist, row offsets go
    dynamic (map-gated), owned goes dynamic (gated). Impure cycles
    (calls, heap loads) fail closed to unknown.
    """
    markers = [a for a in arms if a[0] == "cycle"]
    if not markers:
        return arms
    entry = [a for a in arms if a[0] != "cycle"]
    if any(not pure for _, pure in markers) or not entry:
        return tuple(sorted(entry + [("unknown",)], key=repr))
    mapped = []
    for arm in entry:
        if arm[0] == "row":
            mapped.append(("row", arm[1], None))
        elif arm[0] == "owned":
            mapped.append(("unknown",))
        else:
            mapped.append(arm)
    return tuple(sorted(entry + mapped, key=repr))


def _classify_present(consumer, facts, ref, pc, fact, shapes):
    """Arms for a present non-diluted fact."""
    tag = fact[0]
    if tag == "result" and isinstance(fact[1], int):
        return (("row", _lookup_map_name(facts, fact[1]), frozenset({0})),)
    if tag == "stack":
        return (("stack",),)
    if tag == "context":
        num = _decode_arg_num(fact)
        if num is None:
            return (("unknown",),)
        return (("arg", num),)
    if tag == "owned":
        return (("owned", fact[1], frozenset({fact[2]})),)
    if tag in _GATED_CLEANMAP_FACTS:
        return (("map",),)
    if tag == "audit_return":
        key = fact[1]
        if key not in shapes:
            return (("unknown",),)
        return _shape_arms(shapes[key])
    if tag in _GATED_SCALAR_FACTS:
        return (("dead",),)
    return (("unknown",),)


def _shape_arms(shape, consumer=None, facts=None, dpc=None, shapes=None,
                depth=0, seen=frozenset(), pure=True):
    """Arms for a callee return shape.

    Shapes are ("map-row", offs, map, nullable), ("arg", nums,
    nullable), ("stack",), ("map",), ("scalar",) or ("unknown",).
    Nullable records a NULL-or-scalar arm beside the pointer arms
    (dead on dereference, kept for honesty). Arg shapes translate
    through the call site (nested arg N is our rN at the call) when
    the call context is given; without it they fail closed to
    unknown.
    """
    kind = shape[0]
    if kind == "map-row":
        arms = [("row", shape[2], shape[1])]
        if len(shape) > 3 and shape[3]:
            arms.append(("dead",))
        return tuple(arms)
    if kind == "arg":
        arms = []
        if consumer is not None:
            for num in shape[1]:
                arms.extend(_classify_arms(consumer, facts, f"r{num}", dpc,
                                           shapes, depth + 1, seen, pure))
        else:
            arms.append(("unknown",))
        if len(shape) > 2 and shape[2]:
            arms.append(("dead",))
        return tuple(sorted(set(arms), key=repr))
    if kind == "stack":
        return (("stack",),)
    if kind == "map":
        return (("map",),)
    if kind == "scalar":
        return (("dead",),)
    return (("unknown",),)


def _shift_alu_arms(arms, text):
    """Arms after an ALU def whose pre-fact is absent.

    A constant +=/-= delta shifts owned and row offset sets (no
    wraparound modeling, matching _classify_alu_pre); any other
    operator or a register/unknown delta makes offsets dynamic
    (owned arms fail closed to unknown like impure cycles, row
    arms go offset-None). Stack, map, dead, arg, unknown and
    cycle arms carry no offsets and pass through. Dropping the
    delta would under-approximate the value set.
    """
    const = re.fullmatch(r"[rw]\d+ ([+-])= (-?0x[0-9a-f]+)", text or "")
    delta = int(const[2], 16) * (1 if const[1] == "+" else -1) if const else None
    out = []
    for arm in arms:
        if arm[0] == "owned" and len(arm) > 2:
            if delta is None or not isinstance(arm[2], frozenset):
                out.append(("unknown",))
            else:
                out.append((arm[0], arm[1], frozenset(n + delta for n in arm[2])))
        elif arm[0] == "row" and len(arm) > 2:
            if delta is None or not isinstance(arm[2], frozenset):
                out.append((arm[0], arm[1], None))
            else:
                out.append((arm[0], arm[1], frozenset(n + delta for n in arm[2])))
        else:
            out.append(arm)
    return tuple(sorted(set(out), key=repr))


def _classify_def(consumer, facts, ref, pc, dpc, shapes, depth, seen, pure):
    """Arms for one reaching definition."""
    text = consumer.text.get(dpc, "") or ""
    if text.startswith("call "):
        return _classify_call(consumer, facts, ref, dpc, shapes, depth, seen, pure)
    mov = re.fullmatch(r"[rw]\d+ = ([rw])(\d+)", text)
    if mov:
        src = "r" + mov[2]
        pre = facts.get(dpc, {}).get(src)
        if pre is not None and pre != ("result", "map"):
            return _classify_present(consumer, facts, src, dpc, pre, shapes)
        return _classify_arms(consumer, facts, src, dpc, shapes,
                               depth + 1, seen, pure)
    alu = re.fullmatch(r"[rw]\d+ \S+= .+", text)
    if alu:
        pre = facts.get(dpc, {}).get(ref)
        if pre is None or pre == ("result", "map"):
            arms = _classify_arms(consumer, facts, ref, dpc, shapes,
                                   depth + 1, seen, pure)
            return _shift_alu_arms(arms, text)
        return _classify_alu_pre(pre, text, facts)
    if re.fullmatch(r"[rw]\d+ = -?0x[0-9a-f]+( ll)?", text):
        return (("dead",),)
    if LOAD.fullmatch(text) or ATOMIC_POINTER.search(text) or EXCHANGE_POINTER.search(text):
        succ = [s for s in consumer.graph.get(dpc, []) if s != dpc]
        if len(succ) == 1:
            post = facts.get(succ[0], {}).get(ref)
            if post is not None and post != ("result", "map"):
                return _classify_present(consumer, facts, ref, succ[0], post, shapes)
            if post is not None:
                return _classify_arms(consumer, facts, ref, succ[0], shapes,
                                       depth + 1, seen, False)
        return _classify_spill(consumer, facts, ref, dpc, text, shapes,
                               depth, seen, pure)
    return (("unknown",),)


def _classify_alu_pre(pre, text, facts):
    """Arms for an ALU def with a present pre-fact."""
    tag = pre[0]
    const = re.fullmatch(r"[rw]\d+ ([+-])= (-?0x[0-9a-f]+)", text or "")
    delta = int(const[2], 16) * (1 if const[1] == "+" else -1) if const else None
    if tag == "stack":
        return (("stack",),)
    if tag == "result" and isinstance(pre[1], int):
        if delta is None:
            # Dynamic offset: only the map can clear it.
            return (("row", _lookup_map_name(facts, pre[1]), None),)
        return (("row", _lookup_map_name(facts, pre[1]), frozenset({delta})),)
    if tag == "context":
        num = _decode_arg_num(pre)
        if num is None:
            return (("unknown",),)
        return (("arg", num),)
    if tag == "owned" and delta is not None:
        return (("owned", pre[1], frozenset({pre[2] + delta})),)
    if tag in _GATED_CLEANMAP_FACTS:
        return (("map",),)
    if tag in _GATED_SCALAR_FACTS:
        return (("dead",),)
    return (("unknown",),)


def _classify_call(consumer, facts, ref, dpc, shapes, depth, seen, pure):
    """Arms for a call definition."""
    text = consumer.text.get(dpc, "") or ""
    if dpc in consumer.helper:
        if ref != "r0":
            # Any helper clobbers r1-r5 (scratch, unreferenceable).
            return (("dead",),)
        cls = _GATED_HELPER_CLASS.get(text)
        if cls == "lookup":
            return (("row", _lookup_map_name(facts, dpc), frozenset({0})),)
        if cls == "clean-map":
            return (("map",),)
        if text in _GATED_SCALAR_HELPERS:
            return (("dead",),)
        return (("unknown",),)
    target = consumer.calls.get(dpc, "")
    if not target:
        return (("unknown",),)
    if target == "memset" and ref == "r0":
        return _classify_arms(consumer, facts, "r1", dpc, shapes,
                               depth + 1, seen, pure)
    if ref != "r0":
        pre = facts.get(dpc, {}).get(ref)
        if pre is not None and pre != ("result", "map"):
            return _classify_present(consumer, facts, ref, dpc, pre, shapes)
        return _classify_arms(consumer, facts, ref, dpc, shapes,
                               depth + 1, seen, False)
    key = _normalize_callee(target)
    if key not in shapes:
        return (("unknown",),)
    return _shape_arms(shapes[key], consumer, facts, dpc, shapes,
                        depth, seen, pure)


def _spill_killers_covered(consumer, facts, load_pc, width, offset):
    """Whether every may-clobber of one spill slot is covered.

    A reload's value is its last slot-writer's value on the
    executed path. Same-slot exact-width register-value stores
    are known writers (their value arms union in the caller);
    any other may-clobber holds an unknown value. Calls consult
    the single write-effect model with full facts; stores and
    atomics whose base fact is absent skip replay when
    _may_hold_stack_ptr proves the base cannot address the
    frame (exactly as slot preservation refines absent args);
    anything else replays the engine's own base transfer over a
    seeded canary slot fact.
    Such a killer is covered when every path from it to the
    reload passes a same-slot store (which overwrites it); an
    uncovered killer may execute last, so the reload is unknown.
    Dead code never executes and is excluded, as are killers
    that cannot reach the reload (covered vacuously).
    Sound by construction: the checker's own forget-decisions
    define may-clobber and CFG reachability defines coverage, so
    transfer-invalidated provenance can never be re-derived here
    beyond what full-facts analysis proves disjoint. Straight
    replay plus cached reachability, no recursion, no fixpoint,
    no memo.
    """
    live = _creach(consumer, [consumer.insns[0][0]])
    slot_stores = set()
    # Note: no liveness filter here is needed or testable: a store
    # unreachable from entry can never lie on a live killer-to-load
    # path, so it neither covers nor needs excluding.
    for q, tick in consumer.insns:
        store = STORE.fullmatch(tick or "")
        if store is not None and store[1] == width and store[2] == "10" \
                and store[3] == "-" and store[4] == offset \
                and re.fullmatch(r"[rw]\d+", store[5] or ""):
            slot_stores.add(q)
    preds = {}
    for pc, succs in consumer.graph.items():
        for s in succs:
            preds.setdefault(s, []).append(pc)
    canreach, pending = set(), [load_pc]
    while pending:
        pc = pending.pop()
        if pc in canreach:
            continue
        canreach.add(pc)
        pending.extend(preds.get(pc, []))
    slot = -int(offset, 16)
    size = int(width) // 8
    key = ("stack", slot, size)
    canary = ("spill_canary", load_pc)
    canreach = {pc for pc in canreach if pc in live}
    for pc in sorted(canreach):
        if pc in slot_stores:
            continue
        tick = consumer.text.get(pc, "") or ""
        if LOAD.fullmatch(tick) is not None:
            continue
        store = STORE.fullmatch(tick)
        if store is None and "atomic" not in tick and "xchg" not in tick \
                and not tick.startswith("lock ") and "*(" not in tick \
                and "cmpxchg" not in tick and not tick.startswith("call "):
            continue
        if tick.startswith("call "):
            stack, _, _ = _call_write_effects(consumer, facts.get(pc, {}), pc,
                                           facts)
            if stack == "clean":
                continue
            if stack != "unknown" and not any(
                    lo < slot + size and slot < hi for lo, hi in stack[1]):
                continue
        else:
            base = None
            if store is not None:
                base = store[2]
            else:
                match = ATOMIC_POINTER.search(tick) or EXCHANGE_POINTER.search(tick)
                if match is not None:
                    base = match[2]
            if base is not None and facts.get(pc, {}).get("r" + base) is None \
                    and not _may_hold_stack_ptr(consumer, facts, "r" + base, pc):
                continue
            scratch = facts.get(pc, {}).copy()
            scratch[key] = canary
            if Consumer.transfer(consumer, pc, scratch).get(key) == canary:
                continue
        if load_pc in _creach(consumer, [s for s in consumer.graph.get(pc, [])],
                              blocked=slot_stores):
            return False
    return True


def _classify_spill(consumer, facts, ref, dpc, text, shapes, depth, seen, pure):
    """Arms for a load with untracked content: exact spill slots only.

    Only stores that execute (reachable from entry) and can
    reach the reload contribute value arms; anything else cannot
    flow here, so unioning it would poison the answer with dead
    values and fake cycles.
    """
    load = LOAD.fullmatch(text or "")
    if load is None:
        return (("unknown",),)
    _dst, width, base, sign, offset = load.groups()
    if base != "10" or sign != "-":
        return (("unknown",),)
    live = _creach(consumer, [consumer.insns[0][0]])
    out = set()
    for q, tick in consumer.insns:
        store = STORE.fullmatch(tick or "")
        if store is None or store[2] != "10" or store[3] != "-" or store[4] != offset:
            continue
        if q not in live or dpc not in _creach(consumer, [q]):
            continue
        if store[1] != width:
            return (("unknown",),)
        value = store[5] or ""
        if not re.fullmatch(r"[rw]\d+", value):
            return (("unknown",),)
        out.update(_classify_arms(consumer, facts, reg(value), q, shapes,
                                   depth + 1, seen, pure))
    if not out:
        return (("unknown",),)
    if not _spill_killers_covered(consumer, facts, dpc, width, offset):
        return (("unknown",),)
    return tuple(sorted(out, key=repr))


def _bit8_shape_holds(consumer, store_pc):
    """Whether a +0x100-region store preserves bit 8 by shape.

    Byte-precise stores missing address 0x101 (bit 8's byte)
    preserve vacuously. Otherwise requires a straight-line
    load→op*→store triple on the same base reg, offset and width:
    the nearest preceding load of the value reg must read the same
    word, every value write between must come from the
    bit-preserving op table (OR_c with c&BIT==0, AND_c with
    c&BIT!=0, same-reg mov), with no calls, branches, exits or
    base writes between, and no jumps into the open interval
    (fallthrough-only predecessors). BIT is the value-bit index
    of address 0x101 within the loaded word. Anything
    unverifiable fails closed (False). Purely syntactic: no facts,
    no walks, no fixpoint. Callers must anchor the base at the row
    (offset 0): the predicate names bit 8 at base+0x101, which is
    the gated word only then.
    """
    text = consumer.text.get(store_pc, "") or ""
    store = STORE.fullmatch(text)
    if store is None:
        return False
    width = int(store[1]) // 8
    base, off = store[2], int(store[4], 16) * (1 if store[3] == "+" else -1)
    if not 0x101 - width < off <= 0x101:
        return True
    if off % width != 0:
        return False
    value = store[5] or ""
    vmatch = re.fullmatch(r"([rw])(\d+)", value)
    if vmatch is None:
        return False
    digits = vmatch[2]
    bit = 8 * (0x101 - off)
    insns = [pc for pc, _ in consumer.insns]
    preds = {}
    for pc, succs in consumer.graph.items():
        for s in succs:
            preds.setdefault(s, []).append(pc)
    load_pc = None
    for q in sorted(p for p in insns if p < store_pc):
        load = LOAD.fullmatch(consumer.text.get(q, "") or "")
        if load is None or load[1] != value:
            continue
        if load[2] != store[1] or load[3] != base:
            continue
        if int(load[5], 16) * (1 if load[4] == "+" else -1) != off:
            continue
        load_pc = q
    if load_pc is None:
        return False
    between = [q for q in insns if load_pc < q < store_pc]
    for q in between + [store_pc]:
        if preds.get(q, []) != [q - 1]:
            return False
    for q in between:
        tick = consumer.text.get(q, "") or ""
        if tick.startswith("call ") or tick.startswith("if ") \
                or tick.startswith("goto ") or tick == "exit":
            return False
        if _writes_reg(tick, base):
            return False
        if not _writes_reg(tick, digits):
            continue
        if re.fullmatch(rf"[rw]{digits} = [rw]{digits}", tick):
            continue
        op = re.fullmatch(rf"[rw]{digits} (&|\|)= (-?0x[0-9a-f]+)", tick)
        if op is None:
            return False
        mask = int(op[2], 16)
        if op[1] == "|" and mask & (1 << bit) != 0:
            return False
        if op[1] == "&" and mask & (1 << bit) == 0:
            return False
    return True


def _resolve_mem_base(consumer, facts, base, pc, _seen=None):
    """Stack offset, disjoint proof, or unknown for a base register.

    ("stack", off) names the addressed frame slot (register copies
    and offsets tracked through facts); ("disjoint",) proves a
    non-stack domain; ("unknown",) covers unresolvable bases,
    including absent facts with stack-pointer provenance. A caller
    seen threads through for termination (cycle keys namespace by
    target, so nested queries never conflate cuts).
    """
    addr = address(facts.get(pc, {}), base, "+", "0x0")
    if addr is not None:
        return ("stack", addr[1]) if addr[0] == "stack" else ("disjoint",)
    if _may_hold_stack_ptr(consumer, facts, "r" + base, pc, _seen):
        return ("unknown",)
    return ("disjoint",)


def _gated_store_class(consumer, facts, pc, text, begin):
    """Classify a memory write against the gated word.

    Returns ("exact",) for an exact u32 write of the proven
    begin row's +0x100 word (begin=None matches any owner),
    ("skip",) when the write provably lands elsewhere by
    row-relative disjointness (or a proven non-START map),
    ("reject-unresolved",) for an unresolvable base, a
    may-aliased cross-token overlap, or a START/unresolved
    lookup result overlapping +0x100, and ("reject-shape",)
    for a resolved begin-row overlap
    through an unmodeled shape (wide/narrow/partial overlap,
    atomic RMW). Call-site tokens never prove disjointness
    (get can resolve begin's row); a may-aliased write can
    never satisfy the must-proof, so cross-token overlaps
    refuse. Unresolvable is refusal, never assumed safe;
    resolved stack, immediates, global-var map memory and
    foreign-helper results are provably disjoint.
    """
    store = STORE.fullmatch(text or "")
    mem = _product_mem_write(text or "")
    if mem is None:
        return ("skip",)
    if mem[0] == "r10":
        return ("skip",)
    if mem[0] == "unknown":
        return ("reject-unresolved",)
    _tag, mbase, sign, off, width = mem
    addr = address(facts.get(pc, {}), mbase, sign, off)
    if addr is None:
        base = facts.get(pc, {}).get("r" + mbase)
        if base is not None and base[0] == "result":
            # Result rows reuse the established base classifier
            # (same engine, not a parallel syntactic rule):
            # proven-clean maps skip by map identity at any
            # offset, START/unresolved rows refuse unless a
            # proven row-relative total is disjoint and in
            # bounds, and may-aliased rows never count exact.
            # Shapes are empty (audit-return arms fail closed).
            intoff = int(off, 16) * (1 if sign == "+" else -1)
            verdict = _classify_base(
                consumer, facts, "r" + mbase, pc, width, intoff, {})
            if verdict[0] == "clean":
                return ("skip",)
            return ("reject-unresolved",)
        if _may_hold_owned(consumer, facts, "r" + mbase, pc, None):
            return ("reject-unresolved",)
        return ("skip",)
    if addr[0] != "owned":
        return ("skip",)
    if addr[2] >= 0x104 or 0x100 >= addr[2] + width:
        return ("skip",)
    if begin is not None and addr[1] != begin:
        return ("reject-unresolved",)
    if store and store[1] == "32" and addr[2] == 0x100:
        return ("exact",)
    return ("reject-shape",)


# Walker footprints for the gated rule: the engine models the
# template walkers as [r4, r4+80) and decode as [r4, r4+24)
# (forget_owned at the decode/walk summary); the static audit can
# only derive a dynamic extent for the walk index. The footprint
# reuses the engine's own verifier-count-bound premise (template
# count at most 10 of 8 bytes), documented where the engine
# states it; it never widens a derived exact bound.
_CALLEE_GATED_FOOTPRINT = {
    "p11_walk_template": (("r4", 0, 80),),
    "p11_walk_template_types": (("r4", 0, 80),),
}

def _bit8_preserve_body(section, name, lines):
    """Whether a callee body preserves bit 8 through its args.

    Fresh derivation from the given body lines (no tables): True
    iff every +0x100-overlapping arg-channeled body store is a
    bit-8-preserving load/op/store triple over the bare arg
    (offset 0) and every other arg-channeled write provably
    misses. The preserved bit is callee-local: it coincides with
    the gated bit only when the caller passes the row base, which
    the caller rule enforces (owned offset exactly zero; shifted
    or ambiguous rows refuse). Absent bases, nonzero arg offsets on
    overlap, atomics, overwriting buffer ranges and unparseable
    writes fail closed to False, as does any internal call (leaf
    scope: nested effects stay on the fail-closed clobber path
    until a real nested case forces composition). Non-arg channels
    belong to _CALLEE_GATED and are skipped here. Runs on demand
    from the caller rule only where an arg effect already gated,
    so body mutants flip live proofs instead of passing against
    a stale summary.
    """
    consumer = Consumer(section, name, lines, {})
    initial = {"r10": ("stack", 0)}
    for index, reg in enumerate(["r1", "r2", "r3", "r4", "r5"]):
        initial[reg] = ("context", _ARG_STRIDE * (index + 1))
    return _bit8_preserve_consumer(consumer, consumer.facts(initial))


def _bit8_preserve_consumer(consumer, facts):
    """Core of _bit8_preserve_body over a prepared consumer.

    Takes the consumer and its arg-seeded facts directly so model
    tests can feed synthetic bodies. Returns (preserves, reasons).
    """
    reasons = []
    failed = False

    def hit(why):
        reasons.append(why)
        return True

    def arg_offset(ref, pc):
        """(arg, offset) for a present bare-or-shifted arg; else a tag."""
        fact = facts.get(pc, {}).get(ref)
        if fact is None:
            return ("absent",)
        if fact[0] != "context" or not isinstance(fact[1], int):
            return None
        for n in range(1, 6):
            off = fact[1] - _ARG_STRIDE * n
            if abs(off) < _ARG_STRIDE // 2:
                return (n, off)
        return ("absent",)

    def overlaps(lo, width):
        return lo < 0x104 and 0x100 < lo + width

    for pc, text in consumer.insns:
        if pc in consumer.helper and text.startswith("call "):
            if text in _BUFFER_HELPERS:
                size = facts.get(pc, {}).get("r2")
                if size is None or size[0] != "constant":
                    got = arg_offset("r1", pc)
                    if got is not None:
                        failed = hit(f"buf@{pc}: dynamic arg write")
                    continue
                got = arg_offset("r1", pc)
                if got is None:
                    continue
                if got == ("absent",):
                    failed = hit(f"buf@{pc}: unanchored arg write")
                    continue
                _, off = got
                if overlaps(off, size[1]):
                    failed = hit(f"buf@{pc}: arg overwrite hits +0x100")
                continue
            if text == "call 0x2":
                r1 = facts.get(pc, {}).get("r1")
                if r1 is not None and r1[0] == "map" and r1[1] == "START":
                    if facts.get(pc, {}).get("r4") != ("constant", 1):
                        failed = hit(f"{pc}: START overwrite without NOEXIST")
                elif r1 is None or r1[0] != "map":
                    failed = hit(f"{pc}: update of unknown map")
                continue
            if text in _NON_WRITING_HELPERS:
                continue
            failed = hit(f"{pc}: unknown helper {text}")
            continue
        if text.startswith("call "):
            failed = hit(f"{pc}: internal call beyond leaf scope")
            continue
        mem = _product_mem_write(text or "")
        if mem is None or mem[0] == "r10":
            continue
        if mem[0] == "unknown":
            failed = hit(f"{pc}: unparseable write {text}")
            continue
        _, mbase, sign, off, width = mem
        store = STORE.fullmatch(text or "")
        got = arg_offset("r" + mbase, pc)
        if got is None:
            continue
        if got == ("absent",):
            failed = hit(f"{pc}: unanchored arg write")
            continue
        _, base_off = got
        total = base_off + int(off, 16) * (1 if sign == "+" else -1)
        if not overlaps(total, width):
            continue
        if store is None or base_off != 0 \
                or not _bit8_shape_holds(consumer, pc):
            failed = hit(f"{pc}: arg write hits +0x100 unverified")
    return not failed, reasons


def _gated_base_owned_zero(consumer, facts, ref, pc, shapes):
    """Whether (ref, pc) is proven owned-offset-zero on every arm.

    True iff at least one arm is owned with offset set exactly
    {0} and every other arm is clean (stack/map). Arg, row, dead,
    unknown and cycle arms refuse: the callee derivation preserves
    the callee-local arg+0x100 word, which names the gated word
    only when the caller passes the row base itself (dead arms
    refuse like the classifier's reachable-dead rule: a scalar
    base at a reachable call is unmodeled, never safe). Row+0 arms
    refuse too (fail closed; precision only if a real loadable
    object needs it, with its own mutant). Bounded arm
    enumeration, no fixpoint, no memo.
    """
    arms = _resolve_cycles(_classify_arms(consumer, facts, ref, pc, shapes,
                                           0, frozenset(), True))
    seen = False
    for arm in arms:
        if arm[0] in ("stack", "map"):
            continue
        if arm[0] == "owned" and arm[2] == frozenset({0}):
            seen = True
            continue
        return False
    return seen


# Gated word: owned-row bytes [0x100, 0x104); row-relative
# writes leaving [0, 0x204) fail closed.
_GATED_WORD_LO, _GATED_WORD_HI, _GATED_ROW_CAP = 0x100, 0x104, 0x204


def _gated_call_clobbers(consumer, facts, pc, gated=None, bounds=None,
                         shapes=None, blocks=None):
    """Whether the call at pc may write the gated word (owned +0x100).

    Returns (clobbers, reasons). Lifecycle and default rules stay
    here (START updates without NOEXIST create-only semantics,
    map deletion never writing, unlisted or gated callees, calls
    with unknown bounds, unknown helper IDs, unresolved
    targets); every memory verdict comes from the central
    _call_write_effects owned side (frame/event writes are
    disjoint from the owned word by domain). Row tokens never
    prove runtime-row disjointness (get can resolve begin's
    row), so every owned overlap clobbers regardless of token.
    A central-flagged overlap
    clears only through the bit-8 escape: a fresh derivation
    over the callee body proves every overlapping arg-channeled
    store preserves the bit AND the effect base is proven
    owned-offset-zero on every arm, so body mutants flip live
    proofs instead of passing against a stale summary and
    shifted rows cannot smuggle the gated bit through the
    callee-local offset. Walker callees use the engine-consistent
    footprint instead of the derived dynamic extent. Tables
    default to the audited _CALLEE_GATED/_CALLEE_BOUNDS/
    _CALLEE_RETURN_SHAPE; callers may inject stub tables (models
    do). blocks maps callee names to body lines for the on-demand
    derivation; without it gated effects clobber. No pc-pinned
    exemptions exist: an overlapping write is either preserved by
    derivation or it clobbers.
    """
    if gated is None:
        gated = _CALLEE_GATED
    if bounds is None:
        bounds = _CALLEE_BOUNDS
    if shapes is None:
        shapes = _CALLEE_RETURN_SHAPE
    text = consumer.text.get(pc, "") or ""
    if pc in consumer.helper:
        if text == "call 0x2":
            r1 = facts.get(pc, {}).get("r1")
            if r1 is not None and r1[0] == "map" and r1[1] == "START":
                r4 = facts.get(pc, {}).get("r4")
                if r4 != ("constant", 1):
                    return (True, [f"{pc}: START update without NOEXIST"])
                return (False, [])
            if r1 is None or r1[0] != "map" or r1[1] == ".maps":
                return (True, [f"{pc}: update of unknown map"])
        elif text == "call 0x3":
            # Deletion removes rows; it never writes the word.
            return (False, [])
        elif text not in _STACK_CLEAN_HELPERS and text not in _BUFFER_HELPERS:
            return (True, [f"{pc}: unknown helper {text}"])
        _, _, owned = _call_write_effects(
            consumer, facts.get(pc, {}), pc, facts)
        return _gated_owned_verdict(owned, pc, text, None)
    target = consumer.calls.get(pc, "")
    if not target:
        return (True, [f"{pc}: unresolved internal call"])
    if target == "memset":
        _, _, owned = _call_write_effects(
            consumer, facts.get(pc, {}), pc, facts)
        return _gated_owned_verdict(owned, pc, target, None)
    key = _normalize_callee(target)
    if key not in gated:
        return (True, [f"{pc}: unlisted callee {target}"])
    if gated[key]:
        return (True, [f"{pc}: gated callee {target}"])
    effects = _CALLEE_GATED_FOOTPRINT.get(key)
    if effects is None:
        if key not in bounds:
            return (True, [f"{pc}: callee {target} bounds unknown"])
        effects = bounds[key]
    _, _, owned = _call_write_effects(
        consumer, facts.get(pc, {}), pc, facts, bounds)
    refs = (consumer, facts, target, effects, shapes, blocks)
    return _gated_owned_verdict(owned, pc, target, refs)


def _gated_owned_verdict(owned, pc, who, refs):
    """Interpret a central owned verdict for the gated word.

    Clean verdicts clear; unknown verdicts clobber; precise
    row-relative intervals clobber on overlap with +0x100/4 or
    on leaving the row. A flagged overlap clears only through
    the bit-8 escape over the table effect refs (listed callees
    only; helpers and memsets have no body to derive, so their
    overlaps clobber).
    """
    if owned == "clean":
        return (False, [])
    if owned == "unknown":
        return (True, [f"{pc}: {who} may write any owned row"])
    overlap = False
    for lo, hi in owned[1]:
        if lo < 0 or hi > _GATED_ROW_CAP:
            return (True, [f"{pc}: {who} owned range "
                            f"off={lo:#x} end={hi:#x} leaves the row"])
        if lo < hi and lo < _GATED_WORD_HI and _GATED_WORD_LO < hi:
            overlap = True
    if not overlap:
        return (False, [])
    if refs is None:
        return (True, [f"{pc}: {who} may write the gated word"])
    consumer, facts, target, effects, shapes, blocks = refs
    derived = None
    for ref, lo, hi in effects:
        fact = facts.get(pc, {}).get(ref)
        if fact is not None and fact[0] == "owned" \
                and isinstance(fact[2], int):
            if hi is not None and (fact[2] + hi <= _GATED_WORD_LO
                                   or _GATED_WORD_HI <= fact[2] + lo):
                continue
            if derived is None:
                body = blocks.get(target) if blocks else None
                derived = _bit8_preserve_body(".text", target, body)[0] \
                    if body is not None else False
            if derived and _gated_base_owned_zero(consumer, facts, ref, pc,
                                                  shapes):
                continue
            return (True, [f"{pc}: {target} effect {ref} "
                            "may write the gated word"])
        elif fact is not None and (fact[0] in ("stack", "rsp", "event")
                                   or fact[0] in _GATED_CLEANMAP_FACTS
                                   or fact[0] in _GATED_SCALAR_FACTS
                                   or (fact[0] == "context"
                                       and _decode_arg_num(fact) == 0)):
            continue
        return (True, [f"{pc}: {target} effect {ref} "
                        "has no resolved owned base"])
    return (False, [])


def _call_reestablished(consumer, pc, begin, initials):
    """Whether an initial store re-establishes the bits after a call.

    Some initial store s with a call-avoiding entry path and
    dominating every post-begin exit reachable from the call sits
    on every row-live path from the call to an exit. Pre-begin
    calls (no row exists yet) need nothing.
    """
    if pc not in _creach(consumer, [begin]):
        return True
    entry = consumer.insns[0][0]
    exits = [e for e, text in consumer.insns if text == "exit"]
    live = [e for e in exits
            if e in _creach(consumer, [pc]) and e in _creach(consumer, [begin])]
    for store in initials:
        if _dominates(consumer, entry, store, pc):
            continue
        if all(_dominates(consumer, entry, store, e) for e in live):
            return True
    return False


def _slot_calls_preserve(consumer, facts, slot, store_pc, reload_pc):
    """Whether every call on any store->reload path preserves the slot.

    Consumes the single _call_write_effects model (with full facts,
    so absent stack args refine through _may_hold_stack_ptr): an
    unknown stack verdict refuses, a clean verdict preserves, and
    resolved intervals refuse only on overlap with the 8-byte slot.
    """
    for q, text in consumer.insns:
        if not text.startswith("call ") or q == store_pc or q == reload_pc:
            continue
        if not (q in _creach(consumer, [store_pc])
                and reload_pc in _creach(consumer, [q])):
            continue
        stack, _, _ = _call_write_effects(consumer, facts.get(q, {}), q, facts)
        if stack == "unknown":
            return False
        if stack == "clean":
            continue
        if any(lo < slot + 8 and slot < hi for lo, hi in stack[1]):
            return False
    return True


def _prove_diamond_lastwrite(consumer, facts, dpc, base, index):
    """Last-write correlation rule for branch dpc.

    Masked (rX = rY & 1 with the mask dominating the branch and a
    move dominating the mask), direct (the branch tests the
    register itself) and spill/reload shapes: every reaching last
    write must be a 0/1 constant on an evidence-consistent side (0
    never set-consistent, 1 never set-free). Proven against base
    evidence only. Returns set/unset edges or None.
    """
    branch = BRANCH.fullmatch(consumer.text[dpc])
    if not branch:
        return None
    dreg, dop, drhs = branch.groups()
    if dop not in ("==", "!=") or drhs != "0x0":
        return None
    taken = D.relative_target(dpc, consumer.text[dpc])
    falls = [s for s in consumer.graph.get(dpc, []) if s != taken]
    if len(falls) != 1 or falls[0] == taken:
        return None
    dx = reg(dreg)
    entry = consumer.insns[0][0]

    def nearest(candidates, target):
        """The unique candidate dominating target that no other
        candidate strictly dominates (dominators chain, so the
        nearest feeds; anything else fails closed)."""
        dom = [q for q in candidates if _dominates(consumer, entry, q, target)]
        near = [q for q in dom
                if not any(other != q and _dominates(consumer, entry, q, other)
                           for other in dom)]
        return near[0] if len(near) == 1 else None

    if dpc not in _creach(consumer, [entry]):
        return None
    ry = None
    uses = None
    mask = nearest(index.get(("mask", dx), []), dpc)
    if mask is not None:
        defs = {q: (kind, payload) for q, kind, payload in index.get(("def", dx), [])}
        mov = nearest(list(defs), mask)
    else:
        mov = None
    if mov is None:
        # Direct shape: the branch tests the selector register
        # itself; its reaching definitions must be 0/1 consts.
        ry, uses = dx, [dpc]
    elif defs[mov][0] == "mov":
        ry = defs[mov][1]
        uses = [mov]
    else:
        # Spill/reload chain: rX reloads a stack slot whose every
        # reaching store wrote the same source register, with no
        # overlapping store and no modeled call clobbering the slot
        # between store and reload. Later clobbers cannot touch the
        # tested value because use points are the stores themselves.
        slot = defs[mov][1]
        stores = []
        for q, text in consumer.insns:
            mem = _product_mem_write(text or "")
            if mem is None:
                continue
            if mem[0] == "r10":
                exact = re.fullmatch(
                    rf"\*\(u64 \*\)\(r10 - 0x{-slot:x}\) = ([rw]\d+)", text or "")
                if exact:
                    stores.append(q)
                    continue
                store = re.fullmatch(
                    r"\*\(u(8|16|32|64) \*\)\(r10 - 0x([0-9a-f]+)\) = ([rw]\d+|-?0x[0-9a-f]+)",
                    text or "")
                if not store:
                    continue
                width, offset = int(store[1]) // 8, -int(store[2], 16)
                if offset >= slot + 8 or slot >= offset + width:
                    continue
                if mov in _creach(consumer, [q]):
                    return None
                continue
            # Non-r10 and atomic writes resolve through facts; anything
            # unresolvable reaching the reload fails closed. An exact
            # full-slot register store joins the reaching set (the
            # single-source check below still applies).
            if mem[0] == "unknown":
                if mov in _creach(consumer, [q]):
                    return None
                continue
            _tag, mbase, sign, off, width = mem
            resolved = _resolve_mem_base(consumer, facts, mbase, q)
            if resolved[0] == "unknown":
                if mov in _creach(consumer, [q]):
                    return None
                continue
            if resolved[0] == "disjoint":
                continue
            o = resolved[1] + int(off, 16) * (1 if sign == "+" else -1)
            if o >= slot + 8 or slot >= o + width:
                continue
            store = STORE.fullmatch(text or "")
            if (store and store[1] == "64" and o == slot
                    and re.fullmatch(r"[rw]\d+", store[5] or "")):
                stores.append(q)
            elif mov in _creach(consumer, [q]):
                return None
        uses = [q for q in stores
                if q in _creach(consumer, [entry])
                and mov in _creach(
                    consumer,
                    [s for s in consumer.graph.get(q, []) if s != q],
                    blocked=set(stores) - {q})]
        if not uses:
            return None
        if mov in _creach(consumer, [entry], blocked=set(stores)):
            return None
        sources = set()
        for q in uses:
            source = STORE.fullmatch(consumer.text[q])
            if not source:
                return None
            sources.add(reg(source[5]))
        if len(sources) != 1:
            return None
        for store in uses:
            if not _slot_calls_preserve(consumer, facts, slot, store, mov):
                return None
        ry = next(iter(sources))
    if mask is not None and _writes_between(consumer, dx[1:], mov, dpc,
                                            int(dx[1:]) <= 5, exclude=(mask,)):
        return None
    ry_digits = ry[1:]
    writes = [wpc for wpc, wtext in consumer.insns
              if _writes_reg(wtext, ry_digits)
              or (int(ry_digits) <= 5 and wtext.startswith("call "))]
    if not uses:
        return None
    set_edges, unset_edges = base["set_edges"], base["unset_edges"]
    no_unset = _creach(consumer, [entry], forbidden=unset_edges)
    no_set = _creach(consumer, [entry], forbidden=set_edges)
    for use in uses:
        if use in _creach(consumer, [entry], blocked=set(writes)):
            return None
        clean = [wpc for wpc in writes
                 if wpc in _creach(consumer, [entry])
                 and use in _creach(
                     consumer,
                     [s for s in consumer.graph.get(wpc, []) if s != wpc],
                     blocked=set(writes) - {wpc})]
        if not clean:
            return None
        for wpc in clean:
            const = re.fullmatch(rf"[rw]{ry_digits} = (-?0x[0-9a-f]+)", consumer.text[wpc])
            value = int(const[1], 16) & 0xffffffff if const else None
            if value not in (0, 1):
                return None
            # A 0 needs unset evidence on every clean full path
            # through it; a 1 needs set evidence. Either side missing
            # (including no evidence at all) fails closed.
            other = set(writes) - {wpc}
            mid = [s for s in consumer.graph.get(wpc, []) if s != wpc]
            tail = [use]
            if value == 0:
                reaches_use = use in _creach(
                    consumer, mid, forbidden=unset_edges, blocked=other)
                reaches_dpc = dpc in _creach(
                    consumer, tail, forbidden=unset_edges)
                if wpc in no_unset and reaches_use and reaches_dpc:
                    return None
            else:
                reaches_use = use in _creach(
                    consumer, mid, forbidden=set_edges, blocked=other)
                reaches_dpc = dpc in _creach(
                    consumer, tail, forbidden=set_edges)
                if wpc in no_set and reaches_use and reaches_dpc:
                    return None
    if dop == "!=":
        return {"diamond": dpc, "selector": ry, "set_edge": taken, "unset_edge": falls[0]}
    return {"diamond": dpc, "selector": ry, "set_edge": falls[0], "unset_edge": taken}


def _prove_diamond_product(consumer, facts, dpc, base):
    """Product-graph rule: track the selector and its spill slots.

    Forward reachability over (pc, selector value, slot values)
    with three abstract values from entry: 0, exactly 1, and any
    other nonzero (2). The zero value must be unreachable while
    avoiding unset base evidence and every nonzero value
    unreachable while avoiding set base evidence. Consts, masks,
    spills, reloads and loop-carried values are exact over that
    domain: a mask maps an unknown nonzero to zero or to what the
    mask can keep, never to a fixed bit (an earlier two-valued
    model read an unknown nonzero as exactly 1, so `r &= 0x200`
    always yielded zero and made every armed path vacuous). A
    full-slot store of a foreign register carries its must-fact
    constant; anything untracked (loads, foreign registers, ALU on
    unknown, calls clobbering r1-r5) widens to unknown and explores
    every value, so the product over-approximates the true pairs
    and an unreachable (dpc, value) is genuinely impossible. Stack slots
    survive calls only where _slot_calls_preserve verifies every
    reaching store->reload pair. Proven against base evidence
    only. Returns set/unset edges or None.
    """
    branch = BRANCH.fullmatch(consumer.text[dpc])
    if not branch:
        return None
    dreg, dop, drhs = branch.groups()
    if dop not in ("==", "!=") or drhs != "0x0":
        return None
    taken = D.relative_target(dpc, consumer.text[dpc])
    falls = [s for s in consumer.graph.get(dpc, []) if s != taken]
    if len(falls) != 1 or falls[0] == taken:
        return None
    dx = reg(dreg)
    digits = dx[1:]
    entry = consumer.insns[0][0]
    if dpc not in _creach(consumer, [entry]):
        return None
    const_assign = re.compile(rf"[rw]{digits} = (-?0x[0-9a-f]+)( ll)?")
    same_mov = re.compile(rf"[rw]{digits} = [rw]{digits}")
    mask_op = re.compile(rf"[rw]{digits} &= (-?0x[0-9a-f]+)")
    # Slots that can influence dx at dpc: a reload matters where a
    # path to dpc kills no intermediate dx value (masks and same
    # moves preserve 0/1 and are transparent); stores of dx recurse
    # to the reloads feeding them. Anything else widens to unknown,
    # which is sound and dies at the next killing write.
    kill = {q for q, text in consumer.insns
            if _writes_reg(text or "", digits)
            and not mask_op.fullmatch(text or "")
            and not same_mov.fullmatch(text or "")}

    def influences(target):
        found = []
        for q, text in consumer.insns:
            load = LOAD.fullmatch(text or "")
            if not load or load[1] not in (dx, "w" + digits) or load[2] != "64" \
                    or load[3] != "10":
                continue
            mid = [s for s in consumer.graph.get(q, []) if s != q]
            if target in _creach(consumer, mid, blocked=kill - {q}):
                found.append((q, int(load[5], 16) * (1 if load[4] == "+" else -1)))
        return found

    # Per-slot influencing reloads: preservation is verified only
    # where slot values can reach the branch. A reload whose every
    # path to dpc crosses a killing dx write cannot affect the
    # verdict (the product overwrites dx along those paths first),
    # so checking its store pairs would refuse proofs over
    # irrelevant late code.
    slot_reloads = {}
    for q, slot in influences(dpc):
        slot_reloads.setdefault(slot, set()).add(q)
    while True:
        grew = False
        for slot in list(slot_reloads):
            for q, text in consumer.insns:
                store = STORE.fullmatch(text or "")
                if not store or store[1] != "64" or store[2] != "10" or store[5] != dx \
                        or int(store[4], 16) * (1 if store[3] == "+" else -1) != slot:
                    continue
                for r, other in influences(q):
                    target = slot_reloads.setdefault(other, set())
                    if r not in target:
                        target.add(r)
                        grew = True
        if not grew:
            break
    if len(slot_reloads) > 4:
        return None
    slots = sorted(slot_reloads)
    actions = {}
    for q, text in consumer.insns:
        t = text or ""
        br = BRANCH.fullmatch(t)
        if br:
            if reg(br[1]) == dx and br[3] == "0x0" and br[2] in ("==", "!="):
                took = D.relative_target(q, t)
                fell = [s for s in consumer.graph.get(q, []) if s != took]
                if len(fell) != 1 or fell[0] == took:
                    return None
                actions[q] = ("split", br[2], took, fell[0], br[1].startswith("w"))
            else:
                actions[q] = ("both",)
            continue
        # Memory effect first: every memory write must resolve. Direct
        # r10 stores keep the precise path below; anything else resolves
        # its base through facts (register copies and offsets included):
        # a stack hit widens, a disjoint domain stays, and anything
        # unresolvable widens every tracked slot. Nothing
        # memory-writing becomes ("same",). Calls keep register-only
        # effects here; slot survival across calls is verified by the
        # preservation scan, which this proof requires first.
        widen = None
        mem = _product_mem_write(t)
        if mem is not None and mem[0] != "r10":
            if mem[0] == "unknown":
                widen = set(slots)
            else:
                _tag, mbase, sign, off, width = mem
                base_off = int(off, 16) * (1 if sign == "+" else -1)
                resolved = _resolve_mem_base(consumer, facts, mbase, q)
                if resolved[0] == "stack":
                    o = resolved[1] + base_off
                    widen = {s for s in slots if o < s + 8 and s < o + width}
                elif resolved[0] == "disjoint":
                    widen = set()
                else:
                    widen = set(slots)
        const = const_assign.fullmatch(t)
        if const:
            value = int(const[1], 16) & (0xffffffff if t[0] == "w" else 0xffffffffffffffff)
            ract = ("const", value if value in (0, 1) else 2)
        elif (mask := mask_op.fullmatch(t)):
            ract = ("mask", int(mask[1], 16) & (0xffffffff if t[0] == "w" else 0xffffffffffffffff))
        elif same_mov.fullmatch(t):
            # A 32-bit self-move truncates: an unknown nonzero may
            # lose every set bit.
            ract = ("trunc",) if t[0] == "w" else ("same",)
        elif (load := LOAD.fullmatch(t)) and load[1] in (dx, "w" + digits) and load[3] == "10":
            off = int(load[5], 16) * (1 if load[4] == "+" else -1)
            ract = ("reload", off) if load[2] == "64" and off in slots else ("top",)
        elif _writes_reg(t, digits):
            ract = ("top",)
        elif t.startswith("call "):
            ract = ("top",) if int(digits) <= 5 else ("same",)
        else:
            store = STORE.fullmatch(t)
            if store and store[2] == "10":
                width, off = int(store[1]) // 8, \
                    int(store[4], 16) * (1 if store[3] == "+" else -1)
                hits = [s for s in slots if off < s + 8 and s < off + width]
                if hits:
                    source = facts.get(q, {}).get(reg(store[5])) \
                        if re.fullmatch(r"[rw]\d+", store[5] or "") else None
                    if width == 8 and store[5] == dx:
                        kind = ("dx",)
                    elif width == 8 and re.fullmatch(r"-?0x[0-9a-f]+", store[5] or ""):
                        value = int(store[5], 16) & 0xffffffffffffffff
                        kind = ("const", value if value in (0, 1) else 2)
                    elif (width == 8 and isinstance(source, tuple) and len(source) == 2
                          and source[0] == "constant" and isinstance(source[1], int)):
                        # A foreign register with a must-fact constant
                        # (`r2 = 0x1; *(u64 *)(r10 - X) = r2`).
                        value = source[1] & 0xffffffffffffffff
                        kind = ("const", value if value in (0, 1) else 2)
                    else:
                        kind = ("top",)
                    ract = ("store", hits, kind)
                else:
                    ract = ("same",)
            else:
                ract = ("same",)
        if widen:
            # Widening meets only ("same",) and ("top",): consts,
            # masks, reloads and calls carry no memory effect by
            # construction. Anything else drops precision to stay
            # sound against a grammar surprise.
            if ract[0] not in ("same", "top"):
                ract = ("top",)
            if ract == ("same",):
                ract = ("store", sorted(widen), ("top",))
            else:
                ract = ("top_store", sorted(widen))
        actions[q] = ract
    for slot in slots:
        stores = []
        for q, text in consumer.insns:
            store = STORE.fullmatch(text or "")
            # Only value-carrying stores need call preservation; a
            # foreign-register store widens the slot to unknown,
            # which no call can invalidate.
            if store and store[1] == "64" and store[2] == "10" and \
                    int(store[4], 16) * (1 if store[3] == "+" else -1) == slot and \
                    (store[5] == dx or re.fullmatch(r"-?0x[0-9a-f]+", store[5] or "")):
                stores.append(q)
        reloads = sorted(slot_reloads[slot])
        for store_pc in stores:
            reached = _creach(consumer, [store_pc])
            for reload_pc in reloads:
                if reload_pc in reached and not _slot_calls_preserve(
                        consumer, facts, slot, store_pc, reload_pc):
                    return None

    def successors(values, action):
        """Successor value tuples (index 0 tracks dx itself)."""
        kind = action[0]
        if kind == "const":
            return {(action[1],) + values[1:]}
        if kind == "mask":
            return {(v,) + values[1:] for v in _product_mask(values[0], action[1])}
        if kind == "trunc":
            kept = {0, 1, 2} if values[0] == 2 else {values[0]}
            return {(v,) + values[1:] for v in kept}
        if kind == "reload":
            slot_value = values[1 + slots.index(action[1])]
            return {(slot_value,) + values[1:]}
        if kind == "top":
            return {(v,) + values[1:] for v in _PRODUCT_DOMAIN}
        if kind == "top_store":
            _label, hits = action
            current = {(v,) + values[1:] for v in _PRODUCT_DOMAIN}
            for h in hits:
                idx = 1 + slots.index(h)
                current = {v[:idx] + (r,) + v[idx + 1:] for v in current
                           for r in _PRODUCT_DOMAIN}
            return current
        if kind == "store":
            _label, hits, skind = action
            if skind[0] == "dx":
                repl = (values[0],)
            elif skind[0] == "const":
                repl = (skind[1],)
            else:
                repl = _PRODUCT_DOMAIN
            current = {values}
            for h in hits:
                idx = 1 + slots.index(h)
                current = {v[:idx] + (r,) + v[idx + 1:] for v in current for r in repl}
            return current
        return {values}

    def reachable(forbidden):
        seen = set()
        stack = [(entry,) + tuple(values)
                 for values in _product_values(len(slots) + 1)]
        while stack:
            state = stack.pop()
            if state in seen:
                continue
            seen.add(state)
            pc, values = state[0], state[1:]
            action = actions[pc]
            for next_values in successors(values, action):
                if action[0] == "split":
                    _split, op, took, fell, narrow = action
                    if narrow and next_values[0] == 2:
                        # A 32-bit test of an unknown nonzero: the low
                        # word may be zero either way.
                        dests = (took, fell)
                    else:
                        dests = (took if (next_values[0] != 0) == (op == "!=") else fell,)
                    for dest in dests:
                        if (pc, dest) not in forbidden:
                            stack.append((dest,) + next_values)
                else:
                    for dest in consumer.graph.get(pc, []):
                        if (pc, dest) not in forbidden:
                            stack.append((dest,) + next_values)
        return seen

    # Value-side obligations, independent of taken/falls polarity: a
    # 0 must be unreachable while avoiding unset evidence and a 1
    # while avoiding set evidence.
    # A 32-bit test of an unknown nonzero may read zero: it carries
    # both obligations.
    narrow_dpc = dreg.startswith("w")
    fell = reachable(base["unset_edges"])
    if any(pc == dpc and (values[0] == 0 or (narrow_dpc and values[0] == 2))
           for pc, *values in fell):
        return None
    took = reachable(base["set_edges"])
    if any(pc == dpc and values[0] != 0 for pc, *values in took):
        return None
    # Non-vacuity: a branch the product reaches on neither side is
    # dead under the selector, so both obligations hold vacuously and
    # prove no correlation. Its edges would still enter the
    # graph-only evidence regions as live set/unset evidence.
    if not any(pc == dpc for pc, *_ in fell) and not any(pc == dpc for pc, *_ in took):
        return None
    if dop == "!=":
        return {"diamond": dpc, "selector": dx, "set_edge": taken, "unset_edge": falls[0]}
    return {"diamond": dpc, "selector": dx, "set_edge": falls[0], "unset_edge": taken}


# The product rule's abstract values: zero, exactly one, and any
# other nonzero.
_PRODUCT_DOMAIN = (0, 1, 2)


def _product_mask(value, mask):
    """Abstract `value & mask` over _PRODUCT_DOMAIN (sound, exact on
    the known values)."""
    if value == 0:
        return {0}
    if value == 1:
        return {mask & 1}
    out = {0}
    if mask & 1:
        out.add(1)
    if mask & ~1:
        out.add(2)
    return out


def _product_values(count):
    """All domain tuples of length count (unknown widens to every
    value)."""
    if count == 1:
        yield from ((v,) for v in _PRODUCT_DOMAIN)
        return
    for rest in _product_values(count - 1):
        for v in _PRODUCT_DOMAIN:
            yield (v,) + rest


def prove_diamond_correlation(consumer, facts, dpc, base, index):
    """Prove branch dpc tests a set-correlated 0/1 selector.

    Either rule suffices (a disjunction of sound proofs): the
    last-write rule for masked/direct/spill shapes, or the product
    rule tracking the selector and its spill slots across loops.
    Diamonds prove against flag/null/armed base evidence only,
    never each other, so there is no circularity. Returns set/unset
    edges or None.
    """
    proven = _prove_diamond_lastwrite(consumer, facts, dpc, base, index)
    if proven is not None:
        return proven
    return _prove_diamond_product(consumer, facts, dpc, base)


def switch_evidence(prog, consumer, facts):
    """Set/unset evidence edges plus reachability regions for verdicts.

    Flag group (same cell), null-lookup-fail (no row means unset),
    armed-clear (unarmed means unset by the arming invariant) and
    every proven-correlated diamond. Mixed set/unset evidence is
    infeasible by the pins above, so verdicts exclude it.
    """
    group = flag_consistency_group(prog, consumer)
    set_edges = set(group["set_edges"])
    unset_edges = set(group["unset_edges"])
    for npc, fail in prog.null_branches.items():
        unset_edges.add((npc, fail))
    for apc, (_armed, clear) in prog.armed_branches.items():
        unset_edges.add((apc, clear))
    base = {"set_edges": set_edges, "unset_edges": unset_edges}
    index = {}
    for q, text in consumer.insns:
        mask = re.fullmatch(r"([rw]\d+) &= 0x1", text)
        if mask:
            index.setdefault(("mask", reg(mask[1])), []).append(q)
            continue
        mov = re.fullmatch(r"([rw]\d+) = ([rw]\d+)", text)
        if mov:
            index.setdefault(("def", reg(mov[1])), []).append((q, "mov", reg(mov[2])))
            continue
        put = re.fullmatch(r"([rw]\d+) = \*\(u64 \*\)\(r10 - 0x([0-9a-f]+)\)", text)
        if put:
            index.setdefault(("def", reg(put[1])), []).append((q, "reload", -int(put[2], 16)))
    diamonds = {}
    for dpc, _ in consumer.insns:
        proven = prove_diamond_correlation(consumer, facts, dpc, base, index)
        if proven is not None:
            diamonds[dpc] = proven
    for dpc, proven in diamonds.items():
        set_edges.add((dpc, proven["set_edge"]))
        unset_edges.add((dpc, proven["unset_edge"]))
    entry = consumer.insns[0][0]
    region, no_evidence = evidence_regions(consumer.graph, entry, set_edges, unset_edges)
    return {"diamonds": diamonds, "set_edges": set_edges, "unset_edges": unset_edges,
            "flag_members": group["members"], "set_region": region,
            "no_evidence": no_evidence}


def set_exclusive_readers(consumer, evidence):
    """Argument readers on code only a set-consistent path reaches.

    A pc is set-exclusive when some feasible set-consistent path
    reaches it and no path avoiding every set edge does. Returns
    (pc, kind, target) triples like set_arm_argument_reads.
    """
    entry = consumer.insns[0][0]
    clean = _creach(consumer, [entry], forbidden=evidence["set_edges"])
    reads = set()
    for pc in evidence["set_region"]:
        if pc in clean:
            continue
        target = consumer.calls.get(pc, "")
        if any(target.endswith(suffix) for suffix in ARGUMENT_READER_SUFFIXES):
            reads.add((pc, "internal", target))
        if pc in consumer.helper and consumer.text[pc] in USER_READ_HELPERS:
            reads.add((pc, "helper", consumer.text[pc]))
    return reads


def require_unset_placed(consumer, evidence, pc, label):
    """Pin pc off every feasible set-consistent path, with evidence."""
    require(pc not in evidence["set_region"],
            label + ": descriptor source reaches only via unset evidence")
    require(pc not in evidence["no_evidence"],
            label + ": descriptor source reaches without switch evidence")


def descriptor_source_contract(consumer, variant, blocks, initial=None, outlined=False,
                               gate="live"):
    """Prove the switch-gated descriptor source of one consumer.

    Every DESCRIPTORS lookup must be keyed by the cookie high word on
    the narrowing-off side only. Live-gated consumers (entries) read
    the switch cell, with the armed short-circuit as an explicitly
    allowed shape: every lookup, marker call and cookie-keyed object
    use must be unreachable by any feasible set-consistent path and
    must carry switch evidence. Stored-gated consumers (returns)
    resolve the entry's START-stored bit instead and must not read
    the live cell at all: the joined must-facts must carry ("stored",
    "unset"). Code reachable only via a set edge must read no call
    arguments. Returns the switch inventory the tests pin.
    """
    facts0 = consumer.facts(initial)
    identity = getattr(consumer, "identity", (consumer.section, consumer.name))
    # Unknown-poisonous lookup classification (B2 bypass-path): every
    # reachable helper lookup must resolve its map. A bypass join
    # diluting r1 below a known map would otherwise drop the site
    # from every check set below and evade silently.
    for call_pc, call_text in consumer.insns:
        if call_pc in consumer.helper and call_text == "call 0x1" and call_pc in facts0:
            r1 = facts0[call_pc].get("r1")
            require(isinstance(r1, tuple) and r1 and r1[0] == "map",
                    consumer.label(call_pc) + ": helper lookup resolves its map")
    switches = [pc for pc, text in consumer.insns
                if pc in consumer.helper and text == "call 0x1"
                and facts0.get(pc, {}).get("r1") == ("map", "SLOT_COUNT_ONLY")]
    if gate == "stored":
        # Stored-gated consumers (returns) resolve the entry's
        # START-stored bit and must never read the live cell: a live
        # re-read here fails the proof outright.
        require(not switches,
                consumer.name + ": stored-bit returns must not read the live switch")
    else:
        require(switches, consumer.name + ": descriptor source requires a SLOT_COUNT_ONLY read")
    for pc in switches:
        state = facts0.get(pc, {})
        require(stack_read(state, state.get("r2"), 4) == ("low", identity),
                consumer.label(pc) + ": SLOT_COUNT_ONLY cookie key")
    prog = _SwitchConsumer(consumer.section, consumer.name, consumer.lines, consumer.calls,
                           set(switches), identity)
    facts = prog.facts(initial)
    # Live verdicts rest on switch evidence (flag group, null-fail,
    # armed-clear and proven-correlated diamonds). Stored gates
    # establish ("stored", "unset") from the START capture word.
    gate_key = ("stored",)
    gate_off = ("stored", "unset")
    gate_branches = prog.stored_branches if gate == "stored" else prog.flag_branches
    evidence = switch_evidence(prog, consumer, facts) if gate == "live" else None
    stored_rmw = []
    if gate == "stored":
        # The gated word is entry-written and return-read. A stored
        # consumer may only read-modify-write it preserving bit 8 (a
        # later reader of the same row, length before full, must see
        # the entry's bit); a full-word overwrite fails outright.
        for pc, text in consumer.insns:
            match = STORE.fullmatch(text)
            verdict = _gated_store_class(consumer, facts, pc, text, None)
            if verdict == ("reject-unresolved",):
                require(False, consumer.label(pc)
                        + ": stored +0x100 store resolves its address")
            if verdict == ("reject-shape",):
                require(False, consumer.label(pc)
                        + ": stored gated-word overwrite is an exact u32 store")
            if verdict != ("exact",):
                continue
            addr = address(facts.get(pc, {}), match[2], match[3], match[4])
            kind, ops = _classify_capture_store(consumer, facts, pc, match[5], addr[1])
            require(kind == "rmw",
                    consumer.label(pc) + ": stored-bit consumers must not overwrite the gated word")
            _require_rmw_preserves(consumer, facts, ops,
                                   ": stored read-modify-write preserves the gated bit")
            stored_rmw.append(pc)
        # Callee clobber rule: a stored consumer cannot
        # re-establish (it holds no initial store), so any call
        # that may write the gated word refuses outright.
        for pc, text in consumer.insns:
            if not text.startswith("call "):
                continue
            clobbers, why = _gated_call_clobbers(consumer, facts, pc, blocks=blocks)
            require(not clobbers, consumer.label(pc)
                    + ": stored call clobbers the gated word: " + "; ".join(why))
    lookups = [pc for pc, text in consumer.insns
               if pc in consumer.helper and text == "call 0x1"
               and facts0.get(pc, {}).get("r1") == ("map", "DESCRIPTORS")]
    require(lookups, consumer.name + ": descriptor source requires a DESCRIPTORS read")
    for pc in lookups:
        if gate == "stored":
            require(facts.get(pc, {}).get(gate_key) == gate_off,
                    consumer.label(pc) + ": descriptor source joins the count-only arm")
        else:
            require_unset_placed(consumer, evidence, pc, consumer.label(pc))
    obj_lookups = [pc for pc, text in consumer.insns
                   if pc in consumer.helper and text == "call 0x1"
                   and facts0.get(pc, {}).get("r1") == ("map", "OBJECT_DESCRIPTORS")]
    for pc in obj_lookups:
        # Object-block internals key OBJECT_DESCRIPTORS by
        # object-state-derived values under the object_required guard
        # (dynamically unset-only; the guard's correlation is lost
        # through the native START round-trip, so the switch proof
        # cannot place them). A use the proof cannot place must at
        # least not be keyed by the live cookie: that combination —
        # cookie-keyed and set-reaching — would bypass the marker.
        key = stack_read(facts0.get(pc, {}), facts0.get(pc, {}).get("r2"), 4)
        if gate == "stored":
            placed = facts.get(pc, {}).get(gate_key) == gate_off
        else:
            placed = (pc not in evidence["set_region"]
                      and pc not in evidence["no_evidence"])
        require(placed or key != ("high", identity),
                consumer.label(pc) + ": descriptor source (OBJECT_DESCRIPTORS) is cookie-keyed off the unset side")
    marker_calls = [pc for pc, target in consumer.calls.items()
                    if target.endswith("object_marker_for")]
    for pc in marker_calls:
        if gate == "stored":
            require(facts.get(pc, {}).get(gate_key) == gate_off,
                    consumer.label(pc) + ": descriptor source (object_marker_for) joins the count-only arm")
        else:
            require_unset_placed(consumer, evidence, pc, consumer.label(pc))
    exits = {pc for pc, text in consumer.insns if text == "exit"}
    live_set = [pc for pc, (set_target, _) in gate_branches.items()
                if exits & D.reachable(consumer.graph, [set_target])]
    require(live_set, consumer.name + ": descriptor source set arm reaches no exit")
    if gate == "stored":
        set_reads = set_arm_argument_reads(consumer, prog, gate_branches)
    else:
        set_reads = set_exclusive_readers(consumer, evidence)
    require(not set_reads,
            consumer.name + ": descriptor source set arm reads arguments: "
            + ", ".join(f"{pc} {kind} {target}" for pc, kind, target in sorted(set_reads)))
    producer = producer_store_contract(prog, consumer, facts, identity, evidence,
                                        blocks) \
        if gate == "live" else {}
    return {"descriptor_source": "count_only_gated", "switch_lookups": switches,
            "flag_branches": sorted(prog.flag_branches), "descriptors_lookups": lookups,
            "object_marker_lookups": obj_lookups, "object_marker_calls": marker_calls,
            "diamonds": {dpc: dict(proven) for dpc, proven in sorted(evidence["diamonds"].items())}
            if evidence is not None else {},
            "set_region": sorted(evidence["set_region"]) if evidence is not None else [],
            "no_evidence": sorted(evidence["no_evidence"]) if evidence is not None else [],
            "set_arm_argument_reads": sorted(set_reads),
            "stored_branches": sorted(prog.stored_branches),
            "stored_gating_loads": dict(prog.stored_gating_loads),
            "stored_rmw_stores": sorted(stored_rmw),
            "armed_branches": sorted(prog.armed_branches),
            "producer_begin": producer.get("producer_begin"),
            "producer_key_base": producer.get("producer_key_base"),
            "producer_initial_stores": producer.get("producer_initial_stores", []),
            "producer_rmw_stores": producer.get("producer_rmw_stores", []),
            "producer_diamonds": producer.get("producer_diamonds", {})}


ARGUMENT_READER_SUFFIXES = ("capture_scalar", "arg_u64", "read_word", "walk_template",
                            "decode_params", "object_marker_for")
USER_READ_HELPERS = ("call 0x70", "call 0x72")


def set_arm_argument_reads(consumer, prog, branches=None):
    """Inventory argument reads on set-exclusive code.

    For every recorded gate branch (switch-flag or stored-bit), the
    pcs reachable only via its set edge must hold no argument-reader
    internal call and no user-memory helper read: narrowed code
    materializes COUNT_ONLY constants there, never a call argument.
    Shared tails are excluded by construction (reachable from the
    unset edge too); descriptor and marker uses anywhere must
    additionally pass the unset-side proof above, which a
    set-reaching use would kill.
    """
    reads = set()
    for _, (set_target, unset_target) in (branches if branches is not None
                                           else prog.flag_branches).items():
        set_only = (set(D.reachable(consumer.graph, [set_target]))
                    - set(D.reachable(consumer.graph, [unset_target])))
        for pc in set_only:
            target = consumer.calls.get(pc, "")
            if any(target.endswith(suffix) for suffix in ARGUMENT_READER_SUFFIXES):
                reads.add((pc, "internal", target))
            if pc in consumer.helper and consumer.text[pc] in USER_READ_HELPERS:
                reads.add((pc, "helper", consumer.text[pc]))
    return reads


def consumer_contract(consumer, variant, internal_blocks, initial=None, outlined=False):
    facts = consumer.facts(initial)
    identity = getattr(consumer, "identity", (consumer.section, consumer.name))
    sinks, descriptors, bounds = [], [], []
    for pc, text in consumer.insns:
        state, target = facts.get(pc, {}), consumer.calls.get(pc, "")
        map_name = state.get("r1", (None, None))
        if match := re.fullmatch(r"if ([rw]\d+) > 0x1ff goto [+-]0x[0-9a-f]+", text):
            require(state.get(reg(match[1])) == ("low", identity), consumer.label(pc)+": slot bound uses cookie low word")
            bounds.append(pc)
        if pc in consumer.helper and text in ("call 0x1", "call 0x2") and map_name[0] == "map":
            if map_name[1] in ("STATS", "RV_COUNTS", "DESCRIPTORS"):
                word = "high" if map_name[1] == "DESCRIPTORS" else "low"
                require(stack_read(state, state.get("r2"), 4) == (word, identity), consumer.label(pc)+": "+map_name[1]+" cookie key")
                sinks.append((pc, map_name[1]))
                if word == "high":
                    descriptors.append(pc)
        if target.startswith("p11_owner_start_"):
            require(stack_read(state, state.get("r1"), 4, 8) == ("low", identity), consumer.label(pc)+": START slot cookie")
            sinks.append((pc, "START"))
        if match := STORE.fullmatch(text):
            if address(state, match[2], match[3], match[4]) == ("event", 0x68):
                require(match[1] == "32" and narrow(value(state, match[5]), 32) == ("low", identity), consumer.label(pc)+": Event.slot cookie")
                sinks.append((pc, "Event.slot"))
    required = {"START"} if consumer.name == "p11_return" else {"DESCRIPTORS", "START"}
    if consumer.name not in ("p11_return", "p11_entry_template_second"):
        required.add("STATS")
    if outlined:
        required |= {"RV_COUNTS", "Event.slot"}
    require({sink for _, sink in sinks} == required, consumer.name+": sink inventory differs")
    require(len(bounds) == (0 if outlined else 1), consumer.name+": slot bound inventory")
    if bounds:
        bound = bounds[0]
        observation = {pc for pc, _ in sinks}
        rejected = D.relative_target(bound, consumer.text[bound])
        require(not observation & D.reachable(consumer.graph, [consumer.insns[0][0]], blocked={bound})
                and not observation & D.reachable(consumer.graph, [rejected]), consumer.name+": slot bound refusal/bypass")
    expected_descriptors = 0 if consumer.name == "p11_return" else 1 if outlined or consumer.name == "p11_entry_template_second" else 2
    require(len(descriptors) == expected_descriptors, consumer.name+": descriptor lookup inventory")
    fields = sorted({field for pc in descriptors for field in descriptor_contract(consumer, facts, pc)})
    selectors = [] if outlined else abi_contract(consumer, facts, variant)
    operations = operation_contract(consumer, facts, variant, internal_blocks)
    return {"section": consumer.section, "sinks": sinks, "operations": operations,
            "descriptor_fields": fields, "accepted_selectors": selectors}


def contract(disassembly, variant):
    require(variant in ("default", "unsafe"), "unknown variant")
    split = sections(disassembly)
    require(".text" in split, "missing internal text section")
    internal_blocks = D.function_blocks(split[".text"])
    internal_calls = {}
    for caller, _, pc, target in D.internal_call_targets(split[".text"]):
        if target is not None:
            internal_calls.setdefault(caller, {})[pc] = target
    scalar_body_contract(internal_blocks, internal_calls, variant)
    expected = {"p11_entry", "p11_return"}
    if variant == "unsafe":
        expected |= {"p11_entry_ia32", "p11_entry_template", "p11_entry_template_pair", "p11_entry_template_second", "p11_entry_template_types"}
    seeded_start_contract(disassembly)
    report = {}
    for section in ("uprobe", "uretprobe"):
        require(section in split, "missing "+section)
        calls = D.internal_call_targets(joined(split, section, ".text"))
        for name, lines in D.function_blocks(split[section]).items():
            if not (name.startswith("p11_entry") or name == "p11_return"):
                continue
            caller = _ReturnCaller if name == "p11_return" else _SeedCaller
            consumer = caller(section, name, lines, {pc: target for caller, _, pc, target in calls if caller == name and target is not None})
            result = consumer_contract(consumer, variant, internal_blocks)
            result["final_sinks"] = final_sink_contract(consumer, variant, result["accepted_selectors"], internal_blocks, internal_calls)
            report[name] = result
    require(set(report) == expected, "consumer inventory differs")
    return {
        "schema": SCHEMA,
        "variant": variant,
        "status": "partial",
        "verified": {
            "cookie_sink_provenance": True,
            "descriptor_materialization": True,
            "abi_refusal_before_admission": True,
            "distinct_operations_and_full_start_key": True,
            "event_slot_through_submit": True,
        },
        "unproved": ["selected decoder layout after admission", "template mode specialization",
                     "descriptor field-to-final-argument wiring after the null/non-null merge"],
        "consumers": report,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--object", required=True, type=Path)
    parser.add_argument("--variant", required=True, choices=("default", "unsafe"))
    args = parser.parse_args()
    D.map_checker()["Elf"](args.object.read_bytes())
    disassembly = subprocess.run(["llvm-objdump", "-dr", "--print-imm-hex", str(args.object)], capture_output=True, text=True, check=True).stdout
    print(json.dumps(contract(disassembly, args.variant), sort_keys=True))
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
