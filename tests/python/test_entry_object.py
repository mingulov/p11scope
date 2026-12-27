#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""Native tests; supply immutable objects with --default-object/--unsafe-object."""

import argparse
from pathlib import Path
import re
import runpy
import struct
import subprocess
import sys
from types import SimpleNamespace
import unittest

CHECKER = runpy.run_path(str(Path(__file__).resolve().parents[2] / "scripts/check-entry-object.py"))
OBJECTS = {}
OBJECT_BYTES = {}


def instructions(variant, suffix):
    blocks = CHECKER["D"].function_blocks(OBJECTS[variant])
    names = [name for name in blocks if name.endswith(suffix)]
    if len(names) != 1:
        raise AssertionError(f"ambiguous instruction owner {suffix}: {names}")
    return names[0], CHECKER["D"].instructions(blocks[names[0]])


def site(variant, suffix, pattern, occurrence=None):
    """Select an instruction role in the immutable object, before mutation."""
    _, insns = instructions(variant, suffix)
    matches = [pc for pc, text in insns if re.fullmatch(pattern, text)]
    if occurrence is None:
        if len(matches) != 1:
            raise AssertionError(f"{suffix}: expected one {pattern!r}, got {matches}")
        return matches[0]
    if not matches or occurrence >= len(matches):
        raise AssertionError(f"{suffix}: missing occurrence {occurrence} of {pattern!r}")
    return matches[occurrence]


def call_site(variant, suffix, target_suffix, occurrence=0):
    name, _ = instructions(variant, suffix)
    calls = [pc for caller, _, pc, target in CHECKER["D"].internal_call_targets(OBJECTS[variant])
             if caller == name and target is not None and target.endswith(target_suffix)]
    return calls[occurrence]


def before_call(variant, suffix, target, pattern, occurrence=0):
    call = call_site(variant, suffix, target, occurrence)
    _, insns = instructions(variant, suffix)
    return next(pc for pc, text in reversed(insns) if pc < call and re.fullmatch(pattern, text))


def after_call(variant, suffix, target, pattern, occurrence=0):
    call = call_site(variant, suffix, target, occurrence)
    _, insns = instructions(variant, suffix)
    return next(pc for pc, text in insns if pc > call and re.fullmatch(pattern, text))


def internal_callee_instruction(variant, fragment):
    """The .text relocation encodes callee start minus one."""
    blocks = CHECKER["D"].function_blocks(CHECKER["sections"](OBJECTS[variant])[".text"])
    names = [name for name in blocks if fragment in name]
    if len(names) != 1:
        raise AssertionError(f"ambiguous callee fragment {fragment}: {names}")
    pc = CHECKER["D"].instructions(blocks[names[0]])[0][0]
    return f"call {pc - 1:#x}"


def internal_contract(variant, name, disassembly=None):
    split = CHECKER["sections"](OBJECTS[variant] if disassembly is None else disassembly)
    blocks = CHECKER["D"].function_blocks(split[".text"])
    calls = {}
    for caller, _, pc, target in CHECKER["D"].internal_call_targets(split[".text"]):
        if target is not None:
            calls.setdefault(caller, {})[pc] = target
    if name == "scalar_body_contract":
        return CHECKER[name](blocks, calls, variant)
    return CHECKER[name](blocks, calls)



def entry_contract(variant, name, disassembly=None):
    """Exercise final entry sinks without hiding behind an earlier contract."""
    split = CHECKER["sections"](OBJECTS[variant] if disassembly is None else disassembly)
    blocks = CHECKER["D"].function_blocks(split[".text"])
    calls = {}
    for caller, _, pc, target in CHECKER["D"].internal_call_targets(CHECKER["joined"](split, "uprobe", ".text")):
        if target is not None:
            calls.setdefault(caller, {})[pc] = target
    consumer = CHECKER["_SeedCaller"]("uprobe", name,
        CHECKER["D"].function_blocks(split["uprobe"])[name], calls[name])
    selectors = [0x33] if variant == "unsafe" and name == "p11_entry" else [0x23] if name == "p11_entry_ia32" else [0x23, 0x33]
    return CHECKER["final_sink_contract"](consumer, variant, selectors, blocks, calls)



def return_contract(variant, disassembly=None):
    split = CHECKER["sections"](OBJECTS[variant] if disassembly is None else disassembly)
    blocks = CHECKER["D"].function_blocks(split[".text"])
    calls = {}
    for caller, _, pc, target in CHECKER["D"].internal_call_targets(CHECKER["joined"](split, "uretprobe", ".text")):
        if target is not None:
            calls.setdefault(caller, {})[pc] = target
    root = CHECKER["_SeedCaller"]("uretprobe", "p11_return",
        CHECKER["D"].function_blocks(split["uretprobe"])["p11_return"], calls["p11_return"])
    return CHECKER["final_sink_contract"](root, variant, [0x23, 0x33], blocks, calls)



def stored_handoff_calls(variant, disassembly=None):
    """Every (caller, call_pc, consumer) handoff into a stored consumer."""
    split = CHECKER["sections"](OBJECTS[variant] if disassembly is None else disassembly)
    text = CHECKER["joined"](split, "uretprobe", ".text")
    return sorted((caller, pc, target)
                  for caller, _, pc, target in CHECKER["D"].internal_call_targets(text)
                  if target is not None and target.endswith(("ordinary_return",
                                                              "object_return_ordinary")))


def handoff_case(variant, section, caller, call_pc, disassembly=None):
    """Prove caller hands its resolved row at call_pc; return the report."""
    split = CHECKER["sections"](OBJECTS[variant] if disassembly is None else disassembly)
    text = CHECKER["joined"](split, section, ".text")
    calls = {pc: target for caller_, _, pc, target in CHECKER["D"].internal_call_targets(text)
             if caller_ == caller and target is not None}
    lines = CHECKER["D"].function_blocks(split[section])[caller]
    consumer = CHECKER["_SwitchConsumer"](section, caller, lines, calls, set(), (section, caller))
    facts = consumer.facts()
    report = CHECKER["stored_handoff_contract"](consumer, facts, call_pc, (section, caller))
    return report, consumer, facts


def consumer_case(variant, suffix, disassembly=None, owned_token=7):
    split = CHECKER["sections"](OBJECTS[variant] if disassembly is None else disassembly)
    matches = [(section, name, lines) for section in ("uprobe", "uretprobe", ".text")
               for name, lines in CHECKER["D"].function_blocks(split[section]).items() if name.endswith(suffix)]
    if len(matches) != 1:
        raise AssertionError((suffix, len(matches)))
    section, name, lines = matches[0]
    text = CHECKER["joined"](split, section) if section == ".text" else CHECKER["joined"](split, section, ".text")
    calls = {pc: target for caller, _, pc, target in CHECKER["D"].internal_call_targets(text) if caller == name and target is not None}
    outlined = section == ".text" and name.endswith(("ordinary_return", "object_return", "object_return_ordinary"))
    cls = CHECKER["_ReturnCaller"] if outlined or name == "p11_return" else CHECKER["_SeedCaller"]
    initial = {"r1": ("context", 0), "r2": ("external_key", ("uretprobe", "p11_return"), 0),
        "r3": ("owned", owned_token, 0), "r4": ("scope_flags", ("uretprobe", "p11_return")),
        "r5": ("constant", 0), "r10": ("stack", 0)} if outlined else None
    return cls(section, name, lines, calls), initial, CHECKER["D"].function_blocks(split[".text"]), outlined


def consumer_contract(variant, suffix, disassembly=None):
    consumer, initial, blocks, outlined = consumer_case(variant, suffix, disassembly)
    return CHECKER["consumer_contract"](consumer, variant, blocks, initial, outlined)


def descriptor_source_case(variant, suffix, disassembly=None, gate="live", owned_token=7):
    consumer, initial, blocks, outlined = consumer_case(variant, suffix, disassembly,
                                                       owned_token=owned_token)
    # No r3 seeding for root-shaped stored consumers (template_second
    # resolves its own row via owner_start_get): the stored proof must
    # use the proven row, never an assumed one. Outlined consumers
    # already carry their START-parameter initial from consumer_case.
    return CHECKER["descriptor_source_contract"](consumer, variant, blocks, initial, outlined,
                                                 gate=gate)


def object_return_proof(variant, disassembly=None):
    """Run the actual outlined CFG, including its refused ordinary-base arm."""
    consumer, initial, _, _ = consumer_case(variant, "object_return", disassembly)
    reads = [pc for pc, text in consumer.insns if pc in consumer.helper and text == "call 0x70"]
    if len(reads) != 6:
        raise AssertionError((consumer.name, reads))
    # Independent LP64/IA32 retained-return ABI, as specified by the producer.
    sites = dict(zip(reads, ((0x30, 12, 1), (0x20, None, 1), (0x30, 1, 1),
                            (0x20, None, 0), (0x30, 1, 0), (0x30, 12, 0))))
    proof = CHECKER["_ReturnProof"](0, True, 7, "object", sites)
    facts = consumer.facts(initial | {("live", 7): True}, proof)
    return consumer, facts, proof


def entry_role_contract(variant, name, role, disassembly=None):
    original, _, blocks, _ = consumer_case(variant, name, disassembly)
    consumer = CHECKER["_OwnedCaller"](original.section, name, original.lines, original.calls)
    split = CHECKER["sections"](OBJECTS[variant] if disassembly is None else disassembly)
    internal_calls = {}
    for caller, _, pc, target in CHECKER["D"].internal_call_targets(split[".text"]):
        if target is not None:
            internal_calls.setdefault(caller, {})[pc] = target
    consumer.closed_callees = CHECKER["closed_entry_callees_contract"](blocks, internal_calls)
    calls = sorted(pc for pc, target in consumer.calls.items() if target.endswith("capture_scalar"))
    if len(calls) != 9:
        raise AssertionError((name, calls))
    owner = next(pc for pc, target in consumer.calls.items() if target == "p11_owner_start_begin")
    proof = CHECKER["_OwnedSinkProof"](role, int(name.endswith("ia32")), True, ("owned", owner, 0),
        calls=dict(zip(calls, (6, 7, 10, 11, 9, 8, 16, "join", "get"))))
    proof.decoder_required = variant == "unsafe" and role == 8
    consumer.facts(proof=proof)
    return proof


def mechanism_guard(variant, name):
    _, insns = instructions(variant, name)
    store = next(pc for pc, text in insns if re.fullmatch(r"\*\(u64 \*\)\(r[6-9] \+ 0x20\) = r\d+", text))
    return next((pc, text) for pc, text in reversed(insns) if pc < store and re.fullmatch(r"if r\d+ == 0x0 goto .*", text))


def request_publication_case(variant, disassembly=None, initial_patch=None, post_write=None):
    """Actual unpack CFG with the independently specified private row ABI.

    This is one cell's publication seam, not a proof of the enclosing loop or
    the producer's target-read policy. The complete contract checks those
    caller paths and the actual closed-callee masks separately.
    """
    original, _, blocks, _ = consumer_case(variant, "p11_entry", disassembly)
    split = CHECKER["sections"](OBJECTS[variant] if disassembly is None else disassembly)
    internal_calls = {}
    for caller, _, pc, target in CHECKER["D"].internal_call_targets(split[".text"]):
        if target is not None:
            internal_calls.setdefault(caller, {})[pc] = target
    consumer = CHECKER["_OwnedCaller"](original.section, original.name, original.lines, original.calls)
    consumer.closed_callees = CHECKER["closed_entry_callees_contract"](blocks, internal_calls)
    reference, _, _, _ = consumer_case(variant, "p11_entry")
    start = next(pc for pc, target in reference.calls.items() if target == "p11_request_cell")
    value_store = next(pc for pc, text in reference.insns if pc > start and re.fullmatch(r"\*\(u16 \*\).*", text))
    end = next(pc for pc, text in reference.insns if pc > value_store and text.startswith("if "))
    cell = "r"+CHECKER["STORE"].fullmatch(reference.text[value_store])[2]
    flags_load = next(CHECKER["LOAD"].fullmatch(text) for pc, text in reference.insns
                      if pc > value_store and re.fullmatch(r"w\d+ = \*\(u8 \*\)\(r\d+ \+ 0x181\)", text))
    row = "r"+flags_load[3]
    # Follow the actual accumulator into its final side.flags store. The unit
    # seam executes one cell, so redirect its enclosing loop guard to that
    # suffix; the full caller proof separately checks the real bounded loop.
    suffix = next(pc for pc, text in reference.insns if pc > end and
                  re.fullmatch(r"w\d+ = \*\(u16 \*\)\(r\d+ \+ 0x1ac\)", text))
    last = next(pc for pc, text in reference.insns if pc > suffix and
                re.fullmatch(r"\*\(u16 \*\)\(r\d+ \+ 0x1ac\) = w\d+", text))
    stop = next(pc for pc, _ in reference.insns if pc > last)
    consumer.text[end] = "goto +0x0"
    consumer.text[stop] = "exit"
    consumer.insns = [(pc, consumer.text[pc]) for pc, _ in consumer.insns
                      if start <= pc <= end or suffix <= pc <= stop]
    consumer.graph = {pc: ([suffix] if pc == end else [] if pc == stop else consumer.graph[pc])
                      for pc, _ in consumer.insns}
    proof = CHECKER["_OwnedSinkProof"](6, 0, True, ("owned", 77, 0))
    initial = {"r1": ("object_scalar", 55, 8, 64), "r2": ("object_scalar", 55, 9, 64),
        "r3": ("constant", 0), "r4": ("constant", 0), "r5": ("constant", 0),
        "r10": ("stack", 0), row: ("side", 22, 0), cell: ("side", 22, 354),
        ("object_table_side", 55): 22, ("object_descriptor_live", 55): True,
        ("side_owner", 22): 77, ("side_live", 22): True, ("live", 77): True,
        ("object_pair_ok", 0): True, ("list_flags_safe", 22, 0): True,
        ("owned_word", 77, 8, 8): ("scalar", 6, 64), ("success",): True}
    for _, text in consumer.insns:
        match = CHECKER["LOAD"].fullmatch(text)
        if match and match[3] == "10":
            pointer = -int(match[5], 16) if match[4] == "-" else int(match[5], 16)
            initial[("stack", pointer, int(match[2])//8)] = ("constant", 0)
    # A previous cell's contribution makes the accumulator merge causal even
    # on this one-cell slice: its earlier temporary holds only the new cell.
    folded = max(pc for pc, text in reference.insns if value_store < pc < end
                 and CHECKER["STORE"].fullmatch(text) and "(r10 " in text)
    prior = next(CHECKER["LOAD"].fullmatch(text) for pc, text in reversed(reference.insns)
                 if pc < folded and CHECKER["LOAD"].fullmatch(text) and "(r10 " in text)
    previous = ("incoming-request-contribution", variant)
    offset = int(prior[5], 16) * (-1 if prior[4] == "-" else 1)
    initial[("stack", offset, int(prior[2])//8)] = ("contribution", frozenset({previous}), 0x14)
    initial[("contrib_expected", previous)] = True
    initial[("contrib_side", previous)] = 22
    states = consumer.facts(initial | (initial_patch or {}), proof)
    if post_write:
        consumer.text[stop] = post_write.replace("SIDE", row)
        consumer.proof = proof
        for state in states[stop].values():
            proof.check_sink(consumer, stop, consumer.step(stop, state))
    return proof


def consumer_names(variant):
    names = ["p11_entry", "p11_return", "ordinary_return", "object_return"]
    if variant == "unsafe":
        names += ["p11_entry_ia32", "p11_entry_template", "p11_entry_template_pair",
                  "p11_entry_template_second", "p11_entry_template_types"]
    return names


def mutate(disassembly, function, pc, old, new, internal_call=False, helper_call=False):
    """Change exactly one decoded instruction, retaining its actual-object origin."""
    symbols = list(re.finditer(r"(?m)^[0-9a-f]+ <([^>]+)>:$", disassembly))
    matches = [i for i, symbol in enumerate(symbols) if symbol[1] == function]
    if len(matches) != 1:
        raise AssertionError(f"ambiguous function {function}")
    index = matches[0]
    start = symbols[index].end()
    end = symbols[index + 1].start() if index + 1 < len(symbols) else len(disassembly)
    block = disassembly[start:end]
    pattern = rf"(?m)(^\s*{pc}:[^\n]*\t)({re.escape(old)})(\s*(?:<[^>]+>)?$)"
    def replacement(match):
        prefix = match[1]
        if internal_call or helper_call:
            opcode = "85 10" if internal_call else "85 00"
            prefix, count = re.subn(r"(^\s*\d+:\s+)[0-9a-f]{2} [0-9a-f]{2}",
                lambda found: found[1]+opcode, prefix)
            if count != 1:
                raise AssertionError("mutation did not select one instruction opcode")
        return prefix+new+match[3]
    changed, count = re.subn(pattern, replacement, block)
    if count != 1 or changed == block:
        raise AssertionError(f"mutation did not change {function}:{pc}: {old!r}")
    return disassembly[:start] + changed + disassembly[end:]


_AUDIT_STRIDE = 0x100000
_AUDIT_CLEAN = ("constant", "finite", "stack", "map", "result", "descriptor",
                "owned", "side", "event", "function_value", "external_key",
                "object_descriptor", "field", "object_field", "scalar",
                "pid_tgid", "ktime_ns", "cookie", "low", "high", "low_shifted",
                "seed_value", "selector", "stored_flag", "stored_flag_masked",
                "switch_flag", "scope_flags", "scope_flags_masked")
# Leaf callees (no nested internal calls) derive first; nested
# callees compose through the derived leaf summaries.
_AUDIT_LEAF_KEYS = [
    "p11_read_ia32_arg",
    "p11_alias_scan",
    "p11_instance_entry",
    "p11_object_side_get",
    "_RINv_13p11scope_ebpf18decode_params_implKb0_EB2_",
    "_RINv_13p11scope_ebpf18decode_params_implKb1_EB2_",
    "_RNv_13p11scope_ebpf20capture_async_target",
    "_RINv_13p11scope_ebpf18walk_template_implKb0_EB2_",
    "_RINv_13p11scope_ebpf18walk_template_implKb1_EB2_",
    "_RINv_13p11scope_ebpf19walk_template_typesKb0_EB2_",
    "_RINv_13p11scope_ebpf19walk_template_typesKb1_EB2_",
    "_RNv_13p11scope_ebpf10scope_auth",
    "p11_alias_capacity",
    "p11_stable_cell",
    "p11_owner_lease",
    "p11_owner_refund",
    "_RINv_20p11scope_ebpf_common14object_capture25classify_derive_mechanismNt_13p11scope_ebpf9BpfReaderEB1n_",
    "_RNv_13p11scope_ebpf16object_emit_find",
    "_RNv_13p11scope_ebpf17async_get_id_fact",
    "_RNv_13p11scope_ebpf17object_marker_for",
    "_RNv_13p11scope_ebpf18object_fill_return",
    "p11_instance_coverage_cell",
    "p11_instance_scope_gap",
    "p11_object_fault",
    "p11_root_current_tag",
]
_AUDIT_NESTED_KEYS = [
    "p11_decode_params",
    "p11_walk_template",
    "p11_walk_template_types",
    "_RNv_13p11scope_ebpf23object_record_entry_abi",
    "_RNv_13p11scope_ebpf16object_entry_kem",
    "_RNv_13p11scope_ebpf16object_tail_fill",
    "_RNv_13p11scope_ebpf16scope_flags_word",
    "_RNv_13p11scope_ebpf17object_entry_find",
    "_RNv_13p11scope_ebpf17object_fill_entry",
    "_RNv_13p11scope_ebpf19object_entry_derive",
    "_RNv_13p11scope_ebpf20object_entry_results",
    "_RINv_20p11scope_ebpf_common14object_capture17classify_get_slotQNt_13p11scope_ebpf9BpfReaderQNCNvB1g_26object_emit_get_attributes0EB1g_",
    "_RNv_13p11scope_ebpf26object_emit_get_attributes",
    "p11_owner_start_aggregate",
    "p11_request_cell",
]
# Onboarded callees called from scanned consumers (gated-word
# rule): leaves first, then nested in topo order (settle before
# its parents, remove before ordinary_return). Journal-only keys
# derive in the journal suite; main objects skip them here.
_AUDIT_ONBOARD_LEAVES = [
    "p11_owner_start_get",
    "p11_instance_return",
    "p11_link_current_identity",
    "p11_journal_return",
    "p11_journal_side_lookup",
    "p11_owner_current",
    "p11_journal_reserve",
    "p11_journal_submit",
    "_RNvMs_Nt_20p11scope_ebpf_common4nestNt_9NestState8on_entry",
    "_RNvMs_Nt_20p11scope_ebpf_common4nestNt_9NestState5drain",
]
_AUDIT_ONBOARD_NESTED = [
    "p11_journal_settle_finish",
    "p11_journal_settle_prepare",
    "p11_owner_start_begin",
    "p11_owner_start_remove",
    "p11_journal_returning",
    "p11_owner_start_remove_reason",
    "_RNv_13p11scope_ebpf15ordinary_return",
    "_RNv_13p11scope_ebpf10nest_entry",
]
# Curator pins: (table key, table name) pairs whose pinned value is
# verified by a dedicated proof instead of the body re-derivation,
# because the derivation is structurally over-conservative for them
# (arg-generic dynamic extents for site-precise map-local writes).
# Every pair needs a killing test below (flipping the pin must flip
# a live proof) plus a soundness witness named in the reason.
# Drift on any other pin still fails loudly.
_AUDIT_CURATOR_PINS = {
    # bounds (): nest_entry writes only its own frame plus the
    # NEST/INTERNAL/EVIDENCE maps; no caller-memory pointer is
    # passed at any call site (witness:
    # test_nest_entry_passes_no_caller_memory). The derivation
    # attributes (r2, r3, r4, 0, None) through value flow; pinning
    # that would phantom-poison every live consumer.
    ("_RNv_13p11scope_ebpf10nest_entry", "bounds"): "no caller-memory args",
    # gated False: nest_entry writes no START row transitively
    # (witness: test_listed_callees_write_no_start_transitively).
    # The derivation reports True from the dynamic extent's
    # may-alias-owned; pinning that would refuse every stored
    # consumer calling it.
    ("_RNv_13p11scope_ebpf10nest_entry", "gated"): "no START writes",
}
# Per-object presence pins: main-only keys derive here, never in
# the journal suite; journal-only keys derive there, skipped
# here. Drift fails loudly on both sides.
_AUDIT_MAIN_ONLY = frozenset({
    "_RINv_20p11scope_ebpf_common14object_capture25classify_derive_mechanismNt_13p11scope_ebpf9BpfReaderEB1n_",
    "_RINv_13p11scope_ebpf18decode_params_implKb0_EB2_",
    "_RINv_13p11scope_ebpf18decode_params_implKb1_EB2_",
    "_RNv_13p11scope_ebpf20capture_async_target",
    "_RINv_13p11scope_ebpf18walk_template_implKb0_EB2_",
    "_RINv_13p11scope_ebpf18walk_template_implKb1_EB2_",
    "_RINv_13p11scope_ebpf19walk_template_typesKb0_EB2_",
    "_RINv_13p11scope_ebpf19walk_template_typesKb1_EB2_",
    "p11_decode_params",
    "p11_walk_template",
    "p11_walk_template_types",
    "p11_owner_start_remove",
    "_RNv_13p11scope_ebpf15ordinary_return",
})
_AUDIT_JOURNAL_ONLY = frozenset({
    "p11_journal_return",
    "p11_journal_side_lookup",
    "p11_owner_current",
    "p11_journal_reserve",
    "p11_journal_submit",
    "p11_journal_settle_finish",
    "p11_journal_settle_prepare",
    "p11_journal_returning",
    "p11_owner_start_remove_reason",
})


def _audit_arg_target(seed):
    """May-derive-from-entry-arg target with a per-seed cache tag."""
    def argt(fact):
        if not isinstance(fact, tuple) or not fact:
            return None
        if fact == ("context", seed):
            return True
        if fact[0] in _AUDIT_CLEAN:
            return False
        return None
    argt._tag = ("audit-arg", seed)
    return argt


def _audit_consumer(variant, name, returns=None):
    """Seeded Consumer over a .text callee body, its facts and calls."""
    split = CHECKER["sections"](OBJECTS[variant])
    blocks = CHECKER["D"].function_blocks(split[".text"])
    lines = blocks[name]
    text = CHECKER["joined"](split, ".text")
    calls = {pc: target for caller, _, pc, target in CHECKER["D"].internal_call_targets(text)
             if caller == name and target is not None}
    if returns is None:
        consumer = CHECKER["Consumer"](".text", name, lines, calls)
    else:
        class AuditConsumer(CHECKER["Consumer"]):
            def step(self, pc, incoming):
                state = super().step(pc, incoming)
                # memset (builtin, no body) keeps r0 unknown: plain
                # walks recurse through it, which models its r1
                # passthrough conservatively.
                if pc in self.calls and pc not in self.helper \
                        and self.calls[pc] != "memset":
                    key = CHECKER["_normalize_callee"](self.calls[pc])
                    if key not in returns:
                        raise AssertionError(
                            f"{name}:{pc}: nested call to unaudited {self.calls[pc]}")
                    state["r0"] = ("audit_return", key)
                return state
        consumer = AuditConsumer(".text", name, lines, calls)
    initial = {"r10": ("stack", 0)}
    for index, reg in enumerate(["r1", "r2", "r3", "r4", "r5"]):
        initial[reg] = ("context", _AUDIT_STRIDE * (index + 1))
    return consumer, consumer.facts(initial), calls


def _audit_decode_arg(fact, where):
    """(arg number, offset) for an arg-precise fact; None if safe.

    Own-frame, map-ish and scalar/engine-trusted facts cannot be
    caller-arg writes. A context fact far from every seed is an
    audit failure (unattributable); absent facts resolve through
    the may-derive queries in the caller.
    """
    if fact[0] in ("stack", "map", "result", "descriptor", "owned", "side", "event"):
        return None
    if fact[0] == "context" and isinstance(fact[1], int):
        for n in range(1, 6):
            off = fact[1] - _AUDIT_STRIDE * n
            if abs(off) < _AUDIT_STRIDE // 2:
                return (n, off)
        raise AssertionError(f"{where}: unattributable context fact {fact!r}")
    return None


def _audit_may_args(consumer, facts, reg, pc, returns=None):
    """Entry args the value may derive from (arg-taint walk)."""
    found = []
    for n in range(1, 6):
        target = _audit_arg_target(_AUDIT_STRIDE * n)
        if CHECKER["_may_hold"](consumer, facts, reg, pc, target,
                                _returns=returns, _returns_ok=returns is not None):
            found.append(n)
    return found


def _audit_nested_arg(effects, consumer, facts, pc, reg, lo, hi, taints, label):
    """Compose one nested-call argument's write effect.

    Present non-memory facts (frame, maps, scalars) cannot be
    caller-arg writes and are skipped; present owned facts resolve
    per may-deriving argument with the fact offset; present context
    facts decode exactly; absent or tainted-return facts attribute
    dynamically per may-deriving argument (fail closed).
    """
    fact = facts.get(pc, {}).get(reg)
    if fact is None:
        for n in _audit_may_args(consumer, facts, reg, pc, taints):
            _audit_effects(effects, n, 0, None)
        return
    if fact[0] == "audit_return":
        if not taints.get(fact[1], True):
            return
        for n in _audit_may_args(consumer, facts, reg, pc, taints):
            _audit_effects(effects, n, 0, None)
        return
    if fact[0] == "owned":
        for n in _audit_may_args(consumer, facts, reg, pc, taints):
            if hi is None:
                _audit_effects(effects, n, 0, None)
            else:
                _audit_effects(effects, n, fact[2] + lo, fact[2] + hi)
        return
    if fact[0] in _AUDIT_CLEAN:
        return
    decoded = _audit_decode_arg(fact, f"{label}:{pc}")
    if decoded is None:
        return
    n, off = decoded
    if hi is None:
        _audit_effects(effects, n, 0, None)
    else:
        _audit_effects(effects, n, off + lo, off + hi)


def _audit_effects(effects, arg, lo, hi):
    """Merge a (lo, hi) write (hi None = dynamic) into per-arg effects."""
    prev = effects.get(arg)
    if prev is None:
        effects[arg] = [lo, hi]
        return
    if prev[1] is None or hi is None:
        effects[arg] = [0, None]
        return
    effects[arg] = [min(prev[0], lo), max(prev[1], hi)]


def _audit_body(variant, name, bounds, taints):
    """Derive ((arg, lo, hi), ...) for one callee body.

    bounds/taints carry the derived leaf summaries for nested
    calls (None while deriving leaves, which must have no nested
    calls at all). Every unclassifiable shape fails loudly.
    """
    leaf = bounds is None
    consumer, facts, calls = _audit_consumer(variant, name, returns=taints)
    label = f"{variant}:{name}"
    if leaf and calls:
        raise AssertionError(f"{label}: leaf gained internal calls {calls}")
    effects = {}
    for pc, text in consumer.insns:
        if pc in consumer.helper and text.startswith("call "):
            if text in CHECKER["_NON_WRITING_HELPERS"]:
                continue
            if text not in CHECKER["_BUFFER_HELPERS"]:
                raise AssertionError(f"{label}:{pc}: unknown helper {text}")
            state = facts.get(pc, {})
            base = state.get("r1")
            size = state.get("r2")
            # Central size rule: only a non-negative constant within
            # the page cap resolves exactly; negative, huge, or
            # non-constant sizes stay dynamic (a BPF -0x1 is u64-max,
            # never a small interval).
            extent = size[1] if CHECKER["_effect_size_valid"](size) else None
            if base is not None and base[0] == "stack":
                continue  # own frame whatever the size
            if base is None:
                for n in _audit_may_args(consumer, facts, "r1", pc, taints):
                    _audit_effects(effects, n, 0, None)
                continue
            decoded = _audit_decode_arg(base, f"{label}:{pc}")
            if decoded is not None:
                n, off = decoded
                if extent is None:
                    _audit_effects(effects, n, 0, None)
                else:
                    _audit_effects(effects, n, off, off + extent)
            continue
        if text.startswith("call ") and pc not in consumer.helper and pc not in calls:
            raise AssertionError(f"{label}:{pc}: unresolved internal call")
        if pc in calls:
            target = calls[pc]
            if target == "memset":
                # Compiler builtin (no body): [r1, r1+r3), with the
                # size resolved exactly only under the central size
                # rule (non-negative constant within the page cap);
                # anything else stays dynamic, as for buffer helpers.
                size = facts.get(pc, {}).get("r3")
                extent = size[1] if CHECKER["_effect_size_valid"](size) else None
                _audit_nested_arg(effects, consumer, facts, pc, "r1", 0, extent,
                                  taints, label)
                continue
            key = CHECKER["_normalize_callee"](target)
            if leaf or key not in bounds:
                raise AssertionError(f"{label}:{pc}: nested call to {target}")
            for reg, lo, hi in bounds[key]:
                _audit_nested_arg(effects, consumer, facts, pc, reg, lo, hi,
                                  taints, label)
            continue
        mem = CHECKER["_product_mem_write"](text or "")
        if mem is None or mem[0] == "r10":
            continue
        if mem[0] == "unknown":
            raise AssertionError(f"{label}:{pc}: unparseable write {text}")
        _, mbase, sign, off, width = mem
        base = facts.get(pc, {}).get("r" + mbase)
        if base is None:
            for n in _audit_may_args(consumer, facts, "r" + mbase, pc, taints):
                _audit_effects(effects, n, 0, None)
            continue
        if base[0] == "audit_return":
            if leaf or base[1] not in taints:
                raise AssertionError(f"{label}:{pc}: unaudited return base")
            if taints[base[1]]:
                raise AssertionError(f"{label}:{pc}: tainted return base")
            continue
        decoded = _audit_decode_arg(base, f"{label}:{pc}")
        if decoded is None:
            continue
        n, base_off = decoded
        o = base_off + int(off, 16) * (1 if sign == "+" else -1)
        _audit_effects(effects, n, o, o + width)
    return tuple(sorted(((f"r{n}", lo, hi) for n, (lo, hi) in effects.items()),
                        key=lambda entry: entry[0]))


def _audit_taint(variant, name, taints):
    """Whether any exit r0 may address caller memory.

    Tainted when r0 may derive from an entry argument or from the
    callee's own r10 frame (both address caller memory through a
    returned pointer); nested listed calls consult the derived
    phase-1 taints transitively.
    """
    consumer, facts, _ = _audit_consumer(variant, name)
    label = f"{variant}:{name}"
    exits = [pc for pc, text in consumer.insns if text == "exit"]
    if not exits:
        raise AssertionError(f"{label}: body has no exit")
    return _audit_taint_inner(consumer, facts, taints)


def _audit_owner(variant, name, taints, owners):
    """Whether the callee may return an owned (START/begin) row.

    True when the exit r0 is frame-tainted (an argument may be an
    owned row the caller passed), when the body nests a begin/get
    call or an owner-True callee, or when a START-map lookup result
    flows to an exit. Only the listed phases compose; anything
    else fails loudly. Frame taint alone is not the criterion (an
    untainted fresh return is still checked for START flow).
    """
    consumer, facts, calls = _audit_consumer(variant, name)
    label = f"{variant}:{name}"
    if _audit_taint_inner(consumer, facts, taints):
        return True
    for pc, target in calls.items():
        # memset passthrough is covered transitively by the taint
        # and flow walks below (they recurse into its arguments).
        if target == "memset":
            continue
        if target in ("p11_owner_start_begin", "p11_owner_start_get"):
            return True
        key = CHECKER["_normalize_callee"](target)
        if key not in owners:
            raise AssertionError(f"{label}:{pc}: owner of nested {target} unknown")
        if owners[key]:
            return True
    lookups = [pc for pc, text in consumer.insns
               if pc in consumer.helper and text == "call 0x1"
               and facts.get(pc, {}).get("r1") == ("map", "START")]
    exits = [pc for pc, text in consumer.insns if text == "exit"]
    for site in lookups:
        def flow_target(fact, want=("result", site)):
            if not isinstance(fact, tuple) or not fact:
                return None
            if fact == want:
                return True
            if fact[0] in _AUDIT_CLEAN:
                return False
            return None
        flow_target._tag = ("audit-startflow", site)
        for pc in exits:
            if CHECKER["_may_hold"](consumer, facts, "r0", pc, flow_target):
                return True
    return False


def _audit_taint_inner(consumer, facts, taints):
    """Frame-taint half of _audit_taint on a prepared consumer."""
    exits = [pc for pc, text in consumer.insns if text == "exit"]
    for pc in exits:
        if _audit_may_args(consumer, facts, "r0", pc, taints):
            return True
        if CHECKER["_may_hold"](consumer, facts, "r0", pc, CHECKER["_stack_target"],
                                _returns=taints, _returns_ok=taints is not None):
            return True
    return False


def _audit_return_shape(variant, name, shapes):
    """Derive the r0 return shape for one callee body.

    Exit-scan through the gated-word base classifier: every exit's
    r0 arms merge into one shape (map-row with offsets and an
    agreed map, arg numbers, stack, map, scalar, or unknown).
    Mixed pointer kinds, disagreeing maps and unknown arms fail
    closed to unknown; NULL/scalar arms beside pointer arms mark
    the shape nullable. Nested returns consult the phased shapes.
    """
    consumer, facts, _ = _audit_consumer(variant, name)
    label = f"{variant}:{name}"
    exits = [pc for pc, text in consumer.insns if text == "exit"]
    if not exits:
        raise AssertionError(f"{label}: body has no exit")
    rows, row_maps, args, kinds, nullable = set(), set(), set(), set(), False
    dynamic_rows = False
    for pc in exits:
        arms = CHECKER["_classify_arms"](consumer, facts, "r0", pc, shapes, 0, frozenset(), True)
        arms = CHECKER["_resolve_cycles"](arms)
        for arm in arms:
            if arm[0] == "row":
                if arm[2] is None:
                    dynamic_rows = True
                else:
                    rows.update(arm[2])
                row_maps.add(arm[1])
                kinds.add("row")
            elif arm[0] == "arg":
                args.add(arm[1])
                kinds.add("arg")
            elif arm[0] in ("stack", "map"):
                kinds.add(arm[0])
            elif arm[0] == "dead":
                nullable = True
            else:
                return ("unknown",)
    if kinds == {"row"}:
        agreed = next(iter(row_maps)) if len(row_maps) == 1 else None
        return ("map-row", None if dynamic_rows else frozenset(rows), agreed, nullable)
    if kinds == {"arg"}:
        return ("arg", tuple(sorted(args)), nullable)
    if kinds == {"stack"}:
        return ("stack",)
    if kinds == {"map"}:
        return ("map",)
    if not kinds and nullable:
        return ("scalar",)
    return ("unknown",)


def _audit_gated(variant, name, bounds, taints, gated, shapes):
    """Derive whether one callee body may write a START +0x100 word.

    Every body store, buffer-helper destination, memset range and
    nested-call effect classifies through the gated-word base
    classifier; arg-channeled writes stay caller-side (checked
    against the bounds tables at call sites). A nested gated
    callee, unknown bounds, an unlisted target, an unparseable
    write, an unknown helper, a START update without NOEXIST
    create-only semantics, or any gated arm fails closed to True.
    Map deletion never writes. bounds/taints/gated/shapes carry
    the phased nested summaries (None while deriving leaves).
    Returns (gated, reasons).
    """
    leaf = bounds is None
    consumer, facts, calls = _audit_consumer(variant, name)
    label = f"{variant}:{name}"
    if leaf and calls:
        raise AssertionError(f"{label}: leaf gained internal calls {calls}")
    may_args = lambda c, f, r, p: _audit_may_args(c, f, r, p, taints)
    reasons = []
    is_gated = False

    def check(ref, pc, width, store_off, tag):
        verdict = CHECKER["_classify_base"](consumer, facts, ref, pc, width,
                                             store_off, shapes, may_args=may_args)
        if verdict[0] == "gated":
            reasons.extend(f"{tag}@{pc}: {why}" for why in verdict[-1])
            return True
        if verdict[0] == "caller-side":
            reasons.append(f"{tag}@{pc}: caller-side {verdict[1]}")
        else:
            reasons.extend(f"{tag}@{pc}: {why}" for why in verdict[-1])
        return False

    for pc, text in consumer.insns:
        if pc in consumer.helper and text.startswith("call "):
            if text in ("call 0x4", "call 0x70", "call 0x71", "call 0x72", "call 0x73"):
                size = facts.get(pc, {}).get("r2")
                # Central size rule; invalid sizes take the wide
                # fail-closed width, never a small exact interval.
                extent = size[1] if CHECKER["_effect_size_valid"](size) else 512
                if check("r1", pc, extent, 0, "buf"):
                    is_gated = True
                continue
            if text == "call 0x2":
                r1 = facts.get(pc, {}).get("r1")
                if r1 is not None and r1[0] == "map" and r1[1] == "START":
                    r4 = facts.get(pc, {}).get("r4")
                    if r4 != ("constant", 1):
                        reasons.append(f"{pc}: START update without NOEXIST {r4!r}")
                        is_gated = True
                elif r1 is None or r1[0] != "map":
                    reasons.append(f"{pc}: update of unknown map {r1!r}")
                    is_gated = True
                continue
            if text in CHECKER["_NON_WRITING_HELPERS"]:
                continue
            reasons.append(f"{pc}: unknown helper {text}")
            is_gated = True
            continue
        if text.startswith("call ") and pc not in consumer.helper and pc not in calls:
            reasons.append(f"{pc}: unresolved internal call {text}")
            is_gated = True
            continue
        if pc in calls:
            target = calls[pc]
            if target == "memset":
                size = facts.get(pc, {}).get("r3")
                # Central size rule; invalid sizes take the wide
                # fail-closed width, never a small exact interval.
                extent = size[1] if CHECKER["_effect_size_valid"](size) else 512
                if check("r1", pc, extent, 0, "memset"):
                    is_gated = True
                continue
            key = CHECKER["_normalize_callee"](target)
            if leaf or key not in gated:
                reasons.append(f"{pc}: nested {target} unknown-gated")
                is_gated = True
                continue
            if gated[key]:
                reasons.append(f"{pc}: nested {target} gated")
                is_gated = True
                continue
            if key not in bounds:
                reasons.append(f"{pc}: nested {target} bounds unknown")
                is_gated = True
                continue
            for ref, lo, hi in bounds[key]:
                width = 0x1000 if hi is None else hi - lo
                if check(ref, pc, width, lo, f"nest-{target}"):
                    is_gated = True
            continue
        mem = CHECKER["_product_mem_write"](text or "")
        if mem is None or mem[0] == "r10":
            continue
        if mem[0] == "unknown":
            reasons.append(f"{pc}: unparseable write {text}")
            is_gated = True
            continue
        _, mbase, sign, off, width = mem
        store_off = int(off, 16) * (1 if sign == "+" else -1)
        if check("r" + mbase, pc, width, store_off, "store"):
            is_gated = True
    return is_gated, reasons


def _audit_bodies(variant, key):
    """True .text names normalizing to a table key (at most one)."""
    split = CHECKER["sections"](OBJECTS[variant])
    blocks = CHECKER["D"].function_blocks(split[".text"])
    found = [n for n in blocks if CHECKER["_normalize_callee"](n) == key]
    if len(found) > 1:
        raise AssertionError(f"{variant}:{key}: ambiguous bodies {found}")
    return found


class EntryObjectTests(unittest.TestCase):
    def test_object_return_paths_keep_exactly_one_retirement(self):
        for variant in OBJECTS:
            with self.subTest(variant=variant, control="actual object operations"):
                report = consumer_contract(variant, "object_return")
                operations = [role for _, role in report["operations"]]
                self.assertEqual(operations.count("START.remove1"), 8)
                self.assertEqual(operations.count("EVENTS.output"), 1)
                self.assertEqual(operations.count("EVENTS.discard"), 2)
                self.assertEqual(operations.count("EVENTS.submit"), 1)
            consumer, _, proof = object_return_proof(variant)
            self.assertTrue(proof.submits, "the actual joined object path remains reachable")
            name, texts = consumer.name, consumer.text
            output = next(pc for pc, text in consumer.insns if text == "call 0x82")
            retire = max(pc for pc, target in consumer.calls.items()
                         if pc < output and target == "p11_owner_start_remove")
            guard = next((pc, text) for pc, text in consumer.insns if retire < pc < output
                         and re.fullmatch(r"if r6 != 0x0 goto .*", text))
            first = min(pc for pc, target in consumer.calls.items() if target == "p11_owner_start_remove")
            arguments = max(pc for pc, text in consumer.insns if pc < first and text == "r1 = r10")
            changes = [
                ("missing retirement", retire, "r0 = 0x0", "fault before retirement attempt"),
                ("failed retirement cannot output", guard[0], "goto +0x0", "base output.*checked retirement"),
                ("second retirement on one return", guard[0], f"goto {arguments-guard[0]-1:+#x}", "required single retirement attempt"),
            ]
            for control, pc, new, reason in changes:
                with self.subTest(variant=variant, control=control), self.assertRaisesRegex(RuntimeError, reason):
                    object_return_proof(variant, mutate(OBJECTS[variant], name, pc, texts[pc], new))

    def test_refused_object_base_output_is_bounded(self):
        for variant in OBJECTS:
            consumer, facts, proof = object_return_proof(variant)
            output = next(pc for pc, text in consumer.insns if text == "call 0x82")
            self.assertTrue(facts[output], "the actual ordinary-base output must be checked")
            consumer.proof = proof
            try:
                for state in facts[output].values():
                    consumer.step(output, state)
                    for control, changed in (
                        ("foreign map", {"r1": ("map", "STATS")}),
                        ("base offset", {"r2": ("event", 8)}),
                        ("foreign buffer", {"r2": ("stack", -368)}),
                        ("object tail disclosure", {"r3": ("constant", 608)}),
                        ("output flags", {"r4": ("constant", 1)}),
                        ("retirement not attempted", {("retired",): False}),
                        ("retirement failed", {("settled",): False}),
                        ("object continuity not faulted", {("fault",): False}),
                    ):
                        with self.subTest(variant=variant, control=control), self.assertRaisesRegex(RuntimeError, "return.*base output"):
                            consumer.step(output, state | changed)
            finally:
                consumer.proof = None

    def test_object_return_reservation_is_disposed_once(self):
        for variant in OBJECTS:
            consumer, facts, proof = object_return_proof(variant)
            discards = [pc for pc, text in consumer.insns if text == "call 0x85"]
            self.assertEqual(len(discards), 2)
            for pc in discards:
                with self.subTest(variant=variant, discard=pc, control="missing disposal"), self.assertRaisesRegex(RuntimeError, "return.*reservation"):
                    object_return_proof(variant, mutate(OBJECTS[variant], consumer.name, pc,
                                                       consumer.text[pc], "r0 = 0x0"))
                consumer.proof = proof
                try:
                    for state in facts[pc].values():
                        disposed = consumer.step(pc, state)
                        for control, changed in (
                            ("wrong reservation", {"r1": ("event", 8)}),
                            ("discard flags", {"r2": ("constant", 1)}),
                        ):
                            with self.subTest(variant=variant, discard=pc, control=control), self.assertRaisesRegex(RuntimeError, "return.*reservation"):
                                consumer.step(pc, state | changed)
                        with self.subTest(variant=variant, discard=pc, control="duplicate disposal"), self.assertRaisesRegex(RuntimeError, "return.*reservation"):
                            consumer.step(pc, disposed | {"r1": state["r1"], "r2": state["r2"]})
                finally:
                    consumer.proof = None

    def _assert_publication_joins(self):
        for variant in OBJECTS:
            original, _, _, _ = consumer_case(variant, "p11_entry")
            token = ("publication-join", variant)
            proof = CHECKER["_OwnedSinkProof"](6, 0, True, ("owned", 77, 0))
            frame = {("publication_frame",): (token, 22, 0, frozenset({352})),
                     ("packed_mask", token): (4 << 32) | (0x14 << 40) | 0xffffffff}
            left = frame | {"r1": ("list_flags", 22, 0, frozenset({token}), 0)}
            right = frame | {"r1": ("list_flags", 22, 0, frozenset(), 0)}
            joined = proof.join(left, right)
            with self.subTest(variant=variant, control="a live list-flags path cannot borrow another path's contribution"):
                self.assertNotIn(token, joined["r1"][3])
            right[("packed_domain", token, "list")] = frozenset({0})
            joined = proof.join(left, right)
            with self.subTest(variant=variant, control="a proved zero list contribution needs no origin certificate"):
                self.assertIn(token, joined["r1"][3])

            expected = {("contrib_expected", token): True, ("contrib_side", token): 22}
            left = expected | {"r4": ("contribution", frozenset({token}), 0x14)}
            lost = expected | {"r4": ("constant", 0)}
            no_cell = {"r4": ("constant", 0)}
            call = call_site(variant, "p11_entry", "p11_request_cell")
            store, text = next((pc, text) for pc, text in original.insns if pc > call
                and re.fullmatch(r"\*\(u16 \*\)\(r\d+ \+ 0x1ac\) = w\d+", text))
            store_match = CHECKER["STORE"].fullmatch(text)
            merge = next((pc, text) for pc, text in reversed(original.insns) if pc < store and " |= " in text)
            merge_match = re.fullmatch(r"(r\d+) \|= (r\d+)", merge[1])
            self.assertIsNotNone(merge_match)
            for other, healthy in ((lost, False), (no_cell, True)):
                joined = proof.join(left, other)
                caller = CHECKER["_OwnedCaller"](original.section, original.name, original.lines, original.calls)
                caller.proof = proof
                state = joined | {"r"+store_match[2]: ("side", 22, 0),
                    merge_match[1]: ("side_flags", 22, 0xfff, frozenset()), merge_match[2]: joined["r4"],
                    ("side_owner", 22): 77, ("side_live", 22): True, ("live", 77): True,
                    ("owned_word", 77, 8, 8): ("scalar", 6, 64), ("success",): True}
                state = caller.step(merge[0], state)
                state = caller.step(store, state)
                with self.subTest(variant=variant, control="conditional contribution reaches actual side.flags", healthy=healthy):
                    if healthy:
                        proof.check_sink(caller, store, state)
                    else:
                        with self.assertRaisesRegex(RuntimeError, "request publication contribution lost"):
                            proof.check_sink(caller, store, state)
            caller.proof = None
            for operation in ("w2 >>= 0x8", "w2 <<= 0x8"):
                caller.text[store] = operation
                with self.subTest(variant=variant, control="JMP32/ALU32 cannot retain discarded packed high bits", operation=operation):
                    result = caller.step(store, {"r2": ("packed", token, 0, 1 << 40)})
                    self.assertEqual(result["r2"], ("constant", 0))

    def _assert_request_publication(self):
        self._assert_publication_joins()
        for variant in OBJECTS:
            with self.subTest(variant=variant, control="actual finite unpack and same-cell publication"):
                self.assertTrue(request_publication_case(variant).witnesses)
            for write in ("*(u8 *)(SIDE + 0x160) = 0x0", "*(u8 *)(SIDE + 0x181) = 0x0",
                          "*(u32 *)(SIDE + 0x1aa) = 0x0",
                          "lock *(u32 *)(SIDE + 0x160) += r1"):
                with self.subTest(variant=variant, control="published output cannot survive an overlapping writer", write=write), self.assertRaisesRegex(RuntimeError, "request publication"):
                    request_publication_case(variant, post_write=write)
            with self.subTest(variant=variant, control="disjoint side writes preserve published cells and flags"):
                self.assertTrue(request_publication_case(variant,
                    post_write="*(u8 *)(SIDE + 0x1a8) = 0x0").witnesses)
            name, body = instructions(variant, "p11_entry")
            call = call_site(variant, name, "p11_request_cell")
            tail = [(pc, text) for pc, text in body if pc > call]
            kind = next((pc, text) for pc, text in tail if re.fullmatch(r"if r1 > 0x6 goto .*", text))
            status = next((pc, text) for pc, text in tail if re.fullmatch(r"if r2 > 0xa goto .*", text))
            value = next((pc, text) for pc, text in tail if re.fullmatch(r"if r4 == 0x0 goto .*", text))
            nonzero_kind = next((pc, text) for pc, text in tail if pc > value[0] and re.fullmatch(r"if r4 == 0x0 goto .*", text))
            value_status = next((pc, text) for pc, text in tail if re.fullmatch(r"if r4 != 0x1 goto .*", text))
            value_store = next((pc, text) for pc, text in tail if re.fullmatch(r"\*\(u16 \*\).*", text))
            end = next(pc for pc, text in tail if pc > value_store[0] and text.startswith("if "))
            stores = [(pc, text) for pc, text in tail if pc < end and CHECKER["STORE"].fullmatch(text)]
            for pc, old, new in ((kind[0], kind[1], kind[1].replace("0x6", "0xff")),
                    (status[0], status[1], status[1].replace("0xa", "0xff")),
                    (nonzero_kind[0], nonzero_kind[1], nonzero_kind[1].replace("0x0", "0xff")),
                    (value_status[0], value_status[1], value_status[1].replace("!= 0x1", "> 0xff")),
                    (value_store[0], value_store[1], value_store[1].rsplit("=", 1)[0]+"= w0")):
                with self.subTest(variant=variant, causal_mutant=new), self.assertRaisesRegex(RuntimeError, "request.*(finite|wiring|publication)"):
                    request_publication_case(variant, mutate(OBJECTS[variant], name, pc, old, new))
            with self.subTest(variant=variant, control="complete contract consumes the publication proof"), self.assertRaisesRegex(RuntimeError, "request publication"):
                CHECKER["contract"](mutate(OBJECTS[variant], name, value_store[0], value_store[1],
                    value_store[1].rsplit("=", 1)[0]+"= w0"), variant)
            temporaries = [(pc, text) for pc, text in stores if "(r10 " in text]
            for pc, old in stores:
                if "(r10 " not in old or pc in (temporaries[0][0], temporaries[-1][0]):
                    with self.subTest(variant=variant, control="publication contribution must survive", pc=pc), self.assertRaisesRegex(RuntimeError, "request.*publication"):
                        request_publication_case(variant, mutate(OBJECTS[variant], name, pc, old, "r1 = r1"))
            # A failed unpack precedes the valid temporary spill; the closed
            # callee mask rules out its later invalid-object-flags arm. Leaving
            # an earlier authentic OR contribution instead of writing zero is
            # equivalent. The cell/list refusal writes above remain required.
            self.assertEqual(len(temporaries), 3)
            pc, old = temporaries[1]
            with self.subTest(variant=variant, control="redundant refusal temporary is not an inventory obligation"):
                self.assertTrue(request_publication_case(variant,
                    mutate(OBJECTS[variant], name, pc, old, "r1 = r1")).witnesses)
            equivalent = mutate(OBJECTS[variant], name, kind[0], kind[1], kind[1].replace("> 0x6", ">= 0x7"))
            with self.subTest(variant=variant, control="equivalent finite comparison is not tied to an opcode"):
                self.assertTrue(request_publication_case(variant, equivalent).witnesses)
            for patch in ({"r3": ("constant", 1 << 32)}, {"r3": ("finite", frozenset({0, 1 << 32}))},
                    {"r3": ("constant", 256)}, {"r3": ("constant", 8)},
                    {"r1": ("object_candidate", (1, 55, 8, 64))},
                    {"r2": ("object_scalar", 55, 8, 64)}, {("object_pair_ok", 0): False},
                    {("live", 77): False}):
                with self.subTest(variant=variant, control="call boundary needs real pair/full tag/lifetime", patch=patch), self.assertRaisesRegex(RuntimeError, "request.*(pair|tag|lifetime)"):
                    request_publication_case(variant, initial_patch=patch)

    def _assert_inline_object_descriptor(self):
        for variant in OBJECTS:
            original, _, blocks, _ = consumer_case(variant, "p11_entry")
            caller = CHECKER["_OwnedCaller"](original.section, original.name, original.lines, original.calls)
            split = CHECKER["sections"](OBJECTS[variant])
            internal_calls = {}
            for owner, _, at, target in CHECKER["D"].internal_call_targets(split[".text"]):
                if target is not None:
                    internal_calls.setdefault(owner, {})[at] = target
            caller.closed_callees = CHECKER["closed_entry_callees_contract"](blocks, internal_calls)
            proof = CHECKER["_OwnedSinkProof"](6, 0, True, ("owned", 77, 0))
            caller.proof = proof
            query = call_site(variant, "p11_entry", "p11_object_side_get", 4)
            index = next(pc for pc, text in caller.insns if pc > query and re.fullmatch(r"w9 = \*\(u32 \*\)\(r\d+ \+ 0x18\)", text))
            side_reg = "r"+CHECKER["LOAD"].fullmatch(caller.text[index])[3]
            table = next(pc for pc, name in caller.maps.items() if name == "OBJECT_DESCRIPTORS")
            lookup = next(pc for pc, text in caller.insns if pc > table and text.startswith("call "))
            null = next(pc for pc, text in caller.insns if pc > lookup and text.startswith("if r0 == 0x0 goto"))
            field = next(pc for pc, text in caller.insns if pc > null and text == "w3 = *(u8 *)(r0 + 0x8)")
            none = next(pc for pc, text in caller.insns if pc > field and text.startswith("if r3 == 0xff goto"))
            argument = next(pc for pc, target in caller.calls.items() if pc > field and target.endswith("arg_u64"))
            state = {side_reg: ("side", query, 0), "r10": ("stack", 0), ("side_owner", query): 77,
                ("side_live", query): True, ("live", 77): True,
                ("owned_word", 77, 8, 8): ("scalar", 6, 64),
                ("stack", -128, 8): ("constant", 19)}
            for pc, _ in caller.insns:
                if index <= pc < lookup:
                    state = caller.step(pc, state)
            with self.subTest(variant=variant, control="side descriptor index is the object-table key"):
                self.assertEqual(CHECKER["stack_read"](state, state["r2"], 4), ("object_index", query))
            key = state["r2"]
            zero = state | {side_reg: ("constant", 0), ("stack", key[1], 4): ("constant", 0), ("side_absent", query): True}
            zero.pop(("side_live", query))
            conditional = proof.join(state, zero)
            with self.subTest(variant=variant, control="real side-absent zero joins retain only conditional index provenance"):
                self.assertEqual(CHECKER["stack_read"](conditional, key, 4), ("object_optional_index", query))
                caller.step(lookup, conditional)
            unqualified = proof.join(state, {k: v for k, v in zero.items() if k != ("side_absent", query)})
            with self.subTest(variant=variant, control="an arbitrary zero does not inherit side index provenance"), self.assertRaisesRegex(RuntimeError, "object descriptor.*key"):
                caller.step(lookup, unqualified)
            acquired = caller.step(lookup, state)
            with self.subTest(variant=variant, control="nullable object row cannot supply fields"):
                with self.assertRaisesRegex(RuntimeError, "object descriptor.*(nonnull|lifetime)"):
                    caller.step(field, acquired)
            rows = dict(proof.edges(caller, null, acquired, acquired))
            nonnull = next(rows[pc] for pc in caller.graph[null] if pc != CHECKER["D"].relative_target(null, caller.text[null]))
            loaded = caller.step(field, nonnull)
            with self.subTest(variant=variant, control="exact template field survives the readonly lookup"):
                self.assertEqual(loaded["r3"], ("object_field", lookup, 8))
            valid = next(s for pc, s in proof.edges(caller, none, loaded, loaded)
                         if pc != CHECKER["D"].relative_target(none, caller.text[none]))
            ready = valid | {"r1": ("stack", -40), "r2": ("context", 0), "r4": ("constant", 0)}
            with self.subTest(variant=variant, control="real inline Result boundary preserves disjoint START/frame"):
                after = caller.step(argument, ready)
                self.assertEqual(after[("owned_word", 77, 8, 8)], ("scalar", 6, 64))
                self.assertEqual(after[("stack", -128, 8)], ("constant", 19))
                tag = CHECKER["stack_read"](after, ("stack", -40), 8)
                payload = CHECKER["stack_read"](after, ("stack", -32), 8)
                self.assertIsNotNone(tag)
                self.assertIsNotNone(payload)
                self.assertEqual(tag[0], "object_result")
                self.assertEqual(payload[0], "object_candidate")
            second_at = next(pc for pc, target in caller.calls.items() if pc > argument and target.endswith("arg_u64"))
            second = caller.step(second_at, ready | {"r3": ("object_field", lookup, 9)})
            tag2 = CHECKER["stack_read"](second, ("stack", -40), 8)
            value2 = CHECKER["stack_read"](second, ("stack", -32), 8)
            pair_state = second | {"r1": tag2, "r2": tag,
                ("stack", -208, 8): payload, ("stack", -200, 8): value2}
            combine = next(pc for pc, text in caller.insns if pc > second_at and text == "r1 |= r2")
            paired = caller.step(combine, pair_state)
            guard = next(pc for pc, text in caller.insns if pc > combine and re.fullmatch(r"if r1 == 0x0 goto .*", text))
            arms = dict(proof.edges(caller, guard, paired, paired))
            ok = arms[CHECKER["D"].relative_target(guard, caller.text[guard])]
            failed = next(s for pc, s in arms.items() if pc != CHECKER["D"].relative_target(guard, caller.text[guard]))
            with self.subTest(variant=variant, control="actual combined Result guard promotes exactly both payloads"):
                self.assertEqual(ok[("stack", -208, 8)], ("object_scalar", lookup, 8, 64))
                self.assertEqual(ok[("stack", -200, 8)], ("object_scalar", lookup, 9, 64))
                self.assertEqual(failed[("stack", -208, 8)][0], "object_candidate")
                self.assertNotEqual(proof.partition(ok), proof.partition(failed))
                none_state = paired | {("object_domain", lookup, 8): frozenset({255})}
                self.assertNotIn(CHECKER["D"].relative_target(guard, caller.text[guard]), dict(proof.edges(caller, guard, none_state, none_state)))
            # arg_u64's independently checked Result body handles every byte
            # index, including ARG_NONE -> Err without a read. Caller effects
            # need exact field/context/layout provenance, not a second guard.
            with self.subTest(variant=variant, control="opaque byte index cannot imply a successful Result"):
                opaque = caller.step(argument, loaded | {"r1": ("stack", -40), "r2": ("context", 0), "r4": ("constant", 0)})
                self.assertEqual(CHECKER["stack_read"](opaque, ("stack", -32), 8)[0], "object_candidate")
            for bad, reason in ((ready | {"r3": ("object_field", lookup, 4)}, "non-template object field"),
                    (ready | {"r4": ("constant", 1)}, "other ABI"),
                    (ready | {"r1": ("owned", 77, 0)}, "Result output in START")):
                candidate = bad
                with self.subTest(variant=variant, control=reason), self.assertRaisesRegex(RuntimeError, "closed.*(Result|index)"):
                    caller.step(argument, candidate)
            key = state["r2"]
            for bad in (("constant", 1), ("object_index", query+1)):
                changed = state | {("stack", key[1], 4): bad}
                with self.subTest(variant=variant, control="foreign/mismatched object table key"), self.assertRaisesRegex(RuntimeError, "object descriptor.*key"):
                    caller.step(lookup, changed)
            absent = caller.step(lookup, state | {("stack", key[1], 4): ("constant", 0)})
            absent = next(s for pc, s in proof.edges(caller, null, absent, absent)
                          if pc != CHECKER["D"].relative_target(null, caller.text[null]))
            with self.subTest(variant=variant, control="optional row-zero lookup grants no descriptor fields"), self.assertRaisesRegex(RuntimeError, "object descriptor.*lifetime"):
                caller.step(field, absent)
            with self.subTest(variant=variant, control="row fields cannot revive a retired original owner"), self.assertRaisesRegex(RuntimeError, "object descriptor.*lifetime"):
                caller.step(field, nonnull | {("live", 77): False, ("retired_owner", 77): True})
            old = caller.text[field]
            caller.text[field] = old.replace("u8", "u64")
            with self.subTest(variant=variant, control="a wide object load cannot impersonate one template byte"), self.assertRaisesRegex(RuntimeError, "object descriptor.*width"):
                caller.step(field, nonnull)

    def _assert_closed_entry_callees(self):
        for variant in OBJECTS:
            reports = internal_contract(variant, "closed_entry_callees_contract")
            masks = {"p11_alias_scan": 0x401,
                     "p11_stable_cell": (0x10 << 32) | 0x1ffffff,
                     "p11_request_cell": (0x14 << 40) | (4 << 32) | 0xffffffff}
            for name, allowed in masks.items():
                with self.subTest(variant=variant, callee=name, control="actual local effects and return bits"):
                    self.assertEqual(reports[name]["return_bits"] & ~allowed, 0)
                    self.assertIsNone(reports[name]["output"])
                _, body = instructions(variant, name)
                pc, old = next((pc, text) for pc, text in reversed(body) if text.startswith("r0 ="))
                mutants = [(pc, old, "r0 = 0x1000000000000 ll", False),
                           (body[0][0], body[0][1], "*(u64 *)(r1 + 0x0) = r5", False),
                           (body[0][0], body[0][1], "r0 = *(u64 *)(r1 + 0x0)", False),
                           (pc, old, "call 0x123456", True)]
                for at, was, new, pseudo in mutants:
                    with self.subTest(variant=variant, callee=name, control=new):
                        with self.assertRaisesRegex(RuntimeError, "closed.*(return|memory|callee)"):
                            internal_contract(variant, "closed_entry_callees_contract",
                                mutate(OBJECTS[variant], name, at, was, new, internal_call=pseudo))
                helper = next(pc for pc, text in body if text == "call 0x70")
                with self.subTest(variant=variant, callee=name, control="unresolved user-read pseudo call"):
                    with self.assertRaisesRegex(RuntimeError, "closed.*callee"):
                        internal_contract(variant, "closed_entry_callees_contract",
                            mutate(OBJECTS[variant], name, helper, "call 0x70", "call 0x70", internal_call=True))
                zero_pc, zero_old = body[-2]
                self.assertEqual(body[-1][1], "exit")
                zero = mutate(OBJECTS[variant], name, zero_pc, zero_old, "r0 = 0x0")
                with self.subTest(variant=variant, callee=name, control="smaller scalar result keeps its local footprint"):
                    smaller = internal_contract(variant, "closed_entry_callees_contract", zero)[name]["return_bits"]
                    self.assertEqual(smaller & ~reports[name]["return_bits"], 0)
                    self.assertNotEqual(smaller, reports[name]["return_bits"])
            readers = [name for name in reports if "call_mut" in name]
            original, _, _, _ = consumer_case(variant, "p11_entry")
            caller = CHECKER["_OwnedCaller"](original.section, original.name, original.lines, original.calls)
            caller.closed_callees = reports
            caller.proof = CHECKER["_OwnedSinkProof"](6, 0, True, ("owned", 77, 0))
            request = next(pc for pc, target in caller.calls.items() if target == "p11_request_cell")
            with self.subTest(variant=variant, control="closed effects alone cannot qualify a caller pair"):
                with self.assertRaisesRegex(RuntimeError, "request.*(pair|publication)"):
                    caller.step(request, {"r"+str(i): ("constant", 0) for i in range(1, 6)})
            self.assertEqual(len(readers), 1)
            reader = readers[0]
            self.assertEqual(reports[reader]["output"], ("r1", 16))
            _, body = instructions(variant, reader)
            pc, old = next((pc, text) for pc, text in body if CHECKER["STORE"].fullmatch(text))
            with self.subTest(variant=variant, callee="word Result", control="output cannot overwrite readonly closure"):
                with self.assertRaisesRegex(RuntimeError, "closed.*memory"):
                    internal_contract(variant, "closed_entry_callees_contract",
                        mutate(OBJECTS[variant], reader, pc, old, "*(u64 *)(r2 + 0x0) = r1"))

    def _assert_entry_known_writer_footprints(self):
        for variant in OBJECTS:
            original, _, _, _ = consumer_case(variant, "p11_entry")
            caller = CHECKER["_OwnedCaller"](original.section, original.name, original.lines, original.calls)
            query = call_site(variant, "p11_entry", "p11_object_side_get", 4)
            writer = next(pc for pc, target in caller.calls.items() if pc > query and target == "memset")
            proof = CHECKER["_OwnedSinkProof"](6, 0, True, ("owned", 77, 0))
            caller.proof = proof
            initial = {"r1": ("side", query, 96), "r2": ("constant", 0), "r3": ("constant", 256),
                ("side_owner", query): 77, ("side_live", query): True, ("live", 77): True,
                ("owned_word", 77, 8, 8): ("scalar", 6, 64), ("success",): True,
                ("stack", -128, 8): ("constant", 19)}
            for pointer, size in ((("side", query, 96), 256), (("side", query, 64), 16), (("stack", -64), 32)):
                with self.subTest(variant=variant, control="actual bounded writer preserves the disjoint capture", destination=pointer):
                    after = caller.step(writer, initial | {"r1": pointer, "r3": ("constant", size)})
                    proof.check_sink(caller, writer, after)
                    self.assertEqual(after[("stack", -128, 8)], ("constant", 19))
            for patch in ({"r1": ("owned", 77, 8)}, {"r1": ("context", 0)}, {"r1": ("side", query, 432)},
                    {"r1": ("side", query, 0)}, {"r1": ("side", query, 64)},
                    {"r1": ("stack", -8)}, {"r1": None}, {"r3": None}, {"r2": ("constant", 1)},
                    {("live", 77): False}, {("side_live", query): False}):
                with self.subTest(variant=variant, control="known writer cannot escape its qualified output", patch=patch), self.assertRaisesRegex(RuntimeError, "known.*(footprint|zero-fill|lifetime)"):
                    caller.step(writer, initial | patch)

    def test_bounded_entry_cycles_require_proved_progress(self):
        for variant in OBJECTS:
            name, insns = instructions(variant, "p11_entry")
            texts = dict(insns)
            guard = next(pc for pc, text in insns
                         if re.fullmatch(r"if r2 != 0x20 goto -0x7", text))
            head = guard-6
            entry, exit_pc = head-2, guard+1
            self.assertEqual(texts[entry], "r1 = 0x0")
            self.assertEqual(texts[entry+1], "r2 = 0x0")
            self.assertEqual(texts[guard-1], "r2 += 0x4")

            def prove(disassembly, sink=-0x40):
                # The actual emitted clear-eight CFG, with its caller state
                # supplied at entry and a checked final sink at its exit.
                parts = CHECKER["sections"](disassembly)
                lines = CHECKER["D"].function_blocks(parts["uprobe"])[name]
                consumer = CHECKER["Consumer"]("uprobe", name, lines, {})
                consumer.insns = [(pc, text) for pc, text in consumer.insns if entry <= pc <= exit_pc]
                consumer.graph = {pc: ([] if pc == exit_pc else consumer.graph[pc])
                                  for pc, _ in consumer.insns}
                consumer.text[exit_pc] = "exit"
                proof = CHECKER["SinkProof"](6, 0, True, ("stack", sink))
                consumer.facts({"r6": ("stack", -512), "r10": ("stack", 0),
                    ("success",): True, ("stack", sink+8, 8): ("scalar", 6, 64)}, proof)
                self.assertTrue(proof.witnesses)

            for bound in ("0x20", "0x10"):
                healthy = mutate(OBJECTS[variant], name, guard, texts[guard],
                                 texts[guard].replace("0x20", bound)) if bound != "0x20" else OBJECTS[variant]
                with self.subTest(variant=variant, control="proved bounded loop", bound=bound):
                    prove(healthy)
            for pc, new in ((entry+1, "r2 = r9"), (guard-1, "r2 += 0x0"),
                            (guard, texts[guard].replace("0x20", "0x24")),
                            (guard, f"if r2 != 0x20 goto {entry+1-guard-1:+#x}"),
                            (guard, "if r2 != 0x20 goto -0x1")):
                with self.subTest(variant=variant, mutant=new):
                    with self.assertRaisesRegex(RuntimeError, "cyclic|loop"):
                        prove(mutate(OBJECTS[variant], name, pc, texts[pc], new))
            for sink in (-0xa8, -0x90):
                with self.subTest(variant=variant, control="loop effects cannot skip first or last cells", sink=sink):
                    with self.assertRaisesRegex(RuntimeError, "successful capture lost"):
                        prove(OBJECTS[variant], sink)

    def _assert_entry_side_query_requires_key_null_and_start_lifetime(self):
        for variant in OBJECTS:
            name, insns = instructions(variant, "p11_entry")
            lines = CHECKER["D"].function_blocks(CHECKER["sections"](OBJECTS[variant])["uprobe"])[name]
            query = call_site(variant, name, "p11_object_side_get", 4)
            consumer = CHECKER["_OwnedCaller"]("uprobe", name, lines, {query: "p11_object_side_get"})
            proof = CHECKER["_OwnedSinkProof"](6, 0, True, ("owned", 77, 0))
            consumer.proof = proof
            identity = ("uprobe", name)
            key = {("stack", -64, 8): ("pid_tgid", identity),
                   ("stack", -56, 4): ("low", identity), ("stack", -52, 4): ("constant", 0)}
            state = {**key, "r1": ("stack", -64), "r2": ("constant", 5), "r3": ("constant", 0),
                "r7": ("owned", 77, 0), "r10": ("stack", 0), ("live", 77): True,
                ("success",): True, ("owned_word", 77, 8, 8): ("scalar", 6, 64),
                ("stack", -128, 8): ("constant", 37)}
            acquired = consumer.step(query, state)
            alias, guard, store = (pc for pc, _ in insns if query < pc <= query+3)
            consumer.text[alias] = "r8 = r0"
            acquired = consumer.step(alias, acquired)
            consumer.text[guard] = "if r8 != 0x0 goto +0x1"
            consumer.graph[guard] = [guard+1, guard+2]
            edges = dict(proof.edges(consumer, guard, acquired, acquired))
            consumer.text[store] = "*(u32 *)(r8 + 0x40) = w7"
            with self.subTest(variant=variant, control="nonnull private row writes preserve START and frame"):
                written = consumer.step(store, edges[guard+2])
                proof.check_sink(consumer, store, written)
                self.assertEqual(written[("stack", -128, 8)], ("constant", 37))
            nullable = proof.join(edges[guard+1], edges[guard+2])
            with self.subTest(variant=variant, control="joined null remains nullable until a fresh full-width guard"):
                with self.assertRaisesRegex(RuntimeError, "side.*nonnull"):
                    consumer.step(store, nullable)
                refined = dict(proof.edges(consumer, guard, nullable, nullable))[guard+2]
                proof.check_sink(consumer, store, consumer.step(store, refined))
            read, read_text = next((pc, text) for pc, text in insns if pc > query
                                   and re.fullmatch(r"w9 = \*\(u32 \*\)\(r\d+ \+ 0x18\)", text))
            read_reg = "r" + CHECKER["LOAD"].fullmatch(read_text)[3]
            def read_side(state):
                if read_reg != "r8":
                    consumer.text[alias] = f"{read_reg} = r8"
                    state = consumer.step(alias, state)
                return consumer.step(read, state)
            with self.subTest(variant=variant, control="base guard permits the emitted side-row read"):
                self.assertIs(refined[("side_live", query)], True)
                self.assertEqual(read_side(refined)["r9"], ("object_index", query))
            consumer.text[alias] = "r8 += 0x8"
            interior = consumer.step(alias, nullable)
            self.assertEqual(interior["r8"], ("side", query, 8))
            with self.subTest(variant=variant, control="interior nonzero cannot establish nullable row lifetime"):
                nonzero = dict(proof.edges(consumer, guard, interior, interior))[guard+2]
                with self.assertRaisesRegex(RuntimeError, "side access requires nonnull current START lifetime"):
                    read_side(nonzero)
            consumer.text[alias] = "r8 += 0x8"
            proved_interior = consumer.step(alias, refined)
            for successor, branch_state in proof.edges(consumer, guard, proved_interior, proved_interior):
                with self.subTest(variant=variant, control="interior predicate retains proved base lifetime",
                                  nonzero=successor == guard+2):
                    self.assertIs(branch_state.get(("side_live", query)), True)
                    self.assertNotIn(("side_absent", query), branch_state)
                    if successor == guard+1:
                        consumer.text[alias] = "r8 = r0"
                        branch_state = consumer.step(alias, branch_state)
                        self.assertEqual(branch_state["r8"], ("side", query, 0))
                    read_side(branch_state)
            consumer.text[alias] = "r8 += 0x8"
            mixed = proof.join(nullable, consumer.step(alias, nullable))
            self.assertEqual(mixed["r8"], ("side", query, frozenset({0, 8})))
            mixed_edges = dict(proof.edges(consumer, guard, mixed, mixed))
            with self.subTest(variant=variant, control="mixed base and interior offsets cannot establish lifetime"):
                self.assertNotIn(("side_live", query), mixed_edges[guard+2])
                self.assertNotIn(("side_absent", query), mixed_edges[guard+1])
                with self.assertRaisesRegex(RuntimeError, "side access requires nonnull current START lifetime"):
                    read_side(mixed_edges[guard+2])
            for candidate, control in ((edges[guard+1], "null side row"),
                    ({key: val for key, val in edges[guard+2].items() if key != ("live", 77)}, "expired START")):
                with self.subTest(variant=variant, control=control):
                    with self.assertRaisesRegex(RuntimeError, "side.*(nonnull|lifetime)"):
                        consumer.step(store, candidate)
            def indexed_write(values, comparison=None):
                joined = None
                for number in values:
                    joined = proof.join(joined, edges[guard+2] | {"r1": ("constant", number)})
                if comparison:
                    consumer.text[guard] = f"if {comparison} == 0x0 goto +0x1"
                    joined = dict(proof.edges(consumer, guard, joined, joined))[guard+2]
                consumer.text[alias] = "r1 <<= 0x5"
                shifted = consumer.step(alias, joined)
                consumer.text[store] = "r8 += r1"
                shifted = consumer.step(store, shifted)
                consumer.text[store] = "*(u64 *)(r8 + 0x60) = r7"
                written = consumer.step(store, shifted)
                proof.check_sink(consumer, store, written)
                self.assertEqual(written[("stack", -128, 8)], ("constant", 37))
            with self.subTest(variant=variant, control="exact selected-slot join keeps bounded row offsets"):
                indexed_write((0, 1))
            with self.subTest(variant=variant, control="full-width predicate retains only the safe offset"):
                indexed_write((0, 1 << 32), "r1")
            for values, comparison in (((0, 16), None), (range(10), None),
                    ((0, 1 << 63), None), ((0, 1 << 32), "w1")):
                with self.subTest(variant=variant, control="unknown or out-of-row index cannot preserve a sink",
                                  values=tuple(values), comparison=comparison):
                    with self.assertRaisesRegex(RuntimeError, "side.*footprint|unknown entry write footprint|branch width 32"):
                        indexed_write(values, comparison)
            consumer.text[guard] = "if r1 == 0x0 goto +0x1"
            independent = edges[guard+2] | {"r1": ("finite", frozenset({0, 512})),
                                          "r2": ("finite", frozenset({0, 512}))}
            refined = dict(proof.edges(consumer, guard, independent, independent))[guard+2]
            with self.subTest(variant=variant, control="equal finite sets do not prove scalar identity"):
                self.assertEqual(refined["r2"], independent["r2"])
                consumer.text[alias] = "r8 += r2"
                indexed = consumer.step(alias, refined)
                consumer.text[store] = "*(u64 *)(r8 + 0x60) = r7"
                with self.assertRaisesRegex(RuntimeError, "side.*footprint"):
                    consumer.step(store, indexed)
            for offsets, allowed in (((0, 32), True), ((0, 512), False), (range(0, 320, 32), False)):
                joined = None
                for offset in offsets:
                    joined = proof.join(joined, edges[guard+2] | {"r8": ("side", query, offset)})
                consumer.text[store] = "*(u64 *)(r8 + 0x60) = r7"
                with self.subTest(variant=variant, control="joined private pointer offsets stay bounded", offsets=tuple(offsets)):
                    if allowed:
                        proof.check_sink(consumer, store, consumer.step(store, joined))
                    else:
                        with self.assertRaisesRegex(RuntimeError, "side.*footprint|unknown entry write footprint"):
                            consumer.step(store, joined)
            for changed, control in (({("stack", -52, 4): ("constant", 1)}, "key padding"),
                    ({("stack", -56, 4): ("low", ("uprobe", "foreign"))}, "foreign slot"),
                    ({"r3": ("constant", 1)}, "wrong required flag"),
                    ({"r2": ("owned", 77, 0)}, "pointer used as descriptor"),
                    ({("live", 77): False}, "expired query")):
                with self.subTest(variant=variant, control=control):
                    with self.assertRaisesRegex(RuntimeError, "side query"):
                        consumer.step(query, state | changed)

    def test_seeded_start_caller_contract(self):
        for variant, disassembly in OBJECTS.items():
            with self.subTest(variant=variant):
                reports = CHECKER["seeded_start_contract"](disassembly)
                self.assertIn("p11_entry", reports)
                scalar = CHECKER["scalar_scope_flags_contract"](disassembly)
                if scalar is not None:
                    _, scalar_insns = instructions(variant, scalar)
                    # Each mutant changes actual emitted wrapper instructions;
                    # unknown/private callees and malformed summaries stay closed.
                    scalar_texts = dict(scalar_insns)
                    flag_pc, flag_text = next((pc, text) for pc, text in scalar_insns
                        if text == "r0 = *(u64 *)(r10 - 0x18)")
                    tag_pc, tag_text = next((pc, text) for pc, text in scalar_insns
                        if text == "r1 = *(u64 *)(r10 - 0x20)")
                    guard_pc, guard_text = next((pc, text) for pc, text in scalar_insns
                        if re.fullmatch(r"if r1 (==|!=) 0x[01] goto .*", text))
                    zero_pc, zero_text = next((pc, text) for pc, text in scalar_insns if text == "r0 = 0x0")
                    for pc, replacement in [(scalar_insns[0][0], "r1 = r2"),
                            (scalar_insns[2][0], "call 0x70"),
                            (flag_pc, "r0 = *(u32 *)(r10 - 0x18)"),
                            (guard_pc, guard_text.replace(" == ", " != ") if " == " in guard_text
                                else guard_text.replace(" != ", " == ")),
                            (guard_pc, "goto +0x0"), (tag_pc, flag_text), (zero_pc, "r0 = 0x1")]:
                        with self.subTest(scalar_mutation=pc):
                            with self.assertRaisesRegex(RuntimeError, "scalar scope flags"):
                                CHECKER["seeded_start_contract"](mutate(disassembly, scalar, pc,
                                    scalar_texts[pc], replacement))
                    with self.assertRaisesRegex(RuntimeError, "scalar scope flags"):
                        CHECKER["seeded_start_contract"](mutate(disassembly, scalar, zero_pc,
                            zero_text, scalar_insns[2][1]))
                memset_name, memset_insns = instructions(variant, "memset")
                # llvm-objdump 18 spells the stored sub-register `r2`, 21 spells
                # the same bytes `w2`; the mutant must keep the local spelling.
                sub = "r2" if any(text == "*(u8 *)(r5 + 0x0) = r2" for _, text in memset_insns) else "w2"
                zero_store, zero_text = next((pc, text) for pc, text in memset_insns
                                            if text == f"*(u8 *)(r5 + 0x0) = {sub}")
                with self.assertRaisesRegex(RuntimeError, "memset byte-loop summary"):
                    CHECKER["seeded_start_contract"](mutate(disassembly, memset_name, zero_store,
                        zero_text, f"*(u8 *)(r5 + 0x0) = {sub[0]}1"))
                for name, report in reports.items():
                    _, insns = instructions(variant, name)
                    texts = dict(insns)
                    split = CHECKER["sections"](disassembly)
                    calls = CHECKER["D"].internal_call_targets(CHECKER["joined"](split, "uprobe", ".text"))
                    consumer = CHECKER["_SeedCaller"]("uprobe", name,
                        CHECKER["D"].function_blocks(split["uprobe"])[name],
                        {pc: target for caller, _, pc, target in calls if caller == name and target is not None})
                    facts = consumer.facts()
                    if scalar is not None:
                        pc = next(pc for pc, target in consumer.calls.items() if target == scalar)
                        with self.assertRaisesRegex(RuntimeError, "one scalar scope call"):
                            CHECKER["seeded_start_contract"](mutate(disassembly, name, pc,
                                texts[pc], "r0 = 0x1"))
                    mutations = []
                    begin = report["constructor"]
                    seed_arg = next((pc, text) for pc, text in reversed(insns)
                                    if pc < begin and re.match(r"r2 (=|\+=) ", text))
                    mutations.append((seed_arg[0], seed_arg[1], "r2 = r1", "key/seed"))
                    aggregate_arg = next((pc, text) for pc, text in reversed(insns)
                                         if pc < report["aggregate"] and re.match(r"r2 (=|\+=) ", text))
                    mutations.append((aggregate_arg[0], aggregate_arg[1], "r2 = 0x0", "original scalar timestamp"))
                    for pc, text in insns:
                        store = CHECKER["STORE"].fullmatch(text)
                        if not store or pc >= begin:
                            continue
                        width, base, sign, offset, source = store.groups()
                        pointer = CHECKER["address"](facts.get(pc, {}), base, sign, offset)
                        if pointer == ("stack", report["key"]+12) and width == "32":
                            mutations.append((pc, text, text.rsplit(" = ", 1)[0]+" = 0x1", "owner key/padding"))
                        if pointer == ("stack", report["seed"]) and width == "64":
                            mutations.append((pc, text, text.rsplit(" = ", 1)[0]+" = 0x1", "original timestamp"))
                    self.assertEqual(sum(reason == "owner key/padding" for _, _, _, reason in mutations), 1)
                    self.assertEqual(sum(reason == "original timestamp" for _, _, _, reason in mutations), 1)
                    for field in ("identity_guard", "cookie_guard", "null_guard"):
                        pc = report[field]
                        mutations.append((pc, texts[pc], "goto +0x0", "guard|refusal"))
                    identity_call = next(pc for pc, target in consumer.calls.items() if target == "p11_link_current_identity")
                    image_arg = next((pc, text) for pc, text in reversed(insns)
                                     if pc < identity_call and text.startswith("r1 = "))
                    mutations.append((image_arg[0], image_arg[1], "r1 = r10", "current image words"))
                    zero_call = max(pc for pc, target in consumer.calls.items() if target == "memset" and pc < identity_call)
                    for register, replacement, reason in (("r3", "0x10", "marker"), ("r2", "0x1", "marker")):
                        pc, text = next((pc, text) for pc, text in reversed(insns)
                                        if pc < zero_call and text.startswith(register+" = "))
                        mutations.append((pc, text, register+" = "+replacement, reason))
                    for pc, old, new, reason in mutations:
                        with self.subTest(function=name, mutation=reason, pc=pc):
                            with self.assertRaisesRegex(RuntimeError, "(?:seeded|aggregate) START.*("+reason+")"):
                                CHECKER["seeded_start_contract"](mutate(disassembly, name, pc, old, new))
                    # 1051 count-only join arms: corrupting either incoming value
                    # (the pre-begin zero or the marker call) must lose the seed
                    # proof. p11_entry carries the join; other entries keep their
                    # existing memset/guard pins.
                    if name == "p11_entry":
                        identity = ("uprobe", name)
                        foreign_identity = ("uprobe", "other")
                        marker_off = report["seed"]+24
                        seed_stores = []
                        for scan_pc, scan_text in insns:
                            scan_store = CHECKER["STORE"].fullmatch(scan_text)
                            if not scan_store or scan_pc >= begin:
                                continue
                            scan_width, scan_base, scan_sign, scan_offset, scan_source = scan_store.groups()
                            if scan_width != "64" or scan_source != "r0":
                                continue
                            if CHECKER["address"](facts.get(scan_pc, {}), scan_base, scan_sign, scan_offset) == ("stack", marker_off):
                                seed_stores.append(scan_pc)
                        self.assertEqual(len(seed_stores), 1, f"{name} has one 64-bit seed store to seed+24")
                        seed_store = seed_stores[0]
                        predecessors = [pred for pred, successors in consumer.graph.items() if seed_store in successors]
                        self.assertEqual(len(predecessors), 2, f"{name}:{seed_store} joins two arms")
                        arm_values = {consumer.step(pred, facts.get(pred, {}).copy()).get("r0") for pred in predecessors}
                        self.assertEqual(arm_values, {("constant", 0), ("entry_marker", identity)},
                                         f"{name}:{seed_store} joins 0 and the current marker")
                        # The armed short-circuit restructured the
                        # count-only join: the zero arm arrives via the
                        # taken edge of the count-only branch, the
                        # marker arm via fall-through (no goto). Either
                        # incoming value corrupted loses the seed proof.
                        zero_pred = next(pred for pred in predecessors
                                         if consumer.step(pred, facts.get(pred, {}).copy()).get("r0") == ("constant", 0))
                        zero_pc = max(pc for pc, text in insns if pc < zero_pred and text == "r0 = 0x0")
                        self.assertEqual(consumer.step(zero_pc, facts.get(zero_pc, {}).copy()).get("r0"), ("constant", 0),
                                         f"{name}:{zero_pc} defines the zero arm")
                        self.assertFalse(any("r0 =" in text or text.startswith("call ") for pc, text in insns if zero_pc < pc < zero_pred),
                                         f"{name}:{zero_pc} flows to the join without clobbering r0")
                        self.assertIn(seed_store, consumer.graph[zero_pred],
                                      f"{name}:{zero_pred} joins the store directly")
                        marker_join_call = max(pc for pc, target in consumer.calls.items()
                                              if target.endswith("object_marker_for") and pc < seed_store)
                        self.assertEqual(consumer.step(marker_join_call, facts.get(marker_join_call, {}).copy()).get("r0"),
                                         ("entry_marker", identity), f"{name}:{marker_join_call} defines the marker arm")
                        self.assertFalse(any("r0 =" in text or text.startswith("call ") for pc, text in insns if marker_join_call < pc < seed_store),
                                         f"{name}:{marker_join_call} flows to the join without clobbering r0")
                        for join_pc, join_old, join_new, join_arm in (
                                (zero_pc, "r0 = 0x0", "r0 = 0x1", "count-only zero arm"),
                                (marker_join_call, texts[marker_join_call], "r0 = 0x1", "marker arm")):
                            with self.subTest(function=name, mutation="marker", pc=join_pc, arm=join_arm):
                                with self.assertRaisesRegex(RuntimeError, "(?:seeded|aggregate) START.*(marker)"):
                                    CHECKER["seeded_start_contract"](mutate(disassembly, name, join_pc, join_old, join_new))
                        for store_r0, store_sets, store_case in (
                                (("seed_value", identity), True, "current seed value sets the marker"),
                                (("seed_value", foreign_identity), False, "foreign seed value misses the store"),
                                (("constant", 0), True, "zero sets the marker"),
                                (("constant", 1), False, "third value misses the store"),
                                (("entry_marker", identity), True, "current marker sets the marker"),
                                (("entry_marker", foreign_identity), False, "foreign marker misses the store"),
                                ((("finite", frozenset({0, 1}))), False, "folded zero/one misses the store")):
                            with self.subTest(function=name, store=store_case):
                                stepped = consumer.step(seed_store, {"r10": ("stack", 0), "r0": store_r0})
                                self.assertEqual(stepped.get(("seed_marker", marker_off)) is True, store_sets)
                        with self.subTest(function=name, store="unknown register misses the store"):
                            stepped = consumer.step(seed_store, {"r10": ("stack", 0)})
                            self.assertNotIn(("seed_marker", marker_off), stepped)
                    # Turn a real pre-construction policy-mask instruction into
                    # a genuine user-read helper whose destination is a proven
                    # null scalar, so the probe writes no caller memory: seed
                    # fields and guards survive, and only the private-read
                    # boundary must reject this mutation. A bare inserted call
                    # (operands absent) kills the key/padding facts first and
                    # trips an earlier gate instead of the boundary it claims.
                    marker_call = next(pc for pc, target in consumer.calls.items() if target.endswith("object_marker_for"))
                    entry_pc = insns[0][0]
                    # The last policy mask (FLAG_POLICY_ALLOWLISTED, 0x4)
                    # between the witness and the marker call becomes the
                    # null destination (`r1 = 0x0`), and the zero test that
                    # consumes it becomes the helper: the pair is one
                    # pre-construction policy test, adjacent, so r1 reaches
                    # the probe intact by construction. The nesting entry
                    # (one count-only read spilled across the nesting
                    # check) sank the mask right below the instance-entry
                    # witness call, which clobbers r1, so no earlier
                    # definition can reach a probe at the mask itself.
                    setup, setup_old = next((at, text) for at, text in reversed(insns)
                                            if report["witness"] < at < marker_call
                                            and re.fullmatch(r"r\d+ &= 0x4", text))
                    masked = re.fullmatch(r"(r\d+) &= 0x4", setup_old)[1]
                    pc, old = next((at, text) for at, text in insns if at > setup)
                    self.assertRegex(old, rf"^if {masked} == 0x0 goto ",
                                     f"{name}:{pc} is the policy mask's zero test")
                    self.assertTrue(CHECKER["_dominates"](consumer, entry_pc, setup, pc))
                    changed = mutate(disassembly, name, setup, setup_old, "r1 = 0x0")
                    changed = mutate(changed, name, pc, old, "call 0x70", helper_call=True)
                    # Isolation preconditions, pinned loudly: the probe
                    # destination is a proven scalar (the central call
                    # model keeps every fact) and the probe sits on the
                    # pre-construction path (boundary membership).
                    probe_split = CHECKER["sections"](changed)
                    probe_calls = CHECKER["D"].internal_call_targets(
                        CHECKER["joined"](probe_split, "uprobe", ".text"))
                    probe = CHECKER["_SeedCaller"](
                        "uprobe", name,
                        CHECKER["D"].function_blocks(probe_split["uprobe"])[name],
                        {at: target for caller, _, at, target in probe_calls
                         if caller == name and target is not None})
                    probe_facts = probe.facts()
                    self.assertEqual(probe_facts.get(pc, {}).get("r1"), ("constant", 0),
                                     f"{name}:{pc} probes from a proven scalar")
                    probe_begin = next(at for at, target in probe.calls.items()
                                       if target == "p11_owner_start_begin")
                    probe_entry = probe.insns[0][0]
                    probe_before = CHECKER["D"].reachable(
                        probe.graph, [probe_entry], blocked={probe_begin})
                    self.assertIn(pc, probe_before)
                    self.assertIn(probe_begin, CHECKER["D"].reachable(probe.graph, [pc]))
                    with self.assertRaisesRegex(RuntimeError, "private read before construction"):
                        CHECKER["seeded_start_contract"](changed)
        # Count-only join rejection pins (variant-independent): the 1051
        # disjunction accepts exactly 0 and the current-cookie marker for
        # one identity. Every broader join falls through to None; a foreign
        # disjunction forms its own identity and misses the store above.
        join = CHECKER["join_fact"]
        mine = ("uprobe", "p11_entry")
        foreign = ("uprobe", "other")
        stale = ("uprobe", "stale")
        for left, right, want, case in (
                (("constant", 0), ("entry_marker", mine), ("seed_value", mine), "zero plus current marker stays proven"),
                ((("seed_value", mine)), (("constant", 0)), (("seed_value", mine)), "seed plus zero keeps the proof"),
                ((("seed_value", mine)), (("entry_marker", mine)), (("seed_value", mine)), "seed plus same marker keeps the proof"),
                ((("seed_value", mine)), (("seed_value", mine)), (("seed_value", mine)), "same seed value stays proven"),
                ((("constant", 1)), (("entry_marker", mine)), None, "third value plus marker falls through"),
                ((("seed_value", mine)), (("constant", 1)), None, "seed plus third value falls through"),
                ((("finite", frozenset({0}))), (("entry_marker", mine)), None, "folded zero plus marker falls through"),
                ((("finite", frozenset({0, 1}))), (("entry_marker", mine)), None, "folded zero/one plus marker falls through"),
                ((("seed_value", mine)), (("entry_marker", foreign)), None, "seed plus foreign marker falls through"),
                ((("seed_value", mine)), (("seed_value", foreign)), None, "seed plus foreign seed falls through"),
                ((("seed_value", mine)), (("seed_value", stale)), None, "seed plus stale seed falls through"),
                ((("entry_marker", mine)), (("entry_marker", foreign)), None, "current plus foreign marker falls through")):
            with self.subTest(join=case):
                self.assertEqual(join(left, right), want)
                self.assertEqual(join(right, left), want)
        with self.subTest(join="zero plus foreign marker forms foreign disjunction"):
            self.assertEqual(join(("constant", 0), ("entry_marker", foreign)), ("seed_value", foreign))
            self.assertEqual(join(("entry_marker", foreign), ("constant", 0)), ("seed_value", foreign))
        with self.subTest(join="zero plus one folds to finite, never seed"):
            self.assertEqual(join(("constant", 0), ("constant", 1)), ("finite", frozenset({0, 1})))
            self.assertEqual(join(("constant", 1), ("constant", 0)), ("finite", frozenset({0, 1})))
        for triple, want, case in (
                (((("constant", 0)), (("entry_marker", mine)), (("constant", 0))), ("seed_value", mine), "loop keeps zero/marker/zero proven"),
                (((("constant", 0)), (("entry_marker", mine)), (("entry_marker", mine))), ("seed_value", mine), "loop keeps zero/marker/marker proven"),
                (((("seed_value", mine)), (("constant", 0)), (("entry_marker", mine))), ("seed_value", mine), "loop keeps seed/zero/marker proven"),
                (((("constant", 0)), (("entry_marker", mine)), (("constant", 1))), None, "loop drops a third value"),
                (((("constant", 0)), (("constant", 1)), (("entry_marker", mine))), None, "loop drops an early third value"),
                (((("constant", 0)), (("entry_marker", mine)), (("entry_marker", foreign))), None, "loop drops a foreign marker"),
                (((("constant", 0)), (("entry_marker", mine)), (("seed_value", foreign))), None, "loop drops a stale seed")):
            with self.subTest(fold=case):
                self.assertEqual(join(join(triple[0], triple[1]), triple[2]), want)
                self.assertEqual(join(triple[0], join(triple[1], triple[2])), want)
        merge = CHECKER["Consumer"].merge_facts
        with self.subTest(merge="same seed survives"):
            self.assertEqual(merge({"r0": ("seed_value", mine)}, {"r0": ("seed_value", mine)}), {"r0": ("seed_value", mine)})
        for other, case in (((("constant", 1)), "third value"), (("entry_marker", foreign), "foreign marker"),
                            ((("seed_value", foreign)), "stale seed"), (None, "missing arm")):
            with self.subTest(merge=f"merge drops {case}"):
                incoming = {} if other is None else {"r0": other}
                self.assertNotIn("r0", merge({"r0": ("seed_value", mine)}, incoming))
        with self.subTest(narrow="seed value is 64-bit only"):
            self.assertEqual(CHECKER["narrow"](("seed_value", mine), 64), ("seed_value", mine))
            self.assertIsNone(CHECKER["narrow"](("seed_value", mine), 32))
            self.assertIsNone(CHECKER["narrow"](("seed_value", mine), 8))
        with self.subTest(address="seed value is never a pointer"):
            self.assertIsNone(CHECKER["address"]({"r1": ("seed_value", mine)}, "1", "+", "0x0"))

    def test_ia32_span_rejection_edge_is_causal(self):
        for variant in OBJECTS:
            internal_contract(variant, "ia32_reader_contract")
            name, insns = instructions(variant, "p11_read_ia32_arg")
            pc = site(variant, name, r"if r3 > r1 goto .*")
            old = dict(insns)[pc]
            for new in ("if r3 > r1 goto +0x0", "goto +0x0"):
                with self.subTest(variant=variant, mutation=new):
                    with self.assertRaisesRegex(RuntimeError, "ia32.*span"):
                        internal_contract(variant, "ia32_reader_contract",
                            mutate(OBJECTS[variant], name, pc, old, new))
            # Bypassing the read is insufficient if the rejected path picks up
            # an uninitialized successful-read payload instead of the sentinel.
            payload = site(variant, name, r"[rw]\d+ = \*\(u32 \*\)\(r10 - 0x4\)")
            self.assertTrue(all(CHECKER["contract"](OBJECTS[variant], variant)["verified"].values()))
            for pattern in (r"if r1 > 0x6 goto .*", r"if r0 != 0x0 goto .*"):
                guard = site(variant, name, pattern)
                original = dict(insns)[guard]
                changed = mutate(OBJECTS[variant], name, guard, original,
                                 original.split(" goto ")[0]+f" goto {payload-guard-1:+#x}")
                with self.subTest(variant=variant, mutation="non-span rejection reaches payload", guard=pattern):
                    with self.assertRaisesRegex(RuntimeError, "ia32.*(rejection|sentinel|payload)"):
                        CHECKER["contract"](changed, variant)
            with self.subTest(variant=variant, mutation="rejection returns payload"):
                with self.assertRaisesRegex(RuntimeError, "ia32.*span.*sentinel"):
                    internal_contract(variant, "ia32_reader_contract",
                        mutate(OBJECTS[variant], name, pc, old,
                            f"if r3 > r1 goto {payload-pc-1:+#x}"))
            saved_pc, saved = next((p, t) for p, t in insns if t.endswith(" = 0x100000000 ll"))
            register = saved.split(" = ")[0]
            restore = site(variant, name, rf"r0 = {register}")
            texts = dict(insns)
            for where, replacement in ((saved_pc, register + " = 0x200000000 ll"),
                                        (saved_pc, register + " = r9"),
                                        (restore, "w0 = w" + register[1:]),
                                        (restore, "r0 = (s16)" + register)):
                with self.subTest(variant=variant, mutation=replacement):
                    with self.assertRaisesRegex(RuntimeError, "ia32.*span.*sentinel"):
                        internal_contract(variant, "ia32_reader_contract",
                            mutate(OBJECTS[variant], name, where, texts[where], replacement))
        # Equivalent explicit/saved return blocks remain valid; a helper only
        # preserves the callee-saved form. Each path must retain its own fact.
        graph = {0: [1], 1: [2, 4], 2: [3], 3: [], 4: [5], 5: [6], 6: []}
        for saved in (False, True):
            texts = {0: "r6 = 0x100000000 ll" if saved else "r0 = 0x100000000 ll",
                     1: "if r3 > r1 goto +0x2", 2: "call 0x70", 3: "exit",
                     4: "call 0x5" if saved else "r1 = r1",
                     5: "r0 = r6" if saved else "r0 = r0", 6: "exit"}
            CHECKER["SPAN"].validate_ia32_span_paths(graph, 0, 1, 4, 2, {}, {3, 6},
                register_transfer=lambda pc, state: CHECKER["ia32_register_transfer"](texts[pc], state))
        for replacement in ("w0 = w6", "r0 = w6", "w0 = r6", "r0 = (s8)r6",
                            "r0 = (s16)r6", "r0 = (s32)r6", "r0 = r5"):
            with self.subTest(mutation=replacement), self.assertRaisesRegex(RuntimeError, "span.*sentinel"):
                CHECKER["SPAN"].validate_ia32_span_paths(graph, 0, 1, 4, 2, {}, {3, 6},
                    register_transfer=lambda pc, state: CHECKER["ia32_register_transfer"](
                        replacement if pc == 5 else texts[pc], state))
        for fault in ("caller-saved", "atomic-write"):
            changed = dict(texts)
            if fault == "caller-saved":
                changed.update({0: "r5 = 0x100000000 ll", 5: "r0 = r5"})
            else:
                changed[4] = "r6 = atomic_fetch_or((u64 *)(r10 - 0x8), r6)"
            with self.subTest(mutation=fault), self.assertRaisesRegex(RuntimeError, "span.*sentinel"):
                CHECKER["SPAN"].validate_ia32_span_paths(graph, 0, 1, 4, 2, {}, {3, 6},
                    register_transfer=lambda pc, state: CHECKER["ia32_register_transfer"](changed[pc], state))
        merge = {0: [1], 1: [2, 4], 2: [3], 3: [], 4: [5, 6], 5: [7], 6: [7], 7: [8], 8: []}
        changed = texts | {4: "if r7 == 0x0 goto +0x1", 5: "r6 = 0x0",
                           6: "r7 = r7", 7: "r0 = r6", 8: "exit"}
        with self.assertRaisesRegex(RuntimeError, "span.*sentinel"):
            CHECKER["SPAN"].validate_ia32_span_paths(merge, 0, 1, 4, 2, {}, {3, 8},
                register_transfer=lambda pc, state: CHECKER["ia32_register_transfer"](changed[pc], state))

    def test_async_string_read_requires_genuine_helper_call_kind(self):
        # Select the owning proof so another role's unknown-call footprint
        # cannot turn an unrelated rejection into apparent async coverage.
        entry_role_contract("default", "p11_entry", 16)
        name, _ = instructions("default", "p11_entry")
        pc = site("default", name, r"call 0x72")
        with self.assertRaisesRegex(RuntimeError, "async.*genuine helper"):
            entry_role_contract("default", name, 16, mutate(OBJECTS["default"], name, pc,
                "call 0x72", "call 0x72", internal_call=True))
        internal_contract("unsafe", "scalar_body_contract")
        name, _ = instructions("unsafe", "capture_async_target")
        pc = site("unsafe", name, r"call 0x72")
        with self.assertRaisesRegex(RuntimeError, "async.*(unresolved internal call|genuine helper)"):
            internal_contract("unsafe", "scalar_body_contract", mutate(OBJECTS["unsafe"], name, pc,
                "call 0x72", "call 0x72", internal_call=True))

    def test_global_ia32_reader_retains_stride_span_width_and_linkage(self):
        checker = runpy.run_path(str(Path(__file__).resolve().parents[2] / "scripts/check-bpf-map-defs.py"))
        for variant, data in OBJECT_BYTES.items():
            checker["validate_ia32_reader"](checker["Elf"](data))
            for pattern, immediate in ((r"r2 <<= 0x2", 3),
                                       (r"r2 = 0x4", 8)):
                with self.subTest(variant=variant, mutation=pattern):
                    elf = checker["Elf"](data)
                    row, body = elf.sections[".text"]
                    changed = bytearray(body)
                    pc = site(variant, "p11_read_ia32_arg", pattern)
                    struct.pack_into("<i", changed, pc * 8 + 4, immediate)
                    elf.sections[".text"] = (row, bytes(changed))
                    with self.assertRaisesRegex(RuntimeError, "ia32"):
                        checker["validate_ia32_reader"](elf)
            pc = site(variant, "p11_read_ia32_arg", r"r3 >>= 0x20")
            with self.subTest(variant=variant, mutation="stack-pointer normalization"):
                with self.assertRaisesRegex(RuntimeError, "ia32.*normalization"):
                    CHECKER["contract"](mutate(OBJECTS[variant], "p11_read_ia32_arg", pc,
                        "r3 >>= 0x20", "r3 >>= 0x1f"), variant)
            pc = site(variant, "p11_read_ia32_arg", r"if r3 > r1 goto .*")
            old = dict(instructions(variant, "p11_read_ia32_arg")[1])[pc]
            with self.subTest(variant=variant, mutation="full-width address span"):
                with self.assertRaisesRegex(RuntimeError, "ia32.*span"):
                    CHECKER["contract"](mutate(OBJECTS[variant], "p11_read_ia32_arg", pc,
                        old, re.sub(r"\br(\d+)\b", r"w\1", old)), variant)
            for pattern, replacement in ((r"if r1 > 0x6 goto .*", lambda text: text.replace("0x6", "0x7")),
                    (r"if r0 != 0x0 goto .*", lambda text: text.replace("r0", "w0")),
                    (r"w6 = \*\(u32 \*\)\(r10 - 0x4\)", lambda text: text.replace("w6", "r6").replace("u32", "u64"))):
                pc = site(variant, "p11_read_ia32_arg", pattern)
                old = dict(instructions(variant, "p11_read_ia32_arg")[1])[pc]
                with self.subTest(variant=variant, mutation=pattern), self.assertRaisesRegex(RuntimeError, "ia32.*(index|helper|payload)"):
                    internal_contract(variant, "ia32_reader_contract",
                        mutate(OBJECTS[variant], "p11_read_ia32_arg", pc, old, replacement(old)))
            elf = checker["Elf"](data)
            elf.symbols = [(symbol[0], 2, *symbol[2:]) if symbol[0] == "p11_read_ia32_arg"
                           else symbol for symbol in elf.symbols]
            with self.subTest(variant=variant, mutation="GLOBAL linkage"):
                with self.assertRaisesRegex(RuntimeError, "GLOBAL"):
                    checker["validate_ia32_reader"](elf)

    def test_async_scalar_failure_preserves_lifecycle_continuation(self):
        for variant, name in (("default", "p11_entry"), ("unsafe", "p11_entry_ia32")):
            entry_contract(variant, name)
            call = call_site(variant, name, "capture_scalar", 6)
            _, insns = instructions(variant, name)
            pc, old = next((pc, text) for pc, text in insns if pc > call and text.startswith("if "))
            exit_pc = site(variant, name, "exit")
            # Both Some and None must continue to the lifecycle match.
            changed = mutate(OBJECTS[variant], name, pc, old,
                old.split(" goto ")[0]+f" goto {exit_pc-pc-1:+#x}")
            with self.subTest(variant=variant), self.assertRaisesRegex(RuntimeError, "async.*continuation"):
                entry_contract(variant, name, changed)

    def test_pointer_only_async_boundary_mutations(self):
        variant, entry = "unsafe", "p11_entry_ia32"
        internal_contract(variant, "scalar_body_contract")
        entry_role_contract(variant, entry, 16)
        name, insns = instructions(variant, "capture_async_target")
        cases = [(entry, before_call(variant, entry, "capture_async_target", r"r1 = .*"), "r1 = r10"),
                 (entry, before_call(variant, entry, "capture_async_target", r"r2 = .*"), "r2 = r10"),
                 (name, site(variant, name, r"if r1 s> r0 goto .*"), "r0 = r0"),
                 (name, site(variant, name, r"if r0 s> 0x1c goto .*"), "r0 = r0")]
        for function, pc, new in cases:
            old = dict(instructions(variant, function)[1])[pc]
            with self.subTest(function=function, pc=pc), self.assertRaisesRegex(RuntimeError, "final-sink"):
                changed = mutate(OBJECTS[variant], function, pc, old, new)
                if function == entry:
                    entry_role_contract(variant, entry, 16, changed)
                else:
                    internal_contract(variant, "scalar_body_contract", changed)
        scalar, scalar_insns = instructions(variant, "capture_scalar")
        pc = site(variant, name, r"call 0x72")
        nested = mutate(OBJECTS[variant], name, pc, "call 0x72",
            f"call {scalar_insns[0][0]-pc-1:#x}", internal_call=True)
        with self.assertRaisesRegex(RuntimeError, "async callee reaches scalar/ia32 reader"):
            internal_contract(variant, "scalar_body_contract", nested)

    def test_async_target_does_not_nest_scalar_capture(self):
        for variant, disassembly in OBJECTS.items():
            with self.subTest(variant=variant):
                blocks = CHECKER["D"].function_blocks(disassembly)
                async_helpers = [name for name in blocks if name.endswith("capture_async_target")]
                self.assertLessEqual(len(async_helpers), 1)
                scalar = next(name for name in blocks if name.endswith("capture_scalar"))
                callees = {
                    target
                    for caller, _, _, target in CHECKER["D"].internal_call_targets(disassembly)
                    if async_helpers and caller == async_helpers[0]
                }
                self.assertNotIn(scalar, callees)

    def test_final_scalar_sink_controls(self):
        for variant in OBJECTS:
            names = ["p11_entry"] if variant == "default" else ["p11_entry", "p11_entry_ia32",
                "p11_entry_template", "p11_entry_template_pair", "p11_entry_template_types"]
            for name in names:
                entry_contract(variant, name)
                _, insns = instructions(variant, name)
                texts = dict(insns)
                scalar = call_site(variant, name, "capture_scalar")
                # Real caller context, descriptor index, ABI, START, Option
                # destination, then the full-width finite F6 boundary.
                args = {}
                for register in ("r1", "r2", "r3", "r4", "r5"):
                    args[register] = next((pc, text) for pc, text in reversed(insns)
                        if pc < scalar and re.match("[rw]"+register[1:]+r" (=|\+=) ", text))
                guard = site(variant, name, r"if r2 > r1 goto .*", 0)
                sentinel = next((pc, text) for pc, text in insns if pc > guard and text == "r1 = -0x1")
                init = next((pc, text) for pc, text in insns if text == "r1 = 0xffffffff ll")
                user_payload = next((pc, text) for pc, text in reversed(insns)
                    if pc < guard and re.fullmatch(r"r1 = \*\(u64 \*\)\(r10 - 0x[0-9a-f]+\)", text))
                cases = [(args["r2"][0], "r2 = r10"), (args["r3"][0], "r3 = 0xff"),
                         (args["r4"][0], "r4 = 0x2"), (args["r5"][0], "r5 = r10"),
                         (args["r1"][0], "r1 = r6"),
                         (guard, texts[guard].replace(" > ", " >= ")),
                         (guard, "goto +0x0"), (sentinel[0], "r1 = 0x0"),
                         (init[0], "r1 = 0x0")]
                # A truncated payload can turn 0x100000002 into CKU_CONTEXT_SPECIFIC.
                # IA32 legitimately produces only a zero-extended u32 payload.
                if name != "p11_entry_ia32":
                    cases.append((user_payload[0], user_payload[1].replace("u64", "u32")))
                    cases.append((guard, re.sub(r"\br(\d+)\b", r"w\1", texts[guard])))
                else:
                    entry_contract(variant, name, mutate(OBJECTS[variant], name, guard, texts[guard],
                        re.sub(r"\br(\d+)\b", r"w\1", texts[guard])))
                for pc, new in cases:
                    with self.subTest(variant=variant, function=name, pc=pc, mutation=new):
                        with self.assertRaisesRegex(RuntimeError, "final-sink"):
                            entry_contract(variant, name,
                                mutate(OBJECTS[variant], name, pc, texts[pc], new))
        # Exact interval complement includes every high-bit alias, not a sample
        # set inferred from current emitted values.
        entire = ((0, (1 << 64)-1),)
        self.assertEqual(CHECKER["finite_intervals"](entire, "<", 3, True), ((0, 2),))
        invalid = CHECKER["finite_intervals"](entire, "<", 3, False)
        self.assertEqual(invalid, ((3, 3), (4, (1 << 64)-1)))
        for value in (3, 0xffffffff, 1 << 32, (1 << 32)+1, (1 << 32)+2, (1 << 64)-1):
            self.assertTrue(any(low <= value <= high for low, high in invalid))

    def test_mode_and_return_sink_controls(self):
        for variant in OBJECTS:
            with self.subTest(variant=variant, control="healthy outlined returns"):
                try:
                    report = return_contract(variant)
                except RuntimeError as error:
                    self.fail("actual outlined return rejected: " + str(error))
                self.assertEqual(set(report["outlined"]), {"ordinary", "object"})
            root_name, root_insns = instructions(variant, "p11_return")
            root_texts = dict(root_insns)
            epilogue, epilogue_text = next((pc, text) for pc, text in reversed(root_insns)
                                           if text == "r0 = 0x0")
            # These mutations touch the return root or bodies called only by
            # that root. Keep one healthy/refused pair through the full contract
            # per variant; exercise its delegated return proof for the rest.
            for suffix in ("ordinary_return", "object_return"):
                alias = before_call(variant, root_name, suffix, r"r8 &= 0x1")
                # The accepted ABI is already 0/1 at this redundant mask.
                # A value snapshot may cross the retiring callee; an alias
                # to its original live START may not be read afterwards.
                snapshot = mutate(OBJECTS[variant], root_name, alias, root_texts[alias],
                                  "r9 = *(u32 *)(r0 + 0x38)")
                snapshot = mutate(snapshot, root_name, epilogue, epilogue_text, "r0 = r9")
                with self.subTest(variant=variant, call=suffix, control="caller snapshot survives retirement"):
                    if suffix == "ordinary_return":
                        self.assertTrue(all(CHECKER["contract"](snapshot, variant)["verified"].values()))
                    else:
                        self.assertEqual(set(return_contract(variant, snapshot)["outlined"]), {"ordinary", "object"})
                stale = mutate(OBJECTS[variant], root_name, alias, root_texts[alias], "r9 = r0")
                stale = mutate(stale, root_name, epilogue, epilogue_text,
                               "r0 = *(u32 *)(r9 + 0x38)")
                with self.subTest(variant=variant, call=suffix, control="caller alias cannot outlive retirement"):
                    with self.assertRaisesRegex(RuntimeError, "return.*START read after retirement"):
                        if suffix == "ordinary_return":
                            CHECKER["contract"](stale, variant)
                        else:
                            return_contract(variant, stale)
                # A saved pointer's nonnull value survives a callee, but the
                # lifetime of the original row does not. This later guard
                # must not reacquire ownership before the same stale read.
                guard, old_guard = next((pc, text) for pc, text in reversed(root_insns)
                                        if re.fullmatch(r"if r1 == 0x0 goto .*", text))
                exit_pc = root_insns[-1][0]
                new_guard = f"if r9 == 0x0 goto {exit_pc-guard-1:+#x}"
                guarded = mutate(stale, root_name, guard, old_guard, new_guard)
                with self.subTest(variant=variant, call=suffix, control="nonnull alias cannot revive retired row"):
                    with self.assertRaisesRegex(RuntimeError, "return.*START read after retirement"):
                        return_contract(variant, guarded)
                guarded_snapshot = mutate(snapshot, root_name, guard, old_guard, new_guard)
                with self.subTest(variant=variant, call=suffix, control="guarded value snapshot survives retirement"):
                    self.assertEqual(set(return_contract(variant, guarded_snapshot)["outlined"]), {"ordinary", "object"})
                for register, new in (("r1", "r1 = r10"), ("r2", "r2 += 0x8"),
                                      ("r3", "r3 = r10"), ("r4", "r4 = 0x0"), ("r5", "r5 = 0x2")):
                    pc = before_call(variant, root_name, suffix, register+r" (=|\+=) .*")
                    with self.subTest(variant=variant, call=suffix, parameter=register):
                        with self.assertRaisesRegex(RuntimeError, "return.*boundary"):
                            return_contract(variant, mutate(OBJECTS[variant], root_name, pc, root_texts[pc], new))
                name, insns = instructions(variant, suffix)
                texts = dict(insns)
                if suffix == "object_return":
                    clear = call_site(variant, name, "memset", 1)
                    base, old_base = next((pc, text) for pc, text in reversed(insns) if pc < clear and text == "r1 = r7")
                    offset, old_offset = next((pc, text) for pc, text in reversed(insns) if pc < clear and text == "r1 += 0x130")
                    clobber = mutate(OBJECTS[variant], name, base, old_base, "r1 = r4")
                    clobber = mutate(clobber, name, offset, old_offset, "r1 += 0x38")
                    with self.subTest(variant=variant, control="known writer cannot clobber live START"):
                        with self.assertRaisesRegex(RuntimeError, "return.*(immutable|footprint|output)"):
                            return_contract(variant, clobber)
                # The caller's key is not this function's r10 frame.
                pc, old = next((pc, text) for pc, text in insns
                               if re.fullmatch(r"r[14] = \*\(u64 \*\)\(r2 \+ 0x0\)", text))
                with self.subTest(variant=variant, function=suffix, control="separate key frame"):
                    with self.assertRaisesRegex(RuntimeError, "return.*key"):
                        return_contract(variant, mutate(OBJECTS[variant], name, pc, old,
                            old.replace("(r2 +", "(r10 +")))
                reads = [pc for pc, text in insns if text == "call 0x70"]
                self.assertEqual(len(reads), 6)
                for call in reads:
                    width, old = next((pc, text) for pc, text in reversed(insns)
                                      if pc < call and text in ("r2 = 0x4", "r2 = 0x8"))
                    new = "r2 = 0x8" if old == "r2 = 0x4" else "r2 = 0x4"
                    with self.subTest(variant=variant, function=suffix, read=call):
                        with self.assertRaisesRegex(RuntimeError, "return|retained|layout"):
                            return_contract(variant, mutate(OBJECTS[variant], name, width, old, new))
                if suffix == "ordinary_return":
                    remove = call_site(variant, name, "p11_owner_start_remove")
                    pc, old = next((pc, text) for pc, text in insns if pc > remove
                                   and re.fullmatch(r"r1 = \*\(u64 \*\)\(r10 - 0x[0-9a-f]+\)", text))
                    with self.subTest(variant=variant, control="unknown outlined callee"):
                        with self.assertRaisesRegex(RuntimeError, "return.*(callee|unresolved)"):
                            return_contract(variant, mutate(OBJECTS[variant], name, pc, old,
                                "call 0x123456", internal_call=True))
                user_stores = [(pc, text) for pc, text in insns
                               if re.fullmatch(r"\*\(u32 \*\)\(r7 \+ 0x70\) = [rw]\d+", text)]
                self.assertEqual(len(user_stores), 1)
                pc, old = user_stores[0]
                with self.subTest(variant=variant, function=suffix, control="finite user type copy"):
                    with self.assertRaisesRegex(RuntimeError, "return.*user.type"):
                        return_contract(variant, mutate(OBJECTS[variant], name, pc, old, "r0 = r0"))
                if suffix == "object_return":
                    fill = call_site(variant, name, "object_fill_return")
                    pc, old = next((pc, text) for pc, text in insns if pc > fill
                                   and re.fullmatch(r"if r6 == 0x0 goto .*", text))
                    with self.subTest(variant=variant, control="failed emission cannot submit"):
                        with self.assertRaisesRegex(RuntimeError, "return.*emission"):
                            return_contract(variant, mutate(OBJECTS[variant], name, pc, old, "goto +0x0"))
                for caller, _, pc, target in CHECKER["D"].internal_call_targets(OBJECTS[variant]):
                    if caller == name and target == "p11_owner_start_remove":
                        with self.subTest(variant=variant, function=suffix, retirement=pc):
                            with self.assertRaisesRegex(RuntimeError, "return|retir|START"):
                                return_contract(variant, mutate(OBJECTS[variant], name, pc, texts[pc], "r0 = 0x0"))

    def test_scalar_index_register_alias(self):
        entry_contract("default", "p11_entry")
        pc = before_call("default", "p11_entry", "capture_scalar", r"r3 = r9", 1)
        changed = mutate(OBJECTS["default"], "p11_entry", pc, "r3 = r9", "w3 = w9")
        self.assertTrue(entry_contract("default", "p11_entry", changed))

    def test_jmp32_cannot_prove_full_pointer_or_address(self):
        for variant in OBJECTS:
            entry_role_contract(variant, "p11_entry", 8)
            pc, old = mechanism_guard(variant, "p11_entry")
            with self.subTest(variant=variant, boundary="pointer"), self.assertRaisesRegex(RuntimeError, "branch width 32.*full-width"):
                entry_role_contract(variant, "p11_entry", 8, mutate(OBJECTS[variant], "p11_entry", pc, old,
                    re.sub(r"\br(\d+)\b", r"w\1", old)))
            internal_contract(variant, "scalar_body_contract")
            for suffix, pattern in (("arg_u64", r"if r3 > -0x9 goto .*"),
                                    ("arg_u64", r"if r1 >= r3 goto .*"),
                                    ("p11_read_ia32_arg", r"if r3 > r1 goto .*")):
                name, insns = instructions(variant, suffix)
                pc = site(variant, name, pattern)
                old = dict(insns)[pc]
                with self.subTest(variant=variant, boundary=suffix, pc=pc), self.assertRaisesRegex(RuntimeError, "full-width|ia32.*span"):
                    internal_contract(variant, "scalar_body_contract", mutate(OBJECTS[variant], name, pc, old,
                        re.sub(r"\br(\d+)\b", r"w\1", old)))

    def test_full_pointer_branch_restoration(self):
        for variant in OBJECTS:
            pc, old = mechanism_guard(variant, "p11_entry")
            new = re.sub(r"\br(\d+)\b", r"w\1", old)
            changed = mutate(OBJECTS[variant], "p11_entry", pc, old, new)
            with self.assertRaisesRegex(RuntimeError, "branch width 32.*full-width"):
                entry_role_contract(variant, "p11_entry", 8, changed)
            restored = mutate(changed, "p11_entry", pc, new, old)
            self.assertEqual(restored, OBJECTS[variant])
            self.assertTrue(entry_role_contract(variant, "p11_entry", 8, restored).witnesses)

    def test_signed_pointer_sink_causal_pair(self):
        name = "p11_entry_ia32"
        entry_role_contract("unsafe", name, 8)
        _, insns = instructions("unsafe", name)
        guard, old = mechanism_guard("unsafe", name)
        register = CHECKER["BRANCH"].fullmatch(old)[1]
        original_null = CHECKER["D"].relative_target(guard, old)
        store, store_text = next((pc, text) for pc, text in insns if pc > guard)
        landing, landing_text = next((pc, text) for pc, text in insns if pc > store)
        # Move the real store onto the signed-positive edge. The false edge
        # retains the original null continuation. JMP64 is exact for u32;
        # JMP32 loses the obligation for high-bit u32 values.
        for spelling in ("r", "w"):
            changed = mutate(OBJECTS["unsafe"], name, guard, old,
                f"if {spelling+register[1:]} s> 0x0 goto {landing-guard-1:+#x}")
            changed = mutate(changed, name, store, store_text, f"goto {original_null-store-1:+#x}")
            changed = mutate(changed, name, landing, landing_text, store_text)
            with self.subTest(width=spelling):
                if spelling == "w":
                    with self.assertRaisesRegex(RuntimeError, "nonzero pointer predicate|decoder mechanism field|successful capture lost"):
                        entry_role_contract("unsafe", name, 8, changed)
                else:
                    self.assertTrue(entry_role_contract("unsafe", name, 8, changed).witnesses)

    def test_signed_u32_false_edge_keeps_sink_obligation(self):
        proof = CHECKER["SinkProof"](8, 1, True, ("stack", -0x128))
        state = {"r7": ("scalar", 8, 32), ("success",): True}
        for register in ("w7", "r7"):
            with self.subTest(register=register):
                consumer = SimpleNamespace(text={1: f"if {register} s> 0x0 goto +0x1"},
                                           graph={1: [2, 3]}, label=lambda pc: f"signed-pointer:{pc}")
                edges = dict(proof.edges(consumer, 1, state, state))
                if register == "w7":
                    self.assertIsNot(edges[2].get(("nonnull",)), False)
                    self.assertTrue(proof.required(edges[2]))
                    with self.assertRaisesRegex(RuntimeError, "nonzero pointer predicate not proved"):
                        proof.check_sink(consumer, 2, edges[2])
                else:
                    self.assertIs(edges[2].get(("nonnull",)), False)
                    self.assertFalse(proof.required(edges[2]))

    def test_map_pointer_refinement_requires_zero_partition(self):
        self._assert_entry_side_query_requires_key_null_and_start_lifetime()
        proof = CHECKER["SinkProof"](8, 0, True, ("stack", -0x128))
        for fact in (("descriptor", 77), ("owned", 77, 0), ("function_value", 77, 0)):
            for op in ("s>", ">=", "==", "!="):
                with self.subTest(fact=fact, op=op):
                    state = {"r7": fact}
                    consumer = SimpleNamespace(text={1: f"if r7 {op} 0x0 goto +0x1"},
                                               graph={1: [2, 3]}, label=lambda pc: f"map-pointer:{pc}")
                    edges = dict(proof.edges(consumer, 1, state, state))
                    if op in ("s>", ">="):
                        # These predicates do not partition all u64 pointers
                        # into exactly zero and nonzero classes.
                        for edge in edges.values():
                            self.assertEqual(edge["r7"], fact)
                            self.assertIsNot(edge.get(("live", 77)), True)
                        if op == "s>":
                            self.assertEqual(set(edges), {2, 3})
                    else:
                        zero_edge, nonzero_edge = (3, 2) if op == "==" else (2, 3)
                        if fact[0] == "descriptor":
                            self.assertEqual(set(edges), {nonzero_edge})
                        else:
                            self.assertEqual(edges[zero_edge]["r7"], ("constant", 0))
                            self.assertIs(edges[nonzero_edge][("live", 77)], True)
        # Exercise the real call transfer followed by the shared null edge.
        # Callee-saved registers and a spilled alias all retain the original
        # owner identity; only a copied field value survives its retirement.
        for family in ("root", "ordinary", "object", "entry"):
            section, name = ("uprobe", "p11_entry") if family == "entry" else ("uretprobe", "p11_return")
            lines = CHECKER["D"].function_blocks(OBJECTS["default"])[name]
            cls = CHECKER["_OwnedCaller"] if family == "entry" else CHECKER["_ReturnCaller"]
            consumer = cls(section, name, lines, {})
            pcs = [pc for pc, _ in consumer.insns[:6]]
            snapshot_pc, spill_pc, retire_pc, reload_pc, guard_pc, load_pc = pcs
            if family == "root":
                proof = CHECKER["_ReturnRootProof"](0, 77, {retire_pc: "ordinary"})
                target = "ordinary_return"
            elif family == "entry":
                proof = CHECKER["_OwnedSinkProof"](6, 0, True, ("owned", 77, 0))
                target = "p11_owner_start_remove"
            else:
                proof = CHECKER["_ReturnProof"](0, True, 77, family, {})
                target = "p11_owner_start_remove"
            consumer.proof = proof
            consumer.helper.difference_update(pcs)
            for pc in pcs:
                consumer.maps.pop(pc, None)
            identity = consumer.identity if family != "entry" else (section, name)
            state = {"r10": ("stack", 0), "r3": ("owned", 77, 0),
                "r4": ("scope_flags", identity), "r5": ("constant", 0),
                **{f"r{n}": ("owned", 77, 0) for n in range(6, 10)},
                ("stack", -0x40, 8): ("pid_tgid", identity),
                ("stack", -0x38, 4): ("low", identity),
                ("stack", -0x34, 4): ("constant", 0),
                ("stack", -0x60, 8): ("owned", 77, 0),
                ("owned_word", 77, 0x38, 4): ("constant", 2),
                ("live", 77): True, ("object_mode",): False}
            state["r8"] = ("owned", 77, 0x38)
            state.update({"r1": ("context", 0), "r2": ("stack", -0x40)} if family == "root"
                         else {"r1": ("stack", -0x40), "r2": ("constant", 1)})
            consumer.text[snapshot_pc] = "r0 = *(u32 *)(r6 + 0x38)"
            snapshot_state = consumer.step(snapshot_pc, state)
            consumer.text[spill_pc] = "*(u64 *)(r10 - 0x80) = r0"
            snapshot_state = consumer.step(spill_pc, snapshot_state)
            consumer.text[retire_pc] = "call -0x1"
            consumer.calls[retire_pc] = target
            expired = consumer.step(retire_pc, snapshot_state)
            self.assertIsNot(expired.get(("live", 77)), True)
            for alias in ("r6", "r7", "r8", "r9", "spill"):
                candidate = expired
                register = "r6" if alias == "spill" else alias
                if alias == "spill":
                    consumer.text[reload_pc] = "r6 = *(u64 *)(r10 - 0x60)"
                    candidate = consumer.step(reload_pc, candidate)
                consumer.text[guard_pc] = f"if {register} != 0x0 goto +0x1"
                consumer.graph[guard_pc] = [guard_pc+1, guard_pc+2]
                refined = dict(proof.edges(consumer, guard_pc, candidate, candidate))[guard_pc+2]
                with self.subTest(family=family, alias=alias):
                    self.assertIsNot(refined.get(("live", 77)), True)
                    consumer.text[load_pc] = f"r0 = *(u32 *)({register} + 0x38)"
                    with self.assertRaisesRegex(RuntimeError, "START.*(lifetime|retirement)"):
                        consumer.step(load_pc, refined)
                    consumer.text[load_pc] = "r0 = *(u64 *)(r10 - 0x80)"
                    snapshot_fact = ("constant", 2) if family == "entry" else ("retained", 0x38, 32)
                    self.assertEqual(consumer.step(load_pc, refined)["r0"], snapshot_fact)
            consumer.text[guard_pc] = "if r6 != 0x0 goto +0x1"
            null_snapshot = {key: (("constant", 0) if val == ("owned", 77, 0) else val)
                             for key, val in snapshot_state.items() if key != ("live", 77)}
            for predecessors in ((expired, snapshot_state), (snapshot_state, expired),
                                 (expired, null_snapshot), (null_snapshot, expired)):
                merged = proof.join(*predecessors)
                refined = dict(proof.edges(consumer, guard_pc, merged, merged))[guard_pc+2]
                with self.subTest(family=family, retired_first=predecessors[0] is expired,
                                  control="retirement survives a live predecessor join"):
                    self.assertIsNot(refined.get(("live", 77)), True)
                    consumer.text[load_pc] = "r0 = *(u32 *)(r6 + 0x38)"
                    with self.assertRaisesRegex(RuntimeError, "START.*(lifetime|retirement)"):
                        consumer.step(load_pc, refined)
        # A new constructor receives a distinct owner token without granting
        # another lifetime to any of the original row's saved aliases.
        generic = CHECKER["SinkProof"](6, 0, True, ("stack", -0x128))
        self.assertNotIn(("stack", -0x80, 8), generic.join({}, merged),
                         "a value snapshot needs provenance on both predecessors")
        fresh = CHECKER["_OwnedCaller"]("uprobe", "p11_entry", lines, {retire_pc: "p11_owner_start_begin"})
        fresh.helper.discard(retire_pc)
        fresh.maps.pop(retire_pc, None)
        fresh.text[retire_pc] = "call -0x1"
        fresh.proof = generic
        acquired = fresh.step(retire_pc, merged)
        self.assertEqual(acquired["r0"], ("owned", retire_pc, 0))
        fresh.text[guard_pc] = "if r0 != 0x0 goto +0x1"
        fresh.graph[guard_pc] = [guard_pc+1, guard_pc+2]
        acquired = dict(generic.edges(fresh, guard_pc, acquired, acquired))[guard_pc+2]
        self.assertIs(acquired[("live", retire_pc)], True)
        self.assertIsNot(acquired.get(("live", 77)), True)
        fresh.text[guard_pc] = "if r6 != 0x0 goto +0x1"
        original = dict(generic.edges(fresh, guard_pc, acquired, acquired))[guard_pc+2]
        self.assertIsNot(original.get(("live", 77)), True)
        self.assertIs(original[("live", retire_pc)], True)

    def test_proven_32bit_comparisons_and_shared_index_alias(self):
        # Descriptor bytes and normalized IA32 user words may use JMP32;
        # mixed register-copy spellings must still truncate their source.
        for variant in OBJECTS:
            entry_contract(variant, "p11_entry")
            split = CHECKER["sections"](OBJECTS[variant])
            lines = CHECKER["D"].function_blocks(split["uprobe"])["p11_entry"]
            consumer = CHECKER["_OwnedCaller"]("uprobe", "p11_entry", lines, {})
            proof = CHECKER["_OwnedSinkProof"](11, 0, True, ("owned", 7, 0))
            pc = consumer.insns[0][0]
            consumer.proof = proof
            for copy in ("r1 = w6", "w1 = r6", "w1 = w6"):
                with self.subTest(variant=variant, copy=copy):
                    consumer.text[pc] = copy
                    state = consumer.step(pc, {"r6": ("scalar", 11, 64)})
                    self.assertEqual(state.get("r1"), ("scalar", 11, 32))
            consumer.proof = None
        self.assertEqual(CHECKER["finite_intervals"](((0, (1 << 64)-1),), "==", -1, True),
                         (((1 << 64)-1, (1 << 64)-1),))
        # The actual IA32 capture returns zero-extended u32 facts, so its
        # finite classifier's comparison is a valid narrowed healthy twin.
        name = "p11_entry_ia32"
        _, insns = instructions("unsafe", name)
        pc = site("unsafe", name, r"if r2 > r1 goto .*", 0)
        old = dict(insns)[pc]
        self.assertTrue(entry_contract("unsafe", name, mutate(OBJECTS["unsafe"], name, pc, old,
            re.sub(r"\br(\d+)\b", r"w\1", old))))

    def test_async_callee_and_deleted_decoder_boundaries(self):
        blocks = CHECKER["D"].function_blocks(OBJECTS["unsafe"])
        async_name = next(name for name in blocks if name.endswith("capture_async_target"))
        cases = [(async_name, site("unsafe", async_name, r"r3 = r1"), "r3 = r7"),
                 (async_name, site("unsafe", async_name, r"r2 = 0x1d"), "r2 = 0x1c"),
                 (async_name, site("unsafe", async_name, r"\*\(u32 \*\)\(r6 \+ 0x104\) = [rw]1"), "r1 = r1"),
                 (async_name, site("unsafe", async_name, r"\*\(u32 \*\)\(r6 \+ 0x104\) = [rw]1"), "*(u32 *)(r6 + 0x100) = w1"),
                 ("p11_entry", call_site("unsafe", "p11_entry", "p11_decode_params"), "r0 = 0x0"),
                 ("p11_entry_template", call_site("unsafe", "p11_entry_template", "p11_decode_params"), "r0 = 0x0")]
        for name, pc, new in cases:
            with self.subTest(function=name, pc=pc, new=new):
                old = dict(CHECKER["D"].instructions(blocks[name]))[pc]
                with self.assertRaisesRegex(RuntimeError, "final-sink|mode|decoder"):
                    CHECKER["contract"](mutate(OBJECTS["unsafe"], name, pc, old, new), "unsafe")

    def test_each_final_role_store_cannot_disappear(self):
        # These are independently specified CallStart fields. Owned construction
        # is not evidence that any semantic capture reached its destination.
        expected = {6: (8, 8), 7: (0x10, 8), 10: (0x28, 8), 11: (0x38, 4),
                    8: (0x20, 8), 9: (0x30, 8), "join": (0x58, 8), "get": (0x30, 8)}
        for variant in OBJECTS:
            names = ["p11_entry"] if variant == "default" else ["p11_entry", "p11_entry_ia32",
                "p11_entry_template", "p11_entry_template_pair", "p11_entry_template_types"]
            for name in names:
                with self.subTest(variant=variant, function=name, control="healthy"):
                    try:
                        result = entry_contract(variant, name)
                    except RuntimeError as error:
                        self.fail("actual owned-START sink rejected: " + str(error))
                    self.assertIn(11, result["roles"])
                _, insns = instructions(variant, name)
                calls = [pc for caller, _, pc, target in CHECKER["D"].internal_call_targets(OBJECTS[variant])
                         if caller == name and target is not None and target.endswith("capture_scalar")]
                roles = (6, 7, 10, 11, 9, 8) + ((16, "join", "get") if name in ("p11_entry", "p11_entry_ia32") else (12, 13))
                self.assertEqual(len(calls), len(roles))
                for role, (offset, size) in expected.items():
                    if role not in roles:
                        continue
                    call = calls[roles.index(role)]
                    end = calls[roles.index(role)+1] if roles.index(role)+1 < len(calls) else insns[-1][0]+1
                    stores = [(pc, text) for pc, text in insns if call < pc < end
                              and re.fullmatch(rf"\*\(u{size*8} \*\)\(r[6-9] \+ {offset:#x}\) = [rw]\d+", text)]
                    self.assertEqual(len(stores), 1, (name, role, stores))
                    pc, old = stores[0]
                    with self.subTest(variant=variant, function=name, role=role):
                        with self.assertRaisesRegex(RuntimeError, "final-sink"):
                            entry_contract(variant, name,
                                mutate(OBJECTS[variant], name, pc, old, "r0 = r0"))

    def test_callee_scalar_reads_and_option_success(self):
        self._assert_closed_entry_callees()
        self._assert_inline_object_descriptor()
        self._assert_entry_known_writer_footprints()
        self._assert_request_publication()
        for variant in OBJECTS:
            internal_contract(variant, "scalar_body_contract")
            cases = [
                ("arg_u64", r"r2 = r3", "r2 = r4"),
                ("arg_u64", r"r1 = \*\(u64 \*\)\(r2 \+ 0x98\)", "r1 = r10"),
                ("arg_u64", r"call -0x1", "r0 = 0x0"),
                ("arg_u64", r"r2 = 0x8", "r2 = 0x4"),
                ("arg_u64", r"r1 = \*\(u64 \*\)\(r2 \+ 0x70\)", "r1 = *(u64 *)(r2 + 0x68)"),
                ("arg_u64", r"r7 = 0x0", "r7 = 0x1"),
                ("arg_u64", r"\*\(u64 \*\)\(r6 \+ 0x8\) = r0", "*(u64 *)(r6 + 0x0) = r0"),
                ("arg_u64", r"if r0 > r1 goto .*", "if w0 > w1 goto +0x11"),
                ("arg_u64", r"r1 = \*\(u64 \*\)\(r10 - 0x8\)", "r1 = *(u32 *)(r10 - 0x8)"),
                ("arg_u64", r"if r3 > -0x9 goto .*", "r3 = r3"),
                ("arg_u64", r"if r1 >= r3 goto .*", "goto +0x0"),
                ("arg_u64", r"if r1 >= r3 goto .*", "if w1 >= w3 goto +0xc"),
                ("capture_scalar", r"r1 = 0x1", "r1 = 0x0"),
                ("capture_scalar", r"r1 = \*\(u64 \*\)\(r10 - 0x10\)", "r1 = *(u32 *)(r10 - 0x10)"),
                ("capture_scalar", r"if r1 != 0x0 goto .*", "if r1 == 0x0 goto +0x1"),
                ("capture_scalar", r"\*\(u32 \*\)\(r7 \+ 0x100\) = w1", "*(u32 *)(r7 + 0x104) = w1"),
            ]
            for suffix, pattern, new in cases:
                name, instructions_ = instructions(variant, suffix)
                insns = dict(instructions_)
                pc = site(variant, name, pattern)
                with self.subTest(variant=variant, function=suffix, mutation=pattern):
                    with self.assertRaisesRegex(RuntimeError, "scalar-read|final-sink"):
                        internal_contract(variant, "scalar_body_contract",
                            mutate(OBJECTS[variant], name, pc, insns[pc], new))

    def test_template_order_layout_and_disabled_controls(self):
        for suffix, walker, destination in (("p11_entry_template", "p11_walk_template", 0x60),
                ("p11_entry_template_pair", "p11_walk_template", 0x60),
                ("p11_entry_template_types", "p11_walk_template_types", 0x60),
                ("p11_entry_template_second", "p11_walk_template", 0xb0)):
            entry_contract("unsafe", suffix)
            name, insns = instructions("unsafe", suffix)
            call = call_site("unsafe", name, walker)
            texts = dict(insns)
            cases = [(before_call("unsafe", name, walker, rf"r4 \+= {destination:#x}"), "r4 += 0x58"),
                     (before_call("unsafe", name, walker, r"r3 = 0x4"), "r3 = 0x8"),
                     (before_call("unsafe", name, walker, r"r3 = 0x8"), "r3 = 0x4"),
                     (before_call("unsafe", name, walker, r"r1 = .*"), "r1 = r2"),
                     (before_call("unsafe", name, walker, r"r2 = .*"), "r2 = r1"),
                     (call, "r0 = 0x0")]
            for pc, new in cases:
                with self.subTest(function=name, pc=pc), self.assertRaisesRegex(RuntimeError, "final-sink|layout|mode"):
                    entry_contract("unsafe", name, mutate(OBJECTS["unsafe"], name, pc, texts[pc], new))

    def test_ordinary_walker_cannot_become_types_walker(self):
        changed, count = re.subn(r"(R_BPF_64_32[ \t]+)p11_walk_template\b",
                                 lambda match: match[1] + "p11_walk_template_types",
                                 OBJECTS["unsafe"], count=1)
        self.assertEqual(count, 1, "actual ordinary-walker relocation must exist")
        with self.assertRaisesRegex(RuntimeError, "final-sink.*mode walker callee"):
            CHECKER["contract"](changed, "unsafe")

    def test_types_walker_cannot_become_ordinary_walker(self):
        changed, count = re.subn(r"(R_BPF_64_32[ \t]+)p11_walk_template_types\b",
                                 lambda match: match[1] + "p11_walk_template",
                                 OBJECTS["unsafe"], count=1)
        self.assertEqual(count, 1, "actual types-walker relocation must exist")
        with self.assertRaisesRegex(RuntimeError, "final-sink.*mode walker callee"):
            CHECKER["contract"](changed, "unsafe")

    def test_types_walker_cannot_call_local_directly(self):
        call = call_site("unsafe", "p11_entry_template_types", "p11_walk_template_types")
        for fragment in ("walk_template_typesKb0_", "walk_template_typesKb1_"):
            with self.subTest(local=fragment):
                name = next(n for n in CHECKER["D"].function_blocks(OBJECTS["unsafe"])
                            if fragment in n)
                relocated, count = re.subn(
                    r"(R_BPF_64_32[ \t]+)p11_walk_template_types\b",
                    lambda match: match[1] + name, OBJECTS["unsafe"], count=1)
                self.assertEqual(count, 1, "actual types-walker relocation must exist")
                old = dict(CHECKER["D"].instructions(
                    CHECKER["D"].function_blocks(relocated)["p11_entry_template_types"]))[call]
                changed = mutate(relocated, "p11_entry_template_types", call, old,
                                 internal_callee_instruction("unsafe", fragment))
                resolved = [target for caller, _, pc, target
                            in CHECKER["D"].internal_call_targets(changed)
                            if caller == "p11_entry_template_types" and pc == call]
                self.assertEqual(resolved, [name])
                with self.assertRaisesRegex(RuntimeError, "final-sink"):
                    CHECKER["contract"](changed, "unsafe")

    def test_post_capture_overlap_and_atomic_corruption(self):
        for variant in OBJECTS:
            with self.subTest(variant=variant, control="intact owned row"):
                self.assertTrue(entry_role_contract(variant, "p11_entry", 6).witnesses)
            name, insns = instructions(variant, "p11_entry")
            stores = [(pc, text, match.groups()) for pc, text in insns
                      if (match := re.fullmatch(r"\*\(u64 \*\)\((r\d+) \+ 0x28\) = (r\d+)", text))]
            self.assertEqual(len(stores), 1, f"{variant}: unique owned-row +0x28 store")
            pc, old, (base, source) = stores[0]
            # An atomic write elsewhere in the owned row cannot erase local
            # descriptor/Option facts or the disjoint session field.
            disjoint = mutate(OBJECTS[variant], name, pc, old,
                              f"lock *(u64 *)({base} + 0x100) += {source}")
            with self.subTest(variant=variant, control="disjoint atomic write"):
                self.assertTrue(entry_role_contract(variant, name, 6, disjoint).witnesses)
            for new in (f"*(u32 *)({base} + 0x9) = w{source[1:]}",
                        f"{source} = atomic_fetch_or((u64 *)({base} + 0x8), {source})"):
                with self.subTest(variant=variant, new=new):
                    changed = mutate(OBJECTS[variant], name, pc, old, new)
                    with self.assertRaisesRegex(RuntimeError, "final-sink 6: successful capture lost"):
                        entry_role_contract(variant, name, 6, changed)
                    restored = mutate(changed, name, pc, new, old)
                    self.assertEqual(restored, OBJECTS[variant])
                    self.assertTrue(entry_role_contract(variant, name, 6, restored).witnesses)

    def test_unknown_postwrite_and_callee_start_clobber(self):
        for variant in OBJECTS:
            entry_contract(variant, "p11_entry")
            name, insns = instructions(variant, "p11_entry")
            epilogue = next((pc, text) for pc, text in reversed(insns)
                            if text == "r0 = 0x0")
            # An unresolved call at the final live exit cannot inherit the
            # field guarantees established before it, even with no pointer arg.
            with self.subTest(variant=variant, control="unknown call"):
                with self.assertRaisesRegex(RuntimeError, "final-sink"):
                    entry_contract(variant, name, mutate(OBJECTS[variant], name, epilogue[0],
                        epilogue[1], "call 0x123456", internal_call=True))
            with self.subTest(variant=variant, control="unknown write"):
                with self.assertRaisesRegex(RuntimeError, "final-sink"):
                    entry_contract(variant, name, mutate(OBJECTS[variant], name, epilogue[0],
                        epilogue[1], "*(u64 *)(r5 + 0x0) = r4"))
            internal_contract(variant, "scalar_body_contract")
            self.assertTrue(all(CHECKER["contract"](OBJECTS[variant], variant)["verified"].values()))
            for suffix, pattern in (("arg_u64", r"r7 = 0x0"),
                                    ("capture_scalar", r"r1 \|= 0x10")):
                callee, body = instructions(variant, suffix)
                pc = site(variant, callee, pattern)
                changed = mutate(OBJECTS[variant], callee, pc, dict(body)[pc],
                                 "call 0x123456", internal_call=True)
                with self.subTest(variant=variant, callee=suffix, control="unresolved scalar call"):
                    with self.assertRaisesRegex(RuntimeError, "scalar-read.*(callee|call)"):
                        CHECKER["contract"](changed, variant)
            scalar, scalar_insns = instructions(variant, "capture_scalar")
            pc, old = next((pc, text) for pc, text in scalar_insns
                           if re.fullmatch(r"\*\(u32 \*\)\(r7 \+ 0x100\) = [rw]1", text))
            with self.subTest(variant=variant, control="callee START clobber"):
                with self.assertRaisesRegex(RuntimeError, "final-sink"):
                    internal_contract(variant, "scalar_body_contract", mutate(OBJECTS[variant], scalar, pc,
                        old, old.replace("+ 0x100", "+ 0x8")))

    def test_helper_invocation_without_success_path_is_insufficient(self):
        for variant in OBJECTS:
            internal_contract(variant, "scalar_body_contract")
            name, insns = instructions(variant, "arg_u64")
            read = site(variant, name, r"call 0x70")
            pc, old = next((pc, text) for pc, text in insns if pc > read and text.startswith("if "))
            with self.subTest(variant=variant, boundary="Result"), self.assertRaisesRegex(RuntimeError, "scalar-read 6: incomplete index coverage"):
                internal_contract(variant, "scalar_body_contract", mutate(OBJECTS[variant], name, pc, old,
                    "goto +0x0"))  # Force the actual Result::Err arm after a successful read.
            name, insns = instructions(variant, "capture_scalar")
            pc = site(variant, name, r"if r1 != 0x0 goto .*", 0)
            old = dict(insns)[pc]
            with self.subTest(variant=variant, boundary="Option"), self.assertRaisesRegex(RuntimeError, "final-sink 6: no positive successful sink witness"):
                internal_contract(variant, "scalar_body_contract", mutate(OBJECTS[variant], name, pc, old,
                    "goto "+old.split(" goto ")[1]))

    def test_success_cannot_exit_before_sink_or_lose_pair_tail(self):
        entry_role_contract("unsafe", "p11_entry", 6)
        name, insns = instructions("unsafe", "p11_entry")
        call = call_site("unsafe", name, "capture_scalar")
        pc, old = next((pc, text) for pc, text in insns if pc > call and text.startswith("if "))
        exit_pc = site("unsafe", name, "exit")
        with self.assertRaisesRegex(RuntimeError, "final-sink"):
            entry_role_contract("unsafe", name, 6, mutate(OBJECTS["unsafe"], name, pc, old,
                old.split(" goto ")[0]+f" goto {exit_pc-pc-1:+#x}"))
        name = "p11_entry_template_pair"
        entry_contract("unsafe", name)
        consumer, initial, _, _ = consumer_case("unsafe", name)
        facts = consumer.facts(initial)
        tails = [pc for pc, text in consumer.insns if text == "call 0xc"
                 and facts.get(pc, {}).get("r2") == ("map", "PAIR_CALLS")]
        self.assertEqual(len(tails), 1)
        tail = tails[0]
        with self.assertRaisesRegex(RuntimeError, "final-sink.*tail"):
            entry_contract("unsafe", name, mutate(OBJECTS["unsafe"], name, tail, "call 0xc", "r0 = 0x0"))
        # Failure must disclose the failed transfer while retaining START.
        failure = next(pc for pc, text in consumer.insns if pc > tail and text == "call 0x1"
                       and facts.get(pc, {}).get("r1") == ("map", "EVIDENCE")
                       and CHECKER["stack_read"](facts[pc], facts[pc].get("r2"), 4) == ("constant", 6))
        add, old = next((pc, text) for pc, text in consumer.insns if pc > failure and text.startswith("lock "))
        with self.assertRaisesRegex(RuntimeError, "pair.*failure"):
            entry_contract("unsafe", name, mutate(OBJECTS["unsafe"], name, add, old, "r1 = r1"))
        key, old = next((pc, text) for pc, text in consumer.insns if tail < pc < failure
                        and re.fullmatch(r"r\d+ = 0x6", text))
        exit_pc = site("unsafe", name, "exit")
        for new in (old.replace("0x6", "0x5"), f"goto {exit_pc-key-1:+#x}"):
            with self.subTest(failure=new), self.assertRaisesRegex(RuntimeError, "pair.*failure"):
                entry_contract("unsafe", name, mutate(OBJECTS["unsafe"], name, key, old, new))

    def test_unchanged_objects(self):
        for variant, disassembly in OBJECTS.items():
            with self.subTest(variant=variant):
                report = CHECKER["contract"](disassembly, variant)
                self.assertEqual(report["status"], "partial")
                self.assertTrue(all(report["verified"].values()))

    def test_actual_instruction_controls(self):
        for variant in OBJECTS:
            for suffix in ("p11_entry", "p11_return"):
                consumer_contract(variant, suffix)
                consumer, initial, _, _ = consumer_case(variant, suffix)
                facts = consumer.facts(initial)
                mutations = []
                for pc, text in consumer.insns:
                    shift = re.fullmatch(r"(r\d+) (<<=|>>=) 0x20", text)
                    if shift and facts.get(pc, {}).get(shift[1], (None,))[0] in ("cookie", "low_shifted"):
                        mutations.append((pc, text, text.replace("0x20", "0x1f")))
                    if re.fullmatch(r"if r\d+ > 0x1ff goto .*", text):
                        mutations.append((pc, text, "goto +0x0"))
                cookies = [pc for pc, text in consumer.insns if pc in consumer.helper and text == "call 0xae"]
                first = cookies[0]
                pc, old = next((pc, text) for pc, text in reversed(consumer.insns) if pc < first and text.startswith("r1 = "))
                mutations.append((pc, old, "r1 = r10"))
                self.assertGreaterEqual(len(mutations), 4)
                for pc, old, new in mutations:
                    with self.subTest(variant=variant, function=suffix, pc=pc), self.assertRaises(RuntimeError):
                        consumer_contract(variant, suffix, mutate(OBJECTS[variant], consumer.name, pc, old, new))

    def test_each_consumer_descriptor_fields_and_word(self):
        for variant in OBJECTS:
            split = CHECKER["sections"](OBJECTS[variant])
            all_calls = CHECKER["D"].internal_call_targets(CHECKER["joined"](split, "uprobe", ".text"))
            for section in ("uprobe", ".text"):
                for name, lines in CHECKER["D"].function_blocks(split[section]).items():
                    outlined = name.endswith(("ordinary_return", "object_return"))
                    if not (name.startswith("p11_entry") or outlined):
                        continue
                    consumer = CHECKER["_ReturnCaller" if outlined else "_SeedCaller"](section, name, lines,
                        {pc: target for caller, _, pc, target in all_calls if caller == name and target is not None})
                    initial = {"r1": ("context", 0), "r2": ("external_key", ("uretprobe", "p11_return"), 0),
                        "r3": ("owned", 7, 0), "r4": ("scope_flags", ("uretprobe", "p11_return")),
                        "r5": ("constant", 0), "r10": ("stack", 0)} if outlined else None
                    facts = consumer.facts(initial)
                    if outlined:
                        for pc, text in consumer.insns:
                            state = facts.get(pc, {})
                            kind = state.get("r1")
                            if pc in consumer.helper and text in ("call 0x1", "call 0x2") and kind in (
                                    ("map", "DESCRIPTORS"), ("map", "STATS"), ("map", "RV_COUNTS")):
                                with self.subTest(variant=variant, function=name, map=kind[1], pc=pc):
                                    expected = "high" if kind[1] == "DESCRIPTORS" else "low"
                                    self.assertEqual(CHECKER["stack_read"](state, state.get("r2"), 4),
                                        (expected, ("uretprobe", "p11_return")))
                    lookups = [pc for pc, text in consumer.insns if pc in consumer.helper and text == "call 0x1"
                               and facts.get(pc, {}).get("r1") == ("map", "DESCRIPTORS")]
                    groups = [{3}] if outlined else [{14, 15}] if name.endswith("template_second") else [
                        {3, 6, 7, 8, 9, 10, 11} | ({12, 13} if "template" in name else {16, 17}), {5}]
                    self.assertEqual(len(lookups), len(groups))
                    for lookup, expected in zip(lookups, groups):
                        with self.subTest(variant=variant, function=name, lookup=lookup, control="healthy"):
                            try:
                                fields = CHECKER["descriptor_contract"](consumer, facts, lookup)
                            except RuntimeError as error:
                                self.fail("actual descriptor materialization rejected: "+str(error))
                            self.assertEqual(set(fields), expected)
                        loads = [(pc, text) for pc, text in consumer.insns if (m := CHECKER["LOAD"].fullmatch(text))
                            and (pointer := CHECKER["address"](facts.get(pc, {}), m[3], m[4], m[5]))
                            and pointer[:2] == ("descriptor", lookup)]
                        self.assertEqual(len(loads), len(expected))
                        for pc, old in loads:
                            with self.subTest(variant=variant, function=name, mutation=pc):
                                changed = mutate(OBJECTS[variant], name, pc, old, old.replace("u8", "u16"))
                                changed_lines = CHECKER["D"].function_blocks(changed)[name]
                                mutant = type(consumer)(section, name, changed_lines, consumer.calls)
                                with self.assertRaisesRegex(RuntimeError, "descriptor"):
                                    CHECKER["descriptor_contract"](mutant, mutant.facts(initial), lookup)

    def test_diagnostic_specialization_and_template_cleanup(self):
        for suffix in consumer_names("unsafe"):
            consumer, initial, _, outlined = consumer_case("unsafe", suffix)
            if outlined:
                continue  # ABI admission is proved at the actual root caller.
            facts = consumer.facts(initial)
            CHECKER["abi_contract"](consumer, facts, "unsafe")
            # LP64-only p11_entry's 0x23 classification is redundant after
            # specialization; its actual admission decision is the 0x33 arm.
            admitted = "0x33" if suffix == "p11_entry" else "0x23"
            pc, old = next((pc, text) for pc, text in consumer.insns
                if (m := CHECKER["BRANCH"].fullmatch(text)) and m[2] == "==" and m[3] == admitted
                and CHECKER["value"](facts.get(pc, {}), m[1]) == ("selector",))
            for new in ("goto "+old.split(" goto ")[1], re.sub(r"\br(\d+)\b", r"w\1", old)):
                changed = mutate(OBJECTS["unsafe"], consumer.name, pc, old, new)
                mutant, initial, _, _ = consumer_case("unsafe", suffix, changed)
                with self.subTest(function=suffix, control=new), self.assertRaisesRegex(RuntimeError, "ABI|selector"):
                    CHECKER["abi_contract"](mutant, mutant.facts(initial), "unsafe")
            # Several refusal counters share a merged lookup block. Locate
            # the literal key in the ABI prefix, before admission, rather
            # than inventing a constant at that merged helper state.
            selector = next(pc for pc, text in consumer.insns if (m := CHECKER["LOAD"].fullmatch(text))
                and CHECKER["address"](facts.get(pc, {}), m[3], m[4], m[5]) == ("context", 0x88))
            admissions = {pc for pc, text in consumer.insns if
                (text == "call 0x1" and facts.get(pc, {}).get("r1") == ("map", "STATS"))
                or consumer.calls.get(pc) in ("p11_owner_start_get", "p11_owner_start_begin")}
            prefix = CHECKER["D"].reachable(consumer.graph, [selector], blocked=admissions)
            refusals = [(pc, text) for pc, text in consumer.insns if pc in prefix
                        and re.fullmatch(r"[rw]\d+ = 0x8", text)]
            self.assertTrue(refusals)
            for store, old in refusals:
                changed = mutate(OBJECTS["unsafe"], consumer.name, store, old, old.rsplit(" = ", 1)[0]+" = 0x7")
                mutant, initial, _, _ = consumer_case("unsafe", suffix, changed)
                with self.subTest(function=suffix, refusal=store), self.assertRaisesRegex(RuntimeError, "ABI refusal evidence"):
                    CHECKER["abi_contract"](mutant, mutant.facts(initial), "unsafe")

    def test_register_aliases_and_unknown_writes(self):
        consumer_contract("default", "p11_entry")
        name, insns = instructions("default", "p11_entry")
        pc, old = next((pc, text) for pc, text in insns if re.fullmatch(r"r\d+ = 0xff", text))
        register = old.split(" = ")[0]
        healthy = mutate(OBJECTS["default"], name, pc, old, "w"+register[1:]+" = 0xff")
        self.assertTrue(consumer_contract("default", name, healthy))
        changed = mutate(OBJECTS["default"], name, pc, old, "w"+register[1:]+" ^= 0xff")
        with self.assertRaisesRegex(RuntimeError, "COUNT_ONLY|descriptor"):
            consumer_contract("default", name, changed)

    def test_each_required_operation_cannot_disappear(self):
        for variant in OBJECTS:
            for suffix in consumer_names(variant):
                report = consumer_contract(variant, suffix)
                consumer, _, _, _ = consumer_case(variant, suffix)
                self.assertTrue(report["operations"])
                for pc, operation in report["operations"]:
                    with self.subTest(variant=variant, function=suffix, pc=pc, operation=operation):
                        changed = mutate(OBJECTS[variant], consumer.name, pc, consumer.text[pc], "r0 = 0x0")
                        with self.assertRaises(RuntimeError):
                            consumer_contract(variant, suffix, changed)

    def test_full_start_key_in_every_consumer(self):
        for variant in OBJECTS:
            for suffix in consumer_names(variant):
                consumer_contract(variant, suffix)
                consumer, initial, _, outlined = consumer_case(variant, suffix)
                facts = consumer.facts(initial)
                first = min(pc for pc, target in consumer.calls.items() if target.startswith("p11_owner_start_"))
                key = facts[first]["r1"]
                identity = consumer.identity if outlined or suffix == "p11_return" else (consumer.section, consumer.name)
                controls = []
                for pc, text in consumer.insns:
                    if pc >= first:
                        continue
                    if outlined and (m := CHECKER["LOAD"].fullmatch(text)):
                        pointer = CHECKER["address"](facts.get(pc, {}), m[3], m[4], m[5])
                        if pointer and pointer[0] == "external_key":
                            controls.append((pc, text, text.replace("(r2 +", "(r10 +")))
                    elif not outlined and (m := CHECKER["STORE"].fullmatch(text)):
                        pointer = CHECKER["address"](facts.get(pc, {}), m[2], m[3], m[4])
                        expected = {key[1]: ("pid_tgid", identity), key[1]+8: ("low", identity), key[1]+12: ("constant", 0)}
                        if (pointer and pointer[0] == "stack" and pointer[1] in expected
                                and CHECKER["narrow"](CHECKER["value"](facts[pc], m[5]), int(m[1])) == expected[pointer[1]]):
                            controls.append((pc, text, text.rsplit(" = ", 1)[0]+" = r10"))
                    if not outlined and text == "call 0xe":
                        controls.append((pc, text, "call 0x5"))
                self.assertEqual(len(controls), 2 if outlined else 4, (variant, suffix, controls))
                for pc, old, new in controls:
                    with self.subTest(variant=variant, function=suffix, pc=pc), self.assertRaises(RuntimeError):
                        consumer_contract(variant, suffix, mutate(OBJECTS[variant], consumer.name, pc, old, new))

    def test_event_overlap_can_be_restored_before_submission(self):
        return_contract("default")
        name, insns = instructions("default", "ordinary_return")
        pc, old = next((pc, text) for pc, text in insns if re.fullmatch(r"\*\(u32 \*\)\(r7 \+ 0x6c\) = [rw]2", text))
        # This overlap precedes the real Event.slot store, which restores it.
        changed = mutate(OBJECTS["default"], name, pc, old, old.replace("+ 0x6c", "+ 0x69"))
        self.assertTrue(return_contract("default", changed)["outlined"])

    def test_owner_required_and_insert_value_arguments(self):
        # Current construction passes an immutable seed, not an inserted value.
        for variant in OBJECTS:
            for suffix in consumer_names(variant):
                consumer_contract(variant, suffix)
                consumer, _, _, _ = consumer_case(variant, suffix)
                for pc, target in consumer.calls.items():
                    if not target.startswith("p11_owner_start_"):
                        continue
                    if target.endswith("get") and variant == "default":
                        continue  # Actual compiled API does not consume r2.
                    argument, old = next((p, t) for p, t in reversed(consumer.insns)
                        if p < pc and re.match(r"r2 (=|\+=) ", t))
                    new = "r2 = 0x1" if old == "r2 = 0x0" else "r2 = 0x0"
                    with self.subTest(variant=variant, function=suffix, operation=target, pc=pc), self.assertRaises(RuntimeError):
                        consumer_contract(variant, suffix, mutate(OBJECTS[variant], consumer.name, argument, old, new))

    def test_atomic_event_slot_corruption(self):
        for variant in OBJECTS:
            return_contract(variant)
            for suffix in ("ordinary_return", "object_return"):
                name, insns = instructions(variant, suffix)
                slot = next(pc for pc, text in insns if re.fullmatch(r"\*\(u32 \*\)\(r7 \+ 0x68\) = [rw]1", text))
                pc, old = next((pc, text) for pc, text in insns if pc > slot
                               and re.fullmatch(r"\*\(u64 \*\)\(r7 \+ 0x60\) = r\d+", text))
                # r1 is overwritten by the next field load. Do not also
                # destroy r9's descriptor before the later side query.
                for new in ("*(u32 *)(r7 + 0x69) = w1", "r1 = atomic_fetch_or((u64 *)(r7 + 0x68), r1)"):
                    with self.subTest(variant=variant, function=suffix, write=new), self.assertRaisesRegex(RuntimeError, "Event.slot corrupted before submit"):
                        return_contract(variant, mutate(OBJECTS[variant], name, pc, old, new))

    def test_lifecycle_start_insert_bypass_is_rejected(self):
        # Construction is already committed. A semantic refusal must take its
        # removal attempt and fault terminal; a live normal exit cannot mask it.
        for variant in OBJECTS:
            name = "p11_entry"
            entry_contract(variant, name)
            _, insns = instructions(variant, name)
            texts = dict(insns)
            fault = call_site(variant, name, "p11_object_fault")
            remove = max(pc for caller, _, pc, target in CHECKER["D"].internal_call_targets(OBJECTS[variant])
                         if caller == name and target == "p11_owner_start_remove" and pc < fault)
            adapter = call_site(variant, name, "object_fill_entry")
            guard, old = next((pc, text) for pc, text in insns if pc > adapter and text.startswith("if "))
            exit_pc = site(variant, name, "exit")
            cases = [(fault, "r0 = 0x0"), (remove, "r0 = 0x0"),
                     (guard, f"goto {exit_pc-guard-1:+#x}")]
            for pc, new in cases:
                with self.subTest(variant=variant, pc=pc):
                    with self.assertRaisesRegex(RuntimeError, "final-sink.*(terminal|refusal|removal|pending)"):
                        entry_contract(variant, name, mutate(OBJECTS[variant], name, pc, texts[pc], new))

    def test_kernel_stack_opt_out_is_only_the_out_of_range_index(self):
        # Every uprobe program first tail-calls a program array (p11_entry:
        # the never-populated STACK_GUARD) with an index past every slot (the
        # verifier then keeps the kernel stack; the kernel always falls
        # through). Pointing it at a real slot would be a continuation outside
        # the pair mode and must be rejected.
        _, insns = instructions("default", "p11_entry")
        sentinel = [p for p, t in insns if t == "r3 = 0xffffffff ll"]
        self.assertEqual(len(sentinel), 1)
        self.assertTrue(CHECKER["contract"](OBJECTS["default"], "default")["verified"])
        changed = mutate(OBJECTS["default"], "p11_entry", sentinel[0],
                         "r3 = 0xffffffff ll", "r3 = 0x1 ll")
        with self.assertRaisesRegex(RuntimeError, "mode pair tail"):
            CHECKER["contract"](changed, "default")

    def test_counter_adds_keep_frame_facts_only_through_map_values(self):
        # A non-fetch counter add through a map value (even after a
        # verifier-bounded index offset, or where two lookups joined) cannot
        # write the local frame; through an unresolved base it still can.
        lines = CHECKER["D"].function_blocks(OBJECTS["default"])["p11_return"]
        consumer = CHECKER["Consumer"]("uretprobe", "p11_return", lines, {})
        pc = consumer.insns[0][0]
        frame = ("stack", -0x188, 8)
        self.assertEqual(CHECKER["join_fact"](("result", 1), ("result", 2)), ("result", "map"))
        self.assertIsNone(CHECKER["join_fact"](("result", 1), ("stack", -8)))
        consumer.text[pc] = "r0 += r2"
        stepped = consumer.step(pc, {"r0": ("result", 7), "r2": ("constant", 8), frame: ("low", 1)})
        self.assertEqual(stepped["r0"], ("result", "map"))
        consumer.text[pc] = "lock *(u64 *)(r0 + 0x28) += r2"
        for base, survives in ((("result", "map"), True), (("result", 7), True),
                               (None, False), (("stack", -0x1b0), False)):
            with self.subTest(base=base):
                state = {"r2": ("constant", 1), frame: ("low", 1)}
                if base is not None:
                    state["r0"] = base
                self.assertEqual(frame in consumer.step(pc, state), survives)

    def test_atomic_memory_effects_and_result_registers(self):
        # The immutable objects contain atomic_fetch_or and cmpxchg_64.
        # Exercise their LLVM 32/64-bit and exchange spellings, including
        # unknown spellings, which refuse the program with the typed
        # reason (cont19 contract change; was: lose memory facts).
        syntaxes = [
            ("r9 = atomic_fetch_or((u64 *)(r0 + 0x68), r9)", "r9"),
            ("w9 = atomic_fetch_add((u32 *)(r0 + 0x68), w9)", "r9"),
            ("r0 = cmpxchg_64(r6 + 0x68, r0, r9)", "r0"),
            ("w0 = cmpxchg_32(r6 + 0x68, w0, w9)", "r0"),
            ("r9 = xchg_64(r0 + 0x68, r9)", "r9"),
            ("w9 = xchg_32(r0 + 0x68, w9)", "r9"),
            ("lock *(u64 *)(r0 + 0x68) += r9", None),
            ("r9 = atomic_unknown(r0, r9)", "r9"),
        ]
        lines = CHECKER["D"].function_blocks(OBJECTS["default"])["p11_return"]
        consumer = CHECKER["Consumer"]("uretprobe", "p11_return", lines, {})
        identity = ("uretprobe", "p11_return")
        for text, result_register in syntaxes:
            for kind, address_offset in (("event", 0), ("stack", -0x70)):
                with self.subTest(text=text, memory=kind):
                    consumer.text[1414] = text
                    memory_key = ("event_slot",) if kind == "event" else ("stack", -8, 8)
                    state = {"r0": (kind, address_offset), "r6": (kind, address_offset),
                             "r9": ("constant", 0x400), memory_key: ("low", identity),
                             ("stack", -32, 8): ("constant", 0)}
                    if "unknown" in text:
                        with self.assertRaises(RuntimeError) as refused:
                            consumer.step(1414, state)
                        message = str(refused.exception)
                        self.assertIn("unknown_mem_write", message)
                        self.assertIn(":1414:", message)
                        self.assertIn(text, message)
                        continue
                    result = consumer.step(1414, state)
                    self.assertNotIn(memory_key, result)
                    if result_register:
                        self.assertNotIn(result_register, result)
                    self.assertEqual(result[("stack", -32, 8)], ("constant", 0))
        consumer.text[1414] = "r9 = atomic_fetch_or((u64 *)(r0 + 0x70), r9)"
        state = {"r0": ("event", 0), "r9": ("constant", 1), ("event_slot",): ("low", identity)}
        self.assertEqual(consumer.step(1414, state)[("event_slot",)], ("low", identity))
        # Return's START and external caller key are immutable parameters,
        # distinct from the callee's writable local frame and ring record.
        _, body = instructions("default", "object_return")
        outlined = CHECKER["_ReturnCaller"](".text", "object_return",
            CHECKER["D"].function_blocks(OBJECTS["default"])[next(name for name in
                CHECKER["D"].function_blocks(OBJECTS["default"]) if name.endswith("object_return"))], {})
        pc = body[0][0]
        outlined.proof = CHECKER["_ReturnProof"](0, True, 7, "object", {})
        for syntax in ("lock *(u64 *)(r3 + 0x38) += r5", "*(u32 *)(r3 + 0x38) = w5",
                       "*(u64 *)(r2 + 0x8) = r5", "*(u32 *)(r1 + 0x0) = w5"):
            with self.subTest(readonly_write=syntax):
                outlined.text[pc] = syntax
                with self.assertRaisesRegex(RuntimeError, "return.*(immutable|footprint)"):
                    outlined.step(pc, {"r1": ("context", 0), "r2": ("external_key", identity, 0),
                        "r3": ("owned", 7, 0), "r5": ("constant", 1), ("live", 7): True})
        outlined.text[pc] = "call -0x1"
        for target in ("memset", "p11_link_current_identity"):
            outlined.calls[pc] = target
            for destination in (("owned", 7, 0x38), ("external_key", identity, 0),
                                ("context", 0), ("stack", -4), ("event", 600)):
                with self.subTest(writer=target, forbidden_output=destination), self.assertRaisesRegex(RuntimeError, "return.*(immutable|footprint|output)"):
                    outlined.step(pc, {"r1": destination, "r2": ("constant", 0), "r3": ("constant", 16),
                        ("live", 7): True})
            for destination in (("stack", -64), ("event", 0x130), ("event", 0x70)):
                state = {"r1": destination, "r2": ("constant", 0), "r3": ("constant", 16),
                    ("stack", -64, 8): ("retained", 0x38, 32), ("stack", -32, 8): ("constant", 123),
                    ("event_slot",): ("low", identity), ("event_user_type",): ("retained", 0x38, 32),
                    ("live", 7): True}
                with self.subTest(writer=target, writable_output=destination):
                    result = outlined.step(pc, state)
                    self.assertEqual(result[("stack", -32, 8)], ("constant", 123))
                    self.assertEqual(result[("event_slot",)], ("low", identity))
                    if destination == ("stack", -64):
                        self.assertNotEqual(result.get(("stack", -64, 8)), ("retained", 0x38, 32))
                    if destination == ("event", 0x70):
                        self.assertNotIn(("event_user_type",), result)
        fill = next(target for _, _, _, target in CHECKER["D"].internal_call_targets(OBJECTS["default"])
                    if target is not None and target.endswith("object_fill_return"))
        outlined.calls[pc] = fill
        for destination in (("owned", 7, 0), ("external_key", identity, 0), ("context", 0),
                            ("stack", -64), ("event", 0)):
            with self.subTest(writer="object_fill_return", forbidden_output=destination), self.assertRaisesRegex(RuntimeError, "return.*(side|footprint)"):
                outlined.step(pc, {"r1": destination, ("live", 7): True})
        self.assertEqual(outlined.step(pc, {"r1": ("constant", 0), ("live", 7): True})["r0"],
                         ("constant", 0), "a missing side cannot invent emission success")

    def test_slot_count_only_gates_every_entry_descriptor_source(self):
        """Every entry/return descriptor use observes the count-only switch.

        In-place downgrade (A'): a slot whose SLOT_COUNT_ONLY cell is
        set observes descriptor 0 (COUNT_ONLY) although its link cookie
        still names the downgraded semantic descriptor. Entries read
        the live cell (with the armed short-circuit); returns and the
        template continuation resolve the entry's START-stored bit.
        The checker proves, per consumer, that the DESCRIPTORS key is
        that gated effective descriptor, never the raw cookie alone.
        """
        self.assertIn("descriptor_source_contract", CHECKER,
                      "the entry checker proves the switch-gated descriptor source")
        for variant in OBJECTS:
            entries = ["p11_entry"] if variant == "default" else [
                "p11_entry", "p11_entry_ia32", "p11_entry_template",
                "p11_entry_template_pair", "p11_entry_template_types"]
            stored = ["ordinary_return", "object_return_ordinary"] \
                if variant == "default" else [
                    "p11_entry_template_second", "ordinary_return",
                    "object_return_ordinary"]
            for name in entries:
                with self.subTest(variant=variant, consumer=name):
                    report = descriptor_source_case(variant, name)
                    self.assertEqual(report["descriptor_source"], "count_only_gated",
                                     f"{name} keys DESCRIPTORS by the switch-gated descriptor")
                    self.assertGreaterEqual(len(report["switch_lookups"]), 1,
                                            f"{name} reads SLOT_COUNT_ONLY")
                    self.assertGreaterEqual(len(report["armed_branches"]), 1,
                                            f"{name} carries the armed short-circuit")
            for name in stored:
                with self.subTest(variant=variant, consumer=name):
                    report = descriptor_source_case(variant, name, gate="stored")
                    self.assertEqual(report["descriptor_source"], "count_only_gated",
                                     f"{name} keys DESCRIPTORS by the stored-gated descriptor")
                    self.assertEqual(report["switch_lookups"], [],
                                     f"{name} resolves the stored bit, never a live read")
                    self.assertGreaterEqual(len(report["stored_branches"]), 1,
                                            f"{name} tests the stored bit")

    def test_slot_count_only_removal_rejects_the_descriptor_source(self):
        for variant in OBJECTS:
            entries = ["p11_entry"] if variant == "default" else [
                "p11_entry", "p11_entry_ia32", "p11_entry_template",
                "p11_entry_template_pair", "p11_entry_template_types"]
            stored = ["ordinary_return", "object_return_ordinary"] \
                if variant == "default" else [
                    "p11_entry_template_second", "ordinary_return",
                    "object_return_ordinary"]
            for name in entries:
                report = descriptor_source_case(variant, name)
                self.assertGreaterEqual(len(report["switch_lookups"]), 1,
                                        f"{variant} {name} reads SLOT_COUNT_ONLY")
                self.assertGreaterEqual(len(report["flag_branches"]), 1,
                                        f"{variant} {name} tests the switch flag")
                consumer, _, _, _ = consumer_case(variant, name)
                lookup = report["switch_lookups"][0]
                flag = report["flag_branches"][0]
                flag_text = consumer.text[flag]
                self.assertIn("goto", flag_text, f"{variant} {name} flag branch shape")
                flipped = flag_text.replace("==", "!=", 1) \
                    if "==" in flag_text else flag_text.replace("!=", "==", 1)
                self.assertNotEqual(flipped, flag_text)
                armed = report["armed_branches"][0]
                armed_text = consumer.text[armed]
                armed_flipped = armed_text.replace("==", "!=", 1) \
                    if "==" in armed_text else armed_text.replace("!=", "==", 1)
                self.assertNotEqual(armed_flipped, armed_text)
                masks = [pc for pc, text in consumer.text.items()
                         if text.endswith("&= 0x200")]
                self.assertEqual(len(masks), 1, f"{variant} {name} armed mask feeds the armed test")
                mask_text = consumer.text[masks[0]]
                changes = [
                    ("switch lookup removed", lookup, "call 0x1", "r0 = 0x0"),
                    ("flag test removed", flag, flag_text, "goto +0x0"),
                    ("flag polarity flipped", flag, flag_text, flipped),
                    ("armed polarity flipped", armed, armed_text, armed_flipped),
                    ("armed mask changed", masks[0], mask_text,
                     mask_text.replace("0x200", "0x100", 1)),
                ]
                for control, pc, old, new in changes:
                    with self.subTest(variant=variant, consumer=name, control=control), \
                            self.assertRaisesRegex(RuntimeError, "descriptor source"):
                        descriptor_source_case(
                            variant, name,
                            mutate(OBJECTS[variant], consumer.name, pc, old, new))
                # Group-membership evaporation mutants: clobbering
                # the shared flag load unrecords every member (the
                # flag fact is load-fed), so no group forms and the
                # count require fires. Per-member load-shape and
                # lookup-row guards are pinned by object-free models
                # instead: single-insn mutants cannot forge a
                # recorded non-load member.
                flag_reg = CHECKER["BRANCH"].fullmatch(flag_text)[1]
                flag_digits = CHECKER["reg"](flag_reg)[1:]
                flag_writes = [wpc for wpc, wtext in consumer.insns
                               if CHECKER["_writes_reg"](wtext, flag_digits)]
                member_loads = [wpc for wpc in flag_writes if flag in CHECKER["_creach"](
                    consumer, [s for s in consumer.graph.get(wpc, []) if s != wpc],
                    blocked=set(flag_writes) - {wpc})]
                self.assertTrue(member_loads, f"{variant} {name} flag member has a reaching load")
                load_pc = member_loads[0]
                load_text = consumer.text[load_pc]
                load = CHECKER["LOAD"].fullmatch(load_text)
                self.assertIsNotNone(load, f"{variant} {name} member load shape")
                tgt = load[1]
                src = next(s for s in ("2", "3") if s != tgt[1:])
                src = ("w" if tgt.startswith("w") else "r") + src
                with self.subTest(variant=variant, consumer=name,
                                  control="flag member load replaced"), \
                        self.assertRaisesRegex(RuntimeError, "needs one flag group"):
                    descriptor_source_case(
                        variant, name, mutate(
                            OBJECTS[variant], consumer.name, load_pc, load_text,
                            f"{tgt} = {src}"))
                load_base = load[3]
                new_base = "7" if load_base != "7" else "8"
                with self.subTest(variant=variant, consumer=name,
                                  control="flag member load base moved"), \
                        self.assertRaisesRegex(RuntimeError, "needs one flag group"):
                    descriptor_source_case(
                        variant, name, mutate(
                            OBJECTS[variant], consumer.name, load_pc, load_text,
                            load_text.replace(f"(r{load_base} +", f"(r{new_base} +", 1)))
                # Producer twins: the entry must store the switch-gated
                # bit (every live entry; the pin-twins live on journal).
                store = report["producer_initial_stores"][0]
                store_text = consumer.text[store]
                diamond = report["producer_diamonds"][store]["diamond"]
                diamond_text = consumer.text[diamond]
                diamond_flipped = diamond_text.replace("!=", "==", 1) \
                    if "!=" in diamond_text else diamond_text.replace("==", "!=", 1)
                self.assertNotEqual(diamond_flipped, diamond_text)
                arm_zero = next(pc for pc in sorted(consumer.graph.get(diamond, []))
                                if consumer.text[pc].endswith("= 0x0"))
                for control, pc, old, new in [
                        ("producer store removed", store, store_text, "r0 = 0x0"),
                        ("producer store wrong offset", store, store_text,
                         store_text.replace("0x100", "0x104", 1)),
                        ("producer store wrong source", store, store_text,
                         re.sub(r"= w\d+$", "= w0", store_text)),
                        ("producer arm not gated", arm_zero, consumer.text[arm_zero],
                         consumer.text[arm_zero].replace("= 0x0", "= 0x100", 1)),
                        ("producer diamond polarity flipped", diamond, diamond_text,
                         diamond_flipped)]:
                    with self.subTest(variant=variant, consumer=name, control=control), \
                            self.assertRaisesRegex(RuntimeError, "producer"):
                        descriptor_source_case(
                            variant, name,
                            mutate(OBJECTS[variant], consumer.name, pc, old, new))
            for name in stored:
                report = descriptor_source_case(variant, name, gate="stored")
                consumer, _, _, _ = consumer_case(variant, name)
                stored_pc = report["stored_branches"][0]
                stored_text = consumer.text[stored_pc]
                flipped = stored_text.replace("==", "!=", 1) \
                    if "==" in stored_text else stored_text.replace("!=", "==", 1)
                self.assertNotEqual(flipped, stored_text)
                masks = [pc for pc, text in consumer.text.items()
                         if text.endswith("&= 0x100")]
                self.assertEqual(len(masks), 1, f"{variant} {name} stored mask feeds the stored test")
                mask_text = consumer.text[masks[0]]
                changes = [
                    ("stored test removed", stored_pc, stored_text, "goto +0x0"),
                    ("stored polarity flipped", stored_pc, stored_text, flipped),
                    ("stored mask changed", masks[0], mask_text,
                     mask_text.replace("0x100", "0x200", 1)),
                ]
                for control, pc, old, new in changes:
                    with self.subTest(variant=variant, consumer=name, control=control), \
                            self.assertRaisesRegex(RuntimeError, "descriptor source"):
                        descriptor_source_case(
                            variant, name, gate="stored",
                            disassembly=mutate(OBJECTS[variant], consumer.name, pc, old, new))
                # P6: the consumer must read the produced word (+0x100).
                gating = sorted(set(report["stored_gating_loads"].values()))
                self.assertTrue(gating, f"{variant} {name} stored proof records its gating loads")
                for load_pc in gating:
                    load_text = consumer.text[load_pc]
                    self.assertIn("+ 0x100", load_text)
                    with self.subTest(variant=variant, consumer=name,
                                      control="stored read different word", load=load_pc), \
                            self.assertRaisesRegex(RuntimeError, "descriptor source"):
                        descriptor_source_case(
                            variant, name, gate="stored",
                            disassembly=mutate(OBJECTS[variant], consumer.name, load_pc, load_text,
                                               load_text.replace("0x100", "0x104", 1)))
                    dst, _, body = load_text.partition(" = ")
                    flipped_store = body + " = " + dst
                    self.assertTrue(flipped_store.startswith("*(u32 *)"))
                    with self.subTest(variant=variant, consumer=name,
                                      control="stored consumer writes the gated word",
                                      load=load_pc), \
                            self.assertRaisesRegex(RuntimeError, "must not overwrite the gated word"):
                        descriptor_source_case(
                            variant, name, gate="stored",
                            disassembly=mutate(OBJECTS[variant], consumer.name, load_pc, load_text,
                                               flipped_store))
                for rmw in report["stored_rmw_stores"]:
                    value = re.fullmatch(r"\*\(u32 \*\)\(r\d+ [+-] 0x[0-9a-f]+\) = ([rw]\d+)",
                                         consumer.text[rmw]).group(1)
                    digits = re.fullmatch(r"[rw](\d+)", value).group(1)
                    mask = max(pc for pc, text in consumer.insns if pc < rmw
                               and re.fullmatch(rf"[rw]{digits} (\|=|&=) (-?0x[0-9a-f]+)",
                                                text))
                    mask_text = consumer.text[mask]
                    op, const = re.fullmatch(r"[rw]\d+ (\|=|&=) (-?0x[0-9a-f]+)",
                                             mask_text).groups()
                    bad = (int(const, 16) | 0x100) if op == "|=" else (int(const, 16) & ~0x100)
                    self.assertNotEqual(bad & 0x100, int(const, 16) & 0x100)
                    with self.subTest(variant=variant, consumer=name,
                                      control="stored rmw clobbers the gated bit",
                                      store=rmw), \
                            self.assertRaisesRegex(RuntimeError, "preserves the gated bit"):
                        descriptor_source_case(
                            variant, name, gate="stored",
                            disassembly=mutate(OBJECTS[variant], consumer.name, mask, mask_text,
                                               re.sub(r"(-?0x[0-9a-f]+)$", f"{bad:#x}",
                                                      mask_text)))

    def test_bypass_path_cannot_dilute_a_lookup_off_the_check_set(self):
        """A set-side bypass onto a lookup must fail, never evade (B2).

        Retargeting a set-consistent edge onto a DESCRIPTORS lookup
        either lands the lookup in the set region or dilutes its map
        identity at the join. Both must fail closed: an unclassified
        helper lookup is rejected, never silently unchecked.
        """
        consumer, _, _, _ = consumer_case("unsafe", "p11_entry")
        report = descriptor_source_case("unsafe", "p11_entry")
        branches = [(dpc, consumer.text[dpc]) for dpc, entry in report["diamonds"].items()
                    if CHECKER["D"].relative_target(dpc, consumer.text[dpc]) == entry["set_edge"]]
        self.assertTrue(branches, "a taken-set diamond feeds the bypass sweep")
        self.assertTrue(report["descriptors_lookups"], "lookups feed the bypass sweep")
        # Structural mutants that keep the split but reroute it (merge
        # taken into falls, invert the condition, retarget onto the
        # lookup setup or the marker call) are swept per diamond by
        # test_structural_reroute_mutants_fail_closed: load-bearing
        # reroutes must refuse, redundant ones may pass only with
        # their check set intact. (Upstream retargets additionally
        # lean on mixed-path infeasibility when the diamond
        # evaporates; that region-model question is filed as
        # residual, out of round.)
        # Only direct retargets onto a lookup bite here.
        for diamond, old in branches:
            reg = CHECKER["BRANCH"].fullmatch(old)[1]
            for lookup in report["descriptors_lookups"]:
                off = lookup - diamond - 1
                new = f"if {reg} != 0x0 goto +{off:#x}" if off >= 0 else f"if {reg} != 0x0 goto -{-off:#x}"
                if new == old:
                    continue
                with self.subTest(diamond=diamond, lookup=lookup), \
                        self.assertRaisesRegex(RuntimeError, "resolves its map|descriptor source"):
                    descriptor_source_case(
                        "unsafe", "p11_entry",
                        mutate(OBJECTS["unsafe"], consumer.name, diamond, old, new))
        # Placement isolation, marginally and without mutants: a set
        # edge's own target is inside the set region (the require
        # fires), while every live lookup stays outside (no
        # over-fire). Pcs derive from the report, never hardcoded.
        taken_sets = [(dpc, entry["set_edge"]) for dpc, entry in report["diamonds"].items()
                      if CHECKER["D"].relative_target(dpc, consumer.text[dpc])
                      == entry["set_edge"]]
        self.assertTrue(taken_sets, "a taken-set diamond isolates placement")
        evidence = {"set_region": set(report["set_region"]),
                    "no_evidence": set(report["no_evidence"])}
        fired = 0
        for dpc, target in taken_sets:
            with self.subTest(diamond=dpc, target=target):
                if target in evidence["set_region"]:
                    with self.assertRaisesRegex(RuntimeError,
                                               "reaches only via unset evidence"):
                        CHECKER["require_unset_placed"](consumer, evidence, target,
                                                       consumer.label(target))
                    fired += 1
        self.assertGreaterEqual(fired, 1, "no set target isolates the placement require")
        for lookup in report["descriptors_lookups"]:
            with self.subTest(lookup=lookup):
                self.assertNotIn(lookup, evidence["set_region"])
                CHECKER["require_unset_placed"](consumer, evidence, lookup,
                                               consumer.label(lookup))

    def test_call_effect_coverage_pins_every_used_id(self):
        """Every helper ID and internal target in the programs is classified.

        Mechanical coverage for the call write-effect model. Helper
        IDs used by the paired programs partition exactly into
        allowlisted (proven non-stack-writing) and invalidating
        (buffer writers, out-param writers, callbacks, unknown
        IDs), with both sets and counts pinned. Internal call
        targets partition into table-driven (bounds/footprint/
        memset), unlisted (frame-arg rule) and unresolved, with
        sets and counts pinned. Over the live entry consumers,
        every call site gets a stack verdict (clean/forget/
        unknown) with per-class counts pinned, and every
        unlisted-target site with a present stack argument must
        invalidate. Any new ID, target or count drift fails
        loudly and forces classification.
        """
        self.assertTrue(OBJECTS, "coverage needs --default-object/--unsafe-object")
        allowlist = CHECKER["_STACK_CLEAN_HELPERS"]
        bounds = CHECKER["_CALLEE_BOUNDS"]
        footprint = CHECKER["_CALLEE_GATED_FOOTPRINT"]
        pinned_allowlisted = frozenset({
            "call 0x1", "call 0x2", "call 0x25", "call 0x3", "call 0x5",
            "call 0x50", "call 0x6d", "call 0x7f", "call 0x82", "call 0x83",
            "call 0x84", "call 0x85", "call 0x9c", "call 0x9d", "call 0x9e",
            "call 0xad", "call 0xae", "call 0xc", "call 0xe"})
        pinned_invalidating = frozenset({
            "call 0x70", "call 0x71", "call 0x72", "call 0xb5", "call 0xb8"})
        pinned_unlisted = frozenset({
            "_RNv_13p11scope_ebpf11emit_export",
            "_RNv_13p11scope_ebpf25classify_direct_interface",
            "p11_exe_identity",
            "p11_instance_exit_summary",
            "p11_link_current_cookie",
            "p11_owner_discovery_get",
            "p11_owner_discovery_insert",
            "p11_owner_discovery_remove"})
        for variant in ("default", "unsafe"):
            split = CHECKER["sections"](OBJECTS[variant])
            helper_ids = set()
            for section, body in split.items():
                for _, pc, text in CHECKER["D"].instruction_entries(
                        body.splitlines(keepends=True)):
                    if text.startswith("85 00 ") and "call 0x" in text:
                        helper_ids.add("call 0x" + text.split(
                            "call 0x")[1].split()[0])
            with self.subTest(variant=variant, group="helpers"):
                self.assertTrue(helper_ids, "no helper IDs found")
                self.assertEqual(helper_ids & allowlist, pinned_allowlisted)
                self.assertEqual(helper_ids - allowlist, pinned_invalidating)
                self.assertEqual(len(helper_ids), 24)
            text = CHECKER["joined"](split, ".text")
            targets = {(pc, target) for _, _, pc, target
                       in CHECKER["D"].internal_call_targets(text)}
            unresolved = sorted(pc for pc, target in targets if not target)
            normed = sorted({CHECKER["_normalize_callee"](target)
                             for _, target in targets if target})
            table = [t for t in normed
                     if t in bounds or t in footprint or t == "memset"]
            unlisted = [t for t in normed
                        if t not in bounds and t not in footprint
                        and t != "memset"]
            with self.subTest(variant=variant, group="targets"):
                self.assertEqual(unresolved, [])
                self.assertEqual(set(unlisted), pinned_unlisted)
                self.assertEqual(len(table), {"default": 24, "unsafe": 29}[variant])
        entries = {"default": ["p11_entry"],
                   "unsafe": ["p11_entry", "p11_entry_ia32",
                              "p11_entry_template", "p11_entry_template_pair",
                              "p11_entry_template_types"]}
        census = {"clean": 0, "forget": 0, "unknown": 0}
        unlisted_frame_sites = []
        total_sites = 0
        for variant, names in entries.items():
            for name in names:
                consumer, initial, _, _ = consumer_case(variant, name)
                facts = consumer.facts(initial)
                for pc, text in consumer.insns:
                    if not text.startswith("call "):
                        continue
                    total_sites += 1
                    stack, _, _ = CHECKER["_call_write_effects"](
                        consumer, facts.get(pc, {}), pc)
                    kind = stack if isinstance(stack, str) else "forget"
                    census[kind] += 1
                    target = consumer.calls.get(pc, "")
                    if pc in consumer.helper or not target:
                        continue
                    key = CHECKER["_normalize_callee"](target)
                    if key in bounds or key in footprint or target == "memset":
                        continue
                    state = facts.get(pc, {})
                    if any(state.get(f"r{n}", (None,))[0] == "stack"
                           for n in range(1, 6)):
                        unlisted_frame_sites.append((variant, name, pc))
                        self.assertEqual(
                            stack, "unknown",
                            f"{variant} {name}@{pc}: unlisted frame-arg call must invalidate")
        self.assertGreater(total_sites, 0, "no call sites censused")
        self.assertEqual(census, {"clean": 439, "forget": 123, "unknown": 54},
                         "stack-verdict census drift (pins recorded from the green run)")
        self.assertEqual(len(unlisted_frame_sites), 0,
                         "live consumers carry no unlisted frame-arg site")
        widened = []
        for variant in ("default", "unsafe"):
            split = CHECKER["sections"](OBJECTS[variant])
            text = CHECKER["joined"](split, ".text")
            callers = {}
            for caller, _, pc, target in CHECKER["D"].internal_call_targets(text):
                if not target or target == "memset":
                    continue
                key = CHECKER["_normalize_callee"](target)
                if key not in bounds and key not in footprint:
                    callers.setdefault(caller, []).append(pc)
            for caller, pcs in sorted(callers.items()):
                consumer, facts, _ = _audit_consumer(variant, caller)
                for pc in pcs:
                    state = facts.get(pc, {})
                    if any(state.get(f"r{n}", (None,))[0] == "stack"
                           for n in range(1, 6)):
                        widened.append((variant, caller, pc))
                        stack, _, _ = CHECKER["_call_write_effects"](
                            consumer, state, pc)
                        self.assertEqual(
                            stack, "unknown",
                            f"{variant} {caller}@{pc}: unlisted frame-arg call must invalidate")
        self.assertEqual(len(widened), 16,
                         "widened unlisted frame-arg site count drift")

    def test_structural_reroute_mutants_fail_closed(self):
        """Every diamond reroute is killed or proven redundant.

        Enumerates every proven switch diamond in every live
        entry consumer (diamonds, branches and arms derived from
        the checker's own graph, never hardcoded; taken-set and
        fall-set alike) and reroutes each (merge both edges into
        the fallthrough edge, invert the condition, retarget onto
        lookup setup and onto the marker call). Merge collapses
        toward the unset side for taken-set diamonds and toward
        the set side for fall-set ones (collapsing a fall-set
        diamond toward unset is the unchanged branch); both
        directions evaporate the evidence separation. A diamond
        whose taken- or fall-exclusive region reaches a
        non-redundant arm-sensitive checked site (lookup or
        initial store; marker calls are provably redundant with
        downstream lookups, read-modify-write checks verify mask
        chains, not arms) is load-bearing: every reroute must
        refuse, for a reason in the pinned proof-failure
        vocabulary. Otherwise the diamond is redundant: a reroute
        may pass only with its check set intact (no lookup or
        marker call lost), else it must refuse. Upstream retargets
        that lean on mixed-path infeasibility stay filed as
        residual (region model), out of round. The swept set must
        equal the checker's diamond set exactly: any unswept
        diamond fails the test.
        """
        entries = {"default": ["p11_entry"],
                   "unsafe": ["p11_entry", "p11_entry_ia32",
                              "p11_entry_template", "p11_entry_template_pair",
                              "p11_entry_template_types"]}
        refuse_reasons = ("reaches only via unset evidence",
                          "needs one flag group",
                          "stores the 0/0x100 join",
                          "join is switch-gated",
                          "resolves its address",
                          "resolves its map")
        for variant, names in entries.items():
            for name in names:
                consumer, _, _, _ = consumer_case(variant, name)
                live = set(CHECKER["_creach"](
                    consumer, [consumer.insns[0][0]]))
                report = descriptor_source_case(variant, name)
                diamonds = report["diamonds"]
                self.assertTrue(
                    diamonds, f"{variant} {name} pins no diamond")
                kind = {}
                for pc in report["descriptors_lookups"]:
                    kind[pc] = "lookup"
                for pc in report.get("object_marker_calls") or []:
                    kind[pc] = "marker"
                for pc in report["producer_initial_stores"]:
                    kind[pc] = "initial"
                for pc in report["producer_rmw_stores"]:
                    kind[pc] = "rmw"
                checked = set(kind)
                below = sorted(p for p in live
                               if p < report["descriptors_lookups"][0])
                self.assertTrue(below, f"{variant} {name} lookup has no setup")
                markers = report.get("object_marker_calls") or []
                invert_op = {"==": "!=", "!=": "==", "<": ">=",
                                 "<=": ">", ">": "<=", ">=": "<",
                                 "s>": "s<=", "s>=": "s<"}
                covered = set()
                for dpc, entry in sorted(diamonds.items()):
                    old = consumer.text[dpc]
                    set_edge, unset_edge = (entry["set_edge"],
                                            entry["unset_edge"])
                    succs = consumer.graph.get(dpc, [])
                    self.assertIn(set_edge, succs,
                                  f"{dpc}: set edge off the CFG")
                    self.assertIn(unset_edge, succs,
                                  f"{dpc}: unset edge off the CFG")
                    self.assertNotEqual(set_edge, unset_edge,
                                        f"{dpc}: degenerate diamond")
                    match = CHECKER["BRANCH"].fullmatch(old)
                    reg, op, operand = match[1], match[2], match[3]
                    self.assertIn(op, invert_op, f"uninvertible {old}")
                    taken = CHECKER["D"].relative_target(dpc, old)
                    falls = [s for s in succs if s != taken]
                    reach_taken = set(CHECKER["_creach"](consumer, [taken]))
                    reach_fall = set()
                    for fall in falls:
                        reach_fall |= set(CHECKER["_creach"](consumer, [fall]))
                    exclusive = ((reach_taken | reach_fall)
                                 - (reach_taken & reach_fall) - {dpc}) & checked
                    load_bearing = any(kind[p] in ("lookup", "initial")
                                       for p in exclusive)

                    def goto(target, _dpc=dpc, _reg=reg, _op=op, _rnd=operand):
                        off = target - _dpc - 1
                        return (f"if {_reg} {_op} {_rnd} goto +{off:#x}" if off >= 0
                                else f"if {_reg} {_op} {_rnd} goto -{-off:#x}")

                    cases = []
                    if len(succs) == 2:
                        cases.append(("merge", goto(falls[0])))
                        cases.append(("invert", old.replace(
                            f"{reg} {op} {operand}",
                            f"{reg} {invert_op[op]} {operand}", 1)))
                    cases.append(("setup", goto(below[-1])))
                    if markers:
                        cases.append(("marker", goto(markers[0])))
                    self.assertTrue(cases, f"{dpc}: no reroute case")
                    for tag, new in cases:
                        with self.subTest(variant=variant, consumer=name,
                                          diamond=dpc, reroute=tag,
                                          load_bearing=load_bearing):
                            if new == old:
                                self.skipTest("degenerate reroute")
                            target = CHECKER["D"].relative_target(dpc, new)
                            if target == dpc:
                                self.skipTest("self-loop reroute")
                            covered.add(dpc)
                            mutant = mutate(OBJECTS[variant], consumer.name,
                                            dpc, old, new)
                            if load_bearing:
                                with self.assertRaises(RuntimeError) as caught:
                                    descriptor_source_case(variant, name, mutant)
                                self.assertTrue(
                                    any(why in str(caught.exception)
                                        for why in refuse_reasons),
                                    f"unrelated refusal: {caught.exception}")
                                continue
                            try:
                                rep = descriptor_source_case(variant, name, mutant)
                            except RuntimeError:
                                continue
                            self.assertTrue(
                                set(report["descriptors_lookups"])
                                <= set(rep["descriptors_lookups"]),
                                "redundant reroute lost a checked lookup")
                            self.assertTrue(
                                set(markers) <= set(rep.get("object_marker_calls") or []),
                                "redundant reroute lost a marker call")
                self.assertEqual(covered, set(diamonds),
                                 f"{variant} {name}: swept != CFG diamonds")

    def test_marker_calls_reach_lookups_redundancy(self):
        """Every marker call reaches a lookup (6017 covered by 5990).

        The live object_marker_for placement require shares its
        firing condition with the DESCRIPTORS placement require on
        current codegen: any set injection at or above a marker call
        also reaches a downstream lookup. If codegen ever strands a
        marker call past all lookups this fails and forces a
        dedicated marker-placement mutant.
        """
        for variant in OBJECTS:
            entries = ["p11_entry"] if variant == "default" else [
                "p11_entry", "p11_entry_ia32", "p11_entry_template",
                "p11_entry_template_pair", "p11_entry_template_types"]
            for name in entries:
                with self.subTest(variant=variant, consumer=name):
                    report = descriptor_source_case(variant, name)
                    consumer, _, _, _ = consumer_case(variant, name)
                    lookups = set(report["descriptors_lookups"])
                    for mc in report.get("object_marker_calls") or []:
                        downstream = CHECKER["_creach"](consumer, [mc])
                        self.assertTrue(lookups & set(downstream),
                                        f"marker {mc} reaches no lookup")

    def test_selector_clobber_kills_every_live_diamond(self):
        """Unknown on any load-bearing diamond input fails the proof.

        Clobbering any reaching definition of a load-bearing
        diamond's selector (a const source, a spill reload, or the
        mask itself forced to a constant) must fail closed: the value
        is no longer evidence-correlated. Load-bearing means removing
        the diamond's edges moves a checked lookup into the set
        region (or the diamond gates a producer store); redundant
        downstream diamonds are skipped. Mask pcs and reaching writes
        are derived from the checker's own graph, never hardcoded. A
        mask forced to its unset-side value may pass (forcing the
        safe side preserves the property); every other direction
        kills.
        """
        for variant in OBJECTS:
            names = ["p11_entry"] if variant == "default" else [
                "p11_entry", "p11_entry_ia32", "p11_entry_template",
                "p11_entry_template_pair", "p11_entry_template_types"]
            for name in names:
                consumer, initial, _, _ = consumer_case(variant, name)
                report = descriptor_source_case(variant, name)
                facts0 = consumer.facts(initial)
                identity = getattr(consumer, "identity", (consumer.section, consumer.name))
                switches = [pc for pc, text in consumer.insns
                            if pc in consumer.helper and text == "call 0x1"
                            and facts0.get(pc, {}).get("r1") == ("map", "SLOT_COUNT_ONLY")]
                prog = CHECKER["_SwitchConsumer"](
                    consumer.section, consumer.name, consumer.lines, consumer.calls,
                    set(switches), identity)
                facts = prog.facts(initial)
                evidence = CHECKER["switch_evidence"](prog, consumer, facts)
                group = CHECKER["flag_consistency_group"](prog, consumer)
                base_set = set(group["set_edges"])
                base_unset = set(group["unset_edges"])
                for npc, fail in prog.null_branches.items():
                    base_unset.add((npc, fail))
                for apc, (_armed, clear) in prog.armed_branches.items():
                    base_unset.add((apc, clear))
                entry = consumer.insns[0][0]
                lookups = list(report["descriptors_lookups"])
                for pc in report["object_marker_lookups"]:
                    key = CHECKER["stack_read"](facts0.get(pc, {}),
                                               facts0.get(pc, {}).get("r2"), 4)
                    if key == ("high", identity):
                        lookups.append(pc)
                for pc, target in consumer.calls.items():
                    if target.endswith("object_marker_for"):
                        lookups.append(pc)
                producer_needed = {entry["diamond"]
                                   for entry in report["producer_diamonds"].values()}
                bearing = 0
                for dpc, proven in sorted(report["diamonds"].items()):
                    if dpc in producer_needed:
                        load_bearing = True
                    else:
                        set_edges = set(evidence["set_edges"]) - (
                            {(dpc, proven["set_edge"])} - base_set)
                        unset_edges = set(evidence["unset_edges"]) - (
                            {(dpc, proven["unset_edge"])} - base_unset)
                        region, no_evidence = CHECKER["evidence_regions"](
                            consumer.graph, entry, set_edges, unset_edges)
                        load_bearing = any(pc in region or pc in no_evidence for pc in lookups)
                    if not load_bearing:
                        continue
                    bearing += 1
                    branch = CHECKER["BRANCH"].fullmatch(consumer.text[dpc])
                    digits = CHECKER["reg"](branch[1])[1:]
                    writes = [wpc for wpc, wtext in consumer.insns
                              if CHECKER["_writes_reg"](wtext, digits)]
                    masks = [wpc for wpc in writes
                             if consumer.text[wpc].endswith("& 0x1")
                             and wpc < dpc and dpc in CHECKER["_creach"](
                                 consumer,
                                 [s for s in consumer.graph.get(wpc, []) if s != wpc],
                                 blocked=set(writes) - {wpc})]
                    use = masks[0] if masks else dpc
                    blocked = set(writes) - ({use} if masks else set())
                    reaching = [wpc for wpc in writes if wpc != use and use in CHECKER["_creach"](
                        consumer, [s for s in consumer.graph.get(wpc, []) if s != wpc],
                        blocked=blocked - {wpc})]
                    for wpc in reaching:
                        old = consumer.text[wpc]
                        reg = "r" + digits
                        src = next(s for s in ("r1", "r2", "r3", "r4", "r5")
                                   if s != reg and f"{reg} = {s}" != old)
                        new = f"{reg} = {src}"
                        with self.subTest(variant=variant, consumer=name, diamond=dpc,
                                          clobber=wpc), \
                                self.assertRaisesRegex(RuntimeError, "descriptor source"):
                            descriptor_source_case(
                                variant, name,
                                mutate(OBJECTS[variant], consumer.name, wpc, old, new))
                    for mask in masks:
                        old = consumer.text[mask]
                        reg = old.split()[0]
                        kills = 0
                        for const in ("0x0", "0x1"):
                            with self.subTest(variant=variant, consumer=name, diamond=dpc,
                                              mask=mask, force=const):
                                try:
                                    descriptor_source_case(
                                        variant, name, mutate(
                                            OBJECTS[variant], consumer.name, mask, old,
                                            f"{reg} = {const}"))
                                except RuntimeError:
                                    kills += 1
                        self.assertGreaterEqual(
                            kills, 1,
                            f"{variant} {name}:{mask} feeds diamond {dpc} but neither "
                            "forced constant kills the proof")
                self.assertGreaterEqual(
                    bearing, 1, f"{variant} {name} pins no load-bearing diamond")

    def test_diluted_store_base_cannot_evict_a_producer_store(self):
        """A +0x100 store with a diluted base fails closed (B2).

        Clobbering the reaching definition of a producer (live) or
        read-modify-write (stored) store's base register must not
        silently drop the store from its checks: an unresolved +0x100
        address is rejected, never skipped. Base pcs are derived from
        the checker's own graph.
        """
        for variant in OBJECTS:
            names = ["p11_entry"] if variant == "default" else [
                "p11_entry", "p11_entry_ia32", "p11_entry_template",
                "p11_entry_template_pair", "p11_entry_template_types"]
            for name in names:
                consumer, _, _, _ = consumer_case(variant, name)
                report = descriptor_source_case(variant, name)
                for store in report["producer_initial_stores"][:1]:
                    base = CHECKER["STORE"].fullmatch(consumer.text[store])[2]
                    writes = [wpc for wpc, wtext in consumer.insns
                              if CHECKER["_writes_reg"](wtext, base)]
                    reaching = [wpc for wpc in writes if store in CHECKER["_creach"](
                        consumer, [s for s in consumer.graph.get(wpc, []) if s != wpc],
                        blocked=set(writes) - {wpc})]
                    self.assertTrue(reaching, f"{variant} {name}:{store} base has a reaching def")
                    for wpc in reaching:
                        old = consumer.text[wpc]
                        src = next(s for s in ("r1", "r2", "r3", "r4", "r5")
                                   if s != "r" + base and f"r{base} = {s}" != old)
                        # B2 end-to-end: the diluted mutant never proves.
                        # The clobber perturbs facts globally, so the
                        # rejection may land at placement (diamond
                        # killed) or at the producer classifier; the
                        # unknown-load pin below isolates the
                        # classifier mechanism exactly.
                        with self.subTest(variant=variant, consumer=name, store=store,
                                          clobber=wpc), \
                                self.assertRaisesRegex(
                                    RuntimeError,
                                    "resolves its address|reaches only via unset evidence"
                                    "|reaches without switch evidence"):
                            descriptor_source_case(
                                variant, name,
                                mutate(OBJECTS[variant], consumer.name, wpc, old,
                                       f"r{base} = {src}"))
                    # Mechanism pin: a base redefined by an unknown load
                    # is unresolvable, never skipped.
                    wpc = reaching[0]
                    old = consumer.text[wpc]
                    other = "6" if base != "6" else "7"
                    mutant = mutate(OBJECTS[variant], consumer.name, wpc, old,
                                    f"r{base} = *(u64 *)(r{other} + 0x0)")
                    with self.subTest(variant=variant, consumer=name, store=store,
                                      control="unknown-load base"):
                        mconsumer, minitial, _, _ = consumer_case(variant, name, mutant)
                        neutral = CHECKER["Consumer"](
                            mconsumer.section, mconsumer.name, mconsumer.lines,
                            mconsumer.calls)
                        mfacts = neutral.facts(minitial)
                        begins = [pc for pc, target in mconsumer.calls.items()
                                  if target.endswith("p11_owner_start_begin")]
                        self.assertEqual(len(begins), 1)
                        self.assertEqual(
                            CHECKER["_gated_store_class"](
                                neutral, mfacts, store, neutral.text[store],
                                begins[0]),
                            ("reject-unresolved",))
                with self.subTest(variant=variant, consumer=name, control="all stores removed"):
                    mutant = OBJECTS[variant]
                    for pc, text in consumer.insns:
                        match = CHECKER["STORE"].fullmatch(text)
                        if match and match[1] == "32" and match[3] == "+" and match[4] == "100":
                            mutant = mutate(mutant, consumer.name, pc, text, "r0 = 0x0")
                    with self.assertRaisesRegex(RuntimeError, "requires a START \\+0x100 store"):
                        descriptor_source_case(variant, name, mutant)
                for store in report["producer_initial_stores"][:1]:
                    store_text = consumer.text[store]
                    wide = re.sub(r"= w(\d+)$", r"= r\1",
                                     store_text.replace("*(u32 *)", "*(u64 *)", 1))
                    self.assertNotEqual(wide, store_text)
                    with self.subTest(variant=variant, consumer=name, store=store,
                                      control="store widened to u64"), \
                            self.assertRaisesRegex(
                                RuntimeError, "gated-word overwrite is an exact u32 store"):
                        descriptor_source_case(
                            variant, name,
                            mutate(OBJECTS[variant], consumer.name, store, store_text, wide))
        for variant in OBJECTS:
            names = ["ordinary_return", "object_return_ordinary"] \
                if variant == "default" else [
                    "p11_entry_template_second", "ordinary_return",
                    "object_return_ordinary"]
            for name in names:
                consumer, _, _, _ = consumer_case(variant, name)
                report = descriptor_source_case(variant, name, gate="stored")
                for store in report["stored_rmw_stores"][:1]:
                    base = CHECKER["STORE"].fullmatch(consumer.text[store])[2]
                    writes = [wpc for wpc, wtext in consumer.insns
                              if CHECKER["_writes_reg"](wtext, base)]
                    reaching = [wpc for wpc in writes if store in CHECKER["_creach"](
                        consumer, [s for s in consumer.graph.get(wpc, []) if s != wpc],
                        blocked=set(writes) - {wpc})]
                    self.assertTrue(reaching, f"{variant} {name}:{store} base has a reaching def")
                    for wpc in reaching:
                        old = consumer.text[wpc]
                        src = next(s for s in ("r1", "r2", "r3", "r4", "r5")
                                   if s != "r" + base and f"r{base} = {s}" != old)
                        with self.subTest(variant=variant, consumer=name, store=store,
                                          clobber=wpc), \
                                self.assertRaisesRegex(
                                    RuntimeError,
                                    "stored \\+0x100 store resolves its address"
                                    "|joins the count-only arm"):
                            descriptor_source_case(
                                variant, name, gate="stored",
                                disassembly=mutate(OBJECTS[variant], consumer.name, wpc, old,
                                                   f"r{base} = {src}"))
                    wpc = reaching[0]
                    old = consumer.text[wpc]
                    other = "6" if base != "6" else "7"
                    mutant = mutate(OBJECTS[variant], consumer.name, wpc, old,
                                    f"r{base} = *(u64 *)(r{other} + 0x0)")
                    with self.subTest(variant=variant, consumer=name, store=store,
                                      control="unknown-load base"):
                        mconsumer, minitial, _, _ = consumer_case(variant, name, mutant)
                        neutral = CHECKER["Consumer"](
                            mconsumer.section, mconsumer.name, mconsumer.lines,
                            mconsumer.calls)
                        mfacts = neutral.facts(minitial)
                        self.assertEqual(
                            CHECKER["_gated_store_class"](
                                neutral, mfacts, store, neutral.text[store], None),
                            ("reject-unresolved",))

    def test_slot_count_only_set_arm_reads_no_arguments(self):
        """Every consumer's switch-set arm reads no call arguments.

        In-place downgrade (A'): code reachable only via the set edge
        of a switch-flag branch must hold no argument-reader internal
        call (capture_scalar/arg_u64/read_word/template/object-marker)
        and no user-memory helper read. The contract proves it per
        consumer; this test pins the empty inventory.
        """
        stored_names = {"ordinary_return", "object_return_ordinary",
                        "p11_entry_template_second"}
        for variant in OBJECTS:
            names = ["p11_entry", "ordinary_return", "object_return_ordinary"] \
                if variant == "default" else [
                    "p11_entry", "p11_entry_ia32", "p11_entry_template",
                    "p11_entry_template_pair", "p11_entry_template_second",
                    "p11_entry_template_types", "ordinary_return",
                    "object_return_ordinary"]
            for name in names:
                with self.subTest(variant=variant, consumer=name):
                    gate = "stored" if name in stored_names else "live"
                    report = descriptor_source_case(variant, name, gate=gate)
                    self.assertIn("set_arm_argument_reads", report,
                                  f"{name} reports its set-arm read inventory")
                    self.assertEqual(report["set_arm_argument_reads"], [],
                                     f"{name} set arm reads no arguments")

    def test_object_marker_calls_join_the_unset_side(self):
        """OBJECT_DESCRIPTORS joins the gated-source inventory.

        In-place downgrade (A'): the object marker is consulted only on
        the switch-unset side — every object_marker_for internal call
        must carry ("switch", "unset"), and every in-consumer
        OBJECT_DESCRIPTORS lookup is inventoried (object-block
        internals keyed by object state, never by the live cookie).
        Entry roots must actually consult the marker (non-vacuous)
        except the template continuation, which re-reads only
        semantics; returns never do.
        """
        for variant in OBJECTS:
            entries = ["p11_entry"] if variant == "default" else [
                "p11_entry", "p11_entry_ia32", "p11_entry_template",
                "p11_entry_template_pair", "p11_entry_template_types"]
            stored = ["ordinary_return", "object_return_ordinary"] \
                if variant == "default" else [
                    "p11_entry_template_second", "ordinary_return",
                    "object_return_ordinary"]
            for name in entries + stored:
                with self.subTest(variant=variant, consumer=name):
                    gate = "stored" if name in stored else "live"
                    report = descriptor_source_case(variant, name, gate=gate)
                    self.assertIn("object_marker_lookups", report,
                                  f"{name} reports its object-marker lookups")
                    self.assertIn("object_marker_calls", report,
                                  f"{name} reports its object-marker calls")
                    seen = len(report["object_marker_lookups"]) + len(report["object_marker_calls"])
                    if name in entries and name != "p11_entry_template_second":
                        self.assertGreaterEqual(seen, 1,
                                                f"{name} consults the object marker")
                    else:
                        self.assertEqual(seen, 0,
                                         f"{name} never consults the object marker")

    def test_stored_handoff_binds_the_owner_row(self):
        """Every return call hands the caller's key-resolved START row.

        Cross-probe flow, ownership half: each call into a stored
        consumer passes r3 = the caller's own begin/get row, resolved
        by the owner key (the same key shape the producer's begin
        uses), and the consumer proof re-runs on the handed token
        exactly. The template continuation resolves its own row.
        """
        for variant in OBJECTS:
            calls = stored_handoff_calls(variant)
            self.assertEqual(len(calls), 2, f"{variant} hands ordinary + object returns")
            keyed = set()
            for caller, call_pc, target in calls:
                with self.subTest(variant=variant, caller=caller, call=call_pc):
                    handoff, consumer, _ = handoff_case(variant, "uretprobe", caller, call_pc)
                    owner = handoff["handoff_owner"]
                    suffix = "object_return_ordinary" if target.endswith("object_return_ordinary") \
                        else "ordinary_return"
                    report = descriptor_source_case(variant, suffix, gate="stored",
                                                    owned_token=owner)
                    self.assertEqual(report["descriptor_source"], "count_only_gated")
                    mov = max(pc for pc, text in consumer.insns if pc < call_pc
                              and text.startswith("r3 = "))
                    with self.subTest(control="wrong row handed"), \
                            self.assertRaisesRegex(RuntimeError, "handoff passes the resolved row"):
                        handoff_case(variant, "uretprobe", caller, call_pc,
                                     mutate(OBJECTS[variant], caller, mov, consumer.text[mov],
                                            "r3 = r1"))
                    if (caller, owner) not in keyed:
                        keyed.add((caller, owner))
                        slot = f"*(u32 *)(r10 - {-(handoff['handoff_key_base'] + 8):#x})"
                        writes = [pc for pc, text in consumer.insns
                                  if text.startswith(slot + " = ")]
                        feeding = [key for key in writes
                                   if owner in CHECKER["D"].reachable(
                                           consumer.graph,
                                           [s for s in consumer.graph.get(key, []) if s != key],
                                           blocked=set(writes) - {key})]
                        self.assertTrue(feeding, "the get key has a feeding write")
                        for key in feeding:
                            key_old = consumer.text[key]
                            key_source = key_old.rsplit(" = ", 1)[1]
                            key_new = "w0" if key_source != "w0" else "w1"
                            with self.subTest(control="key cookie corrupted", key=key), \
                                    self.assertRaisesRegex(RuntimeError, "owner key carries"):
                                handoff_case(variant, "uretprobe", caller, call_pc,
                                             mutate(OBJECTS[variant], caller, key, key_old,
                                                    slot + " = " + key_new))
                        facts = consumer.facts()
                        credit = CHECKER["_nest_key_nest_loads"](
                            consumer, facts, owner, handoff["handoff_key_base"] + 8,
                            ("uretprobe", caller))
                        self.assertGreater(len(credit), 0,
                                           "the cascade credit loads exist")
                        for load_pc in credit:
                            load_old = consumer.text[load_pc]
                            load = CHECKER["LOAD"].fullmatch(load_old)
                            self.assertIsNotNone(load, "credit load shape")
                            wide = ("r" + load[1][1:] + " = *(u64 *)(r" + load[3] +
                                    " " + load[4] + " 0x" + load[5] + ")")
                            with self.subTest(control="credit widened", load=load_pc), \
                                    self.assertRaisesRegex(RuntimeError, "owner key carries"):
                                handoff_case(variant, "uretprobe", caller, call_pc,
                                             mutate(OBJECTS[variant], caller, load_pc, load_old,
                                                    wide))
                        # Deflecting every credit load at once must fail: the
                        # walk is path-insensitive, so one surviving arm still
                        # proves the mix (documented gap), but no arm may.
                        broken = OBJECTS[variant]
                        for load_pc in credit:
                            load_old = consumer.text[load_pc]
                            dst = CHECKER["LOAD"].fullmatch(load_old)[1]
                            alt = ("w" if dst.startswith("w") else "r") + \
                                ("9" if dst[1:] != "9" else "8")
                            broken = mutate(broken, caller, load_pc, load_old,
                                            alt + load_old[len(dst):])
                        with self.subTest(control="credit deflected"), \
                                self.assertRaisesRegex(RuntimeError, "owner key carries"):
                            handoff_case(variant, "uretprobe", caller, call_pc, broken)
                        sites = CHECKER["_nest_lookup_sites"](consumer, facts, ("uretprobe", caller))
                        self.assertGreater(len(sites), 0, "the NEST site exists")
                        for site in sites:
                            with self.subTest(control="NEST site corrupted", site=site), \
                                    self.assertRaisesRegex(RuntimeError, "owner key carries"):
                                handoff_case(variant, "uretprobe", caller, call_pc,
                                             mutate(OBJECTS[variant], caller, site, "call 0x1",
                                                    "call 0x2"))
            if variant == "unsafe":
                with self.subTest(variant=variant, consumer="p11_entry_template_second"):
                    split = CHECKER["sections"](OBJECTS[variant])
                    text = CHECKER["joined"](split, "uprobe", ".text")
                    calls = {pc: target for caller, _, pc, target in
                             CHECKER["D"].internal_call_targets(text)
                             if caller == "p11_entry_template_second" and target is not None}
                    lines = CHECKER["D"].function_blocks(split["uprobe"])["p11_entry_template_second"]
                    consumer = CHECKER["_SwitchConsumer"]("uprobe", "p11_entry_template_second",
                                                          lines, calls, set(),
                                                          ("uprobe", "p11_entry_template_second"))
                    facts = consumer.facts()
                    gets = [pc for pc, target in calls.items()
                            if target.endswith("p11_owner_start_get")]
                    self.assertEqual(len(gets), 1, "the continuation resolves one row")
                    CHECKER["owner_key_shape_contract"](facts, gets[0], ("uprobe", consumer.name),
                                                        consumer.label(gets[0]))
                    reads = []
                    for pc, text in consumer.insns:
                        load = CHECKER["LOAD"].fullmatch(text)
                        if not load:
                            continue
                        dst, width, base, sign, offset = load.groups()
                        if width == "32" and sign == "+" and offset == "100":
                            addr = CHECKER["address"](facts.get(pc, {}), base, sign, offset)
                            self.assertEqual(addr, ("owned", gets[0], 0x100),
                                             "the continuation reads its resolved row")
                            reads.append(pc)
                    self.assertTrue(reads, "the continuation reads the produced word")
                    key_base = facts.get(gets[0], {}).get("r1")[1]
                    slot = f"*(u32 *)(r10 - {-(key_base + 8):#x})"
                    writes = [pc for pc, text in consumer.insns
                              if text.startswith(slot + " = ")]
                    feeding = [key for key in writes
                               if gets[0] in CHECKER["D"].reachable(
                                       consumer.graph,
                                       [s for s in consumer.graph.get(key, []) if s != key],
                                       blocked=set(writes) - {key})]
                    self.assertTrue(feeding, "the continuation key has a feeding write")
                    for key in feeding:
                        key_old = consumer.text[key]
                        key_source = key_old.rsplit(" = ", 1)[1]
                        key_new = "w0" if key_source != "w0" else "w1"
                        mutant = mutate(OBJECTS[variant], consumer.name, key, key_old,
                                        slot + " = " + key_new)
                        with self.subTest(control="continuation key cookie corrupted",
                                          key=key), \
                                self.assertRaisesRegex(RuntimeError, "owner key carries"):
                            mutated = CHECKER["D"].function_blocks(
                                CHECKER["sections"](mutant)["uprobe"])["p11_entry_template_second"]
                            mcon = CHECKER["_SwitchConsumer"]("uprobe", "p11_entry_template_second",
                                                              mutated, calls, set(),
                                                              ("uprobe", "p11_entry_template_second"))
                            CHECKER["owner_key_shape_contract"](mcon.facts(), gets[0],
                                                                ("uprobe", mcon.name),
                                                                mcon.label(gets[0]))
                    stored = descriptor_source_case(variant, "p11_entry_template_second",
                                                      gate="stored")
                    gating = sorted(set(stored["stored_gating_loads"].values()))
                    self.assertTrue(gating, "the continuation proof records its gating loads")
                    for load_pc in gating:
                        load_text = consumer.text[load_pc]
                        load_base = re.fullmatch(r"[rw]\d+ = \*\(u32 \*\)\(r(\d+) \+ 0x100\)",
                                                 load_text).group(1)
                        with self.subTest(control="continuation reads another row",
                                          load=load_pc), \
                                self.assertRaisesRegex(RuntimeError, "descriptor source"):
                            descriptor_source_case(
                                variant, "p11_entry_template_second", gate="stored",
                                disassembly=mutate(
                                    OBJECTS[variant], consumer.name, load_pc, load_text,
                                    load_text.replace(f"(r{load_base} +",
                                                      "(r9 +" if load_base != "9" else "(r7 +",
                                                      1)))


    def test_producer_fast_path_is_gone(self):
        """No switch-gated fast path bypasses the diamond checks (B2).

        The removed fast path accepted a switch_gated(0x100, 0) value
        with no diamond, no polarity and no consistency proof. Every
        producer diamond record must name its proving diamond.
        """
        source = (Path(__file__).resolve().parents[2] / "scripts/check-entry-object.py").read_text()
        self.assertNotIn('"diamond": None', source,
                         "no fast-path record without a proving diamond")
        for variant in OBJECTS:
            names = ["p11_entry"] if variant == "default" else [
                "p11_entry", "p11_entry_ia32", "p11_entry_template",
                "p11_entry_template_pair", "p11_entry_template_types"]
            for name in names:
                report = descriptor_source_case(variant, name)
                for store, entry in report["producer_diamonds"].items():
                    with self.subTest(variant=variant, consumer=name, store=store):
                        self.assertIsNotNone(entry["diamond"])
                        self.assertTrue(entry["correlated"])

    def test_callee_write_bounds_audit(self):
        """Re-derive the callee tables from bodies on every run.

        Every _CALLEE_BOUNDS/_CALLEE_RETURN_TAINT/_CALLEE_RETURN_OWNER/
        _CALLEE_RETURN_SHAPE/_CALLEE_GATED entry is re-derived from
        the callee bodies in the paired objects: arg-seeded facts
        plus may-derive walks attribute each caller-memory write to
        (arg, lo, hi) (dynamic extent when the offset is
        unresolvable), each exit r0 to tainted/untainted, each exit
        to may-return-owner or not (frame taint, nested begin/get or
        owner-True callee, START lookup flow), each exit r0 to a
        return shape, and each body to gated-word-clean or not.
        (Bit-8 preservation derives fresh inside proofs, never
        from a table, so body mutants flip live verdicts.)
        Leaves derive first; nested callees compose through the
        derived leaf summaries (onboarded nested before the older
        nested keys: journal bodies nest onboarded). Drift, a new
        table key without an audit phase, or a body the audit cannot
        classify fails loudly. Journal-only keys derive in the
        journal suite and are skipped here.
        """
        bounds = CHECKER["_CALLEE_BOUNDS"]
        taints = CHECKER["_CALLEE_RETURN_TAINT"]
        owners = CHECKER["_CALLEE_RETURN_OWNER"]
        shapes = CHECKER["_CALLEE_RETURN_SHAPE"]
        gated = CHECKER["_CALLEE_GATED"]
        expect = (set(_AUDIT_LEAF_KEYS) | set(_AUDIT_NESTED_KEYS)
                  | set(_AUDIT_ONBOARD_LEAVES) | set(_AUDIT_ONBOARD_NESTED))
        self.assertEqual(expect, set(bounds), "every table key has an audit phase")
        self.assertEqual(set(bounds), set(taints),
                         "bounds and taints cover the same callees")
        self.assertEqual(set(bounds), set(owners),
                         "bounds and owner summaries cover the same callees")
        self.assertEqual(set(bounds), set(shapes),
                         "bounds and return shapes cover the same callees")
        self.assertEqual(set(bounds), set(gated),
                         "bounds and gated summaries cover the same callees")
        footprint = CHECKER["_CALLEE_GATED_FOOTPRINT"]
        self.assertTrue(set(footprint) <= set(bounds),
                        "footprint keys stay listed")
        for key, effects in footprint.items():
            derived = [entry for entry in bounds[key] if entry[2] is None]
            self.assertTrue(derived,
                            f"{key}: footprint applies only over a derived dynamic extent")
            for ref, lo, hi in effects:
                self.assertIsNotNone(hi, f"{key}: footprint bounds the extent")
        self.assertTrue(OBJECTS, "callee audit needs --default-object/--unsafe-object")
        derived_bounds, derived_taints, derived_owners = {}, {}, {}
        derived_shapes, derived_gated = {}, {}
        leaves = _AUDIT_LEAF_KEYS + _AUDIT_ONBOARD_LEAVES
        nested = _AUDIT_ONBOARD_NESTED + _AUDIT_NESTED_KEYS
        for key in leaves + nested:
            phased = key in nested
            seen = {}
            for variant in OBJECTS:
                for name in _audit_bodies(variant, key):
                    with self.subTest(key=key, variant=variant, body=name):
                        shape_seen = dict(derived_shapes)
                        gated_flag, _ = _audit_gated(
                            variant, name,
                            derived_bounds if phased else None,
                            derived_taints if phased else None,
                            derived_gated if phased else None,
                            shape_seen)
                        seen[variant] = (
                            _audit_body(variant, name,
                                        derived_bounds if phased else None,
                                        derived_taints if phased else None),
                            _audit_taint(variant, name,
                                         derived_taints if phased else None),
                            _audit_owner(variant, name,
                                         derived_taints if phased else None,
                                         derived_owners),
                            _audit_return_shape(variant, name, shape_seen),
                            gated_flag)
            if not seen:
                self.assertIn(key, _AUDIT_JOURNAL_ONLY,
                              f"{key}: skipped here but not journal-only")
                continue
            self.assertNotIn(key, _AUDIT_JOURNAL_ONLY,
                             f"{key}: journal-only key gained a main body")
            first = next(iter(seen.values()))
            for variant, got in sorted(seen.items()):
                self.assertEqual(got, first, f"{key}: cross-object drift in {variant}")
            for got, want, table in (
                    (first[0], bounds[key], "bounds"),
                    (first[1], taints[key], "taints"),
                    (first[2], owners[key], "owners"),
                    (first[3], shapes[key], "shapes"),
                    (first[4], gated[key], "gated")):
                if (key, table) in _AUDIT_CURATOR_PINS:
                    continue
                self.assertEqual(got, want, f"{key}: {table} drift")
            (derived_bounds[key], derived_taints[key], derived_owners[key],
             derived_shapes[key], derived_gated[key]) = first

    def test_nest_entry_body_writes_no_caller_memory(self):
        """nest_entry's body never dereferences its arguments.

        Soundness witness for the curator bounds () pin (and the
        no-arg-deref half of gated False): in both objects'
        nest_entry bodies, no memory operand addresses through a
        register that may derive from the r1-r5 entry arguments
        (kill-aware backward may-walk with call clobbers, memo,
        and budget; unresolvable shapes taint fail-closed).
        r1 carries the map and is only a helper argument; r2-r5
        are values. Memory traffic is own-frame (r10), map
        helpers and results, and the on_entry call (separately
        and dynamically pinned).
        """
        self.assertTrue(OBJECTS, "witness needs paired objects")
        for variant in OBJECTS:
            bodies = _audit_bodies(
                variant, "_RNv_13p11scope_ebpf10nest_entry")
            self.assertEqual(len(bodies), 1, f"{variant}: one nest_entry body")
            split = CHECKER["sections"](OBJECTS[variant])
            lines = CHECKER["D"].function_blocks(split[".text"])[bodies[0]]
            text = CHECKER["joined"](split, ".text")
            calls = {p: t for c, _, p, t
                     in CHECKER["D"].internal_call_targets(text)
                     if c == bodies[0] and t is not None}
            consumer = CHECKER["_SwitchConsumer"](
                ".text", bodies[0], lines, calls, set(), (".text", bodies[0]))
            writes, call_pcs = CHECKER["_nest_writes_by_reg"](consumer)
            memo, visiting, budget = {}, set(), [4000]

            def tainted(regname, pc):
                regname = CHECKER["reg"](regname)
                key = (regname, pc)
                if key in memo:
                    return memo[key]
                if budget[0] <= 0 or key in visiting:
                    return True
                budget[0] -= 1
                visiting.add(key)
                reaching = CHECKER["_nest_reaching_writes"](
                    consumer, writes, call_pcs, regname, pc)
                if not reaching:
                    memo[key] = regname in (
                        "r1", "r2", "r3", "r4", "r5")
                    visiting.discard(key)
                    return memo[key]
                out = False
                for wpc in reaching:
                    wtext = consumer.text[wpc] or ""
                    if wpc in call_pcs:
                        if wtext.startswith("call ") and wpc in calls:
                            target = CHECKER["_normalize_callee"](
                                calls[wpc])
                            taints = CHECKER["_CALLEE_RETURN_TAINT"]
                            if taints.get(target, True):
                                out = True
                        continue
                    mov = re.fullmatch(r"([rw]\d+) = ([rw]\d+)", wtext)
                    if mov:
                        out = out or tainted(mov[2], wpc)
                        continue
                    if re.fullmatch(r"[rw]\d+ = -?0x[0-9a-f]+( ll)?", wtext):
                        continue
                    arith = re.fullmatch(r"(r\d+) ([+-])= (.*)", wtext)
                    if arith:
                        out = out or tainted(regname, wpc)
                        operand = re.fullmatch(r"([rw]\d+)", arith[3].strip())
                        if operand:
                            out = out or tainted(operand[1], wpc)
                        elif not re.fullmatch(r"-?0x[0-9a-f]+", arith[3].strip()):
                            out = True
                        continue
                    load = CHECKER["LOAD"].fullmatch(wtext)
                    if load:
                        out = out or tainted("r" + load[3], wpc)
                        continue
                    out = True
                visiting.discard(key)
                memo[key] = out
                return out

            derefs = []
            for pc, text in consumer.insns:
                for base in re.findall(r"\(r(\d+) [+-]", text or ""):
                    if tainted("r" + base, pc):
                        derefs.append((pc, text))
            with self.subTest(variant=variant):
                self.assertEqual(derefs, [], f"arg dereference: {derefs[:3]}")

    def test_curator_pins_pinned_and_sound(self):
        """Curator pins hold their value and their soundness case.

        Behavior half: bounds () flipped dynamic must drift the
        call-effect coverage census (which pins ()-behavior); the
        tables restore afterwards. Soundness half lives in the
        dedicated witnesses (body writes for bounds, START
        closure plus body r1-map-only for gated); gated False has
        no live stored caller, so its value pin below is the
        drift detector and the witnesses carry the truth.
        """
        self.assertTrue(OBJECTS, "pins need paired objects")
        key = "_RNv_13p11scope_ebpf10nest_entry"
        bounds, gated = CHECKER["_CALLEE_BOUNDS"], CHECKER["_CALLEE_GATED"]
        self.assertEqual(bounds[key], (), "bounds curator drift")
        self.assertEqual(gated[key], False, "gated curator drift")
        saved = bounds[key]
        try:
            bounds[key] = (("r2", 0, None), ("r3", 0, None), ("r4", 0, None))
            with self.assertRaises(AssertionError):
                self.test_call_effect_coverage_pins_every_used_id()
        finally:
            bounds[key] = saved
        self.assertEqual(bounds[key], saved, "bounds table restored")

    def test_bit_clearing_callee_mutant_killed(self):
        """A callee body clearing the gated word re-derives gated.

        Flipping one lease-body atomic onto +0x100 must flip the
        gated derivation from the table's False to True: the proof
        refuses the clobbering callee instead of passing it green.
        """
        self.assertTrue(OBJECTS, "mutant needs --default-object/--unsafe-object")
        for variant in OBJECTS:
            bodies = _audit_bodies(variant, "p11_owner_lease")
            if not bodies:
                continue
            name = bodies[0]
            split = CHECKER["sections"](OBJECTS[variant])
            blocks = CHECKER["D"].function_blocks(split[".text"])
            texts = dict(CHECKER["D"].instructions(blocks[name]))
            pc = next(q for q, tick in sorted(texts.items())
                      if tick.startswith("r2 = atomic_fetch_or((u64 *)(r0 + 0x10), r2)"))
            old = texts[pc]
            new = old.replace("(r0 + 0x10)", "(r0 + 0x100)", 1)
            self.assertNotEqual(new, old)
            mutant = mutate(OBJECTS[variant], name, pc, old, new)
            saved, OBJECTS[variant] = OBJECTS[variant], mutant
            try:
                gated, _ = _audit_gated(variant, name, None, None, {}, {})
            finally:
                OBJECTS[variant] = saved
            with self.subTest(variant=variant):
                self.assertTrue(gated, "bit-clearing callee re-derives gated")

    def test_capture_async_bit_mutants_refuse(self):
        """Bit-changing mutants of every async triple refuse at full proof.

        The real `capture_async_target` body preserves bit 8 through
        load/or/store triples over the arg+0x100 word (three on
        current codegen; the count is pinned). Breaking any one
        triple's mask op with a clearing overwrite (`w1 = 0x10`) or
        a setting overwrite (`w1 = 0x100`) must flip the bit-8
        derivation to False and refuse both producer proofs whose
        call sites pass the owned row (`p11_entry@1712`,
        `p11_entry_ia32@4073`). Store sites derive from the body,
        never hardcoded; each mask op shape is pinned per site.
        """
        self.assertTrue(OBJECTS, "mutant needs --default-object/--unsafe-object")
        self.assertIn("unsafe", OBJECTS, "async body is unsafe-only")
        bodies = _audit_bodies("unsafe", "_RNv_13p11scope_ebpf20capture_async_target")
        self.assertTrue(bodies, "async body present")
        name = bodies[0]
        split = CHECKER["sections"](OBJECTS["unsafe"])
        texts = dict(CHECKER["D"].instructions(
            CHECKER["D"].function_blocks(split[".text"])[name]))
        stores = []
        for pc, tick in sorted(texts.items()):
            match = CHECKER["STORE"].fullmatch(tick or "")
            if match is not None and match[1] == "32" \
                    and match[3] == "+" and match[4] == "100":
                stores.append((pc, match[2], match[5]))
        self.assertEqual(len(stores), 3, "async +0x100 store count pinned")
        sites = []
        for spc, base, value in stores:
            digits = re.fullmatch(r"[rw](\d+)", value)[1]
            load_pc = None
            for q in sorted(p for p in texts if p < spc):
                load = CHECKER["LOAD"].fullmatch(texts[q] or "")
                if load is None or load[1] != value:
                    continue
                if load[2] != "32" or load[3] != base:
                    continue
                if load[5] != "100" or load[4] != "+":
                    continue
                load_pc = q
            self.assertIsNotNone(load_pc, f"{spc}: triple load present")
            ops = [q for q in texts
                   if load_pc < q < spc
                   and CHECKER["_writes_reg"](texts[q], digits)]
            self.assertEqual(len(ops), 1, f"{spc}: single triple op")
            self.assertEqual(texts[ops[0]], f"r{digits} |= 0x10",
                             f"{spc}: pinned triple op shape")
            sites.append((spc, ops[0], digits))
        real_lines = CHECKER["D"].function_blocks(split[".text"])[name]
        keeps, _ = CHECKER["_bit8_preserve_body"](".text", name, real_lines)
        self.assertTrue(keeps, "real body preserves bit 8")
        for spc, opc, digits in sites:
            for tag, new in (("clear", f"w{digits} = 0x10"),
                             ("set", f"w{digits} = 0x100")):
                mutant = mutate(OBJECTS["unsafe"], name, opc, texts[opc], new)
                mutant_lines = CHECKER["D"].function_blocks(
                    CHECKER["sections"](mutant)[".text"])[name]
                keeps, _ = CHECKER["_bit8_preserve_body"](
                    ".text", name, mutant_lines)
                self.assertFalse(keeps, f"{spc}/{tag}: derivation preserves")
                saved, OBJECTS["unsafe"] = OBJECTS["unsafe"], mutant
                try:
                    for entry in ("p11_entry", "p11_entry_ia32"):
                        with self.subTest(store=spc, direction=tag,
                                          entry=entry), \
                                self.assertRaisesRegex(
                                    RuntimeError, "clobbers the gated word"):
                            descriptor_source_case("unsafe", entry)
                finally:
                    OBJECTS["unsafe"] = saved


def _start_updates_in_closure(blocks, calls, root):
    """Transitive non-create-only START updates under root.

    Facts-rich per body (arg-seeded audit consumers): a START
    update with NOEXIST create-only flags touches no existing
    row and is not an offender; anything else (overwrite flags,
    absent flags, unresolved map) is.
    """
    seen, offenders, pending = set(), [], [root]
    while pending:
        name = pending.pop()
        if name in seen or name not in blocks:
            continue
        seen.add(name)
        consumer = CHECKER["Consumer"](
            ".text", name, blocks[name], calls.get(name, {}))
        initial = {"r10": ("stack", 0)}
        for index, reg in enumerate(["r1", "r2", "r3", "r4", "r5"]):
            initial[reg] = ("context", _AUDIT_STRIDE * (index + 1))
        facts = consumer.facts(initial)
        for _, pc, _ in CHECKER["D"].map_call_sites(
                blocks[name], "START", helper=0x2):
            if facts.get(pc, {}).get("r4") != ("constant", 1):
                offenders.append((name, pc))
        for target in calls.get(name, {}).values():
            if target != "memset":
                pending.append(target)
    return sorted(offenders)


class CentralEffectSoundnessTests(unittest.TestCase):
    """Central-model soundness assumptions, measured on live objects."""

    ENTRIES = {"default": ["p11_entry"],
               "unsafe": ["p11_entry", "p11_entry_ia32",
                          "p11_entry_template", "p11_entry_template_pair",
                          "p11_entry_template_types"]}

    def test_escape_inventory_is_non_vacuous_with_control(self):
        """Pointer-escape inventory scans real sites, with control.

        Every map-update value and ringbuf-output payload on
        live entry call paths (transitively through internal
        callees) is inventoried: value words proven clean,
        words holding live pointers, and payloads that cannot
        be proven pointer-free (unresolved map values, absent
        words with reaching stores) are typed refusals, never
        silent skips. Dead words (absent with no reaching
        store) are counted, not skipped silently. The site
        inventory is pinned nonzero, and a positive control (a
        frame pointer stored into a real value buffer) must be
        flagged.
        """
        self.assertTrue(OBJECTS, "escape scan needs paired objects")
        pinned_sites = {
            "default": [
                ("_RNvCsiYOWzrNkRfL_13p11scope_ebpf10nest_entry", 1675, "call 0x2"),
                ("p11_instance_entry", 14641, "call 0x2"),
                ("p11_instance_entry", 14701, "call 0x2"),
                ("p11_instance_entry", 15161, "call 0x2"),
                ("p11_owner_start_aggregate", 10508, "call 0x2"),
                ("p11_owner_start_begin", 9196, "call 0x2"),
                ("p11_owner_start_begin", 9942, "call 0x2"),
            ],
            "unsafe": [
                ("_RNvCshnHsig4BEra_13p11scope_ebpf10nest_entry", 1922, "call 0x2"),
                ("p11_instance_entry", 14789, "call 0x2"),
                ("p11_instance_entry", 14849, "call 0x2"),
                ("p11_instance_entry", 15309, "call 0x2"),
                ("p11_owner_start_aggregate", 11212, "call 0x2"),
                ("p11_owner_start_begin", 9900, "call 0x2"),
                ("p11_owner_start_begin", 10646, "call 0x2"),
            ],
        }
        for variant in ("default", "unsafe"):
            names = self.ENTRIES[variant]
            sites, clean, pointers, unresolved, dead = CHECKER[
                "escape_inventory"](OBJECTS[variant], names)
            with self.subTest(variant=variant):
                self.assertTrue(sites, "escape inventory scanned 0 sites")
                self.assertEqual(
                    sorted(sites), sorted(pinned_sites[variant]),
                    "escape site inventory drift")
                self.assertEqual(pointers, [], f"pointer escape: {pointers}")
                # Unresolved payloads are refused clean status and
                # pinned by count (drift fails loudly); they are
                # never silently skipped nor assumed clean.
                self.assertEqual(len(unresolved), 194,
                                 f"unresolved drift: {unresolved[:4]}")
                self.assertEqual(len(clean), 7, "clean-word drift")
                self.assertEqual(len(dead), 58, "dead-word drift")
        with self.subTest(control="seeded escape flagged"):
            mutated = mutate(
                OBJECTS["default"], "p11_instance_entry", 14591,
                "*(u64 *)(r10 - 0x40) = r1", "*(u64 *)(r10 - 0x40) = r10")
            sites, _, pointers, _, _ = CHECKER["escape_inventory"](
                mutated, ["p11_entry"])
            self.assertTrue(
                [(caller, pc) for caller, pc, _, _ in pointers
                 if caller == "p11_instance_entry" and pc == 14641],
                f"seeded escape not flagged: sites={sites} pointers={pointers}")

    def test_listed_callees_write_no_start_transitively(self):
        """Listed callees perform no transitive START overwrite.

        The central model resolves listed effects (including ())
        without consulting internal map writes; that is sound
        only if neither they nor anything they call overwrites
        an existing START row (NOEXIST create-only updates touch
        no existing row; map deletion is lifecycle, retired
        proof-side, and out of scope here).
        """
        self.assertTrue(OBJECTS, "START closure needs paired objects")
        pure = sorted(CHECKER["_CALLEE_BOUNDS"])
        self.assertTrue(pure, "no callees listed")
        for variant in OBJECTS:
            split = CHECKER["sections"](OBJECTS[variant])
            blocks = CHECKER["D"].function_blocks(split[".text"])
            calls = {}
            text = CHECKER["joined"](split, ".text")
            for caller, _, pc, target in CHECKER["D"].internal_call_targets(
                    text):
                if target is not None:
                    calls.setdefault(caller, {})[pc] = target
            for key in pure:
                for name in _audit_bodies(variant, key):
                    with self.subTest(variant=variant, callee=key):
                        self.assertEqual(
                            _start_updates_in_closure(blocks, calls, name),
                            [], f"{key} updates START transitively")

    def test_clean_map_allowlist_covers_relocs(self):
        """Every map relocation is classified clean or refused.

        The clean-map allowlist names every map proven to hold
        no owned rows; START, unresolved ".maps", and any
        unlisted name fail closed. A new map fails loudly
        until classified with its reason.
        """
        self.assertTrue(OBJECTS, "map inventory needs paired objects")
        got = set()
        for variant in OBJECTS:
            split = CHECKER["sections"](OBJECTS[variant])
            for section, text in split.items():
                for _, kind, target in CHECKER["D"].relocation_targets(
                        text.splitlines(keepends=True)):
                    if kind == "64" and target not in (".maps", ".text"):
                        got.add(target)
        allowlist = set(CHECKER["_CLEAN_NON_ROW_MAPS"])
        journal_only = {"EVIDENCE_START", "INSTANCE_START",
                        "JOURNAL_CLASSES", "JOURNAL_CTL",
                        "JOURNAL_MARKER_CTL", "JOURNAL_START"}
        self.assertTrue(got, "no map relocations found")
        self.assertEqual(got - allowlist - {"START"}, set(),
                         f"unclassified maps: {got - allowlist - {'START'}}")
        self.assertNotIn("START", allowlist, "START allowlisted")
        self.assertEqual(
            allowlist - got, journal_only,
            f"allowlist drift: {allowlist - got - journal_only} "
            f"missing: {journal_only - (allowlist - got)}")

    def test_direct_start_lookup_inventory_pins(self):
        """Direct START lookups stay inside callee bodies, pinned.

        (result,)-typed effect bases resolve owned-unknown in the
        central model: direct START lookups exist (32 sites, all
        inside .text callee bodies), so an unresolved map value
        may be a START row. Entry/return bodies perform none, so
        their (result,) facts are non-START; refining that stays
        a follow-up (fail closed until then). Any new site or
        drift fails loudly and forces classification.
        """
        self.assertTrue(OBJECTS, "lookup inventory needs paired objects")
        pinned = frozenset({
            ("default", "owner_cleanup_start_callback", 12471),
            ("default", "owner_cleanup_start_callback", 12480),
            ("default", "owner_cleanup_start_callback", 12492),
            ("default", "p11_object_side_get", 11388),
            ("default", "p11_owner_start_aggregate", 10318),
            ("default", "p11_owner_start_aggregate", 10521),
            ("default", "p11_owner_start_aggregate", 10526),
            ("default", "p11_owner_start_aggregate", 10549),
            ("default", "p11_owner_start_begin", 9022),
            ("default", "p11_owner_start_begin", 9209),
            ("default", "p11_owner_start_begin", 9214),
            ("default", "p11_owner_start_begin", 9237),
            ("default", "p11_owner_start_get", 8224),
            ("default", "p11_owner_start_get", 8318),
            ("default", "p11_owner_start_remove", 8368),
            ("default", "p11_owner_start_remove", 8470),
            ("unsafe", "owner_cleanup_start_callback", 13175),
            ("unsafe", "owner_cleanup_start_callback", 13184),
            ("unsafe", "owner_cleanup_start_callback", 13196),
            ("unsafe", "p11_object_side_get", 12092),
            ("unsafe", "p11_owner_start_aggregate", 11022),
            ("unsafe", "p11_owner_start_aggregate", 11225),
            ("unsafe", "p11_owner_start_aggregate", 11230),
            ("unsafe", "p11_owner_start_aggregate", 11253),
            ("unsafe", "p11_owner_start_begin", 9726),
            ("unsafe", "p11_owner_start_begin", 9913),
            ("unsafe", "p11_owner_start_begin", 9918),
            ("unsafe", "p11_owner_start_begin", 9941),
            ("unsafe", "p11_owner_start_get", 8925),
            ("unsafe", "p11_owner_start_get", 9022),
            ("unsafe", "p11_owner_start_remove", 9072),
            ("unsafe", "p11_owner_start_remove", 9174),
        })
        sites = set()
        live_sections = set()
        for variant in OBJECTS:
            split = CHECKER["sections"](OBJECTS[variant])
            for section in ("uprobe", "uretprobe", ".text"):
                if section not in split:
                    continue
                for name, lines in CHECKER["D"].function_blocks(
                        split[section]).items():
                    for _, pc, _ in CHECKER["D"].map_call_sites(
                            lines, "START", helper=0x1):
                        sites.add((variant, name, pc))
                        if section != ".text":
                            live_sections.add((variant, name, pc))
        self.assertEqual(sites, pinned, "START lookup inventory drift")
        self.assertEqual(live_sections, set(),
                         "START lookup in a live entry/return body")

    def test_call_effect_owned_event_census(self):
        """Every live call site gets owned/event verdicts, pinned.

        Tier-1 extension for the central 3-tuple: over the live
        entry consumers, every call site gets an owned verdict
        and an event verdict with per-class counts pinned. Any
        new site, target, or count drift fails loudly and forces
        classification. (Closed-channel accounting stays a
        follow-up: the closure derivation is red since at least
        cont5 on identical objects (p11_stable_cell unbounded
        0x70 over top args), so no summaries exist to census.)
        """
        self.assertTrue(OBJECTS, "census needs paired objects")
        owned_census = {"clean": 0, "forget": 0, "unknown": 0}
        event_census = {"clean": 0, "forget": 0, "unknown": 0}
        total_sites = 0
        for variant, names in self.ENTRIES.items():
            for name in names:
                consumer, initial, _, _ = consumer_case(variant, name)
                facts = consumer.facts(initial)
                for pc, text in consumer.insns:
                    if not text.startswith("call "):
                        continue
                    total_sites += 1
                    _, event, owned = CHECKER["_call_write_effects"](
                        consumer, facts.get(pc, {}), pc)
                    for verdict, census in ((owned, owned_census),
                                            (event, event_census)):
                        kind = verdict if isinstance(verdict, str) \
                            else "forget"
                        census[kind] += 1
        self.assertGreater(total_sites, 0, "no call sites censused")
        self.assertEqual(
            owned_census, {"clean": 552, "forget": 10, "unknown": 54},
            "owned-verdict census drift (pins recorded from the green run: "
            "the 2 forgets are the async +0x100 table effect, the 62 "
            "unknowns are the unlisted/absent/unresolved sites)")
        self.assertEqual(
            event_census, {"clean": 562, "forget": 0, "unknown": 54},
            "event-verdict census drift (pins recorded from the green run: "
            "no precise event write lives on entry paths)")

    def test_owner_provenance_partition_pins(self):
        """Every used target's may-return-owner bit is pinned.

        Tier-3: internal targets used by the paired programs
        partition into may-return-owner (walk-tainted) and
        cannot-return-owner (audited summary breaks the taint),
        with the True set and both counts pinned. Any new target
        or drift fails loudly and forces classification.
        """
        self.assertTrue(OBJECTS, "partition needs paired objects")
        owners = CHECKER["_CALLEE_RETURN_OWNER"]
        pinned_true = frozenset({
            "_RINv_20p11scope_ebpf_common14object_capture17classify_get_slot"
            "QNt_13p11scope_ebpf9BpfReaderQNCNvB1g_26object_emit_get_"
            "attributes0EB1g_",
            "_RNv_13p11scope_ebpf26object_emit_get_attributes",
            "p11_instance_coverage_cell",
            "p11_object_fault",
            "p11_owner_start_remove",
            "p11_stable_cell",
        })
        for variant in ("default", "unsafe"):
            split = CHECKER["sections"](OBJECTS[variant])
            text = CHECKER["joined"](split, ".text")
            normed = {CHECKER["_normalize_callee"](target)
                      for _, _, _, target
                      in CHECKER["D"].internal_call_targets(text)
                      if target}
            listed = {key for key in normed if key in owners}
            with self.subTest(variant=variant):
                self.assertEqual(
                    {key for key in listed if owners[key]}, pinned_true,
                    "may-return-owner True set drift")
                self.assertEqual(
                    len(listed), {"default": 22, "unsafe": 27}[variant],
                    "listed-target count drift")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--default-object", type=Path)
    parser.add_argument("--seeded-object", type=Path)
    parser.add_argument("--unsafe-object", type=Path)
    args, remaining = parser.parse_known_args()
    if args.seeded_object:
        if args.default_object or args.unsafe_object or remaining != ["EntryObjectTests.test_seeded_start_caller_contract"]:
            parser.error("--seeded-object requires exactly the seeded START caller test")
        selected = (("seeded", args.seeded_object),)
    else:
        if not args.default_object or not args.unsafe_object:
            parser.error("supply both --default-object and --unsafe-object")
        selected = (("default", args.default_object), ("unsafe", args.unsafe_object))
    for variant, path in selected:
        OBJECT_BYTES[variant] = path.read_bytes()
        OBJECTS[variant] = subprocess.run(
            ["llvm-objdump", "-dr", "--print-imm-hex", str(path)],
            capture_output=True, text=True, check=True,
        ).stdout
    unittest.main(argv=[sys.argv[0], *remaining])
