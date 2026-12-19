#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Journal descriptor-source proof; supply the object via P11SCOPE_JOURNAL_DESCRIPTOR_OBJECT.

In-place downgrade (A′): the journal entry reads the live per-slot
SLOT_COUNT_ONLY switch (with the armed short-circuit as an explicitly
allowed shape), while every return resolves the entry's START-stored
bit and reads no live cell. The generic outlined `object_return`
monomorphization lives only in the journal object (the Oct 29 split
removed it from default/unsafe), and its mangled name carries a build
hash, so consumers are selected by exact C name or by exact mangled
fragment — never by the loose "object_return" suffix, which matches
nothing. Since v0.8.0 keymeta Task 2 each return consumer instantiates
twice (the base 632-byte form and the 648-byte END+length form); every
instantiation is proven individually, and completeness covers exactly
the live-gated entry: any return-side live read fails.
"""

import os
import re
import runpy
import subprocess
import sys
import unittest
from pathlib import Path

CHECKER = runpy.run_path(str(Path(__file__).resolve().parents[2] / "scripts/check-entry-object.py"))
DISASSEMBLY = None

# Exact selectors. The v0 length-prefixed fragments ("13" + name) are
# stable across builds; the surrounding crate hashes are not pinned.
ENTRY_ROOT = "p11_entry_journal"
RETURN_ROOT = "p11_return_journal"
LENGTH_ENTRY_ROOT = "p11_entry_journal_length"
LENGTH_RETURN_ROOT = "p11_return_journal_length"
CAPTURE_ENTRY_FRAGMENT = "13capture_entry"
ORDINARY_RETURN_FRAGMENT = "15ordinary_return"
OBJECT_RETURN_FRAGMENT = "13object_return"


def select(fragment=None, exact=None):
    """Select exactly one consumer block by exact C name or mangled fragment."""
    matches = select_all(fragment=fragment, exact=exact)
    if len(matches) != 1:
        raise AssertionError((exact or fragment, len(matches)))
    return matches[0]


def select_all(fragment=None, exact=None):
    """Select every consumer block matching the exact C name or fragment."""
    split = CHECKER["sections"](DISASSEMBLY)
    matches = [(section, name, lines)
               for section in ("uprobe", "uretprobe", ".text")
               for name, lines in CHECKER["D"].function_blocks(split[section]).items()
               if (exact is not None and name == exact)
               or (fragment is not None and fragment in name)]
    if not matches:
        raise AssertionError((exact or fragment, 0))
    return matches


def stored_handoff_calls():
    """Every (caller, call_pc, consumer) handoff into a stored consumer."""
    split = CHECKER["sections"](DISASSEMBLY)
    text = CHECKER["joined"](split, "uretprobe", ".text")
    return sorted((caller, pc, target)
                  for caller, _, pc, target in CHECKER["D"].internal_call_targets(text)
                  if target is not None and (ORDINARY_RETURN_FRAGMENT in target
                                              or OBJECT_RETURN_FRAGMENT in target))


def handoff_case(section, caller, call_pc, disassembly=None):
    """Prove caller hands its resolved row at call_pc; return the owner."""
    global DISASSEMBLY
    saved, DISASSEMBLY = DISASSEMBLY, DISASSEMBLY if disassembly is None else disassembly
    try:
        split = CHECKER["sections"](DISASSEMBLY)
        text = CHECKER["joined"](split, section, ".text")
        calls = {pc: target for caller_, _, pc, target in CHECKER["D"].internal_call_targets(text)
                 if caller_ == caller and target is not None}
        lines = CHECKER["D"].function_blocks(split[section])[caller]
        consumer = CHECKER["_SwitchConsumer"](section, caller, lines, calls, set(), (section, caller))
        facts = consumer.facts()
        report = CHECKER["stored_handoff_contract"](consumer, facts, call_pc, (section, caller))
        return report, consumer, facts
    finally:
        DISASSEMBLY = saved


def consumer_case(section, name, lines, owned_token=7):
    split = CHECKER["sections"](DISASSEMBLY)
    text = CHECKER["joined"](split, section) if section == ".text" else CHECKER["joined"](split, section, ".text")
    calls = {pc: target for caller, _, pc, target in CHECKER["D"].internal_call_targets(text) if caller == name and target is not None}
    outlined = section == ".text" and (name.endswith("ordinary_return") or OBJECT_RETURN_FRAGMENT in name)
    if OBJECT_RETURN_FRAGMENT in name:
        cls = CHECKER["_JournalReturnCaller"]
    else:
        cls = CHECKER["_ReturnCaller"] if outlined or name == RETURN_ROOT else CHECKER["_SeedCaller"]
    # Monomorphized ordinary_return names no longer end with the plain
    # suffix, but the outlined START-parameter ABI still applies: seed
    # the owned row for the stored-bit proof either way.
    has_start_param = outlined or ORDINARY_RETURN_FRAGMENT in name
    initial = {"r1": ("context", 0), "r2": ("external_key", ("uretprobe", RETURN_ROOT), 0),
        "r3": ("owned", owned_token, 0), "r4": ("scope_flags", ("uretprobe", RETURN_ROOT)),
        "r5": ("constant", 0), "r10": ("stack", 0)} if has_start_param else None
    return cls(section, name, lines, calls), initial, CHECKER["D"].function_blocks(split[".text"]), outlined


def descriptor_source_case(section, name, lines, disassembly=None, gate="live", owned_token=7):
    if disassembly is None:
        consumer, initial, blocks, outlined = consumer_case(section, name, lines,
                                                            owned_token=owned_token)
        return CHECKER["descriptor_source_contract"](consumer, None, blocks, initial, outlined,
                                                      gate=gate)
    global DISASSEMBLY
    saved, DISASSEMBLY = DISASSEMBLY, disassembly
    try:
        split = CHECKER["sections"](DISASSEMBLY)
        mutated = CHECKER["D"].function_blocks(split[section])[name]
        consumer, initial, blocks, outlined = consumer_case(section, name, mutated,
                                                            owned_token=owned_token)
        return CHECKER["descriptor_source_contract"](consumer, None, blocks, initial, outlined,
                                                      gate=gate)
    finally:
        DISASSEMBLY = saved


def check_mutant_invariant(disassembly, mutant, symbols_before, function, pc, old, new):
    """Non-vacuous helper invariant: exactly one instruction's text
    changed, so the length delta is exactly the width delta and every
    function symbol survives in order. A truncated mutant (e.g. a
    dropped suffix) fails here instead of producing a bogus negative
    control downstream."""
    if len(mutant) - len(disassembly) != len(new) - len(old):
        raise AssertionError(f"mutation changed the length beyond {function}:{pc}")
    symbols_after = [symbol[1] for symbol in
                     re.finditer(r"(?m)^[0-9a-f]+ <([^>]+)>:$", mutant)]
    if symbols_after != [symbol[1] for symbol in symbols_before]:
        raise AssertionError(f"mutation lost function symbols at {function}:{pc}")


def mutate(disassembly, function, pc, old, new):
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
    changed, count = re.subn(pattern, lambda match: match[1] + new + match[3], block)
    if count != 1 or changed == block:
        raise AssertionError(f"mutation did not change {function}:{pc}: {old!r}")
    mutant = disassembly[:start] + changed + disassembly[end:]
    check_mutant_invariant(disassembly, mutant, symbols, function, pc, old, new)
    return mutant


class JournalDescriptorSourceTests(unittest.TestCase):
    def test_journal_entry_proves_its_descriptor_source(self):
        """The journal capture entry gates DESCRIPTORS on the unset side."""
        section, name, lines = select(fragment=CAPTURE_ENTRY_FRAGMENT)
        self.assertEqual(section, ".text")
        report = descriptor_source_case(section, name, lines)
        self.assertEqual(report["descriptor_source"], "count_only_gated")
        self.assertGreaterEqual(len(report["switch_lookups"]), 1)
        self.assertEqual(len(report["armed_branches"]), 1,
                         "the entry carries exactly the armed short-circuit")
        self.assertEqual(report["set_arm_argument_reads"], [])
        seen = len(report["object_marker_lookups"]) + len(report["object_marker_calls"])
        self.assertGreaterEqual(seen, 1, "the journal entry consults the object marker")

    def test_journal_returns_prove_their_descriptor_source(self):
        """Every journal return instantiation gates DESCRIPTORS on the stored bit."""
        for fragment in (ORDINARY_RETURN_FRAGMENT, OBJECT_RETURN_FRAGMENT):
            matches = select_all(fragment=fragment)
            self.assertEqual(len(matches), 2, f"{fragment}: base + length instantiations")
            for section, name, lines in matches:
                with self.subTest(fragment=fragment, name=name):
                    self.assertEqual(section, ".text")
                    report = descriptor_source_case(section, name, lines, gate="stored")
                    self.assertEqual(report["descriptor_source"], "count_only_gated")
                    self.assertEqual(report["switch_lookups"], [],
                                     "returns resolve the stored bit, never a live read")
                    self.assertGreaterEqual(len(report["stored_branches"]), 1)
                    self.assertEqual(report["set_arm_argument_reads"], [])

    def test_journal_roots_delegate_to_proven_consumers(self):
        """The journal roots exist and the entry root calls the proven capture."""
        entry_section, entry_name, entry_lines = select(exact=ENTRY_ROOT)
        self.assertEqual(entry_section, "uprobe")
        return_section, return_name, _ = select(exact=RETURN_ROOT)
        self.assertEqual(return_section, "uretprobe")
        length_entry_section, length_entry_name, _ = select(exact=LENGTH_ENTRY_ROOT)
        self.assertEqual(length_entry_section, "uprobe")
        length_return_section, _, _ = select(exact=LENGTH_RETURN_ROOT)
        self.assertEqual(length_return_section, "uretprobe")
        _, capture_name, _ = select(fragment=CAPTURE_ENTRY_FRAGMENT)
        split = CHECKER["sections"](DISASSEMBLY)
        text = CHECKER["joined"](split, entry_section, ".text")
        targets = [target for caller, _, _, target in CHECKER["D"].internal_call_targets(text)
                   if caller == entry_name and target is not None]
        self.assertIn(capture_name, targets,
                      "p11_entry_journal must call the proven capture entry")
        length_targets = [target for caller, _, _, target in CHECKER["D"].internal_call_targets(text)
                          if caller == length_entry_name and target is not None]
        self.assertIn(capture_name, length_targets,
                      "p11_entry_journal_length must call the proven capture entry")

    def test_journal_removal_rejects_the_descriptor_source(self):
        """Switch/flag/armed removal and polarity flip reject the journal proof."""
        section, name, lines = select(fragment=CAPTURE_ENTRY_FRAGMENT)
        report = descriptor_source_case(section, name, lines)
        self.assertEqual(report["set_arm_argument_reads"], [])
        consumer, _, _, _ = consumer_case(section, name, lines)
        lookup = report["switch_lookups"][0]
        flag = report["flag_branches"][0]
        flag_text = consumer.text[flag]
        self.assertIn("goto", flag_text)
        flipped = flag_text.replace("==", "!=", 1) \
            if "==" in flag_text else flag_text.replace("!=", "==", 1)
        self.assertNotEqual(flipped, flag_text)
        armed = report["armed_branches"][0]
        armed_text = consumer.text[armed]
        armed_flipped = armed_text.replace("==", "!=", 1) \
            if "==" in armed_text else armed_text.replace("!=", "==", 1)
        self.assertNotEqual(armed_flipped, armed_text)
        masks = [pc for pc, text in consumer.text.items() if text.endswith("&= 0x200")]
        self.assertEqual(len(masks), 1, "exactly the armed mask feeds the armed test")
        mask_text = consumer.text[masks[0]]
        for control, pc, old, new in [
                ("switch lookup removed", lookup, "call 0x1", "r0 = 0x0"),
                ("flag test removed", flag, flag_text, "goto +0x0"),
                ("flag polarity flipped", flag, flag_text, flipped),
                ("armed polarity flipped", armed, armed_text, armed_flipped),
                ("armed mask changed", masks[0], mask_text,
                 mask_text.replace("0x200", "0x100", 1))]:
            with self.subTest(control=control), self.assertRaisesRegex(RuntimeError, "descriptor source"):
                descriptor_source_case(section, name, lines,
                                       mutate(DISASSEMBLY, name, pc, old, new))
        # Membership evaporation: clobbering the shared flag load
        # unrecords every member, so no group forms.
        flag_reg = CHECKER["BRANCH"].fullmatch(flag_text)[1]
        flag_digits = CHECKER["reg"](flag_reg)[1:]
        flag_writes = [wpc for wpc, wtext in consumer.insns
                       if CHECKER["_writes_reg"](wtext, flag_digits)]
        member_loads = [wpc for wpc in flag_writes if flag in CHECKER["_creach"](
            consumer, [s for s in consumer.graph.get(wpc, []) if s != wpc],
            blocked=set(flag_writes) - {wpc})]
        self.assertTrue(member_loads, "flag member has a reaching load")
        load_pc = member_loads[0]
        load_text = consumer.text[load_pc]
        load = CHECKER["LOAD"].fullmatch(load_text)
        self.assertIsNotNone(load, "member load shape")
        tgt = load[1]
        src = next(s for s in ("2", "3") if s != tgt[1:])
        src = ("w" if tgt.startswith("w") else "r") + src
        with self.subTest(control="flag member load replaced"), \
                self.assertRaisesRegex(RuntimeError, "needs one flag group"):
            descriptor_source_case(section, name, lines, mutate(
                DISASSEMBLY, name, load_pc, load_text, f"{tgt} = {src}"))
        with self.subTest(control="all producer stores removed"):
            mutant = DISASSEMBLY
            for pc, text in consumer.insns:
                match = CHECKER["STORE"].fullmatch(text)
                if match and match[1] == "32" and match[3] == "+" and match[4] == "100":
                    mutant = mutate(mutant, name, pc, text, "r0 = 0x0")
            with self.assertRaisesRegex(RuntimeError, "requires a START \\+0x100 store"):
                descriptor_source_case(section, name, lines, mutant)
        for store in report["producer_initial_stores"][:1]:
            store_text = consumer.text[store]
            wide = re.sub(r"= w(\d+)$", r"= r\1",
                                     store_text.replace("*(u32 *)", "*(u64 *)", 1))
            self.assertNotEqual(wide, store_text)
            with self.subTest(control="store widened to u64", store=store), \
                    self.assertRaisesRegex(
                        RuntimeError, "gated-word overwrite is an exact u32 store"):
                descriptor_source_case(
                    section, name, lines,
                    mutate(DISASSEMBLY, name, store, store_text, wide))
        # Producer twins: the entry must store the switch-gated bit.
        store = report["producer_initial_stores"][0]
        store_text = consumer.text[store]
        diamond = report["producer_diamonds"][store]["diamond"]
        diamond_text = consumer.text[diamond]
        diamond_flipped = diamond_text.replace("!=", "==", 1) \
            if "!=" in diamond_text else diamond_text.replace("==", "!=", 1)
        self.assertNotEqual(diamond_flipped, diamond_text)
        arm_zero = next(pc for pc in sorted(consumer.graph.get(diamond, []))
                        if consumer.text[pc].endswith("= 0x0"))
        rmw = report["producer_rmw_stores"][0]
        rmw_value = re.fullmatch(r"\*\(u32 \*\)\(r\d+ [+-] 0x[0-9a-f]+\) = ([rw]\d+)",
                                 consumer.text[rmw]).group(1)
        rmw_digits = re.fullmatch(r"[rw](\d+)", rmw_value).group(1)
        rmw_mask = max(pc for pc, text in consumer.insns if pc < rmw
                       and re.fullmatch(rf"[rw]{rmw_digits} (\|=|&=) (-?0x[0-9a-f]+)", text))
        rmw_mask_text = consumer.text[rmw_mask]
        rmw_op, rmw_const = re.fullmatch(r"[rw]\d+ (\|=|&=) (-?0x[0-9a-f]+)",
                                         rmw_mask_text).groups()
        rmw_bad = (int(rmw_const, 16) | 0x100) if rmw_op == "|=" \
            else (int(rmw_const, 16) & ~0x100)
        self.assertNotEqual(rmw_bad & 0x100, int(rmw_const, 16) & 0x100)
        begin = report["producer_begin"]
        begin_text = consumer.text[begin]
        self.assertTrue(begin_text.startswith("call "))
        begin_row = next(pc for pc, text in consumer.insns if pc > begin
                         and re.fullmatch(r"r\d+ = r0", text))
        key_base = report["producer_key_base"]
        key_slot = f"*(u32 *)(r10 - {-(key_base + 8):#x})"
        key_writes = [pc for pc, text in consumer.insns if text.startswith(key_slot + " = ")]
        key_feeding = [key for key in key_writes
                       if begin in CHECKER["D"].reachable(
                               consumer.graph,
                               [s for s in consumer.graph.get(key, []) if s != key],
                               blocked=set(key_writes) - {key})]
        self.assertTrue(key_feeding, "the begin key has a feeding write")
        flags = sorted(report["flag_branches"])
        if len(flags) >= 2:
            # Two tests of one switch load: clobber between them.
            pair_label = "producer flag pair clobbered"
            pair_mid = min(pc for pc in consumer.text if flags[0] < pc < flags[-1])
            pair_new = "r1 = r1"
        else:
            # One flag test: the entry reads the switch once before the
            # nesting check and spills the count-only selector across
            # it, so the flag group has a single member and the proven
            # diamonds reload the spill. Clobber the set-side spill
            # store feeding the flag (the correlation the group pair
            # used to carry); placement must lose the diamonds. The
            # store is chosen by identity: the stack slot the proven
            # diamonds' tested registers are reloaded from.
            self.assertEqual(len(flags), 1, "the flag group has a member")
            self.assertTrue(report["diamonds"], "the spilled selector carries proven diamonds")
            pair_label = "producer flag spill clobbered"
            selector_slots = set()
            for dpc in report["diamonds"]:
                tested = re.match(r"if [rw](\d+) ", consumer.text[int(dpc)])
                self.assertTrue(tested, f"diamond {dpc} tests a register")
                number = tested.group(1)
                for _, text in reversed([(pc, text) for pc, text in consumer.insns
                                         if pc < int(dpc)]):
                    moved = re.fullmatch(rf"[rw]{number} = [rw](\d+)", text)
                    if moved:
                        number = moved.group(1)
                        continue
                    reload = re.fullmatch(
                        rf"[rw]{number} = \*\(u64 \*\)\((r10 - 0x[0-9a-f]+)\)", text)
                    if reload:
                        selector_slots.add(reload.group(1))
                        break
                    if re.fullmatch(rf"[rw]{number} = .*", text):
                        break
            self.assertEqual(len(selector_slots), 1,
                             f"the proven diamonds reload one selector spill: {selector_slots}")
            spill_slot = selector_slots.pop()
            pair_mid = max(pc for pc, text in consumer.insns if pc < flags[0]
                           and re.fullmatch(rf"\*\(u64 \*\)\({re.escape(spill_slot)}\) = [rw]\d+",
                                            text))
            self.assertTrue(any(pc > flags[0] and text.endswith(f"= *(u64 *)({spill_slot})")
                                for pc, text in consumer.insns),
                            "the spill is reloaded past the flag test")
            pair_new = "r1 = r1"
        producer_cases = [
            ("producer store removed", store, store_text, "r0 = 0x0"),
            ("producer store wrong offset", store, store_text,
             store_text.replace("0x100", "0x104", 1)),
            ("producer store wrong source", store, store_text,
             re.sub(r"= w\d+$", "= w0", store_text)),
            ("producer arm not gated", arm_zero, consumer.text[arm_zero],
             consumer.text[arm_zero].replace("= 0x0", "= 0x100", 1)),
            ("producer diamond polarity flipped", diamond, diamond_text, diamond_flipped),
            ("producer rmw clobbers bit8", rmw_mask, rmw_mask_text,
             re.sub(r"(-?0x[0-9a-f]+)$", f"{rmw_bad:#x}", rmw_mask_text)),
            ("producer row zeroed", begin_row, consumer.text[begin_row],
             re.sub(r"= r0$", "= 0x0", consumer.text[begin_row])),
            ("producer begin removed", begin, begin_text, "r0 = 0x0"),
            (pair_label, pair_mid, consumer.text[pair_mid], pair_new),
        ]
        # The flag-pair clobber perturbs facts globally: depending on the
        # entry codegen layout the rejection lands at placement (the
        # clobber kills a diamond) instead of at the producer
        # classifier. Both rejections are fail-closed; this is the same
        # placement-or-classifier alternation the entry-object B2 sweep
        # pins for its clobbers.
        for control, pc, old, new in producer_cases:
            reasons = "producer|owner key" if control != pair_label \
                else "producer|owner key|reaches only via unset evidence" \
                if len(flags) >= 2 \
                else "producer|owner key|reaches only via unset evidence|reaches without switch evidence"
            with self.subTest(control=control), self.assertRaisesRegex(RuntimeError, reasons):
                descriptor_source_case(section, name, lines,
                                       mutate(DISASSEMBLY, name, pc, old, new))
        for key in key_feeding:
            key_old = consumer.text[key]
            key_source = key_old.rsplit(" = ", 1)[1]
            key_new_source = "w0" if key_source != "w0" else "w1"
            with self.subTest(control="producer key cookie corrupted", key=key), \
                    self.assertRaisesRegex(RuntimeError, "owner key carries"):
                descriptor_source_case(section, name, lines,
                                       mutate(DISASSEMBLY, name, key, key_old,
                                              key_slot + " = " + key_new_source))

    def test_journal_stored_removal_rejects_the_return_proof(self):
        """Stored-bit removal, polarity flip and mask change reject the return proof."""
        for fragment in (ORDINARY_RETURN_FRAGMENT, OBJECT_RETURN_FRAGMENT):
            for section, name, lines in select_all(fragment=fragment):
                with self.subTest(fragment=fragment, name=name):
                    report = descriptor_source_case(section, name, lines, gate="stored")
                    consumer, _, _, _ = consumer_case(section, name, lines)
                    stored = report["stored_branches"][0]
                    stored_text = consumer.text[stored]
                    flipped = stored_text.replace("==", "!=", 1) \
                        if "==" in stored_text else stored_text.replace("!=", "==", 1)
                    self.assertNotEqual(flipped, stored_text)
                    masks = [pc for pc, text in consumer.text.items()
                             if text.endswith("&= 0x100")]
                    self.assertEqual(len(masks), 1, "exactly the stored mask feeds the stored test")
                    mask_text = consumer.text[masks[0]]
                    for control, pc, old, new in [
                            ("stored test removed", stored, stored_text, "goto +0x0"),
                            ("stored polarity flipped", stored, stored_text, flipped),
                            ("stored mask changed", masks[0], mask_text,
                             mask_text.replace("0x100", "0x200", 1))]:
                        with self.subTest(control=control), \
                                self.assertRaisesRegex(RuntimeError, "descriptor source"):
                            descriptor_source_case(section, name, lines, gate="stored",
                                                   disassembly=mutate(DISASSEMBLY, name, pc, old, new))
                    # P6: the return must read the produced word (+0x100).
                    # Twin every gating load the proof recorded: reading
                    # +0x104 instead must fail the stored proof.
                    gating = sorted(set(report["stored_gating_loads"].values()))
                    self.assertTrue(gating, "the stored proof records its gating loads")
                    for load_pc in gating:
                        load_text = consumer.text[load_pc]
                        self.assertIn("+ 0x100", load_text)
                        with self.subTest(control="stored read different word",
                                          load=load_pc), \
                                self.assertRaisesRegex(RuntimeError, "descriptor source"):
                            descriptor_source_case(
                                section, name, lines, gate="stored",
                                disassembly=mutate(DISASSEMBLY, name, load_pc, load_text,
                                                   load_text.replace("0x100", "0x104", 1)))
                        # P8: a stored consumer must not write the word it
                        # gates on (flip the gating load into a store).
                        dst, _, body = load_text.partition(" = ")
                        flipped_store = body + " = " + dst
                        self.assertTrue(flipped_store.startswith("*(u32 *)"))
                        with self.subTest(control="stored consumer writes the gated word",
                                          load=load_pc), \
                                self.assertRaisesRegex(RuntimeError, "must not overwrite the gated word"):
                            descriptor_source_case(
                                section, name, lines, gate="stored",
                                disassembly=mutate(DISASSEMBLY, name, load_pc, load_text,
                                                   flipped_store))
                    # Journal returns hold no +0x100 RMW store, so
                    # stored base dilution is pinned on the entry
                    # stored consumers instead (entry suite).

    def test_journal_return_reread_fails_the_stored_proof(self):
        """A return that re-reads the live cell fails the new proof."""
        matches = select_all(fragment=ORDINARY_RETURN_FRAGMENT)
        self.assertEqual(len(matches), 2, "base + length instantiations")
        section, name, lines = matches[0]
        symbols = list(re.finditer(r"(?m)^[0-9a-f]+ <([^>]+)>:$", DISASSEMBLY))
        index = next(i for i, symbol in enumerate(symbols) if symbol[1] == name)
        start = symbols[index].end()
        end = symbols[index + 1].start() if index + 1 < len(symbols) else len(DISASSEMBLY)
        block = DISASSEMBLY[start:end]
        pattern = r"(?m)(^\s*[0-9a-f]+:\s+R_BPF_64_64\t)DESCRIPTORS(\s*$)"
        changed, count = re.subn(pattern, r"\1SLOT_COUNT_ONLY\2", block, count=1)
        self.assertEqual(count, 1, "one DESCRIPTORS relocation becomes a live re-read")
        mutant = DISASSEMBLY[:start] + changed + DISASSEMBLY[end:]
        # The completeness scan names the rereading return.
        split = CHECKER["sections"](mutant)
        readers = {candidate
                   for part in ("uprobe", "uretprobe", ".text")
                   for candidate, candidate_lines in CHECKER["D"].function_blocks(split[part]).items()
                   if "SLOT_COUNT_ONLY" in [target for _, _, target in CHECKER["D"].relocation_targets(candidate_lines)]}
        self.assertIn(name, readers, "the mutant return reads the live cell")
        # The stored-mode contract refuses it by name.
        with self.assertRaisesRegex(RuntimeError, "must not read the live switch"):
            descriptor_source_case(section, name, lines, disassembly=mutant, gate="stored")

    def test_journal_switch_reads_live_only_in_proven_consumers(self):
        """Completeness: only the live-gated entry reads the switch."""
        split = CHECKER["sections"](DISASSEMBLY)
        proven = {name for _, name, _ in select_all(fragment=CAPTURE_ENTRY_FRAGMENT)}
        self.assertEqual(len(proven), 1)
        readers = set()
        for section in ("uprobe", "uretprobe", ".text"):
            for name, lines in CHECKER["D"].function_blocks(split[section]).items():
                targets = [target for _, _, target in CHECKER["D"].relocation_targets(lines)]
                if "SLOT_COUNT_ONLY" in targets:
                    readers.add(name)
        self.assertEqual(readers, proven)

    def test_journal_stored_handoff_binds_the_owner_row(self):
        """Every return call hands the caller's key-resolved START row."""
        calls = stored_handoff_calls()
        self.assertEqual(len(calls), 6, "base x2 + length x4 handoffs")
        keyed = set()
        for caller, call_pc, target in calls:
            with self.subTest(caller=caller, call=call_pc):
                handoff, consumer, _ = handoff_case("uretprobe", caller, call_pc)
                owner = handoff["handoff_owner"]
                fragment = ORDINARY_RETURN_FRAGMENT if ORDINARY_RETURN_FRAGMENT in target \
                    else OBJECT_RETURN_FRAGMENT
                section, name, lines = next(match for match in select_all(fragment=fragment)
                                            if match[1] == target)
                report = descriptor_source_case(section, name, lines, gate="stored",
                                                owned_token=owner)
                self.assertEqual(report["descriptor_source"], "count_only_gated")
                mov = max(pc for pc, text in consumer.insns if pc < call_pc
                          and text.startswith("r3 = "))
                with self.subTest(control="wrong row handed"), \
                        self.assertRaisesRegex(RuntimeError, "handoff passes the resolved row"):
                    handoff_case("uretprobe", caller, call_pc,
                                 mutate(DISASSEMBLY, caller, mov, consumer.text[mov], "r3 = r1"))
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
                            handoff_case("uretprobe", caller, call_pc,
                                         mutate(DISASSEMBLY, caller, key, key_old,
                                                slot + " = " + key_new))
                    facts = consumer.facts()
                    sret = CHECKER["_nest_sret_payload_slots"](consumer, facts)
                    credit = []
                    for load_pc, load_text in consumer.insns:
                        load = CHECKER["LOAD"].fullmatch(load_text or "")
                        if load is None or load[2] != "32":
                            continue
                        base = facts.get(load_pc, {}).get("r" + load[3])
                        if not (isinstance(base, tuple) and base[0] == "stack"):
                            continue
                        at = base[1] + int(load[5], 16) * (1 if load[4] == "+" else -1)
                        if at in sret:
                            credit.append(load_pc)
                    self.assertGreater(len(credit), 0,
                                       "the sret credit loads exist")
                    # All-loads mutants: the journal shares one verdict
                    # struct across gets, so one surviving load still
                    # proves the mix (same path-insensitivity as the
                    # main suite's redundant arms); no load may.
                    wide_broken = DISASSEMBLY
                    for load_pc in credit:
                        load_old = consumer.text[load_pc]
                        load = CHECKER["LOAD"].fullmatch(load_old)
                        wide = ("r" + load[1][1:] + " = *(u64 *)(r" + load[3] +
                                " " + load[4] + " 0x" + load[5] + ")")
                        wide_broken = mutate(wide_broken, caller, load_pc, load_old,
                                             wide)
                    with self.subTest(control="credit widened"), \
                            self.assertRaisesRegex(RuntimeError, "owner key carries"):
                        handoff_case("uretprobe", caller, call_pc, wide_broken)
                    broken = DISASSEMBLY
                    for load_pc in credit:
                        load_old = consumer.text[load_pc]
                        dst = CHECKER["LOAD"].fullmatch(load_old)[1]
                        alt = ("w" if dst.startswith("w") else "r") + \
                            ("9" if dst[1:] != "9" else "8")
                        broken = mutate(broken, caller, load_pc, load_old,
                                        alt + load_old[len(dst):])
                    with self.subTest(control="credit deflected"), \
                            self.assertRaisesRegex(RuntimeError, "owner key carries"):
                        handoff_case("uretprobe", caller, call_pc, broken)
                    sites = CHECKER["_nest_lookup_sites"](consumer, facts, ("uretprobe", caller))
                    self.assertGreater(len(sites), 0, "the NEST site exists")
                    site_broken = DISASSEMBLY
                    for site in sites:
                        site_broken = mutate(site_broken, caller, site, "call 0x1",
                                             "call 0x2")
                    with self.subTest(control="NEST site corrupted"), \
                            self.assertRaisesRegex(RuntimeError, "owner key carries"):
                        handoff_case("uretprobe", caller, call_pc, site_broken)

    def test_mutate_helper_rejects_truncation(self):
        """The mutation helper keeps the whole object: a dropped suffix
        or an out-of-width splice fails the helper invariant."""
        section, name, lines = select(fragment=CAPTURE_ENTRY_FRAGMENT)
        report = descriptor_source_case(section, name, lines)
        lookup = report["switch_lookups"][0]
        symbols = list(re.finditer(r"(?m)^[0-9a-f]+ <([^>]+)>:$", DISASSEMBLY))
        good = mutate(DISASSEMBLY, name, lookup, "call 0x1", "r0 = 0x0")
        self.assertEqual(len(good) - len(DISASSEMBLY), 0)
        # The old truncation shape (suffix dropped past the block).
        index = next(i for i, symbol in enumerate(symbols) if symbol[1] == name)
        cut = symbols[index + 1].start() if index + 1 < len(symbols) else len(DISASSEMBLY)
        with self.assertRaisesRegex(AssertionError, "beyond|symbols"):
            check_mutant_invariant(DISASSEMBLY, good[:cut], symbols, name,
                                   lookup, "call 0x1", "r0 = 0x0")
        # An out-of-width splice (one byte smuggled in).
        with self.assertRaisesRegex(AssertionError, "beyond"):
            check_mutant_invariant(DISASSEMBLY, good + " ", symbols, name,
                                   lookup, "call 0x1", "r0 = 0x0")

    def test_journal_callee_tables_agree(self):
        """Journal bodies re-derive the same callee tables.

        Every table key with a journal body re-derives bounds,
        taint, owner, return shape and gated identically to the
        checker tables; main-only keys must be absent here (they
        derive in the paired suite) and journal-only keys must be
        present. Drift fails loudly.
        """
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import test_entry_object as entry_audit
        entry_audit.OBJECTS["journal"] = DISASSEMBLY
        leaves = entry_audit._AUDIT_LEAF_KEYS + entry_audit._AUDIT_ONBOARD_LEAVES
        nested = entry_audit._AUDIT_ONBOARD_NESTED + entry_audit._AUDIT_NESTED_KEYS
        bounds, taints, owners, shapes, gated = {}, {}, {}, {}, {}
        for key in leaves + nested:
            phased = key in nested
            bodies = entry_audit._audit_bodies("journal", key)
            if not bodies:
                self.assertIn(key, entry_audit._AUDIT_MAIN_ONLY,
                              f"{key}: skipped in journal but not main-only")
                continue
            self.assertNotIn(key, entry_audit._AUDIT_MAIN_ONLY,
                             f"{key}: main-only key gained a journal body")
            name = bodies[0]
            with self.subTest(key=key, body=name):
                shape_seen = dict(shapes)
                gated_flag, _ = entry_audit._audit_gated(
                    "journal", name,
                    bounds if phased else None,
                    taints if phased else None,
                    gated if phased else None,
                    shape_seen)
                got = (
                    entry_audit._audit_body(
                        "journal", name,
                        bounds if phased else None,
                        taints if phased else None),
                    entry_audit._audit_taint(
                        "journal", name,
                        taints if phased else None),
                    entry_audit._audit_owner(
                        "journal", name,
                        taints if phased else None,
                        owners),
                    entry_audit._audit_return_shape("journal", name, shape_seen),
                    gated_flag)
                for got_one, want, table in (
                        (got[0], CHECKER["_CALLEE_BOUNDS"][key], "bounds"),
                        (got[1], CHECKER["_CALLEE_RETURN_TAINT"][key], "taints"),
                        (got[2], CHECKER["_CALLEE_RETURN_OWNER"][key], "owners"),
                        (got[3], CHECKER["_CALLEE_RETURN_SHAPE"][key], "shapes"),
                        (got[4], CHECKER["_CALLEE_GATED"][key], "gated")):
                    if (key, table) in entry_audit._AUDIT_CURATOR_PINS:
                        continue
                    self.assertEqual(got_one, want, f"{key}: {table} drift")
                (bounds[key], taints[key], owners[key], shapes[key],
                 gated[key]) = got
        for key in entry_audit._AUDIT_JOURNAL_ONLY:
            self.assertIn(key, bounds, f"{key}: journal-only key never derived")

    def test_journal_memset_size_mutants_derive_exact_or_dynamic(self):
        """Boundary memset sizes derive exactly when valid, dynamic otherwise.

        The settle_prepare memset size (r3 = 0x48) mutated to 0, 1,
        72, the page cap, cap+1 and -0x1: valid sizes resolve
        exactly, cap+1 and -0x1 fail closed to dynamic, never a
        small interval (a BPF -0x1 is u64-max). Each row kills a
        clause of the central size rule.
        """
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import test_entry_object as entry_audit
        entry_audit.OBJECTS["journal"] = DISASSEMBLY
        name = "p11_journal_settle_prepare"
        split = CHECKER["sections"](DISASSEMBLY)
        text = CHECKER["joined"](split, ".text")
        calls = {pc: target for caller, _, pc, target in CHECKER["D"].internal_call_targets(text)
                 if caller == name and target is not None}
        memset = min(pc for pc, target in calls.items() if target == "memset")
        insns = CHECKER["D"].instructions(
            CHECKER["D"].function_blocks(split[".text"])[name])
        size_pc = max(pc for pc, text in insns
                      if pc < memset and re.fullmatch(r"r3 = 0x[0-9a-f]+", text))
        size_old = dict(insns)[size_pc]
        self.assertEqual(size_old, "r3 = 0x48", "exact object size pins the control")
        cap = CHECKER["_EFFECT_SIZE_CAP"]
        for new, want in (("r3 = 0x0", (("r3", 0, 68),)),
                          ("r3 = 0x1", (("r3", 0, 68),)),
                          ("r3 = 0x48", (("r3", 0, 72),)),
                          (f"r3 = {cap:#x}", (("r3", 0, cap),)),
                          (f"r3 = {cap + 1:#x}", (("r3", 0, None),)),
                          ("r3 = -0x1", (("r3", 0, None),))):
            with self.subTest(size=new):
                mutant = DISASSEMBLY if new == size_old else mutate(
                    DISASSEMBLY, name, size_pc, size_old, new)
                self.assertEqual(audit_bounds_through(mutant, name), want,
                                 f"{new} mis-derived")


def audit_bounds_through(disassembly, target_name):
    """Phased bounds derivation up to the body named target_name.

    Replicates the audit order (leaves, then nested) over the
    given disassembly so size mutants derive against correctly
    phased nested summaries; returns the target's bounds.
    """
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import test_entry_object as entry_audit
    saved = entry_audit.OBJECTS.get("journal")
    entry_audit.OBJECTS["journal"] = disassembly
    try:
        leaves = entry_audit._AUDIT_LEAF_KEYS + entry_audit._AUDIT_ONBOARD_LEAVES
        nested = entry_audit._AUDIT_ONBOARD_NESTED + entry_audit._AUDIT_NESTED_KEYS
        bounds, taints = {}, {}
        for key in leaves + nested:
            phased = key in nested
            bodies = entry_audit._audit_bodies("journal", key)
            if not bodies:
                continue
            bname = bodies[0]
            bounds[key] = entry_audit._audit_body(
                "journal", bname, bounds if phased else None,
                taints if phased else None)
            taints[key] = entry_audit._audit_taint(
                "journal", bname, taints if phased else None)
            if bname == target_name:
                return bounds[key]
        raise AssertionError(f"{target_name}: no journal body derived")
    finally:
        if saved is None:
            entry_audit.OBJECTS.pop("journal", None)
        else:
            entry_audit.OBJECTS["journal"] = saved


if __name__ == "__main__":
    path = os.environ.get("P11SCOPE_JOURNAL_DESCRIPTOR_OBJECT")
    if not path:
        raise SystemExit("set P11SCOPE_JOURNAL_DESCRIPTOR_OBJECT to the journal object")
    DISASSEMBLY = subprocess.run(
        ["llvm-objdump", "-dr", "--print-imm-hex", path],
        capture_output=True, text=True, check=True,
    ).stdout
    unittest.main(argv=[sys.argv[0], *sys.argv[1:]])
