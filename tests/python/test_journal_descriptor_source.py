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


def consumer_case(section, name, lines):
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
        "r3": ("owned", 7, 0), "r4": ("scope_flags", ("uretprobe", RETURN_ROOT)),
        "r5": ("constant", 0), "r10": ("stack", 0)} if has_start_param else None
    return cls(section, name, lines, calls), initial, CHECKER["D"].function_blocks(split[".text"]), outlined


def descriptor_source_case(section, name, lines, disassembly=None, gate="live"):
    if disassembly is None:
        consumer, initial, blocks, outlined = consumer_case(section, name, lines)
        return CHECKER["descriptor_source_contract"](consumer, None, blocks, initial, outlined,
                                                      gate=gate)
    global DISASSEMBLY
    saved, DISASSEMBLY = DISASSEMBLY, disassembly
    try:
        split = CHECKER["sections"](DISASSEMBLY)
        mutated = CHECKER["D"].function_blocks(split[section])[name]
        consumer, initial, blocks, outlined = consumer_case(section, name, mutated)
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


if __name__ == "__main__":
    path = os.environ.get("P11SCOPE_JOURNAL_DESCRIPTOR_OBJECT")
    if not path:
        raise SystemExit("set P11SCOPE_JOURNAL_DESCRIPTOR_OBJECT to the journal object")
    DISASSEMBLY = subprocess.run(
        ["llvm-objdump", "-dr", "--print-imm-hex", path],
        capture_output=True, text=True, check=True,
    ).stdout
    unittest.main(argv=[sys.argv[0], *sys.argv[1:]])
