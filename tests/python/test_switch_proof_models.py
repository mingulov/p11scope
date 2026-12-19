#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Synthetic diamond/evidence model tests; no compiled objects needed.

Pins the switch-evidence diamond rules (last-write and product) and
the plain must-join on hand-built consumers, so the proof helpers
stay visible to canonical preflight without the paired objects.
"""

import re
import runpy
import unittest
from pathlib import Path

CHECKER = runpy.run_path(str(Path(__file__).resolve().parents[2] / "scripts/check-entry-object.py"))


def consumer_of(*texts, calls=None):
    """A _SwitchConsumer over synthetic objdump lines."""
    lines = [f"   {pc}:\t{text}" for pc, text in enumerate(texts)]
    return CHECKER["_SwitchConsumer"]("uprobe", "synth", lines, calls or {}, set(),
                                      ("uprobe", "synth"))


def caller_of(*texts, calls=None):
    """A _SeedCaller over synthetic objdump lines."""
    lines = [f"   {pc}:\t{text}" for pc, text in enumerate(texts)]
    return CHECKER["_SeedCaller"]("uprobe", "synth", lines, calls or {})


def flag_group_prog(branches, switch_pcs):
    """A declared flag-group shape (membership given, recording bypassed)."""
    from types import SimpleNamespace
    return SimpleNamespace(flag_branches=dict(branches), switch_pcs=set(switch_pcs))


def lastwrite_index(consumer):
    """The mask/def index prove_diamond_lastwrite expects."""
    index = {}
    for q, text in consumer.insns:
        mask = re.fullmatch(r"([rw]\d+) &= 0x1", text)
        if mask:
            index.setdefault(("mask", CHECKER["reg"](mask[1])), []).append(q)
            continue
        mov = re.fullmatch(r"([rw]\d+) = ([rw]\d+)", text)
        if mov:
            index.setdefault(("def", CHECKER["reg"](mov[1])), []).append(
                (q, "mov", CHECKER["reg"](mov[2])))
            continue
        put = re.fullmatch(r"([rw]\d+) = \*\(u64 \*\)\(r10 - 0x([0-9a-f]+)\)", text)
        if put:
            index.setdefault(("def", CHECKER["reg"](put[1])), []).append(
                (q, "reload", -int(put[2], 16)))
    return index


class SwitchProofModelTests(unittest.TestCase):
    def test_product_proves_masked_const_diamond(self):
        consumer = consumer_of(
            "if r2 != 0x0 goto +0x2",
            "r9 = 0x0",
            "goto +0x1",
            "r9 = 0x1",
            "r9 &= 0x1",
            "if r9 != 0x0 goto +0x1",
            "exit",
            "exit",
        )
        base = {"set_edges": {(0, 3)}, "unset_edges": {(0, 1)}}
        self.assertEqual(
            CHECKER["_prove_diamond_product"](consumer, {}, 5, base),
            {"diamond": 5, "selector": "r9", "set_edge": 7, "unset_edge": 6})

    def test_product_rejects_missing_evidence_side(self):
        consumer = consumer_of(
            "if r2 != 0x0 goto +0x2",
            "r9 = 0x0",
            "goto +0x1",
            "r9 = 0x1",
            "r9 &= 0x1",
            "if r9 != 0x0 goto +0x1",
            "exit",
            "exit",
        )
        with self.subTest(side="unset missing"):
            base = {"set_edges": {(0, 3)}, "unset_edges": set()}
            self.assertIsNone(CHECKER["_prove_diamond_product"](consumer, {}, 5, base))
        with self.subTest(side="set missing"):
            base = {"set_edges": set(), "unset_edges": {(0, 1)}}
            self.assertIsNone(CHECKER["_prove_diamond_product"](consumer, {}, 5, base))

    def test_diamond_rules_refuse_a_branch_dead_under_the_selector(self):
        # Every evidence side pins r9 to 0 and the first r9 test always
        # skips pc 5: no product state reaches it, so the obligations
        # hold vacuously. Neither rule may prove it.
        consumer = consumer_of(
            "if r2 != 0x0 goto +0x2",
            "r9 = 0x0",
            "goto +0x1",
            "r9 = 0x0",
            "if r9 == 0x0 goto +0x3",
            "if r9 != 0x0 goto +0x1",
            "exit",
            "exit",
            "exit",
        )
        base = {"set_edges": {(0, 3)}, "unset_edges": {(0, 1)}}
        self.assertIn(5, CHECKER["_creach"](consumer, [0]), "graph-reachable branch")
        with self.subTest(rule="product"):
            self.assertIsNone(CHECKER["_prove_diamond_product"](consumer, {}, 5, base))
        with self.subTest(rule="lastwrite"):
            self.assertIsNone(CHECKER["_prove_diamond_lastwrite"](
                consumer, {}, 5, base, lastwrite_index(consumer)))
        with self.subTest(rule="either"):
            self.assertIsNone(CHECKER["prove_diamond_correlation"](
                consumer, {}, 5, base, lastwrite_index(consumer)))

    def test_product_rejects_clobbered_arm(self):
        consumer = consumer_of(
            "if r2 != 0x0 goto +0x2",
            "r9 = 0x0",
            "goto +0x1",
            "r9 = r1",
            "r9 &= 0x1",
            "if r9 != 0x0 goto +0x1",
            "exit",
            "exit",
        )
        base = {"set_edges": {(0, 3)}, "unset_edges": {(0, 1)}}
        self.assertIsNone(CHECKER["_prove_diamond_product"](consumer, {}, 5, base))

    def test_product_mask_never_reads_an_unknown_nonzero_as_one(self):
        """The journal capture-entry shape: armed short-circuit on a
        masked flags word, then a spilled 0/1 selector.

        `r1 = r8; r1 &= 0x200` on an unknown r8 may be nonzero, so
        the armed-set fallthrough is reachable. A two-valued model
        read the unknown as exactly 1 (`1 & 0x200 == 0`), always
        took the armed-clear (unset) edge, and proved the selector
        vacuously, so a flipped flag branch still passed. With the
        flag branch flipped the set edge now stores 0 and reaches
        the selector, and the proof fails closed.
        """
        def shape(flag):
            return consumer_of(
                "r1 = 0x0",                       # 0
                "*(u64 *)(r10 - 0x80) = r1",      # 1: selector 0
                "r1 = r8",                        # 2
                "r1 &= 0x200",                    # 3
                "if r1 == 0x0 goto +0x5",         # 4: armed clear -> 10
                "r2 = 0x1",                       # 5
                "*(u64 *)(r10 - 0x80) = r2",      # 6: selector 1 (foreign reg)
                flag,                             # 7: flag test of the switch
                "r1 = 0x0",                       # 8
                "*(u64 *)(r10 - 0x80) = r1",      # 9: selector 0
                "r1 = *(u64 *)(r10 - 0x80)",      # 10
                "r1 &= 0x1",                      # 11
                "if r1 != 0x0 goto +0x1",         # 12
                "exit",                           # 13
                "exit",                           # 14
            )
        facts = {6: {"r2": ("constant", 1)}}
        with self.subTest(flag="live polarity"):
            consumer = shape("if r3 != 0x0 goto +0x2")
            base = {"set_edges": {(7, 10)}, "unset_edges": {(4, 10), (7, 8)}}
            self.assertEqual(
                CHECKER["_prove_diamond_product"](consumer, facts, 12, base),
                {"diamond": 12, "selector": "r1", "set_edge": 14, "unset_edge": 13})
        with self.subTest(flag="flipped polarity"):
            consumer = shape("if r3 == 0x0 goto +0x2")
            base = {"set_edges": {(7, 8)}, "unset_edges": {(4, 10), (7, 10)}}
            self.assertIsNone(CHECKER["_prove_diamond_product"](consumer, facts, 12, base))
        with self.subTest(flag="foreign store without a constant fact"):
            consumer = shape("if r3 != 0x0 goto +0x2")
            base = {"set_edges": {(7, 10)}, "unset_edges": {(4, 10), (7, 8)}}
            self.assertIsNone(CHECKER["_prove_diamond_product"](consumer, {}, 12, base))

    def test_product_mask_domain_is_exact_and_sound(self):
        """`value & mask` over {0, exactly 1, other nonzero}."""
        mask = CHECKER["_product_mask"]
        self.assertEqual(mask(0, 0x200), {0})
        self.assertEqual(mask(1, 0x200), {0})
        self.assertEqual(mask(1, 0x1), {1})
        self.assertEqual(mask(2, 0x200), {0, 2})
        self.assertEqual(mask(2, 0x1), {0, 1})
        self.assertEqual(mask(2, 0x3), {0, 1, 2})

    def test_product_narrow_branch_splits_an_unknown_nonzero(self):
        """A 32-bit test of a wider nonzero may see a zero low word."""
        consumer = consumer_of(
            "if r2 != 0x0 goto +0x2",
            "r9 = 0x0",
            "goto +0x1",
            "r9 = 0x100000000 ll",
            "if w9 != 0x0 goto +0x1",
            "exit",
            "exit",
        )
        base = {"set_edges": {(0, 3)}, "unset_edges": {(0, 1)}}
        self.assertIsNone(CHECKER["_prove_diamond_product"](consumer, {}, 4, base))

    def test_product_narrow_branch_off_the_diamond_takes_both_ways(self):
        """A 32-bit test before the diamond splits an unknown nonzero.

        The set arm's word is 0x100000000: its low word is zero, so
        the `w9` test falls through to the zeroing store and the
        diamond reads 0 on the set path. Routing the unknown nonzero
        only to the taken side would skip that store and prove a
        diamond that never separates the arms.
        """
        consumer = consumer_of(
            "if r2 != 0x0 goto +0x2",
            "r9 = 0x0",
            "goto +0x1",
            "r9 = 0x100000000 ll",
            "if w9 != 0x0 goto +0x1",
            "r9 = 0x0",
            "if r9 != 0x0 goto +0x1",
            "exit",
            "exit",
        )
        base = {"set_edges": {(0, 3)}, "unset_edges": {(0, 1)}}
        self.assertIsNone(CHECKER["_prove_diamond_product"](consumer, {}, 6, base))

    def test_product_rejects_an_unknown_nonzero_on_the_unset_side(self):
        """Avoiding set evidence, the diamond must read exactly zero.

        The unset arm stores 0x100000000 (some nonzero other than 1):
        both arms read nonzero at the diamond, so it separates
        nothing. Rejecting only an exact 1 on the unset side would
        prove it.
        """
        consumer = consumer_of(
            "if r2 != 0x0 goto +0x2",
            "r9 = 0x100000000 ll",
            "goto +0x1",
            "r9 = 0x1",
            "if r9 != 0x0 goto +0x1",
            "exit",
            "exit",
        )
        base = {"set_edges": {(0, 3)}, "unset_edges": {(0, 1)}}
        self.assertIsNone(CHECKER["_prove_diamond_product"](consumer, {}, 4, base))

    def test_product_proves_loop_carried_spill(self):
        """The unsafe-entry shape: consts plus a loop-carried self-spill.

        The last-write rule cannot see past the reload (it does not
        dominate the mask); the product rule tracks the slot and
        proves the correlation.
        """
        consumer = consumer_of(
            "if r2 != 0x0 goto +0x2",
            "r9 = 0x0",
            "goto +0x1",
            "r9 = 0x1",
            "*(u64 *)(r10 - 0x8) = r9",
            "r9 &= 0x1",
            "if r9 != 0x0 goto +0x2",
            "r9 = *(u64 *)(r10 - 0x8)",
            "if r1 == 0x0 goto -0x4",
            "exit",
        )
        base = {"set_edges": {(0, 3)}, "unset_edges": {(0, 1)}}
        self.assertIsNone(CHECKER["_prove_diamond_lastwrite"](
            consumer, {}, 6, base, lastwrite_index(consumer)))
        self.assertEqual(
            CHECKER["_prove_diamond_product"](consumer, {}, 6, base),
            {"diamond": 6, "selector": "r9", "set_edge": 9, "unset_edge": 7})

    def test_lastwrite_proves_mov_shape_while_product_widens(self):
        """The rules split shapes: last-write traces mov sources.

        A move from a foreign register widens to unknown in the
        product rule (it tracks the selector and its spill slots,
        not the source closure); the last-write rule traces the
        source and proves. The disjunction covers both.
        """
        consumer = consumer_of(
            "if r2 != 0x0 goto +0x2",
            "r8 = 0x0",
            "goto +0x1",
            "r8 = 0x1",
            "r9 = r8",
            "r9 &= 0x1",
            "if r9 != 0x0 goto +0x1",
            "exit",
            "exit",
        )
        base = {"set_edges": {(0, 3)}, "unset_edges": {(0, 1)}}
        proven = CHECKER["_prove_diamond_lastwrite"](consumer, {}, 6, base,
                                                     lastwrite_index(consumer))
        self.assertEqual(
            proven,
            {"diamond": 6, "selector": "r8", "set_edge": 8, "unset_edge": 7})
        self.assertIsNone(CHECKER["_prove_diamond_product"](consumer, {}, 6, base))

    def test_lastwrite_proves_direct_shape(self):
        consumer = consumer_of(
            "if r2 != 0x0 goto +0x2",
            "r9 = 0x0",
            "goto +0x1",
            "r9 = 0x1",
            "if r9 != 0x0 goto +0x1",
            "exit",
            "exit",
        )
        base = {"set_edges": {(0, 3)}, "unset_edges": {(0, 1)}}
        proven = CHECKER["_prove_diamond_lastwrite"](consumer, {}, 4, base,
                                                     lastwrite_index(consumer))
        self.assertEqual(proven["set_edge"], 6)
        self.assertEqual(proven["unset_edge"], 5)

    def test_lastwrite_proves_spill_shape(self):
        consumer = consumer_of(
            "if r2 != 0x0 goto +0x2",
            "r8 = 0x0",
            "goto +0x1",
            "r8 = 0x1",
            "*(u64 *)(r10 - 0x8) = r8",
            "r9 = *(u64 *)(r10 - 0x8)",
            "r9 &= 0x1",
            "if r9 != 0x0 goto +0x1",
            "exit",
            "exit",
        )
        base = {"set_edges": {(0, 3)}, "unset_edges": {(0, 1)}}
        proven = CHECKER["_prove_diamond_lastwrite"](consumer, {}, 7, base,
                                                     lastwrite_index(consumer))
        self.assertEqual(proven["set_edge"], 9)
        self.assertEqual(proven["unset_edge"], 8)


    def test_both_rules_pin_eq_polarity_by_value(self):
        """== diamonds assign edges by value side, not taken/falls.

        A taken edge carrying 0 is the unset edge; the falls edge
        carrying 1 is the set edge. Both rules check value-side
        obligations (0 needs unset evidence, 1 needs set evidence)
        independent of polarity.
        """
        masked = consumer_of(
            "if r2 != 0x0 goto +0x2",
            "r9 = 0x0",
            "goto +0x1",
            "r9 = 0x1",
            "r9 &= 0x1",
            "if r9 == 0x0 goto +0x1",
            "exit",
            "exit",
        )
        mov = consumer_of(
            "if r2 != 0x0 goto +0x2",
            "r8 = 0x0",
            "goto +0x1",
            "r8 = 0x1",
            "r9 = r8",
            "r9 &= 0x1",
            "if r9 == 0x0 goto +0x1",
            "exit",
            "exit",
        )
        base = {"set_edges": {(0, 3)}, "unset_edges": {(0, 1)}}
        prod = CHECKER["_prove_diamond_product"](masked, {}, 5, base)
        self.assertEqual(
            prod, {"diamond": 5, "selector": "r9", "set_edge": 6, "unset_edge": 7})
        last = CHECKER["_prove_diamond_lastwrite"](mov, {}, 6, base, lastwrite_index(mov))
        self.assertEqual(
            last, {"diamond": 6, "selector": "r8", "set_edge": 7, "unset_edge": 8})

    def test_disjunction_covers_mov_and_spill_models(self):
        """prove_diamond_correlation takes either sound rule."""
        mov = consumer_of(
            "if r2 != 0x0 goto +0x2",
            "r8 = 0x0",
            "goto +0x1",
            "r8 = 0x1",
            "r9 = r8",
            "r9 &= 0x1",
            "if r9 != 0x0 goto +0x1",
            "exit",
            "exit",
        )
        spill = consumer_of(
            "if r2 != 0x0 goto +0x2",
            "r9 = 0x0",
            "goto +0x1",
            "r9 = 0x1",
            "*(u64 *)(r10 - 0x8) = r9",
            "r9 &= 0x1",
            "if r9 != 0x0 goto +0x2",
            "r9 = *(u64 *)(r10 - 0x8)",
            "if r1 == 0x0 goto -0x4",
            "exit",
        )
        base = {"set_edges": {(0, 3)}, "unset_edges": {(0, 1)}}
        mov_proven = CHECKER["prove_diamond_correlation"](mov, {}, 6, base, lastwrite_index(mov))
        spill_proven = CHECKER["prove_diamond_correlation"](
            spill, {}, 6, base, lastwrite_index(spill))
        self.assertEqual((mov_proven["set_edge"], mov_proven["unset_edge"]), (8, 7))
        self.assertEqual((spill_proven["set_edge"], spill_proven["unset_edge"]), (9, 7))

    def test_switch_join_lattice_is_gone(self):
        """No gated-selector lattice survives the B2 deletion.

        The asymmetric keeps re-inserted a switch_gated fact when one
        arm lacked the key, although absence can mean genuinely
        unknown/clobbered. The whole lattice (keeps, _correlate, the
        gated compare, folding and narrowing) is deleted: verdicts
        rest on switch evidence, and the join is the plain must-join.
        """
        source = (Path(__file__).resolve().parents[2] / "scripts/check-entry-object.py").read_text()
        for token in ("switch_gated", "_correlate", '("switch",)'):
            self.assertNotIn(token, source, f"the gated lattice must stay deleted: {token}")
        switch = source.split("class _SwitchConsumer(Consumer):")[1]
        self.assertNotIn("def merge_facts", switch,
                         "_SwitchConsumer must inherit the plain must-join")
    def test_register_write_verbs_cover_decode_forms(self):
        """_writes_reg sees every assignment verb form (B2).

        A missed verb would let a clobber slip past the reaching-write
        and walkback scans. Pins the full verb list plus the cmpxchg
        address-register negative.
        """
        writes = CHECKER["_writes_reg"]
        for verb in ("=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=",
                     "<<=", ">>=", "s>>=", "s*=", "s/=", "s%="):
            with self.subTest(verb=verb):
                self.assertTrue(writes(f"r9 {verb} 0x1", "9"))
                self.assertTrue(writes(f"w9 {verb} 0x1", "9"))
                self.assertFalse(writes(f"r9 {verb} 0x1", "1"))
        with self.subTest(verb="cmpxchg_64 writes r0, not its address reg"):
            self.assertTrue(writes("r0 = cmpxchg_64(r9 + 0x8, r0, r2)", "0"))
            self.assertFalse(writes("r0 = cmpxchg_64(r9 + 0x8, r0, r2)", "9"))
        with self.subTest(verb="reads are not writes"):
            self.assertFalse(writes("if r9 != 0x0 goto +0x1", "9"))
            self.assertFalse(writes("*(u64 *)(r9 + 0x0) = r1", "9"))
    def test_switch_join_drops_fact_on_absent_arm(self):
        """One predecessor lacking the selector drops the fact (B2).

        Absence can mean genuinely unknown/clobbered, which the join
        cannot distinguish from not-yet-refined, so absence is
        poisonous: a fact surviving from only one arm must not be
        re-inserted.
        """
        merge = CHECKER["_SwitchConsumer"].merge_facts
        fact = ("constant", 0x100)
        with self.subTest(arm="previous lacks the key"):
            self.assertNotIn("r1", merge({}, {"r1": fact}))
        with self.subTest(arm="state lacks the key"):
            self.assertNotIn("r1", merge({"r1": fact}, {}))
        with self.subTest(arm="first arrival keeps its own fact"):
            self.assertEqual(merge(None, {"r1": fact}), {"r1": fact})

    def test_switch_join_drops_fact_on_clobbered_arm(self):
        """A clobbered selector arm drops the fact (B2 pin).

        A disagreeing fact on one arm kills the correlation, so the
        plain join must drop it.
        """
        merge = CHECKER["_SwitchConsumer"].merge_facts
        fact = ("constant", 0x100)
        clobbered = ("result", 1041)
        with self.subTest(arm="previous clobbered"):
            joined = merge({"r1": clobbered}, {"r1": fact})
            self.assertNotEqual(joined.get("r1"), fact)
        with self.subTest(arm="state clobbered"):
            joined = merge({"r1": fact}, {"r1": clobbered})
            self.assertNotEqual(joined.get("r1"), fact)


    def test_flag_group_fires_on_two_recorded_groups(self):
        """Conflicting member shapes are refused, not subsetted."""
        consumer = consumer_of(
            "r1 = 0x0",
            "if r1 != 0x0 goto +0x1",
            "goto +0x2",
            "r2 = 0x0",
            "if r2 != 0x0 goto +0x1",
            "exit",
            "exit",
        )
        prog = flag_group_prog({1: (3, 2), 4: (6, 5)}, {0})
        with self.assertRaisesRegex(RuntimeError, "needs one flag group"):
            CHECKER["flag_consistency_group"](prog, consumer)

    def test_flag_group_fires_on_two_cell_loads(self):
        consumer = consumer_of(
            "call 0x1",
            "r1 = *(u32 *)(r0 + 0x0)",
            "if r1 != 0x0 goto +0x3",
            "r1 = *(u32 *)(r0 + 0x0)",
            "if r1 != 0x0 goto +0x1",
            "exit",
            "exit",
        )
        prog = flag_group_prog({2: (6, 3), 4: (6, 5)}, {0})
        with self.assertRaisesRegex(RuntimeError, "shares one cell load"):
            CHECKER["flag_consistency_group"](prog, consumer)

    def test_flag_group_fires_on_two_switch_lookups(self):
        consumer = consumer_of(
            "call 0x1",
            "r1 = *(u32 *)(r0 + 0x0)",
            "if r1 != 0x0 goto +0x1",
            "exit",
            "exit",
        )
        prog = flag_group_prog({2: (4, 3)}, {0, 7})
        with self.assertRaisesRegex(RuntimeError, "needs one switch lookup"):
            CHECKER["flag_consistency_group"](prog, consumer)

    def test_flag_group_fires_on_looped_cell_load(self):
        consumer = consumer_of(
            "call 0x1",
            "r1 = *(u32 *)(r0 + 0x0)",
            "if r1 != 0x0 goto +0x1",
            "goto -0x3",
            "exit",
        )
        prog = flag_group_prog({2: (4, 3)}, {0})
        with self.assertRaisesRegex(RuntimeError, "load executes once"):
            CHECKER["flag_consistency_group"](prog, consumer)

    def test_flag_group_fires_on_non_load_member(self):
        consumer = consumer_of(
            "call 0x1",
            "r1 = r2",
            "if r1 != 0x0 goto +0x1",
            "exit",
            "exit",
        )
        prog = flag_group_prog({2: (4, 3)}, {0})
        with self.assertRaisesRegex(RuntimeError, "shares one cell load"):
            CHECKER["flag_consistency_group"](prog, consumer)

    def test_flag_group_fires_on_foreign_row_load(self):
        consumer = consumer_of(
            "call 0x1",
            "r7 = r0",
            "call 0x1",
            "r1 = *(u32 *)(r7 + 0x0)",
            "if r1 != 0x0 goto +0x1",
            "exit",
            "exit",
        )
        prog = flag_group_prog({4: (6, 5)}, {0})
        with self.assertRaisesRegex(RuntimeError, "reads the lookup row"):
            CHECKER["flag_consistency_group"](prog, consumer)

    def test_owner_key_shape_pins_each_word(self):
        identity = ("uprobe", "synth")
        good = {0: {"r1": ("stack", -64),
                    ("stack", -64, 8): ("pid_tgid", identity),
                    ("stack", -56, 4): ("low", identity),
                    ("stack", -52, 4): ("constant", 0)}}
        self.assertEqual(
            CHECKER["owner_key_shape_contract"](good, 0, identity, "test"), -64)
        for facts, message in (
                ({0: {"r1": ("stack", -64),
                       ("stack", -56, 4): ("low", identity),
                       ("stack", -52, 4): ("constant", 0)}}, "carries pid_tgid"),
                ({0: {"r1": ("stack", -64),
                       ("stack", -64, 8): ("pid_tgid", identity),
                       ("stack", -56, 4): ("high", identity),
                       ("stack", -52, 4): ("constant", 0)}}, "carries the cookie low word"),
                ({0: {"r1": ("stack", -64),
                       ("stack", -64, 8): ("pid_tgid", identity),
                       ("stack", -56, 4): ("low", identity),
                       ("stack", -52, 4): ("constant", 1)}}, "carries the zero word"),
                ({0: {"r1": ("constant", 0)}}, "caller stack struct")):
            with self.subTest(message=message), self.assertRaisesRegex(RuntimeError, message):
                CHECKER["owner_key_shape_contract"](facts, 0, identity, "test")

    def test_gated_store_classifier_table(self):
        consumer = consumer_of(
            "r1 = r10",
            "r2 = 0x0",
            "exit",
        )
        owned = {"r7": ("owned", 0, 0)}
        table = [
            ("*(u32 *)(r7 + 0x100) = w1", 0, owned, ("exact",)),
            ("*(u64 *)(r7 + 0x100) = r1", 0, owned, ("reject-shape",)),
            ("*(u16 *)(r7 + 0x102) = w1", 0, owned, ("reject-shape",)),
            ("*(u32 *)(r7 + 0x104) = w1", 0, owned, ("skip",)),
            ("*(u32 *)(r7 + 0x100) = w1", 9, owned, ("reject-unresolved",)),
            ("*(u32 *)(r10 + 0x100) = w1", 0, {}, ("skip",)),
            ("*(u32 *)(r5 + 0x100) = w1", 0, {"r5": ("map", "M")}, ("skip",)),
            ("*(u32 *)(r5 + 0x100) = w1", 0, {}, ("skip",)),
            ("lock *(u32 *)(r7 + 0x100) += w1", 0, owned, ("reject-shape",)),
            ("lock *(u32 *)(r7 + 0x104) += w1", 0, owned, ("skip",)),
            ("r9 = 0x0", 0, {}, ("skip",)),
        ]
        for text, begin, state, want in table:
            with self.subTest(text=text):
                facts = {1: state} if state else {}
                self.assertEqual(
                    CHECKER["_gated_store_class"](consumer, facts, 1, text, begin), want)
        # Stored gate matches any owner.
        facts = {1: {"r7": ("owned", 9, 0)}}
        self.assertEqual(
            CHECKER["_gated_store_class"](
                consumer, facts, 1, "*(u32 *)(r7 + 0x100) = w1", None),
            ("exact",))
        # Absent base with no definitions anywhere is an entry ABI
        # value, never an owned row.
        self.assertEqual(
            CHECKER["_gated_store_class"](
                consumer, {}, 1, "*(u32 *)(r5 + 0x100) = w1", 0),
            ("skip",))
        # Absent base fed by an uninitialized load is clean
        # (verifier stack-misc scalar, never an owned row).
        loaded = consumer_of(
            "r6 = *(u64 *)(r10 - 0x8)",
            "exit",
        )
        self.assertEqual(
            CHECKER["_gated_store_class"](
                loaded, {}, 1, "*(u32 *)(r6 + 0x100) = w1", 0),
            ("skip",))
        # Absent base fed by an owned spill refuses.
        spilled = consumer_of(
            "*(u64 *)(r10 - 0x8) = r7",
            "r6 = *(u64 *)(r10 - 0x8)",
            "exit",
        )
        self.assertEqual(
            CHECKER["_gated_store_class"](
                spilled, {0: {"r7": ("owned", 0, 0)}}, 2,
                "*(u32 *)(r6 + 0x100) = w1", 0),
            ("reject-unresolved",))

    def test_gated_store_result_row_maps_to_owned(self):
        """A START lookup result overlapping +0x100 refuses.

        Result rows may hold START: a proven START map refuses
        on overlap, a proven non-START map may skip, and an
        unknown/unresolved lookup refuses fail-closed.
        """
        consumer = consumer_of(
            "r1 = r10",
            "r2 = 0x0",
            "exit",
        )
        start = {0: {"r1": ("map", "START")}, 1: {"r0": ("result", 0)}}
        with self.subTest(lookup="START"):
            self.assertEqual(
                CHECKER["_gated_store_class"](
                    consumer, start, 1, "*(u32 *)(r0 + 0x100) = w2", 99),
                ("reject-unresolved",))
        other = {0: {"r1": ("map", "DESCRIPTORS")}, 1: {"r0": ("result", 0)}}
        with self.subTest(lookup="non-START"):
            self.assertEqual(
                CHECKER["_gated_store_class"](
                    consumer, other, 1, "*(u32 *)(r0 + 0x100) = w2", 99),
                ("skip",))
        for tag, facts in (("unresolved-maps", {1: {"r0": ("result", 0)}}),
                           ("dot-maps", {0: {"r1": ("map", ".maps")},
                                         1: {"r0": ("result", 0)}}),
                           ("joined", {1: {"r0": ("result", "map")}})):
            with self.subTest(lookup=tag):
                self.assertEqual(
                    CHECKER["_gated_store_class"](
                        consumer, facts, 1, "*(u32 *)(r0 + 0x100) = w2", 99),
                    ("reject-unresolved",))

    def test_gated_store_unlisted_map_result_refuses(self):
        """A non-allowlisted map result refuses on every offset shape.

        Only allowlisted maps clear by map identity: a named map
        outside the clean allowlist (even though it is not START)
        refuses on overlap, on a dynamic offset and on an
        out-of-range resolved total. Reverting any of the three
        arm rules to the legacy not-START test lets it skip.
        """
        consumer = consumer_of(
            "r1 = r10",
            "r2 = 0x0",
            "exit",
        )
        other = {0: {"r1": ("map", "FUTURE_ROWS")},
                 1: {"r0": ("result", 0)}}
        with self.subTest(shape="overlap"):
            self.assertEqual(
                CHECKER["_gated_store_class"](
                    consumer, other, 1, "*(u32 *)(r0 + 0x100) = w2", 99),
                ("reject-unresolved",))
        with self.subTest(shape="out-of-range"):
            self.assertEqual(
                CHECKER["_gated_store_class"](
                    consumer, other, 1, "*(u32 *)(r0 + 0x300) = w2", 99),
                ("reject-unresolved",))
        dynamic = consumer_of(
            "85 00 00 00 01 00 00 00 call 0x1",
            "r0 += r1",
            "r1 = 0x0",
            "exit",
        )
        dyn_facts = {0: {"r1": ("map", "FUTURE_ROWS")},
                     1: {"r0": ("result", 0)},
                     2: {"r0": ("result", "map")}}
        with self.subTest(shape="dynamic"):
            self.assertEqual(
                CHECKER["_gated_store_class"](
                    dynamic, dyn_facts, 2, "*(u32 *)(r0 + 0xe0) = w1", 99),
                ("reject-unresolved",))

    def test_gated_store_absent_aliased_base_refuses(self):
        """An unresolvable base aliasing another row refuses.

        The absent-base walk queries any owner (None), not the
        protected begin: a base that may hold a row distinct
        from begin still refuses, since tokens never prove
        disjointness. Reverting to a begin-scoped walk lets it
        skip.
        """
        consumer = consumer_of(
            "r6 = r7",
            "r0 = 0x0",
            "exit",
        )
        self.assertEqual(
            CHECKER["_gated_store_class"](
                consumer, {0: {"r7": ("owned", 5, 0)}}, 1,
                "*(u32 *)(r6 + 0x100) = w1", 0),
            ("reject-unresolved",))

    def test_gated_store_diluted_result_offset_refuses(self):
        """A diluted START offset overlapping +0x100 refuses.

        Lookup-result offsets resolve before the overlap
        decision: a forgotten +0x20 base plus a +0xe0
        displacement hits row +0x100 and refuses, as does a
        -0x20 base with +0x120 and a dynamic (register)
        offset. A provably disjoint resolved total skips.
        """
        consumer = consumer_of(
            "85 00 00 00 01 00 00 00 call 0x1",
            "r0 += 0x20",
            "r1 = 0x0",
            "exit",
        )
        start = {0: {"r1": ("map", "START")},
                 1: {"r0": ("result", 0)},
                 2: {"r0": ("result", "map")}}
        with self.subTest(offset="positive-overlap"):
            self.assertEqual(
                CHECKER["_gated_store_class"](
                    consumer, start, 2, "*(u32 *)(r0 + 0xe0) = w1", 99),
                ("reject-unresolved",))
        consumer_neg = consumer_of(
            "85 00 00 00 01 00 00 00 call 0x1",
            "r0 -= 0x20",
            "r1 = 0x0",
            "exit",
        )
        with self.subTest(offset="negative-overlap"):
            self.assertEqual(
                CHECKER["_gated_store_class"](
                    consumer_neg, start, 2,
                    "*(u32 *)(r0 + 0x120) = w1", 99),
                ("reject-unresolved",))
        consumer_dyn = consumer_of(
            "85 00 00 00 01 00 00 00 call 0x1",
            "r0 += r1",
            "r1 = 0x0",
            "exit",
        )
        with self.subTest(offset="dynamic"):
            self.assertEqual(
                CHECKER["_gated_store_class"](
                    consumer_dyn, start, 2,
                    "*(u32 *)(r0 + 0xe0) = w1", 99),
                ("reject-unresolved",))
        with self.subTest(offset="resolved-disjoint"):
            self.assertEqual(
                CHECKER["_gated_store_class"](
                    consumer, start, 2, "*(u32 *)(r0 + 0x40) = w1", 99),
                ("skip",))

    def test_may_hold_owned_result_rows_map_aware(self):
        """Copied/spilled/joined START results may hold owned.

        Lookup results inherit may-hold-owned through copies
        and spills unless the map is proven clean: START and
        unresolved/diluted results refuse; proven non-START
        results stay clean.
        """
        consumer = consumer_of(
            "85 00 00 00 01 00 00 00 call 0x1",
            "r6 = r0",
            "r0 = 0x0",
            "exit",
        )
        with self.subTest(shape="copied-START"):
            facts = {0: {"r1": ("map", "START")},
                     1: {"r0": ("result", 0)}}
            self.assertTrue(
                CHECKER["_may_hold_owned"](consumer, facts, "r6", 2, None))
        spilled = consumer_of(
            "85 00 00 00 01 00 00 00 call 0x1",
            "*(u64 *)(r10 - 0x8) = r0",
            "r6 = *(u64 *)(r10 - 0x8)",
            "r0 = 0x0",
            "exit",
        )
        with self.subTest(shape="spilled-START"):
            facts = {0: {"r1": ("map", "START")},
                     1: {"r0": ("result", 0)}}
            self.assertTrue(
                CHECKER["_may_hold_owned"](spilled, facts, "r6", 3, None))
        with self.subTest(shape="joined"):
            facts = {2: {"r6": ("result", "map")}}
            self.assertTrue(
                CHECKER["_may_hold_owned"](consumer, facts, "r6", 2, None))
        with self.subTest(shape="copied-clean"):
            facts = {0: {"r1": ("map", "DESCRIPTORS")},
                     1: {"r0": ("result", 0)}}
            self.assertFalse(
                CHECKER["_may_hold_owned"](consumer, facts, "r6", 2, None))
        helper_killed = consumer_of(
            "85 00 00 00 01 00 00 00 call 0x1",
            "exit",
        )
        with self.subTest(shape="absent-helper-def-START"):
            facts = {0: {"r1": ("map", "START")}}
            self.assertTrue(
                CHECKER["_may_hold_owned"](
                    helper_killed, facts, "r0", 1, None))
        with self.subTest(shape="absent-helper-def-clean"):
            facts = {0: {"r1": ("map", "DESCRIPTORS")}}
            self.assertFalse(
                CHECKER["_may_hold_owned"](
                    helper_killed, facts, "r0", 1, None))

    def test_gated_store_cross_token_overlap_refuses(self):
        """A +0x100 overlap through another token refuses.

        Call-site tokens never prove disjointness: begin and
        get share the key shape on START, so a write through
        a get-token row may hit the protected begin-token row.
        Exact-shaped, wide, and RMW overlaps all refuse; only
        row-relative disjointness skips.
        """
        consumer = consumer_of(
            "r1 = r10",
            "r2 = 0x0",
            "exit",
        )
        get = {"r7": ("owned", 200, 0)}
        for text in ("*(u32 *)(r7 + 0x100) = w1",
                     "*(u64 *)(r7 + 0x100) = r1",
                     "lock *(u32 *)(r7 + 0x100) += w1"):
            with self.subTest(text=text):
                self.assertEqual(
                    CHECKER["_gated_store_class"](
                        consumer, {1: get}, 1, text, 100),
                    ("reject-unresolved",))
        with self.subTest(text="disjoint"):
            self.assertEqual(
                CHECKER["_gated_store_class"](
                    consumer, {1: get}, 1,
                    "*(u32 *)(r7 + 0x104) = w1", 100),
                ("skip",))
        with self.subTest(text="joined-begin-present"):
            both = {"r7": ("owned", 200, 0), "r8": ("owned", 100, 0)}
            self.assertEqual(
                CHECKER["_gated_store_class"](
                    consumer, {1: both}, 1,
                    "*(u32 *)(r7 + 0x100) = w1", 100),
                ("reject-unresolved",))

    def test_provenance_tracks_alu_operands(self):
        consumer = consumer_of(
            "r1 = r10",
            "r2 = 0x0",
            "r2 += r1",
            "exit",
        )
        self.assertTrue(CHECKER["_may_hold_stack_ptr"](consumer, {}, "r2", 3))
        clean = consumer_of(
            "r1 = 0x8",
            "r2 = 0x0",
            "r2 += r1",
            "exit",
        )
        self.assertFalse(CHECKER["_may_hold_stack_ptr"](clean, {}, "r2", 3))

    def test_provenance_memoization_respects_facts_identity(self):
        """The same (reg, pc) under different facts re-analyzes."""
        consumer = consumer_of(
            "r1 = 0x0",
            "exit",
        )
        stacked = {1: {"r1": ("stack", -8)}}
        consted = {1: {"r1": ("constant", 0)}}
        self.assertTrue(CHECKER["_may_hold_stack_ptr"](consumer, stacked, "r1", 1))
        self.assertFalse(CHECKER["_may_hold_stack_ptr"](consumer, consted, "r1", 1))
        self.assertTrue(CHECKER["_may_hold_stack_ptr"](consumer, stacked, "r1", 1))

    def test_set_exclusive_scan_reports_unset_free_readers(self):
        consumer = consumer_of(
            "r1 = 0x0",
            "r1 = 0x1",
            "call 0x99",
            "exit",
            calls={2: "p11_capture_scalar"},
        )
        evidence = {"set_edges": {(0, 1)}, "set_region": {0, 1, 2}}
        self.assertEqual(
            CHECKER["set_exclusive_readers"](consumer, evidence),
            {(2, "internal", "p11_capture_scalar")})
        evidence = {"set_edges": set(), "set_region": {0, 1, 2}}
        self.assertEqual(CHECKER["set_exclusive_readers"](consumer, evidence), set())


    def test_product_refuses_alias_store_through_copied_base(self):
        """A spill slot zeroed through an r10 copy kills the proof."""
        consumer = consumer_of(
            "if r2 != 0x0 goto +0x2",
            "r9 = 0x0",
            "goto +0x1",
            "r9 = 0x1",
            "*(u64 *)(r10 - 0x8) = r9",
            "r9 &= 0x1",
            "if r9 != 0x0 goto +0x4",
            "r1 = r10",
            "r3 = 0x0",
            "*(u64 *)(r1 - 0x8) = r3",
            "r9 = *(u64 *)(r10 - 0x8)",
            "if r1 == 0x0 goto -0x6",
            "exit",
        )
        base = {"set_edges": {(0, 3)}, "unset_edges": {(0, 1)}}
        facts = consumer.facts()
        self.assertIsNone(CHECKER["_prove_diamond_product"](consumer, facts, 6, base))

    def test_product_alias_matrix(self):
        """Every alias shape resolves, widens, or refuses exactly once."""
        def diamond(extra, facts):
            lines = ["if r2 != 0x0 goto +0x2",
                     "r9 = 0x0",
                     "goto +0x1",
                     "r9 = 0x1",
                     "*(u64 *)(r10 - 0x8) = r9",
                     "r9 &= 0x1",
                     "if r9 != 0x0 goto +0x2",
                     "r9 = *(u64 *)(r10 - 0x8)",
                     "if r1 == 0x0 goto -0x4",
                     "exit"]
            lines[7:7] = extra
            # Keep the topology fixed across insertions: the diamond
            # takes to exit, the loop returns to the mask.
            last, loop = len(lines) - 1, len(lines) - 2
            lines[6] = f"if r9 != 0x0 goto +{last - 6 - 1:#x}"
            lines[loop] = f"if r1 == 0x0 goto -{loop - 5 + 1:#x}"
            consumer = consumer_of(*lines)
            dpc = 6
            return CHECKER["_prove_diamond_product"](
                consumer, facts(consumer) if callable(facts) else facts, dpc,
                {"set_edges": {(0, 3)}, "unset_edges": {(0, 1)}}) is not None
        cases = []
        # Baseline proves (real facts).
        cases.append(("baseline", [], lambda consumer: consumer.facts(), True))
        # Alias clobber through an r10 copy: facts path refuses.
        cases.append(("alias-copy-facts",
                      ["r1 = r10", "r3 = 0x0", "*(u64 *)(r1 - 0x8) = r3"],
                      lambda consumer: consumer.facts(), False))
        # Same clobber with empty facts: provenance path refuses.
        cases.append(("alias-copy-provenance",
                      ["r1 = r10", "r3 = 0x0", "*(u64 *)(r1 - 0x8) = r3"],
                      {}, False))
        # Disjoint slot through the same copy: proves.
        cases.append(("disjoint-copy",
                      ["r1 = r10", "r3 = 0x0", "*(u64 *)(r1 - 0x10) = r3"],
                      lambda consumer: consumer.facts(), True))
        # Map-domain base: disjoint, proves.
        cases.append(("map-base",
                      ["*(u64 *)(r5 + 0x0) = r3"],
                      {7: {"r5": ("map", "M"), "r3": ("constant", 1)}}, True))
        # Atomic add resolving onto the slot: refuses.
        cases.append(("atomic-hit",
                      ["r1 = r10", "lock *(u64 *)(r1 - 0x8) += r3"],
                      lambda consumer: consumer.facts(), False))
        # Atomic add resolving away from the slot: proves.
        cases.append(("atomic-miss",
                      ["r1 = r10", "lock *(u64 *)(r1 - 0x10) += r3"],
                      lambda consumer: consumer.facts(), True))
        # Compare-exchange onto the slot: refuses.
        cases.append(("cmpxchg-hit",
                      ["r1 = r10", "r0 = cmpxchg_64(r1 - 0x8, r0, r3)"],
                      lambda consumer: consumer.facts(), False))
        for name, extra, facts, proves in cases:
            with self.subTest(shape=name):
                self.assertEqual(diamond(extra, facts), proves)

    def test_mem_write_classifier_table(self):
        table = [
            ("r9 = 0x0", None),
            ("r9 = *(u64 *)(r10 - 0x8)", None),
            ("if r9 != 0x0 goto +0x1", None),
            ("call 0x1", None),
            ("*(u64 *)(r10 - 0x8) = r9", ("r10",)),
            ("*(u32 *)(r10 - 0x8) = w9", ("r10",)),
            ("*(u64 *)(r1 - 0x8) = r9", ("resolve", "1", "-", "8", 8)),
            ("*(u32 *)(r6 + 0x60) = w1", ("resolve", "6", "+", "60", 4)),
            ("lock *(u64 *)(r1 + 0x0) += r2", ("resolve", "1", "+", "0", 8)),
            ("r0 = cmpxchg_64(r9 + 0x8, r0, r2)", ("resolve", "9", "+", "8", 8)),
            ("r0 = xchg_32(r1 + 0x0, r0)", ("resolve", "1", "+", "0", 4)),
            ("r2 = atomic_fetch_or((u64 *)(r0 + 0x10), r2)",
             ("resolve", "0", "+", "10", 8)),
            ("*(u64 *)(r1 + 0x0) = ", ("unknown",)),
            ("xadd_32(r1)", ("unknown",)),
            ("lock garbage *(u64 *)(r0 + 0x0)", ("unknown",)),
            ("r9 = atomic_unknown((u64 *)(r0 + 0x68), r9)",
             ("unknown",)),
            ("r0 = notxchg_64(r6 + 0x68, r0, r9)", ("unknown",)),
            ("lock *(u64 *)(r0 + 0x0) -= r2", ("unknown",)),
            ("r9 = atomic_fetch_sub((u64 *)(r0 + 0x68), r9)",
             ("unknown",)),
            ("lock *(u64 *)(r0 + 0x0) += 0x1", ("unknown",)),
            ("r0 = cmpxchg_64(r6 + 0x68, r0)", ("unknown",)),
            ("xchg_64(r0 + 0x68, r9)", ("unknown",)),
            ("r0 = cmpxchg_64(r6 + 0x68, r0, r2, r3)",
             ("unknown",)),
            ("lock *(u64 *)(r1 + 0x0) += r2 trailing",
             ("unknown",)),
            ("r0 = cmpxchg_64(r9 + 0x8, r0, r2) junk",
             ("unknown",)),
            ("r0 = xchg_32(r1 + 0x0, r0) junk",
             ("unknown",)),
            ("r2 = atomic_fetch_or((u64 *)(r0 + 0x10), r2) junk",
             ("unknown",)),
            ("xx lock *(u64 *)(r1 + 0x0) += r2",
             ("unknown",)),
            ("xx r0 = cmpxchg_64(r9 + 0x8, r0, r2)",
             ("unknown",)),
            ("xx r0 = xchg_32(r1 + 0x0, r0)",
             ("unknown",)),
            ("xx r2 = atomic_fetch_or((u64 *)(r0 + 0x10), r2)",
             ("unknown",)),
            ("r2 = atomic_fetch_or((u64 *)(r0 + 0x10))",
             ("unknown",)),
            ("r2 = atomic_fetch_or((u64 *)(r0 + 0x10), r2, r3)",
             ("unknown",)),
            ("r0 = xchg_32(r1 + 0x0, r0, r9)",
             ("unknown",)),
            ("cmpxchg_64(r6 + 0x68, r0, r1)",
             ("unknown",)),
            ("r0 = xchg_32(r1 + 0x0)", ("unknown",)),
            ("lock *(u64 *)(r1 + 0x0) +=", ("unknown",)),
            ("r2 = atomic_fetch_min((u64 *)(r0 + 0x10), r2)",
             ("unknown",)),
            ("r2 = atomic_fetch_max((u64 *)(r0 + 0x10), r2)",
             ("unknown",)),
            ("r2 = atomic_min((u64 *)(r0 + 0x10), r2)",
             ("unknown",)),
            ("r2 = atomic_max((u64 *)(r0 + 0x10), r2)",
             ("unknown",)),
            ("r2 = atomic_nand((u64 *)(r0 + 0x10), r2)",
             ("unknown",)),
            ("r2 = atomic_add((u64 *)(r0 + 0x10), r2)",
             ("unknown",)),
            ("lock *(u64 *)(r1 + 0x0) &= r2",
             ("resolve", "1", "+", "0", 8)),
            ("lock *(u64 *)(r1 + 0x0) |= r2",
             ("resolve", "1", "+", "0", 8)),
            ("lock *(u64 *)(r1 + 0x0) ^= r2",
             ("resolve", "1", "+", "0", 8)),
            ("r2 = atomic_fetch_add((u64 *)(r0 + 0x10), r2)",
             ("resolve", "0", "+", "10", 8)),
            ("r2 = atomic_fetch_and((u64 *)(r0 + 0x10), r2)",
             ("resolve", "0", "+", "10", 8)),
            ("r2 = atomic_fetch_xor((u64 *)(r0 + 0x10), r2)",
             ("resolve", "0", "+", "10", 8)),
        ]
        for text, want in table:
            with self.subTest(text=text):
                self.assertEqual(CHECKER["_product_mem_write"](text), want)

    def test_transfer_mem_write_table(self):
        table = [
            ("r9 = 0x0", None),
            ("r9 = *(u64 *)(r10 - 0x8)", None),
            ("if r9 != 0x0 goto +0x1", None),
            ("call 0x1", None),
            ("*(u64 *)(r10 - 0x8) = r9",
             ("store", "64", "10", "-", "8", "r9")),
            ("*(u32 *)(r10 - 0x8) = w9",
             ("store", "32", "10", "-", "8", "w9")),
            ("*(u64 *)(r1 - 0x8) = r9",
             ("store", "64", "1", "-", "8", "r9")),
            ("*(u32 *)(r6 + 0x60) = w1",
             ("store", "32", "6", "+", "60", "w1")),
            ("lock *(u64 *)(r1 + 0x0) += r2",
             ("atomic", "64", "1", "+", "0", None)),
            ("r0 = cmpxchg_64(r9 + 0x8, r0, r2)",
             ("atomic", "64", "9", "+", "8", "r0")),
            ("r0 = xchg_32(r1 + 0x0, r0)",
             ("atomic", "32", "1", "+", "0", "r0")),
            ("r2 = atomic_fetch_or((u64 *)(r0 + 0x10), r2)",
             ("atomic", "64", "0", "+", "10", "r2")),
            ("*(u64 *)(r1 + 0x0) = ", ("unknown", None)),
            ("xadd_32(r1)", ("unknown", None)),
            ("r0 = xadd_32(r1)", ("unknown", "r0")),
            ("*(u64 *)(r1 + 0x0)", ("unknown", None)),
            ("lock garbage", ("unknown", None)),
            ("lock garbage *(u64 *)(r0 + 0x0)", ("unknown", None)),
            ("r9 = atomic_unknown((u64 *)(r0 + 0x68), r9)",
             ("unknown", "r9")),
            ("r0 = notxchg_64(r6 + 0x68, r0, r9)",
             ("unknown", "r0")),
            ("lock *(u64 *)(r0 + 0x0) -= r2", ("unknown", None)),
            ("r9 = atomic_fetch_sub((u64 *)(r0 + 0x68), r9)",
             ("unknown", "r9")),
            ("lock *(u64 *)(r0 + 0x0) += 0x1", ("unknown", None)),
            ("r0 = cmpxchg_64(r6 + 0x68, r0)", ("unknown", "r0")),
            ("xchg_64(r0 + 0x68, r9)", ("unknown", None)),
            ("r0 = cmpxchg_64(r6 + 0x68, r0, r2, r3)",
             ("unknown", "r0")),
            ("lock *(u64 *)(r1 + 0x0) += r2 trailing",
             ("unknown", None)),
            ("r0 = cmpxchg_64(r9 + 0x8, r0, r2) junk",
             ("unknown", "r0")),
            ("r0 = xchg_32(r1 + 0x0, r0) junk",
             ("unknown", "r0")),
            ("r2 = atomic_fetch_or((u64 *)(r0 + 0x10), r2) junk",
             ("unknown", "r2")),
            ("xx lock *(u64 *)(r1 + 0x0) += r2",
             ("unknown", None)),
            ("xx r0 = cmpxchg_64(r9 + 0x8, r0, r2)",
             ("unknown", None)),
            ("xx r0 = xchg_32(r1 + 0x0, r0)",
             ("unknown", None)),
            ("xx r2 = atomic_fetch_or((u64 *)(r0 + 0x10), r2)",
             ("unknown", None)),
            ("r2 = atomic_fetch_or((u64 *)(r0 + 0x10))",
             ("unknown", "r2")),
            ("r2 = atomic_fetch_or((u64 *)(r0 + 0x10), r2, r3)",
             ("unknown", "r2")),
            ("r0 = xchg_32(r1 + 0x0, r0, r9)",
             ("unknown", "r0")),
            ("cmpxchg_64(r6 + 0x68, r0, r1)",
             ("unknown", None)),
            ("r0 = xchg_32(r1 + 0x0)", ("unknown", "r0")),
            ("lock *(u64 *)(r1 + 0x0) +=", ("unknown", None)),
            ("r2 = atomic_fetch_min((u64 *)(r0 + 0x10), r2)",
             ("unknown", "r2")),
            ("r2 = atomic_fetch_max((u64 *)(r0 + 0x10), r2)",
             ("unknown", "r2")),
            ("r2 = atomic_min((u64 *)(r0 + 0x10), r2)",
             ("unknown", "r2")),
            ("r2 = atomic_max((u64 *)(r0 + 0x10), r2)",
             ("unknown", "r2")),
            ("r2 = atomic_nand((u64 *)(r0 + 0x10), r2)",
             ("unknown", "r2")),
            ("r2 = atomic_add((u64 *)(r0 + 0x10), r2)",
             ("unknown", "r2")),
            ("lock *(u64 *)(r1 + 0x0) &= r2",
             ("atomic", "64", "1", "+", "0", None)),
            ("lock *(u64 *)(r1 + 0x0) |= r2",
             ("atomic", "64", "1", "+", "0", None)),
            ("lock *(u64 *)(r1 + 0x0) ^= r2",
             ("atomic", "64", "1", "+", "0", None)),
            ("r2 = atomic_fetch_add((u64 *)(r0 + 0x10), r2)",
             ("atomic", "64", "0", "+", "10", "r2")),
            ("r2 = atomic_fetch_and((u64 *)(r0 + 0x10), r2)",
             ("atomic", "64", "0", "+", "10", "r2")),
            ("r2 = atomic_fetch_xor((u64 *)(r0 + 0x10), r2)",
             ("atomic", "64", "0", "+", "10", "r2")),
        ]
        for text, want in table:
            with self.subTest(text=text):
                self.assertEqual(CHECKER["_transfer_mem_write"](text), want)

    def test_base_resolver_table(self):
        consumer = consumer_of("r1 = r10", "exit")
        table = [
            ({"r1": ("stack", -8)}, ("stack", -8)),
            ({"r1": ("stack", 0)}, ("stack", 0)),
            ({"r1": ("owned", 9, 0)}, ("disjoint",)),
            ({"r1": ("map", "M")}, ("disjoint",)),
            ({"r1": ("constant", 0)}, ("disjoint",)),
            ({"r1": ("result", "map")}, ("disjoint",)),
            ({"r1": ("result", 0)}, ("disjoint",)),
            ({}, ("unknown",)),
        ]
        for state, want in table:
            with self.subTest(state=state):
                facts = {1: state} if state else {}
                # pc 1 is `exit`: absent facts search reaching defs;
                # r1 = r10 at pc 0 is r10-derived, so {} refuses.
                self.assertEqual(
                    CHECKER["_resolve_mem_base"](consumer, facts, "1", 1), want)


    def test_lastwrite_spill_joins_same_source_alias(self):
        """A non-r10 store onto the slot joins the reaching set."""
        consumer = consumer_of(
            "if r2 != 0x0 goto +0x2",
            "r8 = 0x0",
            "goto +0x1",
            "r8 = 0x1",
            "*(u64 *)(r10 - 0x8) = r8",
            "r1 = r10",
            "*(u64 *)(r1 - 0x8) = r8",
            "r9 = *(u64 *)(r10 - 0x8)",
            "r9 &= 0x1",
            "if r9 != 0x0 goto +0x1",
            "exit",
            "exit",
        )
        base = {"set_edges": {(0, 3)}, "unset_edges": {(0, 1)}}
        facts = consumer.facts()
        proven = CHECKER["_prove_diamond_lastwrite"](
            consumer, facts, 9, base, lastwrite_index(consumer))
        self.assertEqual(proven["selector"], "r8")

    def test_lastwrite_spill_refuses_split_source_alias(self):
        consumer = consumer_of(
            "if r2 != 0x0 goto +0x3",
            "r8 = 0x0",
            "*(u64 *)(r10 - 0x8) = r8",
            "goto +0x4",
            "r8 = 0x1",
            "r7 = 0x1",
            "r1 = r10",
            "*(u64 *)(r1 - 0x8) = r7",
            "r9 = *(u64 *)(r10 - 0x8)",
            "r9 &= 0x1",
            "if r9 != 0x0 goto +0x1",
            "exit",
            "exit",
        )
        base = {"set_edges": {(0, 4)}, "unset_edges": {(0, 1)}}
        facts = consumer.facts()
        self.assertIsNone(CHECKER["_prove_diamond_lastwrite"](
            consumer, facts, 10, base, lastwrite_index(consumer)))

    def test_lastwrite_spill_refuses_partial_alias_overlap(self):
        consumer = consumer_of(
            "if r2 != 0x0 goto +0x2",
            "r8 = 0x0",
            "goto +0x1",
            "r8 = 0x1",
            "*(u64 *)(r10 - 0x8) = r8",
            "r1 = r10",
            "*(u32 *)(r1 - 0x8) = w7",
            "r9 = *(u64 *)(r10 - 0x8)",
            "r9 &= 0x1",
            "if r9 != 0x0 goto +0x1",
            "exit",
            "exit",
        )
        base = {"set_edges": {(0, 3)}, "unset_edges": {(0, 1)}}
        facts = consumer.facts()
        self.assertIsNone(CHECKER["_prove_diamond_lastwrite"](
            consumer, facts, 9, base, lastwrite_index(consumer)))

    def test_lastwrite_spill_ignores_disjoint_alias(self):
        consumer = consumer_of(
            "if r2 != 0x0 goto +0x2",
            "r8 = 0x0",
            "goto +0x1",
            "r8 = 0x1",
            "*(u64 *)(r10 - 0x8) = r8",
            "r1 = r10",
            "*(u64 *)(r1 - 0x10) = r7",
            "r9 = *(u64 *)(r10 - 0x8)",
            "r9 &= 0x1",
            "if r9 != 0x0 goto +0x1",
            "exit",
            "exit",
        )
        base = {"set_edges": {(0, 3)}, "unset_edges": {(0, 1)}}
        facts = consumer.facts()
        proven = CHECKER["_prove_diamond_lastwrite"](
            consumer, facts, 9, base, lastwrite_index(consumer))
        self.assertEqual(proven["selector"], "r8")

    def test_producer_refuses_neither_arm_bypass_write(self):
        """A reaching const outside both diamond arms fails the proof."""
        consumer = consumer_of(
            "call 0x99",
            "if r2 != 0x0 goto +0x5",
            "if r9 != 0x0 goto +0x2",
            "r9 = 0x0",
            "goto +0x1",
            "r9 = 0x100",
            "goto +0x1",
            "w9 = 0x0",
            "*(u32 *)(r7 + 0x100) = w9",
            "exit",
            calls={0: "x_p11_owner_start_begin"},
        )
        ident = ("uprobe", "synth")
        facts = {
            0: {"r1": ("stack", -64),
                ("stack", -64, 8): ("pid_tgid", ident),
                ("stack", -56, 4): ("low", ident),
                ("stack", -52, 4): ("constant", 0)},
            8: {"r7": ("owned", 0, 0), "r9": ("finite", frozenset({0, 0x100}))},
        }
        evidence = {"diamonds": {2: {"diamond": 2, "selector": "r9",
                                     "set_edge": 5, "unset_edge": 3}}}
        with self.assertRaisesRegex(RuntimeError, "producer join is switch-gated"):
            CHECKER["producer_store_contract"](None, consumer, facts, ident, evidence)

    def test_producer_accepts_pre_diamond_const(self):
        """A pre-diamond const flowing through proves via the pre-value."""
        consumer = consumer_of(
            "call 0x99",
            "r9 = 0x100",
            "if r9 != 0x0 goto +0x2",
            "r9 = 0x0",
            "goto +0x1",
            "goto +0x0",
            "*(u32 *)(r7 + 0x100) = w9",
            "exit",
            calls={0: "x_p11_owner_start_begin"},
        )
        ident = ("uprobe", "synth")
        facts = {
            0: {"r1": ("stack", -64),
                ("stack", -64, 8): ("pid_tgid", ident),
                ("stack", -56, 4): ("low", ident),
                ("stack", -52, 4): ("constant", 0)},
            2: {"r9": ("constant", 0x100)},
            6: {"r7": ("owned", 0, 0), "r9": ("finite", frozenset({0, 0x100}))},
        }
        evidence = {"diamonds": {2: {"diamond": 2, "selector": "r9",
                                     "set_edge": 5, "unset_edge": 3}}}
        report = CHECKER["producer_store_contract"](None, consumer, facts, ident, evidence)
        self.assertEqual(report["producer_diamonds"][6]["diamond"], 2)
        self.assertTrue(report["producer_diamonds"][6]["correlated"])

    def test_producer_accepts_diamond_only_arms(self):
        """Same shape without the bypass write proves (control)."""
        consumer = consumer_of(
            "call 0x99",
            "if r2 != 0x0 goto +0x5",
            "if r9 != 0x0 goto +0x2",
            "r9 = 0x0",
            "goto +0x1",
            "r9 = 0x100",
            "goto +0x1",
            "r2 = 0x0",
            "*(u32 *)(r7 + 0x100) = w9",
            "exit",
            calls={0: "x_p11_owner_start_begin"},
        )
        ident = ("uprobe", "synth")
        facts = {
            0: {"r1": ("stack", -64),
                ("stack", -64, 8): ("pid_tgid", ident),
                ("stack", -56, 4): ("low", ident),
                ("stack", -52, 4): ("constant", 0)},
            8: {"r7": ("owned", 0, 0), "r9": ("finite", frozenset({0, 0x100}))},
        }
        evidence = {"diamonds": {2: {"diamond": 2, "selector": "r9",
                                     "set_edge": 5, "unset_edge": 3}}}
        report = CHECKER["producer_store_contract"](None, consumer, facts, ident, evidence)
        self.assertEqual(report["producer_diamonds"][8]["diamond"], 2)
        self.assertTrue(report["producer_diamonds"][8]["correlated"])

    def test_producer_refuses_ambiguous_both_arm_write(self):
        """A reaching const inside both arms fails the proof."""
        consumer = consumer_of(
            "call 0x99",
            "if r2 != 0x0 goto +0x2",
            "r9 = 0x0",
            "goto +0x1",
            "r9 = 0x100",
            "r9 = 0x0",
            "*(u32 *)(r7 + 0x100) = w9",
            "exit",
            calls={0: "x_p11_owner_start_begin"},
        )
        ident = ("uprobe", "synth")
        facts = {
            0: {"r1": ("stack", -64),
                ("stack", -64, 8): ("pid_tgid", ident),
                ("stack", -56, 4): ("low", ident),
                ("stack", -52, 4): ("constant", 0)},
            6: {"r7": ("owned", 0, 0), "r9": ("finite", frozenset({0, 0x100}))},
        }
        evidence = {"diamonds": {1: {"diamond": 1, "selector": "r9",
                                     "set_edge": 4, "unset_edge": 2}}}
        with self.assertRaisesRegex(RuntimeError, "producer join is switch-gated"):
            CHECKER["producer_store_contract"](None, consumer, facts, ident, evidence)

    def test_product_top_store_memory_half_is_load_bearing(self):
        """A cmpxchg widening the slot refuses even after r0 recovers."""
        consumer = consumer_of(
            "if r2 != 0x0 goto +0x2",
            "r0 = 0x0",
            "goto +0x1",
            "r0 = 0x1",
            "*(u64 *)(r10 - 0x8) = r0",
            "r1 = r10",
            "r0 = cmpxchg_64(r1 - 0x8, r0, r3)",
            "r0 = *(u64 *)(r10 - 0x8)",
            "r0 &= 0x1",
            "if r0 != 0x0 goto +0x1",
            "exit",
            "exit",
        )
        base = {"set_edges": {(0, 3)}, "unset_edges": {(0, 1)}}
        facts = consumer.facts()
        self.assertIsNone(CHECKER["_prove_diamond_product"](consumer, facts, 9, base))

    def test_stack_walk_skips_untainted_listed_call(self):
        """A listed untainted return cannot address the caller frame."""
        consumer = consumer_of(
            "r1 = r10",
            "call -0x1",
            "r8 = r0",
            "exit",
            calls={1: "synth_reader"},
        )
        facts = {}
        real = CHECKER["_may_hold_stack_ptr"].__globals__
        old = real["_CALLEE_RETURN_TAINT"]
        real["_CALLEE_RETURN_TAINT"] = {"synth_reader": False}
        try:
            self.assertFalse(CHECKER["_may_hold_stack_ptr"](consumer, facts, "r8", 3))
        finally:
            real["_CALLEE_RETURN_TAINT"] = old

    def test_stack_walk_reaches_through_tainted_listed_call(self):
        """A listed tainted return still propagates frame taint."""
        consumer = consumer_of(
            "r1 = r10",
            "call -0x1",
            "r8 = r0",
            "exit",
            calls={1: "synth_passthru"},
        )
        facts = {}
        real = CHECKER["_may_hold_stack_ptr"].__globals__
        old = real["_CALLEE_RETURN_TAINT"]
        real["_CALLEE_RETURN_TAINT"] = {"synth_passthru": True}
        try:
            self.assertTrue(CHECKER["_may_hold_stack_ptr"](consumer, facts, "r8", 3))
        finally:
            real["_CALLEE_RETURN_TAINT"] = old

    def test_owned_walk_flags_joined_owner_rows(self):
        """A join of two owner rows is unresolved for either begin.

        Devin #2 countermodel shape: one path returns the queried
        row from begin, the other a different row from get; the
        joined base has no must-fact but may be the queried row.
        """
        consumer = consumer_of(
            "call -0x1",
            "if r9 != 0x0 goto +0x2",
            "call -0x1",
            "goto +0x0",
            "r8 = r0",
            "*(u32 *)(r8 + 0x100) = w1",
            "exit",
            calls={0: "p11_owner_start_begin", 2: "p11_owner_start_get"},
        )
        facts = {}
        self.assertTrue(CHECKER["_may_hold_owned"](consumer, facts, "r8", 5, 0))
        self.assertTrue(CHECKER["_may_hold_owned"](consumer, facts, "r8", 5, None))
        self.assertEqual(
            CHECKER["_gated_store_class"](consumer, facts, 5, consumer.text[5], 0),
            ("reject-unresolved",))
        self.assertEqual(
            CHECKER["_gated_store_class"](consumer, facts, 5, consumer.text[5], None),
            ("reject-unresolved",))

    def test_owned_walk_flags_unlisted_call_result(self):
        """An unlisted call result may manufacture an owner row."""
        consumer = consumer_of(
            "r1 = r7",
            "call -0x1",
            "r8 = r0",
            "exit",
            calls={1: "synth_wrapper"},
        )
        facts = {1: {"r1": ("constant", 0)}}
        real = CHECKER["_may_hold_owned"].__globals__
        old = real["_CALLEE_RETURN_OWNER"]
        real["_CALLEE_RETURN_OWNER"] = {}
        try:
            self.assertTrue(CHECKER["_may_hold_owned"](consumer, facts, "r8", 3, 42))
        finally:
            real["_CALLEE_RETURN_OWNER"] = old

    def test_owned_offset_present_fact_decides(self):
        """A present owned fact resolves its offset without walking."""
        consumer = consumer_of(
            "r4 = r7",
            "call -0x1",
            "exit",
            calls={1: "synth_writer"},
        )
        self.assertEqual(
            CHECKER["_owned_arg_offset_single_step"](consumer, {1: {"r4": ("owned", 9, 0x40)}}, "r4", 1),
            ("owned", 0x40))
        self.assertEqual(
            CHECKER["_owned_arg_offset_single_step"](consumer, {1: {"r4": ("stack", -8)}}, "r4", 1),
            ("disjoint",))

    def test_owned_offset_single_alu_step_composes(self):
        """One `+=` def plus a present pre-fact yields the offset."""
        consumer = consumer_of(
            "r4 += 0x40",
            "call -0x1",
            "exit",
            calls={1: "synth_writer"},
        )
        facts = {0: {"r4": ("owned", 9, 0)}}
        self.assertEqual(
            CHECKER["_owned_arg_offset_single_step"](consumer, facts, "r4", 1),
            ("owned", 0x40))

    def test_owned_offset_single_mov_propagates(self):
        """One mov def plus a present source fact yields its offset."""
        consumer = consumer_of(
            "r4 = r6",
            "call -0x1",
            "exit",
            calls={1: "synth_writer"},
        )
        facts = {0: {"r6": ("owned", 9, 0x60)}}
        self.assertEqual(
            CHECKER["_owned_arg_offset_single_step"](consumer, facts, "r4", 1),
            ("owned", 0x60))

    def test_owned_offset_multi_def_is_unknown(self):
        """Two reaching defs fail closed instead of joining."""
        consumer = consumer_of(
            "r4 = r6",
            "if r9 != 0x0 goto +0x1",
            "r4 = r7",
            "call -0x1",
            "exit",
            calls={3: "synth_writer"},
        )
        facts = {0: {"r6": ("owned", 9, 0x40)}, 2: {"r7": ("owned", 9, 0x40)}}
        self.assertEqual(
            CHECKER["_owned_arg_offset_single_step"](consumer, facts, "r4", 3),
            ("unknown",))

    def test_owned_offset_absent_pre_is_unknown(self):
        """A def without a present pre-fact fails closed."""
        consumer = consumer_of(
            "r4 += 0x40",
            "call -0x1",
            "exit",
            calls={1: "synth_writer"},
        )
        self.assertEqual(
            CHECKER["_owned_arg_offset_single_step"](consumer, {}, "r4", 1),
            ("unknown",))

    def test_bit8_shape_good_triple_preserves(self):
        """load/or/store on the gated word preserves bit 8."""
        consumer = consumer_of(
            "w1 = *(u32 *)(r6 + 0x100)",
            "r1 |= 0x10",
            "*(u32 *)(r6 + 0x100) = w1",
            "exit",
        )
        self.assertTrue(CHECKER["_bit8_shape_holds"](consumer, 2))

    def test_bit8_shape_const_assign_kills(self):
        """Devin #1 mutant shape (overwrite) does not preserve."""
        consumer = consumer_of(
            "w1 = *(u32 *)(r6 + 0x100)",
            "w1 = 0x10",
            "*(u32 *)(r6 + 0x100) = w1",
            "exit",
        )
        self.assertFalse(CHECKER["_bit8_shape_holds"](consumer, 2))

    def test_bit8_shape_table_distinguishes_ops(self):
        """OR/AND preserve by the bit-8 mask bit; XOR/ADD never do."""
        good_or = consumer_of(
            "w1 = *(u32 *)(r6 + 0x100)",
            "r1 |= 0x10",
            "*(u32 *)(r6 + 0x100) = w1",
            "exit",
        )
        self.assertTrue(CHECKER["_bit8_shape_holds"](good_or, 2))
        bad_or = consumer_of(
            "w1 = *(u32 *)(r6 + 0x100)",
            "r1 |= 0x100",
            "*(u32 *)(r6 + 0x100) = w1",
            "exit",
        )
        self.assertFalse(CHECKER["_bit8_shape_holds"](bad_or, 2))
        good_and = consumer_of(
            "w1 = *(u32 *)(r6 + 0x100)",
            "r1 &= 0xffffff00",
            "*(u32 *)(r6 + 0x100) = w1",
            "exit",
        )
        self.assertTrue(CHECKER["_bit8_shape_holds"](good_and, 2))
        bad_and = consumer_of(
            "w1 = *(u32 *)(r6 + 0x100)",
            "r1 &= 0xff",
            "*(u32 *)(r6 + 0x100) = w1",
            "exit",
        )
        self.assertFalse(CHECKER["_bit8_shape_holds"](bad_and, 2))
        xor = consumer_of(
            "w1 = *(u32 *)(r6 + 0x100)",
            "r1 ^= 0x10",
            "*(u32 *)(r6 + 0x100) = w1",
            "exit",
        )
        self.assertFalse(CHECKER["_bit8_shape_holds"](xor, 2))
        add = consumer_of(
            "w1 = *(u32 *)(r6 + 0x100)",
            "r1 += 0x10",
            "*(u32 *)(r6 + 0x100) = w1",
            "exit",
        )
        self.assertFalse(CHECKER["_bit8_shape_holds"](add, 2))

    def test_bit8_shape_rejects_broken_chains(self):
        """Base motion, calls, branches and jumps-in break the shape."""
        base_move = consumer_of(
            "w1 = *(u32 *)(r6 + 0x100)",
            "r6 += 0x8",
            "r1 |= 0x10",
            "*(u32 *)(r6 + 0x100) = w1",
            "exit",
        )
        self.assertFalse(CHECKER["_bit8_shape_holds"](base_move, 3))
        call_mid = consumer_of(
            "w1 = *(u32 *)(r6 + 0x100)",
            "call -0x1",
            "r1 |= 0x10",
            "*(u32 *)(r6 + 0x100) = w1",
            "exit",
            calls={1: "synth_noop"},
        )
        self.assertFalse(CHECKER["_bit8_shape_holds"](call_mid, 3))
        branch_mid = consumer_of(
            "w1 = *(u32 *)(r6 + 0x100)",
            "if r9 != 0x0 goto +0x1",
            "r1 |= 0x10",
            "*(u32 *)(r6 + 0x100) = w1",
            "exit",
        )
        self.assertFalse(CHECKER["_bit8_shape_holds"](branch_mid, 3))
        jump_in = consumer_of(
            "goto +0x2",
            "w1 = *(u32 *)(r6 + 0x100)",
            "r1 |= 0x10",
            "*(u32 *)(r6 + 0x100) = w1",
            "exit",
        )
        self.assertFalse(CHECKER["_bit8_shape_holds"](jump_in, 3))

    def test_bit8_shape_vacuous_off_bit(self):
        """Stores missing bit 8's byte preserve vacuously."""
        narrow = consumer_of(
            "w1 = 0x5",
            "*(u8 *)(r6 + 0x100) = w1",
            "exit",
        )
        self.assertTrue(CHECKER["_bit8_shape_holds"](narrow, 1))
        byte1 = consumer_of(
            "w1 = *(u8 *)(r6 + 0x101)",
            "r1 |= 0x2",
            "*(u8 *)(r6 + 0x101) = w1",
            "exit",
        )
        self.assertTrue(CHECKER["_bit8_shape_holds"](byte1, 2))
        byte1_bad = consumer_of(
            "w1 = *(u8 *)(r6 + 0x101)",
            "r1 |= 0x1",
            "*(u8 *)(r6 + 0x101) = w1",
            "exit",
        )
        self.assertFalse(CHECKER["_bit8_shape_holds"](byte1_bad, 2))

    def test_result_offset_present_exact_base_decides(self):
        """A present precise result fact is its lookup base plus zero."""
        consumer = consumer_of(
            "r1 = r7",
            "call -0x1",
            "exit",
            calls={1: "synth_writer"},
        )
        self.assertEqual(
            CHECKER["_result_offset_single_step"](consumer, {1: {"r1": ("result", 42)}}, "r1", 1),
            ("result", 42, 0))

    def test_result_offset_single_alu_step_composes(self):
        """One `+=` def over a precise pre-fact yields its offset."""
        consumer = consumer_of(
            "r1 += 0x20",
            "call -0x1",
            "exit",
            calls={1: "synth_writer"},
        )
        facts = {0: {"r1": ("result", 42)}}
        self.assertEqual(
            CHECKER["_result_offset_single_step"](consumer, facts, "r1", 1),
            ("result", 42, 0x20))

    def test_result_offset_single_mov_propagates(self):
        """One mov def over a precise source fact yields base zero."""
        consumer = consumer_of(
            "r1 = r9",
            "call -0x1",
            "exit",
            calls={1: "synth_writer"},
        )
        facts = {0: {"r9": ("result", 42)}}
        self.assertEqual(
            CHECKER["_result_offset_single_step"](consumer, facts, "r1", 1),
            ("result", 42, 0))

    def test_result_offset_lookup_def_is_exact(self):
        """A single helper-lookup def is its own exact base."""
        consumer = consumer_of(
            "85 00 00 00 01 00 00 00 call 0x1",
            "if r0 == 0x0 goto +0x0",
            "exit",
        )
        self.assertEqual(
            CHECKER["_result_offset_single_step"](consumer, {}, "r0", 1),
            ("result", 0, 0))

    def test_result_offset_diluted_fact_walks(self):
        """A diluted present fact re-resolves through its single def."""
        consumer = consumer_of(
            "r1 += 0x20",
            "call -0x1",
            "exit",
            calls={1: "synth_writer"},
        )
        facts = {0: {"r1": ("result", 42)}, 1: {"r1": ("result", "map")}}
        self.assertEqual(
            CHECKER["_result_offset_single_step"](consumer, facts, "r1", 1),
            ("result", 42, 0x20))

    def test_result_offset_multi_def_is_unknown(self):
        """Two reaching defs fail closed instead of joining."""
        consumer = consumer_of(
            "r1 = r6",
            "if r9 != 0x0 goto +0x1",
            "r1 = r7",
            "call -0x1",
            "exit",
            calls={3: "synth_writer"},
        )
        facts = {0: {"r6": ("result", 42)}, 2: {"r7": ("result", 42)}}
        self.assertEqual(
            CHECKER["_result_offset_single_step"](consumer, facts, "r1", 3),
            ("unknown",))

    def test_result_offset_absent_pre_is_unknown(self):
        """A def without a present pre-fact fails closed."""
        consumer = consumer_of(
            "r1 += 0x20",
            "call -0x1",
            "exit",
            calls={1: "synth_writer"},
        )
        self.assertEqual(
            CHECKER["_result_offset_single_step"](consumer, {}, "r1", 1),
            ("unknown",))

    def test_result_offset_diluted_pre_is_unknown(self):
        """A `+=` over a joined pre-fact fails closed (one level)."""
        consumer = consumer_of(
            "r1 += 0x8",
            "call -0x1",
            "exit",
            calls={1: "synth_writer"},
        )
        facts = {0: {"r1": ("result", "map")}}
        self.assertEqual(
            CHECKER["_result_offset_single_step"](consumer, facts, "r1", 1),
            ("unknown",))

    def test_result_offset_non_lookup_call_is_unknown(self):
        """A non-lookup call def fails closed."""
        consumer = consumer_of(
            "85 00 00 00 05 00 00 00 call 0x5",
            "call -0x1",
            "exit",
            calls={1: "synth_writer"},
        )
        self.assertEqual(
            CHECKER["_result_offset_single_step"](consumer, {}, "r0", 1),
            ("unknown",))

    def test_result_offset_present_other_is_unknown(self):
        """A present non-result fact is not a result base."""
        consumer = consumer_of(
            "r1 = r7",
            "call -0x1",
            "exit",
            calls={1: "synth_writer"},
        )
        self.assertEqual(
            CHECKER["_result_offset_single_step"](consumer, {1: {"r1": ("stack", -8)}}, "r1", 1),
            ("unknown",))

    def test_stack_rooted_present_fact_decides(self):
        """A present stack fact is rooted; anything else is unknown."""
        consumer = consumer_of(
            "r3 = r7",
            "call -0x1",
            "exit",
            calls={1: "synth_writer"},
        )
        self.assertEqual(
            CHECKER["_stack_rooted_single_step"](consumer, {1: {"r3": ("stack", -16)}}, "r3", 1),
            ("stack-rooted",))
        self.assertEqual(
            CHECKER["_stack_rooted_single_step"](consumer, {1: {"r3": ("result", 9)}}, "r3", 1),
            ("unknown",))

    def test_stack_rooted_dynamic_alu_over_stack_pre(self):
        """Dynamic `+=` over a stack pre-fact stays rooted (verifier-bounded)."""
        consumer = consumer_of(
            "r3 += r2",
            "call -0x1",
            "exit",
            calls={1: "synth_writer"},
        )
        facts = {0: {"r3": ("stack", -16)}}
        self.assertEqual(
            CHECKER["_stack_rooted_single_step"](consumer, facts, "r3", 1),
            ("stack-rooted",))

    def test_stack_rooted_mov_from_r10(self):
        """A mov from r10 roots through the seeded stack fact."""
        consumer = consumer_of(
            "r3 = r10",
            "call -0x1",
            "exit",
            calls={1: "synth_writer"},
        )
        facts = {0: {"r10": ("stack", 0)}}
        self.assertEqual(
            CHECKER["_stack_rooted_single_step"](consumer, facts, "r3", 1),
            ("stack-rooted",))

    def test_stack_rooted_multi_def_is_unknown(self):
        """Two reaching defs fail closed instead of joining."""
        consumer = consumer_of(
            "r3 = r10",
            "if r9 != 0x0 goto +0x1",
            "r3 = r7",
            "call -0x1",
            "exit",
            calls={3: "synth_writer"},
        )
        facts = {0: {"r10": ("stack", 0)}}
        self.assertEqual(
            CHECKER["_stack_rooted_single_step"](consumer, facts, "r3", 3),
            ("unknown",))

    def test_stack_rooted_absent_pre_is_unknown(self):
        """A def without a present pre-fact fails closed."""
        consumer = consumer_of(
            "r3 += r2",
            "call -0x1",
            "exit",
            calls={1: "synth_writer"},
        )
        self.assertEqual(
            CHECKER["_stack_rooted_single_step"](consumer, {}, "r3", 1),
            ("unknown",))

    def test_stack_rooted_load_def_is_unknown(self):
        """A loaded value is not r10-derived."""
        consumer = consumer_of(
            "r3 = *(u64 *)(r10 - 0x38)",
            "call -0x1",
            "exit",
            calls={1: "synth_writer"},
        )
        self.assertEqual(
            CHECKER["_stack_rooted_single_step"](consumer, {}, "r3", 1),
            ("unknown",))

    def test_classify_present_result_miss_is_clean(self):
        """A small-offset store through a lookup result misses."""
        consumer = consumer_of(
            "85 00 00 00 01 00 00 00 call 0x1",
            "lock *(u64 *)(r0 + 0x10) += r1",
            "exit",
        )
        facts = {1: {"r0": ("result", 0)}}
        verdict, _ = CHECKER["_classify_base"](consumer, facts, "r0", 1, 8, 0x10, {})
        self.assertEqual(verdict, "clean")

    def test_classify_present_result_overlap_map_gate(self):
        """An overlapping store clears only on a non-START map."""
        consumer = consumer_of(
            "85 00 00 00 01 00 00 00 call 0x1",
            "r1 = 0x0",
            "*(u32 *)(r0 + 0x100) = w1",
            "exit",
        )
        for site_map, want in (("EVIDENCE", "clean"), ("START", "gated"), (".maps", "gated")):
            facts = {0: {"r1": ("map", site_map)}, 2: {"r0": ("result", 0)}}
            verdict, _ = CHECKER["_classify_base"](consumer, facts, "r0", 2, 4, 0x100, {})
            self.assertEqual(verdict, want, site_map)

    def test_classify_present_stack_and_owned(self):
        """Stack clears; owned clears on miss and gates on overlap."""
        consumer = consumer_of(
            "r6 = r10",
            "*(u64 *)(r6 + 0x0) = r0",
            "exit",
        )
        facts = {1: {"r6": ("stack", 0)}}
        verdict, _ = CHECKER["_classify_base"](consumer, facts, "r6", 1, 8, 0, {})
        self.assertEqual(verdict, "clean")
        consumer = consumer_of(
            "r6 = r10",
            "*(u32 *)(r6 + 0x100) = w0",
            "exit",
        )
        facts = {1: {"r6": ("owned", 9, 0)}}
        verdict, _ = CHECKER["_classify_base"](consumer, facts, "r6", 1, 4, 0x100, {})
        self.assertEqual(verdict, "gated")
        consumer = consumer_of(
            "r6 = r10",
            "*(u32 *)(r6 + 0x0) = w0",
            "exit",
        )
        verdict, _ = CHECKER["_classify_base"](consumer, facts, "r6", 1, 4, 0, {})
        self.assertEqual(verdict, "clean")

    def test_classify_present_context_is_caller_side(self):
        """An arg-derived base stays caller-side with may-args agreement."""
        consumer = consumer_of(
            "r4 = r7",
            "*(u32 *)(r4 + 0x100) = w0",
            "exit",
        )
        facts = {1: {"r4": ("context", 3 * 1048576)}}
        verdict, args, _ = CHECKER["_classify_base"](
            consumer, facts, "r4", 1, 4, 0x100, {},
            may_args=lambda c, f, r, p: [3])
        self.assertEqual((verdict, args), ("caller-side", (3,)))
        verdict, _ = CHECKER["_classify_base"](
            consumer, facts, "r4", 1, 4, 0x100, {},
            may_args=lambda c, f, r, p: [1])
        self.assertEqual(verdict, "gated")

    def test_classify_mov_chain_to_task_is_clean(self):
        """A two-hop mov chain to task storage clears (begin shape)."""
        consumer = consumer_of(
            "85 00 00 00 9c 00 00 00 call 0x9c",
            "r2 = r0",
            "*(u32 *)(r2 + 0x21c) = w1",
            "exit",
        )
        verdict, _ = CHECKER["_classify_base"](consumer, {}, "r2", 2, 4, 0x21c, {})
        self.assertEqual(verdict, "clean")

    def test_classify_spill_slot_resolves(self):
        """A spill load classifies through the slot's reaching store."""
        consumer = consumer_of(
            "85 00 00 00 9c 00 00 00 call 0x9c",
            "*(u64 *)(r10 - 0x10) = r0",
            "r1 = *(u64 *)(r10 - 0x10)",
            "*(u32 *)(r1 + 0x218) = w2",
            "exit",
        )
        verdict, _ = CHECKER["_classify_base"](consumer, {}, "r1", 3, 4, 0x218, {})
        self.assertEqual(verdict, "clean")

    def test_classify_unknown_helper_is_gated(self):
        """An unlisted helper result fails closed."""
        consumer = consumer_of(
            "85 00 00 00 b5 00 00 00 call 0xb5",
            "*(u32 *)(r0 + 0x100) = w1",
            "exit",
        )
        verdict, _ = CHECKER["_classify_base"](consumer, {}, "r0", 1, 4, 0x100, {})
        self.assertEqual(verdict, "gated")

    def test_classify_internal_return_shape(self):
        """A nested return classifies through its shape entry."""
        consumer = consumer_of(
            "call -0x1",
            "*(u32 *)(r0 + 0x100) = w1",
            "exit",
            calls={0: "synth_row_reader"},
        )
        shapes = {"synth_row_reader": ("map-row", frozenset({0}), "EVIDENCE", False)}
        verdict, _ = CHECKER["_classify_base"](consumer, {}, "r0", 1, 4, 0x100, shapes)
        self.assertEqual(verdict, "clean")
        verdict, _ = CHECKER["_classify_base"](consumer, {}, "r0", 1, 4, 0x100, {})
        self.assertEqual(verdict, "gated")

    def test_classify_dynamic_result_offset_map_gate(self):
        """A dynamic offset through a row clears on a non-START map only."""
        consumer = consumer_of(
            "85 00 00 00 01 00 00 00 call 0x1",
            "r0 += r2",
            "lock *(u64 *)(r0 + 0x28) += r2",
            "exit",
        )
        for site_map, want in (("STATS", "clean"), ("START", "gated"), (".maps", "gated")):
            facts = {0: {"r1": ("map", site_map)}, 1: {"r0": ("result", 0)}}
            verdict, _ = CHECKER["_classify_base"](consumer, facts, "r0", 2, 8, 0x28, {})
            self.assertEqual(verdict, want, site_map)

    def test_classify_multi_def_all_miss(self):
        """Every arm missing clears; one hitting arm gates."""
        consumer = consumer_of(
            "r1 += 0x10",
            "if r9 != 0x0 goto +0x1",
            "r1 += 0x10",
            "lock *(u64 *)(r1 + 0x0) += r2",
            "exit",
        )
        facts = {0: {"r1": ("result", 7)}, 2: {"r1": ("result", 7)}}
        verdict, _ = CHECKER["_classify_base"](consumer, facts, "r1", 3, 8, 0, {})
        self.assertEqual(verdict, "clean")
        facts = {0: {"r1": ("result", 7)}, 2: {"r1": ("owned", 9, 0xf0)}}
        verdict, _ = CHECKER["_classify_base"](consumer, facts, "r1", 3, 8, 0, {})
        self.assertEqual(verdict, "gated")

    def test_classify_pure_cycle_keeps_arg_channel(self):
        """A spill/ALU walk cycle stays caller-side on its arg entry."""
        consumer = consumer_of(
            "*(u64 *)(r10 - 0x28) = r3",
            "r7 = *(u64 *)(r10 - 0x28)",
            "r7 += 0x8",
            "if r9 != 0x0 goto -0x3",
            "*(u64 *)(r7 + 0x0) = r1",
            "exit",
        )
        facts = {0: {"r3": ("context", 3 * 1048576)}}
        verdict, args, _ = CHECKER["_classify_base"](
            consumer, facts, "r7", 4, 8, 0, {},
            may_args=lambda c, f, r, p: [3])
        self.assertEqual((verdict, args), ("caller-side", (3,)))

    def test_classify_pure_row_cycle_goes_dynamic(self):
        """A pure ALU cycle over a row entry resolves dynamic (map-gated)."""
        consumer = consumer_of(
            "85 00 00 00 01 00 00 00 call 0x1",
            "r0 += r2",
            "if r9 != 0x0 goto -0x2",
            "lock *(u64 *)(r0 + 0x28) += r2",
            "exit",
        )
        facts = {0: {"r1": ("map", "STATS")}}
        verdict, _ = CHECKER["_classify_base"](consumer, facts, "r0", 3, 8, 0x28, {})
        self.assertEqual(verdict, "clean")
        facts = {0: {"r1": ("map", "START")}}
        verdict, _ = CHECKER["_classify_base"](consumer, facts, "r0", 3, 8, 0x28, {})
        self.assertEqual(verdict, "gated")

    def test_classify_cycle_markers_resolve(self):
        """Pure markers map onto entries; impure or entryless gate."""
        resolve = CHECKER["_resolve_cycles"]
        self.assertEqual(
            resolve((("arg", 3), ("cycle", True))),
            (("arg", 3), ("arg", 3)))
        self.assertIn(("unknown",), resolve((("arg", 3), ("cycle", False))))
        self.assertIn(("unknown",), resolve((("cycle", True),)))
        self.assertIn(("unknown",), resolve((("owned", 9, frozenset({0})), ("cycle", True))))

    def test_classify_dead_base_gate(self):
        """A constant base clears unreachable and gates reachable."""
        live = consumer_of(
            "r1 = 0x0",
            "*(u32 *)(r1 + 0x100) = w2",
            "exit",
        )
        verdict, _ = CHECKER["_classify_base"](live, {}, "r1", 1, 4, 0x100, {})
        self.assertEqual(verdict, "gated")
        dead = consumer_of(
            "exit",
            "r1 = 0x0",
            "*(u32 *)(r1 + 0x100) = w2",
        )
        verdict, _ = CHECKER["_classify_base"](dead, {}, "r1", 2, 4, 0x100, {})
        self.assertEqual(verdict, "clean")

    def test_classify_bit_clearing_callee_mutant_killed(self):
        """An exact +0x100 overwrite through an owned base gates."""
        consumer = consumer_of(
            "w1 = 0x0",
            "*(u32 *)(r6 + 0x100) = w1",
            "exit",
        )
        facts = {1: {"r6": ("owned", 9, 0)}}
        verdict, _ = CHECKER["_classify_base"](consumer, facts, "r6", 1, 4, 0x100, {})
        self.assertEqual(verdict, "gated")

    def test_classify_shape_first_bypass(self):
        """A preserving triple clears without resolving its base."""
        consumer = consumer_of(
            "w1 = *(u32 *)(r6 + 0x100)",
            "r1 |= 0x10",
            "*(u32 *)(r6 + 0x100) = w1",
            "exit",
        )
        facts = {2: {"r6": ("result", 7)}}
        verdict, _ = CHECKER["_classify_base"](consumer, facts, "r6", 2, 4, 0x100, {})
        self.assertEqual(verdict, "clean")

    def test_gated_call_unlisted_and_gated_clobber(self):
        """Unlisted, gated and unknown-bounds callees clobber."""
        consumer = consumer_of(
            "call -0x1",
            "exit",
            calls={0: "synth_nope"},
        )
        clobbers, _ = CHECKER["_gated_call_clobbers"](consumer, {}, 0)
        self.assertTrue(clobbers)
        clobbers, _ = CHECKER["_gated_call_clobbers"](
            consumer, {}, 0, gated={"synth_nope": True})
        self.assertTrue(clobbers)

    def test_gated_call_owned_arg_hit_clobbers(self):
        """A bounded effect hitting an owned +0x100 arg clobbers."""
        consumer = consumer_of(
            "call -0x1",
            "exit",
            calls={0: "synth_writer"},
        )
        gated = {"synth_writer": False}
        bounds = {"synth_writer": (("r1", 0x100, 0x104),)}
        facts = {0: {"r1": ("owned", 9, 0)}}
        clobbers, _ = CHECKER["_gated_call_clobbers"](
            consumer, facts, 0, gated=gated, bounds=bounds, shapes={})
        self.assertTrue(clobbers)
        facts = {0: {"r1": ("stack", -32)}}
        clobbers, _ = CHECKER["_gated_call_clobbers"](
            consumer, facts, 0, gated=gated, bounds=bounds, shapes={})
        self.assertFalse(clobbers)

    def test_gated_call_update_noexist_pin(self):
        """START updates skip only with NOEXIST create-only flags."""
        consumer = consumer_of(
            "85 00 00 00 02 00 00 00 call 0x2",
            "exit",
        )
        facts = {0: {"r1": ("map", "START"), "r4": ("constant", 1)}}
        clobbers, _ = CHECKER["_gated_call_clobbers"](consumer, facts, 0)
        self.assertFalse(clobbers)
        facts = {0: {"r1": ("map", "START"), "r4": ("constant", 0)}}
        clobbers, _ = CHECKER["_gated_call_clobbers"](consumer, facts, 0)
        self.assertTrue(clobbers)
        facts = {0: {"r1": ("map", "OBJECT_START"), "r4": ("constant", 0)}}
        clobbers, _ = CHECKER["_gated_call_clobbers"](consumer, facts, 0)
        self.assertFalse(clobbers)

    def test_bit8_update_noexist_pin(self):
        """Bit-8 preservation fails START updates without NOEXIST."""
        consumer = consumer_of(
            "85 00 00 00 02 00 00 00 call 0x2",
            "exit",
        )
        facts = {0: {"r1": ("map", "START"), "r4": ("constant", 0)}}
        preserves, reasons = CHECKER["_bit8_preserve_consumer"](
            consumer, facts)
        self.assertFalse(preserves)
        self.assertTrue(any("START overwrite without NOEXIST" in why
                            for why in reasons),
                        f"untyped refusal: {reasons}")
        facts = {0: {"r1": ("map", "START"), "r4": ("constant", 1)}}
        preserves, _ = CHECKER["_bit8_preserve_consumer"](consumer, facts)
        self.assertTrue(preserves)
        facts = {0: {"r1": ("map", "DESCRIPTORS"), "r4": ("constant", 0)}}
        preserves, _ = CHECKER["_bit8_preserve_consumer"](consumer, facts)
        self.assertTrue(preserves)

    def test_gated_call_footprint_bounds_walk(self):
        """A walker footprint misses below the word and hits inside it."""
        consumer = consumer_of(
            "call -0x1",
            "exit",
            calls={0: "p11_walk_template"},
        )
        gated = {"p11_walk_template": False}
        bounds = {"p11_walk_template": (("r4", 0, None),)}
        facts = {0: {"r4": ("owned", 9, 0x60)}}
        clobbers, _ = CHECKER["_gated_call_clobbers"](
            consumer, facts, 0, gated=gated, bounds=bounds, shapes={})
        self.assertFalse(clobbers)
        facts = {0: {"r4": ("owned", 9, 0xf0)}}
        clobbers, _ = CHECKER["_gated_call_clobbers"](
            consumer, facts, 0, gated=gated, bounds=bounds, shapes={})
        self.assertTrue(clobbers)

    def test_gated_call_preserve_hatch_derives_fresh(self):
        """A gated arg effect clears only on a fresh preserving derivation."""
        consumer = consumer_of(
            "call -0x1",
            "exit",
            calls={0: "synth_writer"},
        )
        gated = {"synth_writer": False}
        bounds = {"synth_writer": (("r1", 0x100, 0x104),)}
        facts = {0: {"r1": ("owned", 9, 0)}}
        preserving = ["   0:\tr6 = r2",
                      "   1:\tw1 = *(u32 *)(r6 + 0x100)",
                      "   2:\tr1 |= 0x10",
                      "   3:\t*(u32 *)(r6 + 0x100) = w1",
                      "   4:\texit"]
        clobbers, _ = CHECKER["_gated_call_clobbers"](
            consumer, facts, 0, gated=gated, bounds=bounds, shapes={},
            blocks={"synth_writer": preserving})
        self.assertFalse(clobbers)
        clobbers, _ = CHECKER["_gated_call_clobbers"](
            consumer, facts, 0, gated=gated, bounds=bounds, shapes={},
            blocks={})
        self.assertTrue(clobbers)
        clearing = ["   0:\tr6 = r2",
                    "   1:\tw1 = 0x0",
                    "   2:\t*(u32 *)(r6 + 0x100) = w1",
                    "   3:\texit"]
        clobbers, _ = CHECKER["_gated_call_clobbers"](
            consumer, facts, 0, gated=gated, bounds=bounds, shapes={},
            blocks={"synth_writer": clearing})
        self.assertTrue(clobbers)

    def test_gated_call_shifted_row_refuses_despite_preserving_body(self):
        """A preserving body cannot clear a shifted-row gated effect.

        The body derivation preserves bit 8 of the callee-local
        arg+0x100 word, which coincides with the gated word only
        when the caller passes the row base (owned offset 0). A
        caller passing row+k with a preserving body must still
        clobber: the composed write can hit the gated word through
        the shift. Byte and word bodies, positive and negative
        shifts; the unshifted row still clears.
        """
        clearing_byte = ["   0:\tr6 = r1",
                         "   1:\t*(u8 *)(r6 + 0xff) = 0x0",
                         "   2:\texit"]
        preserving_word = ["   0:\tr6 = r2",
                           "   1:\tw1 = *(u32 *)(r6 + 0x100)",
                           "   2:\tr1 |= 0x10",
                           "   3:\t*(u32 *)(r6 + 0x100) = w1",
                           "   4:\texit"]
        keeps, _ = CHECKER["_bit8_preserve_body"](
            ".text", "synth_writer", clearing_byte)
        self.assertTrue(keeps, "byte body derives preserving")
        keeps, _ = CHECKER["_bit8_preserve_body"](
            ".text", "synth_writer", preserving_word)
        self.assertTrue(keeps, "word body derives preserving")
        gated = {"synth_writer": False}
        for shift in (1, 2, -1):
            consumer = consumer_of(
                "call -0x1",
                "exit",
                calls={0: "synth_writer"},
            )
            facts = {0: {"r1": ("owned", 9, shift)}}
            bounds = {"synth_writer": (("r1", 0x100 - shift, 0x104 - shift),)}
            for tag, body in (("byte", clearing_byte),
                              ("word", preserving_word)):
                with self.subTest(shift=shift, body=tag):
                    clobbers, _ = CHECKER["_gated_call_clobbers"](
                        consumer, facts, 0, gated=gated, bounds=bounds,
                        shapes={}, blocks={"synth_writer": body})
                    self.assertTrue(clobbers)
        unshifted = consumer_of(
            "call -0x1",
            "exit",
            calls={0: "synth_writer"},
        )
        facts = {0: {"r1": ("owned", 9, 0)}}
        bounds = {"synth_writer": (("r1", 0x100, 0x104),)}
        for tag, body in (("byte", clearing_byte),
                          ("word", preserving_word)):
            with self.subTest(shift=0, body=tag):
                clobbers, _ = CHECKER["_gated_call_clobbers"](
                    unshifted, facts, 0, gated=gated, bounds=bounds,
                    shapes={}, blocks={"synth_writer": body})
                self.assertFalse(clobbers)

    def test_gated_base_owned_zero_truth_table(self):
        """The offset gate allows only proven owned-offset-zero bases."""
        consumer = consumer_of(
            "call -0x1",
            "exit",
            calls={0: "synth_writer"},
        )
        gate = CHECKER["_gated_base_owned_zero"]
        self.assertTrue(
            gate(consumer, {0: {"r1": ("owned", 9, 0)}}, "r1", 0, {}))
        cases = ({0: {"r1": ("owned", 9, 1)}},
                 {0: {"r1": ("owned", 9, -1)}},
                 {0: {"r1": ("stack", 4)}},
                 {0: {"r1": ("context", CHECKER["_ARG_STRIDE"])}},
                 {0: {"r1": ("result", 7)}},
                 {0: {"r1": ("constant", 0)}},
                 {})
        for facts in cases:
            with self.subTest(facts=facts):
                self.assertFalse(gate(consumer, facts, "r1", 0, {}))

    def test_gated_base_owned_zero_mixed_arms(self):
        """Mixed owned-zero arms clear only beside clean arms.

        A diamond joining an owned-offset-zero def with a stack
        def still gates True (the stack path cannot carry the row
        write); joining it with a scalar def refuses (a scalar base
        at a reachable call is unmodeled, like the classifier's
        reachable-dead rule).
        """
        join = consumer_of(
            "if r0 == 0x0 goto +0x2",
            "r1 = r2",
            "goto +0x1",
            "r1 = r3",
            "call -0x1",
            "exit",
            calls={4: "synth_writer"},
        )
        gate = CHECKER["_gated_base_owned_zero"]
        facts = {1: {"r2": ("owned", 9, 0)}, 3: {"r3": ("stack", 8)}}
        self.assertTrue(gate(join, facts, "r1", 4, {}))
        facts = {1: {"r2": ("owned", 9, 0)},
                 3: {"r3": ("constant", 0)}}
        self.assertFalse(gate(join, facts, "r1", 4, {}))

    def test_gated_call_spill_overwrite_refuses(self):
        """A spill overwritten through an unresolved alias refuses.

        The owned row pointer is spilled, the spill slot is
        overwritten through a frame alias the checker cannot
        resolve (`-=` and reg-reg `+=` kill the facts, but the
        kernel computes the exact address), and the slot is
        reloaded and passed to the callee. The unresolved store
        must invalidate the spilled provenance: the reload carries
        no owned fact, the owned-zero gate refuses, and the gated
        call clobbers even though the byte body preserves its
        callee-local word. Without the invalidation the reloaded
        pointer is stale-owned-zero and the call is a false
        green.
        """
        consumer = caller_of(
            "call -0x1",
            "r2 = r0",
            "*(u64 *)(r10 - 0x8) = r2",
            "r5 = r0",
            "r5 += 0x1",
            "r4 = 0x0",
            "r4 -= 0x8",
            "r1 = r10",
            "r1 += r4",
            "*(u64 *)(r1 + 0x0) = r5",
            "r2 = *(u64 *)(r10 - 0x8)",
            "r1 = r2",
            "call -0x1",
            "exit",
            calls={0: "p11_owner_start_begin", 12: "synth_writer"},
        )
        facts = consumer.facts()
        self.assertNotIn(("stack", -8, 8), facts[10],
                         "spill survives the alias overwrite")
        self.assertFalse(
            CHECKER["_gated_base_owned_zero"](consumer, facts, "r1", 12, {}))
        body = ["   0:\tw2 = 0x0",
                "   1:\t*(u8 *)(r1 + 0x100) = w2",
                "   2:\texit"]
        keeps, _ = CHECKER["_bit8_preserve_body"](
            ".text", "synth_writer", body)
        self.assertTrue(keeps, "byte body derives preserving")
        clobbers, reasons = CHECKER["_gated_call_clobbers"](
            consumer, facts, 12, gated={"synth_writer": False},
            bounds={"synth_writer": (("r1", 0x100, 0x101),)},
            shapes={}, blocks={"synth_writer": body})
        self.assertTrue(clobbers)
        self.assertTrue(any("may write any owned row" in why for why in reasons),
                        f"untyped refusal: {reasons}")

    def test_unresolved_buffer_write_invalidates_spills(self):
        """A buffer helper through an absent base kills spilled facts."""
        consumer = caller_of(
            "r1 = 0x5",
            "*(u64 *)(r10 - 0x8) = r1",
            "r1 = r2",
            "85 00 00 00 70 00 00 00 call 0x70",
            "exit",
        )
        facts = consumer.facts()
        self.assertNotIn(("stack", -8, 8), facts[4],
                         "spill survives the unresolved buffer write")

    def test_unresolved_memset_invalidates_spills(self):
        """A memset through an absent base kills spilled facts."""
        consumer = caller_of(
            "r1 = 0x5",
            "*(u64 *)(r10 - 0x8) = r1",
            "r1 = r2",
            "call -0x1",
            "exit",
            calls={3: "memset"},
        )
        facts = consumer.facts()
        self.assertNotIn(("stack", -8, 8), facts[4],
                         "spill survives the unresolved memset")

    def test_constant_base_store_invalidates_spills(self):
        """A store through a constant base is not proven disjoint."""
        consumer = caller_of(
            "r2 = 0x5",
            "*(u64 *)(r10 - 0x8) = r2",
            "r1 = 0x0",
            "*(u64 *)(r1 + 0x0) = r2",
            "exit",
        )
        facts = consumer.facts()
        self.assertNotIn(("stack", -8, 8), facts[4],
                         "spill survives the constant-base store")

    def test_result_base_store_preserves_spills(self):
        """A store through a map-helper result cannot hit the frame."""
        consumer = caller_of(
            "85 00 00 00 01 00 00 00 call 0x1",
            "r1 = r0",
            "r2 = 0x5",
            "*(u64 *)(r10 - 0x8) = r2",
            "*(u64 *)(r1 + 0x0) = r2",
            "exit",
        )
        facts = consumer.facts({"r10": ("stack", 0),
                                "r1": ("map", "FOO")})
        self.assertEqual(facts[5].get(("stack", -8, 8)),
                         ("constant", 5))

    def test_spill_recovery_without_killers(self):
        """A kill-free spill reload recovers its value arms."""
        consumer = caller_of(
            "r1 = r10",
            "r1 += r4",
            "*(u64 *)(r10 - 0x8) = r1",
            "r2 = *(u64 *)(r10 - 0x8)",
            "exit",
        )
        facts = consumer.facts()
        self.assertIsNone(facts[3].get("r2"))
        arms = CHECKER["_classify_arms"](consumer, facts, "r2", 4, {}, 0,
                                         frozenset(), True)
        self.assertEqual(
            CHECKER["_resolve_cycles"](arms), (("stack",),))

    def test_spill_recovery_with_covered_killer(self):
        """A killer overwritten by a later re-spill does not poison."""
        consumer = caller_of(
            "r1 = r10",
            "r1 += r4",
            "*(u64 *)(r10 - 0x8) = r1",
            "r5 = r6",
            "*(u64 *)(r5 + 0x0) = r0",
            "r1 = r10",
            "r1 += r4",
            "*(u64 *)(r10 - 0x8) = r1",
            "r2 = *(u64 *)(r10 - 0x8)",
            "exit",
        )
        facts = consumer.facts()
        self.assertIsNone(facts[8].get("r2"))
        arms = CHECKER["_classify_arms"](consumer, facts, "r2", 9, {}, 0,
                                         frozenset(), True)
        self.assertEqual(
            CHECKER["_resolve_cycles"](arms), (("stack",),))

    def test_spill_killed_by_unresolved_memset(self):
        """A memset through an absent base poisons later reloads."""
        consumer = caller_of(
            "r1 = r10",
            "r1 += r4",
            "*(u64 *)(r10 - 0x8) = r1",
            "call -0x1",
            "r2 = *(u64 *)(r10 - 0x8)",
            "exit",
            calls={3: "memset"},
        )
        facts = consumer.facts()
        arms = CHECKER["_classify_arms"](consumer, facts, "r2", 5, {}, 0,
                                         frozenset(), True)
        self.assertEqual(
            CHECKER["_resolve_cycles"](arms), (("unknown",),))

    def test_spill_killed_by_unresolved_atomic(self):
        """An atomic through a may-frame base poisons later reloads."""
        consumer = caller_of(
            "r1 = r10",
            "r1 += r4",
            "*(u64 *)(r10 - 0x8) = r1",
            "r6 = r10",
            "r6 += r7",
            "lock *(u64 *)(r6 + 0x100) += r1",
            "r2 = *(u64 *)(r10 - 0x8)",
            "exit",
        )
        facts = consumer.facts()
        arms = CHECKER["_classify_arms"](consumer, facts, "r2", 7, {}, 0,
                                         frozenset(), True)
        self.assertEqual(
            CHECKER["_resolve_cycles"](arms), (("unknown",),))

    def test_unparseable_write_refuses_facts(self):
        # Cont19 contract change (was: poison-and-continue):
        # memory-shaped text that does not parse refuses the
        # whole facts() with the typed reason.
        consumer = caller_of(
            "r1 = r10",
            "r1 += r4",
            "*(u64 *)(r10 - 0x8) = r1",
            "*(u96 *)(r6 + 0x100) = w1",
            "r2 = *(u64 *)(r10 - 0x8)",
            "exit",
        )
        with self.assertRaises(RuntimeError) as refused:
            consumer.facts()
        message = str(refused.exception)
        self.assertIn("unknown_mem_write", message)
        self.assertIn(":3:", message)
        self.assertIn("*(u96 *)(r6 + 0x100) = w1", message)

    def test_spill_killed_by_unresolved_cmpxchg(self):
        """A cmpxchg through a may-frame base poisons later reloads."""
        consumer = caller_of(
            "r1 = r10",
            "r1 += r4",
            "*(u64 *)(r10 - 0x8) = r1",
            "r9 = r10",
            "r9 += r7",
            "r0 = cmpxchg_64(r9 + 0x8, r0, r2)",
            "r2 = *(u64 *)(r10 - 0x8)",
            "exit",
        )
        facts = consumer.facts()
        arms = CHECKER["_classify_arms"](consumer, facts, "r2", 7, {}, 0,
                                         frozenset(), True)
        self.assertEqual(
            CHECKER["_resolve_cycles"](arms), (("unknown",),))

    def test_spill_survives_walk_cleared_store(self):
        """A store through a proven-non-frame base is no killer."""
        consumer = caller_of(
            "r1 = r10",
            "r1 += r4",
            "*(u64 *)(r10 - 0x8) = r1",
            "r6 = 0x5",
            "r6 += r7",
            "*(u64 *)(r6 + 0x100) = r1",
            "r2 = *(u64 *)(r10 - 0x8)",
            "exit",
        )
        facts = consumer.facts()
        arms = CHECKER["_classify_arms"](consumer, facts, "r2", 7, {}, 0,
                                         frozenset(), True)
        self.assertEqual(
            CHECKER["_resolve_cycles"](arms), (("stack",),))

    def test_spill_ignores_unreachable_store(self):
        """A dead store cannot poison a reload's value arms."""
        consumer = caller_of(
            "r1 = r10",
            "r1 += r4",
            "*(u64 *)(r10 - 0x8) = r1",
            "goto +0x2",
            "r2 = r6",
            "*(u64 *)(r10 - 0x8) = r2",
            "r3 = *(u64 *)(r10 - 0x8)",
            "exit",
        )
        facts = consumer.facts()
        arms = CHECKER["_classify_arms"](consumer, facts, "r3", 7, {}, 0,
                                         frozenset(), True)
        self.assertEqual(
            CHECKER["_resolve_cycles"](arms), (("stack",),))

    def test_buffer_resolved_disjoint_preserves(self):
        """A resolved buffer write outside the slot preserves it."""
        consumer = caller_of(
            "r2 = 0x5",
            "*(u64 *)(r10 - 0x8) = r2",
            "r1 = r10",
            "r1 += -0x20",
            "r2 = 0x8",
            "85 00 00 00 70 00 00 00 call 0x70",
            "exit",
        )
        facts = consumer.facts()
        self.assertEqual(facts[6].get(("stack", -8, 8)),
                         ("constant", 5))

    def test_alu_shift_truth_table(self):
        """Absent-pre ALU defs compose their delta into arm offsets."""
        shift = CHECKER["_shift_alu_arms"]
        self.assertEqual(
            shift((("owned", 9, frozenset({0})),), "r1 += 0x100"),
            ((("owned", 9, frozenset({0x100})),)))
        self.assertEqual(
            shift((("owned", 9, frozenset({0})),), "r1 += -0x8"),
            ((("owned", 9, frozenset({-8})),)))
        self.assertEqual(
            shift((("owned", 9, frozenset({0})),), "r1 += r7"),
            ((("unknown",),)))
        self.assertEqual(
            shift((("row", "START", frozenset({0})),), "r1 += 0x10"),
            ((("row", "START", frozenset({0x10})),)))
        self.assertEqual(
            shift((("row", "START", frozenset({0})),), "r1 *= 0x2"),
            ((("row", "START", None),)))
        self.assertEqual(
            shift((("stack",), ("dead",), ("arg", 1)), "r1 += 0x100"),
            ((("arg", 1), ("dead",), ("stack",),)))

    def test_alu_shift_applies_through_spill(self):
        """A reload plus ALU composes the delta (no dropped offset)."""
        consumer = caller_of(
            "call -0x1",
            "r2 = r0",
            "*(u64 *)(r10 - 0x8) = r2",
            "r5 = r10",
            "r5 += r7",
            "*(u64 *)(r5 + 0x0) = r0",
            "r2 = r7",
            "*(u64 *)(r10 - 0x8) = r2",
            "r3 = *(u64 *)(r10 - 0x8)",
            "r3 += 0x100",
            "exit",
            calls={0: "p11_owner_start_begin"},
        )
        facts = consumer.facts()
        arms = CHECKER["_classify_arms"](consumer, facts, "r3", 10, {}, 0,
                                         frozenset(), True)
        arms = CHECKER["_resolve_cycles"](arms)
        self.assertIn(("owned", 0, frozenset({0x100})), arms)
        self.assertNotIn(("owned", 0, frozenset({0})), arms)

    def test_gated_call_audited_callee_overwrite_refuses(self):
        """An audited callee may overwrite a frame spill (Devin #1).

        The owned row pointer is spilled, the exact spill address
        is passed as r5 to the audited callee whose own bound is
        (r5, 0, 8), and the slot is reloaded into the owned-zero
        gate. The callee effect must invalidate the spill: the
        reload carries no owned fact and the gated call clobbers
        even though the byte body preserves its callee-local
        word. Without effect application the stale reload is a
        false green.
        """
        consumer = caller_of(
            "call -0x1",
            "r2 = r0",
            "*(u64 *)(r10 - 0x8) = r2",
            "r5 = r10",
            "r5 += -0x8",
            "call -0x1",
            "r1 = *(u64 *)(r10 - 0x8)",
            "call -0x1",
            "exit",
            calls={0: "p11_owner_start_begin",
                   5: "_RNv_13p11scope_ebpf17async_get_id_fact",
                   7: "synth_writer"},
        )
        facts = consumer.facts()
        self.assertNotIn(("stack", -8, 8), facts[6],
                         "spill survives the audited callee write")
        self.assertFalse(
            CHECKER["_gated_base_owned_zero"](consumer, facts, "r1", 7, {}))
        body = ["   0:\tw2 = 0x0",
                "   1:\t*(u8 *)(r1 + 0x100) = w2",
                "   2:\texit"]
        clobbers, reasons = CHECKER["_gated_call_clobbers"](
            consumer, facts, 7, gated={"synth_writer": False},
            bounds={"synth_writer": (("r1", 0x100, 0x101),)},
            shapes={}, blocks={"synth_writer": body})
        self.assertTrue(clobbers)
        self.assertTrue(any("may write any owned row" in why for why in reasons),
                        f"untyped refusal: {reasons}")

    def test_scope_auth_effect_covers_32_bytes(self):
        """scope_auth invalidates through byte 32 (Devin #2).

        The audited bound is (r1, 0, 32): an output object placed
        at fp-32 writes through fp-8. A spill there must die. The
        stale hard-coded 16-byte extent forgets only [fp-32,
        fp-16) and leaves the spill intact.
        """
        consumer = caller_of(
            "r2 = 0x5",
            "*(u64 *)(r10 - 0x8) = r2",
            "r1 = r10",
            "r1 += -0x20",
            "call -0x1",
            "exit",
            calls={4: "_RNv_13p11scope_ebpf10scope_auth"},
        )
        facts = consumer.facts()
        self.assertNotIn(("stack", -8, 8), facts[5],
                         "spill survives the scope_auth upper half")

    def test_buffer_helpers_invalidate_spills(self):
        """Every buffer-helper ID invalidates spills (Devin #3).

        Table-driven over the full _BUFFER_HELPERS class, with
        resolved and absent destinations. Pre-fix only 0x70/0x72
        invalidate; 0x4/0x71/0x73 leave the spill intact.
        """
        for imm in (0x4, 0x70, 0x71, 0x72, 0x73):
            with self.subTest(helper=hex(imm), dst="resolved"):
                consumer = caller_of(
                    "r2 = 0x5",
                    "*(u64 *)(r10 - 0x8) = r2",
                    "r1 = r10",
                    "r1 += -0x8",
                    "r2 = 0x8",
                    f"85 00 00 00 {imm:02x} 00 00 00 call 0x{imm:x}",
                    "exit",
                )
                facts = consumer.facts()
                self.assertNotIn(("stack", -8, 8), facts[6])
            with self.subTest(helper=hex(imm), dst="absent"):
                consumer = caller_of(
                    "r2 = 0x5",
                    "*(u64 *)(r10 - 0x8) = r2",
                    "r1 = r3",
                    f"85 00 00 00 {imm:02x} 00 00 00 call 0x{imm:x}",
                    "exit",
                )
                facts = consumer.facts()
                self.assertNotIn(("stack", -8, 8), facts[4])

    def test_capture_scalar_unlisted_invalidates(self):
        """capture_scalar has no audited extent: frame args fail closed.

        With r1 holding a frame pointer, the unlisted call must
        invalidate all spills (not just a hard-coded 16 bytes).
        """
        consumer = caller_of(
            "r2 = 0x5",
            "*(u64 *)(r10 - 0x8) = r2",
            "r1 = r10",
            "r1 += -0x20",
            "call -0x1",
            "exit",
            calls={4: "capture_scalar"},
        )
        facts = consumer.facts()
        self.assertNotIn(("stack", -8, 8), facts[5],
                         "spill survives the unlisted frame-arg call")

    def test_unlisted_absent_arg_invalidates(self):
        """An unlisted call with absent arg facts fails closed."""
        consumer = caller_of(
            "r2 = 0x5",
            "*(u64 *)(r10 - 0x8) = r2",
            "r1 = r3",
            "call -0x1",
            "exit",
            calls={3: "synth_other"},
        )
        facts = consumer.facts()
        self.assertNotIn(("stack", -8, 8), facts[4])

    def test_unlisted_clean_args_kill(self):
        """An unlisted call kills even with proven scalar args."""
        consumer = caller_of(
            "r6 = 0x5",
            "*(u64 *)(r10 - 0x8) = r6",
            "r1 = 0x0",
            "r2 = 0x0",
            "r3 = 0x0",
            "r4 = 0x0",
            "r5 = 0x0",
            "call -0x1",
            "exit",
            calls={7: "synth_other"},
        )
        facts = consumer.facts()
        self.assertNotIn(("stack", -8, 8), facts[8])

    def test_empty_bounds_callee_preserves(self):
        """A table-proven effect-free callee preserves spills."""
        consumer = caller_of(
            "r2 = 0x5",
            "*(u64 *)(r10 - 0x8) = r2",
            "r1 = r10",
            "r1 += -0x8",
            "call -0x1",
            "exit",
            calls={4: "p11_owner_lease"},
        )
        facts = consumer.facts()
        self.assertEqual(facts[5].get(("stack", -8, 8)),
                         ("constant", 5))

    def test_allowlisted_helpers_preserve_spills(self):
        """Every allowlisted helper ID preserves spills.

        Table-driven over a pinned ID tuple (never the live
        table, which would hide removals); the sweep removes
        each ID and must fail exactly its subTest.
        """
        pinned = ("call 0x1", "call 0x2", "call 0x25", "call 0x3",
                  "call 0x5", "call 0x50", "call 0x6d", "call 0x7f",
                  "call 0x82", "call 0x83", "call 0x84", "call 0x85",
                  "call 0x9c", "call 0x9d", "call 0x9e", "call 0xad",
                  "call 0xae", "call 0xc", "call 0xe", "call 0x2e")
        self.assertEqual(set(CHECKER["_STACK_CLEAN_HELPERS"]), set(pinned))
        for text in sorted(pinned):
            with self.subTest(helper=text):
                imm = int(text.split("0x")[1], 16)
                consumer = caller_of(
                    "r2 = 0x5",
                    "*(u64 *)(r10 - 0x8) = r2",
                    f"85 00 00 00 {imm:02x} 00 00 00 {text}",
                    "exit",
                )
                facts = consumer.facts()
                self.assertEqual(facts[3].get(("stack", -8, 8)),
                                 ("constant", 5))

    def test_gated_call_ns_pid_tgid_clobbers(self):
        """get_ns_current_pid_tgid writes its out-param: never clean."""
        consumer = consumer_of(
            "85 00 00 00 78 00 00 00 call 0x78",
            "exit",
        )
        clobbers, reasons = CHECKER["_gated_call_clobbers"](consumer, {}, 0)
        self.assertTrue(clobbers)
        self.assertTrue(any("unknown helper" in why for why in reasons))

    def test_memset_unknown_size_invalidates_all(self):
        """A memset with unknown size kills even disjoint-below slots."""
        consumer = caller_of(
            "r2 = 0x5",
            "*(u64 *)(r10 - 0x8) = r2",
            "r1 = r10",
            "r3 = r4",
            "call -0x1",
            "exit",
            calls={4: "memset"},
        )
        facts = consumer.facts()
        self.assertNotIn(("stack", -8, 8), facts[5])

    def test_memset_resolved_disjoint_preserves(self):
        """A resolved memset outside the slot preserves it."""
        consumer = caller_of(
            "r2 = 0x5",
            "*(u64 *)(r10 - 0x8) = r2",
            "r1 = r10",
            "r1 += -0x20",
            "r3 = 0x8",
            "call -0x1",
            "exit",
            calls={5: "memset"},
        )
        facts = consumer.facts()
        self.assertEqual(facts[6].get(("stack", -8, 8)),
                         ("constant", 5))

    def test_footprint_beats_dynamic_bounds(self):
        """A footprint-listed callee forgets exactly its footprint."""
        consumer = caller_of(
            "r2 = 0x5",
            "*(u64 *)(r10 - 0x8) = r2",
            "r4 = r10",
            "call -0x1",
            "exit",
            calls={3: "p11_walk_template"},
        )
        facts = consumer.facts()
        self.assertEqual(facts[4].get(("stack", -8, 8)),
                         ("constant", 5))

    def test_central_unlisted_kills_despite_walk(self):
        """Unlisted calls kill all even when walks would clear."""
        consumer = caller_of(
            "r1 = r2",
            "r2 = 0x5",
            "call -0x1",
            "exit",
            calls={2: "synth_other"},
        )
        facts = consumer.facts()
        stack, event, owned = CHECKER["_call_write_effects"](
            consumer, facts.get(2, {}), 2, facts)
        self.assertEqual((stack, event, owned),
                         ("unknown", "unknown", "unknown"))

    def test_event_output_forget_pin(self):
        """Table-driven outputs forget overlapping event slots."""
        consumer = caller_of(
            "call -0x1",
            "exit",
            calls={0: "p11_link_current_identity"},
        )
        facts = consumer.facts({"r10": ("stack", 0),
                                "r1": ("event", 0x60),
                                ("event_slot",): ("constant", 1)})
        self.assertNotIn(("event_slot",), facts[1])
        facts = consumer.facts({"r10": ("stack", 0),
                                "r1": ("event", 0x0),
                                ("event_slot",): ("constant", 1)})
        self.assertIn(("event_slot",), facts[1])

    def test_event_unlisted_present_arg_pops(self):
        """An unlisted call with an event arg drops the slot."""
        consumer = caller_of(
            "call -0x1",
            "exit",
            calls={0: "synth_other"},
        )
        facts = consumer.facts({"r10": ("stack", 0),
                                "r1": ("event", 0x60),
                                ("event_slot",): ("constant", 1)})
        self.assertNotIn(("event_slot",), facts[1])

    def test_central_listed_walk_clears(self):
        """Central model refines absent effect args with full facts."""
        consumer = caller_of(
            "r6 = 0x5",
            "r6 += r7",
            "r5 = r6",
            "call -0x1",
            "exit",
            calls={3: "_RNv_13p11scope_ebpf17async_get_id_fact"},
        )
        facts = consumer.facts()
        stack, _, _ = CHECKER["_call_write_effects"](
            consumer, facts.get(3, {}), 3, facts)
        self.assertEqual(stack, "clean")

    def test_slot_preserve_refuses_unlisted_frame_call(self):
        """Slot preservation refuses unlisted frame-arg calls."""
        consumer = caller_of(
            "r2 = 0x5",
            "*(u64 *)(r10 - 0x8) = r2",
            "r1 = r10",
            "r1 += -0x10",
            "call -0x1",
            "r2 = *(u64 *)(r10 - 0x8)",
            "exit",
            calls={4: "synth_other"},
        )
        facts = consumer.facts()
        self.assertFalse(CHECKER["_slot_calls_preserve"](
            consumer, facts, -8, 1, 5))

    def test_slot_preserve_allows_clean_call(self):
        """Slot preservation allows allowlisted calls."""
        consumer = caller_of(
            "r2 = 0x5",
            "*(u64 *)(r10 - 0x8) = r2",
            "85 00 00 00 01 00 00 00 call 0x1",
            "r2 = *(u64 *)(r10 - 0x8)",
            "exit",
        )
        facts = consumer.facts()
        self.assertTrue(CHECKER["_slot_calls_preserve"](
            consumer, facts, -8, 1, 3))

    def test_spill_kill_check_uses_walk(self):
        """Kill-check clears listed calls with walk-clean args."""
        consumer = caller_of(
            "r1 = r10",
            "r1 += r4",
            "*(u64 *)(r10 - 0x8) = r1",
            "r6 = 0x5",
            "r6 += r7",
            "r5 = r6",
            "call -0x1",
            "r2 = *(u64 *)(r10 - 0x8)",
            "exit",
            calls={6: "_RNv_13p11scope_ebpf17async_get_id_fact"},
        )
        facts = consumer.facts()
        arms = CHECKER["_classify_arms"](consumer, facts, "r2", 8, {}, 0,
                                         frozenset(), True)
        self.assertEqual(
            CHECKER["_resolve_cycles"](arms), (("stack",),))

    def test_gated_call_unresolved_internal_clobbers(self):
        """An unresolvable internal edge clobbers."""
        consumer = consumer_of(
            "call -0x5",
            "exit",
        )
        clobbers, _ = CHECKER["_gated_call_clobbers"](consumer, {}, 0)
        self.assertTrue(clobbers)

    def test_call_reestablished_shapes(self):
        """Re-establishment needs a dominating initial after the call."""
        after = consumer_of(
            "call -0x1",
            "r0 = 0x0",
            "exit",
            calls={0: "synth_writer"},
        )
        self.assertTrue(CHECKER["_call_reestablished"](after, 0, 0, [1]))
        before = consumer_of(
            "r0 = 0x0",
            "call -0x1",
            "exit",
            calls={1: "synth_writer"},
        )
        self.assertFalse(CHECKER["_call_reestablished"](before, 1, 0, [0]))
        # Pre-begin calls need nothing (no row exists yet).
        self.assertTrue(CHECKER["_call_reestablished"](before, 1, 2, [0]))

    def test_preserve_off_nonzero_overlap_fails(self):
        """An overlapping triple over arg+off cannot anchor the gated bit."""
        stride = CHECKER["_ARG_STRIDE"]
        consumer = consumer_of(
            "w1 = *(u32 *)(r6 + 0xf0)",
            "r1 |= 0x10",
            "*(u32 *)(r6 + 0xf0) = w1",
            "exit",
        )
        facts = {2: {"r6": ("context", 2 * stride + 0x10)}}
        keeps, _ = CHECKER["_bit8_preserve_consumer"](consumer, facts)
        self.assertFalse(keeps)

    def test_preserve_absent_arg_base_fails(self):
        """An unanchorable arg-channeled store fails closed."""
        stride = CHECKER["_ARG_STRIDE"]
        consumer = consumer_of(
            "r6 = r2",
            "*(u32 *)(r6 + 0x100) = w1",
            "exit",
        )
        facts = {0: {"r2": ("context", 2 * stride)}}
        keeps, _ = CHECKER["_bit8_preserve_consumer"](consumer, facts)
        self.assertFalse(keeps)

    def test_preserve_internal_call_fails_closed(self):
        """Any internal call exceeds leaf scope and fails closed."""
        consumer = consumer_of(
            "call -0x1",
            "exit",
            calls={0: "synth_nested"},
        )
        keeps, reasons = CHECKER["_bit8_preserve_consumer"](consumer, {})
        self.assertFalse(keeps)
        self.assertTrue(any("leaf scope" in why for why in reasons))

    def test_preserve_buffer_and_atomic_overlap_fail(self):
        """Overwriting buffer ranges and atomics cannot preserve bit 8."""
        stride = CHECKER["_ARG_STRIDE"]
        buf = consumer_of(
            "85 00 00 00 70 00 00 00 call 0x70",
            "exit",
        )
        facts = {0: {"r1": ("context", 2 * stride), "r2": ("constant", 512)}}
        keeps, _ = CHECKER["_bit8_preserve_consumer"](buf, facts)
        self.assertFalse(keeps)
        atomic = consumer_of(
            "lock *(u64 *)(r6 + 0x100) += r1",
            "exit",
        )
        facts = {0: {"r6": ("context", 2 * stride)}}
        keeps, _ = CHECKER["_bit8_preserve_consumer"](atomic, facts)
        self.assertFalse(keeps)

    def test_preserve_broken_triple_fails(self):
        """An overlapping overwrite through the bare arg fails closed."""
        stride = CHECKER["_ARG_STRIDE"]
        consumer = consumer_of(
            "w1 = 0x0",
            "*(u32 *)(r6 + 0x100) = w1",
            "exit",
        )
        facts = {1: {"r6": ("context", 2 * stride)}}
        keeps, _ = CHECKER["_bit8_preserve_consumer"](consumer, facts)
        self.assertFalse(keeps)

    def test_preserve_miss_vacuous_true(self):
        """An arg-channeled store missing +0x100 preserves vacuously."""
        stride = CHECKER["_ARG_STRIDE"]
        consumer = consumer_of(
            "w1 = 0x0",
            "*(u32 *)(r6 + 0x0) = w1",
            "exit",
        )
        facts = {1: {"r6": ("context", 2 * stride)}}
        keeps, _ = CHECKER["_bit8_preserve_consumer"](consumer, facts)
        self.assertTrue(keeps)

    def test_preserve_helper_call_branches(self):
        """Every helper-call branch of the preserve scan is pinned."""
        stride = CHECKER["_ARG_STRIDE"]

        def helped(imm):
            return consumer_of(
                f"85 00 00 00 {imm:02x} 00 00 00 call 0x{imm:x}",
                "exit",
            )

        cases = [
            ("start without noexist fails",
             helped(0x2), {0: {"r1": ("map", "START"),
                               "r4": ("constant", 0)}}, False),
            ("start with noexist passes",
             helped(0x2), {0: {"r1": ("map", "START"),
                               "r4": ("constant", 1)}}, True),
            ("update of absent map fails",
             helped(0x2), {}, False),
            ("update of non-map fails",
             helped(0x2), {0: {"r1": ("constant", 0)}}, False),
            ("unknown helper fails",
             helped(0x99), {}, False),
            ("non-writing helper passes",
             helped(0x1), {}, True),
            ("dynamic buffer size fails",
             helped(0x70), {0: {"r1": ("context", 2 * stride)}}, False),
            ("unanchored buffer arg fails",
             helped(0x70), {0: {"r2": ("constant", 8)}}, False),
            ("missing buffer range passes",
             helped(0x70), {0: {"r1": ("context", 2 * stride),
                                "r2": ("constant", 8)}}, True),
        ]
        for label, consumer, facts, expected in cases:
            with self.subTest(label=label):
                keeps, _ = CHECKER["_bit8_preserve_consumer"](
                    consumer, facts)
                self.assertEqual(keeps, expected)

    def test_preserve_unparseable_write_fails(self):
        """Memory-shaped text that does not parse fails closed."""
        consumer = consumer_of(
            "*(u96 *)(r6 + 0x100) = w1",
            "exit",
        )
        keeps, reasons = CHECKER["_bit8_preserve_consumer"](consumer, {})
        self.assertFalse(keeps)
        self.assertTrue(any("unparseable" in why for why in reasons))

    def test_owned_offset_call_def_is_unknown(self):
        """A call-produced value has no single-step offset."""
        consumer = consumer_of(
            "call -0x1",
            "r4 = r0",
            "call -0x1",
            "exit",
            calls={0: "synth_make", 2: "synth_writer"},
        )
        self.assertEqual(
            CHECKER["_owned_arg_offset_single_step"](consumer, {}, "r4", 2),
            ("unknown",))

    def test_normalize_strips_all_v0_hashes(self):
        """Both objects key identically; distinct paths stay distinct."""
        norm = CHECKER["_normalize_callee"]
        self.assertEqual(
            norm("_RNvCskkDvu4Gli8Z_13p11scope_ebpf23object_record_entry_abi"),
            norm("_RNvCs6O7jCy3iUdb_13p11scope_ebpf23object_record_entry_abi"))
        self.assertEqual(
            norm("_RINvNtCskz0JM2CTpMe_20p11scope_ebpf_common14object_capture25classify_derive_mechanismNtCskkDvu4Gli8Z_13p11scope_ebpf9BpfReaderEB1n_"),
            norm("_RINvNtCskz0JM2CTpMe_20p11scope_ebpf_common14object_capture25classify_derive_mechanismNtCs6O7jCy3iUdb_13p11scope_ebpf9BpfReaderEB1n_"))
        self.assertNotEqual(
            norm("_RNvCskkDvu4Gli8Z_13p11scope_ebpf23object_record_entry_abi"),
            norm("_RNvCskkDvu4Gli8Z_13p11scope_ebpf20capture_async_target"))
        self.assertEqual(norm("p11_decode_params"), "p11_decode_params")

    def test_owned_walk_skips_listed_non_owner_return(self):
        """A listed cannot-return-owner call breaks owned taint."""
        consumer = consumer_of(
            "r1 = r7",
            "call -0x1",
            "r8 = r0",
            "exit",
            calls={1: "synth_reader"},
        )
        facts = {1: {"r1": ("owned", 42, 0)}}
        real = CHECKER["_may_hold_owned"].__globals__
        old = real["_CALLEE_RETURN_OWNER"]
        real["_CALLEE_RETURN_OWNER"] = {"synth_reader": False}
        try:
            self.assertFalse(CHECKER["_may_hold_owned"](consumer, facts, "r8", 3, 42))
        finally:
            real["_CALLEE_RETURN_OWNER"] = old

    def test_owned_walk_flags_listed_owner_return(self):
        """A listed may-return-owner call taints regardless of args."""
        consumer = consumer_of(
            "r1 = r7",
            "call -0x1",
            "r8 = r0",
            "exit",
            calls={1: "synth_getter"},
        )
        facts = {1: {"r1": ("constant", 0)}}
        real = CHECKER["_may_hold_owned"].__globals__
        old = real["_CALLEE_RETURN_OWNER"]
        real["_CALLEE_RETURN_OWNER"] = {"synth_getter": True}
        try:
            self.assertTrue(CHECKER["_may_hold_owned"](consumer, facts, "r8", 3, 42))
        finally:
            real["_CALLEE_RETURN_OWNER"] = old

    def test_owned_walk_never_consults_without_begin(self):
        """begin=None queries recurse even through untainted returns."""
        consumer = consumer_of(
            "r1 = r7",
            "call -0x1",
            "r8 = r0",
            "exit",
            calls={1: "synth_reader"},
        )
        facts = {1: {"r1": ("owned", 42, 0)}}
        real = CHECKER["_may_hold_owned"].__globals__
        old = real["_CALLEE_RETURN_TAINT"]
        real["_CALLEE_RETURN_TAINT"] = {"synth_reader": False}
        try:
            self.assertTrue(CHECKER["_may_hold_owned"](consumer, facts, "r8", 3, None))
        finally:
            real["_CALLEE_RETURN_TAINT"] = old

    def test_preserve_clears_listed_reader_with_stack_arg(self):
        """A () callee clears a present stack argument."""
        consumer = consumer_of(
            "*(u64 *)(r10 - 0x8) = r7",
            "call -0x1",
            "r9 = *(u64 *)(r10 - 0x8)",
            "exit",
            calls={1: "synth_reader"},
        )
        facts = {1: {"r1": ("stack", -0x20)}}
        real = CHECKER["_slot_calls_preserve"].__globals__
        old = real["_CALLEE_BOUNDS"]
        real["_CALLEE_BOUNDS"] = {"synth_reader": ()}
        try:
            self.assertTrue(CHECKER["_slot_calls_preserve"](consumer, facts, -8, 0, 2))
        finally:
            real["_CALLEE_BOUNDS"] = old

    def test_preserve_clears_disjoint_bounded_write(self):
        """A bounded write missing the slot clears a stack argument."""
        consumer = consumer_of(
            "*(u64 *)(r10 - 0x8) = r7",
            "call -0x1",
            "r9 = *(u64 *)(r10 - 0x8)",
            "exit",
            calls={1: "synth_writer"},
        )
        facts = {1: {"r1": ("stack", -0x30)}}
        real = CHECKER["_slot_calls_preserve"].__globals__
        old = real["_CALLEE_BOUNDS"]
        real["_CALLEE_BOUNDS"] = {"synth_writer": (("r1", 0, 16),)}
        try:
            self.assertTrue(CHECKER["_slot_calls_preserve"](consumer, facts, -8, 0, 2))
        finally:
            real["_CALLEE_BOUNDS"] = old

    def test_preserve_refuses_overlapping_bounded_write(self):
        """A bounded write covering the slot refuses."""
        consumer = consumer_of(
            "*(u64 *)(r10 - 0x8) = r7",
            "call -0x1",
            "r9 = *(u64 *)(r10 - 0x8)",
            "exit",
            calls={1: "synth_writer"},
        )
        facts = {1: {"r1": ("stack", -8)}}
        real = CHECKER["_slot_calls_preserve"].__globals__
        old = real["_CALLEE_BOUNDS"]
        real["_CALLEE_BOUNDS"] = {"synth_writer": (("r1", 0, 16),)}
        try:
            self.assertFalse(CHECKER["_slot_calls_preserve"](consumer, facts, -8, 0, 2))
        finally:
            real["_CALLEE_BOUNDS"] = old

    def test_preserve_refuses_dynamic_write_through_frame(self):
        """A dynamic extent through a frame base refuses even when disjoint."""
        consumer = consumer_of(
            "*(u64 *)(r10 - 0x8) = r7",
            "call -0x1",
            "r9 = *(u64 *)(r10 - 0x8)",
            "exit",
            calls={1: "synth_dynamic"},
        )
        facts = {1: {"r1": ("stack", -0x30)}}
        real = CHECKER["_slot_calls_preserve"].__globals__
        old = real["_CALLEE_BOUNDS"]
        real["_CALLEE_BOUNDS"] = {"synth_dynamic": (("r1", 0, None),)}
        try:
            self.assertFalse(CHECKER["_slot_calls_preserve"](consumer, facts, -8, 0, 2))
        finally:
            real["_CALLEE_BOUNDS"] = old

    def test_owned_walk_sanitizes_small_masked_index(self):
        """`&=` with a small const destroys owned pointer-ness."""
        consumer = consumer_of(
            "r1 = r7",
            "r1 &= 0xff",
            "r8 = r1",
            "exit",
        )
        facts = {0: {"r7": ("owned", 42, 0)}}
        self.assertFalse(CHECKER["_may_hold_owned"](consumer, facts, "r8", 3, 42))

    def test_owned_walk_reaches_through_wide_mask(self):
        """`&=` with a 64-bit const preserves possible owned-ness."""
        consumer = consumer_of(
            "r1 = r7",
            "r1 &= 0xfffffffffff0",
            "r8 = r1",
            "exit",
        )
        facts = {0: {"r7": ("owned", 42, 0)}}
        self.assertTrue(CHECKER["_may_hold_owned"](consumer, facts, "r8", 3, 42))

    def test_owned_walk_sanitizes_descriptor_field(self):
        """A ("field", N) fact is a scalar, never an owned row."""
        consumer = consumer_of(
            "r7 = *(u64 *)(r1 + 0x0)",
            "r8 = r7",
            "exit",
        )
        facts = {0: {"r1": ("descriptor", 99)}, 1: {"r7": ("field", 11)}}
        self.assertFalse(CHECKER["_may_hold_owned"](consumer, facts, "r8", 2, 42))

    def test_owned_walk_sanitizes_object_field(self):
        """An ("object_field", ...) fact is a scalar, never owned."""
        consumer = consumer_of(
            "r7 = *(u64 *)(r1 + 0x0)",
            "r8 = r7",
            "exit",
        )
        facts = {0: {"r1": ("descriptor", 99)}, 1: {"r7": ("object_field", 7, 3)}}
        self.assertFalse(CHECKER["_may_hold_owned"](consumer, facts, "r8", 2, 42))

    def test_owned_walk_sanitizes_scalar_payload(self):
        """A ("scalar", ...) fact is a scalar, never an owned row."""
        consumer = consumer_of(
            "r7 = *(u64 *)(r1 + 0x0)",
            "r8 = r7",
            "exit",
        )
        facts = {0: {"r1": ("descriptor", 99)}, 1: {"r7": ("scalar", 3, 32)}}
        self.assertFalse(CHECKER["_may_hold_owned"](consumer, facts, "r8", 2, 42))

    def test_owned_walk_result_rows_map_aware(self):
        """Copied lookup results inherit may-hold-owned by map.

        Supersedes result-is-clean: a result may hold owned
        rows unless its map is proven clean (copies inherit).
        """
        consumer = consumer_of(
            "call 0x1",
            "r8 = r0",
            "exit",
            calls={},
        )
        with self.subTest(lookup="START"):
            facts = {0: {"r1": ("map", "START")},
                     1: {"r0": ("result", 0)}}
            self.assertTrue(
                CHECKER["_may_hold_owned"](consumer, facts, "r8", 2, 42))
        with self.subTest(lookup="clean"):
            facts = {0: {"r1": ("map", "DESCRIPTORS")},
                     1: {"r0": ("result", 0)}}
            self.assertFalse(
                CHECKER["_may_hold_owned"](consumer, facts, "r8", 2, 42))

    def test_stack_walk_sanitizes_descriptor_field(self):
        """A ("field", N) fact is a scalar, never a frame pointer."""
        consumer = consumer_of(
            "r7 = *(u64 *)(r1 + 0x0)",
            "r8 = r7",
            "exit",
        )
        facts = {0: {"r1": ("descriptor", 99)}, 1: {"r7": ("field", 11)}}
        self.assertFalse(CHECKER["_may_hold_stack_ptr"](consumer, facts, "r8", 2))

    def test_owned_walk_sanitizes_flag_words(self):
        """Loaded/masked flag words are scalars, never owned rows."""
        EME = ("uprobe", "synth")
        for fact in [("stored_flag", EME, 7), ("stored_flag_masked", 0x100, 7),
                     ("switch_flag", EME), ("scope_flags", EME),
                     ("scope_flags_masked", 0x200)]:
            with self.subTest(fact=fact):
                consumer = consumer_of(
                    "r7 = *(u64 *)(r1 + 0x0)",
                    "r8 = r7",
                    "exit",
                )
                facts = {1: {"r7": fact}}
                self.assertFalse(CHECKER["_may_hold_owned"](consumer, facts, "r8", 2, 42))

    def test_stack_walk_sanitizes_flag_words(self):
        """Loaded/masked flag words are scalars, never frame pointers."""
        EME = ("uprobe", "synth")
        for fact in [("stored_flag", EME, 7), ("stored_flag_masked", 0x100, 7),
                     ("switch_flag", EME), ("scope_flags", EME),
                     ("scope_flags_masked", 0x200)]:
            with self.subTest(fact=fact):
                consumer = consumer_of(
                    "r7 = *(u64 *)(r1 + 0x0)",
                    "r8 = r7",
                    "exit",
                )
                facts = {1: {"r7": fact}}
                self.assertFalse(CHECKER["_may_hold_stack_ptr"](consumer, facts, "r8", 2))

    def test_slot_content_ignores_unreaching_store(self):
        """A store past the load cannot poison the slot read."""
        consumer = consumer_of(
            "r8 = *(u64 *)(r10 - 0x8)",
            "goto +0x1",
            "*(u64 *)(r10 - 0x8) = r7",
            "r8 = r8",
            "exit",
        )
        facts = {2: {"r7": ("owned", 42, 0)}}
        self.assertFalse(CHECKER["_may_hold_owned"](consumer, facts, "r8", 4, 42))

    def test_slot_content_keeps_reaching_store(self):
        """A store reaching the load still poisons the slot read."""
        consumer = consumer_of(
            "*(u64 *)(r10 - 0x8) = r7",
            "r8 = *(u64 *)(r10 - 0x8)",
            "exit",
        )
        facts = {0: {"r7": ("owned", 42, 0)}}
        self.assertTrue(CHECKER["_may_hold_owned"](consumer, facts, "r8", 2, 42))

    def test_slot_content_ignores_unreaching_unknown_write(self):
        """An unresolvable write past the load cannot poison the slot."""
        consumer = consumer_of(
            "r8 = *(u64 *)(r10 - 0x8)",
            "goto +0x1",
            "*(u64 *)(r7 + r1) = r2",
            "exit",
        )
        self.assertFalse(CHECKER["_may_hold_owned"](consumer, {}, "r8", 3, 42))

    def test_slot_content_ignores_clean_valued_unknown_base(self):
        """An unknown-base store of a clean value does not poison."""
        consumer = consumer_of(
            "r7 = r10",
            "r7 += r1",
            "*(u64 *)(r7 + 0x0) = r2",
            "r8 = *(u64 *)(r10 - 0x8)",
            "exit",
        )
        facts = {2: {"r2": ("constant", 5)}}
        self.assertFalse(CHECKER["_may_hold_owned"](consumer, facts, "r8", 4, 42))

    def test_slot_content_keeps_tainted_valued_unknown_base(self):
        """An unknown-base store of a tainted value still poisons."""
        consumer = consumer_of(
            "r7 = r10",
            "r7 += r1",
            "*(u64 *)(r7 + 0x0) = r2",
            "r8 = *(u64 *)(r10 - 0x8)",
            "exit",
        )
        facts = {2: {"r2": ("owned", 42, 0)}}
        self.assertTrue(CHECKER["_may_hold_owned"](consumer, facts, "r8", 4, 42))

    def test_preserve_clears_dynamic_write_off_frame(self):
        """A dynamic extent through non-frame memory clears."""
        consumer = consumer_of(
            "*(u64 *)(r10 - 0x8) = r7",
            "call -0x1",
            "r9 = *(u64 *)(r10 - 0x8)",
            "exit",
            calls={1: "synth_dynamic"},
        )
        facts = {1: {"r1": ("owned", 42, 0)}}
        real = CHECKER["_slot_calls_preserve"].__globals__
        old = real["_CALLEE_BOUNDS"]
        real["_CALLEE_BOUNDS"] = {"synth_dynamic": (("r1", 0, None),)}
        try:
            self.assertTrue(CHECKER["_slot_calls_preserve"](consumer, facts, -8, 0, 2))
        finally:
            real["_CALLEE_BOUNDS"] = old


if __name__ == "__main__":
    unittest.main()
