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


if __name__ == "__main__":
    unittest.main()
