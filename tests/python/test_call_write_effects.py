#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Central call write-effect model: one path, fail-closed sizes.

Standalone suite (synthetic fixtures, no eBPF objects needed):
every analysis that consumes memory facts (stack, owned, event)
goes through the single `_call_write_effects` model, and the
DEFAULT at every helper call and every BPF-to-BPF call kills all
memory facts the callee could reach. Unknown or negative constant
sizes are unknown size: they kill every overlapping fact.
"""

import ast
from pathlib import Path
import re
import runpy
import unittest

CHECKER_PATH = Path(__file__).resolve().parents[2] / "scripts/check-entry-object.py"
CHECKER = runpy.run_path(str(CHECKER_PATH))

HELPER_BYTES = "85 00 00 00 00 00 00 00"
INTERNAL_BYTES = "85 10 00 00 ff ff ff ff"
MOV_BYTES = "b7 00 00 00 00 00 00 00"
EXIT_BYTES = "95 00 00 00 00 00 00 00"


def synth_lines(call_text, helper=True):
    """Three-instruction objdump-shaped fixture with one call at pc 1."""
    call_bytes = HELPER_BYTES if helper else INTERNAL_BYTES
    return [
        f"       0:\t{MOV_BYTES}\tr0 = 0x0",
        f"       1:\t{call_bytes}\t{call_text}",
        f"       2:\t{EXIT_BYTES}\texit",
    ]


def consumer(cls, call_text, calls=None, helper=True):
    made = CHECKER[cls]("uprobe", "synth", synth_lines(call_text, helper),
                         calls or {})
    assert made.text[1] == call_text, made.text
    if helper:
        assert 1 in made.helper, "fixture helper call not recognized"
    else:
        assert 1 not in made.helper, "fixture internal call misparsed"
    return made


def store_consumer(cls, mem_text):
    """Three-instruction fixture with a memory op at pc 1."""
    lines = [
        "       0:\tb7 00 00 00 00 00 00 00\tr0 = 0x0",
        f"       1:\tb7 00 00 00 00 00 00 00\t{mem_text}",
        "       2:\t95 00 00 00 00 00 00 00\texit",
    ]
    made = CHECKER[cls]("uprobe", "synth", lines, {})
    assert made.text[1] == mem_text, made.text
    return made


class TestCentralCallWriteEffects(unittest.TestCase):
    """One call-effect model; absent args and bad sizes kill."""

    def test_listed_effect_absent_arg_kills_owned(self):
        # A listed callee whose effect argument is absent may address
        # any owned row: the owned facts die (fail closed). A
        # present stack argument is disjoint and keeps them.
        cases = (("p11_decode_params", "r4"),
                 ("_RNv_13p11scope_ebpf20capture_async_target", "r2"),
                 # capture_scalar is unlisted: absent-arg kill-all.
                 ("p11_capture_scalar", "r5"),
                 ("p11_walk_template", "r4"))
        for target, arg in cases:
            with self.subTest(target=target, arg="absent"):
                made = consumer("_OwnedCaller", "call -0x1",
                                {1: target}, helper=False)
                state = {("owned_word", 77, 0, 8): ("scalar", 6, 64),
                         "r10": ("stack", 0)}
                after = made.step(1, state)
                self.assertNotIn(("owned_word", 77, 0, 8), after,
                                 f"{target}: absent {arg} kept owned facts")
        with self.subTest(target="p11_decode_params", arg="stack"):
            made = consumer("_OwnedCaller", "call -0x1",
                            {1: "p11_decode_params"}, helper=False)
            state = {("owned_word", 77, 0, 8): ("scalar", 6, 64),
                     "r4": ("stack", -64), "r10": ("stack", 0)}
            after = made.step(1, state)
            self.assertIn(("owned_word", 77, 0, 8), after,
                          "disjoint stack effect arg must keep owned facts")
        with self.subTest(target="p11_decode_params", arg="owned-precise"):
            made = consumer("_OwnedCaller", "call -0x1",
                            {1: "p11_decode_params"}, helper=False)
            state = {("owned_word", 77, 0, 8): ("scalar", 6, 64),
                     ("owned_word", 77, 32, 8): ("scalar", 6, 64),
                     "r4": ("owned", 77, 0), "r10": ("stack", 0)}
            after = made.step(1, state)
            self.assertNotIn(("owned_word", 77, 0, 8), after,
                             "listed owned effect kept its footprint")
            self.assertIn(("owned_word", 77, 32, 8), after,
                          "listed owned effect killed disjoint words")

    def test_owned_bad_size_kills(self):
        # Unknown size is unknown size: negative, huge and
        # register sizes kill every overlapping owned fact.
        # Size 0 writes nothing and keeps facts (ruling).
        for size in (("constant", -8), ("constant", -1)):
            with self.subTest(size=size):
                for helper in ("call 0x70", "call 0x72"):
                    made = consumer("_OwnedCaller", helper)
                    state = {("owned_word", 77, 0, 8): ("scalar", 6, 64),
                             "r1": ("owned", 77, 0), "r2": size,
                             "r10": ("stack", 0)}
                    after = made.step(1, state)
                    self.assertNotIn(("owned_word", 77, 0, 8), after,
                                     f"{helper} size {size} kept owned facts")
        for size in (("constant", 1 << 40), None):
            with self.subTest(size=size, pin="huge/absent already kill"):
                made = consumer("_OwnedCaller", "call 0x70")
                state = {("owned_word", 77, 0, 8): ("scalar", 6, 64),
                         ("owned_word", 78, 0, 8): ("scalar", 6, 64),
                         ("owned_word", 79, 1 << 41, 8): ("scalar", 6, 64),
                         "r1": ("owned", 77, 0), "r10": ("stack", 0)}
                if size is not None:
                    state["r2"] = size
                after = made.step(1, state)
                self.assertNotIn(("owned_word", 77, 0, 8), after,
                                 f"size {size} must keep killing owned facts")
                self.assertNotIn(("owned_word", 78, 0, 8), after,
                                 f"size {size} must kill every row")
                self.assertNotIn(("owned_word", 79, 1 << 41, 8), after,
                                 f"size {size} kept a far row")

    def test_memset_owned_dst_kills_precisely_across_begins(self):
        # Memset through an owned base kills its row-relative
        # footprint in every token's row; disjoint words live.
        made = consumer("_OwnedCaller", "call -0x1",
                        {1: "memset"}, helper=False)
        state = {("owned_word", 77, 0, 8): ("scalar", 6, 64),
                 ("owned_word", 77, 32, 8): ("scalar", 6, 64),
                 ("owned_word", 78, 0, 8): ("scalar", 6, 64),
                 "r1": ("owned", 77, 0), "r2": ("constant", 0),
                 "r3": ("constant", 8), "r10": ("stack", 0)}
        after = made.step(1, state)
        self.assertNotIn(("owned_word", 77, 0, 8), after,
                         "memset kept its footprint")
        self.assertNotIn(("owned_word", 78, 0, 8), after,
                         "memset kept an aliased overlap")
        self.assertIn(("owned_word", 77, 32, 8), after,
                      "memset killed disjoint words")

    def test_memset_absent_dst_kills_owned(self):
        # Memset with an unresolved destination may write any owned
        # row: it is not an exemption.
        made = consumer("_OwnedCaller", "call -0x1",
                        {1: "memset"}, helper=False)
        state = {("owned_word", 77, 0, 8): ("scalar", 6, 64),
                 "r2": ("constant", 0), "r3": ("constant", 8),
                 "r10": ("stack", 0)}
        after = made.step(1, state)
        self.assertNotIn(("owned_word", 77, 0, 8), after,
                         "memset with absent dst kept owned facts")

    def test_buffer_kills_exactly_footprint(self):
        # Ruling precision (replaces the loop rule): a resolved
        # buffer kills ONLY its footprint; disjoint cells survive.
        for helper in ("call 0x4", "call 0x70", "call 0x71", "call 0x72",
                       "call 0x73"):
            with self.subTest(helper=helper):
                made = consumer("_SeedCaller", helper)
                state = {("stack", -64, 8): ("constant", 1),
                         ("stack", -128, 8): ("constant", 2),
                         "r1": ("stack", -64), "r2": ("constant", 8),
                         "r10": ("stack", 0)}
                after = made.step(1, state)
                self.assertNotIn(("stack", -64, 8), after,
                                 f"{helper} kept the overlapping cell")
                self.assertIn(("stack", -128, 8), after,
                              f"{helper} killed a disjoint cell")

    def test_buffer_byte_boundaries_kill_exactly_footprint(self):
        # Ruling: a resolved buffer kills ONLY [base, base+size)
        # (half-open exact); a write touching any byte of a cell
        # kills the whole cell; size 0 kills nothing; the page
        # cap is precise and cap+1 kills all.
        def run(helper, r1, r2, cells):
            made = consumer("_SeedCaller", helper)
            state = dict(cells)
            state.update({"r1": r1, "r2": r2, "r10": ("stack", 0)})
            return made.step(1, state)

        below = ("stack", -72, 8)
        above = ("stack", -56, 8)
        # Adjacent cells survive on both sides.
        with self.subTest(adjacent="both"):
            after = run("call 0x70", ("stack", -64), ("constant", 8),
                        {below: ("constant", 1),
                         above: ("constant", 2)})
            self.assertIn(below, after, "adjacent-below cell died")
            self.assertIn(above, after, "adjacent-above cell died")
        # One-byte overlaps kill at each end.
        with self.subTest(overlap="first-byte"):
            after = run("call 0x70", ("stack", -72), ("constant", 1),
                        {below: ("constant", 1)})
            self.assertNotIn(below, after, "one-byte overlap survived")
        with self.subTest(overlap="last-byte"):
            after = run("call 0x70", ("stack", -65), ("constant", 8),
                        {below: ("constant", 1)})
            self.assertNotIn(below, after, "one-byte overlap survived")
        # Size 0 kills nothing, even a containing cell.
        with self.subTest(size=0):
            after = run("call 0x70", ("stack", -64), ("constant", 0),
                        {below: ("constant", 1),
                         ("stack", -64, 8): ("constant", 2),
                         above: ("constant", 3)})
            self.assertIn(below, after, "size 0 killed a cell")
            self.assertIn(("stack", -64, 8), after, "size 0 killed a cell")
            self.assertIn(above, after, "size 0 killed a cell")
        # The page cap stays precise (other domains survive);
        # cap+1 kills everything reachable.
        with self.subTest(size="cap"):
            after = run("call 0x70", ("stack", -64),
                        ("constant", 0x1000),
                        {("stack", -64, 8): ("constant", 1),
                         ("owned_word", 77, 0, 8): ("scalar", 6, 64),
                         ("event_slot",): ("low", ("uprobe", "synth"))})
            self.assertNotIn(("stack", -64, 8), after,
                             "cap footprint survived")
            self.assertIn(("owned_word", 77, 0, 8), after,
                          "cap-precise stack write killed owned")
            self.assertIn(("event_slot",), after,
                          "cap-precise stack write killed event")
        with self.subTest(size="cap+1"):
            after = run("call 0x70", ("stack", -64),
                        ("constant", 0x1001),
                        {below: ("constant", 1),
                         above: ("constant", 2),
                         ("owned_word", 77, 0, 8): ("scalar", 6, 64),
                         ("event_slot",): ("low", ("uprobe", "synth"))})
            self.assertNotIn(below, after, "cap+1 kept stack")
            self.assertNotIn(above, after, "cap+1 kept stack")
            self.assertIn(("owned_word", 77, 0, 8), after,
                          "cap+1 stack write killed owned")
            self.assertIn(("event_slot",), after,
                          "cap+1 stack write killed event")

    def test_buffer_owned_event_boundaries_kill_exactly_footprint(self):
        # The ruling's precision covers owned and event buffer
        # destinations identically (half-open exact, size 0 clean).
        def run(cls, helper, r1, r2, cells):
            made = consumer(cls, helper)
            state = dict(cells)
            state.update({"r1": r1, "r2": r2, "r10": ("stack", 0)})
            return made.step(1, state)

        with self.subTest(domain="owned", shape="adjacent"):
            after = run("_OwnedCaller", "call 0x70", ("owned", 77, 0),
                        ("constant", 8),
                        {("owned_word", 77, 8, 8): ("scalar", 6, 64)})
            self.assertIn(("owned_word", 77, 8, 8), after,
                          "adjacent owned word died")
        with self.subTest(domain="owned", shape="overlap"):
            after = run("_OwnedCaller", "call 0x70", ("owned", 77, 0),
                        ("constant", 9),
                        {("owned_word", 77, 8, 8): ("scalar", 6, 64)})
            self.assertNotIn(("owned_word", 77, 8, 8), after,
                             "one-byte owned overlap survived")
        with self.subTest(domain="owned", shape="size-0"):
            after = run("_OwnedCaller", "call 0x70", ("owned", 77, 0),
                        ("constant", 0),
                        {("owned_word", 77, 0, 8): ("scalar", 6, 64)})
            self.assertIn(("owned_word", 77, 0, 8), after,
                          "size 0 killed an owned word")
        with self.subTest(domain="event", shape="overlap"):
            made = consumer("_SeedCaller", "call 0x70")
            state = {("event_slot",): ("low", ("uprobe", "synth")),
                     "r1": ("event", 0x60), "r2": ("constant", 16),
                     "r10": ("stack", 0)}
            self.assertNotIn(("event_slot",), made.step(1, state),
                             "overlapping event write kept the slot")
        with self.subTest(domain="event", shape="disjoint"):
            made = consumer("_SeedCaller", "call 0x70")
            state = {("event_slot",): ("low", ("uprobe", "synth")),
                     "r1": ("event", 0x0), "r2": ("constant", 8),
                     "r10": ("stack", 0)}
            self.assertIn(("event_slot",), made.step(1, state),
                          "disjoint event write killed the slot")

    def test_seed_mirrors_stack_verdicts_at_calls(self):
        # Seed markers mirror stack verdicts: an unlisted internal
        # call with a frame argument kills them all, and a buffer
        # kills overlapping seed while disjoint seed survives.
        with self.subTest(shape="unlisted internal call"):
            made = consumer("_SeedCaller", "call -0x1",
                            {1: "never_listed_xyz"}, helper=False)
            state = {("seed_marker", -64): True, "r1": ("stack", -64),
                     "r10": ("stack", 0)}
            after = made.step(1, state)
            self.assertNotIn(("seed_marker", -64), after,
                             "unlisted call kept seed markers")
        with self.subTest(shape="buffer helper"):
            made = consumer("_SeedCaller", "call 0x70")
            state = {("seed_marker", -64): True,
                     ("seed_marker", -128): True,
                     "r1": ("stack", -64),
                     "r2": ("constant", 8), "r10": ("stack", 0)}
            after = made.step(1, state)
            self.assertNotIn(("seed_marker", -64), after,
                             "buffer helper kept overlapping seed")
            self.assertIn(("seed_marker", -128), after,
                          "buffer helper killed disjoint seed")

    def test_listed_effect_absent_arg_kills_event(self):
        # Event-absent args fail closed like stack-absent args: a
        # listed callee whose effect argument is absent kills the
        # event slot.
        made = consumer("_SeedCaller", "call -0x1",
                        {1: "p11_decode_params"}, helper=False)
        state = {("event_slot",): ("low", ("uprobe", "synth")),
                 "r10": ("stack", 0)}
        after = made.step(1, state)
        self.assertNotIn(("event_slot",), after,
                         "absent effect arg kept the event slot")

    def test_return_unlisted_buffer_shape_kills_user_type(self):
        # The return-side user-type fact routes through the central
        # event verdict: every buffer shape (not just 0x70/0x72)
        # with an event destination kills it.
        made = consumer("_ReturnCaller", "call 0x71")
        state = {("event_user_type",): ("retained", 0x38, 32),
                 "r1": ("event", 0x60), "r2": ("constant", 32),
                 "r10": ("stack", 0)}
        after = made.step(1, state)
        self.assertNotIn(("event_user_type",), after,
                         "call 0x71 into the event region kept user_type")

    def test_tail_boundary_keeps_event_slot(self):
        # Tail fills state their effect in the central model (writes
        # at/above the tail boundary never hit the slot word); the
        # boundary itself stays a hard proof obligation.
        with self.subTest(boundary="met"):
            made = consumer("_ReturnCaller", "call -0x1",
                            {1: "x_object_tail_fill"}, helper=False)
            state = {("event_slot",): ("low", ("uprobe", "synth")),
                     ("event_user_type",): ("retained", 0x38, 32),
                     "r1": ("event", 0x170), "r10": ("stack", 0)}
            after = made.step(1, state)
            self.assertIn(("event_slot",), after,
                          "tail fill killed the slot it preserves")
            self.assertIn(("event_user_type",), after,
                          "tail fill killed the user type it preserves")
        with self.subTest(boundary="missed"):
            made = consumer("_ReturnCaller", "call -0x1",
                            {1: "x_object_tail_fill"}, helper=False)
            state = {("event_slot",): ("low", ("uprobe", "synth")),
                     "r1": ("event", 0), "r10": ("stack", 0)}
            with self.assertRaisesRegex(RuntimeError, "tail output boundary"):
                made.step(1, state)

    def test_closed_summaries_resolve_stated_output(self):
        # Closed summaries resolve through the central model: no
        # output keeps everything; a stated output resolves
        # exactly like a listed effect.
        with self.subTest(output="none"):
            made = consumer("_SeedCaller", "call -0x1",
                            {1: "synth_closed"}, helper=False)
            made.closed_callees = {"synth_closed": {"output": None}}
            state = {("stack", -64, 8): ("constant", 1),
                     ("owned_word", 77, 0, 8): ("scalar", 6, 64),
                     ("event_slot",): ("low", ("uprobe", "synth")),
                     "r1": ("stack", -64), "r10": ("stack", 0)}
            after = made.step(1, state)
            self.assertIn(("stack", -64, 8), after)
            self.assertIn(("owned_word", 77, 0, 8), after)
            self.assertIn(("event_slot",), after)
        with self.subTest(output="stack"):
            made = consumer("_SeedCaller", "call -0x1",
                            {1: "synth_closed"}, helper=False)
            made.closed_callees = {"synth_closed": {"output": ("r1", 16)}}
            state = {("stack", -64, 8): ("constant", 1),
                     ("stack", -128, 8): ("constant", 2),
                     "r1": ("stack", -64), "r10": ("stack", 0)}
            after = made.step(1, state)
            self.assertNotIn(("stack", -64, 8), after)
            self.assertIn(("stack", -128, 8), after)

    def test_remove_retires_row_content_proof_side(self):
        # Row death retires proof-side: remove and remove_reason
        # clear liveness and purge the row's owned words (a stale
        # word could otherwise prune a live path).
        for target in ("p11_owner_start_remove",
                       "p11_owner_start_remove_reason"):
            with self.subTest(target=target):
                made = consumer("_OwnedCaller", "call -0x1",
                                {1: target}, helper=False)
                made.proof = CHECKER["SinkProof"](
                    6, 0, True, ("owned", 77, 0))
                state = {("owned_word", 77, 0, 8): ("scalar", 6, 64),
                         ("live", 77): True,
                         "r7": ("owned", 77, 0), "r10": ("stack", 0)}
                after = made.step(1, state)
                self.assertNotIn(("live", 77), after,
                                 f"{target} kept liveness")
                self.assertNotIn(("owned_word", 77, 0, 8), after,
                                 f"{target} kept row content")

    def test_overlapping_write_kills_aliased_begin_rows(self):
        # Call-site tokens are not disjointness: a write through
        # one token kills overlapping words of every token's row
        # (same runtime row reachable through get and the rest).
        # Disjointness comes only from exact row-relative
        # intervals on one resolved base.
        made = consumer("_OwnedCaller", "call -0x1",
                        {1: "_RNv_13p11scope_ebpf20capture_async_target"},
                        helper=False)
        state = {("owned_word", 100, 0x100, 4): ("scalar", 6, 32),
                 ("owned_word", 100, 0, 8): ("scalar", 6, 64),
                 "r2": ("owned", 200, 0), "r10": ("stack", 0)}
        after = made.step(1, state)
        self.assertNotIn(("owned_word", 100, 0x100, 4), after,
                         "aliased row survived an overlapping write")
        self.assertIn(("owned_word", 100, 0, 8), after,
                      "row-relative disjoint word died")

    def test_plain_store_kills_aliased_begin_rows(self):
        # Plain stores are row-relative too: a store through one
        # token kills overlapping words of every token's row.
        lines = [
            "       0:\tb7 00 00 00 00 00 00 00\tr0 = 0x0",
            "       1:\t7b 17 00 01 00 00 00 00\t*(u64 *)(r7 + 0x100) = r1",
            "       2:\t95 00 00 00 00 00 00 00\texit",
        ]
        made = CHECKER["_OwnedCaller"]("uprobe", "synth", lines, {})
        state = {("owned_word", 100, 0x100, 8): ("scalar", 6, 64),
                 ("owned_word", 100, 0, 8): ("scalar", 6, 64),
                 "r7": ("owned", 200, 0), "r1": ("constant", 5),
                 "r10": ("stack", 0)}
        after = made.step(1, state)
        self.assertNotIn(("owned_word", 100, 0x100, 8), after,
                         "aliased row survived a plain store")
        self.assertIn(("owned_word", 100, 0, 8), after,
                      "row-relative disjoint word died")

    def test_atomic_kills_aliased_begin_rows(self):
        # The atomic owned-forget is row-relative too: an atomic
        # RMW through one token kills overlapping words of every
        # token's row. Both regex families (lock-prefixed and
        # cmpxchg) drive the guarded line.
        for label, text in (
                ("lock", "lock *(u64 *)(r7 + 0x100) += r1"),
                ("cmpxchg", "r0 = cmpxchg_64(r7 + 0x100, r0, r1)")):
            with self.subTest(spelling=label):
                lines = [
                    "       0:\tb7 00 00 00 00 00 00 00\tr0 = 0x0",
                    f"       1:\tb7 00 00 00 00 00 00 00\t{text}",
                    "       2:\t95 00 00 00 00 00 00 00\texit",
                ]
                made = CHECKER["_OwnedCaller"]("uprobe", "synth", lines, {})
                state = {("owned_word", 100, 0x100, 8): ("scalar", 6, 64),
                         ("owned_word", 100, 0, 8): ("scalar", 6, 64),
                         "r7": ("owned", 200, 0), "r1": ("constant", 5),
                         "r10": ("stack", 0)}
                after = made.step(1, state)
                self.assertNotIn(("owned_word", 100, 0x100, 8), after,
                                 f"{label} kept an aliased overlap")
                self.assertIn(("owned_word", 100, 0, 8), after,
                              f"{label} killed disjoint words")

    def test_gated_word_ignores_call_site_tokens(self):
        # The gated-word verdict never skips an overlapping
        # interval for token inequality.
        verdict = CHECKER["_gated_owned_verdict"](
            ("forget", frozenset({(0x100, 0x104)})), 7, "synth", None)
        self.assertTrue(verdict[0], "gated overlap did not clobber")
        self.assertTrue(
            any("gated word" in why for why in verdict[1]),
            f"untyped refusal: {verdict[1]}")

    def test_unlisted_scalar_args_kill_everything_reachable(self):
        # Unlisted/unresolved callees kill all reachable facts
        # whatever their argument types: scalar arguments do not
        # prove an unanalysed callee cannot reach rows (map
        # globals). Only listed callees get less.
        for target in ("never_listed_xyz", ""):
            with self.subTest(target=target or "unresolved"):
                made = consumer("_SeedCaller", "call -0x1",
                                {1: target} if target else {},
                                helper=False)
                state = {("stack", -64, 8): ("constant", 1),
                         ("owned_word", 77, 0, 8): ("scalar", 6, 64),
                         ("event_slot",): ("low", ("uprobe", "synth")),
                         "r1": ("constant", 0), "r2": ("constant", 0),
                         "r3": ("constant", 0), "r4": ("constant", 0),
                         "r5": ("constant", 0), "r10": ("stack", 0)}
                after = made.step(1, state)
                self.assertNotIn(("stack", -64, 8), after,
                                 f"{target}: scalar args kept stack")
                self.assertNotIn(("owned_word", 77, 0, 8), after,
                                 f"{target}: scalar args kept owned")
                self.assertNotIn(("event_slot",), after,
                                 f"{target}: scalar args kept event")

    def test_central_result_bases_resolve_by_map(self):
        # With facts, central resolves lookup-result bases by
        # map: proven-clean maps are owned-clean, START and
        # unresolved maps are owned-unknown. Without facts the
        # map is unresolvable (fail closed).
        made = consumer("_SeedCaller", "call 0x70")
        state = {"r1": ("result", 0), "r2": ("constant", 8),
                 "r10": ("stack", 0)}
        clean_facts = {1: dict(state),
                       0: {"r1": ("map", "DESCRIPTORS")}}
        _, _, owned = CHECKER["_call_write_effects"](
            made, state, 1, clean_facts)
        self.assertEqual(owned, "clean", "clean map killed owned")
        start_facts = {1: dict(state), 0: {"r1": ("map", "START")}}
        _, _, owned = CHECKER["_call_write_effects"](
            made, state, 1, start_facts)
        self.assertEqual(owned, "unknown", "START result kept owned")
        _, _, owned = CHECKER["_call_write_effects"](made, state, 1, None)
        self.assertEqual(owned, "unknown", "facts-free result kept owned")

    def test_pure_and_resolved_shapes_keep_facts(self):
        # Controls: the fail-closed model keeps what it proves
        # disjoint (map lookup results, resolved memset footprints,
        # scalar-arg unlisted calls for stack/event).
        with self.subTest(shape="map update outside START keeps owned"):
            made = consumer("_OwnedCaller", "call 0x2")
            state = {("owned_word", 77, 0, 8): ("scalar", 6, 64),
                     "r1": ("map", "OBJECT_START"), "r10": ("stack", 0)}
            after = made.step(1, state)
            self.assertIn(("owned_word", 77, 0, 8), after,
                          "non-START map update killed owned facts")
        with self.subTest(shape="START update kills owned"):
            made = consumer("_OwnedCaller", "call 0x2")
            state = {("owned_word", 77, 0, 8): ("scalar", 6, 64),
                     "r1": ("map", "START"), "r4": ("constant", 0),
                     "r10": ("stack", 0)}
            after = made.step(1, state)
            self.assertNotIn(("owned_word", 77, 0, 8), after,
                             "START update kept owned facts")
        with self.subTest(shape="create-only START update keeps owned"):
            made = consumer("_OwnedCaller", "call 0x2")
            state = {("owned_word", 77, 0, 8): ("scalar", 6, 64),
                     "r1": ("map", "START"), "r4": ("constant", 1),
                     "r10": ("stack", 0)}
            after = made.step(1, state)
            self.assertIn(("owned_word", 77, 0, 8), after,
                          "create-only START update killed owned facts")
        with self.subTest(shape="map lookup keeps owned"):
            made = consumer("_OwnedCaller", "call 0x1")
            state = {("owned_word", 77, 0, 8): ("scalar", 6, 64),
                     "r1": ("map", "START"), "r10": ("stack", 0)}
            after = made.step(1, state)
            self.assertIn(("owned_word", 77, 0, 8), after,
                          "pure helper killed owned facts")
        with self.subTest(shape="resolved memset keeps disjoint stack"):
            made = consumer("_SeedCaller", "call -0x1",
                            {1: "memset"}, helper=False)
            state = {("stack", -64, 8): ("constant", 1),
                     ("stack", -128, 8): ("constant", 2),
                     "r1": ("stack", -64), "r2": ("constant", 0),
                     "r3": ("constant", 8), "r10": ("stack", 0)}
            after = made.step(1, state)
            self.assertEqual(after.get(("stack", -64, 8)), ("constant", 0),
                             "memset must zero its own footprint")
            self.assertIn(("stack", -128, 8), after,
                          "resolved memset killed a disjoint cell")
        with self.subTest(shape="scalar-arg unlisted call kills stack"):
            made = consumer("_SeedCaller", "call -0x1",
                            {1: "never_listed_xyz"}, helper=False)
            state = {("stack", -64, 8): ("constant", 1),
                     "r1": ("constant", 0), "r2": ("constant", 0),
                     "r3": ("constant", 0), "r4": ("constant", 0),
                     "r5": ("constant", 0), "r10": ("stack", 0)}
            after = made.step(1, state)
            self.assertNotIn(("stack", -64, 8), after,
                             "scalar-arg call kept stack facts")


    def test_store_through_lookup_result_kills_unless_proven_clean(self):
        # F1: a store through a lookup result aliases every
        # reachable owned row unless the result's map is proven
        # clean in the flow table. START, diluted, unlisted and
        # flow-free results kill all words; a proven-clean flow
        # keeps them.
        text = "*(u32 *)(r0 + 0x100) = w1"
        words = {("owned_word", 77, 0x100, 4): ("scalar", 6, 32),
                 ("owned_word", 77, 0, 8): ("scalar", 6, 64)}
        kills = (
            ("start", ("result", 0), {0: {"r1": ("map", "START")}}),
            ("noflow", ("result", 0), None),
            ("diluted", ("result", "map"),
             {0: {"r1": ("map", "START")}}),
            ("unlisted-map", ("result", 0),
             {0: {"r1": ("map", "FUTURE_ROWS")}}),
            ("dot-maps", ("result", 0),
             {0: {"r1": ("map", ".maps")}}),
            ("proof-disagree", ("result", 0),
             {(0, 0): {"a": {"r1": ("map", "EVIDENCE")}},
              (0, 1): {"a": {"r1": ("map", "START")}}}),
        )
        for label, base, flow in kills:
            with self.subTest(base=label):
                made = store_consumer("_OwnedCaller", text)
                if flow is not None:
                    made._flow = flow
                state = dict(words)
                state.update({"r0": base, "r1": ("constant", 5),
                              "r10": ("stack", 0)})
                after = made.step(1, state)
                for word in words:
                    self.assertNotIn(word, after, f"{label} kept {word}")
        keeps = (
            ("clean-map", ("result", 0),
             {0: {"r1": ("map", "EVIDENCE")}}),
            ("clean-proof", ("result", 0),
             {(0, 0): {"a": {"r1": ("map", "EVIDENCE")}}}),
        )
        for label, base, flow in keeps:
            with self.subTest(base=label):
                made = store_consumer("_OwnedCaller", text)
                made._flow = flow
                state = dict(words)
                state.update({"r0": base, "r1": ("constant", 5),
                              "r10": ("stack", 0)})
                after = made.step(1, state)
                for word in words:
                    self.assertIn(word, after, f"{label} killed {word}")

    def test_atomic_through_lookup_result_kills_unless_proven_clean(self):
        # F1 atomics: both RMW spellings kill through START and
        # flow-free results and keep through proven-clean flows.
        words = {("owned_word", 77, 0x100, 8): ("scalar", 6, 64),
                 ("owned_word", 77, 0, 8): ("scalar", 6, 64)}
        for label, text in (
                ("lock", "lock *(u64 *)(r0 + 0x100) += r1"),
                ("cmpxchg", "r2 = cmpxchg_64(r0 + 0x100, r0, r1)")):
            with self.subTest(spelling=label, base="start"):
                made = store_consumer("_OwnedCaller", text)
                made._flow = {0: {"r1": ("map", "START")}}
                state = dict(words)
                state.update({"r0": ("result", 0),
                              "r1": ("constant", 5),
                              "r10": ("stack", 0)})
                after = made.step(1, state)
                for word in words:
                    self.assertNotIn(word, after,
                                     f"{label} START kept {word}")
            with self.subTest(spelling=label, base="noflow"):
                made = store_consumer("_OwnedCaller", text)
                state = dict(words)
                state.update({"r0": ("result", 0),
                              "r1": ("constant", 5),
                              "r10": ("stack", 0)})
                after = made.step(1, state)
                for word in words:
                    self.assertNotIn(word, after,
                                     f"{label} flow-free kept {word}")
            with self.subTest(spelling=label, base="clean"):
                made = store_consumer("_OwnedCaller", text)
                made._flow = {0: {"r1": ("map", "EVIDENCE")}}
                state = dict(words)
                state.update({"r0": ("result", 0),
                              "r1": ("constant", 5),
                              "r10": ("stack", 0)})
                after = made.step(1, state)
                for word in words:
                    self.assertIn(word, after,
                                  f"{label} clean killed {word}")

    def test_result_write_keeps_frame_and_seed_state(self):
        # Pins the kept frame/seed exemptions: map rows are
        # disjoint from the BPF frame whatever the map, so a
        # store through a START result keeps stack cells while
        # killing owned rows.
        made = store_consumer("_OwnedCaller", "*(u64 *)(r0 + 0x0) = r1")
        made._flow = {0: {"r1": ("map", "START")}}
        state = {("stack", -8, 8): ("constant", 1),
                 ("seed_marker", -8): True,
                 ("owned_word", 77, 0, 8): ("scalar", 6, 64),
                 "r0": ("result", 0), "r1": ("constant", 5),
                 "r10": ("stack", 0)}
        after = made.step(1, state)
        self.assertIn(("stack", -8, 8), after,
                      "result store killed the frame")
        self.assertIn(("seed_marker", -8), after,
                      "result store killed seed markers")
        self.assertNotIn(("owned_word", 77, 0, 8), after,
                         "START result kept owned rows")

    def test_atomic_result_base_keeps_seed_markers(self):
        # Pins the seed-marker atomic exemption: a result-base
        # atomic keeps seed markers (map rows disjoint from the
        # frame) while killing owned rows.
        made = store_consumer(
            "_OwnedCaller", "lock *(u64 *)(r0 + 0x0) += r1")
        made._flow = {0: {"r1": ("map", "START")}}
        state = {("seed_marker", -8): True,
                 ("owned_word", 77, 0, 8): ("scalar", 6, 64),
                 "r0": ("result", 0), "r1": ("constant", 5),
                 "r10": ("stack", 0)}
        after = made.step(1, state)
        self.assertIn(("seed_marker", -8), after,
                      "result atomic killed seed markers")
        self.assertNotIn(("owned_word", 77, 0, 8), after,
                         "START result atomic kept owned rows")

    def test_atomic_memory_result_base_keeps_frame(self):
        # Pins forget_atomic_memory: a result-base atomic keeps
        # stack and event (map rows disjoint from frame/event);
        # an unresolvable non-result base kills both.
        keep = {("stack", -8, 8): ("constant", 1),
                ("event_slot",): ("low", ("uprobe", "synth")),
                "r0": ("result", 0)}
        after = dict(keep)
        CHECKER["forget_atomic_memory"](
            after, "lock *(u64 *)(r0 + 0x0) += r1")
        self.assertIn(("stack", -8, 8), after,
                      "result atomic killed the frame")
        self.assertIn(("event_slot",), after,
                      "result atomic killed the event")
        kill = {("stack", -8, 8): ("constant", 1),
                ("event_slot",): ("low", ("uprobe", "synth"))}
        after = dict(kill)
        CHECKER["forget_atomic_memory"](
            after, "lock *(u64 *)(r0 + 0x0) += r1")
        self.assertNotIn(("stack", -8, 8), after,
                         "unresolved atomic kept the frame")
        self.assertNotIn(("event_slot",), after,
                         "unresolved atomic kept the event")

    def test_sink_proof_result_footprint_pins(self):
        # Pins the SinkProof footprint exemptions: a result-base
        # store keeps saved stack cells and a counter add
        # through a result is a known footprint.
        proof = CHECKER["SinkProof"](8, 0, True, ("owned", 7, 0))
        made = store_consumer("Consumer", "*(u64 *)(r0 + 0x0) = r1")
        before = {"r0": ("result", 0)}
        state = {("stack", -8, 8): ("constant", 1)}
        proof.transfer(made, 1, before, state)
        self.assertIn(("stack", -8, 8), state,
                      "sink proof killed frame on result store")
        proof.effect_start = ("owned", 7, 0)
        atomic = store_consumer(
            "Consumer", "lock *(u64 *)(r0 + 0x0) += r1")
        proof.transfer(atomic, 1, before, {})

    def test_owned_sink_proof_accepts_result_footprint(self):
        # Pins the kept _OwnedSinkProof exemptions: a result base
        # is a known (map-row) footprint for stores and atomics.
        # Soundness rests on the transfer kill (owned words die
        # in memory transfer before this proof reads them).
        proof = CHECKER["_OwnedSinkProof"](8, 0, True, ("owned", 7, 0))
        made = store_consumer("Consumer", "*(u64 *)(r0 + 0x0) = r1")
        before = {"r0": ("result", 0)}
        proof.transfer(made, 1, before, {})
        atomic = store_consumer(
            "Consumer", "lock *(u64 *)(r0 + 0x0) += r1")
        proof.transfer(atomic, 1, before, {})

    def test_return_proof_rejects_unproven_result_write(self):
        # _ReturnProof keeps START immutable: a store/atomic
        # through a lookup result is accepted only for a
        # proven-clean map.
        proof = CHECKER["_ReturnProof"](0, True, 7, "object", {})
        store = store_consumer("Consumer", "*(u32 *)(r0 + 0x100) = w1")
        before = {"r0": ("result", 0)}
        with self.assertRaisesRegex(RuntimeError, "immutable START"):
            proof.transfer(store, 1, before, {})
        atomic = store_consumer(
            "Consumer", "lock *(u32 *)(r0 + 0x100) += w1")
        with self.assertRaisesRegex(RuntimeError, "immutable or unknown atomic"):
            proof.transfer(atomic, 1, before, {})
        store._flow = {0: {"r1": ("map", "EVIDENCE")}}
        proof.transfer(store, 1, before, {})
        atomic._flow = {0: {"r1": ("map", "EVIDENCE")}}
        proof.transfer(atomic, 1, before, {})

    def test_map_write_owned_verdicts_pinned(self):
        # Pins _map_write_owned: only START (without NOEXIST),
        # .maps and unknown targets kill owned rows.
        owned = CHECKER["_map_write_owned"]
        self.assertEqual(
            owned({"r1": ("map", "DESCRIPTORS")}, "call 0x2"), "clean")
        self.assertEqual(
            owned({"r1": ("map", "START"), "r4": ("constant", 0)},
                  "call 0x2"), "unknown")
        self.assertEqual(
            owned({"r1": ("map", "START"), "r4": ("constant", 1)},
                  "call 0x2"), "clean")
        self.assertEqual(
            owned({"r1": ("map", ".maps")}, "call 0x2"), "unknown")
        self.assertEqual(owned({}, "call 0x2"), "unknown")
        self.assertEqual(
            owned({"r1": ("map", "START")}, "call 0x3"), "unknown")

    def test_join_drops_map_disagreement(self):
        # The flow stash reads site r1 mid-run; soundness needs
        # map disagreement (and map-vs-absent) to join toward
        # dropped, never map to map, so manufacture stops and
        # downstream readers re-queue against the final table.
        join = CHECKER["join_fact"]
        self.assertIsNone(join(("map", "EVIDENCE"), ("map", "START")))
        self.assertIsNone(join(("map", "EVIDENCE"), None))
        self.assertIsNone(join(None, ("map", "EVIDENCE")))
        self.assertEqual(join(("map", "EVIDENCE"), ("map", "EVIDENCE")),
                         ("map", "EVIDENCE"))

    def test_flow_stash_resolves_clean_map_end_to_end(self):
        # The stash is live during facts(): a store through a
        # clean-map lookup result keeps owned words through a
        # full worklist run. Removing the stash assignments kills
        # them (mutant flow-stash-removed).
        lines = [
            "       0:\t85 00 00 00 01 00 00 00\tcall 0x1",
            "       1:\tb7 00 00 00 00 00 00 00\t*(u64 *)(r0 + 0x0) = r1",
            "       2:\t95 00 00 00 00 00 00 00\texit",
        ]
        made = CHECKER["_OwnedCaller"]("uprobe", "synth", lines, {})
        assert 0 in made.helper, "fixture lookup not recognized"
        facts = made.facts({"r1": ("map", "EVIDENCE"),
                            "r10": ("stack", 0),
                            ("owned_word", 77, 0, 8): ("scalar", 6, 64)})
        self.assertEqual(facts[1]["r0"], ("result", 0),
                         "lookup did not manufacture a result")
        self.assertIn(("owned_word", 77, 0, 8), facts[2],
                      "clean result store killed owned words")

    def assert_refuses_unknown(self, made, state, text, pc=1):
        # An unknown memory write refuses loudly: the verdict
        # is a typed record (reason enum + section/name/pc +
        # text), asserted by exact field equality, never by
        # matching message text.
        with self.assertRaises(CHECKER["RefusalError"]) as refused:
            made.step(pc, state)
        err = refused.exception
        self.assertIs(err.reason,
                      CHECKER["RefusalReason"].UNKNOWN_MEM_WRITE)
        self.assertEqual(err.section, made.section)
        self.assertEqual(err.name, made.name)
        self.assertEqual(err.pc, pc)
        self.assertEqual(err.text, text)
        self.assertEqual(
            str(err),
            f"{made.section}:{made.name}:{pc}: "
            f"unknown_mem_write refused: {text}")

    def test_xadd_spellings_refuse_typed(self):
        # Twins: xadd spellings (parsed nowhere) refuse with
        # the typed reason, while a non-memory register op
        # completes and keeps owned rows.
        words = {("owned_word", 77, 0x10, 8): ("scalar", 6, 64)}
        for text in ("xadd_32(r1)", "r0 = xadd_32(r1)"):
            with self.subTest(text=text):
                made = store_consumer("_OwnedCaller", text)
                state = dict(words)
                state.update({"r0": ("owned", 77, 0),
                              "r1": ("owned", 77, 0x10),
                              "r10": ("stack", 0)})
                self.assert_refuses_unknown(made, state, text)
        with self.subTest(text="register-keep-twin"):
            made = store_consumer("_OwnedCaller", "r1 += 0x0")
            state = dict(words)
            state.update({"r1": ("owned", 77, 0x10),
                          "r10": ("stack", 0)})
            after = made.step(1, state)
            for word in words:
                self.assertIn(word, after,
                              "register op killed owned rows")

    def test_unknown_write_refuses_in_owned_and_return(self):
        # The refusal fires in every layer that dispatches
        # writes: the owned caller and the return caller both
        # refuse unparseable memory text.
        made = store_consumer("_OwnedCaller", "r0 = xadd_32(r1)")
        state = {("seed_marker", -8): True,
                 ("owned_word", 77, 0x10, 8): ("scalar", 6, 64),
                 "r0": ("owned", 77, 0),
                 "r1": ("owned", 77, 0x10),
                 "r10": ("stack", 0)}
        self.assert_refuses_unknown(made, state, "r0 = xadd_32(r1)")
        made = store_consumer("_ReturnCaller", "xadd_32(r1)")
        state = {("event_user_type",): ("retained", 0x38, 32),
                 "r1": ("owned", 77, 0x10),
                 "r10": ("stack", 0)}
        self.assert_refuses_unknown(made, state, "xadd_32(r1)")

    def test_unsupported_and_malformed_store_text_refuses(self):
        # Twins: memory-shaped but unparseable texts refuse
        # with the typed reason, while a parsed disjoint
        # store completes and keeps owned rows.
        words = {("owned_word", 77, 0x10, 8): ("scalar", 6, 64)}
        for text in ("*(u64 *)(r1 + 0x0)", "*(u64 *)(r1 + 0x0) = "):
            with self.subTest(text=text):
                made = store_consumer("_OwnedCaller", text)
                state = dict(words)
                state.update({"r1": ("owned", 77, 0x10),
                              "r10": ("stack", 0)})
                self.assert_refuses_unknown(made, state, text)
        with self.subTest(text="parsed-disjoint-keep-twin"):
            made = store_consumer(
                "_OwnedCaller", "*(u64 *)(r10 - 0x8) = r1")
            state = dict(words)
            state.update({"r1": ("constant", 5),
                          "r10": ("stack", 0)})
            after = made.step(1, state)
            for word in words:
                self.assertIn(word, after,
                              "disjoint store killed owned rows")

    def test_refused_branch_join_stays_refused(self):
        # A join of a refused path with a clean bypass arm
        # refuses: the unknown write on one diamond arm makes
        # the whole facts() refuse. Healthy twin: a parsed
        # disjoint store on the arm completes the join.
        for text, healthy in (("xadd_32(r1)", False),
                              ("*(u64 *)(r10 - 0x8) = r1", True)):
            with self.subTest(text=text):
                lines = [
                    "       0:\tb7 00 00 00 00 00 00 00\t"
                    "if r0 != 0x0 goto +0x2",
                    f"       1:\tb7 00 00 00 00 00 00 00\t{text}",
                    "       2:\tb7 00 00 00 00 00 00 00\t"
                    "r2 = 0x0",
                    "       3:\t95 00 00 00 00 00 00 00\t"
                    "exit",
                ]
                made = CHECKER["_OwnedCaller"](
                    "uprobe", "synth", lines, {})
                initial = {"r10": ("stack", 0),
                           "r0": ("constant", 0),
                           "r1": ("owned", 77, 0x10)}
                if healthy:
                    made.facts(initial)
                else:
                    with self.assertRaises(
                            CHECKER["RefusalError"]) as refused:
                        made.facts(initial)
                    err = refused.exception
                    self.assertIs(
                        err.reason,
                        CHECKER["RefusalReason"].UNKNOWN_MEM_WRITE)
                    self.assertEqual(err.pc, 1)
                    self.assertEqual(err.text, text)

    def test_return_proof_refuses_unknown_write(self):
        # Proof-level closing test (Devin cont18 probe): a
        # return proof refuses xadd and malformed shapes with
        # the typed record, and still refuses the parsed
        # START write through the plain require channel (not
        # the unknown verdict).
        for text, typed in (
                ("xadd_32(r1)", True),
                ("*(u64 *)(r1 + 0x0) = ", True),
                ("*(u64 *)(r1 + 0x0) = r2", False)):
            with self.subTest(text=text):
                lines = [
                    f"       0:\tb7 00 00 00 00 00 00 00\t{text}",
                    "       1:\t95 00 00 00 00 00 00 00\t"
                    "exit",
                ]
                made = CHECKER["_ReturnCaller"](
                    "uretprobe", "synth", lines, {})
                proof = CHECKER["_ReturnProof"](0, True, 7, "ordinary", {})
                proof.submits.add(0)
                initial = {"r10": ("stack", 0),
                           ("retired",): True,
                           ("settled",): True,
                           ("reservation",): "disposed"}
                with self.assertRaises(RuntimeError) as refused:
                    made.facts(initial, proof)
                err = refused.exception
                if typed:
                    self.assertIsInstance(err, CHECKER["RefusalError"])
                    self.assertIs(
                        err.reason,
                        CHECKER["RefusalReason"].UNKNOWN_MEM_WRITE)
                    self.assertEqual(err.pc, 0)
                    self.assertEqual(err.text, text)
                else:
                    self.assertNotIsInstance(
                        err, CHECKER["RefusalError"])
                    self.assertIn(
                        "unknown or immutable START", str(err))

    def test_flow_stash_clears_after_facts(self):
        # The flow table is live only during facts(): a stale
        # table must never clean a later direct transfer.
        made = store_consumer("_OwnedCaller", "*(u64 *)(r7 + 0x100) = r1")
        made.facts({"r7": ("owned", 7, 0), "r1": ("constant", 1),
                    "r10": ("stack", 0)})
        self.assertIsNone(getattr(made, "_flow", None),
                          "flow stash leaked past facts()")

    def test_corpus_write_completeness_exact(self):
        # Every classifier write kills a pre-seeded owned row in
        # every owned-managing transfer (unknown writes refuse
        # outright); only classifier non-writes keep it. Exact
        # set equality: a dispatch branch that bypasses the
        # classifier (an early return ahead of it, a spelling
        # check that swallows a write shape) breaks the
        # survivor set. _ClosedEffectsCaller is excluded: it
        # needs an effect proof to run, and its memory path is
        # Consumer.transfer via super(), covered.
        corpus = shape_corpus()
        classify = CHECKER["_transfer_mem_write"]
        survivors = set()
        for cls in ("Consumer", "_SeedCaller", "_OwnedCaller",
                    "_ReturnCaller", "_SwitchConsumer"):
            for text in corpus:
                with self.subTest(consumer=cls, text=text):
                    made = corpus_consumer(cls, text)
                    state = {("owned_word", 77, 0x10, 8):
                             ("scalar", 6, 64),
                             "r10": ("stack", 0),
                             "r1": ("map", "EVIDENCE")}
                    mem = classify(text)
                    if mem is not None and mem[0] == "unknown":
                        with self.assertRaises(
                                CHECKER["RefusalError"],
                                msg=text) as refused:
                            made.step(1, state)
                        err = refused.exception
                        self.assertIs(
                            err.reason,
                            CHECKER["RefusalReason"].UNKNOWN_MEM_WRITE,
                            text)
                        self.assertEqual(err.pc, 1, text)
                        self.assertEqual(err.text, text)
                        continue
                    if mem is not None:
                        state["r" + mem[2]] = ("result", 0)
                    after = made.step(1, state)
                    if ("owned_word", 77, 0x10, 8) in after:
                        survivors.add((cls, text))
        expected = {(cls, text)
                    for cls in ("Consumer", "_SeedCaller",
                                "_OwnedCaller", "_ReturnCaller",
                                "_SwitchConsumer")
                    for text in corpus
                    if classify(text) is None}
        self.assertEqual(survivors, expected,
                         "owned survived a classifier write (or "
                         "a non-write killed it)")

    def test_proof_mode_flow_resolves_clean_map(self):
        # In proof mode, an OBJECT_DESCRIPTORS lookup keeps its
        # site tag (the manufacture dilution excludes it), so a
        # result-base atomic through it ACCEPTs. Removing the
        # proof-mode stash set flips this to refuse.
        lines = [
            "       0:\t85 00 00 00 01 00 00 00\tcall 0x1",
            "       1:\tb7 00 00 00 00 00 00 00\t"
            "lock *(u64 *)(r0 + 0x0) += r1",
            "       2:\t95 00 00 00 00 00 00 00\texit",
        ]
        made = CHECKER["_ReturnCaller"]("uprobe", "synth", lines, {})
        proof = CHECKER["_ReturnProof"](0, True, 7, "object", {})
        # Witnesses for obligations outside this unit (submit,
        # base outputs); the test targets the atomic transfer
        # and the stash, not emission.
        proof.submits.add(0)
        proof.base_outputs.add(0)
        made.facts({"r1": ("map", "OBJECT_DESCRIPTORS"),
                    "r10": ("stack", 0),
                    ("retired",): True, ("settled",): True}, proof)

    def test_sink_proof_atomic_gate_refuses_unproven(self):
        # The SinkProof atomic gate routes through the
        # classifier: an atomic through a base that is
        # neither the frame nor a result refuses.
        proof = CHECKER["SinkProof"](8, 0, True, ("owned", 7, 0))
        proof.effect_start = ("owned", 7, 0)
        made = store_consumer(
            "Consumer", "lock *(u64 *)(r1 + 0x0) += r2")
        before = {"r1": ("constant", 0), "r2": ("constant", 1)}
        with self.assertRaisesRegex(
                RuntimeError, "unsupported callee memory footprint"):
            proof.transfer(made, 1, before, {})

    def test_closed_effects_proof_refuses_atomics(self):
        # Twins: the closed-effects gate refuses atomic
        # spellings via the classifier and accepts a plain
        # register move.
        proof = CHECKER["_ClosedEffectsProof"]({}, frozenset())
        made = store_consumer(
            "Consumer", "lock *(u64 *)(r1 + 0x0) += r2")
        with self.assertRaisesRegex(
                RuntimeError, "memory atomic footprint"):
            proof.transfer(made, 1, {"r1": ("stack", -8),
                                     "r2": ("constant", 1)}, {})
        made = store_consumer("Consumer", "r9 = 0x0")
        proof.transfer(made, 1, {}, {})

    def test_sink_proof_gate_refuses_xadd(self):
        # Bare xadd refuses through the routed gate (the old
        # spelling gate never saw it: no atomic/xchg/lock
        # substring).
        proof = CHECKER["SinkProof"](8, 0, True, ("owned", 7, 0))
        proof.effect_start = ("owned", 7, 0)
        made = store_consumer("Consumer", "xadd_32(r1)")
        with self.assertRaisesRegex(
                RuntimeError, "unsupported callee memory footprint"):
            proof.transfer(made, 1, {"r1": ("stack", -8)}, {})

    def test_closed_effects_gate_refuses_xadd(self):
        # Bare xadd refuses at the atomic gate itself, not at
        # the later unknown-instruction fallback.
        proof = CHECKER["_ClosedEffectsProof"]({}, frozenset())
        made = store_consumer("Consumer", "xadd_32(r1)")
        with self.assertRaisesRegex(
                RuntimeError, "memory atomic footprint"):
            proof.transfer(made, 1, {"r1": ("stack", -8)}, {})

    def test_owned_sink_proof_gate_refuses_xadd(self):
        # Bare xadd refuses through the routed gate (the old
        # spelling gate skipped it).
        proof = CHECKER["_OwnedSinkProof"](8, 0, True, ("owned", 7, 0))
        made = store_consumer("Consumer", "xadd_32(r1)")
        with self.assertRaisesRegex(
                RuntimeError,
                "request publication unknown/side atomic output footprint"):
            proof.transfer(made, 1, {}, {})

    def test_return_proof_gate_refuses_xadd(self):
        # Bare xadd refuses through the routed gate (the old
        # spelling gate skipped it).
        proof = CHECKER["_ReturnProof"](0, True, 7, "ordinary", {})
        made = store_consumer("Consumer", "xadd_32(r1)")
        with self.assertRaisesRegex(
                RuntimeError, "immutable or unknown atomic footprint"):
            proof.transfer(made, 1, {}, {})

    def test_proof_mode_flow_clears_after_facts(self):
        # The proof-mode flow table is live only during
        # facts(): it must be None afterwards. A bare
        # non-present proof carries no obligations.
        lines = [
            "       0:\tb7 00 00 00 00 00 00 00\tr0 = 0x0",
            "       1:\t95 00 00 00 00 00 00 00\texit",
        ]
        made = CHECKER["_ReturnCaller"]("uprobe", "synth", lines, {})
        proof = CHECKER["SinkProof"](8, 0, False, ("owned", 7, 0))
        made.facts({"r10": ("stack", 0)}, proof)
        self.assertIsNone(getattr(made, "_flow", None),
                          "proof flow stash leaked past facts()")

    def test_effect_size_valid_clauses(self):
        # The central size rule, clause by clause: only a
        # non-negative constant within the page cap resolves
        # exactly. Absent, non-constant, negative, and over-cap
        # sizes fail closed (a BPF -0x1 is u64-max, never a
        # small interval). Each row kills its clause: dropping
        # the None guard, the constant tag, the lower bound, or
        # the cap flips the pinned verdict.
        cap = CHECKER["_EFFECT_SIZE_CAP"]
        valid = CHECKER["_effect_size_valid"]
        for size, want, clause in (
                (None, False, "absent"),
                (("finite", frozenset({0})), False, "non-constant"),
                (("stack", -8), False, "non-constant-tag"),
                (("constant", -1), False, "negative-u64-max"),
                (("constant", -8), False, "negative"),
                (("constant", 0), True, "zero-writes-nothing"),
                (("constant", 1), True, "one"),
                (("constant", 72), True, "object-size"),
                (("constant", cap - 1), True, "cap-minus-one"),
                (("constant", cap), True, "cap"),
                (("constant", cap + 1), False, "cap-plus-one"),
                (("constant", 1 << 40), False, "huge"),
                (("constant", (1 << 64) - 1), False, "u64-max")):
            with self.subTest(size=size, clause=clause):
                self.assertIs(valid(size), want,
                              f"size {size!r} must be {want}")

    def test_audit_buffer_extent_validates_size(self):
        # The audit's buffer-helper extent uses the central size
        # rule: a synthetic arg1-buffer callee derives exactly for
        # valid sizes and dynamic for cap+1, -0x1 and non-constant
        # sizes. This kills the twin site no real body exercises
        # (every audited buffer base is own-frame, skipped before
        # the extent matters).
        audit = runpy.run_path(str(CHECKER_PATH.parents[1]
                                   / "tests/python/test_entry_object.py"))
        cap = CHECKER["_EFFECT_SIZE_CAP"]

        def derive(r2line):
            audit["OBJECTS"]["synth"] = (
                "Disassembly of section .text:\n"
                "0000000000000000 <synth_buf>:\n"
                f"       0:\tb7 00 00 00 00 00 00 00\t{r2line}\n"
                "       1:\t85 00 00 00 70 00 00 00\tcall 0x70\n"
                "       2:\t95 00 00 00 00 00 00 00\texit\n")
            return audit["_audit_body"]("synth", "synth_buf", None, None)

        for r2line, want in (
                ("r2 = 0x8", (("r1", 0, 8),)),
                ("r2 = 0x0", (("r1", 0, 0),)),
                (f"r2 = {cap:#x}", (("r1", 0, cap),)),
                (f"r2 = {cap + 1:#x}", (("r1", 0, None),)),
                ("r2 = -0x1", (("r1", 0, None),)),
                ("r2 = r3", (("r1", 0, None),))):
            with self.subTest(size=r2line):
                self.assertEqual(derive(r2line), want,
                                 f"{r2line} mis-derived")


DEVIN_PROBE_STRINGS = (
    "*(u64 *)(r1 + 0x0)",
    "xadd_32(r1)",
    "r0 = xadd_32(r1)",
    "*(u64 *)(r1 + 0x0) = ",
)


def shape_corpus():
    """Union of both pinned classifier tables plus probes.

    Both tables are read out of the models suite by AST
    (not duplicated): new pinned shapes join the corpus
    automatically. Order-stable, deduplicated.
    """
    root = CHECKER_PATH.parents[1]
    tree = ast.parse((root / "tests/python/test_switch_proof_models.py"
                      ).read_text())

    def table_texts(name):
        method = next(node for node in ast.walk(tree)
                      if isinstance(node, ast.FunctionDef)
                      and node.name == name)
        assign = next(node for node in ast.walk(method)
                      if isinstance(node, ast.Assign)
                      and any(isinstance(target, ast.Name)
                              and target.id == "table"
                              for target in node.targets))
        return [entry.elts[0].value for entry in assign.value.elts
                if isinstance(entry, ast.Tuple) and entry.elts
                and isinstance(entry.elts[0], ast.Constant)]

    texts = [*table_texts("test_mem_write_classifier_table"),
             *table_texts("test_transfer_mem_write_table")]
    corpus = list(dict.fromkeys([*texts, *DEVIN_PROBE_STRINGS]))
    assert len(texts) >= 14, "classifier tables shrank?"
    assert "xadd_32(r1)" in corpus, "xadd row lost?"
    assert "*(u64 *)(r1 + 0x0) = " in corpus, "unknown row lost?"
    assert "lock garbage" in corpus, "lock-prefix row lost?"
    assert all(probe in corpus for probe in DEVIN_PROBE_STRINGS)
    return corpus


def corpus_consumer(cls, text):
    """Four-instruction fixture (branch targets stay in range)."""
    if text.startswith("call "):
        code = "85 00 00 00 01 00 00 00"
    else:
        code = "b7 00 00 00 00 00 00 00"
    lines = [
        "       0:\tb7 00 00 00 00 00 00 00\tr0 = 0x0",
        f"       1:\t{code}\t{text}",
        "       2:\t95 00 00 00 00 00 00 00\texit",
        "       3:\t95 00 00 00 00 00 00 00\texit",
    ]
    if cls == "_SwitchConsumer":
        return CHECKER[cls]("uprobe", "synth", lines, {}, set(),
                            ("uprobe", "synth"))
    return CHECKER[cls]("uprobe", "synth", lines, {})


MEMORY_KEY_LITERALS = frozenset(
    {"seed_marker", "event_slot", "event_user_type", "owned_word"})
FORGET_CALLS = frozenset(
    {"forget_stack", "forget_owned", "forget_event_slot",
     "forget_atomic_memory"})


def _call_handling_bodies(tree, cls_name):
    """If-bodies in <cls>.transfer that dispatch on calls.

    A call-handling If is one whose test mentions the callee
    target, the call map, the helper set, or a call literal.
    """
    cls = next(node for node in ast.walk(tree)
               if isinstance(node, ast.ClassDef) and node.name == cls_name)
    transfer = next(node for node in cls.body
                    if isinstance(node, ast.FunctionDef)
                    and node.name == "transfer")
    bodies = []
    for node in ast.walk(transfer):
        if not isinstance(node, ast.If):
            continue
        mentions = False
        for sub in ast.walk(node.test):
            if isinstance(sub, ast.Name) and sub.id == "target":
                mentions = True
            elif isinstance(sub, ast.Attribute) and sub.attr in (
                    "calls", "helper"):
                mentions = True
            elif (isinstance(sub, ast.Constant) and sub.value == "call "):
                mentions = True
        if mentions:
            bodies.append(node)
    return bodies


class TestSingleCallEffectPath(unittest.TestCase):
    """Grep-level proof: no second call-effect path.

    Consumer call-handling code applies the central
    `_call_write_effects` verdicts; it never computes its own
    forgets, pops, dels, clears, state rebindings, or size caps.
    Result facts and zeroing installs (plain SetItem, verified
    downstream by the proofs) stay local. The closed-effects
    derivation proof is upstream of the model (it derives the
    summaries the model consumes), not a second consumption
    path, so it is out of scope here.
    """

    @classmethod
    def setUpClass(cls):
        cls.tree = ast.parse(CHECKER_PATH.read_text())
        by_name = {}
        for node in ast.walk(cls.tree):
            if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
                by_name.setdefault(node.name, node)
        cls.by_name = by_name

    def _assert_no_second_path(self, cls_name):
        bodies = _call_handling_bodies(self.tree, cls_name)
        self.assertTrue(bodies, f"{cls_name}.transfer has no call handling")
        for body in bodies:
            for sub in ast.walk(body):
                if (isinstance(sub, ast.Call)
                        and isinstance(sub.func, ast.Name)
                        and sub.func.id in FORGET_CALLS):
                    self.fail(f"{cls_name}.transfer computes forgets "
                              f"at line {sub.lineno}")
                if (isinstance(sub, ast.Call)
                        and isinstance(sub.func, ast.Attribute)
                        and sub.func.attr in ("pop", "clear")):
                    self.fail(f"{cls_name}.transfer invalidates facts "
                              f"at line {sub.lineno}")
                if isinstance(sub, ast.Delete):
                    self.fail(f"{cls_name}.transfer dels facts "
                              f"at line {sub.lineno}")
                targets = []
                if isinstance(sub, (ast.Assign, ast.AnnAssign)):
                    targets = (sub.targets if isinstance(sub, ast.Assign)
                               else [sub.target])
                elif isinstance(sub, ast.NamedExpr):
                    targets = [sub.target]
                if any(isinstance(target, ast.Name) and target.id == "state"
                       for target in targets):
                    self.fail(f"{cls_name}.transfer rebinds state "
                              f"at line {sub.lineno}")
                if isinstance(sub, ast.Constant) and sub.value == 512:
                    self.fail(f"{cls_name}.transfer caps a size at 512 "
                              f"at line {sub.lineno}")

    def test_consumer_call_handling_applies_central_only(self):
        for cls_name in ("_SeedCaller", "_OwnedCaller", "_ReturnCaller"):
            with self.subTest(consumer=cls_name):
                self._assert_no_second_path(cls_name)

    def test_switch_call_handling_names_no_memory_keys(self):
        # The switch consumer keeps its register-lifetime purge
        # (values, not memory facts); it must never grow its own
        # memory-effect code.
        bodies = _call_handling_bodies(self.tree, "_SwitchConsumer")
        self.assertTrue(bodies, "_SwitchConsumer.transfer lost call handling")
        for body in bodies:
            for sub in ast.walk(body):
                if (isinstance(sub, ast.Call)
                        and isinstance(sub.func, ast.Name)
                        and sub.func.id in FORGET_CALLS):
                    self.fail("_SwitchConsumer.transfer computes forgets "
                              f"at line {sub.lineno}")
                if (isinstance(sub, ast.Constant)
                        and sub.value in MEMORY_KEY_LITERALS):
                    self.fail("_SwitchConsumer.transfer names memory keys "
                              f"at line {sub.lineno}")

    def test_gated_clobber_gate_has_no_size_cap_or_classifier(self):
        # The gated-word clobber gate consumes the central model:
        # no 512 size cap and no parallel base classification at
        # buffer, memset, or internal calls. The delegated owned
        # verdict helper is in scope too (it interprets central
        # intervals; a second path there must fail here).
        for name in ("_gated_call_clobbers", "_gated_owned_verdict"):
            gate = self.by_name[name]
            for sub in ast.walk(gate):
                if isinstance(sub, ast.Constant) and sub.value == 512:
                    self.fail(f"{name} caps a size at 512 "
                              f"at line {sub.lineno}")
                if (isinstance(sub, ast.Call)
                        and isinstance(sub.func, ast.Name)
                        and sub.func.id == "_classify_base"):
                    self.fail(f"{name} classifies bases itself "
                              f"at line {sub.lineno}")

    def test_no_token_based_disjointness_outside_pin(self):
        # Mechanical tripwire for the aliasing class: every
        # token comparison and token-variable read in
        # write-effect verdict code is pinned with its
        # justification. Any new one (including a reintroduced
        # token-inequality skip) fails here. Tokens must never
        # prove disjointness.
        verdict_methods = {
            ("Consumer", "transfer"), ("_SeedCaller", "transfer"),
            ("_OwnedCaller", "transfer"), ("_ReturnCaller", "transfer"),
            ("_JournalReturnCaller", "transfer"),
            ("_SwitchConsumer", "transfer"),
            ("_ClosedEffectsCaller", "transfer"),
        }
        verdict_functions = {
            "_gated_store_class", "_gated_call_clobbers",
            "_gated_owned_verdict", "_classify_capture_store",
            "_call_write_effects", "_resolve_effect_base",
            "_resolve_effect", "_absent_arg_effects",
            "_listed_write_effects", "_closed_write_effects",
            "_unlisted_write_effects", "_memset_write_effects",
            "_helper_write_effects", "_buffer_write_effects",
            "_may_hold_owned", "forget_owned", "forget_stack",
            "forget_event_slot", "escape_inventory",
            "_slot_may_hold_value", "_owned_write_effect",
            "_flow_result_clean", "_before_result_clean",
        }
        watched = {"addr", "fact", "pointer", "row", "token", "base",
                   "word", "value", "ref", "left", "right", "key"}
        token_names = {"begin", "owner", "token", "row"}

        def is_begin_read(node):
            return (isinstance(node, ast.Subscript)
                    and isinstance(node.value, ast.Name)
                    and node.value.id in watched
                    and isinstance(node.slice, ast.Constant)
                    and node.slice.value == 1)

        def is_token_name(node):
            return (isinstance(node, ast.Name)
                    and node.id in token_names
                    and isinstance(node.ctx, ast.Load))

        def is_owned_tuple(node):
            return (isinstance(node, ast.Tuple)
                    and node.elts
                    and isinstance(node.elts[0], ast.Constant)
                    and node.elts[0].value == "owned")

        from collections import Counter
        hits = Counter()

        def scan(func, label):
            for sub in ast.walk(func):
                if isinstance(sub, ast.Compare):
                    operands = [sub.left, *sub.comparators]
                    reads = [op for op in operands if is_begin_read(op)]
                    names = [op for op in operands if is_token_name(op)]
                    tuples = [op for op in operands if is_owned_tuple(op)]
                    if reads and (names or len(reads) > 1 or tuples):
                        hits[(label, "token-compare")] += 1
                    if tuples and names:
                        hits[(label, "token-compare")] += 1
                if is_token_name(sub):
                    hits[(label, sub.id)] += 1

        for node in ast.walk(self.tree):
            if isinstance(node, ast.ClassDef):
                for item in node.body:
                    if (isinstance(item, ast.FunctionDef)
                            and (node.name, item.name) in verdict_methods):
                        scan(item, f"{node.name}.{item.name}")
            elif (isinstance(node, ast.FunctionDef)
                    and node.name in verdict_functions):
                scan(node, node.name)
        # Reviewed pin: every token read in verdict code and why
        # it is not token-based disjointness.
        # - _may_hold_owned taint query (equality taints, fail closed).
        # - _may_hold_owned memo tag (cache key, not a verdict).
        # - forget_owned row filter (fires only for retire-on-death;
        #   stores/loads/calls pass owner None).
        # - _gated_store_class refuse-on-mismatch (never skip).
        # - _classify_capture_store RMW match (both branches sound:
        #   misclassified RMW faces the strict join obligation).
        pinned = Counter({
            ("_may_hold_owned", "begin"): 3,
            ("_may_hold_owned", "token-compare"): 1,
            ("forget_owned", "owner"): 2,
            ("forget_owned", "token-compare"): 1,
            ("_gated_store_class", "begin"): 2,
            ("_gated_store_class", "token-compare"): 1,
            ("_classify_capture_store", "owner"): 1,
        })
        self.assertEqual(hits, pinned, "token-read set drift")

    def test_base_transfer_consumes_the_central_model(self):
        cls = self.by_name["Consumer"]
        transfer = next(node for node in cls.body
                        if isinstance(node, ast.FunctionDef)
                        and node.name == "transfer")
        uses = [sub for sub in ast.walk(transfer)
                if isinstance(sub, ast.Call)
                and isinstance(sub.func, ast.Name)
                and sub.func.id == "_call_write_effects"]
        self.assertTrue(uses, "Consumer.transfer lost the central model")


class TestSingleOwnedWritePath(unittest.TestCase):
    """ONE owned-row write choke point; every writer routes through it.

    Every memory-writing instruction (stores, atomics/RMW, call
    verdicts) in the owned-managing transfers routes owned-row
    invalidation through `_owned_write_effect`. `retire_owner`
    is the only other forgetter (row lifetime, not a write).
    The owned-managing set is found mechanically: any 3-arg
    transfer naming owned_word joins it. Consumer is pinned in
    scope (it applies call verdicts for every subclass); the
    seed/return/switch transfers manage disjoint domains and
    inherit owned routing through the base dispatch. A new
    write path that forgets directly fails the first test; a
    new unrouted dispatch branch fails the second.
    """

    @classmethod
    def setUpClass(cls):
        cls.tree = ast.parse(CHECKER_PATH.read_text())

    def _transfer(self, cls_name):
        cls = next(node for node in ast.walk(self.tree)
                   if isinstance(node, ast.ClassDef)
                   and node.name == cls_name)
        return next(node for node in cls.body
                    if isinstance(node, ast.FunctionDef)
                    and node.name == "transfer")

    def test_all_owned_forgetting_routes_through_one_function(self):
        allowed = {"_owned_write_effect", "SinkProof.retire_owner"}
        found = {}
        for node in self.tree.body:
            if isinstance(node, ast.FunctionDef):
                scopes = [(node.name, node)]
            elif isinstance(node, ast.ClassDef):
                scopes = [(f"{node.name}.{item.name}", item)
                          for item in node.body
                          if isinstance(item, ast.FunctionDef)]
            else:
                continue
            for label, func in scopes:
                for sub in ast.walk(func):
                    if (isinstance(sub, ast.Call)
                            and isinstance(sub.func, ast.Name)
                            and sub.func.id == "forget_owned"):
                        found.setdefault(label, []).append(sub.lineno)
        self.assertIn("_owned_write_effect", found,
                      "choke point never forgets")
        bad = {label: lines for label, lines in found.items()
               if label not in allowed}
        self.assertEqual(bad, {}, f"second forget path: {bad}")

    def test_no_spelling_based_write_dispatch(self):
        # No transfer dispatches writes on instruction
        # spelling. 3-arg transfers: no
        # STORE/ATOMIC_POINTER/EXCHANGE_POINTER references
        # and no If test matching a write fragment against
        # the raw text. 5-arg proof transfers: no
        # ATOMIC_POINTER/EXCHANGE_POINTER references and no
        # atomic-fragment If tests (STORE/LOAD fullmatch
        # obligation checks stay: they check, and unknown
        # shapes refuse). LOAD matching stays everywhere
        # (loads are not writes), as does branching on the
        # classifier's kind tags (no `text` name there). A
        # Devin-style `elif "xadd" in text` branch fails here.
        fragments = {"*(", "atomic", "xchg", "xadd", "cmpxchg",
                     "lock "}

        def aliases(item):
            # Local names bound to the raw instruction text
            # (`s = text`, `s = self.text[pc]`): a spelling
            # check through an alias is still spelling
            # dispatch. Helper-function indirection stays
            # covered by the behavioral corpus test.
            found = set()
            for sub in ast.walk(item):
                if not isinstance(sub, ast.Assign):
                    continue
                if any(isinstance(cell, ast.Call)
                       for cell in ast.walk(sub.value)):
                    continue
                values = {cell.id for cell in ast.walk(sub.value)
                          if isinstance(cell, ast.Name)}
                values |= {cell.attr for cell in ast.walk(sub.value)
                           if isinstance(cell, ast.Attribute)}
                if "text" in values:
                    for target in sub.targets:
                        if isinstance(target, ast.Name):
                            found.add(target.id)
            return found

        def hits(node, aliased):
            names = {sub.id for sub in ast.walk(node)
                     if isinstance(sub, ast.Name)}
            names |= {sub.attr for sub in ast.walk(node)
                      if isinstance(sub, ast.Attribute)}
            if "text" not in names and not (aliased & names):
                return set()
            consts = {cell.value for cell in ast.walk(node)
                      if isinstance(cell, ast.Constant)
                      and isinstance(cell.value, str)}
            return {frag for frag in fragments
                    if any(frag in text for text in consts)}

        for node in ast.walk(self.tree):
            if not isinstance(node, ast.ClassDef):
                continue
            for item in node.body:
                if not (isinstance(item, ast.FunctionDef)
                        and item.name == "transfer"):
                    continue
                args = [arg.arg for arg in item.args.args]
                if args == ["self", "pc", "incoming"]:
                    spellings = {"STORE", "ATOMIC_POINTER",
                                 "EXCHANGE_POINTER"}
                elif args == ["self", "consumer", "pc", "before",
                              "state"]:
                    spellings = {"ATOMIC_POINTER",
                                 "EXCHANGE_POINTER"}
                else:
                    continue
                aliased = aliases(item)
                for sub in ast.walk(item):
                    if (isinstance(sub, ast.Name)
                            and sub.id in spellings):
                        self.fail(
                            f"{node.name}.transfer:{sub.lineno} "
                            f"dispatches on {sub.id}")
                    if isinstance(sub, ast.If):
                        hit = hits(sub.test, aliased)
                        self.assertFalse(
                            hit, f"{node.name}.transfer:"
                            f"{sub.lineno} dispatches on {hit}")

    def test_classifier_called_by_owned_dispatch(self):
        # The owned-managing set is found mechanically; the
        # transfers with write-affecting branches all call the
        # single classifier. _SwitchConsumer and
        # _ClosedEffectsCaller have no write branches (proven
        # by the no-spelling test) and inherit routing through
        # Consumer.transfer via super().
        scoped = set()
        for node in ast.walk(self.tree):
            if not isinstance(node, ast.ClassDef):
                continue
            for item in node.body:
                if (isinstance(item, ast.FunctionDef)
                        and item.name == "transfer"
                        and [arg.arg for arg in item.args.args]
                        == ["self", "pc", "incoming"]
                        and any(isinstance(sub, ast.Constant)
                                and sub.value == "owned_word"
                                for sub in ast.walk(item))):
                    scoped.add(node.name)
        self.assertEqual(scoped, {"_OwnedCaller"},
                         f"owned-managing transfer set drift: {scoped}")
        for cls_name in ("Consumer", "_SeedCaller", "_OwnedCaller",
                         "_ReturnCaller"):
            transfer = self._transfer(cls_name)
            calls = any(isinstance(sub, ast.Call)
                        and isinstance(sub.func, ast.Name)
                        and sub.func.id == "_transfer_mem_write"
                        for sub in ast.walk(transfer))
            self.assertTrue(
                calls, f"{cls_name}.transfer never calls the "
                f"single write classifier")


if __name__ == "__main__":
    unittest.main()
