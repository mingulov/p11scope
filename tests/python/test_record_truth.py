#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""scripts/record-truth.py without root: places, events, depth, refusals and
which tracefs names the clean-up may touch. The table program is built and run
on two small providers made here."""

import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "scripts"))
from _loader import load_sibling  # noqa: E402

truth = load_sibling("record-truth.py")

GROUP = "p11truth_100_2000_0123abcd"
ENTRIES, RETURNS = truth.event_names(GROUP, 3)


def events(*rows):
    """(us, tid, "e"|"r", place) to stripped trace lines; pid 7."""
    return "".join(
        f"{us} 7 {tid} {(ENTRIES if kind == 'e' else RETURNS)[place]}\n" for us, tid, kind, place in rows
    )


def paired(*rows, files=("a", "a", "b"), stop_us=1_000_000):
    parsed = truth.parse_events(events(*rows).splitlines(), ENTRIES, RETURNS)
    return truth.pair_calls(parsed, lambda place: files[place], stop_us)


def result_for(parsed, **changes):
    hits = {name: 0 for name in ENTRIES + RETURNS}
    for _, _, _, entry, place in parsed:
        hits[(ENTRIES if entry else RETURNS)[place]] += 1
    result = {"problems": [], "stats": {"overrun": 0, "commit overrun": 0, "dropped events": 0}, "hits": hits}
    result.update(changes)
    return result


class Places(unittest.TestCase):
    def parse(self, text):
        return truth.parse_places(text, ["/p/one.so", "/p/two.so"], identity=lambda path: (1, len(path)))

    def test_one_place_once_with_all_its_names(self):
        places, notes = self.parse(
            "place\t0\tC_Sign\t0x100\t/p/one.so\n"
            "place\t0\tC_Sign\t0x100\t/p/one.so\n"
            "place\t0\tC_Verify\t0x100\t/p/one.so\n"
            "place\t1\tC_Sign\t0x100\t/p/one.so\n"
            "place\t0\tC_Login\t0x200\t/p/one.so\n"
        )
        self.assertEqual([(p.name, p.offset) for p in places], [("C_Sign|C_Verify", 0x100), ("C_Login", 0x200)])
        self.assertEqual(places[0].providers, ["/p/one.so", "/p/two.so"])
        self.assertEqual(notes, [])

    def test_refusals(self):
        for text in (
            "unprobeable\t0\tC_Sign\tnot code of a file\n",
            "place\t0\tC_Sign\t0x100\t/p/with space.so\n",
            "something else\n",
            "",
        ):
            with self.assertRaises(truth.Refused, msg=repr(text)):
                self.parse(text)

    def test_a_newer_table_is_noted(self):
        _, notes = self.parse("prefix\t1\t3.9\nplace\t0\tC_Sign\t0x1\t/p/one.so\n")
        self.assertIn("/p/two.so", notes[0])


class Files(unittest.TestCase):
    def test_a_replaced_or_rewritten_provider_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "p.so")
            Path(path).write_bytes(b"one")
            before = {path: truth.file_state(path)}
            truth.check_files(before)
            Path(path).write_bytes(b"three")
            with self.assertRaises(truth.Refused):
                truth.check_files(before)
            # Rewritten in place with the old size and mtime put back.
            before = {path: truth.file_state(path)}
            old = os.stat(path)
            time.sleep(0.05)
            Path(path).write_bytes(b"other")
            os.utime(path, ns=(old.st_atime_ns, old.st_mtime_ns))
            with self.assertRaises(truth.Refused):
                truth.check_files(before)
            with self.assertRaises(truth.Refused):
                truth.check_files({os.path.join(folder, "gone.so"): before[path]})


class TraceLines(unittest.TestCase):
    LINE = "      we ird (x)-41 (  40) [001] DBZff 422449.220947: p11e_0123abcd_2: (0x77ca46d41a30)"

    def test_the_name_and_addresses_are_dropped(self):
        kept = truth.strip_trace_line(self.LINE, lambda tid: None)
        self.assertEqual(kept, "422449220947 40 41 p11e_0123abcd_2\n")
        back = "a-1-2 (-------) [000] ..... 1.000001: p11r_0123abcd_0: (0x1 <- 0x2)"
        self.assertEqual(truth.strip_trace_line(back, {2: 9}.get), "1000001 9 2 p11r_0123abcd_0\n")

    def test_what_is_not_understood(self):
        for line, tgid in (
            ("a-2 (-------) [000] ..... 1.000001: p11e_0123abcd_0: (0x1)", None),
            ("CPU:3 [LOST 12 EVENTS]", 1),
            ("a-2 ( 2) [000] ..... 1.000001: someone_else: (0x1)", 1),
        ):
            self.assertIsNone(truth.strip_trace_line(line, lambda _, tgid=tgid: tgid), line)

    def test_unknown_probe_is_refused(self):
        with self.assertRaises(truth.Refused):
            truth.parse_events(["1 7 7 p11e_ffffffff_0\n"], ENTRIES, RETURNS)


class Losses(unittest.TestCase):
    ROWS = ((1, 7, "e", 0), (2, 7, "r", 0), (3, 7, "e", 1))

    def setUp(self):
        self.parsed = truth.parse_events(events(*self.ROWS).splitlines(), ENTRIES, RETURNS)

    def check(self, result):
        truth.check_losses(self.parsed, result, ENTRIES, RETURNS)

    def test_complete(self):
        self.check(result_for(self.parsed))

    def test_every_loss_is_refused(self):
        good = result_for(self.parsed)
        missed = dict(good["hits"], **{ENTRIES[1]: 2})
        few = dict(good["hits"], **{RETURNS[0]: 0})
        absent = {k: v for k, v in good["hits"].items() if k != ENTRIES[2]}
        bad = [{"hits": missed}, {"hits": few}, {"hits": absent}, {"problems": ["events lost"]}, {"stats": {}}]
        bad += [{"stats": dict(good["stats"], **{key: 1})} for key in good["stats"]]
        for change in bad:
            with self.assertRaises(truth.Refused, msg=repr(change)):
                self.check(result_for(self.parsed, **change))


class Depth(unittest.TestCase):
    def test_inner_calls_per_thread_and_file(self):
        calls = paired(
            (1, 7, "e", 0),
            (2, 8, "e", 0),  # another thread: outer
            (3, 7, "e", 1),  # same thread, same file: inner
            (4, 7, "e", 2),  # another file: outer there
            (5, 7, "r", 2),
            (6, 7, "r", 1),
            (7, 7, "r", 0),
            (8, 8, "r", 0),
            (9, 7, "e", 1),
            (10, 7, "r", 1),
        )
        self.assertEqual([(c.us, c.depth) for c in calls], [(1, 0), (2, 0), (3, 1), (4, 0), (9, 0)])
        self.assertTrue(all(c.returned for c in calls))

    def test_events_are_taken_in_time_order(self):
        calls = paired((3, 7, "r", 1), (1, 7, "e", 0), (4, 7, "r", 0), (2, 7, "e", 1))
        self.assertEqual([c.depth for c in calls], [0, 1])

    def test_a_call_already_running_at_the_start_makes_the_others_inner(self):
        calls = paired((1, 7, "e", 1), (2, 7, "r", 1), (3, 7, "r", 0), (4, 7, "e", 1), (5, 7, "r", 1))
        self.assertEqual([c.depth for c in calls], [1, 0])

    def test_a_call_that_is_still_running_at_the_end(self):
        calls = paired((1, 7, "e", 0))
        self.assertEqual([(c.depth, c.returned) for c in calls], [(0, False)])

    def test_a_missing_return_is_refused(self):
        with self.assertRaises(truth.Refused):
            paired((1, 7, "e", 0), (2, 7, "e", 1), (3, 7, "r", 0))
        # The open call was followed by another one: its depth is a guess.
        with self.assertRaises(truth.Refused):
            paired((1, 7, "e", 0), (2, 7, "e", 1), (3, 7, "r", 1))

    def test_returns_while_the_probes_are_removed_are_ignored(self):
        calls = paired((1, 7, "e", 0), (2, 7, "r", 0), (50, 7, "r", 1), stop_us=40)
        self.assertEqual([c.depth for c in calls], [0])

    def test_file_lines_and_summary(self):
        places = []
        for name, offset, path in (("C_Initialize", 0x10, "/a.so"), ("C_Finalize", 0x20, "/a.so")):
            place = truth.Place(path, offset, (1, 1))
            place.names, place.providers = [name], [path]
            places.append(place)
        calls = paired((1, 7, "e", 0), (2, 7, "e", 1), (3, 7, "r", 1), (4, 7, "r", 0))
        self.assertEqual(list(truth.truth_lines(calls, places)), ["1000 7 /a.so 0x10 0\n", "2000 7 /a.so 0x20 1\n"])
        self.assertEqual([c.us for c in truth.counted(calls, 2000)], [2])
        self.assertEqual(
            list(truth.scope_lines(places, truth.prefix_tables("prefix\t0\t3.9\n", ["/a.so"]))),
            ["probed /a.so 2\n", "prefix /a.so 3 9\n"],
        )
        text = truth.summary(calls, places)
        self.assertIn("calls 2: outer 1, inner 1", text)
        self.assertIn("C_Finalize @0x20: outer 0, inner 1", text)


class CleanUp(unittest.TestCase):
    PROBES = (
        "p:uprobes/p_other_0x10 /x.so:0x10\n"
        "p:p11truthexp/e0 /x.so:0x10\n"
        f"r16:{GROUP}/{RETURNS[0]} /x.so:0x10\n"
        f"p:{GROUP}/{ENTRIES[0]} /x.so:0x10\n"
        "p:p11truth_200_3000_0123abcd/p11e_0123abcd_0 /x.so:0x10\n"
    )

    def test_only_our_own_names_of_dead_runs(self):
        stale, running = truth.leftovers(
            [GROUP, "p11truthexp", "rrtruth", "p11truth_200_3000_0123abcd", "p11truth_9_9_zz"],
            self.PROBES,
            lambda pid, start: (pid, start) == (200, 3000),
        )
        self.assertEqual(stale, {GROUP: (True, [RETURNS[0], ENTRIES[0]])})
        self.assertEqual(running, ["p11truth_200_3000_0123abcd"])

    def test_no_removal_of_a_name_that_is_not_ours(self):
        self.assertEqual(truth.removal_line(GROUP, ENTRIES[1]), f"-:{GROUP}/{ENTRIES[1]}\n")
        for group, event in (("uprobes", ENTRIES[0]), (GROUP, "e0"), (GROUP, ""), (GROUP + "\n-:x/y", ENTRIES[0])):
            with self.assertRaises(ValueError):
                truth.removal_line(group, event)
        with self.assertRaises(ValueError):
            truth.remove_group("/nonexistent", "rrtruth", True, [])

    def test_the_probe_list_is_only_appended_to(self):
        with tempfile.TemporaryDirectory() as folder:
            listing = Path(folder, "uprobe_events")
            listing.write_text("p:theirs/one /x.so:0x1\n")
            self.assertEqual(truth.remove_group(folder, GROUP, False, [ENTRIES[0]]), [])
            self.assertEqual(listing.read_text(), f"p:theirs/one /x.so:0x1\n-:{GROUP}/{ENTRIES[0]}\n")

    def test_a_run_is_alive_only_with_its_own_start_time(self):
        start = truth.start_time(os.getpid())
        self.assertTrue(truth.alive(os.getpid(), start))
        self.assertFalse(truth.alive(os.getpid(), start + 1))
        self.assertTrue(truth.GROUP_RE.fullmatch(truth.make_group(os.getpid(), start)))


FAKE = r"""
#include <unistd.h>
static long one(void) { return 0; }
static long two(void) { return 1; }
long C_Sign(void) { return 2; }
static struct { unsigned char major, minor; void *f[68]; } list = { 2, 40,
    { (void *)one, (void *)two, (void *)two, (void *)getpid } };
long C_GetFunctionList(void **out) {
#ifdef NEW_EVERY_TIME
    static __typeof__(list) second;
    static int calls;
    if (calls++) { second = list; second.f[0] = (void *)two; *out = &second; return 0; }
#endif
    *out = &list;
    return 0;
}
"""


class TableProgram(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.work = Path(folder.name).resolve()
        source = cls.work / "fake.c"
        source.write_text(FAKE)
        for name, flags in (("fake.so", []), ("fresh.so", ["-DNEW_EVERY_TIME"])):
            subprocess.run(
                ["gcc", "-shared", "-fPIC", "-O0", *flags, "-o", str(cls.work / name), str(source)], check=True
            )

    def places(self, name):
        return truth.dump_places([str(self.work / name)], self.work)[0]

    def test_table_exports_and_forwarding(self):
        places = self.places("fake.so")
        own = str(self.work / "fake.so")

        def paths(name):
            return [place.path for place in places if name in place.names]

        self.assertEqual(paths("C_Initialize"), [own])
        # Two table entries with one function are one place with both names.
        self.assertIn("C_Finalize|C_GetInfo", [place.name for place in places])
        # The exported function is a way in although the table has none.
        self.assertEqual(paths("C_Sign"), [own])
        # The export and, in the table, an entry that lies in another file:
        # both are probed, each where it is.
        found = paths("C_GetFunctionList")
        self.assertEqual(len(found), 2)
        self.assertEqual([path for path in found if "libc" not in os.path.basename(path)], [own])

    def test_new_functions_for_every_caller_are_refused(self):
        with self.assertRaisesRegex(truth.Refused, "every caller"):
            self.places("fresh.so")


if __name__ == "__main__":
    unittest.main()
