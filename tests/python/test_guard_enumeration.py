#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Units for guard_enumeration.py: guard identity and the staged layout."""

import ast
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

sys.path.insert(0, str(ROOT / "tests" / "python"))
sys.dont_write_bytecode = True
import guard_enumeration
from guard_enumeration import CHECKER, enumerate_guards, read_source_text


_IDENTITY_SOURCE = '''\
def matrix_fixture_probe(document):
    return document


def exact_matrix_observation(document):
    assert document["ok"] is True


def helper(document):
    assert check(document,
                 "one")
    assert check(document,
                 "two")


def validate_canary(document):
    helper(document)


def validate_induced(lane, document):
    if lane == "G4":
        exact_matrix_observation(document)
        helper(document)
'''


def _identity_source_with(body_one, body_two):
    lines = _IDENTITY_SOURCE.splitlines(keepends=True)
    lines[10] = body_one
    lines[12] = body_two
    return "".join(lines)


_CONDITION_SOURCE = '''\
def matrix_fixture_probe(document):
    return document


def exact_matrix_observation(document):
    assert document["ok"] is True


def helper(document):
    assert check(document, "a b")
    assert check(document, "c")


def validate_canary(document):
    helper(document)


def validate_induced(lane, document):
    if lane == "G4":
        exact_matrix_observation(document)
        helper(document)
'''


def _condition_source_with(first):
    lines = _CONDITION_SOURCE.splitlines(keepends=True)
    lines[9] = first
    return "".join(lines)


def _identity_source_indented():
    lines = _IDENTITY_SOURCE.splitlines(keepends=True)
    lines[9:11] = ['    if True:\n',
                   '        assert check(document,\n',
                   '                     "one")\n']
    return "".join(lines)


def _helper_guards(source):
    guards = enumerate_guards(source, source_name="<synthetic>")
    return sorted((guard for guard in guards if guard[0] == "helper"),
                  key=lambda guard: guard[1])


_NESTED_SOURCE = '''\
def matrix_fixture_probe(document):
    return document


def exact_matrix_observation(document):
    assert document["ok"] is True


def helper(document):
    assert check(document,
                 "outer")

    def live_nested(document):
        assert check(document,
                     "nested")

    def dead_nested(document):
        return None


def validate_canary(document):
    helper(document)


def validate_induced(lane, document):
    if lane == "G4":
        exact_matrix_observation(document)
        helper(document)
'''


_NESTED_SPAN = ('        assert check(document,\n'
                '                     "nested")\n')


def _nested_source_moved():
    # The live_nested assert moved byte-identically into the
    # never-called dead_nested sibling.
    lines = _NESTED_SOURCE.splitlines(keepends=True)
    moved = lines[13:15]
    assert "".join(moved) == _NESTED_SPAN
    assert lines[17] == "        return None\n"
    lines[13:15] = ["        pass\n"]
    lines[17:18] = moved
    return "".join(lines)


def _nested_source_twinned():
    # Both nested siblings hold the byte-identical assert.
    lines = _NESTED_SOURCE.splitlines(keepends=True)
    assert "".join(lines[13:15]) == _NESTED_SPAN
    assert lines[17] == "        return None\n"
    lines[17:18] = lines[13:15]
    return "".join(lines)


def _guards_with_span(source, text):
    guards = enumerate_guards(source, source_name="<synthetic>")
    lines = source.splitlines(keepends=True)
    return [guard for guard in guards
            if "".join(lines[guard[1] - 1: guard[2]]) == text]


def _span_texts(source):
    guards = enumerate_guards(source, source_name="<synthetic>")
    lines = source.splitlines(keepends=True)
    return {
        guard[4]: "".join(lines[guard[1] - 1: guard[2]])
        for guard in guards
    }


class GuardIdentityTests(unittest.TestCase):
    def test_interior_rewrite_changes_identity(self):
        before = _span_texts(_IDENTITY_SOURCE)
        after = _span_texts(_identity_source_with(
            '                 "one-rewritten")\n', '                 "two")\n'))
        self.assertEqual(len(before), len(after))
        self.assertNotEqual(set(before), set(after))
        # Same first lines, so a head-hash scheme would alias them.
        heads = {
            text.split("\n")[0] for text in
            list(before.values()) + list(after.values())
        }
        self.assertIn('    assert check(document,', heads)

    def test_reorder_preserves_statement_identity(self):
        before = _span_texts(_IDENTITY_SOURCE)
        swapped = _span_texts(_identity_source_with(
            '                 "two")\n', '                 "one")\n'))
        # Same multiset of IDs, and every ID still denotes the same
        # statement: IDs track statements, never positions.
        self.assertEqual(set(before), set(swapped))
        for gid, text in before.items():
            self.assertEqual(swapped[gid], text)

    def test_whitespace_inside_condition_string_changes_identity(self):
        # A guard rewritten only inside a string literal ("a b"
        # -> "a  b") is a NEW guard.
        before = _helper_guards(_CONDITION_SOURCE)
        after = _helper_guards(_condition_source_with(
            '    assert check(document, "a  b")\n'))
        self.assertEqual(len(before), 2)
        self.assertEqual(len(after), 2)
        self.assertNotEqual(before[0][4], after[0][4])
        self.assertEqual(before[1][4], after[1][4])

    def test_whitespace_inside_message_string_changes_identity(self):
        before = _span_texts(_IDENTITY_SOURCE)
        after = _span_texts(_identity_source_with(
            '                 "o ne")\n', '                 "two")\n'))
        self.assertEqual(len(before), len(after))
        self.assertNotEqual(set(before), set(after))

    def test_indentation_change_changes_identity(self):
        # Moving a guard deeper (control-flow movement) changes its
        # exact span bytes; the untouched sibling keeps its ID.
        before = _helper_guards(_IDENTITY_SOURCE)
        after = _helper_guards(_identity_source_indented())
        self.assertEqual(len(before), 2)
        self.assertEqual(len(after), 2)
        self.assertNotEqual(before[0][4], after[0][4])
        self.assertEqual(before[1][4], after[1][4])

    def test_trailing_whitespace_changes_identity(self):
        source = _IDENTITY_SOURCE.replace(
            '    assert document["ok"] is True\n',
            '    assert document["ok"] is True  \n')
        before = _span_texts(_IDENTITY_SOURCE)
        after = _span_texts(source)
        self.assertEqual(len(before), len(after))
        self.assertNotEqual(set(before), set(after))

    def test_unrelated_edit_keeps_guard_identity(self):
        # Identity never depends on position: a comment shifting
        # every line number, and a reworded non-guard statement,
        # keep all guard IDs.
        shifted = "# comment\n" + _IDENTITY_SOURCE
        self.assertEqual(set(_span_texts(shifted)),
                         set(_span_texts(_IDENTITY_SOURCE)))
        reworded = _IDENTITY_SOURCE.replace(
            "    return document\n", "    return (document)\n")
        self.assertEqual(set(_span_texts(reworded)),
                         set(_span_texts(_IDENTITY_SOURCE)))

    def test_relocation_into_dead_nested_helper_changes_identity(self):
        # A guard moved byte-identically from a live nested helper
        # into a never-called sibling helper is a NEW guard.
        before = _guards_with_span(_NESTED_SOURCE, _NESTED_SPAN)
        after = _guards_with_span(_nested_source_moved(), _NESTED_SPAN)
        self.assertEqual(len(before), 1)
        self.assertEqual(len(after), 1)
        self.assertNotEqual(before[0][4], after[0][4])

    def test_same_bytes_in_two_items_have_two_identities(self):
        found = _guards_with_span(_nested_source_twinned(),
                                  _NESTED_SPAN)
        self.assertEqual(len(found), 2)
        first = found[0][4].split(":")[-2]
        second = found[1][4].split(":")[-2]
        self.assertNotEqual(first, second)

    def test_relocated_real_guard_changes_identity(self):
        # Real-tree exhibit: uint(value, U32_MAX, label) in
        # module_ref of exact_profile_v3_selection moved byte-identically into a never-called
        # nested helper of the same outer function.
        source = CHECKER.read_bytes().decode("utf-8")
        lines = source.splitlines(keepends=True)
        span = "        uint(value, U32_MAX, label)\n"
        at = [index for index, line in enumerate(lines)
              if line == span]
        self.assertEqual(len(at), 1)
        old_line = at[0]
        guards = enumerate_guards(source)
        original = [guard for guard in guards
                    if guard[1] == old_line + 1]
        self.assertEqual(len(original), 1)
        original = original[0]
        mutated = lines[:old_line] + lines[old_line + 1:]
        self.assertIn("require(value < len(modules)",
                      mutated[old_line])
        helper = ["\n", "    def dead_nested_helper():\n", span]
        mutated = (mutated[: old_line + 1] + helper
                   + mutated[old_line + 1:])
        ast.parse("".join(mutated))
        moved = enumerate_guards("".join(mutated))
        old_ids = {guard[4] for guard in guards}
        moved_ids = {guard[4] for guard in moved}
        self.assertNotIn(original[4], moved_ids)
        new = [guard for guard in moved
               if guard[4] not in old_ids]
        self.assertEqual(len(new), 1)

    def test_read_source_text_preserves_crlf(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "crlf.py"
        path.write_bytes(b"x = 1\r\ny = 2\r\n")
        self.assertEqual(read_source_text(path),
                         "x = 1\r\ny = 2\r\n")


    def test_crlf_span_bytes_change_identity(self):
        lf_guards = enumerate_guards(
            _IDENTITY_SOURCE, source_name="<synthetic>")
        crlf_guards = enumerate_guards(
            _IDENTITY_SOURCE.replace("\n", "\r\n"),
            source_name="<synthetic>")
        self.assertEqual(len(lf_guards), len(crlf_guards))
        self.assertNotEqual({guard[4] for guard in lf_guards},
                            {guard[4] for guard in crlf_guards})

    def test_identical_twins_disambiguated(self):
        twins = _identity_source_with(
            '                 "same")\n', '                 "same")\n')
        guards = enumerate_guards(twins, source_name="<synthetic>")
        ids = sorted(guard[4] for guard in guards
                     if guard[0] == "helper")
        self.assertEqual(len(ids), 2)
        self.assertEqual(len(set(ids)), 2)
        self.assertTrue(ids[0].endswith(":0"))
        self.assertTrue(ids[1].endswith(":1"))


class StageLayoutCleanupTests(unittest.TestCase):
    def test_setup_failure_removes_workdir_and_reraises(self):
        tmpdir = Path(os.environ.get("TMPDIR", "/tmp"))
        tmpdir.mkdir(parents=True, exist_ok=True)
        base = Path(tempfile.mkdtemp(prefix="stage-cleanup-", dir=str(tmpdir)))
        self.addCleanup(shutil.rmtree, base, ignore_errors=True)
        before = set(base.iterdir())
        saved = guard_enumeration.FIXTURE
        guard_enumeration.FIXTURE = base / "no-such-fixture.c"
        try:
            with self.assertRaises(FileNotFoundError):
                guard_enumeration.stage_layout("pass\n", base)
        finally:
            guard_enumeration.FIXTURE = saved
        self.assertEqual(set(base.iterdir()), before)


if __name__ == "__main__":
    unittest.main()
