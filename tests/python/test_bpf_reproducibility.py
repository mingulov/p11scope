#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Killing tests for scripts/check-bpf-reproducibility.py.

Builds minimal synthetic ELF64 relocatable BPF objects in a temp dir
(struct.pack, no binary fixtures) and drives the check over them. The
planted variants mimic the v0.8.2 stash/relay flip: an 8-byte code move
with the opcode sequence intact (layout-only, still RED), an opcode
change (semantic, RED with opcode_seq_same False), and a debug-path
change (RED but debug_only). Container-only variants (ELF header flip,
inter-section padding flip, trailing byte, reordered section table)
are RED with container_only. Identical bytes stay GREEN. Same-file and
hardlink aliases, missing files and malformed objects are refused,
never graded.
"""

import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/check-bpf-reproducibility.py"

EM_BPF = 247
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4


def build_object(sections, *, pad_before_shoff=b"", shoff_pad=0):
    """Minimal ELF64-LE relocatable BPF object.

    `sections` is a list of (name, bytes, flags). The section-header
    table follows the data (plus `pad_before_shoff` container padding,
    plus `shoff_pad` zero bytes shifting the table without moving
    section contents).
    """
    names = [b""] + [name.encode() for name, _, _ in sections] + [b".shstrtab"]
    shstrtab = b"\x00".join(names) + b"\x00"
    shstr_offset = {}
    offset = 0
    for name in names:
        shstr_offset[name] = offset
        offset += len(name) + 1
    blob = b""
    layout = []
    for name, content, _ in sections:
        layout.append((name, 64 + len(blob), len(content)))
        blob += content
    strtab_off = 64 + len(blob)
    blob += shstrtab
    shoff = 64 + len(blob) + len(pad_before_shoff)
    table_entries = [(0, 0, 0, 0, 0)]
    for (name, content, flags), (_, off, size) in zip(sections, layout):
        table_entries.append((shstr_offset[name.encode()], 1, flags, off, size))
    table_entries.append((shstr_offset[b".shstrtab"], 3, 0, strtab_off, len(shstrtab)))
    header = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8),
        1, EM_BPF, 1, 0, 0, shoff, 0, 64, 0, 0, 64, len(table_entries),
        len(table_entries) - 1,
    )
    table = b"".join(
        struct.pack("<IIQQQQIIQQ", name, kind, flags, 0, off, size,
                    0, 0, 0, 0)
        for name, kind, flags, off, size in table_entries
    )
    return header + blob + pad_before_shoff + b"\x00" * shoff_pad + table


def text_section(*insns):
    return (".text", b"".join(insns), SHF_ALLOC | SHF_EXECINSTR)


def jump_insn(off):
    """One BPF_JMP64 | JA instruction (opcode 0x05), 8 bytes."""
    return struct.pack("<BBhi", 0x05, 0x00, off, 0)


def exit_insn():
    return struct.pack("<BBhi", 0x95, 0x00, 0, 0)


TEXT = jump_insn(3) + jump_insn(-2) + exit_insn()
DEBUG = b"/home/user/src/m/p11scope-ws/p11scope/crates/ebpf/src/main.rs\x00"
BASE_SECTIONS = [
    text_section(jump_insn(3), jump_insn(-2), exit_insn()),
    (".debug_str", DEBUG, 0),
]


class ReproducibilityCheckTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="bpf-repro-")
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def write(self, name, content):
        path = self.dir / name
        path.write_bytes(content)
        return path

    def run_check(self, left, right):
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), str(left), str(right)],
            capture_output=True, text=True, check=False)
        return proc.returncode, json.loads(proc.stdout)

    def text_entry(self, record):
        return next(entry for entry in record["sections"]
                    if entry["name"] == ".text")

    def test_identical_pair_is_exact(self):
        left = self.write("a.o", build_object(BASE_SECTIONS))
        right = self.write("b.o", build_object(BASE_SECTIONS))
        code, record = self.run_check(left, right)
        self.assertEqual(code, 0)
        self.assertEqual(record["verdict"], "exact")
        self.assertNotIn("summary", record)
        self.assertNotIn("container_only", record)

    def test_equal_invalid_bytes_at_distinct_paths_are_refused(self):
        for content in (b"not an ELF object", build_object(BASE_SECTIONS)[:64]):
            with self.subTest(content=content[:4]):
                left = self.write("invalid-a.o", content)
                right = self.write("invalid-b.o", content)
                code, record = self.run_check(left, right)
                self.assertEqual(code, 2)
                self.assertEqual(record["verdict"], "refused")

    def test_planted_layout_variant_is_red(self):
        """The stash/relay shape: same opcodes, one moved jump target."""
        left = self.write("a.o", build_object(BASE_SECTIONS))
        moved = [(text_section(jump_insn(3), jump_insn(5), exit_insn())),
                 (".debug_str", DEBUG, 0)]
        right = self.write("b.o", build_object(moved))
        code, record = self.run_check(left, right)
        self.assertEqual(code, 1)
        self.assertEqual(record["verdict"], "difference")
        self.assertFalse(record["container_only"])
        text = self.text_entry(record)
        self.assertEqual(text["kind"], "code")
        self.assertFalse(text["same"])
        self.assertEqual(text["diff_slot_count"], 1)
        self.assertEqual(text["diff_slots"], [1])
        self.assertFalse(text["diff_slots_truncated"])
        self.assertTrue(text["opcode_seq_same"])
        self.assertFalse(text["trailing_diff"])
        self.assertTrue(record["summary"]["code_difference"])
        self.assertFalse(record["summary"]["debug_only"])

    def test_planted_semantic_variant_is_red(self):
        left = self.write("a.o", build_object(BASE_SECTIONS))
        semantic = [(text_section(struct.pack("<BBhi", 0x07, 0x00, 0, 1),
                                  jump_insn(-2), exit_insn())),
                    (".debug_str", DEBUG, 0)]
        right = self.write("b.o", build_object(semantic))
        code, record = self.run_check(left, right)
        self.assertEqual(code, 1)
        text = self.text_entry(record)
        self.assertEqual(text["diff_slots"], [0])
        self.assertFalse(text["opcode_seq_same"])

    def test_debug_path_variant_is_red_but_debug_only(self):
        left = self.write("a.o", build_object(BASE_SECTIONS))
        moved_debug = b"/var/tmp/p11scope-build/same/other/crates/ebpf/src/main.rs\x00"
        right = self.write("b.o", build_object([
            text_section(jump_insn(3), jump_insn(-2), exit_insn()),
            (".debug_str", moved_debug, 0)]))
        code, record = self.run_check(left, right)
        self.assertEqual(code, 1)
        self.assertEqual(record["verdict"], "difference")
        self.assertFalse(record["summary"]["code_difference"])
        self.assertTrue(record["summary"]["debug_only"])
        self.assertEqual(record["summary"]["differing_sections"],
                         [".debug_str"])

    def test_dropped_section_is_red(self):
        left = self.write("a.o", build_object(BASE_SECTIONS))
        right = self.write("b.o", build_object([BASE_SECTIONS[0]]))
        code, record = self.run_check(left, right)
        self.assertEqual(code, 1)
        self.assertFalse(record["container_only"])
        self.assertIn(".debug_str", record["summary"]["differing_sections"])

    def test_data_section_difference_is_red_but_not_debug_only(self):
        left = self.write("a.o", build_object(
            BASE_SECTIONS + [(".maps", b"\x04\x00\x00\x00", 0x3)]))
        right = self.write("b.o", build_object(
            BASE_SECTIONS + [(".maps", b"\x08\x00\x00\x00", 0x3)]))
        code, record = self.run_check(left, right)
        self.assertEqual(code, 1)
        maps = next(entry for entry in record["sections"]
                    if entry["name"] == ".maps")
        self.assertEqual(maps["kind"], "data")
        self.assertFalse(record["summary"]["code_difference"])
        self.assertFalse(record["summary"]["debug_only"])

    def test_many_differing_slots_report_the_true_total(self):
        left_insns = [jump_insn(i) for i in range(20)]
        right_insns = [jump_insn(i + 100) for i in range(20)]
        left = self.write("a.o", build_object(
            [(".text", b"".join(left_insns), SHF_ALLOC | SHF_EXECINSTR),
             (".debug_str", DEBUG, 0)]))
        right = self.write("b.o", build_object(
            [(".text", b"".join(right_insns), SHF_ALLOC | SHF_EXECINSTR),
             (".debug_str", DEBUG, 0)]))
        code, record = self.run_check(left, right)
        self.assertEqual(code, 1)
        text = self.text_entry(record)
        self.assertEqual(text["diff_slot_count"], 20)
        self.assertEqual(len(text["diff_slots"]), 16)
        self.assertTrue(text["diff_slots_truncated"])
        self.assertTrue(text["opcode_seq_same"])

    def test_partial_trailing_slot_difference_is_red(self):
        left = self.write("a.o", build_object(
            [(".text", exit_insn() + b"\x01\x02\x03", SHF_ALLOC | SHF_EXECINSTR),
             (".debug_str", DEBUG, 0)]))
        right = self.write("b.o", build_object(
            [(".text", exit_insn() + b"\x01\x02\x04", SHF_ALLOC | SHF_EXECINSTR),
             (".debug_str", DEBUG, 0)]))
        code, record = self.run_check(left, right)
        self.assertEqual(code, 1)
        text = self.text_entry(record)
        self.assertTrue(text["trailing_diff"])
        self.assertTrue(record["summary"]["code_difference"])
        self.assertFalse(record["container_only"])

    def test_elf_header_flip_is_container_only(self):
        odel = bytearray(build_object(BASE_SECTIONS))
        odel[48] ^= 0x01
        left = self.write("a.o", build_object(BASE_SECTIONS))
        right = self.write("b.o", bytes(odel))
        code, record = self.run_check(left, right)
        self.assertEqual(code, 1)
        self.assertEqual(record["verdict"], "difference")
        self.assertTrue(record["container_only"])
        self.assertTrue(all(entry["same"] for entry in record["sections"]))

    def test_padding_flip_is_container_only(self):
        left = self.write("a.o", build_object(BASE_SECTIONS, pad_before_shoff=b"\x00" * 8))
        right = self.write("b.o", build_object(BASE_SECTIONS, pad_before_shoff=b"\x00" * 7 + b"\x01"))
        code, record = self.run_check(left, right)
        self.assertEqual(code, 1)
        self.assertTrue(record["container_only"])

    def test_trailing_byte_is_container_only(self):
        base = build_object(BASE_SECTIONS)
        left = self.write("a.o", base)
        right = self.write("b.o", base + b"\x00")
        code, record = self.run_check(left, right)
        self.assertEqual(code, 1)
        self.assertTrue(record["container_only"])

    def test_reordered_section_table_is_red(self):
        left = self.write("a.o", build_object(BASE_SECTIONS))
        right = self.write("b.o", build_object(list(reversed(BASE_SECTIONS))))
        code, record = self.run_check(left, right)
        self.assertEqual(code, 1)
        self.assertFalse(record["section_order_same"])
        self.assertEqual(record["summary"]["differing_sections"], [])

    def test_same_path_twice_is_refused(self):
        single = self.write("a.o", build_object(BASE_SECTIONS))
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), str(single), str(single)],
            capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(json.loads(proc.stdout)["verdict"], "refused")

    def test_hardlink_alias_is_refused(self):
        left = self.write("a.o", build_object(BASE_SECTIONS))
        link = self.dir / "b.o"
        os.link(left, link)
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), str(left), str(link)],
            capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(json.loads(proc.stdout)["verdict"], "refused")

    def test_non_elf_is_refused(self):
        left = self.write("a.o", build_object(BASE_SECTIONS))
        right = self.write("b.txt", b"not an object")
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), str(left), str(right)],
            capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 2)
        record = json.loads(proc.stdout)
        self.assertEqual(record["verdict"], "refused")

    def test_missing_file_is_refused(self):
        left = self.write("a.o", build_object(BASE_SECTIONS))
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), str(left),
             str(self.dir / "absent.o")],
            capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(json.loads(proc.stdout)["verdict"], "refused")

    def test_truncated_object_is_refused(self):
        base = build_object(BASE_SECTIONS)
        # A section-header table cut off mid-entry: struct.error.
        short_shdr = base[: len(base) - 32]
        # A huge shoff with a plausible table shape: OverflowError.
        huge_shoff = (base[:40] + b"\xff" * 8 + base[48:60]
                      + b"\x01\x00\x00\x00" + base[64:])
        # An unterminated final section name: ValueError. The string
        # table ends where the 4-entry header table begins.
        cut = len(base) - 4 * 64 - 1
        unterminated = base[:cut] + b"x" + base[cut + 1:]
        for name, content in [("short.o", base[:30]),
                              ("bad-shoff.o", base[:40] + b"\xff" * 24 + base[64:]),
                              ("bad-shstr.o", base[:62] + b"\x09\x00" + base[64:]),
                              ("short-shdr.o", short_shdr),
                              ("huge-shoff.o", huge_shoff),
                              ("unterminated.o", unterminated)]:
            left = self.write("a.o", base)
            right = self.write(name, content)
            proc = subprocess.run(
                [sys.executable, str(SCRIPT), str(left), str(right)],
                capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 2, name)
            self.assertEqual(json.loads(proc.stdout)["verdict"], "refused", name)

    def test_record_schema_is_exact(self):
        left = self.write("a.o", build_object(BASE_SECTIONS))
        moved = [(text_section(jump_insn(3), jump_insn(5), exit_insn())),
                 (".debug_str", DEBUG, 0)]
        right = self.write("b.o", build_object(moved))
        _, record = self.run_check(left, right)
        self.assertEqual(set(record),
                         {"check", "version", "left", "right", "sections",
                          "summary", "verdict", "container_only"})
        self.assertEqual(set(record["summary"]),
                         {"differing_sections", "code_difference",
                          "debug_only"})
        for entry in record["sections"]:
            self.assertEqual(set(entry),
                             {"name", "kind", "size_left", "size_right",
                              "same", "first_diff", "diff_bytes",
                              "diff_slots", "diff_slot_count",
                              "diff_slots_truncated", "opcode_seq_same",
                              "trailing_diff"})


if __name__ == "__main__":
    unittest.main()
