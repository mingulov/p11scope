#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Killing tests for scripts/check-bpf-reproducibility.py.

Builds minimal synthetic ELF64 relocatable BPF objects in a temp dir
(struct.pack, no binary fixtures) and drives the check over them. The
planted variants mimic the v0.8.2 stash/relay flip: an 8-byte code move
with the opcode sequence intact (layout-only, still RED), an opcode
change (semantic, RED with opcode_seq_same False), and a debug-path
change (RED but debug_only). Identical bytes stay GREEN; non-ELF input
is refused, never graded.
"""

import json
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
SHF_EXECINSTR = 0x4


def make_object(text: bytes, debug_str: bytes, *, drop_debug=False) -> bytes:
    """Minimal ELF64-LE relocatable BPF object with .text + .debug_str."""
    names = [b"", b".text", b".debug_str", b".shstrtab"]
    shstrtab = b"\x00".join(names) + b"\x00"
    offsets = {}
    blob = b""
    offsets[".text"] = 64
    blob += text
    if not drop_debug:
        offsets[".debug_str"] = 64 + len(blob)
        blob += debug_str
    offsets[".shstrtab"] = 64 + len(blob)
    blob += shstrtab
    shoff = 64 + len(blob)
    sections = [(0, 0, 0, 0, 0)]
    sections.append((1, 1, SHF_EXECINSTR, offsets[".text"], len(text)))
    if not drop_debug:
        str_off = sum(len(name) + 1 for name in names[:2])
        sections.append((str_off, 1, 0, offsets[".debug_str"], len(debug_str)))
    shstr_off = sum(len(name) + 1 for name in names[:3])
    sections.append((shstr_off, 3, 0, offsets[".shstrtab"], len(shstrtab)))
    header = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8),
        1, EM_BPF, 1, 0, 0, shoff, 0, 64, 0, 0, 64, len(sections),
        len(sections) - 1,
    )
    table = b"".join(
        struct.pack("<IIQQQQIIQQ", name, kind, flags, 0, off, size,
                    0, 0, 0, 0)
        for name, kind, flags, off, size in sections
    )
    return header + blob + table


def jump_insn(off: int) -> bytes:
    """One BPF_JMP64 | JA instruction (opcode 0x05), 8 bytes."""
    return struct.pack("<BBhi", 0x05, 0x00, off, 0)


def exit_insn() -> bytes:
    return struct.pack("<BBhi", 0x95, 0x00, 0, 0)


TEXT = jump_insn(3) + jump_insn(-2) + exit_insn()
DEBUG = b"/home/user/src/m/p11scope-ws/p11scope/crates/ebpf/src/main.rs\x00"


class ReproducibilityCheckTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="bpf-repro-")
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def write(self, name: str, content: bytes) -> Path:
        path = self.dir / name
        path.write_bytes(content)
        return path

    def run_check(self, left: Path, right: Path):
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), str(left), str(right)],
            capture_output=True, text=True, check=False)
        return proc.returncode, json.loads(proc.stdout)

    def test_identical_pair_is_exact(self):
        left = self.write("a.o", make_object(TEXT, DEBUG))
        right = self.write("b.o", make_object(TEXT, DEBUG))
        code, record = self.run_check(left, right)
        self.assertEqual(code, 0)
        self.assertEqual(record["verdict"], "exact")
        self.assertEqual(record["summary"]["differing_sections"], [])
        self.assertFalse(record["summary"]["code_difference"])

    def test_planted_layout_variant_is_red(self):
        """The stash/relay shape: same opcodes, one moved jump target."""
        left = self.write("a.o", make_object(TEXT, DEBUG))
        moved = jump_insn(3) + jump_insn(5) + exit_insn()
        right = self.write("b.o", make_object(moved, DEBUG))
        code, record = self.run_check(left, right)
        self.assertEqual(code, 1)
        self.assertEqual(record["verdict"], "difference")
        text = next(entry for entry in record["sections"]
                    if entry["name"] == ".text")
        self.assertEqual(text["kind"], "code")
        self.assertFalse(text["same"])
        self.assertEqual(text["diff_slot_count"], 1)
        self.assertEqual(text["diff_slots"], [1])
        self.assertTrue(text["opcode_seq_same"])
        self.assertTrue(record["summary"]["code_difference"])
        self.assertFalse(record["summary"]["debug_only"])

    def test_planted_semantic_variant_is_red(self):
        left = self.write("a.o", make_object(TEXT, DEBUG))
        semantic = struct.pack("<BBhi", 0x07, 0x00, 0, 1) + TEXT[8:]
        right = self.write("b.o", make_object(semantic, DEBUG))
        code, record = self.run_check(left, right)
        self.assertEqual(code, 1)
        text = next(entry for entry in record["sections"]
                    if entry["name"] == ".text")
        self.assertEqual(text["diff_slots"], [0])
        self.assertFalse(text["opcode_seq_same"])

    def test_debug_path_variant_is_red_but_debug_only(self):
        left = self.write("a.o", make_object(TEXT, DEBUG))
        moved_debug = (b"/var/tmp/p11scope-build/same/other/crates/ebpf/src/main.rs\x00")
        right = self.write("b.o", make_object(TEXT, moved_debug))
        code, record = self.run_check(left, right)
        self.assertEqual(code, 1)
        self.assertEqual(record["verdict"], "difference")
        self.assertFalse(record["summary"]["code_difference"])
        self.assertTrue(record["summary"]["debug_only"])
        self.assertEqual(record["summary"]["differing_sections"],
                         [".debug_str"])

    def test_dropped_section_is_red(self):
        left = self.write("a.o", make_object(TEXT, DEBUG))
        right = self.write("b.o", make_object(TEXT, DEBUG, drop_debug=True))
        code, record = self.run_check(left, right)
        self.assertEqual(code, 1)
        self.assertIn(".debug_str", record["summary"]["differing_sections"])

    def test_non_elf_is_refused(self):
        left = self.write("a.o", make_object(TEXT, DEBUG))
        right = self.write("b.txt", b"not an object")
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), str(left), str(right)],
            capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 2)
        record = json.loads(proc.stdout)
        self.assertEqual(record["verdict"], "refused")

    def test_missing_file_is_refused(self):
        left = self.write("a.o", make_object(TEXT, DEBUG))
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), str(left),
             str(self.dir / "absent.o")],
            capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(json.loads(proc.stdout)["verdict"], "refused")

    def test_record_schema_is_exact(self):
        left = self.write("a.o", make_object(TEXT, DEBUG))
        moved = jump_insn(3) + jump_insn(5) + exit_insn()
        right = self.write("b.o", make_object(moved, DEBUG))
        _, record = self.run_check(left, right)
        self.assertEqual(set(record),
                         {"check", "version", "left", "right", "sections",
                          "summary", "verdict"})
        self.assertEqual(set(record["summary"]),
                         {"differing_sections", "code_difference",
                          "debug_only"})
        for entry in record["sections"]:
            self.assertEqual(set(entry),
                             {"name", "kind", "size_left", "size_right",
                              "same", "first_diff", "diff_bytes",
                              "diff_slots", "diff_slot_count",
                              "opcode_seq_same"})


if __name__ == "__main__":
    unittest.main()
