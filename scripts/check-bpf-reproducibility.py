#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Reproducibility check: two BPF objects from identical sources must match.

Compares two ELF64 little-endian relocatable BPF objects byte for byte.
Exit 0 with verdict "exact" only when every byte matches. Any difference
exits 1 with a typed JSON record that classifies each differing section
(code, reloc, debug, BTF, data, meta) and, for code sections, lists the
differing 8-byte instruction slots with their true total and whether the
opcode sequence still matches (a layout-only move keeps the opcodes).
Non-ELF or unreadable input, and same-file/hardlink aliases (a vacuous
green), are refused with exit 2, never graded.

This check complements scripts/check-bpf-noninterference.py, which
compares objects across source changes: here both sides must come from
the same sources (two checkouts, two hosts, or two target dirs), so any
difference is a reproducibility failure.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True

EM_BPF = 247
ET_REL = 1
SHF_EXECINSTR = 0x4

RECORD_VERSION = 2
MAX_DIFF_SLOTS = 16


class Refused(Exception):
    """Input that this check cannot grade."""


def file_identity(path: Path) -> tuple:
    """The (device, inode) identity: hardlinks and repeated paths alias."""
    try:
        stat = path.resolve(strict=True).stat()
    except OSError as error:
        raise Refused(f"cannot stat {path}: {error}") from error
    return (stat.st_dev, stat.st_ino)


def read_bytes(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError as error:
        raise Refused(f"cannot read {path}: {error}") from error


def read_sections(content: bytes, path: Path) -> tuple[list[str], dict[str, bytes], dict[str, dict]]:
    """Parse an ELF64-LE relocatable BPF object into named sections."""
    try:
        return parse_sections(content, path)
    except (struct.error, ValueError, IndexError, UnicodeDecodeError,
            OverflowError) as error:
        raise Refused(f"{path}: malformed ELF ({error})") from error


def parse_sections(content: bytes, path: Path) -> tuple[list[str], dict[str, bytes], dict[str, dict]]:
    if len(content) < 64 or content[:4] != b"\x7fELF":
        raise Refused(f"{path}: not an ELF object")
    if content[4] != 2 or content[5] != 1:
        raise Refused(f"{path}: not a 64-bit little-endian ELF object")
    (_ident, obj_type, machine, _version, _entry, _phoff, shoff,
     _flags, _ehsize, _phentsize, _phnum, _shentsize, shnum,
     shstrndx) = struct.unpack_from("<16sHHIQQQIHHHHHH", content, 0)
    if obj_type != ET_REL or machine != EM_BPF:
        raise Refused(
            f"{path}: not a relocatable BPF object "
            f"(type {obj_type}, machine {machine})"
        )
    if shoff == 0 or shnum == 0:
        raise Refused(f"{path}: no section headers")
    if shstrndx >= shnum:
        raise Refused(f"{path}: bad section-name index {shstrndx}")
    headers = []
    for index in range(shnum):
        (name_idx, kind, flags, _addr, offset, size, _link, _info,
         _align, _entsize) = struct.unpack_from("<IIQQQQIIQQ", content,
                                               shoff + 64 * index)
        headers.append((name_idx, kind, flags, offset, size))
    strtab_off = headers[shstrndx][3]
    strtab_size = headers[shstrndx][4]
    if strtab_off + strtab_size > len(content):
        raise Refused(f"{path}: section-name table runs past the end")
    strtab = content[strtab_off:strtab_off + strtab_size]

    def section_name(index: int) -> str:
        if index >= len(strtab):
            raise Refused(f"{path}: section name {index} out of range")
        end = strtab.index(b"\x00", index)
        return strtab[index:end].decode("ascii", errors="replace")

    order: list[str] = []
    sections: dict[str, bytes] = {}
    meta: dict[str, dict] = {}
    for name_idx, kind, flags, offset, size in headers:
        if name_idx == 0 and kind == 0 and flags == 0 and offset == 0 and size == 0:
            continue
        name = section_name(name_idx)
        if name in sections:
            raise Refused(f"{path}: duplicate section {name!r}")
        if offset + size > len(content):
            raise Refused(f"{path}: section {name!r} runs past the end")
        order.append(name)
        sections[name] = content[offset:offset + size]
        meta[name] = {"flags": flags}
    return order, sections, meta


def classify(name: str, flags: int) -> str:
    if flags & SHF_EXECINSTR:
        return "code"
    if name.startswith(".rel"):
        return "reloc"
    if name in (".BTF", ".BTF.ext"):
        return "btf"
    if name.startswith(".debug"):
        return "debug"
    if name in (".symtab", ".strtab", ".shstrtab"):
        return "meta"
    return "data"


def compare_code(left: bytes, right: bytes) -> dict:
    """Compare two code sections slot by slot (one BPF insn = 8 bytes).

    Counts every differing slot; the emitted list is capped. A trailing
    partial slot is compared as bytes, not as an opcode.
    """
    slots = min(len(left), len(right)) // 8
    differing: list[int] = []
    total = 0
    opcode_same = True
    for slot in range(slots):
        chunk_a = left[8 * slot:8 * slot + 8]
        chunk_b = right[8 * slot:8 * slot + 8]
        if chunk_a != chunk_b:
            total += 1
            if len(differing) < MAX_DIFF_SLOTS:
                differing.append(slot)
            if chunk_a[:1] != chunk_b[:1]:
                opcode_same = False
    trailing = left[8 * slots:] != right[8 * slots:]
    if trailing:
        total += 1
    if len(left) != len(right):
        opcode_same = False
    return {
        "diff_slots": differing,
        "diff_slot_count": total,
        "diff_slots_truncated": total > len(differing) or trailing,
        "opcode_seq_same": opcode_same and not trailing,
        "trailing_diff": trailing,
    }


def first_diff(left: bytes, right: bytes) -> tuple[int | None, int]:
    count = 0
    first: int | None = None
    for offset, (byte_a, byte_b) in enumerate(zip(left, right)):
        if byte_a != byte_b:
            count += 1
            if first is None:
                first = offset
    count += abs(len(left) - len(right))
    if first is None and len(left) != len(right):
        first = min(len(left), len(right))
    return first, count


def compare(left_path: Path, right_path: Path) -> dict:
    left_id = file_identity(left_path)
    right_id = file_identity(right_path)
    if left_id == right_id:
        raise Refused(f"{left_path} and {right_path} are the same file")
    left_bytes = read_bytes(left_path)
    right_bytes = read_bytes(right_path)
    record: dict = {
        "check": "bpf-reproducibility",
        "version": RECORD_VERSION,
        "left": {"path": str(left_path), "sha256": hashlib.sha256(left_bytes).hexdigest()},
        "right": {"path": str(right_path), "sha256": hashlib.sha256(right_bytes).hexdigest()},
    }
    # Invalid inputs cannot qualify even when the bytes match. Equal
    # bytes need only one parse; the two file identities differ above.
    left_order, left_sections, left_meta = read_sections(left_bytes, left_path)
    if left_bytes == right_bytes:
        record["verdict"] = "exact"
        return record
    right_order, right_sections, right_meta = read_sections(right_bytes, right_path)
    if left_order != right_order or set(left_sections) != set(right_sections):
        record.update({
            "verdict": "difference",
            "container_only": False,
            "section_order_same": left_order == right_order,
            "left_sections": left_order,
            "right_sections": right_order,
            "summary": {
                "differing_sections": sorted(
                    set(left_sections) ^ set(right_sections)),
                "code_difference": True,
                "debug_only": False,
            },
        })
        return record
    sections = []
    differing = []
    code_difference = False
    for name in left_order:
        kind = classify(name, left_meta[name]["flags"])
        entry: dict = {
            "name": name,
            "kind": kind,
            "size_left": len(left_sections[name]),
            "size_right": len(right_sections[name]),
            "same": left_sections[name] == right_sections[name],
            "first_diff": None,
            "diff_bytes": 0,
            "diff_slots": [],
            "diff_slot_count": 0,
            "diff_slots_truncated": False,
            "opcode_seq_same": None,
            "trailing_diff": False,
        }
        if entry["same"]:
            sections.append(entry)
            continue
        offset, count = first_diff(left_sections[name], right_sections[name])
        entry["first_diff"] = offset
        entry["diff_bytes"] = count
        if kind == "code":
            code_difference = True
            entry.update(compare_code(left_sections[name],
                                      right_sections[name]))
        differing.append(name)
        sections.append(entry)
    record["verdict"] = "difference"
    record["sections"] = sections
    record["container_only"] = not differing
    record["summary"] = {
        "differing_sections": differing,
        "code_difference": code_difference,
        "debug_only": bool(differing) and all(
            entry["kind"] in ("debug", "meta", "btf")
            for entry in sections if not entry["same"]
        ),
    }
    return record


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Fail unless two BPF objects are byte-identical.")
    parser.add_argument("left", type=Path)
    parser.add_argument("right", type=Path)
    options = parser.parse_args(argv)
    try:
        record = compare(options.left, options.right)
    except Refused as error:
        print(json.dumps({"check": "bpf-reproducibility",
                          "version": RECORD_VERSION,
                          "verdict": "refused",
                          "reason": str(error)}, indent=2, sort_keys=True))
        return 2
    print(json.dumps(record, indent=2, sort_keys=True))
    return 0 if record["verdict"] == "exact" else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
