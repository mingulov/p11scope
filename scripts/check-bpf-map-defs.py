#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Inspect exact map/program policy inventory in a freshly built BPF ELF."""

from pathlib import Path
import contextlib
import io
import json
import re
import struct
import subprocess
import sys
import tempfile


MAP_FIELDS = ("type", "key_size", "value_size", "max_entries", "flags", "id", "pinning")
MAP_DEFINITION_SIZE = 28


def elf_records(path):
    symbols = subprocess.run(
        ["llvm-readelf", "-sW", path], capture_output=True, text=True, check=True
    ).stdout
    sections = subprocess.run(
        ["llvm-readelf", "-SW", path], capture_output=True, text=True, check=True
    ).stdout
    records = []
    for line in symbols.splitlines():
        fields = line.split()
        if len(fields) < 8 or not fields[0].endswith(":"):
            continue
        try:
            value, size = int(fields[1], 16), int(fields[2])
        except ValueError:
            continue
        records.append((value, size, fields[3], fields[4], fields[5], fields[6], fields[7]))
    indices = {
        match.group(2): int(match.group(1))
        for line in sections.splitlines()
        if (match := re.match(r"\s*\[\s*(\d+)\]\s+(\S+)", line))
    }
    return records, indices


def checked_slice(data, offset, size, label):
    if offset < 0 or size < 0 or offset > len(data) or size > len(data) - offset:
        raise RuntimeError(f"{label} out of bounds")
    return data[offset:offset + size]


def string_at(data, offset):
    if offset >= len(data):
        raise RuntimeError("invalid string reference")
    end = data.find(b"\0", offset)
    if end < 0:
        raise RuntimeError("unterminated string")
    try:
        return data[offset:end].decode("utf-8", errors="strict")
    except UnicodeDecodeError as error:
        raise RuntimeError("invalid string encoding") from error


class Elf:
    """Bounded ELF64/BPF metadata used to cross-check LLVM and BTF relocation facts."""
    def __init__(self, data):
        header = checked_slice(data, 0, 64, "ELF header")
        if header[:7] != b"\x7fELF\x02\x01\x01":
            raise RuntimeError("unsupported ELF schema/endian (requires ELF64 little endian)")
        if struct.unpack_from("<HHI", header, 16) != (1, 247, 1):
            raise RuntimeError("unsupported ELF type/machine/version")
        offset = struct.unpack_from("<Q", header, 40)[0]
        ehsize, _, _, stride, count, names_index = struct.unpack_from("<6H", header, 52)
        if ehsize != 64 or stride != 64 or not count or not 0 < names_index < count:
            raise RuntimeError("unsupported ELF section schema")
        table = checked_slice(data, offset, count * stride, "ELF sections")
        headers = [struct.unpack_from("<IIQQQQIIQQ", table, i * stride) for i in range(count)]
        names = headers[names_index]
        if names[1] != 3:
            raise RuntimeError("ELF section names are not STRTAB")
        strings = checked_slice(data, names[4], names[5], "ELF section names")
        self.sections = {}
        self.indices = {}
        for index, row in enumerate(headers):
            name = string_at(strings, row[0])
            if index == 0:
                continue
            if not name or name in self.sections:
                raise RuntimeError(f"duplicate or empty ELF section {name!r}")
            body = b"" if row[1] == 8 else checked_slice(data, row[4], row[5], name)
            self.sections[name] = (row, body)
            self.indices[name] = index
        symtabs = [name for name, (row, _) in self.sections.items() if row[1] == 2]
        if symtabs != [".symtab"]:
            raise RuntimeError("requires exactly one .symtab")
        row, body = self.sections[".symtab"]
        if row[9] != 24 or len(body) % 24 or not 0 < row[6] < count:
            raise RuntimeError("invalid ELF symbol table")
        strings_row = headers[row[6]]
        if strings_row[1] != 3:
            raise RuntimeError("ELF symbol names are not STRTAB")
        strings = checked_slice(data, strings_row[4], strings_row[5], "symbol strings")
        self.symbols = []
        self.records = []
        kinds = {0: "NOTYPE", 1: "OBJECT", 2: "FUNC", 3: "SECTION", 4: "FILE"}
        binds = {0: "LOCAL", 1: "GLOBAL", 2: "WEAK"}
        for pos in range(0, len(body), 24):
            no, info, other, section, value, size = struct.unpack_from("<IBBHQQ", body, pos)
            name = string_at(strings, no)
            self.symbols.append((name, info, other, section, value, size))
            if section < 0xff00 and section >= count:
                raise RuntimeError("ELF symbol section out of bounds")
            if info & 15 == 3 and not name and section < count:
                name = string_at(checked_slice(data, names[4], names[5], "section names"), headers[section][0])
            if not name:
                continue
            sec = {0: "UND", 0xfff1: "ABS", 0xfff2: "COM"}.get(section, str(section))
            self.records.append((value, size, kinds.get(info & 15, str(info & 15)),
                                 binds.get(info >> 4, str(info >> 4)),
                                 ("DEFAULT", "INTERNAL", "HIDDEN", "PROTECTED")[other & 3], sec, name))


class Btf:
    def __init__(self, data):
        header = checked_slice(data, 0, 24, "BTF header")
        magic, version, flags, hlen, toff, tlen, soff, slen = struct.unpack("<HBBIIIII", header)
        if (magic, version, flags, hlen, toff) != (0xeb9f, 1, 0, 24, 0):
            raise RuntimeError("unsupported BTF schema/endian")
        if soff != tlen or hlen + soff + slen != len(data):
            raise RuntimeError("invalid BTF section lengths")
        self.strings = checked_slice(data, hlen + soff, slen, "BTF strings")
        if not self.strings or self.strings[0] or self.strings[-1]:
            raise RuntimeError("invalid BTF strings")
        raw = checked_slice(data, hlen, tlen, "BTF types")
        self.types = [None]
        pos = 0
        while pos < len(raw):
            no, info, value = struct.unpack("<III", checked_slice(raw, pos, 12, "BTF type"))
            kind, vlen, kflag = (info >> 24) & 31, info & 65535, info >> 31
            if info & 0x60ff0000:
                raise RuntimeError("invalid BTF type info")
            sizes = {1: 4, 2: 0, 3: 12, 4: vlen * 12, 5: vlen * 12,
                     6: vlen * 8, 7: 0, 8: 0, 9: 0, 10: 0, 11: 0,
                     12: 0, 13: vlen * 8, 14: 4, 15: vlen * 12,
                     16: 0, 17: 4, 18: 0, 19: vlen * 12}
            if kflag and kind not in (4, 5, 6, 7, 19):
                raise RuntimeError("invalid BTF kind flag")
            if kind not in sizes:
                raise RuntimeError(f"unsupported BTF kind {kind}")
            if kind not in (4, 5, 6, 12, 13, 15, 19) and vlen:
                raise RuntimeError("invalid BTF vlen")
            extra = checked_slice(raw, pos + 12, sizes[kind], "BTF payload")
            words = struct.unpack(f"<{len(extra)//4}I", extra)
            self.types.append((kind, string_at(self.strings, no), value, vlen, kflag, words, hlen + pos))
            pos += 12 + sizes[kind]
        named_vars, datasecs = set(), set()
        for kind, name, value, vlen, _, words, _ in self.types[1:]:
            if kind in (14, 15):
                names = named_vars if kind == 14 else datasecs
                if not name or name in names:
                    raise RuntimeError("duplicate/empty BTF VAR or DATASEC name")
                names.add(name)
            if kind == 14 and words[0] > 2 or kind == 12 and vlen > 2:
                raise RuntimeError("invalid BTF linkage")
            refs = []
            if kind in (2, 8, 9, 10, 11, 12, 13, 14, 17, 18):
                refs.append(value)
            if kind == 3:
                refs.extend(words[:2])
            if kind in (4, 5):
                refs.extend(words[1::3])
            if kind == 15:
                refs.extend(words[::3])
            if kind == 13:
                refs.extend(words[1::2])
            if any(ref >= len(self.types) for ref in refs):
                raise RuntimeError("invalid BTF type reference")
            if kind in (4, 5, 6, 13, 19):
                step = 3 if kind in (4, 5, 19) else 2
                member_names = [string_at(self.strings, x) for x in words[::step]]
                named = [name for name in member_names if name]
                if len(named) != len(set(named)):
                    raise RuntimeError("duplicate BTF member name")

    def resolve(self, ref):
        seen = set()
        while ref and ref < len(self.types):
            if ref in seen or len(seen) >= 64:
                raise RuntimeError("BTF type resolution cycle/depth")
            seen.add(ref)
            node = self.types[ref]
            if node[0] not in (8, 9, 10, 11, 18):
                if node[0] == 1:
                    encoding = node[5][0]
                    offset, width = (encoding >> 16) & 255, encoding & 255
                    if (encoding & 0xf800ff00 or node[2] not in (1, 2, 4, 8, 16)
                            or not width or offset + width > node[2] * 8):
                        raise RuntimeError("invalid BTF INT encoding/size bounds")
                return node
            ref = node[2]
        raise RuntimeError("invalid BTF type reference/void")

    def size(self, ref, seen=()):
        if ref in seen or len(seen) >= 64:
            raise RuntimeError("BTF size resolution cycle/depth")
        node = self.resolve(ref)
        kind, _, value, _, _, words, _ = node
        if kind in (1, 4, 5, 6, 16, 19):
            size = value
            if kind in (4, 5):
                for i in range(node[3]):
                    _, member_ref, offset = words[i*3:i*3+3]
                    width = offset >> 24 if node[4] else 0
                    offset = offset & 0xffffff if node[4] else offset
                    member_size = self.size(member_ref, seen + (ref,)) * 8
                    if offset + (width or member_size) > size * 8 or width > member_size:
                        raise RuntimeError("BTF value member bounds")
        elif kind == 3:
            if self.resolve(words[1])[0] != 1:
                raise RuntimeError("invalid BTF array index")
            size = self.size(words[0], seen + (ref,)) * words[2]
        elif kind == 2:
            size = 8
        else:
            raise RuntimeError(f"unsupported BTF sized type {kind}")
        if not 0 < size <= 0xffffffff:
            raise RuntimeError("BTF size out of range")
        return size

    def map_definition(self, ref):
        kind, _, size, count, flag, members, _ = self.resolve(ref)
        if kind != 4 or flag or size != count * 8:
            raise RuntimeError("unsupported BTF map struct layout")
        fields = {}
        for i in range(count):
            name, ref, offset = members[i*3:i*3+3]
            name = string_at(self.strings, name)
            if name in fields:
                raise RuntimeError("duplicate BTF map member")
            if name not in {"type", "key", "value", "key_size", "value_size", "max_entries", "map_flags"}:
                raise RuntimeError(f"unknown BTF map member {name!r}")
            pointer = self.resolve(ref)
            if offset != i * 64 or pointer[0] != 2:
                raise RuntimeError("unsupported BTF map member layout")
            if name in ("key", "value"):
                fields[name] = self.size(pointer[2])
            else:
                array = self.resolve(pointer[2])
                if array[0] != 3 or self.resolve(array[5][0])[0] != 1 or self.resolve(array[5][1])[0] != 1:
                    raise RuntimeError("unsupported BTF map integer encoding")
                fields[name] = array[5][2]
        if "type" not in fields or any(x in fields and x + "_size" in fields for x in ("key", "value")):
            raise RuntimeError("missing/conflicting BTF map fields")
        return map_def(fields["type"], fields.get("key", fields.get("key_size", 0)),
                       fields.get("value", fields.get("value_size", 0)),
                       fields.get("max_entries", 0), fields.get("map_flags", 0)), size


def decode_btf_maps(elf, *, decoder_class=Btf):
    if ".BTF" not in elf.sections:
        raise RuntimeError("native .maps missing .BTF")
    btf = decoder_class(elf.sections[".BTF"][1])
    sections = [n for n in btf.types[1:] if n[0] == 15 and n[1] == ".maps"]
    if len(sections) != 1:
        raise RuntimeError("missing/duplicate .maps BTF DATASEC")
    _, _, size, count, flag, entries, position = sections[0]
    row, raw = elf.sections[".maps"]
    if row[1] != 1 or flag or size not in (0, len(raw)) or not raw or any(raw):
        raise RuntimeError("unsupported native map section size/content")
    objects = {}
    for name, info, other, section, offset, size in elf.symbols:
        if section != elf.indices[".maps"] or info & 15 == 3:
            continue
        if info not in (1, 0x11) or other != 0 or not name or name in objects:
            raise RuntimeError("duplicate/unsupported native map symbol")
        objects[name] = (offset, size)
    maps, offsets, vars_seen = {}, set(), set()
    cursor = 0
    for i in sorted(range(count), key=lambda i: entries[i*3+1]):
        ref, offset, size = entries[i*3:i*3+3]
        node = btf.resolve(ref)
        if node[0] != 14 or node[5][0] not in (0, 1) or ref in vars_seen:
            raise RuntimeError("invalid/duplicate native BTF VAR")
        vars_seen.add(ref)
        name = node[1]
        if not name or name in maps or objects.get(name) != (offset, size):
            raise RuntimeError(f"native VAR/symbol mismatch or duplicate: {name}")
        definition, struct_size = btf.map_definition(node[2])
        if offset != cursor or offset % 8 or size != struct_size or size > len(raw) - offset:
            raise RuntimeError("native map bounds/coverage mismatch")
        cursor += size
        maps[name] = definition
        offsets.add(position + 12 + i * 12 + 4)
    if cursor != len(raw) or set(maps) != set(objects):
        raise RuntimeError("native map incomplete coverage/extra symbol")
    # Every native VAR has exactly one DATASEC owner, including VARs omitted
    # from the selected DATASEC but still named by a native ELF symbol.
    for ref, node in enumerate(btf.types[1:], 1):
        if node[0] == 14 and node[1] in objects and ref not in vars_seen:
            raise RuntimeError("extra native BTF VAR")
        if node[0] == 15 and node[1] != ".maps" and any(x in vars_seen for x in node[5][::3]):
            raise RuntimeError("native VAR appears in multiple DATASECs")
    # Relocations from *any* section can overwrite native type metadata.
    # Admit only DATASEC VAR-offset destinations and the two emitted forms:
    # a zero-base section symbol or an exact OBJECT symbol plus its addend.
    destinations = {}
    for node in btf.types[1:]:
        if node[0] != 15:
            continue
        section_name = node[1]
        if section_name not in elf.sections:
            raise RuntimeError("BTF relocation DATASEC missing ELF section")
        section_row, section_data = elf.sections[section_name]
        if section_row[1] != 1 or node[2] not in (0, len(section_data)):
            raise RuntimeError("unsupported BTF relocation DATASEC size/type")
        for i in range(node[3]):
            ref, addend, size = node[5][i*3:i*3+3]
            var = btf.resolve(ref)
            if var[0] != 14:
                raise RuntimeError("BTF relocation DATASEC entry is not VAR")
            matches = [symbol for symbol in elf.symbols
                       if symbol[0] == var[1] and symbol[1] in (1, 0x11)
                       and symbol[2] == 0 and symbol[3] == elf.indices[section_name]]
            if len(matches) != 1 or matches[0][5] != size:
                raise RuntimeError("BTF relocation VAR/symbol mismatch")
            actual = matches[0]
            if actual[4] + size > len(section_data):
                raise RuntimeError("BTF relocation VAR out of bounds")
            destinations[node[6] + 16 + i * 12] = (actual, addend)
    found = set()
    for name, (rel, data) in elf.sections.items():
        if rel[1] not in (4, 9) or rel[7] != elf.indices[".BTF"]:
            continue
        if name != ".rel.BTF" or rel[1] != 9 or rel[9] != 16 or len(data) % 16 or rel[6] != elf.indices[".symtab"]:
            raise RuntimeError("unsupported BTF relocation section")
        seen = set()
        for pos in range(0, len(data), 16):
            offset, info = struct.unpack_from("<QQ", data, pos)
            if offset in seen or offset + 4 > len(elf.sections[".BTF"][1]) or info >> 32 >= len(elf.symbols):
                raise RuntimeError("invalid/duplicate BTF relocation")
            seen.add(offset)
            symbol = elf.symbols[info >> 32]
            if offset not in destinations or info & 0xffffffff != 4:
                raise RuntimeError("unsupported BTF relocation destination/kind")
            actual, addend = destinations[offset]
            section_symbol = symbol[1] == 3 and symbol[2] == 0 and symbol[4:] == (0, 0)
            if (symbol[3] != actual[3] or not (section_symbol or symbol == actual)
                    or addend + symbol[4] != actual[4]):
                raise RuntimeError("unsupported BTF relocation symbol/addend")
            native = symbol[3] == elf.indices[".maps"]
            if offset in offsets or native:
                if offset not in offsets or symbol[1] != 3 or symbol[2] != 0 or not native or symbol[4] != 0 or symbol[5] != 0 or info & 0xffffffff != 4:
                    raise RuntimeError("unsupported native BTF relocation")
                found.add(offset)
    if found != offsets:
        raise RuntimeError("missing native BTF relocation")
    return maps


def decode_journal_native_maps(elf):
    """Journal-only `.maps` decode matched by symbol name.

    The journal link leaves the trailing native DATASEC entries at
    offset zero (the ELF symbols carry the true offsets), so the
    DATASEC-offset cross-check in decode_btf_maps cannot apply. This
    decoder instead requires a one-to-one name match between BTF VARs
    and `.maps` symbols, contiguous symbol coverage of the section,
    and a valid map definition per VAR; the DATASEC must name exactly
    the same set.
    """
    if ".BTF" not in elf.sections:
        raise RuntimeError("native .maps missing .BTF")
    btf = Btf(elf.sections[".BTF"][1])
    row, raw = elf.sections[".maps"]
    if row[1] != 1 or not raw or any(raw):
        raise RuntimeError("unsupported native map section size/content")
    objects = {}
    for name, info, other, section, offset, size in elf.symbols:
        if section != elf.indices[".maps"] or info & 15 == 3:
            continue
        if info not in (1, 0x11) or other != 0 or not name or name in objects:
            raise RuntimeError("duplicate/unsupported native map symbol")
        objects[name] = (offset, size)
    by_name = {}
    for node in btf.types[1:]:
        if node[0] != 14 or node[1] not in objects:
            continue
        if node[1] in by_name or node[5][0] not in (0, 1):
            raise RuntimeError("invalid/duplicate journal BTF VAR")
        by_name[node[1]] = node
    if set(by_name) != set(objects):
        raise RuntimeError("journal VAR/symbol name mismatch")
    sections = [node for node in btf.types[1:] if node[0] == 15 and node[1] == ".maps"]
    if len(sections) != 1:
        raise RuntimeError("missing/duplicate journal .maps BTF DATASEC")
    declared = set()
    for i in range(sections[0][3]):
        var = btf.resolve(sections[0][5][i * 3])
        if var[0] != 14:
            raise RuntimeError("journal DATASEC entry is not VAR")
        declared.add(var[1])
    if declared != set(objects):
        raise RuntimeError("journal DATASEC names differ from map symbols")
    maps = {}
    cursor = 0
    for name, (offset, size) in sorted(objects.items(), key=lambda item: item[1][0]):
        definition, struct_size = btf.map_definition(by_name[name][2])
        if offset != cursor or offset % 8 or size != struct_size or size > len(raw) - offset:
            raise RuntimeError("journal map bounds/coverage mismatch")
        cursor += size
        maps[name] = definition
    if cursor != len(raw):
        raise RuntimeError("journal map incomplete coverage/extra symbol")
    return maps


def decode_map_definitions(records, section, data):
    objects = sorted(
        (offset, size, name)
        for offset, size, kind, _, _, symbol_section, name in records
        if kind == "OBJECT" and symbol_section == str(section)
    )
    maps = {}
    cursor = 0
    for offset, size, name in objects:
        if name in maps:
            raise RuntimeError(f"duplicate map symbol name {name}")
        if size != MAP_DEFINITION_SIZE:
            raise RuntimeError(f"{name} map definition size is {size}, expected 28")
        if offset % 4:
            raise RuntimeError(f"misaligned map definition for {name}: offset {offset}")
        if offset != cursor:
            raise RuntimeError(
                f"non-contiguous map definitions before {name}: offset {offset}, expected {cursor}"
            )
        if offset + size > len(data):
            raise RuntimeError(f"truncated map definition for {name}")
        maps[name] = dict(zip(MAP_FIELDS, struct.unpack_from("<7I", data, offset)))
        cursor += size
    if cursor != len(data):
        raise RuntimeError(f"maps section has {len(data) - cursor} trailing bytes")
    return maps


REQUIRED_GLOBAL_HELPERS = frozenset({
    "p11_link_current_identity", "p11_link_emit_fork", "p11_link_fork_allowed",
    # Task 3 Stage A: scalar/stack-out continuity stamp and exec hook.
    "p11_instance_entry", "p11_instance_return", "p11_instance_exec",
})
REQUIRED_GLOBAL_OWNER_HELPERS = frozenset({"p11_owner_lease", "p11_owner_refund"})
REQUIRED_GLOBAL_SCALAR_HELPERS = frozenset({"p11_read_ia32_arg"})
# aarch64 fixed-offset argument-register subprograms (one exported
# noinline reader per register, x0..x7): present only in aarch64
# objects, admitted as .text helpers like the other root subprograms.
AARCH64_ARG_REGISTER_HELPERS = frozenset(
    {f"p11_aarch64_arg_register{index}" for index in range(8)})
OBJECT_CAPTURE_GLOBAL_HELPERS = frozenset({
    "p11_stable_cell", "p11_alias_scan", "p11_alias_capacity", "p11_request_cell",
})
REQUIRED_GLOBAL_EXEC_HELPERS = frozenset({"p11_exec_dumpability"})
# 6.14 Option B: exec-time exe-file identity. Outside the no-argument
# p11_exec_ global namespace: this helper needs two out-word pointers.
REQUIRED_GLOBAL_EXE_HELPERS = frozenset({"p11_exe_identity"})
REQUIRED_GLOBAL_EXEC_COOKIE_HELPERS = frozenset({"p11_link_current_cookie"})
# H8-D post-attach birth marker (Detailed and journal): the exec half
# publishes READY after closure, the gap half dirties on refused calls.
# Counter and inventory objects carry neither these globals nor the
# control map.
REQUIRED_GLOBAL_MARKER_HELPERS = frozenset({
    "p11_instance_exec_birth", "p11_instance_scope_gap",
})
REQUIRED_LOCAL_OWNER_HELPERS = frozenset({
    "p11_owner_cleanup", "p11_owner_start_get",
    "p11_owner_start_aggregate", "p11_owner_start_begin", "p11_owner_start_remove", "p11_owner_discovery_get",
    "p11_owner_discovery_insert", "p11_owner_discovery_remove",
})
REQUIRED_LOCAL_ROOT_HELPERS = frozenset({
    "p11_root_propagate_thread", "p11_root_current_tag", "p11_root_current_exit",
})
OPTIONAL_LOCAL_OWNER_HELPERS = frozenset({"p11_owner_healthy"})
# The journal object swaps the plain START removal for the reason-bearing
# one (exported, so the journal roots can settle with a cause) and keeps
# the current-owner lookup its transaction core calls.
JOURNAL_LOCAL_OWNER_HELPERS = (REQUIRED_LOCAL_OWNER_HELPERS - {"p11_owner_start_remove"}
                                | {"p11_owner_current"})
JOURNAL_GLOBAL_OWNER_HELPERS = frozenset({"p11_owner_start_remove_reason"})
# The journal transaction boundary: the four exported native producers.
# Only the journal object defines them.
JOURNAL_GLOBAL_PRODUCERS = frozenset({
    "p11_journal_begin", "p11_journal_returning",
    "p11_journal_settle_prepare", "p11_journal_settle_finish",
})
EXACT_PROGRAM_SECTIONS = {
    "task_newtask": "tp_btf/task_newtask",
    "sched_process_exec": "raw_tp/sched_process_exec",
    "sched_process_exit": "raw_tp/sched_process_exit",
    "p11_inst_vma_map": "fentry/uprobe_mmap",
    "p11_inst_vma_unmap": "fentry/uprobe_munmap",
    "p11_inst_vma_copy": "fexit/copy_vma",
    "p11_inst_vma_retcopy": "fexit/copy_vma",
    "p11_image_exec_release": "fentry/exec_mm_release",
    "p11_image_mmap_release": "fexit/exec_mmap",
    "p11_image_query": "iter/task",
    "p11_selected_bootstrap": "iter/task",
    "p11_selected_cgroup_migrate": "fentry/cgroup_migrate",
}

SELECTED_GLOBAL_HELPERS = frozenset({"p11_selected_current_allowed"})
CALLER_PROGRAM_SECTIONS = {"p11_inventory_image_baseline": "iter/task"}
SELECTED_PROGRAMS = {"p11_selected_bootstrap", "p11_selected_cgroup_migrate"}
SELECTED_MAPS = frozenset({"SELECTED_DETAIL", "SELECTED_DSTATE", "SELECTED_BCTL"})


def has_selected(names):
    """True when an object participates in the selected contract.

    Decoder fixtures predate the selected gate and carry neither its
    code nor its maps; shipped Detailed objects always carry both
    (still pinned by the frozen inventory). Presence selects enforcement,
    the same way owner/exec/ia32 validators skip objects that lack
    their subsystem.
    """
    return any(name.startswith("p11_selected_") or name in SELECTED_MAPS for name in names)

DIAGNOSTIC_GLOBAL_HELPERS = frozenset({
    "p11_decode_params",
    "p11_walk_template",
    "p11_walk_template_types",
})


def validate_private_helpers(elf, prefix, required, optional, label,
                             global_helpers=frozenset(), required_map=None, inventory=False,
                             global_result_bytes=4, global_param_kinds=(),
                             global_proto_overrides=None):
    """Verify exact native helper linkage, metadata, calls and map boundaries.

    Pointer-taking owner APIs stay LOCAL/STATIC; only the supplied scalar owner
    boundaries may be GLOBAL. Healthy alone may disappear after inlining. Do
    not retain dummy bodies or admit arbitrary clones/attachment targets.
    A nonempty global_param_kinds tuple replaces the no-argument global
    rule with an exact parameter-kind list (BTF kind per parameter).
    global_proto_overrides maps one global name to its own
    (result_bytes, param_kinds) pair, for boundaries whose arity differs
    from the uniform rule.
    """
    owners = [s for s in elf.symbols if s[0].startswith(prefix)]
    production = any(s[0] in EXACT_PROGRAM_SECTIONS or s[0] in REQUIRED_GLOBAL_HELPERS
                     for s in elf.symbols)
    if not owners and not production:
        return
    allowed = required | optional | global_helpers
    names = [s[0] for s in owners]
    if len(names) != len(set(names)):
        raise RuntimeError(f"duplicate {label} helper symbol")
    if set(names) - allowed:
        raise RuntimeError(f"unexpected {label} helper or clone")
    if missing := required - set(names):
        raise RuntimeError(f"missing required {label} helpers: {sorted(missing)}")
    if missing := global_helpers - set(names):
        raise RuntimeError(f"missing required global {label} helpers: {sorted(missing)}")
    for name, info, other, section, value, size in owners:
        expected = 0x12 if name in global_helpers else 2
        linkage = "GLOBAL" if name in global_helpers else "LOCAL"
        if info != expected or other != 0 or section != elf.indices.get(".text"):
            raise RuntimeError(f"{label} helper {name} must be {linkage} DEFAULT FUNC in .text")
        if not size or value % 8 or size % 8 or value + size > len(elf.sections[".text"][1]):
            raise RuntimeError(f"{label} helper {name} has invalid/empty body")
    # Stage A hooks link into Detailed objects only; inventory flavors keep
    # file-level semantics without them (as task_newtask). Selected programs
    # are required only of objects that participate in the selected contract;
    # decoder fixtures predate that gate.
    selected = has_selected(symbol[0] for symbol in elf.symbols)
    for name, location in EXACT_PROGRAM_SECTIONS.items():
        if name in SELECTED_PROGRAMS and not selected:
            continue
        if inventory and name in ("task_newtask", "p11_inst_vma_map",
                                  "p11_inst_vma_unmap", "p11_inst_vma_copy",
                                  "p11_inst_vma_retcopy",
                                  "p11_image_exec_release", "p11_image_mmap_release",
                                  "p11_image_query",
                                  "p11_selected_bootstrap", "p11_selected_cgroup_migrate"):
            continue
        matches = [s for s in elf.symbols if s[0] == name]
        if (len(matches) != 1 or matches[0][1] != 0x12 or matches[0][2] != 0
                or matches[0][3] != elf.indices.get(location)):
            raise RuntimeError(f"missing/unclassified required program {name} in {location}")
    if ".BTF" not in elf.sections or ".BTF.ext" not in elf.sections:
        raise RuntimeError(f"{label} helpers require BTF FUNC and function info")
    btf = Btf(elf.sections[".BTF"][1])
    functions = {}
    for ident, node in enumerate(btf.types[1:], 1):
        if node[0] == 12 and node[1].startswith(prefix):
            if node[1] in functions:
                raise RuntimeError(f"duplicate {label} BTF FUNC")
            functions[node[1]] = ident
    if set(functions) != set(names):
        raise RuntimeError(f"{label} helper ELF/BTF FUNC association mismatch")
    for name, ident in functions.items():
        node = btf.types[ident]
        expected_linkage = 1 if name in global_helpers else 0
        if node[3] != expected_linkage:
            linkage = "GLOBAL" if name in global_helpers else "STATIC"
            raise RuntimeError(f"{label} helper {name} requires {linkage} BTF linkage")
        if not node[2] or btf.types[node[2]][0] != 13:
            raise RuntimeError(f"{label} helper {name} requires FUNC_PROTO")
        if name in global_helpers:
            proto = btf.types[node[2]]
            scalar = btf.resolve(proto[2])
            override = (global_proto_overrides or {}).get(name)
            if override is not None:
                result_bytes, kinds = override
                params = proto[5]
                if (proto[3] != len(kinds)
                        or len(params) != 2 * len(kinds)
                        or scalar[0] != 1 or scalar[2] != result_bytes
                        or any(btf.resolve(params[2 * i + 1])[0] != kind
                               for i, kind in enumerate(kinds))):
                    raise RuntimeError(
                        f"{label} helper {name} requires the exact documented FUNC_PROTO"
                    )
            elif global_param_kinds:
                params = proto[5]
                # Lengths first: resolving runs only when the arity
                # already matches, so a short proto fails, never
                # indexes out of range.
                if (proto[3] != len(global_param_kinds)
                        or len(params) != 2 * len(global_param_kinds)
                        or scalar[0] != 1 or scalar[2] != global_result_bytes
                        or any(btf.resolve(params[2 * i + 1])[0] != kind
                               for i, kind in enumerate(global_param_kinds))):
                    raise RuntimeError(
                        f"{label} helper {name} requires the exact documented FUNC_PROTO"
                    )
            elif proto[3] or proto[5] or scalar[0] != 1 or scalar[2] != global_result_bytes:
                raise RuntimeError(
                    f"{label} helper {name} requires a no-argument scalar FUNC_PROTO"
                )
    ext = elf.sections[".BTF.ext"][1]
    magic, version, flags, hlen, off, length = struct.unpack(
        "<HBBIII", checked_slice(ext, 0, 16, "BTF.ext function info header"))
    if (magic, version, flags, hlen) != (0xeb9f, 1, 0, 32):
        raise RuntimeError("unsupported BTF.ext function info header")
    raw = checked_slice(ext, hlen + off, length, "BTF.ext function info")
    stride, = struct.unpack("<I", checked_slice(raw, 0, 4, "function info stride"))
    if stride != 8:
        raise RuntimeError("unsupported function info stride")
    info_relocs = {}
    for row, relocation_data in elf.sections.values():
        if row[1] != 9 or row[7] != elf.indices[".BTF.ext"]:
            continue
        if row[9] != 16 or len(relocation_data) % 16:
            raise RuntimeError("invalid function info relocations")
        for at in range(0, len(relocation_data), 16):
            address, info = struct.unpack_from("<QQ", relocation_data, at)
            if address in info_relocs or info >> 32 >= len(elf.symbols):
                raise RuntimeError("invalid/duplicate function info relocation")
            info_relocs[address] = (info & 0xffffffff, elf.symbols[info >> 32])
    pos, found = 4, {}
    by_name = {s[0]: s for s in owners}
    while pos < len(raw):
        sec_name, count = struct.unpack("<II", checked_slice(raw, pos, 8, "function info section"))
        section = string_at(btf.strings, sec_name)
        if section not in elf.indices:
            raise RuntimeError("function info section missing")
        pos += 8
        for _ in range(count):
            record_offset = hlen + off + pos
            address, ident = struct.unpack("<II", checked_slice(raw, pos, stride, "function info record"))
            pos += stride
            if not 0 < ident < len(btf.types) or btf.types[ident][0] != 12:
                raise RuntimeError("function info must reference BTF FUNC")
            name = btf.types[ident][1]
            if name in by_name:
                sym = by_name[name]
                if name in found or elf.indices[section] != sym[3] or address != sym[4]:
                    raise RuntimeError(f"{label} helper {name} function info mismatch/duplicate")
                relocation = info_relocs.get(record_offset)
                if (not relocation or relocation[0] != 4 or relocation[1][1] != 3
                        or relocation[1][3] != sym[3] or relocation[1][4] != 0):
                    raise RuntimeError(f"{label} helper {name} function info relocation mismatch")
                found[name] = ident
    if found != functions:
        raise RuntimeError(f"{label} helper function info missing/mismatched")

    # Resolve actual BPF-to-BPF calls, including section-symbol relocations.
    bodies = {(s[3], s[4]): s for s in elf.symbols if s[1] & 15 == 2 and s[5] and s[3]}
    relocs = {}
    for row, raw in elf.sections.values():
        if row[1] != 9 or row[7] not in {key[0] for key in bodies}:
            continue
        if row[9] != 16 or len(raw) % 16:
            raise RuntimeError(f"invalid {label} call relocation table")
        for pos in range(0, len(raw), 16):
            address, info = struct.unpack_from("<QQ", raw, pos)
            if info >> 32 >= len(elf.symbols) or (row[7], address) in relocs:
                raise RuntimeError(f"invalid/duplicate {label} call relocation")
            relocs[row[7], address] = (info & 0xffffffff, elf.symbols[info >> 32])
    sections = {elf.indices[name]: raw for name, (_, raw) in elf.sections.items()}
    edges = {key: set() for key in bodies}
    for key, sym in bodies.items():
        section, start = key
        raw = checked_slice(sections.get(section, b""), start, sym[5], "function body")
        for pos in range(0, len(raw), 8):
            op, reg, _, imm = struct.unpack("<BBhi", checked_slice(raw, pos, 8, "BPF instruction"))
            if op != 0x85 or reg != 0x10:
                continue
            relocation = relocs.get((section, start + pos))
            if relocation:
                kind, target = relocation
                if kind != 10:
                    raise RuntimeError(f"invalid {label} BPF call relocation kind")
                dest = (target[3], target[4] + (imm + 1) * 8)
            else:
                dest = (section, start + pos + (imm + 1) * 8)
            if dest not in bodies:
                raise RuntimeError(f"unresolved BPF call in {label} object")
            edges[key].add(dest)
    reachable, todo = set(), [key for key, sym in bodies.items()
                             if sym[1] >> 4 == 1 and key[0] != elf.indices.get(".text")]
    while todo:
        key = todo.pop()
        if key not in reachable:
            reachable.add(key)
            todo.extend(edges[key])
    for name, _, _, section, start, _ in owners:
        if name in required | global_helpers and (section, start) not in reachable:
            raise RuntimeError(f"{label} helper {name} has no reachable call boundary")
    if required_map and global_helpers:
        map_symbols = [symbol for symbol in elf.symbols if symbol[0] == required_map]
        if (len(map_symbols) != 1 or map_symbols[0][1] not in (1, 0x11)
                or map_symbols[0][2] != 0
                or map_symbols[0][3] != elf.indices.get(".maps")
                or map_symbols[0][5] != 32):
            raise RuntimeError(f"{label} helpers require exact {required_map} map symbol")
        map_symbol = map_symbols[0]
        for name, _, _, section, start, size in owners:
            if name not in global_helpers:
                continue
            body_relocations = []
            for (rel_section, address), (kind, target) in relocs.items():
                if rel_section == section and start <= address < start + size:
                    body_relocations.append((address, kind, target))
            map_relocations = []
            for address, kind, target in body_relocations:
                instruction = checked_slice(sections[section], address, 8, "map relocation instruction")
                imm = struct.unpack_from("<i", instruction, 4)[0]
                direct = target == map_symbol and imm == 0
                section_relative = (target[1:] == (3, 0, map_symbol[3], 0, 0)
                                    and imm == map_symbol[4])
                if kind == 1 and instruction[0] == 0x18 and (direct or section_relative):
                    map_relocations.append((address, kind, target))
            if len(map_relocations) != 1:
                raise RuntimeError(
                    f"{label} helper {name} requires one exact {required_map} relocation"
                )


def validate_owner_helpers(elf, inventory=False, *, journal=False):
    exported = (REQUIRED_GLOBAL_OWNER_HELPERS
                if any(symbol[0] == "OWNER_CTL" for symbol in elf.symbols)
                else frozenset())
    overrides = None
    if journal:
        required = JOURNAL_LOCAL_OWNER_HELPERS
        exported |= JOURNAL_GLOBAL_OWNER_HELPERS
        overrides = {"p11_owner_start_remove_reason": (8, (2, 1, 1))}
    else:
        required = (REQUIRED_LOCAL_OWNER_HELPERS - {"p11_owner_start_get", "p11_owner_start_aggregate", "p11_owner_start_begin", "p11_owner_start_remove"}
                    if inventory else REQUIRED_LOCAL_OWNER_HELPERS)
    validate_private_helpers(elf, "p11_owner_", required,
                             OPTIONAL_LOCAL_OWNER_HELPERS, "owner", exported, "OWNER_CTL", inventory=inventory,
                             global_proto_overrides=overrides)


def validate_exec_helpers(elf, inventory=False):
    """Keep EXEC candidacy behind one no-argument, no-map kernel predicate."""
    validate_private_helpers(elf, "p11_exec_", frozenset(), frozenset(), "EXEC",
                             REQUIRED_GLOBAL_EXEC_HELPERS, inventory=inventory)
    selected = [symbol for symbol in elf.symbols if symbol[0] == "p11_exec_dumpability"]
    if not selected:
        return  # Generic fixtures have no lifecycle producer.
    helper = selected[0]
    btf = Btf(elf.sections[".BTF"][1])
    function = next(node for node in btf.types[1:] if node[:2] == (12, helper[0]))
    scalar = btf.resolve(btf.types[function[2]][2])
    if scalar[5] != (32,):
        raise RuntimeError("EXEC predicate requires an unsigned u32 return")
    body = checked_slice(elf.sections[".text"][1], helper[4], helper[5], "EXEC body")
    calls = set()
    for pos in range(0, len(body), 8):
        op, reg, _, imm = struct.unpack_from("<BBhi", body, pos)
        if op == 0x18:
            raise RuntimeError("EXEC predicate cannot carry map/global-data relocations")
        if op == 0x85:
            if reg >> 4 or imm not in {113, 158}:
                raise RuntimeError("EXEC predicate permits only current-task and kernel-read helpers")
            calls.add(imm)
    if calls != {113, 158}:
        raise RuntimeError("EXEC predicate requires both checked kernel helper boundaries")


def validate_exe_helpers(elf, inventory=False):
    """6.14 Option B exe-file identity: one global with two out-word
    pointer arguments and a u32 success result. It lives outside the
    no-argument p11_exec_ global namespace; the body boundary (exactly
    current-task plus checked-read helpers, no maps or relocations)
    mirrors the predicate it sits beside."""
    validate_private_helpers(elf, "p11_exe_", frozenset(), frozenset(), "EXE identity",
                             REQUIRED_GLOBAL_EXE_HELPERS, inventory=inventory,
                             global_param_kinds=(2, 2))
    selected = [symbol for symbol in elf.symbols if symbol[0] == "p11_exe_identity"]
    if not selected:
        return  # Generic fixtures have no lifecycle producer.
    helper = selected[0]
    btf = Btf(elf.sections[".BTF"][1])
    function = next(node for node in btf.types[1:] if node[:2] == (12, helper[0]))
    scalar = btf.resolve(btf.types[function[2]][2])
    if scalar[5] != (32,):
        raise RuntimeError("EXE identity helper requires an unsigned u32 return")
    body = checked_slice(elf.sections[".text"][1], helper[4], helper[5], "EXE identity body")
    calls = set()
    for pos in range(0, len(body), 8):
        op, reg, _, imm = struct.unpack_from("<BBhi", body, pos)
        if op == 0x18:
            raise RuntimeError("EXE identity helper cannot carry map/global-data relocations")
        if op == 0x85:
            if reg >> 4 or imm not in {113, 158}:
                raise RuntimeError("EXE identity helper permits only current-task and kernel-read helpers")
            calls.add(imm)
    if calls != {113, 158}:
        raise RuntimeError("EXE identity helper requires both checked kernel helper boundaries")


def validate_exec_cookie_helper(elf, inventory=False, callers=False):
    """One exact cookie-only EXEC ABI, confined to existing identity flavors.

    Generic decoder fixtures carry neither identity maps nor this helper;
    real identity objects must carry both maps and the complete boundary.
    Existing u32 private helpers retain their unchanged default ABI check.
    """
    name = "p11_link_current_cookie"
    symbols = {symbol[0] for symbol in elf.symbols}
    identity_maps = {"TASK_COOKIE", "COOKIE_CTL"}
    present = symbols & identity_maps
    btf = Btf(elf.sections[".BTF"][1]) if ".BTF" in elf.sections else None
    named = [node for node in btf.types[1:] if node[0] == 12 and node[1].startswith(name)] if btf else []
    if not present and not named and not any(symbol.startswith(name) for symbol in symbols):
        return
    if inventory and not callers:
        raise RuntimeError("InventoryGlobal cannot carry an EXEC cookie helper or identity maps")
    if present != identity_maps:
        raise RuntimeError("EXEC cookie helper requires both existing identity maps")
    validate_private_helpers(elf, name, frozenset(), frozenset(), "EXEC cookie",
                             frozenset({name}), inventory=inventory, global_result_bytes=8)
    function = next(node for node in named if node[1] == name)
    result = btf.resolve(btf.types[function[2]][2])
    if result[5] != (64,):
        raise RuntimeError("EXEC cookie helper requires an unsigned u64 result")


def validate_marker_helpers(elf, inventory=False):
    """Keep the H8-D birth marker behind its two Detailed-only globals.

    Generic fixtures carry no marker and skip this check, the same way
    owner/exec validators skip objects that lack their subsystem. A
    Detailed object that defines one global must define both, as GLOBAL
    DEFAULT FUNCs in .text whose bodies only look up maps (1), fetch
    task storage (156) and read the current task (158): the marker paths
    read no user memory, argument, path or name. Inventory objects must
    not define either global.
    """
    selected = [symbol for symbol in elf.symbols
                if symbol[0] in REQUIRED_GLOBAL_MARKER_HELPERS]
    if not selected:
        return
    if inventory:
        raise RuntimeError("Inventory contains birth marker globals")
    if {symbol[0] for symbol in selected} != REQUIRED_GLOBAL_MARKER_HELPERS:
        raise RuntimeError("birth marker requires the complete unique set of globals")
    for symbol in selected:
        check_marker_body(elf, symbol)


def check_marker_body(elf, symbol):
    """One marker body: GLOBAL DEFAULT FUNC in .text reading only maps,
    task storage and the current task, over transitive .text callees.
    Shared by the Detailed pair and the journal gap writer. A helper
    hidden in a LOCAL leaf is still a marker boundary; pure leaves add
    nothing and stay admitted."""
    name, info, other, section, value, size = symbol
    text = elf.indices.get(".text")
    if info != 0x12 or other != 0 or section != text:
        raise RuntimeError(f"birth marker {name} must be GLOBAL DEFAULT FUNC in .text")
    if not size or value % 8 or size % 8 or value + size > len(elf.sections[".text"][1]):
        raise RuntimeError(f"birth marker {name} has invalid/empty body")
    body = checked_slice(elf.sections[".text"][1], value, size, "marker body")
    helpers = set()
    for pos in range(0, len(body), 8):
        op, reg, _, imm = struct.unpack_from("<BBhi", body, pos)
        if op == 0x85 and reg >> 4 == 0:
            helpers.add(imm)
    bodies, edges, _ = bpf_call_graph(elf)
    root = (section, value)
    if root not in bodies:
        raise RuntimeError(f"birth marker {name} has no callable body")
    seen, pending = set(), [root]
    while pending:
        key = pending.pop()
        if key in seen:
            continue
        seen.add(key)
        pending.extend(edges.get(key, ()))
    sections = {elf.indices[label]: raw for label, (_, raw) in elf.sections.items()}
    for key in seen - {root}:
        callee = bodies[key]
        raw = sections.get(key[0], b"")
        code = checked_slice(raw, key[1], callee[5], "marker callee body")
        for pos in range(0, len(code), 8):
            op, reg, _, imm = struct.unpack_from("<BBhi", code, pos)
            if op == 0x85 and reg >> 4 == 0:
                helpers.add(imm)
    if helpers != {1, 156, 158}:
        raise RuntimeError(
            f"birth marker {name} permits only map lookup, task storage and "
            f"current-task helpers, saw {sorted(helpers)}"
        )


def validate_journal_marker_helpers(elf):
    """The journal object carries both marker bodies and the control
    map: the READY publish body births post-closure execs in opted-in
    sessions, and the DIRTY gap writer dirties refused calls.
    """
    for name in ("p11_instance_exec_birth", "p11_instance_scope_gap"):
        bodies = [symbol for symbol in elf.symbols if symbol[0] == name]
        if len(bodies) != 1:
            raise RuntimeError(f"journal object requires one {name} body")
        check_marker_body(elf, bodies[0])


def validate_journal_producers(elf):
    """The journal transaction boundary: all four producers present as
    GLOBAL DEFAULT FUNCs in .text with real bodies. Arity and pointer
    ABIs are pinned by the native linkage test.
    """
    selected = [symbol for symbol in elf.symbols
                if symbol[0] in JOURNAL_GLOBAL_PRODUCERS]
    if {symbol[0] for symbol in selected} != JOURNAL_GLOBAL_PRODUCERS:
        raise RuntimeError("journal object requires the complete producer set")
    text = elf.indices.get(".text")
    for name, info, other, section, value, size in selected:
        if info != 0x12 or other != 0 or section != text:
            raise RuntimeError(f"journal producer {name} must be GLOBAL DEFAULT FUNC in .text")
        if not size or value % 8 or size % 8 or value + size > len(elf.sections[".text"][1]):
            raise RuntimeError(f"journal producer {name} has invalid/empty body")


def validate_marker_call_sites(elf, *, journal=False):
    """Keep the birth marker wired: every defined Detailed root that can
    birth or gap must call its marker global.

    Objects without both globals skip this check (fixtures without a
    marker, counter and inventory objects). Core roots (p11_entry,
    p11_return, sched_process_exec, sched_process_exit) must exist;
    unsafe-only roots (p11_entry_ia32, the template entries and the
    template continuation) must call when defined. Each call must
    resolve to the GLOBAL .text definition, never a same-named local.
    The journal object wires its two journal roots to the gap writer
    and its exec root to the birth writer.
    """
    markers = {symbol[0] for symbol in elf.symbols
               if symbol[0] in REQUIRED_GLOBAL_MARKER_HELPERS}
    if markers != REQUIRED_GLOBAL_MARKER_HELPERS:
        return
    text = elf.indices.get(".text")
    relocs = {}
    for row, raw in elf.sections.values():
        if row[1] != 9:
            continue
        if row[9] != 16 or len(raw) % 16:
            raise RuntimeError("invalid marker call relocation table")
        for at in range(0, len(raw), 16):
            address, info = struct.unpack_from("<QQ", raw, at)
            if info >> 32 >= len(elf.symbols) or (row[7], address) in relocs:
                raise RuntimeError("invalid/duplicate marker call relocation")
            relocs[row[7], address] = (info & 0xffffffff, elf.symbols[info >> 32])
    sections = {elf.indices[name]: raw for name, (_, raw) in elf.sections.items()}
    bodies = [symbol for symbol in elf.symbols
              if symbol[1] & 15 == 2 and symbol[1] >> 4 == 1 and symbol[3] and symbol[5]]
    by_name = {}
    for symbol in bodies:
        by_name.setdefault(symbol[0], []).append(symbol)
    if journal:
        label = "journal"
        required = {
            "p11_entry_journal": "p11_instance_scope_gap",
            "p11_return_journal": "p11_instance_scope_gap",
            "sched_process_exec": "p11_instance_exec_birth",
        }
        optional = {}
    else:
        label = "Detailed"
        required = {
            "p11_entry": "p11_instance_scope_gap",
            "p11_return": "p11_instance_scope_gap",
            "sched_process_exec": "p11_instance_exec_birth",
            "sched_process_exit": "p11_instance_scope_gap",
        }
        optional = {
            "p11_entry_ia32": "p11_instance_scope_gap",
            "p11_entry_template": "p11_instance_scope_gap",
            "p11_entry_template_types": "p11_instance_scope_gap",
            "p11_entry_template_pair": "p11_instance_scope_gap",
            "p11_entry_template_second": "p11_instance_scope_gap",
        }
    for root in required:
        if root not in by_name:
            raise RuntimeError(f"{label} {root} program is missing")
    for root, marker in list(required.items()) + list(optional.items()):
        for _, _, _, section, start, size in by_name.get(root, []):
            body = checked_slice(sections.get(section, b""), start, size,
                                 "marker caller body")
            wired = False
            for pos in range(0, len(body), 8):
                op, reg, _, imm = struct.unpack_from("<BBhi", body, pos)
                if op != 0x85 or reg != 0x10:
                    continue
                relocation = relocs.get((section, start + pos))
                if relocation:
                    kind, target = relocation
                    if kind != 10:
                        raise RuntimeError(
                            f"invalid marker call relocation kind in {root}")
                    if (target[0] == marker and target[1] == 0x12
                            and target[3] == text):
                        wired = True
                        break
                else:
                    dest = (section, start + pos + (imm + 1) * 8)
                    if any(symbol[0] == marker and symbol[1] == 0x12
                           and (symbol[3], symbol[4]) == dest for symbol in bodies):
                        wired = True
                        break
            if not wired:
                raise RuntimeError(f"{label} {root} must call {marker}")


def validate_diagnostic_helper_linkage(elf):
    """Pin GLOBAL linkage for the diagnostic decoder/walkers.

    The oldest supported verifier explores a global subprogram once and a
    static one per caller state; the types-only walk exceeded the 5.15
    budget as a static callee. A build that emitted one of these helpers
    STATIC would reintroduce that blowup, so the inventory freeze's
    name-only presence check is not enough: require a defined GLOBAL
    DEFAULT FUNC symbol and a GLOBAL BTF FUNC record.
    """
    present = [symbol for symbol in elf.symbols
               if symbol[0] in DIAGNOSTIC_GLOBAL_HELPERS]
    if not present:
        return
    if ".BTF" not in elf.sections:
        raise RuntimeError("diagnostic helpers require a BTF section")
    text = elf.indices.get(".text")
    btf = Btf(elf.sections[".BTF"][1])
    for name, info, other, section, _, _ in present:
        if info != 0x12 or other != 0 or section != text:
            raise RuntimeError(
                f"diagnostic helper {name} is not a defined GLOBAL DEFAULT FUNC")
        funcs = [node for node in btf.types[1:]
                 if node[0] == 12 and node[1] == name]
        if len(funcs) != 1 or funcs[0][3] != 1:
            raise RuntimeError(
                f"diagnostic helper {name} lacks GLOBAL BTF FUNC linkage")


def validate_object_capture_globals(elf, inventory=False):
    """Recognize only the complete scalar Detailed boundary, never Inventory."""
    selected = [symbol for symbol in elf.symbols if symbol[0] in OBJECT_CAPTURE_GLOBAL_HELPERS]
    if inventory and selected:
        raise RuntimeError("Inventory contains object capture globals")
    if not selected:
        return
    if (len(selected) != len(OBJECT_CAPTURE_GLOBAL_HELPERS)
            or {symbol[0] for symbol in selected} != OBJECT_CAPTURE_GLOBAL_HELPERS):
        raise RuntimeError("object capture requires the complete unique set of globals")
    if ".BTF" not in elf.sections or ".BTF.ext" not in elf.sections:
        raise RuntimeError("object capture globals require BTF and BTF.ext")
    btf = Btf(elf.sections[".BTF"][1])
    ext = elf.sections[".BTF.ext"][1]
    magic, version, flags, hlen, off, length = struct.unpack(
        "<HBBIII", checked_slice(ext, 0, 16, "BTF.ext function info header"))
    if (magic, version, flags, hlen) != (0xeb9f, 1, 0, 32):
        raise RuntimeError("unsupported BTF.ext function info header")
    raw = checked_slice(ext, hlen + off, length, "BTF.ext function info")
    stride, = struct.unpack("<I", checked_slice(raw, 0, 4, "function info stride"))
    if stride != 8:
        raise RuntimeError("unsupported function info stride")
    info_relocations = {}
    for row, relocations in elf.sections.values():
        if row[1] == 9 and row[7] == elf.indices[".BTF.ext"]:
            for pos in range(0, len(relocations), 16):
                address, info = struct.unpack_from("<QQ", relocations, pos)
                if address in info_relocations or info >> 32 >= len(elf.symbols):
                    raise RuntimeError("invalid object capture function info relocation")
                info_relocations[address] = (info & 0xffffffff, elf.symbols[info >> 32])
    pos, records = 4, {}
    while pos < len(raw):
        section_name, count = struct.unpack("<II", checked_slice(raw, pos, 8, "function info section"))
        section = string_at(btf.strings, section_name)
        pos += 8
        for _ in range(count):
            address, ident = struct.unpack("<II", checked_slice(raw, pos, stride, "function info record"))
            records.setdefault(ident, []).append((section, address, info_relocations.get(hlen + off + pos)))
            pos += stride

    def unsigned_u64(ref):
        node = btf.resolve(ref)
        return node[0] == 1 and node[2] == 8 and node[5] == (64,)

    for name, info, other, section, value, size in selected:
        if info != 0x12 or other != 0 or section != elf.indices.get(".text"):
            raise RuntimeError(f"object capture {name} must be GLOBAL DEFAULT FUNC in .text")
        if not size or value % 8 or size % 8 or value + size > len(elf.sections[".text"][1]):
            raise RuntimeError(f"object capture {name} has invalid/empty body")
        functions = [(ident, node) for ident, node in enumerate(btf.types)
                     if node and node[:2] == (12, name)]
        if len(functions) != 1 or functions[0][1][3] != 1:
            raise RuntimeError(f"object capture {name} requires one GLOBAL BTF FUNC")
        ident, function = functions[0]
        proto = btf.resolve(function[2])
        if proto[0] != 13 or proto[3] != 5 or len(proto[5]) != 10:
            raise RuntimeError(f"object capture {name} requires exactly five scalar arguments")
        if not unsigned_u64(proto[2]):
            raise RuntimeError(f"object capture {name} return must be unsigned u64")
        for argument in proto[5][1::2]:
            if not unsigned_u64(argument):
                raise RuntimeError(f"object capture {name} argument must be unsigned u64")
        entries = records.get(ident, [])
        if len(entries) != 1:
            raise RuntimeError(f"object capture {name} function info missing/duplicate")
        info_section, address, relocation = entries[0]
        if (info_section != ".text" or address != value or not relocation
                or relocation[0] != 4 or relocation[1][1] != 3
                or relocation[1][3] != section or relocation[1][4] != 0):
            raise RuntimeError(f"object capture {name} function info relocation mismatch")


def bpf_call_graph(elf):
    """Resolve emitted pseudo-calls and retain exact call instruction offsets."""
    bodies = {(symbol[3], symbol[4]): symbol for symbol in elf.symbols
              if symbol[1] & 15 == 2 and symbol[5] and symbol[3]}
    sections = {elf.indices[name]: (row, raw) for name, (row, raw) in elf.sections.items()}
    relocations = {}
    for row, raw in elf.sections.values():
        if row[1] == 9 and row[7] in sections:
            for at in range(0, len(raw), 16):
                address, info = struct.unpack_from("<QQ", raw, at)
                if info >> 32 >= len(elf.symbols) or (row[7], address) in relocations:
                    raise RuntimeError("invalid BPF call relocation")
                relocations[row[7], address] = (info & 0xffffffff, elf.symbols[info >> 32])
    edges, calls = {key: set() for key in bodies}, []
    for key, symbol in bodies.items():
        row, raw = sections[key[0]]
        code = checked_slice(raw, key[1], symbol[5], "BPF call body")
        for at in range(0, len(code), 8):
            op, reg, _, immediate = struct.unpack_from("<BBhi", code, at)
            if (op, reg) != (0x85, 0x10):
                continue
            relocation = relocations.get((key[0], key[1] + at))
            if relocation and relocation[0] == 10:
                destination = (relocation[1][3], relocation[1][4] + (immediate + 1) * 8)
            elif relocation:
                raise RuntimeError("unknown BPF pseudo-call relocation")
            else:
                destination = (key[0], key[1] + at + (immediate + 1) * 8)
            if destination not in bodies:
                raise RuntimeError("unresolved BPF pseudo-call")
            edges[key].add(destination)
            calls.append((key, destination, row[4] + key[1] + at))
    return bodies, edges, calls


def validate_object_capture_reachability(elf, *, full, journal=False):
    """FULL reaches scalar readers; P0 never reaches them. Neither publishes.

    The journal ELF runs the same rule with journal roots: its entry and
    return roots reach exactly the globals the Detailed roots reach.
    """
    validate_object_capture_globals(elf)
    bodies, edges, _ = bpf_call_graph(elf)

    def reachable(root):
        seen, pending = set(), [root]
        while pending:
            key = pending.pop()
            if key not in seen:
                seen.add(key)
                pending.extend(edges[key])
        return seen

    globals_by_name = {symbol[0]: key for key, symbol in bodies.items()
                       if symbol[0] in OBJECT_CAPTURE_GLOBAL_HELPERS}
    if globals_by_name.keys() != OBJECT_CAPTURE_GLOBAL_HELPERS:
        raise RuntimeError("missing compiled object capture globals")
    if journal:
        entry_prefix, return_name = "p11_entry_journal", "p11_return_journal"
    else:
        entry_prefix, return_name = "p11_entry", "p11_return"
    roots = {symbol[0]: key for key, symbol in bodies.items()
             if symbol[0] == return_name or symbol[0].startswith(entry_prefix)}
    if journal:
        if not {"p11_entry_journal", "p11_return_journal"} <= roots.keys():
            raise RuntimeError("object capture globals require actual journal entry/return roots")
    elif not {"p11_entry", "p11_return"} <= roots.keys():
        raise RuntimeError("object capture globals require actual entry/return roots")
    for name, root in roots.items():
        symbol = bodies[root]
        section = "uretprobe" if name == return_name else "uprobe"
        if symbol[1] != 0x12 or symbol[2] != 0 or symbol[3] != elf.indices.get(section):
            raise RuntimeError(f"object capture requires {name} GLOBAL DEFAULT {section} root")
        required = ({"p11_stable_cell", "p11_alias_capacity"} if name == return_name
                    else {"p11_stable_cell", "p11_alias_scan", "p11_request_cell"})
        found = {helper for helper, key in globals_by_name.items() if key in reachable(root)}
        # This diagnostic tail continuation walks the second template in an
        # existing START. Its parent already captured the object attributes;
        # the continuation must not gain a second scalar-capture path.
        captures = full and name != "p11_entry_template_second"
        if (captures and required != found) or (not captures and found):
            raise RuntimeError(f"object capture globals not correctly reachable from {name}: {sorted(found)}")
    for name, root in globals_by_name.items():
        allowed = {112} if name != "p11_alias_capacity" else set()
        for section, start in reachable(root):
            symbol = bodies[section, start]
            raw = next(raw for label, (_, raw) in elf.sections.items() if elf.indices[label] == section)
            code = checked_slice(raw, start, symbol[5], "scalar capture body")
            for at in range(0, len(code), 8):
                op, reg, _, helper = struct.unpack_from("<BBhi", code, at)
                if op == 0x85 and reg != 0x10 and (reg != 0 or helper not in allowed):
                    raise RuntimeError(f"object capture {name} has a non-read helper")
            for row, relocations in elf.sections.values():
                if row[1] == 9 and row[7] == section:
                    for at in range(0, len(relocations), 16):
                        address, info = struct.unpack_from("<QQ", relocations, at)
                        if start <= address < start + symbol[5] and info & 0xffffffff == 1:
                            raise RuntimeError(f"object capture {name} references map/state")


def validate_ia32_span_paths(graph, entry, guard, rejected, read, updates, exits,
                           *, register_transfer=None):
    """Prove guard dominance and sentinel return on every rejected path.

    Disassembly callers supply r0 writes; an omitted update preserves r0 and
    None is unknown. Raw ELF can track all registers through register_transfer
    so an optimizer's saved sentinel remains proven across calls and copies.
    Keep path states separate: one safe predecessor cannot excuse another.
    """
    guard_values = set()

    def walk(pending, rejection):
        visited, returned = set(), False
        while pending:
            pc, result, ancestors = pending.pop()
            if pc not in graph or pc in ancestors:
                raise RuntimeError("ia32 reader span path escapes body or cycles")
            if pc == read:
                reason = "rejection reaches user read" if rejection else "read bypasses guard"
                raise RuntimeError("ia32 reader span " + reason)
            if not rejection and pc == guard:
                guard_values.add(result)
                continue
            if (pc, result) in visited:
                continue
            visited.add((pc, result))
            result = (register_transfer(pc, result) if register_transfer
                      else updates.get(pc, result))
            if pc in exits:
                returned_value = result[0] if register_transfer else result
                if rejection and returned_value != 1 << 32:
                    raise RuntimeError("ia32 reader span rejection must return failure sentinel")
                returned = True
                continue
            if not graph[pc]:
                raise RuntimeError("ia32 reader span path has no return")
            pending.extend((target, result, ancestors | {pc}) for target in graph[pc])
        return returned

    initial = (None,) * 11 if register_transfer else None
    walk([(entry, initial, frozenset())], False)
    if not guard_values:
        raise RuntimeError("ia32 reader span guard is unreachable")
    if not walk([(rejected, value, frozenset()) for value in guard_values], True):
        raise RuntimeError("ia32 reader span rejection has no sentinel return")


def validate_ia32_raw_span(insns, read):
    """Decode the reader's raw instruction edges without fixed instruction PCs."""
    guards = [pc for pc, (op, reg, _, _) in enumerate(insns[:read])
              if (op, reg) == (0x2d, 0x13)]
    if len(guards) != 1:
        raise RuntimeError("ia32 reader requires one full-width address span guard")
    graph, exits = {}, set()
    pc = 0
    while pc < len(insns):
        op, reg, offset, imm = insns[pc]
        size = 2 if op == 0x18 else 1
        if size == 2 and (pc + 1 >= len(insns) or insns[pc + 1][0] != 0):
            raise RuntimeError("ia32 reader span has malformed wide immediate")
        if op == 0x95:
            graph[pc] = []
            exits.add(pc)
        elif op == 0x05:
            graph[pc] = [pc + 1 + offset]
        elif op & 7 in (5, 6) and op != 0x85:
            graph[pc] = [pc + 1, pc + 1 + offset]
        else:
            graph[pc] = [pc + size]
        pc += size

    def transfer(pc, state):
        op, reg, offset, imm = insns[pc]
        values = list(state)
        dst, src = reg & 15, reg >> 4
        if op == 0x85:
            # The BPF call ABI preserves r6-r9, but destroys r0-r5 facts.
            values[:6] = [None] * 6
        elif op & 7 == 3 and op & 0xe0 == 0xc0:
            # Atomic fetch operations have implicit register writes. Do not
            # carry a constant through an unmodeled atomic operation.
            values = [None] * 11
        elif op & 7 in (0, 1, 4, 7):
            if dst > 10:
                raise RuntimeError("ia32 reader span has invalid destination register")
            value = None
            if op == 0x18 and src == 0:
                value = (imm & 0xffffffff) | ((insns[pc + 1][3] & 0xffffffff) << 32)
            elif op in (0xb4, 0xb7) and offset == 0:
                value = imm & ((1 << (32 if op == 0xb4 else 64)) - 1)
            elif op in (0xbc, 0xbf) and offset == 0:
                if src > 10:
                    raise RuntimeError("ia32 reader span has invalid source register")
                value = state[src]
                if value is not None and op == 0xbc:
                    value &= 0xffffffff
            # Nonzero-offset MOVSX shares MOV opcodes; do not preserve its
            # source fact. Loads and unmodeled arithmetic also invalidate it.
            values[dst] = value
        return tuple(values)

    guard = guards[0]
    validate_ia32_span_paths(graph, 0, guard, guard + 1 + insns[guard][2], read, {}, exits,
                            register_transfer=transfer)


def bpf_target_arch(elf):
    """Built-target architecture from the object's BTF pt_regs struct.

    Aya names the register-save struct `pt_regs` on x86-64 and
    `user_pt_regs` on aarch64, and BPF objects carry no other
    architecture marker (e_machine is EM_BPF for both). Exactly one
    name must be present; anything else refuses rather than guessing
    which call shape the object was compiled for.
    """
    if ".BTF" not in elf.sections:
        raise RuntimeError("object requires BTF for pt_regs arch detection")
    btf = Btf(elf.sections[".BTF"][1])
    type_names = {node[1] for node in btf.types
                  if node and len(node) > 1 and isinstance(node[1], str)}
    aarch64_built = "user_pt_regs" in type_names
    x86_built = "pt_regs" in type_names
    if aarch64_built == x86_built:
        raise RuntimeError(
            "object requires exactly one pt_regs BTF struct "
            f"(pt_regs={x86_built}, user_pt_regs={aarch64_built})"
        )
    return "aarch64" if aarch64_built else "x86_64"


def validate_ia32_reader(elf, inventory=False, *, journal=False):
    """Verify the scalar-only ia32 user-read boundary and its call shape.

    The expected call shape follows the pt_regs ABI the object was
    built against, named in its BTF: x86-64 objects (`pt_regs`) take
    the layout from the `cs` selector, so the entry root can reach
    the reader through the Ilp32 branch and must. Aarch64 objects
    (`user_pt_regs`) admit only the LP64 lane by construction (the
    declared-layout check refuses ia32 roots), so the compiler folds
    the Ilp32 branch away everywhere: the reader must stay present
    with its exact body but be unreachable from every caller.
    """
    selected = [symbol for symbol in elf.symbols if symbol[0] == "p11_read_ia32_arg"]
    production = any(symbol[0] == "p11_entry" for symbol in elf.symbols)
    if not selected and not production:
        return
    if len(selected) != 1:
        raise RuntimeError("missing/duplicate ia32 scalar reader")
    symbol = selected[0]
    if (symbol[1] != 0x12 or symbol[2] != 0
            or symbol[3] != elf.indices.get(".text")):
        raise RuntimeError("ia32 reader must be GLOBAL DEFAULT FUNC in .text")
    if (not symbol[5] or symbol[4] % 8 or symbol[5] % 8
            or symbol[4] + symbol[5] > len(elf.sections[".text"][1])):
        raise RuntimeError("ia32 reader has invalid/empty body")
    bodies, edges, _ = bpf_call_graph(elf)
    root = (symbol[3], symbol[4])
    seen, pending = set(), [root]
    while pending:
        key = pending.pop()
        if key in seen:
            continue
        seen.add(key)
        pending.extend(edges.get(key, ()))
    raw_sections = {elf.indices[label]: raw for label, (_, raw) in elf.sections.items()}
    total_reads = 0
    for key in seen:
        code = checked_slice(raw_sections.get(key[0], b""), key[1], bodies[key][5],
                             "ia32 reader call closure")
        for pos in range(0, len(code), 8):
            op, reg, _, imm = struct.unpack_from("<BBhi", code, pos)
            if (op, reg, imm) == (0x85, 0, 112):
                total_reads += 1
    if total_reads != 1:
        raise RuntimeError(
            f"ia32 reader requires exactly one user read, saw {total_reads} "
            "across its call closure"
        )
    if ".BTF" not in elf.sections or ".BTF.ext" not in elf.sections:
        raise RuntimeError("ia32 reader requires BTF and BTF.ext")
    btf = Btf(elf.sections[".BTF"][1])
    aarch64_built = bpf_target_arch(elf) == "aarch64"
    functions = [
        (ident, node) for ident, node in enumerate(btf.types)
        if node and node[:2] == (12, "p11_read_ia32_arg")
    ]
    if len(functions) != 1:
        raise RuntimeError("ia32 reader requires one BTF FUNC")
    func_id, func = functions[0]
    if func[3] != 1:
        raise RuntimeError("ia32 reader requires GLOBAL BTF linkage")
    if not func[2] or btf.types[func[2]][0] != 13:
        raise RuntimeError("ia32 reader requires FUNC_PROTO")
    proto = btf.types[func[2]]
    if proto[3] != 2 or len(proto[5]) != 4:
        raise RuntimeError("ia32 reader requires exactly two scalar arguments")

    def unsigned_int(ref, size):
        node = btf.resolve(ref)
        return (node[0] == 1 and node[2] == size
                and node[5][0] >> 24 == 0 and node[5][0] & 0xffff == size * 8)

    if not unsigned_int(proto[2], 8):
        raise RuntimeError("ia32 reader return must be scalar u64")
    if not unsigned_int(proto[5][1], 8):
        raise RuntimeError("ia32 reader stack-pointer argument must be scalar u64")
    if not unsigned_int(proto[5][3], 4):
        raise RuntimeError("ia32 reader index must be scalar u32")

    ext = elf.sections[".BTF.ext"][1]
    magic, version, flags, hlen, off, length = struct.unpack(
        "<HBBIII", checked_slice(ext, 0, 16, "BTF.ext function info header"))
    if (magic, version, flags, hlen) != (0xeb9f, 1, 0, 32):
        raise RuntimeError("unsupported BTF.ext function info header")
    raw = checked_slice(ext, hlen + off, length, "BTF.ext function info")
    stride, = struct.unpack("<I", checked_slice(raw, 0, 4, "function info stride"))
    if stride != 8:
        raise RuntimeError("unsupported function info stride")
    info_relocs = {}
    for row, relocations in elf.sections.values():
        if row[1] != 9 or row[7] != elf.indices[".BTF.ext"]:
            continue
        for pos in range(0, len(relocations), 16):
            address, info = struct.unpack_from("<QQ", relocations, pos)
            info_relocs[address] = (info & 0xffffffff, elf.symbols[info >> 32])
    pos, records = 4, []
    while pos < len(raw):
        section_name, count = struct.unpack(
            "<II", checked_slice(raw, pos, 8, "function info section"))
        section = string_at(btf.strings, section_name)
        pos += 8
        for _ in range(count):
            record = hlen + off + pos
            address, ident = struct.unpack(
                "<II", checked_slice(raw, pos, stride, "function info record"))
            pos += stride
            if ident == func_id:
                records.append((section, address, info_relocs.get(record)))
    if len(records) != 1:
        raise RuntimeError("ia32 reader BTF.ext function info missing/duplicate")
    section, address, relocation = records[0]
    if (section != ".text" or address != symbol[4] or not relocation
            or relocation[0] != 4 or relocation[1][1] != 3
            or relocation[1][3] != symbol[3] or relocation[1][4] != 0):
        raise RuntimeError("ia32 reader BTF.ext function info relocation mismatch")

    text = elf.sections[".text"][1]
    body = checked_slice(text, symbol[4], symbol[5], "ia32 reader body")
    insns = [struct.unpack_from("<BBhi", body, pos) for pos in range(0, len(body), 8)]
    reads = [i for i, (op, reg, _, imm) in enumerate(insns)
             if (op, reg, imm) == (0x85, 0, 112)]
    if len(reads) != 1:
        raise RuntimeError("ia32 reader requires exactly one user read")
    read = reads[0]
    width = next(
        (imm for op, reg, _, imm in reversed(insns[:read])
         if op in (0xb4, 0xb7) and reg & 15 == 2),
        None,
    )
    if width != 4:
        raise RuntimeError("ia32 reader requires an exact four-byte user read")
    if not any(op in (0x25, 0x26) and imm == 6 for op, _, _, imm in insns[:read]):
        raise RuntimeError("ia32 reader must reject index above six before the read")
    scale = next((index for index, (op, _, _, imm) in enumerate(insns[:read])
                  if op == 0x67 and imm == 2), None)
    return_address = next(
        (index for index, (op, _, _, imm) in enumerate(insns[:read])
         if op == 0x07 and imm == 4 and scale is not None and index > scale),
        None,
    )
    if scale is None or return_address is None:
        raise RuntimeError("ia32 reader requires exact (index + 1) * 4 slot/address semantics")
    normalized = any(op == 0xbc for op, _, _, _ in insns[:read])
    normalized |= any(
        op == 0x67 and imm == 32 and index + 1 < read
        and insns[index + 1][0] == 0x77
        and insns[index + 1][1] == reg and insns[index + 1][3] == 32
        for index, (op, reg, _, imm) in enumerate(insns[:read])
    )
    if not normalized:
        raise RuntimeError("ia32 reader must normalize the stack pointer to low 32 bits")
    span_limit = any(
        op == 0x18 and imm == -4 and index + 1 < read
        and insns[index + 1][0] == 0 and insns[index + 1][3] == 0
        for index, (op, _, _, imm) in enumerate(insns[:read])
    )
    span_check = any(op in (0x2d, 0x2e) for op, _, _, _ in insns[:read])
    if not span_limit or not span_check:
        raise RuntimeError("ia32 reader must prove the complete four-byte address span")
    validate_ia32_raw_span(insns, read)
    sentinel_words = [
        insns[index + 1][3]
        for index, (op, _, _, imm) in enumerate(insns)
        if op == 0x18 and imm == 0 and index + 1 < len(insns)
        and insns[index + 1][0] == 0 and insns[index + 1][3] != 0
    ]
    sentinel = bool(sentinel_words) and all(high == 1 for high in sentinel_words)
    sentinel |= any(
        op == 0x67 and imm == 32
        and any(previous[0] == 0xb7 and previous[3] == 1 for previous in insns[:index])
        for index, (op, _, _, imm) in enumerate(insns)
    )
    if not sentinel:
        raise RuntimeError("ia32 reader requires the exact 1<<32 failure sentinel")
    if not any(op == 0x61 for op, _, _, _ in insns[read + 1:]):
        raise RuntimeError("ia32 reader must zero-extend the four-byte result")

    bodies = {(s[3], s[4]): s for s in elf.symbols if s[1] & 15 == 2 and s[5] and s[3]}
    target = (symbol[3], symbol[4])
    call_relocations = {}
    for row, relocations in elf.sections.values():
        if row[1] != 9 or row[7] not in {key[0] for key in bodies}:
            continue
        for pos in range(0, len(relocations), 16):
            address, info = struct.unpack_from("<QQ", relocations, pos)
            call_relocations[row[7], address] = (
                info & 0xffffffff, elf.symbols[info >> 32]
            )
    edges = {key: set() for key in bodies}
    for (section_index, start), caller in bodies.items():
        section = next(raw for name, (_, raw) in elf.sections.items()
                       if elf.indices[name] == section_index)
        code = checked_slice(section, start, caller[5], "ia32 reader caller")
        for pos in range(0, len(code), 8):
            op, reg, _, imm = struct.unpack_from("<BBhi", code, pos)
            if (op, reg) == (0x85, 0x10):
                relocation = call_relocations.get((section_index, start + pos))
                if relocation and relocation[0] == 10:
                    destination = (
                        relocation[1][3],
                        relocation[1][4] + (imm + 1) * 8,
                    )
                elif relocation:
                    destination = None
                else:
                    destination = (section_index, start + pos + (imm + 1) * 8)
                if destination in bodies:
                    edges[section_index, start].add(destination)
    if journal:
        root_name = "p11_entry_journal"
    elif inventory:
        root_name = "function_list_entry"
    elif any(candidate[0] == "p11_entry_ia32" for candidate in elf.symbols):
        root_name = "p11_entry_ia32"
    else:
        root_name = "p11_entry"
    roots = [candidate for candidate in elf.symbols if candidate[0] == root_name]
    if len(roots) != 1:
        raise RuntimeError(f"ia32 reader requires exact {root_name} entry root")
    if (roots[0][1] != 0x12 or roots[0][2] != 0
            or roots[0][3] != elf.indices.get("uprobe")):
        raise RuntimeError(f"ia32 reader requires {root_name} GLOBAL DEFAULT uprobe root")
    root = (roots[0][3], roots[0][4])
    reachable, todo = set(), [root]
    while todo:
        candidate = todo.pop()
        if candidate not in reachable:
            reachable.add(candidate)
            todo.extend(edges.get(candidate, ()))
    if aarch64_built:
        # LP64 by construction: no caller may reach the reader. The
        # ia32 roots refuse by declared layout before any impl call,
        # so a wired-in reader on aarch64 is always a contract break.
        called = set()
        for destinations in edges.values():
            called.update(destinations)
        if target in reachable or target in called:
            raise RuntimeError(
                f"ia32 reader must be unreachable on aarch64 (LP64 by "
                f"construction), but {root_name} reaches it"
            )
    elif target not in reachable:
        raise RuntimeError(f"ia32 reader requires {root_name} entry-root reachable call")

def validate_root_helpers(elf):
    validate_private_helpers(elf, "p11_root_", REQUIRED_LOCAL_ROOT_HELPERS,
                             frozenset(), "root")

def validate_inventory_usage_transition(elf, root, relocations):
    """Pin the supported load/fast-path/CAS lowering, not a general interpreter."""
    body = checked_slice(elf.sections["uprobe"][1], root[4], root[5], "usage root")
    instructions = [struct.unpack_from("<BBhi", body, i) for i in range(0, len(body), 8)]
    atomic = [i for i, (op, _, _, imm) in enumerate(instructions) if op == 0xdb and imm == 0xf1]
    if len(atomic) != 1 or atomic[0] < 10:
        raise RuntimeError("usage requires one conditional atomic compare-exchange")
    at = atomic[0]
    usage = relocations.get((root[3], root[4] + (at - 10) * 8))
    if (not usage or usage[0] != 1 or usage[1][0] != "USAGE"
            or instructions[at - 10:at - 8] != [(0x18, 1, 0, 0), (0, 0, 0, 0)]
            or instructions[at - 8] != (0x85, 0, 0, 1)):
        raise RuntimeError("usage CAS requires the exact checked USAGE lookup")
    # O3 copies the lookup pointer just before CAS; opt-s hoists that same
    # copy before the null guard. Admit only these two complete placements.
    early_pointer = instructions[at - 7][0] == 0xbf
    pointer_at, null_at = ((at - 7, at - 6) if early_pointer else (at - 2, at - 7))
    load_at, positive_at, zero_at = null_at + 1, null_at + 2, null_at + 3
    replacement_at = at - 2 if early_pointer else at - 3
    pointer = instructions[pointer_at]
    pointer_register = pointer[1] & 15
    if pointer != (0xbf, pointer_register, 0, 0) or not 1 <= pointer_register <= 9:
        raise RuntimeError("usage CAS must preserve the exact lookup pointer")
    live_pointer = pointer_register if early_pointer else 0
    null = instructions[null_at]
    if (null[:2] != (0x15, live_pointer) or null[3] != 0
            or not at < null_at + 1 + null[2] < len(instructions)):
        raise RuntimeError("usage CAS requires the checked lookup null guard")
    load, positive, zero = (instructions[index] for index in (load_at, positive_at, zero_at))
    register = load[1] & 15
    # The load/guards must not overwrite whichever register owns the pointer.
    if (not 1 <= register <= 9 or register == live_pointer
            or load != (0x79, live_pointer << 4 | register, 0, 0)
            or positive[0:2] != (0x15, register)
            or positive[3] != 1 or zero[0:2] != (0x55, register) or zero[3] != 0
            or not at < zero_at + 1 + zero[2] < len(instructions)):
        raise RuntimeError("usage needs aligned u64 load and exact one/zero guards")
    replacement, expected = instructions[replacement_at], instructions[at - 1]
    replacement_register = replacement[1] & 15
    # Replacement and the preserved pointer stay distinct and neither may
    # alias R0, which is overwritten with the expected zero before the CAS.
    if (replacement != (0xb7, replacement_register, 0, 1)
            or not 1 <= replacement_register <= 9
            or replacement_register == pointer_register
            or expected != (0xb7, 0, 0, 0)
            or instructions[at] != (0xdb, replacement_register << 4 | pointer_register, 0, 0xf1)):
        raise RuntimeError("usage atomic operation must compare zero and write one to the same cell")
    # The already-positive path must reach exit without any map write, helper,
    # or CAS. Only a zero return and forward jumps may remain in this lowering.
    cursor, zeroed, visited = positive_at + 1 + positive[2], False, set()
    while 0 <= cursor < len(instructions) and cursor not in visited:
        visited.add(cursor)
        instruction = instructions[cursor]
        if instruction == (0x95, 0, 0, 0) and zeroed:
            return
        if instruction == (0xb7, 0, 0, 0):
            zeroed = True
            cursor += 1
        elif instruction[0:2] == (0x05, 0) and instruction[2] > 0 and instruction[3] == 0:
            cursor += instruction[2] + 1
        else:
            break
    raise RuntimeError("usage already-one path must return without a write or atomic operation")


TAIL_CALL_HELPER = 12
# The index no program-array slot can have (TAIL_CALLS has 2, STACK_GUARD and
# PAIR_CALLS have 1 each): a tail call with it always falls through. Mirrors
# TAIL_CALLS_NO_PRIVATE_STACK_INDEX.
NO_PRIVATE_STACK_INDEX = 0xFFFFFFFF
# The object's program arrays. TAIL_CALLS carries the interface continuation
# and the plainly loaded programs' opt-outs; STACK_GUARD is never populated
# and carries only the opt-outs of MULTI_LOADED_PROGRAMS; PAIR_CALLS
# (diagnostic object only) carries only the pair program's continuation into
# the template second. TAIL_CALLS slot 1 is retired: no program references it.
PROGRAM_ARRAYS = ("TAIL_CALLS", "STACK_GUARD", "PAIR_CALLS")
# Programs userspace may load with expected_attach_type BPF_TRACE_UPROBE_MULTI:
# `loads_with_multi_flag` in src/attach.rs (the `static_probe_side` endpoints
# plus the template-second continuation, which loads with its caller's attach
# type) and the usage entries of `inventory_program_load` in
# src/attach/inventory.rs (a Rust test pins this set against both). Since
# CVE-2025-40123 (upstream 4540aed51b12, in the stable series) a program array
# accepts only programs with its owner's expected attach type, so these
# programs and the plainly loaded ones must never reference the same array.
# Keymeta Task 7 spec 17.4: the info entries and the info return load
# multi beside the usage entries under the same STACK_GUARD rule.
MULTI_LOADED_PROGRAMS = frozenset({
    "p11_entry", "p11_entry_ia32", "p11_entry_template", "p11_entry_template_types",
    "p11_entry_template_pair", "p11_entry_template_second", "p11_return",
    "p11_usage_entry_lp64", "p11_usage_entry_ia32",
    "p11_info_entry_lp64", "p11_info_entry_ia32", "p11_info_return",
})
# The journal twins load with the multi flag exactly like the ordinary
# static endpoint twins they replace (pinned by
# journal_pair_takes_the_multi_load_flag in src/attach.rs), so they
# reference STACK_GUARD, never TAIL_CALLS. Kept beside the ordinary set
# above, which the object-checker cross-pin derives from the
# ordinary/inventory loaders alone. Keymeta Task 2 spec 8.6: the length
# twins load multi beside the base pair under the same STACK_GUARD rule
# (static_probe_side resolves both roots, so loads_with_multi_flag holds;
# P0 compiles the twins out, so the rule is vacuous there).
JOURNAL_MULTI_LOADED_PROGRAMS = frozenset({
    "p11_entry_journal", "p11_return_journal",
    "p11_entry_journal_length", "p11_return_journal_length",
})


def kernel_stack_opt_out_at(instructions, at, relocation_of, arrays=PROGRAM_ARRAYS):
    """True for exactly `r2 = <array> ll; r3 = 0xffffffff ll; call 12` at
    `at` (5 instruction slots): the kernel-stack opt-out, which never jumps."""
    if at + 5 > len(instructions):
        return False
    relocation = relocation_of(at)
    return (instructions[at][:2] == (0x18, 0x02) and instructions[at + 1] == (0, 0, 0, 0)
            and relocation is not None and relocation[0] == 1
            and relocation[1][0] in arrays
            and instructions[at + 2] == (0x18, 0x03, 0, -1)
            and instructions[at + 3] == (0, 0, 0, 0)
            and instructions[at + 4] == (0x85, 0, 0, TAIL_CALL_HELPER))


def tail_calls_are_opt_outs(body, key, relocations):
    """Every tail call in this body is the exact kernel-stack opt-out."""
    instructions = [struct.unpack_from("<BBhi", body, i) for i in range(0, len(body), 8)]
    calls = [at for at, (op, registers, _, immediate) in enumerate(instructions)
             if op == 0x85 and registers == 0 and immediate == TAIL_CALL_HELPER]
    return all(at >= 4 and kernel_stack_opt_out_at(
        instructions, at - 4, lambda i: relocations.get((key[0], key[1] + i * 8)))
        for at in calls)


def validate_inventory_scope_prefix(elf, root, relocations):
    """Prove caller refusal for the supported emitted Option<ScopeAuth> ABI.

    This is a fail-closed lowering contract, not a general BPF interpreter or
    a proof of scope_auth's PID/cgroup/config semantics. The first six
    instructions must call the actual local scope_auth with a stack result,
    then test that result's discriminator. Refusal may only return zero.
    """
    body = checked_slice(elf.sections["uprobe"][1], root[4], root[5], "usage root")
    if len(body) % 8 or len(body) < 6 * 8:
        raise RuntimeError("inventory authorization requires an aligned entry prefix")
    instructions = [struct.unpack_from("<BBhi", body, i) for i in range(0, len(body), 8)]
    # The only instructions allowed between saving the context and the
    # authorization call are the exact kernel-stack opt-out (a tail call that
    # never jumps). Removing the block from the proof keeps every index below.
    if kernel_stack_opt_out_at(instructions, 1, lambda i: relocations.get((root[3], root[4] + i * 8))):
        instructions = instructions[:1] + instructions[6:]
        skipped = 5
    else:
        skipped = 0
    # No branch, payload access or map operation can precede authorization.
    # R6 preserves the original probe context; R1 is the 32-byte sret
    # frame for the Option<ScopeAuth> result (both architectures in
    # the inventory flavor this validator runs on).
    frame = -32
    if instructions[:3] != [(0xbf, 0x16, 0, 0), (0xbf, 0xa1, 0, 0), (0x07, 1, 0, frame)]:
        raise RuntimeError("inventory authorization requires the checked stack-result prefix")
    call = instructions[3]
    relocation = relocations.get((root[3], root[4] + (3 + skipped) * 8))
    auth = [s for s in elf.symbols if s[0].endswith("10scope_auth")]
    if (len(auth) != 1 or auth[0][1:3] != (2, 0)
            or auth[0][3] != elf.indices.get(".text") or not auth[0][5]
            or call[:3] != (0x85, 0x10, 0)
            or not relocation or relocation[0] != 10
            or (relocation[1][3], relocation[1][4] + (call[3] + 1) * 8) != auth[0][3:5]):
        raise RuntimeError("inventory authorization must call the actual local scope_auth")
    guard = instructions[5]
    if (instructions[4] != (0x79, 0xa1, frame, 0)
            or guard[:2] != (0x15, 1) or guard[3] != 0 or guard[2] <= 0):
        raise RuntimeError("inventory authorization must reject the returned zero discriminator")
    # The complete false path has no helper, map access, write, or alternative
    # successor. Do not accept a branch merely because it targets some exit.
    cursor, zeroed, visited = 6 + guard[2], False, set()
    while 0 <= cursor < len(instructions) and cursor not in visited:
        visited.add(cursor)
        instruction = instructions[cursor]
        if instruction == (0x95, 0, 0, 0) and zeroed:
            return
        if instruction == (0xb7, 0, 0, 0):
            zeroed = True
            cursor += 1
        elif instruction[:2] == (0x05, 0) and instruction[2] > 0 and instruction[3] == 0:
            cursor += 1 + instruction[2]
        else:
            break
    raise RuntimeError("inventory authorization refusal must return without collection")


def validate_inventory_entry_reachability(elf):
    """Bounded call graph plus entry authorization/usage lowering contracts.

    Ordinary usage roots may only look up scope/config/use maps and call the
    four scalar/scope helpers below. Discovery's legitimate user reads are
    checked separately and are not reachable from these roots. The caller
    authorization proof is limited to validate_inventory_scope_prefix's ABI.
    """
    bodies = {(s[3], s[4]): s for s in elf.symbols if s[1] & 15 == 2 and s[5] and s[3]}
    sections = {elf.indices[name]: raw for name, (_, raw) in elf.sections.items()}
    relocations = {}
    for row, raw in elf.sections.values():
        if row[1] == 9 and row[7] in {key[0] for key in bodies}:
            for offset in range(0, len(raw), 16):
                address, info = struct.unpack_from("<QQ", raw, offset)
                relocations[row[7], address] = (info & 0xffffffff, elf.symbols[info >> 32])
    allowed_maps = {"CONFIG", "PID_FILTER", "CGROUP_FILTER", "OWNER_CTL", "EVIDENCE",
                    "USAGE", "USAGE_CONFIG", "USAGE_EVIDENCE"}
    arch = bpf_target_arch(elf)
    auth_sym = [s for s in elf.symbols if s[0].endswith("10scope_auth")]
    reports = {}
    for name in ("p11_usage_entry_lp64", "p11_usage_entry_ia32"):
        roots = [s for s in elf.symbols if s[0] == name]
        if len(roots) != 1 or roots[0][1:3] != (0x12, 0) or roots[0][3] != elf.indices.get("uprobe"):
            raise RuntimeError(f"inventory requires exact GLOBAL DEFAULT uprobe {name}")
        # On aarch64 the ia32 root refuses by declared layout and
        # never reaches an impl or a usage transition, so the x86
        # auth-prefix/CAS proofs do not apply to it; the walk below
        # instead pins its exact refusal footprint ({root, scope_auth},
        # scope maps/helpers only, no atomics).
        aarch64_ia32 = arch == "aarch64" and name == "p11_usage_entry_ia32"
        if not aarch64_ia32:
            validate_inventory_scope_prefix(elf, roots[0], relocations)
            validate_inventory_usage_transition(elf, roots[0], relocations)
        todo, seen = [(roots[0][3], roots[0][4])], set()
        helpers, maps, compare_exchanges = set(), set(), 0
        while todo:
            key = todo.pop()
            if key in seen:
                continue
            if key not in bodies:
                raise RuntimeError("inventory entry has unresolved function call")
            seen.add(key)
            symbol = bodies[key]
            body = checked_slice(sections[key[0]], key[1], symbol[5], "inventory entry function")
            for offset in range(0, len(body), 8):
                op, registers, _, immediate = struct.unpack_from("<BBhi", body, offset)
                relocation = relocations.get((key[0], key[1] + offset))
                if op == 0x18 and relocation:
                    target = relocation[1]
                    map_name = target[0]
                    if target[1] & 15 == 3:  # Native LOCAL map: section plus LDDW addend.
                        high = struct.unpack_from("<I", body, offset + 12)[0]
                        address = target[4] + (immediate & 0xffffffff) + (high << 32)
                        matches = [candidate[0] for candidate in elf.symbols
                                   if candidate[1] & 15 == 1 and candidate[3] == target[3]
                                   and candidate[4] == address]
                        map_name = matches[0] if len(matches) == 1 else ""
                    if map_name in PROGRAM_ARRAYS and relocation[0] == 1 and tail_calls_are_opt_outs(
                            body, key, relocations):
                        continue  # the kernel-stack opt-out: no slot, no jump
                    if relocation[0] != 1 or map_name not in allowed_maps:
                        raise RuntimeError(f"inventory entry reaches forbidden map/global {map_name!r}")
                    # Authorization executes before its result can be checked.
                    # It and its callees may not collect Inventory state. The
                    # supported lowering keeps usage work in the entry root.
                    if key != (roots[0][3], roots[0][4]) and map_name.startswith("USAGE"):
                        raise RuntimeError("inventory authorization callee reaches usage state")
                    maps.add(map_name)
                if op == 0x85:
                    if registers == 0:
                        if immediate == TAIL_CALL_HELPER and tail_calls_are_opt_outs(body, key, relocations):
                            continue
                        if immediate not in {1, 14, 37, 174}:
                            raise RuntimeError(f"inventory entry reaches forbidden helper {immediate}")
                        helpers.add(immediate)
                    elif registers == 0x10:
                        if relocation and relocation[0] == 10:
                            todo.append((relocation[1][3], relocation[1][4] + (immediate + 1) * 8))
                        elif relocation:
                            raise RuntimeError("inventory entry has unknown call relocation")
                        else:
                            todo.append((key[0], key[1] + offset + (immediate + 1) * 8))
                    else:
                        raise RuntimeError("inventory entry has unsupported call kind")
                if op == 0xdb and immediate == 0xf1:
                    compare_exchanges += 1
        if aarch64_ia32:
            if (len(auth_sym) != 1 or seen != {roots[0][3:5], auth_sym[0][3:5]}
                    or not maps <= {"CONFIG", "PID_FILTER", "CGROUP_FILTER",
                                    "OWNER_CTL", "EVIDENCE"}
                    or not helpers <= {1, 14, 37} or compare_exchanges):
                raise RuntimeError(
                    "inventory aarch64 ia32 root must refuse before any "
                    f"impl dependency: {name}"
                )
            reports[name] = {"functions": len(seen), "maps": sorted(maps),
                             "helpers": sorted(helpers),
                             "compare_exchanges": compare_exchanges}
            continue
        required_maps = {"CONFIG", "OWNER_CTL", "USAGE", "USAGE_CONFIG", "USAGE_EVIDENCE"}
        if not required_maps <= maps or not {1, 14, 174} <= helpers:
            raise RuntimeError(f"inventory entry missing scope/config/use dependencies: {name}")
        if not compare_exchanges:
            raise RuntimeError(f"inventory entry missing atomic compare-exchange: {name}")
        reports[name] = {"functions": len(seen), "maps": sorted(maps),
                         "helpers": sorted(helpers), "compare_exchanges": compare_exchanges}
    return reports


def program_array_relocations(elf):
    """Every ld_imm64 of a program array as (section index, offset, map name).

    Only relocations applied to executable sections are instructions; debug
    and BTF sections may name map symbols for other reasons.
    """
    rows = {index: elf.sections[name][0] for name, index in elf.indices.items()}
    found = []
    for row, raw in elf.sections.values():
        if row[1] != 9 or row[7] not in rows or not rows[row[7]][2] & 4:  # SHF_EXECINSTR
            continue
        for offset in range(0, len(raw), 16):
            address, info = struct.unpack_from("<QQ", raw, offset)
            symbol = elf.symbols[info >> 32]
            if symbol[0] in PROGRAM_ARRAYS:
                if info & 0xffffffff != 1:
                    raise RuntimeError(f"{symbol[0]} referenced by a non-map relocation")
                found.append((row[7], address, symbol[0]))
    return found


def validate_classic_uprobe_kernel_stack(elf, *, journal=False):
    """Every uprobe/uretprobe program keeps the task's kernel stack.

    From Linux 6.13 the x86 JIT gives a KPROBE-type program with a >= 64-byte
    frame a per-CPU private stack, but uprobe programs run preemptible
    (migrate-disabled only) with no recursion guard: a second task running the
    same program on that CPU overwrites a preempted invocation's frame (live:
    a return probe read another thread's START key). The verifier keeps the
    kernel stack for any program containing a tail call, so each program must
    contain one; every tail call is either a real continuation into a known
    slot (TAIL_CALLS slot 0, PAIR_CALLS slot 0) or the
    always-falling-through out-of-range opt-out, whose index is a
    straight-line constant. TAIL_CALLS slot 1 is retired.

    Each program array must also keep one expected attach type (CVE-2025-40123):
    MULTI_LOADED_PROGRAMS reference only STACK_GUARD, except the pair program,
    which references only PAIR_CALLS; every other program references only
    TAIL_CALLS; and no subprogram or non-uprobe program references any of
    them, so this per-program attribution is complete.
    """
    uprobe_sections = {elf.indices.get("uprobe"), elf.indices.get("uretprobe")} - {None}
    programs = [(name, section, value, size) for name, info, _, section, value, size in elf.symbols
                if info & 15 == 2 and size and section in uprobe_sections]
    references = {}
    for section, address, array in program_array_relocations(elf):
        owner = [name for name, program_section, value, size in programs
                 if program_section == section and value <= address < value + size]
        if len(owner) != 1:
            raise RuntimeError(f"{array} referenced outside a uprobe program body")
        references.setdefault(owner[0], set()).add((address, array))
    reports = {}
    for name, section, value, size in programs:
        body = checked_slice(elf.sections[next(n for n, i in elf.indices.items() if i == section)][1],
                             value, size, "classic uprobe program")
        instructions = [struct.unpack_from("<BBhi", body, offset) for offset in range(0, len(body), 8)]
        arrays_at = {(address - value) // 8: array for address, array in references.get(name, ())}
        opt_outs = slots = 0
        for position, (op, registers, _, immediate) in enumerate(instructions):
            if op != 0x85 or registers != 0 or immediate != TAIL_CALL_HELPER:
                continue
            index = array = None
            for previous in range(position - 1, max(-1, position - 16), -1):
                p_op, p_registers, _, p_immediate = instructions[previous]
                if previous and instructions[previous - 1][0] == 0x18:
                    continue  # second slot of a wide load, not an instruction
                if p_registers & 15 != 3:
                    continue
                if p_op in (0xB7, 0xB4):  # mov64/mov32 r3, imm
                    index = p_immediate & 0xFFFFFFFF
                elif p_op == 0x18 and not p_registers >> 4:  # ld_imm64 r3, constant
                    index = (p_immediate & 0xFFFFFFFF) | (
                        (instructions[previous + 1][3] & 0xFFFFFFFF) << 32)
                break
            for previous in range(position - 1, max(-1, position - 16), -1):
                if instructions[previous][:2] == (0x18, 0x02):  # ld_imm64 r2
                    array = arrays_at.get(previous)
                    break
            if array is None:
                raise RuntimeError(f"{name}: tail call through an unidentified program array")
            if index == NO_PRIVATE_STACK_INDEX:
                opt_outs += 1
            elif index == 0 and array in ("TAIL_CALLS", "PAIR_CALLS"):
                slots += 1
            else:
                raise RuntimeError(f"{name}: tail call index is not a known slot or the opt-out")
        used = {array for _, array in references.get(name, ())}
        if name == "p11_entry_template_pair":
            allowed = {"PAIR_CALLS"}
        elif name in MULTI_LOADED_PROGRAMS or (journal and name in JOURNAL_MULTI_LOADED_PROGRAMS):
            allowed = {"STACK_GUARD"}
        else:
            allowed = {"TAIL_CALLS"}
        if used - allowed:
            raise RuntimeError(
                f"{name}: references {sorted(used - allowed)}, whose owner has another "
                "expected attach type (one program array per load class)")
        # The kernel gives no private stack to a frame under 64 bytes. Only a
        # program that never addresses its frame (r10) and calls no BPF
        # subprogram is provably exempt; anything else must opt out.
        stackless = not any(
            ((registers & 15) == 10 or (registers >> 4) == 10) and op != 0x95
            or (op == 0x85 and registers == 0x10)
            for op, registers, _, _ in instructions)
        if not opt_outs + slots and not stackless:
            raise RuntimeError(f"{name}: classic uprobe program may run on a shared per-CPU private stack")
        reports[name] = {"opt_out": opt_outs, "continuation": slots, "arrays": sorted(used)}
    return reports


def validate_inventory_caller_entry_reachability(elf):
    """Separate caller-flavor graph; never broaden the global-only allowlist.

    This checks exact native linkage and reachable map/helper boundaries. The
    caller object integration test additionally executes bounded ordinary-entry
    bytecode cases with explicit scope and native-identity boundary results; it
    does not treat graph reachability alone as an authorization proof.
    """
    bodies = {(s[3], s[4]): s for s in elf.symbols if s[1] & 15 == 2 and s[5] and s[3]}
    sections = {elf.indices[name]: raw for name, (_, raw) in elf.sections.items()}
    relocations = {}
    for row, raw in elf.sections.values():
        if row[1] == 9 and row[7] in {key[0] for key in bodies}:
            for offset in range(0, len(raw), 16):
                address, info = struct.unpack_from("<QQ", raw, offset)
                relocations[row[7], address] = (info & 0xffffffff, elf.symbols[info >> 32])
    identity = [s for s in elf.symbols if s[0] == "p11_link_current_identity"]
    auth = [s for s in elf.symbols if s[0].endswith("10scope_auth")]
    if (len(identity) != 1 or identity[0][1:3] != (0x12, 0)
            or identity[0][3] != elf.indices.get(".text") or not identity[0][5]
            or len(auth) != 1 or auth[0][1:3] != (2, 0)
            or auth[0][3] != elf.indices.get(".text") or not auth[0][5]):
        raise RuntimeError("caller inventory requires exact native identity and local scope boundaries")
    btf = Btf(elf.sections[".BTF"][1])
    functions = [node for node in btf.types[1:]
                 if node[0] == 12 and node[1] == "p11_link_current_identity"]
    if len(functions) != 1 or functions[0][3] != 1:
        raise RuntimeError("caller identity requires one GLOBAL BTF function")
    proto = btf.types[functions[0][2]]
    if proto[0] != 13 or proto[3] != 1 or len(proto[5]) != 2:
        raise RuntimeError("caller identity requires one exact output pointer")
    result, pointer = btf.resolve(proto[2]), btf.resolve(proto[5][1])
    if (result[0] != 1 or result[2] != 4 or pointer[0] != 2
            or btf.resolve(pointer[2])[0:3] != (4, "image_identity", 16)):
        raise RuntimeError("caller identity native ABI differs")
    scope_maps = {"CONFIG", "PID_FILTER", "CGROUP_FILTER", "OWNER_CTL", "EVIDENCE"}
    caller_maps = {"USAGE", "USAGE_CONFIG", "USAGE_EVIDENCE", "ENDPOINT_OBJECT",
                   "CALLER_USE", "CALLER_EVIDENCE", "TASK_COOKIE", "COOKIE_CTL"}

    def walk(start, allowed_maps, allowed_helpers):
        todo, seen, maps, helpers, atomic = [start], set(), set(), set(), 0
        while todo:
            key = todo.pop()
            if key in seen:
                continue
            if key not in bodies:
                raise RuntimeError("caller inventory has an unresolved call")
            seen.add(key)
            symbol = bodies[key]
            body = checked_slice(sections[key[0]], key[1], symbol[5], "caller entry function")
            for offset in range(0, len(body), 8):
                op, registers, _, immediate = struct.unpack_from("<BBhi", body, offset)
                relocation = relocations.get((key[0], key[1] + offset))
                if op == 0x18 and relocation:
                    target = relocation[1]
                    map_name = target[0]
                    if target[1] & 15 == 3:
                        high = struct.unpack_from("<I", body, offset + 12)[0]
                        address = target[4] + (immediate & 0xffffffff) + (high << 32)
                        matches = [candidate[0] for candidate in elf.symbols
                                   if candidate[1] & 15 == 1 and candidate[3] == target[3]
                                   and candidate[4] == address]
                        map_name = matches[0] if len(matches) == 1 else ""
                    if map_name in PROGRAM_ARRAYS and relocation[0] == 1 and tail_calls_are_opt_outs(
                            body, key, relocations):
                        continue  # the kernel-stack opt-out: no slot, no jump
                    if relocation[0] != 1 or map_name not in allowed_maps:
                        raise RuntimeError(f"caller inventory reaches forbidden map/global {map_name!r}")
                    maps.add(map_name)
                if op == 0x85:
                    if registers == 0:
                        if immediate == TAIL_CALL_HELPER and tail_calls_are_opt_outs(body, key, relocations):
                            continue
                        if immediate not in allowed_helpers:
                            raise RuntimeError(f"caller inventory reaches forbidden helper {immediate}")
                        helpers.add(immediate)
                    elif registers == 0x10:
                        if relocation and relocation[0] == 10:
                            todo.append((relocation[1][3], relocation[1][4] + (immediate + 1) * 8))
                        elif relocation:
                            raise RuntimeError("caller inventory has unknown call relocation")
                        else:
                            todo.append((key[0], key[1] + offset + (immediate + 1) * 8))
                    else:
                        raise RuntimeError("caller inventory has unsupported call kind")
                if op == 0xdb and immediate == 0xf1:
                    atomic += 1
        return seen, maps, helpers, atomic

    # Scope must not allocate an identity or inspect/mutate inventory evidence.
    walk(auth[0][3:5], scope_maps, {1, 14, 37})
    identity_seen, identity_maps, identity_helpers, _ = walk(
        identity[0][3:5], {"TASK_COOKIE", "COOKIE_CTL"}, {1, 156, 158})
    if (identity_maps != {"TASK_COOKIE", "COOKIE_CTL"}
            or identity_helpers != {1, 156, 158} or len(identity_seen) != 1):
        raise RuntimeError("caller native identity requires the single exact core domain")
    reports = {}
    for name in ("p11_usage_entry_lp64", "p11_usage_entry_ia32"):
        roots = [s for s in elf.symbols if s[0] == name]
        if len(roots) != 1 or roots[0][1:3] != (0x12, 0) or roots[0][3] != elf.indices.get("uprobe"):
            raise RuntimeError(f"caller inventory requires exact GLOBAL DEFAULT uprobe {name}")
        seen, maps, helpers, atomic = walk(
            roots[0][3:5], scope_maps | caller_maps, {1, 2, 5, 14, 37, 156, 158, 174})
        if (bpf_target_arch(elf) == "aarch64"
                and name == "p11_usage_entry_ia32"):
            # LP64 by construction: the ia32 root refuses by declared
            # layout before any impl call. It may still run
            # scope_auth (its refusal footprint), but identity, the
            # caller maps and atomics must not appear in it.
            if (seen != {roots[0][3:5], auth[0][3:5]}
                    or not maps <= scope_maps
                    or not helpers <= {1, 14, 37} or atomic):
                raise RuntimeError(
                    "caller aarch64 ia32 root must refuse before any "
                    f"impl dependency: {name}"
                )
        elif (not {identity[0][3:5], auth[0][3:5]} <= seen or not caller_maps <= maps
                or not {1, 2, 5, 14, 156, 158, 174} <= helpers or not atomic):
            raise RuntimeError(f"caller inventory missing real scope/use/identity/pair dependencies: {name}")
        reports[name] = {"functions": len(seen), "maps": sorted(maps),
                         "helpers": sorted(helpers), "compare_exchanges": atomic}
    roots = [s for s in elf.symbols if s[0] == "p11_inventory_image_baseline"]
    if (len(roots) != 1 or roots[0][1:3] != (0x12, 0)
            or roots[0][3] != elf.indices.get("iter/task")):
        raise RuntimeError("caller inventory requires exact GLOBAL DEFAULT baseline iterator")
    seen, maps, helpers, _ = walk(roots[0][3:5],
        {"INV_BASELINE_RQ", "INV_BASELINE_CT", "TASK_COOKIE", "COOKIE_CTL"},
        {1, 5, 127, 156})
    if (maps != {"INV_BASELINE_RQ", "INV_BASELINE_CT", "TASK_COOKIE", "COOKIE_CTL"}
            or helpers != {1, 5, 127, 156}):
        raise RuntimeError("caller baseline iterator requires exact identity-only dependency footprint")
    reports["p11_inventory_image_baseline"] = {
        "functions": len(seen), "maps": sorted(maps), "helpers": sorted(helpers)}
    return reports


def validate_selected_leaf(elf):
    """Check the actual hot native gate's bounded, lookup-only call boundary.

    This is own-frame/footprint evidence, not a kernel verifier or proof that
    every parent-scope branch calls it. Root reachability is checked separately.
    Objects without any selected symbol predate the gate and skip it.
    """
    if not has_selected(symbol[0] for symbol in elf.symbols):
        return None
    names = [symbol for symbol in elf.symbols if symbol[0] == "p11_selected_current_allowed"]
    if len(names) != 1:
        raise RuntimeError("selected gate requires one actual native helper")
    symbol = names[0]
    if symbol[1:3] != (0x12, 0) or symbol[3] != elf.indices.get(".text") or not symbol[5] or symbol[5] % 8:
        raise RuntimeError("selected gate must be GLOBAL DEFAULT bounded .text function")
    section = elf.sections[".text"][1]
    body = checked_slice(section, symbol[4], symbol[5], "selected native gate")
    relocations = {}
    for row, raw in elf.sections.values():
        if row[1] == 9 and row[7] == symbol[3]:
            for at in range(0, len(raw), 16):
                address, info = struct.unpack_from("<QQ", raw, at)
                relocations[address] = (info & 0xffffffff, elf.symbols[info >> 32])
    maps, helpers, frame = set(), set(), 0
    allowed_maps = {"SELECTED_DETAIL", "SELECTED_DSTATE", "INSTANCE_GEN", "TASK_COOKIE"}
    for at in range(0, len(body), 8):
        op, registers, offset, immediate = struct.unpack_from("<BBhi", body, at)
        if op & 7 in (1, 2, 3) and offset < 0:
            stack_register = registers >> 4 if op & 7 == 1 else registers & 15
            if stack_register == 10:
                frame = max(frame, -offset)
        if op == 0x85:
            if registers != 0:
                raise RuntimeError("selected hot gate cannot nest BPF calls")
            if immediate not in {1, 156, 158}:
                raise RuntimeError(f"selected hot gate reaches forbidden helper {immediate}")
            helpers.add(immediate)
        relocation = relocations.get(symbol[4] + at)
        if op == 0x18 and relocation:
            kind, target = relocation
            map_name = target[0]
            if target[1] & 15 == 3:
                high = struct.unpack_from("<I", body, at + 12)[0]
                address = target[4] + (immediate & 0xffffffff) + (high << 32)
                matches = [candidate[0] for candidate in elf.symbols
                           if candidate[1] & 15 == 1 and candidate[3] == target[3] and candidate[4] == address]
                map_name = matches[0] if len(matches) == 1 else ""
            if kind != 1 or map_name not in allowed_maps:
                raise RuntimeError(f"selected hot gate reaches forbidden map/global {map_name!r}")
            maps.add(map_name)
    if not frame or frame > 32 or maps != allowed_maps or helpers != {1, 156, 158}:
        raise RuntimeError(f"selected gate frame/actual dependency footprint differs: frame={frame} maps={sorted(maps)} helpers={sorted(helpers)}")
    return {"frame": frame, "rounded_frame": (frame + 31) // 32 * 32, "maps": sorted(maps), "helpers": sorted(helpers)}


def inspect(path, allowed_text_globals=frozenset(), *, variant="default"):
    if variant not in FROZEN_INVENTORY:
        raise RuntimeError(f"unknown object variant {variant!r}")
    inventory = variant.startswith("inventory")
    callers = variant.startswith("inventory-callers")
    journal = variant in ("journal", "journal-wide", "journal-wide-p0")
    elf = Elf(Path(path).read_bytes())
    records, sections = elf_records(path)
    if records != elf.records or {name: index for name, index in sections.items() if index} != elf.indices:
        raise RuntimeError("LLVM/raw ELF metadata mismatch")
    if "maps" not in sections and ".maps" not in sections:
        raise RuntimeError(f"{path} has no maps section")
    maps = {}
    if "maps" in sections:
        if elf.sections["maps"][0][1] != 1:
            raise RuntimeError("unsupported legacy maps section type")
        with tempfile.TemporaryDirectory() as directory:
            raw = Path(directory) / "maps.bin"
            subprocess.run(["llvm-objcopy", "--dump-section", f"maps={raw}", path], check=True)
            data = raw.read_bytes()
        if data != elf.sections["maps"][1]:
            raise RuntimeError("LLVM/raw legacy section mismatch")
        maps = decode_map_definitions(records, sections["maps"], data)
    if ".maps" in sections:
        if journal:
            native = decode_journal_native_maps(elf)
        else:
            native = decode_btf_maps(elf)
        if maps.keys() & native.keys():
            raise RuntimeError("cross-section duplicate map names")
        maps.update(native)
    elif ".BTF" in sections:
        btf = Btf(elf.sections[".BTF"][1])
        if any(node[0] == 15 and node[1] == ".maps" for node in btf.types[1:]):
            raise RuntimeError("native BTF DATASEC missing ELF .maps section")
    validate_ia32_reader(elf, inventory, journal=journal)
    validate_object_capture_globals(elf, inventory)
    validate_owner_helpers(elf, inventory, journal=journal)
    validate_exec_helpers(elf, inventory)
    validate_exe_helpers(elf, inventory)
    validate_exec_cookie_helper(elf, inventory, callers)
    if journal:
        validate_journal_marker_helpers(elf)
        validate_marker_call_sites(elf, journal=True)
        validate_journal_producers(elf)
    else:
        validate_marker_helpers(elf, inventory)
        validate_marker_call_sites(elf)
    if not inventory:
        validate_selected_leaf(elf)
        validate_root_helpers(elf)
        validate_diagnostic_helper_linkage(elf)
    elif callers:
        validate_inventory_caller_entry_reachability(elf)
    else:
        validate_inventory_entry_reachability(elf)
    validate_classic_uprobe_kernel_stack(elf, journal=journal)
    # A literal pool or static (.rodata*/.data*/.bss*) becomes one more loaded
    # map: it breaks the exact owned-map inventory and the live map counts.
    global_data = sorted(name for name in elf.sections
                         if name.startswith((".rodata", ".data", ".bss")))
    if global_data:
        raise RuntimeError(f"object carries global-data sections {global_data}")
    image_helpers = (frozenset({"p11_link_current_identity", "p11_link_current_cookie"}) if callers else
                     frozenset() if inventory else REQUIRED_GLOBAL_HELPERS | REQUIRED_GLOBAL_EXEC_COOKIE_HELPERS | SELECTED_GLOBAL_HELPERS
                     | REQUIRED_GLOBAL_MARKER_HELPERS)
    # The aarch64 fixed-offset readers exist only in aarch64 objects;
    # admit their symbols only there, so an x86 object carrying one is
    # refused as wrong-architecture content instead of passing as a
    # benign .text helper.
    try:
        arch_helpers = (AARCH64_ARG_REGISTER_HELPERS
                        if bpf_target_arch(elf) == "aarch64" else frozenset())
    except RuntimeError:
        # Generic fixtures carry no pt_regs BTF struct: no allowance.
        arch_helpers = frozenset()
    return maps, classify(records, sections, allowed_text_globals | image_helpers
                           | REQUIRED_GLOBAL_OWNER_HELPERS | REQUIRED_GLOBAL_SCALAR_HELPERS
                           | arch_helpers
                           | REQUIRED_GLOBAL_EXEC_HELPERS | REQUIRED_GLOBAL_EXE_HELPERS
                          | (frozenset() if inventory else OBJECT_CAPTURE_GLOBAL_HELPERS)
                          | (JOURNAL_GLOBAL_OWNER_HELPERS | JOURNAL_GLOBAL_PRODUCERS
                             if journal else frozenset()),
                          inventory=inventory), {
        record[-1] for record in records
    }


def classify(records, sections, allowed_text_globals=frozenset(), *, inventory=False):
    """Return the object's BPF program names, refusing what cannot be classified.

    A program emitted under an attach type the whitelist does not name (`raw_tp/`,
    `kprobe/`, `fentry/`, `lsm/`, `uprobe.s`, ...) lands in an unlisted section.
    Silently skipping it would leave the frozen program count intact while the
    object gained a program, so an unclassified *defined* global function is an
    error. Symbols with a non-numeric section index (`UND`, `ABS` — a kfunc extern
    appears this way) are neither counted nor refused, as they were before.

    Compiler mem* helpers are admitted only as unique GLOBAL HIDDEN functions
    in .text; they cannot carry an unclassified program through another section.
    """
    by_index = {index: name for name, index in sections.items()}
    programs, helpers, seen = set(), set(), set()
    for _, _, kind, bind, visibility, section, name in records:
        if kind != "FUNC" or not section.isdigit():
            continue
        location = by_index.get(int(section), section)
        if bind == "LOCAL":
            if location != ".text":
                raise RuntimeError(f"unclassified local function {name} in {location}")
            continue
        if name in seen:
            raise RuntimeError(f"duplicate global function {name}")
        seen.add(name)
        if (visibility == "HIDDEN" and bind == "GLOBAL" and location == ".text"
                and name in {"memcpy", "memset", "memmove", "memcmp", "bcmp"}):
            continue
        exact = EXACT_PROGRAM_SECTIONS.get(name)
        if inventory:
            exact = CALLER_PROGRAM_SECTIONS.get(name, exact)
        if bind != "GLOBAL" or visibility != "DEFAULT":
            raise RuntimeError(f"unclassified global function {name} in {location}")
        if name in (REQUIRED_GLOBAL_HELPERS | REQUIRED_GLOBAL_OWNER_HELPERS
                    | REQUIRED_GLOBAL_SCALAR_HELPERS | AARCH64_ARG_REGISTER_HELPERS | REQUIRED_GLOBAL_EXEC_HELPERS
                    | REQUIRED_GLOBAL_EXE_HELPERS | REQUIRED_GLOBAL_EXEC_COOKIE_HELPERS
                    | DIAGNOSTIC_GLOBAL_HELPERS | SELECTED_GLOBAL_HELPERS
                    | REQUIRED_GLOBAL_MARKER_HELPERS
                    | JOURNAL_GLOBAL_OWNER_HELPERS
                    | JOURNAL_GLOBAL_PRODUCERS
                    | OBJECT_CAPTURE_GLOBAL_HELPERS):
            if name in allowed_text_globals and location == ".text":
                helpers.add(name)
                continue
        elif exact:
            if location == exact:
                programs.add(name)
                continue
        elif location in {"uprobe", "uretprobe"} or location.startswith("tracepoint/"):
            programs.add(name)
            continue
        raise RuntimeError(f"global functions in unclassified sections: {name} in {location}")
    # Generic fixtures need no production helpers. A production hook or helper
    # selects the complete exact export contract, independent of program counts.
    if not inventory and (programs & EXACT_PROGRAM_SECTIONS.keys() or helpers & REQUIRED_GLOBAL_HELPERS):
        required = set(REQUIRED_GLOBAL_HELPERS)
        if programs & SELECTED_PROGRAMS:
            required |= SELECTED_GLOBAL_HELPERS
        missing = required - helpers
        if missing:
            raise RuntimeError(f"missing required .text helpers: {sorted(missing)}")
    return programs


def definitions(path):
    return inspect(path)[0]


def map_def(map_type, key, value, maximum, flags=0):
    return dict(zip(MAP_FIELDS, (map_type, key, value, maximum, flags, 0, 0)))


_DETAILED_BASE_MAPS = {
    name: map_def(*values)
    for name, values in {
        "ASYNC_FUNCTIONS": (1, 32, 4, 128, 128),
        "CGROUP_FILTER": (8, 4, 4, 1),
        "CONFIG": (2, 4, 8, 2, 128),
        "COUNTERS": (6, 4, 8, 5),
        # 2 MiB since v0.7.0 (64 KiB before): pid scope joins the shared
        # scopes' RB-2 size. Tracks ebpf-common DISCOVERY_BYTES; change both
        # together.
        "DISCOVERY": (27, 0, 0, 2 * 1024 * 1024),
        "DISCOVERY_STATE": (1, 24, 24, 64),
        # 32 MiB since v0.7.0 (4 MiB since the F1 repair, 262144 before):
        # the default ring must absorb drain gaps at fast-runner burst
        # rates. Tracks ebpf-common RING_BYTES; change both together.
        "EVENTS": (27, 0, 0, 33_554_432),
        "EVIDENCE": (6, 4, 8, 11),
        # Per-ring submitted records (ebpf-common PRODUCED_CELLS): the
        # kernel half of the ring cross-check, beside the failure
        # counters. Tracks the constant; change both together.
        # Keymeta Task 7: the INFO ring joins as cell 2 (2 -> 3).
        "PRODUCED": (6, 4, 8, 3),
        "MECH_SHAPE": (1, 8, 4, 1_024, 128),
        "PAUSE_PIDS": (1, 16, 8, 1),
        "PID_FILTER": (1, 4, 8, 1_024, 128),
        "RV_COUNTS": (5, 16, 8, 4_096),
        "DESCRIPTORS": (2, 4, 18, 105, 128),
        "START": (1, 16, 288, 16_384),
        # H7 slice B subordinate custody: one side row per START entry, the
        # frozen descriptor table, and the verified zero template.
        "OBJECT_START": (1, 16, 432, 16_384),
        "OBJECT_DESCRIPTORS": (2, 4, 16, 105, 128),
        "OBJECT_ZERO": (2, 4, 432, 1, 128),
        "TASK_COOKIE": (29, 4, 8, 0, 1),
        "COOKIE_CTL": (2, 4, 40, 1),
        # H8 slice A: Detailed rows carry two trailing lifetime words
        # (560 B); Inventory-only objects stay 544 B (overridden below).
        "THREAD_OWNER": (29, 4, 560, 0, 1),
        "OWNER_CTL": (2, 4, 56, 1),
        "ROOT_AFFILIATION": (29, 4, 8, 0, 1),
        "ROOT_CTL": (2, 4, 64, 1),
        "STATS": (6, 4, 296, 512),
        "STOP_GATE": (2, 4, 8, 1, 1024),
        "TAIL_CALLS": (3, 4, 4, 2),
        "STACK_GUARD": (3, 4, 4, 1),
        # Task 3 Stage A continuity witness (native instance_epoch.c).
        "WATCHED_FILES": (1, 16, 4, 1_024, 128),
        # In-place count-only downgrade (A′): one narrowing-only switch
        # cell per slot, flags 0, never frozen; resized with STATS.
        "SLOT_COUNT_ONLY": (2, 4, 4, 512),
        "SLOT_FILE": (2, 4, 4, 512, 128),
        "PROC_EPOCH": (29, 4, 152, 0, 1),
        "G_EPOCH": (2, 4, 8, 1_024),
        "INSTANCE_GEN": (2, 4, 8, 4, 1024),
        "IMAGE_CONTINUITY": (1, 8, 24, 262_144, 17),
        "IMAGE_TGID_INDEX": (1, 8, 8, 262_144, 17),
        "IMAGE_QUERY_REQUESTS": (1, 8, 24, 1_024, 129),
        "IMAGE_QUERY_CTL": (2, 4, 56, 1),
        "SELECTED_DETAIL": (2, 4, 32, 1, 128),
        "SELECTED_DSTATE": (2, 4, 8, 1, 1024),
        "SELECTED_BCTL": (2, 4, 48, 1),
        "INSTANCE_CALIB": (2, 4, 40, 1),
        "INSTANCE_COUNT": (2, 4, 80, 1),
        "INSTANCE_START": (9, 16, 24, 16_384),
    }.items()
}
# The birth-marker control row and the PID-scope birth witness ship in
# default FULL/P0 objects and in wide release objects. Builds that
# cannot carry the journal (unsafe) omit them, so only the default and
# wide variants require them.
SAFE_MAPS = _DETAILED_BASE_MAPS | {
    "JOURNAL_MARKER_CTL": map_def(2, 4, 16, 1, 0),
    "PID_START_TICK": map_def(1, 4, 8, 1_024, 128),
}
UNSAFE_MAPS = _DETAILED_BASE_MAPS | {
    "ATTR_BOOL_BITS": map_def(1, 4, 4, 16, 128),
    "PAIR_CALLS": map_def(3, 4, 4, 1),
}
# The loader-gate Detailed object: the default maps plus the bank-B
# identity maps, the bank-select word and the gate rows/control. Gate
# builds add no programs and no global helpers, so the program and
# symbol contracts stay the default ones.
GATE_MAPS = SAFE_MAPS | {
    "TASK_COOKIE_B": map_def(29, 4, 8, 0, 1),
    "COOKIE_CTL_B": map_def(2, 4, 40, 1),
    "IMAGE_BANK_SELECT": map_def(2, 4, 96, 1),
    "LOADER_GATE": map_def(2, 4, 32, 256),
    "LOADER_GATE_CTL": map_def(2, 4, 72, 1),
}
WIDE_MAPS = _DETAILED_BASE_MAPS | {
    "STATS": map_def(6, 4, 296, 2_112),
    "RV_COUNTS": map_def(5, 16, 8, 8_192),
    "SLOT_COUNT_ONLY": map_def(2, 4, 4, 2_112),
    "SLOT_FILE": map_def(2, 4, 4, 2_112, 128),
}
# The wide release object: wide slot capacities plus the birth-marker
# control row and the PID-scope birth witness. Marker-off wide builds
# (P11SCOPE_JOURNAL=0, P11SCOPE_BIRTH_MARKER=0) keep WIDE_MAPS.
WIDE_MARKER_MAPS = WIDE_MAPS | {
    "JOURNAL_MARKER_CTL": map_def(2, 4, 16, 1, 0),
    "PID_START_TICK": map_def(1, 4, 8, 1_024, 128),
}
WIDE_UNSAFE_MAPS = WIDE_MAPS | {
    "ATTR_BOOL_BITS": map_def(1, 4, 4, 16, 128),
    "PAIR_CALLS": map_def(3, 4, 4, 1),
}
SAFE_PROGRAMS = {
    "p11_entry",
    "p11_return",
    "task_newtask",
    "dl_debug_state",
    "function_list_entry",
    "function_list_return",
    "interface_list_entry",
    "interface_list_return",
    "interface_list_worker",
    "interface_entry",
    "interface_return",
    "sched_process_exec",
    "sched_process_exit",
    "p11_inst_vma_map",
    "p11_inst_vma_unmap",
    "p11_inst_vma_copy",
    "p11_inst_vma_retcopy",
    "p11_image_exec_release",
    "p11_image_mmap_release",
    "p11_image_query",
    "p11_selected_bootstrap",
    "p11_selected_cgroup_migrate",
}
INSTANCE_PROGRAMS = {"p11_inst_vma_map", "p11_inst_vma_unmap", "p11_inst_vma_copy",
                     "p11_inst_vma_retcopy",
                     "p11_image_exec_release", "p11_image_mmap_release", "p11_image_query"}
UNSAFE_PROGRAMS = SAFE_PROGRAMS | {
    "p11_entry_ia32",
    "p11_entry_template", "p11_entry_template_pair",
    "p11_entry_template_second", "p11_entry_template_types",
}
# The production journal object: Detailed maps plus the four journal maps
# (its own marker control row included) and the PID-scope birth witness,
# with the entry/return pair replaced by the journal roots. Built only at
# FULL capacities, with the build's own attribute-capture selection (P0
# stubs it, like Detailed).
JOURNAL_MAPS = _DETAILED_BASE_MAPS | {
    "JOURNAL_START": map_def(1, 16, 24, 16_384, 0),
    "JOURNAL_CTL": map_def(2, 4, 24, 1, 0),
    "JOURNAL_MARKER_CTL": map_def(2, 4, 16, 1, 0),
    "JOURNAL_CLASSES": map_def(2, 4, 4, 105, 128),
    "PID_START_TICK": map_def(1, 4, 8, 1_024, 128),
    # Keymeta Task 2 spec 8.2: the length-evidence stash (one 32-byte row
    # per in-flight call at a length endpoint). Journal builds only; both
    # release flavors compile it (only the length programs are stub-gated,
    # so P0 keeps the map while compiling the programs out).
    "EVIDENCE_START": map_def(1, 16, 32, 16_384, 0),
}
# The wide production journal object: the journal build takes the build's
# own Detailed geometry, so the wide release journal carries wide slot
# capacities under the same journal roots. The release p0 build (no
# default features) keeps JOURNAL_MAPS.
JOURNAL_WIDE_MAPS = WIDE_MAPS | {
    "JOURNAL_START": map_def(1, 16, 24, 16_384, 0),
    "JOURNAL_CTL": map_def(2, 4, 24, 1, 0),
    "JOURNAL_MARKER_CTL": map_def(2, 4, 16, 1, 0),
    "JOURNAL_CLASSES": map_def(2, 4, 4, 105, 128),
    "PID_START_TICK": map_def(1, 4, 8, 1_024, 128),
    # Keymeta Task 2 spec 8.2: the length-evidence stash (see JOURNAL_MAPS).
    "EVIDENCE_START": map_def(1, 16, 32, 16_384, 0),
}
JOURNAL_PROGRAMS = (SAFE_PROGRAMS - {"p11_entry", "p11_return"}) | {
    "p11_entry_journal", "p11_return_journal",
}
# Keymeta Task 2 spec 8.6: the wide (FULL) journal object also carries
# the length pair. The P0 journal flavor compiles it out (the journal
# object rides the Detailed BPF flavor, which takes stub-object-attributes
# under P0), while both flavors keep the EVIDENCE_START map above.
JOURNAL_WIDE_PROGRAMS = JOURNAL_PROGRAMS | {
    "p11_entry_journal_length", "p11_return_journal_length",
}


INVENTORY_MAPS = {name: SAFE_MAPS[name] for name in (
    "CONFIG", "PID_FILTER", "CGROUP_FILTER", "TAIL_CALLS", "STACK_GUARD", "EVIDENCE",
    "COUNTERS", "PRODUCED", "DISCOVERY_STATE", "THREAD_OWNER", "OWNER_CTL",
)} | {
    # Inventory-only objects carry no journal words: 544 B, not 560 B.
    "THREAD_OWNER": map_def(29, 4, 544, 0, 1),
    # The Inventory lifecycle ring is 8 MiB (Detailed keeps 2 MiB in
    # SAFE_MAPS); tracks ebpf-common INVENTORY_DISCOVERY_BYTES.
    "DISCOVERY": map_def(27, 0, 0, 8 * 1024 * 1024),
    "USAGE": map_def(2, 4, 8, 1),
    "USAGE_CONFIG": map_def(2, 4, 8, 1, 128),
    "USAGE_EVIDENCE": map_def(6, 4, 8, 3),
    # Keymeta Task 7 (spec 17.4): the info stash, ring, kind
    # publication and evidence cells. INFO_KIND rides the loader's
    # capacity patch beside USAGE (placeholder 1 here).
    "INFO_START": map_def(1, 16, 32, 1024),
    "INFO": map_def(27, 0, 0, 64 * 1024),
    "INFO_KIND": map_def(2, 4, 8, 1, 128),
    "INFO_EVIDENCE": map_def(6, 4, 8, 5),
}
INVENTORY_PROGRAMS = (SAFE_PROGRAMS - {"p11_entry", "p11_return", "task_newtask"}
                      - INSTANCE_PROGRAMS - SELECTED_PROGRAMS) | {
    "p11_usage_entry_lp64", "p11_usage_entry_ia32",
    "p11_info_entry_lp64", "p11_info_entry_ia32", "p11_info_return",
}
INVENTORY_FORBIDDEN_MAPS = {
    "STATS", "START", "RV_COUNTS", "EVENTS", "DESCRIPTORS", "MECH_SHAPE",
    "ASYNC_FUNCTIONS", "ATTR_BOOL_BITS", "PAUSE_PIDS", "TASK_COOKIE", "COOKIE_CTL",
    "ROOT_AFFILIATION", "ROOT_CTL", "WATCHED_FILES", "SLOT_FILE", "PROC_EPOCH", "G_EPOCH",
    "INSTANCE_GEN", "INSTANCE_CALIB", "INSTANCE_COUNT", "INSTANCE_START",
    "JOURNAL_MARKER_CTL", "PID_START_TICK",
    "IMAGE_CONTINUITY", "IMAGE_TGID_INDEX", "IMAGE_QUERY_REQUESTS", "IMAGE_QUERY_CTL",
    "OBJECT_START", "OBJECT_DESCRIPTORS", "OBJECT_ZERO",
    "SELECTED_DETAIL", "SELECTED_DSTATE", "SELECTED_BCTL",
    "INV_BASELINE_RQ", "INV_BASELINE_CT",
    "SLOT_COUNT_ONLY",
}
INVENTORY_CALLER_MAPS = INVENTORY_MAPS | {
    "ENDPOINT_OBJECT": map_def(2, 4, 8, 1, 128),
    "CALLER_USE": map_def(1, 24, 40, 1),
    "CALLER_EVIDENCE": map_def(6, 4, 8, 4),
    "TASK_COOKIE": SAFE_MAPS["TASK_COOKIE"],
    "COOKIE_CTL": SAFE_MAPS["COOKIE_CTL"],
    "INV_BASELINE_RQ": map_def(1, 4, 16, 1024, 129),
    "INV_BASELINE_CT": map_def(2, 4, 56, 1),
}
INVENTORY_CALLER_PROGRAMS = INVENTORY_PROGRAMS | {"p11_inventory_image_baseline"}

FROZEN_INVENTORY = {
    "inventory": (INVENTORY_MAPS, INVENTORY_PROGRAMS),
    "inventory-small-discovery": (INVENTORY_MAPS | {"DISCOVERY": map_def(27, 0, 0, 4096)}, INVENTORY_PROGRAMS),
    "inventory-callers": (INVENTORY_CALLER_MAPS, INVENTORY_CALLER_PROGRAMS),
    "inventory-callers-small-discovery": (INVENTORY_CALLER_MAPS | {"DISCOVERY": map_def(27, 0, 0, 4096)}, INVENTORY_CALLER_PROGRAMS),
    "default": (SAFE_MAPS, SAFE_PROGRAMS),
    "default-gate": (GATE_MAPS, SAFE_PROGRAMS),
    "default-no-marker": (_DETAILED_BASE_MAPS, SAFE_PROGRAMS),
    "diagnostic": (UNSAFE_MAPS, UNSAFE_PROGRAMS),
    "wide-default": (WIDE_MAPS, SAFE_PROGRAMS),
    "wide-diagnostic": (WIDE_UNSAFE_MAPS, UNSAFE_PROGRAMS),
    "wide": (WIDE_MARKER_MAPS, SAFE_PROGRAMS),
    "journal": (JOURNAL_MAPS, JOURNAL_PROGRAMS),
    "journal-wide": (JOURNAL_WIDE_MAPS, JOURNAL_WIDE_PROGRAMS),
    # The canary P0 flavor keeps default features (wide maps, EVIDENCE_START
    # included) while stub-object-attributes compiles the length twins out,
    # so its journal object carries the base program pair. The official P0
    # narrow journal instead validates as "journal".
    "journal-wide-p0": (JOURNAL_WIDE_MAPS, JOURNAL_PROGRAMS),
}


# Per-variant private decoder freeze:
# (global params?, global full-template?, local params count, local full walker
# count, local types-only walker count).
# The diagnostic object carries two ABI-specialized local implementations under
# each global boundary, plus two ABI-specialized local types-only walkers.
FROZEN_SYMBOLS = {
    "inventory": (False, False, False, 0, 0, 0),
    "inventory-small-discovery": (False, False, False, 0, 0, 0),
    "inventory-callers": (False, False, False, 0, 0, 0),
    "inventory-callers-small-discovery": (False, False, False, 0, 0, 0),
    "default": (False, False, False, 0, 0, 0),
    "default-gate": (False, False, False, 0, 0, 0),
    "default-no-marker": (False, False, False, 0, 0, 0),
    "diagnostic": (True, True, True, 2, 2, 2),
    "wide-default": (False, False, False, 0, 0, 0),
    "wide-diagnostic": (True, True, True, 2, 2, 2),
    "wide": (False, False, False, 0, 0, 0),
    "journal": (False, False, False, 0, 0, 0),
    "journal-wide": (False, False, False, 0, 0, 0),
    "journal-wide-p0": (False, False, False, 0, 0, 0),
}


def validate_inventory(variant, maps, programs, symbols):
    """Compare ONE object's maps and programs against the frozen `variant` inventory.

    A mismatch prints every differing map name and field to stderr first, so a
    stale freeze is diagnosable from the failing lane's log alone.
    """
    frozen_maps, frozen_programs = FROZEN_INVENTORY[variant]
    if maps != frozen_maps:
        for name in sorted(maps.keys() - frozen_maps.keys()):
            print(f"map added: {name}", file=sys.stderr)
        for name in sorted(frozen_maps.keys() - maps.keys()):
            print(f"map removed: {name}", file=sys.stderr)
        for name in sorted(maps.keys() & frozen_maps.keys()):
            for field in MAP_FIELDS:
                got, want = maps[name][field], frozen_maps[name][field]
                if got != want:
                    print(f"{name}.{field}: object={got} frozen={want}", file=sys.stderr)
        raise RuntimeError(f"{variant} map inventory differs")
    if programs != frozen_programs:
        for name in sorted(programs - frozen_programs):
            print(f"program added: {name}", file=sys.stderr)
        for name in sorted(frozen_programs - programs):
            print(f"program removed: {name}", file=sys.stderr)
        raise RuntimeError(f"{variant} program inventory differs")
    inventory = variant.startswith("inventory")
    callers = variant.startswith("inventory-callers")
    journal = variant in ("journal", "journal-wide", "journal-wide-p0")
    if journal:
        # The exact map comparison above already excludes every map the
        # journal must not carry, including inventory-only maps; here
        # the marker wiring needs its own rule: the control map plus
        # both marker bodies, birth and gap.
        missing = (REQUIRED_GLOBAL_MARKER_HELPERS | {"JOURNAL_MARKER_CTL"}) - symbols
        if missing:
            raise RuntimeError(f"journal object lacks required marker symbols: {sorted(missing)}")
    elif not inventory:
        markers = symbols & (REQUIRED_GLOBAL_MARKER_HELPERS | {"JOURNAL_MARKER_CTL"})
        if variant in ("default", "default-gate", "wide"):
            missing = (REQUIRED_GLOBAL_MARKER_HELPERS | {"JOURNAL_MARKER_CTL"}) - symbols
            if missing:
                raise RuntimeError(f"{variant} object lacks required birth marker symbols: {sorted(missing)}")
        elif markers:
            raise RuntimeError(f"release object contains forbidden birth marker symbols: {sorted(markers)}")
    if inventory:
        allowed = {"TASK_COOKIE", "COOKIE_CTL", "p11_link_current_identity", "p11_link_current_cookie",
                   "INV_BASELINE_RQ", "INV_BASELINE_CT",
                   "p11_inventory_image_baseline"} if callers else set()
        forbidden = {name for name in symbols if name not in allowed and
                     (name in INVENTORY_FORBIDDEN_MAPS or name in OBJECT_CAPTURE_GLOBAL_HELPERS
                      or name.startswith(("p11_owner_start_", "p11_link_", "p11_root_",
                                          "p11_inst", "p11_image_", "p11_object", "p11_selected_")))}
        if forbidden:
            raise RuntimeError(f"inventory contains forbidden detailed symbols: {sorted(forbidden)}")
    required_helpers = (REQUIRED_GLOBAL_OWNER_HELPERS | REQUIRED_GLOBAL_SCALAR_HELPERS
                        if inventory else REQUIRED_GLOBAL_HELPERS | REQUIRED_GLOBAL_EXEC_COOKIE_HELPERS | SELECTED_GLOBAL_HELPERS)
    required_helpers |= REQUIRED_GLOBAL_EXEC_HELPERS
    required_helpers |= REQUIRED_GLOBAL_EXE_HELPERS
    if callers:
        required_helpers |= {"p11_link_current_identity", "p11_link_current_cookie"}
    missing_helpers = required_helpers - symbols
    if missing_helpers:
        raise RuntimeError(f"missing required .text helpers: {sorted(missing_helpers)}")
    found = (
        "p11_decode_params" in symbols,
        "p11_walk_template" in symbols,
        "p11_walk_template_types" in symbols,
        sum("decode_params" in name for name in symbols if name != "p11_decode_params"),
        sum("walk_template_impl" in name for name in symbols),
        sum(
            "walk_template_types" in name
            for name in symbols
            if name != "p11_walk_template_types"
        ),
    )
    if found != FROZEN_SYMBOLS[variant]:
        print(
            f"global_params={found[0]} global_template={found[1]} global_types={found[2]} "
            f"local_params={found[3]} local_full={found[4]} local_types={found[5]} "
            f"frozen={FROZEN_SYMBOLS[variant]}",
            file=sys.stderr,
        )
        raise RuntimeError(f"{variant} decoder symbol inventory differs")


# The policy check compares the official safe object and the diagnostic
# object against the frozen inventory for the width each build selected.
# The release p0 mix pairs a 512 safe object with a wide diagnostic
# object, so each side selects its own width.
POLICY_SAFE_VARIANTS = ("default", "wide")
POLICY_UNSAFE_VARIANTS = ("diagnostic", "wide-diagnostic")


def validate_policy_inventory(safe, unsafe, safe_variant="default", unsafe_variant="diagnostic"):
    if safe_variant not in POLICY_SAFE_VARIANTS:
        raise RuntimeError(f"unknown policy safe variant {safe_variant!r}")
    if unsafe_variant not in POLICY_UNSAFE_VARIANTS:
        raise RuntimeError(f"unknown policy unsafe variant {unsafe_variant!r}")
    validate_inventory(safe_variant, *safe)
    validate_inventory(unsafe_variant, *unsafe)


def self_test():
    assert SAFE_MAPS["DISCOVERY"] == map_def(27, 0, 0, 2 * 1024 * 1024)
    assert SAFE_MAPS["DISCOVERY_STATE"] == map_def(1, 24, 24, 64)
    assert SAFE_MAPS["COUNTERS"] == map_def(6, 4, 8, 5)
    assert SAFE_MAPS["PAUSE_PIDS"] == map_def(1, 16, 8, 1)
    assert SAFE_MAPS["PID_FILTER"] == map_def(1, 4, 8, 1_024, 128)
    assert SAFE_MAPS["EVIDENCE"] == map_def(6, 4, 8, 11)
    assert SAFE_MAPS["PRODUCED"] == map_def(6, 4, 8, 3)
    assert INVENTORY_MAPS["PRODUCED"] == SAFE_MAPS["PRODUCED"]
    assert INVENTORY_MAPS["INFO_START"] == map_def(1, 16, 32, 1024)
    assert INVENTORY_MAPS["INFO"] == map_def(27, 0, 0, 64 * 1024)
    assert INVENTORY_MAPS["INFO_KIND"] == map_def(2, 4, 8, 1, 128)
    assert INVENTORY_MAPS["INFO_EVIDENCE"] == map_def(6, 4, 8, 5)
    assert "p11_info_entry_lp64" in INVENTORY_PROGRAMS
    assert "p11_info_entry_ia32" in INVENTORY_PROGRAMS
    assert "p11_info_return" in INVENTORY_PROGRAMS
    assert SAFE_MAPS["STACK_GUARD"] == map_def(3, 4, 4, 1)
    assert SAFE_MAPS["OBJECT_START"] == map_def(1, 16, 432, 16_384)
    assert SAFE_MAPS["JOURNAL_MARKER_CTL"] == map_def(2, 4, 16, 1, 0)
    assert "JOURNAL_MARKER_CTL" not in _DETAILED_BASE_MAPS
    assert "JOURNAL_MARKER_CTL" not in UNSAFE_MAPS
    assert "JOURNAL_MARKER_CTL" not in WIDE_MAPS
    assert "JOURNAL_MARKER_CTL" in INVENTORY_FORBIDDEN_MAPS
    for variant_maps in (SAFE_MAPS, JOURNAL_MAPS, WIDE_MARKER_MAPS):
        assert variant_maps["PID_START_TICK"] == SAFE_MAPS["PID_FILTER"]
    for variant_maps in (_DETAILED_BASE_MAPS, UNSAFE_MAPS, WIDE_MAPS):
        assert "PID_START_TICK" not in variant_maps
    assert "PID_START_TICK" in INVENTORY_FORBIDDEN_MAPS
    assert SAFE_MAPS["OBJECT_DESCRIPTORS"] == map_def(2, 4, 16, 105, 128)
    assert SAFE_MAPS["OBJECT_ZERO"] == map_def(2, 4, 432, 1, 128)
    assert SAFE_MAPS["SLOT_COUNT_ONLY"] == map_def(2, 4, 4, 512)
    assert WIDE_MAPS["SLOT_COUNT_ONLY"] == map_def(2, 4, 4, 2_112)
    assert JOURNAL_WIDE_MAPS["SLOT_COUNT_ONLY"] == map_def(2, 4, 4, 2_112)
    assert "SLOT_COUNT_ONLY" in INVENTORY_FORBIDDEN_MAPS
    assert INVENTORY_MAPS["STACK_GUARD"] == SAFE_MAPS["STACK_GUARD"]
    assert UNSAFE_MAPS["PAIR_CALLS"] == map_def(3, 4, 4, 1)
    assert WIDE_UNSAFE_MAPS["PAIR_CALLS"] == UNSAFE_MAPS["PAIR_CALLS"]
    assert "PAIR_CALLS" not in SAFE_MAPS
    assert "PAIR_CALLS" not in INVENTORY_MAPS
    assert JOURNAL_MAPS["JOURNAL_START"] == map_def(1, 16, 24, 16_384, 0)
    assert JOURNAL_MAPS["JOURNAL_CTL"] == map_def(2, 4, 24, 1, 0)
    assert JOURNAL_MAPS["JOURNAL_MARKER_CTL"] == map_def(2, 4, 16, 1, 0)
    assert JOURNAL_MAPS["JOURNAL_CLASSES"] == map_def(2, 4, 4, 105, 128)
    assert len(SAFE_MAPS) == 46
    assert len(UNSAFE_MAPS) == 46
    assert len(WIDE_MAPS) == 44
    assert len(WIDE_MARKER_MAPS) == 46
    assert WIDE_MARKER_MAPS["JOURNAL_MARKER_CTL"] == SAFE_MAPS["JOURNAL_MARKER_CTL"]
    assert len(WIDE_UNSAFE_MAPS) == 46
    assert len(JOURNAL_MAPS) == 50
    assert JOURNAL_MAPS["EVIDENCE_START"] == map_def(1, 16, 32, 16_384, 0)
    assert JOURNAL_WIDE_MAPS["STATS"] == map_def(6, 4, 296, 2_112)
    assert JOURNAL_WIDE_MAPS["RV_COUNTS"] == map_def(5, 16, 8, 8_192)
    assert JOURNAL_WIDE_MAPS["SLOT_FILE"] == map_def(2, 4, 4, 2_112, 128)
    assert JOURNAL_WIDE_MAPS["JOURNAL_MARKER_CTL"] == JOURNAL_MAPS["JOURNAL_MARKER_CTL"]
    assert JOURNAL_WIDE_MAPS["EVIDENCE_START"] == JOURNAL_MAPS["EVIDENCE_START"]
    assert JOURNAL_WIDE_MAPS["PID_START_TICK"] == SAFE_MAPS["PID_FILTER"]
    assert len(JOURNAL_WIDE_MAPS) == 50
    assert len(SAFE_PROGRAMS) == 22
    assert len(UNSAFE_PROGRAMS) == 27
    assert len(JOURNAL_PROGRAMS) == 22
    assert JOURNAL_PROGRAMS == (SAFE_PROGRAMS - {"p11_entry", "p11_return"}) | {"p11_entry_journal", "p11_return_journal"}
    assert len(JOURNAL_WIDE_PROGRAMS) == 24
    assert JOURNAL_WIDE_PROGRAMS == JOURNAL_PROGRAMS | {"p11_entry_journal_length", "p11_return_journal_length"}
    assert not INSTANCE_PROGRAMS & INVENTORY_PROGRAMS
    base_helpers = (REQUIRED_GLOBAL_HELPERS | REQUIRED_GLOBAL_EXEC_COOKIE_HELPERS
                    | REQUIRED_GLOBAL_EXEC_HELPERS | REQUIRED_GLOBAL_EXE_HELPERS | SELECTED_GLOBAL_HELPERS)
    marked_helpers = base_helpers | REQUIRED_GLOBAL_MARKER_HELPERS | {"JOURNAL_MARKER_CTL"}
    good = (SAFE_MAPS, SAFE_PROGRAMS, {"p11_entry"} | marked_helpers)
    diagnostic = (
        UNSAFE_MAPS,
        UNSAFE_PROGRAMS,
        {
            "p11_decode_params",
            "p11_walk_template",
            "p11_walk_template_types",
            "decode_params-0",
            "decode_params-1",
            "walk_template_impl-0",
            "walk_template_impl-1",
            "walk_template_types-0",
            "walk_template_types-1",
        } | REQUIRED_GLOBAL_HELPERS | REQUIRED_GLOBAL_EXEC_COOKIE_HELPERS | REQUIRED_GLOBAL_EXEC_HELPERS | REQUIRED_GLOBAL_EXE_HELPERS | SELECTED_GLOBAL_HELPERS,
    )
    validate_policy_inventory(good, diagnostic)
    validate_inventory("wide-default", WIDE_MAPS, SAFE_PROGRAMS, {"p11_entry"} | base_helpers)
    validate_inventory("wide", WIDE_MARKER_MAPS, SAFE_PROGRAMS, {"p11_entry"} | marked_helpers)
    validate_inventory("wide-diagnostic", WIDE_UNSAFE_MAPS, UNSAFE_PROGRAMS, diagnostic[2])
    validate_inventory("default-no-marker", _DETAILED_BASE_MAPS, SAFE_PROGRAMS, {"p11_entry"} | base_helpers)
    validate_inventory("journal", JOURNAL_MAPS, JOURNAL_PROGRAMS,
                       {"p11_entry_journal"} | base_helpers | {"JOURNAL_MARKER_CTL",
                                                               "p11_instance_exec_birth",
                                                               "p11_instance_scope_gap"})
    # The wide release legs check the wide safe object against "wide" and the
    # wide diagnostic object against "wide-diagnostic"; the release p0 mix
    # keeps a 512 safe object next to a wide diagnostic object.
    wide = (WIDE_MARKER_MAPS, SAFE_PROGRAMS, {"p11_entry"} | marked_helpers)
    wide_diagnostic = (WIDE_UNSAFE_MAPS, UNSAFE_PROGRAMS, diagnostic[2])
    validate_policy_inventory(wide, wide_diagnostic, "wide", "wide-diagnostic")
    validate_policy_inventory(good, wide_diagnostic, "default", "wide-diagnostic")
    validate_inventory("journal-wide", JOURNAL_WIDE_MAPS, JOURNAL_WIDE_PROGRAMS,
                       {"p11_entry_journal"} | base_helpers | {"JOURNAL_MARKER_CTL",
                                                               "p11_instance_exec_birth",
                                                               "p11_instance_scope_gap"})
    validate_inventory("journal-wide-p0", JOURNAL_WIDE_MAPS, JOURNAL_PROGRAMS,
                       {"p11_entry_journal"} | base_helpers | {"JOURNAL_MARKER_CTL",
                                                               "p11_instance_exec_birth",
                                                               "p11_instance_scope_gap"})

    def rejected(check, *arguments):
        if check is validate_inventory:
            *prefix, symbols = arguments
            extra = base_helpers
            if prefix[0] in ("default", "wide"):
                extra |= REQUIRED_GLOBAL_MARKER_HELPERS | {"JOURNAL_MARKER_CTL"}
            elif prefix[0] in ("journal", "journal-wide", "journal-wide-p0"):
                extra |= REQUIRED_GLOBAL_MARKER_HELPERS | {"JOURNAL_MARKER_CTL"}
            arguments = (*prefix, symbols | extra)
        errors = io.StringIO()
        try:
            with contextlib.redirect_stderr(errors):
                check(*arguments)
        except RuntimeError as error:
            lines = errors.getvalue().splitlines()
            return lines if lines else [str(error)]
        raise AssertionError(f"{check.__name__} accepted {arguments!r}")

    assert rejected(
        validate_policy_inventory, (UNSAFE_MAPS, SAFE_PROGRAMS, {"decode_params"}), diagnostic
    ) == [
        "map added: ATTR_BOOL_BITS",
        "map added: PAIR_CALLS",
        "map removed: JOURNAL_MARKER_CTL",
        "map removed: PID_START_TICK",
    ]
    # A 512 object is not a wide policy object: each width is compared
    # against its own freeze.
    assert rejected(
        validate_policy_inventory, good, diagnostic, "wide", "wide-diagnostic"
    ) == [
        "RV_COUNTS.max_entries: object=4096 frozen=8192",
        "SLOT_COUNT_ONLY.max_entries: object=512 frozen=2112",
        "SLOT_FILE.max_entries: object=512 frozen=2112",
        "STATS.max_entries: object=512 frozen=2112",
    ]
    assert rejected(
        validate_policy_inventory, wide, wide_diagnostic, "default", "diagnostic"
    ) == [
        "RV_COUNTS.max_entries: object=8192 frozen=4096",
        "SLOT_COUNT_ONLY.max_entries: object=2112 frozen=512",
        "SLOT_FILE.max_entries: object=2112 frozen=512",
        "STATS.max_entries: object=2112 frozen=512",
    ]
    for bad_safe, bad_unsafe in [("bogus", "diagnostic"), ("default", "bogus")]:
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                validate_policy_inventory(good, diagnostic, bad_safe, bad_unsafe)
        except RuntimeError as error:
            assert "unknown policy" in str(error), error
        else:
            raise AssertionError(f"unknown policy variant accepted: {bad_safe} {bad_unsafe}")
    # Each variant is compared against ITS OWN freeze, not the other one's.
    assert rejected(validate_inventory, "diagnostic", SAFE_MAPS, SAFE_PROGRAMS, set()) == [
        "map added: JOURNAL_MARKER_CTL",
        "map added: PID_START_TICK",
        "map removed: ATTR_BOOL_BITS",
        "map removed: PAIR_CALLS",
    ]
    assert rejected(validate_inventory, "wide-default", SAFE_MAPS, SAFE_PROGRAMS, set()) == [
        "map added: JOURNAL_MARKER_CTL",
        "map added: PID_START_TICK",
        "RV_COUNTS.max_entries: object=4096 frozen=8192",
        "SLOT_COUNT_ONLY.max_entries: object=512 frozen=2112",
        "SLOT_FILE.max_entries: object=512 frozen=2112",
        "STATS.max_entries: object=512 frozen=2112",
    ]
    assert rejected(validate_inventory, "wide", SAFE_MAPS, SAFE_PROGRAMS, set()) == [
        "RV_COUNTS.max_entries: object=4096 frozen=8192",
        "SLOT_COUNT_ONLY.max_entries: object=512 frozen=2112",
        "SLOT_FILE.max_entries: object=512 frozen=2112",
        "STATS.max_entries: object=512 frozen=2112",
    ]
    assert rejected(validate_inventory, "wide", WIDE_MAPS, SAFE_PROGRAMS, set()) == [
        "map removed: JOURNAL_MARKER_CTL",
        "map removed: PID_START_TICK",
    ]
    assert rejected(validate_inventory, "default", UNSAFE_MAPS, UNSAFE_PROGRAMS, set()) == [
        "map added: ATTR_BOOL_BITS",
        "map added: PAIR_CALLS",
        "map removed: JOURNAL_MARKER_CTL",
        "map removed: PID_START_TICK",
    ]
    # The default and wide objects require the marker set; the other
    # Detailed variants forbid any of it; the journal requires the same
    # marker set (control map plus birth and gap bodies).
    for variant, variant_maps in (("default", SAFE_MAPS), ("wide", WIDE_MARKER_MAPS)):
        for extra, missing in [
            (set(), "['JOURNAL_MARKER_CTL', 'p11_instance_exec_birth', 'p11_instance_scope_gap']"),
            ({"JOURNAL_MARKER_CTL", "p11_instance_scope_gap"}, "['p11_instance_exec_birth']"),
        ]:
            try:
                with contextlib.redirect_stderr(io.StringIO()):
                    validate_inventory(variant, variant_maps, SAFE_PROGRAMS,
                                       {"p11_entry"} | base_helpers | extra)
            except RuntimeError as error:
                assert str(error) == f"{variant} object lacks required birth marker symbols: {missing}", error
            else:
                raise AssertionError(f"{variant} accepted a markerless object with {sorted(extra)}")
    assert rejected(validate_inventory, "diagnostic", UNSAFE_MAPS, UNSAFE_PROGRAMS,
                    {"p11_entry", "JOURNAL_MARKER_CTL"}) == [
        "release object contains forbidden birth marker symbols: ['JOURNAL_MARKER_CTL']"
    ]
    assert rejected(validate_inventory, "default-no-marker", _DETAILED_BASE_MAPS, SAFE_PROGRAMS,
                    {"p11_entry", "p11_instance_scope_gap"}) == [
        "release object contains forbidden birth marker symbols: ['p11_instance_scope_gap']"
    ]
    for extra, missing in [
        (set(), "['JOURNAL_MARKER_CTL', 'p11_instance_exec_birth', 'p11_instance_scope_gap']"),
        ({"JOURNAL_MARKER_CTL", "p11_instance_scope_gap"}, "['p11_instance_exec_birth']"),
        ({"JOURNAL_MARKER_CTL", "p11_instance_exec_birth"}, "['p11_instance_scope_gap']"),
    ]:
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                validate_inventory("journal", JOURNAL_MAPS, JOURNAL_PROGRAMS,
                                   {"p11_entry_journal"} | base_helpers | extra)
        except RuntimeError as error:
            assert str(error) == f"journal object lacks required marker symbols: {missing}", error
        else:
            raise AssertionError(f"journal accepted a markerless object with {sorted(extra)}")
    assert rejected(validate_inventory, "journal", JOURNAL_MAPS | {"USAGE": INVENTORY_MAPS["USAGE"]},
                    JOURNAL_PROGRAMS, {"p11_entry_journal"}) == [
        "map added: USAGE"
    ]
    drifted_journal = JOURNAL_MAPS | {"JOURNAL_CTL": JOURNAL_MAPS["JOURNAL_CTL"] | {"value_size": 25}}
    assert rejected(validate_inventory, "journal", drifted_journal, JOURNAL_PROGRAMS,
                    {"p11_entry_journal"}) == [
        "JOURNAL_CTL.value_size: object=25 frozen=24"
    ]
    # The journal width is part of the freeze: a 512 journal object is not
    # a wide journal object and vice versa.
    assert rejected(validate_inventory, "journal-wide", JOURNAL_MAPS, JOURNAL_PROGRAMS,
                    {"p11_entry_journal"}) == [
        "RV_COUNTS.max_entries: object=4096 frozen=8192",
        "SLOT_COUNT_ONLY.max_entries: object=512 frozen=2112",
        "SLOT_FILE.max_entries: object=512 frozen=2112",
        "STATS.max_entries: object=512 frozen=2112",
    ]
    assert rejected(validate_inventory, "journal", JOURNAL_WIDE_MAPS, JOURNAL_PROGRAMS,
                    {"p11_entry_journal"}) == [
        "RV_COUNTS.max_entries: object=8192 frozen=4096",
        "SLOT_COUNT_ONLY.max_entries: object=2112 frozen=512",
        "SLOT_FILE.max_entries: object=2112 frozen=512",
        "STATS.max_entries: object=2112 frozen=512",
    ]
    # The P0 wide journal is its own freeze: FULL programs are refused on
    # the P0 variant and P0 programs on the FULL variant, naming the twins.
    assert rejected(validate_inventory, "journal-wide-p0", JOURNAL_WIDE_MAPS, JOURNAL_WIDE_PROGRAMS,
                    {"p11_entry_journal"}) == [
        "program added: p11_entry_journal_length",
        "program added: p11_return_journal_length",
    ]
    assert rejected(validate_inventory, "journal-wide", JOURNAL_WIDE_MAPS, JOURNAL_PROGRAMS,
                    {"p11_entry_journal"}) == [
        "program removed: p11_entry_journal_length",
        "program removed: p11_return_journal_length",
    ]
    # A one-field drift names exactly that field, nothing else (the W3 CONFIG
    # shape: same maps, one max_entries apart).
    frozen = SAFE_MAPS["CONFIG"]["max_entries"]
    drifted = SAFE_MAPS | {"CONFIG": SAFE_MAPS["CONFIG"] | {"max_entries": frozen + 1}}
    assert rejected(validate_inventory, "default", drifted, SAFE_PROGRAMS, set()) == [
        f"CONFIG.max_entries: object={frozen + 1} frozen={frozen}"
    ]
    # A program entering or leaving the object is named, not just counted.
    assert rejected(
        validate_inventory, "default", SAFE_MAPS, SAFE_PROGRAMS | {"p11_extra"}, {"p11_entry"}
    ) == ["program added: p11_extra"]
    assert rejected(
        validate_inventory, "default", SAFE_MAPS, SAFE_PROGRAMS - {"p11_entry"}, {"p11_entry"}
    ) == ["program removed: p11_entry"]
    # A decoder symbol reaching the shipped object is refused even when its maps
    # and programs are untouched -- the drift class `--inventory` alone would miss.
    assert rejected(
        validate_inventory, "default", SAFE_MAPS, SAFE_PROGRAMS, {"p11_entry", "decode_params"}
    ) == [
        "global_params=False global_template=False global_types=False "
        "local_params=1 local_full=0 local_types=0 "
        "frozen=(False, False, False, 0, 0, 0)"
    ]
    assert rejected(
        validate_inventory,
        "default",
        SAFE_MAPS,
        SAFE_PROGRAMS,
        {"p11_entry", "p11_decode_params"},
    ) == [
        "global_params=True global_template=False global_types=False "
        "local_params=0 local_full=0 local_types=0 "
        "frozen=(False, False, False, 0, 0, 0)"
    ]
    assert rejected(validate_inventory, "diagnostic", UNSAFE_MAPS, UNSAFE_PROGRAMS, set()) == [
        "global_params=False global_template=False global_types=False "
        "local_params=0 local_full=0 local_types=0 "
        "frozen=(True, True, True, 2, 2, 2)"
    ]
    # The unclassified-section refusal, which no real object can exercise.
    sections = {".text": 1, "uprobe": 2, "raw_tp/sched_process_exit": 3}
    func = lambda section, name: (0, 0, "FUNC", "GLOBAL", "DEFAULT", str(section), name)
    assert classify([func(2, "p11_entry")], sections) == {"p11_entry"}
    for section, name in [(3, "extra_raw"), (1, "stray_text")]:
        try:
            classify([func(2, "p11_entry"), func(section, name)], sections)
        except RuntimeError as error:
            assert name in str(error), error
        else:
            raise AssertionError(f"unclassified {name} accepted")
    assert classify(
        [func(2, "p11_entry")] + [func(1, name) for name in DIAGNOSTIC_GLOBAL_HELPERS],
        sections,
        DIAGNOSTIC_GLOBAL_HELPERS,
    ) == {"p11_entry"}
    for helper in DIAGNOSTIC_GLOBAL_HELPERS:
        for section, name in [
            (1, helper),
            (1, f"{helper}_extra"),
            (3, helper),
        ]:
            allowed = DIAGNOSTIC_GLOBAL_HELPERS if (section, name) != (1, helper) else set()
            try:
                classify([func(2, "p11_entry"), func(section, name)], sections, allowed)
            except RuntimeError:
                pass
            else:
                raise AssertionError(f"non-diagnostic or inexact global helper {name} accepted")
    assert classify([func(1, "p11_selected_current_allowed")], sections,
                    SELECTED_GLOBAL_HELPERS) == set()
    for name, location, allowed in [
        ("p11_selected_current_allowed", 1, frozenset()),
        ("p11_selected_current_allowed_extra", 1, SELECTED_GLOBAL_HELPERS),
        ("p11_selected_current_allowed", 3, SELECTED_GLOBAL_HELPERS),
    ]:
        try:
            classify([func(location, name)], sections, allowed)
        except RuntimeError:
            pass
        else:
            raise AssertionError("inexact selected helper admitted")
    iterator_sections = sections | {"iter/task": 4}
    assert classify([func(4, "p11_inventory_image_baseline")], iterator_sections,
                    inventory=True) == {"p11_inventory_image_baseline"}
    for name, location, inventory in [
        ("p11_inventory_image_baseline", 4, False),
        ("p11_inventory_image_baseline_extra", 4, True),
        ("p11_inventory_image_baseline", 1, True),
    ]:
        try:
            classify([func(location, name)], iterator_sections, inventory=inventory)
        except RuntimeError:
            pass
        else:
            raise AssertionError("inexact caller baseline root admitted")
    # Aarch64 register readers are admitted only when the caller allows
    # them (inspect allows them only in aarch64 objects); without the
    # arch allowance the same .text global is unclassified.
    for name in sorted(AARCH64_ARG_REGISTER_HELPERS):
        assert classify([func(1, name)], sections, AARCH64_ARG_REGISTER_HELPERS) == set()
        try:
            classify([func(1, name)], sections, frozenset())
        except RuntimeError:
            pass
        else:
            raise AssertionError(f"aarch64 reader {name} admitted without arch allowance")
    # mem* helpers are GLOBAL HIDDEN, so the visibility filter already excludes
    # them; the name carries no exemption of its own.
    assert classify([(0, 0, "FUNC", "GLOBAL", "HIDDEN", "1", "memcpy")], sections) == set()
    try:
        classify([func(1, "memcpy")], sections)
    except RuntimeError:
        pass
    else:
        raise AssertionError("a GLOBAL DEFAULT memcpy was exempted by name")
    print("unclassified program sections rejected: OK")
    record = (0, 28, "OBJECT", "GLOBAL", "DEFAULT", "9", "ONE")
    data = struct.pack("<7I", 1, 4, 8, 1, 0, 0, 0)
    assert decode_map_definitions([record], 9, data)["ONE"]["value_size"] == 8
    mutations = [
        ([(0, 28, "OBJECT", "GLOBAL", "DEFAULT", "9", "ONE"), record], data * 2),
        ([(0, 24, "OBJECT", "GLOBAL", "DEFAULT", "9", "ONE")], data),
        ([(2, 28, "OBJECT", "GLOBAL", "DEFAULT", "9", "ONE")], b"\0\0" + data),
        ([(0, 28, "OBJECT", "GLOBAL", "DEFAULT", "9", "ONE")], data[:-1]),
        ([record], data + b"\0"),
    ]
    for records, raw in mutations:
        try:
            decode_map_definitions(records, 9, raw)
        except RuntimeError:
            pass
        else:
            raise AssertionError(f"malformed map definitions accepted: {records!r}")
    print("malformed map definitions rejected: OK")
    print("check-bpf-map-defs self-test: OK")
    print("policy inventory self-test: OK")


def usage():
    return (
        f"usage: {sys.argv[0]} BPF_ELF MAP=MAX_ENTRIES [...] | "
        "--inventory VARIANT BPF_ELF (default, default-no-marker, diagnostic, "
        "inventory[-small-discovery], inventory-callers[-small-discovery], "
        "wide, wide-default, wide-diagnostic, journal, journal-wide, journal-wide-p0) | "
        "--policy-inventory [--safe-variant VARIANT] [--unsafe-variant VARIANT] "
        "DEFAULT_ELF DIAGNOSTIC_ELF | --json BPF_ELF | --self-test"
    )


def main():
    if sys.argv[1:] == ["--self-test"]:
        self_test()
        return
    if sys.argv[1:2] == ["--json"]:
        if len(sys.argv) != 3:
            raise SystemExit(usage())
        maps, programs, symbols = inspect(sys.argv[2], DIAGNOSTIC_GLOBAL_HELPERS)
        print(json.dumps({"maps": maps, "programs": sorted(programs), "symbols": sorted(symbols)}, sort_keys=True))
        return
    if sys.argv[1:2] == ["--inventory"]:
        if len(sys.argv) != 4:
            raise SystemExit(usage())
        variant, path = sys.argv[2], sys.argv[3]
        if variant not in FROZEN_INVENTORY:
            raise RuntimeError(f"unknown inventory variant {variant!r}")
        # Permit only the two exact exported decoder names through section
        # classification; the per-variant symbol freeze below still rejects
        # either helper in a default object. This lets the cross-variant
        # negative control reach the requested inventory comparison.
        maps, programs, symbols = inspect(path, DIAGNOSTIC_GLOBAL_HELPERS, variant=variant)
        validate_inventory(variant, maps, programs, symbols)
        print(f"inventory {variant}: maps={len(maps)} programs={len(programs)} OK")
        return
    if sys.argv[1:2] == ["--policy-inventory"]:
        args = sys.argv[2:]
        safe_variant, unsafe_variant = "default", "diagnostic"
        while args[:1] in (["--safe-variant"], ["--unsafe-variant"]):
            if len(args) < 3:
                raise SystemExit(usage())
            flag, value, *args = args
            if flag == "--safe-variant":
                safe_variant = value
            else:
                unsafe_variant = value
        if len(args) != 2:
            raise SystemExit(usage())
        if safe_variant not in POLICY_SAFE_VARIANTS:
            raise RuntimeError(f"unknown policy safe variant {safe_variant!r}")
        if unsafe_variant not in POLICY_UNSAFE_VARIANTS:
            raise RuntimeError(f"unknown policy unsafe variant {unsafe_variant!r}")
        safe = inspect(args[0])
        unsafe = inspect(args[1], DIAGNOSTIC_GLOBAL_HELPERS)
        validate_policy_inventory(safe, unsafe, safe_variant, unsafe_variant)
        print(
            f"policy inventory: {safe_variant} maps={len(safe[0])} programs={len(safe[1])}; "
            f"{unsafe_variant} maps={len(unsafe[0])} programs={len(unsafe[1])} OK"
        )
        return
    if len(sys.argv) < 3:
        raise SystemExit(usage())
    path = sys.argv[1]
    expected = dict(item.split("=", 1) for item in sys.argv[2:])
    actual = definitions(path)
    for name, value in expected.items():
        if name not in actual:
            raise RuntimeError(f"{name} has no map definition in {path}")
        want, got = int(value, 0), actual[name]["max_entries"]
        if got != want:
            raise RuntimeError(f"{path}: {name}.max_entries={got}, expected {want}")
        print(f"{path}: {name}.max_entries={got} OK")


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"check-bpf-map-defs: {error}", file=sys.stderr)
        sys.exit(1)
