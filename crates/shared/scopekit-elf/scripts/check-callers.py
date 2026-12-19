#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Mechanical caller inventory for scopekit-elf (fix round 1).

Enumerates every ELF-reader call and every ELF-shape/type mention in
non-test code under src/ and crates/, plus the lane's own readers
(SELF), and checks CALLERS.md against the emitted records with strict
set equality in both directions. Pattern: the procfs lane fix4
checker (API-based enumeration, exact shape layer, test linkage,
blanket TEST rows), sized to the ELF vocabulary.

Layers:
  API calls: `object::` parse entries, `memmap2::` mappings, the
  project's own ELF entry points (manifest `elf` API, src-private
  parsers), and ELF-distinctive method calls. A def line of a ported
  item is a definition, not a call (skipped; must have a PORTED row).
  Exact mentions: ELF byte/layout vocabulary (magic spellings,
  PT_/DT_/ET_/EI_ constants, section/symbol/program field and table
  names) and moved type names. `use` lines are noise (use-sites carry
  rows); comments are noise. Test code (`#[test]`, `#[cfg(test)]`,
  `#[cfg(all(test, ...))]` spans and file modules) is exempt with
  blanket rows and tallies; `any(...)`/`not(...)` gates still count.

Row grammar (strict, site sections only, exactly 7 cells):
  | `path:line` | `symbol` | `kind` | target-or-owner |
    test-or-dash | IN-or-OUT | notes |
kinds: `exact:<label>`, `call:<name>`, `call:m.<name>`,
`call:Type_<name>` for associated calls, any of them with a `:self`
suffix inside the lane. IN rows mapping to a parser/query carry
`test:<name>`, `corpus:<suite>:<name>` or `port:<Item>`; other IN
rows ride the R3 allowlist with `-`. OUT rows name a bare owner plus
a reason. TEST blanket rows keep the 3-cell glob shape. PORTED
definition rows live in their own section (three-column hostenv
shape) for mirror-check.py; this script only reads their
old-item to crate-target mapping for port-inherit validation.
A PORTED row needs a def-hit, a `port:` citation, or a same-key
MIRRORS.toml row (pattern-free replaced items are existence-proven
by the mirror contract, never by this script alone).

Usage (from the worktree root):
  python3 -I crates/shared/scopekit-elf/scripts/check-callers.py [--emit-records] [--self-test]
Exit 0 green, 1 red (any failure below), 2 internal error.
"""
import collections
import fnmatch
import os
import re
import subprocess
import sys

LANE_DIR = "crates/shared/scopekit-elf"
CALLERS = f"{LANE_DIR}/CALLERS.md"
CRATE_SRC = f"{LANE_DIR}/src"
MIRRORS = f"{LANE_DIR}/MIRRORS.toml"
# The re-extracted v0.8.1 owner: every file here but mod.rs is generated
# by scripts/vendor-owner.py and proven byte-equal to its owner source.
VENDORED_DIR = f"{CRATE_SRC}/owner/"
VENDOR_CHECK = f"{LANE_DIR}/scripts/vendor-owner.py"
BASE_WANT = "aa0b9aaf8"

# Site-row sections parsed by this script. Section 6 (deltas, list),
# 7 (PORTED rows for mirror-check) and 8+ (prose) are not site rows.
INVENTORY_SECTIONS = {1, 2, 3, 4, 5}
PORTED_SECTION = 7
DISPOSITIONS = ("IN", "OUT")
# Words that must never lead a table cell outside the disposition and
# PORTED cells (mirror-check scans every table row for them).
DISPOSITION_WORDS = (
    "PORTED", "SHAPE", "SERVED", "STAYS", "OUT", "TEST", "NOT", "SELF",
)

# Out-owners: where a non-switched site stays, with a per-row reason.
OWNERS = ("product", "manifest", "discover", "heldfile", "credit", "ebpf", "identity")

# #: EXACT_PATTERNS: (label, ERE+Python regex). Byte/layout vocabulary
# and moved type names. Every non-test mention outside ported bodies
# needs a row; mentions inside ported bodies ride port-inherit.
EXACT_PATTERNS = (
    # ELF magic spellings (every in-tree sniff checks one of these).
    ("elf-magic", "\\\\x7fELF|0x7f,[ \\t]*b'E'"),
    # Program/dynamic/executable constants.
    ("PT_INTERP", "\\bPT_INTERP\\b"),
    ("PT_LOAD", "\\bPT_LOAD\\b"),
    ("PT_DYNAMIC", "\\bPT_DYNAMIC\\b"),
    ("DT_NEEDED", "\\bDT_NEEDED\\b"),
    ("DT_SONAME", "\\bDT_SONAME\\b"),
    ("DT_STRTAB", "\\bDT_STRTAB\\b"),
    ("DT_STRSZ", "\\bDT_STRSZ\\b"),
    ("ET_DYN", "\\bET_DYN\\b"),
    ("ET_EXEC", "\\bET_EXEC\\b"),
    ("ET_REL", "\\bET_REL\\b"),
    ("ET_CORE", "\\bET_CORE\\b"),
    ("EI_CLASS", "\\bEI_CLASS\\b"),
    ("EI_DATA", "\\bEI_DATA\\b"),
    ("EI_VERSION", "\\bEI_VERSION\\b"),
    # Section/symbol/program tables and fields.
    ("SHT_DYNSYM", "\\bSHT_DYNSYM\\b"),
    ("SHT_DYNAMIC", "\\bSHT_DYNAMIC\\b"),
    ("SHT_SYMTAB", "\\bSHT_SYMTAB\\b"),
    ("SHT_STRTAB", "\\bSHT_STRTAB\\b"),
    ("SHT_HASH", "\\bSHT_HASH\\b"),
    ("STT_FUNC", "\\bSTT_FUNC\\b"),
    ("STT_OBJECT", "\\bSTT_OBJECT\\b"),
    ("STT_GNU_IFUNC", "\\bSTT_GNU_IFUNC\\b"),
    ("sh_addr", "\\bsh_addr\\b"),
    ("sh_offset", "\\bsh_offset\\b"),
    ("sh_size", "\\bsh_size\\b"),
    ("sh_link", "\\bsh_link\\b"),
    ("sh_info", "\\bsh_info\\b"),
    ("sh_type", "\\bsh_type\\b"),
    ("sh_name", "\\bsh_name\\b"),
    ("st_value", "\\bst_value\\b"),
    ("st_size", "\\bst_size\\b"),
    ("st_name", "\\bst_name\\b"),
    ("st_info", "\\bst_info\\b"),
    ("p_vaddr", "\\bp_vaddr\\b"),
    ("p_filesz", "\\bp_filesz\\b"),
    ("p_memsz", "\\bp_memsz\\b"),
    ("p_offset", "\\bp_offset\\b"),
    # object-crate paths (any mention; parse calls ride the API layer).
    ("object-path", "\\bobject::"),
    # memmap2 mappings (all in-tree ones map ELF objects today).
    ("memmap-use", "\\bmemmap2::"),
    # Moved type names.
    ("ElfAbi", "\\bElfAbi\\b"),
    ("SymbolFact", "\\bSymbolFact\\b"),
    ("ElfTableBounds", "\\bElfTableBounds\\b"),
    ("RawScanElfFacts", "\\bRawScanElfFacts\\b"),
    ("ElfNeeded", "\\bElfNeeded\\b"),
    ("ElfReadFailure", "\\bElfReadFailure\\b"),
    ("ExportWalk", "\\bExportWalk\\b"),
    ("ElfSnapshot", "\\bElfSnapshot\\b"),
    # NOTE: no LinuxLayout pattern. LinuxLayout is application layout
    # vocabulary (hundreds of mentions), not an ELF-reader signal; the
    # only ELF-layout reader is the probe, covered by
    # call:read_process_table_layout plus the EI_/ET_ shape patterns.
    # Absent readers: patterns guard future use (ZERO_OK, self-tested).
    ("goblin-use", "\\bgoblin::"),
)

# #: API_PATTERNS: (kind, ERE+Python regex). Free-function calls of the
# project's own ELF entries, object parse entries, and memmap2 calls.
# A def line of the same function is a definition, not a call.
API_PATTERNS = (
    ("call:table_bounds_from_header", "\\btable_bounds_from_header\\s*\\("),
    ("call:read_table_bounds", "\\bread_table_bounds\\s*\\("),
    ("call:read_table_bounds_with", "\\bread_table_bounds_with\\s*\\("),
    ("call:classified_object", "\\bclassified_object\\s*\\("),
    # Manifest-internal helpers reached from outside elf.rs (identity.rs
    # inspection); internal-only helpers stay unpatterned by design.
    ("call:classified_validated_object", "\\bclassified_validated_object\\s*\\("),
    ("call:exports_matching_in_object", "\\bexports_matching_in_object\\s*\\("),
    ("call:function_starts_in_object", "\\bfunction_starts_in_object\\s*\\("),
    # Snapshot constructors (associated calls; the def lines `pub fn
    # read(`/`read_with_reader(` never match, so defs stay invisible
    # and only call sites row). `FileSnapshot::read` is intentionally
    # absent: file metadata, not an ELF reader.
    ("call:ElfSnapshot_read", "\\bElfSnapshot::read\\s*\\("),
    ("call:ElfSnapshot_read_with_reader", "\\bElfSnapshot::read_with_reader\\s*\\("),
    ("call:read_export_facts", "\\bread_export_facts\\s*\\("),
    ("call:read_export_facts_bounded", "\\bread_export_facts_bounded\\s*\\("),
    ("call:read_raw_scan_facts_bounded", "\\bread_raw_scan_facts_bounded\\s*\\("),
    ("call:needed_libraries", "\\bneeded_libraries\\s*\\("),
    ("call:symbol_file_offset", "\\bsymbol_file_offset\\s*\\("),
    ("call:entry_file_offset", "\\bentry_file_offset\\s*\\("),
    ("call:exports_matching", "\\bexports_matching\\s*\\("),
    ("call:is_table_cap_reason", "\\bis_table_cap_reason\\s*\\("),
    ("call:is_format_refusal_reason", "\\bis_format_refusal_reason\\s*\\("),
    ("call:is_gate_refusal_reason", "\\bis_gate_refusal_reason\\s*\\("),
    ("call:read_elf_needed", "\\bread_elf_needed\\s*\\("),
    ("call:read_bounded_interpreter", "\\bread_bounded_interpreter\\s*\\("),
    ("call:loader_state_address", "\\bloader_state_address\\s*\\("),
    ("call:elf_may_export_entry_points", "\\belf_may_export_entry_points\\s*\\("),
    ("call:is_elf_launch", "\\bis_elf_launch\\s*\\("),
    # v0.8.1 owner entry points (bounded and metered reads, the one
    # loader view): every caller rows like the entries they replaced.
    ("call:elf_may_export_entry_points_metered", "\\belf_may_export_entry_points_metered\\s*\\("),
    ("call:symbol_file_offset_bounded", "\\bsymbol_file_offset_bounded\\s*\\("),
    ("call:exports_matching_bounded", "\\bexports_matching_bounded\\s*\\("),
    ("call:read_raw_scan_facts_bounded_with_reader", "\\bread_raw_scan_facts_bounded_with_reader\\s*\\("),
    ("call:ElfSnapshot_read_bounded", "\\bElfSnapshot::read_bounded\\s*\\("),
    ("call:ElfSnapshot_read_retained", "\\bElfSnapshot::read_retained\\s*\\("),
    ("call:ElfSnapshot_read_capped", "\\bElfSnapshot::read_capped\\s*\\("),
    ("call:ElfSnapshot_read_capped_with_reader", "\\bElfSnapshot::read_capped_with_reader\\s*\\("),
    ("call:is_flood_refusal_reason", "\\bis_flood_refusal_reason\\s*\\("),
    ("call:LoaderView_new", "\\bLoaderView::new\\s*\\("),
    ("call:LoaderView_of_object", "\\bLoaderView::of_object\\s*\\("),
    ("call:read_process_table_layout", "\\bread_process_table_layout\\s*\\("),
    ("call:object-parse", "\\bobject::File::parse\\s*\\(|\\bobject::FileKind::parse\\s*\\("),
    ("call:memmap", "\\bmemmap2::[A-Za-z0-9_:]*\\("),
    # ELF-distinctive method calls (any receiver; unrelated receivers
    # row OUT).
    ("call:m.abi", "\\.\\s*abi\\s*\\("),
    ("call:m.table_bounds", "\\.\\s*table_bounds\\s*\\("),
    ("call:m.interpreter", "\\.\\s*interpreter\\s*\\("),
    ("call:m.defined_symbol", "\\.\\s*defined_symbol\\s*\\("),
    ("call:m.defined_symbol_virtual_address", "\\.\\s*defined_symbol_virtual_address\\s*\\("),
    ("call:m.is_executable_offset", "\\.\\s*is_executable_offset\\s*\\("),
    ("call:m.exports_matching", "\\.\\s*exports_matching\\s*\\("),
    ("call:m.raw_scan_facts", "\\.\\s*raw_scan_facts\\s*\\("),
    ("call:m.entry_file_offset", "\\.\\s*entry_file_offset\\s*\\("),
    ("call:m.table_bytes", "\\.\\s*table_bytes\\s*\\("),
    ("call:m.table_entries", "\\.\\s*table_entries\\s*\\("),
    ("call:m.span_refusal", "\\.\\s*span_refusal\\s*\\("),
    ("call:m.function_starts", "\\.\\s*function_starts\\s*\\("),
    ("call:m.needed_libraries", "\\.\\s*needed_libraries\\s*\\("),
    ("call:m.build_id", "\\.\\s*build_id\\s*\\("),
    ("call:m.export_walk", "\\.\\s*export_walk\\s*\\("),
    ("call:m.executable_ranges", "\\.\\s*executable_ranges\\s*\\("),
    ("call:m.loader_state_address", "\\.\\s*loader_state_address\\s*\\("),
    ("call:m.dynamic_symbols", "\\.\\s*dynamic_symbols\\s*\\("),
    ("call:m.section_by_name", "\\.\\s*section_by_name\\s*\\("),
    ("call:m.is_definition", "\\.\\s*is_definition\\s*\\("),
)

# #: ZERO_OK: patterns allowed to match nothing (guards for readers the
# tree must not gain silently). Every other pattern must fire at least
# once, or the pattern list is stale.
ZERO_OK = frozenset({
    # Exact labels allowed zero live fires (test/comment-only today;
    # each is a tripwire: a future product mention gets a row).
    "goblin-use",  # no goblin reader in tree
    "st_info",  # symbol-type field unread today; sibling fields fire
    # Shape constants the tree never names in live code (numeric
    # indexes and object-crate queries instead); all fire in tests.
    "DT_SONAME",
    "ET_DYN", "ET_EXEC", "ET_REL", "ET_CORE",
    "EI_CLASS", "EI_DATA", "EI_VERSION",
    "STT_FUNC", "STT_OBJECT", "STT_GNU_IFUNC",
    "sh_link", "sh_info", "sh_offset",
    "st_value", "st_name",
    # Served queries with no live caller today (lane unit tests
    # exercise them); a future product caller gets a row automatically.
    "call:m.function_starts",
    "call:m.needed_libraries",
    "call:m.export_walk",
    "call:m.executable_ranges",
    "call:m.loader_state_address",
    "call:m.entry_file_offset",
    # No mapping reader since the v0.8.1 owner's bounded reads (the
    # lane maps nothing either): tripwires for a new memmap2 reader.
    "memmap-use",
    "call:memmap",
    # The capped reader-driven constructor: only test code calls it.
    "call:ElfSnapshot_read_capped_with_reader",
})

# #: TABLE: differential-test linkage. test -> ((old, new), ...).
# An IN-parser row citing `test:<name>` must match one pair with
# new == row target's last segment; the test body must reference both.
TABLE = {
    "d1_table_bounds_from_header_agrees": (
        ("table_bounds_from_header", "table_bounds_from_header"),
        ("span_refusal", "span_refusal"),
        ("table_bytes", "table_bytes"),
        ("table_entries", "table_entries"),
    ),
    "d2_read_table_bounds_agrees": (
        ("read_table_bounds", "read_table_bounds"),
        ("read_table_bounds_with", "read_table_bounds_with"),
    ),
    "d3_snapshot_queries_agree": (
        ("read", "from_vec"),
        ("defined_symbol", "defined_symbol"),
        ("defined_symbol_virtual_address", "defined_symbol_virtual_address"),
        ("is_executable_offset", "is_executable_offset"),
        ("exports_matching", "exports_matching"),
        ("raw_scan_facts", "raw_scan_facts"),
        ("table_bounds", "table_bounds"),
        ("table_bytes", "table_bytes"),
        ("table_entries", "table_entries"),
        ("interpreter", "interpreter"),
        ("abi", "abi"),
    ),
    "d4_mapped_entries_agree": (
        ("read_export_facts", "read_export_facts"),
        ("read_export_facts_bounded", "read_export_facts_bounded"),
        ("read_raw_scan_facts_bounded", "read_raw_scan_facts_bounded"),
    ),
    "d5_file_conveniences_match_the_composition": (
        ("exports_matching", "exports_matching"),
        ("symbol_file_offset", "defined_symbol"),
        ("needed_libraries", "needed_libraries"),
        ("entry_file_offset", "entry_file_offset"),
    ),
    "d6_inspection_facts_match_validated_object": (
        ("classified_validated_object", "ValidatedObject"),
        ("build_id", "build_id"),
        ("exports_matching_in_object", "export_walk"),
        ("function_starts_in_object", "function_starts"),
        ("needed_libraries_in_object", "needed_libraries"),
    ),
    "d7_generated_inputs_agree": (
        ("table_bounds_from_header", "table_bounds_from_header"),
        ("read", "from_vec"),
        ("read_export_facts", "read_export_facts"),
    ),
    "d8_table_caps_agree_on_every_entry_point": (
        ("table_bounds_from_header", "table_bounds_from_header"),
        ("read_table_bounds", "read_table_bounds"),
        ("read", "from_vec"),
        ("read_export_facts", "read_export_facts"),
        ("needed_libraries", "needed_libraries"),
    ),
}

# #: KIND_R3: non-parser IN rows. kind2 -> set of crate targets (or
# "SELF" for lane-internal rows). kind2 is the kind without any
# `:self` suffix. No entry (and no test/port linkage) fails.
KIND_R3 = {
    "exact:ElfAbi": {"classify::ElfAbi"},
    "exact:SymbolFact": {"classify::SymbolFact"},
    "exact:ElfTableBounds": {"bounds::ElfTableBounds"},
    "exact:RawScanElfFacts": {"exports::RawScanElfFacts"},
    "exact:ElfNeeded": {"needed::NeededFacts"},
    "exact:ElfReadFailure": {"needed::NeededError"},
    "exact:ExportWalk": {"exports::ExportWalk"},
    "exact:ElfSnapshot": {"snapshot::ElfSnapshot"},
    # Manifest helpers reached from identity.rs: d6 proves the composed
    # inspection end-to-end; the per-helper edge rides R3 to the query
    # the switch-over substitutes.
    "call:classified_validated_object": {"classify::ValidatedObject"},
    # The bounded inspection's prefix gate (no segment validation).
    "call:classified_object": {"classify::classified_object"},
    "call:exports_matching_in_object": {"classify::ValidatedObject::export_walk"},
    "call:function_starts_in_object": {"classify::ValidatedObject::function_starts"},
    # The byte-callback constructor: the switch reads the bytes, then
    # `from_vec`. d3 proves `from_vec` against the byte-driven `read`;
    # `read_with_reader` differs from `read` only in byte acquisition
    # (both parse through the shared `from_data`), so the row rides R3
    # to the same composition target.
    "call:ElfSnapshot_read_with_reader": {"snapshot::ElfSnapshot::from_vec"},
    # The v0.8.1 bounded file constructor: the switch reads the bytes
    # through the byte owner, then `from_vec` (same parse, d3).
    "call:ElfSnapshot_read_bounded": {"snapshot::ElfSnapshot::from_vec"},
    "call:ElfSnapshot_read_capped": {"snapshot::ElfSnapshot::from_vec"},
    "call:ElfSnapshot_read_capped_with_reader": {"snapshot::ElfSnapshot::from_vec"},
    "call:is_flood_refusal_reason": {"error::ElfError::is_flood_refusal"},
    # The prefilter's metered body: the recorded test entry
    # `elf_may_export_entry_points` is `ProofMeter::tallied` over it, so
    # the strtab corpus records exactly this composition.
    "call:elf_may_export_entry_points_metered": {"strtab::may_export_names_metered"},
    # The bounded symbol lookup composes the bounded read with the
    # snapshot's `defined_symbol` (d5 proves the unbounded composition).
    "call:symbol_file_offset_bounded": {"snapshot::ElfSnapshot::defined_symbol"},
    # Refusal predicates (renamed methods on ElfError in the port; d6's
    # assert_predicates_agree proves the composed mapping end-to-end).
    "call:is_table_cap_reason": {"error::ElfError::is_table_cap"},
    "call:is_format_refusal_reason": {"error::ElfError::is_format_refusal"},
    "call:is_gate_refusal_reason": {"error::ElfError::is_gate_refusal"},
}

# #: TEST_FILE_RES: whole files excluded as test code (blanket rows).
TEST_FILE_RES = (
    r"/tests?/",
    r"(^|/)tests?\.rs$",
    r"_tests?\.rs$",
)

FAILURES = []

# Self-test root override (fixture end-to-end only). When set, main()
# scans the fixture and skips the real-tree pattern-fire gate.
CHECK_ROOT_OVERRIDE = None


def fail(message):
    FAILURES.append(message)
    print(f"FAIL: {message}")


class FileModel:
    """Comment-stripped lines plus fn/mod/impl spans for one file."""

    def __init__(self, path, text):
        self.path = path
        self.raw_lines = text.split("\n")
        self.masked_lines = blank_comments(text).split("\n")
        # Span view: comments AND strings blanked (braces in strings
        # must not count for spans).
        self.span_lines = blank_comments_strings(text).split("\n")
        # Code view: comments and plain strings/chars blanked, byte
        # strings kept. A match only counts when its span survives
        # here: prose in reason strings is not a reader.
        self.code_lines = blank_code_strings(text).split("\n")
        # Import lines: a `use` through its terminating `;` (imports
        # span lines; continuations are noise like the opener).
        self.use_lines = set()
        idx = 0
        total = len(self.code_lines)
        while idx < total:
            if re.match(r"\s*use\s+", self.code_lines[idx]):
                while idx < total:
                    self.use_lines.add(idx + 1)
                    if ";" in self.code_lines[idx]:
                        break
                    idx += 1
            idx += 1
        self.fn_spans = []  # (start0, end1, name, is_test)
        self.mod_spans = []  # (start0, end1, name, is_test)
        self.impl_scopes = []  # (start0, end1, type_name)
        self.test_file_mods = []  # (modname, path_attr|None) for cfg(test) `mod x;`
        self._spans()

    def _spans(self):
        lines = self.span_lines
        depth = 0
        pending_attrs = []
        # Raw attribute text, for `#[path = "..."]` only: the span view
        # blanks string contents, so a path read from it is lost and a
        # cfg(test) `#[path]` child was scanned as product code.
        pending_raw = []
        stack = []  # [kind, name, start_depth, start0, is_test, opened]
        for idx, line in enumerate(lines):
            stripped = line.strip()
            if stripped.startswith("#["):
                pending_attrs.append(stripped)
                pending_raw.append(self.raw_lines[idx].strip())
            elif stripped == "":
                pass  # blank lines keep pending attributes
            else:
                mmod = re.match(
                    r"(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*(;|\{)?",
                    stripped,
                )
                mfn = re.match(
                    r"(?:pub(?:\([^)]*\))?\s+)?(?:async\s+|unsafe\s+|const\s+|extern\s+)?"
                    r"fn\s+([A-Za-z_][A-Za-z0-9_]*)",
                    stripped,
                )
                mimpl = re.match(r"impl(?=[\s<])(?:\s*<[^>]*>)?\s*([A-Za-z_][A-Za-z0-9_:]*)", stripped)
                is_test = any(
                    _cfg_requires_test(a) or a.startswith("#[test")
                    for a in pending_attrs
                ) or ("#[test" in stripped or _cfg_requires_test(stripped))
                # Bodiless declarations (`fn x();`, `mod x;`, `impl` is
                # impossible) never open a span. A cfg(test) file-module
                # marks its whole target file as test code. A balanced
                # single-line item (`fn f() { ... }`) spans that line.
                bodiless = stripped.endswith(";") and "{" not in stripped
                single_line = "{" in stripped and (
                    stripped.count("{") == stripped.count("}")
                )
                if mmod and mmod.group(2) == "{":
                    if single_line:
                        self.mod_spans.append((idx, idx, mmod.group(1), is_test))
                    else:
                        stack.append(["mod", mmod.group(1), depth, idx, is_test, False])
                elif mmod and mmod.group(2) != "{" and is_test:
                    path_attr = None
                    for attr in pending_raw:
                        mpath = re.search(r"#\[\s*path\s*=\s*\"([^\"]+)\"", attr)
                        if mpath:
                            path_attr = mpath.group(1)
                    self.test_file_mods.append((mmod.group(1), path_attr))
                elif mfn and not bodiless:
                    if single_line:
                        self.fn_spans.append((idx, idx, mfn.group(1), is_test))
                    else:
                        stack.append(["fn", mfn.group(1), depth, idx, is_test, False])
                elif mimpl and not bodiless:
                    if single_line:
                        self.impl_scopes.append(
                            (idx, idx, mimpl.group(1).split("<")[0])
                        )
                    else:
                        stack.append(
                            ["impl", mimpl.group(1).split("<")[0], depth, idx, False, False]
                        )
                pending_attrs = []
                pending_raw = []
            opens = line.count("{") - line.count("}")
            depth += opens
            for entry in stack:
                if depth > entry[2]:
                    entry[5] = True
            while stack and stack[-1][5] and depth <= stack[-1][2]:
                kind, name, _d, start0, is_test, _o = stack.pop()
                if kind == "fn":
                    self.fn_spans.append((start0, idx, name, is_test))
                elif kind == "mod":
                    self.mod_spans.append((start0, idx, name, is_test))
                else:
                    self.impl_scopes.append((start0, idx, name))

    def enclosing_symbol(self, lno1):
        idx = lno1 - 1
        best = None
        for start0, end1, name, _test in self.fn_spans:
            if start0 <= idx <= end1 and (best is None or start0 >= best[0]):
                best = (start0, name)
        if best is None:
            return "<top>"
        for start0, end1, typ in self.impl_scopes:
            if start0 <= idx <= end1:
                return f"{typ}::{best[1]}"
        return best[1]

    def held_symbols(self):
        """Every enclosing symbol this file can yield, plus `<top>`.

        Computed with `enclosing_symbol` itself, so a row's symbol is
        held exactly when some line of the file resolves to it.
        """
        held = {"<top>"}
        for start0, _end1, _name, _test in self.fn_spans:
            held.add(self.enclosing_symbol(start0 + 1))
        return held

    def top_level_defs(self):
        """Names of items defined at brace depth 0 (free items)."""
        names = set()
        depth = 0
        for line in self.span_lines:
            if depth == 0:
                for match in re.finditer(
                    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+|unsafe\s+|const\s+|extern\s+)?"
                    r"(?:fn|struct|enum|const|static|type|trait|union)\s+"
                    r"([A-Za-z_][A-Za-z0-9_]*)",
                    line,
                ):
                    names.add(match.group(1))
            depth += line.count("{") - line.count("}")
        return names

    def holds_item(self, item):
        """Whether this file holds a mirror/PORTED item identity.

        `Type::method` names a fn inside an `impl Type` block;
        `::name` names a free item at depth 0; a bare `Name` names a
        free item at depth 0 (types, free fns, consts).
        """
        if item.startswith("::"):
            return item[2:] in self.top_level_defs()
        if "::" in item:
            return item in self.held_symbols()
        return item in self.top_level_defs()

    def is_test_line(self, lno1):
        idx = lno1 - 1
        for start0, end1, _name, is_test in self.fn_spans + self.mod_spans:
            if is_test and start0 <= idx <= end1:
                return True
        return False


def _char_end(text, quote):
    """End index past a char/byte-char literal, or None (a lifetime)."""
    n = len(text)
    nxt = text[quote + 1:quote + 2]
    if nxt == "\\":
        j = quote + 2
        if text[j:j + 1] == "x":
            j += 3
        elif text[j:j + 2] == "u{":
            k = text.find("}", j + 2)
            j = n if k < 0 else k + 1
        else:
            j += 1
        return j + 1 if text[j:j + 1] == "'" else None
    if not nxt or nxt == "\n":
        return None
    # Exactly one scalar, then the closing quote (lifetimes fail here).
    lead = ord(nxt)
    width = 1 if lead < 0x80 else 2 if lead < 0xE0 else 3 if lead < 0xF0 else 4
    end = quote + 1 + width
    if text[quote + 1:end].count("\n"):
        return None
    return end + 1 if text[end:end + 1] == "'" else None


def _literal_span(text, i):
    """(end, is_bytes) for the literal starting at i, else None.

    Covers plain/byte strings, raw strings (r/br, hashed), chars and
    byte chars. A `'` that is not a char literal is a lifetime (None).
    Unterminated literals run to EOF (matches rustc's recovery enough
    for scanning complete files).
    """
    n = len(text)
    ch = text[i]
    is_bytes = False
    if ch == "b" and text[i + 1:i + 2] == "r":
        # Possible `br"..."`: validate the raw marker after the r.
        j = i + 2
        while text[j:j + 1] == "#":
            j += 1
        if text[j:j + 1] == "\"":
            hashes = j - i - 2
            ender = "\"" + "#" * hashes
            k = text.find(ender, j + 1)
            return (n if k < 0 else k + len(ender)), True
    if ch == "b" and text[i + 1:i + 2] in ("\"", "'"):
        is_bytes = True
        i += 1
        ch = text[i]
    if ch == "r" and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
        j = i + 1
        while text[j:j + 1] == "#":
            j += 1
        if text[j:j + 1] == "\"":
            hashes = j - i - 1
            ender = "\"" + "#" * hashes
            k = text.find(ender, j + 1)
            end = n if k < 0 else k + len(ender)
            return end, is_bytes
    if ch == "\"":
        j = i + 1
        while j < n:
            if text[j] == "\\":
                j += 2
                continue
            if text[j] == "\"":
                return j + 1, is_bytes
            if text[j] == "\n" and not is_bytes:
                # Plain strings cannot span lines unescaped; byte
                # strings can only via continuations (handled above),
                # so a bare newline ends recovery here either way.
                return j, is_bytes
            j += 1
        return n, is_bytes
    if ch == "'":
        end = _char_end(text, i)
        return (end, is_bytes) if end is not None else None
    if is_bytes:
        # A `b` not followed by a quote or raw marker is ordinary code.
        return None
    return None


def _blank(text, keep):
    """Blank comments plus string contents per `keep`.

    keep="code": comments only (match view; strings stay intact).
    keep="none": comments and every literal (span view).
    keep="bytes": comments and plain strings/chars (code view: byte
    strings stay, so ELF magic still matches but prose does not).
    Newlines always survive (views stay line-aligned).
    """
    out = list(text)
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "/" and text[i + 1:i + 2] == "/":
            while i < n and text[i] != "\n":
                out[i] = " "
                i += 1
        elif ch == "/" and text[i + 1:i + 2] == "*":
            depth = 0
            while i < n:
                if text[i] == "/" and text[i + 1:i + 2] == "*":
                    depth += 1
                    out[i] = out[i + 1] = " "
                    i += 2
                elif text[i] == "*" and text[i + 1:i + 2] == "/":
                    depth -= 1
                    out[i] = out[i + 1] = " "
                    i += 2
                    if depth == 0:
                        break
                else:
                    if text[i] != "\n":
                        out[i] = " "
                    i += 1
        else:
            span = _literal_span(text, i)
            if span is None:
                i += 1
                continue
            end, is_bytes = span
            if keep == "code" or (keep == "bytes" and is_bytes):
                i = end
                continue
            for j in range(i, end):
                if out[j] != "\n":
                    out[j] = " "
            i = end
    return "".join(out)


def blank_comments(text):
    """Blank line/block comments (nesting); strings stay intact."""
    return _blank(text, "code")


def blank_comments_strings(text):
    """Blank comments and all string/char/byte-string contents (span view)."""
    return _blank(text, "none")


def blank_code_strings(text):
    """Blank comments and plain strings/chars; byte strings stay (code view)."""
    return _blank(text, "bytes")


def _split_top_args(inner):
    """Split a cfg(...) arg list on top-level commas."""
    parts, depth, current = [], 0, []
    for ch in inner:
        if ch == "(":
            depth += 1
            current.append(ch)
        elif ch == ")":
            depth -= 1
            current.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(current))
            current = []
        else:
            current.append(ch)
    parts.append("".join(current))
    return parts


def _cfg_requires_test(attr):
    """Whether an attribute line gates test-only code.

    `cfg(test)` and `cfg(all(..., test, ...))` (with `test` a
    top-level arg, recursively through `all`) build only under test.
    `cfg(any(...))` builds without test and anything under `not(...)`
    is excluded, so neither counts.
    """
    for match in re.finditer(r"cfg\s*\(", attr):
        start = match.start()
        if start > 0 and (attr[start - 1].isalnum() or attr[start - 1] == "_"):
            continue
        depth = 0
        for pos in range(match.end() - 1, len(attr)):
            if attr[pos] == "(":
                depth += 1
            elif attr[pos] == ")":
                depth -= 1
                if depth == 0:
                    if _cfg_expr_requires_test(attr[match.end():pos]):
                        return True
                    break
    return False


def _cfg_expr_requires_test(expr):
    expr = expr.strip()
    if expr == "test":
        return True
    if expr.startswith("all(") and expr.endswith(")"):
        return any(
            _cfg_expr_requires_test(part)
            for part in _split_top_args(expr[4:-1])
        )
    return False


# #: PORTED_ENCLOSING: files whose top-level items may be replaced.
# Def-line skips are only valid for (file, item) pairs with a PORTED
# row (loaded from CALLERS.md section 7); anything else shaped like a
# def is a loud failure.
PORTED_FILES = frozenset({
    "crates/manifest/src/elf.rs",
    "src/discovery/elf_needed.rs",
    "src/discovery/engine.rs",
    "src/fanotify.rs",
    "src/run.rs",
})

# #: CORPUS_TEST: replay test per recorded suite.
CORPUS_TEST = {
    "needed": "r1_needed_matches_recorded_outcomes",
    "interp": "r2_interp_matches_recorded_outcomes",
    "strtab": "r3_strtab_matches_recorded_outcomes",
    "launch": "r4_launch_matches_recorded_outcomes",
    "loader_state": "r5_loader_state_matches_recorded_outcomes",
    "layout": "r6_layout_matches_recorded_outcomes",
}


# #: MUST_SWITCH: kinds that can never be OUT in product code: calls
# to the project's own served ELF entries. Everything else is context
# for case-by-case review: shape/type mentions may be fixture blobs,
# caller pre-checks, macro bodies or independent sniffs (OUT with an
# owner and reason); method calls match any receiver (name collisions
# row OUT); object-parse/memmap2 may map non-ELF bytes (OUT when they
# do — today all live uses are ELF and ride port: or R3).
MUST_SWITCH = frozenset({
    "call:table_bounds_from_header", "call:read_table_bounds",
    "call:read_table_bounds_with", "call:classified_object",
    "call:classified_validated_object", "call:exports_matching_in_object",
    "call:function_starts_in_object",
    "call:read_export_facts", "call:read_export_facts_bounded",
    "call:read_raw_scan_facts_bounded", "call:needed_libraries",
    "call:symbol_file_offset", "call:entry_file_offset",
    "call:exports_matching", "call:is_table_cap_reason",
    "call:is_format_refusal_reason", "call:is_gate_refusal_reason",
    "call:read_elf_needed", "call:read_bounded_interpreter",
    "call:loader_state_address", "call:elf_may_export_entry_points",
    "call:is_elf_launch", "call:read_process_table_layout",
    "call:ElfSnapshot_read", "call:ElfSnapshot_read_with_reader",
    "call:elf_may_export_entry_points_metered", "call:symbol_file_offset_bounded",
    "call:exports_matching_bounded", "call:read_raw_scan_facts_bounded_with_reader",
    "call:ElfSnapshot_read_bounded", "call:ElfSnapshot_read_retained",
    "call:ElfSnapshot_read_capped", "call:ElfSnapshot_read_capped_with_reader",
    "call:is_flood_refusal_reason",
    "call:LoaderView_new", "call:LoaderView_of_object",
})

EXACT_LABELS = frozenset(label for label, _ in EXACT_PATTERNS)
API_KINDS = frozenset(kind for kind, _ in API_PATTERNS)


def repo_root():
    if CHECK_ROOT_OVERRIDE:
        return CHECK_ROOT_OVERRIDE
    out = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        capture_output=True, text=True, check=True,
    )
    return out.stdout.strip()


def rs_files(root):
    found = []
    for base in ("src", "crates"):
        for dirpath, _dirnames, filenames in os.walk(os.path.join(root, base)):
            for name in filenames:
                if name.endswith(".rs"):
                    found.append(os.path.relpath(os.path.join(dirpath, name), root))
    return sorted(found)


def is_test_file(path):
    return any(re.search(pat, path) for pat in TEST_FILE_RES)


def resolve_mod_file(src_dir, current, modname, path_attr):
    """Resolve `mod name;` to its file, following Rust's rules.

    Inside `mod.rs`/`lib.rs`/`main.rs` children sit beside the file;
    inside any other `foo.rs` they sit under `foo/`. A `#[path]`
    attribute wins over both.
    """
    if path_attr:
        return os.path.normpath(os.path.join(os.path.dirname(current), path_attr))
    base = os.path.basename(current)
    if base in ("mod.rs", "lib.rs", "main.rs"):
        moddir = os.path.dirname(current)
    else:
        moddir = os.path.join(os.path.dirname(current), base[:-3])
    sibling = os.path.join(moddir, modname + ".rs")
    nested = os.path.join(moddir, modname, "mod.rs")
    if os.path.exists(os.path.join(src_dir, sibling)):
        return sibling
    return nested


def grep_universe(root, files):
    """Candidate (path, line) hits for every pattern (ERE)."""
    args = ["grep", "-rEn", "--include=*.rs"]
    for _label, pat in list(EXACT_PATTERNS) + list(API_PATTERNS):
        args += ["-e", pat]
    args += ["src", "crates"]
    proc = subprocess.run(args, cwd=root, capture_output=True, text=True)
    if proc.returncode not in (0, 1):
        print(f"FATAL: grep failed: {proc.stderr[:300]}")
        sys.exit(2)
    hits = []
    for line in proc.stdout.split("\n"):
        if not line:
            continue
        path, _, rest = line.partition(":")
        lno, _, _text = rest.partition(":")
        if lno.isdigit():
            hits.append((path, int(lno)))
    return hits


def defined_on_line(masked):
    """Item names defined on this line (items + impl self types)."""
    names = []
    for match in re.finditer(
        r"(?:pub(?:\([^)]*\))?\s+)?(?:async\s+|unsafe\s+|const\s+)?"
        r"(?:fn|struct|enum|const|static|type|trait|union)\s+"
        r"([A-Za-z_][A-Za-z0-9_]*)",
        masked,
    ):
        names.append(match.group(1))
    mimpl = re.match(r"\s*impl(?=[\s<])(?:\s*<[^>]*>)?\s*([A-Za-z_][A-Za-z0-9_:]*)", masked)
    if mimpl:
        names.append(mimpl.group(1).split("::")[-1].split("<")[0])
        mfor = re.search(r"\bfor\s+([A-Za-z_][A-Za-z0-9_:]*)\s*(?:where|\{)", masked)
        if mfor:
            names.append(mfor.group(1).split("::")[-1].split("<")[0])
    return names


def _build_models(root):
    """FileModels plus cfg(test) file-module targets for a root."""
    models = {}
    for path in rs_files(root):
        with open(os.path.join(root, path), encoding="utf-8") as handle:
            models[path] = FileModel(path, handle.read())
    # cfg(test) file-modules mark whole files as test code.
    extra_test_files = set()
    for path, model in models.items():
        for modname, path_attr in model.test_file_mods:
            resolved = resolve_mod_file(root, path, modname, path_attr)
            if resolved in models:
                extra_test_files.add(resolved)
    return models, extra_test_files


def emit_records(root):
    """Emit (path, line, symbol, kind) records + test-hit tallies."""
    models, extra_test_files = _build_models(root)

    def is_test(path, lno):
        if is_test_file(path) or path in extra_test_files:
            return True
        return models[path].is_test_line(lno)

    records = set()
    test_hits = set()  # (path, line) in test code
    inline_test_tally = {}  # path -> count, for product files' test spans
    def_hits = set()  # (path, item) defined on a matching line
    lane_hits = 0
    for path, lno in grep_universe(root, models):
        model = models.get(path)
        if model is None or lno < 1 or lno > len(model.masked_lines):
            continue
        masked = model.masked_lines[lno - 1]
        code = model.code_lines[lno - 1]
        if is_test(path, lno):
            test_hits.add((path, lno))
            if not (is_test_file(path) or path in extra_test_files):
                inline_test_tally[path] = inline_test_tally.get(path, 0) + 1
            continue
        if lno in model.use_lines:
            continue  # imports are noise; use-sites carry rows

        def survives(start, end):
            # A match inside a plain string/char is prose, not code.
            # Byte strings survive (ELF magic lives in them).
            return bool(code[start:end].strip())

        in_lane = path.startswith(LANE_DIR + "/")
        # API matches first (spans win over exact overlaps). A free
        # call pattern never matches a method call: `elf.foo(` is the
        # method kind, not the free kind (path calls `a::foo(` keep
        # the free kind).
        api_matches = []  # (kind, start, end)
        for kind, pat in API_PATTERNS:
            for match in re.finditer(pat, masked):
                if not survives(match.start(), match.end()):
                    continue
                if (
                    kind.startswith("call:")
                    and not kind.startswith("call:m.")
                    and match.start() > 0
                    and masked[match.start() - 1] == "."
                ):
                    continue
                api_matches.append((kind, match.start(), match.end()))
        exact_matches = []
        for label, pat in EXACT_PATTERNS:
            for match in re.finditer(pat, masked):
                span = (match.start(), match.end())
                if any(s < span[1] and e > span[0] for _, s, e in api_matches):
                    continue
                if not survives(span[0], span[1]):
                    continue
                exact_matches.append((f"exact:{label}", span[0], span[1]))
        if not api_matches and not exact_matches:
            continue  # grep hit inside a plain string or comment
        sym = model.enclosing_symbol(lno)
        defined = defined_on_line(code)
        for kind, _s, _e in api_matches + exact_matches:
            item = kind.split(":")[-1]
            if kind.startswith("call:m."):
                item = item[2:]
            if item in defined:
                def_hits.add((path, item, sym))
            elif in_lane and (kind.startswith("call:") or _is_shape(kind)):
                records.add((path, lno, sym, kind + ":self"))
            elif in_lane:
                continue  # lane type mentions are owned by location
            else:
                records.add((path, lno, sym, kind))
        if in_lane and (api_matches or exact_matches):
            lane_hits += 1
    return models, records, test_hits, inline_test_tally, def_hits, extra_test_files


def vendored_copy_proven(root):
    """Whether the lane's vendored owner copy is proven (fail closed).

    `None` when the root has no vendored copy; else the exit status of
    `vendor-owner.py --check` is the proof: its hits are the owner's
    own hits (already rowed at the owner's sites), so they are exempt
    only while the byte proof holds.
    """
    if not os.path.isdir(os.path.join(root, VENDORED_DIR)):
        return None
    proc = subprocess.run(
        [sys.executable, "-I", VENDOR_CHECK, "--check"],
        cwd=root, capture_output=True, text=True,
    )
    if proc.returncode != 0:
        detail = (proc.stdout + proc.stderr).strip().splitlines()
        fail(f"vendored copy unproven: {detail[-1] if detail else proc.returncode}")
        return False
    return True


def load_vendored(root):
    """VENDORED.toml: {source: (module, items-or-None)} (None = whole)."""
    import tomllib

    path = os.path.join(root, LANE_DIR, "VENDORED.toml")
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "rb") as handle:
            spec = tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError) as error:
        fail(f"VENDORED.toml unreadable: {error}")
        return {}
    out = {}
    for entry in spec.get("file", []):
        source, dest = entry.get("source"), entry.get("dest")
        if not isinstance(source, str) or not isinstance(dest, str):
            fail(f"VENDORED.toml: bad file entry {entry!r}")
            continue
        module = os.path.basename(dest)[:-3]
        items = entry.get("items")
        out[source] = (module, frozenset(items) if items else None)
    return out


def load_vendored_dests(root):
    """Crate-relative-to-root paths of the generated owner files."""
    import tomllib

    path = os.path.join(root, LANE_DIR, "VENDORED.toml")
    try:
        with open(path, "rb") as handle:
            spec = tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError) as error:
        fail(f"VENDORED.toml unreadable: {error}")
        return set()
    return {
        f"{LANE_DIR}/{entry['dest']}".replace("//", "/")
        for entry in spec.get("file", [])
        if isinstance(entry.get("dest"), str)
    }


def vendored_covers(vendored, path, sym):
    """The vendored module holding `path`'s item `sym`, else None."""
    entry = vendored.get(path)
    if entry is None:
        return None
    module, items = entry
    if items is None:
        return module
    head = sym.split("::")[0]
    return module if (sym in items or head in items) else None


def _is_shape(kind):
    label = kind.split(":", 1)[1] if kind.startswith("exact:") else None
    if label is None:
        return False
    return label in {
        "elf-magic", "PT_INTERP", "PT_LOAD", "PT_DYNAMIC", "DT_NEEDED",
        "DT_SONAME", "DT_STRTAB", "DT_STRSZ", "ET_DYN", "ET_EXEC",
        "ET_REL", "ET_CORE", "EI_CLASS", "EI_DATA", "EI_VERSION",
        "SHT_DYNSYM", "SHT_DYNAMIC", "SHT_SYMTAB", "SHT_STRTAB",
        "SHT_HASH", "STT_FUNC", "STT_OBJECT", "STT_GNU_IFUNC",
        "sh_addr", "sh_offset", "sh_size", "sh_link", "sh_info",
        "sh_type", "sh_name", "st_value", "st_size", "st_name",
        "st_info", "p_vaddr", "p_filesz", "p_memsz", "p_offset",
        "object-path", "memmap-use",
    }


def split_cells(line):
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def crate_item_index(root):
    """Lane items: (all_items, pub_items).

    all covers every fn/struct/enum/const/static/type plus impl
    assoc fns (for `:self` rows, which cite their own enclosing
    item). pub covers only fully-`pub` items (for real switch
    targets, which external callers must reach).
    """
    all_items, pub_items = set(), set()
    srcdir = os.path.join(root, CRATE_SRC)
    for name in sorted(os.listdir(srcdir)):
        if not name.endswith(".rs"):
            continue
        module = name[:-3]
        raw = open(os.path.join(srcdir, name), encoding="utf-8").read()
        # Span view: doc comments and strings never mint items.
        text = blank_comments_strings(raw)
        for match in re.finditer(
            r"(pub(?:\([^)]*\))?)?\s*(?:fn|struct|enum|const|static|type|trait|union)"
            r"\s+([A-Za-z_][A-Za-z0-9_]*)",
            text,
        ):
            vis, item = match.group(1), match.group(2)
            all_items.add((module, item))
            if vis == "pub":
                pub_items.add((module, item))
        # A `pub use` re-export is a public item of the re-exporting
        # module (the facade serves the vendored owner's types).
        for match in re.finditer(r"(?m)^pub use [A-Za-z0-9_:]+::(?:\{([^}]*)\}|([A-Za-z_][A-Za-z0-9_]*));", text):
            names = match.group(1) or match.group(2)
            for name in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", names):
                all_items.add((module, name))
                pub_items.add((module, name))
    # Associated items: Type::assoc per impl block (generics allowed).
    impl_rx = re.compile(
        r"impl(?=[\s<])(?:\s*<[^>]*>)?\s*([A-Za-z_][A-Za-z0-9_]*)"
        r"\s*(?:<[^>]*>)?\s*\{(.*?)\n\}",
        re.DOTALL,
    )
    for name in sorted(os.listdir(srcdir)):
        if not name.endswith(".rs"):
            continue
        module = name[:-3]
        raw = open(os.path.join(srcdir, name), encoding="utf-8").read()
        text = blank_comments_strings(raw)
        for block in impl_rx.finditer(text):
            typ, body = block.group(1), block.group(2)
            all_items.add((module, typ))
            if re.search(rf"pub\s+(?:struct|enum)\s+{re.escape(typ)}\b", text):
                pub_items.add((module, typ))
            for match in re.finditer(
                r"(pub(?:\([^)]*\))?)?\s*fn\s+([A-Za-z_][A-Za-z0-9_]*)", body
            ):
                vis, assoc = match.group(1), match.group(2)
                all_items.add((module, typ, assoc))
                if vis == "pub":
                    pub_items.add((module, typ, assoc))
    return all_items, pub_items


def find_test(root, test):
    """Locate a test fn: (path, body, ignored) or None."""
    for base in (os.path.join(root, CRATE_SRC), os.path.join(root, CRATE_DIR_TESTS)):
        if not os.path.isdir(base):
            continue
        for dirpath, _dns, filenames in os.walk(base):
            for name in sorted(filenames):
                if not name.endswith(".rs"):
                    continue
                path = os.path.join(dirpath, name)
                text = open(path, encoding="utf-8").read()
                for match in re.finditer(
                    r"fn\s+" + re.escape(test) + r"\s*\(", text
                ):
                    start = match.start()
                    head = text[max(0, start - 400):start]
                    if "#[test]" not in head:
                        continue
                    ignored = "#[ignore" in head
                    # Body: bracket-match from the first { after the match.
                    rest = text[match.end():]
                    brace = rest.find("{")
                    if brace < 0:
                        continue
                    depth, idx = 0, brace
                    while idx < len(rest):
                        if rest[idx] == "{":
                            depth += 1
                        elif rest[idx] == "}":
                            depth -= 1
                            if depth == 0:
                                break
                        idx += 1
                    body = rest[brace:idx + 1]
                    return os.path.relpath(path, root), body, ignored
    return None


CRATE_DIR_TESTS = f"{LANE_DIR}/tests"


def load_mirror_keys(root):
    """{(old_file, item)} from the lane MIRRORS.toml (justification only).

    A §7 row naming a pattern-free replaced item (no def-hit, no
    port-ref) is still legitimate when the mirror contract rows the
    same key: mirror-check independently proves the old item exists
    (`missing-item` fails), so the pair cannot smuggle a junk claim.
    Leading `::` (exact top-level match) is normalized away.
    """
    import tomllib

    try:
        with open(os.path.join(root, MIRRORS), "rb") as handle:
            data = tomllib.load(handle)
    except OSError:
        return set()
    keys = set()
    rows = data.get("mirrors", [])
    if not isinstance(rows, list):
        return set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        old_file, item = row.get("old_file"), row.get("item")
        if isinstance(old_file, str) and isinstance(item, str):
            if item.startswith("::"):
                item = item[2:]
            keys.add((old_file, item))
    return keys


def parse_ported(callers_text):
    """PORTED section: {(old_file, item): crate_target}."""
    mapping = {}
    section = 0
    for rowno, line in enumerate(callers_text.split("\n"), start=1):
        msect = re.match(r"## (\d+)\.", line)
        if msect:
            section = int(msect.group(1))
            continue
        if section != PORTED_SECTION or not line.startswith("|"):
            continue
        cells = split_cells(line)
        if len(cells) < 3 or cells[0].lower() == "site" or set(cells[0]) <= set("-: "):
            continue
        spans = re.findall(r"`([^`]+)`", cells[0])
        if not spans:
            fail(f"CALLERS.md:{rowno}: PORTED row without markers")
            continue
        names = [s for s in spans if not (":" in s and s.rsplit(":", 1)[1].isdigit())]
        disps = re.findall(r"`([^`]+)`", cells[2]) if len(cells) > 2 else []
        if not cells[2].startswith("PORTED"):
            fail(f"CALLERS.md:{rowno}: section 7 rows must be PORTED")
            continue
        if not disps:
            fail(f"CALLERS.md:{rowno}: PORTED row without `target`")
            continue
        target = disps[0]
        markers = [s for s in spans if ":" in s and s.rsplit(":", 1)[1].isdigit()]
        if not markers or not names:
            fail(f"CALLERS.md:{rowno}: PORTED row needs a marker and a name")
            continue
        old_file = markers[0].rsplit(":", 1)[0]
        for item in names:
            if (old_file, item) in mapping:
                fail(f"CALLERS.md:{rowno}: duplicate PORTED {(old_file, item)}")
            mapping[(old_file, item)] = target
    return mapping


def parse_site_rows(callers_text):
    """Site rows from inventory sections + TEST blankets + PORTED map."""
    site_rows = []  # (path, line, symbol, kind, target, testcell, disp, rowno)
    test_pats = []
    section = 0
    for rowno, line in enumerate(callers_text.split("\n"), start=1):
        msect = re.match(r"## (\d+)\.", line)
        if msect:
            section = int(msect.group(1))
            continue
        if section not in INVENTORY_SECTIONS or not line.startswith("|"):
            continue
        cells = split_cells(line)
        if len(cells) < 3 or cells[0].lower() == "site" or set(cells[0]) <= set("-: "):
            continue
        first_spans = re.findall(r"`([^`]+)`", cells[0])
        if not first_spans:
            fail(f"CALLERS.md:{rowno}: no machine site marker in first cell")
            continue
        has_site = any(":" in s and s.rsplit(":", 1)[1].isdigit() for s in first_spans)
        if not has_site:
            if len(cells) != 3:
                fail(f"CALLERS.md:{rowno}: blanket row needs exactly 3 cells")
                continue
            disp = cells[-1].split()[0].rstrip(":,;") if cells[-1].split() else ""
            if disp != "TEST":
                fail(f"CALLERS.md:{rowno}: non-site row needs TEST disposition")
                continue
            for mark in first_spans:
                if not re.match(r"^(?:src|crates|tests)/\S+$", mark) and "*" not in mark:
                    fail(f"CALLERS.md:{rowno}: bad blanket marker {mark!r}")
                    continue
                test_pats.append(mark)
            continue
        if len(cells) != 7:
            fail(f"CALLERS.md:{rowno}: site row needs exactly 7 cells, has {len(cells)}")
            continue
        site_spans = re.findall(r"`([^`]+)`", cells[0])
        if len(site_spans) != 1 or cells[0].strip() != f"`{site_spans[0]}`":
            fail(f"CALLERS.md:{rowno}: site cell must be exactly one `path:line` marker")
            continue
        mark = site_spans[0]
        if mark.count(":") < 1 or not mark.rsplit(":", 1)[1].isdigit():
            fail(f"CALLERS.md:{rowno}: bad site marker {mark!r}")
            continue
        path, lno = mark.rsplit(":", 1)
        if not re.match(r"^(?:src|crates|tests)/[^*?\s]+$", path):
            fail(f"CALLERS.md:{rowno}: bad path in marker {mark!r}")
            continue
        sym_spans = re.findall(r"`([^`]+)`", cells[1])
        if len(sym_spans) != 1 or cells[1].strip() != f"`{sym_spans[0]}`":
            fail(f"CALLERS.md:{rowno}: symbol cell must be exactly one `symbol` marker")
            continue
        sym = sym_spans[0]
        if sym != "<top>" and not re.match(r"^[A-Za-z_][A-Za-z0-9_]*(::[A-Za-z_][A-Za-z0-9_]*)*$", sym):
            fail(f"CALLERS.md:{rowno}: bad symbol {sym!r}")
            continue
        kind_spans = re.findall(r"`([^`]+)`", cells[2])
        if len(kind_spans) != 1 or cells[2].strip() != f"`{kind_spans[0]}`":
            fail(f"CALLERS.md:{rowno}: kind cell must be exactly one `kind` marker")
            continue
        kind = kind_spans[0]
        if not re.match(r"^(exact:[A-Za-z0-9_.-]+|call:(m\.)?[A-Za-z0-9_.-]+)(:self)?$", kind):
            fail(f"CALLERS.md:{rowno}: bad kind {kind!r}")
            continue
        disp = cells[5].strip()
        if disp not in DISPOSITIONS:
            fail(f"CALLERS.md:{rowno}: disposition cell must be IN or OUT, has {cells[5][:40]!r}")
            continue
        site_rows.append((path, int(lno), sym, kind, cells[3].strip(), cells[4].strip(), disp, rowno))
    return site_rows, test_pats


def anchor_sites(models, needle):
    """(path, line) of every non-lane line holding `needle`, sorted."""
    sites = []
    for path, model in sorted(models.items()):
        if path.startswith(LANE_DIR + "/"):
            continue
        for index, line in enumerate(model.raw_lines):
            if needle in line:
                sites.append((path, index + 1))
    return sites


def check_item_anchors(root, models, ported):
    """Every MIRRORS.toml row and every PORTED row resolves by item.

    A row whose file is missing, or does not hold the named item
    (`Type::method`, `::free`, or a bare free item), fails closed:
    a stale anchor never passes on a moved or deleted item.
    """
    import tomllib

    try:
        with open(os.path.join(root, MIRRORS), "rb") as handle:
            rows = tomllib.load(handle).get("mirrors", [])
    except (OSError, tomllib.TOMLDecodeError) as error:
        fail(f"MIRRORS.toml unreadable: {error}")
        return
    if not isinstance(rows, list) or not rows:
        fail("MIRRORS.toml has no [[mirrors]] rows")
        return
    identity = {}  # (old_file, short name) -> full mirror item
    for index, row in enumerate(rows, start=1):
        old_file = row.get("old_file") if isinstance(row, dict) else None
        item = row.get("item") if isinstance(row, dict) else None
        if not isinstance(old_file, str) or not isinstance(item, str):
            fail(f"MIRRORS.toml row {index}: old_file and item must be strings")
            continue
        identity.setdefault((old_file, item.split("::")[-1]), set()).add(item)
        model = models.get(old_file)
        if model is None:
            fail(f"MIRRORS.toml row {index}: no file {old_file} for {item}")
        elif not model.holds_item(item):
            fail(f"MIRRORS.toml row {index}: {old_file} does not hold item {item!r}")
    for (path, item), _target in sorted(ported.items()):
        # A PORTED short name (`read_process_table_layout`) resolves
        # through its same-file mirror row's full identity
        # (`Engine::read_process_table_layout`), never by suffix: a
        # same-named method of another type must not stand in for it.
        candidates = identity.get((path, item.split("::")[-1]), set())
        if item in candidates or f"::{item}" in candidates:
            full = item if item in candidates else f"::{item}"
        elif len(candidates) == 1:
            full = next(iter(candidates))
        elif candidates:
            fail(f"PORTED {path} {item}: ambiguous mirror identity {sorted(candidates)}")
            continue
        else:
            full = item
        model = models.get(path)
        if model is None:
            fail(f"PORTED {path} {item}: no such file")
        elif not model.holds_item(full):
            fail(f"PORTED {path} does not hold item {full!r}")


def check_reexports(root, vendored_spec=None):
    """No `pub use` re-export may smuggle ELF vocabulary (staleness).

    The owner's own module facade (`pub use` lines of a whole-file
    vendored source) moves with the proven vendored copy.
    """
    whole = {
        source for source, (_module, items) in (vendored_spec or {}).items()
        if items is None
    }
    args = ["grep", "-rEn", "--include=*.rs", r"pub\s+use\b", "src", "crates"]
    proc = subprocess.run(args, cwd=root, capture_output=True, text=True)
    if proc.returncode not in (0, 1):
        fail("re-export grep failed")
        return
    # NOTE: no LinuxLayout (application layout vocabulary, not an
    # ELF-reader signal; see the EXACT_PATTERNS note).
    # Each term must start a word: `self::`, `first_` and `OPT_` are
    # not ELF vocabulary (`elf` inside `self` was a false positive).
    vocab = re.compile(
        r"(?<![A-Za-z0-9])(?:elf|Elf|ELF|object::|memmap2|goblin|"
        r"PT_|DT_|ET_|EI_|SHT_|STT_|e_ph|e_sh|sh_|st_|p_vaddr|p_filesz|p_memsz)"
    )
    for line in proc.stdout.split("\n"):
        if not line or ".rs-" in line:
            continue
        path, _, rest = line.partition(":")
        if path.startswith(LANE_DIR + "/") or path in whole:
            continue
        if vocab.search(rest):
            fail(f"ELF re-export needs a row: {line[:160]}")


def _old_name(base_kind, sym):
    """The old-side name a row's linkage is authorized against.

    Shape rows name their enclosing item; method-call kinds drop the
    `m.` receiver marker; associated-call kinds (`Type_name`) drop the
    receiver type, so `call:ElfSnapshot_read` links as `read`.
    """
    if base_kind.startswith("exact:"):
        return sym.split("::")[-1]
    old = base_kind.split(":")[-1]
    if old.startswith("m."):
        return old[2:]
    if old.startswith("ElfSnapshot_"):
        return old[len("ElfSnapshot_"):]
    return old


def main(argv):
    emit_only = "--emit-records" in argv
    self_test = "--self-test" in argv
    if self_test:
        return run_self_tests()
    root = repo_root()
    models, records, test_hits, inline_tally, def_hits, extra_test_files = (
        emit_records(root)
    )
    vendored = vendored_copy_proven(root)
    vendored_spec = load_vendored(root) if vendored else {}
    if vendored:
        # Only the files vendor-owner.py proved (VENDORED.toml dests)
        # are exempt; anything else under src/owner/ stays a hit that
        # needs a row (the proof also refuses such a file outright).
        proven = load_vendored_dests(root)
        exempt = {r for r in records if r[0] in proven}
        exempt_defs = {d for d in def_hits if d[0] in proven}
        records -= exempt
        def_hits = def_hits - exempt_defs
        print(
            f"vendored copy exempt: {len(exempt)} records, {len(exempt_defs)} defs "
            "(vendor-owner --check ok)",
            file=sys.stderr,
        )
    print(f"records: {len(records)} hit records", file=sys.stderr)
    if emit_only:
        for path, lno, sym, kind in sorted(records):
            print(f"{path}\t{lno}\t{sym}\t{kind}")
        print(f"# {len(records)} records", file=sys.stderr)
        return 0

    try:
        with open(os.path.join(root, CALLERS), encoding="utf-8") as handle:
            callers_text = handle.read()
    except OSError:
        print(f"FATAL: cannot read {CALLERS}")
        return 2
    mbase = re.search(r"Base:\s*`([0-9a-f]{7,40})`", callers_text)
    base = mbase.group(1) if mbase else None
    print(f"base: {base or 'UNPARSED'}")
    if base != BASE_WANT:
        fail(f"CALLERS.md Base must be `{BASE_WANT}`")
    status = subprocess.run(
        ["git", "status", "--porcelain"], cwd=root, capture_output=True, text=True
    )
    outside = [
        line for line in status.stdout.splitlines()
        if line and not line[3:].startswith(LANE_DIR + "/")
    ]
    outside = [line for line in outside if line[3:] not in ("Cargo.toml", "Cargo.lock")]
    if outside:
        fail(f"worktree dirt outside {LANE_DIR}/ breaks base-pinning: {outside[:5]}")
    else:
        print("hygiene: worktree matches base outside lane")

    site_rows, test_pats = parse_site_rows(callers_text)
    ported = parse_ported(callers_text)
    crate_all, crate_pub = crate_item_index(root)

    # Disposition hygiene: no table cell outside disposition/PORTED
    # cells may lead with a disposition word (mirror-check scans
    # every table row for them).
    section = 0
    for rowno, line in enumerate(callers_text.split("\n"), start=1):
        msect = re.match(r"## (\d+)\.", line)
        if msect:
            section = int(msect.group(1))
            continue
        if not line.startswith("|") or section == PORTED_SECTION:
            continue
        cells = split_cells(line)
        for idx, cell in enumerate(cells):
            first = cell.split()[0].rstrip(":,;") if cell.split() else ""
            is_disp_cell = section in INVENTORY_SECTIONS and len(cells) == 7 and idx == 5
            if first in DISPOSITION_WORDS and not is_disp_cell:
                # TEST blankets legitimately end with TEST.
                if not (len(cells) == 3 and idx == 2 and first == "TEST"):
                    fail(f"CALLERS.md:{rowno}: disposition-leading cell outside disp cell: {first}")

    # Row validations.
    row_keys = set()
    port_refs = set()  # (path, short) cited by `port:` cells
    for path, lno, sym, kind, tcell, testcell, disp, rowno in site_rows:
        key = (path, lno, sym, kind)
        if key in row_keys:
            fail(f"CALLERS.md:{rowno}: duplicate row {key}")
        row_keys.add(key)
        model = models.get(path)
        if model is None:
            fail(f"CALLERS.md:{rowno}: unknown file {path}")
            continue
        # Item identity, not line: the `path:line` cell is a hint
        # (ruling R1); the row's file must hold its symbol, or the row
        # names a file without the item and fails closed.
        if sym not in model.held_symbols():
            fail(f"CALLERS.md:{rowno}: {path} does not hold item {sym!r}")
        base_kind = kind[:-5] if kind.endswith(":self") else kind
        is_self = kind.endswith(":self")
        if is_self and not path.startswith(LANE_DIR + "/"):
            fail(f"CALLERS.md:{rowno}: :self kind outside lane")
        if not is_self and path.startswith(LANE_DIR + "/"):
            fail(f"CALLERS.md:{rowno}: lane row needs :self kind")
        if disp == "IN" and testcell.startswith("`vendor:"):
            # A site inside a re-extracted owner item: it moves into the
            # crate verbatim (src/owner/<module>.rs), proven byte for
            # byte by vendor-owner.py --check.
            module = testcell[8:-1] if testcell.endswith("`") else None
            covered = vendored_covers(vendored_spec, path, sym)
            # An unproven copy loads no spec, so nothing is covered.
            if module is None or covered is None or module != covered:
                fail(f"CALLERS.md:{rowno}: {path} {sym} is not vendored as {testcell}")
            elif tcell != f"`owner::{module}`":
                fail(f"CALLERS.md:{rowno}: vendor row target must be `owner::{module}`")
            continue
        if disp == "IN":
            tspans = re.findall(r"`([^`]+)`", tcell)
            if len(tspans) != 1 or tcell != f"`{tspans[0]}`":
                fail(f"CALLERS.md:{rowno}: IN row needs exactly one `target`")
                continue
            target = tspans[0]
            parts = target.split("::")
            # `:self` rows cite their own enclosing item (any
            # visibility); real switch targets must be `pub`.
            pool = crate_all if is_self else crate_pub
            if len(parts) == 2:
                resolved = (parts[0], parts[1]) in pool
            elif len(parts) == 3:
                resolved = (parts[0], parts[1], parts[2]) in pool
            else:
                resolved = False
            if not resolved:
                scope = "crate" if is_self else "crate public surface"
                fail(f"CALLERS.md:{rowno}: target {target!r} not in {scope}")
                continue
            short = parts[-1]
            if testcell == "-":
                kind2 = base_kind
                allowed = KIND_R3.get(kind2, set())
                if target not in allowed and not is_self:
                    fail(
                        f"CALLERS.md:{rowno}: IN row without test linkage "
                        f"needs R3 ({kind2} -> {target})"
                    )
            elif testcell.startswith("`test:") and testcell.endswith("`"):
                test = testcell[6:-1]
                pairs = TABLE.get(test)
                if pairs is None:
                    fail(f"CALLERS.md:{rowno}: unknown linkage test {test!r}")
                    continue
                old = _old_name(base_kind, sym)
                if (old, short) not in pairs:
                    fail(
                        f"CALLERS.md:{rowno}: ({old}, {short}) "
                        f"not authorized by {test}"
                    )
                    continue
                found = find_test(root, test)
                if found is None:
                    fail(f"CALLERS.md:{rowno}: test {test!r} not found")
                    continue
                _tpath, body, ignored = found
                if ignored:
                    fail(f"CALLERS.md:{rowno}: test {test!r} is ignored")
                if old not in body or short not in body:
                    fail(f"CALLERS.md:{rowno}: test {test!r} must reference {old} + {short}")
            elif testcell.startswith("`corpus:") and testcell.endswith("`"):
                inner = testcell[8:-1]
                if ":" not in inner:
                    fail(f"CALLERS.md:{rowno}: bad corpus cell {testcell!r}")
                    continue
                suite, test = inner.split(":", 1)
                if CORPUS_TEST.get(suite) != test:
                    fail(f"CALLERS.md:{rowno}: {suite} replays in {CORPUS_TEST.get(suite)}")
                    continue
                corpus = os.path.join(root, LANE_DIR, "tests", "corpus", f"{suite}.txt")
                if not os.path.exists(corpus):
                    fail(f"CALLERS.md:{rowno}: missing corpus {suite}.txt")
                    continue
                lines = [ln for ln in open(corpus, encoding="utf-8") if ln.startswith("ORACLE|")]
                if not lines:
                    fail(f"CALLERS.md:{rowno}: empty corpus {suite}.txt")
                old = _old_name(base_kind, sym)
                shim_hit = False
                oradir = os.path.join(root, LANE_DIR, "oracle", "src")
                for name in sorted(os.listdir(oradir)):
                    if name.endswith(".rs") and old in open(os.path.join(oradir, name), encoding="utf-8").read():
                        shim_hit = True
                if not shim_hit:
                    fail(f"CALLERS.md:{rowno}: no oracle shim mentions {old}")
                found = find_test(root, test)
                if found is None:
                    fail(f"CALLERS.md:{rowno}: test {test!r} not found")
                    continue
                _tpath, body, ignored = found
                if ignored:
                    fail(f"CALLERS.md:{rowno}: test {test!r} is ignored")
                if f'"{suite}"' not in body:
                    fail(f"CALLERS.md:{rowno}: test {test!r} must load corpus {suite}")
            elif testcell.startswith("`port:") and testcell.endswith("`"):
                item = testcell[6:-1]
                enclosing = sym.split("::")[-1]
                if enclosing != item:
                    fail(f"CALLERS.md:{rowno}: port:{item} != enclosing {sym}")
                    continue
                if (path, item) not in {(p, i.split("::")[-1]) for p, i in ported} \
                        and (path, sym) not in ported:
                    fail(f"CALLERS.md:{rowno}: enclosing {sym} has no PORTED row")
                    continue
                want = ported.get((path, sym)) or next(
                    (t for (p, i), t in ported.items() if p == path and i.split("::")[-1] == item),
                    None,
                )
                if want is None or target != want.strip("`"):
                    fail(f"CALLERS.md:{rowno}: port target must equal PORTED target {want}")
                else:
                    port_refs.add((path, item))
            else:
                fail(f"CALLERS.md:{rowno}: bad test cell {testcell!r}")
        elif disp == "OUT":
            if tcell.startswith("`"):
                fail(f"CALLERS.md:{rowno}: OUT row names a bare owner, not a target")
                continue
            words = tcell.split(None, 1)
            owner = words[0].rstrip(":,;") if words else ""
            if owner not in OWNERS:
                fail(f"CALLERS.md:{rowno}: OUT owner {owner!r} not in {sorted(OWNERS)}")
                continue
            reason = words[1].strip() if len(words) > 1 else ""
            if not reason:
                fail(f"CALLERS.md:{rowno}: OUT row needs a non-empty reason")
            if testcell != "-":
                fail(f"CALLERS.md:{rowno}: OUT row test cell must be `-`")
            if base_kind in MUST_SWITCH:
                fail(f"CALLERS.md:{rowno}: {base_kind} must switch (MUST_SWITCH)")
        else:
            fail(f"CALLERS.md:{rowno}: bad disposition {disp!r}")

    # Def-line skips need PORTED rows; PORTED rows need a def-hit
    # or a `port:` citation (no stale PORTED claims). A nested def
    # (a const or helper inside a ported item) moves with its parent:
    # the parent's PORTED row covers it (mirror-check cannot index
    # fn-local items, so they must not have rows of their own).
    ported_shorts = {(p, i.split("::")[-1]) for p, i in ported}
    for path, item, sym in sorted(def_hits):
        if (path, item) in ported_shorts or (path, item) in ported:
            continue
        if vendored_covers(vendored_spec, path, sym if sym != "<top>" else item):
            continue  # the def moves with the vendored copy
        parent = sym.split("::")[-1]
        if (path, parent) in ported_shorts or (path, sym) in ported:
            continue
        # Lane-internal defs (SELF scope) need no PORTED row.
        if not path.startswith(LANE_DIR + "/"):
            fail(f"def {path}:{item} skipped without a PORTED row")
    def_pairs = {(p, i) for p, i, _s in def_hits}
    mirror_keys = load_mirror_keys(root)
    for path, item in sorted(ported):
        short = item.split("::")[-1]
        if (path, short) not in def_pairs and (path, short) not in port_refs \
                and (path, item) not in mirror_keys:
            fail(
                f"stale PORTED {(path, item)}: no def-hit, `port:` "
                "citation, or mirror row"
            )

    # TEST blankets: every test file with hits needs one; stale fail.
    # cfg-gated file modules count as test files even without a
    # test-shaped name; product files with inline spans stay exempt.
    hit_files = {
        path for path, _lno in test_hits
        if is_test_file(path) or path in extra_test_files
    }
    for path in sorted(hit_files):
        if not any(fnmatch.fnmatch(path, pat) or path == pat for pat in test_pats):
            fail(f"test file {path} has hits but no TEST blanket")
    for pat in test_pats:
        if "*" in pat or "?" in pat:
            covered = [p for p in hit_files if fnmatch.fnmatch(p, pat)]
        else:
            covered = [pat] if pat in hit_files else []
        if not covered:
            fail(f"stale TEST blanket {pat}")
    for path, count in sorted(inline_tally.items()):
        print(f"inline test spans exempt in {path}: {count} hits")

    # Strict multiset equality both ways, keyed by item identity
    # (file, enclosing item, kind): line moves inside a file never
    # turn a row red, while a lost, added or relocated site does.
    emitted = collections.Counter((p, s, k) for p, _l, s, k in records)
    rowed = collections.Counter(
        (p, s, k) for p, _l, s, k, _t, _tc, _d, _r in site_rows
    )
    for key, count in sorted((emitted - rowed).items()):
        fail(f"missing row for record {key} x{count}")
    for key, count in sorted((rowed - emitted).items()):
        fail(f"row without record {key} x{count}")

    # Mirror and PORTED rows name the file that holds the item today.
    check_item_anchors(root, models, ported)

    # Re-export staleness + pattern coverage + pattern fire.
    check_reexports(root, vendored_spec)
    _check_pattern_coverage(root)
    if CHECK_ROOT_OVERRIDE is None:
        _check_pattern_fires(models, extra_test_files)

    if FAILURES:
        print(f"check-callers: {len(FAILURES)} failures", file=sys.stderr)
        return 1
    print(f"check-callers: green ({len(rowed)} rows, {len(test_pats)} blankets)")
    return 0


def _check_pattern_coverage(root):
    """Every object::/memmap2::/goblin mention is covered by a record.

    Catches emission bugs (a mention the patterns should have caught
    but did not produce a record for).
    """
    args = ["grep", "-rEn", "--include=*.rs", "-e",
            r"\bobject::", "-e", r"\bmemmap2::", "-e", r"\bgoblin::",
            "src", "crates"]
    proc = subprocess.run(args, cwd=root, capture_output=True, text=True)
    if proc.returncode not in (0, 1):
        fail("coverage grep failed")
        return
    models = {}
    for line in proc.stdout.split("\n"):
        if not line:
            continue
        path, _, rest = line.partition(":")
        lno, _, _text = rest.partition(":")
        if not lno.isdigit():
            continue
        lno = int(lno)
        if path not in models:
            with open(os.path.join(root, path), encoding="utf-8") as handle:
                models[path] = FileModel(path, handle.read())
        model = models[path]
        if lno < 1 or lno > len(model.masked_lines):
            continue
        masked = model.masked_lines[lno - 1]
        code = model.code_lines[lno - 1]
        # Test lines, use lines, comments and prose strings are covered
        # by design.
        if model.is_test_line(lno) or is_test_file(path):
            continue
        if lno in model.use_lines:
            continue
        mention = re.search(r"\b(object|memmap2|goblin)::", masked)
        if mention is None or not code[mention.start():mention.end()].strip():
            continue  # grep hit inside a comment or plain string
        # A covered line has an API or exact record; re-derive cheaply.
        covered = False
        for _kind, pat in API_PATTERNS:
            for match in re.finditer(pat, masked):
                if code[match.start():match.end()].strip():
                    covered = True
        for _label, pat in EXACT_PATTERNS:
            for match in re.finditer(pat, masked):
                if code[match.start():match.end()].strip():
                    covered = True
        if not covered:
            fail(f"uncovered API mention {path}:{lno}")


def _check_pattern_fires(models, extra_test_files):
    """Every pattern fires on a live line, unless ZERO_OK listed.

    A live line is non-test, not a `use` line, and the match must
    survive in the code view (not a comment or prose string); def
    lines count (a def-hit is a live fire). A pattern firing only in
    tests, comments or prose is stale or a tripwire: it needs a
    ZERO_OK entry, not a silent pass.
    """
    fired = set()
    compiled = [(("exact", label), re.compile(pat)) for label, pat in EXACT_PATTERNS]
    compiled += [(("api", kind), re.compile(pat)) for kind, pat in API_PATTERNS]
    for path, model in models.items():
        path_is_test = is_test_file(path) or path in extra_test_files
        for idx, masked in enumerate(model.masked_lines):
            lno = idx + 1
            if path_is_test or model.is_test_line(lno) or lno in model.use_lines:
                continue
            code = model.code_lines[idx]
            for key, rx in compiled:
                if key in fired:
                    continue
                for match in rx.finditer(masked):
                    if code[match.start():match.end()].strip():
                        fired.add(key)
                        break
    for label, _pat in EXACT_PATTERNS:
        if ("exact", label) not in fired and label not in ZERO_OK:
            fail(f"pattern exact:{label} never fires live (stale or ZERO_OK?)")
    for kind, _pat in API_PATTERNS:
        if ("api", kind) not in fired and kind not in ZERO_OK:
            fail(f"pattern {kind} never fires live (stale or ZERO_OK?)")


def _sample_for_exact(label):
    """A probe line the exact pattern for `label` must match."""
    special = {
        "elf-magic": 'if &header[..4] != b"\\x7fELF" {',
        "object-path": "let file = object::File::parse(&bytes)?;",
        "memmap-use": "let map = memmap2::Mmap::map(&file)?;",
        "goblin-use": "let elf = goblin::elf::Elf::parse(&bytes)?;",
    }
    if label in special:
        return special[label]
    return f"let probe = {label}; // tripwire spelling"


def _sample_for_api(kind):
    """A probe line the API pattern for `kind` must match."""
    special = {
        "call:object-parse": "let file = object::File::parse(&bytes)?;",
        "call:memmap": "let map = memmap2::Mmap::map(&file)?;",
        "call:ElfSnapshot_read": "let snap = ElfSnapshot::read(&file)?;",
        "call:ElfSnapshot_read_with_reader":
            "let snap = ElfSnapshot::read_with_reader(&file, reader)?;",
        "call:ElfSnapshot_read_bounded":
            "let snap = ElfSnapshot::read_bounded(&file, meter)?;",
        "call:ElfSnapshot_read_retained": "let snap = ElfSnapshot::read_retained(&file)?;",
        "call:ElfSnapshot_read_capped": "let snap = ElfSnapshot::read_capped(&file, cap)?;",
        "call:ElfSnapshot_read_capped_with_reader":
            "let snap = ElfSnapshot::read_capped_with_reader(&file, cap, reader)?;",
        "call:LoaderView_new": "let loader = LoaderView::new(loads);",
        "call:LoaderView_of_object": "let loader = LoaderView::of_object(&object);",
    }
    if kind in special:
        return special[kind]
    name = kind.split(":")[-1]
    if name.startswith("m."):
        return f"let probe = receiver.{name[2:]}(args); // tripwire spelling"
    return f"let probe = {name}(args); // tripwire spelling"


def run_self_tests():
    """Pattern unit tests + fixture end-to-end (green + reds)."""
    import tempfile

    failures = []

    def check(condition, message):
        print(("PASS " if condition else "FAIL ") + message)
        if not condition:
            failures.append(message)

    # 1. Every pattern compiles in ERE (grep) and Python re.
    for label, pat in list(EXACT_PATTERNS) + list(API_PATTERNS):
        try:
            re.compile(pat)
            py_ok = True
        except re.error:
            py_ok = False
        proc = subprocess.run(
            ["grep", "-E", pat, "/dev/null"], capture_output=True, text=True
        )
        check(py_ok and proc.returncode != 2, f"pattern compiles: {pat[:44]}")

    # 2. Positive/negative samples per family, plus one positive
    # sample for EVERY pattern (a typo'd pattern must fail loudly,
    # especially the ZERO_OK tripwires that never fire live).
    samples = [
        ("\\\\x7fELF", 'if &header[..4] != b"\\x7fELF" {', True),
        ("\\\\x7fELF", 'let x = "x7fELF";', False),
        ("\\bPT_INTERP\\b", "segment.p_type(endian) == object::elf::PT_INTERP", True),
        ("\\bDT_NEEDED\\b", "if entry.tag != object::elf::DT_NEEDED {", True),
        ("\\bElfAbi\\b", "fn abi(&self) -> ElfAbi {", True),
        ("\\bread_export_facts\\s*\\(", "read_export_facts(&file, wanted)?", True),
        ("\\bread_export_facts\\s*\\(", "read_export_facts_budgeted(&file)?", False),
        ("\\.\\s*defined_symbol\\s*\\(", "snapshot.defined_symbol(name)?", True),
        ("\\.\\s*defined_symbol\\s*\\(", "defined_symbol_virtual_address(x)?", False),
        ("\\bElfSnapshot::read\\s*\\(", "let s = ElfSnapshot::read(&file)?;", True),
        ("\\bElfSnapshot::read\\s*\\(", "let s = ElfSnapshot::read_with_reader(&f, r)?;", False),
        ("\\bElfSnapshot::read\\s*\\(", "let s = FileSnapshot::read(&file)?;", False),
        ("\\bElfSnapshot::read_with_reader\\s*\\(", "ElfSnapshot::read_with_reader(&f, r)?;", True),
        ("\\bobject::", "object::File::parse(data)?", True),
        ("\\bgoblin::", "goblin::elf::Elf::parse(&bytes)?", True),
    ]
    for pat, sample, want in samples:
        check(bool(re.search(pat, sample)) == want, f"sample {pat[:24]!r} -> {want}")
    for label, pat in EXACT_PATTERNS:
        probe = _sample_for_exact(label)
        check(
            bool(re.search(pat, probe)),
            f"tripwire spelling: exact:{label}",
        )
    for kind, pat in API_PATTERNS:
        probe = _sample_for_api(kind)
        check(
            bool(re.search(pat, probe)),
            f"tripwire spelling: {kind}",
        )
    # 2a. Old-side names: associated-call kinds drop the receiver type.
    check(_old_name("call:ElfSnapshot_read", "x") == "read", "old strips type")
    check(
        _old_name("call:ElfSnapshot_read_with_reader", "x") == "read_with_reader",
        "old strips type (reader)",
    )
    check(_old_name("call:m.abi", "x") == "abi", "old strips m.")
    check(_old_name("call:read_elf_needed", "x") == "read_elf_needed", "old keeps free")
    check(_old_name("exact:ElfAbi", "T::f") == "f", "old is enclosing")
    # 2b. cfg test gates: `test` and `all(test, ...)` count; `any`
    # and `not` do not.
    check(_cfg_requires_test("#[cfg(test)]"), "cfg(test) gates")
    check(
        _cfg_requires_test("#[cfg(all(test, p11scope_image_bank_proof))]"),
        "cfg(all(test, ...)) gates",
    )
    check(
        _cfg_requires_test('#[cfg(all(test, not(feature = "x")))]'),
        "cfg(all(test, not(...))) gates",
    )
    check(not _cfg_requires_test("#[cfg(any(test, x))]"), "cfg(any) builds")
    check(not _cfg_requires_test("#[cfg(not(test))]"), "cfg(not) builds")
    check(
        not _cfg_requires_test("#[cfg(all(not(test), x))]"),
        "cfg(all(not)) builds",
    )

    # 2b. Blanker alignment: a string continuation must not merge span
    # lines (regression: engine.rs lost 33 newlines and every later
    # enclosing symbol shifted).
    snippet = (
        "fn first() {\n"
        '    let s = "kept \\\n'
        '        continued { not a brace";\n'
        "    let _ = ElfAbi::Lp64;\n"
        "}\n"
        "\n"
        "fn second(header: &[u8]) -> bool {\n"
        '    header.starts_with(b"\\x7fELF")\n'
        "}\n"
    )
    check(
        blank_comments_strings(snippet).count("\n") == snippet.count("\n"),
        "blanker keeps continuation newlines",
    )
    check(
        blank_comments(snippet).count("\n") == snippet.count("\n"),
        "comment blanker keeps newlines",
    )
    check(
        blank_code_strings(snippet).count("\n") == snippet.count("\n"),
        "code view keeps newlines",
    )
    cont_model = FileModel("t.rs", snippet)
    check(cont_model.enclosing_symbol(4) == "first", "symbol before continuation")
    check(cont_model.enclosing_symbol(8) == "second", "symbol after continuation")
    # 2c. Literal recognition: lifetimes are code, chars/strings are
    # not, byte strings survive the code view, raw strings (with
    # braces) never leak into spans.
    lit = (
        "fn typed<'a>(x: &'a [u8], y: &'b str) -> &'a [u8] {\n"
        "    let _ = x;\n"
        "    let _ = y;\n"
        "    let prose = \"PT_INTERP has no mapping\";\n"
        "    let _ = prose;\n"
        "    let magic = b\"\\x7fELF\";\n"
        "    let _ = magic;\n"
        "    let tick = '}';\n"
        "    let _ = tick;\n"
        "    let raw = r#\"{\"#;\n"
        "    let _ = raw;\n"
        "    x\n"
        "}\n"
    )
    lit_model = FileModel("u.rs", lit)
    check(lit_model.enclosing_symbol(13) == "typed", "lifetimes keep spans")
    code = lit_model.code_lines
    check("PT_INTERP" not in code[3], "prose string blanked in code view")
    check("\\x7fELF" in code[5], "byte string survives code view")
    check("'" not in code[7], "char blanked in code view")
    check("{" not in code[9], "raw string blanked in code view")
    check(
        lit_model.enclosing_symbol(4) == "typed",
        "string braces do not break spans",
    )
    # 2d. Multi-line imports are noise through the terminating `;`.
    use_snippet = (
        "use crate::elf::{\n"
        "    ElfAbi, ExportWalk, classified_validated_object,\n"
        "    function_starts_in_object,\n"
        "};\n"
        "fn after() -> bool {\n"
        "    read_elf_needed()\n"
        "}\n"
    )
    # 2e. A cfg(test) `#[path]` child keeps its path (the span view
    # blanks the string; the raw attribute is read instead).
    path_model = FileModel(
        "src/attach/w.rs",
        '#[cfg(test)]\n#[path = "w_fixture.rs"]\npub(crate) mod fixture;\n'
        '#[path = "w_prod.rs"]\nmod prod;\n',
    )
    check(
        path_model.test_file_mods == [("fixture", "w_fixture.rs")],
        f"cfg(test) #[path] child keeps its path ({path_model.test_file_mods})",
    )
    check(
        resolve_mod_file("/nonexistent", "src/attach/w.rs", "fixture", "w_fixture.rs")
        == "src/attach/w_fixture.rs",
        "#[path] child resolves beside its parent",
    )
    use_model = FileModel("v.rs", use_snippet)
    check(use_model.use_lines == {1, 2, 3, 4}, "use range spans continuations")
    check(use_model.enclosing_symbol(6) == "after", "code after use resolves")

    # 3. Every pattern fires live in the real tree (unless ZERO_OK).
    global FAILURES
    real_root = repo_root()
    live_models, live_extra = _build_models(real_root)
    misaligned = [
        path for path, model in live_models.items()
        if len(model.raw_lines) != len(model.masked_lines)
        or len(model.raw_lines) != len(model.span_lines)
        or len(model.raw_lines) != len(model.code_lines)
    ]
    check(not misaligned, f"blanker alignment in every file ({misaligned[:3]})")
    # 3b. Anchor records: known prose lines emit nothing, known code
    # lines emit (kills prose-inclusion and emission-loss mutants).
    _models, live_records, _t, _i, _d, _e = emit_records(real_root)
    keyed = {(p, l) for p, l, _s, _k in live_records}
    # Anchors by content, not line: each needle must sit on exactly
    # one non-lane line of the tree (zero or several fail closed), so
    # a moved or split file re-resolves and a deleted anchor is red.
    for needle, want in [
        ('"PT_INTERP has no usable executable loader mapping"', False),
        ('"PT_INTERP mapping identity has more than one usable path"', False),
        ('"during PT_INTERP",', False),  # reason fragment table
        ("object::FileKind::parse(header)", True),
        ("if is_elf_launch(launch_file)", True),
        ("Engine::read_process_table_layout(view, budget)", True),
    ]:
        sites = anchor_sites(live_models, needle)
        check(len(sites) == 1, f"anchor resolves once: {needle} ({sites[:3]})")
        for site in sites[:1]:
            emits = site in keyed
            label = "code emits" if want else "prose emits nothing"
            check(emits == want, f"{label}: {needle} at {site[0]}:{site[1]}")
    FAILURES = []
    _check_pattern_fires(live_models, live_extra)
    check(len(FAILURES) == 0, f"patterns fire live in real tree ({FAILURES[:5]})")
    FAILURES = []

    # 4. Fixture end-to-end (green + reds).
    with tempfile.TemporaryDirectory(prefix="elf-checkerself-") as tmp:
        root = os.path.join(tmp, "ws")
        os.makedirs(os.path.join(root, "src"))
        os.makedirs(os.path.join(root, CRATE_SRC))
        os.makedirs(os.path.join(root, f"{LANE_DIR}/tests/corpus"))
        os.makedirs(os.path.join(root, f"{LANE_DIR}/oracle/src"))
        prod = (
            "use p11scope_manifest::elf::ElfAbi;\n"
            "use object::File;\n"
            "\n"
            "pub fn read_export_facts(bytes: &[u8]) -> bool {\n"
            "    let file = object::File::parse(bytes)?;\n"
            "    let facts = read_export_facts(&file, &[\"a\"])?;\n"
            "    let _other = ElfAbi::Lp64;\n"
            "    make_snap().defined_symbol(\"a\");\n"
            "    elf.exports_matching(&[\"a\"])\n"
            "}\n"
            "\n"
            "pub fn read_elf_needed(header: &[u8]) -> bool {\n"
            "    const PT_LOAD: u32 = 1;\n"
            "    let _ = PT_LOAD;\n"
            "    header.starts_with(b\"\\x7fELF\")\n"
            "}\n"
            "\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    #[test]\n"
            "    fn t() {\n"
            "        let _ = ElfAbi::Lp64;\n"
            "        assert!(read_elf_needed(b\"\\x7fELFxxxxxxxxxxxxxxxx\"));\n"
            "    }\n"
            "}\n"
            "\n"
            "pub fn build_it() -> bool {\n"
            "    ElfSnapshot::read(&f).is_ok()\n"
            "    ElfSnapshot::read_with_reader(&f, r).is_ok()\n"
            "}\n"
            "\n"
            "pub fn helper_plain(x: u32) -> u32 { x + 1 }\n"
            "\n"
            "const MAGIC: &[u8] = b\"\\x7fELF\";\n"
        )
        with open(os.path.join(root, "src", "a.rs"), "w") as handle:
            handle.write(prod)
        # A same-named method of another type: a PORTED short name
        # must never resolve to it by suffix.
        with open(os.path.join(root, "src", "other.rs"), "w") as handle:
            handle.write("pub struct Other;\nimpl Other {\n    pub fn helper_plain() {}\n}\n")
        testfile = (
            "use p11scope_manifest::elf::read_export_facts;\n"
            "fn t() { read_export_facts(); }\n"
        )
        with open(os.path.join(root, "src", "a_tests.rs"), "w") as handle:
            handle.write(testfile)
        gated = "fn g() { let _ = ElfAbi::Lp64; }\n"
        for name in ("gated_all.rs", "gated_any.rs", "plain.rs"):
            with open(os.path.join(root, "src", name), "w") as handle:
                handle.write(gated)
        # Module decls live in a crate-root-shaped file so plain
        # `mod x;` resolves beside it, as in real crates.
        decls = (
            "#[cfg(all(test, feature = \"x\"))]\n"
            "mod gated_all;\n"
            "#[cfg(any(test, feature = \"x\"))]\n"
            "mod gated_any;\n"
            "#[cfg(not(test))]\n"
            "mod plain;\n"
        )
        with open(os.path.join(root, "src", "lib.rs"), "w") as handle:
            handle.write(decls)
        crate_lib = (
            "pub mod mapped;\n"
            "pub mod needed;\n"
            "pub mod snapshot;\n"
            "pub struct ElfAbi;\n"
            "pub struct ElfSnapshot;\n"
            "pub fn read_export_facts() {}\n"
            "fn secret_helper() {}\n"
        )
        with open(os.path.join(root, CRATE_SRC, "lib.rs"), "w") as handle:
            handle.write(crate_lib)
        crate_mapped = (
            "use object::File;\n"
            "pub fn read_export_facts() {\n"
            "    let _ = object::File::parse(&[]);\n"
            "}\n"
            "pub fn read_export_facts_bounded() {}\n"
            "pub fn exports_matching() {}\n"
        )
        with open(os.path.join(root, CRATE_SRC, "mapped.rs"), "w") as handle:
            handle.write(crate_mapped)
        with open(os.path.join(root, CRATE_SRC, "needed.rs"), "w") as handle:
            handle.write("pub fn read_needed() {}\n")
        crate_snapshot = (
            "pub struct ElfSnapshot;\n"
            "impl ElfSnapshot {\n"
            "    pub fn from_vec() {}\n"
            "}\n"
        )
        with open(os.path.join(root, CRATE_SRC, "snapshot.rs"), "w") as handle:
            handle.write(crate_snapshot)
        link_test = (
            "#[test]\n"
            "fn d4_mapped_entries_agree() {\n"
            "    let a = read_export_facts();\n"
            "    let b = read_export_facts();\n"
            "    assert_eq!(a, b);\n"
            "}\n"
            "\n"
            "#[test]\n"
            "fn r1_needed_matches_recorded_outcomes() {\n"
            "    replay_corpus(\"needed\");\n"
            "}\n"
            "\n"
            "#[test]\n"
            "fn d3_snapshot_queries_agree() {\n"
            "    let snapshot = load_snapshot_fixture();\n"
            "    assert!(snapshot.is_ready());\n"
            "    let a = ElfSnapshot::read(&file);\n"
            "    let b = ElfSnapshot::from_vec(bytes);\n"
            "    assert_eq!(a, b);\n"
            "}\n"
        )
        with open(os.path.join(root, LANE_DIR, "tests", "fixture_link.rs"), "w") as handle:
            handle.write(link_test)
        with open(os.path.join(root, LANE_DIR, "tests", "corpus", "needed.txt"), "w") as handle:
            handle.write(
                "# cases: 1\n"
                "ORACLE|needed|c|charge0=0 capture_base=0|00|OK|charge=1|needed=|soname=\n"
            )
        with open(os.path.join(root, LANE_DIR, "oracle", "src", "o.rs"), "w") as handle:
            handle.write("// oracle shim\nfn o() { read_elf_needed(); }\n")
        with open(os.path.join(root, LANE_DIR, "MIRRORS.toml"), "w") as handle:
            handle.write(
                'schema = 1\ncrate = "scopekit-elf"\n\n'
                "[[mirrors]]\n"
                'old_file = "src/a.rs"\n'
                'item = "helper_plain"\n'
                "live = true\n"
                'state = "mirrored"\n'
            )
        callers = _selftest_callers()
        with open(os.path.join(root, CALLERS), "w") as handle:
            handle.write(callers)
        global CHECK_ROOT_OVERRIDE
        CHECK_ROOT_OVERRIDE = root
        subprocess.run(["git", "init", "-q"], cwd=root, capture_output=True)
        subprocess.run(["git", "add", "-A"], cwd=root, capture_output=True)
        subprocess.run(
            ["git", "-c", "user.email=t@t", "-c", "user.name=t",
             "commit", "-qm", "x"],
            cwd=root, capture_output=True,
        )
        FAILURES = []
        code = main([])
        check(code == 0, f"fixture green (failures: {FAILURES[:3]})")
        # Positive control: a hint-only line shift inside the same
        # item stays green (rows are keyed by item, not line).
        with open(os.path.join(root, CALLERS), "w") as handle:
            handle.write(callers.replace("`src/a.rs:6`", "`src/a.rs:60`"))
        FAILURES = []
        code = main([])
        check(code == 0, f"hint-only line shift stays green ({FAILURES[:3]})")
        with open(os.path.join(root, CALLERS), "w") as handle:
            handle.write(callers)
        mirrors_path = os.path.join(root, LANE_DIR, "MIRRORS.toml")
        mirrors_green = open(mirrors_path, encoding="utf-8").read()
        for name, text, fragment in _selftest_mirror_reds(mirrors_green):
            with open(mirrors_path, "w") as handle:
                handle.write(text)
            FAILURES = []
            code = main([])
            hit = any(fragment in f for f in FAILURES)
            check(code == 1 and hit, f"red demo: {name}")
        with open(mirrors_path, "w") as handle:
            handle.write(mirrors_green)
        FAILURES = []
        check(main([]) == 0, f"fixture green after mirror reds ({FAILURES[:3]})")
        # Re-export vocabulary: `self::` is no ELF word, `elf_` is.
        reexport_path = os.path.join(root, "src", "reexp.rs")
        for body, want_red in [
            ("pub use self::child::*;\n", False),
            ("pub use crate::elf_snapshot::classified_object;\n", True),
        ]:
            with open(reexport_path, "w") as handle:
                handle.write(body)
            for args in (["add", "-A"], ["-c", "user.email=t@t", "-c", "user.name=t",
                                         "commit", "-qm", "reexport"]):
                subprocess.run(["git", *args], cwd=root, capture_output=True)
            FAILURES = []
            code = main([])
            hit = any("ELF re-export needs a row" in f for f in FAILURES)
            check(hit == want_red and (code == 1) == want_red,
                  f"re-export vocabulary: {body.strip()} -> red={want_red}")
        os.remove(reexport_path)
        for args in (["add", "-A"], ["-c", "user.email=t@t", "-c", "user.name=t",
                                     "commit", "-qm", "reexport gone"]):
            subprocess.run(["git", *args], cwd=root, capture_output=True)
        # 4b. Vendored owner copy: the lane copy's hits are exempt only
        # while the byte proof (vendor-owner.py --check) holds; product
        # sites inside vendored items ride `vendor:<module>` rows; the
        # owner's own facade re-exports move with a whole-file copy.
        def commit_all(message):
            for args in (["add", "-A"], ["-c", "user.email=t@t", "-c", "user.name=t",
                                         "commit", "-qm", message]):
                subprocess.run(["git", *args], cwd=root, capture_output=True)

        owned_src = (
            "pub use crate::elf_part::Part;\n"
            "pub fn walk() {\n    let _ = object::File::parse(&[]);\n}\n"
            "pub fn read_export_facts() {}\n"
        )
        os.makedirs(os.path.join(root, "crates", "manifest", "src"), exist_ok=True)
        os.makedirs(os.path.join(root, VENDORED_DIR), exist_ok=True)
        os.makedirs(os.path.join(root, LANE_DIR, "scripts"), exist_ok=True)
        with open(os.path.join(root, "crates", "manifest", "src", "owned.rs"), "w") as handle:
            handle.write(owned_src)
        with open(os.path.join(root, VENDORED_DIR, "owned.rs"), "w") as handle:
            handle.write(owned_src)
        stub = os.path.join(root, VENDOR_CHECK)
        vendored_whole = (
            '[[file]]\nsource = "crates/manifest/src/owned.rs"\n'
            'dest = "src/owner/owned.rs"\n'
        )
        vendored_path = os.path.join(root, LANE_DIR, "VENDORED.toml")

        def set_vendor(proof_ok, spec):
            with open(stub, "w") as handle:
                handle.write(f"import sys\nsys.exit({0 if proof_ok else 1})\n")
            with open(vendored_path, "w") as handle:
                handle.write(spec)

        vendor_row = (
            "| `crates/manifest/src/owned.rs:3` | `walk` | `call:object-parse` | "
            "`owner::owned` | `vendor:owned` | IN | vendored verbatim |\n"
        )
        anchor = "## 2. src-private parser call sites"
        assert anchor in callers
        vend_callers = callers.replace(anchor, vendor_row + "\n" + anchor, 1)
        set_vendor(True, vendored_whole)
        with open(os.path.join(root, CALLERS), "w") as handle:
            handle.write(vend_callers)
        commit_all("vendored")
        FAILURES = []
        code = main([])
        check(code == 0, f"vendored copy green ({FAILURES[:3]})")
        vendor_reds = [
            ("vendored proof fails closed", False, vendored_whole, vend_callers,
             "vendored copy unproven"),
            ("unproven copy keeps its lane hits", False, vendored_whole, vend_callers,
             f"missing row for record ('{VENDORED_DIR}owned.rs', 'walk', 'call:object-parse:self')"),
            ("vendor cell names another module", True, vendored_whole,
             vend_callers.replace("`vendor:owned`", "`vendor:other`"), "is not vendored as"),
            ("vendor row target must be the copy", True, vendored_whole,
             vend_callers.replace("`owner::owned` | `vendor:owned`",
                                  "`owner::other` | `vendor:owned`"),
             "vendor row target must be `owner::owned`"),
            ("item-listed copy covers only its items", True,
             vendored_whole + 'items = ["other"]\n', vend_callers, "is not vendored as"),
            ("an item-listed copy keeps the facade re-export red", True,
             vendored_whole + 'items = ["walk"]\n', vend_callers,
             "ELF re-export needs a row: crates/manifest/src/owned.rs:1"),
            ("a def outside the copy's items needs a PORTED row", True,
             vendored_whole + 'items = ["walk"]\n', vend_callers,
             "def crates/manifest/src/owned.rs:read_export_facts skipped without a PORTED row"),
            ("an unvendored source keeps the facade re-export red", True, "",
             vend_callers, "ELF re-export needs a row: crates/manifest/src/owned.rs:1"),
        ]
        for name, proof_ok, spec, text, fragment in vendor_reds:
            set_vendor(proof_ok, spec)
            with open(os.path.join(root, CALLERS), "w") as handle:
                handle.write(text)
            commit_all(name)
            FAILURES = []
            code = main([])
            hit = any(fragment in f for f in FAILURES)
            check(code == 1 and hit, f"red demo: {name}")
        # An undeclared file under src/owner/ is not a proven file: its
        # hits are not exempt even while the proof stub says green.
        set_vendor(True, vendored_whole)
        with open(os.path.join(root, CALLERS), "w") as handle:
            handle.write(vend_callers)
        extra = os.path.join(root, VENDORED_DIR, "extra.rs")
        with open(extra, "w") as handle:
            handle.write(owned_src)
        commit_all("undeclared owner file")
        FAILURES = []
        code = main([])
        hit = any(f"missing row for record ('{VENDORED_DIR}extra.rs'" in f for f in FAILURES)
        check(code == 1 and hit, "red demo: an undeclared file under src/owner keeps its hits")
        os.remove(extra)
        for path in (os.path.join(root, "crates", "manifest", "src", "owned.rs"),
                     os.path.join(root, VENDORED_DIR, "owned.rs"), stub, vendored_path):
            os.remove(path)
        os.rmdir(os.path.join(root, VENDORED_DIR))
        with open(os.path.join(root, CALLERS), "w") as handle:
            handle.write(callers)
        commit_all("vendored gone")
        FAILURES = []
        check(main([]) == 0, f"fixture green after vendored reds ({FAILURES[:3]})")
        # 4c. A `pub use` re-export is a public item of its module.
        index_root = os.path.join(tmp, "index-root")
        os.makedirs(os.path.join(index_root, CRATE_SRC))
        with open(os.path.join(index_root, CRATE_SRC, "facade.rs"), "w") as handle:
            handle.write("pub use crate::owner::x::{Alpha, Beta};\npub use crate::owner::y::Gamma;\n"
                         "pub(crate) use crate::owner::z::Hidden;\n")
        all_items, pub_items = crate_item_index(index_root)
        check({("facade", "Alpha"), ("facade", "Beta"), ("facade", "Gamma")} <= pub_items,
              "pub use re-exports index as public items")
        check(("facade", "Hidden") not in pub_items and ("facade", "Hidden") not in all_items,
              "pub(crate) use re-exports stay off the public surface")
        reds = _selftest_reds(callers)
        for name, text, fragment in reds:
            with open(os.path.join(root, CALLERS), "w") as handle:
                handle.write(text)
            FAILURES = []
            code = main([])
            hit = any(fragment in f for f in FAILURES)
            check(code == 1 and hit, f"red demo: {name}")
        CHECK_ROOT_OVERRIDE = None
    if failures:
        print(f"self-test: {len(failures)} failures", file=sys.stderr)
        return 1
    print("self-test: green")
    return 0


def _selftest_callers():
    return """<!-- test fixture -->
# Caller inventory for `scopekit-elf`

Base: `aa0b9aaf8` (fixture base).

## Method

Fixture.

## 1. Manifest ELF API call sites

| Site | Symbol | Kind | Target-or-owner | Test-or-dash | IN-or-OUT | Notes |
|------|--------|------|-----------------|--------------|-----------|-------|
| `src/a.rs:5` | `read_export_facts` | `call:object-parse` | `mapped::read_export_facts` | `port:read_export_facts` | IN | fixture parse |
| `src/a.rs:6` | `read_export_facts` | `call:read_export_facts` | `mapped::read_export_facts` | `test:d4_mapped_entries_agree` | IN | fixture api |
| `src/a.rs:7` | `read_export_facts` | `exact:ElfAbi` | manifest fixture-owned vocabulary stays put | - | OUT | fixture out |
| `src/a.rs:8` | `read_export_facts` | `call:m.defined_symbol` | `mapped::read_export_facts` | `port:read_export_facts` | IN | fixture method |
| `src/a.rs:9` | `read_export_facts` | `call:m.exports_matching` | `mapped::read_export_facts` | `port:read_export_facts` | IN | fixture dotguard |
| `src/a.rs:28` | `build_it` | `call:ElfSnapshot_read` | `snapshot::ElfSnapshot::from_vec` | `test:d3_snapshot_queries_agree` | IN | fixture ctor |
| `src/a.rs:29` | `build_it` | `call:ElfSnapshot_read_with_reader` | `snapshot::ElfSnapshot::from_vec` | - | IN | fixture ctor reader |
| `crates/shared/scopekit-elf/src/mapped.rs:3` | `read_export_facts` | `call:object-parse:self` | `mapped::read_export_facts` | - | IN | fixture self |
| `crates/shared/scopekit-elf/oracle/src/o.rs:2` | `o` | `call:read_elf_needed:self` | `needed::read_needed` | - | IN | fixture shim |
| `src/gated_any.rs:1` | `g` | `exact:ElfAbi` | manifest fixture-owned vocabulary stays put | - | OUT | fixture any-gate rows |
| `src/plain.rs:1` | `g` | `exact:ElfAbi` | manifest fixture-owned vocabulary stays put | - | OUT | fixture not-gate rows |
| `src/a.rs:34` | `<top>` | `exact:elf-magic` | manifest fixture top-level magic stays put | - | OUT | fixture top-level row |
| `src/a_tests.rs` | fixture whole file | TEST |
| `src/gated_all.rs` | fixture cfg-all gated file | TEST |
| `crates/shared/scopekit-elf/tests/*` | fixture lane tests | TEST |

## 2. src-private parser call sites

(none in fixture)

## 3. Layout probe + launch sniffs

| Site | Symbol | Kind | Target-or-owner | Test-or-dash | IN-or-OUT | Notes |
|------|--------|------|-----------------|--------------|-----------|-------|
| `src/a.rs:14` | `read_elf_needed` | `exact:PT_LOAD` | `needed::read_needed` | `port:read_elf_needed` | IN | fixture nested use |
| `src/a.rs:15` | `read_elf_needed` | `exact:elf-magic` | `needed::read_needed` | `corpus:needed:r1_needed_matches_recorded_outcomes` | IN | fixture magic |

## 4. ELF type mentions

(none in fixture)

## 5. Hand-rolled shape mentions

(none in fixture)

## 6. Deliberate differences

- **D9**: fixture delta.

## 7. Ported items

| Site | Notes | Disposition |
|------|-------|-------------|
| `src/a.rs:4` `read_export_facts` | fixture item | PORTED (`mapped::read_export_facts`) |
| `src/a.rs:11` `read_elf_needed` | fixture item | PORTED (`needed::read_needed`) |
| `src/a.rs:32` `helper_plain` | fixture mirror-only item | PORTED (`mapped::read_export_facts`) |

## 8. Switch-over notes

Fixture prose.
"""


def _selftest_mirror_reds(mirrors):
    """MIRRORS.toml rows that name a file without the item (fail closed)."""
    return [
        (
            "mirror row names a file without the item",
            mirrors.replace('old_file = "src/a.rs"', 'old_file = "src/plain.rs"'),
            "MIRRORS.toml row 1: src/plain.rs does not hold item 'helper_plain'",
        ),
        (
            "mirror row names a missing file",
            mirrors.replace('old_file = "src/a.rs"', 'old_file = "src/gone.rs"'),
            "MIRRORS.toml row 1: no file src/gone.rs for helper_plain",
        ),
        (
            "mirror method identity on a free item",
            mirrors.replace('item = "helper_plain"', 'item = "Ty::helper_plain"'),
            "does not hold item 'Ty::helper_plain'",
        ),
        (
            "mirror top-level identity on a nested helper",
            mirrors.replace('item = "helper_plain"', 'item = "::t"'),
            "does not hold item '::t'",
        ),
        (
            "PORTED bare name with two method identities is ambiguous",
            mirrors.replace('item = "helper_plain"', 'item = "A::helper_plain"')
            + '\n[[mirrors]]\nold_file = "src/a.rs"\nitem = "B::helper_plain"\n'
            'live = true\nstate = "mirrored"\n',
            "ambiguous mirror identity ['A::helper_plain', 'B::helper_plain']",
        ),
        (
            "mirror file without rows",
            'schema = 1\ncrate = "scopekit-elf"\n',
            "MIRRORS.toml has no [[mirrors]] rows",
        ),
    ]


def _selftest_reds(callers):
    reds = []
    reds.append((
        "file drift (row names a file without its item)",
        callers.replace("`src/a.rs:6`", "`src/plain.rs:6`"),
        "does not hold item",
    ))
    reds.append((
        "relocated site (same item, other file)",
        callers.replace(
            "| `src/plain.rs:1` | `g` | `exact:ElfAbi` |",
            "| `src/gated_any.rs:9` | `g` | `exact:ElfAbi` |",
        ),
        "row without record ('src/gated_any.rs', 'g', 'exact:ElfAbi') x1",
    ))
    reds.append((
        "compensating duplicate (count, not presence)",
        callers.replace(
            "| `src/a.rs:6` | `read_export_facts` | `call:read_export_facts` | "
            "`mapped::read_export_facts` | `test:d4_mapped_entries_agree` | "
            "IN | fixture api |\n",
            "| `src/a.rs:6` | `read_export_facts` | `call:read_export_facts` | "
            "`mapped::read_export_facts` | `test:d4_mapped_entries_agree` | "
            "IN | fixture api |\n"
            "| `src/a.rs:61` | `read_export_facts` | `call:read_export_facts` | "
            "`mapped::read_export_facts` | `test:d4_mapped_entries_agree` | "
            "IN | fixture api twin |\n",
        ),
        "row without record ('src/a.rs', 'read_export_facts', 'call:read_export_facts') x1",
    ))
    reds.append((
        "PORTED short name never resolves by method suffix",
        callers.replace(
            "| `src/a.rs:32` `helper_plain` |",
            "| `src/other.rs:3` `helper_plain` |",
        ),
        "PORTED src/other.rs does not hold item 'helper_plain'",
    ))
    reds.append((
        "PORTED marker in a file without the item",
        callers.replace(
            "| `src/a.rs:11` `read_elf_needed` |",
            "| `src/plain.rs:11` `read_elf_needed` |",
        ),
        "PORTED src/plain.rs does not hold item 'read_elf_needed'",
    ))
    reds.append((
        "missing row",
        callers.replace(
            "| `src/a.rs:6` | `read_export_facts` | `call:read_export_facts` | "
            "`mapped::read_export_facts` | `test:d4_mapped_entries_agree` | "
            "IN | fixture api |\n",
            "",
        ),
        "missing row",
    ))
    reds.append((
        "wrong symbol",
        callers.replace(
            "| `read_export_facts` | `call:read_export_facts`",
            "| `nope` | `call:read_export_facts`",
        ),
        "src/a.rs does not hold item 'nope'",
    ))
    reds.append((
        "bad target",
        callers.replace(
            "`mapped::read_export_facts` | `test:d4_mapped_entries_agree`",
            "`nope::nothing` | `test:d4_mapped_entries_agree`",
        ),
        "not in crate",
    ))
    reds.append((
        "bad test link",
        callers.replace(
            "`test:d4_mapped_entries_agree` | IN | fixture api",
            "`test:nope_missing` | IN | fixture api",
        ),
        "unknown linkage",
    ))
    reds.append((
        "bad disposition",
        callers.replace("| IN | fixture api |", "| MAYBE | fixture api |"),
        "disposition cell",
    ))
    reds.append((
        "bad base",
        callers.replace("`aa0b9aaf8`", "`000000000`"),
        "Base must be",
    ))
    reds.append((
        "missing blanket",
        callers.replace("| `src/a_tests.rs` | fixture whole file | TEST |", ""),
        "no TEST blanket",
    ))
    reds.append((
        "out without owner",
        callers.replace(
            "manifest fixture-owned vocabulary stays put",
            "Bob no reason",
        ),
        "OUT owner",
    ))
    reds.append((
        "r3 violation",
        callers.replace(
            "| `exact:ElfAbi` | manifest fixture-owned vocabulary stays put | - | OUT |",
            "| `exact:ElfAbi` | `mapped::read_export_facts` | - | IN |",
        ),
        "needs R3",
    ))
    reds.append((
        "stale ported",
        callers.replace(
            "## 8. Switch-over notes",
            "| `src/a.rs:99` `ghost_fn` | x | PORTED (`mapped::read_export_facts`) |"
            "\n\n## 8. Switch-over notes",
        ),
        "stale PORTED",
    ))
    reds.append((
        "disposition hygiene",
        callers + "\n## 3. x\n\n| a | OUT of bounds |\n",
        "disposition-leading",
    ))
    reds.append((
        "test body gap",
        callers.replace(
            "| `call:m.exports_matching` | `mapped::read_export_facts` | "
            "`port:read_export_facts` |",
            "| `call:m.exports_matching` | `mapped::exports_matching` | "
            "`test:d3_snapshot_queries_agree` |",
        ),
        "must reference",
    ))
    reds.append((
        "port target drift",
        callers.replace(
            "| `call:object-parse` | `mapped::read_export_facts` | `port:read_export_facts` |",
            "| `call:object-parse` | `needed::read_needed` | `port:read_export_facts` |",
        ),
        "port target must equal",
    ))
    reds.append((
        "private target",
        callers.replace(
            "`mapped::read_export_facts` | `test:d4_mapped_entries_agree`",
            "`lib::secret_helper` | `test:d4_mapped_entries_agree`",
        ),
        "not in crate public surface",
    ))
    reds.append((
        "corpus suite drift",
        callers.replace(
            "`corpus:needed:r1_needed_matches_recorded_outcomes`",
            "`corpus:needed:r2_interp_matches_recorded_outcomes`",
        ),
        "replays in",
    ))
    reds.append((
        "must-switch OUT",
        callers.replace(
            "| `call:read_export_facts` | `mapped::read_export_facts` | "
            "`test:d4_mapped_entries_agree` | IN |",
            "| `call:read_export_facts` | manifest stays on old copy | - | OUT |",
        ),
        "must switch",
    ))
    return reds


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
