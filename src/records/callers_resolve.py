#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Type-aware caller inventory for the beside-built `records` module.

Resolves every mirrored old item (`MIRRORS.toml`) to its true use sites:
bare items through import-aware name attribution (renamed imports,
local-definition shadowing, re-exports), and `Scope::name` methods
through receiver-type resolution (bindings, patterns, constructors,
fields, method chains, common adapters). Emits `path:line:tag:item`
rows, sorted, to stdout; diagnostics go to stderr.

Tags: `D` declarations, `U` proven uses, `M` unresolved-conservative
method calls (receiver type genuinely ambiguous: macros, opaque
adapters, unparsed shapes). Recall is sound by construction: a site is
dropped only when resolution proves it names a different item or sits
outside code spans. `callers.sh` is the entry point; this file does
the resolution.

Usage: callers_resolve.py --root DIR --mirrors PATH [--files ...]
With --files, only those repo-relative paths are inventoried (used by
tests with fixture trees).
"""
import argparse
import os
import re
import subprocess
import sys

# ---------------------------------------------------------------------------
# Small utilities
# ---------------------------------------------------------------------------

IDENT = r"[A-Za-z_][A-Za-z0-9_]*"


def run_git(root, *args):
    out = subprocess.run(
        ["git", "-C", root, *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=False,
        text=True,
    )
    return out.stdout if out.returncode == 0 else ""


def split_top_commas(text):
    """Split text on commas at nesting depth 0 (any bracket kind)."""
    parts, depth, current = [], 0, []
    pairs = {"(": ")", "[": "]", "{": "}", "<": ">"}
    closers = set(pairs.values())
    stack = []
    for char in text:
        if char in pairs:
            stack.append(char)
            current.append(char)
        elif char in closers:
            if stack:
                stack.pop()
            current.append(char)
        elif char == "," and not stack:
            parts.append("".join(current))
            current = []
        else:
            current.append(char)
    parts.append("".join(current))
    return parts


# ---------------------------------------------------------------------------
# Code-span blanking: strings, chars and comments become spaces (newlines
# kept), so every later match operates on code only.
# ---------------------------------------------------------------------------

def blank_noncode(text):
    """Return (blanked, is_code) where is_code[i] tells whether offset i
    is real code (not a string, char literal, comment or attribute)."""
    normal, line_comment, block_comment = 0, 1, 2
    string, byte_string, raw_string = 3, 4, 5
    char_lit, byte_char = 6, 7
    state = normal
    depth = 0
    hashes = 0
    out = []
    code = []
    i, n = 0, len(text)

    def push(char, is_code):
        out.append(char if char == "\n" or is_code else " ")
        code.append(is_code)

    while i < n:
        char = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if state == normal:
            if char == "/" and nxt == "/":
                push(char, False)
                push(nxt, False)
                i += 2
                state = line_comment
                continue
            if char == "/" and nxt == "*":
                push(char, False)
                push(nxt, False)
                i += 2
                state = block_comment
                depth = 1
                continue
            if char == "b" and nxt == '"':
                push(char, False)
                push(nxt, False)
                i += 2
                state = byte_string
                continue
            if char == "b" and nxt == "'" and i + 2 < n:
                push(char, False)
                i += 1
                state = byte_char
                continue
            if char == "r" and (nxt == '"' or nxt == "#"):
                j = i + 1
                hashes = 0
                while j < n and text[j] == "#":
                    hashes += 1
                    j += 1
                if j < n and text[j] == '"':
                    for k in range(i, j + 1):
                        push(text[k], False)
                    i = j + 1
                    state = raw_string
                    continue
                push(char, True)
                i += 1
                continue
            if char == '"':
                push(char, False)
                i += 1
                state = string
                continue
            if char == "'":
                # Char literal `'x'`/`'\n'` vs lifetime `'a`: a closing
                # quote within 3 chars (after an optional escape) means
                # a char literal.
                if (
                    i + 2 < n
                    and text[i + 2] == "'"
                    or i + 3 < n
                    and text[i + 1] == "\\"
                    and text[i + 3] == "'"
                ):
                    state = char_lit
                    push(char, False)
                    i += 1
                    continue
                push(char, True)
                i += 1
                continue
            push(char, True)
            i += 1
            continue
        if state == line_comment:
            if char == "\n":
                push(char, False)
                state = normal
            else:
                push(char, False)
            i += 1
            continue
        if state == block_comment:
            if char == "/" and nxt == "*":
                push(char, False)
                push(nxt, False)
                i += 2
                depth += 1
                continue
            if char == "*" and nxt == "/":
                push(char, False)
                push(nxt, False)
                i += 2
                depth -= 1
                if depth == 0:
                    state = normal
                continue
            push(char, False)
            i += 1
            continue
        if state in (string, byte_string):
            if char == "\\" and i + 1 < n:
                push(char, False)
                push(text[i + 1], False)
                i += 2
                continue
            push(char, False)
            i += 1
            if char == '"':
                state = normal
            continue
        if state == raw_string:
            if char == '"':
                j = i + 1
                count = 0
                while j < n and text[j] == "#":
                    count += 1
                    j += 1
                if count == hashes:
                    push(char, False)
                    for k in range(i + 1, j):
                        push(text[k], False)
                    i = j
                    state = normal
                    continue
            push(char, False)
            i += 1
            continue
        if state in (char_lit, byte_char):
            if char == "\\" and i + 1 < n:
                push(char, False)
                push(text[i + 1], False)
                i += 2
                continue
            push(char, False)
            i += 1
            if char == "'":
                state = normal
            continue
    return "".join(out), code


def line_of(offsets, pos):
    """1-based line number for offset pos given line-start offsets."""
    import bisect

    return bisect.bisect_right(offsets, pos)


def line_starts(text):
    starts, i = [0], 0
    while True:
        i = text.find("\n", i)
        if i < 0:
            return starts
        starts.append(i + 1)
        i += 1


# ---------------------------------------------------------------------------
# Module map: every file to its canonical module path.
# ---------------------------------------------------------------------------

MOD_DECL_RE = re.compile(r"mod\s+(" + IDENT + r")\s*(;|\{)")


def preceding_path_attr(text, blanked, mod_start):
    """The #[path] value attached to the `mod` at mod_start, skipping
    over visibility and any other attributes. None when absent.
    Navigates on the blanked text but reads the value from the
    original, since blanking erases string contents."""
    pos = mod_start
    while True:
        while pos > 0 and blanked[pos - 1] in " \t\n\r":
            pos -= 1
        # Skip a visibility modifier between the attrs and `mod`.
        vis = re.search(r"(pub\s*\([^)]*\)|pub)\s*$", blanked[:pos])
        if vis:
            pos -= len(vis.group(0))
            while pos > 0 and blanked[pos - 1] in " \t\n\r":
                pos -= 1
        if pos == 0 or blanked[pos - 1] != "]":
            return None
        depth, end = 0, pos
        pos -= 1
        while pos >= 0:
            if blanked[pos] == "]":
                depth += 1
            elif blanked[pos] == "[":
                depth -= 1
                if depth == 0 and blanked[pos - 1] == "#":
                    break
            pos -= 1
        if pos < 1:
            return None
        attr = text[pos - 1 : end]
        match = re.match(r'#\[\s*path\s*=\s*"([^"]+)"\s*\]', attr)
        if match:
            return match.group(1)
        pos -= 1


def build_module_map(root, files):
    """Map repo-relative .rs path -> (group, module path segments).

    Each crate root starts its own group ("lib", the tests/*.rs path,
    or the crates/* root): `crate::` never crosses groups, so two
    files in different crates can share module segments without
    colliding. Children follow plain and #[path] declarations;
    anything unreachable falls back to its path-derived segments in
    the lib group (src/**) or its own group.
    """
    present = set(files)

    def sibling(mod_file, name):
        directory = os.path.dirname(mod_file)
        for candidate in (
            os.path.join(directory, name + ".rs"),
            os.path.join(directory, name, "mod.rs"),
        ):
            if candidate in present:
                return candidate
        return None

    modmap = {}

    def walk(group, mod_file, prefix):
        if mod_file in modmap:
            return
        modmap[mod_file] = (group, prefix)
        try:
            with open(os.path.join(root, mod_file)) as handle:
                text = handle.read()
        except OSError:
            return
        blanked, _ = blank_noncode(text)
        for match in MOD_DECL_RE.finditer(blanked):
            child, kind = match.groups()
            if kind != ";":
                continue
            path_attr = preceding_path_attr(text, blanked, match.start())
            if path_attr:
                target = os.path.normpath(
                    os.path.join(os.path.dirname(mod_file), path_attr)
                )
                if target in present:
                    walk(group, target, prefix + [child])
            else:
                target = sibling(mod_file, child)
                if target:
                    walk(group, target, prefix + [child])

    for path in files:
        base = os.path.basename(path)
        if path in ("src/lib.rs", "src/main.rs"):
            walk("lib", path, ["crate"])
        elif (
            path.startswith("crates/")
            and base in ("lib.rs", "main.rs")
            and "/src/" in path
        ):
            walk(path, path, ["crate"])
        elif path.startswith("tests/") and path.endswith(".rs"):
            walk(path, path, ["crate"])
    for path in files:
        if path not in modmap:
            if path.startswith("src/"):
                stem = path[4:-3].replace("/mod", "")
                modmap[path] = ("lib", ["crate"] + stem.split("/"))
            else:
                modmap[path] = (path, ["crate"])
    return modmap


# ---------------------------------------------------------------------------
# Use-statement parsing: ident -> canonical path per file.
# ---------------------------------------------------------------------------

def split_use_group(text):
    """Parse `a::{b, c as d, e::{f}}` into (prefix_segments, entries) where
    each entry is (segments, alias_or_none). Handles one nesting level of
    braces recursively."""
    text = text.strip()
    if "{" not in text:
        segments = [seg.strip() for seg in text.split("::")]
        if segments and segments[-1] == "*":
            return segments[:-1], [(["*"], None)]
        if " as " in segments[-1]:
            name, alias = (part.strip() for part in segments[-1].split(" as "))
            return [], [(segments[:-1] + [name], alias)]
        return [], [(segments, None)]
    head, rest = text.split("{", 1)
    prefix = [seg.strip() for seg in head.split("::") if seg.strip()]
    depth, end = 1, None
    for index, char in enumerate(rest):
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                end = index
                break
    inner = rest[:end] if end is not None else rest
    entries = []
    for part in split_top_commas(inner):
        part = part.strip()
        if not part:
            continue
        if "{" in part:
            _, nested = split_use_group(part)
            for segments, alias in nested:
                entries.append((prefix + segments, alias))
        elif part == "*":
            entries.append((prefix + ["*"], None))
        elif " as " in part:
            name, alias = (piece.strip() for piece in part.split(" as "))
            entries.append((prefix + [name], alias))
        else:
            entries.append((prefix + part.split("::"), None))
    return [], entries


USE_RE = re.compile(r"(?:pub(?:\s*\([^)]*\))?\s+)?use\s+([^;]+);")


# ---------------------------------------------------------------------------
# Tree index: types, fields, variants, impl methods, aliases.
# ---------------------------------------------------------------------------

ITEM_RE = re.compile(
    r"(?P<kind>struct|enum|union|trait|type|fn|const|static)\s+"
    r"(?P<name>" + IDENT + r")"
)

IMPL_RE = re.compile(r"(?:unsafe\s+)?impl\b")

FN_NAME_RE = re.compile(r"fn\s+(" + IDENT + r")")


def parse_fn_signature(blanked, name_end):
    """Parse `(params) -> ret` after a fn name ending at name_end.

    Returns (params_text_or_None, ret_text_or_None, end_pos). Balanced
    scanning, so nested parens in types are fine.
    """
    pos, n = name_end, len(blanked)
    while pos < n and blanked[pos] in " \t\n\r":
        pos += 1
    if pos < n and blanked[pos] == "<":
        depth = 0
        while pos < n:
            if blanked[pos] == "<":
                depth += 1
            elif blanked[pos] == ">":
                depth -= 1
                if depth == 0:
                    pos += 1
                    break
            pos += 1
        while pos < n and blanked[pos] in " \t\n\r":
            pos += 1
    if pos >= n or blanked[pos] != "(":
        return None, None, name_end
    depth, start = 0, pos
    while pos < n:
        if blanked[pos] == "(":
            depth += 1
        elif blanked[pos] == ")":
            depth -= 1
            if depth == 0:
                break
        pos += 1
    params = blanked[start + 1 : pos]
    pos += 1
    while pos < n and blanked[pos] in " \t\n\r":
        pos += 1
    ret = None
    if blanked[pos : pos + 2] == "->":
        pos += 2
        while pos < n and blanked[pos] in " \t\n\r":
            pos += 1
        start = pos
        depth_angle = depth_paren = depth_brack = 0
        while pos < n:
            char = blanked[pos]
            if char in "<([":
                if char == "<":
                    depth_angle += 1
                elif char == "(":
                    depth_paren += 1
                else:
                    depth_brack += 1
            elif char in ">)]":
                if char == ">":
                    depth_angle -= 1
                elif char == ")":
                    depth_paren -= 1
                else:
                    depth_brack -= 1
            elif (
                depth_angle == 0
                and depth_paren == 0
                and depth_brack == 0
                and (char in "{;," or blanked.startswith("where", pos))
            ):
                break
            pos += 1
        ret = blanked[start:pos].strip() or None
    return params, ret, pos


def parse_impl_target(blanked, impl_end):
    """Parse the target type of an `impl` starting after `impl`.

    Returns (target_text, open_brace_pos_or_None).
    """
    pos, n = impl_end, len(blanked)
    start = pos
    depth_angle = 0
    while pos < n and blanked[pos] != "{":
        if blanked[pos] == "<":
            depth_angle += 1
        elif blanked[pos] == ">":
            depth_angle -= 1
        pos += 1
    if pos >= n:
        return "", None
    head = blanked[start:pos].strip()
    # Drop leading generics `impl<...>` if present.
    if head.startswith("<"):
        depth, index = 0, 0
        while index < len(head):
            if head[index] == "<":
                depth += 1
            elif head[index] == ">":
                depth -= 1
                if depth == 0:
                    break
            index += 1
        head = head[index + 1 :].strip()
    # `Trait for Type` keeps the type; drop `where` clauses and args.
    if " for " in f" {head} ":
        head = head.rsplit(" for ", 1)[-1].strip()
    head = re.split(r"\bwhere\b", head, maxsplit=1)[0].strip()
    head = re.split(r"\s*<", head, maxsplit=1)[0].strip()
    return head, pos


def find_matching_brace(text, open_pos):
    """Offset just past the `}` matching the `{` at open_pos."""
    depth, i, n = 0, open_pos, len(text)
    while i < n:
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


def split_params(params):
    """Split a fn parameter list into (name, type_text_or_None)."""
    out = []
    for part in split_top_commas(params):
        part = part.strip()
        if not part:
            continue
        if part in ("self", "&self", "&mut self", "mut self"):
            out.append(("self", None))
            continue
        if part.startswith("mut "):
            part = part[4:].strip()
        if ":" in part:
            name, type_text = part.split(":", 1)
            name = name.strip()
            if name.startswith("mut "):
                name = name[4:].strip()
            out.append((name, type_text.strip()))
        else:
            out.append((part, None))
    return out


class FileIndex:
    """One file's items, scopes and imports."""

    def __init__(self, path, text, group, mod_segments):
        self.path = path
        self.text = text
        self.group = group
        # Non-lib groups root their paths at the group id, so two
        # crates can never share a canonical path.
        self.mod_path = (
            mod_segments
            if group == "lib"
            else [group] + mod_segments[1:]
        )
        self.blanked, self.code = blank_noncode(text)
        self.starts = line_starts(text)
        # Import entries with their scope: (scope_tuple, name,
        # canonical, is_pub, span). Resolved against the scope-aware
        # module path, since `use super::X` inside an inline module
        # differs from the file top level.
        self.import_entries = []
        self.use_spans = []
        # Definitions: (scope_tuple, name) -> (kind, line). The scope
        # tuple holds inline-mod names and fn-body markers from the
        # file root; () is the file top level. Items inside impl
        # blocks (methods, assoc consts/types) are NOT bare-name
        # bindings and live in assoc_defs instead.
        self.scoped_defs = {}
        self.assoc_defs = {}
        # Enums: canonical_path_tuple -> {variant: ([positional_types], {named: type})}.
        self.enums = {}
        # Structs: canonical_path_tuple -> {field: type}.
        self.structs = {}
        # Impl methods: (impl_target_text, name) -> return_type_text_or_None,
        # plus resolved target path when the target is a plain path.
        self.methods = []
        # Aliases: name -> target text (file scope only).
        self.aliases = {}
        # Macro-rules definition spans (opaque).
        self.macro_spans = []
        # Impl spans: (start, end, target_text).
        self.impl_spans = []
        # ADT canonical path -> definition offset (for scoping).
        self.adt_pos = {}
        # Free functions: (span_or_None, name, params_text, ret_canon_or_None).
        # span None means file/module scope; otherwise a nested fn body.
        self.free_fns = []
        self._scan()

    def _scope_at(self, pos):
        """Scope stack at pos, outermost first: inline-mod names and
        `fn@<offset>` markers for enclosing fn bodies. Strict on the
        left: a span never contains its own opening keyword."""
        stack = []
        for start, end, name in self._mod_spans:
            if start < pos < end:
                stack.append((start, name))
        for start, end in self._fn_spans:
            if start < pos < end:
                stack.append((start, f"fn@{start}"))
        stack.sort()
        return [name for _, name in stack]

    def _scan_imports(self):
        blanked = self.blanked
        for match in USE_RE.finditer(blanked):
            self.use_spans.append(match.span())
            scope = tuple(
                seg for seg in self._scope_at(match.start()) if not seg.startswith("fn@")
            )
            # Fn-body imports are visible only within that body.
            fn_span = None
            for marker in self._scope_at(match.start()):
                if marker.startswith("fn@"):
                    for start, end in self._fn_spans:
                        if f"fn@{start}" == marker:
                            fn_span = (start, end)
                            break
            is_pub = match.group(0).lstrip().startswith("pub")
            _, entries = split_use_group(match.group(1))
            for segments, alias in entries:
                name = alias or (segments[-1] if segments else "")
                if not name:
                    continue
                self.import_entries.append(
                    (scope, fn_span, name, segments, is_pub, match.span())
                )

    def _scan(self):
        blanked = self.blanked
        self._mod_spans = []
        for match in re.finditer(r"mod\s+(" + IDENT + r")\s*\{", blanked):
            open_brace = match.end() - 1
            self._mod_spans.append(
                (match.start(), find_matching_brace(blanked, open_brace), match.group(1))
            )
        for match in re.finditer(r"macro_rules!\s*(" + IDENT + r")\s*\{", blanked):
            open_brace = match.end() - 1
            self.macro_spans.append(
                (match.start(), find_matching_brace(blanked, open_brace))
            )
        # Impl spans: in-impl items are assoc, not bare bindings.
        for match in IMPL_RE.finditer(blanked):
            target, open_brace = parse_impl_target(blanked, match.end())
            if open_brace is None or not target or target.startswith("dyn "):
                continue
            self.impl_spans.append(
                (match.start(), find_matching_brace(blanked, open_brace), target)
            )
        # Fn-body spans for nested-item scoping (skip declarations
        # without bodies and fn pointers).
        self._fn_spans = []
        for match in FN_NAME_RE.finditer(blanked):
            _, _, end = parse_fn_signature(blanked, match.end())
            tail = blanked[end : end + 200]
            brace = re.match(r"\s*where\b[^{]*\{|\s*\{", tail)
            if not brace:
                continue
            open_brace = end + brace.end() - 1
            self._fn_spans.append(
                (match.start(), find_matching_brace(blanked, open_brace))
            )
        self._scan_imports()
        for match in ITEM_RE.finditer(blanked):
            kind, name = match.group("kind"), match.group("name")
            scope = tuple(self._scope_at(match.start()))
            line = line_of(self.starts, match.start())
            if self._inside_impl(match.start()):
                self.assoc_defs.setdefault((scope, name), (kind, line))
                continue
            self.scoped_defs.setdefault((scope, name), (kind, line))
            if kind == "fn":
                params, ret, _ = parse_fn_signature(blanked, match.end())
                span = None
                for marker in scope:
                    if marker.startswith("fn@"):
                        for start, end in self._fn_spans:
                            if f"fn@{start}" == marker:
                                span = (start, end)
                                break
                self.free_fns.append(
                    (
                        span,
                        tuple(seg for seg in scope if not seg.startswith("fn@")),
                        name,
                        params or "",
                        ret,
                        match.start(),
                    )
                )
            if kind in ("struct", "enum", "union"):
                self._record_adt(kind, name, scope, match.end())
            elif kind == "type":
                rest = blanked[match.end() : match.end() + 400].split(";", 1)[0]
                if "=" in rest:
                    target = rest.split("=", 1)[1].strip()
                    if not scope:
                        self.aliases.setdefault(name, target)
        for start, close, target in self.impl_spans:
            open_brace = self.blanked.find("{", start, close)
            body = blanked[open_brace:close]
            for fn_match in FN_NAME_RE.finditer(body):
                # Direct children only: nested fns inside method bodies
                # are not methods of the impl.
                prefix = body[: fn_match.start()]
                if prefix.count("{") - prefix.count("}") != 1:
                    continue
                _, ret, _ = parse_fn_signature(body, fn_match.end())
                absolute = open_brace + fn_match.start()
                self.methods.append(
                    {
                        "target": target,
                        "name": fn_match.group(1),
                        "ret": ret,
                        "pos": absolute,
                        "line": line_of(self.starts, absolute),
                    }
                )

    def _record_adt(self, kind, name, scope, pos):
        canon = tuple(self.mod_path + list(scope) + [name])
        self.adt_pos[canon] = pos
        rest = self.blanked[pos : pos + 60]
        generic = re.match(r"\s*<", rest)
        brace = self.blanked.find("{", pos, pos + 600)
        semi = self.blanked.find(";", pos, pos + 600)
        paren = self.blanked.find("(", pos, pos + 600)
        if kind == "enum" and brace >= 0 and (semi < 0 or brace < semi):
            close = find_matching_brace(self.blanked, brace)
            body = self.blanked[brace + 1 : close - 1]
            variants = {}
            for part in split_top_commas(body):
                part = part.strip().rstrip(",").strip()
                vmatch = re.match(
                    r"(" + IDENT + r")\s*(?:\(([^()]*)\)|\{([^{}]*)\})?\s*(?:=\s*[^,]+)?$",
                    part,
                    re.DOTALL,
                )
                if not vmatch:
                    continue
                variant, positional, named = vmatch.groups()
                positionals = (
                    [p.strip() for p in positional.split(",") if p.strip()]
                    if positional is not None
                    else []
                )
                fields = {}
                if named is not None:
                    for field in named.split(","):
                        field = field.strip()
                        if ":" in field:
                            fname, ftype = field.split(":", 1)
                            fields[fname.strip()] = ftype.strip()
                variants[variant] = (positionals, fields)
            self.enums[canon] = variants
        elif kind in ("struct", "union") and brace >= 0 and (
            semi < 0 or brace < semi
        ):
            close = find_matching_brace(self.blanked, brace)
            body = self.blanked[brace + 1 : close - 1]
            fields = {}
            for field in split_top_commas(body):
                field = field.strip().rstrip(",").strip()
                field = re.sub(r"^(?:pub(?:\s*\([^)]*\))?\s+)?", "", field)
                if ":" in field:
                    fname, ftype = field.split(":", 1)
                    fname = fname.strip()
                    if re.fullmatch(IDENT, fname):
                        fields[fname] = ftype.strip()
            self.structs[canon] = fields
        elif kind == "struct" and paren >= 0 and (semi < 0 or paren < semi):
            close = self.blanked.find(")", paren)
            if close >= 0:
                fields = {}
                for index, field in enumerate(
                    self.blanked[paren + 1 : close].split(",")
                ):
                    field = field.strip()
                    if field:
                        fields[str(index)] = field
                self.structs[canon] = fields

    def in_code(self, start, end):
        return all(self.code[start:end]) if end > start else False

    def in_macro_def(self, pos):
        return any(start <= pos < end for start, end in self.macro_spans)

    def in_use_span(self, pos):
        for start, end in self.use_spans:
            if start <= pos < end:
                return (start, end)
        return None

    def _inside_impl(self, pos):
        return any(start <= pos < end for start, end, _ in self.impl_spans)

    def enclosing_impl_target(self, pos):
        """Target type text of the innermost enclosing impl, or None."""
        best, best_start = None, -1
        for start, end, target in self.impl_spans:
            if start <= pos < end and start > best_start:
                best, best_start = target, start
        return best

    def canonicalize(self, tree):
        """Rewrite recorded field, variant and return type texts into
        context-free canonical form (or None when unresolvable)."""
        for canon, variants in self.enums.items():
            pos = self.adt_pos.get(canon, 0)
            for variant, (positionals, named) in variants.items():
                variants[variant] = (
                    [
                        canonicalize_type_text(p, self, tree, pos)
                        for p in positionals
                    ],
                    {
                        name: canonicalize_type_text(text, self, tree, pos)
                        for name, text in named.items()
                    },
                )
        for canon, fields in self.structs.items():
            pos = self.adt_pos.get(canon, 0)
            for name, text in fields.items():
                fields[name] = canonicalize_type_text(text, self, tree, pos)
        for method in self.methods:
            if method["ret"] is not None:
                method["ret"] = canonicalize_type_text(
                    method["ret"], self, tree, method["pos"]
                )
        canonical_fns = []
        for span, scope, name, params, ret, pos in self.free_fns:
            canonical_fns.append(
                (
                    span,
                    scope,
                    name,
                    params,
                    canonicalize_type_text(ret, self, tree, pos) if ret else None,
                    pos,
                )
            )
        self.free_fns = canonical_fns

    def _lookup_scoped(self, name, pos, kinds):
        scope = self._scope_at(pos)
        for depth in range(len(scope), -1, -1):
            found = self.scoped_defs.get((tuple(scope[:depth]), name))
            if found and found[0] in kinds:
                return tuple(
                    self.mod_path
                    + [seg for seg in scope[:depth] if not seg.startswith("fn@")]
                    + [name]
                ), found[1]
        return None, None

    def resolve_local_type(self, name, pos):
        """Canonical path of a type name defined in this file and
        visible at pos (innermost scope wins), or None."""
        found, _ = self._lookup_scoped(
            name, pos, ("struct", "enum", "union", "trait", "type", "mod")
        )
        return found

    def resolve_local_value(self, name, pos):
        """Canonical path of a value-namespace item (fn/const/static)
        defined in this file and visible at pos, or None."""
        found, _ = self._lookup_scoped(name, pos, ("fn", "const", "static"))
        return found


# ---------------------------------------------------------------------------
# Type expressions: normalize, deref, compare.
# ---------------------------------------------------------------------------

WRAPPER_ONE_ARG = {
    "Box",
    "Arc",
    "Rc",
    "Ref",
    "RefMut",
    "MutexGuard",
    "RwLockReadGuard",
    "RwLockWriteGuard",
    "Cell",
    "RefCell",
    "OnceLock",
    "OnceCell",
}


def strip_refs(type_text):
    """Drop leading &, &mut, *const, *mut (with optional lifetimes)."""
    text = type_text.strip()
    while True:
        stripped = re.sub(r"^&\s*('[^ ]+\s+)?(mut\s+)?", "", text, count=1)
        if stripped != text:
            text = stripped.strip()
            continue
        if text.startswith("*const "):
            text = text[7:].strip()
            continue
        if text.startswith("*mut "):
            text = text[5:].strip()
            continue
        return text


PRIMITIVE_TYPES = frozenset(
    """
    u8 u16 u32 u64 u128 usize i8 i16 i32 i64 i128 isize bool char str
    String f32 f64 () ! _
    """.split()
)

EXTERNAL_CONTAINERS = frozenset(
    """
    Vec VecDeque HashMap HashSet BTreeMap BTreeSet BinaryHeap LinkedList
    Option Result Box Arc Rc Weak Ref RefMut MutexGuard RwLockReadGuard
    RwLockWriteGuard Cell RefCell OnceLock OnceCell Cow PhantomData Pin
    Mutex RwLock
    """.split()
)


def canonicalize_type_text(text, file_index, tree, pos, depth=0):
    """Rewrite a type expression written in file_index at pos into a
    context-free canonical text (`crate::` rooted), or None when any
    part is unresolvable. Primitives and known external containers
    pass through literally with normalized arguments."""
    if depth > 8 or not text:
        return None
    stripped = strip_refs(text)
    refs = text.strip()[: len(text.strip()) - len(stripped)]
    head, args = unwrap_container(stripped)
    if "<" in head or ">" in head or "(" in head or "[" in head:
        return None
    if head in ("dyn", "impl", "fn", "Self"):
        if head != "Self":
            return None
        target = file_index.enclosing_impl_target(pos)
        if not target:
            return None
        base = canonicalize_type_text(target, file_index, tree, pos, depth + 1)
    elif head in PRIMITIVE_TYPES:
        base = head
    elif head in EXTERNAL_CONTAINERS:
        base = head
    else:
        resolved = normalize_type(head, file_index, tree, pos, depth + 1)
        if not resolved:
            return None
        base = "::".join(resolved)
    if not args:
        return f"{refs}{base}"
    normalized_args = []
    for arg in args:
        if re.fullmatch(r"\d+", arg.strip()):
            normalized_args.append(arg.strip())
            continue
        if re.fullmatch(r"'[A-Za-z_][A-Za-z0-9_]*", arg.strip()):
            normalized_args.append(arg.strip())
            continue
        inner = canonicalize_type_text(arg, file_index, tree, pos, depth + 1)
        if inner is None:
            return None
        normalized_args.append(inner)
    return f"{refs}{base}<{', '.join(normalized_args)}>"


def unwrap_container(type_text):
    """(head, [args]) for `Head<A, B>` else (text, [])."""
    text = type_text.strip()
    if "<" not in text or not text.endswith(">"):
        return text, []
    depth, split_at = 0, None
    for index, char in enumerate(text):
        if char == "<":
            if depth == 0:
                split_at = index
            depth += 1
        elif char == ">":
            depth -= 1
    if split_at is None:
        return text, []
    head = text[:split_at].strip()
    inner = text[split_at + 1 : -1]
    return head, [part.strip() for part in split_top_commas(inner)]


def normalize_type(type_text, file_index, tree, pos, depth=0):
    """Resolve a type expression to canonical path segments, or None
    when genuinely ambiguous. Handles refs, Self, single-arg wrappers,
    aliases (recursive, capped) and value-namespace paths."""
    if depth > 8 or not type_text:
        return None
    text = strip_refs(type_text)
    head, args = unwrap_container(text)
    if head in WRAPPER_ONE_ARG and len(args) == 1:
        return normalize_type(args[0], file_index, tree, pos, depth + 1)
    if "<" in head or ">" in head or "(" in head or "[" in head:
        return None
    if head == "Self":
        target = file_index.enclosing_impl_target(pos)
        if not target:
            return None
        head = target
    segments = [seg.strip() for seg in head.split("::")]
    if segments and "/" in segments[0]:
        return segments
    if len(segments) == 1:
        name = segments[0]
        if name in ("_", "Self", "super", "self", "crate"):
            return None
        # Local definitions first (innermost scope wins).
        found = file_index.resolve_local_type(name, pos)
        if found:
            return list(found)
        if tree is not None:
            mapping, _ = tree.visible_imports(file_index, pos)
            if name in mapping:
                return list(mapping[name])
        if name in file_index.aliases:
            return normalize_type(
                file_index.aliases[name], file_index, tree, pos, depth + 1
            )
        # Unresolvable either way: None is conservative downstream.
        return None
    # Qualified path: keyword heads walk the module tree; other heads
    # resolve through locals, imports and aliases first.
    if tree is None:
        return None
    resolved = tree.resolve_qualified(file_index, segments, pos)
    if resolved is None or resolved is AMBIGUOUS:
        return None
    return resolved


# ---------------------------------------------------------------------------
# Flow resolution: bindings and receiver types within one function.
# ---------------------------------------------------------------------------

PATTERN_KEYWORDS = {
    "if",
    "while",
    "for",
    "in",
    "match",
    "return",
    "let",
    "const",
    "static",
    "fn",
    "struct",
    "enum",
    "impl",
    "trait",
    "type",
    "mod",
    "use",
    "pub",
    "mut",
    "ref",
    "move",
    "where",
    "as",
    "else",
    "loop",
    "break",
    "continue",
    "true",
    "false",
    "None",
    "Some",
    "Ok",
    "Err",
    "Self",
    "self",
    "super",
    "crate",
    "_",
}


class FlowResolver:
    """Resolves identifier types inside one fn body, queried at a
    source offset with shadowing-correct visibility."""

    def __init__(self, file_index, tree, fn_text, fn_offset, params_text):
        self.file = file_index
        self.tree = tree
        self.text = fn_text
        self.base = fn_offset
        self.params = split_params(params_text or "")
        # Structures in textual order: lets, fors, match arms, if-lets,
        # nested fns. Each carries its span for visibility checks.
        self.lets = []
        self.fors = []
        self.arms = []
        self.iflets = []
        self.nested = []
        self._parse()
        self._resolving = set()

    def _parse(self):
        body = self.text
        for match in re.finditer(
            r"(?<![A-Za-z0-9_])(let|for|match|if\s+let|while\s+let|fn)\b", body
        ):
            keyword = re.sub(r"\s+", " ", match.group(1))
            if keyword == "let":
                self._parse_let(body, match.start(), match.end())
            elif keyword == "for":
                self._parse_for(body, match.start(), match.end())
            elif keyword == "match":
                self._parse_match(body, match.start(), match.end())
            elif keyword in ("if let", "while let"):
                self._parse_if_let(body, match.start(), match.end())
            elif keyword == "fn":
                self._parse_nested_fn(body, match.start())

    def type_at(self, name, offset, depth=0):
        """Type text of `name` visible at body-relative offset."""
        if depth > 12:
            return None
        if (name, offset) in self._resolving:
            return None
        # Inside a nested fn: only its params and its own structures.
        for start, end, params in self.nested:
            if start <= offset < end:
                for pname, ptype in split_params(params):
                    if pname == name:
                        return ptype
                break
        else:
            for pname, ptype in self.params:
                if pname == name:
                    return ptype
        best, best_key = None, None
        for kind, start, end, payload in self._candidates(name):
            if not (start <= offset < end):
                continue
            # Latest statement wins; nested spans win ties.
            key = (start, -(end - start))
            if best_key is None or key > best_key:
                best_key = key
                if kind == "let":
                    pattern, declared, init = payload
                    if declared is not None and re.fullmatch(IDENT, pattern.strip()):
                        best = declared
                    else:
                        self._resolving.add((name, offset))
                        try:
                            init_type = (
                                self.type_of_expr(init, start)
                                if init is not None
                                else declared
                            )
                            best = self._pattern_type(
                                pattern, init_type or declared, name, offset
                            )
                        finally:
                            self._resolving.discard((name, offset))
                elif kind == "for":
                    self._resolving.add((name, offset))
                    try:
                        best = self.iter_element_type(payload, start)
                    finally:
                        self._resolving.discard((name, offset))
                elif kind in ("arm", "iflet"):
                    pattern, scrutinee = payload
                    self._resolving.add((name, offset))
                    try:
                        scrutinee_type = self.type_of_expr(scrutinee, start)
                        best = self._pattern_type(
                            pattern, scrutinee_type, name, offset
                        )
                    finally:
                        self._resolving.discard((name, offset))
        return best

    def _candidates(self, name):
        """(kind, start, end, payload) structures that could bind name."""
        for start, pattern, declared, init in self.lets:
            if re.search(r"\b" + re.escape(name) + r"\b", pattern):
                yield ("let", start, len(self.text), (pattern, declared, init))
        for start, end, loop_name, iterable in self.fors:
            if loop_name == name:
                yield ("for", start, end, iterable)
        for start, end, pattern, scrutinee in self.arms:
            if re.search(r"\b" + re.escape(name) + r"\b", pattern):
                yield ("arm", start, end, (pattern, scrutinee))
        for start, end, pattern, scrutinee in self.iflets:
            if re.search(r"\b" + re.escape(name) + r"\b", pattern):
                yield ("iflet", start, end, (pattern, scrutinee))

    def _pattern_type(self, pattern, scrutinee_type, name, offset):
        """Type text the pattern gives to `name`, or None."""
        found = []
        self._collect_pattern(pattern, scrutinee_type, found, offset)
        for bound, type_text in reversed(found):
            if bound == name:
                return type_text
        return None

    def _collect_pattern(self, pattern, scrutinee_type, found, offset):
        pattern = pattern.strip()
        if not pattern or pattern == "_":
            return
        # Or-patterns: each alternative binds the same names.
        if "|" in pattern:
            depth_paren = depth_brack = depth_brace = 0
            current, alternatives = [], []
            for char in pattern:
                if char in "([{":
                    if char == "(":
                        depth_paren += 1
                    elif char == "[":
                        depth_brack += 1
                    else:
                        depth_brace += 1
                    current.append(char)
                elif char in ")]}":
                    if char == ")":
                        depth_paren -= 1
                    elif char == "]":
                        depth_brack -= 1
                    else:
                        depth_brace -= 1
                    current.append(char)
                elif char == "|" and depth_paren == depth_brack == depth_brace == 0:
                    alternatives.append("".join(current))
                    current = []
                else:
                    current.append(char)
            if alternatives:
                alternatives.append("".join(current))
                for alternative in alternatives:
                    self._collect_pattern(
                        alternative.strip(), scrutinee_type, found, offset
                    )
                return
        pattern = re.sub(r"^(?:mut\s+|ref\s+)+", "", pattern).strip()
        if pattern.startswith("&"):
            inner = strip_refs(scrutinee_type) if scrutinee_type else None
            self._collect_pattern(pattern[1:].strip(), inner, found, offset)
            return
        if " @ " in pattern:
            binding, sub = pattern.split(" @ ", 1)
            if re.fullmatch(IDENT, binding.strip()):
                found.append((binding.strip(), scrutinee_type))
            self._collect_pattern(sub.strip(), scrutinee_type, found, offset)
            return
        if pattern.startswith("(") and pattern.endswith(")"):
            inners = []
            if scrutinee_type and scrutinee_type.strip().startswith("("):
                inners = split_top_commas(scrutinee_type.strip()[1:-1])
            for sub, inner in zip(
                split_top_commas(pattern[1:-1]),
                inners + [None] * len(split_top_commas(pattern[1:-1])),
            ):
                self._collect_pattern(sub.strip(), inner, found, offset)
            return
        if pattern.startswith("[") and pattern.endswith("]"):
            return
        if re.fullmatch(IDENT, pattern):
            if pattern not in PATTERN_KEYWORDS:
                found.append((pattern, scrutinee_type))
            return
        # Prelude `Some`/`Ok`/`Err` patterns against a known
        # Option/Result scrutinee.
        prelude = re.match(
            r"(Some|Ok|Err)\s*\(\s*(.+?)\s*\)\s*$", pattern, re.DOTALL
        )
        if prelude and scrutinee_type:
            head, args = unwrap_container(strip_refs(scrutinee_type))
            want = {"Some": "Option", "Ok": "Result", "Err": "Result"}
            if head == want[prelude.group(1)] and args:
                inner = args[0] if prelude.group(1) != "Err" else args[-1]
                self._collect_pattern(
                    prelude.group(2), inner, found, offset
                )
                return
        match = re.match(
            r"((?:" + IDENT + r"::)+)(" + IDENT + r")\s*(\(.*\)|\{.*\})?\s*$",
            pattern,
            re.DOTALL,
        )
        if not match:
            match = re.match(
                r"(" + IDENT + r")\s*(\(.*\)|\{.*\})?\s*$", pattern, re.DOTALL
            )
            if not match:
                return
            path, variant, args = None, match.group(1), match.group(2)
        else:
            path, variant, args = match.group(1), match.group(2), match.group(3)
        field_types = self.tree.variant_field_types(
            self.file, path.rstrip(":") if path else None, variant, self.base + offset
        )
        if args is None:
            return
        args = args.strip()
        if args.startswith("("):
            positionals = field_types[0] if field_types else []
            for index, sub in enumerate(split_top_commas(args[1:-1])):
                sub = sub.strip()
                if not sub or sub == "..":
                    continue
                inner = positionals[index] if index < len(positionals) else None
                self._collect_pattern(sub, inner, found, offset)
        elif args.startswith("{"):
            named = field_types[1] if field_types else {}
            for sub in split_top_commas(args[1:-1]):
                sub = sub.strip()
                if not sub or sub == "..":
                    continue
                if ":" in sub:
                    fname, binding = sub.split(":", 1)
                    self._collect_pattern(
                        binding.strip(), named.get(fname.strip()), found, offset
                    )
                else:
                    fname = re.sub(r"^(?:mut\s+|ref\s+)+", "", sub).strip()
                    self._collect_pattern(fname, named.get(fname), found, offset)

    def _parse_let(self, body, kw_start, pos):
        rest = body[pos:]
        depth_paren = depth_brack = depth_brace = 0
        colon = equals = None
        index = 0
        while index < len(rest):
            char = rest[index]
            if char in "([{":
                if char == "(":
                    depth_paren += 1
                elif char == "[":
                    depth_brack += 1
                else:
                    depth_brace += 1
            elif char in ")]}":
                if char == ")":
                    depth_paren -= 1
                elif char == "]":
                    depth_brack -= 1
                else:
                    depth_brace -= 1
                    if depth_brace < 0:
                        break
            elif depth_paren == depth_brack == depth_brace == 0:
                if char == ":" and equals is None and colon is None:
                    if not rest.startswith("::", index):
                        colon = index
                elif char == "=" and rest[index - 1] not in "=<>!&|":
                    equals = index
                    break
                elif char == ";":
                    break
            index += 1
        if colon is not None:
            pattern = rest[:colon].strip()
            if equals is not None:
                declared = rest[colon + 1 : equals].strip()
                init = self._statement_end(rest[equals + 1 :])
            else:
                declared, init = rest[colon + 1 :].strip(), None
        elif equals is not None:
            pattern, declared = rest[:equals].strip(), None
            init = self._statement_end(rest[equals + 1 :])
        else:
            return
        self.lets.append((kw_start, pattern, declared or None, init))

    @staticmethod
    def _statement_end(text):
        """Cut an initializer at its statement's top-level `;`."""
        depth_paren = depth_brack = depth_brace = 0
        index = 0
        while index < len(text):
            char = text[index]
            if char in "([{":
                if char == "(":
                    depth_paren += 1
                elif char == "[":
                    depth_brack += 1
                else:
                    depth_brace += 1
            elif char in ")]}":
                if char == ")":
                    depth_paren -= 1
                elif char == "]":
                    depth_brack -= 1
                else:
                    depth_brace -= 1
                    if depth_brace < 0:
                        break
            elif char == ";" and depth_paren == depth_brack == depth_brace == 0:
                break
            index += 1
        return text[:index]

    def _parse_for(self, body, kw_start, pos):
        rest = body[pos:]
        match = re.match(r"\s*([A-Za-z_][A-Za-z0-9_]*)\s+in\s+", rest)
        if not match:
            return
        name = match.group(1)
        after = rest[match.end() :]
        depth, index = 0, 0
        while index < len(after):
            char = after[index]
            if char == "{" and depth == 0:
                break
            if char in "([{":
                depth += 1
            elif char in ")]}":
                depth -= 1
            index += 1
        iterable = after[:index]
        body_start = pos + match.end() + index
        body_end = find_matching_brace(body, body_start)
        self.fors.append((kw_start, body_end, name, iterable))

    def _parse_match(self, body, kw_start, pos):
        rest = body[pos:]
        depth, index = 0, 0
        while index < len(rest):
            char = rest[index]
            if char == "{" and depth == 0:
                break
            if char in "([{":
                depth += 1
            elif char in ")]}":
                depth -= 1
            index += 1
        scrutinee = rest[:index].strip()
        open_brace = pos + index
        close = find_matching_brace(body, open_brace)
        arms_text = body[open_brace + 1 : close - 1]
        # Split arms: `PATTERN [if GUARD] => BODY`. A block body ends
        # its arm at its closing brace (no trailing comma needed);
        # other bodies end at the next top-level comma. Spans stay
        # precise so bindings never leak across arms.
        index = 0
        while index < len(arms_text):
            while index < len(arms_text) and arms_text[index] in " \t\n\r,":
                index += 1
            if index >= len(arms_text):
                break
            arrow = self._arm_arrow_at(arms_text, index)
            if arrow is None:
                break
            pattern = re.sub(
                r"\s+if\s+.*$",
                "",
                arms_text[index:arrow].strip(),
                flags=re.DOTALL,
            )
            body_start = open_brace + 1 + arrow + 2
            cursor = arrow + 2
            while cursor < len(arms_text) and arms_text[cursor] in " \t\n\r":
                cursor += 1
            if cursor < len(arms_text) and arms_text[cursor] == "{":
                body_end = open_brace + 1 + find_matching_brace(
                    arms_text, cursor
                )
                index = body_end - open_brace - 1
                if index < len(arms_text) and arms_text[index] == ",":
                    index += 1
            else:
                depth_paren = depth_brack = depth_brace = 0
                cursor = arrow + 2
                while cursor < len(arms_text):
                    char = arms_text[cursor]
                    if char in "([{":
                        if char == "(":
                            depth_paren += 1
                        elif char == "[":
                            depth_brack += 1
                        else:
                            depth_brace += 1
                    elif char in ")]}":
                        if char == ")":
                            depth_paren -= 1
                        elif char == "]":
                            depth_brack -= 1
                        else:
                            depth_brace -= 1
                    elif (
                        char == ","
                        and depth_paren == depth_brack == depth_brace == 0
                    ):
                        break
                    cursor += 1
                body_end = open_brace + 1 + cursor
                index = cursor + 1
            self.arms.append((body_start, body_end, pattern, scrutinee))

    @staticmethod
    def _arm_arrow_at(arms_text, start):
        depth_paren = depth_brack = depth_brace = 0
        index = start
        while index + 1 < len(arms_text):
            char = arms_text[index]
            if char in "([{":
                if char == "(":
                    depth_paren += 1
                elif char == "[":
                    depth_brack += 1
                else:
                    depth_brace += 1
            elif char in ")]}":
                if char == ")":
                    depth_paren -= 1
                elif char == "]":
                    depth_brack -= 1
                else:
                    depth_brace -= 1
            elif (
                char == "="
                and arms_text[index + 1] == ">"
                and depth_paren == depth_brack == depth_brace == 0
            ):
                return index
            index += 1
        return None

    def _parse_if_let(self, body, kw_start, pos):
        rest = body[pos:]
        depth_paren = depth_brack = depth_brace = 0
        equals = brace_at = None
        index = 0
        while index < len(rest):
            char = rest[index]
            if char == "{" and depth_paren == depth_brack == depth_brace == 0:
                brace_at = index
                break
            if char in "([{":
                if char == "(":
                    depth_paren += 1
                elif char == "[":
                    depth_brack += 1
                else:
                    depth_brace += 1
            elif char in ")]}":
                if char == ")":
                    depth_paren -= 1
                elif char == "]":
                    depth_brack -= 1
                else:
                    depth_brace -= 1
            elif depth_paren == depth_brack == depth_brace == 0:
                if char == "=" and rest[index - 1] not in "=<>!&|" and equals is None:
                    equals = index
            index += 1
        if equals is None or brace_at is None:
            return
        pattern = rest[:equals].strip()
        scrutinee = rest[equals + 1 : brace_at].strip()
        open_brace = pos + brace_at
        close = find_matching_brace(body, open_brace)
        self.iflets.append((kw_start, close, pattern, scrutinee))

    def _parse_nested_fn(self, body, kw_start):
        # The driver passes fn bodies without their header, so every
        # `fn` match here is genuinely nested.
        match = FN_NAME_RE.match(body, kw_start)
        if not match:
            return
        params, _, end = parse_fn_signature(body, match.end())
        tail = body[end : end + 200]
        brace = re.match(r"\s*where\b[^{]*\{|\s*\{", tail)
        if not brace:
            return
        open_brace = end + brace.end() - 1
        close = find_matching_brace(body, open_brace)
        self.nested.append((kw_start, close, params or ""))

    def iter_element_type(self, expr, offset):
        """Element type of `for x in expr` / `.iter()` chains."""
        expr = expr.strip()
        inner = self.type_of_expr(expr, offset)
        if inner is None:
            return None
        head, args = unwrap_container(strip_refs(inner))
        if head in ("Vec", "VecDeque", "HashSet", "BTreeSet") and args:
            return args[0]
        if head in ("Option",) and args:
            return args[0]
        match = re.match(r"^\[(.*)\]$", strip_refs(inner))
        if match:
            return match.group(1).split(";")[0].strip()
        chain = re.match(r"^(.*)\.(iter|iter_mut|into_iter|values)\s*\(\s*\)$", expr)
        if chain:
            return self.iter_element_type(chain.group(1), offset)
        return None

    def type_of_expr(self, expr, offset):
        """Best-effort type text of an expression at offset, or None."""
        if expr is None:
            return None
        expr = expr.strip().rstrip(",;").strip()
        if not expr:
            return None
        if expr.startswith("|"):
            return None
        if expr.startswith("&"):
            inner = self.type_of_expr(expr[1:].strip(), offset)
            return f"&{inner}" if inner else None
        if expr.startswith("*"):
            return None
        base, rest = split_receiver(expr)
        if rest is None:
            return self.type_of_atom(base, offset)
        current = self.type_of_atom(base, offset)
        for step in rest:
            current = self.type_of_step(current, step, offset)
            if current is None:
                return None
        return current

    def type_of_atom(self, atom, offset):
        atom = atom.strip()
        if not atom:
            return None
        if atom[0] in "\"0123456789" or atom in ("true", "false"):
            return None
        if atom.startswith("(") and atom.endswith(")"):
            return None
        if atom.startswith("["):
            return None
        if atom.startswith("vec!") or atom.endswith("!"):
            return None
        if atom.startswith("return"):
            return None
        struct_lit = re.match(
            r"^((?:" + IDENT + r"::)*" + IDENT + r")\s*\{.*\}$", atom, re.DOTALL
        )
        if struct_lit:
            # Struct literal `Path { .. }` (but not a block): the type
            # is the path when it resolves to a known struct.
            head = struct_lit.group(1)
            if " " not in head and "(" not in head:
                resolved = normalize_type(
                    head, self.file, self.tree, self.base + offset
                )
                if resolved is not None and tuple(resolved) in self.tree.structs:
                    return "::".join(resolved)
                return None
        paren = atom.find("(")
        if paren > 0 and atom.endswith(")"):
            head, args = atom[:paren].strip(), atom[paren + 1 : -1]
            head = re.sub(r"::\s*<[^<>]*>", "", head).strip()
            if "::" in head:
                base, name = head.rsplit("::", 1)
                base, name = base.strip(), name.strip()
                if base in ("Box", "Arc", "Rc") and name == "new":
                    inner = self.type_of_expr(args, offset)
                    return f"{base}<{inner}>" if inner else None
                return self.tree.assoc_return_type(
                    self.file, base, name, self.base + offset
                )
            if head in ("Some", "Ok", "Err"):
                inner = self.type_of_expr(args, offset)
                if inner is None:
                    return None
                if head == "Some":
                    return f"Option<{inner}>"
                if head == "Ok":
                    return f"Result<{inner}, _>"
                return f"Result<_, {inner}>"
            if re.fullmatch(IDENT, head):
                return self.tree.free_fn_return(
                    self.file, head, self.base + offset
                )
            return None
        if "::" in atom:
            # Path value: an enum when the tail is a variant of the
            # resolved head (`HelpTopic::Inventory`); otherwise the
            # type is genuinely unknown (assoc consts live in impls).
            head, tail = atom.rsplit("::", 1)
            head, tail = head.strip(), tail.strip()
            resolved = normalize_type(
                head, self.file, self.tree, self.base + offset
            )
            if resolved is not None and tuple(resolved) in self.tree.enums:
                if tail in self.tree.enums[tuple(resolved)]:
                    return "::".join(resolved)
            return None
        if re.fullmatch(IDENT, atom):
            if atom in ("self", "Self"):
                return self.self_type()
            return self.type_at(atom, offset)
        return None

    def self_type(self):
        return self.file.enclosing_impl_target(self.base)

    def type_of_step(self, current, step, offset):
        """Apply one `.field` / `.method(args)` step to a type text."""
        kind, name, _ = step
        if current is None:
            return None
        if kind == "field":
            return self.tree.field_type(
                self.file, current, name, self.base + offset
            )
        ret = self.tree.method_return_type(
            self.file, current, name, self.base + offset
        )
        if ret is not None:
            return ret
        inner = strip_refs(current)
        head, args = unwrap_container(inner)
        if name in ("unwrap", "expect") and head in ("Option", "Result") and args:
            return args[0]
        if name in ("as_ref", "as_mut") and args:
            prefix = "&mut " if name == "as_mut" else "&"
            return f"{prefix}{args[0]}"
        if name in ("clone", "cloned", "copied"):
            return current
        if name in ("ok",) and head == "Result" and args:
            return f"Option<{args[0]}>"
        return None
def split_receiver(expr):
    """Split `base.step1.step2` into (base, [(kind, name, args)...]).

    kind is "field" or "call". Returns (expr, None) when there is no
    top-level dot. Handles chains, indices, turbofish and `?`.
    """
    depth_paren = depth_brack = depth_brace = depth_angle = 0
    dots = []
    index = 0
    while index < len(expr):
        char = expr[index]
        if char == "(":
            depth_paren += 1
        elif char == ")":
            depth_paren -= 1
        elif char == "[":
            depth_brack += 1
        elif char == "]":
            depth_brack -= 1
        elif char == "{":
            depth_brace += 1
        elif char == "}":
            depth_brace -= 1
        elif char == "<":
            depth_angle += 1
        elif char == ">":
            depth_angle -= 1
        elif (
            char == "."
            and depth_paren == depth_brack == depth_brace == 0
            and not expr.startswith("..", index)
        ):
            dots.append(index)
        index += 1
    if not dots:
        return expr, None
    base = expr[: dots[0]]
    steps = []
    parts = [expr[dots[i] + 1 : dots[i + 1] if i + 1 < len(dots) else len(expr)] for i in range(len(dots))]
    for part in parts:
        part = part.strip()
        # Name up to `(` / end, ignoring turbofish and `?`.
        name_match = re.match(r"(" + IDENT + r")", part)
        if not name_match:
            return expr, None
        name = name_match.group(1)
        rest = part[name_match.end() :].strip()
        if rest.startswith("::"):
            # Turbofish: skip to `(` or end.
            rest = re.sub(r"^::\s*<[^()]*>", "", rest).strip()
        if rest.startswith("("):
            steps.append(("call", name, rest))
        elif rest in ("", "?"):
            steps.append(("field", name, ""))
        else:
            return expr, None
    return base, steps


# ---------------------------------------------------------------------------
# Tree: cross-file type knowledge.
# ---------------------------------------------------------------------------

#: Resolution proved the path ambiguous (failed relative hop): callers
#: must treat it conservatively (keep the row / tag the call M).
AMBIGUOUS = object()


class Tree:
    """All file indexes plus merged type tables."""

    def __init__(self, root, files):
        self.root = root
        self.files = {}
        modmap = build_module_map(root, files)
        for path in files:
            try:
                with open(os.path.join(root, path)) as handle:
                    text = handle.read()
            except OSError:
                continue
            group, segments = modmap.get(path, ("lib", ["crate"]))
            self.files[path] = FileIndex(path, text, group, segments)
        self._target_cache = {}
        self._import_cache = {}
        self._import_active = set()
        # Module tuple -> defining file (top-level modules from the
        # modmap plus every inline-mod scope). Built before
        # canonicalization, which resolves through it.
        self.module_files = {}
        for path, index in self.files.items():
            self.module_files[tuple(index.mod_path)] = path
            scopes = [()]
            for start, end, name in sorted(index._mod_spans):
                parent = ()
                for pstart, pend, pname in sorted(index._mod_spans):
                    if pstart <= start and end <= pend and (pstart, pend) != (
                        start,
                        end,
                    ):
                        if len(parent) < 99:
                            parent = parent + (pname,)
                scopes.append(parent + (name,))
            for scope in scopes:
                self.module_files.setdefault(
                    tuple(index.mod_path + list(scope)), path
                )
        # Phase two: canonicalize recorded type texts now that every
        # file (and its imports) is indexed.
        for index in self.files.values():
            index.canonicalize(self)
        # Merged tables keyed by canonical path tuple.
        self.enums = {}
        self.structs = {}
        self.methods = {}
        for index in self.files.values():
            self.enums.update(index.enums)
            self.structs.update(index.structs)
            for method in index.methods:
                self.methods.setdefault(
                    (tuple(index.mod_path), method["target"], method["name"]),
                    method,
                )

    def module_scope_of(self, file_index, pos):
        """Full scope tuple (module + inline mods) at pos."""
        return tuple(
            file_index.mod_path
            + [
                seg
                for seg in file_index._scope_at(pos)
                if not seg.startswith("fn@")
            ]
        )

    def visible_imports(self, file_index, pos):
        """(mapping, ambiguous) of imports visible at pos: name ->
        canonical path. Inner scopes shadow outer ones; ancestor
        modules contribute their imports; fn-body imports stay in
        their fn. Unresolvable relative imports land in ambiguous
        (conservative downstream); extern imports resolve raw."""
        scope = self.module_scope_of(file_index, pos)
        merged, order, ambiguous = {}, [], set()
        for depth in range(len(scope), -1, -1):
            for entry in self._scope_entries(file_index, scope, depth, pos):
                _, _, name, _, _, _ = entry
                if name in merged or name in ambiguous:
                    continue
                status, resolved = self.entry_canonical(file_index, entry)
                if status == "ok":
                    merged[name] = resolved
                    order.append(name)
                elif status == "ambiguous":
                    ambiguous.add(name)
        for depth in range(len(scope) - 1, 0, -1):
            ancestor = scope[:depth]
            path = self.module_files.get(tuple(ancestor))
            if path is None or path == file_index.path:
                continue
            index = self.files[path]
            inner = tuple(ancestor[len(index.mod_path) :])
            for entry in index.import_entries:
                entry_scope, fn_span, name, _, _, _ = entry
                if fn_span is not None or tuple(entry_scope) != inner:
                    continue
                if name == "*" or name in merged or name in ambiguous:
                    continue
                status, resolved = self.entry_canonical(index, entry)
                if status == "ok":
                    merged[name] = resolved
                    order.append(name)
                elif status == "ambiguous":
                    ambiguous.add(name)
        return {name: merged[name] for name in order}, ambiguous

    def _scope_entries(self, file_index, scope, depth, pos):
        prefix = tuple(scope[:depth])
        out = []
        for entry in file_index.import_entries:
            entry_scope, fn_span = entry[0], entry[1]
            if fn_span is not None and not (fn_span[0] <= pos < fn_span[1]):
                continue
            file_scope = tuple(file_index.mod_path + list(entry_scope))
            if file_scope == prefix:
                out.append(entry)
        return out

    def has_glob_at(self, file_index, pos):
        """True when a glob import is visible at pos."""
        scope = self.module_scope_of(file_index, pos)
        for entry_scope, fn_span, name, _, _, _ in file_index.import_entries:
            if name != "*":
                continue
            if fn_span is not None and not (fn_span[0] <= pos < fn_span[1]):
                continue
            full = tuple(file_index.mod_path + list(entry_scope))
            if len(full) <= len(scope) and tuple(scope[: len(full)]) == full:
                return True
        return False

    def entry_canonical(self, file_index, entry):
        """(status, canonical) for one import entry: status is "ok"
        with the canonical path, "ambiguous" when a relative path
        fails to resolve, or "extern" with the raw segments."""
        _, _, _, segments, _, span = entry
        key = (file_index.path, span[0], tuple(segments))
        if key in self._import_cache:
            return self._import_cache[key]
        if key in self._import_active:
            return ("ambiguous", None)
        self._import_active.add(key)
        try:
            if not segments:
                result = ("ambiguous", None)
            elif segments[0] in ("crate", "self", "super", "p11scope"):
                resolved = self.resolve_module_path(file_index, segments, span[0])
                if resolved is None or resolved is AMBIGUOUS:
                    result = ("ambiguous", None)
                else:
                    result = ("ok", resolved)
            else:
                result = ("extern", list(segments))
            self._import_cache[key] = result
            return result
        finally:
            self._import_active.discard(key)

    def resolve_in_module(self, module, name, requester):
        """Canonical path of `name` visible directly in `module`, or
        None, or AMBIGUOUS. Checks local definitions, then visible
        imports (private ones only when the requester descends from
        the module), then child modules."""
        path = self.module_files.get(tuple(module))
        if path is None:
            return None
        index = self.files[path]
        scope = tuple(module[len(index.mod_path) :])
        found = index.scoped_defs.get((scope, name))
        if found is not None:
            return list(module) + [name]
        exposed = requester is not None and tuple(requester[: len(module)]) == tuple(
            module
        )
        for entry in index.import_entries:
            entry_scope, _, entry_name, segments, is_pub, _ = entry
            if tuple(entry_scope) != scope or entry_name != name:
                continue
            if not is_pub and not exposed:
                continue
            status, resolved = self.entry_canonical(index, entry)
            if status == "ok":
                return resolved
            if status == "ambiguous":
                return AMBIGUOUS
            return None
        if tuple(module) + (name,) in self.module_files:
            return list(module) + [name]
        return None

    def resolve_module_path(self, file_index, segments, pos):
        """Canonical path of a relative/qualified path written in
        file_index at pos, verified hop by hop; None, or AMBIGUOUS
        when a relative hop fails (conservative downstream)."""
        if not segments:
            return None
        scope = list(self.module_scope_of(file_index, pos))
        rest = list(segments)
        head = rest.pop(0)
        own_root = (
            ["crate"] if file_index.group == "lib" else [file_index.group]
        )
        if head == "crate":
            current = own_root
        elif head == "p11scope":
            current = ["crate"]
        elif head == "self":
            current = scope
        elif head == "super":
            current = scope
            while head == "super":
                if len(current) > 1:
                    current.pop()
                if not rest or rest[0] != "super":
                    break
                rest.pop(0)
        elif head == "Self":
            target = file_index.enclosing_impl_target(pos)
            if not target:
                return None
            current = normalize_type(target, file_index, self, pos)
            if not current:
                return None
        else:
            return None
        requester = self.module_scope_of(file_index, pos)
        for segment in rest:
            resolved = self.resolve_in_module(current, segment, requester)
            if resolved is None or resolved is AMBIGUOUS:
                return resolved
            current = resolved
        return current or None
    def impl_target_canonical(self, file_index, target_text, pos):
        """Canonical path of an impl target written in file_index."""
        key = (file_index.path, target_text)
        if key not in self._target_cache:
            self._target_cache[key] = normalize_type(
                target_text, file_index, self, pos if pos is not None else 0
            )
        found = self._target_cache[key]
        return list(found) if found else None

    def method_return_type(self, file_index, current_text, name, pos):
        """Return type text of method `name` on the type `current_text`
        names, or None. Searches inherent impls across the tree."""
        current = normalize_type(current_text, file_index, self, pos)
        if not current:
            return None
        for index in self.files.values():
            for method in index.methods:
                if method["name"] != name:
                    continue
                target = self.impl_target_canonical(index, method["target"], 0)
                if target == current:
                    ret = method["ret"]
                    if ret is None:
                        return None
                    return re.sub(
                        r"\bSelf\b", "::".join(current), ret
                    )
        return None

    def assoc_return_type(self, file_index, head, name, pos):
        """Return type text of `Head::name(...)`: an enum when `name`
        is a variant of the resolved enum, else an inherent method's
        return with Self substituted."""
        if head == "Self":
            target = file_index.enclosing_impl_target(pos)
            if not target:
                return None
            resolved = normalize_type(target, file_index, self, pos)
        else:
            resolved = normalize_type(head, file_index, self, pos)
        if not resolved:
            return None
        canonical = tuple(resolved)
        if canonical in self.enums and name in self.enums[canonical]:
            return "::".join(canonical)
        for index in self.files.values():
            for method in index.methods:
                if method["name"] != name:
                    continue
                target = self.impl_target_canonical(index, method["target"], 0)
                if target == list(canonical):
                    ret = method["ret"]
                    if ret is None:
                        return None
                    return re.sub(r"\bSelf\b", "::".join(canonical), ret)
        return None

    def free_fn_return(self, file_index, name, pos):
        """Return type text of a bare `name(...)` call in scope at pos:
        nested fns first, then file fns, then imported fns. None when
        unknown (conservative downstream)."""
        nested = [
            (span, ret)
            for span, _, fname, _, ret, _ in file_index.free_fns
            if fname == name and span is not None and span[0] <= pos < span[1]
        ]
        if nested:
            nested.sort(key=lambda entry: entry[0][0], reverse=True)
            return nested[0][1]
        scope = tuple(
            seg
            for seg in file_index._scope_at(pos)
            if not seg.startswith("fn@")
        )
        best, best_depth = None, -1
        for span, fscope, fname, _, ret, _ in file_index.free_fns:
            if fname != name or span is not None:
                continue
            if len(fscope) <= len(scope) and tuple(scope[: len(fscope)]) == fscope:
                if len(fscope) > best_depth:
                    best, best_depth = ret, len(fscope)
        if best is not None:
            return best
        mapping, _ = self.visible_imports(file_index, pos)
        if name in mapping:
            target = mapping[name]
            for index in self.files.values():
                if list(index.mod_path) != target[:-1]:
                    continue
                for span, fscope, fname, _, ret, _ in index.free_fns:
                    if fname == target[-1] and span is None and not fscope:
                        return ret
        return None

    def field_type(self, file_index, current_text, field, pos):
        """Field type text of `field` on the struct `current_text`
        names, or None (tuples by index)."""
        current = normalize_type(current_text, file_index, self, pos)
        if not current:
            return None
        fields = self.structs.get(tuple(current))
        if fields is None:
            return None
        return fields.get(field)

    def variant_field_types(self, file_index, path_text, variant, pos):
        """(positional_types, named_fields) for an enum variant, or
        None. `path_text` None means a bare variant: exactly one
        candidate enum among the file's imports and locals wins."""
        if path_text is None:
            candidates = []
            for canon, variants in self.enums.items():
                if variant in variants:
                    candidates.append(canon)
            if len(candidates) != 1:
                # Disambiguate by the file's imports when possible.
                mapping, _ = self.visible_imports(file_index, pos)
                imported = {tuple(path) for path in mapping.values()}
                candidates = [c for c in candidates if c in imported]
                if len(candidates) != 1:
                    return None
            canon = candidates[0]
            return self.enums[canon][variant]
        resolved = normalize_type(path_text, file_index, self, pos)
        if not resolved:
            return None
        variants = self.enums.get(tuple(resolved))
        if variants is None or variant not in variants:
            return None
        return variants[variant]

    def resolve_qualified(self, file_index, segments, pos):
        """Canonical path of a qualified `A::B::C` mention, or None,
        or AMBIGUOUS. Keyword heads walk the module tree; bare heads
        resolve through local definitions, visible imports and
        aliases, then continue hop by hop."""
        if not segments:
            return None
        first, rest = segments[0], segments[1:]
        if first in ("crate", "self", "super", "p11scope", "Self"):
            resolved = self.resolve_module_path(file_index, segments, pos)
            return resolved
        local = file_index.resolve_local_type(first, pos)
        if local is not None:
            current = list(local)
        else:
            mapping, _ = self.visible_imports(file_index, pos)
            if first in mapping:
                current = list(mapping[first])
            elif first in file_index.aliases:
                current = normalize_type(
                    file_index.aliases[first], file_index, self, pos
                )
                if not current:
                    return None
            else:
                return None
        requester = self.module_scope_of(file_index, pos)
        for segment in rest:
            resolved = self.resolve_in_module(current, segment, requester)
            if resolved is None or resolved is AMBIGUOUS:
                return resolved
            current = resolved
        return current or None


# ---------------------------------------------------------------------------
# Attribution drivers.
# ---------------------------------------------------------------------------

DECL_RE = re.compile(
    r"^\s*(?:pub(?:\s*\([^)]*\))?\s+)?"
    r"(fn|enum|struct|const|static|type|trait|mod)\s+(" + IDENT + r")\b"
)


def is_declaration_line(line, ident):
    match = DECL_RE.match(line)
    return bool(match) and match.group(2) == ident


def bare_mentions(blanked, code, ident):
    """(offset, line_text) for word matches of ident in code spans."""
    out = []
    for match in re.finditer(r"\b" + re.escape(ident) + r"\b", blanked):
        start, end = match.span()
        if not all(code[start:end]):
            continue
        line_start = blanked.rfind("\n", 0, start) + 1
        line_end = blanked.find("\n", end)
        if line_end < 0:
            line_end = len(blanked)
        out.append((start, blanked[line_start:line_end]))
    return out


def surrounding_path(blanked, start, end):
    """Expand a word match to its full `a::b::Ident::c` path and tell
    whether Ident is the head, middle or tail."""
    left = start
    while True:
        probe = blanked[max(0, left - 2) : left]
        if probe == "::":
            head = re.search(IDENT + r"$", blanked[: left - 2])
            if not head:
                break
            left = head.start()
        else:
            break
    right = end
    while blanked[right : right + 2] == "::":
        tail = re.match(r"::(" + IDENT + r")", blanked[right:])
        if not tail:
            break
        right += tail.end()
    path = blanked[left:right]
    segments = path.split("::")
    ident = blanked[start:end]
    if len(segments) == 1:
        return segments, "bare"
    if segments[0] == ident:
        return segments, "head"
    if segments[-1] == ident:
        return segments, "tail"
    return segments, "middle"


def attribute_bare(tree, file_index, ident, canonical, match_start, match_end):
    """Decide a bare-identifier mention: "keep", "drop" or "decl".

    keep: the mention provably names the mirrored item. drop: it
    provably names something else or sits outside code. decl: this
    line declares the mirrored item.
    """
    blanked = file_index.blanked
    if not file_index.in_code(match_start, match_end):
        return "drop"
    line_start = blanked.rfind("\n", 0, match_start) + 1
    line_end = blanked.find("\n", match_end)
    line = blanked[line_start if line_end >= 0 else len(blanked):]
    if is_declaration_line(line, ident):
        # A declaration line names the item it declares: keep only
        # when this file+scope is the canonical home.
        home = file_index.resolve_local_type(ident, match_start)
        if home is None:
            home = file_index.resolve_local_value(ident, match_start)
        if home is not None and list(home) == canonical:
            return "decl"
        return "drop"
    use_span = file_index.in_use_span(match_start)
    if use_span is not None:
        statement = blanked[use_span[0] : use_span[1]]
        inner = USE_RE.search(statement)
        _, entries = split_use_group(inner.group(1) if inner else statement)
        for segments, alias in entries:
            source = segments[-1] if segments else ""
            if ident != alias and ident != source:
                continue
            resolved = tree.resolve_qualified(
                file_index, segments, match_start
            )
            if resolved is AMBIGUOUS:
                return "keep"
            if resolved is None:
                return "drop"
            return "keep" if resolved == canonical else "drop"
        return "drop"
    segments, position = surrounding_path(blanked, match_start, match_end)
    if position != "bare":
        if position == "tail":
            resolved = tree.resolve_qualified(file_index, segments, match_start)
            if resolved is AMBIGUOUS:
                return "keep"
            if resolved is None:
                return "drop"
            return "keep" if resolved == canonical else "drop"
        # Head/middle: the mention names the path prefix ending at
        # itself (`RefusalKind::CapacityWhole` uses RefusalKind).
        index = segments.index(ident)
        resolved = tree.resolve_qualified(
            file_index, segments[: index + 1], match_start
        )
        if resolved is AMBIGUOUS:
            return "keep"
        if resolved is None:
            return "drop"
        return "keep" if resolved == canonical else "drop"
    # Bare ident: local definitions shadow imports.
    home = file_index.resolve_local_type(ident, match_start)
    if home is not None:
        return "keep" if list(home) == canonical else "drop"
    home = file_index.resolve_local_value(ident, match_start)
    if home is not None:
        return "keep" if list(home) == canonical else "drop"
    mapping, ambiguous = tree.visible_imports(file_index, match_start)
    if ident in mapping:
        return "keep" if mapping[ident] == canonical else "drop"
    if ident in ambiguous:
        return "keep"
    if ident in file_index.aliases:
        return "drop"
    if tree.has_glob_at(file_index, match_start):
        return "keep"
    return "drop"


def enclosing_fn(file_index, pos):
    """(params_text, body_text, body_base) of the innermost fn
    containing pos, or None. Searches file-level and nested fns."""
    best = None
    for start, end in file_index._fn_spans:
        if start <= pos < end and (best is None or start > best[0]):
            best = (start, end)
    if best is None:
        return None
    start, end = best
    match = FN_NAME_RE.match(file_index.blanked, start)
    if not match:
        return None
    params, _, sig_end = parse_fn_signature(file_index.blanked, match.end())
    tail = file_index.blanked[sig_end : sig_end + 200]
    brace = re.match(r"\s*where\b[^{]*\{|\s*\{", tail)
    if not brace:
        return None
    open_brace = sig_end + brace.end() - 1
    return params or "", file_index.blanked[open_brace:end], open_brace


def extract_receiver(blanked, code, dot_pos):
    """The receiver expression text before the `.` at dot_pos, or None.

    Walks left over balanced brackets, dotted chains, turbofish and
    `?`; stops at statement boundaries and operators.
    """
    pos = dot_pos - 1
    while pos >= 0 and blanked[pos] in " \t\n\r":
        pos -= 1
    end = pos + 1
    depth_paren = depth_brack = depth_brace = depth_angle = 0
    while pos >= 0:
        char = blanked[pos]
        if char in ")]}":
            if char == ")":
                depth_paren += 1
            elif char == "]":
                depth_brack += 1
            else:
                depth_brace += 1
        elif char in "([{":
            if char == "(":
                depth_paren -= 1
            elif char == "[":
                depth_brack -= 1
            else:
                depth_brace -= 1
            if depth_paren < 0 or depth_brack < 0 or depth_brace < 0:
                break
        elif char == ">":
            # `=>` / `->` are boundaries, not brackets.
            if pos > 0 and blanked[pos - 1] in "=-":
                break
            depth_angle += 1
        elif char == "<":
            depth_angle -= 1
            if depth_angle < 0:
                break
        elif depth_paren == depth_brack == depth_brace == 0:
            if char in ";{}(,)":
                break
            if char in "=<>!&|+*-/%^":
                # `::`, `->` and `=>` belong to the expression.
                if blanked[pos - 1 : pos + 1] == "::":
                    pos -= 1
                    continue
                if char in "->" and blanked[pos - 1 : pos + 1] in ("->", "=>"):
                    break
                if char not in "?:.":
                    # `?` and `.` continue chains; `:` needs care.
                    if char == ":" and blanked[pos - 1 : pos + 1] != "::":
                        break
                    if char != ":":
                        break
            if char == "?":
                pass
        pos -= 1
    receiver = blanked[pos + 1 : end].strip()
    # Strip a leading statement keyword the walk kept (`return x`,
    # `let x = y`): cut after the last depth-0 `let`/`return`.
    # (Operators and brackets already bound the walk, so only
    # keywords can leak in.)
    depth_paren = depth_brack = depth_brace = 0
    cut, index = 0, 0
    while index < len(receiver):
        char = receiver[index]
        if char in "([{":
            if char == "(":
                depth_paren += 1
            elif char == "[":
                depth_brack += 1
            else:
                depth_brace += 1
        elif char in ")]}":
            if char == ")":
                depth_paren -= 1
            elif char == "]":
                depth_brack -= 1
            else:
                depth_brace -= 1
        elif depth_paren == depth_brack == depth_brace == 0:
            keyword = re.match(r"(let|return)\b", receiver[index:])
            if keyword:
                cut = index + keyword.end()
        index += 1
    receiver = receiver[cut:].strip()
    if not receiver or len(receiver) > 2000:
        return None
    return receiver


def resolve_method_call(tree, file_index, scope_canon, name, dot_pos):
    """Resolve one `.name(` call: "keep", "drop" or "maybe".

    keep: the receiver is provably the scope type. drop: provably
    another type. maybe: genuinely ambiguous (macros, opaque shapes,
    unparsed regions) — listed conservatively with tag M.
    """
    if not file_index.in_code(dot_pos, dot_pos + 1):
        return "drop"
    if file_index.in_macro_def(dot_pos):
        return "maybe"
    receiver = extract_receiver(file_index.blanked, file_index.code, dot_pos)
    if receiver is None:
        return "maybe"
    found = enclosing_fn(file_index, dot_pos)
    if found is None:
        # Outside any fn (const/static initializer): only resolve
        # trivial constructor receivers.
        simple = re.match(
            r"^((?:" + IDENT + r"::)+)(" + IDENT + r")\s*\(.*\)$", receiver
        )
        if simple:
            head = simple.group(1).rstrip(":")
            resolved = normalize_type(
                head, file_index, tree, dot_pos
            )
            if resolved is not None:
                return "keep" if resolved == scope_canon else "drop"
        return "maybe"
    params, body, base = found
    flow = FlowResolver(file_index, tree, body, base, params)
    try:
        resolved = flow.type_of_expr(receiver, dot_pos - base)
    except RecursionError:
        return "maybe"
    if resolved is None:
        return "maybe"
    canonical = normalize_type(resolved, file_index, tree, dot_pos)
    if canonical is None:
        return "maybe"
    return "keep" if canonical == scope_canon else "drop"


def method_mentions(blanked, code, name):
    """(dot_offset, kind) for `.name(` call sites in code spans,
    including turbofish `::<>` between the name and the paren."""
    out = []
    for match in re.finditer(
        r"\.\s*" + re.escape(name) + r"\s*(::\s*<[^()]*>)?\s*\(", blanked
    ):
        if all(code[match.start() : match.end()]):
            out.append((match.start(), "call"))
    return out


def inventory_methods(tree, old_file, scope, name, scope_canon):
    """Rows for one `Scope::name` item: declarations (D), qualified
    uses (U) and receiver-resolved calls (U/M)."""
    rows = []
    # Declarations: `fn name` directly in `impl Scope` in the old file.
    index = tree.files.get(old_file)
    if index is not None:
        for method in index.methods:
            if method["name"] != name:
                continue
            target = tree.impl_target_canonical(index, method["target"], 0)
            if target == scope_canon:
                rows.append((old_file, method["line"], "D", f"{scope}::{name}"))
    # Qualified mentions `X::name` anywhere: keep iff X is the scope.
    for path, file_index in tree.files.items():
        blanked = file_index.blanked
        for match in re.finditer(
            r"(?<![:A-Za-z0-9_])((?:" + IDENT + r"::)+)" + re.escape(name) + r"\b",
            blanked,
        ):
            if not file_index.in_code(*match.span()):
                continue
            segments = match.group(0).split("::")
            resolved = tree.resolve_qualified(file_index, segments[:-1], match.start())
            if resolved is AMBIGUOUS:
                rows.append(
                    (path, line_of(file_index.starts, match.start()), "M", f"{scope}::{name}")
                )
            elif resolved == scope_canon:
                rows.append(
                    (path, line_of(file_index.starts, match.start()), "U", f"{scope}::{name}")
                )
    # Receiver-resolved calls.
    for path, file_index in tree.files.items():
        for dot_pos, _ in method_mentions(file_index.blanked, file_index.code, name):
            verdict = resolve_method_call(
                tree, file_index, scope_canon, name, dot_pos
            )
            if verdict == "keep":
                rows.append(
                    (path, line_of(file_index.starts, dot_pos), "U", f"{scope}::{name}")
                )
            elif verdict == "maybe":
                rows.append(
                    (path, line_of(file_index.starts, dot_pos), "M", f"{scope}::{name}")
                )
    return rows


def inventory_bare(tree, ident, canonical):
    """Rows for one bare item via import-aware attribution,
    including renamed-import aliases (`use P::Item as Alias`)."""
    rows = []
    for path, file_index in tree.files.items():
        spellings = [ident]
        seen = set()
        for _, _, name, target, _, _ in file_index.import_entries:
            if name != ident and list(target) == canonical and name not in seen:
                seen.add(name)
                spellings.append(name)
        for spelling in spellings:
            for offset, _ in bare_mentions(
                file_index.blanked, file_index.code, spelling
            ):
                end = offset + len(spelling)
                verdict = attribute_bare(
                    tree, file_index, spelling, canonical, offset, end
                )
                if verdict == "keep":
                    rows.append((path, line_of(file_index.starts, offset), "U", ident))
                elif verdict == "decl":
                    rows.append((path, line_of(file_index.starts, offset), "D", ident))
    return rows


def parse_mirrors(path):
    """(old_file, item) rows from MIRRORS.toml in file order."""
    import re as _re

    rows, old_file = [], None
    with open(path) as handle:
        for line in handle:
            match = _re.match(r'old_file = "(.*)"', line)
            if match:
                old_file = match.group(1)
            match = _re.match(r'item = "(.*)"', line)
            if match:
                rows.append((old_file, match.group(1)))
    return rows


def main(argv):
    parser = argparse.ArgumentParser(description="type-aware caller inventory")
    parser.add_argument("--root", default=None)
    parser.add_argument("--mirrors", default="src/records/MIRRORS.toml")
    parser.add_argument("--files", nargs="*", default=None)
    args = parser.parse_args(argv)
    root = args.root or run_git(".", "rev-parse", "--show-toplevel").strip()
    if not root:
        print("callers_resolve: not a git tree", file=sys.stderr)
        return 2
    if args.files:
        files = args.files
    else:
        files = run_git(root, "ls-files", "*.rs", ":!src/records/*").split()
        files = [path for path in files if path.endswith(".rs")]
    import time as _time

    started = _time.time()
    sys.stderr.write(f"callers_resolve: indexing {len(files)} files\n")
    tree = Tree(root, files)
    sys.stderr.write(f"callers_resolve: indexed in {_time.time() - started:.1f}s\n")
    mirrors_path = (
        args.mirrors
        if os.path.isabs(args.mirrors)
        else os.path.join(root, args.mirrors)
    )
    rows = []
    for old_file, item in parse_mirrors(mirrors_path):
        if "::" in item:
            scope, name = item.rsplit("::", 1)
            scope_canon = tree.files[old_file].mod_path + [scope] if old_file in tree.files else None
            if scope_canon is None:
                print(f"callers_resolve: {old_file} not indexed", file=sys.stderr)
                continue
            rows.extend(inventory_methods(tree, old_file, scope, name, scope_canon))
        else:
            # Canonical home: the old file's module plus the item.
            canonical = None
            if old_file in tree.files:
                canonical = tree.files[old_file].mod_path + [item]
            if canonical is None:
                print(f"callers_resolve: {old_file} not indexed", file=sys.stderr)
                continue
            rows.extend(inventory_bare(tree, item, canonical))
    for path, line, tag, item in sorted(
        set(rows), key=lambda row: (row[0], row[1], row[2], row[3])
    ):
        print(f"{path}:{line}:{tag}:{item}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
