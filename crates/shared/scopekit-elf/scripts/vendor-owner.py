#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Vendor the v0.8.1 ELF owner into scopekit-elf, or prove the copy.

The crate re-extracts its ELF facts from the in-tree owner instead of
re-implementing them: every file under `src/owner/` is generated from
the owner sources named in `VENDORED.toml` by a fixed, declared
transformation (test-module declarations dropped, owner module paths
re-rooted under `crate::owner::`, a generated-file banner prepended).
Nothing under `src/owner/` is edited by hand, except the one declared
wiring file `src/owner/mod.rs`, which `VENDORED.toml` pins by the sha256
of its exact bytes.

Usage (from the repository root):
  python3 -I crates/shared/scopekit-elf/scripts/vendor-owner.py --write
  python3 -I crates/shared/scopekit-elf/scripts/vendor-owner.py --check
  python3 -I crates/shared/scopekit-elf/scripts/vendor-owner.py --self-test

`--check` regenerates every file twice, from the pinned base revision
(`git show BASE:path`) and from the working-tree owner, and requires
both to equal the committed copy byte for byte (raw bytes, never
decoded text, so a newline or encoding change is a mismatch). Every
generated file must carry the source file's own SPDX-License-Identifier
and SPDX-FileCopyrightText lines, copied from the source by the
generator. The whole `src/owner/` tree is closed: the walk is recursive
and refuses any file, directory or link `VENDORED.toml` does not
declare. A base mismatch means
the copy was edited; a working-tree mismatch means the owner drifted
after the base and the crate must be re-vendored (and re-reviewed)
before it can claim parity. Every refusal names the file.
"""

import os
import re
import subprocess
import sys
import tomllib

LANE = "crates/shared/scopekit-elf"
HITS = {}


def fail(message):
    print(f"vendor-owner: FAIL: {message}")
    sys.exit(1)


def blank(text):
    """Same-length view with comments, strings and char literals blanked."""
    out = []
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
            continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(re.sub(r"[^\n]", " ", text[i:j]))
            i = j
            continue
        m = re.match(r'b?r(#*)"', text[i:]) if c in "br" and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")) else None
        if m:
            close = '"' + m.group(1)
            j = text.find(close, i + len(m.group(0)))
            j = n if j < 0 else j + len(close)
            out.append(re.sub(r"[^\n]", " ", text[i:j]))
            i = j
            continue
        if c == '"' or (c == "b" and i + 1 < n and text[i + 1] == '"' and (i == 0 or not text[i - 1].isalnum())):
            j = i + (2 if c == "b" else 1)
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append(re.sub(r"[^\n]", " ", text[i : j + 1]))
            i = j + 1
            continue
        if c == "'":
            m = re.match(r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]+\}|.)|[^\\'\n])'", text[i:])
            if m:
                out.append(" " * len(m.group(0)))
                i += len(m.group(0))
                continue
        out.append(c)
        i += 1
    return "".join(out)


def block_end(view, start):
    """Index just past the `}` closing the first `{` at or after start."""
    depth = 0
    i = view.index("{", start)
    while i < len(view):
        if view[i] == "{":
            depth += 1
        elif view[i] == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    fail("unbalanced braces")


def item_span(text, view, name):
    """Span of one top-level item, with its leading docs and attributes."""
    pat = re.compile(
        r"(?m)^(?:pub(?:\([^)]*\))?\s+)?(?:const\s+fn|fn|struct|enum|const|static|type)\s+"
        + re.escape(name)
        + r"\b"
    )
    hits = list(pat.finditer(view))
    if len(hits) != 1:
        fail(f"item {name}: {len(hits)} top-level definitions (want 1)")
    start = hits[0].start()
    # The item body opens at the first `{` or `;` outside (...)/[...]
    # (a `[u8; 32]` in a signature is not the item's end).
    nest = 0
    end = None
    for i in range(start, len(view)):
        ch = view[i]
        if ch in "([":
            nest += 1
        elif ch in ")]":
            nest -= 1
        elif nest == 0 and ch == ";":
            end = i + 1
            break
        elif nest == 0 and ch == "{":
            end = block_end(view, i)
            break
    if end is None:
        fail(f"item {name}: no body")
    # Leading attributes and doc comments belong to the item.
    lines = text[:start].split("\n")[:-1]
    keep = 0
    for line in reversed(lines):
        stripped = line.strip()
        if stripped.startswith("///") or stripped.startswith("#["):
            keep += 1
            continue
        break
    begin = start - sum(len(l) + 1 for l in lines[len(lines) - keep :])
    return begin, end


def strip_test_modules(text):
    """Drop `#[cfg(test)]` module declarations and inline test modules."""
    view = blank(text)
    cuts = []
    for m in re.finditer(r"(?m)^#\[cfg\(test\)\]\n(?:#\[path = \"[^\"]+\"\]\n)?mod [a-z_]+;\n", text):
        cuts.append((m.start(), m.end()))
    for m in re.finditer(r"(?m)^#\[cfg\(test\)\]\nmod [a-z_]+ \{", view):
        cuts.append((m.start(), block_end(view, m.start()) + 1))
    out = []
    pos = 0
    for start, end in sorted(cuts):
        # Drop one blank line the removed block leaves behind.
        cut_start = start - 1 if start >= 2 and text[start - 2 : start] == "\n\n" else start
        out.append(text[pos:cut_start])
        pos = end
    out.append(text[pos:])
    return "".join(out), len(cuts)


SPDX_PREFIXES = ("//! SPDX-License-Identifier:", "//! SPDX-FileCopyrightText:")


def spdx_lines(entry, text):
    """The source's two owner SPDX lines, verbatim (fail when absent)."""
    found = []
    for prefix in SPDX_PREFIXES:
        hits = [l for l in text.split("\n") if l.startswith(prefix)]
        if len(hits) < 1:
            fail(f"{entry['source']}: lacks the owner's {prefix.split(' ')[1]} line")
        found.append(hits[0])
    return found


def decode(raw, what):
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as error:
        fail(f"{what}: not UTF-8 ({error})")


def read_text(path):
    """Raw bytes decoded without newline translation."""
    with open(path, "rb") as handle:
        return decode(handle.read(), path)


def transform(entry, text, rewrites):
    spdx = spdx_lines(entry, text)
    if entry.get("items"):
        view = blank(text)
        parts = []
        for name in entry["items"]:
            begin, end = item_span(text, view, name)
            parts.append(text[begin:end])
        # The owner's SPDX lines come from the source, never the spec.
        body = "\n".join(spdx) + "\n" + entry["prelude"] + "\n" + "\n\n".join(parts) + "\n"
    else:
        body, removed = strip_test_modules(text)
        if removed != entry.get("test_modules", 0):
            fail(f"{entry['source']}: {removed} test modules dropped, spec says {entry.get('test_modules', 0)}")
    for pattern, replacement, _count in rewrites:
        body, hits = re.subn(pattern, replacement, body)
        HITS[pattern] = HITS.get(pattern, 0) + hits
    banner = (
        "// GENERATED by crates/shared/scopekit-elf/scripts/vendor-owner.py from\n"
        f"// {entry['source']} at the pinned base; do not edit (see VENDORED.toml).\n"
    )
    # The source-tree license gate requires the SPDX header on line 1.
    # Preserve both original lines, then add generated provenance.
    header = "\n".join(spdx) + "\n"
    if not body.startswith(header):
        fail(f"{entry['dest']}: generated body does not start with the owner's SPDX lines")
    return header + banner + body[len(header):]


def fn_text(text, name):
    """The text of top-level `fn name` from `fn` to its closing brace."""
    view = blank(text)
    hits = list(re.finditer(r"(?m)^fn " + re.escape(name) + r"\b", view))
    if len(hits) != 1:
        return None
    return text[hits[0].start() : block_end(view, hits[0].start())]


def show(rev, path):
    run = subprocess.run(["git", "show", f"{rev}:{path}"], capture_output=True)
    if run.returncode != 0:
        fail(f"git show {rev}:{path}: {run.stderr.decode('utf-8', 'replace').strip()}")
    return decode(run.stdout, f"{rev}:{path}")


WIRING = "src/owner/mod.rs"


def check_wiring(spec, dests):
    """Close the whole src/owner/ tree: declared files plus the one
    pinned wiring file, nothing else (recursive; links, directories and
    non-`.rs` payloads included)."""
    import hashlib

    wiring = spec.get("wiring")
    if not wiring or wiring.get("dest") != WIRING or not wiring.get("sha256"):
        fail(f"VENDORED.toml: [wiring] must pin {WIRING} by sha256")
    wiring_path = os.path.join(LANE, WIRING)
    if wiring_path in dests:
        fail(f"{WIRING}: declared both generated and wiring")
    root = os.path.join(LANE, "src/owner")
    found = set()
    for here, dirnames, filenames in os.walk(root, followlinks=False):
        for name in dirnames + filenames:
            path = os.path.join(here, name)
            if os.path.islink(path) or os.path.isdir(path):
                fail(f"{path}: directories and links are not declared in VENDORED.toml")
            if not os.path.isfile(path):
                fail(f"{path}: not a regular file")
            found.add(path)
    expected = dests | {wiring_path}
    if found != expected:
        fail(f"src/owner files not in VENDORED.toml: {sorted(found - expected)}; missing: {sorted(expected - found)}")
    with open(wiring_path, "rb") as handle:
        digest = hashlib.sha256(handle.read()).hexdigest()
    if digest != wiring["sha256"]:
        fail(f"{WIRING}: bytes differ from the pinned sha256 (have {digest})")


def self_test():
    """Every refusal fires on a planted defect in a scratch repository."""
    import shutil
    import tempfile

    # The twin carries one literal of every kind: the proof compares raw
    # bytes, never a literal-blanked view, so a one-byte change inside
    # any literal must refuse.
    TWIN = (
        "fn eh_twin() -> u8 {\n"
        "    let _ = (\"ts (deleted)\", r#\"tr (deleted)\"#, b\"tb (deleted)\", 't', b'u');\n"
        "    1\n"
        "}\n"
    )
    REASONS = (
        "fn reasons() {\n"
        "    let _ = (\"s (deleted)\", r#\"r (deleted)\"#, b\"b (deleted)\", 'c', b'd');\n"
        "}\n"
    )
    SPDX = (
        "//! SPDX-License-Identifier: GPL-3.0-or-later\n"
        "//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\n"
    )
    PART = SPDX + "pub fn keep() -> u8 {\n    7\n}\n\npub fn drop_me() -> u8 {\n    8\n}\n"
    MOD = "pub(crate) mod walk;\npub(crate) mod part;\n"
    owner = (
        SPDX +
        "//! owner\n"
        "pub fn walk(name: &str) -> bool {\n"
        "    crate::elf_part::seen();\n"
        "    name == \"C_GetInterface\" || name == \"C_GetInterfaceList\"\n"
        "}\n"
        "\n"
        + TWIN
        + "\n"
        + REASONS
        + "\n"
        "#[cfg(test)]\n"
        "#[path = \"walk_tests.rs\"]\n"
        "mod tests;\n"
    )
    spec = (
        'base = "BASE"\n'
        "[[rewrite]]\n"
        "pattern = '\\bcrate::(elf_part)\\b'\n"
        "replacement = 'crate::owner::\\1'\n"
        "[[rewrite]]\n"
        "pattern = 'name == \"C_GetInterface\" \\|\\| name == \"C_GetInterfaceList\"'\n"
        "replacement = 'crate::presence::named(name)'\n"
        "count = 1\n"
        "[[file]]\n"
        'source = "owner/walk.rs"\n'
        'dest = "src/owner/walk.rs"\n'
        "test_modules = 1\n"
        "[[twin]]\n"
        'crate_file = "src/twins.rs"\n'
        'owner_file = "src/owner/walk.rs"\n'
        'items = ["eh_twin"]\n'
        "[[file]]\n"
        'source = "owner/part.rs"\n'
        'dest = "src/owner/part.rs"\n'
        'prelude = "//! partial\\n"\n'
        'items = ["keep"]\n'
        "[wiring]\n"
        'dest = "src/owner/mod.rs"\n'
        'sha256 = "MODSHA"\n'
    )
    import hashlib
    MODSHA = hashlib.sha256(MOD.encode()).hexdigest()
    spec = spec.replace("MODSHA", MODSHA)
    results = []
    here = os.getcwd()
    scratch = tempfile.mkdtemp(prefix="vendor-owner-selftest-")

    def git(*args):
        subprocess.run(["git", *args], cwd=scratch, capture_output=True, check=True)

    def run(argv):
        global HITS
        HITS = {}
        os.chdir(scratch)
        try:
            return main(argv)
        except SystemExit as exit_:
            return exit_.code
        finally:
            os.chdir(here)

    def write(rel, text):
        path = os.path.join(scratch, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as handle:
            handle.write(text)

    try:
        lane = os.path.join(scratch, LANE)
        write("owner/walk.rs", owner)
        write("owner/part.rs", PART)
        write("owner/nospdx.rs", "pub fn bare() -> u8 {\n    1\n}\n")
        git("init", "-q")
        git("add", "-A")
        git("-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "base")
        base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=scratch, capture_output=True,
                              text=True, check=True).stdout.strip()
        write(f"{LANE}/VENDORED.toml", spec.replace("BASE", base))
        write(f"{LANE}/src/twins.rs", TWIN)
        write(f"{LANE}/src/owner/mod.rs", MOD)
        results.append(("write", run(["--write"]) == 0))
        copy = open(os.path.join(lane, "src/owner/walk.rs")).read()
        results.append(("full copy starts with its source SPDX lines", copy.startswith(SPDX)))
        results.append(("rewrites applied", "crate::owner::elf_part::seen" in copy
                        and "crate::presence::named(name)" in copy and "mod tests;" not in copy))
        results.append(("green check", run(["--check"]) == 0))
        part = open(os.path.join(lane, "src/owner/part.rs")).read()
        results.append(("partial copy starts with its source SPDX lines",
                        part.startswith(SPDX) and "drop_me" not in part))

        def write_bytes(rel, data):
            with open(os.path.join(scratch, rel), "wb") as handle:
                handle.write(data)

        def red(name, mutate, restore):
            mutate()
            results.append((name, run(["--check"]) == 1))
            restore()
            results.append((f"{name} (restored)", run(["--check"]) == 0))

        dest = os.path.join(lane, "src/owner/walk.rs")
        red("hand edit of the copy",
            lambda: write(f"{LANE}/src/owner/walk.rs", copy + "// edit\n"),
            lambda: write(f"{LANE}/src/owner/walk.rs", copy))
        red("owner drift after the base",
            lambda: write("owner/walk.rs", owner + "// drift\n"),
            lambda: write("owner/walk.rs", owner))
        good_spec = spec.replace("BASE", base)
        red("counted rewrite misses",
            lambda: write(f"{LANE}/VENDORED.toml", good_spec.replace("count = 1", "count = 2")),
            lambda: write(f"{LANE}/VENDORED.toml", good_spec))
        red("test-module count disagrees",
            lambda: write(f"{LANE}/VENDORED.toml", good_spec.replace("test_modules = 1", "test_modules = 0")),
            lambda: write(f"{LANE}/VENDORED.toml", good_spec))
        red("twin differs from the owner",
            lambda: write(f"{LANE}/src/twins.rs", TWIN.replace("    1\n", "    2\n")),
            lambda: write(f"{LANE}/src/twins.rs", TWIN))
        literals = [
            ("str", '"s (deleted)"', '"s (deletee)"', '"ts (deleted)"', '"ts (deletee)"'),
            ("raw str", 'r#"r (deleted)"#', 'r#"r (deletee)"#', 'r#"tr (deleted)"#', 'r#"tr (deletee)"#'),
            ("byte str", 'b"b (deleted)"', 'b"b (deletee)"', 'b"tb (deleted)"', 'b"tb (deletee)"'),
            ("char", "'c'", "'k'", "'t'", "'v'"),
            ("byte char", "b'd'", "b'e'", "b'u'", "b'w'"),
        ]
        for kind, before, after, twin_before, twin_after in literals:
            assert copy.count(before) == 1 and owner.count(before) == 1, kind
            assert TWIN.count(twin_before) == 1 and copy.count(twin_before) == 1, kind
            red(f"{kind} literal changed in the copy",
                lambda b=before, a=after: write(f"{LANE}/src/owner/walk.rs", copy.replace(b, a)),
                lambda: write(f"{LANE}/src/owner/walk.rs", copy))
            red(f"{kind} literal drifted in the owner",
                lambda b=before, a=after: write("owner/walk.rs", owner.replace(b, a)),
                lambda: write("owner/walk.rs", owner))
            # The copy re-vendored from a drifted working-tree owner
            # without a base bump: only the base comparison sees it.
            red(f"{kind} literal re-vendored from a drifted owner",
                lambda b=before, a=after: (write("owner/walk.rs", owner.replace(b, a)),
                                           write(f"{LANE}/src/owner/walk.rs", copy.replace(b, a))),
                lambda: (write("owner/walk.rs", owner), write(f"{LANE}/src/owner/walk.rs", copy)))
            red(f"{kind} literal changed in the twin",
                lambda b=twin_before, a=twin_after: write(f"{LANE}/src/twins.rs", TWIN.replace(b, a)),
                lambda: write(f"{LANE}/src/twins.rs", TWIN))
        red("partial copy loses the SPDX lines",
            lambda: write(f"{LANE}/src/owner/part.rs", part.replace(SPDX, "")),
            lambda: write(f"{LANE}/src/owner/part.rs", part))
        red("partial copy loses one SPDX line",
            lambda: write(f"{LANE}/src/owner/part.rs", part.replace(SPDX.split("\n")[1] + "\n", "")),
            lambda: write(f"{LANE}/src/owner/part.rs", part))
        red("full copy loses the SPDX lines",
            lambda: write(f"{LANE}/src/owner/walk.rs", copy.replace(SPDX, "")),
            lambda: write(f"{LANE}/src/owner/walk.rs", copy))
        red("full copy changes an SPDX line",
            lambda: write(f"{LANE}/src/owner/walk.rs", copy.replace("2026 Denis", "2027 Denis")),
            lambda: write(f"{LANE}/src/owner/walk.rs", copy))
        red("copy newline style changed (raw bytes compared)",
            lambda: write_bytes(f"{LANE}/src/owner/walk.rs", copy.replace("\n", "\r\n").encode()),
            lambda: write(f"{LANE}/src/owner/walk.rs", copy))
        red("partial copy newline style changed (no twin to catch it)",
            lambda: write_bytes(f"{LANE}/src/owner/part.rs", part.replace("\n", "\r\n").encode()),
            lambda: write(f"{LANE}/src/owner/part.rs", part))
        red("copy encoding changed (non-UTF-8 byte)",
            lambda: write_bytes(f"{LANE}/src/owner/walk.rs", copy.encode() + b"// \xff\n"),
            lambda: write(f"{LANE}/src/owner/walk.rs", copy))
        red("wiring file edited",
            lambda: write(f"{LANE}/src/owner/mod.rs", MOD + "pub(crate) mod extra;\n"),
            lambda: write(f"{LANE}/src/owner/mod.rs", MOD))
        red("wiring file newline style changed",
            lambda: write_bytes(f"{LANE}/src/owner/mod.rs", MOD.replace("\n", "\r\n").encode()),
            lambda: write(f"{LANE}/src/owner/mod.rs", MOD))
        red("wiring file missing",
            lambda: os.remove(os.path.join(lane, "src/owner/mod.rs")),
            lambda: write(f"{LANE}/src/owner/mod.rs", MOD))
        red("wiring pin missing from the spec",
            lambda: write(f"{LANE}/VENDORED.toml", good_spec.replace("[wiring]", "[nowiring]")),
            lambda: write(f"{LANE}/VENDORED.toml", good_spec))
        red("nested stray file under src/owner",
            lambda: write(f"{LANE}/src/owner/extra/mod.rs", "pub fn unproven() {}\n"),
            lambda: shutil.rmtree(os.path.join(lane, "src/owner/extra")))
        red("empty directory under src/owner",
            lambda: os.makedirs(os.path.join(lane, "src/owner/hollow")),
            lambda: os.rmdir(os.path.join(lane, "src/owner/hollow")))
        red("symlink under src/owner",
            lambda: os.symlink("walk.rs", os.path.join(lane, "src/owner/alias.rs")),
            lambda: os.remove(os.path.join(lane, "src/owner/alias.rs")))
        red("non-rs payload under src/owner",
            lambda: write(f"{LANE}/src/owner/notes.txt", "x\n"),
            lambda: os.remove(os.path.join(lane, "src/owner/notes.txt")))
        # The generator refuses a source without the owner's SPDX lines.
        nospdx_spec = good_spec + (
            "[[file]]\n"
            'source = "owner/nospdx.rs"\n'
            'dest = "src/owner/nospdx.rs"\n'
            "test_modules = 0\n"
        )
        write(f"{LANE}/VENDORED.toml", nospdx_spec)
        results.append(("generator refuses a source without SPDX lines", run(["--write"]) == 1))
        write(f"{LANE}/VENDORED.toml", good_spec)
        results.append(("(restored) generator", run(["--write"]) == 0 and run(["--check"]) == 0))
        red("stray file under src/owner",
            lambda: write(f"{LANE}/src/owner/stray.rs", "// stray\n"),
            lambda: os.remove(os.path.join(lane, "src/owner/stray.rs")))
        red("missing copy",
            lambda: os.remove(dest),
            lambda: write(f"{LANE}/src/owner/walk.rs", copy))
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    bad = [name for name, ok in results if not ok]
    for name, ok in results:
        print(("PASS " if ok else "FAIL ") + name)
    print(f"vendor-owner self-test: {'green' if not bad else f'{len(bad)} failures'}")
    return 1 if bad else 0


def main(argv):
    if argv == ["--self-test"]:
        return self_test()
    if argv not in (["--write"], ["--check"]):
        print(__doc__)
        return 2
    spec = tomllib.load(open(os.path.join(LANE, "VENDORED.toml"), "rb"))
    base = spec["base"]
    rewrites = [(r["pattern"], r["replacement"], r.get("count")) for r in spec["rewrite"]]
    dests = set()
    for entry in spec["file"]:
        dest = os.path.join(LANE, entry["dest"])
        if dest in dests:
            fail(f"{dest}: named twice")
        dests.add(dest)
        from_base = transform(entry, show(base, entry["source"]), rewrites)
        if argv == ["--write"]:
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "wb") as handle:
                handle.write(from_base.encode("utf-8"))
            continue
        if not os.path.isfile(dest):
            fail(f"{dest}: missing; run --write")
        with open(dest, "rb") as handle:
            committed_bytes = handle.read()
        if committed_bytes != from_base.encode("utf-8"):
            fail(f"{dest}: differs from {entry['source']} at {base} (hand edit or stale spec)")
        live = transform(entry, read_text(entry["source"]), rewrites)
        if live.encode("utf-8") != committed_bytes:
            fail(f"{dest}: the owner {entry['source']} drifted after {base}; re-vendor and re-review")
    for pattern, _replacement, count in rewrites:
        # A counted rewrite must hit exactly that often over the copy
        # (each file transforms twice under --check: base and live).
        runs = 1 if argv == ["--write"] else 2
        if count is not None and HITS.get(pattern, 0) != count * runs:
            fail(f"rewrite {pattern!r}: {HITS.get(pattern, 0) // runs} hits, spec says {count}")
    # Test-only twins: crate items that must stay the owner's text.
    for twin in spec.get("twin", []):
        mine = read_text(os.path.join(LANE, twin["crate_file"]))
        theirs = read_text(os.path.join(LANE, twin["owner_file"]))
        for name in twin["items"]:
            ours = fn_text(mine, name)
            if ours is None or ours != fn_text(theirs, name):
                fail(f"{twin['crate_file']}: twin {name} differs from {twin['owner_file']}")
    if argv == ["--check"]:
        check_wiring(spec, dests)
    print(f"vendor-owner: {'wrote' if argv == ['--write'] else 'ok'} {len(dests)} files from {base}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
