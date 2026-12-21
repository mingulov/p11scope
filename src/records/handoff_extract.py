# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Mechanical extraction of the owned-handoff vocabulary from run.rs.

Reads one file, or every `*.rs` under a directory outside its test
directories in path order, and finds every `const HANDOFF_<NAME>: &str = "<text>";` in
file order (`&'static str` spells the same type and matches too),
printing `NAME<TAB>TEXT` rows. The records test compares these
against the live ported consts for exact equality (order included:
a permutation fails). Anything off-grammar refuses with a typed
reason instead of guessing.
"""

import argparse
import re
import sys

HANDOFF_RE = re.compile(
    r"(?:pub(?:\s*\([^)]*\))?\s+)?const\s+"
    r"(HANDOFF_[A-Z0-9_]+)\s*:\s*&\s*(?:'static\s+)?str\b\s*=\s*"
    r'"((?:[^"\\\n]|\\.)*)"\s*;',
    re.DOTALL,
)


class Refusal(Exception):
    def __init__(self, reason, detail=""):
        super().__init__(f"REFUSAL {reason} {detail}".rstrip())
        self.reason = reason
        self.detail = detail


def rust_unescape(raw):
    """Unescape a Rust string body (no raw strings)."""
    out, i = [], 0
    simple = {
        "n": "\n",
        "r": "\r",
        "t": "\t",
        "\\": "\\",
        '"': '"',
        "'": "'",
        "0": "\0",
    }
    while i < len(raw):
        char = raw[i]
        if char != "\\":
            out.append(char)
            i += 1
            continue
        if i + 1 >= len(raw):
            raise Refusal("handoff-bad-escape", raw[-10:])
        esc = raw[i + 1]
        if esc in simple:
            out.append(simple[esc])
            i += 2
        elif esc == "x":
            digits = raw[i + 2 : i + 4]
            if len(digits) != 2 or not all(
                c in "0123456789abcdefABCDEF" for c in digits
            ):
                raise Refusal("handoff-bad-escape", raw[i : i + 6])
            out.append(chr(int(digits, 16)))
            i += 4
        elif esc == "u":
            match = re.match(r"u\{([0-9a-fA-F_]+)\}", raw[i + 1 :])
            if not match:
                raise Refusal("handoff-bad-escape", raw[i : i + 10])
            out.append(chr(int(match.group(1).replace("_", ""), 16)))
            i += 1 + match.end()
        elif esc == "\n":
            i += 2
            while i < len(raw) and raw[i] in " \t\n\r":
                i += 1
        else:
            raise Refusal("handoff-bad-escape", raw[i : i + 4])
    return "".join(out)


def extract(text):
    """[(name, value)] in file order; refuses off-grammar shapes."""
    rows = []
    seen = set()
    for match in HANDOFF_RE.finditer(text):
        name, raw = match.group(1), match.group(2)
        if name in seen:
            raise Refusal("handoff-duplicate", name)
        seen.add(name)
        value = rust_unescape(raw)
        # The NAME<TAB>TEXT framing cannot carry line breaks:
        # refuse loudly instead of emitting unparseable rows.
        if "\n" in value or "\r" in value:
            raise Refusal("handoff-control-char", name)
        rows.append((name, value))
    # Off-grammar HANDOFF consts must not pass silently: any
    # `const HANDOFF_` the grammar missed is a refusal.
    for match in re.finditer(r"const\s+(HANDOFF_[A-Z0-9_]+)\b", text):
        if match.group(1) not in seen:
            # Non-reference consts (u64 flags) are out of scope by
            # type; every `&`-typed const the grammar missed is a
            # refusal (`&String`, `concat!` values, odd spacing...).
            # `&'static str` spells the same type and matches the
            # grammar above, so it never reaches this check.
            after = text[match.end() : match.end() + 40]
            if re.match(r"\s*:\s*&", after):
                raise Refusal("handoff-off-grammar", match.group(1))
    if not rows:
        raise Refusal("handoff-empty", "no HANDOFF &str consts")
    return rows


def main(argv):
    parser = argparse.ArgumentParser(description="extract handoff vocabulary")
    parser.add_argument("--run", default="src/run.rs")
    parser.add_argument("--root", default=None)
    args = parser.parse_args(argv)
    import os

    root = args.root
    if root is None:
        import subprocess

        out = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
            text=True,
        )
        root = out.stdout.strip() or "."
    path = args.run if os.path.isabs(args.run) else os.path.join(root, args.run)
    try:
        if os.path.isdir(path):
            texts = []
            children = []
            for parent, dirs, names in os.walk(path):
                dirs[:] = [name for name in dirs if not name.endswith("tests")]
                children += [os.path.join(parent, name)
                             for name in names if name.endswith(".rs")]
            for child in sorted(children):
                with open(child) as handle:
                    texts.append(handle.read())
            text = ""
            for piece in texts:
                if text and not text.endswith("\n") and not piece.startswith("\n"):
                    text += "\n"
                text += piece
        else:
            with open(path) as handle:
                text = handle.read()
    except OSError:
        print(f"REFUSAL handoff-missing {path}", file=sys.stderr)
        return 2
    try:
        for name, value in extract(text):
            print(f"{name}\t{value}")
    except Refusal as refusal:
        print(str(refusal), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
