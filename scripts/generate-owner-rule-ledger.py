#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Enumerate owner-rule trigger occurrences for the mention ledger.

FAIL CLOSED WITHOUT CLASSIFICATION: this script assigns no categories.
It enumerates every occurrence of the trigger tokens over the exact
surface and writes ledger entries keyed by (file, sha256); a human
writes every category and one-line reason. An occurrence with no entry
(or a blank category/reason) fails the contract test.

Surface: README.md, CHANGELOG.md, every README* in the repository,
docs/**/*.md except docs/superpowers/** and docs/notes/**, deploy/**
(all files), src/cli.rs help text (doc comments + string literals),
src/cli_validation.rs (the flag-validation text moved out of src/cli.rs;
a lib.rs sibling, so the cli.rs split read does not reach it),
src/inventory/**/*.rs gap text (doc comments + string literals; files
with "test" in the path are test code, not shipped text).

Units: .md and text files scan whole; .rs files contribute doc-comment
(`///`, `//!`) blocks and double-quoted / raw string literal contents
(the state machine below must match the Rust test's extractor exactly).
Each unit is sentence-split; each sentence carrying >=1 trigger token
is one occurrence keyed by (file, sha256(sentence)).

Usage:
  scripts/generate-owner-rule-ledger.py scan   # occurrence counts
  scripts/generate-owner-rule-ledger.py diff   # occurrences missing from
                                               # or stale in the ledger
  scripts/generate-owner-rule-ledger.py write  # rewrite
                                               # scripts/owner-rule-ledger.json
                                               # (preserves hand-written
                                               # categories/reasons for
                                               # unchanged sentences)
"""
import hashlib
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts", "lib"))
import splitsources
LEDGER = os.path.join(ROOT, "scripts", "owner-rule-ledger.json")
SCHEMA = "p11scope/owner-rule-ledger/v2"

TRIGGER_ORDER = ["--pid", "--cgroup", "run", "quiet", "idle",
                 "larger-host", "bigger-host", "narrow", "overlap",
                 "concurrency", "fewer", "--module", "--max-scan-pids",
                 "one-capture-per", "at-a-time"]

PATTERNS = {
    "--pid": re.compile(r"--pid"),
    "--cgroup": re.compile(r"--cgroup"),
    "quiet": re.compile(r"quiet", re.I),
    "idle": re.compile(r"\bidle\w*", re.I),
    "larger-host": re.compile(r"larger[ -]hosts?", re.I),
    "bigger-host": re.compile(r"bigger[ -]hosts?", re.I),
    "narrow": re.compile(r"\bnarrow\w*", re.I),
    "overlap": re.compile(r"\boverlap\w*", re.I),
    "concurrency": re.compile(r"concurr", re.I),
    "fewer": re.compile(r"\bfewer\b", re.I),
    "--module": re.compile(r"--module"),
    "--max-scan-pids": re.compile(r"--max-scan-pids"),
    "one-capture-per": re.compile(r"one capture per", re.I),
    "at-a-time": re.compile(r"at a time", re.I),
}

RUN_SCOPE = re.compile(r"`run`|p11scope run", re.I)
RUN_WORD = re.compile(r"\brun\b", re.I)
RUN_CONTEXT = re.compile(
    r"--pid|--cgroup|--system|\bscopes?\b|\buse\b|\buses\b|\busing\b"
    r"|\binstead\b|\brather\b|\bwith\b|\bchoose\b|\bprefer\b"
    r"|\bswitch\b|\bwrap\b|\bcapture\b", re.I)

CATEGORIES = ("describes-a-mode", "known-issue-fact", "not-advice",
              "known-later")

PRUNE_DIRS = (".git", "target", os.path.join("third-party", "src"))


def _walk(root, pred):
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        rel = os.path.relpath(dirpath, ".")
        dirnames[:] = [d for d in dirnames
                       if not d.startswith(".")
                       and os.path.normpath(os.path.join(rel, d))
                       not in PRUNE_DIRS]
        for fn in filenames:
            p = os.path.normpath(os.path.join(dirpath, fn))
            if pred(p):
                out.append(p)
    return out


def surface_files():
    out = ["README.md", "CHANGELOG.md", "src/cli.rs", "src/cli_validation.rs"]
    out += _walk("docs", lambda p: p.endswith(".md")
                 and not p.startswith("docs/superpowers" + os.sep)
                 and not p.startswith("docs/notes" + os.sep))
    out += _walk("deploy", lambda p: True)
    out += _walk("src/inventory", lambda p: p.endswith(".rs")
                 and "test" not in p.lower())
    out += _walk(".", lambda p: os.path.basename(p).startswith("README")
                 and os.path.isfile(p))
    return sorted(set(out))


def split_sentences(text):
    """Blank-line blocks, lines joined, split after .!? + whitespace."""
    sents = []
    for block in re.split(r"\n\s*\n", text):
        joined = re.sub(r"\s+", " ", block).strip()
        if not joined:
            continue
        for s in re.split(r"(?<=[.!?])\s+", joined):
            s = s.strip()
            if s:
                sents.append(s)
    return sents


def md_segments(text):
    """Whole-file text as one segment per blank-line block w/ start line."""
    segs = []
    cur = []
    start = 0
    for i, line in enumerate(text.split("\n"), 1):
        if line.strip() == "":
            if cur:
                segs.append(("\n".join(cur), start))
                cur = []
        else:
            if not cur:
                start = i
            cur.append(line)
    if cur:
        segs.append(("\n".join(cur), start))
    return segs


def rs_segments(text):
    """Doc-comment blocks + string literals as (text, start_line).

    State machine shared exactly with the Rust test: NORMAL, LINE,
    BLOCK (nested), STR (escapes kept raw), CHAR (validated 'x'/escapes
    only, else a lifetime quote), RAW (r"..." / r#"..."#).
    """
    segs = []
    n = len(text)
    i = 0
    line = 1
    doc_lines = []
    doc_start = 0

    def flush_doc():
        if doc_lines:
            segs.append(("\n".join(doc_lines), doc_start))
            doc_lines.clear()

    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
            i += 1
            # a doc block continues only on another doc line
            j = text.find("\n", i)
            nxt = text[i:] if j < 0 else text[i:j]
            if not nxt.strip().startswith(("///", "//!")):
                flush_doc()
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            if i + 2 < n and text[i + 2] in "/!":
                if not doc_lines:
                    doc_start = line
                j = text.find("\n", i)
                if j < 0:
                    j = n
                body = text[i + 3:j]
                if body.startswith(" "):
                    body = body[1:]
                doc_lines.append(body)
                i = j
                continue
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            flush_doc()
            depth = 1
            i += 2
            while i < n and depth > 0:
                if text[i] == "\n":
                    line += 1
                elif text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth += 1
                    i += 1
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    depth -= 1
                    i += 1
                i += 1
            continue
        if c == '"':
            flush_doc()
            start = line
            buf = []
            i += 1
            while i < n:
                d = text[i]
                if d == "\\" and i + 1 < n:
                    buf.append(d)
                    buf.append(text[i + 1])
                    i += 2
                    continue
                if d == '"':
                    i += 1
                    break
                if d == "\n":
                    line += 1
                buf.append(d)
                i += 1
            # Rust `\` continuations vanish in the visible string
            lit = re.sub(r"\\\n[ \t]*", "", "".join(buf))
            segs.append((lit, start))
            continue
        if c == "r" and i + 1 < n and text[i + 1] in '#"':
            j = i + 1
            hashes = 0
            while j < n and text[j] == "#":
                hashes += 1
                j += 1
            if j < n and text[j] == '"':
                flush_doc()
                start = line
                j += 1
                buf = []
                closer = '"' + "#" * hashes
                while j < n and not text.startswith(closer, j):
                    if text[j] == "\n":
                        line += 1
                    buf.append(text[j])
                    j += 1
                j += len(closer)
                i = j
                lit = re.sub(r"\\\n[ \t]*", "", "".join(buf))
                segs.append((lit, start))
                continue
            i += 1
            continue
        if c == "'":
            # char literal only for 'x' / escapes; else a lifetime quote
            if i + 2 < n and text[i + 2] == "'":
                i += 3
                continue
            if i + 1 < n and text[i + 1] == "\\":
                j = i + 2
                while j < n and text[j] != "'" and text[j] != "\n":
                    j += 1
                i = j + 1 if j < n and text[j] == "'" else j
                continue
            i += 1
            continue
        i += 1
    flush_doc()
    return segs


def triggers(sent):
    """Trigger tokens in canonical order (must match the Rust test)."""
    found = [k for k in TRIGGER_ORDER
             if k != "run" and PATTERNS[k].search(sent)]
    if RUN_SCOPE.search(sent) or (RUN_WORD.search(sent)
                                  and RUN_CONTEXT.search(sent)):
        found.append("run")
    return sorted(found, key=TRIGGER_ORDER.index)


def occurrences(path, text):
    """Yield (line, triggers, sentence, sha256) for one surface file."""
    if path.endswith(".rs"):
        segs = rs_segments(text)
    else:
        segs = md_segments(text)
    for seg_text, seg_line in segs:
        # line is informational (segment start); identity is file+sha256
        for sent in split_sentences(seg_text):
            trigs = triggers(sent)
            if not trigs:
                continue
            digest = hashlib.sha256(sent.encode("utf-8")).hexdigest()
            yield (seg_line, trigs, sent, digest)


def surface_owners(files, recorded):
    """{owner: [files]}: a file split out of a recorded surface file is
    read as part of it, so a split moves no ledger entry."""
    owners = {}
    for path in files:
        owner = splitsources.named_owner(path, recorded) if path.endswith(".rs") else path
        owners.setdefault(owner, []).append(path)
    return owners


def read_surface_file(path):
    # src/cli.rs is a fixed singleton: read it through the helper so
    # file splits cannot move its sentences.
    if path == "src/cli.rs":
        return splitsources.read("src/cli.rs")
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def scan_surface():
    os.chdir(ROOT)
    owners = surface_owners(surface_files(),
                            set((load_ledger() or {}).get("surface", [])))
    occs = []
    for owner in sorted(owners):
        for path in owners[owner]:
            text = read_surface_file(path)
            for ln, trigs, sent, digest in occurrences(path, text):
                occs.append({"file": owner, "line": ln, "triggers": trigs,
                             "sentence": sent, "sha256": digest})
    return sorted(owners), occs


def load_ledger():
    try:
        with open(LEDGER, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def cmd_scan():
    files, occs = scan_surface()
    print(f"surface files: {len(files)} occurrences: {len(occs)}")
    uniq = {(o["file"], o["sha256"]) for o in occs}
    print(f"unique file+sha: {len(uniq)}")


def cmd_diff():
    files, occs = scan_surface()
    old = load_ledger() or {}
    have = {(e["file"], e["sha256"]) for e in old.get("entries", [])}
    seen = set()
    for o in occs:
        key = (o["file"], o["sha256"])
        if key not in have and key not in seen:
            seen.add(key)
            print(f"NEW {o['file']}:{o['line']} {o['triggers']}")
            print(f"    {o['sentence'][:300]}")
    found = {(o["file"], o["sha256"]) for o in occs}
    for e in old.get("entries", []):
        if (e["file"], e["sha256"]) not in found:
            print(f"STALE {e['file']} {e['sha256'][:16]}")


def cmd_write():
    files, occs = scan_surface()
    old = load_ledger() or {}
    keep = {}
    for e in old.get("entries", []):
        # preserved only when the sentence is byte-identical
        keep[(e["file"], e["sha256"])] = e
    by_key = {}
    for o in occs:
        key = (o["file"], o["sha256"])
        prev = keep.get(key)
        if key not in by_key:
            if (prev is not None
                    and prev.get("sentence") == o["sentence"]
                    and prev.get("category") in CATEGORIES
                    and isinstance(prev.get("reason"), str)
                    and prev["reason"].strip()
                    and "\n" not in prev["reason"]):
                by_key[key] = {
                    "file": o["file"], "line": o["line"],
                    "triggers": o["triggers"], "sentence": o["sentence"],
                    "sha256": o["sha256"], "category": prev["category"],
                    "reason": prev["reason"], "count": 0}
            else:
                by_key[key] = {
                    "file": o["file"], "line": o["line"],
                    "triggers": o["triggers"], "sentence": o["sentence"],
                    "sha256": o["sha256"], "category": "",
                    "reason": "", "count": 0}
        by_key[key]["count"] += 1
        by_key[key]["line"] = min(by_key[key]["line"], o["line"])
    entries = sorted(by_key.values(),
                     key=lambda e: (e["file"], e["line"], e["sha256"]))
    doc = {"schema": SCHEMA, "surface": files, "entries": entries}
    with open(LEDGER, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False, indent=1)
        fh.write("\n")
    have_now = set(by_key)
    dropped = sum(1 for k in keep if k not in have_now)
    blank = sum(1 for e in entries if not e["category"])
    print(f"wrote {len(entries)} entries, {len(files)} files; "
          f"dropped {dropped} stale; {blank} blank")


def main(argv):
    if len(argv) == 2 and argv[1] == "scan":
        return cmd_scan()
    if len(argv) == 2 and argv[1] == "diff":
        return cmd_diff()
    if len(argv) == 2 and argv[1] == "write":
        return cmd_write()
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
