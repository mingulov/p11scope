#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Fail-closed steering-phrase lint for user-facing docs.

Refuses, with file:line, any normalized sentence matching the
forbidden owner-rule steering shapes: host/machine routing
(another/different/other/quieter/quiet/larger/isolated host or
machine), capture-on-a-host-without routing, scope-alternative
routing (or --cgroup / or --pid / or run / or under run),
standalone under-run advice (a steering verb or a benefit clause
with under `run`), and Fix:/Workaround: instructions that name a
scope flag or a host.

Surface: docs/**/*.md except docs/notes/** and docs/superpowers/**
(internal notes), README* outside generated/research trees,
deploy/**/README*, CHANGELOG.md, docs/releases/** (release notes),
and man pages (*.1/*.8); never tests/specs/plans. Fenced code
blocks are excluded so product-output quotations are not reworded.
Multi-line sentences are whitespace-normalized before matching.

Usage:
  python3 -I scripts/check-owner-rule-advice.py [--root DIR]
Exit 0 when clean, 1 on any hit, 2 on usage/surface errors.
"""
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

HOST_ADJECTIVE = re.compile(
    r"\b(another|different|other|quieter|quiet|larger|isolated)"
    r"\s+(host|machine)s?\b",
    re.I,
)
CAPTURE_WITHOUT = re.compile(
    r"capture\s+on\s+(a\s+|the\s+)?host\s+without", re.I
)
OR_CGROUP = re.compile(r"\bor\s+`?--cgroup\b", re.I)
OR_PID = re.compile(r"\bor\s+`?--pid\b", re.I)
OR_RUN = re.compile(r"\bor\s+`?run\b", re.I)
OR_UNDER_RUN = re.compile(r"\bor\s+under\s+`?run\b", re.I)
# Standalone under-run advice: bare `under `run`` alone is a fact in
# KI headings and scope descriptions, so the shape fires only with a
# steering verb or a benefit clause in the same sentence. Base verb
# forms only: inflections ("captures", "scoped") read as facts.
# Residual gap: bare run-led advice without a benefit clause ("Run
# the leaf command under `run`.") is indistinguishable from noun
# adjuncts ("run captures ... under `run`") without parsing.
UNDER_RUN = re.compile(r"\bunder\s+`?run\b", re.I)
UNDER_RUN_STEERING_VERB = re.compile(
    r"\b(capture|narrow|prefer|choose|rerun|re-run|repeat|retry|"
    r"switch|restrict|limit|confine)\b", re.I)
UNDER_RUN_BENEFIT = re.compile(
    r"\bfor\s+(exact|complete|full|better|short-lived)\b"
    r"|\bto\s+(get|obtain|observe|capture|ensure|see)\b", re.I)
FIX_MARK = re.compile(r"(?:Fix|Workaround):")
SCOPE_OR_HOST = re.compile(
    r"--pid\b|--cgroup\b|--module\b|\brun\b|\bhost\b|\bmachine\b", re.I
)

PRUNE_DIRS = {".git", "target", "third-party", "spike", "tests"}
PRUNE_PREFIXES = ("docs/notes/", "docs/superpowers/")


def _walk(root, pred):
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        rel = os.path.relpath(dirpath, root)
        if rel == ".":
            rel = ""
        keep = []
        for cand in dirnames:
            if cand.startswith("."):
                continue
            full = os.path.normpath(os.path.join(rel, cand))
            top = full.split(os.sep, 1)[0]
            if top in PRUNE_DIRS:
                continue
            if full.startswith(PRUNE_PREFIXES):
                continue
            keep.append(cand)
        dirnames[:] = keep
        for fn in filenames:
            path = os.path.normpath(os.path.join(dirpath, fn))
            if pred(path):
                out.append(path)
    return out


def surface_files(root=ROOT):
    paths = []
    for name in ("README.md", "CHANGELOG.md"):
        cand = Path(root) / name
        if cand.is_file():
            paths.append(name)
    docs = Path(root) / "docs"
    if docs.is_dir():
        for dirpath, dirnames, filenames in os.walk(docs):
            rel = os.path.relpath(dirpath, root)
            dirnames[:] = [
                cand for cand in dirnames
                if not cand.startswith(".")
                and not os.path.normpath(
                    os.path.join(rel, cand)).startswith(PRUNE_PREFIXES)
            ]
            for fn in filenames:
                if fn.endswith(".md"):
                    paths.append(os.path.relpath(
                        os.path.join(dirpath, fn), root))
    deploy = Path(root) / "deploy"
    if deploy.is_dir():
        for dirpath, _dirnames, filenames in os.walk(deploy):
            for fn in filenames:
                if fn.startswith("README"):
                    paths.append(os.path.relpath(
                        os.path.join(dirpath, fn), root))
    for path in _walk(str(root), lambda p: os.path.basename(p).startswith(
            "README") and os.path.isfile(p)):
        paths.append(os.path.relpath(path, str(root)))
    for path in _walk(str(root), lambda p: p.endswith((".1", ".8"))):
        paths.append(os.path.relpath(path, str(root)))
    uniq = sorted(set(paths))
    return [p for p in uniq if not p.startswith(PRUNE_PREFIXES)]


def strip_fences(text):
    out = []
    in_fence = False
    for line in text.split("\n"):
        if line.strip().startswith("```"):
            in_fence = not in_fence
            out.append("")
        else:
            out.append("" if in_fence else line)
    return "\n".join(out)


def segments(text):
    segs = []
    cur = []
    start = 0
    for idx, line in enumerate(text.split("\n"), 1):
        if line.strip() == "":
            if cur:
                segs.append(("\n".join(cur), start))
                cur = []
        else:
            if not cur:
                start = idx
            cur.append(line)
    if cur:
        segs.append(("\n".join(cur), start))
    return segs


def split_sentences(segment):
    joined = re.sub(r"\s+", " ", segment).strip()
    if not joined:
        return []
    return [s.strip() for s in re.split(r"(?<=[.!?])\s+", joined)
            if s.strip()]


def violations_in_sentence(sentence):
    hits = []
    if HOST_ADJECTIVE.search(sentence):
        hits.append("host-adjective")
    if CAPTURE_WITHOUT.search(sentence):
        hits.append("capture-without")
    if OR_CGROUP.search(sentence):
        hits.append("or-cgroup")
    if OR_PID.search(sentence):
        hits.append("or-pid")
    if OR_RUN.search(sentence):
        hits.append("or-run")
    if OR_UNDER_RUN.search(sentence):
        hits.append("or-under-run")
    if UNDER_RUN.search(sentence) and (
            UNDER_RUN_STEERING_VERB.search(sentence)
            or UNDER_RUN_BENEFIT.search(sentence)):
        hits.append("under-run")
    if FIX_MARK.search(sentence) and SCOPE_OR_HOST.search(sentence):
        hits.append("fix-workaround-scope")
    return hits


def check_tree(root=ROOT):
    root = Path(root)
    files = surface_files(root)
    if not files:
        return None, ["surface is empty"]
    problems = []
    violations = []
    sentences = 0
    for rel in files:
        try:
            text = (root / rel).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            problems.append(f"{rel}: unreadable ({exc})")
            continue
        for seg_text, seg_line in segments(strip_fences(text)):
            for sent in split_sentences(seg_text):
                sentences += 1
                for kind in violations_in_sentence(sent):
                    violations.append((rel, seg_line, kind, sent))
    if problems:
        return None, problems
    return {"files": len(files), "sentences": sentences,
            "violations": violations}, []


def main(argv):
    root = ROOT
    args = list(argv)
    if "--root" in args:
        idx = args.index("--root")
        if idx + 1 >= len(args):
            print("owner-rule-advice: --root needs a directory",
                  file=sys.stderr)
            return 2
        root = Path(args[idx + 1])
        del args[idx:idx + 2]
    if args:
        print("owner-rule-advice: no positional arguments",
              file=sys.stderr)
        return 2
    result, problems = check_tree(root)
    if problems:
        for item in problems:
            print(f"owner-rule-advice: {item}", file=sys.stderr)
        return 2
    for rel, line, kind, sent in result["violations"]:
        print(f"{rel}:{line}: [{kind}] {sent[:300]}")
    if result["violations"]:
        print(f"owner-rule-advice: {len(result['violations'])} "
              f"forbidden steering sentence(s) in "
              f"{result['files']} files",
              file=sys.stderr)
        return 1
    print(f"owner-rule-advice: clean "
          f"({result['files']} files, {result['sentences']} sentences)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
