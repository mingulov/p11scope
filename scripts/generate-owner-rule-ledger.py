#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Generate the owner-rule mention ledger (fail-closed).

Scans the exact shipped user-facing surface for trigger-token
occurrences, one ledger entry per (file, normalized sentence) carrying
every trigger found in that sentence:

  README.md, CHANGELOG.md, docs/**/*.md except docs/superpowers/**
  and docs/notes/**, deploy/** (all files), docs/releases/*.md (in
  docs/**), src/cli.rs help text (doc comments + string literals),
  src/inventory/**/*.rs gap text (doc comments + string literals;
  files with "test" in the path are test code, not shipped text).

Units: .md and text files scan whole; .rs files contribute doc-comment
(`///`, `//!`) blocks and double-quoted / raw string literal contents
(the state machine below must match the Rust test's extractor exactly).
Each unit is sentence-split; each sentence carrying >=1 trigger token
is one occurrence keyed by (file, sha256(sentence)).

Usage:
  scripts/generate-owner-rule-ledger.py scan     # occurrences + rule report
  scripts/generate-owner-rule-ledger.py write    # rewrite scripts/owner-rule-ledger.json
                                                 # (preserves classifications for unchanged hashes)
"""
import hashlib
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LEDGER = os.path.join(ROOT, "scripts", "owner-rule-ledger.json")

TRIGGER_ORDER = ["--pid", "--cgroup", "run", "quiet", "idle",
                 "larger-host", "bigger-host", "narrow", "overlap",
                 "concurrency", "fewer"]

PATTERNS = {
    "--pid": re.compile(r"--pid"),
    "--cgroup": re.compile(r"--cgroup"),
    "run": re.compile(r"`run`|p11scope run", re.I),
    "quiet": re.compile(r"quiet\w*", re.I),
    "idle": re.compile(r"\bidle\w*", re.I),
    "larger-host": re.compile(r"larger[ -]hosts?", re.I),
    "bigger-host": re.compile(r"bigger[ -]hosts?", re.I),
    "narrow": re.compile(r"\bnarrow\w*", re.I),
    "overlap": re.compile(r"\boverlap\w*", re.I),
    "concurrency": re.compile(r"concurr\w*", re.I),
    "fewer": re.compile(r"\bfewer\b", re.I),
}

CATEGORIES = ("describes-a-mode", "known-issue-fact", "not-advice",
              "known-later")


def surface_files():
    out = ["README.md", "CHANGELOG.md"]
    for dirpath, dirnames, filenames in os.walk("docs"):
        dirnames[:] = [d for d in dirnames
                       if os.path.join(dirpath, d) not in
                       ("docs/superpowers", "docs/notes")]
        for fn in filenames:
            if fn.endswith(".md"):
                out.append(os.path.join(dirpath, fn))
    for dirpath, _dirnames, filenames in os.walk("deploy"):
        for fn in filenames:
            out.append(os.path.join(dirpath, fn))
    out.append("src/cli.rs")
    for dirpath, _dirnames, filenames in os.walk("src/inventory"):
        for fn in filenames:
            p = os.path.join(dirpath, fn)
            if fn.endswith(".rs") and "test" not in p.lower():
                out.append(p)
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
    BLOCK (nested), STR (escapes), CHAR (validated 'x'/escapes only,
    else a lifetime quote), RAW (r"..." / r#"..."#).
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
                # consecutive doc lines join one block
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


def occurrences(path, text):
    """Yield (line, triggers, sentence, sha256) for one surface file."""
    if path.endswith(".rs"):
        segs = rs_segments(text)
    else:
        segs = md_segments(text)
    for seg_text, seg_line in segs:
        # line is informational (segment start); identity is file+sha256
        for sent in split_sentences(seg_text):
            trigs = [k for k in TRIGGER_ORDER if PATTERNS[k].search(sent)]
            if not trigs:
                continue
            digest = hashlib.sha256(sent.encode("utf-8")).hexdigest()
            yield (seg_line, trigs, sent, digest)


def _word_set(sent):
    return set(re.findall(r"[a-z0-9]+", sent.lower()))


ADVICE_VERBS = (" use ", " uses ", " using ", " switch ", " prefer ",
                " choose ", " wrap ", " wrapping ", " rerun with ",
                " run with ", " capture with ", " instead of ",
                " rather than ", " needs a quiet", " need a quiet")


# Explicit classification rules: first match wins. Fields: triggers
# (exact tuple), triggers_any/triggers_none (set tests), contains (all
# lowercased substrings), contains_any (one of), excludes (none),
# path_contains. Frozen entries record src/ advice that the feature
# freeze keeps unreworded; approvals each name one reviewed
# advice-shaped sentence family. No rule may approve forbidden advice
# (use X instead of --system / narrow scope / quieter-or-larger host
# to escape limits): such sentences must be reworded, not ledgered.
EXPLICIT_RULES = [
    # Frozen product text suggesting run/scope substitution: recorded with
    # pointers, not changed (src/ frozen this round).
    {"name": "frozen-narrower-scope-gap",
     "triggers": ("--pid", "narrow"),
     "contains": ["narrower scope (--pid or"],
     "category": "known-later",
     "reason": "frozen product gap text suggesting narrowing; src/ frozen "
               "this round (pointer: disclose_unsealed_scan_seal)"},
    {"name": "frozen-oneshot-run-pointer",
     "triggers": ("run",),
     "contains": ["one-shot commands are best observed with"],
     "category": "known-later",
     "reason": "frozen product concise pointer routing one-shot misses to "
               "run; src/ frozen this round "
               "(pointer: concise_short_lived_pointer)"},
    # Explicitly reviewed advice-shaped sentences (mode/refusal/mode
    # routing, widening, timing, or docker-flag guidance; never scope
    # narrowing or quiet/larger-host escape).
    {"name": "approve-cap-multiprocess",
     "contains": ["capture multi-process workloads with"],
     "category": "describes-a-mode",
     "reason": "workload routing: multi-process needs wider --system/--cgroup scope"},
    {"name": "approve-cap-such-workloads",
     "contains": ["capture such workloads with"],
     "category": "describes-a-mode",
     "reason": "exact-PID gap routes to wider --system/--cgroup admission"},
    {"name": "approve-use-system-nested",
     "contains": ["use `inventory --system`, which proceeds"],
     "category": "describes-a-mode",
     "reason": "refusal routing: --cgroup refused for nested observers"},
    {"name": "approve-use-cgroup-exact",
     "contains": ["use `--cgroup` (the entry script's `--pod-uid`)"],
     "category": "describes-a-mode",
     "reason": "refusal routing: --pid refused on nested-PID nodes"},
    {"name": "approve-use-poduid",
     "contains": ["use `--pod-uid`"],
     "category": "describes-a-mode",
     "reason": "troubleshooting routing after --pid refusal"},
    {"name": "approve-choose-scope",
     "contains_any": ["choose --pid or --system.",
                      "choose exactly one of --pid, --cgroup, or --system",
                      "next: choose --pid"],
     "category": "describes-a-mode",
     "reason": "help/output presents the valid scope choice"},
    {"name": "approve-doctor-target-routing",
     "contains_any": ["doctor --system is not supported; use --pid",
                      "explicit use under --pid/--cgroup is refused"],
     "category": "describes-a-mode",
     "reason": "usage routing: doctor takes a target, --system invalid"},
    {"name": "approve-inspect-scan",
     "contains_any": ["or use 'p11scope inspect --pid n' for a scan without capture",
                      "or 'p11scope inspect --pid n' for a scan without capture"],
     "category": "describes-a-mode",
     "reason": "scan-without-capture alternative when live capture unavailable"},
    {"name": "approve-inspect-module",
     "contains_any": ["use `p11scope inspect --pid <pid> --module",
                      "use 'p11scope inspect --pid <n> --module"],
     "category": "describes-a-mode",
     "reason": "routes unsupported doctor --module to inspect"},
    {"name": "approve-or-run-syntax",
     "contains_any": ["a `profile` or `run` metrics capture",
                      "`profile` or `run` with `--mode metrics`",
                      "a `--pid` or `run` capture whose target exits"],
     "category": "describes-a-mode",
     "reason": "command-syntax listing or factual behavior description"},
    {"name": "approve-never-narrows",
     "contains": ["it never narrows the memory scan"],
     "category": "describes-a-mode",
     "reason": "factual negation: prearm never narrows (that is --module)"},
    {"name": "approve-narrow-auth",
     "contains": ["narrow authorization"],
     "category": "not-advice",
     "reason": "privacy authorization wording, not capture scope"},
    {"name": "approve-keep-alive",
     "contains": ["keep the workload alive past attach"],
     "category": "describes-a-mode",
     "reason": "attach-timing guidance, not scope escape"},
    {"name": "approve-elevate-outside",
     "contains": ["elevate outside"],
     "category": "describes-a-mode",
     "reason": "privilege routing: no privilege gain inside run"},
    {"name": "approve-start-capture-first",
     "contains": ["start the capture first"],
     "category": "describes-a-mode",
     "reason": "timing guidance for manifest getters; run noted early"},
    {"name": "approve-sudo-observe",
     "contains": ["should be observed with `profile`/`trace` or run with"],
     "category": "describes-a-mode",
     "reason": "mode routing around sudo group-clearing"},
    {"name": "approve-narrow-module",
     "contains_any": ["narrow with --module if it matches several",
                      "narrow providers with `--module`"],
     "category": "describes-a-mode",
     "reason": "endpoint/provider disambiguation via --module"},
    {"name": "approve-run-with-pidhost",
     "contains": ["run with --pid=host to see the host"],
     "category": "not-advice",
     "reason": "quoted product warning; docker --pid=host flag"},
    {"name": "approve-prefer-container-recipe",
     "contains": ["prefer the container recipe on selinux hosts"],
     "category": "not-advice",
     "reason": "container recipe guidance; docker --pid=host flag"},
    {"name": "approve-use-profiletrace-mapped",
     "contains": ["use profile/trace for `mapped`"],
     "category": "describes-a-mode",
     "reason": "mode routing: mapped evidence needs profile/trace"},
    {"name": "approve-quiet-host-measure",
     "contains_any": ["quiet host (load gate 4, kind paused)",
                      "quiet host (load gates 4/4",
                      "quiet hosts (0/120 on fedora)",
                      "quiet-host chromium runs at baseline",
                      "quiet 3-vcpu host",
                      "awaiting quiet-host confirmation",
                      "(docker 29.9.2, quiet host)",
                      "candidate binary, quiet host, one 30 s sample"],
     "category": "not-advice",
     "reason": "measurement condition, not a host requirement"},
    {"name": "approve-fewer-module",
     "contains_any": ["fewer endpoints (`--module`)",
                      "`--module` to select fewer providers"],
     "category": "known-issue-fact",
     "reason": "workaround via provider selection (--module)"},
    {"name": "approve-pid-binds-flow",
     "contains_any": ["binds the same flow",
                      "the same flow under `profile --pid` binds"],
     "category": "known-issue-fact",
     "reason": "workaround: same-flow coverage via profile --pid"},
    {"name": "approve-memory-quiet-scope",
     "contains": ["captures of a quiet scope stay far below that"],
     "category": "not-advice",
     "reason": "memory capacity planning fact, no scope directive"},
    {"name": "approve-narrower-since",
     "contains": ["(narrower since 0.7.1)"],
     "category": "known-issue-fact",
     "reason": "release note: limitation window narrowed"},
    {"name": "approve-ki-index",
     "contains": ["- [ki-"],
     "category": "known-issue-fact",
     "reason": "KI index entry"},
    {"name": "approve-run-with-descriptive",
     "contains_any": ["run with `--manifest",
                      "fail the run with the refusal",
                      "one-host use is plain",
                      "run-with-many-short-lived-children"],
     "category": "describes-a-mode",
     "reason": "descriptive run-with phrasing (historical note, failure "
               "behavior, docker usage), not scope advice"},
]


# Defaults apply only to tripwire-clean sentences (see suggest()).
DEFAULT_RULES = [
    # File default: known-limitations text states or evidences limits.
    {"name": "file-known-limitations",
     "path_contains": "known-limitations",
     "category": "known-issue-fact",
     "reason": "states or evidences a known limitation"},
    # Trigger defaults for the remaining files.
    {"name": "default-scope-mode",
     "triggers_any": ["--pid", "--cgroup", "run"],
     "category": "describes-a-mode",
     "reason": "documents scope/mode/command behavior, syntax, errors, "
               "examples, or measurements"},
    {"name": "default-not-advice",
     "triggers_none": ["--pid", "--cgroup", "run"],
     "category": "not-advice",
     "reason": "wording unrelated to scope/host guidance (verbosity, UI "
               "labels, measurements, code mechanics, k8s fields); "
               "tripwire screens host/scope/jobs advice forms"},
]


def _toks(sent):
    return re.findall(r"[a-z0-9]+", sent.lower())


def _pos(toks, want):
    return [i for i, t in enumerate(toks) if t in want]


def _pos_pref(toks, pref):
    return [i for i, t in enumerate(toks) if t.startswith(pref)]


def tripwire(sent):
    """Advice-shaped screens (fail-closed over-catch). Returns rule ids.

    Port of the round-19 P1-P7 matcher with P4/P7 widened to either-order
    proximity, plus P8-P10 substitution forms. Any hit without an explicit
    approval rule stays NEEDS REVIEW.
    """
    low = sent.lower()
    toks = _toks(sent)
    htoks = _toks(low.replace("-", " "))
    hits = []
    if (("wrap" in toks or "wrapping" in toks) and "run" in toks):
        hits.append("P1")
    if re.search(r"\bor `run`", low):
        hits.append("P2")
    ni = _pos_pref(toks, "narrow")
    si = _pos(toks, ("scope", "scopes"))
    if any(abs(a - b) <= 3 for a in ni for b in si):
        hits.append("P3")
    hosts = _pos(htoks, ("host", "hosts"))
    for want, tag in ((("quiet", "quieter"), "P4a"),
                      (("larger",), "P4b"), (("bigger",), "P4c")):
        qi = _pos(htoks, want)
        if any(abs(a - b) <= 4 for a in qi for b in hosts):
            hits.append(tag)
    if (_pos_pref(toks, "reduc")
            and (_pos_pref(toks, "overlap")
                 or _pos_pref(toks, "concurr"))):
        hits.append("P5")
    if "fewer" in toks and "jobs" in toks:
        hits.append("P6")
    if ("--pid" in low or "--cgroup" in low or "`run`" in low
            or "p11scope run" in low):
        for m in re.finditer(r"instead of|rather than", low):
            after = low[m.end():m.end() + 40].split()
            if any(w.strip("`\"'") == "--system" for w in after[:3]):
                hits.append("P7")
                break
        if re.search(r", not --system\b| not --system\b", low):
            hits.append("P7")
    scope_at = [m.start() for m in
                re.finditer(r"--pid|--cgroup|`run`|p11scope run"
                            r"|--pod-uid|--cid\b", low)]
    if scope_at:
        for m in re.finditer(
                r"(?<!-)\b(use|choose|chooses|switch to|prefer|prefers"
                r"|wrap|wrapping)\b(?!-)", low):
            tail = low[m.end():m.end() + 80].split()
            # verb governs a scope token within 8 words after it
            words = []
            for w in tail[:9]:
                words.append(w)
                joined = " ".join(words)
                if ("--pid" in joined or "--cgroup" in joined
                        or "`run`" in joined or "p11scope run" in joined
                        or "--pod-uid" in joined or "--cid" in joined):
                    hits.append("P8")
                    break
        if re.match(r"\s*capture\b", low) and re.search(
                r"\bcapture\b.{0,40}\bwith\b", low):
            hits.append("P8")
        if re.search(r"(?<!`)(?<!p11scope )\brun\b.{0,8}\bwith\b", low):
            hits.append("P8")
        for m in re.finditer(r"instead of|rather than", low):
            after = low[m.end():m.end() + 40].split()
            if any(w.strip("`\"'") == "--system" for w in after[:3]):
                hits.append("P9")
                break
        if re.search(r", not --system\b| not --system\b", low):
            hits.append("P9")
    return hits


def _rule_match(rule, path, trigs, low):
    if "triggers" in rule and tuple(trigs) != rule["triggers"]:
        return False
    if "triggers_any" in rule and not (
            set(trigs) & set(rule["triggers_any"])):
        return False
    if "triggers_none" in rule and (
            set(trigs) & set(rule["triggers_none"])):
        return False
    if "path_contains" in rule and rule["path_contains"] not in path:
        return False
    if any(s not in low for s in rule.get("contains", [])):
        return False
    if "contains_any" in rule and not any(
            s in low for s in rule["contains_any"]):
        return False
    if any(s in low for s in rule.get("excludes", [])):
        return False
    return True


def suggest(path, trigs, sent):
    low = " " + sent.lower() + " "
    for rule in EXPLICIT_RULES:
        if _rule_match(rule, path, trigs, low):
            return rule["category"], rule["reason"], rule["name"]
    tw = tripwire(sent)
    if tw:
        return None, "NEEDS REVIEW (tripwire %s)" % ",".join(tw), "tripwire"
    for rule in DEFAULT_RULES:
        if _rule_match(rule, path, trigs, low):
            return rule["category"], rule["reason"], rule["name"]
    return None, "NEEDS REVIEW", "unmatched"


def scan_surface():
    os.chdir(ROOT)
    files = surface_files()
    occs = []
    for path in files:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        for ln, trigs, sent, digest in occurrences(path, text):
            occs.append({"file": path, "line": ln, "triggers": trigs,
                         "sentence": sent, "sha256": digest})
    return files, occs


def cmd_scan():
    files, occs = scan_surface()
    print(f"surface files: {len(files)} occurrences: {len(occs)}")
    groups = {}
    for o in occs:
        key = (tuple(o["triggers"]), o["sentence"])
        groups.setdefault(key, []).append(o)
    print(f"unique sentences: {len(groups)}")
    need = 0
    for (trigs, sent), items in sorted(groups.items()):
        cat, reason, rule = suggest(items[0]["file"], list(trigs), sent)
        if cat is None:
            need += 1
    print(f"unmatched sentences: {need}")


def load_ledger():
    try:
        with open(LEDGER, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def cmd_write():
    files, occs = scan_surface()
    old = load_ledger() or {}
    keep = {}
    for e in old.get("entries", []):
        # preserved only when the sentence is byte-identical
        keep[(e["file"], e["sha256"])] = e
    entries = []
    for o in occs:
        prev = keep.pop((o["file"], o["sha256"]), None)
        if (prev is not None and prev.get("sentence") == o["sentence"]
                and not prev.get("reason", "").startswith("NEEDS REVIEW")):
            entries.append({
                "file": o["file"], "line": o["line"],
                "triggers": o["triggers"], "sentence": o["sentence"],
                "sha256": o["sha256"], "category": prev["category"],
                "reason": prev["reason"], "rule": prev.get("rule", "")})
        else:
            cat, reason, rule = suggest(o["file"], o["triggers"],
                                        o["sentence"])
            entries.append({
                "file": o["file"], "line": o["line"],
                "triggers": o["triggers"], "sentence": o["sentence"],
                "sha256": o["sha256"],
                "category": cat or "not-advice", "reason": reason,
                "rule": rule})
    entries.sort(key=lambda e: (e["file"], e["line"], e["sha256"]))
    doc = {"schema": "p11scope/owner-rule-ledger/v1", "surface": files,
           "entries": entries}
    with open(LEDGER, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False, indent=1)
        fh.write("\n")
    dropped = len(keep)
    fresh = sum(1 for e in entries
                if e["reason"].startswith("NEEDS REVIEW"))
    print(f"wrote {len(entries)} entries, {len(files)} files; "
          f"dropped {dropped} stale; {fresh} need review")


def main(argv):
    if len(argv) == 2 and argv[1] == "scan":
        return cmd_scan()
    if len(argv) == 2 and argv[1] == "write":
        return cmd_write()
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
