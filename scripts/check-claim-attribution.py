#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Machine-check the v0.7.2 claim-attribution table by exact set equality.

The checker extracts the claim-unit inventory from the release docs
itself and requires the table's row set to EQUAL it. Exact rules:

Units (keys the checker derives; every one needs exactly one row):
  CHANGELOG:<Added|Changed|Fixed>:<n>  top-level bullets, 0-based, in the
      0.7.2 section. The Known-limitations index and Qualification
      sections hold pointers, not claims, and are not units.
  notes:whatsnew:<n>, notes:upgrade:<n>  bullets under those headings in
      docs/releases/v0.7.2.md, 0-based. TODO(delta) placeholders and the
      KI index are not units.
  KI-<nn>  every "### KI-<nn>:" entry in docs/known-limitations.md.
  X-1  the "(X-1)" loader-context entry (controller-ordered).

Row evidence (a row with neither fails as an empty row):
  commits[]  each citation's SHA must be an ancestor of --tip and NOT an
      ancestor of --base (default tip is rolling #7 part 2 03d6ee3ca; the
      integrator passes the candidate). Patch-id is diagnostic only: an
      off-line SHA fails even with an on-line twin, and the reason names
      the twin to cite instead ("cite X instead"). Every symbol must
      appear in an added line of the cited diff OUTSIDE the claim texts
      (CHANGELOG.md, docs/releases/v0.7.2.md, docs/known-limitations.md,
      scripts/claim-attribution.json); path:name restricts to one file.
  limits[]  [{symbol, v071}] for limitation rows: the symbol must be
      present at --tip outside the claim texts, and present/absent at
      --base per v071 ("present", "absent", or "any").

Set verdicts (all typed, all fail closed): a missing row, an extra row,
a duplicated unit, an empty table, an unparseable doc section. Exit 0
only when units and rows match exactly and every row passes.

Usage:
  python3 -I scripts/check-claim-attribution.py [--base v0.7.1]
      [--tip 03d6ee3ca] [--data scripts/claim-attribution.json]
Prints one JSON verdict document to stdout, a human summary to stderr.
Exit 1: row/unit failures. Exit 2: usage, schema, or extraction errors.
"""

import json
import re
import subprocess
import sys
from pathlib import Path

_PATH_SPEC = re.compile(r"^[\w./-]+\.(rs|md|json|py|sh|c|h|toml|yml|txt|sum):")

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "lib"))
import splitsources
DEFAULT_DATA = ROOT / "scripts" / "claim-attribution.json"
DEFAULT_BASE = "v0.7.1"
DEFAULT_TIP = "03d6ee3ca"
CLAIM_FILES = frozenset({
    "CHANGELOG.md",
    "docs/releases/v0.7.2.md",
    "docs/known-limitations.md",
    "scripts/claim-attribution.json",
})
V071_CHOICES = ("present", "absent", "any")


def git(*args):
    return subprocess.run(
        ["git", *args],
        capture_output=True,
        text=True,
        cwd=ROOT,
    )


def is_ancestor(sha, ref):
    return git("merge-base", "--is-ancestor", sha, ref).returncode == 0


def is_commit(sha):
    out = git("cat-file", "-t", sha)
    return out.returncode == 0 and out.stdout.strip() == "commit"


def patch_id(sha):
    """Stable patch id of a non-merge commit, else None."""
    diff = git("diff", f"{sha}^", sha)
    if diff.returncode != 0 or not diff.stdout.strip():
        return None
    out = subprocess.run(
        ["git", "patch-id", "--stable"],
        input=diff.stdout,
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    if out.returncode != 0 or not out.stdout.strip():
        return None
    return out.stdout.split()[0]


def range_shas(base, tip):
    out = git("rev-list", f"{base}..{tip}")
    if out.returncode != 0:
        return None
    return out.stdout.split()


class Resolver:
    def __init__(self, base, tip):
        self.base = base
        self.tip = tip
        self._patch_cache = {}
        self._range = None

    def resolve(self, sha):
        """Check a cited sha against the release line.

        Returns (resolved_sha_or_None, how, detail). `how` is "on-line"
        or "fail". Patch-id matches are diagnostic hints only: the row
        fails until it cites the integrated commit itself.
        """
        if not is_commit(sha):
            return (None, "fail", f"{sha}: unknown commit")
        if is_ancestor(sha, self.tip) and not is_ancestor(sha, self.base):
            return (sha, "on-line", "")
        if is_ancestor(sha, self.base):
            reason = f"{sha}: predates range base {self.base}"
        else:
            reason = f"{sha}: not an ancestor of tip {self.tip}"
        hint = self.patch_hint(sha)
        if hint:
            reason += f"; {hint}"
        return (None, "fail", reason)

    def patch_hint(self, sha):
        """Name the unique on-line same-patch commit, if exactly one."""
        want = patch_id(sha)
        if want is None:
            return ""
        if self._range is None:
            self._range = range_shas(self.base, self.tip)
            if self._range is None:
                return ""
        matches = []
        for cand in self._range:
            if cand not in self._patch_cache:
                self._patch_cache[cand] = patch_id(cand)
            if self._patch_cache[cand] == want:
                matches.append(cand)
        if len(matches) == 1:
            return f"cite {matches[0]} instead (same patch-id)"
        return ""


def added_by_file(sha):
    """Map diff file path -> list of added line texts for a commit."""
    out = git("show", "--format=", "--unified=0", sha)
    if out.returncode != 0:
        return None
    files = {}
    current = None
    for line in out.stdout.split("\n"):
        if line.startswith("+++ b/"):
            current = line[len("+++ b/"):]
            files.setdefault(current, [])
        elif line.startswith("+") and not line.startswith("+++") and current is not None:
            files[current].append(line[1:])
    return files


def check_symbols(sha, symbols):
    """Check each symbol against added lines outside the claim texts.

    Returns (ok_names, missing, claim_only). `path:name` restricts to
    one file; a restriction to a claim text can never pass.
    """
    per_file = added_by_file(sha)
    if per_file is None:
        return ([], list(symbols), [])
    ok, missing, claim_only = [], [], []
    for spec in symbols:
        m = _PATH_SPEC.match(spec)
        if m:
            path = spec[: m.end() - 1]
            name = spec[m.end():]
            hits = [path] if any(name in ln for ln in per_file.get(path, [])) else []
        else:
            name = spec
            hits = [p for p, lines in per_file.items() if any(name in ln for ln in lines)]
        if not name:
            missing.append(spec)
        elif any(h not in CLAIM_FILES for h in hits):
            ok.append(spec)
        elif hits:
            claim_only.append(spec)
        else:
            missing.append(spec)
    return (ok, missing, claim_only)


def _bullet_run(lines, start):
    """Consume '- ' bullets (with continuations) from lines[start:].

    Stops at the first non-blank line that is neither a bullet nor a
    continuation. Returns (bullets, end_index).
    """
    bullets = []
    cur = None
    i = start
    while i < len(lines):
        ln = lines[i]
        if ln.startswith("- "):
            cur = [ln]
            bullets.append(cur)
        elif cur is not None and (ln.startswith(("  ", "\t")) or not ln.strip()):
            cur.append(ln)
        elif not ln.strip():
            pass
        else:
            break
        i += 1
    return (["\n".join(b).strip() for b in bullets], i)


def extract_units_from_texts(changelog, notes, kilimits):
    """Derive {unit_key: where} from doc texts (pure, unit-testable).

    Returns (units, errors). Any source yielding zero units is an
    extraction error: a renamed marker must never validate vacuously.
    """
    units = {}
    errors = []
    m = re.search(r"^## \[0\.7\.2\].*?(?=^## \[0\.7\.1\])", changelog, re.M | re.S)
    if not m:
        errors.append("CHANGELOG.md: no 0.7.2 section before 0.7.1")
        sect72 = ""
    else:
        sect72 = m.group(0)
    for section in ("Added", "Changed", "Fixed"):
        sm = re.search(rf"^### {section}\n(.*?)(?=^### |\Z)", sect72, re.M | re.S)
        if not sm:
            errors.append(f"CHANGELOG.md: 0.7.2 has no '### {section}'")
            continue
        bullets, _ = _bullet_run(sm.group(1).splitlines(), 0)
        if not bullets:
            errors.append(f"CHANGELOG.md: 0.7.2 '### {section}' yields no bullets")
        for pos, _ in enumerate(bullets):
            units[f"CHANGELOG:{section}:{pos}"] = f"CHANGELOG.md 0.7.2 {section} bullet {pos}"
    note_lines = notes.splitlines()
    for marker, key in (("What's new:", "notes:whatsnew"), ("Upgrade notes:", "notes:upgrade")):
        if marker not in note_lines:
            errors.append(f"docs/releases/v0.7.2.md: no '{marker}' marker")
            continue
        bullets, _ = _bullet_run(note_lines, note_lines.index(marker) + 1)
        kept = [b for b in bullets if "TODO(delta)" not in b]
        if not kept:
            errors.append(f"docs/releases/v0.7.2.md: '{marker}' yields no bullets")
        for pos, _ in enumerate(kept):
            units[f"{key}:{pos}"] = f"docs/releases/v0.7.2.md {marker} bullet {pos}"
    found_ki = False
    for ki in re.findall(r"(?m)^### (KI-\d+):", kilimits):
        found_ki = True
        units[ki] = f"docs/known-limitations.md {ki}"
    if not found_ki:
        errors.append("docs/known-limitations.md: no '### KI-<nn>:' entries")
    if re.search(r"(?m)^### .*\(X-1\)", kilimits):
        units["X-1"] = "docs/known-limitations.md X-1"
    else:
        errors.append("docs/known-limitations.md: no '(X-1)' entry")
    return (units, errors)


def extract_units():
    """Derive {unit_key: where} from the release docs on disk."""
    try:
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        notes = (ROOT / "docs" / "releases" / "v0.7.2.md").read_text(encoding="utf-8")
        kilimits = (ROOT / "docs" / "known-limitations.md").read_text(encoding="utf-8")
    except OSError as exc:
        return ({}, [f"cannot read docs: {exc}"])
    return extract_units_from_texts(changelog, notes, kilimits)


def _single_line(value):
    return isinstance(value, str) and bool(value.strip()) and "\n" not in value


def validate_schema(table):
    """Fail-closed shape check: every row must carry evidence.

    Returns a list of typed issue strings (empty when valid). A row
    with no commits and no limits entries, or a citation with no SHA
    or no symbols, can never pass: without this gate such rows would
    validate vacuously.
    """
    issues = []
    if not isinstance(table, dict) or not isinstance(table.get("rows"), list):
        return ["table: top-level {rows: [...]} object required"]
    for pos, row in enumerate(table["rows"]):
        where = f"row[{pos}]"
        if not isinstance(row, dict):
            issues.append(f"{where}: row object required")
            continue
        rid = row.get("id", "?")
        for field in ("id", "unit", "site", "claim", "guard"):
            if not _single_line(row.get(field, "")):
                issues.append(f"{where} ({rid}): non-empty single-line string field {field!r} required")
        commits = row.get("commits", [])
        if not isinstance(commits, list):
            issues.append(f"{where} ({rid}): commits array required")
            commits = []
        for cpos, cite in enumerate(commits):
            cwhere = f"{where} ({rid}) commits[{cpos}]"
            if not isinstance(cite, dict):
                issues.append(f"{cwhere}: citation object required")
                continue
            sha = cite.get("sha", "")
            if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-fA-F]+", sha):
                issues.append(f"{cwhere}: non-empty hex sha required")
            symbols = cite.get("symbols")
            if (
                not isinstance(symbols, list)
                or not symbols
                or not all(_single_line(s) for s in symbols)
            ):
                issues.append(f"{cwhere}: non-empty symbols array of single-line strings required")
        limits = row.get("limits", [])
        if not isinstance(limits, list):
            issues.append(f"{where} ({rid}): limits array required")
            limits = []
        for lpos, entry in enumerate(limits):
            lwhere = f"{where} ({rid}) limits[{lpos}]"
            if not isinstance(entry, dict):
                issues.append(f"{lwhere}: limits entry object required")
                continue
            if not _single_line(entry.get("symbol", "")):
                issues.append(f"{lwhere}: non-empty single-line symbol required")
            if entry.get("v071") not in V071_CHOICES:
                issues.append(f"{lwhere}: v071 must be one of {'/'.join(V071_CHOICES)}")
        if not commits and not limits:
            issues.append(f"{where} ({rid}): empty row carries no commits and no limits")
    return issues


class TreeSearch:
    """Fixed-string presence probes on git trees, outside claim texts."""

    def __init__(self):
        self._cache = {}

    def present(self, symbol, rev):
        key = (symbol, rev)
        if key not in self._cache:
            args = ["grep", "-l", "-F", symbol, rev, "--", "."]
            args += [f":!{path}" for path in sorted(CLAIM_FILES)]
            self._cache[key] = git(*args).returncode == 0
        return self._cache[key]


def check_limits(entries, base, tip, search):
    """Verify each limits entry against the tip and base trees.

    Returns (ok_symbols, violations). A violation names the symbol and
    the failed condition.
    """
    ok, violations = [], []
    for entry in entries:
        symbol = entry.get("symbol", "")
        want = entry.get("v071", "")
        at_tip = search.present(symbol, tip)
        at_base = search.present(symbol, base)
        if not at_tip:
            violations.append(f"{symbol}: absent at tip {tip}")
        elif want == "present" and not at_base:
            violations.append(f"{symbol}: absent at base {base}, want present")
        elif want == "absent" and at_base:
            violations.append(f"{symbol}: present at base {base}, want absent")
        else:
            ok.append(symbol)
    return (ok, violations)


def main(argv):
    base, tip, data = DEFAULT_BASE, DEFAULT_TIP, DEFAULT_DATA
    args = list(argv)
    while args:
        flag = args.pop(0)
        if flag == "--base" and args:
            base = args.pop(0)
        elif flag == "--tip" and args:
            tip = args.pop(0)
        elif flag == "--data" and args:
            data = Path(args.pop(0))
        else:
            print(f"unknown argument: {flag}", file=sys.stderr)
            return 2
    try:
        table = json.loads(data.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(json.dumps({"verdict": "error", "reason": f"cannot load table: {exc}"}))
        return 2
    schema_issues = validate_schema(table)
    if schema_issues:
        print(json.dumps({"verdict": "error", "reason": "table shape invalid",
                          "issues": schema_issues}))
        print(f"claim-attribution: table shape invalid ({len(schema_issues)} issues)",
              file=sys.stderr)
        return 2
    units, extraction_errors = extract_units()
    if extraction_errors:
        print(json.dumps({"verdict": "error", "reason": "unit extraction failed",
                          "issues": extraction_errors}))
        print(f"claim-attribution: unit extraction failed ({len(extraction_errors)} issues)",
              file=sys.stderr)
        return 2
    rows = table.get("rows", [])
    seen_units = {}
    duplicate_units = []
    for row in rows:
        unit = row.get("unit", "")
        if unit in seen_units:
            duplicate_units.append(unit)
        else:
            seen_units[unit] = row.get("id", "?")
    row_units = set(seen_units)
    missing = sorted(set(units) - row_units)
    extra = sorted(row_units - set(units))
    try:
        registry = splitsources.read("tests/artifact_contracts.rs")
    except OSError:
        registry = ""
    resolver = Resolver(base, tip)
    search = TreeSearch()
    rows_out = []
    failures = 0
    for row in rows:
        rid = row.get("id", "?")
        unit = row.get("unit", "")
        commits_out = []
        row_ok = True
        reasons = []
        if unit in duplicate_units:
            row_ok = False
            reasons.append(f"duplicated unit {unit}")
        if unit not in units:
            row_ok = False
            reasons.append(f"extra row: unit {unit} is not an extracted claim unit")
        for cite in row.get("commits", []):
            sha = cite.get("sha", "")
            resolved, how, detail = resolver.resolve(sha)
            entry = {"sha": sha, "resolved": resolved, "via": how}
            if resolved is None:
                entry["verdict"] = "fail"
                entry["reason"] = detail
                row_ok = False
            else:
                ok, absent, claim_only = check_symbols(resolved, cite.get("symbols", []))
                entry["symbols_ok"] = ok
                entry["symbols_missing"] = absent
                entry["symbols_claim_only"] = claim_only
                if absent or claim_only:
                    entry["verdict"] = "fail"
                    problems = []
                    if absent:
                        problems.append(f"symbols absent from diff: {absent}")
                    if claim_only:
                        problems.append(f"symbols only in claim texts, no implementation hit: {claim_only}")
                    entry["reason"] = "; ".join(problems)
                    row_ok = False
                else:
                    entry["verdict"] = "pass"
            commits_out.append(entry)
        limits_out = []
        if row.get("limits"):
            ok, violations = check_limits(row["limits"], base, tip, search)
            limits_out = {"symbols_ok": ok, "violations": violations}
            if violations:
                row_ok = False
                reasons.append(f"limits violated: {violations}")
        guard = row.get("guard", "")
        guard_ok = guard.startswith("waived:") or f'id: "{guard}"' in registry
        if not guard_ok:
            row_ok = False
            reasons.append(f"guard {guard} not found in tests/artifact_contracts.rs")
        if not row_ok:
            failures += 1
        rows_out.append({
            "id": rid,
            "unit": unit,
            "site": row.get("site", ""),
            "guard": guard,
            "guard_ok": guard_ok,
            "commits": commits_out,
            "limits": limits_out,
            "measurement": row.get("measurement"),
            "reasons": reasons,
            "verdict": "pass" if row_ok else "fail",
        })
    unit_failures = []
    for unit in missing:
        unit_failures.append(f"missing row for unit {unit} ({units[unit]})")
    verdict = "pass" if failures == 0 and not missing and not duplicate_units else "fail"
    print(json.dumps({
        "base": base, "tip": tip,
        "units": {"extracted": len(units), "missing": missing, "extra": extra,
                  "duplicate": sorted(set(duplicate_units))},
        "rows": rows_out, "unit_failures": unit_failures, "verdict": verdict,
    }, indent=1))
    summary = (f"claim-attribution: {len(rows_out) - failures}/{len(rows_out)} rows pass, "
               f"{len(units) - len(missing)}/{len(units)} units covered ({base}..{tip})")
    print(summary, file=sys.stderr)
    return 0 if verdict == "pass" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
