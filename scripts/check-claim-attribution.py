#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Machine-check the v0.7.2 claim-attribution table.

Every release claim that cites a commit must resolve to behavior on the
release line. For each table row this checker asserts, with exact typed
results (no log-text matching):

1. Membership: the cited commit is in ``base..tip``. A cited commit that
   is not itself on the line resolves by patch-id: it passes only when
   exactly one in-range commit carries the same patch-id (an exact
   re-port/cherry-pick). Adapted ports, out-of-range commits and unknown
   SHAs fail, forcing the row to cite the commit actually on the line.
2. Symbols: every named symbol appears in an added line of the resolved
   commit's own diff. ``path:symbol`` restricts the match to that file's
   hunks. A symbol found nowhere in the added lines fails the row.
3. Guards: a non-waived guard id must exist as a registry row id in
   tests/artifact_contracts.rs (typo guard, not a behavior check).

Usage:
  python3 -I scripts/check-claim-attribution.py [--base v0.7.1] [--tip HEAD]
      [--data scripts/claim-attribution.json]
Prints one JSON verdict document to stdout, a human summary to stderr,
and exits 0 only when every row passes. The table shape itself is
validated first: a row with no commits, or a citation with no SHA or
no symbols, is a typed error (exit 2), never a pass.
"""

import json
import re
import subprocess
import sys
from pathlib import Path

_PATH_SPEC = re.compile(r"^[\w./-]+\.(rs|md|json|py|sh|c|h|toml|yml|txt|sum):")

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DATA = ROOT / "scripts" / "claim-attribution.json"
DEFAULT_BASE = "v0.7.1"


def git(*args):
    return subprocess.run(
        ["git", *args],
        capture_output=True,
        text=True,
        cwd=ROOT,
    )


def is_ancestor(sha, ref):
    return git("merge-base", "--is-ancestor", sha, ref).returncode == 0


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
        """Resolve a cited sha to the commit actually on the line.

        Returns (resolved_sha, how, detail). `how` is one of
        "on-line", "patch-id", or "fail".
        """
        if is_ancestor(sha, self.tip) and not is_ancestor(sha, self.base):
            return (sha, "on-line", "")
        if is_ancestor(sha, self.base):
            where = "predates range base"
        elif not is_ancestor(sha, self.tip):
            where = "not an ancestor of tip"
        else:
            where = "outside range"
        want = patch_id(sha)
        if want is None:
            return (None, "fail", f"{sha}: {where}; no patch-id available")
        if self._range is None:
            self._range = range_shas(self.base, self.tip)
            if self._range is None:
                return (None, "fail", "cannot list range")
        matches = []
        for cand in self._range:
            if cand not in self._patch_cache:
                self._patch_cache[cand] = patch_id(cand)
            if self._patch_cache[cand] == want:
                matches.append(cand)
        if len(matches) == 1:
            return (matches[0], "patch-id", f"{sha} -> {matches[0]}")
        if not matches:
            return (None, "fail", f"{sha}: {where}; no patch-id match in range")
        return (None, "fail", f"{sha}: ambiguous patch-id ({len(matches)} matches)")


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
    """Check each symbol against the commit's added lines.

    Returns (ok_names, missing_names). `path:name` restricts to one file.
    """
    per_file = added_by_file(sha)
    if per_file is None:
        return ([], list(symbols))
    everything = [ln for lines in per_file.values() for ln in lines]
    ok, missing = [], []
    for spec in symbols:
        m = _PATH_SPEC.match(spec)
        if m:
            path = spec[: m.end() - 1]
            name = spec[m.end():]
            hay = per_file.get(path, [])
        else:
            name, hay = spec, everything
        (ok if name and any(name in ln for ln in hay) else missing).append(spec)
    return (ok, missing)


def validate_schema(table):
    """Fail-closed shape check: every row must carry evidence.

    Returns a list of typed issue strings (empty when valid). A row with
    no commits, or a citation with no SHA or no symbols, can never pass:
    without this gate such rows would validate vacuously.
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
        for field in ("id", "site", "claim", "guard"):
            if not isinstance(row.get(field), str) or not row[field].strip():
                issues.append(f"{where} ({rid}): non-empty string field {field!r} required")
        commits = row.get("commits")
        if not isinstance(commits, list) or not commits:
            issues.append(f"{where} ({rid}): non-empty commits array required")
            continue
        for cpos, cite in enumerate(commits):
            cwhere = f"{where} ({rid}) commits[{cpos}]"
            if not isinstance(cite, dict):
                issues.append(f"{cwhere}: citation object required")
                continue
            sha = cite.get("sha", "")
            if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-fA-F]+", sha):
                issues.append(f"{cwhere}: non-empty hex sha required")
            symbols = cite.get("symbols")
            if not isinstance(symbols, list) or not symbols or not all(
                isinstance(s, str) and s.strip() for s in symbols
            ):
                issues.append(f"{cwhere}: non-empty symbols array of non-empty strings required")
    return issues


def main(argv):
    base, tip, data = DEFAULT_BASE, "HEAD", DEFAULT_DATA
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
    try:
        registry = (ROOT / "tests" / "artifact_contracts.rs").read_text(encoding="utf-8")
    except OSError:
        registry = ""
    resolver = Resolver(base, tip)
    rows_out = []
    failures = 0
    for row in table.get("rows", []):
        rid = row.get("id", "?")
        commits_out = []
        row_ok = True
        for cite in row.get("commits", []):
            sha = cite.get("sha", "")
            resolved, how, detail = resolver.resolve(sha)
            entry = {"sha": sha, "resolved": resolved, "via": how}
            if resolved is None:
                entry["verdict"] = "fail"
                entry["reason"] = detail
                row_ok = False
            else:
                ok, missing = check_symbols(resolved, cite.get("symbols", []))
                entry["symbols_ok"] = ok
                entry["symbols_missing"] = missing
                if missing:
                    entry["verdict"] = "fail"
                    entry["reason"] = f"symbols absent from diff: {missing}"
                    row_ok = False
                else:
                    entry["verdict"] = "pass"
            commits_out.append(entry)
        guard = row.get("guard", "")
        guard_ok = guard.startswith("waived:") or f'id: "{guard}"' in registry
        if not guard_ok:
            row_ok = False
        if not row_ok:
            failures += 1
        rows_out.append({
            "id": rid,
            "site": row.get("site", ""),
            "guard": guard,
            "guard_ok": guard_ok,
            "commits": commits_out,
            "measurement": row.get("measurement"),
            "verdict": "pass" if row_ok else "fail",
        })
    verdict = "pass" if failures == 0 else "fail"
    print(json.dumps({"base": base, "tip": tip, "rows": rows_out, "verdict": verdict}, indent=1))
    print(f"claim-attribution: {len(rows_out) - failures}/{len(rows_out)} rows pass ({base}..{tip})",
          file=sys.stderr)
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
