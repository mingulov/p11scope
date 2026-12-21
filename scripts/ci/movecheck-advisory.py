#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Advisory forward ownership over one pushed range (movecheck is advisory).

Every pushed edge gets a typed disposition -- move, ordinary, or
unqualified with a reason -- written to stdout and to $GITHUB_STEP_SUMMARY.
Forward verdicts never fail the job, except for commits that explicitly
claim to be pure moves with a real `Split: pure-move` Git trailer: a
non-move or unqualified verdict on a claimed edge fails. Prose that merely
mentions the trailer is not a claim. Historical receipt
integrity (pins, grafts, replacement objects) stays blocking and is
enforced by the historical gate; this step only judges the pushed range.

Range: BEFORE..AFTER (the push's event.before..sha). A zero or unknown
BEFORE (first push of a branch) falls back to the merge-base with
dev/v0.8.2; a BEFORE that is not an ancestor (rewritten history) falls
back to merge-base(BEFORE, AFTER).
"""
import argparse
import importlib.util
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load_sibling(name):
    spec = importlib.util.spec_from_file_location(
        name.replace("-", "_"), HERE / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fwd = load_sibling("movecheck-forward")
hygiene = load_sibling("movecheck-git-hygiene")

ADVISORY_SCHEMA = "p11scope-movecheck-advisory/1"
TRAILER = "Split: pure-move"
TRAILER_VALUE = "pure-move"
DEV_FALLBACK_REFS = ("dev/v0.8.2", "origin/dev/v0.8.2")
ZERO = "0" * 40
ORDINARY = {"ordinary-in-place", "ordinary-test-edit", "cargo-version-only",
            "no-rust-or-cargo-change"}


def git_ok(root, *args):
    return subprocess.run(["git", "-C", str(root), *args],
                          capture_output=True).returncode == 0


def resolve_base(root, before, after):
    """The advisory range base: BEFORE when usable, else a merge-base."""
    if before and before != ZERO and git_ok(root, "cat-file", "-e", before):
        if git_ok(root, "merge-base", "--is-ancestor", before, after):
            return before
        base = fwd.git(root, "merge-base", before, after).decode().strip()
        if fwd.HEX.fullmatch(base):
            return base
        raise ValueError("rewritten push has no merge-base")
    for ref in DEV_FALLBACK_REFS:
        if git_ok(root, "rev-parse", "--verify", "--quiet", ref):
            base = fwd.git(root, "merge-base", ref, after).decode().strip()
            if fwd.HEX.fullmatch(base):
                return base
    raise ValueError("first push needs dev/v0.8.2 for its base")


def has_pure_move_claim(root, commit):
    trailers = fwd.git(root, "log",
                       "--format=%(trailers:key=Split,valueonly,unfold)",
                       "-n", "1", commit).decode()
    # Unfolded logical values, one per \n record: a continued value whose
    # first physical line is pure-move is not a claim, and splitlines()
    # would wrongly split values holding other line separators.
    return any(line == TRAILER_VALUE for line in trailers.split("\n"))


def one_line(text):
    return " ".join(str(text).split())


def full_rows(root, parent, head):
    """The typed whole-edge census: {path: (status, old mode, new mode)}.

    Raw diff rows, unlike --name-status, carry old/new modes, so a
    mode-only change on a proven path is visible. Modes also encode the
    object type (regular, symlink, gitlink); 000000 marks the absent side
    of an addition or deletion.
    """
    raw = fwd.git(root, "diff", "--raw", "--no-abbrev", "--no-renames", "-z",
                  parent, head, "--")
    if not raw:
        return {}
    if not raw.endswith(b"\0"):
        raise ValueError("truncated full edge census")
    fields = raw[:-1].split(b"\0")
    if len(fields) % 2:
        raise ValueError("malformed full edge census")
    rows = {}
    for info, name in zip(fields[::2], fields[1::2]):
        parts = info.split(b" ")
        path = name.decode("utf-8")
        if (len(parts) != 5 or not parts[0].startswith(b":")
                or any(len(mode) != 6 or mode.strip(b"01234567")
                       for mode in (parts[0][1:], parts[1]))
                or any(len(sha) != 40 or sha.strip(b"0123456789abcdef")
                       for sha in parts[2:4])
                or parts[4].decode() not in {"A", "M", "D", "T"}
                or not path or path in rows):
            raise ValueError("invalid or duplicate full census row")
        rows[path] = (parts[4].decode(), parts[0][1:].decode(),
                      parts[1].decode())
    return rows


def mixed_edge_reason(root, parent, head, paths):
    """Why a Rust move-only verdict is not an edge-wide pure move.

    Returns None when the move proof covers the whole edge: only Rust
    files changed, no Cargo input accompanied the move, and no file
    changed mode or object type. Anything else keeps the edge out of
    the cheap pure-move review, however ordinary each part is.
    """
    rows = full_rows(root, parent, head)
    cargo = [path for path in paths if not path.endswith(".rs")]
    modes = sorted(path for path, (_, old, new) in rows.items()
                   if old != "000000" and new != "000000" and old != new)
    outside = sorted(set(rows) - set(paths))
    parts = []
    if cargo:
        plural = "" if len(cargo) == 1 else "s"
        parts.append("Cargo changes accompany the Rust move "
                     f"({len(cargo)} file{plural})")
    if modes:
        plural = "" if len(modes) == 1 else "s"
        parts.append(f"file modes changed ({len(modes)} path{plural})")
    if outside:
        plural = "" if len(outside) == 1 else "s"
        parts.append(f"paths outside the move proof ({len(outside)} path{plural})")
    return "; ".join(parts) or None


def classify_edge(root, tool, parent, head, test_owner_mode):
    """(disposition, detail) for one edge; never raises on verdicts."""
    paths = fwd.candidate_paths(root, parent, head)
    try:
        proof = None
        if any(path.endswith(".rs") for path in paths):
            proof = fwd.native_proof(root, tool, parent, head)
        status = fwd.checked_edge(root, parent, head, paths, proof,
                                  test_owner_mode)
    except (ValueError, KeyError, TypeError, OSError,
            subprocess.TimeoutExpired) as exc:
        return "unqualified", f"unqualified: {one_line(exc)}"
    if status == "move-only":
        mixed = mixed_edge_reason(root, parent, head, paths)
        if mixed is not None:
            return "unqualified", f"unqualified: mixed edge: {mixed}"
        return "move", "move-only"
    if status in ORDINARY:
        return "ordinary", status
    raise ValueError(f"unknown forward status {status}")


def emit(lines):
    for line in lines:
        print(line, flush=True)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as stream:
            for line in lines:
                stream.write(line + "\n")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before", required=True, help="pushed range base")
    parser.add_argument("--after", required=True, help="pushed range tip")
    parser.add_argument("--tool", type=Path, help="movecheck executable")
    parser.add_argument("--test-owner-tool", type=Path,
                        help="native verifier with separate test-only "
                             "owner evidence; does not change move-only")
    args = parser.parse_args(argv)
    os.environ["GIT_NO_REPLACE_OBJECTS"] = "1"
    root = Path.cwd()
    try:
        hygiene.check(root)
    except ValueError as exc:
        raise ValueError(f"advisory census refuses rewritten Git history: {exc}") from exc
    if not fwd.HEX.fullmatch(args.after):
        raise ValueError("advisory tip is not a full commit ID")
    base = resolve_base(root, args.before, args.after)
    test_owner_mode = args.test_owner_tool is not None
    executable = args.test_owner_tool or args.tool
    tool = executable.resolve(strict=True) if executable else None
    try:
        pairs = fwd.forward_pairs(root, base, args.after)
    except ValueError as exc:
        claims = [c for c in fwd.git(
            root, "rev-list", f"{base}..{args.after}").decode().splitlines()
            if has_pure_move_claim(root, c)]
        verdict = "claim-red" if claims else "advisory-green"
        emit([f"movecheck-advisory: schema={ADVISORY_SCHEMA} base={base} "
              f"after={args.after} pairs=0 move=0 ordinary=0 unqualified=0 "
              f"claims={len(claims)} claim_failures={len(claims)} "
              f"verdict={verdict}",
              f"movecheck-advisory-note: census failed: {one_line(exc)}"])
        return 1 if claims else 0
    rows, failed = [], []
    for parent, head in pairs:
        claimed = has_pure_move_claim(root, head)
        disposition, detail = classify_edge(root, tool, parent, head,
                                            test_owner_mode)
        if claimed and disposition != "move":
            failed.append(head)
        rows.append((parent, head, disposition, claimed, detail))
    moves = sum(d == "move" for _, _, d, _, _ in rows)
    ordinary = sum(d == "ordinary" for _, _, d, _, _ in rows)
    unqualified = sum(d == "unqualified" for _, _, d, _, _ in rows)
    claims = sum(claimed for _, _, _, claimed, _ in rows)
    verdict = "claim-red" if failed else "advisory-green"
    lines = [f"movecheck-advisory: schema={ADVISORY_SCHEMA} base={base} "
             f"after={args.after} pairs={len(rows)} move={moves} "
             f"ordinary={ordinary} unqualified={unqualified} claims={claims} "
             f"claim_failures={len(failed)} verdict={verdict}"]
    for parent, head, disposition, claimed, detail in rows:
        lines.append(f"movecheck-advisory-edge: parent={parent} head={head} "
                     f"disposition={disposition} "
                     f"claimed={'true' if claimed else 'false'} "
                     f"detail={detail}")
    emit(lines)
    for head in failed:
        print(f"movecheck-advisory: {head} claims {TRAILER} "
              f"but its edge is not move-only", file=sys.stderr, flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, KeyError, TypeError, OSError,
            subprocess.CalledProcessError) as exc:
        sys.exit(f"movecheck-advisory: {exc}")
