#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Check each post-epoch Git edge without treating changed behavior as a pure move."""
import argparse
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path


HEX = re.compile(r"[0-9a-f]{40}")
PROOF_KEYS = {"schema", "base", "head", "files", "items_base", "items_head", "moved",
              "allowed", "renamed_tests", "pub_in_paths", "violations", "move_only"}
STATUSES = {"no-rust-or-cargo-change", "ordinary-in-place", "move-only", "cargo-version-only"}


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args])


def unique_object(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError(f"duplicate JSON key {key}")
        result[key] = value
    return result


def forward_pairs(root, end, tip):
    if not HEX.fullmatch(end) or not HEX.fullmatch(tip):
        raise ValueError("forward census requires full immutable commit IDs")
    if git(root, "rev-parse", "--is-shallow-repository") != b"false\n":
        raise ValueError("forward census requires complete Git history")
    if subprocess.run(["git", "-C", str(root), "merge-base", "--is-ancestor", end, tip]).returncode:
        raise ValueError("the frozen boundary is not an ancestor of the tip")
    pairs, seen = [], set()
    for line in git(root, "rev-list", "--topo-order", "--reverse", "--parents", f"{end}..{tip}").decode().splitlines():
        fields = line.split()
        if len(fields) < 2 or not all(HEX.fullmatch(sha) for sha in fields) or fields[0] in seen:
            raise ValueError("malformed or duplicate forward Git edge")
        seen.add(fields[0])
        # Every side commit is enumerated as well. The first-parent merge delta
        # adds the actual merge resolution that none of the side edges saw.
        pairs.append((fields[1], fields[0]))
    expected = git(root, "rev-list", f"{end}..{tip}").decode().splitlines()
    if seen != set(expected) or len(seen) != len(expected) or (tip != end and tip not in seen):
        raise ValueError("forward census does not cover the exact post-epoch commits")
    return pairs


def candidate_paths(root, parent, commit):
    raw = git(root, "diff", "--name-status", "--no-renames", "-z", parent, commit,
              "--", "*.rs", "Cargo.toml", "*/Cargo.toml", "Cargo.lock", "*/Cargo.lock")
    if not raw:
        return {}
    if not raw.endswith(b"\0"):
        raise ValueError("truncated candidate path census")
    fields = raw[:-1].decode("utf-8").split("\0")
    if len(fields) % 2:
        raise ValueError("malformed path census")
    paths = {}
    for status, path in zip(fields[::2], fields[1::2]):
        if status not in {"A", "M", "D", "T"} or not path or path in paths:
            raise ValueError("invalid or duplicate candidate path")
        paths[path] = status
    return paths


def classify(parent, head, paths, rc, row):
    verdict = row.get("move_only")
    if (set(row) != PROOF_KEYS or (row["schema"],row["base"],row["head"]) != ("p11scope-movecheck/1",parent,head)
            or any(type(row[k]) is not list for k in ("files", "moved", "allowed", "renamed_tests", "violations"))
            or any(type(row[k]) is not int or row[k] < 0 for k in ("items_base", "items_head"))
            or type(row["pub_in_paths"]) is not dict or type(verdict) is not bool
            or verdict != (rc == 0) or verdict != (not row["violations"]) or rc not in (0, 1)):
        raise ValueError("incomplete or inconsistent forward movecheck report")
    statuses = {"added":"A", "modified":"M", "deleted":"D"}
    files = {f["path"]: statuses[f["status"]] for f in row["files"]}
    if not files or files != paths or len(files) != len(row["files"]):
        raise ValueError("forward movecheck file census did not match Git")
    if verdict:
        return "move-only"
    # Comment differences in otherwise exact existing items are not a move.
    # ChangedTokens does not prove that the matched pair has the same file
    # and canonical envelope: the native verifier also uses that verdict
    # when a relocated/reenveloped item changes its tokens. Never infer
    # in-place ownership from this verdict or the count of items.
    if (set(paths.values()) == {"M"} and row["items_base"] == row["items_head"]
            and not any(row[k] for k in ("moved","allowed","renamed_tests","pub_in_paths"))
            and all(v["kind"] == "CommentLost" for v in row["violations"])):
        return "ordinary-in-place"
    raise ValueError("ownership-shaped edge did not verify; preserve the typed result")


def version_only(root, parent, head, paths):
    if not paths or set(paths.values()) != {"M"}:
        return False
    versions = {}
    for path in paths:
        if Path(path).name == "Cargo.lock":
            continue
        a, b = [tomllib.loads(git(root, "show", f"{ref}:{path}").decode()) for ref in (parent, head)]
        pa, pb = a.get("package",{}), b.get("package",{})
        before, after = pa.pop("version", None), pb.pop("version", None)
        if (not isinstance(before,str) or not isinstance(after,str) or pa.get("name") != pb.get("name")
                or not pa.get("name") or before == after or a != b):
            return False
        key = pa["name"]
        if key in versions:
            return False
        versions[key] = (before, after)
    for path in paths:
        if Path(path).name != "Cargo.lock":
            continue
        a, b = [tomllib.loads(git(root, "show", f"{ref}:{path}").decode()) for ref in (parent, head)]
        for doc, index in ((a,0),(b,1)):
            for pkg in doc.get("package",[]):
                if "source" not in pkg and pkg["name"] in versions:
                    if pkg.pop("version",None) != versions[pkg["name"]][index]:
                        return False
        if a != b:
            return False
    return bool(versions)


def complete(pairs, results):
    found = [(row["parent"], row["head"]) for row in results]
    if found != pairs or any(row["status"] not in STATUSES for row in results):
        raise ValueError("forward evidence incomplete, skipped, changed, or out of order")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("end")
    parser.add_argument("tool", type=Path, nargs="?")
    parser.add_argument("--census", action="store_true", help="list applicability only; never a qualified proof")
    parser.add_argument("--stop-at-first-failure", action="store_true",
                        help="fail quickly without claiming the rest was checked")
    args = parser.parse_args()
    root = Path.cwd()
    tip = git(root,"rev-parse","HEAD").decode().strip()
    pairs = forward_pairs(root,args.end,tip)
    results, failed, candidates = [], 0, 0
    for parent, head in pairs:
        paths = candidate_paths(root,parent,head)
        if args.census:
            candidates += bool(paths)
            continue
        reason = "no-rust-or-cargo-change"
        rust = {p:s for p,s in paths.items() if p.endswith(".rs")}
        cargo = {p:s for p,s in paths.items() if not p.endswith(".rs")}
        try:
            if cargo:
                if not version_only(root,parent,head,cargo):
                    raise ValueError("Cargo ownership inputs changed; exact owner proof required")
                reason = "cargo-version-only"
            if rust:
                if not args.tool:
                    raise ValueError("no movecheck executable supplied")
                proc = subprocess.run([str(args.tool.resolve()),"--base",parent,"--head",head,"--json"],
                                      cwd=root,capture_output=True,timeout=210)
                if proc.returncode not in (0,1):
                    raise ValueError(f"movecheck exit {proc.returncode}: "
                                     +proc.stderr.decode(errors="replace").splitlines()[0][:400]
                                     if proc.stderr else "movecheck terminated without evidence")
                row = json.loads(proc.stdout,object_pairs_hook=unique_object)
                reason = classify(parent,head,rust,proc.returncode,row)
        except (ValueError, KeyError, TypeError, OSError, subprocess.TimeoutExpired) as exc:
            print(f"forward movecheck: {parent}..{head}: UNQUALIFIED: {exc}",file=sys.stderr,flush=True)
            reason = "unqualified"
            failed += 1
            if args.stop_at_first_failure:
                sys.exit("forward movecheck: stopped on the first failure; no coverage claim")
        results.append({"parent":parent,"head":head,"status":reason})
    if args.census:
        print(f"forward movecheck: census only tip={tip} pairs={len(pairs)} candidates={candidates} qualified=false")
        return
    print(f"forward movecheck: tip={tip} pairs={len(pairs)} observed={len(results)} unqualified={failed}")
    complete(pairs,results)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        sys.exit(f"forward movecheck: {exc}")
