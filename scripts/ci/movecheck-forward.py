#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Check each post-epoch Git edge without treating changed behavior as a pure move."""
import argparse
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load_sibling(name):
    spec = importlib.util.spec_from_file_location(
        name.replace("-", "_"), HERE / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


hygiene = load_sibling("movecheck-git-hygiene")


HEX = re.compile(r"[0-9a-f]{40}")
PROOF_KEYS = {"schema", "base", "head", "files", "items_base", "items_head", "moved",
              "allowed", "renamed_tests", "pub_in_paths", "violations", "move_only"}
RECEIPT_SCHEMA = "p11scope-forward-receipt/1"
RECEIPT_LIMIT = 64 * 1024 * 1024
STATUSES = {"no-rust-or-cargo-change", "ordinary-in-place", "ordinary-test-edit", "move-only", "cargo-version-only"}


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


def string_rows(rows, keys):
    return all(type(row) is dict and set(row) == keys
               and all(type(value) is str for value in row.values()) for row in rows)


def classify(parent, head, paths, rc, row, owner=None):
    if type(row) is not dict:
        raise ValueError("incomplete or inconsistent forward movecheck report")
    verdict = row.get("move_only")
    if (set(row) != PROOF_KEYS or (row["schema"],row["base"],row["head"]) != ("p11scope-movecheck/1",parent,head)
            or any(type(row[k]) is not list for k in ("files", "moved", "allowed", "renamed_tests", "violations"))
            or any(type(row[k]) is not int or row[k] < 0 for k in ("items_base", "items_head"))
            or type(row["pub_in_paths"]) is not dict or type(verdict) is not bool
            or not all(type(v) is str for v in row["pub_in_paths"].values())
            or not string_rows(row["files"], {"path", "status"})
            or not string_rows(row["moved"], {"kind", "name", "from", "to"})
            or not string_rows(row["renamed_tests"], {"file", "added_segment", "name"})
            or not all(string_rows(row[key], {"kind", "site", "detail"}) for key in ("allowed", "violations"))
            or verdict != (rc == 0) or verdict != (not row["violations"]) or rc not in (0, 1)):
        raise ValueError("incomplete or inconsistent forward movecheck report")
    statuses = {"added":"A", "modified":"M", "deleted":"D"}
    files = {f["path"]: statuses[f["status"]] for f in row["files"]}
    if not files or files != paths or len(files) != len(row["files"]):
        raise ValueError("forward movecheck file census did not match Git")
    if owner is not None:
        numbers = ("line", "kept", "added", "changed", "imports", "local_fields_added")
        if (type(owner) is not dict or set(owner) != {"path", "loader", "module", *numbers}
                or any(type(owner[key]) is not int or owner[key] < 0 for key in numbers)
                or owner["line"] == 0 or owner["loader"] != "src/lib.rs"
                or type(owner["module"]) is not str or not re.fullmatch(r"[a-z][a-z0-9_]*", owner["module"])
                or owner["path"] != f'src/{owner["module"]}.rs' or paths != {owner["path"]: "M"}
                or verdict or any(row[k] for k in ("moved", "allowed", "renamed_tests", "pub_in_paths"))
                or owner["kept"] <= 0 or owner["kept"] > row["items_base"] or owner["imports"] > 1
                or owner["local_fields_added"] > owner["changed"]):
            raise ValueError("invalid test-owner evidence")
        kinds = [v["kind"] for v in row["violations"]]
        if (set(kinds) - {"Added", "ChangedTokens", "UseChanged", "CommentLost"}
                or owner["added"] != kinds.count("Added") or owner["changed"] != kinds.count("ChangedTokens")
                or 2 * owner["imports"] != kinds.count("UseChanged")
                or row["items_head"] != row["items_base"] + owner["added"]):
            raise ValueError("test-owner evidence differs from the native census")
        return "ordinary-test-edit"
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


def checked_edge(root, parent, head, paths, proof, test_owner_mode=False):
    rust = {p: s for p, s in paths.items() if p.endswith(".rs")}
    cargo = {p: s for p, s in paths.items() if not p.endswith(".rs")}
    status = "no-rust-or-cargo-change"
    if cargo:
        if not version_only(root, parent, head, cargo):
            raise ValueError("Cargo ownership inputs changed; exact owner proof required")
        status = "cargo-version-only"
    if rust:
        if (type(proof) is not dict or set(proof) != {"rc", "stdout", "sha256"}
                or type(proof["rc"]) is not int or type(proof["stdout"]) is not str
                or not proof["stdout"].endswith("\n")
                or hashlib.sha256(proof["stdout"].encode()).hexdigest() != proof["sha256"]):
            raise ValueError("missing, truncated or changed native evidence")
        raw = json.loads(proof["stdout"], object_pairs_hook=unique_object)
        owner, row = None, raw
        if test_owner_mode:
            if (type(raw) is not dict or set(raw) != {"schema", "report", "test_owner"}
                    or raw["schema"] != "p11scope-forward-test-owner/1"):
                raise ValueError("missing complete native test-owner wrapper")
            owner, row = raw["test_owner"], raw["report"]
            if owner is not None:
                actual = git(root, "diff", "--raw", "--no-abbrev", "--no-renames", "-z", parent, head, "--").split(b"\0")
                if (len(actual) != 3 or actual[2] != b"" or actual[0].split(b" ")[:2] != [b":100644", b"100644"]
                        or not actual[0].endswith(b" M") or actual[1].decode() not in rust):
                    raise ValueError("ordinary test edit is mixed or lacks an exact regular-file census")
        status = classify(parent, head, rust, proof["rc"], row, owner)
    elif proof is not None:
        raise ValueError("unexpected native evidence without a Rust input")
    return status


def native_proof(root, tool, parent, head):
    if tool is None:
        raise ValueError("no movecheck executable supplied")
    proc = subprocess.run([str(tool), "--base", parent, "--head", head, "--json"],
                          cwd=root, capture_output=True, timeout=210)
    if proc.returncode not in (0, 1):
        err = proc.stderr.decode(errors="replace").splitlines()
        raise ValueError(f"movecheck exit {proc.returncode}: {err[0][:400]}" if err
                         else "movecheck terminated without evidence")
    if proc.stderr:
        raise ValueError("unexpected stderr accompanying native proof")
    return {"rc": proc.returncode, "stdout": proc.stdout.decode("utf-8"),
            "sha256": hashlib.sha256(proc.stdout).hexdigest()}


def file_sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def reuse_receipt(root, path, pin, identity, tip, pairs):
    # The caller supplies an independently trusted, reviewed pin. A mutable
    # Actions cache, or a hash delivered next to its blob, does not confer trust.
    with path.open("rb") as stream:
        data = stream.read(RECEIPT_LIMIT + 1)
    if len(data) > RECEIPT_LIMIT or not data.endswith(b"\n"):
        raise ValueError("missing a complete receipt within the recorded bound")
    if hashlib.sha256(data).hexdigest() != pin:
        raise ValueError("prior receipt does not match the independently supplied SHA-256 pin")
    doc = json.loads(data, object_pairs_hook=unique_object)
    if (type(doc) is not dict or set(doc) != (set(identity) | {"tip", "results"})
            or any(doc[k] != v for k, v in identity.items()) or type(doc["results"]) is not list):
        raise ValueError("prior receipt identity differs")
    if not isinstance(doc["tip"], str) or not HEX.fullmatch(doc["tip"]):
        raise ValueError("prior tip is not an immutable commit ID")
    if subprocess.run(["git", "-C", str(root), "merge-base", "--is-ancestor",
                       doc["tip"], tip]).returncode:
        raise ValueError("prior receipt tip is not an ancestor of the audited tip")
    previous = forward_pairs(root, identity["end"], doc["tip"])
    records = doc["results"]
    if any(type(r) is not dict or set(r) != {"parent", "head", "paths", "status", "proof"}
           for r in records):
        raise ValueError("prior receipt has incomplete edge evidence")
    complete(previous, records)
    if not set(previous).issubset(pairs):
        raise ValueError("prior receipt census contains an edge outside this audit")
    cached = {}
    for pair, row in zip(previous, records, strict=True):
        paths = candidate_paths(root, *pair)
        if row["paths"] != paths:
            raise ValueError("prior receipt path census differs from Git")
        if row["status"] != checked_edge(root, *pair, paths, row["proof"], identity["test_owner_mode"]):
            raise ValueError("prior receipt status differs from checked evidence")
        cached[pair] = row
    return cached


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("end")
    parser.add_argument("tool", type=Path, nargs="?")
    parser.add_argument("--census", action="store_true", help="list applicability only; never a qualified proof")
    parser.add_argument("--stop-at-first-failure", action="store_true",
                        help="fail quickly without claiming the rest was checked")
    parser.add_argument("--write-receipt", type=Path, help="write a complete new receipt on success only")
    parser.add_argument("--prior-receipt", type=Path, help="reuse a complete externally pinned ancestor receipt")
    parser.add_argument("--prior-sha256", help="the independently supplied exact digest of the prior receipt")
    parser.add_argument("--test-owner-tool", type=Path,
                        help="native verifier with separate test-only owner evidence; does not change move-only")
    args = parser.parse_args()
    if args.prior_receipt and not re.fullmatch(r"[a-f0-9]{64}", args.prior_sha256 or ""):
        parser.error("--prior-receipt requires an independently supplied --prior-sha256")
    if args.prior_sha256 and not args.prior_receipt:
        parser.error("--prior-sha256 requires --prior-receipt")
    receipts = args.write_receipt or args.prior_receipt
    if receipts and (args.census or not (args.tool or args.test_owner_tool)):
        parser.error("receipt operations require the actual native verifier and a non-census audit")
    # Keep both the census and the native verifier on actual immutable Git
    # objects rather than a local replacement, graft or shallow history.
    os.environ["GIT_NO_REPLACE_OBJECTS"] = "1"
    root = Path.cwd()
    try:
        hygiene.check(root)
    except ValueError as exc:
        raise ValueError(f"forward census refuses rewritten Git history: {exc}") from exc
    tip = git(root, "rev-parse", "HEAD").decode().strip()
    pairs = forward_pairs(root, args.end, tip)
    test_owner_mode = args.test_owner_tool is not None
    executable = args.test_owner_tool or args.tool
    tool = executable.resolve(strict=True) if executable else None
    identity = {"schema": RECEIPT_SCHEMA, "end": args.end, "test_owner_mode": test_owner_mode,
                "validator_sha256": file_sha256(Path(__file__)),
                "tool_sha256": file_sha256(tool)} if receipts else None
    cached = (reuse_receipt(root, args.prior_receipt, args.prior_sha256, identity, tip, pairs)
              if args.prior_receipt else {})
    results, failed, candidates, verified = [], 0, 0, 0
    for parent, head in pairs:
        if (parent, head) in cached:
            results.append(cached[parent, head])
            continue
        paths = candidate_paths(root, parent, head)
        if args.census:
            candidates += bool(paths)
            continue
        proof = None
        try:
            if any(path.endswith(".rs") for path in paths):
                verified += 1
                proof = native_proof(root, tool, parent, head)
            status = checked_edge(root, parent, head, paths, proof, test_owner_mode)
        except (ValueError, KeyError, TypeError, OSError, subprocess.TimeoutExpired) as exc:
            print(f"forward movecheck: {parent}..{head}: UNQUALIFIED: {exc}", file=sys.stderr, flush=True)
            status = "unqualified"
            failed += 1
            if args.stop_at_first_failure:
                sys.exit("forward movecheck: stopped on the first failure; no coverage claim")
        if status == "ordinary-test-edit":
            print(f"forward movecheck: {parent}..{head}: ordinary-test-edit (native rc=1, not move-only)")
        row = {"parent": parent, "head": head, "status": status}
        if args.write_receipt:
            row.update(paths=paths, proof=proof)
        results.append(row)
    if args.census:
        print(f"forward movecheck: census only tip={tip} pairs={len(pairs)} candidates={candidates} qualified=false")
        return
    print(f"forward movecheck: tip={tip} pairs={len(pairs)} observed={len(results)} unqualified={failed} "
          f"reused_edges={len(cached)} native_invocations={verified}")
    complete(pairs, results)
    if receipts and file_sha256(tool) != identity["tool_sha256"]:
        raise ValueError("native verifier changed during audit")
    if args.write_receipt:
        doc = {**identity, "tip": tip, "results": results}
        data = (json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n").encode()
        if len(data) > RECEIPT_LIMIT:
            raise ValueError("complete receipt exceeds its bound; no checkpoint written")
        with args.write_receipt.open("xb") as stream:
            stream.write(data)
        print(f"forward movecheck: completed receipt sha256={hashlib.sha256(data).hexdigest()}")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, subprocess.CalledProcessError) as exc:
        sys.exit(f"forward movecheck: {exc}")
