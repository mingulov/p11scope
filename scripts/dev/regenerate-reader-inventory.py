#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Regenerate scripts/dev/reader-inventory.tsv at a new base.

Usage:
  SYN_INVENTORY_BASE=<base> <arch-exe> --ignored --nocapture print_syn_inventory > syn.tsv
  python3 -I scripts/dev/regenerate-reader-inventory.py --base <base> --syn syn.tsv > new.tsv
  review the stderr report, then move new.tsv over reader-inventory.tsv.

Method (plan r1 T4 change 2): Rust rows come from the syn pass,
non-Rust rows from the pattern pass of reader-swap-check.py; the two
must agree on Rust rows or this fails with the diff. Decisions carry
by (file, form, target): swap stays swap; a read row whose target may
split becomes pending; anything else stays stay. Reasons carry unless
they name the dead wave plan, which is refreshed by target class.
NON_READERS (no content read) and CONVERTED (replaced by item_body)
rows stay with their reasons; a listed key that vanishes fails
loudly. New keys are always reported for review.
"""

import argparse
import importlib.util
import re
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "reader_swap_check", ROOT / "scripts/dev/reader-swap-check.py"
)
rsc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rsc)

# (file, form, target) rows that name a will-split target without
# reading its content: selectors, fixtures and correspondences. Each
# stays with its reason; absence at regen time fails loudly.
NON_READERS = {
    ("scripts/run-flake-quarantine.sh", "rs_literal", "tests/artifact_contracts.rs"):
        "artifact-to-file correspondence for build records, not a content read",
    ("scripts/run-privileged-lib-tests.sh", "rs_literal", "tests/prearm_witness_cli.rs"):
        "privileged cell selector, not a source read",
    ("tests/python/test_known_failing.py", "rs_literal", "tests/run_tree.rs"):
        "fixture write to a scratch root, not a source read",
    ("tests/python/test_live_freeze_prepared_dependencies.py", "rs_literal",
     "src/discovery/loader.rs"):
        "mutation-path fixture, not a content read",
}

# (file, form, target) rows whose reader was replaced by an item_body
# call (a conversion, not a move): no read remains, so nothing is
# pending. Absence at regen time fails loudly.
CONVERTED = {
    ("tests/artifact_contracts.rs", "rs_literal", "src/doctor.rs"):
        "reader converted to item_body(doctor.rs, capability_tier); no read remains",
}

STALE = re.compile(r"waves? 1|lane 1\.1|1\.1[b-f]")
FROZEN = ("crates/ebpf", "build_support/")
EXCEPTIONS = {
    "build.rs",
    "crates/shared/scopekit-uprobe-multi/src/lib.rs",
    "src/discovery/elf_needed.rs",
}


def _git_show(base, path):
    proc = subprocess.run(
        ["git", "-C", str(ROOT), "show", f"{base}:{path}"],
        capture_output=True, text=True, timeout=120,
    )
    return proc.stdout if proc.returncode == 0 else None


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True)
    parser.add_argument("--syn", required=True)
    parser.add_argument("--old", default=str(ROOT / "scripts/dev/reader-inventory.tsv"))
    parser.add_argument("--targets", default=str(ROOT / "scripts/dev/split-targets.txt"))
    args = parser.parse_args(argv)

    def log(message):
        print(f"regen: {message}", file=sys.stderr)

    syn = set()
    for line in Path(args.syn).read_text(encoding="utf-8").splitlines():
        parts = line.split("\t")
        if len(parts) == 4:
            syn.add((parts[0], int(parts[1]), parts[2], parts[3]))
    embedded: list = []
    pattern = set(
        (f, n, form, tgt)
        for (f, n, form, tgt) in rsc.collect_inventory(args.base, embedded)
    )
    embedded_set = set(embedded)
    pattern_rs = {r for r in pattern if r[0].endswith(".rs")}
    # `spike/` and embedded-driver rows are pattern-sourced by design
    # (the syn tool only lists src/tests/crates/scripts and never
    # sees inside raw-string drivers): the gate compares the rest,
    # and the merge below carries both classes from the pattern.
    # Coincidences (an embedded row equal to a syn row) carve from
    # both sides so neither direction misfires.
    gate_pattern = {
        r
        for r in pattern_rs
        if not r[0].startswith("spike/") and r not in embedded_set
    }
    gate_syn = {
        r for r in syn if not r[0].startswith("spike/") and r not in embedded_set
    }
    if gate_pattern != gate_syn:
        for row in sorted(gate_pattern - gate_syn)[:20]:
            log(f"pattern-only Rust row: {row[0]}:{row[1]} {row[2]} {row[3]}")
        for row in sorted(gate_syn - gate_pattern)[:20]:
            log(f"syn-only Rust row: {row[0]}:{row[1]} {row[2]} {row[3]}")
        log("syn and pattern passes disagree on Rust rows")
        return 2
    merged = sorted(
        syn
        | {r for r in pattern if not r[0].endswith(".rs")}
        | {r for r in pattern_rs if r[0].startswith("spike/")}
        | {r for r in embedded_set if r[0].endswith(".rs")}
    )

    old = {}
    for line in Path(args.old).read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.split("\t")
        old[(parts[0], parts[2], parts[3])] = (parts[4], parts[5])
    targets = {
        line.strip()
        for line in Path(args.targets).read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }

    newkeys = {(f, form, tgt) for (f, _n, form, tgt) in merged}
    for key in sorted(set(old) - newkeys):
        log(f"dropped: {key[0]} {key[1]} {key[2]} (was {old[key][0]})")
    # Target-less mod rows carry per file, pairwise by line order: the
    # first old swap-mod reason goes to the first new mod row when the
    # old file had a swap mod, and stay reasons pair by order. Count
    # changes are flagged for review.
    old_mods: dict = {}
    for line in Path(args.old).read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.split("\t")
        if parts[2] == "mod_tests_cut":
            old_mods.setdefault(parts[0], []).append(
                (int(parts[1]), parts[4], parts[5])
            )
    new_mods: dict = {}
    for (path, lineno, form, _target) in merged:
        if form == "mod_tests_cut":
            new_mods.setdefault(path, []).append(lineno)
    mod_plan: dict = {}
    for path, lines in sorted(new_mods.items()):
        olds = sorted(old_mods.get(path, []))
        if len(olds) != len(lines):
            log(f"mod row count changed in {path}: {len(olds)} -> {len(lines)} (review)")
        swaps = [r for r in olds if r[1] == "swap"]
        stays = [r for r in olds if r[1] != "swap"]
        for index, lineno in enumerate(sorted(lines)):
            if index < len(swaps):
                mod_plan[(path, lineno)] = ("swap", swaps[index][2], False)
            elif index - len(swaps) < len(stays):
                mod_plan[(path, lineno)] = (
                    "stay",
                    stays[index - len(swaps)][2],
                    False,
                )
            else:
                mod_plan[(path, lineno)] = (
                    "stay",
                    "cut over helper-read text; stays (split-transparent or fails loud)",
                    True,
                )
    for key in sorted(NON_READERS):
        if key not in newkeys:
            log(f"stale NON_READERS exception: {key}")
            return 2
    for key in sorted(CONVERTED):
        if key not in newkeys:
            log(f"stale CONVERTED exception: {key}")
            return 2

    existence: dict = {}

    def exists(target):
        if target not in existence:
            existence[target] = _git_show(args.base, target) is not None
        return existence[target]

    out = [
        "# SPDX-License-Identifier: GPL-3.0-or-later",
        "# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>",
        "# file\tline\tform\ttarget\tdecision\treason "
        f"(base {args.base}; Rust rows by syn pass, non-Rust by pattern pass, "
        "equality cross-validates; swap = swapped, pending = swap before "
        "the target splits, stay)",
    ]
    counts: dict = {}
    for (path, lineno, form, target) in merged:
        key = (path, form, target)
        carried = old.get(key)
        decision = carried[0] if carried else None
        reason = carried[1] if carried else ""
        fresh = carried is None
        if form == "mod_tests_cut":
            decision, reason, fresh = mod_plan[(path, lineno)]
            if decision == "stay" and STALE.search(reason):
                reason = (
                    "cut over helper-read text; stays (split-transparent or fails loud)"
                )
        elif decision == "swap":
            pass
        elif form in ("rs_literal", "include_str_rs") and target:
            norm = rsc._normalize_target(path, target, form)
            if key in CONVERTED:
                decision, reason = "stay", CONVERTED[key]
            elif key in NON_READERS:
                decision, reason = "stay", NON_READERS[key]
            elif norm in targets:
                decision = "pending"
                reason = f"pending: swap before {norm} splits"
            else:
                decision = "stay"
                if fresh or STALE.search(reason):
                    if norm in EXCEPTIONS:
                        reason = f"target {norm} is a named never-split exception"
                    elif norm == "build.rs" or norm.startswith(FROZEN):
                        reason = f"target {norm} is frozen and never splits"
                    elif not exists(norm):
                        reason = (
                            f"target {norm} not found at base "
                            "(review: fixture or dead reader)"
                        )
                    else:
                        reason = f"target {norm} is not split in v0.7.3"
        else:
            decision = "stay"
            if fresh or STALE.search(reason):
                reason = "cut over helper-read text; stays (split-transparent or fails loud)"
        counts[decision] = counts.get(decision, 0) + 1
        if fresh:
            log(f"new: {path}:{lineno} {form} {target} -> {decision} ({reason})")
        out.append(f"{path}\t{lineno}\t{form}\t{target}\t{decision}\t{reason}")
    log(f"{len(merged)} rows at {args.base}: " + ", ".join(
        f"{v} {k}" for k, v in sorted(counts.items())
    ))
    print("\n".join(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
