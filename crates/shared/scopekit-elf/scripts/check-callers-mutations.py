#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Mutation sweep for check-callers.py (fix round 1).

Each mutant breaks one checker rule in a *copy* of the checker (no
tree churn; safe to run any time) and runs the checker's own
`--self-test` against the copy. Killed = self-test fails (the
built-in fixture green/reds and real-tree assertions catch the
breakage). Survived = self-test still passes (a real gap).

Usage (from the worktree root):
  python3 -I crates/shared/scopekit-elf/scripts/check-callers-mutations.py [--list] [--only=C1,C2]
  python3 -I crates/shared/scopekit-elf/scripts/check-callers-mutations.py --vendor
Exit 0 all killed, 1 survivors or internal error.
"""
import os
import shutil
import subprocess
import sys
import tempfile

LANE_DIR = "crates/shared/scopekit-elf"
CHECKER = f"{LANE_DIR}/scripts/check-callers.py"

# (id, description, old, new): exactly one occurrence of `old` must
# exist in the checker; the mutant replaces it with `new`.
MUTANTS = [
    ("C1", "drop emitted-minus-rowed arm (missed rows pass)",
     "    for key, count in sorted((emitted - rowed).items()):",
     "    for key, count in sorted({}.items()):"),
    ("C2", "drop rowed-minus-emitted arm (phantom rows pass)",
     "    for key, count in sorted((rowed - emitted).items()):",
     "    for key, count in sorted({}.items()):"),
    ("C3", "accept unknown linkage tests",
     "                if pairs is None:\n                    fail(f\"CALLERS.md:{rowno}: unknown linkage test {test!r}\")\n                    continue",
     "                if pairs is None:\n                    pairs = {(old, short)}"),
    ("C4", "skip test-body reference check",
     "                if old not in body or short not in body:\n                    fail(f\"CALLERS.md:{rowno}: test {test!r} must reference {old} + {short}\")",
     "                if False:\n                    fail(f\"CALLERS.md:{rowno}: test {test!r} must reference {old} + {short}\")"),
    ("C5", "accept unknown corpus suites",
     "                if CORPUS_TEST.get(suite) != test:",
     "                if False and CORPUS_TEST.get(suite) != test:"),
    ("C6", "skip port-target equality",
     "                if want is None or target != want.strip(\"`\"):",
     "                if want is None and target != want:"),
    ("C7", "skip R3 gate (any target rides `-`)",
     "                if target not in allowed and not is_self:",
     "                if False and target not in allowed and not is_self:"),
    ("C8", "allow MUST_SWITCH kinds OUT",
     "            if base_kind in MUST_SWITCH:",
     "            if False and base_kind in MUST_SWITCH:"),
    ("C9", "accept any OUT owner",
     "            if owner not in OWNERS:",
     "            if False and owner not in OWNERS:"),
    ("C10", "skip base pin",
     "    if base != BASE_WANT:",
     "    if False and base != BASE_WANT:"),
    ("C11", "drop nested-def parent coverage (consts need own rows)",
     "        if (path, parent) in ported_shorts or (path, sym) in ported:\n            continue",
     "        if False:\n            continue"),
    ("C12", "drop PORTED staleness (ghost rows pass)",
     "        if (path, short) not in def_pairs and (path, short) not in port_refs \\\n"
     "                and (path, item) not in mirror_keys:",
     "        if False:"),
    ("C13", "skip TEST blanket requirement",
     "        if not any(fnmatch.fnmatch(path, pat) or path == pat for pat in test_pats):",
     "        if False:"),
    ("C14", "skip disposition hygiene",
     "            if first in DISPOSITION_WORDS and not is_disp_cell:",
     "            if False:"),
    ("C15", "skip the row-file-holds-item check (stale anchors pass)",
     "        if sym not in model.held_symbols():",
     "        if False:"),
    ("C16", "resolve switch targets against all items (private targets pass)",
     "            pool = crate_all if is_self else crate_pub",
     "            pool = crate_all"),
    ("C17", "drop code-view survival (prose rows return)",
     "        def survives(start, end):\n            # A match inside a plain string/char is prose, not code.\n            # Byte strings survive (ELF magic lives in them).\n            return bool(code[start:end].strip())",
     "        def survives(start, end):\n            return True"),
    ("C18", "drop free-vs-method dot guard (double rows)",
     "                    and masked[match.start() - 1] == \".\"",
     "                    and False"),
    ("C19", "single-line fns lose spans (<top> everywhere)",
     "                single_line = \"{\" in stripped and (\n                    stripped.count(\"{\") == stripped.count(\"}\")\n                )",
     "                single_line = False"),
    ("C20", "drop API-over-exact overlap (double rows)",
     "                if any(s < span[1] and e > span[0] for _, s, e in api_matches):\n                    continue",
     "                if False:\n                    continue"),
    ("C21", "drop associated-call receiver strip (ctor rows lose linkage)",
     "    if old.startswith(\"ElfSnapshot_\"):\n        return old[len(\"ElfSnapshot_\"):]\n",
     "    if False and old.startswith(\"ElfSnapshot_\"):\n        return old[len(\"ElfSnapshot_\"):]\n"),
    ("C22", "drop ElfSnapshot::read pattern (ctors misclassify as type mentions)",
     "    (\"call:ElfSnapshot_read\", \"\\\\bElfSnapshot::read\\\\s*\\\\(\"),\n",
     ""),
    ("C23", "drop ElfSnapshot::read_with_reader pattern (same, reader form)",
     "    (\"call:ElfSnapshot_read_with_reader\", \"\\\\bElfSnapshot::read_with_reader\\\\s*\\\\(\"),\n",
     ""),
    ("C24", "drop mirror-row PORTED justification (mirror-only rows go stale)",
     "                and (path, item) not in mirror_keys:\n",
     "                and True:\n"),
    ("C25", "drop cfg(all(test)) gating (gated file rows as product)",
     "    if expr.startswith(\"all(\") and expr.endswith(\")\"):",
     "    if False:"),
    # Item-identity anchoring (v0.8.1 re-anchor).
    ("C26", "row multiset collapses to a set (compensating duplicates pass)",
     "    rowed = collections.Counter(\n        (p, s, k) for p, _l, s, k, _t, _tc, _d, _r in site_rows\n    )",
     "    rowed = collections.Counter(\n        set((p, s, k) for p, _l, s, k, _t, _tc, _d, _r in site_rows)\n    )"),
    ("C27", "equality key drops the file (relocated sites pass)",
     "    emitted = collections.Counter((p, s, k) for p, _l, s, k in records)\n"
     "    rowed = collections.Counter(\n        (p, s, k) for p, _l, s, k, _t, _tc, _d, _r in site_rows\n    )",
     "    emitted = collections.Counter((s, k) for p, _l, s, k in records)\n"
     "    rowed = collections.Counter(\n        (s, k) for p, _l, s, k, _t, _tc, _d, _r in site_rows\n    )"),
    ("C28", "drop the mirror/PORTED anchor pass",
     "    check_item_anchors(root, models, ported)\n",
     "    pass\n"),
    ("C29", "mirror rows skip the holds-item test",
     "        elif not model.holds_item(item):\n            fail(f\"MIRRORS.toml row",
     "        elif False:\n            fail(f\"MIRRORS.toml row"),
    ("C30", "mirror rows naming a missing file pass",
     "            fail(f\"MIRRORS.toml row {index}: no file {old_file} for {item}\")",
     "            continue"),
    ("C31", "an empty mirror table passes",
     "    if not isinstance(rows, list) or not rows:",
     "    if not isinstance(rows, list):"),
    ("C32", "PORTED rows skip the holds-item test",
     "        elif not model.holds_item(full):",
     "        elif False:"),
    ("C33", "PORTED short names resolve by method suffix",
     "        elif not model.holds_item(full):",
     "        elif not (model.holds_item(full) or any(\n"
     "            h.endswith(f\"::{item}\") for h in model.held_symbols())):"),
    ("C34", "ambiguous PORTED identity picks nothing and passes",
     "            fail(f\"PORTED {path} {item}: ambiguous mirror identity {sorted(candidates)}\")",
     "            pass"),
    ("C35", "`::name` resolves at any depth",
     "            return item[2:] in self.top_level_defs()",
     "            return item[2:] in {s.split('::')[-1] for s in self.held_symbols()}"),
    ("C36", "`Type::method` resolves to a free item of the same name",
     "            return item in self.held_symbols()",
     "            return item.split('::')[-1] in self.top_level_defs()"),
    ("C37", "top-level defs ignore brace depth",
     "            if depth == 0:\n                for match in re.finditer(",
     "            if True:\n                for match in re.finditer("),
    ("C38", "held symbols lose `<top>`",
     "        held = {\"<top>\"}",
     "        held = set()"),
    ("C39", "re-export vocabulary matches inside words (`self::`)",
     "        r\"(?<![A-Za-z0-9])(?:elf|Elf|ELF|",
     "        r\"(?:elf|Elf|ELF|"),
    ("C41", "read #[path] from the string-blanked span view (path lost)",
     "                    for attr in pending_raw:",
     "                    for attr in pending_attrs:"),
    ("C42", "vendored copy exempt without its byte proof",
     "    if proc.returncode != 0:\n        detail = (proc.stdout + proc.stderr)",
     "    if False:\n        detail = (proc.stdout + proc.stderr)"),
    ("C43", "an item-listed vendored source covers every item",
     "    if items is None:\n        return module\n    head",
     "    if True:\n        return module\n    head"),
    ("C44", "vendor rows may name any target",
     "            elif tcell != f\"`owner::{module}`\":",
     "            elif False:"),
    ("C45", "vendor rows may name any vendored module",
     "            if module is None or covered is None or module != covered:",
     "            if module is None or covered is None:"),
    ("C46", "the exemption covers every lane record, not just the copy",
     "        exempt = {r for r in records if r[0] in proven}",
     "        exempt = {r for r in records if r[0].startswith(LANE_DIR)}"),
    ("C47", "def lines in any file skip the PORTED rule",
     "        if vendored_covers(vendored_spec, path, sym if sym != \"<top>\" else item):",
     "        if True:"),
    ("C48", "re-exports of item-listed vendored sources pass",
     "        if path.startswith(LANE_DIR + \"/\") or path in whole:",
     "        if path.startswith(LANE_DIR + \"/\") or path in (vendored_spec or {}):"),
    ("C49", "pub use re-exports never index as public items",
     "        for match in re.finditer(r\"(?m)^pub use [A-Za-z0-9_:]+",
     "        for match in re.finditer(r\"(?m)^pub never [A-Za-z0-9_:]+"),
    ("C50", "pub(crate) use re-exports index as public items",
     "        for match in re.finditer(r\"(?m)^pub use [A-Za-z0-9_:]+",
     "        for match in re.finditer(r\"(?m)^pub(?:\\([^)]*\\))? use [A-Za-z0-9_:]+"),
    ("C40", "content anchors count lane copies (lane needles leak in)",
     "        if path.startswith(LANE_DIR + \"/\"):\n            continue\n        for index, line in enumerate(model.raw_lines):",
     "        for index, line in enumerate(model.raw_lines):"),
    ("C51", "the vendored exemption covers the whole src/owner/ prefix",
     "        exempt = {r for r in records if r[0] in proven}",
     "        exempt = {r for r in records if r[0].startswith(VENDORED_DIR)}"),
]


# Mutants of scripts/vendor-owner.py, killed by its own `--self-test`
# (planted hand edits, owner drift, rewrite counts, twins, stray or
# missing files, and a one-byte change inside each literal kind).
VENDOR = f"{LANE_DIR}/scripts/vendor-owner.py"
VENDOR_MUTANTS = [
    ("V1", "copy compared through the literal-blanked view",
     "        if committed_bytes != from_base.encode(\"utf-8\"):",
     "        if blank(committed_bytes.decode()) != blank(from_base):"),
    ("V2", "owner drift compared through the literal-blanked view",
     "        if live.encode(\"utf-8\") != committed_bytes:",
     "        if blank(live) != blank(committed_bytes.decode()):"),
    ("V3", "twins compared through the literal-blanked view",
     "            if ours is None or ours != fn_text(theirs, name):",
     "            if ours is None or blank(ours) != blank(fn_text(theirs, name) or \"\"):"),
    ("V4", "owner drift not checked",
     "        if live.encode(\"utf-8\") != committed_bytes:",
     "        if False:"),
    ("V5", "counted rewrites not checked",
     "        if count is not None and HITS.get(pattern, 0) != count * runs:",
     "        if False:"),
    ("V6", "test-module count not checked",
     "        if removed != entry.get(\"test_modules\", 0):",
     "        if False:"),
    ("V7", "stray src/owner files pass",
     "    if found != expected:",
     "    if not expected <= found:"),
    ("V8", "owner SPDX lines not carried into a partial extraction",
     "        body = \"\\n\".join(spdx) + \"\\n\" + entry[\"prelude\"]",
     "        body = entry[\"prelude\"]"),
    ("V9", "newline style ignored in the copy comparison",
     "            committed_bytes = handle.read()",
     "            committed_bytes = handle.read().replace(b\"\\r\\n\", b\"\\n\")"),
    ("V10", "src/owner walk ignores directories",
     "        for name in dirnames + filenames:",
     "        for name in filenames:"),
    ("V11", "wiring file bytes not pinned",
     "    if digest != wiring[\"sha256\"]:",
     "    if False:"),
    ("V12", "the owner SPDX copyright line not required",
     "    for prefix in SPDX_PREFIXES:",
     "    for prefix in SPDX_PREFIXES[:1]:"),
    ("V13", "the generated banner displaces the owner's first-line SPDX header",
     "    return header + banner + body[len(header):]",
     "    return banner + body"),
]


def repo_root():
    out = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        capture_output=True, text=True, check=True,
    )
    return out.stdout.strip()


def run_one(root, checker_copy, ident):
    proc = subprocess.run(
        [sys.executable, "-I", checker_copy, "--self-test"],
        cwd=root, capture_output=True, text=True,
    )
    return proc.returncode, proc.stdout + proc.stderr


def main(argv):
    if "--list" in argv:
        for ident, desc, _old, _new in MUTANTS:
            print(f"{ident}: {desc}")
        return 0
    root = repo_root()
    with open(os.path.join(root, CHECKER), encoding="utf-8") as handle:
        pristine = handle.read()
    # Every mutant pattern must match exactly once.
    for ident, _desc, old, _new in MUTANTS:
        count = pristine.count(old)
        if count != 1:
            print(f"FATAL: mutant {ident} matches {count}x (want 1)")
            return 2
    selected = MUTANTS
    for arg in argv:
        if arg.startswith("--only="):
            wanted = set(arg[len("--only="):].split(","))
            selected = [m for m in MUTANTS if m[0] in wanted]
            unknown = wanted - {m[0] for m in MUTANTS}
            if unknown or not selected:
                print(f"FATAL: unknown or empty --only selection: {sorted(unknown)}")
                return 2
    survivors = []
    if "--vendor" in argv:
        with open(os.path.join(root, VENDOR), encoding="utf-8") as handle:
            vendor = handle.read()
        with tempfile.TemporaryDirectory(prefix="elf-vendormut-") as tmp:
            copy = os.path.join(tmp, "vendor-owner.py")
            for ident, desc, old, new in VENDOR_MUTANTS:
                if vendor.count(old) != 1:
                    print(f"FATAL: mutant {ident} matches {vendor.count(old)}x (want 1)")
                    return 2
                with open(copy, "w", encoding="utf-8") as handle:
                    handle.write(vendor.replace(old, new))
                proc = subprocess.run([sys.executable, "-I", copy, "--self-test"],
                                      cwd=root, capture_output=True, text=True)
                verdict = "SURVIVED" if proc.returncode == 0 else "killed"
                print(f"{ident} {verdict}: {desc}")
                if proc.returncode == 0:
                    survivors.append(ident)
        if survivors:
            print(f"vendor-owner mutations: {len(survivors)} SURVIVORS: {survivors}")
            return 1
        print(f"vendor-owner mutations: all {len(VENDOR_MUTANTS)} killed")
        return 0
    with tempfile.TemporaryDirectory(prefix="elf-checkermut-") as tmp:
        checker_copy = os.path.join(tmp, "check-callers.py")
        for ident, desc, old, new in selected:
            with open(checker_copy, "w", encoding="utf-8") as handle:
                handle.write(pristine.replace(old, new))
            code, output = run_one(root, checker_copy, ident)
            verdict = "SURVIVED" if code == 0 else "killed"
            print(f"{ident} {verdict}: {desc}")
            if code == 0:
                survivors.append(ident)
                tail = "\n".join(output.splitlines()[-5:])
                print(f"  self-test passed under mutant; tail:\n  {tail}")
    if survivors:
        print(f"check-callers-mutations: {len(survivors)} SURVIVORS: {survivors}")
        return 1
    print(f"check-callers-mutations: all {len(selected)} killed")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
