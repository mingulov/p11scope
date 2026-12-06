# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Help/usage/parser flag agreement (SYSPLAN residual F-30).

Three artifacts name the CLI surface: the parser in src/cli.rs, the USAGE
and scoped help texts, and docs/usage.md. Syntax equality between the help
texts is pinned in Rust (`scoped_help_syntax_lines_are_verbatim_from_global_usage`);
these tests pin the other two directions statically, without building:

- every `--flag` the parser accepts appears in USAGE or a scoped help
  text (a silent flag fails);
- every `--flag` USAGE or a scoped help advertises appears in
  docs/usage.md (undocumented flags like the old
  `--attach-backend`/`--version` gap fail).

CI runs this file (help-drift step). The Rust test
`usage_doc_documents_every_cli_flag` is the same agreement inside
`cargo test`; the two overlap deliberately so neither runner can drift.

Run: python3 -I tests/python/test_help_usage_drift.py -v
"""

import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "lib"))
import splitsources
USAGE_MD = ROOT / "docs" / "usage.md"

FLAG = re.compile(r"--[a-z][a-z0-9-]*")


def usage_text():
    """USAGE plus every scoped help const body out of src/cli.rs.

    Lane B shortened the global USAGE into per-command topics: a flag
    named by any scoped `*_HELP` const is advertised, not silent. The
    assembled helps (`trace_help()`, `inventory_diff_help()`) only add
    numeric bound lines, so the const bodies carry every flag. Help
    consts are located per item (never regexed out of concatenated
    text): each const initializer is one double-quoted string.
    """
    names = re.compile(r"(?:USAGE|[A-Z0-9_]*HELP[A-Z0-9_]*)")
    bodies = []
    for item in splitsources.items("src/cli.rs"):
        if item["kind"] != "const" or not names.fullmatch(item["name"]):
            continue
        body = item["body"].strip()
        if len(body) >= 2 and body.startswith('"') and body.endswith('"'):
            bodies.append(body[1:-1])
    assert bodies, "no help consts found in src/cli.rs"
    return "\n".join(bodies)


def parser_flags():
    """`--flag` literals the parser accepts.

    String literals in match arms and `require_value` sites. The
    `unknown_arg` refusal table is skipped per item: removed flags
    (`--provenance-module`, `--trusted-workload`) and misplaced-option
    hints live in that one function body and are refused with a named
    error, never accepted (pinned by `removed_flags_get_a_named_hint`).
    """
    flags = set()
    for item in splitsources.production_items("src/cli.rs"):
        if item["name"] == "unknown_arg":
            continue
        for match in re.finditer(r'"(--[a-z][a-z0-9-]*)"', item["body"]):
            flags.add(match.group(1))
    return flags


class HelpUsageDrift(unittest.TestCase):
    def test_parser_flags_appear_in_usage(self):
        advertised = set(FLAG.findall(usage_text()))
        for flag in sorted(parser_flags()):
            # `--help` is handled, not advertised: every subcommand accepts
            # it but USAGE stays the surface, not the meta-surface.
            if flag == "--help":
                continue
            self.assertIn(flag, advertised, f"parser accepts {flag}, USAGE never names it")

    def test_usage_flags_appear_in_usage_md(self):
        doc = USAGE_MD.read_text(encoding="utf-8")
        for flag in sorted(set(FLAG.findall(usage_text()))):
            self.assertIn(flag, doc, f"USAGE advertises {flag}, docs/usage.md never documents it")

    def test_parser_skips_unknown_arg_across_split(self):
        # b_part (unknown_arg) is declared before a_part
        # (run_unknown_arg) while sorting after it: per-item
        # iteration skips unknown_arg wherever the split moved it.
        old_root = os.environ.get("P11SCOPE_SOURCE_ROOT")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        try:
            root = Path(tmp.name)
            (root / "src" / "cli").mkdir(parents=True)
            (root / "src" / "cli.rs").write_text(
                "mod b_part;\nmod a_part;\nfn root() {}\n"
                "#[cfg(test)]\nmod tests;\n",
                encoding="utf-8",
            )
            (root / "src" / "cli" / "b_part.rs").write_text(
                "//! split-from: src/cli.rs\n"
                'fn unknown_arg(arg: &str) {\n    let _ = "--bogus-flag";\n}\n',
                encoding="utf-8",
            )
            (root / "src" / "cli" / "a_part.rs").write_text(
                "//! split-from: src/cli.rs\n"
                'fn run_unknown_arg(arg: &str) {\n}\n'
                'fn accept() {\n    let _ = "--real-flag";\n}\n',
                encoding="utf-8",
            )
            (root / "src" / "cli" / "tests.rs").write_text(
                "#[test]\nfn t() {}\n", encoding="utf-8"
            )
            os.environ["P11SCOPE_SOURCE_ROOT"] = str(root)
            splitsources._reset_for_tests()
            self.assertEqual(parser_flags(), {"--real-flag"})
        finally:
            if old_root is None:
                os.environ.pop("P11SCOPE_SOURCE_ROOT", None)
            else:
                os.environ["P11SCOPE_SOURCE_ROOT"] = old_root
            splitsources._reset_for_tests()

    def _write_item_fixture(self, root):
        (root / "src" / "cli").mkdir(parents=True)
        (root / "src" / "cli.rs").write_text(
            "mod b_part;\nmod a_part;\nfn root() {}\n"
            'const USAGE: &str = "use --aaa";\n'
            "#[cfg(test)]\nmod tests;\n",
            encoding="utf-8",
        )
        (root / "src" / "cli" / "b_part.rs").write_text(
            "//! split-from: src/cli.rs\n"
            'fn unknown_arg(arg: &str) {\n    let _ = "--bogus-flag";\n}\n',
            encoding="utf-8",
        )
        (root / "src" / "cli" / "a_part.rs").write_text(
            "//! split-from: src/cli.rs\n"
            'fn accept() {\n    let _ = "--real-flag";\n}\n'
            'const A_HELP: &str = "see --bbb";\n',
            encoding="utf-8",
        )
        (root / "src" / "cli" / "tests.rs").write_text(
            "#[test]\nfn t() {}\n", encoding="utf-8"
        )

    def test_production_items_expose_bodies_per_item(self):
        # Killing fixture: the refused flag sits in unknown_arg's body
        # while a real flag sits in another item; per-item iteration
        # keeps them separate so the consumer can skip unknown_arg.
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self._write_item_fixture(root)
        old_root = os.environ.get("P11SCOPE_SOURCE_ROOT")
        try:
            os.environ["P11SCOPE_SOURCE_ROOT"] = str(root)
            splitsources._reset_for_tests()
            items = splitsources.production_items("src/cli.rs")
            bodies = {item["name"]: item["body"] for item in items}
            self.assertIn("--bogus-flag", bodies["unknown_arg"])
            rest = "\n".join(
                body for name, body in bodies.items() if name != "unknown_arg"
            )
            self.assertNotIn("--bogus-flag", rest)
            self.assertIn("--real-flag", rest)
        finally:
            if old_root is None:
                os.environ.pop("P11SCOPE_SOURCE_ROOT", None)
            else:
                os.environ["P11SCOPE_SOURCE_ROOT"] = old_root
            splitsources._reset_for_tests()

    def test_items_list_help_consts_per_item(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self._write_item_fixture(root)
        old_root = os.environ.get("P11SCOPE_SOURCE_ROOT")
        try:
            os.environ["P11SCOPE_SOURCE_ROOT"] = str(root)
            splitsources._reset_for_tests()
            items = splitsources.items("src/cli.rs")
            consts = {
                item["name"]: item["body"]
                for item in items
                if item["kind"] == "const"
            }
            self.assertIn("--aaa", consts["USAGE"])
            self.assertIn("--bbb", consts["A_HELP"])
        finally:
            if old_root is None:
                os.environ.pop("P11SCOPE_SOURCE_ROOT", None)
            else:
                os.environ["P11SCOPE_SOURCE_ROOT"] = old_root
            splitsources._reset_for_tests()


if __name__ == "__main__":
    unittest.main()
