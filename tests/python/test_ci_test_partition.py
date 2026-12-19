#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""The coverage packer, its self-pin guard, and the lib-shard count model.

`scripts/ci-test-partition.py coverage-pack` archives a shard's
profiles and instrumented executables. It used to refuse executables
past the scanner's 256 MiB object limit; that tripwire's premise (an
over-limit instrumented binary means self-pin failures) died with the
small owned fixture, and the real coverage run shows the instrumented
lib suite fully green. In its place the packer runs a guard on the
actual risk: no test may pin `current_exe` or the test binary through
a size-gated scanner entry instead of the small owned fixture.

The lib-shard count model pins libtest's exact selection semantics:
per shard, running == selected, passed + failed + ignored ==
selected, and filtered_out == total - selected, with unselected
ignored tests staying in filtered_out. The fixtures below are
verbatim `rustc --test` outputs, not hand-written guesses.

Run: python3 -I tests/python/test_ci_test_partition.py -v
"""

import runpy
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path

import yaml

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "lib"))
import splitsources
PART = runpy.run_path(str(ROOT / "scripts/ci-test-partition.py"))

# Self-pin flows the guard reports but excuses, as (file, test
# function). Each is benign by a mechanism its own test pins, and each
# must keep violating: a stale entry fails loudly.
EXPECTED_ALLOWLIST = frozenset({
    # The identity-mismatch skip precedes the size gate, pinned by its
    # identity_mismatch assertion: a mismatch must never be pinned.
    ("tests/manifest_pinning.rs",
     "a_retargeted_path_is_skipped_as_an_identity_mismatch"),
})

SELF = "std::env::current_exe().unwrap()"


def violation_cases():
    """(name, rust body) pairs the guard must flag, one per sink shape."""
    return [
        ("direct open_object",
         f"fn t() {{\n    let exe = {SELF};\n"
         "    let file = open_object(&exe).unwrap();\n}\n"),
        ("inline current_exe",
         f"fn t() {{\n    let file = open_object(&{SELF});\n}}\n"),
        ("open_rooted_object",
         "fn t() {\n    let p = std::path::Path::new(\"/proc/self/exe\");\n"
         "    let file = view.open_rooted_object(p).unwrap();\n}\n"),
        ("object_facts helper",
         f"fn t() {{\n    let exe = {SELF};\n"
         "    let key = object_facts(&exe).0;\n}\n"),
        ("pin_as_manifest_object helper",
         f"fn t() {{\n    let exe = {SELF};\n"
         "    let pins = pin_as_manifest_object(exe.to_str().unwrap());\n}\n"),
        ("identity_and_key helper",
         f"fn t() {{\n    let exe = {SELF};\n"
         "    let key = identity_and_key(&exe).unwrap().0;\n}\n"),
        ("validated_identity helper",
         f"fn t() {{\n    let exe = {SELF};\n"
         "    let id = validated_identity(&exe, key).unwrap();\n}\n"),
        ("identify helper",
         f"fn t() {{\n    let original = {SELF};\n"
         "    let id = identity::identify(&original);\n}\n"),
        ("stable_selection_maps helper",
         f"fn t() {{\n    let exe = {SELF};\n"
         "    let maps = stable_selection_maps_with_probe(&exe, key, &id, &probe, &mut b).unwrap();\n}\n"),
        ("test-binary copy",
         f"fn t() {{\n    let path = dir.join(\"x.so\");\n"
         f"    std::fs::copy({SELF}, &path).unwrap();\n}}\n"),
        ("mapped_object then pin_test_module",
         f"fn t() {{\n    let executable = {SELF};\n"
         "    let m = mapped_object(&view, mapping, &executable);\n"
         "    let pins = pin_test_module(&view, &m);\n}\n"),
        ("ScannedModule path then pin_scanned_objects",
         f"fn t() {{\n    let exe = {SELF};\n"
         "    let module = ScannedModule { path: exe.display().to_string(), ..rest };\n"
         "    let (pinned, skipped) = pin_scanned_objects(pid, &[module], &mut budget).unwrap();\n}\n"),
        ("equality-filter then pin",
         f"fn t() {{\n    let executable = {SELF};\n"
         "    let (mapping, path) = maps.iter().find_map(|m| match resolve(m) {\n"
         "        Resolved::File { path, .. } if path == executable => Some((m, path)),\n"
         "        _ => None,\n"
         "    }).unwrap();\n"
         "    let module = mapped_object(&view, mapping, &path);\n"
         "    let pins = pin_test_module(&view, &module);\n}\n"),
        # The guard cannot tell == from != through the closure, so an
        # inequality filter flags too and needs the allowlist entry.
        ("inequality-filter then pin",
         f"fn t() {{\n    let executable = {SELF};\n"
         "    let (mapping, path) = maps.iter().find_map(|m| match resolve(m) {\n"
         "        Resolved::File { path, .. } if path != executable => Some((m, path)),\n"
         "        _ => None,\n"
         "    }).unwrap();\n"
         "    let module = mapped_object(&view, mapping, &path);\n"
         "    let pins = pin_test_module(&view, &module);\n}\n"),
    ]


def benign_cases():
    """(name, rust body) pairs the guard must accept."""
    return [
        ("re-exec spawn",
         f"fn t() {{\n    let mut child = std::process::Command::new({SELF});\n"
         "    let out = child.output().unwrap();\n}\n"),
        ("real_scan_pin synthesizes without the gate",
         f"fn t() {{\n    let pins = test_fixture::real_scan_pin(&{SELF}, None, 1, \"held\");\n}}\n"),
        ("exe comparisons",
         f"fn t() {{\n    let self_exe = {SELF};\n"
         "    assert_ne!(std::fs::read_link(\"/proc/1/exe\").unwrap(), self_exe);\n}\n"),
        ("deps-dir sibling lookup",
         f"fn t() {{\n    let deps = {SELF};\n"
         "    let helper = deps.parent().unwrap().join(\"p11scope-discover\");\n}\n"),
        ("bounded interpreter read",
         f"fn t() {{\n    let executable = std::fs::File::open({SELF}).unwrap();\n"
         "    let (interp, _) = read_bounded_interpreter(&executable, 4096).unwrap();\n"
         "    std::fs::copy(interp.expect(\"interp\"), &loader).unwrap();\n}\n"),
        ("small owned fixture",
         "fn t() {\n"
         "    let object = crate::discovery::identity::test_fixture::small_owned_object();\n"
         "    let key = object_facts(object).0;\n}\n"),
        ("map-slot fd from self exe",
         "fn t() {\n    let fd = std::fs::File::open(\"/proc/self/exe\").unwrap();\n"
         "    let slot = read_map_slot(&fd);\n}\n"),
    ]


def write_tree(root, files):
    for rel, body in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")


class SelfPinGuardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Plain functions would bind as methods; keep them static.
        cls.violations = staticmethod(PART["self_pin_violations"])
        cls.scan = staticmethod(PART["scan_self_pins"])
        cls.check_allowlist = staticmethod(PART["check_self_pin_allowlist"])
        cls.allowlist = PART["SELF_PIN_ALLOWLIST"]

    def test_no_test_pins_the_test_binary(self):
        # The twin: fails naming file:line when any test pins
        # current_exe or the test binary through a size-gated entry.
        self.assertEqual(self.violations(ROOT), [])

    def test_allowlist_is_exact_and_live(self):
        self.assertEqual(self.allowlist, EXPECTED_ALLOWLIST)
        # Each entry must still violate: a fixed site gets its entry
        # removed, never left to linger.
        self.assertIsNone(self.check_allowlist(ROOT))

    def test_stale_allowlist_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_tree(root, {"src/clean.rs": "fn t() {}\n"})
            with self.assertRaises(PART["PartitionError"]):
                self.check_allowlist(root)

    def test_violation_shapes_are_flagged(self):
        for name, body in violation_cases():
            with self.subTest(shape=name):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    write_tree(root, {"src/v.rs": body})
                    hits = self.scan(root)
                self.assertEqual(len(hits), 1, hits)
                rel, line, function, gate = hits[0]
                self.assertEqual(rel, "src/v.rs")
                self.assertEqual(function, "t")
                self.assertGreater(line, 1)

    def test_benign_shapes_pass(self):
        for name, body in benign_cases():
            with self.subTest(shape=name):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    write_tree(root, {"src/b.rs": body})
                    self.assertEqual(self.scan(root), [])

    def test_pack_refuses_a_self_pin_before_creating_output(self):
        # The packer reads its own checkout root, so the test mirrors
        # the script byte-identical into the fixture tree and drives
        # the mirror: the refusal names the violating file and no
        # output appears.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_tree(root, {"src/v.rs": violation_cases()[0][1]})
            mirror = root / "scripts" / "ci-test-partition.py"
            mirror.parent.mkdir(parents=True)
            mirror.write_bytes((ROOT / "scripts" / "ci-test-partition.py")
                               .read_bytes())
            target = root / "target" / "llvm-cov-target"
            debug = target / "debug" / "deps"
            debug.mkdir(parents=True)
            exe = debug / "bin-rest"
            exe.write_bytes(b"\x7fELF")
            exe.chmod(0o755)
            (target / "p11scope-rest-1-abc.profraw").write_bytes(b"raw")
            out = root / "packed"
            pack = runpy.run_path(str(mirror))
            with self.assertRaises(pack["PartitionError"]) as raised:
                pack["coverage_pack"]("rest", target, out)
            self.assertIn("src/v.rs", str(raised.exception))
            self.assertFalse(out.exists(), "refuse before creating output")

    def test_pack_accepts_an_over_limit_executable(self):
        # The retired tripwire refused instrumented binaries past 256
        # MiB; the packer archives whatever cargo-llvm-cov needs now.
        with tempfile.TemporaryDirectory() as tmp:
            debug = Path(tmp) / "debug" / "deps"
            debug.mkdir(parents=True)
            fat = debug / "fat-test"
            with fat.open("wb") as output:
                output.truncate(256 * 1024 * 1024 + 1)
            fat.chmod(0o755)
            self.assertEqual(PART["coverage_objects"](Path(tmp) / "debug"),
                             [Path("deps/fat-test")])

    def test_size_tripwire_is_gone_but_the_product_limit_stays(self):
        self.assertNotIn("MAX_COVERAGE_OBJECT_BYTES", PART)
        source = (ROOT / "scripts" / "ci-test-partition.py").read_text()
        self.assertNotIn("scanner limit", source)
        manifest = splitsources.read("crates/manifest/src/identity.rs")
        self.assertNotIn("MAX_OBJECT_BYTES", manifest)
        # Whole-object retention has a 1 GiB backstop now; the caller's
        # reader still applies its tighter time/progress allowance first.
        self.assertIn("MAX_RETAINED_OBJECT_BYTES: u64 = 1024 * 1024 * 1024", manifest)
        self.assertIn("consulted before any byte is retained", manifest)
        self.assertIn("read_object_bytes_with_digest(file, reader)?", manifest)
        self.assertIn(
            "time/progress\n//! budget with a named gap, never as a size refusal", manifest)
        self.assertIn("catchable error, never SIGBUS", manifest)
        discovery_id = splitsources.read("src/discovery/identity.rs")
        self.assertIn("budget.check_deadline_now()", discovery_id)
        # Structural (not exact text): the identity hash charge calls
        # allowed_capture_io against a byte-length, whatever the local
        # binding is named (bytes/suffix/...). The ceiling error below
        # proves the allowance is enforced, not just computed.
        self.assertRegex(discovery_id, r"budget\.allowed_capture_io\(\w+\.len\(\)\)")
        self.assertIn("IO_CEILING_REASON", discovery_id)
        scan = splitsources.read("src/discovery/scan.rs")
        self.assertIn("pub(crate) const IO_CEILING_REASON", scan)
        self.assertIn("pub(crate) const SCAN_DEADLINE_REASON", scan)


class VerifySummaryOracleTests(unittest.TestCase):
    """verify_summary against verbatim `rustc --test` outputs.

    Oracle: four tests (runnable a1/a2, `#[ignore]` b1/b2) compiled
    with the release toolchain's `rustc --test` and run with `--exact`
    filters. The fixtures are its exact bytes (case A keeps the cargo
    `Running` wrapper line the shard outputs carry; the direct-binary
    runs B and C have none, which the verifier tolerates).
    """

    # `--exact a1 a2 b1`: the matched ignored test reports ignored
    # without running; the unselected ignored b2 stays filtered out.
    CASE_SELECTED_IGNORED = (
        "     Running unittests src/lib.rs (target/debug/deps/oracle-1a2b3c4d5e6f7890)\n"
        "\n"
        "running 3 tests\n"
        "test b1 ... ignored\n"
        "test a1 ... ok\n"
        "test a2 ... ok\n"
        "\n"
        "test result: ok. 2 passed; 0 failed; 1 ignored; 0 measured; "
        "1 filtered out; finished in 0.00s\n"
        "\n"
    )
    # `--exact a1`: everything unselected, ignored or not, is filtered.
    CASE_UNSELECTED_IGNORED = (
        "\n"
        "running 1 test\n"
        "test a1 ... ok\n"
        "\n"
        "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; "
        "3 filtered out; finished in 0.00s\n"
        "\n"
    )
    # `--exact a1 nosuch`: the unknown name matches nothing, so
    # running (1) falls short of assigned (2); libtest still exits 0.
    CASE_MISSING_TEST = (
        "\n"
        "running 1 test\n"
        "test a1 ... ok\n"
        "\n"
        "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; "
        "3 filtered out; finished in 0.00s\n"
        "\n"
    )

    @classmethod
    def setUpClass(cls):
        cls.verify = staticmethod(PART["verify_summary"])
        cls.chunks = staticmethod(PART["lib_pool_chunks"])

    def test_selected_ignored_reports_ignored(self):
        self.assertIsNone(self.verify(self.CASE_SELECTED_IGNORED, 3, 4))

    def test_unselected_ignored_stays_filtered(self):
        self.assertIsNone(self.verify(self.CASE_UNSELECTED_IGNORED, 1, 4))

    def test_missing_test_refuses(self):
        with self.assertRaises(PART["PartitionError"]) as raised:
            self.verify(self.CASE_MISSING_TEST, 2, 4)
        self.assertIn("ran 1 tests", str(raised.exception))
        self.assertIn("assigned 2", str(raised.exception))

    def test_short_filtered_refuses(self):
        # The old model subtracted unselected ignored tests from the
        # filtered expectation (3 - 2 = 1 here); the exact rule refuses
        # that undercount.
        short = self.CASE_UNSELECTED_IGNORED.replace(
            "3 filtered out", "1 filtered out")
        with self.assertRaises(PART["PartitionError"]) as raised:
            self.verify(short, 1, 4)
        self.assertIn("filtered out 1", str(raised.exception))
        self.assertIn("expected 3", str(raised.exception))

    def test_pool_chunks_carry_ignored_names(self):
        listed = {("oracle", "src/lib.rs"): ["a1", "a2", "b1", "b2"]}
        pool = [name for chunk in self.chunks(listed, 2) for _, name in chunk]
        self.assertEqual(sorted(pool), ["a1", "a2", "b1", "b2"])

    def test_terminal_sum_mismatch_refuses(self):
        # running == assigned but no test reports a terminal state:
        # the terminal guard must refuse, not the running guard.
        silent = (
            "\n"
            "running 1 test\n"
            "\n"
            "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; "
            "3 filtered out; finished in 0.00s\n"
            "\n"
        )
        with self.assertRaises(PART["PartitionError"]) as raised:
            self.verify(silent, 1, 4)
        self.assertIn("accounted for 0 tests", str(raised.exception))

    def test_extra_execution_refuses(self):
        extra = (
            "\n"
            "running 2 tests\n"
            "test a1 ... ok\n"
            "test a2 ... ok\n"
            "\n"
            "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; "
            "2 filtered out; finished in 0.00s\n"
            "\n"
        )
        with self.assertRaises(PART["PartitionError"]) as raised:
            self.verify(extra, 1, 4)
        self.assertIn("ran 2 tests", str(raised.exception))

    def test_missing_summary_refuses(self):
        with self.assertRaises(PART["PartitionError"]) as raised:
            self.verify("cargo chatter\nno summary here\n", 1, 4)
        self.assertIn("no libtest summary", str(raised.exception))


class GetterReadSiteTests(unittest.TestCase):
    # Pin the complete commands independently of the runner's roster. A
    # selected name can still disappear when the feature flag is lost.
    prefix = "manifest_getter_failure_records::"
    negative = (
        "tests::read_site_map_is_private_to_the_diagnostic_detailed_build",
        "read_producers::each_bounded_read_failure_has_its_own_getter_and_site",
        "tests::unwatched_publication_uses_the_public_verdict",
    )
    positive = (
        "tests::read_site_map_is_private_to_the_diagnostic_detailed_build",
        "tests::strict_loss_keeps_read_sites_outside_the_unchanged_profile",
        "read_producers::detailed_getter_producers_reference_the_private_map",
        "read_producers::list_direct_address_requires_nonzero_checked_base",
        "read_producers::getter_lookup_increments_its_own_cell",
        "read_sites::tests::only_a_gated_static_app_before_publication_uses_the_counters",
        "read_sites::tests::required_watch_survives_the_judgment_handoff",
        "read_sites::tests::requires_exactly_one_matching_fresh_map",
        "read_sites::tests::exact_typed_reads_cover_the_whole_map_and_propagate_failures",
        "read_sites::tests::a_missing_snapshot_or_private_loss_cannot_pass_a_clean_public_report",
    )

    def test_strict_getter_roster_runs_in_tests_job(self):
        ci = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
        steps = ci["jobs"]["tests"]["steps"]
        invocation = 'python3 -I scripts/ci-test-partition.py getter-read-sites -- cargo +"$(cat .release-rust-version)" test --locked --offline'
        self.assertEqual([s for s in steps if "getter-read-sites" in s.get("run", "")],
                         [{"run": invocation}])
        prefix = ["cargo", "+1.99.1", "test", "--locked", "--offline"]
        exact = ["--", "--exact", "--test-threads=1", "--color", "never", "--format", "pretty"]
        feature = ["--features", "getter-read-sites", "--target-dir", "target/getter-read-sites"]
        observer = prefix + ["--lib", "-p", "p11scope"]
        common = prefix + ["--lib", "-p", "p11scope-ebpf-common"]
        want = [
            observer + exact + [self.prefix + n for n in self.negative],
            common + feature + exact + ["getter_reads::tests::read_site_cells_cover_each_getter_and_slot_exactly_once"],
            observer + feature + exact + [self.prefix + n for n in self.positive],
        ]
        calls = []

        def fake(command):
            calls.append(command)
            return 0, self.output(command[command.index("pretty") + 1:])

        main = PART["main"]
        with mock.patch.dict(main.__globals__, run_getters=lambda cli: PART["run_getters"](cli, fake)):
            self.assertEqual(main(["getter-read-sites", "--", *prefix]), 0)
        self.assertEqual(calls, want)

    @staticmethod
    def output(names):
        n = len(names)
        return (f"running {n} test{'s' if n != 1 else ''}\n" +
                "".join(f"test {name} ... ok\n" for name in sorted(names)) +
                f"test result: ok. {n} passed; 0 failed; 0 ignored; 0 measured; 8 filtered out; finished in 0.00s\n")

    def test_exact_execution_required_for_every_getter_build(self):
        for batch in range(3):
            for change in ("zero", "wrong", "lost", "duplicate", "ignored", "failed",
                           "empty", "no count", "no summary", "wrong count", "two runs",
                           "wrong verdict", "passed", "failed count", "measured",
                           "extra failure", "extra ignored", "unknown", "bad end",
                           "trailing", "reordered", "ignored row", "failed row"):
                with self.subTest(batch=batch, change=change):
                    seen = []

                    def run(command):
                        names = command[command.index("pretty") + 1:]
                        out = self.output(names)
                        seen.append(command)
                        if len(seen) != batch + 1:
                            return 0, out
                        return {
                            "zero": (0, self.output([])),
                            "wrong": (0, self.output(["other"] + names[1:])),
                            "lost": (0, self.output(names[1:])),
                            "duplicate": (0, self.output(names + names[:1])),
                            "ignored": (0, out.replace("0 ignored", "1 ignored")),
                            "failed": (101, out),
                            "empty": (0, ""),
                            "no count": (0, out.partition("\n")[2]),
                            "no summary": (0, out.partition("test result")[0]),
                            "wrong count": (0, out.replace("running ", "running 9")),
                            "two runs": (0, out + out),
                            "wrong verdict": (0, out.replace("result: ok.", "result: FAILED.")),
                            "passed": (0, out.replace(f"{len(names)} passed", "0 passed")),
                            "failed count": (0, out.replace("0 failed", "1 failed")),
                            "measured": (0, out.replace("0 measured", "1 measured")),
                            "extra failure": (0, out.replace("test result:", f"test {names[0]} ... FAILED\ntest result:")),
                            "extra ignored": (0, out.replace("test result:", "test other ... ignored\ntest result:")),
                            "unknown": (0, out.replace("test result:", "unrecognized\ntest result:")),
                            "bad end": (0, out.replace("0.00s", "0.00s FAIL")),
                            "trailing": (0, out + "test result: aborted\n"),
                            "ignored row": (0, out.replace(" ... ok", " ... ignored", 1)),
                            "failed row": (0, out.replace(" ... ok", " ... FAILED", 1)),
                            "reordered": (0, "\n".join(reversed(out.splitlines()))),
                        }[change]

                    with self.assertRaises(PART["PartitionError"]):
                        PART["run_getters"](["cargo", "+1.99.1", "test", "--locked", "--offline"], run)
                    self.assertEqual(len(seen), batch + 1)


if __name__ == "__main__":
    unittest.main()
