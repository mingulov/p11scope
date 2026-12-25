#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Fail-closed whole-object comparisons and fresh-build driver controls.

The Git snapshots and filesystem operations are real. Only the expensive
external compiler/Cargo commands use tiny command fixtures.
"""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from _loader import load_path

SCRIPT = ROOT / "scripts/check-bpf-noninterference.py"
NAMES = ("p11scope-ebpf", "p11scope-ebpf-inventory", "p11scope-ebpf-inventory-callers")


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(SCRIPT.is_file(), "the noninterference driver is missing")
        self.driver = load_path(SCRIPT)
        self.temporary = tempfile.TemporaryDirectory(prefix="bpf-comparison-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.baseline = self.objects("baseline")
        self.candidate = self.objects("candidate")

    def objects(self, directory):
        parent = self.root / directory
        parent.mkdir()
        result = {}
        for index, name in enumerate(NAMES):
            result[name] = parent / name
            result[name].write_bytes(b"whole ELF including debug" + bytes([index]))
        return result

    def test_equal_whole_objects_pass(self):
        self.driver.compare_objects(self.baseline, self.candidate)

    def test_changed_byte_in_each_flavor_fails(self):
        for name in NAMES:
            with self.subTest(name=name):
                original = self.candidate[name].read_bytes()
                self.candidate[name].write_bytes(original + b"changed debug byte")
                with self.assertRaisesRegex(self.driver.CheckError, name):
                    self.driver.compare_objects(self.baseline, self.candidate)
                self.candidate[name].write_bytes(original)

    def test_missing_extra_and_zero_selected_objects_fail(self):
        for mapping in ({}, {k: v for k, v in self.candidate.items() if k != NAMES[0]},
                        {**self.candidate, "unexpected": self.candidate[NAMES[0]]}):
            with self.subTest(keys=list(mapping)):
                with self.assertRaises(self.driver.CheckError):
                    self.driver.compare_objects(self.baseline, mapping)

    def test_empty_object_fails(self):
        self.candidate[NAMES[1]].write_bytes(b"")
        with self.assertRaisesRegex(self.driver.CheckError, "empty"):
            self.driver.compare_objects(self.baseline, self.candidate)

    def test_baseline_candidate_same_path_and_hardlink_fail(self):
        self.candidate[NAMES[0]] = self.baseline[NAMES[0]]
        with self.assertRaisesRegex(self.driver.CheckError, "alias"):
            self.driver.compare_objects(self.baseline, self.candidate)
        linked = self.root / "linked"
        os.link(self.baseline[NAMES[0]], linked)
        self.candidate[NAMES[0]] = linked
        with self.assertRaisesRegex(self.driver.CheckError, "alias"):
            self.driver.compare_objects(self.baseline, self.candidate)

    def test_symlink_and_unreadable_missing_file_fail(self):
        path = self.candidate[NAMES[0]]
        path.unlink()
        path.symlink_to(self.baseline[NAMES[0]])
        with self.assertRaises(self.driver.CheckError):
            self.driver.compare_objects(self.baseline, self.candidate)
        path.unlink()
        with self.assertRaises(self.driver.CheckError):
            self.driver.compare_objects(self.baseline, self.candidate)

    def test_identical_objects_report_exact_verdicts(self):
        self.assertEqual(self.driver.compare_objects(dict(self.baseline), dict(self.candidate)),
                         {name: "exact" for name in NAMES})

    def test_helper_environment_owns_temporary_files_and_restores_ambient_state(self):
        previous = dict(os.environ)
        previous_directory = tempfile.tempdir
        private = self.root / "helper-temporary"
        private.mkdir(mode=0o700)
        with self.driver.helper_environment({"TMPDIR": str(private), "PATH": previous["PATH"]}):
            self.assertEqual(dict(os.environ), {"TMPDIR": str(private), "PATH": previous["PATH"]})
            with tempfile.TemporaryDirectory() as created:
                self.assertEqual(Path(created).parent, private)
        self.assertEqual(dict(os.environ), previous)
        self.assertEqual(tempfile.tempdir, previous_directory)

    def test_logical_source_alias_cleans_only_its_own_link_on_success_or_failure(self):
        source = self.root / "physical/source"
        source.mkdir(parents=True)
        logical = self.root / "logical/source"
        logical.parent.mkdir()
        for fail in (False, True):
            with self.subTest(fail=fail):
                try:
                    with self.driver.logical_source_alias(source, logical) as verify:
                        self.assertEqual(logical.resolve(), source)
                        verify()
                        if fail:
                            raise RuntimeError("owned command failed")
                except RuntimeError:
                    self.assertTrue(fail)
                self.assertFalse(os.path.lexists(logical))
                self.assertTrue(source.is_dir())

    def test_preexisting_logical_source_alias_or_file_is_never_replaced(self):
        source = self.root / "physical/source"
        source.mkdir(parents=True)
        logical = self.root / "logical/source"
        logical.parent.mkdir()
        for kind in ("file", "symlink", "dangling"):
            with self.subTest(kind=kind):
                if kind == "file":
                    logical.write_text("foreign")
                else:
                    logical.symlink_to(source if kind == "symlink" else source / "absent")
                before = logical.lstat()
                with self.assertRaisesRegex(self.driver.CheckError, "logical source alias"):
                    with self.driver.logical_source_alias(source, logical):
                        self.fail("preexisting path was admitted")
                self.assertEqual(logical.lstat().st_ino, before.st_ino)
                logical.unlink()

    def test_physical_and_logical_cargo_parent_configs_are_independently_refused(self):
        source = self.root / "physical/source"
        source.mkdir(parents=True)
        logical = self.root / "logical/source"
        logical.parent.mkdir()
        for parent in (source.parent, logical.parent, source / "crates"):
            for name in ("config", "config.toml"):
                with self.subTest(parent=parent, name=name):
                    config = parent / ".cargo" / name
                    config.parent.mkdir(parents=True, exist_ok=True)
                    config.write_text('[build]\nrustflags=["--cfg", "poison"]\n')
                    with self.assertRaisesRegex(self.driver.CheckError, "Cargo configuration"):
                        with self.driver.logical_source_alias(source, logical):
                            self.fail("unreviewed parent config was admitted")
                    self.assertFalse(os.path.lexists(logical))
                    config.unlink()

    def test_recreated_alias_to_the_same_source_is_refused_and_preserved(self):
        source = self.root / "physical/source"
        source.mkdir(parents=True)
        logical = self.root / "logical/source"
        logical.parent.mkdir()
        with self.assertRaisesRegex(self.driver.CheckError, "logical source alias"):
            with self.driver.logical_source_alias(source, logical) as verify:
                logical.unlink()
                logical.symlink_to(source, target_is_directory=True)
                verify()
        self.assertEqual(logical.resolve(), source)


class CanonicalBtfTests(unittest.TestCase):
    """The BTF-order fallback accepts permutations and nothing else.

    The BTF emitter permutes type order between identical-input builds
    (27-byte .BTF-only diffs observed on real objects). The fallback must
    accept exactly that shape: identical sections, same .BTF size, same
    string set, same sorted C dump, same line records, and func_info
    differing only in type IDs. Synthetic minimal ELFs keep the cases
    hermetic; the bpftool leg is injected (the real dump is exercised by
    the unhappy-path and live fallen-back comparisons).
    """

    def setUp(self):
        self.driver = load_path(SCRIPT)
        self.temporary = tempfile.TemporaryDirectory(prefix="bpf-canonical-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    @staticmethod
    def elf(sections):
        import struct
        names = list(sections)
        shstrtab = b"\x00"
        offsets = {}
        for name in names + [".shstrtab"]:
            offsets[name] = len(shstrtab)
            shstrtab += name.encode("ascii") + b"\x00"
        blob = bytearray(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8)
        blob += struct.pack("<HHIQQQIHHHHHH", 1, 247, 1, 0, 0, 0, 0, 64, 0, 0, 64, 0, 0)
        assert len(blob) == 64
        bodies = {name: sections[name] for name in names}
        bodies[".shstrtab"] = shstrtab
        layout = {}
        for name, body in bodies.items():
            layout[name] = (len(blob), len(body))
            blob += body
        shoff = len(blob)
        headers = [b"\x00" * 64]
        for name in list(bodies):
            offset, size = layout[name]
            headers.append(struct.pack("<IIQQQQIIQQ", offsets[name], 1, 0, 0, offset, size,
                                       0, 0, 1, 0))
        shstrndx = len(headers) - 1
        blob += b"".join(headers)
        struct.pack_into("<Q", blob, 0x28, shoff)
        struct.pack_into("<H", blob, 0x3C, len(headers))
        struct.pack_into("<H", blob, 0x3E, shstrndx)
        return bytes(blob)

    @staticmethod
    def btf(type_bytes, strings):
        import struct
        strtab = b"\x00" + b"\x00".join(strings) + b"\x00"
        header = struct.pack("<HBBIIIII", 0xEB9F, 1, 0, 24, 0, len(type_bytes),
                             len(type_bytes), len(strtab))
        return header + type_bytes + strtab

    @staticmethod
    def btf_ext(func_records, line_bytes=b"line-bytes"):
        import struct
        func_area = struct.pack("<II", 0, len(func_records)) + b"".join(
            struct.pack("<II", insn, type_id) for insn, type_id in func_records)
        header = struct.pack("<HBBIIIII", 0xEB9F, 1, 0, 24, 0, len(func_area),
                             len(func_area), len(line_bytes))
        return header + func_area + line_bytes

    def pair(self, left_sections, right_sections):
        left = {name: self.root / f"baseline-{name}" for name in NAMES}
        right = {name: self.root / f"candidate-{name}" for name in NAMES}
        for name in NAMES:
            left[name].write_bytes(self.elf(left_sections))
            right[name].write_bytes(self.elf(right_sections))
        return left, right

    def test_permuted_btf_types_pass_with_btf_order_only_verdict(self):
        btf_left = self.btf(b"AAAABBBB", [b"alpha", b"beta"])
        btf_right = self.btf(b"BBBBAAAA", [b"alpha", b"beta"])
        ext = self.btf_ext([(8, 3), (16, 4)])
        sections = {".text": b"code", ".BTF": btf_left, ".BTF.ext": ext}
        flipped = {".text": b"code", ".BTF": btf_right, ".BTF.ext": ext}
        left, right = self.pair(sections, flipped)
        dump = lambda path, name: "struct alpha;\nstruct beta;\n"  # noqa: E731
        self.assertEqual(self.driver.compare_objects(left, right, dump_c=dump),
                         {name: "btf-order-only" for name in NAMES})

    def test_flipped_func_type_ids_fail_closed(self):
        # .BTF.ext compares byte-exact: a flip reaching func-referenced
        # types fails loudly instead of being silently normalized.
        ext_left = self.btf_ext([(8, 3), (16, 4)])
        ext_right = self.btf_ext([(8, 4), (16, 3)])
        sections = {".text": b"code", ".BTF": self.btf(b"TTTT", [b"a"]),
                    ".BTF.ext": ext_left}
        flipped = {".text": b"code", ".BTF": self.btf(b"TTTT", [b"a"]),
                   ".BTF.ext": ext_right}
        left, right = self.pair(sections, flipped)
        with self.assertRaisesRegex(self.driver.CheckError, NAMES[0]):
            self.driver.compare_objects(left, right, dump_c=lambda path, name: "same")

    def test_changed_section_byte_fails(self):
        good = {".text": b"code", ".BTF": self.btf(b"TTTT", [b"a"]), ".BTF.ext": self.btf_ext([])}
        bad = dict(good, **{".text": b"codf"})
        left, right = self.pair(good, bad)
        with self.assertRaisesRegex(self.driver.CheckError, NAMES[0]):
            self.driver.compare_objects(left, right, dump_c=lambda path, name: "same")

    def test_renamed_btf_string_fails(self):
        good = {".text": b"code", ".BTF": self.btf(b"TTTT", [b"alpha"]),
                ".BTF.ext": self.btf_ext([])}
        renamed = {".text": b"code", ".BTF": self.btf(b"TTTT", [b"alphb"]),
                   ".BTF.ext": self.btf_ext([])}
        left, right = self.pair(good, renamed)
        with self.assertRaisesRegex(self.driver.CheckError, NAMES[0]):
            self.driver.compare_objects(left, right, dump_c=lambda path, name: "same")

    def test_changed_c_dump_fails(self):
        # Permuted type bytes force the fallback; only the C dump disagrees.
        sections = {".text": b"code", ".BTF": self.btf(b"AAAABBBB", [b"a"]),
                    ".BTF.ext": self.btf_ext([])}
        flipped = {".text": b"code", ".BTF": self.btf(b"BBBBAAAA", [b"a"]),
                   ".BTF.ext": self.btf_ext([])}
        self.root = self.root / "baseline-ancestor"
        self.root.mkdir()
        left, right = self.pair(sections, flipped)
        def dump(path, name):
            if path == left[name]:
                return "dump-a"
            if path == right[name]:
                return "dump-b"
            self.fail(f"unexpected BTF dump path: {path}")
        with self.assertRaisesRegex(self.driver.CheckError, NAMES[0]):
            self.driver.compare_objects(left, right, dump_c=dump)

    def test_changed_line_records_fail(self):
        good = {".text": b"code", ".BTF": self.btf(b"TTTT", [b"a"]),
                ".BTF.ext": self.btf_ext([], line_bytes=b"line-one")}
        bad = {".text": b"code", ".BTF": self.btf(b"TTTT", [b"a"]),
               ".BTF.ext": self.btf_ext([], line_bytes=b"line-two")}
        left, right = self.pair(good, bad)
        with self.assertRaisesRegex(self.driver.CheckError, NAMES[0]):
            self.driver.compare_objects(left, right, dump_c=lambda path, name: "same")

    def test_malformed_fallback_inputs_fail_closed(self):
        good_btf = self.btf(b"TTTT", [b"a"])
        good_ext = self.btf_ext([(8, 3)])
        good = {".text": b"code", ".BTF": good_btf, ".BTF.ext": good_ext}
        bad_magic = b"\x00\x00" + good_btf[2:]
        truncated_ext = good_ext[:10]
        for label, bad in [("btf-magic", dict(good, **{".BTF": bad_magic})),
                           ("btf-size", dict(good, **{".BTF": good_btf + b"tail"})),
                           ("ext-truncated", dict(good, **{".BTF.ext": truncated_ext})),
                           ("ext-unpaired", {".text": b"code", ".BTF": good_btf})]:
            with self.subTest(label=label):
                left, right = self.pair(good, bad)
                with self.assertRaisesRegex(self.driver.CheckError, NAMES[0]):
                    self.driver.compare_objects(left, right, dump_c=lambda path, name: "same")
        garbage = self.root / "garbage"
        garbage.write_bytes(b"not an ELF object at all" + b"\x00" * 64)
        left = dict(self.pair(good, good)[0])
        right = dict(self.pair(good, good)[1])
        right[NAMES[1]] = garbage
        with self.assertRaisesRegex(self.driver.CheckError, NAMES[1]):
            self.driver.compare_objects(left, right, dump_c=lambda path, name: "same")

    def test_failing_dump_fails_closed_naming_the_object(self):
        sections = {".text": b"code", ".BTF": self.btf(b"TTTT", [b"a"]),
                    ".BTF.ext": self.btf_ext([])}
        left, right = self.pair(sections, dict(sections, **{".text": b"codX"}))
        def dump(path, name):
            raise self.driver.CheckError("bpftool is required for BTF-order adjudication")
        with self.assertRaisesRegex(self.driver.CheckError, NAMES[0]):
            self.driver.compare_objects(left, right, dump_c=dump)


class AllowedChangeTests(unittest.TestCase):
    """The reviewed allowed-change record: strict load, shape matching.

    Disambiguator hashes vary across runs (Cargo bakes the work path into
    -C metadata), so the record pins the run-independent diff shape:
    per-section size deltas plus added and removed sections, with every
    other object byte-identical within the run.
    """

    def setUp(self):
        self.assertTrue(SCRIPT.is_file(), "the noninterference driver is missing")
        self.driver = load_path(SCRIPT)
        self.temporary = tempfile.TemporaryDirectory(prefix="bpf-allowed-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.counter = 0

    def pair(self, base_sections, cand_sections, changed=NAMES[0]):
        """A baseline/candidate triple differing only in one object's sections."""
        self.counter += 1
        left, right = {}, {}
        for name in NAMES:
            left[name] = self.root / f"baseline-{self.counter}-{name}"
            right[name] = self.root / f"candidate-{self.counter}-{name}"
            if name == changed:
                left[name].write_bytes(CanonicalBtfTests.elf(base_sections))
                right[name].write_bytes(CanonicalBtfTests.elf(cand_sections))
            else:
                blob = CanonicalBtfTests.elf(base_sections)
                left[name].write_bytes(blob)
                right[name].write_bytes(blob)
        return left, right

    def entry(self, **overrides):
        record = {"lane": "fixture lane",
                  "rationale": "fixture rationale",
                  "baseline_revision": "v0.6.0",
                  "candidate_revision": "fixture candidate",
                  "identical": [NAMES[1], NAMES[2]],
                  "changed": {NAMES[0]: {"deltas": {".text": 4}, "added": {}, "removed": []}}}
        record.update(overrides)
        return record

    def write_record(self, document):
        path = self.repo / "allowed.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        return path

    def load(self, document):
        return self.driver.load_allowed_changes(self.write_record(document), self.repo)

    def test_valid_record_loads_transitions(self):
        transitions = [self.entry(), self.entry(lane="second lane")]
        self.assertEqual(self.load({"version": 1, "transitions": transitions}), transitions)

    def test_missing_record_file_fails(self):
        with self.assertRaises(self.driver.CheckError):
            self.driver.load_allowed_changes(self.repo / "absent.json", self.repo)

    def test_symlinked_record_is_refused(self):
        target = self.root / "real.json"
        target.write_text(json.dumps({"version": 1, "transitions": [self.entry()]}),
                          encoding="utf-8")
        link = self.repo / "allowed.json"
        link.symlink_to(target)
        with self.assertRaises(self.driver.CheckError):
            self.driver.load_allowed_changes(link, self.repo)

    def test_record_outside_repo_is_refused(self):
        outside = self.root / "outside.json"
        outside.write_text(json.dumps({"version": 1, "transitions": [self.entry()]}),
                           encoding="utf-8")
        with self.assertRaises(self.driver.CheckError):
            self.driver.load_allowed_changes(outside, self.repo)

    def test_relative_record_path_is_refused(self):
        with self.assertRaises(self.driver.CheckError):
            self.driver.load_allowed_changes(Path("allowed.json"), self.repo)

    def test_malformed_json_is_refused(self):
        path = self.repo / "allowed.json"
        path.write_text("{not json", encoding="utf-8")
        with self.assertRaises(self.driver.CheckError):
            self.driver.load_allowed_changes(path, self.repo)

    def test_top_level_shape_violations_are_refused(self):
        documents = [{"version": 1, "transitions": [self.entry()], "extra": 1},
                     {"transitions": [self.entry()]},
                     {"version": 1},
                     [self.entry()]]
        for document in documents:
            with self.subTest(document=document):
                with self.assertRaises(self.driver.CheckError):
                    self.load(document)

    def test_wrong_version_is_refused(self):
        for version in (0, 2, "1", True, None):
            with self.subTest(version=version):
                with self.assertRaises(self.driver.CheckError):
                    self.load({"version": version, "transitions": [self.entry()]})

    def test_empty_or_unlisted_transitions_are_refused(self):
        for transitions in ([], {}, "entry"):
            with self.subTest(transitions=transitions):
                with self.assertRaises(self.driver.CheckError):
                    self.load({"version": 1, "transitions": transitions})

    def test_too_many_transitions_are_refused(self):
        transitions = [self.entry(lane=f"lane-{index}") for index in range(65)]
        with self.assertRaises(self.driver.CheckError):
            self.load({"version": 1, "transitions": transitions})

    def test_entry_shape_violations_are_refused(self):
        valid = self.entry()
        entries = [{key: value for key, value in valid.items() if key != "lane"},
                   {**valid, "extra": 1},
                   "entry"]
        for entry in entries:
            with self.subTest(entry=entry):
                with self.assertRaises(self.driver.CheckError):
                    self.load({"version": 1, "transitions": [entry]})

    def test_partition_violations_are_refused(self):
        spec = {"deltas": {".text": 4}, "added": {}, "removed": []}
        cases = [({"identical": [NAMES[0], NAMES[1]],
                   "changed": {NAMES[0]: spec, NAMES[2]: spec}}),
                 ({"identical": [NAMES[1]], "changed": {NAMES[2]: spec}}),
                 ({"identical": ["unknown", NAMES[1]], "changed": {NAMES[0]: spec, NAMES[2]: spec}}),
                 ({"identical": [NAMES[1], NAMES[1]], "changed": {NAMES[0]: spec, NAMES[2]: spec}}),
                 ({"identical": NAMES[1], "changed": {NAMES[0]: spec, NAMES[2]: spec}}),
                 ({"identical": [NAMES[1], NAMES[2]], "changed": [spec]})]
        for case in cases:
            with self.subTest(case=case):
                with self.assertRaises(self.driver.CheckError):
                    self.load({"version": 1, "transitions": [self.entry(**case)]})

    def test_changed_shape_violations_are_refused(self):
        spec = {"deltas": {".text": 4}, "added": {}, "removed": []}
        cases = [({"identical": [NAMES[0], NAMES[1], NAMES[2]], "changed": {}}),
                 ({"identical": [NAMES[1], NAMES[2]], "changed": {"unknown": spec}}),
                 ({"identical": [NAMES[1], NAMES[2]], "changed": {NAMES[0]: "spec"}}),
                 ({"identical": [NAMES[1], NAMES[2]],
                   "changed": {NAMES[0]: {"added": {}, "removed": []}}}),
                 ({"identical": [NAMES[1], NAMES[2]],
                   "changed": {NAMES[0]: {**spec, "extra": 1}}})]
        for case in cases:
            with self.subTest(case=case):
                with self.assertRaises(self.driver.CheckError):
                    self.load({"version": 1, "transitions": [self.entry(**case)]})

    def test_delta_violations_are_refused(self):
        bad_deltas = [{".text": 0}, {".text": True}, {".text": "4"}, {".text": 4.5},
                      {"": 4}, {"tëxt": 4}, {"x" * 129: 4},
                      {f".s{index}": 1 for index in range(513)}]
        for deltas in bad_deltas:
            with self.subTest(deltas=deltas if len(deltas) < 8 else f"{len(deltas)} deltas"):
                spec = {"deltas": deltas, "added": {}, "removed": []}
                with self.assertRaises(self.driver.CheckError):
                    self.load({"version": 1, "transitions": [self.entry(changed={NAMES[0]: spec})]})

    def test_added_removed_violations_are_refused(self):
        specs = [{"deltas": {}, "added": {".extra": 0}, "removed": []},
                 {"deltas": {}, "added": {".extra": -1}, "removed": []},
                 {"deltas": {}, "added": {".extra": True}, "removed": []},
                 {"deltas": {}, "added": [".extra"], "removed": []},
                 {"deltas": {}, "added": {}, "removed": ".maps"},
                 {"deltas": {}, "added": {}, "removed": [".maps", ".maps"]},
                 {"deltas": {}, "added": {}, "removed": [7]},
                 {"deltas": {".text": 1}, "added": {".text": 8}, "removed": []},
                 {"deltas": {".text": 1}, "added": {}, "removed": [".text"]},
                 {"deltas": {}, "added": {".extra": 8}, "removed": [".extra"]}]
        for spec in specs:
            with self.subTest(spec=spec):
                with self.assertRaises(self.driver.CheckError):
                    self.load({"version": 1, "transitions": [self.entry(changed={NAMES[0]: spec})]})

    def test_text_violations_are_refused(self):
        for entry in (self.entry(lane=""),
                      self.entry(rationale="first\nsecond"),
                      self.entry(baseline_revision="x" * 2001),
                      self.entry(candidate_revision=123)):
            with self.subTest(entry=entry):
                with self.assertRaises(self.driver.CheckError):
                    self.load({"version": 1, "transitions": [entry]})

    def test_duplicate_transitions_are_refused(self):
        with self.assertRaises(self.driver.CheckError):
            self.load({"version": 1, "transitions": [self.entry(), self.entry()]})

    def test_section_sizes_reports_content_sizes(self):
        path = self.root / "sized.o"
        path.write_bytes(CanonicalBtfTests.elf({".text": b"1111", ".maps": b"mmmmmmmm"}))
        self.assertEqual(self.driver.section_sizes(path, "sized"),
                         {".text": 4, ".maps": 8, ".shstrtab": 23})

    def test_section_sizes_rejects_malformed_objects(self):
        path = self.root / "broken.o"
        path.write_bytes(b"not an elf")
        with self.assertRaises(self.driver.CheckError):
            self.driver.section_sizes(path, "broken")

    def test_matching_shape_returns_the_entry(self):
        base = {".text": b"1111", ".maps": b"mmmmmmmm"}
        cand = {".text": b"11112222", ".maps": b"mmmmmmmm"}
        left, right = self.pair(base, cand)
        with self.assertRaises(self.driver.CheckError):
            self.driver.compare_objects(left, right)
        self.assertEqual(self.driver.match_allowed_change([self.entry()], left, right), self.entry())

    def test_mismatched_delta_returns_none(self):
        base = {".text": b"1111", ".maps": b"mmmmmmmm"}
        cand = {".text": b"11112222", ".maps": b"mmmmmmmm"}
        left, right = self.pair(base, cand)
        for deltas in ({".text": 5}, {}):
            with self.subTest(deltas=deltas):
                entry = self.entry(changed={NAMES[0]: {"deltas": deltas, "added": {}, "removed": []}})
                self.assertIsNone(self.driver.match_allowed_change([entry], left, right))

    def test_changed_object_matching_strictly_returns_none(self):
        base = {".text": b"1111", ".maps": b"mmmmmmmm"}
        left, right = self.pair(base, dict(base))
        self.assertIsNone(self.driver.match_allowed_change([self.entry()], left, right))

    def test_identical_object_differing_returns_none(self):
        base = {".text": b"1111", ".maps": b"mmmmmmmm"}
        cand = {".text": b"11112222", ".maps": b"mmmmmmmm"}
        left, right = self.pair(base, cand)
        spec = {"deltas": {".text": 1}, "added": {}, "removed": []}
        entry = self.entry(identical=[NAMES[0], NAMES[1]], changed={NAMES[2]: spec})
        self.assertIsNone(self.driver.match_allowed_change([entry], left, right))

    def test_added_removed_sections_match_exactly(self):
        base = {".text": b"1111", ".maps": b"mmmmmmmm"}
        cases = [("match", {".text": b"1111", ".extra": b"eeeeeeee"},
                  {"deltas": {".shstrtab": 1}, "added": {".extra": 8}, "removed": [".maps"]},
                  True),
                 ("wrong added size", {".text": b"1111", ".extra": b"eeeeeeee"},
                  {"deltas": {}, "added": {".extra": 9}, "removed": [".maps"]}, False),
                 ("missing removed", {".text": b"1111", ".extra": b"eeeeeeee"},
                  {"deltas": {}, "added": {".extra": 8}, "removed": []}, False),
                 ("unrecorded section", {".text": b"1111", ".maps": b"mmmmmmmm", ".extra": b"ee"},
                  {"deltas": {}, "added": {}, "removed": []}, False)]
        for label, cand, spec, expected in cases:
            with self.subTest(label):
                left, right = self.pair(base, cand)
                entry = self.entry(changed={NAMES[0]: spec})
                if expected:
                    self.assertEqual(self.driver.match_allowed_change([entry], left, right), entry)
                else:
                    self.assertIsNone(self.driver.match_allowed_change([entry], left, right))

    def test_malformed_objects_never_match(self):
        base = {".text": b"1111", ".maps": b"mmmmmmmm"}
        cand = {".text": b"11112222", ".maps": b"mmmmmmmm"}
        left, right = self.pair(base, cand)
        right[NAMES[0]].write_bytes(b"not an elf")
        self.assertIsNone(self.driver.match_allowed_change([self.entry()], left, right))

    def test_identical_object_keeps_btf_order_only_verdict(self):
        left_btf = CanonicalBtfTests.btf(b"AAAABBBB", [b"alpha", b"beta"])
        right_btf = CanonicalBtfTests.btf(b"BBBBAAAA", [b"alpha", b"beta"])
        ext = CanonicalBtfTests.btf_ext([(8, 3), (16, 4)])
        base = {".text": b"1111", ".maps": b"mmmmmmmm"}
        cand = {".text": b"11112222", ".maps": b"mmmmmmmm"}
        left, right = self.pair(base, cand)
        left[NAMES[1]].write_bytes(CanonicalBtfTests.elf(
            {".text": b"code", ".BTF": left_btf, ".BTF.ext": ext}))
        right[NAMES[1]].write_bytes(CanonicalBtfTests.elf(
            {".text": b"code", ".BTF": right_btf, ".BTF.ext": ext}))
        def dump(path, name):
            return "same sorted dump"
        entry = self.entry()
        self.assertEqual(self.driver.match_allowed_change([entry], left, right, dump), entry)
        verdicts, matched = self.driver.compare_with_allowed_changes(left, right, [entry], dump)
        self.assertEqual(matched, entry)
        self.assertEqual(verdicts, {NAMES[0]: "allowed-change",
                                    NAMES[1]: "btf-order-only", NAMES[2]: "exact"})

    def test_strict_pass_ignores_an_empty_record(self):
        base = {".text": b"1111", ".maps": b"mmmmmmmm"}
        left, right = self.pair(base, dict(base))
        verdicts, matched = self.driver.compare_with_allowed_changes(left, right, [])
        self.assertEqual(verdicts, {name: "exact" for name in NAMES})
        self.assertIsNone(matched)

    def test_matching_record_labels_only_the_differing_object(self):
        base = {".text": b"1111", ".maps": b"mmmmmmmm"}
        cand = {".text": b"11112222", ".maps": b"mmmmmmmm"}
        left, right = self.pair(base, cand)
        entry = self.entry()
        verdicts, matched = self.driver.compare_with_allowed_changes(left, right, [entry])
        self.assertEqual(matched, entry)
        self.assertEqual(verdicts, {NAMES[0]: "allowed-change",
                                    NAMES[1]: "exact", NAMES[2]: "exact"})

    def test_nonmatching_record_reraises_the_strict_failure(self):
        base = {".text": b"1111", ".maps": b"mmmmmmmm"}
        cand = {".text": b"11112222", ".maps": b"mmmmmmmm"}
        left, right = self.pair(base, cand)
        entry = self.entry(changed={NAMES[0]: {"deltas": {".text": 5}, "added": {}, "removed": []}})
        with self.assertRaisesRegex(self.driver.CheckError,
                                    "default object differs: p11scope-ebpf"):
            self.driver.compare_with_allowed_changes(left, right, [entry])

    def test_empty_transition_list_cannot_allow_a_difference(self):
        base = {".text": b"1111", ".maps": b"mmmmmmmm"}
        cand = {".text": b"11112222", ".maps": b"mmmmmmmm"}
        left, right = self.pair(base, cand)
        with self.assertRaises(self.driver.CheckError):
            self.driver.compare_with_allowed_changes(left, right, [])

    def test_observed_shape_summary_reports_verdicts_and_deltas(self):
        base = {".text": b"1111", ".maps": b"mmmmmmmm"}
        cand = {".text": b"11112222", ".maps": b"mmmmmmmm"}
        left, right = self.pair(base, cand)
        self.assertEqual(self.driver.observed_shape_summary(left, right),
                         "bpf-noninterference: no allowed-change transition matches; observed shape:\n"
                         f"  {NAMES[0]}: differs deltas={{'.text': 4}} added=[] removed=[]\n"
                         f"  {NAMES[1]}: exact\n"
                         f"  {NAMES[2]}: exact")

    def test_observed_shape_summary_marks_unparsed_objects(self):
        base = {".text": b"1111", ".maps": b"mmmmmmmm"}
        cand = {".text": b"11112222", ".maps": b"mmmmmmmm"}
        left, right = self.pair(base, cand)
        right[NAMES[0]].write_bytes(b"not an elf")
        summary = self.driver.observed_shape_summary(left, right)
        self.assertIn(f"{NAMES[0]}: differs (unparsed:", summary)


class BuildDriverTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(SCRIPT.is_file(), "the noninterference driver is missing")
        self.temporary = tempfile.TemporaryDirectory(prefix="bpf-driver-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.repo = self.root / "repository"
        self.repo.mkdir()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.control = self.root / "control.json"
        self.sysroot = self.root / "nightly-sysroot"
        self.nightly_library = self.sysroot / "lib/rustlib/src/rust/library"
        (self.nightly_library / "sysroot").mkdir(parents=True)
        (self.nightly_library / "sysroot/Cargo.toml").write_text("nightly sysroot manifest\n")
        (self.nightly_library / "Cargo.lock").write_text("nightly sysroot lock\n")
        self.control.write_text(json.dumps({"sysroot": str(self.sysroot)}), encoding="utf-8")
        self.environment = dict(os.environ, PATH=str(self.bin) + os.pathsep + os.environ["PATH"],
                                BPF_FIXTURE_CONTROL=str(self.control),
                                BPF_FIXTURE_LOG=str(self.root / "calls.jsonl"))
        fixture = ROOT / "tests/fixtures/bpf-noninterference/fake-tool.py"
        self.assertTrue(fixture.is_file(), "the fake command fixture is missing")
        for name in ("cargo", "rustc", "rustup", "clang-18", "bpf-linker", "bpftool", "llvm-readelf", "dpkg-query"):
            shutil.copy2(fixture, self.bin / name)
            (self.bin / name).chmod(0o755)
        (self.repo / "scripts").mkdir()
        (self.repo / "scripts/cargo.sh").write_text(
            '#!/bin/sh\nset -eu\ncd "$(dirname "$0")/.."\nexec cargo "$@"\n', encoding="utf-8")
        (self.repo / "scripts/cargo.sh").chmod(0o755)
        (self.repo / "scripts/prepare-dependencies.py").write_text(
            'import os\nfrom pathlib import Path\nPath("prepared").write_text("yes")\n', encoding="utf-8")
        (self.repo / "crates/ebpf").mkdir(parents=True)
        (self.repo / "Cargo.toml").write_text('[package]\nname="p11scope"\nversion="0.3.0"\n', encoding="utf-8")
        (self.repo / "Cargo.lock").write_text("root lock\n", encoding="utf-8")
        (self.repo / "crates/ebpf/Cargo.lock").write_text("bpf lock\n", encoding="utf-8")
        (self.repo / "crates/ebpf/Cargo.toml").write_text("bpf manifest\n", encoding="utf-8")
        (self.repo / ".release-rust-version").write_text("1.101.0\n", encoding="utf-8")
        (self.repo / "build_support").mkdir()
        self.write_compiler_guard("1.101.0", "4fe83d837d4fb63f0c49e9bf5c74ea07cb8ced25")
        (self.repo / "object-source").write_text("unchanged", encoding="utf-8")
        self.git("init", "-q")
        self.git("add", ".")
        self.baseline = self.commit("baseline")
        (self.repo / "unrelated").write_text("host change", encoding="utf-8")
        self.git("add", ".")
        self.candidate = self.commit("candidate")

    def git(self, *args):
        # No auto maintenance: git >= 2.47 runs it detached after a
        # commit, and its lock files race the temp-dir cleanup.
        return subprocess.run(["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0",
                               "-C", str(self.repo), *args], check=True,
                              capture_output=True, text=True).stdout.strip()

    def commit(self, message):
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "-qm", message)
        return self.git("rev-parse", "HEAD")

    def configure(self, **values):
        values.setdefault("sysroot", str(self.sysroot))
        values.setdefault("dispatcher", str(self.bin / "cargo"))
        self.control.write_text(json.dumps(values), encoding="utf-8")

    def write_compiler_guard(self, release, commit):
        (self.repo / "build_support/semantic_rustc.rs").write_text(
            f'pub const RELEASE: &str = "{release}";\n'
            f'pub const COMMIT: &str = "{commit}";\n', encoding="utf-8")

    def invoke(self, repeat=False, work=None, payloads=(), script=None,
               transition=False, record=None):
        self.work = work or self.root / "work"
        command = [sys.executable, "-I", str(script or SCRIPT), "--repo", str(self.repo),
                   "--baseline", self.baseline, "--candidate", self.baseline if repeat else self.candidate,
                   "--work", str(self.work)]
        if repeat:
            command.append("--repeat-baseline")
        if transition:
            # The removed transition option: argparse must refuse it.
            command.append("--host-compiler-transition")
        if record is not None:
            command += ["--allowed-change-record", str(record)]
        for flag, payload in zip(("--baseline-offline-payload", "--candidate-offline-payload"), payloads):
            command += [flag, str(payload)]
        return subprocess.run(command, env=self.environment, text=True, capture_output=True, timeout=30)

    def payload_fixture(self):
        module = load_path(ROOT / "tests/python/test_offline_dependencies.py")
        fixture_root = self.root / "offline-fixture"
        fixture_root.mkdir()
        # Validate a real bundle of this tiny fixture's history. Using the
        # product HEAD makes repeated unbundle/fsck work grow with that repo.
        fixture = module.OfflineFixture(fixture_root, shared_repository=self.repo)
        fixture.testcase = self
        fixture.assemble()
        fixture.approve()
        for relative in ("scripts", "third-party", "crates"):
            shutil.copytree(fixture.root / relative, self.repo / relative, dirs_exist_ok=True)
        for name in ("Cargo.toml", "Cargo.lock"):
            shutil.copyfile(fixture.root / name, self.repo / name)
        shutil.rmtree(self.repo / "third-party/src")
        (self.repo / "third-party/.prepare-dependencies.lock").unlink()
        # Raw archived snapshots cannot use the public origin wrapper. The
        # coordinator's reviewed helper, rather than this snapshot file, runs.
        (self.repo / "scripts/offline-dependencies.py").write_text("raise RuntimeError('snapshot helper executed')\n")
        self.git("add", ".")
        self.baseline = self.commit("payload baseline")
        (self.repo / "unrelated").write_text("payload candidate")
        self.git("add", ".")
        self.candidate = self.commit("payload candidate")
        self.configure(sysroot=str(fixture.sysroot))
        return fixture

    def calls(self):
        path = self.root / "calls.jsonl"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def assert_rustup_identity_probes(self):
        banner = "rustup 1.29.1 (d95a37b6a 2026-08-13)"
        for side in ("baseline", "candidate"):
            evidence = self.work / side
            commands = [json.loads(line) for line in (evidence / "commands.jsonl").read_text().splitlines()]
            for label in ("tools-before", "tools-after"):
                tools = json.loads((evidence / (label + ".json")).read_text())
                self.assertEqual(tools["rustup"]["version"], banner)
                own = next(command for command in commands
                           if command["stdout"] == str(evidence / (label + "-version-rustup.stdout")))
                self.assertEqual(own["argv"], ["rustup", "--help"])
                self.assertEqual(own["status"], 0)
                self.assertTrue(Path(own["stdout"]).read_text().startswith(banner + "\n\n"))
                self.assertIn("Usage: rustup", Path(own["stdout"]).read_text())
                self.assertEqual(Path(own["stderr"]).read_bytes(), b"")
                for channel in ("1.101.0", "nightly-2026-05-20"):
                    for tool in ("cargo", "rustc"):
                        expected = ["rustup", "which", "--toolchain", channel, tool]
                        self.assertTrue(any(command["argv"] == expected and command["status"] == 0
                                            for command in commands))
                        probe = [tools[channel + "-" + tool]["path"], "-vV" if tool == "rustc" else "--version"]
                        self.assertTrue(any(command["argv"] == probe and command["status"] == 0
                                            for command in commands))
            self.assertTrue(any(command["argv"] == [tools["nightly-2026-05-20-rustc"]["path"], "--print", "sysroot"]
                                and command["status"] == 0 for command in commands))
        rustup_calls = [call["argv"] for call in self.calls() if call["tool"] == "rustup"]
        self.assertEqual(rustup_calls.count(["--help"]), 4)
        self.assertNotIn(["--version"], rustup_calls)

    def test_fresh_snapshots_use_distinct_targets_and_keep_distinct_evidence(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assert_rustup_identity_probes()
        receipt = json.loads((self.work / "comparison.json").read_text())
        self.assertEqual(receipt["mode"], "integration")
        self.assertEqual(receipt["baseline"], self.baseline)
        self.assertEqual(receipt["candidate"], self.candidate)
        self.assertEqual(receipt["matched_objects"], list(NAMES))
        builds = [call for call in self.calls() if call["tool"] == "cargo" and "build" in call["argv"]]
        self.assertEqual(len(builds), 2)
        self.assertNotEqual(builds[0]["cwd"], builds[1]["cwd"])
        self.assertNotEqual(builds[0]["target"], builds[1]["target"])
        self.assertNotEqual(builds[0]["build_dir"], builds[1]["build_dir"])
        for call in builds:
            self.assertTrue(call["fresh"], "the source/build scratch was reused")
            self.assertTrue(call["home_fresh"], "the private Cargo home was reused")
            self.assertEqual(call["offline"], "true", "nested Cargo must also be offline")
            self.assertIn("--offline", call["argv"])
            self.assertIn("--no-default-features", call["argv"])
        for side in ("baseline", "candidate"):
            self.assertEqual(set(p.name for p in (self.work / side / "objects").iterdir()), set(NAMES))
            snapshot = json.loads((self.work / side / "snapshot.json").read_text())
            self.assertEqual(set(snapshot["lockfiles"]), {"Cargo.lock", "crates/ebpf/Cargo.lock"})
        self.assertEqual(self.git("status", "--porcelain"), "", "driver mutated its input repository")

    def test_logical_manifest_identity_is_stable_over_distinct_physical_sources(self):
        self.configure(path_sensitive_metadata=True)
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        builds = [call for call in self.calls() if call["tool"] == "cargo" and "build" in call["argv"]]
        self.assertEqual(len(builds), 2)
        logical = self.work / "logical/source"
        self.assertEqual([call["manifest_path"] for call in builds], [str(logical / "Cargo.toml")] * 2)
        self.assertNotEqual(builds[0]["cwd"], builds[1]["cwd"])
        self.assertNotEqual(builds[0]["target"], builds[1]["target"])
        self.assertEqual(builds[0]["rustflags"], builds[1]["rustflags"])
        self.assertFalse(os.path.lexists(logical), "completed comparison left a source alias")
        for call in self.calls():
            if call["tool"] == "cargo" and any(action in call["argv"] for action in ("fetch", "metadata", "build")):
                self.assertIn("--manifest-path", call["argv"])
                if "sysroot" not in call["manifest_path"]:
                    self.assertTrue(Path(call["manifest_path"]).is_relative_to(logical), call)

    def test_clean_build_environment_restores_the_two_job_bound(self):
        self.environment["CARGO_BUILD_JOBS"] = "99"
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        builds = [call for call in self.calls() if call["tool"] == "cargo" and "build" in call["argv"]]
        self.assertEqual([call["jobs"] for call in builds], ["2", "2"])

    def test_replaced_logical_source_alias_fails_and_is_not_removed(self):
        replacement = self.root / "foreign-source"
        replacement.mkdir()
        sentinel = replacement / "keep"
        sentinel.write_text("foreign source")
        self.configure(change_source_alias=str(replacement))
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("logical source alias", result.stderr)
        self.assertEqual(sentinel.read_text(), "foreign source")
        self.assertEqual((self.work / "logical/source").resolve(), replacement)
        self.assertFalse((self.work / "comparison.json").exists())

    def test_repeat_baseline_is_explicit_diagnostic_evidence(self):
        result = self.invoke(repeat=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads((self.work / "comparison.json").read_text())["mode"], "repeat-baseline")

    def test_integration_builds_both_sides_with_the_release_compiler(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        receipt = json.loads((self.work / "comparison.json").read_text())
        self.assertEqual(receipt["mode"], "integration")
        for side in ("baseline", "candidate"):
            self.assertEqual(receipt["host_compilers"][side]["release"], "1.101.0")
            self.assertEqual(receipt["host_compilers"][side]["commit"],
                             "4fe83d837d4fb63f0c49e9bf5c74ea07cb8ced25")
        snapshots = [json.loads((self.work / side / "snapshot.json").read_text())
                     for side in ("baseline", "candidate")]
        self.assertEqual(snapshots[0]["tools"], snapshots[1]["tools"])
        self.assertEqual(snapshots[0]["nightly_source"], snapshots[1]["nightly_source"])
        for snapshot in snapshots:
            self.assertEqual(snapshot["host_compiler"]["release"], "1.101.0")
            remaps = snapshot["build_environment"]["CARGO_ENCODED_RUSTFLAGS"].split("\x1f")
            self.assertEqual([flag.rsplit("=", 1)[1] for flag in remaps],
                             ["/p11scope-build"] * 2 + ["/p11scope"] * 2
                             + ["/cargo"] * 2 + ["/rustup", "/p11scope"])
            for channel in ("1.101.0", "nightly-2026-05-20"):
                for tool in ("cargo", "rustc"):
                    self.assertIn(channel + "-" + tool, snapshot["tools"])
            self.assertNotIn("1.98.1-cargo", snapshot["tools"])
            self.assertNotIn("1.98.1-rustc", snapshot["tools"])
        builds = [call for call in self.calls() if call["tool"] == "cargo" and "build" in call["argv"]]
        self.assertEqual(len(builds), 2)
        for build, snapshot in zip(builds, snapshots):
            host = snapshot["host_compiler"]
            self.assertEqual(build["executable"], host["cargo"]["path"])
            self.assertEqual(build["rustc"], host["rustc"]["path"])
        self.assertEqual(receipt["matched_objects"], list(NAMES))

    def test_a_baseline_tag_builds_with_the_compiler_it_selects(self):
        # The v0.6.0 tag selects 1.99.1 and its guard refuses another compiler.
        earlier = ("1.99.1", "58cf8f9c35b355199727627d07ae34a4e2846d67")
        folder = self.root / "1.99.1"
        folder.mkdir()
        for tool in ("cargo", "rustc"):
            shutil.copy2(self.bin / tool, folder / tool)
        self.configure(toolchain_dirs={"1.99.1": str(folder)})
        pin = self.repo / ".release-rust-version"
        current = pin.read_text(encoding="utf-8")
        guard = (self.repo / "build_support/semantic_rustc.rs").read_text(encoding="utf-8")
        pin.write_text("1.99.1\n", encoding="utf-8")
        self.write_compiler_guard(*earlier)
        self.git("add", ".")
        self.baseline = self.commit("baseline on the earlier compiler")
        pin.write_text(current, encoding="utf-8")
        (self.repo / "build_support/semantic_rustc.rs").write_text(guard, encoding="utf-8")
        self.git("add", ".")
        self.candidate = self.commit("candidate on the release compiler")
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        receipt = json.loads((self.work / "comparison.json").read_text())
        self.assertEqual([receipt["host_compilers"][side]["release"] for side in ("baseline", "candidate")],
                         ["1.99.1", "1.101.0"])
        builds = [call for call in self.calls() if call["tool"] == "cargo" and "build" in call["argv"]]
        self.assertEqual([build["executable"] for build in builds],
                         [str(folder / "cargo"), str(self.bin / "cargo")])
        repeated = self.invoke(repeat=True, work=self.root / "repeat-earlier")
        self.assertEqual(repeated.returncode, 0, repeated.stdout + repeated.stderr)
        receipt = json.loads((self.work / "comparison.json").read_text())
        self.assertEqual([receipt["host_compilers"][side]["release"] for side in ("baseline", "candidate")],
                         ["1.99.1", "1.99.1"])

    def test_removed_host_compiler_transition_option_is_refused(self):
        for repeat in (False, True):
            with self.subTest(repeat=repeat):
                result = self.invoke(repeat=repeat, transition=True,
                                     work=self.root / ("removed-transition-" + str(repeat)))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("unrecognized arguments: --host-compiler-transition", result.stderr)
                self.assertFalse((self.work / "comparison.json").exists())
        self.assertFalse(any(call["tool"] == "cargo" and ("fetch" in call["argv"] or "build" in call["argv"])
                             for call in self.calls()))

    def test_selected_host_compiler_commit_is_validated_before_acquisition(self):
        self.configure(host_metadata={"1.101.0":
            "rustc 1.101.0\nrelease: 1.101.0\ncommit-hash: wrong\nhost: x86_64-unknown-linux-gnu"})
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("host compiler metadata", result.stderr)
        self.assertFalse(any(call["tool"] == "cargo" and ("fetch" in call["argv"] or "build" in call["argv"])
                             for call in self.calls()))

    def test_integration_rejects_unreviewed_pin_or_guard(self):
        for index, (release, guard_release, commit) in enumerate((
                ("1.98.1", "1.98.1", "48a229ceaefd4985c50990b14116b6d856af0985"),
                ("1.99.1", "1.99.1", "58cf8f9c35b355199727627d07ae34a4e2846d67"),
                ("1.100.0", "1.100.0", "4fe83d837d4fb63f0c49e9bf5c74ea07cb8ced25"),
                ("1.101.0", "1.98.1", "48a229ceaefd4985c50990b14116b6d856af0985"),
                ("1.101.0", "1.101.0", "wrong"))):
            with self.subTest(release=release, guard_release=guard_release, commit=commit):
                (self.repo / ".release-rust-version").write_text(release + "\n")
                self.write_compiler_guard(guard_release, commit)
                self.git("add", ".")
                self.candidate = self.commit("unreviewed compiler " + str(index))
                result = self.invoke(work=self.root / ("unreviewed-" + str(index)))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("compiler", result.stderr)
                self.assertFalse((self.work / "comparison.json").exists())
        self.assertFalse(any(call["tool"] == "cargo" and ("fetch" in call["argv"] or "build" in call["argv"])
                             for call in self.calls()))

    def test_invalid_rustup_help_banner_fails_before_acquisition(self):
        for index, help_text in enumerate((
                "", "rustup\n", "rustc 1.29.1\n", "rustup version 1.29.1\n",
                "rustup 1.29\n", "rustup 1.29.1 prose\n", "\nrustup 1.29.1\n",
                "rustup 1.29.1 (not-a-build)\n", "rustup 1.29.1\x00\n", "rustup 1.29.1\r\n",
                "rustup 1.29.1\n\x1b[31mhelp\n", "rustup 1.29.1\x85rustup 1.29.1\n")):
            with self.subTest(help_text=help_text):
                self.configure(rustup_help=help_text)
                result = self.invoke(work=self.root / ("bad-help-" + str(index)))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("invalid rustup version banner", result.stderr)
                self.assertEqual((self.work / "baseline/tools-before-version-rustup.stdout").read_bytes(),
                                 help_text.encode())
                self.assertFalse((self.work / "baseline/source.tar").exists())
                self.assertFalse((self.work / "comparison.json").exists())
        self.assertFalse(any(call["tool"] == "cargo" and ("fetch" in call["argv"] or "build" in call["argv"])
                             for call in self.calls()))

    def test_rustup_banner_accepts_other_numeric_releases_and_optional_build_suffix(self):
        for index, banner in enumerate(("rustup 2.30.1", "rustup 3.4.5 (012345678abcdef 2026-10-09)")):
            with self.subTest(banner=banner):
                self.configure(rustup_help=banner + "\n\nUsage: rustup [OPTIONS] [COMMAND]\n")
                result = self.invoke(work=self.root / ("valid-help-" + str(index)))
                self.assertEqual(result.returncode, 0, result.stderr)
                for side in ("baseline", "candidate"):
                    tools = json.loads((self.work / side / "tools-before.json").read_text())
                    self.assertEqual(tools["rustup"]["version"], banner)

    def test_failed_rustup_help_cannot_recover_a_valid_banner(self):
        self.configure(rustup_help_status=23)
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("tools-before-version-rustup failed (status=23", result.stderr)
        output = self.work / "baseline/tools-before-version-rustup.stdout"
        self.assertTrue(output.read_bytes().startswith(b"rustup 1.29.1 (d95a37b6a 2026-08-13)\n"))
        self.assertFalse((self.work / "baseline/source.tar").exists())
        self.assertFalse((self.work / "comparison.json").exists())
        self.assertFalse(any(call["tool"] == "cargo" and ("fetch" in call["argv"] or "build" in call["argv"])
                             for call in self.calls()))

    def test_rustup_content_and_accepted_version_drift_fail(self):
        manager = self.bin / "rustup"
        original = manager.read_bytes()
        for mutation in ("change_rustup_content", "change_rustup_version"):
            with self.subTest(mutation=mutation):
                manager.write_bytes(original)
                self.configure(**{mutation: True})
                result = self.invoke(work=self.root / mutation)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("tool identity changed", result.stderr)
                evidence = self.work / "baseline"
                before = json.loads((evidence / "tools-before.json").read_text())
                after = json.loads((evidence / "tools-after.json").read_text())
                self.assertNotEqual(before["rustup"], after["rustup"])
                field = "sha256" if mutation == "change_rustup_content" else "version"
                unchanged = "version" if field == "sha256" else "sha256"
                self.assertNotEqual(before["rustup"][field], after["rustup"][field])
                self.assertEqual(before["rustup"][unchanged], after["rustup"][unchanged])
                self.assertFalse((self.work / "comparison.json").exists())

    def test_normal_acquisition_fetches_selected_nightly_sysroot_before_offline_build(self):
        self.configure(require_sysroot=True)
        paths = (self.nightly_library / "sysroot/Cargo.toml", self.nightly_library / "Cargo.lock")
        original = {path: path.read_bytes() for path in paths}
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        fetches = [call for call in self.calls() if call["tool"] == "cargo" and "fetch" in call["argv"]]
        self.assertEqual(len(fetches), 6)
        for start in (0, 3):
            root, bpf, sysroot = fetches[start:start + 3]
            self.assertEqual(root["argv"][-1], str(self.work / "logical/source/Cargo.toml"))
            self.assertEqual(bpf["argv"][-1], str(self.work / "logical/source/crates/ebpf/Cargo.toml"))
            self.assertEqual(sysroot["argv"][0], "+nightly-2026-05-20")
            self.assertIn("--locked", sysroot["argv"])
            self.assertEqual(sysroot["argv"][-1], str(paths[0]))
            self.assertNotIn("--offline", sysroot["argv"])
            self.assertIsNone(sysroot["offline"])
        for side in ("baseline", "candidate"):
            receipt = json.loads((self.work / side / "snapshot.json").read_text())
            self.assertEqual(receipt["nightly_source"]["manifest"], str(paths[0]))
            self.assertEqual(receipt["nightly_source"]["lock"], str(paths[1]))
            self.assertIn("manifest_sha256", receipt["nightly_source"])
            self.assertIn("lock_sha256", receipt["nightly_source"])
        self.assertEqual({path: path.read_bytes() for path in paths}, original)

    def test_missing_sysroot_fetch_cannot_complete_an_offline_build(self):
        self.configure(require_sysroot=True, skip_sysroot_fetch=True)
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("build failed", result.stderr)
        self.assertIn("sysroot fetch", (self.work / "baseline/build.stderr").read_text())
        self.assertTrue(any(call["tool"] == "cargo" and "fetch" in call["argv"]
                            and call["argv"][-1] == str(self.nightly_library / "sysroot/Cargo.toml")
                            for call in self.calls()))
        self.assertFalse((self.work / "comparison.json").exists())

    def test_selected_nightly_manifest_and_lock_changes_fail(self):
        for field in ("manifest", "lock"):
            with self.subTest(field=field):
                self.configure(change_sysroot=field)
                result = self.invoke(work=self.root / ("changed-nightly-" + field))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("nightly source", result.stderr)

    def test_selected_nightly_source_changes_between_snapshots_fail(self):
        self.configure(change_sysroot_at_query=3)
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("nightly source changed between", result.stderr)
        builds = [call for call in self.calls() if call["tool"] == "cargo" and "build" in call["argv"]]
        self.assertEqual(len(builds), 2)
        self.assertFalse((self.work / "comparison.json").exists())

    def test_missing_nightly_source_fails_before_dependency_fetches(self):
        (self.nightly_library / "Cargo.lock").unlink()
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("nightly", result.stderr)
        self.assertFalse(any(call["tool"] == "cargo" and "fetch" in call["argv"] for call in self.calls()))

    def test_payload_inputs_require_pair_before_commands(self):
        result = self.invoke(payloads=(self.root,))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("both", result.stderr)
        self.assertFalse((self.root / "calls.jsonl").exists())

    def test_payload_paths_must_be_absolute_real_and_disjoint_from_owned_work(self):
        linked = self.root / "linked-payload"
        linked.symlink_to(self.repo, target_is_directory=True)
        for payload in (Path("relative-payload"), linked, self.root):
            with self.subTest(payload=payload):
                result = self.invoke(payloads=(payload, payload))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("offline payload", result.stderr)
                self.assertFalse((self.root / "calls.jsonl").exists())

    def test_payload_mode_keeps_ambient_cargo_config_refusal(self):
        fixture = self.payload_fixture()
        config = self.root / ".cargo/config.toml"
        config.parent.mkdir()
        config.write_text('[build]\nrustflags=["--cfg", "poison"]\n')
        result = self.invoke(payloads=(fixture.output, fixture.output))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Cargo configuration", result.stderr)
        self.assertFalse(any(call["tool"] == "cargo" and "fetch" in call["argv"] for call in self.calls()))

    def test_payload_mode_uses_full_validator_copied_inputs_fresh_home_and_offline_fetches(self):
        shared_revision = self.candidate
        fixture = self.payload_fixture()
        self.assertEqual(fixture.shared_revision, shared_revision)
        self.configure(sysroot=str(fixture.sysroot), require_sysroot=True)
        helper = load_path(ROOT / "scripts/offline-dependencies.py")
        original = helper.payload_inventory(fixture.output)
        result = self.invoke(payloads=(fixture.output, fixture.output))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_rustup_identity_probes()
        self.assertEqual(helper.payload_inventory(fixture.output), original)
        self.assertEqual(self.git("status", "--porcelain"), "")
        builds = [call for call in self.calls() if call["tool"] == "cargo" and "build" in call["argv"]]
        self.assertEqual(len(builds), 2)
        self.assertTrue(all(call["home_fresh"] for call in builds))
        self.assertEqual(
            builds[0]["config"].replace(str(self.work / "baseline-scratch"), "@OWNED_SCRATCH@"),
            builds[1]["config"].replace(str(self.work / "candidate-scratch"), "@OWNED_SCRATCH@"))
        for call, side in zip(builds, ("baseline", "candidate")):
            self.assertIn(str(self.work / (side + "-scratch/offline-payload/vendor")), call["config"])
        fetches = [call for call in self.calls() if call["tool"] == "cargo" and "fetch" in call["argv"]]
        self.assertEqual(len(fetches), 6)
        for call in self.calls():
            if call["tool"] == "cargo" and "fetch" in call["argv"]:
                self.assertIn("--offline", call["argv"])
                self.assertEqual(call["offline"], "true")
        for side in ("baseline", "candidate"):
            receipt = json.loads((self.work / side / "snapshot.json").read_text())
            self.assertEqual(receipt["acquisition_mode"], "verified-payload")
            self.assertEqual(receipt["offline_payload"]["supplied"]["payload_tree_sha256"],
                             receipt["offline_payload"]["copied"]["payload_tree_sha256"])
            self.assertEqual(set(receipt["coordinator"]),
                             {"check-bpf-noninterference.py", "offline-dependencies.py", "_loader.py"})

    def test_symlinked_checker_loads_only_the_receipted_canonical_payload_helper(self):
        fixture = self.payload_fixture()
        alias_directory = self.root / "checker-alias"
        alias_directory.mkdir()
        alias = alias_directory / "check-bpf-noninterference.py"
        alias.symlink_to(SCRIPT)
        marker = self.root / "unbound-helper-executed"
        decoy = alias_directory / "offline-dependencies.py"
        canonical = ROOT / "scripts/offline-dependencies.py"
        decoy.write_text(
            "from pathlib import Path\nfrom _loader import load_path\n"
            f"Path({str(marker)!r}).write_text('unbound helper executed')\n"
            f"helper = load_path(Path({str(canonical)!r}))\n"
            "for name in ('_verify_payload_contents', 'payload_inventory', '_copy_regular', "
            "'replacement_config', 'OfflineDependencyError'):\n"
            "    globals()[name] = getattr(helper, name)\n",
            encoding="utf-8",
        )
        result = self.invoke(script=alias, payloads=(fixture.output, fixture.output))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(marker.exists(), "an unreceipted adjacent helper executed")
        for side in ("baseline", "candidate"):
            receipt = json.loads((self.work / side / "snapshot.json").read_text())
            self.assertEqual(receipt["coordinator"]["offline-dependencies.py"]["path"],
                             str(canonical))

    def test_payload_copy_and_config_mutations_fail_without_touching_supplied_payload(self):
        fixture = self.payload_fixture()
        helper = load_path(ROOT / "scripts/offline-dependencies.py")
        original = helper.payload_inventory(fixture.output)
        for mutation, expected in (("change_payload", "checksum"), ("change_config", "configuration")):
            self.configure(sysroot=str(fixture.sysroot), **{mutation: True})
            result = self.invoke(work=self.root / mutation, payloads=(fixture.output, fixture.output))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(expected, result.stderr)
            self.assertEqual(helper.payload_inventory(fixture.output), original)

    def test_canonical_coordinator_helper_content_drift_is_refused(self):
        fixture = self.payload_fixture()
        coordinator = self.root / "owned-coordinator"
        coordinator.mkdir()
        for name in ("check-bpf-noninterference.py", "offline-dependencies.py", "_loader.py"):
            shutil.copy2(ROOT / "scripts" / name, coordinator / name)
        helper = coordinator / "offline-dependencies.py"
        self.configure(sysroot=str(fixture.sysroot), change_coordinator_helper=str(helper))
        result = self.invoke(script=coordinator / "check-bpf-noninterference.py",
                             payloads=(fixture.output, fixture.output))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("coordinator helper identity changed", result.stderr)
        self.assertFalse((self.work / "comparison.json").exists())

    def test_candidate_recipe_cannot_admit_baseline_payload(self):
        fixture = self.payload_fixture()
        recipe_path = self.repo / "third-party/offline-dependencies.json"
        recipe = json.loads(recipe_path.read_text())
        recipe["payload_tree_sha256"] = "0" * 64
        recipe_path.write_text(json.dumps(recipe))
        self.git("add", ".")
        self.candidate = self.commit("candidate with different payload closure")
        result = self.invoke(payloads=(fixture.output, fixture.output))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("payload tree digest mismatch", result.stderr)
        builds = [call for call in self.calls() if call["tool"] == "cargo" and "build" in call["argv"]]
        self.assertEqual(len(builds), 1, "candidate refusal must precede its Cargo build")

    def test_equal_commits_without_diagnostic_flag_fail(self):
        self.candidate = self.baseline
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("distinct", result.stderr)

    def test_existing_work_directory_is_refused(self):
        existing = self.root / "existing"
        existing.mkdir()
        keep = existing / "keep"
        keep.write_text("retain")
        self.assertNotEqual(self.invoke(work=existing).returncode, 0)
        self.assertEqual(keep.read_text(), "retain")

    def test_build_failure_and_failed_cargo_finished_message_fail(self):
        for control in ({"build_failure": True}, {"finished_failure": True}):
            with self.subTest(control=control):
                self.configure(**control)
                result = self.invoke(work=self.root / next(iter(control)))
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((self.work / "comparison.json").exists())

    def test_missing_duplicate_foreign_outdir_and_empty_outputs_fail(self):
        for mode in ("missing", "duplicate", "foreign", "empty", "outside", "symlink"):
            with self.subTest(mode=mode):
                self.configure(output=mode)
                result = self.invoke(work=self.root / mode)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertFalse((self.work / "comparison.json").exists())

    def test_changed_tool_after_first_build_fails(self):
        self.configure(change_tool=True)
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("tool", result.stderr)
        self.assertTrue((self.work / "baseline/p11scope-identity-build-info.txt").is_file(),
                        "available compiler receipt must survive a failed build qualification")

    def test_real_source_change_in_each_flavor_fails_comparison(self):
        for name in NAMES:
            with self.subTest(name=name):
                self.configure(mutate_flavor=name)
                (self.repo / "object-source").write_text("changed " + name, encoding="utf-8")
                self.git("add", ".")
                self.candidate = self.commit("mutated " + name)
                result = self.invoke(work=self.root / name)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(name, result.stderr)
                self.assertTrue((self.work / "candidate" / "sections.txt").is_file())

    def mutate_first_flavor(self):
        self.configure(mutate_flavor=NAMES[0], elf_objects=True)
        (self.repo / "object-source").write_text("changed " + NAMES[0], encoding="utf-8")
        self.git("add", ".")
        self.candidate = self.commit("mutated " + NAMES[0])

    def test_allowed_change_record_covers_a_real_flavor_difference(self):
        self.mutate_first_flavor()
        result = self.invoke(work=self.root / "unrecorded")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(NAMES[0], result.stderr)
        driver = load_path(SCRIPT)
        base_sizes = driver.section_sizes(
            self.root / "unrecorded" / "baseline" / "objects" / NAMES[0], NAMES[0])
        cand_sizes = driver.section_sizes(
            self.root / "unrecorded" / "candidate" / "objects" / NAMES[0], NAMES[0])
        self.assertEqual(set(base_sizes), set(cand_sizes))
        deltas = {section: cand_sizes[section] - base_sizes[section] for section in base_sizes
                  if cand_sizes[section] != base_sizes[section]}
        # The fixture grows only .text, by the source-length step 9 -> 21.
        self.assertEqual(deltas, {".text": 12})
        record = {"version": 1, "transitions": [{
            "lane": "fixture recorded change",
            "rationale": "fixture: the first flavor gains source bytes",
            "baseline_revision": self.baseline,
            "candidate_revision": self.candidate,
            "identical": [NAMES[1], NAMES[2]],
            "changed": {NAMES[0]: {"deltas": deltas, "added": {}, "removed": []}}}]}
        path = self.repo / "allowed.json"
        path.write_text(json.dumps(record), encoding="utf-8")
        result = self.invoke(work=self.root / "recorded", record=path)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        receipt = json.loads((self.root / "recorded" / "comparison.json").read_text())
        self.assertEqual(receipt["verdicts"], {NAMES[0]: "allowed-change",
                                               NAMES[1]: "exact", NAMES[2]: "exact"})
        self.assertEqual(receipt["allowed_change"]["lane"], "fixture recorded change")
        self.assertIn("ALLOWED CHANGE", result.stdout)

    def test_unrecorded_difference_with_a_nonmatching_record_still_fails(self):
        self.mutate_first_flavor()
        record = {"version": 1, "transitions": [{
            "lane": "fixture", "rationale": "fixture",
            "baseline_revision": "a", "candidate_revision": "b",
            "identical": [NAMES[1], NAMES[2]],
            "changed": {NAMES[0]: {"deltas": {".text": 99999}, "added": {}, "removed": []}}}]}
        path = self.repo / "allowed.json"
        path.write_text(json.dumps(record), encoding="utf-8")
        result = self.invoke(record=path)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(NAMES[0], result.stderr)
        self.assertIn("no allowed-change transition matches", result.stderr)
        self.assertIn(".text", result.stderr)
        self.assertFalse((self.work / "comparison.json").exists())

    def test_repeat_baseline_refuses_an_allowed_change_record(self):
        result = self.invoke(repeat=True, record=self.root / "nonexistent.json")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("strict self-check", result.stderr)
        self.assertFalse(self.work.exists())

    def test_tracked_source_change_during_build_fails(self):
        self.configure(change_source=True)
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("tracked snapshot input changed", result.stderr)

    def test_cargo_json_malformed_or_no_selected_artifact_fails(self):
        for mode in ("malformed", "no-root-message", "no-finished-message"):
            with self.subTest(mode=mode):
                self.configure(output=mode)
                result = self.invoke(work=self.root / mode)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((self.work / "comparison.json").exists())

    def test_build_clears_inherited_diagnostic_and_cargo_overrides(self):
        self.environment.update({"RUSTFLAGS": "--cfg coverage", "RUSTC_WRAPPER": "missing-wrapper",
                                 "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS": "--cfg poison",
                                 "CARGO_PROFILE_RELEASE_DEBUG": "true", "CFLAGS": "-DPOISON",
                                 "P11SCOPE_SMALL_RING": "true", "P11SCOPE_SMALL_STATE_MAPS": "true",
                                 "P11SCOPE_SMALL_DISCOVERY_RING": "true"})
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for call in self.calls():
            if call["tool"] == "cargo" and "build" in call["argv"]:
                self.assertEqual(call["inherited_overrides"], {})

    def test_parent_cargo_configuration_is_refused(self):
        config = self.root / ".cargo/config.toml"
        config.parent.mkdir()
        config.write_text('[build]\nrustflags=["--cfg", "poison"]\n')
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Cargo configuration", result.stderr)

    def test_nested_bpf_parent_cargo_configuration_is_refused(self):
        config = self.repo / "crates/.cargo/config.toml"
        config.parent.mkdir()
        config.write_text('[build]\nrustflags=["--cfg", "poison"]\n')
        self.git("add", ".")
        self.candidate = self.commit("nested parent configuration")
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Cargo configuration", result.stderr)

    def test_duplicate_source_object_inodes_are_refused(self):
        self.configure(output="hardlink")
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("alias", result.stderr)

    def distinct_selected_toolchain(self):
        selected = self.root / "selected-toolchain"
        selected.mkdir()
        for tool in ("cargo", "rustc"):
            shutil.copy2(self.bin / tool, selected / tool)
        return selected

    def test_actual_cargo_dispatcher_is_receipted_separately(self):
        selected = self.distinct_selected_toolchain()
        self.configure(toolchain_dir=str(selected))
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        tools = json.loads((self.work / "baseline/tools-before.json").read_text())
        self.assertTrue("cargo" in tools, "actual PATH Cargo dispatcher is missing from the receipt")
        self.assertEqual(tools["cargo"]["path"], str(self.bin / "cargo"))
        self.assertEqual(tools["1.101.0-cargo"]["path"], str(selected / "cargo"))

    def test_changed_dispatcher_fails_with_unchanged_selected_toolchain(self):
        selected = self.distinct_selected_toolchain()
        self.configure(toolchain_dir=str(selected), change_dispatcher=True)
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("tool identity", result.stderr)

    def test_empty_or_relative_path_entries_fail_before_tools_run(self):
        original = self.environment["PATH"]
        for entry in ("", ".", "relative-tools"):
            with self.subTest(entry=entry):
                self.environment["PATH"] = entry + os.pathsep + original
                result = self.invoke(work=self.root / ("path-" + (entry or "empty")))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("PATH", result.stderr)
                self.assertFalse((self.root / "calls.jsonl").exists())

    def test_relative_path_decoy_cannot_split_receipt_and_execution(self):
        decoy = self.repo / "relative-tools/cargo"
        decoy.parent.mkdir()
        decoy.write_text('#!/bin/sh\necho "source-cwd decoy executed" >&2\nexit 61\n')
        decoy.chmod(0o755)
        self.git("add", ".")
        self.baseline = self.commit("source cwd Cargo decoy")
        (self.repo / "unrelated").write_text("distinct candidate")
        self.git("add", ".")
        self.candidate = self.commit("candidate with same decoy")
        self.environment["PATH"] = "relative-tools" + os.pathsep + self.environment["PATH"]
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("PATH", result.stderr)
        self.assertFalse((self.root / "calls.jsonl").exists())


class WorkflowSequenceTests(unittest.TestCase):
    """Run the real CI comparison shell; replace only its expensive checker."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="bpf-workflow-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        repo = self.root / "repo"
        (repo / "scripts").mkdir(parents=True)
        (repo / "scripts/check-bpf-noninterference.py").write_text('''
import argparse, json, os
from pathlib import Path
p=argparse.ArgumentParser()
for key in ("repo", "baseline", "candidate", "work"):
    p.add_argument("--"+key, required=True)
p.add_argument("--repeat-baseline", action="store_true")
p.add_argument("--allowed-change-record", default=None)
a=p.parse_args()
with Path(os.environ["CI_FIXTURE_LOG"]).open("a") as log:
    log.write(json.dumps(vars(a))+"\\n")
if a.repeat_baseline and os.environ.get("CI_FIXTURE_FAIL_CONTROL") == "true":
    raise SystemExit(23)
if (a.baseline == a.candidate) != a.repeat_baseline:
    raise SystemExit("repeat needs equal commits; integration needs distinct commits")
work=Path(a.work)
work.mkdir()
if os.environ.get("CI_FIXTURE_MISSING_RECEIPT") != "true":
    (work/"comparison.json").write_text("{}\\n")
''', encoding="utf-8")
        self.git("init", "-q")
        self.git("add", ".")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "-qm", "fixture")
        self.git("tag", "v0.6.0")
        self.tag_commit = self.git("rev-parse", "v0.6.0^{commit}")
        self.env = dict(os.environ, RUNNER_TEMP=str(self.root), GITHUB_WORKSPACE=str(repo),
                        GITHUB_SHA="b" * 40, CI_FIXTURE_LOG=str(self.root / "calls.jsonl"))
        ci = (ROOT / ".github/workflows/ci-bpf-noninterference.yml").read_text()
        self.assertTrue("\n  bpf-noninterference:\n" in ci, "required comparison job is absent")
        job = ci.split("\n  bpf-noninterference:\n", 1)[1]
        step = job.split("      - name: Compare complete default objects\n", 1)[1]
        body = step.split("        run: |\n", 1)[1].split("\n      - ", 1)[0]
        self.command = "\n".join(line[10:] for line in body.splitlines() if line.startswith("          "))

    def git(self, *args):
        return subprocess.run(["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0",
                               "-C", str(self.root / "repo"), *args],
                              check=True, capture_output=True, text=True).stdout.strip()

    def invoke(self, command=None, **environment):
        return subprocess.run(["bash", "-c", command or self.command],
                              cwd=self.env["GITHUB_WORKSPACE"],
                              env=dict(self.env, **environment), text=True, capture_output=True)

    def calls(self):
        return [json.loads(line) for line in (self.root / "calls.jsonl").read_text().splitlines()]

    def test_control_precedes_distinct_exact_candidate_comparison(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        control, integration = self.calls()
        baseline = self.tag_commit
        self.assertIn("v0.6.0", self.command, "the comparison must pin the release tag")
        self.assertEqual((control["baseline"], control["candidate"], control["repeat_baseline"]),
                         (baseline, baseline, True))
        self.assertEqual((integration["baseline"], integration["candidate"], integration["repeat_baseline"]),
                         (baseline, "b" * 40, False))
        self.assertIsNone(control["allowed_change_record"])
        self.assertEqual(integration["allowed_change_record"],
                         str(Path(self.env["GITHUB_WORKSPACE"]) / "scripts/bpf-noninterference-allowed.json"))
        self.assertNotIn("host_compiler_transition", control)
        self.assertNotIn("host_compiler_transition", integration)
        self.assertNotEqual(control["work"], integration["work"])

    def test_tag_baseline_resolution_is_printed(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("v0.6.0", result.stdout)
        self.assertIn(self.tag_commit, result.stdout)

    def test_candidate_equal_to_baseline_on_the_tag_skips_integration(self):
        result = self.invoke(GITHUB_SHA=self.tag_commit, GITHUB_REF_TYPE="tag",
                             GITHUB_REF_NAME="v0.6.0")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.calls()), 1)
        self.assertIn("equals baseline", result.stdout)

    def test_candidate_equal_to_baseline_off_the_tag_fails_loudly(self):
        log = self.root / "calls.jsonl"
        refs = ({"GITHUB_REF_TYPE": "branch", "GITHUB_REF_NAME": "tmp/ci/x"},
                {"GITHUB_REF_TYPE": "", "GITHUB_REF_NAME": ""})
        for index, ref in enumerate(refs):
            with self.subTest(ref=ref):
                if log.exists():
                    log.unlink()
                temp = self.root / f"off-tag-{index}"
                temp.mkdir()
                result = self.invoke(GITHUB_SHA=self.tag_commit, RUNNER_TEMP=str(temp), **ref)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(len(self.calls()), 1)
                self.assertIn("vacuous", result.stderr)

    def test_revived_transition_flag_fails_the_sequence(self):
        revived = self.command.replace(
            '--work "$comparison_root/integration"',
            '--work "$comparison_root/integration" --host-compiler-transition')
        self.assertNotEqual(revived, self.command, "the integration call is missing")
        result = self.invoke(command=revived)
        self.assertNotEqual(result.returncode, 0)

    def test_failed_control_stops_before_integration(self):
        result = self.invoke(CI_FIXTURE_FAIL_CONTROL="true")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len(self.calls()), 1)

    def test_missing_comparison_receipt_cannot_pass(self):
        self.assertNotEqual(self.invoke(CI_FIXTURE_MISSING_RECEIPT="true").returncode, 0)


if __name__ == "__main__":
    unittest.main()
