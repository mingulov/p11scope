# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""Release notice boundaries; no Cargo compilation or network access."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/release-notices.py"
sys.dont_write_bytecode = True
sys.path.insert(0, str(SCRIPT.parent))
from _loader import load_path


class ReleaseNoticesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if SCRIPT.exists():
            cls.mod = load_path(SCRIPT, "release_notices")
        else:
            cls.mod = None

    def setUp(self):
        self.assertIsNotNone(self.mod, "release notice validator is not implemented")
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.license = self.root / "LICENSE"
        self.license.write_text("Copyright Example authors\nPermission granted.\n")
        self.package = {"id": "registry+https://example.test#example@1.0", "name": "example",
                        "version": "1.0", "license": "MIT OR Apache-2.0", "source": "registry+https://example.test",
                        "manifest_path": str(self.root / "Cargo.toml")}
        self.metadata = {"packages": [self.package]}
        self.report = {"crates": [{"package": self.package, "license": self.package["license"]}],
                       "licenses": [{"id": "MIT", "text": self.license.read_text(),
                                     "source_path": str(self.license), "used_by": [{"crate": self.package}]}]}

    def normalize(self, disabled=frozenset()):
        return self.mod.normalize_report(self.report, self.metadata, self.root, self.root, disabled)

    def toolchain_fixture(self, stable):
        (self.root / ".release-rust-version").write_text("1.101.0\n")
        sysroot = self.root / "sysroot"
        sysroot.mkdir()
        notice = b"Original compiler library notices\n"
        (sysroot / "copyright").write_bytes(notice)
        recipe = {"toolchains": [{
            "name": name, "rustc_verbose_version": f"fixture rustc {name}",
            "files": [{"payload": f"licenses/rust-{name}/COPYRIGHT-library.html",
                       "source": "copyright", "sha256": hashlib.sha256(notice).hexdigest()}],
        } for name in (stable, "nightly-2026-05-20")]}
        tools = {str(self.root / name): name for name in (stable, "nightly-2026-05-20")}

        def run(arguments, root):
            self.assertEqual(root, self.root)
            if arguments[:3] == ["rustup", "which", "--toolchain"]:
                self.assertEqual(arguments[4:], ["rustc"])
                return str(self.root / arguments[3])
            name = tools[arguments[0]]
            if arguments[1:] == ["-Vv"]:
                return f"fixture rustc {name}"
            self.assertEqual(arguments[1:], ["--print", "sysroot"])
            return str(sysroot)

        return recipe, run

    def test_toolchain_payload_refuses_self_consistent_stale_release_recipe(self):
        recipe, run = self.toolchain_fixture("1.98.1")
        with mock.patch.object(self.mod, "run", side_effect=run):
            with self.assertRaisesRegex(self.mod.NoticeError, "current release compiler"):
                self.mod.toolchain_payload(self.root, recipe)

    def test_toolchain_payload_requires_one_current_release_entry(self):
        recipe, run = self.toolchain_fixture("1.101.0")
        recipe["toolchains"].append(recipe["toolchains"][0])
        with mock.patch.object(self.mod, "run", side_effect=run):
            with self.assertRaisesRegex(self.mod.NoticeError, "current release compiler"):
                self.mod.toolchain_payload(self.root, recipe)

    def test_toolchain_payload_keeps_current_release_and_nightly_notices(self):
        recipe, run = self.toolchain_fixture("1.101.0")
        with mock.patch.object(self.mod, "run", side_effect=run):
            payload, facts = self.mod.toolchain_payload(self.root, recipe)
        self.assertEqual(payload["licenses/rust-1.101.0/COPYRIGHT-library.html"],
                         b"Original compiler library notices\n")
        self.assertEqual(payload["licenses/rust-nightly-2026-05-20/COPYRIGHT-library.html"],
                         b"Original compiler library notices\n")
        self.assertEqual([item["name"] for item in facts], ["1.101.0", "nightly-2026-05-20"])

    def test_synthesized_license_is_rejected(self):
        self.report["licenses"][0]["source_path"] = None
        with self.assertRaisesRegex(self.mod.NoticeError, "synthesized"):
            self.normalize()

    def test_pinned_feature_disabled_absence_is_accepted(self):
        # A resolved-but-feature-disabled package (e.g. an optional derive
        # macro nothing enables) is absent from cargo-about's
        # feature-unified graph; an exact version-pinned justification
        # accepts that absence while its declaration and original files
        # still ship from metadata.
        report = {"crates": [], "licenses": []}
        pinned = frozenset([self.package["id"]])
        data = self.mod.normalize_report(report, self.metadata, self.root, self.root, pinned)
        self.assertEqual([p["id"] for p in data["packages"]], [self.package["id"]])
        self.assertEqual(data["notices"], [])

    def test_stale_feature_disabled_pin_is_rejected(self):
        pinned = frozenset([self.package["id"]])
        with self.assertRaisesRegex(self.mod.NoticeError, "stale feature-disabled pin"):
            self.mod.normalize_report(self.report, self.metadata, self.root, self.root, pinned)
        with self.assertRaisesRegex(self.mod.NoticeError, "stale feature-disabled pin"):
            self.mod.normalize_report(self.report, self.metadata, self.root, self.root,
                                      frozenset(["registry+https://example.test#other@2.0"]))

    def test_missing_package_is_rejected(self):
        self.report["crates"] = []
        with self.assertRaisesRegex(self.mod.NoticeError, "package coverage"):
            self.normalize()

    def test_expression_change_is_rejected(self):
        self.report["crates"][0]["license"] = "MIT"
        with self.assertRaisesRegex(self.mod.NoticeError, "expression"):
            self.normalize()

    def test_cargo_legacy_slash_spelling_is_preserved(self):
        self.package["license"] = "MIT/Apache-2.0"
        self.report["crates"][0]["license"] = "MIT OR Apache-2.0"
        self.assertEqual(self.normalize()["packages"][0]["declared_license"], "MIT/Apache-2.0")

    def test_reversed_legacy_slash_spelling_is_preserved(self):
        self.package["license"] = "Apache-2.0/MIT"
        self.report["crates"][0]["license"] = "Apache-2.0 OR MIT"
        self.assertEqual(self.normalize()["packages"][0]["declared_license"], "Apache-2.0/MIT")

    def test_missing_notice_owner_is_rejected(self):
        self.report["licenses"][0]["used_by"] = []
        with self.assertRaisesRegex(self.mod.NoticeError, "notice coverage"):
            self.normalize()

    def test_output_preserves_expression_and_removes_host_paths(self):
        result = self.normalize()
        self.assertEqual(result["packages"][0]["declared_license"], "MIT OR Apache-2.0")
        self.assertNotIn(str(self.root), json.dumps(result))
        self.assertEqual(result, self.normalize())

    def test_file_tampering_and_missing_file_are_rejected(self):
        digest = hashlib.sha256(self.license.read_bytes()).hexdigest()
        self.assertEqual(self.mod.checked_bytes(self.license, digest), self.license.read_bytes())
        self.license.write_text("changed")
        with self.assertRaisesRegex(self.mod.NoticeError, "hash mismatch"):
            self.mod.checked_bytes(self.license, digest)
        self.license.unlink()
        with self.assertRaises(self.mod.NoticeError):
            self.mod.checked_bytes(self.license, digest)

    def test_symlink_notice_is_rejected(self):
        link = self.root / "alias"
        link.symlink_to(self.license)
        with self.assertRaisesRegex(self.mod.NoticeError, "regular"):
            self.mod.checked_bytes(link)

    def test_a_crate_for_tests_only_is_not_listed(self):
        name = "p11scope-made-up-world"
        only_tests = dict(self.package, id="path+file:///x#" + name, name=name)
        self.metadata["packages"].append(only_tests)
        self.report["crates"].append({"package": only_tests, "license": only_tests["license"]})
        self.report["licenses"].append(dict(self.report["licenses"][0], used_by=[{"crate": only_tests}]))
        self.report["licenses"][0]["used_by"].append({"crate": only_tests})
        result = self.normalize()
        self.assertEqual([p["name"] for p in result["packages"]], ["example"])
        self.assertEqual([n["packages"] for n in result["notices"]], [[self.package["id"]]])

    def test_workspace_ids_become_relative(self):
        self.package["id"] = "path+file://" + str(self.root) + "#example@1.0"
        result = self.normalize()
        self.assertEqual(result["packages"][0]["id"], "workspace:.#example@1.0")

    def test_cli_rejects_existing_output_without_changing_it(self):
        result = subprocess.run([sys.executable, "-I", str(SCRIPT), "--cargo-about", "/nonexistent/about",
                                 "--musl-archive", "/nonexistent/musl", "--output", str(self.root)],
                                capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("absolute, absent", result.stderr)
        self.assertEqual(self.license.read_text(), "Copyright Example authors\nPermission granted.\n")

    def test_dirty_source_is_rejected(self):
        subprocess.run(["git", "init", "-q", str(self.root)], check=True, capture_output=True)
        with self.assertRaisesRegex(self.mod.NoticeError, "clean tracked source"):
            self.mod.source_identity(self.root)

    def test_git_environment_cannot_redirect_source_inspection(self):
        subprocess.run(["git", "init", "-q", str(self.root)], check=True, capture_output=True)
        with mock.patch.dict(self.mod.os.environ, {"GIT_DIR": "/nonexistent/foreign.git"}):
            self.assertIn("LICENSE", self.mod.run(["git", "status", "--porcelain"], self.root))

    def test_clarification_version_drift_is_rejected(self):
        recipe = {"clarifications": {"example": {"license": self.package["license"],
                                                 "source": self.package["source"],
                                                 "versions": [{"version": "9.0", "files": []}]}}}
        with self.assertRaisesRegex(self.mod.NoticeError, "identity changed"):
            self.mod.make_config(self.metadata, self.root, recipe)

    def test_the_licence_list_names_the_locked_versions(self):
        # Without this a crate update that forgets the list is found only by
        # the package build, after the whole CI of a release.
        recipe = json.loads((ROOT / "third-party/licenses/sources.json").read_text(encoding="utf-8"))
        locked = {}
        for lock in ("Cargo.lock", "crates/ebpf/Cargo.lock"):
            packages = tomllib.loads((ROOT / lock).read_text(encoding="utf-8"))["package"]
            locked[lock] = {(item["name"], item["version"], item.get("source")) for item in packages}
        for name, item in recipe["clarifications"].items():
            pinned = {(name, entry["version"], item["source"]) for entry in item["versions"]}
            for lock, packages in locked.items():
                used = {package for package in packages if package[0] == name}
                if used:
                    self.assertEqual(used, pinned, f"{name} in {lock}")
        for graph, lock in (("host", "Cargo.lock"), ("bpf", "crates/ebpf/Cargo.lock")):
            ids = {f"{source}#{name}@{version}" for name, version, source in locked[lock] if source}
            self.assertLessEqual(set(recipe["feature_disabled"][graph]), ids, graph)

    def clarification_fixture(self):
        inputs = self.root / "third-party/licenses"
        inputs.mkdir(parents=True)
        bodies = {"one.txt": b"first version terms\n", "two.txt": b"second version terms\n"}
        for name, body in bodies.items():
            (inputs / name).write_bytes(body)
        recipe = {"clarifications": {"example": {
            "license": self.package["license"], "source": self.package["source"],
            "versions": [{"version": version,
                          "files": [{"license": "MIT", "path": path}]}
                         for version, path in (("1.0", "one.txt"), ("2.0", "two.txt"))]}},
            "files": {name: {"sha256": hashlib.sha256(body).hexdigest()}
                      for name, body in bodies.items()}}
        second = dict(self.package, id="registry+https://example.test#example@2.0", version="2.0")
        return recipe, {"packages": [self.package, second]}, bodies

    def test_clarification_accepts_each_pinned_version_once(self):
        recipe, metadata, bodies = self.clarification_fixture()
        config = self.mod.make_config(metadata, self.root, recipe)
        self.assertEqual(config.count("\n[example.clarify]\n"), 1)
        for body in bodies.values():
            self.assertIn(hashlib.sha256(body).hexdigest(), config)

    def test_clarification_unpinned_version_is_rejected(self):
        recipe, metadata, _bodies = self.clarification_fixture()
        metadata["packages"].append(dict(
            self.package, id="registry+https://example.test#example@3.0", version="3.0"))
        with self.assertRaisesRegex(self.mod.NoticeError, "identity changed"):
            self.mod.make_config(metadata, self.root, recipe)

    def test_clarification_expression_drift_is_rejected(self):
        recipe, metadata, _bodies = self.clarification_fixture()
        metadata["packages"][1]["license"] = "MIT"
        with self.assertRaisesRegex(self.mod.NoticeError, "identity changed"):
            self.mod.make_config(metadata, self.root, recipe)

    def test_clarification_stale_pinned_version_is_rejected(self):
        # Pins must match the locked graph exactly in both directions: a
        # version that drops out of the metadata is refused rather than
        # silently emitted into the clarify block. The exact-set positive
        # twin is test_clarification_accepts_each_pinned_version_once.
        recipe, _metadata, _bodies = self.clarification_fixture()
        with self.assertRaisesRegex(self.mod.NoticeError, "stale clarification version pin"):
            self.mod.make_config(self.metadata, self.root, recipe)

    def test_clarify_emission_canonicalizes_slash_spelling(self):
        # cargo-about parses the clarify license as SPDX, so the raw
        # historical slash spelling must be emitted canonicalized.
        recipe, metadata, _bodies = self.clarification_fixture()
        for package in metadata["packages"]:
            package["license"] = "Apache-2.0/MIT"
        recipe["clarifications"]["example"]["license"] = "Apache-2.0/MIT"
        config = self.mod.make_config(metadata, self.root, recipe)
        self.assertIn('[example.clarify]\nlicense = "Apache-2.0 OR MIT"\n', config)

    def test_clarification_invalid_versions_are_rejected(self):
        recipe, metadata, _bodies = self.clarification_fixture()
        broken = [None, [], "1.0", ["1.0"], [{"version": "1.0"}],
                  [{"version": "1.0", "files": [], "extra": True}],
                  [{"version": "1.0", "files": "one.txt"}]]
        for versions in broken:
            with self.subTest(versions=versions):
                recipe["clarifications"]["example"]["versions"] = versions
                with self.assertRaisesRegex(self.mod.NoticeError, "versions are invalid"):
                    self.mod.make_config(metadata, self.root, recipe)
        del recipe["clarifications"]["example"]["versions"]
        with self.assertRaisesRegex(self.mod.NoticeError, "versions are invalid"):
            self.mod.make_config(metadata, self.root, recipe)

    def test_clarification_duplicated_versions_are_rejected(self):
        recipe, metadata, _bodies = self.clarification_fixture()
        recipe["clarifications"]["example"]["versions"][1]["version"] = "1.0"
        with self.assertRaisesRegex(self.mod.NoticeError, "versions are duplicated"):
            self.mod.make_config(metadata, self.root, recipe)

    def test_clarification_file_pinned_twice_is_rejected(self):
        recipe, metadata, _bodies = self.clarification_fixture()
        recipe["clarifications"]["example"]["versions"][1]["files"] = [
            {"license": "MIT", "path": "one.txt"}]
        with self.assertRaisesRegex(self.mod.NoticeError, "file pinned twice"):
            self.mod.make_config(metadata, self.root, recipe)

    def test_generate_rejects_invalid_feature_disabled_pins(self):
        repo = self.root / "repo"
        (repo / "third-party/licenses").mkdir(parents=True)
        (repo / ".release-rust-version").write_text("1.101.0\n")
        private = self.root / "private"
        private.mkdir(mode=0o700)
        about = self.root / "cargo-about"
        real_run = self.mod.run

        def fake_run(argv, cwd, env=None):
            if argv[0] == str(about):
                return "cargo-about 0.9.2"
            return real_run(argv, cwd, env)

        def attempt(recipe):
            (repo / "third-party/licenses/sources.json").write_text(json.dumps(recipe))
            with mock.patch.object(self.mod, "run", side_effect=fake_run), \
                    mock.patch.object(self.mod, "source_identity",
                                      return_value={"head": "h", "tree": "t"}):
                self.mod.generate(repo, about, [], private / "out")

        broken = [None, "host", {"host": {}}, {"host": {}, "bpf": {}, "extra": {}},
                  {"host": [], "bpf": {}}, {"host": {"id": 7}, "bpf": {}},
                  {"host": {"id": ""}, "bpf": {}}, {"host": {"id": "  "}, "bpf": {}}]
        for disabled in broken:
            with self.subTest(disabled=disabled):
                recipe = {"schema_version": 3, "feature_disabled": disabled}
                with self.assertRaisesRegex(self.mod.NoticeError, "feature-disabled pins are invalid"):
                    attempt(recipe)
        recipe = {"schema_version": 3, "feature_disabled": {"host": {}, "bpf": {}},
                  "files": {}, "toolchains": []}
        del recipe["feature_disabled"]
        with self.assertRaisesRegex(self.mod.NoticeError, "feature-disabled pins are invalid"):
            attempt(recipe)
        # A well-shaped pin table passes the gate and fails later at
        # toolchain inspection, proving the gate let it through.
        recipe["feature_disabled"] = {"host": {"some-id": "1.0"}, "bpf": {}}
        with self.assertRaisesRegex(self.mod.NoticeError, "current release compiler"):
            attempt(recipe)

    def test_accepted_licenses_cover_mit_no_attribution(self):
        # MIT-0 (MIT minus attribution, as declared by borrow-or-share in
        # the jsonschema dev-tree) is accepted alongside MIT; dropping it
        # refuses the release notices again.
        recipe, metadata, _bodies = self.clarification_fixture()
        config = self.mod.make_config(metadata, self.root, recipe)
        accepted = config.splitlines()[0]
        self.assertTrue(accepted.startswith("accepted = ["), accepted)
        self.assertIn('"MIT-0"', accepted)

    def test_recipe_input_hash_is_checked(self):
        (self.root / "third-party/licenses").mkdir(parents=True)
        notice = self.root / "third-party/licenses/upstream.txt"
        notice.write_text("the original terms")
        recipe = {"files": {"upstream.txt": {"sha256": "0" * 64}}}
        with self.assertRaisesRegex(self.mod.NoticeError, "hash mismatch"):
            self.mod.load_inputs(self.root, recipe)

    def test_symlink_ancestor_is_rejected(self):
        (self.root / "real").mkdir()
        (self.root / "real/notice").write_text("terms")
        (self.root / "linked").symlink_to(self.root / "real", target_is_directory=True)
        with self.assertRaises(self.mod.NoticeError):
            self.mod.checked_bytes(self.root / "linked/notice")

    def test_changed_input_during_read_is_rejected(self):
        original_read = self.mod.os.read
        changed = False

        def read_with_concurrent_change(fd, size):
            nonlocal changed
            data = original_read(fd, size)
            if data and not changed:
                changed = True
                self.license.write_text("a different notice")
            return data

        with mock.patch.object(self.mod.os, "read", side_effect=read_with_concurrent_change):
            with self.assertRaisesRegex(self.mod.NoticeError, "changed while reading"):
                self.mod.checked_bytes(self.license)

    def test_original_nested_and_alternate_notices_are_preserved(self):
        nested = self.root / "src/spin"
        nested.mkdir(parents=True)
        (nested / "license.MIT").write_text("Different author's notice")
        (self.root / "AUTHORS.md").write_text("The authors")
        records, payload = self.mod.collect_license_files(self.metadata, self.root)
        names = {r["package_relative_path"] for r in records}
        self.assertEqual(names, {"LICENSE", "src/spin/license.MIT", "AUTHORS.md"})
        self.assertIn(b"Different author's notice", payload.values())
        self.assertIn(b"The authors", payload.values())

    def test_workspace_ignored_notice_is_not_a_release_input(self):
        self.package["source"] = None
        self.package["id"] = "path+file://" + str(self.root) + "#example@1.0"
        scratch = self.root / ".worktrees/old"
        scratch.mkdir(parents=True)
        (scratch / "NOTICE-private.txt").write_text("private scratch")
        records, payload = self.mod.collect_license_files(self.metadata, self.root,
                                                         committed_paths={"LICENSE"})
        self.assertEqual([r["package_relative_path"] for r in records], ["LICENSE"])
        self.assertNotIn(b"private scratch", payload.values())

    def test_extra_prepared_notice_invalidates_the_recipe_tree(self):
        preparer = self.mod.load_sibling("prepare-dependencies.py")
        prepared = self.root / "third-party/src/aya-0.14.0-p2"
        prepared.mkdir(parents=True)
        prepared.chmod(0o755)
        (prepared / "LICENSE").write_text("pinned upstream notice")
        (prepared / "LICENSE").chmod(0o644)
        record = {"name": "aya", "version": "0.14.0", "revision": 2,
                  "archive_sha256": "0" * 64, "patches": [], "applies_to": ["Cargo.toml"],
                  "expected_tree_sha256": preparer.compute_tree_digest(prepared)}
        (self.root / "third-party/sources.json").write_text(json.dumps(
            {"schema_version": 1, "workspace_manifests": ["Cargo.toml"], "packages": [record]}))
        receipt = {"schema_version": 1, "package": "aya", "version": "0.14.0", "revision": 2,
                   "recipe_sha256": preparer.compute_recipe_identity(record, []),
                   "tree_sha256": record["expected_tree_sha256"]}
        (prepared / preparer.RECEIPT_NAME).write_text(json.dumps(receipt))
        (prepared / preparer.RECEIPT_NAME).chmod(0o644)
        self.assertIn(prepared / "LICENSE", self.mod.prepared_files(self.root, prepared))
        (prepared / "NOTICE-scratch").write_text("unexpected extra notice")
        (prepared / "NOTICE-scratch").chmod(0o644)
        with self.assertRaisesRegex(self.mod.NoticeError, "tree digest mismatch"):
            self.mod.prepared_files(self.root, prepared)

    def test_output_parent_must_be_private_and_outside_checkout(self):
        with self.assertRaises(self.mod.NoticeError):
            self.mod.validate_output(self.root, self.root / "out")
        private = self.root / "private"
        private.mkdir(mode=0o700)
        external_checkout = self.root / "repo"
        self.mod.validate_output(external_checkout, private / "out")
        private.chmod(0o755)
        with self.assertRaisesRegex(self.mod.NoticeError, "private"):
            self.mod.validate_output(external_checkout, private / "out")

    def test_all_required_musl_archives_are_bound_by_hash(self):
        first, second = self.root / "first", self.root / "second"
        first.write_bytes(b"archive one")
        second.write_bytes(b"archive two")
        required = [{"version": "1.2.3", "sha256": hashlib.sha256(first.read_bytes()).hexdigest()},
                    {"version": "1.2.5", "sha256": hashlib.sha256(second.read_bytes()).hexdigest()}]
        result = self.mod.musl_payload([second, first], required)
        self.assertEqual(result["licenses/musl-1.2.3-source.tar.gz"], b"archive one")
        self.assertEqual(result["licenses/musl-1.2.5-source.tar.gz"], b"archive two")
        for supplied in [[first], [first, first]]:
            with self.assertRaises(self.mod.NoticeError):
                self.mod.musl_payload(supplied, required)
        second.write_bytes(b"modified archive")
        with self.assertRaisesRegex(self.mod.NoticeError, "unrecognized"):
            self.mod.musl_payload([first, second], required)


if __name__ == "__main__":
    unittest.main()
