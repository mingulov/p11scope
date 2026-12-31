#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""Prepared source admission and finalization through the release driver callers."""

import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
NATIVE = ROOT / "tests/fixtures/prepared-release-drivers"
SEAL = runpy.run_path(str(ROOT / "tests/fixtures/release-seal/fixture.py"))
FINALIZER = runpy.run_path(str(NATIVE / "harness.py"))["run_finalizer"]
NEW_BUILD_CONTEXT = (
    "P11SCOPE_PRODUCT_BUILD_MODE", "P11SCOPE_PREPARED_STABLE_CARGO",
    "P11SCOPE_PREPARED_STABLE_RUSTC", "P11SCOPE_PREPARED_BPF_CARGO",
    "P11SCOPE_PREPARED_BPF_RUSTC",
)


class PreparedReleaseDriverTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="prepared-release-")
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        retained = os.environ.get("P11SCOPE_PREPARED_DRIVERS_EVIDENCE")
        if retained:
            destination = Path(retained) / self._testMethodName
            destination.parent.mkdir(parents=True, exist_ok=True)
            self.addCleanup(shutil.copytree, self.base, destination, symlinks=True)

    def fixture(self, name):
        fixture = SEAL["ReleaseSealFixture"](self.base / name)
        fixture.prefix = fixture.root / "artifacts" / "release.prepared"
        return fixture

    def events(self, fixture):
        path = Path(fixture.prepared.config["events"])
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def test_release_admits_both_contexts_and_merges_before_sudo(self):
        with self.subTest():
            fixture = self.fixture("paths with spaces")
            result = fixture.run_to_sudo_probe().output
            self.assertEqual(result.returncode, 77, result.stderr)
            self.assertEqual(fixture.tripwire_log.read_text(), "sudo\n")
            events = self.events(fixture)
            self.assertEqual(len(events), 2)
            for event, manifest in zip(events, ("Cargo.toml", "crates/ebpf/Cargo.toml")):
                self.assertEqual(event["argv"], ["metadata", "--locked", "--offline", "--all-features", "--format-version", "1", "--manifest-path", manifest])
                self.assertEqual(event["cargo"], str(fixture.base / "toolchain-binary"))
                self.assertEqual(event["rustc"], str(fixture.base / "toolchain-binary"))
                self.assertFalse(event["status"])
            ledger = (fixture.root / "artifacts/source.start.tsv").read_text()
            self.assertIn("  Cargo.toml\n", ledger)
            self.assertIn("  third-party/src/demo-1.0.0-p1/src/lib.rs\n", ledger)
            self.assertTrue(Path(str(fixture.prefix) + ".initial.receipt.json").is_file())
            self.assertFalse(Path(str(fixture.prefix) + ".final.receipt.json").exists(), "status77 skips qualifying final checks")

    def test_invalid_prepared_tree_or_metadata_refuses_before_sudo(self):
        for failure in ("tree", "root", "bpf"):
            with self.subTest(failure=failure):
                fixture = self.fixture(failure)
                if failure == "tree":
                    (fixture.prepared.base.output / "src/lib.rs").write_text("changed prepared bytes\n")
                else:
                    fixture.prepared.config[failure + "_status"] = 23
                    fixture.prepared.write_config()
                result = fixture.run_to_sudo_probe().output
                self.assertEqual(result.returncode, 77, result.stderr)
                self.assertFalse(fixture.tripwire_log.exists(), result.stderr)
                self.assertIn("refusal", result.stderr)
                self.assertFalse((fixture.root / "artifacts/source.start.tsv").exists())
                self.assertFalse(Path(str(fixture.prefix) + ".final.receipt.json").exists())

    def test_duplicate_and_failed_inventory_stages_refuse_before_sudo(self):
        for failure in ("duplicate", "fail", "sort"):
            with self.subTest(failure=failure):
                fixture = self.fixture(failure)
                if failure == "sort":
                    fixture.template(str(NATIVE / "sort.sh.in"), fixture.fake_bin / "sort",
                                     SORT=shutil.which("sort"), LEDGER=str(fixture.prefix) + ".initial.ledger.sha256")
                else:
                    fixture.template(str(NATIVE / "inventory.sh.in"), fixture.fake_bin / "git",
                                     GIT=shutil.which("git"), BEHAVIOR=failure)
                result = fixture.run_to_sudo_probe().output
                self.assertEqual(result.returncode, 77, result.stderr)
                self.assertFalse(fixture.tripwire_log.exists(), failure)
                self.assertEqual(len(self.events(fixture)), 2, "producer refusal follows actual admission")

    def test_actual_finalizers_recheck_after_cleanup_and_preserve_failures(self):
        for scenario in ("success", "tree", "metadata", "cleanup", "config", "admission", "admitted77"):
            with self.subTest(scenario=scenario):
                fixture = self.fixture(scenario)
                result = FINALIZER(fixture, scenario)
                expected = 77 if scenario in ("admission", "admitted77") else 0 if scenario == "success" else 1
                self.assertEqual(result.returncode, expected, result.stderr)
                self.assertEqual((fixture.root / "status").read_text(), str(expected) + "\n")
                events = self.events(fixture)
                if scenario in ("admission", "admitted77"):
                    self.assertEqual(len(events), 0 if scenario == "admission" else 2)
                    self.assertFalse(Path(str(fixture.prefix) + ".final.receipt.json").exists())
                elif scenario in ("success", "cleanup"):
                    self.assertEqual(len(events), 4)
                    self.assertTrue(all(event["cleanup"] and not event["status"] for event in events[2:]))
                    self.assertTrue(Path(str(fixture.prefix) + ".final.receipt.json").exists())
                    self.assertEqual((fixture.root / "artifacts/source.start.tsv").read_bytes(),
                                     (fixture.root / "artifacts/source.end.tsv").read_bytes())
                elif scenario == "config":
                    self.assertEqual(len(events), 2, "strict Cargo configuration refusal precedes fresh queries")
                    self.assertIn("config", result.stderr.lower())
                else:
                    self.assertIn("refusal", result.stderr)
                    self.assertFalse(Path(str(fixture.prefix) + ".final.receipt.json").exists())

    def test_release_finalizer_rejects_artifact_changes_after_smoke(self):
        for scenario in ("artifact-bytes", "artifact-ledger", "artifact-alias",
                         "artifact-missing", "artifact-symlink"):
            with self.subTest(scenario=scenario):
                fixture = self.fixture(scenario)
                result = FINALIZER(fixture, scenario)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual((fixture.root / "status").read_text(), "1\n")
                self.assertIn("artifact", result.stderr)

    def test_release_never_publishes_success_after_final_sync_or_seal_cleanup_failure(self):
        for failure, command in (("final-sync", "sync"), ("sealed-cleanup", "rm")):
            with self.subTest(failure=failure):
                fixture = self.fixture(failure)
                fixture.template(str(NATIVE / "completion-failure.sh.in"),
                                 fixture.fake_bin / command, FAILURE=failure,
                                 COMMAND=shutil.which(command))
                result = FINALIZER(fixture, "success")
                self.assertNotEqual(result.returncode, 0, result.stderr)
                status = fixture.root / "status"
                self.assertFalse(status.exists() and status.read_bytes() == b"0\n",
                                 "failed finalization left an acceptable success status")
                self.assertIn("injected", result.stderr)

    def test_early_release_refusals_do_not_require_new_helper_files(self):
        for scenario in (*SEAL["BUILD_INPUT_VARIABLES"], *NEW_BUILD_CONTEXT,
                         "cargo-config", "missing-home", "missing-file", "forged", "tab-root"):
            with self.subTest(scenario=scenario):
                fixture = self.fixture("early-" + scenario)
                for path in fixture.repo.iterdir():
                    if path.name not in (".git", "scripts"):
                        shutil.rmtree(path) if path.is_dir() else path.unlink()
                for path in (fixture.repo / "scripts").iterdir():
                    # The finalizer fragment is the driver's own relocated code,
                    # not a new helper: scenarios that reach finalization execute it.
                    if path.name not in ("build-release.sh", "lib.sh", "check-capture-evidence.py",
                                         "lane-build-release-oracle-3.py"):
                        shutil.rmtree(path) if path.is_dir() else path.unlink()
                # No auto maintenance: git >= 2.47 runs it detached after a
                # commit, and its lock files race the temp-dir cleanup.
                for args in (["add", "-A"], ["-c", "maintenance.auto=false", "-c", "gc.auto=0", "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "minimal early-refusal fixture"]):
                    result = fixture.command(["git", "-C", str(fixture.repo), *args])
                    self.assertEqual(result.returncode, 0, result.stderr)
                extra = {}
                if scenario in (*SEAL["BUILD_INPUT_VARIABLES"], *NEW_BUILD_CONTEXT):
                    extra[scenario] = "/fixture/refused"
                    expected = "refusing inherited " + scenario
                elif scenario == "cargo-config":
                    (fixture.home / ".cargo/config.toml").write_text('[build]\nrustflags = ["-C", "target-feature=-crt-static"]\n')
                    expected = "untracked cargo config"
                elif scenario == "missing-home":
                    extra["HOME"] = ""
                    expected = "cannot evaluate the effective cargo home"
                elif scenario == "missing-file":
                    expected = "cannot read scripts/lib/splitsources.py"
                elif scenario == "forged":
                    extra["P11SCOPE_RECEIPT_SEALED"] = "1"
                    expected = "unsealed or forged"
                else:
                    fixture.root = fixture.root.with_name("evidence\troot")
                    expected = "invalid Task 4 evidence root"
                result = fixture.run_to_sudo_probe(extra).output
                self.assertEqual(result.returncode, 77, result.stderr)
                self.assertIn(expected, result.stderr)
                self.assertFalse(fixture.tripwire_log.exists())
                self.assertEqual(self.events(fixture), [])

    def test_release_static_build_forwards_exact_stable_and_bpf_tools(self):
        fixture = self.fixture("static build paths with spaces")
        with patch.dict(os.environ):
            os.environ.pop("RELEASE_CAPTURE_MODE", None)
            record, fixture, tools = self.static_build_record(fixture, "static-build")
        cargo = tools[0]
        self.assertEqual(record, {
            "argv": ["build", "--locked", "--offline", "--release",
                     "--target", "x86_64-unknown-linux-musl",
                     "--bin", "p11scope"],
            "cargo_target_dir": str(fixture.base / "official target with spaces"),
            "cargo": str(cargo.resolve()),
            # Encoded flags only: a space-separated RUSTFLAGS would split the
            # remapped paths, which contain spaces here on purpose.
            "rustflags": None,
            "cargo_encoded_rustflags": [
                "-C", "target-feature=+crt-static",
                f"--remap-path-prefix={fixture.base / 'source root with spaces'}=/p11scope",
                f"--remap-path-prefix={fixture.base / 'home with spaces'}/.cargo=/cargo",
                f"--remap-path-prefix={fixture.base / 'home with spaces'}/.rustup=/rustup",
            ],
            "rustc": str(tools[1]), "bpf_cargo": str(tools[2]),
            "bpf_rustc": str(tools[3]),
        })

    def static_build_record(self, fixture, name, extra=()):
        """Execute the actual static-build fragment, sliced from its mode selector."""
        source = (fixture.repo / "scripts/build-release.sh").read_text()
        start = 'case ${RELEASE_CAPTURE_MODE-full} in\n'
        end = 'P11SCOPE_STATIC=$OFFICIAL_TARGET/'
        self.assertEqual(source.count(start), 1)
        command = fixture.base / (name + "-command.sh")
        command.write_text(source[source.index(start):source.index(end)])
        cargo = fixture.base / (name + " selected stable cargo")
        shutil.copy2(NATIVE / "release-build-probe.py", cargo)
        cargo.chmod(0o700)
        tools = [cargo]
        for tool in ("selected stable rustc", "selected bpf cargo", "selected bpf rustc"):
            path = fixture.base / (name + " " + tool)
            fixture.inert(path)
            tools.append(path)
        record = fixture.base / (name + "-record.json")
        with patch.dict(os.environ, extra):
            result = fixture.command([
                "/bin/sh", str(NATIVE / "release-root-build-launcher.sh"), str(command),
                str(record), *(str(path) for path in tools),
            ])
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(record.read_text()), fixture, tools

    def test_release_static_build_defaults_to_full_capture(self):
        fixture = self.fixture("release full default static build")
        with patch.dict(os.environ):
            os.environ.pop("RELEASE_CAPTURE_MODE", None)
            record, fixture, tools = self.static_build_record(fixture, "full-default")
        self.assertEqual(record["argv"], [
            "build", "--locked", "--offline", "--release",
            "--target", "x86_64-unknown-linux-musl", "--bin", "p11scope"])
        self.assertNotIn("stub-object-attributes", record["argv"])
        self.assertEqual(record["cargo"], str(tools[0].resolve()))
        self.assertIsNone(record["rustflags"])
        self.assertEqual(record["rustc"], str(tools[1]))

    def test_release_static_build_p0_option_restores_stub_features(self):
        fixture = self.fixture("release p0 static build")
        record, fixture, tools = self.static_build_record(
            fixture, "p0-option", {"RELEASE_CAPTURE_MODE": "p0"})
        self.assertEqual(record["argv"], [
            "build", "--locked", "--offline", "--release",
            "--no-default-features", "--features", "stub-object-attributes",
            "--target", "x86_64-unknown-linux-musl", "--bin", "p11scope"])
        self.assertEqual(record["cargo"], str(tools[0].resolve()))

    def run_driver_argv(self, fixture, arguments):
        """Mirror run_to_sudo_probe with caller-selected driver arguments."""
        caller_path = ":".join((str(fixture.tripwire_bin), str(fixture.fake_bin), os.environ.get("PATH", ""),
                                "/usr/local/sbin:/usr/sbin:/sbin:/usr/local/bin:/usr/bin:/bin"))
        overrides = {"PATH": caller_path, "HOME": str(fixture.home), "TMPDIR": str(fixture.seal_parent)}
        environment = dict(os.environ)
        for name in SEAL["BUILD_INPUT_VARIABLES"]:
            environment.pop(name, None)
        environment.update(overrides)
        output = fixture.command(["/bin/sh", str(fixture.repo / "scripts/build-release.sh"), *arguments],
                                 environment=environment, overrides=overrides,
                                 removed=SEAL["BUILD_INPUT_VARIABLES"])
        return SEAL["SealedDriverRun"](fixture, output)

    def test_release_records_selected_capture_mode_before_sudo_probe(self):
        fixture = self.fixture("release full mode fact")
        run = fixture.run_to_sudo_probe()
        self.assertEqual(run.output.returncode, 77, run.output.stderr)
        self.assertEqual(run.fact("capture_mode"), "full", run.diagnostic())
        self.assertEqual(run.tripped(), "sudo\n", run.diagnostic())
        p0 = self.fixture("release p0 mode fact")
        selected = self.run_driver_argv(p0, ["--capture-mode", "p0", str(p0.root)])
        self.assertEqual(selected.output.returncode, 77, selected.output.stderr)
        self.assertEqual(selected.fact("capture_mode"), "p0", selected.diagnostic())
        self.assertEqual(selected.tripped(), "sudo\n", selected.diagnostic())

    def test_release_capture_mode_usage_is_parsed_before_seal(self):
        for arguments in (["--capture-mode"], ["--capture-mode", "bogus", str(self.base / "root")],
                          ["--capture-mode", "full", "--capture-mode", "p0", str(self.base / "root")],
                          ["--capture-mode=full", str(self.base / "root")]):
            with self.subTest(arguments=arguments):
                result = subprocess.run(["/bin/sh", str(ROOT / "scripts/build-release.sh"), *arguments],
                                        cwd=ROOT, input="", text=True,
                                        capture_output=True, timeout=30)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("usage:", result.stderr)
        # --self-test takes no further argument; its arity refusal stays silent.
        refused = subprocess.run(["/bin/sh", str(ROOT / "scripts/build-release.sh"),
                                  "--self-test", "--capture-mode", "full"],
                                 cwd=ROOT, input="", text=True,
                                 capture_output=True, timeout=30)
        self.assertEqual(refused.returncode, 2, refused.stderr)

if __name__ == "__main__":
    unittest.main(verbosity=2)
