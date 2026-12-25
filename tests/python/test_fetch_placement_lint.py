#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Mutant battery for scripts/lint_fetch_placement.py.

Each case overlays one mutated file onto a temporary copy of the
lint scope (scripts plus the two workflows) and runs the real checker
CLI against it. Flag cases must fail with the expected finding;
string-data cases (echo/comment/heredoc) and allowed verbs must stay
clean, proving the verdict comes from the shfmt AST and not from
source text. Anchors assert count==1 so production drift fails loudly
instead of silently untesting a row.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import lint_fetch_placement  # noqa: E402

CHECKER = ROOT / "scripts" / "lint_fetch_placement.py"
DRIVER = ROOT / "scripts" / "lint-fetch-placement.sh"
LANE = "scripts/verify-discover-containers.sh"
LIB = "scripts/fetch-retry.sh"
OVERLAY_FILES = (
    "scripts/verify-discover-containers.sh",
    "scripts/fetch-retry.sh",
    "scripts/cleanup-traps.sh",
    "scripts/prepared-dependency-tools.sh",
    ".github/workflows/upgrade-cells.yml",
    ".github/workflows/package-preview.yml",
)
# A stable production call; payloads append live lines after it.
LANE_ANCHOR = (
    'retry_fetch discover:musl-pull 3 30 300 -- \\\n'
    '    docker pull -q "$DISCOVER_MUSL_PLATFORM_IMAGE"\n'
)
LIB_ANCHOR = '    return "$retry_fetch_rc"\n}\n'

# (label, target, payload, want_exit_zero, present, absent)
SHELL_CASES = (
    ("bare pull quoted", LANE,
     'docker pull -q "$DISCOVER_MUSL_PLATFORM_IMAGE"\n',
     False, "docker pull outside retry_fetch", ()),
    ("bare pull unquoted", LANE,
     "docker pull -q $DISCOVER_MUSL_PLATFORM_IMAGE\n",
     False, "docker pull outside retry_fetch", ()),
    ("pull under timeout", LANE,
     "timeout --signal=TERM --kill-after=5s 300s docker pull -q img\n",
     False, "docker pull outside retry_fetch", ()),
    ("pull under sudo", LANE,
     "sudo docker pull -q img\n",
     False, "docker pull outside retry_fetch", ()),
    ("pull under command", LANE,
     "command docker pull -q img\n",
     False, "docker pull outside retry_fetch", ()),
    ("pull in dead function", LANE,
     "dead_pull() {\n    docker pull -q img\n}\n",
     False, "docker pull outside retry_fetch", ()),
    ("call buried in function-spelling def", LANE,
     "function dead_retry {\n"
     "    retry_fetch discover:buried 3 30 300 -- docker pull -q img\n"
     "}\n",
     False, "function set", ("docker pull outside retry_fetch",)),
    ("second apk add", LANE,
     "apk --no-cache add -q curl=8.12.1-r0\n",
     False, "apk add outside retry_fetch", ()),
    ("bare apt install", LANE,
     "apt-get install -y evil\n",
     False, "apt-get install outside retry_fetch", ()),
    ("bare curl", LANE,
     "curl -fsSL https://example.invalid/x -o /tmp/x\n",
     False, "curl fetch outside retry_fetch", ()),
    ("variable verb", LANE,
     "docker $verb -q img\n",
     False, "unresolvable word before the verb", ()),
    ("eval pull", LANE,
     'eval "docker pull -q img"\n',
     False, "opaque delegation via eval", ()),
    ("xargs pull", LANE,
     'printf "%s\\n" img | xargs docker pull -q\n',
     False, "docker pull outside retry_fetch", ()),
    ("grouped image pull", LANE,
     "docker image pull -q img\n",
     False, "docker pull outside retry_fetch", ()),
    ("trap handler pull", LANE,
     "trap 'docker pull -q img' EXIT\n",
     False, "docker pull outside retry_fetch", ()),
    ("find -exec pull", LANE,
     "find /tmp -name x -exec docker pull -q {} \\;\n",
     False, "docker pull outside retry_fetch", ()),
    ("python -m pip", LANE,
     "python3 -m pip install evil\n",
     False, "unpinned opaque code", ()),
    ("new python -c", LANE,
     "python3 -c 'import os'\n",
     False, "unpinned opaque code", ()),
    ("new variable command", LANE,
     '"$NEWSHINY" --version\n',
     False, "pinned variable-command set", ()),
    ("sh -c non-literal body", LANE,
     'sh -c "$SCRIPT"\n',
     False, "non-literal body", ()),
    ("dynamic source", LANE,
     '. "$DYNAMIC_LIB"\n',
     False, "non-literal path", ()),
    ("docker value flag", LANE,
     "docker --log-level debug pull -q img\n",
     False, "docker pull outside retry_fetch", ()),
    ("docker unknown flag", LANE,
     "docker --bogus-flag pull -q img\n",
     False, "unknown flag", ()),
    ("alias definition", LANE,
     'alias pull="docker pull"\n',
     False, "aliases defeat", ()),
    ("varcmd opaque string", LANE,
     '"$LANE14_PYTHON" -c \'import os\'\n',
     False, "unpinned opaque code", ()),
    ("setpriv pull", LANE,
     "setpriv --reuid=65534 docker pull -q img\n",
     False, "docker pull outside retry_fetch", ()),
    ("su opaque", LANE,
     "su nobody -c id\n",
     False, "opaque delegation via su", ()),
    ("compose pull", LANE,
     "docker compose pull\n",
     False, "docker pull outside retry_fetch", ()),
    ("apk update", LANE,
     "apk update\n",
     False, "apk update outside retry_fetch", ()),
    ("apt-get download", LANE,
     "apt-get download foo\n",
     False, "apt-get download outside retry_fetch", ()),
    ("bare wget", LANE,
     "wget -q https://example.invalid/x\n",
     False, "wget fetch outside retry_fetch", ()),
    ("varcmd fetch verb", LANE,
     '"$LANE14_PYTHON" pull\n',
     False, "fetch verb outside retry_fetch", ()),
    ("sh -c literal pull", LANE,
     "sh -c 'docker pull -q img'\n",
     False, "docker pull outside retry_fetch", ()),
    ("verb double-quoted", LANE,
     'docker "pull" -q img\n',
     False, "docker pull outside retry_fetch", ()),
    ("verb single-quoted", LANE,
     "docker 'pull' -q img\n",
     False, "docker pull outside retry_fetch", ()),
    ("command empty-concatenation", LANE,
     'do""cker pull -q img\n',
     False, "docker pull outside retry_fetch", ()),
    ("verb empty-concatenation", LANE,
     'docker pu""ll -q img\n',
     False, "docker pull outside retry_fetch", ()),
    ("command quoted", LANE,
     '"docker" pull -q img\n',
     False, "docker pull outside retry_fetch", ()),
    ("pull as echo data", LANE,
     "echo 'docker pull -q img'\n",
     True, "", ()),
    ("pull as comment", LANE,
     "# docker pull -q img\n",
     True, "", ()),
    ("pull as heredoc data", LANE,
     "cat <<EOF\ndocker pull -q img\nEOF\n",
     True, "", ()),
    ("docker create allowed", LANE,
     "docker create --name x img\n",
     True, "", ()),
    ("apk info allowed", LANE,
     "apk info -v\n",
     True, "", ()),
    ("curl inside retry_fetch", LANE,
     "retry_fetch unit:t 1 0 5 -- curl -fsSL https://example.invalid/x\n",
     True, "", ()),
    ("command -v query", LANE,
     "command -v docker\n",
     True, "", ()),
    ("docker network ls allowed", LANE,
     "docker network ls\n",
     True, "", ()),
    ("lib literal pull", LIB,
     "docker pull -q img\n",
     False, "docker pull outside retry_fetch", ()),
    ("lib second function", LIB,
     "helper_two() {\n    :\n}\n",
     False, "function set", ()),
)


class PlacementLintTests(unittest.TestCase):
    shfmt = None

    @classmethod
    def setUpClass(cls):
        go = shutil.which("go")
        if go is None:
            raise AssertionError(
                "go is required to build the pinned shfmt: refusing to skip")
        cls.work = Path(tempfile.mkdtemp(prefix="placement-lint-"))
        bindir = cls.work / "bin"
        bindir.mkdir()
        version = lint_fetch_placement.SHFMT_VERSION
        module = lint_fetch_placement.SHFMT_MODULE
        if not version.startswith("v"):
            raise AssertionError("shfmt pin lost its v prefix")
        env = {**os.environ, "GOBIN": str(bindir)}
        proc = subprocess.run(
            ["go", "install", f"{module}@{version}"],
            capture_output=True, text=True, env=env, cwd=cls.work,
            timeout=600)
        if proc.returncode != 0:
            raise AssertionError(
                f"go install {module}@{version} failed:\n{proc.stderr}")
        cls.shfmt = str(bindir / "shfmt")
        proc = subprocess.run(
            [cls.shfmt, "--version"], capture_output=True, text=True,
            timeout=120)
        if proc.stdout.strip() != version:
            raise AssertionError(
                f"built shfmt reports {proc.stdout.strip()!r}, want {version}")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.work, ignore_errors=True)

    def overlay(self, target, content):
        """A temp root with target replaced by content (copies, no links)."""
        root = Path(tempfile.mkdtemp(prefix="placement-overlay-"))
        self.addCleanup(shutil.rmtree, root, True)
        for relpath in OVERLAY_FILES:
            path = root / relpath
            path.parent.mkdir(parents=True, exist_ok=True)
            if relpath == target:
                path.write_text(content)
            else:
                shutil.copyfile(ROOT / relpath, path)
        return root

    def run_checker(self, root, *args):
        proc = subprocess.run(
            [sys.executable, "-I", str(CHECKER), "--root", str(root),
             "--shfmt", self.shfmt, *args],
            capture_output=True, text=True, cwd=root, timeout=300)
        return proc.returncode, proc.stdout + proc.stderr

    def mutate_shell(self, target, payload):
        source = (ROOT / target).read_text()
        anchor = LANE_ANCHOR if target == LANE else LIB_ANCHOR
        self.assertEqual(
            source.count(anchor), 1, f"mutant anchor drifted in {target}")
        return source.replace(anchor, anchor + payload, 1)

    def test_shell_battery(self):
        for label, target, payload, want_clean, present, absent in SHELL_CASES:
            with self.subTest(label=label):
                root = self.overlay(target, self.mutate_shell(target, payload))
                code, output = self.run_checker(root, "--file", target)
                if want_clean:
                    self.assertEqual(code, 0, f"{label} flagged:\n{output}")
                    self.assertIn("0 findings", output)
                else:
                    self.assertNotEqual(code, 0, f"{label} survived")
                    self.assertIn(present, output, f"{label}:\n{output}")
                    for missing in absent:
                        self.assertNotIn(missing, output, label)

    def mutate_workflow(self, name, job, edit):
        document = yaml.safe_load(
            (ROOT / ".github" / "workflows" / name).read_text())
        self.assertIn(job, document["jobs"], f"scoped job {job} is gone")
        edit(document["jobs"][job])
        return yaml.dump(document, sort_keys=False)

    def test_dead_wrapper_with_live_quoted_pulls_flagged(self):
        # Devin's exact fix3 shape: pristine retry calls wrapped in a
        # dead branch, real single-attempt pulls in quoted spellings.
        # The lint resolves argv, so all three live pulls fail.
        payload = (
            "if false; then\n"
            "    retry_fetch discover:decoy 3 30 300 -- docker pull -q decoy\n"
            "fi\n"
            'docker "pull" -q live1\n'
            "docker 'pull' -q live2\n"
            'do""cker pull -q live3\n'
        )
        root = self.overlay(LANE, self.mutate_shell(LANE, payload))
        code, output = self.run_checker(root, "--file", LANE)
        self.assertNotEqual(code, 0, f"dead wrapper survived:\n{output}")
        self.assertEqual(output.count("docker pull outside retry_fetch"), 3,
                         output)
        self.assertIn("3 findings", output)

    def test_workflow_bare_apt_flagged(self):
        def edit(job):
            job["steps"].append({"run": "apt-get install -y evil"})
        content = self.mutate_workflow(
            "upgrade-cells.yml", "package-v072", edit)
        root = self.overlay(".github/workflows/upgrade-cells.yml", content)
        code, output = self.run_checker(
            root, "--job",
            ".github/workflows/upgrade-cells.yml:package-v072")
        self.assertNotEqual(code, 0, f"bare workflow apt survived:\n{output}")
        self.assertIn("apt-get install outside retry_fetch", output)

    def test_workflow_function_definition_flagged(self):
        def edit(job):
            job["steps"].append({"run": "evil() {\n  :\n}\n"})
        content = self.mutate_workflow("package-preview.yml", "package", edit)
        root = self.overlay(".github/workflows/package-preview.yml", content)
        code, output = self.run_checker(
            root, "--job", ".github/workflows/package-preview.yml:package")
        self.assertNotEqual(code, 0, f"workflow def survived:\n{output}")
        self.assertIn("defines", output)

    def test_test_job_bare_apt_out_of_scope(self):
        def edit(job):
            job["steps"].append({"run": "apt-get install -y evil"})
        content = self.mutate_workflow(
            "upgrade-cells.yml", "upgrade-checks", edit)
        root = self.overlay(".github/workflows/upgrade-cells.yml", content)
        code, output = self.run_checker(
            root, "--job",
            ".github/workflows/upgrade-cells.yml:package-v072")
        self.assertEqual(code, 0, f"test-cell apt leaked:\n{output}")

    def test_renamed_job_fails_loudly(self):
        document = yaml.safe_load(
            (ROOT / ".github/workflows/upgrade-cells.yml").read_text())
        document["jobs"]["package-v072-renamed"] = \
            document["jobs"].pop("package-v072")
        root = self.overlay(".github/workflows/upgrade-cells.yml",
                             yaml.dump(document, sort_keys=False))
        code, output = self.run_checker(
            root, "--job",
            ".github/workflows/upgrade-cells.yml:package-v072")
        self.assertNotEqual(code, 0, "renamed job survived")
        self.assertIn("gone (renamed?)", output)

    def test_unscoped_job_rejected(self):
        code, output = self.run_checker(ROOT, "--job", "bogus:job")
        self.assertNotEqual(code, 0)
        self.assertIn("outside the scope", output)

    def test_wrong_shfmt_version_rejected(self):
        proc = subprocess.run(
            [sys.executable, "-I", str(CHECKER), "--root", str(ROOT),
             "--shfmt", "/bin/false"],
            capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("want pinned", proc.stdout + proc.stderr)

    def test_full_scope_green(self):
        code, output = self.run_checker(ROOT)
        self.assertEqual(code, 0, f"scope regressed:\n{output}")
        self.assertIn("0 findings", output)
        # A silently emptied scope must not read as green.
        match = re.search(r"(\d+) units, (\d+) calls", output)
        self.assertIsNotNone(match, output)
        self.assertGreaterEqual(int(match.group(1)), 30)
        self.assertGreaterEqual(int(match.group(2)), 400)

    def test_driver_green(self):
        env = {**os.environ, "SHFMT_BIN": self.shfmt}
        proc = subprocess.run(
            ["sh", str(DRIVER)], capture_output=True, text=True,
            env=env, cwd=ROOT, timeout=300)
        self.assertEqual(proc.returncode, 0,
                         f"driver red:\n{proc.stdout}\n{proc.stderr}")
        self.assertIn("0 findings", proc.stdout)


if __name__ == "__main__":
    unittest.main()
