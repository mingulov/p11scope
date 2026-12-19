#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""CI robustness pins: the musl download and the runner apt source.

Class 1, "a pinned musl download with one source or no hash check": the
three workflows that fetch musl-1.2.5.tar.gz (commit 9c63718f5) try
musl.libc.org, then the Debian orig tarball, and check the pinned sha256
on the result. Pinned here per site, in order. Class 2, "apt-get update on
a runner whose image ships a broken packages.microsoft.com source": every
`apt-get ... update` in every workflow run block is preceded, in the same
block, by scripts/ci/apt-disable-ms-source.sh.

Decisions come from the parsed workflow structure (exact site tables) and
the helper's typed `disabled`/`done` records, never free-text matching.
Each check returns a list of problems (empty = healthy); the mutant tests
run it against a deliberately broken copy and require a nonempty list.
"""
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent.parent
APT = "scripts/ci/apt-disable-ms-source.sh"
WORKFLOWS = ".github/workflows"

MUSL_SHA = "a9a118bbe84d8764da0ea0d28b3ab3fae8477fc7e4085d90102b8596fc7c75e4"
MUSL_URLS = ["https://musl.libc.org/releases/musl-1.2.5.tar.gz",
             "https://deb.debian.org/debian/pool/main/m/musl/"
             "musl_1.2.5.orig.tar.gz"]
# Every place a workflow downloads musl: the run step's job, and the
# number of sources in order. (Pinned tarballs on a single GitHub release
# URL -- cargo-about, hadolint, kubeconform -- have no second source.)
MUSL_SITES = {"ci.yml": 1, "package-preview.yml": 1, "upgrade-cells.yml": 1}
# workflow -> number of apt-get update sites (each needs the disabler).
EXPECTED_APT_SITES = {
    "bpf-kernels.yml": 6,
    "ci.yml": 10,
    "container-publish.yml": 1,
    "docker-runtime.yml": 1,
    "kubernetes-runtime.yml": 1,
    "package-preview.yml": 4,
    "privileged-tests.yml": 22,
    "split-proof.yml": 6,
    "upgrade-cells.yml": 3,
}


def run_blocks(root, name):
    data = yaml.safe_load((root / WORKFLOWS / name).read_text())
    out = []
    for job, spec in data["jobs"].items():
        for step in spec.get("steps", []):
            if "run" in step:
                out.append((job, step.get("name", ""), step["run"]))
    return out


def musl_sites(root, name):
    """(urls in order, sha256 checked afterwards) for each musl download."""
    sites = []
    for _job, _step, text in run_blocks(root, name):
        joined = re.sub(r"(\\|\|\|)\n\s*", " ", text)
        for line in joined.split("\n"):
            if "musl-1.2.5.tar.gz" in line and "curl" in line:
                urls = [u for u in re.findall(r"https://\S+", line)
                        if re.search(r"musl[-_]1\.2\.5", u)]
                checks = re.findall(
                    r"echo \"([0-9a-f]{64})  \$tools/musl-1\.2\.5\.tar\.gz\""
                    r" \| sha256sum --check", joined)
                sites.append((urls, checks))
    return sites


def check_workflows(root):
    problems = []
    for name, count in MUSL_SITES.items():
        sites = musl_sites(root, name)
        if len(sites) != count:
            problems.append(f"{name}: {len(sites)} musl downloads != {count}")
        for urls, checks in sites:
            if urls != MUSL_URLS:
                problems.append(f"{name}: musl sources {urls}")
            if checks != [MUSL_SHA]:
                problems.append(f"{name}: musl sha256 checks {checks}")
    for path in sorted((root / WORKFLOWS).glob("*.yml")):
        sites = 0
        for job, _step, text in run_blocks(root, path.name):
            lines = text.split("\n")
            for number, line in enumerate(lines):
                if line.strip().startswith("#"):
                    continue
                match = re.search(r"apt-get\b[^\n]*\bupdate\b", line)
                if not match:
                    continue
                sites += 1
                before = "\n".join(lines[:number]) + "\n" + line[:match.start()]
                ok = any(
                    re.search(r"(^|&&\s*|;\s*)" + re.escape(APT)
                              + r"\s*($|&&|;)", prior)
                    for prior in before.split("\n")
                    if not prior.strip().startswith("#"))
                if not ok:
                    problems.append(
                        f"{path.name}:{job}: apt update without {APT}")
        if sites != EXPECTED_APT_SITES.get(path.name, 0):
            problems.append(f"{path.name}: {sites} apt update sites != "
                            f"{EXPECTED_APT_SITES.get(path.name, 0)}")
    return problems


APT_LIST = "deb [arch=amd64] https://packages.microsoft.com/ubuntu/26.04/prod resolute main\n"
MIXED_SOURCES = (
    "Types: deb\nURIs: https://archive.ubuntu.com/ubuntu\nSuites: resolute\n"
    "Components: main\n\n"
    "Types: deb\nURIs: https://packages.microsoft.com/repos/x\n"
    "Suites: resolute\nComponents: main\n\n"
    "Types: deb\nURIs: https://security.ubuntu.com/ubuntu\nSuites: resolute\n"
    "Components: main\n")


def apt_battery(scripts_root):
    problems = []
    tmp = Path(tempfile.mkdtemp(prefix="apt-ms-"))
    try:
        etc = tmp / "apt"
        (etc / "sources.list.d").mkdir(parents=True)
        (etc / "sources.list").write_text(
            "deb http://archive.ubuntu.com/ubuntu resolute main\n"
            + APT_LIST.rstrip() + "\n")
        (etc / "sources.list.d/microsoft-prod.list").write_text(APT_LIST)
        (etc / "sources.list.d/microsoft.sources").write_text(
            "Types: deb\nURIs: https://packages.microsoft.com/x\n"
            "Suites: resolute\n")
        (etc / "sources.list.d/ubuntu.sources").write_text(MIXED_SOURCES)
        (etc / "sources.list.d/mixed.sources").write_text(MIXED_SOURCES)
        (etc / "sources.list.d/other.list").write_text(
            "deb http://example.org/x main\n")
        env = {"PATH": "/usr/bin:/bin", "P11_APT_DIR": str(etc),
               "P11_APT_SUDO": ""}

        def run():
            proc = subprocess.run(
                ["/bin/sh", str(scripts_root / APT)], env=env,
                capture_output=True, text=True)
            disabled = sorted(
                Path(line.split(" disabled ", 1)[1]).name
                for line in proc.stderr.splitlines() if " disabled " in line)
            done = [line.split()[-1] for line in proc.stderr.splitlines()
                    if line.startswith("apt-disable-ms-source: done ")]
            return proc.returncode, disabled, done

        got = run()
        want = (0, ["microsoft-prod.list", "microsoft.sources",
                    "mixed.sources", "sources.list", "ubuntu.sources"],
                ["5"])
        if got != want:
            problems.append(f"first run {got} != {want}")
        if (etc / "sources.list.d/microsoft-prod.list").exists():
            problems.append("microsoft list file kept")
        if (etc / "sources.list.d/microsoft.sources").exists():
            problems.append("microsoft-only sources file kept")
        left = (etc / "sources.list").read_text()
        if left != "deb http://archive.ubuntu.com/ubuntu resolute main\n":
            problems.append(f"sources.list wrong: {left!r}")
        mixed = (etc / "sources.list.d/mixed.sources").read_text()
        if "microsoft" in mixed or mixed.count("Types: deb") != 2 or \
                "security.ubuntu.com" not in mixed or \
                "archive.ubuntu.com" not in mixed:
            problems.append(f"mixed stanza edit wrong: {mixed!r}")
        if (etc / "sources.list.d/other.list").read_text() != \
                "deb http://example.org/x main\n":
            problems.append("unrelated list changed")
        got = run()
        if got != (0, [], ["0"]):
            problems.append(f"second run not idempotent: {got}")
        # An edit failure must surface as a failing exit status.
        (etc / "sources.list.d/again.list").write_text(APT_LIST)
        env["P11_APT_SUDO"] = "false"
        got = run()
        if got[0] == 0:
            problems.append("failed edit exited 0")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return problems


def copy_tree():
    root = Path(tempfile.mkdtemp(prefix="ci-robust-"))
    target = root / APT
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(ROOT / APT, target)
    shutil.copytree(ROOT / WORKFLOWS, root / WORKFLOWS)
    return root


SCRIPT_MUTANTS = (
    ("mixed stanzas kept", "index($0,host)==0' ;;\n        *)",
     "1' ;;\n        *)"),
    ("list lines kept", "        *) filter='index($0,host)==0' ;;",
     "        *) filter='1' ;;"),
    ("never removes empty files", "        $as_root rm -f -- \"$file\"",
     "        $as_root cp -- \"$tmp\" \"$file\""),
    ("sources.list skipped",
     "for file in \"$apt_dir/sources.list\" ", "for file in "),
    ("sources.list.d lists skipped",
     " \"$apt_dir\"/sources.list.d/*.list", ""),
    ("deb822 files skipped", "    \"$apt_dir\"/sources.list.d/*.sources; do",
     "    ; do"),
    ("edit errors ignored", "set -eu", "set -u"),
    ("host check dropped",
     "    grep -qF -- \"$host\" \"$file\" || return 0\n", ""),
    ("wrong host", "host=packages.microsoft.com", "host=packages.example.com"),
)

# (label, workflow, old, new, mode)
WORKFLOW_MUTANTS = (
    ("apt disabler dropped (one-line site)", "split-proof.yml", "", "",
     "drop-apt-first"),
    ("apt disabler dropped (retry_fetch site)", "upgrade-cells.yml",
     "          " + APT + "\n          retry_fetch setup:apt-update",
     "          retry_fetch setup:apt-update", None),
    ("apt disabler dropped (snapshot site)", "package-preview.yml",
     "          " + APT + "\n          retry_fetch setup:clang-snapshot-update",
     "          retry_fetch setup:clang-snapshot-update", None),
    ("apt disabler dropped (multi-line site)", "kubernetes-runtime.yml",
     "          " + APT + "\n          sudo -n apt-get update",
     "          sudo -n apt-get update", None),
    ("musl mirror dropped", "ci.yml",
     " ||\n            curl -fsSL --retry 3 -o \"$tools/musl-1.2.5.tar.gz\" \\\n"
     "            " + MUSL_URLS[1], "", None),
    ("musl sha changed", "package-preview.yml", MUSL_SHA, "0" * 64, None),
    ("musl sha check dropped", "upgrade-cells.yml",
     "          echo \"" + MUSL_SHA + "  $tools/musl-1.2.5.tar.gz\" | sha256sum --check\n",
     "", None),
    ("musl sources reversed", "ci.yml", MUSL_URLS[0], "https://example.invalid/m", None),
)


def apply_mutant(root, workflow, old, new, mode):
    path = root / WORKFLOWS / workflow
    text = path.read_text()
    if mode == "drop-apt-first":
        marker = APT + " && "
        assert marker in text
        text = text.replace(marker, "", 1)
    else:
        assert text.count(old) >= 1, f"mutant anchor drifted: {old[:50]!r}"
        text = text.replace(old, new, 1)
    path.write_text(text)


class CiRobustnessTests(unittest.TestCase):
    def test_workflows_healthy(self):
        self.assertEqual(check_workflows(ROOT), [])

    def test_apt_helper_battery(self):
        self.assertEqual(apt_battery(ROOT), [])

    def test_helper_is_executable_posix(self):
        path = ROOT / APT
        self.assertTrue(os.access(path, os.X_OK))
        self.assertTrue(path.read_text().startswith("#!/bin/sh\n"))
        self.assertEqual(subprocess.run(["/bin/sh", "-n", str(path)]).returncode, 0)

    def test_script_mutants_are_killed(self):
        for label, old, new in SCRIPT_MUTANTS:
            with self.subTest(label=label):
                root = copy_tree()
                self.addCleanup(shutil.rmtree, root, True)
                path = root / APT
                text = path.read_text()
                self.assertEqual(text.count(old), 1, f"anchor drifted: {label}")
                path.write_text(text.replace(old, new, 1))
                self.assertNotEqual(apt_battery(root), [],
                                    f"mutant survived: {label}")

    def test_workflow_mutants_are_killed(self):
        for label, workflow, old, new, mode in WORKFLOW_MUTANTS:
            with self.subTest(label=label):
                root = copy_tree()
                self.addCleanup(shutil.rmtree, root, True)
                apply_mutant(root, workflow, old, new, mode)
                self.assertNotEqual(check_workflows(root), [],
                                    f"mutant survived: {label}")


if __name__ == "__main__":
    unittest.main()
