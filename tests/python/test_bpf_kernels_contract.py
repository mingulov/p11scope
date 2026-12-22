#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Contract for the bpf-kernels trial workflow.

The trial copies its toolchain setup from ci.yml's tests job, and the
hosted_pipeline_* contract tests read ci.yml only, so a toolchain bump
could leave bpf-kernels.yml behind with no test noticing. These tests
pin the two-way agreement instead of the values: whatever ci.yml pins
for bpf-linker, the nightly and release toolchains, clang and the
actions revisions, bpf-kernels.yml must carry the same. They also pin
that every matrix kernel has a checked-in vng download sums file, and
no unknown sums file escapes review. Historical 5.15 sums remain pinned.
Rocky vendor kernels (rocky-<distro>-<kver> includes) pin their RPMs
the same way in tests/fixtures/rocky-kernel-sha256sums/ instead.

Run: python3 -I tests/python/test_bpf_kernels_contract.py -v
"""

import importlib.util
import json
import re
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
CI_YML = ROOT / ".github" / "workflows" / "ci.yml"
BPF_YML = ROOT / ".github" / "workflows" / "bpf-kernels.yml"
RELEASE_RUST_VERSION = ROOT / ".release-rust-version"
SUMS_DIR = ROOT / "tests" / "fixtures" / "vng-kernel-sha256sums"
ROCKY_SUMS_DIR = ROOT / "tests" / "fixtures" / "rocky-kernel-sha256sums"
RC_VECTORS = ROOT / "tests" / "fixtures" / "rc-match-vectors.json"

SUMS_LINE = re.compile(r"^[0-9a-f]{64}  (\S+)$")
DEB_NAME = re.compile(r"^linux-(image-unsigned|modules)-[^-]+-.*_amd64\.deb$")


def check_bpf_linker(ci_text, bpf_text):
    """CI_TOOL_BPF_LINKER is defined once in each file, with equal values."""
    problems = []
    values = {}
    for name, text in (("ci.yml", ci_text), ("bpf-kernels.yml", bpf_text)):
        found = re.findall(r"^\s*CI_TOOL_BPF_LINKER:\s*\"?([^\"\s]+)\"?",
                           text, re.M)
        if not found:
            problems.append(f"{name} defines no CI_TOOL_BPF_LINKER")
        else:
            values[name] = found[0]
            if len(set(found)) > 1:
                problems.append(f"{name} defines CI_TOOL_BPF_LINKER twice: "
                                f"{sorted(set(found))}")
    if len(values) == 2 and values["ci.yml"] != values["bpf-kernels.yml"]:
        problems.append("CI_TOOL_BPF_LINKER drifted: ci.yml "
                        f"{values['ci.yml']} vs bpf-kernels.yml "
                        f"{values['bpf-kernels.yml']}")
    return problems


def check_nightly(ci_text, bpf_text):
    """Both files name the same nightly toolchain(s), and at least one."""
    problems = []
    ci = set(re.findall(r"nightly-(\d{4}-\d{2}-\d{2})", ci_text))
    bpf = set(re.findall(r"nightly-(\d{4}-\d{2}-\d{2})", bpf_text))
    if not ci:
        problems.append("ci.yml names no nightly toolchain")
    if not bpf:
        problems.append("bpf-kernels.yml names no nightly toolchain")
    elif ci and bpf != ci:
        problems.append(f"nightly drifted: ci.yml {sorted(ci)} vs "
                        f"bpf-kernels.yml {sorted(bpf)}")
    return problems


def check_release_toolchain(bpf_text, release_version):
    """bpf-kernels.yml tracks the release compiler through the version
    file, never a hardcoded literal."""
    problems = []
    if release_version and release_version in bpf_text:
        problems.append("bpf-kernels.yml hardcodes the release toolchain "
                        f"{release_version}; use $(cat .release-rust-version)")
    if "cat .release-rust-version" not in bpf_text:
        problems.append("bpf-kernels.yml no longer reads "
                        ".release-rust-version")
    return problems


def check_clang(ci_text, bpf_text):
    """Both files name the same clang major version(s), and at least one."""
    problems = []
    ci = set(re.findall(r"clang-(\d+)", ci_text))
    bpf = set(re.findall(r"clang-(\d+)", bpf_text))
    if not ci:
        problems.append("ci.yml names no clang version")
    if not bpf:
        problems.append("bpf-kernels.yml names no clang version")
    elif ci and bpf != ci:
        problems.append(f"clang drifted: ci.yml {sorted(ci)} vs "
                        f"bpf-kernels.yml {sorted(bpf)}")
    return problems


def check_action_pins(ci_text, bpf_text):
    """Every actions pin in bpf-kernels.yml is a full 40-hex SHA already
    used in ci.yml, so no new action revision enters unreviewed."""
    problems = []
    uses = re.findall(r"^\s*(?:-\s+)?uses:\s+(\S+)", bpf_text, re.M)
    if not uses:
        return ["bpf-kernels.yml has no uses: lines"]
    for pinned in uses:
        if "@" not in pinned:
            problems.append(f"unpinned action: {pinned}")
            continue
        repo, sha = pinned.rsplit("@", 1)
        if not re.fullmatch(r"[0-9a-f]{40}", sha):
            problems.append(f"action pin is not a full SHA: {pinned}")
        elif f"{repo}@{sha}" not in ci_text:
            problems.append(f"action pin not in ci.yml: {pinned}")
    return problems


def matrix_kernels(bpf_text):
    """The bpf-load-kernels matrix values, e.g. ['v5.15.221', ...]."""
    match = re.search(r"kernel:\s*\[(.*?)\]", bpf_text)
    if not match:
        return []
    return [kernel.strip() for kernel in match.group(1).split(",")
            if kernel.strip()]


def gate1_kernels(bpf_text):
    """The bpf-load-gate1-kernels matrix values.

    The gate-0 pin reads the first kernel list only, so a cell dropped
    from the gate-1 job alone would pass it; this reads the gate-1
    job's own matrix instead.
    """
    match = re.search(r"gate1-kernel-checks:.*?matrix:\n\s+kernel: \[(.*?)\]",
                      bpf_text, re.S)
    if not match:
        return []
    return [kernel.strip() for kernel in match.group(1).split(",")
            if kernel.strip()]


def deb_matches_kernel(deb, kernel):
    """True when a vng deb filename belongs to a matrix kernel tag.

    A final release without a patch number (v7.4) ships X.Y.0 debs
    with no rc marker. Stable tags match by substring (v7.3.1 ships 7.3.1 debs).
    Release candidates ship the dotted triplet instead (v7.4-rc1 ships
    7.4.0-070400rc1 debs), so the triplet prefix plus the same rc
    marker must match, never another rc number (mirrors
    scripts/bpf-guest-release.sh). Every marker occurrence is
    examined, like the shell glob: the name matches when any
    occurrence carries no digit tail. Shared vectors in
    tests/fixtures/rc-match-vectors.json pin the agreement."""
    numeric = kernel[1:] if kernel.startswith("v") else kernel
    if re.fullmatch(r"[0-9]+\.[0-9]+", numeric):
        return (re.search(rf"(?<![0-9.]){re.escape(numeric)}\.0-", deb)
                is not None and re.search(r"rc[0-9]", deb) is None)
    if numeric in deb:
        return True
    base, sep, tag = numeric.partition("-rc")
    if not sep or not tag.isdigit():
        return False
    at = deb.find(f"{base}.0-")
    if at < 0:
        return False
    marker = f"rc{tag}"
    pos = deb.find(marker, at)
    while pos >= 0:
        tail = deb[pos + len(marker):pos + len(marker) + 1]
        if tail == "" or not tail.isdigit():
            return True
        pos = deb.find(marker, pos + 1)
    return False


def rocky_kver(kernel):
    """The bare kver of a rocky-<distro>-<kver> tag, or None."""
    match = re.fullmatch(r"rocky-[0-9]+\.[0-9]+-([0-9].*\.x86_64)", kernel)
    return match.group(1) if match else None


def check_kernel_sums(bpf_text, sums_dir, other_kernels=()):
    """Every matrix kernel has a well-formed sums file; no sums file
    names an unknown kernel; historical 5.15 checksums are retained.
    Rocky includes (rocky: true) pin their exact three RPMs in the
    rocky sums directory instead of the deb directory."""
    problems = []
    kernels = matrix_kernels(bpf_text)
    kernels += re.findall(r"- kernel: (v[0-9.]+)\n\s+refusal_control: true", bpf_text)
    if not kernels:
        return ["bpf-kernels.yml names no matrix kernels"]
    for kernel in kernels:
        path = sums_dir / f"{kernel}.sums"
        if not path.is_file():
            problems.append(f"missing sums file: {path.name}")
            continue
        seen = set()
        for number, line in enumerate(
                path.read_text(encoding="utf-8").splitlines(), 1):
            match = SUMS_LINE.match(line)
            if not match:
                problems.append(f"{path.name}:{number}: not a sha256sum "
                                "line")
                continue
            deb = match.group(1)
            if "/" in deb or deb in seen:
                problems.append(f"{path.name}:{number}: bad or repeated "
                                f"name {deb!r}")
                continue
            seen.add(deb)
            if "headers" in deb or not DEB_NAME.match(deb) \
                    or not deb_matches_kernel(deb, kernel):
                problems.append(f"{path.name}:{number}: not a vng deb of "
                                f"{kernel}: {deb!r}")
        if not seen:
            problems.append(f"{path.name}: no deb sums recorded")
    if sums_dir.is_dir():
        known = set(kernels) | set(other_kernels)
        extra = sorted(path.name for path in sums_dir.glob("*.sums")
                       if path.stem not in known and path.stem != "v5.15.221")
        for name in extra:
            problems.append(f"sums file outside the matrix: {name}")
    problems.extend(check_rocky_sums(
        bpf_text, ROCKY_SUMS_DIR,
        [kernel for kernel in other_kernels if rocky_kver(kernel)]))
    return problems


def check_rocky_sums(bpf_text, rocky_dir, other_rocky=()):
    """Every Rocky matrix kernel pins exactly its three RPMs
    (kernel-core, kernel-modules-core, kernel-modules for its kver);
    no rocky sums file names an unknown kernel."""
    problems = []
    includes = re.findall(r"- kernel: (rocky-[^\s]+)\n\s+rocky: true", bpf_text)
    for kernel in includes:
        kver = rocky_kver(kernel)
        if kver is None:
            problems.append(f"not a Rocky x86_64 matrix tag: {kernel}")
            continue
        path = rocky_dir / f"{kernel}.sums"
        if not path.is_file():
            problems.append(f"missing rocky sums file: {path.name}")
            continue
        seen = set()
        for number, line in enumerate(
                path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            match = SUMS_LINE.match(line)
            if not match:
                problems.append(f"{path.name}:{number}: not a sha256sum "
                                "line")
                continue
            rpm = match.group(1)
            if "/" in rpm or rpm in seen:
                problems.append(f"{path.name}:{number}: bad or repeated "
                                f"name {rpm!r}")
                continue
            seen.add(rpm)
        want = {f"kernel-core-{kver}.rpm",
                f"kernel-modules-core-{kver}.rpm",
                f"kernel-modules-{kver}.rpm"}
        if seen != want:
            problems.append(f"{path.name}: want exactly the three RPMs "
                            f"of {kver}, found {sorted(seen)}")
    if rocky_dir.is_dir():
        known = set(includes) | set(other_rocky)
        extra = sorted(path.name for path in rocky_dir.glob("*.sums")
                       if path.stem not in known)
        for name in extra:
            problems.append(f"rocky sums file outside the matrix: {name}")
    return problems


def check_companion_pins(bpf_text):
    """The default build's companion selection is pinned once and every
    consumer reads the pin: both object-gate proof steps assert the
    build emitted exactly the pinned selection (counter objects and
    production journal present or exactly absent), and the counter and
    journal load legs run the matching load proof or exact-refusal
    control. A silent build-side companion change fails the build
    step instead of flipping the legs."""
    problems = []
    pins = {}
    for name in ("BPF_EXPECT_COUNTER_OBJECTS", "BPF_EXPECT_JOURNAL"):
        found = re.findall(rf"^\s*{name}:\s*\"?([01])\"?\s*$",
                           bpf_text, re.M)
        if not found:
            problems.append(f"bpf-kernels.yml defines no {name}")
        else:
            pins[name] = found[0]
            if len(found) > 1:
                problems.append(f"bpf-kernels.yml defines {name} twice: "
                                f"{found}")
    for step in ("Prove the default object carries no gate",
                 "Prove the gate-1 object carries the gate"):
        body = step_body(bpf_text, step)
        if body is None:
            problems.append(f"bpf-kernels.yml lost the {step} step")
            continue
        for name in ("BPF_EXPECT_COUNTER_OBJECTS", "BPF_EXPECT_JOURNAL"):
            if name not in body:
                problems.append(f"{step} does not read {name}")
    if '--expect-counter-objects "$BPF_EXPECT_COUNTER_OBJECTS"' not in bpf_text:
        problems.append("no counter leg passes --expect-counter-objects "
                        "from BPF_EXPECT_COUNTER_OBJECTS")
    if '--expect-journal "$BPF_EXPECT_JOURNAL"' not in bpf_text:
        problems.append("no journal leg passes --expect-journal "
                        "from BPF_EXPECT_JOURNAL")
    refusal = step_body(
        bpf_text,
        "Check each stock pre-Multi host falls back or refuses without "
        "side effects")
    if refusal is None:
        problems.append("bpf-kernels.yml lost the pre-Multi refusal step")
    elif '--expect-counter-objects "$BPF_EXPECT_COUNTER_OBJECTS"' not in refusal:
        problems.append("the pre-Multi refusal control does not pass "
                        "--expect-counter-objects from "
                        "BPF_EXPECT_COUNTER_OBJECTS")
    return problems


def step_body(bpf_text, step_name):
    """The shell body of one `- name:` step, or None when absent."""
    prefix = f"- name: {step_name}\n"
    start = bpf_text.find(prefix)
    if start < 0:
        return None
    rest = bpf_text[start:]
    match = re.search(r"\n      - ", rest[len(prefix):])
    if not match:
        return rest
    return rest[:len(prefix) + match.start()]


def journal_driver_text():
    """The journal load driver: the shell script plus the typed verdict
    helper it calls for every verdict (scripts/journal-load-verdict.py
    owns the refusal grammar and the absent-arm loads gate)."""
    return ((ROOT / "scripts/check-bpf-load-journal.sh").read_text()
            + (ROOT / "scripts/journal-load-verdict.py").read_text())


def check_driver_absence_flag(driver_text, flag, refusal, loads_gate,
                              name):
    """A load driver honors an explicit companion-absence expectation:
    it parses the flag, pins the exact documented refusal for the
    omitted build, and gates on zero loads in the absent arm."""
    problems = []
    if flag not in driver_text:
        problems.append(f"{name} parses no {flag} option")
    if refusal not in driver_text:
        problems.append(f"{name} never requires the exact refusal "
                        f"{refusal!r}")
    if loads_gate not in driver_text:
        problems.append(f"{name} never gates the absent arm on "
                        f"{loads_gate!r}")
    return problems


def check_no_tag_triggers(text):
    """Tag pushes trigger nothing; every branch push and PR still does.

    Release tags ride the same commit a branch push already ran
    (RELEASING.md pushes main and the tag together), so a tag run only
    duplicates the matrix on an identical SHA. GitHub runs nothing for
    an undefined ref type, so the push block must allow every branch
    explicitly next to tags-ignore; tags-ignore alone stops branch
    pushes too. Returns a problem list, like the other check_* helpers.
    """
    problems = []
    push = re.search(r"^  push:\n((?:    .*\n)+)", text, re.M)
    if not push:
        return ["no indented push: trigger block"]
    block = push.group(1)
    branches = re.search(r"^    branches:\n((?:      .*\n)+)", block, re.M)
    if not branches or "'**'" not in branches.group(1):
        problems.append("push: does not run every branch push")
    ignored = re.search(r"^    tags-ignore:\n((?:      .*\n)+)",
                        block, re.M)
    if not ignored or "'**'" not in ignored.group(1):
        problems.append("push: does not ignore tags")
    if re.search(r"^    tags:", block, re.M):
        problems.append("push: allows tag pushes")
    if "\n  pull_request:\n" not in text:
        problems.append("pull_request trigger missing")
    return problems


def check_journal_key_sizes(bpf_text):
    """Every gate-1 journal leg loads the length pair.

    tests/bpf-verifier-budgets.json carries journal-gate1 length cells
    for every matrix kernel, and the report fails budgeted-but-missing
    roots, so each CI journal leg must pass --key-sizes to the driver:
    without it the length programs never load and their cells fail as
    missing from probe rows. Returns a problem list, like the other
    check_* helpers.
    """
    joined = re.sub(r"\\\n\s*", " ", bpf_text)
    calls = [match.group(0) for match in re.finditer(
        r"scripts/check-bpf-load-journal\.sh\b[^\n]*", joined)]
    if not calls:
        return ["bpf-kernels.yml never invokes check-bpf-load-journal.sh"]
    problems = []
    for call in calls:
        if "journal-gate1" not in call:
            continue
        if "--key-sizes 1" not in call and "--key-sizes=1" not in call:
            problems.append("gate-1 journal leg never passes --key-sizes "
                            "1, so the budgeted length pair never loads")
    return problems


class BpfKernelsContractTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(CI_YML.is_file(), "ci.yml is missing")
        self.assertTrue(BPF_YML.is_file(), "bpf-kernels.yml is missing")
        self.ci = CI_YML.read_text(encoding="utf-8")
        self.bpf = BPF_YML.read_text(encoding="utf-8")

    def test_bpf_linker_matches_ci(self):
        self.assertEqual([], check_bpf_linker(self.ci, self.bpf))

    def test_nightly_matches_ci(self):
        self.assertEqual([], check_nightly(self.ci, self.bpf))

    def test_release_toolchain_comes_from_the_version_file(self):
        release = RELEASE_RUST_VERSION.read_text(
            encoding="utf-8").strip()
        self.assertTrue(release, ".release-rust-version is empty")
        self.assertEqual([], check_release_toolchain(self.bpf, release))

    def test_clang_matches_ci(self):
        self.assertEqual([], check_clang(self.ci, self.bpf))

    def test_action_pins_are_in_ci(self):
        self.assertEqual([], check_action_pins(self.ci, self.bpf))

    def test_kernel_sums_cover_the_matrix(self):
        # privileged-tests.yml's public-cli guests share the sums directory.
        priv = (ROOT / ".github" / "workflows" / "privileged-tests.yml").read_text(encoding="utf-8")
        match = re.search(r"kernel:\s*\[host,([^\]]*)\]", priv)
        others = [k.strip() for k in match.group(1).split(",")] if match else []
        self.assertTrue(others, "privileged-tests.yml names no guest kernels")
        self.assertEqual([], check_kernel_sums(self.bpf, SUMS_DIR, others))

    def test_deb_names_match_stable_and_rc_tags(self):
        # The same shared vectors the shell release_ok runs (multi-marker
        # inputs included): both matchers must agree on every one. Each
        # release is wrapped in a realistic vng deb filename; the version
        # half keeps the same markers, so a multi-marker release stays
        # multi-marker in the deb.
        vectors = json.loads(RC_VECTORS.read_text(encoding="ascii"))
        self.assertTrue(vectors, "rc-match-vectors.json names no vectors")
        for vector in vectors:
            with self.subTest(vector=vector):
                release = vector["release"]
                version = (release[:-len("-generic")]
                           if release.endswith("-generic") else release)
                deb = (f"linux-image-unsigned-{release}_{version}."
                       "202611012313_amd64.deb")
                self.assertEqual(deb_matches_kernel(deb, vector["tag"]),
                                 vector["expected"])

    def test_active_positives_and_combined_stock_refusals_are_separate(self):
        self.assertEqual(matrix_kernels(self.bpf),
                         ["v6.6.157", "v6.12.111", "v6.18.58", "v7.3.1",
                          "v7.4"])
        controls = re.findall(r"- kernel: (v[0-9.]+)\n\s+refusal_control: true", self.bpf)
        self.assertEqual(controls, ["v6.1.188", "v5.15.221"])
        self.assertEqual(self.bpf.count("scripts/check-multi-host-refusal.py"), 1)
        self.assertIn("if: matrix.refusal_control != true", self.bpf)
        self.assertIn("if: matrix.refusal_control == true", self.bpf)

    def test_rocky_leg_is_pinned_and_routed(self):
        # The Rocky vendor kernel rides as a flagged matrix include
        # (never the mainline list): its RPMs pin by sha256 in the
        # rocky sums directory, the fetch step lays them out through
        # vng-rocky-kernel.sh, and the run step gates budgetless
        # until verifier rows are recorded for it.
        includes = re.findall(r"- kernel: (rocky-[^\s]+)\n\s+rocky: true",
                              self.bpf)
        self.assertEqual(includes,
                         ["rocky-9.9-5.14.0-741.29.1.el9_9.x86_64"])
        self.assertTrue(
            (ROCKY_SUMS_DIR / (includes[0] + ".sums")).is_file(),
            "missing rocky sums file")
        self.assertIn("if: matrix.rocky != true", self.bpf)
        self.assertIn("if: matrix.rocky == true", self.bpf)
        self.assertIn(
            'scripts/ci/vng-rocky-kernel.sh fetch "${{ matrix.kernel }}"',
            self.bpf)
        self.assertIn("budgets_args=(--budgets none --counter-budgets none)",
                      self.bpf)
        # virtiofsd serves the rocky guest rootfs (no 9p in 5.14).
        self.assertIn("cpio kmod rpm virtiofsd", self.bpf)

    def test_gate1_matrix_pins_the_newest_mainline_cell(self):
        expected = ["v6.6.157", "v6.12.111", "v6.18.58", "v7.3.1",
                    "v7.4"]
        self.assertEqual(gate1_kernels(self.bpf), expected)
        # Negative control: dropping the cell from the gate-1 job
        # alone must change what this pin reads, while the gate-0 pin
        # still sees all five (it reads the first list only).
        match = re.search(r"gate1-kernel-checks:.*?kernel: \[(.*?)\]",
                          self.bpf, re.S)
        self.assertTrue(match, "bpf-load-gate1-kernels names no matrix")
        dropped = (self.bpf[:match.start(1)]
                   + match.group(1).replace(", v7.4", "")
                   + self.bpf[match.end(1):])
        self.assertEqual(gate1_kernels(dropped), expected[:-1])
        self.assertEqual(matrix_kernels(dropped), expected)

    def test_tag_pushes_trigger_nothing(self):
        self.assertEqual([], check_no_tag_triggers(self.bpf))
        self.assertEqual([], check_no_tag_triggers(self.ci))

    def test_trigger_check_catches_branch_and_tag_regressions(self):
        base = ("on:\n  push:\n    branches:\n      - '**'\n"
                "    tags-ignore:\n      - '**'\n  pull_request:\n")
        self.assertEqual([], check_no_tag_triggers(base))
        dropped_branches = base.replace("    branches:\n      - '**'\n",
                                        "")
        self.assertIn("push: does not run every branch push",
                      check_no_tag_triggers(dropped_branches))
        restricted = base.replace("      - '**'\n", "      - 'main'\n", 1)
        self.assertIn("push: does not run every branch push",
                      check_no_tag_triggers(restricted))
        dropped_ignore = base.replace("    tags-ignore:\n      - '**'\n",
                                      "")
        self.assertIn("push: does not ignore tags",
                      check_no_tag_triggers(dropped_ignore))
        allowed_tags = base.replace("    tags-ignore:\n",
                                    "    tags:\n      - '**'\n"
                                    "    tags-ignore:\n")
        self.assertIn("push: allows tag pushes",
                      check_no_tag_triggers(allowed_tags))
        dropped_pr = base.replace("  pull_request:\n", "")
        self.assertIn("pull_request trigger missing",
                      check_no_tag_triggers(dropped_pr))

    def test_lib_cells_run_in_66_and_612_guests(self):
        match = re.search(r"lib-kernel-cells:.*?matrix:\n\s+kernel: \[(.*?)\]",
                          self.bpf, re.S)
        self.assertTrue(match, "lib-cells-kernels names no matrix kernels")
        kernels = [kernel.strip() for kernel in match.group(1).split(",")]
        self.assertEqual(kernels, ["v6.6.157", "v6.12.111"])
        self.assertEqual(self.bpf.count("scripts/ci/lib-cells-vng.sh"), 2)
        job = self.bpf[match.start():self.bpf.index("bpf-load-host:")]
        self.assertIn("gcc", job)

    def test_lib_cells_job_installs_the_provider_toolchain(self):
        # The guest shares the runner rootfs, so the provider cells see
        # only what this job installs: SoftHSM plus the p11-kit headers
        # the privileged test shards install.
        match = re.search(r"lib-kernel-cells:.*?matrix:\n\s+kernel: \[(.*?)\]",
                          self.bpf, re.S)
        self.assertTrue(match, "lib-cells-kernels names no matrix kernels")
        job = self.bpf[match.start():self.bpf.index("bpf-load-host:")]
        for package in ("softhsm2", "libp11-kit-dev"):
            with self.subTest(package=package):
                self.assertIn(package, job)

    def test_only_515_runs_the_denial_cell_for_its_denied_branch(self):
        branches = re.findall(r"- kernel: (v[0-9.]+)\n\s+refusal_control: true\n(?:\s+#.*\n)*\s+denial_branch: (\w+)",
                              self.bpf)
        self.assertEqual(branches, [("v5.15.221", "denied")])
        self.assertIn("--denial \"${{ matrix.denial_branch }}\"", self.bpf)

    def test_full_runs_use_isolated_concurrency_groups(self):
        expected = (
            "concurrency:\n"
            "  group: bpf-kernels-${{ github.event_name == 'push' && "
            "startsWith(github.ref, 'refs/heads/dev/v') && "
            "format('work-{0}', github.ref) || format('run-{0}', github.run_id) }}\n"
            "  cancel-in-progress: ${{ github.event_name == 'push' && "
            "startsWith(github.ref, 'refs/heads/dev/v') }}\n"
        )
        self.assertEqual(self.bpf.count(expected), 1)
        self.assertEqual(self.bpf.count("concurrency:"), 1)

    def test_positive_load_commands_request_multi(self):
        driver = (ROOT / "scripts/check-bpf-load-kernels.sh").read_text()
        self.assertIn("inventory --system --capture native --attach-backend multi", driver)
        # The keymeta Task 7 info programs load only under the
        # provider-info opt-in; without it their budget rows FAIL as
        # missing, so the inventory leg must carry the flag.
        self.assertIn("--identity-backend userspace --provider-info", driver)
        self.assertIn("--attach-backend multi --counter-mode $MODE", driver)
        self.assertIn("--prearm-module /bin/true --attach-backend multi", driver)
        self.assertNotIn("v5.15.*|v6.1.*)", driver)

    def test_witness_gate_legs_probe_through_cgroup_scope(self):
        # p11_pw_migrate loads only for --cgroup (spec section 4.4), so
        # both witness legs must probe through the production cgroup
        # path: a --system probe loads no migrate, which the budgeted
        # guest leg and the host leg FAIL as a missing root.
        driver = (ROOT / "scripts/check-bpf-load-kernels.sh").read_text()
        self.assertIn("--cgroup /sys/fs/cgroup --prearm-module /bin/true", driver)
        self.assertNotIn("--system --prearm-module", driver)
        self.assertIn("--cgroup /sys/fs/cgroup --prearm-module /bin/true", self.bpf)
        self.assertNotIn("--system --prearm-module", self.bpf)
        budgets = json.loads((ROOT / "tests/bpf-verifier-budgets.json").read_text(
            encoding="ascii"))
        self.assertIn("prearm-witness/p11_pw_migrate", budgets["programs"])

    def test_host_leg_fails_when_a_budgeted_program_is_not_loaded(self):
        job = self.bpf[self.bpf.index("bpf-load-host:"):]
        for name in ("detailed", "prearm-witness"):
            call = f"bpf-load-report.py --object {name} --kernel host"
            self.assertIn(call, job)
            self.assertIn("--budgets tests/bpf-verifier-budgets.json",
                          job[job.index(call):job.index(call) + 200])
        spec = importlib.util.spec_from_file_location(
            "bpf_load_report", ROOT / "scripts/bpf-load-report.py")
        report = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(report)
        budgets = report.read_budgets(ROOT / "tests/bpf-verifier-budgets.json")
        for name in ("detailed", "prearm-witness"):
            rows = report.evaluate([], "host", budgets, name)
            self.assertTrue(rows, f"no host budget for {name}")
            self.assertEqual({"FAIL"}, {row["status"] for row in rows})

    def test_companion_selection_is_pinned_once_and_read_everywhere(self):
        self.assertEqual([], check_companion_pins(self.bpf))

    def test_companion_pin_check_catches_a_dropped_leg(self):
        # Negative control: a leg that stops reading the pin must fail
        # the check while the pinned definition stays put.
        dropped = self.bpf.replace(
            '--expect-counter-objects "$BPF_EXPECT_COUNTER_OBJECTS"',
            '--expect-counter-objects 1')
        self.assertNotEqual(dropped, self.bpf)
        self.assertIn("no counter leg passes --expect-counter-objects "
                      "from BPF_EXPECT_COUNTER_OBJECTS",
                      check_companion_pins(dropped))

    def test_counter_legs_honor_an_absence_expectation(self):
        driver = (ROOT / "scripts/check-bpf-load-kernels.sh").read_text()
        self.assertEqual(
            [], check_driver_absence_flag(
                driver, "--expect-counter-objects",
                "counter-mode-unavailable-in-build: "
                "this build omits counter objects",
                "refused counter-mode-unavailable-in-build; "
                "no counter loads",
                "check-bpf-load-kernels.sh"))
        # The absent arm is a control on the same command, never a
        # hollowed leg: the positive counter command stays put.
        self.assertIn("--attach-backend multi --counter-mode $MODE",
                      driver)

    def test_counter_absence_check_catches_a_dropped_gate(self):
        driver = (ROOT / "scripts/check-bpf-load-kernels.sh").read_text()
        dropped = driver.replace(
            "refused counter-mode-unavailable-in-build; no counter loads",
            "counter leg passed")
        self.assertNotEqual(dropped, driver)
        self.assertIn("check-bpf-load-kernels.sh never gates the absent "
                      "arm on 'refused counter-mode-unavailable-in-build; "
                      "no counter loads'",
                      check_driver_absence_flag(
                          dropped, "--expect-counter-objects",
                          "counter-mode-unavailable-in-build: "
                          "this build omits counter objects",
                          "refused counter-mode-unavailable-in-build; "
                          "no counter loads",
                          "check-bpf-load-kernels.sh"))

    def test_journal_legs_honor_an_absence_expectation(self):
        driver = journal_driver_text()
        self.assertEqual(
            [], check_driver_absence_flag(
                driver, "--expect-journal",
                "journal-pair-unavailable-in-build: this build omits "
                "the production journal object",
                "refused journal-pair-unavailable-in-build; "
                "no journal loads",
                "check-bpf-load-journal.sh"))

    def test_journal_absence_check_catches_a_dropped_gate(self):
        driver = journal_driver_text()
        dropped = driver.replace(
            "refused journal-pair-unavailable-in-build; no journal loads",
            "journal leg passed")
        self.assertNotEqual(dropped, driver)
        self.assertIn("check-bpf-load-journal.sh never gates the absent "
                      "arm on 'refused journal-pair-unavailable-in-build; "
                      "no journal loads'",
                      check_driver_absence_flag(
                          dropped, "--expect-journal",
                          "journal-pair-unavailable-in-build: this build "
                          "omits the production journal object",
                          "refused journal-pair-unavailable-in-build; "
                          "no journal loads",
                          "check-bpf-load-journal.sh"))

    def test_premulti_control_honors_an_absence_expectation(self):
        driver = (ROOT / "scripts/check-multi-host-refusal.py").read_text()
        self.assertEqual(
            [], check_driver_absence_flag(
                driver, "--expect-counter-objects",
                "counter-mode-unavailable-in-build: "
                "this build omits counter objects",
                "missing counter-mode omission refusal",
                "check-multi-host-refusal.py"))

    def test_premulti_absence_check_catches_a_dropped_gate(self):
        driver = (ROOT / "scripts/check-multi-host-refusal.py").read_text()
        dropped = driver.replace("missing counter-mode omission refusal",
                                 "counter case passed")
        self.assertNotEqual(dropped, driver)
        self.assertIn("check-multi-host-refusal.py never gates the "
                      "absent arm on 'missing counter-mode omission "
                      "refusal'",
                      check_driver_absence_flag(
                          dropped, "--expect-counter-objects",
                          "counter-mode-unavailable-in-build: "
                          "this build omits counter objects",
                          "missing counter-mode omission refusal",
                          "check-multi-host-refusal.py"))

    def test_gate1_journal_leg_loads_the_length_pair(self):
        self.assertEqual([], check_journal_key_sizes(self.bpf))

    def test_journal_key_sizes_check_catches_a_dropped_flag(self):
        dropped = self.bpf.replace("--key-sizes 1", "--key-sizes 0")
        self.assertNotEqual(dropped, self.bpf)
        self.assertIn("gate-1 journal leg never passes --key-sizes 1, "
                      "so the budgeted length pair never loads",
                      check_journal_key_sizes(dropped))


if __name__ == "__main__":
    unittest.main()
