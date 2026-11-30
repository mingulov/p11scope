#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Permanent container-image cell: argument contract and preflight exits.

Runs scripts/matrix/verify-container-image.sh against stub tools in a fake
repo root with a hermetic PATH: no docker daemon, sudo, SoftHSM, BTF or
privileged run needed. Proves misuse exits 2 with a usage line, a missing
prerequisite exits 77, and the lane keeps its oracle and refusal markers.
The legs themselves (exact counts, attribution, refusals) are proven by
real runs of the script, not here.
"""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ENTRY = ROOT / "scripts/matrix/verify-container-image.sh"


def write_executable(path, text):
    path.write_text(text)
    path.chmod(0o755)


class ContainerImageCellTests(unittest.TestCase):
    maxDiff = 4096

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="p11scope-container-image-cell-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        # Fake repo root with a copy of the lane and the helpers it sources.
        self.fake = self.base / "fake"
        (self.fake / "scripts/matrix").mkdir(parents=True)
        shutil.copy2(ENTRY, self.fake / "scripts/matrix/verify-container-image.sh")
        for helper in ("scripts/lib.sh", "scripts/matrix/matrix-lib.sh",
                       "scripts/cleanup-traps.sh"):
            shutil.copy2(ROOT / helper, self.fake / helper)
        self.entry = self.fake / "scripts/matrix/verify-container-image.sh"
        # Hermetic tools: stubs plus symlinks to the coreutils the
        # argument and preflight paths reach. Nothing else on PATH, so a
        # removed stub is genuinely missing (no /usr/bin leak-through).
        self.tools = self.base / "tools"
        self.tools.mkdir()
        self.stub_texts = {}
        self.write_stub("docker", "#!/bin/sh\nexit 0\n")
        self.write_stub("gcc", "#!/bin/sh\nexit 0\n")
        self.write_stub("python3", "#!/bin/sh\nexit 0\n")
        self.write_stub("file", "#!/bin/sh\nexit 0\n")
        self.write_stub("softhsm2-util", "#!/bin/sh\nexit 0\n")
        self.write_stub("sudo", '#!/bin/sh\n[ "${1-}" = "-n" ] && shift\nexec "$@"\n')
        self.write_stub("gnutimeout", '#!/bin/sh\necho "timeout (GNU coreutils) 9.0"\nexit 0\n')
        for name in ("dirname", "mkdir", "head", "id", "true", "rm", "cat", "date",
                     "ln", "chmod", "mktemp", "grep"):
            target = shutil.which(name)
            self.assertIsNotNone(target, f"host lacks coreutil {name}")
            (self.tools / name).symlink_to(target)
        # Preflight hook files (must exist).
        self.module = self.base / "libsofthsm2.so"
        self.module.write_text("stub")
        self.btf = self.base / "vmlinux"
        self.btf.write_text("BTF")
        self.cgroup = self.base / "cgroup.controllers"
        self.cgroup.write_text("pids")
        # A fake observer binary (executable file is enough for arg checks;
        # the static-content gate runs later, in setup).
        self.observer = self.base / "p11scope"
        write_executable(self.observer, "#!/bin/sh\nexit 0\n")
        self.outdir = self.base / "out"
        self.bash = shutil.which("bash")
        self.assertIsNotNone(self.bash, "host lacks bash")
        self.tmp = self.base / "tmp"
        self.tmp.mkdir()
        self.env = os.environ.copy()
        self.env.update({
            "PATH": str(self.tools),
            "TMPDIR": str(self.tmp),
            "P11SCOPE_CONTAINER_IMAGE_MODULE": str(self.module),
            "P11SCOPE_CONTAINER_IMAGE_BTF": str(self.btf),
            "P11SCOPE_CONTAINER_IMAGE_CGROUP": str(self.cgroup),
        })

    def write_stub(self, name, text):
        write_executable(self.tools / name, text)
        self.stub_texts[name] = text

    def run_cell(self, *args, remove=(), env=None):
        for name in remove:
            (self.tools / name).unlink(missing_ok=True)
        merged = dict(self.env)
        merged.update(env or {})
        try:
            return subprocess.run(
                [self.bash, str(self.entry), *args], env=merged,
                text=True, capture_output=True, timeout=60)
        finally:
            for name in remove:
                if name in self.stub_texts:
                    write_executable(self.tools / name, self.stub_texts[name])

    def test_no_args_is_a_usage_error(self):
        result = self.run_cell()
        self.assertEqual(result.returncode, 2)
        self.assertIn("usage:", result.stderr)

    def test_help_exits_zero(self):
        result = self.run_cell("--help")
        self.assertEqual(result.returncode, 0)
        self.assertIn("usage:", result.stdout)

    def test_both_modes_are_refused(self):
        result = self.run_cell("--observer-bin", str(self.observer),
                               "--image", "img:tag", "--out", str(self.outdir))
        self.assertEqual(result.returncode, 2)
        self.assertIn("usage:", result.stderr)

    def test_neither_mode_is_refused(self):
        result = self.run_cell("--out", str(self.outdir))
        self.assertEqual(result.returncode, 2)
        self.assertIn("usage:", result.stderr)

    def test_missing_out_is_refused(self):
        result = self.run_cell("--image", "img:tag")
        self.assertEqual(result.returncode, 2)
        self.assertIn("usage:", result.stderr)

    def test_unknown_flag_is_refused(self):
        result = self.run_cell("--image", "img:tag", "--out", str(self.outdir),
                               "--vng", "v6.12.111")
        self.assertEqual(result.returncode, 2)
        self.assertIn("usage:", result.stderr)

    def test_relative_observer_bin_is_refused(self):
        result = self.run_cell("--observer-bin", "relative/p11scope",
                               "--out", str(self.outdir))
        self.assertEqual(result.returncode, 2)
        self.assertIn("usage:", result.stderr)

    def test_missing_or_unusable_observer_bin_is_refused(self):
        missing = self.run_cell("--observer-bin", str(self.base / "absent"),
                                "--out", str(self.outdir))
        self.assertEqual(missing.returncode, 2)
        plain = self.base / "plain"
        plain.write_text("not executable")
        unusable = self.run_cell("--observer-bin", str(plain),
                                 "--out", str(self.outdir))
        self.assertEqual(unusable.returncode, 2)

    def test_empty_image_is_refused(self):
        result = self.run_cell("--image", "", "--out", str(self.outdir))
        self.assertEqual(result.returncode, 2)
        self.assertIn("usage:", result.stderr)

    def test_root_caller_is_refused(self):
        # Unlink first: writing through the symlink would hit /usr/bin/id.
        (self.tools / "id").unlink()
        self.write_stub("id", "#!/bin/sh\necho 0\n")
        result = self.run_cell("--image", "img:tag", "--out", str(self.outdir))
        self.assertEqual(result.returncode, 2)

    def test_missing_tool_is_a_setup_failure(self):
        for tool in ("docker", "gcc", "python3", "file", "softhsm2-util", "sudo"):
            with self.subTest(tool=tool):
                result = self.run_cell("--image", "img:tag",
                                       "--out", str(self.outdir),
                                       remove=(tool,))
                self.assertEqual(result.returncode, 77, tool)
                self.assertIn(tool, result.stderr)

    def test_sudo_without_a_password_is_a_setup_failure(self):
        self.write_stub("sudo", "#!/bin/sh\nexit 1\n")
        result = self.run_cell("--image", "img:tag", "--out", str(self.outdir))
        self.assertEqual(result.returncode, 77)

    def test_docker_daemon_down_is_a_setup_failure(self):
        self.write_stub("docker", '#!/bin/sh\n[ "$1" = info ] && exit 1\nexit 0\n')
        result = self.run_cell("--image", "img:tag", "--out", str(self.outdir))
        self.assertEqual(result.returncode, 77)

    def test_sudo_docker_fallback_reaches_setup(self):
        # Direct `docker info` fails but the sudo path succeeds (the fedora
        # layout): preflight passes and the run reaches the setup static
        # gate, which the stub `file` output cannot satisfy.
        self.write_stub("docker", '#!/bin/sh\n[ "$1" = info ] && exit 1\nexit 0\n')
        self.write_stub("sudo", '#!/bin/sh\n[ "${1-}" = "-n" ] && shift\n'
                                '[ "$2" = info ] && exit 0\nexec "$@"\n')
        result = self.run_cell("--observer-bin", str(self.observer),
                               "--out", str(self.outdir))
        self.assertEqual(result.returncode, 2)
        self.assertIn("not static-pie", result.stderr)

    def test_no_gnu_timeout_is_a_setup_failure(self):
        self.write_stub("timeout", '#!/bin/sh\necho "timeout (uutils coreutils) 0.8.0"\nexit 0\n')
        result = self.run_cell("--image", "img:tag", "--out", str(self.outdir),
                               remove=("gnutimeout",))
        self.assertEqual(result.returncode, 77)

    def test_missing_btf_or_cgroup_is_a_setup_failure(self):
        for hook in ("P11SCOPE_CONTAINER_IMAGE_BTF", "P11SCOPE_CONTAINER_IMAGE_CGROUP"):
            with self.subTest(hook=hook):
                result = self.run_cell("--image", "img:tag",
                                       "--out", str(self.outdir),
                                       env={hook: str(self.base / "absent")})
                self.assertEqual(result.returncode, 77, hook)

    def test_missing_softhsm_is_a_setup_failure(self):
        result = self.run_cell("--image", "img:tag", "--out", str(self.outdir),
                               env={"P11SCOPE_CONTAINER_IMAGE_MODULE": str(self.base / "absent")})
        self.assertEqual(result.returncode, 77)

    def test_container_leg_classifies_before_its_exact_oracle(self):
        # clean-metrics stays 2.6-calibrated: the container leg must prove
        # its victim is 2.6-shaped before running it, and both exact legs
        # must surface the classified table in their result rows.
        text = ENTRY.read_text()
        for marker in ('classify_provider_tables "$OUT/container.json"',
                       "TABLE_CLASS_CONTAINER",
                       "TABLE_CLASS_HOST"):
            with self.subTest(marker=marker):
                self.assertIn(marker, text)

    def test_lane_keeps_its_oracle_and_refusal_markers(self):
        text = ENTRY.read_text()
        for marker in ("--network=none", "--network none", "host-exact", "container-exact",
                       "refusal-pidns", "refusal-cap", "recovery-var-tmp",
                       "--tmpfs /tmp:rw,nosuid,nodev,size=128k",
                       "/var/tmp/p11scope-recovered-0",
                       "pid-namespace-mismatch: refusing --pid",
                       "cannot identify process mount namespace: Permission denied",
                       "check-capture-evidence.py clean-metrics",
                       "check-count-multiset.py",
                       "apparmor=unconfined"):
            with self.subTest(marker=marker):
                self.assertIn(marker, text)

    def test_reclaim_before_read_opens_a_root_written_tree(self):
        # Harness regression: `podman cp` lands 0700 root:root, and the
        # recovery leg listed the tree before reclaiming it, so iterdir
        # died with Permission denied. Unprivileged equivalent of another
        # uid's 0700: a 0000 self-owned tree, unlistable and unreadable
        # without the reclaim. Exercises the real reclaim_root_output
        # from lib.sh with a recording sudo stub: without the reclaim the
        # listing fails; with it the tree lists and reads, via u+rwX plus
        # recursive chown (the live sm1 rerun proves the real chown half
        # against actual root-owned output).
        self.assertNotEqual(os.geteuid(), 0, "run the suite unprivileged")
        rec = self.base / "recovered"
        rec.mkdir()
        (rec / "report.json").write_text('{"ok": true}')
        os.chmod(rec / "report.json", 0o000)
        os.chmod(rec, 0o000)
        with self.assertRaises(PermissionError):
            list(rec.iterdir())
        bindir = self.base / "reclaim-bin"
        bindir.mkdir()
        calls = self.base / "sudo-calls.log"
        write_executable(
            bindir / "sudo",
            '#!/bin/sh\necho "sudo $*" >>"$FAKE_CALLS"\n'
            '[ "${1-}" = "-n" ] && shift\nexec "$@"\n')
        env = os.environ.copy()
        env.update({"PATH": str(bindir) + os.pathsep + env["PATH"],
                    "FAKE_CALLS": str(calls)})
        lib = self.fake / "scripts/lib.sh"
        result = subprocess.run(
            [self.bash, "-c", '. "$1"; reclaim_root_output "$2"',
             "_", str(lib), str(rec)],
            env=env, text=True, capture_output=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            [path.name for path in rec.iterdir()], ["report.json"])
        self.assertEqual((rec / "report.json").read_text(), '{"ok": true}')
        logged = calls.read_text().splitlines()
        identity = f"{os.getuid()}:{os.getgid()}"
        chmod_call = f"sudo -n chmod -R u+rwX {rec}"
        chown_call = f"sudo -n chown -R {identity} {rec}"
        self.assertIn(chmod_call, logged)
        self.assertIn(chown_call, logged)
        # chmod first: the recursive walk must traverse mode-locked trees.
        self.assertLess(logged.index(chmod_call), logged.index(chown_call))

    def test_every_leg_reclaims_root_written_output_before_reading_it(self):
        # The site table: every `docker cp` output is root-owned through
        # the sudo shim, so each leg's reclaim must precede its first read.
        text = ENTRY.read_text()
        sites = [
            ("host-exact",
             'reclaim_root_output "$OUT/host.json"',
             'check-count-multiset.py "$OUT/host.json"'),
            ("five-cap-exact",
             'reclaim_root_output "$OUT/host-five.json"',
             'check-count-multiset.py "$OUT/host-five.json"'),
            ("container-exact",
             'reclaim_root_output "$OUT/container.json"',
             'classify_provider_tables "$OUT/container.json"'),
            ("recovery-var-tmp",
             'reclaim_root_output "$OUT/recovered-image"',
             ".iterdir()"),
        ]
        for leg, reclaim, read in sites:
            with self.subTest(leg=leg):
                self.assertEqual(text.count(reclaim), 1, reclaim)
                self.assertEqual(text.count(read), 1, read)
                self.assertLess(text.index(reclaim), text.index(read),
                                f"{leg} reads before reclaiming")
        # The refusal legs and the recovery primary expect no report: their
        # cp targets are never read, only the cp failure is asserted.
        for target in ("$OUT/ref-pidns.json", "$OUT/ref-cap.json",
                       "$OUT/recovery-primary.json"):
            with self.subTest(target=target):
                readers = [line for line in text.splitlines()
                           if target in line and "docker cp" not in line]
                self.assertEqual(readers, [])

    def test_observer_build_pulls_every_pinned_base(self):
        # The release Dockerfile runs FROM scratch with one digest-pinned
        # busybox stage; the cell must pull each unique digest-pinned base
        # and never try to pull scratch. Runs the real script copy up to
        # the pull (truncated there: the legs need a daemon) with stub
        # docker/file and real coreutils.
        (self.fake / "deploy").mkdir()
        shutil.copy2(ROOT / "deploy/Dockerfile.observer-release",
                     self.fake / "deploy/Dockerfile.observer-release")
        shutil.copy2(ROOT / "LICENSE", self.fake / "LICENSE")
        (self.fake / "LICENSES").mkdir()
        for text in (ROOT / "LICENSES").glob("*.txt"):
            shutil.copy2(text, self.fake / "LICENSES" / text.name)
        shutil.copy2(ROOT / "scripts/k8s-profile-entry.sh",
                     self.fake / "scripts/k8s-profile-entry.sh")
        anchor = 'OBS_IMAGE="p11scope-container-observer:$RUN_ID"'
        script = self.entry.read_text()
        self.assertEqual(script.count(anchor), 1, "the pull seam moved")
        self.entry.write_text(script.replace(
            anchor, "exit 0 # TRUNCATED BY TEST at the pull seam\n" + anchor))
        for name in ("sha256sum", "cp", "tar", "gzip", "cut", "tee", "sed",
                     "awk", "sort", "xargs", "timeout"):
            target = shutil.which(name)
            self.assertIsNotNone(target, f"host lacks coreutil {name}")
            (self.tools / name).symlink_to(target)
        # Any host timeout runs the pull here: the stub exits at once, so
        # the GNU-vs-uutils stop-forwarding difference never manifests.
        self.write_stub("file", "#!/bin/sh\necho 'static-pie linked'\n")
        calls = self.base / "docker-calls.log"
        self.write_stub("docker", "#!/bin/sh\necho \"docker $*\" >>\"$FAKE_CALLS\"\nexit 0\n")
        result = self.run_cell("--observer-bin", str(self.observer),
                               "--out", str(self.outdir),
                               env={"FAKE_CALLS": str(calls)})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        bases = {line.split()[1] for line in
                 (ROOT / "deploy/Dockerfile.observer-release").read_text().splitlines()
                 if line.startswith("FROM ")}
        pinned = {base for base in bases if base != "scratch"}
        self.assertEqual(bases, pinned | {"scratch"},
                         "the runtime stage runs FROM scratch")
        self.assertEqual(len(pinned), 1, "the stages share one pinned base besides scratch")
        pulls = [line for line in calls.read_text().splitlines()
                 if line.startswith("docker pull ")]
        self.assertEqual(pulls, [f"docker pull {pinned.pop()}"],
                         "each unique pinned base is pulled exactly once; scratch is never pulled")

    def test_observer_build_uses_the_release_dockerfile_from_a_tarball(self):
        # The cell qualifies the exact release recipe: --observer-bin packs
        # its binary into a tarball and builds deploy/Dockerfile.observer-release
        # with TARBALL_SHA256, so the Dockerfile verification, extraction and
        # license/notice/RELEASE install run on every cell.
        text = ENTRY.read_text()
        for marker in ("deploy/Dockerfile.observer-release",
                       "TARBALL_SHA256",
                       "--build-arg"):
            with self.subTest(marker=marker):
                self.assertIn(marker, text)


if __name__ == "__main__":
    unittest.main()
