#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Public packages must preserve tested bytes and exclude private evidence."""

import contextlib
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path, PurePosixPath
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "lib"))
import splitsources
RELEASE_RUST = (ROOT / ".release-rust-version").read_text(encoding="utf-8").strip()
SPEC = importlib.util.spec_from_file_location("package_release", ROOT / "scripts/package-release.py")
PACKAGE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PACKAGE)
UPGRADE_SPEC = importlib.util.spec_from_file_location(
    "upgrade_build_packages", ROOT / "scripts/upgrade-build-packages.py")
UPGRADE_BUILD = importlib.util.module_from_spec(UPGRADE_SPEC)
UPGRADE_SPEC.loader.exec_module(UPGRADE_BUILD)


def digest(data):
    return hashlib.sha256(data).hexdigest()


class PackageReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="release-package-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "source"
        self.root.mkdir()
        self.originals = {"third-party/archives/aya-0.14.0.crate": b"pinned upstream archive"}
        self.inputs = {
            "Cargo.toml": b'[package]\nname="p11scope"\nversion="0.1.0"\nlicense="GPL-3.0-or-later"\n',
            "crates/discover/Cargo.toml": b'[package]\nname="p11scope-discover"\nversion="0.1.0"\nlicense="GPL-3.0-or-later"\n',
            "crates/ebpf/Cargo.toml": b'[package]\nname="p11scope-ebpf"\nversion="0.0.0"\nlicense="GPL-2.0-only"\n',
            "crates/ebpf-common/Cargo.toml": b'[package]\nname="p11scope-ebpf-common"\nversion="0.0.0"\nlicense="GPL-2.0-or-later"\n',
            "LICENSE": b"project license\n",
            "COPYRIGHT": b"project copyright notice\n",
            "LICENSES/GPL-2.0-only.txt": b"BPF license\n",
            "LICENSES/GPL-2.0-or-later.txt": b"shared code license\n",
            "third-party/sources.json": json.dumps({"packages": [{
                "name": "aya", "version": "0.14.0",
                "archive_sha256": digest(b"pinned upstream archive"),
            }]}).encode(),
        }
        self.recipe = {
            "schema_version": 1,
            "files": {"llvm-license.txt": {"sha256": digest(b"upstream license"), "url": "https://example.test/license"}},
            "musl": [{"sha256": digest(b"musl source"), "version": "1.2.3"},
                     {"sha256": digest(b"helper musl source"), "version": "1.2.5"}],
            "native_runtime": {"revision": "fixture LLVM revision"},
            "toolchains": [{
                "name": name, "rustc_verbose_version": f"fixture {name}",
                "files": [{"payload": f"licenses/rust-{name}/COPYRIGHT-library.html", "sha256": digest(b"Rust notice")}],
            } for name in (RELEASE_RUST, "nightly-2026-05-20")],
        }
        self.inputs["third-party/licenses/sources.json"] = json.dumps(self.recipe).encode()
        self.inputs[".release-rust-version"] = (RELEASE_RUST + "\n").encode()
        for name, data in self.inputs.items():
            target = self.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        self.git("init", "-q")
        self.git("add", ".")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "-qm", "fixture source")
        self.head = self.git("rev-parse", "HEAD").decode().strip()
        self.tree = self.git("rev-parse", "HEAD^{tree}").decode().strip()
        self.receipt = self.base / "receipt"
        self.dist = self.receipt / "work/dist"
        self.dist.mkdir(parents=True)
        (self.receipt / "artifacts").mkdir()
        self.ledger = self.receipt / "artifacts/release-artifacts.sha256"
        self.hashes = {}
        for name in PACKAGE.ARTIFACTS:
            data = (b"\x7fELFobserver" if name == "p11scope" else
                    b"\x7fELFmusl-helper" if name.endswith("-musl") else b"\x7fELFglibc-helper")
            (self.dist / name).write_bytes(data)
            (self.dist / name).chmod(0o600)
            self.hashes[name] = digest(data)
        self.ledger.write_text("".join(f"{self.hashes[name]}  {name}\n" for name in sorted(self.hashes)))
        (self.receipt / "status").write_text("0\n")
        self.facts = (
            f"head\t{self.head}\ntree\t{self.tree}\n"
            f"release_artifacts_sha256\t{digest(self.ledger.read_bytes())}\n"
            "checker_status\t0\nterminal_status\t0\n"
            "capture_mode\tfull\n"
            "clang_18_version\tUbuntu clang version 18.1.8 (fixture)\n"
            "cwd\t/private/host/path\nsecret\tPRIVATE-CAPTURE-CANARY\n"
        )
        (self.receipt / "facts.log").write_text(self.facts)
        (self.receipt / "artifacts/capture.json").write_text("PRIVATE-CAPTURE-CANARY")
        self.notices = self.base / "notices"
        self.notices.mkdir()
        payload = {
            "NOTICES.md": b"fixture dependency notices\n",
            "licenses/dependency.txt": b"dependency license",
            "licenses/upstream/llvm-license.txt": b"upstream license",
            "licenses/musl-1.2.3-source.tar.gz": b"musl source",
            "licenses/musl-1.2.5-source.tar.gz": b"helper musl source",
            "licenses/p11scope-GPL-3.0-or-later.txt": self.inputs["LICENSE"],
        }
        for name in ("GPL-2.0-only", "GPL-2.0-or-later"):
            payload[f"licenses/p11scope-{name}.txt"] = self.inputs[f"LICENSES/{name}.txt"]
        for item in self.recipe["toolchains"]:
            payload[item["files"][0]["payload"]] = b"Rust notice"
        for name, data in payload.items():
            path = self.notices / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        self.notice_manifest = {
            "schema_version": 1, "head": self.head, "tree": self.tree,
            "cargo_about_version": "0.9.2",
            "files": {name: digest(data) for name, data in payload.items()},
            "recipe_sha256": digest(self.inputs["third-party/licenses/sources.json"]),
            "upstream_inputs": self.recipe["files"], "musl": self.recipe["musl"],
            "native_runtime": self.recipe["native_runtime"],
            "toolchains": [{"name": p["name"], "rustc_verbose_version": p["rustc_verbose_version"]}
                           for p in self.recipe["toolchains"]],
            "graphs": {name: {
                "packages": [{"id": name}],
                "notices": [
                    {"file": "licenses/dependency.txt", "text_sha256": digest(b"dependency license"),
                     "packages": [name], "license": "MIT" if name == "host" else "Apache-2.0"},
                ] + ([
                    {"file": "licenses/dependency.txt", "text_sha256": digest(b"dependency license"),
                     "packages": [name], "license": "MIT OR BSD-3-Clause"},
                ] if name == "host" else []),
                "original_license_files": [{"file": "licenses/dependency.txt", "sha256": digest(b"dependency license"), "package": name}],
            } for name in ("host", "bpf")},
        }
        self.write_notice_manifest()
        self.source = self.base / "source.tar.gz"
        self.write_source()
        self.output = self.base / "release"

    def git(self, *args):
        # No auto maintenance: git >= 2.47 runs it detached after a
        # commit, and its lock files race the temp-dir cleanup.
        return subprocess.check_output(
            ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", *args],
            cwd=self.root, stderr=subprocess.DEVNULL)

    def write_notice_manifest(self):
        (self.notices / "notices.json").write_text(json.dumps(self.notice_manifest))

    def write_source(self, altered=None, extra=None):
        entries = []
        content = dict(self.inputs)
        if altered:
            content.update(altered)
        for name, data in content.items():
            entries.append({"path": name, "kind": "file", "mode": "0644",
                            "size": len(data), "sha256": digest(data)})
        archives = [{"path": name, "size": len(data), "sha256": digest(data)}
                    for name, data in self.originals.items()]
        manifest = {"schema_version": 1, "revision": self.head,
                    "source_entries": entries, "archives": archives}
        content.update(self.originals)
        content[".p11scope-source-export.json"] = json.dumps(manifest).encode()
        if extra:
            content.update(extra)
        with tarfile.open(self.source, "w:gz") as archive:
            for name, data in content.items():
                member = tarfile.TarInfo("p11scope-source/" + name)
                member.mode = 0o644
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))

    def package(self, output=None):
        return PACKAGE.package(self.root, self.receipt, self.notices, self.source, output or self.output)

    def refused(self, text):
        with self.assertRaisesRegex((ValueError, OSError), text):
            self.package()
        self.assertFalse(self.output.exists())

    def test_packages_are_deterministic_executable_and_public_only(self):
        self.package()
        second = self.base / "release-again"
        self.package(second)
        expected = {
            "p11scope-0.1.0-x86_64-linux-musl.tar.gz",
            "p11scope-discover-0.1.0-x86_64-linux-gnu.tar.gz",
            "p11scope-discover-0.1.0-x86_64-linux-musl.tar.gz",
            "p11scope-0.1.0-source.tar.gz",
            "p11scope_0.1.0_amd64.deb", "p11scope-0.1.0-1.x86_64.rpm",
            "RELEASE.json", "SHA256SUMS",
        }
        self.assertEqual({p.name for p in self.output.iterdir()}, expected)
        release_bytes = (self.output / "RELEASE.json").read_bytes()
        release = json.loads(release_bytes)
        self.assertEqual(release["p11scope_features"], [])
        self.assertIn("FULL", release["scope"])
        self.assertIn("object-attribute capture enabled", release["scope"])
        self.assertIn("Multi-capable Linux x86-64 host", release["scope"])
        self.assertIn("Offline/helper commands", release["scope"])
        packages = release["packages"]
        self.assertEqual(packages["deb"]["file"], "p11scope_0.1.0_amd64.deb")
        self.assertEqual(packages["rpm"]["file"], "p11scope-0.1.0-1.x86_64.rpm")
        self.assertEqual(packages["deb"]["sha256"],
                         digest((self.output / "p11scope_0.1.0_amd64.deb").read_bytes()))
        self.assertEqual(packages["rpm"]["sha256"],
                         digest((self.output / "p11scope-0.1.0-1.x86_64.rpm").read_bytes()))
        for path in self.output.iterdir():
            self.assertEqual(path.read_bytes(), (second / path.name).read_bytes())
        checksums = (self.output / "SHA256SUMS").read_text()
        for name in sorted(expected - {"SHA256SUMS"}):
            self.assertIn(f"{digest((self.output / name).read_bytes())}  {name}\n", checksums)
        for name in sorted(expected):
            if not name.endswith(".tar.gz") or name.endswith("-source.tar.gz"):
                continue
            with tarfile.open(self.output / name) as archive:
                embedded_release = archive.extractfile(name[:-7] + "/RELEASE.json").read()
                self.assertEqual(embedded_release, release_bytes)
                self.assertEqual(json.loads(embedded_release)["p11scope_features"], [])
                binary_name = "p11scope-discover" if "discover" in name else "p11scope"
                binary = archive.getmember(name[:-7] + "/" + binary_name)
                self.assertEqual(binary.mode, 0o755)
                artifact = ("p11scope-discover-musl" if "discover" in name and "musl" in name else
                            "p11scope-discover-glibc" if "discover" in name else "p11scope")
                self.assertEqual(archive.extractfile(binary).read(), (self.dist / artifact).read_bytes())
                self.assertTrue(any(m.name.endswith("/LICENSE") for m in archive))
                self.assertTrue(any(m.name.endswith("/COPYRIGHT") for m in archive))
                self.assertTrue(any(m.name.endswith("/notices/NOTICES.md") for m in archive))
                for member in archive:
                    if member.isfile():
                        data = archive.extractfile(member).read()
                        self.assertNotIn(b"PRIVATE-CAPTURE-CANARY", data)
                        self.assertNotIn(b"/private/host/path", data)
        self.assertEqual((self.dist / "p11scope").stat().st_mode & 0o777, 0o600)

    def test_system_packages_carry_same_bytes_without_scripts_or_privilege(self):
        self.package()
        deb = self.output / "p11scope_0.1.0_amd64.deb"
        rpm = self.output / "p11scope-0.1.0-1.x86_64.rpm"
        release = json.loads((self.output / "RELEASE.json").read_bytes())
        docs = [*PACKAGE.LICENSES, "notices/notices.json",
                *(f"notices/{name}" for name in self.notice_manifest["files"]),
                "RELEASE.json", "copyright"]
        # DEB data: same observer and glibc helper bytes, docs under
        # /usr/share/doc/p11scope, no set-id bits, no private bytes.
        deb_root = self.base / "deb-root"
        deb_root.mkdir()
        subprocess.run(["dpkg-deb", "-x", str(deb), str(deb_root)],
                       check=True, capture_output=True, timeout=30)
        self.assertEqual((deb_root / "usr/bin/p11scope").read_bytes(),
                         (self.dist / "p11scope").read_bytes())
        self.assertEqual((deb_root / "usr/bin/p11scope-discover").read_bytes(),
                         (self.dist / "p11scope-discover-glibc").read_bytes())
        self.assertEqual((deb_root / "usr/bin/p11scope").stat().st_mode & 0o7777, 0o755)
        self.assertEqual((deb_root / "usr/bin/p11scope-discover").stat().st_mode & 0o7777, 0o755)
        deb_docs = deb_root / "usr/share/doc/p11scope"
        self.assertTrue((deb_docs / "LICENSE").is_file())
        self.assertTrue((deb_docs / "notices/NOTICES.md").is_file())
        embedded = json.loads((deb_docs / "RELEASE.json").read_bytes())
        self.assertNotIn("packages", embedded)
        self.assertEqual({k: v for k, v in release.items() if k != "packages"}, embedded)
        for path in deb_root.rglob("*"):
            if path.is_symlink():
                self.fail(f"system package contains a symlink: {path}")
            if path.is_file():
                self.assertEqual(path.stat().st_mode & 0o6000, 0,
                                 f"set-id bit on {path.relative_to(deb_root)}")
                data = path.read_bytes()
                self.assertNotIn(b"PRIVATE-CAPTURE-CANARY", data)
                self.assertNotIn(b"/private/host/path", data)
        # DEB control: expected identity, no maintainer scripts.
        deb_control = self.base / "deb-control"
        deb_control.mkdir()
        subprocess.run(["dpkg-deb", "-e", str(deb), str(deb_control)],
                       check=True, capture_output=True, timeout=30)
        control = (deb_control / "control").read_text()
        self.assertIn("Package: p11scope\n", control)
        self.assertIn("Version: 0.1.0\n", control)
        self.assertIn("Architecture: amd64\n", control)
        self.assertIn("FULL", control)
        for script in ("preinst", "postinst", "prerm", "postrm", "config", "triggers"):
            self.assertFalse((deb_control / script).exists(),
                             f"maintainer script must be absent: {script}")
        listing = subprocess.run(["dpkg-deb", "-c", str(deb)], check=True,
                                 capture_output=True, text=True, timeout=30).stdout
        self.assertIn("./usr/bin/p11scope\n", listing)
        self.assertIn("./usr/bin/p11scope-discover\n", listing)
        # Exact data set: any stray payload (a service unit, cron file,
        # ...) fails here, not just maintainer scripts.
        expected_data = {"./usr/bin/p11scope", "./usr/bin/p11scope-discover"}
        expected_data.update(f"./usr/share/doc/p11scope/{name}" for name in docs)
        expected_dirs = {"./"}
        for path in expected_data:
            parts = path.split("/")
            for end in range(2, len(parts)):
                expected_dirs.add("/".join(parts[:end]) + "/")
        self.assertEqual(sorted(line.split()[-1] for line in listing.splitlines()),
                         sorted(expected_data | expected_dirs))
        # No file capabilities: the data tar carries no xattr records and
        # no non-file members.
        fsys = subprocess.run(["dpkg-deb", "--fsys-tarfile", str(deb)], check=True,
                              capture_output=True, timeout=30).stdout
        with tarfile.open(fileobj=io.BytesIO(fsys)) as archive:
            members = list(archive)
        self.assertEqual({member.name for member in members},
                         expected_data | {"." if name == "./" else name[:-1] for name in expected_dirs})
        for member in members:
            self.assertTrue(member.isdir() or member.isfile(),
                            f"unexpected member type: {member.name}")
            self.assertEqual([key for key in member.pax_headers
                              if key.startswith("SCHILY.xattr.")], [],
                             f"xattr record on {member.name}")
        # RPM queries (no root needed): same bytes by digest, same docs,
        # no scriptlets, no set-id modes.
        entries = {}
        query = subprocess.run(
            ["rpm", "-qp", "--qf", "[%{FILENAMES}|%{FILEDIGESTS}|%{FILEMODES:octal}\n]", str(rpm)],
            check=True, capture_output=True, text=True, timeout=30).stdout
        for line in query.splitlines():
            name, file_digest, mode = line.split("|")
            entries[name] = (file_digest, int(mode, 8))
        self.assertEqual(entries["/usr/bin/p11scope"][0], digest((self.dist / "p11scope").read_bytes()))
        self.assertEqual(entries["/usr/bin/p11scope-discover"][0],
                         digest((self.dist / "p11scope-discover-glibc").read_bytes()))
        self.assertEqual(entries["/usr/bin/p11scope"][1] & 0o7777, 0o755)
        self.assertEqual(entries["/usr/bin/p11scope-discover"][1] & 0o7777, 0o755)
        pre_public = (json.dumps({k: v for k, v in release.items() if k != "packages"},
                                 sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode()
        self.assertEqual(entries["/usr/share/doc/p11scope/RELEASE.json"][0], digest(pre_public))
        self.assertEqual(entries["/usr/share/doc/p11scope/LICENSE"][0],
                         digest((self.root / "LICENSE").read_bytes()))
        for name, (_, mode) in entries.items():
            self.assertEqual(mode & 0o6000, 0, f"set-id bit on {name}")
        scripts = subprocess.run(["rpm", "-qp", "--scripts", str(rpm)], check=True,
                                 capture_output=True, text=True, timeout=30).stdout
        self.assertNotIn("preinstall", scripts)
        self.assertNotIn("postinstall", scripts)
        self.assertNotIn("preuninstall", scripts)
        self.assertNotIn("postuninstall", scripts)
        identity = subprocess.run(
            ["rpm", "-qp", "--qf", "%{NAME} %{VERSION} %{RELEASE} %{ARCH}\n", str(rpm)],
            check=True, capture_output=True, text=True, timeout=30).stdout
        self.assertEqual(identity, "p11scope 0.1.0 1 x86_64\n")
        file_list = subprocess.run(["rpm", "-qlp", str(rpm)], check=True,
                                   capture_output=True, text=True, timeout=30).stdout
        self.assertIn("/usr/bin/p11scope\n", file_list)
        self.assertIn("/usr/bin/p11scope-discover\n", file_list)
        self.assertIn("/usr/share/doc/p11scope/LICENSE\n", file_list)
        # Exact file set, as on the DEB side: a stray service unit or
        # other payload addition fails here.
        expected_rpm = {"/usr/bin/p11scope", "/usr/bin/p11scope-discover",
                        "/usr/share/doc/p11scope"}
        expected_rpm.update(f"/usr/share/doc/p11scope/{name}" for name in docs)
        # Owned doc subdirs (%dir): every intermediate directory rpm
        # creates must be owned or erase leaves a skeleton behind.
        for name in docs:
            for parent in PurePosixPath(name).parents:
                if str(parent) != ".":
                    expected_rpm.add(f"/usr/share/doc/p11scope/{parent}")
        self.assertEqual(sorted(file_list.splitlines()), sorted(expected_rpm))
        self.assertEqual(set(entries), expected_rpm)
        # No file capabilities on any packaged path.
        caps = subprocess.run(["rpm", "-qp", "--filecaps", str(rpm)], check=True,
                              capture_output=True, text=True, timeout=30).stdout
        capped = dict(line.partition("\t")[::2] for line in caps.splitlines())
        self.assertEqual(set(capped), expected_rpm)
        for name, value in capped.items():
            self.assertEqual(value, "", f"file capability on {name}")

    def test_system_package_metadata_names_floor_licenses_and_copyright(self):
        self.package()
        deb = self.output / "p11scope_0.1.0_amd64.deb"
        rpm = self.output / "p11scope-0.1.0-1.x86_64.rpm"
        # The bundled glibc helper needs glibc 2.34: apt must refuse
        # older systems at install time instead of failing at runtime.
        fields = subprocess.run(
            ["dpkg-deb", "-f", str(deb), "Package", "Version", "Depends", "Installed-Size"],
            check=True, capture_output=True, text=True, timeout=30).stdout
        self.assertIn("Package: p11scope\n", fields)
        self.assertIn("Version: 0.1.0\n", fields)
        self.assertIn("Depends: libc6 (>= 2.34)\n", fields)
        # Installed-Size is the installed payload in KiB, rounded up,
        # recomputed here from the extracted bytes, not the formula.
        payload = self.base / "deb-payload"
        payload.mkdir()
        subprocess.run(["dpkg-deb", "-x", str(deb), str(payload)],
                       check=True, capture_output=True, timeout=30)
        installed = sum(path.stat().st_size for path in payload.rglob("*") if path.is_file())
        self.assertIn(f"Installed-Size: {(installed + 1023) // 1024}\n", fields)
        # Both package formats render the same derived rollup: the owner
        # boundaries (observer/helper GPL-3.0-or-later, BPF GPL-2.0-only,
        # shared definitions GPL-2.0-or-later) plus the distinct notice
        # inventory expressions. Compared byte-exact below.
        license_text = subprocess.run(
            ["rpm", "-qp", "--qf", "%{LICENSE}\n", str(rpm)],
            check=True, capture_output=True, text=True, timeout=30).stdout
        self.assertEqual(
            license_text,
            "GPL-3.0-or-later AND GPL-2.0-only AND GPL-2.0-or-later"
            " AND Apache-2.0 AND MIT AND (MIT OR BSD-3-Clause)\n")
        copyright_text = (payload / "usr/share/doc/p11scope/copyright").read_text()
        self.assertEqual(copyright_text, """Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: p11scope
Source: https://github.com/mingulov/p11scope

Files: *
Copyright: 2026 Denis Mingulov <denis@mingulov.com>
License: GPL-3.0-or-later
 The userspace observer and helper are free software under GPL-3.0-or-later.
 The full text is installed under /usr/share/doc/p11scope/.

Files: crates/ebpf/*
Copyright: 2026 Denis Mingulov <denis@mingulov.com>
License: GPL-2.0-only
 The embedded eBPF programs are free software under GPL-2.0-only.
 The full text is installed under /usr/share/doc/p11scope/.

Files: crates/ebpf-common/*
Copyright: 2026 Denis Mingulov <denis@mingulov.com>
License: GPL-2.0-or-later
 The shared BPF/userspace definitions are free software under GPL-2.0-or-later.
 The full text is installed under /usr/share/doc/p11scope/.

Files: third-party/*
Copyright: many upstream authors
License: Apache-2.0 and MIT and (MIT OR BSD-3-Clause)
 The statically linked Rust and native runtime portions carry their own
 copyright notices and license texts under /usr/share/doc/p11scope/notices/.
""")
        rpm_files = subprocess.run(["rpm", "-qlp", str(rpm)], check=True,
                                   capture_output=True, text=True, timeout=30).stdout
        self.assertIn("/usr/share/doc/p11scope/copyright\n", rpm_files)

    def test_rpm_owns_every_doc_subdir_it_creates(self):
        # Gate-5 rehearsal: dnf remove left an empty doc skeleton behind
        # because only the top dir was %dir. Every intermediate directory
        # of every installed doc file must be owned (rpm -qlpv shows it
        # as a `d` entry), or rpm cannot rmdir it on erase.
        self.package()
        rpm = self.output / "p11scope-0.1.0-1.x86_64.rpm"
        listing = subprocess.run(
            ["rpm", "-qlpv", str(rpm)],
            check=True, capture_output=True, text=True, timeout=30).stdout.splitlines()
        top = "/usr/share/doc/p11scope"
        owned_dirs = set()
        doc_files = []
        for line in listing:
            fields = line.split()
            mode, path = fields[0], fields[-1]
            if path != top and not path.startswith(top + "/"):
                continue
            if mode.startswith("d"):
                owned_dirs.add(path)
            else:
                doc_files.append(path)
        self.assertIn(top, owned_dirs)
        self.assertTrue(doc_files, "the rpm installs doc files")
        depths = set()
        for path in doc_files:
            parents = PurePosixPath(path).parents
            chain = [str(parent) for parent in parents
                     if str(parent).startswith(top + "/")]
            depths.add(len(chain))
            for directory in chain:
                self.assertIn(directory, owned_dirs,
                              f"{directory} is created but not owned")
        self.assertGreaterEqual(max(depths), 2,
                                "the fixtures must nest docs to pin multi-level %dir")

    def test_upgrade_test_packages_share_the_official_file_list(self):
        # Gate-5 false-red trap, pinned shut: the upgrade test packager
        # used to assemble its own doc subset (no notices/, no copyright),
        # so its RPM could not clean the official old package's unowned
        # notices skeleton on erase. Both producers now share
        # system_docs_bundle: the same fixture inputs must install the
        # identical file list on both formats. Only the TEST description
        # marking, the release record bytes, and the binaries differ.
        self.package()
        test_out = self.base / "test-packages"
        argv = ["upgrade-build-packages.py",
               "--observer", str(self.dist / "p11scope"),
               "--helper", str(self.dist / "p11scope-discover"),
               "--notices", str(self.notices),
               "--output-dir", str(test_out),
               "--capture-mode", "full"]
        with patch.object(UPGRADE_BUILD, "ROOT", self.root), patch.object(sys, "argv", argv):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(UPGRADE_BUILD.main(), 0)
        official_deb = self.output / "p11scope_0.1.0_amd64.deb"
        official_rpm = self.output / "p11scope-0.1.0-1.x86_64.rpm"
        test_deb = test_out / "p11scope_0.1.0_amd64.deb"
        test_rpm = test_out / "p11scope-0.1.0-1.x86_64.rpm"

        def deb_paths(path):
            listing = subprocess.run(
                ["dpkg-deb", "-c", str(path)],
                check=True, capture_output=True, text=True, timeout=30).stdout
            # dpkg trails a slash on directories; rpm lists none.
            return {line.split()[-1].removeprefix("./").removesuffix("/")
                    for line in listing.splitlines()}

        def rpm_paths(path):
            listing = subprocess.run(
                ["rpm", "-qpl", str(path)],
                check=True, capture_output=True, text=True, timeout=30).stdout
            return {line.removeprefix("/") for line in listing.splitlines()}

        # dpkg carries its implicit payload parents (plus the tar root)
        # while rpm lists only owned entries; that format gap is fixed.
        deb_implicit = {"", "usr", "usr/bin", "usr/share", "usr/share/doc"}
        expected = rpm_paths(official_rpm)
        self.assertEqual(deb_paths(official_deb) - deb_implicit, expected)
        self.assertEqual(deb_paths(test_deb) - deb_implicit, expected)
        self.assertEqual(rpm_paths(test_rpm), expected)
        # The shared assembly must nest (multi-level ownership comes from
        # the notice tree) and must ship the copyright file on both.
        self.assertIn("usr/share/doc/p11scope/notices/licenses", expected)
        self.assertIn("usr/share/doc/p11scope/copyright", expected)
        # Only the marking differs, on both formats.
        for path in (official_deb, test_deb):
            description = subprocess.run(
                ["dpkg-deb", "-f", str(path), "Description"],
                check=True, capture_output=True, text=True, timeout=30).stdout
            self.assertEqual("TEST build" in description, path == test_deb)
        for path in (official_rpm, test_rpm):
            description = subprocess.run(
                ["rpm", "-qp", "--qf", "%{DESCRIPTION}", str(path)],
                check=True, capture_output=True, text=True, timeout=30).stdout
            self.assertEqual("TEST build" in description, path == test_rpm)
        # ... while the license expression is the shared rollup on both.
        licenses = {
            subprocess.run(["rpm", "-qp", "--qf", "%{LICENSE}", str(path)],
                           check=True, capture_output=True, text=True,
                           timeout=30).stdout
            for path in (official_rpm, test_rpm)
        }
        self.assertEqual(len(licenses), 1)

    def test_license_rollup_matches_manifests_and_owner_boundaries(self):
        rollup = PACKAGE.license_rollup(self.root, self.notice_manifest)
        # Owner decision, pinned: observer/helper GPL-3.0-or-later, BPF
        # programs GPL-2.0-only, shared definitions GPL-2.0-or-later.
        self.assertEqual(rollup["first_party"], [
            ("*", "GPL-3.0-or-later"),
            ("crates/ebpf/*", "GPL-2.0-only"),
            ("crates/ebpf-common/*", "GPL-2.0-or-later"),
        ])
        # The same values read straight from the manifests, independent of
        # the rollup's own parsing.
        expected = {}
        for rel in ("Cargo.toml", "crates/discover/Cargo.toml", "crates/ebpf/Cargo.toml",
                    "crates/ebpf-common/Cargo.toml"):
            with open(self.root / rel, "rb") as stream:
                expected[rel] = tomllib.load(stream)["package"]["license"]
        self.assertEqual(expected, {
            "Cargo.toml": "GPL-3.0-or-later",
            "crates/discover/Cargo.toml": "GPL-3.0-or-later",
            "crates/ebpf/Cargo.toml": "GPL-2.0-only",
            "crates/ebpf-common/Cargo.toml": "GPL-2.0-or-later",
        })
        self.assertEqual(rollup["third_party"],
                         ["Apache-2.0", "MIT", "MIT OR BSD-3-Clause"])
        self.assertEqual(
            rollup["rpm_license"],
            "GPL-3.0-or-later AND GPL-2.0-only AND GPL-2.0-or-later"
            " AND Apache-2.0 AND MIT AND (MIT OR BSD-3-Clause)")

    def test_first_party_boundaries_match_spdx_headers(self):
        self.assertIn("# SPDX-License-Identifier: GPL-2.0-or-later",
                      (ROOT / "crates/ebpf-common/Cargo.toml").read_text())
        self.assertIn("//! SPDX-License-Identifier: GPL-2.0-only",
                      (ROOT / "crates/ebpf/src/counter_bank_proof.rs").read_text())
        self.assertIn("SPDX-License-Identifier: GPL-3.0-or-later",
                      splitsources.read("src/output.rs"))

    def test_notice_without_license_refuses_packaging(self):
        manifest = json.loads(json.dumps(self.notice_manifest))
        del manifest["graphs"]["host"]["notices"][0]["license"]
        (self.notices / "notices.json").write_text(json.dumps(manifest))
        self.refused("notice record without a license expression")

    def test_p0_artifacts_carry_distinct_names(self):
        (self.receipt / "facts.log").write_text(
            self.facts.replace("capture_mode\tfull", "capture_mode\tp0"))
        PACKAGE.package(self.root, self.receipt, self.notices, self.source,
                        self.output, capture_mode="p0")
        expected = {
            "p11scope-0.1.0+p0-x86_64-linux-musl.tar.gz",
            "p11scope-discover-0.1.0+p0-x86_64-linux-gnu.tar.gz",
            "p11scope-discover-0.1.0+p0-x86_64-linux-musl.tar.gz",
            "p11scope-0.1.0+p0-source.tar.gz",
            "p11scope_0.1.0+p0_amd64.deb", "p11scope-0.1.0+p0-1.x86_64.rpm",
            "RELEASE.json", "SHA256SUMS",
        }
        self.assertEqual({path.name for path in self.output.iterdir()}, expected)
        release = json.loads((self.output / "RELEASE.json").read_bytes())
        self.assertEqual(release["packages"]["deb"]["file"], "p11scope_0.1.0+p0_amd64.deb")
        self.assertEqual(release["packages"]["rpm"]["file"], "p11scope-0.1.0+p0-1.x86_64.rpm")
        version = subprocess.run(
            ["dpkg-deb", "-f", str(self.output / "p11scope_0.1.0+p0_amd64.deb"), "Version"],
            check=True, capture_output=True, text=True, timeout=30).stdout
        self.assertEqual(version, "0.1.0+p0\n")
        identity = subprocess.run(
            ["rpm", "-qp", "--qf", "%{NAME} %{VERSION} %{RELEASE} %{ARCH}\n",
             str(self.output / "p11scope-0.1.0+p0-1.x86_64.rpm")],
            check=True, capture_output=True, text=True, timeout=30).stdout
        self.assertEqual(identity, "p11scope 0.1.0+p0 1 x86_64\n")

    def test_release_records_packaging_tool_versions(self):
        clang = "Ubuntu clang version 18.1.3 (1ubuntu1)"
        (self.receipt / "facts.log").write_text(self.facts.replace(
            "clang_18_version\tUbuntu clang version 18.1.8 (fixture)",
            f"clang_18_version\t{clang}"))
        self.package()
        release = json.loads((self.output / "RELEASE.json").read_bytes())
        # The receipt's clang fact flows through verbatim: a rebuild
        # "with network" after an archive update stays identifiable.
        self.assertEqual(release["clang-18"], clang)
        tools = release["package_tools"]
        self.assertEqual(set(tools), {"dpkg-deb", "rpmbuild", "zlib1g"})
        for name, value in tools.items():
            self.assertTrue(value and value == value.strip()
                            and all(ord(char) >= 32 for char in value),
                            f"packaging tool version must be one clean line: {name}")

    def test_missing_clang_provenance_refuses_packaging(self):
        lines = [line for line in self.facts.splitlines()
                 if not line.startswith("clang_18_version\t")]
        (self.receipt / "facts.log").write_text("\n".join(lines) + "\n")
        self.refused("missing or malformed clang compiler provenance fact")

    def test_empty_clang_provenance_refuses_packaging(self):
        (self.receipt / "facts.log").write_text(self.facts.replace(
            "clang_18_version\tUbuntu clang version 18.1.8 (fixture)",
            "clang_18_version\t"))
        self.refused("missing or malformed clang compiler provenance fact")

    def test_control_char_clang_provenance_refuses_packaging(self):
        (self.receipt / "facts.log").write_text(self.facts.replace(
            "clang_18_version\tUbuntu clang version 18.1.8 (fixture)",
            "clang_18_version\tUbuntu\x01clang"))
        self.refused("missing or malformed clang compiler provenance fact")

    def test_duplicate_clang_provenance_refuses_packaging(self):
        (self.receipt / "facts.log").write_text(
            self.facts + "clang_18_version\tUbuntu clang version 18.1.8 (other)\n")
        self.refused("malformed or duplicate receipt fact")

    def test_default_provenance_is_full_capture(self):
        result = self.package()
        self.assertEqual(result["p11scope_features"], [])
        release = json.loads((self.output / "RELEASE.json").read_bytes())
        self.assertEqual(release["p11scope_features"], [])
        self.assertIn("FULL", release["scope"])
        self.assertIn("object-attribute capture enabled", release["scope"])
        self.assertIn("Multi-capable Linux x86-64 host", release["scope"])
        self.assertIn("Offline/helper commands", release["scope"])
        self.assertIn("`--system` selects whole-machine scope.", release["scope"])
        self.assertIn("Consult release notes for qualified lanes and known limitations.",
                      release["scope"])
        self.assertNotIn("system-wide tracing remains preview", release["scope"])
        self.assertNotIn("stub-object-attributes", json.dumps(release))
        for name in ("p11scope-0.1.0-x86_64-linux-musl.tar.gz",
                     "p11scope-discover-0.1.0-x86_64-linux-gnu.tar.gz",
                     "p11scope-discover-0.1.0-x86_64-linux-musl.tar.gz"):
            with tarfile.open(self.output / name) as archive:
                embedded = json.loads(archive.extractfile(name[:-7] + "/RELEASE.json").read())
            self.assertEqual(embedded["p11scope_features"], [])
            self.assertIn("FULL", embedded["scope"])

    def test_p0_option_reproduces_p0_provenance(self):
        (self.receipt / "facts.log").write_text(
            self.facts.replace("capture_mode\tfull", "capture_mode\tp0"))
        result = PACKAGE.package(self.root, self.receipt, self.notices, self.source,
                                 self.output, capture_mode="p0")
        self.assertEqual(result["p11scope_features"], ["stub-object-attributes"])
        release = json.loads((self.output / "RELEASE.json").read_bytes())
        self.assertEqual(release["p11scope_features"], ["stub-object-attributes"])
        self.assertIn("P0", release["scope"])
        self.assertIn("object-attribute capture disabled", release["scope"])
        self.assertIn("Multi-capable Linux x86-64 host", release["scope"])
        self.assertIn("`--system` selects whole-machine scope.", release["scope"])
        self.assertIn("Consult release notes for qualified lanes and known limitations.",
                      release["scope"])
        self.assertNotIn("system-wide tracing remains preview", release["scope"])

    def test_receipt_capture_mode_must_match_the_flag(self):
        cases = (
            ("full", "full", False),
            ("p0", "p0", False),
            ("full", "p0", True),
            ("p0", "full", True),
            (None, "full", True),
            (None, "p0", True),
        )
        for fact, flag, refuses in cases:
            with self.subTest(fact=fact, flag=flag):
                lines = [line for line in self.facts.splitlines()
                         if not line.startswith("capture_mode\t")]
                if fact is not None:
                    lines.append(f"capture_mode\t{fact}")
                (self.receipt / "facts.log").write_text("\n".join(lines) + "\n")
                output = self.base / f"release-{fact or 'missing'}-{flag}"
                if refuses:
                    with self.assertRaisesRegex(
                            ValueError, "receipt capture mode does not match --capture-mode"):
                        PACKAGE.package(self.root, self.receipt, self.notices, self.source,
                                        output, capture_mode=flag)
                    self.assertFalse(output.exists())
                else:
                    PACKAGE.package(self.root, self.receipt, self.notices, self.source,
                                    output, capture_mode=flag)

    def test_unknown_capture_mode_refuses_without_output(self):
        with self.assertRaisesRegex(ValueError, "capture"):
            PACKAGE.package(self.root, self.receipt, self.notices, self.source,
                            self.output, capture_mode="bogus")
        self.assertFalse(self.output.exists())

    def run_main(self, *arguments):
        """Run the real CLI parser with the packaging core stubbed out."""
        with patch.object(PACKAGE, "package", return_value={"version": "0.0.0", "head": "h"}) as packaged:
            with patch.object(sys, "argv", ["package-release.py", *arguments]):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    code = PACKAGE.main()
        return code, packaged

    def test_cli_capture_mode_selects_provenance(self):
        base = ["--receipt", "/r", "--notices", "/n", "--source", "/s", "--output", "/o"]
        code, packaged = self.run_main(*base)
        self.assertEqual(code, 0)
        self.assertEqual(packaged.call_args.kwargs["capture_mode"], "full")
        code, packaged = self.run_main(*base, "--capture-mode", "p0")
        self.assertEqual(code, 0)
        self.assertEqual(packaged.call_args.kwargs["capture_mode"], "p0")
        with patch.object(PACKAGE, "package", return_value={"version": "0.0.0", "head": "h"}) as packaged:
            with patch.object(sys, "argv", ["package-release.py", *base, "--capture-mode", "bogus"]):
                with contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as refused:
                        PACKAGE.main()
        self.assertEqual(refused.exception.code, 2)
        packaged.assert_not_called()

    def test_failed_or_unfinished_receipt_refuses(self):
        for status in ("1\n", "", "0\n0\n"):
            with self.subTest(status=status):
                (self.receipt / "status").write_text(status)
                self.refused("receipt status")

    def test_duplicate_or_wrong_receipt_identity_refuses(self):
        for value in (self.facts + f"head\t{self.head}\n",
                      self.facts.replace(self.head, "0" * 40),
                      self.facts.replace("terminal_status\t0", "terminal_status\t1")):
            with self.subTest(value=value):
                (self.receipt / "facts.log").write_text(value)
                self.refused("duplicate|revision|terminal")

    def test_tampered_artifact_refuses(self):
        (self.dist / "p11scope").write_bytes(b"different bytes")
        self.refused("digest|checksum|mismatch|does not match")

    def test_symlink_artifact_refuses(self):
        (self.dist / "p11scope").unlink()
        (self.dist / "p11scope").symlink_to(self.dist / "p11scope-discover")
        self.refused("regular|symbolic|symlink")

    def test_notice_change_or_unlisted_file_refuses(self):
        (self.notices / "NOTICES.md").write_text("changed")
        self.refused("notice.*digest")
        self.notice_manifest["files"]["NOTICES.md"] = digest(b"changed")
        self.write_notice_manifest()
        (self.notices / "unexpected.txt").write_text("unlisted private data")
        self.refused("notice.*inventory")

    def test_wrong_notice_revision_refuses(self):
        self.notice_manifest["head"] = "0" * 40
        self.write_notice_manifest()
        self.refused("notice.*revision")

    def test_incomplete_notice_bundle_refuses(self):
        self.notice_manifest.pop("graphs", None)
        self.write_notice_manifest()
        self.refused("notice.*(graph|recipe|complete)")

    def test_missing_required_runtime_notice_refuses(self):
        name = f"licenses/rust-{RELEASE_RUST}/COPYRIGHT-library.html"
        del self.notice_manifest["files"][name]
        (self.notices / name).unlink()
        self.write_notice_manifest()
        self.refused("notice.*required")

    def test_wrong_notice_recipe_refuses(self):
        self.notice_manifest["recipe_sha256"] = "0" * 64
        self.write_notice_manifest()
        self.refused("notice.*recipe")

    def validate_with_pins(self, pins, extra_package=None):
        recipe = dict(self.recipe, schema_version=3, feature_disabled=pins)
        recipe_bytes = json.dumps(recipe).encode()
        (self.root / "third-party/licenses/sources.json").write_bytes(recipe_bytes)
        self.git("add", ".")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "-qm", "pins")
        manifest = copy.deepcopy(self.notice_manifest)
        manifest["recipe_sha256"] = digest(recipe_bytes)
        if extra_package is not None:
            manifest["graphs"]["host"]["packages"].append({"id": extra_package})
        payload = {}
        for name in manifest["files"]:
            payload[name] = (self.notices / name).read_bytes()
        PACKAGE.validate_notice_contents(self.root, manifest, payload)

    def test_pinned_textless_package_passes_notice_validation(self):
        self.validate_with_pins({"host": {"pinned-id": "fixture justification"}, "bpf": {}},
                                extra_package="pinned-id")

    def test_unpinned_textless_package_refuses_notice_validation(self):
        with self.assertRaisesRegex(ValueError, "coverage is incomplete"):
            self.validate_with_pins({"host": {}, "bpf": {}}, extra_package="pinned-id")

    def test_stale_feature_disabled_pin_refuses_notice_validation(self):
        with self.assertRaisesRegex(ValueError, "stale feature-disabled pin"):
            self.validate_with_pins({"host": {"host": "fixture justification"}, "bpf": {}})

    def test_source_content_must_match_committed_git_blobs(self):
        self.write_source(altered={"LICENSE": b"forged license"})
        self.refused("source.*(blob|committed)")

    def test_source_extra_path_refuses(self):
        self.write_source(extra={"private.txt": b"unlisted"})
        self.refused("source.*inventory")

    def test_coherently_modified_upstream_archive_refuses(self):
        self.originals["third-party/archives/aya-0.14.0.crate"] = b"modified upstream"
        self.write_source()
        self.refused("source original archive checksum")

    def test_dirty_source_refuses(self):
        (self.root / "LICENSE").write_text("changed tracked source")
        self.refused("clean")

    def test_existing_output_is_preserved(self):
        self.output.mkdir()
        sentinel = self.output / "preserve"
        sentinel.write_text("keep")
        with self.assertRaisesRegex((ValueError, OSError), "exists"):
            self.package()
        self.assertEqual(sentinel.read_text(), "keep")

    def test_system_package_docs_state_tested_distros_and_glibc_floor(self):
        install = (ROOT / "docs/install.md").read_text()
        self.assertIn("### System packages (DEB/RPM)", install)
        section = install.split("### System packages (DEB/RPM)", 1)[1].split("\n### ", 1)[0]
        usage = (ROOT / "docs/usage.md").read_text()
        self.assertIn("## Installing system packages", usage)
        installing = usage.split("## Installing system packages", 1)[1].split("\n## ", 1)[0]
        for name, text in (("docs/install.md", section), ("docs/usage.md", installing)):
            with self.subTest(doc=name):
                for marker in ("Ubuntu 26.04", "Fedora 44", "glibc 2.34"):
                    self.assertIn(marker, text)


if __name__ == "__main__":
    unittest.main()
