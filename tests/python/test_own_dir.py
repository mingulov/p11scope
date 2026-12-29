#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""A check script removes only a folder of its own.

Every folder named here is a fixture inside this test's temporary directory,
so a script that removes it anyway destroys nothing but the fixture.
"""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REFUSED = "these scripts did not make it"


class Fixture(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="own-dir-")
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)

    def foreign(self, *parts):
        folder = self.base.joinpath(*parts)
        folder.mkdir(parents=True)
        (folder / "keep").write_text("a user's file\n")
        return folder

    def lib(self, body):
        return subprocess.run(
            ["sh", "-c", f'. scripts/own-dir.sh\n. scripts/lib.sh\n{body}', "sh", str(self.base)],
            cwd=ROOT, capture_output=True, text=True, timeout=30)

    def assert_refused(self, proc, folder):
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(REFUSED, proc.stderr)
        self.assertEqual((folder / "keep").read_text(), "a user's file\n")


class OwnDirTests(Fixture):
    def test_a_folder_of_someone_else_is_kept(self):
        folder = self.foreign("theirs")
        self.assert_refused(self.lib('own_dir_remove "$1/theirs"'), folder)
        self.assert_refused(self.lib('own_dir_new "$1/theirs/"'), folder)

    def test_a_folder_put_where_ours_was_is_kept(self):
        proc = self.lib('own_dir_new "$1/ours" && mv "$1/ours" "$1/moved" && '
                        'mkdir "$1/ours" && echo "a user\'s file" > "$1/ours/keep" && '
                        'own_dir_remove "$1/ours"')
        self.assert_refused(proc, self.base / "ours")

    def test_a_link_to_a_folder_is_kept(self):
        folder = self.foreign("theirs")
        (self.base / "link").symlink_to(folder)
        self.assert_refused(self.lib('own_dir_remove "$1/link"'), folder)

    def test_our_own_and_an_empty_folder_are_removed(self):
        proc = self.lib('own_dir_new "$1/ours" && : > "$1/ours/file" && own_dir_new "$1/ours" && '
                        '[ -z "$(ls -A "$1/ours")" ] && : > "$1/ours/file" && '
                        'own_dir_remove "$1/ours" && mkdir "$1/empty" && own_dir_remove "$1/empty" && '
                        'own_dir_remove "$1/absent"')
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(sorted(os.listdir(self.base)), [])


class ScriptTests(Fixture):
    def run_script(self, *args):
        return subprocess.run(list(args), cwd=ROOT, capture_output=True, text=True, timeout=60)

    def test_spy_forwarding_keeps_a_given_work_folder(self):
        folder = self.foreign("work")
        proc = self.run_script("sh", "scripts/verify-spy-forwarding.sh",
                               "--binary", "/bin/true", "--work", str(folder))
        self.assert_refused(proc, folder)

    def test_wrap_fixtures_keep_a_given_output_folder(self):
        folder = self.foreign("out")
        proc = self.run_script("sh", "scripts/ci/build-wrap-fixtures.sh", str(folder))
        self.assert_refused(proc, folder)

    def test_a_softhsm_token_folder_of_someone_else_is_kept(self):
        folder = self.foreign("tokens")
        proc = self.lib('softhsm_private_conf "$1/softhsm2.conf" "$1/tokens"')
        self.assert_refused(proc, folder)


if __name__ == "__main__":
    unittest.main()
