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


    # A file system gives the inode of a removed folder to a new one: `stat`
    # here says both folders are "1:2", with the creation time in BORN.
    SAME_INODE = ('stat() { case $2 in *%w*) echo "1:2:$BORN" ;; *) echo 1:2 ;; esac; }\n'
                  'BORN=morning; own_dir_new "$1/ours" && '
                  'echo "a user\'s file" > "$1/ours/keep"\n')

    def test_a_new_folder_with_the_same_inode_is_kept(self):
        proc = self.lib(self.SAME_INODE + 'BORN=noon; own_dir_remove "$1/ours"')
        self.assert_refused(proc, self.base / "ours")
        # The control: with the time it was made with, it is ours and goes.
        proc = self.lib(self.SAME_INODE.replace('own_dir_new "$1/ours"', 'true') +
                        'own_dir_remove "$1/ours"')
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(os.listdir(self.base), [])

    def test_without_a_creation_time_nothing_that_holds_a_file_is_removed(self):
        proc = self.lib(self.SAME_INODE.replace("BORN=morning", "BORN=-") +
                        'own_dir_remove "$1/ours"')
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("records no creation time", proc.stderr)
        self.assertEqual((self.base / "ours" / "keep").read_text(), "a user's file\n")

    def test_a_folder_that_appears_before_ours_is_made_is_not_marked(self):
        proc = self.lib('own_dir_remove() { mkdir "$1"; }\nown_dir_new "$1/ours"')
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(os.listdir(self.base), ["ours"])

    def test_a_file_put_into_an_empty_folder_just_now_is_kept(self):
        folder = self.base / "empty"
        folder.mkdir()
        # `ls` sees the folder before the file is there.
        proc = self.lib('ls() { echo "a user\'s file" > "$3/keep"; }\nown_dir_remove "$1/empty"')
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual((folder / "keep").read_text(), "a user's file\n")


class ScriptTests(Fixture):
    def run_script(self, *args, env=None):
        return subprocess.run(list(args), cwd=ROOT, capture_output=True, text=True, timeout=60,
                              env=env)

    def test_spy_forwarding_keeps_a_given_work_folder(self):
        folder = self.foreign("work")
        proc = self.run_script("sh", "scripts/verify-spy-forwarding.sh",
                               "--binary", "/bin/true", "--work", str(folder))
        self.assert_refused(proc, folder)

    def test_wrap_fixtures_keep_a_given_output_folder(self):
        folder = self.foreign("out")
        proc = self.run_script("sh", "scripts/ci/build-wrap-fixtures.sh", str(folder))
        self.assert_refused(proc, folder)

    def test_wrap_fixtures_can_be_built_again_after_a_failed_build(self):
        tools = self.base / "tools"
        tools.mkdir()
        cc = tools / "cc"
        cc.write_text('#!/bin/sh\nwhile [ "$1" != -o ]; do shift; done\n: > "$2"\nexit 1\n')
        cc.chmod(0o755)
        env = {**os.environ, "PATH": f"{tools}:{os.environ['PATH']}"}
        for _ in range(2):
            proc = self.run_script("sh", "scripts/ci/build-wrap-fixtures.sh",
                                   str(self.base / "out"), env=env)
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertIn("fixture build failed", proc.stderr)

    def copy_folder(self, destination):
        tools = self.base / "tools"
        tools.mkdir(exist_ok=True)
        docker = tools / "docker"
        docker.write_text('#!/bin/sh\necho report > "$3/report.json"\n')
        docker.chmod(0o755)
        return self.lib(f'PATH="$1/tools:$PATH"\n. scripts/matrix/matrix-lib.sh\n'
                        f'matrix_copy_folder box /var/tmp/x "$1/{destination}"')

    def test_a_copy_out_of_a_container_keeps_a_folder_of_someone_else(self):
        folder = self.foreign("recovered-image")
        self.assert_refused(self.copy_folder("recovered-image"), folder)

    def test_a_copy_out_of_a_container_replaces_an_earlier_one(self):
        for _ in range(2):
            proc = self.copy_folder("copy")
            self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(os.listdir(self.base / "copy"), ["report.json"])

    def test_a_softhsm_token_folder_of_someone_else_is_kept(self):
        folder = self.foreign("tokens")
        proc = self.lib('softhsm_private_conf "$1/softhsm2.conf" "$1/tokens"')
        self.assert_refused(proc, folder)


if __name__ == "__main__":
    unittest.main()
