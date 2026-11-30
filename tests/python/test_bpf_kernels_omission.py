#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""BPF load kernels driver: fail-closed omission and garble-proof staging.

Omission: the --expect-counter-objects 0 control counted load rows only, so
an empty or boundary-truncated probe file (0 loads, no completion record)
passed with no load evidence. It must require exactly one final
probe-summary via the shared parser, like every other leg.

Staging: the driver failed kernels whose staging succeeded when vng's console
capture garbled the boot-config line (bare "-generic" tail on 6.6/6.12). The
journal driver documents the garbling and gates on guest-work-ready instead;
this driver must do the same.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
DRIVER = ROOT / "scripts/check-bpf-load-kernels.sh"

NEXT_ID = [100]


def load_row(root, *, processed=100):
    NEXT_ID[0] += 1
    return {
        "record": "load", "pid": 111, "root": root,
        "btf_resolved": True, "btf_fd": 4, "btf_id": 77,
        "returned_btf_id": 77, "root_type_id": 1,
        "returned_fd": 5, "program_id": NEXT_ID[0],
        "program_type": 2, "returned_program_type": 2,
        "program_flags": 0, "expected_attach_type": 0,
        "insn_count": 100, "relocated_fnv1a64": "123456789abcdef0",
        "loaded": True, "errno": 0, "stats_present": True,
        "processed": processed, "limit": 1000000, "auxiliary": None,
    }


class KernelsDriverTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(DRIVER.is_file(), "scripts/check-bpf-load-kernels.sh is missing")
        self.temp = tempfile.TemporaryDirectory(prefix="bpf-kernels-omission-", dir="/var/tmp")
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.bin = self.work / "bin"
        self.bin.mkdir()
        self.events = self.work / "events.jsonl"
        self.cache = self.work / "cache"
        config = self.cache / "virtme-ng/v7.0.14/amd64/boot/config-7.0.14-test"
        config.parent.mkdir(parents=True)
        config.write_text("owned test config\n")
        rows = {"doctor": [load_row("p11_image_query")],
                "inventory": [load_row("p11_usage_entry_lp64")],
                "profile": [load_row("p11_counter_bank_entry")],
                "witness": [load_row("p11_pw_unmap", processed=3997),
                            load_row("p11_pw_depart_exit", processed=4028),
                            load_row("p11_pw_depart_exec", processed=4028),
                            load_row("p11_pw_torn", processed=92),
                            load_row("p11_pw_migrate", processed=3552),
                            load_row("p11_pw_walk", processed=3964)]}
        (self.work / "rows.json").write_text(json.dumps(rows))
        budgets = {"limit": 1000000, "min_headroom_percent": 5,
                   "programs": {name: {"v7.0.14": 1000} for name in
                                ("detailed/p11_image_query", "inventory/p11_usage_entry_lp64")}}
        budgets["programs"].update(
            {f"prearm-witness/{root}": {"v7.0.14": 10000} for root in
             ("p11_pw_unmap", "p11_pw_depart_exit", "p11_pw_depart_exec",
              "p11_pw_torn", "p11_pw_migrate", "p11_pw_walk")})
        self.budgets = self.work / "budgets.json"
        self.budgets.write_text(json.dumps(budgets))
        counter_budgets = {"limit": 1000000, "min_headroom_percent": 5,
                           "programs": {f"counter-{mode}/p11_counter_bank_entry": {"v7.0.14": 1000}
                                        for mode in ("counts", "timestamps", "latency")}}
        self.counter_budgets = self.work / "counter-budgets.json"
        self.counter_budgets.write_text(json.dumps(counter_budgets))
        tool = self.bin / "tool"
        tool.write_text("#!" + sys.executable + "\n" + r'''
import json,os,pathlib,subprocess,sys,tempfile
name=pathlib.Path(sys.argv[0]).name; args=sys.argv[1:]
with open(os.environ['FAKE_EVENTS'],'a') as log:
    log.write(json.dumps({'tool':name,'args':args})+'\n')
if name=='vng':
    command=args[args.index('--exec')+1]
    out=pathlib.Path(args[args.index('--rwdir')+1])
    done=subprocess.run(['/bin/sh','-c',command],capture_output=True)
    output=done.stdout
    if os.environ.get('FAKE_STRIP_STAGED'):
        # Garbled console: the staging line arrives as a bare tail while the
        # leg runs fine (journal driver documents this on 6.6/6.12).
        lines=[]
        for line in output.split(b'\n'):
            if line.startswith((b'staged-boot-config-',b'boot-config-present-')):
                lines.append(b'-generic')
            else:
                lines.append(line)
        output=b'\n'.join(lines)
    sys.stdout.buffer.write(output)
    sys.stderr.buffer.write(done.stderr)
    sys.exit(done.returncode)
if name=='mkfs.ext4': sys.exit(0)
if name=='id': print('0');sys.exit(0)
if name=='uname': print('7.0.14-test');sys.exit(0)
if name=='stat': print('0:700');sys.exit(0)
if name=='losetup':
    if '-f' in args: print('/dev/loop23')
    sys.exit(0)
if name=='mount': sys.exit(0)
if name=='umount': sys.exit(0)
if name=='mktemp': print(tempfile.mkdtemp(prefix='guest-work-',dir=os.environ['FAKE_WORK']));sys.exit(0)
if name=='cp':
    if args[-1].startswith('/boot/'): sys.exit(0)
    os.execv('/bin/cp',['cp',*args])
if name=='observer':
    root=pathlib.Path(os.environ['FAKE_WORK'])
    work=pathlib.Path(os.environ.get('TMPDIR','/tmp'))
    if not work.is_relative_to(root) or work==root or not work.is_dir():
        print('unsafe inherited TMPDIR',file=sys.stderr);sys.exit(8)
    key='witness' if '--prearm-module' in args else args[0]
    if key=='profile' and os.environ.get('FAKE_COUNTER_REFUSAL'):
        # Omitted-build refusal: the exact finite reason on stdout (which the
        # driver redirects to the counter text), exit 1, and a probe stream
        # that is complete-but-empty (healthy), empty (red), or complete
        # with one true counter load (red: the omission control must count
        # it and fail naming the nonzero count).
        print('counter-mode-unavailable-in-build: this build omits counter objects')
        if not os.environ.get('FAKE_COUNTER_PROBE_EMPTY'):
            if os.environ.get('FAKE_COUNTER_PROBE_LOAD'):
                rows=json.loads((root/'rows.json').read_text())['profile'][:1]
                for row in rows: os.write(9,(json.dumps(row)+'\n').encode())
            else:
                rows=[]
            os.write(9,(json.dumps({'record':'probe-summary','pid':111,'records':len(rows),'write_failures':0,'overflow':False})+'\n').encode())
        sys.exit(1)
    rows=json.loads((root/'rows.json').read_text())[key]
    for row in rows: os.write(9,(json.dumps(row)+'\n').encode())
    os.write(9,(json.dumps({'record':'probe-summary','pid':111,'records':len(rows),'write_failures':0,'overflow':False})+'\n').encode())
    if args[0]=='doctor': print('host program preflight ........ ok available')
    sys.exit(0)
raise SystemExit('unknown owned tool '+name)
''')
        tool.chmod(0o700)
        for name in ("vng", "mkfs.ext4", "id", "uname", "stat", "losetup", "mount", "umount", "mktemp", "cp", "observer"):
            (self.bin / name).symlink_to(tool)
        self.probe = self.work / "probe.so"
        shutil.copyfile("/lib/x86_64-linux-gnu/libc.so.6", self.probe)

    def run_driver(self, *, extra=None, expect_counter_objects="0"):
        out = self.work / "out"
        out.mkdir(parents=True, exist_ok=True)
        # Fresh outdir per run: the driver refuses to reuse one.
        run_out = self.work / f"run-{len(list(self.work.glob('run-*')))}"
        run_out.mkdir(parents=True)
        env = os.environ.copy()
        env.update(PATH=str(self.bin) + os.pathsep + env["PATH"],
                   XDG_CACHE_HOME=str(self.cache),
                   FAKE_EVENTS=str(self.events), FAKE_WORK=str(self.work),
                   TMPDIR="/tmp/forbidden-inherited")
        env.update(extra or {})
        result = subprocess.run(
            ["sh", str(DRIVER), "--budgets", str(self.budgets),
             "--counter-budgets", str(self.counter_budgets),
             "--expect-counter-objects", expect_counter_objects,
             str(self.bin / "observer"), str(self.probe), str(run_out), "v7.0.14"],
            env=env, capture_output=True, text=True, timeout=60)
        return result

    def test_omission_empty_probe_refuses(self):
        """Killing test: zero loads with no completion record must refuse."""
        result = self.run_driver(extra={
            "FAKE_COUNTER_REFUSAL": "1", "FAKE_COUNTER_PROBE_EMPTY": "1"})
        self.assertEqual(
            result.returncode, 1,
            f"empty probe passed omission control (false green):\n{result.stdout}")
        self.assertIn("# OVERALL: FAIL", result.stdout)
        self.assertIn("probe rows", result.stdout)

    def test_omission_counter_load_fails_naming_the_count(self):
        """Killing test: one true counter load in omission mode must fail loud."""
        result = self.run_driver(extra={
            "FAKE_COUNTER_REFUSAL": "1", "FAKE_COUNTER_PROBE_LOAD": "1"})
        self.assertEqual(
            result.returncode, 1,
            f"counter load passed omission control (false green):\n{result.stdout}")
        self.assertIn("# OVERALL: FAIL", result.stdout)
        self.assertIn(
            "1 counter programs loaded although the build omits them",
            result.stdout)

    def test_omission_complete_empty_probe_passes(self):
        """Healthy twin: refused + complete-but-empty probe passes."""
        result = self.run_driver(extra={"FAKE_COUNTER_REFUSAL": "1"})
        self.assertEqual(
            result.returncode, 0,
            f"healthy omission refused:\n{result.stdout}\n{result.stderr}")
        self.assertIn("# OVERALL: PASS", result.stdout)
        self.assertIn(
            "refused counter-mode-unavailable-in-build; no counter loads",
            result.stdout)

    def test_garbled_staging_line_still_passes(self):
        """Killing test: garbled staging with work-ready must not fail."""
        result = self.run_driver(extra={
            "FAKE_COUNTER_REFUSAL": "1", "FAKE_STRIP_STAGED": "1"})
        self.assertEqual(
            result.returncode, 0,
            f"garbled staging failed a healthy kernel (false red):\n{result.stdout}")
        self.assertIn("# OVERALL: PASS", result.stdout)


if __name__ == "__main__":
    unittest.main()
