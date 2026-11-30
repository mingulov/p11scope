# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""mt-system worker-exit barrier: harness wiring, release ordering and
holder lifetime, through CONTROL gated runs with a barrier-speaking
fake fixture, plus the ambient-bound interaction pins.

The fake fixture mirrors mt_fork's barrier protocol only (open early,
drain to EOF with the env set, self-exit without it); mt_fork itself
is covered by MtFixtureTests. The verdict path uses a co-designed
LEDGER/report pair (40 calls per function), so the positive run is a
full-green control cell, not just artifact checks.
"""

import json
import os
import runpy
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ORACLE = ROOT / "scripts/public-cli-oracle.py"
SHELL = ROOT / "scripts/qualify-public-cli.sh"

MT_NAMES = ("C_GenerateRandom", "C_DigestInit", "C_DigestUpdate", "C_DigestFinal",
            "C_FindObjectsInit", "C_FindObjects", "C_FindObjectsFinal", "C_GetSessionInfo")
MT_CALLS = 40
# Zeroed verdict counters (mirrors the oracle-test list; the oracle
# requires each present and the loss subset zero).
VERDICT_COUNTERS = (
    "semantic_capture_failures", "unregistered_mechanisms", "template_tail_failures",
    "process_tracking_fallbacks", "process_tracking_failures", "process_tracking_evictions",
    "state_reconciliations", "session_cancel_ambiguities", "session_cancel_unknown_flags",
    "operation_state_imports", "auth_state_ambiguities", "async_target_failures", "async_orphans",
    "async_duplicates", "async_evictions", "fork_state_ambiguities", "semantic_state_drops",
    "mechanism_id_overflow",
    "semantic_history_drops", "pending_at_end", "orphan_ops", "unmatched_closes",
    "shape_decode_failures", "shape_decode_total_failures", "discovery_conflicts",
    "discovery_uncorroborated", "module_ambiguous", "semantic_unverified_slots",
    "module_unresolved_slots", "unprotected_live_windows", "pause_partial", "pause_unavailable",
    "unpublished_mechanisms", "vendor_interfaces")

# Same /proc/maps identity derivation as the ShellControls fakes:
# device/inode of the file behind a private mapping.
FAKE_MAPPING = '''
def mapped_identity(path):
 import ctypes,mmap
 with open(path,'rb') as stream:
  with mmap.mmap(stream.fileno(),0,access=mmap.ACCESS_COPY) as view:
   address=ctypes.addressof(ctypes.c_char.from_buffer(view))
   found=[]
   for line in pathlib.Path('/proc/self/maps').read_text().splitlines():
    fields=line.split(); lo,hi=(int(v,16) for v in fields[0].split('-'))
    if lo<=address<hi: found.append(([int(v,16) for v in fields[3].split(':')],int(fields[4])))
   assert len(found)==1
   return found[0]
'''

FAKE_MT_FIXTURE = '''#!/usr/bin/python3
import json, os, pathlib, sys, time
''' + FAKE_MAPPING + '''
module, procs, threads, iters, gate, errors = sys.argv[1:]
root = pathlib.Path(gate).parent
(root / 'fixture.pid').write_text(str(os.getpid()))
barrier = os.environ.get('MT_FORK_BARRIER')
nkids = 3 if os.environ.get('CONTROL_FORK_THREE') == '1' else 4
if os.environ.get('CONTROL_FORK_FIVE') == '1':
 nkids = 5
zombie = os.environ.get('CONTROL_FORK_ZOMBIE') == '1'
foreign = os.environ.get('CONTROL_FORK_FOREIGN') == '1'
suppress = os.environ.get('CONTROL_SUPPRESS_CHILD') == '1'
names = ['C_GenerateRandom','C_DigestInit','C_DigestUpdate','C_DigestFinal',
 'C_FindObjectsInit','C_FindObjects','C_FindObjectsFinal','C_GetSessionInfo']
dev, ino = mapped_identity(module)
for i, name in enumerate(names):
 print('TARGET '+json.dumps({'name':name,'dev':dev,'ino':ino,'file_offset':4096+i*16}), flush=True)
kids = []
for n in range(nkids):
 pid = os.fork()
 if pid == 0:
  fd = os.open(barrier, os.O_RDONLY) if barrier else None
  while not pathlib.Path(gate).exists(): time.sleep(.02)
  if fd is None:
   os._exit(0)
  if zombie and n == 0:
   os.close(fd)
   os._exit(0)
  while os.read(fd, 65536): pass
  os.close(fd)
  os._exit(0)
 kids.append(pid)
 if n == 4:
  pass
 elif suppress and n == 3:
  pass
 elif foreign and n == 0:
  print('CHILD pid=%d' % os.getppid(), flush=True)
 else:
  print('CHILD pid=%d' % pid, flush=True)
pfd = os.open(barrier, os.O_RDONLY) if barrier else None
(root / 'kids.pid').write_text(' '.join(str(p) for p in kids))
print('READY pid=%d' % os.getpid(), flush=True)
while not pathlib.Path(gate).exists(): time.sleep(.02)
print('LEDGER '+json.dumps({'schema':'p11scope/public-cli-ledger/v2','pid':os.getpid(),'complete':True,
 'functions':[{'name':n,'attempts':40,'successful':40,'rv_counts':{'0x0000000000000000':40}} for n in names]}), flush=True)
print('SCAFFOLD '+json.dumps({'opens_attempted':32,'opens_ok':32,'closes':32,'finalizes':1}), flush=True)
if pfd is not None:
 while os.read(pfd, 65536): pass
 os.close(pfd)
for pid in kids:
 _, status = os.waitpid(pid, 0)
 if os.waitstatus_to_exitcode(status) != 0: sys.exit(1)
'''

FAKE_MT_OBSERVER = '''#!/usr/bin/python3
import hashlib,json,os,pathlib,sys,time
''' + FAKE_MAPPING + '''
out=pathlib.Path(sys.argv[sys.argv.index('-o')+1]); root=pathlib.Path(os.environ['CONTROL_OUT'])
(root / 'observer.pid').write_text(str(os.getpid()))
(root / 'observer-argv.json').write_text(json.dumps(sys.argv[1:]))
print('p11scope: capturing: controlled',file=sys.stderr,flush=True)
while not (root/(out.stem+'.gate')).exists(): time.sleep(.02)
time.sleep(.1)
module=pathlib.Path(os.environ['MODULE']); dev,ino=mapped_identity(module)
obj={'dev':dev,'ino':ino,'sha256':hashlib.sha256(module.read_bytes()).hexdigest()}
names=['C_GenerateRandom','C_DigestInit','C_DigestUpdate','C_DigestFinal',
 'C_FindObjectsInit','C_FindObjects','C_FindObjectsFinal','C_GetSessionInfo']
report=json.loads(pathlib.Path(os.environ['CONTROL_REPORT']).read_text())
report['functions']=report['functions'][:len(names)]
report['evidence']['slots']=len(names)
for i,row in enumerate(report['functions']):
 row['target']={'object':obj,'file_offset':4096+i*16}
 row['module']=obj
report['evidence']['discovery']=[dict(obj,path=str(module),tables=[{}])]
out.write_text(json.dumps(report))
'''


def mt_report_template():
    """Exact mt-system report co-designed with the fake LEDGER (40
    calls per function, zero loss, exact verdict fields)."""
    owned = {"dev": [8, 1], "ino": 71, "sha256": "a" * 64}
    report = {
        "schema": "p11scope/observed-profile/v3", "lane": "profile",
        "capture": {"scope": "system", "mode": "profile"},
        "functions": [
            {"names": [name], "calls": MT_CALLS, "errors": 0, "in_flight": 0,
             "pending_returns": 0, "module": dict(owned), "module_ambiguous": False,
             "module_unresolved": False, "rv_counts": {"0x0000000000000000": MT_CALLS},
             "target": {"object": dict(owned), "file_offset": 4096 + i * 16}}
            for i, name in enumerate(MT_NAMES)],
        "evidence": {
            "completeness": "COMPLETE", "verdict_detail": "clean_proven",
            "in_flight_at_end": 0, "event_loss": 0,
            "discovery": [dict(owned, path="/owned.so", tables=[{}])],
            "modules_skipped": [],
            "slots": 8, "scan_unavailable": None, "attach_failures": [],
            "skipped": [], "surfaces": [], "aliased": [],
            "interface_list": "absent", "provider_changed": False,
            "templates_truncated": False,
            "scheduling": {"terminal_drain_truncated": False, "sink_dropped_bytes": 0},
            "loader_discovery": {
                "strategies": {"debug_state_every_hit": 0, "dlopen_return": 0,
                               "unavailable": 0},
                "dlopen_timing": {"qualified_pre_constructor": 0, "known_pre_relocation": 0,
                                  "unproven": 0, "none": 0, "pause_protected": 0},
                "initial_set_timing": {"qualified_pre_constructor": 0, "known_pre_relocation": 0,
                                       "unproven": 0, "none": 0, "pause_protected": 0},
                "initial_set_capture": {"eligible": 0, "none": 0, "pause_protected": 0},
                "state_read_failures": 0, "hits": 0},
            "pid_namespace": {"observer": "initial", "kernel_pids": "initial",
                              "proc_pids": "observer"},
            "drain_proven": True,
            "stop_quiescence": {"state": "proven", "post_q_events": False,
                                "post_q_discovery": False},
            "gap_classes": {
                "observation": {"status": "exact", "causes": []},
                "attribution": {"status": "attested", "causes": []},
                "semantics": {"status": "complete", "causes": []},
                "open_calls": 0, "settlement": "proven", "stdout_data_sink": False},
            "kernel_control": {
                "capture_halted": False, "owner_poison": [],
                "owner_admission_failures": 0, "identity_unavailable": 0,
                "identity_budget_exhausted": False, "root_affiliation_failures": []},
            "interface_selection": {"selection_truncated": False, "providers": [],
                                    "standard_exports": [], "inventory_surfaces": [],
                                    "tuples": []},
            "attach_mechanisms": ["per-offset"],
            "attach_backend": {"selection": "singles", "fallback": None, "scope_filter": None},
            "pid_descendant_gaps": 0, "multi_rebuild_gaps": 0,
            "pid_descendant_gaps_admitted": 0,
            "member_stop_attached": 0, "member_stop_unattached": 0,
            "learned_staged_files": 0, "learned_event_loss": 0,
            "learned_cap_skipped": 0,
        },
    }
    mod = runpy.run_path(str(ORACLE))
    for key in mod["LOSS_COUNTERS"]:
        report["evidence"].setdefault(key, 0)
    for key in VERDICT_COUNTERS + ("coverage_retired_slots",):
        report["evidence"].setdefault(key, 0)
    return report


def private_dir(base):
    """The invocation's one private producer-output directory under base."""
    found = [path for path in base.iterdir() if path.name.startswith("run-")]
    if len(found) != 1 or not found[0].is_dir() or found[0].is_symlink():
        raise AssertionError("expected one private run-* directory in %s, found %r" % (base, found))
    return found[0]


FAILURE_RECORDS = ("results.jsonl", "summary.txt", "selected-output.json",
                    "readiness-before-release.json")
FAILURE_SUFFIXES = (".verdict.json", ".receipt.json", ".stderr", ".wl", ".stamp",
                    ".census.jsonl", ".log")


def save_failure_records(test, out):
    dest = Path(os.environ.get("TMPDIR") or tempfile.gettempdir()) / (
        "barrier-fail-%s-%d" % (test.id().rsplit(".", 1)[-1], os.getpid()))
    dest.mkdir(parents=True, exist_ok=True)
    for path in sorted(out.rglob("*")):
        if path.is_file() and not path.is_symlink() and (
                path.name in FAILURE_RECORDS or path.name.endswith(FAILURE_SUFFIXES)):
            target = dest / path.relative_to(out)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, target)
    return dest


def pgid_live_members(pgid):
    """Live (non-zombie) members of a process group: [(pid, cmdline)].
    Zombies are dead weight the kernel reaps; anything live here after
    its owner exited is a leaked process."""
    found = []
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            parts = Path("/proc/%s/stat" % pid).read_text().rsplit(") ", 1)[1].split()
            if int(parts[2]) != pgid or parts[0] in ("Z", "X"):
                continue
            cmd = Path("/proc/%s/cmdline" % pid).read_bytes().replace(
                b"\0", b" ").decode(errors="replace")[:160]
            found.append((int(pid), cmd))
        except (FileNotFoundError, ProcessLookupError, IndexError, ValueError):
            continue
    return found


def parse_unittest_verbose(text):
    """Typed verdicts from `unittest -v` output: (ran_count_or_None, {test_id: word}).

    Test ids are Class.test; words are ok/FAIL/ERROR, kept verbatim
    so skips and loader failures stay visible (loader failures
    render under unittest.loader._FailedTest, never under the
    named id)."""
    ran = None
    verdicts = {}
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("Ran ") and " test" in stripped:
            try:
                ran = int(stripped.split()[1])
            except (IndexError, ValueError):
                pass
        elif " ... " in line:
            head, _, tail = line.partition(" ... ")
            test, _, cls = head.partition(" (")
            word = tail.split()[0] if tail.split() else ""
            test, cls = test.strip(), cls.strip().rstrip(")")
            if test.startswith("test_") and cls and word:
                # Nested runs render module-qualified ids
                # (__main__.Cls.test); reduce to the selector form.
                if cls.startswith("__main__."):
                    cls = cls[len("__main__."):]
                if cls.endswith("." + test):
                    cls = cls[:-(len(test) + 1)]
                verdicts["%s.%s" % (cls, test)] = word
    return ran, verdicts


def poll_group_empty(proc):
    """Drain window for exit-flight members; returns survivors."""
    leftovers = []
    for _ in range(50):
        leftovers = pgid_live_members(proc.pid)
        if not leftovers:
            break
        time.sleep(0.1)
    return leftovers


def holder_pids(qualify_pid):
    """Barrier holders: `sleep 86400` processes parented at the harness."""
    found = []
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            parts = Path("/proc/%s/stat" % pid).read_text().rsplit(") ", 1)[1].split()
            if int(parts[1]) != qualify_pid:
                continue
            cmd = Path("/proc/%s/cmdline" % pid).read_bytes().split(b"\0")
            if cmd[:2] == [b"sleep", b"86400"]:
                found.append(int(pid))
        except (FileNotFoundError, ProcessLookupError, IndexError, ValueError):
            continue
    return found


def census_rows(out):
    return [json.loads(line) for line in
            (out / "mt-system.census.jsonl").read_text().splitlines() if line.strip()]


def workload_exits(rows, launched, children):
    wanted = {launched} | set(children)
    return [row for row in rows if row.get("type") == "exit" and row.get("pid") in wanted]


class BarrierControlTests(unittest.TestCase):
    def setUp(self):
        self.storage = tempfile.TemporaryDirectory()
        self.tmp = Path(self.storage.name)
        self.fixture = self.tmp / "fixture"
        self.fixture.write_text(FAKE_MT_FIXTURE)
        self.fixture.chmod(0o700)
        self.observer = self.tmp / "observer"
        self.observer.write_text(FAKE_MT_OBSERVER)
        self.observer.chmod(0o700)
        self.module = self.tmp / "module"
        self.module.write_text("independent provider")
        self.out = self.tmp / "out"
        self.out.mkdir()
        template = self.tmp / "report-template.json"
        template.write_text(json.dumps(mt_report_template()))
        self.env = dict(os.environ, MODULE=str(self.module),
                        CONTROL_REPORT=str(template), CONTROL_OUT=str(self.out))
        self.env.pop("P11SCOPE_LOCAL_OUTPUT_ROOT", None)

    def tearDown(self):
        for name in ("fixture.pid", "observer.pid"):
            path = self.out / name
            if path.exists():
                try:
                    os.kill(int(path.read_text()), 9)
                except (ProcessLookupError, ValueError):
                    pass
        self.storage.cleanup()

    def control_argv(self):
        return ["bash", str(SHELL), "--control-gated", str(self.observer),
                str(self.out), str(self.fixture), "mt-system"]

    def spawn_control(self, env=None):
        # Every control run gets its own process group so lifecycle
        # cleanup (and leak detection) is exact. Stdout/stderr go to
        # files: pipes would let leaked grandchildren hold the
        # verdict channel open and mask the leak as a hang.
        self.out.mkdir(parents=True, exist_ok=True)
        out_log = open(self.out / "control-stdout.log", "w")
        err_log = open(self.out / "control-stderr.log", "w")
        try:
            return subprocess.Popen(
                self.control_argv(), env=env or self.env, text=True,
                stdout=out_log, stderr=err_log,
                start_new_session=True)
        finally:
            out_log.close()
            err_log.close()

    def reap_control_group(self, proc):
        # Best-effort group reap for exceptional paths: never raises,
        # never masks the in-flight failure.
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            pass

    def finish_control(self, proc, timeout=90):
        # Await the run, reap its whole process group, and fail loudly
        # on survivors: no control test may pass while leaking.
        # Returns (returncode, stdout, stderr); re-raises TimeoutExpired
        # after cleanup so hangs stay red for hanging.
        try:
            proc.wait(timeout=timeout)
            timed_out = False
        except subprocess.TimeoutExpired:
            timed_out = True
        self.reap_control_group(proc)
        stdout = (self.out / "control-stdout.log").read_text(errors="replace")
        stderr = (self.out / "control-stderr.log").read_text(errors="replace")
        leftovers = poll_group_empty(proc)
        self.assertEqual(leftovers, [], "leaked control processes: %r" % (leftovers,))
        if timed_out:
            raise subprocess.TimeoutExpired(proc.args, timeout)
        return proc.returncode, stdout, stderr

    def await_wl_text(self, proc, needle, timeout=30):
        wl_path = self.out / "mt-system.wl"
        end = time.time() + timeout
        while time.time() < end and proc.poll() is None:
            try:
                if needle in wl_path.read_text():
                    return
            except FileNotFoundError:
                pass
            time.sleep(0.02)
        self.assertIsNone(proc.poll(), "control run exited before %r" % needle)
        self.fail("timed out waiting for %r" % needle)

    def test_barrier_end_to_end_exact(self):
        # Full-green control cell with the real census: the verdict
        # passes, the workload exits zero times in the census, the
        # receipt records clean exits, and the recorded holder row
        # starts after the workload root (it consumes no ambient
        # allowance).
        proc = self.spawn_control()
        try:
            self.await_wl_text(proc, "LEDGER ")
            holders = holder_pids(proc.pid)
            self.assertEqual(len(holders), 1, "holder not found: %r" % (holders,))
            _, stdout, stderr = self.finish_control(proc)
            self.assertEqual(proc.returncode, 0, stdout + stderr)
            rows = [json.loads(line) for line in
                    (self.out / "results.jsonl").read_text().splitlines()]
            self.assertEqual(len(rows), 1, rows)
            self.assertTrue(rows[0]["pass"], rows)
            self.assertEqual(rows[0]["qualification"], "owned-provider-counts", rows)
            argv = json.loads((self.out / "observer-argv.json").read_text())
            self.assertEqual(argv, ["profile", "--system", "--module", str(self.module),
                                    "--duration", "25", "-o",
                                    str(private_dir(self.out) / "mt-system.json")])
            receipt = json.loads((self.out / "mt-system.receipt.json").read_text())
            self.assertEqual((receipt["observer_exit"], receipt["workload_exit"]), (0, 0))
            wl = (self.out / "mt-system.wl").read_text().splitlines()
            children = [int(line.split("=")[1]) for line in wl if line.startswith("CHILD ")]
            self.assertEqual(len(children), 4)
            launched = receipt["launched_pid"]
            census = census_rows(self.out)
            self.assertEqual(workload_exits(census, launched, children), [])
            roots = [row for row in census if row.get("type") == "baseline"
                     and row.get("pid") == launched]
            self.assertEqual(len(roots), 1)
            holder_rows = [row for row in census
                           if row.get("type") in ("baseline", "birth")
                           and row.get("pid") == holders[0]]
            self.assertEqual(len(holder_rows), 1, "holder has no census row")
            self.assertGreater(holder_rows[0]["starttime"], roots[0]["starttime"],
                               "holder does not strictly postdate the workload root")
        except AssertionError as error:
            dest = save_failure_records(self, self.out)
            raise AssertionError("%s\nfailure records: %s" % (error, dest)) from error
        finally:
            self.reap_control_group(proc)

    def test_holder_death_is_typed_refusal(self):
        # Killing the holder before release must fail loudly with the
        # typed harness reason (never judge-as-normal): the early
        # release frees the workers, whose exits land in the census.
        proc = self.spawn_control()
        try:
            self.await_wl_text(proc, "READY pid=")
            holders = holder_pids(proc.pid)
            self.assertEqual(len(holders), 1, "holder not found: %r" % (holders,))
            os.kill(holders[0], signal.SIGKILL)
            _, stdout, stderr = self.finish_control(proc)
            self.assertNotEqual(proc.returncode, 0, stdout + stderr)
            rows = [json.loads(line) for line in
                    (self.out / "results.jsonl").read_text().splitlines()]
            self.assertEqual(len(rows), 1, rows)
            self.assertFalse(rows[0]["pass"], rows)
            self.assertEqual(rows[0]["detail"], "barrier holder died before release", rows)
            wl = (self.out / "mt-system.wl").read_text().splitlines()
            children = [int(line.split("=")[1]) for line in wl if line.startswith("CHILD ")]
            launched = int([line for line in wl if line.startswith("READY pid=")][0].split("=")[1])
            census = census_rows(self.out)
            self.assertTrue(workload_exits(census, launched, children),
                            "no workload exits: the kill did not release early")
        finally:
            self.reap_control_group(proc)
            for name in ("fixture.pid", "observer.pid"):
                path = self.out / name
                if path.exists():
                    try:
                        os.kill(int(path.read_text()), 9)
                    except (ProcessLookupError, ValueError):
                        pass

    def kill_recorded_tree(self, *, exclude=()):
        # Reap stragglers the harness did not own: recorded fixture,
        # observer and workload-child pids. Callers exclude pids that
        # are alive by design (a foreign CHILD record).
        for name in ("fixture.pid", "observer.pid"):
            path = self.out / name
            if path.exists():
                try:
                    os.kill(int(path.read_text()), 9)
                except (ProcessLookupError, ValueError):
                    pass
        wl_path = self.out / "mt-system.wl"
        if wl_path.exists():
            for line in wl_path.read_text().splitlines():
                if line.startswith("CHILD pid="):
                    try:
                        pid = int(line.split("=")[1])
                    except ValueError:
                        continue
                    if pid in exclude:
                        continue
                    try:
                        os.kill(pid, 9)
                    except (ProcessLookupError, ValueError):
                        pass
        kids_path = self.out / "kids.pid"
        if kids_path.exists():
            for piece in kids_path.read_text().split():
                try:
                    pid = int(piece)
                except ValueError:
                    continue
                if pid in exclude:
                    continue
                try:
                    os.kill(pid, 9)
                except (ProcessLookupError, ValueError):
                    pass

    def test_workload_root_death_is_typed_refusal(self):
        # Killing the workload root after LEDGER (holder alive, gate
        # released) must fail loudly with the typed root reason: the
        # gate checks the root generation, not just the holder. (A
        # pre-release death already fails at the capturing gate via
        # the oracle's gate_released refusal; this twin targets the
        # post-release window the gate owns.)
        proc = self.spawn_control()
        try:
            self.await_wl_text(proc, "LEDGER ")
            launched = int((self.out / "mt-system.wl").read_text()
                           .split("READY pid=")[1].split()[0])
            os.kill(launched, signal.SIGKILL)
            _, stdout, stderr = self.finish_control(proc)
            self.assertNotEqual(proc.returncode, 0, stdout + stderr)
            rows = [json.loads(line) for line in
                    (self.out / "results.jsonl").read_text().splitlines()]
            self.assertEqual(len(rows), 1, rows)
            self.assertFalse(rows[0]["pass"], rows)
            self.assertEqual(rows[0]["detail"], "workload root died before release", rows)
        finally:
            self.reap_control_group(proc)
            self.kill_recorded_tree()

    def test_missing_child_is_typed_refusal(self):
        # A workload that reaches release with three live children
        # instead of four must fail loudly with the typed children
        # reason: the gate counts the root's live children.
        env = dict(self.env, CONTROL_FORK_THREE="1")
        proc = self.spawn_control(env=env)
        try:
            _, stdout, stderr = self.finish_control(proc)
            self.assertNotEqual(proc.returncode, 0, stdout + stderr)
            rows = [json.loads(line) for line in
                    (self.out / "results.jsonl").read_text().splitlines()]
            self.assertEqual(len(rows), 1, rows)
            self.assertFalse(rows[0]["pass"], rows)
            self.assertEqual(rows[0]["detail"], "workload children died before release", rows)
        finally:
            self.reap_control_group(proc)
            self.kill_recorded_tree()

    def test_stray_child_is_typed_refusal(self):
        # A workload that reaches release with five live children but
        # only four ledgered records must fail loudly with the typed
        # children reason: the gate counts live direct children
        # independently of the typed records. Dropping only the
        # cardinality conjunct lets this run go green.
        env = dict(self.env, CONTROL_FORK_FIVE="1")
        proc = self.spawn_control(env=env)
        try:
            _, stdout, stderr = self.finish_control(proc)
            self.assertNotEqual(proc.returncode, 0, stdout + stderr)
            wl = (self.out / "mt-system.wl").read_text().splitlines()
            kids = (self.out / "kids.pid").read_text().split()
            self.assertEqual(len(kids), 5, "fixture did not fork five: %r" % (kids,))
            records = [line for line in wl if line.startswith("CHILD ")]
            self.assertEqual(len(records), 4, "fixture did not ledger four: %r" % (records,))
            rows = [json.loads(line) for line in
                    (self.out / "results.jsonl").read_text().splitlines()]
            self.assertEqual(len(rows), 1, rows)
            self.assertFalse(rows[0]["pass"], rows)
            self.assertEqual(rows[0]["detail"], "workload children died before release", rows)
        finally:
            self.reap_control_group(proc)
            self.kill_recorded_tree()

    def test_suppressed_child_record_is_typed_refusal(self):
        # Four live workers but only three typed CHILD records must
        # fail loudly with the typed children reason: the gate
        # requires exactly four records before checking them.
        # Dropping only that count conjunct lets this run fall
        # through to the oracle's downstream refusal instead.
        env = dict(self.env, CONTROL_SUPPRESS_CHILD="1")
        proc = self.spawn_control(env=env)
        try:
            _, stdout, stderr = self.finish_control(proc)
            self.assertNotEqual(proc.returncode, 0, stdout + stderr)
            wl = (self.out / "mt-system.wl").read_text().splitlines()
            kids = (self.out / "kids.pid").read_text().split()
            self.assertEqual(len(kids), 4, "fixture did not fork four: %r" % (kids,))
            records = [line for line in wl if line.startswith("CHILD ")]
            self.assertEqual(len(records), 3, "fixture did not suppress one: %r" % (records,))
            rows = [json.loads(line) for line in
                    (self.out / "results.jsonl").read_text().splitlines()]
            self.assertEqual(len(rows), 1, rows)
            self.assertFalse(rows[0]["pass"], rows)
            self.assertEqual(rows[0]["detail"], "workload children died before release", rows)
        finally:
            self.reap_control_group(proc)
            self.kill_recorded_tree()

    def test_zombie_child_is_typed_refusal(self):
        # A worker that exits 0 after the gate without draining stays
        # an unreaped zombie through the release window: the children
        # list still names it and the census records no exit row, so
        # only a state-aware gate refuses loudly with the typed
        # children reason.
        env = dict(self.env, CONTROL_FORK_ZOMBIE="1")
        proc = self.spawn_control(env=env)
        try:
            _, stdout, stderr = self.finish_control(proc)
            self.assertNotEqual(proc.returncode, 0, stdout + stderr)
            rows = [json.loads(line) for line in
                    (self.out / "results.jsonl").read_text().splitlines()]
            self.assertEqual(len(rows), 1, rows)
            self.assertFalse(rows[0]["pass"], rows)
            self.assertEqual(rows[0]["detail"], "workload children died before release", rows)
            wl = (self.out / "mt-system.wl").read_text().splitlines()
            children = [int(line.split("=")[1]) for line in wl if line.startswith("CHILD ")]
            launched = int([line for line in wl if line.startswith("READY pid=")][0].split("=")[1])
            census = census_rows(self.out)
            self.assertEqual(workload_exits(census, launched, children), [],
                             "zombie unexpectedly produced census exit rows")
        finally:
            self.reap_control_group(proc)
            self.kill_recorded_tree()

    def test_foreign_child_record_is_typed_refusal(self):
        # The gate must tie typed records to the workload root: the
        # first CHILD record names the live harness pid (not a
        # worker) while all four real workers stay alive, and the
        # ppid check must refuse loudly. Dropping the ppid clause
        # lets this run go green.
        env = dict(self.env, CONTROL_FORK_FOREIGN="1")
        proc = self.spawn_control(env=env)
        try:
            _, stdout, stderr = self.finish_control(proc)
            self.assertNotEqual(proc.returncode, 0, stdout + stderr)
            rows = [json.loads(line) for line in
                    (self.out / "results.jsonl").read_text().splitlines()]
            self.assertEqual(len(rows), 1, rows)
            self.assertFalse(rows[0]["pass"], rows)
            self.assertEqual(rows[0]["detail"], "workload children died before release", rows)
        finally:
            self.reap_control_group(proc)
            self.kill_recorded_tree(exclude={proc.pid})

    def test_cleanup_exclude_spares_live_pid(self):
        # kill_recorded_tree must honor exclusions: with the pid
        # excluded it stays alive, without it dies. (The foreign
        # twin relies on this to never signal the live harness.)
        sleeper = subprocess.Popen(["sleep", "30"])
        try:
            (self.out / "mt-system.wl").write_text("CHILD pid=%d\n" % sleeper.pid)
            self.kill_recorded_tree(exclude={sleeper.pid})
            time.sleep(0.5)
            self.assertIsNone(sleeper.poll(), "excluded pid was signalled")
            self.kill_recorded_tree()
            sleeper.wait(timeout=10)
            self.assertIsNotNone(sleeper.poll(), "unexcluded pid survived")
        finally:
            if sleeper.poll() is None:
                sleeper.kill()
                sleeper.wait(timeout=10)

    def test_cleanup_exclude_spares_live_kids_pid(self):
        # Same exclusion contract for the kids.pid branch (unledgered
        # strays): excluded stays alive, unexcluded dies. Dropping
        # only this branch's exclusion lets the sleeper die.
        sleeper = subprocess.Popen(["sleep", "30"])
        try:
            (self.out / "kids.pid").write_text("%d\n" % sleeper.pid)
            self.kill_recorded_tree(exclude={sleeper.pid})
            time.sleep(0.5)
            self.assertIsNone(sleeper.poll(), "excluded pid was signalled")
            self.kill_recorded_tree()
            sleeper.wait(timeout=10)
            self.assertIsNotNone(sleeper.poll(), "unexcluded pid survived")
        finally:
            if sleeper.poll() is None:
                sleeper.kill()
                sleeper.wait(timeout=10)

    def test_guard_deletion_sweep(self):
        # Mechanical class closure: for every L-row, copy the tree,
        # remove that row's guard in the copy, run its listed killer
        # test(s) there, and require the tabled outcome. Hermetic by
        # construction (the tree is never written; byte-identical
        # before/after is asserted). Survivors assert their
        # disposition (green), so drift in either direction reds.
        # Row BASE guards the vehicle itself: the pristine copy must
        # run the positive green, so broken copies cannot fake reds.
        rows = [
            ("BASE", None, None, None,
             "test_mt_system_barrier.py",
             ["BarrierControlTests.test_barrier_end_to_end_exact"], "pass", 90, None),
            ("L1", "scripts/qualify-public-cli.sh",
             "[[ $_cline =~ ^CHILD\\ pid=([0-9]+)$ ]]",
             "[[ $_cline =~ ^child\\ pid=([0-9]+)$ ]]",
             "test_mt_system_barrier.py",
             ["BarrierControlTests.test_barrier_end_to_end_exact"], "fail", 60, None),
            ("L2", "scripts/qualify-public-cli.sh",
             '[ "${_cf[0]:-Z}" != Z ] && [ "${_cf[0]:-Z}" != X ] && ',
             "",
             "test_mt_system_barrier.py",
             ["BarrierControlTests.test_zombie_child_is_typed_refusal"], "fail", 90, None),
            ("L3", "scripts/qualify-public-cli.sh",
             ' && [ "${_cf[1]:-}" = "$wl" ]',
             "",
             "test_mt_system_barrier.py",
             ["BarrierControlTests.test_foreign_child_record_is_typed_refusal"], "fail", 90, None),
            ("L4", "scripts/qualify-public-cli.sh",
             '[ "${#barrier_kids[@]}" = 4 ] || barrier_ok=0\n',
             "",
             "test_mt_system_barrier.py",
             ["BarrierControlTests.test_stray_child_is_typed_refusal"], "fail", 90, None),
            ("L5", "scripts/qualify-public-cli.sh",
             "if ! alive \"$holder\"; then",
             "if false; then  # MUTANT",
             "test_mt_system_barrier.py",
             ["BarrierControlTests.test_holder_death_is_typed_refusal"], "fail", 90, None),
            ("L6", "scripts/qualify-public-cli.sh",
             "if ! alive \"$wl\"; then",
             "if false; then  # MUTANT",
             "test_mt_system_barrier.py",
             ["BarrierControlTests.test_workload_root_death_is_typed_refusal"], "fail", 90, None),
            ("L7", "scripts/qualify-public-cli.sh",
             '[ "${fields[0]:-Z}" != Z ] && [ "${fields[0]:-Z}" != X ] && ',
             "",
             "test_mt_system_barrier.py",
             ["BarrierControlTests.test_holder_death_is_typed_refusal"], "pass", 90, None),
            ("L8", "scripts/qualify-public-cli.sh",
             ' && [ "${fields[19]:-}" = "${CHILDREN[$1]:-unknown}" ]',
             "",
             "test_mt_system_barrier.py",
             ["BarrierControlTests.test_barrier_end_to_end_exact"], "pass", 90, None),
            ("L9", "scripts/qualify-public-cli.sh",
             "generation() {",
             "generation() {\n  return 1  # MUTANT",
             "test_mt_system_barrier.py",
             ["BarrierControlTests.test_barrier_end_to_end_exact"], "fail", 90, None),
            ("L10", "scripts/qualify-public-cli.sh",
             "terminate() {",
             "terminate() {\n  LAST_EXIT=0\n  return 0  # MUTANT",
             "test_mt_system_barrier.py",
             ["BarrierControlTests.test_barrier_end_to_end_exact"], "fail", 25, None),
            ("L11", "scripts/qualify-public-cli.sh",
             "    if [ -n \"${CHILDREN[$wl]:-}\" ]; then\n"
             "      sleep 0.01\n"
             "      (exec sleep 86400 9<>\"$barrier\") & holder=$!\n"
             "      if ! register \"$holder\"; then\n"
             "        wait \"$holder\" 2>/dev/null || true\n"
             "        terminate \"$wl\" || true\n"
             "        result \"$cell\" 0 'barrier holder failed' failed; return 1\n"
             "      fi\n"
             "    fi ;;",
             "    : ;; # MUTANT S4a: holder spawn moved pre-launch",
             "test_mt_system_barrier.py",
             ["BarrierControlTests.test_barrier_end_to_end_exact"], "fail", 90,
             ("      MT_FORK_BARRIER=$barrier asuser \"$fixture\" \"$MODULE\" 4 8 250 \"$gate\" 0",
              "      sleep 0.01\n"
              "      (exec sleep 86400 9<>\"$barrier\") & holder=$!\n"
              "      register \"$holder\" || { result \"$cell\" 0 'barrier holder failed' failed; return 1; }\n"
              "      MT_FORK_BARRIER=$barrier asuser \"$fixture\" \"$MODULE\" 4 8 250 \"$gate\" 0")),
            ("L12", "scripts/system-cell-census.py",
             "        for pid in sorted(set(known) - live):",
             "        for pid in []:  # MUTANT",
             "test_mt_system_barrier.py",
             ["BarrierControlTests.test_holder_death_is_typed_refusal"], "fail", 90, None),
            ("L13", "scripts/public-cli-oracle.py",
             '        burst_note = ("census: pid_descendant_gaps=%s ambient_proven=%d "',
             '        burst_note = ("MUTANT-B1 "',
             "test_public_cli_oracle.py",
             ["BurstClassificationTests.test_burst_fully_joined_stays_a_failure_with_census_evidence",
              "BurstClassificationTests.test_burst_with_one_unproven_gap_stays_a_failure_with_census_evidence",
              "BurstClassificationTests.test_burst_with_two_unproven_gaps_fails_in_strict_mode",
              "BurstClassificationTests.test_burst_over_join_is_noted_never_raised",
              "BurstClassificationTests.test_over_join_with_lone_gap_reports_the_gap"],
             "fail", 90, None),
            ("L14", "tests/python/test_mt_system_barrier.py",
             'if cmd[:2] == [b"sleep", b"86400"]:',
             'if cmd[:2] == [b"sleep", b"1"]:  # MUTANT',
             "test_mt_system_barrier.py",
             ["BarrierControlTests.test_holder_death_is_typed_refusal"], "fail", 90, None),
            ("L15", "scripts/qualify-public-cli.sh",
             '  if [ -n "$census_pid" ] && [ "$census_pid" != pending ]; then\n    : >> "$cell.census.stop"',
             '  if [ -n "$holder" ]; then terminate "$holder" || true; fi  # MUTANT\n'
             '  if [ -n "$census_pid" ] && [ "$census_pid" != pending ]; then\n    : >> "$cell.census.stop"',
             "test_mt_system_barrier.py",
             ["BarrierControlTests.test_barrier_end_to_end_exact"], "fail", 90, None),
            ("L16", "tests/python/test_mt_system_barrier.py",
             "                    if pid in exclude:\n                        continue\n",
             "",
             "test_mt_system_barrier.py",
             ["BarrierControlTests.test_cleanup_exclude_spares_live_pid"], "fail", 90, None),
            ("L17", "tests/python/test_mt_system_barrier.py",
             "                except ValueError:\n"
             "                    continue\n"
             "                if pid in exclude:\n"
             "                    continue\n",
             "                except ValueError:\n"
             "                    continue\n",
             "test_mt_system_barrier.py",
             ["BarrierControlTests.test_cleanup_exclude_spares_live_kids_pid"],
             "fail", 90, None),
            ("L18", "scripts/qualify-public-cli.sh",
             '        [ "${#barrier_want[@]}" = 4 ] || barrier_ok=0\n',
             "",
             "test_mt_system_barrier.py",
             ["BarrierControlTests.test_suppressed_child_record_is_typed_refusal"],
             "fail", 90, None),
        ]
        tree_files = ["scripts/qualify-public-cli.sh", "scripts/system-cell-census.py",
                      "scripts/public-cli-oracle.py", "tests/python/test_mt_system_barrier.py",
                      "tests/python/test_public_cli_oracle.py"]
        pristine = {name: (ROOT / name).read_bytes() for name in tree_files}
        with tempfile.TemporaryDirectory() as raw:
            work = Path(raw)
            for row in rows:
                _rid, rel, find, repl, suite, selectors, expect, timeout, extra = row
                with self.subTest(row=_rid):
                    self.run_sweep_row(
                        work, _rid, rel, [(find, repl)] + ([extra] if extra else []),
                        suite, selectors, expect, timeout)
        for name, data in pristine.items():
            self.assertEqual((ROOT / name).read_bytes(), data, "tree file mutated: %s" % name)

    def run_sweep_row(self, work, rid, rel, edits, suite, selectors, expect, timeout):
        # Execute one guard-deletion row in a hermetic copy: the tree
        # is never written (the sweep asserts byte-identity after all
        # rows). The nested run gets its own process group and
        # scratch dir; a completed run must select exactly the named
        # tests with matching typed verdicts (never exit codes
        # alone), and leave zero live group members behind.
        self.assertTrue(selectors, "a sweep row must name tests (no bare reruns)")
        root = work / ("tree-" + rid)
        if root.exists():
            shutil.rmtree(root)
        shutil.copytree(ROOT / "scripts", root / "scripts", symlinks=True)
        (root / "tests" / "python").mkdir(parents=True)
        for name in ("tests/python/test_mt_system_barrier.py",
                     "tests/python/test_public_cli_oracle.py"):
            shutil.copy2(ROOT / name, root / name)
        (root / "crates" / "discover" / "tests").mkdir(parents=True)
        shutil.copytree(ROOT / "crates/discover/tests/fixture",
                        root / "crates/discover/tests/fixture")
        (root / "tests" / "fixtures").mkdir(parents=True)
        shutil.copytree(ROOT / "tests/fixtures/public-cli",
                        root / "tests/fixtures/public-cli")
        if rel is not None:
            target = root / rel
            text = target.read_text()
            # Mutant anchors must not match their own ROWS
            # entries when the target is this file: split
            # out the sweep method and apply outside it.
            start = "    def test_guard_deletion_sweep(self):"
            if start in text:
                head, rest = text.split(start, 1)
                idx = rest.find("\n    def ")
                if idx == -1:
                    idx = len(rest)
                outside = [head, rest[idx:]]
                inside = start + rest[:idx]
            else:
                outside, inside = [text], None
            for piece, sub in edits:
                hits = sum(seg.count(piece) for seg in outside)
                self.assertEqual(hits, 1,
                                 "mutant anchor drifted for %s" % rid)
                outside = [seg.replace(piece, sub, 1) if piece in seg else seg
                           for seg in outside]
            if inside is None:
                text = outside[0]
            else:
                text = outside[0] + inside + outside[1]
            target.write_text(text)
        row_tmp = work / ("tmp-" + rid)
        row_tmp.mkdir(exist_ok=True)
        row_env = dict(os.environ, TMPDIR=str(row_tmp))
        started = time.time()
        nested_out = row_tmp / "nested-stdout.log"
        nested_err = row_tmp / "nested-stderr.log"
        # Files, not pipes: a leaked grandchild holding a pipe open
        # would stall the wait and mask the leak as a hang. -u keeps
        # the nested forensics tail complete.
        with open(nested_out, "w") as so, open(nested_err, "w") as se:
            proc = subprocess.Popen(
                [sys.executable, "-I", "-u", suite, "-v"] + selectors,
                cwd=root / "tests" / "python", text=True,
                stdout=so, stderr=se,
                start_new_session=True, env=row_env)
            try:
                proc.wait(timeout=timeout)
                timed_out = False
            except subprocess.TimeoutExpired:
                timed_out = True
        out = nested_out.read_text(errors="replace")
        err = nested_err.read_text(errors="replace")
        try:
            tail = "\n".join((out + "\n" + err).splitlines()[-30:])
            if timed_out:
                # A hang is never a kill: reap the group so it
                # cannot leak, then fail the row loudly.
                self.reap_control_group(proc)
                leftovers = poll_group_empty(proc)
                self.assertEqual(
                    leftovers, [],
                    "row %s: unkillable nested processes: %r" % (rid, leftovers))
                self.fail("row %s: nested run hung past %ds (hangs never count)\n%s"
                          % (rid, timeout, tail))
            else:
                ran, verdicts = parse_unittest_verbose(err)
                self.assertEqual(
                    ran, len(selectors),
                    "row %s: runner selected %r, wanted %d\n%s"
                    % (rid, ran, len(selectors), tail))
                for selector in selectors:
                    self.assertIn(
                        selector, verdicts,
                        "row %s: %s selected but not observed (saw %r)\n%s"
                        % (rid, selector, sorted(verdicts), tail))
                if expect == "pass":
                    bad = {key: val for key, val in verdicts.items()
                           if val != "ok"}
                    self.assertEqual(
                        bad, {},
                        "row %s: expected all green, got %r\n%s"
                        % (rid, verdicts, tail))
                    outcome = "pass"
                elif expect == "fail":
                    bad = [sel for sel in selectors
                           if verdicts.get(sel) not in ("FAIL", "ERROR")]
                    self.assertEqual(
                        bad, [],
                        "row %s: expected failures, got %r\n%s"
                        % (rid, verdicts, tail))
                    outcome = "fail"
                else:
                    self.fail("row %s: bad expect %r" % (rid, expect))
                leftovers = poll_group_empty(proc)
                self.assertEqual(
                    leftovers, [],
                    "row %s: leaked nested processes: %r" % (rid, leftovers))
        finally:
            self.reap_control_group(proc)
        print("sweep %s: got %s want %s (%.1fs)"
              % (rid, outcome, expect, time.time() - started), flush=True)

    def test_sweep_refuses_bogus_selector(self):
        # The sweep's selection proof is load-bearing: a row naming
        # a test that does not exist must refuse (Ran matches but
        # the id is never observed), never count a loader error as
        # a kill.
        with tempfile.TemporaryDirectory() as raw:
            with self.assertRaisesRegex(AssertionError, "not observed"):
                self.run_sweep_row(
                    Path(raw), "BOGUS", None, [],
                    "test_mt_system_barrier.py",
                    ["BarrierControlTests.test_bogus"], "fail", 60)

    def test_sweep_row_fails_on_leak(self):
        # A nested run that goes green but leaves a live group
        # member behind must fail the row: leaks never ride on a
        # green verdict. (The leak anchor is concatenated so the
        # mutant cannot match its own row text.)
        leak_anchor = "if __name__ ==" + ' "__main__":'
        with tempfile.TemporaryDirectory() as raw:
            with self.assertRaisesRegex(AssertionError, "leaked nested"):
                self.run_sweep_row(
                    Path(raw), "LEAK", "tests/python/test_mt_system_barrier.py",
                    [(leak_anchor,
                      "os.spawnl(os.P_NOWAIT, \"/bin/sleep\", \"sleep\", \"30\")  # MUTANT-LEAK\n"
                      + leak_anchor)],
                    "test_mt_system_barrier.py",
                    ["BarrierControlTests.test_cleanup_exclude_spares_live_pid"],
                    "pass", 60)

    def test_sweep_row_fails_on_hang(self):
        # A nested run that never exits must fail the row loudly
        # (hangs never count as kills), and the group must be
        # reaped so the hang cannot leak.
        hang_anchor = "if __name__ ==" + ' "__main__":'
        with tempfile.TemporaryDirectory() as raw:
            with self.assertRaisesRegex(AssertionError, "hung past"):
                self.run_sweep_row(
                    Path(raw), "HANG", "tests/python/test_mt_system_barrier.py",
                    [(hang_anchor,
                      "time.sleep(300)  # MUTANT-HANG\n" + hang_anchor)],
                    "test_mt_system_barrier.py",
                    ["BarrierControlTests.test_cleanup_exclude_spares_live_pid"],
                    "fail", 5)

    def test_holder_row_consumes_no_ambient_allowance(self):
        # The oracle side of the interaction: a holder-shaped row
        # before the root flips the multi-skip boundary (the bug the
        # spawn order avoids); the same row after the root leaves the
        # verdict unchanged. The e2e test above pins the real order.
        mod = runpy.run_path(str(ORACLE))
        verdict = mod["mt_system_multiskip_verdict"]
        generic = {"name": "discovery subject", "reason": "discovery unavailable"}
        skips = [dict(generic) for _ in range(4)]

        def census(extra):
            rows = [{"type": "header", "schema": "p11scope/system-cell-census/v1",
                     "workload_pid": 123, "poll_ms": 5, "census_start_mono_ns": 0}]
            rows.append({"type": "baseline", "pid": 123, "ppid": 100, "pgrp": 100,
                         "session": 100, "flags": 0, "starttime": 100})
            for pid, start in ((1000, 10), (1001, 20)):
                rows.append({"type": "baseline", "pid": pid, "ppid": 1, "pgrp": pid,
                             "session": pid, "flags": 0, "starttime": start})
            rows.extend(extra)
            rows.append({"type": "marker", "name": "capturing", "seen_mono_ns": 1000})
            rows.append({"type": "marker", "name": "settled", "seen_mono_ns": 2000})
            rows.append({"type": "observer", "pid": 500})
            return "\n".join(json.dumps(row) for row in rows) + "\n"

        base = census([])
        pre = census([{"type": "baseline", "pid": 501, "ppid": 100, "pgrp": 100,
                       "session": 100, "flags": 0, "starttime": 50}])
        post = census([{"type": "baseline", "pid": 901, "ppid": 100, "pgrp": 100,
                        "session": 100, "flags": 0, "starttime": 150}])
        self.assertEqual(verdict(skips, base, launched_pid=123), (False, "e", None))
        self.assertEqual(verdict(skips, pre, launched_pid=123)[0], True)
        self.assertEqual(verdict(skips, pre, launched_pid=123)[2], 3)
        self.assertEqual(verdict(skips, post, launched_pid=123), (False, "e", None))


if __name__ == "__main__":
    unittest.main()
