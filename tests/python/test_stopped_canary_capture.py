#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""Unprivileged coordinator probes with injected BPF acquisition boundaries."""
import copy
import contextlib
import ctypes
import errno
import io
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from contextlib import ExitStack

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "scripts" / "lib"))
# Needle reads only: answer splitsources.read() from the header chain
# (the timed suite must not pay cargo costs; graphs are intact here).
os.environ["P11SCOPE_SPLIT_TOOL"] = "off"
import splitsources
sys.dont_write_bytecode = True
from _loader import load_path

capture = load_path(ROOT / 'scripts/capture-stopped-canary.py', 'capture')
c = capture.custody
fixtures = load_path(ROOT / 'tests/python/test_canary_evidence.py', 'canary_fixtures')


def foreign_population_error(map_id=101, pid=8888, tid=8888):
    fixture = fixtures.StoppedPopulationTests('test_framed_records_bind_generations_for_future_coordinator')
    maps, records, arguments = fixture.reconciliation_fixture()
    item = next(row for row in maps if row['id'] == map_id)
    # Distinct raw identifiers/bytes make accidental exception interpolation
    # visible without making those values part of the desired diagnostic.
    item['id'] = 90909090
    for row in records:
        if row['map_id'] == map_id:
            row['map_id'] = 90909090
    foreign = {'map_id': 90909090, 'pid': pid, 'tid': tid, 'generation': 123456789,
               'value': b'PRIVATE_CANARY_VALUE'}
    try:
        capture.dumper.reconcile_task_storage(maps, [foreign, *records], **arguments)
    except RuntimeError as error:
        return error
    raise AssertionError('foreign task-storage row was accepted')


def generation(pid):
    return int(Path(f'/proc/{pid}/stat').read_text().rsplit(') ', 1)[1].split()[19])


def assert_refusal(message, action):
    """The action must refuse with exactly this CaptureError message."""
    try:
        action()
    except capture.CaptureError as error:
        assert str(error) == message, str(error)
    else:
        raise AssertionError(f'expected refusal: {message}')


def _rust_watchdog_marker():
    """The member-stop watchdog argv token, parsed from the Rust source.

    Single source of truth for every watchdog-shaped test below; the pin
    test ties the custody constant to the same literal, so a one-sided
    rename fails loudly instead of silently testing the wrong token.
    """
    matches = re.findall(r'pub\(crate\) const WATCHDOG_ARG: &str = "([^"]+)";',
                         (ROOT / 'src/attach/member_stop/watchdog.rs').read_text())
    assert len(matches) == 1, matches
    return matches[0]


#: A watchdog-shaped canary child: argv[1] carries the member-stop marker
#: and the process pauses until signalled, like the real watchdog before
#: its pipe closes. When P11SCOPE_WATCHDOG_EXEC_GATE names an existing
#: file, it execs /bin/sleep instead (the post-scan exec twin).
#: Compiled by setUpClass; the fake owned observer below spawns it so the
#: coordinator censuses a two-child observer. Byte-identical to the stub
#: in test_canary_process_custody.py (each suite stays standalone).
WATCHDOG_STUB_C = r'''
#define _DEFAULT_SOURCE
#include <stdlib.h>
#include <unistd.h>
int main(int argc, char **argv) {
    (void)argc;
    (void)argv;
    const char *gate = getenv("P11SCOPE_WATCHDOG_EXEC_GATE");
    if (gate != NULL) {
        while (access(gate, F_OK) != 0) {
            usleep(5000);
        }
        execl("/bin/sleep", "sleep", "30", (char *)0);
        _exit(99);
    }
    for (;;) {
        pause();
    }
    return 0;
}
'''


def open_descriptors():
    descriptors = set()
    for entry in os.listdir('/proc/self/fd'):
        try:
            os.fstat(int(entry))
        except OSError:
            continue
        descriptors.add(int(entry))
    return descriptors


def config_for(pid, directory, lane='aggregate-only-metrics'):
    directory = Path(directory)
    variant, mode, privacy, workload_mode = capture.LANES[lane]
    prefix = directory / lane
    config = SimpleNamespace(lane=lane, variant=variant, mode=mode, privacy=privacy,
        workload_mode=workload_mode, workload_pid=pid, generation=generation(pid), target_bits=64,
        out_dir=directory, prefix=prefix, reader=Path(sys.executable), obj=Path(sys.executable),
        **{name: Path(f'{prefix}.{suffix}') for name, suffix in (
            ('ready', 'ready'), ('go', 'go'), ('done', 'done'), ('finish', 'finish'),
            ('observer_log', 'observer.log'), ('workload_log', 'workload.log'))})
    if mode == 'trace':
        script = f'import time; print({f"CAPTURE privacy={privacy}"!r}, flush=True); time.sleep(.2)'
    else:
        # The real observer prints the capturing line at attach and the privacy
        # frame at the end; the fixture prints both up front so readiness and
        # the post-exit privacy proof each have their line.
        script = ('import time; print(\'p11scope: capturing: 208 probe(s) attached; stop with Ctrl-C\', flush=True); '
                  f'print({f"fixture - privacy={privacy}"!r}, flush=True); time.sleep(.2)')
    config.observer_args = [sys.executable, '-c', script]
    if not config.ready.exists():
        config.ready.write_text(json.dumps({'schema': 'p11scope/canary-roster/v1', 'mode': workload_mode,
            'pid': pid, 'tasks': [{'pid': pid, 'tid': pid, 'generation': config.generation,
                                'role': 'leader', 'call_index': None}]}))
    config.workload_log.touch(exist_ok=True)
    return config


def synthetic_done(config, group, deadline, check):
    config.done.write_text(json.dumps({'schema': 'p11scope/canary-done/v1', 'mode': 'matrix',
                                      'pid': config.workload_pid, 'generation': config.generation}))


def kernel_release(release):
    """Observe `release` as the running kernel inside the patched scope.

    Only the release string is faked; every other uname field stays real,
    so the production readiness resolver maps a foreign kernel exactly as
    the coordinator would observe it there.
    """
    real = os.uname()
    fake = os.uname_result((real.sysname, real.nodename, release, real.version, real.machine))
    return patch.object(os, 'uname', return_value=fake)


@contextlib.contextmanager
def virtual_monotonic():
    """Run deadline loops against a virtual monotonic clock.

    Sleeps issued by the code under test advance virtual time instead
    of really waiting, so bound-expiry probes prove the full declared
    wait (identical deadline arithmetic through the real readiness and
    custody path) in about a second of wall time. Each virtual sleep
    also advances a microsecond past the request so expiry overshoots
    the deadline the way real time does, keeping the lower-bound assert
    exact. Stdlib internals (notably subprocess.Popen.wait's deadline
    polling, which keys off the real clock) sleep really without moving
    the virtual clock, so virtual time never runs ahead of real waiting.
    """
    now = [time.monotonic()]
    real_monotonic, real_sleep = time.monotonic, time.sleep

    def monotonic():
        return now[0]

    def sleep(seconds):
        caller = sys._getframe(1).f_globals
        if caller is capture.__dict__ or caller is c.__dict__:
            if seconds > 0:
                now[0] += seconds + 1e-6
        else:
            real_sleep(seconds)

    time.monotonic, time.sleep = monotonic, sleep
    try:
        yield now
    finally:
        time.monotonic, time.sleep = real_monotonic, real_sleep


STARTUP_THREAD = '''import pathlib, threading, time
startup = pathlib.Path({directory!r})
while not (startup / 'start-thread').exists():
    time.sleep(.001)
threading.Thread(target=lambda: time.sleep(30), daemon=True).start()
(startup / 'thread-started').touch()
'''


@contextlib.contextmanager
def startup_schedule(coordinator, directory):
    """Schedule an actual clone across the first readiness roster read.

    With leader-only readiness there is no roster read; the normal capture
    marker poll releases startup instead. Acquisition still uses real, strict
    task snapshots after the observer has finished creating its worker.
    """
    directory = Path(directory)
    tasks, ready = c._tasks, coordinator.capture_ready
    def start():
        (directory / 'start-thread').touch()
        end = time.monotonic() + 2
        while not (directory / 'thread-started').exists():
            assert time.monotonic() < end, 'startup thread did not start'
            time.sleep(.001)
    def census(pid, deadline):
        rows = tasks(pid, deadline)
        if coordinator.phase in ('observer-readiness', 'owned-readiness'):
            start()
        return rows
    def marker(deadline):
        start()
        return ready(deadline)
    with patch.object(c, '_tasks', side_effect=census), \
            patch.object(coordinator, 'capture_ready', side_effect=marker):
        yield


def startup_threads(pid, directory):
    config = config_for(pid, directory)
    config.observer_args[-1] = STARTUP_THREAD.format(directory=directory) + config.observer_args[-1]
    coordinator = capture.Coordinator(config, FakeMaps(config))
    with startup_schedule(coordinator, directory), \
            patch.object(capture, 'wait_done', side_effect=synthetic_done):
        assert coordinator.run().exists()


# Five DISCOVERY records published and all five drained: the shape a real
# owned metrics lane was measured at, and the one its oracle must accept.
OWNED_DISCOVERY_PRODUCED = 5 * capture.evidence.RING_RECORD_STRIDES['DISCOVERY']


class FakeRing:
    """Byte positions that track the rows, the way a real ring's counters do.

    `consumed` is what the ring's owner already drained. Keeping the producer
    position derived rather than fixed is what lets a test move `rows` and still
    describe a ring the kernel could have produced.
    """

    def __init__(self, rows, consumed=0, stride=0):
        self.rows, self.closed = rows, False
        self.consumed, self.stride = consumed, stride
        self.fd = os.open('/dev/null', os.O_RDONLY)

    def positions(self):
        assert not self.closed
        return (self.consumed, self.consumed + self.stride * len(self.rows))

    def read_records(self, positions):
        assert not self.closed and positions == self.positions()
        return self.rows

    def close(self):
        if not self.closed:
            self.closed = True
            os.close(self.fd)


def _auxiliary_rows(table, base):
    """Exact-shape auxiliary rows from one shape table, in table order."""
    return [{'id': base + index, 'name': name, 'type': kind,
             'bytes_key': key, 'bytes_value': value, 'max_entries': entries,
             'map_flags': accepted[0], 'bytes_memlock': 64, 'frozen': 0, 'btf_id': 7}
            for index, (name, (kind, key, value, entries, accepted)) in enumerate(table.items())]


def _owned_watchdog_present(observer_pid, workload_pid):
    """Whether the lane observer currently has a verified watchdog child.

    Live census with the custody verification: hook maps are synthesized
    only beside a real marker child, so a synthesized (maps, no watchdog)
    mix can never go green quietly (the coordinator correlation would
    refuse it regardless). Unreadable records mean absent here; the
    coordinator's own census still fails closed on them.
    """
    deadline = time.monotonic() + 5
    try:
        children = c._children(observer_pid, c._tasks(observer_pid, deadline), deadline)
    except (OSError, c.CustodyError):
        return False
    for pid in children:
        if pid == workload_pid:
            continue
        try:
            if c.is_owned_watchdog_child(observer_pid, pid, workload_pid, deadline):
                return True
        except (OSError, c.CustodyError):
            continue
    return False


class FakeMaps(capture.LiveMaps):
    def __init__(self, config):
        self.config, self.owner, self.cpus = config, None, [0]
        self.fds, self.fd_by_id, self.rings = [], {}, {}
        self.opened_rings, self.closed_fds = [], []
        self.calls = []
        self.inventory_ms_counts = []
        definitions = capture.live_expected_maps(config.variant)
        self.maps = [capture.dumper.normalize_map_metadata({
            'id': index + 100, 'name': name, 'type': capture.MAP_TYPES[row['type']],
            'bytes_key': row['key_size'], 'bytes_value': row['value_size'],
            'max_entries': row['max_entries'],
            'flags': capture.LIVE_IMAGE_MAP_FLAGS.get(name, row['flags'])}, index + 100)
            for index, (name, row) in enumerate(sorted(definitions.items()))]

    def inventory(self, group, deadline):
        capture.remaining(deadline)
        group.snapshot(deadline)
        self.calls.append(('inventory', deadline))
        maps = copy.deepcopy(self.maps)
        origin = 'owned' if self.config.lane in capture.OWNED_LANES else 'external'
        if origin == 'owned':
            maps = _auxiliary_rows(capture.IDENTITY_MAP_SHAPES, 4000) + maps
            if _owned_watchdog_present(group.pid, self.config.workload_pid):
                maps = _auxiliary_rows(capture.MEMBER_STOP_MAP_SHAPES, 5000) + maps
        rows, member_stop = capture.partition_member_stop_maps(maps, origin)
        kept, _identity = capture.partition_identity_maps(rows, origin)
        capture.validate_inventory(kept, self.config.variant)
        self.inventory_ms_counts.append(len(member_stop))
        return kept, member_stop

    def pin(self, maps, deadline):
        capture.remaining(deadline)
        for item in maps:
            self.fds.append(os.open('/dev/null', os.O_RDONLY))
            self.fd_by_id[item['id']] = self.fds[-1]

    def dump(self, item, deadline, bound):
        capture.remaining(deadline)
        # Only a dumpable map is ever dumped. A cgroup_array has no userspace
        # lookup, so fabricating an empty dump for it here is exactly the
        # evidence the refusal oracle exists to refuse.
        assert item['oracle'] == 'dump', item
        self.calls.append((item['name'], deadline))
        name, size = item['name'], item['bytes_value']
        workers = [row for row in capture.ready_roster(self.config, deadline) if row['role'] == 'worker']
        controls = {'COOKIE_CTL': [262144, int(self.config.mode != 'metrics'), 0, 0, 0],
                    'OWNER_CTL': [16448, len(workers), 0, 0, 0, 0, 0],
                    'ROOT_CTL': [int(self.config.lane in capture.OWNED_LANES)] + [0] * 7}
        # Empty is the honest dump of an unpopulated hash, prog_array or
        # percpu_hash, and only of those: it is never a stand-in for a map the
        # kernel would not let userspace read at all.
        cells = []
        if name in controls:
            raw = struct.pack('<' + 'Q' * len(controls[name]), *controls[name])
            cells = [{'key': [0] * 4, 'value': list(raw)}]
        elif name == 'START':
            for worker in workers:
                index = worker['call_index']
                if self.config.workload_mode == 'blocked':
                    lines = [line.removeprefix('P11SCOPE_POINTERS ') for line in self.config.workload_log.read_text().splitlines()
                             if line.startswith('P11SCOPE_POINTERS ')]
                    pointer = json.loads(lines[0])['unknown_mechanism']
                    raw = fixtures.start_bytes(capture.evidence, 0x301 + index,
                        target=30 if index == 1 else None, mechanism_ptr=pointer if index == 0 else 0,
                        capture=capture.evidence.ARG_READ_FAILURE if index >= 2 else 0)
                    slot = 7 if index == 0 else 29
                else:
                    raw = fixtures.start_bytes(capture.evidence, 0x401 + index, attr_type=2 - index,
                                               capture=capture.evidence.ARG_READ_FAILURE)
                    slot = 7 + index
                key = struct.pack('<QII', (worker['pid'] << 32) | worker['tid'], slot, 0)
                cells.append({'key': list(key), 'value': list(raw)})
        elif item['type'] in ('array', 'percpu_array'):
            for index in range(item['max_entries']):
                value = list(bytes(size))
                if name == 'EVIDENCE' and index == 5 and self.config.workload_mode == 'faults':
                    value = list(struct.pack('<Q', 2))
                cell = {'key': list(struct.pack('<I', index))}
                cell.update({'values': [{'cpu': 0, 'value': value}]} if item['type'] == 'percpu_array' else {'value': value})
                cells.append(cell)
        normalized = capture.dumper.normalize_map_dump(cells, item, possible_cpus=self.cpus)
        assert len(capture.encoded(normalized)) <= bound
        return normalized

    def refuse(self, item, deadline):
        capture.remaining(deadline)
        assert item['oracle'] == 'refused-lookup', item
        # Live refusal probes through the retained fd (KeyError when
        # the map was never pinned); the fake enforces the same
        # ordering so an unpinned refusal fails here, not on the host.
        assert item['id'] in self.fd_by_id, item
        self.calls.append((item['name'], deadline))
        # What a real bpf(BPF_MAP_LOOKUP_ELEM) answers for every key of a map
        # whose ops define no map_fd_sys_lookup_elem, empty or populated.
        return capture.dumper.normalize_refused_lookup(
            [{'key': list(struct.pack('<I', index)), 'errno': capture.dumper.ENOTSUPP}
             for index in range(item['max_entries'])], item)

    def frames(self, pid, maps, deadline, bound):
        capture.remaining(deadline)
        tasks = capture.ready_roster(self.config, deadline)
        stream = []
        for item in maps:
            for task in tasks:
                if item['name'] == 'ROOT_AFFILIATION' and self.config.lane in capture.OWNED_LANES:
                    raw = struct.pack('<Q', 1)
                elif item['name'] == 'TASK_COOKIE' and task['role'] == 'leader' and self.config.mode != 'metrics':
                    raw = struct.pack('<Q', 1)
                elif item['name'] == 'THREAD_OWNER' and task['role'] == 'worker':
                    raw = bytearray(560)
                    struct.pack_into('<Q', raw, 0, (task['pid'] << 32) | task['tid'])
                    struct.pack_into('<QQII', raw, 520, 0, 0, 1, 1)
                else:
                    continue
                stream.append(capture.dumper.TASK_STORAGE_HEADER.pack(capture.dumper.TASK_STORAGE_MAGIC, 1,
                    item['id'], task['pid'], task['tid'], len(raw)) + raw)
        stream.append(capture.dumper.TASK_STORAGE_HEADER.pack(capture.dumper.TASK_STORAGE_MAGIC, 2, 0, 0, 0, 0))
        return b''.join(stream)

    def open_rings(self, maps, deadline):
        for name in ('DISCOVERY', 'EVENTS'):
            rows, consumed = [], 0
            if name == 'DISCOVERY' and self.config.lane in capture.OWNED_LANES:
                # `p11scope run` drains its own DISCOVERY ring on every capture
                # tick, before the attach-complete line the canary waits for,
                # so a healthy owned lane retains nothing: the five records it
                # published survive only in the producer position.
                consumed = OWNED_DISCOVERY_PRODUCED
            if name == 'EVENTS' and self.config.workload_mode == 'matrix' and self.config.mode != 'metrics':
                for index in range(28):
                    kwargs = {}
                    if 'unsafe' in self.config.lane:
                        e = capture.evidence
                        kwargs = {
                            1: dict(shape=1, p0=e.ALIASES['pss_hash'], p1=e.ALIASES['pss_mgf'], p2=e.ALIASES['pss_salt']),
                            2: dict(shape=3, p0=e.ALIASES['gcm220_iv'], p1=e.ALIASES['gcm220_aad'], p2=e.ALIASES['gcm220_tag']),
                            3: dict(mechanism=0x1087, shape=4, p0=e.ALIASES['gcm240_iv'], p1=e.ALIASES['gcm240_aad'], p2=e.ALIASES['gcm240_tag']),
                            4: dict(mechanism=e.UNKNOWN), 5: dict(mechanism=e.MAXIMUM),
                            6: dict(attrs=(e.ALIASES['template_type'], *e.POLICY_BOOLEAN_TYPES[:6]), attr_count=7, attr_total=7, attr_bools=0x3F, attr_seen=0x3F),
                            7: dict(attrs=(e.ALIASES['template_type'], *e.POLICY_BOOLEAN_TYPES[6:]), attr_count=6, attr_total=6, attr_bools=0x7C0, attr_seen=0x7C0),
                            8: dict(attrs=(1,), attr_count=1, attr_total=1, capture=e.ARG_READ_FAILURE),
                            9: dict(attrs=(2,), attr_count=1, attr_total=1, capture=e.ARG_READ_FAILURE),
                        }.get(index, {})
                    raw = bytearray(fixtures.event_bytes(index, **kwargs))
                    struct.pack_into('<Q', raw, 16, (self.config.workload_pid << 32) | self.config.workload_pid)
                    rows.append(bytes(raw))
            reader = FakeRing(rows, consumed, capture.evidence.RING_RECORD_STRIDES[name])
            self.rings[name] = reader
            self.opened_rings.append(reader)

    def close(self):
        self.closed_fds.extend(self.fds)
        super().close()


def first_refusal(pid, directory):
    owner = c.Custody()
    original_launch = owner.launch
    test_handles = []
    calls = []
    original_signal = signal.pidfd_send_signal
    def launch(*args, **kwargs):
        child = original_launch(*args, **kwargs)
        test_handles.append(os.dup(child.group.fd))
        return child
    def refuse(fd, sig, *args):
        calls.append((fd, sig))
        if sig == signal.SIGSTOP and any(g.pid == pid and g.fd == fd for g in owner.groups):
            raise PermissionError('injected workload STOP refusal')
        return original_signal(fd, sig, *args)
    config = config_for(pid, directory)
    try:
        with patch.object(c, 'Custody', return_value=owner), \
                patch.object(owner, 'launch', side_effect=launch), \
                patch.object(signal, 'pidfd_send_signal', side_effect=refuse), \
                patch.object(capture, 'wait_done', side_effect=synthetic_done):
            try:
                capture.capture(config)
            except (PermissionError, c.CustodyError, capture.CaptureError):
                pass
            else:
                raise AssertionError('STOP refusal was accepted')
        observer = next(g for g in owner.groups if g.role == 'observer')
        workload = next(g for g in owner.groups if g.role == 'workload')
        assert (observer.fd, signal.SIGSTOP) in calls
        assert (observer.fd, signal.SIGCONT) in calls, 'coordinator omitted original observer CONT'
        assert (workload.fd, signal.SIGCONT) not in calls
        assert all(g.closed for g in owner.groups), 'coordinator retained owned descriptors'
        assert not (Path(directory) / 'mapdump_manifest_aggregate-only-metrics.json').exists()
        for fd in test_handles:
            assert select.select([fd], [], [], 1)[0]
            try:
                os.waitid(os.P_PIDFD, fd, os.WEXITED | os.WNOHANG)
            except ChildProcessError:
                pass
            else:
                raise AssertionError('observer was not reaped')
    finally:
        # Independently retained handles bound RED teardown as well as GREEN.
        for fd in test_handles:
            try:
                original_signal(fd, signal.SIGCONT)
            except ProcessLookupError:
                pass
        if owner.active:
            owner.close()
        for fd in test_handles:
            os.close(fd)


def complete_metrics(pid, directory):
    config = config_for(pid, directory)
    source = FakeMaps(config)
    replays = []
    replay = capture.evidence.assert_stopped_snapshot
    def check(manifest, prefix):
        replays.append((manifest, Path(prefix)))
        if len(replays) == 2:
            assert not (Path(directory) / f'mapdump_manifest_{config.lane}.json').exists()
            assert all(reader.closed for reader in source.opened_rings)
        return replay(manifest, prefix)
    with patch.object(capture, 'wait_done', side_effect=synthetic_done), \
            patch.object(capture.evidence, 'assert_stopped_snapshot', side_effect=check):
        manifest = capture.capture(config, source)
    assert manifest.exists() and len(replays) == 2
    assert replays[0][1].parent != Path(directory) and replays[1][1] == config.prefix
    assert not list(Path(directory).glob(f'.{config.lane}.*'))
    assert all(reader.closed for reader in source.opened_rings)
    assert config.finish.exists()
    assert len({deadline for _, deadline in source.calls}) == 1
    for fd in source.closed_fds:
        try:
            os.fstat(fd)
        except OSError:
            pass
        else:
            raise AssertionError('map reference not closed')


def shell_wait_failure(directory, mode):
    directory = Path(directory)
    workload = directory / 'canary_workload'
    workload.write_text('#!/bin/sh\ntouch "$3"\nexec sleep 30\n')
    workload.chmod(0o700)
    shell = (ROOT / 'scripts/verify-canaries.sh').read_text()
    def function(name):
        return shell.split(name + '() {', 1)[1].split('\n}\n', 1)[0].join((name + '() {', '\n}\n'))
    capture_selection = 'case $CAPTURE_MODE in\n' + shell.split(
        'case $CAPTURE_MODE in\n', 1)[1].split('\nesac', 1)[0] + '\nesac\n'
    program = ('set -eu\nWORK=' + str(directory) + '\n'
        'WPID=\nWORKLOAD_STARTTIME=\nTARGET_BITS=64\n'
        'CAPTURE_MODE=full\n' + capture_selection
        + 'CANARY_WORKLOAD="$WORK/canary_workload"\n'
        'MATRIX_PROVIDER="$WORK/matrix-provider.so"\nPRIVACY_PROVIDER="$WORK/privacy-provider.so"\n'
        'P11SCOPE_DEFAULT=/bin/true\nP11SCOPE_FEATURE=/bin/true\n'
        'TASK_STORAGE_READER=/bin/true\nTASK_STORAGE_OBJECT=/bin/true\n'
        'process_starttime() { echo 1; }\n'
        'process_matches_starttime() { kill -0 "$1"; }\n'
        'signal_verified_process() { kill -"$1" "$2"; }\n'
        'reclaim_root_output() { :; }\n'
        'sudo() { :; }\nassert_lanes() { :; }\npython3() { :; }\n'
        'WAIT_FAILED=\nwait() { if [ -z "$WAIT_FAILED" ]; then WAIT_FAILED=1; return 127; fi; command wait "$@"; }\n'
        + function('cleanup') + 'trap cleanup EXIT\n' + function('refuse_lane_destinations')
        + function('run_lane') + function('run_start_lane')
        + ('run_lane aggregate-only-metrics default metrics\n' if mode == 'matrix' else
           'run_start_lane default-safe-start default blocked 4 --hostile-starts\n')
        + 'echo "=== canary matrix: ALL OK ==="\n')
    result = subprocess.run(['sh', '-c', program], capture_output=True, text=True, timeout=4)
    assert result.returncode != 0 and 'ALL OK' not in result.stdout, result
    assert '127' in result.stdout, result


def coordinator_case(pid, directory, case):
    if case.startswith('shell:'):
        return shell_wait_failure(directory, case.split(':', 1)[1])
    kind, _, detail = case.partition(':')
    lane = detail if kind in ('native', 'binding') else 'aggregate-only-metrics'
    if kind == 'binding':
        lane, detail = detail.split(':', 1)
    config = config_for(pid, directory, lane)
    source = FakeMaps(config)
    coordinator = capture.Coordinator(config, source)
    owner, test_handles, signals, checks, replay_paths = c.Custody(), [], [], [], []
    original_launch, original_signal = owner.launch, signal.pidfd_send_signal
    original_check = coordinator.check
    original_replay, original_dump, original_frames = capture.evidence.assert_stopped_snapshot, source.dump, source.frames
    original_refuse = source.refuse
    original_inventory, original_positions = source.inventory, source.positions
    original_stopped_rows = capture.stopped_rows
    roster_samples, start_dumps = {}, 0
    original_handlers = {number: signal.getsignal(number) for number in (signal.SIGINT, signal.SIGTERM)}
    original_mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
    expected_success = kind in ('native', 'immediate_exit', 'idle_owner', 'epoch_sample')
    initial_descriptors = open_descriptors()
    failed_resume = False
    replay_count, inventory_count, position_count = 0, 0, 0
    sentinel = Path(directory) / 'unrelated.sentinel'
    sentinel.write_bytes(b'preserve unrelated bytes')
    if kind == 'fifo' and detail == 'ready':
        config.ready.unlink()
        os.mkfifo(config.ready, 0o600)
    if kind == 'stale':
        destination = Path(directory) / ('mapdump_START_aggregate-only-metrics.json' if detail == 'ordinary'
                                       else 'mapdump_manifest_aggregate-only-metrics.json')
        destination.write_bytes(b'preserve stale bytes')
    if kind == 'policy':
        if detail == 'ignored':
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
        else:
            signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM})
    if kind == 'config':
        if detail == 'lane':
            config.privacy = 'allowlisted'
        elif detail == 'width':
            config.target_bits = 16
        else:
            roster = json.loads(config.ready.read_text())
            roster['tasks'].append(dict(roster['tasks'][0]))
            config.ready.write_text(json.dumps(roster))
    if kind in ('immediate_exit', 'immediate_bad_exit'):
        config.observer_args = [sys.executable, '-c',
            f"import signal,time,sys; signal.signal(signal.SIGCONT,lambda *_: sys.exit({0 if kind == 'immediate_exit' else 7})); "
            # The coordinator may stop it right after the capturing line, so
            # that line comes last.
            "print('fixture - privacy=aggregate-only',flush=True); "
            "print('p11scope: capturing: 208 probe(s) attached; stop with Ctrl-C',flush=True); time.sleep(10)"]
    if kind == 'missing_privacy':
        # Attach-complete without any privacy frame: readiness must succeed on
        # the capturing line, the capture must run to a clean exit, and only
        # the post-exit privacy proof may refuse it.
        config.observer_args = [sys.executable, '-c',
            "import time; print('p11scope: capturing: 208 probe(s) attached; stop with Ctrl-C',flush=True); time.sleep(.2)"]
    def launch(*args, **kwargs):
        observer = original_launch(*args, **kwargs)
        test_handles.append(os.dup(observer.group.fd))
        if kind == 'fifo':
            (Path(directory) / 'fifo-observer.pid').write_text(str(observer.popen.pid))
        return observer
    def send(fd, number, *args):
        nonlocal failed_resume
        signals.append((fd, number))
        if number == signal.SIGSTOP and any(group.fd == fd and group.role == 'workload' for group in owner.groups):
            if config.workload_mode == 'matrix':
                assert config.done.is_file(), 'matrix STOP preceded DONE'
                assert capture.read_json(config.done, deadline=coordinator.stopped_deadline)['generation'] == config.generation
        if kind == 'resume' and number == signal.SIGCONT and not failed_resume:
            failed_resume = True
            raise PermissionError('resume sentinel raw material')
        return original_signal(fd, number, *args)
    def check(phase, deadline=None):
        checks.append(phase)
        original_check(phase, deadline)
        if kind == 'fifo' and detail == 'done' and phase == 'GO-created':
            observer = next(group for group in owner.groups if group.role == 'observer')
            assert all(row[1] == 'T' for row in observer.snapshot(deadline).values())
            assert config.go.is_file()
            os.mkfifo(config.done, 0o600)
        if kind in ('phase', 'cancel') and phase == detail:
            if kind == 'cancel':
                os.kill(os.getpid(), signal.SIGTERM)
                original_check(phase, deadline)
            raise AssertionError('SECRET_RAW_CONTEXT')
        if kind == 'ring_open' and phase == 'rings-retained':
            raise OSError('injected after both retained readers')
    def replay(manifest, prefix):
        nonlocal replay_count
        replay_count += 1
        replay_paths.append(Path(prefix))
        assert not (Path(directory) / f'mapdump_manifest_{config.lane}.json').exists()
        if replay_count == 2:
            assert not owner.active and all(group.closed for group in owner.groups)
            assert all(reader.closed for reader in source.opened_rings)
        if kind == 'replay' and replay_count == int(detail):
            raise AssertionError('SECRET_RAW_CONTEXT')
        return original_replay(manifest, prefix)
    def inventory(group, deadline):
        nonlocal inventory_count
        inventory_count += 1
        maps = original_inventory(group, deadline)
        if kind == 'inventory':
            if detail == 'definition':
                maps[0][0]['max_entries'] += 1
                capture.validate_inventory(maps[0], config.variant)
            elif inventory_count == 2:
                maps[0][0]['id'] += 9000
        return maps
    def stopped_rows(group, deadline, expected):
        rows = original_stopped_rows(group, deadline, expected)
        roster_samples[group.role] = roster_samples.get(group.role, 0) + 1
        if kind == 'roster' and group.role == detail and roster_samples[group.role] == 2:
            rows[0]['generation'] += 1
        return rows
    def positions():
        nonlocal position_count
        position_count += 1
        result = original_positions()
        if kind == 'ring' and position_count == 2:
            result[detail] = (0, 8)
        return result
    def dump(item, deadline, bound):
        nonlocal start_dumps
        if kind == 'deadline':
            time.sleep(.1)
        rows = original_dump(item, deadline, bound)
        if kind == 'population' and item['name'] == 'COOKIE_CTL':
            rows[0]['value'][8] = '01'
        if kind == 'binding' and item['name'] == 'START':
            start_dumps += 1
            raw = bytearray(capture.evidence.bpftool_bytes(rows[0]['key'], 16))
            value = bytearray(capture.evidence.bpftool_bytes(rows[0]['value'], 288))
            if detail == 'tid':
                struct.pack_into('<Q', raw, 0, (pid << 32) | pid)
            elif detail == 'padding':
                struct.pack_into('<I', raw, 12, 1)
            elif detail == 'slot':
                struct.pack_into('<I', raw, 8, 512)
            elif detail == 'session':
                struct.pack_into('<Q', value, 8, 0xDEAD)
            elif detail == 'slot_relationship':
                struct.pack_into('<I', raw, 8, 29)
            elif detail == 'key_change' and start_dumps > 1:
                struct.pack_into('<I', raw, 8, 8)
            rows[0]['key'], rows[0]['value'] = list(raw), list(value)
        return rows
    def refuse(item, deadline):
        # A refusal is a kernel observation, so mutate what the kernel is
        # pretended to have answered and let the same normalization the live
        # acquisition performs decide. A value, a readable errno and no
        # refusal at all must each be refused where the map is read.
        if kind == 'refuse':
            cells = {'value': [{'key': [0] * 4, 'value': [0] * item['bytes_value']}],
                     'errno': [{'key': [0] * 4, 'errno': 0}]}.get(detail, [])
            return capture.dumper.normalize_refused_lookup(cells, item)
        return original_refuse(item, deadline)
    def frames(*args):
        raw = original_frames(*args)
        if kind == 'epoch_sample':
            epoch_id = next(item['id'] for item in source.maps if item['name'] == 'PROC_EPOCH')
            values = (fixtures.StoppedPopulationTests.epoch_value((), (), 4, 0), bytes(152))
            # These are iterator identities, never stopped-roster members.
            return b''.join(capture.dumper.TASK_STORAGE_HEADER.pack(
                capture.dumper.TASK_STORAGE_MAGIC, 1, epoch_id, task, task, len(value)) + value
                for task, value in zip((0xffff0001, 0xffff0002), values)) + raw
        if kind == 'frames':
            return raw[:-1]
        if kind == 'cookie':
            cookie_id = next(item['id'] for item in source.maps if item['name'] == 'TASK_COOKIE')
            return (capture.dumper.TASK_STORAGE_HEADER.pack(capture.dumper.TASK_STORAGE_MAGIC, 1,
                    cookie_id, pid, pid, 8) + struct.pack('<Q', 1) + raw)
        if kind == 'idle_owner':
            # The leader holds no lease at STOP (matrix DONE already returned
            # it), so its retained THREAD_OWNER is idle (all-zero). Reconcile
            # accepts it outside the leased population; the staged bytes must
            # likewise exclude it or the replay's byte count mismatches.
            owner_id = next(item['id'] for item in source.maps if item['name'] == 'THREAD_OWNER')
            return (capture.dumper.TASK_STORAGE_HEADER.pack(capture.dumper.TASK_STORAGE_MAGIC, 1,
                    owner_id, pid, pid, 560) + bytes(560) + raw)
        if kind == 'binding' and detail == 'owner_count':
            raw = bytearray(raw)
            offset = 0
            while offset < len(raw):
                header = capture.dumper.TASK_STORAGE_HEADER.unpack_from(raw, offset)
                if header[5] in (544, 560):
                    struct.pack_into('<I', raw, offset + capture.dumper.TASK_STORAGE_HEADER.size + 536, 2)
                offset += capture.dumper.TASK_STORAGE_HEADER.size + header[5]
            return bytes(raw)
        return raw
    errors = []
    try:
        with ExitStack() as stack:
            for target, attr, kwargs in (
                (c, 'Custody', {'return_value': owner}), (owner, 'launch', {'side_effect': launch}),
                (signal, 'pidfd_send_signal', {'side_effect': send}),
                (coordinator, 'check', {'side_effect': check}),
                (capture.evidence, 'assert_stopped_snapshot', {'side_effect': replay}),
                (source, 'inventory', {'side_effect': inventory}),
                (source, 'positions', {'side_effect': positions}),
                (capture, 'stopped_rows', {'side_effect': stopped_rows}),
                (source, 'dump', {'side_effect': dump}), (source, 'refuse', {'side_effect': refuse}),
                (source, 'frames', {'side_effect': frames})):
                stack.enter_context(patch.object(target, attr, **kwargs))
            if kind not in ('native', 'binding', 'fifo'):
                stack.enter_context(patch.object(capture, 'wait_done', side_effect=synthetic_done))
            if kind == 'terminal_restore':
                set_signal = signal.signal
                failed_restore = []
                def restore_failed(number, handler):
                    if not owner.active and number == signal.SIGINT and handler == original_handlers[number] and not failed_restore:
                        failed_restore.append(number)
                        raise OSError('SECRET_RAW_CONTEXT')
                    return set_signal(number, handler)
                stack.enter_context(patch.object(signal, 'signal', side_effect=restore_failed))
            if kind == 'deadline':
                stack.enter_context(patch.object(capture, 'STOP_SECONDS', .08))
            if kind == 'missing_privacy':
                # Test-only budget: the RED harness never reaches readiness on
                # a capturing-only log, so expiry must stay inside the probe's
                # hang guard; GREEN readiness succeeds immediately.
                stack.enter_context(patch.object(capture, 'READY_SECONDS', 2))
            if kind == 'boundary':
                if detail == 'pin':
                    def pin_failed(*args):
                        source.fds.append(os.open('/dev/null', os.O_RDONLY))
                        raise OSError('SECRET_RAW_CONTEXT')
                    stack.enter_context(patch.object(source, 'pin', side_effect=pin_failed))
                elif detail == 'open_rings':
                    def open_failed(*args):
                        reader = FakeRing([])
                        source.rings['DISCOVERY'] = reader
                        source.opened_rings.append(reader)
                        raise OSError('SECRET_RAW_CONTEXT')
                    stack.enter_context(patch.object(source, 'open_rings', side_effect=open_failed))
                elif detail == 'ring_records':
                    stack.enter_context(patch.object(source, 'ring_records', side_effect=OSError('SECRET_RAW_CONTEXT')))
                elif detail == 'fsync':
                    stack.enter_context(patch.object(os, 'fsync', side_effect=OSError('SECRET_RAW_CONTEXT')))
                elif detail == 'ring_close':
                    ring_close = FakeRing.close
                    def ring_close_failed(reader):
                        ring_close(reader)
                        if reader is source.opened_rings[0]:
                            raise OSError('SECRET_RAW_CONTEXT')
                    stack.enter_context(patch.object(FakeRing, 'close', ring_close_failed))
            if kind == 'bytes':
                # The aggregate is geometry-derived now, not flat: pin
                # enforcement by exhausting the computed budget itself.
                stack.enter_context(patch.object(
                    capture.dumper, 'acquisition_budget', return_value=0))
            if kind == 'close':
                close = source.close
                def close_failed():
                    close()
                    raise OSError('SECRET_RAW_CONTEXT') from PermissionError('second cleanup secret')
                stack.enter_context(patch.object(source, 'close', side_effect=close_failed))
            if kind == 'publication':
                publish = coordinator.files.publish
                def publish_failed(staged, destination):
                    if detail == 'collision':
                        destination.write_bytes(b'preserve raced destination')
                        return publish(staged, destination)
                    publish(staged, destination)
                    raise OSError('SECRET_RAW_CONTEXT')
                stack.enter_context(patch.object(coordinator.files, 'publish', side_effect=publish_failed))
            if kind in ('rollback', 'stage_remove'):
                unlink = Path.unlink
                refused = []
                def unlink_failed(path, *args, **kwargs):
                    if not refused and path.name.startswith('mapdump_'):
                        refused.append(path)
                        raise PermissionError('SECRET_RAW_CONTEXT')
                    return unlink(path, *args, **kwargs)
                stack.enter_context(patch.object(Path, 'unlink', unlink_failed))
                if kind == 'rollback':
                    stack.enter_context(patch.object(capture.evidence, 'assert_stopped_snapshot', side_effect=AssertionError('SECRET_RAW_CONTEXT')))
            # The promptness clocks below start at refusal entry: the setup
            # above (config, fixtures, patch stack) is test scaffolding, and
            # this probe subprocess already paid python startup before this
            # function ran. The product property is how fast the coordinator
            # refuses once invoked.
            refusal_started_at = time.monotonic()
            try:
                result = coordinator.run()
            except capture.CaptureError as error:
                errors.append(str(error))
                assert 'SECRET' not in str(error) and 'raw material' not in str(error)
                assert error.__suppress_context__
            else:
                assert expected_success, ('unexpected successful capture', case)
                assert result.is_file()
        assert bool(errors) != expected_success, (case, errors)
        if kind == 'inventory':
            # The failure record must be exactly the intended one: a generic
            # assertion would also accept a wrapper-shape TypeError, which is
            # how these twins once passed vacuously.
            if detail == 'definition':
                assert errors == ['map definition mismatch name=ASYNC_FUNCTIONS'], errors
            else:
                assert errors == ['map inventory changed during acquisition'], errors
        if kind == 'refuse':
            # Where the failure lands matters: the map is read once, so an
            # invented refusal must die there, not survive into a receipt.
            assert errors[0].startswith('refuse-CGROUP_FILTER: RuntimeError'), errors
            assert not list(Path(directory).glob('mapdump_CGROUP_FILTER_*'))
        if kind == 'missing_privacy':
            # Readiness succeeded (the capturing line was present) and the
            # observer exited cleanly; only the post-exit privacy proof refuses.
            assert errors and 'observer privacy marker missing' in errors[0], errors
        assert not owner.active and all(group.closed for group in owner.groups)
        assert all(reader.closed for reader in source.opened_rings)
        assert sentinel.read_bytes() == b'preserve unrelated bytes'
        if kind == 'fifo':
            assert open_descriptors() == initial_descriptors | set(test_handles)
            assert time.monotonic() - refusal_started_at < 2, 'FIFO refusal was not prompt'
            assert not source.opened_rings and not source.closed_fds
            if detail == 'ready':
                assert not owner.groups and not test_handles and not config.observer_log.exists()
                assert not config.go.exists() and not config.finish.exists()
            else:
                observer = next(group for group in owner.groups if group.role == 'observer')
                assert (observer.fd, signal.SIGSTOP) in signals
                assert (observer.fd, signal.SIGCONT) in signals
                assert config.finish.is_file()
        if kind == 'policy':
            assert not owner.groups and not test_handles
            if detail == 'ignored':
                assert signal.getsignal(signal.SIGTERM) == signal.SIG_IGN
            else:
                assert signal.SIGTERM in signal.pthread_sigmask(signal.SIG_BLOCK, set())
        if kind == 'stale':
            assert destination.read_bytes() == b'preserve stale bytes'
            assert not owner.groups and not test_handles
        elif not expected_success:
            assert not (Path(directory) / f'mapdump_manifest_{config.lane}.json').exists()
            published = list(Path(directory).glob('mapdump_*'))
            if kind == 'publication' and detail == 'collision':
                assert len(published) == 1 and published[0].read_bytes() == b'preserve raced destination'
            else:
                assert not published, published
            assert not list(Path(directory).glob(f'.{config.lane}.*'))
        if kind == 'close':
            assert 'OSError' in errors[0] and 'PermissionError' in errors[0]
        if coordinator.go_created and config.workload_mode == 'matrix':
            assert config.finish.exists()
        if kind == 'deadline':
            assert 'deadline expired' in errors[0] and time.monotonic() - refusal_started_at < 2
        if kind in ('resume', 'immediate_bad_exit'):
            groups = {group.role: group for group in owner.groups}
            assert (groups['observer'].fd, signal.SIGCONT) in signals
            assert (groups['workload'].fd, signal.SIGCONT) in signals
        if expected_success:
            assert replay_count == 2 and replay_paths[0].parent != Path(directory)
        if kind == 'idle_owner' and not errors:
            retained = Path(directory) / f'mapdump_THREAD_OWNER_{config.lane}.bin'
            assert retained.is_file() and len(retained.read_bytes()) == 0, 'idle owner bytes were staged'
        if kind == 'epoch_sample' and not errors:
            manifest = json.loads(result.read_text())
            epoch = next(item for item in manifest if item['name'] == 'PROC_EPOCH')
            receipt = json.loads(Path(epoch['snapshot']['receipt']).read_text())
            surface = next(row for row in receipt['surfaces'] if row['id'] == epoch['id'])
            assert set(surface) == {'id', 'acquisition_id', 'phase', 'size', 'sha256', 'record_count'}
            assert (surface['phase'], surface['record_count'], surface['size']) == ('sampled', 2, 304)
            assert Path(epoch['file']).read_bytes() == (
                fixtures.StoppedPopulationTests.epoch_value((), (), 4, 0) + bytes(152))
            assert all(str(task) not in json.dumps(receipt) for task in (0xffff0001, 0xffff0002))
            assert [name for name, _ in source.calls].count('INSTANCE_GEN') == 1
        for fd in test_handles:
            assert select.select([fd], [], [], 1)[0]
            try:
                os.waitid(os.P_PIDFD, fd, os.WEXITED | os.WNOHANG)
            except ChildProcessError:
                pass
            else:
                raise AssertionError('observer ordinary wait was not owned and settled')
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, original_mask)
        for number, handler in original_handlers.items():
            signal.signal(number, handler)
        for fd in test_handles:
            try:
                original_signal(fd, signal.SIGCONT)
                original_signal(fd, signal.SIGKILL)
            except ProcessLookupError:
                pass
        if owner.active:
            owner.close()
        for fd in test_handles:
            os.close(fd)


def ready_bound_case(pid, directory, spec):
    """Per-kernel readiness bound runs with a faked kernel release.

    spec is pass_515 (ready immediately, must complete), fail_66 or
    fail_515 (never ready, must expire at the declared bound). The
    coordinator, custody and FakeMaps are all real; only os.uname is
    faked, so the production resolver maps the kernel to its bound and
    the elapsed clock proves which bound the run enforced. Expiry probes
    also virtualize the monotonic clock, so the full declared wait costs
    ~1 s of wall time; the passing probe keeps its literal clock as the
    real end-to-end completion proof.
    """
    release, never_ready = {'pass_515': ('5.15.221-ready-bound-test', False),
                            'fail_66': ('6.6.157-ready-bound-test', True),
                            'fail_515': ('5.15.221-ready-bound-test', True)}[spec]
    expected = {'pass_515': 30, 'fail_66': 20, 'fail_515': 30}[spec]
    config = config_for(pid, directory)
    if never_ready:
        # Never signal readiness: the observer must outlive the longest
        # declared bound so expiry always happens in the readiness loop,
        # and custody reaps it on the way out.
        config.observer_args = [sys.executable, '-c', 'import time; time.sleep(60)']
    source = FakeMaps(config)
    output = io.StringIO()
    with kernel_release(release), \
            patch.object(capture, 'wait_done', side_effect=synthetic_done), \
            contextlib.redirect_stdout(output), \
            ExitStack() as stack:
        if never_ready:
            stack.enter_context(virtual_monotonic())
        started = time.monotonic()
        try:
            manifest = capture.capture(config, source)
        except capture.CaptureError as error:
            assert never_ready, (spec, error)
            assert 'phase deadline expired' in str(error), str(error)
            manifest = None
        else:
            assert not never_ready, spec
        elapsed = time.monotonic() - started
    line = f'CANARY_READY_BOUND_DECLARED kernel={release} seconds={expected}'
    assert line in output.getvalue().splitlines(), output.getvalue()
    if never_ready:
        lower, upper = (20, 27) if spec == 'fail_66' else (30, 44)
        assert lower <= elapsed < upper, (spec, elapsed)
        assert not (Path(directory) / f'mapdump_manifest_{config.lane}.json').exists()
        assert not config.go.exists()
    else:
        assert manifest.is_file()


OWNED_OBSERVER = r'''import json, os, pathlib, subprocess, sys, time
root = pathlib.Path(sys.argv[0]).parent
control = json.loads((root / 'owned-control.json').read_text())
case = control['case']
args = sys.argv[1:]
assert len(args) == 20 and args[:3] == ['run', '-v', '--manifest']
assert args[4:10] == ['--mode', 'metrics', '--pause', 'never', '--duration', '35']
assert args[10] == '-o' and args[12] == '--'
assert args[15] == 'matrix'
ready, done, finish = (pathlib.Path(args[i]) for i in (16, 18, 19))
def marker():
    print('p11scope: capturing: 208 probe(s) attached; stop with Ctrl-C', flush=True)
    print('fixture - privacy=aggregate-only', flush=True)
def record(pid):
    with (root / 'owned-pids').open('a') as stream:
        stream.write(str(pid) + '\n')
record(os.getpid())
watchdog = None
if case == 'startup_threads':
    import threading
    while not (root / 'start-thread').exists():
        time.sleep(.001)
    threading.Thread(target=lambda: time.sleep(30), daemon=True).start()
    (root / 'thread-started').touch()
if case.startswith('capture_first'):
    marker()
    time.sleep(.08)
if case == 'death_unknown' or case.startswith('missing_ready'):
    child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])
    record(child.pid)
    if case.startswith('missing_ready'):
        marker()
        child.wait()
    time.sleep(.08)
    os._exit(7)
if case == 'wrong_executable':
    child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])
    record(child.pid)
    generation = int(pathlib.Path('/proc/%d/stat' % child.pid).read_text().rsplit(') ',1)[1].split()[19])
    ready.write_text(json.dumps(dict(schema='p11scope/canary-roster/v1', mode='matrix', pid=child.pid,
        tasks=[dict(pid=child.pid, tid=child.pid, generation=generation, role='leader', call_index=None)])))
else:
    child = subprocess.Popen(args[13:])
    record(child.pid)
if case in ('capture_first_watchdog', 'watchdog_death', 'watchdog_death_late',
              'watchdog_without_maps', 'inventory_ms_changed', 'inventory_ms_planted_add',
              'capture_first_ms_pids_churn', 'false_skip'):
    watchdog = subprocess.Popen(
        ['/proc/self/exe', control['watchdog_marker'], '/sys/fs/cgroup',
         '/run-test', str(child.pid)],
        executable=control['watchdog_stub'])
    record(watchdog.pid)
end = time.monotonic() + 3
while not ready.exists():
    assert child.poll() is None and time.monotonic() < end
    time.sleep(.005)
if case == 'extra_child':
    extra = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])
    record(extra.pid)
if case in ('stale_generation', 'foreign_ready'):
    roster = json.loads(ready.read_text())
    if case == 'stale_generation':
        roster['tasks'][0]['generation'] += 1
    else:
        roster['pid'] = control['outside_pid']
        roster['tasks'][0].update(pid=roster['pid'], tid=roster['pid'], generation=control['outside_generation'])
    ready.write_text(json.dumps(roster))
if case == 'missing_capture':
    # Never signal readiness: the expiry must happen in the readiness loop
    # regardless of host load, not win a race against this sleep.
    time.sleep(30)
elif not case.startswith('capture_first'):
    time.sleep(.08)
    marker()
while not done.exists():
    assert child.poll() is None
    time.sleep(.005)
if case == 'handoff_timeout':
    time.sleep(30)
assert not finish.exists(), 'FINISH preceded observer finalization'
facts = {'child_still_running': True, 'handoff_child_pid': child.pid,
         'scheduling': {'phase_mono_ns': {'loop_end_reason': 'expiry'}}}
member_stop_gap = {'name': 'run first-map stop',
                   'reason': 'the run first-map stop was unavailable; '
                             'descendants ran without first-map protection'}
if watchdog is None and case not in ('silent_zero', 'verdict_missing'):
    facts['skipped'] = [dict(member_stop_gap)]
    facts['completeness'] = 'PARTIAL'
if case == 'false_skip':
    facts['skipped'] = [dict(member_stop_gap)]
    facts['completeness'] = 'COMPLETE'
if case == 'verdict_missing':
    facts['skipped'] = [dict(member_stop_gap)]
    facts['completeness'] = 'COMPLETE'
if case == 'handoff_foreign':
    facts['handoff_child_pid'] = control['outside_pid']
elif case == 'handoff_end':
    facts['scheduling']['phase_mono_ns']['loop_end_reason'] = 'target_exit'
elif case == 'handoff_exited':
    facts['child_still_running'] = False
elif case == 'handoff_child_early_exit':
    child.terminate()
    child.wait()
if case != 'handoff_missing':
    pathlib.Path(args[11]).write_text(json.dumps({'evidence': facts}))
if watchdog is not None:
    watchdog.terminate()
    assert watchdog.wait(timeout=5) == -15, 'watchdog stub did not die on SIGTERM'
sys.exit(7 if case == 'observer_bad_exit' else 0)
'''


def owned_config(pid, directory, case, program, provider):
    directory = Path(directory)
    lane = 'owned-feature-metrics' if case.endswith('_feature') else 'owned-default-metrics'
    prefix = directory / lane
    executable = directory / 'owned-observer'
    executable.write_text('#!' + sys.executable + '\n' + OWNED_OBSERVER)
    executable.chmod(0o700)
    (directory / 'owned-control.json').write_text(json.dumps({'case': case,
        'outside_pid': pid, 'outside_generation': generation(pid),
        'watchdog_marker': _rust_watchdog_marker(),
        'watchdog_stub': str(Path(program).parent / 'watchdog-stub')}))
    (directory / 'matrix-manifest.json').write_text('{}')
    variant, mode, privacy, workload_mode = capture.LANES[lane]
    config = SimpleNamespace(lane=lane, variant=variant, mode=mode, privacy=privacy,
        workload_mode=workload_mode, workload_origin='owned', workload_pid=None, generation=None,
        target_bits=64, out_dir=directory, prefix=prefix, reader=Path(sys.executable), obj=Path(sys.executable),
        **{name: Path(f'{prefix}.{suffix}') for name, suffix in (
            ('ready', 'ready'), ('go', 'go'), ('done', 'done'), ('finish', 'finish'),
            ('observer_log', 'observer.log'), ('workload_log', 'observer.log'))})
    config.observer_args = [str(executable), 'run', '-v', '--manifest', str(directory / 'matrix-manifest.json'),
        '--mode', 'metrics', '--pause', 'never', '--duration', '35', '-o',
        str(prefix) + '.output', '--', program, provider, 'matrix', str(config.ready),
        str(config.go), str(config.done), str(config.finish)]
    return config


def owned_case(pid, directory, case, program, provider):
    config = owned_config(pid, directory, case, program, provider)
    source = FakeMaps(config)
    coordinator, owner = capture.Coordinator(config, source), c.Custody()
    handles, signals, waits, replays, readiness_deadlines = [], [], [], [], []
    retained_states = []
    launch, retain, send = owner.launch, owner.retain_observer_child, signal.pidfd_send_signal
    check, frames, dump, refuse = coordinator.check, source.frames, source.dump, source.refuse
    check_alive = c.Group.check_alive
    observer_wait = c.OwnedProcess.wait
    replay = capture.evidence.assert_stopped_snapshot
    positive = case.startswith(('ready_first', 'capture_first', 'startup_threads'))
    def launched(*args, **kwargs):
        readiness_deadlines.append(kwargs['deadline'])
        observer = launch(*args, **kwargs)
        handles.append(os.dup(observer.group.fd))
        return observer
    def retained(*args, **kwargs):
        assert args[3] == readiness_deadlines[0], 'owned readiness budget was reset'
        group = retain(*args, **kwargs)
        handles.append(os.dup(group.fd))
        assert group.wait_owner == 'observer' and group.origin == 'observer-child'
        assert all(process.group is not group for process in owner.processes)
        # While the observer is alive, this coordinator cannot consume its
        # child's ordinary status even when using its retained pidfd.
        try:
            os.waitid(os.P_PIDFD, group.fd, os.WEXITED | os.WNOHANG)
        except ChildProcessError:
            waits.append('ECHILD')
        else:
            raise AssertionError('coordinator stole observer child wait')
        return group
    def waited(process, deadline):
        if case == 'ready_first_terminal_barrier' and not owner.sealed:
            assert not config.finish.exists(), 'FINISH preceded observer terminal collection'
        return observer_wait(process, deadline)
    def sent(fd, number, *args):
        signals.append((fd, number))
        if number == signal.SIGSTOP:
            group = next(group for group in owner.groups if group.fd == fd)
            if group.role == 'workload':
                assert config.done.is_file(), 'owned workload STOP preceded DONE'
        return send(fd, number, *args)
    def checked(phase, deadline=None):
        check(phase, deadline)
        if case == 'handoff_cancel' and phase == 'owned-observer-wait':
            owner._record_signal(signal.SIGTERM, None)
            owner.check_cancelled()
        if case == 'death_stopped' and phase == 'workload-stopped':
            observer = next(group for group in owner.groups if group.role == 'observer')
            send(observer.fd, signal.SIGKILL)
            assert select.select([observer.fd], [], [], 1)[0]
            raise capture.CaptureError('injected observer death after workload STOP')
        if ((case == 'watchdog_death' and phase == 'observer-stopped')
                or (case == 'watchdog_death_late' and phase == 'after-identities')):
            stub = int(Path(directory, 'owned-pids').read_text().split()[2])
            os.kill(stub, signal.SIGTERM)
            end = time.monotonic() + 5
            while True:
                if Path(f'/proc/{stub}/stat').read_text().rsplit(') ', 1)[1].split()[0] == 'Z':
                    break
                assert time.monotonic() < end, 'watchdog stub did not become a zombie'
                time.sleep(.005)
    def checked_alive(group, deadline):
        check_alive(group, deadline)
        if (case == 'missing_ready_liveness_deadline' and group.role == 'observer'
                and coordinator.phase == 'owned-readiness'
                and coordinator.capture_ready(deadline)):
            # The observer has really started its unreported child. Force the
            # shared deadline to expire inside custody, not at check()/sleep.
            c._remaining(time.monotonic() - 1)
    def framed(*args):
        raw = frames(*args)
        header = capture.dumper.TASK_STORAGE_HEADER
        if case == 'root_missing':
            return raw[header.size + 8:]
        if case == 'root_invalid':
            raw = bytearray(raw)
            struct.pack_into('<Q', raw, header.size, 0x100000001)
            return bytes(raw)
        if case in ('cookie', 'owner'):
            name, size = ('TASK_COOKIE', 8) if case == 'cookie' else ('THREAD_OWNER', 560)
            item = next(item for item in source.maps if item['name'] == name)
            value = struct.pack('<Q', 1) + bytes(size - 8)
            return header.pack(capture.dumper.TASK_STORAGE_MAGIC, 1, item['id'], config.workload_pid,
                               config.workload_pid, size) + value + raw
        return raw
    def dumped(item, *args):
        rows = dump(item, *args)
        if (case == 'root_control' and item['name'] == 'ROOT_CTL') or (
                case == 'cookie_history' and item['name'] == 'COOKIE_CTL'):
            rows[0]['value'][8] = '01'
        if case == 'start' and item['name'] == 'START':
            rows.append({'key': list(bytes(16)), 'value': list(bytes(288))})
        return rows
    def refused(item, *args):
        if case == 'cgroup_value':
            return capture.dumper.normalize_refused_lookup(
                [{'key': [0] * 4, 'value': [0] * item['bytes_value']}], item)
        return refuse(item, *args)
    def replayed(manifest, prefix):
        replays.append(Path(prefix))
        assert not (Path(directory) / f'mapdump_manifest_{config.lane}.json').exists()
        if len(replays) == 2:
            observer = next(process for process in owner.processes if process.group.role == 'observer')
            assert observer.settled and observer.popen.returncode == 0
            workload = next(group for group in owner.groups if group.role == 'workload')
            assert workload.wait_owner == 'reaped', 'handoff workload ordinary wait was not consumed'
            assert not owner.active and all(group.closed for group in owner.groups)
        return replay(manifest, prefix)
    error = None
    # ready_first_515 replays the immediate-ready owned pass under a faked
    # 5.15 kernel, proving the 30 s legacy bound reaches the owned path
    # (launch deadline and owned readiness share the resolved value).
    bound_release = '5.15.221-ready-bound-test' if case == 'ready_first_515' else None
    bound_output = io.StringIO()
    try:
        with ExitStack() as stack:
            if case == 'startup_threads':
                stack.enter_context(startup_schedule(coordinator, directory))
            for target, name, side_effect in ((owner, 'launch', launched),
                    (owner, 'retain_observer_child', retained), (signal, 'pidfd_send_signal', sent),
                    (coordinator, 'check', checked), (source, 'frames', framed), (source, 'dump', dumped),
                    (source, 'refuse', refused),
                    (capture.evidence, 'assert_stopped_snapshot', replayed)):
                stack.enter_context(patch.object(target, name, side_effect=side_effect))
            stack.enter_context(patch.object(c.OwnedProcess, 'wait', side_effect=waited, autospec=True))
            if case == 'missing_ready_liveness_deadline':
                stack.enter_context(patch.object(c.Group, 'check_alive', side_effect=checked_alive, autospec=True))
            stack.enter_context(patch.object(c, 'Custody', return_value=owner))
            if case in ('missing_ready', 'missing_capture'):
                # Generous test-only budget: the missing-readiness fixture
                # never signals, so expiry always happens in the readiness
                # loop; the asserted property (bounded 'phase deadline
                # expired', no GO, no rings) is unchanged.
                stack.enter_context(patch.object(capture, 'READY_SECONDS', 2))
            if case == 'handoff_timeout':
                finish_owned = coordinator.finish_owned_observer
                def expired(*args):
                    coordinator.owned_observer_deadline = time.monotonic() + .1
                    return finish_owned(*args)
                stack.enter_context(patch.object(coordinator, 'finish_owned_observer', side_effect=expired))
            if case == 'unavailable_children':
                children = c.Group.children
                def unavailable(group, *args, **kwargs):
                    if group.role == 'observer':
                        raise c.CustodyError('injected unavailable complete child census')
                    return children(group, *args, **kwargs)
                stack.enter_context(patch.object(c.Group, 'children', side_effect=unavailable, autospec=True))
            if case == 'events':
                opened = source.open_rings
                def event(*args):
                    opened(*args)
                    source.rings['EVENTS'].rows = [fixtures.event_bytes(0)]
                stack.enter_context(patch.object(source, 'open_rings', side_effect=event))
            if case in ('maps_without_watchdog', 'watchdog_without_maps'):
                real_inventory = source.inventory
                def mixed_inventory(group, deadline):
                    kept, member_stop = real_inventory(group, deadline)
                    if case == 'maps_without_watchdog':
                        assert member_stop == []
                        return kept, _auxiliary_rows(capture.MEMBER_STOP_MAP_SHAPES, 5000)
                    assert [row['name'] for row in member_stop] == [
                        'MS_CFG', 'MS_CGROUP', 'MS_STOPS', 'MS_CLEARED', 'MS_COUNTS',
                        'MS_ANSWER']
                    return kept, []
                stack.enter_context(patch.object(source, 'inventory', side_effect=mixed_inventory))
            if case == 'capture_first_watchdog':
                allow = owner.allow_owned_observer_children
                def spying_allow(*args, **kwargs):
                    result = allow(*args, **kwargs)
                    retained_states.append(owner.owned_watchdog is not None)
                    return result
                stack.enter_context(patch.object(owner, 'allow_owned_observer_children',
                                                 side_effect=spying_allow))
            if case == 'inventory_ms_changed':
                real_inventory = source.inventory
                inventory_calls = []
                def changing_inventory(group, deadline):
                    kept, member_stop = real_inventory(group, deadline)
                    inventory_calls.append(member_stop)
                    if len(inventory_calls) == 1:
                        assert len(member_stop) == 6
                        return kept, member_stop
                    return kept, []
                stack.enter_context(patch.object(source, 'inventory', side_effect=changing_inventory))
            if case == 'inventory_ms_planted_add':
                real_inventory = source.inventory
                inventory_calls = []
                def adding_inventory(group, deadline):
                    kept, member_stop = real_inventory(group, deadline)
                    inventory_calls.append(member_stop)
                    if len(inventory_calls) == 1:
                        assert len(member_stop) == 6
                        return kept, member_stop
                    extra = dict(member_stop[0], id=6000)
                    return kept, [*member_stop, extra]
                stack.enter_context(patch.object(source, 'inventory', side_effect=adding_inventory))
            if case == 'capture_first_ms_pids_churn':
                real_inventory = source.inventory
                inventory_calls = []
                def churning_inventory(group, deadline):
                    kept, member_stop = real_inventory(group, deadline)
                    inventory_calls.append(member_stop)
                    assert len(member_stop) == 6
                    if len(inventory_calls) == 1:
                        first = [dict(row, pids=[{'pid': group.pid, 'comm': 'p11scope'}])
                                 for row in member_stop]
                        # Guest variant: the last map has no `pids` key pre-pin.
                        del first[4]['pids']
                        return kept, first
                    return kept, [dict(row, pids=[{'pid': os.getpid(), 'comm': 'python3'},
                                                  {'pid': group.pid, 'comm': 'p11scope'}])
                                  for row in member_stop]
                stack.enter_context(patch.object(source, 'inventory', side_effect=churning_inventory))
            if bound_release is not None:
                stack.enter_context(kernel_release(bound_release))
                stack.enter_context(contextlib.redirect_stdout(bound_output))
            try:
                manifest = coordinator.run()
            except capture.CaptureError as caught:
                error = caught
        assert (error is None) == positive, (case, error)
        assert not owner.active and all(group.closed for group in owner.groups)
        assert all(reader.closed for reader in source.opened_rings)
        assert not Path(str(config.prefix) + '.workload.log').exists()
        if positive:
            assert manifest.is_file() and len(replays) == 2 and waits == ['ECHILD']
            assert config.done.is_file() and config.finish.is_file()
            assert 'canary_workload matrix: all calls CKR_OK' in config.observer_log.read_text()
            receipt = json.loads((Path(directory) / f'mapdump_snapshot_{config.lane}.json').read_text())
            assert receipt['lane'] == 'owned-root' and receipt['expected'][0]['root'] is True
            # The retained DISCOVERY bytes are empty here, as they are on a real
            # owned run; the receipt still has to carry what the ring produced.
            names = {item['id']: item['name'] for item in source.maps}
            produced = {names[row['id']]: row['positions']
                        for row in receipt['surfaces'] if 'positions' in row}
            assert produced == {'EVENTS': [0, 0],
                                'DISCOVERY': [OWNED_DISCOVERY_PRODUCED, OWNED_DISCOVERY_PRODUCED]}, produced
            assert receipt['expected'][0]['cookie'] is False and receipt['expected'][0]['owner'] is False
            for group in owner.groups:
                if group.role in ('observer', 'workload'):
                    assert (group.fd, signal.SIGSTOP) in signals and (group.fd, signal.SIGCONT) in signals
            if case == 'capture_first_watchdog':
                assert any(retained_states), 'watchdog was never retained'
                assert 6 in source.inventory_ms_counts, 'hook maps never inventoried'
            # Hook maps dump iff inventoried: five files, manifest rows
            # and receipt surfaces beside a real watchdog, none without
            # (a refused hook start manifests the capture maps only).
            # The two staged/final replays above already digest-bind
            # every published surface; this pins the hook set itself.
            published = json.loads((Path(directory) / f'mapdump_manifest_{config.lane}.json').read_text())
            manifest_ms = sorted(row['name'] for row in published if row['name'].startswith('MS_'))
            dumped_ms = sorted(path.name for path in
                               Path(directory).glob(f'mapdump_MS_*_{config.lane}.json'))
            if 6 in source.inventory_ms_counts:
                assert manifest_ms == ['MS_ANSWER', 'MS_CFG', 'MS_CGROUP', 'MS_CLEARED',
                                       'MS_COUNTS', 'MS_STOPS'], manifest_ms
                assert dumped_ms == [f'mapdump_{name}_{config.lane}.json'
                                     for name in manifest_ms], dumped_ms
                by_name = {row['name']: row for row in published}
                receipt_ids = {row['id'] for row in receipt['surfaces']}
                assert {by_name[name]['id'] for name in manifest_ms} <= receipt_ids
            else:
                assert source.inventory_ms_counts == [0] * len(source.inventory_ms_counts), \
                    source.inventory_ms_counts
                assert manifest_ms == [] and dumped_ms == [], (manifest_ms, dumped_ms)
        else:
            assert not list(Path(directory).glob('mapdump_*'))
            assert not list(Path(directory).glob(f'.{config.lane}.*'))
        if case in ('death_unknown', 'death_stopped'):
            assert 'custody-close' in str(error), str(error)
        if case == 'extra_child':
            assert error.issues[0] == 'owned-readiness: CustodyError', error.issues
            assert not config.go.exists(), 'acquisition reached GO'
            assert not Path(str(config.prefix) + '.output').exists(), 'handoff output was written'
        if case in ('watchdog_death', 'watchdog_death_late'):
            want = ('watchdog-coherence: CustodyError' if case == 'watchdog_death'
                    else 'after-identities: CustodyError')
            assert error.issues[0] == want, error.issues
            workload_group = next(group for group in owner.groups if group.role == 'workload')
            assert workload_group.wait_owner == 'observer', 'handoff claimed the workload'
        if case in ('maps_without_watchdog', 'watchdog_without_maps'):
            want = ('owned member-stop maps without watchdog' if case == 'maps_without_watchdog'
                    else 'owned watchdog without member-stop maps')
            assert error.issues[0] == want, error.issues
            workload_group = next(group for group in owner.groups if group.role == 'workload')
            assert workload_group.wait_owner == 'observer', 'handoff claimed the workload'
        if case in ('inventory_ms_changed', 'inventory_ms_planted_add'):
            assert error.issues[0] == 'member-stop map inventory changed during acquisition', \
                error.issues
            workload_group = next(group for group in owner.groups if group.role == 'workload')
            assert workload_group.wait_owner == 'observer', 'handoff claimed the workload'
        if case in ('silent_zero', 'false_skip', 'verdict_missing'):
            want = {
                'silent_zero': 'owned zero member-stop state without a reported hook-start refusal',
                'false_skip': 'owned member-stop refusal row beside healthy hook state',
                'verdict_missing': 'owned zero member-stop state without PARTIAL loss disclosure',
            }[case]
            assert error.issues[0] == want, error.issues
            workload_group = next(group for group in owner.groups if group.role == 'workload')
            assert workload_group.wait_owner == 'observer', 'handoff claimed the workload'
        if case.startswith('missing_ready') or case == 'missing_capture':
            assert 'phase deadline expired' in str(error), str(error)
            assert not config.go.exists() and not source.opened_rings
        if bound_release is not None:
            line = f'CANARY_READY_BOUND_DECLARED kernel={bound_release} seconds=30'
            assert line in bound_output.getvalue().splitlines(), bound_output.getvalue()
        for fd in handles:
            assert select.select([fd], [], [], 1)[0], 'owned process survived cleanup'
    finally:
        for fd in handles:
            try:
                send(fd, signal.SIGCONT)
                send(fd, signal.SIGKILL)
            except ProcessLookupError:
                pass
        if owner.active:
            owner.close()
        for fd in handles:
            os.close(fd)


class RetainedRingDiagnosticTests(unittest.TestCase):
    """Real ring framing and sanitizer seams, with only FD/mmap I/O injected."""

    def read_ring(self, name, category, continuity=None):
        capture.evidence.initialize(64)
        fixture = fixtures.RingLayoutTests('test_ring_layout_rejects_busy_and_wrap')
        item, mappings, libc, fake_mmap, fake_u64 = fixture.retained_fixture(
            capture.evidence, name=name)
        item['id'] = 90909090
        private = b'PRIVATE_CANARY_RING_BYTES'
        page = capture.evidence.mmap.PAGESIZE
        mappings[1].data[page + 8:page + 8 + len(private)] = private
        length = capture.evidence.RING_RECORD_SIZES[name]
        header = length | {'healthy': 0, 'busy': 1 << 31, 'discard': 1 << 30,
                           'length': 0}[category]
        if category == 'length':
            header = length - 1
        struct.pack_into('<I', mappings[1].data, page, header)
        rows, failure = None, None
        with patch.object(capture.evidence.ctypes, 'CDLL', return_value=libc), \
                patch.object(capture.evidence.mmap, 'mmap', side_effect=fake_mmap), \
                patch.object(capture.evidence, 'u64', side_effect=fake_u64):
            try:
                with capture.evidence.RetainedRingReader(item) as reader:
                    if continuity is None:
                        rows = reader.read_records()
                    else:
                        source = SimpleNamespace(ring_records=lambda _: {name: reader.read_records()})
                        rows = capture.retained_ring_records(source, {}, *continuity,
                                                            variant='default', privacy='allowlisted')[name]
            except AssertionError as error:
                failure = error
        self.assertTrue(all(mapping.closed for mapping in mappings))
        with self.assertRaises(OSError):
            os.fstat(libc.fds[0])
        return rows, failure

    def sanitized_ring(self, error):
        diagnostic = io.StringIO()
        with contextlib.redirect_stderr(diagnostic):
            issues = capture.sanitized('retained-rings', error)
        text = '\n'.join(issues) + diagnostic.getvalue()
        for private in ('PRIVATE_CANARY_RING', '90909090', str(ROOT), __file__):
            self.assertNotIn(private, text)
        return issues

    def test_real_ring_refusals_publish_only_approved_name_and_category(self):
        for name in ('EVENTS', 'DISCOVERY'):
            rows, failure = self.read_ring(name, 'healthy')
            self.assertIsNone(failure)
            self.assertEqual(len(rows), 1)
            self.assertEqual(len(rows[0]), capture.evidence.RING_RECORD_SIZES[name])
            for category in ('busy', 'discard', 'length'):
                with self.subTest(ring=name, refusal=category):
                    rows, failure = self.read_ring(name, category)
                    self.assertIsNone(rows)
                    self.assertIsNotNone(failure)
                    self.assertEqual(self.sanitized_ring(failure), [
                        f'retained-rings: ring={name} refusal={category}'])

    def test_ring_diagnostic_rejects_spoofed_types_fields_and_messages(self):
        _, trusted = self.read_ring('EVENTS', 'discard')
        self.assertEqual(self.sanitized_ring(trusted), [
            'retained-rings: ring=EVENTS refusal=discard'])
        trusted.args = ('PRIVATE_CANARY_RING_MESSAGE',)
        self.assertEqual(self.sanitized_ring(trusted), [
            'retained-rings: ring=EVENTS refusal=discard'])

        class PrivateString(str):
            def __str__(self):
                raise AssertionError('PRIVATE_CANARY_RING_STR')

        for attribute, invalid in (
                ('ring_name', 'EVENTS PRIVATE_CANARY_RING'), ('ring_name', []),
                ('ring_name', PrivateString('EVENTS')),
                ('category', 'discard PRIVATE_CANARY_RING'), ('category', True),
                ('category', PrivateString('discard'))):
            _, altered = self.read_ring('EVENTS', 'discard')
            setattr(altered, attribute, invalid)
            with self.subTest(attribute=attribute, value_type=type(invalid).__name__):
                self.assertEqual(self.sanitized_ring(altered), [
                    'retained-rings: RingRecordRefusal'])

        class Subclass(capture.evidence.RingRecordRefusal):
            def __str__(self):
                raise AssertionError('PRIVATE_CANARY_RING_STR')

        lookalike = type('RingRecordRefusal', (AssertionError,), {})('PRIVATE_CANARY_RING')
        lookalike.ring_name, lookalike.category = 'EVENTS', 'discard'
        for error, kind in ((lookalike, 'RingRecordRefusal'),
                            (Subclass('discard', 'EVENTS'), 'Subclass'),
                            (AssertionError('ring=EVENTS refusal=discard PRIVATE_CANARY_RING'),
                             'AssertionError')):
            with self.subTest(kind=kind):
                self.assertEqual(self.sanitized_ring(error), [f'retained-rings: {kind}'])
        diagnostic = io.StringIO()
        diagnostic.close()
        with contextlib.redirect_stderr(diagnostic):
            self.assertEqual(capture.sanitized('retained-rings', trusted), [
                'retained-rings: ring=EVENTS refusal=discard'])

    def test_events_discard_keeps_only_a_finite_continuity_category(self):
        _, error = self.read_ring('EVENTS', 'discard')
        error.continuity_category = 'coverage-failed'
        self.assertEqual(self.sanitized_ring(error), [
            'retained-rings: ring=EVENTS refusal=discard continuity=coverage-failed'])

    @staticmethod
    def continuity_fixture():
        maps = []
        for map_id, (name, wanted) in enumerate(sorted(capture.definitions.SAFE_MAPS.items()), 1000):
            maps.append({'id': map_id, 'name': name, 'type': capture.MAP_TYPES[wanted['type']],
                'bytes_key': wanted['key_size'], 'bytes_value': wanted['value_size'],
                'max_entries': wanted['max_entries'],
                'map_flags': capture.LIVE_IMAGE_MAP_FLAGS.get(name, wanted['flags']),
                'oracle': capture.dumper.SNAPSHOT_MAP_ORACLES[capture.MAP_TYPES[wanted['type']]]})
        token = lambda raw: [f'0x{byte:02x}' for byte in raw]
        cell = lambda index, value, width: {'key': token(struct.pack('<I', index)),
                                           'value': token(value.to_bytes(width, 'little'))}
        bound = next(row['max_entries'] for row in maps if row['name'] == 'SLOT_FILE')
        ordinary = {'INSTANCE_GEN': [cell(index, value, 8) for index, value in
                                    enumerate((2, 0, 0, 1))],
                    'SLOT_FILE': [cell(index, int(index == 7), 4) for index in range(bound)],
                    'WATCHED_FILES': [{'key': token(bytes([0xd7]) * 16),
                                       'value': token(bytes(4))}]}
        return maps, ordinary

    def test_continuity_diagnostic_uses_complete_owned_map_decoder_facts(self):
        for case, expected in (
                ('healthy', 'map-facts-present'), ('disabled', 'coverage-disabled'),
                ('failed', 'coverage-failed'), ('invalid-coverage', 'unknown'),
                ('missing-coverage', 'unknown'), ('duplicate-coverage', 'unknown'),
                ('truncated-coverage', 'unknown'), ('foreign-coverage', 'unknown'),
                ('missing-image', 'unknown'), ('empty-slots', 'slot-files-empty'),
                ('invalid-slot', 'slot-files-invalid'), ('truncated-slots', 'unknown'),
                ('empty-watched', 'watched-files-empty'), ('missing-watched', 'unknown'),
                ('invalid-watched', 'watched-files-invalid'),
                ('unwatched-slot', 'slot-files-invalid'), ('duplicate-file-slot', 'unknown')):
            maps, ordinary = self.continuity_fixture()
            if case in ('disabled', 'failed', 'invalid-coverage'):
                ordinary['INSTANCE_GEN'][3]['value'] = list(struct.pack('<Q', {
                    'disabled': 0, 'failed': 2, 'invalid-coverage': 3}[case]))
            elif case == 'missing-coverage':
                ordinary['INSTANCE_GEN'].pop()
            elif case == 'duplicate-coverage':
                ordinary['INSTANCE_GEN'][2] = ordinary['INSTANCE_GEN'][3]
            elif case == 'truncated-coverage':
                ordinary['INSTANCE_GEN'][3]['value'].pop()
            elif case == 'foreign-coverage':
                next(row for row in maps if row['name'] == 'INSTANCE_GEN')['id'] = maps[0]['id']
            elif case == 'missing-image':
                maps = [row for row in maps if row['name'] != 'IMAGE_CONTINUITY']
            elif case == 'empty-slots':
                ordinary['SLOT_FILE'][7]['value'] = [0] * 4
            elif case == 'invalid-slot':
                ordinary['SLOT_FILE'][7]['value'] = list(struct.pack('<I', 1025))
            elif case == 'truncated-slots':
                ordinary['SLOT_FILE'].pop()
            elif case == 'empty-watched':
                ordinary['WATCHED_FILES'] = []
            elif case == 'missing-watched':
                del ordinary['WATCHED_FILES']
            elif case == 'invalid-watched':
                ordinary['WATCHED_FILES'][0]['value'] = list(struct.pack('<I', 1024))
            elif case == 'unwatched-slot':
                ordinary['SLOT_FILE'][7]['value'] = [2, 0, 0, 0]
            elif case == 'duplicate-file-slot':
                ordinary['WATCHED_FILES'].append({'key': [0] * 16, 'value': [0] * 4})
            with self.subTest(case=case):
                self.assertEqual(capture.continuity_map_category(
                    maps, ordinary, variant='default', privacy='allowlisted'), expected)
                rows, error = self.read_ring('EVENTS', 'discard', (maps, ordinary))
                self.assertIsNone(rows)
                self.assertEqual(self.sanitized_ring(error), [
                    f'retained-rings: ring=EVENTS refusal=discard continuity={expected}'])

    def test_continuity_accepts_owned_discovery_size(self):
        """The continuity diagnostic stays available on owned lanes.

        Owned lanes load DISCOVERY at the shared-scope size; the
        diagnostic must bind those maps instead of degrading to
        'unknown', which would drop map facts from EVENTS-discard
        refusal annotations on owned lanes. The owned size equals the
        pinned size every scope loads, so external lanes bind it too.
        """
        maps, ordinary = self.continuity_fixture()
        next(row for row in maps if row['name'] == 'DISCOVERY')['max_entries'] = \
            capture.OWNED_DISCOVERY_MAX_ENTRIES
        self.assertEqual(capture.continuity_map_category(
            maps, ordinary, variant='default', privacy='allowlisted',
            workload_origin='owned'), 'map-facts-present')
        self.assertEqual(capture.continuity_map_category(
            maps, ordinary, variant='default', privacy='allowlisted'), 'map-facts-present')

    def test_continuity_context_cannot_override_ring_scope_or_spoof_fields(self):
        maps, ordinary = self.continuity_fixture()
        for name, category in (('EVENTS', 'healthy'), ('DISCOVERY', 'healthy'),
                               ('DISCOVERY', 'discard'), ('EVENTS', 'busy'), ('EVENTS', 'length')):
            rows, error = self.read_ring(name, category, (maps, ordinary))
            if category == 'healthy':
                self.assertIsNone(error)
                self.assertEqual(len(rows), 1)
            else:
                self.assertEqual(self.sanitized_ring(error), [
                    f'retained-rings: ring={name} refusal={category}'])
        class PrivateString(str):
            def __str__(self):
                raise AssertionError('PRIVATE_CANARY_RING_STR')
        for field in ('PRIVATE_CANARY_RING_CONTEXT', [], True, PrivateString('coverage-failed')):
            _, error = self.read_ring('EVENTS', 'discard')
            error.continuity_category = field
            self.assertEqual(self.sanitized_ring(error), ['retained-rings: RingRecordRefusal'])
        for name, category in (('DISCOVERY', 'discard'), ('EVENTS', 'busy')):
            _, error = self.read_ring(name, category)
            error.continuity_category = 'coverage-failed'
            self.assertEqual(self.sanitized_ring(error), ['retained-rings: RingRecordRefusal'])


class IdentityMapPartitionTests(unittest.TestCase):
    """The owned observer preloads the witness identity session: five
    lowercase maps beside the capture maps. The partition holds the
    five exact shapes out of capture acquisition, requires all five on
    owned lanes (the preload is mandatory there), and requires none on
    external lanes (a witness load mid-capture is a loud failure, never
    silently absorbed). Shapes mirror crates/ebpf/native/vma_identity.c;
    flags are bpftool-observed (the kernel does not echo BPF_F_WRONLY).
    """

    SHAPES = {
        'anchors': ('hash', 8, 16, 1024, (0, 16)),
        'anchor_slots': ('array', 4, 8, 1024, (0, 16)),
        'anchor_observed': ('array', 4, 8, 1024, (0, 16)),
        'config': ('array', 4, 40, 1, (0,)),
        'scope_bitmap': ('array', 4, 8, 65536, (1024,)),
    }

    def row(self, name, flags=None, **override):
        kind, key, value, entries, accepted = self.SHAPES[name]
        row = {'id': 1000 + len(name), 'name': name, 'type': kind,
               'bytes_key': key, 'bytes_value': value, 'max_entries': entries,
               'map_flags': accepted[0] if flags is None else flags,
               'bytes_memlock': 64, 'frozen': 0, 'btf_id': 7}
        row.update(override)
        return row

    def test_owned_accepts_exact_five_and_nothing_else(self):
        rows = [self.row(name) for name in self.SHAPES]
        rows.append({'id': 2000, 'name': 'EVENTS', 'type': 'ringbuf'})
        kept, identity = capture.partition_identity_maps(rows, 'owned')
        self.assertEqual({row['name'] for row in identity}, set(self.SHAPES))
        self.assertEqual([row['name'] for row in kept], ['EVENTS'])

    def test_owned_requires_all_five(self):
        rows = [self.row(name) for name in self.SHAPES]
        for missing in self.SHAPES:
            with self.subTest(missing=missing):
                with self.assertRaises(capture.CaptureError):
                    capture.partition_identity_maps(
                        [row for row in rows if row['name'] != missing], 'owned')

    def test_owned_rejects_near_miss_shapes(self):
        fields = {'type': 'hash', 'bytes_key': 8, 'bytes_value': 16,
                  'max_entries': 2048, 'map_flags': 8}
        for name in self.SHAPES:
            for field, value in fields.items():
                if self.row(name)[field] == value:
                    continue
                with self.subTest(name=name, field=field):
                    mutated = [self.row(other) for other in self.SHAPES if other != name]
                    bad = self.row(name, **{field: value})
                    mutated.append(bad)
                    with self.assertRaises(capture.CaptureError):
                        capture.partition_identity_maps(mutated, 'owned')
                    kept, _ = capture.partition_identity_maps([bad], 'external')
                    self.assertEqual(kept, [bad])

    def test_wronly_flag_echo_variants(self):
        for name in ('anchors', 'anchor_slots', 'anchor_observed'):
            rows = [self.row(other) for other in self.SHAPES if other != name]
            rows.append(self.row(name, flags=16))
            _, identity = capture.partition_identity_maps(rows, 'owned')
            self.assertEqual(len(identity), 5, name)
        for name, flags in (('config', 16), ('scope_bitmap', 0)):
            rows = [self.row(other) for other in self.SHAPES if other != name]
            rows.append(self.row(name, flags=flags))
            with self.subTest(name=name, flags=flags):
                with self.assertRaises(capture.CaptureError):
                    capture.partition_identity_maps(rows, 'owned')

    def test_flags_alias_matches_normalize(self):
        rows = [self.row(name) for name in self.SHAPES if name != 'config']
        aliased = self.row('config')
        aliased['flags'] = aliased.pop('map_flags')
        rows.append(aliased)
        _, identity = capture.partition_identity_maps(rows, 'owned')
        self.assertEqual(len(identity), 5)
        rows = [self.row(name) for name in self.SHAPES if name != 'anchors']
        conflicted = self.row('anchors')
        conflicted['flags'] = 8
        rows.append(conflicted)
        with self.assertRaises(capture.CaptureError):
            capture.partition_identity_maps(rows, 'owned')

    def test_external_requires_none(self):
        rows = [{'id': 2000, 'name': 'EVENTS', 'type': 'ringbuf'}]
        kept, identity = capture.partition_identity_maps(rows, 'external')
        self.assertEqual((kept, identity), (rows, []))
        with self.assertRaises(capture.CaptureError):
            capture.partition_identity_maps(rows + [self.row('config')], 'external')

    def test_rejects_unknown_origin(self):
        with self.assertRaises(capture.CaptureError):
            capture.partition_identity_maps([], 'matrix')

    def test_duplicate_identity_shape_stays_in_capture(self):
        rows = [self.row(name) for name in self.SHAPES]
        duplicate = self.row('config')
        duplicate['id'] = 4242
        rows.append(duplicate)
        kept, identity = capture.partition_identity_maps(rows, 'owned')
        self.assertEqual(len(identity), 5)
        self.assertEqual(kept, [duplicate])

    def test_integer_fields_reject_bool_float_and_string(self):
        fields = ('bytes_key', 'bytes_value', 'max_entries', 'map_flags')
        for name in self.SHAPES:
            for field in fields:
                for value in (True, False, 1.0, 0.0, '1', '0'):
                    with self.subTest(name=name, field=field, value=value):
                        rows = [self.row(other) for other in self.SHAPES if other != name]
                        bad = self.row(name)
                        bad[field] = value
                        rows.append(bad)
                        # No ==-match skip: True == 1 and 1.0 == 1 must still
                        # refuse (exact type), which is precisely the kill.
                        assert_refusal(
                            'owned lane requires the preloaded identity maps',
                            lambda: capture.partition_identity_maps(rows, 'owned'))

    def test_non_string_name_falls_through_to_capture(self):
        for name in (True, 1.5, 5, None, ['config'], {'config': 1}):
            with self.subTest(name=name):
                row = self.row('config')
                row['name'] = name
                kept, identity = capture.partition_identity_maps([row], 'external')
                self.assertEqual((kept, identity), ([row], []))

    def test_conflicting_valid_flag_spellings_refuse(self):
        rows = [self.row(name) for name in self.SHAPES if name != 'anchors']
        conflicted = self.row('anchors')
        conflicted['flags'] = 0
        conflicted['map_flags'] = 16
        rows.append(conflicted)
        assert_refusal(
            'owned lane requires the preloaded identity maps',
            lambda: capture.partition_identity_maps(rows, 'owned'))

    def test_shapes_track_identity_object(self):
        """The identity partition shapes track vma_identity.c exactly.

        Map names, BPF types, key/value widths, capacities and creation
        flags are parsed from the object and header, so a one-sided
        product change fails here instead of breaking live owned lanes
        while this suite stays green. Live flags differ from creation
        flags where the kernel does not echo them (WRONLY reads back 0).
        """
        native = ROOT / 'crates/ebpf/native'
        header = (native / 'vma_identity.h').read_text()
        source = (native / 'vma_identity.c').read_text()

        def header_uint(macro):
            matches = re.findall(rf'#define {macro} (\d+)', header)
            assert len(matches) == 1, macro
            return int(matches[0])

        def static_sizeof(struct):
            matches = re.findall(
                rf'_Static_assert\(sizeof\(struct {struct}\) == (\d+)', header)
            assert len(matches) == 1, struct
            return int(matches[0])

        entries = {'P11_IDENT_ANCHOR_SLOTS': header_uint('P11_IDENT_ANCHOR_SLOTS'),
                   'P11_IDENT_SCOPE_WORDS': header_uint('P11_IDENT_SCOPE_WORDS')}
        sizes = {'u32': 4, 'u64': 8,
                 'struct p11_anchor_entry': static_sizeof('p11_anchor_entry'),
                 'struct p11_identity_config': static_sizeof('p11_identity_config')}
        bpf_types = {'P11_IDENT_MAP_HASH': 'hash', 'P11_IDENT_MAP_ARRAY': 'array'}
        live_flags = {'P11_IDENT_F_WRONLY': (0, 16), 'P11_IDENT_F_MMAPABLE': (1024,)}
        blocks = source.split('SEC(".maps")')
        self.assertEqual(len(blocks), 6, 'identity object must define exactly five maps')
        seen = {}
        for block in blocks[:-1]:
            name = re.findall(r'\} (\w+)$', block.strip().splitlines()[-1])
            type_macro = re.findall(r'__uint\(type, (P11_IDENT_MAP_\w+)\)', block)
            flag_macro = re.findall(r'__uint\(map_flags, (P11_IDENT_F_\w+)\)', block)
            max_entries = re.findall(r'__uint\(max_entries, (\w+)\)', block)
            key = re.findall(r'__type\(key, ([\w ]+)\)', block)
            value = re.findall(r'__type\(value, ([\w ]+)\)', block)
            self.assertEqual(
                (len(name), len(type_macro), len(key), len(value), len(max_entries)),
                (1, 1, 1, 1, 1), block)
            self.assertLessEqual(len(flag_macro), 1, block)
            want_entries = entries.get(max_entries[0], None)
            if want_entries is None:
                self.assertTrue(max_entries[0].isdecimal(), block)
                want_entries = int(max_entries[0])
            want_flags = live_flags[flag_macro[0]] if flag_macro else (0,)
            seen[name[0]] = (bpf_types[type_macro[0]], sizes[key[0].strip()],
                             sizes[value[0].strip()], want_entries, want_flags)
        self.assertEqual(seen, capture.IDENTITY_MAP_SHAPES)


class MemberStopPartitionTests(unittest.TestCase):
    """The owned run-tree hooks load five auxiliary maps beside capture.

    The partition holds the five exact member-stop shapes out of capture
    acquisition. Owned lanes carry all five when the hooks start, or none
    when the start was refused (the backstop-gap path keeps the run, so
    absence is valid); external lanes carry none (the hooks never start
    outside `run`). Shapes mirror crates/ebpf/native/member_stop.c and
    member_stop.h; flags are bpftool-observed live.
    """

    def row(self, name, flags=None, **override):
        kind, key, value, entries, accepted = capture.MEMBER_STOP_MAP_SHAPES[name]
        row = {'id': 3000 + len(name), 'name': name, 'type': kind,
               'bytes_key': key, 'bytes_value': value, 'max_entries': entries,
               'map_flags': accepted[0] if flags is None else flags,
               'bytes_memlock': 64, 'frozen': 0, 'btf_id': 7}
        row.update(override)
        return row

    def test_owned_accepts_exact_five_and_nothing_else(self):
        rows = [self.row(name) for name in capture.MEMBER_STOP_MAP_SHAPES]
        rows.append({'id': 2000, 'name': 'EVENTS', 'type': 'ringbuf'})
        kept, member_stop = capture.partition_member_stop_maps(rows, 'owned')
        self.assertEqual({row['name'] for row in member_stop},
                         set(capture.MEMBER_STOP_MAP_SHAPES))
        self.assertEqual([row['name'] for row in kept], ['EVENTS'])

    def test_owned_accepts_none_for_a_refused_hook_start(self):
        rows = [{'id': 2000, 'name': 'EVENTS', 'type': 'ringbuf'}]
        kept, member_stop = capture.partition_member_stop_maps(rows, 'owned')
        self.assertEqual((kept, member_stop), (rows, []))

    def test_owned_requires_all_five_when_any_present(self):
        rows = [self.row(name) for name in capture.MEMBER_STOP_MAP_SHAPES]
        for missing in capture.MEMBER_STOP_MAP_SHAPES:
            with self.subTest(missing=missing):
                assert_refusal(
                    'owned lane carries a partial member-stop map set',
                    lambda: capture.partition_member_stop_maps(
                        [row for row in rows if row['name'] != missing], 'owned'))
        for only in capture.MEMBER_STOP_MAP_SHAPES:
            with self.subTest(only=only):
                assert_refusal(
                    'owned lane carries a partial member-stop map set',
                    lambda: capture.partition_member_stop_maps([self.row(only)], 'owned'))

    def test_owned_rejects_near_miss_shapes(self):
        fields = {'type': 'hash', 'bytes_key': 8, 'bytes_value': 16,
                  'max_entries': 2048, 'map_flags': 8}
        for name in capture.MEMBER_STOP_MAP_SHAPES:
            for field, value in fields.items():
                if self.row(name)[field] == value:
                    continue
                with self.subTest(name=name, field=field):
                    mutated = [self.row(other) for other in capture.MEMBER_STOP_MAP_SHAPES
                               if other != name]
                    bad = self.row(name, **{field: value})
                    mutated.append(bad)
                    assert_refusal(
                        'owned lane carries a partial member-stop map set',
                        lambda: capture.partition_member_stop_maps(mutated, 'owned'))
                    kept, _ = capture.partition_member_stop_maps([bad], 'external')
                    self.assertEqual(kept, [bad])

    def test_config_requires_readonly_prog_and_others_require_zero_flags(self):
        rows = [self.row(name) for name in capture.MEMBER_STOP_MAP_SHAPES if name != 'MS_CFG']
        rows.append(self.row('MS_CFG', flags=0))
        assert_refusal(
            'owned lane carries a partial member-stop map set',
            lambda: capture.partition_member_stop_maps(rows, 'owned'))
        for name in capture.MEMBER_STOP_MAP_SHAPES:
            if name == 'MS_CFG':
                continue
            rows = [self.row(other) for other in capture.MEMBER_STOP_MAP_SHAPES if other != name]
            rows.append(self.row(name, flags=128))
            with self.subTest(name=name):
                assert_refusal(
                    'owned lane carries a partial member-stop map set',
                    lambda: capture.partition_member_stop_maps(rows, 'owned'))

    def test_flags_alias_matches_normalize(self):
        rows = [self.row(name) for name in capture.MEMBER_STOP_MAP_SHAPES if name != 'MS_CFG']
        aliased = self.row('MS_CFG')
        aliased['flags'] = aliased.pop('map_flags')
        rows.append(aliased)
        _, member_stop = capture.partition_member_stop_maps(rows, 'owned')
        self.assertEqual(len(member_stop), 6)
        rows = [self.row(name) for name in capture.MEMBER_STOP_MAP_SHAPES if name != 'MS_STOPS']
        conflicted = self.row('MS_STOPS')
        conflicted['flags'] = 8
        rows.append(conflicted)
        assert_refusal(
            'owned lane carries a partial member-stop map set',
            lambda: capture.partition_member_stop_maps(rows, 'owned'))
        rows = [self.row(name) for name in capture.MEMBER_STOP_MAP_SHAPES if name != 'MS_CFG']
        conflicted = self.row('MS_CFG')
        conflicted['flags'] = 128
        conflicted['map_flags'] = 0
        rows.append(conflicted)
        assert_refusal(
            'owned lane carries a partial member-stop map set',
            lambda: capture.partition_member_stop_maps(rows, 'owned'))

    def test_external_requires_none(self):
        rows = [{'id': 2000, 'name': 'EVENTS', 'type': 'ringbuf'}]
        kept, member_stop = capture.partition_member_stop_maps(rows, 'external')
        self.assertEqual((kept, member_stop), (rows, []))
        assert_refusal(
            'unexpected member-stop maps on an external lane',
            lambda: capture.partition_member_stop_maps(rows + [self.row('MS_CFG')], 'external'))

    def test_rejects_unknown_origin(self):
        assert_refusal(
            "unknown workload origin",
            lambda: capture.partition_member_stop_maps([], 'matrix'))

    def test_duplicate_shape_stays_in_capture(self):
        rows = [self.row(name) for name in capture.MEMBER_STOP_MAP_SHAPES]
        duplicate = self.row('MS_CFG')
        duplicate['id'] = 4242
        rows.append(duplicate)
        kept, member_stop = capture.partition_member_stop_maps(rows, 'owned')
        self.assertEqual(len(member_stop), 6)
        self.assertEqual(kept, [duplicate])

    def test_shapes_track_member_stop_object(self):
        """The partition shapes track the member-stop object exactly.

        Map names, BPF types, key/value widths, capacities and creation
        flags are parsed from member_stop.c/h, so a one-sided product
        change fails here instead of breaking live owned lanes while
        this suite stays green.
        """
        native = ROOT / 'crates/ebpf/native'
        header = (native / 'member_stop.h').read_text()
        source = (native / 'member_stop.c').read_text()

        def header_uint(macro):
            matches = re.findall(rf'#define {macro} \(?(1U << \d+|\d+)U?\)?', header)
            assert len(matches) == 1, macro
            text = matches[0]
            return 1 << int(text.split('<<')[1]) if '<<' in text else int(text)

        def static_sizeof(struct):
            matches = re.findall(rf'_Static_assert\(sizeof\(struct {struct}\) == (\d+)', header)
            assert len(matches) == 1, struct
            return int(matches[0])

        entries = {'MS_STOP_ENTRIES': header_uint('MS_STOP_ENTRIES'),
                   'MS_CLEARED_ENTRIES': header_uint('MS_CLEARED_ENTRIES'),
                   'MS_COUNTERS': header_uint('MS_COUNTERS')}
        sizes = {'u32': 4, 'u64': 8, 'u8': 1,
                 'struct ms_cfg': static_sizeof('ms_cfg'),
                 'struct ms_file': static_sizeof('ms_file'),
                 'struct ms_answer': static_sizeof('ms_answer'),
                 'struct ms_stop': static_sizeof('ms_stop')}
        bpf_types = {'MS_MAP_ARRAY': 'array', 'MS_MAP_CGROUP_ARRAY': 'cgroup_array',
                     'MS_MAP_HASH': 'hash', 'MS_MAP_LRU_HASH': 'lru_hash',
                     'MS_MAP_PERCPU_ARRAY': 'percpu_array'}
        blocks = source.split('MS_SEC(".maps")')
        self.assertEqual(len(blocks), 7, 'member-stop must define exactly six maps')
        seen = {}
        for block in blocks[:-1]:
            name = re.findall(r'\} (MS_\w+)$', block.strip().splitlines()[-1])
            type_macro = re.findall(r'MS_UINT\(type, (MS_MAP_\w+)\)', block)
            key = re.findall(r'MS_TYPE\(key, ([\w ]+)\)', block)
            value = re.findall(r'MS_TYPE\(value, ([\w ]+)\)', block)
            max_entries = re.findall(r'MS_UINT\(max_entries, (\w+)\)', block)
            flags = re.findall(r'MS_UINT\(map_flags, (MS_F_\w+)\)', block)
            self.assertEqual(
                (len(name), len(type_macro), len(key), len(value), len(max_entries)), (1, 1, 1, 1, 1),
                block)
            self.assertLessEqual(len(flags), 1, block)
            want_entries = entries.get(max_entries[0], None)
            if want_entries is None:
                self.assertTrue(max_entries[0].isdecimal(), block)
                want_entries = int(max_entries[0])
            want_flags = (header_uint(flags[0]),) if flags else (0,)
            seen[name[0]] = (bpf_types[type_macro[0]], sizes[key[0].strip()],
                             sizes[value[0].strip()], want_entries, want_flags)
        self.assertEqual(seen, capture.MEMBER_STOP_MAP_SHAPES)

    def test_non_string_name_falls_through_to_capture(self):
        for name in (True, 1.5, 5, None, ['MS_CFG'], {'MS_CFG': 1}):
            with self.subTest(name=name):
                row = self.row('MS_CFG')
                row['name'] = name
                kept, member_stop = capture.partition_member_stop_maps([row], 'owned')
                self.assertEqual((kept, member_stop), ([row], []))

    def test_integer_fields_reject_bool_float_and_string(self):
        fields = ('bytes_key', 'bytes_value', 'max_entries', 'map_flags')
        for name in capture.MEMBER_STOP_MAP_SHAPES:
            for field in fields:
                for value in (True, False, 1.0, 0.0, '1', '0'):
                    with self.subTest(name=name, field=field, value=value):
                        rows = [self.row(other) for other in capture.MEMBER_STOP_MAP_SHAPES
                                if other != name]
                        bad = self.row(name)
                        bad[field] = value
                        rows.append(bad)
                        # No ==-match skip: True == 1 and 1.0 == 1 must still
                        # refuse (exact type), which is precisely the kill.
                        assert_refusal(
                            'owned lane carries a partial member-stop map set',
                            lambda: capture.partition_member_stop_maps(rows, 'owned'))


class MemberStopAcquisitionTests(unittest.TestCase):
    """Partitioned hook rows normalize for dump, receipt and manifest.

    The five hook maps are auxiliary, never capture state, but they
    are still observer-owned kernel memory: the owned canary pins,
    dumps and scans all five (or none on a refused hook start).
    Dispatch is by map type, never by name.
    """

    def test_normalize_routes_each_hook_map_by_type(self):
        rows = [{'id': 5000 + index, 'name': name, 'type': kind,
                 'bytes_key': key, 'bytes_value': value,
                 'max_entries': entries, 'map_flags': accepted[0],
                 'bytes_memlock': 64, 'frozen': 0, 'btf_id': 7}
                for index, (name, (kind, key, value, entries, accepted))
                in enumerate(capture.MEMBER_STOP_MAP_SHAPES.items())]
        normalized = capture.normalize_member_stop_maps(rows)
        self.assertEqual([item['name'] for item in normalized],
                         list(capture.MEMBER_STOP_MAP_SHAPES))
        self.assertEqual([item['id'] for item in normalized],
                         [5000 + index for index in range(6)])
        oracles = {item['name']: item['oracle'] for item in normalized}
        self.assertEqual(oracles, {
            'MS_CFG': 'dump', 'MS_CGROUP': 'refused-lookup',
            'MS_STOPS': 'dump', 'MS_CLEARED': 'dump', 'MS_COUNTS': 'dump',
            'MS_ANSWER': 'dump'})

    def test_normalize_empty_in_empty_out(self):
        self.assertEqual(capture.normalize_member_stop_maps([]), [])

    def test_normalize_ignores_holder_churn_but_keeps_identity(self):
        """The acquisition comparison survives the canary's own pin.

        Pinning the hook maps appends the pinning process to each
        row's volatile `pids` holder list (a guest fresh map even
        lacks the key before the pin), while a real add/remove or
        shape change must still compare unequal.
        """
        rows = _auxiliary_rows(capture.MEMBER_STOP_MAP_SHAPES, 5000)
        before = [dict(row, pids=[{'pid': 1111, 'comm': 'p11scope'}])
                  for row in rows]
        # Guest variant: the last map has no `pids` key pre-pin.
        del before[4]['pids']
        after = [dict(row, pids=[{'pid': 2222, 'comm': 'python3'},
                                 {'pid': 1111, 'comm': 'p11scope'}])
                 for row in rows]
        self.assertEqual(capture.normalize_member_stop_maps(before),
                         capture.normalize_member_stop_maps(after))
        self.assertEqual(
            capture.normalize_member_stop_maps(rows),
            capture.normalize_member_stop_maps(after))
        added = [dict(row) for row in after] + [dict(after[0], id=6000)]
        self.assertNotEqual(capture.normalize_member_stop_maps(before),
                            capture.normalize_member_stop_maps(added))
        self.assertNotEqual(
            capture.normalize_member_stop_maps(before),
            capture.normalize_member_stop_maps(after[:4]))
        for field, value in (('id', 6000), ('max_entries', 2),
                             ('bytes_value', 1)):
            with self.subTest(field=field):
                mutated = [dict(row) for row in after]
                mutated[2] = dict(mutated[2], **{field: value})
                self.assertNotEqual(
                    capture.normalize_member_stop_maps(before),
                    capture.normalize_member_stop_maps(mutated))

    def test_normalize_refuses_unidentified_rows(self):
        good = {'id': 5000, 'name': 'MS_CFG', 'type': 'array',
                'bytes_key': 4, 'bytes_value': 8, 'max_entries': 1,
                'map_flags': 128}
        for bad_id in (0, -1, True, 1.5, '5000', None):
            with self.subTest(bad_id=bad_id):
                row = dict(good, id=bad_id)
                assert_refusal('member-stop map row is not an identified map',
                               lambda: capture.normalize_member_stop_maps([row]))
        row = dict(good)
        del row['id']
        assert_refusal('member-stop map row is not an identified map',
                       lambda: capture.normalize_member_stop_maps([row]))
        assert_refusal('member-stop map row is not an identified map',
                       lambda: capture.normalize_member_stop_maps([None]))


class OwnedWatchdogMapCoherenceTests(unittest.TestCase):
    """Child/map coherence accepts exactly two owned states.

    A retained watchdog with exactly the five hook maps (healthy), or no
    watchdog with zero maps (refused hook start); any mix refuses with a
    typed reason. Each check first revalidates the retained watchdog, so a
    loss or drift can never hide behind coherent-looking maps.
    """

    def coordinator_with(self, watchdog):
        build = tempfile.TemporaryDirectory()
        self.addCleanup(build.cleanup)
        config = config_for(os.getpid(), build.name, lane='owned-default-metrics')
        coordinator = capture.Coordinator(config, None)
        calls = []

        def allow(observer_pid, workload_pid, workload_generation, deadline):
            calls.append((observer_pid, workload_pid, workload_generation, deadline))
            return {}

        coordinator.owner = SimpleNamespace(owned_watchdog=watchdog,
                                            allow_owned_observer_children=allow,
                                            check_cancelled=lambda: None)
        return coordinator, calls

    def run_check(self, watchdog, member_stop):
        """Run coherence; return (revalidation calls, error or None)."""
        coordinator, calls = self.coordinator_with(watchdog)
        observer = SimpleNamespace(group=SimpleNamespace(pid=1111))
        workload = SimpleNamespace(pid=2222, generation=3333)
        deadline = time.monotonic() + 5
        try:
            coordinator.require_owned_watchdog_map_coherence(
                observer, workload, member_stop, deadline)
        except capture.CaptureError as error:
            return calls, error
        return calls, None

    def test_healthy_watchdog_with_five_maps_passes(self):
        rows = _auxiliary_rows(capture.MEMBER_STOP_MAP_SHAPES, 5000)
        calls, error = self.run_check({'pid': 4444, 'generation': 5555, 'fd': 9}, rows)
        self.assertIsNone(error)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][:3], (1111, 2222, 3333))

    def test_zero_zero_passes_coherence_subject_to_finish_disclosure(self):
        """Coherence accepts zero/zero structurally; finish demands the gap row.

        This pins only the mid-acquire structural half (child and map states
        agree). Admitting the state additionally requires the product's typed
        hook-start refusal plus PARTIAL in the final report, enforced by
        finish_owned_observer: silent_zero, false_skip and verdict_missing.
        """
        calls, error = self.run_check(None, [])
        self.assertIsNone(error)
        self.assertEqual(len(calls), 1)

    def test_maps_without_watchdog_refuses_exactly(self):
        rows = _auxiliary_rows(capture.MEMBER_STOP_MAP_SHAPES, 5000)
        calls, error = self.run_check(None, rows)
        self.assertEqual(str(error), 'owned member-stop maps without watchdog')
        self.assertEqual(len(calls), 1)

    def test_watchdog_without_maps_refuses_exactly(self):
        calls, error = self.run_check({'pid': 4444, 'generation': 5555, 'fd': 9}, [])
        self.assertEqual(str(error), 'owned watchdog without member-stop maps')
        self.assertEqual(len(calls), 1)

    def test_partial_maps_with_watchdog_refuses_exactly(self):
        rows = _auxiliary_rows(capture.MEMBER_STOP_MAP_SHAPES, 5000)[:3]
        calls, error = self.run_check({'pid': 4444, 'generation': 5555, 'fd': 9}, rows)
        self.assertEqual(str(error), 'owned lane carries a partial member-stop map set')
        self.assertEqual(len(calls), 1)

    def test_partial_maps_without_watchdog_refuses_exactly(self):
        rows = _auxiliary_rows(capture.MEMBER_STOP_MAP_SHAPES, 5000)[:3]
        calls, error = self.run_check(None, rows)
        self.assertEqual(str(error), 'owned lane carries a partial member-stop map set')
        self.assertEqual(len(calls), 1)


class MapDumpBoundTests(unittest.TestCase):
    def test_per_map_bound_is_exact(self):
        plain = {"type": "hash", "bytes_key": 16, "bytes_value": 432,
                 "max_entries": 1024, "oracle": "dump"}
        self.assertEqual(capture.dumper.map_dump_json_bound(plain, 16), 18092032)
        percpu = {"type": "percpu_array", "bytes_key": 4, "bytes_value": 8,
                  "max_entries": 8, "oracle": "dump"}
        self.assertEqual(capture.dumper.map_dump_json_bound(percpu, 4), 20448)
        frozen = {"type": "percpu_array", "bytes_key": 4, "bytes_value": 296,
                  "max_entries": 2112, "oracle": "dump"}
        self.assertEqual(capture.dumper.map_dump_json_bound(frozen, 16), 394618624)

    def test_bound_covers_frozen_scale_json(self):
        # A full frozen STATS dump shape (2112 keys x 16 CPUs x 296 B in
        # bpftool -j layout, per-CPU {"cpu":N,"value":[...]} objects)
        # fits under its geometry bound.
        key = ",".join(['"0x00"'] * 4)
        value = ",".join(['"0x00"'] * 296)
        cpu = ",".join('{"cpu":%d,"value":[%s]}' % (cpu, value)
                       for cpu in range(16))
        entry = '{"key":[%s],"values":[%s]}' % (key, cpu)
        document = "[" + ",".join([entry] * 2112) + "]"
        frozen = {"type": "percpu_array", "bytes_key": 4, "bytes_value": 296,
                  "max_entries": 2112, "oracle": "dump"}
        self.assertLessEqual(
            len(document.encode()),
            capture.dumper.map_dump_json_bound(frozen, 16))

    def test_bound_covers_normalized_receipts(self):
        # The receipt shares the raw "0xNN" rendering, so the same
        # geometry bound covers it: normalize a maximal doc (full entry
        # population, 7-digit CPU ids) and measure the retained file.
        metadata = {"id": 7, "name": "COUNTERS", "type": "percpu_array",
                    "oracle": "dump", "bytes_key": 4, "bytes_value": 8,
                    "max_entries": 4, "map_flags": 0}
        cpus = (0, 1048575)
        entries = []
        for index in range(4):
            key = ["0x%02x" % byte
                   for byte in index.to_bytes(4, "little")]
            entries.append({"key": key, "values": [
                {"cpu": cpu, "value": ["0xff"] * 8} for cpu in cpus]})
        bound = capture.dumper.map_dump_json_bound(metadata, len(cpus))
        raw = json.dumps(entries, separators=(",", ":")).encode()
        self.assertLessEqual(len(raw), bound)
        normalized = capture.dumper.normalize_map_dump(
            entries, metadata, possible_cpus=cpus)
        receipt = (json.dumps(normalized, separators=(",", ":")) + "\n").encode()
        self.assertLessEqual(len(receipt), bound)

    def test_formatted_term_covers_transcribed_btf_vocabulary(self):
        # Derivation pin for the _FMT allowance: exact worst-case pretty
        # sizes recomputed from every BTF map key/value type in every
        # shipped object (bpftool btf dump; survey 2026-11-30). Each row:
        # (map, key_bytes, key_worst, value_bytes, value_worst). The
        # universal 32/byte factor must cover every row. The factor
        # rests on surveyed maxima (field names <= 20 chars, structs
        # <= 13 members, depth <= 2, int-only vocabulary, no empty
        # shapes); those cannot be re-read here (no built objects in
        # this job), so BTF drift past them fails closed at acquisition
        # (loud refusal on the next real dump), forcing explicit
        # re-derivation. Every package-v072 run re-verifies the live
        # coverage by dumping real BTF maps through this bound.
        shapes = (
            ("COOKIE_CTL", 4, 11, 40, 178),
            ("IMAGE_TGID_INDEX", 8, 20, 8, 20),
            ("IMAGE_CONTINUITY", 8, 20, 24, 88),
            ("IMAGE_QUERY_CTL", 4, 11, 56, 225),
            ("IMAGE_QUERY_REQUESTS", 8, 20, 24, 93),
            ("SELECTED_DETAIL", 4, 11, 32, 135),
            ("SELECTED_DSTATE", 4, 11, 8, 20),
            ("TASK_COOKIE", 4, 11, 8, 20),
            ("SELECTED_BCTL", 4, 11, 48, 196),
            ("THREAD_OWNER", 4, 11, 560, 1605),
            ("THREAD_OWNER", 4, 11, 544, 1527),
            ("OWNER_CTL", 4, 11, 56, 263),
            ("ROOT_AFFILIATION", 4, 11, 8, 20),
            ("ROOT_CTL", 4, 11, 64, 326),
            ("PROC_EPOCH", 4, 11, 152, 471),
            ("UNMARKED_SHARER", 4, 11, 8, 20),
            ("SHARER_NOTES", 4, 11, 8, 20),
            ("INSTANCE_GEN", 4, 11, 8, 20),
            ("INSTANCE_START", 16, 70, 24, 150),
            ("WATCHED_FILES", 16, 55, 4, 11),
            ("SLOT_FILE", 4, 11, 4, 11),
            ("G_EPOCH", 4, 11, 8, 20),
            ("INSTANCE_CALIB", 4, 11, 40, 151),
            ("INSTANCE_COUNT", 4, 11, 80, 338),
            ("JOURNAL_MARKER_CTL", 4, 11, 16, 60),
            ("MS_CFG", 4, 11, 12, 69),
            ("MS_ANSWER", 4, 11, 32, 128),
            ("MS_CGROUP", 4, 11, 4, 11),
            ("MS_CLEARED", 16, 55, 1, 4),
            ("MS_STOPS", 4, 11, 40, 160),
            ("MS_COUNTS", 4, 11, 8, 20),
            ("anchor_slots", 4, 11, 8, 20),
            ("anchor_observed", 4, 11, 8, 20),
            ("anchors", 8, 20, 16, 65),
            ("scope_bitmap", 4, 11, 8, 20),
            ("config", 4, 11, 40, 194),
            ("INV_BASELINE_CT", 4, 11, 56, 225),
            ("INV_BASELINE_RQ", 4, 11, 16, 73),
            ("PW_CFG", 4, 11, 32, 174),
            ("PW_WATCHED", 16, 59, 4, 11),
            ("PW_CALIB", 4, 11, 24, 87),
            ("PW_STATE", 4, 11, 104, 420),
            ("PW_DEPARTED", 8, 20, 24, 91),
            ("PW_VISITED", 8, 20, 1, 4),
            ("PW_SELF", 4, 11, 8, 20),
            ("PW_RUN", 4, 11, 56, 211),
        )
        factor = capture.dumper._FMT_BYTES_PER_BYTE
        self.assertEqual(
            (factor, capture.dumper._FMT_BYTES_PER_ENTRY,
             capture.dumper._FMT_BYTES_PER_CPU_VALUE), (32, 64, 64))
        worst_ratio = 0.0
        for name, key_bytes, key_worst, value_bytes, value_worst in shapes:
            with self.subTest(map=name):
                self.assertLessEqual(key_worst, factor * key_bytes)
                self.assertLessEqual(value_worst, factor * value_bytes)
                worst_ratio = max(worst_ratio, key_worst / key_bytes,
                                  value_worst / value_bytes)
        self.assertLess(worst_ratio, factor)

    def test_bound_covers_live_formatted_shapes(self):
        # Verbatim live samples (bpftool 7.7.0 over our BTF maps,
        # 2026-11-30): scalar-struct, struct-key and percpu formatted
        # output normalize to stripped raw cells, and the full
        # documents fit the bound — including the formatted term alone.
        ms_cfg = {"id": 1, "name": "MS_CFG", "type": "array",
                  "oracle": "dump", "bytes_key": 4, "bytes_value": 8,
                  "max_entries": 1, "map_flags": 0}
        cfg_cell = {"key": ["0x00"] * 4, "value": ["0x00"] * 8,
                    "formatted": {"key": 0,
                                  "value": {"active": 0, "exempt_tgid": 0}}}
        ms_cleared = {"id": 2, "name": "MS_CLEARED", "type": "lru_hash",
                      "oracle": "dump", "bytes_key": 16, "bytes_value": 1,
                      "max_entries": 64, "map_flags": 0}
        cleared_cell = {
            "key": ["0x08", "0x07", "0x06", "0x05", "0x04", "0x03", "0x02",
                    "0x01", "0x01", "0x02", "0x03", "0x04", "0x05", "0x06",
                    "0x07", "0x08"],
            "value": ["0x09"],
            "formatted": {"key": {"dev": 72623859790382856,
                                  "ino": 578437695752307201},
                          "value": 9}}
        ms_counts = {"id": 3, "name": "MS_COUNTS", "type": "percpu_array",
                     "oracle": "dump", "bytes_key": 4, "bytes_value": 8,
                     "max_entries": 4, "map_flags": 0}
        cpus = tuple(range(12))

        def counts_cell(index):
            key = ["0x%02x" % index] + ["0x00"] * 3
            return {
                "key": key,
                "values": [{"cpu": cpu, "value": ["0x00"] * 8}
                           for cpu in cpus],
                "formatted": {"key": index, "values": [
                    {"cpu": cpu, "value": 0} for cpu in cpus]}}

        cases = ((ms_cfg, [cfg_cell], None), (ms_cleared, [cleared_cell], None),
                 (ms_counts, [counts_cell(index) for index in range(4)], cpus))
        for metadata, entries, possible in cases:
            with self.subTest(map=metadata["name"]):
                kept = capture.dumper.normalize_map_dump(
                    entries, metadata,
                    **({"possible_cpus": possible} if possible else {}))
                self.assertNotIn("formatted", json.dumps(kept))
                document = (json.dumps(entries, separators=(",", ":"))).encode()
                ncpu = len(possible) if possible else 1
                self.assertLessEqual(
                    len(document),
                    capture.dumper.map_dump_json_bound(metadata, ncpu))
                formatted = (',\"formatted\":' + json.dumps(
                    entries[0]["formatted"], separators=(",", ":"))).encode()
                values_per_key = ncpu if "percpu" in metadata["type"] else 1
                allowance = (32 * (metadata["bytes_key"] + values_per_key
                                   * metadata["bytes_value"]) + 64
                             + (64 * ncpu if "percpu" in metadata["type"] else 0))
                self.assertLessEqual(len(formatted), allowance)

    def test_ring_bound_is_exact(self):
        ring = {"type": "ringbuf", "bytes_key": 0, "bytes_value": 0,
                "max_entries": 33554432, "oracle": "mmap"}
        records = 33554432 // 368 + 1
        self.assertEqual(capture.dumper.ring_retain_bound(ring),
                         33554432 + records * 8)

    def test_acquisition_budget_covers_maps_rings_frames_receipts(self):
        frozen = {"type": "percpu_array", "bytes_key": 4, "bytes_value": 296,
                  "max_entries": 2112, "oracle": "dump"}
        ring = {"type": "ringbuf", "bytes_key": 0, "bytes_value": 0,
                "max_entries": 4096, "oracle": "mmap"}
        refused = {"type": "cgroup_array", "bytes_key": 4, "bytes_value": 4,
                   "max_entries": 64, "oracle": "refused-lookup"}
        maps = [frozen, ring, refused]
        frames = capture.dumper.TASK_STORAGE_MAX_BYTES
        self.assertEqual(
            capture.dumper.acquisition_budget(maps, 16),
            capture.dumper.map_dump_budget(maps, 16)
            + capture.dumper.ring_retain_bound(ring)
            + capture.dumper.refused_lookup_json_bound(refused) + frames)
        self.assertEqual(capture.dumper.acquisition_budget([], 16), frames)

    def test_budget_is_a_pure_geometric_sum(self):
        # No flat floor above the geometry, no flat slack: small maps get
        # exactly their derived sum.
        small = {"type": "hash", "bytes_key": 16, "bytes_value": 432,
                 "max_entries": 1024, "oracle": "dump"}
        foreign = {"type": "hash", "bytes_key": 16, "bytes_value": 432,
                   "max_entries": 1024, "oracle": "refuse"}
        self.assertEqual(capture.dumper.map_dump_budget([small], 16), 18092032)
        self.assertEqual(capture.dumper.map_dump_budget([], 16), 0)
        self.assertEqual(capture.dumper.map_dump_budget([small, foreign], 16),
                         18092032)
        frozen = {"type": "percpu_array", "bytes_key": 4, "bytes_value": 296,
                  "max_entries": 2112, "oracle": "dump"}
        self.assertEqual(capture.dumper.map_dump_budget([frozen], 16), 394618624)

    def test_refused_lookup_bound_is_exact(self):
        # Every retained refused cell is pinned to 49 bytes; the receipt
        # is the compact array plus a newline.
        item = {"type": "cgroup_array", "bytes_key": 4, "bytes_value": 4,
                "max_entries": 64, "oracle": "refused-lookup"}
        self.assertEqual(capture.dumper.refused_lookup_json_bound(item),
                         64 * 50 + 2)
        cells = [{"key": ["0x%02x" % index] + ["0x00"] * 3,
                  "errno": capture.dumper.ENOTSUPP}
                 for index in range(64)]
        document = (json.dumps(cells, separators=(",", ":")) + "\n").encode()
        self.assertEqual(len(document),
                         capture.dumper.refused_lookup_json_bound(item))
        empty = dict(item, max_entries=0)
        self.assertEqual(capture.dumper.refused_lookup_json_bound(empty), 3)
        self.assertEqual(len(b"[]\n"), 3)


class ReplayMaximumTests(unittest.TestCase):
    def api(self, ncpu=16, cpus_fn=None):
        return {
            "possible_cpu_ids": cpus_fn or (lambda: tuple(range(ncpu))),
            "acquisition_budget": capture.dumper.acquisition_budget,
            "map_oracle": capture.dumper.map_oracle,
            "TASK_STORAGE_MAX_BYTES": capture.dumper.TASK_STORAGE_MAX_BYTES,
        }

    def rows(self):
        return [
            {"id": 7, "name": "STATS", "type": "percpu_array",
             "oracle": "dump", "bytes_key": 4, "bytes_value": 296,
             "max_entries": 2112, "map_flags": 0},
            {"id": 9, "name": "EVENTS", "type": "ringbuf",
             "oracle": "mmap", "bytes_key": 0, "bytes_value": 0,
             "max_entries": 4096, "map_flags": 0},
            {"id": 10, "name": "CGROUP_FILTER", "type": "cgroup_array",
             "oracle": "refused-lookup", "bytes_key": 4, "bytes_value": 4,
             "max_entries": 64, "map_flags": 0},
        ]

    def test_valid_rows_derive_the_exact_producer_budget(self):
        rows = self.rows()
        expected = capture.dumper.acquisition_budget(
            [{**row, "oracle": capture.dumper.map_oracle(row)}
             for row in rows], 16)
        self.assertEqual(
            capture.evidence.replay_acquisition_maximum(self.api(), rows),
            expected)

    def test_unclassifiable_rows_keep_the_flat_fallback(self):
        flat = capture.dumper.TASK_STORAGE_MAX_BYTES
        events_hash = dict(self.rows()[1], type="hash")
        self.assertEqual(
            capture.evidence.replay_acquisition_maximum(
                self.api(), [events_hash]), flat)

        def failing_cpus():
            raise OSError("no possible-CPU set")

        self.assertEqual(
            capture.evidence.replay_acquisition_maximum(
                self.api(cpus_fn=failing_cpus), self.rows()), flat)
        truncated = dict(self.rows()[0])
        del truncated["max_entries"]
        self.assertEqual(
            capture.evidence.replay_acquisition_maximum(
                self.api(), [truncated]), flat)

    def test_budget_follows_the_replay_host_cpu_count(self):
        # F4 note: replay derives ncpu on the replay host and the
        # manifest carries no acquisition CPU count to cross-check, so
        # replay assumes it runs where acquisition ran. A narrower host
        # re-derives a smaller budget (legitimate wide evidence then
        # refuses at the aggregate check); a wider host loosens it.
        # Content stays digest-bound either way.
        rows = [self.rows()[0]]
        narrow = capture.evidence.replay_acquisition_maximum(
            self.api(ncpu=2), rows)
        wide = capture.evidence.replay_acquisition_maximum(
            self.api(ncpu=64), rows)
        self.assertLess(narrow, wide)
        self.assertEqual(
            narrow, capture.dumper.acquisition_budget(
                [{**rows[0],
                  "oracle": capture.dumper.map_oracle(rows[0])}], 2))


class StoppedCanaryCaptureTests(unittest.TestCase):
    def test_outside_epoch_sample_publishes_all_values_without_iterator_identities(self):
        self.probe('case:epoch_sample')

    def test_population_diagnostic_preserves_map_relation_and_leader_only(self):
        # Generic sanitization currently discards the map that distinguishes a
        # continuity bookkeeping mismatch from foreign cookie/owner capture.
        for map_id, name in ((101, 'TASK_COOKIE'), (102, 'THREAD_OWNER'),
                             (103, 'ROOT_AFFILIATION')):
            for relation, pid, tid, leader in (
                ('outside-roster', 8888, 8888, 'yes'),
                ('outside-roster', 8888, 8889, 'no'),
                ('wrong-group', 7002, 7002, 'yes'),
                ('wrong-group', 8888, 7002, 'no'),
            ):
                with self.subTest(map=name, relation=relation, leader=leader):
                    error = foreign_population_error(map_id, pid, tid)
                    error.private_context = 'PRIVATE_CANARY_CONTEXT'
                    error.args = ('PRIVATE_CANARY_EXCEPTION_TEXT',)
                    diagnostic = io.StringIO()
                    with contextlib.redirect_stderr(diagnostic):
                        issues = capture.sanitized('retained-semantics', error)
                    self.assertEqual(issues, [f'retained-semantics: task-storage map={name} '
                                              f'relation={relation} leader={leader}'])
                    for forbidden in ('8888', '8889', '7002', '90909090', '123456789',
                                      'PRIVATE_CANARY', str(ROOT), __file__):
                        self.assertNotIn(forbidden, diagnostic.getvalue() + '\n'.join(issues))

    def test_population_diagnostic_forgery_and_closed_stderr_keep_failure(self):
        error = foreign_population_error()
        self.assertEqual(type(error).__name__, 'TaskStoragePopulationError')

        class PrivateString(str):
            def __eq__(self, other):
                raise AssertionError('untrusted field equality was evaluated')

        class Spoofed(capture.dumper.TaskStoragePopulationError):
            def __str__(self):
                raise AssertionError('untrusted exception text was evaluated')

        for field, value in (('map_name', 'PRIVATE_CANARY_MAP'),
                             ('map_name', PrivateString('PROC_EPOCH')),
                             ('map_name', None),
                             ('relation', 'outside-roster\nPRIVATE_CANARY_RELATION'),
                             ('relation', PrivateString('outside-roster')),
                             ('relation', ['outside-roster']),
                             ('leader', 1), ('leader', 'yes')):
            with self.subTest(field=field, value_type=type(value).__name__):
                error = foreign_population_error()
                setattr(error, field, value)
                diagnostic = io.StringIO()
                with contextlib.redirect_stderr(diagnostic):
                    self.assertEqual(capture.sanitized('retained-semantics', error),
                                     ['retained-semantics: TaskStoragePopulationError'])
                self.assertNotIn('PRIVATE_CANARY', diagnostic.getvalue())
        error = foreign_population_error()
        del error.map_name
        self.assertEqual(capture.sanitized('retained-semantics', error),
                         ['retained-semantics: TaskStoragePopulationError'])

        plain = RuntimeError('task-storage map=PROC_EPOCH relation=outside-roster '
                             'leader=yes PRIVATE_CANARY_TEXT')
        plain.map_name, plain.relation, plain.leader = 'PROC_EPOCH', 'outside-roster', True
        for error, kind in ((plain, 'RuntimeError'),
                            (Spoofed('PROC_EPOCH', 'outside-roster', True), 'Spoofed')):
            self.assertEqual(capture.sanitized('retained-semantics', error),
                             [f'retained-semantics: {kind}'])

        error = foreign_population_error()
        diagnostic = io.StringIO()
        diagnostic.close()
        with contextlib.redirect_stderr(diagnostic):
            self.assertEqual(capture.sanitized('retained-semantics', error),
                             ['retained-semantics: task-storage map=TASK_COOKIE '
                              'relation=outside-roster leader=yes'])

    def test_retained_object_scrub_requires_q_before_reading_hash(self):
        # Kernel reads are the injected external boundary. The real LiveMaps
        # method still selects its retained FDs, interprets Q and fails closed.
        for word, populated, refused in ((0, False, True), (1, False, True),
                                         ((1 << 63) | 1, False, True),
                                         (1 << 63, True, True), (1 << 63, False, False)):
            with self.subTest(word=word, populated=populated):
                source = object.__new__(capture.LiveMaps)
                source.fd_by_id = {41: 141, 42: 142}
                maps = [{'id': 41, 'name': 'STOP_GATE'}, {'id': 42, 'name': 'OBJECT_START'}]
                commands = []
                def syscall(number, command, attr, size):
                    fd, _, key, value, _ = capture.dumper.BPF_ATTR_MAP_ELEM.unpack(ctypes.string_at(attr, size))
                    commands.append((command, fd))
                    if command == 1:
                        self.assertEqual(fd, 141)
                        ctypes.memmove(value, struct.pack('<Q', word), 8)
                        return 0
                    self.assertEqual((command, fd, key), (4, 142, 0))
                    ctypes.set_errno(0 if populated else errno.ENOENT)
                    return 0 if populated else -1
                with patch.object(capture.ctypes, 'CDLL', return_value=SimpleNamespace(syscall=syscall)):
                    if refused:
                        with self.assertRaises(capture.CaptureError):
                            source.verify_object_scrub(maps, time.monotonic() + 2)
                    else:
                        source.verify_object_scrub(maps, time.monotonic() + 2)
                self.assertEqual(commands, [(1, 141)] + ([(4, 142)] if word == 1 << 63 else []))

    def test_object_blocked_dispatch_uses_exact_object_rows_and_zero_neighbors(self):
        objects = load_path(ROOT / 'tests/python/test_canary_object.py', 'object_fixtures')
        fixture = objects.ObjectSideRowTests('test_blocked_offsets_match')
        starts, rows = fixture.blocked_fixture()
        ordinary = {'START': [{'key': objects.tok(key), 'value': objects.tok(objects.start_row(
                        starts[capture.evidence.u64(key, 0) & 0xffffffff]['session'],
                        {0x501: 22, 0x502: 61, 0x503: 29, 0x504: 26}[
                            starts[capture.evidence.u64(key, 0) & 0xffffffff]['session']]))}
                    for key, _ in rows],
                    'OBJECT_START': [{'key': objects.tok(key), 'value': objects.tok(row['raw'])}
                                     for key, row in rows], 'EVIDENCE': []}
        config = SimpleNamespace(workload_mode='object-blocked', target_bits=64)
        text = lambda: 'P11SCOPE_OBJECT_POINTERS ' + json.dumps(fixture.POINTERS)
        capture.assert_blocked_semantics(config, ordinary, list(starts.values()), text)
        for worker, offset in ((0, 96), (1, 426), (2, 352), (3, 120), (3, 431)):
            bad = copy.deepcopy(ordinary)
            current = int(bad['OBJECT_START'][worker]['value'][offset], 16)
            bad['OBJECT_START'][worker]['value'][offset] = f'0x{current ^ 1:02x}'
            with self.subTest(worker=worker, offset=offset), self.assertRaises(AssertionError):
                capture.assert_blocked_semantics(config, bad, list(starts.values()), text)

    def test_observer_may_start_worker_before_capture_ready(self):
        self.probe('startup_threads')

    @classmethod
    def setUpClass(cls):
        cls.build = tempfile.TemporaryDirectory()
        cls.program = Path(cls.build.name) / 'workload'
        cls.matrix = Path(cls.build.name) / 'matrix.so'
        cls.blocked = Path(cls.build.name) / 'blocked.so'
        for argv in (["cc", "-m64", "-std=c11", "-pthread", "-o", str(cls.program),
                      str(ROOT / 'scripts/fixtures/canary_workload.c'), "-ldl"],
                     ["cc", "-m64", "-shared", "-fPIC", "-DPRIVACY_FIXTURE=1", "-o", str(cls.matrix),
                      str(ROOT / 'crates/discover/tests/fixture/version_matrix.c')],
                     ["cc", "-m64", "-shared", "-fPIC", "-DPRIVACY_FIXTURE=1", "-DPRIVACY_BLOCKS=1",
                      "-o", str(cls.blocked), str(ROOT / 'crates/discover/tests/fixture/version_matrix.c')]):
            subprocess.run(argv, check=True, capture_output=True, timeout=20)
        stub_source = Path(cls.build.name) / 'watchdog_stub.c'
        stub_source.write_text(WATCHDOG_STUB_C)
        cls.watchdog_stub = Path(cls.build.name) / 'watchdog-stub'
        subprocess.run(["cc", "-m64", "-std=c11", "-O2", "-Wall", "-Wextra",
                        "-o", str(cls.watchdog_stub), str(stub_source)],
                       check=True, capture_output=True, timeout=20)

    @classmethod
    def tearDownClass(cls):
        cls.build.cleanup()

    def test_sanitizing_a_real_canary_failure_retains_only_its_trusted_location(self):
        private = 'PRIVATE_CANARY_ASSERTION_BYTES'
        starts = [{'session': 0x401, 'attrs': (private,)}, {'session': 0x402}]
        diagnostic = io.StringIO()
        try:
            capture.evidence.assert_fault_records(starts, 0)
        except AssertionError as error:
            with contextlib.redirect_stderr(diagnostic):
                issues = capture.sanitized('retained-semantics', error)
        else:
            self.fail('malformed fault record was accepted')
        self.assertEqual(issues, ['retained-semantics: AssertionError'])
        lines = diagnostic.getvalue().splitlines()
        self.assertEqual(len(lines), 1)
        prefix = 'canary-failure-location: check-canary-evidence.py:'
        self.assertTrue(lines[0].startswith(prefix), lines)
        number = int(lines[0][len(prefix):])
        source = (ROOT / 'scripts/check-canary-evidence.py').read_text().splitlines()
        self.assertIn('assert start["attrs"] ==', source[number - 1])
        for forbidden in (private, str(ROOT), __file__, 'assert start', '0x401'):
            self.assertNotIn(forbidden, diagnostic.getvalue())

    def test_sanitizing_an_unknown_source_does_not_publish_its_filename(self):
        diagnostic = io.StringIO()
        try:
            exec(compile('raise RuntimeError("PRIVATE_BYTES")',
                         '/PRIVATE_PATH/check-canary-evidence.py', 'exec'), {})
        except RuntimeError as error:
            with contextlib.redirect_stderr(diagnostic):
                issues = capture.sanitized('retained-semantics', error)
        self.assertEqual(issues, ['retained-semantics: RuntimeError'])
        self.assertEqual(diagnostic.getvalue(), '')

    def test_a_closed_diagnostic_stream_does_not_replace_the_original_failure(self):
        diagnostic = io.StringIO()
        diagnostic.close()
        try:
            capture.evidence.assert_fault_records([], 0)
        except AssertionError as error:
            with contextlib.redirect_stderr(diagnostic):
                issues = capture.sanitized('retained-semantics', error)
        self.assertEqual(issues, ['retained-semantics: AssertionError'])

    def test_custody_deadline_has_a_bounded_specific_diagnostic(self):
        try:
            c._remaining(time.monotonic() - 1)
        except c.CustodyError as error:
            self.assertEqual(capture.sanitized('owned-readiness', error),
                             ['owned-readiness: phase deadline expired'])
        else:
            self.fail('expired custody deadline was accepted')

    def test_other_custody_errors_cannot_masquerade_as_timeouts(self):
        error = c.CustodyError('phase deadline expired SECRET_LEGACY_BYTES')
        self.assertEqual(capture.sanitized('owned-readiness', error),
                         ['owned-readiness: CustodyError'])
        try:
            c._remaining(float('nan'))
        except c.CustodyError as error:
            self.assertEqual(capture.sanitized('owned-readiness', error),
                             ['owned-readiness: CustodyError'])
        else:
            self.fail('nonfinite custody deadline was accepted')

    def probe(self, name):
        old = c._subreaper()
        c._subreaper(1)
        child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])
        outside = os.pidfd_open(child.pid)
        workload, workload_fd, log, fifo_observer_fd = None, None, None, None
        owned_handles = {}
        try:
            with tempfile.TemporaryDirectory() as directory:
                pid = child.pid
                if name.startswith(('case:native:', 'case:binding:')):
                    lane = name.split(':')[2]
                    mode = capture.LANES[lane][3]
                    prefix = Path(directory) / lane
                    argv = [str(self.program), str(self.matrix if mode == 'matrix' else self.blocked), mode,
                            str(prefix) + '.ready', str(prefix) + '.go']
                    if mode == 'matrix':
                        argv += [str(prefix) + '.done', str(prefix) + '.finish']
                    log = open(str(prefix) + '.workload.log', 'wb')
                    workload = subprocess.Popen(argv, stdout=log, stderr=log)
                    workload_fd = os.pidfd_open(workload.pid)
                    pid = workload.pid
                    end = time.monotonic() + 3
                    while not Path(str(prefix) + '.ready').exists():
                        assert workload.poll() is None and time.monotonic() < end, 'native READY unavailable'
                        time.sleep(.005)
                # One hang guard for every probe: promptness is asserted
                # inside via the refusal clock, so a slow-starting fifo probe
                # must not fail the outer watchdog.
                command = ['timeout', '--kill-after=1s', '12s',
                           sys.executable, '-I', __file__, '--probe', name, str(pid), directory]
                if name.startswith('owned:'):
                    command += [str(self.program), str(self.matrix)]
                    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                    marker = Path(directory) / 'owned-pids'
                    end = time.monotonic() + 14
                    while process.poll() is None and time.monotonic() < end:
                        if marker.exists():
                            for line in marker.read_text().splitlines():
                                if line.isdecimal() and int(line) not in owned_handles:
                                    try:
                                        owned_handles[int(line)] = os.pidfd_open(int(line))
                                    except ProcessLookupError:
                                        pass
                        time.sleep(.005)
                    stdout, stderr = process.communicate(timeout=2)
                    result = subprocess.CompletedProcess(command, process.returncode, stdout, stderr)
                elif name.startswith('case:fifo:'):
                    # Keep an observer handle outside the watchdog's process
                    # tree: even a RED coordinator killed while blocked cannot
                    # strand its stopped observer during test teardown.
                    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                    marker = Path(directory) / 'fifo-observer.pid'
                    end = time.monotonic() + 14
                    while process.poll() is None and time.monotonic() < end:
                        if fifo_observer_fd is None and marker.exists():
                            try:
                                fifo_observer_fd = os.pidfd_open(int(marker.read_text()))
                            except (ProcessLookupError, ValueError):
                                pass
                        time.sleep(.005)
                    stdout, stderr = process.communicate(timeout=2)
                    result = subprocess.CompletedProcess(command, process.returncode, stdout, stderr)
                    if name == 'case:fifo:done' and result.returncode != 0:
                        self.assertIsNotNone(fifo_observer_fd, 'RED observer teardown handle was not retained')
                else:
                    result = subprocess.run(command, capture_output=True, text=True, timeout=14)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertFalse(select.select([outside], [], [], 0)[0])
                if workload is not None:
                    if mode == 'matrix':
                        self.assertEqual(workload.wait(timeout=2), 0)
                    else:
                        signal.pidfd_send_signal(workload_fd, signal.SIGTERM)
                        self.assertEqual(workload.wait(timeout=2), -signal.SIGTERM)
                self.assertEqual(c._children(os.getpid(), [os.getpid()], time.monotonic() + 1), [child.pid])
        finally:
            for fd in owned_handles.values():
                try:
                    signal.pidfd_send_signal(fd, signal.SIGCONT)
                    signal.pidfd_send_signal(fd, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                os.close(fd)
            if fifo_observer_fd is not None:
                try:
                    signal.pidfd_send_signal(fifo_observer_fd, signal.SIGCONT)
                    signal.pidfd_send_signal(fifo_observer_fd, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                os.close(fifo_observer_fd)
            if workload_fd is not None:
                try:
                    signal.pidfd_send_signal(workload_fd, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                workload.wait(timeout=2)
                os.close(workload_fd)
            if log is not None:
                log.close()
            try:
                signal.pidfd_send_signal(outside, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.wait(timeout=2)
            os.close(outside)
            end = time.monotonic() + 2
            while time.monotonic() < end:
                pids = c._children(os.getpid(), [os.getpid()], end)
                if not pids:
                    break
                wave = [(pid, os.pidfd_open(pid)) for pid in pids]
                try:
                    for _, fd in wave:
                        signal.pidfd_send_signal(fd, signal.SIGKILL)
                    for pid, fd in wave:
                        assert select.select([fd], [], [], max(0, end - time.monotonic()))[0]
                        assert os.waitid(os.P_PIDFD, fd, os.WEXITED | os.WNOHANG).si_pid == pid
                finally:
                    for _, fd in wave:
                        os.close(fd)
            c._subreaper(old)

    def test_regular_reader_rejects_symlink_directory_device_and_socket(self):
        with tempfile.TemporaryDirectory() as directory, socket.socket(socket.AF_UNIX) as sock:
            root = Path(directory)
            target = root / 'target'
            target.write_bytes(b'SECRET_FILE_BYTES')
            alias = root / 'alias'
            alias.symlink_to(target)
            endpoint = root / 'socket'
            sock.bind(str(endpoint))
            for path in (alias, root, Path('/dev/null'), endpoint):
                with self.subTest(path=path.name):
                    before = open_descriptors()
                    with patch.object(os, 'read', side_effect=AssertionError('nonregular read attempted')) as read:
                        with self.assertRaises((capture.CaptureError, OSError)):
                            capture.read_bytes(path, 64, time.monotonic() + 1)
                        read.assert_not_called()
                    self.assertEqual(open_descriptors(), before)
            self.assertEqual(target.read_bytes(), b'SECRET_FILE_BYTES')

    def test_regular_reader_bounds_actual_bytes_and_accepts_zero_size_proc_fdinfo(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'bytes'
            raw = b'x' * 65536 + b'y'
            path.write_bytes(raw)
            before = open_descriptors()
            self.assertEqual(capture.read_bytes(path, len(raw), time.monotonic() + 1), raw)
            with self.assertRaisesRegex(capture.CaptureError, 'input byte bound exceeded'):
                capture.read_bytes(path, len(raw) - 1, time.monotonic() + 1)
            real_read = os.read
            path.write_bytes(b'partial reads')
            with patch.object(os, 'read', side_effect=lambda fd, bound: real_read(fd, min(bound, 3))):
                self.assertEqual(capture.read_bytes(path, 13, time.monotonic() + 1), b'partial reads')
            path.write_bytes(b'')
            self.assertEqual(capture.read_bytes(path, 0, time.monotonic() + 1), b'')
            with path.open('rb') as stream:
                fdinfo = Path(f'/proc/self/fdinfo/{stream.fileno()}')
                self.assertEqual(fdinfo.stat().st_size, 0)
                self.assertIn(b'pos:', capture.read_bytes(fdinfo, 65536, time.monotonic() + 1))
            self.assertEqual(open_descriptors(), before)

    def test_regular_reader_checks_deadlines_before_open_and_after_io_and_json(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'input'
            path.write_bytes(b'{}')
            before = open_descriptors()
            with patch.object(os, 'open') as opened:
                with self.assertRaisesRegex(capture.CaptureError, 'deadline expired'):
                    capture.read_bytes(path, 64, time.monotonic() - 1)
                opened.assert_not_called()
            for boundary in ('open', 'read', 'close', 'json'):
                with self.subTest(boundary=boundary):
                    now, handles = [10.0], []
                    real_open, real_read, real_close, real_json = os.open, os.read, os.close, json.loads
                    def opened(*args):
                        fd = real_open(*args)
                        handles.append(fd)
                        if boundary == 'open':
                            now[0] = 12.0
                        return fd
                    def read(*args):
                        value = real_read(*args)
                        if boundary == 'read':
                            now[0] = 12.0
                        return value
                    def closed(fd):
                        real_close(fd)
                        if boundary == 'close':
                            now[0] = 12.0
                    def decoded(*args, **kwargs):
                        value = real_json(*args, **kwargs)
                        if boundary == 'json':
                            now[0] = 12.0
                        return value
                    with patch.object(time, 'monotonic', side_effect=lambda: now[0]), \
                            patch.object(os, 'open', side_effect=opened), \
                            patch.object(os, 'read', side_effect=read), \
                            patch.object(os, 'close', side_effect=closed) as close, \
                            patch.object(json, 'loads', side_effect=decoded):
                        with self.assertRaisesRegex(capture.CaptureError, 'deadline expired'):
                            capture.read_json(path, deadline=11.0)
                        self.assertEqual(close.call_count, 1)
                    self.assertEqual(len(handles), 1)
                    self.assertEqual(open_descriptors(), before)

    def test_regular_reader_closes_once_and_preserves_sanitized_read_and_close_errors(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'input'
            path.write_bytes(b'SECRET_FILE_BYTES')
            for failure in ('fstat', 'read', 'close', 'read_and_close'):
                with self.subTest(failure=failure):
                    before = open_descriptors()
                    real_close = os.close
                    def closed(fd):
                        real_close(fd)
                        if failure in ('close', 'read_and_close'):
                            raise OSError('SECRET_CLOSE_FAILURE')
                    with ExitStack() as stack:
                        close = stack.enter_context(patch.object(os, 'close', side_effect=closed))
                        if failure == 'fstat':
                            stack.enter_context(patch.object(os, 'fstat', side_effect=PermissionError('SECRET_STAT_FAILURE')))
                        if failure in ('read', 'read_and_close'):
                            stack.enter_context(patch.object(os, 'read', side_effect=PermissionError('SECRET_READ_FAILURE')))
                        with self.assertRaises(capture.CaptureError) as raised:
                            capture.read_bytes(path, 64, time.monotonic() + 1)
                        self.assertEqual(close.call_count, 1)
                    message = str(raised.exception)
                    self.assertNotIn('SECRET', message)
                    self.assertTrue(raised.exception.__suppress_context__)
                    if failure == 'read_and_close':
                        self.assertIn('read-input: PermissionError', message)
                        self.assertIn('close-input: OSError', message)
                    self.assertEqual(open_descriptors(), before)

    def live_inventory_from(self, defs):
        """Live kernel metadata shaped from one pinned ELF map inventory.

        Linux reports only permanent map flags on the map object and
        moves WRONLY to the created FD, so the two private IMAGE hash
        maps read live flags 1 (NO_PREALLOC) while the ELF still
        declares 17; every other field stays exact.
        """
        rows = []
        for index, (name, row) in enumerate(sorted(defs.items())):
            flags = capture.LIVE_IMAGE_MAP_FLAGS.get(name, row['flags'])
            rows.append(capture.dumper.normalize_map_metadata({
                'id': index + 100, 'name': name, 'type': capture.MAP_TYPES[row['type']],
                'bytes_key': row['key_size'], 'bytes_value': row['value_size'],
                'max_entries': row['max_entries'], 'flags': flags}, index + 100))
        return rows

    def live_inventory(self):
        """Live kernel metadata shaped from the pinned 512-slot ELF policy."""
        return self.live_inventory_from(capture.definitions.SAFE_MAPS)

    def test_image_map_flag_validation_preserves_protection(self):
        """G23: the live IMAGE expectation is narrowed, nothing else.

        The pinned ELF policy still declares WRONLY (17); the live
        comparison accepts exactly the kernel's permanent-flags report
        (1) for the two private IMAGE hashes. Any other live value, any
        other field drift, or any other map's flag drift still fails.
        """
        self.assertEqual(capture.definitions.SAFE_MAPS["IMAGE_CONTINUITY"]['flags'], 17)
        self.assertEqual(capture.definitions.SAFE_MAPS["IMAGE_TGID_INDEX"]['flags'], 17)
        capture.validate_inventory(self.live_inventory(), 'default')
        for name in ("IMAGE_CONTINUITY", "IMAGE_TGID_INDEX"):
            for flags in (0, 16, 17, 129, 1 | 128 | 256):
                with self.subTest(name=name, flags=flags):
                    maps = self.live_inventory()
                    next(item for item in maps if item['name'] == name)['map_flags'] = flags
                    with self.assertRaisesRegex(capture.CaptureError,
                                                f'map definition mismatch name={name}'):
                        capture.validate_inventory(maps, 'default')
        for field, value in (("type", "array"), ("bytes_key", 4),
                             ("bytes_value", 16), ("max_entries", 1024)):
            with self.subTest(field=field):
                maps = self.live_inventory()
                item = next(item for item in maps if item['name'] == "IMAGE_CONTINUITY")
                item[field] = value
                if field == "type":
                    item['oracle'] = 'dump'
                with self.assertRaisesRegex(capture.CaptureError,
                                            'map definition mismatch name=IMAGE_CONTINUITY'):
                    capture.validate_inventory(maps, 'default')
        maps = self.live_inventory()
        next(item for item in maps if item['name'] == "CONFIG")['map_flags'] = 0
        with self.assertRaisesRegex(capture.CaptureError,
                                    'map definition mismatch name=CONFIG'):
            capture.validate_inventory(maps, 'default')

    def test_aggregate_only_inventory_expects_singleton_image_maps(self):
        """Aggregate-only lanes load IMAGE maps at one entry, by contract.

        `--mode metrics` selects CapturePolicy::AggregateOnly, which wants
        no instance hooks, so the loader sizes IMAGE_CONTINUITY,
        IMAGE_TGID_INDEX and IMAGE_QUERY_REQUESTS to max_entries=1
        (src/attach.rs; the image_query contract accepts count=1). The
        pinned ELF policy still declares full sizes; the live comparison
        expects exactly the loader's size-1 report on aggregate-only
        lanes. Any other size, any other field drift, or any other map's
        drift still fails, and allowlisted lanes still require full sizes.
        """
        singletons = {"IMAGE_CONTINUITY", "IMAGE_TGID_INDEX", "IMAGE_QUERY_REQUESTS"}

        def aggregate_inventory():
            maps = self.live_inventory()
            for item in maps:
                if item['name'] in singletons:
                    item['max_entries'] = 1
                if item['name'] == 'EVENTS':
                    item['max_entries'] = capture.AGGREGATE_ONLY_EVENTS_MAX_ENTRIES
            return maps

        capture.validate_inventory(aggregate_inventory(), 'default', 'aggregate-only')
        singletons_only = self.live_inventory()
        for item in singletons_only:
            if item['name'] in singletons:
                item['max_entries'] = 1
        with self.assertRaisesRegex(capture.CaptureError,
                                    'map definition mismatch name=IMAGE_CONTINUITY'):
            capture.validate_inventory(singletons_only, 'default', 'allowlisted')
        for name, full in (("IMAGE_CONTINUITY", 262144), ("IMAGE_TGID_INDEX", 262144),
                           ("IMAGE_QUERY_REQUESTS", 1024)):
            with self.subTest(name=name, size="full"):
                maps = aggregate_inventory()
                next(item for item in maps if item['name'] == name)['max_entries'] = full
                with self.assertRaisesRegex(capture.CaptureError,
                                            f'map definition mismatch name={name}'):
                    capture.validate_inventory(maps, 'default', 'aggregate-only')
            with self.subTest(name=name, size="two"):
                maps = aggregate_inventory()
                next(item for item in maps if item['name'] == name)['max_entries'] = 2
                with self.assertRaisesRegex(capture.CaptureError,
                                            f'map definition mismatch name={name}'):
                    capture.validate_inventory(maps, 'default', 'aggregate-only')
        maps = aggregate_inventory()
        next(item for item in maps if item['name'] == "IMAGE_QUERY_REQUESTS")['bytes_value'] = 32
        with self.assertRaisesRegex(capture.CaptureError,
                                    'map definition mismatch name=IMAGE_QUERY_REQUESTS'):
            capture.validate_inventory(maps, 'default', 'aggregate-only')
        maps = aggregate_inventory()
        next(item for item in maps if item['name'] == "CONFIG")['max_entries'] = 1
        with self.assertRaisesRegex(capture.CaptureError,
                                    'map definition mismatch name=CONFIG'):
            capture.validate_inventory(maps, 'default', 'aggregate-only')

    def test_owned_inventory_expects_shared_scope_discovery_size(self):
        """Owned (`run`-tree) lanes load DISCOVERY at the shared-scope size.

        Since the run-tree cgroup scope, `run` captures in Scope::Cgroup
        and discovery_ring_bytes (src/attach.rs) sizes DISCOVERY at
        SHARED_SCOPE_DISCOVERY_BYTES (2 MiB) there. The pinned ELF policy
        declares the same compiled 2 MiB size every scope loads, so an
        owned-sized report validates on external lanes as well: the
        DISCOVERY origin distinction collapsed with the unification. Any
        other size, any other field drift, or any other map's drift
        still fails, and an unknown origin fails closed.
        """
        owned_discovery = 2_097_152
        singletons = {"IMAGE_CONTINUITY", "IMAGE_TGID_INDEX", "IMAGE_QUERY_REQUESTS"}

        def owned_inventory(privacy):
            maps = self.live_inventory()
            for item in maps:
                if item['name'] == 'DISCOVERY':
                    item['max_entries'] = owned_discovery
                elif privacy == 'aggregate-only' and item['name'] in singletons:
                    item['max_entries'] = 1
                elif privacy == 'aggregate-only' and item['name'] == 'EVENTS':
                    item['max_entries'] = capture.AGGREGATE_ONLY_EVENTS_MAX_ENTRIES
            return maps

        self.assertEqual(capture.definitions.SAFE_MAPS['DISCOVERY']['max_entries'], 2_097_152)
        self.assertEqual(capture.OWNED_DISCOVERY_MAX_ENTRIES, owned_discovery)
        capture.validate_inventory(owned_inventory('aggregate-only'), 'default', 'aggregate-only', 'owned')
        capture.validate_inventory(owned_inventory('allowlisted'), 'default', 'allowlisted', 'owned')
        # The owned size equals the pinned size every scope loads, so an
        # owned-sized report also validates on external lanes now.
        capture.validate_inventory(owned_inventory('aggregate-only'), 'default', 'aggregate-only')
        capture.validate_inventory(owned_inventory('aggregate-only'), 'default', 'aggregate-only', 'external')
        for size in (1, 65_536, 65_537, 4_194_304):
            with self.subTest(size=size):
                maps = owned_inventory('aggregate-only')
                next(item for item in maps if item['name'] == 'DISCOVERY')['max_entries'] = size
                with self.assertRaisesRegex(capture.CaptureError,
                                            'map definition mismatch name=DISCOVERY'):
                    capture.validate_inventory(maps, 'default', 'aggregate-only', 'owned')
        maps = owned_inventory('aggregate-only')
        next(item for item in maps if item['name'] == 'DISCOVERY')['bytes_value'] = 8
        with self.assertRaisesRegex(capture.CaptureError,
                                    'map definition mismatch name=DISCOVERY'):
            capture.validate_inventory(maps, 'default', 'aggregate-only', 'owned')
        maps = owned_inventory('aggregate-only')
        next(item for item in maps if item['name'] == 'CONFIG')['max_entries'] = 1
        with self.assertRaisesRegex(capture.CaptureError,
                                    'map definition mismatch name=CONFIG'):
            capture.validate_inventory(maps, 'default', 'aggregate-only', 'owned')
        with self.assertRaisesRegex(capture.CaptureError, 'unknown workload origin'):
            capture.validate_inventory(owned_inventory('aggregate-only'), 'default', 'aggregate-only', 'cgroup')

    def test_owned_discovery_stale_size_refused_without_degradation_guess(self):
        """A stale DISCOVERY size on an owned lane is refused plainly.

        Pid scope loads the same compiled 2 MiB ring as a shared scope,
        so an owned lane reporting the pinned size is accepted, and a
        stale 64 KiB report (or any other wrong size) is refused with
        the plain mismatch message: size no longer names a run-tree
        degradation (`run` reports RUN_TREE_DEGRADED itself through its
        own gap channel). Nothing wrong is accepted.
        """
        capture.validate_inventory(self.live_inventory(), 'default', 'allowlisted', 'owned')
        for size in (1, 65_536, 65_537, 4_194_304):
            with self.subTest(size=size):
                maps = self.live_inventory()
                next(item for item in maps if item['name'] == 'DISCOVERY')['max_entries'] = size
                with self.assertRaises(capture.CaptureError) as refused:
                    capture.validate_inventory(maps, 'default', 'allowlisted', 'owned')
                self.assertIn('map definition mismatch name=DISCOVERY', str(refused.exception))
                self.assertNotIn('degradation', str(refused.exception))

    def test_owned_discovery_size_tracks_rust_shared_scope_constant(self):
        """OWNED_DISCOVERY_MAX_ENTRIES tracks SHARED_SCOPE_DISCOVERY_BYTES.

        The canary's owned-lane expectation must equal the
        discovery_ring_bytes size in src/attach.rs; the constant is parsed
        from the Rust source so a one-sided change fails here instead of
        breaking live owned lanes while this suite stays green.
        """
        attach = splitsources.read("src/attach.rs")
        matches = re.findall(
            r"pub\(crate\) const SHARED_SCOPE_DISCOVERY_BYTES: u32 = ([^;]+);", attach)
        self.assertEqual(len(matches), 1)
        rust_value = 1
        for factor in matches[0].split("*"):
            rust_value *= int(factor.strip())
        self.assertEqual(capture.OWNED_DISCOVERY_MAX_ENTRIES, rust_value)

    def test_owned_watchdog_marker_tracks_rust_watchdog_arg(self):
        """The custody watchdog token tracks the product's WATCHDOG_ARG.

        Owned runs always carry the member-stop watchdog child now; the
        census allows it by this argv token. The literal is parsed from
        the Rust source so a one-sided rename fails here instead of
        refusing every live owned lane while this suite stays green.
        """
        self.assertEqual(c.MEMBER_STOP_WATCHDOG_ARGV_MARKER, _rust_watchdog_marker())

    def test_member_stop_gap_row_tracks_rust_render(self):
        """The disclosure correlation matches the product's exact gap literals.

        finish_owned_observer admits the zero/zero state only beside the
        typed hook-start refusal row and PARTIAL verdict. The literals are
        parsed from src/render.rs so a one-sided rename fails here instead
        of silently refusing (or admitting) live owned lanes.
        """
        render = splitsources.read("src/render.rs")
        subject = re.findall(
            r'pub\(crate\) const MEMBER_STOP_SKIP_SUBJECT: &str = "([^"]+)";', render)
        reason = re.findall(
            r'pub\(crate\) const MEMBER_STOP_UNAVAILABLE_REASON: &str =\s+"([^"]+)"', render)
        verdict = re.findall(
            r'\{\s*"(COMPLETE)"\s*\}\s*else\s*\{\s*"([^"]+)"\s*\}', render)
        assert len(subject) == 1 and len(reason) == 1 and len(verdict) == 1, (
            subject, reason, verdict)
        self.assertEqual(capture.MEMBER_STOP_SKIP_SUBJECT, subject[0])
        self.assertEqual(capture.MEMBER_STOP_UNAVAILABLE_REASON, reason[0])
        self.assertEqual(capture.MEMBER_STOP_PARTIAL_VERDICT, verdict[0][1])

    def test_inventory_requires_the_exact_cgroup_filter_definition(self):
        """The checked-in ELF map list is the authority for CGROUP_FILTER too.

        A dropped row is an owned map nothing witnessed, and a row re-typed to
        an ordinary array is claiming a dump no cgroup_array can answer.
        """
        def inventory():
            return self.live_inventory()
        maps = inventory()
        capture.validate_inventory(maps, 'default')
        self.assertEqual(next(item for item in maps if item['name'] == 'CGROUP_FILTER')['oracle'],
                         'refused-lookup')
        with self.assertRaisesRegex(capture.CaptureError, 'map inventory mismatch'):
            capture.validate_inventory(
                [item for item in inventory() if item['name'] != 'CGROUP_FILTER'], 'default')
        retyped = inventory()
        next(item for item in retyped if item['name'] == 'CGROUP_FILTER').update(
            type='array', oracle='dump')
        with self.assertRaisesRegex(capture.CaptureError,
                                    'map definition mismatch name=CGROUP_FILTER'):
            capture.validate_inventory(retyped, 'default')

    def test_wide_object_against_512_expectation_is_refused(self):
        """Failure twin for the v0.7.0 release canary: width is exact.

        The FULL default build embeds the wide object (STATS 2112), so a
        wide live inventory validated against the 512 expectation must be
        refused, naming a width-drifted map. A 512 inventory with only
        STATS widened reproduces the rehearsal's exact
        `map definition mismatch name=STATS` signature. The fix must
        select the wide expectation for wide builds, never accept any
        max_entries.
        """
        wide = self.live_inventory_from(capture.definitions.WIDE_MARKER_MAPS)
        with self.assertRaisesRegex(capture.CaptureError, 'map definition mismatch name='):
            capture.validate_inventory(wide, 'default')
        drifted = self.live_inventory()
        next(item for item in drifted if item['name'] == 'STATS')['max_entries'] = 2112
        with self.assertRaisesRegex(capture.CaptureError,
                                    'map definition mismatch name=STATS'):
            capture.validate_inventory(drifted, 'default')
        wide_unsafe = self.live_inventory_from(capture.definitions.WIDE_UNSAFE_MAPS)
        with self.assertRaisesRegex(capture.CaptureError, 'map definition mismatch name='):
            capture.validate_inventory(wide_unsafe, 'diagnostic')

    def test_wide_inventory_validates_exact_width(self):
        """Healthy wide twin: the FULL live inventory validates as wide.

        The canary builds keep default features, so every live lane runs
        the wide object. The wide expectation accepts exactly the frozen
        wide geometry; a single-slot drift in either direction still
        fails, and an unknown variant fails closed.
        """
        self.assertEqual(capture.definitions.WIDE_MARKER_MAPS['STATS']['max_entries'], 2112)
        capture.validate_inventory(
            self.live_inventory_from(capture.definitions.WIDE_MARKER_MAPS), 'wide')
        capture.validate_inventory(
            self.live_inventory_from(capture.definitions.WIDE_UNSAFE_MAPS), 'wide-diagnostic')
        shrunk = self.live_inventory_from(capture.definitions.WIDE_MARKER_MAPS)
        next(item for item in shrunk if item['name'] == 'STATS')['max_entries'] = 512
        with self.assertRaisesRegex(capture.CaptureError,
                                    'map definition mismatch name=STATS'):
            capture.validate_inventory(shrunk, 'wide')
        grown = self.live_inventory_from(capture.definitions.WIDE_MARKER_MAPS)
        next(item for item in grown if item['name'] == 'SLOT_FILE')['max_entries'] = 2113
        with self.assertRaisesRegex(capture.CaptureError,
                                    'map definition mismatch name=SLOT_FILE'):
            capture.validate_inventory(grown, 'wide')
        with self.assertRaises(capture.CaptureError):
            capture.validate_inventory(
                self.live_inventory_from(capture.definitions.WIDE_MARKER_MAPS), 'bogus')

    def test_512_inventory_still_validates(self):
        """Healthy 512 twin: the comparison build keeps its exact expectation.

        `--no-default-features` still produces the 512 object (the release
        p0 official build), so the 512 expectation keeps validating the
        512 geometry exactly, in both safe and diagnostic flavors.
        """
        self.assertEqual(capture.definitions.SAFE_MAPS['STATS']['max_entries'], 512)
        capture.validate_inventory(self.live_inventory(), 'default')
        capture.validate_inventory(
            self.live_inventory_from(capture.definitions.UNSAFE_MAPS), 'diagnostic')

    def test_aggregate_only_inventory_expects_4m_events_ring(self):
        """Aggregate-only lanes load a 4 MiB EVENTS ring, by contract.

        Aggregate captures write no per-call record, so the loader keeps
        EVENTS at AGGREGATE_RING_BYTES (src/run.rs) instead of the pinned
        32 MiB default. The live comparison expects exactly the loader's
        4 MiB report on aggregate-only lanes. Any other size, any other
        field drift, or a 4 MiB ring on an allowlisted lane still fails.
        """
        def aggregate_inventory():
            maps = self.live_inventory_from(capture.definitions.WIDE_MARKER_MAPS)
            for item in maps:
                if item['name'] in {"IMAGE_CONTINUITY", "IMAGE_TGID_INDEX", "IMAGE_QUERY_REQUESTS"}:
                    item['max_entries'] = 1
                if item['name'] == 'EVENTS':
                    item['max_entries'] = 4 * 1024 * 1024
            return maps

        capture.validate_inventory(aggregate_inventory(), 'wide', 'aggregate-only')
        full = aggregate_inventory()
        next(item for item in full if item['name'] == 'EVENTS')['max_entries'] = 33_554_432
        with self.assertRaisesRegex(capture.CaptureError,
                                    'map definition mismatch name=EVENTS'):
            capture.validate_inventory(full, 'wide', 'aggregate-only')
        allowlisted = aggregate_inventory()
        with self.assertRaisesRegex(capture.CaptureError,
                                    'map definition mismatch name=EVENTS'):
            capture.validate_inventory(allowlisted, 'wide', 'allowlisted')
        retyped = aggregate_inventory()
        next(item for item in retyped if item['name'] == 'EVENTS')['bytes_key'] = 4
        with self.assertRaisesRegex(capture.CaptureError,
                                    'map definition mismatch name=EVENTS'):
            capture.validate_inventory(retyped, 'wide', 'aggregate-only')

    def test_aggregate_events_size_tracks_rust_constant(self):
        """AGGREGATE_ONLY_EVENTS_MAX_ENTRIES tracks AGGREGATE_RING_BYTES.

        The canary's aggregate-lane EVENTS expectation must equal the
        loader size in src/run.rs; the constant is parsed from the Rust
        source so a one-sided change fails here instead of breaking live
        metrics lanes while this suite stays green.
        """
        run = splitsources.read("src/run.rs")
        matches = re.findall(
            r"pub\(crate\) const AGGREGATE_RING_BYTES: u32 = ([^;]+);", run)
        self.assertEqual(len(matches), 1)
        rust_value = 1
        for factor in matches[0].split("*"):
            rust_value *= int(factor.strip())
        self.assertEqual(capture.AGGREGATE_ONLY_EVENTS_MAX_ENTRIES, rust_value)

    def test_real_stop_refusal_resumes_only_observer_and_never_publishes(self):
        self.probe('first_refusal')

    def test_complete_metrics_replays_stage_and_final_before_manifest(self):
        self.probe('complete_metrics')

    def test_owned_argv_rejects_options_overrides_and_mismatched_paths_before_launch(self):
        changes = {'command': (1, 'profile'), 'verbose': (2, '--verbose'),
            'manifest': (4, '/tmp/other-manifest.json'),
            'mode': (6, 'profile'), 'pause': (8, 'always'), 'duration': (10, '6'),
            'output': (12, '/tmp/other-output'),
            'separator': (13, '--pid'), 'provider': (15, 'relative-provider.so'),
            'matrix': (16, 'blocked'), 'ready': (17, '/tmp/other-ready'),
            'go': (18, '/tmp/other-go'), 'done': (19, '/tmp/other-done'),
            'finish': (20, '/tmp/other-finish')}
        for problem in (*changes, 'duplicate_pause', 'kill_timeout', 'missing_verbose',
                        'missing_tail', 'missing_manifest'):
            with self.subTest(problem=problem), tempfile.TemporaryDirectory() as directory:
                config = owned_config(os.getpid(), directory, 'ready_first', str(self.program), str(self.matrix))
                if problem in changes:
                    index, value = changes[problem]
                    config.observer_args[index] = value
                elif problem == 'duplicate_pause':
                    config.observer_args[11:11] = ['--pause', 'never']
                elif problem == 'kill_timeout':
                    config.observer_args.insert(11, '--kill-on-timeout')
                elif problem == 'missing_verbose':
                    config.observer_args.pop(2)
                elif problem == 'missing_tail':
                    config.observer_args.pop()
                else:
                    (Path(directory) / 'matrix-manifest.json').unlink()
                with patch.object(c.Custody, 'launch') as launched:
                    with self.assertRaises(capture.CaptureError):
                        capture.capture(config, FakeMaps(config))
                    launched.assert_not_called()
                self.assertFalse(config.observer_log.exists())

    def test_owned_config_rejects_external_identity_origin_split_logs_and_stale_ready(self):
        for problem in ('pid', 'generation', 'origin', 'separate_log', 'stale_ready'):
            with self.subTest(problem=problem), tempfile.TemporaryDirectory() as directory:
                config = owned_config(os.getpid(), directory, 'ready_first', str(self.program), str(self.matrix))
                if problem == 'pid':
                    config.workload_pid = os.getpid()
                elif problem == 'generation':
                    config.generation = generation(os.getpid())
                elif problem == 'origin':
                    config.workload_origin = 'external'
                elif problem == 'separate_log':
                    config.workload_log = Path(str(config.prefix) + '.workload.log')
                else:
                    config.ready.write_bytes(b'preserve stale READY')
                with patch.object(c.Custody, 'launch') as launched:
                    with self.assertRaises(capture.CaptureError):
                        capture.capture(config, FakeMaps(config))
                    launched.assert_not_called()
                self.assertFalse(config.observer_log.exists())
                if problem == 'stale_ready':
                    self.assertEqual(config.ready.read_bytes(), b'preserve stale READY')

    def test_origin_cli_requires_external_identity_and_forbids_owned_supplied_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            config = owned_config(os.getpid(), directory, 'ready_first', str(self.program), str(self.matrix))
            base = []
            for name in ('lane', 'variant', 'mode', 'privacy', 'workload_mode', 'out_dir', 'prefix',
                         'ready', 'go', 'done', 'finish', 'observer_log', 'workload_log', 'reader', 'obj',
                         'target_bits'):
                base += ['--' + name.replace('_', '-'), str(getattr(config, name))]
            parsed = capture.parse_args(base + ['--workload-origin', 'owned', '--'] + config.observer_args)
            self.assertIsNone(parsed.workload_pid)
            self.assertIsNone(parsed.generation)
            capture.validate_config(parsed)
            for options in ([], ['--workload-pid', str(os.getpid())], ['--generation', '1'],
                    ['--workload-origin', 'owned', '--workload-pid', '1'],
                    ['--workload-origin', 'owned', '--generation', '1'],
                    ['--workload-origin', 'unknown']):
                with self.subTest(options=options), contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as raised:
                        capture.parse_args(base + options + ['--'] + config.observer_args)
                    self.assertEqual(raised.exception.code, 2)
            external = capture.parse_args(base + ['--workload-pid', str(os.getpid()), '--generation', '1',
                                                   '--'] + config.observer_args)
            self.assertEqual(external.workload_origin, 'external')

    def test_owned_config_refuses_stale_member_stop_destination(self):
        # The five hook dumps are pre-claimed destinations on owned
        # lanes: a stale file fails validation before any acquisition
        # starts, so a previous run's bytes can never be mistaken for
        # this run's dump. External lanes never dump them.
        with tempfile.TemporaryDirectory() as directory:
            config = owned_config(os.getpid(), directory, 'ready_first', str(self.program), str(self.matrix))
            base = []
            for name in ('lane', 'variant', 'mode', 'privacy', 'workload_mode', 'out_dir', 'prefix',
                         'ready', 'go', 'done', 'finish', 'observer_log', 'workload_log', 'reader', 'obj',
                         'target_bits'):
                base += ['--' + name.replace('_', '-'), str(getattr(config, name))]
            parsed = capture.parse_args(base + ['--workload-origin', 'owned', '--'] + config.observer_args)
            capture.validate_config(parsed)
            stale = Path(directory) / f'mapdump_MS_STOPS_{parsed.lane}.json'
            stale.write_text('stale')
            with self.assertRaises(capture.CaptureError) as raised:
                capture.validate_config(parsed)
            self.assertIn('existing acquisition destination', str(raised.exception))

    def test_object_attributes_cli_defaults_present_and_refuses_unknown(self):
        with tempfile.TemporaryDirectory() as directory:
            config = owned_config(os.getpid(), directory, 'ready_first', str(self.program), str(self.matrix))
            base = []
            for name in ('lane', 'variant', 'mode', 'privacy', 'workload_mode', 'out_dir', 'prefix',
                         'ready', 'go', 'done', 'finish', 'observer_log', 'workload_log', 'reader', 'obj',
                         'target_bits'):
                base += ['--' + name.replace('_', '-'), str(getattr(config, name))]
            default = capture.parse_args(base + ['--workload-origin', 'owned', '--'] + config.observer_args)
            self.assertEqual(default.object_attributes, 'present')
            stub = capture.parse_args(base + ['--workload-origin', 'owned', '--object-attributes', 'absent',
                                              '--'] + config.observer_args)
            self.assertEqual(stub.object_attributes, 'absent')
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as raised:
                    capture.parse_args(base + ['--object-attributes', 'bogus', '--'] + config.observer_args)
                self.assertEqual(raised.exception.code, 2)

    def test_run_applies_object_attributes_to_evidence(self):
        capture.evidence.set_object_attributes('present')
        self.addCleanup(capture.evidence.set_object_attributes, 'present')
        with tempfile.TemporaryDirectory() as directory:
            config = config_for(os.getpid(), directory)
            config.object_attributes = 'absent'
            config.ready.write_bytes(b'stale READY')
            with patch.object(c.Custody, 'launch') as launched:
                with self.assertRaises(capture.CaptureError):
                    capture.capture(config, FakeMaps(config))
                launched.assert_not_called()
            self.assertTrue(capture.evidence.object_attributes_absent())

    def test_profile_readiness_accepts_attach_complete_without_live_frame(self):
        # The live frame is TTY-only (src/run.rs LiveDisplay): on the canary's
        # log file it appears only as the final frame, after the capture has
        # ended. Readiness for profile/metrics is the attach-complete stderr
        # line, so a log holding only that line is ready.
        for mode, privacy in (('profile', 'allowlisted'), ('metrics', 'aggregate-only')):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                log = Path(directory) / 'observer.log'
                log.write_bytes(b'p11scope: discovery: 1 module(s), 104 attach slot(s)\n'
                                b'p11scope: capturing: 208 probe(s) attached; stop with Ctrl-C\n')
                config = SimpleNamespace(mode=mode, privacy=privacy, observer_log=log)
                coordinator = capture.Coordinator(config, None)
                self.assertTrue(coordinator.capture_ready(time.monotonic() + 1))

    def test_profile_readiness_rejects_final_frame_without_attach_complete(self):
        # A log holding only the final frame's privacy marker must NOT satisfy
        # live readiness: that marker lands when the capture ends, so treating
        # it as readiness would start the stopped acquisition on a finished
        # capture (or miss the READY budget on a slow attach).
        for mode, privacy in (('profile', 'allowlisted'), ('metrics', 'aggregate-only')):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                log = Path(directory) / 'observer.log'
                log.write_bytes(f'p11scope - test - up 00:00:06 - mode {mode} - privacy={privacy}\n'.encode())
                config = SimpleNamespace(mode=mode, privacy=privacy, observer_log=log)
                coordinator = capture.Coordinator(config, None)
                self.assertFalse(coordinator.capture_ready(time.monotonic() + 1))

    def test_finished_observer_without_privacy_marker_is_refused(self):
        # The privacy tier is no longer proven at readiness (the capturing line
        # carries no tier), so the finished observer's log must still contain
        # the final frame's privacy marker; a log without it is refused.
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / 'observer.log'
            log.write_bytes(b'p11scope: capturing: 208 probe(s) attached; stop with Ctrl-C\n')
            config = SimpleNamespace(mode='profile', privacy='allowlisted', observer_log=log)
            coordinator = capture.Coordinator(config, None)
            self.assertFalse(coordinator.final_privacy_present(time.monotonic() + 1))
            with log.open('ab') as stream:
                stream.write('p11scope - test - privacy=allowlisted\n'.encode())
            self.assertTrue(coordinator.final_privacy_present(time.monotonic() + 1))

    def test_ready_bound_declares_20s_for_modern_observer_startup(self):
        self.assertEqual(capture.READY_SECONDS, 20)
        for release in ('6.6.157-ready-bound-test', '6.6.0', '6.12.10-generic',
                        '7.0.0-38-generic', '7.2.9'):
            with self.subTest(release=release):
                self.assertEqual(capture.ready_bound_seconds(release), 20)

    def test_ready_bound_preserves_preliminary_workload_roster_allowance(self):
        for release in ('6.6.157-ready-bound-test', '7.0.0-38-generic'):
            with self.subTest(release=release):
                self.assertEqual(capture.ready_bound_seconds(release, workload_roster=True), 8)
        for release in ('5.15.221-ready-bound-test', '6.1.188-ready-bound-test'):
            with self.subTest(release=release):
                self.assertEqual(capture.ready_bound_seconds(release, workload_roster=True), 30)

    def test_ready_bound_run_keeps_preliminary_roster_deadline_separate(self):
        # Subtracting these origins after adding 30 rounds in opposite directions.
        for release, expected, origin in (('6.6.157-ready-bound-test', 8, 2.2),
                                          ('7.0.0-38-generic', 8, 2.3),
                                          ('5.15.221-ready-bound-test', 30, 2.2),
                                          ('6.1.188-ready-bound-test', 30, 2.3)):
            with self.subTest(release=release, origin=origin), tempfile.TemporaryDirectory() as directory:
                config = config_for(os.getpid(), directory)
                deadlines = []

                def roster(_config, deadline):
                    deadlines.append(deadline)
                    raise capture.CaptureError('stop-at-preliminary-roster')

                with kernel_release(release), virtual_monotonic() as clock, \
                        contextlib.redirect_stdout(io.StringIO()), \
                        patch.object(capture, 'ready_roster', side_effect=roster), \
                        patch.object(c.Custody, 'launch') as launched:
                    clock[0] = origin
                    started = clock[0]
                    with self.assertRaises(capture.CaptureError):
                        capture.capture(config, FakeMaps(config))
                    launched.assert_not_called()
                self.assertEqual(deadlines, [started + expected])
                self.assertFalse(config.observer_log.exists())
                self.assertFalse(config.go.exists())

    def test_ready_bound_declares_30s_for_legacy_kernels(self):
        self.assertEqual(capture.READY_SECONDS_LEGACY_KERNEL, 30)
        for release in ('5.15.221-ready-bound-test', '5.15.0',
                        '6.1.188-ready-bound-test', '6.1.0'):
            with self.subTest(release=release):
                self.assertEqual(capture.ready_bound_seconds(release), 30)

    def test_ready_bound_refuses_unknown_kernels(self):
        for release in ('5.4.0', '5.10.123-generic', '5.19.17', '6.0.19',
                        '6.5.13-generic', '4.19.0', '', 'not-a-kernel', '6', '6.x'):
            with self.subTest(release=release):
                with self.assertRaises(capture.CaptureError) as raised:
                    capture.ready_bound_seconds(release)
                self.assertIn('kernel', str(raised.exception))

    def test_ready_bound_ignores_environment_override(self):
        bogus = {'CANARY_READY_SECONDS': '999', 'CANARY_READY_BOUND_SECONDS': '999',
                 'READY_SECONDS': '999', 'P11SCOPE_READY_SECONDS': '999',
                 'WORKLOAD_ROSTER_SECONDS': '999'}
        with patch.dict(os.environ, bogus):
            self.assertEqual(capture.ready_bound_seconds('6.6.157-ready-bound-test'), 20)
            self.assertEqual(capture.ready_bound_seconds('6.6.157-ready-bound-test', workload_roster=True), 8)
            self.assertEqual(capture.ready_bound_seconds('5.15.221-ready-bound-test'), 30)
            with self.assertRaises(capture.CaptureError):
                capture.ready_bound_seconds('5.4.0')

    def test_ready_bound_accepts_str_subclasses(self):
        class Release(str):
            pass
        for release, expected in ((Release('6.6.157-ready-bound-test'), 20),
                                  (Release('5.15.221-ready-bound-test'), 30)):
            with self.subTest(release=str(release)):
                self.assertEqual(capture.ready_bound_seconds(release), expected)

    def test_ready_bound_rejects_non_string_releases(self):
        for release in (None, 12345, b'6.6.0', ['6.6.0']):
            with self.subTest(release=release):
                with self.assertRaises(capture.CaptureError) as raised:
                    capture.ready_bound_seconds(release)
                self.assertIn('unparseable', str(raised.exception))

    def test_ready_bound_declared_label_stays_single_line(self):
        self.assertEqual(capture.declared_kernel_label('6.6.157-ready-bound-test'),
                         '6.6.157-ready-bound-test')
        label = capture.declared_kernel_label('6.6.157\nINJECTED\r\x00\x1b')
        self.assertNotIn('\n', label)
        self.assertNotIn('\r', label)
        self.assertTrue(all(32 <= ord(char) < 127 for char in label), label)
        self.assertTrue(label.startswith('6.6.157'), label)
        self.assertLessEqual(len(capture.declared_kernel_label('6.6.' + '1' * 100)), 64)

    def test_ready_bound_run_declares_sanitized_label(self):
        # Hostile uname string on the success path: the run still declares
        # the correct bound (the suffix never selects it), but the printed
        # line stays one parseable line. validate_config is stubbed to stop
        # the run right after the declaration, before any launch or file.
        with tempfile.TemporaryDirectory() as directory:
            config = config_for(os.getpid(), directory)
            output = io.StringIO()
            with kernel_release('6.6.157\nINJECTED'), \
                    contextlib.redirect_stdout(output), \
                    patch.object(capture, 'validate_config',
                                 side_effect=capture.CaptureError('stop-after-declaration')):
                with self.assertRaises(capture.CaptureError):
                    capture.capture(config, FakeMaps(config))
        hits = [line for line in output.getvalue().splitlines()
                if 'CANARY_READY_BOUND_DECLARED' in line]
        self.assertEqual(len(hits), 1, output.getvalue())
        self.assertIn('seconds=20', hits[0], output.getvalue())
        self.assertEqual(len(hits[0].split()), 3, output.getvalue())

    def test_ready_bound_unknown_kernel_run_refuses_before_launch(self):
        for release in ('5.4.0-ready-bound-test', '6.5.0-ready-bound-test'):
            with self.subTest(release=release), tempfile.TemporaryDirectory() as directory:
                config = config_for(os.getpid(), directory)
                with kernel_release(release), \
                        patch.object(c.Custody, 'launch') as launched:
                    with self.assertRaises(capture.CaptureError) as raised:
                        capture.capture(config, FakeMaps(config))
                    launched.assert_not_called()
                self.assertIn('kernel', str(raised.exception))
                self.assertFalse(config.observer_log.exists())

    def test_ready_bound_unknown_kernel_run_prints_no_declaration(self):
        # Twin of the refusal-before-launch test at the operator surface:
        # a refused run must not declare a bound on stdout, while the
        # refusal reason still reaches the operator on stderr with a
        # nonzero exit. Refusal happens before config validation, so the
        # argv below only needs to parse.
        for release in ('5.4.0-ready-bound-test', '6.5.0-ready-bound-test'):
            with self.subTest(release=release), tempfile.TemporaryDirectory() as directory:
                lane = 'aggregate-only-metrics'
                prefix = str(Path(directory) / lane)
                argv = ['--lane', lane, '--variant', 'wide', '--mode', 'metrics',
                       '--privacy', 'aggregate-only', '--workload-mode', 'matrix',
                       '--out-dir', directory, '--prefix', prefix,
                       '--ready', f'{prefix}.ready', '--go', f'{prefix}.go',
                       '--done', f'{prefix}.done', '--finish', f'{prefix}.finish',
                       '--observer-log', f'{prefix}.observer.log',
                       '--workload-log', f'{prefix}.workload.log',
                       '--reader', sys.executable, '--obj', sys.executable,
                       '--target-bits', '64', '--workload-pid', str(os.getpid()),
                       '--generation', '1', '--', sys.executable, '-c', 'pass']
                out, err = io.StringIO(), io.StringIO()
                with kernel_release(release), \
                        contextlib.redirect_stdout(out), \
                        contextlib.redirect_stderr(err):
                    status = capture.main(argv)
                self.assertEqual(status, 1)
                self.assertNotIn('CANARY_READY_BOUND_DECLARED', out.getvalue())
                self.assertIn('kernel', err.getvalue())
                self.assertIn(release, err.getvalue())

    def ready_bound_probe(self, spec, timeout):
        """ready_bound_case driver with a guard beyond probe()'s 12 s.

        Expiry probes run the readiness loop against a virtual monotonic
        clock: the loop still waits the full declared bound (identical
        deadline arithmetic through the real readiness and custody path)
        but in ~1 s of wall time. The outer timeout stays real, so a
        genuine hang still fails loudly instead of passing quietly.
        """
        old = c._subreaper()
        c._subreaper(1)
        child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(90)'])
        outside = os.pidfd_open(child.pid)
        try:
            with tempfile.TemporaryDirectory() as directory:
                command = ['timeout', '--kill-after=1s', f'{timeout}s',
                           sys.executable, '-I', __file__, '--probe', 'ready_bound:' + spec,
                           str(child.pid), directory]
                result = subprocess.run(command, capture_output=True, text=True, timeout=timeout + 10)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertFalse(select.select([outside], [], [], 0)[0])
                self.assertEqual(c._children(os.getpid(), [os.getpid()], time.monotonic() + 1), [child.pid])
        finally:
            try:
                signal.pidfd_send_signal(outside, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.wait(timeout=2)
            os.close(outside)
            end = time.monotonic() + 2
            while time.monotonic() < end:
                pids = c._children(os.getpid(), [os.getpid()], end)
                if not pids:
                    break
                wave = [(pid, os.pidfd_open(pid)) for pid in pids]
                try:
                    for _, fd in wave:
                        signal.pidfd_send_signal(fd, signal.SIGKILL)
                    for pid, fd in wave:
                        assert select.select([fd], [], [], max(0, end - time.monotonic()))[0]
                        assert os.waitid(os.P_PIDFD, fd, os.WEXITED | os.WNOHANG).si_pid == pid
                finally:
                    for _, fd in wave:
                        os.close(fd)
            c._subreaper(old)

    def test_ready_bound_515_run_within_30s_passes(self):
        self.probe('ready_bound:pass_515')

    def observer_readiness_boundary(self, ready_after):
        """Publish the actual ready line on the existing virtual clock."""
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / 'observer.log'
            log.write_bytes(b'')
            config = SimpleNamespace(mode='profile', privacy='allowlisted', observer_log=log)
            coordinator = capture.Coordinator(config, None)
            with virtual_monotonic() as clock:
                started = clock[0]
                deadline = started + capture.ready_bound_seconds('6.6.157-ready-bound-test')

                def check_alive(bound):
                    self.assertEqual(bound, deadline, 'readiness deadline was renewed')
                    capture.remaining(bound)
                    if ready_after is not None and clock[0] - started >= ready_after:
                        log.write_bytes(b'p11scope: capturing: 208 probe(s) attached; stop with Ctrl-C\n')

                observer = SimpleNamespace(group=SimpleNamespace(check_alive=check_alive))
                error = None
                try:
                    coordinator.readiness(observer, deadline)
                except capture.CaptureError as caught:
                    error = caught
                return error, clock[0] - started, log.read_bytes()

    def test_ready_bound_modern_accepts_actual_ready_line_before_20s(self):
        for ready_after in (0, 17.217, 19.99):
            with self.subTest(ready_after=ready_after):
                error, elapsed, payload = self.observer_readiness_boundary(ready_after)
                self.assertIsNone(error)
                self.assertGreaterEqual(elapsed, ready_after)
                self.assertLess(elapsed, 20)
                self.assertIn(b'p11scope: capturing: ', payload)

    def test_ready_bound_modern_refuses_at_deadline_late_and_never_ready(self):
        for ready_after in (20, 20.01, None):
            with self.subTest(ready_after=ready_after):
                error, elapsed, payload = self.observer_readiness_boundary(ready_after)
                self.assertIsInstance(error, capture.CaptureError)
                self.assertIn('phase deadline expired', str(error))
                self.assertGreaterEqual(elapsed, 20)
                self.assertLess(elapsed, 20.1)
                self.assertEqual(payload, b'')

    def test_ready_bound_expired_clock_refuses_cached_actual_ready_line(self):
        for overdue in (0, .01):
            with self.subTest(overdue=overdue), tempfile.TemporaryDirectory() as directory:
                log = Path(directory) / 'observer.log'
                log.write_bytes(b'p11scope: capturing: 208 probe(s) attached; stop with Ctrl-C\n')
                config = SimpleNamespace(mode='profile', privacy='allowlisted', observer_log=log)
                coordinator = capture.Coordinator(config, None)
                observer = SimpleNamespace(group=SimpleNamespace(check_alive=lambda _deadline: None))
                with virtual_monotonic() as clock:
                    deadline = clock[0] + capture.ready_bound_seconds('6.6.157-ready-bound-test')
                    clock[0] = deadline + overdue
                    with self.assertRaisesRegex(capture.CaptureError, 'phase deadline expired'):
                        coordinator.readiness(observer, deadline)
                self.assertIn(b'p11scope: capturing: ', log.read_bytes())

    def test_ready_bound_66_run_over_20s_still_fails(self):
        self.ready_bound_probe('fail_66', 16)

    def test_ready_bound_515_run_over_30s_fails(self):
        self.ready_bound_probe('fail_515', 45)


CASES = (
    ['native:' + lane for lane in ('aggregate-only-metrics', 'default-safe-profile', 'default-safe-trace',
                                   'feature-safe-profile', 'feature-safe-trace', 'default-safe-start',
                                   'feature-safe-start', 'feature-unsafe-fault',
                                   'feature-unsafe-profile', 'feature-unsafe-trace')]
    + ['binding:default-safe-start:' + problem for problem in
       ('tid', 'padding', 'slot', 'session', 'slot_relationship', 'owner_count', 'key_change')]
    + ['phase:' + phase for phase in ('observer-log', 'observer-stopped', 'GO-created', 'workload-stopped',
       'rings-retained', 'stage-created', 'dump-START', 'refuse-CGROUP_FILTER', 'task-frames',
       'retained-rings', 'after-identities',
       'retained-semantics', 'staged-replay-complete', 'custody-closed', 'final-replay-complete',
       'manifest-ready', 'manifest-published', 'publication-complete')]
    + ['cancel:' + phase for phase in ('workload-stopped', 'custody-closed', 'manifest-published')]
    + ['refuse:' + problem for problem in ('value', 'errno', 'empty')]
    + ['config:lane', 'config:width', 'config:roster', 'stale:ordinary', 'stale:manifest',
       'immediate_exit', 'immediate_bad_exit', 'resume', 'deadline', 'ring:EVENTS', 'ring:DISCOVERY',
       'inventory:definition', 'inventory:changed', 'population', 'frames', 'close',
       'replay:1', 'replay:2', 'publication:failure', 'publication:collision', 'rollback',
       'roster:observer', 'roster:workload', 'bytes', 'shell:matrix', 'shell:blocked', 'stage_remove',
       'policy:ignored', 'policy:blocked', 'terminal_restore', 'cookie', 'fifo:ready', 'fifo:done',
       'missing_privacy', 'idle_owner']
    + ['boundary:' + point for point in ('pin', 'open_rings', 'ring_records', 'fsync', 'ring_close')])
class SnapshotInventoryTests(unittest.TestCase):
    """The live map inventory takes one snapshot listing per pass.

    One `bpftool -j map show` replaces N per-id round-trips: identical rows
    reach the frozen validator, foreign rows (even malformed or duplicated
    ones) stay excluded by observer-fdinfo membership, and a listing that
    loses an observer row fails closed. Past the listing bound the
    inventory pages per map id instead of failing, so success past the bound
    never depends on the host-wide map count via output size; a listing
    timeout still refuses without paging. The acquisition re-verify shares
    this path, so both passes stay consistent.
    """

    maxDiff = None

    def canned_rows(self):
        definitions = capture.live_expected_maps('wide')
        return [{'id': 100 + index, 'name': name, 'type': capture.MAP_TYPES[row['type']],
                 'bytes_key': row['key_size'], 'bytes_value': row['value_size'],
                 'max_entries': row['max_entries'],
                 'flags': capture.LIVE_IMAGE_MAP_FLAGS.get(name, row['flags'])}
                for index, (name, row) in enumerate(sorted(definitions.items()))]

    def foreign_rows(self):
        return [{'id': 99991 + extra, 'name': f'FOREIGN_{extra}', 'type': 'hash',
                 'bytes_key': 4, 'bytes_value': 8, 'max_entries': 1, 'flags': 0}
                for extra in range(2)]

    def expected_maps(self, rows):
        return sorted((capture.dumper.normalize_map_metadata(dict(row), row['id'])
                       for row in rows), key=lambda item: item['name'])

    def settle_child_fds(self, pid, ready):
        # The sleeper's own startup I/O opens transient fds after spawn, so a
        # bare fd census can pass in a quiet gap and then change mid-scan.
        # The child publishes readiness after its last open; only then is the
        # {0, 1, 2} census frozen for the membership check below.
        end = time.monotonic() + 10
        while not ready.exists():
            if time.monotonic() >= end:
                raise AssertionError('sleeper never published readiness')
            time.sleep(0.005)
        while time.monotonic() < end:
            first = sorted(os.listdir(f'/proc/{pid}/fd'))
            if first == ['0', '1', '2'] and sorted(os.listdir(f'/proc/{pid}/fd')) == first:
                return
            time.sleep(0.005)
        raise AssertionError('sleeper fds never settled')

    def overflow_error(self):
        return capture.dumper.OutputBoundExceeded(
            'bpftool JSON acquisition', capture.INVENTORY_LISTING_MAX_BYTES)

    def run_inventory(self, canned, ids, calls, *, listing_error=None, per_id_error=None,
                      per_id_stub=None):
        def fake_run_json(args, require_list=False, map_identity=None, *, timeout_seconds, max_bytes):
            calls.append((list(args), require_list, timeout_seconds, max_bytes))
            if list(args) == ['bpftool', '-j', 'map', 'show']:
                if listing_error is not None:
                    raise listing_error
                return copy.deepcopy(canned)
            if list(args)[:5] != ['bpftool', '-j', 'map', 'show', 'id']:
                raise AssertionError(f'unexpected bpftool argv: {args}')
            if per_id_error is not None:
                raise per_id_error
            if per_id_stub is not None:
                return per_id_stub(int(args[5]))
            return copy.deepcopy(next(
                (row for row in canned if isinstance(row, dict) and row.get('id') == int(args[5])), None))

        with tempfile.TemporaryDirectory() as directory:
            config = config_for(os.getpid(), directory, lane='default-safe-profile')
            config.workload_origin = 'external'
            source = capture.LiveMaps(config)
            source.owner = SimpleNamespace(helper_wait=contextlib.nullcontext)
            ready = Path(directory) / 'sleeper.ready'
            child = subprocess.Popen(
                [sys.executable, '-c',
                 'import sys, time; open(sys.argv[1], "w").close(); time.sleep(30)',
                 str(ready)],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                self.settle_child_fds(child.pid, ready)
                group = SimpleNamespace(pid=child.pid, snapshot=lambda deadline: None)
                with patch.object(capture.dumper, 'map_ids_from_fdinfo',
                                  return_value=list(ids)), \
                        patch.object(capture.dumper, 'run_json', side_effect=fake_run_json):
                    maps, member_stop = source.inventory(group, time.monotonic() + 30)
                    assert member_stop == []
                    return maps
            finally:
                child.terminate()
                child.wait(timeout=10)

    def owned_capture_rows(self):
        rows = self.canned_rows()
        sizes = dict.fromkeys(('IMAGE_CONTINUITY', 'IMAGE_TGID_INDEX', 'IMAGE_QUERY_REQUESTS'), 1)
        sizes['EVENTS'] = capture.AGGREGATE_ONLY_EVENTS_MAX_ENTRIES
        for row in rows:
            if row['name'] in sizes:
                row['max_entries'] = sizes[row['name']]
        return rows

    def owned_aux_rows(self):
        rows = []
        for table, base in ((capture.IDENTITY_MAP_SHAPES, 4000),
                            (capture.MEMBER_STOP_MAP_SHAPES, 5000)):
            for index, (name, (kind, key, value, entries, accepted)) in enumerate(table.items()):
                rows.append({'id': base + index, 'name': name, 'type': kind,
                             'bytes_key': key, 'bytes_value': value, 'max_entries': entries,
                             'flags': accepted[0], 'bytes_memlock': 64, 'frozen': 0, 'btf_id': 7})
        return rows

    def run_owned_inventory(self, canned, ids, calls, *, listing_error=None):
        def fake_run_json(args, require_list=False, map_identity=None, *, timeout_seconds, max_bytes):
            calls.append((list(args), require_list, timeout_seconds, max_bytes))
            if list(args) == ['bpftool', '-j', 'map', 'show']:
                if listing_error is not None:
                    raise listing_error
                return copy.deepcopy(canned)
            if list(args)[:5] != ['bpftool', '-j', 'map', 'show', 'id']:
                raise AssertionError(f'unexpected bpftool argv: {args}')
            return copy.deepcopy(next(
                (row for row in canned if isinstance(row, dict) and row.get('id') == int(args[5])), None))

        with tempfile.TemporaryDirectory() as directory:
            config = config_for(os.getpid(), directory, lane='owned-default-metrics')
            config.workload_origin = 'owned'
            source = capture.LiveMaps(config)
            source.owner = SimpleNamespace(helper_wait=contextlib.nullcontext)
            ready = Path(directory) / 'sleeper.ready'
            child = subprocess.Popen(
                [sys.executable, '-c',
                 'import sys, time; open(sys.argv[1], "w").close(); time.sleep(30)',
                 str(ready)],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                self.settle_child_fds(child.pid, ready)
                group = SimpleNamespace(pid=child.pid, snapshot=lambda deadline: None)
                with patch.object(capture.dumper, 'map_ids_from_fdinfo',
                                  return_value=list(ids)), \
                        patch.object(capture.dumper, 'run_json', side_effect=fake_run_json):
                    return source.inventory(group, time.monotonic() + 30)
            finally:
                child.terminate()
                child.wait(timeout=10)

    def test_owned_inventory_strips_auxiliary_maps_from_listing(self):
        capture_rows = self.owned_capture_rows()
        canned = capture_rows + self.owned_aux_rows()
        ids = [row['id'] for row in canned]
        calls = []
        maps, member_stop = self.run_owned_inventory(canned, ids, calls)
        self.assertEqual([argv for argv, _, _, _ in calls], [['bpftool', '-j', 'map', 'show']])
        self.assertEqual(maps, self.expected_maps(capture_rows))
        self.assertEqual([row['name'] for row in member_stop],
                         ['MS_CFG', 'MS_CGROUP', 'MS_STOPS', 'MS_CLEARED', 'MS_COUNTS',
                          'MS_ANSWER'])

    def test_owned_inventory_strips_auxiliary_maps_from_per_id_fallback(self):
        capture_rows = self.owned_capture_rows()
        canned = capture_rows + self.owned_aux_rows()
        ids = [row['id'] for row in canned]
        calls = []
        maps, member_stop = self.run_owned_inventory(canned, ids, calls,
                                                     listing_error=self.overflow_error())
        self.assertEqual([argv for argv, _, _, _ in calls],
                         [['bpftool', '-j', 'map', 'show']]
                         + [['bpftool', '-j', 'map', 'show', 'id', str(map_id)] for map_id in ids])
        self.assertEqual(maps, self.expected_maps(capture_rows))
        self.assertEqual([row['name'] for row in member_stop],
                         ['MS_CFG', 'MS_CGROUP', 'MS_STOPS', 'MS_CLEARED', 'MS_COUNTS',
                          'MS_ANSWER'])

    def test_external_inventory_refuses_member_stop_maps(self):
        ms_cfg = [row for row in self.owned_aux_rows() if row['name'] == 'MS_CFG']
        canned = self.canned_rows() + ms_cfg
        ids = [row['id'] for row in canned]
        assert_refusal('unexpected member-stop maps on an external lane',
                       lambda: self.run_inventory(canned, ids, []))

    def test_inventory_takes_all_maps_from_one_snapshot_listing(self):
        canned = self.canned_rows()
        ids = [row['id'] for row in canned]
        calls = []
        maps = self.run_inventory(canned + self.foreign_rows(), ids, calls)
        self.assertEqual([argv for argv, _, _, _ in calls], [['bpftool', '-j', 'map', 'show']])
        _, require_list, timeout_seconds, max_bytes = calls[0]
        self.assertTrue(require_list)
        self.assertTrue(0 < timeout_seconds <= capture.dumper.JSON_TIMEOUT_SECONDS)
        self.assertEqual(max_bytes, 8 * 1024 * 1024)
        self.assertEqual(maps, self.expected_maps(canned))

    def test_inventory_refuses_a_duplicate_map_id_in_the_listing(self):
        canned = self.canned_rows()
        canned.append(copy.deepcopy(canned[0]))
        ids = [row['id'] for row in self.canned_rows()]
        with self.assertRaisesRegex(capture.CaptureError, 'duplicate map id'):
            self.run_inventory(canned, ids, [])

    def test_inventory_refuses_an_fdinfo_map_missing_from_the_listing(self):
        canned = self.canned_rows()
        ids = [row['id'] for row in canned] + [424242]
        with self.assertRaisesRegex(capture.CaptureError, 'missing from snapshot listing'):
            self.run_inventory(canned, ids, [])

    def test_inventory_ignores_malformed_rows_for_foreign_maps(self):
        canned = self.canned_rows()
        junk = [{'error': "can't get next map: Operation not permitted"},
                {'id': 'not-an-integer', 'name': 'FOREIGN_STR', 'type': 'hash',
                 'bytes_key': 4, 'bytes_value': 8, 'max_entries': 1, 'flags': 0},
                {'id': True, 'name': 'FOREIGN_BOOL', 'type': 'hash',
                 'bytes_key': 4, 'bytes_value': 8, 'max_entries': 1, 'flags': 0},
                {'id': 0, 'name': 'FOREIGN_ZERO', 'type': 'hash',
                 'bytes_key': 4, 'bytes_value': 8, 'max_entries': 1, 'flags': 0},
                {'id': -7, 'name': 'FOREIGN_NEGATIVE', 'type': 'hash',
                 'bytes_key': 4, 'bytes_value': 8, 'max_entries': 1, 'flags': 0},
                'stray-string-row', None, 42,
                {'id': 99991, 'name': 'FOREIGN_0', 'type': 'hash',
                 'bytes_key': 4, 'bytes_value': 8, 'max_entries': 1, 'flags': 0}]
        ids = [row['id'] for row in canned]
        calls = []
        maps = self.run_inventory(canned + self.foreign_rows() + junk, ids, calls)
        self.assertEqual([argv for argv, _, _, _ in calls], [['bpftool', '-j', 'map', 'show']])
        self.assertEqual(maps, self.expected_maps(canned))

    def test_inventory_refuses_an_observer_map_lost_behind_an_error_row(self):
        canned = self.canned_rows()
        canned.pop(0)
        canned = canned + [{'error': "can't get next map: Operation not permitted"}]
        ids = [row['id'] for row in self.canned_rows()]
        with self.assertRaisesRegex(capture.CaptureError, 'missing from snapshot listing'):
            self.run_inventory(canned, ids, [])

    def test_inventory_with_no_fdinfo_maps_makes_no_bpftool_call(self):
        calls = []
        with self.assertRaisesRegex(capture.CaptureError, 'map inventory mismatch'):
            self.run_inventory(self.canned_rows(), [], calls)
        self.assertEqual(calls, [])

    def test_inventory_pages_per_id_when_the_snapshot_listing_overflows(self):
        canned = self.canned_rows()
        busy = [{'id': 50000 + extra, 'name': f'BUSY_{extra}', 'type': 'hash',
                 'bytes_key': 4, 'bytes_value': 8, 'max_entries': 1, 'flags': 0}
                for extra in range(50)]
        ids = [row['id'] for row in canned]
        calls = []
        overflow = capture.dumper.OutputBoundExceeded(
            'bpftool JSON acquisition', capture.INVENTORY_LISTING_MAX_BYTES)
        maps = self.run_inventory(canned + busy, ids, calls, listing_error=overflow)
        self.assertEqual([argv for argv, _, _, _ in calls],
                         [['bpftool', '-j', 'map', 'show']]
                         + [['bpftool', '-j', 'map', 'show', 'id', str(map_id)] for map_id in ids])
        for _, require_list, timeout_seconds, max_bytes in calls[1:]:
            self.assertFalse(require_list)
            self.assertTrue(0 < timeout_seconds <= capture.dumper.JSON_TIMEOUT_SECONDS)
            self.assertEqual(max_bytes, 65536)
        self.assertEqual(maps, self.expected_maps(canned))

    def test_inventory_fallback_failure_names_the_fallback_stage(self):
        canned = self.canned_rows()
        ids = [row['id'] for row in canned]
        overflow = capture.dumper.OutputBoundExceeded(
            'bpftool JSON acquisition', capture.INVENTORY_LISTING_MAX_BYTES)
        tool_failure = RuntimeError('bpftool -j map show id 100 failed: boom-marker')
        with self.assertRaises(capture.CaptureError) as raised:
            self.run_inventory(canned, ids, [], listing_error=overflow, per_id_error=tool_failure)
        self.assertIn('per-id fallback', str(raised.exception))
        self.assertNotIn('boom-marker', str(raised.exception))
        self.assertIn(f'map id={ids[0]}', str(raised.exception))

    def test_inventory_does_not_page_when_the_listing_fails_for_another_reason(self):
        canned = self.canned_rows()
        ids = [row['id'] for row in canned]
        calls = []
        with self.assertRaisesRegex(RuntimeError, 'timed out'):
            self.run_inventory(
                canned, ids, calls,
                listing_error=RuntimeError('bpftool JSON acquisition timed out after 8s'))
        self.assertEqual([argv for argv, _, _, _ in calls], [['bpftool', '-j', 'map', 'show']])

    def test_inventory_refuses_a_duplicate_map_id_in_the_per_id_fallback(self):
        canned = self.canned_rows()
        ids = [row['id'] for row in canned]
        calls = []
        first = copy.deepcopy(canned[0])

        def stub(map_id):
            return copy.deepcopy(first)

        with self.assertRaisesRegex(capture.CaptureError, 'duplicate map id in per-id inventory'):
            self.run_inventory(canned, ids, calls, listing_error=self.overflow_error(),
                               per_id_stub=stub)
        self.assertEqual([argv for argv, _, _, _ in calls],
                         [['bpftool', '-j', 'map', 'show'],
                          ['bpftool', '-j', 'map', 'show', 'id', str(ids[0])],
                          ['bpftool', '-j', 'map', 'show', 'id', str(ids[1])]])

    def test_inventory_refuses_a_malformed_row_in_the_per_id_fallback(self):
        canned = self.canned_rows()
        ids = [row['id'] for row in canned]
        calls = []
        by_id = {row['id']: row for row in canned}

        def stub(map_id):
            if map_id == ids[0]:
                return None
            return copy.deepcopy(by_id[map_id])

        with self.assertRaisesRegex(capture.CaptureError,
                                    'map snapshot per-id row is not an identified map'):
            self.run_inventory(canned, ids, calls, listing_error=self.overflow_error(),
                               per_id_stub=stub)
        self.assertEqual([argv for argv, _, _, _ in calls],
                         [['bpftool', '-j', 'map', 'show'],
                          ['bpftool', '-j', 'map', 'show', 'id', str(ids[0])]])

    def test_inventory_overflow_matcher_fires_on_the_real_dumper_error(self):
        bound = capture.INVENTORY_LISTING_MAX_BYTES
        try:
            capture.dumper._run_bounded_bytes(
                [sys.executable, '-c',
                 f"import sys; sys.stdout.write('x' * ({bound} + 1))"],
                timeout_seconds=8, max_bytes=bound, label='bpftool JSON acquisition')
        except RuntimeError as error:
            real_error = error
        else:
            self.fail('real bounded acquisition did not overflow')
        self.assertIsInstance(real_error, capture.dumper.OutputBoundExceeded)
        canned = self.canned_rows()
        ids = [row['id'] for row in canned]
        calls = []
        maps = self.run_inventory(canned, ids, calls, listing_error=real_error)
        self.assertEqual([argv for argv, _, _, _ in calls],
                         [['bpftool', '-j', 'map', 'show']]
                         + [['bpftool', '-j', 'map', 'show', 'id', str(map_id)] for map_id in ids])
        self.assertEqual(maps, self.expected_maps(canned))

    def test_inventory_listing_deadline_propagates_without_fallback(self):
        canned = self.canned_rows()
        ids = [row['id'] for row in canned]
        calls = []
        with self.assertRaises(capture.CaptureError) as raised:
            self.run_inventory(canned, ids, calls,
                               listing_error=capture.CaptureError('phase deadline expired'))
        self.assertRegex(str(raised.exception), 'phase deadline expired')
        self.assertIs(type(raised.exception), capture.CaptureError)
        self.assertEqual([argv for argv, _, _, _ in calls], [['bpftool', '-j', 'map', 'show']])

    def test_inventory_per_id_deadline_aborts_the_fallback(self):
        canned = self.canned_rows()
        ids = [row['id'] for row in canned]
        calls = []
        with self.assertRaises(capture.CaptureError) as raised:
            self.run_inventory(canned, ids, calls, listing_error=self.overflow_error(),
                               per_id_error=capture.CaptureError('phase deadline expired'))
        self.assertRegex(str(raised.exception), 'phase deadline expired')
        self.assertIs(type(raised.exception), capture.CaptureError)
        self.assertEqual([argv for argv, _, _, _ in calls],
                         [['bpftool', '-j', 'map', 'show'],
                          ['bpftool', '-j', 'map', 'show', 'id', str(ids[0])]])

    def test_inventory_per_id_wrong_row_names_the_fallback_stage(self):
        canned = self.canned_rows()
        ids = [row['id'] for row in canned]
        calls = []
        by_id = {row['id']: row for row in canned}
        wrong = {'id': 99999, 'name': 'WRONG', 'type': 'hash',
                 'bytes_key': 4, 'bytes_value': 8, 'max_entries': 1, 'flags': 0}

        def stub(map_id):
            if map_id == ids[0]:
                return copy.deepcopy(wrong)
            return copy.deepcopy(by_id[map_id])

        with self.assertRaisesRegex(capture.CaptureError, 'differs from requested map id'):
            self.run_inventory(canned, ids, calls, listing_error=self.overflow_error(),
                               per_id_stub=stub)
        self.assertEqual([argv for argv, _, _, _ in calls],
                         [['bpftool', '-j', 'map', 'show'],
                          ['bpftool', '-j', 'map', 'show', 'id', str(ids[0])]])

    def test_snapshot_listing_matches_the_per_id_path_on_the_same_maps(self):
        canned = self.canned_rows()
        listing_rows = (canned + self.foreign_rows()
                        + [{'error': "can't get next map: Operation not permitted"}, None])
        ids = [row['id'] for row in canned]
        calls = []

        def fake_run_json(args, require_list=False, map_identity=None, *, timeout_seconds, max_bytes):
            calls.append((list(args), require_list, timeout_seconds, max_bytes))
            if list(args) == ['bpftool', '-j', 'map', 'show']:
                return copy.deepcopy(listing_rows)
            if list(args)[:5] != ['bpftool', '-j', 'map', 'show', 'id']:
                raise AssertionError(f'unexpected bpftool argv: {args}')
            return copy.deepcopy(next(
                (row for row in canned if isinstance(row, dict) and row.get('id') == int(args[5])), None))

        with tempfile.TemporaryDirectory() as directory:
            config = config_for(os.getpid(), directory, lane='default-safe-profile')
            config.workload_origin = 'external'
            source = capture.LiveMaps(config)
            source.owner = SimpleNamespace(helper_wait=contextlib.nullcontext)
            with patch.object(capture.dumper, 'run_json', side_effect=fake_run_json):
                deadline = time.monotonic() + 30
                from_listing = source._show_all(ids, deadline)
                from_per_id = source._show_per_id(ids, deadline)
        self.assertEqual(from_listing, from_per_id)
        self.assertEqual(set(from_listing), set(ids))
        self.assertEqual([argv for argv, _, _, _ in calls],
                         [['bpftool', '-j', 'map', 'show']]
                         + [['bpftool', '-j', 'map', 'show', 'id', str(map_id)] for map_id in ids])


for case in CASES:
    def test(self, case=case):
        self.probe('case:' + case)
    setattr(StoppedCanaryCaptureTests, 'test_' + case.replace(':', '_').replace('-', '_'), test)

for case in ('ready_first', 'ready_first_515', 'ready_first_terminal_barrier', 'capture_first', 'capture_first_watchdog', 'ready_first_feature', 'capture_first_feature', 'startup_threads',
             'death_unknown', 'death_stopped', 'wrong_executable', 'extra_child', 'watchdog_death',
             'watchdog_death_late', 'maps_without_watchdog', 'watchdog_without_maps',
             'inventory_ms_changed', 'inventory_ms_planted_add', 'capture_first_ms_pids_churn',
             'silent_zero', 'false_skip', 'verdict_missing',
             'stale_generation',
             'foreign_ready', 'unavailable_children', 'root_missing', 'root_invalid', 'root_control',
             'cookie', 'cookie_history', 'owner', 'start', 'events', 'observer_bad_exit',
             'handoff_missing', 'handoff_foreign', 'handoff_end', 'handoff_exited',
             'handoff_child_early_exit', 'handoff_timeout',
             'handoff_cancel',
             'cgroup_value', 'missing_ready', 'missing_capture', 'missing_ready_liveness_deadline'):
    def test(self, case=case):
        self.probe('owned:' + case)
    setattr(StoppedCanaryCaptureTests, 'test_owned_' + case, test)


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == '--probe':
        if sys.argv[2].startswith('owned:'):
            owned_case(int(sys.argv[3]), sys.argv[4], sys.argv[2][6:], sys.argv[5], sys.argv[6])
        elif sys.argv[2].startswith('case:'):
            coordinator_case(int(sys.argv[3]), sys.argv[4], sys.argv[2][5:])
        elif sys.argv[2].startswith('ready_bound:'):
            ready_bound_case(int(sys.argv[3]), sys.argv[4], sys.argv[2][len('ready_bound:'):])
        else:
            globals()[sys.argv[2]](int(sys.argv[3]), sys.argv[4])
    else:
        unittest.main()
