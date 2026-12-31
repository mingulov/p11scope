#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""One retained, stopped acquisition for the closed canary lanes.

The shell owns external workload waits. Owned runs retain their child through
terminal collection, then this coordinator claims and reaps the exact handoff.
This coordinator owns its observer, BPF references and acquisition files. Controlled fixtures must
not exec or independently mutate STOP/CONT, task membership or output paths.
No Python result alone qualifies a live kernel, BPF build or target ABI.
"""
import argparse
import ctypes
import enum
import errno
import hashlib
import json
import math
import os
from pathlib import Path
import re
import signal
import stat
import struct
import sys
import tempfile
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent / "lib"))
sys.dont_write_bytecode = True
from _loader import load_sibling
import report_reasons


custody = load_sibling('canary_process_custody.py')
dumper = load_sibling('dump-owned-bpf-maps.py')
evidence = load_sibling('check-canary-evidence.py')
definitions = load_sibling('check-bpf-map-defs.py')
# Both canary builds keep default features (the p0 capture mode only adds
# stub-object-attributes), so every live lane runs the wide object and
# validates against the wide frozen inventory, exactly like the static
# --safe-variant wide / --unsafe-variant wide-diagnostic legs.
LANES = {
    'default-safe-profile': ('wide', 'profile', 'allowlisted', 'matrix'),
    'default-safe-trace': ('wide', 'trace', 'allowlisted', 'matrix'),
    'feature-safe-profile': ('wide-diagnostic', 'profile', 'allowlisted', 'matrix'),
    'feature-safe-trace': ('wide-diagnostic', 'trace', 'allowlisted', 'matrix'),
    'feature-unsafe-profile': ('wide-diagnostic', 'profile', 'unsafe-unvalidated-metadata', 'matrix'),
    'feature-unsafe-trace': ('wide-diagnostic', 'trace', 'unsafe-unvalidated-metadata', 'matrix'),
    'aggregate-only-metrics': ('wide', 'metrics', 'aggregate-only', 'matrix'),
    'default-safe-start': ('wide', 'profile', 'allowlisted', 'blocked'),
    'feature-safe-start': ('wide-diagnostic', 'profile', 'allowlisted', 'blocked'),
    'feature-unsafe-fault': ('wide-diagnostic', 'profile', 'unsafe-unvalidated-metadata', 'faults'),
    'owned-default-metrics': ('wide', 'metrics', 'aggregate-only', 'matrix'),
    'owned-feature-metrics': ('wide-diagnostic', 'metrics', 'aggregate-only', 'matrix'),
    # H7 slice D object cells: the completion phase drives all 25 named
    # object functions (matrix-shaped barrier), the blocked phase parks
    # four object workers for the stopped side-row acquisition.
    'object-lp64': ('wide', 'profile', 'allowlisted', 'object'),
    'object-lp64-blocked': ('wide', 'profile', 'allowlisted', 'object-blocked'),
    'object-ia32': ('wide', 'profile', 'allowlisted', 'object'),
    'object-ia32-blocked': ('wide', 'profile', 'allowlisted', 'object-blocked'),
}
OWNED_LANES = frozenset(('owned-default-metrics', 'owned-feature-metrics'))
OWNED_DURATION_SECONDS = 35
OWNED_CHILD_WAIT_SECONDS = 5
MAP_TYPES = {1: 'hash', 2: 'array', 3: 'prog_array', 5: 'percpu_hash',
             6: 'percpu_array', 8: 'cgroup_array', 9: 'lru_hash', 27: 'ringbuf',
             29: 'task_storage'}
# G23/IMAGE: Linux reports only permanent map flags on the live map
# object and moves WRONLY to the created FD (the product loader checks
# the original owned FD separately). The pinned ELF policy still
# declares 17 for these two private hashes; the live comparison below
# expects exactly the kernel's report. No other map or field is
# narrowed: any other live value still fails.
LIVE_IMAGE_MAP_FLAGS = {"IMAGE_CONTINUITY": 1, "IMAGE_TGID_INDEX": 1}
# b992999b: `--mode metrics` selects CapturePolicy::AggregateOnly, which
# wants no instance hooks, so the loader sizes these three IMAGE maps to
# one entry (the image_query contract accepts count=1 when not full).
# The pinned ELF policy still declares full sizes; the live comparison
# below expects exactly the loader's size-1 report for these maps on
# aggregate-only lanes. No other map, field, or lane is narrowed: any
# other live value still fails.
AGGREGATE_ONLY_SINGLETON_MAPS = frozenset({
    "IMAGE_CONTINUITY", "IMAGE_TGID_INDEX", "IMAGE_QUERY_REQUESTS"})
# d0de7028c: aggregate captures (--mode metrics) write no per-call record,
# so the loader keeps EVENTS at AGGREGATE_RING_BYTES (src/run.rs) instead
# of the pinned 32 MiB default. The live comparison below expects exactly
# the loader's 4 MiB report for EVENTS on aggregate-only lanes. No other
# map, field, or lane is narrowed: any other live value still fails.
AGGREGATE_ONLY_EVENTS_MAX_ENTRIES = 4 * 1024 * 1024
# Owned (`run`-tree) lanes capture in Scope::Cgroup, where
# discovery_ring_bytes (src/attach.rs) sizes DISCOVERY at
# SHARED_SCOPE_DISCOVERY_BYTES. Pid scope loads the same compiled 2 MiB
# ring, so the owned expectation equals the pinned size; a size mismatch
# no longer names a run-tree degradation (run reports RUN_TREE_DEGRADED
# itself through its own gap channel). Change both together.
OWNED_DISCOVERY_MAX_ENTRIES = 2_097_152
STOP_SECONDS = 30
# Declared per-kernel canary readiness bounds: declared, measured and
# disclosed test parameters per kernel/host (correctness and zero loss stay
# hard gates). Keyed by the running kernel's major.minor from os.uname():
# kernels at or above MODERN_READY_KERNEL use READY_SECONDS; the legacy
# kernels in LEGACY_READY_KERNELS, where the kernel verifies each BPF
# program load several times slower, use READY_SECONDS_LEGACY_KERNEL. Any
# other kernel refuses rather than guesses, and no environment variable
# overrides these bounds. Historical FULL-default discovery-to-capturing on
# 4 vCPUs: 6.6.157 4.5-4.9 s, host 7.0 6.25-6.6 s, 6.1.188 16.7-17.4 s,
# 5.15.221 17.0-20.2 s (0-probe 14.8-21.5 s under host load); the 30 s
# legacy bound holds margin over those measured maxima under load. Current
# FULL32 whole-observer setup samples on a supported host were 7.512, 13.133
# and 17.217 s; the complete syscall diagnostic attributed 96.5% of the
# post-discovery interval to BPF_PROG_LOAD. The owner approved the measured
# 20 s observer allowance on 2026-10-28; the original 8 s failure remains.
# Preliminary borrowed-workload roster/custody checks keep their old 8 s
# allowance rather than composing two 20 s phases before the native GO bound.
READY_SECONDS = 20
WORKLOAD_ROSTER_SECONDS = 8
READY_SECONDS_LEGACY_KERNEL = 30
LEGACY_READY_KERNELS = frozenset(((5, 15), (6, 1)))
MODERN_READY_KERNEL = (6, 6)
RESUME_SECONDS = 5
OBSERVER_WAIT_SECONDS = 20
PUBLICATION_SECONDS = 10
MAX_BYTES = dumper.TASK_STORAGE_MAX_BYTES
MAX_LOG_BYTES = 4 * 1024 * 1024
# One metadata listing per inventory pass, sized for busy shared hosts:
# 8 MiB holds tens of thousands of rows at measured bpftool widths while
# the observer needs ~50 (~18 KiB), far below the 64 MB JSON ceiling. Past
# the bound the listing refuses and the inventory pages per map id instead
# of failing, so success past the bound never depends on the host-wide map
# count via output size; a listing timeout still refuses without paging.
# Membership still comes only from the observer fdinfo census.
INVENTORY_LISTING_MAX_BYTES = 8 * 1024 * 1024
DIAGNOSTIC_SCRIPTS = {str(Path(__file__).resolve().parent / name): name for name in (
    'capture-stopped-canary.py', 'check-canary-evidence.py',
    'check-capture-evidence.py', 'canary_process_custody.py',
    'dump-owned-bpf-maps.py', 'qualify-task-storage-canary.py',
)}


class CaptureError(RuntimeError):
    """Only bounded coordinator-owned diagnostics, never legacy raw context."""
    def __init__(self, issues):
        self.issues = (issues,) if isinstance(issues, str) else tuple(issues)
        super().__init__('; '.join(self.issues))


def report_failure_locations(error):
    """Keep trusted code locations before sanitization discards traceback data."""
    locations, trace = [], error.__traceback__
    for _ in range(64):
        if trace is None:
            break
        script = DIAGNOSTIC_SCRIPTS.get(trace.tb_frame.f_code.co_filename)
        location = (script, trace.tb_lineno)
        if script and 0 < trace.tb_lineno < 1000000 and location not in locations:
            locations.append(location)
        trace = trace.tb_next
    for script, line in locations[-8:]:
        try:
            print(f'canary-failure-location: {script}:{line}', file=sys.stderr)
        except (OSError, ValueError):
            # Optional diagnostics must not interrupt custody cleanup or
            # replace the failure already being retained by the caller.
            break


def sanitized(phase, error):
    issues, pending, seen = [], [error], set()
    while pending and len(issues) < 32:
        item = pending.pop(0)
        if id(item) in seen:
            continue
        seen.add(id(item))
        report_failure_locations(item)
        if isinstance(item, CaptureError):
            issues.extend(item.issues[:32 - len(issues)])
        else:
            # Do not use str(error): accepted legacy validators can attach raw
            # bytes, and subprocess failures can attach argv/stdout/stderr.
            population = dumper.population_diagnostic(item)
            ring = evidence.ring_diagnostic(item)
            if population is not None:
                kind = population
            elif ring is not None:
                kind = ring
            elif isinstance(item, custody.DeadlineExpired):
                kind = 'phase deadline expired'
            else:
                kind = type(item).__name__
                kind = kind if re.fullmatch(r'[A-Za-z0-9_]{1,64}', kind) else 'Error'
            issues.append(f'{phase}: {kind}')
            if isinstance(item, custody.CleanupError):
                pending.extend(item.errors)
            if item.__cause__ is not None:
                pending.append(item.__cause__)
    return issues


def require(condition, issue):
    if not condition:
        raise CaptureError(issue)


def remaining(deadline, maximum=None):
    value = deadline - time.monotonic()
    require(math.isfinite(value) and value > 0, 'phase deadline expired')
    return min(value, maximum) if maximum is not None else value


def ready_bound_seconds(release, *, workload_roster=False):
    """Declared canary readiness bound in seconds for a kernel release.

    The release's leading major.minor selects the bound: legacy kernels
    from LEGACY_READY_KERNELS use READY_SECONDS_LEGACY_KERNEL, kernels
    at or above MODERN_READY_KERNEL use READY_SECONDS for observer startup
    or WORKLOAD_ROSTER_SECONDS for preliminary borrowed-workload checks.
    Anything else (older, unknown or unparseable) refuses rather than guesses.
    This selects a canary timer; it does not admit a host for live capture.
    """
    match = re.match(r'(\d+)\.(\d+)', release) if isinstance(release, str) else None
    if match is None:
        raise CaptureError('unparseable kernel release for canary readiness')
    key = (int(match.group(1)), int(match.group(2)))
    if key in LEGACY_READY_KERNELS:
        return READY_SECONDS_LEGACY_KERNEL
    if key >= MODERN_READY_KERNEL:
        return WORKLOAD_ROSTER_SECONDS if workload_roster else READY_SECONDS
    if re.fullmatch(r'[A-Za-z0-9._+~-]{1,64}', release):
        raise CaptureError(f'canary readiness has no declared bound for kernel {release}')
    raise CaptureError('canary readiness has no declared bound for this kernel')


def declared_kernel_label(release):
    """Single-line kernel label for the declared readiness bound line.

    Real releases use [A-Za-z0-9._+~-]; anything else (including control
    characters from a corrupt or hostile uname string) is replaced so the
    CANARY_READY_BOUND_DECLARED line stays one parseable line. The bound
    itself never depends on the suffix, only on major.minor.
    """
    return re.sub(r'[^A-Za-z0-9._+~-]', '?', release)[:64]


def unique_object(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, 'duplicate JSON field')
        value[key] = item
    return value


def read_bytes(path, bound, deadline):
    # O_NONBLOCK prevents a FIFO open from waiting for a peer before fstat can
    # reject it. Check the opened object, not pathname metadata; proc fdinfo
    # is regular but commonly reports st_size=0, so bound actual reads instead.
    remaining(deadline)
    raw, issues = bytearray(), []
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        remaining(deadline)
        require(stat.S_ISREG(os.fstat(fd).st_mode), 'input is not a regular file')
        while True:
            remaining(deadline)
            chunk = os.read(fd, min(65536, bound + 1 - len(raw)))
            remaining(deadline)
            if not chunk:
                break
            raw.extend(chunk)
            require(len(raw) <= bound, 'input byte bound exceeded')
    except BaseException as error:
        issues.extend(sanitized('read-input', error))
    finally:
        try:
            # Linux close errors must not trigger a retry on a possibly reused
            # descriptor. Keep an independent close failure visible as well.
            os.close(fd)
        except BaseException as error:
            issues.extend(sanitized('close-input', error))
    if issues:
        raise CaptureError(issues) from None
    result = bytes(raw)
    remaining(deadline)
    return result


def read_json(path, bound=65536, *, deadline):
    value = json.loads(read_bytes(path, bound, deadline), object_pairs_hook=unique_object)
    remaining(deadline)
    return value


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()


def validate_owned_argv(config):
    argv = config.observer_args
    # The observer runs verbose: the post-exit tier proof needs the live
    # frame's verbose-only privacy marker. The pin stays exact otherwise.
    require(len(argv) == 21, 'owned observer command has unexpected arguments')
    manifest, executable, provider = config.out_dir / 'matrix-manifest.json', Path(argv[14]), Path(argv[15])
    require(argv == [argv[0], 'run', '-v', '--manifest', str(manifest), '--mode', 'metrics',
                    '--pause', 'never', '--duration', str(OWNED_DURATION_SECONDS),
                    '-o', f'{config.prefix}.output', '--',
                    str(executable), str(provider), 'matrix', str(config.ready),
                    str(config.go), str(config.done), str(config.finish)],
            'owned observer command contradicts lane or barrier paths')
    require(manifest.is_file() and executable.is_absolute() and executable.is_file()
            and os.access(executable, os.X_OK) and provider.is_absolute() and provider.is_file(),
            'owned manifest, executable or provider unavailable')
    config.workload_executable = executable


def validate_config(config):
    require(config.lane in LANES, 'unknown canary lane')
    require((config.variant, config.mode, config.privacy, config.workload_mode) == LANES[config.lane],
            'lane configuration contradiction')
    require(type(config.target_bits) is int and config.target_bits in (32, 64), 'invalid target width')
    config.workload_origin = getattr(config, 'workload_origin', 'external')
    require(config.workload_origin in ('external', 'owned')
            and (config.lane in OWNED_LANES) == (config.workload_origin == 'owned'),
            'workload origin contradicts lane')
    if config.workload_origin == 'owned':
        require(config.workload_pid is None and config.generation is None, 'owned workload identity must come from READY')
    else:
        require(dumper.snapshot_uint(config.workload_pid, 32, positive=True)
                and dumper.snapshot_uint(config.generation, positive=True), 'invalid workload identity')
    for name in ('out_dir', 'prefix', 'ready', 'go', 'done', 'finish', 'observer_log',
                 'workload_log', 'reader', 'obj'):
        value = getattr(config, name)
        require(isinstance(value, (str, Path)) and 0 < len(str(value)) <= 4096
                and '\0' not in str(value) and Path(value).is_absolute(), 'invalid absolute path')
        setattr(config, name, Path(value))
    require(config.out_dir.is_dir() and not config.out_dir.is_symlink()
            and config.out_dir.resolve() == config.out_dir
            and stat.S_IMODE(config.out_dir.stat().st_mode) & 0o077 == 0, 'output directory must be private')
    require(config.prefix == config.out_dir / config.lane, 'output prefix contradicts lane')
    for field, suffix in (('ready', 'ready'), ('go', 'go'), ('done', 'done'), ('finish', 'finish'),
                          ('observer_log', 'observer.log')):
        require(getattr(config, field) == Path(f'{config.prefix}.{suffix}'), 'lane path contradiction')
    require(config.workload_log == (config.observer_log if config.workload_origin == 'owned'
                                   else Path(f'{config.prefix}.workload.log')), 'workload log contradicts origin')
    require(config.reader.is_file() and os.access(config.reader, os.X_OK) and config.obj.is_file(),
            'native reader or object unavailable')
    argv = config.observer_args
    require(isinstance(argv, (list, tuple)) and 1 <= len(argv) <= 128
            and all(type(arg) is str and '\0' not in arg and len(arg) <= 4096 for arg in argv)
            and sum(len(arg) for arg in argv) <= 32768, 'invalid observer argv')
    require(Path(argv[0]).is_absolute() and Path(argv[0]).is_file() and os.access(argv[0], os.X_OK),
            'observer executable must be absolute')
    if config.workload_origin == 'owned':
        validate_owned_argv(config)
    expected = live_expected_maps(config.variant)
    destinations = [config.go, config.finish, config.observer_log, Path(f'{config.prefix}.output'),
                    config.out_dir / f'mapdump_manifest_{config.lane}.json',
                    config.out_dir / f'mapdump_snapshot_{config.lane}.json']
    if config.workload_mode in ('matrix', 'object'):
        destinations.append(config.done)
    if config.workload_origin == 'owned':
        destinations.append(config.ready)
    for name, item in expected.items():
        if item['type'] == 27:
            destinations.append(evidence.ring_raw_path(config.prefix, name))
        else:
            extension = 'bin' if item['type'] == 29 else 'json'
            destinations.append(config.out_dir / f'mapdump_{name}_{config.lane}.{extension}')
    if config.workload_origin == 'owned':
        for name in MEMBER_STOP_MAP_SHAPES:
            destinations.append(config.out_dir / f'mapdump_{name}_{config.lane}.json')
    require(not any(os.path.lexists(path) for path in destinations), 'existing acquisition destination')
    return config


def ready_roster(config, deadline):
    doc = read_json(config.ready, deadline=deadline)
    if config.workload_origin == 'owned' and config.workload_pid is None and config.generation is None:
        require(isinstance(doc, dict) and dumper.snapshot_uint(doc.get('pid'), 32, positive=True)
                and isinstance(doc.get('tasks'), list) and len(doc['tasks']) == 1
                and isinstance(doc['tasks'][0], dict)
                and dumper.snapshot_uint(doc['tasks'][0].get('generation'), positive=True), 'invalid owned READY identity')
        config.workload_pid, config.generation = doc['pid'], doc['tasks'][0]['generation']
    require(isinstance(doc, dict) and set(doc) == {'schema', 'mode', 'pid', 'tasks'}
            and doc['schema'] == 'p11scope/canary-roster/v1'
            and doc['mode'] == config.workload_mode and type(doc['pid']) is int
            and doc['pid'] == config.workload_pid, 'invalid READY identity or schema')
    count = {'matrix': 0, 'blocked': 4, 'faults': 2, 'object': 0,
             'object-blocked': 4}[config.workload_mode]
    tasks = doc['tasks']
    require(isinstance(tasks, list) and len(tasks) == count + 1, 'incomplete READY roster')
    tids, indices, leaders = set(), set(), 0
    for row in tasks:
        require(isinstance(row, dict) and set(row) == {'pid', 'tid', 'generation', 'role', 'call_index'}
                and type(row['pid']) is int and row['pid'] == config.workload_pid
                and dumper.snapshot_uint(row['tid'], 32, positive=True)
                and dumper.snapshot_uint(row['generation'], positive=True)
                and row['tid'] not in tids, 'invalid READY task identity')
        tids.add(row['tid'])
        if row['role'] == 'leader':
            require(row['tid'] == config.workload_pid and row['generation'] == config.generation
                    and row['call_index'] is None, 'invalid READY leader')
            leaders += 1
        else:
            require(row['role'] == 'worker' and row['tid'] != config.workload_pid
                    and type(row['call_index']) is int and 0 <= row['call_index'] < count
                    and row['call_index'] not in indices, 'invalid READY worker call binding')
            indices.add(row['call_index'])
    require(leaders == 1 and indices == set(range(count)), 'incomplete READY roles')
    return tasks


def wait_done(config, group, deadline, check):
    while True:
        check('matrix-DONE', deadline)
        group.snapshot(deadline)
        if os.path.lexists(config.done):
            value = read_json(config.done, 4096, deadline=deadline)
            require(value == {'schema': 'p11scope/canary-done/v1', 'mode': 'matrix',
                              'pid': config.workload_pid, 'generation': config.generation}
                    and type(value.get('pid')) is int and type(value.get('generation')) is int,
                    'invalid matrix DONE')
            return
        time.sleep(min(.01, remaining(deadline)))


def manifest_row(item):
    return {'id': item['id'], 'name': item['name'], 'type': item['type'],
            'key_size': item['bytes_key'], 'value_size': item['bytes_value'],
            'max_entries': item['max_entries'], 'map_flags': item['map_flags'], 'oracle': item['oracle']}


def stopped_rows(group, deadline, expected):
    records = group.snapshot(deadline, expected=expected)
    require(all(record[1] == 'T' for record in records.values()), 'incomplete stopped roster')
    return [{'pid': group.pid, 'tid': tid, 'generation': record[0], 'state': record[1]}
            for tid, record in sorted(records.items())]


def start_bindings(entries, tasks, config, *, complete):
    workers = {row['tid']: row for row in tasks if row['role'] == 'worker'}
    require(isinstance(entries, list) and len(entries) <= len(workers), 'unexpected START population')
    bindings, starts, slots = {}, [], {}
    for entry in entries:
        key = evidence.bpftool_bytes(entry['key'], 16)
        pid_tgid, slot, padding = struct.unpack('<QII', key)
        pid, tid = pid_tgid >> 32, pid_tgid & 0xffffffff
        require(pid == config.workload_pid and tid in workers and tid not in bindings
                and slot < 512 and padding == 0, 'invalid START worker key')
        start = evidence.decode_start(evidence.bpftool_bytes(entry['value'], evidence.CALL_START_SIZE))
        index = workers[tid]['call_index']
        base = {'blocked': 0x301, 'faults': 0x401, 'object-blocked': 0x501}[config.workload_mode]
        require(start['session'] == base + index, 'START session contradicts READY call')
        bindings[tid], slots[index] = key, slot
        starts.append(start)
    if complete:
        require(set(bindings) == set(workers), 'incomplete START worker keys')
        if config.workload_mode == 'blocked':
            require(slots[1] == slots[2] == slots[3] and slots[0] != slots[1], 'START runtime slot relationship mismatch')
        elif config.workload_mode == 'object-blocked':
            require(len(set(slots.values())) == 4, 'START object runtime slots must differ')
        else:
            require(slots[0] != slots[1], 'START fault runtime slots must differ')
    return bindings, starts


def assert_blocked_semantics(config, ordinary, starts, workload_text):
    """Dispatch the real stopped-map semantic oracle after ownership joins."""
    if config.workload_mode == 'blocked':
        lines = [line.removeprefix('P11SCOPE_POINTERS ') for line in workload_text().splitlines()
                 if line.startswith('P11SCOPE_POINTERS ')]
        require(len(lines) == 1, 'missing exact hostile pointer record')
        evidence.assert_hostile_records(starts, json.loads(lines[0], object_pairs_hook=unique_object))
    elif config.workload_mode == 'object-blocked':
        lines = [line.removeprefix('P11SCOPE_OBJECT_POINTERS ') for line in workload_text().splitlines()
                 if line.startswith('P11SCOPE_OBJECT_POINTERS ')]
        require(len(lines) == 1, 'missing exact object pointer record')
        start_keys, starts_by_tid = set(), {}
        for cell in ordinary['START']:
            key = evidence.bpftool_bytes(cell['key'], 16)
            tid = evidence.u64(key, 0) & 0xffffffff
            require(key not in start_keys and tid not in starts_by_tid, 'duplicate object START identity')
            start_keys.add(key)
            starts_by_tid[tid] = evidence.decode_start(evidence.bpftool_bytes(cell['value'], evidence.CALL_START_SIZE))
        rows = [(evidence.bpftool_bytes(cell['key'], 16),
                 evidence.decode_object_start(evidence.bpftool_bytes(cell['value'], 432)))
                for cell in ordinary['OBJECT_START']]
        require(len(rows) == len(start_keys) and {key for key, _ in rows} == start_keys,
                'object side keys differ from exact START ownership')
        evidence.assert_object_side_rows(rows, starts_by_tid,
            json.loads(lines[0], object_pairs_hook=unique_object), config.target_bits)
    else:
        cells = [cell for cell in ordinary['EVIDENCE'] if evidence.u32(evidence.bpftool_bytes(cell['key'], 4), 0) == 5]
        require(len(cells) == 1, 'missing fault evidence cell')
        evidence.assert_fault_records(starts, evidence.value_total(cells[0].get('values', [])))


class LiveMaps:
    """Only live BPF acquisition boundaries; process lifetime belongs to Custody."""
    def __init__(self, config):
        self.config, self.owner = config, None
        self.fds, self.fd_by_id, self.rings = [], {}, {}
        self.cpus = dumper.possible_cpu_ids()

    def _json(self, args, deadline, *, bound, item=None):
        with self.owner.helper_wait():
            return dumper.run_json(args, require_list=item is not None, map_identity=item,
                                   timeout_seconds=remaining(deadline, dumper.JSON_TIMEOUT_SECONDS), max_bytes=bound)

    def _show_all(self, ids, deadline):
        # One listing instead of one round-trip per map id: fewer spawns
        # under the stopped-phase budget, and one bpftool pass instead of
        # dozens of sequential ones. "Single snapshot" is relative, not
        # atomic: bpftool still walks maps one by one, so concurrent churn
        # can skew the listing; churn fails closed via the missing check
        # plus validate_inventory in inventory(). Only observer-fdinfo ids
        # are selected, so foreign rows (even malformed ones) can neither
        # pass nor fail the lane. A listing that overflows its bound pages
        # per map id instead of failing; any other listing failure refuses.
        try:
            with self.owner.helper_wait():
                rows = dumper.run_json(['bpftool', '-j', 'map', 'show'], require_list=True,
                                       timeout_seconds=remaining(deadline, dumper.JSON_TIMEOUT_SECONDS),
                                       max_bytes=INVENTORY_LISTING_MAX_BYTES)
        except dumper.OutputBoundExceeded:
            return self._show_per_id(ids, deadline)
        want = set(ids)
        index = {}
        for row in rows:
            if not isinstance(row, dict):
                continue
            row_id = row.get('id')
            if type(row_id) is not int or row_id <= 0 or row_id not in want:
                continue
            require(row_id not in index, f"duplicate map id in snapshot listing: {row_id}")
            index[row_id] = row
        return index

    def _show_per_id(self, ids, deadline):
        # Overflow fallback for _show_all: one bounded per-id query per
        # observer map, so a host holding more maps than the listing bound
        # still inventories exactly the observer's own rows. Cost scales
        # with the observer's map count, never the host's. Row checks match
        # the listing path plus a requested-id match (a wrong row names the
        # fallback stage); a bpftool failure here names the fallback stage
        # and the failing map id with a fixed message instead of surfacing
        # raw tool output.
        index = {}
        for map_id in ids:
            try:
                row = dumper.one(self._json(
                    ['bpftool', '-j', 'map', 'show', 'id', str(map_id)], deadline, bound=65536))
            except CaptureError:
                raise
            except RuntimeError:
                raise CaptureError(
                    f'map inventory per-id fallback unavailable for map id={map_id}') from None
            require(isinstance(row, dict) and type(row.get('id')) is int and row['id'] > 0,
                    'map snapshot per-id row is not an identified map')
            require(row['id'] not in index, f"duplicate map id in per-id inventory: {row['id']}")
            require(row['id'] == map_id,
                    f"map snapshot per-id row id {row['id']} differs from requested map id {map_id}")
            index[row['id']] = row
        return index

    def inventory(self, group, deadline):
        remaining(deadline)
        group.snapshot(deadline)
        directory = Path(f'/proc/{group.pid}/fdinfo')
        names = []
        with os.scandir(directory) as entries:
            for entry in entries:
                require(entry.name.isdecimal() and len(names) < 4096, 'invalid observer fdinfo census')
                names.append(entry.name)
        texts = []
        for name in sorted(names):
            remaining(deadline)
            texts.append(read_bytes(directory / name, 65536, deadline).decode('ascii'))
        after_names = []
        with os.scandir(directory) as entries:
            for entry in entries:
                require(entry.name.isdecimal() and len(after_names) < 4096, 'invalid observer fdinfo census')
                after_names.append(entry.name)
        require(sorted(names) == sorted(after_names), 'observer fdinfo membership changed')
        ids = dumper.map_ids_from_fdinfo(texts)
        if ids:
            listing = self._show_all(ids, deadline)
            fetched = []
            for map_id in ids:
                require(map_id in listing,
                        f'map id from observer fdinfo missing from snapshot listing: {map_id}')
                fetched.append((map_id, listing[map_id]))
        else:
            fetched = []
        rows, member_stop = partition_member_stop_maps(
            [row for _, row in fetched], self.config.workload_origin)
        kept, _ = partition_identity_maps(rows, self.config.workload_origin)
        held = {id(row) for row in kept}
        maps = [dumper.normalize_map_metadata(row, map_id)
                for map_id, row in fetched if id(row) in held]
        validate_inventory(maps, self.config.variant, self.config.privacy,
                           self.config.workload_origin)
        group.snapshot(deadline)
        return sorted(maps, key=lambda item: item['name']), member_stop

    def pin(self, maps, deadline):
        libc = ctypes.CDLL(None, use_errno=True)
        for item in maps:
            remaining(deadline)
            attr = ctypes.create_string_buffer(struct.pack('=III', item['id'], 0, 0))
            fd = libc.syscall(321, 14, ctypes.byref(attr), ctypes.sizeof(attr))
            if fd < 0:
                raise OSError(ctypes.get_errno(), 'retain acquisition map')
            self.fds.append(fd)
            self.fd_by_id[item['id']] = fd

    def dump(self, item, deadline, bound):
        raw = self._json(['bpftool', '-j', 'map', 'dump', 'id', str(item['id'])],
                         deadline, bound=bound, item=item)
        return dumper.normalize_map_dump(raw, item, possible_cpus=self.cpus)

    def refuse(self, item, deadline):
        # An in-process syscall on the descriptor already retained for this
        # map id: no child, so none of _run_bounded_bytes' preconditions apply,
        # and no second reference to the map is opened mid-acquisition.
        remaining(deadline)
        return dumper.normalize_refused_lookup(
            dumper.probe_refused_lookup(item, fd=self.fd_by_id[item['id']]), item)

    def frames(self, pid, maps, deadline, bound):
        with self.owner.helper_wait():
            return dumper.run_task_storage_reader(self.config.reader, self.config.obj, pid, maps,
                timeout_seconds=remaining(deadline, dumper.TASK_STORAGE_TIMEOUT_SECONDS),
                max_records=dumper.TASK_STORAGE_MAX_RECORDS, max_bytes=bound)

    def open_rings(self, maps, deadline):
        for item in maps:
            if item['type'] == 'ringbuf':
                remaining(deadline)
                reader = evidence.RetainedRingReader(manifest_row(item))
                self.rings[item['name']] = reader
        require(set(self.rings) == set(evidence.RING_RECORD_SIZES), 'incomplete ring readers')

    def positions(self):
        return {name: reader.positions() for name, reader in self.rings.items()}

    def ring_records(self, positions):
        return {name: reader.read_records(positions[name]) for name, reader in self.rings.items()}

    def verify_object_scrub(self, maps, deadline):
        """Read the original retained FDs after the observer's normal exit.

        Require actual native Q before asking whether the hash is empty; a
        stopped process or a closed observer FD is not a quiescence proof.
        This performs no writes, opens no replacement map and builds nothing.
        """
        by_name = {item['name']: item for item in maps}
        stop_fd = self.fd_by_id[by_name['STOP_GATE']['id']]
        object_fd = self.fd_by_id[by_name['OBJECT_START']['id']]
        libc = ctypes.CDLL(None, use_errno=True)
        key, value = ctypes.create_string_buffer(4), ctypes.create_string_buffer(8)
        attr = ctypes.create_string_buffer(dumper.BPF_ATTR_MAP_ELEM.pack(
            stop_fd, 0, ctypes.addressof(key), ctypes.addressof(value), 0), dumper.BPF_ATTR_MAP_ELEM.size)
        remaining(deadline)
        require(libc.syscall(dumper.BPF_SYSCALL, 1, ctypes.byref(attr), ctypes.sizeof(attr)) == 0,
                'retained STOP_GATE lookup failed')
        remaining(deadline)
        require(struct.unpack('<Q', value.raw)[0] == 1 << 63,
                'retained object scrub lacks native quiescence')
        next_key = ctypes.create_string_buffer(16)
        attr = ctypes.create_string_buffer(dumper.BPF_ATTR_MAP_ELEM.pack(
            object_fd, 0, 0, ctypes.addressof(next_key), 0), dumper.BPF_ATTR_MAP_ELEM.size)
        ctypes.set_errno(0)
        result = libc.syscall(dumper.BPF_SYSCALL, 4, ctypes.byref(attr), ctypes.sizeof(attr))
        error = ctypes.get_errno()
        remaining(deadline)
        require(result < 0 and error == errno.ENOENT,
                'retained OBJECT_START was not completely scrubbed and removed')

    def close(self):
        issues = []
        for name, reader in self.rings.items():
            try:
                reader.close()
            except BaseException as error:
                issues.extend(sanitized(f'close-ring-{name}', error))
        self.rings.clear()
        fds, self.fds = self.fds, []
        self.fd_by_id.clear()
        for fd in fds:
            try:
                os.close(fd)
            except BaseException as error:
                issues.extend(sanitized('close-map', error))
        if issues:
            raise CaptureError(issues) from None


# Witness identity session maps (owned runs preload them before spawning
# the child; see overlay_witness::preload_session). Shapes mirror
# crates/ebpf/native/vma_identity.c; flags are bpftool-observed (the
# kernel does not echo BPF_F_WRONLY, so the C ABI value 16 stays
# accepted wherever the object sets it).
class IdentityMap(enum.Enum):
    """The five witness identity maps: auxiliary, never capture state."""
    ANCHORS = ('anchors', 'hash', 8, 16, 1024, (0, 16))
    ANCHOR_SLOTS = ('anchor_slots', 'array', 4, 8, 1024, (0, 16))
    ANCHOR_OBSERVED = ('anchor_observed', 'array', 4, 8, 1024, (0, 16))
    CONFIG = ('config', 'array', 4, 40, 1, (0,))
    SCOPE_BITMAP = ('scope_bitmap', 'array', 4, 8, 65536, (1024,))

    @property
    def map_name(self):
        return self.value[0]

    @property
    def shape(self):
        return self.value[1:]


IDENTITY_BY_NAME = {member.map_name: member for member in IdentityMap}
#: Name-keyed view of the identity enum (shape tuples); the enum is canonical.
IDENTITY_MAP_SHAPES = {member.map_name: member.shape for member in IdentityMap}


class MemberStopMap(enum.Enum):
    """The run-tree first-map stop hook maps (crates/ebpf/native/member_stop.c):
    auxiliary, never capture state. Shapes mirror the object (pinned by the
    canary suite); flags are bpftool-observed live (MS_CFG keeps RDONLY_PROG)."""
    CFG = ('MS_CFG', 'array', 4, 12, 1, (128,))
    CGROUP = ('MS_CGROUP', 'cgroup_array', 4, 4, 1, (0,))
    STOPS = ('MS_STOPS', 'hash', 4, 40, 1024, (0,))
    CLEARED = ('MS_CLEARED', 'lru_hash', 16, 1, 16384, (0,))
    COUNTS = ('MS_COUNTS', 'percpu_array', 4, 8, 4, (0,))
    ANSWER = ('MS_ANSWER', 'array', 4, 32, 1, (0,))

    @property
    def map_name(self):
        return self.value[0]

    @property
    def shape(self):
        return self.value[1:]


MEMBER_STOP_BY_NAME = {member.map_name: member for member in MemberStopMap}
#: Name-keyed view of the hook enum (shape tuples); the enum is canonical.
MEMBER_STOP_MAP_SHAPES = {member.map_name: member.shape for member in MemberStopMap}


def _exact_aux_shape_match(row, shape):
    """Whether one raw bpftool row exactly matches an auxiliary shape.

    Integer fields require type(x) is int: == alone would accept bool
    (True == 1) and float (1.0 == 1) payloads as exact shapes. A row
    carrying both flag spellings with different values never matches.
    """
    kind, key, value, entries, accepted = shape
    if row.get('type') != kind:
        return False
    for field, want in (('bytes_key', key), ('bytes_value', value), ('max_entries', entries)):
        actual = row.get(field)
        if type(actual) is not int or actual != want:
            return False
    if 'flags' in row and 'map_flags' in row and row['flags'] != row['map_flags']:
        return False
    flags = row.get('flags', row.get('map_flags'))
    return type(flags) is int and flags in accepted


def partition_identity_maps(rows, origin):
    """Split raw bpftool map rows into (capture, identity) rows.

    The five witness identity maps are auxiliary (identity iteration),
    never capture state; the origin gate keeps them out of acquisition
    without weakening the exact capture inventory: owned lanes must
    carry all five (the preload is mandatory there), external lanes
    must carry none (a witness load mid-capture fails loudly).
    """
    require(origin in ('owned', 'external'), 'unknown workload origin')
    matched, capture = {}, []
    for row in rows:
        name = row.get('name')
        member = IDENTITY_BY_NAME.get(name) if type(name) is str else None
        if member is not None and member.map_name in matched:
            member = None
        if member is not None and not _exact_aux_shape_match(row, member.shape):
            member = None
        if member is None:
            capture.append(row)
        else:
            matched[member.map_name] = row
    identity = [matched[name] for name in IDENTITY_MAP_SHAPES if name in matched]
    if origin == 'owned':
        require(set(matched) == set(IDENTITY_MAP_SHAPES),
                'owned lane requires the preloaded identity maps')
    else:
        require(not matched, 'unexpected identity maps on an external lane')
    return capture, identity


def partition_member_stop_maps(rows, origin):
    """Split raw bpftool map rows into (rest, member_stop) rows.

    The six run-tree hook maps are auxiliary (first-map stops), never
    capture state; the origin gate keeps them out of acquisition without
    weakening the exact capture inventory. Owned lanes carry all six
    when the hooks start, or none when the start was refused (the
    backstop-gap path keeps the run, so absence is valid but a partial
    set is impossible); external lanes carry none (the hooks never start
    outside `run`).
    """
    require(origin in ('owned', 'external'), 'unknown workload origin')
    matched, rest = {}, []
    for row in rows:
        name = row.get('name')
        member = MEMBER_STOP_BY_NAME.get(name) if type(name) is str else None
        if member is not None and member.map_name in matched:
            member = None
        if member is not None and not _exact_aux_shape_match(row, member.shape):
            member = None
        if member is None:
            rest.append(row)
        else:
            matched[member.map_name] = row
    member_stop = [matched[name] for name in MEMBER_STOP_MAP_SHAPES if name in matched]
    if origin == 'owned':
        require(not matched or set(matched) == set(MEMBER_STOP_MAP_SHAPES),
                'owned lane carries a partial member-stop map set')
    else:
        require(not matched, 'unexpected member-stop maps on an external lane')
    return rest, member_stop


def normalize_member_stop_maps(member_stop):
    """Normalize partitioned hook rows for acquisition, in table order.

    The partition returns raw bpftool rows; dumps, receipts and the
    manifest need the strict normalized shape with the type-routed
    oracle (dumps for the five readable maps, the kernel's own
    per-key refusal for MS_CGROUP, which has no userspace lookup).
    Empty in, empty out: external lanes and `--pause never`
    carry no hook maps.
    """
    normalized = []
    for row in member_stop:
        map_id = row.get('id') if isinstance(row, dict) else None
        require(type(map_id) is int and map_id > 0,
                'member-stop map row is not an identified map')
        normalized.append(dumper.normalize_map_metadata(row, map_id))
    return normalized


def live_expected_maps(variant):
    """Exact frozen map inventory for one live object variant.

    Names match the static checker's FROZEN_INVENTORY keys: the 512
    comparison build validates as default/diagnostic, the wide release
    build as wide/wide-diagnostic. Unknown variants fail closed; the
    caller never falls back to a neighboring width.
    """
    if variant == 'default':
        return definitions.SAFE_MAPS
    if variant == 'wide':
        return definitions.WIDE_MARKER_MAPS
    if variant == 'diagnostic':
        return definitions.UNSAFE_MAPS
    if variant == 'wide-diagnostic':
        return definitions.WIDE_UNSAFE_MAPS
    raise CaptureError('unknown live object variant')


def validate_inventory(maps, variant, privacy='allowlisted', workload_origin='external'):
    require(workload_origin in ('owned', 'external'), 'unknown workload origin')
    expected = live_expected_maps(variant)
    require(isinstance(maps, list) and len(maps) == len(expected)
            and {item['name'] for item in maps} == set(expected)
            and len({item['id'] for item in maps}) == len(maps), 'map inventory mismatch')
    for item in maps:
        dumper.snapshot_map_metadata(item)
        wanted = expected[item['name']]
        live_flags = LIVE_IMAGE_MAP_FLAGS.get(item['name'], wanted['flags'])
        live_max = wanted['max_entries']
        if privacy == 'aggregate-only':
            if item['name'] in AGGREGATE_ONLY_SINGLETON_MAPS:
                live_max = 1
            elif item['name'] == 'EVENTS':
                live_max = AGGREGATE_ONLY_EVENTS_MAX_ENTRIES
        if workload_origin == 'owned' and item['name'] == 'DISCOVERY':
            live_max = OWNED_DISCOVERY_MAX_ENTRIES
        live = (item['type'], item['bytes_key'], item['bytes_value'], item['max_entries'], item['map_flags'])
        want = (MAP_TYPES[wanted['type']], wanted['key_size'], wanted['value_size'], live_max, live_flags)
        detail = f'map definition mismatch name={item["name"]}'
        require(live == want, detail)


def continuity_map_category(maps, ordinary, *, variant, privacy, workload_origin='external'):
    """Finite setup facts from the selected observer's already retained maps.

    Full inventory validation binds IMAGE/instance maps to this acquisition;
    the real raw-cell decoder requires complete, unique array indices. Only
    INSTANCE_GEN's exact coverage cell3 is authority, never an unrelated row.
    `map-facts-present` says nothing about a particular call's stamp join.
    """
    try:
        if (type(maps) is not list or type(ordinary) is not dict
                or any(type(item) is not dict for item in maps)):
            return 'unknown'
        validate_inventory(maps, variant, privacy, workload_origin)
        by_name = {item['name']: item for item in maps}
        decoded = {name: dumper.normalize_map_dump(ordinary[name], by_name[name])
                   for name in ('INSTANCE_GEN', 'SLOT_FILE', 'WATCHED_FILES')}
        generations = {evidence.u32(evidence.bpftool_bytes(row['key'], 4), 0):
                       evidence.u64(evidence.bpftool_bytes(row['value'], 8), 0)
                       for row in decoded['INSTANCE_GEN']}
        coverage = generations[3]
        slots = [evidence.u32(evidence.bpftool_bytes(row['value'], 4), 0)
                 for row in decoded['SLOT_FILE']]
        watched = [evidence.u32(evidence.bpftool_bytes(row['value'], 4), 0)
                   for row in decoded['WATCHED_FILES']]
        file_bound = by_name['WATCHED_FILES']['max_entries']
        if len(set(watched)) != len(watched):
            return 'unknown'
    except (AssertionError, KeyError, TypeError, ValueError, RuntimeError, struct.error):
        # An optional diagnostic never renders decoder context or replaces
        # the ring's original refusal when map facts are missing/ambiguous.
        return 'unknown'
    if coverage == 0:
        return 'coverage-disabled'
    if coverage == 2:
        return 'coverage-failed'
    if coverage != 1:
        return 'unknown'
    if any(value > file_bound for value in slots):
        return 'slot-files-invalid'
    if any(value >= file_bound for value in watched):
        return 'watched-files-invalid'
    assigned = set(slots) - {0}
    if not assigned:
        return 'slot-files-empty'
    if not watched:
        return 'watched-files-empty'
    if not assigned <= {value + 1 for value in watched}:
        return 'slot-files-invalid'
    return 'map-facts-present'


def retained_ring_records(source, positions, maps, ordinary, *, variant, privacy,
                          workload_origin='external'):
    category = continuity_map_category(maps, ordinary, variant=variant, privacy=privacy,
                                       workload_origin=workload_origin)
    try:
        return source.ring_records(positions)
    except evidence.RingRecordRefusal as error:
        if type(error) is evidence.RingRecordRefusal:
            name, refusal = getattr(error, 'ring_name', None), getattr(error, 'category', None)
            if (type(name) is str and name == 'EVENTS'
                    and type(refusal) is str and refusal == 'discard'):
                error.continuity_category = category
        raise


class AcquisitionFiles:
    """Private files of this acquisition only; publication is no-replacement."""
    def __init__(self, config):
        self.config, self.stage = config, None
        self.stage_identity = None
        self.owned = []
        self.total = 0
        self.budget = MAX_BYTES

    def create_stage(self):
        self.stage = Path(tempfile.mkdtemp(prefix=f'.{self.config.lane}.', dir=self.config.out_dir))
        identity = self.stage.lstat()
        self.stage_identity = (identity.st_dev, identity.st_ino)

    def write(self, path, raw):
        require(len(raw) <= self.budget - self.total, 'aggregate acquisition byte bound exceeded')
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            # The private, exclusively-created pathname is also usable if the
            # descriptor metadata operation fails. No cancellation is raised
            # between creation and the ownership ledger entry.
            try:
                identity = os.fstat(fd)
            except OSError:
                identity = Path(path).lstat()
                self.owned.append((Path(path), identity.st_dev, identity.st_ino))
                raise
            self.owned.append((Path(path), identity.st_dev, identity.st_ino))
            with os.fdopen(fd, 'wb') as stream:
                fd = None
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
        finally:
            if fd is not None:
                os.close(fd)
        self.total += len(raw)

    def adopt(self, path):
        """Ledger a path this acquisition created outside write().

        Handshake files are created by the fixture or by a bare `O_EXCL`
        open, so they never reach the ledger through write(); without
        an entry a rolled-back run leaves them behind and a later run refuses
        its own destinations. Ownership is recorded the same way, so rollback
        still refuses to unlink a path that is no longer the file we created.
        """
        identity = Path(path).lstat()
        require(stat.S_ISREG(identity.st_mode), 'adopted acquisition file is not regular')
        self.owned.append((Path(path), identity.st_dev, identity.st_ino))

    def publish(self, staged, destination):
        identity = staged.stat()
        os.link(staged, destination, follow_symlinks=False)
        self.owned.append((Path(destination), identity.st_dev, identity.st_ino))

    def remove(self, *, staged_only=False):
        issues, retained = [], []
        for path, device, inode in reversed(self.owned):
            if staged_only and path.parent != self.stage:
                retained.append((path, device, inode))
                continue
            try:
                current = path.lstat()
                require((current.st_dev, current.st_ino) == (device, inode), 'rollback file ownership changed')
                path.unlink()
            except FileNotFoundError:
                pass
            except BaseException as error:
                issues.extend(sanitized('remove-acquisition-file', error))
                retained.append((path, device, inode))
        self.owned = list(reversed(retained))
        if self.stage is not None:
            try:
                current = self.stage.lstat()
                require((current.st_dev, current.st_ino) == self.stage_identity, 'staging directory ownership changed')
                self.stage.rmdir()
                self.stage = None
            except BaseException as error:
                issues.extend(sanitized('remove-staging-directory', error))
        return issues


def create_control(path, created=None):
    # GO and FINISH are handshake/diagnostic files, not published BPF evidence.
    # Keep them available for the shell's still-owned workload on failure.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        # The hook records ownership between creation and close; a raising hook
        # must not leak the descriptor it was handed the path for.
        if created is not None:
            created()
    finally:
        os.close(fd)


class CoordinatorSignals:
    """Outer cancellation policy remains live through publication and rollback."""
    def __init__(self):
        self.handlers, self.mask, self.cancelled = {}, None, None

    def record(self, number, frame):
        if self.cancelled is None:
            self.cancelled = number

    def enter(self):
        self.mask = custody.check_owner_policy()
        for number in (signal.SIGINT, signal.SIGTERM):
            self.handlers[number] = signal.getsignal(number)
            signal.signal(number, self.record)

    def check(self):
        require(self.cancelled is None, 'coordinator cancellation')

    def finish(self, files, issues):
        if self.mask is None:
            return
        # Terminal boundary: all owned process resources are settled first.
        # While masked, attempt every policy restoration and roll back any
        # failed/cancelled publication before restoring the original mask last.
        try:
            signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM})
        except BaseException as error:
            issues.extend(sanitized('terminal-mask', error))
        for number, handler in self.handlers.items():
            try:
                signal.signal(number, handler)
            except BaseException as error:
                issues.extend(sanitized('terminal-handler', error))
        try:
            for number in sorted(signal.sigpending().intersection((signal.SIGINT, signal.SIGTERM))):
                status = signal.sigtimedwait({number}, 0)
                require(status is not None, 'terminal cancellation could not be retained')
                self.record(status.si_signo, None)
        except BaseException as error:
            issues.extend(sanitized('terminal-cancellation', error))
        if self.cancelled is not None:
            issues.append('coordinator cancellation')
        if issues:
            issues.extend(files.remove())
        try:
            signal.pthread_sigmask(signal.SIG_SETMASK, self.mask)
        except BaseException as error:
            issues.extend(sanitized('terminal-mask-restoration', error))
            issues.extend(files.remove())


# The product's row for child stop hooks that could not start. The owned
# lanes run with `--pause never`, which asks for none, so the row must not
# be there. The sentence comes from the generated file by canonical name.
MEMBER_STOP_SKIP_SUBJECT = "run first-map stop"
MEMBER_STOP_UNAVAILABLE_REASON = report_reasons.text("MEMBER_STOP_UNAVAILABLE_REASON")

# Reason decisions by canonical name (the class test reads these):
# every filed reason is either accepted or refused here.
# A reason in neither list fails the class test; add it where it
# belongs. Keep these literal: no comprehensions, no derivation.
STOPPED_ACCEPT_NAMES = (
    "NULL_POINTER_REASON",
    "ENTRY_UNAVAILABLE",
    "DISCOVERY_UNAVAILABLE",
    "TABLE_UNAVAILABLE",
    "SHARED_OVERLAY_UNCERTAINTY",
    "SAME_FILE_FOUND_LATE",
    "FILE_NOT_PROVEN",
    "FILE_OTHER_FILE",
    "FILE_THIRD_FILE",
    "FILE_FORGED",
    "FILE_OPEN_FOR_WRITING",
    "FILE_STILL_CHANGING",
    "PHYSICAL_IDENTITY_AMBIGUITY",
    "STATIC_GAP_INCOMPLETE",
    "STATIC_GAP_RECOVERED",
    "PROCESS_VIEW_CAPACITY_EXHAUSTED",
    "DEEP_SCAN_SELECTION_CAPPED",
    "LOADER_CONTEXT_CAPACITY_EXHAUSTED",
    "LOADER_CONTEXT_CHILD_RESERVE",
    "LOADER_SCAN_LEDGER_EXCEEDED",
    "LOADER_ARM_LEDGER_FULL",
    "DISCOVERY_WORK_CEILING_DEFERRED",
    "TICK_QUANTUM_DEFERRED",
    "ADMISSION_WINDOW_PENDING",
    "MANIFEST_OBJECT_UNAVAILABLE",
    "PREARM_OBJECT_UNAVAILABLE",
    "DISCOVERY_TRANSPORT_UNAVAILABLE",
    "MID_FLIGHT_REASON",
    "EXIT_RESCAN_PUBLIC_REASON",
    "EXIT_RESCAN_UNPROVEN_PUBLIC_REASON",
    "SCAN_BUDGET_REASON",
    "LOADER_CONTEXT_REASON",
    "MAPPINGS_KEPT_CHANGING",
    "LOADER_HOOK_UNSET_REASON",
    "LOADER_ON_OVERLAY_REASON",
    "RUN_TREE_SURVIVORS",
    "RUN_TREE_DEGRADED",
    "RUN_TREE_MEMBERSHIP_UNKNOWN",
    "LEARNED_FIRST_RUN_REASON",
    "LEARNED_OVERFLOW_REASON",
    "LEARNED_CAP_REASON",
    "LEARNED_TABLE_CAP_REASON",
    "LEARNED_TABLE_UNBOUND_REASON",
    "LEARNED_TABLE_LATE_REASON",
    "LEARNED_TABLE_FILE_ONLY_REASON",
    "LEARNED_TABLE_SEARCH_ENDED_REASON",
    "LEARNED_TABLE_TOO_MANY_REASON",
    "LEARNED_TABLE_CUT_SHORT_REASON",
    "LEARNED_UNAVAILABLE_REASON",
    "LEARNED_REPLACED_DELETED_REASON",
    "LEARNED_UNNAMED_FILE_REASON",
    "LEARNED_DISABLED_REASON",
    "LEARNED_MOUNT_NAMESPACE_REASON",
    "LEARNED_UNMARKED_REASON",
    "LEARNED_UNJOINED_REASON",
    "LEARNED_NOTE_AMBIGUOUS_REASON",
    "LEARNED_NOTE_UNPINNED_REASON",
    "LEARNED_PROOF_PAST_RETENTION_REASON",
    "LEARNED_PROOF_SCATTERED_REASON",
    "LEARNED_PROOF_WITNESS_REASON",
    "LEARNED_PROOF_REFUSED_REASON",
    "LEARNED_PROOF_BUDGET_REASON",
    "COVERAGE_RETIRED_REASON",
    "REWRITTEN_FILE_REASON",
    "REWRITTEN_FILE_PAUSE_REASON",
    "REWRITTEN_FILE_LEFT_REASON",
    "UNREAD_FILE_REASON",
    "SECOND_COPY_REASON",
    "PAUSE_ARM_FAILED_REASON",
    "PAUSE_RELEASE_UNPROVEN_REASON",
    "PAUSE_STOP_DOUBT_SEEN_REASON",
    "PAUSE_STOP_DOUBT_UNREAD_REASON",
    "PAUSE_STOP_DOUBT_HOOKS_REASON",
    "PAUSE_STOP_DOUBT_REMOVAL_REASON",
    "PAUSE_STOP_DOUBT_KEY_REASON",
    "PAUSE_STOP_DOUBT_ARM_REASON",
    "HANDOFF_REASON_STEP_PROFILE",
    "HANDOFF_REASON_STEP_TRACE",
    "HANDOFF_REASON_IDENTITY",
    "HANDOFF_REASON_TAIL_RETIRE",
    "HANDOFF_REASON_TAIL_CANCELLED",
    "HANDOFF_REASON_TAIL_DEADLINE",
    "HANDOFF_REASON_TAIL_DRAIN",
    "HANDOFF_REASON_EVENTS_DRAIN",
    "HANDOFF_REASON_EVENTS_OPEN",
    "HANDOFF_REASON_COUNTER",
    "HANDOFF_REASON_RING_LOSS",
    "HANDOFF_REASON_KERNEL",
    "STOPPED_BEFORE_ATTACH_REASON",
    "LAST_LOOK_ENDED_REASON",
    "LAST_LOOK_LOADED_REASON",
    "LAST_LOOK_UNCHECKED_REASON",
)
STOPPED_REFUSE_NAMES = (
    "MEMBER_STOP_UNAVAILABLE_REASON",
)


class Coordinator:
    def __init__(self, config, source):
        self.config, self.source = config, source
        self.signals, self.owner = CoordinatorSignals(), None
        self.files = AcquisitionFiles(config)
        self.phase = 'configuration'
        self.stopped_deadline = None
        self.owned_observer_deadline = None
        self.go_created = False

    def check(self, phase, deadline=None):
        self.phase = phase
        self.signals.check()
        if self.owner is not None:
            self.owner.check_cancelled()
        if deadline is not None:
            remaining(deadline)

    def capture_ready(self, deadline):
        if self.config.mode == 'trace':
            marker = f'CAPTURE privacy={self.config.privacy}'.encode()
            lines = read_bytes(self.config.observer_log, MAX_LOG_BYTES, deadline).splitlines()
            return marker in lines
        # Profile/metrics: the live frame is TTY-only (src/run.rs LiveDisplay),
        # so on this log file its privacy marker lands only in the final frame,
        # after the capture has ended. Readiness is the attach-complete stderr
        # line (src/run.rs capture_ready_line); the privacy tier is proven
        # post-exit by final_privacy_present instead.
        attach = b'p11scope: capturing: '
        lines = read_bytes(self.config.observer_log, MAX_LOG_BYTES, deadline).splitlines()
        return any(attach in line for line in lines)

    def final_privacy_present(self, deadline):
        marker = f' - privacy={self.config.privacy}'.encode()
        lines = read_bytes(self.config.observer_log, MAX_LOG_BYTES, deadline).splitlines()
        return any(marker in line for line in lines)

    def finish_owned_observer(self, observer, workload):
        # One absolute deadline from readiness: STOP overlaps capture duration.
        # The final child release/reap fits inside the fixture's DONE+60s bound.
        deadline = self.owned_observer_deadline
        self.check('owned-observer-wait', deadline)
        while observer.popen.poll() is None:
            self.check('owned-observer-wait', deadline)
            time.sleep(min(.01, remaining(deadline)))
        require(observer.wait(deadline) == 0, 'owned observer ordinary wait was not successful')
        self.check('owned-handoff', deadline)
        report = read_json(Path(f'{self.config.prefix}.output'), MAX_LOG_BYTES, deadline=deadline)
        facts = report['evidence']
        require(facts['child_still_running'] is True, 'owned observer did not hand back a live child')
        pid = facts['handoff_child_pid']
        require(type(pid) is int and pid == workload.pid, 'owned observer handed back another child')
        require(facts['scheduling']['phase_mono_ns']['loop_end_reason'] == 'expiry',
                'owned observer did not finish by duration expiry')
        gap = [row for row in facts.get("skipped", []) if isinstance(row, dict)
               and row.get("name") == MEMBER_STOP_SKIP_SUBJECT
               and row.get("reason") == MEMBER_STOP_UNAVAILABLE_REASON]
        require(not gap, 'owned run --pause never reports a refused child stop')
        self.owner.adopt_observer_child(observer, workload, deadline)

    def readiness(self, observer, deadline):
        while True:
            self.check('observer-readiness', deadline)
            observer.group.check_alive(deadline)
            if self.capture_ready(deadline):
                return
            time.sleep(min(.01, remaining(deadline)))

    def owned_lineage(self, observer, workload, tasks, deadline):
        observer.group.children(deadline, allowed=self.owner.allow_owned_observer_children(
            observer.group.pid, workload.pid, workload.generation, deadline))
        workload.children(deadline, allowed={})
        expected = {row['tid']: row['generation'] for row in tasks}
        before = workload.snapshot(deadline, expected=expected)
        actual = os.stat(f'/proc/{workload.pid}/exe')
        wanted = self.config.workload_executable.stat()
        require(stat.S_ISREG(actual.st_mode) and (actual.st_dev, actual.st_ino) == (wanted.st_dev, wanted.st_ino),
                'owned workload executable changed')
        after = workload.snapshot(deadline, expected=expected)
        require(all(row[2] == observer.group.pid for row in (*before.values(), *after.values())),
                'owned workload parent changed')
        remaining(deadline)

    def require_owned_watchdog_map_coherence(self, observer, workload, member_stop, deadline):
        """The owned child state and hook-map state must correspond.

        Exactly two coherent states exist: a retained watchdog with exactly
        the five hook maps (healthy hooks), or no watchdog with zero maps
        (`--pause never` starts none); any mix, or a partial map set that escaped
        the partition, refuses with a typed reason. Revalidates the
        retained watchdog first, so a loss or drift can never hide behind
        coherent-looking maps.
        """
        self.check('watchdog-coherence', deadline)
        self.owner.allow_owned_observer_children(
            observer.group.pid, workload.pid, workload.generation, deadline)
        if len(member_stop) not in (0, len(MEMBER_STOP_MAP_SHAPES)):
            raise CaptureError('owned lane carries a partial member-stop map set')
        watchdog_present = self.owner.owned_watchdog is not None
        maps_present = len(member_stop) == len(MEMBER_STOP_MAP_SHAPES)
        if watchdog_present == maps_present:
            return
        if maps_present:
            raise CaptureError('owned member-stop maps without watchdog')
        raise CaptureError('owned watchdog without member-stop maps')

    def owned_readiness(self, observer, deadline):
        tasks = None
        while True:
            self.check('owned-readiness', deadline)
            observer.group.check_alive(deadline)
            if tasks is None and os.path.lexists(self.config.ready):
                tasks = ready_roster(self.config, deadline)
            if self.capture_ready(deadline) and tasks is not None:
                workload = self.owner.retain_observer_child(observer, self.config.workload_pid,
                                                            self.config.generation, deadline)
                self.owned_lineage(observer, workload, tasks, deadline)
                return workload, tasks
            time.sleep(min(.01, remaining(deadline)))

    def acquire(self, observer, workload, tasks):
        cfg, source, deadline = self.config, self.source, self.stopped_deadline
        owned = cfg.workload_origin == 'owned'
        if owned:
            allowed_children = self.owner.allow_owned_observer_children(
                observer.group.pid, workload.pid, workload.generation, deadline)
        else:
            allowed_children = {}
        if owned:
            self.owned_lineage(observer, workload, tasks, deadline)
        expected_members = {row['tid']: row['generation'] for row in tasks}
        observer_members = {tid: row[0] for tid, row in observer.group.snapshot(deadline).items()}
        observer.group.stop(deadline, expected=observer_members, allowed_children=allowed_children)
        self.check('observer-stopped', deadline)
        create_control(cfg.go, lambda: setattr(self, 'go_created', True))
        self.check('GO-created', deadline)
        maps, bindings = None, None
        if cfg.workload_mode in ('matrix', 'object'):
            wait_done(cfg, workload, deadline, self.check)
        else:
            maps, _member_stop = source.inventory(observer.group, deadline)
            source.pin(maps, deadline)
            start = next(item for item in maps if item['name'] == 'START')
            while True:
                self.check('START-readiness', deadline)
                current = source.dump(start, deadline, MAX_BYTES)
                found, _ = start_bindings(current, tasks, cfg, complete=False)
                if len(found) == len(tasks) - 1:
                    bindings, _ = start_bindings(current, tasks, cfg, complete=True)
                    break
                time.sleep(min(.01, remaining(deadline)))
        self.check('workload-readiness', deadline)
        workload.stop(deadline, expected=expected_members, allowed_children={} if owned else None)
        self.check('workload-stopped', deadline)
        before = stopped_rows(workload, deadline, expected_members)
        observer_before = stopped_rows(observer.group, deadline, observer_members)
        inventory, member_stop = source.inventory(observer.group, deadline)
        if owned:
            self.require_owned_watchdog_map_coherence(observer, workload, member_stop, deadline)
        if maps is None:
            maps = inventory
            source.pin(maps, deadline)
        else:
            require(maps == inventory, 'map inventory changed after readiness')
        # The five hook maps are auxiliary, never capture state, but
        # they are still observer-owned kernel memory: pin, dump and
        # scan them with the capture maps (empty on external lanes
        # and with `--pause never`). The partition already pinned
        # their fixed small shapes; the manifest names them below, so
        # the final scan reads every dumped file with no exclusions.
        hook_maps = normalize_member_stop_maps(member_stop)
        source.pin(hook_maps, deadline)
        all_maps = [*maps, *hook_maps]
        source.open_rings(maps, deadline)
        positions = source.positions()
        self.check('rings-retained', deadline)
        self.files.create_stage()
        self.check('stage-created', deadline)
        ordinary, values = {}, {}
        ncpu = len(source.cpus)
        dump_budget = dumper.map_dump_budget(all_maps, ncpu)
        # The aggregate covers geometry-sized dumps and rings plus slack
        # for receipts and metadata.
        self.files.budget = dumper.acquisition_budget(all_maps, ncpu)
        mapped = 0
        for item in all_maps:
            if item['oracle'] == 'dump':
                self.check(f'dump-{item["name"]}', deadline)
                bound = min(dump_budget - mapped,
                            dumper.map_dump_json_bound(item, ncpu))
                cells = source.dump(item, deadline, bound)
                raw = encoded(cells)
                mapped += len(raw)
                self.files.write(self.files.stage / f'mapdump_{item["name"]}_{cfg.lane}.json', raw)
                ordinary[item['name']], values[item['name']] = cells, raw
            elif item['oracle'] == 'refused-lookup':
                # The kernel's own per-key refusal is this map's whole surface.
                # It is deliberately not `ordinary`: that dict carries decoded
                # control/START/EVIDENCE cells, and there is no cell to decode.
                self.check(f'refuse-{item["name"]}', deadline)
                raw = encoded(source.refuse(item, deadline))
                self.files.write(self.files.stage / f'mapdump_{item["name"]}_{cfg.lane}.json', raw)
                values[item['name']] = raw
        task_maps = [item for item in maps if item['type'] == 'task_storage']
        self.check('task-frames', deadline)
        frames = source.frames(observer.popen.pid, task_maps, deadline, dumper.TASK_STORAGE_MAX_BYTES)
        records = dumper.parse_task_storage_frames(frames, task_maps,
                    max_records=dumper.TASK_STORAGE_MAX_RECORDS, max_bytes=dumper.TASK_STORAGE_MAX_BYTES)
        for item in task_maps:
            # Idle owners are retained storage without a lease: reconcile binds
            # only the leased population, so the staged bytes must use the same
            # predicate or the replay's byte count mismatches the receipt.
            raw = b''.join(record['value'] for record in records
                           if record['map_id'] == item['id']
                           and not (item['name'] == 'THREAD_OWNER'
                                    and dumper.idle_owner_value(record['value'])))
            self.files.write(self.files.stage / f'mapdump_{item["name"]}_{cfg.lane}.bin', raw)
            values[item['name']] = raw
        self.check('retained-rings', deadline)
        rings = retained_ring_records(source, positions, maps, ordinary,
                                      variant=cfg.variant, privacy=cfg.privacy,
                                      workload_origin=cfg.workload_origin)
        for name, rows in rings.items():
            # Frame each record with its 8-byte ring header (length plus
            # zero flags) so mixed 368/608-byte EVENTS forms split exactly
            # in the final scan; the kernel padding lives only in strides.
            raw = b''.join(struct.pack('<II', len(row), 0) + row for row in rows)
            self.files.write(evidence.ring_raw_path(self.files.stage / cfg.lane, name), raw)
            values[name] = raw
        self.check('after-identities', deadline)
        after = stopped_rows(workload, deadline, expected_members)
        require(observer_before == stopped_rows(observer.group, deadline, observer_members), 'observer roster changed')
        observer.group.children(deadline, allowed=allowed_children)
        if owned:
            self.owned_lineage(observer, workload, tasks, deadline)
        inventory_now, member_stop_now = source.inventory(observer.group, deadline)
        require(maps == inventory_now, 'map inventory changed during acquisition')
        if owned:
            # Normalized like the capture check above: the canary's own
            # pin appends its pid to every hook row's volatile `pids`
            # holder list, so raw rows always differ on healthy lanes.
            # Identity (ids, names, shapes, flags, count) still compares.
            require(hook_maps == normalize_member_stop_maps(member_stop_now),
                    'member-stop map inventory changed during acquisition')
        require(positions == source.positions(), 'retained ring positions changed')
        self.check('retained-semantics', deadline)
        controls = {}
        for item in maps:
            if item['name'] in ('COOKIE_CTL', 'OWNER_CTL', 'ROOT_CTL'):
                cells = ordinary[item['name']]
                require(len(cells) == 1, 'incomplete control cells')
                controls[item['name']] = {**item, 'value': evidence.bpftool_bytes(cells[0]['value'], item['bytes_value'])}
        expected = [{key: row[key] for key in ('pid', 'tid', 'generation')} |
                    {'cookie': row['role'] == 'leader' and cfg.mode != 'metrics',
                     'owner': row['role'] == 'worker', 'root': owned and row['role'] == 'leader'} for row in tasks]
        receipt_lane = 'owned-root' if owned else 'external'
        instance_gen = next(item for item in maps if item['name'] == 'INSTANCE_GEN')
        instance_gen = {**instance_gen, 'cells': ordinary['INSTANCE_GEN']}
        bound = dumper.reconcile_task_storage(task_maps, records, expected=expected, before=before, after=after,
                                             controls=controls, instance_gen=instance_gen,
                                             lane=receipt_lane, small_state=False)
        if cfg.mode == 'metrics':
            require(evidence.u64(controls['COOKIE_CTL']['value'], 8) == 0, 'aggregate-only cookie allocation history')
        if cfg.workload_mode in ('matrix', 'object'):
            require(not ordinary['START'], 'completed matrix START is not empty')
            if cfg.workload_mode == 'object':
                # Post-return cleanup: every completed object call retired
                # its side row before the ring record submitted.
                require(not ordinary['OBJECT_START'],
                        'completed object OBJECT_START is not empty')
        else:
            final_bindings, starts = start_bindings(ordinary['START'], tasks, cfg, complete=True)
            require(bindings == final_bindings, 'START keys changed after readiness')
            owner_id = next(item['id'] for item in task_maps if item['name'] == 'THREAD_OWNER')
            # Idle (all-zero) owners are retained storage without a lease.
            require(all(evidence.u32(record['value'], 536) == 1 for record in records
                        if record['map_id'] == owner_id and any(record['value'])),
                    'THREAD_OWNER start_count contradicts START worker keys')
            assert_blocked_semantics(cfg, ordinary, starts, lambda:
                read_bytes(cfg.workload_log, MAX_LOG_BYTES, deadline).decode())
        evidence.assert_retained_ring_records(rings, cfg.lane, cfg.workload_pid, positions)
        acquisition = uuid.uuid4().hex
        receipt = {'contract': dumper.STOPPED_SNAPSHOT_CONTRACT, 'acquisition_id': acquisition,
                   'phase': 'stopped', 'lane': receipt_lane, 'small_state': False,
                   'expected': expected, 'before': before, 'after': after, 'surfaces': []}
        for item in all_maps:
            raw = values[item['name']]
            row = {'id': item['id'], 'acquisition_id': acquisition, 'phase': 'stopped',
                   'size': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
            if item['name'] == 'PROC_EPOCH':
                # This global continuity control may change outside the
                # stopped workload. Retain all values, never iterator IDs.
                row.update(phase='sampled', record_count=len(raw) // item['bytes_value'])
            elif item['type'] == 'task_storage':
                row['records'] = bound[item['name']]
            elif item['type'] == 'ringbuf':
                # The two kernel byte counters the retained bytes were read
                # between, re-verified above against a second sample. An
                # observer that drains its own ring retains nothing on a healthy
                # run, so the residue alone cannot say what the ring carried and
                # a replay reading only these files would have no way to ask.
                row['positions'] = list(positions[item['name']])
            receipt['surfaces'].append(row)
        self.receipt_name = f'mapdump_snapshot_{cfg.lane}.json'
        self.files.write(self.files.stage / self.receipt_name, encoded(receipt))
        self.maps, self.acquisition = all_maps, acquisition
        staged = self.manifest(self.files.stage)
        self.check('staged-replay', deadline)
        evidence.assert_stopped_snapshot(staged, self.files.stage / cfg.lane)
        self.check('staged-replay-complete', deadline)

    def manifest(self, directory):
        claim = {'contract': dumper.STOPPED_SNAPSHOT_CONTRACT, 'acquisition_id': self.acquisition,
                 'phase': 'stopped', 'receipt': str(directory / self.receipt_name)}
        rows = []
        for item in self.maps:
            row = manifest_row(item) | {'snapshot': claim}
            if item['type'] != 'ringbuf':
                extension = 'bin' if item['type'] == 'task_storage' else 'json'
                row['file'] = str(directory / f'mapdump_{item["name"]}_{self.config.lane}.{extension}')
            rows.append(row)
        return rows

    def publish(self):
        deadline = time.monotonic() + PUBLICATION_SECONDS
        for path, _, _ in list(self.files.owned):
            if path.parent == self.files.stage:
                self.check(f'publish-{path.name}', deadline)
                self.files.publish(path, self.config.out_dir / path.name)
                self.check(f'published-{path.name}', deadline)
        final = self.manifest(self.config.out_dir)
        self.check('final-replay', deadline)
        evidence.assert_stopped_snapshot(final, self.config.prefix)
        self.check('final-replay-complete', deadline)
        staged_manifest = self.files.stage / '.final-manifest.json'
        self.files.write(staged_manifest, encoded(final))
        self.check('manifest-ready', deadline)
        self.files.publish(staged_manifest, self.config.out_dir / f'mapdump_manifest_{self.config.lane}.json')
        self.check('manifest-published', deadline)
        issues = self.files.remove(staged_only=True)
        if issues:
            raise CaptureError(issues)
        self.check('publication-complete', deadline)

    def run(self):
        issues, observer, workload, log = [], None, None, None
        owned = False
        try:
            release = os.uname().release
            ready_seconds = ready_bound_seconds(release)
            print(f'CANARY_READY_BOUND_DECLARED kernel={declared_kernel_label(release)} seconds={ready_seconds}', flush=True)
            validate_config(self.config)
            evidence.set_object_attributes(getattr(self.config, 'object_attributes', 'present'))
            self.signals.enter()
            self.owner = custody.Custody(cleanup_seconds=RESUME_SECONDS)
            self.owner.__enter__()
            evidence.initialize(self.config.target_bits)
            owned = self.config.workload_origin == 'owned'
            if not owned:
                ready_deadline = time.monotonic() + ready_bound_seconds(release, workload_roster=True)
                tasks = ready_roster(self.config, ready_deadline)
                workload = self.owner.borrow(self.config.workload_pid, self.config.generation, role='workload')
                workload.snapshot(ready_deadline,
                                  expected={row['tid']: row['generation'] for row in tasks})
            if self.source is None:
                self.source = LiveMaps(self.config)
            self.source.owner = self.owner
            self.check('observer-log')
            fd = os.open(self.config.observer_log, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                log = os.fdopen(fd, 'wb')
            except BaseException:
                os.close(fd)
                raise
            ready_deadline = time.monotonic() + ready_seconds
            observer = self.owner.launch(self.config.observer_args, stdout=log, stderr=log,
                                         deadline=ready_deadline if owned else None)
            if owned:
                workload, tasks = self.owned_readiness(observer, ready_deadline)
                self.owned_observer_deadline = (time.monotonic() + OWNED_DURATION_SECONDS
                                                + OBSERVER_WAIT_SECONDS)
            else:
                self.readiness(observer, time.monotonic() + ready_seconds)
            self.stopped_deadline = time.monotonic() + STOP_SECONDS
            self.acquire(observer, workload, tasks)
        except BaseException as error:
            issues.extend(sanitized(self.phase, error))
        finally:
            resume_deadline = time.monotonic() + RESUME_SECONDS
            for group, allow_exit in ((observer.group if observer else None, True), (workload, False)):
                if group is not None:
                    try:
                        group.resume(resume_deadline, allow_successful_exit=allow_exit)
                    except BaseException as error:
                        issues.extend(sanitized(f'resume-{group.role}', error))
            hold_object_maps = (getattr(self.config, 'workload_mode', None) == 'object-blocked'
                                and not issues)
            if self.source is not None and not hold_object_maps:
                try:
                    self.source.close()
                except BaseException as error:
                    issues.extend(sanitized('acquisition-resources', error))
            if owned and observer is not None and not issues:
                try:
                    self.finish_owned_observer(observer, workload)
                except BaseException as error:
                    issues.extend(sanitized('owned-handoff', error))
            if self.go_created and self.config.workload_mode in ('matrix', 'object'):
                try:
                    create_control(self.config.finish)
                    if owned and not issues:
                        deadline = self.owned_observer_deadline + OWNED_CHILD_WAIT_SECONDS
                        self.check('owned-child-wait', deadline)
                        self.owner.wait_observer_child(workload, deadline)
                    elif not owned and self.stopped_deadline is not None:
                        require(time.monotonic() <= self.stopped_deadline + 20, 'matrix FINISH exceeded safety margin')
                except BaseException as error:
                    issues.extend(sanitized('FINISH-release', error))
            if observer is not None and not owned and not issues:
                try:
                    require(observer.wait(time.monotonic() + OBSERVER_WAIT_SECONDS) == 0, 'observer ordinary wait was not successful')
                except BaseException as error:
                    issues.extend(sanitized('observer-wait', error))
            if observer is not None and not issues and self.config.mode != 'trace':
                # The capturing line carries no tier, so the finished observer's
                # log must still contain the final frame's privacy marker (still
                # written on non-terminals). Fail closed if absent.
                try:
                    privacy_deadline = time.monotonic() + PUBLICATION_SECONDS
                    require(self.final_privacy_present(privacy_deadline), 'observer privacy marker missing')
                except BaseException as error:
                    issues.extend(sanitized('observer-privacy', error))
            if self.source is not None and hold_object_maps:
                try:
                    if not issues:
                        deadline = time.monotonic() + PUBLICATION_SECONDS
                        self.check('post-stop-object-scrub', deadline)
                        workload.snapshot(deadline,
                            expected={row['tid']: row['generation'] for row in tasks})
                        self.source.verify_object_scrub(self.maps, deadline)
                        self.check('post-stop-object-scrub-complete', deadline)
                except BaseException as error:
                    issues.extend(sanitized('post-stop-object-scrub', error))
                finally:
                    try:
                        self.source.close()
                    except BaseException as error:
                        issues.extend(sanitized('acquisition-resources', error))
            if log is not None:
                try:
                    log.close()
                except BaseException as error:
                    issues.extend(sanitized('observer-log-close', error))
            if self.owner is not None and self.owner.active:
                try:
                    self.owner.close()
                except BaseException as error:
                    issues.extend(sanitized('custody-close', error))
            if self.owner is not None and self.owner.cancelled is not None:
                issues.append('custody cancellation')
        try:
            self.check('custody-closed')
            if not issues:
                self.publish()
        except BaseException as error:
            issues.extend(sanitized(self.phase, error))
        if issues:
            issues.extend(self.files.remove())
        self.signals.finish(self.files, issues)
        if issues:
            raise CaptureError(issues) from None
        return self.config.out_dir / f'mapdump_manifest_{self.config.lane}.json'


def capture(config, source=None):
    return Coordinator(config, source).run()


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('lane', 'variant', 'mode', 'privacy', 'workload-mode', 'out-dir', 'prefix',
                 'ready', 'go', 'done', 'finish', 'observer-log', 'workload-log', 'reader', 'obj'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--workload-origin', choices=('external', 'owned'), default='external')
    parser.add_argument('--object-attributes', choices=('present', 'absent'), default='present',
                        help='FULL capture expects inspected values; the stub build expects zero/uninspected bytes')
    parser.add_argument('--target-bits', required=True, type=int)
    for name in ('workload-pid', 'generation'):
        parser.add_argument('--' + name, type=int)
    parser.add_argument('observer_args', nargs=argparse.REMAINDER)
    result = parser.parse_args(argv)
    if result.workload_origin == 'external' and (result.workload_pid is None or result.generation is None):
        parser.error('external workloads require --workload-pid and --generation')
    if result.workload_origin == 'owned' and (result.workload_pid is not None or result.generation is not None):
        parser.error('owned workloads must obtain identity from READY')
    if result.observer_args[:1] == ['--']:
        result.observer_args = result.observer_args[1:]
    return result


def main(argv=None):
    try:
        result = capture(parse_args(sys.argv[1:] if argv is None else argv))
    except CaptureError as error:
        print(f'capture-stopped-canary: {error}', file=sys.stderr)
        return 1
    print(f'stopped canary manifest: {result}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
