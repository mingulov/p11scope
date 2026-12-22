#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Dump only BPF maps whose fds are owned by one observer process."""

import contextlib
import ctypes
import glob
import json
import math
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.dont_write_bytecode = True
from _canary_emit import guarded_main


MAP_ID = re.compile(r"^map_id:\s*(\d+)\s*$", re.MULTILINE)
TASK_STORAGE_MAGIC = b"P11TSV1\0"
TASK_STORAGE_HEADER = struct.Struct("<8sIIIII")
TASK_STORAGE_RECORD = 1
TASK_STORAGE_EOF = 2
TASK_STORAGE_NAMES = ("TASK_COOKIE", "THREAD_OWNER", "ROOT_AFFILIATION", "PROC_EPOCH")


class TaskStoragePopulationError(RuntimeError):
    """A rejected task relation with finite fields for the capture sanitizer."""

    def __init__(self, map_name: str, relation: str, leader: bool):
        self.map_name, self.relation, self.leader = map_name, relation, leader
        super().__init__("stopped map: foreign identity")


class OutputBoundExceeded(RuntimeError):
    """Stdout exceeded the caller's max_bytes bound (structured overflow signal)."""

    def __init__(self, label: str, max_bytes: int):
        self.label = label
        self.max_bytes = max_bytes
        super().__init__(f"{label} exceeded output bound {max_bytes}")


def population_diagnostic(error: BaseException) -> str | None:
    """Publish only revalidated fields of this module's exact trusted error."""
    if type(error) is not TaskStoragePopulationError:
        return None
    name = getattr(error, "map_name", None)
    relation = getattr(error, "relation", None)
    leader = getattr(error, "leader", None)
    if (type(name) is not str or name not in TASK_STORAGE_NAMES
            or type(relation) is not str or relation not in ("outside-roster", "wrong-group")
            or type(leader) is not bool):
        return None
    return f"task-storage map={name} relation={relation} leader={'yes' if leader else 'no'}"


IMAGE_HASH_NAMES = ("IMAGE_CONTINUITY", "IMAGE_TGID_INDEX", "IMAGE_QUERY_REQUESTS")
# The loader-gate select word exceeds BPF_OBJ_NAME_LEN like the other
# arrays here; default builds carry no such map, so the remap only
# fires on gate objects.
OBJECT_ARRAY_NAMES = ("OBJECT_DESCRIPTORS", "JOURNAL_MARKER_CTL", "IMAGE_BANK_SELECT")
# The frozen Task 2 D2 qualification surface: the seed fixture creates and
# seeds exactly these three maps, and the reader serves it without PROC_EPOCH
# (its iterator object then neither creates nor reads that map). Every owned
# capture uses the full TASK_STORAGE_NAMES inventory; reconcile requires it.
TASK_STORAGE_QUALIFICATION_NAMES = TASK_STORAGE_NAMES[:3]
TASK_STORAGE_VALUE_SIZES = {
    "TASK_COOKIE": 8, "THREAD_OWNER": 544, "ROOT_AFFILIATION": 8, "PROC_EPOCH": 152,
}
# H8 slice A: Detailed THREAD_OWNER rows carry two trailing lifetime
# words (560 B); Inventory-only rows stay 544 B. Both ABIs are live,
# so the decoder accepts either exact size (never anything else).
THREAD_OWNER_VALUE_SIZES = (544, 560)
# Task 3 Stage A per-process mutation record (`struct instance_record`,
# crates/ebpf/native/instance_epoch.h): u64 slot_plus1[8], u64 epoch[8],
# u64 flags, u64 exec_attach_gen, u64 journal_bootstrap. Kernel metadata
# counters only.
PROC_EPOCH_RECORD = struct.Struct("<8Q8QQQQ")
PROC_EPOCH_RECORD_SLOTS = 8
PROC_EPOCH_FILE_SLOTS = 1024
PROC_EPOCH_SHARED_MM = 1 << 2
PROC_EPOCH_OVERFLOW = 1 << 3
PROC_EPOCH_LOCAL_FAULT = 1 << 4
# Set by the observer on its own record before the hooks attach.
PROC_EPOCH_OBSERVER = 1 << 8
PROC_EPOCH_FLAG_MASK = (PROC_EPOCH_SHARED_MM | PROC_EPOCH_OVERFLOW | PROC_EPOCH_LOCAL_FAULT
                        | PROC_EPOCH_OBSERVER)


def idle_owner_value(raw):
    """A retained THREAD_OWNER between calls: storage kept, lease returned.

    The native owner keeps each thread's storage after its first call and
    clears the lease state when it returns the lease. An idle Inventory
    row is exactly 544 zero bytes; an idle Detailed row is 560 bytes
    whose first 544 are zero while the trailing lifetime words persist
    (H8 slice A). Either way it holds no lease, START row or directory
    cell.
    """
    if type(raw) is not bytes:
        return False
    if len(raw) == 544:
        return not any(raw)
    if len(raw) == 560:
        return not any(raw[:544])
    return False
TASK_STORAGE_MAX_RECORDS = 131072
TASK_STORAGE_MAX_BYTES = 64 * 1024 * 1024
TASK_STORAGE_TIMEOUT_SECONDS = 8
STOPPED_SNAPSHOT_CONTRACT = "p11scope/stopped-task-storage/v1"
SNAPSHOT_MAP_ORACLES = {
    "hash": "dump", "lru_hash": "dump", "array": "dump", "prog_array": "dump",
    "cgroup_array": "refused-lookup",
    "percpu_hash": "dump", "percpu_array": "dump",
    "ringbuf": "mmap", "task_storage": "task-storage",
}
# `cgroup_array_map_ops` defines no `map_fd_sys_lookup_elem`, so every
# userspace lookup of one is answered -ENOTSUPP by `bpf_fd_array_map_lookup_elem`
# whether the map is empty or populated. Record that kernel errno per key.
ENOTSUPP = 524
BPF_SYSCALL = 321
BPF_MAP_CREATE = 0
BPF_MAP_LOOKUP_ELEM = 1
BPF_MAP_GET_FD_BY_ID = 14
BPF_OBJ_GET_INFO_BY_FD = 15
BPF_MAP_TYPE_CGROUP_ARRAY = 8
BPF_ATTR_BYTES = 64
BPF_ATTR_MAP_CREATE = struct.Struct("=IIIIIII16s")
BPF_ATTR_MAP_ID = struct.Struct("=III")
BPF_ATTR_MAP_ELEM = struct.Struct("=IIQQQ")
BPF_ATTR_OBJ_INFO = struct.Struct("=IIQ")
BPF_MAP_INFO = struct.Struct("=IIIIII")
DIAGNOSTIC_LIMIT = 4096
# A diagnostic keeps a bounded head AND a bounded tail, never a head-only
# prefix: the children run here (libbpf, cargo, gcc, ld, the native reader)
# log their identity and inputs first and state the actual failure LAST, so
# the tail is where the explanation of a failure lives and a head-only cut
# is guaranteed to discard it. The marker budget reserves room for the
# dropped-bytes seam so head + marker + tail stays inside DIAGNOSTIC_LIMIT
# and one elision pass never yields text that needs a second.
DIAGNOSTIC_MARKER_BUDGET = 64
DIAGNOSTIC_HEAD = (DIAGNOSTIC_LIMIT - DIAGNOSTIC_MARKER_BUDGET) // 2
DIAGNOSTIC_TAIL = DIAGNOSTIC_LIMIT - DIAGNOSTIC_MARKER_BUDGET - DIAGNOSTIC_HEAD
JSON_TIMEOUT_SECONDS = 8

# A single-row `bpftool -j map show id` record: fixed keys plus a
# 15-byte name, a type word and uint32 geometry, about 200 bytes on the
# wire. 4 KiB is 20x headroom for bpftool field growth; a row past it
# is refused loudly, never truncated.
_MAP_SHOW_JSON_BOUND = 4096

# bpftool -j renders every map byte as "0xNN" plus separators in one
# compact line: at most 7 bytes of JSON per dumped byte, 128 bytes of
# structure per entry, 48 bytes per per-CPU value object
# ({"cpu":N,"value":[...]}), 4 KiB of top-level slack. A per-map dump
# bound derived from live kernel geometry scales with entries, value
# width and CPU count instead of refusing large-but-legitimate maps on
# wide hosts. The normalized receipt uses the same "0xNN" rendering,
# so it fits the same bound; there is no second ceiling above it.
_JSON_BYTES_PER_BYTE = 7
_JSON_BYTES_PER_ENTRY = 128
_JSON_BYTES_PER_CPU_VALUE = 48
_JSON_SLACK_BYTES = 4096

# Formatted ("formatted" key) pretty-print allowance, derived from our
# shipped objects' BTF, not guessed. Survey (bpftool btf dump over
# every shipped object; maxima pinned by the derivation test): map
# key/value types use only INT (signed/unsigned, <=8 B, no CHAR/BOOL),
# STRUCT (<=13 members, <=20-char identifier names, depth <=2), and
# INT arrays (<=64 elements); no UNION/ENUM/FLOAT/STRING/PTR/VOID, no
# bitfields, no empty structs or arrays (every member owns >=1 byte).
# Per-byte worst inside those maxima: a 1-byte member with a 20-char
# name renders `"name":<-128>,` = 28 chars, plus <=2 ancestor braces
# per nesting level (<=2 levels), so 32 bytes per input byte covers
# EVERY joint combination of in-envelope shapes — not just the
# surveyed instances (measured max ratio 6.25). Entry/per-CPU
# structure is measured <=32/<=25 bytes against live dumps
# (`,"formatted":{"key":..,"value(s)":..}}` and `{"cpu":..,"value":..}`
# wrappers), covered 2x by the 64s. BTF presence is NOT tracked per
# map: legacy maps carry phantom allowance (documented
# over-approximation; replay reads stay file-limited). If BTF ever
# drifts past the surveyed vocabulary, real dumps exceed this term
# and refuse LOUDLY at acquisition (fail closed), forcing explicit
# re-derivation — never silent overrun. bpftool-version-independent:
# toolchains that omit "formatted" simply leave the term unused.
_FMT_BYTES_PER_BYTE = 32
_FMT_BYTES_PER_ENTRY = 64
_FMT_BYTES_PER_CPU_VALUE = 64

# One retained refused-lookup cell, compact JSON, exact:
# {"key":["0x00","0x00","0x00","0x00"],"errno":524} is 49 bytes
# (8 + 4x6 + 3 + 10 + 3 + 1: the key/value geometry is pinned (4, 4)
# and the errno is pinned ENOTSUPP=524 by normalize_refused_lookup).
_REFUSED_CELL_BYTES = 49


def map_dump_json_bound(item, ncpu):
    """Upper bound on bpftool -j bytes for one map dump, from geometry.

    item carries live bytes_key/bytes_value/max_entries from the kernel
    (START and task-storage maps are additionally exact-matched against
    their pinned definitions before acquisition); percpu maps repeat the
    value per possible CPU. Each entry has two bounded parts: the raw
    "0xNN" rendering and, for BTF-typed maps (our objects ship BTF
    DATASEC maps; verified live), the "formatted" pretty-print of the
    same bytes, bounded by the _FMT allowance derived from our shipped
    BTF vocabulary (see above). Legacy maps carry phantom formatted
    allowance; toolchains that omit "formatted" leave the term unused.
    The bound is a safe over-estimate: real dumps land well under it,
    and the aggregate below still caps total retained bytes.
    """
    if "percpu" in item["type"]:
        values_per_key = ncpu
        cpu_overhead = ncpu * _JSON_BYTES_PER_CPU_VALUE
        fmt_cpu = ncpu * _FMT_BYTES_PER_CPU_VALUE
    else:
        values_per_key = 1
        cpu_overhead = 0
        fmt_cpu = 0
    entry_bytes = item["bytes_key"] + values_per_key * item["bytes_value"]
    return (item["max_entries"]
            * (_JSON_BYTES_PER_BYTE * entry_bytes + _JSON_BYTES_PER_ENTRY
               + cpu_overhead
               + _FMT_BYTES_PER_BYTE * entry_bytes + _FMT_BYTES_PER_ENTRY
               + fmt_cpu)
            + _JSON_SLACK_BYTES)


def ring_retain_bound(item):
    """Upper bound on staged bytes for one retained ring, from geometry.

    A ringbuf's max_entries is its byte capacity; every retained record
    gains an 8-byte frame header. Rings stage decoded records, never
    more than the ring holds.
    """
    records = item["max_entries"] // 368 + 1
    return item["max_entries"] + records * 8


def refused_lookup_json_bound(item):
    """Exact retained bytes for one refused-lookup receipt, from geometry.

    The normalizer pins every cell to {"key": 4 x "0xNN", "errno": 524}
    and requires exactly max_entries cells; the receipt is the compact
    array plus a newline. No slack: the size is computed, not estimated
    (the empty array still costs its three bytes "[]\n").
    """
    cells = item["max_entries"] * (_REFUSED_CELL_BYTES + 1)
    return max(3, cells + 2)


def map_dump_budget(maps, ncpu):
    """Aggregate byte budget for one acquisition's map dumps.

    The pure sum of per-map geometry bounds: every retained dump file
    fits its own term (raw and normalized share the "0xNN" rendering),
    so the sum needs no flat floor above the geometry.
    """
    return sum(map_dump_json_bound(item, ncpu)
               for item in maps if item["oracle"] == "dump")


def acquisition_budget(maps, ncpu):
    """Total retained-byte budget: dumps, rings, refused cells, values.

    Every term is derived: per-map dump bounds, per-ring retain bounds,
    exact refused-lookup receipts, and the task-storage value-bytes cap
    (the .bin surfaces carry exactly the parsed values, which the
    parser caps at TASK_STORAGE_MAX_BYTES). No flat slack remains.
    """
    rings = sum(ring_retain_bound(item) for item in maps
                if "ringbuf" in item["type"])
    refused = sum(refused_lookup_json_bound(item) for item in maps
                  if item["oracle"] == "refused-lookup")
    return (map_dump_budget(maps, ncpu) + rings + refused
            + TASK_STORAGE_MAX_BYTES)


def map_dump_acquisition_bound(item, *, possible_cpus):
    """The exact bound the dump call sites pass: no other limit applies.

    percpu maps repeat the value per possible CPU, so they need the
    same possible-CPU set the normalizer validates against; other maps
    ignore the CPU count. Callers pass this value as max_bytes, which
    makes the geometry-derived bound the only acquisition limit.
    """
    if "percpu" in item["type"]:
        if possible_cpus is None:
            raise RuntimeError("per-CPU dump bound needs the possible-CPU set")
        ncpu = len(possible_cpus)
    else:
        ncpu = 1
    return map_dump_json_bound(item, ncpu)




def map_ids_from_fdinfo(texts):
    return sorted({int(match.group(1)) for text in texts for match in MAP_ID.finditer(text)})


def checked_json(args, returncode, stdout, stderr, require_list=False, map_identity=None):
    identity = ""
    if map_identity is not None:
        identity = (
            f" for map id={map_identity['id']} name={map_identity['name']}"
            f" type={map_identity['type']}"
        )
    if returncode:
        raise RuntimeError(
            f"{' '.join(args)}{identity} failed: {bounded_diagnostic(stderr)}"
        )
    try:
        def unique_object(pairs):
            result = {}
            for key, child in pairs:
                if key in result:
                    raise RuntimeError("bpftool JSON contains duplicate object key")
                result[key] = child
            return result

        value = json.loads(stdout, object_pairs_hook=unique_object)
    except json.JSONDecodeError as error:
        raise RuntimeError(
            f"{' '.join(args)}{identity} produced invalid JSON: "
            f"stderr={bounded_diagnostic(stderr)!r}"
        ) from error
    if require_list and not isinstance(value, list):
        raise RuntimeError(
            f"{' '.join(args)}{identity} produced {type(value).__name__}, expected JSON list"
        )
    return value


def dropped_marker(dropped):
    """The explicit seam saying how many unread middle bytes were elided."""
    return f"\n...[{dropped} bytes dropped]...\n"


def bounded_diagnostic(value):
    text = value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)
    text = text.strip()
    if len(text) <= DIAGNOSTIC_LIMIT:
        return text
    # Elide the middle, not the end: the first lines identify the tool and
    # its inputs, the last lines say why it failed.
    dropped = len(text) - DIAGNOSTIC_HEAD - DIAGNOSTIC_TAIL
    return text[:DIAGNOSTIC_HEAD] + dropped_marker(dropped) + text[-DIAGNOSTIC_TAIL:]


def _check_acquisition_bounds(timeout_seconds, max_bytes):
    if (type(timeout_seconds) not in (int, float) or not math.isfinite(timeout_seconds)
            or not 0 < timeout_seconds <= JSON_TIMEOUT_SECONDS
            or not snapshot_uint(max_bytes, 63, positive=True)):
        raise RuntimeError("bpftool JSON acquisition has invalid bounds")


def run_json(args, require_list=False, map_identity=None, *,
             timeout_seconds=JSON_TIMEOUT_SECONDS, max_bytes):
    """Acquire small JSON in memory under _run_bounded_bytes preconditions.

    max_bytes is required and caller-derived (a show-row bound, a
    geometry bound): there is no default and no second ceiling above
    the caller, so the caller's bound is the only acquisition limit.
    Dumps too large to hold use run_json_to_file, which streams the
    same bounded bytes to a file instead of a bytearray.
    """
    _check_acquisition_bounds(timeout_seconds, max_bytes)
    returncode, output, diagnostic = _run_bounded_bytes(
        args, timeout_seconds=timeout_seconds, max_bytes=max_bytes,
        label="bpftool JSON acquisition",
    )
    return checked_json(
        args, returncode, output.decode("utf-8", "replace"),
        diagnostic.decode("utf-8", "replace"), require_list=require_list,
        map_identity=map_identity,
    )


def run_json_to_file(args, sink_path, require_list=False, map_identity=None, *,
                     timeout_seconds=JSON_TIMEOUT_SECONDS, max_bytes):
    """Acquire JSON by streaming bounded chunks to sink_path, then parse it.

    Byte-identical to run_json for outputs that fit: the chunk writer
    enforces the same max_bytes mid-stream (a partial file is unlinked
    on any failure), and the file is parsed once, after the child is
    reaped. Acquisition memory stays flat in the output size; the parse
    transiently holds the document, capped by the caller's bound. The
    sink is created 0600 with O_EXCL|O_NOFOLLOW from the first open
    (see open_private_sink); pre-existing paths refuse before spawn.
    """
    _check_acquisition_bounds(timeout_seconds, max_bytes)
    sink_path = Path(sink_path)
    returncode, byte_count, diagnostic = _run_bounded_bytes(
        args, timeout_seconds=timeout_seconds, max_bytes=max_bytes,
        label="bpftool JSON acquisition", sink_path=sink_path,
    )
    try:
        with open(sink_path, "rb") as handle:
            output = handle.read(byte_count + 1)
        if len(output) != byte_count:
            raise RuntimeError("bpftool JSON acquisition changed its sink file")
        return checked_json(
            args, returncode, output.decode("utf-8", "replace"),
            diagnostic.decode("utf-8", "replace"), require_list=require_list,
            map_identity=map_identity,
        )
    except BaseException:
        # Post-acquisition failures (nonzero status, invalid JSON,
        # short/changed reads, shape refusals) leave no sink behind:
        # stale sinks are deliberately refused by O_EXCL, so an
        # unlinked failure here would trap the next call.
        try:
            os.unlink(sink_path)
        except OSError:
            pass
        raise


@contextlib.contextmanager
def _raw_sink(out_dir, name):
    """A private raw-dump temp file, unlinked on the way out (any exit).

    Secrecy is enforced at the file, not the directory: the sink is
    created 0600 with O_EXCL|O_NOFOLLOW (see open_private_sink), so it
    matches the 0600 receipt contract from its first byte. The work
    directory itself stays traversable on purpose — the caller-owned
    0600 manifest beside it is read by unprivileged triage after sudo
    runs, which a root-owned 0700 directory would break. Names and
    sizes in the directory reveal nothing beyond what the manifest
    already carries.
    """
    path = Path(out_dir) / f".mapdump_{name}.raw.tmp"
    try:
        yield path
    finally:
        try:
            path.unlink()
        except OSError:
            pass


def open_private_sink(sink_path):
    """Open a private evidence temp file: 0600 from the first byte.

    O_CREAT with mode 0600 is umask-independent (a umask can only strip
    bits, and 0600 grants none to group/other); O_EXCL refuses a stale
    file rather than truncating it; O_NOFOLLOW refuses a planted
    symlink rather than following it. The file is never chmodded: its
    first open already carries the final mode. Same creation line as
    write_receipt; unlike receipts, stale temps are refused instead of
    unlinked first (receipts are re-writable across runs, temps are
    single-run, so a stale temp means a crashed run worth surfacing).
    """
    fd = os.open(sink_path,
                 os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        return os.fdopen(fd, "wb")
    except BaseException:
        os.close(fd)
        raise


def _run_bounded_bytes(args, *, timeout_seconds, max_bytes, label,
                         sink_path=None):
    """Collect bounded bytes and reap only this acquisition's direct child.

    Callers validate their own timeout and output limits before entering here.
    Run only in an isolated, single-threaded script with default SIGCHLD
    retention and no competing waiters (including signal handlers or native
    threads). Keep those conditions unchanged until this call returns. They
    preserve direct-child ownership if pidfd acquisition itself fails.

    With sink_path, stdout chunks stream to that file as they arrive (the
    same max_bytes enforced mid-stream; a partial file is unlinked on any
    failure) and the stdout result is the byte count, not the bytes, so
    acquisition memory stays flat in the output size. Without it, stdout
    accumulates in a bytearray exactly as before. The sink file is
    created by open_private_sink (0600, O_EXCL, O_NOFOLLOW) before the
    child spawns.
    """
    if (threading.current_thread() is not threading.main_thread()
            or threading.active_count() != 1
            or signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL):
        raise RuntimeError(f"{label} requires one main thread and default SIGCHLD")
    output = bytearray()
    sink_file = None
    output_len = 0
    diagnostic = bytearray()
    diagnostic_dropped = 0
    streams = None
    process = None
    pidfd = None
    original_mask = None
    returncode = None
    primary_error = None
    primary_traceback = None
    try:
        # Record restoration before the mutating call: a Python handler can
        # raise after the kernel changes the mask but before that call returns.
        handled_signals = {sig for sig in signal.valid_signals()
                           if callable(signal.getsignal(sig))}
        original_mask = signal.pthread_sigmask(signal.SIG_BLOCK, [])
        signal.pthread_sigmask(signal.SIG_BLOCK, handled_signals)
        # Keep handlers deferred through acquisition AND all cleanup entry/
        # transition steps. Cancellation is delivered after bounded cleanup;
        # callers testing that bound need an independent process watchdog.
        if sink_path is not None:
            sink_file = open_private_sink(sink_path)
        # The child must not inherit the temporary blocked mask.
        process = subprocess.Popen(
            args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            preexec_fn=lambda: signal.pthread_sigmask(signal.SIG_SETMASK, original_mask),
        )
        pidfd = os.pidfd_open(process.pid)
        deadline = time.monotonic() + timeout_seconds
        streams = selectors.DefaultSelector()
        streams.register(process.stdout, selectors.EVENT_READ, output)
        streams.register(process.stderr, selectors.EVENT_READ, diagnostic)
        failure = None
        while streams.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                failure = RuntimeError(f"{label} timed out after {timeout_seconds:g}s")
                break
            for key, _events in streams.select(min(0.05, remaining)):
                chunk = os.read(key.fileobj.fileno(), 65536)
                if not chunk:
                    streams.unregister(key.fileobj)
                    continue
                target = key.data
                if target is output:
                    if sink_file is None:
                        target.extend(chunk[:max_bytes + 1 - len(target)])
                        if len(target) > max_bytes:
                            failure = OutputBoundExceeded(label, max_bytes)
                            break
                    else:
                        # Chunked file write: the running count, not the
                        # file size, enforces the bound mid-stream.
                        allowed = max_bytes + 1 - output_len
                        sink_file.write(chunk[:allowed])
                        output_len += min(len(chunk), allowed)
                        if output_len > max_bytes:
                            failure = OutputBoundExceeded(label, max_bytes)
                            break
                else:
                    # stderr: retain a bounded head and a bounded tail, and
                    # count the middle as dropped. Stopping at the first
                    # bound instead is what kept libbpf's ELF/CO-RE chatter
                    # and threw away the verifier verdict at the end of the
                    # stream — the only bytes that explained the failure.
                    # Only the retained window grows with this code, never
                    # memory: a runaway child's stderr is trimmed on every
                    # chunk, so a hostile child cannot fill memory either.
                    target.extend(chunk)
                    excess = len(target) - DIAGNOSTIC_HEAD - DIAGNOSTIC_TAIL
                    if excess > 0:
                        diagnostic_dropped += excess
                        del target[DIAGNOSTIC_HEAD:len(target) - DIAGNOSTIC_TAIL]
            if failure is not None:
                break
        if failure is not None:
            raise failure
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError(
                f"{label} timed out after {timeout_seconds:g}s")
        try:
            returncode = process.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            raise RuntimeError(
                f"{label} timed out after {timeout_seconds:g}s") from None
    except BaseException as error:
        primary_error = error
        primary_traceback = error.__traceback__
    finally:
        cleanup_error = None

        def cleanup(action):
            nonlocal cleanup_error
            try:
                action()
            except BaseException as error:
                if cleanup_error is not None:
                    error.__cause__ = cleanup_error
                cleanup_error = error

        def terminate_child():
            if pidfd is not None:
                try:
                    signal.pidfd_send_signal(pidfd, signal.SIGKILL)
                except ProcessLookupError:
                    pass  # The retained identity exited, possibly already reaped.
            else:
                # No reaping wait has occurred on this path. With exclusive
                # waits and retained zombies, WNOWAIT proves the direct child
                # still owns this PID even if it exits before kill(). ECHILD
                # refuses signaling; never infer ownership from Popen state.
                try:
                    os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                except ChildProcessError:
                    return
                os.kill(process.pid, signal.SIGKILL)

        if process is not None and returncode is None:
            cleanup(terminate_child)
        if sink_file is not None:
            cleanup(sink_file.close)
            if primary_error is not None:
                cleanup(lambda: os.unlink(sink_path))
        if streams is not None:
            cleanup(streams.close)
        if process is not None:
            cleanup(process.stdout.close)
            cleanup(process.stderr.close)
            cleanup(lambda: process.wait(timeout=min(timeout_seconds, 1)))
        if pidfd is not None:
            cleanup(lambda: os.close(pidfd))
        if original_mask is not None:
            cleanup(lambda: signal.pthread_sigmask(signal.SIG_SETMASK, original_mask))
    if primary_error is not None:
        if cleanup_error is not None:
            raise primary_error.with_traceback(primary_traceback) from cleanup_error
        raise primary_error.with_traceback(primary_traceback)
    if cleanup_error is not None:
        raise cleanup_error.with_traceback(cleanup_error.__traceback__)
    if diagnostic_dropped:
        # Splice the seam in here, where the head/tail boundary is known;
        # callers and bounded_diagnostic pass the result through untouched
        # because it already fits DIAGNOSTIC_LIMIT.
        diagnostic = (diagnostic[:DIAGNOSTIC_HEAD]
                      + dropped_marker(diagnostic_dropped).encode("ascii")
                      + diagnostic[DIAGNOSTIC_HEAD:])
    if sink_file is not None:
        return returncode, output_len, bytes(diagnostic)
    return returncode, bytes(output), bytes(diagnostic)


def map_oracle(item):
    """Which oracle witnesses this map, read from the one type-to-oracle table.

    A ringbuf has no key/value iteration, so `bpftool map dump` refuses it
    (exit 244, empty stderr) whatever it is called. Task-storage maps require
    the native reader added by Task 2. A cgroup_array has no userspace lookup
    at all, so the kernel's refusal is the only value evidence there is.
    Dispatch on the map type, never name, and read the same table
    `normalize_map_metadata` validates against: a dispatcher that keeps its own
    opinion is how a cgroup_array came to be routed to a dump it cannot answer.
    """
    oracle = SNAPSHOT_MAP_ORACLES.get(item.get("type"))
    if oracle is None:
        raise RuntimeError(f"unknown owned map type: {item}")
    if item["name"] == "EVENTS" and oracle != "mmap":
        raise RuntimeError(f"EVENTS is not a ringbuf: {item}")
    return oracle


def canonical_map_name(item):
    name = item.get("name")
    if not isinstance(name, str):
        return name
    candidates = (TASK_STORAGE_NAMES if item.get("type") == "task_storage" else
                  IMAGE_HASH_NAMES if item.get("type") == "hash" else
                  OBJECT_ARRAY_NAMES if item.get("type") == "array" else ())
    matches = [candidate for candidate in candidates if candidate[:15] == name]
    return matches[0] if len(matches) == 1 else name


def normalize_map_metadata(item, requested_id):
    """Translate one real bpftool map-show row to the strict internal shape."""
    if not isinstance(item, dict) or not snapshot_uint(requested_id, 32, positive=True):
        raise RuntimeError("map metadata: malformed result")
    if item.get("id") != requested_id:
        raise RuntimeError(f"map metadata: returned map id differs from requested id={requested_id}")
    has_flags = "flags" in item
    has_alias = "map_flags" in item
    if not has_flags and not has_alias:
        raise RuntimeError(f"map metadata: missing flags for requested id={requested_id}")
    if has_flags and has_alias and item["flags"] != item["map_flags"]:
        raise RuntimeError(f"map metadata: conflicting flags for requested id={requested_id}")
    flags = item["flags"] if has_flags else item["map_flags"]
    normalized = {
        "id": item.get("id"), "name": canonical_map_name(item), "type": item.get("type"),
        "bytes_key": item.get("bytes_key"), "bytes_value": item.get("bytes_value"),
        "max_entries": item.get("max_entries"), "map_flags": flags,
    }
    map_type = normalized["type"]
    normalized["oracle"] = SNAPSHOT_MAP_ORACLES.get(map_type)
    snapshot_map_metadata(normalized)
    if normalized["name"] == "EVENTS" and map_type != "ringbuf":
        raise RuntimeError(f"map metadata: EVENTS is not a ringbuf for requested id={requested_id}")
    return normalized


def _raw_bytes(value, expected):
    if not isinstance(value, list) or len(value) != expected:
        raise RuntimeError("raw map dump: malformed byte array")
    result = []
    for byte in value:
        if type(byte) is int and 0 <= byte <= 0xff:
            result.append(f"0x{byte:02x}")
        elif type(byte) is str and re.fullmatch(r"0x[0-9a-fA-F]{2}", byte) is not None:
            result.append(f"0x{int(byte, 16):02x}")
        else:
            raise RuntimeError("raw map dump: malformed byte array")
    return result


def possible_cpu_ids(path=Path("/sys/devices/system/cpu/possible")):
    """Return the kernel possible-CPU set, which sizes per-CPU map values."""
    with Path(path).open(encoding="ascii") as handle:
        text = handle.read(4097)
    if len(text) > 4096:
        raise RuntimeError("possible CPU set exceeds input bound")
    cpus = set()
    for part in text.strip().split(","):
        match = re.fullmatch(r"([0-9]+)(?:-([0-9]+))?", part)
        if match is None:
            raise RuntimeError("possible CPU set is malformed")
        first = int(match.group(1))
        last = first if match.group(2) is None else int(match.group(2))
        if first > last or last >= (1 << 20):
            raise RuntimeError("possible CPU set is malformed")
        before = len(cpus)
        cpus.update(range(first, last + 1))
        if len(cpus) != before + last - first + 1:
            raise RuntimeError("possible CPU set contains duplicates")
    if not cpus:
        raise RuntimeError("possible CPU set is empty")
    return tuple(sorted(cpus))


def normalize_map_dump(entries, metadata, *, possible_cpus=None):
    """Retain complete raw bpftool cells while discarding BTF formatting.

    bpftool emits "formatted" pretty-print for maps carrying BTF type
    IDs, which ours do (BTF DATASEC maps in every shipped object;
    verified live), so a formatted cell is legitimate output, not
    foreign. It is validated as a dict and then discarded: receipts
    keep the raw key/value bytes only, and the acquisition bound
    covers the formatted bytes via its derived _FMT term (see above).
    A non-dict "formatted" is malformed output and refuses.
    """
    snapshot_map_metadata(metadata)
    if metadata["oracle"] != "dump" or not isinstance(entries, list):
        raise RuntimeError("raw map dump: invalid map or result")
    if len(entries) > metadata["max_entries"]:
        raise RuntimeError("raw map dump: entry bound exceeded")
    per_cpu = metadata["type"] in ("percpu_hash", "percpu_array")
    array = metadata["type"] in ("array", "percpu_array")
    if array and metadata["bytes_key"] != 4:
        raise RuntimeError("raw map dump: malformed array key metadata")
    if per_cpu:
        possible_cpus = possible_cpu_ids() if possible_cpus is None else possible_cpus
        if (not isinstance(possible_cpus, (list, tuple)) or not possible_cpus
                or any(not snapshot_uint(cpu, 32) for cpu in possible_cpus)
                or list(possible_cpus) != sorted(set(possible_cpus))):
            raise RuntimeError("raw map dump: invalid possible CPU set")
    result = []
    keys = set()
    for entry in entries:
        expected_fields = {"key", "values" if per_cpu else "value"}
        if not isinstance(entry, dict) or set(entry) not in (expected_fields,
                                                             expected_fields | {"formatted"}):
            raise RuntimeError("raw map dump: malformed cell")
        if "formatted" in entry and not isinstance(entry["formatted"], dict):
            raise RuntimeError("raw map dump: malformed formatted metadata")
        key = _raw_bytes(entry["key"], metadata["bytes_key"])
        identity = tuple(key)
        if identity in keys:
            raise RuntimeError("raw map dump: duplicate key")
        keys.add(identity)
        if array and int.from_bytes(bytes(int(byte, 16) for byte in key), "little") >= metadata["max_entries"]:
            raise RuntimeError("raw map dump: invalid array key")
        if not per_cpu:
            result.append({"key": key,
                           "value": _raw_bytes(entry["value"], metadata["bytes_value"])})
            continue
        values = entry["values"]
        if (not isinstance(values, list) or not values
                or any(not isinstance(row, dict) or set(row) != {"cpu", "value"}
                       for row in values)):
            raise RuntimeError("raw map dump: malformed per-CPU values")
        cpus = [row["cpu"] for row in values]
        if (any(not snapshot_uint(cpu, 32) for cpu in cpus)
                or len(cpus) != len(set(cpus)) or set(cpus) != set(possible_cpus)):
            raise RuntimeError("raw map dump: incomplete or duplicate CPU values")
        rows = {row["cpu"]: row for row in values}
        result.append({"key": key, "values": [{
            "cpu": cpu, "value": _raw_bytes(rows[cpu]["value"], metadata["bytes_value"])
        } for cpu in possible_cpus]})
    if array and len(keys) != metadata["max_entries"]:
        raise RuntimeError("raw map dump: incomplete array keys")
    return result


def refused_lookup_metadata(metadata):
    """The exact shape a refusal oracle applies to, or a refusal to proceed.

    The kernel itself only builds an fd array with 4-byte keys and values
    (`fd_array_map_alloc_check`), so anything else claiming this oracle is not
    the map the refusal would be about.
    """
    snapshot_map_metadata(metadata)
    if metadata["oracle"] != "refused-lookup" or metadata["type"] != "cgroup_array":
        raise RuntimeError("stopped map refusal: invalid map or result")
    if (metadata["bytes_key"], metadata["bytes_value"]) != (4, 4):
        raise RuntimeError("stopped map refusal: malformed fd-array metadata")


def probe_refused_lookup(item, *, fd=None):
    """Ask the kernel for every key of a map whose values it will not return.

    This is the whole content oracle for a cgroup_array: `bpftool map dump`
    reports the same failure as a per-cell `{"error": "Unknown error 524"}`
    blob, which is glibc's `strerror` text for the kernel's -ENOTSUPP and not
    a kernel fact. Record the raw errno instead, one cell per key, so a future
    kernel that does answer the lookup turns the lane RED rather than passing
    a readable map off under a refusal. Callers that already retain a
    descriptor pass it; otherwise one is acquired by map id for the probe.
    """
    refused_lookup_metadata(item)
    libc = ctypes.CDLL(None, use_errno=True)
    acquired = fd is None
    if acquired:
        attr = ctypes.create_string_buffer(BPF_ATTR_MAP_ID.pack(item["id"], 0, 0))
        fd = libc.syscall(BPF_SYSCALL, BPF_MAP_GET_FD_BY_ID,
                          ctypes.byref(attr), ctypes.sizeof(attr))
        if fd < 0:
            raise OSError(ctypes.get_errno(), "retain refused-lookup map")
    cells = []
    try:
        for index in range(item["max_entries"]):
            key = ctypes.create_string_buffer(
                index.to_bytes(item["bytes_key"], "little"), item["bytes_key"])
            value = ctypes.create_string_buffer(item["bytes_value"])
            attr = ctypes.create_string_buffer(BPF_ATTR_MAP_ELEM.pack(
                fd, 0, ctypes.addressof(key), ctypes.addressof(value), 0))
            ctypes.set_errno(0)
            result = libc.syscall(BPF_SYSCALL, BPF_MAP_LOOKUP_ELEM,
                                  ctypes.byref(attr), ctypes.sizeof(attr))
            cells.append({"key": list(key.raw),
                          "errno": ctypes.get_errno() if result < 0 else 0})
    finally:
        if acquired:
            os.close(fd)
    return cells


def normalize_refused_lookup(cells, metadata):
    """Retain the kernel's own per-key refusal, and never a value beside it.

    No value was read, so a value here was invented; an empty list witnesses
    nothing at all; and an errno other than ENOTSUPP says this map is not the
    map the oracle claims -- 0 that a value came back, ENOENT that the lookup
    is supported and the slot is merely empty. Each is a deliberate oracle
    change, not something to accept quietly.
    """
    refused_lookup_metadata(metadata)
    if not isinstance(cells, list) or len(cells) != metadata["max_entries"]:
        raise RuntimeError("stopped map refusal: incomplete refusal population")
    result = []
    keys = set()
    for cell in cells:
        if not isinstance(cell, dict) or set(cell) != {"key", "errno"}:
            raise RuntimeError("stopped map refusal: malformed cell")
        key = _raw_bytes(cell["key"], metadata["bytes_key"])
        index = int.from_bytes(bytes(int(byte, 16) for byte in key), "little")
        if index >= metadata["max_entries"]:
            raise RuntimeError("stopped map refusal: invalid array key")
        if index in keys:
            raise RuntimeError("stopped map refusal: duplicate key")
        keys.add(index)
        if type(cell["errno"]) is not int or cell["errno"] != ENOTSUPP:
            raise RuntimeError("stopped map refusal: value was read or refusal is unexplained")
        result.append({"key": key, "errno": ENOTSUPP})
    return result


def refusal_probe():
    """Privileged: prove on this kernel that a cgroup_array refuses lookups.

    Creating one costs nothing and reads nothing, but it is the only check
    that would notice a kernel which starts answering the lookup. On such a
    kernel the refusal is no longer the honest oracle for CGROUP_FILTER, and
    the lanes must stop here rather than accept a readable map under it.
    """
    libc = ctypes.CDLL(None, use_errno=True)
    attr = ctypes.create_string_buffer(BPF_ATTR_MAP_CREATE.pack(
        BPF_MAP_TYPE_CGROUP_ARRAY, 4, 4, 1, 0, 0, 0, b"REFUSAL_PROBE"), BPF_ATTR_BYTES)
    ctypes.set_errno(0)
    fd = libc.syscall(BPF_SYSCALL, BPF_MAP_CREATE, ctypes.byref(attr), ctypes.sizeof(attr))
    if fd < 0:
        raise OSError(ctypes.get_errno(), "create the cgroup_array refusal probe")
    try:
        info = ctypes.create_string_buffer(BPF_MAP_INFO.size)
        attr = ctypes.create_string_buffer(BPF_ATTR_OBJ_INFO.pack(
            fd, BPF_MAP_INFO.size, ctypes.addressof(info)), BPF_ATTR_OBJ_INFO.size)
        ctypes.set_errno(0)
        if libc.syscall(BPF_SYSCALL, BPF_OBJ_GET_INFO_BY_FD,
                        ctypes.byref(attr), ctypes.sizeof(attr)) < 0:
            raise OSError(ctypes.get_errno(), "identify the cgroup_array refusal probe")
        map_type, map_id, bytes_key, bytes_value, max_entries, map_flags = BPF_MAP_INFO.unpack(info.raw)
        if map_type != BPF_MAP_TYPE_CGROUP_ARRAY:
            raise RuntimeError(f"refusal probe is not a cgroup_array: type={map_type}")
        item = {"id": map_id, "name": "REFUSAL_PROBE", "type": "cgroup_array",
                "bytes_key": bytes_key, "bytes_value": bytes_value,
                "max_entries": max_entries, "map_flags": map_flags,
                "oracle": "refused-lookup"}
        cells = normalize_refused_lookup(probe_refused_lookup(item, fd=fd), item)
    finally:
        os.close(fd)
    if cells != [{"key": ["0x00"] * 4, "errno": ENOTSUPP}]:
        raise RuntimeError(f"unexpected cgroup_array refusal: {cells}")
    print(f"cgroup_array userspace lookup is refused ENOTSUPP={ENOTSUPP}: OK")


def one(value):
    if isinstance(value, list):
        if len(value) != 1:
            raise RuntimeError(f"expected one bpftool record, got {len(value)}")
        return value[0]
    return value


def write_receipt(path, text):
    """Write a receipt file 0600 from creation, owned by the invoking user.

    The dumper runs under sudo, but its receipts are audited and normalized by
    the unprivileged finalizer, which cannot chmod a root-owned 0644 file.

    Every step is descriptor- or removal-ordered, never path-retried: a
    planted symlink is refused loudly (we never create symlinks, so one is
    always hostile), a stale receipt or planted hardlink is unlinked first so
    O_EXCL always creates fresh, O_NOFOLLOW backs the check in the
    check-open race window, and fchown runs on the open fd before any byte
    is written, so no path swap between write and ownership change can
    redirect it.
    """
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        pass
    else:
        if stat.S_ISLNK(st.st_mode):
            raise RuntimeError(f"refusing to write receipt through a symlink: {path}")
        os.unlink(path)
    fd = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
    )
    try:
        uid, gid = (
            int(os.environ.get(name, "-1")) for name in ("SUDO_UID", "SUDO_GID")
        )
        if os.getuid() == 0 and uid >= 0 and gid >= 0:
            os.fchown(fd, uid, gid)
        with os.fdopen(fd, "w") as handle:
            fd = -1
            handle.write(text)
    finally:
        if fd != -1:
            os.close(fd)


def write_binary_receipt(path, value):
    """Write a binary receipt 0600 from creation, owned by the invoking user.

    Same descriptor-ordered contract as `write_receipt`: a planted
    symlink is refused loudly, O_NOFOLLOW backs the check in the
    check-open race window, and fchown runs on the open fd before any
    byte is written, so no path swap between write and ownership
    change can redirect it. Unlike the text receipt, an existing
    receipt is never unlinked: mapdumps are write-once evidence, so a
    stale name fails loudly instead of being replaced.
    """
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        pass
    else:
        if stat.S_ISLNK(st.st_mode):
            raise RuntimeError(f"refusing to write receipt through a symlink: {path}")
    fd = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
    )
    try:
        uid, gid = (
            int(os.environ.get(name, "-1")) for name in ("SUDO_UID", "SUDO_GID")
        )
        if os.getuid() == 0 and uid >= 0 and gid >= 0:
            os.fchown(fd, uid, gid)
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(value)
    except BaseException:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise
    finally:
        if fd != -1:
            os.close(fd)


def proc_epoch_value_valid(raw, attach_generation):
    """Current producer's instance_record shape and sampled generation bound.

    Cells are claimed 0 -> slot+1 by CAS and never change afterwards, in
    order, so occupied cells are a distinct prefix; an epoch only moves
    after its cell is claimed; OVERFLOW is only set once every cell is held
    by another file. Population is optional: no record means epoch zero.
    """
    if (type(raw) is not bytes or len(raw) != PROC_EPOCH_RECORD.size
            or not snapshot_uint(attach_generation)):
        return False
    words = PROC_EPOCH_RECORD.unpack(raw)
    slots = words[:PROC_EPOCH_RECORD_SLOTS]
    epochs = words[PROC_EPOCH_RECORD_SLOTS:2 * PROC_EPOCH_RECORD_SLOTS]
    flags = words[2 * PROC_EPOCH_RECORD_SLOTS]
    occupied = [slot for slot in slots if slot]
    if any(slot > PROC_EPOCH_FILE_SLOTS for slot in slots):
        return False
    if len(set(occupied)) != len(occupied) or list(slots[:len(occupied)]) != occupied:
        return False
    if any(epoch and not slot for slot, epoch in zip(slots, epochs)):
        return False
    if flags & ~PROC_EPOCH_FLAG_MASK:
        return False
    if flags & PROC_EPOCH_OVERFLOW and len(occupied) != PROC_EPOCH_RECORD_SLOTS:
        return False
    # Exec copies this monotonically increasing cell; older retained records
    # need not equal its sample. The observer is stopped (the sole attach-cell
    # writer), while native exec may only copy the existing generation.
    if words[-2] > attach_generation:
        return False
    # Slice D birth marker: 0 is unpublished, 1 is DIRTY, and low
    # bits 10 name a READY exec id. Anything else (low bits 11, a
    # nonzero word with low bits 00, DIRTY with high bits) is not a
    # marker word. A READY row must carry a published generation at
    # or before the sampled one; the upper bound was checked above.
    marker = words[-1]
    if marker == 0 or marker == 1:
        return True
    if marker & 3 != 2 or words[-2] == 0:
        return False
    return True


def instance_attach_generation(sample, *, forbidden_ids=()):
    """Validate the existing ordinary INSTANCE_GEN sample; perform no reads."""
    if not isinstance(sample, dict):
        raise RuntimeError("sampled INSTANCE_GEN: missing map sample")
    snapshot_map_metadata(sample)
    if (sample["id"] in forbidden_ids
            or tuple(sample.get(key) for key in (
                "name", "type", "bytes_key", "bytes_value", "max_entries", "map_flags"))
            != ("INSTANCE_GEN", "array", 4, 8, 4, 1024)):
        raise RuntimeError("sampled INSTANCE_GEN: invalid map metadata or identity")
    cells = sample.get("cells")
    if (not isinstance(cells, list) or len(cells) != 4
            or any(not isinstance(cell, dict) or set(cell) != {"key", "value"}
                   for cell in cells)):
        raise RuntimeError("sampled INSTANCE_GEN: incomplete or malformed cells")
    cells = normalize_map_dump(cells, sample)
    for cell in cells:
        if cell["key"] == ["0x01", "0x00", "0x00", "0x00"]:
            return int.from_bytes(bytes(int(byte, 16) for byte in cell["value"]), "little")
    raise RuntimeError("sampled INSTANCE_GEN: missing attach cell")


def task_storage_specs(maps):
    """The exact owned inventory, or exactly the frozen qualification surface."""
    by_name = {item.get("name"): item for item in maps}
    surface = next((names for names in (TASK_STORAGE_NAMES, TASK_STORAGE_QUALIFICATION_NAMES)
                    if set(by_name) == set(names) and len(maps) == len(names)), None)
    if surface is None:
        raise RuntimeError(
            f"expected exact task-storage maps {list(TASK_STORAGE_NAMES)}, "
            f"got {sorted(str(name) for name in by_name)}"
        )
    ordered = [by_name[name] for name in surface]
    if len({item.get("id") for item in ordered}) != len(ordered):
        raise RuntimeError("task-storage maps do not have distinct map ids")
    for item in ordered:
        actual = (
            item.get("type"), item.get("bytes_key"), item.get("bytes_value"),
            item.get("max_entries"), item.get("map_flags"),
        )
        pinned = TASK_STORAGE_VALUE_SIZES[item["name"]]
        if item["name"] == "THREAD_OWNER" and actual[2] in THREAD_OWNER_VALUE_SIZES:
            pinned = actual[2]
        expected = ("task_storage", 4, pinned, 0, 1)
        if actual != expected:
            raise RuntimeError(
                f"task-storage map id={item['id']} name={item['name']} metadata mismatch: "
                f"type/key/value/max/flags={actual!r}, expected={expected!r}"
            )
    return ordered


def run_task_storage_reader(reader, obj, observer_pid, maps, *, timeout_seconds,
                            max_records, max_bytes):
    """Acquire native frames under _run_bounded_bytes' caller preconditions."""
    if (not snapshot_uint(observer_pid, 32, positive=True)
            or not snapshot_uint(max_records, 32, positive=True)
            or max_records > TASK_STORAGE_MAX_RECORDS
            or not snapshot_uint(max_bytes, 32, positive=True)
            or max_bytes > TASK_STORAGE_MAX_BYTES
            or type(timeout_seconds) not in (int, float)
            or not 0 < timeout_seconds <= 60 or not math.isfinite(timeout_seconds)):
        raise RuntimeError("task-storage reader has invalid bounds")
    reader = Path(reader)
    obj = Path(obj)
    if not reader.is_absolute() or not obj.is_absolute():
        raise RuntimeError("task-storage reader and object paths must be absolute")
    if not reader.is_file() or not os.access(reader, os.X_OK):
        raise RuntimeError(f"task-storage reader is not an executable file: {reader}")
    if not obj.is_file():
        raise RuntimeError(f"task-storage object is not a file: {obj}")
    ordered = task_storage_specs(maps)
    arguments = [
        str(reader), str(obj), str(observer_pid), str(max_records), str(max_bytes),
        str(max(1, int(timeout_seconds * 1000))),
    ]
    for item in ordered:
        arguments.append(
            ":".join(str(value) for value in (
                item["name"], item["id"], item["type"], item["bytes_key"],
                item["bytes_value"], item["max_entries"], item["map_flags"],
            ))
        )
    output_limit = max_bytes + (max_records + 1) * TASK_STORAGE_HEADER.size
    returncode, output, diagnostic = _run_bounded_bytes(
        arguments, timeout_seconds=timeout_seconds, max_bytes=output_limit,
        label="task-storage reader",
    )
    if returncode:
        raise RuntimeError(
            f"task-storage reader failed with status {returncode}: {bounded_diagnostic(diagnostic)}"
        )
    return output


def parse_task_storage_frames(data, maps, *, max_records, max_bytes):
    expected = {item["id"]: item for item in task_storage_specs(maps)}
    records = []
    identities = set()
    value_bytes = 0
    offset = 0
    while True:
        if len(data) - offset < TASK_STORAGE_HEADER.size:
            raise RuntimeError("task-storage stream ended before terminal EOF frame")
        magic, kind, map_id, pid, tid, value_len = TASK_STORAGE_HEADER.unpack_from(data, offset)
        offset += TASK_STORAGE_HEADER.size
        if magic != TASK_STORAGE_MAGIC:
            raise RuntimeError(f"task-storage frame {len(records)} has invalid magic")
        if kind == TASK_STORAGE_EOF:
            if any((map_id, pid, tid, value_len)):
                raise RuntimeError("task-storage terminal EOF frame has nonzero metadata")
            if offset != len(data):
                raise RuntimeError("task-storage stream has bytes after terminal EOF")
            return records
        if kind != TASK_STORAGE_RECORD:
            raise RuntimeError(f"task-storage frame {len(records)} has invalid kind={kind}")
        if len(records) >= max_records:
            raise RuntimeError(f"task-storage record bound exceeded: {max_records}")
        item = expected.get(map_id)
        if item is None:
            raise RuntimeError(f"task-storage frame names unexpected map id={map_id}")
        if value_len != item["bytes_value"]:
            raise RuntimeError(
                f"task-storage map id={map_id} name={item['name']} value length "
                f"{value_len} != {item['bytes_value']}"
            )
        if not pid or not tid:
            raise RuntimeError(
                f"task-storage map id={map_id} name={item['name']} has zero task identity"
            )
        end = offset + value_len
        if end > len(data):
            raise RuntimeError(
                f"task-storage map id={map_id} name={item['name']} value is truncated"
            )
        identity = (map_id, pid, tid)
        if identity in identities:
            raise RuntimeError(
                f"duplicate task-storage record for map id={map_id} pid={pid} tid={tid}"
            )
        identities.add(identity)
        value_bytes += value_len
        if value_bytes > max_bytes:
            raise RuntimeError(f"task-storage byte bound exceeded: {value_bytes} > {max_bytes}")
        records.append({
            "map_id": map_id, "pid": pid, "tid": tid, "value": data[offset:end],
        })
        offset = end


def snapshot_uint(value, bits=64, *, positive=False):
    return type(value) is int and (1 if positive else 0) <= value < (1 << bits)


def stopped_roster(rows, *, expected=False):
    """Validate bounded physical identities; generation is /proc starttime ticks.

    Only a confirmed group stop (T), not a ptrace stop (t), qualifies. The
    coordinator must prevent exec/clone/exit over both roster samples.
    """
    if not isinstance(rows, list) or not 0 < len(rows) <= TASK_STORAGE_MAX_RECORDS:
        raise RuntimeError("stopped roster: missing, empty or oversized task list")
    result = {}
    fields = {"pid", "tid", "generation"} | (
        {"cookie", "owner", "root"} if expected else {"state"})
    for row in rows:
        if (not isinstance(row, dict) or set(row) != fields
                or not snapshot_uint(row.get("pid"), 32, positive=True)
                or not snapshot_uint(row.get("tid"), 32, positive=True)
                or not snapshot_uint(row.get("generation"), positive=True)):
            raise RuntimeError("stopped roster: malformed task identity or fields")
        if row["tid"] in result:
            raise RuntimeError(f"stopped roster: duplicate or reused tid={row['tid']}")
        if expected:
            if any(type(row[key]) is not bool for key in ("cookie", "owner", "root")):
                raise RuntimeError("stopped roster: malformed population expectation")
            if row["cookie"] and row["pid"] != row["tid"]:
                raise RuntimeError("stopped roster: TASK_COOKIE requires a leader")
        elif row["state"] != "T":
            raise RuntimeError(f"stopped roster: unconfirmed group stop tid={row['tid']}")
        result[row["tid"]] = row
    if any(row["pid"] not in result or result[row["pid"]]["pid"] != row["pid"]
           for row in result.values()):
        raise RuntimeError("stopped roster: missing group leader")
    return result


def snapshot_map_metadata(item):
    if (not isinstance(item, dict)
            or not snapshot_uint(item.get("id"), 32, positive=True)
            or any(not snapshot_uint(item.get(key), 32) for key in (
                "bytes_key", "bytes_value", "max_entries", "map_flags"))):
        raise RuntimeError("stopped map: invalid numeric metadata")
    name = item.get("name")
    map_type = item.get("type")
    if type(name) is not str or re.fullmatch(r"[A-Z0-9_]{1,32}", name) is None:
        raise RuntimeError("stopped map: invalid textual metadata")
    if type(map_type) is not str or map_type not in SNAPSHOT_MAP_ORACLES:
        raise RuntimeError("stopped map: invalid textual metadata")
    if item.get("oracle") != SNAPSHOT_MAP_ORACLES[map_type]:
        raise RuntimeError("stopped map: invalid textual metadata")


def reconcile_task_storage(maps, records, *, expected, before, after, controls,
                           instance_gen, lane, small_state=False):
    """Pure population check after bounded framing/EOF validation.

    V1 frames contain pid/tid, not generation. Bind them to identical stopped
    before/after rosters here, and return generation-bearing identities in raw
    surface order for the three identity maps' receipts. PROC_EPOCH is an
    independently sampled global continuity control: validate its iterator
    leaders/duplicates and every value without looking up foreign generations.
    Return no control identities. This function neither acquires nor publishes
    evidence and does not establish pidfd custody; the coordinator owns that.
    Controls are exact map metadata plus complete raw single-cell values.
    """
    roster = stopped_roster(expected, expected=True)
    def identity(row):
        return row["pid"], row["tid"], row["generation"]

    wanted_roster = {identity(row) for row in roster.values()}
    for sample in (before, after):
        if {identity(row) for row in stopped_roster(sample).values()} != wanted_roster:
            raise RuntimeError("stopped roster: expected/before/after identity mismatch")
    if lane not in ("external", "owned-root") or type(small_state) is not bool:
        raise RuntimeError("stopped roster: invalid lane or state-map configuration")
    roots = {identity(row) for row in roster.values() if row["root"]}
    if (lane == "external" and roots) or (lane == "owned-root" and not roots):
        raise RuntimeError("stopped roster: root expectations contradict lane")
    if not isinstance(maps, list) or len(maps) != len(TASK_STORAGE_NAMES):
        raise RuntimeError("stopped map: invalid task-storage inventory")
    for item in maps:
        snapshot_map_metadata(item)
    ordered = task_storage_specs(maps)
    if [item["name"] for item in ordered] != list(TASK_STORAGE_NAMES):
        raise RuntimeError("stopped map: invalid task-storage inventory")
    by_id = {item["id"]: item for item in ordered}
    if any(not snapshot_uint(map_id, 32, positive=True) for map_id in by_id):
        raise RuntimeError("stopped map: invalid task-storage map identity")
    if not isinstance(records, list) or len(records) > TASK_STORAGE_MAX_RECORDS:
        raise RuntimeError("stopped map: missing or oversized record population")
    seen = {item["name"]: set() for item in ordered}
    bound = {name: [] for name in TASK_STORAGE_QUALIFICATION_NAMES}
    idle = set()
    total = 0
    for record in records:
        if (not isinstance(record, dict)
                or not snapshot_uint(record.get("map_id"), 32, positive=True)
                or record["map_id"] not in by_id):
            raise RuntimeError("stopped map: unexpected record map identity")
        item = by_id[record["map_id"]]
        context = f"stopped map id={item['id']} name={item['name']}"
        if (not snapshot_uint(record.get("pid"), 32, positive=True)
                or not snapshot_uint(record.get("tid"), 32, positive=True)):
            raise RuntimeError(f"{context}: invalid task identity")
        if item["name"] == "PROC_EPOCH":
            if record["pid"] != record["tid"]:
                raise RuntimeError(f"{context}: record on a non-leader")
            key = (record["pid"], record["tid"])
            if key in seen["PROC_EPOCH"]:
                raise RuntimeError(f"{context}: duplicate control identity")
        else:
            task = roster.get(record["tid"])
            if task is None or task["pid"] != record["pid"]:
                raise TaskStoragePopulationError(
                    item["name"], "outside-roster" if task is None else "wrong-group",
                    record["pid"] == record["tid"],
                )
            if "generation" in record and (
                    not snapshot_uint(record["generation"], positive=True)
                    or record["generation"] != task["generation"]):
                raise RuntimeError(f"{context}: reused identity tid={record['tid']}")
            key = identity(task)
            # An idle owner must not shadow its own leased cookie/affiliation.
            if key in seen[item["name"]] or (item["name"] == "THREAD_OWNER" and key in idle):
                raise RuntimeError(f"{context}: duplicate identity tid={record['tid']}")
        if type(record.get("value")) is not bytes or len(record["value"]) != item["bytes_value"]:
            raise RuntimeError(f"{context}: invalid value length")
        total += len(record["value"])
        if total > TASK_STORAGE_MAX_BYTES:
            raise RuntimeError("stopped map: aggregate value byte bound exceeded")
        if item["name"] == "PROC_EPOCH":
            seen["PROC_EPOCH"].add(key)
            continue
        if item["name"] == "THREAD_OWNER" and idle_owner_value(record["value"]):
            # Retained idle storage of an in-process roster task: no lease,
            # so it joins neither the leased population nor its binding.
            idle.add(key)
            continue
        seen[item["name"]].add(key)
        bound[item["name"]].append({k: task[k] for k in ("pid", "tid", "generation")})
    # The global control sample is optional, never a workload population positive.
    for name, flag in (("TASK_COOKIE", "cookie"), ("THREAD_OWNER", "owner"),
                       ("ROOT_AFFILIATION", "root")):
        required = {identity(row) for row in roster.values() if row[flag]}
        if seen[name] != required or (name == "THREAD_OWNER" and idle & required):
            item = next(item for item in ordered if item["name"] == name)
            raise RuntimeError(f"stopped map id={item['id']} name={name}: population identity mismatch")

    control_sizes = {"COOKIE_CTL": 40, "OWNER_CTL": 56, "ROOT_CTL": 64}
    if not isinstance(controls, dict) or set(controls) != set(control_sizes):
        raise RuntimeError("stopped control maps: missing exact COOKIE_CTL/OWNER_CTL/ROOT_CTL")
    words = {}
    ids = set(by_id)
    for name, size in control_sizes.items():
        cell = controls[name]
        context = f"stopped control map name={name}"
        if (not isinstance(cell, dict)
                or not snapshot_uint(cell.get("id"), 32, positive=True)
                or cell["id"] in ids):
            raise RuntimeError(f"{context}: invalid map identity")
        snapshot_map_metadata(cell)
        ids.add(cell["id"])
        context += f" id={cell['id']}"
        if (tuple(cell.get(key) for key in ("type", "bytes_key", "bytes_value", "max_entries", "map_flags"))
                != ("array", 4, size, 1, 0)
                or type(cell.get("value")) is not bytes or len(cell["value"]) != size):
            raise RuntimeError(f"{context}: malformed metadata or value")
        values = struct.unpack("<" + "Q" * (size // 8), cell["value"])
        words[name] = values
        if name == "COOKIE_CTL":
            healthy = values[0] == 262144 and values[1] <= 262144 and not any(values[2:])
        elif name == "OWNER_CTL":
            limit = 65 if small_state else 16448
            healthy = values[0] == limit and values[1] == len(seen["THREAD_OWNER"]) <= limit and not any(values[2:])
        else:
            limit = 3 if small_state else 16384
            healthy = values[0] == len(roots) <= limit and not any(values[1:])
        if not healthy:
            raise RuntimeError(f"{context}: unhealthy or inconsistent control")
    attach_generation = instance_attach_generation(instance_gen, forbidden_ids=ids)
    tickets = set()
    for record in records:
        item = by_id[record["map_id"]]
        name = item["name"]
        raw = record["value"]
        if name == "THREAD_OWNER" and idle_owner_value(raw):
            continue
        context = f"stopped map id={item['id']} name={name} tid={record['tid']}"
        if name == "TASK_COOKIE":
            ticket, = struct.unpack("<Q", raw)
            if not 0 < ticket <= words["COOKIE_CTL"][1] or ticket in tickets:
                raise RuntimeError(f"{context}: value contradicts COOKIE_CTL allocation history")
            tickets.add(ticket)
        elif name == "ROOT_AFFILIATION":
            if struct.unpack("<Q", raw)[0] != 1:
                raise RuntimeError(f"{context}: invalid affiliation value")
        elif name == "PROC_EPOCH":
            if not proc_epoch_value_valid(raw, attach_generation):
                raise RuntimeError(f"{context}: invalid mutation record value")
        else:
            original, = struct.unpack_from("<Q", raw)
            cookies = struct.unpack_from("<64Q", raw, 8)
            occupied, domains, starts, flags = struct.unpack_from("<QQII", raw, 520)
            if original != (record["pid"] << 32) | record["tid"]:
                raise RuntimeError(f"{context}: value ownership identity mismatch")
            if (flags != 1 or starts > 512 or domains & ~occupied
                    or starts == occupied == 0):
                raise RuntimeError(f"{context}: invalid production tail value")
            directory = set()
            for index, cookie in enumerate(cookies):
                bit = 1 << index
                if not occupied & bit:
                    if cookie:
                        raise RuntimeError(f"{context}: unoccupied directory value")
                else:
                    key = (cookie, bool(domains & bit))
                    if key in directory:
                        raise RuntimeError(f"{context}: duplicate directory value")
                    directory.add(key)
    return bound


def publish_task_storage_surfaces(out_dir, label, maps, records):
    values = {item["id"]: bytearray() for item in maps}
    for record in records:
        values[record["map_id"]].extend(record["value"])
    suffix = f"_{label}" if label else ""
    paths = {}
    created = []
    try:
        for item in maps:
            path = out_dir / f"mapdump_{item['name']}{suffix}.bin"
            write_binary_receipt(path, values[item["id"]])
            created.append(path)
            paths[item["name"]] = str(path)
    except BaseException:
        for path in created:
            try:
                path.unlink()
            except OSError:
                pass
        raise
    return paths


def self_test():
    assert map_ids_from_fdinfo(["pos:\t0\nmap_id:\t17\n", "map_id: 4\n", "map_id: 17\n"]) == [4, 17]
    assert one([{"id": 4}]) == {"id": 4}
    try:
        one([])
    except RuntimeError:
        pass
    else:
        raise AssertionError("empty bpftool result was accepted")
    try:
        checked_json(["bpftool"], 1, "[]", "map disappeared", require_list=True)
    except RuntimeError:
        pass
    else:
        raise AssertionError("nonzero bpftool result with valid JSON was accepted")
    print("nonzero valid JSON rejected: OK")
    try:
        checked_json(["bpftool"], 0, "{}", "", require_list=True)
    except RuntimeError:
        pass
    else:
        raise AssertionError("non-list ordinary map dump was accepted")
    print("ordinary dump list validation: OK")
    # `bpftool map dump` cannot read a ringbuf — it exits 244 with empty stderr —
    # so every ringbuf this observer owns must route to the mmap oracle. The
    # mutation lane is the real Slice 1b-2 inventory: two ringbufs, only one of
    # them named EVENTS. Dispatching on the name dumps DISCOVERY and dies.
    inventory = [
        {"name": "EVENTS", "type": "ringbuf"},
        {"name": "DISCOVERY", "type": "ringbuf"},
        {"name": "START", "type": "hash"},
        {"name": "COUNTERS", "type": "percpu_array"},
        {"name": "CGROUP_FILTER", "type": "cgroup_array"},
        {"name": "TASK_COOKIE", "type": "task_storage"},
        {"name": "THREAD_OWNER", "type": "task_storage"},
        {"name": "ROOT_AFFILIATION", "type": "task_storage"},
        {"name": "PROC_EPOCH", "type": "task_storage"},
    ]
    assert [map_oracle(item) for item in inventory] == [
        "mmap", "mmap", "dump", "dump", "refused-lookup",
        "task-storage", "task-storage", "task-storage", "task-storage"
    ], [
        map_oracle(item) for item in inventory
    ]
    print("every owned ringbuf routes to the mmap oracle: OK")
    try:
        map_oracle({"name": "EVENTS", "type": "hash"})
    except RuntimeError:
        pass
    else:
        raise AssertionError("EVENTS built as a non-ringbuf was accepted")
    print("EVENTS ringbuf build guard: OK")
    def epoch(slots=(), epochs=(), flags=0, exec_gen=0, marker=0):
        cells = list(slots) + [0] * (PROC_EPOCH_RECORD_SLOTS - len(slots))
        counts = list(epochs) + [0] * (PROC_EPOCH_RECORD_SLOTS - len(epochs))
        return PROC_EPOCH_RECORD.pack(*cells, *counts, flags, exec_gen, marker)
    for value in (epoch(), epoch((), (), PROC_EPOCH_OBSERVER), epoch((3,), (7,)),
                  epoch((1024, 1), (1, 0), PROC_EPOCH_SHARED_MM, 9),
                  epoch(range(1, 9), (1,) * 8, PROC_EPOCH_OVERFLOW | PROC_EPOCH_LOCAL_FAULT)):
        assert proc_epoch_value_valid(value, 9)
    for value in (epoch(marker=1), epoch((), (), 0, 3, (7 << 2) | 2), epoch((), (), 0, 9, 2)):
        assert proc_epoch_value_valid(value, 9)
    for label, value in (
        ("file slot beyond the watched table", epoch((1025,), (1,))),
        ("duplicate file slot", epoch((3, 3), (1, 1))),
        ("gap before an occupied cell", epoch((0, 3), (0, 1))),
        ("epoch on an unclaimed cell", epoch((3,), (1, 1))),
        ("unknown record flag", epoch((3,), (1,), 1 << 5)),
        ("stamp-only flag", epoch((3,), (1,), 1 << 0)),
        ("overflow with a free cell", epoch((3,), (1,), PROC_EPOCH_OVERFLOW)),
        ("truncated record", epoch()[:-8]),
        ("marker low bits 11", epoch(marker=3)),
        ("marker high bits with low bits 00", epoch(marker=4)),
        ("marker DIRTY with high bits", epoch(marker=5)),
        ("READY without a published generation", epoch((), (), 0, 0, (7 << 2) | 2)),
        ("READY past the sampled generation", epoch((), (), 0, 10, (7 << 2) | 2)),
    ):
        assert not proc_epoch_value_valid(value, 9), label
    print("PROC_EPOCH record shape validation: OK")
    with tempfile.TemporaryDirectory() as tmp:
        fresh = os.path.join(tmp, "fresh.json")
        write_receipt(fresh, "{}\n")
        assert open(fresh).read() == "{}\n"
        assert oct(os.stat(fresh).st_mode & 0o777) == "0o600", oct(
            os.stat(fresh).st_mode & 0o777
        )
        print("receipt fresh write is 0600: OK")

        victim = os.path.join(tmp, "victim.json")
        open(victim, "w").write("precious")
        link = os.path.join(tmp, "link.json")
        os.symlink(victim, link)
        try:
            write_receipt(link, "{}\n")
        except (OSError, RuntimeError):
            pass
        else:
            raise AssertionError("receipt followed a planted symlink")
        assert open(victim).read() == "precious", "planted symlink target was clobbered"
        print("receipt refuses a planted symlink: OK")

        hard_victim = os.path.join(tmp, "hard-victim.json")
        open(hard_victim, "w").write("precious")
        hard = os.path.join(tmp, "hard.json")
        os.link(hard_victim, hard)
        write_receipt(hard, "{}\n")
        assert open(hard_victim).read() == "precious", "planted hardlink was followed"
        assert open(hard).read() == "{}\n"
        print("receipt breaks a planted hardlink: OK")

        rerun = os.path.join(tmp, "rerun.json")
        write_receipt(rerun, "stale\n")
        write_receipt(rerun, "fresh\n")
        assert open(rerun).read() == "fresh\n"
        assert oct(os.stat(rerun).st_mode & 0o777) == "0o600"
        print("receipt re-run overwrites a stale receipt: OK")

    def reject(label, thunk):
        try:
            thunk()
        except RuntimeError:
            return
        raise AssertionError(f"{label} was accepted")

    # The dispatcher and the validation table are now one table, so a row can
    # never claim an oracle its type does not have -- in either direction.
    filter_map = {"id": 7, "name": "CGROUP_FILTER", "type": "cgroup_array",
                  "bytes_key": 4, "bytes_value": 4, "max_entries": 1, "map_flags": 0,
                  "oracle": "refused-lookup"}
    snapshot_map_metadata(filter_map)
    reject("cgroup_array claiming a dump",
           lambda: snapshot_map_metadata({**filter_map, "oracle": "dump"}))
    reject("hash claiming a refused lookup",
           lambda: snapshot_map_metadata({**filter_map, "type": "hash", "oracle": "refused-lookup"}))
    # An empty list is what `bpftool map dump` on an unreadable map would have
    # to be believed as. It is not a dump of anything, so it is not one here.
    reject("cgroup_array normalized as an empty dump",
           lambda: normalize_map_dump([], filter_map))
    print("a cgroup_array is never dumpable, even empty: OK")

    # The positive control both ways: raw probe bytes canonicalize, and the
    # retained receipt replays to exactly the bytes that were retained.
    refusal = [{"key": ["0x00", "0x00", "0x00", "0x00"], "errno": ENOTSUPP}]
    assert normalize_refused_lookup([{"key": [0, 0, 0, 0], "errno": ENOTSUPP}],
                                    filter_map) == refusal
    assert normalize_refused_lookup(refusal, filter_map) == refusal
    for label, cells in (
        # Zeroes nobody read, with or without the refusal kept beside them.
        ("fabricated value cell", [{"key": [0] * 4, "value": [0] * 4}]),
        ("refusal carrying a value", [{"key": [0] * 4, "errno": ENOTSUPP, "value": [0] * 4}]),
        ("refusal carrying per-CPU values", [{"key": [0] * 4, "values": [{"cpu": 0, "value": [0] * 4}]}]),
        # A readable map is a different map: 0 returned a value, ENOENT says
        # the lookup is supported and the slot is empty.
        ("value returned instead of a refusal", [{"key": [0] * 4, "errno": 0}]),
        ("supported lookup of an empty slot", [{"key": [0] * 4, "errno": 2}]),
        ("errno as text", [{"key": [0] * 4, "errno": "524"}]),
        ("errno as a boolean", [{"key": [0] * 4, "errno": True}]),
        ("no refusal at all", []),
        ("duplicate key", [{"key": [0] * 4, "errno": ENOTSUPP}] * 2),
        ("key beyond max_entries", [{"key": [1, 0, 0, 0], "errno": ENOTSUPP}]),
        ("more cells than keys",
         [{"key": [0] * 4, "errno": ENOTSUPP}, {"key": [1, 0, 0, 0], "errno": ENOTSUPP}]),
        ("key of the wrong width", [{"key": [0] * 8, "errno": ENOTSUPP}]),
    ):
        reject(label, lambda cells=cells: normalize_refused_lookup(cells, filter_map))
    reject("refusal claiming a dumpable map",
           lambda: normalize_refused_lookup(refusal, {**filter_map, "type": "hash", "oracle": "dump"}))
    print("a refused lookup records the kernel errno and never a value: OK")
    print("dump-owned-bpf-maps self-test: OK")


def dump_one_map(item, out_dir, *, possible_cpus, acquire=None):
    """Acquire one map dump under its exact geometry bound.

    The raw dump streams to a private temp file in bounded chunks (the
    temp is unlinked on the way out); the returned entries are
    normalized from the parsed file. `acquire` is injectable so tests
    can capture the exact bound passed at this seam (None resolves to
    run_json_to_file at call time so module patching keeps working).
    """
    if acquire is None:
        acquire = run_json_to_file
    bound = map_dump_acquisition_bound(item, possible_cpus=possible_cpus)
    with _raw_sink(out_dir, item["name"]) as sink:
        entries = acquire(
            ["bpftool", "-j", "map", "dump", "id", str(item["id"])],
            sink, require_list=True, map_identity=item, max_bytes=bound,
        )
    return normalize_map_dump(entries, item, possible_cpus=possible_cpus)


def poll_start_entries(start, out_dir, *, min_start, deadline_s=8,
                       acquire=None, sleep=time.sleep,
                       monotonic=time.monotonic):
    """Poll the START map until min_start entries, under its exact bound.

    START is pinned hash, so no possible-CPU set is needed. Returns the
    normalized entries of the first dump reaching min_start.
    """
    if acquire is None:
        acquire = run_json_to_file
    deadline = monotonic() + deadline_s
    while True:
        entries = dump_one_map(start, out_dir, possible_cpus=None,
                               acquire=acquire)
        if len(entries) >= min_start:
            return entries
        if monotonic() >= deadline:
            raise RuntimeError(
                f"START map id={start['id']} name=START type={start.get('type')} "
                f"never reached {min_start} live entries; "
                f"last dump had {len(entries)}"
            )
        sleep(0.05)


def main():
    if sys.argv[1:] == ["--self-test"]:
        self_test()
        return
    if sys.argv[1:] == ["--refusal-probe"]:
        refusal_probe()
        return
    if len(sys.argv) != 8:
        raise SystemExit(
            f"usage: {sys.argv[0]} OBSERVER_PID OUT_DIR LABEL MIN_START_ENTRIES "
            "EXPECTED_START_MAX TASK_STORAGE_READER TASK_STORAGE_OBJECT"
        )

    pid = int(sys.argv[1])
    out_dir = Path(sys.argv[2])
    label = sys.argv[3]
    min_start = int(sys.argv[4])
    expected_start_max = int(sys.argv[5])
    reader = Path(sys.argv[6])
    obj = Path(sys.argv[7])
    if not reader.is_absolute() or not obj.is_absolute():
        raise RuntimeError("task-storage reader and object paths must be absolute")
    if not reader.is_file() or not os.access(reader, os.X_OK):
        raise RuntimeError(f"task-storage reader is not an executable file: {reader}")
    if not obj.is_file():
        raise RuntimeError(f"task-storage object is not a file: {obj}")
    out_dir.mkdir(parents=True, exist_ok=True)

    texts = []
    for path in glob.glob(f"/proc/{pid}/fdinfo/*"):
        try:
            texts.append(Path(path).read_text())
        except OSError:
            continue
    ids = map_ids_from_fdinfo(texts)
    if not ids:
        raise RuntimeError(f"observer pid {pid} owns no readable BPF map fds")

    maps = []
    for map_id in ids:
        info = normalize_map_metadata(
            one(run_json(["bpftool", "-j", "map", "show", "id", str(map_id)],
                         max_bytes=_MAP_SHOW_JSON_BOUND)),
            map_id,
        )
        maps.append(info)
    names = [item.get("name") for item in maps]
    if len(names) != len(set(names)):
        raise RuntimeError(f"observer pid {pid} owns duplicate map names: {names}")

    starts = [item for item in maps if item.get("name") == "START"]
    if len(starts) != 1:
        raise RuntimeError(f"expected exactly one observer-owned START map, got {starts}")
    start = starts[0]
    if start.get("type") != "hash" or start.get("max_entries") != expected_start_max:
        raise RuntimeError(
            f"unexpected START map id={start['id']} name=START definition: "
            f"type={start.get('type')!r} "
            f"max_entries={start.get('max_entries')!r}, expected hash/{expected_start_max}"
        )

    if min_start:
        poll_start_entries(start, out_dir, min_start=min_start)

    suffix = f"_{label}" if label else ""
    manifest = []
    task_records = []
    possible_cpus = possible_cpu_ids() if any(
        item["type"] in ("percpu_hash", "percpu_array") for item in maps) else None
    for item in maps:
        name = item["name"]
        record = {
            "id": item["id"],
            "name": name,
            "type": item.get("type"),
            "key_size": item.get("bytes_key"),
            "value_size": item.get("bytes_value"),
            "max_entries": item.get("max_entries"),
            "map_flags": item.get("map_flags"),
            "oracle": map_oracle(item),
        }
        if record["oracle"] == "task-storage":
            task_records.append((item, record))
        if record["oracle"] == "dump":
            output = out_dir / f"mapdump_{name}{suffix}.json"
            dumped = dump_one_map(item, out_dir, possible_cpus=possible_cpus)
            write_receipt(output, json.dumps(dumped, separators=(",", ":")) + "\n")
            record["file"] = str(output)
        elif record["oracle"] == "refused-lookup":
            output = out_dir / f"mapdump_{name}{suffix}.json"
            refused = normalize_refused_lookup(probe_refused_lookup(item), item)
            write_receipt(output, json.dumps(refused, separators=(",", ":")) + "\n")
            record["file"] = str(output)
        manifest.append(record)

    if task_records:
        task_maps = task_storage_specs([item for item, _record in task_records])
        framed = run_task_storage_reader(
            reader, obj, pid, task_maps,
            timeout_seconds=TASK_STORAGE_TIMEOUT_SECONDS,
            max_records=TASK_STORAGE_MAX_RECORDS,
            max_bytes=TASK_STORAGE_MAX_BYTES,
        )
        parsed = parse_task_storage_frames(
            framed, task_maps, max_records=TASK_STORAGE_MAX_RECORDS,
            max_bytes=TASK_STORAGE_MAX_BYTES,
        )
        surfaces = publish_task_storage_surfaces(out_dir, label, task_maps, parsed)
        for _item, record in task_records:
            record["file"] = surfaces[record["name"]]

    manifest_path = out_dir / f"mapdump_manifest{suffix}.json"
    write_receipt(manifest_path, json.dumps(manifest, indent=2) + "\n")
    print(
        f"observer pid {pid}: dumped {len(manifest)} owned maps; "
        f"START id={start['id']} max_entries={start['max_entries']}"
    )


if __name__ == "__main__":
    raise SystemExit(guarded_main(main))
