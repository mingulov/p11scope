#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""What REALLY happened: count PKCS#11 calls without p11scope.

A plain kernel trace probe (entry and return) sits on every function a
provider offers; scripts/fixtures/truth-tables.c asks the provider where
they are. Only time, process, thread and probe are recorded: the probes
fetch no argument and no memory.

  record-truth.py run [-o FILE] --provider P... -- COMMAND...
  record-truth.py start --owner PID PROVIDER...     prints the run folder
  record-truth.py stop RUNFOLDER [-o FILE]

FILE gets one line per call: "<CLOCK_MONOTONIC ns> <pid> <file the function
is in> <offset> <depth>". depth is the number of calls already open in that
thread in the same file: 0 = called from outside, 1 or more = the provider
called itself. Calls entered before all probes were set are left out. Before
the calls stand one "probed <file> <places>" line per probed file, so that a
file with no line is known not to be counted (a second copy of a library), and
"prefix <provider> <major> <minor>" for a table newer than truth-tables.c.

The answer is exact or it is refused (exit 3, no FILE): a lost event, a
probe whose hit count differs from the events written, a missing return or a
function no probe can be set on all refuse it.

Needs "sudo -n" (only for the part that talks to tracefs) and gcc, or
P11SCOPE_TRUTH_TABLES=<built truth-tables> where nothing may be built.
"""

import argparse
import collections
import json
import os
import re
import secrets
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SCRIPT = Path(__file__).resolve()
TRACEFS = "/sys/kernel/tracing"

# Everything this script creates in tracefs carries these names, and it
# removes nothing that does not: the group (and trace instance) name holds the
# owner's process number and start time, the events a random tag.
GROUP_RE = re.compile(r"p11truth_([0-9]+)_([0-9]+)_[0-9a-f]{8}")
EVENT_RE = re.compile(r"p11[er]_[0-9a-f]{8}_[0-9]+")

EXIT_REFUSED = 3

# Judging holds every event in memory, about 200 bytes each.
MAX_EVENTS = 10_000_000


class Refused(Exception):
    """The true number is not known."""


def say(text):
    print(f"truth: {text}", file=sys.stderr, flush=True)


# --- places ---------------------------------------------------------------


class Place:
    """One probed spot: an offset in a file."""

    def __init__(self, path, offset, key):
        self.path = path
        self.offset = offset
        self.file = key  # (dev, ino)
        self.names = []
        self.providers = []

    @property
    def name(self):
        return "|".join(sorted(self.names))


def parse_places(text, providers, identity=None):
    """The dumper's lines to the distinct places; refuses what has no probe."""
    identity = identity or file_identity
    places = {}
    problems, notes = [], []
    for line in text.splitlines():
        fields = line.split("\t")
        if fields[0] == "place" and len(fields) == 5:
            _, number, name, offset, path = fields
            if any(c.isspace() for c in path):
                problems.append(f"{name}: white space in the path {path!r}")
                continue
            key = (identity(path), int(offset, 16))
            place = places.get(key)
            if place is None:
                place = places[key] = Place(path, key[1], key[0])
            if name not in place.names:
                place.names.append(name)
            provider = providers[int(number)]
            if provider not in place.providers:
                place.providers.append(provider)
        elif fields[0] == "unprobeable" and len(fields) == 4:
            problems.append(f"{providers[int(fields[1])]}: {fields[2]}: {fields[3]}")
        elif fields[0] == "prefix" and len(fields) == 3:
            notes.append(
                f"{providers[int(fields[1])]}: a table of version {fields[2]}; only the known functions are probed"
            )
        else:
            problems.append(f"unknown line from truth-tables: {line!r}")
    if problems:
        raise Refused("not every function can be probed: " + "; ".join(problems[:8]))
    if not places:
        raise Refused("no function found")
    return list(places.values()), notes


def prefix_tables(text, providers):
    """(provider, major, minor) of each table only the known part is probed of."""
    found = []
    for line in text.splitlines():
        fields = line.split("\t")
        if fields[0] == "prefix" and len(fields) == 3:
            major, _, minor = fields[2].partition(".")
            found.append((providers[int(fields[1])], int(major), int(minor)))
    return found


def file_identity(path):
    found = os.stat(path)
    return (found.st_dev, found.st_ino)


def file_state(path):
    """Which file it is and whether it was written; None if it is gone."""
    try:
        found = os.stat(path)
    except OSError:
        return None
    # ctime too: a copy that keeps the old mtime still gets a new one.
    return [found.st_dev, found.st_ino, found.st_size, found.st_mtime_ns, found.st_ctime_ns]


def check_files(before):
    """A replaced file has no probes, a rewritten one has them in the wrong
    spots: calls could go unseen either way."""
    changed = [path for path, state in before.items() if file_state(path) != state]
    if changed:
        raise Refused(f"provider files changed during the count: {' '.join(changed)}")


def dump_places(providers, rundir):
    tool = os.environ.get("P11SCOPE_TRUTH_TABLES")
    if not tool:
        tool = str(rundir / "truth-tables")
        source = SCRIPT.parent / "fixtures" / "truth-tables.c"
        subprocess.run(["gcc", "-O2", "-o", tool, str(source), "-ldl"], check=True)
    # As the user, never as root: this loads the providers. A provider may
    # need libraries that lie beside it (Firefox's softokn does).
    beside = list(dict.fromkeys(os.path.dirname(p) for p in providers))
    if os.environ.get("LD_LIBRARY_PATH"):
        beside.insert(0, os.environ["LD_LIBRARY_PATH"])
    done = subprocess.run(
        [tool, *providers], capture_output=True, text=True, timeout=60, check=False,
        env=dict(os.environ, LD_LIBRARY_PATH=":".join(beside)),
    )
    if done.returncode != 0:
        raise Refused(f"truth-tables failed ({done.returncode}): {done.stderr.strip()[:500]}")
    places, notes = parse_places(done.stdout, providers)
    return places, notes, prefix_tables(done.stdout, providers)


# --- tracefs names (pure) -------------------------------------------------


def make_group(pid, start):
    return f"p11truth_{pid}_{start}_{secrets.token_hex(4)}"


def event_names(group, count):
    """(entry names, return names), one pair per place."""
    tag = group.rsplit("_", 1)[1]
    return (
        [f"p11e_{tag}_{i}" for i in range(count)],
        [f"p11r_{tag}_{i}" for i in range(count)],
    )


def probe_line(kind, group, event, path, offset):
    return f"{kind}:{group}/{event} {path}:0x{offset:x}\n"


def removal_line(group, event):
    """Refuses any name this script did not make."""
    if not GROUP_RE.fullmatch(group) or not EVENT_RE.fullmatch(event):
        raise ValueError(f"not a name of this script: {group}/{event}")
    return f"-:{group}/{event}\n"


def leftovers(instances, uprobe_events, alive):
    """Groups of earlier runs whose owner is gone.

    Returns {group: (has_instance, [events])} for stale groups and the list of
    groups that belong to a run still alive. Other people's names never match.
    """
    found = collections.defaultdict(lambda: [False, []])
    for name in instances:
        if GROUP_RE.fullmatch(name):
            found[name][0] = True
    for line in uprobe_events.splitlines():
        match = re.match(r"[pr][0-9]*:([^/\s]+)/(\S+)\s", line)
        if match and GROUP_RE.fullmatch(match[1]) and EVENT_RE.fullmatch(match[2]):
            found[match[1]][1].append(match[2])
    stale, running = {}, []
    for group, (has_instance, events) in found.items():
        owner = GROUP_RE.fullmatch(group)
        if alive(int(owner[1]), int(owner[2])):
            running.append(group)
        else:
            stale[group] = (has_instance, events)
    return stale, running


def start_time(pid):
    """Start time of a live process, None if it is gone or a zombie."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as stat:
            fields = stat.read().rsplit(b")", 1)[1].split()
    except OSError:
        return None
    return None if fields[0] in (b"Z", b"X") else int(fields[19])


def alive(pid, start):
    return start_time(pid) == start


# --- the root side --------------------------------------------------------


def append_line(path, line):
    """One write at the end. uprobe_events opened without O_APPEND would be
    emptied: every probe on the machine."""
    fd = os.open(path, os.O_WRONLY | os.O_APPEND)
    try:
        os.write(fd, line.encode())
    finally:
        os.close(fd)


def write_value(path, value):
    fd = os.open(path, os.O_WRONLY)
    try:
        os.write(fd, value.encode())
    finally:
        os.close(fd)


def read_text(path):
    with open(path, encoding="utf-8", errors="replace") as source:
        return source.read()


def remove_group(tracefs, group, has_instance, events):
    """Removes one group of ours: disable, drop the instance, drop the events.
    Returns what could not be done."""
    if not GROUP_RE.fullmatch(group):
        raise ValueError(f"not a name of this script: {group}")
    errors = []
    instance = f"{tracefs}/instances/{group}"
    if has_instance:
        # Entry probes first ("p11e" sorts before "p11r").
        for event in sorted(events):
            try:
                write_value(f"{instance}/events/{group}/{event}/enable", "0")
            except OSError as error:
                errors.append(f"disable {event}: {error}")
        error = retry(lambda: os.rmdir(instance))
        if error:
            errors.append(f"instance {group}: {error}")
    for event in events:
        line = removal_line(group, event)
        error = retry(lambda: append_line(f"{tracefs}/uprobe_events", line))
        if error:
            errors.append(f"probe {group}/{event}: {error}")
    return errors


def retry(action, seconds=5.0):
    deadline = time.monotonic() + seconds
    while True:
        try:
            action()
            return None
        except FileNotFoundError:
            return None
        except OSError as error:
            if time.monotonic() > deadline:
                return str(error)
            time.sleep(0.05)


TRACE_LINE = re.compile(
    r"\s*(?:.*)-(\d+)\s+\(\s*(\d+|-+)\)\s+\[\d+\]\s+\S+\s+(\d+)\.(\d{6}):\s+(p11[er]_[0-9a-f]{8}_\d+):\s.*"
)


def strip_trace_line(line, tgid_of):
    """A trace line to "us tgid tid event": the thread's name and the run-time
    addresses are not kept."""
    match = TRACE_LINE.fullmatch(line)
    if not match:
        return None
    tid = int(match[1])
    tgid = int(match[2]) if match[2].isdigit() else tgid_of(tid)
    if tgid is None:
        return None
    return f"{int(match[3]) * 1_000_000 + int(match[4])} {tgid} {tid} {match[5]}\n"


def proc_tgid(tid):
    try:
        for line in read_text(f"/proc/{tid}/status").splitlines():
            if line.startswith("Tgid:"):
                return int(line.split()[1])
    except OSError:
        pass
    return None


class Pipe:
    """trace_pipe read as it fills, so a long run needs no large buffer."""

    def __init__(self, path, out):
        self.fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        self.out = out
        self.rest = b""
        self.events = 0
        self.problems = []

    def read(self):
        """False when nothing was waiting."""
        try:
            chunk = os.read(self.fd, 1 << 16)
        except BlockingIOError:
            return False
        if not chunk:
            return False
        *lines, self.rest = (self.rest + chunk).split(b"\n")
        for raw in lines:
            line = raw.decode("utf-8", "replace")
            if not line or line.startswith("#"):
                continue
            kept = strip_trace_line(line, proc_tgid)
            if kept is None:
                if len(self.problems) < 5:
                    what = "events lost" if "LOST" in line else "a trace line without a known process"
                    self.problems.append(f"{what}: {line.strip()[-120:]!r}")
            else:
                self.out.write(kept)
                self.events += 1
        return True

    def close(self):
        if self.rest.strip():
            self.problems.append("the trace ended inside a line")
        os.close(self.fd)


def cpu_stats(instance):
    total = collections.Counter()
    for cpu in Path(instance, "per_cpu").iterdir():
        for line in read_text(cpu / "stats").splitlines():
            key, _, value = line.partition(":")
            if key in ("overrun", "commit overrun", "dropped events"):
                total[key] += int(value)
    return dict(total)


def profile_hits(text, events):
    """uprobe_profile: hits per probe since it was made, for our events."""
    hits = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) >= 3 and fields[-2] in events:
            hits[fields[-2]] = int(fields[-1])
    return hits


def create_for(path, uid, gid):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    os.fchown(fd, uid, gid)
    return os.fdopen(fd, "w", encoding="utf-8")


def helper(rundir, owner_pid, owner_start, buffer_kb, max_seconds, tracefs=TRACEFS):
    """Runs as root: sets the probes, copies the events out, removes it all."""
    rundir = Path(rundir)
    wanted = json.loads((rundir / "places.json").read_text())
    folder = os.stat(rundir)
    stop_signals = []
    for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT):
        signal.signal(number, lambda n, _: stop_signals.append(n))

    # Left-overs of an earlier run that died without cleaning up.
    stale, running = leftovers(
        os.listdir(f"{tracefs}/instances"), read_text(f"{tracefs}/uprobe_events"), alive
    )
    for group, (has_instance, events) in stale.items():
        say(f"removing left-over {group}: instance {has_instance}, {len(events)} probes")
        for error in remove_group(tracefs, group, has_instance, events):
            say(f"left-over not removed: {error}")
    for group in running:
        say(f"another run is active, left alone: {group}")

    group = make_group(os.getpid(), start_time(os.getpid()))
    instance = f"{tracefs}/instances/{group}"
    entries, returns = event_names(group, len(wanted))
    made, has_instance, pipe = [], False, None
    result = {"problems": [], "stats": {}, "hits": {}, "cleanup": []}
    out = create_for(rundir / "trace.txt", folder.st_uid, folder.st_gid)
    try:
        os.mkdir(instance)
        has_instance = True
        write_value(f"{instance}/trace_clock", "mono")
        write_value(f"{instance}/buffer_size_kb", str(buffer_kb))
        write_value(f"{instance}/options/record-tgid", "1")
        for kind, names in (("r", returns), ("p", entries)):
            for event, (path, offset) in zip(names, wanted):
                if not path.startswith("/") or any(c.isspace() for c in path):
                    raise ValueError(f"bad path {path!r}")
                line = probe_line(kind, group, event, path, int(offset))
                append_line(f"{tracefs}/uprobe_events", line)
                made.append(event)
        pipe = Pipe(f"{instance}/trace_pipe", out)
        # Returns first: every entry that is written has its return armed.
        for event in returns + entries:
            write_value(f"{instance}/events/{group}/{event}/enable", "1")
        result["ready_ns"] = time.monotonic_ns()
        create_for(rundir / "ready", folder.st_uid, folder.st_gid).close()

        deadline = time.monotonic() + max_seconds
        checked = 0.0
        while not (rundir / "stop").exists():
            if not pipe.read():
                time.sleep(0.02)
            if pipe.events > MAX_EVENTS:
                result["problems"].append(f"more than {MAX_EVENTS} events, too many to judge")
                break
            if stop_signals:
                result["problems"].append(f"stopped by signal {stop_signals[0]}")
                break
            now = time.monotonic()
            if now - checked > 0.2:
                checked = now
                if not alive(owner_pid, owner_start):
                    result["problems"].append("the program that started the count is gone")
                    break
                if now > deadline:
                    result["problems"].append(f"ran longer than {max_seconds} s")
                    break
        result["stop_ns"] = time.monotonic_ns()
        for event in entries + returns:
            write_value(f"{instance}/events/{group}/{event}/enable", "0")
        result["hits"] = profile_hits(read_text(f"{tracefs}/uprobe_profile"), set(made))
        while pipe.read():
            pass
        result["stats"] = cpu_stats(instance)
        result["events"] = [entries, returns]
    except BaseException as error:
        result["problems"].append(f"{type(error).__name__}: {error}")
    finally:
        if pipe is not None:
            result["problems"] += pipe.problems
            pipe.close()
        out.close()
        result["cleanup"] = remove_group(tracefs, group, has_instance, made)
        for error in result["cleanup"]:
            say(f"not removed: {error}")
        with create_for(rundir / "result.tmp", folder.st_uid, folder.st_gid) as report:
            json.dump(result, report)
        os.rename(rundir / "result.tmp", rundir / "result.json")
    return 0


# --- judging the events (pure) --------------------------------------------


def parse_events(lines, entries, returns):
    """Stripped lines to (us, pid, tid, is_entry, place number), in time order."""
    kinds = {name: (True, i) for i, name in enumerate(entries)}
    kinds.update({name: (False, i) for i, name in enumerate(returns)})
    events = []
    numbers = {}  # one object per process and thread number
    for line in lines:
        us, pid, tid, name = line.split()
        if name not in kinds:
            raise Refused(f"an event of an unknown probe: {name}")
        pid = numbers.setdefault(pid, int(pid))
        tid = numbers.setdefault(tid, int(tid))
        events.append((int(us), pid, tid, *kinds[name]))
    events.sort(key=lambda event: event[0])  # stable: same time keeps its order
    return events


def check_losses(events, result, entries, returns):
    """Refuses unless every probe hit is in the list."""
    if result["problems"]:
        raise Refused("; ".join(result["problems"][:5]))
    stats = result["stats"]
    for key in ("overrun", "commit overrun", "dropped events"):
        if stats.get(key) != 0:
            raise Refused(f"the kernel lost events: {key} = {stats.get(key)} (try --buffer-kb)")
    written = collections.Counter((entry, place) for _, _, _, entry, place in events)
    hits = result["hits"]
    for i, (entry, back) in enumerate(zip(entries, returns)):
        if entry not in hits or back not in hits:
            raise Refused(f"no hit count for probe {i}")
        if written[(True, i)] != hits[entry]:
            raise Refused(f"probe {i} was hit {hits[entry]} times, {written[(True, i)]} events written")
        if written[(False, i)] > hits[back]:
            raise Refused(f"probe {i}: more returns than hits")


class Call:
    __slots__ = ("us", "pid", "tid", "place", "depth", "returned")

    def __init__(self, us, pid, tid, place, depth):
        self.us, self.pid, self.tid, self.place, self.depth = us, pid, tid, place, depth
        self.returned = False


def pair_calls(events, file_of, stop_us):
    """The calls with their depth, per thread and file.

    A return without a call, in a thread with nothing open, ends a call that
    was running before the probes were all set: everything seen since in that
    thread was inside it. Any other mismatch means an event is missing, and
    then no depth of that thread can be trusted.
    """
    calls = []
    open_calls = collections.defaultdict(list)
    seen = collections.defaultdict(list)
    for us, pid, tid, entry, place in events:
        key = (pid, tid, file_of(place))
        stack = open_calls[key]
        if entry:
            call = Call(us, pid, tid, place, len(stack))
            calls.append(call)
            stack.append(call)
            seen[key].append(call)
        elif stack and stack[-1].place == place:
            stack.pop().returned = True
        elif us >= stop_us:
            continue  # entered while the probes were being removed
        elif not stack:
            for call in seen[key]:
                call.depth += 1
        else:
            raise Refused(f"thread {tid}: a return that does not fit the open call (an event is missing)")
    for key, stack in open_calls.items():
        for call in stack:
            if seen[key][-1] is not call:
                raise Refused(
                    f"thread {call.tid}: a call never returned but later calls were made; depth unknown"
                )
    return calls


def scope_lines(places, prefixes):
    for path, count in sorted(collections.Counter(place.path for place in places).items()):
        yield f"probed {path} {count}\n"
    for path, major, minor in prefixes:
        yield f"prefix {path} {major} {minor}\n"


def counted(calls, ready_ns):
    """The calls entered after every probe was set; before that, a call may be
    missed while its neighbour is seen."""
    return [call for call in calls if call.us * 1000 >= ready_ns]


def truth_lines(calls, places):
    for call in calls:
        place = places[call.place]
        yield f"{call.us * 1000} {call.pid} {place.path} 0x{place.offset:x} {call.depth}\n"


def summary(calls, places):
    outer, inner = collections.Counter(), collections.Counter()
    for call in calls:
        (outer if call.depth == 0 else inner)[call.place] += 1
    lines = [
        f"calls {len(calls)}: outer {sum(outer.values())}, inner {sum(inner.values())};"
        f" processes {len({call.pid for call in calls})}; probed places {len(places)}"
    ]
    files = collections.defaultdict(list)
    for number, place in enumerate(places):
        files[place.path].append(number)
    for path, numbers in sorted(files.items()):
        listed = sorted({p for n in numbers for p in places[n].providers} - {path})
        total_outer = sum(outer[n] for n in numbers)
        total_inner = sum(inner[n] for n in numbers)
        lines.append(
            f"{path}{' (listed as ' + ' '.join(listed) + ')' if listed else ''}:"
            f" outer {total_outer}, inner {total_inner}"
        )
        for n in sorted(numbers, key=lambda n: (places[n].name, places[n].offset)):
            if outer[n] or inner[n]:
                lines.append(
                    f"  {places[n].name} @0x{places[n].offset:x}: outer {outer[n]}, inner {inner[n]}"
                )
    never = sum(not call.returned for call in calls)
    if never:
        lines.append(f"{never} calls had not returned when the count stopped")
    return "\n".join(lines) + "\n"


def judge(rundir):
    """(calls, places) of a finished run, or Refused."""
    meta = json.loads((rundir / "meta.json").read_text())
    places = []
    for row in meta["places"]:
        place = Place(row["path"], row["offset"], tuple(row["file"]))
        place.names, place.providers = row["names"], row["providers"]
        places.append(place)
    result = json.loads((rundir / "result.json").read_text())
    if result.get("events") is None:
        raise Refused("; ".join(result["problems"][:5]) or "the probes were not set")
    entries, returns = result["events"]
    with open(rundir / "trace.txt", encoding="utf-8") as trace:
        events = parse_events(trace, entries, returns)
    check_losses(events, result, entries, returns)
    calls = pair_calls(events, lambda n: places[n].file, result["stop_ns"] // 1000)
    check_files(meta["files"])
    return calls, places


# --- the user side --------------------------------------------------------


def start(providers, owner_pid, buffer_kb, max_seconds):
    owner_start = start_time(owner_pid)
    if owner_start is None:
        raise Refused(f"no process {owner_pid}")
    resolved = []
    for path in providers:
        real = os.path.realpath(path)
        if not os.path.isfile(real):
            raise Refused(f"no provider file {path}")
        resolved.append(real)
    base = os.environ.get("TMPDIR") or "/var/tmp"
    rundir = Path(tempfile.mkdtemp(prefix="p11truth.", dir=base))
    places, notes, prefixes = dump_places(resolved, rundir)
    for note in notes:
        say(note)
    meta = {
        "prefix": prefixes,
        "files": {path: file_state(path) for path in sorted({p.path for p in places})},
        "places": [
            {"path": p.path, "offset": p.offset, "file": p.file, "names": p.names, "providers": p.providers}
            for p in places
        ]
    }
    (rundir / "meta.json").write_text(json.dumps(meta))
    (rundir / "places.json").write_text(json.dumps([[p.path, p.offset] for p in places]))
    command = [
        "sudo", "-n", sys.executable, "-I", str(SCRIPT), "helper", str(rundir),
        str(owner_pid), str(owner_start), str(buffer_kb), str(max_seconds),
    ]
    with open(rundir / "helper.log", "wb") as log:
        # Its own session: Ctrl-C reaches the workload, and the helper then
        # sees its owner go and cleans up.
        child = subprocess.Popen(
            command, stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True
        )
    deadline = time.monotonic() + 120
    while not (rundir / "ready").exists():
        if child.poll() is not None or (rundir / "result.json").exists() or time.monotonic() > deadline:
            (rundir / "stop").touch()
            child.wait(timeout=60)
            why = (rundir / "helper.log").read_text(errors="replace").strip()
            if (rundir / "result.json").exists():
                why += " " + "; ".join(json.loads((rundir / "result.json").read_text())["problems"])
            raise Refused(f"the probes could not be set: {why[-800:]}")
        time.sleep(0.02)
    relay_log(rundir)
    say(f"{len(places)} places probed; run folder {rundir}")
    return rundir, child


def relay_log(rundir):
    for line in (rundir / "helper.log").read_text(errors="replace").splitlines():
        print(line, file=sys.stderr, flush=True)


def stop(rundir, output, child=None):
    """Ends the count, prints the summary and writes FILE. Refused if unsure."""
    (rundir / "stop").touch()
    deadline = time.monotonic() + 180
    while not (rundir / "result.json").exists():
        if time.monotonic() > deadline or (child is not None and child.poll() not in (None, 0)):
            relay_log(rundir)
            raise Refused(f"the probe helper gave no result (see {rundir}/helper.log)")
        time.sleep(0.02)
    if child is not None:
        child.wait(timeout=60)
    result = json.loads((rundir / "result.json").read_text())
    for error in result["cleanup"]:
        say(f"NOT REMOVED: {error}")
    judged, places = judge(rundir)
    calls = counted(judged, result["ready_ns"])
    if len(calls) != len(judged):
        say(f"{len(judged) - len(calls)} calls before all probes were set are left out")
    sys.stderr.write(summary(calls, places))
    if output:
        prefixes = json.loads((rundir / "meta.json").read_text())["prefix"]
        with open(output, "w", encoding="utf-8") as out:
            out.writelines(scope_lines(places, prefixes))
            out.writelines(truth_lines(calls, places))


def main(argv):
    if argv[:1] == ["helper"]:
        rundir, pid, started, buffer_kb, seconds = argv[1:]
        return helper(rundir, int(pid), int(started), int(buffer_kb), float(seconds))
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    one = {}
    for name in ("run", "start", "stop"):
        one[name] = sub.add_parser(name)
    for name in ("run", "start"):
        one[name].add_argument("--buffer-kb", type=int, default=4096, help="per CPU (4096)")
        one[name].add_argument("--max-seconds", type=float, default=6 * 3600)
    one["run"].add_argument("-o", "--output")
    one["run"].add_argument("--provider", action="append", required=True)
    one["run"].add_argument("workload", nargs="+")
    one["start"].add_argument("--owner", type=int, required=True)
    one["start"].add_argument("providers", nargs="+")
    one["stop"].add_argument("rundir", type=Path)
    one["stop"].add_argument("-o", "--output")
    args = parser.parse_args(argv)
    try:
        if args.command == "start":
            rundir, _ = start(args.providers, args.owner, args.buffer_kb, args.max_seconds)
            print(rundir)
            return 0
        if args.command == "stop":
            stop(args.rundir, args.output)
            return 0
        # Ctrl-C ends the workload; the count is then stopped and cleaned up.
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
        rundir, child = start(args.provider, os.getpid(), args.buffer_kb, args.max_seconds)
        try:
            status = subprocess.run(args.workload, check=False).returncode
        except BaseException:
            (rundir / "stop").touch()
            child.wait(timeout=180)
            raise
        stop(rundir, args.output, child)
        if status:
            say(f"the workload ended with status {status}")
        return 1 if status else 0
    except Refused as why:
        say(f"REFUSED, the true number is not known: {why}")
        return EXIT_REFUSED
    except KeyboardInterrupt:
        say("interrupted; nothing counted")
        return 130


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
