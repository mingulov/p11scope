#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Run one root cell under a limit; before ending a cell that reaches it, say where it waits.

Usage: run_limited_cell.py SECONDS COMMAND [ARG...]

The command stays in the caller's process group (Ctrl-C reaches it). The exit status is the
command's own, 124 when it was ended at the limit, 137 when it had to be killed. At the limit
the command and everything it started are ended, so that nothing of it runs beside the next
cell. Before that one record per thread of the command and of its children goes to stderr, which the runner
keeps in the cell's log: name, state, kernel function it waits in, system call number, kernel
stack (needs root), and each process's fanotify and pipe descriptors.

stdlib only; run as ``python3 -I``.
"""

import ctypes
import os
import select
import signal
import subprocess
import sys
import time

KILL_AFTER = 10  # seconds between SIGTERM and SIGKILL
PR_SET_CHILD_SUBREAPER = 36
MARK = "hung-cell: "


def read(path):
    try:
        with open(path, errors="replace") as handle:
            return handle.read().strip()
    except OSError as error:
        return "? (%s)" % error.strerror


def process_tree(root):
    children = {}
    for name in os.listdir("/proc"):
        if name.isdigit():
            stat = read("/proc/%s/stat" % name)
            if stat[:1].isdigit():  # a process that has ended reads as "? (...)"
                parent = int(stat.rsplit(")", 1)[1].split()[1])
                children.setdefault(parent, []).append(int(name))
    found = [root]
    for pid in found:
        found.extend(sorted(children.get(pid, [])))
    return found


def descriptors(pid):
    base = "/proc/%d/fd" % pid
    try:
        numbers = sorted(os.listdir(base), key=int)
    except OSError as error:
        yield "  fds ? (%s)" % error.strerror
        return
    for number in numbers:
        try:
            target = os.readlink("%s/%s" % (base, number))
        except OSError:
            continue
        if target.startswith("pipe:") or target == "anon_inode:[fanotify]":
            info = read("/proc/%d/fdinfo/%s" % (pid, number)).split("\n")
            flags = [line for line in info if line.startswith("flags:")]
            marks = [line for line in info if line.startswith("fanotify")]
            yield "  fd %s %s %s" % (number, target, " ".join(flags + marks[:2]))


def threads(pid):
    try:
        tids = sorted(os.listdir("/proc/%d/task" % pid), key=int)
    except OSError:
        return
    for tid in tids:
        base = "/proc/%d/task/%s/" % (pid, tid)
        state = read(base + "stat").rsplit(")", 1)[-1].split()[:1]
        yield "  thread %s %s state %s wchan %s syscall %s" % (
            tid, read(base + "comm"), "".join(state), read(base + "wchan"),
            read(base + "syscall").split(" ")[0])
        yield "    stack " + " < ".join(
            line.split("] ", 1)[-1] for line in read(base + "stack").split("\n")[:16])


def record(pids, limit):
    yield "the cell reached its limit of %d s; where each of its threads waits:" % limit
    for pid in pids:
        yield "process %d %s" % (pid, read("/proc/%d/comm" % pid))
        yield from threads(pid)
        yield from descriptors(pid)


def say(line):
    print(MARK + line, file=sys.stderr, flush=True)


def below():
    """The living processes under this one: the command and everything it started."""
    return [pid for pid in process_tree(os.getpid())[1:]
            if read("/proc/%d/stat" % pid).rsplit(")", 1)[-1].split()[:1] not in ([], ["Z"])]


def handles(pids):
    """A pidfd for each process, so that no signal can reach a later owner of its number."""
    opened = {}
    for pid in pids:
        try:
            opened[pid] = os.pidfd_open(pid)
        except OSError:  # it has ended
            pass
    return opened


def send(handle, number):
    try:
        signal.pidfd_send_signal(handle, number)
    except ProcessLookupError:
        pass


def end(processes):
    """SIGTERM to each, then SIGKILL to those that still live after KILL_AFTER; returns
    the numbers of those that had to be killed."""
    waiting = select.poll()
    living = {handle: pid for pid, handle in processes.items()}
    for handle in living:
        waiting.register(handle, select.POLLIN)
        send(handle, signal.SIGTERM)
    deadline = time.monotonic() + KILL_AFTER
    while living and time.monotonic() < deadline:
        for handle, _events in waiting.poll((deadline - time.monotonic()) * 1000):
            waiting.unregister(handle)
            del living[handle]
    for handle in living:
        send(handle, signal.SIGKILL)
    killed = set(living.values())
    for handle in living:
        select.select([handle], [], [], KILL_AFTER)
    return killed


def main():
    limit, command = int(sys.argv[1]), sys.argv[2:]
    child = subprocess.Popen(command, close_fds=False)
    for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT):
        signal.signal(number, lambda received, _frame: child.send_signal(received))
    ended = select.poll()
    ended.register(os.pidfd_open(child.pid), select.POLLIN)
    if ended.poll(limit * 1000):
        status = child.wait()
        return status if status >= 0 else 128 - status
    # From here a process whose parent ends becomes a child of this one, not of init, so
    # that what starts while the cell is being ended is still found.
    ctypes.CDLL(None).prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)
    pids = below()
    processes = handles(pids)
    try:
        for line in record(pids, limit):
            say(line)
    finally:
        killed = end(processes)
        killed |= end(handles(below()))  # what started after the record
        left = below()
        if left:
            say("still there at the end: " +
                ", ".join("%d %s" % (pid, read("/proc/%d/comm" % pid)) for pid in left))
        child.wait()
    return 137 if child.pid in killed else 124


if __name__ == "__main__":
    sys.exit(main())
