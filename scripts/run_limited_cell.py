#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
"""Run one root cell under a limit; before ending a cell that reaches it, say where it waits.

Usage: run_limited_cell.py SECONDS COMMAND [ARG...]

The command stays in the caller's process group (Ctrl-C reaches it). The exit status is the
command's own, 124 when it was ended at the limit, 137 when it had to be killed. At the limit
one record per thread of the command and of its children goes to stderr, which the runner
keeps in the cell's log: name, state, kernel function it waits in, system call number, kernel
stack (needs root), and each process's fanotify and pipe descriptors.

stdlib only; run as ``python3 -I``.
"""

import os
import select
import signal
import subprocess
import sys

KILL_AFTER = 10  # seconds between SIGTERM and SIGKILL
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


def record(root, limit):
    yield "the cell reached its limit of %d s; where each of its threads waits:" % limit
    for pid in process_tree(root):
        yield "process %d %s" % (pid, read("/proc/%d/comm" % pid))
        yield from threads(pid)
        yield from descriptors(pid)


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
    try:
        for line in record(child.pid, limit):
            print(MARK + line, file=sys.stderr, flush=True)
    finally:
        child.terminate()
        killed = not ended.poll(KILL_AFTER * 1000)
        if killed:
            child.kill()
        child.wait()
    return 137 if killed else 124


if __name__ == "__main__":
    sys.exit(main())
