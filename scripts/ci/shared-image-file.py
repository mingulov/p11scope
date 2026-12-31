#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""Two containers of one image: every call counts once.

Two overlays over one lower folder give the provider two paths, but it is one
file for the kernel. Each "container" is a program with its own mount
namespace and the overlay at the same path, as in a container. The programs
count their calls themselves; the report has to show exactly these.

Usage, as root: shared-image-file.py --observer P11SCOPE --out NEW_DIR [CASE...]
Needs gcc, unshare, mount and SoftHSM. NEW_DIR gets one folder per case and
results.jsonl. Exit codes: 0 every case passed, 1 a case failed, 2 a harness
error.
"""

import argparse
import collections
import json
import mmap
import os
import pathlib
import re
import select
import subprocess
import sys
import time

REPO = pathlib.Path(__file__).resolve().parents[2]
PROVIDERS = (
    "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
    "/usr/lib/softhsm/libsofthsm2.so",
    "/usr/lib64/pkcs11/libsofthsm2.so",
)
READY = {"profile": "capturing:", "inventory": "p11scope: pass 0:"}
PATIENCE = 120
BREAKPOINT = b"\xcc"
# With the calls in the rows, the calls in these gaps give the kernel's own count.
REFUSED_COUNTS = ("rejected demoted count", "counted calls without a row", "revived folded count")
MORE_NAMES = re.compile(r", and \d+ more\.$")
REFUSED_CALLS = re.compile(r"\b(\d+) unattributed calls\b")
TRIES = 6  # On a very busy machine a named loss came in up to two runs of three.


class Failure(Exception):
    """A count is wrong, or the capture did not run."""


class NamedLoss(Exception):
    """Calls or uses of a key are missing, and the report names exactly these, as
    in the known limitation KI-58. The case is tried again: it has to pass
    without a loss once."""


def run(*command):
    subprocess.run([str(part) for part in command], check=True, stdout=subprocess.DEVNULL)


def read_line(stream, what):
    ready, _, _ = select.select([stream], [], [], PATIENCE)
    line = stream.readline() if ready else ""
    if not line:
        raise Failure(f"{what}: no answer")
    return line.strip()


def address_of(function, library):
    """Where the library has the function, counted from its first byte."""
    symbols = subprocess.run(
        ["nm", "-D", "--defined-only", library], check=True, stdout=subprocess.PIPE, text=True
    ).stdout
    found = [line.split()[0] for line in symbols.splitlines() if line.split()[-1] == function]
    return int(found[0], 16)


class ImageFile:
    """The provider of the image, to be opened before a capture starts: whether
    it has hooks can be seen without a program that uses it."""

    def __init__(self, lower):
        self.file = open(lower / "provider.so", "rb")
        self.place = None

    def is_hooked(self):
        """Whether the kernel puts a hook on `C_GetInfo` where the file is mapped.
        The mapping is there for this one look."""
        flags, reads = mmap.MAP_PRIVATE, mmap.PROT_READ
        with mmap.mmap(self.file.fileno(), 0, flags=flags, prot=reads) as mapping:
            return mapping[self.place : self.place + 1] == BREAKPOINT


class Program:
    """One running client; `made` is what it says it called."""

    def __init__(self, case, name, merged):
        self.made = 0
        self.other = 0
        # The same path in every container, as an image has it.
        inside = case.dir / "app"
        command = (
            f"mount --bind '{merged}' '{inside}' && exec '{case.client}' '{inside}/provider.so'"
        )
        self.child = subprocess.Popen(
            ["unshare", "--mount", "--propagation", "private", "sh", "-c", command],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            bufsize=1,
            env={**os.environ, "SOFTHSM2_CONF": str(case.conf)},
        )
        self.name = name
        self.function = address_of("C_GetInfo", merged / "provider.so")
        self.pid = int(self.answer().removeprefix("pid "))

    def answer(self):
        return read_line(self.child.stdout, f"program {self.name}")

    def step(self, line):
        self.child.stdin.write(line + "\n")
        self.child.stdin.flush()
        return self.answer()

    def load(self):
        if (answer := self.step("load")) != "loaded":
            raise Failure(f"program {self.name}: {answer}")
        self.other += 1  # C_Initialize

    def number(self):
        """The device and inode under which the kernel lists its provider."""
        maps = pathlib.Path(f"/proc/{self.pid}/maps").read_text().splitlines()
        return next(it.split()[3:5] for it in maps if it.endswith("/provider.so"))

    def place_in_file(self):
        """Where the file of its provider has `C_GetInfo`."""
        maps = pathlib.Path(f"/proc/{self.pid}/maps").read_text().splitlines()
        parts = [it.split() for it in maps if it.endswith("/provider.so")]
        spans = [(*(int(end, 16) for end in it[0].split("-")), int(it[2], 16)) for it in parts]
        address = spans[0][0] + self.function
        return next(address - low + part for low, high, part in spans if low <= address < high)

    def is_hooked(self):
        """Whether the kernel has put a hook on `C_GetInfo` in this program. One
        that ended or has no provider yet misses none."""
        try:
            maps = pathlib.Path(f"/proc/{self.pid}/maps").read_text().splitlines()
            first = next((it for it in maps if it.endswith("/provider.so")), None)
            if first is None:
                return True
            with open(f"/proc/{self.pid}/mem", "rb") as memory:
                memory.seek(int(first.split("-")[0], 16) + self.function)
                return memory.read(1) == BREAKPOINT
        except OSError:
            return True

    def call(self, threads, count):
        want = threads * count
        if self.step(f"info {threads} {count}") != f"made {want}":
            raise Failure(f"program {self.name} did not make its calls")
        self.made += want

    def key(self, count):
        if self.step(f"key {count}") != f"made {count}":
            raise Failure(f"program {self.name} did not encrypt")
        # Slot list, session, login and key, then two calls each time.
        self.other += 4 + 2 * count

    def quit(self):
        self.child.stdin.write("quit\n")
        self.child.stdin.close()
        self.child.wait(PATIENCE)


class Case:
    def __init__(self, options, name):
        self.name = name
        self.dir = options.out / name
        self.dir.mkdir(mode=0o755)
        (self.dir / "app").mkdir()
        self.observer = options.observer
        self.client = options.client
        self.old_list = options.old_list
        self.conf = options.conf
        self.mounts = []
        self.programs = []
        self.capture = None
        self.settle = options.settle
        self.manifest_script = REPO / "scripts/p11scope-manifest.py"

    def layer(self, name, source=None):
        """A lower folder with a provider no other program has."""
        lower = self.dir / name
        lower.mkdir()
        provider = lower / "provider.so"
        source = source or next(path for path in PROVIDERS if os.path.exists(path))
        provider.write_bytes(
            pathlib.Path(source).read_bytes() + f"{self.dir} {os.getpid()}".encode()
        )
        provider.chmod(0o755)
        return lower

    def mount(self, *arguments):
        target = arguments[-1]
        target.mkdir(exist_ok=True)
        run("mount", *arguments)
        self.mounts.append(target)
        return target

    def overlay(self, name, lower):
        top = self.dir / name
        for part in ("upper", "work"):
            (top / part).mkdir(parents=True)
        options = f"lowerdir={lower},upperdir={top}/upper,workdir={top}/work"
        return self.mount("-t", "overlay", "-o", options, "overlay", top / "merged")

    def detach(self, target):
        """As when a container is stopped while somebody has a file of it open."""
        run("umount", "-l", target)
        self.mounts.remove(target)

    def held_links(self):
        """What the capture's open files of the provider are called now."""
        links = []
        for link in pathlib.Path(f"/proc/{self.capture.pid}/fd").iterdir():
            try:
                links.append(os.readlink(link))
            except FileNotFoundError:
                continue
        # A file of a container that is gone has no folder in its name any more.
        own = (f"{self.dir}/", "/provider.so")
        return sorted({link for link in links if link.startswith(own)})

    def cpu_seconds(self):
        stat = pathlib.Path(f"/proc/{self.capture.pid}/stat").read_text().rpartition(")")[2]
        return sum(map(int, stat.split()[11:13])) / os.sysconf("SC_CLK_TCK")

    def program(self, name, merged):
        self.programs.append(Program(self, name, merged))
        return self.programs[-1]

    def start(self, command, *arguments):
        """Starts a capture of the whole system and waits until it counts."""
        self.report = self.dir / "report.json"
        if command == "inventory":
            arguments += ("--duration", "10m")  # Without it one look is all.
        log = open(self.dir / "observer.log", "w")
        self.capture = subprocess.Popen(
            [self.observer, command, "--system", *map(str, arguments), "-o", self.report],
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=log,
            cwd=self.dir,
        )
        self.wait_for_line(READY[command])
        if command == "inventory":
            self.wait()  # The hooks of the first pass come after its line.

    def wait_for_line(self, line):
        end = time.monotonic() + PATIENCE
        while line not in (self.dir / "observer.log").read_text():
            if self.capture.poll() is not None or time.monotonic() > end:
                raise Failure(f"the capture never said {line!r}")
            time.sleep(0.1)

    def wait(self, *never):
        """Gives the capture time to see a program that loaded the provider, and
        waits until a hook is in every one that runs. `never` get none."""
        start = time.monotonic()
        time.sleep(self.settle)
        while missing := [it.name for it in self.programs if not (it in never or it.is_hooked())]:
            if (waited := time.monotonic() - start) > PATIENCE:
                raise Failure(f"the hooks never came in {waited:.0f} s: program {missing}")
            time.sleep(0.2)

    def wait_until_open(self, path):
        """Until the capture has opened the file at `path`."""
        file = os.stat(path)
        end = time.monotonic() + PATIENCE
        while time.monotonic() < end:
            for link in pathlib.Path(f"/proc/{self.capture.pid}/fd").iterdir():
                try:
                    if os.path.samestat(os.stat(link), file):
                        return
                except OSError:
                    continue
            time.sleep(0.2)
        raise Failure(f"the capture never opened {path}")

    def stop(self):
        self.capture.send_signal(2)
        if self.capture.wait(PATIENCE) != 0:
            raise Failure(f"the capture ended with {self.capture.returncode}")
        return self.own_part(json.loads(self.report.read_text()))

    def own_part(self, report):
        """The report without the libraries of other programs of the machine,
        which can have providers and overlays of their own."""

        def is_own(path):
            return path.startswith(f"{self.dir}/")

        if "functions" in report:
            ours = [it for it in report["capture"]["modules"] if is_own(it["path"])]
            digests = {it["sha256"] for it in ours}
            rows = report["functions"]
            rows = [row for row in rows if row["target"]["object"]["sha256"] in digests]
            report["functions"] = rows
        if "modules" in report:
            modules = report["modules"]
            report["modules"] = [row for row in modules if any(map(is_own, row["paths"]))]
        return report

    def close(self):
        for program in self.programs:
            if program.child.poll() is None:
                program.child.kill()
                program.child.wait()
        if self.capture and self.capture.poll() is None:
            self.capture.kill()
            self.capture.wait()
        for target in reversed(self.mounts):
            run("umount", target)


def calls(report, function="C_GetInfo"):
    """The calls of one function in a profile, all files together."""
    return sum(
        row.get("calls", 0) for row in report["functions"] if function in row.get("names", [])
    )


def expect(report, *programs):
    made = sum(program.made for program in programs)
    if (got := calls(report)) != made:
        raise Failure(f"{got} calls reported, {made} made")
    return f"{got} of {made} calls"


def pair(case, source=None):
    """Two containers of one image."""
    lower = case.layer("lower", source)
    first = case.overlay("one", lower)
    second = case.overlay("two", lower)
    return case.program("one", first), case.program("two", second), first, second


def work(*programs):
    """One call per thread, then many calls in one thread."""
    for program in programs:
        program.call(40, 1)
        program.call(1, 50)


def both_before(case):
    one, two, *_ = pair(case)
    one.load()
    two.load()
    case.start("profile")
    work(one, two)
    return expect(case.stop(), one, two)


def both_after(case):
    one, two, *_ = pair(case)
    case.start("profile")
    one.load()
    two.load()
    case.wait()
    work(one, two)
    return expect(case.stop(), one, two)


def one_of_each(case):
    one, two, *_ = pair(case)
    one.load()
    case.start("profile")
    two.load()
    case.wait()
    work(one, two)
    return expect(case.stop(), one, two)


def named(case):
    """Both files are named in advance and hooked before any program loads them."""
    one, two, first, second = pair(case)
    case.start(
        "profile",
        "--prearm-module", first / "provider.so",
        "--prearm-module", second / "provider.so",
    )  # fmt: skip
    one.load()
    two.load()
    case.wait()
    work(one, two)
    return expect(case.stop(), one, two)


def replace_provider(merged):
    new = merged / "new.so"
    new.write_bytes((merged / "provider.so").read_bytes() + b"a new version")
    new.chmod(0o755)
    new.rename(merged / "provider.so")


def lost_paths(report):
    rows = report["evidence"]["modules_skipped"]
    return {row["name"]: row["reason"] for row in rows if "named in advance" in row["reason"]}


def one_of_two_named(case, replaced, stopped):
    """Both files are named in advance. One container may get a new version of
    the library, and may be stopped before the capture ends. The report names
    its path only when calls may be missing; the other container's calls go on."""
    one, two, first, second = pair(case)
    case.start(
        "profile",
        "--module-only", first / "provider.so",
        "--module-only", second / "provider.so",
    )  # fmt: skip
    two.load()
    if replaced:
        replace_provider(first)
    one.load()
    case.wait(*([one] if replaced else []))
    one.call(1, 7)
    work(two)
    detail = ""
    if stopped:
        one.quit()
        case.detach(first)
        detail = f", open files {case.held_links()}"
    report = case.stop()
    lost = lost_paths(report)
    if list(lost) != ([str(first / "provider.so")] if replaced else []):
        raise Failure(f"named paths that are told: {lost}{detail}")
    seen = (two,) if replaced else (one, two)
    return expect(report, *seen) + f", told: {list(lost.values())}{detail}"


def one_replaced(case):
    return one_of_two_named(case, replaced=True, stopped=False)


def one_replaced_then_stopped(case):
    return one_of_two_named(case, replaced=True, stopped=True)


def one_stopped(case):
    return one_of_two_named(case, replaced=False, stopped=True)


def link_moved_then_gone(case):
    """The named path is a link. It is pointed at a new version, and is gone
    before the capture ends; the old file stays as it was."""
    one, two, first, second = pair(case)
    link = case.dir / "current.so"
    link.symlink_to(first / "provider.so")
    case.start("profile", "--module-only", link, "--module-only", second / "provider.so")
    two.load()
    new = case.dir / "new.so"
    new.write_bytes((first / "provider.so").read_bytes() + b"a new version")
    link.unlink()
    link.symlink_to(new)
    case.wait()
    link.unlink()
    work(two)
    report = case.stop()
    lost = lost_paths(report)
    if list(lost) != [str(link)]:
        raise Failure(f"named paths that are told: {lost}")
    return expect(report, two) + f", told: {list(lost.values())}"


def goes_on_alone(case, one, two):
    """The program whose file was hooked first ends. The other one loaded the
    file after that and calls it all the time: the hooks are never off."""
    one.load()
    case.start("profile")
    two.load()
    case.wait()
    work(one, two)
    one.quit()
    end = time.monotonic() + 2 * case.settle
    while time.monotonic() < end:
        two.call(1, 3)
        time.sleep(0.05)
    return expect(case.stop(), one, two)


def one_ends(case):
    one, two, *_ = pair(case)
    return goes_on_alone(case, one, two)


def one_ends_with_an_old_list(case):
    """The same with a library whose file has to be read to the end of its data
    to know its list, whatever SoftHSM the machine has."""
    one, two, *_ = pair(case, case.old_list)
    return goes_on_alone(case, one, two)


def one_ends_no_container(case):
    """The same with two programs that load one file under one path."""
    lower = case.layer("lower")
    return goes_on_alone(case, case.program("one", lower), case.program("two", lower))


def copied_up(case):
    """One container changes its file. Its running program keeps the shared
    file, a new one there has a file of its own, and the other container is
    not touched."""
    one, two, first, second = pair(case)
    one.load()
    case.start("profile")
    two.load()
    case.wait()
    work(one, two)
    os.utime(first / "provider.so")
    late = case.program("late", first)
    late.load()
    case.wait()
    case.wait()
    before = one.made + two.made
    work(two)
    work(late)
    report = case.stop()
    return expect(report, one, two, late) + f", {before} before the change"


def touched_then_second(case):
    """One container changes its file, and only then the other one loads the
    shared file. The hooks of the first are in that file already."""
    one, two, first, second = pair(case)
    one.load()
    case.start("profile")
    case.wait()
    work(one)
    os.utime(first / "provider.so")
    case.wait()
    two.load()
    case.wait_until_open(second / "provider.so")
    case.wait()
    work(one, two)
    return expect(case.stop(), one, two)


def first_calls_are_named(case, report):
    """The first call of a program that loads a changed copy comes before the
    hooks. The report says so with the name of the library. The sentence names
    three libraries at most: where others hide this one, the report's own list,
    which has all of them, has to tell when its hooks came."""
    said = "A program could use this library before all its functions were hooked"
    lines = (case.dir / "observer.log").read_text().splitlines()
    path = str(case.dir / "app" / "provider.so")
    lines = [line for line in lines if line.startswith(said)]
    if not any(path in line or MORE_NAMES.search(line) for line in lines):
        raise Failure("the calls through the copy before its hooks are not named")
    files = [it for it in report["evidence"]["discovery"] if it["path"] == path]
    if len(files) != 2 or not all(it.get("attached_at_ns") for it in files):
        raise Failure(f"the report does not say when the hooks of each file came: {files}")
    # The copy is the one that got its hooks last.
    copy = max(files, key=lambda it: it["attached_at_ns"])
    if not any(it["reason"] == "late_discovery" for it in copy.get("unobserved_windows") or []):
        raise Failure(f"the report does not say that the hooks of the copy came late: {copy}")


def files_of_the_provider(report):
    """The rows of every file of the provider, by the calls of `C_GetInfo`."""
    # The library and its copy have one number since Linux 6.8. Every function
    # has one row for each file, so the place in the file tells them apart.
    rows = report["functions"]
    places = collections.Counter(row["target"]["file_offset"] for row in rows)
    counted = [row["calls"] for row in rows if "C_GetInfo" in row["names"]]
    if len(set(places.values())) > 1:
        raise Failure(f"the files have not the same functions: {places}")
    return sorted(counted), len(places)


def expect_by_file(report, *programs):
    """Each program has a file of its own, and exactly its calls stand there."""
    counted, functions = files_of_the_provider(report)
    made = sorted(program.made for program in programs)
    if counted != made:
        raise Failure(f"calls by file: {counted} reported, {made} made")
    return functions


def touched_then_late(case):
    """A container changes its file, and a new program there loads the copy. Both
    files are hooked, and each has the calls of its program. What the new one
    called before the hooks is named."""
    first = case.overlay("one", case.layer("lower"))
    one = case.program("one", first)
    one.load()
    case.start("profile")
    case.wait()
    work(one)
    os.utime(first / "provider.so")
    case.wait()
    late = case.program("late", first)
    late.load()
    case.wait()
    work(one, late)
    report = case.stop()
    expect_by_file(report, one, late)
    first_calls_are_named(case, report)
    return expect(report, one, late)


def copied_up_and_old_ends(case):
    """The last program with the old file ends while a new one goes on with the
    changed copy. The hooks of the old file go, unless the file of the image
    itself was learned: then they wait for its next program. Those of the copy
    stay, and each file has the calls of its program."""
    lower = case.layer("lower")
    first, old = case.overlay("one", lower), ImageFile(lower)
    one = case.program("one", first)
    one.load()
    old.place = one.place_in_file()
    case.start("profile")
    work(one)
    if not old.is_hooked():
        raise Failure("the hooks of the image file cannot be seen")
    os.utime(first / "provider.so")
    late = case.program("late", first)
    late.load()
    case.wait()
    work(late)
    one.quit()
    case.wait()
    before, start = case.cpu_seconds(), time.monotonic()
    waited, learned = 0, False
    while waited < 3 * case.settle or (old.is_hooked() and not learned):
        if waited > PATIENCE:
            raise Failure(f"the hooks of the old file never went in {waited:.0f} s")
        late.call(1, 3)
        time.sleep(0.05)
        waited = time.monotonic() - start
        learned = any("/lower/" in name for name in case.held_links())
    used = case.cpu_seconds() - before
    files = case.held_links()
    if not late.is_hooked():
        raise Failure("the copy lost its hooks while its program runs")
    report = case.stop()
    functions = expect_by_file(report, one, late)
    retired = [
        len(module["first_attach_points"])
        for module in report["evidence"]["discovery"]
        if module["path"] == str(case.dir / "app" / "provider.so") and is_retired(module)
    ]
    if retired != [functions] and not (learned and not retired):
        raise Failure(f"hooks gone by file: {retired} of {functions}, open files {files}")
    first_calls_are_named(case, report)
    return expect(report, one, late) + (
        f", hooks {'gone' if retired else 'left in the image file'}, {used:.1f} s of CPU in {waited:.0f} s"
    )


def is_retired(module):
    windows = module.get("unobserved_windows") or []
    return any(window["reason"] == "coverage_retired" for window in windows)


def look_alikes(case):
    """Two images that were copied bit by bit: inode number, times and bytes
    of the provider agree, and still these are two files."""
    image = case.dir / "one.img"
    run("truncate", "-s", "32M", image)
    run("mkfs.ext4", "-q", "-F", image)
    lower = case.layer("source")
    disk = case.mount("-o", "loop", image, case.dir / "disk")
    run("cp", "--preserve=mode", lower / "provider.so", disk)
    run("umount", case.mounts.pop())
    run("cp", image, case.dir / "two.img")
    merged = []
    for name in ("one", "two"):
        disk = case.mount("-o", "loop,ro", case.dir / f"{name}.img", case.dir / f"disk-{name}")
        merged.append(case.overlay(name, disk))
    stats = [os.stat(path / "provider.so") for path in merged]
    if len({(stat.st_ino, stat.st_size, stat.st_ctime_ns) for stat in stats}) != 1:
        raise Failure("the two files do not look alike")
    one, two = case.program("one", merged[0]), case.program("two", merged[1])
    one.load()
    two.load()
    case.start("profile")
    work(one, two)
    return expect(case.stop(), one, two)


def named_losses(report):
    """The calls that the report says it took back, by process."""
    losses = {}
    for gap in report["gaps"]:
        calls = REFUSED_CALLS.search(gap["reason"])
        if gap["subject"] in REFUSED_COUNTS and gap["repeats"] == 1 and calls:
            losses[gap["pid"]] = losses.get(gap["pid"], 0) + int(calls[1])
    return losses


def expect_inventory(report, *programs):
    """Every program has all its calls, of any function, and nobody more."""
    provider = {row["id"] for row in report["modules"] if "/app/" in "".join(row["paths"])}
    provider |= {row["id"] for row in report["modules"] if "/merged/" in "".join(row["paths"])}
    callers = {row["id"]: row["pid"] for row in report["callers"]}
    got = {}
    for edge in report["edges"]:
        if edge["module"] in provider:
            pid = callers[edge["caller"]]
            got[pid] = got.get(pid, 0) + (edge["entries"]["count"] or 0)
    made = {program.pid: program.made + program.other for program in programs}
    if got != made:
        detail = f"calls by process: {got} reported, {made} made"
        lost = {pid: count for pid, count in named_losses(report).items() if pid in made}
        if {pid: got.get(pid, 0) + lost.get(pid, 0) for pid in made | got} == made:
            raise NamedLoss(f"{detail}, {lost} named as missing")
        raise Failure(detail)
    return f"{sum(got.values())} of {sum(made.values())} calls"


def manifests(case, *merged):
    arguments = []
    for number, path in enumerate(merged):
        manifest = case.dir / f"{number}.manifest.json"
        # The script only reads the provider file, never runs it.
        command = [sys.executable, "-I", "-S", str(case.manifest_script),
                   str(path / "provider.so"), "-o", str(manifest)]
        subprocess.run(command, check=True)
        arguments += ["--manifest", manifest]
    return arguments


def inventory_named(case):
    one, two, first, second = pair(case)
    one.load()
    two.load()
    case.start("inventory", *manifests(case, first, second))
    work(one, two)
    for program in (one, two):
        program.other = 0  # what came before the capture
    return expect_inventory(case.stop(), one, two)


def inventory_prearmed(case):
    one, two, first, second = pair(case)
    case.start(
        "inventory",
        "--prearm-module", first / "provider.so",
        "--prearm-module", second / "provider.so",
    )  # fmt: skip
    one.load()
    two.load()
    case.wait()
    work(one, two)
    case.wait()
    return expect_inventory(case.stop(), one, two)


def inventory_first_calls(case):
    """The first calls of a new program are its own, on an overlay too, and in
    the container that was not there first."""
    lower = case.layer("lower")
    merged, other = case.overlay("one", lower), case.overlay("two", lower)
    old = case.program("old", merged)
    old.load()
    case.start("inventory", *manifests(case, merged))
    old.other = 0  # what came before the capture
    old.call(1, 5)
    news = []
    for number, place in enumerate((merged, merged, other)):
        news.append(case.program(f"new-{number}", place))
        news[-1].load()
        news[-1].call(1, 2)
    case.wait()
    for new in news:
        new.call(1, 10)
    case.wait()
    report = case.stop()
    detail = expect_inventory(report, old, *news)
    for gap in report["gaps"]:
        if gap["subject"] == "calls not attributed to a process":
            raise NamedLoss(f"{detail}, and some of them also as {gap['reason']}")
    return detail


def inventory_touched_then_late(case):
    """As `touched_then_late`, under inventory: each program has all its calls,
    or the row of the program at the library says that earlier ones are missing."""
    first = case.overlay("one", case.layer("lower"))
    one = case.program("one", first)
    one.load()
    case.start("inventory")
    one.other = 0  # what came before the capture
    work(one)
    case.wait()
    os.utime(first / "provider.so")
    case.wait()
    late = case.program("late", first)
    late.load()
    case.wait()
    work(one, late)
    case.wait()
    report = case.stop()
    pids = {row["id"]: row["pid"] for row in report["callers"]}
    edges = [edge for edge in report["edges"] if pids[edge["caller"]] == late.pid]
    counted = sum(edge["entries"]["count"] or 0 for edge in edges)
    if counted == late.made and any(is_told_of_earlier_calls(edge) for edge in edges):
        late.other = 0
    return expect_inventory(report, one, late)


def is_told_of_earlier_calls(edge):
    return edge["entries"]["coverage"]["uncounted_before_ns"] is not None


def inventory_keys(case):
    """Each program uses a key of its own; both keys have all their uses."""
    one, two, first, second = pair(case)
    one.load()
    two.load()
    case.start("inventory", "--key-operations", *manifests(case, first, second))
    case.wait_for_line("semantic lane ready")
    case.wait()  # The programs are taken in one by one after that.
    one.other = two.other = 0  # what came before the capture
    one.key(70)
    two.key(90)
    case.wait()
    report = case.stop()
    detail = expect_inventory(report, one, two)
    keys = report["object_observations"]
    seen = sorted(row["completed"] for row in keys["key_operations"])
    if seen != [70, 90]:
        unknown = sum(
            row["completed"]
            for row in keys["unknown_key_operations"]
            if row["category"] == "encrypt"
        )
        calls = sum(row["count"] for row in keys["unattributed"])
        # Two calls each time. No key may have more uses than were made with it.
        named = 0 <= 160 - sum(seen) - unknown <= calls // 2
        named = named or keys["status"] == "unavailable"  # And every call is counted.
        real = len(seen) <= 2 and all(a <= b for a, b in zip(reversed(seen), (90, 70)))
        kind = NamedLoss if named and real else Failure
        raise kind(
            f"uses by key: {seen} reported, [70, 90] made; "
            f"named: {unknown} uses without a key, {calls} calls without details, "
            f"key tracking {keys['status']}"
        )
    return detail + f", uses by key {seen}"


def hooks_left_behind():
    """What the kernel says when a hook is still in a file after its owner went."""
    log = subprocess.run(["dmesg"], check=True, stdout=subprocess.PIPE, text=True).stdout
    return sum("WARNING" in line and "uprobe" in line for line in log.splitlines())


def goes_on_after(case, first, one, before):
    """The programs of a container whose file was changed go on when the capture is
    gone. The kernels before 6.12 can crash here (KI-67)."""
    time.sleep(1)
    late = case.program("late", first)
    late.load()
    for _ in range(50):
        one.call(1, 5)
        late.call(1, 5)
    one.quit()
    late.quit()
    if left := hooks_left_behind() - before:
        raise Failure(f"the kernel warns {left} times of hooks that were left behind")


def changed_then_ended(case):
    """A container changes its library, then the capture ends."""
    first = case.overlay("one", case.layer("lower"))
    one = case.program("one", first)
    one.load()
    before = hooks_left_behind()
    case.start("profile")
    work(one)
    (first / "provider.so").chmod(0o700)
    one.call(1, 5)
    report = case.stop()
    detail = expect(report, one)
    goes_on_after(case, first, one, before)
    # Only links can crash a kernel here. Without them this shows nothing.
    mechanisms = report["evidence"]["attach_mechanisms"]
    if "uprobe-multi" not in mechanisms:
        raise Failure(f"hooks without links: {', '.join(mechanisms)}")
    return f"{detail}, hooks: {', '.join(mechanisms)}"


def inventory_changed_then_killed(case):
    """The same when the capture is killed: the kernel takes the hooks out."""
    first = case.overlay("one", case.layer("lower"))
    one = case.program("one", first)
    one.load()
    before = hooks_left_behind()
    case.start("inventory")
    if not one.is_hooked():
        raise Failure("the program was never hooked")
    (first / "provider.so").chmod(0o700)
    case.capture.kill()
    case.capture.wait(PATIENCE)
    goes_on_after(case, first, one, before)
    return "the program goes on"


CASES = {
    function.__name__.replace("_", "-"): function
    for function in (
        both_before,
        both_after,
        one_of_each,
        named,
        one_replaced,
        one_replaced_then_stopped,
        one_stopped,
        link_moved_then_gone,
        one_ends,
        one_ends_with_an_old_list,
        one_ends_no_container,
        copied_up,
        copied_up_and_old_ends,
        touched_then_second,
        touched_then_late,
        look_alikes,
        changed_then_ended,
        inventory_changed_then_killed,
        inventory_named,
        inventory_prearmed,
        inventory_first_calls,
        inventory_touched_then_late,
        inventory_keys,
    )
}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--observer", type=pathlib.Path, required=True)
    parser.add_argument("--out", type=pathlib.Path, required=True)
    parser.add_argument("--settle", type=float, default=6)
    parser.add_argument("cases", nargs="*", metavar="CASE", help=", ".join(CASES))
    options = parser.parse_args()
    unknown = set(options.cases) - set(CASES)
    if unknown or os.geteuid() != 0:
        print("needs root" if not unknown else f"no such case: {unknown}", file=sys.stderr)
        return 2
    options.out.mkdir(mode=0o755)
    options.out = options.out.resolve()
    options.observer = options.observer.resolve()
    options.client = options.out / "client"
    source = REPO / "tests/fixtures/shared-image-file.c"
    run("gcc", "-std=gnu17", "-O2", "-o", options.client, source, "-ldl", "-lpthread")
    options.old_list = options.out / "old-list.so"
    source = REPO / "tests/fixtures/old-list-provider.c"
    library = ("-D_GNU_SOURCE", "-shared", "-fPIC", "-Wl,-Bsymbolic")
    run("gcc", "-std=gnu17", "-O2", *library, "-o", options.old_list, source)
    tokens = options.out / "tokens"
    tokens.mkdir()
    options.conf = options.out / "softhsm2.conf"
    options.conf.write_text(f"directories.tokendir = {tokens}\nobjectstore.backend = file\n")
    pins = ("--so-pin", "1234", "--pin", "1234")
    os.environ["SOFTHSM2_CONF"] = str(options.conf)
    run("softhsm2-util", "--init-token", "--free", "--label", "shared-image", *pins)
    failed = False
    with open(options.out / "results.jsonl", "w") as results:
        for name in options.cases or CASES:
            for attempt in range(1, TRIES + 1):
                case = Case(options, name if attempt == 1 else f"{name}-{attempt}")
                again = False
                try:
                    detail, passed = CASES[name](case), True
                except Failure as failure:
                    detail, passed = str(failure), False
                except NamedLoss as loss:
                    detail, passed, again = str(loss), False, True
                finally:
                    case.close()
                if not again:
                    break
                print(f"AGAIN {name}, run {attempt} of {TRIES}: {detail}", flush=True)
            failed |= not passed
            print(f"{'PASS' if passed else 'FAIL'} {name}: {detail}", flush=True)
            row = {
                "cell": f"shared-image-{name}",
                "pass": passed,
                "qualification": "qualified" if passed else "failed",
                "detail": detail,
            }
            results.write(json.dumps(row) + "\n")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
