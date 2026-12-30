#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""Libraries on overlays, watched by a user without root.

The observer runs as `nobody` with the five file capabilities of the documents.
Before Linux 6.12 it must not hook a file on an overlay itself, only the one in
the layer below; single hooks are not open to this user. So a file that is found
is counted, one that is not found is named in the first line of the report, and
neither costs the calls of another library.

Usage and exit codes as for shared-image-file.py next to this file, whose
containers and programs these are. Needs setcap, too.
"""

import importlib.util
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("shared_image_file", HERE / "shared-image-file.py")
shared = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(shared)

RIGHTS = "cap_bpf,cap_checkpoint_restore,cap_dac_read_search,cap_perfmon,cap_sys_ptrace=ep"
NOBODY = 65534


def watch(case, *programs, scope=None, user=NOBODY):
    """Watches the programs while they make their calls: the report, and the first
    line of the summary below its title."""
    scope = scope or ["--pid", str(programs[0].pid)]
    # A folder of this user in one that all may use. Below a home, such as the one
    # of the CI, it could not start a program, and p11scope would write no report.
    base = os.environ.get("TMPDIR", "/var/tmp")
    with tempfile.TemporaryDirectory(dir=base, ignore_cleanup_errors=True) as own:
        own = pathlib.Path(own)
        observer = own / "p11scope"
        shutil.copyfile(case.observer, observer)
        observer.chmod(0o755)
        shared.run("setcap", RIGHTS, observer)
        os.chown(own, user, user)
        case.report = own / "report.json"
        summary = case.dir / f"summary{user}{scope[0]}"
        with open(case.dir / "observer.log", "w") as log, open(summary, "w") as output:
            case.capture = subprocess.Popen(
                [observer, "profile", *scope, "-o", case.report],
                stdin=subprocess.DEVNULL,
                stdout=output,
                stderr=log,
                cwd=own,
                user=user,
                group=user,
                extra_groups=[],
            )
        case.wait_for_line(shared.READY["profile"])
        shared.work(*programs)
        report = case.stop()
        shutil.copyfile(case.report, case.dir / f"report{user}{scope[0]}.json")
    lines = summary.read_text().splitlines()
    return report, lines[1] if len(lines) > 1 else ""


def is_refused(case, first_line):
    """Whether the report begins with the library without hooks, why, and what to
    do. Only a kernel that could crash is a reason."""
    if not first_line.startswith("CALLS CAN BE MISSING: "):
        return False
    for part in (f"{case.dir}/app/provider.so", "can crash the machine", "Run p11scope as root"):
        if part not in first_line:
            raise shared.Failure(f"the first line does not say {part!r}: {first_line}")
    if tuple(int(part) for part in os.uname().release.split(".")[:2]) >= (6, 12):
        raise shared.Failure("hooks refused on a kernel that takes them out safely")
    return True


def hide(case, layer):
    """The overlay goes on with the layer, but nobody finds it by its name."""
    case.mount("-t", "tmpfs", "tmpfs", layer)


def layer_found(case):
    """The usual container: the host has the layers of its image."""
    program = case.program("one", case.overlay("one", case.layer("lower")))
    program.load()
    return shared.expect(watch(case, program)[0], program)


def layer_hidden(case):
    """No calls are right only on a kernel that could crash, and never silently."""
    lower = case.layer("lower")
    merged = case.overlay("one", lower)
    hide(case, lower)
    program = case.program("one", merged)
    program.load()
    report, first_line = watch(case, program)
    if shared.calls(report) == 0 and is_refused(case, first_line):
        return "no calls, and the report begins with the reason"
    return shared.expect(report, program)


def layer_covered(case):
    """An overlay on its own lower folder, as `systemd-sysext` makes one of `/usr`.
    Only root can look below. Another library keeps its calls."""
    lower = case.layer("lower")
    for part in ("upper", "work"):
        (case.dir / part).mkdir()
    options = f"lowerdir={lower},upperdir={case.dir}/upper,workdir={case.dir}/work"
    covered = case.program("one", case.mount("-t", "overlay", "-o", options, "overlay", lower))
    plain = case.program("two", case.layer("plain"))
    covered.load()
    plain.load()
    everything = ["--system"]
    report, first_line = watch(case, covered, plain, scope=everything)
    if refused := is_refused(case, first_line):
        detail = f"beside it {shared.expect(report, plain)}"
    else:
        detail = shared.expect(report, covered, plain)
    before = covered.made
    report, first_line = watch(case, covered)
    # For one process RHEL 9 lets this user set single hooks, which are safe.
    is_alone_refused = is_refused(case, first_line)
    alone, made = shared.calls(report), 0 if is_alone_refused else covered.made - before
    if alone != made or (is_alone_refused and not refused):
        raise shared.Failure(f"alone: {alone} calls reported, {made} expected: {first_line}")
    before = covered.made + plain.made
    report, _ = watch(case, covered, plain, scope=everything, user=0)
    made = covered.made + plain.made - before
    if (got := shared.calls(report)) != made:
        raise shared.Failure(f"root: {got} calls reported, {made} made")
    return f"{'refused and named' if refused else 'hooked'}, {detail}; alone {alone}; root {got} of {made}"


def another_library_hidden(case):
    """A file that is out of reach does not cost the calls of the provider."""
    lower = case.dir / "other"
    lower.mkdir()
    source = case.dir / "other.c"
    source.write_text("int other_library;\n")
    shared.run("gcc", "-shared", "-fPIC", "-o", lower / "other.so", source)
    merged = case.overlay("two", lower)
    hide(case, lower)
    os.environ["LD_PRELOAD"] = str(merged / "other.so")
    try:
        program = case.program("one", case.layer("lower"))
    finally:
        del os.environ["LD_PRELOAD"]
    program.load()
    return shared.expect(watch(case, program)[0], program)


shared.CASES = {
    f"without-root-{function.__name__.replace('_', '-')}": function
    for function in (layer_found, layer_hidden, layer_covered, another_library_hidden)
}

if __name__ == "__main__":
    sys.exit(shared.main())
