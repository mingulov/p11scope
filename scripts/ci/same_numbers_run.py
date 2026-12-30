#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""Run one PKCS#11 workload under every p11scope command (root).

usage: same_numbers_run.py P11SCOPE DRIVER OUTDIR [--provider P] [--scene S]
       [--command C]

For each provider, scene and command the driver
(tests/fixtures/same-numbers/driver.c) makes the calls of the scene and keeps
its own record, and one p11scope command observes it. The cells run one after
the other: a --system capture would count a neighbour's calls. The observer is
root and loads no provider; the driver runs as RUNUID:RUNGID and is the only
thing that does.

OUTDIR must be new. Each cell leaves OUTDIR/cells/PROVIDER.SCENE.COMMAND/ with
cell.json, work/truth.txt and the command's report. A cell that cannot run is
recorded with its reason and the comparer makes it red.
"""

import argparse
import json
import os
import pwd
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from same_numbers_cells import PIN, SETS, WORD_SCENES  # noqa: E402

# Bounds, not tuning: a cell that needs more is broken.
READY_SECONDS = 180
DRIVER_SECONDS = 90
STOP_SECONDS = 60
# For inventory the program stays this long after its work, as a server does:
# what inventory records about keys and mechanisms of a program that ends at
# once depends on timing (a known limit that a test cannot hold to one number).
LINGER_SECONDS = 6
# The user configuration that p11kit-transparency.sh uses too: with it, p11-kit
# loads the user's own modules only, not the ones the machine has registered.
P11KIT_ONLY_USER = (Path(__file__).resolve().parents[2]
                    / "tests/fixtures/p11kit/pkcs11-isolated.conf")
# The one module behind the proxy, under a name no package registers.
P11KIT_MODULE = "same-numbers"
# The capture is stopped this long after the program has ended.
AFTER_END_SECONDS = 2


def first_existing(candidates, what):
    for path in candidates:
        if os.path.isfile(path):
            return path
    raise SystemExit(f"same-numbers: no {what} (tried {', '.join(candidates)})")


def library(name, *folders):
    return first_existing([f"{folder}/{name}" for folder in folders], name)


def check_proxy_modules(listing):
    """Refuse unless `p11-kit list-modules` names our module and no other."""
    names = [line.partition(":")[2].strip() for line in listing.splitlines()
             if line.startswith("module:")]
    if names != [P11KIT_MODULE]:
        raise SystemExit(
            f"same-numbers: the p11-kit proxy must have exactly the module "
            f"{P11KIT_MODULE} behind it, but p11-kit lists "
            f"{', '.join(names) or 'none'}")


def modules():
    softhsm = library("libsofthsm2.so", "/usr/lib/softhsm",
                      "/usr/lib/x86_64-linux-gnu/softhsm", "/usr/lib64/pkcs11")
    softokn = library("libsoftokn3.so", "/usr/lib/x86_64-linux-gnu",
                      "/usr/lib/x86_64-linux-gnu/nss", "/usr/lib64")
    proxy = library("p11-kit-proxy.so", "/usr/lib/x86_64-linux-gnu",
                    "/usr/lib64")
    return softhsm, softokn, proxy


class Run:
    def __init__(self, observer, driver, out):
        self.observer, self.driver = observer, driver
        self.uid = int(os.environ["RUNUID"])
        self.gid = int(os.environ["RUNGID"])
        self.out = out
        self.state = out / "state"
        softhsm, softokn, proxy = modules()
        # A copy of SoftHSM, a file of this run only: a --system capture then
        # counts this run's calls and not a neighbour's use of SoftHSM.
        self.softhsm_source = softhsm
        softhsm = str(self.state / "libsofthsm2.so")
        soft = {"SOFTHSM2_CONF": str(self.state / "softhsm2.conf")}
        nss = ("configdir='sql:{}' certPrefix='' keyPrefix='' "
               "secmod='secmod.db' flags=")
        self.providers = {
            "softhsm": dict(module=softhsm, env=soft, label="cell"),
            "nss": dict(module=softokn,
                        env={"DRV_INIT": nss.format(self.state / "nss")}),
            "nssfips": dict(module=softokn, getter="FC_GetFunctionList",
                            env={"DRV_INIT": nss.format(self.state / "nssf")}),
            # Only SoftHSM behind the proxy, whatever the machine has
            # registered. XDG_CONFIG_HOME, not HOME: `run` gives its child
            # the home folder of the invoking user.
            "p11proxy": dict(module=proxy, label="cell", env={
                **soft, "HOME": str(self.state / "home"),
                "XDG_CONFIG_HOME": str(self.state / "home" / ".config")}),
        }

    def as_user(self):
        return ["setpriv", f"--reuid={self.uid}", f"--regid={self.gid}",
                "--clear-groups"]

    def own(self, path):
        os.chown(path, self.uid, self.gid)

    def folder(self, path, user=False):
        path.mkdir(mode=0o755, parents=False)
        if user:
            self.own(path)

    def file(self, path, text):
        path.write_text(text)
        self.own(path)

    def setup(self):
        self.folder(self.state, user=True)
        shutil.copyfile(self.softhsm_source, self.providers["softhsm"]["module"])
        os.chmod(self.providers["softhsm"]["module"], 0o755)
        # Another file of the same library, for the scenes that load a second.
        self.folder(self.state / "second", user=True)
        shutil.copyfile(self.softhsm_source, self.second("lategone"))
        os.chmod(self.second("lategone"), 0o755)
        for name in ("soft", "nss", "nssf", "home"):
            self.folder(self.state / name, user=True)
        self.file(self.state / "softhsm2.conf",
                  f"directories.tokendir = {self.state}/soft\n"
                  "objectstore.backend = file\nlog.level = ERROR\n")
        self.file(self.state / "pin", PIN + "\n")
        config = self.state / "home" / ".config"
        for path in (config, config / "pkcs11", config / "pkcs11" / "modules"):
            self.folder(path, user=True)
        self.file(config / "pkcs11" / "pkcs11.conf",
                  P11KIT_ONLY_USER.read_text())
        self.file(config / "pkcs11" / "modules" / f"{P11KIT_MODULE}.module",
                  f"module: {self.providers['softhsm']['module']}\n")
        for name in ("nss", "nssf"):
            subprocess.run(
                [*self.as_user(), "certutil", "-N", "-d",
                 f"sql:{self.state / name}", "-f", str(self.state / "pin")],
                check=True, timeout=60)
        provider = self.providers["softhsm"]
        subprocess.run(
            [*self.as_user(), *self.driver_argv(provider, "setup", self.state,
                                                False)],
            env=self.env(provider), check=True, timeout=60)
        self.check_proxy()

    def check_proxy(self):
        # Ask as `run` starts the driver: with the user's real home folder.
        env = {**self.env(self.providers["p11proxy"]),
               "HOME": pwd.getpwuid(self.uid).pw_dir}
        listing = subprocess.run(
            [*self.as_user(), "p11-kit", "list-modules"], env=env,
            check=True, timeout=60, stdout=subprocess.PIPE, text=True).stdout
        check_proxy_modules(listing)

    def second(self, scene):
        if scene == "asked":
            return str(self.driver.parent / "asked.so")
        return str(self.state / "second" / "libsofthsm2.so")

    def env(self, provider):
        return {**os.environ, **provider["env"]}

    def driver_argv(self, provider, scene, work, sync):
        argv = [str(self.driver), "--module", provider["module"],
                "--scene", scene, "--truth", str(work / "truth.txt"),
                "--getter", provider.get("getter", "C_GetFunctionList")]
        if "label" in provider:
            argv += ["--label", provider["label"]]
        if scene in WORD_SCENES:
            argv += ["--second", self.second(scene)]
        if sync:
            argv += ["--sync", str(work)]
        return argv

    def cell(self, pname, scene, command):
        provider = self.providers[pname]
        folder = self.out / "cells" / f"{pname}.{scene}.{command}"
        self.folder(folder)
        work = folder / "work"
        self.folder(work, user=True)
        meta = dict(provider=pname, scene=scene, command=command,
                    module=os.path.realpath(provider["module"]), error=None)
        try:
            with open(folder / "observer.out", "wb") as out, \
                    open(folder / "observer.err", "wb") as err:
                if command in ("run", "metrics"):
                    self.cell_run(meta, provider, folder, work, out, err)
                else:
                    self.cell_attach(meta, provider, folder, work, out, err)
        except (OSError, subprocess.SubprocessError, RuntimeError) as error:
            meta["error"] = f"{type(error).__name__}: {error}"
        (folder / "cell.json").write_text(json.dumps(meta) + "\n")
        # The observer writes its report for root only; the job uploads it.
        for name in ("report.json", "report.txt"):
            if (folder / name).is_file():
                (folder / name).chmod(0o644)
        return meta

    def cell_run(self, meta, provider, folder, work, out, err):
        mode = ["--mode", "metrics"] if meta["command"] == "metrics" else []
        argv = [self.observer, "run", *mode, "-o", str(folder / "report.json"),
                "--", *self.driver_argv(provider, meta["scene"], work, False)]
        # `run` drops its child to the sudo invoker.
        env = {**self.env(provider), "SUDO_UID": str(self.uid),
               "SUDO_GID": str(self.gid)}
        meta["observer_rc"] = subprocess.run(
            argv, env=env, stdout=out, stderr=err, cwd=work,
            timeout=READY_SECONDS + DRIVER_SECONDS).returncode

    def observer_argv(self, command, pid, cgroup, folder):
        scope = {"pid": ["--pid", str(pid)], "system": ["--system"],
                 "cgroup": ["--cgroup", str(cgroup)]}
        name, _, where = command.partition("-")
        if name == "profile":
            return [self.observer, "profile", *scope[where],
                    "-o", str(folder / "report.json")]
        if name == "trace":
            return [self.observer, "trace", *scope["pid"], "-v",
                    "-o", str(folder / "report.txt")]
        # No --json: the file has the document, the screen what a user reads.
        return [self.observer, "inventory", *scope[where], "-v",
                "--key-operations", "--key-sizes", "--duration", "120",
                "-o", str(folder / "report.json")]

    def cell_attach(self, meta, provider, folder, work, out, err):
        command = meta["command"]
        drv = obs = cgroup = None
        try:
            with open(folder / "driver.log", "wb") as log:
                drv = subprocess.Popen(
                    [*self.as_user(),
                     *self.driver_argv(provider, meta["scene"], work, True)],
                    env={**self.env(provider), "DRV_LINGER": str(
                        LINGER_SECONDS if command.startswith("inventory")
                        # These end as a program does, at once.
                        and meta["scene"] not in WORD_SCENES else 0)},
                    stdout=log, stderr=log, cwd=work)
            wait_file(work / "ready", drv, "driver not ready")
            if command.endswith("-cgroup"):
                cgroup = Path(f"/sys/fs/cgroup/p11scope-same-{drv.pid}")
                cgroup.mkdir()
                (cgroup / "cgroup.procs").write_text(str(drv.pid))
            obs = subprocess.Popen(
                self.observer_argv(command, drv.pid, cgroup, folder),
                stdout=out, stderr=err, start_new_session=True)
            # The words the observer prints when its probes are on: used to
            # start the work at the right moment, never to judge a number.
            markers = [b"capturing:"]
            if command.startswith("inventory"):
                markers = [b"pass 0:"]
                # Key tracking needs a provider to start on.
                if meta["scene"] != "late":
                    markers.append(b"semantic lane ready")
            wait_text(folder / "observer.err", markers, obs)
            (work / "go").touch()
            meta["driver_rc"] = drv.wait(timeout=DRIVER_SECONDS)
            time.sleep(AFTER_END_SECONDS)
            if obs.poll() is None:
                obs.send_signal(signal.SIGINT)
            meta["observer_rc"] = obs.wait(timeout=STOP_SECONDS)
        finally:
            for process in (drv, obs):
                if process is not None and process.poll() is None:
                    process.kill()
                    process.wait(timeout=STOP_SECONDS)
            if cgroup is not None and cgroup.is_dir():
                cgroup.rmdir()


def wait_file(path, process, what):
    end = time.monotonic() + READY_SECONDS
    while not path.exists():
        if process.poll() is not None or time.monotonic() > end:
            raise RuntimeError(what)
        time.sleep(0.05)


def wait_text(path, markers, process):
    end = time.monotonic() + READY_SECONDS
    while True:
        text = path.read_bytes()
        if all(marker in text for marker in markers):
            return
        if process.poll() is not None or time.monotonic() > end:
            raise RuntimeError("observer not ready")
        time.sleep(0.05)


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("observer", type=Path)
    parser.add_argument("driver", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--set", choices=sorted(SETS), default="full")
    parser.add_argument("--provider")
    parser.add_argument("--scene")
    parser.add_argument("--command")
    args = parser.parse_args(argv)
    os.umask(0o022)
    out = args.out.resolve()
    run = Run(str(args.observer.resolve()), args.driver.resolve(), out)
    run.folder(out / "cells")
    run.setup()
    for provider, scene, command in SETS[args.set]:
        if (args.provider and provider not in args.provider.split(",")) or \
                (args.scene and scene not in args.scene.split(",")) or \
                (args.command and command not in args.command.split(",")):
            continue
        start = time.monotonic()
        meta = run.cell(provider, scene, command)
        print(f"{provider}.{scene}.{command} "
              f"{time.monotonic() - start:.1f}s {meta['error'] or 'ran'}",
              flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
