# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""Which provider, scene and command cells the same-numbers cell runs."""

# Throwaway test PIN, the one the driver uses.
PIN = "Test-Pin-1234!"
PROVIDERS = ("softhsm", "nss", "nssfips", "p11proxy")
SCENES = ("plain", "fork", "shell", "exec", "late", "threads")
# Scenes in which calls can come before the hooks: what counts there is that
# no command calls its report complete (same_numbers_compare.py).
WORD_SCENES = ("lategone", "lateload", "asked")
_WORD_COMMANDS = ("profile-pid", "trace-pid", "inventory-pid",
                  "inventory-cgroup")
COMMANDS = ("run", "metrics", "profile-pid", "profile-system", "trace-pid",
            "inventory-pid", "inventory-system", "inventory-cgroup")

_ALL_FOUR = ("run", "profile-pid", "trace-pid", "inventory-pid")
_NO_INVENTORY = _ALL_FOUR[:3]
# The full set, for the weekly run and a release candidate (about eight
# minutes of measuring): every scene on SoftHSM under the four ways of
# watching one program, the other commands on the plain scene, and the other
# libraries on the plain scene. Two cells are not run. profile --pid of the
# late scene: it prints 0 or 107 of 129 calls, as the timing falls (R9).
# inventory --pid of the shell scene: the shell's child is outside --pid, so
# it says nothing that the plain scene does not; the fork scene under
# --cgroup asks about a child's calls instead.
_LEFT_OUT = {("softhsm", "late", "profile-pid"),
             ("softhsm", "shell", "inventory-pid")}
MATRIX = (
    tuple(cell for cell in (("softhsm", scene, command) for scene in SCENES
                            for command in _ALL_FOUR)
          if cell not in _LEFT_OUT)
    + tuple(("softhsm", "plain", command) for command in
            ("metrics", "profile-system", "inventory-system",
             "inventory-cgroup"))
    + (("softhsm", "fork", "inventory-cgroup"),)
    + tuple((provider, "plain", command)
            for provider in ("nss", "nssfips", "p11proxy")
            for command in _ALL_FOUR)
    + tuple(("softhsm", scene, command) for scene in WORD_SCENES
            for command in _WORD_COMMANDS)
)

# The quick set, for every push (about three minutes of measuring): every
# command once on the plain scene (not inventory --system, which alone takes
# over a minute), and run, profile and trace on fork, exec, threads, NSS and
# the proxy. Shell, late, NSS FIPS and the other inventory cells wait for the
# full set.
_QUICK = (
    {("softhsm", "plain", command) for command in COMMANDS
     if command != "inventory-system"}
    | {("softhsm", scene, command) for scene in ("fork", "exec", "threads")
       for command in _NO_INVENTORY}
    | {(provider, "plain", command) for provider in ("nss", "p11proxy")
       for command in _NO_INVENTORY}
)
SETS = {"quick": tuple(cell for cell in MATRIX if cell in _QUICK),
        "full": MATRIX}


def tables_may_be_missing(scene, command):
    """inventory reads a process's key and mechanism tables some time after
    the calls, so the rows of a process image that ends while the program
    goes on (the first image of exec, a forked or shell child) are there or
    not as the timing falls (R3). In such a cell each row of that image may
    be missing, one by one; what is there must be exactly right."""
    if not command.startswith("inventory"):
        return False
    return scene == "exec" or (scene in ("fork", "shell")
                               and not command.endswith("-pid"))
