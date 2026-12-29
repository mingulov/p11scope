# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""Which provider, scene and command cells the same-numbers cell runs."""

# Throwaway test PIN, the one the driver uses.
PIN = "Test-Pin-1234!"
PROVIDERS = ("softhsm", "nss", "nssfips", "p11proxy")
SCENES = ("plain", "fork", "shell", "exec", "late", "threads")
COMMANDS = ("run", "metrics", "profile-pid", "profile-system", "trace-pid",
            "inventory-pid", "inventory-system", "inventory-cgroup")

_ALL_FOUR = ("run", "profile-pid", "trace-pid", "inventory-pid")
# What one root job of the CI can afford (about eight minutes): every scene on
# SoftHSM under the four ways of watching one program, the other commands on
# the plain scene, and the other libraries on the plain scene. Two cells are
# not run. profile --pid of the late scene: it prints 0 or 107 of 129 calls,
# as the timing falls (R9). inventory --pid of the shell scene: the shell's
# child is outside --pid, so it says nothing that the plain scene does not;
# the fork scene under --cgroup asks about a child's calls instead.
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
)
