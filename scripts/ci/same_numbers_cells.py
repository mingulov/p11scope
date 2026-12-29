# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov
"""Which provider, scene and command cells the same-numbers cell runs."""

# Throwaway test PIN, the one the driver uses.
PIN = "Test-Pin-1234!"
PROVIDERS = ("softhsm", "nss", "nssfips", "p11proxy")
SCENES = ("plain", "fork", "shell", "exec", "late", "threads")
COMMANDS = ("run", "metrics", "profile-pid", "profile-system", "trace-pid",
            "inventory-pid", "inventory-system", "inventory-cgroup")

# Exploration: everything.
MATRIX = tuple((p, s, c) for p in PROVIDERS for s in SCENES for c in COMMANDS)
