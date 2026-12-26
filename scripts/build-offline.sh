#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov

exec /usr/bin/python3 -I scripts/build-offline.py "$@"
