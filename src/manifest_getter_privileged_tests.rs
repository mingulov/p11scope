//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Live cells for getter-only manifests: a statically linked program
//! (`tests/fixtures/manifest-getter/static_getter_app.c`) embeds a
//! provider and exports no PKCS#11 symbol. `scripts/p11scope-manifest.py`
//! writes a manifest naming only the getters, by file offset from the
//! program's own symbol table. `p11scope profile --pid --manifest` then
//! hooks the getters, reads the tables they return at run time, and must
//! count every table call exactly, under standard-layout names (marked
//! not proven), with each call reached through
//! either table counted once. A third cell lets the calls follow the
//! getter's return at once: they race the table attach, and the report
//! must name that window (`unprotected_live_windows`) rather than read
//! exact. A dynamically linked build of the same program (it embeds the
//! provider and still exports nothing) runs under `--cgroup`: the scope
//! leaves a provider-free process unarmed, so the getter waits for its
//! loader to arm on the next scan and attaches under it. One cell takes
//! the helper's default output (all three getters). One cell lets the
//! program fetch its tables before the capture: the memory scan of the
//! manifest's program object must find them and count every call. One
//! cell builds the provider as a shared object exporting no PKCS#11
//! symbol, which a `p11scope run` child dlopens after the capture began.
//!
//! Sync: the program prints the addresses its tables hand out, and the
//! cell waits until each of them reads back as a breakpoint byte through
//! `/proc/<pid>/mem` (the kernel's uprobe) before it releases the calls.
//! The one sleep keeps the program alive after its calls so the
//! observer drains the getter's return before the exit (see `settle`). Root BPF lane, run serially through
//! `scripts/run-privileged-lib-tests.sh`; spawns the real observer
//! (`P11SCOPE_E2E_OBSERVER`, else the `p11scope` sibling of the test
//! binary). Prints GETTER_CELL lines.

use crate::fixture_guard::DieWithParent as _;
use crate::report_reasons::{DISCOVERY_UNAVAILABLE, STATIC_GAP_RECOVERED};
include!("manifest_getter_privileged_tests/part_001.rs");
include!("manifest_getter_privileged_tests/part_002.rs");
