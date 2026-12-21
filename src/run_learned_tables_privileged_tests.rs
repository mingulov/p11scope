//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Live cell for default-`run` table learning on getter-only
//! providers: `tests/fixtures/run-learned-tables/provider.c` builds a
//! kryoptic-shaped shared object (only C_GetFunctionList,
//! C_GetInterface, C_GetInterfaceList exported; every table function
//! hidden), and `worker.c` is a short-lived pkcs11-check-shaped child
//! (dlopen, C_GetInterfaceList + C_GetInterface, table calls, exit).
//!
//! A default `run` (no manifest) over sequential short-lived workers
//! must attach the provider's table functions from a transient
//! scan's decoded tables and count the workers' table calls — not
//! just the three getters. Prints TABLE_CELL lines. Root BPF lane,
//! run serially through `scripts/run-privileged-lib-tests.sh`; spawns
//! the real observer (`P11SCOPE_E2E_OBSERVER`, else the `p11scope`
//! sibling of the test binary).
//!
//! Oracle (16:20 exact accounting, never a floor): each sequential
//! worker calls its own table function, so every ground-truth call
//! is observed or pinned inside the disclosed pre-first-attach
//! window; any mid-capture (post-attach) miss fails the cell. The
//! pure `check_exact_accounting` below is the oracle; its negative
//! controls are unprivileged unit tests in this file.

use crate::fixture_guard::DieWithParent as _;
use anyhow::{Context as _, Result, bail, ensure};
use std::io::{BufRead as _, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
include!("run_learned_tables_privileged_tests/part_001.rs");
include!("run_learned_tables_privileged_tests/part_002.rs");
