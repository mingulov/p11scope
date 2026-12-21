//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Coverage-profile environment closure: every `Command` chain that scrubs
//! its environment must either restore the coverage profile destination
//! or prove its child can never be an instrumented binary.
//!
//! Under `cargo llvm-cov` an instrumented binary spawned with a scrubbed
//! environment (no `LLVM_PROFILE_FILE`) writes `default_*.profraw` into
//! its working directory. The root package's tests run with the workspace
//! root as cwd, so re-exec'd test helpers, the cold-start observer runs
//! and the journal build-script probe littered the checkout and tripped
//! the `scopekit-elf` closure hygiene (`callers_inventory_closed`) in the
//! coverage `rest` partition. The fix swaps each site's `.env_clear()`
//! for `.env_clear_keep_coverage()`, which clears identically and passes
//! the variable through the scrub (a no-op outside coverage runs); this
//! test pins every site.
//!
//! The scan covers every Rust source under the workspace root except the
//! build outputs (`target/`, `third-party/src/`), the version-control dir
//! and `spike/` (asserted below to stay outside the workspace members,
//! so its helpers never compile). Each `.env_clear()` call site must have
//! a pin row: `Retain` (the site clears with the keep-coverage swap) or
//! `Foreign` (the spawned program is provably not instrumented: a system
//! binary, a gcc-built C fixture, an interpreter, or a script whose
//! nested builds cannot see coverage flags). An unpinned site, a pin
//! without a site, or an explicit `env_remove("LLVM_PROFILE_FILE")`
//! fails here with the exact file and function.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
include!("coverage_env_closure/part_001.rs");
include!("coverage_env_closure/part_002.rs");
