//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Independent catalog reader (module/caller inventory Phase 1 gate).
//!
//! Reads ONLY the `inspect --system` output document (via CLI invocation
//! on owned fixture processes — no private-harness shortcuts) and asserts
//! every expected catalog object is present with the right
//! identity/state/reason, including default-profile NSS/closure refusals
//! and wide-profile whole admissions, the same-path dance pair, and the
//! hardlink alias pair. Also pins the negative contracts: no record
//! reports a mapping as an observed call,
//! and inspection executes no provider code (E3 marker).

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};
include!("catalog_reader/part_001.rs");
include!("catalog_reader/part_002.rs");
