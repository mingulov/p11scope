//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Kernel-side image-bank proof prototype (Choice B feasibility).
//!
//! This module exists only in `#[cfg(test)]` proof builds
//! (`P11SCOPE_IMAGE_BANK_PROOF=1`). It loads the proof object the build
//! emits under `OUT_DIR/image-bank-proof-v1/`, drives the dispatcher and
//! bank programs through real uprobe/uretprobe/tracepoint/fentry/iter
//! attachment to a compiled fixture binary, and asserts the fixed N-row
//! numbers (N1-N4, N6-N16) exactly as the feasibility table states. The
//! proof flavor never ships; production rollover decides separately on
//! the verdict.
//!
//! Mechanism under test: one permanently attached dispatcher reads
//! `BANK_SELECT` (bank slot, incarnation), takes a short ref in `BANK_GATE`
//! and tail-calls exactly one immutable bank program from the owner-shaped
//! `BANK_PROGS` array; entry records the chosen bank in a per-call route
//! word inside the existing START row (R0, no new map); the return path
//! follows the route, never the current bank. Identity is `(incarnation,
//! ticket)`; a slot is reused only as a new incarnation with fresh map
//! objects after closed-zero and reclaim.
//!
//! Known limitation: the proof flavour keeps the legacy
//! `fentry/exec_mm_release` exec hook and does not follow the production
//! `exec_mmap` fallback, so it cannot seal continuity on 7.3+ kernels.
//! That is acceptable for a proof-only object: it never loads outside
//! these tests.

use crate::fixture_guard::DieWithParent as _;
use sha2::Digest as _;
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::time::{Duration, Instant};
include!("image_bank_proof/part_001.rs");
include!("image_bank_proof/part_002.rs");
include!("image_bank_proof/part_003.rs");
include!("image_bank_proof/part_004.rs");

#[cfg(test)]
mod tests;
