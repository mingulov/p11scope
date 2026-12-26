//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! The observer's own environment: file-descriptor limits and counts,
//! reserve leases, effective capability bits, the user namespace the
//! observer runs in, facts about the running kernel, the observer's own security label, and glibc
//! allocator tuning.
//!
//! Live mechanism for the host-environment parts of `src/fd_budget.rs`,
//! `src/caps.rs`, `src/userns.rs`, `src/process_access.rs`,
//! `src/allocator.rs` and `process::raise_nofile`: the application
//! forwards those items here (every swap row is in
//! `architecture/retired-paths.d/hostenv.toml`). The caller inventory,
//! the served-vs-staying split and every serving shape live in
//! `CALLERS.md` beside this crate.
//!
//! Rules this crate follows (design section 6.2): `std` + `libc` only,
//! typed errors only (no `Result<_, String>` in a public signature), no
//! `serde`, no `aya`, no `anyhow`, no PKCS#11 names. Reserves, keep
//! profiles and message text stay named constants in the application;
//! the crate takes them as parameters instead of defining them.

pub mod allocator;
pub mod caps;
pub mod fd;
pub mod kernel;
pub mod label;
pub mod lease;
pub mod userns;
