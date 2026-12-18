//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! All identity types and proofs: device domains, file keys, the
//! `map_files` bridge, process pins and generations, PID/user namespace
//! numbering, mount identity, executable identity, and the
//! versioned-verdict rule (design section 10).
//!
//! Build-beside port: the application keeps its current code until the
//! switch-over lane moves call sites one by one ([`CALLERS.md`](CALLERS.md)
//! lists every site and what its switch needs; `MIRRORS.toml` pins each
//! ported item against the old code). Behaviour parity rules: every port
//! keeps the existing bounds, refusals and outcomes; the only deliberate
//! deltas are listed in `CALLERS.md`, everything else is pinned by a
//! differential test (`tests/`).
//!
//! Lane ownership: the skeleton lane owns `Cargo.toml` and this file;
//! the `file`, `process`, `mount`, `exe` and `authority` modules land as
//! their own files with `mod` lines integrated here.

#![deny(missing_docs)]

pub mod dev;
pub mod error;
pub mod file;

pub use dev::{KernelDev, MapsDev, StatDev};
pub use error::DevError;
pub use file::{KernelFileId, MapsFileKey, StatFileId};
