//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Bounded `/proc` readers and strict byte parsers.
//!
//! Build-beside port of the `/proc` mechanisms p11scope v0.7.2 spreads
//! across `src/` and `crates/manifest`: opening and reading `/proc`
//! entries with bounds, and strict parsers for `maps`, `stat`, `status`,
//! `mountinfo`, `fdinfo`, `cgroup` and namespace links, plus the metered
//! I/O primitives and the resumable mount-table reader. No caller uses
//! this crate yet; the application keeps its current code until the
//! switch-over lane moves call sites one by one ([`CALLERS.md`](CALLERS.md)
//! lists every site and what its switch needs).
//!
//! Behaviour parity rules: every port keeps the existing bounds, refusals
//! and outcomes. The only deliberate deltas are listed in `CALLERS.md`
//! (each with its ruling); everything else is pinned by a differential
//! test against a frozen copy of the in-tree logic (see `tests/`).
//!
//! Deliberately absent: `cmdline`/`environ` readers (argv capture stays an
//! app-side privacy decision), identity proofs (the `scopekit-identity`
//! lane), and charge policy (the `scopekit-credit` lane; budget-coupled
//! readers take minimal domain-free traits or `admit` closures shaped
//! exactly like the in-tree call sites).

pub mod cgroup;
pub mod error;
pub mod fdinfo;
pub mod host;
pub mod maps;
pub mod maps_read;
pub mod metered;
pub mod mountinfo;
pub mod mountinfo_io;
pub mod ns;
pub mod proc_dir;
pub mod stat;
pub mod status;

pub use error::{LimitKind, ParseError, ProcError};
