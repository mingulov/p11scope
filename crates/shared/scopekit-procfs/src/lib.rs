//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Bounded `/proc` readers and strict byte parsers.
//!
//! The one owner of `/proc` parsing for p11scope: opening and reading
//! `/proc` entries with bounds, and parsers for `maps`, `stat`,
//! `status`, `mountinfo`, `fdinfo`, `cgroup`, namespace links and the
//! host-wide files, plus the metered I/O primitives and the resumable
//! mount-table reader. The application reads a file and hands its text
//! here; it does not split `/proc` lines itself. The differential tests
//! in `tests/` compare the parsers with frozen copies of the code they
//! replaced.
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
