//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! The question "is this the same file": the numbers a file has for the
//! kernel, for `fstat` and in a maps row, as types that do not compare with
//! each other, and the proofs that lead from one to another. No function
//! here takes a path and answers "same": a path is never an identity.

#![deny(missing_docs)]

pub mod dev;
pub mod error;
pub mod file;

pub use dev::{KernelDev, StatDev};
pub use error::DevError;
pub use file::{KernelExeId, KernelFileId, Stamp, StatFileId};
