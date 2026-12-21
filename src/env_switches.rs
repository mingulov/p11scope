//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The one place that reads the environment for p11scope's own switches.

#![allow(dead_code)] // Callers move here cell by cell.

use std::env::VarError;
use std::ffi::OsString;

#[inline]
pub(crate) fn var_os(name: &str) -> Option<OsString> {
    std::env::var_os(name)
}

#[inline]
pub(crate) fn var(name: &str) -> Result<String, VarError> {
    std::env::var(name)
}

/// Set to exactly `1`, the form an opt-in switch takes.
#[inline]
pub(crate) fn is_one(name: &str) -> bool {
    std::env::var_os(name).is_some_and(|value| value == "1")
}

/// Set to anything, the empty string included.
#[inline]
pub(crate) fn is_set(name: &str) -> bool {
    std::env::var_os(name).is_some()
}
