//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Shared test support.
//!
//! Process isolation stays unit-test-only; the typed failure envelope is
//! also written by privileged integration cells running under a cell
//! runner, so it ships in the library. Without the runner's environment
//! it records nothing and local behavior is unchanged.

#[cfg(test)]
pub(crate) mod fn_prefix;
#[cfg(test)]
pub(crate) mod half_loaded;
#[cfg(test)]
pub(crate) mod isolation;
#[cfg(test)]
pub(crate) mod item_pins;
#[cfg(test)]
pub(crate) mod pipes;
#[cfg(test)]
pub(crate) use pipes::{cloexec_pipe, close_read_end};
#[cfg(test)]
pub(crate) mod runtime_manifest;
#[cfg(test)]
pub(crate) mod split_sources;
#[cfg(test)]
pub(crate) mod test_paths;
pub mod typed_failure;

/// Whether this process runs the ignored cells, that is the live ones with a
/// real session. Their frames keep the time limit that the product ships with;
/// unit tests run without it, so that their results do not depend on the
/// clock. Other limits that `cfg!(test)` changes stay changed in both.
#[cfg(test)]
pub(crate) fn runs_live_cells() -> bool {
    std::env::args().any(|arg| arg == "--ignored" || arg == "--include-ignored")
}
