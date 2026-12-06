//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Shared test support.
//!
//! Process isolation stays unit-test-only; the typed failure envelope is
//! also written by privileged integration cells running under a cell
//! runner, so it ships in the library. Without the runner's environment
//! it records nothing and local behavior is unchanged.

#[cfg(test)]
pub(crate) mod isolation;
#[cfg(test)]
pub(crate) mod split_sources;
#[cfg(test)]
mod split_sources_twin;
#[cfg(test)]
pub(crate) mod test_paths;
pub mod typed_failure;
