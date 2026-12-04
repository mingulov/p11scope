// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture crate root with a test-only renamed module
//! (layers_attributes_test_world).

pub mod low_mod;
pub mod mid;
#[cfg(test)]
#[path = "renamed_tests.rs"]
mod tests_mod;
