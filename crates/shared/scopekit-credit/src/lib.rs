//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The 64-unit stride counter, the probe budget and the test-only hooks.
//!
//! [`Stride`] is a counter with no allowance that asks a stop source every
//! [`STRIDE`] units, so that a long walk on the observer's main loop stops
//! within one step. [`probe`] holds the accounting surface that the shared
//! file readers charge. [`memory_size`] is what a tree is charged.

mod memory;
pub mod probe;
mod stride;

#[cfg(feature = "test-hook")]
pub mod test_hook;

pub use memory::{ALLOCATION_PADDING, memory_size};
pub use stride::{STRIDE, Stride};
