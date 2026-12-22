//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Owner of the loader gate's userspace side.
//!
//! The kernel owns the gate rows: one word a slot, written by hooks only.
//! Userspace owns the acknowledgements: one word a slot, written here only.
//! Neither side ever writes the other's map, so there is no write for the
//! two to race on. The driver runs one loader incarnation's lifetime and
//! acknowledges its slot from the receipt that ends it; the map handles are
//! private to this module, so nothing else can.
//!
//! Staged: no production caller yet. The gate itself is a build-time option.

#[allow(dead_code)]
mod cells;
// The acknowledgement endpoints; exercised by their own suite until the
// Engine calls them.
#[allow(dead_code)]
mod driver;
#[allow(dead_code)]
mod lifetime;

#[allow(unused_imports)] // staged with the driver
pub(crate) use cells::GateRow;
#[allow(unused_imports)] // staged with the driver
pub(crate) use driver::{LoaderAckDriver, LoaderFinishOutcome};
#[cfg(test)]
pub(crate) use lifetime::{LifetimeDomain, LifetimeRegistry};
pub(crate) use lifetime::{LoaderToken, decode_loader_cookie, loader_attach_cookie};
