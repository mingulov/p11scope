//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The work credit, the 64-unit stride counter, and metered tables.
//!
//! One "credit" is one step of slow work on the observer's main loop: at
//! most 64 small units (table entries, rows, elements), or one native
//! call, or one row that does I/O. Closing files and joining threads
//! count as I/O; freeing plain memory does not. This crate owns the two
//! counting primitives behind the some-45 in-tree spellings:
//!
//! - [`Credit`], an allowance that is debited before the work. It models
//!   the pre-debit rule (`LeafBudget::try_charge`): when exhausted, the
//!   read must not execute and the caller yields without loading.
//! - [`Stride`], a counter with no allowance that asks a stop source
//!   every [`STRIDE`] units (`FoldStride::unit`, `cert_unit`).
//!
//! I/O takes a permit: every shared-crate call that reaches the kernel
//! consumes one [`IoPermit`], which only a credit mints (one unit per
//! call). The sealed-token shape follows the recovery `Paid` token, and
//! the one-unit-per-call rule follows the metered-I/O `admit` closures.
//!
//! Long-lived tables whose size is bounded above 64 declare
//! [`Metered`]: point operations stay free, whole-table operations take
//! `&mut Credit` and pre-debit one unit per entry.
//!
//! This is control-plane pacing (scans, folds, retirements, closes,
//! joins, table walks). The per-event path stays bounded by its existing
//! quanta and never crosses this crate. See `CALLERS.md` beside this
//! crate for the per-site map: every in-tree caller, what it needs, and
//! what its switch-over does.

mod clock;
mod credit;
mod metered;
pub mod probe;
mod sites;
mod stride;

#[cfg(feature = "test-hook")]
pub mod test_hook;

pub use clock::{Clock, ManualClock, Monotonic};
pub use credit::{Credit, Exhausted, IoPermit};
pub use metered::{Cursor, IndexCursor, MemoryOnly, Metered, Step, Table, Walk};
pub use sites::{DebtSite, PostDebitSite, UnpacedReason};
pub use stride::{STRIDE, Stride};
