//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Package G (SYSPLAN): capacity and long-lived capture architecture.
//!
//! Reviewed resource contract plus its bounded implementation. This module is
//! not a constant bump: production admission stays at [`production_slots`]
//! until a reviewed contract qualifies a broader envelope. Every limit below
//! references the constant or control that actually enforces it, and every
//! refusal names the exhausted resource.

use p11scope_ebpf_common::{
    CallStart, EXPERIMENTAL_SLOT_CANDIDATE, IMAGE_IDENTITY_TICKET_LIMIT, MAX_DESCRIPTORS,
    MAX_SLOTS, RING_BYTES, ROOT_AFFILIATION_LIMIT, RV_ENTRIES, RvKey, START_ENTRIES, SlotSemantics,
    SlotStats, StartKey, THREAD_OWNER_LIMIT,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::mem::size_of;
use std::sync::{
    Mutex, RwLock, RwLockReadGuard,
    atomic::{AtomicU64, Ordering},
};

pub use counter_cell::*;
pub use detailed_resources::*;
pub use domain_rotation::*;
pub use endpoint_budgets::*;
pub use envelope::*;
pub use export::*;
pub use live_admission::*;
pub use retention_budgets::*;
pub use segment_directory::*;
pub use slot_identity::*;
pub use slot_limits::*;
pub use ticket::*;

#[cfg(test)]
mod tests;

mod counter_cell;
mod detailed_resources;
mod domain_rotation;
mod endpoint_budgets;
mod envelope;
mod export;
mod live_admission;
mod retention_budgets;
mod segment_directory;
mod slot_identity;
mod slot_limits;
mod ticket;
