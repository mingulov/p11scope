//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Capacity budgets: the endpoint and caller budgets, the host-scaled
//! Detailed slot sizing and component accounting, and the identity-ticket policy. Every limit here
//! references the constant or control that actually enforces it, and every
//! refusal names the exhausted resource.

use p11scope_ebpf_common::{
    CallStart, IMAGE_IDENTITY_TICKET_LIMIT, MAX_DESCRIPTORS, MAX_SLOTS, RV_ENTRIES, RvKey,
    START_ENTRIES, SlotSemantics, SlotStats, StartKey,
};
use serde::Serialize;
use std::mem::size_of;

pub use detailed_resources::*;
pub use endpoint_budgets::*;
#[cfg(test)]
pub use envelope::*;
pub use slot_limits::*;
pub use ticket::*;

#[cfg(test)]
mod tests;

mod detailed_resources;
mod endpoint_budgets;
#[cfg(test)]
mod envelope;
mod slot_limits;
mod ticket;
