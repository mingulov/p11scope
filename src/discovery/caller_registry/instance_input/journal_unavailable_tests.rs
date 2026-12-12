//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry/instance_input.rs

use super::*;
use crate::discovery::caller_registry::RegistryLimits;
use crate::semantics_objects::journal::tests::AttestationFixture;

use self::support_unlinked::*;
use super::{position, registration};

mod jut_backlog;
mod jut_capacity;
mod jut_drains;
mod jut_evict;
mod jut_grants;
mod jut_keyindex;
mod jut_latch;
mod jut_lattice;
mod jut_linkage;
mod jut_meter;
mod jut_negscope;
mod jut_retry;
mod support_unlinked;
use crate::semantics_objects::journal::{
    BirthKind, BootstrapReceipt, JournalAdapter, JournalLimits, SessionClosureGrant,
};
