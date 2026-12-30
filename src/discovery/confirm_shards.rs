//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Bounded preparation, ordered accounting, shared proof and live finish.
//!
//! Speculative maps reads use private work budgets, but every real pin uses
//! one collection reservation owner. Replay previews an attempted-action
//! journal without I/O or capture mutation. Accepted journals commit before
//! any proof; rejected records and speculative tails drop before fresh reads.

use crate::discovery::identity::PinnedObjects;
use crate::discovery::overlay_witness::SweepWitness;
use crate::discovery::retained_member::RetainedGroupMember;
use crate::discovery::scan::{CaptureWorkBudget, ConfirmMark};
use crate::discovery::sweep_attribution::{
    AttributeGate, AttributionLoss, ConfirmIo, Confirmation, FD_RESOURCE_REASON, KnownKeyIndex,
    MappedIdentities, MemberProbe, PreparationKind, PreparedConfirmation, RangeProof, ReservedPin,
    SegmentPolicy, SweepAttribution, attribute_one, budget_refusal, confirm_with_resources,
    finish_confirmation, idle_needs_promotion, lease_refusal, lost_with, preparation_kind,
    prepare_confirmation, proof_ranges, read_ranges_reserved, unreached_confirmation,
};
use crate::discovery::sweep_shards::{Transcript, record_read, replay_one};
use scopekit_hostenv::lease::{FdLease, IoResources, ReservationOwner};
use scopekit_procfs::maps::{MapEntry, ObjectKey};
use scopekit_procfs::maps_read::{
    MapsReadBudget, MapsReadBuffers, MapsReadLimits, read_settled, settled_or_refused,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;

mod accepted;
mod attribute_optional;
mod attribute_proof;
mod budget_journal;
mod prepared_segment;
mod preview;
mod prove_segment;
pub(crate) use self::accepted::*;
use self::attribute_optional::*;
pub(crate) use self::attribute_proof::*;
use self::budget_journal::*;
#[cfg(test)]
pub(crate) use self::prepared_segment::accepted_batch_for_test;
use self::prepared_segment::*;
pub(crate) use self::preview::*;
use self::prove_segment::*;

#[cfg(test)]
#[path = "confirm_shards_tests.rs"]
mod tests;

/// Phase-D promotions under a kernel hook: the production driver must
/// route them through the shared charged path (prepare on a retained
/// pin, `hook.prove`, finish) instead of bypassing the hook with a
/// userspace reopen. Inline here (not in `confirm_shards_tests.rs`) so
/// the scripted hook and fd-backed pins stay with the driver fix.
#[cfg(test)]
mod kernel_promotion_tests;
#[cfg(test)]
pub(crate) use self::kernel_promotion_tests::attribute_unselected_with_segment_proof;
/// R77: an unanswered witness question is asked again in the next pass.
/// Inline here (not in `confirm_shards_tests.rs`) so the passes below
/// reach the pass-wide window helper beside the driver fix.
#[cfg(test)]
mod witness_retry_tests;
