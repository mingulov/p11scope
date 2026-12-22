//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Pass-local scanner custody and anchor installation. Runtime proof selection
//! is a later slice; these owners never change default userspace collection.

use super::confirm_shards::{
    AcceptedBatch, AcceptedKind, AcceptedRequest, SegmentProof, prove_and_finish_prepared,
};
use super::identity::{
    ExaminedObject, HeldExaminedObject, PinnedObjectId, PinnedObjects, RetainedInventoryTarget,
};
use super::retained_member::ValidatedMemberSelector;
use super::scan::CaptureWorkBudget;
use super::sweep_attribution::{CensusError, SegmentPolicy, Slot, lease_refusal};
use super::sweep_attribution::{
    ConfirmIo, Confirmation, KnownKeyIndex, MappedIdentities, MemberProbe, prepare_confirmation,
    stat_unpinned_reserved,
};
use crate::attach::identity_iter::{
    AnchorArena, Expect, OwnedRunError, ProbeError, RunKind, RunMode, ScopeBitmap, StrictIdentity,
    consume_owned_run, encode_tid_selector, iter_create, link_create_task_vma_tid_encoded, parse,
};
use scopekit_hostenv::lease::IoResources;
use scopekit_hostenv::lease::ReservationOwner;
use scopekit_identity::file::keys::StatFileId;
use scopekit_procfs::maps::ObjectKey;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::sync::Arc;

mod anchor_custody;
mod anchor_pass;
mod fallback_ledger;
mod identity_session;
mod kernel_proof;
mod proof_selection;
pub(crate) use self::anchor_custody::*;
pub(crate) use self::anchor_pass::*;
pub(crate) use self::fallback_ledger::*;
pub(crate) use self::identity_session::*;
pub(crate) use self::kernel_proof::*;
pub(crate) use self::proof_selection::*;

#[cfg(test)]
#[path = "kernel_identity_tests.rs"]
mod tests;
