//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The Inventory attach set: the append-only, budgeted table of physical
//! endpoints the inventory command would instrument, retained across scan
//! passes.
//!
//! Every inventory pass collects a catalog and lowers it once, under the
//! Inventory admission policy (`inspect_system::CatalogLowering`). The set
//! absorbs that plan and the aggregate pins it was lowered from: it maps each
//! active slot to a physical endpoint — a retained object plus a file offset —
//! and appends the ones it has not seen, under the capture-lifetime endpoint
//! budget. It is the existing discovery path (catalog scan plus plan
//! lowering) retained, not a second discovery engine.
//!
//! Whether a file is one that is retained already, and what follows, is the
//! answer of `p11scope_providers::choose`, as in every other command.
//!
//! Invariants:
//!
//! - Endpoint IDs are dense, append-only and never reused or renumbered: a
//!   later pass whose plan orders its slots differently maps every known
//!   endpoint back to the ID it already has.
//! - One physical object is one retained object, whatever path or raw maps
//!   key a pass saw it under. Identical bytes at another inode are another
//!   object with their own endpoints.
//! - An object whose bytes changed is never extended again, and a gap says so.
//!   Whether they changed is answered by the object's own proof
//!   (`identity::file_proof`), never by its metadata alone. The new bytes of
//!   the same kernel file are a new object with their own endpoints.
//!   Under an alias key (another number the object was seen under) that
//!   holds only while the retained fd is still the same kernel file: an
//!   alias key recycled for another file is dropped, never a changed object.
//! - Growth that would exceed the budget is refused whole and by name; a
//!   module this set admitted before keeps its endpoints and says what it
//!   lost. A module never admitted is refused, even when some of its
//!   targets are endpoints another module brought in.
//! - The admission verdicts the inventory output shows come from here, so
//!   they are judged against the Inventory budget, never the Detailed slot
//!   ceiling `inspect` reports.
//!
//! Costs per pass: one map lookup per active slot and per module, no file
//! open and no hashing — the catalog already pinned and hashed every
//! object. Retaining a new object clones the catalog's `Arc` file and runs
//! one `fstat`; an object first seen under another mount runs an `fstat`
//! pair once, after which that raw key is recorded as an alias. State is
//! bounded by the endpoint budget: at most that many endpoints, retained
//! objects, alias keys, module records and refusal-gap memo entries.

use crate::attach::AttachBackend;
use crate::attach::capture::MapperEstimate;
use crate::capacity::InventoryBudget;
use crate::discovery::identity::{
    PinnedContentKey, PinnedObjectId, PinnedObjects, RetainedInventoryTarget,
};
use crate::plan::{AdmissionPolicy, AttachPlan, ModuleId};
use p11scope_providers::{
    FileAnswer, FileChoice, FoundBy, Held, Hooks, LookFor, PassFacts, Relation, choose,
};
use scopekit_elf::ElfAbi;
use scopekit_procfs::maps::ObjectKey;
use std::collections::{BTreeMap, BTreeSet};

mod absorb;
mod drain;
mod membership;
mod outcome;
mod prepared;
mod resolve;

pub(crate) use self::membership::*;
pub(crate) use self::outcome::*;
pub(crate) use self::prepared::*;
use self::resolve::*;

pub(crate) struct InventoryAttachSet {
    count_revision: AttachRevision,
    budget: InventoryBudget,
    endpoints: Vec<AttachEndpoint>,
    by_endpoint: BTreeMap<(AttachObjectId, u64), EndpointId>,
    /// One that has ended is never extended again; it keeps its endpoints and
    /// the modules they counted for.
    objects: Vec<RetainedInventoryTarget>,
    /// The retained objects filed under each raw maps key: one, or two
    /// for a library and its changed copy.
    by_raw: BTreeMap<ObjectKey, Vec<AttachObjectId>>,
    /// Raw keys recorded in `by_raw` beyond each object's own: views of a
    /// retained object found by its bytes. Bounded by the
    /// endpoint budget.
    aliases: usize,
    by_content: BTreeMap<PinnedContentKey, Vec<AttachObjectId>>,
    /// Endpoints each admitted module was last admitted with, and which.
    modules: BTreeMap<AttachModuleKey, ModuleRecord>,
    /// Entries of `by_member` in all, at most `MEMBERSHIP_FACTOR` per endpoint
    /// of budget.
    memberships: usize,
    /// The modules each endpoint counts for: the reverse of `modules`, and for
    /// the endpoints of a file that has ended the modules it had then. Their
    /// calls can still wait for the program that made them.
    by_member: BTreeMap<EndpointId, BTreeSet<AttachModuleKey>>,
    /// The module that each file's functions belonged to since the file was
    /// hooked, or `None` when there were several.
    owners: BTreeMap<AttachObjectId, Option<AttachModuleKey>>,
    /// A module's endpoints had no room, so `owners` may lack one.
    owners_unrecorded: bool,
    /// Per-endpoint smallest admitting-module size, by endpoint ID: the
    /// drain-order key independent of the membership bound (`record_module`
    /// keeps the minimum every admission saw, even one it cannot record).
    /// Exactly one entry per endpoint (`usize::MAX` until first admitted),
    /// so bounded by the endpoint budget like `endpoints`.
    drain_hint: Vec<usize>,
    /// The libraries the user named: their hooks come first.
    named: drain::Named,
    /// `(module, refusal kind)` pairs already recorded as a gap, bounded
    /// by the endpoint budget; past the bound one overflow gap is
    /// recorded and further refusals live in module verdicts only.
    reported: BTreeSet<(AttachModuleKey, RefusalKind)>,
    reported_overflow: bool,
    endpoint_refusals: u64,
    module_record_refusals: u64,
    /// The processes discovery last saw mapping each retained object
    /// (replaced every pass; bounded by the retained objects).
    mappers: BTreeMap<AttachObjectId, usize>,
    /// What the last pass's view was: `None` before any pass, `Some(true)`
    /// for a whole-system view whose counts estimate a link's cost, and
    /// `Some(false)` for a scope-limited one whose counts never do.
    mappers_system_view: Option<bool>,
    /// Keymeta Task 7 (spec §17.7): whether absorb recognizes info
    /// functions (`C_GetInfo`, `C_GetTokenInfo`,
    /// `C_GetMechanismInfo`) as info endpoints. Off unless the
    /// operator passes `--provider-info`: unrecognized info
    /// functions stay plain usage endpoints. Unit harnesses enable
    /// it where they exercise the info machinery.
    info_capture: bool,
}

impl InventoryAttachSet {
    pub(crate) fn new(budget: InventoryBudget) -> Self {
        Self {
            count_revision: AttachRevision(Some(0)),
            budget,
            endpoints: Vec::new(),
            by_endpoint: BTreeMap::new(),
            objects: Vec::new(),
            by_raw: BTreeMap::new(),
            aliases: 0,
            by_content: BTreeMap::new(),
            modules: BTreeMap::new(),
            memberships: 0,
            by_member: BTreeMap::new(),
            owners: BTreeMap::new(),
            owners_unrecorded: false,
            drain_hint: Vec::new(),
            named: drain::Named::default(),
            reported: BTreeSet::new(),
            reported_overflow: false,
            endpoint_refusals: 0,
            module_record_refusals: 0,
            mappers: BTreeMap::new(),
            mappers_system_view: None,
            info_capture: false,
        }
    }

    /// Keymeta Task 7 (spec §17.7): opt into (or out of) info
    /// capture for later absorbs. The inventory run sets this from
    /// `--provider-info` (off by default); already-absorbed
    /// endpoints keep their kinds.
    pub(crate) fn set_info_capture(&mut self, capture: bool) {
        self.info_capture = capture;
    }

    pub(crate) const fn budget(&self) -> InventoryBudget {
        self.budget
    }
}

/// The read side the capture facade (Task 6 C3) attaches through. Until it
/// lands, only tests read it.
impl InventoryAttachSet {
    pub(crate) fn len(&self) -> usize {
        self.endpoints.len()
    }

    pub(crate) fn endpoint(&self, id: EndpointId) -> Option<&AttachEndpoint> {
        self.endpoints.get(id.0 as usize)
    }

    pub(crate) fn endpoints(&self) -> impl Iterator<Item = &AttachEndpoint> {
        self.endpoints.iter()
    }

    /// The retained pin of one object: what the capture facade attaches
    /// through. The set keeps custody.
    pub(crate) fn target(&self, object: AttachObjectId) -> Option<&RetainedInventoryTarget> {
        self.objects.get(object.0 as usize)
    }

    /// Per-pass module refusals on the endpoint budget (`inventory_endpoints`
    /// loss counter): each pass that refuses a module's growth for want of
    /// endpoints counts once.
    pub(crate) fn endpoint_refusals(&self) -> u64 {
        self.endpoint_refusals
    }
}

fn module_key(pins: &PinnedObjects, object: PinnedObjectId) -> Option<AttachModuleKey> {
    let summary = pins.summary(object)?;
    // As before the identity: only an object a scan reported under a
    // rendering files a key. Pins no scan mapped file nothing, so the
    // set's budget, verdicts and membership keep their old members.
    if pins.reported_key(object).is_none() || summary.sha256.is_empty() {
        return None;
    }
    Some(AttachModuleKey {
        identity: summary.identity,
        sha256: summary.sha256.to_string(),
        reported: pins.was_reported(object),
    })
}

#[cfg(test)]
pub(crate) mod provider_read_test;

#[cfg(test)]
pub(crate) mod tests;
