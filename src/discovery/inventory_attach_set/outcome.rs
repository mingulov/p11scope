//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_attach_set.rs

use super::*;

/// One physical endpoint's capture-lifetime ID: dense, append-only, never
/// reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct EndpointId(pub(crate) u32);

/// One retained physical object's index: append-only, never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct AttachObjectId(pub(super) u32);

impl AttachObjectId {
    /// The capture-lifetime index the capture facade publishes as the
    /// ENDPOINT_OBJECT object ID (so CALLER_USE rows name this object).
    pub(crate) const fn index(self) -> u32 {
        self.0
    }

    /// A scripted object index for tests that need no retained object.
    #[cfg(test)]
    pub(crate) const fn scripted(index: u32) -> Self {
        Self(index)
    }
}

/// One retained physical endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AttachEndpoint {
    pub id: EndpointId,
    pub object: AttachObjectId,
    pub file_offset: u64,
    pub abi: ElfAbi,
    /// Keymeta Task 7 (spec §17.4): the endpoint's info kind (`None`
    /// = usage-only). Computed from the plan slots' names at absorb
    /// time by the single-info-function rule.
    pub info_kind: Option<u8>,
}

/// Keymeta Task 7 single-info-function rule (spec §17.4): the
/// slot's name set is exactly one of the three info functions →
/// that kind; anything else (alias of two info functions, info
/// aliased with a non-info function, no info function) → `None`
/// (usage-only).
pub(crate) fn info_kind_for_slot_names(names: &[String]) -> Option<u8> {
    use p11scope_ebpf_common::inventory_info::info_kind_for_function;
    let mut kinds = [false; 256];
    let mut distinct = 0u8;
    let mut kind = 0u8;
    for name in names {
        let this = info_kind_for_function(name)?;
        if !kinds[usize::from(this)] {
            kinds[usize::from(this)] = true;
            distinct += 1;
            kind = this;
        }
    }
    (distinct == 1).then_some(kind)
}

/// A module's identity, as the catalog and the caller registry key it:
/// the owner's identity plus the whole-file digest. Whether a scan mapped
/// the object yet is a fact of the set's record, never of the key: one file
/// is one entry while held and once reported.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct AttachModuleKey {
    pub identity: crate::discovery::identity::KernelFileIdentity,
    pub sha256: String,
}

impl AttachModuleKey {
    pub(super) fn of(target: &RetainedInventoryTarget) -> Self {
        Self {
            identity: target.identity(),
            sha256: target.sha256().to_string(),
        }
    }
}

/// The admission verdict the inventory output shows for one module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AttachVerdict {
    /// `endpoints` of the module's endpoints are in the set. Non-empty
    /// `reasons` mean it is partially covered: what it needs next was not
    /// added, and why.
    Admitted {
        endpoints: usize,
        reasons: Vec<String>,
    },
    Refused {
        reason: String,
    },
}

/// A refusal the registry must record as an explicit gap. Recorded once per
/// (module, refusal kind) or changed object, not once per pass, and bounded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AttachGap {
    pub subject: String,
    pub reason: String,
    /// `(resource, limit, requested)` exactly when a budget refused.
    pub budget: Option<(&'static str, usize, usize)>,
}

/// What one pass added to the set, for the capture facade: the new
/// endpoints in ID order and the objects first retained by this pass. Never
/// a whole plan replacement.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct TargetDelta {
    pub endpoints: Vec<AttachEndpoint>,
    pub objects: Vec<AttachObjectId>,
    /// Keymeta Task 7 (spec §17.4): retained endpoints whose INFO
    /// kind a later pass revoked (conflicting names at a kept
    /// target). The capture downgrades any fresh copy to
    /// usage-only, purges its pending info returns and clears its
    /// INFO_KIND cell; the coordinator drops its rows.
    pub info_revoked: Vec<EndpointId>,
}

impl TargetDelta {
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.endpoints.is_empty() && self.objects.is_empty() && self.info_revoked.is_empty()
    }

    /// Appends a later pass's delta. IDs only grow; the merged window's
    /// attempt order is decided at extend time (`sort_drain_order`), not
    /// by this concatenation.
    pub(crate) fn append(&mut self, mut later: TargetDelta) {
        self.endpoints.append(&mut later.endpoints);
        self.objects.append(&mut later.objects);
        self.info_revoked.append(&mut later.info_revoked);
    }
}

/// One pass's absorption: the delta, the per-module verdicts keyed by
/// physical module identity, the gaps to record, and the verbose-only
/// attach-decision notes.
#[derive(Debug, Default)]
pub(crate) struct AbsorbOutcome {
    pub delta: TargetDelta,
    pub verdicts: BTreeMap<AttachModuleKey, AttachVerdict>,
    pub gaps: Vec<AttachGap>,
    pub decisions: DecisionLog,
    /// Keymeta Task 7 (spec §17.4): endpoints admitted this pass
    /// whose names involve an info function without resolving to
    /// exactly one (the named counted `info_aliased_endpoint` gap).
    pub info_aliased: u64,
    /// Keymeta Task 7 (spec §17.4): retained endpoints this pass
    /// revoked (a later conflicting claim at a kept target). Each
    /// is also counted once in `info_aliased` above.
    pub info_revoked: Vec<EndpointId>,
    /// Every endpoint this plan's active slots matched — freshly
    /// minted or reused — with the positions of its matching slots in
    /// `plan.slots`, in endpoint order. Matching reuses this absorb's
    /// own identity resolution (live reads on the ordinary path,
    /// already-prepared facts on the cgroup path), so setup
    /// classification over it never performs provider reads at
    /// commit, on any publication route.
    pub slot_matches: Vec<(EndpointId, Vec<usize>)>,
}

/// One decision about a file, for the verbose lines of a pass: which branch it
/// took, and on which digests. A file that is known already notes nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AttachDecisionNote {
    pub key: ObjectKey,
    pub path: String,
    pub branch: &'static str,
    /// The digest of the file that is held under the same key.
    pub retained: Option<String>,
    pub incoming: String,
    pub incoming_pre: bool,
}

/// One pass's bounded attach-decision notes. Past the cap further
/// notes drop and `dropped` counts them, so a busy pass degrades to
/// a count instead of flooding verbose output.
#[derive(Debug, Default)]
pub(crate) struct DecisionLog {
    pub notes: Vec<AttachDecisionNote>,
    pub dropped: usize,
}

impl DecisionLog {
    pub(crate) const CAP: usize = 256;

    pub(crate) fn push(&mut self, note: AttachDecisionNote) {
        if self.notes.len() < Self::CAP {
            self.notes.push(note);
        } else {
            self.dropped += 1;
        }
    }
}

pub(crate) const CHANGED_SUBJECT: &str = "inventory attach target changed identity";

/// What the report says of a file that has ended. The bytes can be the same as
/// before: the library was only touched, or written back.
pub(crate) const CHANGED_REASON: &str = "the library file was changed while it was watched; \
     the calls counted until then stay in the report, and from then on it is taken as a new file; \
     calls in between, until it was hooked again, are not counted";

pub(crate) const REFUSED_SUBJECT: &str = "inventory attach set refused module";

pub(crate) const ENDPOINT_RESOURCE: &str = "inventory_endpoints";

pub(crate) const MODULE_RESOURCE: &str = "inventory_attach_modules";

pub(crate) const GAP_OVERFLOW_SUBJECT: &str = "inventory attach set refusal gaps bounded";
