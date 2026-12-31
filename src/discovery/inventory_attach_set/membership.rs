//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_attach_set.rs

use super::*;
use crate::discovery::identity::kernel_key::KernelFile;

/// Checked identity of the attachment membership view; exhaustion is terminal.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct AttachRevision(pub(super) Option<u64>);

impl AttachRevision {
    pub(crate) fn sequence(self) -> Option<u64> {
        self.0
    }
}

pub(crate) struct CountMembershipCursor {
    revision: AttachRevision,
    pub(super) endpoint: usize,
    after: Option<AttachModuleKey>,
    modules_after: Option<AttachModuleKey>,
    modules_done: bool,
    header_seen: bool,
}

impl CountMembershipCursor {
    /// Retained cursor keys for the ownership memory row and its
    /// test census.
    pub(crate) fn retained_keys(&self) -> usize {
        usize::from(self.after.is_some()) + usize::from(self.modules_after.is_some())
    }
    /// Independent per-option reads for the memory-row twin: the
    /// twin recomputes the key count from these instead of trusting
    /// `retained_keys` on both sides.
    #[cfg(test)]
    pub(crate) fn option_presence(&self) -> (bool, bool) {
        (self.after.is_some(), self.modules_after.is_some())
    }
}

pub(crate) enum CountMembershipItem {
    Endpoint {
        object: AttachObjectId,
        unknown: bool,
    },
    Module {
        object: AttachObjectId,
        module: AttachModuleKey,
    },
    Unknown,
    Skipped,
}

pub(crate) struct CountMembershipPage {
    pub items: Vec<CountMembershipItem>,
    pub cursor: Option<CountMembershipCursor>,
    pub visited: usize,
}

pub(crate) enum CountMembershipRefusal {
    Stale,
    Exhausted,
    Refused,
}

/// What the set knows about the endpoints one admitted module needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ModuleMembers<'a> {
    /// The module's admitted endpoints, in ID order. Coverage may claim
    /// the module is watched only when every one is attached.
    Known(&'a [EndpointId]),
    /// Admitted, but the membership table was full when it was recorded:
    /// completeness cannot be shown (`inventory_attach_memberships`).
    Unrecorded,
}

/// The membership table's resource name, when its bound is reached.
pub(crate) const MEMBERSHIP_RESOURCE: &str = "inventory_attach_memberships";

/// Membership entries per endpoint of budget. A target two modules claim
/// is one endpoint but two memberships; real providers share few targets.
const MEMBERSHIP_FACTOR: usize = 4;

#[derive(Debug, Clone)]
pub(super) struct ModuleRecord {
    pub(super) endpoints: usize,
    members: Option<Vec<EndpointId>>,
    /// Whether a scan mapped the object under a rendering yet: false while
    /// the module is held only, true from the first admission that reports
    /// it. The witness and count paths admit the membership only then.
    reported: bool,
}

/// The read side the capture facade (Task 6 C3) attaches through. Until it
/// lands, only tests read it.
impl InventoryAttachSet {
    pub(crate) fn count_revision(&self) -> AttachRevision {
        self.count_revision
    }

    pub(crate) fn count_membership_page(
        &self,
        cursor: Option<CountMembershipCursor>,
        revision: AttachRevision,
        item_limit: usize,
    ) -> Result<CountMembershipPage, CountMembershipRefusal> {
        use std::ops::Bound::{Excluded, Unbounded};
        if self.count_revision.0.is_none() {
            return Err(CountMembershipRefusal::Exhausted);
        }
        if revision != self.count_revision
            || cursor
                .as_ref()
                .is_some_and(|cursor| cursor.revision != revision)
        {
            return Err(CountMembershipRefusal::Stale);
        }
        let limit = item_limit.min(128);
        if limit == 0 {
            return Err(CountMembershipRefusal::Refused);
        }
        let mut cursor = cursor.unwrap_or(CountMembershipCursor {
            revision,
            endpoint: 0,
            after: None,
            modules_after: None,
            modules_done: false,
            header_seen: false,
        });
        let mut items = Vec::with_capacity(limit);
        while items.len() < limit {
            if !cursor.modules_done {
                let next = match &cursor.modules_after {
                    Some(after) => self.modules.range((Excluded(after), Unbounded)).next(),
                    None => self.modules.first_key_value(),
                };
                if let Some((key, record)) = next {
                    cursor.modules_after = Some(key.clone());
                    items.push(if record.members.is_none() {
                        CountMembershipItem::Unknown
                    } else {
                        CountMembershipItem::Skipped
                    });
                    continue;
                }
                cursor.modules_done = true;
            }
            let Some(endpoint) = self.endpoints.get(cursor.endpoint) else {
                break;
            };
            if !cursor.header_seen {
                items.push(CountMembershipItem::Endpoint {
                    object: endpoint.object,
                    unknown: self
                        .objects
                        .get(endpoint.object.0 as usize)
                        .is_none_or(|object| object.has_ended()),
                });
                cursor.header_seen = true;
                continue;
            }
            let next = self
                .by_member
                .get(&endpoint.id)
                .and_then(|members| match &cursor.after {
                    Some(after) => members.range((Excluded(after), Unbounded)).next(),
                    None => members.first(),
                });
            if let Some(module) = next {
                cursor.after = Some(module.clone());
                items.push(CountMembershipItem::Module {
                    object: endpoint.object,
                    module: module.clone(),
                });
            } else {
                cursor.endpoint += 1;
                cursor.after = None;
                cursor.header_seen = false;
            }
        }
        let visited = items.len();
        let cursor =
            (cursor.endpoint < self.endpoints.len() || !cursor.modules_done).then_some(cursor);
        Ok(CountMembershipPage {
            items,
            cursor,
            visited,
        })
    }

    pub(super) fn invalidate_count_memberships(&mut self) {
        self.count_revision.0 = self
            .count_revision
            .0
            .and_then(|revision| revision.checked_add(1));
    }

    /// Module records the set holds (bounded by the endpoint budget).
    pub(crate) fn module_records(&self) -> usize {
        self.modules.len()
    }

    /// Per-pass module refusals on the module-record cap
    /// (`inventory_attach_modules` loss counter).
    pub(crate) fn module_record_refusals(&self) -> u64 {
        self.module_record_refusals
    }

    /// Endpoints the module was last admitted with, or `None` when it never
    /// was.
    pub(crate) fn module_endpoints(&self, module: &AttachModuleKey) -> Option<usize> {
        self.modules.get(module).map(|record| record.endpoints)
    }

    /// The stored key of a registry module: identity plus digest, one entry
    /// for one file whether held or reported.
    pub(crate) fn stored_module_key(
        &self,
        identity: crate::discovery::identity::KernelFileIdentity,
        sha256: &str,
    ) -> Option<AttachModuleKey> {
        let key = AttachModuleKey {
            identity,
            sha256: sha256.to_string(),
        };
        self.modules.contains_key(&key).then_some(key)
    }

    /// The kernel's own file behind a held module, where the kernel told it.
    pub(crate) fn kernel_file(&self, module: &AttachModuleKey) -> Option<KernelFile> {
        let mut held = self.by_file.get(module)?.iter();
        held.find_map(|object| self.target(*object)?.kernel_file())
    }

    /// Whether the stored module was reported by a scan yet (see
    /// [`ModuleRecord`]): the witness admits only reported memberships.
    pub(crate) fn module_reported(&self, module: &AttachModuleKey) -> bool {
        self.modules
            .get(module)
            .is_some_and(|record| record.reported)
    }

    /// The admitted modules whose recorded membership holds `endpoint`
    /// (Task 6 C4): what a native witness of that endpoint is use of. A
    /// module whose membership is unrecorded is never listed.
    pub(crate) fn modules_with_member(
        &self,
        endpoint: EndpointId,
    ) -> impl Iterator<Item = &AttachModuleKey> {
        self.by_member.get(&endpoint).into_iter().flatten()
    }

    /// Whether the functions of this file have belonged to one module only, for
    /// as long as the file is hooked. Then every call through it is a use of
    /// that module, whenever it was made and whatever is known of the program.
    /// `false` also when it cannot be told.
    pub(crate) fn had_one_owner(&self, object: AttachObjectId) -> bool {
        !self.owners_unrecorded
            && matches!(self.owners.get(&object), Some(Some(_)))
            && self
                .objects
                .get(object.0 as usize)
                .is_some_and(|object| !object.has_ended())
    }

    /// Test-only: as if some file had several owners, so that a change of the
    /// owner is possible.
    #[cfg(test)]
    pub(crate) fn forget_owners_for_test(&mut self) {
        self.owners_unrecorded = true;
    }

    /// The endpoints one admitted module holds, or `None` when the set
    /// never admitted it. The capture coverage producer (Task 6 C3) reads
    /// this to tell a completely attached module from a partial one.
    pub(crate) fn module_members(&self, module: &AttachModuleKey) -> Option<ModuleMembers<'_>> {
        self.modules
            .get(module)
            .map(|record| match &record.members {
                Some(members) => ModuleMembers::Known(members),
                None => ModuleMembers::Unrecorded,
            })
    }
}

impl InventoryAttachSet {
    /// The endpoint IDs a module's demand maps to right now, in ID order:
    /// its retained targets (kept and just added), never its refused ones.
    /// A library and its copy with the same bytes are one module; the
    /// endpoints of the one stay when a pass saw only the other.
    pub(super) fn members_of(
        &self,
        key: &AttachModuleKey,
        wanted: &BTreeSet<(PinnedObjectId, u64)>,
        resolved: &BTreeMap<PinnedObjectId, Resolution>,
    ) -> Vec<EndpointId> {
        let mut members: Vec<EndpointId> = wanted
            .iter()
            .filter_map(|(object, offset)| match resolved.get(object) {
                Some(Resolution::Known(retained)) => {
                    self.by_endpoint.get(&(*retained, *offset)).copied()
                }
                _ => None,
            })
            .collect();
        let file = |id: &EndpointId| self.endpoints[id.0 as usize].object;
        let seen: BTreeSet<AttachObjectId> = members.iter().map(file).collect();
        let is_other_file = |id: &EndpointId| {
            !self.objects[file(id).0 as usize].has_ended()
                && !seen.contains(&file(id))
                && self.by_file.get(key).is_some_and(|files| {
                    files.contains(&file(id)) && files.iter().any(|object| seen.contains(object))
                })
        };
        let previous = self.modules.get(key).and_then(|it| it.members.as_ref());
        let others = previous.into_iter().flatten().copied();
        members.extend(others.filter(is_other_file));
        members.sort_unstable();
        members.dedup();
        members
    }

    /// Replaces one module's record. Past the membership bound the module
    /// stays admitted with its count, but its membership is unrecorded.
    /// The drain hint still learns this admission's size, so an unrecorded
    /// small module keeps its SJF priority.
    ///
    /// The endpoints of a file that has ended leave the record, which says what
    /// is hooked now, but stay the module's: old and new file are one module
    /// when their number and bytes are the same, or when the file is only one
    /// of several that the module's functions are in.
    pub(super) fn record_module(
        &mut self,
        key: &AttachModuleKey,
        endpoints: usize,
        members: Vec<EndpointId>,
        reported: bool,
    ) {
        for member in &members {
            let hint = &mut self.drain_hint[member.0 as usize];
            *hint = (*hint).min(endpoints);
        }
        let previous = self.modules.get(key).and_then(|it| it.members.as_ref());
        let leaving: Vec<EndpointId> = previous
            .into_iter()
            .flatten()
            .filter(|id| {
                let object = self.endpoints[id.0 as usize].object;
                !self.objects[object.0 as usize].has_ended()
            })
            .copied()
            .collect();
        let bound = self.limit().saturating_mul(MEMBERSHIP_FACTOR);
        let others = self.memberships - leaving.len();
        let members = (others + members.len() <= bound).then_some(members);
        let reported = self.modules.get(key).is_some_and(|it| it.reported) || reported;
        if self.modules.get(key).is_none_or(|previous| {
            previous.endpoints != endpoints
                || previous.members != members
                || previous.reported != reported
        }) {
            self.invalidate_count_memberships();
        }
        self.memberships = others + members.as_ref().map_or(0, Vec::len);
        for member in &leaving {
            if let Some(modules) = self.by_member.get_mut(member) {
                modules.remove(key);
                if modules.is_empty() {
                    self.by_member.remove(member);
                }
            }
        }
        self.owners_unrecorded |= members.is_none();
        for member in members.iter().flatten() {
            let object = self.endpoints[member.0 as usize].object;
            let owner = self
                .owners
                .entry(object)
                .or_insert_with(|| Some(key.clone()));
            if owner.as_ref().is_some_and(|owner| owner != key) {
                *owner = None;
            }
            self.by_member
                .entry(*member)
                .or_default()
                .insert(key.clone());
        }
        self.modules.insert(
            key.clone(),
            ModuleRecord {
                endpoints,
                members,
                reported,
            },
        );
    }
}
