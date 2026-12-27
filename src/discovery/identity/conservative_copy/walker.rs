//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/identity/conservative_copy.rs

use super::*;

// At most two owned resume keys. During measurement each actual allocation
// is paid before its String is allocated. During construction the admitted
// whole-envelope lease covers these buffers. Field order refunds only after
// the owned String has been freed.
#[expect(dead_code, reason = "held: the lease refunds when this drops")]
pub(super) struct RawResume {
    pub(super) raw: RawObjectInstance,
    pub(super) storage: Option<ResourceLease>,
}

#[derive(Default)]
pub(super) struct RawWalker {
    pub(super) ended: bool,
    pub(super) last: Option<RawResume>,
    pub(super) incoming: Option<RawResume>,
}

impl RawWalker {
    pub(super) fn after(&self) -> Option<&RawObjectInstance> {
        self.last.as_ref().map(|key| &key.raw)
    }

    /// One allocation or <=4096 bytes copied. `next` is borrowed directly
    /// from the fenced source at the successor of our paid original key.
    pub(super) fn advance(
        &mut self,
        next: Option<&RawObjectInstance>,
        reserve: &SemanticResourceReserver,
        separately_paid: bool,
    ) -> Result<WalkStep, GraphRefusal> {
        if self.ended {
            return Ok(WalkStep::End);
        }
        let Some(next) = next else {
            self.ended = true;
            return Ok(WalkStep::End);
        };
        if self.incoming.is_none() {
            let storage = if separately_paid {
                Some(
                    reserve
                        .reserve(text_bytes(&next.path)?)
                        .map_err(GraphRefusal::Storage)?,
                )
            } else {
                None
            };
            self.incoming = Some(RawResume {
                raw: RawObjectInstance {
                    mount_namespace: next.mount_namespace,
                    key: next.key,
                    path: String::with_capacity(next.path.len()),
                    prearm: next.prearm,
                    pre_copy_up: next.pre_copy_up,
                },
                storage,
            });
            return Ok(WalkStep::Progress);
        }
        let incoming = self.incoming.as_mut().ok_or(GraphRefusal::Identity)?;
        if copy_text(&mut incoming.raw.path, &next.path) {
            // One old String leaf and its measurement lease die here.
            self.last = self.incoming.take();
            return Ok(WalkStep::Item);
        }
        Ok(WalkStep::Progress)
    }

    pub(super) fn release_one(&mut self) -> bool {
        if self.incoming.take().is_some() {
            return false;
        }
        if self.last.take().is_some() {
            return false;
        }
        true
    }
}

#[derive(PartialEq, Eq)]
pub(super) enum WalkStep {
    Progress,
    Item,
    End,
}

pub(super) struct EntryCopy {
    pub(super) id: PinnedObjectId,
    pub(super) entry: Entry,
    pub(super) field: u8,
}

impl EntryCopy {
    pub(super) fn new(id: PinnedObjectId, old: &Entry) -> Self {
        Self {
            id,
            entry: Entry {
                raw: RawObjectInstance {
                    mount_namespace: old.raw.mount_namespace,
                    key: old.raw.key,
                    path: String::with_capacity(old.raw.path.len()),
                    prearm: old.raw.prearm,
                    pre_copy_up: old.raw.pre_copy_up,
                },
                mapping: old.mapping,
                fd_dev: old.fd_dev,
                file: old.file.clone(),
                kernel: old.kernel.clone(),
                pin: old.pin,
                proof: old.proof.clone(),
                mapped: old.mapped,
                path: String::new(),
                sha256: String::new(),
                build_id: old.build_id.as_ref().map(|_| String::new()),
                abi: old.abi,
                exports: old.exports.clone(),
                function_starts: old.function_starts.clone(),
                getter_present: old.getter_present,
                witness_fault: old.witness_fault,
                overlay: old.overlay,
                pre_copy_up: old.pre_copy_up,
                names: old.names.clone(),
                probed_maps_unproven: old.probed_maps_unproven,
                probed_maps_key: old.probed_maps_key,
                last_ok_ns: std::cell::Cell::new(old.last_ok_ns.get()),
                changed: std::cell::Cell::new(old.changed.get()),
                detected_ns: std::cell::Cell::new(old.detected_ns.get()),
            },
            field: 0,
        }
    }

    pub(super) fn advance(&mut self, old: &Entry) -> bool {
        let (target, original) = match self.field {
            0 => (&mut self.entry.raw.path, old.raw.path.as_str()),
            1 => (&mut self.entry.path, old.path.as_str()),
            2 => (&mut self.entry.sha256, old.sha256.as_str()),
            3 => match (&mut self.entry.build_id, &old.build_id) {
                (Some(target), Some(original)) => (target, original.as_str()),
                _ => {
                    self.field = 4;
                    return false;
                }
            },
            _ => return true,
        };
        if target.capacity() < original.len() {
            // Exactly one known request; no repeated growth or hidden peak.
            target.reserve_exact(original.len());
            return false;
        }
        if copy_text(target, original) {
            self.field += 1;
        }
        false
    }
}

/// One pinned entry whose file share is still to be released. The rest of
/// the entry is plain memory and is dropped when this is made.
pub(super) struct EntryReclaim {
    pub(super) id: PinnedObjectId,
    pub(super) file: TableHandle,
}

impl EntryReclaim {
    pub(super) fn new(id: PinnedObjectId, entry: Entry) -> Self {
        Self {
            id,
            file: entry.file,
        }
    }

    fn live_alias(&self, source: Option<&PinnedObjects>) -> bool {
        source
            .and_then(|pins| pins.by_id.get(&self.id))
            .is_some_and(|held| held.file.ptr_eq(&self.file))
    }

    /// Ok means this share may be dropped. Pure reclamation cannot close the
    /// last descriptor, and an inode, an independently opened descriptor or
    /// a reference count does not prove a live owner of this exact share.
    pub(super) fn release(&self, source: Option<&PinnedObjects>) -> Result<(), GraphRefusal> {
        if self.live_alias(source) {
            Ok(())
        } else {
            Err(GraphRefusal::Identity)
        }
    }

    /// Installed mode: a share no live alias holds moves into the handoff
    /// for the closing thread. A full handoff refuses with the pool's own
    /// storage refusal; the share is never the last one dropped here.
    pub(super) fn release_installed(
        &self,
        source: Option<&PinnedObjects>,
        handoff: &mut RetiredFileHandoff,
        reserve: &SemanticResourceReserver,
    ) -> Result<(), GraphRefusal> {
        if self.live_alias(source) {
            return Ok(());
        }
        handoff.push(self.file.arc()).map_err(|()| {
            reserve
                .reserve(usize::MAX)
                .err()
                .map(GraphRefusal::Storage)
                .unwrap_or(GraphRefusal::Identity)
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Phase {
    New,
    MeasureEntries,
    MeasureExports,
    MeasureClaims,
    MeasureRaws,
    MeasureOwnedRows,
    MeasureOwnedRaws,
    Admit,
    IndexClaims,
    IndexManifest,
    IndexRaws,
    Classify,
    Entries,
    RawMap,
    Ownership,
    RawOwnership,
    Refused,
    Rejected,
    ProvenCollision,
    Ambiguous,
    Published,
    Superseded,
    ApplyRejected,
    Publish,
    Ready,
    Rebinding,
    #[cfg_attr(not(test), expect(dead_code, reason = "only the tests build it"))]
    RebindAborted,
    Installed,
    #[cfg_attr(not(test), expect(dead_code, reason = "only the tests build it"))]
    Reclaim,
    Reclaimed,
}

#[derive(Clone, Copy)]
pub(super) struct SourceFence {
    pub(super) identity: PinCopyCacheId,
    pub(super) revision: u64,
    pub(super) copy_version: u64,
    pub(super) changed: bool,
    pub(super) selection: PinCopyCacheId,
}

impl SourceFence {
    pub(super) fn new(
        source: &PinnedObjects,
        selection: &ConservativePinSelection,
    ) -> Result<Self, GraphRefusal> {
        if source.revision == u64::MAX || source.copy_version == u64::MAX {
            return Err(GraphRefusal::SourceChanged);
        }
        Ok(Self {
            identity: source.copy_source.ok_or(GraphRefusal::Identity)?,
            revision: source.revision,
            copy_version: source.copy_version,
            changed: source.changed.get(),
            selection: selection.identity,
        })
    }

    pub(super) fn check(
        &self,
        source: &PinnedObjects,
        selection: &ConservativePinSelection,
    ) -> Result<(), GraphRefusal> {
        if source.copy_source != Some(self.identity) || selection.identity != self.selection {
            return Err(GraphRefusal::Identity);
        }
        if source.revision != self.revision
            || source.copy_version != self.copy_version
            || source.changed.get() != self.changed
            || source.revision == u64::MAX
            || source.copy_version == u64::MAX
        {
            return Err(GraphRefusal::SourceChanged);
        }
        Ok(())
    }
}

#[expect(dead_code, reason = "held: the leases refund when the backing drops")]
/// Payment for installed canonical pins: the install sink swaps the
/// cursor's output into the canonical and moves these leases here. They
/// stay charged while the canonical holds the installed output; dropping
/// them refunds only after the old canonical was reclaimed.
#[derive(Debug)]
pub(crate) struct InstalledPinsBacking {
    pub(super) claim_backing: Option<ResourceLease>,
    pub(super) backing: Option<ResourceLease>,
    pub(super) header: Option<ResourceLease>,
}

/// Every output/scratch allocation stays with these leases through borrowed
/// Ready and bounded reclamation. There is deliberately no take/swap API.
pub(crate) struct PinnedConservativeCursor {
    pub(super) phase: Phase,
    pub(super) fence: Option<SourceFence>,
    pub(super) required: Option<usize>,
    pub(super) measured: usize,
    pub(super) output: Option<PinnedObjects>,
    pub(super) skipped: Vec<Skipped>,
    pub(super) removed_ids: BTreeSet<PinnedObjectId>,
    pub(super) retained_ids: BTreeSet<PinnedObjectId>,
    pub(super) rejected_ids: BTreeSet<PinnedObjectId>,
    pub(super) removed_raws: BTreeSet<RawObjectInstance>,
    pub(super) retained_raws: BTreeSet<RawObjectInstance>,
    pub(super) walker: RawWalker,
    pub(super) raw_copy: Option<RawObjectInstance>,
    pub(super) raw_action: bool,
    pub(super) entry: Option<EntryCopy>,
    pub(super) reclaim_entry: Option<EntryReclaim>,
    pub(super) claims: Option<(ProcessViewId, ViewClaims)>,
    pub(super) last_id: Option<PinnedObjectId>,
    pub(super) last_view: Option<ProcessViewId>,
    pub(super) active_view: Option<ProcessViewId>,
    pub(super) last_key: Option<ObjectKey>,
    pub(super) last_refused: Option<(ProcessViewId, ObjectKey)>,
    pub(super) bucket: u8,
    pub(super) index: usize,
    pub(super) retired_count: u64,
    pub(super) rebind_owner: Option<PinCopyCacheId>,
    pub(super) installed: Option<PinCopyCacheId>,
    // A growing pin prefix stays with the SAME old H1 backing payment.
    pub(super) rebind_old_pins: Option<(ProcessViewId, std::vec::IntoIter<PinnedObjectId>)>,
    pub(super) rebind_complete: bool,
    // Owners above are released BEFORE the actual extra payment below.
    pub(super) claim_backing: Option<ResourceLease>,
    pub(super) backing: Option<ResourceLease>,
    pub(super) header: Option<ResourceLease>,
}
