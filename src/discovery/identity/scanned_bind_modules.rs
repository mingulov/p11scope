//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/identity.rs

use super::*;

pub(super) fn record_scanned_candidate(
    pinned: &mut PinnedObjects,
    view: ProcessViewId,
    raw: RawObjectInstance,
    candidate: Result<Entry, PinOutcome>,
    skipped: &mut Vec<Skipped>,
    retries: bool,
) {
    match candidate {
        Ok(entry) => {
            // A view that already refused this key contradicts itself by
            // filing it now: group-reject like the reverse order, so the
            // pairing is order-free. Other views' refusals never poison
            // this filing.
            if pinned.refused_keys.contains(&(view, entry.raw.key)) {
                pinned.reject_observation(entry.raw.key);
                // The filed observation proves the earlier refusal
                // now contradicts its own view. Mark the key as a
                // replayable proven collision so the contradiction
                // survives absorb into the committed set; a bare
                // unproven rejected-key mark is not replayable.
                pinned.proven_collision_keys.insert(entry.raw.key);
                pinned.ambiguous_keys.insert(entry.raw.key);
                skipped.push(Skipped {
                    subject: entry.raw.path.clone(),
                    reason: "refused observation contradicts filed observation".to_string(),
                });
            } else if let Some(id) = pinned.insert_entry(entry, skipped) {
                pinned.ownership.entry(view).or_default().pins.push(id);
                pinned
                    .raw_ownership
                    .entry(view)
                    .or_default()
                    .file_fresh(raw);
            }
        }
        // Retryable waits keep the wait arm exactly as before: the pin
        // waits for the next tick with the whole view. No outcome here
        // rejects the key.
        Err(PinOutcome::Wait { reason, .. }) => {
            // Out of handles: the open waits for the next tick — or
            // names the terminal wait when the lane never retries
            // (one-shot inspect). No key rejection — nothing was
            // proven about the file — just the counted named gap; the
            // admission loops defer the view so the next tick retries
            // the whole scan.
            let tail = if retries {
                "the pin waits for the next tick"
            } else {
                "the run does not retry"
            };
            skipped.push(Skipped {
                subject: PIN_WAIT_SUBJECT.into(),
                reason: format!("{}: {reason}; {tail}", raw.path),
            });
        }
        Err(PinOutcome::Unproven { cause, reason }) => {
            // Controller ruling 17:27 (B1): an UNAVAILABLE observation
            // is unknown, not contradicting — it files its named skip
            // and publishes no ambiguity, and never disproves a proven
            // peer (ruling 11:38 (1)). Only REFUSED or contradicting
            // observations take the I4 fail-closed path below.
            if cause.is_unavailable() {
                skipped.push(Skipped {
                    subject: raw.path,
                    reason,
                });
                return;
            }
            // A missing identity fails this observation only: scrub its
            // possibly-partial filing and mark the refusal, but never
            // group-reject the key by itself. Refusal pairs publish
            // ambiguity; a later filing by the same view contradicts it.
            if !raw.pre_copy_up {
                // Only this generation's fresh filing contradicts: carried
                // rows of a previous generation prove nothing about it.
                let view_filed = pinned.raw_ownership.get(&view).is_some_and(|raws| {
                    raws.is_fresh() && raws.iter().any(|filed| filed.key == raw.key)
                });
                pinned.scrub_observation(view, &raw);
                if !pinned.has_pre_copy_up_for_key(raw.key) {
                    let pair = pinned
                        .refused_keys
                        .iter()
                        .any(|(other, key)| *other != view && *key == raw.key);
                    pinned.refused_keys.insert((view, raw.key));
                    if view_filed || pair {
                        pinned.ambiguous_keys.insert(raw.key);
                    }
                }
            }
            skipped.push(Skipped {
                subject: raw.path,
                reason,
            });
        }
        Err(outcome @ PinOutcome::Gone { .. }) => {
            // The view died mid-pin: loss, not forgery evidence. File the
            // gap like a refusal but leave the key (and every live view's
            // pins on it) alone; unlike a wait, this never defers.
            skipped.push(Skipped {
                subject: raw.path,
                reason: outcome.reason().to_string(),
            });
        }
    }
}

/// Collapses only scan-owned overlay aliases that have matching pinned metadata and
/// digests. Manifest aliases remain exact inputs: the overlay heuristic never gives
/// them a scan peer's capture-local identity.
pub fn canonicalize_scanned_overlays(pinned: &mut PinnedObjects) -> (usize, Vec<Skipped>) {
    let mut first: BTreeMap<(Pin, &str), PinnedObjectId> = BTreeMap::new();
    let mut canonical: BTreeMap<PinnedObjectId, PinnedObjectId> = BTreeMap::new();
    let mut lost = Vec::new();
    for (id, entry) in &pinned.by_id {
        if entry.sha256.is_empty() || !entry.overlay || !pinned.aliases_are_scan_only(*id) {
            continue;
        }
        match first.entry((entry.pin, entry.sha256.as_str())) {
            std::collections::btree_map::Entry::Vacant(slot) => {
                slot.insert(*id);
            }
            std::collections::btree_map::Entry::Occupied(kept) => {
                let kept = *kept.get();
                canonical.insert(*id, kept);
                lost.push(overlay_uncertainty(entry, &pinned.by_id[&kept]));
            }
        }
    }
    for id in pinned.raw_to_id.values_mut() {
        if let Some(kept) = canonical.get(id) {
            *id = *kept;
        }
    }
    for claims in pinned.ownership.values_mut() {
        claims.remap(&canonical);
    }
    // The folded-away IDs merge by identical bytes, so their entries
    // re-prove against the kept entry; their carried pairs are
    // scrubbed rather than remapped (fail-closed).
    pinned.scrub_proven_targets(canonical.keys().copied());
    for (id, kept) in &canonical {
        pinned.by_id.remove(id);
        if let Some(kept) = pinned.by_id.get_mut(kept) {
            kept.collapsed = true;
        }
    }
    if !canonical.is_empty() {
        pinned.bump_revision();
    }
    pinned.overlay_uncertain |= !canonical.is_empty();
    (canonical.len(), lost)
}

/// Refusal suffix for a forwarded bootstrap the pinned target does not
/// define, appended to the target path. Shared by both bind paths, so the
/// refusal reads identically however the table was bound.
pub(crate) const UNVERIFIED_FORWARD_REFUSAL: &str =
    " does not define C_GetFunctionList at the forwarded offset; entry was not attached";

/// Refusal suffix for a forwarded `C_GetInterface` the pinned target does
/// not define, appended to the target path. Shared by both bind paths.
pub(super) const UNVERIFIED_INTERFACE_FORWARD_REFUSAL: &str =
    " does not define C_GetInterface at the forwarded offset; entry was not attached";

/// Refusal suffix for a forwarded `C_GetInterfaceList` the pinned target
/// does not define, appended to the target path. Shared by both bind paths.
pub(super) const UNVERIFIED_INTERFACE_LIST_FORWARD_REFUSAL: &str =
    " does not define C_GetInterfaceList at the forwarded offset; entry was not attached";

/// The refusal suffix for a cross-object forward of `name` the pinned
/// target does not define. Call only with a [`forwardable_getter`] name;
/// any other name reads as the bootstrap refusal.
pub(crate) fn unverified_forward_refusal(name: &str) -> &'static str {
    match name {
        "C_GetInterface" => UNVERIFIED_INTERFACE_FORWARD_REFUSAL,
        "C_GetInterfaceList" => UNVERIFIED_INTERFACE_LIST_FORWARD_REFUSAL,
        _ => UNVERIFIED_FORWARD_REFUSAL,
    }
}

/// Whether `name` is a typed getter whose slot may legitimately forward
/// out of its module by ordinary linker interposition: every provider
/// exports `C_GetFunctionList`, and 3.x providers export the interface
/// getters, so the first one loaded wins the relocation by name (seen
/// live under p11-kit-proxy). Only these three names ever verify as
/// forwards; any other cross-object entry is kept without proof by the
/// default bind and can never satisfy the layout exemption. The strict
/// bind additionally requires a function-entry proof for every
/// uncorroborated entry (see `bind_scanned_modules_strict`).
pub(crate) fn forwardable_getter(name: &str) -> bool {
    matches!(
        name,
        "C_GetFunctionList" | "C_GetInterface" | "C_GetInterfaceList"
    )
}

/// Whether a getter entry forwarded out of its module is a genuine linker
/// interposition: the pinned target object's own `.dynsym` definitions
/// must define that SAME name exactly at the entry's file offset. The
/// dynamic linker resolves that relocation by name, so a genuine forward
/// always satisfies this; a wrong export, a stale mapping, or a
/// non-provider target (no standard exports) stays unproven and the entry
/// is refused at bind time, keeping export agreement fail-closed. Pure
/// over caller-held pin evidence — no I/O. Both bind paths
/// ([`bind_scanned_modules`] and the conservative cursor's `EntryResolve`)
/// apply it identically. Amendment 22:45 2026-11-11: generalized past
/// `C_GetFunctionList` to the two 3.x interface getters, which interpose
/// the same way; the standard-layout core exempts only forwards verified
/// here.
pub(crate) fn forwarded_bootstrap_verified(
    entry: &ScannedEntry,
    target_exports: &[(String, u64)],
) -> bool {
    forwardable_getter(entry.name)
        && target_exports
            .iter()
            .any(|(name, offset)| name == entry.name && *offset == entry.file_offset)
}

/// Which views may own claims in one bind: the single claim-authority
/// value for a candidate rebuild (merge-ownership spec §3). The binder —
/// the one site that grants claims — files ownership claims for a bound
/// module if and only if its view is authorized. Carried modules still
/// bind (their exact attached targets ride into the plan); they file
/// nothing, however their pins are claimed elsewhere. Suppression is
/// per-view retirement provenance, never per-object claimed-ness: a live
/// co-owner's claims on a shared pin neither authorize nor disturb the
/// retired view.
#[derive(Debug, Clone)]
pub(crate) enum ClaimAuthority {
    /// Fresh-scan binds with no carried modules (initial rebuild,
    /// read-only snapshots, offline inspection): every bound view owns.
    All,
    /// Candidate rebuilds: exactly these views own claims.
    Views(BTreeSet<ProcessViewId>),
}

impl ClaimAuthority {
    /// Authority for one candidate rebuild from its tick events:
    /// `((live ∪ fresh) − retired) ∪ declined`. Still-listed retiring
    /// views lose to the retired set; explicitly retained declined views
    /// win over it. Every other view — carried, dropped, unknown — owns
    /// nothing. This constructor is the only authority derivation; entry
    /// points declare tick events, never suppression sets.
    pub(crate) fn candidate(
        live: &BTreeSet<ProcessViewId>,
        fresh: &BTreeSet<ProcessViewId>,
        declined: &BTreeSet<ProcessViewId>,
        retired: &BTreeSet<ProcessViewId>,
    ) -> Self {
        let mut authorized: BTreeSet<ProcessViewId> = live.union(fresh).copied().collect();
        for view in retired {
            authorized.remove(view);
        }
        authorized.extend(declined.iter().copied());
        Self::Views(authorized)
    }

    /// Reserved bytes for a terminal authority over `views` live views
    /// (merge-ownership spec §7 E13): the value plus the worst-case
    /// tree nodes, under the same node accounting as the pin-selection
    /// bound. The sealed set only shrinks after the build, so a
    /// reservation for the live count covers every smaller sealed set.
    pub(crate) fn storage_bound(views: usize) -> Option<usize> {
        std::mem::size_of::<Self>()
            .checked_add(conservative_pin_tree_bytes::<ProcessViewId, ()>(views)?)
    }

    pub(crate) fn authorizes(&self, view: ProcessViewId) -> bool {
        match self {
            Self::All => true,
            Self::Views(views) => views.contains(&view),
        }
    }

    /// Views whose entries the choke scrubs after the bind: ridden views
    /// outside the authority, plus views retired by name this tick (their
    /// entries are already gone in the usual case; the scrub converges
    /// anything a caller forgot and anything the pre-fix bug filed).
    /// Views that rode nothing and retired on no tick are untouched, so
    /// manifest and pre-arm ownership outside the bind is preserved.
    pub(crate) fn denied(
        &self,
        ridden: &BTreeSet<ProcessViewId>,
        retired: &BTreeSet<ProcessViewId>,
    ) -> Vec<ProcessViewId> {
        ridden
            .union(retired)
            .copied()
            .filter(|view| !self.authorizes(*view))
            .collect()
    }
}

/// Resolves every process-view-local mapping reference to its final capture-local
/// opened identity. It does not apply overlay heuristics, so callers can bind after
/// manifest absorption without moving manifest authority between scan peers.
/// Files claims for every bound module: only for fresh-scan binds with no
/// carried modules. Candidate rebuilds use
/// `bind_scanned_modules_strict_gated` (crate-internal).
pub fn bind_scanned_modules(
    modules: &[ScannedModule],
    pinned: &mut PinnedObjects,
) -> (Vec<ReconciledModule>, Vec<Skipped>) {
    bind_scanned_modules_inner(modules, pinned, false, &ClaimAuthority::All)
}

/// The attach-path bind: like [`bind_scanned_modules`], but a table no
/// corroboration stands behind (no live provider return, no manifest
/// agreement) must prove every entry is a function entry — export
/// agreement (the pinned target's own `.dynsym` defining the same name
/// at the same offset) or a proven function start (any `STT_FUNC`
/// definition or `.eh_frame_hdr` FDE start at that offset) — or the
/// entry is refused with a named counted gap. An uncorroborated decode
/// of a table-mimicking provider (haskoki's GHC static data) would
/// otherwise plant uprobes at garbage offsets in whatever file the
/// decode resolved into, and the target dies executing them. Corroborated
/// tables bind exactly as below. The live-candidate choke uses
/// [`bind_scanned_modules_strict_gated`] (this proof plus claim
/// authority); only the semantics snapshot keeps the default.
pub(crate) fn bind_scanned_modules_strict(
    modules: &[ScannedModule],
    pinned: &mut PinnedObjects,
) -> (Vec<ReconciledModule>, Vec<Skipped>) {
    bind_scanned_modules_inner(modules, pinned, true, &ClaimAuthority::All)
}

/// The attach-path gated bind: the [`bind_scanned_modules_strict`]
/// proof for uncorroborated tables plus the [`ClaimAuthority`] claim
/// authority. Every live-candidate rebuild uses this: target safety and
/// carried claimlessness together.
pub(crate) fn bind_scanned_modules_strict_gated(
    modules: &[ScannedModule],
    pinned: &mut PinnedObjects,
    authority: &ClaimAuthority,
) -> (Vec<ReconciledModule>, Vec<Skipped>) {
    bind_scanned_modules_inner(modules, pinned, true, authority)
}

/// The lost-stream row for a run-persistent learned module's
/// refused entry: the finite learned-tables row, like the
/// module-level arms. The table keeps the per-entry detail for its
/// local consumers; the lost stream names the learned capture
/// input, since a path-carrying row would collapse to the generic
/// discovery row and hide which input lost its tables.
pub(super) fn learned_table_unbound_skip() -> Skipped {
    Skipped {
        subject: crate::render::LEARNED_SKIP_SUBJECT.into(),
        reason: crate::render::LEARNED_TABLE_UNBOUND_REASON.into(),
    }
}

pub(super) fn bind_scanned_modules_inner(
    modules: &[ScannedModule],
    pinned: &mut PinnedObjects,
    strict_uncorroborated: bool,
    authority: &ClaimAuthority,
) -> (Vec<ReconciledModule>, Vec<Skipped>) {
    pinned.bump_copy_version();
    let mut reconciled = Vec::new();
    let mut lost = Vec::new();
    for module in modules {
        // A rejected module key never binds, even when its plain raw
        // still resolves to the witness-kept pre-copy-up file: the
        // key failed closed, so no identity under it is comparable.
        // Rebuild and snapshot binds carry no engine pre-filter, so
        // the choke refuses here for every caller.
        let object = if pinned.rejects(module.key) {
            None
        } else {
            pinned.id_for_scanned_with_carry(
                module,
                module.key,
                &module.path,
                !authority.authorizes(module.view),
            )
        };
        let Some(object) = object else {
            // A run-persistent learned module that cannot bind names
            // the finite learned-tables row: its path-carrying skip
            // would collapse to the generic discovery row and hide
            // which capture input lost its tables.
            if module.view == crate::discovery::engine::Engine::RUN_LEARNED_VIEW_ID {
                lost.push(Skipped {
                    subject: crate::render::LEARNED_SKIP_SUBJECT.into(),
                    reason: crate::render::LEARNED_TABLE_UNBOUND_REASON.into(),
                });
            } else {
                lost.push(Skipped {
                    subject: module.path.clone(),
                    reason: "module has no comparable pinned identity; it was not attached".into(),
                });
            }
            continue;
        };
        if module.decoder_abi.is_some_and(|decoded| {
            pinned
                .abi_for(object)
                .is_none_or(|inspected| inspected != decoded)
        }) {
            // Same dedicated row as total identity loss above: a
            // run-persistent learned module whose tables cannot bind
            // names the learned input, never a path-carrying row
            // that collapses to the generic discovery row.
            if module.view == crate::discovery::engine::Engine::RUN_LEARNED_VIEW_ID {
                lost.push(Skipped {
                    subject: crate::render::LEARNED_SKIP_SUBJECT.into(),
                    reason: crate::render::LEARNED_TABLE_UNBOUND_REASON.into(),
                });
            } else {
                lost.push(Skipped {
                    subject: module.path.clone(),
                    reason: "module decoder ABI disagrees with its retained pinned identity; its tables were not attached"
                        .into(),
                });
            }
            continue;
        }
        let mut scanned = module.clone();
        // A run-persistent learned module's refused entries name the
        // finite learned-tables row in the lost stream (the table
        // keeps the per-entry detail); every other module files the
        // per-entry row in both.
        let learned_view = module.view == crate::discovery::engine::Engine::RUN_LEARNED_VIEW_ID;
        let mut entry_objects = Vec::with_capacity(scanned.tables.len());
        let mut forward_verified = Vec::with_capacity(scanned.tables.len());
        // Entries of one module name few distinct (object, path) pairs, and
        // the lookup reads only this module and the raw map, which nothing
        // in this loop changes: resolve each pair once (the lookup
        // normalizes and allocates the path on every call).
        let mut resolved: BTreeMap<(ObjectKey, &str), Option<PinnedObjectId>> = BTreeMap::new();
        for (table, original) in scanned.tables.iter_mut().zip(&module.tables) {
            let mut ids = Vec::with_capacity(table.entries.len());
            let mut verified = Vec::with_capacity(table.entries.len());
            let mut kept = Vec::with_capacity(table.entries.len());
            debug_assert_eq!(table.entries, original.entries);
            // Corroborated by a live provider return or a
            // structurally agreeing manifest: something besides
            // shape vouches that these slots are real code
            // pointers. Anything else is a heuristic decode.
            let corroborated = original.live_return || original.manifest_supported;
            for (entry, original) in std::mem::take(&mut table.entries)
                .into_iter()
                .zip(&original.entries)
            {
                // A rejected dependency key never binds, even when
                // its plain raw still resolves to the witness-kept
                // pre-copy-up file: binding it would credit calls at
                // the unproven file's offsets under the kept file's
                // name. Same-file entries are exempt: a rejected
                // module key drops the whole module above.
                let target = if original.object != module.key && pinned.rejects(original.object) {
                    None
                } else {
                    *resolved
                        .entry((original.object, original.object_path.as_str()))
                        .or_insert_with(|| {
                            pinned.id_for_scanned_with_carry(
                                module,
                                original.object,
                                &original.object_path,
                                !authority.authorizes(module.view),
                            )
                        })
                };
                match target {
                    Some(id)
                        if matches!(
                            (pinned.abi_for(id), pinned.abi_for(object)),
                            (Some(target), Some(provider)) if target == provider
                        ) =>
                    {
                        // A cross-object getter forward must resolve by
                        // name in the pinned target's own exports; anything
                        // else is refused, keeping export agreement
                        // fail-closed (see `forwarded_bootstrap_verified`).
                        // The verdict is recorded per entry: the
                        // standard-layout core exempts only forwards the
                        // binder proved, never a retained entry whose
                        // producer bypassed this check.
                        let verified_forward = entry.object != module.key
                            && forwarded_bootstrap_verified(&entry, &pinned.exports_for(id));
                        // Strict bind only: an uncorroborated table is a
                        // heuristic decode, so every entry — cross-object
                        // and same-file — proves it is a function entry:
                        // export agreement (the pinned target's own
                        // `.dynsym` defining the same name at the same
                        // offset) or a proven function start (any
                        // `STT_FUNC` definition or `.eh_frame_hdr` FDE
                        // start at that offset). Anything else is refused
                        // (see `bind_scanned_modules_strict`). The proof
                        // lookups run only when the cheap strictness and
                        // corroboration gates already passed, so the
                        // default bind pays nothing here.
                        if entry.object != module.key
                            && forwardable_getter(entry.name)
                            && !verified_forward
                        {
                            let skip = Skipped {
                                subject: entry.name.to_string(),
                                reason: format!(
                                    "{}{}",
                                    entry.object_path,
                                    unverified_forward_refusal(entry.name)
                                ),
                            };
                            table.unpinned.push(skip.clone());
                            if learned_view {
                                lost.push(learned_table_unbound_skip());
                            } else {
                                lost.push(skip);
                            }
                        } else if strict_uncorroborated && !corroborated && {
                            // Carried proof (retention): this pin set
                            // proved the offset when first bound, so a
                            // retention re-bind keeps it without
                            // re-proof and without a drop. Anything
                            // else must prove fresh below or refuse.
                            if pinned.proven_targets.contains(&(id, entry.file_offset)) {
                                false
                            } else {
                                let fresh = pinned.exports_for(id).iter().any(|(name, offset)| {
                                    name == entry.name && *offset == entry.file_offset
                                }) || pinned
                                    .function_starts_for(id)
                                    .binary_search(&entry.file_offset)
                                    .is_ok();
                                if fresh {
                                    pinned.proven_targets.insert((id, entry.file_offset));
                                }
                                !fresh
                            }
                        } {
                            let skip = Skipped {
                                subject: entry.name.to_string(),
                                reason: format!(
                                    "{} does not define {} at the uncorroborated offset and the offset is not a proven function entry; entry was not attached",
                                    entry.object_path, entry.name
                                ),
                            };
                            table.unpinned.push(skip.clone());
                            if learned_view {
                                lost.push(learned_table_unbound_skip());
                            } else {
                                lost.push(skip);
                            }
                        } else {
                            ids.push(id);
                            verified.push(verified_forward);
                            kept.push(entry);
                        }
                    }
                    candidate => {
                        let skip = Skipped {
                            subject: entry.name.to_string(),
                            reason: if candidate.is_some() {
                                format!(
                                    "{} has a different target ABI from its provider; entry was not attached",
                                    entry.object_path
                                )
                            } else {
                                format!(
                                    "{} could not be reconciled to a comparable pinned object; entry was not attached",
                                    entry.object_path
                                )
                            },
                        };
                        table.unpinned.push(skip.clone());
                        if learned_view {
                            lost.push(learned_table_unbound_skip());
                        } else {
                            lost.push(skip);
                        }
                    }
                }
            }
            table.entries = kept;
            entry_objects.push(ids);
            forward_verified.push(verified);
        }
        // The one grant site: claims file if and only if the view is
        // authorized. Unauthorized (carried) views still reconcile below.
        if authority.authorizes(module.view) {
            let claims = pinned.ownership.entry(module.view).or_default();
            claims
                .tables
                .extend(std::iter::repeat_n(object, scanned.tables.len()));
            claims.pins.push(object);
            for (table, ids) in scanned.tables.iter().zip(&entry_objects) {
                for (entry, id) in table.entries.iter().zip(ids) {
                    claims.targets.push((*id, entry.file_offset));
                    claims.pins.push(*id);
                }
            }
        }
        let (getter_present, witness_fault) = pinned.export_witness_flags_for(object);
        reconciled.push(ReconciledModule {
            scanned,
            object,
            entry_objects,
            forward_verified,
            exports: pinned.exports_for(object),
            getter_present,
            witness_fault,
        });
    }
    (reconciled, lost)
}

/// Resolves every process-view-local mapping reference to a capture-local opened
/// object. Ordinary identities merge only when their complete mapping identity,
/// pin metadata, and digest agree. The bounded overlayfs heuristic is scan-only and
/// preserves all process views while publishing uncertainty.
pub fn reconcile_scanned_modules(
    modules: &[ScannedModule],
    pinned: &mut PinnedObjects,
) -> (Vec<ReconciledModule>, usize, Vec<Skipped>) {
    let (collapsed, mut lost) = canonicalize_scanned_overlays(pinned);
    let (reconciled, binding_lost) = bind_scanned_modules(modules, pinned);
    lost.extend(binding_lost);
    (reconciled, collapsed, lost)
}

pub(super) fn pin_scanned_object(
    view: &ProcessView,
    raw: RawObjectInstance,
    scanned: Option<FileIdentity>,
    pre_open: Option<u32>,
    pinned_identity: ReadPinnedIdentity<'_>,
    mounts: &mut MountTableCache,
    budget: &mut CaptureWorkBudget,
) -> Result<ProvedEntry, PinOutcome> {
    let proof = pin_scanned_object_inner(
        view,
        raw,
        scanned,
        pre_open,
        pinned_identity,
        mounts,
        budget,
    );
    classify_scan_proof(view, budget, proof)
}

pub(super) fn classify_scan_proof(
    view: &ProcessView,
    budget: &CaptureWorkBudget,
    proof: Result<ProvedEntry, PinOutcome>,
) -> Result<ProvedEntry, PinOutcome> {
    match proof {
        Err(outcome @ PinOutcome::Unproven { .. }) => {
            let reason = outcome.reason().to_string();
            if view.original_exited() == Ok(true) {
                // Only an exited view can downgrade this refusal to a
                // local gap and leave live pins for this key intact.
                Err(PinOutcome::gone(reason))
            } else if crate::discovery::scan::names_capture_budget_stop(&reason)
                && !reason.contains(crate::discovery::scan::COLLECTION_STOP_REASON)
            {
                // A fresh tick may fix budget pressure. Rejecting the
                // key here would lose coverage in every live view.
                // A zero cap can never recover. Respect an explicit
                // collection stop without retrying.
                let limits = budget.limits();
                let futile = limits.total_bytes == 0
                    || limits.per_object_bytes == 0
                    || budget.work_ceiling() == 0;
                if futile {
                    Err(outcome)
                } else {
                    // Sites classify exact stops. For a composed reason,
                    // use the first contained stop as the wait cause.
                    let cause = [
                        (
                            crate::discovery::scan::WORK_CEILING_REASON,
                            WaitCause::WorkCeiling,
                        ),
                        (
                            crate::discovery::scan::SCAN_DEADLINE_REASON,
                            WaitCause::Deadline,
                        ),
                        (
                            crate::discovery::scan::SCAN_CLOCK_REASON,
                            WaitCause::ClockUnavailable,
                        ),
                        (
                            crate::discovery::scan::IO_CEILING_REASON,
                            WaitCause::IoCeiling,
                        ),
                        (
                            crate::discovery::scan::TABLE_WINDOW_CEILING_REASON,
                            WaitCause::TableWindowCeiling,
                        ),
                        (
                            crate::discovery::scan::INTERFACE_WINDOW_CEILING_REASON,
                            WaitCause::InterfaceWindowCeiling,
                        ),
                    ]
                    .into_iter()
                    .find(|(stop, _)| reason.contains(stop))
                    .map(|(_, cause)| cause);
                    match cause {
                        Some(cause) => Err(PinOutcome::wait(cause, reason)),
                        None => Err(outcome),
                    }
                }
            } else {
                Err(outcome)
            }
        }
        outcome => outcome,
    }
}

pub(super) fn pin_scanned_object_inner(
    view: &ProcessView,
    raw: RawObjectInstance,
    scanned: Option<FileIdentity>,
    pre_open: Option<u32>,
    pinned_identity: ReadPinnedIdentity<'_>,
    mounts: &mut MountTableCache,
    budget: &mut CaptureWorkBudget,
) -> Result<ProvedEntry, PinOutcome> {
    // A pre-copy-up raw reopens its proven mount-table candidate, not the
    // merged path: the candidate list is recomputed from the same target
    // table the scan proved against, and the scanned check below binds
    // the reopened file to the proof. Any divergence refuses the pin.
    let pre_path: Option<PathBuf> = if raw.pre_copy_up {
        let Some(index) = pre_open else {
            return Err(PinOutcome::for_pre_proof_missing(
                "a pre-copy-up pin without a proven candidate index was refused",
            ));
        };
        let text = match view.open_then_cached_mountinfo(|_| Ok(()), mounts, budget) {
            Ok(((), text)) => text,
            Err(error) => {
                return Err(PinOutcome::for_pre_copy_up_mountinfo_error(view, error));
            }
        };
        let candidates =
            crate::discovery::scan::lower_candidates_from_mountinfo(text, Path::new(&raw.path));
        match candidates.get(index as usize) {
            Some(candidate) => Some(candidate.clone()),
            None => {
                return Err(PinOutcome::for_pre_candidate_diverged());
            }
        }
    } else {
        None
    };
    // A merged path opens through the target's own filesystem view: a
    // container's object is never copied out. A lower candidate instead
    // opens in the observer's mount namespace — lowerdir paths are
    // recorded at mount time in the mounter's namespace, which a
    // container cannot see under its own root — and resolves through
    // the observer's table to match (a host fd's mount id is absent
    // from the target's table by construction).
    let (file, found) = match &pre_path {
        Some(candidate) => {
            let file = open_object_errno(candidate)
                .map_err(|error| PinOutcome::for_open_object_error(view, error))?;
            let found = identity_of(&file, budget).map_err(PinOutcome::for_mapping_unavailable)?;
            (file, found)
        }
        None => {
            let (open, mountinfo) = view
                .open_then_cached_mountinfo(
                    |filesystem| Ok(filesystem.open_mapped_object(Path::new(&raw.path))),
                    mounts,
                    budget,
                )
                .map_err(|error| PinOutcome::for_view_error(view, error))?;
            match open {
                Ok(file) => {
                    let first = identity_of_in_mountinfo(&file, mountinfo, budget);
                    let found = identity_in_cached_table(view, &file, first, mounts, budget)
                        .map_err(|error| PinOutcome::for_view_error(view, error))?;
                    (file, found)
                }
                Err(failure) if pin_map_files_fallback_triggered(&failure) => {
                    match pin_map_files_fallback(view, &raw, mounts, pinned_identity, budget) {
                        Ok(served) => served,
                        Err(refusal) => {
                            return Err(PinOutcome::for_map_files_refusal(
                                failure.gap_reason(),
                                refusal,
                            ));
                        }
                    }
                }
                Err(failure) => return Err(PinOutcome::for_mapped_open_error(view, &failure)),
            }
        }
    };
    prove_scanned_file(file, found, raw, scanned, pinned_identity, budget, None)
}

/// Both acquisition paths use the same device, witness, cache, digest
/// and final change checks. A continued read has an earlier stamp too.
pub(super) fn prove_scanned_file(
    file: std::fs::File,
    found: MappingFileKey,
    raw: RawObjectInstance,
    scanned: Option<FileIdentity>,
    pinned_identity: ReadPinnedIdentity<'_>,
    budget: &mut CaptureWorkBudget,
    original: Option<Original<'_>>,
) -> Result<ProvedEntry, PinOutcome> {
    // On pre-6.8 kernels an overlayfs fd and its mappings legitimately carry
    // different keys (overlay vs backing device); the self-mapping probe
    // asks the kernel how it renders this exact fd before refusing. A
    // pre-copy-up file legitimately never matches the maps key (it is the
    // lower file behind the merged mapping); the kernel witness proved the
    // range is this file instead, and the scanned check below binds this
    // selected file to that proof.
    if !raw.pre_copy_up
        && !opened_file_matches_maps(
            &file,
            object_key(found),
            raw.key,
            budget,
            &KernelSelfMappingProbe,
        )
    {
        return Err(PinOutcome::for_identity_mismatch(
            raw.key,
            &raw.path,
            object_key(found),
        ));
    }
    let (before, inspection) = match original {
        Some(Original {
            pin,
            inspection: Some(checked),
        }) => (pin, Some(checked)),
        original => {
            let before = pin_of(&file).map_err(PinOutcome::for_fstat_error)?;
            if original.is_some_and(|held| held.pin != before) {
                return Err(PinOutcome::for_changed_mid_read());
            }
            (before, None)
        }
    };
    let mapped = budget
        .retained_mapped_identity(&file)
        .map(Ok)
        .unwrap_or_else(|| pinned_identity(&file));
    if raw.pre_copy_up && mapped.is_err() {
        return Err(PinOutcome::for_pre_proof_missing(
            "the pre-copy-up pin cannot read its vm_file identity; it was refused",
        ));
    }
    if let Some(scanned) = scanned {
        check_same_scanned_file(scanned, mapped.clone().map(|mapped| mapped.identity))
            .map_err(PinOutcome::for_scanned_check)?;
    } else if raw.pre_copy_up {
        return Err(PinOutcome::for_pre_proof_missing(
            "the pre-copy-up pin has no proof-time identity; it was refused",
        ));
    }
    let mapped = mapped.ok();
    // v0.8.0: no per-file size gate here. Admission happens incrementally
    // at the reader below (the window allowance plus deadline — never the
    // per-object leg, which cannot refuse a hash the window admits), and a
    // partial digest is never trusted.
    #[cfg(test)]
    tests::run_before_hash_test_hook(budget);
    // The metered pin already owns a complete inspection of this open.
    // Keep manifest offsets and unrelated file receipts independent.
    if let Some(inspection) = inspection {
        use p11scope_manifest::elf::file_build::{Fault, Stop};
        use std::os::fd::AsFd as _;
        let verified_ns = crate::attach::monotonic_ns();
        let inspected = inspection
            .value
            .checked(file.as_fd(), budget, inspection.current)
            .map_err(|stop| match stop {
                Stop::Refused(Fault::Changed) => PinOutcome::for_changed_mid_read(),
                Stop::Yield(reason) | Stop::Refused(Fault::Denied(reason)) => PinOutcome::unproven(
                    if reason == COLLECTION_STOP_REASON {
                        UnprovenCause::CollectionStopped
                    } else {
                        UnprovenCause::InspectFailed
                    },
                    reason.into(),
                ),
                _ => PinOutcome::for_fstat_error("held file identity unconfirmed".into()),
            })?;
        return ProvedEntry::prove(
            file,
            before,
            raw.path.clone(),
            &inspected,
            raw,
            found,
            mapped,
            verified_ns,
        )
        .map_err(PinOutcome::for_prove_error);
    }
    // A repeat pin of the unchanged file reuses the cached inspection with zero
    // reads. The key's (device, inode) is the mountinfo-validated identity above.
    let validated = object_key(found);
    let cache_key =
        InspectedFileKey::for_open_file(&file, validated.device, validated.inode, before)
            .map_err(PinOutcome::for_fstat_error)?;
    // On filesystems without unique inode numbers the key cannot name one
    // file, so the inspection is never cached there: always read, never store.
    let cacheable = file_inodes_are_unique(&file);
    if cacheable && let Some(inspected) = budget.inspected_file(&cache_key) {
        // Nothing was read for this hit, but the file may have changed since
        // `before`; only the still-unchanged file may reuse the cached value.
        // The clock read precedes the verification it timestamps.
        let verified_ns = crate::attach::monotonic_ns();
        if pin_of(&file).map_err(PinOutcome::for_fstat_error)? == before {
            return ProvedEntry::prove(
                file,
                before,
                raw.path.clone(),
                &inspected,
                raw,
                found,
                mapped,
                verified_ns,
            )
            .map_err(PinOutcome::for_prove_error);
        }
    }
    // Identity hashing charges the window only: a partial digest is
    // never trusted, so the per-object allowance must not refuse a
    // large provider the window still admits. Bytes charged in
    // earlier passes re-read free (owner resume offset).
    let inspected = inspect_file_with_reader_exporting(
        &file,
        |file, bytes, offset| {
            read_hash_chunk_with_resume(
                file,
                bytes,
                offset,
                &mut *budget,
                cacheable.then_some(cache_key),
                None,
            )
        },
        &standard_function_names(),
    )
    .map_err(|error| PinOutcome::for_inspect_error(&error))?;
    budget.pass_owner().drop_hash_resume(&cache_key);
    // The pin was taken before the bytes were hashed; a write that lands during the
    // hash must not become the baseline the capture trusts.
    // The clock read precedes the verification it timestamps.
    let verified_ns = crate::attach::monotonic_ns();
    if pin_of(&file).map_err(PinOutcome::for_fstat_error)? != before {
        return Err(PinOutcome::for_changed_mid_read());
    }
    // Only the stable read lands here: a file that changed mid-read is never cached.
    if cacheable {
        budget.note_inspected_file(cache_key, inspected.clone());
    }
    ProvedEntry::prove(
        file,
        before,
        raw.path.clone(),
        &inspected,
        raw,
        found,
        mapped,
        verified_ns,
    )
    .map_err(PinOutcome::for_prove_error)
}
