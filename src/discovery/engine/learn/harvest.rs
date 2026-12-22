//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/learn.rs

use super::*;

impl Engine {
    /// Whether absorbing `incoming` could still serve `module`'s
    /// harvest: some module raw (its own file or an entry dependency)
    /// the incoming pins resolve but the committed set lacks, or a
    /// rejection the committed set has not recorded yet. An identical
    /// re-proof brings neither (its missing raw resolves nowhere and
    /// its rejections already merged), so the harvest skips the
    /// whole-store absorb then; a later fuller proof still absorbs.
    pub(in crate::discovery::engine) fn harvest_absorb_would_serve(
        committed: &PinnedObjects,
        incoming: &PinnedObjects,
        module: &ScannedModule,
    ) -> bool {
        if !incoming.newly_rejected_keys(committed).is_empty() {
            return true;
        }
        std::iter::once((module.key, module.path.as_str()))
            .chain(
                module
                    .tables
                    .iter()
                    .flat_map(|table| &table.entries)
                    .map(|entry| (entry.object, entry.object_path.as_str())),
            )
            .any(|(key, path)| {
                incoming.id_for_raw_identity(module, key, path).is_some()
                    && committed.id_for_raw_identity(module, key, path).is_none()
            })
    }

    /// Persists one proof's decoded tables and interfaces as
    /// run-persistent scan inputs ([`Self::run_learned_modules`]).
    /// Without this, a transient prover teaches the run its file
    /// only: a getter-only provider (hidden symbols, nothing to
    /// pre-arm) then attaches its three getters and stays blind to
    /// every table call. Harvested tables bind in every live
    /// candidate exactly like frame-scan tables, so later mappers'
    /// calls attach without waiting for frame admission.
    ///
    /// The proving view may already have exited (or never be
    /// admitted), so the stored module is re-owned by the reserved
    /// [`Self::RUN_LEARNED_VIEW_ID`]: no retirement ever drops it,
    /// and same-file proofs from later provers union into it. The
    /// proof's pins join the committed set first (absorb merges by
    /// identity, so the later file staging and live applies resolve
    /// the same objects), then the module's own file raw and entry
    /// raws alias under the reserved owner: the learned entry keeps
    /// its own bindable pins across proving-view retire and reuse,
    /// instead of borrowing the transient view's rows. Proofs whose
    /// raws already alias there union tables only, without
    /// re-absorbing. A proof from a new generation of the file
    /// (same union key, new digest) refuses loudly with the finite
    /// replaced-file row instead of unioning: an older generation's
    /// tables are never reused for a new generation. Tables without
    /// a file offset never persist: generation-local addresses are
    /// no cross-process identity, so only file-anchored tables join
    /// the store (dangling interfaces unlink); a proof left with
    /// neither tables nor interfaces refuses loudly through the
    /// finite unbound row. Bounded by the
    /// learned-file cap as a second 32-entry budget beside the file
    /// store: past it the tables refuse loudly through their own
    /// finite cap row, counted in the same `learned_cap_skipped` as
    /// the files. A harvest that changes the store owes the
    /// expedited frame and the learned apply, so members the
    /// first-map stop holds resume with table probes attached
    /// instead of at their bound.
    pub(in crate::discovery::engine) fn harvest_run_learned_tables(
        &mut self,
        pins: &mut PinnedObjects,
        proof: &OwnedLearnProof,
    ) {
        // Fresh proofs share their call's namespace: source and
        // target are one store. Deferred proofs split them (stashed
        // proving pins as source, the draining store as target) via
        // prepare/commit directly.
        if let Some(module) = self.harvest_prepare(pins, pins, proof) {
            self.harvest_commit(pins, module, None);
        }
    }

    /// Checks one proof's decoded tables for the run-persistent union
    /// and merges its proving pins: the generation check reads the
    /// proving `source` store (never the draining call's foreign
    /// ids), and a pin gap under the reserved owner absorbs the
    /// source and aliases there. Returns the normalized module for
    /// [`Self::harvest_commit`], or `None` when the tables refuse
    /// (empty, replaced generation, past the table cap).
    pub(in crate::discovery::engine) fn harvest_prepare(
        &mut self,
        source: &PinnedObjects,
        target: &PinnedObjects,
        proof: &OwnedLearnProof,
    ) -> Option<ScannedModule> {
        if proof.module.tables.is_empty() && proof.module.interfaces.is_empty() {
            return None;
        }
        // File-generation check: the union below keys on
        // (mount namespace, key, path) with no digest, so a proof
        // from a NEW generation of the file (same key after an
        // in-place rewrite or inode reuse) would union its tables
        // into the older generation's stored module and bind them
        // against the older generation's pins. Both digests present
        // and different means the file was replaced: refuse the
        // incoming tables loudly with the finite replaced-file
        // reason (no schema change) and keep the stored module
        // intact. A missing digest proves no change (production
        // pins always carry one), so only a proven mismatch refuses.
        // The committed side is the run's learned state, owned under
        // the reserved run-learned view — not the new prover's view,
        // which never committed. Query as the alias owner so the
        // per-view proof fence resolves the learned digest.
        let mut learned_query = proof.module.clone();
        learned_query.view = Self::RUN_LEARNED_VIEW_ID;
        // The first harvest of a module has no committed pin to
        // compare with, so run-learned refusal protects re-harvests
        // only; the first sight always applies.
        let generation_changed = source
            .summary(proof.object)
            .map(|summary| summary.sha256)
            .filter(|digest| !digest.is_empty())
            .zip(
                self.publish
                    .pinned
                    .id_for_raw_identity(&learned_query, learned_query.key, &learned_query.path)
                    .and_then(|id| self.publish.pinned.summary(id))
                    .map(|summary| summary.sha256)
                    .filter(|digest| !digest.is_empty()),
            )
            .is_some_and(|(incoming, committed)| incoming != committed);
        if generation_changed {
            self.mark_partial(
                crate::render::LEARNED_SKIP_SUBJECT,
                crate::render::LEARNED_REPLACED_DELETED_REASON,
            );
            if crate::run::capture_diagnostics_on() {
                eprintln!(
                    "p11scope: run-learned tables for {} refused: a new file generation replaced the learned one",
                    proof.path
                );
            }
            return None;
        }
        // Target-identity check: the draining target may map the
        // proof's raw observation to a different physical file than
        // the stash proves (same maps key and path, different
        // digest). Aliasing there would bind the old proof's tables
        // against the target's different file, so the tables refuse
        // loudly with a named gap (the file itself still stages
        // below, as on the replaced-generation path) and nothing
        // unions. Fresh proofs compare the store with itself and
        // never refuse here.
        if target.proving_pins_conflict(source, &proof.module) {
            self.mark_partial(
                crate::render::LEARNED_SKIP_SUBJECT,
                "a deferred harvest conflicted with the draining store's different file at the same raw observation; its tables were refused",
            );
            if crate::run::capture_diagnostics_on() {
                eprintln!(
                    "p11scope: run-learned tables for {} refused: the draining store holds a different file at the same raw observation",
                    proof.path
                );
            }
            return None;
        }
        let mut module = proof.module.clone();
        module.view = Self::RUN_LEARNED_VIEW_ID;
        // Stable-identity filter: a table without a file offset is
        // generation-local (heap-resident with no object-relative
        // location), so persisting its ordinal mapping as
        // run-persistent cross-process authority would misattribute
        // later processes' calls — and distinct runtime tables would
        // collapse once their addresses normalize to zero below.
        // Only file-anchored tables persist; interfaces left
        // dangling unlink, like a cap-dropped table in
        // `truncate_module_tables_to_cap`. A proof left with neither
        // tables nor interfaces refuses loudly through the finite
        // unbound row: its tables' calls go unobserved while the
        // file's own staging is unaffected.
        let mut kept_tables = Vec::with_capacity(module.tables.len());
        let mut index_map: Vec<Option<usize>> = Vec::with_capacity(module.tables.len());
        let mut heap_dropped = 0u64;
        for table in module.tables.drain(..) {
            if table.file_offset.is_some() {
                index_map.push(Some(kept_tables.len()));
                kept_tables.push(table);
            } else {
                index_map.push(None);
                heap_dropped = heap_dropped.saturating_add(1);
            }
        }
        module.tables = kept_tables;
        for interface in &mut module.interfaces {
            interface.table = interface
                .table
                .and_then(|index| index_map.get(index).copied().flatten());
        }
        if heap_dropped > 0 {
            self.mark_partial(
                crate::render::LEARNED_SKIP_SUBJECT,
                crate::render::LEARNED_TABLE_UNBOUND_REASON,
            );
            if crate::run::capture_diagnostics_on() {
                eprintln!(
                    "p11scope: run-learned tables for {}: {} heap-resident table{} without a stable identity refused (file staging unaffected)",
                    proof.path,
                    heap_dropped,
                    if heap_dropped == 1 { "" } else { "s" },
                );
            }
        }
        if module.tables.is_empty() && module.interfaces.is_empty() {
            return None;
        }
        // Generation-local addresses never identify a persistent
        // table: consecutive provers map the same tables at
        // different addresses (ASLR), so the raw address would
        // defeat the union below and stack a copy per prover. The
        // file offset is the stable identity (attach, merge and
        // render read only it); the address normalizes to zero.
        for table in &mut module.tables {
            table.address = 0;
        }
        // Mirrors `merge_scanned_module`'s push decision exactly
        // (first 5-tuple match wins; a decoder-ABI mismatch against
        // it files beside, never into), so the cap below holds
        // without exceptions.
        let will_push = match self.learn.run_learned_modules.iter().find(|known| {
            known.view == module.view
                && known.mount_namespace == module.mount_namespace
                && known.key == module.key
                && known.path == module.path
                && known.pre_copy_up == module.pre_copy_up
        }) {
            None => true,
            Some(existing) => matches!(
                (existing.decoder_abi, module.decoder_abi),
                (Some(known), Some(incoming)) if known != incoming
            ),
        };
        if will_push
            && self.learn.run_learned_modules.len()
                >= crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP
        {
            self.learn.learned_cap_skipped = self.learn.learned_cap_skipped.saturating_add(1);
            self.mark_partial(
                crate::render::LEARNED_SKIP_SUBJECT,
                crate::render::LEARNED_TABLE_CAP_REASON,
            );
            if crate::run::capture_diagnostics_on() {
                eprintln!(
                    "p11scope: run-learned tables for {} refused: past the learned table cap",
                    proof.path
                );
            }
            return None;
        }
        // Charge the harvest below (absorb, alias, union and compare
        // ride on the proof's decoded size): one unit per table,
        // entry and interface plus one for the call, so run learning
        // debits the capture work budget instead of absorbing proofs
        // uncharged. Only a harvest that reaches this point pays:
        // the loud refusals above debit nothing. Advisory: the
        // verdicts below never change on a trip.
        let units = proof
            .module
            .tables
            .iter()
            .map(|table| table.entries.len() as u64)
            .fold(1u64, |total, entries| total.saturating_add(entries))
            .saturating_add(proof.module.tables.len() as u64)
            .saturating_add(proof.module.interfaces.len() as u64);
        self.budget.charge(units);
        // Absorb the proving scan's pins while the module has a pin
        // gap under the reserved owner, then alias its raws there:
        // the candidate bind below resolves module and entry objects
        // through the committed set, and the reserved aliases keep
        // them bindable after the proving view retires or its id is
        // reused. The absorb runs only while the incoming pins still
        // serve this harvest (see `harvest_absorb_would_serve`): an
        // identical re-proof of an unaliasable module skips the
        // whole-store absorb instead of re-running it per proof. A
        // second 32-entry budget beside the file store bounds the
        // reserved aliases; past it the tail refuses, counted in
        // `run_learned_alias_refused` and diagnosed, while the tables
        // still persist and bind through the committed identities.
        // The absorb merges by identity and both alias calls are
        // idempotent, so a later fuller proof still contributes its
        // dependencies without stacking claims.
        if !self
            .publish
            .pinned
            .module_aliased_under(&module, Self::RUN_LEARNED_VIEW_ID)
        {
            if Self::harvest_absorb_would_serve(&self.publish.pinned, source, &module) {
                let absorbed = self.publish.pinned.absorb(source.clone());
                attribution::note_all(&absorbed);
                for skip in absorbed {
                    if !self.publish.counters.object_skips.contains(&skip) {
                        self.publish.counters.object_skips.push(skip);
                    }
                }
            }
            let allowance = crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP.saturating_sub(
                self.publish
                    .pinned
                    .owned_raw_count_under(Self::RUN_LEARNED_VIEW_ID),
            );
            let refused = self.publish.pinned.alias_scanned_module_under_capped(
                &module,
                Self::RUN_LEARNED_VIEW_ID,
                allowance,
            );
            if refused > 0 {
                self.learn.run_learned_alias_refused = self
                    .learn
                    .run_learned_alias_refused
                    .saturating_add(u64::try_from(refused).unwrap_or(u64::MAX));
                if crate::run::capture_diagnostics_on() {
                    eprintln!(
                        "p11scope: run-learned tables for {}: {} reserved alias{} past the 32-entry budget refused (tables still persist)",
                        proof.path,
                        refused,
                        if refused == 1 { "" } else { "es" },
                    );
                }
            }
        }
        Some(module)
    }

    /// Unions one prepared module into the run-persistent store and
    /// files its aliases into the harvest `target` (the draining
    /// apply's candidate, or scratch at capture end). The apply path
    /// harvests after the candidate cloned committed pins, and the
    /// commit installs that clone: without the target aliases the
    /// commit drops the harvest and the next gap tick unbinds the
    /// run-learned modules and retires every slot. A deferred
    /// `remap_source` (always `Some` off the fresh path) absorbs
    /// into the target before aliasing, since the target never saw
    /// the proving entries; the alias call itself is idempotent, so
    /// a target that already holds the aliases from its clone gains
    /// nothing.
    pub(in crate::discovery::engine) fn harvest_commit(
        &mut self,
        target: &mut PinnedObjects,
        module: ScannedModule,
        remap_source: Option<&PinnedObjects>,
    ) {
        match remap_source {
            // Fresh proofs share their call's namespace: the target
            // already holds the proving entries, so alias only. The
            // 32-entry budget binds per store; the refusal count
            // rides the prepare call, so the mirror discards its own.
            None => {
                let allowance = crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP
                    .saturating_sub(target.owned_raw_count_under(Self::RUN_LEARNED_VIEW_ID));
                let _ = target.alias_scanned_module_under_capped(
                    &module,
                    Self::RUN_LEARNED_VIEW_ID,
                    allowance,
                );
            }
            // Deferred proofs split source (stashed proving pins)
            // and target (the draining store, cloned before the
            // drain absorbed): remap the proving entries into the
            // target first, or the alias below is a no-op and the
            // commit wipes the harvest while the union below keeps
            // unbindable tables.
            Some(source) => {
                // Remap sources are proof-pin stashes, never live
                // stores: absorbing a claim-carrying source stacks its
                // claims on every harvest (absorb extends without
                // dedup; a whole-store self-absorb doubles them). The
                // fresh path passes `None` above.
                debug_assert!(
                    !source.carries_ownership_claims(),
                    "deferred harvest remap source carries ownership claims"
                );
                if !target.module_aliased_under(&module, Self::RUN_LEARNED_VIEW_ID) {
                    let absorbed = target.absorb(source.clone());
                    attribution::note_all(&absorbed);
                    for skip in absorbed {
                        if !self.publish.counters.object_skips.contains(&skip) {
                            self.publish.counters.object_skips.push(skip);
                        }
                    }
                    let allowance = crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP
                        .saturating_sub(target.owned_raw_count_under(Self::RUN_LEARNED_VIEW_ID));
                    let _ = target.alias_scanned_module_under_capped(
                        &module,
                        Self::RUN_LEARNED_VIEW_ID,
                        allowance,
                    );
                }
            }
        }
        let before = self.learn.run_learned_modules.clone();
        let drops_before = self.learn.merge_tables_dropped;
        // Display shape for the diagnostics below (normalization
        // keeps the path and the table/interface counts, so this
        // matches the incoming proof exactly).
        let display_path = module.path.clone();
        let display_tables = module.tables.len();
        let display_interfaces = module.interfaces.len();
        // The harvest merges its own store field directly (a method
        // call would borrow all of `self` twice); the absorb below is
        // the same counting choke as `merge_tables_marked`.
        let overflow = merge_scanned_module(&mut self.learn.run_learned_modules, module);
        self.absorb_merge_overflow(overflow);
        if crate::run::capture_diagnostics_on() {
            eprintln!(
                "p11scope: run-learned tables for {}: {} tables {} interfaces (store {} modules)",
                display_path,
                display_tables,
                display_interfaces,
                self.learn.run_learned_modules.len(),
            );
            let fresh_drops = self.learn.merge_tables_dropped.saturating_sub(drops_before);
            if fresh_drops > 0 {
                eprintln!(
                    "p11scope: run-learned tables for {}: {} table{} past the per-module cap dropped ({} total)",
                    display_path,
                    fresh_drops,
                    if fresh_drops == 1 { "" } else { "s" },
                    self.learn.merge_tables_dropped,
                );
            }
        }
        if self.learn.run_learned_modules == before {
            return;
        }
        self.publish.note_plan_moved();
        self.learn.learned_unapplied = true;
        self.learn.learned_frame_owed = true;
        self.note_facts_mutated();
    }
}
