//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal/births.rs

use super::*;

impl JournalAdapter {
    /// Fence a key whose segment a fallback close just ended with its
    /// proof destroyed (ruling R10): the close creates the successor
    /// at its own frontier instead of waiting for a later void. The key
    /// fences at `frontier` through the void's own per-key fence, so
    /// the death rule (in [`Self::successor_mint_rule`]) mints the next
    /// incarnation on the next resolution once the key is dead with
    /// recorded dead-frame grounding. A key still live-flagged at the
    /// close is never retired here: its feed is S1Only, so its next
    /// calls are refused S1-only subjects and it dies through that
    /// recorded refusal first. The successor births only at or above
    /// the fence ([`Self::key_resume_fence`]) with fresh proof through
    /// normal admission, and inherits nothing. Progress bounds the
    /// cycle: when this key was itself such a successor and never
    /// sealed (no validated birth), the next successor waits an
    /// exponential backoff in
    /// [`crate::semantics_key_use::RESEED_COOLDOWN_PASSES`] units. Any
    /// seal counts as progress, an empty one included (`sealed_through`
    /// moves on every successful seal): the chain grows only for a
    /// successor that never sealed at all. The wait counts passes only
    /// ([`Self::tick_fallback_backoff`]); a later void neither clears
    /// nor shortens it, so a void during a backoff pacing an
    /// unproductive chain still waits it out (bounded by the cap in
    /// [`fallback_backoff_passes`]). Once per key (`None` on a repeat or
    /// an unknown key).
    pub(crate) fn fence_destroyed_proof(
        &mut self,
        proof: &JournalDomainProof,
        frontier: u64,
    ) -> Option<FallbackFenceDecision> {
        let key = proof.key;
        let state = self.domains.keys.get(&key)?;
        if self
            .domains
            .death_marks
            .get(&key)
            .is_some_and(|marks| marks.fallback.is_some())
        {
            return None;
        }
        let progressed = state.sealed_through > 0;
        let predecessor_chain = key
            .incarnation
            .checked_sub(1)
            .and_then(|incarnation| {
                self.domains
                    .death_marks
                    .get(&JournalDomainKey { incarnation, ..key })
            })
            .and_then(|marks| marks.fallback)
            .map(|fence| fence.chain);
        let chain = match (progressed, predecessor_chain) {
            (false, Some(chain)) => chain.saturating_add(1),
            _ => 0,
        };
        let wait = fallback_backoff_passes(chain);
        {
            let state = self.domains.keys.edit().get_mut(&key).expect("closed key");
            state.void_fence = state.void_fence.max(frontier);
        }
        let expires_at = self.domains.fallback_pass.saturating_add(u64::from(wait));
        let marks = self.domains.death_marks.entry(key).or_default();
        marks.fallback = Some(FallbackFenceMark {
            fence: frontier,
            chain,
            expires_at,
        });
        // The close consumes this key's straddler tally: it names them
        // once, and a later close never re-reports them.
        let straddler = marks.straddler.take();
        let straddlers_at_least = std::mem::take(&mut marks.straddlers_unscanned);
        Some(FallbackFenceDecision {
            fence: frontier,
            chain,
            backoff_passes: wait,
            successor_allowed: !self
                .domains
                .death_marks
                .get(&key)
                .is_some_and(|marks| marks.refused_capable == Some(true)),
            straddlers: u32::from(straddler.is_some()),
            straddlers_at_least,
        })
    }

    /// The fallback fence recorded on `key`, if any.
    #[cfg(test)]
    pub(crate) fn fallback_fence_for_test(
        &self,
        proof: &JournalDomainProof,
    ) -> Option<FallbackFence> {
        self.domains
            .death_marks
            .get(&proof.key)
            .and_then(|marks| marks.fallback)
            .map(|mark| FallbackFence {
                fence: mark.fence,
                chain: mark.chain,
                wait: self.fallback_wait(mark),
            })
    }

    /// Keys carrying a fallback fence (frame cells: a close that must
    /// not fence leaves this unchanged).
    #[cfg(test)]
    pub(crate) fn fallback_fence_count_for_test(&self) -> usize {
        self.domains
            .death_marks
            .values()
            .filter(|marks| marks.fallback.is_some())
            .count()
    }

    /// Pose a fallback fence on `key` (machine/probe cells that need a
    /// standing backoff without driving an unproductive chain).
    #[cfg(test)]
    pub(crate) fn pose_fallback_fence_for_test(
        &mut self,
        proof: &JournalDomainProof,
        fence: FallbackFence,
    ) {
        let expires_at = self
            .domains
            .fallback_pass
            .saturating_add(u64::from(fence.wait));
        self.domains
            .death_marks
            .entry(proof.key)
            .or_default()
            .fallback = Some(FallbackFenceMark {
            fence: fence.fence,
            chain: fence.chain,
            expires_at,
        });
    }

    /// Serve one pass of every fallback successor backoff: one step of
    /// the Births-pass clock each wait counts against, so the pass
    /// costs one unit whatever the number of retained fences (no mark
    /// is visited or rewritten). The only writer that drains a wait;
    /// its sole production caller is the machine's Births arm, beside
    /// the reseed cooldown tick.
    pub(crate) fn tick_fallback_backoff(&mut self) {
        self.domains.fallback_pass = self.domains.fallback_pass.saturating_add(1);
    }

    /// Arm the one-shot replay resource failure (see the field).
    #[cfg(test)]
    pub(crate) fn inject_replay_resource_failure_for_test(&mut self) {
        self.rejections.replay_resource_failure_once = true;
    }

    /// Take the one-shot replay resource failure.
    #[cfg(test)]
    pub(crate) fn take_replay_resource_failure_for_test(&mut self) -> bool {
        std::mem::take(&mut self.rejections.replay_resource_failure_once)
    }

    /// Test-only: pose one image bucket of reseed keys directly
    /// (key states plus the image bucket; sibling indexes stay
    /// empty, so only bucket-scoped readers may run on the pose).
    /// The reseed-clear twin poses many single-key images this
    /// way: bucket work must not grow with the key population.
    #[cfg(test)]
    pub(crate) fn pose_image_bucket_for_test(&mut self, cookie: u64, exec: u64, incarnations: u32) {
        for incarnation in 0..incarnations {
            let key = JournalDomainKey {
                domain_tag: 1,
                caller: 7,
                cookie,
                exec,
                router: 0,
                incarnation,
            };
            self.domains
                .image_keys
                .edit()
                .entry((cookie, exec))
                .or_default()
                .push(key);
            self.domains
                .keys
                .edit()
                .insert(key, JournalDomainState::default());
        }
    }

    /// Whether a dead key's deaths are all recorded (capable
    /// grounding allowed): the recording rule quarantine-end shares
    /// with the death rule. Unrecorded (test-posed) deaths never
    /// mint under either rule.
    pub(in crate::semantics_objects::journal) fn quarantine_death_recorded(
        &self,
        key: JournalDomainKey,
    ) -> bool {
        let Some(state) = self.domains.keys.get(&key) else {
            return false;
        };
        (!state.refused
            || self
                .domains
                .death_marks
                .get(&key)
                .is_some_and(|marks| marks.refused_capable.is_some()))
            && (!state.tainted
                || self
                    .domains
                    .death_marks
                    .get(&key)
                    .is_some_and(|marks| marks.tainted))
            && (!state.era_ended
                || self
                    .domains
                    .death_marks
                    .get(&key)
                    .is_some_and(|marks| marks.ended))
    }

    /// Whether one image holds a key a quarantine-end mint could
    /// recover: some void fenced history this run, and a key that is
    /// image-blocked but live-flagged, or dead with recorded
    /// (possibly capable) grounding. Ingest admits establishing
    /// calls for such images so their proof can stage; every other
    /// tainted image keeps refusing. Shed-tainted images hold no
    /// keys by construction (the shed refusal no-ops once any key
    /// binds), so they never offer a candidate; their own lift owns
    /// them.
    pub(in crate::semantics_objects::journal) fn quarantine_recovery_candidate(
        &self,
        image: (u64, u64),
    ) -> bool {
        if !self.taint.tainted_images.contains(&image) {
            return false;
        }
        if *self.stream.voided_through == 0 {
            return false;
        }
        self.domains.image_keys.get(&image).is_some_and(|siblings| {
            siblings.iter().any(|key| {
                self.domains.keys.get(key).is_some_and(|state| {
                    (state.refused || state.tainted || state.era_ended)
                        && self.quarantine_death_recorded(*key)
                        || (!state.refused
                            && !state.tainted
                            && !state.era_ended
                            && self.image_taint_blocks(image, *self.stream.voided_through))
                })
            })
        })
    }

    /// Whether a live-flagged key may mint a quarantine-end successor on
    /// fresh object proof although no death is recorded: its segment ended
    /// in a proof-destroying fallback close (the close fenced its history
    /// with counted disposal) and the close's successor backoff is fully
    /// served. The fence plus the served wait substitute for recorded
    /// death: the binding's unknown history is disposed and paced, so an
    /// establishing call re-proves objects past it. Without a fallback
    /// mark (or while its backoff stands) a live key mints nothing: its
    /// births bind it directly, and the birth layer names the doom wait.
    pub(super) fn fenced_live_quarantine_served(&self, key: JournalDomainKey) -> bool {
        self.domains
            .keys
            .get(&key)
            .is_some_and(|state| !state.refused && !state.tainted && !state.era_ended)
            && self
                .domains
                .death_marks
                .get(&key)
                .and_then(|marks| marks.fallback)
                .is_some_and(|mark| self.fallback_wait(mark) == 0)
    }

    /// Whether one admission ends its binding's quarantine: some
    /// void fenced history this run (the global fence), the
    /// binding's latest incarnation is blocked (image-tainted with
    /// live flags, dead with recorded grounding, capable allowed, or
    /// live-flagged with a fallback fence whose successor backoff is
    /// served), and this admission carries new object proof
    /// entirely after the void fence — an establishing call whose
    /// retained staged original sits above the global fence. The
    /// caller has already established that no live incarnation
    /// exists. The fence is deliberately global, not per-key: a key
    /// minted after the last void never earns a per-key fence, and
    /// requiring one strands its capable dooms (seen live); the
    /// proof itself is current (admissions are current-quantum and
    /// the staged original matches them physically), so it always
    /// postdates the doom, and establishing calls are rare enough
    /// to bound mints. The mint itself certifies nothing: the fresh
    /// incarnation converts only its own claimed post-fence calls
    /// in a fresh model domain, while seals keep refusing the old
    /// proof and births keep refusing below the fence.
    pub(in crate::semantics_objects::journal) fn quarantine_end_eligible(
        &self,
        admitted: &AdmittedInstanceCall,
        latest: JournalDomainKey,
    ) -> bool {
        let Some(state) = self.domains.keys.get(&latest) else {
            return false;
        };
        if *self.stream.voided_through == 0 {
            return false;
        }
        let image = (latest.cookie, latest.exec);
        if state.refused || state.tainted || state.era_ended {
            if !self.quarantine_death_recorded(latest) {
                return false;
            }
        } else if !self.image_taint_blocks(image, *self.stream.voided_through)
            && !self.fenced_live_quarantine_served(latest)
        {
            return false;
        }
        let Some(fingerprint) = admitted.journal_call_fingerprint() else {
            return false;
        };
        if !call_establishes_object_proof(fingerprint.function) {
            return false;
        }
        self.post_fence_claimable_proof(admitted)
    }

    /// Whether this admission's own staged proof sits retained above
    /// the void fence: a completed, unconverted staged original this
    /// admission's claim names (the production claim predicate),
    /// with its BEGIN above the global fence. The exact retained
    /// match needs the production origin transfer, which test
    /// ingress and pre-ingest bind phases never stamp; claims gate
    /// conversion anyway, so naming under the claim this admission
    /// is about to file is the binding's proof.
    pub(in crate::semantics_objects::journal) fn post_fence_claimable_proof(
        &self,
        admitted: &AdmittedInstanceCall,
    ) -> bool {
        let Some(fingerprint) = admitted.journal_call_fingerprint() else {
            return false;
        };
        let Some(return_ns) = admitted.journal_return_ns() else {
            return false;
        };
        let claim = AdmittedJournalClaim {
            admission: admitted.h0_ordinal(),
            return_ns,
            returned: fingerprint,
            rv: admitted.s1_facts().rv,
            // Shape probe only, never filed: no taint epoch.
            filed_pass: 0,
        };
        self.staged.open.values().any(|entry| {
            entry.begin_ordinal > *self.stream.voided_through
                && entry.end.is_some()
                && entry.abandon.is_none()
                && entry.converted_ticket.is_none()
                && entry.converted_for.is_none()
                && !entry.end_converted
                && entry.call_key.is_none()
                && claim_names_shape(&shape_of_entry(entry), &claim)
        })
    }

    /// The latest retained incarnation when this admission ends its
    /// binding's quarantine (no live incarnation exists - or the live
    /// one is fenced with its backoff served - and
    /// [`Self::quarantine_end_eligible`] holds), else `None`. The
    /// single source for resolve/probe/bind agreement: resolve mints
    /// on it, probe bypasses the taint refusal on it, bind ends the
    /// old incarnation and lifts the taint on it.
    pub(in crate::semantics_objects::journal) fn quarantine_end_applies(
        &self,
        admitted: &AdmittedInstanceCall,
    ) -> Option<JournalDomainKey> {
        let (domain, image, router, caller) = admitted.journal_binding();
        let base = JournalDomainKey {
            domain_tag: domain.journal_tag(),
            caller: caller.0,
            cookie: image.task_cookie,
            exec: image.exec_id,
            router: router.get(),
            incarnation: 0,
        };
        let (live, latest) = self.binding_incarnations(base);
        if let Some(key) = live {
            // A fallback-fenced live key whose backoff is served ends its
            // quarantine on fresh proof like a recorded death (see
            // `fenced_live_quarantine_served`); every other live key binds
            // directly and never mints here.
            if !self.fenced_live_quarantine_served(key) {
                return None;
            }
            return self.quarantine_end_eligible(admitted, key).then_some(key);
        }
        let last = latest?;
        self.quarantine_end_eligible(admitted, last).then_some(last)
    }

    /// Drop an image taint a quarantine-end mint supersedes (counted,
    /// idempotent): permanent taints lift here, on new object proof,
    /// because the fresh incarnation converts only its own claimed
    /// post-fence calls in a fresh model domain. The old incarnation
    /// is already ended or dead, so nothing resumes on confused
    /// history; live siblings resume same-domain under seal gating
    /// (their seals fail closed on any confusion). Shed-tainted
    /// images hold no keys and never reach this path.
    pub(in crate::semantics_objects::journal) fn lift_quarantine_ended_taint(
        &mut self,
        image: (u64, u64),
    ) -> bool {
        if !self.taint.tainted_images.contains(&image) {
            return false;
        }
        // A pending image stays blocked until its bounded sweep
        // finishes (fix3 B2): the drain owns it, so the
        // quarantine-end bind waits for the owed expiry record.
        // An expired-but-undiscovered image likewise belongs to
        // the sweep (D1): lifting it here would steal its owed
        // record, and its tainted-era claims would prune
        // uncounted under pressure.
        if self.sweep_owns(image) || self.taint_expired(image) {
            return false;
        }
        if !self.image_taint_blocks(image, *self.stream.voided_through) {
            return false;
        }
        self.taint.tainted_images.edit().remove(&image);
        self.taint.taint_evidence.edit().remove(&image);
        self.taint.shed_only_taints.remove(&image);
        self.purge_state_changing_absences(image);
        self.diagnosis.reentry_taint_lifts = self.diagnosis.reentry_taint_lifts.saturating_add(1);
        self.claim_store.claims_prune_dirty = true;
        true
    }
}
