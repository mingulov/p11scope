//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator/semantics/joint.rs

use super::*;

owned_state! {
    /// Declined births waiting to be offered again.
    pub(crate) struct BirthReofferState {
        /// Consecutive declined deferred-birth re-offers per observed
        /// (image, file) key, as `(task_cookie, exec_id, file_slot)`:
        /// a protected feed reaching MAX_BIRTH_DECLINES_PER_KEY (joint
        /// birth module) never recovers on re-arm retries (the joint
        /// wedge), so the lane evicts it like a stranded row when
        /// eviction is structurally safe. Cleared when the key installs
        /// (an evict that never installs fails fast to final exhausted
        /// instead of re-earning grace). Only registered keys decline
        /// (protection needs a record), so entries accrue only for
        /// declining registered keys — bounded by the records limit,
        /// tiny in practice (wedge callers). u32 (fix2): the streak
        /// ordinals the ttl_exhausted row, so u8 saturated at 255 and
        /// coalesced every later row of a forever wedge; u32 keeps rows
        /// fresh past any run (saturation at 2^32-1 passes is
        /// unreachable: one streak increment per Births pass).
        birth_decline_streak: HashMap<(u64, u64, u32), u32>,
        /// Birth checks of a process that ran out of time. Only a birth
        /// that succeeds takes them back.
        cut_birth_checks: HashMap<(u64, u64, u32), u8>,
        /// Deferred birth re-offers the Births tail has not executed
        /// yet, in decision order: each pass executes a bounded share
        /// (see [`semantics::BIRTHS_TAIL_UNITS_PER_PASS`]). Bounded by
        /// the pending cap; past it a re-offer lands its original
        /// refusal final, exactly like a lane that cannot re-offer.
        births_reoffer_queue: VecDeque<semantics::BirthReoffer>,
        /// The last Births tail pass's typed accounting (tests read it
        /// instead of log text).
        #[cfg(test)]
        last_births_tail: Option<semantics::BirthsTailPass>,
    }
}

impl BirthReofferState {
    pub(crate) fn new() -> Self {
        Self {
            birth_decline_streak: HashMap::new(),
            cut_birth_checks: HashMap::new(),
            births_reoffer_queue: VecDeque::new(),
            #[cfg(test)]
            last_births_tail: None,
        }
    }

    /// A birth installed for the key: its run of declines is over.
    pub(crate) fn installed(&mut self, key: (u64, u64, u32)) {
        self.birth_decline_streak.remove(&key);
        self.cut_birth_checks.remove(&key);
    }

    /// Count a birth check that ran out of time. Returns whether there will
    /// be another one.
    pub(crate) fn birth_check_was_cut(&mut self, key: (u64, u64, u32)) -> bool {
        let cut = self.cut_birth_checks.entry(key).or_insert(0);
        *cut = cut.saturating_add(1);
        *cut < MAX_CUT_BIRTH_CHECKS
    }

    pub(crate) fn gave_up_on(&self, key: (u64, u64, u32)) -> bool {
        self.cut_birth_checks
            .get(&key)
            .is_some_and(|cut| *cut >= MAX_CUT_BIRTH_CHECKS)
    }
}

/// One Births pass's loss-window accounting: the domain the
/// sweep attributes to, installs, refused offers, and their
/// cause tokens. Built by the Ok exits, observed once by the
/// wrapper — never inside preparation.
pub(crate) struct BirthsPassAccounting {
    pub(crate) domain: NativeDomainId,
    pub(crate) installed: usize,
    pub(crate) refused: usize,
    pub(crate) causes: Vec<String>,
}

/// One birth refused only for transient capacity, named for a
/// bounded re-offer: the machine evicts the key's router
/// observation so a fresh instance (a distinct registration)
/// can carry a new birth. `reason` is the original refusal,
/// disclosed as final only if the re-offer cannot run.
/// `transient_pressure` (fix2) marks re-offers born of
/// resource/capacity/storage exhaustion (or the same transient
/// skew): those never mint or retire a uses-quorum successor — a
/// healthy key under pressure must survive, never euthanize.
/// Only stuck-proof re-offers (predecessor-first, admission
/// retries) may mint, and only past a dead or fenced-doomed key.
pub(crate) struct BirthReoffer {
    pub(crate) caller: Option<CallerId>,
    pub(crate) image: p11scope_ebpf_common::ImageIdentity,
    pub(crate) file: u32,
    pub(crate) reason: String,
    pub(crate) transient_pressure: bool,
}

/// Births-tail leaf units per Births step: executed re-offers
/// (each with its partition walks), cleared journal keys, re-armed
/// router rows and the unarmed-retry disclosure together (see
/// `InventoryCoordinator::run_births_tail`). The same stride as the
/// tick and reseed drains.
pub(crate) const BIRTHS_TAIL_UNITS_PER_PASS: usize = 64;

/// Largest re-offer the Births tail executes, in leaf units: a
/// fresh pass always has this many for re-offers (one unit stays
/// with the unarmed-retry disclosure, one with a waiting reseed),
/// so a waiting re-offer at most this costly always runs on the
/// next pass. A costlier one (a key mapped more than 30 times at
/// file offset zero) could never fit a pass: it lands its refusal
/// final, counted and named.
pub(crate) const BIRTH_REOFFER_MAX_UNITS: usize = BIRTHS_TAIL_UNITS_PER_PASS - 2;

/// Leaf units one birth re-offer spends: one for the re-offer row
/// (its queue entry and the constant probes that decide it), one
/// per current partition for the walk that names its routers (the
/// registry probes and quorum mints each router decides with), and
/// one per partition for the eviction that records their loss.
/// `partitions` is the key's current partition count (length
/// metadata, read unpaid); a shell lane walks nothing.
pub(crate) fn birth_reoffer_units(partitions: usize) -> usize {
    partitions.saturating_mul(2).saturating_add(1)
}

/// One Births tail pass's typed accounting.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct BirthsTailPass {
    /// Leaf units spent (at most [`BIRTHS_TAIL_UNITS_PER_PASS`]).
    pub(crate) units: usize,
    /// Re-offers executed (or landed final on a shell lane).
    pub(crate) reoffers: usize,
    /// Re-offers refused at the pending cap (landed final).
    pub(crate) reoffers_refused_full: usize,
    /// Re-offers too costly to ever fit a pass (more than
    /// [`BIRTH_REOFFER_MAX_UNITS`]): landed final, one unit each.
    pub(crate) reoffers_refused_oversized: usize,
    /// Birth-retry arms the router left unarmed at its cap, disclosed
    /// this pass (one unit per disclosure, whatever the count).
    pub(crate) unarmed_disclosed: u64,
    /// Journal keys whose bootstrap cuts cleared.
    pub(crate) cleared: usize,
    /// Router rows re-armed.
    pub(crate) rearm_rows: usize,
    /// Of those, keys holding an armed retry afterwards.
    pub(crate) rearmed: usize,
    /// Reseed images finished this pass.
    pub(crate) images_done: usize,
    /// Images whose clear finished and whose re-arm was attempted
    /// this pass, in order (each once). The push precedes the open:
    /// an attempt that opens nothing (no capture, no observed row,
    /// a retired image) is listed too and ends its work at once.
    pub(crate) rearm_started: Vec<p11scope_ebpf_common::ImageIdentity>,
    /// Re-offers still waiting after the pass.
    pub(crate) reoffers_waiting: usize,
    /// Reseed work items still waiting after the pass.
    pub(crate) reseed_waiting: usize,
}

/// Declined deferred-birth re-offers per (image, file) key before the
/// refusal is final-capped: a protected feed that declines this often
/// never recovers on re-arm retries (the joint wedge), so the lane
/// evicts it like a stranded row when eviction is structurally safe.
/// Small: each decline is already a named gap, and the eviction
/// budget still caps the splits; transient pressure (a blip or two)
/// drains long before the cap.
pub(crate) const MAX_BIRTH_DECLINES_PER_KEY: u32 = 3;

/// Checks of one process that may run out of time before its birth is given
/// up. The calls of its batch wait for it, one pass per check.
pub(crate) const MAX_CUT_BIRTH_CHECKS: u8 = 8;

pub(super) fn birth_reoffer_keys(
    registry: &CallerRegistry,
    batch: &PreparedSemanticBatch,
) -> Vec<(p11scope_ebpf_common::ImageIdentity, u32)> {
    let by_binding = index_batch_entries(batch);
    let mut keys: Vec<_> = batch
        .current
        .iter()
        .filter(|receipt| receipt.birth_quantum().is_some())
        .filter(|receipt| {
            // Skip only a wholly duplicated receipt: at least one
            // admission entry must match, and every matched entry
            // must name an installed non-S1Only feed that can no
            // longer upgrade (an upgrade-eligible S1Only birth
            // re-offers, exactly as the per-key path decides). A
            // mixed receipt re-offers, so its fresh partitions keep
            // their birth; unmatched routers need no decision.
            let mut matched = false;
            for router in receipt.instances() {
                let Some(bucket) = by_binding.get(&(
                    receipt.domain(),
                    receipt.image().task_cookie,
                    receipt.image().exec_id,
                    *router,
                )) else {
                    continue;
                };
                for input in bucket {
                    if !registry.held_feed_is_healthy_duplicate(input) {
                        return true;
                    }
                    matched = true;
                }
            }
            !matched
        })
        .map(|receipt| (receipt.image(), receipt.endpoint().file_slot))
        .collect();
    keys.sort_by_key(|(image, file)| (image.task_cookie, image.exec_id, *file));
    keys.dedup();
    keys
}

#[cfg_attr(not(test), allow(dead_code))] // Staged ports; no Joint lane uses them yet.
impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// The process of a caller, also after it ended.
    fn caller_pid(&self, caller: Option<CallerId>) -> Option<u32> {
        self.adapter.record(caller?).map(|record| record.pid)
    }

    /// A deferred birth whose re-offer could not run (budget
    /// spent, or no live capture to re-mint on) lands its
    /// original refusal here, exactly once, under the permanent
    /// retained-S1 subject. Only the Joint machine calls this,
    /// once per disposition re-offer it failed to arm.
    pub(crate) fn disclose_birth_reoffer_exhausted(&mut self, reoffer: &BirthReoffer) {
        self.joint_births.joint_birth_funnel.reoffer_exhausted = self
            .joint_births
            .joint_birth_funnel
            .reoffer_exhausted
            .saturating_add(1);
        let pid = self.caller_pid(reoffer.caller);
        disclose_s1_birth_refusal(
            &mut self.registry,
            reoffer.caller,
            pid,
            reoffer.reason.clone(),
        );
    }

    /// Count one armed deferred re-offer beside its delay gap. Only
    /// the Joint machine calls this, once per disposition re-offer
    /// the lane evicted and re-minted.
    pub(crate) fn note_birth_reoffer_armed(&mut self) {
        self.joint_births.joint_birth_funnel.reoffer_armed = self
            .joint_births
            .joint_birth_funnel
            .reoffer_armed
            .saturating_add(1);
    }

    /// The Joint machine's Births tail, after the decision: queue
    /// this pass's re-offers, execute a bounded share of the waiting
    /// re-offers, tick the reseed cooldowns and fallback backoffs,
    /// queue still-awaiting feeds, then process reseed work items.
    /// The pass spends at most [`BIRTHS_TAIL_UNITS_PER_PASS`] leaf
    /// units in total: one per executed re-offer, one per cleared
    /// journal key and one per re-armed router row, and one for any
    /// reseed slice that touched no row (an unknown, retired, empty
    /// or shell-lane image), so every pass with work makes progress.
    /// Re-offers leave one unit to a waiting reseed backlog, so
    /// neither queue starves. A reseed image clears all its pinned
    /// bootstrap cuts before any of its router retries re-arm (a
    /// birth offered on a re-armed retry must never meet a stale
    /// cut); a partly processed image resumes at the queue's front
    /// with its cursor. `capture` is the lane's live capture (`None`
    /// on a shell lane: re-offers land final, re-arms touch
    /// nothing). Only the Joint machine calls this, once per Births
    /// step.
    pub(crate) fn run_births_tail(
        &mut self,
        reoffers: Vec<BirthReoffer>,
        mut capture: Option<&mut crate::semantic_capture::SemanticCapture>,
    ) -> BirthsTailPass {
        use crate::discovery::caller_registry::instance_input::ReseedCursor;
        let mut pass = BirthsTailPass::default();
        for reoffer in reoffers {
            if self.birth_reoffer.births_reoffer_queue.len()
                >= crate::discovery::instances::MAX_PENDING
            {
                // Past the pending cap the re-offer lands its
                // original refusal final, counted, exactly once.
                self.disclose_birth_reoffer_exhausted(&reoffer);
                pass.reoffers_refused_full += 1;
                continue;
            }
            self.birth_reoffer.births_reoffer_queue.push_back(reoffer);
        }
        let mut units = BIRTHS_TAIL_UNITS_PER_PASS;
        // Arms the router left unarmed at its retry cap since the
        // last disclosure: counted and named first, so the
        // disclosure never starves behind a backlog.
        units -= self.disclose_retry_unarmed_at_cap(&mut capture, &mut pass);
        // Each re-offer spends its full unit cost (its partition
        // walks included) before it runs; one that does not fit
        // what is left waits at the front for the next pass.
        let share = units - usize::from(self.registry.joint_reseed_waiting() > 0);
        let mut spent = 0usize;
        while let Some(next) = self.birth_reoffer.births_reoffer_queue.front() {
            let cost = birth_reoffer_units(capture.as_deref().map_or(0, |capture| {
                capture.reoffer_partitions(next.image, next.file)
            }));
            if cost > BIRTH_REOFFER_MAX_UNITS {
                if spent + 1 > share {
                    break;
                }
                if let Some(reoffer) = self.birth_reoffer.births_reoffer_queue.pop_front() {
                    self.disclose_birth_reoffer_oversized(&reoffer);
                }
                pass.reoffers_refused_oversized += 1;
                spent += 1;
                continue;
            }
            if spent + cost > share {
                break;
            }
            let Some(reoffer) = self.birth_reoffer.births_reoffer_queue.pop_front() else {
                break;
            };
            match capture.as_deref_mut() {
                Some(capture) => {
                    self.execute_birth_reoffer(capture, &reoffer);
                }
                None => self.disclose_birth_reoffer_exhausted(&reoffer),
            }
            pass.reoffers += 1;
            spent += cost;
        }
        units -= spent;
        self.tick_reseed_cooldowns();
        // The same pass unit serves every fallback successor backoff
        // (the adapter owns that decision).
        self.joint_capture.adapter_mut().tick_fallback_backoff();
        self.queue_reseed_for_awaiting_feeds();
        while units > 0 {
            let Some(mut work) = self.registry.pop_joint_reseed() else {
                break;
            };
            let image = work.image;
            let mut rows = 0usize;
            loop {
                let left = units - rows;
                match work.cursor {
                    ReseedCursor::Fresh => {
                        let end = self
                            .joint_capture
                            .adapter()
                            .image_key_extent(image.task_cookie, image.exec_id);
                        work.cursor = ReseedCursor::Clear { next: 0, end };
                    }
                    ReseedCursor::Clear { next, end } if next < end => {
                        if left == 0 {
                            break;
                        }
                        let at = self.joint_capture.adapter_mut().clear_bootstraps_slice(
                            image.task_cookie,
                            image.exec_id,
                            next,
                            end,
                            left,
                        );
                        let cleared = at.min(end).saturating_sub(next).min(left);
                        rows += cleared;
                        pass.cleared += cleared;
                        work.cursor = ReseedCursor::Clear { next: at, end };
                    }
                    ReseedCursor::Clear { .. } => {
                        pass.rearm_started.push(image);
                        work.cursor = capture
                            .as_deref_mut()
                            .and_then(|capture| capture.open_rearm(image))
                            .map_or(ReseedCursor::Done, ReseedCursor::Rearm);
                    }
                    ReseedCursor::Rearm(cursor) => {
                        if left == 0 {
                            break;
                        }
                        let Some(capture) = capture.as_deref_mut() else {
                            work.cursor = ReseedCursor::Done;
                            continue;
                        };
                        let slice = capture.rearm_image_slice(image, cursor, left);
                        rows += slice.rows;
                        pass.rearm_rows += slice.rows;
                        pass.rearmed += slice.rearmed;
                        // The rows the re-arm could not arm (table at
                        // its cap): counted here, and named through the
                        // router's unarmed-at-cap disclosure.
                        self.joint_births.joint_birth_funnel.rearm_unarmed = self
                            .joint_births
                            .joint_birth_funnel
                            .rearm_unarmed
                            .saturating_add((slice.rows - slice.rearmed) as u64);
                        work.cursor = slice.rest.map_or(ReseedCursor::Done, ReseedCursor::Rearm);
                    }
                    ReseedCursor::Done => break,
                }
            }
            // A slice that touched no row still costs one unit, so a
            // backlog of empty or void images drains at a bounded
            // rate instead of in one pass.
            units -= rows.max(1);
            if work.cursor == ReseedCursor::Done {
                self.registry.finish_joint_reseed(image);
                pass.images_done += 1;
            } else {
                self.registry.requeue_joint_reseed_front(work);
            }
        }
        // This pass's own re-arm shortfall discloses now when a unit
        // is left (else first thing next pass).
        if units > 0 {
            units -= self.disclose_retry_unarmed_at_cap(&mut capture, &mut pass);
        }
        pass.units = BIRTHS_TAIL_UNITS_PER_PASS - units;
        pass.reoffers_waiting = self.birth_reoffer.births_reoffer_queue.len();
        pass.reseed_waiting = self.registry.joint_reseed_waiting();
        #[cfg(test)]
        {
            self.birth_reoffer.last_births_tail = Some(pass.clone());
        }
        pass
    }

    /// Disclose the birth-retry arms the live capture's router left
    /// unarmed at its retry cap since the last disclosure, inside
    /// the Births tail: one unit when anything was disclosed, else
    /// none (a shell lane has no router). The tally a pass leaves
    /// (its stride spent re-arming) waits for the next pass or for
    /// the terminal drain ([`Self::drain_retry_unarmed_at_cap`]).
    fn disclose_retry_unarmed_at_cap(
        &mut self,
        capture: &mut Option<&mut crate::semantic_capture::SemanticCapture>,
        pass: &mut BirthsTailPass,
    ) -> usize {
        let Some(capture) = capture.as_deref_mut() else {
            return 0;
        };
        let unarmed = capture.take_retry_unarmed_at_cap();
        if !self.record_retry_unarmed_at_cap(unarmed) {
            return 0;
        }
        pass.unarmed_disclosed = pass.unarmed_disclosed.saturating_add(unarmed);
        1
    }

    /// Terminal drain of a lane's undisclosed unarmed-at-cap tally:
    /// every stop disclosure (before its funnel line) and the final
    /// dispatcher call this, after which the lane runs no Births
    /// pass, so no refusal ends the run uncounted. Whether a row
    /// staged.
    pub(crate) fn drain_retry_unarmed_at_cap(
        &mut self,
        lane: &mut crate::inventory_semantics::AttestedSemanticLane,
    ) -> bool {
        self.record_retry_unarmed_at_cap(lane.take_retry_unarmed_at_cap())
    }

    /// The one disclosure of refused retry arms: the count adds to
    /// the funnel, and one deferred gap row (caller-less, fixed
    /// reason) grows its repeats by exactly that count, so the gap
    /// output carries every refusal. Whether a row staged.
    pub(crate) fn record_retry_unarmed_at_cap(&mut self, unarmed: u64) -> bool {
        if unarmed == 0 {
            return false;
        }
        self.joint_births.joint_birth_funnel.retry_unarmed_at_cap = self
            .joint_births
            .joint_birth_funnel
            .retry_unarmed_at_cap
            .saturating_add(unarmed);
        self.registry.record_gap_repeated(
            RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: crate::inventory_present::JOINT_BIRTH_DEFERRED_SUBJECT.into(),
                reason: crate::inventory_present::JOINT_BIRTH_RETRY_FULL_REASON.into(),
                budget: None,
                units: None,
            },
            unarmed,
        );
        true
    }

    /// A deferred birth whose re-offer costs more than any Births pass
    /// can spend ([`BIRTH_REOFFER_MAX_UNITS`]) lands its original
    /// refusal here, final, counted and named. Only
    /// [`Self::run_births_tail`] calls this.
    fn disclose_birth_reoffer_oversized(&mut self, reoffer: &BirthReoffer) {
        self.joint_births.joint_birth_funnel.reoffer_oversized = self
            .joint_births
            .joint_birth_funnel
            .reoffer_oversized
            .saturating_add(1);
        let pid = self.caller_pid(reoffer.caller);
        disclose_s1_birth_refusal(
            &mut self.registry,
            reoffer.caller,
            pid,
            format!("{} reoffer_oversized", reoffer.reason),
        );
    }

    /// The last Births tail pass's typed accounting (tests only).
    #[cfg(test)]
    pub(crate) fn last_births_tail_for_test(&self) -> Option<&BirthsTailPass> {
        self.birth_reoffer.last_births_tail.as_ref()
    }

    /// Execute one deferred birth re-offer on its live capture:
    /// evict and re-mint only when no applied registry key holds the
    /// observed instances (nothing to orphan); a registered key's
    /// feed survives on its own re-arm retries instead, and the
    /// original refusal lands final as declined. A birth-stranded
    /// row (touched, never Joint: no upgrade path, no receipt for
    /// re-arm retries) can never birth on its own row, so declining
    /// would strand it S1Only for the run; evict it like an
    /// unregistered key so a fresh instance re-registers pristine
    /// and carries the birth. Only the Joint machine calls this,
    /// once per disposition re-offer. Returns whether the capture
    /// evicted.
    pub(crate) fn execute_birth_reoffer(
        &mut self,
        capture: &mut crate::semantic_capture::SemanticCapture,
        reoffer: &BirthReoffer,
    ) -> bool {
        let routers = capture.current_routers_for(reoffer.image, reoffer.file);
        let protected = self
            .registry
            .joint_image_router_registered(reoffer.image, &routers);
        let stranded = protected
            && self
                .registry
                .joint_image_router_birth_stranded(reoffer.image, &routers);
        // r17 s4: every attempt counts (declines AND remints). Past
        // the cap the re-offer rows a FRESH typed ttl_exhausted row
        // (strikes-ordinal reason, never coalesced) and keeps trying:
        // stopping remints would block the M1 transfer (no (X,B)
        // filing, heads stuck forever). Remints transfer stale heads
        // and converge; declines past cap just row. An install still
        // resets (fresh cycle).
        let retry_key = (
            reoffer.image.task_cookie,
            reoffer.image.exec_id,
            reoffer.file,
        );
        let retry_count = self
            .birth_reoffer
            .birth_decline_streak
            .get(&retry_key)
            .copied()
            .unwrap_or(0)
            .saturating_add(1);
        self.birth_reoffer
            .birth_decline_streak
            .insert(retry_key, retry_count);
        if retry_count > MAX_BIRTH_DECLINES_PER_KEY {
            self.disclose_birth_reoffer_ttl_exhausted(reoffer, retry_count, &routers);
        }
        if (!protected || stranded) && capture.reoffer_birth_for(reoffer.image, reoffer.file) {
            self.note_birth_reoffer_armed();
            return true;
        }
        // Name the no-evict outcome (diagnostics only; every row
        // below is unchanged): a stranded row whose capture holds
        // no birth state, or an unprotected key with none, can
        // neither evict nor remint.
        if stranded {
            self.note_reoffer_no_evict(reoffer.caller, "stranded_no_reoffer_birth");
        } else if !protected {
            self.note_reoffer_no_evict(reoffer.caller, "unprotected_no_reoffer_birth");
        }
        if protected && !stranded {
            // Bounded decline: a protected feed reaching the cap never
            // recovers on re-arm retries (the joint wedge), so the
            // lane evicts it like a stranded row when eviction is
            // structurally safe — a fresh instance re-registers
            // pristine and carries the birth. Each decline stays a
            // named gap; the eviction budget still caps the splits,
            // and an unevictable row lands final exhausted.
            // Counted above (all attempts share one streak per key).
            let count = retry_count;
            let evictable = self
                .registry
                .joint_image_router_evict_safe(reoffer.image, &routers)
                .is_some();
            // Name the failed evict gate (diagnostics only): the
            // decline cap is spent and structural safety refuses
            // the eviction that would re-open births.
            if count >= MAX_BIRTH_DECLINES_PER_KEY && !evictable {
                let gate = self
                    .registry
                    .joint_image_router_evict_unsafe_reason(reoffer.image, &routers)
                    .unwrap_or("unknown");
                self.note_reoffer_no_evict(reoffer.caller, gate);
            }
            if count >= MAX_BIRTH_DECLINES_PER_KEY
                && evictable
                && capture.reoffer_birth_for(reoffer.image, reoffer.file)
            {
                // No reset here: only an install clears the streak, so
                // a wedge that survives its evict fails fast to final
                // exhausted (still named) instead of re-earning grace
                // it never uses. The eviction budget still caps splits.
                self.note_birth_reoffer_armed();
                return true;
            }
            if count >= MAX_BIRTH_DECLINES_PER_KEY {
                self.disclose_birth_reoffer_exhausted(reoffer);
            } else {
                self.disclose_birth_reoffer_declined(reoffer);
            }
        } else {
            self.disclose_birth_reoffer_exhausted(reoffer);
        }
        false
    }

    /// Row one distinct no-evict reason (diagnostics only): why a
    /// birth re-offer neither evicted nor reminted. Only
    /// [`Self::execute_birth_reoffer`] calls this.
    fn note_reoffer_no_evict(&mut self, caller: Option<CallerId>, reason: &str) {
        if self.registry.note_evict_unsafe_once(reason) {
            let pid = self.caller_pid(caller);
            disclose_s1_birth_refusal(
                &mut self.registry,
                caller,
                pid,
                format!("joint_birth_reoffer_no_evict {reason}"),
            );
        }
    }

    /// A deferred birth whose re-offer was declined to protect its
    /// registered feed lands its original refusal here, exactly
    /// once, under the permanent retained-S1 subject. Only
    /// [`Self::execute_birth_reoffer`] calls this.
    pub(crate) fn disclose_birth_reoffer_declined(&mut self, reoffer: &BirthReoffer) {
        self.joint_births.joint_birth_funnel.reoffer_declined = self
            .joint_births
            .joint_birth_funnel
            .reoffer_declined
            .saturating_add(1);
        let pid = self.caller_pid(reoffer.caller);
        disclose_s1_birth_refusal(
            &mut self.registry,
            reoffer.caller,
            pid,
            reoffer.reason.clone(),
        );
    }

    /// A deferred birth re-offered past the attempt cap (r17 s4):
    /// stale proof or persistent pressure, never installing. Rows a
    /// FRESH typed `ttl_exhausted` row (original cause plus strikes
    /// ordinal, never coalesced) but keeps trying (r3-s1: stopping
    /// remints blocks the M1 transfer and wedges heads forever).
    /// When the binding is successorless (uses-only, genesis dead:
    /// r2-s1), also mints a uses-quorum successor so the NEXT pass
    /// binds live and attribution resumes — with its own recovery
    /// row. Only the Joint machine calls this, once per capped
    /// re-offer. Fix2: capacity-born re-offers never mint or retire
    /// (a healthy key under pressure survives); stuck-proof
    /// re-offers mint only past a dead or fenced-doomed binding key,
    /// and every retirement counts its orphaned claims in the row.
    pub(crate) fn disclose_birth_reoffer_ttl_exhausted(
        &mut self,
        reoffer: &BirthReoffer,
        strikes: u32,
        routers: &[crate::discovery::instances::InstanceId],
    ) {
        self.joint_births.joint_birth_funnel.reoffer_ttl_exhausted = self
            .joint_births
            .joint_birth_funnel
            .reoffer_ttl_exhausted
            .saturating_add(1);
        self.registry.record_gap(RegistryGap {
            caller: reoffer.caller,
            module: None,
            pid: None,
            subject: crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT.into(),
            reason: format!("{} ttl_exhausted strikes={strikes}", reoffer.reason),
            budget: None,
            units: None,
        });
        // Capacity pressure never retires: four passes of witness or
        // storage pressure are not proof the live key is dead. The
        // ttl row above already names the episode; no mint follows.
        if reoffer.transient_pressure {
            return;
        }
        // Mint for every currently observed router of the key (r6-f3:
        // first-router-only minted 69× on churn bindings while the
        // signer's own binding starved). The mint resolves the stuck
        // binding by caller; healthy, tainted, voidless,
        // already-minted and raced bindings refuse silently under
        // this row, while budget exhaustion and binding ambiguity
        // row their own typed refusal. One row per outcome (pass
        // plus router ordinals keep same-pass rows distinct) keeps
        // each visible.
        for router in routers {
            let outcome = self.joint_capture.adapter_mut().mint_uses_successor(
                (reoffer.image.task_cookie, reoffer.image.exec_id),
                router.get(),
                reoffer.caller.map(|caller| caller.0),
            );
            let pass = self.joint_capture.adapter().fallback_pass_clock();
            match outcome {
                Ok(minted) => self.registry.record_gap(RegistryGap {
                    caller: reoffer.caller,
                    module: None,
                    pid: None,
                    subject: crate::inventory_present::JOINT_USES_QUORUM_SUBJECT.into(),
                    reason: format!(
                        "{} uses_quorum pass={pass} router={} retired={} orphaned={}",
                        crate::inventory_present::JOINT_REENTRY_COMPLETED_REASON,
                        router.get(),
                        minted.retired,
                        minted.orphaned_claims,
                    ),
                    budget: None,
                    units: None,
                }),
                Err(
                    refusal @ (crate::semantics_objects::journal::UsesQuorumRefusal::KeysExhausted
                    | crate::semantics_objects::journal::UsesQuorumRefusal::AmbiguousBinding),
                ) => {
                    let cause = match refusal {
                        crate::semantics_objects::journal::UsesQuorumRefusal::KeysExhausted => {
                            "keys_exhausted"
                        }
                        _ => "ambiguous_binding",
                    };
                    self.registry.record_gap(RegistryGap {
                        caller: reoffer.caller,
                        module: None,
                        pid: None,
                        subject: crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT.into(),
                        reason: format!(
                            "joint_uses_quorum_refused {cause} router={} pass={pass}",
                            router.get()
                        ),
                        budget: None,
                        units: None,
                    });
                }
                Err(_) => {}
            }
        }
    }
}
