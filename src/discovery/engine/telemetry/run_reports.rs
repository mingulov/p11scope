//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/telemetry.rs

use super::*;

impl Engine {
    /// Builds R2-D1-6 pause-gate proofs for pre-armed objects whose whole
    /// `[hold_start_ns, declared-set attach]` window the barrier covered.
    /// The attach instant applies the same rule as assembly (every declared
    /// member's real stamp, never a subset maximum); the capture must own
    /// its child, the hold must be continuous, clocked on both bounds,
    /// sane, and reach the attach instant, and every declared first-stamp
    /// must precede the barrier release — the child may run its command
    /// before the first *verified* pause stop, so a post-release stamp is
    /// outside any proven hold. Anything else emits no proof, and assembly still
    /// exact-matches each emitted interval against the would-be window, so
    /// a mismatched hold fails closed there too.
    pub(in crate::discovery::engine) fn pause_gate_exactness_proofs(
        watches: &BTreeMap<PinnedObjectId, crate::prearm_module::PrearmWatch>,
        plan: &plan::AttachPlan,
        stamps: &BTreeMap<u32, u64>,
        hold: Option<crate::discovery::pause::PauseGateHold>,
        owned_run: bool,
        release_ns: Option<u64>,
    ) -> BTreeMap<PinnedObjectId, crate::prearm_module::ExactnessProof> {
        if !owned_run {
            return BTreeMap::new();
        }
        let Some(release) = release_ns else {
            return BTreeMap::new();
        };
        let Some(hold) = hold.filter(|hold| hold.continuous) else {
            return BTreeMap::new();
        };
        let (Some(start), Some(end)) = (hold.start_ns, hold.end_ns) else {
            return BTreeMap::new();
        };
        if start > end {
            return BTreeMap::new();
        }
        let mut proofs = BTreeMap::new();
        for (object, watch) in watches {
            let mut latest: Option<u64> = None;
            for key in watch.declared() {
                let Some(stamped_at) = plan
                    .slot_index_for_key(*key)
                    .and_then(|index| stamps.get(&index).copied())
                else {
                    latest = None;
                    break;
                };
                latest = Some(latest.map_or(stamped_at, |known| known.max(stamped_at)));
            }
            let Some(attached_at) = latest else {
                continue;
            };
            if attached_at > release {
                continue;
            }
            if end >= attached_at {
                proofs.insert(
                    *object,
                    crate::prearm_module::ExactnessProof {
                        interval_start_ns: start,
                        interval_end_ns: attached_at,
                        kind: crate::prearm_module::ExactnessProofKind::PauseGateHeld,
                    },
                );
            }
        }
        proofs
    }

    /// Ordering-evidence proofs (WU-13 P-C phase 2, §6.2): per-object
    /// OrderingEvidence when the finalized witness verdict is Clear and
    /// conditions 3-5 (ordering, pin identity, stamps) all agree.
    /// Anything else yields no proof (today's window stays).
    pub(in crate::discovery::engine) fn ordering_evidence_exactness_proofs(
        watches: &BTreeMap<PinnedObjectId, crate::prearm_module::PrearmWatch>,
        plan: &plan::AttachPlan,
        stamps: &BTreeMap<u32, u64>,
        verdict: &Option<BTreeMap<PinnedObjectId, WitnessProof>>,
        scope_start: Option<u64>,
        pins: &PinnedObjects,
    ) -> BTreeMap<PinnedObjectId, crate::prearm_module::ExactnessProof> {
        let mut proofs = BTreeMap::new();
        let (Some(verdict), Some(scope_start)) = (verdict.as_ref(), scope_start) else {
            return proofs;
        };
        for (object, watch) in watches {
            let Some(input) = verdict.get(object) else {
                continue;
            };
            if input.verdict != crate::attach::prearm_witness::FileVerdict::Clear {
                continue;
            }
            // Condition 3: active strictly before the scope start, and the
            // engine's scope start still equals the recorded stamp.
            if input.active_ns >= scope_start {
                continue;
            }
            if input.scope_start_ns != Some(scope_start) {
                continue;
            }
            if !Self::witness_pin_matches(input.fd_dev, input.fd_ino, input.pin, *object, pins) {
                continue;
            }
            // Declared-set attached_at, the same rule as `assemble`.
            let mut latest: Option<u64> = None;
            for key in watch.declared() {
                let Some(stamped_at) = plan
                    .slot_index_for_key(*key)
                    .and_then(|index| stamps.get(&index).copied())
                else {
                    latest = None;
                    break;
                };
                latest = Some(latest.map_or(stamped_at, |known| known.max(stamped_at)));
            }
            let Some(attached_at) = latest else {
                continue;
            };
            if input.walk_started_ns <= attached_at {
                continue;
            }
            proofs.insert(
                *object,
                crate::prearm_module::ExactnessProof {
                    interval_start_ns: scope_start,
                    interval_end_ns: attached_at,
                    kind: crate::prearm_module::ExactnessProofKind::OrderingEvidence,
                },
            );
        }
        proofs
    }

    /// Condition 4: the witness fd's `(st_dev, st_ino)` equals the pin's own held fd identity, and
    /// the witness fd's open-time `(ino, size, ctime)` equals the pin's held baseline. Same-domain
    /// by construction: raw keys are maps-visible identities, which live in a different device
    /// domain than fd stats on split filesystems (btrfs: fd `0:37` vs maps `00:23` for the same
    /// file), so comparing the witness fd against raw keys would refuse every proof there. The pin
    /// half closes the copy-up race: a copy-up between the witness start and the pre-arm pin keeps
    /// the overlay `(dev, ino)` stable while rewriting ctime (size is preserved), so the proof
    /// relies on ctime — the fd identity alone would join the lower watch to the copied-up pin.
    pub(crate) fn witness_pin_matches(
        fd_dev: u64,
        fd_ino: u64,
        witness_pin: Pin,
        object: PinnedObjectId,
        pins: &PinnedObjects,
    ) -> bool {
        use std::os::unix::fs::MetadataExt as _;
        pins.file_for(object).is_some_and(|file| {
            file.metadata()
                .is_ok_and(|meta| meta.dev() == fd_dev && meta.ino() == fd_ino)
        }) && pins
            .pin_for(object)
            .is_some_and(|baseline| baseline == witness_pin)
    }

    /// Keys a driver verdict's input-ordered slots to watched objects by
    /// pin identity (condition 4): a slot names every object whose pin's
    /// held fd has the witness fd's `(st_dev, st_ino)` and whose held
    /// baseline equals the witness fd's open-time pin. Identities no
    /// object pins are dropped, never attributed.
    pub(in crate::discovery::engine) fn map_verdict_slots_to_objects(
        watches: &BTreeMap<PinnedObjectId, crate::prearm_module::PrearmWatch>,
        pins: &PinnedObjects,
        verdict: &crate::attach::prearm_witness::WitnessVerdict,
    ) -> BTreeMap<PinnedObjectId, WitnessProof> {
        let mut map = BTreeMap::new();
        for slot in &verdict.slots {
            for object in watches.keys() {
                if Self::witness_pin_matches(slot.fd_dev, slot.fd_ino, slot.pin, *object, pins) {
                    map.insert(
                        *object,
                        WitnessProof {
                            verdict: slot.verdict,
                            active_ns: verdict.active_ns,
                            scope_start_ns: verdict.scope_start_ns,
                            walk_started_ns: verdict.walk_started_ns,
                            fd_dev: slot.fd_dev,
                            fd_ino: slot.fd_ino,
                            pin: slot.pin,
                        },
                    );
                }
            }
        }
        map
    }

    /// Per-stage wall-time accumulation (Phase 2 measurement API): totals,
    /// invocation counts, and the longest indivisible operation.
    pub fn stage_timings(&self) -> &crate::timing::StageTimings {
        &self.stage_timings
    }

    pub(crate) fn tail_stats(&self) -> (u64, u64) {
        self.publish.tail_stats()
    }

    /// Task 3.2 (S1): flush live-accumulated discovery noise as per-class
    /// summaries. Called once at capture end; initial noise was already
    /// reported and cleared by `discover_plan`, so this covers live only.
    /// Diagnostics: default stderr keeps readiness and warnings only.
    pub fn report_discovery_noise(&mut self) {
        if crate::run::capture_diagnostics_on() {
            self.publish.counters.noise.report();
        }
        self.losses.noise_totals.merge(&self.publish.counters.noise);
        self.publish.counters.noise.clear();
    }

    /// Complete per-class discovery retry counts (initial + live): the
    /// cumulative totals plus whatever the live accumulator still holds.
    /// Keyed by the stable noise label; only nonzero classes appear, so
    /// the report omits the key entirely when discovery never retried.
    pub fn discovery_retry_classes(&self) -> BTreeMap<String, u64> {
        let mut totals = self.losses.noise_totals.clone();
        totals.merge(&self.publish.counters.noise);
        totals
            .counts_by_label()
            .into_iter()
            .map(|(label, count)| (label.to_string(), count))
            .collect()
    }
}
