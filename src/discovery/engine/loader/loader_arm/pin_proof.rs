//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/loader/loader_arm.rs

use super::*;

impl Engine {
    /// The typed healing proof for one omission window, from canonical
    /// committed-state observations only — a live-candidate commit, a
    /// projection merge over committed state, or the final settle, never
    /// an uncommitted candidate store (and no end-state plan rows:
    /// retired rows leave the live plan). The window proves healed when
    /// such an observation saw the baseline file re-pinned after the
    /// omission with exactly the same full opened identity
    /// (like-for-like timing key: maps key, held-fd identity, content
    /// digest), that identity never wavered (stable row key, no
    /// same-key divergence, clean continuity sets), and no per-module
    /// loss surface moved (mid-window latch plus last-seen entries and
    /// the sticky history surfaces). `None` keeps the skip.
    pub(in crate::discovery::engine) fn pin_omission_proof(
        &self,
        window: &PinOmissionWindow,
        settled_ns: u64,
    ) -> Option<render::PinOmissionNote> {
        // The rejoin must equal the baseline exactly: a same-key file
        // with changed bytes (or a touch, which moves ctime) never
        // proves the same object. Dropped-slot windows need both files.
        let (rejoin, rejoined_ns) = match (&window.baseline, &window.rejoined) {
            (OmissionBaseline::Identity(identity), Some(rejoin)) if rejoin.timing == *identity => {
                (rejoin, rejoin.ns)
            }
            (OmissionBaseline::DroppedSlot { slot, module }, Some(rejoin))
                if rejoin.timing == *slot =>
            {
                let module_rejoin = window.module_rejoined.as_ref()?;
                if module_rejoin.timing != *module {
                    return None;
                }
                (rejoin, rejoin.ns.max(module_rejoin.ns))
            }
            _ => return None,
        };
        if !window.key_stable {
            return None;
        }
        if window.loss_moved {
            return None;
        }
        if window.identity_diverged {
            return None;
        }
        // Continuity on every baseline file: an identity the pins
        // registry refused, superseded or left ambiguous cannot prove
        // sameness.
        let mut baseline_keys = vec![rejoin.timing.maps_key()];
        if let OmissionBaseline::DroppedSlot { module, .. } = &window.baseline {
            baseline_keys.push(module.maps_key());
        }
        for key in baseline_keys {
            if self.publish.pinned().rejects(key)
                || self.publish.pinned().supersedes(key)
                || self.publish.pinned().key_is_ambiguous(key)
            {
                return None;
            }
        }
        if window.last_seen_entries_skipped != window.entries_skipped {
            return None;
        }
        let history = self.publish.capture_facts().visible_history();
        let skips_now: BTreeMap<DecodedOccurrence, Skipped> = history
            .skips
            .iter()
            .filter(|(occurrence, _)| occurrence.module() == window.provenance.module_id)
            .map(|(occurrence, skip)| (occurrence.clone(), skip.clone()))
            .collect();
        if skips_now != window.history_skips {
            return None;
        }
        let refused_now = history.refusals.get(&window.provenance.module_id).cloned();
        if refused_now != window.refusal {
            return None;
        }
        let lowered_now = history.lowerings.get(&window.provenance.module_id).cloned();
        if lowered_now != window.lowering {
            return None;
        }
        // A failed clock reads 0; the note's stamps must be present and
        // ordered, else the capture oracle would reject the document.
        if window.omitted_ns == 0 || rejoined_ns == 0 || settled_ns == 0 {
            return None;
        }
        if !(window.omitted_ns <= rejoined_ns && rejoined_ns <= settled_ns) {
            return None;
        }
        Some(render::PinOmissionNote {
            kind: render::PIN_OMISSION_NOTE_KIND,
            path: window.provenance.path.clone(),
            dev: (
                rejoin.timing.maps_key().device.major,
                rejoin.timing.maps_key().device.minor,
            ),
            ino: rejoin.timing.maps_key().inode,
            sha256: rejoin.timing.sha256().to_string(),
            omitted_ns: window.omitted_ns,
            rejoined_ns,
            settled_ns,
            duration_ns: rejoined_ns.saturating_sub(window.omitted_ns),
            module_entries_skipped_at_omission: window.entries_skipped.len(),
            module_entries_skipped_at_settle: window.last_seen_entries_skipped.len(),
            module_history_skips_at_omission: window.history_skips.len(),
            module_history_skips_at_settle: skips_now.len(),
            module_refused_at_omission: window.refusal.is_some(),
            module_refused_at_settle: refused_now.is_some(),
            module_lowered_at_omission: window.lowering.is_some(),
            module_lowered_at_settle: lowered_now.is_some(),
        })
    }

    /// A per-view loader-arm step could not complete. An ending group is
    /// not armable — silent and unrecorded, like a gone executable — and
    /// anything else is a disclosed arming gap.
    pub(in crate::discovery::engine) fn loader_arm_gap(
        &mut self,
        view: ProcessViewId,
        reason: &str,
    ) -> std::result::Result<bool, LoaderArmFailure> {
        if !crate::discovery::scan::names_capture_budget_stop(reason) && self.original_ending(view)
        {
            self.invalidate_causal_timing();
            return Err(LoaderArmFailure::NotArmable);
        }
        self.mark_partial("live loader arming", reason);
        // Test-only: this loss returns `Ok`, so the per-attempt outcome
        // trace alone would call it benign. Record the failure kind
        // here; unlike the skip row, the trace does not dedupe, so
        // repeated identical gaps stay visible.
        #[cfg(test)]
        {
            let pid = self
                .view_table
                .views
                .iter()
                .find(|live| live.id() == view)
                .map(|live| live.pid());
            self.record_arm_outcome(view, pid, ArmOutcomeKind::OrdinaryFailure);
        }
        Ok(false)
    }
}
