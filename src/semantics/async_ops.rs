//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics.rs

use super::*;

impl State {
    pub(super) fn observe_async(&mut self, process: ProcessKey, ev: &Event) {
        if ev.target_function == FUNCTION_NONE {
            self.evidence.async_target_failures =
                self.evidence.async_target_failures.saturating_add(1);
            return;
        }
        if ev.capture & capture::ASYNC_VALUE_UNREADABLE != 0 {
            self.evidence.async_target_failures =
                self.evidence.async_target_failures.saturating_add(1);
            return;
        }
        let Some(meta) = self.slots.get(ev.slot as usize).and_then(Clone::clone) else {
            return;
        };
        let session = meta.session(ev.session);
        match meta.semantics.lifecycle {
            lifecycle::ASYNC_COMPLETE => {
                if ev.rv == CkRv::PENDING.0 {
                    return;
                }
                let key = (process, session, ev.target_function);
                // Exactly-one eligibility: the pending record plus the
                // detached ids this session owns for the function. A
                // completion names only the function, so zero or several
                // eligible records orphan with every record kept — like a
                // tombstoned key, an ambiguous completion cannot prove
                // which operation finished.
                let pending_hit = self.pending.contains_key(&key);
                let mut matches = self.detached.iter().filter_map(|(key, value)| {
                    (value.owner == Some((process, session))
                        && value.pending.meta.function_id == Some(ev.target_function))
                    .then_some(*key)
                });
                let first = matches.next();
                let second = matches.next();
                match (pending_hit, first, second) {
                    (true, None, _) => {
                        let pending = self.pending.remove(&key).expect("eligible pending record");
                        self.complete_pending(process, ev, pending);
                    }
                    (false, Some(detached_key), None) => {
                        // A tombstoned key names two independent
                        // operations; this completion cannot prove which
                        // one finished, so it is refused and the tombstone
                        // stays for the other claimant.
                        if self.detached[&detached_key].collided {
                            self.evidence.async_orphans =
                                self.evidence.async_orphans.saturating_add(1);
                            return;
                        }
                        let pending = self.detached.remove(&detached_key).map(|d| d.pending);
                        let Some(pending) = pending else {
                            self.evidence.async_orphans =
                                self.evidence.async_orphans.saturating_add(1);
                            return;
                        };
                        self.complete_pending(process, ev, pending);
                    }
                    _ => {
                        self.evidence.async_orphans = self.evidence.async_orphans.saturating_add(1);
                    }
                }
            }
            lifecycle::ASYNC_GET_ID if ev.rv == CkRv::OK.0 => {
                let key = (process, session, ev.target_function);
                // The `open` check runs before the removal: a close committed
                // ahead of this GET_ID (no cross-CPU ringbuf order) must not
                // destroy the pending op, whose later completion still applies
                // without `open`.
                let Some(slot) = self.open.get(&(process, session)).map(|info| info.slot) else {
                    self.evidence.async_target_failures =
                        self.evidence.async_target_failures.saturating_add(1);
                    return;
                };
                let Some(pending) = self.pending.remove(&key) else {
                    self.evidence.async_orphans = self.evidence.async_orphans.saturating_add(1);
                    return;
                };
                let detached_key = (
                    session.module,
                    slot,
                    ev.target_function,
                    ev.async_value,
                    process.domain,
                );
                match self.detached.get_mut(&detached_key) {
                    // F-75: a second independent process proves this key names
                    // two operations. The first record stays (neither is
                    // attributable now), the newcomer is dropped, and the key
                    // is tombstoned so later joins and completions refuse
                    // instead of cross-attributing. Still counted as a
                    // duplicate, which keeps the PARTIAL verdict.
                    Some(existing) if existing.process != process => {
                        existing.collided = true;
                        self.evidence.async_duplicates =
                            self.evidence.async_duplicates.saturating_add(1);
                    }
                    // FU-1: a live tombstone survives even a same-owner
                    // re-mint. The newcomer is dropped (its pending was
                    // already consumed above), the original pending and
                    // owner stand, and the duplicate is still counted.
                    // One owner cannot unilaterally rewrite an ambiguous
                    // record while the other owner's claim stands.
                    Some(existing) if existing.collided => {
                        self.evidence.async_duplicates =
                            self.evidence.async_duplicates.saturating_add(1);
                    }
                    Some(existing) => {
                        // Same owner re-minting one id with no live
                        // tombstone: overwrite as before.
                        *existing = Detached {
                            pending,
                            owner: Some((process, session)),
                            process,
                            collided: false,
                        };
                        self.evidence.async_duplicates =
                            self.evidence.async_duplicates.saturating_add(1);
                    }
                    None => {
                        self.detached.insert(
                            detached_key,
                            Detached {
                                pending,
                                owner: Some((process, session)),
                                process,
                                collided: false,
                            },
                        );
                    }
                }
            }
            lifecycle::ASYNC_JOIN if ev.rv == CkRv::OK.0 => {
                let Some(slot) = self.open.get(&(process, session)).map(|info| info.slot) else {
                    self.evidence.async_target_failures =
                        self.evidence.async_target_failures.saturating_add(1);
                    return;
                };
                match self.detached.get_mut(&(
                    session.module,
                    slot,
                    ev.target_function,
                    ev.async_value,
                    process.domain,
                )) {
                    Some(detached) if detached.collided => {
                        // The key names two independent operations and the
                        // module alone knows which one this join means: refuse
                        // without moving custody.
                        self.evidence.async_orphans = self.evidence.async_orphans.saturating_add(1);
                    }
                    Some(detached) => {
                        // A successful join *assigns* the joining
                        // process/session, so custody moves whole: leaving
                        // `process` behind would let the previous holder's
                        // C_Finalize destroy an operation it no longer owns.
                        detached.owner = Some((process, session));
                        detached.process = process;
                    }
                    None => {
                        self.evidence.async_orphans = self.evidence.async_orphans.saturating_add(1)
                    }
                }
            }
            _ => {}
        }
    }

    /// Applies a completion to the in-flight record it named. Shared by the
    /// process-scoped `pending` hit and the detached fallback so the two
    /// lookup paths cannot drift into applying different completion rules.
    pub(super) fn complete_pending(&mut self, process: ProcessKey, ev: &Event, pending: Pending) {
        let mut completed = pending.event;
        completed.session = ev.session;
        completed.rv = ev.rv;
        completed.ts_ns = ev.ts_ns;
        completed.duration_ns = ev.ts_ns.saturating_sub(pending.started_ns);
        if completed.rv == CkRv::PENDING.0 {
            self.queue_pending(process, &completed, pending.meta);
        } else {
            self.apply_completed(process, &completed, &pending.meta, true);
        }
    }

    pub(super) fn queue_pending(&mut self, process: ProcessKey, ev: &Event, meta: SlotMeta) {
        let Some(function_id) = meta.function_id else {
            self.evidence.async_target_failures =
                self.evidence.async_target_failures.saturating_add(1);
            return;
        };
        if meta.semantics.lifecycle == lifecycle::OPEN_SESSION && ev.session == SESSION_NONE {
            self.evidence.async_target_failures =
                self.evidence.async_target_failures.saturating_add(1);
            return;
        }
        self.sequence = self.sequence.wrapping_add(1);
        let key = (process, meta.session(ev.session), function_id);
        let pending = Pending {
            event: *ev,
            meta,
            started_ns: ev.ts_ns.saturating_sub(ev.duration_ns),
            sequence: self.sequence,
        };
        if self.pending.insert(key, pending).is_some() {
            self.evidence.async_duplicates = self.evidence.async_duplicates.saturating_add(1);
        }
        self.evict_pending_if_needed();
    }

    pub(super) fn evict_pending_if_needed(&mut self) {
        // `pending`/`detached` never drew from the state budget
        // (`MAX_PENDING` bounds them instead), so this eviction returns
        // no keys.
        if self.pending.len() + self.detached.len() <= MAX_PENDING {
            return;
        }
        let pending = self
            .pending
            .iter()
            .min_by_key(|(_, value)| value.sequence)
            .map(|(k, _)| *k);
        let detached = self
            .detached
            .iter()
            .min_by_key(|(_, value)| value.pending.sequence)
            .map(|(k, value)| (*k, value.pending.sequence));
        match (pending, detached) {
            (Some(key), Some((detached_key, detached_sequence))) => {
                if self.pending[&key].sequence <= detached_sequence {
                    self.pending.remove(&key);
                } else {
                    self.detached.remove(&detached_key);
                }
            }
            (Some(key), None) => {
                self.pending.remove(&key);
            }
            (None, Some((key, _))) => {
                self.detached.remove(&key);
            }
            (None, None) => return,
        }
        self.evidence.async_evictions = self.evidence.async_evictions.saturating_add(1);
    }
}
