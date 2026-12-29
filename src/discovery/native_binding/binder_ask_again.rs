//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Rows that are decided without a program, and the program that is found for
//! them later.
//!
//! A program can call before p11scope has looked at it once. Its row is told
//! at the library then, but that is only what is known so far: when the
//! process has a caller that was not asked yet, the row is decided once more,
//! by the same rules. Only a decision for a program is told again.

use super::*;
use std::ops::Bound::{Excluded, Unbounded};

/// One row that nobody was found for.
#[derive(Debug)]
pub(super) struct Unanswered {
    row: WitnessRow,
    read_ns: Option<u64>,
    read_healthy: bool,
    /// What was told of it.
    told: UnboundReason,
    /// The last caller it was compared with.
    asked: Option<CallerId>,
}

/// The rows of one domain that nobody was found for, by process.
#[derive(Debug, Default)]
pub(super) struct UnansweredRows {
    rows: BTreeMap<u32, Vec<Unanswered>>,
    len: usize,
    /// The process whose turn was last.
    after: Option<u32>,
}

impl UnansweredRows {
    pub(super) fn len(&self) -> usize {
        self.len
    }

    /// Keeps a row that was decided for `told`. Without room it stays as told.
    pub(super) fn keep(&mut self, pending: Pending, told: UnboundReason, limit: usize) {
        if self.len >= limit {
            return;
        }
        let asked = pending.sighting.map(|sighting| sighting.caller);
        let asked = asked.or(pending.retained.map(|retained| retained.id));
        let rows = self.rows.entry(pending.row.host_tgid).or_default();
        rows.push(Unanswered {
            row: pending.row,
            read_ns: pending.read_ns,
            read_healthy: pending.read_healthy,
            told,
            asked,
        });
        self.len += 1;
    }

    /// Forgets the rows of processes that nobody can be found for any more.
    pub(super) fn retain(&mut self, mut can_answer: impl FnMut(u32) -> bool) {
        self.rows.retain(|tgid, _| can_answer(*tgid));
        self.len = self.rows.values().map(Vec::len).sum();
    }

    /// Up to `room` rows of processes that have a caller they were not
    /// compared with. Each call visits a bounded number of processes in turn.
    fn answered<Pin>(&mut self, lookup: &dyn CallerLookup<Pin>, room: usize) -> Vec<Unanswered> {
        let mut found = Vec::new();
        for _ in 0..self.rows.len().min(RESIGHT_VISITS_PER_PASS) {
            let next = self
                .after
                .and_then(|after| self.rows.range((Excluded(after), Unbounded)).next())
                .or_else(|| self.rows.first_key_value());
            let Some((&tgid, rows)) = next else {
                break;
            };
            if found.len() + rows.len() > room {
                break;
            }
            self.after = Some(tgid);
            let Some(live) = lookup.live_caller(tgid).map(|live| live.id) else {
                continue;
            };
            let rows = self.rows.remove(&tgid).expect("the row is there");
            let (open, asked): (Vec<_>, Vec<_>) =
                rows.into_iter().partition(|row| row.asked != Some(live));
            if !asked.is_empty() {
                self.rows.insert(tgid, asked);
            }
            self.len -= open.len();
            found.extend(open);
        }
        found
    }
}

impl NativeBinder {
    /// Puts the rows that a caller was found for back among those that wait
    /// for their decision.
    pub(super) fn ask_again<Pin>(&mut self, index: usize, lookup: &dyn CallerLookup<Pin>) {
        let room = self.limits.pending;
        let state = &mut self.domains[index];
        let room = room.saturating_sub(state.pending.len());
        for again in state.unanswered.answered(lookup, room) {
            state.owed.push_back(state.next_pos);
            state.next_pos += 1;
            state.pending.push_back(Pending {
                row: again.row,
                read_ns: again.read_ns,
                sighting: None,
                retained: None,
                retained_is_exit: false,
                read_healthy: again.read_healthy,
                resight_due: true,
                exit_retry_owed: false,
                last_attempt: None,
                told: Some(again.told),
            });
            self.census.pending += 1;
        }
    }

    /// Tells a decision. One that says once more that nobody is known tells
    /// nothing new.
    pub(super) fn tell(&mut self, row: WitnessRow, binding: Binding, told: Option<UnboundReason>) {
        let Some(before) = told else {
            self.record(row, binding);
            return;
        };
        if !matches!(binding, Binding::Bound(_)) {
            return;
        }
        if let Some(rows) = self.census.unbound.get_mut(&before) {
            *rows = rows.saturating_sub(1);
            if *rows == 0 {
                self.census.unbound.remove(&before);
            }
        }
        self.census.bound += 1;
        self.decided.push(Decision {
            row,
            binding,
            instead_of: told,
        });
    }
}
