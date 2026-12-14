//! SPDX-License-Identifier: GPL-2.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Behaviour model of the `INFO_START`/`INFO_LIVE` lifecycle: replays
//! the entry/return/exit protocol from
//! `crates/ebpf/src/inventory_info.rs` (the counted stash,
//! `live_pop`, `scrub_info_exit`) against recording maps. The
//! model mirrors the
//! BPF logic statement for statement — including the unconditional
//! pop, the insert-failure undo and the index-guarded slot replay —
//! so a mutant of the protocol (dead drain, wrong-slot keys,
//! any-match pop) fails here exactly as it would misbehave in the
//! kernel. The privileged behaviour cell executes the real drain
//! against a loaded object and kills the same mutants there.
//!
//! Any-match pop (M10) note: in strictly-nested executions — every
//! return answering the innermost live entry — the top-only and an
//! any-match pop coincide, because the returning endpoint is always
//! the top (or, for an unpushed endpoint, absent everywhere). The
//! forms differ only when a return arrives for a non-top tracked
//! endpoint, which needs a missed inner return: top-only keeps the
//! returned slot while any-match releases it, so a later push can
//! refuse under one form and succeed under the other. The exit drain
//! stays safe either way (replayed deletes only name this thread's
//! rows), but the divergence is observable, so the out-of-order
//! model test and the `pop_top_if` call-site pin kill the mutant.
extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use super::object_flow::InfoLiveSet;

/// A recording replay of the info stash/live protocol.
/// `stash` is the `INFO_START` rows keyed by (`pid_tgid`,
/// endpoint); `live` is the `INFO_LIVE` rows keyed by `pid_tgid`;
/// `deletes` records every keyed stash delete in order;
/// `live_retires` counts `INFO_LIVE` row retires; `abandoned`
/// counts replayed slots that held a row (the exit drain's
/// abandoned in-flight calls — rowless slots count nothing).
pub struct LiveDrainModel {
    pub stash: BTreeMap<(u64, u32), u32>,
    pub live: BTreeMap<u64, InfoLiveSet>,
    pub deletes: Vec<(u64, u32)>,
    pub live_retires: u32,
    pub abandoned: u32,
    fail_next_insert: bool,
}

impl LiveDrainModel {
    pub fn new() -> Self {
        Self {
            stash: BTreeMap::new(),
            live: BTreeMap::new(),
            deletes: Vec::new(),
            live_retires: 0,
            abandoned: 0,
            fail_next_insert: false,
        }
    }

    /// The next stash insert fails (the full-map path): the push
    /// must be undone and nothing stashed.
    pub fn fail_next_insert(&mut self) {
        self.fail_next_insert = true;
    }

    /// Mirror of `stash_info_entry`'s push/insert tail: push the
    /// slot, skip the stash usage-only when the set refuses, undo
    /// the push (no keyed delete: the failed insert left no row)
    /// when the insert fails.
    pub fn entry(&mut self, pid_tgid: u64, endpoint: u32) {
        let mut set = self.live.get(&pid_tgid).copied().unwrap_or_default();
        if !set.push_slot(endpoint) {
            return;
        }
        self.live.insert(pid_tgid, set);
        if self.fail_next_insert {
            self.fail_next_insert = false;
            self.pop(pid_tgid, endpoint);
            return;
        }
        self.stash.insert((pid_tgid, endpoint), endpoint);
    }

    /// Mirror of the return path: every return deletes its row,
    /// then pops the slot (a no-op unless it is the top), then
    /// retires the set row when empty.
    pub fn ret(&mut self, pid_tgid: u64, endpoint: u32) {
        self.stash.remove(&(pid_tgid, endpoint));
        self.deletes.push((pid_tgid, endpoint));
        self.pop(pid_tgid, endpoint);
    }

    /// Mirror of `live_pop`: release the top slot when it is the
    /// return's, retiring the row when the set empties.
    fn pop(&mut self, pid_tgid: u64, endpoint: u32) {
        let Some(mut set) = self.live.get(&pid_tgid).copied() else {
            return;
        };
        set.pop_top_if(endpoint);
        if set.is_empty() {
            self.live.remove(&pid_tgid);
            self.live_retires += 1;
        } else {
            self.live.insert(pid_tgid, set);
        }
    }

    /// Mirror of `scrub_info_exit`: replay the thread's tracked
    /// slots as keyed deletes, counting each delete that removed
    /// a row as an abandoned in-flight call, then retire the set
    /// row. The replay guards on the live length exactly like the
    /// BPF loop: only `slots[..len]` are real, and the delete key
    /// carries the replayed slot — never the loop position.
    pub fn exit(&mut self, pid_tgid: u64) {
        let Some(set) = self.live.get(&pid_tgid).copied() else {
            return;
        };
        for (index, slot) in set.slots.iter().enumerate() {
            if (index as u32) < set.len {
                if self.stash.remove(&(pid_tgid, *slot)).is_some() {
                    self.abandoned += 1;
                }
                self.deletes.push((pid_tgid, *slot));
            }
        }
        self.live.remove(&pid_tgid);
        self.live_retires += 1;
    }

    /// Rediscover the live rows after keyed deletes: what the
    /// stopped scrub would still find.
    pub fn live_rows(&self) -> Vec<u64> {
        self.live.keys().copied().collect()
    }
}

impl Default for LiveDrainModel {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_mid_call_leaves_no_rows() {
        let mut model = LiveDrainModel::new();
        model.entry(0xaaa, 5);
        model.entry(0xaaa, 9);
        model.exit(0xaaa);
        assert!(model.stash.is_empty(), "stash rows: {:?}", model.stash);
        assert!(model.live_rows().is_empty(), "live rows survive");
        assert_eq!(model.deletes, [(0xaaa, 5), (0xaaa, 9)]);
        assert_eq!(model.live_retires, 1);
    }

    #[test]
    fn drain_deletes_reference_pushed_slots_not_positions() {
        // M9 shape: replayed endpoints (5, 9) share nothing with
        // the loop positions (0, 1). A drain keying deletes by
        // position deletes (t,0),(t,1) and leaves the real rows.
        let mut model = LiveDrainModel::new();
        model.entry(0xbbb, 5);
        model.entry(0xbbb, 9);
        model.exit(0xbbb);
        for (_, slot) in &model.deletes {
            assert!(
                *slot == 5 || *slot == 9,
                "drain deleted a non-pushed slot: {slot}"
            );
        }
        assert!(model.stash.is_empty());
    }

    #[test]
    fn out_of_order_pop_keeps_ancestors() {
        // M10 analogue: the return deletes its row unconditionally,
        // but only the top slot releases. An any-match pop would
        // release the ancestor's slot here.
        let mut model = LiveDrainModel::new();
        model.entry(0xccc, 5);
        model.entry(0xccc, 9);
        model.ret(0xccc, 5);
        assert!(!model.stash.contains_key(&(0xccc, 5)), "row deletes always");
        let set = model.live.get(&0xccc).expect("set survives");
        assert_eq!((set.len, set.slots[0], set.slots[1]), (2, 5, 9));
        model.exit(0xccc);
        assert!(model.stash.is_empty() && model.live_rows().is_empty());
    }

    #[test]
    fn exit_counts_present_rows_and_ignores_rowless_slots() {
        // A rowless live slot (its return deleted the row while
        // the slot stayed tracked) replays a delete but counts no
        // abandonment; each present row counts exactly one.
        let mut model = LiveDrainModel::new();
        model.entry(0xaaa, 5);
        model.entry(0xaaa, 9);
        // A non-top return deletes its row but keeps its slot
        // tracked: the replayed delete finds no row there.
        model.ret(0xaaa, 5);
        model.exit(0xaaa);
        assert!(model.stash.is_empty() && model.live_rows().is_empty());
        assert_eq!(
            model.deletes,
            [(0xaaa, 5), (0xaaa, 5), (0xaaa, 9)],
            "return delete, then the replayed pair"
        );
        assert_eq!(model.abandoned, 1, "only the surviving row counts");
    }

    #[test]
    fn dead_drain_is_rediscovered() {
        // M1 shape: without the set-row retire, the stopped scrub
        // rediscovers the thread's row after the keyed deletes.
        let mut model = LiveDrainModel::new();
        model.entry(0xddd, 5);
        model.exit(0xddd);
        assert!(model.live_rows().is_empty(), "set row retired");
    }

    #[test]
    fn failed_insert_undoes_the_push() {
        let mut model = LiveDrainModel::new();
        model.entry(0xeee, 5);
        model.fail_next_insert();
        model.entry(0xeee, 9);
        assert!(!model.stash.contains_key(&(0xeee, 9)));
        let set = model.live.get(&0xeee).expect("set survives");
        assert_eq!((set.len, set.slots[0]), (1, 5));
        assert!(model.deletes.is_empty(), "no delete without a row");
    }

    #[test]
    fn depth_refusal_stays_usage_only() {
        let mut model = LiveDrainModel::new();
        for endpoint in 0..7 {
            model.entry(0xfff, endpoint);
        }
        model.entry(0xfff, 99);
        assert!(!model.stash.contains_key(&(0xfff, 99)));
        assert_eq!(model.live.get(&0xfff).expect("set").len, 7);
        model.exit(0xfff);
        assert!(model.stash.is_empty() && model.live_rows().is_empty());
    }
}
