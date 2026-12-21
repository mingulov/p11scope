//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan_pass.rs
//!
//! Scan pass owner: table, interface and hash resume.

use super::*;

impl ScanPassOwner {
    /// Arm the next table-sweep call to resume at `start_word` with the
    /// cached export anchors (skipping the prologue's charges).
    pub(crate) fn set_table_resume(
        &mut self,
        start_word: u64,
        anchors: Option<BTreeMap<u64, Vec<usize>>>,
    ) {
        self.decode.table_resume.start_word = start_word;
        self.decode.table_resume.swept_words = 0;
        self.decode.table_resume.anchors = anchors;
        self.decode.table_resume.anchors_out = None;
    }

    /// Take the armed table resume (call entry consumes it, so a sweep
    /// that never runs cannot leak resume state into the next object).
    pub(crate) fn take_table_resume(&mut self) -> (u64, Option<BTreeMap<u64, Vec<usize>>>) {
        self.decode.table_resume.swept_words = 0;
        self.decode.table_resume.swept_completed = false;
        self.decode.table_resume.anchors_out = None;
        (
            std::mem::replace(&mut self.decode.table_resume.start_word, 0),
            self.decode.table_resume.anchors.take(),
        )
    }

    /// Report words swept by the table call now returning (fully examined
    /// words only; every early break excludes its current word) and
    /// whether the sweep finished (loop exit, not a break).
    pub(crate) fn note_table_swept(&mut self, words: u64, completed: bool) {
        self.decode.table_resume.swept_words = words;
        self.decode.table_resume.swept_completed = completed;
    }

    /// Words the last table-sweep call swept plus whether it finished;
    /// resets both.
    pub(crate) fn take_table_swept(&mut self) -> (u64, bool) {
        (
            std::mem::replace(&mut self.decode.table_resume.swept_words, 0),
            std::mem::replace(&mut self.decode.table_resume.swept_completed, false),
        )
    }

    /// Publish the anchor map the table prologue just computed (cached
    /// into the frontier cursor when the sweep stops early).
    pub(crate) fn note_table_anchors(&mut self, anchors: BTreeMap<u64, Vec<usize>>) {
        self.decode.table_resume.anchors_out = Some(anchors);
    }

    /// Take the last table prologue's anchor map, if it ran.
    pub(crate) fn take_table_anchors_out(&mut self) -> Option<BTreeMap<u64, Vec<usize>>> {
        self.decode.table_resume.anchors_out.take()
    }

    /// Arm the next interface-sweep call to resume at `start_word`.
    pub(crate) fn set_iface_resume(&mut self, start_word: u64) {
        self.decode.iface_resume.start_word = start_word;
        self.decode.iface_resume.swept_words = 0;
    }

    /// Take the armed interface resume (call entry consumes it).
    pub(crate) fn take_iface_resume(&mut self) -> u64 {
        self.decode.iface_resume.swept_words = 0;
        self.decode.iface_resume.swept_completed = false;
        std::mem::replace(&mut self.decode.iface_resume.start_word, 0)
    }

    /// Report words swept by the interface call now returning, and
    /// whether the sweep finished (loop exit, not a break).
    pub(crate) fn note_iface_swept(&mut self, words: u64, completed: bool) {
        self.decode.iface_resume.swept_words = words;
        self.decode.iface_resume.swept_completed = completed;
    }

    /// Words the last interface-sweep call swept plus whether it
    /// finished; resets both.
    pub(crate) fn take_iface_swept(&mut self) -> (u64, bool) {
        (
            std::mem::replace(&mut self.decode.iface_resume.swept_words, 0),
            std::mem::replace(&mut self.decode.iface_resume.swept_completed, false),
        )
    }

    /// Note one interface-triple address the sweep examined while its
    /// target table was still unknown: a hint the link step re-reads
    /// from current memory once tables are final. Only armed scans
    /// record (single-shot scans have no next pass), only mapped
    /// targets qualify (unmapped look-alikes are data), and each
    /// address records once.
    pub(crate) fn note_unlinked_triple(&mut self, address: u64, target_mapped: bool) {
        if !self.decode.resume_armed
            || !target_mapped
            || self.decode.unlinked_triples.contains(&address)
        {
            return;
        }
        self.decode.unlinked_triples.push(address);
    }

    /// Drain this object's recorded unlinked triples into its staging.
    pub(crate) fn take_unlinked_triples(&mut self) -> Vec<u64> {
        std::mem::take(&mut self.decode.unlinked_triples)
    }

    /// `(done, total, tables)` for one view's cursors: completed objects,
    /// cursor-known objects, and cached tables decoded so far. `None`
    /// when the view holds no unfinished cursor (no in-progress gap).
    pub(crate) fn view_scan_progress(
        &self,
        pid: u32,
        start_time: Option<u64>,
    ) -> Option<(usize, usize, usize)> {
        let start_time = start_time?;
        let mut done = 0usize;
        let mut total = 0usize;
        let mut tables = 0usize;
        for (key, cursor) in self.decode.cursors.iter() {
            if key.pid != pid || key.start_time != start_time {
                continue;
            }
            total += 1;
            tables += cursor.cached_tables.len();
            if cursor.complete {
                done += 1;
            }
        }
        if total > done {
            Some((done, total, tables))
        } else {
            None
        }
    }

    /// The view's named in-progress gap, if it holds unfinished cursors:
    /// `(subject, reason)` with done/total progress. Pushed once at the
    /// end of the view's scan.
    pub(crate) fn view_in_progress_gap(
        &self,
        pid: u32,
        start_time: Option<u64>,
    ) -> Option<(String, String)> {
        self.view_scan_progress(pid, start_time)
            .map(|(done, total, tables)| {
                (
                    SCAN_IN_PROGRESS_SUBJECT.to_string(),
                    scan_in_progress_reason(done, total, tables),
                )
            })
    }

    /// Oldest unfinished cursor sequence for one view's object
    /// (`device`/`inode` match only — ordering is advisory; use
    /// re-validates the full key, pin and fingerprint).
    pub(super) fn unfinished_seq_for_object(
        &self,
        pid: u32,
        start_time: Option<u64>,
        device: Device,
        inode: u64,
    ) -> Option<u64> {
        let start_time = start_time?;
        self.decode
            .cursors
            .iter()
            .filter(|(key, cursor)| {
                !cursor.complete && cursor_key_matches_object(key, pid, start_time, device, inode)
            })
            .map(|(_, cursor)| cursor.seq)
            .min()
    }

    /// Order one view's object groups oldest-unfinished-first (stable):
    /// unfinished objects scan before new ones, so small new objects
    /// cannot starve them; everything else keeps B-tree order. Without
    /// unfinished cursors this is a no-op.
    pub(crate) fn order_groups_for_resume<'a>(
        &self,
        pid: u32,
        start_time: Option<u64>,
        groups: BTreeMap<ObjectKey, Vec<&'a MapEntry>>,
    ) -> Vec<(ObjectKey, Vec<&'a MapEntry>)> {
        let mut ordered: Vec<(ObjectKey, Vec<&'a MapEntry>)> = groups.into_iter().collect();
        if !ordered.iter().any(|(key, _)| {
            self.unfinished_seq_for_object(pid, start_time, key.device, key.inode)
                .is_some()
        }) {
            return ordered;
        }
        // Stable sort: unfinished (by oldest sequence) first, the rest
        // in B-tree order.
        ordered.sort_by_key(|(key, _)| {
            match self.unfinished_seq_for_object(pid, start_time, key.device, key.inode) {
                Some(seq) => (0u8, seq),
                None => (1u8, u64::MAX),
            }
        });
        ordered
    }

    /// Order one pass's member pids oldest-unfinished-first (stable):
    /// members holding unfinished cursors scan before new members, so a
    /// busy pass cannot starve them behind selection or cap order.
    /// Without unfinished cursors this is a no-op.
    pub(crate) fn order_pids_for_resume(&self, pids: &mut Vec<u32>) {
        if !self.decode.cursors.values().any(|cursor| !cursor.complete) {
            return;
        }
        let min_seq: BTreeMap<u32, u64> = self
            .decode
            .cursors
            .iter()
            .filter(|(_, cursor)| !cursor.complete)
            .fold(BTreeMap::new(), |mut min_seq, (key, cursor)| {
                min_seq
                    .entry(key.pid)
                    .and_modify(|seq| *seq = (*seq).min(cursor.seq))
                    .or_insert(cursor.seq);
                min_seq
            });
        if min_seq.is_empty() {
            return;
        }
        // Stable partition preserving both orders.
        let mut unfinished: Vec<u32> = Vec::new();
        let mut rest: Vec<u32> = Vec::new();
        for pid in pids.iter() {
            if min_seq.contains_key(pid) {
                unfinished.push(*pid);
            } else {
                rest.push(*pid);
            }
        }
        unfinished.sort_by_key(|pid| min_seq.get(pid).copied().unwrap_or(u64::MAX));
        pids.clear();
        pids.extend(unfinished);
        pids.extend(rest);
    }

    /// Reserve capped selection slots for the oldest unfinished members:
    /// every eligible unfinished pid joins `selected` (oldest first),
    /// filling short selections and then displacing the tail
    /// (rarity-lowest) selection — or the youngest selected unfinished
    /// member when the missing one is older, keeping strict
    /// oldest-first across passes. Ineligible pids (unswept,
    /// unavailable, kernel-thread) never enter. Without unfinished
    /// cursors this is a no-op. Called after rarity selection and
    /// before resume ordering, so capped passes cannot starve resumed
    /// work behind selection order.
    pub(crate) fn reserve_unfinished_selection(
        &self,
        selected: &mut Vec<u32>,
        eligible: &BTreeSet<u32>,
        cap: usize,
    ) {
        if cap == 0 {
            return;
        }
        let mut oldest: BTreeMap<u32, u64> = BTreeMap::new();
        for (key, cursor) in self.decode.cursors.iter() {
            if cursor.complete {
                continue;
            }
            oldest
                .entry(key.pid)
                .and_modify(|seq| *seq = (*seq).min(cursor.seq))
                .or_insert(cursor.seq);
        }
        if oldest.is_empty() {
            return;
        }
        let unfinished: BTreeSet<u32> = oldest.keys().copied().collect();
        let mut pending: Vec<(u64, u32)> = oldest.iter().map(|(pid, seq)| (*seq, *pid)).collect();
        pending.sort();
        let mut selected_set: BTreeSet<u32> = selected.iter().copied().collect();
        for (seq, pid) in pending {
            if selected_set.contains(&pid) || !eligible.contains(&pid) {
                continue;
            }
            if selected.len() < cap {
                selected.push(pid);
                selected_set.insert(pid);
                continue;
            }
            if let Some(victim) = selected
                .iter()
                .rposition(|member| !unfinished.contains(member))
            {
                selected_set.remove(&selected[victim]);
                selected[victim] = pid;
                selected_set.insert(pid);
                continue;
            }
            // Every selected member is unfinished: displace the youngest
            // one when the missing member is older. Processed
            // oldest-first, displacement only flows old-over-young, so
            // no pair ping-pongs.
            let youngest = selected
                .iter()
                .enumerate()
                .filter(|(_, member)| unfinished.contains(member))
                .max_by_key(|(_, member)| oldest.get(member).copied().unwrap_or(u64::MAX));
            if let Some((victim, _)) = youngest
                && oldest.get(&selected[victim]).copied().unwrap_or(0) > seq
            {
                selected_set.remove(&selected[victim]);
                selected[victim] = pid;
                selected_set.insert(pid);
            }
        }
    }

    /// Bytes of this file already charged in earlier passes: the
    /// whole-file hash re-reads its prefix free and charges only new
    /// bytes, so a file larger than one window resumes instead of
    /// restarting at offset 0 forever. Zero for a fresh file; a
    /// changed file carries a new pin (hence a new key) and misses.
    pub(crate) fn hash_resume_offset(&self, key: &InspectedFileKey) -> u64 {
        self.hash_resume
            .get(key)
            .map_or(0, |(consumed, _)| *consumed)
    }

    /// Notes charged hash progress (monotone: out-of-order notes never
    /// move the offset back). Past [`HASH_RESUME_CAP`] entries the
    /// stalest entry evicts and its file restarts.
    pub(crate) fn note_hash_resume(&mut self, key: InspectedFileKey, consumed: u64) {
        self.hash_resume_seq = self.hash_resume_seq.saturating_add(1);
        let seq = self.hash_resume_seq;
        self.hash_resume
            .entry(key)
            .and_modify(|entry| {
                entry.0 = entry.0.max(consumed);
                entry.1 = seq;
            })
            .or_insert((consumed, seq));
        while self.hash_resume.len() > HASH_RESUME_CAP {
            let stalest = self
                .hash_resume
                .iter()
                .min_by_key(|(_, (_, seq))| *seq)
                .map(|(key, _)| *key);
            let Some(stalest) = stalest else {
                break;
            };
            self.hash_resume.remove(&stalest);
        }
    }

    /// Drops a hash resume entry: the file completed, changed, or
    /// failed beyond budget recovery.
    pub(crate) fn drop_hash_resume(&mut self, key: &InspectedFileKey) {
        self.hash_resume.remove(key);
    }

    /// Partitions one hash read into already-charged prefix (re-read
    /// free from page cache) and suffix (charged): `(prefix, suffix)`
    /// byte counts covering `wanted` exactly.
    pub(crate) fn hash_read_split(consumed: u64, offset: u64, wanted: usize) -> (usize, usize) {
        if offset >= consumed {
            return (0, wanted);
        }
        let prefix = (consumed - offset).min(wanted as u64) as usize;
        (prefix, wanted - prefix)
    }
}
