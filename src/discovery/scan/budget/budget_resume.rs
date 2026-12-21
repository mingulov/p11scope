//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan/budget.rs
//!
//! Capture budget: decode cursors and resume state.

use super::*;

impl CaptureWorkBudget {
    /// Look up this object's installed decode cursor (see
    /// [`super::super::scan_pass::ScanPassOwner::decode_cursor`]).
    pub(crate) fn decode_cursor(&self, key: &DecodeCursorKey) -> Option<&DecodeCursor> {
        self.pass.decode_cursor(key)
    }

    /// Test-only: process-liveness probes performed for decode-cursor
    /// reclamation on this budget's owner.
    #[cfg(test)]
    pub(crate) fn decode_liveness_probes(&self) -> u64 {
        self.pass.decode_liveness_probes()
    }

    /// Record (or advance) one object's decode cursor through the pass
    /// owner, joining the budget's shared retained-byte accounting (see
    /// [`super::super::scan_pass::ScanPassOwner::record_decode_cursor`]).
    /// Returns whether stored.
    /// Admit one resume-side syscall (see
    /// [`super::super::scan_pass::ScanPassOwner::admit_resume_syscall`]).
    pub(crate) fn admit_resume_syscall(&mut self) -> bool {
        self.pass.admit_resume_syscall()
    }

    pub(crate) fn record_decode_cursor(
        &mut self,
        key: DecodeCursorKey,
        cursor: DecodeCursor,
    ) -> bool {
        let limit = self.retained_byte_limit();
        let pass = &mut self.pass;
        let retained = &mut self.retained_cache_bytes;
        pass.record_decode_cursor(key, cursor, retained, limit)
    }

    /// `(done, total, tables)` for one view's cursors (see
    /// [`super::super::scan_pass::ScanPassOwner::view_scan_progress`]).
    pub(crate) fn view_scan_progress(
        &self,
        pid: u32,
        start_time: Option<u64>,
    ) -> Option<(usize, usize, usize)> {
        self.pass.view_scan_progress(pid, start_time)
    }

    /// The view's named in-progress gap, if it holds unfinished cursors
    /// (see [`super::super::scan_pass::ScanPassOwner::view_in_progress_gap`]).
    pub(crate) fn view_in_progress_gap(
        &self,
        pid: u32,
        start_time: Option<u64>,
    ) -> Option<(String, String)> {
        self.pass.view_in_progress_gap(pid, start_time)
    }

    /// Order one view's object groups oldest-unfinished-first (see
    /// [`super::super::scan_pass::ScanPassOwner::order_groups_for_resume`]).
    pub(crate) fn order_groups_for_resume<'a>(
        &self,
        pid: u32,
        start_time: Option<u64>,
        groups: BTreeMap<ObjectKey, Vec<&'a MapEntry>>,
    ) -> Vec<(ObjectKey, Vec<&'a MapEntry>)> {
        self.pass.order_groups_for_resume(pid, start_time, groups)
    }

    /// Order one pass's member pids oldest-unfinished-first (see
    /// [`super::super::scan_pass::ScanPassOwner::order_pids_for_resume`]).
    pub(crate) fn order_pids_for_resume(&self, pids: &mut Vec<u32>) {
        self.pass.order_pids_for_resume(pids)
    }

    /// Reserve capped selection slots for the oldest unfinished members
    /// (see [`super::super::scan_pass::ScanPassOwner::reserve_unfinished_selection`]).
    pub(crate) fn reserve_unfinished_selection(
        &self,
        selected: &mut Vec<u32>,
        eligible: &BTreeSet<u32>,
        cap: usize,
    ) {
        self.pass
            .reserve_unfinished_selection(selected, eligible, cap)
    }

    /// Whether this pass records decode cursors (see
    /// [`super::super::scan_pass::ScanPassOwner::resume_armed`]).
    pub(crate) fn resume_armed(&self) -> bool {
        self.pass.resume_armed()
    }

    /// Next decode-cursor sequence number (see
    /// [`super::super::scan_pass::ScanPassOwner::decode_cursors_seq_next`]).
    pub(crate) fn decode_cursors_seq_next(&self) -> u64 {
        self.pass.decode_cursors_seq_next()
    }

    /// Drop every cursor for `pid` through the pass owner, joining the
    /// budget's shared retained-byte accounting (see
    /// [`super::super::scan_pass::ScanPassOwner::drop_decode_cursors_for_pid`]).
    pub(crate) fn drop_decode_cursors_for_pid(&mut self, pid: u32) {
        let pass = &mut self.pass;
        let retained = &mut self.retained_cache_bytes;
        pass.drop_decode_cursors_for_pid(pid, retained)
    }

    /// Drop `pid`'s superseded cursors (see
    /// [`super::super::scan_pass::ScanPassOwner::drop_superseded_decode_cursors`]).
    pub(crate) fn drop_superseded_decode_cursors(&mut self, pid: u32, start_time: u64) {
        let pass = &mut self.pass;
        let retained = &mut self.retained_cache_bytes;
        pass.drop_superseded_decode_cursors(pid, start_time, retained)
    }

    /// Drop `pid`'s unmapped cursors (see
    /// [`super::super::scan_pass::ScanPassOwner::drop_unmapped_decode_cursors`]).
    pub(crate) fn drop_unmapped_decode_cursors(
        &mut self,
        pid: u32,
        start_time: u64,
        mapped: &BTreeSet<(Device, u64)>,
    ) {
        let pass = &mut self.pass;
        let retained = &mut self.retained_cache_bytes;
        pass.drop_unmapped_decode_cursors(pid, start_time, mapped, retained)
    }

    /// Drop `pid`'s stale object cursors (see
    /// [`super::super::scan_pass::ScanPassOwner::drop_stale_decode_cursors`]).
    pub(crate) fn drop_stale_decode_cursors(&mut self, pid: u32, device: Device, inode: u64) {
        let pass = &mut self.pass;
        let retained = &mut self.retained_cache_bytes;
        pass.drop_stale_decode_cursors(pid, device, inode, retained)
    }

    /// Arm the next table-sweep call to resume (see
    /// [`super::super::scan_pass::ScanPassOwner::set_table_resume`]).
    pub(crate) fn set_table_resume(
        &mut self,
        start_word: u64,
        anchors: Option<BTreeMap<u64, Vec<usize>>>,
    ) {
        self.pass.set_table_resume(start_word, anchors)
    }

    /// Take the armed table resume (see
    /// [`super::super::scan_pass::ScanPassOwner::take_table_resume`]).
    pub(crate) fn take_table_resume(&mut self) -> (u64, Option<BTreeMap<u64, Vec<usize>>>) {
        self.pass.take_table_resume()
    }

    /// Report words swept by the table call now returning (see
    /// [`super::super::scan_pass::ScanPassOwner::note_table_swept`]).
    pub(crate) fn note_table_swept(&mut self, words: u64, completed: bool) {
        self.pass.note_table_swept(words, completed)
    }

    /// Words the last table-sweep call swept plus whether it finished
    /// (see [`super::super::scan_pass::ScanPassOwner::take_table_swept`]).
    pub(crate) fn take_table_swept(&mut self) -> (u64, bool) {
        self.pass.take_table_swept()
    }

    /// Publish the anchor map the table prologue just computed (see
    /// [`super::super::scan_pass::ScanPassOwner::note_table_anchors`]).
    pub(crate) fn note_table_anchors(&mut self, anchors: BTreeMap<u64, Vec<usize>>) {
        self.pass.note_table_anchors(anchors)
    }

    /// Take the last table prologue's anchor map, if it ran (see
    /// [`super::super::scan_pass::ScanPassOwner::take_table_anchors_out`]).
    pub(crate) fn take_table_anchors_out(&mut self) -> Option<BTreeMap<u64, Vec<usize>>> {
        self.pass.take_table_anchors_out()
    }

    /// Arm the next interface-sweep call to resume (see
    /// [`super::super::scan_pass::ScanPassOwner::set_iface_resume`]).
    pub(crate) fn set_iface_resume(&mut self, start_word: u64) {
        self.pass.set_iface_resume(start_word)
    }

    /// Take the armed interface resume (see
    /// [`super::super::scan_pass::ScanPassOwner::take_iface_resume`]).
    pub(crate) fn take_iface_resume(&mut self) -> u64 {
        self.pass.take_iface_resume()
    }

    /// Report words swept by the interface call now returning (see
    /// [`super::super::scan_pass::ScanPassOwner::note_iface_swept`]).
    pub(crate) fn note_iface_swept(&mut self, words: u64, completed: bool) {
        self.pass.note_iface_swept(words, completed)
    }

    /// Words the last interface-sweep call swept plus whether it
    /// finished (see [`super::super::scan_pass::ScanPassOwner::take_iface_swept`]).
    pub(crate) fn take_iface_swept(&mut self) -> (u64, bool) {
        self.pass.take_iface_swept()
    }

    /// Note one examined-while-unknown interface-triple address (see
    /// [`super::super::scan_pass::ScanPassOwner::note_unlinked_triple`]).
    pub(crate) fn note_unlinked_triple(&mut self, address: u64, target_mapped: bool) {
        self.pass.note_unlinked_triple(address, target_mapped)
    }

    /// Drain this object's recorded unlinked triples (see
    /// [`super::super::scan_pass::ScanPassOwner::take_unlinked_triples`]).
    pub(crate) fn take_unlinked_triples(&mut self) -> Vec<u64> {
        self.pass.take_unlinked_triples()
    }

    #[cfg(test)]
    pub(crate) fn table_candidates_count(&self) -> usize {
        self.table_candidates
    }

    #[cfg(test)]
    pub(crate) fn decoded_table_entries_count(&self) -> usize {
        self.decoded_table_entries
    }

    #[cfg(test)]
    pub(crate) fn interface_records_count(&self) -> usize {
        self.interface_records
    }

    #[cfg(test)]
    pub(crate) fn work_units_count(&self) -> u64 {
        self.pass.work_units()
    }
}
