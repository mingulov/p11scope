//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan_pass.rs
//!
//! Scan pass owner: decode cursor custody.

use super::*;

impl ScanPassOwner {
    /// Take every decode cursor for the carried bundle, leaving none.
    /// The shared byte counter moves with the budget's own take.
    pub(crate) fn take_decode_cursors(&mut self) -> DecodeCursorStore {
        std::mem::take(&mut self.decode.cursors)
    }

    /// Install carried decode cursors into a fresh pass, arming resume:
    /// the collector that installs is a multi-pass inventory pass, so
    /// progress it makes this pass must carry a cursor for the next one.
    pub(crate) fn install_decode_cursors(&mut self, mut cursors: DecodeCursorStore) {
        cursors.begin_pass();
        self.decode.cursors = cursors;
        self.decode.resume_armed = true;
    }

    /// Look up this object's installed decode cursor. The caller
    /// re-validates the process generation, file pin and mapping
    /// fingerprint before trusting it.
    pub(crate) fn decode_cursor(&self, key: &DecodeCursorKey) -> Option<&DecodeCursor> {
        self.decode.cursors.get(key)
    }

    /// Admit one resume-side syscall: a generation probe (a pidfd poll
    /// or one `/proc/<pid>/stat` read), the `/proc/<pid>/exe` readlink,
    /// an `fstat`/`fstatfs`, one small procfs file read, or one bounded
    /// chunk (or 64 rows) of a procfs table. Refused once the pass has
    /// stopped; otherwise charged one unit of shared collection work.
    /// Every syscall the resume, cursor-key and closing-bracket code
    /// issues is bought here first (a source guard pins the sites).
    pub(crate) fn admit_resume_syscall(&mut self) -> bool {
        self.stopped_now().is_none() && self.collection_checkpoint(1)
    }

    /// Test-only: process-liveness probes performed for decode-cursor
    /// reclamation on this owner.
    #[cfg(test)]
    pub(crate) fn decode_liveness_probes(&self) -> u64 {
        self.decode.probes
    }

    /// Whether `pid`/`start_time` still names a live process generation,
    /// cached per distinct generation for this pass: repeated
    /// reclamation over the same cursor set probes each generation once.
    /// Each uncached probe charges one collection-work unit and polls
    /// the pass stop first, so reclamation stays bounded and
    /// cancellable; `None` refuses the reclamation (and keeps the old
    /// cursor).
    pub(super) fn decode_generation_live_cached(
        &mut self,
        pid: u32,
        start_time: u64,
    ) -> Option<bool> {
        if let Some(&live) = self.decode.liveness.get(&(pid, start_time)) {
            return Some(live);
        }
        let proof = crate::process::metered_pid_generation(pid, start_time, &mut || {
            self.admit_resume_syscall()
        })?;
        #[cfg(test)]
        {
            self.decode.probes = self.decode.probes.saturating_add(1);
        }
        let live = generation_live_from(proof);
        self.decode.liveness.insert((pid, start_time), live);
        Some(live)
    }

    /// Cached liveness for victim selection: missing entries sort live
    /// (never evict on missing proof).
    pub(super) fn decode_cached_live(&self, pid: u32, start_time: u64) -> bool {
        self.decode
            .liveness
            .get(&(pid, start_time))
            .copied()
            .unwrap_or(true)
    }

    /// Record (or advance) one object's decode cursor, bounded by the
    /// shared cursor cap and the retained byte ceiling. `retained` is
    /// the budget's shared counter (file facts plus cursors); `limit`
    /// is its ceiling. Inserts and updates that already fit perform zero
    /// process-liveness probes; reclamation under pressure evicts dead
    /// generations first, then the oldest completed cursor, and never a
    /// live unfinished one (its progress is guaranteed). A refusal keeps
    /// the old cursor, so the next pass re-scans fresh — never worse
    /// than no cursor at all. Returns whether stored.
    pub(crate) fn record_decode_cursor(
        &mut self,
        key: DecodeCursorKey,
        cursor: DecodeCursor,
        retained: &mut u64,
        limit: u64,
    ) -> bool {
        if !self.decode.resume_armed {
            return false;
        }
        // The resume history decides from the bracket-accepted progress,
        // independently of whether the cache keeps the cursor: a stored
        // record folds normally (a rise earns a pass, because the work
        // stays resumable); a refused completion still covers its layout
        // for good; a refused partial record keeps nothing resumable, so
        // it neither rises nor seeds.
        let progress = CommittedCursorProgress::of(&cursor);
        let history_key = key.clone();
        let stored = self.retain_decode_cursor(key, cursor, retained, limit);
        if stored {
            self.decode.cursors.history.record(&history_key, &progress);
        } else if progress.complete {
            self.decode
                .cursors
                .history
                .record_unretained_completion(&history_key, &progress);
        }
        stored
    }

    /// The cursor cache's retention decision for one record (see
    /// [`Self::record_decode_cursor`]).
    pub(super) fn retain_decode_cursor(
        &mut self,
        key: DecodeCursorKey,
        cursor: DecodeCursor,
        retained: &mut u64,
        limit: u64,
    ) -> bool {
        let bytes = decode_cursor_bytes(&key, &cursor);
        if bytes > limit {
            return false;
        }
        let old_bytes = self
            .decode
            .cursors
            .get(&key)
            .map(|old| decode_cursor_bytes(&key, old));
        // Fit first: an insert or update that already fits performs zero
        // process-liveness probes — no census ahead of the fit check.
        let fits_now = (old_bytes.is_some() || self.decode.cursors.len() < MAX_DECODE_CURSORS)
            && retained
                .saturating_sub(old_bytes.unwrap_or(0))
                .saturating_add(bytes)
                <= limit;
        if fits_now {
            *retained = retained
                .saturating_sub(old_bytes.unwrap_or(0))
                .saturating_add(bytes);
            self.decode.cursors.insert(key, cursor);
            return true;
        }
        // Pressure: prove admission with one cached liveness probe per
        // distinct generation (a stop or spent shared work refuses and
        // keeps the old cursor).
        let generations: BTreeSet<(u32, u64)> = self
            .decode
            .cursors
            .keys()
            .filter(|candidate| *candidate != &key)
            .map(|candidate| (candidate.pid, candidate.start_time))
            .collect();
        for (pid, start_time) in generations {
            if self
                .decode_generation_live_cached(pid, start_time)
                .is_none()
            {
                return false;
            }
        }
        // Reclaimable without touching a live unfinished cursor or this
        // key: dead generations plus completed cursors, selected from
        // the cached probe results without repeating process I/O.
        let reclaimable: Vec<DecodeCursorKey> = self
            .decode
            .cursors
            .iter()
            .filter(|(candidate, cursor)| {
                *candidate != &key
                    && (cursor.complete
                        || !self.decode_cached_live(candidate.pid, candidate.start_time))
            })
            .map(|(candidate, _)| candidate.clone())
            .collect();
        let reclaimable_bytes = reclaimable.iter().fold(0u64, |bytes, candidate| {
            bytes.saturating_add(
                self.decode
                    .cursors
                    .get(candidate)
                    .map(|old| decode_cursor_bytes(candidate, old))
                    .unwrap_or(0),
            )
        });
        let entries_after = self
            .decode
            .cursors
            .len()
            .saturating_sub(reclaimable.len())
            .saturating_add(usize::from(old_bytes.is_none()));
        let bytes_after = retained
            .saturating_sub(reclaimable_bytes)
            .saturating_sub(old_bytes.unwrap_or(0))
            .saturating_add(bytes);
        // Prove admission before evicting anything: a refusal never
        // destroys a carried cursor for nothing.
        if entries_after > MAX_DECODE_CURSORS || bytes_after > limit {
            return false;
        }
        let fits = |cursors: &DecodeCursorStore, held: u64| {
            (old_bytes.is_some() || cursors.len() < MAX_DECODE_CURSORS)
                && held
                    .saturating_sub(old_bytes.unwrap_or(0))
                    .saturating_add(bytes)
                    <= limit
        };
        while !fits(&self.decode.cursors, *retained) {
            // Dead generations first, then oldest completed; live
            // unfinished cursors never qualify (filtered above). Victim
            // selection reuses the cached probe results above: no
            // repeated process I/O per victim search.
            let victim = self
                .decode
                .cursors
                .iter()
                .filter(|(candidate, cursor)| {
                    *candidate != &key
                        && (cursor.complete
                            || !self.decode_cached_live(candidate.pid, candidate.start_time))
                })
                .min_by_key(|(candidate, cursor)| {
                    (
                        self.decode_cached_live(candidate.pid, candidate.start_time),
                        cursor.complete,
                        cursor.seq,
                    )
                })
                .map(|(candidate, _)| candidate.clone());
            let Some(victim) = victim else {
                return false;
            };
            if let Some(old) = self.decode.cursors.remove(&victim) {
                *retained = retained.saturating_sub(decode_cursor_bytes(&victim, &old));
            }
        }
        *retained = retained
            .saturating_sub(old_bytes.unwrap_or(0))
            .saturating_add(bytes);
        self.decode.cursors.insert(key, cursor);
        true
    }

    /// Whether this pass records decode cursors (armed by installing a
    /// carried bundle: multi-pass inventory collectors only).
    pub(crate) fn resume_armed(&self) -> bool {
        self.decode.resume_armed
    }

    /// Next decode-cursor sequence number: one past the installed
    /// maximum, monotonic across passes (creation order is the
    /// oldest-first scan order).
    pub(crate) fn decode_cursors_seq_next(&self) -> u64 {
        self.decode
            .cursors
            .values()
            .map(|cursor| cursor.seq)
            .max()
            .map_or(0, |max| max.saturating_add(1))
    }

    /// Drop every cursor for `pid` whatever generation or object it
    /// names: a proven generation loss or death retires the whole
    /// pid, so the next pass re-scans fresh instead of replaying a
    /// dead generation. `retained` is the budget's shared counter.
    pub(crate) fn drop_decode_cursors_for_pid(&mut self, pid: u32, retained: &mut u64) {
        let stale: Vec<DecodeCursorKey> = self
            .decode
            .cursors
            .keys()
            .filter(|key| key.pid == pid)
            .cloned()
            .collect();
        for key in stale {
            if let Some(old) = self.decode.cursors.remove(&key) {
                *retained = retained.saturating_sub(decode_cursor_bytes(&key, &old));
            }
        }
    }

    /// Drop `pid`'s cursors for older generations: the view's pinned
    /// start time proves the pid was reused, so only the live
    /// generation's cursors may resume.
    pub(crate) fn drop_superseded_decode_cursors(
        &mut self,
        pid: u32,
        start_time: u64,
        retained: &mut u64,
    ) {
        let stale: Vec<DecodeCursorKey> = self
            .decode
            .cursors
            .keys()
            .filter(|key| key.pid == pid && key.start_time != start_time)
            .cloned()
            .collect();
        for key in stale {
            if let Some(old) = self.decode.cursors.remove(&key) {
                *retained = retained.saturating_sub(decode_cursor_bytes(&key, &old));
            }
        }
    }

    /// Drop `pid`+`start_time` cursors whose object no mapping covers
    /// anymore: the fresh maps prove it unmapped, so the stale cursor
    /// must not linger in progress totals or replay later.
    pub(crate) fn drop_unmapped_decode_cursors(
        &mut self,
        pid: u32,
        start_time: u64,
        mapped: &BTreeSet<(Device, u64)>,
        retained: &mut u64,
    ) {
        let stale: Vec<DecodeCursorKey> = self
            .decode
            .cursors
            .keys()
            .filter(|key| {
                key.pid == pid
                    && key.start_time == start_time
                    && !mapped.contains(&(key.file.device, key.file.inode))
            })
            .cloned()
            .collect();
        for key in stale {
            if let Some(old) = self.decode.cursors.remove(&key) {
                *retained = retained.saturating_sub(decode_cursor_bytes(&key, &old));
            }
        }
    }

    /// Drop every cursor for `pid`'s object `(device, inode)` whatever
    /// generation or pin it names: the fresh scan of that object
    /// supersedes them (a reused pid, a rewritten file, a remapped
    /// layout). Only called when the object was actually reached and
    /// missed, never speculatively.
    pub(crate) fn drop_stale_decode_cursors(
        &mut self,
        pid: u32,
        device: Device,
        inode: u64,
        retained: &mut u64,
    ) {
        let stale: Vec<DecodeCursorKey> = self
            .decode
            .cursors
            .keys()
            .filter(|key| key.pid == pid && key.file.device == device && key.file.inode == inode)
            .cloned()
            .collect();
        for key in stale {
            if let Some(old) = self.decode.cursors.remove(&key) {
                *retained = retained.saturating_sub(decode_cursor_bytes(&key, &old));
            }
        }
    }
}
