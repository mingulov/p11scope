//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/scan/cache.rs
//!
//! Retained file facts, their byte accounting and admission.

use super::*;

/// The digest-sized facts one ELF contributes to every scan: its ABI plus the
/// `(name, file offset)` exports matching the capture's hook names. File-derived
/// only — safe to share across views the way the raw snapshot never is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ElfExportFacts {
    pub(crate) abi: ElfAbi,
    pub(crate) exports: Vec<(String, u64)>,
    /// `STT_FUNC` definitions among `exports`: the only table witnesses.
    pub(crate) definition_exports: Vec<(String, u64)>,
    /// A 3.x getter name appears in any symbol type (see `RawScanElfFacts`).
    pub(crate) getter_present: bool,
    /// Sticky: the exports walk skipped a symbol (see `RawScanElfFacts`).
    pub(crate) witness_fault: bool,
    pub(crate) excluded_anchor_ranges: Vec<(u64, u64)>,
    /// Whether a later scan need not open the file.
    pub(crate) plain: Plain,
    /// When the file's bytes were read, on the monotonic clock: what every
    /// cache of these facts ages them by.
    pub(crate) read_ns: u64,
}

/// Whether a scan proved a file to be the mapped one and to hold no hooked
/// export, and how a later scan recognises it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Plain {
    /// Not proven: every scan opens it.
    No,
    /// The key of its mappings names one file: one of them speaks for all.
    ByKey,
    /// Files of two btrfs subvolumes can share a key: each mapping is asked.
    ByEveryRange,
}

/// Identity of one dynamic loader file whose ELF facts loader arming read: the
/// stamp of the opened descriptor. Both the reading and the reusing side take
/// it from an opened descriptor, so the comparison is like-for-like; any
/// change to the file moves its ctime and misses.
pub(crate) type LoaderFactsKey = Stamp;

/// The file-derived facts loader arming and its revalidation take from one
/// dynamic loader ELF: its ABI, its executable `_dl_debug_state` hook and its
/// `r_state` address, each with the exact decode error the snapshot gave.
/// Only these few words are kept, never the file bytes. Nothing here comes
/// from a target process, so the facts are safe to share across views the
/// way the scan's export facts are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LoaderElfFacts {
    pub(crate) abi: ElfAbi,
    pub(crate) hook: Result<Option<SymbolFact>, String>,
    pub(crate) state_address: Result<Option<u64>, String>,
}

pub(in crate::discovery::scan) fn loader_cache_bytes(
    key: &LoaderFactsKey,
    value: &LoaderElfFacts,
) -> u64 {
    let dynamic = value
        .hook
        .as_ref()
        .err()
        .map_or(0, String::len)
        .saturating_add(value.state_address.as_ref().err().map_or(0, String::len));
    u64::try_from(
        std::mem::size_of_val(key)
            .saturating_add(std::mem::size_of_val(value))
            .saturating_add(dynamic),
    )
    .unwrap_or(u64::MAX)
}

pub(in crate::discovery::scan) fn inspected_cache_bytes(
    key: &InspectedFileKey,
    value: &InspectedFile,
) -> u64 {
    let dynamic = value
        .identity
        .value
        .as_ref()
        .map_or(0, String::len)
        .saturating_add(value.identity.sha256.as_ref().map_or(0, String::len))
        .saturating_add(value.identity.note.as_ref().map_or(0, String::len))
        .saturating_add(
            value
                .executable_ranges
                .len()
                .saturating_mul(std::mem::size_of::<(u64, u64)>()),
        )
        .saturating_add(
            value
                .exports
                .iter()
                .chain(value.definition_exports.iter())
                .fold(0usize, |bytes, (name, _)| {
                    bytes
                        .saturating_add(name.len())
                        .saturating_add(std::mem::size_of::<(String, u64)>())
                }),
        );
    u64::try_from(
        std::mem::size_of_val(key)
            .saturating_add(std::mem::size_of_val(value))
            .saturating_add(dynamic),
    )
    .unwrap_or(u64::MAX)
}

pub(in crate::discovery::scan) fn table_refusal_cache_bytes(
    key: &InspectedFileKey,
    value: &str,
) -> u64 {
    u64::try_from(
        std::mem::size_of_val(key)
            .saturating_add(std::mem::size_of_val(value))
            .saturating_add(value.len()),
    )
    .unwrap_or(u64::MAX)
}

pub(in crate::discovery::scan) fn export_cache_bytes(
    key: &InspectedFileKey,
    value: &ElfExportFacts,
) -> u64 {
    let dynamic = value
        .exports
        .iter()
        .chain(value.definition_exports.iter())
        .fold(0usize, |bytes, (name, _)| bytes.saturating_add(name.len()));
    u64::try_from(
        std::mem::size_of_val(key)
            .saturating_add(std::mem::size_of_val(value))
            .saturating_add(
                value
                    .exports
                    .len()
                    .saturating_add(value.definition_exports.len())
                    .saturating_mul(std::mem::size_of::<(String, u64)>()),
            )
            .saturating_add(dynamic)
            .saturating_add(
                value
                    .excluded_anchor_ranges
                    .len()
                    .saturating_mul(std::mem::size_of::<(u64, u64)>()),
            ),
    )
    .unwrap_or(u64::MAX)
}

/// Retained bytes of one pre-open entry: same accounting as the export
/// facts, under the pre-open key.
pub(in crate::discovery::scan) fn preopen_cache_bytes(
    key: &PreopenFileKey,
    value: &PreopenEntry,
) -> u64 {
    let dynamic = value
        .facts
        .exports
        .iter()
        .chain(value.facts.definition_exports.iter())
        .fold(0usize, |bytes, (name, _)| bytes.saturating_add(name.len()));
    u64::try_from(
        std::mem::size_of_val(key)
            .saturating_add(std::mem::size_of_val(value))
            .saturating_add(
                value
                    .facts
                    .exports
                    .len()
                    .saturating_add(value.facts.definition_exports.len())
                    .saturating_mul(std::mem::size_of::<(String, u64)>()),
            )
            .saturating_add(dynamic)
            .saturating_add(
                value
                    .facts
                    .excluded_anchor_ranges
                    .len()
                    .saturating_mul(std::mem::size_of::<(u64, u64)>()),
            ),
    )
    .unwrap_or(u64::MAX)
}

/// File-derived facts one inventory pass retains for its successor: the
/// inspection, export facts, table-cap refusal and loader facts read from
/// opened files. Every map is keyed by the opened file's identity and its
/// `(ino, size, ctime)` pin (the loader map by its own descriptor pin), so
/// an unchanged file costs no reads on the next pass while a changed file
/// misses and is read again. Nothing here comes from a target process or
/// from a generation-scoped view, so the facts stay valid in a later pass
/// of the same run; the engine budget used for native-owner scans keeps
/// its caches across passes, while the `--system` deep-scan collector
/// starts each pass with a fresh budget. Byte accounting shares the one
/// retained-cache ceiling the budget already enforces, and an insertion
/// reclaims a carried entry this pass did not touch rather than pinning
/// a full map on dead keys. The producing pass's touched keys travel with
/// the bundle, so the next pass reclaims an entry dead in both passes
/// before one a later member may still reach.
#[derive(Debug, Default)]
pub(crate) struct RetainedFileFacts {
    pub(in crate::discovery::scan) inspected_files: BTreeMap<InspectedFileKey, InspectedFile>,
    pub(in crate::discovery::scan) elf_export_facts: BTreeMap<InspectedFileKey, ElfExportFacts>,
    pub(in crate::discovery::scan) table_cap_refusals: BTreeMap<InspectedFileKey, (u64, String)>,
    pub(in crate::discovery::scan) loader_elf_facts: BTreeMap<LoaderFactsKey, LoaderElfFacts>,
    pub(in crate::discovery::scan) preopen_file_facts: BTreeMap<PreopenFileKey, PreopenEntry>,
    /// Resumable per-object decode cursors: unfinished work continues
    /// next pass from its frontier instead of restarting, and completed
    /// objects re-emit their cached tables at ~zero work while they
    /// validate unchanged. Keyed by file identity plus the target
    /// generation; anything else misses and scans fresh.
    pub(in crate::discovery::scan) decode_cursors: super::super::scan_pass::DecodeCursorStore,
    pub(in crate::discovery::scan) overlay_answers: crate::discovery::overlay_witness::Answers,
    pub(in crate::discovery::scan) retained_cache_bytes: u64,
    /// Keys the producing pass looked up or inserted. A later pass that
    /// has not reached one of these entries yet must not reclaim it ahead
    /// of an entry dead in both passes.
    pub(in crate::discovery::scan) touched_inspected_files: BTreeSet<InspectedFileKey>,
    pub(in crate::discovery::scan) touched_loader_elf_facts: BTreeSet<LoaderFactsKey>,
    pub(in crate::discovery::scan) touched_preopen_files: BTreeSet<PreopenFileKey>,
}

/// The accounted bytes of the five file-fact maps, recomputed from the
/// entries themselves. Install re-derives the carried counter with it, and
/// twins pin eviction accounting against it.
pub(in crate::discovery::scan) fn file_fact_bytes(
    inspected_files: &BTreeMap<InspectedFileKey, InspectedFile>,
    elf_export_facts: &BTreeMap<InspectedFileKey, ElfExportFacts>,
    table_cap_refusals: &BTreeMap<InspectedFileKey, (u64, String)>,
    loader_elf_facts: &BTreeMap<LoaderFactsKey, LoaderElfFacts>,
    preopen_file_facts: &BTreeMap<PreopenFileKey, PreopenEntry>,
) -> u64 {
    let inspected = inspected_files.iter().fold(0u64, |bytes, (key, value)| {
        bytes.saturating_add(inspected_cache_bytes(key, value))
    });
    let exports = elf_export_facts.iter().fold(0u64, |bytes, (key, value)| {
        bytes.saturating_add(export_cache_bytes(key, value))
    });
    let refusals = table_cap_refusals.iter().fold(0u64, |bytes, (key, value)| {
        bytes.saturating_add(table_refusal_cache_bytes(key, &value.1))
    });
    let loaders = loader_elf_facts.iter().fold(0u64, |bytes, (key, value)| {
        bytes.saturating_add(loader_cache_bytes(key, value))
    });
    let preopen = preopen_file_facts.iter().fold(0u64, |bytes, (key, value)| {
        bytes.saturating_add(preopen_cache_bytes(key, value))
    });
    inspected
        .saturating_add(exports)
        .saturating_add(refusals)
        .saturating_add(loaders)
        .saturating_add(preopen)
}

impl RetainedFileFacts {
    #[cfg(test)]
    pub(crate) fn counts(&self) -> RetainedFileCounts {
        RetainedFileCounts {
            inspection: self.inspected_files.len(),
            export: self.elf_export_facts.len(),
            refusal: self.table_cap_refusals.len(),
            loader: self.loader_elf_facts.len(),
            preopen: self.preopen_file_facts.len(),
            bytes: self.retained_cache_bytes,
        }
    }

    /// Test-only: whether the carried byte counter equals its entries
    /// (the invariant the next install asserts).
    #[cfg(test)]
    pub(crate) fn bytes_match_entries_for_test(&self) -> bool {
        self.retained_cache_bytes
            == file_fact_bytes(
                &self.inspected_files,
                &self.elf_export_facts,
                &self.table_cap_refusals,
                &self.loader_elf_facts,
                &self.preopen_file_facts,
            )
            .saturating_add(decode_cursor_bytes_total(&self.decode_cursors))
    }

    #[cfg(test)]
    pub(crate) fn cursor_counts(&self) -> CursorCounts {
        CursorCounts {
            cursors: self.decode_cursors.len(),
            unfinished: self
                .decode_cursors
                .values()
                .filter(|cursor| !cursor.complete)
                .count(),
        }
    }

    /// Test-only: the `(pid, start_time)` of every remembered resume
    /// history pair.
    #[cfg(test)]
    pub(crate) fn resume_history_pairs_for_test(&self) -> Vec<(u32, u64)> {
        self.decode_cursors.history_generations_for_test()
    }

    /// Test-only: every carried decode cursor with its key, so twins can
    /// assert frontiers, cached rows and completeness pass by pass.
    #[cfg(test)]
    pub(crate) fn decode_cursors_for_test(&self) -> Vec<(DecodeCursorKey, DecodeCursor)> {
        self.decode_cursors
            .iter()
            .map(|(key, cursor)| (key.clone(), cursor.clone()))
            .collect()
    }

    /// Test-only: a carried bundle whose snapshot resume history refused
    /// one unfinished record, built through the production budget path:
    /// the full cursor cap of unfinished cursors (fake pids), one pid's
    /// cursor dropped from the live map (its history pair stays), then a
    /// new unfinished record that fits the map but not the history.
    #[cfg(test)]
    pub(crate) fn saturated_resume_history_for_test() -> Self {
        let file = std::fs::File::open("/bin/sh").unwrap();
        let pin = scopekit_identity::file::change::pin_of(&file).unwrap();
        let key = |pid: u32| DecodeCursorKey {
            pid,
            start_time: 9,
            file: InspectedFileKey {
                device: Device { major: 8, minor: 1 },
                inode: 11,
                stamp: scopekit_identity::Stamp::joined(7, pin, None),
            },
            exec: None,
        };
        let cursor = || DecodeCursor {
            fingerprint: Vec::new(),
            tables: super::super::scan_pass::SweepFrontier {
                snapshot: 0,
                word: 1,
            },
            interfaces: super::super::scan_pass::SweepFrontier {
                snapshot: 0,
                word: 0,
            },
            tables_reprove_below: None,
            relocations_refused: false,
            anchors: None,
            cached_tables: Vec::new(),
            cached_interfaces: Vec::new(),
            unlinked: Vec::new(),
            targets: Vec::new(),
            complete: false,
            validated: false,
            seq: 0,
        };
        use crate::discovery::engine::FAKE_PID_FLOOR;
        let mut budget =
            CaptureWorkBudget::default().with_retained_file_facts(RetainedFileFacts::default());
        for index in 0..super::super::scan_pass::MAX_DECODE_CURSORS as u32 {
            assert!(budget.record_decode_cursor(key(FAKE_PID_FLOOR + index), cursor()));
        }
        budget.drop_decode_cursors_for_pid(FAKE_PID_FLOOR);
        assert!(budget.record_decode_cursor(key(FAKE_PID_FLOOR + 100_000), cursor()));
        budget.take_retained_file_facts()
    }

    /// Entries a departed-generation prune over this bundle visits
    /// (every cursor plus every resume-history entry its forget walks):
    /// what the caller charges for it.
    pub(crate) fn decode_prune_extent(&self) -> usize {
        self.decode_cursors.prune_extent()
    }

    /// Drop every unfinished decode cursor of a generation `departed`
    /// proves gone, and the resume-history pairs `history` selects,
    /// keeping the shared retained-byte account exact. Returns what the
    /// prune removed, including the per-generation object counts the
    /// caller names its unfinished scans from, and the entries it
    /// visited.
    pub(crate) fn drop_departed_decode_generations(
        &mut self,
        departed: &mut dyn FnMut(u32, u64) -> bool,
        history: super::super::scan_pass::HistoryPrune,
    ) -> super::super::scan_pass::DepartedPruneOutcome {
        let outcome = self
            .decode_cursors
            .drop_departed_generations(departed, history);
        self.retained_cache_bytes = self
            .retained_cache_bytes
            .saturating_sub(outcome.freed_bytes);
        outcome
    }

    /// Whether the carried bundle holds any decode cursor: a bundle
    /// without cursors keeps the legacy collection-gap verdict path
    /// verbatim, so single-shot postures never see the progress states.
    pub(crate) fn has_decode_cursors(&self) -> bool {
        !self.decode_cursors.is_empty()
    }

    /// This pass's snapshot resume summary, kept by the cursor store
    /// where each cursor was recorded: whether any cursor is unfinished,
    /// whether the pass's progress rose past covered ground, and the
    /// run's history capacity refusals. `O(1)`: publication never
    /// revisits the carried cursors.
    pub(crate) fn resume_observation(&self) -> super::super::scan_pass::ResumeObservation {
        self.decode_cursors.resume_observation()
    }

    /// `(done, total, tables)` over the whole carried bundle: completed
    /// objects, cursor-known objects, and cached tables decoded so far.
    /// `None` when no cursor is unfinished (no live in-progress gap to
    /// name). Totals only — per-view wording stays with the scan. `O(1)`:
    /// the store keeps the totals incrementally.
    pub(crate) fn scan_progress_totals(&self) -> Option<(usize, usize, usize)> {
        self.decode_cursors.progress_totals()
    }
}

/// Accounted bytes of the carried decode-cursor map. Kept separate from
/// [`file_fact_bytes`] so the file-map twins keep their shape.
pub(in crate::discovery::scan) fn decode_cursor_bytes_total(
    cursors: &BTreeMap<DecodeCursorKey, DecodeCursor>,
) -> u64 {
    cursors.iter().fold(0u64, |bytes, (key, cursor)| {
        bytes.saturating_add(super::super::scan_pass::decode_cursor_bytes(key, cursor))
    })
}

/// End-of-view continuation naming: while the view holds unfinished
/// cursors, drop its raw pass-budget stops (they continue next pass)
/// and return the in-progress gap to push; without unfinished cursors
/// every gap stays verbatim (`None`), so a stall keeps its exact raw
/// wording. Runs after the bracket validation, so compositions name
/// through the same rule as take sites and spend failures.
pub(in crate::discovery::scan) fn continued_view_gap(
    skipped: &mut Vec<Skipped>,
    budget: &CaptureWorkBudget,
    pid: u32,
    start_time: Option<u64>,
) -> Option<(String, String)> {
    let gap = budget.view_in_progress_gap(pid, start_time)?;
    skipped.retain(|skip| scan_stop_kind(&skip.reason, Some(pid)).is_none());
    Some(gap)
}

/// Capture-path (DetailedLegacy) retained file-cache ceilings. A long
/// `--system` capture scans thousands of distinct files (build artifacts,
/// browser components, churn binaries across mount namespaces) and must not
/// retain every file's inspection facts and export list forever: without
/// these ceilings every distinct scanned file stayed cached without bound
/// (failing tests admitted 4096 entries / ~206 MB of accounted cache before
/// the ceilings refused). Sized above the inventory ceilings for capture's
/// wider file population and longer horizons; the hot rescan set (provider,
/// loaders, system libraries — dozens of files, single-digit MiB) fits with
/// wide margin, while the cold single-scan tail is refused. Callers ignore
/// the refusal signal and proceed with the just-read value, so refusal only
/// costs re-read I/O on a later miss, never coverage. The loader map shares
/// the export ceiling.
pub(crate) const CAPTURE_INSPECTION_CACHE_ENTRIES: usize = 1024;

pub(crate) const CAPTURE_EXPORT_CACHE_ENTRIES: usize = 1024;

pub(crate) const CAPTURE_RETAINED_CACHE_BYTES: u64 = 64 << 20;

/// Whether one file-fact insertion fits: the entry ceiling applies only to
/// a new key, the byte ceiling to the resulting accounted total.
pub(in crate::discovery::scan) fn cache_admits(
    retained_cache_bytes: u64,
    old_bytes: Option<u64>,
    new_bytes: u64,
    entries: usize,
    entry_limit: Option<usize>,
    byte_limit: u64,
) -> bool {
    if old_bytes.is_none() && entry_limit.is_some_and(|limit| entries >= limit) {
        return false;
    }
    retained_cache_bytes
        .checked_sub(old_bytes.unwrap_or(0))
        .and_then(|bytes| bytes.checked_add(new_bytes))
        .is_some_and(|bytes| bytes <= byte_limit)
}

/// One file-fact map's insertion accounting: the shared byte counter and
/// this map's ceilings. `retain` keeps the counter exact across an
/// eviction by subtracting the reclaimed entry's accounted bytes.
pub(in crate::discovery::scan) struct FileFactRetention<'a> {
    pub(in crate::discovery::scan) retained_cache_bytes: &'a mut u64,
    #[cfg(test)]
    pub(in crate::discovery::scan) eviction_scans: &'a mut u64,
    pub(in crate::discovery::scan) terms: RetentionTerms,
}

/// The ceilings of one map's insertion, and whether an earlier pass left
/// entries that an eviction could reclaim.
#[derive(Clone, Copy)]
pub(in crate::discovery::scan) struct RetentionTerms {
    pub(in crate::discovery::scan) byte_limit: u64,
    pub(in crate::discovery::scan) entry_limit: Option<usize>,
    pub(in crate::discovery::scan) carries_file_facts: bool,
}

impl FileFactRetention<'_> {
    /// Whether evicting every entry this pass did not touch could admit
    /// the insertion: the entry dimension must have room afterwards, and
    /// the reclaimed bytes must cover the byte shortfall. Checked before
    /// the first eviction so a refusal never destroys a carried entry for
    /// nothing.
    pub(in crate::discovery::scan) fn eviction_can_admit<K, V>(
        &self,
        map: &BTreeMap<K, V>,
        touched: &BTreeSet<K>,
        key: &K,
        old_bytes: Option<u64>,
        new_bytes: u64,
        bytes_of: &impl Fn(&K, &V) -> u64,
    ) -> bool
    where
        K: Ord,
    {
        let mut untouched_entries = 0usize;
        let mut untouched_bytes = 0u64;
        for (candidate, value) in map {
            if touched.contains(candidate) {
                continue;
            }
            untouched_entries = untouched_entries.saturating_add(1);
            untouched_bytes = untouched_bytes.saturating_add(bytes_of(candidate, value));
        }
        let old_bytes_kept = match old_bytes {
            Some(old) if touched.contains(key) => old,
            _ => 0,
        };
        let entries_after = map
            .len()
            .saturating_sub(untouched_entries)
            .saturating_add(usize::from(old_bytes.is_none() || !touched.contains(key)));
        let entries_fit = self
            .terms
            .entry_limit
            .is_none_or(|limit| entries_after <= limit);
        let bytes_after = self
            .retained_cache_bytes
            .saturating_sub(untouched_bytes)
            .saturating_sub(old_bytes_kept)
            .saturating_add(new_bytes);
        entries_fit && bytes_after <= self.terms.byte_limit
    }

    pub(in crate::discovery::scan) fn retain<K, V>(
        &mut self,
        map: &mut BTreeMap<K, V>,
        touched: TouchedKeys<'_, K>,
        key: K,
        value: V,
        bytes_of: impl Fn(&K, &V) -> u64,
    ) -> bool
    where
        K: Ord + Clone,
    {
        let bytes = bytes_of(&key, &value);
        let mut old_bytes = map.get(&key).map(|old| bytes_of(&key, old));
        if !cache_admits(
            *self.retained_cache_bytes,
            old_bytes,
            bytes,
            map.len(),
            self.terms.entry_limit,
            self.terms.byte_limit,
        ) {
            // Every entry in a budget that never carried facts was
            // inserted by this pass and is therefore touched, so no
            // eviction can help; keep the O(1) refusal.
            if !self.terms.carries_file_facts {
                return false;
            }
            #[cfg(test)]
            {
                *self.eviction_scans = self.eviction_scans.saturating_add(1);
            }
            if !self.eviction_can_admit(map, touched.current, &key, old_bytes, bytes, &bytes_of) {
                return false;
            }
            loop {
                let Some(freed) =
                    evict_untouched(map, touched.current, touched.previous, &bytes_of)
                else {
                    return false;
                };
                *self.retained_cache_bytes = self.retained_cache_bytes.saturating_sub(freed);
                old_bytes = map.get(&key).map(|old| bytes_of(&key, old));
                if cache_admits(
                    *self.retained_cache_bytes,
                    old_bytes,
                    bytes,
                    map.len(),
                    self.terms.entry_limit,
                    self.terms.byte_limit,
                ) {
                    break;
                }
            }
        }
        let old = map
            .insert(key.clone(), value)
            .map_or(0, |old| bytes_of(&key, &old));
        *self.retained_cache_bytes = self
            .retained_cache_bytes
            .saturating_sub(old)
            .saturating_add(bytes);
        touched.current.insert(key);
        true
    }
}
