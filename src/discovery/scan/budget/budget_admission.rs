//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan/budget.rs
//!
//! Capture budget: table and interface admission and file fact caches.

use super::*;

impl CaptureWorkBudget {
    pub(crate) fn admit_table(&mut self, entries: usize) -> bool {
        if self.scan_stopped() {
            return false;
        }
        if matches!(self.pass.policy(), DiscoveryPolicy::Inventory(_)) {
            return true;
        }
        let Some(decoded) = self.decoded_table_entries.checked_add(entries) else {
            self.table_refusals = self.table_refusals.saturating_add(1);
            return false;
        };
        if self.table_candidates == MAX_TABLE_CANDIDATES || decoded > MAX_DECODED_TABLE_ENTRIES {
            self.table_refusals = self.table_refusals.saturating_add(1);
            return false;
        }
        self.table_candidates += 1;
        self.decoded_table_entries = decoded;
        true
    }

    pub(crate) fn admit_decoded_table(&mut self, entries: usize) -> bool {
        let DiscoveryPolicy::Inventory(_) = self.pass.policy() else {
            return true;
        };
        match self.pass.admit_table_decode(entries) {
            super::super::scan_pass::DecodeVerdict::Admitted => {
                self.table_candidates = self.table_candidates.saturating_add(1);
                self.decoded_table_entries = self.decoded_table_entries.saturating_add(entries);
                true
            }
            super::super::scan_pass::DecodeVerdict::Refused => {
                self.table_refusals = self.table_refusals.saturating_add(1);
                false
            }
            super::super::scan_pass::DecodeVerdict::Skipped => false,
        }
    }

    pub(crate) fn table_already_admitted(&self, id: &TableIdentity) -> bool {
        self.admitted_tables.contains(id) || self.resumed_tables.contains(id)
    }

    pub(crate) fn note_table_admitted(&mut self, id: TableIdentity) -> bool {
        if !self.may_mutate_retained_state() {
            return false;
        }
        if self.admitted_tables.contains(&id) {
            return true;
        }
        if self
            .pass
            .inventory_limits()
            .is_some_and(|limits| self.admitted_tables.len() >= limits.retained.table_keys)
        {
            self.table_refusals = self.table_refusals.saturating_add(1);
            return false;
        }
        self.admitted_tables.insert(id)
    }

    /// Recognize one earlier pass's cached table as already admitted:
    /// the resumed sweep re-examines the read overlap, and a cached row
    /// re-decoded there is a repeat, not a new record. Records into the
    /// side set the repeat check consults, never into the
    /// capacity-counted admitted set: cached rows must neither consume
    /// retained admission nor be refused by it (either way would starve
    /// genuinely new rows behind them). The re-decode work itself still
    /// charges the window through the normal admit path, so a window
    /// smaller than the overlap's re-decodes plus one new decode stalls
    /// (the same stall floor as an undersized pass allowance).
    pub(crate) fn note_resumed_table_admitted(&mut self, id: TableIdentity) {
        if !self.may_mutate_retained_state() {
            return;
        }
        self.resumed_tables.insert(id);
    }

    /// Recognize one earlier pass's cached interface as already
    /// admitted, like [`Self::note_resumed_table_admitted`].
    pub(crate) fn note_resumed_interface_admitted(&mut self, id: InterfaceIdentity) {
        if !self.may_mutate_retained_state() {
            return;
        }
        self.resumed_interfaces.insert(id);
    }

    pub(crate) fn runtime_table_already_admitted(&self, id: &RuntimeTableIdentity) -> bool {
        self.admitted_runtime_tables.contains(id)
    }

    pub(crate) fn note_runtime_table_admitted(&mut self, id: RuntimeTableIdentity) -> bool {
        if !self.may_mutate_retained_state() {
            return false;
        }
        if self.admitted_runtime_tables.contains(&id) {
            return true;
        }
        if self.pass.inventory_limits().is_some_and(|limits| {
            self.admitted_runtime_tables.len() >= limits.retained.runtime_keys
        }) {
            self.table_refusals = self.table_refusals.saturating_add(1);
            return false;
        }
        self.admitted_runtime_tables.insert(id)
    }

    pub(crate) fn inspected_file(&mut self, key: &InspectedFileKey) -> Option<InspectedFile> {
        let value = self.inspected_files.get(key).cloned();
        if value.is_some() {
            self.touched_inspected_files.insert(*key);
        }
        value
    }

    pub(crate) fn note_inspected_file(
        &mut self,
        key: InspectedFileKey,
        value: InspectedFile,
    ) -> bool {
        if !self.may_mutate_retained_state() {
            return false;
        }
        let bytes = inspected_cache_bytes(&key, &value);
        let entry_limit = self
            .pass
            .inventory_limits()
            .map(|limits| limits.retained.inspection_cache_entries)
            .or(Some(CAPTURE_INSPECTION_CACHE_ENTRIES));
        let byte_limit = self.retained_byte_limit();
        FileFactRetention {
            retained_cache_bytes: &mut self.retained_cache_bytes,
            #[cfg(test)]
            eviction_scans: &mut self.eviction_scans,
            byte_limit,
            entry_limit,
            carries_file_facts: self.carries_file_facts,
        }
        .retain(
            &mut self.inspected_files,
            TouchedKeys {
                current: &mut self.touched_inspected_files,
                previous: &self.previous_touched_inspected_files,
            },
            key,
            value,
            bytes,
            inspected_cache_bytes,
        )
    }

    pub(crate) fn loader_elf_facts_for(&mut self, key: &LoaderFactsKey) -> Option<LoaderElfFacts> {
        let value = self.loader_elf_facts.get(key).cloned();
        if value.is_some() {
            self.touched_loader_elf_facts.insert(*key);
        }
        value
    }

    /// Retains one loader's facts under its own entry allowance: the loader
    /// map is bounded by the export entry limit value, but counted
    /// separately from the export facts map, so export-map fullness can
    /// never refuse loader retention (a refused loader re-reads its file
    /// bytes on every arm, which is what exhausted the capture I/O budget
    /// before this cache existed). Bytes share the one retained
    /// cache-bytes ceiling with every other retained map.
    pub(crate) fn note_loader_elf_facts(
        &mut self,
        key: LoaderFactsKey,
        value: LoaderElfFacts,
    ) -> bool {
        if !self.may_mutate_retained_state() {
            return false;
        }
        let bytes = loader_cache_bytes(&key, &value);
        let entry_limit = self
            .pass
            .inventory_limits()
            .map(|limits| limits.retained.export_cache_entries)
            .or(Some(CAPTURE_EXPORT_CACHE_ENTRIES));
        let byte_limit = self.retained_byte_limit();
        FileFactRetention {
            retained_cache_bytes: &mut self.retained_cache_bytes,
            #[cfg(test)]
            eviction_scans: &mut self.eviction_scans,
            byte_limit,
            entry_limit,
            carries_file_facts: self.carries_file_facts,
        }
        .retain(
            &mut self.loader_elf_facts,
            TouchedKeys {
                current: &mut self.touched_loader_elf_facts,
                previous: &self.previous_touched_loader_elf_facts,
            },
            key,
            value,
            bytes,
            loader_cache_bytes,
        )
    }

    pub(crate) fn elf_export_facts_for(
        &mut self,
        key: &InspectedFileKey,
    ) -> Option<ElfExportFacts> {
        let now = self.file_facts_now();
        let value = self
            .elf_export_facts
            .get(key)
            .filter(|facts| file_facts_fresh(facts.read_ns, now, key.stamp.dev(), key.inode))
            .cloned();
        if value.is_some() {
            self.touched_inspected_files.insert(*key);
        }
        value
    }

    /// Whether any file could be known as plain, so that a capture's first
    /// scan asks for none.
    pub(in crate::discovery::scan) fn knows_plain_files(&self) -> bool {
        !self.elf_export_facts.is_empty()
    }

    /// The facts of a file that [`Self::note_plain_file`] marked and that is
    /// no getter object.
    pub(in crate::discovery::scan) fn plain_file_facts_for(
        &mut self,
        key: &InspectedFileKey,
    ) -> Option<&ElfExportFacts> {
        if self.getter_objects.contains(&(key.stamp.dev(), key.inode)) {
            return None;
        }
        let now = self.file_facts_now();
        let facts = self.elf_export_facts.get(key).filter(|facts| {
            facts.plain != Plain::No
                && file_facts_fresh(facts.read_ns, now, key.stamp.dev(), key.inode)
        })?;
        self.touched_inspected_files.insert(*key);
        Some(facts)
    }

    /// Marks cached facts as those of a file that needs no second look while
    /// it is unchanged. Facts that were not cached stay unmarked.
    pub(in crate::discovery::scan) fn note_plain_file(
        &mut self,
        key: &InspectedFileKey,
        plain: Plain,
    ) {
        if self.may_mutate_retained_state()
            && let Some(facts) = self.elf_export_facts.get_mut(key)
        {
            facts.plain = plain;
        }
    }

    pub(crate) fn table_cap_refusal_for(&mut self, key: &InspectedFileKey) -> Option<String> {
        let now = self.file_facts_now();
        let value = self
            .table_cap_refusals
            .get(key)
            .filter(|(read_ns, _)| file_facts_fresh(*read_ns, now, key.stamp.dev(), key.inode))
            .map(|(_, reason)| reason.clone());
        if value.is_some() {
            self.touched_inspected_files.insert(*key);
        }
        value
    }

    /// Retains one gate refusal (table-cap, pre-parse format, or
    /// walked-table flood) under its file identity. Bounded like the
    /// export facts (the same entry-limit value, counted separately
    /// so facts-map fullness can never refuse refusal retention);
    /// bytes share the one retained cache-bytes ceiling with every
    /// other retained map.
    pub(crate) fn note_table_cap_refusal(&mut self, key: InspectedFileKey, reason: String) -> bool {
        if !self.may_mutate_retained_state() {
            return false;
        }
        let now = self.file_facts_now();
        let bytes = table_refusal_cache_bytes(&key, &reason);
        let entry_limit = self
            .pass
            .inventory_limits()
            .map(|limits| limits.retained.export_cache_entries)
            .or(Some(CAPTURE_EXPORT_CACHE_ENTRIES));
        let byte_limit = self.retained_byte_limit();
        FileFactRetention {
            retained_cache_bytes: &mut self.retained_cache_bytes,
            #[cfg(test)]
            eviction_scans: &mut self.eviction_scans,
            byte_limit,
            entry_limit,
            carries_file_facts: self.carries_file_facts,
        }
        .retain(
            &mut self.table_cap_refusals,
            TouchedKeys {
                current: &mut self.touched_inspected_files,
                previous: &self.previous_touched_inspected_files,
            },
            key,
            (now, reason),
            bytes,
            |key, value: &(u64, String)| table_refusal_cache_bytes(key, &value.1),
        )
    }

    pub(crate) fn note_elf_export_facts(
        &mut self,
        key: InspectedFileKey,
        value: ElfExportFacts,
    ) -> bool {
        if !self.may_mutate_retained_state() {
            return false;
        }
        let bytes = export_cache_bytes(&key, &value);
        let entry_limit = self
            .pass
            .inventory_limits()
            .map(|limits| limits.retained.export_cache_entries)
            .or(Some(CAPTURE_EXPORT_CACHE_ENTRIES));
        let byte_limit = self.retained_byte_limit();
        FileFactRetention {
            retained_cache_bytes: &mut self.retained_cache_bytes,
            #[cfg(test)]
            eviction_scans: &mut self.eviction_scans,
            byte_limit,
            entry_limit,
            carries_file_facts: self.carries_file_facts,
        }
        .retain(
            &mut self.elf_export_facts,
            TouchedKeys {
                current: &mut self.touched_inspected_files,
                previous: &self.previous_touched_inspected_files,
            },
            key,
            value,
            bytes,
            export_cache_bytes,
        )
    }

    /// Test-only pre-open hit count, for twins that assert reuse.
    #[cfg(test)]
    pub(crate) fn preopen_hits_for_test(&self) -> u64 {
        self.preopen_hits
    }

    /// Look up pre-open facts by a key built before any open. Only a
    /// TTL-fresh entry hits; a stale one misses (the LRU reclaims it).
    /// A hit marks the key touched like the post-open lookup.
    pub(crate) fn preopen_facts_for(
        &mut self,
        key: &PreopenFileKey,
        now_ns: u64,
    ) -> Option<ElfExportFacts> {
        let entry = self.preopen_file_facts.get(key)?;
        if !file_facts_fresh(entry.stored_ns, now_ns, key.stamp.dev(), key.maps_inode) {
            return None;
        }
        self.touched_preopen_files.insert(*key);
        Some(entry.facts.clone())
    }

    /// Retain pre-open facts under their pre-open key. Same entry limit
    /// value as the export facts (separate count, like the refusal map)
    /// and the same shared byte ceiling.
    pub(crate) fn note_preopen_facts(&mut self, key: PreopenFileKey, value: PreopenEntry) -> bool {
        if !self.may_mutate_retained_state() {
            return false;
        }
        let bytes = preopen_cache_bytes(&key, &value);
        let entry_limit = self
            .pass
            .inventory_limits()
            .map(|limits| limits.retained.export_cache_entries)
            .or(Some(CAPTURE_EXPORT_CACHE_ENTRIES));
        let byte_limit = self.retained_byte_limit();
        FileFactRetention {
            retained_cache_bytes: &mut self.retained_cache_bytes,
            #[cfg(test)]
            eviction_scans: &mut self.eviction_scans,
            byte_limit,
            entry_limit,
            carries_file_facts: self.carries_file_facts,
        }
        .retain(
            &mut self.preopen_file_facts,
            TouchedKeys {
                current: &mut self.touched_preopen_files,
                previous: &self.previous_touched_preopen_files,
            },
            key,
            value,
            bytes,
            preopen_cache_bytes,
        )
    }

    /// Take every retained file-derived cache, leaving this budget with
    /// none and its byte counter zeroed. The cgroup collector carries
    /// the bundle into the next pass's fresh budget: each entry keeps its
    /// file identity and pin, so unchanged files are reused with no
    /// reads and changed files miss and are read again. This pass's
    /// touched keys travel with the entries.
    pub(crate) fn take_retained_file_facts(&mut self) -> RetainedFileFacts {
        self.previous_touched_inspected_files.clear();
        self.previous_touched_loader_elf_facts.clear();
        self.previous_touched_preopen_files.clear();
        RetainedFileFacts {
            inspected_files: std::mem::take(&mut self.inspected_files),
            elf_export_facts: std::mem::take(&mut self.elf_export_facts),
            table_cap_refusals: std::mem::take(&mut self.table_cap_refusals),
            loader_elf_facts: std::mem::take(&mut self.loader_elf_facts),
            preopen_file_facts: std::mem::take(&mut self.preopen_file_facts),
            decode_cursors: self.pass.take_decode_cursors(),
            retained_cache_bytes: std::mem::replace(&mut self.retained_cache_bytes, 0),
            touched_inspected_files: std::mem::take(&mut self.touched_inspected_files),
            touched_loader_elf_facts: std::mem::take(&mut self.touched_loader_elf_facts),
            touched_preopen_files: std::mem::take(&mut self.touched_preopen_files),
        }
    }

    /// Install file facts carried from an earlier pass, before this
    /// budget begins its window and scan. The destination must be a fresh
    /// budget, and every installed count and byte total must already fit
    /// its ceilings: reclamation assumes the carried maps were built
    /// under the same limits. A later changed pin simply misses.
    pub(crate) fn with_retained_file_facts(mut self, facts: RetainedFileFacts) -> Self {
        debug_assert!(
            self.inspected_files.is_empty()
                && self.elf_export_facts.is_empty()
                && self.table_cap_refusals.is_empty()
                && self.loader_elf_facts.is_empty()
                && self.preopen_file_facts.is_empty()
                && self.retained_cache_bytes == 0
                && self.previous_touched_inspected_files.is_empty()
                && self.previous_touched_loader_elf_facts.is_empty()
                && self.previous_touched_preopen_files.is_empty()
                && !self.carries_file_facts,
            "retained file facts install into a fresh budget"
        );
        if let Some(limits) = self.pass.inventory_limits() {
            debug_assert!(
                facts.inspected_files.len() <= limits.retained.inspection_cache_entries,
                "carried inspection entries exceed the destination ceiling"
            );
            debug_assert!(
                facts.elf_export_facts.len() <= limits.retained.export_cache_entries,
                "carried export entries exceed the destination ceiling"
            );
            debug_assert!(
                facts.table_cap_refusals.len() <= limits.retained.export_cache_entries,
                "carried refusals exceed the destination ceiling"
            );
            debug_assert!(
                facts.loader_elf_facts.len() <= limits.retained.export_cache_entries,
                "carried loader entries exceed the destination ceiling"
            );
            debug_assert!(
                facts.preopen_file_facts.len() <= limits.retained.export_cache_entries,
                "carried pre-open entries exceed the destination ceiling"
            );
            debug_assert!(
                facts.retained_cache_bytes <= limits.retained.cache_bytes,
                "carried bytes exceed the destination ceiling"
            );
        }
        debug_assert!(
            facts.decode_cursors.len() <= super::super::scan_pass::MAX_DECODE_CURSORS,
            "carried decode cursors exceed the shared cursor cap"
        );
        debug_assert_eq!(
            facts.retained_cache_bytes,
            file_fact_bytes(
                &facts.inspected_files,
                &facts.elf_export_facts,
                &facts.table_cap_refusals,
                &facts.loader_elf_facts,
                &facts.preopen_file_facts,
            )
            .saturating_add(decode_cursor_bytes_total(&facts.decode_cursors)),
            "the carried byte counter matches its entries"
        );
        self.touched_inspected_files.clear();
        self.touched_loader_elf_facts.clear();
        self.touched_preopen_files.clear();
        self.carries_file_facts = !(facts.inspected_files.is_empty()
            && facts.elf_export_facts.is_empty()
            && facts.table_cap_refusals.is_empty()
            && facts.loader_elf_facts.is_empty()
            && facts.preopen_file_facts.is_empty());
        self.previous_touched_inspected_files = facts.touched_inspected_files;
        self.previous_touched_loader_elf_facts = facts.touched_loader_elf_facts;
        self.previous_touched_preopen_files = facts.touched_preopen_files;
        self.inspected_files = facts.inspected_files;
        self.elf_export_facts = facts.elf_export_facts;
        self.table_cap_refusals = facts.table_cap_refusals;
        self.loader_elf_facts = facts.loader_elf_facts;
        self.preopen_file_facts = facts.preopen_file_facts;
        self.retained_cache_bytes = facts.retained_cache_bytes;
        // Installing arms resume even for an empty bundle: the collector
        // that installs is a multi-pass inventory pass, so progress it
        // makes this pass must carry a cursor for the next one.
        // Single-shot captures and engine native scans never install and
        // keep their exact stop wording.
        self.pass.install_decode_cursors(facts.decode_cursors);
        self
    }

    pub(in crate::discovery::scan) fn table_exhaustion_reason(&mut self) -> Option<String> {
        if std::mem::replace(&mut self.table_exhaustion_reported, true) {
            None
        } else if let Some(limits) = self.pass.inventory_limits() {
            Some(format!(
                "capture retained table-key budget reached ({} file keys, {} runtime keys); remaining table data was not retained",
                limits.retained.table_keys, limits.retained.runtime_keys
            ))
        } else {
            Some(format!(
                "capture table decode ceiling reached ({MAX_TABLE_CANDIDATES} candidates, \
                 {MAX_DECODED_TABLE_ENTRIES} entries); remaining table data was not decoded"
            ))
        }
    }

    pub(crate) fn admit_interface(&mut self) -> bool {
        if self.scan_stopped() {
            return false;
        }
        if matches!(self.pass.policy(), DiscoveryPolicy::Inventory(_)) {
            return true;
        }
        if self.interface_records == MAX_INTERFACE_RECORDS {
            self.interface_refusals = self.interface_refusals.saturating_add(1);
            return false;
        }
        self.interface_records += 1;
        true
    }

    pub(crate) fn admit_decoded_interface(&mut self) -> bool {
        let DiscoveryPolicy::Inventory(_) = self.pass.policy() else {
            return true;
        };
        match self.pass.admit_interface_decode() {
            super::super::scan_pass::DecodeVerdict::Admitted => {
                self.interface_records = self.interface_records.saturating_add(1);
                true
            }
            super::super::scan_pass::DecodeVerdict::Refused => {
                self.interface_refusals = self.interface_refusals.saturating_add(1);
                false
            }
            super::super::scan_pass::DecodeVerdict::Skipped => false,
        }
    }

    pub(crate) fn interface_already_admitted(&self, id: &InterfaceIdentity) -> bool {
        self.admitted_interfaces.contains(id) || self.resumed_interfaces.contains(id)
    }

    pub(crate) fn note_interface_admitted(&mut self, id: InterfaceIdentity) -> bool {
        if !self.may_mutate_retained_state() {
            return false;
        }
        if self.admitted_interfaces.contains(&id) {
            return true;
        }
        if self
            .pass
            .inventory_limits()
            .is_some_and(|limits| self.admitted_interfaces.len() >= limits.retained.interface_keys)
        {
            self.interface_refusals = self.interface_refusals.saturating_add(1);
            return false;
        }
        self.admitted_interfaces.insert(id)
    }

    pub(in crate::discovery::scan) fn interface_exhaustion_reason(&mut self) -> Option<String> {
        if std::mem::replace(&mut self.interface_exhaustion_reported, true) {
            None
        } else if let Some(limits) = self.pass.inventory_limits() {
            Some(format!(
                "capture retained interface-key budget reached ({} keys); remaining interface data was not retained",
                limits.retained.interface_keys
            ))
        } else {
            Some(format!(
                "capture interface decode ceiling reached ({MAX_INTERFACE_RECORDS} records); \
                 remaining interface data was not decoded"
            ))
        }
    }
}
