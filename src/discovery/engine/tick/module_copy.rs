//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/tick.rs

use super::*;

#[expect(dead_code, reason = "held: the leases refund when the backing drops")]
/// Installed backing of one completed graph (T4b Install step 4).
pub(in crate::discovery::engine) struct GraphBacking {
    pub(in crate::discovery::engine) pins: InstalledPinsBacking,
    pub(in crate::discovery::engine) modules: InstalledModulesBacking,
    pub(in crate::discovery::engine) plan: plan::InstalledPlanBacking,
    pub(in crate::discovery::engine) storage: Option<ResourceLease>,
    /// Leases paying for the Facts maps Install made live (claims,
    /// tables, corroboration, fallbacks, skips). Charged while this
    /// backing is canonical; released when the retired handoff reclaims.
    pub(in crate::discovery::engine) facts: Vec<ResourceLease>,
}

/// Raw scanned-module copy cursor (§1.6): exact-capacity clone of one
/// `ScannedModule` per stepped pass. Every `Vec`/`String` is built with
/// `with_capacity(source.len())`; each step clones one element (export,
/// interface, entry, skip) or up to 4096 null entries. The cursor resets
/// between modules.
pub(in crate::discovery::engine) struct ScannedModuleCopy {
    pub(in crate::discovery::engine) table: usize,
    pub(in crate::discovery::engine) item: usize,
    pub(in crate::discovery::engine) stage: u8,
}

impl ScannedModuleCopy {
    pub(in crate::discovery::engine) fn new() -> Self {
        Self {
            table: 0,
            item: 0,
            stage: 0,
        }
    }

    /// Copies one leaf unit of `source` into `rows`, appending the
    /// destination shell row on the first step. Returns true when the
    /// module is fully copied, resetting for the next module.
    #[expect(
        clippy::disallowed_fields,
        reason = "one program at two times: its own numbers are compared"
    )]
    pub(in crate::discovery::engine) fn step(
        &mut self,
        source: &ScannedModule,
        rows: &mut Vec<ScannedModule>,
    ) -> bool {
        match self.stage {
            // Base shell: scalars plus exact-capacity vectors.
            0 => {
                rows.push(ScannedModule {
                    // The copy is the same observation: attempt-ness
                    // travels with it (unlike finished-ness, which a
                    // partial copy cannot claim).
                    table_decode_attempted: source.table_decode_attempted,
                    // The copy inherits the observation's key-global
                    // proof (like its mapped identity below).
                    key_is_identity: source.key_is_identity,
                    module_hint: source.module_hint.clone(),
                    mapped_identity: source.mapped_identity,
                    view: source.view,
                    mount_namespace: source.mount_namespace,
                    key: source.key,
                    double_loaded: source.double_loaded,
                    same_file_loads: source.same_file_loads,
                    pre_copy_up: source.pre_copy_up,
                    path: exact_owned_string(&source.path),
                    tables_scan_finished: false,
                    // The decode stop verdict travels: it is the source
                    // observation's own stop/exhaustion/refusal verdict,
                    // not a claim about this copy's completeness.
                    tables_decode_stopped: source.tables_decode_stopped,
                    decoder_abi: source.decoder_abi,
                    exports: Vec::with_capacity(source.exports.len()),
                    tables: Vec::with_capacity(source.tables.len()),
                    interfaces: Vec::with_capacity(source.interfaces.len()),
                });
                self.item = 0;
                self.stage = 1;
                false
            }
            // Exports, one per step.
            1 => {
                if let Some(text) = source.exports.get(self.item) {
                    rows.last_mut()
                        .expect("the shell row is pushed at stage 0")
                        .exports
                        .push(exact_owned_string(text));
                    self.item += 1;
                    false
                } else {
                    self.item = 0;
                    self.stage = 2;
                    false
                }
            }
            // Interfaces, one per step.
            2 => {
                if let Some(face) = source.interfaces.get(self.item) {
                    rows.last_mut()
                        .expect("the shell row is pushed at stage 0")
                        .interfaces
                        .push(ScannedInterface {
                            index: face.index,
                            name_class: face.name_class,
                            name_lossy: face
                                .name_lossy
                                .as_ref()
                                .map(|name| exact_owned_string(name)),
                            name_private: face.name_private.as_ref().map(|bytes| {
                                let mut owned = Vec::with_capacity(bytes.len());
                                owned.extend_from_slice(bytes);
                                owned
                            }),
                            flags: face.flags,
                            table: face.table,
                        });
                    self.item += 1;
                    false
                } else {
                    self.table = 0;
                    self.stage = 3;
                    false
                }
            }
            // Table shell.
            3 => {
                if let Some(table) = source.tables.get(self.table) {
                    rows.last_mut()
                        .expect("the shell row is pushed at stage 0")
                        .tables
                        .push(ScannedTable {
                            version: table.version,
                            walk: table.walk,
                            entries: Vec::with_capacity(table.entries.len()),
                            null_entries: Vec::with_capacity(table.null_entries.len()),
                            unpinned: Vec::with_capacity(table.unpinned.len()),
                            address: table.address,
                            file_offset: table.file_offset,
                            live_return: table.live_return,
                            manifest_supported: table.manifest_supported,
                            extension_impossible: table.extension_impossible,
                        });
                    self.item = 0;
                    self.stage = 4;
                    false
                } else {
                    self.table = 0;
                    self.item = 0;
                    self.stage = 0;
                    true
                }
            }
            // Entries, one per step.
            4 => {
                let table = source
                    .tables
                    .get(self.table)
                    .expect("the table shell is pushed at stage 3");
                if let Some(entry) = table.entries.get(self.item) {
                    rows.last_mut()
                        .expect("the shell row is pushed at stage 0")
                        .tables
                        .last_mut()
                        .expect("the table shell is pushed at stage 3")
                        .entries
                        .push(ScannedEntry {
                            name: entry.name,
                            object: entry.object,
                            object_path: exact_owned_string(&entry.object_path),
                            file_offset: entry.file_offset,
                        });
                    self.item += 1;
                    false
                } else {
                    self.item = 0;
                    self.stage = 5;
                    false
                }
            }
            // Null entries, up to 4096 per step.
            5 => {
                let table = source
                    .tables
                    .get(self.table)
                    .expect("the table shell is pushed at stage 3");
                let end = (self.item + 4096).min(table.null_entries.len());
                rows.last_mut()
                    .expect("the shell row is pushed at stage 0")
                    .tables
                    .last_mut()
                    .expect("the table shell is pushed at stage 3")
                    .null_entries
                    .extend_from_slice(&table.null_entries[self.item..end]);
                if end < table.null_entries.len() {
                    self.item = end;
                    false
                } else {
                    self.item = 0;
                    self.stage = 6;
                    false
                }
            }
            // Unpinned skips, one per step.
            _ => {
                let table = source
                    .tables
                    .get(self.table)
                    .expect("the table shell is pushed at stage 3");
                if let Some(skip) = table.unpinned.get(self.item) {
                    rows.last_mut()
                        .expect("the shell row is pushed at stage 0")
                        .tables
                        .last_mut()
                        .expect("the table shell is pushed at stage 3")
                        .unpinned
                        .push(Skipped {
                            subject: exact_owned_string(&skip.subject),
                            reason: exact_owned_string(&skip.reason),
                        });
                    self.item += 1;
                    false
                } else {
                    self.table += 1;
                    self.stage = 3;
                    false
                }
            }
        }
    }
}

/// Removed-slot copy cursor (§1.6): exact-capacity clone of one plan
/// [`Slot`](plan::Slot) per stepped pass. Scalars, the object path and
/// both id vectors are copied first (vectors sized exact, module ids
/// extended whole — `Copy` scalars the measure charges as one array);
/// then one name per step. The cursor resets between slots.
pub(in crate::discovery::engine) struct SlotCopy {
    pub(in crate::discovery::engine) item: usize,
    pub(in crate::discovery::engine) stage: u8,
}

impl SlotCopy {
    pub(in crate::discovery::engine) fn new() -> Self {
        Self { item: 0, stage: 0 }
    }

    /// Copies one leaf unit of `source` into `rows`, appending the
    /// destination shell row on the first step. Returns true when the
    /// slot is fully copied, resetting for the next slot.
    pub(in crate::discovery::engine) fn step(
        &mut self,
        source: &plan::Slot,
        rows: &mut Vec<plan::Slot>,
    ) -> bool {
        match self.stage {
            // Shell: scalars plus exact vectors, module ids whole.
            0 => {
                let mut module_ids = Vec::with_capacity(source.module_ids.len());
                module_ids.extend_from_slice(&source.module_ids);
                rows.push(plan::Slot {
                    index: source.index,
                    descriptor_index: source.descriptor_index,
                    object: source.object,
                    object_path: exact_owned_string(&source.object_path),
                    file_offset: source.file_offset,
                    names: Vec::with_capacity(source.names.len()),
                    aliased: source.aliased,
                    semantics: source.semantics,
                    semantic_authorized: source.semantic_authorized,
                    semantic_ambiguous: source.semantic_ambiguous,
                    fork_safe: source.fork_safe,
                    module_ids,
                });
                self.item = 0;
                self.stage = 1;
                false
            }
            // Names, one per step.
            _ => {
                if let Some(name) = source.names.get(self.item) {
                    rows.last_mut()
                        .expect("the shell row is pushed at stage 0")
                        .names
                        .push(exact_owned_string(name));
                    self.item += 1;
                    false
                } else {
                    self.item = 0;
                    self.stage = 0;
                    true
                }
            }
        }
    }
}
